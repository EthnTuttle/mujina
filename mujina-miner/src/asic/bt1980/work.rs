//! Work submission: the 136-byte encoded job body and the 147-byte
//! broadcast work frame.
//!
//! A work submission is an aligned broadcast write to destination `0xfff`,
//! register `0x820`, operation `0x4`, payload length `0x8d` (141), giving a
//! 147-byte frame:
//!
//! ```text
//! 0-1     broadcast destination 0xfff
//! 2-3     register 0x820, operation 0x4
//! 4       payload length 0x8d
//! 5-140   136-byte encoded Bitcoin work body (see WorkBody)
//! 141-143 24-bit OP-TEE command-0x221 result, big endian (the "work check")
//! 144     work ID (0x00-0xbf normal table, 0xc0-0xff diagnostic)
//! 145     constant 0xaa marker
//! 146     CRC-8
//! ```
//!
//! The work-check tag was proven **not enforced** on the tested M64 VL20 by
//! live A/B mutation tests (valid, one-bit-flipped and zero tags all
//! returned nonce results; see doc 11 of the research spec and
//! `research-log/M64-BT1980-communications.md` §"OP-TEE command 0x221").
//! It remains an explicit, required input here: its generation by secure
//! world is unchanged, and this module neither computes tags nor claims the
//! board boots or behaves differently without TEE services. A caller that
//! has no tag generator passes `WorkCheck::ZERO`, matching one of the
//! tested non-enforced inputs — the risk is external to this codec.
//!
//! Golden frame: the first work submission of
//! `m64-uart-baseline-20260820T162328Z.bin` (record 3155), which decodes to
//! `nBits 0x1702353d`, `nTime 2026-08-20T16:23:01Z` and candidate versions
//! 0x3e down to 0x20 — consistent with the capture's own timestamp.

use super::error::Error;
use super::frame::{ChipAddress, Command, FrameLayout, RegisterAddress};

/// Number of version candidates carried per work body.
pub const VERSION_CANDIDATE_COUNT: usize = 16;

/// Size of the encoded work body in bytes.
pub const WORK_BODY_LEN: usize = 136;

/// Work-frame payload length byte (body + tag + work ID + marker).
pub const WORK_PAYLOAD_LEN: u8 = 0x8d;

/// Total work-frame length including header and CRC.
pub const WORK_FRAME_LEN: usize = 147;

/// Register that receives broadcast work.
pub const WORK_REGISTER: u16 = 0x820;

/// Constant trailer byte between the work ID and the CRC.
pub const WORK_MARKER: u8 = 0xaa;

/// Work-check value of every captured diagnostic/self-test submission
/// (work IDs `0xc0..=0xff`).
pub const DIAGNOSTIC_WORK_CHECK: WorkCheck = WorkCheck(0x80fb44);

/// The ASIC identifier reported by every chip on the M64 (`'bt1980`).
pub const ASIC_ID: u16 = 0x1980;

/// Chips per chain in the VL20 build of the stock driver.
pub const CHIPS_PER_CHAIN: u16 = 96;

/// Register receiving the per-chip nonce-space partition (aligned, 2-byte
/// big-endian payload).
pub const NONCE_PARTITION_REGISTER: u16 = 0x800;

/// Broadcast mining-engine setup written as two zero bytes.
pub const ENGINE_SETUP_REGISTER: u16 = 0x802;

/// Payload of the broadcast mining-engine setup write to `0x802`.
pub const ENGINE_SETUP_PAYLOAD: [u8; 2] = [0x00, 0x00];

/// Core-selector setup register; the stable payload is produced by
/// [`core_selector_payload`] and latched with `0xaa` at [`CORE_SELECTOR_LATCH_REGISTER`].
pub const CORE_SELECTOR_REGISTER: u16 = 0x804;

/// Latch register for the core-selector setup (captured payload `aa`).
pub const CORE_SELECTOR_LATCH_REGISTER: u16 = 0x8ac;

/// 24-bit OP-TEE `0x221` result stored big-endian in the work frame.
///
/// Kept as an explicit newtype so callers must decide what tag to send; the
/// codec never invents one silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkCheck(u32);

impl WorkCheck {
    /// All-zero tag, transmitted as `000000`. One of the inputs proven
    /// non-enforced on the tested unit (see module docs).
    pub const ZERO: Self = Self(0);

    /// Largest representable tag (24 bits).
    pub const MAX: u32 = 0x00ff_ffff;

    /// Creates a tag, rejecting values with bits outside the low 24.
    pub fn new(value: u32) -> Option<Self> {
        (value <= Self::MAX).then_some(Self(value))
    }

    /// Raw 24-bit value.
    pub fn value(&self) -> u32 {
        self.0
    }
}

/// The 136-byte encoded Bitcoin work body.
///
/// Field semantics follow the stock encoder exactly as mapped by static
/// tracing (`research-log/M64-BT1980-communications.md`, "Encoded Bitcoin
/// work body"): the ASIC is handed sixteen block-version candidates plus
/// the reversed job fields shown below and reconstructs each 80-byte
/// header internally. There is no nonce, coinbase, extranonce, Merkle
/// branch or pool job string in the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkBody {
    /// Sixteen version candidates **in wire order**, each encoded
    /// big-endian. Captured production work writes them descending by two:
    /// `0x3e, 0x3c, …, 0x20` ("copied in reverse candidate order" upstream).
    /// No byte or word swapping is applied beyond the big-endian encoding.
    pub candidates: [u32; VERSION_CANDIDATE_COUNT],
    /// Full 32-byte Merkle root (natural order). The first 28 bytes land at
    /// body offsets 64-91 byte-reversed; the last four at offsets 132-135
    /// byte-reversed.
    pub merkle_root: [u8; 32],
    /// Previous block hash (natural order), landing fully byte-reversed at
    /// body offsets 92-123.
    pub previous_hash: [u8; 32],
    /// Compact target; lands byte-reversed at body offsets 124-127.
    pub n_bits: u32,
    /// Block time; lands byte-reversed at body offsets 128-131.
    pub n_time: u32,
}

impl WorkBody {
    /// Encodes the exact 136-byte body, satisfying both of the capture-
    /// verified identities:
    ///
    /// ```text
    /// body[64:124]  = reverse(previous_hash || merkle_root[0:28])
    /// body[124:136] = reverse(merkle_root[28:32] || nTime || nBits)
    /// ```
    pub fn encode(&self) -> [u8; WORK_BODY_LEN] {
        let mut body = [0u8; WORK_BODY_LEN];
        for (i, candidate) in self.candidates.iter().enumerate() {
            body[i * 4..i * 4 + 4].copy_from_slice(&candidate.to_be_bytes());
        }
        // body[64:124] = reverse(previous_hash || merkle_root[0:28])
        let mut concat = [0u8; 60];
        concat[..32].copy_from_slice(&self.previous_hash);
        concat[32..].copy_from_slice(&self.merkle_root[..28]);
        concat.reverse();
        body[64..124].copy_from_slice(&concat);
        // body[124:136] = reverse(merkle_root[28:32] || nTime || nBits)
        let mut tail = [0u8; 12];
        tail[..4].copy_from_slice(&self.merkle_root[28..]);
        tail[4..8].copy_from_slice(&self.n_time.to_be_bytes());
        tail[8..].copy_from_slice(&self.n_bits.to_be_bytes());
        tail.reverse();
        body[124..136].copy_from_slice(&tail);
        body
    }

    /// Decodes a body produced by [`encode`](Self::encode).
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        if body.len() != WORK_BODY_LEN {
            return Err(Error::UnexpectedFrame {
                expected: "136-byte work body",
                found: format!("{} bytes", body.len()),
            });
        }
        let mut candidates = [0u32; VERSION_CANDIDATE_COUNT];
        for (i, slot) in candidates.iter_mut().enumerate() {
            *slot = u32::from_be_bytes(body[i * 4..i * 4 + 4].try_into().expect("length checked"));
        }
        // Reverse of body[64:124] is previous_hash || merkle_root[0:28].
        let mut concat = [0u8; 60];
        concat.copy_from_slice(&body[64..124]);
        concat.reverse();
        let mut previous_hash = [0u8; 32];
        let mut merkle_root = [0u8; 32];
        previous_hash.copy_from_slice(&concat[..32]);
        merkle_root[..28].copy_from_slice(&concat[32..]);
        // Reverse of body[124:136] is merkle_root[28:32] || nTime || nBits.
        let mut tail = [0u8; 12];
        tail.copy_from_slice(&body[124..136]);
        tail.reverse();
        merkle_root[28..].copy_from_slice(&tail[..4]);
        let n_time = u32::from_be_bytes(tail[4..8].try_into().expect("length checked"));
        let n_bits = u32::from_be_bytes(tail[8..].try_into().expect("length checked"));
        Ok(Self {
            candidates,
            merkle_root,
            previous_hash,
            n_bits,
            n_time,
        })
    }
}

/// A decoded 147-byte work frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWorkFrame {
    /// Decoded 136-byte work body.
    pub body: WorkBody,
    /// The 24-bit work-check tag as transmitted.
    pub work_check: WorkCheck,
    /// Work ID used to correlate returned results.
    pub work_id: u8,
}

/// Builds the 147-byte aligned broadcast work frame (header, body, tag,
/// work ID, `0xaa` marker, CRC).
pub fn build_work_frame(body: &WorkBody, work_check: WorkCheck, work_id: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(usize::from(WORK_PAYLOAD_LEN));
    payload.extend_from_slice(&body.encode());
    payload.extend_from_slice(&work_check.value().to_be_bytes()[1..]);
    payload.push(work_id);
    payload.push(WORK_MARKER);
    Command::write(
        ChipAddress::BROADCAST,
        RegisterAddress::new(WORK_REGISTER).expect("fits 12 bits"),
        &payload,
    )
    .expect("work payload fits")
    .encode_layout(FrameLayout::Aligned)
}

/// Parses a 147-byte broadcast work frame, enforcing the captured shape
/// (destination `0xfff`, register `0x820`, operation `0x4`, payload `0x8d`,
/// marker `0xaa`, valid CRC).
pub fn parse_work_frame(frame: &[u8]) -> Result<ParsedWorkFrame, Error> {
    if frame.len() != WORK_FRAME_LEN {
        return Err(Error::UnexpectedFrame {
            expected: "147-byte work frame",
            found: format!("{} bytes", frame.len()),
        });
    }
    let command = Command::decode_aligned(frame)?;
    if command.address() != ChipAddress::BROADCAST
        || command.register().value() != WORK_REGISTER
        || command.operation().value() != 0x4
        || command.payload().len() != usize::from(WORK_PAYLOAD_LEN)
    {
        return Err(Error::UnexpectedFrame {
            expected: "broadcast write reg 0x820 payload 0x8d",
            found: format!(
                "address {:#05x} register {:#05x} payload {}",
                command.address().value(),
                command.register().value(),
                command.payload().len()
            ),
        });
    }
    let payload = command.payload();
    if payload[WORK_BODY_LEN + 3 + 1] != WORK_MARKER {
        return Err(Error::BadMarker {
            expected: WORK_MARKER,
            received: payload[WORK_BODY_LEN + 3 + 1],
        });
    }
    let work_check = WorkCheck(u32::from_be_bytes([
        0,
        payload[WORK_BODY_LEN],
        payload[WORK_BODY_LEN + 1],
        payload[WORK_BODY_LEN + 2],
    ]));
    Ok(ParsedWorkFrame {
        body: WorkBody::decode(&payload[..WORK_BODY_LEN])?,
        work_check,
        work_id: payload[WORK_BODY_LEN + 3],
    })
}

/// Per-chip nonce-space partition value written to register `0x800`:
/// `floor(chip_index * 65536 / chip_count)`, big-endian on the wire.
///
/// Captured anchors (records 3056-3058 and 3104 of
/// `m64-uart-baseline-20260820T162328Z.bin`): chip 0 → `0x0000`,
/// chip 1 → `0x02aa`, chip 2 → `0x0555`, chip 48 → `0x8000` at the VL20
/// count of 96. Returns `None` for out-of-range inputs.
pub fn nonce_partition(chip_index: u16, chip_count: u16) -> Option<u16> {
    if chip_count == 0 || chip_index >= chip_count {
        return None;
    }
    Some((u32::from(chip_index) * 65536 / u32::from(chip_count)) as u16)
}

/// Per-chip descending phase offset written through `0x251` in the enabled
/// `0x250` path with captured payload `0x11`:
/// `(chip_count - 1 - chip_index) * floor(total / chip_count)`.
/// Captured anchors at the VL20 total of 1000:
/// chip 0 → `0x03b6` (950), chip 95 → `0x0000`; the terminal `0x253`
/// payload is `total - 1` followed by `0xaa`. The physical unit and the
/// higher-level name of this phase/delay are **unknown** — only the
/// arithmetic and ordering are evidenced.
pub fn phase_offset(chip_index: u16, chip_count: u16, total: u16) -> Option<u16> {
    if chip_count == 0 || chip_index >= chip_count {
        return None;
    }
    Some((chip_count - 1 - chip_index) * (total / chip_count))
}

/// The 16-byte core-selector setup payload for register `0x804`.
///
/// Stock initializes only the first ten bytes to the big-endian selectors
/// `0, 23, 46, 69, 92`; the remaining six bytes carried unstable stack
/// residue in captured calls, including an all-zero variant reproduced here.
/// The selector meaning and whether the trailing bytes are used remain open.
pub fn core_selector_payload() -> [u8; 16] {
    let mut payload = [0u8; 16];
    for (i, selector) in [0u16, 23, 46, 69, 92].iter().enumerate() {
        payload[i * 2..i * 2 + 2].copy_from_slice(&selector.to_be_bytes());
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_body() -> WorkBody {
        WorkBody {
            candidates: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            merkle_root: [0x11; 32],
            previous_hash: [0x22; 32],
            n_bits: 0x1703_5328,
            n_time: 0x6a87_29e5,
        }
    }

    #[test]
    fn body_round_trip() {
        let body = sample_body();
        assert_eq!(WorkBody::decode(&body.encode()).unwrap(), body);
    }

    #[test]
    fn candidates_are_big_endian_in_wire_order() {
        let encoded = sample_body().encode();
        assert_eq!(&encoded[0..4], &0u32.to_be_bytes());
        assert_eq!(&encoded[60..64], &15u32.to_be_bytes());
    }

    #[test]
    fn body_decode_rejects_wrong_length() {
        assert!(WorkBody::decode(&[0u8; 135]).is_err());
        assert!(WorkBody::decode(&[0u8; 137]).is_err());
    }

    #[test]
    fn work_frame_round_trip_and_shape() {
        let frame = build_work_frame(&sample_body(), WorkCheck::new(0x00ab_cdef).unwrap(), 0x42);
        assert_eq!(frame.len(), WORK_FRAME_LEN);
        assert_eq!(&frame[..5], &[0x0f, 0xff, 0x82, 0x04, 0x8d]);
        assert_eq!(frame[144], 0x42);
        assert_eq!(frame[145], WORK_MARKER);
        let parsed = parse_work_frame(&frame).unwrap();
        assert_eq!(parsed.body, sample_body());
        assert_eq!(parsed.work_check.value(), 0x00ab_cdef);
        assert_eq!(parsed.work_id, 0x42);
    }

    #[test]
    fn parse_work_frame_rejects_wrong_shape() {
        let frame = build_work_frame(&sample_body(), WorkCheck::ZERO, 0);
        for bad in [&frame[..146], &frame[..6]] {
            assert!(parse_work_frame(bad).is_err());
        }
        let mut wrong_marker = frame.clone();
        wrong_marker[145] = 0x55;
        // Fix CRC so only the marker check can fire.
        let last = wrong_marker.len() - 1;
        wrong_marker[last] = crate::asic::bt1980::crc::crc8(&wrong_marker[..last]);
        assert!(matches!(
            parse_work_frame(&wrong_marker),
            Err(Error::BadMarker {
                expected: 0xaa,
                received: 0x55
            })
        ));
    }

    #[test]
    fn work_check_is_strictly_24_bit() {
        assert!(WorkCheck::new(0x00ff_ffff).is_some());
        assert!(WorkCheck::new(0x0100_0000).is_none());
        assert_eq!(DIAGNOSTIC_WORK_CHECK.value(), 0x80fb44);
    }

    #[test]
    fn nonce_partition_bounds() {
        assert_eq!(nonce_partition(0, 96), Some(0x0000));
        assert_eq!(nonce_partition(95, 96), Some((95 * 65536 / 96) as u16));
        assert_eq!(nonce_partition(96, 96), None);
        assert_eq!(nonce_partition(0, 0), None);
    }

    #[test]
    fn core_selector_payload_matches_stock_prefix() {
        let payload = core_selector_payload();
        assert_eq!(
            &payload[..10],
            &[0x00, 0x00, 0x00, 0x17, 0x00, 0x2e, 0x00, 0x45, 0x00, 0x5c]
        );
        assert_eq!(&payload[10..], &[0u8; 6]);
    }
}
