//! Host-to-chip TX frames: aligned and legacy-packed command layouts.
//!
//! The normal **aligned** layout is:
//!
//! ```text
//! b0,b1 : 12-bit destination chip identifier (big-endian)
//! b2,b3 : 12-bit register in b2 and the high nibble of b3;
//!         the low nibble of b3 is the operation
//! b4    : payload length (write) / expected reply length (read)
//! b5..  : payload (writes only)
//! last  : CRC-8
//! ```
//!
//! Startup also emits a **legacy packed** header in which the two 12-bit
//! fields are back-to-back and the operation occupies the whole fourth
//! byte (capture `m64-uart-init-20260818T223036Z.bin`, e.g. frame
//! `fff0000401aa0c`): destination `b0<<4 | b1>>4`, register
//! `(b1&0x0f)<<8 | b2`, operation `b3`.
//!
//! Only two operation values are evidenced on the wire: `0x4` on
//! write/configuration frames and `0x0` on short register-read requests.
//! Reads carry the **expected reply length** in byte 4 and no payload, so
//! decoders must not equate byte 4 with the actual payload size for reads
//! (the captured broadcast ASIC-ID read is `0fff100002e7`, six bytes with
//! declared length 2 and zero payload bytes).

use super::crc::crc8;
use super::error::Error;

/// Every command frame is at least the 5-byte header plus the CRC byte.
const MIN_FRAME_LEN: usize = 6;

/// The first byte of an aligned frame is the high byte of a 12-bit
/// destination and therefore `<= 0x0f`; packed startup frames observed in
/// the captures use broadcast destination 0xfff and begin above that.
/// The independent analysis tool (`tools/analyze_m64_bt1980_capture.py`,
/// `frame_key`) uses this boundary. CRC verifies bytes, not header layout.
const ALIGNED_FIRST_BYTE_MAX: u8 = 0x0f;

/// 12-bit chip identifier on a chain (0x000-0xfff; 0xfff is broadcast).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChipAddress(u16);

impl ChipAddress {
    /// Largest value representable in the 12-bit field.
    pub const MAX: u16 = 0x0fff;

    /// Broadcast destination used by discovery reads and work submission.
    pub const BROADCAST: Self = Self(Self::MAX);

    /// Creates an address in the range `0..=0xfff`.
    pub fn new(address: u16) -> Option<Self> {
        (address <= Self::MAX).then_some(Self(address))
    }

    /// Raw 12-bit value.
    pub fn value(&self) -> u16 {
        self.0
    }

    /// Constructs from a field already masked to 12 bits by the parser.
    pub(crate) const fn from_masked(value: u16) -> Self {
        debug_assert!(value <= Self::MAX);
        Self(value)
    }
}

/// 12-bit register address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterAddress(u16);

impl RegisterAddress {
    /// Largest value representable in the 12-bit field.
    pub const MAX: u16 = 0x0fff;

    /// Creates a register address in the range `0..=0xfff`.
    pub fn new(address: u16) -> Option<Self> {
        (address <= Self::MAX).then_some(Self(address))
    }

    /// Raw 12-bit value.
    pub fn value(&self) -> u16 {
        self.0
    }

    /// Constructs from a field already masked to 12 bits by the parser.
    const fn from_masked(value: u16) -> Self {
        debug_assert!(value <= Self::MAX);
        Self(value)
    }
}

/// 4-bit frame operation. Naming beyond the two observed values is open in
/// the research tree, so only those two are named; other values round-trip
/// but carry no implied meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operation(u8);

impl Operation {
    /// Observed on short register-read requests (naming unconfirmed).
    pub const READ: Self = Self(0x0);
    /// Observed on write/configuration frames (naming unconfirmed).
    pub const WRITE: Self = Self(0x4);

    /// Creates an operation in the range `0..=0xf`.
    pub fn new(operation: u8) -> Option<Self> {
        (operation <= 0x0f).then_some(Self(operation))
    }

    /// Raw 4-bit value.
    pub fn value(&self) -> u8 {
        self.0
    }
}

/// Which TX header layout a frame uses (or was decoded with).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameLayout {
    /// Normal nibble-aligned header.
    Aligned,
    /// Legacy packed header emitted during startup.
    LegacyPacked,
}

/// A host-to-chip command frame (without the trailing CRC, which the
/// encoder appends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    address: ChipAddress,
    register: RegisterAddress,
    operation: Operation,
    /// Byte 4 on the wire: payload length for writes, expected reply length
    /// for reads. Kept separate from `payload` because reads declare a
    /// nonzero length while carrying no payload bytes.
    declared_length: u8,
    payload: Vec<u8>,
}

impl Command {
    /// Builds a register-read request: operation `0x0`, no payload, byte 4
    /// set to the expected reply length.
    ///
    /// Matches the captured broadcast ASIC-ID read `0fff100002e7`
    /// (<address 0xfff, register 0x100, length 2>).
    pub fn read(address: ChipAddress, register: RegisterAddress, expected_length: u8) -> Self {
        Self {
            address,
            register,
            operation: Operation::READ,
            declared_length: expected_length,
            payload: Vec::new(),
        }
    }

    /// Builds a register write: operation `0x4`, byte 4 set to the payload
    /// length.
    pub fn write(
        address: ChipAddress,
        register: RegisterAddress,
        payload: &[u8],
    ) -> Result<Self, Error> {
        if payload.len() > 0xff {
            return Err(Error::PayloadTooLong {
                len: payload.len(),
                max: 0xff,
            });
        }
        Ok(Self {
            address,
            register,
            operation: Operation::WRITE,
            declared_length: payload.len() as u8,
            payload: payload.to_vec(),
        })
    }

    /// Destination chip identifier.
    pub fn address(&self) -> ChipAddress {
        self.address
    }

    /// Target register.
    pub fn register(&self) -> RegisterAddress {
        self.register
    }

    /// Frame operation.
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// Byte 4 as it appears on the wire (payload length for writes,
    /// expected reply length for reads).
    pub fn declared_length(&self) -> u8 {
        self.declared_length
    }

    /// Payload bytes (empty for reads regardless of the declared length).
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Encodes with the aligned header and appends the CRC-8.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_layout(FrameLayout::Aligned)
    }

    /// Encodes with the legacy packed startup header and appends the CRC-8.
    pub fn encode_packed(&self) -> Vec<u8> {
        self.encode_layout(FrameLayout::LegacyPacked)
    }

    /// Encodes with an explicitly chosen layout.
    pub fn encode_layout(&self, layout: FrameLayout) -> Vec<u8> {
        let address = self.address.value();
        let register = self.register.value();
        let mut frame = match layout {
            FrameLayout::Aligned => vec![
                (address >> 8) as u8,
                address as u8,
                (register >> 4) as u8,
                ((register << 4) as u8) | self.operation.value(),
                self.declared_length,
            ],
            FrameLayout::LegacyPacked => vec![
                (address >> 4) as u8,
                ((address << 4) as u8) | ((register >> 8) as u8),
                register as u8,
                self.operation.value(),
                self.declared_length,
            ],
        };
        frame.extend_from_slice(&self.payload);
        frame.push(crc8(&frame));
        frame
    }

    /// Decodes one complete aligned frame (header, optional payload, CRC).
    ///
    /// Byte 4 is *not* validated against the payload size: reads declare an
    /// expected reply length instead of carrying a payload.
    pub fn decode_aligned(frame: &[u8]) -> Result<Self, Error> {
        let (header, payload) = split_checked(frame)?;
        if header[0] > ALIGNED_FIRST_BYTE_MAX {
            return Err(Error::LayoutMismatch(header[0], "aligned"));
        }
        Ok(Self {
            address: ChipAddress::from_masked((u16::from(header[0]) << 8) | u16::from(header[1])),
            register: RegisterAddress::from_masked(
                (u16::from(header[2]) << 4) | u16::from(header[3] >> 4),
            ),
            operation: Operation(header[3] & 0x0f),
            declared_length: header[4],
            payload: payload.to_vec(),
        })
    }

    /// Decodes one complete legacy packed frame.
    pub fn decode_packed(frame: &[u8]) -> Result<Self, Error> {
        let (header, payload) = split_checked(frame)?;
        Ok(Self {
            address: ChipAddress::from_masked(
                (u16::from(header[0]) << 4) | u16::from(header[1] >> 4),
            ),
            register: RegisterAddress::from_masked(
                (u16::from(header[1] & 0x0f) << 8) | u16::from(header[2]),
            ),
            operation: Operation::new(header[3]).ok_or(Error::OutOfRange {
                name: "packed operation",
                value: u32::from(header[3]),
                max: 0x0f,
            })?,
            declared_length: header[4],
            payload: payload.to_vec(),
        })
    }

    /// Decodes one complete frame, choosing the layout from the first byte
    /// (`<= 0x0f` is aligned). Callers handling ambiguous startup traffic
    /// should prefer the explicit [`decode_aligned`](Self::decode_aligned) /
    /// [`decode_packed`](Self::decode_packed) pair. All retained packed frames
    /// use broadcast destination 0xfff; a packed destination below 0x100
    /// overlaps this heuristic. CRC alone cannot disambiguate the layouts.
    pub fn decode(frame: &[u8]) -> Result<(Self, FrameLayout), Error> {
        if frame.is_empty() {
            return Err(Error::Truncated {
                need: MIN_FRAME_LEN,
                have: 0,
            });
        }
        if frame[0] <= ALIGNED_FIRST_BYTE_MAX {
            Self::decode_aligned(frame).map(|cmd| (cmd, FrameLayout::Aligned))
        } else {
            Self::decode_packed(frame).map(|cmd| (cmd, FrameLayout::LegacyPacked))
        }
    }
}

/// Splits a complete frame into header, payload and validates the CRC.
fn split_checked(frame: &[u8]) -> Result<([u8; 5], &[u8]), Error> {
    if frame.len() < MIN_FRAME_LEN {
        return Err(Error::Truncated {
            need: MIN_FRAME_LEN,
            have: frame.len(),
        });
    }
    let (&received, body) = frame.split_last().expect("length checked");
    let computed = crc8(body);
    if computed != received {
        return Err(Error::CrcMismatch { computed, received });
    }
    Ok((body[..5].try_into().expect("length checked"), &body[5..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: u16) -> ChipAddress {
        ChipAddress::new(value).unwrap()
    }

    fn reg(value: u16) -> RegisterAddress {
        RegisterAddress::new(value).unwrap()
    }

    #[test]
    fn read_broadcast_asic_id_matches_capture() {
        // Logical frame of capture m64-uart-init-20260818T212620Z.bin record
        // 24280 (and the `00000002198031` reply it provokes on the wire).
        let command = Command::read(ChipAddress::BROADCAST, reg(0x100), 2);
        assert_eq!(command.encode(), vec![0x0f, 0xff, 0x10, 0x00, 0x02, 0xe7]);
        assert_eq!(command.operation(), Operation::READ);
        assert_eq!(command.declared_length(), 2);
        assert!(command.payload().is_empty());
    }

    #[test]
    fn read_declared_length_is_not_payload_length() {
        // The header's byte 4 (2) must survive even though the write body is
        // empty — the most dangerous misparse for this protocol.
        let frame = [0x0f, 0xff, 0x10, 0x00, 0x02, 0xe7];
        let (command, layout) = Command::decode(&frame).unwrap();
        assert_eq!(layout, FrameLayout::Aligned);
        assert_eq!(command.declared_length(), 2);
        assert!(command.payload().is_empty());
    }

    #[test]
    fn write_round_trips_aligned() {
        let command = Command::write(addr(0x012), reg(0x043), &[0x04]).unwrap();
        let (decoded, layout) = Command::decode(&command.encode()).unwrap();
        assert_eq!(layout, FrameLayout::Aligned);
        assert_eq!(decoded, command);
        assert_eq!(decoded.payload(), &[0x04]);
        assert_eq!(decoded.declared_length(), 1);
    }

    #[test]
    fn packed_round_trip() {
        let command = Command::write(ChipAddress::BROADCAST, reg(0x001), &[0xaa]).unwrap();
        let decoded = Command::decode_packed(&command.encode_packed()).unwrap();
        assert_eq!(decoded, command);
        assert_eq!(decoded.operation(), Operation::WRITE);
    }

    #[test]
    fn decode_rejects_bad_crc_and_truncation() {
        let mut frame = Command::write(addr(1), reg(0x100), &[0x00])
            .unwrap()
            .encode();
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        assert!(matches!(
            Command::decode(&frame),
            Err(Error::CrcMismatch { .. })
        ));
        assert!(matches!(
            Command::decode(&frame[..3]),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(Command::decode(&[]), Err(Error::Truncated { .. })));
    }

    #[test]
    fn aligned_decode_rejects_packed_first_byte() {
        // Broadcast packed frames start with 0xff, which no aligned 12-bit
        // destination can produce.
        let packed = Command::write(ChipAddress::BROADCAST, reg(0x000), &[0xaa])
            .unwrap()
            .encode_packed();
        assert!(matches!(
            Command::decode_aligned(&packed),
            Err(Error::LayoutMismatch(0xff, "aligned"))
        ));
    }

    #[test]
    fn out_of_range_values_rejected() {
        assert!(ChipAddress::new(0x1000).is_none());
        assert!(RegisterAddress::new(0x1000).is_none());
        assert!(Operation::new(0x10).is_none());
        assert!(matches!(
            Command::write(addr(0), reg(0), &[0u8; 256]),
            Err(Error::PayloadTooLong { len: 256, max: 255 })
        ));
    }

    #[test]
    fn decode_packed_rejects_unknown_operation_byte() {
        // No capture documents packed operation bytes above 0x0f, so they
        // are errors rather than silently accepted.
        let mut packed = Command::write(ChipAddress::BROADCAST, reg(0x000), &[0xaa])
            .unwrap()
            .encode_packed();
        packed[3] = 0xf5;
        let last = packed.len() - 1;
        packed[last] = crc8(&packed[..last]);
        assert!(matches!(
            Command::decode_packed(&packed),
            Err(Error::OutOfRange {
                name: "packed operation",
                value: 0xf5,
                ..
            })
        ));
    }
}
