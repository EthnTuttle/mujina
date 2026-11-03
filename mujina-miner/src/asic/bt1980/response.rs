//! Chip-to-host RX frames: header parsing and typed reply decoding.
//!
//! Every retained complete response, after reversing the cipher shift,
//! validates as:
//!
//! ```text
//! b0 high nibble : response/header class nibble
//! b0 low nibble+b1 : 12-bit chip/response identifier
//! b2 high 6 bits : internal response type (b2 >> 2)
//! b2 low 2 bits+b3 : 10-bit payload length
//! b4..           : payload
//! last           : CRC-8
//! ```
//!
//! Total frame size is `payload_length + 5`. Evidence:
//! `research-log/M64-BT1980-communications.md`, "RX frame layout"; every
//! complete frame in all four retained RX corpora validates this way, and
//! `skot/M64-cb-tools@f1d34e1 src/protocol.rs::response` agrees byte for
//! byte on the shared golden vectors.

use super::crc::crc8;
use super::error::Error;
use super::frame::ChipAddress;

/// A response frame is at least header (4 bytes) plus CRC.
pub const MIN_RESPONSE_LEN: usize = 5;

/// Payload length carried by the 10-bit header field.
pub const MAX_PAYLOAD_LEN: usize = 0x3ff;

/// Length of the nonce-result payload wired into `process_job_nonce()`.
pub const NONCE_PAYLOAD_LEN: usize = 7;

/// Internal response type of nonce results (wire byte 2 = `0x0c`).
const NONCE_RESPONSE_TYPE: u8 = 3;

/// Largest work-table index used by normal (production) work: ids
/// `0x00..=0xbf` index the 192-entry outstanding-work table.
pub const NORMAL_WORK_ID_MAX: u8 = 0xbf;

/// Work IDs `0xc0..=0xff` enter the stock diagnostic/self-test path.
pub fn is_diagnostic_work_id(work_id: u8) -> bool {
    work_id > NORMAL_WORK_ID_MAX
}

/// One CRC-valid chip-to-host response frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    identifier: ChipAddress,
    header_nibble: u8,
    response_type: u8,
    payload: Vec<u8>,
}

impl Response {
    /// Parses one complete response frame. The slice must be exactly one
    /// frame (as produced by [`ResponseDecoder`](super::stream::ResponseDecoder)
    /// or captured captures): [`Error::Truncated`] when shorter than the
    /// header-implied length, [`Error::LengthMismatch`] when longer, and
    /// [`Error::CrcMismatch`] when the trailer does not match.
    pub fn parse(frame: &[u8]) -> Result<Self, Error> {
        if frame.len() < MIN_RESPONSE_LEN {
            return Err(Error::Truncated {
                need: MIN_RESPONSE_LEN,
                have: frame.len(),
            });
        }
        let payload_len = payload_len_of_header(frame);
        let declared = payload_len + 5;
        if frame.len() < declared {
            return Err(Error::Truncated {
                need: declared,
                have: frame.len(),
            });
        }
        if frame.len() > declared {
            return Err(Error::LengthMismatch {
                declared,
                actual: frame.len(),
            });
        }
        let (&received, body) = frame.split_last().expect("length checked");
        let computed = crc8(body);
        if computed != received {
            return Err(Error::CrcMismatch { computed, received });
        }
        Ok(Self {
            identifier: ChipAddress::from_masked(
                (u16::from(frame[0] & 0x0f) << 8) | u16::from(frame[1]),
            ),
            header_nibble: frame[0] >> 4,
            response_type: frame[2] >> 2,
            payload: frame[4..declared - 1].to_vec(),
        })
    }

    /// Declared frame size for bytes that may still be incomplete; `None`
    /// if fewer than 4 header bytes are present. Used by the stream
    /// decoder to find frame boundaries.
    pub(crate) fn frame_size_of_header(bytes: &[u8]) -> Option<usize> {
        (bytes.len() >= 4).then(|| payload_len_of_header(bytes) + 5)
    }

    /// 12-bit chip/response identifier (bytes 0-1 low bits).
    pub fn identifier(&self) -> ChipAddress {
        self.identifier
    }

    /// Response/header class nibble (high nibble of byte 0). Zero on every
    /// response in the retained captures; meaning of other values unknown.
    pub fn header_nibble(&self) -> u8 {
        self.header_nibble
    }

    /// Internal response type (byte 2 bits 7-2).
    pub fn response_type(&self) -> u8 {
        self.response_type
    }

    /// Identifier plus payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// For the type-0 two-byte discovery reply to the register-`0x100`
    /// read, the ASIC identifier (captured as `0x1980` from all 96 chips).
    /// `None` for any other response shape.
    pub fn as_asic_id(&self) -> Option<u16> {
        if self.response_type == 0 && self.payload.len() == 2 {
            Some(u16::from_be_bytes([self.payload[0], self.payload[1]]))
        } else {
            None
        }
    }

    /// Decodes the type-3 nonce result consumed by stock
    /// `process_job_nonce()`: wire byte 2 = `0x0c` with a seven-byte
    /// payload of nonce (big-endian 4), version word (big-endian 2) and
    /// work ID (1). `None` for any other response.
    pub fn as_nonce_result(&self) -> Option<NonceResult> {
        if self.response_type != NONCE_RESPONSE_TYPE || self.payload.len() != NONCE_PAYLOAD_LEN {
            return None;
        }
        let nonce = u32::from_be_bytes(self.payload[0..4].try_into().expect("length checked"));
        let version_word = u16::from_be_bytes([self.payload[4], self.payload[5]]);
        Some(NonceResult {
            identifier: self.identifier,
            nonce,
            version_word,
            // Stock expands the reported word by shifting left 13; no
            // wrap-around is possible in u32 (max 0x1fffe000).
            version_bits: u32::from(version_word) << 13,
            work_id: self.payload[6],
        })
    }
}

/// The nonce fields extracted by the stock BT1980 nonce parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceResult {
    /// Identifier of the chip that found the nonce.
    pub identifier: ChipAddress,
    /// Nonce, big-endian as consumed by stock code.
    pub nonce: u32,
    /// Big-endian version word as transmitted.
    pub version_word: u16,
    /// Version bits the ASIC used: `version_word << 13`.
    pub version_bits: u32,
    /// 0x00-0xbf index the 192-entry normal work table; 0xc0-0xff are
    /// diagnostic submissions.
    pub work_id: u8,
}

impl NonceResult {
    /// Whether this result belongs to the diagnostic/self-test path.
    pub fn is_diagnostic(&self) -> bool {
        is_diagnostic_work_id(self.work_id)
    }
}

fn payload_len_of_header(frame: &[u8]) -> usize {
    (usize::from(frame[2] & 0x03) << 8) | usize::from(frame[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_status_reply_from_identifier_zero() {
        // Capture m64-uart-init-20260818T223036Z.bin, record 11110.
        let response = Response::parse(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x67]).unwrap();
        assert_eq!(response.identifier().value(), 0);
        assert_eq!(response.header_nibble(), 0);
        assert_eq!(response.response_type(), 0);
        assert_eq!(response.payload(), &[0x00]);
        assert_eq!(response.as_asic_id(), None);
    }

    #[test]
    fn chip_id_reply_reports_0x1980() {
        // Capture m64-uart-init-20260818T223036Z.bin, record 12185.
        let response = Response::parse(&[0x00, 0x00, 0x00, 0x02, 0x19, 0x80, 0x31]).unwrap();
        assert_eq!(response.identifier().value(), 0);
        assert_eq!(response.response_type(), 0);
        assert_eq!(response.as_asic_id(), Some(0x1980));
    }

    #[test]
    fn parse_rejects_crc_corruption_and_length_errors() {
        let mut frame = [0x00, 0x00, 0x00, 0x02, 0x19, 0x80, 0x31];
        frame[4] ^= 1;
        assert!(matches!(
            Response::parse(&frame),
            Err(Error::CrcMismatch { .. })
        ));
        assert!(matches!(
            Response::parse(&frame[..4]),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            Response::parse(&[0x00, 0x00, 0x00, 0x05, 0x19]),
            Err(Error::Truncated { need: 10, have: 5 })
        ));
        // Extra trailing byte beyond the declared length.
        let mut longer = [0x00, 0x00, 0x00, 0x02, 0x19, 0x80, 0x31, 0x00].to_vec();
        longer[5] = 0x31;
        assert!(matches!(
            Response::parse(&longer),
            Err(Error::LengthMismatch {
                declared: 7,
                actual: 8
            })
        ));
    }

    #[test]
    fn frame_size_of_header_uses_ten_bit_length() {
        assert_eq!(
            Response::frame_size_of_header(&[0x00, 0x00, 0x0c, 0x07]),
            Some(12)
        );
        // 10-bit length at its maximum.
        assert_eq!(
            Response::frame_size_of_header(&[0x00, 0x00, 0x03, 0xff]),
            Some(MAX_PAYLOAD_LEN + 5)
        );
        assert_eq!(Response::frame_size_of_header(&[0x00, 0x00, 0x0c]), None);
    }

    #[test]
    fn work_id_diagnostic_boundary() {
        assert!(!is_diagnostic_work_id(0x00));
        assert!(!is_diagnostic_work_id(NORMAL_WORK_ID_MAX));
        assert!(is_diagnostic_work_id(0xc0));
        assert!(is_diagnostic_work_id(0xff));
    }

    #[test]
    fn non_nonce_shapes_yield_no_result() {
        // Type-2 status frames (wire byte 0x08, four-byte payload) are not
        // nonce results.
        let status =
            Response::parse(&[0x00, 0x26, 0x08, 0x04, 0x04, 0x7d, 0x00, 0xbe, 0xf9]).unwrap();
        assert_eq!(status.response_type(), 2);
        assert_eq!(status.as_nonce_result(), None);
    }
}
