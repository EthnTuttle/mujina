//! Error type for BT1980 protocol operations.
//!
//! Library code uses `thiserror` per the project's error-handling
//! guidelines. Every variant is a pure data-validation failure; this module
//! never performs I/O, so there are no timeout or device errors here.

use thiserror::Error;

/// Errors from BT1980 frame construction, parsing and decoding.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A write payload does not fit in the one-byte length field.
    #[error("Payload too long: {len} bytes (maximum {max})")]
    PayloadTooLong {
        /// Attempted payload length.
        len: usize,
        /// Maximum encodable payload length.
        max: usize,
    },

    /// The input is shorter than the smallest frame or than the length the
    /// header declares.
    #[error("Truncated frame: need {need} bytes, have {have}")]
    Truncated {
        /// Bytes required by the header.
        need: usize,
        /// Bytes actually present.
        have: usize,
    },

    /// The slice holds more data than the header-declared frame length.
    #[error("Length mismatch: header declares {declared} bytes, slice holds {actual}")]
    LengthMismatch {
        /// Frame length implied by the header.
        declared: usize,
        /// Slice length.
        actual: usize,
    },

    /// The trailing CRC-8 byte does not match the frame contents.
    #[error("CRC-8 mismatch: computed 0x{computed:02x}, frame carries 0x{received:02x}")]
    CrcMismatch {
        /// CRC-8 computed over the frame.
        computed: u8,
        /// CRC-8 byte found in the frame.
        received: u8,
    },

    /// The frame layout cannot be the requested one (the header fields do
    /// not fit the aligned vs. legacy-packed distinction).
    #[error("Frame layout mismatch: first byte 0x{0:02x} cannot start a {1} frame")]
    LayoutMismatch(u8, &'static str),

    /// A field that is not masked by position fell outside its known range.
    #[error("Out-of-range {name}: 0x{value:02x} (maximum 0x{max:02x})")]
    OutOfRange {
        /// Field description.
        name: &'static str,
        /// Offending value.
        value: u32,
        /// Maximum accepted value.
        max: u32,
    },

    /// A constant marker byte differed from the captured value.
    #[error("Bad marker: expected 0x{expected:02x}, found 0x{received:02x}")]
    BadMarker {
        /// Expected marker byte.
        expected: u8,
        /// Marker byte found in the frame.
        received: u8,
    },

    /// The concrete frame shape does not match the required one (for
    /// example parsing a 147-byte work frame from other traffic).
    #[error("Unexpected frame shape: expected {expected}, found {found}")]
    UnexpectedFrame {
        /// Required shape description.
        expected: &'static str,
        /// Observed shape description.
        found: String,
    },
}
