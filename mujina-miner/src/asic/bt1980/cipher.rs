//! UART byte cipher (bit rotation).
//!
//! The stock driver rotates every byte on the wire: TX bytes are rotated
//! **right** and received RX bytes are rotated **left** by the configured
//! shift (`uart_set_cipher_shift`). This is obfuscation, not encryption.
//! Discovery runs at shift 0 and normal operation at shift 3.
//!
//! Evidence for the direction, not just the algorithm: in capture
//! `m64-uart-init-20260818T212620Z.bin`, the logical broadcast read
//! `0fff100002e7` (records 24280 and 24283) appears on the wire as
//! `e1ff020040fc` (records 24281 and 24284) — each byte rotated right by 3.
//! Likewise, all retained physical-RX nonce frames only validate after a
//! left rotation by 3. The same pairing is asserted by
//! `skot/M64-cb-tools@f1d34e1`, `src/protocol.rs` ("aligned read 0x100,
//! record 12184" in their init-capture copy).

use super::error::Error;

/// Bit rotation applied to every byte on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CipherShift(u8);

impl CipherShift {
    /// Identity rotation used by discovery traffic.
    pub const DISCOVERY: Self = Self(0);

    /// Rotation used by normal (post-discovery) traffic.
    pub const NORMAL: Self = Self(3);

    /// Creates a shift in the range `0..=7`; a `u8` rotates mod 8 anyway, so
    /// out-of-range values are rejected rather than wrapped.
    pub fn new(shift: u8) -> Option<Self> {
        (shift <= 7).then_some(Self(shift))
    }

    /// Rotates one logical (host-side) byte into its physical (wire) form
    /// for transmission: rotate right.
    pub fn physical_tx(&self, byte: u8) -> u8 {
        byte.rotate_right(u32::from(self.0))
    }

    /// Rotates one physical (wire) byte back to its logical form for
    /// reception: rotate left.
    pub fn logical_rx(&self, byte: u8) -> u8 {
        byte.rotate_left(u32::from(self.0))
    }

    /// Maps a logical buffer to physical wire bytes.
    pub fn encode_tx(&self, logical: &[u8]) -> Vec<u8> {
        logical.iter().map(|&b| self.physical_tx(b)).collect()
    }

    /// Maps physical wire bytes back to logical form.
    pub fn decode_rx(&self, physical: &[u8]) -> Vec<u8> {
        physical.iter().map(|&b| self.logical_rx(b)).collect()
    }
}

impl TryFrom<u8> for CipherShift {
    type Error = Error;

    fn try_from(shift: u8) -> Result<Self, Error> {
        Self::new(shift).ok_or(Error::OutOfRange {
            name: "cipher shift",
            value: u32::from(shift),
            max: 7,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_capture_pair_binds_direction() {
        // Logical frame and the physical bytes observed for it at shift 3;
        // records 24280/24281 in m64-uart-init-20260818T212620Z.bin.
        const LOGICAL: [u8; 6] = [0x0f, 0xff, 0x10, 0x00, 0x02, 0xe7];
        const PHYSICAL: [u8; 6] = [0xe1, 0xff, 0x02, 0x00, 0x40, 0xfc];

        let shift = CipherShift::NORMAL;
        assert_eq!(
            shift.encode_tx(&LOGICAL),
            PHYSICAL,
            "TX rotates logical bytes right by the shift"
        );
        assert_eq!(
            shift.decode_rx(&PHYSICAL),
            LOGICAL,
            "RX rotates physical bytes left by the shift"
        );
    }

    #[test]
    fn discovery_shift_is_identity() {
        let bytes = [0x00, 0x5a, 0xff, 0x81];
        let shift = CipherShift::DISCOVERY;
        assert_eq!(shift.encode_tx(&bytes), bytes);
        assert_eq!(shift.decode_rx(&bytes), bytes);
    }

    #[test]
    fn all_shifts_round_trip() {
        for value in 0..8 {
            let shift = CipherShift::new(value).unwrap();
            for byte in [0x00, 0x01, 0x80, 0xa5, 0xff] {
                assert_eq!(shift.logical_rx(shift.physical_tx(byte)), byte);
            }
        }
    }

    #[test]
    fn out_of_range_shift_rejected() {
        assert!(CipherShift::new(8).is_none());
        assert!(CipherShift::try_from(9).is_err());
    }
}
