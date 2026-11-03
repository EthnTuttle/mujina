//! CRC-8 for BT1980 frames.
//!
//! Both directions of the M64 UART link use CRC-8 with polynomial `0x31`,
//! initial value `0xff`, MSB first, no reflection, no output XOR, over the
//! complete frame excluding the trailing CRC byte itself.
//!
//! Evidence: parametrization documented in the stock analysis
//! (`research-log/M64-BT1980-communications.md`, "UART transport") and
//! validated against thousands of retained frames by
//! `tools/analyze_m64_bt1980_capture.py`. The same algorithm is implemented
//! independently in `skot/M64-cb-tools@f1d34e1 src/protocol.rs`.

/// Computes the BT1980 CRC-8 over `data` (everything except the CRC byte).
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xff;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ 0x31;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Checks a frame whose final byte is the expected CRC-8.
pub fn crc8_is_valid(frame: &[u8]) -> bool {
    match frame.split_last() {
        Some((&received, rest)) => crc8(rest) == received,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    // Reference vectors computed with the independent Python implementation
    // in the M64 research tools (tools/analyze_m64_bt1980_capture.py,
    // function `crc8`), which itself is validated against the retained
    // captures.
    #[test_case(b"123456789", 0xf7; "digits_one_to_nine")]
    #[test_case(&[0x00, 0x00, 0x00, 0x00], 0xd7; "four_zero_bytes")]
    #[test_case(&[0xff, 0xff, 0xff, 0xff], 0x66; "four_ff_bytes")]
    #[test_case(&[0xa5], 0xa5; "single_byte")]
    fn crc8_matches_reference(data: &[u8], expect: u8) {
        assert_eq!(crc8(data), expect);
    }

    #[test]
    fn crc8_is_valid_accepts_and_rejects() {
        // Discovery status reply from identifier 0:
        // `000000010067` in capture m64-uart-init-20260818T223036Z.bin
        // (record 11110). One flipped payload bit must fail.
        assert!(crc8_is_valid(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x67]));
        assert!(!crc8_is_valid(&[0x00, 0x00, 0x00, 0x01, 0x01, 0x67]));
        assert!(!crc8_is_valid(&[]));
    }
}
