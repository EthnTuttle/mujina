//! Bounded streaming decoder for physical RX bytes.
//!
//! A future chain driver reads arbitrary chunks from the UART; this decoder
//! turns those chunks into complete [`Response`] frames. It mirrors the
//! boundary/CRC logic of the two evidence tools
//! (`tools/analyze_m64_bt1980_rx.py::split_response_stream` and
//! `timestamped_physical_frames`) and, independently, the validated
//! `skot/M64-cb-tools@f1d34e1 src/protocol.rs::Replies`:
//!
//! - incoming physical bytes are un-rotated with the current
//!   [`CipherShift`];
//! - the header's 10-bit payload length gives the candidate frame size;
//! - a candidate that fails its CRC is rejected one byte at a time and the
//!   dropped bytes are counted;
//! - when the head of the buffer can never complete, the decoder resyncs to
//!   the next complete CRC-valid frame in the buffer, if one exists.
//!
//! The buffer is bounded (default 4096 bytes, matching the stock receive
//! ring); on overflow the oldest bytes are dropped and counted, mirroring
//! the stock drop accounting, so decoding can never grow unboundedly.

use super::cipher::CipherShift;
use super::response::Response;

/// Default pending-byte cap; the stock driver uses a 4096-byte RX ring.
pub const DEFAULT_MAX_PENDING: usize = 4096;

/// Streaming physical-byte to logical-frame decoder.
#[derive(Debug, Clone)]
pub struct ResponseDecoder {
    shift: CipherShift,
    pending: Vec<u8>,
    max_pending: usize,
    skipped_bytes: usize,
}

impl ResponseDecoder {
    /// Decoder for discovery traffic (shift 0).
    pub fn new(shift: CipherShift) -> Self {
        Self {
            shift,
            pending: Vec::new(),
            max_pending: DEFAULT_MAX_PENDING,
            skipped_bytes: 0,
        }
    }

    /// Overrides the pending cap (tests and unusual topologies).
    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending.max(1);
        self
    }

    /// Feeds physical bytes read from the wire, un-rotating each with the
    /// current shift before framing.
    pub fn feed_physical(&mut self, physical: &[u8]) {
        let shift = self.shift;
        let logical: Vec<u8> = physical.iter().map(|&b| shift.logical_rx(b)).collect();
        self.feed_logical(&logical);
    }

    /// Feeds bytes that are already in logical form (e.g. capture replays).
    pub fn feed_logical(&mut self, logical: &[u8]) {
        self.pending.extend_from_slice(logical);
        if self.pending.len() > self.max_pending {
            let excess = self.pending.len() - self.max_pending;
            self.pending.drain(..excess);
            self.skipped_bytes += excess;
        }
    }

    /// Changes the cipher shift (the driver's `uart_set_cipher_shift`
    /// transitions). Any partial frame buffered under the old shift is
    /// dropped and counted; mixing shifts within one frame is corruption.
    pub fn set_shift(&mut self, shift: CipherShift) {
        if shift != self.shift {
            self.skipped_bytes += self.pending.len();
            self.pending.clear();
            self.shift = shift;
        }
    }

    /// Physical-to-logical rotation configured on this decoder.
    pub fn shift(&self) -> CipherShift {
        self.shift
    }

    /// Bytes discarded by CRC rejection, resync, shift changes or overflow.
    pub fn skipped_bytes(&self) -> usize {
        self.skipped_bytes
    }

    /// Bytes still buffered, waiting for more input or a resync.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns the next complete, CRC-valid response, if one is buffered.
    ///
    /// A head-of-buffer candidate with a bad CRC or an impossible boundary
    /// is consumed one byte at a time; `None` simply means "need more
    /// bytes" (or only corrupt prefixes remain).
    pub fn next_response(&mut self) -> Option<Response> {
        loop {
            let frame_size = Response::frame_size_of_header(&self.pending)?;
            if self.pending.len() >= frame_size {
                match Response::parse(&self.pending[..frame_size]) {
                    Ok(response) => {
                        self.pending.drain(..frame_size);
                        return Some(response);
                    }
                    Err(_) => {
                        self.skip(1);
                        continue;
                    }
                }
            }
            // Incomplete at the head. If a complete CRC-valid frame starts
            // later in the buffer the current prefix is corruption, not a
            // partial frame: resync to it and let the loop consume it.
            // Otherwise wait for more bytes.
            match self.find_resync() {
                Some(offset) => {
                    self.skip(offset);
                    continue;
                }
                None => return None,
            }
        }
    }

    /// Finds the earliest offset past the (incomplete) head from which a
    /// complete frame fits in the buffer and validates.
    fn find_resync(&self) -> Option<usize> {
        for i in 1..self.pending.len() {
            let Some(size) = Response::frame_size_of_header(&self.pending[i..]) else {
                continue;
            };
            if i + size <= self.pending.len()
                && super::crc::crc8_is_valid(&self.pending[i..i + size])
            {
                return Some(i);
            }
        }
        None
    }

    fn skip(&mut self, count: usize) {
        self.pending.drain(..count);
        self.skipped_bytes += count;
    }
}

impl Default for ResponseDecoder {
    fn default() -> Self {
        Self::new(CipherShift::DISCOVERY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISCOVERY_REPLY: [u8; 6] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x67];
    const CHIP_ID_REPLY: [u8; 7] = [0x00, 0x00, 0x00, 0x02, 0x19, 0x80, 0x31];
    const NONCE_REPLY: [u8; 12] = [
        0x00, 0x05, 0x0c, 0x07, 0x0d, 0x64, 0xdc, 0x59, 0x04, 0x00, 0xc7, 0x8e,
    ];

    #[test]
    fn decodes_contiguous_frames_at_any_chunk_boundary() {
        let mut logical = Vec::new();
        logical.extend_from_slice(&DISCOVERY_REPLY);
        logical.extend_from_slice(&CHIP_ID_REPLY);
        logical.extend_from_slice(&NONCE_REPLY);
        let physical = CipherShift::NORMAL.encode_tx(&logical);

        for split in 0..=physical.len() {
            let mut decoder = ResponseDecoder::new(CipherShift::NORMAL);
            decoder.feed_physical(&physical[..split]);
            decoder.feed_physical(&physical[split..]);
            let frames: Vec<Response> = std::iter::from_fn(|| decoder.next_response()).collect();
            assert_eq!(frames.len(), 3, "split at {split}");
            assert_eq!(frames[2].as_nonce_result().unwrap().nonce, 0x0d64dc59);
            assert_eq!(decoder.skipped_bytes(), 0);
            assert_eq!(decoder.pending_len(), 0);
        }
    }

    #[test]
    fn rejects_corrupt_bytes_and_resyncs_to_next_frame() {
        let mut decoder = ResponseDecoder::default();
        // Garbage prefix, then a corrupt variant of the discovery reply,
        // then a good chip-ID reply.
        decoder.feed_logical(&[0xde, 0xad, 0xbe, 0xef]);
        let mut corrupt = DISCOVERY_REPLY;
        corrupt[4] ^= 1;
        decoder.feed_logical(&corrupt);
        assert_eq!(decoder.next_response(), None);
        decoder.feed_logical(&CHIP_ID_REPLY);
        let frame = decoder.next_response().expect("resync to chip ID reply");
        assert_eq!(frame.as_asic_id(), Some(0x1980));
        assert!(decoder.skipped_bytes() > 0);
    }

    #[test]
    fn truncated_tail_waits_for_more_bytes() {
        let mut decoder = ResponseDecoder::default();
        decoder.feed_logical(&CHIP_ID_REPLY[..4]);
        assert_eq!(decoder.next_response(), None);
        assert_eq!(decoder.pending_len(), 4);
        decoder.feed_logical(&CHIP_ID_REPLY[4..]);
        assert!(decoder.next_response().is_some());
    }

    #[test]
    fn buffer_is_bounded_and_overflow_is_counted() {
        let mut decoder = ResponseDecoder::default().with_max_pending(8);
        decoder.feed_logical(&[0xabu8; 64]);
        assert_eq!(decoder.pending_len(), 8);
        assert_eq!(decoder.skipped_bytes(), 64 - 8);
    }

    #[test]
    fn shift_change_drops_partial_frame() {
        let mut decoder = ResponseDecoder::default();
        decoder.feed_logical(&CHIP_ID_REPLY[..3]);
        decoder.set_shift(CipherShift::NORMAL);
        assert_eq!(decoder.skipped_bytes(), 3);
        assert_eq!(decoder.pending_len(), 0);
    }
}
