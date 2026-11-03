//! Replay of retained M64 UART captures through the BT1980 codec.
//!
//! These tests are gated behind `MUJINA_M64_CAPTURE_DIR`, which must point
//! at the research tree's `artifacts/captures` directory. The files are
//! read-only fixtures owned outside this repository; without the variable
//! every test skips cleanly so CI stays hermetic. The small committed
//! golden vectors live in `asic::bt1980::reference_tests` instead.
//!
//! The capture format is the documented `M64U` v1 record layout
//! (`tools/m64_uart_capture_format.h` in the research tree): a 64-byte
//! little-endian header followed by `payload_length` bytes. Only record
//! parsing, un-rotation and the public codec are exercised here — no
//! hardware, no mutation of the artifacts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mujina_miner::asic::bt1980::cipher::CipherShift;
use mujina_miner::asic::bt1980::response::{Response, is_diagnostic_work_id};
use mujina_miner::asic::bt1980::stream::ResponseDecoder;
use mujina_miner::asic::bt1980::work::ASIC_ID;

const RX_PHYSICAL: u8 = 5;
const TX_LOGICAL: u8 = 2;

/// First work submission of the baseline capture, record 3155 (same bytes
/// as `reference_tests::GOLDEN_WORK_FRAME`).
const GOLDEN_WORK_FRAME: &str = "0fff82048d0000003e0000003c0000003a00000038000000360000003400000032000000300000002e0000002c0000002a0000002800000026000000240000002200000020dc762daa1c0ac5d7d0c6b75b1c1bf251ec990a1eea9a6139471850c6000000000000000094240100635e46c7b5195ec779ac6feade179e1a1b82b9b93d350217e529876a2a5bebd800000000aa64";
/// Diagnostic nonce result documented by the late-tuning capture.
const GOLDEN_DIAGNOSTIC_NONCE_FRAME: &str = "00050c070d64dc590400c78e";

struct Record {
    kind: u8,
    device_id: i32,
    cipher_shift: i32,
    payload_offset: usize,
    payload_len: usize,
}

struct Capture {
    bytes: Vec<u8>,
    records: Vec<Record>,
}

fn capture_dir() -> Option<PathBuf> {
    std::env::var_os("MUJINA_M64_CAPTURE_DIR").map(PathBuf::from)
}

fn read_capture(path: &Path) -> Capture {
    let bytes = std::fs::read(path).expect("read capture");
    let mut records = Vec::new();
    let mut offset = 0;
    loop {
        if offset == bytes.len() {
            break;
        }
        let header = bytes
            .get(offset..offset + 64)
            .unwrap_or_else(|| panic!("truncated header at record {}", records.len()));
        assert_eq!(&header[0..4], b"M64U", "bad magic");
        assert_eq!(u16::from_le_bytes(header[4..6].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(header[6..8].try_into().unwrap()), 64);
        let kind = header[8];
        // struct m64_uart_record_header (packed, LE): magic@0, version@4,
        // header_size@6, kind@8, flags@9, reserved@10, monotonic_ns@12,
        // pid@20, tid@24, uart_pointer@28, device_id@36, fd@40,
        // cipher_shift@44, timeout_us@48, requested_length@52, result@56,
        // payload_length@60.
        let device_id = i32::from_le_bytes(header[36..40].try_into().unwrap());
        let cipher_shift = i32::from_le_bytes(header[44..48].try_into().unwrap());
        let payload_len = u32::from_le_bytes(header[60..64].try_into().unwrap()) as usize;
        assert!(payload_len <= 4096, "invalid payload length {payload_len}");
        assert!(
            bytes.len() >= offset + 64 + payload_len,
            "truncated payload"
        );
        records.push(Record {
            kind,
            device_id,
            cipher_shift,
            payload_offset: offset + 64,
            payload_len,
        });
        offset += 64 + payload_len;
    }
    Capture { bytes, records }
}

impl Capture {
    fn payload(&self, record: &Record) -> &[u8] {
        &self.bytes[record.payload_offset..record.payload_offset + record.payload_len]
    }

    /// Decodes all physical RX through one [`ResponseDecoder`] per device,
    /// tracking the per-record cipher shift.
    fn decoded_responses(&self) -> BTreeMap<i32, Vec<Response>> {
        let mut decoders: BTreeMap<i32, ResponseDecoder> = BTreeMap::new();
        let mut frames: BTreeMap<i32, Vec<Response>> = BTreeMap::new();
        for record in &self.records {
            if record.kind != RX_PHYSICAL {
                continue;
            }
            let shift = CipherShift::new(record.cipher_shift as u8)
                .unwrap_or_else(|| panic!("record shift {}", record.cipher_shift));
            let decoder = decoders
                .entry(record.device_id)
                .or_insert_with(|| ResponseDecoder::new(shift));
            decoder.set_shift(shift);
            decoder.feed_physical(self.payload(record));
            while let Some(response) = decoder.next_response() {
                frames.entry(record.device_id).or_default().push(response);
            }
        }
        frames
    }

    fn concatenated_tx(&self, device_id: i32) -> Vec<u8> {
        let mut data = Vec::new();
        for record in &self.records {
            if record.kind == TX_LOGICAL && record.device_id == device_id {
                data.extend_from_slice(self.payload(record));
            }
        }
        data
    }
}

macro_rules! open_or_skip {
    ($name:literal) => {
        match capture_dir() {
            Some(dir) => read_capture(&dir.join($name)),
            None => {
                eprintln!("skipping: MUJINA_M64_CAPTURE_DIR unset");
                return;
            }
        }
    };
}

#[test]
fn init_capture_decodes_full_96_chip_discovery_per_slot() {
    let capture = open_or_skip!("m64-uart-init-20260818T223036Z.bin");
    let responses = capture.decoded_responses();
    // The research log documents, per slot: one one-byte status reply and
    // one two-byte ASIC-ID reply for every identifier 0x000-0x05f.
    assert_eq!(responses.len(), 4, "four logical slots replied");
    for (device, frames) in &responses {
        let status = frames
            .iter()
            .filter(|f| f.response_type() == 0 && f.payload() == [0x00])
            .count();
        let ids: std::collections::BTreeSet<u16> = frames
            .iter()
            .filter(|f| f.as_asic_id() == Some(ASIC_ID))
            .map(|f| f.identifier().value())
            .collect();
        assert_eq!(status, 96, "device {device} discovery status replies");
        assert_eq!(ids.len(), 96, "device {device} ASIC-ID replies");
        assert_eq!(*ids.last().unwrap(), 95);
    }
}

#[test]
fn baseline_capture_yields_136_correlatable_nonce_results() {
    let capture = open_or_skip!("m64-uart-baseline-20260820T162328Z.bin");
    let responses = capture.decoded_responses();
    let frames = responses.get(&0).expect("device 0 replies");
    let nonces: Vec<_> = frames
        .iter()
        .filter_map(Response::as_nonce_result)
        .collect();
    // Research log: this capture's 136 nonce results all bind to a
    // preceding same-device work ID; all are normal-table results.
    assert_eq!(nonces.len(), 136);
    assert!(nonces.iter().all(|n| !n.is_diagnostic()));

    // The golden work frame is really on this wire, byte for byte.
    let golden = hex::decode(GOLDEN_WORK_FRAME).unwrap();
    let tx = capture.concatenated_tx(0);
    assert!(
        tx.windows(golden.len()).any(|w| w == golden),
        "golden work frame must occur in the device-0 TX stream"
    );
}

#[test]
fn late_tuning_capture_matches_documented_nonce_corpus() {
    let capture = open_or_skip!("m64-uart-late-tuning-20260820T165606Z.bin");
    let responses = capture.decoded_responses();
    let frames = responses.get(&0).expect("device 0 replies");
    let nonces: Vec<_> = frames
        .iter()
        .filter_map(Response::as_nonce_result)
        .collect();
    // Documented: 413 nonce-result frames, of which 8 are diagnostic (four
    // duplicate pairs for work IDs 0xc7, 0xe0, 0xf9, 0xd2).
    assert_eq!(nonces.len(), 413);
    let diagnostic: Vec<_> = nonces.iter().filter(|n| n.is_diagnostic()).collect();
    assert_eq!(diagnostic.len(), 8);
    assert!(
        diagnostic
            .iter()
            .all(|n| n.nonce == 0x0d64_dc59 && n.version_word == 0x0400)
    );
    let mut diag_ids: Vec<u8> = diagnostic.iter().map(|n| n.work_id).collect();
    diag_ids.sort_unstable();
    assert_eq!(diag_ids, [0xc7, 0xc7, 0xd2, 0xd2, 0xe0, 0xe0, 0xf9, 0xf9]);

    // The documented diagnostic frame itself appears in the decoded set.
    let golden = hex::decode(GOLDEN_DIAGNOSTIC_NONCE_FRAME).unwrap();
    let golden_parsed = Response::parse(&golden).unwrap();
    assert!(frames.contains(&golden_parsed));

    // Its work ID is in the diagnostic range, exercising the boundary one
    // more way on real data.
    let result = golden_parsed.as_nonce_result().unwrap();
    assert!(is_diagnostic_work_id(result.work_id));
}
