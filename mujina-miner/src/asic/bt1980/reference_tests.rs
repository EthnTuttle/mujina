//! Golden tests bound to independent capture evidence.
//!
//! Every vector here is quoted from a retained stock-firmware capture and
//! decoded by an independent implementation (the Python tools in the M64
//! research tree, or `skot/M64-cb-tools@f1d34e1`). Round-trip self-consistency
//! is *not* the primary assertion anywhere in this file; each test binds
//! encoder output or decoder fields to recorded bytes.
//!
//! Provenance key: captures below live in the M64 research `artifacts`
//! directory. The full-capture replay that would scale these checks to all
//! retained frames lives in `mujina-miner/tests/bt1980_capture_replay.rs`.

use super::cipher::CipherShift;
use super::crc::crc8;
use super::frame::{ChipAddress, Command, FrameLayout, Operation, RegisterAddress};
use super::response::{Response, is_diagnostic_work_id};
use super::work::{self, CHIPS_PER_CHAIN, ENGINE_SETUP_PAYLOAD, WorkCheck};

fn hex_bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

fn command_from_hex(hex: &str) -> Command {
    Command::decode_aligned(&hex_bytes(hex)).unwrap()
}

/// First work submission on slot 0 of
/// `m64-uart-baseline-20260820T162328Z.bin`, record 3155 (shift 3, ~177.4 s
/// into the capture). Its `nTime` decodes to 2026-08-20T16:23:01Z, inside
/// the capture window — an independent sanity anchor, since the capture was
/// recorded starting 16:23:28Z and stock sets nTime from pool work.
const GOLDEN_WORK_FRAME: &str = "0fff82048d0000003e0000003c0000003a00000038000000360000003400000032000000300000002e0000002c0000002a0000002800000026000000240000002200000020dc762daa1c0ac5d7d0c6b75b1c1bf251ec990a1eea9a6139471850c6000000000000000094240100635e46c7b5195ec779ac6feade179e1a1b82b9b93d350217e529876a2a5bebd800000000aa64";

#[test]
fn golden_work_frame_parses_to_independent_fields() {
    let parsed = work::parse_work_frame(&hex_bytes(GOLDEN_WORK_FRAME)).unwrap();

    // Candidate versions, wire order as captured: 0x3e down to 0x20 by 2.
    let expected: [u32; 16] = [
        62, 60, 58, 56, 54, 52, 50, 48, 46, 44, 42, 40, 38, 36, 34, 32,
    ];
    assert_eq!(parsed.body.candidates, expected);
    assert_eq!(
        parsed.body.merkle_root,
        hex_bytes("c650184739619aea1e0a99ec51f21b1c5bb7c6d0d7c50a1caa2d76dcd8eb5b2a").as_slice()
    );
    assert_eq!(
        parsed.body.previous_hash,
        hex_bytes("b9b9821b1a9e17deea6fac79c75e19b5c7465e63000124940000000000000000").as_slice()
    );
    assert_eq!(parsed.body.n_bits, 0x1702_353d);
    assert_eq!(parsed.body.n_time, 1_787_242_981);

    // This first frame carries a zero work check (tag generation had not
    // yet produced a nonzero value); the marker and work ID are transport.
    assert_eq!(parsed.work_check, WorkCheck::ZERO);
    assert_eq!(parsed.work_id, 0x00);
}

#[test]
fn golden_work_frame_reencodes_byte_exact() {
    let parsed = work::parse_work_frame(&hex_bytes(GOLDEN_WORK_FRAME)).unwrap();
    let rebuilt = work::build_work_frame(&parsed.body, parsed.work_check, parsed.work_id);
    assert_eq!(rebuilt, hex_bytes(GOLDEN_WORK_FRAME));
    assert_eq!(rebuilt.len(), work::WORK_FRAME_LEN);
}

/// A captured diagnostic/self-test submission:
/// `m64-uart-late-tuning-20260820T165606Z.bin`, record 2248, work ID
/// `0xc0`, carrying the constant diagnostic work check `0x80fb44`.
/// Diagnostic bodies are per-ID material (all 64 diagnostic IDs carried
/// distinct bodies in the long capture), so only framing-level fields are
/// asserted here.
const GOLDEN_DIAGNOSTIC_WORK: &str = "0fff82048d0000003c0000003a00000038000000360000003400000032000000300000002e0000002c0000002a000000280000002000000026000000240000002200000020ab90bdd55a0a0d20a729899a28ce79499ed77aedab9f16ea0d8dfe7e0000000000000000c32e0000766176296b54d41541ddd917b0d3b6213bcf10a2ddfe0f1733c2b45f25a3241e80fb44c0aa62";

#[test]
fn golden_diagnostic_work_frame_shape() {
    let parsed = work::parse_work_frame(&hex_bytes(GOLDEN_DIAGNOSTIC_WORK)).unwrap();
    assert!(is_diagnostic_work_id(parsed.work_id));
    assert_eq!(parsed.work_id, 0xc0);
    assert_eq!(parsed.work_check, work::DIAGNOSTIC_WORK_CHECK);
    // The codec reproduces the capture exactly for diagnostic input too.
    assert_eq!(
        work::build_work_frame(&parsed.body, parsed.work_check, parsed.work_id),
        hex_bytes(GOLDEN_DIAGNOSTIC_WORK)
    );
}

/// Diagnostic nonce result: `m64-uart-late-tuning-20260820T165606Z.bin`,
/// record 13221. The late-tuning corpus documents nonce `0x0d64dc59`,
/// version word `0x0400`, identifier 5 for all eight diagnostic results.
#[test]
fn golden_diagnostic_nonce_result() {
    let response = Response::parse(&hex_bytes("00050c070d64dc590400c78e")).unwrap();
    let result = response.as_nonce_result().unwrap();
    assert_eq!(result.identifier.value(), 5);
    assert_eq!(result.nonce, 0x0d64_dc59);
    assert_eq!(result.version_word, 0x0400);
    assert_eq!(result.version_bits, 0x0400u32 << 13); // 0x0080_0000
    assert_eq!(result.work_id, 0xc7);
    assert!(result.is_diagnostic());
}

/// Normal (production) nonce result: same capture, record 664.
#[test]
fn golden_normal_nonce_result() {
    let response = Response::parse(&hex_bytes("00160c073b279de7a00037b6")).unwrap();
    let result = response.as_nonce_result().unwrap();
    assert_eq!(result.identifier.value(), 22);
    assert_eq!(result.nonce, 0x3b27_9de7);
    assert_eq!(result.version_word, 0xa000);
    assert_eq!(result.version_bits, 0x1400_0000);
    assert_eq!(result.work_id, 0x37);
    assert!(!result.is_diagnostic());
}

/// Type-2 periodic read/status reply: same capture, record 205. The
/// payload semantics are still unmapped in the research tree, so only the
/// framing fields are checked.
#[test]
fn golden_status_frame() {
    let response = Response::parse(&hex_bytes("00260804047d00bef9")).unwrap();
    assert_eq!(response.identifier().value(), 0x26);
    assert_eq!(response.response_type(), 2);
    assert_eq!(response.payload(), &[0x04, 0x7d, 0x00, 0xbe]);
    assert_eq!(response.as_asic_id(), None);
}

/// Legacy packed startup frame: `m64-uart-init-20260818T223036Z.bin`,
/// records 10/13/16/19 repeat it on slot 0.
#[test]
fn golden_legacy_packed_frame() {
    let bytes = hex_bytes("fff0000401aa0c");
    let command = Command::decode_packed(&bytes).unwrap();
    assert_eq!(command.address(), ChipAddress::BROADCAST);
    assert_eq!(command.register().value(), 0x000);
    assert_eq!(command.operation(), Operation::WRITE);
    assert_eq!(command.declared_length(), 0x01);
    assert_eq!(command.payload(), &[0xaa]);

    let (auto, layout) = Command::decode(&bytes).unwrap();
    assert_eq!(layout, FrameLayout::LegacyPacked);
    assert_eq!(auto, command);

    let rebuilt = Command::write(
        ChipAddress::BROADCAST,
        RegisterAddress::new(0).unwrap(),
        &[0xaa],
    )
    .unwrap()
    .encode_packed();
    assert_eq!(rebuilt, bytes);
}

/// Per-chip nonce partitions through register `0x800`, records 3056-3058
/// and 3104 of `m64-uart-baseline-20260820T162328Z.bin`.
#[test]
fn golden_nonce_partition_writes() {
    let cases: [(u16, &str); 4] = [
        (0, "0000800402000051"),
        (1, "000180040202aaf8"),
        (2, "0002800402055503"),
        (48, "00308004028000cc"),
    ];
    for (chip, golden) in cases {
        let value = work::nonce_partition(chip, CHIPS_PER_CHAIN).unwrap();
        let frame = Command::write(
            ChipAddress::new(chip).unwrap(),
            RegisterAddress::new(work::NONCE_PARTITION_REGISTER).unwrap(),
            &value.to_be_bytes(),
        )
        .unwrap()
        .encode();
        assert_eq!(frame, hex_bytes(golden), "chip {chip}");
        // The golden also decodes back to the same register and value.
        let decoded = command_from_hex(golden);
        assert_eq!(decoded.register().value(), work::NONCE_PARTITION_REGISTER);
        assert_eq!(
            u16::from_be_bytes(decoded.payload().try_into().unwrap()),
            value
        );
    }

    // Documented anchors: chip 1 -> 0x02aa, chip 2 -> 0x0555, chip 48 -> 0x8000.
    assert_eq!(work::nonce_partition(1, 96), Some(0x02aa));
    assert_eq!(work::nonce_partition(2, 96), Some(0x0555));
    assert_eq!(work::nonce_partition(48, 96), Some(0x8000));
}

/// Phase-distribution registers `0x251` / `0x253`, records 3160 and 3256
/// of the baseline capture (enabled `0x250` path, parameter 1).
#[test]
fn golden_phase_distribution() {
    let chip0 = work::phase_offset(0, CHIPS_PER_CHAIN, 1000).unwrap();
    assert_eq!(chip0, 0x03b6);
    let frame = Command::write(
        ChipAddress::new(0).unwrap(),
        RegisterAddress::new(0x251).unwrap(),
        &chip0.to_be_bytes(),
    )
    .unwrap()
    .encode();
    assert_eq!(frame, hex_bytes("000025140203b6da"));

    // Terminal write: total-1 plus the latch marker.
    let terminal = Command::write(
        ChipAddress::BROADCAST,
        RegisterAddress::new(0x253).unwrap(),
        &[0x03, 0xe7, 0xaa],
    )
    .unwrap()
    .encode();
    assert_eq!(terminal, hex_bytes("0fff25340303e7aa0c"));
    assert_eq!(1000 - 1, 0x03e7);
}

/// Mining-engine setup: broadcast `0x802` with two zero bytes (record
/// 3152), the stable `0x804` selector prefix (record 1906) and the `0x8ac`
/// latch (record 1907).
#[test]
fn golden_mining_engine_setup() {
    let setup = Command::write(
        ChipAddress::BROADCAST,
        RegisterAddress::new(work::ENGINE_SETUP_REGISTER).unwrap(),
        &ENGINE_SETUP_PAYLOAD,
    )
    .unwrap()
    .encode();
    assert_eq!(setup, hex_bytes("0fff802402000069"));

    // Captured 0x804, record 1906: the first ten bytes match the stable
    // stock prefix; the trailing six are stack residue (`00003d153d15`
    // here) that an independent driver must zero instead.
    let captured = command_from_hex("0fff80441000000017002e0045005c00003d153d157c");
    let ours = work::core_selector_payload();
    assert_eq!(captured.payload().len(), 16);
    assert_eq!(captured.payload()[..10], ours[..10]);
    assert_eq!(&ours[10..], &[0u8; 6]);
    assert!(captured.payload()[10..] != ours[10..]);

    let latch = Command::write(
        ChipAddress::BROADCAST,
        RegisterAddress::new(work::CORE_SELECTOR_LATCH_REGISTER).unwrap(),
        &[0xaa],
    )
    .unwrap()
    .encode();
    assert_eq!(latch, hex_bytes("0fff8ac401aa80"));
}

/// The golden aligned broadcast read at both cipher stages binds the
/// rotation to the physical wire: logical bytes of init-capture record
/// 24280, physical bytes of record 24281 (init-20260818T212620Z).
#[test]
fn golden_cipher_transition_frames_are_byte_exact() {
    let logical = hex_bytes("0fff100002e7");
    let physical = hex_bytes("e1ff020040fc");
    assert_eq!(CipherShift::NORMAL.encode_tx(&logical), physical);
    assert_eq!(CipherShift::DISCOVERY.encode_tx(&logical), logical);
}

/// Cross-check against the independently pinned implementation: its CRC is
/// validated over golden frames plus vectors, and both replies below are
/// its own test vectors too (`skot/M64-cb-tools@f1d34e1`,
/// `src/protocol.rs::tests::captured_chip_id_and_corruption`).
#[test]
fn golden_vectors_match_independent_pinned_implementation() {
    // Their builder input is (chip 0xfff, register 0x100, length 2,
    // shift 3) and produces the same physical bytes.
    let command = Command::read(
        ChipAddress::BROADCAST,
        RegisterAddress::new(0x100).unwrap(),
        2,
    );
    let physical = CipherShift::NORMAL.encode_tx(&command.encode());
    assert_eq!(physical, hex_bytes("e1ff020040fc"));

    // Their replies: identifier 0 status, identifier 0 chip ID 0x1980.
    let status = Response::parse(&hex_bytes("000000010067")).unwrap();
    assert_eq!(status.payload(), &[0x00]);
    let chip_id = Response::parse(&hex_bytes("00000002198031")).unwrap();
    assert_eq!(chip_id.as_asic_id(), Some(work::ASIC_ID));
}

#[test]
fn work_frame_crc_and_structure_are_capture_derived() {
    // The golden frame's internal consistency is *recorded*, not assumed:
    // its CRC matches the independently parametrized algorithm and the
    // body satisfies both flattened identities from the spec.
    let frame = hex_bytes(GOLDEN_WORK_FRAME);
    assert_eq!(crc8(&frame[..146]), 0x64);

    let body = &frame[5..141];
    let mut concat: Vec<u8> = body[64..124].to_vec();
    concat.reverse();
    let parsed = work::parse_work_frame(&frame).unwrap();
    assert_eq!(&concat[..32], &parsed.body.previous_hash);
    assert_eq!(&concat[32..], &parsed.body.merkle_root[..28]);
}
