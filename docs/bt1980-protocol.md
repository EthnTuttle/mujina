# BT1980 protocol codec (`asic::bt1980`)

Pure-data protocol foundation for the WhatsMiner M64's BT1980 ASIC chains.
This module contains **no I/O, no hardware access, no daemon wiring** — no
files, sockets, serial ports, ioctls, sysfs GPIO or TEE calls. It exists so
a later chain driver can be written and tested offline first.

## Scope and API

| Item | API | Evidence status |
| --- | --- | --- |
| CRC-8 (poly `0x31`, init `0xff`, MSB-first) | `crc::crc8`, `crc::crc8_is_valid` | Established (all captures + independent implementations) |
| Byte cipher (TX rotate right / RX rotate left) | `cipher::CipherShift` (`DISCOVERY` = 0, `NORMAL` = 3) | Established; bound to physical wire bytes (init-212620Z records 24280/24281: `0fff100002e7` on the wire as `e1ff020040fc`) |
| Aligned TX header + legacy packed startup header | `frame::Command::{encode, encode_packed, decode*}`, `FrameLayout` | Established (both forms captured) |
| Address/register/length validation | `frame::{ChipAddress, RegisterAddress, Operation}` (12-bit newtypes; read's byte 4 is the *expected reply length*, not a payload) | Established; operation naming beyond `0x0`/`0x4` open |
| RX header/CRC parsing | `response::Response::parse` | Established (all retained RX frames validate) |
| Nonce result (wire byte `0x0c`, 7-byte payload: nonce BE32, version word BE16, work ID; `version_bits = word << 13`) | `response::Response::as_nonce_result`, `NonceResult` | Established (bound to work IDs in baseline/late-tuning captures) |
| Normal vs diagnostic work IDs (`0x00..=0xbf` vs `0xc0..=0xff`) | `response::is_diagnostic_work_id` | Established |
| Streaming RX decode (bounded buffer, drop accounting, CRC resync) | `stream::ResponseDecoder` | Mirrors stock 4096-byte ring semantics and both reference tools |
| 136-byte work body (16 version candidates, wire order, big-endian; reversed merkle/prevhash/nBits/nTime per the flattened identities) | `work::WorkBody::{encode, decode}` | Established (static encoder tracing + capture) |
| 147-byte broadcast work frame (`0x820`, payload `0x8d`, 24-bit work check, work ID, `0xaa` marker) | `work::{build_work_frame, parse_work_frame}` | Established (capture `0fff82048d…` frames) |
| Per-chip nonce partition `0x800` (`floor(i*65536/count)`, BE) | `work::nonce_partition` | Established (captured anchors 0x0000/0x02aa/0x0555/0x8000) |
| Phase distribution `0x251`/`0x253` arithmetic | `work::phase_offset` | Arithmetic Established; physical unit Unknown |
| Core-selector `0x804` stable prefix, `0x8ac` latch | `work::core_selector_payload`, register consts | Prefix Established (trailing 6 bytes are stock stack residue; we zero them) |

## Evidence and provenance

Golden vectors are quoted from retained stock-firmware captures in the M64
research tree (`artifacts/captures`), decoded with the independent Python
tools (`tools/decode_m64_uart_capture.py`,
`tools/analyze_m64_bt1980_{capture,rx,init}.py`):

- `m64-uart-init-20260818T223036Z.bin` — discovery replies
  (`000000010067` status for identifier 0, record 11110;
  `00000002198031` ASIC ID, record 12185), legacy packed startup frames
  (`fff0000401aa0c`, record 10), 96-chip init response sets.
- `m64-uart-init-20260818T212620Z.bin` — logical/physical TX pair binding
  the cipher direction (records 24280/24281).
- `m64-uart-baseline-20260820T162328Z.bin` — first work frame (record 3155;
  decodes to `nBits 0x1702353d`, `nTime 2026-08-20T16:23:01Z`, candidate
  versions `0x3e..0x20` descending), nonce partition writes (records
  3056-3058, 3104), phase distribution (records 3160, 3256), engine setup
  (record 3152), 136 correlatable nonce results.
- `m64-uart-late-tuning-20260820T165606Z.bin` — diagnostic nonce
  `00050c070d64dc590400c78e` (record 13221; documented nonce
  `0x0d64dc59`, version word `0x0400`, identifier 5), normal nonce
  `00160c073b279de7a00037b6` (record 664), diagnostic work submission
  with tag `0x80fb44` (record 2248), 413 nonce-result frames (8 diagnostic
  as four duplicate pairs: work IDs `c7 d2 e0 f9`).

Cross-check: `skot/M64-cb-tools` at commit
`f1d34e1ca021148ac07394223aa613fb87485cf6` (GPL-3.0 — same license family
as this repository, so the cross-check of vectors and algorithm choices is
license-compatible) implements `crc8`, rotation, command building, response
parsing and a streaming collector independently. Its pinned VALIDATION.md
reports **controller-only** bench success: the kernel accepted the UART TX
ioctl at 12 Mbaud, but with no hashboards attached **no ASIC replies were
tested**. Its capture-derived golden vectors (read frame `00000002198031`
reply pair, `0fff100002e7` read command) match this module byte for byte.
We deliberately did not copy its `pub(crate)` streaming type or its UART
ioctls into this crate; the adapter here is re-typed (newtypes, thiserror)
and stays pure.

## Deliberately not implemented

PLL programming (`0x030`/`0x031`, `0x200`/`0x201`), baud transition
(`0x010`/`0x014`), per-core select (`0x040`), version-roll enable
(`0x090`), and the open-meaning registers (`0x000`/`0x001`, `0x018`/`0x019`,
`0x050`/`0x051`, `0x070`, `0x220`, `0x240` block, `0x500`, core-buffer-test
payload semantics). Some of these have Established decompiled formulas, but
they are write-only side effects towards live hardware and are deferred to
a reviewed driver milestone rather than guessed at in this codec. Unknown
inputs produce errors (never silently guessed values).

## Work-check (OP-TEE command `0x221`) stance

The 24-bit work check is an **explicit required input** (`WorkCheck`). Live
A/B tests proved the tag is not enforced by the BT1980 on the tested
M64 VL20 (valid, one-bit-flipped and zero tags all returned nonce results).
That is an empirical property of one tested unit, **not** a claim that TEE
boot is optional or that tags may be ignored generally. Callers without a
tag source may pass `WorkCheck::ZERO` — matching one of the tested
non-enforced inputs — at their own risk and validation burden.

## Testing

- Unit tests live beside each codec module; `reference_tests.rs` holds the
  capture-anchored golden vectors above.
- `mujina-miner/tests/bt1980_capture_replay.rs` replays the retained
  captures through `ResponseDecoder` when `MUJINA_M64_CAPTURE_DIR` points
  at the research `artifacts/captures` directory (read-only; skips cleanly
  otherwise). Current replay assertions: 96-chip discovery on all four
  slots, 136 baseline nonce results, 413 late-tuning nonce results with the
  documented diagnostic octet, and the golden work frame present byte-for-
  byte on the device-0 TX stream.
