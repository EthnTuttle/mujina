//! BT1980 ASIC protocol codec for the WhatsMiner M64.
//!
//! This module is a **pure-data protocol foundation**: frame encode/decode,
//! CRC-8, the 3-bit byte cipher, work-body layout, nonce-result decoding and
//! a bounded streaming response decoder. It contains no file, socket, serial,
//! I2C, ioctl, GPIO, sysfs or TEE access, no daemon wiring and no hardware
//! state machine. It exists so a later driver can be built without activating
//! hardware first.
//!
//! # Evidence chain
//!
//! All encodings are backed by retained captures of the stock `btminer`
//! (`20250611.11.REL`) on an M64 VL20:
//!
//! - `m64-uart-init-20260818T223036Z.bin` — discovery and early init
//!   TX/RX across all four slots.
//! - `m64-uart-init-20260818T212620Z.bin` — logical and physical TX pairs.
//! - `m64-uart-baseline-20260820T162328Z.bin` — steady-state work/nonces.
//! - `m64-uart-late-tuning-20260820T165606Z.bin` — 413 nonce results,
//!   including the documented diagnostic result corpus.
//!
//! Field semantics follow `spec/06-bt1980-driver.md` and
//! `research-log/M64-BT1980-communications.md` in the M64 research tree, and
//! were extracted with the independent Python tools
//! `tools/decode_m64_uart_capture.py`, `tools/analyze_m64_bt1980_capture.py`
//! and `tools/analyze_m64_bt1980_rx.py`.
//!
//! The primitives cross-check with the independent reimplementation
//! `skot/M64-cb-tools` (commit `f1d34e1`, GPL-3.0, license-compatible with
//! this project). Note its own documented caveat: it was validated on a
//! controller-only bench — the kernel accepted its UART TX ioctl at
//! 12 Mbaud, but no ASIC replied, because no hashboards were attached. Its
//! capture-derived golden vectors match the vectors in this module exactly.
//!
//! # Known gaps (intentionally not implemented)
//!
//! Register payload meanings for `0x000`/`0x001`, `0x018`/`0x019`,
//! `0x050`/`0x051`, `0x070`, `0x220`, the `0x240` block, `0x500` and the
//! 13/21-25-byte core-buffer-test payload structure are still open in the
//! research tree. PLL (`0x030`/`0x031`, `0x200`/`0x201`), baud
//! (`0x010`/`0x014`), per-core (`0x040`) and version-roll (`0x090`) payload
//! encoders are decompilation-established but are deliberately deferred
//! pending review, so this module cannot be used to (re)program clocks by
//! accident. Operation values other than the observed write form `0x4` and
//! read form `0x0` are not named here.

pub mod cipher;
pub mod crc;
mod error;
pub mod frame;
pub mod response;
pub mod stream;
pub mod work;

#[cfg(test)]
mod reference_tests;

pub use cipher::CipherShift;
pub use error::Error;
pub use frame::{ChipAddress, Command, FrameLayout, Operation, RegisterAddress};
pub use response::{NonceResult, Response};
pub use stream::ResponseDecoder;
pub use work::{WorkBody, WorkCheck};
