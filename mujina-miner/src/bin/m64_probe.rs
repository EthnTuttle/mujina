//! Passive WhatsMiner M64 controller discovery probe.
//!
//! `mujina-m64-probe inventory` emits a typed, read-only JSON report
//! of what a stock M64 (CB6 / Allwinner H616) controller says about
//! itself. The probe never opens a UART, I2C, TEE, watchdog or block
//! device, never writes, and never starts the mining daemon. Running
//! it with no subcommand prints help rather than probing.
//!
//! The probe requires Linux: its safety guarantees rest on
//! descriptor-pinned `O_PATH` traversal, which has no equivalent
//! weaker fallback. On other platforms `inventory` fails closed with
//! an error instead; `--help` still works.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Arg, Command, value_parser};

fn main() -> ExitCode {
    let command = Command::new("mujina-m64-probe")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Passive, read-only WhatsMiner M64 controller discovery (no device access)")
        .arg(
            Arg::new("root")
                .long("root")
                .global(true)
                .default_value("/")
                .value_parser(value_parser!(PathBuf))
                .help("Filesystem root to probe (offline snapshots and test fixtures)"),
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("inventory").about("Emit the passive controller inventory as JSON"),
        );

    let matches = command.get_matches();
    match matches.subcommand() {
        Some(("inventory", _)) => {}
        _ => unreachable!("clap enforces the finite subcommand set"),
    }

    let root = matches
        .get_one::<PathBuf>("root")
        .expect("root has a default value")
        .clone();
    inventory(&root)
}

/// Runs the passive inventory. Linux only: the read layer pins every
/// path component with `openat(O_PATH)` descriptors and re-opens
/// verified regular files through `/proc/self/fd`, so no open can
/// reach a device node and no path re-resolution can be redirected.
#[cfg(target_os = "linux")]
fn inventory(root: &std::path::Path) -> ExitCode {
    use mujina_miner::board::m64;

    match std::fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            eprintln!("error: probe root {root:?} is not a directory");
            return ExitCode::from(1);
        }
        Err(error) => {
            eprintln!("error: cannot access probe root {root:?}: {error}");
            return ExitCode::from(1);
        }
    }

    let report = m64::probe(root);
    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: serializing the probe report: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Off Linux there is no safe traversal available; fail closed
/// rather than fall back to weaker path-based reads.
#[cfg(not(target_os = "linux"))]
fn inventory(_root: &std::path::Path) -> ExitCode {
    eprintln!("error: the passive M64 probe requires Linux (O_PATH descriptor traversal)");
    ExitCode::from(1)
}
