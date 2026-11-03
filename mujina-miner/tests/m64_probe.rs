//! `mujina-m64-probe` binary contract tests against filesystem
//! fixtures; no hardware access.
//!
//! These tests pin the CLI contract the host-side SSH helper relies
//! on: the finite `inventory` subcommand emits JSON, `--help` works,
//! and running with no arguments never enters the probe.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const PROBE: &str = env!("CARGO_BIN_EXE_mujina-m64-probe");

/// Verbatim stock `/etc/config/btminer.m64.vl20`.
const STOCK_BTMINER_M64_VL20: &str = "\
config btminer 'default'
\toption miner_type 'M64VL20'
\toption chip_id '0x1980'
\toption cool_mode '3'
\toption baud_rate    '6000000'
    \toption detect_extend    '12000000'
\toption board_num\t'4'
\toption slot_link    \"0:1 2:3\"
\toption chip_num\t    '96'
\toption chip_column_num '3'
\toption cool_temp     '30'
";

/// Verbatim stock `/etc/config/btminer.common` (factory Sorting).
const STOCK_BTMINER_SORTING: &str = "\
config btminer 'default'
\toption miner_type 'Sorting'
\toption chip_id '0x1990'
\toption baud_rate\t'12000000'
\toption board_num\t'1'
\toption chip_num\t\t'1'
\toption chip_column_num '1'
\toption cool_temp '60'
";

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "mujina-m64-probe-bin-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn put(&self, device_path: &str, content: &str) -> PathBuf {
        let path = self.0.join(device_path.trim_start_matches('/'));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    /// Wires the stock `/etc -> /data/etc` overlay plus the selected
    /// profile symlink.
    fn select_profile(&self, selected: &str, file: &str, content: &str) {
        let config = self.put(&format!("/data/etc/config/{file}"), content);
        let etc = self.0.join("etc");
        if etc.symlink_metadata().is_err() {
            std::os::unix::fs::symlink("/data/etc", etc).unwrap();
        }
        std::os::unix::fs::symlink(file, config.parent().unwrap().join(selected)).unwrap();
    }

    fn put_stock_h616_controller(&self) {
        self.put(
            "/proc/cpuinfo",
            "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n\
             Hardware\t: sun50iw9\n",
        );
        self.put("/proc/cmdline", "console=ttyS0,115200 isolcpus=1,2,3");
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(PROBE)
            .arg("inventory")
            .arg("--root")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn report(&self) -> Value {
        let output = self.run(&[]);
        assert!(
            output.status.success(),
            "probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("stdout is one JSON document")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn inventory_emits_typed_stock_m64_vl20_report() {
    let fixture = Fixture::new("vl20");
    fixture.put_stock_h616_controller();
    fixture.select_profile("btminer", "btminer.m64.vl20", STOCK_BTMINER_M64_VL20);
    fixture.put("/tmp/eeprom/miner_type", "M64VL20\n");
    fixture.put("/proc/3570/comm", "btminer\n");

    let report = fixture.report();
    assert_eq!(report["schema"], "mujina-m64-probe/1");
    assert_eq!(report["controller"]["soc"]["family"], "h616");
    assert_eq!(report["controller"]["cpu_cores"], 4);
    assert_eq!(report["stock_config"]["btminer"]["miner_type"], "M64VL20");
    assert_eq!(report["stock_config"]["btminer"]["chip_id"], "bt1980");
    assert_eq!(
        report["stock_config"]["board_identity"]["miner_type"],
        "M64VL20"
    );

    // The established chain topology, in JSON form.
    let slots = report["chain_topology"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 4);
    assert_eq!(slots[0]["uart"], "/dev/ttyS1");
    assert_eq!(slots[1]["uart"], "/dev/ttyS4");
    assert_eq!(slots[2]["uart"], "/dev/ttyS2");
    assert_eq!(slots[3]["uart"], "/dev/ttyS3");
    assert_eq!(slots[3]["physical_board"], 1);
    assert_eq!(report["chain_topology"]["physical_boards"], 2);

    // Capability statuses distinguish configured from implemented.
    assert_eq!(
        report["capabilities"]["passive_config_probe"],
        "implemented"
    );
    assert!(
        report["capabilities"]["uart_chain_discovery"]["not_implemented"]["reason"]
            .as_str()
            .unwrap()
            .contains("never opens device nodes")
    );

    // The stock miner is observed, not owned.
    assert_eq!(
        report["stock_processes"]["hardware_owners"][0],
        "btminer (PID 3570)"
    );
}

#[test]
fn inventory_distinguishes_generic_fallback_from_attached_hardware() {
    let fixture = Fixture::new("sorting");
    fixture.put_stock_h616_controller();
    fixture.select_profile("btminer", "btminer.common", STOCK_BTMINER_SORTING);
    fixture.put("/tmp/eeprom/miner_type", "M64VL20\n");

    let report = fixture.report();
    assert_eq!(
        report["stock_config"]["btminer"]["is_generic_fallback"],
        true
    );
    assert_eq!(report["stock_config"]["btminer"]["chip_id"], "bt1990");
    assert_eq!(report["chain_topology"]["source"], "compiled_default");
    // The board's self-reported identity disagrees with the fallback
    // profile, and the notes say so.
    assert_eq!(
        report["stock_config"]["board_identity"]["miner_type"],
        "M64VL20"
    );
    let notes = report["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|note| note.as_str().unwrap().contains("generic factory fallback"))
    );
    assert!(notes.iter().any(|note| {
        note.as_str()
            .unwrap()
            .contains("differs from the active profile")
    }));
}

#[test]
fn missing_root_fails_with_an_error_and_no_json() {
    let output = Command::new(PROBE)
        .arg("inventory")
        .arg("--root")
        .arg("/nonexistent-mujina-m64-probe-root")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(serde_json::from_slice::<Value>(&output.stdout).is_err());
    assert!(String::from_utf8_lossy(&output.stderr).contains("probe root"));
}

#[test]
fn no_arguments_shows_help_instead_of_probing() {
    let output = Command::new(PROBE).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    // clap's arg_required_else_help error prints help on stderr.
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("inventory"));
    assert!(serde_json::from_slice::<Value>(&output.stdout).is_err());
}

#[test]
fn help_documenting_the_finite_command_works() {
    let output = Command::new(PROBE).arg("--help").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("inventory"));
    assert!(text.contains("--root"));
}

#[test]
fn unknown_subcommands_are_rejected_without_probing() {
    let output = Command::new(PROBE)
        .arg("discover-hardware")
        .arg("--root")
        .arg("/")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(serde_json::from_slice::<Value>(&output.stdout).is_err());
}
