//! Passive discovery for the WhatsMiner M64 (CB6 / Allwinner H616)
//! controller.
//!
//! This module produces a typed, read-only report of what a stock M64
//! controller says about itself: controller identity, the selected
//! stock configuration, the configured chain topology, device-node
//! presence, and a passive runtime inventory. It deliberately keeps
//! three claims apart that are easy to confuse:
//!
//! 1. **Supported controller** — model knowledge compiled into Mujina
//!    (the M64 VL20 slot/UART/reset mapping).
//! 2. **Configured profile** — what the stock UCI/INI files select.
//!    The factory `*.common` fallback describes a one-chip BT1990
//!    Sorting rig and says nothing about attached hardware; equally,
//!    a selected `m64.vl20` profile does not prove hashboards are
//!    attached.
//! 3. **Observed facts** — what read-only `/proc`, tmpfs and sysfs
//!    interfaces report right now (EEPROM-derived board identity,
//!    thermal zones, stock daemon processes).
//!
//! The probe never opens a UART, I2C, TEE, watchdog or block device,
//! never writes, never changes GPIO/baud/power state, and never runs
//! vendor helper programs. It claims no hardware ownership.
//!
//! Attribution: the topology constants, the stock-process detection
//! and the passive sysfs inventory reuse facts validated by the
//! standalone M64-cb-tools controller-only bench run of 2026-11-03
//! (<https://github.com/skot/M64-cb-tools/tree/f1d34e1>,
//! GPL-3.0-or-later, same license as Mujina).

pub mod parse;
pub mod safefs;

pub use safefs::{FileKind, FileRecord, FileStatus};

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::tracing::prelude::*;
use parse::IniFile;
use safefs::{NodeInfo, ReadOutcome, SafeFs};

/// Schema identifier carried by every report.
pub const REPORT_SCHEMA: &str = "mujina-m64-probe/1";

/// Slot-to-UART mapping of the four logical M64 chains (Established;
/// spec `06-bt1980-driver.md`, confirmed by the M64-cb-tools run).
pub const SLOT_UARTS: [&str; 4] = ["/dev/ttyS1", "/dev/ttyS4", "/dev/ttyS2", "/dev/ttyS3"];

/// Compiled-in default `slot_link`: two physical boards, two logical
/// slots each.
pub const DEFAULT_SLOT_GROUPS: [&str; 2] = ["0:1", "2:3"];

/// Shared reset GPIO per physical board on CB6 V5.
pub const BOARD_RESET_GPIOS: [i64; 2] = [201, 202];

/// Shared reset-detect GPIO per physical board on CB6 V5.
pub const BOARD_RESET_DETECT_GPIOS: [i64; 2] = [193, 194];

/// Stock processes that own the mining hardware (the set the
/// M64-cb-tools session lock treats as owners).
const HARDWARE_OWNER_PROCESS_NAMES: [&str; 3] = ["btminer", "btminer_test", "power-aging"];

/// Further stock daemons worth observing read-only.
const OBSERVED_DAEMON_PROCESS_NAMES: [&str; 7] = [
    "system-monitor",
    "tee-supplicant",
    "api",
    "api-v2",
    "remote-daemon",
    "keyd",
    "watchdog",
];

/// `/proc`-scanning cap so a pathological fixture cannot stall the
/// probe.
const MAX_PROC_ENTRIES: usize = 1024;

/// Inventory caps for volatile sysfs classes.
const MAX_THERMAL_ZONES: usize = 64;
const MAX_HWMON_DEVICES: usize = 64;
const MAX_HWMON_TEMPS: usize = 64;

/// Model suffixes checked for profile-file presence (stat only).
const M64_MODEL_SUFFIXES: [&str; 3] = ["vl20", "vl30", "vl40"];

/// Profile-file prefixes checked for presence (stat only).
const M64_PROFILE_PREFIXES: [&str; 4] = [
    "btminer.default.m64",
    "btminer.m64",
    "powers.default.m64",
    "powers.m64",
];

/// Placeholder identity values the stock PSU driver publishes when no
/// PSU answers (validated by the M64-cb-tools run).
const PSU_IDENTITY_SENTINELS: [&str; 4] = ["", "unknow", "unknown", "(null)"];

/// The complete passive probe report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct M64ProbeReport {
    /// Schema identifier, `"mujina-m64-probe/1"`.
    pub schema: &'static str,
    pub controller: ControllerIdentity,
    pub stock_config: StockConfig,
    pub stock_processes: StockProcesses,
    pub chain_topology: ChainTopology,
    pub device_nodes: Vec<DeviceNodeStatus>,
    pub runtime_inventory: RuntimeInventory,
    pub capabilities: Capabilities,
    pub provenance: Provenance,
    /// Actionable, honest conclusions and caveats.
    pub notes: Vec<String>,
}

/// What the controller says about its own SoC and boot.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ControllerIdentity {
    pub soc: SocIdentity,
    /// Processor count from `/proc/cpuinfo`.
    pub cpu_cores: Option<u32>,
    /// `/proc/sys/kernel/osrelease`.
    pub kernel_release: Option<String>,
    /// `/proc/device-tree/model`.
    pub device_tree_model: Option<String>,
    pub cmdline: CmdlineFacts,
    /// Whether the SoC family matches the compiled-in M64 model.
    pub matches_compiled_m64_model: bool,
}

/// The SoC the controller reports.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SocIdentity {
    /// The raw `Hardware:` line of `/proc/cpuinfo`, e.g. `sun50iw9`.
    pub hardware: Option<String>,
    pub family: SocFamily,
}

/// SoC families the vendor platform scripts distinguish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SocFamily {
    /// Allwinner H616 (`sun50iw9`), the M64 control board.
    H616,
    /// Allwinner H6 (`sun50iw6`).
    H6,
    /// Other Allwinner sunxi SoCs.
    H3,
    /// Xilinx Zynq control boards.
    Zynq,
    /// Some other identified hardware string.
    Other,
    /// `/proc/cpuinfo` carried no usable hardware line.
    Unknown,
}

/// Facts parsed from the kernel command line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CmdlineFacts {
    /// The `console=` setting, e.g. `ttyS0,115200`.
    pub console: Option<String>,
    /// CPUs isolated from Linux housekeeping (`isolcpus=`).
    pub isolcpus: Vec<u32>,
    /// Control-board name appended by the SPL (`hw_name=`).
    pub hw_name: Option<String>,
    /// Control-board version (`hw_version=`).
    pub hw_version: Option<String>,
}

/// The stock configuration selected on the controller.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StockConfig {
    /// The active `/etc/config/btminer` profile.
    pub btminer: Option<BtminerProfile>,
    /// Basename of the `/etc/config/powers` symlink target.
    pub powers_symlink: Option<String>,
    /// The selected control-board platform configuration.
    pub platform: Option<PlatformConfig>,
    /// How the platform configuration was located.
    pub platform_selection: PlatformSelection,
    /// `FIRMWARE_VERSION` from `/etc/microbt_release`.
    pub firmware_version: Option<String>,
    /// Board identity written at boot by the vendor
    /// `detect-eeprom-data` helper from hash-board EEPROM/BTROM.
    pub board_identity: Option<BoardIdentity>,
    /// `/tmp/miner_type`, the stock boot-time model detection output.
    pub tmp_miner_type: Option<String>,
    /// User power settings from `/data/user_cfg`.
    pub user_power: Option<UserPower>,
    /// Per-power-bucket calibration summary from `/data/local_cfg`.
    pub calibration: Vec<CalibrationBucket>,
    /// Presence of M64 model profile files under `/etc/config`
    /// (stat only, never read).
    pub m64_profile_files: Vec<ProfileFilePresence>,
}

/// The parsed active `/etc/config/btminer` UCI profile.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BtminerProfile {
    /// Basename of the symlink target, e.g. `btminer.m64.vl20`.
    pub symlink_target: Option<String>,
    /// Whether the profile is the generic factory fallback
    /// (`*.common` / `Sorting`), which describes no specific machine.
    pub is_generic_fallback: bool,
    pub miner_type: Option<String>,
    pub chip_id: Option<ChipId>,
    /// Cooling topology derived from `cool_mode`.
    pub cooling: Option<Cooling>,
    /// `baud_rate`: the normal ASIC-side chain baud.
    pub asic_baud: Option<u32>,
    /// `detect_extend`: the baud used during chip detection.
    pub detect_baud: Option<u32>,
    /// `board_num`: the number of logical slots.
    pub board_num: Option<u32>,
    /// `chip_num`: declared chips per chain (an upper bound; the VL20
    /// driver enumerates 96 regardless of the declared 96/114/120).
    pub chip_num: Option<u32>,
    pub chip_column_num: Option<u32>,
    /// Raw `slot_link` value, e.g. `"0:1 2:3"`.
    pub slot_link: Option<String>,
    /// Parsed `slot_link` groups; each group is the set of logical
    /// slots on one physical board.
    pub slot_groups: Option<Vec<Vec<u32>>>,
}

/// ASIC identifiers used by WhatsMiner profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChipId {
    /// BT1980, `chip_id 0x1980`, the M64 chain ASIC.
    Bt1980,
    /// BT1990, `chip_id 0x1990`, the generic fallback profile's ASIC.
    Bt1990,
    /// Any other chip id.
    Other(u32),
}

impl From<u32> for ChipId {
    fn from(value: u32) -> Self {
        match value {
            0x1980 => ChipId::Bt1980,
            0x1990 => ChipId::Bt1990,
            other => ChipId::Other(other),
        }
    }
}

/// Cooling topology derived from `cool_mode` (spec `03-configuration`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cooling {
    /// `cool_mode 0`: fan cooled.
    Fan,
    /// `cool_mode 1`: fan machine (alternate fan control).
    FanMachine,
    /// `cool_mode 2`: liquid cooled.
    Liquid,
    /// `cool_mode 3`: water cooled (the captured M64 VL20).
    Water,
    /// `cool_mode 4`: liquid-cooled variant.
    LiquidVariant,
}

/// The selected control-board platform configuration
/// (`/tmp/platform.ini` or `/etc/config/platform/*`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlatformConfig {
    pub platform: Option<String>,
    /// Control-board name, e.g. `CB6`.
    pub name: Option<String>,
    /// Control-board version, e.g. `5`.
    pub version: Option<i64>,
    pub control_gpios: ControlGpios,
    /// Per-logical-slot reset GPIO; `None` where the platform file
    /// says `-1` (the slot shares another slot's line).
    pub board_reset_gpios: [Option<u32>; 4],
    /// Per-logical-slot reset-detect GPIO, same convention.
    pub board_reset_detect_gpios: [Option<u32>; 4],
    /// The GPIO board section the values came from.
    pub gpio_section: String,
}

/// Control-board GPIOs from the platform `[gpio]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControlGpios {
    pub led_red: Option<i64>,
    pub led_green: Option<i64>,
    pub key_ip: Option<i64>,
    pub key_reset: Option<i64>,
    pub watchdog_feed: Option<i64>,
    pub io_power_en: Option<i64>,
}

/// How the platform configuration was located.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformSelection {
    /// `/tmp/platform.ini`, copied at boot by the stock scripts.
    TmpPlatformIni,
    /// Computed from `/proc/cpuinfo` and `hw_name`/`hw_version`
    /// command-line arguments, like `detect-platform.sh`.
    ComputedFromCmdline,
    /// The computed platform's `.unknow` fallback file.
    FallbackUnknown,
    /// No platform configuration could be located.
    NotAvailable,
}

/// Board identity from the vendor boot-time EEPROM/BTROM detection
/// (`/tmp/eeprom`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoardIdentity {
    /// Self-reported miner type, e.g. `M64VL20`.
    pub miner_type: Option<String>,
    /// Self-reported chip data string.
    pub chip_data: Option<String>,
    /// Self-reported bin version.
    pub bin_version: Option<String>,
}

/// User power settings from `/data/user_cfg` `[common]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserPower {
    /// 0 = low, 1 = normal, 2 = high, 3 = dynamic-high.
    pub power_mode: Option<u32>,
    pub hash_percent: Option<u32>,
}

/// One power-percent calibration bucket from `/data/local_cfg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalibrationBucket {
    /// The bucket (section) name, e.g. `100`.
    pub name: String,
    /// PSU output voltage setpoint, in 10 mV units.
    pub voltage_target: Option<u32>,
    /// Calibrated PLL frequency, in MHz.
    pub freq_mhz: Option<u32>,
    /// Frequency the calibration aims for, in MHz.
    pub freq_target_mhz: Option<u32>,
}

/// Presence of one M64 model profile file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileFilePresence {
    /// The `/etc/config` path checked.
    pub path: String,
    pub exists: bool,
}

/// Stock processes observed in `/proc` (read-only; no ownership is
/// claimed or taken).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StockProcesses {
    /// Observed stock daemons, as `"name (PID n)"`, sorted by PID.
    pub daemons: Vec<String>,
    /// Observed vendor processes that own the mining hardware, in the
    /// same format.
    pub hardware_owners: Vec<String>,
}

/// The configured chain topology.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChainTopology {
    /// Where the slot grouping came from.
    pub source: TopologySource,
    /// Number of physical hash boards implied by the grouping.
    pub physical_boards: u32,
    /// One entry per logical slot (0..3).
    pub slots: Vec<SlotMapping>,
    /// The profile's `baud_rate` (ASIC-side).
    pub configured_asic_baud: Option<u32>,
    /// The profile's `detect_extend` (detection baud).
    pub configured_detect_baud: Option<u32>,
    /// The profile's declared `chip_num` per chain.
    pub declared_chips_per_chain: Option<u32>,
}

/// Where the reported slot grouping came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologySource {
    /// The active profile's valid `slot_link`.
    ActiveSlotLink,
    /// The compiled-in M64 default, used when the active profile has
    /// no usable `slot_link` (for example the generic fallback).
    CompiledDefault,
}

/// One logical chain slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlotMapping {
    pub slot: u32,
    /// The UART node this slot uses.
    pub uart: &'static str,
    /// Physical hash-board index (the `slot_link` group index).
    pub physical_board: u32,
    /// Shared reset GPIO for the slot's physical board, if known.
    pub reset_gpio: Option<u32>,
    /// Shared reset-detect GPIO, if known.
    pub reset_detect_gpio: Option<u32>,
}

/// Presence and permissions of one device node, from `lstat` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceNodeStatus {
    pub path: String,
    pub role: NodeRole,
    pub exists: bool,
    pub kind: Option<FileKind>,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    /// Permission bits formatted octal, e.g. `"0660"`.
    pub mode: Option<String>,
}

/// Why the probe looks at a device node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Kernel console UART.
    ConsoleUart,
    /// A chain UART for one logical slot.
    ChainUart { slot: u32 },
    /// The PSU/inlet I2C bus (never opened).
    PsuI2cBus,
    /// The hash-board I2C bus (never opened).
    HashboardI2cBus,
    /// An OP-TEE node.
    Tee,
    /// A watchdog node.
    Watchdog,
}

/// Read-only runtime facts from volatile `/proc` and sysfs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeInventory {
    /// SoC thermal zones (`/sys/class/thermal`).
    pub soc_thermal_zones: Vec<ThermalZone>,
    /// Discovered hwmon devices (`/sys/class/hwmon`), reported by
    /// name rather than a fixed index.
    pub hwmon: Vec<HwmonDevice>,
    /// UART driver counters (`/proc/tty/driver/uart`).
    pub uart_driver: Option<UartDriverStats>,
    /// PSU identity from the stock power driver, with placeholder
    /// values rejected.
    pub psu_identity: PsuIdentity,
    /// `/sys/bitmicro/keepalive/enable`, the kernel-side miner
    /// keepalive flag.
    pub keepalive_enable: Option<String>,
}

/// One SoC thermal zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThermalZone {
    /// The zone directory name, e.g. `thermal_zone0`.
    pub zone: String,
    /// The zone type string.
    pub kind: Option<String>,
    /// The zone temperature in millidegrees Celsius.
    pub temp_milli_c: Option<i64>,
}

/// One hwmon device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HwmonDevice {
    /// The hwmon directory name, e.g. `hwmon5`.
    pub index: String,
    /// The driver-reported device name.
    pub name: Option<String>,
    pub temperatures: Vec<HwmonTemperature>,
}

/// One hwmon temperature input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HwmonTemperature {
    /// The attribute name, e.g. `temp1_input`.
    pub attribute: String,
    /// The raw value in millidegrees Celsius.
    pub temp_milli_c: Option<i64>,
}

/// UART driver counters from `/proc/tty/driver/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UartDriverStats {
    /// The file the stats came from.
    pub source: &'static str,
    pub ports: Vec<UartPortStats>,
}

/// Counters for one UART line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UartPortStats {
    /// The driver's line number.
    pub line: u32,
    /// The UART type, e.g. `16550A`.
    pub uart_type: Option<String>,
    pub tx_bytes: Option<u64>,
    pub rx_bytes: Option<u64>,
}

/// PSU identity as the stock driver reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsuIdentity {
    pub status: PsuIdentityStatus,
}

/// PSU identity status; placeholders are never reported as identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PsuIdentityStatus {
    /// The driver reports a real identity.
    Identified {
        name: Option<String>,
        model: Option<String>,
    },
    /// The driver is present but reports placeholder identity; PSU
    /// presence cannot be concluded either way.
    SentinelUnavailable,
    /// The driver's sysfs nodes do not exist.
    NodesMissing,
    /// Reading the driver's identity failed.
    Unreadable { reason: String },
}

/// What the probe (and therefore Mujina on M64) can and cannot do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    /// Reading whitelisted config/proc files into this report.
    pub passive_config_probe: CapabilityStatus,
    /// Reading volatile sysfs runtime facts into this report.
    pub passive_runtime_inventory: CapabilityStatus,
    /// Observing stock processes without claiming ownership.
    pub process_observation: CapabilityStatus,
    /// Opening chain UARTs and talking to initialized ASICs.
    pub uart_chain_discovery: CapabilityStatus,
    /// Enumerating BT1980 chips on a chain.
    pub asic_enumeration: CapabilityStatus,
    /// PSU telemetry and control (sysfs or native PMBus).
    pub psu_telemetry_and_control: CapabilityStatus,
    /// Voltage, thermal and fan control.
    pub power_thermal_fan_control: CapabilityStatus,
}

/// Status of one capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Implemented,
    /// Present in the report as configured or candidate knowledge
    /// only, with the reason it is not exercised.
    NotImplemented {
        reason: &'static str,
    },
}

/// Where every reported fact came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provenance {
    /// One record per whitelisted read attempt.
    pub files: Vec<FileRecord>,
    /// Parser notes about malformed or unexpected input.
    pub parse_warnings: Vec<String>,
    /// Paths whose `O_NOATIME` open was denied; their atime may have
    /// been updated by this probe.
    pub noatime_fallbacks: Vec<String>,
}

/// Runs the passive probe against `root` (the controller's `/` or a
/// fixture directory) and returns the typed report.
///
/// The probe is finite and synchronous: it reads a fixed whitelist of
/// ordinary files, never opens a device node, and reports missing or
/// malformed inputs honestly instead of failing.
pub fn probe(root: &Path) -> M64ProbeReport {
    debug!(root = %root.display(), "Starting passive M64 probe");
    let mut fs = SafeFs::new(root);
    let mut warnings: Vec<String> = Vec::new();

    let controller = read_controller(&mut fs);
    let stock_config = read_stock_config(&mut fs, &controller, &mut warnings);
    let stock_processes = read_stock_processes(&mut fs);
    let chain_topology = build_topology(&stock_config, &mut warnings);
    let device_nodes = stat_device_nodes(&fs);
    let runtime_inventory = read_runtime_inventory(&mut fs, &mut warnings);

    let mut notes = Vec::new();
    collect_notes(
        &mut notes,
        &controller,
        &stock_config,
        &stock_processes,
        &runtime_inventory,
    );
    debug!(
        files = fs.records().len(),
        notes = notes.len(),
        "Passive M64 probe complete"
    );
    M64ProbeReport {
        schema: REPORT_SCHEMA,
        controller,
        stock_config,
        stock_processes,
        chain_topology,
        device_nodes,
        runtime_inventory,
        capabilities: capabilities(),
        provenance: Provenance {
            files: fs.records().to_vec(),
            parse_warnings: warnings,
            noatime_fallbacks: fs.noatime_fallbacks().to_vec(),
        },
        notes,
    }
}

/// Reads controller identity facts.
fn read_controller(fs: &mut SafeFs) -> ControllerIdentity {
    let cpuinfo = read_trimmed(fs, "/proc/cpuinfo");
    let mut cpu_cores = None;
    let mut hardware = None;
    if let Some(text) = &cpuinfo {
        let mut cores = 0u32;
        for line in text.lines() {
            if line.starts_with("processor") {
                cores += 1;
            }
            // The 4.9 sunxi kernel prints `Hardware\t: sun50iw9`.
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("hardware") {
                hardware = Some(value.trim().to_owned());
            }
        }
        cpu_cores = (cores > 0).then_some(cores);
    }
    let cmdline = read_trimmed(fs, "/proc/cmdline")
        .as_deref()
        .map(parse_cmdline)
        .unwrap_or_default();
    let family = soc_family(hardware.as_deref());
    ControllerIdentity {
        soc: SocIdentity { hardware, family },
        cpu_cores,
        kernel_release: read_trimmed(fs, "/proc/sys/kernel/osrelease"),
        device_tree_model: read_trimmed(fs, "/proc/device-tree/model"),
        matches_compiled_m64_model: family == SocFamily::H616,
        cmdline,
    }
}

/// Maps the `/proc/cpuinfo` hardware string to a SoC family the way
/// `detect-platform.sh` does.
fn soc_family(hardware: Option<&str>) -> SocFamily {
    let Some(hardware) = hardware else {
        return SocFamily::Unknown;
    };
    if hardware.contains("sun50iw9") {
        SocFamily::H616
    } else if hardware.contains("sun50iw6") {
        SocFamily::H6
    } else if hardware.contains("sun") {
        SocFamily::H3
    } else if hardware.contains("Xilinx Zynq") {
        SocFamily::Zynq
    } else {
        SocFamily::Other
    }
}

/// Parses the kernel command line into the whitelisted facts.
fn parse_cmdline(text: &str) -> CmdlineFacts {
    let mut facts = CmdlineFacts::default();
    for token in text.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "console" => facts.console = Some(value.to_owned()),
            "hw_name" => facts.hw_name = Some(value.to_owned()),
            "hw_version" => facts.hw_version = Some(value.to_owned()),
            "isolcpus" => {
                facts.isolcpus = value
                    .split(',')
                    .filter_map(|cpu| cpu.parse().ok())
                    .collect();
            }
            _ => {}
        }
    }
    facts
}

/// Reads the selected stock configuration.
fn read_stock_config(
    fs: &mut SafeFs,
    controller: &ControllerIdentity,
    warnings: &mut Vec<String>,
) -> StockConfig {
    let btminer = read_btminer_profile(fs, warnings);
    let powers_symlink = fs.readlink_value("/etc/config/powers").map(|target| {
        Path::new(&target)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or(target)
    });
    let (platform, platform_selection) = read_platform(fs, controller, warnings);
    let firmware_version = read_trimmed(fs, "/etc/microbt_release")
        .map(|text| parse::parse_shell_assignments(&text))
        .and_then(|assignments| assignments.get("FIRMWARE_VERSION").cloned());
    StockConfig {
        board_identity: read_board_identity(fs),
        tmp_miner_type: read_trimmed(fs, "/tmp/miner_type"),
        user_power: read_user_power(fs, warnings),
        calibration: read_calibration(fs, warnings),
        m64_profile_files: stat_m64_profile_files(fs),
        btminer,
        powers_symlink,
        platform,
        platform_selection,
        firmware_version,
    }
}

/// Reads and parses the active `/etc/config/btminer` profile.
fn read_btminer_profile(fs: &mut SafeFs, warnings: &mut Vec<String>) -> Option<BtminerProfile> {
    let text = match fs.read_text("/etc/config/btminer") {
        ReadOutcome::Read { text, .. } => text,
        _ => return None,
    };
    let uci = parse::parse_uci(&text);
    absorb_warnings(warnings, &uci.warnings, "btminer");
    let section = uci
        .sections
        .iter()
        .find(|section| section.kind == "btminer")?;
    let options = &section.options;
    let miner_type = options.get("miner_type").cloned();
    let chip_id = match options.get("chip_id") {
        Some(raw) => match parse_chip_id(raw) {
            Some(value) => Some(ChipId::from(value)),
            None => {
                warnings.push(format!(
                    "btminer: chip_id {raw:?} is not a recognized number"
                ));
                None
            }
        },
        None => None,
    };
    let slot_link = options.get("slot_link").cloned();
    let slot_groups = slot_link.as_deref().and_then(|link| {
        let groups = parse_slot_link(link);
        if groups.is_none() {
            warnings.push(format!("btminer: slot_link {link:?} is malformed"));
        }
        groups
    });
    let symlink_target = fs.readlink_value("/etc/config/btminer").map(|target| {
        Path::new(&target)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or(target)
    });
    let is_generic_fallback = symlink_target.as_deref().is_some_and(|target| {
        target
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("common"))
    }) || miner_type.as_deref() == Some("Sorting");
    Some(BtminerProfile {
        is_generic_fallback,
        symlink_target,
        miner_type,
        chip_id,
        cooling: option_u32(options, "cool_mode", warnings).map(|mode| match mode {
            0 => Cooling::Fan,
            1 => Cooling::FanMachine,
            2 => Cooling::Liquid,
            3 => Cooling::Water,
            _ => Cooling::LiquidVariant,
        }),
        asic_baud: option_u32(options, "baud_rate", warnings),
        detect_baud: option_u32(options, "detect_extend", warnings),
        board_num: option_u32(options, "board_num", warnings),
        chip_num: option_u32(options, "chip_num", warnings),
        chip_column_num: option_u32(options, "chip_column_num", warnings),
        slot_link,
        slot_groups,
    })
}

/// Parses a `chip_id` option such as `0x1980`.
fn parse_chip_id(raw: &str) -> Option<u32> {
    let raw = raw.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        raw.parse().ok()
    }
}

/// Parses `slot_link` group syntax such as `"0:1 2:3"`.
fn parse_slot_link(link: &str) -> Option<Vec<Vec<u32>>> {
    let mut groups = Vec::new();
    for group in link.split_whitespace() {
        let mut slots = Vec::new();
        for slot in group.split(':') {
            slots.push(slot.parse().ok()?);
        }
        if slots.is_empty() {
            return None;
        }
        groups.push(slots);
    }
    if groups.is_empty() {
        None
    } else {
        Some(groups)
    }
}

/// Reads the selected platform configuration: `/tmp/platform.ini`
/// first (what the stock boot selected), then the file computed from
/// controller identity like `detect-platform.sh` does.
fn read_platform(
    fs: &mut SafeFs,
    controller: &ControllerIdentity,
    warnings: &mut Vec<String>,
) -> (Option<PlatformConfig>, PlatformSelection) {
    if let ReadOutcome::Read { text, .. } = fs.read_text("/tmp/platform.ini") {
        let ini = parse::parse_ini(&text);
        absorb_warnings(warnings, &ini.warnings, "platform.ini");
        return (platform_from_ini(&ini), PlatformSelection::TmpPlatformIni);
    }
    let Some(platform_name) = platform_directory_name(controller.soc.family) else {
        return (None, PlatformSelection::NotAvailable);
    };
    let (Some(hw_name), Some(hw_version)) = (
        controller.cmdline.hw_name.clone(),
        controller.cmdline.hw_version.clone(),
    ) else {
        return (None, PlatformSelection::NotAvailable);
    };
    let candidate = format!("/etc/config/platform/{platform_name}.{hw_name}.V{hw_version}");
    if let ReadOutcome::Read { text, .. } = fs.read_text(&candidate) {
        let ini = parse::parse_ini(&text);
        absorb_warnings(warnings, &ini.warnings, "platform");
        return (
            platform_from_ini(&ini),
            PlatformSelection::ComputedFromCmdline,
        );
    }
    let fallback = format!("/etc/config/platform/{platform_name}.unknow");
    if let ReadOutcome::Read { text, .. } = fs.read_text(&fallback) {
        let ini = parse::parse_ini(&text);
        absorb_warnings(warnings, &ini.warnings, "platform");
        return (platform_from_ini(&ini), PlatformSelection::FallbackUnknown);
    }
    (None, PlatformSelection::NotAvailable)
}

/// Maps a SoC family to the platform directory name used by the
/// vendor scripts.
fn platform_directory_name(family: SocFamily) -> Option<&'static str> {
    match family {
        SocFamily::H616 => Some("H616"),
        SocFamily::H6 => Some("H6OS"),
        SocFamily::H3 => Some("H3"),
        SocFamily::Zynq => Some("ZYNQ"),
        SocFamily::Other | SocFamily::Unknown => None,
    }
}

/// Extracts a platform configuration from parsed INI text.
fn platform_from_ini(ini: &IniFile) -> Option<PlatformConfig> {
    let common = ini.sections.get("common")?;
    let parse = |key: &str| common.get(key).and_then(|value| value.parse().ok());
    let gpios = ini.sections.get("gpio").cloned().unwrap_or_default();
    let gpio = |key: &str| gpios.get(key).and_then(|value| value.parse::<i64>().ok());
    // The vendor selects `gpio_board<board_num>` for board_num >= 3;
    // M64 uses gpio_board4, so prefer it and fall back to gpio_board3.
    let board_section = ["gpio_board4", "gpio_board3"]
        .into_iter()
        .find(|name| ini.sections.contains_key(*name))
        .map(String::from)
        .unwrap_or_else(|| "gpio_board4".to_owned());
    let board = ini
        .sections
        .get(&board_section)
        .cloned()
        .unwrap_or_default();
    let board_gpio = |key: &str| {
        board
            .get(key)
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(|value| u32::try_from(value).ok())
    };
    let slot_gpio =
        |prefix: &str| std::array::from_fn(|slot| board_gpio(&format!("{prefix}{slot}")));
    Some(PlatformConfig {
        platform: common.get("platform").cloned(),
        name: common.get("name").cloned(),
        version: parse("version"),
        control_gpios: ControlGpios {
            led_red: gpio("led_red"),
            led_green: gpio("led_green"),
            key_ip: gpio("key_ip"),
            key_reset: gpio("key_reset"),
            watchdog_feed: gpio("watchdog_feed"),
            io_power_en: gpio("io_power_en"),
        },
        board_reset_gpios: slot_gpio("board_reset"),
        board_reset_detect_gpios: slot_gpio("board_reset_detect"),
        gpio_section: board_section,
    })
}

/// Reads the vendor boot-time board identity from `/tmp/eeprom`.
fn read_board_identity(fs: &mut SafeFs) -> Option<BoardIdentity> {
    let miner_type = read_trimmed(fs, "/tmp/eeprom/miner_type");
    let chip_data = read_trimmed(fs, "/tmp/eeprom/chip_data");
    let bin_version = read_trimmed(fs, "/tmp/eeprom/bin_version");
    (miner_type.is_some() || chip_data.is_some() || bin_version.is_some()).then_some(
        BoardIdentity {
            miner_type,
            chip_data,
            bin_version,
        },
    )
}

/// Reads user power settings from `/data/user_cfg`.
fn read_user_power(fs: &mut SafeFs, warnings: &mut Vec<String>) -> Option<UserPower> {
    let text = match fs.read_text("/data/user_cfg") {
        ReadOutcome::Read { text, .. } => text,
        _ => return None,
    };
    let ini = parse::parse_ini(&text);
    absorb_warnings(warnings, &ini.warnings, "user_cfg");
    let common = ini.sections.get("common")?;
    Some(UserPower {
        power_mode: common.get("power_mode").and_then(|v| v.parse().ok()),
        hash_percent: common.get("hash_percent").and_then(|v| v.parse().ok()),
    })
}

/// Reads the power-bucket calibration summary from `/data/local_cfg`.
fn read_calibration(fs: &mut SafeFs, warnings: &mut Vec<String>) -> Vec<CalibrationBucket> {
    let text = match fs.read_text("/data/local_cfg") {
        ReadOutcome::Read { text, .. } => text,
        _ => return Vec::new(),
    };
    let ini = parse::parse_ini(&text);
    absorb_warnings(warnings, &ini.warnings, "local_cfg");
    ini.sections
        .iter()
        .map(|(name, keys)| CalibrationBucket {
            name: name.clone(),
            voltage_target: keys.get("voltage_target").and_then(|v| v.parse().ok()),
            freq_mhz: keys.get("freq").and_then(|v| v.parse().ok()),
            freq_target_mhz: keys.get("freq_target").and_then(|v| v.parse().ok()),
        })
        .collect()
}

/// Stats the finite set of M64 model profile files.
fn stat_m64_profile_files(fs: &SafeFs) -> Vec<ProfileFilePresence> {
    let mut presences = Vec::new();
    for prefix in M64_PROFILE_PREFIXES {
        for suffix in M64_MODEL_SUFFIXES {
            let path = format!("/etc/config/{prefix}.{suffix}");
            presences.push(ProfileFilePresence {
                exists: fs.stat_node(&path).exists,
                path,
            });
        }
    }
    presences
}

/// Observes stock processes through `/proc` without claiming any
/// ownership.
fn read_stock_processes(fs: &mut SafeFs) -> StockProcesses {
    let mut daemons = Vec::new();
    let mut hardware_owners = Vec::new();
    let mut pids: Vec<u32> = fs
        .children("/proc")
        .into_iter()
        .filter(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        .filter_map(|name| name.parse().ok())
        .take(MAX_PROC_ENTRIES)
        .collect();
    pids.sort_unstable();
    for pid in pids {
        // Quiet read: per-PID paths are volatile observations, not
        // provenance-worthy evidence.
        let Some(comm) = read_trimmed_quiet(fs, &format!("/proc/{pid}/comm")) else {
            continue;
        };
        let entry = format!("{comm} (PID {pid})");
        if HARDWARE_OWNER_PROCESS_NAMES.contains(&comm.as_str()) {
            hardware_owners.push(entry);
        } else if OBSERVED_DAEMON_PROCESS_NAMES.contains(&comm.as_str()) {
            daemons.push(entry);
        }
    }
    StockProcesses {
        daemons,
        hardware_owners,
    }
}

/// Builds the configured chain topology.
fn build_topology(stock_config: &StockConfig, warnings: &mut Vec<String>) -> ChainTopology {
    let active_groups = stock_config
        .btminer
        .as_ref()
        .and_then(|profile| profile.slot_groups.clone())
        .filter(|groups| covers_four_slots(groups));
    let (groups, source) = match active_groups {
        Some(groups) => (groups, TopologySource::ActiveSlotLink),
        None => {
            if let Some(profile) = stock_config.btminer.as_ref()
                && profile.slot_link.is_some()
            {
                warnings.push(
                    "slot_link does not cover slots 0..3 exactly; using the compiled default"
                        .to_owned(),
                );
            }
            (
                parse_slot_link(&DEFAULT_SLOT_GROUPS.join(" ")).unwrap_or_default(),
                TopologySource::CompiledDefault,
            )
        }
    };
    let slots = (0u32..4)
        .map(|slot| {
            let board = groups
                .iter()
                .position(|group| group.contains(&slot))
                .map(|index| index as u32)
                .unwrap_or(slot / 2);
            SlotMapping {
                slot,
                uart: SLOT_UARTS[slot as usize],
                physical_board: board,
                reset_gpio: shared_group_gpio(
                    &groups[board as usize],
                    board as usize,
                    stock_config
                        .platform
                        .as_ref()
                        .map(|platform| platform.board_reset_gpios)
                        .as_ref(),
                    &BOARD_RESET_GPIOS,
                ),
                reset_detect_gpio: shared_group_gpio(
                    &groups[board as usize],
                    board as usize,
                    stock_config
                        .platform
                        .as_ref()
                        .map(|platform| platform.board_reset_detect_gpios)
                        .as_ref(),
                    &BOARD_RESET_DETECT_GPIOS,
                ),
            }
        })
        .collect();
    let profile = stock_config.btminer.as_ref();
    ChainTopology {
        source,
        physical_boards: groups.len() as u32,
        slots,
        configured_asic_baud: profile.and_then(|profile| profile.asic_baud),
        configured_detect_baud: profile.and_then(|profile| profile.detect_baud),
        declared_chips_per_chain: profile.and_then(|profile| profile.chip_num),
    }
}

/// Whether the groups cover each of slots 0..3 exactly once.
fn covers_four_slots(groups: &[Vec<u32>]) -> bool {
    let mut seen = [false; 4];
    for group in groups {
        for slot in group {
            match seen.get_mut(*slot as usize) {
                Some(flag) if !*flag => *flag = true,
                _ => return false,
            }
        }
    }
    seen.iter().all(|flag| *flag)
}

/// Resolves the shared GPIO for a slot group: the first per-slot GPIO
/// the platform file names, else the compiled-in default for that
/// board index.
fn shared_group_gpio(
    group: &[u32],
    board: usize,
    platform_gpios: Option<&[Option<u32>; 4]>,
    compiled: &[i64; 2],
) -> Option<u32> {
    if let Some(gpios) = platform_gpios {
        let named = group
            .iter()
            .filter_map(|slot| gpios.get(*slot as usize).copied().flatten())
            .next();
        if named.is_some() {
            return named;
        }
    }
    compiled
        .get(board)
        .and_then(|gpio| u32::try_from(*gpio).ok())
}

/// Stats the finite set of device nodes the M64 uses.
fn stat_device_nodes(fs: &SafeFs) -> Vec<DeviceNodeStatus> {
    let mut checks: Vec<(&'static str, NodeRole)> = vec![("/dev/ttyS0", NodeRole::ConsoleUart)];
    for (slot, uart) in SLOT_UARTS.iter().enumerate() {
        checks.push((uart, NodeRole::ChainUart { slot: slot as u32 }));
    }
    checks.extend([
        ("/dev/i2c-4", NodeRole::PsuI2cBus),
        ("/dev/i2c-10", NodeRole::HashboardI2cBus),
        ("/dev/tee0", NodeRole::Tee),
        ("/dev/teepriv0", NodeRole::Tee),
        ("/dev/watchdog0", NodeRole::Watchdog),
    ]);
    checks
        .into_iter()
        .map(|(path, role)| {
            let node: NodeInfo = fs.stat_node(path);
            DeviceNodeStatus {
                path: path.to_owned(),
                role,
                exists: node.exists,
                kind: node.kind,
                major: node.major,
                minor: node.minor,
                mode: node.mode.map(|mode| format!("{mode:04o}")),
            }
        })
        .collect()
}

/// Reads the passive runtime inventory.
fn read_runtime_inventory(fs: &mut SafeFs, warnings: &mut Vec<String>) -> RuntimeInventory {
    RuntimeInventory {
        soc_thermal_zones: read_thermal_zones(fs),
        hwmon: read_hwmon(fs, warnings),
        uart_driver: read_uart_driver(fs),
        psu_identity: read_psu_identity(fs),
        keepalive_enable: read_trimmed(fs, "/sys/bitmicro/keepalive/enable"),
    }
}

/// Reads SoC thermal zones.
fn read_thermal_zones(fs: &mut SafeFs) -> Vec<ThermalZone> {
    fs.children("/sys/class/thermal")
        .into_iter()
        .filter(|name| name.starts_with("thermal_zone"))
        .take(MAX_THERMAL_ZONES)
        .map(|zone| ThermalZone {
            kind: read_trimmed(fs, &format!("/sys/class/thermal/{zone}/type")),
            temp_milli_c: read_trimmed(fs, &format!("/sys/class/thermal/{zone}/temp"))
                .and_then(|value| value.parse().ok()),
            zone,
        })
        .collect()
}

/// Reads discovered hwmon devices and their temperature inputs.
fn read_hwmon(fs: &mut SafeFs, warnings: &mut Vec<String>) -> Vec<HwmonDevice> {
    fs.children("/sys/class/hwmon")
        .into_iter()
        .filter(|name| name.starts_with("hwmon"))
        .take(MAX_HWMON_DEVICES)
        .map(|index| {
            let base = format!("/sys/class/hwmon/{index}");
            let mut attributes = fs
                .children(&base)
                .into_iter()
                .filter(|name| name.starts_with("temp") && name.ends_with("_input"))
                .take(MAX_HWMON_TEMPS)
                .collect::<Vec<_>>();
            if attributes.len() == MAX_HWMON_TEMPS {
                warnings.push(format!("{base}: temperature attribute cap reached"));
            }
            attributes.sort();
            HwmonDevice {
                name: read_trimmed(fs, &format!("{base}/name")),
                temperatures: attributes
                    .into_iter()
                    .map(|attribute| HwmonTemperature {
                        temp_milli_c: read_trimmed(fs, &format!("{base}/{attribute}"))
                            .and_then(|value| value.parse().ok()),
                        attribute,
                    })
                    .collect(),
                index,
            }
        })
        .collect()
}

/// Reads UART driver counters, preferring the `uart` file the stock
/// 4.9 kernel provides.
fn read_uart_driver(fs: &mut SafeFs) -> Option<UartDriverStats> {
    let (source, text) = match fs.read_text("/proc/tty/driver/uart") {
        ReadOutcome::Read { text, .. } => ("/proc/tty/driver/uart", text),
        _ => match fs.read_text("/proc/tty/driver/serial") {
            ReadOutcome::Read { text, .. } => ("/proc/tty/driver/serial", text),
            _ => return None,
        },
    };
    let mut ports = Vec::new();
    for line in text.lines() {
        let Some((number, rest)) = line.trim().split_once(':') else {
            continue;
        };
        let Ok(line_number) = number.parse::<u32>() else {
            continue;
        };
        let field = |prefix: &str| {
            rest.split_whitespace()
                .find_map(|token| token.strip_prefix(prefix))
                .and_then(|value| value.parse().ok())
        };
        ports.push(UartPortStats {
            line: line_number,
            uart_type: rest
                .split_whitespace()
                .find_map(|token| token.strip_prefix("uart:"))
                .map(str::to_owned),
            tx_bytes: field("tx:"),
            rx_bytes: field("rx:"),
        });
    }
    if ports.is_empty() {
        return None;
    }
    Some(UartDriverStats { source, ports })
}

/// Reads the PSU identity from the stock power driver, rejecting the
/// placeholder values a disconnected PSU produces.
fn read_psu_identity(fs: &mut SafeFs) -> PsuIdentity {
    let name = read_trimmed(fs, "/sys/bitmicro/power/name");
    let model = read_trimmed(fs, "/sys/bitmicro/power/model");
    let identified = |value: Option<&String>| {
        value.is_some_and(|value| {
            !PSU_IDENTITY_SENTINELS.contains(&value.to_ascii_lowercase().as_str())
        })
    };
    let status = if identified(name.as_ref()) || identified(model.as_ref()) {
        PsuIdentityStatus::Identified { name, model }
    } else if name.is_some() || model.is_some() {
        // The driver answered, but only with placeholders.
        PsuIdentityStatus::SentinelUnavailable
    } else {
        // Neither value came back: either the driver nodes are absent
        // or reading them was denied. The provenance records say which.
        let denied = ["/sys/bitmicro/power/name", "/sys/bitmicro/power/model"]
            .into_iter()
            .find_map(|path| {
                fs.records()
                    .iter()
                    .find(|record| record.path == path)
                    .and_then(|record| match &record.status {
                        FileStatus::Denied { reason } => Some(reason.clone()),
                        _ => None,
                    })
            });
        match denied {
            Some(reason) => PsuIdentityStatus::Unreadable { reason },
            None => PsuIdentityStatus::NodesMissing,
        }
    };
    PsuIdentity { status }
}

/// The fixed capability picture of this probe.
fn capabilities() -> Capabilities {
    Capabilities {
        passive_config_probe: CapabilityStatus::Implemented,
        passive_runtime_inventory: CapabilityStatus::Implemented,
        process_observation: CapabilityStatus::Implemented,
        uart_chain_discovery: CapabilityStatus::NotImplemented {
            reason: "requires opening /dev/ttyS*; the passive probe never opens device nodes",
        },
        asic_enumeration: CapabilityStatus::NotImplemented {
            reason: "requires UART chain discovery and BT1980 register reads",
        },
        psu_telemetry_and_control: CapabilityStatus::NotImplemented {
            reason: "requires sysfs telemetry review or native PMBus access; see M64-cb-tools \
                     p738b-psu-tool",
        },
        power_thermal_fan_control: CapabilityStatus::NotImplemented {
            reason: "requires GPIO/PWM/power control; active hardware access is outside the \
                     passive probe",
        },
    }
}

/// Collects the honest, actionable notes.
fn collect_notes(
    notes: &mut Vec<String>,
    controller: &ControllerIdentity,
    stock_config: &StockConfig,
    stock_processes: &StockProcesses,
    runtime_inventory: &RuntimeInventory,
) {
    notes.push(
        "No UART, I2C, TEE, watchdog or block device was opened; no GPIO, PWM or power state \
         was changed, and no vendor helper ran. Device-node presence and configuration files do \
         not prove attached hashboards, ASICs or a PSU."
            .to_owned(),
    );
    if !controller.matches_compiled_m64_model {
        notes.push(format!(
            "Controller SoC family is {:?}, not H616; the compiled-in M64 topology may not \
             apply.",
            controller.soc.family
        ));
    }
    let profile = stock_config.btminer.as_ref();
    if let Some(profile) = profile
        && profile.is_generic_fallback
    {
        let target = profile.symlink_target.as_deref().unwrap_or("(unnamed)");
        let miner_type = profile.miner_type.as_deref().unwrap_or("(unset)");
        notes.push(format!(
            "Active /etc/config/btminer resolves to '{target}', the generic factory fallback \
             (miner_type '{miner_type}'); a fallback profile is not evidence of attached ASICs."
        ));
    }
    if let Some(identity) = &stock_config.board_identity {
        let eeprom_type = identity.miner_type.as_deref().unwrap_or("(unset)");
        let profile_type = profile.and_then(|profile| profile.miner_type.clone());
        let agrees = profile_type.as_deref() == Some(eeprom_type);
        notes.push(format!(
            "Board EEPROM identity (written at boot by the vendor detect-eeprom-data helper) \
             reports miner_type '{eeprom_type}'{}; this is the attached boards' self-reported \
             model, and runtime ASIC discovery is still required to confirm chips.",
            if agrees {
                String::new()
            } else {
                format!(", which differs from the active profile {:?}", profile_type)
            }
        ));
    } else {
        notes.push(
            "No /tmp/eeprom board identity; the vendor boot-time board detection has not run or \
             found no boards, so attached hashboards cannot be confirmed."
                .to_owned(),
        );
    }
    if let Some(profile) = profile
        && let (Some(asic_baud), Some(detect_baud)) = (profile.asic_baud, profile.detect_baud)
    {
        notes.push(format!(
            "The profile configures {asic_baud} baud ASIC-side with {detect_baud} detection \
             baud; live evidence (M64 spec 06) observed host UARTs at 12000000 while mining. \
             Verify the host-side rate before bring-up."
        ));
    }
    if let PsuIdentityStatus::SentinelUnavailable = runtime_inventory.psu_identity.status {
        notes.push(
            "PSU identity is unavailable (stock driver placeholders); PSU presence or absence \
             cannot be concluded from this probe."
                .to_owned(),
        );
    }
    if !stock_processes.hardware_owners.is_empty() {
        notes.push(format!(
            "Stock mining processes are running ({}); this probe claims no hardware ownership \
             and performs no coordination.",
            stock_processes.hardware_owners.join(", ")
        ));
    }
}

/// Reads a whitelisted path and trims surrounding whitespace.
fn read_trimmed(fs: &mut SafeFs, path: &str) -> Option<String> {
    match fs.read_text(path) {
        ReadOutcome::Read { text, .. } => Some(text.trim().to_owned()),
        _ => None,
    }
}

/// Quietly reads a volatile path and trims surrounding whitespace.
fn read_trimmed_quiet(fs: &mut SafeFs, path: &str) -> Option<String> {
    match fs.read_text_quiet(path) {
        ReadOutcome::Read { text, .. } => Some(text.trim().to_owned()),
        _ => None,
    }
}

/// Parses a whitelisted u32 option, warning about malformed values.
fn option_u32(
    options: &BTreeMap<String, String>,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<u32> {
    let raw = options.get(key)?;
    match raw.parse() {
        Ok(value) => Some(value),
        Err(_) => {
            warnings.push(format!("btminer: {key} value {raw:?} is not a number"));
            None
        }
    }
}

/// Copies parser warnings into the probe warning list with context.
fn absorb_warnings(warnings: &mut Vec<String>, source: &[String], context: &str) {
    warnings.extend(source.iter().map(|warning| format!("{context}: {warning}")));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    /// Verbatim stock `/etc/config/platform/H616.CB6.V5`.
    const STOCK_PLATFORM_H616_CB6_V5: &str = "\
[common]
platform = \"H616\"
name = \"CB6\"
version = 5
has_env_temp = 1
has_env_humidity = 0

[gpio]
led_red = 257
led_green = 258
key_ip = 234
key_reset = 233
watchdog_feed = -1
io_power_en = 263

[gpio_board4]
has_plug_pin = 0
board_plug0 = -1
board_plug1 = -1
board_plug2 = -1
board_plug3 = -1
board_reset0 = 201
board_reset1 = -1
board_reset2 = 202
board_reset3 = -1
board_reset_detect0 = 193
board_reset_detect1 = -1
board_reset_detect2 = 194
board_reset_detect3 = -1
";

    /// Four Cortex-A53 cores and the sun50iw9 hardware line, in the
    /// 4.9 sunxi `/proc/cpuinfo` shape.
    const STOCK_CPUINFO_H616: &str = "\
processor\t: 0
BogoMIPS\t: 48.00
Features\t: fp asimd
CPU implementer\t: 0x41
CPU part\t: 0xd03

processor\t: 1
BogoMIPS\t: 48.00

processor\t: 2
BogoMIPS\t: 48.00

processor\t: 3
BogoMIPS\t: 48.00

Hardware\t: sun50iw9
Revision\t: 0000
Serial\t\t: 0000000000000000
";

    const STOCK_CMDLINE: &str = "console=ttyS0,115200 loglevel=8 init=/init isolcpus=1,2,3 \
partitions=boot-resource@nand0p1:env@nand0p2:boot@nand0p3:rootfs@nand0p4:\
recovery@nand0p5:data@nand0p6:data_bak@nand0p7:reserved@nand0p8:UDISK@nand0p9";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "mujina-m64-probe-{}-{name}-{}",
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

        /// Wires the stock `/etc -> /data/etc` overlay and the
        /// selected profile symlink. Safe to call for several
        /// selected names.
        fn stock_etc_overlay(&self, selected: &str, file: &str, content: &str) {
            let config = self.put(&format!("/data/etc/config/{file}"), content);
            let etc = self.0.join("etc");
            if etc.symlink_metadata().is_err() {
                std::os::unix::fs::symlink("/data/etc", etc).unwrap();
            }
            std::os::unix::fs::symlink(file, config.parent().unwrap().join(selected)).unwrap();
        }

        fn put_stock_h616_controller(&self) {
            self.put("/proc/cpuinfo", STOCK_CPUINFO_H616);
            self.put("/proc/cmdline", STOCK_CMDLINE);
            self.put("/proc/sys/kernel/osrelease", "4.9.170\n");
        }

        fn report(&self) -> M64ProbeReport {
            probe(&self.0)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn stock_m64_vl20_profile_reports_typed_topology() {
        let fixture = Fixture::new("vl20");
        fixture.put_stock_h616_controller();
        fixture.stock_etc_overlay("btminer", "btminer.m64.vl20", STOCK_BTMINER_M64_VL20);
        fixture.stock_etc_overlay("powers", "powers.m64.vl20", "[common]\n");
        fixture.put("/tmp/platform.ini", STOCK_PLATFORM_H616_CB6_V5);
        fixture.put("/tmp/eeprom/miner_type", "M64VL20\n");
        fixture.put("/tmp/eeprom/chip_data", "0x1980\n");
        fixture.put(
            "/data/etc/microbt_release",
            "FIRMWARE_VERSION='20250611.11.REL'\n",
        );
        fixture.put(
            "/data/user_cfg",
            "[common]\npower_mode = 1\nhash_percent = 0\n",
        );
        fixture.put("/proc/3570/comm", "btminer\n");
        fixture.put("/proc/3066/comm", "system-monitor\n");

        let report = fixture.report();

        // Controller identity.
        assert_eq!(report.controller.soc.family, SocFamily::H616);
        assert_eq!(report.controller.cpu_cores, Some(4));
        assert!(report.controller.matches_compiled_m64_model);
        assert_eq!(
            report.controller.cmdline.console.as_deref(),
            Some("ttyS0,115200")
        );
        assert_eq!(report.controller.cmdline.isolcpus, vec![1, 2, 3]);
        assert_eq!(report.controller.kernel_release.as_deref(), Some("4.9.170"));

        // Active profile.
        let profile = report.stock_config.btminer.as_ref().unwrap();
        assert!(!profile.is_generic_fallback);
        assert_eq!(profile.symlink_target.as_deref(), Some("btminer.m64.vl20"));
        assert_eq!(profile.miner_type.as_deref(), Some("M64VL20"));
        assert_eq!(profile.chip_id, Some(ChipId::Bt1980));
        assert_eq!(profile.cooling, Some(Cooling::Water));
        assert_eq!(profile.asic_baud, Some(6_000_000));
        assert_eq!(profile.detect_baud, Some(12_000_000));
        assert_eq!(profile.board_num, Some(4));
        assert_eq!(profile.slot_groups, Some(vec![vec![0, 1], vec![2, 3]]));
        assert_eq!(
            report.stock_config.powers_symlink.as_deref(),
            Some("powers.m64.vl20")
        );
        assert_eq!(
            report.stock_config.firmware_version.as_deref(),
            Some("20250611.11.REL")
        );
        assert_eq!(
            report.stock_config.platform_selection,
            PlatformSelection::TmpPlatformIni
        );
        let platform = report.stock_config.platform.as_ref().unwrap();
        assert_eq!(platform.name.as_deref(), Some("CB6"));
        assert_eq!(platform.version, Some(5));
        assert_eq!(
            platform.board_reset_gpios,
            [Some(201), None, Some(202), None]
        );
        assert_eq!(
            report.stock_config.user_power.as_ref().unwrap().power_mode,
            Some(1)
        );

        // The board's self-reported identity.
        assert_eq!(
            report
                .stock_config
                .board_identity
                .as_ref()
                .unwrap()
                .miner_type,
            Some("M64VL20".to_owned())
        );

        // Configured topology: the established slot-to-UART map.
        assert_eq!(report.chain_topology.source, TopologySource::ActiveSlotLink);
        assert_eq!(report.chain_topology.physical_boards, 2);
        let slots: Vec<(u32, &str, u32, Option<u32>)> = report
            .chain_topology
            .slots
            .iter()
            .map(|slot| (slot.slot, slot.uart, slot.physical_board, slot.reset_gpio))
            .collect();
        assert_eq!(
            slots,
            vec![
                (0, "/dev/ttyS1", 0, Some(201)),
                (1, "/dev/ttyS4", 0, Some(201)),
                (2, "/dev/ttyS2", 1, Some(202)),
                (3, "/dev/ttyS3", 1, Some(202)),
            ]
        );
        assert_eq!(report.chain_topology.declared_chips_per_chain, Some(96));

        // Stock processes are observed, not owned.
        assert_eq!(
            report.stock_processes.hardware_owners,
            vec!["btminer (PID 3570)".to_owned()]
        );
        assert_eq!(
            report.stock_processes.daemons,
            vec!["system-monitor (PID 3066)".to_owned()]
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("claims no hardware ownership"))
        );
    }

    #[test]
    fn generic_sorting_fallback_is_not_treated_as_attached_hardware() {
        let fixture = Fixture::new("sorting");
        fixture.put_stock_h616_controller();
        // The retained snapshot's state: generic fallback selected
        // while real M64 profile files sit next to it.
        fixture.stock_etc_overlay("btminer", "btminer.common", STOCK_BTMINER_SORTING);
        // Written through the overlay's real target: `/etc` is a
        // symlink to `/data/etc`, exactly as on the controller.
        fixture.put(
            "/data/etc/config/btminer.default.m64.vl20",
            STOCK_BTMINER_M64_VL20,
        );
        fixture.put("/tmp/eeprom/miner_type", "M64VL20\n");

        let report = fixture.report();

        let profile = report.stock_config.btminer.as_ref().unwrap();
        assert!(profile.is_generic_fallback);
        assert_eq!(profile.chip_id, Some(ChipId::Bt1990));
        assert_eq!(profile.board_num, Some(1));
        assert!(profile.slot_groups.is_none());

        // The compiled-in M64 topology still applies (with its source
        // labeled), and the EEPROM identity disagrees with the
        // fallback profile.
        assert_eq!(
            report.chain_topology.source,
            TopologySource::CompiledDefault
        );
        assert_eq!(report.chain_topology.physical_boards, 2);
        assert_eq!(
            report
                .stock_config
                .board_identity
                .as_ref()
                .unwrap()
                .miner_type,
            Some("M64VL20".to_owned())
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("generic factory fallback"))
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("differs from the active profile"))
        );
        // The M64 profiles are reported as present candidates.
        assert!(
            report
                .stock_config
                .m64_profile_files
                .iter()
                .any(|presence| {
                    presence.path == "/etc/config/btminer.default.m64.vl20" && presence.exists
                })
        );
    }

    #[test]
    fn empty_root_reports_honest_gaps() {
        let fixture = Fixture::new("empty");
        let report = fixture.report();
        assert_eq!(report.controller.soc.family, SocFamily::Unknown);
        assert_eq!(report.controller.cpu_cores, None);
        assert!(report.stock_config.btminer.is_none());
        assert!(report.stock_config.board_identity.is_none());
        assert_eq!(
            report.chain_topology.source,
            TopologySource::CompiledDefault
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("attached hashboards cannot be confirmed"))
        );
        assert_eq!(
            report.runtime_inventory.psu_identity.status,
            PsuIdentityStatus::NodesMissing
        );
        // Every whitelisted read is accounted for in provenance.
        assert!(!report.provenance.files.is_empty());
        assert!(
            report
                .provenance
                .files
                .iter()
                .all(|record| record.status == FileStatus::Missing)
        );
    }

    #[test]
    fn non_h616_controller_is_flagged() {
        let fixture = Fixture::new("zynq");
        fixture.put(
            "/proc/cpuinfo",
            "processor\t: 0\nHardware\t: Xilinx Zynq Platform\n",
        );
        let report = fixture.report();
        assert_eq!(report.controller.soc.family, SocFamily::Zynq);
        assert!(!report.controller.matches_compiled_m64_model);
        assert!(report.notes.iter().any(|note| note.contains("not H616")));
    }

    #[test]
    fn platform_computed_from_cmdline_when_tmp_ini_absent() {
        let fixture = Fixture::new("computed-platform");
        fixture.put("/proc/cpuinfo", STOCK_CPUINFO_H616);
        fixture.put(
            "/proc/cmdline",
            "console=ttyS0,115200 hw_name=CB6 hw_version=5 isolcpus=1,2,3",
        );
        fixture.put(
            "/etc/config/platform/H616.CB6.V5",
            STOCK_PLATFORM_H616_CB6_V5,
        );
        let report = fixture.report();
        assert_eq!(
            report.stock_config.platform_selection,
            PlatformSelection::ComputedFromCmdline
        );
        assert_eq!(
            report
                .stock_config
                .platform
                .as_ref()
                .unwrap()
                .board_reset_gpios,
            [Some(201), None, Some(202), None]
        );
    }

    #[test]
    fn psu_sentinels_are_not_identity() {
        let fixture = Fixture::new("psu-sentinel");
        fixture.put_stock_h616_controller();
        fixture.put("/sys/bitmicro/power/name", "unknow\n");
        fixture.put("/sys/bitmicro/power/model", "(null)\n");
        let mut report = fixture.report();
        assert_eq!(
            report.runtime_inventory.psu_identity.status,
            PsuIdentityStatus::SentinelUnavailable
        );
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("PSU identity is unavailable"))
        );

        fixture.put("/sys/bitmicro/power/name", "P738B\n");
        fixture.put("/sys/bitmicro/power/model", "P738B\n");
        report = fixture.report();
        assert_eq!(
            report.runtime_inventory.psu_identity.status,
            PsuIdentityStatus::Identified {
                name: Some("P738B".to_owned()),
                model: Some("P738B".to_owned()),
            }
        );
    }

    #[test]
    fn runtime_inventory_parses_stock_shapes() {
        let fixture = Fixture::new("runtime");
        fixture.put_stock_h616_controller();
        fixture.put(
            "/sys/class/thermal/thermal_zone0/type",
            "cpu_thermal_zone\n",
        );
        fixture.put("/sys/class/thermal/thermal_zone0/temp", "39833\n");
        fixture.put(
            "/sys/class/thermal/thermal_zone1/type",
            "gpu_thermal_zone\n",
        );
        fixture.put("/sys/class/thermal/thermal_zone1/temp", "41111\n");
        fixture.put("/sys/class/hwmon/hwmon5/name", "lm75\n");
        fixture.put("/sys/class/hwmon/hwmon5/temp1_input", "31450\n");
        fixture.put(
            "/proc/tty/driver/uart",
            "serinfo:1.0 driver revision:\n\
             0: uart:16550A mmio:0x05000000 irq:234 tx:12345 rx:0 RTS|CTS\n\
             1: uart:16550A mmio:0x05000400 irq:235 tx:678 rx:9\n",
        );
        fixture.put("/sys/bitmicro/keepalive/enable", "1\n");

        let report = fixture.report();
        assert_eq!(report.runtime_inventory.soc_thermal_zones.len(), 2);
        assert_eq!(
            report.runtime_inventory.soc_thermal_zones[0].temp_milli_c,
            Some(39_833)
        );
        assert_eq!(
            report.runtime_inventory.soc_thermal_zones[0]
                .kind
                .as_deref(),
            Some("cpu_thermal_zone")
        );
        let hwmon = &report.runtime_inventory.hwmon[0];
        assert_eq!(hwmon.index, "hwmon5");
        assert_eq!(hwmon.name.as_deref(), Some("lm75"));
        assert_eq!(hwmon.temperatures[0].temp_milli_c, Some(31_450));
        let uart = report.runtime_inventory.uart_driver.as_ref().unwrap();
        assert_eq!(uart.source, "/proc/tty/driver/uart");
        assert_eq!(uart.ports.len(), 2);
        assert_eq!(uart.ports[0].uart_type.as_deref(), Some("16550A"));
        assert_eq!(uart.ports[0].tx_bytes, Some(12_345));
        assert_eq!(uart.ports[1].rx_bytes, Some(9));
        assert_eq!(
            report.runtime_inventory.keepalive_enable.as_deref(),
            Some("1")
        );
    }

    #[test]
    fn malformed_and_oversized_inputs_report_warnings_and_continue() {
        let fixture = Fixture::new("malformed");
        fixture.put_stock_h616_controller();
        fixture.stock_etc_overlay(
            "btminer",
            "btminer.weird",
            "config btminer 'default'\n\
             option miner_type 'M64VL20'\n\
             option baud_rate 'not-a-number'\n\
             option slot_link 'garbage:links'\n\
             total junk\n",
        );
        fixture.put(
            "/data/local_cfg",
            &"x".repeat(safefs::MAX_FILE_BYTES as usize + 1),
        );

        let report = fixture.report();
        let profile = report.stock_config.btminer.as_ref().unwrap();
        assert_eq!(profile.miner_type.as_deref(), Some("M64VL20"));
        assert_eq!(profile.asic_baud, None);
        assert!(profile.slot_groups.is_none());
        assert_eq!(
            report.chain_topology.source,
            TopologySource::CompiledDefault
        );
        assert!(
            report
                .provenance
                .parse_warnings
                .iter()
                .any(|warning| { warning.contains("baud_rate") || warning.contains("slot_link") })
        );
        // The oversized calibration file is denied, not read.
        assert!(report.stock_config.calibration.is_empty());
        assert!(report.provenance.files.iter().any(|record| {
            record.path == "/data/local_cfg" && matches!(record.status, FileStatus::Denied { .. })
        }));
    }

    #[test]
    fn slot_link_parsing_contracts() {
        assert_eq!(
            parse_slot_link("0:1 2:3"),
            Some(vec![vec![0, 1], vec![2, 3]])
        );
        assert_eq!(
            parse_slot_link("0 1 2 3"),
            Some(vec![vec![0], vec![1], vec![2], vec![3]])
        );
        assert_eq!(parse_slot_link(""), None);
        assert_eq!(parse_slot_link("0:1:"), None);
        assert_eq!(parse_slot_link("a:b"), None);
    }

    #[test]
    fn chip_id_parsing_contracts() {
        assert_eq!(parse_chip_id("0x1980"), Some(0x1980));
        assert_eq!(parse_chip_id("0x1990"), Some(0x1990));
        assert_eq!(parse_chip_id("6528"), Some(6528));
        assert_eq!(parse_chip_id("BT1980"), None);
        assert_eq!(ChipId::from(0x1980), ChipId::Bt1980);
        assert_eq!(ChipId::from(0x1990), ChipId::Bt1990);
        assert_eq!(ChipId::from(7), ChipId::Other(7));
    }
}
