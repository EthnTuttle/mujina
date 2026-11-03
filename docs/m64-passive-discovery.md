# Passive M64 Controller Discovery

`mujina-m64-probe` is a standalone, read-only discovery probe for
the WhatsMiner M64 control board (MicroBT CB6 V5, Allwinner H616,
BT1980 hash-board ASICs). It answers one question — *what does a
stock M64 controller say about itself right now?* — and answers it
without touching hardware.

The probe is a discovery tool only. It registers no
`BoardDescriptor`, never enters the mujina-miner runtime, and never
joins the mining autodiscovery path. It exists so bring-up work can
be planned against typed facts instead of shell spelunking.

## CLI contract

```
mujina-m64-probe [--root PATH] inventory
```

* `inventory` is the only subcommand. It prints one JSON document
  (schema `"mujina-m64-probe/1"`) on stdout and exits 0.
* `--root` (default `/`) confines the probe to a filesystem root.
  Offline snapshots and test fixtures pass a directory; the live
  controller uses the default.
* Exit codes: `0` success, `1` probe-root, serialization, or
  platform-support error, `2` usage error (no arguments, unknown
  subcommand). No arguments prints help rather than probing; the
  probe never runs unless the exact word `inventory` is given.
  There is no argument passthrough to any other program.
* Off Linux, `inventory` exits `1` with an error explaining that
  the probe requires Linux (`O_PATH` descriptor traversal);
  `--help` and usage errors behave identically on all platforms.

## What the report distinguishes

The report keeps three kinds of claim apart, because on a stock
controller they are easy to confuse:

1. **Supported controller.** Model knowledge compiled into Mujina:
   the M64 slot-to-UART map (slots 0-3 → `/dev/ttyS1`, `ttyS4`,
   `ttyS2`, `ttyS3`), the default `slot_link` `0:1 2:3` (two
   physical boards, two logical slots each), and the CB6 V5 shared
   reset GPIOs (201/202, detect 193/194).
2. **Configured profile.** What the stock UCI/INI files select:
   `/etc/config/btminer`, `/etc/config/powers`,
   `/tmp/platform.ini` (or the platform file computed from the
   kernel command line), `/etc/microbt_release`,
   `/data/user_cfg`, `/data/local_cfg`. The factory `*.common`
   fallback describes a one-chip BT1990 Sorting rig, not the
   machine; conversely a selected `m64.vl20` profile does not prove
   hashboards are attached.
3. **Observed facts.** What read-only `/proc`, tmpfs and sysfs
   interfaces report now: `/proc/cpuinfo` SoC identity,
   `/proc/cmdline`, `/tmp/eeprom/*` board self-identity written by
   the vendor boot helper, thermal zones, hwmon devices, UART
   driver counters, PSU identity from the stock power driver, and
   stock process detection (`btminer` and friends are reported as
   `"name (PID n)"` without claiming or taking ownership).

Every read attempt is recorded in `provenance.files` with the
resolved path, size, and SHA-256 of the content. Parser complaints
about malformed input land in `provenance.parse_warnings`; missing
inputs produce honest gaps, never invented values.

## PSU focus

`runtime_inventory.psu_identity` reports the stock
`/sys/bitmicro/power/{name,model}` values with placeholder
rejection: `unknow`, `unknown`, `(null)` and empty are reported as
`sentinel_unavailable`, never as identity. `nodes_missing` means
the driver nodes do not exist; `unreadable` carries the read
error. A disconnected PSU and an absent driver are different
facts, and the report keeps them different. All *live* PSU
validation (telemetry via the reviewed M64-cb-tools paths) belongs
to the parent session; this probe only records passive identity.

## Safety model

The probe must never damage the one physical controller it runs
against, so all file access goes through `board::m64::safefs`:

* **Regular files only.** FIFOs, devices, sockets and directories
  are never opened for I/O; their presence is reported from pinned
  `lstat` data only.
* **Descriptor-pinned traversal (Linux).** The probe root is opened
  once with `O_PATH`. Every path resolves component by component via
  `openat(O_PATH | O_NOFOLLOW | O_CLOEXEC)` from the previous
  component's pinned directory descriptor. `O_PATH` pins an inode
  without opening it: no component open can block on a FIFO, perform
  device I/O, or be redirected by swapping an intermediate directory.
  Absolute symlink targets (the stock `/etc -> /data/etc` overlay,
  the selected `/etc/config/btminer -> btminer.<model>` link) restart
  at the pinned root descriptor. `..` in a *requested* path is
  refused outright (no whitelisted path uses one); `..` in a symlink
  target is resolved through the kernel parent of the pinned
  directory and accepted only when an `O_PATH` ancestry walk by
  `(st_dev, st_ino)` proves the result is still inside the probe
  root — live sysfs class links
  (`/sys/class/hwmon/hwmonN -> ../../devices/...`) need this. Any
  climb that would leave the root, hit a foreign filesystem root, or
  exhaust the hop budget fails closed. Symlink chains are capped at
  8 and total component resolutions at 1024.
* **Verified opens.** A file is read only after its pinned descriptor
  was `fstatat`-verified as a regular file within the 64 KiB cap, and
  even then the open goes through `/proc/self/fd/<pinned fd>`
  (re-opening the pinned inode, never re-resolving the path), with
  `O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOATIME` (the `O_NOATIME`
  flag is dropped and reported in
  `provenance.noatime_fallbacks` when the kernel denies it). After
  the open, `fstat` must still report the pinned `st_dev`/`st_ino`
  and a regular file, and the size cap is re-checked. Any
  discrepancy fails closed.
* **Bounded reads.** Files over 64 KiB are refused before and after
  the open, reads are chunked with a byte cap, and non-UTF-8 content
  is denied rather than mangled. `/proc` and device-tree trailing
  NULs are trimmed.
* **Finite whitelist.** The probe reads a fixed list of paths
  (below). The only enumerated directories are volatile sysfs
  classes (`/sys/class/thermal*`, `/sys/class/hwmon*`) and `/proc`
  for PID `comm` reads; persistent configuration directories are
  never enumerated.
* **Fail-closed races.** A file unlinked or replaced between pinning
  and reading yields `missing` or `denied` with a reason, never
  partial or redirected data.
* **Non-Linux platforms fail closed.** The traversal is
  Linux-specific; on any other platform `inventory` exits with an
  error instead of falling back to weaker path-based reads. `--help`
  still works.

Exact guarantees and residual assumptions:

* Guaranteed: no `open()` for I/O ever targets a device-namespace
  path. The only I/O open re-opens an inode already pinned and
  verified as a regular file through `/proc/self/fd`; an inode's
  type cannot change, so a FIFO/device cannot be opened by this
  probe even under a concurrent rename attack.
* Guaranteed: path resolution cannot be redirected by swapping
  directories or symlinks mid-walk, and cannot leave the probe
  root's subtree (absolute targets re-root; `..` targets are
  verified root-bound by inode ancestry before the walk continues).
* Assumed: `/proc` is genuine procfs. A spoofed `/proc` mount could
  redirect one read open before the post-open inode check catches
  it; on stock firmware `/proc` is the kernel's own. The same trust
  backs the canonical `resolved_path` recorded when `..` was
  involved, and the `/proc/self/fd` directory listing used for
  sysfs class enumeration.
* Assumed: the `..` containment proof trusts `(st_dev, st_ino)`
  identity. Two directory entries sharing a pair (possible with
  bind mounts, which share inodes) are treated as the same node —
  a provenance ambiguity, not an escape to different content, since
  the pair denotes the same inode and therefore the same bytes.
* Assumed (readlink fallback only): if the kernel rejected the
  empty-path `readlinkat` on a pinned symlink fd (supported since
  Linux 2.6.39), a rename race swapping the symlink away and back
  could misreport the target string. The subsequent walk stays
  root-confined either way — this can misreport, never escape.

Never done by this probe: opening any UART, I2C, TEE, watchdog or
block device; writes of any kind; GPIO/PWM/baud/power changes;
running vendor helper programs; network access; credential, pool,
shadow, key or serial dumping (only `FIRMWARE_VERSION` is read
from `/etc/microbt_release`).

## Read whitelist

Read as text (bounded, provenance-recorded):

| Path | Purpose |
| --- | --- |
| `/proc/cpuinfo` | SoC hardware line, core count |
| `/proc/cmdline` | console, `isolcpus`, `hw_name`, `hw_version` |
| `/proc/sys/kernel/osrelease` | kernel release |
| `/proc/device-tree/model` | device-tree model string |
| `/tmp/platform.ini` | selected platform config (else computed) |
| `/etc/config/platform/*` | computed platform candidates |
| `/tmp/eeprom/{miner_type,chip_data,bin_version}` | board identity |
| `/tmp/miner_type` | stock boot-time model detection |
| `/etc/config/btminer` | active UCI profile (via symlink) |
| `/etc/config/powers` | symlink target name only |
| `/etc/microbt_release` | `FIRMWARE_VERSION` only |
| `/data/user_cfg` | `[common]` power settings |
| `/data/local_cfg` | voltage/frequency calibration buckets |
| `/proc/<pid>/comm` | quiet; no provenance record |
| `/sys/class/thermal*/…` | SoC thermal zones |
| `/sys/class/hwmon*/…` | hwmon names and temperature inputs |
| `/proc/tty/driver/{uart,serial}` | UART counters, fallback serial |
| `/sys/bitmicro/power/{name,model}` | PSU identity |
| `/sys/bitmicro/keepalive/enable` | kernel keepalive flag |

Stat/lstat only (never opened): `/dev/ttyS0`-`ttyS4`,
`/dev/i2c-4`, `/dev/i2c-10`, `/dev/tee0`, `/dev/teepriv0`,
`/dev/watchdog0`, and the 12 M64 model profile-file candidates
under `/etc/config`.

## JSON shape (sketch)

```json
{
  "schema": "mujina-m64-probe/1",
  "controller": { "soc": { "hardware": "sun50iw9",
    "family": "h616" }, "matches_compiled_m64_model": true,
    "cmdline": { "console": "ttyS0,115200", "isolcpus": [1,2,3] } },
  "stock_config": { "btminer": { "miner_type": "M64VL20",
    "chip_id": "bt1980", "is_generic_fallback": false,
    "slot_groups": [[0,1],[2,3]] }, "board_identity": { } },
  "chain_topology": { "source": "active_slot_link",
    "slots": [ { "slot": 0, "uart": "/dev/ttyS1",
      "physical_board": 0, "reset_gpio": 201 } ] },
  "stock_processes": { "hardware_owners": [], "daemons": [] },
  "device_nodes": [ { "path": "/dev/ttyS1", "role": {
    "chain_uart": { "slot": 0 } }, "exists": true } ],
  "runtime_inventory": { "psu_identity": { "status":
    "sentinel_unavailable" } },
  "capabilities": { "uart_chain_discovery": { "not_implemented": {
    "reason": "…" } } },
  "provenance": { "files": [], "parse_warnings": [],
    "noatime_fallbacks": [] },
  "notes": [ "…honest caveats, e.g. that a fallback profile or a
    device node is not evidence of attached hardware…" ]
}
```

## Tests

* `src/board/m64/parse.rs` — stock UCI/INI/release parsers against
  verbatim stock file contents (`btminer.m64.vl20`,
  `btminer.common`, `H616.CB6.V5` platform).
* `src/board/m64/safefs.rs` — the pinned traversal: overlay symlink
  re-rooting, escape prevention, FIFO/socket/directory refusals
  (direct, symlinked, and as intermediate components), requested-path
  `..` refusal plus root-bound symlink-target `..` (contained reads,
  escaping climbs, sysfs-style class links), symlink loops,
  oversize/UTF-8 refusals, `lstat` reporting, `O_NOATIME` fallback
  recording.
* `src/board/m64.rs` — full-report tests: stock VL20 topology,
  Sorting-fallback confusion, empty root, Zynq mismatch, PSU
  sentinels, malformed inputs, computed platform.
* `tests/m64_probe.rs` — binary contract: JSON output shape,
  fallback vs attached hardware, missing root (exit 1), no-args
  help (exit 2), `--help` (exit 0), unknown subcommand (exit 2).

All tests run against filesystem fixtures; none touch hardware.
The non-regular-node tests use FIFOs and unix sockets, which an
incorrect implementation would either hang on (FIFO with no
writer) or open — the pinned traversal refuses them before any
I/O-capable open.

### Validation record, 2026-11-03

On the development host with Rust 1.93.1:

* Package tests: 573 library tests passed, with 10 ignored hardware
  or external-pool tests; the six probe integration tests passed.
* The separate BT1980 capture replay ran with its capture-directory
  variable set: all three real-corpus checks passed.
* Formatting and the project's required release Clippy command
  (`cargo clippy --release --locked -- -D warnings`) passed.
* Python tooling tests passed with Python 3.12 (17 tests), and
  cargo-deny 0.20.2 passed source, ban and license checks.

An additional strict Clippy sweep over test targets found seven
pre-existing warnings in unchanged upstream test/helper code. That
broader sweep is distinct from the passing release lint recipe.
This probe has not been executed on the physical M64; device access
is awaiting a coordinated handoff. The earlier stock-Linux `--help`
validation used a different, upstream-only daemon build.

## Attribution

Topology constants, stock-process detection, PSU sentinel values
and the passive sysfs inventory reuse facts validated by the
standalone controller-only bench run of the M64-cb-tools project
(https://github.com/skot/M64-cb-tools/tree/f1d34e1,
GPL-3.0-or-later, the same license as Mujina), used as reference
evidence only — not as a build dependency. Field semantics come
from the M64 specification set (`M64/spec/02-boot-and-init.md`,
`03-configuration.md`, `06-bt1980-driver.md`) and the retained
stock firmware snapshot.
