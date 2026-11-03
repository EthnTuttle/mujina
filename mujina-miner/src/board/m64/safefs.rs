//! Bounded, read-only filesystem access confined to a probe root.
//!
//! The passive probe must never damage the one physical controller
//! it runs against, so every file access goes through this layer,
//! which enforces:
//!
//! - **Regular files only.** FIFOs, character/block devices, sockets
//!   and directories are never opened for I/O. Their presence can be
//!   reported (see [`SafeFs::stat_node`]), but a hardware open is
//!   outside the probe's lane. Because the final inode is pinned and
//!   type-checked through an `O_PATH` descriptor *before* any read
//!   open, a last-instant swap of the target for a FIFO or device
//!   node is refused without the swap ever being opened.
//! - **Descriptor-pinned traversal.** Paths resolve one component at
//!   a time with `openat(O_PATH | O_NOFOLLOW)` from a root descriptor
//!   opened once at construction. `O_PATH` pins an inode without
//!   opening it, so intermediate directory swaps cannot redirect the
//!   resolution and no component open can block or perform device
//!   I/O. Absolute symlink targets restart at the pinned root
//!   descriptor (which is what makes the stock `/etc -> /data/etc`
//!   overlay and the selected `/etc/config/btminer ->
//!   btminer.<model>` symlinks work against a fixture root).
//!   `..` in a *requested* path is refused outright (no whitelisted
//!   path uses one), while `..` in a symlink target is resolved
//!   through the kernel parent of the pinned directory and accepted
//!   only when an ancestry walk by `(st_dev, st_ino)` proves the
//!   result is still inside the probe root — live sysfs needs this
//!   (`/sys/class/hwmon/hwmonN -> ../../devices/...`). Symlink
//!   chains are capped at [`MAX_SYMLINK_DEPTH`].
//! - **Verified opens.** A file is read only through a re-open of its
//!   pinned inode via `/proc/self/fd` (never by re-resolving the
//!   path), and the reading descriptor's `st_dev`/`st_ino` must still
//!   match the pin. Any discrepancy fails closed.
//! - **Bounded reads.** Files larger than [`MAX_FILE_BYTES`] are
//!   rejected rather than read.
//! - **`O_NOATIME` where possible.** The re-open requests
//!   `O_NOATIME` so probing does not update atime. If the kernel
//!   denies it (file not owned, no `CAP_FOWNER`), the read is retried
//!   without it and the fallback is *reported* through
//!   [`SafeFs::noatime_fallbacks`], never silently accepted.
//!
//! Residual assumptions, stated exactly:
//!
//! - The re-open trusts `/proc` to be genuine procfs. A spoofed `/proc`
//!   mount could redirect one read open; the post-open `st_dev`/
//!   `st_ino` check would catch it and fail closed, but the open
//!   itself would already have happened. On the stock firmware
//!   `/proc` is the kernel's own.
//! - Reading a symlink's target first tries `readlinkat` on the
//!   pinned symlink descriptor (an empty-path read, supported since
//!   the `O_PATH` work in Linux 2.6.39) and otherwise falls back to a
//!   parent-relative read re-verified by inode identity. In the
//!   fallback, a rename race that swaps the symlink away and back
//!   could yield the other symlink's target string; the subsequent
//!   traversal stays root-confined either way, so this can misreport
//!   a target, never escape.
//! - Resolving `..` in a symlink target consults the kernel parent of
//!   a pinned directory, then climbs the ancestry with `O_PATH`
//!   descriptors only (never opened for I/O) until the probe root's
//!   `(st_dev, st_ino)` is found, a filesystem root that is not the
//!   probe root is hit, or the hop budget runs out — the latter two
//!   fail closed. The proof trusts `(st_dev, st_ino)` identity: two
//!   distinct directory entries sharing a pair (possible with bind
//!   mounts, which share inodes) would be treated as the same node,
//!   which is a provenance ambiguity, not an escape to different
//!   content — the pair denotes the same inode and therefore the
//!   same bytes.
//! - When `..` was involved, the recorded `resolved_path` is taken
//!   from the canonical `/proc/self/fd` target of the pinned
//!   descriptor, mapped back under the canonical probe-root prefix
//!   (trusting `/proc` as above); if that mapping fails, a lexical
//!   spelling is recorded instead and may be inaccurate.
//!
//! This layer does not decide *which* paths are acceptable; the
//! caller keeps a finite whitelist.
//!
//! Non-Linux platforms compile this module but every probe operation
//! fails closed with an "unsupported" result: the descriptor-pinned
//! traversal is Linux-specific and no weaker path-based fallback is
//! offered.

use std::path::Path;

use bitcoin::hashes::{Hash as _, sha256};
use serde::Serialize;

#[cfg(target_os = "linux")]
use std::collections::VecDeque;

#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd};

#[cfg(target_os = "linux")]
use rustix::fd::{BorrowedFd, OwnedFd};
#[cfg(target_os = "linux")]
use rustix::fs::{AtFlags, Mode, OFlags, fstat, open, openat, readlinkat, statat};
#[cfg(target_os = "linux")]
use rustix::io::{Errno, read};

/// Largest file the probe will read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Largest number of symlinks followed for one path.
pub const MAX_SYMLINK_DEPTH: usize = 8;

/// Largest number of component resolutions (including symlink
/// expansions) spent on one path, so pathological inputs cannot stall
/// the probe.
#[cfg(target_os = "linux")]
const MAX_COMPONENT_STEPS: usize = 1024;

/// Largest number of parent hops used to prove that a `..` symlink
/// component stayed inside the probe root.
#[cfg(target_os = "linux")]
const MAX_ANCESTRY_HOPS: usize = 128;

// `stat.st_mode` file-type bits (S_IFMT and friends).
#[cfg(target_os = "linux")]
const S_IFMT: u32 = 0o170_000;
#[cfg(target_os = "linux")]
const S_IFREG: u32 = 0o100_000;
#[cfg(target_os = "linux")]
const S_IFLNK: u32 = 0o120_000;
#[cfg(target_os = "linux")]
const S_IFDIR: u32 = 0o040_000;
#[cfg(target_os = "linux")]
const S_IFCHR: u32 = 0o020_000;
#[cfg(target_os = "linux")]
const S_IFBLK: u32 = 0o060_000;
#[cfg(target_os = "linux")]
const S_IFIFO: u32 = 0o010_000;
#[cfg(target_os = "linux")]
const S_IFSOCK: u32 = 0o140_000;

/// What a probe attempt found at one whitelisted path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// The file was read in full.
    Read,
    /// No such file (or a dangling symlink).
    Missing,
    /// The file exists but was not read; the reason says why.
    Denied { reason: String },
}

/// Provenance record for one whitelisted read attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileRecord {
    /// The device-namespace path the probe asked for.
    pub path: String,
    /// The device-namespace path actually read, after symlink
    /// resolution, on success.
    pub resolved_path: Option<String>,
    pub status: FileStatus,
    pub size_bytes: Option<u64>,
    /// Hex SHA-256 of the content read, on success.
    pub sha256: Option<String>,
}

/// The outcome of one bounded read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    Read { text: String, resolved_path: String },
    Missing,
    Denied { reason: String },
}

/// File kind reported by [`SafeFs::stat_node`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    RegularFile,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Unknown,
}

/// Presence and permissions of one node, from pinned `lstat` data
/// only. The node is never opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeInfo {
    pub exists: bool,
    pub kind: Option<FileKind>,
    /// Character/block-device major number.
    pub major: Option<u32>,
    /// Character/block-device minor number.
    pub minor: Option<u32>,
    /// Permission bits, e.g. `0o660`.
    pub mode: Option<u32>,
}

impl NodeInfo {
    fn absent() -> Self {
        NodeInfo {
            exists: false,
            kind: None,
            major: None,
            minor: None,
            mode: None,
        }
    }
}

/// Read-only, root-confined view of a filesystem for the probe.
pub struct SafeFs {
    records: Vec<FileRecord>,
    noatime_fallbacks: Vec<String>,
    /// The pinned probe root, opened once with `O_PATH`. `None` when
    /// the root could not be opened, in which case every operation
    /// fails closed.
    #[cfg(target_os = "linux")]
    root_fd: Option<OwnedFd>,
}

impl SafeFs {
    /// Creates a view confined to `root`. On the controller `root` is
    /// `/`; tests pass a fixture directory.
    pub fn new(root: &Path) -> Self {
        Self {
            records: Vec::new(),
            noatime_fallbacks: Vec::new(),
            #[cfg(target_os = "linux")]
            root_fd: open(
                root,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok(),
        }
    }

    /// Reads one whitelisted path as text, recording provenance.
    pub fn read_text(&mut self, device_path: &str) -> ReadOutcome {
        let outcome = self.read_text_once(device_path);
        self.records.push(FileRecord {
            path: device_path.to_owned(),
            resolved_path: match &outcome {
                ReadOutcome::Read { resolved_path, .. } => Some(resolved_path.clone()),
                _ => None,
            },
            status: match &outcome {
                ReadOutcome::Read { .. } => FileStatus::Read,
                ReadOutcome::Missing => FileStatus::Missing,
                ReadOutcome::Denied { reason } => FileStatus::Denied {
                    reason: reason.clone(),
                },
            },
            size_bytes: match &outcome {
                ReadOutcome::Read { text, .. } => Some(text.len() as u64),
                _ => None,
            },
            sha256: match &outcome {
                ReadOutcome::Read { text, .. } => Some(sha256_hex(text.as_bytes())),
                _ => None,
            },
        });
        outcome
    }

    /// Reads one path with the same safety rules but *without*
    /// recording provenance. For volatile paths whose identity is not
    /// evidence, such as `/proc/<pid>/comm`.
    pub fn read_text_quiet(&mut self, device_path: &str) -> ReadOutcome {
        self.read_text_once(device_path)
    }

    /// Returns the raw target of a symlink without following it, or
    /// `None` when the path is missing or not a symlink. Intermediate
    /// symlinks are resolved with the same pinned rules as reads.
    #[cfg(target_os = "linux")]
    pub fn readlink_value(&self, device_path: &str) -> Option<String> {
        let (fd, parent, name) = match self.pin(device_path, false) {
            Pin::Node {
                fd, parent, name, ..
            } => (fd, parent, name),
            _ => return None,
        };
        let stat = statat(fd.as_fd(), "", AtFlags::EMPTY_PATH).ok()?;
        if stat.st_mode & S_IFMT != S_IFLNK {
            return None;
        }
        let (parent, name) = (parent?, name?);
        read_target(&parent, &name, fd.as_fd()).ok()
    }

    /// Reports a node from pinned `lstat` data alone; never opens it.
    #[cfg(target_os = "linux")]
    pub fn stat_node(&self, device_path: &str) -> NodeInfo {
        let fd = match self.pin(device_path, false) {
            Pin::Node { fd, .. } => fd,
            _ => return NodeInfo::absent(),
        };
        match statat(fd.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => NodeInfo::from_stat(&stat),
            Err(_) => NodeInfo::absent(),
        }
    }

    /// Sorted entry names of one directory. Intended for volatile
    /// sysfs classes (`/sys/class/thermal`, `/sys/class/hwmon`); the
    /// probe never enumerates persistent configuration directories.
    /// Errors and missing directories yield an empty list.
    #[cfg(target_os = "linux")]
    pub fn children(&self, device_path: &str) -> Vec<String> {
        let fd = match self.pin(device_path, true) {
            Pin::Node { fd, .. } => fd,
            _ => return Vec::new(),
        };
        let stat = match statat(fd.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => stat,
            Err(_) => return Vec::new(),
        };
        if stat.st_mode & S_IFMT != S_IFDIR {
            return Vec::new();
        }
        // List through the pinned descriptor so a path swap cannot
        // redirect the listing.
        let dir = match std::fs::read_dir(format!("/proc/self/fd/{}", fd.as_raw_fd())) {
            Ok(dir) => dir,
            Err(_) => return Vec::new(),
        };
        let mut names: Vec<String> = dir
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Provenance records collected so far.
    pub fn records(&self) -> &[FileRecord] {
        &self.records
    }

    /// Whitelisted paths whose `O_NOATIME` open was denied and whose
    /// atime may therefore have been updated.
    pub fn noatime_fallbacks(&self) -> &[String] {
        &self.noatime_fallbacks
    }

    /// Performs one bounded, root-confined read.
    #[cfg(target_os = "linux")]
    fn read_text_once(&mut self, device_path: &str) -> ReadOutcome {
        let (fd, resolved_path) = match self.pin(device_path, true) {
            Pin::Node { fd, resolved, .. } => (fd, resolved),
            Pin::Missing => return ReadOutcome::Missing,
            Pin::Denied { reason } => return ReadOutcome::Denied { reason },
        };
        // Verify type and size through the pinned descriptor BEFORE
        // any read open: an O_PATH descriptor never performs device
        // I/O and never blocks on a FIFO, so a swapped-in device node
        // is refused here for free.
        let stat = match statat(fd.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => stat,
            Err(error) => {
                return ReadOutcome::Denied {
                    reason: format!("stat pinned file: {error}"),
                };
            }
        };
        if stat.st_mode & S_IFMT != S_IFREG {
            return ReadOutcome::Denied {
                reason: format!(
                    "not a regular file: {:?}",
                    FileKind::from_mode(stat.st_mode)
                ),
            };
        }
        if stat.st_size > 0 && stat.st_size as u64 > MAX_FILE_BYTES {
            return ReadOutcome::Denied {
                reason: format!(
                    "{} bytes exceeds the {}-byte limit",
                    stat.st_size, MAX_FILE_BYTES
                ),
            };
        }
        // Re-open the pinned inode for reading. This never re-resolves
        // the device-namespace path, so intermediate swaps cannot
        // redirect it.
        let (read_fd, noatime_denied) = match reopen_pinned(fd.as_fd()) {
            Ok(pair) => pair,
            Err(ReopenError::Missing) => return ReadOutcome::Missing,
            Err(ReopenError::Denied(reason)) => return ReadOutcome::Denied { reason },
        };
        if noatime_denied {
            self.noatime_fallbacks.push(device_path.to_owned());
        }
        // Post-open identity verification: the reading descriptor
        // must still be the pinned regular-file inode.
        let opened = match fstat(read_fd.as_fd()) {
            Ok(stat) => stat,
            Err(error) => {
                return ReadOutcome::Denied {
                    reason: format!("fstat: {error}"),
                };
            }
        };
        if opened.st_dev != stat.st_dev
            || opened.st_ino != stat.st_ino
            || opened.st_mode & S_IFMT != S_IFREG
        {
            return ReadOutcome::Denied {
                reason: "the file's identity changed while opening it; refusing".to_owned(),
            };
        }
        if opened.st_size > 0 && opened.st_size as u64 > MAX_FILE_BYTES {
            return ReadOutcome::Denied {
                reason: format!(
                    "{} bytes exceeds the {}-byte limit",
                    opened.st_size, MAX_FILE_BYTES
                ),
            };
        }
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let count = match read(read_fd.as_fd(), &mut chunk) {
                Ok(count) => count,
                Err(error) => {
                    return ReadOutcome::Denied {
                        reason: format!("read: {error}"),
                    };
                }
            };
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..count]);
            if bytes.len() as u64 > MAX_FILE_BYTES {
                return ReadOutcome::Denied {
                    reason: format!("content exceeds the {MAX_FILE_BYTES}-byte limit"),
                };
            }
        }
        // /proc and device-tree files may carry trailing NULs.
        let trimmed: &[u8] = match bytes.iter().position(|&b| b == 0) {
            Some(end) => &bytes[..end],
            None => &bytes[..],
        };
        match String::from_utf8(trimmed.to_vec()) {
            Ok(text) => ReadOutcome::Read {
                text,
                resolved_path,
            },
            Err(_) => ReadOutcome::Denied {
                reason: "content is not valid UTF-8".to_owned(),
            },
        }
    }

    /// Performs one bounded read — refused on non-Linux platforms,
    /// where the descriptor-pinned traversal is unavailable.
    #[cfg(not(target_os = "linux"))]
    fn read_text_once(&mut self, _device_path: &str) -> ReadOutcome {
        ReadOutcome::Denied {
            reason: "the passive probe requires Linux O_PATH descriptor traversal".to_owned(),
        }
    }

    /// Walks a device-namespace path to a pinned final node. Every
    /// component is resolved with `openat(O_PATH | O_NOFOLLOW)` from
    /// the previous component's pinned directory descriptor, so no
    /// step of the walk opens a file for I/O and no step can be
    /// redirected by swapping a directory. When `follow_final` is
    /// false the last component is left unresolved (`lstat`
    /// semantics), which is what [`SafeFs::stat_node`] and
    /// [`SafeFs::readlink_value`] need.
    #[cfg(target_os = "linux")]
    fn pin(&self, device_path: &str, follow_final: bool) -> Pin {
        let Some(root_fd) = self.root_fd.as_ref() else {
            return Pin::Denied {
                reason: "the probe root could not be opened".to_owned(),
            };
        };
        let root_stat = match statat(root_fd.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => (stat.st_dev, stat.st_ino),
            Err(error) => {
                return Pin::Denied {
                    reason: format!("stat probe root: {error}"),
                };
            }
        };
        let mut dir = match root_fd.try_clone() {
            Ok(fd) => fd,
            Err(error) => {
                return Pin::Denied {
                    reason: format!("duplicating the probe root: {error}"),
                };
            }
        };
        let mut pending: VecDeque<String> = device_path
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .map(str::to_owned)
            .collect();
        // A `..` in the requested path itself is refused: the
        // whitelist contains none, so one could only be a bug or an
        // injected path. `..` inside symlink targets is different —
        // stock sysfs class links use it — and is handled root-bound
        // in the loop below.
        if pending.iter().any(|component| component == "..") {
            return Pin::Denied {
                reason: "requested paths must not contain `..`".to_owned(),
            };
        }
        // The device-namespace spelling of the resolved path, kept
        // lexically as components are pinned (for provenance). Once a
        // `..` has been resolved the lexical spelling may be wrong, so
        // `dotdot` switches provenance to canonical pinned paths.
        let mut logical: Vec<String> = Vec::new();
        let mut dotdot = false;
        if pending.is_empty() {
            return Pin::Node {
                fd: dir,
                parent: None,
                name: None,
                resolved: "/".to_owned(),
            };
        }
        let mut depth = 0usize;
        let mut budget = MAX_COMPONENT_STEPS;
        while let Some(name) = pending.pop_front() {
            if budget == 0 {
                return Pin::Denied {
                    reason: format!("path exceeds {MAX_COMPONENT_STEPS} component resolutions"),
                };
            }
            budget -= 1;
            if name == ".." {
                // Reachable only from symlink expansions; the requested
                // path was pre-checked above. Take the kernel parent of
                // the pinned directory, then prove containment before
                // the walk continues from it.
                let parent_fd = match openat(
                    dir.as_fd(),
                    "..",
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(error) => {
                        return Pin::Denied {
                            reason: format!("resolving `..`: {error}"),
                        };
                    }
                };
                if !within_root(&parent_fd, root_stat) {
                    return Pin::Denied {
                        reason: "symlink target escapes the probe root via `..`".to_owned(),
                    };
                }
                dotdot = true;
                logical.pop();
                if pending.is_empty() {
                    let resolved = resolved_display(&parent_fd, root_fd, dotdot, &logical);
                    return Pin::Node {
                        fd: parent_fd,
                        parent: None,
                        name: None,
                        resolved,
                    };
                }
                dir = parent_fd;
                continue;
            }
            let is_final = pending.is_empty();
            let node_fd = match openat(
                dir.as_fd(),
                name.as_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Pin::Missing,
                Err(Errno::NOTDIR) => {
                    return Pin::Denied {
                        reason: format!("component {name:?} is not a directory"),
                    };
                }
                Err(error) => {
                    return Pin::Denied {
                        reason: format!("openat {name:?}: {error}"),
                    };
                }
            };
            logical.push(name.clone());
            let stat = match statat(node_fd.as_fd(), "", AtFlags::EMPTY_PATH) {
                Ok(stat) => stat,
                Err(error) => {
                    return Pin::Denied {
                        reason: format!("stat pinned component {name:?}: {error}"),
                    };
                }
            };
            let is_symlink = stat.st_mode & S_IFMT == S_IFLNK;
            if is_symlink && (follow_final || !is_final) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Pin::Denied {
                        reason: format!("more than {MAX_SYMLINK_DEPTH} symlinks"),
                    };
                }
                let target = match read_target(&dir, &name, node_fd.as_fd()) {
                    Ok(target) => target,
                    Err(TargetError::Missing) => return Pin::Missing,
                    Err(TargetError::Denied(reason)) => return Pin::Denied { reason },
                };
                // Drop the symlink's own name from the logical path;
                // the expansion components re-derive it as they are
                // pinned.
                logical.pop();
                if target.starts_with('/') {
                    // An absolute target restarts at the pinned probe
                    // root; the walk can never leave the root's
                    // subtree.
                    dir = match root_fd.try_clone() {
                        Ok(fd) => fd,
                        Err(error) => {
                            return Pin::Denied {
                                reason: format!("duplicating the probe root: {error}"),
                            };
                        }
                    };
                    logical.clear();
                }
                let mut expanded: VecDeque<String> = target
                    .split('/')
                    .filter(|component| !component.is_empty() && *component != ".")
                    .map(str::to_owned)
                    .collect();
                if expanded.is_empty() {
                    // The symlink resolved to "/" or ".": the resolved
                    // node is the current directory.
                    if pending.is_empty() {
                        let resolved = resolved_display(&dir, root_fd, dotdot, &logical);
                        return Pin::Node {
                            fd: dir,
                            parent: None,
                            name: None,
                            resolved,
                        };
                    }
                    continue;
                }
                expanded.extend(pending);
                pending = expanded;
            } else {
                // A concrete node: directory, regular file, FIFO,
                // device, socket, or a final symlink left unfollowed.
                // Intermediate components must be directories.
                if stat.st_mode & S_IFMT != S_IFDIR && !is_final {
                    return Pin::Denied {
                        reason: format!("component {name:?} is not a directory"),
                    };
                }
                if is_final {
                    let resolved = resolved_display(&node_fd, root_fd, dotdot, &logical);
                    return Pin::Node {
                        fd: node_fd,
                        parent: Some(dir),
                        name: Some(name),
                        resolved,
                    };
                }
                dir = node_fd;
            }
        }
        // Reached only when the queue emptied without a final return
        // (an empty symlink expansion or an empty path); defensive.
        let resolved = resolved_display(&dir, root_fd, dotdot, &logical);
        Pin::Node {
            fd: dir,
            parent: None,
            name: None,
            resolved,
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl SafeFs {
    /// Symlink inspection is unavailable off Linux; fail closed.
    pub fn readlink_value(&self, _device_path: &str) -> Option<String> {
        None
    }

    /// Node inspection is unavailable off Linux; fail closed.
    pub fn stat_node(&self, _device_path: &str) -> NodeInfo {
        NodeInfo::absent()
    }

    /// Directory listing is unavailable off Linux; fail closed.
    pub fn children(&self, _device_path: &str) -> Vec<String> {
        Vec::new()
    }
}

/// The result of pinning the final node of a device-namespace path.
#[cfg(target_os = "linux")]
enum Pin {
    /// The pinned final node and its device-namespace resolved path.
    Node {
        fd: OwnedFd,
        /// The directory containing the final component and the
        /// component's name, for re-reading a final symlink's target
        /// safely. `None` when the path resolved to the probe root.
        parent: Option<OwnedFd>,
        name: Option<String>,
        resolved: String,
    },
    Missing,
    Denied {
        reason: String,
    },
}

/// Reads the target of a pinned symlink.
#[cfg(target_os = "linux")]
fn read_target(dir: &OwnedFd, name: &str, pin: BorrowedFd<'_>) -> Result<String, TargetError> {
    // Preferred: read through the pinned symlink descriptor itself
    // (an empty-path readlinkat, allowed on O_PATH descriptors since
    // Linux 2.6.39). Kernels that do not support it answer ENOENT and
    // the verified fallback below runs instead.
    match readlinkat(pin, "", Vec::new()) {
        Ok(target) => return Ok(target.to_string_lossy().into_owned()),
        Err(Errno::NOENT) => {}
        Err(error) => return Err(TargetError::Denied(format!("readlinkat: {error}"))),
    }
    // Fallback: read by name relative to the pinned parent directory,
    // then re-pin the same name and require the identical inode. Any
    // replacement in between fails closed.
    let target = match readlinkat(dir.as_fd(), name, Vec::new()) {
        Ok(target) => target.to_string_lossy().into_owned(),
        Err(Errno::NOENT) => return Err(TargetError::Missing),
        Err(Errno::INVAL) => {
            return Err(TargetError::Denied(format!(
                "{name:?} stopped being a symlink while it was read"
            )));
        }
        Err(error) => return Err(TargetError::Denied(format!("readlinkat {name:?}: {error}"))),
    };
    let repin = match openat(
        dir.as_fd(),
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(TargetError::Missing),
        Err(error) => return Err(TargetError::Denied(format!("re-pinning {name:?}: {error}"))),
    };
    let pinned_stat = statat(pin, "", AtFlags::EMPTY_PATH)
        .map_err(|error| TargetError::Denied(format!("stat pinned symlink: {error}")))?;
    let repin_stat = statat(repin.as_fd(), "", AtFlags::EMPTY_PATH)
        .map_err(|error| TargetError::Denied(format!("stat re-pinned symlink: {error}")))?;
    if pinned_stat.st_dev != repin_stat.st_dev || pinned_stat.st_ino != repin_stat.st_ino {
        return Err(TargetError::Denied(format!(
            "{name:?} was replaced while its target was read; refusing"
        )));
    }
    Ok(target)
}

#[cfg(target_os = "linux")]
enum TargetError {
    Missing,
    Denied(String),
}

/// Re-opens a pinned regular-file inode for reading through
/// `/proc/self/fd`, so the open cannot be redirected by swapping
/// anything in the device-namespace path.
#[cfg(target_os = "linux")]
fn reopen_pinned(pin: BorrowedFd<'_>) -> Result<(OwnedFd, bool), ReopenError> {
    let path = format!("/proc/self/fd/{}", pin.as_raw_fd());
    // O_NOFOLLOW must NOT be set: /proc/self/fd/N is a magic symlink
    // by construction. O_NONBLOCK is a secondary guard only — the
    // pin was already verified to be a regular file, and regular
    // files ignore O_NONBLOCK.
    let base = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    match open(&path, base | OFlags::NOATIME, Mode::empty()) {
        Ok(fd) => Ok((fd, false)),
        Err(Errno::NOENT) => Err(ReopenError::Missing),
        Err(Errno::PERM) => {
            // O_NOATIME was denied (file not owned, no CAP_FOWNER).
            // Retry once without it and report the fallback; a
            // genuine permission problem fails this attempt too.
            match open(&path, base, Mode::empty()) {
                Ok(fd) => Ok((fd, true)),
                Err(Errno::NOENT) => Err(ReopenError::Missing),
                Err(error) => Err(ReopenError::Denied(format!(
                    "re-opening the pinned file: {error}"
                ))),
            }
        }
        Err(error) => Err(ReopenError::Denied(format!(
            "re-opening the pinned file: {error}"
        ))),
    }
}

#[cfg(target_os = "linux")]
enum ReopenError {
    /// The pinned inode went away before the re-open (unlinked
    /// mid-probe, or `/proc` is not mounted).
    Missing,
    Denied(String),
}

#[cfg(target_os = "linux")]
impl FileKind {
    /// Classifies a file from its `st_mode` value.
    fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFREG => FileKind::RegularFile,
            S_IFLNK => FileKind::Symlink,
            S_IFDIR => FileKind::Directory,
            S_IFCHR => FileKind::CharDevice,
            S_IFBLK => FileKind::BlockDevice,
            S_IFIFO => FileKind::Fifo,
            S_IFSOCK => FileKind::Socket,
            _ => FileKind::Unknown,
        }
    }
}

#[cfg(target_os = "linux")]
impl NodeInfo {
    fn from_stat(stat: &rustix::fs::Stat) -> Self {
        let kind = FileKind::from_mode(stat.st_mode);
        let (major, minor) = match kind {
            FileKind::CharDevice | FileKind::BlockDevice => {
                (decode_major(stat.st_rdev), decode_minor(stat.st_rdev))
            }
            _ => (None, None),
        };
        NodeInfo {
            exists: true,
            kind: Some(kind),
            major,
            minor,
            mode: Some(stat.st_mode & 0o777),
        }
    }
}

/// Rebuilds the device-namespace spelling of a resolved path from
/// its pinned logical components.
#[cfg(target_os = "linux")]
fn device_namespace(logical: &[String]) -> String {
    if logical.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", logical.join("/"))
    }
}

/// Proves that `fd` lies inside the probe root by climbing the
/// kernel parent chain with `O_PATH` descriptors until the root's
/// `(st_dev, st_ino)` pair is found. Returns `false` when a
/// filesystem root that is not the probe root is reached first, or
/// when the hop budget runs out — either way the caller fails
/// closed.
#[cfg(target_os = "linux")]
fn within_root(fd: &OwnedFd, root: (u64, u64)) -> bool {
    let mut current = match fd.try_clone() {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    for _ in 0..MAX_ANCESTRY_HOPS {
        let stat = match statat(current.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => stat,
            Err(_) => return false,
        };
        if (stat.st_dev, stat.st_ino) == root {
            return true;
        }
        let parent = match openat(
            current.as_fd(),
            "..",
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return false,
        };
        let parent_stat = match statat(parent.as_fd(), "", AtFlags::EMPTY_PATH) {
            Ok(stat) => stat,
            Err(_) => return false,
        };
        if (parent_stat.st_dev, parent_stat.st_ino) == (stat.st_dev, stat.st_ino) {
            // `..` of a filesystem root resolves to itself and this
            // root is not the probe root: the node is outside.
            return false;
        }
        current = parent;
    }
    false
}

/// Builds the provenance path for a pinned node. While no `..` was
/// resolved, the lexically tracked components are exact. Once a `..`
/// was resolved the lexical spelling can be wrong (the kernel parent
/// is authoritative), so the canonical `/proc/self/fd` target of the
/// pinned descriptor is preferred, mapped back into device-namespace
/// form by stripping the canonical probe-root prefix; if that fails,
/// the canonical (possibly host) path is recorded as the honest
/// answer, and only a failing `read_link` falls back to lexical.
#[cfg(target_os = "linux")]
fn resolved_display(fd: &OwnedFd, root_fd: &OwnedFd, dotdot: bool, logical: &[String]) -> String {
    if !dotdot {
        return device_namespace(logical);
    }
    let canonical = |fd: &OwnedFd| std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    if let (Ok(node), Ok(root)) = (canonical(fd), canonical(root_fd)) {
        if let Ok(suffix) = node.strip_prefix(&root) {
            let parts: Vec<String> = suffix
                .components()
                .map(|component| component.as_os_str().to_string_lossy().into_owned())
                .collect();
            return device_namespace(&parts);
        }
        return node.to_string_lossy().into_owned();
    }
    device_namespace(logical)
}

/// Decodes a device `rdev` into its major number (gnu_dev_major).
#[cfg(target_os = "linux")]
fn decode_major(rdev: u64) -> Option<u32> {
    u32::try_from(((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff_u64)).ok()
}

/// Decodes a device `rdev` into its minor number (gnu_dev_minor).
#[cfg(target_os = "linux")]
fn decode_minor(rdev: u64) -> Option<u32> {
    u32::try_from((rdev & 0xff) | ((rdev >> 12) & !0xff_u64)).ok()
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha256::Hash::hash(bytes).to_string()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use nix::unistd::mkfifo;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("mujina-m64-safefs-{}-{name}", std::process::id()));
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

        fn put_bytes(&self, device_path: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(device_path.trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            path
        }

        fn fifo(&self, device_path: &str) -> PathBuf {
            let path = self.0.join(device_path.trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
            path
        }

        fn fs(&self) -> SafeFs {
            SafeFs::new(&self.0)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_regular_files_with_provenance() {
        let fixture = Fixture::new("regular");
        fixture.put("/etc/config/btminer.common", "config btminer 'default'\n");
        let mut safe = fixture.fs();
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/etc/config/btminer.common")
        else {
            panic!("expected a successful read");
        };
        assert!(text.contains("btminer"));
        assert_eq!(resolved_path, "/etc/config/btminer.common");
        let record = &safe.records()[0];
        assert_eq!(record.status, FileStatus::Read);
        assert_eq!(record.size_bytes, Some(25));
        assert_eq!(
            record.sha256.as_deref(),
            Some(sha256_hex(text.as_bytes()).as_str())
        );
        assert!(safe.noatime_fallbacks().is_empty());
    }

    #[test]
    fn stock_etc_to_data_overlay_resolves_inside_the_root() {
        let fixture = Fixture::new("overlay");
        let host_path = fixture.put("/data/etc/config/btminer.common", "payload\n");
        // The stock overlay uses an absolute symlink; inside a fixture
        // it must re-root instead of touching the host /data.
        symlink("/data/etc", fixture.0.join("etc")).unwrap();
        symlink(
            "btminer.common",
            host_path.parent().unwrap().join("btminer"),
        )
        .unwrap();
        let mut safe = fixture.fs();
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/etc/config/btminer")
        else {
            panic!("expected a successful read through the overlay");
        };
        assert_eq!(text, "payload\n");
        // The device-namespace resolution names the real stock path.
        assert_eq!(resolved_path, "/data/etc/config/btminer.common");
    }

    #[test]
    fn absolute_symlink_cannot_escape_the_fixture_root() {
        let fixture = Fixture::new("escape");
        fixture.put("/etc/inner", "fixture content\n");
        // Points at /etc/inner on the *host*; the re-rooting must read
        // the fixture's copy instead.
        let config = fixture.put("/etc/config/btminer", "should be shadowed\n");
        fs::remove_file(&config).unwrap();
        symlink("/etc/inner", &config).unwrap();
        let mut safe = fixture.fs();
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/etc/config/btminer")
        else {
            panic!("expected the re-rooted read");
        };
        assert_eq!(text, "fixture content\n");
        assert_eq!(resolved_path, "/etc/inner");
    }

    #[test]
    fn symlink_loops_are_denied() {
        let fixture = Fixture::new("loop");
        let dir = fixture.0.join("etc/config");
        fs::create_dir_all(&dir).unwrap();
        symlink("btminer", dir.join("btminer2")).unwrap();
        symlink("btminer2", dir.join("btminer")).unwrap();
        let mut safe = fixture.fs();
        match safe.read_text("/etc/config/btminer") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("symlinks"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn fifos_directories_and_missing_paths_are_never_opened() {
        let fixture = Fixture::new("nonregular");
        fixture.fifo("/dev/ttyS1");
        fs::create_dir_all(fixture.0.join("etc/config")).unwrap();

        let mut safe = fixture.fs();
        match safe.read_text("/dev/ttyS1") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("regular"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
        match safe.read_text("/etc/config") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("regular"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
        assert_eq!(safe.read_text("/etc/config/absent"), ReadOutcome::Missing);
    }

    #[test]
    fn final_fifo_reached_via_symlink_is_denied_without_opening() {
        // A FIFO with no writer blocks any plain open(O_RDONLY); if
        // the implementation ever opened the target, this test would
        // hang instead of finish. The pinned traversal must refuse the
        // swapped-in FIFO before any open, even when it is reached
        // through a symlink.
        let fixture = Fixture::new("fifo-link");
        let dir = fixture.0.join("etc/config");
        fs::create_dir_all(&dir).unwrap();
        mkfifo(&dir.join("real"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        symlink("real", dir.join("btminer")).unwrap();
        let mut safe = fixture.fs();
        match safe.read_text("/etc/config/btminer") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("regular"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn sockets_are_refused_without_opening() {
        // A unix socket is another non-regular final node; opening it
        // would fail with ENXIO, but the probe must never get that
        // far.
        let fixture = Fixture::new("socket");
        fs::create_dir_all(fixture.0.join("dev")).unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(fixture.0.join("dev/socket")).unwrap();
        let mut safe = fixture.fs();
        match safe.read_text("/dev/socket") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("regular"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
        let node = safe.stat_node("/dev/socket");
        assert_eq!(node.kind, Some(FileKind::Socket));
    }

    #[test]
    fn dotdot_in_requested_paths_is_refused() {
        let fixture = Fixture::new("dotdot-requested");
        fixture.put("/etc/config/btminer.common", "x\n");
        let mut safe = fixture.fs();
        match safe.read_text("/etc/../etc/config/btminer.common") {
            ReadOutcome::Denied { reason } => assert!(reason.contains(".."), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn dotdot_symlink_targets_resolve_only_within_the_root() {
        let fixture = Fixture::new("dotdot-link");
        fs::create_dir_all(fixture.0.join("data")).unwrap();
        fs::create_dir_all(fixture.0.join("target")).unwrap();
        fs::write(fixture.0.join("target/payload"), "p\n").unwrap();
        // From /data, `..` is the fixture root: contained.
        symlink("../target/payload", fixture.0.join("data/link")).unwrap();
        // Climbing past the fixture root must fail closed.
        symlink("../../../etc/passwd", fixture.0.join("data/escape")).unwrap();
        let mut safe = fixture.fs();
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/data/link")
        else {
            panic!("expected the contained `..` target to read");
        };
        assert_eq!(text, "p\n");
        // Provenance switches to the canonical pinned path once `..`
        // was involved; mapped back under the root it names the real
        // destination, not the lexical guess.
        assert_eq!(resolved_path, "/target/payload");
        match safe.read_text("/data/escape") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("escapes"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn sysfs_style_dotdot_class_links_resolve() {
        // Live sysfs class entries are symlinks that climb with `..`
        // (`/sys/class/hwmon/hwmonN -> ../../devices/...`); the probe
        // must resolve them, staying root-bound.
        let fixture = Fixture::new("sysfs-dotdot");
        let hwmon = fixture.put("/sys/devices/platform/soc/hwmon/temp1_input", "41000\n");
        assert_eq!(hwmon.file_name().unwrap(), "temp1_input");
        fs::create_dir_all(fixture.0.join("sys/class/hwmon")).unwrap();
        symlink(
            "../../devices/platform/soc/hwmon",
            fixture.0.join("sys/class/hwmon/hwmon5"),
        )
        .unwrap();
        let mut safe = fixture.fs();
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/sys/class/hwmon/hwmon5/temp1_input")
        else {
            panic!("expected the sysfs-style class link to read");
        };
        assert_eq!(text, "41000\n");
        assert_eq!(resolved_path, "/sys/devices/platform/soc/hwmon/temp1_input");
        // The link itself still reports its raw target.
        assert_eq!(
            safe.readlink_value("/sys/class/hwmon/hwmon5"),
            Some("../../devices/platform/soc/hwmon".to_owned())
        );
        assert_eq!(safe.children("/sys/class/hwmon"), vec!["hwmon5"]);
    }

    #[test]
    fn intermediate_components_must_be_directories() {
        // A regular file where a directory is required.
        let fixture = Fixture::new("intermediate");
        fixture.put("/etc/config", "not a directory\n");
        let mut safe = fixture.fs();
        match safe.read_text("/etc/config/btminer") {
            ReadOutcome::Denied { reason } => {
                assert!(reason.contains("not a directory"), "{reason}")
            }
            other => panic!("expected a denial, got {other:?}"),
        }
        // A symlinked FIFO in the middle of the path is likewise
        // refused before anything is opened.
        let fixture2 = Fixture::new("intermediate-fifo");
        let dir = fixture2.0.join("etc");
        fs::create_dir_all(&dir).unwrap();
        mkfifo(&dir.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        symlink("pipe", dir.join("config")).unwrap();
        let mut safe2 = fixture2.fs();
        match safe2.read_text("/etc/config/btminer") {
            ReadOutcome::Denied { reason } => {
                assert!(reason.contains("not a directory"), "{reason}")
            }
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn symlink_to_root_resolves_within_the_root() {
        let fixture = Fixture::new("link-root");
        fixture.put("/data/payload", "payload\n");
        symlink("/", fixture.0.join("link")).unwrap();
        symlink("/data/payload", fixture.0.join("file")).unwrap();
        let mut safe = fixture.fs();
        match safe.read_text("/link") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("regular"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
        let ReadOutcome::Read {
            text,
            resolved_path,
        } = safe.read_text("/file")
        else {
            panic!("expected a read through the absolute symlink")
        };
        assert_eq!(text, "payload\n");
        assert_eq!(resolved_path, "/data/payload");
        assert_eq!(safe.children("/link"), vec!["data", "file", "link"]);
    }

    #[test]
    fn oversized_and_non_utf8_files_are_denied() {
        let fixture = Fixture::new("oversize");
        fixture.put("/data/local_cfg", &"x".repeat(MAX_FILE_BYTES as usize + 1));
        fixture.put_bytes("/data/raw", &[0xff, 0xfe, b' ', b'n', b'o', b't']);
        let mut safe = fixture.fs();
        match safe.read_text("/data/local_cfg") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("limit"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
        match safe.read_text("/data/raw") {
            ReadOutcome::Denied { reason } => assert!(reason.contains("UTF-8"), "{reason}"),
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn proc_style_files_allow_trailing_nuls() {
        let fixture = Fixture::new("nul");
        fixture.put("/proc/device-tree/model", "M64 VL20\0");
        let mut safe = fixture.fs();
        let ReadOutcome::Read { text, .. } = safe.read_text("/proc/device-tree/model") else {
            panic!("expected a successful read");
        };
        assert_eq!(text, "M64 VL20");
    }

    #[test]
    fn stat_node_reports_kind_without_opening() {
        let fixture = Fixture::new("stat");
        fixture.fifo("/dev/ttyS1");
        let safe = fixture.fs();
        let node = safe.stat_node("/dev/ttyS1");
        assert!(node.exists);
        assert_eq!(node.kind, Some(FileKind::Fifo));
        assert_eq!(node.mode, Some(0o700));
        let missing = safe.stat_node("/dev/ttyS4");
        assert!(!missing.exists);
        assert_eq!(missing.kind, None);
    }

    #[test]
    fn children_are_sorted_and_missing_directories_are_empty() {
        let fixture = Fixture::new("children");
        fixture.put("/sys/class/thermal/thermal_zone1/temp", "40000\n");
        fixture.put("/sys/class/thermal/thermal_zone0/temp", "41000\n");
        let safe = fixture.fs();
        assert_eq!(
            safe.children("/sys/class/thermal"),
            vec!["thermal_zone0", "thermal_zone1"]
        );
        assert!(safe.children("/sys/class/hwmon").is_empty());
    }

    #[test]
    fn readlink_value_reports_the_target_without_following() {
        let fixture = Fixture::new("readlink");
        let dir = fixture.0.join("etc/config");
        fs::create_dir_all(&dir).unwrap();
        symlink("btminer.m64.vl20", dir.join("btminer")).unwrap();
        let safe = fixture.fs();
        assert_eq!(
            safe.readlink_value("/etc/config/btminer"),
            Some("btminer.m64.vl20".to_owned())
        );
        assert_eq!(safe.readlink_value("/etc/config/powers"), None);
    }
}
