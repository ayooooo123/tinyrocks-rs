//! File I/O wrappers with an optional test-only fault-injection hook.
//!
//! When built without `test` or `feature = "fault-injection"`, every helper compiles
//! down to the direct `std::fs` / `std::io` call with zero overhead.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
#[cfg(any(test, feature = "fault-injection"))]
use std::path::PathBuf;

/// Logical storage file role targeted by an I/O operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoTarget {
    Wal,
    Sst,
    Blob,
    Manifest,
    CurrentTmp,
    Current,
    Identity,
    #[cfg(any(test, feature = "fault-injection"))]
    Dir,
}

#[cfg(any(test, feature = "fault-injection"))]
pub mod fault_injection {
    use std::cell::RefCell;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub use super::IoTarget;

    /// Storage I/O syscall boundary intercepted by [`install_hook`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IoOp {
        Write,
        SyncData,
        SyncDir,
        Rename,
        SetLen,
        RemoveFile,
    }

    /// Recorded I/O event passed to the active thread-local fault hook.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct IoEvent {
        pub op: IoOp,
        pub target: IoTarget,
        pub path: PathBuf,
        pub len: Option<usize>,
    }

    /// Action returned by a fault hook for a given [`IoEvent`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FaultAction {
        /// Execute the underlying OS operation normally.
        Continue,
        /// Return an `io::Error` of this kind without executing the OS operation.
        Fail(io::ErrorKind),
        /// For `IoOp::Write` only: write `prefix_bytes` to the real file, then fail.
        ShortWrite {
            prefix_bytes: usize,
            kind: io::ErrorKind,
        },
    }

    type HookFn = Box<dyn FnMut(&IoEvent) -> FaultAction>;

    static ACTIVE_HOOKS: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        static THREAD_HOOK: RefCell<Option<HookFn>> = const { RefCell::new(None) };
    }

    /// RAII guard that removes the thread-local fault hook on drop.
    pub struct FaultGuard {
        prev: Option<HookFn>,
    }

    impl Drop for FaultGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            THREAD_HOOK.with(|slot| {
                *slot.borrow_mut() = prev;
            });
            ACTIVE_HOOKS.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Installs a thread-local fault/observation hook for all TinyRocks file I/O
    /// performed on the current thread until the returned guard is dropped.
    pub fn install_hook<F>(hook: F) -> FaultGuard
    where
        F: FnMut(&IoEvent) -> FaultAction + 'static,
    {
        ACTIVE_HOOKS.fetch_add(1, Ordering::Relaxed);
        let prev = THREAD_HOOK.with(|slot| slot.borrow_mut().replace(Box::new(hook)));
        FaultGuard { prev }
    }

    pub(crate) fn intercept(
        op: IoOp,
        target: IoTarget,
        path: &Path,
        len: Option<usize>,
    ) -> FaultAction {
        if ACTIVE_HOOKS.load(Ordering::Relaxed) == 0 {
            return FaultAction::Continue;
        }
        THREAD_HOOK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(hook) = borrow.as_mut() else {
                return FaultAction::Continue;
            };
            let event = IoEvent {
                op,
                target,
                path: path.to_path_buf(),
                len,
            };
            hook(&event)
        })
    }
}

/// Thin wrapper around [`File`] that routes writes and `sync_data` through the
/// test-only fault hook when enabled.
pub(crate) struct HookedFile {
    file: File,
    #[cfg(any(test, feature = "fault-injection"))]
    path: PathBuf,
    #[cfg(any(test, feature = "fault-injection"))]
    target: IoTarget,
}

impl HookedFile {
    pub(crate) fn new(file: File, path: &Path, target: IoTarget) -> Self {
        #[cfg(not(any(test, feature = "fault-injection")))]
        let _ = (path, target);
        Self {
            file,
            #[cfg(any(test, feature = "fault-injection"))]
            path: path.to_path_buf(),
            #[cfg(any(test, feature = "fault-injection"))]
            target,
        }
    }

    pub(crate) fn sync_data(&self) -> io::Result<()> {
        #[cfg(any(test, feature = "fault-injection"))]
        {
            sync_data(&self.file, &self.path, self.target)
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            sync_data(&self.file, Path::new(""), IoTarget::Wal)
        }
    }

    pub(crate) fn set_len(&self, size: u64) -> io::Result<()> {
        #[cfg(any(test, feature = "fault-injection"))]
        {
            set_len(&self.file, &self.path, self.target, size)
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            set_len(&self.file, Path::new(""), IoTarget::Wal, size)
        }
    }
}

impl Write for HookedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(any(test, feature = "fault-injection"))]
        {
            if buf.is_empty() {
                return Ok(0);
            }
            match fault_injection::intercept(
                fault_injection::IoOp::Write,
                self.target,
                &self.path,
                Some(buf.len()),
            ) {
                fault_injection::FaultAction::Continue => self.file.write(buf),
                fault_injection::FaultAction::Fail(kind) => {
                    Err(io::Error::new(kind, "injected write fault"))
                }
                fault_injection::FaultAction::ShortWrite { prefix_bytes, kind } => {
                    let n = prefix_bytes.min(buf.len());
                    if n > 0 {
                        self.file.write_all(&buf[..n])?;
                    }
                    Err(io::Error::new(kind, "injected short write"))
                }
            }
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            self.file.write(buf)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(unix)]
fn is_unsupported_dir_sync_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    // Check raw OS errnos explicitly because Rust 1.90 maps Darwin ENOTSUP (45) and
    // ENOTTY (25) to ErrorKind::Uncategorized.
    #[cfg(target_vendor = "apple")]
    const UNSUPPORTED_DIR_ERRNOS: &[i32] = &[
        22,  // EINVAL
        25,  // ENOTTY (e.g. AppleVirtIOFS)
        45,  // ENOTSUP (e.g. SMB mounts on Darwin)
        102, // EOPNOTSUPP
    ];
    #[cfg(not(target_vendor = "apple"))]
    const UNSUPPORTED_DIR_ERRNOS: &[i32] = &[
        22, // EINVAL
        25, // ENOTTY
    ];
    err.raw_os_error()
        .is_some_and(|code| UNSUPPORTED_DIR_ERRNOS.contains(&code))
}

#[cfg(target_vendor = "apple")]
fn fsync_fd(file: &File, ignore_unsupported_dir: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn fsync(fd: i32) -> i32;
    }
    loop {
        // SAFETY: `file` owns a valid open file descriptor for the duration of this call.
        let rc = unsafe { fsync(file.as_raw_fd()) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if ignore_unsupported_dir && is_unsupported_dir_sync_error(&err) {
            return Ok(());
        }
        return Err(err);
    }
}

pub(crate) fn sync_data(file: &File, path: &Path, target: IoTarget) -> io::Result<()> {
    #[cfg(any(test, feature = "fault-injection"))]
    match fault_injection::intercept(fault_injection::IoOp::SyncData, target, path, None) {
        fault_injection::FaultAction::Continue => {}
        fault_injection::FaultAction::Fail(kind)
        | fault_injection::FaultAction::ShortWrite { kind, .. } => {
            return Err(io::Error::new(kind, "injected sync_data fault"));
        }
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    let _ = (path, target);
    #[cfg(target_vendor = "apple")]
    {
        // Rust's std `File::sync_data` on Apple only calls `F_FULLFSYNC`. Like LevelDB's
        // `SyncFd`, fall back to `fsync(2)` on any error so filesystems that return
        // `ENOTSUP`, `ENOTTY`, or `EINVAL` for `F_FULLFSYNC` still sync without swallowing
        // genuine `fsync(2)` I/O failures.
        match file.sync_data() {
            Ok(()) => Ok(()),
            Err(_) => fsync_fd(file, false),
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        file.sync_data()
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(any(test, feature = "fault-injection"))]
    match fault_injection::intercept(fault_injection::IoOp::SyncDir, IoTarget::Dir, dir, None) {
        fault_injection::FaultAction::Continue => {}
        fault_injection::FaultAction::Fail(kind)
        | fault_injection::FaultAction::ShortWrite { kind, .. } => {
            return Err(io::Error::new(kind, "injected sync_dir fault"));
        }
    }
    #[cfg(target_vendor = "apple")]
    {
        let d = File::open(dir)?;
        match d.sync_all() {
            Ok(()) => Ok(()),
            Err(_) => fsync_fd(&d, true),
        }
    }
    #[cfg(all(unix, not(target_vendor = "apple")))]
    {
        let d = File::open(dir)?;
        match d.sync_all() {
            Ok(()) => Ok(()),
            Err(err) if is_unsupported_dir_sync_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        // Directory fsync is a POSIX primitive; non-Unix targets do not sync directory handles.
        let _ = dir;
        Ok(())
    }
}

pub(crate) fn rename(from: &Path, to: &Path, target: IoTarget) -> io::Result<()> {
    #[cfg(any(test, feature = "fault-injection"))]
    match fault_injection::intercept(fault_injection::IoOp::Rename, target, to, None) {
        fault_injection::FaultAction::Continue => {}
        fault_injection::FaultAction::Fail(kind)
        | fault_injection::FaultAction::ShortWrite { kind, .. } => {
            return Err(io::Error::new(kind, "injected rename fault"));
        }
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    let _ = target;
    std::fs::rename(from, to)
}

pub(crate) fn set_len(file: &File, path: &Path, target: IoTarget, size: u64) -> io::Result<()> {
    #[cfg(any(test, feature = "fault-injection"))]
    match fault_injection::intercept(
        fault_injection::IoOp::SetLen,
        target,
        path,
        Some(size as usize),
    ) {
        fault_injection::FaultAction::Continue => {}
        fault_injection::FaultAction::Fail(kind)
        | fault_injection::FaultAction::ShortWrite { kind, .. } => {
            return Err(io::Error::new(kind, "injected set_len fault"));
        }
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    let _ = (path, target);
    file.set_len(size)
}

pub(crate) fn remove_file(path: &Path, target: IoTarget) -> io::Result<()> {
    #[cfg(any(test, feature = "fault-injection"))]
    match fault_injection::intercept(fault_injection::IoOp::RemoveFile, target, path, None) {
        fault_injection::FaultAction::Continue => {}
        fault_injection::FaultAction::Fail(kind)
        | fault_injection::FaultAction::ShortWrite { kind, .. } => {
            return Err(io::Error::new(kind, "injected remove_file fault"));
        }
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    let _ = target;
    std::fs::remove_file(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::is_unsupported_dir_sync_error;
    use std::io;

    #[test]
    fn unsupported_dir_sync_errno_classification() {
        assert!(is_unsupported_dir_sync_error(
            &io::Error::from_raw_os_error(22)
        )); // EINVAL
        assert!(is_unsupported_dir_sync_error(
            &io::Error::from_raw_os_error(25)
        )); // ENOTTY
        assert!(is_unsupported_dir_sync_error(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        #[cfg(target_vendor = "apple")]
        assert!(is_unsupported_dir_sync_error(
            &io::Error::from_raw_os_error(45)
        )); // Darwin ENOTSUP
        assert!(!is_unsupported_dir_sync_error(
            &io::Error::from_raw_os_error(5)
        )); // EIO must surface
        assert!(!is_unsupported_dir_sync_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }
}
