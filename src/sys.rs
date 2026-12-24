//! Minimal, audited OS FFI for signals, Windows Job Objects, CSPRNG, and stderr logging.
#![deny(unsafe_op_in_unsafe_fn)]

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sync_util::CancelToken;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn init_logging() {
    let raw = std::env::var("RUST_LOG").unwrap_or_default();
    let lower = raw.trim().to_ascii_lowercase();
    let level = match lower.as_str() {
        "off" => 0,
        "error" => LogLevel::Error as u8,
        "warn" | "warning" => LogLevel::Warn as u8,
        "debug" => LogLevel::Debug as u8,
        "trace" => LogLevel::Trace as u8,
        "info" | "" => LogLevel::Info as u8,
        s => {
            if s.contains("trace") {
                LogLevel::Trace as u8
            } else if s.contains("debug") {
                LogLevel::Debug as u8
            } else if s.contains("warn") {
                LogLevel::Warn as u8
            } else if s.contains("error") {
                LogLevel::Error as u8
            } else {
                LogLevel::Info as u8
            }
        }
    };
    LOG_LEVEL.store(level, Ordering::Relaxed);
}

pub fn log_enabled(level: LogLevel) -> bool {
    LOG_LEVEL.load(Ordering::Relaxed) >= level as u8
}

pub fn log_line(level: LogLevel, msg: &str) {
    if !log_enabled(level) {
        return;
    }
    let tag = match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
        LogLevel::Trace => "TRACE",
    };
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let ms = dur.subsec_millis();
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{secs}.{ms:03} [{tag}] {msg}");
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        if $crate::sys::log_enabled($crate::sys::LogLevel::Error) {
            $crate::sys::log_line($crate::sys::LogLevel::Error, &format!($($arg)*));
        }
    };
}
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        if $crate::sys::log_enabled($crate::sys::LogLevel::Warn) {
            $crate::sys::log_line($crate::sys::LogLevel::Warn, &format!($($arg)*));
        }
    };
}
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        if $crate::sys::log_enabled($crate::sys::LogLevel::Info) {
            $crate::sys::log_line($crate::sys::LogLevel::Info, &format!($($arg)*));
        }
    };
}
#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::sys::log_enabled($crate::sys::LogLevel::Debug) {
            $crate::sys::log_line($crate::sys::LogLevel::Debug, &format!($($arg)*));
        }
    };
}

static SIGNAL_FLAG: AtomicBool = AtomicBool::new(false);
static SIGNAL_TOKEN: OnceLock<Arc<CancelToken>> = OnceLock::new();

pub fn install_signal_handler(token: Arc<CancelToken>) -> Result<(), String> {
    let _ = SIGNAL_TOKEN.set(token);
    platform::install_signal_handler()
}

#[allow(dead_code)]
pub fn signal_received() -> bool {
    SIGNAL_FLAG.load(Ordering::SeqCst)
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
    platform::random_bytes(out)
}

/// Optional Windows Job Object handle that terminates assigned child workers
/// automatically when this coordinator process exits or is killed.
#[cfg(windows)]
pub struct ChildJob {
    handle: *mut core::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for ChildJob {}
#[cfg(windows)]
unsafe impl Sync for ChildJob {}

#[cfg(windows)]
impl ChildJob {
    pub fn new_kill_on_close() -> Option<Self> {
        platform::create_kill_on_close_job().map(|handle| Self { handle })
    }

    pub fn assign_pid(&self, pid: u32) {
        platform::assign_pid_to_job(self.handle, pid);
    }
}

#[cfg(windows)]
impl Drop for ChildJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            platform::close_handle(self.handle);
        }
    }
}

#[cfg(not(windows))]
pub struct ChildJob;

#[cfg(not(windows))]
impl ChildJob {
    pub fn new_kill_on_close() -> Option<Self> {
        Some(Self)
    }

    pub fn assign_pid(&self, _pid: u32) {}
}

#[cfg(windows)]
mod platform {
    use super::{SIGNAL_FLAG, SIGNAL_TOKEN};
    use core::ffi::c_void;
    use std::sync::atomic::Ordering;

    type Handle = *mut c_void;
    type Bool = i32;
    type Dword = u32;
    type NtStatus = i32;

    const CTRL_C_EVENT: Dword = 0;
    const CTRL_BREAK_EVENT: Dword = 1;
    const CTRL_CLOSE_EVENT: Dword = 2;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
    const PROCESS_SET_QUOTA: Dword = 0x0100;
    const PROCESS_TERMINATE: Dword = 0x0001;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: Dword = 0x0000_0002;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: Dword,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: Dword,
        affinity: usize,
        priority_class: Dword,
        scheduling_class: Dword,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(Dword) -> Bool>,
            add: Bool,
        ) -> Bool;
        fn CreateJobObjectW(security_attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: i32,
            info: *const c_void,
            info_len: Dword,
        ) -> Bool;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
        fn OpenProcess(desired_access: Dword, inherit_handle: Bool, pid: Dword) -> Handle;
        fn CloseHandle(handle: Handle) -> Bool;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            alg: *mut c_void,
            buf: *mut u8,
            len: Dword,
            flags: Dword,
        ) -> NtStatus;
    }

    unsafe extern "system" fn ctrl_handler(ctrl_type: Dword) -> Bool {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT => {
                SIGNAL_FLAG.store(true, Ordering::SeqCst);
                if let Some(tok) = SIGNAL_TOKEN.get() {
                    tok.cancel();
                }
                1
            }
            _ => 0,
        }
    }

    pub fn install_signal_handler() -> Result<(), String> {
        let ok = unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) };
        if ok == 0 {
            Err("SetConsoleCtrlHandler failed".to_string())
        } else {
            Ok(())
        }
    }

    pub fn create_kill_on_close_job() -> Option<Handle> {
        let job = unsafe { CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
        if job.is_null() {
            return None;
        }
        let mut info: JobObjectExtendedLimitInformation = unsafe { core::mem::zeroed() };
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
            )
        };
        if ok == 0 {
            unsafe {
                CloseHandle(job);
            }
            return None;
        }
        Some(job)
    }

    pub fn assign_pid_to_job(job: Handle, pid: u32) {
        if job.is_null() {
            return;
        }
        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            return;
        }
        let _ = unsafe { AssignProcessToJobObject(job, proc_handle) };
        unsafe {
            CloseHandle(proc_handle);
        }
    }

    pub fn close_handle(handle: Handle) {
        unsafe {
            CloseHandle(handle);
        }
    }

    pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
        let len = u32::try_from(out.len()).map_err(|_| "random buffer too large".to_string())?;
        let st = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                out.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if st != 0 {
            Err(format!("BCryptGenRandom failed: NTSTATUS 0x{st:08x}"))
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::{SIGNAL_FLAG, SIGNAL_TOKEN};
    use std::fs::File;
    use std::io::Read;
    use std::sync::atomic::{AtomicI32, Ordering};

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const F_SETFL: i32 = 4;
    const F_GETFL: i32 = 3;

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    const O_NONBLOCK: i32 = 0x0800;

    static PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

    extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
        fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }

    const SIG_ERR: usize = usize::MAX;

    // Async-signal-safe: only writes 1 byte to a non-blocking pipe.
    extern "C" fn unix_signal_handler(sig: i32) {
        let fd = PIPE_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let b: u8 = sig as u8;
            let _ = unsafe { write(fd, (&b as *const u8).cast(), 1) };
        }
    }

    pub fn install_signal_handler() -> Result<(), String> {
        let mut fds = [0i32; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return Err("pipe() failed for signal handler".to_string());
        }
        let read_fd = fds[0];
        let write_fd = fds[1];
        let flags = unsafe { fcntl(write_fd, F_GETFL) };
        if flags >= 0 {
            let _ = unsafe { fcntl(write_fd, F_SETFL, flags | O_NONBLOCK) };
        }
        PIPE_WRITE_FD.store(write_fd, Ordering::SeqCst);

        if unsafe { signal(SIGTERM, unix_signal_handler) } == SIG_ERR {
            return Err("signal(SIGTERM) failed".to_string());
        }
        if unsafe { signal(SIGINT, unix_signal_handler) } == SIG_ERR {
            return Err("signal(SIGINT) failed".to_string());
        }

        std::thread::Builder::new()
            .name("ida-hive-sigwatch".to_string())
            .spawn(move || {
                let mut byte = [0u8; 1];
                loop {
                    let n = unsafe { read(read_fd, byte.as_mut_ptr().cast(), 1) };
                    if n > 0 {
                        SIGNAL_FLAG.store(true, Ordering::SeqCst);
                        if let Some(tok) = SIGNAL_TOKEN.get() {
                            tok.cancel();
                        }
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    // Retry on EINTR
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        break;
                    }
                }
            })
            .map_err(|e| format!("failed to spawn signal watcher: {e}"))?;
        Ok(())
    }

    pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(out)
            .map_err(|e| format!("read /dev/urandom: {e}"))
    }
}
