// Copyright (C) 2026 The Android Open Source Project
// Copyright (C) 2026 The Yasvara Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Low-level Bionic/libc FFI, logging (logcat + `/dev/kmsg`), system properties,
//! kernel version/architecture/API-level detection, and POSIX filesystem helpers.
//!
//! Zero external crates: uses `std` + raw `extern "C"` bindings to Bionic `libc`
//! and Android `liblog` only.

#[cfg(target_pointer_width = "32")]
use std::ffi::c_ulong;
use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

pub const LOG_TAG: &[u8] = b"NetBpfLoad\0";

// Android log priorities (<android/log.h>)
pub const ANDROID_LOG_VERBOSE: c_int = 2;
pub const ANDROID_LOG_DEBUG: c_int = 3;
pub const ANDROID_LOG_INFO: c_int = 4;
pub const ANDROID_LOG_WARN: c_int = 5;
pub const ANDROID_LOG_ERROR: c_int = 6;

// Linux errno constants
pub const ENOENT: c_int = 2;
pub const ENOMEM: c_int = 12;
pub const EEXIST: c_int = 17;
pub const EOPNOTSUPP: c_int = 95;

// POSIX open/access/fcntl/mmap/renameat2 constants
pub const F_OK: c_int = 0;
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const AT_FDCWD: c_int = -100;
pub const RENAME_NOREPLACE: c_uint = 1;
pub const F_DUPFD_CLOEXEC: c_int = 1030;
pub const PROT_READ: c_int = 1;
pub const MAP_PRIVATE: c_int = 2;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

// Socket constants for synchronizeKernelRCU()
pub const AF_KEY: c_int = 15;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const PF_KEY_V2: c_int = 2;

// Linux personality() constants (32-bit userspace kernel bitness detection)
#[cfg(target_pointer_width = "32")]
const PER_MASK: c_ulong = 0x00ff;
#[cfg(target_pointer_width = "32")]
const PER_LINUX: c_ulong = 0x0000;

pub const PROP_VALUE_MAX: usize = 92;

// NetBpfLoad full API level constants (must match bpf_map_def.h)
pub const NETBPFLOAD_T_VER: i32 = 3300;
pub const NETBPFLOAD_U_VER: i32 = 3400;
pub const NETBPFLOAD_V_VER: i32 = 3500;
pub const NETBPFLOAD_25Q2_VER: i32 = 3600;
pub const NETBPFLOAD_26Q2_VER: i32 = 3700;

#[repr(C)]
pub struct UtsName {
    pub sysname: [c_char; 65],
    pub nodename: [c_char; 65],
    pub release: [c_char; 65],
    pub version: [c_char; 65],
    pub machine: [c_char; 65],
    pub domainname: [c_char; 65],
}

// Linux/Bionic `struct stat` layouts per Android architecture.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused4: u32,
    pub __unused5: u32,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i64; 3],
}

#[cfg(any(target_arch = "arm", target_arch = "x86"))]
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub __pad0: [u8; 4],
    pub __st_ino: u32,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad3: [u8; 4],
    pub st_size: i64,
    pub st_blksize: u32,
    pub st_blocks: u64,
    pub st_atime: u32,
    pub st_atime_nsec: u32,
    pub st_mtime: u32,
    pub st_mtime_nsec: u32,
    pub st_ctime: u32,
    pub st_ctime_nsec: u32,
    pub st_ino: u64,
}

#[link(name = "log")]
extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

extern "C" {
    pub fn syscall(num: c_long, ...) -> c_long;
    pub fn __errno() -> *mut c_int;
    pub fn strerror(errnum: c_int) -> *const c_char;

    pub fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    pub fn __system_property_set(name: *const c_char, value: *const c_char) -> c_int;
    pub fn android_get_device_api_level() -> c_int;

    pub fn uname(buf: *mut UtsName) -> c_int;
    #[cfg(target_pointer_width = "32")]
    pub fn personality(persona: c_ulong) -> c_int;

    pub fn getuid() -> c_uint;
    pub fn getpid() -> c_int;
    pub fn getpagesize() -> c_int;
    pub fn sleep(seconds: c_uint) -> c_uint;

    pub fn access(pathname: *const c_char, mode: c_int) -> c_int;
    pub fn umask(mask: u32) -> u32;
    pub fn mkdir(pathname: *const c_char, mode: u32) -> c_int;
    pub fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    pub fn chown(pathname: *const c_char, owner: u32, group: u32) -> c_int;
    pub fn renameat2(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
        flags: c_uint,
    ) -> c_int;

    pub fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn fstat(fd: c_int, statbuf: *mut Stat) -> c_int;
    pub fn stat(pathname: *const c_char, statbuf: *mut Stat) -> c_int;
    pub fn readlink(pathname: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize;

    pub fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, length: usize) -> c_int;

    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn execve(
        pathname: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;

    pub static environ: *const *const c_char;
}

/// RAII wrapper around a Linux file descriptor.
#[derive(Debug)]
pub struct OwnedFd {
    fd: c_int,
}

impl OwnedFd {
    /// Wraps a raw file descriptor if non-negative.
    pub fn from_raw(fd: c_int) -> Option<Self> {
        if fd >= 0 {
            Some(Self { fd })
        } else {
            None
        }
    }

    pub fn as_raw(&self) -> c_int {
        self.fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an owned valid descriptor.
            unsafe {
                close(self.fd);
            }
        }
    }
}

pub fn errno() -> c_int {
    // SAFETY: Bionic's `__errno()` returns a valid thread-local pointer.
    unsafe { *__errno() }
}

pub fn set_errno(val: c_int) {
    // SAFETY: Bionic's `__errno()` returns a valid thread-local pointer.
    unsafe {
        *__errno() = val;
    }
}

pub fn strerror_string(err: c_int) -> String {
    // SAFETY: `strerror` returns a NUL-terminated static or TLS string.
    unsafe {
        let p = strerror(err);
        if p.is_null() {
            format!("errno {err}")
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

// ---------------------------------------------------------------------------
// Logging (liblog + optional /dev/kmsg KernelLogger on Android T+)
// ---------------------------------------------------------------------------

static USE_KERNEL_LOGGER: AtomicBool = AtomicBool::new(false);
static KMSG_FD: OnceLock<c_int> = OnceLock::new();

pub fn init_logging(use_kernel_logger: bool) {
    USE_KERNEL_LOGGER.store(use_kernel_logger, Ordering::Relaxed);
    if use_kernel_logger {
        let _ = KMSG_FD.get_or_init(|| {
            // SAFETY: Static NUL-terminated path passed to `open`.
            unsafe { open(c"/dev/kmsg".as_ptr(), O_WRONLY | O_CLOEXEC) }
        });
    }
}

fn kmsg_level(prio: c_int) -> u8 {
    match prio {
        ANDROID_LOG_ERROR => 3, // KERN_ERR
        ANDROID_LOG_WARN => 4,  // KERN_WARNING
        ANDROID_LOG_INFO => 6,  // KERN_INFO
        _ => 7,                 // KERN_DEBUG
    }
}

pub fn log_pri(prio: c_int, msg: &str) {
    if let Ok(c_msg) = CString::new(msg.replace('\0', " ")) {
        // SAFETY: Both tag and message are valid NUL-terminated C strings.
        unsafe {
            __android_log_write(prio, LOG_TAG.as_ptr().cast(), c_msg.as_ptr());
        }
    }

    if USE_KERNEL_LOGGER.load(Ordering::Relaxed) {
        if let Some(&fd) = KMSG_FD.get() {
            if fd >= 0 {
                let line = format!("<{}>NetBpfLoad: {msg}\n", kmsg_level(prio));
                let bytes = line.as_bytes();
                // SAFETY: `fd` is an open `/dev/kmsg` descriptor and `bytes` is valid.
                unsafe {
                    let _ = write(fd, bytes.as_ptr().cast(), bytes.len());
                }
            }
        }
    }
}

#[macro_export]
macro_rules! alog_e {
    ($($arg:tt)*) => {
        $crate::sys::log_pri($crate::sys::ANDROID_LOG_ERROR, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! alog_w {
    ($($arg:tt)*) => {
        $crate::sys::log_pri($crate::sys::ANDROID_LOG_WARN, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! alog_i {
    ($($arg:tt)*) => {
        $crate::sys::log_pri($crate::sys::ANDROID_LOG_INFO, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! alog_d {
    ($($arg:tt)*) => {
        $crate::sys::log_pri($crate::sys::ANDROID_LOG_DEBUG, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! alog_v {
    ($($arg:tt)*) => {
        $crate::sys::log_pri($crate::sys::ANDROID_LOG_VERBOSE, &format!($($arg)*))
    };
}

// ---------------------------------------------------------------------------
// System Properties
// ---------------------------------------------------------------------------

pub fn get_property(name: &CStr) -> String {
    let mut buf = [0u8; PROP_VALUE_MAX];
    // SAFETY: `name` is NUL-terminated and `buf` has capacity `PROP_VALUE_MAX`.
    let len = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    if len <= 0 {
        return String::new();
    }
    let n = (len as usize).min(PROP_VALUE_MAX - 1);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub fn get_int_property(name: &CStr, default: i32) -> i32 {
    let s = get_property(name);
    if s.is_empty() {
        return default;
    }
    s.trim().parse::<i32>().unwrap_or(default)
}

pub fn set_property(name: &CStr, value: &CStr) -> bool {
    // SAFETY: Both `name` and `value` are valid NUL-terminated C strings.
    unsafe { __system_property_set(name.as_ptr(), value.as_ptr()) == 0 }
}

pub fn device_api_level() -> i32 {
    // SAFETY: Standard Bionic API-29+ symbol.
    unsafe { android_get_device_api_level() }
}

// ---------------------------------------------------------------------------
// Build Type (matches BpfSyscallWrappers.h)
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuildType {
    Unknown,
    User,
    Userdebug,
    Eng,
}

static BUILD_TYPE: OnceLock<BuildType> = OnceLock::new();

pub fn build_type() -> BuildType {
    *BUILD_TYPE.get_or_init(|| match get_property(c"ro.build.type").as_str() {
        "eng" => BuildType::Eng,
        "user" => BuildType::User,
        "userdebug" => BuildType::Userdebug,
        _ => BuildType::Unknown,
    })
}

pub fn is_eng() -> bool {
    build_type() == BuildType::Eng
}

pub fn is_user() -> bool {
    build_type() == BuildType::User
}

pub fn is_userdebug() -> bool {
    build_type() == BuildType::Userdebug
}

// ---------------------------------------------------------------------------
// Device Form-Factor Probes (matches BpfUtils.h)
// ---------------------------------------------------------------------------

static HAS_GSM: OnceLock<bool> = OnceLock::new();
static IS_TV: OnceLock<bool> = OnceLock::new();
static IS_WEAR: OnceLock<bool> = OnceLock::new();

pub fn has_gsm() -> bool {
    *HAS_GSM.get_or_init(|| {
        let ph = get_property(c"gsm.current.phone-type");
        let gsm = !ph.is_empty();
        alog_i!(
            "hasGSM(gsm.current.phone-type='{ph}'): {}",
            if gsm { "true" } else { "false" }
        );
        gsm
    })
}

pub fn is_tv() -> bool {
    if has_gsm() {
        return false; // TVs don't do GSM
    }
    *IS_TV.get_or_init(|| {
        let key = get_property(c"ro.oem.key1");
        let tv = key.starts_with("ATV00");
        alog_i!(
            "isTV(ro.oem.key1='{key}'): {}.",
            if tv { "true" } else { "false" }
        );
        tv
    })
}

pub fn is_wear() -> bool {
    *IS_WEAR.get_or_init(|| {
        let wear_sdk_str = get_property(c"ro.cw_build.wear_sdk.version");
        let wear_sdk_int = parse_c_atoi(&wear_sdk_str);
        let build_chars = get_property(c"ro.build.characteristics");
        let watch = build_chars.split(',').any(|tok| tok == "watch");
        let wear = (wear_sdk_int > 0) || watch;
        alog_i!(
            "isWear(ro.cw_build.wear_sdk.version={wear_sdk_int}[{wear_sdk_str}] ro.build.characteristics='{build_chars}'): {}",
            if wear { "true" } else { "false" }
        );
        wear
    })
}

/// Parses leading decimal integer like C `atoi()`, returning 0 if none.
pub fn parse_c_atoi(s: &str) -> i32 {
    let trimmed = s.trim_start();
    let mut chars = trimmed.chars().peekable();
    let neg = match chars.peek() {
        Some('-') => {
            chars.next();
            true
        }
        Some('+') => {
            chars.next();
            false
        }
        _ => false,
    };
    let mut val: i64 = 0;
    let mut any = false;
    while let Some(&c) = chars.peek() {
        if let Some(d) = c.to_digit(10) {
            any = true;
            val = val.saturating_mul(10).saturating_add(i64::from(d));
            chars.next();
        } else {
            break;
        }
    }
    if !any {
        return 0;
    }
    if neg {
        (-val).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    } else {
        val.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    }
}

// ---------------------------------------------------------------------------
// Kernel Version & Architecture (matches KernelUtils.h)
// ---------------------------------------------------------------------------

pub const fn kver(a: u32, b: u32, c: u32) -> u32 {
    (a << 24) + (b << 16) + c
}

static KERNEL_VER: OnceLock<u32> = OnceLock::new();

fn parse_kver_string(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let major = parse_leading_u32(parts.next()?)?;
    let minor = parse_leading_u32(parts.next()?)?;
    let sub = parts.next().and_then(parse_leading_u32).unwrap_or(0);
    Some(kver(major, minor, sub))
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

pub fn kernel_version() -> u32 {
    *KERNEL_VER.get_or_init(|| {
        let mut buf: UtsName = unsafe { std::mem::zeroed() };
        // SAFETY: `buf` is a valid stack-allocated `UtsName`.
        if unsafe { uname(&mut buf) } != 0 {
            std::process::abort();
        }
        let kver_override = get_property(c"ro.bpf.kver_override");
        let release_str = if !kver_override.is_empty() {
            kver_override
        } else {
            // SAFETY: `uname` NUL-terminates `buf.release`.
            unsafe { CStr::from_ptr(buf.release.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        };
        parse_kver_string(&release_str).unwrap_or_else(|| std::process::abort())
    })
}

/// APEX/mainline NetBpfLoad must not assume a compile-time minimum kernel version
/// (`minSupportedKernelVer == 0` in `NetBpfLoad.cpp`).
pub fn is_at_least_kernel_version(major: u32, minor: u32, sub: u32) -> bool {
    kernel_version() >= kver(major, minor, sub)
}

pub fn is_kernel_version(major: u32, minor: u32) -> bool {
    is_at_least_kernel_version(major, minor, 0)
        && !is_at_least_kernel_version(major, minor + 1, 0)
}

pub fn is_lts_kernel() -> bool {
    is_kernel_version(4, 4)
        || is_kernel_version(4, 9)
        || is_kernel_version(4, 14)
        || is_kernel_version(4, 19)
        || is_kernel_version(5, 4)
        || is_kernel_version(5, 10)
        || is_kernel_version(5, 15)
        || is_kernel_version(6, 1)
        || is_kernel_version(6, 6)
        || is_kernel_version(6, 12)
        || is_kernel_version(6, 18)
}

pub const fn is_userspace_32bit() -> bool {
    cfg!(target_pointer_width = "32")
}

pub const fn is_userspace_64bit() -> bool {
    cfg!(target_pointer_width = "64")
}

#[cfg(target_pointer_width = "64")]
pub const fn is_kernel_64bit() -> bool {
    true
}

#[cfg(target_pointer_width = "32")]
pub fn is_kernel_64bit() -> bool {
    static CACHE: OnceLock<bool> = OnceLock::new();
    *CACHE.get_or_init(|| {
        // SAFETY: Linux `personality` and `uname` syscalls with valid stack buffers.
        unsafe {
            let p = personality(0xffff_ffff);
            if p == -1 {
                return false;
            }
            let q = personality(((p as c_ulong) & !PER_MASK) | PER_LINUX);
            if q != p {
                return false;
            }
            let mut u: UtsName = std::mem::zeroed();
            let _ = uname(&mut u);
            let _ = personality(p as c_ulong);
            let machine = CStr::from_ptr(u.machine.as_ptr()).to_string_lossy();
            machine.contains("64")
        }
    })
}

pub fn is_kernel_32bit() -> bool {
    !is_kernel_64bit()
}

pub const fn is_arm() -> bool {
    cfg!(any(target_arch = "arm", target_arch = "aarch64"))
}

pub const fn is_x86() -> bool {
    cfg!(any(target_arch = "x86", target_arch = "x86_64"))
}

pub const fn is_riscv() -> bool {
    cfg!(target_arch = "riscv64")
}

pub fn describe_arch() -> &'static str {
    if is_userspace_64bit() {
        if is_arm() {
            "64-on-aarch64"
        } else if is_x86() {
            "64-on-x86-64"
        } else if is_riscv() {
            "64-on-riscv64"
        } else {
            "64-on-unknown"
        }
    } else if is_kernel_64bit() {
        if is_arm() {
            "32-on-aarch64"
        } else if is_x86() {
            "32-on-x86-64"
        } else {
            "32-on-unknown64"
        }
    } else if is_arm() {
        "32-on-arm32"
    } else if is_x86() {
        "32-on-x86-32"
    } else {
        "32-on-unknown32"
    }
}

// ---------------------------------------------------------------------------
// API Level Full Calculation (matches BpfUtils.h get_api_level_full)
// ---------------------------------------------------------------------------

static API_LEVEL_FULL: OnceLock<i32> = OnceLock::new();

/// Parses the `# y q a b c #` header line from `/system/etc/init/netbpfload.rc`.
pub fn parse_netbpfload_rc_header(content: &str) -> Option<(i32, i32, i32, i32, i32)> {
    let first_line = content.lines().next()?;
    let rest = first_line.strip_prefix('#')?.trim_start();
    let mut toks = rest.split_whitespace();
    let y: i32 = toks.next()?.parse().ok()?;
    let q: i32 = toks.next()?.parse().ok()?;
    let a: i32 = toks.next()?.parse().ok()?;
    let b: i32 = toks.next()?.parse().ok()?;
    let c: i32 = toks.next()?.parse().ok()?;
    let hash = toks.next()?;
    if !hash.starts_with('#') {
        return None;
    }
    Some((y, q, a, b, c))
}

pub fn api_level_full() -> i32 {
    *API_LEVEL_FULL.get_or_init(|| {
        let api_level = device_api_level();
        if api_level < 36 {
            return api_level * 100;
        }

        let sdk_full = get_property(c"ro.build.version.sdk_full");
        if sdk_full.is_empty() {
            std::process::abort();
        }
        let mut parts = sdk_full.split('.');
        let major: i32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| std::process::abort());
        let minor: i32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| std::process::abort());
        if major < 36 || !(0..=9).contains(&minor) {
            std::process::abort();
        }
        let api_level_full_val = major * 100 + minor * 10;

        let rc_content = std::fs::read_to_string("/system/etc/init/netbpfload.rc")
            .unwrap_or_else(|_| std::process::abort());
        let (_y, _q, a, b, c) =
            parse_netbpfload_rc_header(&rc_content).unwrap_or_else(|| std::process::abort());
        if a < 36 || !(0..=9).contains(&b) || !(0..=4).contains(&c) {
            std::process::abort();
        }
        let api_level_fuller = a * 100 + b * 10 + c * 2;

        let codename = get_property(c"ro.build.version.codename");
        let unreleased = !codename.is_empty() && codename != "REL";
        let rv = api_level_fuller.max(api_level_full_val) + i32::from(unreleased);

        if !unreleased {
            return rv;
        }
        let build_type_str = get_property(c"ro.build.type");
        if build_type_str.is_empty() || build_type_str == "user" {
            return rv;
        }

        let Some(src_apex) = readlink_str(c"/system/etc/source_apex_version") else {
            return rv;
        };

        // Must match current value from netbpfload.rc + unreleased flag (37.2.0 unreleased)
        if rv != 3721 {
            return rv;
        }

        let mut val = parse_c_atoi(&src_apex);
        if val % 100_000 != 99_999 {
            return rv;
        }
        val /= 100_000;
        if val >= 4000 {
            return rv;
        }
        if val >= 3800 {
            return 3801; // 27Q2 - Android 18, D
        }
        if val >= 3743 {
            return 3723; // 27Q1 - Android 17 QPR3, C2+
        }
        rv
    })
}

pub fn is_at_least_t() -> bool {
    api_level_full() >= NETBPFLOAD_T_VER
}
pub fn is_at_least_u() -> bool {
    api_level_full() >= NETBPFLOAD_U_VER
}
pub fn is_at_least_v() -> bool {
    api_level_full() >= NETBPFLOAD_V_VER
}
pub fn is_at_least_25q2() -> bool {
    api_level_full() >= NETBPFLOAD_25Q2_VER
}
pub fn is_at_least_26q2() -> bool {
    api_level_full() >= NETBPFLOAD_26Q2_VER
}

// ---------------------------------------------------------------------------
// POSIX Filesystem & Process Helpers
// ---------------------------------------------------------------------------

/// Mirrors `NetBpfLoad.cpp::exists()`: returns true if accessible, false on ENOENT,
/// and logs FATAL + aborts on any other error (e.g. SELinux denial).
pub fn exists(path: &CStr) -> bool {
    // SAFETY: `path` is a valid NUL-terminated C string.
    let v = unsafe { access(path.as_ptr(), F_OK) };
    if v == 0 {
        return true;
    }
    let err = errno();
    if err == ENOENT {
        return false;
    }
    alog_e!(
        "FATAL: access({}, F_OK) -> {v} [{err}:{}]",
        path.to_string_lossy(),
        strerror_string(err)
    );
    std::process::abort();
}

pub fn access_ok(path: &CStr) -> bool {
    // SAFETY: `path` is a valid NUL-terminated C string.
    unsafe { access(path.as_ptr(), F_OK) == 0 }
}

pub fn create_dir(dir: &CStr) -> bool {
    // SAFETY: `umask` and `mkdir` are standard POSIX syscalls with valid arguments.
    unsafe {
        let prev_umask = umask(0);
        let ret = mkdir(dir.as_ptr(), 0o1777); // S_ISVTX | S_IRWXU | S_IRWXG | S_IRWXO
        let err = errno();
        umask(prev_umask);
        if ret != 0 && err != EEXIST {
            alog_e!(
                "Failed to create directory: {}, err: {}",
                dir.to_string_lossy(),
                strerror_string(err)
            );
            return false;
        }
    }
    true
}

pub fn write_file(filename: &CStr, value: &str) -> bool {
    // SAFETY: `filename` is NUL-terminated; `fd` is closed via `OwnedFd`.
    let fd = unsafe { open(filename.as_ptr(), O_WRONLY | O_CLOEXEC) };
    let Some(owned) = OwnedFd::from_raw(fd) else {
        let err = errno();
        alog_e!(
            "open('{}', O_WRONLY | O_CLOEXEC) -> {}",
            filename.to_string_lossy(),
            strerror_string(err)
        );
        return false;
    };
    let bytes = value.as_bytes();
    // SAFETY: `owned` is open for writing and `bytes` is valid for `bytes.len()`.
    let v = unsafe { write(owned.as_raw(), bytes.as_ptr().cast(), bytes.len()) };
    if v < 0 {
        let err = errno();
        alog_e!(
            "write('{}', '{value}', {}) -> {}",
            filename.to_string_lossy(),
            bytes.len(),
            strerror_string(err)
        );
        return false;
    }
    if (v as usize) != bytes.len() {
        alog_e!(
            "write('{}', '{value}', {}) -> short write [{v}]",
            filename.to_string_lossy(),
            bytes.len()
        );
        return false;
    }
    true
}

pub fn chmod_path(path: &CStr, mode: u32) -> Result<(), c_int> {
    // SAFETY: `path` is NUL-terminated.
    if unsafe { chmod(path.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

pub fn chown_path(path: &CStr, uid: u32, gid: u32) -> Result<(), c_int> {
    // SAFETY: `path` is NUL-terminated.
    if unsafe { chown(path.as_ptr(), uid, gid) } == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

pub fn renameat2_noreplace(oldpath: &CStr, newpath: &CStr) -> Result<(), c_int> {
    // SAFETY: Both paths are NUL-terminated.
    let ret = unsafe {
        renameat2(
            AT_FDCWD,
            oldpath.as_ptr(),
            AT_FDCWD,
            newpath.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

pub fn dup_fd_cloexec(fd: c_int) -> Result<OwnedFd, c_int> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC, 0)` duplicates `fd` with CLOEXEC set.
    let new_fd = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 0 as c_int) };
    OwnedFd::from_raw(new_fd).ok_or_else(errno)
}

pub fn readlink_str(path: &CStr) -> Option<String> {
    let mut buf = [0u8; 64];
    // SAFETY: `path` is NUL-terminated and `buf` has space for `buf.len() - 1` bytes.
    let n = unsafe { readlink(path.as_ptr(), buf.as_mut_ptr().cast(), buf.len() - 1) };
    if n < 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

pub fn execve_binary(path: &CStr) -> c_int {
    let argv: [*const c_char; 2] = [path.as_ptr(), ptr::null()];
    // SAFETY: `path` and `argv` are valid NUL-terminated pointers; `environ` is Bionic's envp.
    unsafe {
        execve(path.as_ptr(), argv.as_ptr(), environ);
    }
    errno()
}

pub fn current_uid() -> u32 {
    // SAFETY: `getuid` cannot fail.
    unsafe { getuid() }
}

pub fn current_pid() -> i32 {
    // SAFETY: `getpid` cannot fail.
    unsafe { getpid() }
}

pub fn page_size_bytes() -> u32 {
    // SAFETY: `getpagesize` cannot fail.
    unsafe { getpagesize() as u32 }
}

pub fn sleep_secs(secs: u32) {
    // SAFETY: Standard POSIX `sleep`.
    unsafe {
        sleep(secs);
    }
}
