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

//! Raw Linux `sys_bpf` syscall wrappers (`BpfSyscallWrappers.h` parity) and
//! zero-crate `extern "C"` FFI bindings to `libbpf` (Android 17 BTF/CO-RE/object loader).

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr};
use std::mem::{offset_of, size_of};
use std::ptr;

use crate::sys::{
    close, errno, log_pri, set_errno, socket, syscall, OwnedFd, AF_KEY, ANDROID_LOG_DEBUG,
    ANDROID_LOG_INFO, ANDROID_LOG_WARN, ENOMEM, EOPNOTSUPP, PF_KEY_V2, SOCK_CLOEXEC, SOCK_RAW,
};

// Linux `__NR_bpf` syscall numbers per Android target architecture.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
const SYS_BPF: c_long = 280;
#[cfg(target_arch = "x86_64")]
const SYS_BPF: c_long = 321;
#[cfg(target_arch = "arm")]
const SYS_BPF: c_long = 386;
#[cfg(target_arch = "x86")]
const SYS_BPF: c_long = 357;

// `enum bpf_cmd` (<linux/bpf.h>)
pub const BPF_MAP_CREATE: c_uint = 0;
pub const BPF_MAP_UPDATE_ELEM: c_uint = 2;
pub const BPF_PROG_LOAD: c_uint = 5;
pub const BPF_OBJ_PIN: c_uint = 6;
pub const BPF_PROG_GET_NEXT_ID: c_uint = 11;
pub const BPF_MAP_GET_NEXT_ID: c_uint = 12;
pub const BPF_OBJ_GET_INFO_BY_FD: c_uint = 15;

// `enum bpf_map_type` (<linux/bpf.h>)
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_DEVMAP_HASH: u32 = 25;

// `enum bpf_prog_type` (<linux/bpf.h>)
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;

// `enum bpf_attach_type` (<linux/bpf.h>)
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;

// Map flags / update flags / helper IDs (<linux/bpf.h>)
pub const BPF_ANY: u64 = 0;
pub const BPF_F_MMAPABLE: u32 = 1 << 10;
pub const BPF_FUNC_KTIME_GET_BOOT_NS: i32 = 125;

// eBPF instruction encoding (<linux/bpf_common.h>, <linux/bpf.h>)
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_MOV: u8 = 0xb0;
const BPF_K: u8 = 0x00;
const BPF_REG_0: u8 = 0;

const BPF_OBJ_NAME_LEN: usize = 16;
const BPF_TAG_SIZE: usize = 8;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src_reg: u8, // low 4 bits: dst_reg, high 4 bits: src_reg (little-endian)
    pub off: i16,
    pub imm: i32,
}

const _: () = assert!(size_of::<BpfInsn>() == 8);

/// Zero-padded `union bpf_attr` container (168 bytes, 8-byte aligned).
/// Linux strictly checks that all unused bytes of `bpf_attr` are zeroed.
#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct BpfAttrRaw {
    pub bytes: [u8; 168],
}

impl BpfAttrRaw {
    pub const fn zeroed() -> Self {
        Self { bytes: [0u8; 168] }
    }

    /// Writes a `#[repr(C)]` command sub-struct at the start of the zeroed attr buffer.
    fn write_sub<T: Copy>(&mut self, val: T) {
        assert!(size_of::<T>() <= self.bytes.len());
        // SAFETY: `self.bytes` is 8-byte aligned and large enough for `T`.
        unsafe {
            ptr::write_unaligned(self.bytes.as_mut_ptr().cast::<T>(), val);
        }
    }

    fn read_sub<T: Copy>(&self) -> T {
        assert!(size_of::<T>() <= self.bytes.len());
        // SAFETY: `self.bytes` is valid for `size_of::<T>()`.
        unsafe { ptr::read_unaligned(self.bytes.as_ptr().cast::<T>()) }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrMapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrMapElem {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrObjPin {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrGetId {
    start_id: u32,
    next_id: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct BpfAttrInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// Prefix of kernel `struct bpf_map_info` (all 6 fields present since Linux 4.14).
#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct BpfMapInfo {
    pub r#type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [c_char; BPF_OBJ_NAME_LEN],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_id: u32,
    pub map_extra: u64,
    pub hash: u64,
    pub hash_size: u32,
}

/// Prefix of kernel `struct bpf_prog_info` (id, jited_prog_len, xlated_prog_len present since 4.14).
#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct BpfProgInfo {
    pub r#type: u32,
    pub id: u32,
    pub tag: [u8; BPF_TAG_SIZE],
    pub jited_prog_len: u32,
    pub xlated_prog_len: u32,
    pub jited_prog_insns: u64,
    pub xlated_prog_insns: u64,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub nr_map_ids: u32,
    pub map_ids: u64,
    pub name: [c_char; BPF_OBJ_NAME_LEN],
    pub ifindex: u32,
    pub gpl_bits: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub nr_jited_ksyms: u32,
    pub nr_jited_func_lens: u32,
    pub jited_ksyms: u64,
    pub jited_func_lens: u64,
    pub btf_id: u32,
    pub func_info_rec_size: u32,
    pub func_info: u64,
    pub nr_func_info: u32,
    pub nr_line_info: u32,
    pub line_info: u64,
    pub jited_line_info: u64,
    pub nr_jited_line_info: u32,
    pub line_info_rec_size: u32,
    pub jited_line_info_rec_size: u32,
    pub nr_prog_tags: u32,
    pub prog_tags: u64,
    pub run_time_ns: u64,
    pub run_cnt: u64,
    pub recursion_misses: u64,
    pub verified_insns: u32,
    pub attach_btf_obj_id: u32,
    pub attach_btf_id: u32,
}

fn raw_bpf(cmd: c_uint, attr: &mut BpfAttrRaw) -> c_int {
    // SAFETY: `attr` is a valid zero-initialized `bpf_attr` buffer of exact size.
    unsafe {
        syscall(
            SYS_BPF,
            cmd as c_long,
            attr as *mut BpfAttrRaw,
            size_of::<BpfAttrRaw>() as c_long,
        ) as c_int
    }
}

/// Calls `synchronize_rcu()` in the kernel via opening & closing an `AF_KEY` socket
/// (matches `BpfSyscallWrappers.h::synchronizeKernelRCU`).
pub fn synchronize_kernel_rcu() -> c_int {
    // SAFETY: Standard Linux `AF_KEY` socket open/close.
    unsafe {
        let fd = socket(AF_KEY, SOCK_RAW | SOCK_CLOEXEC, PF_KEY_V2);
        if fd < 0 {
            return -errno();
        }
        if close(fd) != 0 {
            return -errno();
        }
    }
    0
}

pub fn bpf_create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> Option<OwnedFd> {
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrMapCreate {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
    });
    OwnedFd::from_raw(raw_bpf(BPF_MAP_CREATE, &mut attr))
}

pub fn bpf_fd_pin(fd: c_int, pathname: &CStr) -> c_int {
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrObjPin {
        pathname: pathname.as_ptr() as usize as u64,
        bpf_fd: fd as u32,
        file_flags: 0,
    });
    raw_bpf(BPF_OBJ_PIN, &mut attr)
}

/// Mirrors `BpfSyscallWrappers.h::writeToMapEntry()` including the 5x `ENOMEM` + RCU retry loop.
pub fn bpf_write_to_map_entry<K, V>(map_fd: c_int, key: &K, value: &V, flags: u64) -> c_int {
    let mut oom = 0;
    loop {
        let mut attr = BpfAttrRaw::zeroed();
        attr.write_sub(BpfAttrMapElem {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (key as *const K) as usize as u64,
            value: (value as *const V) as usize as u64,
            flags,
        });
        let rv = raw_bpf(BPF_MAP_UPDATE_ELEM, &mut attr);
        if rv == 0 {
            return 0;
        }
        if errno() != ENOMEM {
            return rv;
        }
        oom += 1;
        if oom >= 5 {
            return rv;
        }
        let _ = synchronize_kernel_rcu();
    }
}

pub fn bpf_get_next_prog_id(prog_id: u32) -> u32 {
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrGetId {
        start_id: prog_id,
        next_id: 0,
        open_flags: 0,
    });
    if raw_bpf(BPF_PROG_GET_NEXT_ID, &mut attr) != 0 {
        0
    } else {
        attr.read_sub::<BpfAttrGetId>().next_id
    }
}

pub fn bpf_get_next_map_id(map_id: u32) -> u32 {
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrGetId {
        start_id: map_id,
        next_id: 0,
        open_flags: 0,
    });
    if raw_bpf(BPF_MAP_GET_NEXT_ID, &mut attr) != 0 {
        0
    } else {
        attr.read_sub::<BpfAttrGetId>().next_id
    }
}

fn bpf_get_map_info(fd: c_int) -> Result<(BpfMapInfo, u32), c_int> {
    let mut info: BpfMapInfo = unsafe { std::mem::zeroed() };
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrInfo {
        bpf_fd: fd as u32,
        info_len: size_of::<BpfMapInfo>() as u32,
        info: (&mut info as *mut BpfMapInfo) as usize as u64,
    });
    let rv = raw_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr);
    if rv != 0 {
        return Err(rv);
    }
    let out_len = attr.read_sub::<BpfAttrInfo>().info_len;
    Ok((info, out_len))
}

fn bpf_get_prog_info(fd: c_int) -> Result<(BpfProgInfo, u32), c_int> {
    let mut info: BpfProgInfo = unsafe { std::mem::zeroed() };
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrInfo {
        bpf_fd: fd as u32,
        info_len: size_of::<BpfProgInfo>() as u32,
        info: (&mut info as *mut BpfProgInfo) as usize as u64,
    });
    let rv = raw_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr);
    if rv != 0 {
        return Err(rv);
    }
    let out_len = attr.read_sub::<BpfAttrInfo>().info_len;
    Ok((info, out_len))
}

pub fn bpf_get_fd_map_id(fd: c_int) -> c_int {
    match bpf_get_map_info(fd) {
        Ok((info, len)) => {
            if (len as usize) < offset_of!(BpfMapInfo, id) + size_of::<u32>() {
                set_errno(EOPNOTSUPP);
                -1
            } else {
                info.id as c_int
            }
        }
        Err(_) => -1,
    }
}

pub fn bpf_get_fd_prog_id(fd: c_int) -> c_int {
    match bpf_get_prog_info(fd) {
        Ok((info, len)) => {
            if (len as usize) < offset_of!(BpfProgInfo, id) + size_of::<u32>() {
                set_errno(EOPNOTSUPP);
                -1
            } else {
                info.id as c_int
            }
        }
        Err(_) => -1,
    }
}

pub fn bpf_get_fd_jit_prog_len(fd: c_int) -> c_int {
    match bpf_get_prog_info(fd) {
        Ok((info, len)) => {
            if (len as usize) < offset_of!(BpfProgInfo, jited_prog_len) + size_of::<u32>() {
                set_errno(EOPNOTSUPP);
                -1
            } else {
                info.jited_prog_len as c_int
            }
        }
        Err(_) => -1,
    }
}

pub fn bpf_get_fd_xlat_prog_len(fd: c_int) -> c_int {
    match bpf_get_prog_info(fd) {
        Ok((info, len)) => {
            if (len as usize) < offset_of!(BpfProgInfo, xlated_prog_len) + size_of::<u32>() {
                set_errno(EOPNOTSUPP);
                -1
            } else {
                info.xlated_prog_len as c_int
            }
        }
        Err(_) => -1,
    }
}

/// Probes whether the kernel verifier accepts `bpf_ktime_get_boot_ns()` (helper #125).
pub fn probe_ktime_get_boot_ns() -> bool {
    let insns = [
        BpfInsn {
            code: BPF_JMP | BPF_CALL,
            dst_src_reg: 0,
            off: 0,
            imm: BPF_FUNC_KTIME_GET_BOOT_NS,
        },
        BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            dst_src_reg: BPF_REG_0,
            off: 0,
            imm: 0,
        },
        BpfInsn {
            code: BPF_JMP | BPF_EXIT,
            dst_src_reg: 0,
            off: 0,
            imm: 0,
        },
    ];
    let mut attr = BpfAttrRaw::zeroed();
    attr.write_sub(BpfAttrProgLoad {
        prog_type: BPF_PROG_TYPE_SCHED_CLS,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as usize as u64,
        license: c"Apache 2.0".as_ptr() as usize as u64,
    });
    OwnedFd::from_raw(raw_bpf(BPF_PROG_LOAD, &mut attr)).is_some()
}

// ---------------------------------------------------------------------------
// libbpf C FFI (`shared_libs: ["libbpf"]`)
// ---------------------------------------------------------------------------

pub const LIBBPF_WARN: c_int = 0;
pub const LIBBPF_INFO: c_int = 1;
pub const LIBBPF_DEBUG: c_int = 2;

#[repr(C)]
pub struct bpf_object {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct bpf_map {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct bpf_program {
    _opaque: [u8; 0],
}

/// Exact ABI match for `struct bpf_object_open_opts` in `external/libbpf/src/libbpf.h`.
#[repr(C)]
pub struct BpfObjectOpenOpts {
    pub sz: usize,
    pub object_name: *const c_char,
    pub relaxed_maps: bool,
    pub pin_root_path: *const c_char,
    pub _pad_attach_prog_fd: u32,
    pub kconfig: *const c_char,
    pub btf_custom_path: *const c_char,
    pub kernel_log_buf: *mut c_char,
    pub kernel_log_size: usize,
    pub kernel_log_level: u32,
    pub bpf_token_path: *const c_char,
}

impl BpfObjectOpenOpts {
    pub fn with_disabled_token() -> Self {
        Self {
            sz: size_of::<Self>(),
            object_name: ptr::null(),
            relaxed_maps: false,
            pin_root_path: ptr::null(),
            _pad_attach_prog_fd: 0,
            kconfig: ptr::null(),
            btf_custom_path: ptr::null(),
            kernel_log_buf: ptr::null_mut(),
            kernel_log_size: 0,
            kernel_log_level: 0,
            // Empty string disables implicit BPF token creation from /sys/fs/bpf.
            bpf_token_path: c"".as_ptr(),
        }
    }
}

// Target-exact C `va_list` ABI for `libbpf_print_fn_t` -> `vsnprintf`.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
pub struct VaList {
    __stack: *mut c_void,
    __gr_top: *mut c_void,
    __vr_top: *mut c_void,
    __gr_offs: c_int,
    __vr_offs: c_int,
}

#[cfg(any(target_arch = "x86_64", target_arch = "riscv64", target_arch = "x86"))]
pub type VaList = *mut c_void;

#[cfg(target_arch = "arm")]
#[repr(C)]
pub struct VaList {
    __ap: *mut c_void,
}

pub type LibbpfPrintFn = extern "C" fn(level: c_int, format: *const c_char, ap: VaList) -> c_int;

extern "C" {
    fn vsnprintf(s: *mut c_char, n: usize, format: *const c_char, ap: VaList) -> c_int;
}

#[link(name = "bpf")]
extern "C" {
    pub fn libbpf_major_version() -> u32;
    pub fn libbpf_minor_version() -> u32;
    pub fn libbpf_set_print(fn_ptr: Option<LibbpfPrintFn>) -> Option<LibbpfPrintFn>;

    pub fn bpf_object__open_file(
        path: *const c_char,
        opts: *const BpfObjectOpenOpts,
    ) -> *mut bpf_object;
    pub fn bpf_object__load(obj: *mut bpf_object) -> c_int;
    pub fn bpf_object__close(obj: *mut bpf_object);
    pub fn bpf_object__btf_fd(obj: *const bpf_object) -> c_int;

    pub fn bpf_object__find_map_by_name(
        obj: *const bpf_object,
        name: *const c_char,
    ) -> *mut bpf_map;
    pub fn bpf_map__set_autocreate(map: *mut bpf_map, autocreate: bool) -> c_int;
    pub fn bpf_map__autocreate(map: *const bpf_map) -> bool;
    pub fn bpf_map__set_type(map: *mut bpf_map, ty: u32) -> c_int;
    pub fn bpf_map__set_map_flags(map: *mut bpf_map, flags: u32) -> c_int;
    pub fn bpf_map__fd(map: *const bpf_map) -> c_int;

    pub fn bpf_object__find_program_by_name(
        obj: *const bpf_object,
        name: *const c_char,
    ) -> *mut bpf_program;
    pub fn bpf_program__set_autoload(prog: *mut bpf_program, autoload: bool) -> c_int;
    pub fn bpf_program__autoload(prog: *const bpf_program) -> bool;
    pub fn bpf_program__set_type(prog: *mut bpf_program, ty: u32) -> c_int;
    pub fn bpf_program__set_expected_attach_type(prog: *mut bpf_program, ty: u32) -> c_int;
    pub fn bpf_program__fd(prog: *const bpf_program) -> c_int;
}

/// Callback matching `NetBpfLoad.cpp::libbpfPrint()`.
extern "C" fn libbpf_print_cb(lvl: c_int, format_str: *const c_char, ap: VaList) -> c_int {
    if lvl != LIBBPF_WARN {
        return 0;
    }
    let prio = match lvl {
        LIBBPF_WARN => ANDROID_LOG_WARN,
        LIBBPF_INFO => ANDROID_LOG_INFO,
        LIBBPF_DEBUG => ANDROID_LOG_DEBUG,
        _ => ANDROID_LOG_WARN,
    };
    if format_str.is_null() {
        log_pri(prio, "libbpf (null format string)");
        return 0;
    }

    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is valid for `buf.len()` bytes and `format_str`/`ap` come from `libbpf`.
    let ret = unsafe { vsnprintf(buf.as_mut_ptr().cast(), buf.len(), format_str, ap) };
    if ret < 0 {
        log_pri(prio, "libbpf (format failure)");
        return 0;
    }
    let len = (ret as usize).min(buf.len() - 1);
    let msg = String::from_utf8_lossy(&buf[..len]);
    let trimmed = msg.strip_suffix('\n').unwrap_or(&msg);
    for line in trimmed.split('\n') {
        log_pri(prio, line);
    }
    0
}

pub fn install_libbpf_logger() {
    // SAFETY: `libbpf_print_cb` matches `libbpf_print_fn_t`.
    unsafe {
        libbpf_set_print(Some(libbpf_print_cb));
    }
}

pub fn libbpf_version() -> (u32, u32) {
    // SAFETY: Stateless version getters in `libbpf`.
    unsafe { (libbpf_major_version(), libbpf_minor_version()) }
}

/// RAII wrapper around `struct bpf_object *`.
pub struct BpfObject {
    raw: *mut bpf_object,
}

impl BpfObject {
    pub fn open_file(path: &CStr) -> Option<Self> {
        let opts = BpfObjectOpenOpts::with_disabled_token();
        // SAFETY: `path` is NUL-terminated and `opts` is initialized with `sz`.
        let raw = unsafe { bpf_object__open_file(path.as_ptr(), &opts) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    pub fn load(&mut self) -> bool {
        // SAFETY: `self.raw` is a valid opened `bpf_object`.
        unsafe { bpf_object__load(self.raw) == 0 }
    }

    pub fn btf_fd(&self) -> c_int {
        // SAFETY: `self.raw` is a valid `bpf_object`.
        unsafe { bpf_object__btf_fd(self.raw) }
    }

    pub fn find_map_by_name(&self, name: &CStr) -> *mut bpf_map {
        // SAFETY: `self.raw` is valid and `name` is NUL-terminated.
        unsafe { bpf_object__find_map_by_name(self.raw, name.as_ptr()) }
    }

    pub fn find_program_by_name(&self, name: &CStr) -> *mut bpf_program {
        // SAFETY: `self.raw` is valid and `name` is NUL-terminated.
        unsafe { bpf_object__find_program_by_name(self.raw, name.as_ptr()) }
    }
}

impl Drop for BpfObject {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was returned by `bpf_object__open_file` and is owned here.
            unsafe {
                bpf_object__close(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

// Re-export helpers for map/prog configuration to keep `loader.rs` concise.
pub fn map_set_autocreate(m: *mut bpf_map, autocreate: bool) {
    // SAFETY: Caller verified `m` is non-null from `BpfObject::find_map_by_name`.
    unsafe {
        let _ = bpf_map__set_autocreate(m, autocreate);
    }
}

pub fn map_autocreate(m: *const bpf_map) -> bool {
    // SAFETY: Caller verified `m` is non-null.
    unsafe { bpf_map__autocreate(m) }
}

pub fn map_set_type(m: *mut bpf_map, ty: u32) {
    // SAFETY: Caller verified `m` is non-null.
    unsafe {
        let _ = bpf_map__set_type(m, ty);
    }
}

pub fn map_set_flags(m: *mut bpf_map, flags: u32) {
    // SAFETY: Caller verified `m` is non-null.
    unsafe {
        let _ = bpf_map__set_map_flags(m, flags);
    }
}

pub fn map_fd(m: *const bpf_map) -> c_int {
    // SAFETY: Caller verified `m` is non-null.
    unsafe { bpf_map__fd(m) }
}

pub fn prog_set_autoload(p: *mut bpf_program, autoload: bool) {
    // SAFETY: Caller verified `p` is non-null.
    unsafe {
        let _ = bpf_program__set_autoload(p, autoload);
    }
}

pub fn prog_autoload(p: *const bpf_program) -> bool {
    // SAFETY: Caller verified `p` is non-null.
    unsafe { bpf_program__autoload(p) }
}

pub fn prog_set_type(p: *mut bpf_program, ty: u32) {
    // SAFETY: Caller verified `p` is non-null.
    unsafe {
        let _ = bpf_program__set_type(p, ty);
    }
}

pub fn prog_set_expected_attach_type(p: *mut bpf_program, ty: u32) {
    // SAFETY: Caller verified `p` is non-null.
    unsafe {
        let _ = bpf_program__set_expected_attach_type(p, ty);
    }
}

pub fn prog_fd(p: *const bpf_program) -> c_int {
    // SAFETY: Caller verified `p` is non-null.
    unsafe { bpf_program__fd(p) }
}
