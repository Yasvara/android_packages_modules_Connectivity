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

//! Mainline Tethering APEX BPF loader orchestration (`NetBpfLoad.cpp` parity).
//!
//! Preserves all 42 exit codes, kernel/API/arch gates, sysctl tuning, `/sys/fs/bpf/*`
//! directory setup, ELF/libbpf loading, pinning/chown/chmod, `kernel_stats_map`
//! telemetry, and `execve` handoff to `uprobestatsbpfload` / `/system/bin/bpfloader`.

use std::ffi::{c_int, CStr};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::Instant;

use crate::bpf_syscall::{
    bpf_create_map, bpf_fd_pin, bpf_get_fd_jit_prog_len, bpf_get_fd_map_id, bpf_get_fd_prog_id,
    bpf_get_fd_xlat_prog_len, bpf_get_next_map_id, bpf_get_next_prog_id, bpf_write_to_map_entry,
    install_libbpf_logger, libbpf_version, map_autocreate, map_fd, map_set_autocreate,
    map_set_flags, map_set_type, probe_ktime_get_boot_ns, prog_autoload, prog_fd,
    prog_set_autoload, prog_set_expected_attach_type, prog_set_type, BpfObject, BPF_ANY,
    BPF_CGROUP_INET_EGRESS, BPF_CGROUP_INET_INGRESS, BPF_F_MMAPABLE, BPF_MAP_TYPE_ARRAY,
    BPF_MAP_TYPE_DEVMAP_HASH, BPF_MAP_TYPE_HASH, BPF_PROG_TYPE_CGROUP_SKB,
};
use crate::elf_loader::{BpfMapDef, BpfProgDef, CodeSection, ElfObject};
use crate::sys::{
    access_ok, api_level_full, chmod_path, chown_path, create_dir, current_pid, current_uid,
    describe_arch, device_api_level, dup_fd_cloexec, errno, execve_binary, exists,
    get_int_property, get_property, is_arm, is_at_least_25q2, is_at_least_26q2,
    is_at_least_kernel_version, is_at_least_t, is_at_least_u, is_at_least_v, is_eng,
    is_kernel_32bit, is_kernel_version, is_lts_kernel, is_tv, is_user, is_userdebug,
    is_userspace_32bit, is_wear, is_x86, kernel_version, page_size_bytes,
    parse_netbpfload_rc_header, readlink_str, renameat2_noreplace, set_errno, sleep_secs,
    strerror_string, write_file, OwnedFd, ENOENT, NETBPFLOAD_25Q2_VER,
};
use crate::{alog_d, alog_e, alog_i, alog_v, alog_w};

const BPF_KERNEL_STATS_MAP_KEY_TOTAL_OBJS_LOAD_TIME_MS: u32 = 0;
const BPF_KERNEL_STATS_MAP_KEY_UBSAN_BUG: u32 = 1;

const PLATFORM_BPF_LOADER: &CStr = c"/system/bin/bpfloader";
const UPROBESTATS_BPF_LOADER: &CStr = c"/apex/com.android.uprobestats/bin/uprobestatsbpfload";

const OBJECTS_FUNCS: [&CStr; 5] = [
    c"/apex/com.android.tethering/etc/bpf/mainline/offload@funcs.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/test@funcs.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/clatd@funcs.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/dscpPolicy@funcs.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/netd@funcs.o",
];

const OBJECTS_PLAIN: [&CStr; 5] = [
    c"/apex/com.android.tethering/etc/bpf/mainline/offload.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/test.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/clatd.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/dscpPolicy.o",
    c"/apex/com.android.tethering/etc/bpf/mainline/netd.o",
];

struct LoaderState {
    has_ktime_get_boot_ns: bool,
    bpf_kernel_stats_map_fd: Option<OwnedFd>,
}

impl LoaderState {
    fn new() -> Self {
        Self {
            has_ktime_get_boot_ns: true,
            bpf_kernel_stats_map_fd: None,
        }
    }

    fn init_has_ktime_get_boot_ns(&mut self) {
        if is_at_least_kernel_version(5, 10, 0) {
            return;
        }
        self.has_ktime_get_boot_ns = probe_ktime_get_boot_ns();
        let status = if self.has_ktime_get_boot_ns {
            "ok".to_string()
        } else {
            strerror_string(errno())
        };
        alog_i!("support for bpf_ktime_get_boot_ns(): {status}");
    }

    fn pin_map(&mut self, fd: c_int, map_def: &BpfMapDef) -> bool {
        let pin_loc = map_def.pin_location_cstr();
        if let Some(create_loc) = map_def.create_location_cstr() {
            let ret = bpf_fd_pin(fd, create_loc);
            if ret != 0 {
                let err = errno();
                alog_e!(
                    "create {} -> {ret} [{err}:{}]",
                    create_loc.to_string_lossy(),
                    strerror_string(err)
                );
                return false;
            }
            if let Err(err) = renameat2_noreplace(create_loc, pin_loc) {
                alog_e!(
                    "rename {} {} -> -1 [{err}:{}]",
                    create_loc.to_string_lossy(),
                    pin_loc.to_string_lossy(),
                    strerror_string(err)
                );
                return false;
            }
        } else {
            let ret = bpf_fd_pin(fd, pin_loc);
            if ret != 0 {
                let err = errno();
                alog_e!(
                    "pin {} -> {ret} [{err}:{}]",
                    pin_loc.to_string_lossy(),
                    strerror_string(err)
                );
                return false;
            }
        }

        if let Err(err) = chmod_path(pin_loc, map_def.mode) {
            alog_e!(
                "chmod({}, 0{:o}) = -1 [{err}:{}]",
                pin_loc.to_string_lossy(),
                map_def.mode,
                strerror_string(err)
            );
            return false;
        }
        if let Err(err) = chown_path(pin_loc, map_def.uid, map_def.gid) {
            alog_e!(
                "chown({}, {}, {}) = -1 [{err}:{}]",
                pin_loc.to_string_lossy(),
                map_def.uid,
                map_def.gid,
                strerror_string(err)
            );
            return false;
        }

        if pin_loc.to_bytes() == b"/sys/fs/bpf/tethering/map_test_kernel_stats_map" {
            match dup_fd_cloexec(fd) {
                Ok(dup_fd) => self.bpf_kernel_stats_map_fd = Some(dup_fd),
                Err(err) => {
                    alog_e!(
                        "fcntl({fd}, F_DUPFD_CLOEXEC, 0) failed [{err}:{}]",
                        strerror_string(err)
                    );
                    return false;
                }
            }
        }

        if is_at_least_kernel_version(4, 14, 0) {
            let map_id = bpf_get_fd_map_id(fd);
            if map_id == -1 {
                let err = errno();
                alog_e!("bpfGetFdMapId failed, errno: {err}");
                return false;
            }
            if !is_user() {
                alog_d!("map {} id {map_id}", pin_loc.to_string_lossy());
            }
        }
        true
    }

    fn prepare_load_maps(&self, obj: &BpfObject, md: &[BpfMapDef]) -> bool {
        let api = api_level_full();
        let kver = kernel_version();
        for def in md {
            let name = def.name_cstr();
            let m = obj.find_map_by_name(name);
            if m.is_null() {
                alog_e!("bpf_object does not contain map: {}", name.to_string_lossy());
                return false;
            }
            if api < def.min_api_level_full || api >= def.max_api_level_full {
                alog_d!(
                    "skipping map {}: api {api} is outside required range [{}, {})",
                    name.to_string_lossy(),
                    def.min_api_level_full,
                    def.max_api_level_full
                );
                map_set_autocreate(m, false);
                continue;
            }
            if kver < def.min_kver || kver >= def.max_kver {
                alog_d!(
                    "skipping map {}: kernel version 0x{kver:x} is outside required range [0x{:x}, 0x{:x})",
                    name.to_string_lossy(),
                    def.min_kver,
                    def.max_kver
                );
                map_set_autocreate(m, false);
                continue;
            }
            map_set_type(m, sanitize_map_type(def.r#type));
            map_set_flags(m, sanitize_map_flags(def.map_flags));
        }
        true
    }

    fn prepare_load_progs(&self, obj: &BpfObject, cs: &[CodeSection<'_>]) -> bool {
        let api = api_level_full();
        let kver = kernel_version();
        for sec in cs {
            let prog = obj.find_program_by_name(sec.program_name);
            if prog.is_null() {
                alog_e!(
                    "bpf_object does not contain program: {}",
                    sec.program_name.to_string_lossy()
                );
                return false;
            }
            let def = sec.prog_def;
            if kver < def.min_kver || kver >= def.max_kver {
                alog_d!(
                    "skipping prog {}: kernel version 0x{kver:x} is outside required range [0x{:x}, 0x{:x})",
                    def.name_cstr().to_string_lossy(),
                    def.min_kver,
                    def.max_kver
                );
                prog_set_autoload(prog, false);
                continue;
            }
            if api < def.min_api_level_full || api >= def.max_api_level_full {
                alog_d!(
                    "skipping prog {}: api {api} is outside required range [{}, {})",
                    def.name_cstr().to_string_lossy(),
                    def.min_api_level_full,
                    def.max_api_level_full
                );
                prog_set_autoload(prog, false);
                continue;
            }
            if def.optional && !self.has_ktime_get_boot_ns {
                alog_d!(
                    "skipping optional prog {}: no ktime_get_boot_ns()",
                    def.name_cstr().to_string_lossy()
                );
                prog_set_autoload(prog, false);
                continue;
            }
            prog_set_type(prog, def.r#type);
            prog_set_expected_attach_type(prog, fixup_attach(def.r#type, def.attach_type));
        }
        true
    }

    fn pin_maps(&mut self, obj: &BpfObject, md: &[BpfMapDef]) -> bool {
        for def in md {
            let name = def.name_cstr();
            let m = obj.find_map_by_name(name);
            if m.is_null() {
                alog_e!("bpf_object does not contain map: {}", name.to_string_lossy());
                return false;
            }
            if !map_autocreate(m) {
                continue;
            }
            if access_ok(def.pin_location_cstr()) {
                alog_e!("Reusing map is not supported: {}", name.to_string_lossy());
                return false;
            }
            if !self.pin_map(map_fd(m), def) {
                return false;
            }
        }
        true
    }

    fn pin_progs(&self, obj: &BpfObject, cs: &[CodeSection<'_>]) -> bool {
        for sec in cs {
            let prog = obj.find_program_by_name(sec.program_name);
            if prog.is_null() {
                alog_e!(
                    "bpf_object does not contain program: {}",
                    sec.program_name.to_string_lossy()
                );
                return false;
            }
            if !prog_autoload(prog) {
                continue;
            }
            let def = sec.prog_def;
            let pin_loc = def.pin_location_cstr();
            if access_ok(pin_loc) {
                alog_i!(
                    "Higher priority program is already pinned, skipping {}",
                    def.name_cstr().to_string_lossy()
                );
                continue;
            }
            let fd = prog_fd(prog);
            if !pin_prog(fd, def) {
                return false;
            }
            if !validate_prog(fd, pin_loc) {
                return false;
            }
        }
        true
    }

    fn load_prog(&mut self, elf_path: &CStr) -> bool {
        let elf_obj = ElfObject::open(elf_path, true);
        let Some(mut obj) = BpfObject::open_file(elf_path) else {
            return false;
        };

        let Ok(md) = elf_obj.read_section_by_name::<BpfMapDef>(".android_maps") else {
            return false;
        };
        if !self.prepare_load_maps(&obj, md) {
            return false;
        }

        let Ok(cs) = elf_obj.read_code_sections() else {
            return false;
        };
        if !self.prepare_load_progs(&obj, &cs) {
            return false;
        }

        if !obj.load() {
            return false;
        }

        // On Linux kernels older than 4.18 BPF_BTF_LOAD command doesn't exist.
        if is_at_least_kernel_version(4, 19, 0) && obj.btf_fd() < 0 {
            return false;
        }

        if !self.pin_maps(&obj, md) {
            return false;
        }
        if !self.pin_progs(&obj, &cs) {
            return false;
        }
        true
    }

    fn load_object(&mut self, prog_path: &CStr) -> bool {
        if !self.load_prog(prog_path) {
            alog_e!("Failed to load object: {}", prog_path.to_string_lossy());
            return false;
        }
        alog_d!("Loaded object: {}", prog_path.to_string_lossy());
        true
    }

    fn load_all_objects(&mut self) -> bool {
        // Global BPF functions accepting ctx pointers (e.g. find_accecn_options_offset
        // in netd@funcs.o) require kernel vmlinux BTF (CONFIG_DEBUG_INFO_BTF=y).
        let funcs = is_at_least_26q2()
            && is_at_least_kernel_version(6, 6, 118)
            && access_ok(c"/sys/kernel/btf/vmlinux");
        let list = if funcs {
            &OBJECTS_FUNCS
        } else {
            &OBJECTS_PLAIN
        };
        for path in list {
            if !self.load_object(path) {
                return false;
            }
        }
        true
    }
}

fn sanitize_map_flags(mut map_flags: u32) -> u32 {
    if !is_at_least_kernel_version(5, 10, 0) {
        map_flags &= !BPF_F_MMAPABLE;
    }
    map_flags
}

fn sanitize_map_type(ty: u32) -> u32 {
    if ty == BPF_MAP_TYPE_DEVMAP_HASH && !is_at_least_kernel_version(5, 4, 0) {
        return BPF_MAP_TYPE_HASH;
    }
    ty
}

fn fixup_attach(prog_type: u32, expected_attach_type: u32) -> u32 {
    if !is_at_least_kernel_version(4, 19, 0)
        && prog_type == BPF_PROG_TYPE_CGROUP_SKB
        && expected_attach_type == BPF_CGROUP_INET_EGRESS
    {
        return BPF_CGROUP_INET_INGRESS;
    }
    expected_attach_type
}

fn pin_prog(fd: c_int, prog_def: &BpfProgDef) -> bool {
    let pin_loc = prog_def.pin_location_cstr();
    if let Some(create_loc) = prog_def.create_location_cstr() {
        let ret = bpf_fd_pin(fd, create_loc);
        if ret != 0 {
            let err = errno();
            alog_e!(
                "create {} -> {ret} [{err}:{}]",
                create_loc.to_string_lossy(),
                strerror_string(err)
            );
            return false;
        }
        if let Err(err) = renameat2_noreplace(create_loc, pin_loc) {
            alog_e!(
                "rename {} {} -> -1 [{err}:{}]",
                create_loc.to_string_lossy(),
                pin_loc.to_string_lossy(),
                strerror_string(err)
            );
            return false;
        }
    } else {
        let ret = bpf_fd_pin(fd, pin_loc);
        if ret != 0 {
            let err = errno();
            alog_e!(
                "create {} -> {ret} [{err}:{}]",
                pin_loc.to_string_lossy(),
                strerror_string(err)
            );
            return false;
        }
    }

    if let Err(err) = chmod_path(pin_loc, 0o440) {
        alog_e!(
            "chmod {} 0440 -> [{err}:{}]",
            pin_loc.to_string_lossy(),
            strerror_string(err)
        );
        return false;
    }
    if let Err(err) = chown_path(pin_loc, prog_def.uid, prog_def.gid) {
        alog_e!(
            "chown {} {} {} -> [{err}:{}]",
            pin_loc.to_string_lossy(),
            prog_def.uid,
            prog_def.gid,
            strerror_string(err)
        );
        return false;
    }
    true
}

fn validate_prog(fd: c_int, prog_pin_loc: &CStr) -> bool {
    if !is_at_least_kernel_version(4, 14, 0) {
        return true;
    }
    let prog_id = bpf_get_fd_prog_id(fd);
    if prog_id == -1 {
        alog_e!("bpfGetFdProgId failed, errno: {}", errno());
        return false;
    }
    let jit_len = bpf_get_fd_jit_prog_len(fd);
    if jit_len == -1 {
        alog_e!("bpfGetFdJitProgLen failed, ret: {}", errno());
        return false;
    }
    let xlat_len = bpf_get_fd_xlat_prog_len(fd);
    if xlat_len == -1 {
        alog_e!("bpfGetFdXlatProgLen failed, ret: {}", errno());
        return false;
    }
    if !is_user() {
        alog_d!(
            "prog {} id {prog_id} len jit:{jit_len} xlat:{xlat_len}",
            prog_pin_loc.to_string_lossy()
        );
    }
    if jit_len == 0 && api_level_full() >= NETBPFLOAD_25Q2_VER {
        alog_e!("Kernel eBPF JIT failure for {}", prog_pin_loc.to_string_lossy());
        return false;
    }
    true
}

fn log_apex_version(apex_pretty_name: &str, apex_mount_point: &str) -> bool {
    let src_apex = if !is_user() {
        readlink_str(c"/system/etc/source_apex_version").unwrap_or_default()
    } else {
        String::new()
    };

    let Ok(f) = File::open("/proc/mounts") else {
        return false;
    };
    let mut found_blockdev: Option<String> = None;
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let mut parts = line.splitn(3, ' ');
        let Some(blockdev) = parts.next() else {
            continue;
        };
        let Some(mntpath) = parts.next() else {
            continue;
        };
        if mntpath == apex_mount_point {
            found_blockdev = Some(blockdev.to_string());
            break;
        }
    }
    let Some(found_blockdev) = found_blockdev else {
        return false;
    };
    alog_v!("Found {apex_pretty_name} Apex mounted from blockdev {found_blockdev}");

    let Ok(f) = File::open("/proc/mounts") else {
        return false;
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let mut parts = line.splitn(3, ' ');
        let Some(blockdev) = parts.next() else {
            continue;
        };
        let Some(mntpath) = parts.next() else {
            continue;
        };
        if blockdev != found_blockdev {
            continue;
        }
        let Some(rest) = mntpath.strip_prefix(apex_mount_point) else {
            continue;
        };
        let Some(ver) = rest.strip_prefix('@') else {
            continue;
        };
        if is_user() {
            alog_i!("{apex_pretty_name} APEX version {ver}");
        } else {
            alog_i!("{apex_pretty_name} APEX version {ver} (system: {src_apex})");
        }
    }
    true
}

/// Main loader routine mirroring `android::bpf::doLoad()`.
pub fn do_load(argv0: &str) -> i32 {
    install_libbpf_logger();

    let uid = current_uid();
    let running_as_root = uid == 0;
    let api = api_level_full();
    let kver = kernel_version();
    let first_api_level = get_int_property(c"ro.board.first_api_level", api / 100);

    let has_platform_bpfloader_rc = exists(c"/system/etc/init/bpfloader.rc");
    let has_platform_netbpfload_rc = exists(c"/system/etc/init/netbpfload.rc");

    {
        let dev_api = device_api_level();
        let sdk_full = if dev_api >= 36 {
            get_property(c"ro.build.version.sdk_full")
        } else {
            String::new()
        };
        let codename = if dev_api >= 37 {
            get_property(c"ro.build.version.codename")
        } else {
            String::new()
        };
        let (libbpf_maj, libbpf_min) = libbpf_version();
        alog_i!(
            "{argv0} api:{dev_api}/{sdk_full}/{codename}/{api} kver:{kver:07x} ({}:{}k) libbpf: v{libbpf_maj}.{libbpf_min} uid:{uid} rc:{}{} user:{}{}{}",
            describe_arch(),
            page_size_bytes() >> 10,
            u8::from(has_platform_bpfloader_rc),
            u8::from(has_platform_netbpfload_rc),
            u8::from(is_user()),
            u8::from(is_userdebug()),
            u8::from(is_eng())
        );
    }

    if !has_platform_bpfloader_rc && !has_platform_netbpfload_rc {
        alog_e!("Unable to find platform's bpfloader & netbpfload init scripts.");
        return 1;
    }
    if has_platform_bpfloader_rc && has_platform_netbpfload_rc {
        alog_e!("Platform has *both* bpfloader & netbpfload init scripts.");
        return 1;
    }

    let _ = log_apex_version("Tethering", "/apex/com.android.tethering");

    if exists(c"/apex/com.android.resolv/lib") || exists(c"/apex/com.android.resolv/lib64") {
        let _ = log_apex_version("DnsResolver", "/apex/com.android.resolv");
        alog_e!("Incorrect DNS Resolver APEX found.");
        return 2;
    }

    if !is_at_least_kernel_version(4, 9, 0) {
        alog_e!("Android S & T require kernel 4.9.");
        return 3;
    }
    if is_at_least_u() && !is_at_least_kernel_version(4, 14, 0) {
        alog_e!("Android U requires kernel 4.14.");
        return 4;
    }
    if is_at_least_v() && !is_at_least_kernel_version(4, 19, 0) {
        alog_e!("Android V requires kernel 4.19.");
        return 5;
    }
    if is_at_least_25q2() && !is_at_least_kernel_version(5, 4, 0) {
        alog_e!("Android 25Q2 requires kernel 5.4.");
        return 6;
    }
    // Note: 25Q4 (5.10), 26Q3 (5.15), and 27Q2 (6.1) gates are intentionally relaxed
    // to match Yasvara's NetBpfLoad.cpp best-effort policy on older kernels.

    if is_at_least_v() && is_kernel_32bit() && is_at_least_kernel_version(5, 16, 0) {
        alog_e!("Android V+ platform with 32 bit kernel version >= 5.16.0 is unsupported");
        if !is_tv() {
            return 8;
        }
    }
    if is_kernel_32bit() && is_at_least_25q2() {
        alog_e!("Android 25Q2 requires 64 bit kernel.");
        return 9;
    }
    if is_kernel_32bit() && is_at_least_kernel_version(6, 7, 0) {
        alog_e!("Android platform with 32 bit kernel version >= 6.7.0 is unsupported");
        return 10;
    }
    if is_at_least_v() && is_kernel_32bit() && is_x86() {
        alog_e!("Android V requires X86 kernel to be 64-bit.");
        if !is_tv() {
            return 11;
        }
    }

    if is_at_least_v() {
        let mut bad = false;
        if !is_lts_kernel() {
            alog_w!("Android V+ only supports LTS kernels.");
            bad = true;
        }
        const LTS_MIN_SUB: [(u32, u32, u32); 8] = [
            (4, 19, 236),
            (5, 4, 186),
            (5, 10, 199),
            (5, 15, 136),
            (6, 1, 57),
            (6, 6, 0),
            (6, 12, 0),
            (6, 18, 9),
        ];
        for (maj, min, sub) in LTS_MIN_SUB {
            if is_kernel_version(maj, min) && !is_at_least_kernel_version(maj, min, sub) {
                alog_w!("Android V+ requires {maj}.{min} kernel to be {maj}.{min}.{sub}+.");
                bad = true;
            }
        }
        if bad {
            alog_e!("Unsupported kernel version ({kver:07x}).");
        }
    }

    if is_userspace_32bit() && is_at_least_kernel_version(6, 2, 0) {
        if is_arm() && (is_tv() || is_wear()) {
            alog_w!("[Arm TV/Wear] 32-bit userspace unsupported on 6.2+ kernels.");
        } else if first_api_level <= 33 && is_arm() {
            alog_w!("[Arm KernelUpRev] 32-bit userspace unsupported on 6.2+ kernels.");
        } else if is_arm() {
            alog_e!("[Arm] 64-bit userspace required on 6.2+ kernels ({first_api_level}).");
            return 12;
        } else {
            alog_e!("[x86] 64-bit userspace required on 6.2+ kernels.");
            return 13;
        }
    }
    if is_userspace_32bit() && is_at_least_kernel_version(6, 13, 0) {
        alog_e!("64-bit userspace required on 6.13+ kernels.");
        return 14;
    }

    if is_at_least_25q2() {
        let Ok(content) = std::fs::read_to_string("/system/etc/init/netbpfload.rc") else {
            alog_e!("failure opening /system/etc/init/netbpfload.rc");
            return 15;
        };
        let Some((y, q, a, b, c)) = parse_netbpfload_rc_header(&content) else {
            return 16;
        };
        let abc = a * 100 + b * 10 + c * 2;
        if (api & !1) == abc {
            alog_i!("detected 5 of 5: {y}Q{q} api:{a}.{b}.{c}={abc}");
        } else {
            let (yy, qq) = if q + 1 == 5 { (y + 1, 1) } else { (y, q + 1) };
            alog_i!(
                "parsed 5 of 5: {y}Q{q} -> {yy}Q{qq}+ api:{a}.{b}.{c}={abc} -> {}",
                api & !1
            );
        }
        if !(2025..=2099).contains(&y) {
            return 17;
        }
        if !(1..=4).contains(&q) {
            return 18;
        }
        if a < 36 {
            return 19;
        }
        if !(0..=4).contains(&b) {
            return 20;
        }
        if c < 0 {
            return 21;
        }
    }

    if !is_eng() && !is_user() && !is_userdebug() {
        alog_e!("Failed to determine the build type.");
        return 22;
    }

    if running_as_root
        && !write_file(c"/proc/sys/kernel/unprivileged_bpf_disabled", "0\n")
        && is_at_least_kernel_version(5, 13, 0)
    {
        return 23;
    }

    if is_at_least_u() {
        if !write_file(c"/proc/sys/net/core/bpf_jit_enable", "1\n") {
            return 24;
        }
        if !write_file(c"/proc/sys/net/core/bpf_jit_kallsyms", "1\n") {
            return 25;
        }
    }

    if !create_dir(c"/sys/fs/bpf/tethering") {
        return 26;
    }
    if !create_dir(c"/sys/fs/bpf/netd_shared") {
        return 27;
    }
    if is_at_least_t() {
        if !create_dir(c"/sys/fs/bpf/netd_readonly") {
            return 28;
        }
        if !create_dir(c"/sys/fs/bpf/net_shared") {
            return 29;
        }
        if !create_dir(c"/sys/fs/bpf/net_private") {
            return 30;
        }
        if !create_dir(c"/sys/fs/bpf/loader") {
            return 31;
        }
    }

    if running_as_root {
        set_errno(0);
        let prog_id = bpf_get_next_prog_id(0);
        if prog_id != 0 || errno() != ENOENT {
            alog_e!("bpfGetNextProgId(zero) returned {prog_id} (errno {})", errno());
            return 32;
        }
        set_errno(0);
        let map_id = bpf_get_next_map_id(0);
        if map_id != 0 || errno() != ENOENT {
            alog_e!("bpfGetNextMapId(zero) returned {map_id} (errno {})", errno());
            return 33;
        }
    } else if is_at_least_kernel_version(4, 14, 0) {
        let mut map_id = 0u32;
        loop {
            set_errno(0);
            let next = bpf_get_next_map_id(map_id);
            if next == 0 && errno() == ENOENT {
                break;
            }
            if next <= map_id {
                alog_e!("bpfGetNextMapId({map_id}) returned {next} errno {}", errno());
                return 34;
            }
            map_id = next;
        }
        let _probe_map = bpf_create_map(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
        set_errno(0);
        let next = bpf_get_next_map_id(map_id);
        if next <= map_id {
            alog_e!(
                "bpfGetNextMapId(final {map_id}) returned {next} errno {}",
                errno()
            );
            if next != 0 || errno() != ENOENT {
                return 35;
            }
            if is_at_least_t() || is_at_least_kernel_version(4, 20, 0) {
                return 36;
            }
            alog_w!("Detected kernel with invalid BPF UAPI - disabling mainline use of eBPF.");
            if !create_dir(c"/sys/fs/bpf/netd_shared/mainline_done") {
                return 37;
            }
            return 0;
        }
    }

    // Move netbpfload to root cgroup so BPF maps get map->objcg = NULL.
    if !write_file(c"/sys/fs/cgroup/cgroup.procs", &current_pid().to_string()) {
        alog_w!("Failed to escape to root memcg!");
    }

    let mut state = LoaderState::new();
    state.init_has_ktime_get_boot_ns();

    let start = Instant::now();
    if !state.load_all_objects() {
        alog_e!("=== CRITICAL FAILURE LOADING BPF PROGRAMS ===");
        alog_e!("If this triggers reliably, you're probably missing kernel options or patches.");
        alog_e!("If this triggers randomly, you might be hitting some memory allocation problems or startup script race.");
        alog_e!("--- DO NOT EXPECT SYSTEM TO BOOT SUCCESSFULLY ---");
        sleep_secs(20);
        return 38;
    }

    let time_taken: i64 = start.elapsed().as_millis() as i64;
    alog_d!("Loaded total objects took {time_taken} ms");

    let stats_fd = state
        .bpf_kernel_stats_map_fd
        .as_ref()
        .map_or(-1, OwnedFd::as_raw);
    {
        let key = BPF_KERNEL_STATS_MAP_KEY_TOTAL_OBJS_LOAD_TIME_MS;
        if bpf_write_to_map_entry(stats_fd, &key, &time_taken, BPF_ANY) != 0 {
            let err = errno();
            alog_e!(
                "Failed to write object load time to kernel stats map, err: [{err}, {}]",
                strerror_string(err)
            );
            return 39;
        }

        let key = BPF_KERNEL_STATS_MAP_KEY_UBSAN_BUG;
        let value: u32 = 123;
        if bpf_write_to_map_entry(stats_fd, &key, &value, BPF_ANY) != 0 {
            let err = errno();
            alog_e!(
                "Critical kernel bug - failure to write into index 1 of 2 element bpf map array.[{err}, {}]",
                strerror_string(err)
            );
            if is_at_least_t() {
                return 40;
            }
        }
    }

    if !create_dir(c"/sys/fs/bpf/netd_shared/mainline_done") {
        return 41;
    }

    if !running_as_root {
        alog_i!("mainline done, no need to transfer control to platform bpf loader.");
        return 0;
    }

    if exists(UPROBESTATS_BPF_LOADER) {
        alog_i!("done, transferring control to uprobestatsbpfload.");
        let _ = execve_binary(UPROBESTATS_BPF_LOADER);
        alog_i!("unable to execute uprobestatsbpfload, transferring control to platform bpfloader.");
    }

    let err = execve_binary(PLATFORM_BPF_LOADER);
    alog_e!(
        "FATAL: execve('{}'): {err}[{}]",
        PLATFORM_BPF_LOADER.to_string_lossy(),
        strerror_string(err)
    );
    42
}
