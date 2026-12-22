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

//! Pure Rust ELF64 BPF object metadata reader (`ElfObject.h` + `bpf_map_def.h` parity).
//!
//! Parses `.android_maps` (`BpfMapDef`), `.android_progs` (`BpfProgDef`), and
//! `STT_FUNC` code section symbols via read-only `mmap` with `/proc/self/exe`
//! `st_dev` verification.

use std::ffi::{c_void, CStr};
use std::mem::{align_of, size_of};
use std::ptr;
use std::slice;
use std::sync::OnceLock;

use crate::sys::{
    errno, fstat, mmap, munmap, open, stat, strerror_string, OwnedFd, Stat, MAP_FAILED,
    MAP_PRIVATE, O_CLOEXEC, O_RDONLY, PROT_READ,
};
use crate::{alog_e, alog_v, alog_w};

pub const BPF_DEF_CHAR_ARRAY_SIZE: usize = 70;

const SHT_SYMTAB: u32 = 2;
const STT_FUNC: u8 = 2;

/// Exact ABI match for `struct bpf_map_def` in `bpf/progs/include/bpf_map_def.h`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct BpfMapDef {
    pub r#type: u32,
    pub map_flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub min_api_level_full: i32,
    pub max_api_level_full: i32,
    pub min_kver: u32,
    pub max_kver: u32,
    pub create_location: [u8; BPF_DEF_CHAR_ARRAY_SIZE],
    pub pin_location: [u8; BPF_DEF_CHAR_ARRAY_SIZE],
    pub name_idx: u32,
}

const _: () = assert!(size_of::<BpfMapDef>() == 40 + 2 * BPF_DEF_CHAR_ARRAY_SIZE);
const _: () = assert!(align_of::<BpfMapDef>() == 4);

impl BpfMapDef {
    pub fn name_cstr(&self) -> &CStr {
        let idx = (self.name_idx as usize).min(self.pin_location.len() - 1);
        cstr_from_fixed(&self.pin_location[idx..])
    }

    pub fn pin_location_cstr(&self) -> &CStr {
        cstr_from_fixed(&self.pin_location)
    }

    pub fn create_location_cstr(&self) -> Option<&CStr> {
        if self.create_location[0] == 0 {
            None
        } else {
            Some(cstr_from_fixed(&self.create_location))
        }
    }
}

/// Exact ABI match for `struct bpf_prog_def` in `bpf/progs/include/bpf_map_def.h`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct BpfProgDef {
    pub r#type: u32,
    pub attach_type: u32,
    pub uid: u32,
    pub gid: u32,
    pub min_kver: u32,
    pub max_kver: u32,
    pub optional: bool,
    pub pad0: [u8; 3],
    pub min_api_level_full: i32,
    pub max_api_level_full: i32,
    pub create_location: [u8; BPF_DEF_CHAR_ARRAY_SIZE],
    pub pin_location: [u8; BPF_DEF_CHAR_ARRAY_SIZE],
    pub name_idx: u32,
}

const _: () = assert!(size_of::<BpfProgDef>() == 40 + 2 * BPF_DEF_CHAR_ARRAY_SIZE);
const _: () = assert!(align_of::<BpfProgDef>() == 4);

impl BpfProgDef {
    pub fn name_cstr(&self) -> &CStr {
        let idx = (self.name_idx as usize).min(self.pin_location.len() - 1);
        cstr_from_fixed(&self.pin_location[idx..])
    }

    pub fn pin_location_cstr(&self) -> &CStr {
        cstr_from_fixed(&self.pin_location)
    }

    pub fn create_location_cstr(&self) -> Option<&CStr> {
        if self.create_location[0] == 0 {
            None
        } else {
            Some(cstr_from_fixed(&self.create_location))
        }
    }
}

fn cstr_from_fixed(buf: &[u8]) -> &CStr {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or_else(|| {
        alog_e!("Unterminated fixed ASCIIZ string in bpf_{{map,prog}}_def");
        std::process::abort();
    });
    // SAFETY: `nul` is the first NUL byte in `buf`.
    unsafe { CStr::from_bytes_with_nul_unchecked(&buf[..=nul]) }
}

// Standard ELF64 structures (<elf.h>)
#[allow(dead_code)]
#[repr(C)]
#[derive(Copy, Clone)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Copy, Clone)]
struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Copy, Clone)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

const _: () = assert!(size_of::<Elf64Ehdr>() == 64);
const _: () = assert!(size_of::<Elf64Shdr>() == 64);
const _: () = assert!(size_of::<Elf64Sym>() == 24);

fn elf_st_type(info: u8) -> u8 {
    info & 0xf
}

static SELF_DEV: OnceLock<u64> = OnceLock::new();

fn self_device_id() -> u64 {
    *SELF_DEV.get_or_init(|| {
        let mut st: Stat = unsafe { std::mem::zeroed() };
        // SAFETY: Valid static path and stack-allocated `Stat`.
        if unsafe { stat(c"/proc/self/exe".as_ptr(), &mut st) } < 0 {
            let err = errno();
            alog_e!("stat(/proc/self/exe) failed: {}", strerror_string(err));
            std::process::abort();
        }
        st.st_dev
    })
}

pub struct CodeSection<'a> {
    pub program_name: &'a CStr,
    pub prog_def: &'a BpfProgDef,
}

/// Memory-mapped ELF64 object mirroring `bpf/headers/include/bpf/ElfObject.h`.
pub struct ElfObject {
    base: *mut c_void,
    size: usize,
    sh_offset: usize,
    sh_count: usize,
    strtab_offset: usize,
    strtab_len: usize,
    sorted_symtab: Vec<Elf64Sym>,
}

impl ElfObject {
    pub fn open(path: &CStr, same_device: bool) -> Self {
        let path_lossy = path.to_string_lossy();
        // SAFETY: `path` is NUL-terminated.
        let raw_fd = unsafe { open(path.as_ptr(), O_RDONLY | O_CLOEXEC) };
        let fd = OwnedFd::from_raw(raw_fd).unwrap_or_else(|| {
            let err = errno();
            alog_e!("open({path_lossy}) failed: {}", strerror_string(err));
            std::process::abort();
        });

        let mut st: Stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is open and `st` is stack-allocated.
        if unsafe { fstat(fd.as_raw(), &mut st) } < 0 {
            let err = errno();
            alog_e!("fstat({path_lossy}) failed: {}", strerror_string(err));
            std::process::abort();
        }

        if same_device {
            let self_dev = self_device_id();
            if st.st_dev != self_dev {
                alog_e!(
                    "file {path_lossy} is on device {}, while we are on device {self_dev}",
                    st.st_dev
                );
                std::process::abort();
            }
        }

        let size = st.st_size as usize;
        if size < size_of::<Elf64Ehdr>() {
            alog_e!("file {path_lossy} too small: {size}");
            std::process::abort();
        }

        // SAFETY: `fd` is open read-only and `size > 0`.
        let base = unsafe { mmap(ptr::null_mut(), size, PROT_READ, MAP_PRIVATE, fd.as_raw(), 0) };
        if base == MAP_FAILED {
            let err = errno();
            alog_e!("mmap({path_lossy}) failed: {}", strerror_string(err));
            std::process::abort();
        }

        // SAFETY: `size >= size_of::<Elf64Ehdr>()` and `base` is page-aligned.
        let eh = unsafe { &*(base.cast::<Elf64Ehdr>()) };
        let sh_table_bytes = (eh.e_shnum as u64).saturating_mul(eh.e_shentsize as u64);
        if eh.e_shoff.saturating_add(sh_table_bytes) > size as u64 {
            alog_e!("file {path_lossy} shdr table beyond file size");
            std::process::abort();
        }
        if usize::from(eh.e_shentsize) != size_of::<Elf64Shdr>() {
            alog_e!("file {path_lossy} shdr entry size mismatch");
            std::process::abort();
        }

        let sh_offset = eh.e_shoff as usize;
        let sh_count = usize::from(eh.e_shnum);
        let shstrndx = usize::from(eh.e_shstrndx);

        let mut obj = Self {
            base,
            size,
            sh_offset,
            sh_count,
            strtab_offset: 0,
            strtab_len: 0,
            sorted_symtab: Vec::new(),
        };

        if let Some(shdr) = obj.shdrs().get(shstrndx) {
            let off = shdr.sh_offset as usize;
            let len = shdr.sh_size as usize;
            if off <= obj.size && len <= obj.size - off {
                obj.strtab_offset = off;
                obj.strtab_len = len;
            }
        }

        let symtab: &[Elf64Sym] = obj.read_section_by_type(SHT_SYMTAB).unwrap_or_else(|| {
            alog_e!("file {path_lossy} symtab not found");
            std::process::abort();
        });
        let mut sorted = symtab.to_vec();
        sorted.sort_by_key(|s| s.st_value);
        obj.sorted_symtab = sorted;
        obj
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: `self.base` is mapped for `self.size` readable bytes.
        unsafe { slice::from_raw_parts(self.base.cast::<u8>(), self.size) }
    }

    fn shdrs(&self) -> &[Elf64Shdr] {
        // SAFETY: Validated in `ElfObject::open` to be within `self.size` and aligned.
        unsafe {
            let ptr = self.base.cast::<u8>().add(self.sh_offset).cast::<Elf64Shdr>();
            slice::from_raw_parts(ptr, self.sh_count)
        }
    }

    fn strtab(&self) -> &[u8] {
        &self.bytes()[self.strtab_offset..self.strtab_offset + self.strtab_len]
    }

    fn get_str(&self, off: u32) -> Option<&CStr> {
        let off = off as usize;
        let tab = self.strtab();
        if off >= tab.len() {
            return None;
        }
        let slice = &tab[off..];
        let nul = slice.iter().position(|&b| b == 0)?;
        // SAFETY: `nul` is the first NUL byte in `slice`.
        Some(unsafe { CStr::from_bytes_with_nul_unchecked(&slice[..=nul]) })
    }

    fn get_section_by_idx<T>(&self, idx: usize) -> Option<&[T]> {
        let s = self.shdrs().get(idx)?;
        let off = s.sh_offset as usize;
        let sz = s.sh_size as usize;
        if off > self.size || sz > self.size - off {
            return None;
        }
        if sz % size_of::<T>() != 0 {
            std::process::abort();
        }
        let count = sz / size_of::<T>();
        // SAFETY: Bounds checked above; `self.base` is valid for `self.size`.
        Some(unsafe {
            let ptr = self.base.cast::<u8>().add(off).cast::<T>();
            slice::from_raw_parts(ptr, count)
        })
    }

    fn read_section_by_type<T>(&self, sh_type: u32) -> Option<&[T]> {
        for (i, s) in self.shdrs().iter().enumerate() {
            if s.sh_type != sh_type {
                continue;
            }
            let data = self.get_section_by_idx::<T>(i)?;
            if data.is_empty() && s.sh_size > 0 {
                return None;
            }
            return Some(data);
        }
        None
    }

    /// Mirrors `ElfObject::readSectionByName<T>`: returns `Ok(&[])` if section is absent.
    pub fn read_section_by_name<T>(&self, name: &str) -> Result<&[T], ()> {
        for (i, s) in self.shdrs().iter().enumerate() {
            let Some(secname) = self.get_str(s.sh_name) else {
                continue;
            };
            if secname.to_bytes() == name.as_bytes() {
                let data = self.get_section_by_idx::<T>(i).ok_or(())?;
                if data.is_empty() && s.sh_size > 0 {
                    return Err(());
                }
                return Ok(data);
            }
        }
        Ok(&[])
    }

    pub fn get_section_sym_names(
        &self,
        section_name: &str,
        symbol_type: Option<u8>,
    ) -> Result<Vec<&CStr>, ()> {
        let mut sec_idx: Option<u16> = None;
        for (i, s) in self.shdrs().iter().enumerate() {
            let name = self.get_str(s.sh_name).ok_or(())?;
            if name.to_bytes() == section_name.as_bytes() {
                sec_idx = Some(i as u16);
                break;
            }
        }

        let Some(sec_idx) = sec_idx else {
            alog_w!("No {section_name} section could be found in elf object");
            return Err(());
        };

        let mut names = Vec::new();
        for sym in &self.sorted_symtab {
            if let Some(ty) = symbol_type {
                if elf_st_type(sym.st_info) != ty {
                    continue;
                }
            }
            if sym.st_shndx == sec_idx {
                let s = self.get_str(sym.st_name).ok_or(())?;
                names.push(s);
            }
        }
        Ok(names)
    }

    /// Mirrors `NetBpfLoad.cpp::readCodeSections()`.
    pub fn read_code_sections(&self) -> Result<Vec<CodeSection<'_>>, ()> {
        let pd: &[BpfProgDef] = self.read_section_by_name(".android_progs")?;
        let prog_def_names = if !pd.is_empty() {
            self.get_section_sym_names(".android_progs", None)?
        } else {
            Vec::new()
        };

        let mut cs = Vec::new();
        for (i, shdr) in self.shdrs().iter().enumerate() {
            let name_cstr = self.get_str(shdr.sh_name).ok_or(())?;
            let name_bytes = name_cstr.to_bytes();

            // Skip empty, dot-prefixed (e.g. .rel*, .maps, .android_*), and non-slash sections.
            if name_bytes.is_empty() || name_bytes[0] == b'.' {
                continue;
            }
            let Some(first_slash) = name_bytes.iter().position(|&b| b == b'/') else {
                continue;
            };
            let name_str = name_cstr.to_str().map_err(|_| ())?;
            let mut sanitized = name_str.as_bytes().to_vec();
            sanitized[first_slash] = b'_';
            if sanitized.contains(&b'/') {
                // Only one slash is allowed in BPF program section names.
                std::process::abort();
            }

            let sec_bytes = self.get_section_by_idx::<u8>(i).unwrap_or(&[]);
            if sec_bytes.is_empty() {
                if shdr.sh_size > 0 {
                    return Err(());
                }
                continue;
            }
            let sanitized_str = String::from_utf8_lossy(&sanitized);
            alog_v!("Loaded code section {i} ({sanitized_str})");

            let cs_sym_names = self.get_section_sym_names(name_str, Some(STT_FUNC))?;
            if cs_sym_names.is_empty() {
                continue;
            }
            let program_name = cs_sym_names[0];
            let mut prog_def_name = program_name.to_bytes().to_vec();
            prog_def_name.extend_from_slice(b"_def");

            let mut prog_def: Option<&BpfProgDef> = None;
            for (j, def_name) in prog_def_names.iter().enumerate() {
                if def_name.to_bytes() == prog_def_name.as_slice() {
                    prog_def = Some(&pd[j]);
                    break;
                }
            }
            let prog_def = prog_def.unwrap_or_else(|| std::process::abort());
            cs.push(CodeSection {
                program_name,
                prog_def,
            });
        }

        Ok(cs)
    }
}

impl Drop for ElfObject {
    fn drop(&mut self) {
        if self.base != MAP_FAILED && !self.base.is_null() {
            // SAFETY: `self.base` was mapped with `mmap` for `self.size` bytes.
            unsafe {
                munmap(self.base, self.size);
            }
        }
    }
}
