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

//! Pure Rust implementation of Android 17 `netbpfload` (Tethering Mainline APEX).

mod bpf_syscall;
mod elf_loader;
mod loader;
mod sys;

use std::env;
use std::process;

fn main() {
    // S lacks the sepolicy to make non-root uid KernelLogger viable.
    sys::init_logging(sys::is_at_least_t());

    // U QPR3+: never run twice -- exit if bpf.progs_loaded is already set.
    if sys::get_int_property(c"bpf.progs_loaded", 0) != 0 && sys::current_uid() == 0 {
        alog_e!("bpf.progs_loaded already set to 1 - exiting.");
        process::exit(0);
    }

    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "done" {
        // Re-exec'ed from platform bpfloader to finalize boot BPF loading.
        if !sys::set_property(c"bpf.progs_loaded", c"1") {
            alog_e!("Failed to set bpf.progs_loaded property to 1.");
            process::exit(125);
        }
        alog_i!("success.");
        process::exit(0);
    }

    let argv0 = args.first().map(String::as_str).unwrap_or("netbpfload");
    let code = loader::do_load(argv0);
    process::exit(code);
}
