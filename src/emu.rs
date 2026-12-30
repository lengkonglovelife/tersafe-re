//! Pure-Rust Unicorn ARM64 ELF emulator (lightweight & deep VFS/JNI/SVC/mmap modes).
//! Zero external crate dependencies — binds directly to `unicorn_ffi::UnicornApi`.

use crate::arm64::RET;
use crate::elf::{r_u64, Elf64};
use crate::unicorn_ffi::{
    UcHandle, UnicornApi, UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_LR, UC_ARM64_REG_PC,
    UC_ARM64_REG_SP, UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X8, UC_PROT_ALL,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::path::Path;

pub const BASE: u64 = 0x4000_0000;
const STACK_BASE: u64 = 0x5000_0000;
const STACK_SIZE: usize = 0x0040_0000;
const HEAP_BASE: u64 = 0x5800_0000;
const HEAP_SIZE: usize = 0x0600_0000;
const MMAP_BASE: u64 = 0x5F00_0000;
const TLS_BASE: u64 = 0x6000_0000;
const JNI_BASE: u64 = 0x6100_0000;
const STUB_BASE: u64 = 0x7000_0000;
const STOP_ADDR: u64 = 0x7FFF_0000;
const PAGE: u64 = 0x1000;

#[inline]
fn align_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}

#[inline]
fn align_up(x: u64) -> u64 {
    (x + PAGE - 1) & !(PAGE - 1)
}

/// Minimal zero-dependency `sscanf` emulator covering `/proc/self/maps` and numeric/string format specifiers.
fn emulate_maps_sscanf(st: &mut EmuState<'_>, src: &str, fmt: &str, out_ptrs: &[u64]) -> usize {
    let sb = src.as_bytes();
    let fb = fmt.as_bytes();
    let mut si = 0usize;
    let mut fi = 0usize;
    let mut arg_i = 0usize;
    let mut assigned = 0usize;

    while fi < fb.len() {
        if fb[fi].is_ascii_whitespace() {
            while fi < fb.len() && fb[fi].is_ascii_whitespace() {
                fi += 1;
            }
            while si < sb.len() && sb[si].is_ascii_whitespace() {
                si += 1;
            }
            continue;
        }
        if fb[fi] != b'%' {
            if si >= sb.len() || sb[si] != fb[fi] {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if fi < fb.len() && fb[fi] == b'%' {
            if si >= sb.len() || sb[si] != b'%' {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }
        let suppress = if fi < fb.len() && fb[fi] == b'*' {
            fi += 1;
            true
        } else {
            false
        };
        let mut width = 0usize;
        while fi < fb.len() && fb[fi].is_ascii_digit() {
            width = width * 10 + (fb[fi] - b'0') as usize;
            fi += 1;
        }
        let mut is_64 = false;
        while fi < fb.len() && matches!(fb[fi], b'l' | b'z' | b't' | b'j') {
            is_64 = true;
            fi += 1;
        }
        if fi >= fb.len() {
            break;
        }
        let spec = fb[fi];
        fi += 1;

        if spec != b'c' && spec != b'[' {
            while si < sb.len() && sb[si].is_ascii_whitespace() {
                si += 1;
            }
        }
        if si >= sb.len() {
            break;
        }

        match spec {
            b'x' | b'X' | b'p' => {
                if sb[si..].starts_with(b"0x") || sb[si..].starts_with(b"0X") {
                    si += 2;
                }
                let start = si;
                let max_e = if width > 0 {
                    (si + width).min(sb.len())
                } else {
                    sb.len()
                };
                while si < max_e && sb[si].is_ascii_hexdigit() {
                    si += 1;
                }
                if si == start {
                    break;
                }
                let val = u64::from_str_radix(&src[start..si], 16).unwrap_or(0);
                if !suppress {
                    if let Some(&ptr) = out_ptrs.get(arg_i) {
                        if ptr != 0 {
                            if is_64 || spec == b'p' {
                                let _ = st.api.mem_write(st.uc, ptr, &val.to_le_bytes());
                            } else {
                                let _ = st.api.mem_write(st.uc, ptr, &(val as u32).to_le_bytes());
                            }
                        }
                    }
                    arg_i += 1;
                    assigned += 1;
                }
            }
            b'd' | b'u' | b'i' => {
                let start = si;
                if (sb[si] == b'-' || sb[si] == b'+') && si + 1 < sb.len() {
                    si += 1;
                }
                let max_e = if width > 0 {
                    (si + width).min(sb.len())
                } else {
                    sb.len()
                };
                while si < max_e && sb[si].is_ascii_digit() {
                    si += 1;
                }
                if si == start || (si == start + 1 && !sb[start].is_ascii_digit()) {
                    break;
                }
                let val = src[start..si].parse::<i64>().unwrap_or(0) as u64;
                if !suppress {
                    if let Some(&ptr) = out_ptrs.get(arg_i) {
                        if ptr != 0 {
                            if is_64 {
                                let _ = st.api.mem_write(st.uc, ptr, &val.to_le_bytes());
                            } else {
                                let _ = st.api.mem_write(st.uc, ptr, &(val as u32).to_le_bytes());
                            }
                        }
                    }
                    arg_i += 1;
                    assigned += 1;
                }
            }
            b's' => {
                let start = si;
                let max_e = if width > 0 {
                    (si + width).min(sb.len())
                } else {
                    sb.len()
                };
                while si < max_e && !sb[si].is_ascii_whitespace() {
                    si += 1;
                }
                if si == start {
                    break;
                }
                if !suppress {
                    if let Some(&ptr) = out_ptrs.get(arg_i) {
                        if ptr != 0 {
                            let mut chunk = sb[start..si].to_vec();
                            chunk.push(0);
                            let _ = st.api.mem_write(st.uc, ptr, &chunk);
                        }
                    }
                    arg_i += 1;
                    assigned += 1;
                }
            }
            b'c' => {
                let n = width.max(1);
                if si + n > sb.len() {
                    break;
                }
                if !suppress {
                    if let Some(&ptr) = out_ptrs.get(arg_i) {
                        if ptr != 0 {
                            let _ = st.api.mem_write(st.uc, ptr, &sb[si..si + n]);
                        }
                    }
                    arg_i += 1;
                    assigned += 1;
                }
                si += n;
            }
            _ => break,
        }
    }
    assigned
}

fn syscall_name(nr: u64) -> &'static str {
    match nr {
        48 => "faccessat",
        56 => "openat",
        57 => "close",
        62 => "lseek",
        63 => "read",
        64 => "write",
        78 => "readlinkat",
        79 => "newfstatat",
        80 => "fstat",
        93 => "exit",
        94 => "exit_group",
        101 => "nanosleep",
        113 => "clock_gettime",
        129 => "kill",
        160 => "uname",
        167 => "prctl",
        169 => "gettimeofday",
        172 => "getpid",
        173 => "getppid",
        174 => "getuid",
        178 => "gettid",
        215 => "munmap",
        222 => "mmap",
        226 => "mprotect",
        232 => "mincore",
        _ => "sys_unknown",
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApkMockContext {
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub cert_chars_hex: Option<String>,
    pub extra_vfs_assets: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMethodEntry {
    pub name: String,
    pub sig: String,
    pub fn_va: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredTable {
    pub class_name: String,
    pub table_va: u64,
    pub entries: Vec<NativeMethodEntry>,
}

#[derive(Debug, Clone)]
pub struct MmapDump {
    pub addr: u64,
    pub size: u64,
    pub nonzero_bytes: usize,
    pub svc_vas: Vec<u64>,
    pub strings: Vec<String>,
    pub code_prologues: Vec<u64>,
    pub module_ptrs: Vec<(u64, u64)>, // (offset_in_mmap, target_elf_va)
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ThreadDetail {
    pub phase: String,
    pub entry_va: u64,
    pub arg: u64,
    pub vtable_va: Option<u64>,
    pub run_fn_va: Option<u64>,
    pub thread_name: String,
    pub micro_exec_ok: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ObjVmExport {
    pub name: String,
    pub start_off: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct ObjVmImport {
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct ObjVmSection {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ObjVmContainerDump {
    pub guest_addr: u64,
    pub arch_tag1: u32,
    pub arch_tag2: u32,
    pub arch_tag3: u32,
    pub entry_or_ver: u32,
    pub kv_pairs: Vec<(u32, u32)>,
    pub imports: Vec<ObjVmImport>,
    pub exports: Vec<ObjVmExport>,
    pub relocs: Vec<(u32, u32)>,
    pub code_size: usize,
    pub handler_table_size: u32,
    pub handler_ids: Vec<u16>,
    pub sections: Vec<ObjVmSection>,
    pub tail_ver: u32,
    pub tail_module: String,
    pub raw_container: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EmuIntrospection {
    pub onload_ret: Option<u64>,
    pub registered_natives: Vec<RegisteredTable>,
    pub mmap_regions: Vec<(u64, u64)>,
    pub mmap_dumps: Vec<MmapDump>,
    pub objvm_containers: Vec<ObjVmContainerDump>,
    pub threads_spawned: Vec<(String, u64, u64)>,
    pub thread_details: Vec<ThreadDetail>,
    pub syscalls: Vec<(String, u64, u64, &'static str, String)>,
    pub vfs_log: Vec<(String, &'static str, String, u64)>,
    #[allow(dead_code)]
    pub jni_log: Vec<(String, String)>,
    pub props_queried: Vec<(String, String, String)>,
    pub dlopen_log: Vec<(String, String, u64)>,
    pub dlsym_log: Vec<(String, u64, String)>,
    pub android_logs: Vec<(String, String, String)>,
    pub unhandled_imports: BTreeSet<String>,
    pub init_errors: usize,
    pub onload_err: Option<String>,
    pub watch_hits: Vec<(u64, u64, i32, i64)>,
    pub unpacked_elf: Option<Vec<u8>>,
    pub unpacked_changed_bytes: usize,
    pub init_decrypted_strings: BTreeMap<u64, String>,
    pub init_string_ptrs: BTreeMap<u64, String>,
}

struct EmuState<'a> {
    api: &'a UnicornApi,
    uc: UcHandle,
    deep: bool,
    verbose_jni: bool,
    pkg_name: String,
    phase: String,
    heap_ptr: u64,
    mmap_ptr: u64,
    alloc_sizes: BTreeMap<u64, usize>,
    stubs: BTreeMap<u64, String>,
    sym_addrs: BTreeMap<String, u64>,
    init_array: Vec<(u64, u64)>,
    javavm_ptr: u64,
    jnienv_ptr: u64,
    jni_handlers: BTreeMap<u64, (bool, u64)>, // (is_javavm, offset)
    jni_classes: BTreeMap<u64, String>,
    jni_objs: BTreeMap<u64, (String, ObjData)>,
    jni_mids: BTreeMap<u64, (String, String, String)>,
    jni_fids: BTreeMap<u64, (String, String, String)>,
    next_jobj: u64,
    next_mid: u64,
    next_fid: u64,
    once_done: BTreeSet<u64>,
    guard_done: BTreeSet<u64>,
    tls_keys: BTreeMap<u64, u64>,
    next_tls_key: u64,
    errno_ptr: u64,
    once_tramp: u64,
    vfs_files: BTreeMap<String, Vec<u8>>,
    open_fds: BTreeMap<u64, (String, Vec<u8>, usize)>,
    next_fd: u64,
    registered_natives: Vec<RegisteredTable>,
    mmap_regions: Vec<(u64, u64)>,
    threads_spawned: Vec<(String, u64, u64)>,
    syscalls: Vec<(String, u64, u64, &'static str, String)>,
    vfs_log: Vec<(String, &'static str, String, u64)>,
    jni_log: Vec<(String, String)>,
    props_queried: Vec<(String, String, String)>,
    dlopen_log: Vec<(String, String, u64)>,
    dlsym_log: Vec<(String, u64, String)>,
    android_logs: Vec<(String, String, String)>,
    unhandled_imports: BTreeSet<String>,
    watch_hits: Vec<(u64, u64, i32, i64)>,
    objvm_captured: Vec<(u64, Vec<u8>)>,
    apk_ver_name: String,
    apk_ver_code: u64,
    apk_cert_hex: String,
    cb_panicked: bool,
}

#[derive(Clone)]
enum ObjData {
    Str(String),
    Map(BTreeMap<String, ObjField>),
    Empty,
}

#[derive(Clone)]
enum ObjField {
    Int(u64),
    Str(String),
}

impl<'a> EmuState<'a> {
    fn alloc(&mut self, sz: usize) -> u64 {
        let aligned = (sz.max(16) + 15) & !15;
        let p = self.heap_ptr;
        self.heap_ptr = self.heap_ptr.saturating_add(aligned as u64);
        self.alloc_sizes.insert(p, aligned);
        p
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        if addr == 0 || len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; len];
        if self.api.mem_read(self.uc, addr, &mut buf).is_ok() {
            buf
        } else {
            Vec::new()
        }
    }

    fn read_u64_mem(&self, addr: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        if self.api.mem_read(self.uc, addr, &mut buf).is_ok() {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_cstr(&self, addr: u64, max_len: usize) -> Option<String> {
        if addr == 0 {
            return None;
        }
        let raw = self.read_bytes(addr, max_len.min(65536));
        if raw.is_empty() {
            return None;
        }
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }

    fn write_cstr(&self, addr: u64, s: &str) {
        if addr == 0 {
            return;
        }
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        let _ = self.api.mem_write(self.uc, addr, &b);
    }

    fn make_jobj(&mut self, cls: &str, data: ObjData) -> u64 {
        let tok = self.next_jobj;
        self.next_jobj += 0x10;
        self.jni_objs.insert(tok, (cls.to_string(), data));
        tok
    }

    fn make_jstring(&mut self, s: &str) -> u64 {
        self.make_jobj("java/lang/String", ObjData::Str(s.to_string()))
    }

    fn init_vfs(&mut self, assets_dir: Option<&str>, extra_assets: &BTreeMap<String, Vec<u8>>) {
        let pkg = self.pkg_name.clone();
        let short_pkg = pkg.rsplit('.').next().unwrap_or(&pkg).to_string();
        self.vfs_files.insert(
            "/proc/self/cmdline".into(),
            format!("{}\0", pkg).into_bytes(),
        );
        self.vfs_files.insert(
            "/proc/12345/cmdline".into(),
            format!("{}\0", pkg).into_bytes(),
        );
        self.vfs_files.insert(
            "/proc/self/status".into(),
            format!(
                "Name:\t{}\nState:\tR (running)\nTgid:\t12345\nPid:\t12345\nPPid:\t1000\nTracerPid:\t0\nUid:\t10234\t10234\t10234\t10234\nGid:\t10234\t10234\t10234\t10234\n",
                short_pkg
            )
            .into_bytes(),
        );
        self.vfs_files.insert(
            "/proc/self/maps".into(),
            format!(
                "40000000-4051b000 r-xp 00000000 fd:01 1001 /data/app/{}/lib/arm64/libtersafe.so\n4051b000-40570000 rw-p 0051b000 fd:01 1001 /data/app/{}/lib/arm64/libtersafe.so\n70000000-70100000 r-xp 00000000 fd:01 2001 /system/lib64/libc.so\n75000000-75200000 r--p 00000000 fd:01 3001 /data/app/{}/base.apk\n",
                pkg, pkg, pkg
            )
            .into_bytes(),
        );
        self.vfs_files.insert(
            "/proc/cpuinfo".into(),
            b"processor\t: 0\nBogoMIPS\t: 38.40\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\nCPU implementer\t: 0x41\nCPU architecture: 8\nHardware\t: Qualcomm Technologies, Inc SM8550\n".to_vec(),
        );
        self.vfs_files.insert(
            "/proc/sys/kernel/random/boot_id".into(),
            b"11223344-5566-7788-99aa-bbccddeeff00\n".to_vec(),
        );

        let dir_opt = assets_dir
            .map(|s| s.to_string())
            .or_else(|| std::env::var("TERSAFE_ASSETS_DIR").ok());
        if let Some(dir) = dir_opt {
            let p = Path::new(&dir);
            if p.is_dir() {
                if let Ok(rd) = std::fs::read_dir(p) {
                    for ent in rd.flatten() {
                        let ep = ent.path();
                        let Ok(md) = ep.metadata() else {
                            continue;
                        };
                        if !md.is_file() || md.len() > 4 * 1024 * 1024 {
                            continue;
                        }
                        let fn_str = ent.file_name().to_string_lossy().into_owned();
                        if let Ok(data) = std::fs::read(&ep) {
                            self.vfs_files.insert(
                                format!("/data/data/{}/files/{}", pkg, fn_str),
                                data.clone(),
                            );
                            self.vfs_files.insert(format!("assets/{}", fn_str), data);
                        }
                    }
                }
            }
        }
        for (rel_name, data) in extra_assets {
            let base_nm = rel_name.rsplit('/').next().unwrap_or(rel_name);
            self.vfs_files.insert(
                format!("/data/data/{}/files/{}", pkg, base_nm),
                data.clone(),
            );
            self.vfs_files.insert(
                format!("assets/{}", rel_name.trim_start_matches("assets/")),
                data.clone(),
            );
        }
    }

    fn vfs_open(&mut self, path: &str, flags: u64) -> i64 {
        self.vfs_log
            .push((self.phase.clone(), "open", path.to_string(), flags));
        if let Some(data) = self.vfs_files.get(path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds
                .insert(fd, (path.to_string(), data.clone(), 0));
            return fd as i64;
        }
        let prefix = format!("/data/data/{}", self.pkg_name);
        if (flags & 0x40) != 0 && path.starts_with(&prefix) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.vfs_files.insert(path.to_string(), Vec::new());
            self.open_fds.insert(fd, (path.to_string(), Vec::new(), 0));
            return fd as i64;
        }
        -1
    }

    fn dispatch_java_call(&mut self, mid: u64, is_static: bool, obj_tok: u64) -> u64 {
        let (cls_nm, m_nm, sig) = self
            .jni_mids
            .get(&mid)
            .cloned()
            .unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
        let tag = if is_static { "CallStatic" } else { "Call" };
        self.jni_log.push((
            self.phase.clone(),
            format!("{}({}.{}{})", tag, cls_nm, m_nm, sig),
        ));

        match m_nm.as_str() {
            "currentActivityThread" => self.make_jobj("android/app/ActivityThread", ObjData::Empty),
            "getApplication" => self.make_jobj("android/app/Application", ObjData::Empty),
            "getPackageName" => self.make_jstring(&self.pkg_name.clone()),
            "getPackageManager" => {
                self.make_jobj("android/content/pm/PackageManager", ObjData::Empty)
            }
            "getApplicationInfo" => {
                let mut m = BTreeMap::new();
                m.insert(
                    "sourceDir".into(),
                    ObjField::Str(format!("/data/app/{}/base.apk", self.pkg_name)),
                );
                m.insert(
                    "dataDir".into(),
                    ObjField::Str(format!("/data/data/{}", self.pkg_name)),
                );
                m.insert(
                    "nativeLibraryDir".into(),
                    ObjField::Str(format!("/data/app/{}/lib/arm64", self.pkg_name)),
                );
                m.insert("uid".into(), ObjField::Int(10234));
                m.insert("flags".into(), ObjField::Int(0));
                self.make_jobj("android/content/pm/ApplicationInfo", ObjData::Map(m))
            }
            "getPackageInfo" => {
                let mut m = BTreeMap::new();
                m.insert(
                    "versionName".into(),
                    ObjField::Str(self.apk_ver_name.clone()),
                );
                m.insert("versionCode".into(), ObjField::Int(self.apk_ver_code));
                m.insert("packageName".into(), ObjField::Str(self.pkg_name.clone()));
                self.make_jobj("android/content/pm/PackageInfo", ObjData::Map(m))
            }
            "toCharsString" => {
                let ch = self.apk_cert_hex.clone();
                self.make_jstring(&ch)
            }
            "getFilesDir" | "getCacheDir" | "getExternalFilesDir" => {
                let sub = if m_nm.contains("Cache") {
                    "cache"
                } else {
                    "files"
                };
                let path = format!("/data/data/{}/{}", self.pkg_name, sub);
                self.make_jobj("java/io/File", ObjData::Str(path))
            }
            "getAbsolutePath" | "getPath" => {
                let path = match self.jni_objs.get(&obj_tok) {
                    Some((_, ObjData::Str(s))) => s.clone(),
                    _ => format!("/data/data/{}/files", self.pkg_name),
                };
                self.make_jstring(&path)
            }
            "getAssets" => self.make_jobj("android/content/res/AssetManager", ObjData::Empty),
            _ if sig.ends_with("Ljava/lang/String;") => {
                let pkg = self.pkg_name.clone();
                self.make_jstring(&pkg)
            }
            _ if sig.ends_with('I') || sig.ends_with('Z') || sig.ends_with('J') => 1,
            _ => self.make_jobj("java/lang/Object", ObjData::Empty),
        }
    }

    fn load_elf(&mut self, elf: &Elf64) -> Result<(), String> {
        let segs = elf.program_loads();
        if segs.is_empty() {
            return Err("ELF has no PT_LOAD segments".to_string());
        }
        let mut min_v = u64::MAX;
        let mut max_v = 0u64;
        for s in &segs {
            min_v = min_v.min(s.p_vaddr);
            max_v = max_v.max(s.p_vaddr.saturating_add(s.p_memsz));
        }
        let map_start = align_down(BASE + min_v);
        let map_end = align_up(BASE + max_v);
        self.api.mem_map(
            self.uc,
            map_start,
            (map_end - map_start) as usize,
            UC_PROT_ALL,
        )?;

        for s in &segs {
            let off = s.p_offset as usize;
            let fsz = s.p_filesz as usize;
            if fsz > 0 && off + fsz <= elf.data.len() {
                self.api
                    .mem_write(self.uc, BASE + s.p_vaddr, &elf.data[off..off + fsz])?;
            }
        }

        // Load .dynsym entries
        let dynsyms = elf.dynsym_entries();
        for sym in &dynsyms {
            if sym.shndx != 0 && sym.value != 0 && !sym.name.is_empty() {
                self.sym_addrs.insert(sym.name.clone(), BASE + sym.value);
            }
        }

        let mut stub_idx = 0u64;
        let mut get_stub = |state: &mut Self, name: &str| -> u64 {
            if let Some(&addr) = state.sym_addrs.get(name) {
                return addr;
            }
            let addr = STUB_BASE + stub_idx * 8;
            stub_idx += 1;
            let _ = state.api.mem_write(state.uc, addr, &RET.to_le_bytes());
            state.stubs.insert(addr, name.to_string());
            state.sym_addrs.insert(name.to_string(), addr);
            addr
        };

        // Apply relocations (.rela.dyn / .rela.plt)
        for rel in elf.all_relocs() {
            let roff = BASE + rel.r_offset;
            match rel.r_type {
                1027 => {
                    // R_AARCH64_RELATIVE
                    let val = BASE.wrapping_add(rel.r_addend);
                    let _ = self.api.mem_write(self.uc, roff, &val.to_le_bytes());
                }
                1025 | 1026 | 257 => {
                    // GLOB_DAT, JUMP_SLOT, ABS64
                    if let Some(sym) = dynsyms.get(rel.r_sym as usize) {
                        let base_val = if sym.shndx != 0 && sym.value != 0 {
                            BASE + sym.value
                        } else {
                            get_stub(self, &sym.name)
                        };
                        let val = base_val.wrapping_add(rel.r_addend);
                        let _ = self.api.mem_write(self.uc, roff, &val.to_le_bytes());
                    }
                }
                _ => {}
            }
        }

        let self_so_path = format!("/data/app/{}/lib/arm64/libtarget.so", self.pkg_name);
        let mut maps_lines = String::new();
        for seg in elf.program_loads() {
            let s_addr = align_down(BASE + seg.p_vaddr);
            let e_addr = align_up(BASE + seg.p_vaddr + seg.p_memsz.max(seg.p_filesz));
            let r = if (seg.p_flags & 4) != 0 { 'r' } else { '-' };
            let w = if (seg.p_flags & 2) != 0 { 'w' } else { '-' };
            let x = if (seg.p_flags & 1) != 0 { 'x' } else { '-' };
            maps_lines.push_str(&format!(
                "{:08x}-{:08x} {}{}{}p {:08x} fd:01 1001 {}\n",
                s_addr,
                e_addr,
                r,
                w,
                x,
                align_down(seg.p_offset),
                self_so_path
            ));
        }
        maps_lines.push_str(&format!(
            "70000000-70100000 r-xp 00000000 fd:01 2001 /system/lib64/libc.so\n75000000-75200000 r--p 00000000 fd:01 3001 /data/app/{}/base.apk\n",
            self.pkg_name
        ));
        self.vfs_files
            .insert("/proc/self/maps".into(), maps_lines.into_bytes());
        self.vfs_files.insert(self_so_path, elf.data.clone());

        // Collect DT_INIT and .init_array from mapped guest memory (so relocations are already applied)
        if let Some(init_va) = elf.dt_init {
            self.init_array.push((0, BASE + init_va));
        }
        if let Some(ia) = elf.section(".init_array") {
            let cnt = (ia.sh_size / 8) as usize;
            for i in 0..cnt {
                let slot_va = ia.sh_addr + (i as u64) * 8;
                if let Some(tgt) = self.read_u64_mem(BASE + slot_va) {
                    if tgt != 0 {
                        self.init_array.push((slot_va, tgt));
                    }
                }
            }
        } else {
            for (slot_va, tgt) in elf.parse_init_array() {
                if slot_va != 0 && tgt != 0 {
                    let resolved = self.read_u64_mem(BASE + slot_va).unwrap_or(BASE + tgt);
                    self.init_array.push((slot_va, resolved));
                }
            }
        }

        Ok(())
    }

    fn setup_jni(&mut self) {
        self.javavm_ptr = JNI_BASE;
        let javavm_vt = JNI_BASE + 0x100;
        self.jnienv_ptr = JNI_BASE + 0x200;
        let jnienv_vt = JNI_BASE + 0x1000;
        let _ = self
            .api
            .mem_write(self.uc, self.javavm_ptr, &javavm_vt.to_le_bytes());
        let _ = self
            .api
            .mem_write(self.uc, self.jnienv_ptr, &jnienv_vt.to_le_bytes());

        for i in 0..16u64 {
            let fn_addr = JNI_BASE + 0x4000 + i * 8;
            let _ = self.api.mem_write(self.uc, fn_addr, &RET.to_le_bytes());
            let _ = self
                .api
                .mem_write(self.uc, javavm_vt + i * 8, &fn_addr.to_le_bytes());
            self.jni_handlers.insert(fn_addr, (true, i * 8));
        }

        for i in 0..256u64 {
            let fn_addr = JNI_BASE + 0x5000 + i * 8;
            let _ = self.api.mem_write(self.uc, fn_addr, &RET.to_le_bytes());
            let _ = self
                .api
                .mem_write(self.uc, jnienv_vt + i * 8, &fn_addr.to_le_bytes());
            self.jni_handlers.insert(fn_addr, (false, i * 8));
        }
    }

    fn javavm_vt_field(&self) -> u64 {
        JNI_BASE + 0x100
    }

    fn handle_jni(&mut self, address: u64) {
        let Some(&(is_vm, off)) = self.jni_handlers.get(&address) else {
            return;
        };
        let x1 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X1);
        let x2 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X2);
        let x3 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X3);

        if is_vm {
            if off == 32 || off == 48 {
                // AttachCurrentThread / GetEnv
                let _ = self
                    .api
                    .mem_write(self.uc, x1, &self.jnienv_ptr.to_le_bytes());
            }
            self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            return;
        }

        match off {
            48 => {
                // FindClass
                let cname = self.read_cstr(x1, 512).unwrap_or_default();
                let tok = self.next_jobj;
                self.next_jobj += 0x10;
                self.jni_classes.insert(tok, cname.clone());
                if self.verbose_jni {
                    println!("  [JNI FindClass] \"{}\" -> 0x{:x}", cname, tok);
                }
                self.jni_log
                    .push((self.phase.clone(), format!("FindClass(\"{}\")", cname)));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, tok);
            }
            248 => {
                // GetObjectClass
                let cls = self
                    .jni_objs
                    .get(&x1)
                    .map(|(c, _)| c.clone())
                    .unwrap_or_else(|| "java/lang/Object".into());
                let tok = self.next_jobj;
                self.next_jobj += 0x10;
                self.jni_classes.insert(tok, cls.clone());
                self.jni_log.push((
                    self.phase.clone(),
                    format!("GetObjectClass(0x{:x}) -> \"{}\"", x1, cls),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, tok);
            }
            264 | 904 => {
                // GetMethodID / GetStaticMethodID
                let cls_nm = self
                    .jni_classes
                    .get(&x1)
                    .cloned()
                    .unwrap_or_else(|| format!("cls@0x{:x}", x1));
                let mn = self.read_cstr(x2, 256).unwrap_or_default();
                let sg = self.read_cstr(x3, 512).unwrap_or_default();
                let mid = self.next_mid;
                self.next_mid += 8;
                self.jni_mids
                    .insert(mid, (cls_nm.clone(), mn.clone(), sg.clone()));
                let tag = if off == 904 {
                    "GetStaticMethodID"
                } else {
                    "GetMethodID"
                };
                self.jni_log.push((
                    self.phase.clone(),
                    format!("{}({}.{}{})", tag, cls_nm, mn, sg),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, mid);
            }
            752 | 1152 => {
                // GetFieldID / GetStaticFieldID
                let cls_nm = self
                    .jni_classes
                    .get(&x1)
                    .cloned()
                    .unwrap_or_else(|| format!("cls@0x{:x}", x1));
                let fnm = self.read_cstr(x2, 256).unwrap_or_default();
                let sg = self.read_cstr(x3, 512).unwrap_or_default();
                let fid = self.next_fid;
                self.next_fid += 8;
                self.jni_fids
                    .insert(fid, (cls_nm.clone(), fnm.clone(), sg.clone()));
                self.jni_log.push((
                    self.phase.clone(),
                    format!("GetFieldID({}.{}:{})", cls_nm, fnm, sg),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, fid);
            }
            912 | 920 | 928 => {
                let r = self.dispatch_java_call(x2, true, x1);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            272 | 280 | 288 => {
                let r = self.dispatch_java_call(x2, false, x1);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            392 | 400 | 408 | 1032 | 1040 | 1048 | 296 | 304 | 312 | 936 | 944 | 952 => {
                let _ = self.dispatch_java_call(x2, off >= 900, x1);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 1);
            }
            416 | 424 | 432 | 1056 | 1064 | 1072 | 488 | 496 | 504 | 1128 | 1136 | 1144 => {
                let _ = self.dispatch_java_call(x2, off >= 900, x1);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            800 => {
                // GetIntField
                let (cls_nm, fnm, _) = self
                    .jni_fids
                    .get(&x2)
                    .cloned()
                    .unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
                let val = match self.jni_objs.get(&x1) {
                    Some((_, ObjData::Map(m))) => match m.get(&fnm) {
                        Some(ObjField::Int(v)) => *v,
                        _ => {
                            if fnm.contains("game_id") {
                                2131
                            } else {
                                1
                            }
                        }
                    },
                    _ => {
                        if fnm.contains("game_id") {
                            2131
                        } else {
                            1
                        }
                    }
                };
                self.jni_log.push((
                    self.phase.clone(),
                    format!("GetIntField({}.{}) -> {}", cls_nm, fnm, val),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, val);
            }
            760 => {
                // GetObjectField
                let (cls_nm, fnm, _) = self
                    .jni_fids
                    .get(&x2)
                    .cloned()
                    .unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
                let sval = match self.jni_objs.get(&x1) {
                    Some((_, ObjData::Map(m))) => match m.get(&fnm) {
                        Some(ObjField::Str(s)) => Some(s.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                let ret = if let Some(s) = sval {
                    self.jni_log.push((
                        self.phase.clone(),
                        format!("GetObjectField({}.{}) -> {:?}", cls_nm, fnm, s),
                    ));
                    self.make_jstring(&s)
                } else {
                    0
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, ret);
            }
            1352 => {
                // GetStringUTFChars
                let s = match self.jni_objs.get(&x1) {
                    Some((_, ObjData::Str(s))) => s.clone(),
                    _ => String::new(),
                };
                let mut b = s.into_bytes();
                b.push(0);
                let p = self.alloc(b.len());
                let _ = self.api.mem_write(self.uc, p, &b);
                if x2 != 0 {
                    let _ = self.api.mem_write(self.uc, x2, &[0u8]);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, p);
            }
            1344 => {
                // GetStringUTFLength
                let len = match self.jni_objs.get(&x1) {
                    Some((_, ObjData::Str(s))) => s.len() as u64,
                    _ => 0,
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, len);
            }
            1336 => {
                // NewStringUTF
                let s = self.read_cstr(x1, 4096).unwrap_or_default();
                let tok = self.make_jstring(&s);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, tok);
            }
            1720 => {
                // RegisterNatives
                let cname = self
                    .jni_classes
                    .get(&x1)
                    .cloned()
                    .unwrap_or_else(|| format!("jclass@0x{:x}", x1));
                let cnt = x3.min(256) as usize;
                let mut entries = Vec::with_capacity(cnt);
                if self.verbose_jni {
                    println!(
                        "  [JNI RegisterNatives] class=\"{}\" table=0x{:x} (va=0x{:x}) count={}",
                        cname,
                        x2,
                        x2.saturating_sub(BASE),
                        cnt
                    );
                }
                for i in 0..cnt {
                    let mut rec = [0u8; 24];
                    if self
                        .api
                        .mem_read(self.uc, x2 + (i as u64) * 24, &mut rec)
                        .is_err()
                    {
                        break;
                    }
                    let np = r_u64(&rec, 0);
                    let sp = r_u64(&rec, 8);
                    let fp = r_u64(&rec, 16);
                    let nm = self.read_cstr(np, 256).unwrap_or_default();
                    let sg = self.read_cstr(sp, 512).unwrap_or_default();
                    let fva = if fp >= BASE { fp - BASE } else { fp };
                    if self.verbose_jni {
                        println!(
                            "    [{:02}] name='{}'  sig='{}'  fn=0x{:08x}",
                            i, nm, sg, fva
                        );
                    }
                    entries.push(NativeMethodEntry {
                        name: nm,
                        sig: sg,
                        fn_va: fva,
                    });
                }
                self.registered_natives.push(RegisteredTable {
                    class_name: cname.clone(),
                    table_va: x2.saturating_sub(BASE),
                    entries,
                });
                self.jni_log.push((
                    self.phase.clone(),
                    format!("RegisterNatives(\"{}\", count={})", cname, cnt),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            1752 => {
                // GetJavaVM
                let _ = self
                    .api
                    .mem_write(self.uc, x1, &self.javavm_ptr.to_le_bytes());
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            168 => {
                // NewGlobalRef
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x1);
            }
            136 | 176 | 184 | 1360 | 1824 => {
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            _ => {
                if self.verbose_jni {
                    println!(
                        "  [JNIEnv+{}] x1=0x{:x} x2=0x{:x} x3=0x{:x}",
                        off, x1, x2, x3
                    );
                }
                self.jni_log.push((
                    self.phase.clone(),
                    format!("JNIEnv+{}(x1=0x{:x}, x2=0x{:x})", off, x1, x2),
                ));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
        }
    }

    fn handle_stub(&mut self, address: u64) {
        let Some(name) = self.stubs.get(&address).cloned() else {
            return;
        };
        let x0 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X0);
        let x1 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X1);
        let x2 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X2);
        let x3 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X3);

        match name.as_str() {
            "pthread_once" => {
                if self.once_done.insert(x0) {
                    let _ = self.api.mem_write(self.uc, x0, &2u32.to_le_bytes());
                    self.api
                        .reg_write_u64(self.uc, UC_ARM64_REG_PC, self.once_tramp);
                } else {
                    self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
                }
            }
            "malloc" | "_Znwm" | "_Znam" => {
                let p = self.alloc(x0 as usize);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, p);
            }
            "calloc" => {
                let sz = (x0 as usize)
                    .saturating_mul(x1 as usize)
                    .min(16 * 1024 * 1024);
                let p = self.alloc(sz);
                if sz > 0 {
                    let zeros = vec![0u8; sz];
                    let _ = self.api.mem_write(self.uc, p, &zeros);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, p);
            }
            "realloc" => {
                let new_sz = (x1 as usize).min(16 * 1024 * 1024);
                let p = self.alloc(new_sz);
                if x0 != 0 && new_sz > 0 {
                    let old_sz = self
                        .alloc_sizes
                        .get(&x0)
                        .copied()
                        .unwrap_or(new_sz.min(4096));
                    let cp = old_sz.min(new_sz);
                    let data = self.read_bytes(x0, cp);
                    if !data.is_empty() {
                        let _ = self.api.mem_write(self.uc, p, &data);
                    }
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, p);
            }
            "free" | "_ZdlPv" | "_ZdaPv" => {
                if x0 != 0 {
                    if let Some(&asz) = self.alloc_sizes.get(&x0) {
                        if asz >= 64 {
                            let hdr = self.read_bytes(x0, 4);
                            if hdr == [0x23, 0x06, 0x22, 0x20] {
                                let blob = self.read_bytes(x0, asz.min(8 * 1024 * 1024));
                                self.objvm_captured.push((x0, blob));
                            }
                        }
                    }
                }
            }
            "memcpy" | "memmove" | "__memcpy_chk" => {
                let n = (x2 as usize).min(16 * 1024 * 1024);
                if n > 0 {
                    let data = self.read_bytes(x1, n);
                    if !data.is_empty() {
                        let _ = self.api.mem_write(self.uc, x0, &data);
                    }
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "memset" | "__memset_chk" => {
                let n = (x2 as usize).min(16 * 1024 * 1024);
                if n >= 64 && x0 != 0 {
                    let hdr = self.read_bytes(x0, 4);
                    if hdr == [0x23, 0x06, 0x22, 0x20] {
                        let cap = self
                            .alloc_sizes
                            .get(&x0)
                            .copied()
                            .unwrap_or(n)
                            .max(n)
                            .min(8 * 1024 * 1024);
                        let blob = self.read_bytes(x0, cap);
                        self.objvm_captured.push((x0, blob));
                    }
                }
                if n > 0 {
                    let fill = vec![(x1 & 0xFF) as u8; n];
                    let _ = self.api.mem_write(self.uc, x0, &fill);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "memcmp" => {
                let n = (x2 as usize).min(1024 * 1024);
                let a = self.read_bytes(x0, n);
                let b = self.read_bytes(x1, n);
                let r = match a.cmp(&b) {
                    std::cmp::Ordering::Equal => 0u64,
                    std::cmp::Ordering::Less => (-1i32 as u32) as u64,
                    std::cmp::Ordering::Greater => 1u64,
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            "strlen" => {
                let n = self
                    .read_cstr(x0, 65536)
                    .map(|s| s.len() as u64)
                    .unwrap_or(0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, n);
            }
            "strcpy" | "__strcpy_chk" => {
                let s = self.read_cstr(x1, 65536).unwrap_or_default();
                self.write_cstr(x0, &s);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "strncpy" | "__strncpy_chk" => {
                let lim = (x2 as usize).min(65536);
                let s = self.read_cstr(x1, lim).unwrap_or_default();
                let mut b = s.into_bytes();
                b.truncate(lim);
                b.resize(lim, 0);
                let _ = self.api.mem_write(self.uc, x0, &b);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "strcat" | "__strcat_chk" => {
                let a = self.read_cstr(x0, 65536).unwrap_or_default();
                let b = self.read_cstr(x1, 65536).unwrap_or_default();
                self.write_cstr(x0, &(a + &b));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "strcmp" => {
                let a = self.read_cstr(x0, 4096).unwrap_or_default();
                let b = self.read_cstr(x1, 4096).unwrap_or_default();
                let r = match a.cmp(&b) {
                    std::cmp::Ordering::Equal => 0u64,
                    std::cmp::Ordering::Less => (-1i32 as u32) as u64,
                    std::cmp::Ordering::Greater => 1u64,
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            "strncmp" => {
                let lim = (x2 as usize).min(4096);
                let a = self.read_cstr(x0, lim).unwrap_or_default();
                let b = self.read_cstr(x1, lim).unwrap_or_default();
                let r = match a.cmp(&b) {
                    std::cmp::Ordering::Equal => 0u64,
                    std::cmp::Ordering::Less => (-1i32 as u32) as u64,
                    std::cmp::Ordering::Greater => 1u64,
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            "strchr" | "__strchr_chk" => {
                let lim = if name == "__strchr_chk" && x2 != 0 {
                    (x2 as usize).min(4096)
                } else {
                    4096
                };
                let s = self.read_cstr(x0, lim).unwrap_or_default();
                let needle = (x1 & 0xFF) as u8;
                let res = s
                    .as_bytes()
                    .iter()
                    .position(|&b| b == needle)
                    .map(|i| x0 + i as u64)
                    .unwrap_or(0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, res);
            }
            "strrchr" => {
                let s = self.read_cstr(x0, 4096).unwrap_or_default();
                let needle = (x1 & 0xFF) as u8;
                let res = s
                    .as_bytes()
                    .iter()
                    .rposition(|&b| b == needle)
                    .map(|i| x0 + i as u64)
                    .unwrap_or(0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, res);
            }
            "strstr" => {
                let a = self.read_cstr(x0, 4096).unwrap_or_default();
                let b = self.read_cstr(x1, 4096).unwrap_or_default();
                let res = a.find(&b).map(|i| x0 + i as u64).unwrap_or(0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, res);
            }
            "__system_property_get" => {
                let key = self.read_cstr(x0, 128).unwrap_or_default();
                let val = match key.as_str() {
                    "ro.build.version.sdk" => "33",
                    "ro.build.version.release" => "13",
                    "ro.product.cpu.abi" => "arm64-v8a",
                    "ro.product.model" => "2210132C",
                    "ro.product.brand" => "Xiaomi",
                    "ro.hardware" => "qcom",
                    "ro.build.fingerprint" => {
                        "Xiaomi/nuwa/nuwa:13/TKQ1.220905.001/V14.0:user/release-keys"
                    }
                    _ => "",
                };
                self.props_queried
                    .push((self.phase.clone(), key, val.to_string()));
                if x1 != 0 {
                    self.write_cstr(x1, val);
                }
                self.api
                    .reg_write_u64(self.uc, UC_ARM64_REG_X0, val.len() as u64);
            }
            "getauxval" => {
                self.api
                    .reg_write_u64(self.uc, UC_ARM64_REG_X0, if x0 == 16 { 0x1FF } else { 0 });
            }
            "getpagesize" => self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 4096),
            "getcwd" => {
                let s = format!("/data/data/{}", self.pkg_name);
                if x0 != 0 && (x1 as usize) > s.len() {
                    self.write_cstr(x0, &s);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x0);
            }
            "mktime" => self
                .api
                .reg_write_u64(self.uc, UC_ARM64_REG_X0, 1_735_130_000),
            "time" => {
                if x0 != 0 {
                    let _ = self
                        .api
                        .mem_write(self.uc, x0, &1_735_130_000u64.to_le_bytes());
                }
                self.api
                    .reg_write_u64(self.uc, UC_ARM64_REG_X0, 1_735_130_000);
            }
            "gettimeofday" => {
                if x0 != 0 {
                    let mut buf = [0u8; 16];
                    buf[..8].copy_from_slice(&1_735_130_000u64.to_le_bytes());
                    buf[8..].copy_from_slice(&123_456u64.to_le_bytes());
                    let _ = self.api.mem_write(self.uc, x0, &buf);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "clock_gettime" => {
                if x1 != 0 {
                    let mut buf = [0u8; 16];
                    buf[..8].copy_from_slice(&1_735_130_000u64.to_le_bytes());
                    buf[8..].copy_from_slice(&123_456_789u64.to_le_bytes());
                    let _ = self.api.mem_write(self.uc, x1, &buf);
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "open" => {
                let p = self.read_cstr(x0, 256).unwrap_or_default();
                let fd = if self.deep { self.vfs_open(&p, x1) } else { -1 };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, fd as u64);
            }
            "close" => {
                self.open_fds.remove(&x0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "read" => {
                let res = if let Some((_, data, pos)) = self.open_fds.get_mut(&x0) {
                    let end = (*pos + x2 as usize).min(data.len());
                    let chunk = data[*pos..end].to_vec();
                    *pos = end;
                    if !chunk.is_empty() {
                        let _ = self.api.mem_write(self.uc, x1, &chunk);
                    }
                    chunk.len() as u64
                } else {
                    (-9i64) as u64
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, res);
            }
            "fopen" => {
                if !self.deep {
                    self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
                } else {
                    let p = self.read_cstr(x0, 256).unwrap_or_default();
                    let mode = self.read_cstr(x1, 16).unwrap_or_else(|| "r".into());
                    let flags = if mode.contains('w') || mode.contains('a') {
                        0x40
                    } else {
                        0
                    };
                    let fd = self.vfs_open(&p, flags);
                    if fd >= 0 {
                        let fp = self.alloc(16);
                        let _ = self.api.mem_write(self.uc, fp, &(fd as u64).to_le_bytes());
                        self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, fp);
                    } else {
                        self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
                    }
                }
            }
            "fclose" => {
                if x0 != 0 {
                    if let Some(fd) = self.read_u64_mem(x0) {
                        self.open_fds.remove(&fd);
                    }
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "fread" => {
                let fd = if x3 != 0 {
                    self.read_u64_mem(x3).unwrap_or(u64::MAX)
                } else {
                    u64::MAX
                };
                let total = (x1 as usize).saturating_mul(x2 as usize);
                let out_cnt = if total == 0 {
                    0u64
                } else if let Some((_, data, pos)) = self.open_fds.get_mut(&fd) {
                    let end = (*pos + total).min(data.len());
                    let chunk = data[*pos..end].to_vec();
                    *pos = end;
                    if !chunk.is_empty() {
                        let _ = self.api.mem_write(self.uc, x0, &chunk);
                    }
                    (chunk.len() / (x1.max(1) as usize)) as u64
                } else {
                    0
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, out_cnt);
            }
            "fgets" => {
                let fd = if x2 != 0 {
                    self.read_u64_mem(x2).unwrap_or(u64::MAX)
                } else {
                    u64::MAX
                };
                let ret = if let Some((_, data, pos)) = self.open_fds.get_mut(&fd) {
                    if *pos >= data.len() {
                        0u64
                    } else {
                        let rel_nl = data[*pos..].iter().position(|&b| b == b'\n');
                        let end = rel_nl.map(|k| *pos + k + 1).unwrap_or(data.len());
                        let lim = (x1 as usize).saturating_sub(1);
                        let stop = end.min(*pos + lim);
                        let mut chunk = data[*pos..stop].to_vec();
                        *pos = stop;
                        chunk.push(0);
                        let _ = self.api.mem_write(self.uc, x0, &chunk);
                        x0
                    }
                } else {
                    0
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, ret);
            }
            "access" => {
                let p = self.read_cstr(x0, 256).unwrap_or_default();
                self.vfs_log
                    .push((self.phase.clone(), "access", p.clone(), x1));
                let r = if self.deep && self.vfs_files.contains_key(&p) {
                    0u64
                } else {
                    (-1i64) as u64
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, r);
            }
            "stat" | "lstat" => {
                self.api
                    .reg_write_u64(self.uc, UC_ARM64_REG_X0, (-1i64) as u64);
            }
            "dlopen" => {
                let p = self.read_cstr(x0, 256).unwrap_or_default();
                self.dlopen_log.push((self.phase.clone(), p, x1));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "dlsym" => {
                let p = self.read_cstr(x1, 256).unwrap_or_default();
                self.dlsym_log.push((self.phase.clone(), x0, p));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "__android_log_print" => {
                let tag = self.read_cstr(x1, 128).unwrap_or_default();
                let fmt = self.read_cstr(x2, 256).unwrap_or_default();
                let msg = if fmt == "%s" {
                    self.read_cstr(x3, 512).unwrap_or(fmt.clone())
                } else {
                    fmt
                };
                self.android_logs.push((self.phase.clone(), tag, msg));
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "vsnprintf" => {
                let lim = x1 as usize;
                let fmt = self.read_cstr(x2, 512).unwrap_or_default();
                let mut out = fmt.as_bytes().to_vec();
                if lim > 0 {
                    out.truncate(lim.saturating_sub(1));
                    out.push(0);
                    let _ = self.api.mem_write(self.uc, x0, &out);
                }
                if !fmt.is_empty() {
                    self.android_logs
                        .push((self.phase.clone(), "ACE_FMT".into(), fmt));
                }
                self.api.reg_write_u64(
                    self.uc,
                    UC_ARM64_REG_X0,
                    out.len().saturating_sub(1) as u64,
                );
            }
            "sscanf" => {
                let src = self.read_cstr(x0, 512).unwrap_or_default();
                let fmt = self.read_cstr(x1, 128).unwrap_or_default();
                let out_ptrs = [
                    x2,
                    x3,
                    self.api.reg_read_u64(self.uc, UC_ARM64_REG_X4),
                    self.api.reg_read_u64(self.uc, UC_ARM64_REG_X5),
                    self.api
                        .reg_read_u64(self.uc, crate::unicorn_ffi::UC_ARM64_REG_X6),
                    self.api
                        .reg_read_u64(self.uc, crate::unicorn_ffi::UC_ARM64_REG_X7),
                ];
                let matched = emulate_maps_sscanf(self, &src, &fmt, &out_ptrs);
                self.api
                    .reg_write_u64(self.uc, UC_ARM64_REG_X0, matched as u64);
            }
            "snprintf" | "sprintf" | "__snprintf_chk" => {
                let (fmt_ptr, lim) = if name == "__snprintf_chk" {
                    (x3, x1 as usize)
                } else if name == "snprintf" {
                    (x2, x1 as usize)
                } else {
                    (x1, 256usize)
                };
                let fmt = self.read_cstr(fmt_ptr, 256).unwrap_or_default();
                let mut out = fmt.into_bytes();
                if lim > 0 {
                    out.truncate(lim.saturating_sub(1));
                    out.push(0);
                    let _ = self.api.mem_write(self.uc, x0, &out);
                }
                self.api.reg_write_u64(
                    self.uc,
                    UC_ARM64_REG_X0,
                    out.len().saturating_sub(1) as u64,
                );
            }
            "fwrite" => {
                let cnt = (x1 as usize).saturating_mul(x2 as usize).min(256);
                if x0 != 0 && cnt > 0 {
                    let raw = self.read_bytes(x0, cnt);
                    if !raw.is_empty() {
                        let msg = String::from_utf8_lossy(&raw).trim().to_string();
                        self.android_logs
                            .push((self.phase.clone(), "LOG_FILE".into(), msg));
                    }
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, x2);
            }
            "localtime" => {
                let tm_buf = self.alloc(64);
                let mut tm = [0u8; 36];
                let vals = [0i32, 15, 21, 25, 11, 126, 5, 359, 0];
                for (i, &v) in vals.iter().enumerate() {
                    tm[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
                }
                let _ = self.api.mem_write(self.uc, tm_buf, &tm);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, tm_buf);
            }
            "rand" => self
                .api
                .reg_write_u64(self.uc, UC_ARM64_REG_X0, 0x1234_5678),
            "pthread_create" => {
                let entry_va = if x2 >= BASE { x2 - BASE } else { x2 };
                self.threads_spawned
                    .push((self.phase.clone(), entry_va, x3));
                if x0 != 0 {
                    let tid = 0x77000 + self.threads_spawned.len() as u64;
                    let _ = self.api.mem_write(self.uc, x0, &tid.to_le_bytes());
                }
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "__cxa_guard_acquire" => {
                let ret = if self.guard_done.insert(x0) {
                    1u64
                } else {
                    0u64
                };
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, ret);
            }
            "__cxa_guard_release" | "__cxa_guard_abort" => {
                let _ = self.api.mem_write(self.uc, x0, &1u64.to_le_bytes());
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "pthread_key_create" => {
                let k = self.next_tls_key;
                self.next_tls_key += 1;
                let _ = self.api.mem_write(self.uc, x0, &(k as u32).to_le_bytes());
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "pthread_setspecific" => {
                self.tls_keys.insert(x0, x1);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            "pthread_getspecific" => {
                let v = self.tls_keys.get(&x0).copied().unwrap_or(0);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, v);
            }
            "__errno" => self
                .api
                .reg_write_u64(self.uc, UC_ARM64_REG_X0, self.errno_ptr),
            "getpid" | "gettid" => self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 12345),
            "getenv" => self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0),
            "__cxa_atexit"
            | "pthread_mutex_init"
            | "pthread_mutex_lock"
            | "pthread_mutex_unlock"
            | "pthread_mutex_destroy"
            | "pthread_mutexattr_init"
            | "pthread_mutexattr_settype"
            | "pthread_mutexattr_destroy"
            | "pthread_rwlock_init"
            | "pthread_rwlock_rdlock"
            | "pthread_rwlock_wrlock"
            | "pthread_rwlock_unlock"
            | "pthread_cond_init"
            | "pthread_cond_signal"
            | "pthread_cond_broadcast"
            | "pthread_attr_init"
            | "pthread_attr_setdetachstate"
            | "pthread_attr_setstacksize"
            | "pthread_attr_destroy"
            | "madvise"
            | "mprotect"
            | "mkdir"
            | "sem_init"
            | "unlink"
            | "srand"
            | "usleep"
            | "sleep"
            | "nanosleep" => {
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
            _ => {
                self.unhandled_imports.insert(name);
                self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, 0);
            }
        }
    }

    fn handle_intr(&mut self) {
        let pc = self.api.reg_read_u64(self.uc, UC_ARM64_REG_PC);
        let x8 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X8);
        let x0 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X0);
        let x1 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X1);
        let x2 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X2);
        let x3 = self.api.reg_read_u64(self.uc, UC_ARM64_REG_X3);
        let nm = syscall_name(x8);
        let mut detail = String::new();

        let ret: u64 = match x8 {
            222 => {
                // mmap
                let sz = align_up(x1.max(PAGE));
                let addr = self.mmap_ptr;
                self.mmap_ptr = self.mmap_ptr.saturating_add(sz + PAGE);
                let _ = self.api.mem_map(self.uc, addr, sz as usize, UC_PROT_ALL);
                self.mmap_regions.push((addr, sz));
                detail = format!("addr=0x{:x} len=0x{:x} prot=0x{:x}", addr, sz, x2);
                addr
            }
            226 | 215 => {
                // mprotect / munmap
                if x8 == 215 && x0 != 0 && x1 >= 64 {
                    let hdr = self.read_bytes(x0, 4);
                    if hdr == [0x23, 0x06, 0x22, 0x20] {
                        let blob = self.read_bytes(x0, (x1 as usize).min(8 * 1024 * 1024));
                        self.objvm_captured.push((x0, blob));
                    }
                }
                detail = format!("addr=0x{:x} len=0x{:x}", x0, x1);
                0
            }
            172 | 178 => 12345, // getpid / gettid
            173 => 1000,        // getppid
            174 => 10234,       // getuid
            113 => {
                // clock_gettime
                if x1 != 0 {
                    let mut buf = [0u8; 16];
                    buf[..8].copy_from_slice(&1_735_130_000u64.to_le_bytes());
                    buf[8..].copy_from_slice(&123_456_789u64.to_le_bytes());
                    let _ = self.api.mem_write(self.uc, x1, &buf);
                }
                0
            }
            169 => {
                // gettimeofday
                if x0 != 0 {
                    let mut buf = [0u8; 16];
                    buf[..8].copy_from_slice(&1_735_130_000u64.to_le_bytes());
                    buf[8..].copy_from_slice(&123_456u64.to_le_bytes());
                    let _ = self.api.mem_write(self.uc, x0, &buf);
                }
                0
            }
            56 => {
                // openat(dirfd, path, flags, mode)
                let p = self.read_cstr(x1, 256).unwrap_or_default();
                detail = format!("path={:?} flags=0x{:x}", p, x2);
                if self.deep || p == "/proc/self/maps" || p.ends_with("/libtarget.so") {
                    self.vfs_open(&p, x2) as u64
                } else {
                    (-2i64) as u64
                }
            }
            57 => {
                self.open_fds.remove(&x0);
                0
            }
            62 => {
                // lseek(fd, offset, whence)
                if let Some((_, data, pos)) = self.open_fds.get_mut(&x0) {
                    let off = x1 as i64;
                    let new_pos = match x2 {
                        0 => off,
                        1 => (*pos as i64).saturating_add(off),
                        2 => (data.len() as i64).saturating_add(off),
                        _ => -1,
                    };
                    if new_pos >= 0 {
                        *pos = (new_pos as usize).min(data.len());
                        *pos as u64
                    } else {
                        (-22i64) as u64
                    }
                } else {
                    (-9i64) as u64
                }
            }
            63 => {
                // read(fd, buf, count)
                if let Some((_, data, pos)) = self.open_fds.get_mut(&x0) {
                    let end = (*pos + x2 as usize).min(data.len());
                    let chunk = data[*pos..end].to_vec();
                    *pos = end;
                    if !chunk.is_empty() {
                        let _ = self.api.mem_write(self.uc, x1, &chunk);
                    }
                    chunk.len() as u64
                } else {
                    (-9i64) as u64
                }
            }
            64 => {
                // write
                x2
            }
            48 => {
                // faccessat
                let p = self.read_cstr(x1, 256).unwrap_or_default();
                detail = format!("path={:?}", p);
                if self.deep && self.vfs_files.contains_key(&p) {
                    0
                } else {
                    (-2i64) as u64
                }
            }
            78 => {
                // readlinkat
                let p = self.read_cstr(x1, 256).unwrap_or_default();
                detail = format!("path={:?} buf=0x{:x} sz={}", p, x2, x3);
                (-2i64) as u64
            }
            79 | 80 => (-2i64) as u64,
            _ => (-1i64) as u64,
        };

        self.syscalls
            .push((self.phase.clone(), pc.saturating_sub(BASE), x8, nm, detail));
        self.api.reg_write_u64(self.uc, UC_ARM64_REG_X0, ret);
    }

    fn call(
        &mut self,
        phase: &str,
        va: u64,
        args: &[u64],
        max_insns: usize,
    ) -> (Option<u64>, Option<String>) {
        self.phase = phase.to_string();
        let sp = STACK_BASE + (STACK_SIZE as u64) - 0x4000;
        self.api.reg_write_u64(self.uc, UC_ARM64_REG_SP, sp);
        self.api.reg_write_u64(self.uc, UC_ARM64_REG_LR, STOP_ADDR);
        let arg_regs = [
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
        ];
        for (&r, &v) in arg_regs.iter().zip(args.iter()) {
            self.api.reg_write_u64(self.uc, r, v);
        }
        let addr = if va >= BASE { va } else { BASE + va };
        match self.api.emu_start(self.uc, addr, STOP_ADDR, max_insns) {
            Ok(()) => (Some(self.api.reg_read_u64(self.uc, UC_ARM64_REG_X0)), None),
            Err(e) => (None, Some(e)),
        }
    }
}

extern "C" fn cb_stub(uc: UcHandle, address: u64, _size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data.cast::<EmuState<'_>>()) };
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        st.handle_stub(address);
    }))
    .is_err()
    {
        st.cb_panicked = true;
        st.api.emu_stop(uc);
    }
}

extern "C" fn cb_jni(uc: UcHandle, address: u64, _size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data.cast::<EmuState<'_>>()) };
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        st.handle_jni(address);
    }))
    .is_err()
    {
        st.cb_panicked = true;
        st.api.emu_stop(uc);
    }
}

extern "C" fn cb_intr(uc: UcHandle, _intno: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data.cast::<EmuState<'_>>()) };
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        st.handle_intr();
    }))
    .is_err()
    {
        st.cb_panicked = true;
        st.api.emu_stop(uc);
    }
}

extern "C" fn cb_unmapped(
    _uc: UcHandle,
    _access: i32,
    _address: u64,
    _size: i32,
    _value: i64,
    _user_data: *mut c_void,
) -> bool {
    false
}

extern "C" fn cb_watch(
    uc: UcHandle,
    _access: i32,
    address: u64,
    size: i32,
    value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data.cast::<EmuState<'_>>()) };
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let pc = st.api.reg_read_u64(uc, UC_ARM64_REG_PC);
        st.watch_hits.push((
            pc.saturating_sub(BASE),
            address.saturating_sub(BASE),
            size,
            value,
        ));
    }))
    .is_err()
    {
        st.cb_panicked = true;
        st.api.emu_stop(uc);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn introspect_bytes_ext(
    raw: &[u8],
    deep: bool,
    pkg_name: &str,
    assets_dir: Option<&str>,
    watch_ranges: &[(u64, u64)],
    verbose_jni: bool,
    capture_mmap: bool,
    run_threads: bool,
    unicorn_lib: Option<&str>,
) -> Result<EmuIntrospection, String> {
    introspect_bytes_with_apk_ctx(
        raw,
        deep,
        pkg_name,
        assets_dir,
        None,
        watch_ranges,
        verbose_jni,
        capture_mmap,
        run_threads,
        unicorn_lib,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn introspect_bytes_with_apk_ctx(
    raw: &[u8],
    deep: bool,
    pkg_name: &str,
    assets_dir: Option<&str>,
    apk_ctx: Option<&ApkMockContext>,
    watch_ranges: &[(u64, u64)],
    verbose_jni: bool,
    capture_mmap: bool,
    run_threads: bool,
    unicorn_lib: Option<&str>,
) -> Result<EmuIntrospection, String> {
    let api = UnicornApi::load(unicorn_lib)?;
    let elf = Elf64::parse(raw.to_vec())?;
    let uc = api.open_arm64()?;
    api.reg_write_u64(uc, UC_ARM64_REG_CPACR_EL1, 3 << 20);

    api.mem_map(uc, STACK_BASE, STACK_SIZE, UC_PROT_ALL)?;
    api.mem_map(uc, HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)?;
    api.mem_map(uc, TLS_BASE, 0x10000, UC_PROT_ALL)?;
    api.mem_map(uc, JNI_BASE, 0x10000, UC_PROT_ALL)?;
    api.mem_map(uc, STUB_BASE, 0x100000, UC_PROT_ALL)?;
    api.mem_map(uc, STOP_ADDR, 0x1000, UC_PROT_ALL)?;
    api.mem_write(uc, TLS_BASE + 0x28, &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes())?;
    api.reg_write_u64(uc, UC_ARM64_REG_TPIDR_EL0, TLS_BASE);

    let once_tramp = STUB_BASE + 0xF0000;
    let tramp: [u32; 5] = [
        0xA9BF_7BFD,
        0xD63F_0020,
        0xD280_0000,
        0xA8C1_7BFD,
        0xD65F_03C0,
    ];
    let mut tb = [0u8; 20];
    for (i, ins) in tramp.iter().enumerate() {
        tb[i * 4..(i + 1) * 4].copy_from_slice(&ins.to_le_bytes());
    }
    api.mem_write(uc, once_tramp, &tb)?;

    let mut state = Box::new(EmuState {
        api: &api,
        uc,
        deep,
        verbose_jni,
        pkg_name: pkg_name.to_string(),
        phase: "init".into(),
        heap_ptr: HEAP_BASE + 0x1000,
        mmap_ptr: MMAP_BASE,
        alloc_sizes: BTreeMap::new(),
        stubs: BTreeMap::new(),
        sym_addrs: BTreeMap::new(),
        init_array: Vec::new(),
        javavm_ptr: JNI_BASE,
        jnienv_ptr: JNI_BASE + 0x200,
        jni_handlers: BTreeMap::new(),
        jni_classes: BTreeMap::new(),
        jni_objs: BTreeMap::new(),
        jni_mids: BTreeMap::new(),
        jni_fids: BTreeMap::new(),
        next_jobj: 0x6200_0100,
        next_mid: 0x6300_0100,
        next_fid: 0x6400_0100,
        once_done: BTreeSet::new(),
        guard_done: BTreeSet::new(),
        tls_keys: BTreeMap::new(),
        next_tls_key: 1,
        errno_ptr: TLS_BASE + 0x200,
        once_tramp,
        vfs_files: BTreeMap::new(),
        open_fds: BTreeMap::new(),
        next_fd: 10,
        registered_natives: Vec::new(),
        mmap_regions: Vec::new(),
        threads_spawned: Vec::new(),
        syscalls: Vec::new(),
        vfs_log: Vec::new(),
        jni_log: Vec::new(),
        props_queried: Vec::new(),
        dlopen_log: Vec::new(),
        dlsym_log: Vec::new(),
        android_logs: Vec::new(),
        unhandled_imports: BTreeSet::new(),
        watch_hits: Vec::new(),
        objvm_captured: Vec::new(),
        apk_ver_name: apk_ctx
            .and_then(|c| c.version_name.clone())
            .unwrap_or_else(|| "1.0.0".into()),
        apk_ver_code: apk_ctx.and_then(|c| c.version_code).unwrap_or(10000),
        apk_cert_hex: apk_ctx
            .and_then(|c| c.cert_chars_hex.clone())
            .unwrap_or_else(|| "3082023d308201a6a003020102020412345678".into()),
        cb_panicked: false,
    });

    let empty_extra = BTreeMap::new();
    let extra_vfs = apk_ctx.map(|c| &c.extra_vfs_assets).unwrap_or(&empty_extra);
    if deep || !extra_vfs.is_empty() || assets_dir.is_some() {
        state.init_vfs(assets_dir, extra_vfs);
    }
    state.load_elf(&elf)?;
    state.setup_jni();
    let _ = state.javavm_vt_field();

    let uptr = (&mut *state as *mut EmuState<'_>).cast::<c_void>();
    api.hook_add_code(uc, cb_stub, uptr, STUB_BASE, STUB_BASE + 0xE0000)?;
    api.hook_add_code(uc, cb_jni, uptr, JNI_BASE + 0x4000, JNI_BASE + 0xF000)?;
    api.hook_add_intr(uc, cb_intr, uptr)?;
    api.hook_add_mem_unmapped(uc, cb_unmapped, uptr)?;
    for &(s, e) in watch_ranges {
        let _ = api.hook_add_mem_write(uc, cb_watch, uptr, BASE + s, BASE + e);
    }

    let inits = state.init_array.clone();
    let mut init_errors = 0usize;
    for (i, &(_, tgt)) in inits.iter().enumerate() {
        let ph = format!("init[{}]", i);
        let (_, err) = state.call(&ph, tgt, &[], 5_000_000);
        if err.is_some() {
            init_errors += 1;
        }
    }

    // Harvest `.init_array`-decrypted `.data`/`.bss` strings & pointer slots (e.g. MBA `.datadiv_decode` in libturinggame.so)
    let elf_va_bound = elf
        .program_loads()
        .iter()
        .map(|s| s.p_vaddr + s.p_memsz)
        .max()
        .unwrap_or(0x0100_0000);
    let mut init_decrypted_strings: BTreeMap<u64, String> = BTreeMap::new();
    let mut writable_blobs: Vec<(u64, Vec<u8>)> = Vec::new();
    if !inits.is_empty() {
        for seg in elf.program_loads() {
            if (seg.p_flags & 2) != 0 && seg.p_memsz > 0 {
                let msz = (seg.p_memsz as usize).min(2 * 1024 * 1024);
                let guest_bytes = state.read_bytes(BASE + seg.p_vaddr, msz);
                if guest_bytes.len() != msz {
                    continue;
                }
                let off = seg.p_offset as usize;
                let fsz = (seg.p_filesz as usize)
                    .min(raw.len().saturating_sub(off))
                    .min(msz);
                let mut i = 0usize;
                while i < msz {
                    let b = guest_bytes[i];
                    if (0x20..0x7F).contains(&b) {
                        let start = i;
                        let mut changed = false;
                        while i < msz
                            && ((0x20..0x7F).contains(&guest_bytes[i]) || guest_bytes[i] == b'\t')
                        {
                            let orig = if i < fsz { raw[off + i] } else { 0 };
                            if guest_bytes[i] != orig {
                                changed = true;
                            }
                            i += 1;
                        }
                        let nul_term = i < msz && guest_bytes[i] == 0;
                        let len = i - start;
                        if nul_term && changed && (3..=256).contains(&len) {
                            let s = String::from_utf8_lossy(&guest_bytes[start..i]).into_owned();
                            init_decrypted_strings.insert(seg.p_vaddr + start as u64, s);
                        }
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                writable_blobs.push((seg.p_vaddr, guest_bytes));
            }
        }
    }
    let mut init_string_ptrs: BTreeMap<u64, String> = BTreeMap::new();
    if !init_decrypted_strings.is_empty() {
        for (sva, blob) in &writable_blobs {
            let mut poff = 0usize;
            while poff + 8 <= blob.len() {
                let q = r_u64(blob, poff);
                if q >= BASE && q < BASE + elf_va_bound {
                    let tva = q - BASE;
                    if let Some(txt) = init_decrypted_strings.get(&tva) {
                        init_string_ptrs.insert(*sva + poff as u64, txt.clone());
                    }
                }
                poff += 8;
            }
        }
    }

    // Detect self-unpacking / self-modifying non-writable PT_LOAD segments (e.g. Themis Shell Packer on libsharewind.so)
    let mut unpacked_changed_bytes = 0usize;
    let mut unpacked_candidate = raw.to_vec();
    for seg in elf.program_loads() {
        if ((seg.p_flags & 1) != 0 || (seg.p_flags & 2) == 0) && seg.p_filesz > 0 {
            let off = seg.p_offset as usize;
            let fsz = (seg.p_filesz as usize).min(unpacked_candidate.len().saturating_sub(off));
            if fsz > 0 {
                let guest_bytes = state.read_bytes(BASE + seg.p_vaddr, fsz);
                if guest_bytes.len() == fsz {
                    let diff = guest_bytes
                        .iter()
                        .zip(unpacked_candidate[off..off + fsz].iter())
                        .filter(|(a, b)| a != b)
                        .count();
                    if diff > 0 {
                        unpacked_changed_bytes += diff;
                        unpacked_candidate[off..off + fsz].copy_from_slice(&guest_bytes);
                    }
                }
            }
        }
    }
    let unpacked_elf = if unpacked_changed_bytes >= 64 {
        // Re-parse unpacked ELF to discover newly decrypted .dynsym/.dynstr exports (e.g. JNI_OnLoad)
        if let Ok(up_elf) = Elf64::parse(unpacked_candidate.clone()) {
            for sym in up_elf.dynsym_entries() {
                if sym.shndx != 0 && sym.value != 0 && !sym.name.is_empty() {
                    state.sym_addrs.insert(sym.name, BASE + sym.value);
                }
            }
        }
        Some(unpacked_candidate)
    } else {
        None
    };

    let mut onload_ret = None;
    let mut onload_err = None;
    if let Some(&onload_va) = state.sym_addrs.get("JNI_OnLoad") {
        let jvm = state.javavm_ptr;
        let max_n = if deep { 50_000_000 } else { 15_000_000 };
        let (r, e) = state.call("JNI_OnLoad", onload_va, &[jvm, 0], max_n);
        onload_ret = r;
        onload_err = e;
    }

    // Inspect spawned background threads (resolve C++ Thread::RunTrampoline vtable[2] & name at arg+24)
    let elf_max_va = elf
        .sections
        .iter()
        .map(|s| s.sh_addr + s.sh_size)
        .max()
        .unwrap_or(0x0100_0000);
    let spawned_snapshot = state.threads_spawned.clone();
    let mut thread_details = Vec::with_capacity(spawned_snapshot.len());
    for (ti, (ph, entry_va, arg)) in spawned_snapshot.into_iter().enumerate() {
        let mut vtable_va = None;
        let mut run_fn_va = None;
        let mut thread_name = String::new();
        if arg != 0 {
            if let Some(vt_raw) = state.read_u64_mem(arg) {
                if vt_raw >= BASE && vt_raw < BASE + elf_max_va {
                    vtable_va = Some(vt_raw - BASE);
                    if let Some(fn_raw) = state.read_u64_mem(vt_raw + 16) {
                        if fn_raw >= BASE && fn_raw < BASE + elf_max_va {
                            run_fn_va = Some(fn_raw - BASE);
                        }
                    }
                }
            }
            if let Some(s) = state.read_cstr(arg + 24, 64) {
                if s.len() >= 2 && s.chars().all(|c| (32..127).contains(&(c as u32))) {
                    thread_name = s;
                }
            }
        }
        let micro_exec_ok = if run_threads {
            let tph = format!("thread[{}]", ti);
            let (_, terr) = state.call(&tph, entry_va, &[arg], 1_500_000);
            if thread_name.is_empty() && arg != 0 {
                if let Some(s) = state.read_cstr(arg + 24, 64) {
                    if s.len() >= 2 && s.chars().all(|c| (32..127).contains(&(c as u32))) {
                        thread_name = s;
                    }
                }
            }
            Some(terr.is_none())
        } else {
            None
        };
        thread_details.push(ThreadDetail {
            phase: ph,
            entry_va,
            arg,
            vtable_va,
            run_fn_va,
            thread_name,
            micro_exec_ok,
        });
    }

    // Snapshot & analyze dynamic mmap/JIT regions + unpacked ObjVM (0x20220623) containers before tearing down Unicorn VM
    let mut mmap_dumps = Vec::new();
    let mut objvm_containers = Vec::new();
    if capture_mmap {
        for (caddr, cbytes) in &state.objvm_captured {
            for item in scan_and_parse_objvm_containers(cbytes, *caddr) {
                if !objvm_containers.iter().any(|x: &ObjVmContainerDump| {
                    x.code_size == item.code_size && x.exports.len() == item.exports.len()
                }) {
                    objvm_containers.push(item);
                }
            }
        }
        let heap_used = (state.heap_ptr.saturating_sub(HEAP_BASE) as usize).min(HEAP_SIZE);
        if heap_used >= 64 {
            let heap_bytes = state.read_bytes(HEAP_BASE, heap_used);
            for item in scan_and_parse_objvm_containers(&heap_bytes, HEAP_BASE) {
                if !objvm_containers.iter().any(|x: &ObjVmContainerDump| {
                    x.code_size == item.code_size && x.exports.len() == item.exports.len()
                }) {
                    objvm_containers.push(item);
                }
            }
        }
        for &(maddr, msz) in &state.mmap_regions {
            let cap_len = (msz as usize).min(4 * 1024 * 1024);
            let bytes = state.read_bytes(maddr, cap_len);
            for item in scan_and_parse_objvm_containers(&bytes, maddr) {
                if !objvm_containers.iter().any(|x: &ObjVmContainerDump| {
                    x.code_size == item.code_size && x.exports.len() == item.exports.len()
                }) {
                    objvm_containers.push(item);
                }
            }
            let nonzero_bytes = bytes.iter().filter(|&&b| b != 0).count();
            let strings = extract_printable_strings(&bytes, 5, 120);
            let mut svc_vas = Vec::new();
            let mut code_prologues = Vec::new();
            let mut module_ptrs = Vec::new();
            let mut off = 0usize;
            while off + 4 <= bytes.len() {
                let w = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                if w == 0xD400_0001 {
                    svc_vas.push(maddr + off as u64);
                }
                // STP X29, X30, [SP, #imm]! / PACIASP (0xD503233F)
                if (w == 0xD503_233F
                    || (w & 0xFFC0_7FFF) == 0xA980_7BFD
                    || (w & 0xFFC0_7FFF) == 0xA900_7BFD)
                    && code_prologues.len() < 128
                {
                    code_prologues.push(maddr + off as u64);
                }
                off += 4;
            }
            let mut poff = 0usize;
            while poff + 8 <= bytes.len() {
                let q = r_u64(&bytes, poff);
                if q >= BASE && q < BASE + elf_max_va && module_ptrs.len() < 64 {
                    module_ptrs.push((poff as u64, q - BASE));
                }
                poff += 8;
            }
            mmap_dumps.push(MmapDump {
                addr: maddr,
                size: msz,
                nonzero_bytes,
                svc_vas,
                strings,
                code_prologues,
                module_ptrs,
                data: bytes,
            });
        }
    }

    let res = EmuIntrospection {
        onload_ret,
        registered_natives: state.registered_natives.clone(),
        mmap_regions: state.mmap_regions.clone(),
        mmap_dumps,
        objvm_containers,
        threads_spawned: state.threads_spawned.clone(),
        thread_details,
        syscalls: state.syscalls.clone(),
        vfs_log: state.vfs_log.clone(),
        jni_log: state.jni_log.clone(),
        props_queried: state.props_queried.clone(),
        dlopen_log: state.dlopen_log.clone(),
        dlsym_log: state.dlsym_log.clone(),
        android_logs: state.android_logs.clone(),
        unhandled_imports: state.unhandled_imports.clone(),
        init_errors,
        onload_err,
        watch_hits: state.watch_hits.clone(),
        unpacked_elf,
        unpacked_changed_bytes,
        init_decrypted_strings,
        init_string_ptrs,
    };

    drop(state);
    api.close(uc);
    Ok(res)
}

pub fn run_emu_check(unicorn_lib: Option<&str>) {
    match UnicornApi::load(unicorn_lib) {
        Ok(api) => {
            let (maj, min, packed) = api.version();
            println!(
                "[OK] Unicorn Engine loaded: v{}.{} (packed=0x{:x})",
                maj, min, packed
            );
            println!("     Path: {}", api.loaded_from);
        }
        Err(e) => {
            eprintln!("[MISS] {}", e);
            std::process::exit(1);
        }
    }
}

fn extract_printable_strings(bytes: &[u8], min_len: usize, max_items: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < max_items {
        if (32..127).contains(&bytes[i]) {
            let start = i;
            while i < bytes.len() && (32..127).contains(&bytes[i]) {
                i += 1;
            }
            if i - start >= min_len {
                let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Scan guest memory buffer for Tencent ACE `ObjVM` (`0x20220623` + `0x20220426`) split-stream
/// AArch64 bytecode containers (`ob_x.zip` -> `.img`), decrypting its import/export symbol tables.
fn scan_and_parse_objvm_containers(buf: &[u8], base_addr: u64) -> Vec<ObjVmContainerDump> {
    const MAGIC_MAIN: u32 = 0x2022_0623; // 539100707
    const MAGIC_HNDL: u32 = 0x2022_0426; // 539100198
    const MAGIC_SECT: u32 = 0x2022_1027; // 539103271
    const MAGIC_TAIL: u32 = 0x2023_0609; // 539166217
    const KEY36: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    let mut out = Vec::new();
    let mut seen_code_sizes = BTreeSet::new();
    if buf.len() < 48 {
        return out;
    }

    let rd_u16 = |b: &[u8], p: &mut usize| -> Option<u16> {
        if *p + 2 > b.len() {
            return None;
        }
        let v = u16::from_le_bytes([b[*p], b[*p + 1]]);
        *p += 2;
        Some(v)
    };
    let rd_u32 = |b: &[u8], p: &mut usize| -> Option<u32> {
        if *p + 4 > b.len() {
            return None;
        }
        let v = u32::from_le_bytes([b[*p], b[*p + 1], b[*p + 2], b[*p + 3]]);
        *p += 4;
        Some(v)
    };
    let rd_enc_str = |b: &[u8], p: &mut usize, max_len: usize| -> Option<String> {
        let slen = rd_u32(b, p)? as usize;
        if slen == 0 || slen > max_len || *p + slen > b.len() {
            return None;
        }
        let mut dec = Vec::with_capacity(slen);
        for i in 0..slen {
            let c = b[*p + i] ^ KEY36[i % 36];
            if c != 0 {
                dec.push(c);
            }
        }
        *p += slen;
        Some(String::from_utf8_lossy(&dec).into_owned())
    };

    let mut scan = 0usize;
    while scan + 48 <= buf.len() {
        let Some(rel_hit) = buf[scan..]
            .windows(4)
            .position(|w| w == [0x23, 0x06, 0x22, 0x20])
        else {
            break;
        };
        scan += rel_hit;
        if scan + 48 > buf.len() {
            break;
        }
        let mut p = scan;
        let _magic = rd_u32(buf, &mut p).unwrap_or(0);
        let Some(arch_tag1) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(arch_tag2) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(arch_tag3) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(entry_or_ver) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(n_kv) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(n_imp) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(n_exp) = rd_u32(buf, &mut p) else {
            break;
        };
        let Some(n_rel) = rd_u32(buf, &mut p) else {
            break;
        };

        if n_kv > 4096 || n_imp > 4096 || n_exp > 16384 || n_rel > 131072 {
            scan += 1;
            continue;
        }

        let mut ok = true;
        let rem_words = buf.len().saturating_sub(p) / 8;
        let mut kv_pairs = Vec::with_capacity((n_kv as usize).min(rem_words));
        for _ in 0..n_kv {
            if let (Some(k), Some(v)) = (rd_u32(buf, &mut p), rd_u32(buf, &mut p)) {
                kv_pairs.push((k, v));
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            scan += 4;
            continue;
        }

        let mut imports = Vec::with_capacity((n_imp as usize).min(buf.len().saturating_sub(p) / 8));
        for _ in 0..n_imp {
            if let (Some(id), Some(name)) = (rd_u32(buf, &mut p), rd_enc_str(buf, &mut p, 255)) {
                imports.push(ObjVmImport { id, name });
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            scan += 4;
            continue;
        }

        let mut exports =
            Vec::with_capacity((n_exp as usize).min(buf.len().saturating_sub(p) / 12));
        for _ in 0..n_exp {
            if let (Some(name), Some(start_off), Some(size)) = (
                rd_enc_str(buf, &mut p, 512),
                rd_u32(buf, &mut p),
                rd_u32(buf, &mut p),
            ) {
                exports.push(ObjVmExport {
                    name,
                    start_off,
                    size,
                });
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            scan += 4;
            continue;
        }

        let mut relocs = Vec::with_capacity((n_rel as usize).min(buf.len().saturating_sub(p) / 8));
        for _ in 0..n_rel {
            if let (Some(a), Some(b)) = (rd_u32(buf, &mut p), rd_u32(buf, &mut p)) {
                relocs.push((a, b));
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            scan += 4;
            continue;
        }

        let Some(code_len_u32) = rd_u32(buf, &mut p) else {
            scan += 4;
            continue;
        };
        let code_size = code_len_u32 as usize;
        if code_size == 0 || code_size > 8 * 1024 * 1024 || p + code_size + 8 > buf.len() {
            scan += 4;
            continue;
        }
        p += code_size;
        let _crc_or_pad = rd_u32(buf, &mut p);
        if rd_u32(buf, &mut p) != Some(MAGIC_MAIN) {
            scan += 4;
            continue;
        }

        // Parse attached `0x20220026` parallel handler ID stream (`sub_1F0D98`)
        let mut handler_table_size = 0u32;
        let mut handler_ids = Vec::new();
        let saved_p = p;
        if rd_u32(buf, &mut p) == Some(MAGIC_HNDL) {
            let _ver_c1 = rd_u32(buf, &mut p).unwrap_or(0);
            handler_table_size = rd_u32(buf, &mut p).unwrap_or(0);
            let h_byte_len = rd_u32(buf, &mut p).unwrap_or(0) as usize;
            let n_insns = h_byte_len / 2;
            if p + h_byte_len + 8 <= buf.len() {
                handler_ids.reserve(n_insns);
                for _ in 0..n_insns {
                    if let Some(hid) = rd_u16(buf, &mut p) {
                        handler_ids.push(hid);
                    }
                }
                let _t1 = rd_u32(buf, &mut p);
                let _t2 = rd_u32(buf, &mut p);
            } else {
                p = saved_p;
            }
        } else {
            p = saved_p;
        }

        // Parse optional `0x20221027` (`sub_1F0ED8`) native shellcode sections & `0x20230609` (`sub_1F1158`) module trailer
        let mut sections = Vec::new();
        let p_sec = p;
        if rd_u32(buf, &mut p) == Some(MAGIC_SECT) {
            if let Some(nsec) = rd_u32(buf, &mut p) {
                let mut sec_ok = nsec <= 256;
                for _ in 0..nsec {
                    if !sec_ok {
                        break;
                    }
                    let Some(sname) = rd_enc_str(buf, &mut p, 255) else {
                        sec_ok = false;
                        break;
                    };
                    if let Some(blen) = rd_u32(buf, &mut p) {
                        let bl = blen as usize;
                        if p + bl <= buf.len() {
                            sections.push(ObjVmSection {
                                name: sname,
                                data: buf[p..p + bl].to_vec(),
                            });
                            p += bl;
                        } else {
                            sec_ok = false;
                        }
                    } else {
                        sec_ok = false;
                    }
                }
                if !sec_ok || rd_u32(buf, &mut p) != Some(MAGIC_SECT) {
                    sections.clear();
                    p = p_sec;
                }
            } else {
                p = p_sec;
            }
        } else {
            p = p_sec;
        }

        let mut tail_ver = 0u32;
        let mut tail_module = String::new();
        let p_tail = p;
        if rd_u32(buf, &mut p) == Some(MAGIC_TAIL) {
            let tv = rd_u32(buf, &mut p).unwrap_or(0);
            let tm = rd_enc_str(buf, &mut p, 128).unwrap_or_default();
            if rd_u32(buf, &mut p) == Some(MAGIC_TAIL) {
                tail_ver = tv;
                tail_module = tm;
            } else {
                p = p_tail;
            }
        } else {
            p = p_tail;
        }

        if seen_code_sizes.insert((code_size, exports.len(), imports.len())) {
            out.push(ObjVmContainerDump {
                guest_addr: base_addr + (scan as u64),
                arch_tag1,
                arch_tag2,
                arch_tag3,
                entry_or_ver,
                kv_pairs,
                imports,
                exports,
                relocs,
                code_size,
                handler_table_size,
                handler_ids,
                sections,
                tail_ver,
                tail_module,
                raw_container: buf[scan..p].to_vec(),
            });
        }
        scan = p.max(scan + 4);
    }
    out
}

/// Write captured runtime `mmap`/JIT regions and `ObjVM` (`0x20220223`) containers to disk,
/// emit Markdown reports, and generate an IDA 9.x segment & symbol loader script (`<stem>_ida_load_mmap.py`).
pub fn save_mmap_dumps(
    res: &EmuIntrospection,
    out_dir: &Path,
    stem: &str,
) -> Result<usize, String> {
    if res.mmap_dumps.is_empty() && res.objvm_containers.is_empty() {
        return Ok(0);
    }
    crate::cli::ensure_dir_writable(out_dir)?;

    let mut md = format!(
        "# `{}` 运行时 `mmap` 内存区快照与后台线程内省报告\n\n",
        stem
    );
    if !res.thread_details.is_empty() {
        md.push_str("## 一、后台线程创建与 C++ 虚表真实入口解析\n\n");
        md.push_str("| Phase | Trampoline VA | `arg` 指针 | C++ `vtable` VA | `vtable[2]` 真实业务 VA | 线程名 (`arg+24`) | 微执行 |\n|---|---|---|---|---|---|---|\n");
        for td in &res.thread_details {
            let vt = td
                .vtable_va
                .map(|v| format!("`0x{:08x}`", v))
                .unwrap_or_else(|| "—".into());
            let rf = td
                .run_fn_va
                .map(|v| format!("`0x{:08x}`", v))
                .unwrap_or_else(|| "—".into());
            let nm = if td.thread_name.is_empty() {
                "—".into()
            } else {
                format!("`{}`", td.thread_name)
            };
            let me = match td.micro_exec_ok {
                Some(true) => "`OK`",
                Some(false) => "`STOPPED`",
                None => "—",
            };
            md.push_str(&format!(
                "| `{}` | `0x{:08x}` | `0x{:x}` | {} | {} | {} | {} |\n",
                td.phase, td.entry_va, td.arg, vt, rf, nm, me
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## 二、运行时 `mmap` 动态区域转储清单（共 {} 块）\n\n",
        res.mmap_dumps.len()
    ));
    md.push_str("| # | 映射基址 | 大小 | 非零字节数 | 动态 `SVC #0` 数 | AArch64 序言数 | 模块指针引用数 | 转储文件 |\n|---:|---|---:|---:|---:|---:|---:|---|\n");

    let mut ida_py = String::from(
        "# Auto-generated by tersafe-re: mount Unicorn runtime mmap/JIT dumps into IDA Pro\nimport os, ida_segment, ida_bytes, ida_funcs, ida_name, idc\n\nBASE_DIR = os.path.dirname(os.path.abspath(__file__))\nSEGMENTS = [\n",
    );

    for (i, d) in res.mmap_dumps.iter().enumerate() {
        let bin_name = format!("{}_mmap_0x{:08x}_0x{:x}.bin", stem, d.addr, d.size);
        let bin_path = out_dir.join(&bin_name);
        crate::cli::atomic_write_bytes(&bin_path, &d.data)?;
        md.push_str(&format!(
            "| {} | `0x{:08x}` | `0x{:x}` ({} B) | {} | {} | {} | {} | `{}` |\n",
            i + 1,
            d.addr,
            d.size,
            d.size,
            d.nonzero_bytes,
            d.svc_vas.len(),
            d.code_prologues.len(),
            d.module_ptrs.len(),
            bin_name
        ));
        let pro_list = d
            .code_prologues
            .iter()
            .map(|p| format!("0x{:08x}", p))
            .collect::<Vec<_>>()
            .join(", ");
        ida_py.push_str(&format!(
            "    (0x{:08x}, 0x{:x}, \"{}\", [{}]),\n",
            d.addr, d.size, bin_name, pro_list
        ));
    }
    md.push('\n');

    for d in &res.mmap_dumps {
        if !d.svc_vas.is_empty()
            || !d.module_ptrs.is_empty()
            || !d.strings.is_empty()
            || !d.code_prologues.is_empty()
        {
            md.push_str(&format!(
                "### 区域 `0x{:08x}` (`0x{:x}` B) 内部结构摘要\n\n",
                d.addr, d.size
            ));
            if !d.svc_vas.is_empty() {
                let svs = d
                    .svc_vas
                    .iter()
                    .take(32)
                    .map(|v| format!("`0x{:08x}`", v))
                    .collect::<Vec<_>>()
                    .join(", ");
                md.push_str(&format!("- **动态生成的直调 `SVC #0` 指令**：{}\n", svs));
            }
            if !d.code_prologues.is_empty() {
                let ps = d
                    .code_prologues
                    .iter()
                    .take(32)
                    .map(|v| format!("`0x{:08x}`", v))
                    .collect::<Vec<_>>()
                    .join(", ");
                md.push_str(&format!(
                    "- **疑似 AArch64 函数序言（共 {} 处）**：{}\n",
                    d.code_prologues.len(),
                    ps
                ));
            }
            if !d.module_ptrs.is_empty() {
                let mp = d
                    .module_ptrs
                    .iter()
                    .take(16)
                    .map(|(off, t)| format!("`+0x{:x} -> 0x{:08x}`", off, t))
                    .collect::<Vec<_>>()
                    .join(", ");
                md.push_str(&format!("- **指向宿主 SO 的回填指针**：{}\n", mp));
            }
            if !d.strings.is_empty() {
                let ss = d
                    .strings
                    .iter()
                    .take(48)
                    .map(|s| format!("`{}`", s.replace('`', "'")))
                    .collect::<Vec<_>>()
                    .join(", ");
                md.push_str(&format!(
                    "- **内部明文串（展示前 48/{} 条）**：{}\n",
                    d.strings.len(),
                    ss
                ));
            }
            md.push('\n');
        }
    }

    ida_py.push_str(
        "]\nfor seg_ea, seg_sz, fname, prologues in SEGMENTS:\n    fpath = os.path.join(BASE_DIR, fname)\n    if not os.path.isfile(fpath):\n        continue\n    blob = open(fpath, 'rb').read()\n    seg_name = f'.jit_{seg_ea:08x}'\n    ida_segment.add_segm(0, seg_ea, seg_ea + seg_sz, seg_name, 'CODE')\n    seg = ida_segment.getseg(seg_ea)\n    if seg:\n        seg.bitness = 2  # 64-bit\n        seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC\n        seg.update()\n    ida_bytes.put_bytes(seg_ea, blob)\n    for fn_ea in prologues:\n        ida_funcs.add_func(fn_ea)\n        ida_name.set_name(fn_ea, f'jit_func_{fn_ea:08x}', ida_name.SN_NOWARN)\nprint(f'Mounted {len(SEGMENTS)} runtime mmap/JIT segments into IDA.')\n",
    );

    // Also rename resolved C++ thread run_fn targets in the IDA script!
    for (i, td) in res.thread_details.iter().enumerate() {
        if let Some(rva) = td.run_fn_va {
            let clean_nm: String = td
                .thread_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let sym = if clean_nm.is_empty() {
                format!("tersafe_bg_thread_run_{}_{:x}", i, rva)
            } else {
                format!("tersafe_thread_{}_{:x}", clean_nm, rva)
            };
            ida_py.push_str(&format!(
                "ida_funcs.add_func(0x{:08x})\nida_name.set_name(0x{:08x}, \"{}\", ida_name.SN_NOWARN | ida_name.SN_FORCE)\nidc.set_func_cmt(0x{:08x}, \"[RUNTIME THREAD vtable[2] via 0x{:08x}]\", 1)\n",
                rva, rva, sym, rva, td.entry_va
            ));
        }
    }

    let md_path = out_dir.join(format!("{}_mmap_analysis.md", stem));
    let py_path = out_dir.join(format!("{}_ida_load_mmap.py", stem));

    // Emit full ObjVM (`0x20220223`) container dump, decrypted export/import tables, and IDA symbol bindings!
    if !res.objvm_containers.is_empty() {
        let mut vmd = format!(
            "# `{}` ObjVM (`0x20220623`) 字节码容器与全量符号还原报告\n\n",
            stem
        );
        for (ci, c) in res.objvm_containers.iter().enumerate() {
            let cbin = format!("{}_objvm_container_{}.bin", stem, ci);
            crate::cli::atomic_write_bytes(&out_dir.join(&cbin), &c.raw_container)?;

            // Match runtime mmap base whose size >= c.code_size (e.g. `0x5f002000` for `0x37f90` image)
            let code_base = res
                .mmap_dumps
                .iter()
                .find(|d| (d.size as usize) >= c.code_size && d.nonzero_bytes >= c.code_size / 2)
                .map(|d| d.addr)
                .unwrap_or(0x5F00_2000);

            vmd.push_str(&format!(
                "## 容器 #{}（Guest 堆地址 `0x{:08x}`，容器总长 `{}` B，字节码镜像 `0x{:x}` / `{}` B，运行时基址 `0x{:08x}`）\n\n",
                ci,
                c.guest_addr,
                c.raw_container.len(),
                c.code_size,
                c.code_size,
                code_base
            ));
            vmd.push_str(&format!(
                "- **容器魔数与架构头**：`magic=0x20220623`, `tags=(0x{:x}, 0x{:x}, 0x{:x})`, `entry_or_ver=0x{:x}`, `tail_module=\"{}\"` (`ver={}`)\n",
                c.arch_tag1,
                c.arch_tag2,
                c.arch_tag3,
                c.entry_or_ver,
                if c.tail_module.is_empty() { "unknown" } else { &c.tail_module },
                c.tail_ver
            ));
            // Reconstruct internal virtualized function boundaries from explicit exports + internal call targets (`kv_pairs`)
            let mut in_deg: BTreeMap<u32, usize> = BTreeMap::new();
            in_deg.insert(0, 0);
            for &(_callsite, tgt) in &c.kv_pairs {
                if (tgt as usize) < c.code_size && (tgt & 3) == 0 {
                    *in_deg.entry(tgt).or_insert(0) += 1;
                }
            }
            for ex in &c.exports {
                if (ex.start_off as usize) < c.code_size {
                    in_deg.entry(ex.start_off).or_insert(0);
                }
            }
            let func_starts: Vec<u32> = in_deg.keys().copied().collect();

            vmd.push_str(&format!(
                "- **元数据计数**：内部 `BL` 调用重定位 **`{}`** 处（重建内部虚拟化函数 **`{}`** 个） | 外部桥接调用点 **`{}`** 处 | 显式命名导出 `{}` 个 | 附加重定位 `{}` 处 | 内嵌原生 Shellcode 段 **`{}`** 个\n",
                c.kv_pairs.len(),
                func_starts.len(),
                c.imports.len(),
                c.exports.len(),
                c.relocs.len(),
                c.sections.len()
            ));
            vmd.push_str(&format!(
                "- **并行软指令流 (`0x20220426`)**：Handler 表槽数 `{}`（`qword_531E18[0..{}]`），绑定指令槽 **`{}`** 条\n",
                c.handler_table_size,
                c.handler_table_size.saturating_sub(1),
                c.handler_ids.len()
            ));
            vmd.push_str(&format!("- **转储容器文件**：`{}`\n\n", cbin));

            if !c.sections.is_empty() {
                vmd.push_str(&format!(
                    "### 一、内嵌原生 AArch64 密码学与完整性校验段 (`0x20221027`，共 {} 段)\n\n",
                    c.sections.len()
                ));
                vmd.push_str("| # | 解密段名 | 大小 (B) | 指令数 | 首 16 字节 (Hex) | 转储文件 |\n|---:|---|---:|---:|---|---|\n");
                for (si, sec) in c.sections.iter().enumerate() {
                    let clean_sec: String = sec
                        .name
                        .chars()
                        .map(|ch| {
                            if ch.is_ascii_alphanumeric() || ch == '_' {
                                ch
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let sbin = format!(
                        "{}_objvm_c{}_sec{}_{}.bin",
                        stem,
                        ci,
                        si,
                        clean_sec.trim_matches('_')
                    );
                    crate::cli::atomic_write_bytes(&out_dir.join(&sbin), &sec.data)?;
                    let hx16: String = sec
                        .data
                        .iter()
                        .take(16)
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    vmd.push_str(&format!(
                        "| {} | `{}` | {} (`0x{:x}`) | {} | `{}` | `{}` |\n",
                        si + 1,
                        sec.name,
                        sec.data.len(),
                        sec.data.len(),
                        sec.data.len() / 4,
                        hx16,
                        sbin
                    ));
                }
                vmd.push('\n');
            }

            let mut exp_name_map: BTreeMap<u32, (String, u32)> = BTreeMap::new();
            for ex in &c.exports {
                exp_name_map.insert(ex.start_off, (ex.name.clone(), ex.size));
            }

            // Map external callsites into each reconstructed internal function
            let mut sorted_imps = c.imports.clone();
            sorted_imps.sort_by_key(|im| im.id);

            vmd.push_str(&format!(
                "### 二、ObjVM 内部虚拟化函数全表（共 {} 个，基于导出表 + `{}` 条内部重定位边完整重建）\n\n",
                func_starts.len(),
                c.kv_pairs.len()
            ));
            vmd.push_str("| # | 镜像偏移 | 运行时 VA | 估算大小 (B) | 指令数 | 被调次数 | 符号名 / 恢复标识 | 调用的外部桥接符号 (Top 6) |\n|---:|---|---|---:|---:|---:|---|---|\n");
            for (fi, &fstart) in func_starts.iter().enumerate() {
                let fend = func_starts
                    .get(fi + 1)
                    .copied()
                    .unwrap_or(c.code_size as u32);
                let (sym_label, fsz) = if let Some((ename, esz)) = exp_name_map.get(&fstart) {
                    (
                        ename.clone(),
                        if *esz > 0 {
                            *esz
                        } else {
                            fend.saturating_sub(fstart)
                        },
                    )
                } else if fstart == 0 {
                    (
                        format!(
                            "objvm_{}_entry_000000",
                            if c.tail_module.is_empty() {
                                "mod"
                            } else {
                                &c.tail_module
                            }
                        ),
                        fend.saturating_sub(fstart),
                    )
                } else {
                    (
                        format!("objvm_fn_{:06x}", fstart),
                        fend.saturating_sub(fstart),
                    )
                };
                let rva = code_base + (fstart as u64);
                let deg = in_deg.get(&fstart).copied().unwrap_or(0);

                // Collect unique external calls inside [fstart, fend)
                let mut ext_calls: Vec<String> = Vec::new();
                for im in &sorted_imps {
                    if im.id >= fstart && im.id < fend && !ext_calls.contains(&im.name) {
                        ext_calls.push(im.name.clone());
                        if ext_calls.len() >= 6 {
                            break;
                        }
                    }
                }
                let ext_str = if ext_calls.is_empty() {
                    "—".to_string()
                } else {
                    ext_calls
                        .iter()
                        .map(|s| format!("`{}`", s))
                        .collect::<Vec<_>>()
                        .join(", ")
                };

                vmd.push_str(&format!(
                    "| {} | `+0x{:06x}` | `0x{:08x}` | {} | {} | {} | `{}` | {} |\n",
                    fi + 1,
                    fstart,
                    rva,
                    fsz,
                    fsz / 4,
                    deg,
                    sym_label,
                    ext_str
                ));

                let clean_sym: String = sym_label
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() || ch == '_' {
                            ch
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if !clean_sym.is_empty() {
                    ida_py.push_str(&format!(
                        "ida_funcs.add_func(0x{:08x})\nida_name.set_name(0x{:08x}, \"{}\", ida_name.SN_NOWARN | ida_name.SN_FORCE)\n",
                        rva, rva, clean_sym
                    ));
                }
            }
            vmd.push('\n');

            // Unique external symbol summary + callsite binding table
            let mut imp_freq: BTreeMap<String, (usize, u32)> = BTreeMap::new();
            for im in &sorted_imps {
                let ent = imp_freq.entry(im.name.clone()).or_insert((0, im.id));
                ent.0 += 1;
            }
            let mut imp_freq_vec: Vec<(String, usize, u32)> = imp_freq
                .into_iter()
                .map(|(k, (cnt, first_off))| (k, cnt, first_off))
                .collect();
            imp_freq_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

            vmd.push_str(&format!(
                "### 三、ObjVM 外部宿主桥接符号 (`__ff_<id>` & 系统 API) 聚合表（共 {} 个唯一符号 / {} 处调用点）\n\n",
                imp_freq_vec.len(),
                sorted_imps.len()
            ));
            vmd.push_str("| # | 解密外部符号名 | 调用次数 | 首个调用偏移 | 运行时首个调用 VA |\n|---:|---|---:|---|---|\n");
            for (ui, (uname, ucnt, first_off)) in imp_freq_vec.iter().enumerate() {
                vmd.push_str(&format!(
                    "| {} | `{}` | {} | `+0x{:06x}` | `0x{:08x}` |\n",
                    ui + 1,
                    uname,
                    ucnt,
                    first_off,
                    code_base + (*first_off as u64)
                ));
            }
            vmd.push('\n');

            if !c.handler_ids.is_empty() {
                let mut freq: BTreeMap<u16, usize> = BTreeMap::new();
                for &hid in &c.handler_ids {
                    *freq.entry(hid).or_insert(0) += 1;
                }
                let mut freq_vec: Vec<(u16, usize)> = freq.into_iter().collect();
                freq_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                vmd.push_str(&format!(
                    "### 四、`uint16_t handler_id` 指令语义槽位分布（共 {} 种活跃 Handler / 总计 {} 槽）\n\n",
                    freq_vec.len(),
                    c.handler_ids.len()
                ));
                vmd.push_str("| 排名 | Handler ID | 占比 | 命中指令数 |\n|---:|---:|---:|---:|\n");
                for (rk, (hid, cnt)) in freq_vec.iter().take(40).enumerate() {
                    let pct = (*cnt as f64) * 100.0 / (c.handler_ids.len() as f64);
                    vmd.push_str(&format!(
                        "| {} | `{}` (`0x{:04x}`) | {:.2}% | {} |\n",
                        rk + 1,
                        hid,
                        hid,
                        pct,
                        cnt
                    ));
                }
                vmd.push('\n');
            }
        }
        let vmd_path = out_dir.join(format!("{}_objvm_functions.md", stem));
        crate::cli::atomic_write_bytes(&vmd_path, vmd.as_bytes())?;
    }

    crate::cli::atomic_write_bytes(&md_path, md.as_bytes())?;
    crate::cli::atomic_write_bytes(&py_path, ida_py.as_bytes())?;
    Ok(res.mmap_dumps.len())
}

#[allow(clippy::too_many_arguments)]
pub fn run_emu_cli(
    so_path: &str,
    deep: bool,
    pkg_name: &str,
    assets_dir: Option<&str>,
    watch_ranges: &[(u64, u64)],
    dump_jit_dir: Option<&str>,
    run_threads: bool,
    unicorn_lib: Option<&str>,
) -> Result<(), String> {
    let raw = std::fs::read(so_path).map_err(|e| format!("failed to read '{}': {}", so_path, e))?;
    let res = introspect_bytes_ext(
        &raw,
        deep,
        pkg_name,
        assets_dir,
        watch_ranges,
        true,
        deep || dump_jit_dir.is_some(),
        run_threads,
        unicorn_lib,
    )?;

    println!(
        "\n=== Pure-Rust Unicorn Emulation Summary ({}) ===",
        so_path
    );
    println!("  init_errors:   {}", res.init_errors);
    println!(
        "  JNI_OnLoad:    {} (err={:?})",
        res.onload_ret
            .map(|v| format!("0x{:x}", v))
            .unwrap_or_else(|| "None".into()),
        res.onload_err
    );
    println!("  JNI tables:    {}", res.registered_natives.len());
    for t in &res.registered_natives {
        println!(
            "    class=\"{}\" table=0x{:08x} count={}",
            t.class_name,
            t.table_va,
            t.entries.len()
        );
    }
    if !res.mmap_dumps.is_empty() {
        println!("  mmap JIT:      {} regions captured", res.mmap_dumps.len());
        for d in &res.mmap_dumps {
            println!(
                "    0x{:08x} (size=0x{:x}, nonzero={} B, prologues={}, mod_ptrs={}, strs={})",
                d.addr,
                d.size,
                d.nonzero_bytes,
                d.code_prologues.len(),
                d.module_ptrs.len(),
                d.strings.len()
            );
        }
    } else if !res.mmap_regions.is_empty() {
        println!("  mmap JIT:      {} regions", res.mmap_regions.len());
        for (a, s) in &res.mmap_regions {
            println!("    0x{:08x} (size=0x{:x})", a, s);
        }
    }
    if !res.thread_details.is_empty() {
        println!("  threads:       {} spawned", res.thread_details.len());
        for td in &res.thread_details {
            println!(
                "    [{}] entry=0x{:08x} arg=0x{:x} vtable={:?} real_run_fn={} name={:?} ran={:?}",
                td.phase,
                td.entry_va,
                td.arg,
                td.vtable_va.map(|v| format!("0x{:08x}", v)),
                td.run_fn_va
                    .map(|v| format!("0x{:08x}", v))
                    .unwrap_or_else(|| "None".into()),
                td.thread_name,
                td.micro_exec_ok
            );
        }
    }
    if let Some(d_dir) = dump_jit_dir {
        let stem = Path::new(so_path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "target".into());
        let n = save_mmap_dumps(&res, Path::new(d_dir), &stem)?;
        println!("  dumped mmap:   {} region(s) + IDA loader -> {}", n, d_dir);
    }
    if !res.watch_hits.is_empty() {
        println!("  watch hits:    {}", res.watch_hits.len());
        for (pc, addr, sz, val) in res.watch_hits.iter().take(12) {
            println!(
                "    pc=0x{:08x} write=0x{:08x} sz={} val=0x{:x}",
                pc, addr, sz, val
            );
        }
    }
    println!("  syscalls seen: {}", res.syscalls.len());
    if deep {
        println!("  VFS accesses:  {}", res.vfs_log.len());
        println!("  props queried: {}", res.props_queried.len());
        println!(
            "  dlopen/dlsym:  {}/{}",
            res.dlopen_log.len(),
            res.dlsym_log.len()
        );
        println!("  android logs:  {}", res.android_logs.len());
    }
    if !res.unhandled_imports.is_empty() {
        println!("  unhandled:     {:?}", res.unhandled_imports);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_objvm_runtime_scanner_resists_truncated_and_oversized_headers() {
        // Magic 0x20220623 followed by truncated / huge counts must never panic or OOM
        let mut blob = vec![0u8; 64];
        blob[0..4].copy_from_slice(&0x2022_0623u32.to_le_bytes());
        blob[20..24].copy_from_slice(&4000u32.to_le_bytes()); // n_kv = 4000, but only 40 bytes left
        let hits = scan_and_parse_objvm_containers(&blob, 0x5000_0000);
        assert!(hits.is_empty());
    }

    #[test]
    fn test_save_mmap_dumps_returns_zero_when_empty() {
        let empty = EmuIntrospection {
            onload_ret: None,
            registered_natives: Vec::new(),
            mmap_regions: Vec::new(),
            mmap_dumps: Vec::new(),
            objvm_containers: Vec::new(),
            threads_spawned: Vec::new(),
            thread_details: Vec::new(),
            syscalls: Vec::new(),
            vfs_log: Vec::new(),
            jni_log: Vec::new(),
            props_queried: Vec::new(),
            dlopen_log: Vec::new(),
            dlsym_log: Vec::new(),
            android_logs: Vec::new(),
            unhandled_imports: BTreeSet::new(),
            init_errors: 0,
            onload_err: None,
            watch_hits: Vec::new(),
            unpacked_elf: None,
            unpacked_changed_bytes: 0,
            init_decrypted_strings: BTreeMap::new(),
            init_string_ptrs: BTreeMap::new(),
        };
        let n = save_mmap_dumps(&empty, Path::new("."), "unit").unwrap();
        assert_eq!(n, 0);
    }
}
