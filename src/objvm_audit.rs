//! End-to-end pure-Rust deep semantic auditor for `ObjVM` (`8.0.46.39829+`),
//! host `__ff_<id>` `vm_ctx` (`ctx[47]`) bridges, inner `ObjVM` second-layer
//! rolling-XOR (`0x88 / +4`) string pools, cross-VM cloud strategy switches
//! (`__ff_163` / `__ff_164`), raw Linux syscall kill-chains (`__ff_63` `munmap(connect)`),
//! and `cloud_feature.xml` (`cpfc.zip` v2 / `cpfc3.zip` v3) `<element type=1..10>`
//! rule-to-pseudo-C translation with `key="B"` anti-analysis decoy filtering.
//!
//! Zero external crates, zero runtime IDA/Python dependency, zero `.unwrap()`/`.expect()`/`panic!()`.

use crate::arm64::decode_b_bl_target;
use crate::cli::{atomic_write_bytes, ensure_dir_writable, write_out_checked};
use crate::devirt::find_plt_targets;
use crate::elf::{r_u32, Elf64};
use crate::objvm::{
    extract_embedded_zips, locate_objvm_sbox, unpack_and_rebuild_objvm_static, HostFfPrototype,
    HostFfTable, ObjVmStaticReport,
};
use crate::qimei::arm64_syscall_name;
use crate::strings::{find_all_decryptors, scan_and_decrypt_all};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAGIC_CLOUD_XML_A: u32 = 0x2023_0609;
const MAGIC_CLOUD_XML_B: u32 = 0x2023_0729;

/// Single decrypted entry from an `ObjVM` module's internal second-layer rolling-XOR string pool.
#[derive(Debug, Clone)]
pub struct InnerXorString {
    pub ea: u64,
    pub pool_offset: u32,
    pub len: usize,
    pub text: String,
}

/// Callsite inside a rebuilt `ObjVM` ELF passing an offset into the inner rolling-XOR decryptor.
#[derive(Debug, Clone)]
pub struct InnerXorCallsite {
    pub call_va: u64,
    pub func_va: u64,
    pub func_name: String,
    pub pool_offset: u32,
    pub text: String,
}

/// Full extraction result for a rebuilt `ObjVM` ELF's inner rolling-XOR string pool.
#[derive(Debug, Clone, Default)]
pub struct InnerXorPoolReport {
    pub pool_base_va: Option<u64>,
    pub decryptor_fn_va: Option<u64>,
    pub strings: Vec<InnerXorString>,
    pub callsites: Vec<InnerXorCallsite>,
}

/// Static record of a `__ff_163` (write) or `__ff_164` (read) cross-VM cloud strategy switch access.
#[derive(Debug, Clone)]
pub struct StrategySwitchAccess {
    pub module_name: String,
    pub call_va: u64,
    pub func_va: u64,
    pub func_name: String,
    pub is_write: bool,
    pub key_id: u64,
    pub val_or_default: Option<u64>,
    pub semantic_note: String,
}

/// Static record of a `__ff_63` direct Linux syscall dispatched from inside `ObjVM`.
#[derive(Debug, Clone)]
pub struct ObjVmRawSyscall {
    pub module_name: String,
    pub call_va: u64,
    pub func_va: u64,
    pub func_name: String,
    pub sysno: Option<u32>,
    pub sys_name: &'static str,
    pub target_symbol_hint: Option<String>,
    pub arg2_imm: Option<u64>,
    pub note: String,
}

/// Built-in `ObjVM` security scanner or watchdog task identified inside a rebuilt module.
#[derive(Debug, Clone)]
pub struct ObjVmScannerFinding {
    pub module_name: String,
    pub scanner_name: String,
    pub category: &'static str,
    pub matched_funcs: Vec<(u64, String)>,
    pub indicators: Vec<String>,
    pub summary: String,
}

/// Hardcoded `package_name -> ACE GameID` mapping recovered from `vm_main` self-bootstrapper.
#[derive(Debug, Clone)]
pub struct GameIdMapping {
    pub pool_offset: u32,
    pub package_name: String,
    pub game_id: u64,
    pub func_va: u64,
}

/// Per-module behavioral audit result for a rebuilt `ObjVM` ELF.
#[derive(Debug, Clone)]
pub struct RebuiltModuleAudit {
    pub module_name: String,
    pub rebuilt_so_name: String,
    pub total_funcs: usize,
    pub inner_pool: InnerXorPoolReport,
    pub strategy_accesses: Vec<StrategySwitchAccess>,
    pub raw_syscalls: Vec<ObjVmRawSyscall>,
    pub resolved_symbols: Vec<(u64, String, String)>, // (call_va, func_name, symbol)
    pub scanners: Vec<ObjVmScannerFinding>,
    pub game_id_mappings: Vec<GameIdMapping>,
    pub magic_constants: Vec<(u64, String, u64, &'static str)>,
}

/// Single `<element type=1..10 key="..." value="..."/>` rule inside `cloud_feature.xml`.
#[derive(Debug, Clone)]
pub struct CloudRuleElement {
    pub elem_type: u32,
    pub type_name: &'static str,
    pub host_handler_role: &'static str,
    pub key: String,
    pub value: String,
    pub is_decoy_key_b: bool,
    pub pseudo_c_expr: String,
}

/// `<feature type="match_all|match_any|match_part" percent=N>` group inside `<dev>`.
#[derive(Debug, Clone)]
pub struct CloudRuleFeature {
    pub match_mode: String,
    pub percent: Option<u32>,
    pub total_elements: usize,
    pub active_elements: usize,
    pub decoy_key_b_elements: usize,
    pub min_hits_required: usize,
    pub element_types_used: Vec<u32>,
    pub elements: Vec<CloudRuleElement>,
}

/// `<dev name="..." type=1>` target cloud-phone vendor entry in `cloud_feature.xml`.
#[derive(Debug, Clone)]
pub struct CloudRuleVendor {
    pub name: String,
    pub dev_type: u32,
    pub features: Vec<CloudRuleFeature>,
}

/// Parsed and pseudo-C translated `cloud_feature.xml` bundle (`cpfc.zip` v2 or `cpfc3.zip` v3).
#[derive(Debug, Clone)]
pub struct CloudFeatureBundle {
    pub bundle_label: String,
    pub engine_generation: &'static str,
    pub raw_xml_size: usize,
    pub total_vendors: usize,
    pub total_elements: usize,
    pub active_elements: usize,
    pub decoy_key_b_elements: usize,
    pub type_distribution: BTreeMap<u32, usize>,
    pub vendors: Vec<CloudRuleVendor>,
}

/// Host complementary anti-root / cloud-phone / integrity probe located in `libtersafe.so`.
#[derive(Debug, Clone)]
pub struct HostComplementaryProbe {
    pub probe_tag: &'static str,
    pub func_va: u64,
    pub matched_strings: Vec<String>,
    pub mechanics: &'static str,
}

/// Master end-to-end `ObjVM` + `__ff_<id>` + `cloud_feature.xml` audit report.
#[derive(Debug, Clone)]
pub struct ObjVmDeepAuditReport {
    pub host_file_name: String,
    pub is_tprt_host: bool,
    pub static_unpack: ObjVmStaticReport,
    pub enriched_ff_prototypes: BTreeMap<u32, HostFfPrototype>,
    pub module_audits: Vec<RebuiltModuleAudit>,
    pub cloud_bundles: Vec<CloudFeatureBundle>,
    pub host_probes: Vec<HostComplementaryProbe>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostFlavor {
    Tersafe,
    Tprt,
}

pub fn detect_host_flavor(elf: &Elf64) -> HostFlavor {
    for sym in &elf.symbols {
        if sym.name.contains("tprt") || sym.name == "g_tprt_pfn_array" {
            return HostFlavor::Tprt;
        }
        if sym.name == "g_AllTssExportFunc" || sym.name.contains("tersafe") {
            return HostFlavor::Tersafe;
        }
    }
    HostFlavor::Tersafe
}

/// Authoritative IDA 9.5 + Hex-Rays verified `__ff_<id>` catalog for `libtersafe.so` (`8.0.46.x`).
pub fn verified_tersafe_ff_signature(ff_id: u32) -> Option<(&'static str, usize, &'static str)> {
    match ff_id {
        0 => Some(("vm_get_engine_version", 0, "const char *__cdecl(void)")),
        1 => Some(("maps_iter_open", 0, "void *__cdecl(void)")),
        2 => Some(("maps_iter_next", 1, "void *__cdecl(void *iter)")),
        3 => Some(("maps_iter_close", 1, "void __cdecl(void *iter)")),
        4 => Some(("vm_lock_or_tls", 1, "int64_t __cdecl(int64_t key)")),
        5 => Some(("vm_tls_get_ptr", 1, "void *__cdecl(void *key)")),
        7 => Some(("vm_kv_helper", 2, "int64_t __cdecl(void *a0, void *a1)")),
        11 => Some(("vm64_log_print", 2, "int64_t __cdecl(const char *fmt, ...)")),
        12 => Some(("guest_to_host_ptr", 1, "void *__cdecl(const void *guest_ptr)")),
        13 => Some(("host_to_guest_ptr", 1, "void *__cdecl(const void *host_ptr)")),
        14 => Some(("is_vm_debug_log_enabled", 0, "int __cdecl(void)")),
        16 => Some(("get_session_seq", 0, "uint32_t __cdecl(void)")),
        17 => Some(("get_files_dir", 0, "const char *__cdecl(void)")),
        18 => Some((
            "tss_kv_get_str",
            3,
            "const char *__cdecl(const char *key, char *out_buf, uint64_t cap)",
        )),
        19 => Some((
            "tss_kv_set_str",
            2,
            "int64_t __cdecl(const char *key, const char *val)",
        )),
        21 => Some(("tss_str_op1", 1, "int64_t __cdecl(void *arg)")),
        22 => Some(("tss_str_op2", 1, "int64_t __cdecl(void *arg)")),
        28 => Some(("vm_malloc", 1, "void *__cdecl(uint64_t size)")),
        29 => Some(("vm_calloc", 2, "void *__cdecl(uint64_t nmemb, uint64_t size)")),
        30 => Some(("vm_free", 1, "void __cdecl(void *guest_ptr)")),
        31 => Some(("strlen", 1, "uint64_t __cdecl(const char *s)")),
        32 => Some((
            "strncpy_safe",
            3,
            "char *__cdecl(char *dst, const char *src, uint64_t cap)",
        )),
        33 => Some(("strcmp", 2, "int __cdecl(const char *s1, const char *s2)")),
        34 => Some((
            "strncmp",
            3,
            "int __cdecl(const char *s1, const char *s2, uint64_t n)",
        )),
        35 => Some((
            "snprintf",
            4,
            "int __cdecl(char *buf, uint64_t cap, const char *fmt, ...)",
        )),
        36 => Some((
            "fopen",
            2,
            "void *__cdecl(const char *path, const char *mode)",
        )),
        37 => Some((
            "fread",
            4,
            "uint64_t __cdecl(void *ptr, uint64_t sz, uint64_t n, void *fp)",
        )),
        38 => Some((
            "fwrite",
            4,
            "uint64_t __cdecl(const void *ptr, uint64_t sz, uint64_t n, void *fp)",
        )),
        41 => Some(("fclose", 1, "int __cdecl(void *fp)")),
        42 => Some(("getpid", 0, "int __cdecl(void)")),
        43 => Some(("vm_sleep_sec", 1, "int64_t __cdecl(uint32_t seconds)")),
        46 => Some(("vm_memset", 3, "void *__cdecl(void *dst, int c, uint64_t n)")),
        47 => Some((
            "vm_memcpy",
            3,
            "void *__cdecl(void *dst, const void *src, uint64_t n)",
        )),
        48 => Some((
            "vm_memcmp",
            3,
            "int __cdecl(const void *s1, const void *s2, uint64_t n)",
        )),
        49 => Some((
            "stat_file",
            2,
            "int __cdecl(const char *path, void *stat_buf)",
        )),
        50 => Some(("time", 1, "int64_t __cdecl(int64_t *tloc)")),
        53 => Some((
            "calc_crc32_or_hash",
            2,
            "uint32_t __cdecl(const void *data, uint64_t len)",
        )),
        63 => Some((
            "raw_linux_syscall",
            7,
            "int64_t __cdecl(uint32_t sysno, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6)",
        )),
        64 => Some((
            "invoke_host_fn16",
            8,
            "int64_t __cdecl(void *fn_ptr, int64_t a1, int64_t a2, int64_t a3, ...)",
        )),
        65 => Some((
            "resolve_symbol_addr",
            1,
            "uint64_t __cdecl(const char *sym_name)",
        )),
        66 => Some((
            "build_sdk_data_path",
            3,
            "char *__cdecl(const char *rel_name, char *out_buf, uint64_t cap)",
        )),
        67 => Some((
            "mprotect_wrap",
            3,
            "int __cdecl(void *addr, uint64_t len, int prot)",
        )),
        70 => Some((
            "dlopen",
            2,
            "void *__cdecl(const char *filename, int flags)",
        )),
        74 => Some((
            "send_tlv_report_pkt",
            1,
            "int64_t __cdecl(const void *tlv_pkt)",
        )),
        75 => Some(("opendir", 1, "void *__cdecl(const char *dirpath)")),
        76 => Some(("closedir", 1, "int __cdecl(void *dirp)")),
        77 => Some(("readdir", 1, "void *__cdecl(void *dirp)")),
        82 => Some((
            "tss_is_module_enabled",
            3,
            "int __cdecl(const char *mod_name, int default_val, int flags)",
        )),
        97 => Some(("is_internal_test_mode", 0, "int __cdecl(void)")),
        98 => Some(("get_host_game_id", 0, "uint32_t __cdecl(void)")),
        106 => Some(("srand", 1, "void __cdecl(uint32_t seed)")),
        107 => Some(("rand", 0, "int __cdecl(void)")),
        111 => Some((
            "check_mem_perm",
            3,
            "int __cdecl(const void *addr, uint64_t len, int check_readable)",
        )),
        113 => Some((
            "sha256_file_hex",
            6,
            "int __cdecl(const char *path, char *out_hex, uint64_t cap, uint32_t slice_magic, uint64_t off, uint64_t len)",
        )),
        117 => Some(("get_java_vm", 0, "void *__cdecl(void)")),
        118 => Some((
            "jni_get_env",
            2,
            "int __cdecl(void *jvm, void **out_jni_env)",
        )),
        119 => Some((
            "jni_attach_current_thread",
            2,
            "int __cdecl(void *jvm, void **out_jni_env)",
        )),
        121 => Some((
            "resolve_jni_vtable_fn",
            2,
            "void *__cdecl(void *jni_env, const char *jni_fn_name)",
        )),
        123 => Some(("set_ob_crash_flag", 0, "int64_t __cdecl(void)")),
        124 => Some(("unlink_file", 1, "int __cdecl(const char *path)")),
        126 => Some(("gettimeofday", 2, "int __cdecl(void *tv, void *tz)")),
        133 => Some((
            "query_sdk_switch_or_ver",
            1,
            "int64_t __cdecl(const char *key)",
        )),
        134 => Some((
            "query_env_info_str",
            3,
            "int __cdecl(const char *key, char *out_buf, uint64_t cap)",
        )),
        146 => Some(("zip_or_dir_open", 1, "void *__cdecl(const char *path)")),
        147 => Some(("zip_or_dir_next", 1, "const char *__cdecl(void *handle)")),
        148 => Some(("zip_or_dir_close", 1, "void __cdecl(void *handle)")),
        158 => Some((
            "strncat_safe",
            3,
            "char *__cdecl(char *dst, const char *src, uint64_t cap)",
        )),
        162 => Some(("atoi", 1, "int __cdecl(const char *nptr)")),
        163 => Some((
            "set_strategy_int",
            2,
            "int64_t __cdecl(uint32_t key_id, int64_t val)",
        )),
        164 => Some((
            "get_strategy_int",
            2,
            "int64_t __cdecl(uint32_t key_id, int64_t default_val)",
        )),
        199 => Some(("vm_thread_guard", 1, "int64_t __cdecl(int mode)")),
        205 => Some(("getpagesize", 0, "int __cdecl(void)")),
        219 => Some((
            "dispatch_crypto_or_rela",
            4,
            "int64_t __cdecl(const char *op_name, void *a1, void *a2, void *a3)",
        )),
        228 => Some(("vm_finalize_action", 1, "int64_t __cdecl(int64_t status)")),
        235 => Some(("is_sdk_init_done", 0, "int __cdecl(void)")),
        236 => Some(("vm_yield_checkpoint", 0, "int64_t __cdecl(void)")),
        241 => Some(("gettid", 0, "uint32_t __cdecl(void)")),
        246 => Some(("register_vm_global", 1, "int64_t __cdecl(void *ptr)")),
        268 => Some(("mmap_anon_page", 1, "void *__cdecl(uint64_t size)")),
        269 => Some(("munmap_anon_page", 1, "int __cdecl(void *addr)")),
        275 => Some(("should_skip_vm1", 0, "int __cdecl(void)")),
        276 => Some(("should_skip_vm2", 0, "int __cdecl(void)")),
        293 => Some((
            "str_starts_with",
            2,
            "int __cdecl(const char *s, const char *prefix)",
        )),
        294 => Some((
            "strstr_contains",
            2,
            "int __cdecl(const char *haystack, const char *needle)",
        )),
        297 => Some(("vm_pre_loop_hook", 0, "int64_t __cdecl(void)")),
        298 => Some(("vm_tick_hook", 0, "int64_t __cdecl(void)")),
        _ => None,
    }
}

/// Authoritative IDA 9.5 verified `__ff_<id>` catalog for `libtprt.so` (`timeout_looper` / `vm_hb` / `vm_main`).
pub fn verified_tprt_ff_signature(ff_id: u32) -> Option<(&'static str, usize, &'static str)> {
    match ff_id {
        0 => Some(("vm_get_engine_version", 0, "const char *__cdecl(void)")),
        4 => Some(("vm_mutex_or_tls_sync", 0, "int64_t __cdecl(void)")),
        5 => Some(("vm_malloc", 1, "void *__cdecl(uint64_t size)")),
        7 => Some(("vm_free", 1, "void __cdecl(void *guest_ptr)")),
        11 => Some(("vm64_log_print", 2, "int64_t __cdecl(const char *fmt, ...)")),
        12 => Some((
            "guest_to_host_ptr",
            1,
            "void *__cdecl(const void *guest_ptr)",
        )),
        13 => Some((
            "host_to_guest_ptr",
            1,
            "void *__cdecl(const void *host_ptr)",
        )),
        17 => Some(("vm_sleep_sec", 1, "int64_t __cdecl(uint32_t seconds)")),
        18 => Some((
            "tprt_kv_set_str",
            2,
            "int64_t __cdecl(const char *key, const char *val)",
        )),
        19 => Some((
            "tprt_kv_get_str",
            3,
            "const char *__cdecl(const char *key, char *out_buf, uint64_t cap)",
        )),
        21 => Some((
            "snprintf",
            4,
            "int __cdecl(char *buf, uint64_t cap, const char *fmt, ...)",
        )),
        22 => Some(("tprt_trigger_action", 1, "int64_t __cdecl(int64_t arg)")),
        71 => Some(("atoi", 1, "int __cdecl(const char *nptr)")),
        86 => Some(("time", 1, "int64_t __cdecl(int64_t *tloc)")),
        134 => Some(("vm_yield_checkpoint", 0, "int64_t __cdecl(void)")),
        135 => Some(("mmap_anon_page", 1, "void *__cdecl(uint64_t size)")),
        136 => Some(("munmap_anon_page", 1, "int __cdecl(void *addr)")),
        191 => Some(("atol_timestamp", 1, "int64_t __cdecl(const char *s)")),
        192 => Some((
            "tprt_report_alert",
            2,
            "int64_t __cdecl(const char *key, const char *detail)",
        )),
        _ => None,
    }
}

/// Deeply inspect host `__ff_<id>` bridge functions by combining:
/// 1. Verified `libtersafe.so` / `libtprt.so` signature catalogs;
/// 2. Static detection of `vm_ctx` slot reader helpers (`LDR [X0, #0x178]` `ctx[47]` & `LDR [X0, #0x100]` overflow stack)
///    and tracking `MOV W1, #slot_idx` before `BL vm_get_*_arg` inside each `__ff_<id>` body;
/// 3. Callee PLT symbol resolution and host ACE decrypted string correlation.
pub fn enrich_host_ff_prototypes(
    host_elf: &Elf64,
    tables: &[HostFfTable],
    base_protos: &BTreeMap<u32, HostFfPrototype>,
) -> BTreeMap<u32, HostFfPrototype> {
    let total_bindings: usize = tables.iter().map(|t| t.entries.len()).sum();
    let has_host_markers = host_elf.symbols.iter().any(|s| {
        s.name == "g_AllTssExportFunc"
            || s.name == "g_tprt_pfn_array"
            || s.name.contains("tersafe")
            || s.name.contains("tprt")
    });
    if total_bindings < 4 && !has_host_markers {
        return base_protos.clone();
    }
    let flavor = detect_host_flavor(host_elf);
    let plt_map = find_plt_targets(host_elf);

    // Collect decrypted ACE strings keyed by function start VA (if ACE string pool exists)
    let mut fn_ace_strings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let (pool_opt, decs) = find_all_decryptors(host_elf);
    if let Some(pb) = pool_opt {
        let (refs, _) = scan_and_decrypt_all(host_elf, pb, &decs);
        for r in refs {
            if r.checksum_ok && !r.text.is_empty() {
                if let Some(f) = host_elf.find_func_by_va(r.call_va) {
                    let list = fn_ace_strings.entry(f.start).or_default();
                    if list.len() < 8 && !list.contains(&r.text) {
                        list.push(r.text);
                    }
                }
            }
        }
    }

    // Statically locate `vm_get_int_arg` / `vm_get_ptr_arg` helpers in host `.text`:
    // Small functions (<= 96 bytes) containing `CMP W1, #7` (`0x71001C3F`) or `LDR Xn, [X0, #0x178]` (`0xF940BC00` mask)
    let mut int_arg_helpers = BTreeSet::new();
    let mut ptr_arg_helpers = BTreeSet::new();
    for f in &host_elf.fdes {
        if f.size == 0 || f.size > 112 {
            continue;
        }
        let Some(foff) = host_elf.va_to_offset(f.start) else {
            continue;
        };
        let end = foff
            .saturating_add(f.size as usize)
            .min(host_elf.data.len());
        let mut has_cmp7 = false;
        let mut has_ctx47 = false;
        let mut pos = foff;
        while pos + 4 <= end {
            let w = r_u32(&host_elf.data, pos);
            if w == 0x7100_1C3F {
                has_cmp7 = true;
            }
            // LDR Xd, [X0, #0x178] -> imm12 = 0x178 / 8 = 47 = 0x2F -> (0x2F << 10) = 0xBC00 -> 0xF940BC00 | rd
            if (w & 0xFFFF_FFE0) == 0xF940_BC00 {
                has_ctx47 = true;
            }
            pos += 4;
        }
        if has_cmp7 && has_ctx47 {
            ptr_arg_helpers.insert(f.start);
        } else if has_cmp7 {
            int_arg_helpers.insert(f.start);
        }
    }

    let mut enriched = base_protos.clone();
    for t in tables {
        for &(ff_id, fva) in &t.entries {
            // 1. Authoritative verified catalog check
            let cat_hit = match flavor {
                HostFlavor::Tersafe => verified_tersafe_ff_signature(ff_id),
                HostFlavor::Tprt => verified_tprt_ff_signature(ff_id),
            };
            if let Some((sem_name, arity, c_sig)) = cat_hit {
                enriched.insert(
                    ff_id,
                    HostFfPrototype {
                        ff_id,
                        host_va: fva,
                        semantic_alias: format!("__ff_{}_{}", ff_id, sem_name),
                        c_signature: c_sig.to_string(),
                        inferred_arity: arity,
                        source: "HEXRAYS_VERIFIED_ABI",
                    },
                );
                continue;
            }

            // 2. Static body scan of `fva` for `vm_ctx` slot reads, PLT callees & ACE strings
            let f_size = host_elf
                .find_func_by_va(fva)
                .map(|f| f.size as usize)
                .unwrap_or(256)
                .min(2048);
            let mut slot_types: BTreeMap<u32, &'static str> = BTreeMap::new();
            let mut plt_callees: Vec<String> = Vec::new();
            let mut last_w1_imm: Option<u32> = None;

            if let Some(foff) = host_elf.va_to_offset(fva) {
                let end = foff.saturating_add(f_size).min(host_elf.data.len());
                let mut pos = foff;
                while pos + 4 <= end {
                    let cva = fva + (pos - foff) as u64;
                    let w = r_u32(&host_elf.data, pos);
                    // MOV W1, WZR (`0x2A1F03E1`) or MOVZ W1, #imm16 (`0x52800001` mask)
                    if w == 0x2A1F_03E1 || w == 0xAA1F_03E1 {
                        last_w1_imm = Some(0);
                    } else if (w & 0xFFE0_001F) == 0x5280_0001 {
                        last_w1_imm = Some((w >> 5) & 0xFFFF);
                    } else if let Some((_, tgt)) = decode_b_bl_target(cva, w) {
                        if ptr_arg_helpers.contains(&tgt) {
                            if let Some(idx) = last_w1_imm.filter(|&x| x < 16) {
                                slot_types.insert(idx, "void *");
                            }
                        } else if int_arg_helpers.contains(&tgt) {
                            if let Some(idx) = last_w1_imm.filter(|&x| x < 16) {
                                slot_types.entry(idx).or_insert("int64_t");
                            }
                        } else if let Some(pnm) = plt_map.get(&tgt) {
                            let clean = pnm.split('@').next().unwrap_or(pnm).to_string();
                            if !plt_callees.contains(&clean) {
                                plt_callees.push(clean);
                            }
                        }
                        last_w1_imm = None;
                    }
                    if w == 0xD65F_03C0 && pos > foff + 8 && f_size == 256 {
                        break;
                    }
                    pos += 4;
                }
            }

            let ace_strs = host_elf
                .find_func_by_va(fva)
                .and_then(|f| fn_ace_strings.get(&f.start))
                .cloned()
                .unwrap_or_default();

            let mut hint: Option<String> = None;
            if let Some(s0) = ace_strs.first() {
                let slug: String = s0
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .take(20)
                    .collect();
                if slug.len() >= 3 {
                    hint = Some(format!("ace_{}", slug));
                }
            }
            if hint.is_none() {
                if let Some(p) = plt_callees.iter().find(|x| {
                    !matches!(
                        x.as_str(),
                        "__stack_chk_fail" | "memset" | "memcpy" | "free" | "malloc" | "__errno"
                    )
                }) {
                    let clean: String = p
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .take(24)
                        .collect();
                    hint = Some(format!("wrap_{}", clean));
                }
            }

            if !slot_types.is_empty() || hint.is_some() {
                let max_slot = slot_types.keys().next_back().map(|&k| k as usize + 1);
                let arity = max_slot
                    .unwrap_or_else(|| enriched.get(&ff_id).map(|p| p.inferred_arity).unwrap_or(1));
                let params = if arity == 0 {
                    "void".to_string()
                } else {
                    (0..arity)
                        .map(|i| {
                            let ty = slot_types.get(&(i as u32)).copied().unwrap_or("int64_t");
                            format!("{} a{}", ty, i)
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let alias = match hint {
                    Some(h) => format!("__ff_{}_{}", ff_id, h),
                    None => format!("__ff_{}_vmctx_{:06x}", ff_id, fva),
                };
                enriched.insert(
                    ff_id,
                    HostFfPrototype {
                        ff_id,
                        host_va: fva,
                        semantic_alias: alias,
                        c_signature: format!("int64_t __cdecl({})", params),
                        inferred_arity: arity,
                        source: "VMCTX_SLOT_DATAFLOW",
                    },
                );
            }
        }
    }
    enriched
}

/// Try decrypting a single inner `ObjVM` second-layer rolling-XOR string entry at `buf[off..]`.
///
/// Cipher (`vm_main_fn_003670` / `timeout_looper_fn_001b08` / `vm_hb_fn_0016f8`):
/// - `seed = buf[off]` (`seed != 0 && seed != 7`, where `7` is the runtime decrypted cache tag)
/// - `len = (buf[off + 1] ^ seed) as usize` (`1..=512`)
/// - `expected_chk = buf[off + 2] ^ seed`
/// - `k_0 = seed; plain[j] = buf[off + 3 + j] ^ k_j; k_{j+1} = (((j + k_j) & 0xFF) ^ 0x88).wrapping_add(4)`
/// - Integrity guard: `(!xor_reduce(0xFF, plain)) == expected_chk` and valid printable UTF-8.
pub fn try_decrypt_inner_objvm_entry(buf: &[u8], off: usize) -> Option<(usize, String)> {
    if off.saturating_add(4) > buf.len() {
        return None;
    }
    let seed = buf[off];
    if seed == 0 || seed == 7 {
        return None;
    }
    let len = (buf[off + 1] ^ seed) as usize;
    if len == 0 || len > 512 || off.saturating_add(3).saturating_add(len) > buf.len() {
        return None;
    }
    let expected_chk = buf[off + 2] ^ seed;
    let mut out = Vec::with_capacity(len);
    let mut k = seed;
    let mut acc = 0xFFu8;
    for j in 0..len {
        let ch = buf[off + 3 + j] ^ k;
        if ch == 0 {
            return None;
        }
        out.push(ch);
        acc ^= ch;
        let jk = ((j as u8).wrapping_add(k)) ^ 0x88;
        k = jk.wrapping_add(4);
    }
    if (!acc) != expected_chk {
        return None;
    }
    let s = std::str::from_utf8(&out).ok()?;
    let printable = s
        .chars()
        .all(|c| (' '..='\x7e').contains(&c) || matches!(c, '\t' | '\r' | '\n'));
    if !printable {
        return None;
    }
    Some((len, s.to_string()))
}

/// Scan a rebuilt `ObjVM` ELF for its inner second-layer rolling-XOR string pool, infer `pool_base`,
/// locate the inner decryptor function, and resolve all `MOV W0, #offset -> BL decryptor` callsites.
pub fn scan_inner_objvm_xor_pool(rebuilt_elf: &Elf64) -> InnerXorPoolReport {
    let mut raw_hits: Vec<(u64, usize, String)> = Vec::new();

    // Scan `.text` (where rebuilt ObjVM embeds `hid == 0` `.rodata` pools) and `.rodata`/`.data`
    let mut scanned_ranges: Vec<(u64, usize, usize)> = Vec::new();
    for sec in &rebuilt_elf.sections {
        if sec.sh_type != 8
            && sec.sh_size >= 8
            && matches!(
                sec.name.as_str(),
                ".text" | ".rodata" | ".data" | ".shellcode"
            )
        {
            let st = sec.sh_offset as usize;
            let en = st.saturating_add(sec.sh_size as usize);
            if en <= rebuilt_elf.data.len() {
                scanned_ranges.push((sec.sh_addr, st, en));
            }
        }
    }

    for (base_va, st, en) in &scanned_ranges {
        let slice = &rebuilt_elf.data[*st..*en];
        let mut off = 0usize;
        while off + 4 <= slice.len() {
            if let Some((len, s)) = try_decrypt_inner_objvm_entry(slice, off) {
                let ea = base_va + (off as u64);
                raw_hits.push((ea, len, s));
                off += 3 + len;
            } else {
                off += 1;
            }
        }
    }

    if raw_hits.is_empty() {
        return InnerXorPoolReport::default();
    }

    // Filter out isolated 1-2 char random checksum collisions if a dense pool cluster exists
    let mut dense_cluster_start: Option<usize> = None;
    if raw_hits.len() >= 6 {
        for i in 0..raw_hits.len().saturating_sub(5) {
            if raw_hits[i + 5].0.saturating_sub(raw_hits[i].0) < 512 {
                dense_cluster_start = Some(i);
                break;
            }
        }
    }

    let pool_base_va = dense_cluster_start.map(|idx| raw_hits[idx].0);
    let mut strings = Vec::new();
    let mut offset_to_text: BTreeMap<u32, String> = BTreeMap::new();

    if let Some(pbase) = pool_base_va {
        // Also check if `pbase` is slightly preceded (within 16 bytes) by an alignment boundary or 0-offset entry
        for (ea, len, text) in &raw_hits {
            if *ea >= pbase && ea.saturating_sub(pbase) <= 0x20000 {
                if *len <= 2 && ea.saturating_sub(pbase) > 0x4000 {
                    continue;
                }
                let poff = (*ea - pbase) as u32;
                offset_to_text.insert(poff, text.clone());
                strings.push(InnerXorString {
                    ea: *ea,
                    pool_offset: poff,
                    len: *len,
                    text: text.clone(),
                });
            }
        }
    } else {
        for (ea, len, text) in raw_hits {
            if len >= 3 {
                strings.push(InnerXorString {
                    ea,
                    pool_offset: 0,
                    len,
                    text,
                });
            }
        }
    }

    // Build sorted internal function lookup table from `.symtab` / `.dynsym`
    let fn_table = build_sorted_func_table(rebuilt_elf);

    // Scan `.text` for `MOVZ W0, #imm` (or `MOV W0, WZR`) followed within 1..4 instructions by `BL target`
    // where `imm` matches known `offset_to_text` keys! This deterministically identifies both `decryptor_fn_va`
    // and any alternate pool_base adjustment (e.g. `timeout_looper` where `pool_base` is `first_ea - 7`!).
    let mut candidate_calls: Vec<(u64, u64, u32)> = Vec::new(); // (call_va, target_fn_va, w0_imm)
    if let Some(tsec) = rebuilt_elf.section(".text") {
        let st = tsec.sh_offset as usize;
        let en = st
            .saturating_add(tsec.sh_size as usize)
            .min(rebuilt_elf.data.len());
        let mut last_w0: Option<(usize, u32)> = None;
        let mut pos = st;
        let mut step = 0usize;
        while pos + 4 <= en {
            let va = tsec.sh_addr + (pos - st) as u64;
            let w = r_u32(&rebuilt_elf.data, pos);
            if w == 0x2A1F_03E0 || w == 0xAA1F_03E0 {
                last_w0 = Some((step, 0));
            } else if (w & 0xFFE0_001F) == 0x5280_0000 {
                last_w0 = Some((step, (w >> 5) & 0xFFFF));
            } else if (w & 0xFFE0_001F) == 0x72A0_0000 {
                if let Some((prev_s, cur)) = last_w0 {
                    if step.saturating_sub(prev_s) <= 2 {
                        last_w0 = Some((step, cur | (((w >> 5) & 0xFFFF) << 16)));
                    }
                }
            } else if (w & 0xFC00_0000) == 0x9400_0000 {
                if let Some((_, tgt)) = decode_b_bl_target(va, w) {
                    if let Some((prev_s, imm)) = last_w0 {
                        if step.saturating_sub(prev_s) <= 5 {
                            candidate_calls.push((va, tgt, imm));
                        }
                    }
                }
                last_w0 = None;
            }
            pos += 4;
            step += 1;
        }
    }

    // Score each `BL target` to find the exact decryptor function AND exact `base_delta`
    // (In `dfm/vm_main`, first entry is at offset 0 so `base_delta = 0`; in `timeout_looper`,
    // `qword_12030 = 0x12030` while first entry `'foo_v'` is at `0x12037`, so `base_delta = 7`!)
    let mut best_target: Option<(u64, u32, usize)> = None; // (fn_va, base_delta, hit_count)
    if let Some(first_ea) = pool_base_va {
        let mut by_tgt: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for &(_, tgt, imm) in &candidate_calls {
            by_tgt.entry(tgt).or_default().push(imm);
        }
        let ea_set: BTreeSet<u64> = strings.iter().map(|s| s.ea).collect();
        for (tgt, imms) in by_tgt {
            if imms.len() < 2 {
                continue;
            }
            for delta in 0..=64u32 {
                let base_cand = first_ea.saturating_sub(delta as u64);
                let hits = imms
                    .iter()
                    .filter(|&&imm| ea_set.contains(&(base_cand + imm as u64)))
                    .count();
                if hits >= 2 && best_target.is_none_or(|(_, _, bh)| hits > bh) {
                    best_target = Some((tgt, delta, hits));
                }
            }
        }
    }

    let mut decryptor_fn_va = None;
    let mut callsites = Vec::new();
    let mut final_pool_base = pool_base_va;

    if let Some((dec_va, delta, _)) = best_target {
        decryptor_fn_va = Some(dec_va);
        if let Some(fb) = pool_base_va {
            let exact_base = fb.saturating_sub(delta as u64);
            final_pool_base = Some(exact_base);
            offset_to_text.clear();
            for s in &mut strings {
                s.pool_offset = (s.ea - exact_base) as u32;
                offset_to_text.insert(s.pool_offset, s.text.clone());
            }
        }
        for &(cva, tgt, imm) in &candidate_calls {
            if tgt == dec_va {
                if let Some(txt) = offset_to_text.get(&imm) {
                    let (fva, fname) = lookup_containing_func(&fn_table, cva);
                    callsites.push(InnerXorCallsite {
                        call_va: cva,
                        func_va: fva,
                        func_name: fname,
                        pool_offset: imm,
                        text: txt.clone(),
                    });
                }
            }
        }
    }

    InnerXorPoolReport {
        pool_base_va: final_pool_base,
        decryptor_fn_va,
        strings,
        callsites,
    }
}

fn build_sorted_func_table(elf: &Elf64) -> Vec<(u64, u64, String)> {
    let mut fns: Vec<(u64, u64, String)> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type == 2)
        .map(|s| (s.value, s.size.max(4), s.name.clone()))
        .collect();
    fns.sort_by_key(|x| x.0);
    fns.dedup_by_key(|x| x.0);
    fns
}

fn lookup_containing_func(fn_table: &[(u64, u64, String)], va: u64) -> (u64, String) {
    match fn_table.binary_search_by_key(&va, |x| x.0) {
        Ok(idx) => (fn_table[idx].0, fn_table[idx].2.clone()),
        Err(0) => (0, "unknown".into()),
        Err(idx) => {
            let (fva, fsz, ref fnm) = fn_table[idx - 1];
            if va < fva.saturating_add(fsz.max(0x2000)) {
                (fva, fnm.clone())
            } else {
                (0, "unknown".into())
            }
        }
    }
}

fn describe_strategy_id(key_id: u64, is_write: bool, val: Option<u64>) -> String {
    match key_id {
        2025091501 => {
            if is_write {
                format!("主 VM 控制 vm_x_task 死刑总开关 (写入 {:?})", val)
            } else {
                "vm_x_task 轮询主死刑总开关 (非0则激活守护与断网死刑监控)".into()
            }
        }
        2022020901 => "vm_x_task 守护循环存活心跳计数器".into(),
        587539456 => "读取激活的违规死刑触发槽位数量 (上限 9 个槽位)".into(),
        587539457..=587539465 => {
            "读取违规触发槽位状态 (等于魔数 26243 / 0x6683 连续 10 次即触发 !x_task dloop)".into()
        }
        8983173 => {
            if is_write {
                format!(
                    "!x_task dloop 触发后写入跨 VM 处决状态码 {:?} (供 vm_report_data2_ext 上报)",
                    val
                )
            } else {
                "vm_report_data2_ext 检查状态码 != 89 -> 置位 bit3 (0x08) 打包入 0x24000000 遥测帧"
                    .into()
            }
        }
        7891456 => "vm_report_data2_ext 检查 == 7891459 -> 置位 bit2 (0x04)".into(),
        7891457 => "vm_report_data2_ext 检查 == 7891459 -> 置位 bit1 (0x02)".into(),
        7891461 => "vm_report_data2_ext 检查 == 7891459 -> 置位 bit5 (0x20)".into(),
        561429 => "vm_report_data2_ext 检查 != 0 -> 置位 bit4 (0x10)".into(),
        _ => "跨 VM 云控策略开关 / 状态寄存器".into(),
    }
}

/// Perform deep behavioral static analysis on a single rebuilt `ObjVM` ARM64 ELF:
/// - Decrypts inner `0x88/+4` rolling-XOR string pool & maps callsites;
/// - Tracks `__ff_163`/`__ff_164` strategy switches, `__ff_63` raw Linux syscalls, and `__ff_65` symbol resolutions;
/// - Recovers hardcoded `package_name -> GameID` bootstrap mappings;
/// - Classifies built-in `ObjVM` security scanners and anti-tamper magic constants.
pub fn analyze_rebuilt_objvm_module(
    rebuilt_elf: &Elf64,
    module_name: &str,
    rebuilt_so_name: &str,
    flavor: HostFlavor,
) -> RebuiltModuleAudit {
    let inner_pool = scan_inner_objvm_xor_pool(rebuilt_elf);
    let plt_map = find_plt_targets(rebuilt_elf);
    let fn_table = build_sorted_func_table(rebuilt_elf);

    let mut strategy_accesses = Vec::new();
    let mut raw_syscalls = Vec::new();
    let mut resolved_symbols = Vec::new();
    let mut game_id_mappings = Vec::new();
    let mut magic_constants = Vec::new();

    // Map func_va -> referenced strings (both plain ADR/ADRP and inner XOR pool)
    let mut fn_strings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for cs in &inner_pool.callsites {
        let v = fn_strings.entry(cs.func_va).or_default();
        if !v.contains(&cs.text) {
            v.push(cs.text.clone());
        }
    }
    let inner_offset_map: BTreeMap<u32, String> = inner_pool
        .strings
        .iter()
        .map(|s| (s.pool_offset, s.text.clone()))
        .collect();

    if let Some(tsec) = rebuilt_elf.section(".text") {
        let st = tsec.sh_offset as usize;
        let en = st
            .saturating_add(tsec.sh_size as usize)
            .min(rebuilt_elf.data.len());

        let mut reg_imm = [None::<u64>; 32];
        let mut reg_adrp = [None::<u64>; 32];
        let mut reg_str: [Option<String>; 32] = std::array::from_fn(|_| None);
        let mut last_resolved_sym_in_fn: BTreeMap<u64, String> = BTreeMap::new();
        let mut last_inner_off_in_fn: Option<(u64, u32)> = None;

        let mut pos = st;
        while pos + 4 <= en {
            let va = tsec.sh_addr + (pos - st) as u64;
            let (cur_fva, cur_fname) = lookup_containing_func(&fn_table, va);
            if va == cur_fva {
                reg_imm = [None; 32];
                reg_adrp = [None; 32];
                reg_str.fill(None);
                last_inner_off_in_fn = None;
            }

            let w = r_u32(&rebuilt_elf.data, pos);
            let rd = (w & 0x1F) as usize;

            if (w & 0x7FFF_FFE0) == 0x2A1F_03E0 {
                // MOV Wd/Xd, WZR/XZR (`ORR Wd/Xd, WZR/XZR, WZR/XZR`)
                if rd < 31 {
                    reg_imm[rd] = Some(0);
                    reg_str[rd] = None;
                }
            } else if (w & 0x7F80_0000) == 0x5280_0000 {
                // MOVZ Wd/Xd, #imm16, LSL #shift
                let hw = ((w >> 21) & 3) * 16;
                let imm16 = ((w >> 5) & 0xFFFF) as u64;
                let val = imm16 << hw;
                if rd < 31 {
                    reg_imm[rd] = Some(val);
                    reg_str[rd] = None;
                    if val == 0x2400_0000 {
                        magic_constants.push((
                            va,
                            cur_fname.clone(),
                            val,
                            "`vm_report_data2_ext` 跨 VM 状态位图上报帧 Tag (`0x24 << 24`)",
                        ));
                    }
                }
            } else if (w & 0x7F80_0000) == 0x1280_0000 {
                // MOVN Wd/Xd, #imm16, LSL #shift
                let is_64 = (w >> 31) == 1;
                let hw = ((w >> 21) & 3) * 16;
                let imm16 = ((w >> 5) & 0xFFFF) as u64;
                let val = !(imm16 << hw);
                if rd < 31 {
                    reg_imm[rd] = Some(if is_64 { val } else { val & 0xFFFF_FFFF });
                    reg_str[rd] = None;
                }
            } else if (w & 0x7F80_0000) == 0x7280_0000 {
                // MOVK Wd/Xd, #imm16, LSL #shift
                let hw = ((w >> 21) & 3) * 16;
                let imm16 = ((w >> 5) & 0xFFFF) as u64;
                if rd < 31 {
                    let base = reg_imm[rd].unwrap_or(0) & !(0xFFFFu64 << hw);
                    let full = base | (imm16 << hw);
                    reg_imm[rd] = Some(full);
                    // Detect signature anti-tamper / crypto / hook constants!
                    match full {
                        0x5800_0050 => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "ARM64 `LDR X16, #8` Inline-Hook 跳板机器码检测 (FridaScaner `fri_art` 校验 `ArtMethod::PrettyMethod`)",
                        )),
                        0xACC9_725E => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "RoDataScaner 只读段期望 CRC32 异或掩码 (`expect_crc ^ 0xACC9725E`)",
                        )),
                        0xEDB8_8320 => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "动态生成标准 IEEE 802.3 CRC32 多项式表",
                        )),
                        0x2025_0416 => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "`atti_obv2.dat` TEE KeyStore 认证缓存文件头魔数 (`539297302`)",
                        )),
                        0x2023_0726 => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "`vm_hb` 看门狗 `XTask_HB_Time` 时间戳异或混淆魔数",
                        )),
                        0x2400_0000 => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "`vm_report_data2_ext` 跨 VM 状态位图上报帧 Tag (`0x24 << 24`)",
                        )),
                        0x7109_871A => magic_constants.push((
                            va,
                            cur_fname.clone(),
                            full,
                            "APK Signature Scheme v2/v3 Block (`0x7109871a`) 魔数校验 (`CertScaner`)",
                        )),
                        _ => {}
                    }
                }
            } else if (w & 0x7FE0_FFE0) == 0x2A00_03E0 {
                // MOV Wd/Xd, Wm/Xm (ORR Rd, XZR, Rm)
                let rm = ((w >> 16) & 0x1F) as usize;
                if rd < 31 && rm < 31 {
                    reg_imm[rd] = reg_imm[rm];
                    reg_str[rd] = reg_str[rm].clone();
                }
            } else if (w & 0x9F00_0000) == 0x1000_0000 {
                // ADR Xd, label
                let immlo = ((w >> 29) & 3) as i64;
                let immhi = ((w >> 5) & 0x7FFFF) as i64;
                let mut imm = (immhi << 2) | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                let tva = (va as i64 + imm) as u64;
                if rd < 31 {
                    reg_imm[rd] = Some(tva);
                    let s = rebuilt_elf.read_cstr_va(tva);
                    if s.len() >= 2 && s.chars().all(|c| (' '..='\x7e').contains(&c)) {
                        reg_str[rd] = Some(s.clone());
                        let list = fn_strings.entry(cur_fva).or_default();
                        if !list.contains(&s) {
                            list.push(s);
                        }
                    } else {
                        reg_str[rd] = None;
                    }
                }
            } else if (w & 0x9F00_0000) == 0x9000_0000 {
                // ADRP Xd, page
                let immlo = ((w >> 29) & 3) as i64;
                let immhi = ((w >> 5) & 0x7FFFF) as i64;
                let mut imm = (immhi << 2) | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                if rd < 31 {
                    reg_adrp[rd] = Some(((va & !0xFFF) as i64 + (imm << 12)) as u64);
                }
            } else if (w & 0xFF80_0000) == 0x9100_0000 {
                // ADD Xd, Xn, #imm12
                let rn = ((w >> 5) & 0x1F) as usize;
                let mut imm = ((w >> 10) & 0xFFF) as u64;
                if ((w >> 22) & 1) != 0 {
                    imm <<= 12;
                }
                if rd < 31 && rn < 31 {
                    if let Some(pg) = reg_adrp[rn] {
                        let tva = pg.wrapping_add(imm);
                        reg_imm[rd] = Some(tva);
                        let s = rebuilt_elf.read_cstr_va(tva);
                        if s.len() >= 2 && s.chars().all(|c| (' '..='\x7e').contains(&c)) {
                            reg_str[rd] = Some(s.clone());
                            let list = fn_strings.entry(cur_fva).or_default();
                            if !list.contains(&s) {
                                list.push(s);
                            }
                        }
                    } else if let Some(base_v) = reg_imm[rn] {
                        reg_imm[rd] = Some(base_v.wrapping_add(imm));
                    }
                    reg_adrp[rd] = None;
                }
            } else if w == 0xD65F_03C0 {
                // RET: check if this function is the `package_name -> GameID` mapper (`vm_main_fn_003408`)!
                if let (Some((f_chk, poff)), Some(gid)) = (last_inner_off_in_fn, reg_imm[0]) {
                    if f_chk == cur_fva && (1000..=999_999_999).contains(&gid) {
                        if let Some(pkg) = inner_offset_map.get(&poff) {
                            if pkg.starts_with("com.")
                                && !game_id_mappings
                                    .iter()
                                    .any(|m: &GameIdMapping| m.package_name == *pkg)
                            {
                                game_id_mappings.push(GameIdMapping {
                                    pool_offset: poff,
                                    package_name: pkg.clone(),
                                    game_id: gid,
                                    func_va: cur_fva,
                                });
                            }
                        }
                    }
                }
            } else if (w & 0xFC00_0000) == 0x9400_0000 || (w & 0xFC00_0000) == 0x1400_0000 {
                // BL or tail-call B
                if let Some((_, tgt)) = decode_b_bl_target(va, w) {
                    if Some(tgt) == inner_pool.decryptor_fn_va {
                        if let Some(poff) = reg_imm[0].map(|v| v as u32) {
                            if let Some(dec_s) = inner_offset_map.get(&poff) {
                                reg_str[0] = Some(dec_s.clone());
                                last_inner_off_in_fn = Some((cur_fva, poff));
                            }
                        }
                        reg_imm[0] = None;
                    } else if let Some(plt_sym) = plt_map.get(&tgt) {
                        if flavor == HostFlavor::Tersafe {
                            match plt_sym.as_str() {
                                "__ff_163" | "__ff_164" => {
                                    let is_write = plt_sym == "__ff_163";
                                    if let Some(kid) = reg_imm[0] {
                                        let v2 = reg_imm[1];
                                        let note = describe_strategy_id(kid, is_write, v2);
                                        strategy_accesses.push(StrategySwitchAccess {
                                            module_name: module_name.to_string(),
                                            call_va: va,
                                            func_va: cur_fva,
                                            func_name: cur_fname.clone(),
                                            is_write,
                                            key_id: kid,
                                            val_or_default: v2,
                                            semantic_note: note,
                                        });
                                    }
                                }
                                "__ff_65" => {
                                    if let Some(ref sym) = reg_str[0] {
                                        last_resolved_sym_in_fn.insert(cur_fva, sym.clone());
                                        resolved_symbols.push((va, cur_fname.clone(), sym.clone()));
                                    }
                                }
                                "__ff_63" => {
                                    let sysno = reg_imm[0].map(|x| x as u32);
                                    let sys_name =
                                        sysno.map(arm64_syscall_name).unwrap_or("dynamic_sysno");
                                    let sym_hint = last_resolved_sym_in_fn.get(&cur_fva).cloned();
                                    let a2 = reg_imm[2];
                                    let note = match (sysno, sym_hint.as_deref()) {
                                        (Some(215), Some("connect")) => format!(
                                            "静默断网死刑：卸载 libc `connect()` 所在代码页 (len={})",
                                            a2.map(|v| format!("0x{:x}", v)).unwrap_or_else(|| "dynamic".into())
                                        ),
                                        (Some(134), _) => "探测/重置信号处理器 (`__NR_rt_sigaction`)".into(),
                                        _ => format!("ObjVM 内部经 `__ff_63` 直发裸系统调用 `{}`", sys_name),
                                    };
                                    raw_syscalls.push(ObjVmRawSyscall {
                                        module_name: module_name.to_string(),
                                        call_va: va,
                                        func_va: cur_fva,
                                        func_name: cur_fname.clone(),
                                        sysno,
                                        sys_name,
                                        target_symbol_hint: sym_hint,
                                        arg2_imm: a2,
                                        note,
                                    });
                                }
                                _ => {}
                            }
                        }
                        // Clobber caller-saved x0 after external call
                        reg_imm[0] = None;
                        reg_str[0] = None;
                    } else {
                        reg_imm[0] = None;
                        reg_str[0] = None;
                    }
                }
            }
            pos += 4;
        }
    }

    // Classify built-in ObjVM security scanners & tasks from `fn_strings`, syscalls & strategy accesses
    let scanners = classify_objvm_scanners(
        module_name,
        &fn_table,
        &fn_strings,
        &raw_syscalls,
        &strategy_accesses,
    );

    RebuiltModuleAudit {
        module_name: module_name.to_string(),
        rebuilt_so_name: rebuilt_so_name.to_string(),
        total_funcs: fn_table.len(),
        inner_pool,
        strategy_accesses,
        raw_syscalls,
        resolved_symbols,
        scanners,
        game_id_mappings,
        magic_constants,
    }
}

fn classify_objvm_scanners(
    module_name: &str,
    fn_table: &[(u64, u64, String)],
    fn_strings: &BTreeMap<u64, Vec<String>>,
    raw_syscalls: &[ObjVmRawSyscall],
    strategy_accesses: &[StrategySwitchAccess],
) -> Vec<ObjVmScannerFinding> {
    let fname_by_va: BTreeMap<u64, String> =
        fn_table.iter().map(|(v, _, n)| (*v, n.clone())).collect();

    let specs: &[(&str, &str, &[&str], &str)] = &[
        (
            "CommDatScaner (IsEnabled Anti-Hook)",
            "Anti-Hook / Config Integrity",
            &["CommDatScaner", "IsEnabled(%s) is hooked", "commdat_value_objvm", "vm_commdat_alert"],
            "交叉比对 VM 内部自解析 `comm.dat` 期望开关值与宿主 `__ff_82` (`IsEnabled`) 返回值，抓捕外挂对模块开关函数的 Hook",
        ),
        (
            "FridaScaner (3-Way Anti-Frida)",
            "Anti-Frida / Inline-Hook",
            &["FridaScaner", "fri_art", "fri_thr2", "fri_me", "gum-js-loop", "frida_agent_main", "vm_frida_alert", "obj_fri:%s"],
            "三路检测：(1) `ArtMethod::PrettyMethod` 首指令 `0x58000050` (`LDR X16,#8`) 跳板与可写页；(2) `/proc/self/task` 线程名 `gum-js-loop`/`pool-frida`；(3) `jit-cache` 邻接匿名段扫描 `frida_agent_main`",
        ),
        (
            "RoDataScaner (.rodata CRC32 Guard)",
            "Memory Integrity",
            &["RoDataScaner", "RoMemCrc:%x, ExpectCrc:%x", "rodata_objvm", "vm_rodata_alert"],
            "动态生成 `0xEDB88320` CRC32 表校验宿主 `.rodata` 只读段内存与 `expect ^ 0xACC9725E`",
        ),
        (
            "GotChecker (ELF Relocation / GOT Guard)",
            "Anti-GOT-Hook",
            &["GotChecker", "checkrela", "vm_vt_at", "vm_vt_at_crh"],
            "调用宿主 `__ff_219(\"checkrela\")` 校验 ELF `.rela.plt` / `.rela.dyn` 函数指针劫持",
        ),
        (
            "OpcodeScaner (Instruction Tamper Guard)",
            "Code Integrity",
            &["OpcodeScaner", "various_opcode_objvm", "vm_opcode_alert", "opcode_crash"],
            "校验关键函数机器码特征与 `various_crc`，捕获 Inline Patch / NOP 改包",
        ),
        (
            "VirappScaner (21+ VirtualApp / Sandbox / VPhoneGaGa)",
            "Anti-MultiApp / Sandbox",
            &["VirappScaner", "obj_vap:%s", "obj_cls_vap:%s", "m4a3p2s1.dat", "vm_dlso_cnt", "com.vphonegaga.titan", "VmosManager"],
            "遍历 `/proc/self/fd`、`map_files`、`dl_iterate_phdr`、拷贝 `maps` 至 `m4a3p2s1.dat`，并反射探测 21 款多开盒 `StubActivity`/`VmosManager` 与光速虚拟机 `*.titan.so`",
        ),
        (
            "CertScaner (APK Sig Block 42 & PKCS#7 Verifier)",
            "APK Signature Integrity",
            &["CertScaner", "APK Sig Block 42", "1.2.840.113549.1.7.2", "white_pkg_cert_cnt", "cert:%s,native:%s"],
            "在 VM 内置大数运算验证 PKCS#7 / X.509 与 APK V2/V3 (`APK Sig Block 42`) 签名块证书指纹",
        ),
        (
            "AttestScaner / r4_attest_task (TEE KeyStore Attestation)",
            "Hardware TEE Attestation",
            &["AttestScaner", "r4_attest_task", "ANO_KEYSTORE_ALIAS_0306", "setAttestationChallenge", "attest_scan_objvm", "TeeCertMd5", "atti_obv2.dat"],
            "通过独立 41 函数 JNI 桥调用 `AndroidKeyStore` 生成带 Challenge 的硬件证书链，验证 10 枚 OEM/Google 根证书指纹、Bootloader `LOCK` 与 `BTS` 状态并投递 `9067` 号 TLV 报文",
        ),
        (
            "EmulatorScaner (VirtPipe & Emulator Fingerprints)",
            "Anti-Emulator",
            &["EmulatorScaner", "/dev/virtpipe-sec", "/dev/virtpipe-common-syzs", "TencentAo", "ob_vir_ihx"],
            "检测 `/dev/virtpipe-*` 内核管道与模拟器属性，区分 `TencentAo` / `Fake_` / `UnKnownX86`",
        ),
        (
            "x_task Kill-Switch (`munmap(connect)` Network Sever)",
            "Active Punitive Countermeasure",
            &["!x_task dloop"],
            "受开关 `2025091501` 与槽位 `587539457.. == 26243` 驱动，置位 `8983173 = 4` 并经 `__ff_63(215)` 直接 `munmap` 卸除 `libc.so` 的 `connect()` 代码页制造静默断网崩溃",
        ),
        (
            "timeout_looper & vm_hb (Anti-Freeze / Crash-Escape Watchdogs)",
            "Anti-Suspend / Watchdog",
            &["!cp_timeout", "DeadLoopCnt", "XTask_HB_Time", "%s_crash_failed"],
            "`timeout_looper` 监控 `20230215 -> 1024` 60 秒超时死循环处决；`vm_hb` 维护 `XTask_HB_Time` 并在处决超过 61 秒仍未退场时强行上报 `%s_crash_failed`",
        ),
        (
            "libtprt Integrity Checkers (Dex / ApkPath / ApkSign / EngineNum)",
            "Parasitic Runtime Integrity",
            &["VM_DexChecker", "VM_ApkPathChecker", "VM_TprtHashCaculator", "VM_ApkSignChecker", "VM_EngineNumScan"],
            "`libtprt.so` 内置 VM 校验 DEX 完整性、重绑定 APK 路径、SO 节校验 (`so_chk_err`) 与引擎实例数",
        ),
    ];

    let mut out = Vec::new();
    for &(sname, cat, needles, desc) in specs {
        let mut matched_fns = Vec::new();
        let mut hits = Vec::new();
        for (&fva, strs) in fn_strings {
            let mut fn_hit = false;
            for st in strs {
                for &nd in needles {
                    if st.contains(nd) {
                        fn_hit = true;
                        if hits.len() < 8 && !hits.contains(st) {
                            hits.push(st.clone());
                        }
                    }
                }
            }
            if fn_hit {
                let nm = fname_by_va
                    .get(&fva)
                    .cloned()
                    .unwrap_or_else(|| format!("fn_{:06x}", fva));
                matched_fns.push((fva, nm));
            }
        }
        // Also catch munmap(connect) or vm_report_data2_ext even when stringless!
        if sname.starts_with("x_task") {
            for sc in raw_syscalls {
                if sc.sysno == Some(215) && sc.target_symbol_hint.as_deref() == Some("connect") {
                    if !matched_fns.iter().any(|(v, _)| *v == sc.func_va) {
                        matched_fns.push((sc.func_va, sc.func_name.clone()));
                    }
                    let tag = "syscall(215 /* munmap */, dlsym(\"connect\") & ~0x3FFF, 0x4000)"
                        .to_string();
                    if !hits.contains(&tag) {
                        hits.push(tag);
                    }
                }
            }
        }
        if !matched_fns.is_empty() {
            out.push(ObjVmScannerFinding {
                module_name: module_name.to_string(),
                scanner_name: sname.to_string(),
                category: cat,
                matched_funcs: matched_fns,
                indicators: hits,
                summary: desc.to_string(),
            });
        }
    }

    // Special stringless detector: Peace Elite `vm_report_data2_ext` (`8983173` + `7891456`)
    if strategy_accesses.iter().any(|a| a.key_id == 7891456)
        && strategy_accesses
            .iter()
            .any(|a| a.key_id == 8983173 && !a.is_write)
    {
        let mut fns = Vec::new();
        for a in strategy_accesses {
            if !fns.iter().any(|(v, _)| *v == a.func_va) {
                fns.push((a.func_va, a.func_name.clone()));
            }
        }
        out.push(ObjVmScannerFinding {
            module_name: module_name.to_string(),
            scanner_name: "vm_report_data2_ext (Cross-VM Punitive Bitmap Packer)".into(),
            category: "Telemetry / Cross-VM Correlation",
            matched_funcs: fns,
            indicators: vec![
                "__ff_164(7891457)==7891459 -> 0x02".into(),
                "__ff_164(7891456)==7891459 -> 0x04".into(),
                "__ff_164(8983173)!=89 -> 0x08 (linked to vm_x_task)".into(),
                "__ff_164(561429)!=0 -> 0x10".into(),
                "__ff_164(7891461)==7891459 -> 0x20".into(),
            ],
            summary: "采集 5 个跨 VM 状态寄存器（含 `vm_x_task` 触发的 `8983173`），按 `0x24000000 | ((mask ^ xor_key) & 0xFFFFFF)` 加密压入宿主 `report_data2`".into(),
        });
    }

    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Zero-dependency attribute parser supporting both quoted (`name="RedFinger"`) and Tencent's
/// non-standard unquoted numeric attributes (`type=1`, `percent=15`).
fn parse_xml_tag_attrs(tag_body: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = tag_body.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let k_start = i;
        while i < n
            && (bytes[i].is_ascii_alphanumeric()
                || bytes[i] == b'_'
                || bytes[i] == b'-'
                || bytes[i] == b':')
        {
            i += 1;
        }
        if i == k_start {
            i += 1;
            continue;
        }
        let key = String::from_utf8_lossy(&bytes[k_start..i]).into_owned();
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let v_start = i;
            while i < n && bytes[i] != quote {
                i += 1;
            }
            let v = String::from_utf8_lossy(&bytes[v_start..i]).into_owned();
            if i < n {
                i += 1;
            }
            xml_unescape(&v)
        } else {
            let v_start = i;
            while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
                i += 1;
            }
            xml_unescape(&String::from_utf8_lossy(&bytes[v_start..i]))
        };
        attrs.insert(key, val);
    }
    attrs
}

fn translate_element_to_pseudo_c(
    elem_type: u32,
    key: &str,
    value: &str,
    is_decoy_b: bool,
) -> (&'static str, &'static str, String) {
    if is_decoy_b {
        return (
            "decoy_filtered",
            "sub_2CFA18 (filtered out before evaluation)",
            format!("/* [DECOY key=\"B\" SKIPPED] type={}, val={:?} (excluded from syscalls & match_part denominator) */", elem_type, value),
        );
    }
    match elem_type {
        1 => {
            let expr = match key {
                "SysVer" => format!("strstr(tss_get_sys_ver(), {:?}) != NULL", value),
                "Screen" => format!("jni_match_display_metrics_fmt(\"%d:%d:%x\", {:?})", value),
                "Hardware" => format!("strcmp(jni_get_build_hardware(), {:?}) == 0", value),
                _ => format!("strcmp(tss_get_device_field({:?}), {:?}) == 0", key, value),
            };
            ("device_fingerprint_kv", "sub_2D04C4 (0x2d04c4)", expr)
        }
        2 => {
            let expr = if value == "none" {
                format!("__system_property_get({:?}, buf) > 0 /* exists & non-empty */", key)
            } else {
                format!("(__system_property_get({:?}, buf) > 0 && strstr(buf, {:?}) != NULL)", key, value)
            };
            ("system_property", "sub_2CE56C (0x2ce56c)", expr)
        }
        3 => (
            "fs_path_exists",
            "sub_4EEC90 (0x4eec90)",
            format!("(access({:?}, F_OK) == 0 || stat({:?}, &st) == 0)", value, value),
        ),
        4 => (
            "package_installed",
            "sub_2F51AC (0x2f51ac)",
            format!("tss_is_package_installed({:?}) == true", value),
        ),
        5 => (
            "boolean_expr_eval",
            "sub_4E8A54 (0x4e8a54)",
            format!("tss_eval_shunting_yard_expr({:?}) != 0", value),
        ),
        6 => (
            "binder_service_probe",
            "sub_2D0700 (0x2d0700)",
            format!("JNI_ServiceManager_getService({:?}) != NULL", value),
        ),
        7 => (
            "bootclasspath_class_probe",
            "sub_2D0800 (0x2d0800)",
            format!("JNIEnv_FindClass({:?}) != NULL /* + ExceptionClear */", value),
        ),
        8 => (
            "file_line_substr_scan",
            "sub_2D089C (0x2d089c)",
            format!("file_contains_line_substr(fopen({:?}, \"r\"), {:?})", key, value),
        ),
        9 => {
            let n = value.trim().parse::<i64>().unwrap_or(0);
            let expr = match key {
                "DevCnt" => format!(
                    "(fstatat(AT_FDCWD, \"/proc/self/ns/mnt\", &st, 0x100) == 0 && st.st_dev > {}) /* Docker/LXC anonymous mount st_dev */",
                    n
                ),
                "UserAppCnt" => format!("(tss_count_installed_apps(/*system=*/0) < {})", n),
                "SysAppCnt" => format!("(tss_count_installed_apps(/*system=*/1) <= {})", n),
                _ => format!("tss_threshold_check({:?}, {})", key, n),
            };
            ("container_density_threshold", "sub_2D0944 (0x2d0944)", expr)
        }
        10 => (
            "kvm_kernel_module_probe",
            "sub_2CD828 (0x2cd828)",
            "!is_tablet() && SDK_INT <= 32 && exists(\"/sys/module/kvm\") && fopen(\"/sys/module/kvm/parameters/halt_poll_ns\", \"r\") != NULL".into(),
        ),
        _ => (
            "unknown_element_type",
            "sub_2CFCB4_default",
            format!("/* unknown element type={} key={:?} value={:?} */ 0", elem_type, key, value),
        ),
    }
}

/// Parse a decrypted `cloud_feature.xml` string into structured vendors, features, elements,
/// `key="B"` decoy counts, exact `min_hits_required` thresholds, and host pseudo-C expressions.
pub fn parse_cloud_feature_xml(
    bundle_label: &str,
    xml_text: &str,
) -> Result<CloudFeatureBundle, String> {
    let mut vendors: Vec<CloudRuleVendor> = Vec::new();
    let mut cur_vendor: Option<CloudRuleVendor> = None;
    let mut cur_feature: Option<(String, Option<u32>, Vec<CloudRuleElement>)> = None;

    let mut total_elements = 0usize;
    let mut active_elements = 0usize;
    let mut decoy_key_b_elements = 0usize;
    let mut type_distribution: BTreeMap<u32, usize> = BTreeMap::new();
    let mut uses_match_part = false;
    let mut uses_type_8_9_10 = false;

    let mut pos = 0usize;
    while let Some(lt_rel) = xml_text[pos..].find('<') {
        let lt = pos + lt_rel;
        // Skip XML comments `<!-- ... -->`
        if xml_text[lt..].starts_with("<!--") {
            if let Some(end_c) = xml_text[lt + 4..].find("-->") {
                pos = lt + 4 + end_c + 3;
                continue;
            } else {
                break;
            }
        }
        let Some(gt_rel) = xml_text[lt + 1..].find('>') else {
            break;
        };
        let inside = xml_text[lt + 1..lt + 1 + gt_rel].trim();
        pos = lt + 1 + gt_rel + 1;

        if inside.is_empty() || inside.starts_with('?') || inside.starts_with('!') {
            continue;
        }
        if let Some(close_nm) = inside.strip_prefix('/') {
            let tname = close_nm.trim();
            if tname.eq_ignore_ascii_case("feature") {
                if let (Some(ref mut v), Some((mode, pct, elems))) =
                    (&mut cur_vendor, cur_feature.take())
                {
                    let tot = elems.len();
                    let decoys = elems.iter().filter(|e| e.is_decoy_key_b).count();
                    let act = tot.saturating_sub(decoys);
                    let min_hits = match mode.as_str() {
                        "match_all" => act,
                        "match_any" => usize::from(act > 0),
                        "match_part" => {
                            let p = pct.unwrap_or(0) as usize;
                            if act == 0 {
                                0
                            } else {
                                // Host formula: `(100 * hit / act) > p` <=> `100 * hit >= (p + 1) * act` (integer division `floor(100*hit/act) >= p + 1`)
                                ((p + 1) * act).div_ceil(100)
                            }
                        }
                        _ => 1,
                    };
                    let mut etypes: Vec<u32> = elems.iter().map(|e| e.elem_type).collect();
                    etypes.sort_unstable();
                    etypes.dedup();
                    v.features.push(CloudRuleFeature {
                        match_mode: mode,
                        percent: pct,
                        total_elements: tot,
                        active_elements: act,
                        decoy_key_b_elements: decoys,
                        min_hits_required: min_hits,
                        element_types_used: etypes,
                        elements: elems,
                    });
                }
            } else if tname.eq_ignore_ascii_case("dev") {
                if let Some(v) = cur_vendor.take() {
                    vendors.push(v);
                }
            }
            continue;
        }

        let mut parts = inside.splitn(2, char::is_whitespace);
        let raw_tag = parts.next().unwrap_or("").trim_end_matches('/');
        let attr_str = parts.next().unwrap_or("");
        let self_closing = inside.ends_with('/');
        let attrs = parse_xml_tag_attrs(attr_str);

        if raw_tag.eq_ignore_ascii_case("dev") {
            let name = attrs
                .get("name")
                .cloned()
                .unwrap_or_else(|| "UnnamedYun".into());
            let dtype = attrs
                .get("type")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1);
            let v = CloudRuleVendor {
                name,
                dev_type: dtype,
                features: Vec::new(),
            };
            if self_closing {
                vendors.push(v);
            } else {
                cur_vendor = Some(v);
            }
        } else if raw_tag.eq_ignore_ascii_case("feature") {
            let mode = attrs
                .get("type")
                .cloned()
                .unwrap_or_else(|| "match_any".into());
            if mode == "match_part" {
                uses_match_part = true;
            }
            let pct = attrs.get("percent").and_then(|s| s.parse::<u32>().ok());
            if !self_closing {
                cur_feature = Some((mode, pct, Vec::new()));
            }
        } else if raw_tag.eq_ignore_ascii_case("element") {
            let et = attrs
                .get("type")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            if et >= 8 {
                uses_type_8_9_10 = true;
            }
            let key = attrs.get("key").cloned().unwrap_or_default();
            let val = attrs.get("value").cloned().unwrap_or_default();
            let is_b = key == "B";
            total_elements += 1;
            if is_b {
                decoy_key_b_elements += 1;
            } else {
                active_elements += 1;
            }
            *type_distribution.entry(et).or_insert(0) += 1;
            let (tname, hrole, c_expr) = translate_element_to_pseudo_c(et, &key, &val, is_b);
            if let Some((_, _, ref mut list)) = cur_feature {
                list.push(CloudRuleElement {
                    elem_type: et,
                    type_name: tname,
                    host_handler_role: hrole,
                    key,
                    value: val,
                    is_decoy_key_b: is_b,
                    pseudo_c_expr: c_expr,
                });
            }
        }
    }

    if vendors.is_empty() {
        return Err(format!(
            "no <dev> cloud-phone rules found in '{}'",
            bundle_label
        ));
    }

    let engine_generation = if uses_type_8_9_10 || (!uses_match_part && vendors.len() >= 12) {
        "cpfc3.zip / cps_new3 (v3 High-Sensitivity + Container/KVM Engine)"
    } else {
        "cpfc.zip / cps_new (v2 Proportional match_part Engine)"
    };

    Ok(CloudFeatureBundle {
        bundle_label: bundle_label.to_string(),
        engine_generation,
        raw_xml_size: xml_text.len(),
        total_vendors: vendors.len(),
        total_elements,
        active_elements,
        decoy_key_b_elements,
        type_distribution,
        vendors,
    })
}

/// Extract, S-Box decrypt, and parse all embedded `cloud_feature.xml` rule bundles directly from a `.so` binary.
pub fn extract_cloud_feature_bundles_from_so(
    so_bytes: &[u8],
    stem: &str,
) -> Vec<CloudFeatureBundle> {
    let zips = extract_embedded_zips(so_bytes);
    if zips.is_empty() {
        return Vec::new();
    }
    let a64_head4 = zips
        .iter()
        .find(|e| e.name.ends_with("a64.dat") && e.raw_data.len() >= 32)
        .and_then(|a64_ze| {
            let nlen = u32::from_be_bytes(a64_ze.raw_data.get(8..12)?.try_into().ok()?) as usize;
            let boff = 12usize.checked_add(nlen)?.checked_add(4)?;
            let s = a64_ze.raw_data.get(boff..boff + 4)?;
            Some([s[0], s[1], s[2], s[3]])
        });
    let Some((_, sbox)) = locate_objvm_sbox(so_bytes, a64_head4) else {
        return Vec::new();
    };

    let mut bundles = Vec::new();
    for (zi, ze) in zips.iter().enumerate() {
        if ze.raw_data.len() < 12 || !ze.name.ends_with(".xml") {
            continue;
        }
        let mg = u32::from_be_bytes([
            ze.raw_data[0],
            ze.raw_data[1],
            ze.raw_data[2],
            ze.raw_data[3],
        ]);
        let plen = u32::from_be_bytes([
            ze.raw_data[4],
            ze.raw_data[5],
            ze.raw_data[6],
            ze.raw_data[7],
        ]) as usize;
        if (mg == MAGIC_CLOUD_XML_A || mg == MAGIC_CLOUD_XML_B) && 8 + plen <= ze.raw_data.len() {
            let dec: Vec<u8> = ze.raw_data[8..8 + plen]
                .iter()
                .map(|&b| sbox[(b ^ 0x23) as usize])
                .collect();
            let xml_str = String::from_utf8_lossy(&dec);
            let label = format!("{}_zip{}_{}", stem, zi, ze.name);
            if let Ok(b) = parse_cloud_feature_xml(&label, &xml_str) {
                bundles.push(b);
            }
        }
    }
    bundles
}

/// Locate complementary host-side probes (`ksu_mtp` `prctl+mincore`, `zygisk_anonymous`,
/// `att_dev_flash`, `cp_comm` 6-bit hardware probe, and `cps_new`/`cps_new3` cross-auditors).
pub fn scan_host_complementary_probes(host_elf: &Elf64) -> Vec<HostComplementaryProbe> {
    let mut fn_strs: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let (pool_opt, decs) = find_all_decryptors(host_elf);
    if let Some(pb) = pool_opt {
        let (refs, _) = scan_and_decrypt_all(host_elf, pb, &decs);
        for r in refs {
            if r.checksum_ok && !r.text.is_empty() {
                if let Some(f) = host_elf.find_func_by_va(r.call_va) {
                    let v = fn_strs.entry(f.start).or_default();
                    if !v.contains(&r.text) {
                        v.push(r.text);
                    }
                }
            }
        }
    }

    let rules: &[(&str, &[&str], &str)] = &[
        (
            "ksu_mtp (KernelSU prctl + mincore Side-Channel)",
            &["ksu_mtp"],
            "分配未调入物理内存的干净匿名页，发起裸 syscall(167 /* prctl */, 0xDEADBEEF, 1, page, 0, &reply) 后调用 mincore(page) 检测 vec[0]==1 缺页驻留侧信道",
        ),
        (
            "zygisk_anonymous (memfd jit-cache Adjacent Memory Scan)",
            &["zygisk_anonymous", "zygisk_module_entry"],
            "扫描 `/proc/self/maps` 中紧邻 `/memfd:jit-cache (deleted)` 的匿名大页段检索 `zygisk_module_entry`",
        ),
        (
            "att_dev_flash (Bootloader Unlock Triple Property Probe)",
            &["ro.boot.flash.locked", "ro.boot.vbmeta.device_state", "ro.boot.verifiedbootstate"],
            "读取 `ro.boot.flash.locked` / `vbmeta.device_state` (含 `unlock`) 与 `verifiedbootstate` (`!= green`)，上报 `mem_dts` (`ul:%d`) 并与 TEE 证书交叉印证",
        ),
        (
            "cp_comm (6-Bit Cloud-Phone Hardware Bitmap Probe)",
            &["cp_comm", "UnKnownYun"],
            "合成 6-bit 底层硬件虚拟化位图：bit0=`cp_kvm` (`/sys/module/kvm`), bit1=`rk3588_docker`, bit2=`gemini`, bit3=大容量设备映射, bit4=华为 CPH, bit5=`CloudAppEngine`",
        ),
        (
            "cps_new / cps_new3 Cross-Consistency Auditor",
            &["cp23:%d,%s,%s", "cloud3_err4"],
            "交叉比对 v2 (`cpfc.zip`)、v3 (`cpfc3.zip`) 与 `cp_comm` 硬件位图一致性，失配则分别上报 `cloud3_err2` (`cp2:`), `cloud3_err3` (`cp3:`), `cloud3_err4` (`cp23:`)",
        ),
        (
            "9009_new_error_alert (Cloud-Phone Alert Reporter)",
            &["9009_new_error_alert"],
            "云手机命中主告警上报入口，联动落盘 `tss_fap_info.dat` / `tss_dev_info.dat` / `tss_flag_info.dat`",
        ),
    ];

    let mut out = Vec::new();
    for &(tag, needles, mech) in rules {
        for (&fva, strs) in &fn_strs {
            if needles.iter().all(|nd| strs.iter().any(|s| s.contains(nd))) {
                out.push(HostComplementaryProbe {
                    probe_tag: tag,
                    func_va: fva,
                    matched_strings: strs.iter().take(6).cloned().collect(),
                    mechanics: mech,
                });
                break;
            }
        }
    }
    out
}

/// Run the full end-to-end pure-Rust `ObjVM` + `__ff_<id>` + `cloud_feature.xml` deep audit on a host `.so`.
pub fn run_objvm_deep_audit(
    host_elf: &Elf64,
    host_file_name: &str,
    out_dir: &Path,
) -> Result<ObjVmDeepAuditReport, String> {
    ensure_dir_writable(out_dir)?;
    let stem = host_file_name.trim_end_matches(".so");
    let flavor = detect_host_flavor(host_elf);
    let static_unpack = unpack_and_rebuild_objvm_static(host_elf, out_dir, stem)?;

    let enriched_ff_prototypes = enrich_host_ff_prototypes(
        host_elf,
        &static_unpack.host_ff_tables,
        &static_unpack.ff_prototypes,
    );

    let mut module_audits = Vec::new();
    for (idx, r_path) in static_unpack.rebuilt_so_paths.iter().enumerate() {
        let mod_name = static_unpack
            .rebuilt
            .get(idx)
            .map(|r| r.archive_name.as_str())
            .unwrap_or("vm_module.img");
        let so_name = static_unpack
            .rebuilt
            .get(idx)
            .map(|r| r.rebuilt_so_name.as_str())
            .unwrap_or("vm_rebuilt.so");
        if let Ok(r_bytes) = fs::read(r_path) {
            if let Ok(r_elf) = Elf64::parse(r_bytes) {
                module_audits.push(analyze_rebuilt_objvm_module(
                    &r_elf, mod_name, so_name, flavor,
                ));
            }
        }
    }

    let cloud_bundles = extract_cloud_feature_bundles_from_so(&host_elf.data, stem);
    let host_probes = scan_host_complementary_probes(host_elf);

    let rep = ObjVmDeepAuditReport {
        host_file_name: host_file_name.to_string(),
        is_tprt_host: flavor == HostFlavor::Tprt,
        static_unpack,
        enriched_ff_prototypes,
        module_audits,
        cloud_bundles,
        host_probes,
    };

    // Always write upgraded IDA 9.x deep semantic + inner-XOR annotator script into `out_dir`
    let ida9_py = render_objvm_deep_ida9_py(&rep);
    atomic_write_bytes(
        &out_dir.join(format!("{}_ida9_deep_audit.py", stem)),
        ida9_py.as_bytes(),
    )?;

    Ok(rep)
}

/// Generate a standalone IDA Pro 9.x Python script that applies enriched `__ff_<id>` prototypes,
/// decrypts the inner `0x88/+4` rolling-XOR string pool, annotates callsites, and tags Scanner functions.
pub fn render_objvm_deep_ida9_py(rep: &ObjVmDeepAuditReport) -> String {
    let mut py = format!(
        "# -*- coding: utf-8 -*-\n# Auto-generated by tersafe-re v{}: IDA Pro 9.x Deep Semantic & Inner-XOR Pool Annotator for {}\nimport re, ida_bytes, ida_funcs, ida_name, ida_segment, idautils, idc\n\nFF_SIGS = {{\n",
        env!("CARGO_PKG_VERSION"),
        rep.host_file_name
    );
    for p in rep.enriched_ff_prototypes.values() {
        py.push_str(&format!(
            "    \"__ff_{}\": (\"{}\", \"{}\", 0x{:08x}, \"{}\"),\n",
            p.ff_id,
            json_escape(&p.semantic_alias),
            json_escape(&p.c_signature),
            p.host_va,
            p.source
        ));
    }
    py.push_str(
        "}\n\ndef try_dec_inner(buf, off):\n    if off + 4 > len(buf): return None\n    s = buf[off]\n    if s in (0, 7): return None\n    ln = buf[off + 1] ^ s\n    if ln == 0 or ln > 512 or off + 3 + ln > len(buf): return None\n    chk = buf[off + 2] ^ s\n    out = bytearray(ln)\n    k, acc = s, 0xFF\n    for j in range(ln):\n        b = buf[off + 3 + j] ^ k\n        if b == 0: return None\n        out[j] = b\n        acc ^= b\n        k = ((((j + k) & 0xFF) ^ 0x88) + 4) & 0xFF\n    if ((~acc) & 0xFF) != chk: return None\n    try: txt = out.decode('utf-8')\n    except UnicodeDecodeError: return None\n    if not all((32 <= ord(c) < 127) or c in '\\t\\r\\n' for c in txt): return None\n    return ln, txt\n\napplied = 0\nfor fea in idautils.Functions():\n    nm = ida_name.get_name(fea) or ''\n    m = re.match(r'^(plt_)?(__ff_\\d+)(?:$|_)', nm)\n    if m and m.group(2) in FF_SIGS:\n        pfx = m.group(1) or ''\n        alias, c_sig, hva, src = FF_SIGS[m.group(2)]\n        ida_name.set_name(fea, pfx + alias, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n        idc.SetType(fea, c_sig + ';')\n        idc.set_cmt(fea, f'[{src}] Host 0x{hva:08x}: {c_sig}', 1)\n        applied += 1\n\nhits = []\nfor sea in idautils.Segments():\n    seg = ida_segment.getseg(sea)\n    if not seg: continue\n    raw = ida_bytes.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea) or b''\n    o = 0\n    while o + 4 <= len(raw):\n        r = try_dec_inner(raw, o)\n        if r:\n            ln, txt = r\n            ea = seg.start_ea + o\n            hits.append((ea, txt))\n            idc.set_cmt(ea, f'[ObjVM Inner XOR] {txt!r}', 1)\n            o += 3 + ln\n        else:\n            o += 1\nprint(f'[tersafe-re IDA9] Applied {applied} __ff_ prototypes, decrypted {len(hits)} inner XOR strings.')\n",
    );
    py
}

pub fn render_cloud_rules_markdown(bundles: &[CloudFeatureBundle]) -> String {
    let mut md = String::from(
        "# `cloud_feature.xml` 云手机检测规则库解码、`key=\"B\"` 诱饵剥离与宿主伪 C 映射报告\n\n",
    );
    for (bi, b) in bundles.iter().enumerate() {
        md.push_str(&format!(
            "## {}. 规则包 `{}`\n\n- **引擎代际**：`{}`\n- **明文 XML 大小**：`{}` B\n- **覆盖云手机目标 (`<dev>`)**：**{}** 个\n- **规则总条目 (`<element>`)**：**{}** 条（真实有效探测：**{}** 条，`key=\"B\"` 混淆诱饵过滤：**{}** 条）\n- **`<element type>` 分布**：{}\n\n",
            bi + 1,
            b.bundle_label,
            b.engine_generation,
            b.raw_xml_size,
            b.total_vendors,
            b.total_elements,
            b.active_elements,
            b.decoy_key_b_elements,
            b.type_distribution
                .iter()
                .map(|(t, c)| format!("`type={}`: {}", t, c))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        md.push_str("| # | 云手机厂商 (`<dev>`) | 组合条件 (`<feature>` 逻辑 AND) | 有效条目 | `key=\"B\"` 诱饵 | 最少需命中条数 | 涉及原语 `type` |\n|---:|---|---|---:|---:|---:|---|\n");
        for (vi, v) in b.vendors.iter().enumerate() {
            let f_summary = v
                .features
                .iter()
                .map(|f| match f.percent {
                    Some(p) => format!("`{}` (`>{}%`)", f.match_mode, p),
                    None => format!("`{}`", f.match_mode),
                })
                .collect::<Vec<_>>()
                .join(" AND ");
            let act_sum: usize = v.features.iter().map(|f| f.active_elements).sum();
            let dec_sum: usize = v.features.iter().map(|f| f.decoy_key_b_elements).sum();
            let min_sum: String = v
                .features
                .iter()
                .map(|f| f.min_hits_required.to_string())
                .collect::<Vec<_>>()
                .join(" + ");
            let mut types_all = BTreeSet::new();
            for f in &v.features {
                for &t in &f.element_types_used {
                    types_all.insert(t);
                }
            }
            let t_str = types_all
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            md.push_str(&format!(
                "| {} | `{}` | {} | **{}** | {} | **{}** | `{}` |\n",
                vi + 1,
                v.name,
                f_summary,
                act_sum,
                dec_sum,
                min_sum,
                t_str
            ));
        }
        md.push('\n');

        for v in &b.vendors {
            md.push_str(&format!("### `{}` 规则展开与宿主伪 C 判定式\n\n", v.name));
            for (fi, f) in v.features.iter().enumerate() {
                md.push_str(&format!(
                    "- **Feature #{}**：模式=`{}`{}，有效特征=`{}`，诱饵跳过=`{}`，**触发最少命中数=`{}`**\n\n",
                    fi + 1,
                    f.match_mode,
                    f.percent.map(|p| format!(" (`percent={}`)", p)).unwrap_or_default(),
                    f.active_elements,
                    f.decoy_key_b_elements,
                    f.min_hits_required
                ));
                md.push_str("| # | `type` | 原语类别 | 宿主处理函数 | 等价伪 C 表达式 |\n|---:|---:|---|---|---|\n");
                for (ei, el) in f.elements.iter().take(40).enumerate() {
                    md.push_str(&format!(
                        "| {} | `{}` | `{}` | `{}` | `{}` |\n",
                        ei + 1,
                        el.elem_type,
                        el.type_name,
                        el.host_handler_role,
                        el.pseudo_c_expr.replace('|', "\\|").replace('`', "'")
                    ));
                }
                if f.elements.len() > 40 {
                    md.push_str(&format!(
                        "\n*（共 {} 条，其余条目完整收录于 JSON 账本）*\n",
                        f.elements.len()
                    ));
                }
                md.push('\n');
            }
        }
    }
    md
}

pub fn render_objvm_deep_audit_markdown(rep: &ObjVmDeepAuditReport) -> String {
    let mut md = format!(
        "# `{}` ObjVM 字节码 × `__ff_<id>` 宿主桥接 × `cloud_feature.xml` 端到端深度穿透报告\n\n",
        rep.host_file_name
    );
    let total_inner_strs: usize = rep
        .module_audits
        .iter()
        .map(|m| m.inner_pool.strings.len())
        .sum();
    let total_inner_calls: usize = rep
        .module_audits
        .iter()
        .map(|m| m.inner_pool.callsites.len())
        .sum();
    let total_scanners: usize = rep.module_audits.iter().map(|m| m.scanners.len()).sum();
    let total_syscalls: usize = rep.module_audits.iter().map(|m| m.raw_syscalls.len()).sum();
    let total_strat: usize = rep
        .module_audits
        .iter()
        .map(|m| m.strategy_accesses.len())
        .sum();

    md.push_str("## 一、端到端静态穿透总览\n\n");
    md.push_str(&format!(
        "- **宿主类型**：`{}`（`__ff_<id>` 语义原型恢复：**{}** 项）\n",
        if rep.is_tprt_host {
            "libtprt.so (Parasitic Watchdog Host)"
        } else {
            "libtersafe.so (Primary ACE Host)"
        },
        rep.enriched_ff_prototypes.len()
    ));
    md.push_str(&format!(
        "- **重建 `ObjVM` 原生 ARM64 模块数**：**{}** 个\n",
        rep.module_audits.len()
    ));
    md.push_str(&format!(
        "- **破解 `ObjVM` 内层第二层滚动异或字符串 (`0x88 / +4`)**：**{}** 条校验通过字符串 / **{}** 处调用点回填\n",
        total_inner_strs, total_inner_calls
    ));
    md.push_str(&format!(
        "- **检出内置安全 Scanner / 看门狗子系统**：**{}** 组\n",
        total_scanners
    ));
    md.push_str(&format!(
        "- **检出跨 VM 云控策略开关 (`__ff_163/164`) 读写点**：**{}** 处 | **裸 Linux Syscall (`__ff_63`)**：**{}** 处\n",
        total_strat, total_syscalls
    ));
    md.push_str(&format!(
        "- **解码 `cloud_feature.xml` 云手机规则包**：**{}** 份 | **宿主旁路高危探针**：**{}** 项\n\n",
        rep.cloud_bundles.len(),
        rep.host_probes.len()
    ));

    if !rep.host_probes.is_empty() {
        md.push_str("## 二、宿主互补高危探针定位 (`libtersafe.so`)\n\n| # | 探针标识 | 宿主函数 VA | 命中特征串 | 底层对抗机制 |\n|---:|---|---|---|---|\n");
        for (i, p) in rep.host_probes.iter().enumerate() {
            md.push_str(&format!(
                "| {} | `{}` | `0x{:08x}` | `{}` | {} |\n",
                i + 1,
                p.probe_tag,
                p.func_va,
                p.matched_strings.join(", ").replace('|', "\\|"),
                p.mechanics
            ));
        }
        md.push('\n');
    }

    md.push_str("## 三、重建 `ObjVM` 模块深度行为、内层异或字符串池与跨 VM 处决链\n\n");
    for ma in &rep.module_audits {
        md.push_str(&format!(
            "### 模块 `{}` -> `{}`（重建函数 {} 个，内层异或串 {} 条 / 调用点 {} 处）\n\n",
            ma.module_name,
            ma.rebuilt_so_name,
            ma.total_funcs,
            ma.inner_pool.strings.len(),
            ma.inner_pool.callsites.len()
        ));
        if let Some(pb) = ma.inner_pool.pool_base_va {
            md.push_str(&format!(
                "- **内层滚动异或池基址**：`0x{:06x}` | **解密函数 VA**：`{}`\n\n",
                pb,
                ma.inner_pool
                    .decryptor_fn_va
                    .map(|v| format!("0x{:06x}", v))
                    .unwrap_or_else(|| "inline/unreferenced".into())
            ));
        }

        if !ma.scanners.is_empty() {
            md.push_str("#### 检出内置 Scanner 与看门狗任务\n\n| # | 子系统名称 | 分类 | 关联重建函数 | 关键指标 / 特征 | 机制说明 |\n|---:|---|---|---|---|---|\n");
            for (si, sc) in ma.scanners.iter().enumerate() {
                let fns = sc
                    .matched_funcs
                    .iter()
                    .take(5)
                    .map(|(v, n)| format!("`0x{:05x}` (`{}`)", v, n))
                    .collect::<Vec<_>>()
                    .join(", ");
                let inds = sc
                    .indicators
                    .iter()
                    .take(4)
                    .map(|s| s.replace('|', "\\|").replace('`', "'"))
                    .collect::<Vec<_>>()
                    .join("; ");
                md.push_str(&format!(
                    "| {} | **{}** | `{}` | {} | `{}` | {} |\n",
                    si + 1,
                    sc.scanner_name,
                    sc.category,
                    fns,
                    inds,
                    sc.summary
                ));
            }
            md.push('\n');
        }

        if !ma.strategy_accesses.is_empty() {
            md.push_str("#### 跨 VM 云控策略寄存器 (`__ff_163` / `__ff_164`) 读写账本\n\n| 调用点 VA | 所在函数 | 操作 | 策略/状态 ID | 写入值/默认值 | 联动语义 |\n|---|---|---|---:|---:|---|\n");
            for sa in &ma.strategy_accesses {
                md.push_str(&format!(
                    "| `0x{:05x}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
                    sa.call_va,
                    sa.func_name,
                    if sa.is_write {
                        "WRITE (__ff_163)"
                    } else {
                        "READ (__ff_164)"
                    },
                    sa.key_id,
                    sa.val_or_default
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "dynamic".into()),
                    sa.semantic_note
                ));
            }
            md.push('\n');
        }

        if !ma.raw_syscalls.is_empty() {
            md.push_str("#### `ObjVM` 直发裸系统调用 (`__ff_63`) 与符号定位 (`__ff_65`)\n\n| 调用点 VA | 所在函数 | Syscall 号 | 名称 | 关联 `dlsym` 目标 | 行为判定 |\n|---|---|---:|---|---|---|\n");
            for sc in &ma.raw_syscalls {
                md.push_str(&format!(
                    "| `0x{:05x}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
                    sc.call_va,
                    sc.func_name,
                    sc.sysno
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "dyn".into()),
                    sc.sys_name,
                    sc.target_symbol_hint.as_deref().unwrap_or("—"),
                    sc.note
                ));
            }
            md.push('\n');
        }

        if !ma.game_id_mappings.is_empty() {
            md.push_str("#### 内置硬编码 `package_name -> ACE GameID` 自举映射表\n\n| 池偏移 | 游戏包名 | ACE GameID | 推导函数 VA |\n|---:|---|---:|---|\n");
            for gm in &ma.game_id_mappings {
                md.push_str(&format!(
                    "| `{}` | `{}` | **`{}`** | `0x{:05x}` |\n",
                    gm.pool_offset, gm.package_name, gm.game_id, gm.func_va
                ));
            }
            md.push('\n');
        }

        if !ma.inner_pool.strings.is_empty() {
            md.push_str("#### 内层滚动异或字符串池摘录（前 60 条）\n\n| 池偏移 | EA | 长度 | 解密明文 |\n|---:|---|---:|---|\n");
            for s in ma.inner_pool.strings.iter().take(60) {
                md.push_str(&format!(
                    "| `{}` | `0x{:05x}` | {} | `{}` |\n",
                    s.pool_offset,
                    s.ea,
                    s.len,
                    s.text.replace('|', "\\|").replace('`', "'")
                ));
            }
            if ma.inner_pool.strings.len() > 60 {
                md.push_str(&format!(
                    "\n*（共 {} 条内层解密字符串，完整列表见 JSON 账本）*\n",
                    ma.inner_pool.strings.len()
                ));
            }
            md.push('\n');
        }
    }

    if !rep.cloud_bundles.is_empty() {
        md.push_str("---\n\n");
        md.push_str(&render_cloud_rules_markdown(&rep.cloud_bundles));
    }

    md
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_cloud_rules_json(bundles: &[CloudFeatureBundle]) -> String {
    let mut j = String::from("[\n");
    for (bi, b) in bundles.iter().enumerate() {
        if bi > 0 {
            j.push_str(",\n");
        }
        j.push_str(&format!(
            "  {{\n    \"bundle_label\": \"{}\",\n    \"engine_generation\": \"{}\",\n    \"raw_xml_size\": {},\n    \"total_vendors\": {},\n    \"total_elements\": {},\n    \"active_elements\": {},\n    \"decoy_key_b_elements\": {},\n    \"vendors\": [\n",
            json_escape(&b.bundle_label),
            json_escape(b.engine_generation),
            b.raw_xml_size,
            b.total_vendors,
            b.total_elements,
            b.active_elements,
            b.decoy_key_b_elements
        ));
        for (vi, v) in b.vendors.iter().enumerate() {
            if vi > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "      {{\n        \"name\": \"{}\",\n        \"dev_type\": {},\n        \"features\": [\n",
                json_escape(&v.name),
                v.dev_type
            ));
            for (fi, f) in v.features.iter().enumerate() {
                if fi > 0 {
                    j.push_str(",\n");
                }
                let pct_str = f
                    .percent
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "null".into());
                j.push_str(&format!(
                    "          {{\n            \"match_mode\": \"{}\",\n            \"percent\": {},\n            \"total_elements\": {},\n            \"active_elements\": {},\n            \"decoy_key_b_elements\": {},\n            \"min_hits_required\": {},\n            \"elements\": [\n",
                    json_escape(&f.match_mode),
                    pct_str,
                    f.total_elements,
                    f.active_elements,
                    f.decoy_key_b_elements,
                    f.min_hits_required
                ));
                for (ei, el) in f.elements.iter().enumerate() {
                    if ei > 0 {
                        j.push_str(",\n");
                    }
                    j.push_str(&format!(
                        "              {{\"type\": {}, \"type_name\": \"{}\", \"host_handler\": \"{}\", \"key\": \"{}\", \"value\": \"{}\", \"is_decoy_b\": {}, \"pseudo_c\": \"{}\"}}",
                        el.elem_type,
                        el.type_name,
                        json_escape(el.host_handler_role),
                        json_escape(&el.key),
                        json_escape(&el.value),
                        el.is_decoy_key_b,
                        json_escape(&el.pseudo_c_expr)
                    ));
                }
                j.push_str("\n            ]\n          }");
            }
            j.push_str("\n        ]\n      }");
        }
        j.push_str("\n    ]\n  }");
    }
    j.push_str("\n]\n");
    j
}

pub fn render_objvm_deep_audit_json(rep: &ObjVmDeepAuditReport) -> String {
    let mut j = String::from("{\n");
    j.push_str(&format!(
        "  \"host_file_name\": \"{}\",\n  \"host_flavor\": \"{}\",\n  \"unpacked_module_count\": {},\n",
        json_escape(&rep.host_file_name),
        if rep.is_tprt_host {
            "libtprt"
        } else {
            "libtersafe"
        },
        rep.static_unpack.modules.len()
    ));

    // Enriched __ff_ prototypes
    j.push_str("  \"ff_bridges\": [\n");
    for (idx, p) in rep.enriched_ff_prototypes.values().enumerate() {
        if idx > 0 {
            j.push_str(",\n");
        }
        j.push_str(&format!(
            "    {{\"ff_id\": {}, \"host_va\": \"0x{:08x}\", \"alias\": \"{}\", \"c_signature\": \"{}\", \"arity\": {}, \"source\": \"{}\"}}",
            p.ff_id,
            p.host_va,
            json_escape(&p.semantic_alias),
            json_escape(&p.c_signature),
            p.inferred_arity,
            p.source
        ));
    }
    j.push_str("\n  ],\n");

    // Host probes
    j.push_str("  \"host_probes\": [\n");
    for (idx, hp) in rep.host_probes.iter().enumerate() {
        if idx > 0 {
            j.push_str(",\n");
        }
        let mstrs = hp
            .matched_strings
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect::<Vec<_>>()
            .join(", ");
        j.push_str(&format!(
            "    {{\"probe_tag\": \"{}\", \"func_va\": \"0x{:08x}\", \"matched_strings\": [{}], \"mechanics\": \"{}\"}}",
            json_escape(hp.probe_tag),
            hp.func_va,
            mstrs,
            json_escape(hp.mechanics)
        ));
    }
    j.push_str("\n  ],\n");

    // Modules
    j.push_str("  \"modules\": [\n");
    for (mi, ma) in rep.module_audits.iter().enumerate() {
        if mi > 0 {
            j.push_str(",\n");
        }
        j.push_str(&format!(
            "    {{\n      \"module_name\": \"{}\",\n      \"rebuilt_so_name\": \"{}\",\n      \"total_funcs\": {},\n      \"inner_pool_base\": {},\n      \"inner_decryptor_va\": {},\n",
            json_escape(&ma.module_name),
            json_escape(&ma.rebuilt_so_name),
            ma.total_funcs,
            ma.inner_pool
                .pool_base_va
                .map(|v| format!("\"0x{:06x}\"", v))
                .unwrap_or_else(|| "null".into()),
            ma.inner_pool
                .decryptor_fn_va
                .map(|v| format!("\"0x{:06x}\"", v))
                .unwrap_or_else(|| "null".into()),
        ));

        // Scanners
        j.push_str("      \"scanners\": [\n");
        for (si, sc) in ma.scanners.iter().enumerate() {
            if si > 0 {
                j.push_str(",\n");
            }
            let fns = sc
                .matched_funcs
                .iter()
                .map(|(v, n)| {
                    format!(
                        "{{\"va\": \"0x{:05x}\", \"name\": \"{}\"}}",
                        v,
                        json_escape(n)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let inds = sc
                .indicators
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect::<Vec<_>>()
                .join(", ");
            j.push_str(&format!(
                "        {{\"module\": \"{}\", \"name\": \"{}\", \"category\": \"{}\", \"functions\": [{}], \"indicators\": [{}], \"summary\": \"{}\"}}",
                json_escape(&sc.module_name),
                json_escape(&sc.scanner_name),
                json_escape(sc.category),
                fns,
                inds,
                json_escape(&sc.summary)
            ));
        }
        j.push_str("\n      ],\n");

        // Strategy switches
        j.push_str("      \"strategy_switches\": [\n");
        for (si, sa) in ma.strategy_accesses.iter().enumerate() {
            if si > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"module\": \"{}\", \"call_va\": \"0x{:05x}\", \"func_va\": \"0x{:05x}\", \"func_name\": \"{}\", \"op\": \"{}\", \"key_id\": {}, \"val_or_default\": {}, \"note\": \"{}\"}}",
                json_escape(&sa.module_name),
                sa.call_va,
                sa.func_va,
                json_escape(&sa.func_name),
                if sa.is_write { "WRITE" } else { "READ" },
                sa.key_id,
                sa.val_or_default
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into()),
                json_escape(&sa.semantic_note)
            ));
        }
        j.push_str("\n      ],\n");

        // Raw syscalls
        j.push_str("      \"raw_syscalls\": [\n");
        for (si, sc) in ma.raw_syscalls.iter().enumerate() {
            if si > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"module\": \"{}\", \"call_va\": \"0x{:05x}\", \"func_name\": \"{}\", \"sysno\": {}, \"sys_name\": \"{}\", \"symbol_hint\": {}, \"arg2_imm\": {}, \"note\": \"{}\"}}",
                json_escape(&sc.module_name),
                sc.call_va,
                json_escape(&sc.func_name),
                sc.sysno
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "null".into()),
                sc.sys_name,
                sc.target_symbol_hint
                    .as_ref()
                    .map(|s| format!("\"{}\"", json_escape(s)))
                    .unwrap_or_else(|| "null".into()),
                sc.arg2_imm
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into()),
                json_escape(&sc.note)
            ));
        }
        j.push_str("\n      ],\n");

        // Resolved dynamic symbols (__ff_65) & magic constants
        j.push_str("      \"resolved_symbols\": [\n");
        for (ri, (cva, fnm, sym)) in ma.resolved_symbols.iter().enumerate() {
            if ri > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"call_va\": \"0x{:05x}\", \"func_name\": \"{}\", \"symbol\": \"{}\"}}",
                cva,
                json_escape(fnm),
                json_escape(sym)
            ));
        }
        j.push_str("\n      ],\n      \"magic_constants\": [\n");
        for (ci, (cva, fnm, val, desc)) in ma.magic_constants.iter().enumerate() {
            if ci > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"va\": \"0x{:05x}\", \"func_name\": \"{}\", \"value\": \"0x{:x}\", \"meaning\": \"{}\"}}",
                cva,
                json_escape(fnm),
                val,
                json_escape(desc)
            ));
        }
        j.push_str("\n      ],\n");

        // Game ID mappings
        j.push_str("      \"game_id_mappings\": [\n");
        for (gi, gm) in ma.game_id_mappings.iter().enumerate() {
            if gi > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"pool_offset\": {}, \"package_name\": \"{}\", \"game_id\": {}, \"func_va\": \"0x{:05x}\"}}",
                gm.pool_offset,
                json_escape(&gm.package_name),
                gm.game_id,
                gm.func_va
            ));
        }
        j.push_str("\n      ],\n");

        // Inner decrypted strings
        j.push_str("      \"inner_strings\": [\n");
        for (si, s) in ma.inner_pool.strings.iter().enumerate() {
            if si > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"offset\": {}, \"ea\": \"0x{:05x}\", \"len\": {}, \"text\": \"{}\"}}",
                s.pool_offset,
                s.ea,
                s.len,
                json_escape(&s.text)
            ));
        }
        j.push_str("\n      ],\n");

        // Inner string callsites
        j.push_str("      \"inner_callsites\": [\n");
        for (ci, cs) in ma.inner_pool.callsites.iter().enumerate() {
            if ci > 0 {
                j.push_str(",\n");
            }
            j.push_str(&format!(
                "        {{\"call_va\": \"0x{:05x}\", \"func_va\": \"0x{:05x}\", \"func_name\": \"{}\", \"offset\": {}, \"text\": \"{}\"}}",
                cs.call_va,
                cs.func_va,
                json_escape(&cs.func_name),
                cs.pool_offset,
                json_escape(&cs.text)
            ));
        }
        j.push_str("\n      ]\n    }");
    }
    j.push_str("\n  ],\n");

    // Cloud feature XML bundles
    j.push_str("  \"cloud_bundles\": ");
    j.push_str(&render_cloud_rules_json(&rep.cloud_bundles));
    j.push_str("}\n");
    j
}

pub fn run_objvm_audit_cli(
    so_path: &str,
    out_dir: &str,
    out_md: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let raw = fs::read(so_path).map_err(|e| format!("failed to read '{}': {}", so_path, e))?;
    let elf =
        Elf64::parse(raw).map_err(|e| format!("failed to parse ELF64 '{}': {}", so_path, e))?;
    let fname = Path::new(so_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "libtersafe.so".into());
    let stem = fname.trim_end_matches(".so");
    let odir = Path::new(out_dir);
    let rep = run_objvm_deep_audit(&elf, &fname, odir)?;

    let md = render_objvm_deep_audit_markdown(&rep);
    let default_md = odir.join(format!("{}_objvm_deep_audit_report.md", stem));
    let target_md = out_md.map(Path::new).unwrap_or(default_md.as_path());
    atomic_write_bytes(target_md, md.as_bytes())?;

    let js = render_objvm_deep_audit_json(&rep);
    let default_js = odir.join(format!("{}_objvm_deep_audit.json", stem));
    let target_js = out_json.map(Path::new).unwrap_or(default_js.as_path());
    atomic_write_bytes(target_js, js.as_bytes())?;

    println!("=== ObjVM End-to-End Deep Audit ({}) ===", fname);
    println!(
        "  Host __ff_ prototypes enriched: {}",
        rep.enriched_ff_prototypes.len()
    );
    for m in &rep.module_audits {
        println!(
            "  [Module] {:22} | funcs={:3} inner_xor_strs={:3} callsites={:3} scanners={:2} strat_ids={:2} syscalls={}",
            m.rebuilt_so_name,
            m.total_funcs,
            m.inner_pool.strings.len(),
            m.inner_pool.callsites.len(),
            m.scanners.len(),
            m.strategy_accesses.len(),
            m.raw_syscalls.len()
        );
    }
    println!(
        "  Cloud feature XML bundles:      {} (host probes: {})",
        rep.cloud_bundles.len(),
        rep.host_probes.len()
    );
    println!("  Markdown report:                {}", target_md.display());
    println!("  JSON ledger:                    {}", target_js.display());
    Ok(())
}

pub fn run_cloud_rules_cli(
    target_path: &str,
    out_md: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let raw =
        fs::read(target_path).map_err(|e| format!("failed to read '{}': {}", target_path, e))?;
    let fname = Path::new(target_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cloud_feature.xml".into());

    let bundles = if raw.starts_with(b"\x7fELF") {
        let stem = fname.trim_end_matches(".so");
        let b = extract_cloud_feature_bundles_from_so(&raw, stem);
        if b.is_empty() {
            return Err(format!(
                "no encrypted cloud_feature.xml archives found inside '{}'",
                target_path
            ));
        }
        b
    } else {
        let txt = String::from_utf8_lossy(&raw);
        vec![parse_cloud_feature_xml(&fname, &txt)?]
    };

    if let Some(jp) = out_json {
        let js = render_cloud_rules_json(&bundles);
        atomic_write_bytes(Path::new(jp), js.as_bytes())?;
        println!("[cloud-rules] Wrote JSON -> {}", jp);
    }
    let md = render_cloud_rules_markdown(&bundles);
    let summary = format!(
        "[cloud-rules] Parsed {} bundle(s), total vendors={} -> {}",
        bundles.len(),
        bundles.iter().map(|b| b.total_vendors).sum::<usize>(),
        out_md.unwrap_or("stdout")
    );
    write_out_checked(out_md, &md, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_inner_xor_entry(seed: u8, plain: &[u8]) -> Vec<u8> {
        let len = plain.len() as u8;
        let mut acc = 0xFFu8;
        for &b in plain {
            acc ^= b;
        }
        let chk = !acc;
        let mut out = vec![seed, len ^ seed, chk ^ seed];
        let mut k = seed;
        for (j, &b) in plain.iter().enumerate() {
            out.push(b ^ k);
            let jk = ((j as u8).wrapping_add(k)) ^ 0x88;
            k = jk.wrapping_add(4);
        }
        out.push(0);
        out
    }

    #[test]
    fn test_inner_objvm_rolling_xor_roundtrip_and_tamper_rejection() {
        let mut blob = encode_inner_xor_entry(0x5A, b"FridaScaner");
        let (len, dec) = try_decrypt_inner_objvm_entry(&blob, 0).unwrap();
        assert_eq!(len, 11);
        assert_eq!(dec, "FridaScaner");

        // Corrupt 1 ciphertext byte -> checksum guard must reject!
        blob[5] ^= 0x01;
        assert!(try_decrypt_inner_objvm_entry(&blob, 0).is_none());

        // Cached runtime tag `seed == 7` must be skipped cleanly
        let mut cached = encode_inner_xor_entry(0x33, b"CommDatScaner");
        cached[0] = 7;
        assert!(try_decrypt_inner_objvm_entry(&cached, 0).is_none());
    }

    #[test]
    fn test_cloud_feature_xml_unquoted_attrs_key_b_filter_and_pseudo_c() {
        let sample_xml = r#"
        <?xml version="1.0" encoding="utf-8"?>
        <root>
            <dev name="DuoDuoYun" type=1>
                <feature type="match_part" percent=25>
                    <element type=2 key="ro.ddy.webrtc" value="none"/>
                    <element type=3 key="A" value="/system/lib64/libImgDealForDdy.so"/>
                    <element type=6 key="A" value="RedfingerRomService"/>
                    <element type=7 key="A" value="ldcloud/MessageHook"/>
                    <element type=3 key="B" value="/system/bin/random_decoy_123"/>
                </feature>
            </dev>
            <dev name="CntYun" type=1>
                <feature type="match_all">
                    <element type=9 key="DevCnt" value="30"/>
                    <element type=9 key="UserAppCnt" value="10"/>
                    <element type=9 key="SysAppCnt" value="45"/>
                </feature>
            </dev>
        </root>
        "#;
        let bundle = parse_cloud_feature_xml("unit_cloud_feature.xml", sample_xml).unwrap();
        assert_eq!(bundle.total_vendors, 2);
        assert_eq!(bundle.total_elements, 8);
        assert_eq!(bundle.active_elements, 7);
        assert_eq!(bundle.decoy_key_b_elements, 1);

        // DuoDuoYun: 4 active elements (key="B" excluded!), percent=25 -> strictly > 25% requires 2 hits (`100*2/4 = 50 > 25`, whereas `100*1/4 = 25` is NOT > 25!)
        let ddy = &bundle.vendors[0].features[0];
        assert_eq!(ddy.active_elements, 4);
        assert_eq!(ddy.decoy_key_b_elements, 1);
        assert_eq!(ddy.min_hits_required, 2);
        assert!(ddy.elements[4].is_decoy_key_b);

        // CntYun type=9 DevCnt must translate to `/proc/self/ns/mnt` st_dev > 30
        let cnt = &bundle.vendors[1].features[0];
        assert_eq!(cnt.min_hits_required, 3);
        assert!(cnt.elements[0].pseudo_c_expr.contains("/proc/self/ns/mnt"));
        assert!(cnt.elements[0].pseudo_c_expr.contains("st.st_dev > 30"));
        assert!(cnt.elements[1].pseudo_c_expr.contains("< 10"));
        assert!(cnt.elements[2].pseudo_c_expr.contains("<= 45"));
    }
}
