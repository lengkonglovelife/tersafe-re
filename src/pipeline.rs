//! Pure-Rust 4-stage unified ARM64 ELF & APK auto-recovery pipeline:
//!   Stage 0: Direct `.apk`/`.xapk` ZIP streaming, `AndroidManifest.xml` (AXML) & `META-INF/` cert
//!            extraction, `tp-assets`, `secsdk-unpack` (`mUTiVmP`), and parallel `qjbc-decompile`
//!   Stage 1: Static triage (TP unpack, exports/imports/FDEs, precise BINOBF/JPT classification,
//!            ACE/QIMEI/TPRT/Themis strings, ObjVM rebuild + recursive ObjVM sub-SO detection scan)
//!   Stage 2: Unicorn dynamic introspection with real APK package/cert/assets VFS injection
//!   Stage 3: Auto-gated binary patching (cross-stack SCCP BINOBF/JPT + 72-vec MBA + dual-state CFF)
//!   Stage 4: Atomic per-batch & top-level JSON/Markdown reports, DEX<->JNI correlation,
//!            IDAPython 9.x (`*_ida_apply_all.py`) & Ghidra (`*_ghidra_apply_all.py`) apply scripts

use crate::axml::{inspect_apk_target, sha256_hex, ApkManifestInfo};
use crate::binobf::{
    apply_indirect_patches, classify_indirect_obfuscation, emit_ida_switch_info_py, scan_binobf,
    solve_binobf_and_jpt, SwitchTableInfo,
};
use crate::cli::{atomic_write_bytes, ensure_dir_writable, ensure_no_path_conflicts};
use crate::deflat_patch::{apply_cff_patches, collect_cff_patches, fold_opaque_predicates};
use crate::detect::{render_detect_markdown, scan_detection_functions, DetectOptions};
use crate::devirt::{find_plt_targets, profile_func, scan_vm_and_cff};
use crate::dex_audit::{
    correlate_dex_with_native_exports, render_dex_jni_json, render_dex_jni_markdown,
};
use crate::elf::{bind_str, is_elf32_binary, type_str, Elf64};
use crate::emu::{
    introspect_bytes_with_apk_ctx, save_mmap_dumps, ApkMockContext, EmuIntrospection,
    RegisteredTable,
};
use crate::objvm::unpack_and_rebuild_objvm_static;
use crate::qimei::{run_qimei_analyze, scan_direct_syscalls};
use crate::strings::{find_all_decryptors, scan_and_decrypt_all};
use crate::tp_unpack::{extract_tprt_perm32, try_tp_unpack_in_memory_with_ctx, TpExternalContext};
use crate::tprt_strings::{
    auto_locate_tprt_pool, decrypt_tprt_pool, format_tprt_strings_report, DEFAULT_CACHE_VA,
    DEFAULT_DISP_VA, DEFAULT_POOL_VA, DEFAULT_TABLE_VA,
};
use crate::zip::{is_zip_or_apk_file, ZipArchive};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static BATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Tri-state batch outcome distinguishing empty batch, partial completion, and full completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStatus {
    Empty,
    Partial,
    Complete,
}

impl BatchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "EMPTY",
            Self::Partial => "PARTIAL",
            Self::Complete => "COMPLETE",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::Empty => 1,
            Self::Partial => 2,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AutoRecoverConfig<'a> {
    pub cache_dir: Option<&'a str>,
    pub only_csv: Option<&'a str>,
    pub batch_id: Option<&'a str>,
    pub pkg_override: Option<&'a str>,
    pub skip_patch: bool,
    pub raw_arm64: bool,
    pub raw_base_va: u64,
    pub jobs: Option<usize>,
    pub unicorn_lib: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct AutoRecoverOutcome {
    pub status: BatchStatus,
    pub batch_id: Option<String>,
    pub batch_dir: Option<PathBuf>,
    pub reason: Option<String>,
    pub succeeded_targets: usize,
    pub skipped_elf32: Vec<String>,
    pub failed_targets: Vec<(String, String)>,
    pub artifact_write_errors: usize,
    pub manifest_path: PathBuf,
    pub summary_md_path: PathBuf,
}

fn sanitize_batch_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--batch-id must not be empty".to_string());
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean == "." || clean == ".." {
        return Err(format!("invalid --batch-id '{}'", raw));
    }
    Ok(clean)
}

fn make_batch_id(explicit: Option<&str>, count: usize) -> Result<String, String> {
    if let Some(id) = explicit {
        return sanitize_batch_id(id);
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(format!("batch_{}_{:04}_{}so", ts_ms, seq, count))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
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

fn jni_sig(tables: &[RegisteredTable]) -> Vec<(String, String, String, u64)> {
    let mut out = Vec::new();
    for t in tables {
        for e in &t.entries {
            out.push((t.class_name.clone(), e.name.clone(), e.sig.clone(), e.fn_va));
        }
    }
    out
}

fn gate_ok(base: &EmuIntrospection, cand: &EmuIntrospection) -> bool {
    base.onload_ret == cand.onload_ret
        && jni_sig(&base.registered_natives) == jni_sig(&cand.registered_natives)
        && cand.init_errors <= base.init_errors
        && cand.onload_err.is_none() == base.onload_err.is_none()
}

fn export_named_md(
    elf: &Elf64,
    fname: &str,
    out_path: &Path,
) -> Result<(usize, usize, usize), String> {
    let plt_map = find_plt_targets(elf);
    let (pool_opt, decs) = find_all_decryptors(elf);
    let refs = pool_opt
        .map(|pb| scan_and_decrypt_all(elf, pb, &decs).0)
        .unwrap_or_default();
    let syscalls = scan_direct_syscalls(elf);

    let mut funcs_defined = Vec::new();
    let mut others_defined = Vec::new();
    let mut funcs_imported = Vec::new();
    for s in &elf.symbols {
        if s.shndx != 0 {
            if s.sym_type == 2 {
                funcs_defined.push(s);
            } else {
                others_defined.push(s);
            }
        } else {
            funcs_imported.push(s);
        }
    }
    funcs_defined.sort_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)));
    others_defined.sort_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)));
    funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

    let inits = elf.parse_init_array();
    let mut md = format!("# `{}` 完整命名函数与符号分析清单\n\n", fname);
    md.push_str(&format!(
        "- 文件大小：**{} B**\n- 导出命名函数：**{}** | 导出数据对象：**{}** | 导入外部函数：**{}** | `.eh_frame` FDE 函数总数：**{}** | `.init_array` 构造器：**{}** | 直调 `SVC #0`：**{}**\n\n",
        elf.data.len(),
        funcs_defined.len(),
        others_defined.len(),
        funcs_imported.len(),
        elf.fdes.len(),
        inits.len(),
        syscalls.len()
    ));

    if !inits.is_empty() {
        md.push_str(
            "## 一、`.init_array` / `DT_INIT` 构造器函数\n\n| # | 槽位 VA | 函数 VA | 符号 / 备注 |\n|---:|---|---|---|\n",
        );
        for (i, (sva, fva)) in inits.iter().enumerate() {
            let nm = elf
                .addr_to_name
                .get(fva)
                .cloned()
                .unwrap_or_else(|| format!("init_ctor_{}", i));
            let slot_s = if *sva == 0 {
                "`DT_INIT`".into()
            } else {
                format!("`0x{:08x}`", sva)
            };
            md.push_str(&format!(
                "| {} | {} | `0x{:08x}` | `{}` |\n",
                i + 1,
                slot_s,
                fva,
                nm
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## 二、全部导出命名函数（共 {} 个）\n\n| # | VA | Size | Bind | 保护标签 | BR | CSEL | 名称 |\n|---:|---|---:|---|---|---:|---:|---|\n",
        funcs_defined.len()
    ));
    for (i, s) in funcs_defined.iter().enumerate() {
        let fde = elf
            .find_func_by_va(s.value)
            .cloned()
            .unwrap_or(crate::elf::FdeFunc {
                start: s.value,
                end: s.value + s.size.max(4),
                size: s.size.max(4),
            });
        let p = profile_func(elf, &fde, &plt_map, &refs);
        md.push_str(&format!(
            "| {} | `0x{:08x}` | {} | {} | `{}` | {} | {} | `{}` |\n",
            i + 1,
            s.value,
            fde.size,
            bind_str(s.bind),
            p.tag,
            p.br_count,
            p.csel_count,
            s.name
        ));
    }

    if !others_defined.is_empty() {
        md.push_str(&format!(
            "\n## 三、导出全局数据对象（共 {} 个）\n\n| # | VA | Size | Type | Bind | 名称 |\n|---:|---|---:|---|---|---|\n",
            others_defined.len()
        ));
        for (i, s) in others_defined.iter().enumerate() {
            md.push_str(&format!(
                "| {} | `0x{:08x}` | {} | {} | {} | `{}` |\n",
                i + 1,
                s.value,
                s.size,
                type_str(s.sym_type),
                bind_str(s.bind),
                s.name
            ));
        }
    }

    if !syscalls.is_empty() {
        md.push_str(&format!(
            "\n## 四、直调 `SVC #0` 内联系统调用点（共 {} 处）\n\n| # | 指令 VA | 所属函数 | NR (`x8`) | Linux ARM64 系统调用 |\n|---:|---|---|---:|---|\n",
            syscalls.len()
        ));
        for (i, h) in syscalls.iter().take(200).enumerate() {
            let nr_s = if h.nr == u32::MAX {
                "dynamic".to_string()
            } else {
                h.nr.to_string()
            };
            md.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n",
                i + 1,
                h.insn_va,
                h.func_va,
                nr_s,
                h.sys_name
            ));
        }
    }

    md.push_str(&format!(
        "\n## 五、全部外部导入符号（共 {} 个）\n\n| # | Type | Bind | 符号名 |\n|---:|---|---|---|\n",
        funcs_imported.len()
    ));
    for (i, s) in funcs_imported.iter().enumerate() {
        md.push_str(&format!(
            "| {} | {} | {} | `{}` |\n",
            i + 1,
            type_str(s.sym_type),
            bind_str(s.bind),
            s.name
        ));
    }

    atomic_write_bytes(out_path, md.as_bytes())?;
    Ok((funcs_defined.len(), funcs_imported.len(), elf.fdes.len()))
}

enum SoInputItem {
    Disk(PathBuf),
    Memory {
        display_path: String,
        file_name: String,
        bytes: Vec<u8>,
    },
}

impl SoInputItem {
    fn display_path(&self) -> String {
        match self {
            Self::Disk(p) => p.to_string_lossy().into_owned(),
            Self::Memory { display_path, .. } => display_path.clone(),
        }
    }

    fn file_name(&self) -> String {
        match self {
            Self::Disk(p) => p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown.so".into()),
            Self::Memory { file_name, .. } => file_name.clone(),
        }
    }

    fn stem(&self) -> String {
        let fnm = self.file_name();
        fnm.strip_suffix(".so").unwrap_or(&fnm).to_string()
    }

    fn load_bytes(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Disk(p) => {
                fs::read(p).map_err(|e| format!("failed to read '{}': {}", p.display(), e))
            }
            Self::Memory { bytes, .. } => Ok(bytes.clone()),
        }
    }
}

struct PipelineRecord {
    file: String,
    name: String,
    size: usize,
    br_total: usize,
    svc_total: usize,
    obf_kind: &'static str,
    is_binobf: bool,
    onload_ret: Option<u64>,
    reg_tables: Vec<RegisteredTable>,
    static_java_exports: Vec<(String, u64)>,
    mmap_regions: Vec<(u64, u64)>,
    threads_spawned: Vec<(String, u64, u64)>,
    ind_resolved: usize,
    ind_patched: usize,
    opaque_folded: usize,
    cff_funcs_kept: usize,
    cff_patches_kept: usize,
    cff_funcs_skipped: usize,
    detection_funcs: usize,
    objvm_detection_funcs: usize,
    gate_status: String,
    patched_so: Option<String>,
    ida_script: Option<String>,
    ghidra_script: Option<String>,
    stage_notes: Vec<(String, String)>,
    write_errors: Vec<String>,
}

enum TargetProcessOutcome {
    Processed(Box<PipelineRecord>, String),
    SkippedElf32(String, String),
    Failed(String, String),
}

struct SharedJobEnv<'a> {
    out_dir: &'a Path,
    cache_dir: &'a Path,
    pkg_name: &'a str,
    assets_dir: Option<&'a str>,
    apk_mock_ctx: &'a ApkMockContext,
    tp_ext_ctx: &'a TpExternalContext,
    skip_patch: bool,
    raw_arm64: bool,
    raw_base_va: u64,
    unicorn_lib: Option<&'a str>,
}

fn process_one_target(item: &SoInputItem, env: &SharedJobEnv<'_>) -> TargetProcessOutcome {
    let disp = item.display_path();
    let name = item.file_name();
    let stem = item.stem();
    let mut log = String::new();

    let mut raw = match item.load_bytes() {
        Ok(b) => b,
        Err(e) => return TargetProcessOutcome::Failed(disp, e),
    };

    if !env.raw_arm64 && is_elf32_binary(&raw) {
        log.push_str(&format!(
            "\n[~] Skipping {} ({} B): 32-bit ELF32 (ARM32/x86) binary\n",
            name,
            raw.len()
        ));
        return TargetProcessOutcome::SkippedElf32(name, log);
    }

    let size = raw.len();
    log.push_str(&format!("\n[+] Processing {} ({} B)\n", name, size));

    let mut stage_notes = Vec::new();
    let mut write_errors = Vec::new();

    if !env.raw_arm64 {
        let disk_tp_ctx;
        let tp_ctx = match item {
            SoInputItem::Disk(p) if env.tp_ext_ctx.tpinfo_tp.is_none() => {
                disk_tp_ctx = TpExternalContext::from_so_disk_path(p);
                &disk_tp_ctx
            }
            _ => env.tp_ext_ctx,
        };
        if let Some(tp_sum) = try_tp_unpack_in_memory_with_ctx(&mut raw, &name, tp_ctx) {
            log.push_str(&format!(
                "  TP Static Unpack: seed=0x{:08x} xor=0x{:02x} rodata=0x{:x}B dis12imp={}/{} init_array=0x{:x}({})\n",
                tp_sum.key_seed,
                tp_sum.xor_key,
                tp_sum.rodata_size,
                tp_sum.dis12imp_shifted_imports,
                tp_sum.dis12imp_total_rela,
                tp_sum.orig_init_array_rva,
                tp_sum.orig_init_array_count
            ));
            let up_path = env
                .cache_dir
                .join(format!("{}_tp_static_unpacked.so", stem));
            match atomic_write_bytes(&up_path, &raw) {
                Ok(()) => stage_notes.push((
                    "tp_static_unpack".into(),
                    format!(
                        "seed=0x{:08x}, xor=0x{:02x}, rodata=0x{:x}B, dis12imp={}/{}, init_array=0x{:x}({}) -> {}",
                        tp_sum.key_seed,
                        tp_sum.xor_key,
                        tp_sum.rodata_size,
                        tp_sum.dis12imp_shifted_imports,
                        tp_sum.dis12imp_total_rela,
                        tp_sum.orig_init_array_rva,
                        tp_sum.orig_init_array_count,
                        up_path.display()
                    ),
                )),
                Err(e) => {
                    stage_notes.push(("tp_static_unpack_error".into(), e.clone()));
                    write_errors.push(e);
                }
            }
        }
    }

    let elf = if env.raw_arm64 {
        match Elf64::from_raw_arm64(raw.clone(), env.raw_base_va) {
            Ok(e) => e,
            Err(err) => return TargetProcessOutcome::Failed(disp, err),
        }
    } else {
        match Elf64::parse(raw.clone()) {
            Ok(e) => e,
            Err(err) => {
                return TargetProcessOutcome::Failed(
                    disp,
                    format!("failed to parse ELF64 '{}': {}", name, err),
                )
            }
        }
    };

    let static_java_exports: Vec<(String, u64)> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.name.starts_with("Java_"))
        .map(|s| (s.name.clone(), s.value))
        .collect();

    // ── Stage 1: Static triage ──
    let named_md = env.out_dir.join(format!("{}_named_functions.md", stem));
    match export_named_md(&elf, &name, &named_md) {
        Ok((n_exp, n_imp, n_fde)) => {
            stage_notes.push((
                "export_named".into(),
                format!("exports={}, imports={}, fdes={}", n_exp, n_imp, n_fde),
            ));
        }
        Err(e) => {
            stage_notes.push(("export_named_error".into(), e.clone()));
            write_errors.push(e);
        }
    }

    let vm_st = scan_vm_and_cff(&elf);
    let br_total = vm_st.total_br;
    let svc_total = vm_st.total_svc;

    // Pre-solve indirect branches once so classification, patching, IDA, and Ghidra share exact results
    let b_scan = scan_binobf(&elf);
    let pre_solved = if br_total > 0 || vm_st.total_blr > 0 {
        Some(solve_binobf_and_jpt(&elf))
    } else {
        None
    };
    let (obf_kind, is_binobf) = match &pre_solved {
        Some(sol) => classify_indirect_obfuscation(&b_scan, sol),
        None => ("NONE", false),
    };
    if br_total > 0 {
        let pct = (b_scan.arith_br as f64) * 100.0 / (b_scan.total_br.max(1) as f64);
        stage_notes.push((
            "binobf_scan".into(),
            format!(
                "kind={}, BR={}, ADD/SUB+BR={} ({:.1}%), full_chain={}, resolved={}",
                obf_kind,
                b_scan.total_br,
                b_scan.arith_br,
                pct,
                b_scan.full_chain_br,
                pre_solved.as_ref().map_or(0, |s| s.resolved.len())
            ),
        ));
    }

    if name.to_ascii_lowercase().contains("qimei") {
        let qf = env.out_dir.join(format!("{}_qimei_funcs.md", stem));
        let qr = env.out_dir.join(format!("{}_qimei_report.md", stem));
        match run_qimei_analyze(&elf, &name, None, None, qf.to_str(), qr.to_str()) {
            Ok(()) => stage_notes.push(("qimei_analyze".into(), qr.to_string_lossy().into_owned())),
            Err(e) => {
                stage_notes.push(("qimei_analyze_error".into(), e.clone()));
                write_errors.push(e);
            }
        }
    }

    let (ace_pool_opt, ace_decs) = find_all_decryptors(&elf);
    if let Some(pool_base) = ace_pool_opt {
        if !ace_decs.is_empty() {
            let (refs, _wrappers) = scan_and_decrypt_all(&elf, pool_base, &ace_decs);
            let ok = refs.iter().filter(|r| r.checksum_ok).count();
            let s_txt = env.out_dir.join(format!("{}_decrypted_strings.txt", stem));
            let mut buf = format!(
                "# {} Decrypted Strings (pool=0x{:08x}, decryptors={})\n\n",
                name,
                pool_base,
                ace_decs.len()
            );
            for r in &refs {
                buf.push_str(&format!(
                    "0x{:08x} [id={:5} ok={}] {:?}\n",
                    r.call_va,
                    r.str_id,
                    if r.checksum_ok { "Y" } else { "N" },
                    r.text
                ));
            }
            match atomic_write_bytes(&s_txt, buf.as_bytes()) {
                Ok(()) => stage_notes.push((
                    "decrypt_strings".into(),
                    format!(
                        "pool=0x{:08x}, decryptors={}, resolved={}, ok={}",
                        pool_base,
                        ace_decs.len(),
                        refs.len(),
                        ok
                    ),
                )),
                Err(e) => {
                    stage_notes.push(("decrypt_strings_error".into(), e.clone()));
                    write_errors.push(e);
                }
            }
        }
    }

    if name == "libtprt.so" || auto_locate_tprt_pool(&elf).is_some() {
        let (disp_va, pool_va, cache_va, table_va) = auto_locate_tprt_pool(&elf).unwrap_or((
            DEFAULT_DISP_VA,
            DEFAULT_POOL_VA,
            DEFAULT_CACHE_VA,
            DEFAULT_TABLE_VA,
        ));
        if let Ok(tres) = decrypt_tprt_pool(&elf, disp_va, pool_va, table_va) {
            let t_txt = env.out_dir.join(format!("{}_decrypted_strings.txt", stem));
            let report =
                format_tprt_strings_report(&name, disp_va, pool_va, cache_va, table_va, &tres);
            match atomic_write_bytes(&t_txt, report.as_bytes()) {
                Ok(()) => stage_notes.push((
                    "tprt_strings".into(),
                    format!(
                        "disp=0x{:08x}, static={}/{}, total_unique={}",
                        disp_va,
                        tres.static_ok,
                        tres.unique_static_ids,
                        tres.entries.len()
                    ),
                )),
                Err(e) => {
                    stage_notes.push(("tprt_strings_error".into(), e.clone()));
                    write_errors.push(e);
                }
            }
        }
    }

    // ── Stage 1A-Themis: TapTap/XD Themis string pool & embedded DEX extraction ──
    let themis_strs = crate::themis::decrypt_themis_strings(&elf);
    let themis_dexes = crate::themis::find_embedded_dex_payloads(&elf);
    if !themis_strs.is_empty() || !themis_dexes.is_empty() {
        let th_md = env.out_dir.join(format!("{}_themis_strings.md", stem));
        let th_text = crate::themis::format_themis_report(&name, &themis_strs, &themis_dexes);
        let mut dex_saved = 0usize;
        for (di, dx) in themis_dexes.iter().enumerate() {
            let dex_out = env.out_dir.join(format!("{}_embedded_{}.dex", stem, di));
            match atomic_write_bytes(
                &dex_out,
                &elf.data[dx.file_offset..dx.file_offset + dx.size],
            ) {
                Ok(()) => dex_saved += 1,
                Err(e) => write_errors.push(e),
            }
        }
        match atomic_write_bytes(&th_md, th_text.as_bytes()) {
            Ok(()) => stage_notes.push((
                "themis_recover".into(),
                format!("strings={}, embedded_dex={}", themis_strs.len(), dex_saved),
            )),
            Err(e) => {
                stage_notes.push(("themis_recover_error".into(), e.clone()));
                write_errors.push(e);
            }
        }
    }

    // ── Stage 1B-ObjVM: Pure-static ObjVM rebuild + automatic recursive detection scan on rebuilt SOs ──
    let mut objvm_detection_funcs = 0usize;
    let objvm_sub = env.out_dir.join(format!("{}_objvm_static", stem));
    match unpack_and_rebuild_objvm_static(&elf, &objvm_sub, &stem) {
        Ok(ov_rep) => {
            if !ov_rep.rebuilt.is_empty() {
                for r_so_path in &ov_rep.rebuilt_so_paths {
                    if let Ok(r_bytes) = fs::read(r_so_path) {
                        if let Ok(r_elf) = Elf64::parse(r_bytes) {
                            let r_name = r_so_path
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "rebuilt.so".into());
                            let r_stem = r_name.trim_end_matches(".so");
                            let _ = export_named_md(
                                &r_elf,
                                &r_name,
                                &objvm_sub.join(format!("{}_named_functions.md", r_stem)),
                            );
                            let sub_det = scan_detection_functions(
                                &r_elf,
                                &r_name,
                                &DetectOptions::default(),
                            );
                            objvm_detection_funcs += sub_det.functions.len();
                            if !sub_det.functions.is_empty() {
                                if let Err(e) = atomic_write_bytes(
                                    &objvm_sub.join(format!("{}_detection_report.md", r_stem)),
                                    render_detect_markdown(&sub_det).as_bytes(),
                                ) {
                                    write_errors.push(e);
                                }
                            }
                        }
                    }
                }
                let summary = ov_rep
                    .rebuilt
                    .iter()
                    .map(|r| {
                        format!(
                            "{}({}fn/{}insn)",
                            r.rebuilt_so_name, r.internal_funcs, r.total_insns
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                // Emit deep ObjVM + __ff_ + cloud_feature.xml end-to-end audit artifacts
                let flavor = crate::objvm_audit::detect_host_flavor(&elf);
                let enriched_ff = crate::objvm_audit::enrich_host_ff_prototypes(
                    &elf,
                    &ov_rep.host_ff_tables,
                    &ov_rep.ff_prototypes,
                );
                let mut mod_audits = Vec::new();
                for (ri, r_so_path) in ov_rep.rebuilt_so_paths.iter().enumerate() {
                    if let Ok(r_bytes) = fs::read(r_so_path) {
                        if let Ok(r_elf) = Elf64::parse(r_bytes) {
                            let m_nm = ov_rep
                                .rebuilt
                                .get(ri)
                                .map(|x| x.archive_name.as_str())
                                .unwrap_or("vm.img");
                            let s_nm = ov_rep
                                .rebuilt
                                .get(ri)
                                .map(|x| x.rebuilt_so_name.as_str())
                                .unwrap_or("vm_rebuilt.so");
                            mod_audits.push(crate::objvm_audit::analyze_rebuilt_objvm_module(
                                &r_elf, m_nm, s_nm, flavor,
                            ));
                        }
                    }
                }
                let cloud_bundles =
                    crate::objvm_audit::extract_cloud_feature_bundles_from_so(&elf.data, &stem);
                let host_probes = crate::objvm_audit::scan_host_complementary_probes(&elf);
                let deep_rep = crate::objvm_audit::ObjVmDeepAuditReport {
                    host_file_name: name.clone(),
                    is_tprt_host: flavor == crate::objvm_audit::HostFlavor::Tprt,
                    static_unpack: ov_rep.clone(),
                    enriched_ff_prototypes: enriched_ff,
                    module_audits: mod_audits,
                    cloud_bundles,
                    host_probes,
                };
                if let Err(e) = atomic_write_bytes(
                    &objvm_sub.join(format!("{}_objvm_deep_audit_report.md", stem)),
                    crate::objvm_audit::render_objvm_deep_audit_markdown(&deep_rep).as_bytes(),
                ) {
                    write_errors.push(e);
                }
                if let Err(e) = atomic_write_bytes(
                    &objvm_sub.join(format!("{}_objvm_deep_audit.json", stem)),
                    crate::objvm_audit::render_objvm_deep_audit_json(&deep_rep).as_bytes(),
                ) {
                    write_errors.push(e);
                }
                if let Err(e) = atomic_write_bytes(
                    &objvm_sub.join(format!("{}_ida9_deep_audit.py", stem)),
                    crate::objvm_audit::render_objvm_deep_ida9_py(&deep_rep).as_bytes(),
                ) {
                    write_errors.push(e);
                }
                let total_ff: usize = ov_rep.host_ff_tables.iter().map(|t| t.entries.len()).sum();
                log.push_str(&format!(
                    "  ObjVM Static: rebuilt {} native SO(s) [{}], host_ff={}, protos={}, objvm_det_funcs={}, xmls={}\n",
                    ov_rep.rebuilt.len(),
                    summary,
                    total_ff,
                    ov_rep.ff_prototypes.len(),
                    objvm_detection_funcs,
                    ov_rep.decrypted_xmls.len()
                ));
                stage_notes.push((
                    "objvm_static_rebuild".into(),
                    format!(
                        "modules=[{}], host_ff={}, protos={}, objvm_detect_funcs={}, xmls={}",
                        summary,
                        total_ff,
                        ov_rep.ff_prototypes.len(),
                        objvm_detection_funcs,
                        ov_rep.decrypted_xmls.len()
                    ),
                ));
            }
        }
        Err(e) if !e.contains("no embedded PKZIP") => {
            stage_notes.push(("objvm_static_error".into(), e.clone()));
            write_errors.push(e);
        }
        Err(_) => {}
    }

    // ── Stage 2: Unicorn dynamic introspection with real APK package, cert & assets VFS ──
    let is_deep = name.starts_with("libtersafe")
        || !ace_decs.is_empty()
        || elf.dt_init.is_some()
        || !themis_strs.is_empty();
    let base_emu = if env.raw_arm64 {
        None
    } else {
        match introspect_bytes_with_apk_ctx(
            &raw,
            is_deep,
            env.pkg_name,
            env.assets_dir,
            Some(env.apk_mock_ctx),
            &[],
            false,
            is_deep,
            is_deep,
            env.unicorn_lib,
        ) {
            Ok(r) => {
                let total_jni: usize = r.registered_natives.iter().map(|t| t.entries.len()).sum();
                log.push_str(&format!(
                    "  Unicorn [pkg={}]: onload_ret={} reg_tables={} total_jni={} init_strs={} mmap_dumps={} unpacked_diff={}B\n",
                    env.pkg_name,
                    r.onload_ret
                        .map(|v| format!("0x{:x}", v))
                        .unwrap_or_else(|| "None".into()),
                    r.registered_natives.len(),
                    total_jni,
                    r.init_decrypted_strings.len(),
                    r.mmap_dumps.len(),
                    r.unpacked_changed_bytes
                ));
                if !r.init_decrypted_strings.is_empty() {
                    let init_md = env
                        .out_dir
                        .join(format!("{}_init_decrypted_strings.md", stem));
                    let mut ibuf = format!(
                        "# `{}` `.init_array` 动态解密 `.data`/`.bss` 字符串清单\n\n- 动态解密字符串数：**{}**\n- 全局指针槽引用数：**{}**\n\n| # | VA | 明文内容 |\n|---:|---|---|\n",
                        name,
                        r.init_decrypted_strings.len(),
                        r.init_string_ptrs.len()
                    );
                    for (idx, (sva, stxt)) in r.init_decrypted_strings.iter().enumerate() {
                        ibuf.push_str(&format!(
                            "| {} | `0x{:08x}` | `{}` |\n",
                            idx + 1,
                            sva,
                            stxt.replace('`', "'").replace('|', "\\|")
                        ));
                    }
                    match atomic_write_bytes(&init_md, ibuf.as_bytes()) {
                        Ok(()) => stage_notes.push((
                            "unicorn_init_strings".into(),
                            format!(
                                "strings={}, ptr_slots={}",
                                r.init_decrypted_strings.len(),
                                r.init_string_ptrs.len()
                            ),
                        )),
                        Err(e) => {
                            stage_notes.push(("unicorn_init_strings_error".into(), e.clone()));
                            write_errors.push(e);
                        }
                    }
                }
                if let Some(ref unpacked_bytes) = r.unpacked_elf {
                    let up_path = env.cache_dir.join(format!("{}_unpacked.so", stem));
                    match atomic_write_bytes(&up_path, unpacked_bytes) {
                        Ok(()) => stage_notes.push((
                            "self_unpacked".into(),
                            format!(
                                "changed={} B -> {}",
                                r.unpacked_changed_bytes,
                                up_path.display()
                            ),
                        )),
                        Err(e) => {
                            stage_notes.push(("self_unpacked_error".into(), e.clone()));
                            write_errors.push(e);
                        }
                    }
                }
                if !r.mmap_dumps.is_empty() || !r.objvm_containers.is_empty() {
                    let jit_dir = env.out_dir.join(format!("{}_jit_dumps", stem));
                    match save_mmap_dumps(&r, &jit_dir, &stem) {
                        Ok(nd) => stage_notes.push((
                            "mmap_jit_dumps".into(),
                            format!(
                                "{} regions, {} objvm containers -> {}",
                                nd,
                                r.objvm_containers.len(),
                                jit_dir.display()
                            ),
                        )),
                        Err(e) => {
                            stage_notes.push(("mmap_jit_dumps_error".into(), e.clone()));
                            write_errors.push(e);
                        }
                    }
                }
                Some(r)
            }
            Err(e) => {
                log.push_str(&format!("  Unicorn skipped/error: {}\n", e));
                None
            }
        }
    };

    // ── Stage 2B: Automatic detection function scan ──
    let mut det_opts = DetectOptions::default();
    if let Some(ref b) = base_emu {
        det_opts.extra_va_strings = b.init_decrypted_strings.clone();
        det_opts.extra_ptr_strings = b.init_string_ptrs.clone();
    }
    let det_rep = scan_detection_functions(&elf, &name, &det_opts);
    let detection_funcs = det_rep.functions.len();
    if detection_funcs > 0 {
        let det_md = env.out_dir.join(format!("{}_detection_report.md", stem));
        match atomic_write_bytes(&det_md, render_detect_markdown(&det_rep).as_bytes()) {
            Ok(()) => stage_notes.push((
                "detect_scan".into(),
                format!(
                    "matched={}, objvm_sub_matched={}, src={}",
                    detection_funcs, objvm_detection_funcs, det_rep.string_source
                ),
            )),
            Err(e) => {
                stage_notes.push(("detect_scan_error".into(), e.clone()));
                write_errors.push(e);
            }
        }
    }

    // ── Stage 3: Auto-gated binary patching (recorded ONLY if disk write succeeds!) ──
    let ind_resolved = pre_solved.as_ref().map_or(0, |s| s.resolved.len());
    let mut ind_patched = 0usize;
    let resolved_edges: BTreeMap<u64, Vec<u64>> = pre_solved
        .as_ref()
        .map(|s| s.resolved.clone())
        .unwrap_or_default();
    let resolved_blrs: BTreeMap<u64, u64> = pre_solved
        .as_ref()
        .map(|s| s.resolved_blr.clone())
        .unwrap_or_default();
    let switch_tables: Vec<SwitchTableInfo> = pre_solved
        .as_ref()
        .map(|s| s.switch_tables.clone())
        .unwrap_or_default();

    let mut opaque_folded = 0usize;
    let mut cff_funcs_kept = 0usize;
    let mut cff_patches_kept = 0usize;
    let mut cff_funcs_skipped = 0usize;
    let mut gate_status = if env.skip_patch { "SKIPPED" } else { "PASS" }.to_string();
    let mut patched_so_path = None;

    if !env.skip_patch {
        let mut buf = raw.clone();

        if let Some(ref sol) = pre_solved {
            ind_patched = apply_indirect_patches(&elf, sol, &mut buf);
        }

        // Gate MBA/BCF opaque predicate folding against Unicorn baseline if available
        let mut trial_opq = buf.clone();
        let cand_opq = fold_opaque_predicates(&elf, &mut trial_opq);
        if cand_opq > 0 {
            let opq_ok = match &base_emu {
                Some(b) => introspect_bytes_with_apk_ctx(
                    &trial_opq,
                    is_deep,
                    env.pkg_name,
                    env.assets_dir,
                    Some(env.apk_mock_ctx),
                    &[],
                    false,
                    is_deep,
                    false,
                    env.unicorn_lib,
                )
                .map(|cand| gate_ok(b, &cand))
                .unwrap_or(false),
                None => true,
            };
            if opq_ok {
                buf = trial_opq;
                opaque_folded = cand_opq;
            }
        }

        let folded_snapshot = buf.clone();
        let cff_funcs = collect_cff_patches(&elf, &folded_snapshot);
        for fp in cff_funcs {
            let mut trial = buf.clone();
            apply_cff_patches(&elf, &fp.patches, &mut trial);
            let ok = match &base_emu {
                Some(b) => introspect_bytes_with_apk_ctx(
                    &trial,
                    is_deep,
                    env.pkg_name,
                    env.assets_dir,
                    Some(env.apk_mock_ctx),
                    &[],
                    false,
                    is_deep,
                    false,
                    env.unicorn_lib,
                )
                .map(|cand| gate_ok(b, &cand))
                .unwrap_or(false),
                None => true,
            };
            if ok {
                buf = trial;
                cff_funcs_kept += 1;
                cff_patches_kept += fp.patches.len();
            } else if !fp.uncond_only_patches.is_empty()
                && fp.uncond_only_patches.len() < fp.patches.len()
            {
                let mut trial_u = buf.clone();
                apply_cff_patches(&elf, &fp.uncond_only_patches, &mut trial_u);
                let ok_u = match &base_emu {
                    Some(b) => introspect_bytes_with_apk_ctx(
                        &trial_u,
                        is_deep,
                        env.pkg_name,
                        env.assets_dir,
                        Some(env.apk_mock_ctx),
                        &[],
                        false,
                        is_deep,
                        false,
                        env.unicorn_lib,
                    )
                    .map(|cand| gate_ok(b, &cand))
                    .unwrap_or(false),
                    None => true,
                };
                if ok_u {
                    buf = trial_u;
                    cff_funcs_kept += 1;
                    cff_patches_kept += fp.uncond_only_patches.len();
                } else {
                    cff_funcs_skipped += 1;
                }
            } else {
                cff_funcs_skipped += 1;
            }
        }

        if let Some(ref b) = base_emu {
            match introspect_bytes_with_apk_ctx(
                &buf,
                is_deep,
                env.pkg_name,
                env.assets_dir,
                Some(env.apk_mock_ctx),
                &[],
                false,
                is_deep,
                false,
                env.unicorn_lib,
            ) {
                Ok(final_emu) => {
                    if !gate_ok(b, &final_emu) {
                        gate_status = "FAIL".to_string();
                    }
                }
                Err(_) => gate_status = "FAIL".to_string(),
            }
        } else {
            gate_status = "STATIC_ONLY".to_string();
        }

        let ext = if env.raw_arm64 { "bin" } else { "so" };
        let pso = env.cache_dir.join(format!("{}_auto_patched.{}", stem, ext));
        match atomic_write_bytes(&pso, &buf) {
            Ok(()) => {
                patched_so_path = Some(pso.to_string_lossy().into_owned());
            }
            Err(e) => {
                gate_status = "WRITE_FAIL".to_string();
                write_errors.push(e);
            }
        }
        log.push_str(&format!(
            "  Patch: kind={} ind_br={}/{} opaque={} cff_kept={}({}) skipped={} gate={}\n",
            obf_kind,
            ind_patched,
            ind_resolved,
            opaque_folded,
            cff_funcs_kept,
            cff_patches_kept,
            cff_funcs_skipped,
            gate_status
        ));
    }

    // ── Stage 4: IDAPython 9.x & Ghidra script generation (recorded ONLY on disk write success) ──
    let ida_py_path = env.out_dir.join(format!("{}_ida_apply_all.py", stem));
    let mut py = format!(
        "# Auto-generated by tersafe-re v{} (pure Rust)\nimport ida_name, ida_xref, idc\n\n# 1. Dynamic RegisterNatives\n",
        env!("CARGO_PKG_VERSION")
    );
    let reg_tables = base_emu
        .as_ref()
        .map(|b| b.registered_natives.clone())
        .unwrap_or_default();
    for t in &reg_tables {
        let cp = t.class_name.replace(['/', '$'], "_");
        for e in &t.entries {
            if e.fn_va > 0 && e.fn_va < 0x1000_0000 {
                let safe_fn: String = format!("Java_{}_{}", cp, e.name)
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                py.push_str(&format!(
                    "ida_name.set_name(0x{:08x}, \"{}\", ida_name.SN_NOWARN | ida_name.SN_FORCE)\n",
                    e.fn_va,
                    json_escape(&safe_fn)
                ));
                py.push_str(&format!(
                    "idc.set_cmt(0x{:08x}, \"JNI {}.{}\", 1)\n",
                    e.fn_va,
                    json_escape(&t.class_name),
                    json_escape(&e.name)
                ));
            }
        }
    }
    py.push_str("\n# 2. Resolved BINOBF / JPT indirect branch xrefs\nEDGES = {\n");
    for (br, tgts) in &resolved_edges {
        let ts = tgts
            .iter()
            .map(|t| format!("0x{:08x}", t))
            .collect::<Vec<_>>()
            .join(", ");
        py.push_str(&format!("    0x{:08x}: [{}],\n", br, ts));
    }
    py.push_str("}\nfor br, tgts in EDGES.items():\n    idc.set_cmt(br, 'IND_BR -> ' + ', '.join(f'0x{t:08x}' for t in tgts), 0)\n    for t in tgts:\n        ida_xref.add_cref(br, t, ida_xref.fl_JN | ida_xref.XREF_USER)\n");
    py.push_str(&emit_ida_switch_info_py(&switch_tables));
    if let Some(ref b) = base_emu {
        for (i, td) in b.thread_details.iter().enumerate() {
            if let Some(rva) = td.run_fn_va {
                py.push_str(&format!(
                    "ida_name.set_name(0x{:08x}, \"tersafe_runtime_thread_run_{}_{:x}\", ida_name.SN_NOWARN | ida_name.SN_FORCE)\n",
                    rva, i, rva
                ));
            }
        }
        if !b.init_decrypted_strings.is_empty() {
            py.push_str(
                "\n# 2B. Unicorn .init_array decrypted .data/.bss strings\nimport ida_bytes\nINIT_STRS = [\n",
            );
            for (sva, stxt) in b.init_decrypted_strings.iter().take(400) {
                py.push_str(&format!(
                    "    (0x{:08x}, \"{}\"),\n",
                    sva,
                    json_escape(stxt)
                ));
            }
            py.push_str("]\nfor sva, stxt in INIT_STRS:\n    idc.set_cmt(sva, f'INIT_DEC: {stxt}', 1)\n    raw_b = stxt.encode('utf-8', 'ignore') + b'\\x00'\n    if ida_bytes.is_loaded(sva):\n        ida_bytes.patch_bytes(sva, raw_b)\n        ida_bytes.create_strlit(sva, len(raw_b), 0)\n");
        }
    }
    if !det_rep.functions.is_empty() {
        py.push_str(
            "\n# 3. Auto-detected security / anti-cheat functions\nimport ida_funcs\nDETECTIONS = [\n",
        );
        for df in det_rep.functions.iter().take(250) {
            let cats = df.categories.join(" | ");
            let rename_flag = if df.export_name.is_empty() {
                "True"
            } else {
                "False"
            };
            py.push_str(&format!(
                "    (0x{:08x}, \"{}\", {}, \"[DETECTION: {}]\"),\n",
                df.va,
                json_escape(&df.suggested_name),
                rename_flag,
                json_escape(&cats)
            ));
        }
        py.push_str("]\nfor ea, dname, do_rename, dcmt in DETECTIONS:\n    if not ida_funcs.get_func(ea):\n        ida_funcs.add_func(ea)\n    if do_rename:\n        ida_name.set_name(ea, dname, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n    idc.set_func_cmt(ea, dcmt, 1)\n");
    }
    py.push_str(&format!(
        "print('Applied all auto-recovered names & xrefs for {}')\n",
        json_escape(&name)
    ));

    let ida_script_recorded = match atomic_write_bytes(&ida_py_path, py.as_bytes()) {
        Ok(()) => Some(ida_py_path.to_string_lossy().into_owned()),
        Err(e) => {
            write_errors.push(e);
            None
        }
    };

    // Unified Ghidra apply script (`<stem>_ghidra_apply_all.py`)
    let ghidra_py_path = env.out_dir.join(format!("{}_ghidra_apply_all.py", stem));
    let mut gpy = crate::binobf::emit_ghidra_indirect_py(&name, &resolved_edges, &resolved_blrs);
    if !det_rep.functions.is_empty() {
        gpy.push('\n');
        gpy.push_str(&crate::detect::render_detect_ghidra_py(&det_rep));
    }
    let ghidra_script_recorded = match atomic_write_bytes(&ghidra_py_path, gpy.as_bytes()) {
        Ok(()) => Some(ghidra_py_path.to_string_lossy().into_owned()),
        Err(e) => {
            write_errors.push(e);
            None
        }
    };

    TargetProcessOutcome::Processed(
        Box::new(PipelineRecord {
            file: disp,
            name,
            size,
            br_total,
            svc_total,
            obf_kind,
            is_binobf,
            onload_ret: base_emu.as_ref().and_then(|b| b.onload_ret),
            reg_tables,
            static_java_exports,
            mmap_regions: base_emu
                .as_ref()
                .map(|b| b.mmap_regions.clone())
                .unwrap_or_default(),
            threads_spawned: base_emu
                .as_ref()
                .map(|b| b.threads_spawned.clone())
                .unwrap_or_default(),
            ind_resolved,
            ind_patched,
            opaque_folded,
            cff_funcs_kept,
            cff_patches_kept,
            cff_funcs_skipped,
            detection_funcs,
            objvm_detection_funcs,
            gate_status,
            patched_so: patched_so_path,
            ida_script: ida_script_recorded,
            ghidra_script: ghidra_script_recorded,
            stage_notes,
            write_errors,
        }),
        log,
    )
}

fn format_json(recs: &[PipelineRecord]) -> String {
    let mut j = String::from("[\n");
    for (ri, r) in recs.iter().enumerate() {
        j.push_str("  {\n");
        j.push_str(&format!("    \"file\": \"{}\",\n", json_escape(&r.file)));
        j.push_str(&format!("    \"name\": \"{}\",\n", json_escape(&r.name)));
        j.push_str(&format!("    \"size\": {},\n", r.size));
        j.push_str(&format!("    \"br_total\": {},\n", r.br_total));
        j.push_str(&format!("    \"svc_total\": {},\n", r.svc_total));
        j.push_str(&format!(
            "    \"detection_funcs\": {},\n",
            r.detection_funcs
        ));
        j.push_str(&format!(
            "    \"objvm_detection_funcs\": {},\n",
            r.objvm_detection_funcs
        ));
        j.push_str(&format!("    \"obf_kind\": \"{}\",\n", r.obf_kind));
        j.push_str(&format!("    \"is_binobf\": {},\n", r.is_binobf));
        j.push_str("    \"stages\": {\n");
        for (k, v) in &r.stage_notes {
            j.push_str(&format!(
                "      \"{}\": \"{}\",\n",
                json_escape(k),
                json_escape(v)
            ));
        }
        let ol = r
            .onload_ret
            .map(|v| format!("\"0x{:x}\"", v))
            .unwrap_or_else(|| "null".into());
        j.push_str("      \"unicorn\": {\n");
        j.push_str(&format!("        \"onload_ret\": {},\n", ol));
        j.push_str("        \"register_natives_tables\": [\n");
        for (ti, t) in r.reg_tables.iter().enumerate() {
            j.push_str("          {\n");
            j.push_str(&format!(
                "            \"class\": \"{}\",\n",
                json_escape(&t.class_name)
            ));
            j.push_str(&format!(
                "            \"table_va\": \"0x{:x}\",\n",
                t.table_va
            ));
            j.push_str(&format!("            \"count\": {},\n", t.entries.len()));
            j.push_str("            \"methods\": [\n");
            for (mi, m) in t.entries.iter().enumerate() {
                j.push_str(&format!(
                    "              {{\"name\": \"{}\", \"sig\": \"{}\", \"fn_va\": \"0x{:x}\"}}{}\n",
                    json_escape(&m.name),
                    json_escape(&m.sig),
                    m.fn_va,
                    if mi + 1 < t.entries.len() { "," } else { "" }
                ));
            }
            j.push_str("            ]\n");
            j.push_str(&format!(
                "          }}{}\n",
                if ti + 1 < r.reg_tables.len() { "," } else { "" }
            ));
        }
        j.push_str("        ],\n");
        let mm = r
            .mmap_regions
            .iter()
            .map(|(a, s)| format!("[\"0x{:x}\", \"0x{:x}\"]", a, s))
            .collect::<Vec<_>>()
            .join(", ");
        j.push_str(&format!("        \"mmap_jit_regions\": [{}],\n", mm));
        let th = r
            .threads_spawned
            .iter()
            .map(|(ph, e, _)| format!("[\"{}\", \"0x{:x}\"]", json_escape(ph), e))
            .collect::<Vec<_>>()
            .join(", ");
        j.push_str(&format!("        \"threads_spawned\": [{}]\n", th));
        j.push_str("      },\n");
        let ps = r
            .patched_so
            .as_ref()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .unwrap_or_else(|| "null".into());
        j.push_str("      \"patch\": {\n");
        j.push_str(&format!(
            "        \"binobf_jpt_resolved\": {},\n",
            r.ind_resolved
        ));
        j.push_str(&format!(
            "        \"binobf_jpt_patched\": {},\n",
            r.ind_patched
        ));
        j.push_str(&format!(
            "        \"opaque_folded\": {},\n",
            r.opaque_folded
        ));
        j.push_str(&format!(
            "        \"cff_funcs_kept\": {},\n",
            r.cff_funcs_kept
        ));
        j.push_str(&format!(
            "        \"cff_patches_kept\": {},\n",
            r.cff_patches_kept
        ));
        j.push_str(&format!(
            "        \"cff_funcs_skipped\": {},\n",
            r.cff_funcs_skipped
        ));
        j.push_str(&format!(
            "        \"gate_status\": \"{}\",\n",
            json_escape(&r.gate_status)
        ));
        j.push_str(&format!("        \"patched_so\": {}\n", ps));
        j.push_str("      },\n");
        let ida_s = r
            .ida_script
            .as_ref()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .unwrap_or_else(|| "null".into());
        let ghidra_s = r
            .ghidra_script
            .as_ref()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .unwrap_or_else(|| "null".into());
        let werrs = r
            .write_errors
            .iter()
            .map(|e| format!("\"{}\"", json_escape(e)))
            .collect::<Vec<_>>()
            .join(", ");
        j.push_str(&format!("      \"write_errors\": [{}],\n", werrs));
        j.push_str(&format!("      \"ghidra_script\": {},\n", ghidra_s));
        j.push_str(&format!("      \"ida_script\": {}\n", ida_s));
        j.push_str("    }\n");
        j.push_str(&format!(
            "  }}{}\n",
            if ri + 1 < recs.len() { "," } else { "" }
        ));
    }
    j.push_str("]\n");
    j
}

#[cfg(test)]
pub fn execute_auto_recover(
    target: &str,
    out_dir_str: &str,
    cache_dir_opt: Option<&str>,
    only_csv: Option<&str>,
    skip_patch: bool,
    unicorn_lib: Option<&str>,
) -> Result<AutoRecoverOutcome, String> {
    execute_auto_recover_full(
        target,
        out_dir_str,
        &AutoRecoverConfig {
            cache_dir: cache_dir_opt,
            only_csv,
            skip_patch,
            unicorn_lib,
            ..AutoRecoverConfig::default()
        },
    )
}

#[cfg(test)]
pub fn execute_auto_recover_with_batch(
    target: &str,
    out_dir_str: &str,
    cache_dir_opt: Option<&str>,
    only_csv: Option<&str>,
    skip_patch: bool,
    unicorn_lib: Option<&str>,
    batch_id_opt: Option<&str>,
) -> Result<AutoRecoverOutcome, String> {
    execute_auto_recover_full(
        target,
        out_dir_str,
        &AutoRecoverConfig {
            cache_dir: cache_dir_opt,
            only_csv,
            batch_id: batch_id_opt,
            skip_patch,
            unicorn_lib,
            ..AutoRecoverConfig::default()
        },
    )
}

/// Full testable auto-recovery pipeline executor supporting raw `.apk` archives, unpacked APK
/// directories, `.so` folders, single `.so` files, and `--raw-arm64` binaries with `std::thread::scope`
/// multi-core concurrency.
pub fn execute_auto_recover_full(
    target: &str,
    out_dir_str: &str,
    cfg: &AutoRecoverConfig<'_>,
) -> Result<AutoRecoverOutcome, String> {
    let target_p = Path::new(target);
    if !target_p.exists() {
        return Err(format!("target path '{}' does not exist", target));
    }
    let out_dir = PathBuf::from(out_dir_str);
    let cache_dir = cfg
        .cache_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| out_dir.join("patched"));

    let is_apk_zip = !cfg.raw_arm64 && is_zip_or_apk_file(target_p);
    let apk_info: Option<ApkManifestInfo> = if cfg.raw_arm64 {
        None
    } else {
        inspect_apk_target(target_p)
    };

    let mut apk_mock_ctx = ApkMockContext {
        version_name: apk_info.as_ref().and_then(|i| i.version_name.clone()),
        version_code: apk_info.as_ref().and_then(|i| i.version_code),
        cert_chars_hex: apk_info.as_ref().and_then(|i| i.cert_chars_hex.clone()),
        extra_vfs_assets: BTreeMap::new(),
    };

    let effective_pkg: String = cfg
        .pkg_override
        .map(str::to_string)
        .or_else(|| apk_info.as_ref().and_then(|i| i.package_name.clone()))
        .unwrap_or_else(|| "com.example.app".to_string());

    let inferred_assets_dir: Option<PathBuf> = if target_p.is_dir() {
        if target_p.join("assets").is_dir() {
            Some(target_p.join("assets"))
        } else {
            target_p
                .parent()
                .and_then(|p| p.parent())
                .map(|r| r.join("assets"))
                .filter(|d| d.is_dir())
        }
    } else {
        None
    };

    let mut dex_blobs_owned: Vec<(String, Vec<u8>)> = Vec::new();
    let mut skipped_elf32_from_apk: Vec<String> = Vec::new();

    let mut inputs: Vec<SoInputItem> = if is_apk_zip {
        let mut za = ZipArchive::open(target_p)?;
        let entries_snap: Vec<(usize, String, u64)> = za
            .entries()
            .iter()
            .enumerate()
            .map(|(idx, e)| (idx, e.name.clone(), e.uncomp_size))
            .collect();

        let has_arm64 = entries_snap
            .iter()
            .any(|(_, nm, _)| nm.starts_with("lib/arm64-v8a/") && nm.ends_with(".so"));

        let mut items = Vec::new();
        for (eidx, ename, usz) in entries_snap {
            if ename.starts_with("assets/") && usz <= 4 * 1024 * 1024 {
                if let Ok(ab) = za.read_entry_by_index(eidx, 4 * 1024 * 1024) {
                    apk_mock_ctx.extra_vfs_assets.insert(ename.clone(), ab);
                }
            } else if !ename.contains('/')
                && ename.starts_with("classes")
                && ename.ends_with(".dex")
                && usz <= 64 * 1024 * 1024
            {
                if let Ok(db) = za.read_entry_by_index(eidx, 64 * 1024 * 1024) {
                    dex_blobs_owned.push((ename, db));
                }
            } else if ename.ends_with(".so") {
                if has_arm64 && ename.starts_with("lib/") && !ename.starts_with("lib/arm64-v8a/") {
                    if ename.starts_with("lib/armeabi") || ename.starts_with("lib/x86") {
                        skipped_elf32_from_apk.push(ename);
                    }
                    continue;
                }
                let max_b = usize::try_from(usz.saturating_add(1024)).unwrap_or(256 * 1024 * 1024);
                let bytes = za.read_entry_by_index(eidx, max_b)?;
                let fnm = ename.rsplit('/').next().unwrap_or(&ename).to_string();
                items.push(SoInputItem::Memory {
                    display_path: format!("{}!{}", target_p.display(), ename),
                    file_name: fnm,
                    bytes,
                });
            }
        }
        items.sort_by_key(|a| a.file_name());
        items
    } else if target_p.is_file() {
        vec![SoInputItem::Disk(target_p.to_path_buf())]
    } else {
        if let Ok(rd_root) = fs::read_dir(target_p) {
            let mut dex_paths = Vec::new();
            for ent in rd_root.flatten() {
                let p = ent.path();
                if p.is_file() {
                    let nm = ent.file_name().to_string_lossy().into_owned();
                    if nm.starts_with("classes") && nm.ends_with(".dex") {
                        dex_paths.push((nm, p));
                    }
                }
            }
            dex_paths.sort_by(|a, b| a.0.cmp(&b.0));
            for (nm, dp) in dex_paths {
                if let Ok(db) = fs::read(&dp) {
                    dex_blobs_owned.push((nm, db));
                }
            }
        }

        let scan_lib_dir = if target_p.join("lib").join("arm64-v8a").is_dir() {
            target_p.join("lib").join("arm64-v8a")
        } else {
            target_p.to_path_buf()
        };
        let mut paths = Vec::new();
        let rd = fs::read_dir(&scan_lib_dir).map_err(|e| {
            format!(
                "failed to read target directory '{}': {}",
                scan_lib_dir.display(),
                e
            )
        })?;
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("so") {
                paths.push(p);
            }
        }
        paths.sort();
        paths.into_iter().map(SoInputItem::Disk).collect()
    };

    if let Some(csv) = cfg.only_csv {
        let allow: Vec<&str> = csv
            .split(',')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        inputs.retain(|it| allow.contains(&it.file_name().as_str()));
    }

    let manifest = out_dir.join("pipeline_summary.json");
    let summary_md = out_dir.join("pipeline_summary.md");

    // Empty-batch guard: never overwrite existing `pipeline_summary.{json,md}` on 0 matches!
    if inputs.is_empty() {
        let reason = match cfg.only_csv {
            Some(filter) => format!(
                "no .so files in '{}' matched --only '{}' (existing summary reports preserved)",
                target, filter
            ),
            None => format!(
                "no .so files found in '{}' (existing summary reports preserved)",
                target
            ),
        };
        eprintln!("=== EMPTY ===");
        eprintln!("  Reason: {}", reason);
        return Ok(AutoRecoverOutcome {
            status: BatchStatus::Empty,
            batch_id: None,
            batch_dir: None,
            reason: Some(reason),
            succeeded_targets: 0,
            skipped_elf32: skipped_elf32_from_apk,
            failed_targets: Vec::new(),
            artifact_write_errors: 0,
            manifest_path: manifest,
            summary_md_path: summary_md,
        });
    }

    let batch_id = make_batch_id(cfg.batch_id, inputs.len())?;
    ensure_dir_writable(&out_dir)?;

    for it in &inputs {
        if let SoInputItem::Disk(ref p) = it {
            let stem = it.stem();
            let pso = cache_dir.join(format!("{}_auto_patched.so", stem));
            let ida_py = out_dir.join(format!("{}_ida_apply_all.py", stem));
            let gh_py = out_dir.join(format!("{}_ghidra_apply_all.py", stem));
            let mut outs: Vec<(&str, &Path)> =
                vec![("ida_script", &ida_py), ("ghidra_script", &gh_py)];
            if !cfg.skip_patch {
                outs.push(("patched_so", &pso));
            }
            ensure_no_path_conflicts(&[p.as_path()], &outs)?;
        }
    }

    // ── APK-level companion stages: `tp-assets`, `secsdk-unpack` (`mUTiVmP`), and parallel `qjbc-decompile` ──
    let mut companion_warnings: Vec<(String, String)> = Vec::new();
    let is_full_apk_target = (is_apk_zip
        || (target_p.is_dir() && target_p.join("assets").is_dir()))
        && cfg.only_csv.is_none();

    if is_full_apk_target {
        // 1. TP assets metadata (`tpginf.dat`, `__tpsinfo.t.p.sin`, `__tpinfo.*`)
        if let Ok(tp_rep) = crate::tp_assets::analyze_tp_assets_dir(
            target_p,
            if target_p.is_dir() {
                Some(target_p)
            } else {
                None
            },
        ) {
            if tp_rep.game_id.is_some()
                || !tp_rep.protected_sos.is_empty()
                || !tp_rep.tsd_entries.is_empty()
            {
                let tp_md = out_dir.join("tp_assets_report.md");
                let tp_json = out_dir.join("tp_assets_report.json");
                if let Err(e) = atomic_write_bytes(
                    &tp_md,
                    crate::tp_assets::render_tp_assets_markdown(&tp_rep).as_bytes(),
                ) {
                    companion_warnings.push(("tp_assets".into(), e));
                }
                if let Err(e) = atomic_write_bytes(
                    &tp_json,
                    crate::tp_assets::render_tp_assets_json(&tp_rep).as_bytes(),
                ) {
                    companion_warnings.push(("tp_assets_json".into(), e));
                }
            }
        }

        // 2. NetEase `mUTiVmP` `.dat` unpack & pseudo-C lifting (if present in `assets/`)
        let secsdk_out = out_dir.join("secsdk_unpacked");
        match crate::mutivmp_lift::run_secsdk_unpack(
            &target_p.to_string_lossy(),
            &secsdk_out.to_string_lossy(),
        ) {
            Ok(()) => {}
            Err(e) if e.contains("no mUTiVmP .dat files found") => {}
            Err(e) => companion_warnings.push(("secsdk_unpack".into(), e)),
        }

        // 3. Parallel QuickJS `QJBC` decompilation
        let qjbc_out = out_dir.join("qjbc_decompiled");
        let qjbc_rep = out_dir.join("qjbc_audit_report.md");
        let qjbc_json = out_dir.join("qjbc_audit_report.json");
        if let Err(e) = crate::qjbc::run_qjbc_decompile_cli_ext(
            &target_p.to_string_lossy(),
            &qjbc_out.to_string_lossy(),
            false,
            Some(&qjbc_rep.to_string_lossy()),
            Some(&qjbc_json.to_string_lossy()),
            cfg.jobs,
        ) {
            eprintln!("  [!] APK QJBC decompile error: {}", e);
            companion_warnings.push(("qjbc_decompile".into(), e));
        }

        // 4. Unity IL2CPP `global-metadata.dat` static audit & offline restoration (if Unity package)
        let restored_meta = cache_dir.join("global-metadata_restored.dat");
        match crate::il2cpp_meta::analyze_and_restore_il2cpp_metadata(
            target_p,
            None,
            None,
            None,
            Some(&restored_meta),
        ) {
            Ok(mrep) => {
                if let Err(e) = atomic_write_bytes(
                    &out_dir.join("il2cpp_metadata_audit.md"),
                    crate::il2cpp_meta::render_il2cpp_meta_markdown(&mrep).as_bytes(),
                ) {
                    companion_warnings.push(("il2cpp_meta_md".into(), e));
                }
                if let Err(e) = atomic_write_bytes(
                    &out_dir.join("il2cpp_metadata_audit.json"),
                    crate::il2cpp_meta::render_il2cpp_meta_json(&mrep).as_bytes(),
                ) {
                    companion_warnings.push(("il2cpp_meta_json".into(), e));
                }
            }
            Err(e) if e.contains("no global-metadata.dat found") => {}
            Err(e) => companion_warnings.push(("il2cpp_metadata".into(), e)),
        }
    }

    let mut tp_ext_ctx = TpExternalContext {
        tpinfo_tp: apk_mock_ctx
            .extra_vfs_assets
            .get("assets/__tpinfo.tp")
            .cloned(),
        perm32: None,
        shell_app_class: apk_info.as_ref().and_then(|i| i.application_class.clone()),
    };
    if tp_ext_ctx.tpinfo_tp.is_none() {
        if let Some(ref adir) = inferred_assets_dir {
            let tp_p = adir.join("__tpinfo.tp");
            if tp_p.is_file() {
                tp_ext_ctx.tpinfo_tp = fs::read(tp_p).ok();
            }
        }
    }
    for it in &inputs {
        if it.file_name() == "libtprt.so" {
            if let Ok(tb) = it.load_bytes() {
                tp_ext_ctx.perm32 = extract_tprt_perm32(&tb);
            }
            break;
        }
    }

    let worker_cnt = cfg
        .jobs
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
        .max(1)
        .min(inputs.len());

    println!(
        "=== PURE-RUST AUTO RECOVERY PIPELINE [{}]: {} target(s) | pkg={} | jobs={} ===",
        batch_id,
        inputs.len(),
        effective_pkg,
        worker_cnt
    );
    if let Some(ref info) = apk_info {
        if let Some(ref shell) = info.detected_packer_shell {
            println!(
                "  [APK Manifest] Application={:?} -> {}",
                info.application_class, shell
            );
        }
        if let Some(ref csha) = info.cert_sha256 {
            println!("  [APK Cert]     {:?} SHA256={}", info.cert_file_name, csha);
        }
    }

    let assets_dir_str = inferred_assets_dir
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let shared_env = SharedJobEnv {
        out_dir: &out_dir,
        cache_dir: &cache_dir,
        pkg_name: &effective_pkg,
        assets_dir: assets_dir_str.as_deref(),
        apk_mock_ctx: &apk_mock_ctx,
        tp_ext_ctx: &tp_ext_ctx,
        skip_patch: cfg.skip_patch,
        raw_arm64: cfg.raw_arm64,
        raw_base_va: cfg.raw_base_va,
        unicorn_lib: cfg.unicorn_lib,
    };

    let next_idx = AtomicUsize::new(0);
    let results_mutex = Mutex::new(Vec::<(usize, TargetProcessOutcome)>::with_capacity(
        inputs.len(),
    ));

    std::thread::scope(|s| {
        for _ in 0..worker_cnt {
            s.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= inputs.len() {
                    break;
                }
                let outc = process_one_target(&inputs[idx], &shared_env);
                if let Ok(mut guard) = results_mutex.lock() {
                    guard.push((idx, outc));
                }
            });
        }
    });

    let mut ordered = results_mutex
        .into_inner()
        .map_err(|_| "pipeline worker mutex poisoned".to_string())?;
    ordered.sort_by_key(|(idx, _)| *idx);

    let mut records = Vec::with_capacity(inputs.len());
    let mut skipped_elf32 = skipped_elf32_from_apk;
    let mut failed_targets: Vec<(String, String)> = Vec::new();

    for (_, outcome) in ordered {
        match outcome {
            TargetProcessOutcome::Processed(rec, log) => {
                print!("{}", log);
                records.push(*rec);
            }
            TargetProcessOutcome::SkippedElf32(nm, log) => {
                print!("{}", log);
                skipped_elf32.push(nm);
            }
            TargetProcessOutcome::Failed(disp, err) => {
                eprintln!("  [!] target '{}' failed: {}", disp, err);
                failed_targets.push((disp, err));
            }
        }
    }

    if records.is_empty() {
        if failed_targets.is_empty() && !skipped_elf32.is_empty() {
            let reason = format!(
                "all {} .so file(s) in '{}' are 32-bit ELF32 binaries (ARM64 ELF64 expected; existing summary reports preserved)",
                skipped_elf32.len(),
                target
            );
            return Ok(AutoRecoverOutcome {
                status: BatchStatus::Empty,
                batch_id: None,
                batch_dir: None,
                reason: Some(reason),
                succeeded_targets: 0,
                skipped_elf32,
                failed_targets: Vec::new(),
                artifact_write_errors: 0,
                manifest_path: manifest,
                summary_md_path: summary_md,
            });
        }
        let reasons = failed_targets
            .iter()
            .map(|(f, e)| format!("{}: {}", f, e))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!(
            "all {} target(s) failed ({}); existing summary reports preserved",
            failed_targets.len(),
            reasons
        ));
    }

    // 4. Bidirectional DEX `ACC_NATIVE` <-> `.so` static exports & dynamic `RegisterNatives` correlation
    if !dex_blobs_owned.is_empty() && cfg.only_csv.is_none() {
        let mut static_exps = Vec::new();
        let mut dyn_regs = Vec::new();
        for r in &records {
            for (sym, va) in &r.static_java_exports {
                static_exps.push((r.name.clone(), sym.clone(), *va));
            }
            for t in &r.reg_tables {
                for m in &t.entries {
                    dyn_regs.push((
                        r.name.clone(),
                        t.class_name.clone(),
                        m.name.clone(),
                        m.sig.clone(),
                        m.fn_va,
                    ));
                }
            }
        }
        let dex_refs: Vec<(&str, &[u8])> = dex_blobs_owned
            .iter()
            .map(|(nm, b)| (nm.as_str(), b.as_slice()))
            .collect();
        let dex_rep = correlate_dex_with_native_exports(&dex_refs, &static_exps, &dyn_regs);
        if dex_rep.total_native_methods > 0 {
            if let Err(e) = atomic_write_bytes(
                &out_dir.join("dex_jni_binding_audit.md"),
                render_dex_jni_markdown(&dex_rep).as_bytes(),
            ) {
                companion_warnings.push(("dex_jni_md".into(), e));
            }
            if let Err(e) = atomic_write_bytes(
                &out_dir.join("dex_jni_binding_audit.json"),
                render_dex_jni_json(&dex_rep).as_bytes(),
            ) {
                companion_warnings.push(("dex_jni_json".into(), e));
            }
        }
    }

    let artifact_write_errors: usize =
        records.iter().map(|r| r.write_errors.len()).sum::<usize>() + companion_warnings.len();
    let gate_failures = records
        .iter()
        .filter(|r| r.gate_status == "FAIL" || r.gate_status == "WRITE_FAIL")
        .count();

    let status = if failed_targets.is_empty() && artifact_write_errors == 0 && gate_failures == 0 {
        BatchStatus::Complete
    } else {
        BatchStatus::Partial
    };

    let json_payload = format_json(&records);

    let mut md = format!(
        "# 自动恢复流水线汇总报告（纯 Rust v{}）\n\n- 批次标识：`{}`\n- 宿主包名：`{}`\n- 批次状态：**{}**\n- 成功处理目标数：**{}**（跳过 32 位 ELF32：**{}**，失败目标：**{}**，产物写入错误：**{}**）\n",
        env!("CARGO_PKG_VERSION"),
        batch_id,
        effective_pkg,
        status.as_str(),
        records.len(),
        skipped_elf32.len(),
        failed_targets.len(),
        artifact_write_errors
    );
    if let Some(ref info) = apk_info {
        if let Some(ref app_cls) = info.application_class {
            md.push_str(&format!(
                "- Manifest `Application`：`{}`{}\n",
                app_cls,
                info.detected_packer_shell
                    .map(|s| format!("（识别壳特征：**{}**）", s))
                    .unwrap_or_default()
            ));
        }
        if let Some(ref csha) = info.cert_sha256 {
            md.push_str(&format!(
                "- APK 签名证书（`{}`）SHA-256：`{}`\n",
                info.cert_file_name.as_deref().unwrap_or("META-INF"),
                csha
            ));
        }
    }
    md.push_str(
        "\n| SO 文件 | 大小 (B) | BR 数 | 间接跳转画像 | 检测函数(含ObjVM) | `JNI_OnLoad` 返回 | 动态 JNI 数 | 间跳补丁 | 不透明折叠 | CFF 保留(跳过) | 门控验证 |\n|---|---:|---:|:---:|---:|---|---:|---:|---:|---:|---|\n",
    );
    for r in &records {
        let jni_cnt: usize = r.reg_tables.iter().map(|t| t.entries.len()).sum();
        let ol = r
            .onload_ret
            .map(|v| format!("`0x{:x}`", v))
            .unwrap_or_else(|| "`None`".into());
        let obf_cell = if r.is_binobf {
            format!("**YES (`{}`)**", r.obf_kind)
        } else if r.obf_kind == "PIC_SWITCH" {
            "`PIC_SWITCH`".to_string()
        } else {
            "—".to_string()
        };
        let det_cell = if r.objvm_detection_funcs > 0 {
            format!("{} (+{})", r.detection_funcs, r.objvm_detection_funcs)
        } else {
            r.detection_funcs.to_string()
        };
        md.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} / {} ({}) | `{}` |\n",
            r.name,
            r.size,
            r.br_total,
            obf_cell,
            det_cell,
            ol,
            jni_cnt,
            r.ind_patched,
            r.opaque_folded,
            r.cff_funcs_kept,
            r.cff_patches_kept,
            r.cff_funcs_skipped,
            r.gate_status
        ));
    }
    if !skipped_elf32.is_empty() {
        md.push_str(&format!(
            "\n## 跳过的 32 位 `ELF32` 目标（共 {} 个）\n\n- `{}`\n",
            skipped_elf32.len(),
            skipped_elf32.join("`, `")
        ));
    }
    if !failed_targets.is_empty() {
        md.push_str("\n## 失败目标明细\n\n");
        for (fp, err) in &failed_targets {
            md.push_str(&format!("- `{}`：{}\n", fp, err));
        }
    }
    if !companion_warnings.is_empty() {
        md.push_str("\n## 可选子阶段警告\n\n");
        for (stage, qe) in &companion_warnings {
            md.push_str(&format!("- `{}`：{}\n", stage, qe));
        }
    }

    let batch_dir = out_dir.join("batches").join(&batch_id);
    atomic_write_bytes(
        &batch_dir.join("pipeline_summary.json"),
        json_payload.as_bytes(),
    )?;
    atomic_write_bytes(&batch_dir.join("pipeline_summary.md"), md.as_bytes())?;

    atomic_write_bytes(&manifest, json_payload.as_bytes())?;
    atomic_write_bytes(&summary_md, md.as_bytes())?;

    println!("\n=== {} ===", status.as_str());
    println!("  Batch:    {} ({})", batch_id, batch_dir.display());
    println!("  Manifest: {}", manifest.display());
    println!("  Summary:  {}", summary_md.display());

    let _ = sha256_hex; // shared SHA-256 helper imported from `axml`
    Ok(AutoRecoverOutcome {
        status,
        batch_id: Some(batch_id),
        batch_dir: Some(batch_dir),
        reason: companion_warnings.first().map(|(_, e)| e.clone()),
        succeeded_targets: records.len(),
        skipped_elf32,
        failed_targets,
        artifact_write_errors,
        manifest_path: manifest,
        summary_md_path: summary_md,
    })
}

#[cfg(test)]
pub fn run_auto_recover(
    target: &str,
    out_dir_str: &str,
    cache_dir_opt: Option<&str>,
    only_csv: Option<&str>,
    skip_patch: bool,
    unicorn_lib: Option<&str>,
) -> Result<(), String> {
    run_auto_recover_full(
        target,
        out_dir_str,
        &AutoRecoverConfig {
            cache_dir: cache_dir_opt,
            only_csv,
            skip_patch,
            unicorn_lib,
            ..AutoRecoverConfig::default()
        },
    )
}

pub fn run_auto_recover_full(
    target: &str,
    out_dir_str: &str,
    cfg: &AutoRecoverConfig<'_>,
) -> Result<(), String> {
    let outcome = execute_auto_recover_full(target, out_dir_str, cfg)?;
    match outcome.status {
        BatchStatus::Complete => Ok(()),
        BatchStatus::Empty => Err(outcome.reason.unwrap_or_else(|| {
            "empty batch matched 0 targets (existing summary reports preserved)".to_string()
        })),
        BatchStatus::Partial => Err(format!(
            "auto-recover completed with PARTIAL status (exit_code={}, batch='{}', batch_dir='{}', succeeded={}, skipped_elf32={}, failed_targets={}, write_errors={}, manifest='{}', summary='{}')",
            outcome.status.exit_code(),
            outcome.batch_id.as_deref().unwrap_or("-"),
            outcome
                .batch_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            outcome.succeeded_targets,
            outcome.skipped_elf32.len(),
            outcome.failed_targets.len(),
            outcome.artifact_write_errors,
            outcome.manifest_path.display(),
            outcome.summary_md_path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_arm64_elf64() -> Vec<u8> {
        let mut img = vec![0u8; 256];
        img[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&183u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes());
        let b = 64;
        img[b..b + 4].copy_from_slice(&1u32.to_le_bytes());
        img[b + 4..b + 8].copy_from_slice(&5u32.to_le_bytes());
        img[b + 32..b + 40].copy_from_slice(&256u64.to_le_bytes());
        img[b + 40..b + 48].copy_from_slice(&256u64.to_le_bytes());
        img[b + 48..b + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        img[128..132].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        img
    }

    #[test]
    fn test_empty_batch_preserves_existing_summary_hashes_status_and_exit_code() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let root = std::env::temp_dir().join(format!("tersafe_pipe_empty_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let empty_in = root.join("empty_in");
        let non_empty_in = root.join("has_so");
        let out_dir = root.join("out");
        fs::create_dir_all(&empty_in).unwrap();
        fs::create_dir_all(&non_empty_in).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(non_empty_in.join("libfoo.so"), minimal_arm64_elf64()).unwrap();

        let prev_json = b"[{\"name\":\"historical_keep.so\"}]\n";
        let prev_md = b"# Historical Summary - DO NOT OVERWRITE\n";
        let json_p = out_dir.join("pipeline_summary.json");
        let md_p = out_dir.join("pipeline_summary.md");
        fs::write(&json_p, prev_json).unwrap();
        fs::write(&md_p, prev_md).unwrap();
        let prev_json_sha = sha256_hex(&fs::read(&json_p).unwrap());
        let prev_md_sha = sha256_hex(&fs::read(&md_p).unwrap());

        let out1 = execute_auto_recover(
            &empty_in.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            None,
            true,
            None,
        )
        .unwrap();
        assert_eq!(out1.status, BatchStatus::Empty);
        assert_eq!(out1.status.exit_code(), 1);
        let cli1 = run_auto_recover(
            &empty_in.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            None,
            true,
            None,
        );
        assert!(cli1.is_err());
        assert_eq!(sha256_hex(&fs::read(&json_p).unwrap()), prev_json_sha);
        assert_eq!(sha256_hex(&fs::read(&md_p).unwrap()), prev_md_sha);

        let out2 = execute_auto_recover(
            &non_empty_in.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            Some("libdoesnotexist.so"),
            true,
            None,
        )
        .unwrap();
        assert_eq!(out2.status, BatchStatus::Empty);
        assert_eq!(out2.status.exit_code(), 1);
        let cli2 = run_auto_recover(
            &non_empty_in.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            Some("libdoesnotexist.so"),
            true,
            None,
        );
        assert!(cli2.is_err());
        assert_eq!(sha256_hex(&fs::read(&json_p).unwrap()), prev_json_sha);
        assert_eq!(sha256_hex(&fs::read(&md_p).unwrap()), prev_md_sha);
        assert!(!out_dir.join("batches").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_per_batch_archives_and_mixed_elf32_skip_complete_cleanly() {
        let root =
            std::env::temp_dir().join(format!("tersafe_pipe_batches_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let in_dir = root.join("in");
        let out_dir = root.join("out");
        fs::create_dir_all(&in_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(in_dir.join("libalpha.so"), minimal_arm64_elf64()).unwrap();
        fs::write(in_dir.join("libbeta.so"), minimal_arm64_elf64()).unwrap();
        let mut elf32 = vec![0u8; 64];
        elf32[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1, 1, 0]);
        fs::write(in_dir.join("libarm32.so"), elf32).unwrap();

        // Parallel 2-worker run over mixed directory (2 ELF64 + 1 ELF32): ELF32 is skipped cleanly!
        let mixed = execute_auto_recover_full(
            &in_dir.to_string_lossy(),
            &out_dir.to_string_lossy(),
            &AutoRecoverConfig {
                batch_id: Some("run-mixed-parallel"),
                skip_patch: true,
                jobs: Some(2),
                unicorn_lib: Some("__nonexistent_unicorn_lib_for_unit_test__"),
                ..AutoRecoverConfig::default()
            },
        )
        .unwrap();
        assert_eq!(mixed.status, BatchStatus::Complete);
        assert_eq!(mixed.succeeded_targets, 2);
        assert_eq!(mixed.skipped_elf32, vec!["libarm32.so".to_string()]);
        assert!(out_dir.join("libalpha_ghidra_apply_all.py").is_file());

        let b1 = execute_auto_recover_with_batch(
            &in_dir.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            Some("libalpha.so"),
            true,
            Some("__nonexistent_unicorn_lib_for_unit_test__"),
            Some("run-alpha"),
        )
        .unwrap();
        let b1_json_path = b1.batch_dir.as_ref().unwrap().join("pipeline_summary.json");
        let b1_sha = sha256_hex(&fs::read(&b1_json_path).unwrap());

        let b2 = execute_auto_recover_with_batch(
            &in_dir.to_string_lossy(),
            &out_dir.to_string_lossy(),
            None,
            Some("libbeta.so"),
            true,
            Some("__nonexistent_unicorn_lib_for_unit_test__"),
            Some("run-beta"),
        )
        .unwrap();
        let b2_json_path = b2.batch_dir.as_ref().unwrap().join("pipeline_summary.json");

        assert_eq!(sha256_hex(&fs::read(&b1_json_path).unwrap()), b1_sha);
        assert!(fs::read_to_string(&b1_json_path)
            .unwrap()
            .contains("libalpha.so"));
        assert!(fs::read_to_string(&b2_json_path)
            .unwrap()
            .contains("libbeta.so"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_write_failure_is_not_recorded_as_existing_artifact() {
        let root = std::env::temp_dir().join(format!("tersafe_pipe_wfail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let in_dir = root.join("in");
        let out_dir = root.join("out");
        let bad_cache_file = root.join("cache_is_a_regular_file");
        fs::create_dir_all(&in_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&bad_cache_file, b"blocker").unwrap();

        let so_p = in_dir.join("libunit.so");
        fs::write(&so_p, minimal_arm64_elf64()).unwrap();

        let outcome = execute_auto_recover(
            &so_p.to_string_lossy(),
            &out_dir.to_string_lossy(),
            Some(&bad_cache_file.to_string_lossy()),
            None,
            false,
            Some("__nonexistent_unicorn_lib_for_unit_test__"),
        )
        .expect("summary itself writes to valid out_dir");

        assert_eq!(outcome.status, BatchStatus::Partial);
        assert_eq!(outcome.status.exit_code(), 2);
        assert!(outcome.artifact_write_errors >= 1);

        let json_txt = fs::read_to_string(&outcome.manifest_path).unwrap();
        assert!(
            json_txt.contains("\"patched_so\": null"),
            "got:\n{}",
            json_txt
        );
        assert!(
            json_txt.contains("\"gate_status\": \"WRITE_FAIL\""),
            "got:\n{}",
            json_txt
        );

        let cli_res = run_auto_recover(
            &so_p.to_string_lossy(),
            &out_dir.to_string_lossy(),
            Some(&bad_cache_file.to_string_lossy()),
            None,
            false,
            Some("__nonexistent_unicorn_lib_for_unit_test__"),
        );
        assert!(cli_res.is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
