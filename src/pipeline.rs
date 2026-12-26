//! Pure-Rust 4-stage unified ARM64 ELF auto-recovery pipeline:
//!   Stage 1: Static triage (exports/imports/FDEs, VM/BINOBF scan, ACE/QIMEI/TPRT strings)
//!   Stage 2: Unicorn dynamic introspection (.init_array, JNI_OnLoad, RegisterNatives, JIT/threads)
//!   Stage 3: Auto-gated binary patching (BINOBF/JPT + opaque predicates + per-function CFF gate)
//!   Stage 4: JSON manifest, Markdown summary, and IDAPython apply scripts

use crate::binobf::{apply_indirect_patches, emit_ida_switch_info_py, scan_binobf, solve_binobf_and_jpt, SwitchTableInfo};
use crate::deflat_patch::{apply_cff_patches, collect_cff_patches, fold_opaque_predicates};
use crate::detect::{render_detect_markdown, scan_detection_functions, DetectOptions};
use crate::devirt::{find_plt_targets, profile_func, scan_vm_and_cff};
use crate::elf::{bind_str, type_str, Elf64};
use crate::emu::{introspect_bytes, introspect_bytes_ext, save_mmap_dumps, EmuIntrospection, RegisteredTable};
use crate::objvm::unpack_and_rebuild_objvm_static;
use crate::qimei::{run_qimei_analyze, scan_direct_syscalls};
use crate::strings::{find_all_decryptors, scan_and_decrypt_all};
use crate::tp_unpack::try_tp_unpack_in_memory;
use crate::tprt_strings::{
    auto_locate_tprt_pool, decrypt_tprt_pool, format_tprt_strings_report, DEFAULT_CACHE_VA,
    DEFAULT_DISP_VA, DEFAULT_POOL_VA, DEFAULT_TABLE_VA,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
    base.onload_ret == cand.onload_ret && jni_sig(&base.registered_natives) == jni_sig(&cand.registered_natives)
}

fn export_named_md(elf: &Elf64, elf_name: &str, out_path: &Path) -> (usize, usize, usize) {
    let plt_map = find_plt_targets(elf);
    let mut funcs_defined = Vec::new();
    let mut funcs_imported = Vec::new();
    for s in &elf.symbols {
        if s.shndx != 0 && s.value != 0 {
            if s.sym_type == 2 {
                funcs_defined.push(s);
            }
        } else if s.sym_type == 2 || s.sym_type == 0 {
            funcs_imported.push(s);
        }
    }
    funcs_defined.sort_by_key(|s| (s.value, s.name.as_str()));
    funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

    let mut md = format!(
        "# `{}` 命名函数与符号清单\n\n- 导出函数：**{}**\n- 导入符号：**{}**\n- `.eh_frame` FDE 函数：**{}**\n\n## 导出函数\n\n| # | VA | Size | Bind | Name |\n|---:|---|---:|---|---|\n",
        elf_name,
        funcs_defined.len(),
        funcs_imported.len(),
        elf.fdes.len()
    );
    for (i, s) in funcs_defined.iter().enumerate() {
        md.push_str(&format!(
            "| {} | `0x{:08x}` | {} | {} | `{}` |\n",
            i + 1,
            s.value,
            s.size,
            bind_str(s.bind),
            s.name
        ));
    }

    let syscalls = scan_direct_syscalls(elf);
    if !syscalls.is_empty() {
        let mut sc_cnt: BTreeMap<(u32, &'static str), usize> = BTreeMap::new();
        for s in &syscalls {
            *sc_cnt.entry((s.nr, s.sys_name)).or_insert(0) += 1;
        }
        md.push_str(&format!("\n## 直调 `SVC #0`（{} 处）\n\n| Syscall | Name | Count |\n|---:|---|---:|\n", syscalls.len()));
        for ((nr, nm), c) in sc_cnt {
            if nr == u32::MAX {
                md.push_str(&format!("| dynamic | `indirect` | {} |\n", c));
            } else {
                md.push_str(&format!("| {} | `{}` | {} |\n", nr, nm, c));
            }
        }
    }

    let inits = elf.parse_init_array();
    md.push_str(&format!("\n## `.init_array`（{} 个）\n\n| # | Slot VA | Target VA | Size | Tag |\n|---:|---|---|---:|---|\n", inits.len()));
    for (i, (slot, tgt)) in inits.iter().enumerate() {
        let (sz, tag) = elf
            .find_func_by_va(*tgt)
            .map(|f| (f.size, profile_func(elf, f, &plt_map, &[]).tag))
            .unwrap_or((0, "UNKNOWN"));
        md.push_str(&format!("| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n", i, slot, tgt, sz, tag));
    }

    md.push_str(&format!("\n## 导入符号（{} 个）\n\n| # | Type | Bind | Name |\n|---:|---|---|---|\n", funcs_imported.len()));
    for (i, s) in funcs_imported.iter().enumerate() {
        md.push_str(&format!("| {} | {} | {} | `{}` |\n", i + 1, type_str(s.sym_type), bind_str(s.bind), s.name));
    }

    let _ = fs::write(out_path, md);
    (funcs_defined.len(), funcs_imported.len(), elf.fdes.len())
}

struct PipelineRecord {
    file: String,
    name: String,
    size: usize,
    br_total: usize,
    svc_total: usize,
    is_binobf: bool,
    onload_ret: Option<u64>,
    reg_tables: Vec<RegisteredTable>,
    mmap_regions: Vec<(u64, u64)>,
    threads_spawned: Vec<(String, u64, u64)>,
    ind_resolved: usize,
    ind_patched: usize,
    opaque_folded: usize,
    cff_funcs_kept: usize,
    cff_patches_kept: usize,
    cff_funcs_skipped: usize,
    detection_funcs: usize,
    gate_status: String,
    patched_so: Option<String>,
    ida_script: String,
    stage_notes: Vec<(String, String)>,
}

fn process_one_so(
    so_path: &Path,
    out_dir: &Path,
    cache_dir: &Path,
    skip_patch: bool,
    unicorn_lib: Option<&str>,
) -> PipelineRecord {
    let name = so_path.file_name().unwrap().to_string_lossy().into_owned();
    let stem = so_path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut raw = fs::read(so_path).expect("failed to read SO file");
    let size = raw.len();
    println!("\n[+] Processing {} ({} B)", name, size);

    let mut stage_notes = Vec::new();
    if let Some(tp_sum) = try_tp_unpack_in_memory(&mut raw, &name) {
        println!(
            "  TP Static Unpack: seed=0x{:08x} xor=0x{:02x} rodata=0x{:x}B dis12imp={}/{} init_array=0x{:x}({})",
            tp_sum.key_seed,
            tp_sum.xor_key,
            tp_sum.rodata_size,
            tp_sum.dis12imp_shifted_imports,
            tp_sum.dis12imp_total_rela,
            tp_sum.orig_init_array_rva,
            tp_sum.orig_init_array_count
        );
        let up_path = cache_dir.join(format!("{}_tp_static_unpacked.so", stem));
        let _ = fs::write(&up_path, &raw);
        stage_notes.push((
            "tp_static_unpack".into(),
            format!(
                "seed=0x{:08x}, xor=0x{:02x}, rodata=0x{:x}B, dis12imp={}/{}, init_array=0x{:x}({})",
                tp_sum.key_seed,
                tp_sum.xor_key,
                tp_sum.rodata_size,
                tp_sum.dis12imp_shifted_imports,
                tp_sum.dis12imp_total_rela,
                tp_sum.orig_init_array_rva,
                tp_sum.orig_init_array_count
            ),
        ));
    }

    let elf = Elf64::parse(raw.clone()).expect("failed to parse ELF64");

    // ── Stage 1: Static triage ──
    let named_md = out_dir.join(format!("{}_named_functions.md", stem));
    let (n_exp, n_imp, n_fde) = export_named_md(&elf, &name, &named_md);
    stage_notes.push((
        "export_named".into(),
        format!("exports={}, imports={}, fdes={}", n_exp, n_imp, n_fde),
    ));

    let vm_st = scan_vm_and_cff(&elf);
    let br_total = vm_st.total_br;
    let svc_total = vm_st.total_svc;
    let mut is_binobf = false;

    if br_total >= 100 {
        let b_res = scan_binobf(&elf);
        let pct = if b_res.total_br > 0 {
            (b_res.arith_br as f64) * 100.0 / (b_res.total_br as f64)
        } else {
            0.0
        };
        if pct >= 20.0 {
            is_binobf = true;
        }
        stage_notes.push((
            "binobf_scan".into(),
            format!("BR={}, ADD/SUB+BR={} ({:.1}%), full_chain={}", b_res.total_br, b_res.arith_br, pct, b_res.full_chain_br),
        ));
    }

    if name.to_ascii_lowercase().contains("qimei") {
        let qf = out_dir.join(format!("{}_qimei_funcs.md", stem));
        let qr = out_dir.join(format!("{}_qimei_report.md", stem));
        run_qimei_analyze(&elf, &name, None, None, qf.to_str(), qr.to_str());
        stage_notes.push(("qimei_analyze".into(), qr.to_string_lossy().into_owned()));
    }

    let (ace_pool_opt, ace_decs) = find_all_decryptors(&elf);
    if let Some(pool_base) = ace_pool_opt {
        if !ace_decs.is_empty() {
            let (refs, _wrappers) = scan_and_decrypt_all(&elf, pool_base, &ace_decs);
            let ok = refs.iter().filter(|r| r.checksum_ok).count();
            let s_txt = out_dir.join(format!("{}_decrypted_strings.txt", stem));
            let mut buf = format!("# {} Decrypted Strings (pool=0x{:08x}, decryptors={})\n\n", name, pool_base, ace_decs.len());
            for r in &refs {
                buf.push_str(&format!("0x{:08x} [id={:5} ok={}] {:?}\n", r.call_va, r.str_id, if r.checksum_ok { "Y" } else { "N" }, r.text));
            }
            let _ = fs::write(&s_txt, buf);
            stage_notes.push((
                "decrypt_strings".into(),
                format!("pool=0x{:08x}, decryptors={}, resolved={}, ok={}", pool_base, ace_decs.len(), refs.len(), ok),
            ));
        }
    }

    if name == "libtprt.so" || auto_locate_tprt_pool(&elf).is_some() {
        let (disp_va, pool_va, cache_va, table_va) = auto_locate_tprt_pool(&elf)
            .unwrap_or((DEFAULT_DISP_VA, DEFAULT_POOL_VA, DEFAULT_CACHE_VA, DEFAULT_TABLE_VA));
        if let Ok(tres) = decrypt_tprt_pool(&elf, disp_va, pool_va, table_va) {
            let t_txt = out_dir.join(format!("{}_decrypted_strings.txt", stem));
            let report = format_tprt_strings_report(
                &name,
                disp_va,
                pool_va,
                cache_va,
                table_va,
                &tres,
            );
            let _ = fs::write(&t_txt, report);
            stage_notes.push((
                "tprt_strings".into(),
                format!("disp=0x{:08x}, static={}/{}, total_unique={}", disp_va, tres.static_ok, tres.unique_static_ids, tres.entries.len()),
            ));
        }
    }

    // ── Stage 1A-Themis: TapTap/XD Themis string pool & embedded DEX extraction ──
    let themis_strs = crate::themis::decrypt_themis_strings(&elf);
    let themis_dexes = crate::themis::find_embedded_dex_payloads(&elf);
    if !themis_strs.is_empty() || !themis_dexes.is_empty() {
        let th_md = out_dir.join(format!("{}_themis_strings.md", stem));
        let _ = fs::write(&th_md, crate::themis::format_themis_report(&name, &themis_strs, &themis_dexes));
        for (di, dx) in themis_dexes.iter().enumerate() {
            let dex_out = out_dir.join(format!("{}_embedded_{}.dex", stem, di));
            let _ = fs::write(&dex_out, &elf.data[dx.file_offset..dx.file_offset + dx.size]);
        }
        stage_notes.push((
            "themis_recover".into(),
            format!("strings={}, embedded_dex={}", themis_strs.len(), themis_dexes.len()),
        ));
    }

    // ── Stage 1B-ObjVM: Pure-static ObjVM archive extraction, __ff_<id> mapping & native ARM64 ELF rebuild ──
    let objvm_sub = out_dir.join(format!("{}_objvm_static", stem));
    if let Ok(ov_rep) = unpack_and_rebuild_objvm_static(&elf, &objvm_sub, &stem) {
        if !ov_rep.rebuilt.is_empty() {
            let summary = ov_rep
                .rebuilt
                .iter()
                .map(|r| format!("{}({}fn/{}insn)", r.rebuilt_so_name, r.internal_funcs, r.total_insns))
                .collect::<Vec<_>>()
                .join(", ");
            let total_ff: usize = ov_rep.host_ff_tables.iter().map(|t| t.entries.len()).sum();
            println!(
                "  ObjVM Static: rebuilt {} native SO(s) [{}], host_ff_bindings={}, xmls={}",
                ov_rep.rebuilt.len(),
                summary,
                total_ff,
                ov_rep.decrypted_xmls.len()
            );
            stage_notes.push((
                "objvm_static_rebuild".into(),
                format!("modules=[{}], host_ff={}, xmls={}", summary, total_ff, ov_rep.decrypted_xmls.len()),
            ));
        } else {
            let _ = fs::remove_dir_all(&objvm_sub);
        }
    }

    // ── Stage 2: Unicorn dynamic introspection (+ .init_array `.datadiv_decode`, mmap/JIT snapshot, self-unpack & thread vtable resolution) ──
    let is_deep = name.starts_with("libtersafe") || !ace_decs.is_empty() || elf.dt_init.is_some() || !themis_strs.is_empty();
    let base_emu = match introspect_bytes_ext(&raw, is_deep, "com.example.app", None, &[], false, is_deep, is_deep, unicorn_lib) {
        Ok(r) => {
            let total_jni: usize = r.registered_natives.iter().map(|t| t.entries.len()).sum();
            println!(
                "  Unicorn: onload_ret={} reg_tables={} total_jni={} init_strs={} mmap_dumps={} unpacked_diff={}B",
                r.onload_ret.map(|v| format!("0x{:x}", v)).unwrap_or_else(|| "None".into()),
                r.registered_natives.len(),
                total_jni,
                r.init_decrypted_strings.len(),
                r.mmap_dumps.len(),
                r.unpacked_changed_bytes
            );
            if !r.init_decrypted_strings.is_empty() {
                let init_md = out_dir.join(format!("{}_init_decrypted_strings.md", stem));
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
                let _ = fs::write(&init_md, ibuf);
                stage_notes.push((
                    "unicorn_init_strings".into(),
                    format!("strings={}, ptr_slots={}", r.init_decrypted_strings.len(), r.init_string_ptrs.len()),
                ));
            }
            if let Some(ref unpacked_bytes) = r.unpacked_elf {
                let up_path = cache_dir.join(format!("{}_unpacked.so", stem));
                let _ = fs::write(&up_path, unpacked_bytes);
                stage_notes.push((
                    "self_unpacked".into(),
                    format!("changed={} B -> {}", r.unpacked_changed_bytes, up_path.display()),
                ));
            }
            if !r.mmap_dumps.is_empty() || !r.objvm_containers.is_empty() {
                let jit_dir = out_dir.join(format!("{}_jit_dumps", stem));
                if let Ok(nd) = save_mmap_dumps(&r, &jit_dir, &stem) {
                    stage_notes.push((
                        "mmap_jit_dumps".into(),
                        format!("{} regions, {} objvm containers -> {}", nd, r.objvm_containers.len(), jit_dir.display()),
                    ));
                }
            }
            Some(r)
        }
        Err(e) => {
            eprintln!("  Unicorn skipped/error: {}", e);
            None
        }
    };

    // ── Stage 2B: Automatic detection function scan (enriched with Unicorn `.init_array` strings!) ──
    let mut det_opts = DetectOptions::default();
    if let Some(ref b) = base_emu {
        det_opts.extra_va_strings = b.init_decrypted_strings.clone();
        det_opts.extra_ptr_strings = b.init_string_ptrs.clone();
    }
    let det_rep = scan_detection_functions(&elf, &name, &det_opts);
    let detection_funcs = det_rep.functions.len();
    if detection_funcs > 0 {
        let det_md = out_dir.join(format!("{}_detection_report.md", stem));
        let _ = fs::write(&det_md, render_detect_markdown(&det_rep));
        stage_notes.push((
            "detect_scan".into(),
            format!("matched={}, src={}", detection_funcs, det_rep.string_source),
        ));
    }

    // ── Stage 3: Auto-gated binary patching (in-memory!) ──
    let mut ind_resolved = 0usize;
    let mut ind_patched = 0usize;
    let mut resolved_edges: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut switch_tables: Vec<SwitchTableInfo> = Vec::new();
    let mut opaque_folded = 0usize;
    let mut cff_funcs_kept = 0usize;
    let mut cff_patches_kept = 0usize;
    let mut cff_funcs_skipped = 0usize;
    let mut gate_status = if skip_patch { "SKIPPED" } else { "PASS" }.to_string();
    let mut patched_so_path = None;

    if !skip_patch {
        let mut buf = raw.clone();

        // 3A: Indirect branch & MBA call recovery (BINOBF + JPT + Themis + Multi-way switch)
        if br_total > 0 || vm_st.total_blr > 0 {
            let sol = solve_binobf_and_jpt(&elf);
            ind_resolved = sol.resolved.len();
            ind_patched = apply_indirect_patches(&elf, &sol, &mut buf);
            resolved_edges = sol.resolved;
            switch_tables = sol.switch_tables;
        }

        // 3B: OLLVM BCF opaque predicate folding
        opaque_folded = fold_opaque_predicates(&elf, &mut buf);

        // 3C: Per-function Unicorn-gated CFF deflattening (with automatic uncond-only fallback!)
        let folded_snapshot = buf.clone();
        let cff_funcs = collect_cff_patches(&elf, &folded_snapshot);
        for fp in cff_funcs {
            let mut trial = buf.clone();
            apply_cff_patches(&elf, &fp.patches, &mut trial);
            let ok = match &base_emu {
                Some(b) => match introspect_bytes(&trial, is_deep, "com.example.app", None, &[], false, unicorn_lib) {
                    Ok(cand) => gate_ok(b, &cand),
                    Err(_) => false,
                },
                None => true,
            };
            if ok {
                buf = trial;
                cff_funcs_kept += 1;
                cff_patches_kept += fp.patches.len();
            } else if !fp.uncond_only_patches.is_empty() && fp.uncond_only_patches.len() < fp.patches.len() {
                // Safe fallback: apply only unconditional `B disp_root` redirects without overwriting CSEL registers
                let mut trial_u = buf.clone();
                apply_cff_patches(&elf, &fp.uncond_only_patches, &mut trial_u);
                let ok_u = match &base_emu {
                    Some(b) => match introspect_bytes(&trial_u, is_deep, "com.example.app", None, &[], false, unicorn_lib) {
                        Ok(cand) => gate_ok(b, &cand),
                        Err(_) => false,
                    },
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

        // Final whole-binary gate check
        if let Some(ref b) = base_emu {
            match introspect_bytes(&buf, is_deep, "com.example.app", None, &[], false, unicorn_lib) {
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

        let pso = cache_dir.join(format!("{}_auto_patched.so", stem));
        let _ = fs::write(&pso, &buf);
        patched_so_path = Some(pso.to_string_lossy().into_owned());
        println!(
            "  Patch: ind_br={}/{} opaque={} cff_kept={}({}) skipped={} gate={}",
            ind_patched, ind_resolved, opaque_folded, cff_funcs_kept, cff_patches_kept, cff_funcs_skipped, gate_status
        );
    }

    // ── Stage 4: IDAPython script generation ──
    let ida_py = out_dir.join(format!("{}_ida_apply_all.py", stem));
    let mut py = format!(
        "# Auto-generated by tersafe-re v{} (pure Rust)\nimport ida_name, ida_xref, idc\n\n# 1. Dynamic RegisterNatives\n",
        env!("CARGO_PKG_VERSION")
    );
    let reg_tables = base_emu
        .as_ref()
        .map(|b| b.registered_natives.clone())
        .unwrap_or_default();
    for t in &reg_tables {
        let cp = t.class_name.replace('/', "_").replace('$', "_");
        for e in &t.entries {
            if e.fn_va > 0 && e.fn_va < 0x1000_0000 {
                py.push_str(&format!(
                    "ida_name.set_name(0x{:08x}, \"Java_{}_{}\", ida_name.SN_NOWARN | ida_name.SN_FORCE)\n",
                    e.fn_va, cp, e.name
                ));
                py.push_str(&format!(
                    "idc.set_cmt(0x{:08x}, \"JNI {}.{}\", 1)\n",
                    e.fn_va, t.class_name, e.name
                ));
            }
        }
    }
    py.push_str("\n# 2. Resolved BINOBF / JPT indirect branch xrefs\nEDGES = {\n");
    for (br, tgts) in &resolved_edges {
        let ts = tgts.iter().map(|t| format!("0x{:08x}", t)).collect::<Vec<_>>().join(", ");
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
            py.push_str("\n# 2B. Unicorn .init_array decrypted .data/.bss strings\nimport ida_bytes\nINIT_STRS = [\n");
            for (sva, stxt) in b.init_decrypted_strings.iter().take(400) {
                py.push_str(&format!("    (0x{:08x}, \"{}\"),\n", sva, json_escape(stxt)));
            }
            py.push_str("]\nfor sva, stxt in INIT_STRS:\n    idc.set_cmt(sva, f'INIT_DEC: {stxt}', 1)\n    raw_b = stxt.encode('utf-8', 'ignore') + b'\\x00'\n    if ida_bytes.is_loaded(sva):\n        ida_bytes.patch_bytes(sva, raw_b)\n        ida_bytes.create_strlit(sva, len(raw_b), 0)\n");
        }
    }
    if !det_rep.functions.is_empty() {
        py.push_str("\n# 3. Auto-detected security / anti-cheat functions\nimport ida_funcs\nDETECTIONS = [\n");
        for df in det_rep.functions.iter().take(250) {
            let cats = df.categories.join(" | ");
            let rename_flag = if df.export_name.is_empty() { "True" } else { "False" };
            py.push_str(&format!(
                "    (0x{:08x}, \"{}\", {}, \"[DETECTION: {}]\"),\n",
                df.va, df.suggested_name, rename_flag, cats
            ));
        }
        py.push_str("]\nfor ea, dname, do_rename, dcmt in DETECTIONS:\n    if not ida_funcs.get_func(ea):\n        ida_funcs.add_func(ea)\n    if do_rename:\n        ida_name.set_name(ea, dname, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n    idc.set_func_cmt(ea, dcmt, 1)\n");
    }
    py.push_str(&format!("print('Applied all auto-recovered names & xrefs for {}')\n", name));
    let _ = fs::write(&ida_py, py);

    PipelineRecord {
        file: so_path.to_string_lossy().into_owned(),
        name,
        size,
        br_total,
        svc_total,
        is_binobf,
        onload_ret: base_emu.as_ref().and_then(|b| b.onload_ret),
        reg_tables,
        mmap_regions: base_emu.as_ref().map(|b| b.mmap_regions.clone()).unwrap_or_default(),
        threads_spawned: base_emu.as_ref().map(|b| b.threads_spawned.clone()).unwrap_or_default(),
        ind_resolved,
        ind_patched,
        opaque_folded,
        cff_funcs_kept,
        cff_patches_kept,
        cff_funcs_skipped,
        detection_funcs,
        gate_status,
        patched_so: patched_so_path,
        ida_script: ida_py.to_string_lossy().into_owned(),
        stage_notes,
    }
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
        j.push_str(&format!("    \"detection_funcs\": {},\n", r.detection_funcs));
        j.push_str(&format!("    \"is_binobf\": {},\n", r.is_binobf));
        j.push_str("    \"stages\": {\n");
        for (k, v) in &r.stage_notes {
            j.push_str(&format!("      \"{}\": \"{}\",\n", json_escape(k), json_escape(v)));
        }
        let ol = r.onload_ret.map(|v| format!("\"0x{:x}\"", v)).unwrap_or_else(|| "null".into());
        j.push_str("      \"unicorn\": {\n");
        j.push_str(&format!("        \"onload_ret\": {},\n", ol));
        j.push_str("        \"register_natives_tables\": [\n");
        for (ti, t) in r.reg_tables.iter().enumerate() {
            j.push_str("          {\n");
            j.push_str(&format!("            \"class\": \"{}\",\n", json_escape(&t.class_name)));
            j.push_str(&format!("            \"table_va\": \"0x{:x}\",\n", t.table_va));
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
            j.push_str(&format!("          }}{}\n", if ti + 1 < r.reg_tables.len() { "," } else { "" }));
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
        j.push_str(&format!("        \"binobf_jpt_resolved\": {},\n", r.ind_resolved));
        j.push_str(&format!("        \"binobf_jpt_patched\": {},\n", r.ind_patched));
        j.push_str(&format!("        \"opaque_folded\": {},\n", r.opaque_folded));
        j.push_str(&format!("        \"cff_funcs_kept\": {},\n", r.cff_funcs_kept));
        j.push_str(&format!("        \"cff_patches_kept\": {},\n", r.cff_patches_kept));
        j.push_str(&format!("        \"cff_funcs_skipped\": {},\n", r.cff_funcs_skipped));
        j.push_str(&format!("        \"gate_status\": \"{}\",\n", json_escape(&r.gate_status)));
        j.push_str(&format!("        \"patched_so\": {}\n", ps));
        j.push_str("      },\n");
        j.push_str(&format!("      \"ida_script\": \"{}\"\n", json_escape(&r.ida_script)));
        j.push_str("    }\n");
        j.push_str(&format!("  }}{}\n", if ri + 1 < recs.len() { "," } else { "" }));
    }
    j.push_str("]\n");
    j
}

pub fn run_auto_recover(
    target: &str,
    out_dir_str: &str,
    cache_dir_opt: Option<&str>,
    only_csv: Option<&str>,
    skip_patch: bool,
    unicorn_lib: Option<&str>,
) {
    let target_p = Path::new(target);
    let out_dir = PathBuf::from(out_dir_str);
    let cache_dir = cache_dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| out_dir.join("patched"));
    fs::create_dir_all(&out_dir).expect("failed to create --out-dir");
    fs::create_dir_all(&cache_dir).expect("failed to create --cache-dir");

    let mut so_files: Vec<PathBuf> = if target_p.is_file() {
        vec![target_p.to_path_buf()]
    } else {
        let mut v = Vec::new();
        for ent in fs::read_dir(target_p).expect("failed to read target directory").flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("so") {
                v.push(p);
            }
        }
        v.sort();
        v
    };

    if let Some(csv) = only_csv {
        let allow: Vec<&str> = csv.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
        so_files.retain(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|s| allow.contains(&s))
                .unwrap_or(false)
        });
    }

    println!("=== PURE-RUST AUTO RECOVERY PIPELINE: {} SO(s) ===", so_files.len());
    let mut records = Vec::with_capacity(so_files.len());
    for p in &so_files {
        records.push(process_one_so(p, &out_dir, &cache_dir, skip_patch, unicorn_lib));
    }

    let manifest = out_dir.join("pipeline_summary.json");
    fs::write(&manifest, format_json(&records)).expect("failed to write pipeline_summary.json");

    let mut md = format!(
        "# 自动恢复流水线汇总报告（纯 Rust v{}）\n\n- 处理目标数：**{}**\n\n| SO 文件 | 大小 (B) | BR 数 | BINOBF? | 检测函数数 | `JNI_OnLoad` 返回 | 动态 JNI 数 | 间跳补丁 | 不透明折叠 | CFF 保留(跳过) | 门控验证 |\n|---|---:|---:|:---:|---:|---|---:|---:|---:|---:|---|\n",
        env!("CARGO_PKG_VERSION"),
        records.len()
    );
    for r in &records {
        let jni_cnt: usize = r.reg_tables.iter().map(|t| t.entries.len()).sum();
        let ol = r.onload_ret.map(|v| format!("`0x{:x}`", v)).unwrap_or_else(|| "`None`".into());
        md.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} / {} ({}) | `{}` |\n",
            r.name,
            r.size,
            r.br_total,
            if r.is_binobf { "YES" } else { "" },
            r.detection_funcs,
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
    let summary_md = out_dir.join("pipeline_summary.md");
    fs::write(&summary_md, md).expect("failed to write pipeline_summary.md");

    println!("\n=== DONE ===");
    println!("  Manifest: {}", manifest.display());
    println!("  Summary:  {}", summary_md.display());
}
