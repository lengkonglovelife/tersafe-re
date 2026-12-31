#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]

mod arm64;
mod axml;
mod binobf;
mod cfg;
mod cli;
mod deflat_patch;
mod detect;
mod devirt;
mod dex_audit;
mod elf;
mod emu;
mod gui;
mod gui_html;
mod il2cpp_meta;
mod inflate;
mod mutivmp_lift;
mod objvm;
mod objvm_audit;
mod pipeline;
mod qimei;
mod qjbc;
mod secsdk;
mod strings;
mod themis;
mod tp_assets;
mod tp_unpack;
mod tprt_strings;
mod unicorn_ffi;
mod vm_lift;
mod zip;

use binobf::{run_binobf_recover_ext, run_binobf_scan};
use cfg::deflatten_to_reports;
use cli::{
    ensure_no_path_conflicts, parse_subcommand_args, parse_watch_ranges_checked, write_out_checked,
    SUBCOMMAND_HELP_PREFIX,
};
use deflat_patch::run_deflat_patch;
use detect::{run_detect_scan_ext, DetectOptions};
use devirt::{devirt_single_func, find_plt_targets, profile_func, scan_vm_and_cff};
use elf::{bind_str, shannon_entropy, type_str, Elf64, Symbol};
use emu::{run_emu_check, run_emu_cli};
use gui::{is_standalone_double_click_console, run_gui_server};
use il2cpp_meta::run_il2cpp_metadata_cli;
use mutivmp_lift::run_secsdk_unpack;
use objvm::run_objvm_unpack_cli;
use objvm_audit::{run_cloud_rules_cli, run_objvm_audit_cli};
use pipeline::{run_auto_recover_full, AutoRecoverConfig};
use qimei::{run_qimei_analyze, scan_direct_syscalls};
use qjbc::run_qjbc_decompile_cli_ext;
use secsdk::run_secsdk_vmp;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use strings::{find_all_decryptors, scan_and_decrypt_all, DecryptedRef};
use themis::run_themis_strings;
use tp_assets::run_tp_assets_ext;
use tp_unpack::run_tp_unpack_cli;
use tprt_strings::{
    auto_locate_tprt_pool, run_tprt_strings, DEFAULT_CACHE_VA, DEFAULT_DISP_VA, DEFAULT_POOL_VA,
    DEFAULT_TABLE_VA,
};
use vm_lift::{run_vm_lift, DEFAULT_SECSDK_TABLE_VA};

fn sanitize_preview(refs: &[String]) -> String {
    let prev = refs
        .iter()
        .take(2)
        .map(|x| {
            x.chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .replace('|', "\\|")
        })
        .collect::<Vec<_>>()
        .join("; ");
    if prev.is_empty() {
        "—".to_string()
    } else {
        format!("`{}`", prev)
    }
}

fn resolve_jni_table_from_refs(
    elf: &Elf64,
    table_va: u64,
    count: u64,
    _refs: &[DecryptedRef],
) -> Vec<(u64, String, String, u64)> {
    let mut rows = Vec::new();
    for i in 0..count {
        let base = table_va + i * 24;
        let name_va = elf.read_ptr_resolved(base);
        let sig_va = elf.read_ptr_resolved(base + 8);
        let fn_va = elf.read_ptr_resolved(base + 16);
        let n = if name_va != 0 {
            elf.read_cstr_va(name_va)
        } else {
            String::new()
        };
        let s = if sig_va != 0 {
            elf.read_cstr_va(sig_va)
        } else {
            String::new()
        };
        rows.push((i, n, s, fn_va));
    }
    rows
}

fn find_static_tersafe_jni_table(elf: &Elf64) -> Option<u64> {
    for sec_name in [".data.rel.ro", ".data"] {
        let Some(sec) = elf.section(sec_name) else {
            continue;
        };
        if sec.sh_type == 8 {
            continue;
        }
        let mut off = 0u64;
        while off + 72 <= sec.sh_size {
            let va = sec.sh_addr + off;
            let n0 = elf.read_cstr_va(elf.read_ptr_resolved(va));
            let s0 = elf.read_cstr_va(elf.read_ptr_resolved(va + 8));
            if n0 == "init" && s0 == "()I" {
                let n1 = elf.read_cstr_va(elf.read_ptr_resolved(va + 24));
                let n2 = elf.read_cstr_va(elf.read_ptr_resolved(va + 48));
                if (n1 == "onPause" && n2 == "onResume") || (n1 == "onResume" && n2 == "onPause") {
                    return Some(va);
                }
            }
            off += 8;
        }
    }
    None
}

fn subcommand_usage_line(cmd: &str) -> Option<&'static str> {
    match cmd {
        "gui" => Some("tersafe-re gui [--host <ip>] [--port <port>] [--no-open]"),
        "info" => Some("tersafe-re info <elf|bin> [--raw-arm64] [--base-va <va>]"),
        "symbols" => Some("tersafe-re symbols <elf|bin> [--out <md>] [--raw-arm64] [--base-va <va>]"),
        "scan-vm" => Some("tersafe-re scan-vm <elf|bin> [--raw-arm64] [--base-va <va>]"),
        "decrypt-strings" => Some("tersafe-re decrypt-strings <elf|bin> [--out <txt>] [--raw-arm64] [--base-va <va>]"),
        "tprt-strings" => Some("tersafe-re tprt-strings <so> [--out <txt>] [--disp <va>] [--pool <va>] [--cache <va>] [--table <va>]"),
        "themis-strings" => Some("tersafe-re themis-strings <so> [--out <md>]"),
        "vm-funcs" => Some("tersafe-re vm-funcs <elf|bin> [--named-only] [--out <md>] [--raw-arm64] [--base-va <va>]"),
        "vm-lift" => Some("tersafe-re vm-lift [--tprt <so>] [--tprt-table <va>] [--tprt-pfn <va>] [--secsdk <so>] [--secsdk-table <va>] [--secsdk-dat <dat>] [--out <txt>]"),
        "secsdk-unpack" => Some("tersafe-re secsdk-unpack <dat|apk|apk_or_assets_dir> --out-dir <dir>"),
        "objvm-unpack" => Some("tersafe-re objvm-unpack <so> --out-dir <dir>"),
        "objvm-audit" => Some("tersafe-re objvm-audit <so> --out-dir <dir> [--out <report.md>] [--out-json <ledger.json>]"),
        "cloud-rules" => Some("tersafe-re cloud-rules <so|xml> [--out <report.md>] [--out-json <rules.json>]"),
        "tp-assets" => Some("tersafe-re tp-assets <apk|assets_or_apk_dir> [--apk-dir <dir>] [--out <md>] [--out-json <json>]"),
        "tp-unpack" => Some("tersafe-re tp-unpack <so|apk|apk_dir> --out-dir <dir> [--pak-obb <main.obb.png>] [--aes-key <64hex>] [--skip-large-mb <mb>] [--out <report.md>]"),
        "il2cpp-metadata" => Some("tersafe-re il2cpp-metadata <dat|apk|apk_dir> [--il2cpp <unpacked.so>] [--tprt <libtprt.so>] [--seed <hex>] [--out-dat <restored.dat>] [--out <report.md>] [--out-json <report.json>]"),
        "qjbc-decompile" => Some("tersafe-re qjbc-decompile <qjbc|apk|dir> --out-dir <dir> [--emit-asm] [--jobs <N>] [--out <report.md>] [--out-json <json>]"),
        "apk-audit" => Some("tersafe-re apk-audit <apk|apk_dir|dex> [--out <md>] [--out-json <json>]"),
        "devirt" => Some("tersafe-re devirt <elf|bin> --va <addr> [--out <txt>] [--raw-arm64] [--base-va <va>]"),
        "deflatten" => Some("tersafe-re deflatten <elf|bin> --va <addr> [--out <txt>] [--dot <file.dot>] [--raw-arm64] [--base-va <va>]"),
        "deflat-patch" => Some("tersafe-re deflat-patch <so|bin> --out <patched> [--raw-arm64] [--base-va <va>]"),
        "export-named" => Some("tersafe-re export-named <elf|bin> --out <md> [--raw-arm64] [--base-va <va>]"),
        "secsdk-vmp" => Some("tersafe-re secsdk-vmp <elf> [--jtable <va>] [--funcs-out <md>] [--out <md>]"),
        "qimei-analyze" => Some("tersafe-re qimei-analyze <elf> [--pool <va>] [--jni-table <va>] [--funcs-out <md>] [--out <md>]"),
        "binobf-scan" => Some("tersafe-re binobf-scan <elf|bin> [--out <md>] [--raw-arm64] [--base-va <va>]"),
        "binobf-recover" => Some("tersafe-re binobf-recover <elf|bin> [--out <md>] [--ida <py>] [--ghidra <py>] [--out-json <json>] [--patch-out <so>] [--raw-arm64] [--base-va <va>]"),
        "jpt-recover" => Some("tersafe-re jpt-recover <elf|bin> [--out <md>] [--ida <py>] [--ghidra <py>] [--out-json <json>] [--patch-out <so>] [--raw-arm64] [--base-va <va>]"),
        "detect-scan" => Some("tersafe-re detect-scan <elf|bin> [--out-md <md>] [--out-ida <py>] [--out-ghidra <py>] [--out-json <json>] [--tprt-disp <va>] [--tprt-pool <va>] [--tprt-table <va>] [--qimei-pool <va>] [--raw-arm64] [--base-va <va>]"),
        "emu-check" => Some("tersafe-re emu-check [--unicorn-lib <path>]"),
        "emu" => Some("tersafe-re emu <so> [--deep] [--pkg <name>] [--assets-dir <dir>] [--dump-jit <dir>] [--run-threads] [--watch <start:end>] [--unicorn-lib <path>]"),
        "auto-recover" => Some("tersafe-re auto-recover <apk|so|dir|bin> --out-dir <dir> [--cache-dir <dir>] [--only <list>] [--batch-id <id>] [--pkg <name>] [--jobs <N>] [--skip-patch] [--raw-arm64] [--base-va <va>] [--unicorn-lib <path>]"),
        _ => None,
    }
}

fn print_usage() {
    eprintln!(
        "tersafe-re v{} - Pure-Rust ARM64 ELF & APK Analyzer, ObjVM/cloud_feature Auditor, GUI Workbench & Unicorn Emulator",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!("(zero external Rust crates, zero Python runtime dependency)");
    eprintln!("\nDesktop GUI Workbench:");
    if let Some(u) = subcommand_usage_line("gui") {
        eprintln!("  {}  (or double-click tersafe-re.exe on Windows)", u);
    }
    eprintln!("\nStatic Analysis, Unpacking & Patching Commands:");
    for cmd in [
        "info",
        "symbols",
        "scan-vm",
        "decrypt-strings",
        "tprt-strings",
        "themis-strings",
        "vm-funcs",
        "vm-lift",
        "secsdk-unpack",
        "objvm-unpack",
        "objvm-audit",
        "cloud-rules",
        "tp-assets",
        "tp-unpack",
        "il2cpp-metadata",
        "qjbc-decompile",
        "apk-audit",
        "devirt",
        "deflatten",
        "deflat-patch",
        "export-named",
        "secsdk-vmp",
        "qimei-analyze",
        "binobf-scan",
        "binobf-recover",
        "jpt-recover",
        "detect-scan",
    ] {
        if let Some(u) = subcommand_usage_line(cmd) {
            eprintln!("  {}", u);
        }
    }
    eprintln!("\nDynamic Unicorn FFI & Pipeline Commands:");
    for cmd in ["emu-check", "emu", "auto-recover"] {
        if let Some(u) = subcommand_usage_line(cmd) {
            eprintln!("  {}", u);
        }
    }
}

fn load_elf_or_raw_checked(
    elf_path: &str,
    raw_arm64: bool,
    base_va: Option<u64>,
) -> Result<(Elf64, String), String> {
    let raw = fs::read(elf_path).map_err(|e| format!("failed to read '{}': {}", elf_path, e))?;
    let elf = if raw_arm64 {
        Elf64::from_raw_arm64(raw, base_va.unwrap_or(0))?
    } else {
        Elf64::parse(raw).map_err(|e| format!("failed to parse ELF64 '{}': {}", elf_path, e))?
    };
    let fname = Path::new(elf_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| elf_path.to_string());
    Ok((elf, fname))
}

fn load_elf_checked(elf_path: &str) -> Result<(Elf64, String), String> {
    load_elf_or_raw_checked(elf_path, false, None)
}

fn cmd_info(elf_path: &str, elf: &Elf64) {
    println!(
        "=== ELF64 OVERVIEW: {} ({} bytes) ===",
        elf_path,
        elf.data.len()
    );
    println!(
        "Sections: {}, .eh_frame FDE Functions: {}, R_AARCH64_RELATIVE: {}",
        elf.sections.len(),
        elf.fdes.len(),
        elf.rela_relative.len()
    );
    println!(
        "\n{:<22} {:>10} {:>10} {:>10} {:>7}",
        "Section", "VA", "Offset", "Size", "Entropy"
    );
    for s in &elf.sections {
        if s.name.is_empty() {
            continue;
        }
        let ent = if s.sh_type != 8
            && (s.sh_offset as usize).saturating_add(s.sh_size as usize) <= elf.data.len()
        {
            shannon_entropy(&elf.data[s.sh_offset as usize..(s.sh_offset + s.sh_size) as usize])
        } else {
            0.0
        };
        println!(
            "{:<22} 0x{:08x} 0x{:08x} {:>10} {:>7.3}",
            s.name, s.sh_addr, s.sh_offset, s.sh_size, ent
        );
    }
    let inits = elf.parse_init_array();
    println!("\n=== .init_array ({} entries) ===", inits.len());
    for (i, (slot, addr)) in inits.iter().enumerate() {
        println!("  [{:02}] slot=0x{:08x} -> 0x{:08x}", i, slot, addr);
    }
}

fn cmd_symbols(elf_name: &str, elf: &Elf64, out_file: Option<&str>) -> Result<(), String> {
    let mut funcs_defined: Vec<&Symbol> = Vec::new();
    let mut funcs_imported: Vec<&Symbol> = Vec::new();
    let mut others_defined: Vec<&Symbol> = Vec::new();
    for s in &elf.symbols {
        if s.shndx != 0 && s.value != 0 {
            if s.sym_type == 2 {
                funcs_defined.push(s);
            } else {
                others_defined.push(s);
            }
        } else if s.sym_type == 2 || s.sym_type == 0 {
            funcs_imported.push(s);
        }
    }
    funcs_defined.sort_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)));
    funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

    let mut buf = String::new();
    buf.push_str(&format!(
        "# Named Symbols in {}\n\n- Defined Functions: **{}**\n- Defined Objects: **{}**\n- Imported/Undefined: **{}**\n- `.eh_frame` Total Functions: **{}**\n\n",
        elf_name,
        funcs_defined.len(),
        others_defined.len(),
        funcs_imported.len(),
        elf.fdes.len()
    ));
    buf.push_str("## Defined Named Functions\n\n| # | VA | Size | Bind | Table | Name |\n|---:|---|---:|---|---|---|\n");
    for (i, s) in funcs_defined.iter().enumerate() {
        buf.push_str(&format!(
            "| {} | `0x{:08x}` | {} | {} | {} | `{}` |\n",
            i + 1,
            s.value,
            s.size,
            bind_str(s.bind),
            s.table,
            s.name
        ));
    }
    if !others_defined.is_empty() {
        buf.push_str("\n## Defined Non-Function Objects\n\n| # | VA | Size | Type | Bind | Name |\n|---:|---|---:|---|---|---|\n");
        for (i, s) in others_defined.iter().enumerate() {
            buf.push_str(&format!(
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
    buf.push_str(
        "\n## Imported / Undefined Symbols\n\n| # | Type | Bind | Name |\n|---:|---|---|---|\n",
    );
    for (i, s) in funcs_imported.iter().enumerate() {
        buf.push_str(&format!(
            "| {} | {} | {} | `{}` |\n",
            i + 1,
            type_str(s.sym_type),
            bind_str(s.bind),
            s.name
        ));
    }
    write_out_checked(
        out_file,
        &buf,
        &format!("Wrote symbols to {}", out_file.unwrap_or("stdout")),
    )
}

fn cmd_decrypt_strings(
    elf_path: &str,
    elf_name: &str,
    elf: &Elf64,
    out_file: Option<&str>,
) -> Result<(), String> {
    let (pool_opt, decs) = find_all_decryptors(elf);
    let Some(pool_base) = pool_opt else {
        eprintln!("No ACE 100-decryptor string pool detected in {}", elf_path);
        return Ok(());
    };
    let (refs, wrappers) = scan_and_decrypt_all(elf, pool_base, &decs);
    let passed = refs.iter().filter(|r| r.checksum_ok).count();
    let mut uniq: BTreeMap<(u64, u32), &str> = BTreeMap::new();
    for r in &refs {
        if r.checksum_ok {
            uniq.entry((r.dec_va, r.str_id)).or_insert(r.text.as_str());
        }
    }

    let mut buf = String::new();
    buf.push_str(&format!(
        "# {} Decrypted String Pool\n# pool_base=0x{:08x} decryptors={} wrappers={} call_sites={} checksum_passed={} unique_strings={}\n\n",
        elf_name,
        pool_base,
        decs.len(),
        wrappers.len(),
        refs.len(),
        passed,
        uniq.len()
    ));
    buf.push_str("## Decryptor Table\n");
    for d in decs.values() {
        buf.push_str(&format!(
            "0x{:08x}: xor=0x{:02x} add={}\n",
            d.va, d.c_xor, d.c_add
        ));
    }
    buf.push_str("\n## Decrypted Call Sites\n");
    for r in &refs {
        buf.push_str(&format!(
            "0x{:08x} [dec=0x{:08x} id={:5} ok={} {}] {:?}\n",
            r.call_va,
            r.dec_va,
            r.str_id,
            if r.checksum_ok { "Y" } else { "N" },
            if r.is_wrapper { "WRAP" } else { "DIR " },
            r.text
        ));
    }
    let msg = format!(
        "pool_base=0x{:08x}, decryptors={}, wrappers={}, resolved={}, checksum_ok={}, unique={} -> {}",
        pool_base,
        decs.len(),
        wrappers.len(),
        refs.len(),
        passed,
        uniq.len(),
        out_file.unwrap_or("stdout")
    );
    write_out_checked(out_file, &buf, &msg)
}

fn cmd_vm_funcs(elf: &Elf64, named_only: bool, out_file: Option<&str>) -> Result<(), String> {
    let plt_map = find_plt_targets(elf);
    let (pool_opt, decs) = find_all_decryptors(elf);
    let refs = pool_opt
        .map(|pb| scan_and_decrypt_all(elf, pb, &decs).0)
        .unwrap_or_default();

    let mut tag_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    for f in &elf.fdes {
        if named_only && !elf.addr_to_name.contains_key(&f.start) {
            continue;
        }
        let p = profile_func(elf, f, &plt_map, &refs);
        *tag_counts.entry(p.tag).or_insert(0) += 1;
        if named_only || p.tag != "PLAIN" {
            rows.push(p);
        }
    }
    let mut buf = String::new();
    buf.push_str(&format!(
        "# Protection / Virtualization Profile ({})\n\n",
        if named_only {
            "Named Functions Only"
        } else {
            "All Non-Plain .eh_frame Functions"
        }
    ));
    buf.push_str(&format!(
        "- Total `.eh_frame` FDEs: **{}**\n",
        elf.fdes.len()
    ));
    buf.push_str("- Breakdown by protection tag:\n");
    for (tag, cnt) in &tag_counts {
        buf.push_str(&format!("  - `{}`: **{}**\n", tag, cnt));
    }
    buf.push_str("\n| VA | Size | Tag | BR | CSEL | CFF_CMP | MBA | SVC | Kill? | Name | Sample Strings |\n|---|---:|---|---:|---:|---:|---:|---:|:-:|---|---|\n");
    for p in rows.iter().take(500) {
        buf.push_str(&format!(
            "| `0x{:08x}` | {} | `{}` | {} | {} | {} | {} | {} | {} | `{}` | {} |\n",
            p.start,
            p.size,
            p.tag,
            p.br_count,
            p.csel_count,
            p.cff_state_cmps,
            p.mba_hits,
            p.svc_count,
            if p.calls_kill { "YES" } else { "" },
            p.name.as_deref().unwrap_or(""),
            sanitize_preview(&p.str_refs)
        ));
    }
    if rows.len() > 500 {
        buf.push_str(&format!(
            "\n*... showing top 500 of {} matching functions.*\n",
            rows.len()
        ));
    }
    write_out_checked(
        out_file,
        &buf,
        &format!(
            "Profiled {} matching functions -> {}",
            rows.len(),
            out_file.unwrap_or("stdout")
        ),
    )
}

fn cmd_export_named(elf_name: &str, elf: &Elf64, out_file: &str) -> Result<(), String> {
    let plt_map = find_plt_targets(elf);
    let (pool_opt, decs) = find_all_decryptors(elf);
    let refs = pool_opt
        .map(|pb| scan_and_decrypt_all(elf, pb, &decs).0)
        .unwrap_or_default();
    let mut funcs_defined: Vec<&Symbol> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type == 2)
        .collect();
    funcs_defined.sort_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)));

    let mut others_defined: Vec<&Symbol> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type != 2)
        .collect();
    others_defined.sort_by(|a, b| a.value.cmp(&b.value).then_with(|| a.name.cmp(&b.name)));

    let mut funcs_imported: Vec<&Symbol> = elf
        .symbols
        .iter()
        .filter(|s| !(s.shndx != 0 && s.value != 0) && (s.sym_type == 2 || s.sym_type == 0))
        .collect();
    funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

    let mut tag_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &elf.fdes {
        let p = profile_func(elf, f, &plt_map, &refs);
        *tag_counts.entry(p.tag).or_insert(0) += 1;
    }

    let mut buf = String::new();
    buf.push_str(&format!("# `{}` 全部命名函数清单与保护状态\n\n", elf_name));
    buf.push_str(&format!(
        "- **文件大小**：`{}` B（ARM64 ELF64）\n",
        elf.data.len()
    ));
    if let Some(tss_sym) = others_defined
        .iter()
        .find(|s| s.name == "g_AllTssExportFunc")
    {
        let ver_ptr = elf.read_ptr_resolved(tss_sym.value + 8);
        let ver_str = if ver_ptr != 0 {
            elf.read_cstr_va(ver_ptr)
        } else {
            String::new()
        };
        if !ver_str.is_empty() {
            buf.push_str(&format!(
                "- **版本字符串**（`g_AllTssExportFunc[1] @ 0x{:08x}`）：`{}`\n",
                ver_ptr, ver_str
            ));
        }
    }
    buf.push_str(&format!(
        "- **导出命名函数（`.dynsym`）**：**{}**\n",
        funcs_defined.len()
    ));
    buf.push_str(&format!(
        "- **导出数据对象（`.dynsym`）**：**{}**\n",
        others_defined.len()
    ));
    buf.push_str(&format!(
        "- **`.plt` 导入解析函数**：**{}**\n",
        plt_map.len()
    ));
    buf.push_str(&format!(
        "- **全部未定义/导入符号（`.dynsym`）**：**{}**\n",
        funcs_imported.len()
    ));
    buf.push_str(&format!(
        "- **`.init_array` 构造器函数**：**{}**\n",
        elf.parse_init_array().len()
    ));
    buf.push_str(&format!(
        "- **`.eh_frame` 全量函数边界（含 `sub_*`）**：**{}**\n",
        elf.fdes.len()
    ));
    buf.push_str("- **全量函数保护分类统计**：\n");
    for (tag, cnt) in &tag_counts {
        buf.push_str(&format!("  - `{}`：**{}**\n", tag, cnt));
    }

    buf.push_str(&format!(
        "\n---\n\n## 一、全部导出命名函数（{} 个，含反混淆/反平坦化指标）\n\n",
        funcs_defined.len()
    ));
    buf.push_str("| # | VA | Size (B) | Bind | 保护标签 | BR | CSEL | CFF_CMP | MBA | `kill` | 名称 | 解密字符串摘录 |\n|---:|---|---:|---|---|---:|---:|---:|---:|:-:|---|---|\n");
    for (i, s) in funcs_defined.iter().enumerate() {
        let f = elf
            .fdes
            .iter()
            .find(|x| x.start == s.value)
            .cloned()
            .unwrap_or(elf::FdeFunc {
                start: s.value,
                end: s.value + s.size,
                size: s.size,
            });
        let p = profile_func(elf, &f, &plt_map, &refs);
        buf.push_str(&format!(
            "| {} | `0x{:08x}` | {} | {} | `{}` | {} | {} | {} | {} | {} | `{}` | {} |\n",
            i + 1,
            s.value,
            s.size,
            bind_str(s.bind),
            p.tag,
            p.br_count,
            p.csel_count,
            p.cff_state_cmps,
            p.mba_hits,
            if p.calls_kill { "YES" } else { "" },
            s.name,
            sanitize_preview(&p.str_refs)
        ));
    }

    if !others_defined.is_empty() {
        buf.push_str(&format!(
            "\n---\n\n## 二、全部导出数据对象（{} 个）\n\n",
            others_defined.len()
        ));
        buf.push_str("| # | VA | Size (B) | Type | Bind | 名称 |\n|---:|---|---:|---|---|---|\n");
        for (i, s) in others_defined.iter().enumerate() {
            buf.push_str(&format!(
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

    if let Some(tss_sym) = others_defined
        .iter()
        .find(|s| s.name == "g_AllTssExportFunc")
    {
        let slots = (tss_sym.size / 8).max(1);
        buf.push_str(&format!(
            "\n---\n\n## 三、`g_AllTssExportFunc` 函数指针表（`0x{:08x}`, {} B / {} 槽）\n\n",
            tss_sym.value, tss_sym.size, slots
        ));
        buf.push_str("| Slot | Slot VA | Target VA | 解析内容 / 符号 |\n|---:|---|---|---|\n");
        for i in 0..slots {
            let sva = tss_sym.value + i * 8;
            let tgt = elf.read_ptr_resolved(sva);
            let desc = if i == 1 && tgt != 0 {
                format!("字符串 `\"{}\"`", elf.read_cstr_va(tgt))
            } else if i == 2 {
                let raw = elf
                    .va_to_offset(sva)
                    .filter(|&o| o + 8 <= elf.data.len())
                    .and_then(|o| elf.data[o..o + 8].try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(0);
                format!("常量 `{}`", raw)
            } else if tgt == 0 {
                "`NULL`".to_string()
            } else if let Some(n) = elf.addr_to_name.get(&tgt) {
                format!("`{}`", n)
            } else {
                format!("`sub_{:06x}`", tgt)
            };
            buf.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} |\n",
                i, sva, tgt, desc
            ));
        }

        if let Some(jni_va) = find_static_tersafe_jni_table(elf) {
            buf.push_str(&format!(
                "\n---\n\n## 四、`JNI_OnLoad` 静态注册表 `JNINativeMethod[3]`（`0x{:08x}`）\n\n",
                jni_va
            ));
            buf.push_str(
                "| # | Java 方法名 | 签名 | Native 函数 VA | 保护标签 |\n|---:|---|---|---|---|\n",
            );
            for (i, n, s, fn_va) in resolve_jni_table_from_refs(elf, jni_va, 3, &refs) {
                let tag = elf
                    .find_func_by_va(fn_va)
                    .map(|f| profile_func(elf, f, &plt_map, &refs).tag)
                    .unwrap_or("UNKNOWN");
                buf.push_str(&format!(
                    "| {} | `{}` | `{}` | `0x{:08x}` | `{}` |\n",
                    i, n, s, fn_va, tag
                ));
            }
        }
    }

    for tbl_name in ["g_tprt_pfn_array", "g_tprt_ori_array"] {
        if let Some(sym) = others_defined.iter().find(|s| s.name == tbl_name) {
            let slots = sym.size / 8;
            buf.push_str(&format!(
                "\n---\n\n## `{}` 函数指针/状态表（`0x{:08x}`, {} B / {} 槽）\n\n",
                tbl_name, sym.value, sym.size, slots
            ));
            buf.push_str("| Slot | Slot VA | Target VA | 解析内容 / 符号 |\n|---:|---|---|---|\n");
            for i in 0..slots {
                let sva = sym.value + i * 8;
                let tgt = elf.read_ptr_resolved(sva);
                let desc = if tgt == u64::MAX {
                    "哨兵 `-1`（运行期回填）".to_string()
                } else if tgt == 0 {
                    "`NULL`".to_string()
                } else if let Some(n) = elf.addr_to_name.get(&tgt) {
                    format!("`{}`", n)
                } else {
                    format!("`sub_{:06x}`", tgt)
                };
                buf.push_str(&format!(
                    "| {} | `0x{:08x}` | `0x{:016x}` | {} |\n",
                    i, sva, tgt, desc
                ));
            }
        }
    }

    let syscalls = scan_direct_syscalls(elf);
    if !syscalls.is_empty() {
        let mut sc_cnt: BTreeMap<(u32, &'static str), usize> = BTreeMap::new();
        for s in &syscalls {
            *sc_cnt.entry((s.nr, s.sys_name)).or_insert(0) += 1;
        }
        buf.push_str(&format!(
            "\n---\n\n## 直调 `SVC #0` 系统调用汇总（共 {} 处）\n\n",
            syscalls.len()
        ));
        buf.push_str("| Syscall 号 | 系统调用名 | 出现次数 |\n|---:|---|---:|\n");
        for ((nr, nm), cnt) in &sc_cnt {
            if *nr == u32::MAX {
                buf.push_str(&format!("| dynamic | `indirect/dynamic_x8` | {} |\n", cnt));
            } else {
                buf.push_str(&format!("| {} | `{}` | {} |\n", nr, nm, cnt));
            }
        }
    }

    buf.push_str(&format!(
        "\n---\n\n## `.init_array` 构造器函数（{} 个）\n\n",
        elf.parse_init_array().len()
    ));
    buf.push_str("| # | Slot VA | Target VA | Size (B) | 保护标签 |\n|---:|---|---|---:|---|\n");
    for (i, (slot, tgt)) in elf.parse_init_array().iter().enumerate() {
        let (sz, tag) = elf
            .find_func_by_va(*tgt)
            .map(|f| (f.size, profile_func(elf, f, &plt_map, &refs).tag))
            .unwrap_or((0, "UNKNOWN"));
        buf.push_str(&format!(
            "| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n",
            i, slot, tgt, sz, tag
        ));
    }

    buf.push_str(&format!(
        "\n---\n\n## 全部 `.dynsym` 导入 / 未定义符号（{} 个）\n\n",
        funcs_imported.len()
    ));
    buf.push_str("| # | Type | Bind | PLT Stub VA | 名称 |\n|---:|---|---|---|---|\n");
    let mut sym_to_plt: BTreeMap<&str, u64> = BTreeMap::new();
    for (&pva, nm) in &plt_map {
        sym_to_plt.insert(nm.as_str(), pva);
    }
    for (i, s) in funcs_imported.iter().enumerate() {
        let pstr = sym_to_plt
            .get(s.name.as_str())
            .map(|v| format!("`0x{:08x}`", v))
            .unwrap_or_else(|| "—".to_string());
        buf.push_str(&format!(
            "| {} | {} | {} | {} | `{}` |\n",
            i + 1,
            type_str(s.sym_type),
            bind_str(s.bind),
            pstr,
            s.name
        ));
    }

    write_out_checked(
        Some(out_file),
        &buf,
        &format!(
            "Exported full named functions list ({} exports, {} imports, {} FDEs) -> {}",
            funcs_defined.len(),
            funcs_imported.len(),
            elf.fdes.len(),
            out_file
        ),
    )
}

fn dispatch_cli(args: &[String]) -> Result<(), String> {
    let cmd = args[1].as_str();
    let rest = &args[2..];

    match cmd {
        "gui" => {
            let p =
                parse_subcommand_args(cmd, rest, 0, &["--host", "--port"], &[], &["--no-open"])?;
            let host = p.opt("--host");
            let port = match p.opt_u64("--port")? {
                Some(0) => return Err("invalid --port '0': must be in 1..=65535".to_string()),
                Some(v) if v <= u16::MAX as u64 => Some(v as u16),
                Some(v) => return Err(format!("invalid --port '{}': must be in 1..=65535", v)),
                None => None,
            };
            let no_open = p.has_flag("--no-open");
            return run_gui_server(host, port, no_open);
        }
        "emu-check" => {
            let p = parse_subcommand_args(cmd, rest, 0, &["--unicorn-lib"], &[], &[])?;
            run_emu_check(p.opt("--unicorn-lib"));
            return Ok(());
        }
        "vm-lift" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                0,
                &[
                    "--tprt",
                    "--tprt-table",
                    "--tprt-pfn",
                    "--secsdk",
                    "--secsdk-table",
                    "--secsdk-dat",
                    "--out",
                ],
                &[],
                &[],
            )?;
            let tp = p.opt("--tprt");
            let tt = p.opt_va("--tprt-table")?;
            let tf = p.opt_va("--tprt-pfn")?;
            let sp = p.opt("--secsdk");
            let st = p
                .opt_va("--secsdk-table")?
                .unwrap_or(DEFAULT_SECSDK_TABLE_VA);
            let sd = p.opt("--secsdk-dat");
            let out = p.opt("--out");
            let mut inputs = Vec::new();
            if let Some(x) = tp {
                inputs.push(Path::new(x));
            }
            if let Some(x) = sp {
                inputs.push(Path::new(x));
            }
            if let Some(x) = sd {
                inputs.push(Path::new(x));
            }
            let mut outputs = Vec::new();
            if let Some(o) = out {
                outputs.push(("--out", Path::new(o)));
            }
            ensure_no_path_conflicts(&inputs, &outputs)?;
            return run_vm_lift(tp, tt, tf, sp, st, sd, out);
        }
        "secsdk-unpack" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--out-dir"], &[], &[])?;
            let target = p.require_positional(0, "dat|apk_or_assets_dir")?;
            let out_dir = p.require_opt("--out-dir")?;
            ensure_no_path_conflicts(&[Path::new(target)], &[("--out-dir", Path::new(out_dir))])?;
            return run_secsdk_unpack(target, out_dir);
        }
        "objvm-unpack" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--out-dir"], &[], &[])?;
            let target = p.require_positional(0, "so")?;
            let out_dir = p.require_opt("--out-dir")?;
            ensure_no_path_conflicts(&[Path::new(target)], &[("--out-dir", Path::new(out_dir))])?;
            return run_objvm_unpack_cli(target, out_dir);
        }
        "objvm-audit" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out-dir", "--out", "--out-json"],
                &[],
                &[],
            )?;
            let target = p.require_positional(0, "so")?;
            let out_dir = p.require_opt("--out-dir")?;
            let out_md = p.opt("--out");
            let out_json = p.opt("--out-json");
            let mut outputs = vec![("--out-dir", Path::new(out_dir))];
            if let Some(m) = out_md {
                outputs.push(("--out", Path::new(m)));
            }
            if let Some(j) = out_json {
                outputs.push(("--out-json", Path::new(j)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_objvm_audit_cli(target, out_dir, out_md, out_json);
        }
        "cloud-rules" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--out", "--out-json"], &[], &[])?;
            let target = p.require_positional(0, "so|xml")?;
            let out_md = p.opt("--out");
            let out_json = p.opt("--out-json");
            let mut outputs = Vec::new();
            if let Some(m) = out_md {
                outputs.push(("--out", Path::new(m)));
            }
            if let Some(j) = out_json {
                outputs.push(("--out-json", Path::new(j)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_cloud_rules_cli(target, out_md, out_json);
        }
        "tp-assets" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--apk-dir", "--out", "--out-json"],
                &[],
                &[],
            )?;
            let target = p.require_positional(0, "apk|assets_or_apk_dir")?;
            let apk_dir = p.opt("--apk-dir");
            let out = p.opt("--out");
            let out_json = p.opt("--out-json");
            let mut outputs = Vec::new();
            if let Some(o) = out {
                outputs.push(("--out", Path::new(o)));
            }
            if let Some(j) = out_json {
                outputs.push(("--out-json", Path::new(j)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_tp_assets_ext(target, apk_dir, out, out_json);
        }
        "tp-unpack" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &[
                    "--out-dir",
                    "--pak-obb",
                    "--aes-key",
                    "--skip-large-mb",
                    "--out",
                ],
                &[],
                &[],
            )?;
            let target = p.require_positional(0, "so|apk_dir")?;
            let out_dir = p.require_opt("--out-dir")?;
            let pak_obb = p.opt("--pak-obb");
            let aes_key = p.opt("--aes-key");
            let skip_large = p.opt_u64("--skip-large-mb")?;
            let rep_out = p.opt("--out");
            let mut inputs = vec![Path::new(target)];
            if let Some(obb) = pak_obb {
                inputs.push(Path::new(obb));
            }
            let mut outputs = vec![("--out-dir", Path::new(out_dir))];
            if let Some(ro) = rep_out {
                outputs.push(("--out", Path::new(ro)));
            }
            ensure_no_path_conflicts(&inputs, &outputs)?;
            return run_tp_unpack_cli(target, out_dir, pak_obb, aes_key, skip_large, rep_out);
        }
        "il2cpp-metadata" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &[
                    "--il2cpp",
                    "--tprt",
                    "--seed",
                    "--out-dat",
                    "--out",
                    "--out-json",
                ],
                &[],
                &[],
            )?;
            let target = p.require_positional(0, "dat|apk|apk_dir")?;
            let il2cpp = p.opt("--il2cpp");
            let tprt = p.opt("--tprt");
            let seed = p.opt_va("--seed")?;
            let out_dat = p.opt("--out-dat");
            let out_md = p.opt("--out");
            let out_json = p.opt("--out-json");
            let mut inputs = vec![Path::new(target)];
            if let Some(ip) = il2cpp {
                inputs.push(Path::new(ip));
            }
            if let Some(tp) = tprt {
                inputs.push(Path::new(tp));
            }
            let mut outputs = Vec::new();
            if let Some(od) = out_dat {
                outputs.push(("--out-dat", Path::new(od)));
            }
            if let Some(om) = out_md {
                outputs.push(("--out", Path::new(om)));
            }
            if let Some(oj) = out_json {
                outputs.push(("--out-json", Path::new(oj)));
            }
            ensure_no_path_conflicts(&inputs, &outputs)?;
            return run_il2cpp_metadata_cli(target, il2cpp, tprt, seed, out_dat, out_md, out_json);
        }
        "qjbc-decompile" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out-dir", "--out", "--out-json", "--jobs"],
                &[],
                &["--emit-asm"],
            )?;
            let target = p.require_positional(0, "qjbc|apk|dir")?;
            let out_dir = p.require_opt("--out-dir")?;
            let emit_asm = p.has_flag("--emit-asm");
            let rep_out = p.opt("--out");
            let json_out = p.opt("--out-json");
            let jobs = p.opt_usize_nonzero("--jobs")?;
            let mut outputs = vec![("--out-dir", Path::new(out_dir))];
            if let Some(ro) = rep_out {
                outputs.push(("--out", Path::new(ro)));
            }
            if let Some(jo) = json_out {
                outputs.push(("--out-json", Path::new(jo)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_qjbc_decompile_cli_ext(target, out_dir, emit_asm, rep_out, json_out, jobs);
        }
        "apk-audit" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--out", "--out-json"], &[], &[])?;
            let target = p.require_positional(0, "apk|apk_dir|dex")?;
            let out_md = p.opt("--out");
            let out_json = p.opt("--out-json");
            let mut outputs = Vec::new();
            if let Some(m) = out_md {
                outputs.push(("--out", Path::new(m)));
            }
            if let Some(j) = out_json {
                outputs.push(("--out-json", Path::new(j)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_apk_audit_cli(target, out_md, out_json);
        }
        "auto-recover" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &[
                    "--out-dir",
                    "--cache-dir",
                    "--only",
                    "--batch-id",
                    "--pkg",
                    "--jobs",
                    "--base-va",
                    "--unicorn-lib",
                ],
                &[],
                &["--skip-patch", "--raw-arm64"],
            )?;
            let target = p.require_positional(0, "apk|so|dir|bin")?;
            let out_dir = p.require_opt("--out-dir")?;
            let cache_dir = p.opt("--cache-dir");
            let only = p.opt("--only");
            let batch_id = p.opt("--batch-id");
            let pkg = p.opt("--pkg");
            let jobs = p.opt_usize_nonzero("--jobs")?;
            let skip_patch = p.has_flag("--skip-patch");
            let raw_arm64 = p.has_flag("--raw-arm64");
            let raw_base_va = p.opt_va("--base-va")?.unwrap_or(0);
            let ul = p.opt("--unicorn-lib");
            let mut outputs = vec![("--out-dir", Path::new(out_dir))];
            if let Some(cd) = cache_dir {
                outputs.push(("--cache-dir", Path::new(cd)));
            }
            ensure_no_path_conflicts(&[Path::new(target)], &outputs)?;
            return run_auto_recover_full(
                target,
                out_dir,
                &AutoRecoverConfig {
                    cache_dir,
                    only_csv: only,
                    batch_id,
                    pkg_override: pkg,
                    skip_patch,
                    raw_arm64,
                    raw_base_va,
                    jobs,
                    unicorn_lib: ul,
                },
            );
        }
        "emu" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--pkg", "--assets-dir", "--dump-jit", "--unicorn-lib"],
                &["--watch"],
                &["--deep", "--run-threads"],
            )?;
            let so_path = p.require_positional(0, "so")?;
            let deep = p.has_flag("--deep");
            let pkg = p.opt("--pkg").unwrap_or("com.example.app");
            let assets = p.opt("--assets-dir");
            let dump_jit = p.opt("--dump-jit");
            let run_threads = p.has_flag("--run-threads");
            let watch = parse_watch_ranges_checked(p.multi("--watch"))?;
            let ul = p.opt("--unicorn-lib");
            if let Some(dj) = dump_jit {
                ensure_no_path_conflicts(&[Path::new(so_path)], &[("--dump-jit", Path::new(dj))])?;
            }
            return run_emu_cli(
                so_path,
                deep,
                pkg,
                assets,
                &watch,
                dump_jit,
                run_threads,
                ul,
            );
        }
        _ => {}
    }

    match cmd {
        "info" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--base-va"], &[], &["--raw-arm64"])?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let (elf, _) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            cmd_info(elf_path, &elf);
            Ok(())
        }
        "symbols" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let out_file = p.opt("--out");
            if let Some(o) = out_file {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            cmd_symbols(&fname, &elf, out_file)
        }
        "scan-vm" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--base-va"], &[], &["--raw-arm64"])?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let (elf, _) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            let st = scan_vm_and_cff(&elf);
            println!("=== AArch64 VM / CFF / Trampoline Scan ===");
            println!(
                "Total BR={}, BLR={}, SVC={}, MSR_NZCV={}, MRS_NZCV={}",
                st.total_br, st.total_blr, st.total_svc, st.total_msr_nzcv, st.total_mrs_nzcv
            );
            println!(
                "Detected .data->.text R_AARCH64_RELATIVE ptrs: {} in {} contiguous tables",
                st.data_text_relocs,
                st.jump_tables.len()
            );
            for t in st.jump_tables.iter().take(15) {
                println!(
                    "  0x{:08x}..0x{:08x} cnt={:<5} -> 0x{:08x}..0x{:08x}",
                    t.start_va, t.end_va, t.count, t.target_min, t.target_max
                );
            }
            println!("\nTop 20 4KB Hotspots:");
            for (va, wb, wbl, ws, wm, wmr) in st.windows.iter().take(20) {
                println!(
                    "  0x{:08x}  BR={:<3} BLR={:<3} SVC={:<3} MSR_NZCV={:<3} MRS_NZCV={:<3}",
                    va, wb, wbl, ws, wm, wmr
                );
            }
            Ok(())
        }
        "decrypt-strings" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let out_file = p.opt("--out");
            if let Some(o) = out_file {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            cmd_decrypt_strings(elf_path, &fname, &elf, out_file)
        }
        "vm-funcs" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--named-only", "--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let out_file = p.opt("--out");
            if let Some(o) = out_file {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let (elf, _) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            cmd_vm_funcs(&elf, p.has_flag("--named-only"), out_file)
        }
        "devirt" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--va", "--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let va = p.require_va("--va")?;
            let out_file = p.opt("--out");
            if let Some(o) = out_file {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let (elf, _) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();
            let report = devirt_single_func(&elf, va, &plt_map, &refs);
            write_out_checked(
                out_file,
                &report,
                &format!(
                    "Wrote devirt analysis for 0x{:08x} to {}",
                    va,
                    out_file.unwrap_or("stdout")
                ),
            )
        }
        "deflatten" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--va", "--out", "--dot", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let va = p.require_va("--va")?;
            let out_file = p.opt("--out");
            let dot_file = p.opt("--dot");
            let mut outputs = Vec::new();
            if let Some(o) = out_file {
                outputs.push(("--out", Path::new(o)));
            }
            if let Some(d) = dot_file {
                outputs.push(("--dot", Path::new(d)));
            }
            ensure_no_path_conflicts(&[Path::new(elf_path)], &outputs)?;
            let (elf, _) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();
            let (txt, dot) = deflatten_to_reports(&elf, va, &plt_map, &refs);
            if let Some(dp) = dot_file {
                write_out_checked(
                    Some(dp),
                    &dot,
                    &format!("Wrote DOT graph for 0x{:08x} to {}", va, dp),
                )?;
            }
            write_out_checked(
                out_file,
                &txt,
                &format!(
                    "Wrote deflattened CFG for 0x{:08x} to {}",
                    va,
                    out_file.unwrap_or("stdout")
                ),
            )
        }
        "export-named" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let out_file = p.require_opt("--out")?;
            ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(out_file))])?;
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            cmd_export_named(&fname, &elf, out_file)
        }
        "secsdk-vmp" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--jtable", "--funcs-out", "--out"],
                &[],
                &[],
            )?;
            let elf_path = p.require_positional(0, "elf")?;
            let jt = p.opt_va("--jtable")?;
            let fo = p.opt("--funcs-out");
            let ro = p.opt("--out");
            let mut outputs = Vec::new();
            if let Some(f) = fo {
                outputs.push(("--funcs-out", Path::new(f)));
            }
            if let Some(r) = ro {
                outputs.push(("--out", Path::new(r)));
            }
            ensure_no_path_conflicts(&[Path::new(elf_path)], &outputs)?;
            let (elf, fname) = load_elf_checked(elf_path)?;
            run_secsdk_vmp(&elf, &fname, jt, fo, ro)
        }
        "qimei-analyze" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--pool", "--jni-table", "--funcs-out", "--out"],
                &[],
                &[],
            )?;
            let elf_path = p.require_positional(0, "elf")?;
            let pva = p.opt_va("--pool")?;
            let jva = p.opt_va("--jni-table")?;
            let fo = p.opt("--funcs-out");
            let ro = p.opt("--out");
            let mut outputs = Vec::new();
            if let Some(f) = fo {
                outputs.push(("--funcs-out", Path::new(f)));
            }
            if let Some(r) = ro {
                outputs.push(("--out", Path::new(r)));
            }
            ensure_no_path_conflicts(&[Path::new(elf_path)], &outputs)?;
            let (elf, fname) = load_elf_checked(elf_path)?;
            run_qimei_analyze(&elf, &fname, pva, jva, fo, ro)
        }
        "binobf-scan" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let ro = p.opt("--out");
            if let Some(r) = ro {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(r))])?;
            }
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            run_binobf_scan(&elf, &fname, ro)
        }
        "binobf-recover" | "jpt-recover" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &[
                    "--out",
                    "--ida",
                    "--ghidra",
                    "--out-json",
                    "--patch-out",
                    "--base-va",
                ],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let ro = p.opt("--out");
            let io = p.opt("--ida");
            let go = p.opt("--ghidra");
            let jo = p.opt("--out-json");
            let po = p.opt("--patch-out");
            let mut outputs = Vec::new();
            if let Some(r) = ro {
                outputs.push(("--out", Path::new(r)));
            }
            if let Some(i) = io {
                outputs.push(("--ida", Path::new(i)));
            }
            if let Some(g) = go {
                outputs.push(("--ghidra", Path::new(g)));
            }
            if let Some(j) = jo {
                outputs.push(("--out-json", Path::new(j)));
            }
            if let Some(pt) = po {
                outputs.push(("--patch-out", Path::new(pt)));
            }
            ensure_no_path_conflicts(&[Path::new(elf_path)], &outputs)?;
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            run_binobf_recover_ext(&elf, &fname, ro, io, go, jo, po)
        }
        "tprt-strings" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--disp", "--pool", "--cache", "--table"],
                &[],
                &[],
            )?;
            let elf_path = p.require_positional(0, "so")?;
            let out = p.opt("--out");
            if let Some(o) = out {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let disp_opt = p.opt_va("--disp")?;
            let pool_opt = p.opt_va("--pool")?;
            let cache_opt = p.opt_va("--cache")?;
            let table_opt = p.opt_va("--table")?;
            let (elf, fname) = load_elf_checked(elf_path)?;
            let auto = auto_locate_tprt_pool(&elf);
            let disp = disp_opt
                .or_else(|| auto.map(|x| x.0))
                .unwrap_or(DEFAULT_DISP_VA);
            let pool = pool_opt
                .or_else(|| auto.map(|x| x.1))
                .unwrap_or(DEFAULT_POOL_VA);
            let cache = cache_opt
                .or_else(|| auto.map(|x| x.2))
                .unwrap_or(DEFAULT_CACHE_VA);
            let table = table_opt
                .or_else(|| auto.map(|x| x.3))
                .unwrap_or(DEFAULT_TABLE_VA);
            run_tprt_strings(&elf, &fname, disp, pool, cache, table, out)
        }
        "themis-strings" => {
            let p = parse_subcommand_args(cmd, rest, 1, &["--out"], &[], &[])?;
            let elf_path = p.require_positional(0, "so")?;
            let out = p.opt("--out");
            if let Some(o) = out {
                ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(o))])?;
            }
            let (elf, fname) = load_elf_checked(elf_path)?;
            run_themis_strings(&elf, &fname, out)
        }
        "deflat-patch" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &["--out", "--base-va"],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "so|bin")?;
            let out = p.require_opt("--out")?;
            ensure_no_path_conflicts(&[Path::new(elf_path)], &[("--out", Path::new(out))])?;
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            run_deflat_patch(&elf, &fname, out)
        }
        "detect-scan" => {
            let p = parse_subcommand_args(
                cmd,
                rest,
                1,
                &[
                    "--out-md",
                    "--out-ida",
                    "--out-ghidra",
                    "--out-json",
                    "--tprt-disp",
                    "--tprt-pool",
                    "--tprt-table",
                    "--qimei-pool",
                    "--base-va",
                ],
                &[],
                &["--raw-arm64"],
            )?;
            let elf_path = p.require_positional(0, "elf|bin")?;
            let opts = DetectOptions {
                tprt_disp: p.opt_va("--tprt-disp")?,
                tprt_pool: p.opt_va("--tprt-pool")?,
                tprt_table: p.opt_va("--tprt-table")?,
                qimei_pool: p.opt_va("--qimei-pool")?,
                ..DetectOptions::default()
            };
            let out_md = p.opt("--out-md");
            let out_ida = p.opt("--out-ida");
            let out_ghidra = p.opt("--out-ghidra");
            let out_json = p.opt("--out-json");
            let mut outputs = Vec::new();
            if let Some(m) = out_md {
                outputs.push(("--out-md", Path::new(m)));
            }
            if let Some(i) = out_ida {
                outputs.push(("--out-ida", Path::new(i)));
            }
            if let Some(g) = out_ghidra {
                outputs.push(("--out-ghidra", Path::new(g)));
            }
            if let Some(j) = out_json {
                outputs.push(("--out-json", Path::new(j)));
            }
            ensure_no_path_conflicts(&[Path::new(elf_path)], &outputs)?;
            let (elf, fname) = load_elf_or_raw_checked(
                elf_path,
                p.has_flag("--raw-arm64"),
                p.opt_va("--base-va")?,
            )?;
            run_detect_scan_ext(&elf, &fname, &opts, out_md, out_ida, out_ghidra, out_json)
        }
        _ => Err(format!(
            "unknown command '{}' (run with --help for usage)",
            cmd
        )),
    }
}

fn run_apk_audit_cli(
    target: &str,
    out_md: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let tp = Path::new(target);
    if !tp.exists() {
        return Err(format!("target path '{}' does not exist", target));
    }
    let manifest_info = axml::inspect_apk_target(tp);
    let mut dex_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut static_exps: Vec<(String, String, u64)> = Vec::new();

    if tp.is_file() {
        if zip::is_zip_or_apk_file(tp) {
            let mut za = zip::ZipArchive::open(tp)?;
            let entries: Vec<(usize, String, u64)> = za
                .entries()
                .iter()
                .enumerate()
                .map(|(i, e)| (i, e.name.clone(), e.uncomp_size))
                .collect();
            for (eidx, ename, usz) in entries {
                if !ename.contains('/')
                    && ename.starts_with("classes")
                    && ename.ends_with(".dex")
                    && usz <= 64 * 1024 * 1024
                {
                    if let Ok(db) = za.read_entry_by_index(eidx, 64 * 1024 * 1024) {
                        dex_blobs.push((ename, db));
                    }
                } else if ename.starts_with("lib/arm64-v8a/")
                    && ename.ends_with(".so")
                    && usz <= 128 * 1024 * 1024
                {
                    if let Ok(sb) = za.read_entry_by_index(eidx, 128 * 1024 * 1024) {
                        if let Ok(elf) = Elf64::parse(sb) {
                            let snm = ename.rsplit('/').next().unwrap_or(&ename).to_string();
                            for s in &elf.symbols {
                                if s.shndx != 0 && s.value != 0 && s.name.starts_with("Java_") {
                                    static_exps.push((snm.clone(), s.name.clone(), s.value));
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let nm = tp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "classes.dex".into());
            let raw = fs::read(tp).map_err(|e| format!("failed to read '{}': {}", target, e))?;
            dex_blobs.push((nm, raw));
        }
    } else if tp.is_dir() {
        if let Ok(rd) = fs::read_dir(tp) {
            let mut dps = Vec::new();
            for ent in rd.flatten() {
                let p = ent.path();
                let nm = ent.file_name().to_string_lossy().into_owned();
                if p.is_file() && nm.starts_with("classes") && nm.ends_with(".dex") {
                    dps.push((nm, p));
                }
            }
            dps.sort_by(|a, b| a.0.cmp(&b.0));
            for (nm, p) in dps {
                if let Ok(db) = fs::read(&p) {
                    dex_blobs.push((nm, db));
                }
            }
        }
        let lib_dir = tp.join("lib").join("arm64-v8a");
        if lib_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&lib_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("so") {
                        let snm = ent.file_name().to_string_lossy().into_owned();
                        if let Ok(sb) = fs::read(&p) {
                            if let Ok(elf) = Elf64::parse(sb) {
                                for s in &elf.symbols {
                                    if s.shndx != 0 && s.value != 0 && s.name.starts_with("Java_") {
                                        static_exps.push((snm.clone(), s.name.clone(), s.value));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let refs: Vec<(&str, &[u8])> = dex_blobs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let dex_rep = dex_audit::correlate_dex_with_native_exports(&refs, &static_exps, &[]);

    let mut md = String::from("# APK Manifest、签名证书与 DEX `native` 绑定静态审计报告\n\n");
    if let Some(ref mf) = manifest_info {
        md.push_str(&format!(
            "- **包名 (`package`)**：`{}`\n- **版本**：`{}` (`versionCode={:?}`)\n- **`Application` 入口类**：`{}`\n- **加固壳识别**：**{}**\n- **签名证书 (`{}`)**：SHA-256 = `{}`\n\n",
            mf.package_name.as_deref().unwrap_or("—"),
            mf.version_name.as_deref().unwrap_or("—"),
            mf.version_code,
            mf.application_class.as_deref().unwrap_or("—"),
            mf.detected_packer_shell.unwrap_or("未检出已知 DEX 壳 Application"),
            mf.cert_file_name.as_deref().unwrap_or("—"),
            mf.cert_sha256.as_deref().unwrap_or("—"),
        ));
    }
    md.push_str(&dex_audit::render_dex_jni_markdown(&dex_rep));

    if let Some(jp) = out_json {
        cli::atomic_write_bytes(
            Path::new(jp),
            dex_audit::render_dex_jni_json(&dex_rep).as_bytes(),
        )?;
        println!("[apk-audit] Wrote JSON -> {}", jp);
    }
    write_out_checked(
        out_md,
        &md,
        &format!(
            "[apk-audit] pkg={:?} shell={:?} dex_files={} native_methods={} (static_bound={}) -> {}",
            manifest_info.as_ref().and_then(|m| m.package_name.as_deref()),
            manifest_info.as_ref().and_then(|m| m.detected_packer_shell),
            dex_rep.dex_files_scanned,
            dex_rep.total_native_methods,
            dex_rep.resolved_count,
            out_md.unwrap_or("stdout")
        ),
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        if is_standalone_double_click_console() {
            if let Err(err) = run_gui_server(None, None, false) {
                eprintln!("error: {}", err);
                std::process::exit(1);
            }
            return;
        }
        print_usage();
        std::process::exit(1);
    }
    if matches!(args[1].as_str(), "help" | "-h" | "--help") {
        print_usage();
        std::process::exit(0);
    }
    if matches!(args[1].as_str(), "-V" | "--version" | "version") {
        println!("tersafe-re {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if let Err(err) = dispatch_cli(&args) {
        if let Some(sub) = err.strip_prefix(SUBCOMMAND_HELP_PREFIX) {
            if let Some(u) = subcommand_usage_line(sub) {
                println!("Usage:\n  {}", u);
            } else {
                print_usage();
            }
            return;
        }
        eprintln!("error: {}", err);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subcommand_help_dispatch_and_usage_coverage() {
        for sub in [
            "gui",
            "info",
            "symbols",
            "scan-vm",
            "decrypt-strings",
            "tprt-strings",
            "themis-strings",
            "vm-funcs",
            "vm-lift",
            "secsdk-unpack",
            "objvm-unpack",
            "objvm-audit",
            "cloud-rules",
            "tp-assets",
            "tp-unpack",
            "il2cpp-metadata",
            "qjbc-decompile",
            "apk-audit",
            "devirt",
            "deflatten",
            "deflat-patch",
            "export-named",
            "secsdk-vmp",
            "qimei-analyze",
            "binobf-scan",
            "binobf-recover",
            "jpt-recover",
            "detect-scan",
            "emu-check",
            "emu",
            "auto-recover",
        ] {
            assert!(
                subcommand_usage_line(sub).is_some(),
                "missing usage line for {}",
                sub
            );
            let argv = vec![
                "tersafe-re".to_string(),
                sub.to_string(),
                "--help".to_string(),
            ];
            let res = dispatch_cli(&argv).unwrap_err();
            assert_eq!(res, format!("{}{}", SUBCOMMAND_HELP_PREFIX, sub));
        }
    }
}
