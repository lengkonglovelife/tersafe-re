mod arm64;
mod binobf;
mod cfg;
mod deflat_patch;
mod detect;
mod devirt;
mod elf;
mod emu;
mod inflate;
mod mutivmp_lift;
mod objvm;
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

use binobf::{run_binobf_recover, run_binobf_scan};
use cfg::deflatten_to_reports;
use deflat_patch::run_deflat_patch;
use detect::{run_detect_scan, DetectOptions};
use devirt::{devirt_single_func, find_plt_targets, profile_func, scan_vm_and_cff};
use elf::{bind_str, shannon_entropy, type_str, Elf64, Symbol};
use emu::{run_emu_check, run_emu_cli};
use mutivmp_lift::run_secsdk_unpack;
use objvm::run_objvm_unpack_cli;
use pipeline::run_auto_recover;
use qimei::{run_qimei_analyze, scan_direct_syscalls};
use qjbc::run_qjbc_decompile_cli;
use secsdk::run_secsdk_vmp;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use strings::{find_all_decryptors, scan_and_decrypt_all, DecryptedRef};
use themis::run_themis_strings;
use tp_assets::run_tp_assets;
use tp_unpack::run_tp_unpack_cli;
use tprt_strings::{
    auto_locate_tprt_pool, run_tprt_strings, DEFAULT_CACHE_VA, DEFAULT_DISP_VA, DEFAULT_POOL_VA,
    DEFAULT_TABLE_VA,
};
use vm_lift::{run_vm_lift, DEFAULT_SECSDK_TABLE_VA};

fn parse_va_arg(s: &str) -> u64 {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).expect("invalid hex VA")
    } else {
        t.parse::<u64>().expect("invalid decimal VA")
    }
}

fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn write_out(path: Option<&str>, content: &str, summary: &str) {
    if let Some(p) = path {
        if let Some(parent) = Path::new(p).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut f = fs::File::create(p).expect("failed to create output file");
        f.write_all(content.as_bytes()).expect("failed to write output file");
        println!("{}", summary);
    } else {
        print!("{}", content);
    }
}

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
    refs: &[DecryptedRef],
) -> Vec<(u64, String, String, u64)> {
    // Try direct C-strings first; if empty (like libtprt.so .bss populated in .init_array), match decrypted init stores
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
        let fn_resolved = if fn_va != 0 {
            fn_va
        } else {
            // Check .init_array functions for direct ADRP+ADD or ADR references to base+16
            0
        };
        rows.push((i, n, s, fn_resolved));
    }
    let _ = refs;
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

fn print_usage() {
    eprintln!("tersafe-re v{} - Pure-Rust ARM64 ELF Analyzer, Devirtualizer, Deobfuscator & Unicorn Emulator", env!("CARGO_PKG_VERSION"));
    eprintln!("(zero external Rust crates, zero Python runtime dependency)");
    eprintln!("\nStatic Analysis & Patching Commands:");
    eprintln!("  tersafe-re info <elf>");
    eprintln!("  tersafe-re symbols <elf> [--out <md>]");
    eprintln!("  tersafe-re scan-vm <elf>");
    eprintln!("  tersafe-re decrypt-strings <elf> [--out <txt>]");
    eprintln!("  tersafe-re tprt-strings <so> [--out <txt>] [--disp <va>] [--pool <va>] [--cache <va>] [--table <va>]");
    eprintln!("  tersafe-re themis-strings <so> [--out <md>]");
    eprintln!("  tersafe-re vm-funcs <elf> [--named-only] [--out <md>]");
    eprintln!("  tersafe-re vm-lift [--tprt <so>] [--tprt-table <va>] [--tprt-pfn <va>] [--secsdk <so>] [--secsdk-table <va>] [--secsdk-dat <dat>] [--out <txt>]");
    eprintln!("  tersafe-re secsdk-unpack <dat|apk_or_assets_dir> --out-dir <dir>");
    eprintln!("  tersafe-re objvm-unpack <libtersafe.so> --out-dir <dir>");
    eprintln!("  tersafe-re tp-assets <assets_or_apk_dir> [--apk-dir <dir>] [--out <md>]");
    eprintln!("  tersafe-re devirt <elf> --va <addr> [--out <txt>]");
    eprintln!("  tersafe-re deflatten <elf> --va <addr> [--out <txt>] [--dot <file.dot>]");
    eprintln!("  tersafe-re deflat-patch <so> --out <patched.so>");
    eprintln!("  tersafe-re export-named <elf> --out <md>");
    eprintln!("  tersafe-re secsdk-vmp <elf> [--jtable <va>] [--funcs-out <md>] [--out <md>]");
    eprintln!("  tersafe-re qimei-analyze <elf> [--pool <va>] [--jni-table <va>] [--funcs-out <md>] [--out <md>]");
    eprintln!("  tersafe-re binobf-scan <elf> [--out <md>]");
    eprintln!("  tersafe-re binobf-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]");
    eprintln!("  tersafe-re detect-scan <elf> [--out-md <md>] [--out-ida <py>] [--out-json <json>]");
    eprintln!("                         [--tprt-disp <va>] [--tprt-pool <va>] [--tprt-table <va>] [--qimei-pool <va>]");
    eprintln!("  tersafe-re jpt-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]");
    eprintln!("  tersafe-re objvm-unpack <so> --out-dir <dir>");
    eprintln!("  tersafe-re tp-unpack <so|apk_dir> --out-dir <dir> [--pak-obb <main.obb.png>] [--aes-key <64hex>] [--skip-large-mb <mb>] [--out <report.md>]");
    eprintln!("  tersafe-re qjbc-decompile <qjbc_file|dir> --out-dir <dir> [--emit-asm] [--out <report.md>]");
    eprintln!("\nDynamic Unicorn FFI & Pipeline Commands:");
    eprintln!("  tersafe-re emu-check [--unicorn-lib <path>]");
    eprintln!("  tersafe-re emu <so> [--deep] [--pkg <name>] [--assets-dir <dir>] [--dump-jit <dir>] [--run-threads] [--watch <start:end>] [--unicorn-lib <path>]");
    eprintln!("  tersafe-re auto-recover <so|dir> --out-dir <dir> [--cache-dir <dir>] [--only <list>] [--skip-patch] [--unicorn-lib <path>]");
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn parse_watch_ranges(args: &[String]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--watch" && i + 1 < args.len() {
            let parts: Vec<&str> = args[i + 1].split(':').collect();
            if parts.len() == 2 {
                out.push((parse_va_arg(parts[0]), parse_va_arg(parts[1])));
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "help" | "-h" | "--help") {
        print_usage();
        std::process::exit(if args.len() < 2 { 1 } else { 0 });
    }

    let cmd = args[1].as_str();

    // Commands that don't take a single mandatory ELF input up front
    match cmd {
        "emu-check" => {
            let ul = opt_value(&args, "--unicorn-lib");
            run_emu_check(ul.as_deref());
            return;
        }
        "vm-lift" => {
            let tp = opt_value(&args, "--tprt");
            let tt = opt_value(&args, "--tprt-table").map(|s| parse_va_arg(&s));
            let tf = opt_value(&args, "--tprt-pfn").map(|s| parse_va_arg(&s));
            let sp = opt_value(&args, "--secsdk");
            let st = opt_value(&args, "--secsdk-table")
                .map(|s| parse_va_arg(&s))
                .unwrap_or(DEFAULT_SECSDK_TABLE_VA);
            let sd = opt_value(&args, "--secsdk-dat");
            let out = opt_value(&args, "--out");
            run_vm_lift(
                tp.as_deref(),
                tt,
                tf,
                sp.as_deref(),
                st,
                sd.as_deref(),
                out.as_deref(),
            );
            return;
        }
        "secsdk-unpack" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let out_dir =
                opt_value(&args, "--out-dir").expect("secsdk-unpack requires --out-dir <dir>");
            run_secsdk_unpack(target, &out_dir);
            return;
        }
        "objvm-unpack" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let out_dir =
                opt_value(&args, "--out-dir").expect("objvm-unpack requires --out-dir <dir>");
            run_objvm_unpack_cli(target, &out_dir);
            return;
        }
        "tp-assets" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let apk_dir = opt_value(&args, "--apk-dir");
            let out = opt_value(&args, "--out");
            run_tp_assets(target, apk_dir.as_deref(), out.as_deref());
            return;
        }
        "tp-unpack" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let out_dir =
                opt_value(&args, "--out-dir").expect("tp-unpack requires --out-dir <dir>");
            let pak_obb = opt_value(&args, "--pak-obb");
            let aes_key = opt_value(&args, "--aes-key");
            let skip_large = opt_value(&args, "--skip-large-mb")
                .and_then(|s| s.parse::<u64>().ok());
            let rep_out = opt_value(&args, "--out");
            run_tp_unpack_cli(
                target,
                &out_dir,
                pak_obb.as_deref(),
                aes_key.as_deref(),
                skip_large,
                rep_out.as_deref(),
            );
            return;
        }
        "qjbc-decompile" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let out_dir =
                opt_value(&args, "--out-dir").expect("qjbc-decompile requires --out-dir <dir>");
            let emit_asm = has_flag(&args, "--emit-asm");
            let rep_out = opt_value(&args, "--out");
            run_qjbc_decompile_cli(target, &out_dir, emit_asm, rep_out.as_deref());
            return;
        }
        "auto-recover" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let target = &args[2];
            let out_dir = opt_value(&args, "--out-dir").expect("auto-recover requires --out-dir <dir>");
            let cache_dir = opt_value(&args, "--cache-dir");
            let only = opt_value(&args, "--only");
            let skip_patch = has_flag(&args, "--skip-patch");
            let ul = opt_value(&args, "--unicorn-lib");
            run_auto_recover(
                target,
                &out_dir,
                cache_dir.as_deref(),
                only.as_deref(),
                skip_patch,
                ul.as_deref(),
            );
            return;
        }
        "emu" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(1);
            }
            let so_path = &args[2];
            let deep = has_flag(&args, "--deep");
            let pkg = opt_value(&args, "--pkg").unwrap_or_else(|| "com.example.app".into());
            let assets = opt_value(&args, "--assets-dir");
            let dump_jit = opt_value(&args, "--dump-jit");
            let run_threads = has_flag(&args, "--run-threads");
            let watch = parse_watch_ranges(&args);
            let ul = opt_value(&args, "--unicorn-lib");
            run_emu_cli(
                so_path,
                deep,
                &pkg,
                assets.as_deref(),
                &watch,
                dump_jit.as_deref(),
                run_threads,
                ul.as_deref(),
            );
            return;
        }
        _ => {}
    }

    if args.len() < 3 {
        print_usage();
        std::process::exit(1);
    }

    let elf_path = &args[2];
    let data = fs::read(elf_path).expect("failed to read ELF file");
    let elf = Elf64::parse(data).expect("failed to parse ELF64");

    match cmd {
        "info" => {
            println!("=== ELF64 OVERVIEW: {} ({} bytes) ===", elf_path, elf.data.len());
            println!(
                "Sections: {}, .eh_frame FDE Functions: {}, R_AARCH64_RELATIVE: {}",
                elf.sections.len(),
                elf.fdes.len(),
                elf.rela_relative.len()
            );
            println!("\n{:<22} {:>10} {:>10} {:>10} {:>7}", "Section", "VA", "Offset", "Size", "Entropy");
            for s in &elf.sections {
                if s.name.is_empty() {
                    continue;
                }
                let ent = if s.sh_type != 8 && (s.sh_offset + s.sh_size) as usize <= elf.data.len() {
                    shannon_entropy(&elf.data[s.sh_offset as usize..(s.sh_offset + s.sh_size) as usize])
                } else {
                    0.0
                };
                println!("{:<22} 0x{:08x} 0x{:08x} {:>10} {:>7.3}", s.name, s.sh_addr, s.sh_offset, s.sh_size, ent);
            }
            let inits = elf.parse_init_array();
            println!("\n=== .init_array ({} entries) ===", inits.len());
            for (i, (slot, addr)) in inits.iter().enumerate() {
                println!("  [{:02}] slot=0x{:08x} -> 0x{:08x}", i, slot, addr);
            }
        }
        "symbols" => {
            let out_file = opt_value(&args, "--out");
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
            funcs_defined.sort_by_key(|s| (s.value, s.name.clone()));
            funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

            let mut buf = String::new();
            buf.push_str(&format!(
                "# Named Symbols in {}\n\n- Defined Functions: **{}**\n- Defined Objects: **{}**\n- Imported/Undefined: **{}**\n- `.eh_frame` Total Functions: **{}**\n\n",
                Path::new(elf_path).file_name().unwrap().to_string_lossy(),
                funcs_defined.len(),
                others_defined.len(),
                funcs_imported.len(),
                elf.fdes.len()
            ));
            buf.push_str("## Defined Named Functions\n\n| # | VA | Size | Bind | Table | Name |\n|---:|---|---:|---|---|---|\n");
            for (i, s) in funcs_defined.iter().enumerate() {
                buf.push_str(&format!(
                    "| {} | `0x{:08x}` | {} | {} | {} | `{}` |\n",
                    i + 1, s.value, s.size, bind_str(s.bind), s.table, s.name
                ));
            }
            if !others_defined.is_empty() {
                buf.push_str("\n## Defined Non-Function Objects\n\n| # | VA | Size | Type | Bind | Name |\n|---:|---|---:|---|---|---|\n");
                for (i, s) in others_defined.iter().enumerate() {
                    buf.push_str(&format!(
                        "| {} | `0x{:08x}` | {} | {} | {} | `{}` |\n",
                        i + 1, s.value, s.size, type_str(s.sym_type), bind_str(s.bind), s.name
                    ));
                }
            }
            buf.push_str("\n## Imported / Undefined Symbols\n\n| # | Type | Bind | Name |\n|---:|---|---|---|\n");
            for (i, s) in funcs_imported.iter().enumerate() {
                buf.push_str(&format!("| {} | {} | {} | `{}` |\n", i + 1, type_str(s.sym_type), bind_str(s.bind), s.name));
            }
            write_out(out_file.as_deref(), &buf, &format!("Wrote symbols to {}", out_file.as_deref().unwrap_or("stdout")));
        }
        "scan-vm" => {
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
                println!("  0x{:08x}  BR={:<3} BLR={:<3} SVC={:<3} MSR_NZCV={:<3} MRS_NZCV={:<3}", va, wb, wbl, ws, wm, wmr);
            }
        }
        "decrypt-strings" => {
            let out_file = opt_value(&args, "--out");
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let Some(pool_base) = pool_opt else {
                eprintln!("No ACE 100-decryptor string pool detected in {}", elf_path);
                return;
            };
            let (refs, wrappers) = scan_and_decrypt_all(&elf, pool_base, &decs);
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
                Path::new(elf_path).file_name().unwrap().to_string_lossy(),
                pool_base, decs.len(), wrappers.len(), refs.len(), passed, uniq.len()
            ));
            buf.push_str("## Decryptor Table\n");
            for d in decs.values() {
                buf.push_str(&format!("0x{:08x}: xor=0x{:02x} add={}\n", d.va, d.c_xor, d.c_add));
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
                out_file.as_deref().unwrap_or("stdout")
            );
            write_out(out_file.as_deref(), &buf, &msg);
        }
        "vm-funcs" => {
            let named_only = args.iter().any(|a| a == "--named-only");
            let out_file = opt_value(&args, "--out");
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();

            let mut tag_counts: BTreeMap<&str, usize> = BTreeMap::new();
            let mut rows = Vec::new();
            for f in &elf.fdes {
                if named_only && !elf.addr_to_name.contains_key(&f.start) {
                    continue;
                }
                let p = profile_func(&elf, f, &plt_map, &refs);
                *tag_counts.entry(p.tag).or_insert(0) += 1;
                if named_only || p.tag != "PLAIN" {
                    rows.push(p);
                }
            }
            let mut buf = String::new();
            buf.push_str(&format!("# Protection / Virtualization Profile ({})\n\n", if named_only { "Named Functions Only" } else { "All Non-Plain .eh_frame Functions" }));
            buf.push_str(&format!("- Total `.eh_frame` FDEs: **{}**\n", elf.fdes.len()));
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
                buf.push_str(&format!("\n*... showing top 500 of {} matching functions.*\n", rows.len()));
            }
            write_out(
                out_file.as_deref(),
                &buf,
                &format!("Profiled {} matching functions -> {}", rows.len(), out_file.as_deref().unwrap_or("stdout")),
            );
        }
        "devirt" => {
            let va_str = opt_value(&args, "--va").expect("missing --va <addr>");
            let va = parse_va_arg(&va_str);
            let out_file = opt_value(&args, "--out");
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();
            let report = devirt_single_func(&elf, va, &plt_map, &refs);
            write_out(out_file.as_deref(), &report, &format!("Wrote devirt analysis for 0x{:08x} to {}", va, out_file.as_deref().unwrap_or("stdout")));
        }
        "deflatten" => {
            let va_str = opt_value(&args, "--va").expect("missing --va <addr>");
            let va = parse_va_arg(&va_str);
            let out_file = opt_value(&args, "--out");
            let dot_file = opt_value(&args, "--dot");
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();
            let (txt, dot) = deflatten_to_reports(&elf, va, &plt_map, &refs);
            if let Some(dp) = dot_file.as_deref() {
                write_out(Some(dp), &dot, &format!("Wrote DOT graph for 0x{:08x} to {}", va, dp));
            }
            write_out(out_file.as_deref(), &txt, &format!("Wrote deflattened CFG for 0x{:08x} to {}", va, out_file.as_deref().unwrap_or("stdout")));
        }
        "export-named" => {
            let out_file = opt_value(&args, "--out").expect("missing --out <md>");
            let plt_map = find_plt_targets(&elf);
            let (pool_opt, decs) = find_all_decryptors(&elf);
            let refs = pool_opt
                .map(|pb| scan_and_decrypt_all(&elf, pb, &decs).0)
                .unwrap_or_default();
            let mut funcs_defined: Vec<&Symbol> = elf
                .symbols
                .iter()
                .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type == 2)
                .collect();
            funcs_defined.sort_by_key(|s| (s.value, s.name.clone()));

            let mut others_defined: Vec<&Symbol> = elf
                .symbols
                .iter()
                .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type != 2)
                .collect();
            others_defined.sort_by_key(|s| (s.value, s.name.clone()));

            let mut funcs_imported: Vec<&Symbol> = elf
                .symbols
                .iter()
                .filter(|s| !(s.shndx != 0 && s.value != 0) && (s.sym_type == 2 || s.sym_type == 0))
                .collect();
            funcs_imported.sort_by(|a, b| a.name.cmp(&b.name));

            let mut tag_counts: BTreeMap<&str, usize> = BTreeMap::new();
            for f in &elf.fdes {
                let p = profile_func(&elf, f, &plt_map, &refs);
                *tag_counts.entry(p.tag).or_insert(0) += 1;
            }

            let fname_base = Path::new(elf_path).file_name().unwrap().to_string_lossy();
            let mut buf = String::new();
            buf.push_str(&format!("# `{}` 全部命名函数清单与保护状态\n\n", fname_base));
            buf.push_str(&format!("- **文件大小**：`{}` B（ARM64 ELF64）\n", elf.data.len()));
            if let Some(tss_sym) = others_defined.iter().find(|s| s.name == "g_AllTssExportFunc") {
                let ver_ptr = elf.read_ptr_resolved(tss_sym.value + 8);
                let ver_str = if ver_ptr != 0 { elf.read_cstr_va(ver_ptr) } else { String::new() };
                if !ver_str.is_empty() {
                    buf.push_str(&format!("- **版本字符串**（`g_AllTssExportFunc[1] @ 0x{:08x}`）：`{}`\n", ver_ptr, ver_str));
                }
            }
            buf.push_str(&format!("- **导出命名函数（`.dynsym`）**：**{}**\n", funcs_defined.len()));
            buf.push_str(&format!("- **导出数据对象（`.dynsym`）**：**{}**\n", others_defined.len()));
            buf.push_str(&format!("- **`.plt` 导入解析函数**：**{}**\n", plt_map.len()));
            buf.push_str(&format!("- **全部未定义/导入符号（`.dynsym`）**：**{}**\n", funcs_imported.len()));
            buf.push_str(&format!("- **`.init_array` 构造器函数**：**{}**\n", elf.parse_init_array().len()));
            buf.push_str(&format!("- **`.eh_frame` 全量函数边界（含 `sub_*`）**：**{}**\n", elf.fdes.len()));
            buf.push_str("- **全量函数保护分类统计**：\n");
            for (tag, cnt) in &tag_counts {
                buf.push_str(&format!("  - `{}`：**{}**\n", tag, cnt));
            }

            buf.push_str(&format!("\n---\n\n## 一、全部导出命名函数（{} 个，含反混淆/反平坦化指标）\n\n", funcs_defined.len()));
            buf.push_str("| # | VA | Size (B) | Bind | 保护标签 | BR | CSEL | CFF_CMP | MBA | `kill` | 名称 | 解密字符串摘录 |\n|---:|---|---:|---|---|---:|---:|---:|---:|:-:|---|---|\n");
            for (i, s) in funcs_defined.iter().enumerate() {
                let f = elf.fdes.iter().find(|x| x.start == s.value).cloned().unwrap_or(elf::FdeFunc {
                    start: s.value,
                    end: s.value + s.size,
                    size: s.size,
                });
                let p = profile_func(&elf, &f, &plt_map, &refs);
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
                buf.push_str(&format!("\n---\n\n## 二、全部导出数据对象（{} 个）\n\n", others_defined.len()));
                buf.push_str("| # | VA | Size (B) | Type | Bind | 名称 |\n|---:|---|---:|---|---|---|\n");
                for (i, s) in others_defined.iter().enumerate() {
                    buf.push_str(&format!(
                        "| {} | `0x{:08x}` | {} | {} | {} | `{}` |\n",
                        i + 1, s.value, s.size, type_str(s.sym_type), bind_str(s.bind), s.name
                    ));
                }
            }

            if let Some(tss_sym) = others_defined.iter().find(|s| s.name == "g_AllTssExportFunc") {
                let slots = (tss_sym.size / 8).max(1);
                buf.push_str(&format!("\n---\n\n## 三、`g_AllTssExportFunc` 函数指针表（`0x{:08x}`, {} B / {} 槽）\n\n", tss_sym.value, tss_sym.size, slots));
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
                            .map(|o| u64::from_le_bytes(elf.data[o..o + 8].try_into().unwrap()))
                            .unwrap_or(0);
                        format!("常量 `{}`", raw)
                    } else if tgt == 0 {
                        "`NULL`".to_string()
                    } else if let Some(n) = elf.addr_to_name.get(&tgt) {
                        format!("`{}`", n)
                    } else {
                        format!("`sub_{:06x}`", tgt)
                    };
                    buf.push_str(&format!("| {} | `0x{:08x}` | `0x{:08x}` | {} |\n", i, sva, tgt, desc));
                }

                if let Some(jni_va) = find_static_tersafe_jni_table(&elf) {
                    buf.push_str(&format!("\n---\n\n## 四、`JNI_OnLoad` 静态注册表 `JNINativeMethod[3]`（`0x{:08x}`）\n\n", jni_va));
                    buf.push_str("| # | Java 方法名 | 签名 | Native 函数 VA | 保护标签 |\n|---:|---|---|---|---|\n");
                    for (i, n, s, fn_va) in resolve_jni_table_from_refs(&elf, jni_va, 3, &refs) {
                        let tag = elf
                            .find_func_by_va(fn_va)
                            .map(|f| profile_func(&elf, f, &plt_map, &refs).tag)
                            .unwrap_or("UNKNOWN");
                        buf.push_str(&format!("| {} | `{}` | `{}` | `0x{:08x}` | `{}` |\n", i, n, s, fn_va, tag));
                    }
                }
            }

            for tbl_name in ["g_tprt_pfn_array", "g_tprt_ori_array"] {
                if let Some(sym) = others_defined.iter().find(|s| s.name == tbl_name) {
                    let slots = sym.size / 8;
                    buf.push_str(&format!("\n---\n\n## `{}` 函数指针/状态表（`0x{:08x}`, {} B / {} 槽）\n\n", tbl_name, sym.value, sym.size, slots));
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
                        buf.push_str(&format!("| {} | `0x{:08x}` | `0x{:016x}` | {} |\n", i, sva, tgt, desc));
                    }
                }
            }

            let syscalls = scan_direct_syscalls(&elf);
            if !syscalls.is_empty() {
                let mut sc_cnt: BTreeMap<(u32, &'static str), usize> = BTreeMap::new();
                for s in &syscalls {
                    *sc_cnt.entry((s.nr, s.sys_name)).or_insert(0) += 1;
                }
                buf.push_str(&format!("\n---\n\n## 直调 `SVC #0` 系统调用汇总（共 {} 处）\n\n", syscalls.len()));
                buf.push_str("| Syscall 号 | 系统调用名 | 出现次数 |\n|---:|---|---:|\n");
                for ((nr, nm), cnt) in &sc_cnt {
                    if *nr == u32::MAX {
                        buf.push_str(&format!("| dynamic | `indirect/dynamic_x8` | {} |\n", cnt));
                    } else {
                        buf.push_str(&format!("| {} | `{}` | {} |\n", nr, nm, cnt));
                    }
                }
            }

            buf.push_str(&format!("\n---\n\n## `.init_array` 构造器函数（{} 个）\n\n", elf.parse_init_array().len()));
            buf.push_str("| # | Slot VA | Target VA | Size (B) | 保护标签 |\n|---:|---|---|---:|---|\n");
            for (i, (slot, tgt)) in elf.parse_init_array().iter().enumerate() {
                let (sz, tag) = elf
                    .find_func_by_va(*tgt)
                    .map(|f| (f.size, profile_func(&elf, f, &plt_map, &refs).tag))
                    .unwrap_or((0, "UNKNOWN"));
                buf.push_str(&format!("| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n", i, slot, tgt, sz, tag));
            }

            buf.push_str(&format!("\n---\n\n## 全部 `.dynsym` 导入 / 未定义符号（{} 个）\n\n", funcs_imported.len()));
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
                buf.push_str(&format!("| {} | {} | {} | {} | `{}` |\n", i + 1, type_str(s.sym_type), bind_str(s.bind), pstr, s.name));
            }

            write_out(
                Some(&out_file),
                &buf,
                &format!("Exported full named functions list ({} exports, {} imports, {} FDEs) -> {}", funcs_defined.len(), funcs_imported.len(), elf.fdes.len(), out_file),
            );
        }
        "secsdk-vmp" => {
            let jt = opt_value(&args, "--jtable").map(|s| parse_va_arg(&s));
            let fo = opt_value(&args, "--funcs-out");
            let ro = opt_value(&args, "--out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_secsdk_vmp(&elf, &fname, jt, fo.as_deref(), ro.as_deref());
        }
        "qimei-analyze" => {
            let pva = opt_value(&args, "--pool").map(|s| parse_va_arg(&s));
            let jva = opt_value(&args, "--jni-table").map(|s| parse_va_arg(&s));
            let fo = opt_value(&args, "--funcs-out");
            let ro = opt_value(&args, "--out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_qimei_analyze(&elf, &fname, pva, jva, fo.as_deref(), ro.as_deref());
        }
        "binobf-scan" => {
            let ro = opt_value(&args, "--out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_binobf_scan(&elf, &fname, ro.as_deref());
        }
        "binobf-recover" | "jpt-recover" => {
            let ro = opt_value(&args, "--out");
            let io = opt_value(&args, "--ida");
            let po = opt_value(&args, "--patch-out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_binobf_recover(&elf, &fname, ro.as_deref(), io.as_deref(), po.as_deref());
        }
        "tprt-strings" => {
            let auto = auto_locate_tprt_pool(&elf);
            let disp = opt_value(&args, "--disp")
                .map(|s| parse_va_arg(&s))
                .or_else(|| auto.map(|x| x.0))
                .unwrap_or(DEFAULT_DISP_VA);
            let pool = opt_value(&args, "--pool")
                .map(|s| parse_va_arg(&s))
                .or_else(|| auto.map(|x| x.1))
                .unwrap_or(DEFAULT_POOL_VA);
            let cache = opt_value(&args, "--cache")
                .map(|s| parse_va_arg(&s))
                .or_else(|| auto.map(|x| x.2))
                .unwrap_or(DEFAULT_CACHE_VA);
            let table = opt_value(&args, "--table")
                .map(|s| parse_va_arg(&s))
                .or_else(|| auto.map(|x| x.3))
                .unwrap_or(DEFAULT_TABLE_VA);
            let out = opt_value(&args, "--out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_tprt_strings(&elf, &fname, disp, pool, cache, table, out.as_deref());
        }
        "themis-strings" => {
            let out = opt_value(&args, "--out");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_themis_strings(&elf, &fname, out.as_deref());
        }
        "deflat-patch" => {
            let out = opt_value(&args, "--out").expect("deflat-patch requires --out <patched.so>");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_deflat_patch(&elf, &fname, &out);
        }
        "detect-scan" => {
            let opts = DetectOptions {
                tprt_disp: opt_value(&args, "--tprt-disp").map(|s| parse_va_arg(&s)),
                tprt_pool: opt_value(&args, "--tprt-pool").map(|s| parse_va_arg(&s)),
                tprt_table: opt_value(&args, "--tprt-table").map(|s| parse_va_arg(&s)),
                qimei_pool: opt_value(&args, "--qimei-pool").map(|s| parse_va_arg(&s)),
                ..DetectOptions::default()
            };
            let out_md = opt_value(&args, "--out-md");
            let out_ida = opt_value(&args, "--out-ida");
            let out_json = opt_value(&args, "--out-json");
            let fname = Path::new(elf_path).file_name().unwrap().to_string_lossy().into_owned();
            run_detect_scan(
                &elf,
                &fname,
                &opts,
                out_md.as_deref(),
                out_ida.as_deref(),
                out_json.as_deref(),
            );
        }
        _ => {
            eprintln!("Unknown command: {}", cmd);
            std::process::exit(1);
        }
    }
}
