use crate::devirt::{find_plt_targets, profile_func};
use crate::elf::{r_u32, Elf64, FdeFunc};
use crate::qimei::{scan_direct_syscalls, SyscallHit};
use std::collections::BTreeMap;

pub struct BinobfScanResult {
    pub total_br: usize,
    pub arith_br: usize,
    pub full_chain_br: usize,
    pub sites_by_func: BTreeMap<u64, (usize, usize, usize)>, // (total_br, arith_br, full_chain)
    pub syscalls: Vec<SyscallHit>,
    pub syscall_counts: BTreeMap<(u32, &'static str), usize>,
}

fn is_br(insn: u32) -> bool {
    (insn & 0xFFFF_FC1F) == 0xD61F_0000
}

fn br_reg(insn: u32) -> u32 {
    (insn >> 5) & 0x1F
}

fn is_add_sub_rd(insn: u32, rd: u32) -> bool {
    // ADD/SUB (shifted/extended register, 64-bit) writing rd
    let rd_match = (insn & 0x1F) == rd;
    let is_add_reg = (insn & 0x7F20_0000) == 0x0B00_0000; // ADD/SUB shifted reg
    let is_add_ext = (insn & 0x7F20_0000) == 0x0B20_0000; // ADD/SUB extended reg
    let is_add_imm = (insn & 0x7F00_0000) == 0x1100_0000; // ADD/SUB imm
    rd_match && (is_add_reg || is_add_ext || is_add_imm)
}

fn is_ldr_x_rd(insn: u32, rd: u32) -> bool {
    let rd_match = (insn & 0x1F) == rd;
    // LDR (register) 64-bit: 0xF860_0800 mask 0xFFE0_0C00 (also covers scaled/unscaled reg/imm)
    let is_ldr_reg = (insn & 0xFFE0_0C00) == 0xF860_0800;
    let is_ldr_uimm = (insn & 0xFFC0_0000) == 0xF940_0000;
    let is_ldur = (insn & 0xFFE0_0C00) == 0xF840_0000;
    rd_match && (is_ldr_reg || is_ldr_uimm || is_ldur)
}

fn is_csel(insn: u32) -> bool {
    // CSEL Xd, Xn, Xm, cond (64-bit or 32-bit)
    (insn & 0x7FE0_0C00) == 0x1A80_0000
}

pub fn scan_binobf(elf: &Elf64) -> BinobfScanResult {
    let mut total_br = 0usize;
    let mut arith_br = 0usize;
    let mut full_chain_br = 0usize;
    let mut sites_by_func: BTreeMap<u64, (usize, usize, usize)> = BTreeMap::new();

    if let Some(text) = elf.section(".text") {
        let base_off = text.sh_offset as usize;
        let base_va = text.sh_addr;
        let sz = text.sh_size as usize;
        let mut p = 0usize;
        while p + 4 <= sz && base_off + p + 4 <= elf.data.len() {
            let insn = r_u32(&elf.data, base_off + p);
            if is_br(insn) {
                total_br += 1;
                let rn = br_reg(insn);
                let va = base_va + p as u64;
                let fva = elf.find_func_by_va(va).map(|f| f.start).unwrap_or(va);

                let mut has_arith = false;
                let mut arith_idx = 0usize;
                for back in 1..=3usize {
                    if p >= back * 4 {
                        let prev = r_u32(&elf.data, base_off + p - back * 4);
                        if is_add_sub_rd(prev, rn) {
                            has_arith = true;
                            arith_idx = back;
                            break;
                        }
                    }
                }

                let mut has_full_chain = false;
                if has_arith {
                    arith_br += 1;
                    // Look back up to 8 instructions for LDR Xrn, [...] preceded by CSEL
                    let mut found_ldr = false;
                    let mut ldr_idx = 0usize;
                    for back in (arith_idx + 1)..=(arith_idx + 6) {
                        if p >= back * 4 {
                            let prev = r_u32(&elf.data, base_off + p - back * 4);
                            if is_ldr_x_rd(prev, rn) {
                                found_ldr = true;
                                ldr_idx = back;
                                break;
                            }
                        }
                    }
                    if found_ldr {
                        for back in (ldr_idx + 1)..=(ldr_idx + 6) {
                            if p >= back * 4 {
                                let prev = r_u32(&elf.data, base_off + p - back * 4);
                                if is_csel(prev) {
                                    has_full_chain = true;
                                    full_chain_br += 1;
                                    break;
                                }
                            }
                        }
                    }
                }

                let entry = sites_by_func.entry(fva).or_insert((0, 0, 0));
                entry.0 += 1;
                if has_arith {
                    entry.1 += 1;
                }
                if has_full_chain {
                    entry.2 += 1;
                }
            }
            p += 4;
        }
    }

    let syscalls = scan_direct_syscalls(elf);
    let mut syscall_counts: BTreeMap<(u32, &'static str), usize> = BTreeMap::new();
    for s in &syscalls {
        *syscall_counts.entry((s.nr, s.sys_name)).or_insert(0) += 1;
    }

    BinobfScanResult {
        total_br,
        arith_br,
        full_chain_br,
        sites_by_func,
        syscalls,
        syscall_counts,
    }
}

pub fn run_binobf_scan(elf: &Elf64, elf_name: &str, out_file: Option<&str>) {
    let plt_map = find_plt_targets(elf);
    let res = scan_binobf(elf);

    let pct_arith = if res.total_br > 0 {
        (res.arith_br as f64) * 100.0 / (res.total_br as f64)
    } else {
        0.0
    };
    let pct_chain = if res.total_br > 0 {
        (res.full_chain_br as f64) * 100.0 / (res.total_br as f64)
    } else {
        0.0
    };

    let mut md = String::new();
    md.push_str(&format!("# `{}` BINOBF 间接跳转与反篡改分析报告\n\n", elf_name));
    md.push_str("## 一、BINOBF 与控制流特征总览\n\n");
    md.push_str(&format!("- **文件大小**：`{}` B（ARM64 ELF64）\n", elf.data.len()));
    md.push_str(&format!("- **`.eh_frame` 函数总数**：**{}**\n", elf.fdes.len()));
    md.push_str(&format!("- **总 `BR Xn` 指令数**：**{}**\n", res.total_br));
    md.push_str(&format!(
        "- **`ADD/SUB + BR` 算术偏移间接跳转**：**{}**（**{:.2}%**）\n",
        res.arith_br, pct_arith
    ));
    md.push_str(&format!(
        "- **`CSEL -> LDR -> ADD/SUB -> BR` 完整 BINOBF 分派链**：**{}**（**{:.2}%**）\n",
        res.full_chain_br, pct_chain
    ));
    md.push_str(&format!("- **直调 `SVC #0` 总数**：**{}**\n", res.syscalls.len()));
    md.push_str(&format!(
        "- **命中 BINOBF 特征函数数**：**{}**\n\n",
        res.sites_by_func.values().filter(|v| v.1 > 0).count()
    ));

    md.push_str("### 典型 BINOBF 分派原语（已验证）\n\n");
    md.push_str("```asm\n");
    md.push_str("CMP  W8, W25\n");
    md.push_str("CSEL X9, X21, X26, CC\n");
    md.push_str("LDR  X9, [X24, X9]   ; .data 中的编码跳转表指针\n");
    md.push_str("ADD  X9, X9, X27     ; 隐藏偏移键 (正/负常数)\n");
    md.push_str("BR   X9\n");
    md.push_str("```\n\n");

    // Top 30 hotspot functions
    let mut ranked: Vec<(u64, usize, usize, usize)> = res
        .sites_by_func
        .iter()
        .map(|(&va, &(t, a, c))| (va, t, a, c))
        .collect();
    ranked.sort_by(|x, y| y.2.cmp(&x.2).then(y.3.cmp(&x.3)).then(y.1.cmp(&x.1)));

    md.push_str("## 二、BINOBF 算术间接跳转热点函数（Top 30）\n\n");
    md.push_str("| # | 函数 VA | Size (B) | 保护标签 | 总 BR | ADD/SUB+BR | CSEL+LDR+Arith+BR | 符号名 |\n");
    md.push_str("|---:|---|---:|---|---:|---:|---:|---|\n");
    for (i, (va, t, a, c)) in ranked.iter().take(30).enumerate() {
        let fde = elf
            .find_func_by_va(*va)
            .cloned()
            .unwrap_or(FdeFunc {
                start: *va,
                end: *va,
                size: 0,
            });
        let tag = profile_func(elf, &fde, &plt_map, &[]).tag;
        let nm = elf.addr_to_name.get(va).map(|s| s.as_str()).unwrap_or("");
        md.push_str(&format!(
            "| {} | `0x{:08x}` | {} | `{}` | {} | {} | {} | `{}` |\n",
            i + 1,
            va,
            fde.size,
            tag,
            t,
            a,
            c,
            nm
        ));
    }

    // Exported tables if present (g_tprt_pfn_array / g_tprt_ori_array)
    for tbl_name in ["g_tprt_pfn_array", "g_tprt_ori_array"] {
        if let Some(sym) = elf.symbols.iter().find(|s| s.name == tbl_name && s.value != 0) {
            let slots = (sym.size / 8) as usize;
            md.push_str(&format!(
                "\n---\n\n## 导出函数/状态表 `{}`（`0x{:08x}`, {} B / {} 槽）\n\n",
                tbl_name, sym.value, sym.size, slots
            ));
            md.push_str("| Slot | Slot VA | Target VA | 解析状态 |\n|---:|---|---|---|\n");
            for i in 0..slots {
                let sva = sym.value + (i as u64) * 8;
                let tgt = elf.read_ptr_resolved(sva);
                let note = if tgt == u64::MAX {
                    "哨兵 `-1`（运行期回填原始函数指针）".to_string()
                } else if tgt == 0 {
                    "`NULL`".to_string()
                } else if let Some(n) = elf.addr_to_name.get(&tgt) {
                    format!("`{}`", n)
                } else if let Some(f) = elf.find_func_by_va(tgt) {
                    format!("`sub_{:06x}` (sz={} B)", tgt, f.size)
                } else {
                    format!("`0x{:08x}`", tgt)
                };
                md.push_str(&format!("| {} | `0x{:08x}` | `0x{:016x}` | {} |\n", i, sva, tgt, note));
            }
        }
    }

    // Syscall breakdown
    md.push_str(&format!(
        "\n---\n\n## 三、直调 `SVC #0` 系统调用分布与反篡改自杀桩（共 {} 处）\n\n",
        res.syscalls.len()
    ));
    md.push_str("| Syscall 号 | 名称 | 次数 |\n|---:|---|---:|\n");
    for ((nr, name), cnt) in &res.syscall_counts {
        if *nr == u32::MAX {
            md.push_str(&format!("| dynamic | `indirect/dynamic_x8` | {} |\n", cnt));
        } else {
            md.push_str(&format!("| {} | `{}` | {} |\n", nr, name, cnt));
        }
    }

    let kill_stubs: Vec<&SyscallHit> = res.syscalls.iter().filter(|s| s.nr == 94).collect();
    if !kill_stubs.is_empty() {
        md.push_str(&format!(
            "\n### `X8=94 (exit_group)` 反篡改终止桩列表（共 {} 处，展示全部）\n\n",
            kill_stubs.len()
        ));
        md.push_str("| # | `SVC #0` 指令 VA | 所属函数 VA | 函数 Size (B) |\n|---:|---|---|---:|\n");
        for (i, s) in kill_stubs.iter().enumerate() {
            let sz = elf.find_func_by_va(s.func_va).map(|f| f.size).unwrap_or(0);
            md.push_str(&format!("| {} | `0x{:08x}` | `0x{:08x}` | {} |\n", i + 1, s.insn_va, s.func_va, sz));
        }
    }

    let non_kill: Vec<&SyscallHit> = res.syscalls.iter().filter(|s| s.nr != 94).collect();
    if !non_kill.is_empty() {
        md.push_str(&format!("\n### 非 `exit_group` 的 `SVC #0` 指令（共 {} 处）\n\n", non_kill.len()));
        md.push_str("| # | `SVC #0` 指令 VA | 所属函数 VA | Syscall 号 | 名称 |\n|---:|---|---|---:|---|\n");
        for (i, s) in non_kill.iter().enumerate() {
            let nr_s = if s.nr == u32::MAX { "dyn".to_string() } else { s.nr.to_string() };
            md.push_str(&format!("| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n", i + 1, s.insn_va, s.func_va, nr_s, s.sys_name));
        }
    }

    let summary = format!(
        "BINOBF scan: BR={}, ADD/SUB+BR={} ({:.1}%), full_chain={}, SVC={} (exit_group={}) -> {}",
        res.total_br,
        res.arith_br,
        pct_arith,
        res.full_chain_br,
        res.syscalls.len(),
        kill_stubs.len(),
        out_file.unwrap_or("stdout")
    );
    crate::write_out(out_file, &md, &summary);
}

use crate::arm64::{
    decode_adr_adrp, decode_direct_branch_target, decode_mov_const, encode_b, encode_b_cond,
    eval_logical_imm, NOP,
};
use std::collections::BTreeSet;

fn is_text_range(elf: &Elf64, va: u64) -> bool {
    if let Some(t) = elf.section(".text") {
        va >= t.sh_addr && va < t.sh_addr + t.sh_size
    } else {
        false
    }
}

#[derive(Debug, Clone)]
pub struct SwitchTableInfo {
    pub br_va: u64,
    pub start_ea: u64,
    pub table_va: u64,
    pub base_va: u64,
    pub ncases: usize,
    pub elsize: u8,
    pub is_signed: bool,
    pub shift: u8,
    pub default_va: Option<u64>,
    pub targets: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct IndirectSolveResult {
    pub funcs_with_br: usize,
    pub total_br: usize,
    pub resolved: BTreeMap<u64, Vec<u64>>,
    pub switch_tables: Vec<SwitchTableInfo>,
    pub patch_quads: Vec<(u64, u32, u64, u64)>,       // BINOBF CSEL;LDR;ADD/SUB;BR
    pub patch_binobf_triples: Vec<(u64, u64)>,        // BINOBF uncond LDR;ADD/SUB;BR
    pub patch_triples_jpt: Vec<(u64, u32, u64, u64)>, // JPT CSEL;LDR;BR
    pub patch_jpt_pairs: Vec<(u64, u64)>,             // JPT uncond LDR;BR
}

fn resolve_reg_addr_back(f_start: u64, insns: &[u32], upto: usize, target_reg: usize) -> Option<u64> {
    let mut add_off = 0u64;
    for back in 1..=20usize {
        if upto < back {
            break;
        }
        let idx = upto - back;
        let pc = f_start + (idx as u64) * 4;
        let w = insns[idx];
        if ((w & 0x1F) as usize) == target_reg {
            if let Some((_, is_page, val)) = decode_adr_adrp(pc, w) {
                return Some(if is_page { val.wrapping_add(add_off) } else { val });
            }
            if (w & 0xFF80_0000) == 0x9100_0000 && (((w >> 5) & 0x1F) as usize) == target_reg {
                let sh = ((w >> 22) & 1) * 12;
                let imm12 = (((w >> 10) & 0xFFF) as u64) << sh;
                add_off = add_off.wrapping_add(imm12);
                continue;
            }
            break;
        }
    }
    None
}

fn try_solve_compiler_switch(
    elf: &Elf64,
    f_start: u64,
    f_end: u64,
    insns: &[u32],
    br_idx: usize,
    br_rn: usize,
) -> Option<SwitchTableInfo> {
    let br_va = f_start + (br_idx as u64) * 4;
    // 1. Find bounds check `SUBS Wzr/Wt, Widx, #imm` + conditional branch within preceding 28 instructions
    let win_start = br_idx.saturating_sub(28);
    let mut ncases_opt: Option<(usize, Option<u64>, u64)> = None;
    for k in (win_start..br_idx).rev() {
        let w = insns[k];
        if (w & 0xFF80_0000) == 0x7100_0000 {
            let sh = ((w >> 22) & 1) * 12;
            let imm = (((w >> 10) & 0xFFF) as usize) << sh;
            // Look ahead 1..4 instructions for B.<cond>
            for fwd in 1..=4usize {
                if k + fwd >= br_idx {
                    break;
                }
                let bw = insns[k + fwd];
                let bpc = f_start + ((k + fwd) as u64) * 4;
                if (bw & 0xFF00_0010) == 0x5400_0000 {
                    let cond = bw & 0xF;
                    let btgt = decode_direct_branch_target(bpc, bw);
                    let nc = match cond {
                        8 | 12 => Some((imm + 1, btgt)), // B.HI / B.GT -> 0..=imm
                        2 | 10 => Some((imm, btgt)),     // B.CS(HS) / B.GE -> 0..imm
                        9 | 13 => Some((imm + 1, None)), // B.LS / B.LE into switch
                        _ => None,
                    };
                    if let Some((n_c, def_va)) = nc {
                        if (2..=512).contains(&n_c) {
                            ncases_opt = Some((n_c, def_va, f_start + (k as u64) * 4));
                            break;
                        }
                    }
                }
            }
            if ncases_opt.is_some() {
                break;
            }
        }
    }
    let (ncases, default_va, start_ea) = ncases_opt?;

    // 2. Find register-offset table load `LDRB/LDRSB/LDRH/LDRSH/LDRSW/LDR` within 8 instructions before BR
    let ld_start = br_idx.saturating_sub(8);
    let mut ld_found: Option<(usize, usize, usize, u8, bool)> = None; // (ld_idx, rd_off, rn_tbl, elsize, is_signed)
    for k in (ld_start..br_idx).rev() {
        let w = insns[k];
        if (w & 0x3B20_0C00) == 0x3820_0800 && ((w >> 22) & 3) != 0 {
            let size_bits = (w >> 30) & 3;
            let opc = (w >> 22) & 3;
            let elsize = 1u8 << size_bits;
            let is_signed = opc >= 2;
            let rd_off = (w & 0x1F) as usize;
            let rn_tbl = ((w >> 5) & 0x1F) as usize;
            ld_found = Some((k, rd_off, rn_tbl, elsize, is_signed));
            break;
        }
    }
    let (ld_idx, rd_off, rn_tbl, elsize, is_signed) = ld_found?;
    let table_va = resolve_reg_addr_back(f_start, insns, ld_idx, rn_tbl)?;
    let tbl_off = elf.va_to_offset(table_va)?;

    // 3. Determine target computation between ld_idx+1..br_idx
    let mut base_va = 0u64;
    let mut shift = 0u8;
    let mut direct_ptr64 = elsize == 8 && rd_off == br_rn && ld_idx + 1 == br_idx;

    if !direct_ptr64 {
        let mut found_add = false;
        for k in (ld_idx + 1)..br_idx {
            let w = insns[k];
            if ((w & 0x1F) as usize) != br_rn {
                continue;
            }
            // ADD Xbr, Xbase, Xoff, LSL #sh (shifted reg 64-bit: 0x8B00_0000 mask 0xFF20_0000)
            if (w & 0xFF20_0000) == 0x8B00_0000 {
                let r_a = ((w >> 5) & 0x1F) as usize;
                let r_b = ((w >> 16) & 0x1F) as usize;
                let sh = ((w >> 10) & 0x3F) as u8;
                let r_base = if r_b == rd_off {
                    shift = sh;
                    r_a
                } else if r_a == rd_off && sh == 0 {
                    shift = 0;
                    r_b
                } else {
                    continue;
                };
                base_va = if r_base == rn_tbl {
                    table_va
                } else {
                    resolve_reg_addr_back(f_start, insns, k, r_base)?
                };
                found_add = true;
                break;
            }
            // ADD Xbr, Xbase, Woff/Xoff, (UXT*|SXT*) #sh (extended reg 64-bit: 0x8B20_0000 mask 0xFF20_0000)
            if (w & 0xFF20_0000) == 0x8B20_0000 {
                let r_base = ((w >> 5) & 0x1F) as usize;
                let r_ext = ((w >> 16) & 0x1F) as usize;
                if r_ext == rd_off {
                    let opt = (w >> 13) & 7;
                    shift = ((w >> 10) & 7) as u8;
                    if opt >= 4 {
                        // SXTB/SXTH/SXTW/SXTX forces signed interpretation!
                    }
                    base_va = if r_base == rn_tbl {
                        table_va
                    } else {
                        resolve_reg_addr_back(f_start, insns, k, r_base)?
                    };
                    found_add = true;
                    break;
                }
            }
        }
        if !found_add {
            if elsize == 8 && rd_off == br_rn {
                direct_ptr64 = true;
            } else {
                return None;
            }
        }
    }

    // Also check if extended ADD used signed extension even when load was unsigned LDRB/LDRH
    let mut ext_signed = is_signed;
    for k in (ld_idx + 1)..br_idx {
        let w = insns[k];
        if (w & 0xFF20_0000) == 0x8B20_0000 && ((w & 0x1F) as usize) == br_rn {
            let opt = (w >> 13) & 7;
            if opt >= 4 {
                ext_signed = true;
            }
        }
    }

    if tbl_off + ncases * (elsize as usize) > elf.data.len() {
        return None;
    }

    let mut targets = Vec::with_capacity(ncases);
    let mut in_func_cnt = 0usize;
    for c in 0..ncases {
        let eo = tbl_off + c * (elsize as usize);
        let cand = if direct_ptr64 {
            elf.read_ptr_resolved(table_va + (c as u64) * 8)
        } else {
            let delta: i64 = match (elsize, ext_signed) {
                (1, false) => elf.data[eo] as i64,
                (1, true) => (elf.data[eo] as i8) as i64,
                (2, false) => u16::from_le_bytes([elf.data[eo], elf.data[eo + 1]]) as i64,
                (2, true) => i16::from_le_bytes([elf.data[eo], elf.data[eo + 1]]) as i64,
                (4, false) => r_u32(&elf.data, eo) as i64,
                (4, true) => (r_u32(&elf.data, eo) as i32) as i64,
                (8, _) => i64::from_le_bytes(elf.data[eo..eo + 8].try_into().ok()?),
                _ => return None,
            };
            (base_va as i64).wrapping_add(delta << shift) as u64
        };
        if (cand & 3) != 0 || !is_text_range(elf, cand) {
            return None;
        }
        if cand >= f_start && cand < f_end {
            in_func_cnt += 1;
        }
        targets.push(cand);
    }

    if in_func_cnt * 2 < ncases {
        return None;
    }

    Some(SwitchTableInfo {
        br_va,
        start_ea,
        table_va,
        base_va,
        ncases,
        elsize,
        is_signed: ext_signed,
        shift,
        default_va,
        targets,
    })
}

/// Pure-Rust static constant propagation solver for BINOBF (`CSEL; LDR; ADD/SUB; BR` /
/// uncond `LDR; ADD/SUB; BR`) and direct `.data` JPT (`CSEL; LDR; BR` / uncond `LDR; BR`).
pub fn solve_binobf_and_jpt(elf: &Elf64) -> IndirectSolveResult {
    let mut total_br = 0usize;
    let mut funcs_with_br = 0usize;
    let mut resolved: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut switch_tables: Vec<SwitchTableInfo> = Vec::new();
    let mut patch_quads: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_binobf_triples: Vec<(u64, u64)> = Vec::new();
    let mut patch_triples_jpt: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_jpt_pairs: Vec<(u64, u64)> = Vec::new();

    for f in &elf.fdes {
        let Some(foff) = elf.va_to_offset(f.start) else {
            continue;
        };
        let fsz = f.size as usize;
        if foff + fsz > elf.data.len() || fsz < 4 {
            continue;
        }
        let n = fsz / 4;
        let mut insns = Vec::with_capacity(n);
        let mut f_br = 0usize;
        let mut internal_targets: BTreeSet<u64> = BTreeSet::new();
        for i in 0..n {
            let w = r_u32(&elf.data, foff + i * 4);
            let pc = f.start + (i as u64) * 4;
            if is_br(w) {
                f_br += 1;
            }
            if let Some(t) = decode_direct_branch_target(pc, w) {
                if t >= f.start && t < f.end {
                    internal_targets.insert(t);
                }
            }
            insns.push(w);
        }
        if f_br == 0 {
            continue;
        }
        funcs_with_br += 1;
        total_br += f_br;

        let mut regs: [Option<u64>; 32] = [None; 32];
        let mut adrp_pages: [Option<u64>; 32] = [None; 32];
        let mut data_bases: [Option<u64>; 32] = [None; 32];
        let mut stack_consts: BTreeMap<(usize, u64), u64> = BTreeMap::new();
        // (v1, v2, cond4, is_csel)
        type CselSnap = (Option<u64>, Option<u64>, u32, bool);
        let mut csel_vals: [Option<CselSnap>; 32] = [None; 32];
        // (base_va, idx_opt, imm_off, shift, snap_csel, snap_idx_val)
        type LdrSnap = (u64, Option<usize>, u64, u32, Option<CselSnap>, Option<u64>);
        let mut last_ldr: [Option<LdrSnap>; 32] = [None; 32];
        // (is_add, src_reg, key_reg)
        let mut last_arith: [Option<(bool, usize, usize)>; 32] = [None; 32];
        regs[31] = Some(0);

        for (i, &insn) in insns.iter().enumerate() {
            let pc = f.start + (i as u64) * 4;
            let rd = (insn & 0x1F) as usize;
            let rn = ((insn >> 5) & 0x1F) as usize;
            let rm = ((insn >> 16) & 0x1F) as usize;
            let sf = (insn >> 31) & 1;
            let mask = if sf == 0 { 0xFFFF_FFFF } else { u64::MAX };

            if let Some((ard, is_page, val)) = decode_adr_adrp(pc, insn) {
                regs[ard] = Some(val);
                if is_page {
                    adrp_pages[ard] = Some(val);
                    data_bases[ard] = None;
                } else {
                    adrp_pages[ard] = None;
                    data_bases[ard] = if !is_text_range(elf, val) { Some(val) } else { None };
                }
                csel_vals[ard] = None;
                last_ldr[ard] = None;
                last_arith[ard] = None;
            } else if let Some((mrd, _is64, val)) = decode_mov_const(insn, &regs) {
                let is_mov_reg = (insn & 0x7FE0_FFE0) == 0x2A00_03E0;
                regs[mrd] = Some(val);
                if is_mov_reg && rm < 31 {
                    data_bases[mrd] = data_bases[rm];
                    csel_vals[mrd] = csel_vals[rm];
                } else {
                    data_bases[mrd] = None;
                    csel_vals[mrd] = None;
                }
                adrp_pages[mrd] = None;
                last_ldr[mrd] = None;
                last_arith[mrd] = None;
            } else if (insn & 0x7F80_0000) == 0x1100_0000 {
                // ADD (imm)
                let sh = ((insn >> 22) & 0x1) * 12;
                let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                if rd < 31 {
                    if let Some(page) = adrp_pages[rn] {
                        let val = page.wrapping_add(imm12);
                        regs[rd] = Some(val);
                        adrp_pages[rd] = None;
                        data_bases[rd] = if !is_text_range(elf, val) && elf.va_to_offset(val).is_some() {
                            Some(val)
                        } else {
                            None
                        };
                    } else if let Some(rv) = regs[rn] {
                        let val = rv.wrapping_add(imm12) & mask;
                        regs[rd] = Some(val);
                        data_bases[rd] = if data_bases[rn].is_some() && !is_text_range(elf, val) && elf.va_to_offset(val).is_some() {
                            Some(val)
                        } else {
                            None
                        };
                    } else {
                        regs[rd] = None;
                        data_bases[rd] = None;
                    }
                    csel_vals[rd] = None;
                    last_arith[rd] = None;
                }
            } else if (insn & 0x7F80_0000) == 0x5100_0000 {
                // SUB (imm)
                let sh = ((insn >> 22) & 0x1) * 12;
                let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                if rd < 31 {
                    regs[rd] = regs[rn].map(|rv| rv.wrapping_sub(imm12) & mask);
                    data_bases[rd] = None;
                    adrp_pages[rd] = None;
                    csel_vals[rd] = None;
                    last_arith[rd] = None;
                }
            } else if let Some((lrd, _is64, val)) = eval_logical_imm(insn, &regs) {
                regs[lrd] = Some(val);
                data_bases[lrd] = None;
                adrp_pages[lrd] = None;
                csel_vals[lrd] = None;
                last_arith[lrd] = None;
            } else if (insn & 0x1F20_0000) == 0x0B00_0000 && ((insn >> 29) & 1) == 0 {
                // ADD/SUB (shifted reg, non-flag-setting)
                let is_sub = ((insn >> 30) & 1) == 1;
                if rd < 31 {
                    if sf == 1 {
                        if last_ldr[rn].is_some() {
                            last_arith[rd] = Some((!is_sub, rn, rm));
                        } else if !is_sub && last_ldr[rm].is_some() {
                            last_arith[rd] = Some((true, rm, rn));
                        } else {
                            last_arith[rd] = None;
                        }
                    }
                    let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                    let v2 = if rm == 31 { Some(0) } else { regs[rm] };
                    if let (Some(a), Some(b)) = (v1, v2) {
                        let r = if is_sub { a.wrapping_sub(b) } else { a.wrapping_add(b) };
                        regs[rd] = Some(r & mask);
                        data_bases[rd] = if !is_sub && data_bases[rn].is_some() && !is_text_range(elf, r & mask) && elf.va_to_offset(r & mask).is_some() {
                            Some(r & mask)
                        } else {
                            None
                        };
                    } else {
                        regs[rd] = None;
                        data_bases[rd] = None;
                    }
                    adrp_pages[rd] = None;
                    csel_vals[rd] = None;
                }
            } else if (insn & 0x1F00_0000) == 0x0A00_0000 && ((insn >> 29) & 3) != 3 {
                // AND/ORR/EOR/BIC/ORN/EON (shifted reg, non-flag-setting)
                if rd < 31 {
                    let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                    let v2 = if rm == 31 { Some(0) } else { regs[rm] };
                    let opc = (insn >> 29) & 3;
                    let nbit = (insn >> 21) & 1;
                    let sh_type = (insn >> 22) & 3;
                    let sh_amt = (insn >> 10) & 0x3F;
                    regs[rd] = match (v1, v2) {
                        (Some(a), Some(b)) => {
                            let s = match sh_type {
                                0 => b.wrapping_shl(sh_amt),
                                1 => (b & mask).wrapping_shr(sh_amt),
                                2 => ((b as i64).wrapping_shr(sh_amt)) as u64,
                                _ => b.rotate_right(sh_amt),
                            } & mask;
                            let b2 = if nbit == 1 { !s } else { s };
                            let r = match opc {
                                0 => a & b2,
                                1 => a | b2,
                                2 => a ^ b2,
                                _ => 0,
                            };
                            Some(r & mask)
                        }
                        _ => None,
                    };
                    data_bases[rd] = None;
                    adrp_pages[rd] = None;
                    csel_vals[rd] = None;
                    last_arith[rd] = None;
                }
            } else if (insn & 0x7FE0_0C00) == 0x1A80_0000 {
                // CSEL / CSINC / CSINV / CSNEG
                if rd < 31 {
                    let op_bit = (insn >> 30) & 1;
                    let op2 = (insn >> 10) & 1;
                    let cond = (insn >> 12) & 0xF;
                    let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                    let raw2 = if rm == 31 { Some(0) } else { regs[rm] };
                    let (v2, is_csel) = match (op_bit, op2) {
                        (0, 0) => (raw2.map(|x| x & mask), true),
                        (0, 1) => (raw2.map(|x| x.wrapping_add(1) & mask), false),
                        (1, 0) => (raw2.map(|x| (!x) & mask), false),
                        _ => (raw2.map(|x| x.wrapping_neg() & mask), false),
                    };
                    csel_vals[rd] = Some((v1.map(|x| x & mask), v2, cond, is_csel));
                    regs[rd] = None;
                    data_bases[rd] = None;
                    adrp_pages[rd] = None;
                    last_arith[rd] = None;
                }
            } else if (insn & 0xFFC0_0000) == 0xF900_0000 {
                // STR Xd, [Xn, #uimm*8] (track sp/x29 constants)
                if rn == 31 || rn == 29 {
                    let imm = (((insn >> 10) & 0xFFF) as u64) * 8;
                    if let Some(v) = if rd == 31 { Some(0) } else { regs[rd] } {
                        stack_consts.insert((rn, imm), v);
                    } else {
                        stack_consts.remove(&(rn, imm));
                    }
                }
            } else if (insn & 0xFFE0_0C00) == 0xF860_0800 {
                // LDR Xd, [Xn, Xm/Wm, (lsl|uxtw|sxtw) #0|#3]
                if rd < 31 {
                    let opt = (insn >> 13) & 7;
                    let s_bit = (insn >> 12) & 1;
                    let sh = if s_bit == 1 && (opt == 2 || opt == 3 || opt == 6) { 3u32 } else { 0u32 };
                    if let Some(bva) = data_bases[rn].or(regs[rn]) {
                        last_ldr[rd] = Some((
                            bva,
                            Some(rm),
                            0,
                            sh,
                            csel_vals[rm],
                            if rm == 31 { Some(0) } else { regs[rm] },
                        ));
                    } else {
                        last_ldr[rd] = None;
                    }
                    regs[rd] = None;
                    data_bases[rd] = None;
                    adrp_pages[rd] = None;
                    csel_vals[rd] = None;
                    last_arith[rd] = None;
                }
            } else if (insn & 0xFFC0_0000) == 0xF940_0000 {
                // LDR Xd, [Xn, #uimm*8]
                if rd < 31 {
                    let imm = (((insn >> 10) & 0xFFF) as u64) * 8;
                    if rn == 31 || rn == 29 {
                        regs[rd] = stack_consts.get(&(rn, imm)).copied();
                        last_ldr[rd] = None;
                    } else if let Some(bva) = data_bases[rn].or(regs[rn]) {
                        last_ldr[rd] = Some((bva, None, imm, 0, None, None));
                        regs[rd] = None;
                    } else {
                        last_ldr[rd] = None;
                        regs[rd] = None;
                    }
                    data_bases[rd] = None;
                    adrp_pages[rd] = None;
                    csel_vals[rd] = None;
                    last_arith[rd] = None;
                }
            } else if is_br(insn) {
                // Case 1: BINOBF (LDR -> ADD/SUB key -> BR)
                let mut matched = false;
                if let Some((is_add, src_r, k_r)) = last_arith[rn] {
                    if let (Some((bva, idx_opt, ioff, sh, snap_csel, snap_val)), Some(key_val)) =
                        (last_ldr[src_r], regs[k_r])
                    {
                        let mut offs = Vec::new();
                        let mut from_csel = false;
                        let mut cond_c = 0u32;
                        let mut is_pure_csel = false;
                        if idx_opt.is_none() {
                            offs.push(ioff);
                        } else if let Some((v1, v2, c4, pc_flag)) = snap_csel {
                            from_csel = true;
                            cond_c = c4;
                            is_pure_csel = pc_flag;
                            if let Some(a) = v1 { offs.push(a); }
                            if let Some(b) = v2 { offs.push(b); }
                        } else if let Some(iv) = snap_val {
                            offs.push(iv);
                        }
                        let mut tgts: Vec<u64> = Vec::new();
                        for ov in offs {
                            let slot = bva.wrapping_add(ov << sh);
                            if elf.va_to_offset(slot).is_some() || elf.rela_relative.contains_key(&slot) {
                                let raw_e = elf.read_ptr_resolved(slot);
                                let cand = if is_add { raw_e.wrapping_add(key_val) } else { raw_e.wrapping_sub(key_val) };
                                if cand >= f.start && cand < f.end && (cand & 3) == 0 && is_text_range(elf, cand) {
                                    if !tgts.contains(&cand) { tgts.push(cand); }
                                }
                            }
                        }
                        if !tgts.is_empty() {
                            if from_csel && is_pure_csel && tgts.len() == 2 && i >= 3
                                && (insns[i - 3] & 0x7FE0_0C00) == 0x1A80_0000
                                && (insns[i - 2] & 0xFFE0_0C00) == 0xF860_0800
                                && (insns[i - 1] & 0x1F20_0000) == 0x0B00_0000
                                && !internal_targets.contains(&(pc - 8))
                                && !internal_targets.contains(&(pc - 4))
                                && !internal_targets.contains(&pc)
                            {
                                patch_quads.push((pc - 12, cond_c, tgts[0], tgts[1]));
                            } else if !from_csel && tgts.len() == 1 && i >= 2
                                && ((insns[i - 2] & 0xFFE0_0C00) == 0xF860_0800 || (insns[i - 2] & 0xFFC0_0000) == 0xF940_0000)
                                && (insns[i - 1] & 0x1F20_0000) == 0x0B00_0000
                                && !internal_targets.contains(&(pc - 4))
                                && !internal_targets.contains(&pc)
                            {
                                patch_binobf_triples.push((pc - 8, tgts[0]));
                            }
                            resolved.insert(pc, tgts);
                            matched = true;
                        }
                    }
                }
                // Case 2: Direct `.data` JPT (`LDR -> BR`)
                if !matched {
                    if let Some((bva, idx_opt, ioff, sh, snap_csel, snap_val)) = last_ldr[rn] {
                        if !is_text_range(elf, bva) {
                            let mut offs = Vec::new();
                            let mut from_csel = false;
                            let mut cond_c = 0u32;
                            let mut is_pure_csel = false;
                            if idx_opt.is_none() {
                                offs.push(ioff);
                            } else if let Some((v1, v2, c4, pc_flag)) = snap_csel {
                                from_csel = true;
                                cond_c = c4;
                                is_pure_csel = pc_flag;
                                if let Some(a) = v1 { offs.push(a); }
                                if let Some(b) = v2 { offs.push(b); }
                            } else if let Some(iv) = snap_val {
                                offs.push(iv);
                            }
                            let mut tgts: Vec<u64> = Vec::new();
                            for ov in offs {
                                let slot = bva.wrapping_add(ov << sh);
                                if elf.va_to_offset(slot).is_some() || elf.rela_relative.contains_key(&slot) {
                                    let cand = elf.read_ptr_resolved(slot);
                                    if (cand & 3) == 0 && is_text_range(elf, cand) && !tgts.contains(&cand) {
                                        tgts.push(cand);
                                    }
                                }
                            }
                            if !tgts.is_empty() {
                                if from_csel && is_pure_csel && tgts.len() == 2 && i >= 2
                                    && (insns[i - 2] & 0x7FE0_0C00) == 0x1A80_0000
                                    && (insns[i - 1] & 0xFFE0_0C00) == 0xF860_0800
                                    && !internal_targets.contains(&(pc - 4))
                                    && !internal_targets.contains(&pc)
                                {
                                    patch_triples_jpt.push((pc - 8, cond_c, tgts[0], tgts[1]));
                                } else if !from_csel && tgts.len() == 1 && i >= 1
                                    && ((insns[i - 1] & 0xFFE0_0C00) == 0xF860_0800 || (insns[i - 1] & 0xFFC0_0000) == 0xF940_0000)
                                    && !internal_targets.contains(&pc)
                                {
                                    patch_jpt_pairs.push((pc - 4, tgts[0]));
                                }
                                resolved.insert(pc, tgts);
                                matched = true;
                            }
                        }
                    }
                }
                // Case 3: Multi-way compiler `switch` jump tables (byte/half/word relative or 64-bit pointer tables)
                if !matched {
                    if let Some(sw) = try_solve_compiler_switch(elf, f.start, f.end, &insns, i, rn) {
                        let mut uniq = Vec::new();
                        for &t in &sw.targets {
                            if !uniq.contains(&t) {
                                uniq.push(t);
                            }
                        }
                        resolved.insert(pc, uniq);
                        switch_tables.push(sw);
                    }
                }
            } else if (insn & 0xFC00_0000) == 0x9400_0000 || (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
                for r in 0..19 {
                    regs[r] = None;
                    adrp_pages[r] = None;
                    data_bases[r] = None;
                    csel_vals[r] = None;
                    last_ldr[r] = None;
                    last_arith[r] = None;
                }
            } else if rd < 31 && rd != 29 && rd != 30 {
                let is_store = (insn & 0x3B00_0000) == 0x3900_0000 && ((insn >> 22) & 1) == 0;
                let is_stp = (insn & 0x3E40_0000) == 0x2800_0000;
                let is_cmp_branch = (insn & 0x7C00_0000) == 0x3400_0000
                    || (insn & 0xFF00_0010) == 0x5400_0000
                    || (insn & 0x7E00_0000) == 0x3600_0000
                    || (insn & 0x3F80_001F) == 0x3100_001F
                    || (insn & 0x3F20_001F) == 0x2B00_001F;
                if !is_store && !is_stp && !is_cmp_branch && (insn & 0x3B00_0000) != 0x2900_0000 {
                    regs[rd] = None;
                    adrp_pages[rd] = None;
                    data_bases[rd] = None;
                    csel_vals[rd] = None;
                }
            }
        }
    }

    IndirectSolveResult {
        funcs_with_br,
        total_br,
        resolved,
        switch_tables,
        patch_quads,
        patch_binobf_triples,
        patch_triples_jpt,
        patch_jpt_pairs,
    }
}

pub fn emit_ida_switch_info_py(switches: &[SwitchTableInfo]) -> String {
    if switches.is_empty() {
        return String::new();
    }
    let mut py = String::from(
        "\n# Multi-way switch_info_t reconstruction for Hex-Rays F5\nimport ida_nalt, ida_funcs\nSWITCHES = [\n",
    );
    for sw in switches {
        let def_s = sw
            .default_va
            .map(|d| format!("0x{:08x}", d))
            .unwrap_or_else(|| "0".into());
        py.push_str(&format!(
            "    (0x{:08x}, 0x{:08x}, 0x{:08x}, 0x{:08x}, {}, {}, {}, {}, {}),\n",
            sw.br_va,
            sw.start_ea,
            sw.table_va,
            sw.base_va,
            sw.ncases,
            sw.elsize,
            if sw.is_signed { "True" } else { "False" },
            sw.shift,
            def_s
        ));
    }
    py.push_str(
        "]\nsw_ok = 0\nfor br_ea, st_ea, tbl_ea, base_ea, ncases, elsz, is_sig, sh, def_ea in SWITCHES:\n    si = ida_nalt.switch_info_t()\n    si.jumps = tbl_ea\n    si.ncases = ncases\n    si.lowcase = 0\n    si.startea = st_ea\n    if def_ea:\n        si.defjump = def_ea\n    flags = ida_nalt.SWI_DEFAULT\n    if base_ea:\n        si.elbase = base_ea\n        flags |= ida_nalt.SWI_ELBASE\n    if is_sig:\n        flags |= ida_nalt.SWI_SIGNED\n    si.flags = flags\n    si.set_jtable_element_size(elsz)\n    si.set_shift(sh)\n    ida_nalt.set_switch_info(br_ea, si)\n    sw_ok += 1\nprint(f'Configured {sw_ok} multi-way switch_info_t descriptors')\n",
    );
    py
}

pub fn apply_indirect_patches(elf: &Elf64, res: &IndirectSolveResult, buf: &mut [u8]) -> usize {
    let mut p_cnt = 0usize;
    for &(va, cond, tt, tf) in &res.patch_quads {
        if let (Some(bcond), Some(buncond)) = (encode_b_cond(va, tt, cond), encode_b(va + 4, tf)) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 16 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&bcond.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&buncond.to_le_bytes());
                    buf[o + 8..o + 12].copy_from_slice(&NOP.to_le_bytes());
                    buf[o + 12..o + 16].copy_from_slice(&NOP.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, tgt) in &res.patch_binobf_triples {
        if let Some(buncond) = encode_b(va, tgt) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 12 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&buncond.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&NOP.to_le_bytes());
                    buf[o + 8..o + 12].copy_from_slice(&NOP.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, cond, tt, tf) in &res.patch_triples_jpt {
        if let (Some(bcond), Some(buncond)) = (encode_b_cond(va, tt, cond), encode_b(va + 4, tf)) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 12 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&bcond.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&buncond.to_le_bytes());
                    buf[o + 8..o + 12].copy_from_slice(&NOP.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, tgt) in &res.patch_jpt_pairs {
        if let Some(buncond) = encode_b(va, tgt) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 8 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&buncond.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&NOP.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    p_cnt
}

/// Pure-Rust static constant propagation solver & patcher for BINOBF and direct `.data` JPT jump tables.
pub fn run_binobf_recover(
    elf: &Elf64,
    elf_name: &str,
    out_md: Option<&str>,
    out_ida: Option<&str>,
    patch_out: Option<&str>,
) {
    let res = solve_binobf_and_jpt(elf);
    let total_edges: usize = res.resolved.values().map(|v| v.len()).sum();
    let pct = if res.total_br > 0 {
        (res.resolved.len() as f64) * 100.0 / (res.total_br as f64)
    } else {
        0.0
    };

    if let Some(pp) = patch_out {
        let mut buf = elf.data.clone();
        let p_cnt = apply_indirect_patches(elf, &res, &mut buf);
        if let Some(parent) = std::path::Path::new(pp).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(pp, &buf).expect("failed to write patched SO");
        println!("Patched {} indirect branch sequences -> {}", p_cnt, pp);
    }

    if let Some(p) = out_md {
        let mut md = String::new();
        md.push_str(&format!("# `{}` BINOBF / JPT 全量静态分支还原清单\n\n", elf_name));
        md.push_str(&format!("- 含 `BR` 的 FDE 函数：**{}**\n", res.funcs_with_br));
        md.push_str(&format!("- 总 `BR` 站点：**{}**\n", res.total_br));
        md.push_str(&format!("- 成功还原 `BR` 站点：**{}**（**{:.2}%**）\n", res.resolved.len(), pct));
        md.push_str(&format!("- 恢复 `BR -> Target` 总边数：**{}**\n", total_edges));
        md.push_str(&format!("- 恢复多路 `switch` 跳表数：**{}**\n", res.switch_tables.len()));
        md.push_str(&format!("- 可原位补丁 BINOBF 四元组：**{}**\n", res.patch_quads.len()));
        md.push_str(&format!("- 可原位补丁 BINOBF 无条件三元组：**{}**\n", res.patch_binobf_triples.len()));
        md.push_str(&format!("- 可原位补丁 JPT 三元组：**{}**\n", res.patch_triples_jpt.len()));
        md.push_str(&format!("- 可原位补丁 JPT 无条件二元组：**{}**\n\n", res.patch_jpt_pairs.len()));
        md.push_str("| `BR` VA | 目标列表 |\n|---|---|\n");
        for (br, tgts) in res.resolved.iter().take(500) {
            let s = tgts.iter().map(|t| format!("`0x{:08x}`", t)).collect::<Vec<_>>().join(", ");
            md.push_str(&format!("| `0x{:08x}` | {} |\n", br, s));
        }
        crate::write_out(
            Some(p),
            &md,
            &format!(
                "BINOBF/JPT recover: {}/{} BR sites ({:.2}%), {} edges, quads={}, btriples={}, jtriples={}, jpairs={} -> {}",
                res.resolved.len(), res.total_br, pct, total_edges,
                res.patch_quads.len(), res.patch_binobf_triples.len(), res.patch_triples_jpt.len(), res.patch_jpt_pairs.len(), p
            ),
        );
    } else {
        println!(
            "BINOBF/JPT recover: {}/{} BR sites ({:.2}%), {} edges, switches={}, quads={}, btriples={}, jtriples={}, jpairs={}",
            res.resolved.len(), res.total_br, pct, total_edges, res.switch_tables.len(),
            res.patch_quads.len(), res.patch_binobf_triples.len(), res.patch_triples_jpt.len(), res.patch_jpt_pairs.len()
        );
    }

    if let Some(ip) = out_ida {
        let mut py = String::from("import idc, ida_xref\nEDGES = {\n");
        for (br, tgts) in &res.resolved {
            let s = tgts.iter().map(|t| format!("0x{:08x}", t)).collect::<Vec<_>>().join(", ");
            py.push_str(&format!("    0x{:08x}: [{}],\n", br, s));
        }
        py.push_str("}\nn = 0\nfor br, tgts in EDGES.items():\n    idc.set_cmt(br, 'IND_BR -> ' + ', '.join(f'0x{t:08x}' for t in tgts), 0)\n    for t in tgts:\n        ida_xref.add_cref(br, t, ida_xref.fl_JN | ida_xref.XREF_USER)\n        n += 1\nprint(f'Applied {n} xrefs across {len(EDGES)} BR sites')\n");
        py.push_str(&emit_ida_switch_info_py(&res.switch_tables));
        crate::write_out(Some(ip), &py, &format!("Wrote IDA apply script ({} sites, {} switches) -> {}", res.resolved.len(), res.switch_tables.len(), ip));
    }
}
