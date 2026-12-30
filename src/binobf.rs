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

    for (base_va, base_off, sz) in elf.exec_ranges() {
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

pub fn run_binobf_scan(elf: &Elf64, elf_name: &str, out_file: Option<&str>) -> Result<(), String> {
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
    md.push_str(&format!(
        "# `{}` BINOBF 间接跳转与反篡改分析报告\n\n",
        elf_name
    ));
    md.push_str("## 一、BINOBF 与控制流特征总览\n\n");
    md.push_str(&format!(
        "- **文件大小**：`{}` B（ARM64 ELF64）\n",
        elf.data.len()
    ));
    md.push_str(&format!(
        "- **`.eh_frame` 函数总数**：**{}**\n",
        elf.fdes.len()
    ));
    md.push_str(&format!("- **总 `BR Xn` 指令数**：**{}**\n", res.total_br));
    md.push_str(&format!(
        "- **`ADD/SUB + BR` 算术偏移间接跳转**：**{}**（**{:.2}%**）\n",
        res.arith_br, pct_arith
    ));
    md.push_str(&format!(
        "- **`CSEL -> LDR -> ADD/SUB -> BR` 完整 BINOBF 分派链**：**{}**（**{:.2}%**）\n",
        res.full_chain_br, pct_chain
    ));
    md.push_str(&format!(
        "- **直调 `SVC #0` 总数**：**{}**\n",
        res.syscalls.len()
    ));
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
    md.push_str(
        "| # | 函数 VA | Size (B) | 保护标签 | 总 BR | ADD/SUB+BR | CSEL+LDR+Arith+BR | 符号名 |\n",
    );
    md.push_str("|---:|---|---:|---|---:|---:|---:|---|\n");
    for (i, (va, t, a, c)) in ranked.iter().take(30).enumerate() {
        let fde = elf.find_func_by_va(*va).cloned().unwrap_or(FdeFunc {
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
        if let Some(sym) = elf
            .symbols
            .iter()
            .find(|s| s.name == tbl_name && s.value != 0)
        {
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
                md.push_str(&format!(
                    "| {} | `0x{:08x}` | `0x{:016x}` | {} |\n",
                    i, sva, tgt, note
                ));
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
        md.push_str(
            "| # | `SVC #0` 指令 VA | 所属函数 VA | 函数 Size (B) |\n|---:|---|---|---:|\n",
        );
        for (i, s) in kill_stubs.iter().enumerate() {
            let sz = elf.find_func_by_va(s.func_va).map(|f| f.size).unwrap_or(0);
            md.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} |\n",
                i + 1,
                s.insn_va,
                s.func_va,
                sz
            ));
        }
    }

    let non_kill: Vec<&SyscallHit> = res.syscalls.iter().filter(|s| s.nr != 94).collect();
    if !non_kill.is_empty() {
        md.push_str(&format!(
            "\n### 非 `exit_group` 的 `SVC #0` 指令（共 {} 处）\n\n",
            non_kill.len()
        ));
        md.push_str(
            "| # | `SVC #0` 指令 VA | 所属函数 VA | Syscall 号 | 名称 |\n|---:|---|---|---:|---|\n",
        );
        for (i, s) in non_kill.iter().enumerate() {
            let nr_s = if s.nr == u32::MAX {
                "dyn".to_string()
            } else {
                s.nr.to_string()
            };
            md.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n",
                i + 1,
                s.insn_va,
                s.func_va,
                nr_s,
                s.sys_name
            ));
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
    crate::cli::write_out_checked(out_file, &md, &summary)
}

use crate::arm64::{
    decode_adr_adrp, decode_direct_branch_target, decode_mov_const, encode_b, encode_b_cond,
    encode_bl, eval_logical_imm, is_blr, sign_extend, NOP,
};
use std::collections::BTreeSet;

fn is_text_range(elf: &Elf64, va: u64) -> bool {
    elf.is_exec_va(va)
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
pub struct DualArmTramp {
    pub patch_va: u64,
    pub clear_after: usize,
    pub side_insns: Vec<u32>,
    pub cond: u32,
    pub t_true: u64,
    pub t_false: u64,
}

#[derive(Debug, Clone)]
pub struct IndirectSolveResult {
    pub funcs_with_br: usize,
    pub total_br: usize,
    pub resolved: BTreeMap<u64, Vec<u64>>,
    pub resolved_blr: BTreeMap<u64, u64>,
    pub switch_tables: Vec<SwitchTableInfo>,
    pub patch_quads: Vec<(u64, u32, u64, u64)>, // BINOBF CSEL;LDR;ADD/SUB;BR
    pub patch_binobf_triples: Vec<(u64, u64)>,  // BINOBF uncond LDR;ADD/SUB;BR
    pub patch_triples_jpt: Vec<(u64, u32, u64, u64)>, // JPT CSEL;LDR;BR
    pub patch_jpt_pairs: Vec<(u64, u64)>,       // JPT uncond LDR;BR
    pub patch_csel_br_pairs: Vec<(u64, u32, u64, u64)>, // Themis/JPT 2-slot CSEL/Arith/LDR;BR -> B.<cond>;B
    pub patch_hoist_csel_br: Vec<(u64, u32, u32, u64, u64)>, // Themis Arith;SideInsn;BR -> SideInsn;B.<cond>;B
    pub patch_tramp_csel_br: Vec<(u64, u32, u64, u64)>, // Single-slot BR -> B tramp_va -> [B.<cond> t1; B t2]
    pub patch_dual_arm_tramp: Vec<DualArmTramp>, // Arith;SideInsns(clobber NZCV);BR -> B dual_arm_tramp
    pub patch_single_br: Vec<(u64, u64)>,        // Themis/const single BR -> B
    pub patch_blr_calls: Vec<(u64, u64)>,        // Themis MBA BLR -> BL
}

/// Evaluate AArch64 `UBFM` (`is_signed=false`) and `SBFM` (`is_signed=true`) bitfield operations
/// (`LSL #imm`, `LSR #imm`, `ASR #imm`, `UXTB`, `UXTH`, `UXTW`, `SXTB`, `SXTH`, `SXTW`, `UBFX`, `SBFX`).
fn eval_ubfm_sbfm(sf: u32, is_signed: bool, immr: u32, imms: u32, src: u64) -> u64 {
    let width = if sf != 0 { 64u32 } else { 32u32 };
    let wmask = if width == 64 { u64::MAX } else { 0xFFFF_FFFF };
    if immr >= width || imms >= width {
        return src & wmask;
    }
    let x = src & wmask;
    if imms >= immr {
        // Extract bits [imms : immr] to [imms - immr : 0] (LSR / ASR / UBFX / SBFX / UXT* / SXT*)
        let len = imms - immr + 1;
        let emask = if len >= 64 {
            u64::MAX
        } else {
            (1u64 << len) - 1
        };
        let mut res = (x >> immr) & emask;
        if is_signed && len < width && ((res >> (len - 1)) & 1) == 1 {
            let sign_fill = (!0u64) << len;
            res |= sign_fill;
        }
        res & wmask
    } else {
        // Insert bits [imms : 0] at [width - immr + imms : width - immr] (LSL / UBFIZ / SBFIZ)
        let sh = width - immr;
        let len = imms + 1;
        let emask = if len >= 64 {
            u64::MAX
        } else {
            (1u64 << len) - 1
        };
        let low = x & emask;
        let mut res = low.wrapping_shl(sh);
        if is_signed && (sh + len) < width && ((low >> (len - 1)) & 1) == 1 {
            let sign_fill = (!0u64) << (sh + len);
            res |= sign_fill;
        }
        res & wmask
    }
}

/// Returns true if `insn` can modify AArch64 `NZCV` condition flags.
fn clobbers_nzcv(insn: u32) -> bool {
    // ADDS / SUBS (imm: 0x31/0x71, shifted reg: 0x2B/0x6B, extended reg: 0x2B2/0x6B2)
    if (insn & 0x3F00_0000) == 0x3100_0000
        || (insn & 0x3F20_0000) == 0x2B00_0000
        || (insn & 0x3F20_0000) == 0x2B20_0000
    {
        return true;
    }
    // ANDS / BICS (imm: 0x7200_0000, shifted reg: 0x6A00_0000)
    if (insn & 0x7F80_0000) == 0x7200_0000 || (insn & 0x7F00_0000) == 0x6A00_0000 {
        return true;
    }
    // ADCS / SBCS / CCMP / CCMN / FCMP / FCCMP
    if (insn & 0x3FE0_FC00) == 0x3A00_0000
        || (insn & 0x3FE0_0410) == 0x3A40_0000
        || (insn & 0x7F20_3C00) == 0x1E20_2000
        || (insn & 0x7F20_0400) == 0x1E20_0400
    {
        return true;
    }
    // BL / BLR / SVC / MSR
    if (insn & 0xFC00_0000) == 0x9400_0000
        || is_blr(insn)
        || insn == 0xD400_0001
        || (insn & 0xFFF0_0000) == 0xD510_0000
    {
        return true;
    }
    false
}

/// Check if an instruction `w` placed between target definition (`Xrn`) and `BR Xrn` can be safely
/// relocated into both arms of an EOF trampoline (`B.<cond> arm_true; [side]; B tf; arm_true: [side]; B tt`).
/// Unlike `is_safe_hoistable_insn`, this ALLOWS flag-setting instructions (`CMP`, `ADDS`, `SUBS`, `ANDS`, `CCMP`)!
fn is_relocatable_side_insn(w: u32, dead_rn: usize) -> bool {
    if w == NOP {
        return true;
    }
    // Reject any branch, call, return, exception, PC-relative ADR/ADRP, or literal load
    if (w & 0x7C00_0000) == 0x1400_0000
        || (w & 0xFF00_0010) == 0x5400_0000
        || (w & 0x7E00_0000) == 0x3400_0000
        || (w & 0x7E00_0000) == 0x3600_0000
        || (w & 0xFE1F_FC1F) == 0xD61F_0000
        || (w & 0xFF00_0000) == 0xD400_0000
        || (w & 0x1F00_0000) == 0x1000_0000
        || (w & 0x3B00_0000) == 0x1800_0000
        || (w & 0xFF00_0000) == 0xD800_0000
    {
        return false;
    }
    let r0 = (w & 0x1F) as usize;
    let r1 = ((w >> 5) & 0x1F) as usize;
    let r2 = ((w >> 16) & 0x1F) as usize;
    let r3 = ((w >> 10) & 0x1F) as usize;

    // 1. Wide immediate MOVZ / MOVN / MOVK
    if (w & 0x1F80_0000) == 0x1280_0000 {
        return r0 != dead_rn;
    }
    // 2. Immediate arithmetic / logical / bitfield (ADD/ADDS/SUB/SUBS/AND/ORR/EOR/ANDS/BFM/SBFM/UBFM/EXTR)
    if (w & 0x1F00_0000) == 0x1100_0000
        || (w & 0x1F80_0000) == 0x1200_0000
        || (w & 0x1F80_0000) == 0x1300_0000
    {
        return r0 != dead_rn && r1 != dead_rn;
    }
    if (w & 0x7FA0_0000) == 0x1380_0000 {
        return r0 != dead_rn && r1 != dead_rn && r2 != dead_rn;
    }
    // 3. Register arithmetic / logical / CSEL / CCMP / 2-src / 1-src
    if (w & 0x1F00_0000) == 0x0B00_0000
        || (w & 0x1F00_0000) == 0x0A00_0000
        || (w & 0x1FE0_0000) == 0x1AC0_0000
        || (w & 0x1FE0_0000) == 0x1A80_0000
    {
        return r0 != dead_rn && r1 != dead_rn && r2 != dead_rn;
    }
    if (w & 0x3FE0_0410) == 0x3A40_0000 {
        // CCMP / CCMN: if imm bit (11) is 0, r2 is Rm; r0 is nzcv imm
        let uses_rm = ((w >> 11) & 1) == 0;
        return r1 != dead_rn && (!uses_rm || r2 != dead_rn);
    }
    if (w & 0x5FE0_0000) == 0x5AC0_0000 {
        return r0 != dead_rn && r1 != dead_rn;
    }
    // 4. 3-source MADD / MSUB / SMADDL / UMADDL / SMULH / UMULH
    if (w & 0x1F00_0000) == 0x1B00_0000 {
        return r0 != dead_rn && r1 != dead_rn && r2 != dead_rn && r3 != dead_rn;
    }
    // 5. Register-offset load/store
    if (w & 0x3B20_0C00) == 0x3820_0800 {
        let is_simd = ((w >> 26) & 1) != 0;
        return r1 != dead_rn && r2 != dead_rn && (is_simd || r0 != dead_rn);
    }
    // 6. Immediate load/store (unsigned offset, unscaled LDUR/STUR, pre/post-index)
    if (w & 0x3B00_0000) == 0x3900_0000 || (w & 0x3B20_0000) == 0x3800_0000 {
        let is_simd = ((w >> 26) & 1) != 0;
        return r1 != dead_rn && (is_simd || r0 != dead_rn);
    }
    // 7. Load/store pair (LDP / STP)
    if (w & 0x3A00_0000) == 0x2800_0000 {
        let is_simd = ((w >> 26) & 1) != 0;
        return r1 != dead_rn && (is_simd || (r0 != dead_rn && r3 != dead_rn));
    }
    false
}

#[derive(Clone, PartialEq, Eq)]
struct BlockEntryConsts {
    reached: bool,
    regs: [Option<u64>; 32],
    adrp_pages: [Option<u64>; 32],
    data_bases: [Option<u64>; 32],
    stack_consts: BTreeMap<(usize, i64), u64>,
    stack_data_bases: BTreeMap<(usize, i64), u64>,
    stack_mem_vals: BTreeMap<(usize, i64), u64>,
}

impl BlockEntryConsts {
    fn unreached() -> Self {
        let mut regs = [None; 32];
        regs[31] = Some(0);
        Self {
            reached: false,
            regs,
            adrp_pages: [None; 32],
            data_bases: [None; 32],
            stack_consts: BTreeMap::new(),
            stack_data_bases: BTreeMap::new(),
            stack_mem_vals: BTreeMap::new(),
        }
    }

    fn entry() -> Self {
        let mut s = Self::unreached();
        s.reached = true;
        s
    }

    fn meet_with(&mut self, incoming: &Self) -> bool {
        if !incoming.reached {
            return false;
        }
        if !self.reached {
            *self = incoming.clone();
            return true;
        }
        let mut changed = false;
        for r in 0..31 {
            if self.regs[r] != incoming.regs[r] && self.regs[r].is_some() {
                self.regs[r] = None;
                changed = true;
            }
            if self.adrp_pages[r] != incoming.adrp_pages[r] && self.adrp_pages[r].is_some() {
                self.adrp_pages[r] = None;
                changed = true;
            }
            if self.data_bases[r] != incoming.data_bases[r] && self.data_bases[r].is_some() {
                self.data_bases[r] = None;
                changed = true;
            }
        }
        let keys: Vec<(usize, i64)> = self.stack_consts.keys().copied().collect();
        for k in keys {
            if incoming.stack_consts.get(&k) != self.stack_consts.get(&k) {
                self.stack_consts.remove(&k);
                changed = true;
            }
        }
        let db_keys: Vec<(usize, i64)> = self.stack_data_bases.keys().copied().collect();
        for k in db_keys {
            if incoming.stack_data_bases.get(&k) != self.stack_data_bases.get(&k) {
                self.stack_data_bases.remove(&k);
                changed = true;
            }
        }
        let mv_keys: Vec<(usize, i64)> = self.stack_mem_vals.keys().copied().collect();
        for k in mv_keys {
            if incoming.stack_mem_vals.get(&k) != self.stack_mem_vals.get(&k) {
                self.stack_mem_vals.remove(&k);
                changed = true;
            }
        }
        changed
    }
}

fn is_block_terminator(w: u32) -> bool {
    (w & 0xFC00_0000) == 0x1400_0000 // B
        || (w & 0xFF00_0010) == 0x5400_0000 // B.<cond>
        || (w & 0x7E00_0000) == 0x3400_0000 // CBZ / CBNZ
        || (w & 0x7E00_0000) == 0x3600_0000 // TBZ / TBNZ
        || is_br(w)
        || (w & 0xFFFF_FC1F) == 0xD65F_0000 // RET
}

fn is_unconditional_stop(w: u32) -> bool {
    (w & 0xFC00_0000) == 0x1400_0000 // B
        || is_br(w)
        || (w & 0xFFFF_FC1F) == 0xD65F_0000 // RET
}

/// Check if an instruction `w` placed between jump-target computation (`Xrn`) and `BR Xrn`
/// is position-independent, non-branching, non-flag-setting, and neither reads nor writes `rn`,
/// making `[Arith Xrn; w; BR Xrn]` 100% safe to rewrite into `[w; B.<cond> t1; B t2]`.
fn is_safe_hoistable_insn(w: u32, rn: usize) -> bool {
    if w == NOP {
        return true;
    }
    let touches_rn_3 = |insn: u32| -> bool {
        let r0 = (insn & 0x1F) as usize;
        let r1 = ((insn >> 5) & 0x1F) as usize;
        let r2 = ((insn >> 16) & 0x1F) as usize;
        r0 == rn || r1 == rn || r2 == rn
    };
    // 1. Register-offset or unsigned-imm STRB/STRH/STR/LDRB/LDRH/LDR (no writeback, non-literal)
    //    e.g. `382f6911` (`STRB W17, [X8, X15]`), `3900xxxx`, `b900xxxx`, `f900xxxx`
    if (w & 0x3B20_0C00) == 0x3820_0800 {
        return !touches_rn_3(w);
    }
    if (w & 0x3B00_0000) == 0x3900_0000 {
        let r0 = (w & 0x1F) as usize;
        let r1 = ((w >> 5) & 0x1F) as usize;
        return r0 != rn && r1 != rn;
    }
    // 2. Non-flag-setting MOV / ADD / SUB immediate or shifted register
    if (w & 0x7F80_0000) == 0x5280_0000 {
        return ((w & 0x1F) as usize) != rn;
    }
    if (w & 0x7F80_0000) == 0x1100_0000 || (w & 0x7F80_0000) == 0x5100_0000 {
        let r0 = (w & 0x1F) as usize;
        let r1 = ((w >> 5) & 0x1F) as usize;
        return r0 != rn && r1 != rn;
    }
    if ((w & 0x1F20_0000) == 0x0B00_0000 || (w & 0x1F00_0000) == 0x0A00_0000)
        && ((w >> 29) & 1) == 0
    {
        return !touches_rn_3(w);
    }
    false
}

fn resolve_reg_addr_back(
    f_start: u64,
    insns: &[u32],
    upto: usize,
    target_reg: usize,
) -> Option<u64> {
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
                return Some(if is_page {
                    val.wrapping_add(add_off)
                } else {
                    val
                });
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
    for &w in insns.iter().take(br_idx).skip(ld_idx + 1) {
        if (w & 0xFF20_0000) == 0x8B20_0000 && ((w & 0x1F) as usize) == br_rn {
            let opt = (w >> 13) & 7;
            if opt >= 4 {
                ext_signed = true;
            }
        }
    }

    if tbl_off.saturating_add(ncases.saturating_mul(elsize as usize)) > elf.data.len() {
        return None;
    }

    let mut targets =
        Vec::with_capacity(ncases.min((elf.data.len() - tbl_off) / (elsize as usize).max(1)));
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
    let mut resolved_blr: BTreeMap<u64, u64> = BTreeMap::new();
    let mut switch_tables: Vec<SwitchTableInfo> = Vec::new();
    let mut patch_quads: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_binobf_triples: Vec<(u64, u64)> = Vec::new();
    let mut patch_triples_jpt: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_jpt_pairs: Vec<(u64, u64)> = Vec::new();
    let mut patch_csel_br_pairs: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_hoist_csel_br: Vec<(u64, u32, u32, u64, u64)> = Vec::new();
    let mut patch_tramp_csel_br: Vec<(u64, u32, u64, u64)> = Vec::new();
    let mut patch_dual_arm_tramp: Vec<DualArmTramp> = Vec::new();
    let mut patch_single_br: Vec<(u64, u64)> = Vec::new();
    let mut patch_blr_calls: Vec<(u64, u64)> = Vec::new();

    for f in &elf.fdes {
        let Some(foff) = elf.va_to_offset(f.start) else {
            continue;
        };
        let fsz = f.size as usize;
        if foff + fsz > elf.data.len() || fsz < 4 {
            continue;
        };
        let n = fsz / 4;
        let mut insns = Vec::with_capacity(n.min((elf.data.len() - foff) / 4));
        let mut f_br = 0usize;
        let mut f_blr = 0usize;
        let mut internal_targets: BTreeSet<u64> = BTreeSet::new();
        let mut leader_set: BTreeSet<usize> = BTreeSet::new();
        leader_set.insert(0);

        for i in 0..n {
            let w = r_u32(&elf.data, foff + i * 4);
            let pc = f.start + (i as u64) * 4;
            if is_br(w) {
                f_br += 1;
            } else if is_blr(w) {
                f_blr += 1;
            }
            if let Some(t) = decode_direct_branch_target(pc, w) {
                if t >= f.start && t < f.end && ((t - f.start) & 3) == 0 {
                    internal_targets.insert(t);
                    leader_set.insert(((t - f.start) / 4) as usize);
                }
            }
            if is_block_terminator(w) && i + 1 < n {
                leader_set.insert(i + 1);
            }
            insns.push(w);
        }
        if f_br == 0 && f_blr == 0 {
            continue;
        }
        if f_br > 0 {
            funcs_with_br += 1;
            total_br += f_br;
        }

        // Worklist / iterative SCCP across basic blocks, dynamically adding resolved intra-function `BR` targets!
        let mut in_map: BTreeMap<usize, BlockEntryConsts> = BTreeMap::new();
        in_map.insert(0, BlockEntryConsts::entry());
        let mut primary_reached: BTreeSet<usize> = BTreeSet::new();
        let mut seeded_orphans = false;
        let mut final_emit = false;

        for round in 0..40usize {
            let leaders: Vec<usize> = leader_set.iter().copied().collect();
            let mut any_changed = false;
            let mut new_leaders: Vec<usize> = Vec::new();
            let is_emit = final_emit || round == 39;

            for bi in 0..leaders.len() {
                let b_start = leaders[bi];
                let b_end = leaders.get(bi + 1).copied().unwrap_or(n);
                let entry_st = in_map
                    .get(&b_start)
                    .cloned()
                    .unwrap_or_else(BlockEntryConsts::unreached);
                if !entry_st.reached && !is_emit {
                    continue;
                }

                let mut regs = entry_st.regs;
                let mut mem_vals: [Option<u64>; 32] = [None; 32];
                let mut adrp_pages = entry_st.adrp_pages;
                let mut data_bases = entry_st.data_bases;
                let mut stack_consts = entry_st.stack_consts;
                let mut stack_data_bases = entry_st.stack_data_bases;
                let mut mem_stack = entry_st.stack_mem_vals;
                type CselSnap = (Option<u64>, Option<u64>, u32, u64);
                let mut csel_vals: [Option<CselSnap>; 32] = [None; 32];
                let mut mem_csel: [Option<CselSnap>; 32] = [None; 32];
                let mut def_info: [Option<(usize, u64)>; 32] = [None; 32];
                let mut bool_01: [bool; 32] = [false; 32];
                for r in 0..31 {
                    if let Some(v) = regs[r] {
                        bool_01[r] = v <= 1;
                    }
                }
                let mut mem_bool_pair: [Option<(u64, u64)>; 32] = [None; 32];
                type LdrSnap = (u64, Option<usize>, u64, u32, Option<CselSnap>, Option<u64>);
                let mut last_ldr: [Option<LdrSnap>; 32] = [None; 32];
                let mut last_arith: [Option<(bool, usize, usize)>; 32] = [None; 32];
                let mut nzcv_epoch: u64 = ((b_start as u64) << 16) + 1;
                regs[31] = Some(0);

                let mut br_succ_targets: Vec<u64> = Vec::new();

                for i in b_start..b_end {
                    let insn = insns[i];
                    let pc = f.start + (i as u64) * 4;
                    if i > b_start && internal_targets.contains(&pc) {
                        nzcv_epoch += 1;
                    }
                    if clobbers_nzcv(insn) {
                        nzcv_epoch += 1;
                    }
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    let sf = (insn >> 31) & 1;
                    let mask = if sf == 0 { 0xFFFF_FFFF } else { u64::MAX };

                    if let Some((ard, is_page, val)) = decode_adr_adrp(pc, insn) {
                        regs[ard] = Some(val);
                        mem_vals[ard] = None;
                        if is_page {
                            adrp_pages[ard] = Some(val);
                            data_bases[ard] = None;
                        } else {
                            adrp_pages[ard] = None;
                            data_bases[ard] = if !is_text_range(elf, val) {
                                Some(val)
                            } else {
                                None
                            };
                        }
                        csel_vals[ard] = None;
                        mem_csel[ard] = None;
                        def_info[ard] = None;
                        bool_01[ard] = false;
                        mem_bool_pair[ard] = None;
                        last_ldr[ard] = None;
                        last_arith[ard] = None;
                    } else if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 && rd < 31 {
                        regs[rd] = if rm == 31 {
                            Some(0)
                        } else {
                            regs[rm].map(|v| v & mask)
                        };
                        mem_vals[rd] = if rm == 31 {
                            None
                        } else {
                            mem_vals[rm].map(|v| v & mask)
                        };
                        data_bases[rd] = if rm < 31 { data_bases[rm] } else { None };
                        csel_vals[rd] = if rm < 31 { csel_vals[rm] } else { None };
                        mem_csel[rd] = if rm < 31 { mem_csel[rm] } else { None };
                        def_info[rd] = if rm < 31 { def_info[rm] } else { None };
                        bool_01[rd] = if rm < 31 { bool_01[rm] } else { true };
                        mem_bool_pair[rd] = if rm < 31 { mem_bool_pair[rm] } else { None };
                        adrp_pages[rd] = None;
                        last_ldr[rd] = None;
                        last_arith[rd] = None;
                    } else if let Some((mrd, _is64, val)) = decode_mov_const(insn, &regs) {
                        regs[mrd] = Some(val);
                        mem_vals[mrd] = None;
                        data_bases[mrd] = None;
                        csel_vals[mrd] = None;
                        mem_csel[mrd] = None;
                        def_info[mrd] = None;
                        bool_01[mrd] = val <= 1;
                        mem_bool_pair[mrd] = None;
                        adrp_pages[mrd] = None;
                        last_ldr[mrd] = None;
                        last_arith[mrd] = None;
                    } else if (insn & 0x7F80_0000) == 0x1100_0000 {
                        let sh = ((insn >> 22) & 0x1) * 12;
                        let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                        if rd < 31 {
                            if let Some(page) = adrp_pages[rn] {
                                let val = page.wrapping_add(imm12);
                                regs[rd] = Some(val);
                                mem_vals[rd] = None;
                                adrp_pages[rd] = None;
                                data_bases[rd] = if !is_text_range(elf, val)
                                    && elf.va_to_offset(val).is_some()
                                {
                                    Some(val)
                                } else {
                                    None
                                };
                            } else if let Some(rv) = regs[rn] {
                                let val = rv.wrapping_add(imm12) & mask;
                                regs[rd] = Some(val);
                                mem_vals[rd] = None;
                                data_bases[rd] = if data_bases[rn].is_some()
                                    && !is_text_range(elf, val)
                                    && elf.va_to_offset(val).is_some()
                                {
                                    Some(val)
                                } else {
                                    None
                                };
                            } else {
                                regs[rd] = None;
                                mem_vals[rd] = mem_vals[rn].map(|mv| mv.wrapping_add(imm12) & mask);
                                data_bases[rd] = None;
                            }
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0x7F80_0000) == 0x5100_0000 {
                        let sh = ((insn >> 22) & 0x1) * 12;
                        let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                        if rd < 31 {
                            regs[rd] = regs[rn].map(|rv| rv.wrapping_sub(imm12) & mask);
                            mem_vals[rd] = if regs[rd].is_none() {
                                mem_vals[rn].map(|mv| mv.wrapping_sub(imm12) & mask)
                            } else {
                                None
                            };
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if let Some((lrd, _is64, val)) = eval_logical_imm(insn, &regs) {
                        regs[lrd] = Some(val);
                        mem_vals[lrd] = None;
                        data_bases[lrd] = None;
                        adrp_pages[lrd] = None;
                        csel_vals[lrd] = None;
                        mem_csel[lrd] = None;
                        def_info[lrd] = None;
                        bool_01[lrd] = val <= 1;
                        mem_bool_pair[lrd] = None;
                        last_ldr[lrd] = None;
                        last_arith[lrd] = None;
                    } else if ((insn & 0x7F80_0000) == 0x1200_0000
                        || (insn & 0x7F80_0000) == 0x5200_0000)
                        && rd < 31
                    {
                        let n_bit = (insn >> 22) & 1;
                        let immr = (insn >> 16) & 0x3F;
                        let imms = (insn >> 10) & 0x3F;
                        let bmask =
                            crate::arm64::decode_bitmask_imm(sf, n_bit, immr, imms).unwrap_or(0);
                        regs[rd] = None;
                        mem_vals[rd] = None;
                        data_bases[rd] = None;
                        adrp_pages[rd] = None;
                        csel_vals[rd] = None;
                        mem_csel[rd] = None;
                        def_info[rd] = None;
                        bool_01[rd] = bmask == 1;
                        mem_bool_pair[rd] = None;
                        last_ldr[rd] = None;
                        last_arith[rd] = None;
                    } else if (insn & 0x7FE0_0000) == 0x1B00_0000 {
                        if rd < 31 {
                            let ra = ((insn >> 10) & 0x1F) as usize;
                            let is_msub = ((insn >> 15) & 1) == 1;
                            let vn = if rn == 31 { Some(0) } else { regs[rn] };
                            let vm = if rm == 31 { Some(0) } else { regs[rm] };
                            let va_r = if ra == 31 { Some(0) } else { regs[ra] };
                            regs[rd] = match (vn, vm, va_r) {
                                (Some(a), Some(b), Some(c)) => {
                                    let prod = a.wrapping_mul(b);
                                    let r = if is_msub {
                                        c.wrapping_sub(prod)
                                    } else {
                                        c.wrapping_add(prod)
                                    };
                                    Some(r & mask)
                                }
                                _ => None,
                            };
                            mem_vals[rd] = None;
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if ((insn & 0x1F20_0000) == 0x0B00_0000
                        || (insn & 0x1F20_0000) == 0x0B20_0000)
                        && ((insn >> 29) & 1) == 0
                    {
                        let is_ext = (insn & 0x1F20_0000) == 0x0B20_0000;
                        let is_sub = ((insn >> 30) & 1) == 1;
                        let sh_type = (insn >> 22) & 3;
                        let sh_amt = if is_ext {
                            (insn >> 10) & 7
                        } else {
                            (insn >> 10) & 0x3F
                        };
                        let ext_opt = (insn >> 13) & 7;
                        let shift_op = |x: u64| -> u64 {
                            if is_ext {
                                let base_x = match ext_opt {
                                    0 => x & 0xFF,
                                    1 => x & 0xFFFF,
                                    2 => x & 0xFFFF_FFFF,
                                    3 => x,
                                    4 => ((x as i8) as i64) as u64,
                                    5 => ((x as i16) as i64) as u64,
                                    6 => ((x as i32) as i64) as u64,
                                    _ => x,
                                };
                                base_x.wrapping_shl(sh_amt)
                            } else {
                                match sh_type {
                                    0 => x.wrapping_shl(sh_amt),
                                    1 => (x & mask).wrapping_shr(sh_amt),
                                    2 => ((x as i64).wrapping_shr(sh_amt)) as u64,
                                    _ => x,
                                }
                            }
                        };
                        if rd < 31 {
                            let apply_op = |a: u64, b_raw: u64| -> u64 {
                                let b = shift_op(b_raw);
                                let r = if is_sub {
                                    a.wrapping_sub(b)
                                } else {
                                    a.wrapping_add(b)
                                };
                                r & mask
                            };
                            let lhs_csel = if rn == 31 {
                                None
                            } else {
                                mem_csel[rn].or(csel_vals[rn])
                            };
                            let rhs_csel = if rm == 31 {
                                None
                            } else {
                                csel_vals[rm].or(mem_csel[rm])
                            };
                            let lhs_const = if rn == 31 {
                                Some(0)
                            } else {
                                regs[rn].or(mem_vals[rn])
                            };
                            let rhs_const = if rm == 31 {
                                Some(0)
                            } else {
                                regs[rm].or(mem_vals[rm])
                            };
                            let mut next_mem_csel: Option<CselSnap> =
                                match (lhs_csel, rhs_csel, lhs_const, rhs_const) {
                                    (Some((a1, a2, c1, ep1)), Some((b1, b2, c2, ep2)), _, _)
                                        if (c1 == c2 || c1 == (c2 ^ 1)) && ep1 == ep2 =>
                                    {
                                        let (rb1, rb2) = if c1 == c2 { (b1, b2) } else { (b2, b1) };
                                        let r1 = match (a1, rb1) {
                                            (Some(x), Some(y)) => Some(apply_op(x, y)),
                                            _ => None,
                                        };
                                        let r2 = match (a2, rb2) {
                                            (Some(x), Some(y)) => Some(apply_op(x, y)),
                                            _ => None,
                                        };
                                        Some((r1, r2, c1, ep1))
                                    }
                                    (Some((a1, a2, c1, ep1)), None, _, Some(y)) => Some((
                                        a1.map(|x| apply_op(x, y)),
                                        a2.map(|x| apply_op(x, y)),
                                        c1,
                                        ep1,
                                    )),
                                    (None, Some((b1, b2, c2, ep2)), Some(x), _) => Some((
                                        b1.map(|y| apply_op(x, y)),
                                        b2.map(|y| apply_op(x, y)),
                                        c2,
                                        ep2,
                                    )),
                                    _ => None,
                                };
                            if next_mem_csel.is_none() && rn < 31 {
                                if let (Some((s0, s1)), Some((Some(k1), Some(k2), c2, ep2))) =
                                    (mem_bool_pair[rn], rhs_csel)
                                {
                                    let valid_in_fn = |va: u64| -> bool {
                                        (va & 3) == 0 && va >= f.start && va < f.end
                                    };
                                    let a_t1 = apply_op(s0, k1);
                                    let a_t2 = apply_op(s1, k2);
                                    let b_t1 = apply_op(s1, k1);
                                    let b_t2 = apply_op(s0, k2);
                                    let ok_a = valid_in_fn(a_t1) && valid_in_fn(a_t2);
                                    let ok_b = valid_in_fn(b_t1) && valid_in_fn(b_t2);
                                    if ok_a && !ok_b {
                                        next_mem_csel = Some((Some(a_t1), Some(a_t2), c2, ep2));
                                    } else if ok_b && !ok_a {
                                        next_mem_csel = Some((Some(b_t1), Some(b_t2), c2, ep2));
                                    }
                                }
                            }

                            if !is_ext && sf == 1 && sh_amt == 0 {
                                if last_ldr[rn].is_some() {
                                    last_arith[rd] = Some((!is_sub, rn, rm));
                                } else if !is_sub && last_ldr[rm].is_some() {
                                    last_arith[rd] = Some((true, rm, rn));
                                } else {
                                    last_arith[rd] = None;
                                }
                            } else {
                                last_arith[rd] = None;
                            }
                            let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                            let v2 = if rm == 31 { Some(0) } else { regs[rm] };
                            if let (Some(a), Some(b_raw)) = (v1, v2) {
                                let r = apply_op(a, b_raw);
                                regs[rd] = Some(r);
                                mem_vals[rd] = None;
                                data_bases[rd] = if !is_ext
                                    && !is_sub
                                    && sh_amt == 0
                                    && data_bases[rn].is_some()
                                    && !is_text_range(elf, r)
                                    && elf.va_to_offset(r).is_some()
                                {
                                    Some(r)
                                } else {
                                    None
                                };
                            } else {
                                regs[rd] = None;
                                data_bases[rd] = None;
                                mem_vals[rd] = match (lhs_const, rhs_const) {
                                    (Some(a), Some(b_raw)) => Some(apply_op(a, b_raw)),
                                    _ => None,
                                };
                            }
                            def_info[rd] = match next_mem_csel {
                                Some((_, _, _, ep)) if ep == nzcv_epoch => Some((i, nzcv_epoch)),
                                _ => {
                                    if last_arith[rd].is_some() {
                                        Some((i, nzcv_epoch))
                                    } else {
                                        None
                                    }
                                }
                            };
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = next_mem_csel;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                        }
                    } else if (insn & 0x1F00_0000) == 0x0A00_0000 && ((insn >> 29) & 3) != 3 {
                        if rd < 31 {
                            let opc = (insn >> 29) & 3;
                            let nbit = (insn >> 21) & 1;
                            let sh_type = (insn >> 22) & 3;
                            let sh_amt = (insn >> 10) & 0x3F;
                            let eval_pair = |v1: Option<u64>, v2: Option<u64>| -> Option<u64> {
                                let (a, b) = (v1?, v2?);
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
                            };
                            let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                            let v2 = if rm == 31 { Some(0) } else { regs[rm] };
                            regs[rd] = eval_pair(v1, v2);
                            mem_vals[rd] = if regs[rd].is_none() {
                                let mv1 = if rn == 31 {
                                    Some(0)
                                } else {
                                    regs[rn].or(mem_vals[rn])
                                };
                                let mv2 = if rm == 31 {
                                    Some(0)
                                } else {
                                    regs[rm].or(mem_vals[rm])
                                };
                                eval_pair(mv1, mv2)
                            } else {
                                None
                            };
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0x7F80_0000) == 0x5300_0000
                        || (insn & 0x7F80_0000) == 0x1300_0000
                    {
                        if rd < 31 {
                            let is_sig = (insn & 0x7F80_0000) == 0x1300_0000;
                            let immr = (insn >> 16) & 0x3F;
                            let imms = (insn >> 10) & 0x3F;
                            let src_reg = if rn == 31 { Some(0) } else { regs[rn] };
                            let src_mem = if rn == 31 {
                                Some(0)
                            } else {
                                regs[rn].or(mem_vals[rn])
                            };
                            let src_csel = if rn == 31 { None } else { csel_vals[rn] };
                            let src_mcsel = if rn == 31 {
                                None
                            } else {
                                mem_csel[rn].or(csel_vals[rn])
                            };
                            regs[rd] = src_reg.map(|v| eval_ubfm_sbfm(sf, is_sig, immr, imms, v));
                            mem_vals[rd] = if regs[rd].is_none() {
                                src_mem.map(|v| eval_ubfm_sbfm(sf, is_sig, immr, imms, v))
                            } else {
                                None
                            };
                            csel_vals[rd] = src_csel.map(|(v1, v2, c, ep)| {
                                (
                                    v1.map(|x| eval_ubfm_sbfm(sf, is_sig, immr, imms, x)),
                                    v2.map(|x| eval_ubfm_sbfm(sf, is_sig, immr, imms, x)),
                                    c,
                                    ep,
                                )
                            });
                            mem_csel[rd] = src_mcsel.map(|(v1, v2, c, ep)| {
                                (
                                    v1.map(|x| eval_ubfm_sbfm(sf, is_sig, immr, imms, x)),
                                    v2.map(|x| eval_ubfm_sbfm(sf, is_sig, immr, imms, x)),
                                    c,
                                    ep,
                                )
                            });
                            def_info[rd] = match mem_csel[rd].or(csel_vals[rd]) {
                                Some((_, _, _, ep)) if ep == nzcv_epoch => Some((i, nzcv_epoch)),
                                _ => None,
                            };
                            bool_01[rd] = !is_sig
                                && ((imms == immr) || (immr == 0 && rn < 31 && bool_01[rn]));
                            mem_bool_pair[rd] = None;
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0x7FE0_0800) == 0x1A80_0000 {
                        if rd < 31 {
                            let op_bit = (insn >> 30) & 1;
                            let op2 = (insn >> 10) & 1;
                            let cond = (insn >> 12) & 0xF;
                            let xform = |raw2: Option<u64>| -> Option<u64> {
                                match (op_bit, op2) {
                                    (0, 0) => raw2.map(|x| x & mask),
                                    (0, 1) => raw2.map(|x| x.wrapping_add(1) & mask),
                                    (1, 0) => raw2.map(|x| (!x) & mask),
                                    _ => raw2.map(|x| x.wrapping_neg() & mask),
                                }
                            };
                            let v1 = if rn == 31 { Some(0) } else { regs[rn] };
                            let raw2 = if rm == 31 { Some(0) } else { regs[rm] };
                            let v2 = xform(raw2);
                            csel_vals[rd] = Some((v1.map(|x| x & mask), v2, cond, nzcv_epoch));

                            let mv1 = if rn == 31 {
                                Some(0)
                            } else {
                                regs[rn].or(mem_vals[rn])
                            };
                            let mraw2 = if rm == 31 {
                                Some(0)
                            } else {
                                regs[rm].or(mem_vals[rm])
                            };
                            let mv2 = xform(mraw2);
                            mem_csel[rd] = Some((mv1.map(|x| x & mask), mv2, cond, nzcv_epoch));
                            def_info[rd] = Some((i, nzcv_epoch));

                            regs[rd] = None;
                            mem_vals[rd] = None;
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            bool_01[rd] = v1.map(|x| (x & mask) <= 1).unwrap_or(false)
                                && v2.map(|x| x <= 1).unwrap_or(false);
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0xFFC0_0000) == 0xF900_0000
                        || (insn & 0xFFE0_0C00) == 0xF800_0000
                        || (insn & 0xFFC0_0000) == 0xB900_0000
                        || (insn & 0xFFE0_0C00) == 0xB800_0000
                    {
                        // 64-bit / 32-bit STR / STUR into fixed SP (31) or FP (29) frame slot
                        if rn == 31 || rn == 29 {
                            let is_64_st = ((insn >> 30) & 1) == 1;
                            let st_mask = if is_64_st { u64::MAX } else { 0xFFFF_FFFF };
                            let scale = if is_64_st { 8u64 } else { 4u64 };
                            let is_uimm = (insn & 0xBF00_0000) == 0xB900_0000;
                            let soff = if is_uimm {
                                ((((insn >> 10) & 0xFFF) as u64) * scale) as i64
                            } else {
                                sign_extend(((insn >> 12) & 0x1FF) as u64, 9)
                            };
                            if let Some(v) = if rd == 31 {
                                Some(0)
                            } else {
                                regs[rd].map(|x| x & st_mask)
                            } {
                                stack_consts.insert((rn, soff), v);
                            } else {
                                stack_consts.remove(&(rn, soff));
                            }
                            if is_64_st {
                                if let Some(db) = if rd < 31 { data_bases[rd] } else { None } {
                                    stack_data_bases.insert((rn, soff), db);
                                } else {
                                    stack_data_bases.remove(&(rn, soff));
                                }
                            } else {
                                stack_data_bases.remove(&(rn, soff));
                            }
                            if let Some(mv) = if rd == 31 {
                                Some(0)
                            } else {
                                regs[rd].or(mem_vals[rd]).map(|x| x & st_mask)
                            } {
                                mem_stack.insert((rn, soff), mv);
                            } else {
                                mem_stack.remove(&(rn, soff));
                            }
                        }
                    } else if (insn & 0x7FC0_0000) == 0x2900_0000 && (rn == 31 || rn == 29) {
                        // Signed-offset STP Xt1, Xt2, [SP/FP, #imm7] (non-writeback)
                        let is_64_stp = ((insn >> 31) & 1) == 1;
                        let step = if is_64_stp { 8i64 } else { 4i64 };
                        let st_mask = if is_64_stp { u64::MAX } else { 0xFFFF_FFFF };
                        let imm7 = sign_extend(((insn >> 15) & 0x7F) as u64, 7) * step;
                        let rt2 = ((insn >> 10) & 0x1F) as usize;
                        for (reg_t, slot_off) in [(rd, imm7), (rt2, imm7 + step)] {
                            if let Some(v) = if reg_t == 31 {
                                Some(0)
                            } else {
                                regs[reg_t].map(|x| x & st_mask)
                            } {
                                stack_consts.insert((rn, slot_off), v);
                            } else {
                                stack_consts.remove(&(rn, slot_off));
                            }
                            if is_64_stp {
                                if let Some(db) = if reg_t < 31 { data_bases[reg_t] } else { None }
                                {
                                    stack_data_bases.insert((rn, slot_off), db);
                                } else {
                                    stack_data_bases.remove(&(rn, slot_off));
                                }
                            } else {
                                stack_data_bases.remove(&(rn, slot_off));
                            }
                            if let Some(mv) = if reg_t == 31 {
                                Some(0)
                            } else {
                                regs[reg_t].or(mem_vals[reg_t]).map(|x| x & st_mask)
                            } {
                                mem_stack.insert((rn, slot_off), mv);
                            } else {
                                mem_stack.remove(&(rn, slot_off));
                            }
                        }
                    } else if (insn & 0x7FC0_0000) == 0x2940_0000 && (rn == 31 || rn == 29) {
                        // Signed-offset LDP Xt1, Xt2, [SP/FP, #imm7] (non-writeback)
                        let is_64_ldp = ((insn >> 31) & 1) == 1;
                        let step = if is_64_ldp { 8i64 } else { 4i64 };
                        let imm7 = sign_extend(((insn >> 15) & 0x7F) as u64, 7) * step;
                        let rt2 = ((insn >> 10) & 0x1F) as usize;
                        for (reg_t, slot_off) in [(rd, imm7), (rt2, imm7 + step)] {
                            if reg_t < 31 && reg_t != 29 {
                                regs[reg_t] = stack_consts.get(&(rn, slot_off)).copied();
                                data_bases[reg_t] = if is_64_ldp {
                                    stack_data_bases.get(&(rn, slot_off)).copied()
                                } else {
                                    None
                                };
                                mem_vals[reg_t] = if regs[reg_t].is_none() {
                                    mem_stack.get(&(rn, slot_off)).copied()
                                } else {
                                    None
                                };
                                adrp_pages[reg_t] = None;
                                csel_vals[reg_t] = None;
                                mem_csel[reg_t] = None;
                                def_info[reg_t] = None;
                                bool_01[reg_t] = regs[reg_t].map(|v| v <= 1).unwrap_or(false);
                                mem_bool_pair[reg_t] = None;
                                last_ldr[reg_t] = None;
                                last_arith[reg_t] = None;
                            }
                        }
                    } else if ((insn & 0xFFC0_0000) == 0xB940_0000
                        || (insn & 0xFFC0_0000) == 0xB980_0000
                        || (insn & 0xFFE0_0C00) == 0xB840_0000
                        || (insn & 0xFFE0_0C00) == 0xB880_0000)
                        && (rn == 31 || rn == 29)
                    {
                        // 32-bit LDR Wd / LDRSW Xd from SP/FP stack slot
                        if rd < 31 {
                            let is_signed = ((insn >> 23) & 1) == 1;
                            let is_uimm = (insn & 0xFF00_0000) == 0xB900_0000;
                            let soff = if is_uimm {
                                ((((insn >> 10) & 0xFFF) as u64) * 4) as i64
                            } else {
                                sign_extend(((insn >> 12) & 0x1FF) as u64, 9)
                            };
                            let ext_fn = |v: u64| -> u64 {
                                if is_signed {
                                    ((v as u32) as i32 as i64) as u64
                                } else {
                                    v & 0xFFFF_FFFF
                                }
                            };
                            regs[rd] = stack_consts.get(&(rn, soff)).copied().map(ext_fn);
                            mem_vals[rd] = if regs[rd].is_none() {
                                mem_stack.get(&(rn, soff)).copied().map(ext_fn)
                            } else {
                                None
                            };
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = regs[rd].map(|v| v <= 1).unwrap_or(false);
                            mem_bool_pair[rd] = None;
                            last_ldr[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0xFFE0_0C00) == 0xF860_0800 {
                        if rd < 31 {
                            let opt = (insn >> 13) & 7;
                            let s_bit = (insn >> 12) & 1;
                            let sh = if s_bit == 1 && (opt == 2 || opt == 3 || opt == 6) {
                                3u32
                            } else {
                                0u32
                            };
                            if let Some(bva) = data_bases[rn].or(regs[rn]) {
                                let idx_v = if rm == 31 { Some(0) } else { regs[rm] };
                                let idx_csel = if rm == 31 { None } else { csel_vals[rm] };
                                last_ldr[rd] = Some((bva, Some(rm), 0, sh, idx_csel, idx_v));
                                let read_tbl_slot = |iv: u64| -> Option<u64> {
                                    let slot = bva.wrapping_add(iv << sh);
                                    if elf.va_to_offset(slot).is_some()
                                        || elf.rela_relative.contains_key(&slot)
                                    {
                                        Some(elf.read_ptr_resolved(slot))
                                    } else {
                                        None
                                    }
                                };
                                mem_vals[rd] = idx_v.and_then(read_tbl_slot);
                                mem_csel[rd] =
                                    idx_csel.and_then(|(v1_opt, v2_opt, c4, pc_flag)| {
                                        let m1 = v1_opt.and_then(read_tbl_slot);
                                        let m2 = v2_opt.and_then(read_tbl_slot);
                                        if m1.is_some() || m2.is_some() {
                                            Some((m1, m2, c4, pc_flag))
                                        } else {
                                            None
                                        }
                                    });
                                def_info[rd] = match mem_csel[rd] {
                                    Some((_, _, _, ep)) if ep == nzcv_epoch => {
                                        Some((i, nzcv_epoch))
                                    }
                                    _ => None,
                                };
                                mem_bool_pair[rd] = if mem_vals[rd].is_none()
                                    && mem_csel[rd].is_none()
                                    && rm < 31
                                    && bool_01[rm]
                                {
                                    match (read_tbl_slot(0), read_tbl_slot(1)) {
                                        (Some(s0), Some(s1)) => Some((s0, s1)),
                                        _ => None,
                                    }
                                } else {
                                    None
                                };
                            } else {
                                last_ldr[rd] = None;
                                mem_vals[rd] = None;
                                mem_csel[rd] = None;
                                def_info[rd] = None;
                                mem_bool_pair[rd] = None;
                            }
                            regs[rd] = None;
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            bool_01[rd] = false;
                            last_arith[rd] = None;
                        }
                    } else if (insn & 0xFFC0_0000) == 0xF940_0000
                        || (insn & 0xFFE0_0C00) == 0xF840_0000
                    {
                        if rd < 31 {
                            let is_uimm = (insn & 0xFFC0_0000) == 0xF940_0000;
                            let soff = if is_uimm {
                                ((((insn >> 10) & 0xFFF) as u64) * 8) as i64
                            } else {
                                sign_extend(((insn >> 12) & 0x1FF) as u64, 9)
                            };
                            if rn == 31 || rn == 29 {
                                regs[rd] = stack_consts.get(&(rn, soff)).copied();
                                data_bases[rd] = stack_data_bases.get(&(rn, soff)).copied();
                                mem_vals[rd] = if regs[rd].is_none() {
                                    mem_stack.get(&(rn, soff)).copied()
                                } else {
                                    None
                                };
                                adrp_pages[rd] = None;
                                csel_vals[rd] = None;
                                mem_csel[rd] = None;
                                def_info[rd] = None;
                                bool_01[rd] = regs[rd].map(|v| v <= 1).unwrap_or(false);
                                mem_bool_pair[rd] = None;
                                last_ldr[rd] = None;
                                last_arith[rd] = None;
                            } else if is_uimm {
                                let imm = soff as u64;
                                if let Some(bva) = data_bases[rn].or(regs[rn]) {
                                    last_ldr[rd] = Some((bva, None, imm, 0, None, None));
                                    let slot = bva.wrapping_add(imm);
                                    mem_vals[rd] = if elf.va_to_offset(slot).is_some()
                                        || elf.rela_relative.contains_key(&slot)
                                    {
                                        Some(elf.read_ptr_resolved(slot))
                                    } else {
                                        None
                                    };
                                } else {
                                    last_ldr[rd] = None;
                                    mem_vals[rd] = None;
                                }
                                regs[rd] = None;
                            } else {
                                regs[rd] = None;
                                mem_vals[rd] = None;
                                last_ldr[rd] = None;
                            }
                            data_bases[rd] = None;
                            adrp_pages[rd] = None;
                            csel_vals[rd] = None;
                            mem_csel[rd] = None;
                            def_info[rd] = None;
                            bool_01[rd] = false;
                            mem_bool_pair[rd] = None;
                            last_arith[rd] = None;
                        }
                    } else if is_br(insn) {
                        let try_dual_arm = |def_slot: Option<(usize, u64)>,
                                            c_ep: u64,
                                            cond_c: u32,
                                            t1: u64,
                                            t2: u64|
                         -> Option<DualArmTramp> {
                            let (d_idx, d_ep) = def_slot?;
                            if d_ep != c_ep
                                || !(8..=17).contains(&rn)
                                || i <= d_idx
                                || (i - d_idx) > 6
                            {
                                return None;
                            }
                            for (k, &kw) in insns.iter().enumerate().take(i + 1).skip(d_idx + 1) {
                                let kpc = f.start + (k as u64) * 4;
                                if internal_targets.contains(&kpc) {
                                    return None;
                                }
                                if k < i && !is_relocatable_side_insn(kw, rn) {
                                    return None;
                                }
                            }
                            Some(DualArmTramp {
                                patch_va: f.start + (d_idx as u64) * 4,
                                clear_after: i - d_idx,
                                side_insns: insns[(d_idx + 1)..i].to_vec(),
                                cond: cond_c,
                                t_true: t1,
                                t_false: t2,
                            })
                        };

                        let mut matched = false;
                        // Case 1: BINOBF (LDR -> ADD/SUB key -> BR)
                        if let Some((is_add, src_r, k_r)) = last_arith[rn] {
                            if let (
                                Some((bva, idx_opt, ioff, sh, snap_csel, snap_val)),
                                Some(key_val),
                            ) = (last_ldr[src_r], regs[k_r])
                            {
                                let mut offs = Vec::new();
                                let mut from_csel = false;
                                let mut cond_c = 0u32;
                                let mut csel_ep = 0u64;
                                if idx_opt.is_none() {
                                    offs.push(ioff);
                                } else if let Some((v1, v2, c4, ep)) = snap_csel {
                                    from_csel = true;
                                    cond_c = c4;
                                    csel_ep = ep;
                                    if let Some(a) = v1 {
                                        offs.push(a);
                                    }
                                    if let Some(b) = v2 {
                                        offs.push(b);
                                    }
                                } else if let Some(iv) = snap_val {
                                    offs.push(iv);
                                }
                                let mut tgts: Vec<u64> = Vec::new();
                                for ov in offs {
                                    let slot = bva.wrapping_add(ov << sh);
                                    if elf.va_to_offset(slot).is_some()
                                        || elf.rela_relative.contains_key(&slot)
                                    {
                                        let raw_e = elf.read_ptr_resolved(slot);
                                        let cand = if is_add {
                                            raw_e.wrapping_add(key_val)
                                        } else {
                                            raw_e.wrapping_sub(key_val)
                                        };
                                        if (cand & 3) == 0
                                            && is_text_range(elf, cand)
                                            && !tgts.contains(&cand)
                                        {
                                            tgts.push(cand);
                                        }
                                    }
                                }
                                if !tgts.is_empty() {
                                    br_succ_targets.extend_from_slice(&tgts);
                                    if is_emit {
                                        let live_flags = csel_ep == nzcv_epoch;
                                        if from_csel && tgts.len() == 2 {
                                            if live_flags {
                                                if i >= 3
                                                    && (insns[i - 3] & 0x7FE0_0800) == 0x1A80_0000
                                                    && (insns[i - 2] & 0xFFE0_0C00) == 0xF860_0800
                                                    && (insns[i - 1] & 0x1F20_0000) == 0x0B00_0000
                                                    && !internal_targets.contains(&(pc - 8))
                                                    && !internal_targets.contains(&(pc - 4))
                                                    && !internal_targets.contains(&pc)
                                                {
                                                    patch_quads.push((
                                                        pc - 12,
                                                        cond_c,
                                                        tgts[0],
                                                        tgts[1],
                                                    ));
                                                } else {
                                                    patch_tramp_csel_br
                                                        .push((pc, cond_c, tgts[0], tgts[1]));
                                                }
                                            } else if let Some(dat) = try_dual_arm(
                                                def_info[rn],
                                                csel_ep,
                                                cond_c,
                                                tgts[0],
                                                tgts[1],
                                            ) {
                                                patch_dual_arm_tramp.push(dat);
                                            }
                                        } else if tgts.len() == 1 {
                                            if !from_csel
                                                && i >= 2
                                                && ((insns[i - 2] & 0xFFE0_0C00) == 0xF860_0800
                                                    || (insns[i - 2] & 0xFFC0_0000) == 0xF940_0000)
                                                && (insns[i - 1] & 0x1F20_0000) == 0x0B00_0000
                                                && !internal_targets.contains(&(pc - 4))
                                                && !internal_targets.contains(&pc)
                                            {
                                                patch_binobf_triples.push((pc - 8, tgts[0]));
                                            } else if encode_b(pc, tgts[0]).is_some() {
                                                patch_single_br.push((pc, tgts[0]));
                                            }
                                        }
                                        resolved.insert(pc, tgts);
                                    }
                                    matched = true;
                                }
                            }
                        }
                        // Case 2: Direct `.data` JPT (`LDR -> BR`)
                        if !matched {
                            if let Some((bva, idx_opt, ioff, sh, snap_csel, snap_val)) =
                                last_ldr[rn]
                            {
                                if !is_text_range(elf, bva) {
                                    let mut offs = Vec::new();
                                    let mut from_csel = false;
                                    let mut cond_c = 0u32;
                                    let mut csel_ep = 0u64;
                                    if idx_opt.is_none() {
                                        offs.push(ioff);
                                    } else if let Some((v1, v2, c4, ep)) = snap_csel {
                                        from_csel = true;
                                        cond_c = c4;
                                        csel_ep = ep;
                                        if let Some(a) = v1 {
                                            offs.push(a);
                                        }
                                        if let Some(b) = v2 {
                                            offs.push(b);
                                        }
                                    } else if let Some(iv) = snap_val {
                                        offs.push(iv);
                                    }
                                    let mut tgts: Vec<u64> = Vec::new();
                                    for ov in offs {
                                        let slot = bva.wrapping_add(ov << sh);
                                        if elf.va_to_offset(slot).is_some()
                                            || elf.rela_relative.contains_key(&slot)
                                        {
                                            let cand = elf.read_ptr_resolved(slot);
                                            if (cand & 3) == 0
                                                && is_text_range(elf, cand)
                                                && !tgts.contains(&cand)
                                            {
                                                tgts.push(cand);
                                            }
                                        }
                                    }
                                    if !tgts.is_empty() {
                                        br_succ_targets.extend_from_slice(&tgts);
                                        if is_emit {
                                            let live_flags = csel_ep == nzcv_epoch;
                                            if from_csel && tgts.len() == 2 {
                                                if live_flags {
                                                    if i >= 2
                                                        && (insns[i - 2] & 0x7FE0_0800)
                                                            == 0x1A80_0000
                                                        && (insns[i - 1] & 0xFFE0_0C00)
                                                            == 0xF860_0800
                                                        && !internal_targets.contains(&(pc - 4))
                                                        && !internal_targets.contains(&pc)
                                                    {
                                                        patch_triples_jpt.push((
                                                            pc - 8,
                                                            cond_c,
                                                            tgts[0],
                                                            tgts[1],
                                                        ));
                                                    } else if i >= 1
                                                        && (8..=17).contains(&rn)
                                                        && (insns[i - 1] & 0xFFE0_0C00)
                                                            == 0xF860_0800
                                                        && ((insns[i - 1] & 0x1F) as usize) == rn
                                                        && !internal_targets.contains(&pc)
                                                    {
                                                        patch_csel_br_pairs.push((
                                                            pc - 4,
                                                            cond_c,
                                                            tgts[0],
                                                            tgts[1],
                                                        ));
                                                    } else {
                                                        patch_tramp_csel_br
                                                            .push((pc, cond_c, tgts[0], tgts[1]));
                                                    }
                                                } else if let Some(dat) = try_dual_arm(
                                                    def_info[rn],
                                                    csel_ep,
                                                    cond_c,
                                                    tgts[0],
                                                    tgts[1],
                                                ) {
                                                    patch_dual_arm_tramp.push(dat);
                                                }
                                            } else if tgts.len() == 1 {
                                                if !from_csel
                                                    && i >= 1
                                                    && ((insns[i - 1] & 0xFFE0_0C00) == 0xF860_0800
                                                        || (insns[i - 1] & 0xFFC0_0000)
                                                            == 0xF940_0000)
                                                    && !internal_targets.contains(&pc)
                                                {
                                                    patch_jpt_pairs.push((pc - 4, tgts[0]));
                                                } else if encode_b(pc, tgts[0]).is_some() {
                                                    patch_single_br.push((pc, tgts[0]));
                                                }
                                            }
                                            resolved.insert(pc, tgts);
                                        }
                                        matched = true;
                                    }
                                }
                            }
                        }
                        // Case 2B: Themis `.data + const64` single-target or `CSEL / Dual-CSEL -> BR` two-target indirect branches
                        if !matched {
                            if let Some(cand) = regs[rn].or(mem_vals[rn]) {
                                if (cand & 3) == 0 && is_text_range(elf, cand) {
                                    br_succ_targets.push(cand);
                                    if is_emit {
                                        if encode_b(pc, cand).is_some() {
                                            patch_single_br.push((pc, cand));
                                        }
                                        resolved.insert(pc, vec![cand]);
                                    }
                                    matched = true;
                                }
                            }
                        }
                        if !matched {
                            if let Some((v1_opt, v2_opt, cond_c, csel_ep)) =
                                mem_csel[rn].or(csel_vals[rn])
                            {
                                let t1_ok =
                                    v1_opt.filter(|&c| (c & 3) == 0 && is_text_range(elf, c));
                                let t2_ok =
                                    v2_opt.filter(|&c| (c & 3) == 0 && is_text_range(elf, c));
                                let mut tgts = Vec::new();
                                if let Some(t1) = t1_ok {
                                    tgts.push(t1);
                                }
                                if let Some(t2) = t2_ok {
                                    if !tgts.contains(&t2) {
                                        tgts.push(t2);
                                    }
                                }
                                if !tgts.is_empty() {
                                    br_succ_targets.extend_from_slice(&tgts);
                                    if is_emit {
                                        if tgts.len() == 1 && t1_ok.is_some() && t2_ok.is_some() {
                                            if encode_b(pc, tgts[0]).is_some() {
                                                patch_single_br.push((pc, tgts[0]));
                                            }
                                        } else if let (Some(t1), Some(t2)) = (t1_ok, t2_ok) {
                                            if csel_ep == nzcv_epoch {
                                                let mut patched_inline = false;
                                                if i >= 1 && !internal_targets.contains(&pc) {
                                                    let w_prev = insns[i - 1];
                                                    let prev_is_csel_rn = (w_prev & 0x7FE0_0800)
                                                        == 0x1A80_0000
                                                        && ((w_prev & 0x1F) as usize) == rn;
                                                    let prev_is_dead_arith_rn = (8..=17)
                                                        .contains(&rn)
                                                        && ((w_prev & 0x1F20_0000) == 0x0B00_0000
                                                            || (w_prev & 0x1F20_0000)
                                                                == 0x0B20_0000)
                                                        && ((w_prev >> 29) & 1) == 0
                                                        && ((w_prev & 0x1F) as usize) == rn;
                                                    if prev_is_csel_rn || prev_is_dead_arith_rn {
                                                        patch_csel_br_pairs.push((
                                                            pc - 4,
                                                            cond_c,
                                                            t1,
                                                            t2,
                                                        ));
                                                        patched_inline = true;
                                                    } else if i >= 2
                                                        && (8..=17).contains(&rn)
                                                        && !internal_targets.contains(&(pc - 4))
                                                        && is_safe_hoistable_insn(w_prev, rn)
                                                    {
                                                        let w_prev2 = insns[i - 2];
                                                        let prev2_is_arith_or_csel_rn = ((w_prev2
                                                            & 0x1F)
                                                            as usize)
                                                            == rn
                                                            && (((w_prev2 & 0x7FE0_0800)
                                                                == 0x1A80_0000)
                                                                || (((w_prev2 & 0x1F20_0000)
                                                                    == 0x0B00_0000
                                                                    || (w_prev2 & 0x1F20_0000)
                                                                        == 0x0B20_0000)
                                                                    && ((w_prev2 >> 29) & 1) == 0));
                                                        if prev2_is_arith_or_csel_rn {
                                                            patch_hoist_csel_br.push((
                                                                pc - 8,
                                                                w_prev,
                                                                cond_c,
                                                                t1,
                                                                t2,
                                                            ));
                                                            patched_inline = true;
                                                        }
                                                    }
                                                }
                                                if !patched_inline {
                                                    patch_tramp_csel_br.push((pc, cond_c, t1, t2));
                                                }
                                            } else if let Some(dat) =
                                                try_dual_arm(def_info[rn], csel_ep, cond_c, t1, t2)
                                            {
                                                patch_dual_arm_tramp.push(dat);
                                            }
                                        }
                                        resolved.insert(pc, tgts);
                                    }
                                    matched = true;
                                }
                            }
                        }
                        // Case 3: Multi-way compiler `switch` jump tables
                        if !matched {
                            if let Some(sw) =
                                try_solve_compiler_switch(elf, f.start, f.end, &insns, i, rn)
                            {
                                let mut uniq = Vec::new();
                                for &t in &sw.targets {
                                    if !uniq.contains(&t) {
                                        uniq.push(t);
                                    }
                                }
                                br_succ_targets.extend_from_slice(&uniq);
                                if is_emit {
                                    resolved.insert(pc, uniq);
                                    switch_tables.push(sw);
                                }
                            }
                        }
                    } else if (insn & 0xFC00_0000) == 0x9400_0000 || is_blr(insn) {
                        if is_emit && is_blr(insn) {
                            if let Some(cand) = regs[rn].or(mem_vals[rn]) {
                                if (cand & 3) == 0 && is_text_range(elf, cand) {
                                    resolved_blr.insert(pc, cand);
                                    patch_blr_calls.push((pc, cand));
                                }
                            }
                        }
                        for r in 0..19 {
                            regs[r] = None;
                            mem_vals[r] = None;
                            adrp_pages[r] = None;
                            data_bases[r] = None;
                            csel_vals[r] = None;
                            mem_csel[r] = None;
                            def_info[r] = None;
                            bool_01[r] = false;
                            mem_bool_pair[r] = None;
                            last_ldr[r] = None;
                            last_arith[r] = None;
                        }
                    } else {
                        let is_ldst_wb = ((insn & 0x3B20_0C00) == 0x3800_0400
                            || (insn & 0x3B20_0C00) == 0x3800_0C00)
                            || ((insn & 0x3A00_0000) == 0x2800_0000
                                && ((insn >> 23) & 3) != 2
                                && ((insn >> 23) & 3) != 0);
                        if is_ldst_wb && rn < 31 && rn != 29 {
                            regs[rn] = None;
                            mem_vals[rn] = None;
                            adrp_pages[rn] = None;
                            data_bases[rn] = None;
                            csel_vals[rn] = None;
                            mem_csel[rn] = None;
                            def_info[rn] = None;
                            bool_01[rn] = false;
                            mem_bool_pair[rn] = None;
                            last_ldr[rn] = None;
                            last_arith[rn] = None;
                        }
                        let is_int_ldp = (insn & 0x3E40_0000) == 0x2840_0000;
                        if is_int_ldp {
                            let rt2 = ((insn >> 10) & 0x1F) as usize;
                            if rt2 < 31 && rt2 != 29 && rt2 != 30 {
                                regs[rt2] = None;
                                mem_vals[rt2] = None;
                                adrp_pages[rt2] = None;
                                data_bases[rt2] = None;
                                csel_vals[rt2] = None;
                                mem_csel[rt2] = None;
                                def_info[rt2] = None;
                                bool_01[rt2] = false;
                                mem_bool_pair[rt2] = None;
                                last_ldr[rt2] = None;
                                last_arith[rt2] = None;
                            }
                        }
                        if rd < 31 && rd != 29 && rd != 30 {
                            let is_uncond_b = (insn & 0xFC00_0000) == 0x1400_0000;
                            let is_ret_or_br = (insn & 0xFE1F_FC1F) == 0xD61F_0000;
                            let is_sys_non_mrs = (insn & 0xFFC0_0000) == 0xD500_0000
                                && (insn & 0xFFF0_0000) != 0xD530_0000;
                            let is_store_single = ((insn & 0x3B00_0000) == 0x3900_0000
                                || (insn & 0x3B00_0000) == 0x3800_0000)
                                && ((insn >> 22) & 3) == 0;
                            let is_stp = (insn & 0x3A40_0000) == 0x2800_0000;
                            let is_simd_ldst = ((insn >> 26) & 1) == 1
                                && ((insn & 0x3A00_0000) == 0x3800_0000
                                    || (insn & 0x3A00_0000) == 0x2800_0000
                                    || (insn & 0x9F00_0000) == 0x1C00_0000
                                    || (insn & 0xBF00_0000) == 0x0C00_0000);
                            let is_cmp_branch = (insn & 0x7C00_0000) == 0x3400_0000
                                || (insn & 0xFF00_0010) == 0x5400_0000
                                || (insn & 0x7E00_0000) == 0x3600_0000
                                || (insn & 0x3F80_001F) == 0x3100_001F
                                || (insn & 0x3F20_001F) == 0x2B00_001F;
                            if !is_uncond_b
                                && !is_ret_or_br
                                && !is_sys_non_mrs
                                && !is_store_single
                                && !is_stp
                                && !is_simd_ldst
                                && !is_cmp_branch
                            {
                                regs[rd] = None;
                                mem_vals[rd] = None;
                                adrp_pages[rd] = None;
                                data_bases[rd] = None;
                                csel_vals[rd] = None;
                                mem_csel[rd] = None;
                                def_info[rd] = None;
                                bool_01[rd] = false;
                                mem_bool_pair[rd] = None;
                                last_ldr[rd] = None;
                                last_arith[rd] = None;
                            }
                        }
                    }
                }

                if is_emit {
                    continue;
                }

                // Propagate block exit constants to all CFG successors (direct + fallthrough + resolved BR!)
                let out_st = BlockEntryConsts {
                    reached: true,
                    regs,
                    adrp_pages,
                    data_bases,
                    stack_consts,
                    stack_data_bases,
                    stack_mem_vals: mem_stack,
                };
                let last_idx = b_end - 1;
                let last_w = insns[last_idx];
                let last_pc = f.start + (last_idx as u64) * 4;
                let mut succ_indices: Vec<usize> = Vec::new();

                if !is_unconditional_stop(last_w) && b_end < n {
                    succ_indices.push(b_end);
                }
                if (last_w & 0xFC00_0000) != 0x9400_0000 {
                    if let Some(t) = decode_direct_branch_target(last_pc, last_w) {
                        if t >= f.start && t < f.end && ((t - f.start) & 3) == 0 {
                            succ_indices.push(((t - f.start) / 4) as usize);
                        }
                    }
                }
                for t in br_succ_targets {
                    if t >= f.start && t < f.end && ((t - f.start) & 3) == 0 {
                        internal_targets.insert(t);
                        let tidx = ((t - f.start) / 4) as usize;
                        if !leader_set.contains(&tidx) {
                            new_leaders.push(tidx);
                        }
                        succ_indices.push(tidx);
                    }
                }
                for sidx in succ_indices {
                    if seeded_orphans && primary_reached.contains(&sidx) {
                        // Never allow synthetically seeded dead/orphan padding blocks to clobber
                        // already-converged primary entry-reachable basic blocks!
                        continue;
                    }
                    let ent = in_map
                        .entry(sidx)
                        .or_insert_with(BlockEntryConsts::unreached);
                    if ent.meet_with(&out_st) {
                        any_changed = true;
                    }
                }
            }

            if is_emit {
                break;
            }
            if !new_leaders.is_empty() {
                for nl in new_leaders {
                    leader_set.insert(nl);
                }
                any_changed = true;
            }
            if !any_changed {
                if !seeded_orphans {
                    seeded_orphans = true;
                    for (&bidx, st) in &in_map {
                        if st.reached {
                            primary_reached.insert(bidx);
                        }
                    }
                    let mut seeded_any = false;
                    for &l in &leader_set {
                        let ent = in_map.entry(l).or_insert_with(BlockEntryConsts::unreached);
                        if !ent.reached {
                            *ent = BlockEntryConsts::entry();
                            seeded_any = true;
                        }
                    }
                    if seeded_any {
                        continue;
                    }
                }
                final_emit = true;
            }
        }
    }

    IndirectSolveResult {
        funcs_with_br,
        total_br,
        resolved,
        resolved_blr,
        switch_tables,
        patch_quads,
        patch_binobf_triples,
        patch_triples_jpt,
        patch_jpt_pairs,
        patch_csel_br_pairs,
        patch_hoist_csel_br,
        patch_tramp_csel_br,
        patch_dual_arm_tramp,
        patch_single_br,
        patch_blr_calls,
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
        "]\nsw_ok = 0\nfor br_ea, st_ea, tbl_ea, base_ea, ncases, elsz, is_sig, sh, def_ea in SWITCHES:\n    si = ida_nalt.switch_info_t()\n    si.jumps = tbl_ea\n    si.ncases = ncases\n    si.lowcase = 0\n    si.startea = st_ea\n    if def_ea:\n        si.defjump = def_ea\n    flags = getattr(ida_nalt, 'SWI_DEFAULT', 1) if def_ea else 0\n    if base_ea:\n        si.elbase = base_ea\n        flags |= ida_nalt.SWI_ELBASE\n    if is_sig:\n        flags |= ida_nalt.SWI_SIGNED\n    si.flags = flags\n    si.set_jtable_element_size(elsz)\n    si.set_shift(sh)\n    ida_nalt.set_switch_info(br_ea, si)\n    sw_ok += 1\nprint(f'Configured {sw_ok} multi-way switch_info_t descriptors')\n",
    );
    py
}

/// Try to allocate a zero-relocation executable `PT_LOAD` (`PF_R | PF_X`) trampoline segment at
/// page-aligned EOF by repurposing a non-essential `PT_NOTE` (`4`) or `PT_GNU_STACK` (`0x6474e551`)
/// program header slot, rewriting single-slot two-target `BR Xn` instructions into `B tramp_va`.
fn apply_trampoline_patches(
    elf: &Elf64,
    tramps: &[(u64, u32, u64, u64)],
    dual_tramps: &[DualArmTramp],
    buf: &mut Vec<u8>,
) -> usize {
    if (tramps.is_empty() && dual_tramps.is_empty()) || buf.len() < 64 {
        return 0;
    }
    let e_phoff = u64::from_le_bytes(buf[32..40].try_into().unwrap_or([0; 8])) as usize;
    let e_phentsize = u16::from_le_bytes([buf[54], buf[55]]) as usize;
    let e_phnum = u16::from_le_bytes([buf[56], buf[57]]) as usize;
    if e_phentsize < 56 || e_phnum == 0 || e_phoff + e_phnum * e_phentsize > buf.len() {
        return 0;
    }

    let mut max_va_end: u64 = 0;
    let mut note_idx: Option<usize> = None;
    let mut stack_idx: Option<usize> = None;
    for idx in 0..e_phnum {
        let o = e_phoff + idx * e_phentsize;
        let p_type = r_u32(buf, o);
        let p_vaddr = u64::from_le_bytes(buf[o + 16..o + 24].try_into().unwrap_or([0; 8]));
        let p_memsz = u64::from_le_bytes(buf[o + 40..o + 48].try_into().unwrap_or([0; 8]));
        if p_type == 1 {
            max_va_end = max_va_end.max(p_vaddr.saturating_add(p_memsz));
        } else if p_type == 4 && note_idx.is_none() {
            note_idx = Some(idx);
        } else if p_type == 0x6474_e551 && stack_idx.is_none() {
            stack_idx = Some(idx);
        }
    }

    let tramp_foff = (buf.len() + 0x3FFF) & !0x3FFF;
    let tramp_base_va = (max_va_end + 0x3FFF) & !0x3FFF;
    let mut tramp_code: Vec<u8> = Vec::with_capacity((tramps.len() + dual_tramps.len()) * 20);
    let mut pending_br_rewrites: Vec<(usize, u32, usize)> =
        Vec::with_capacity(tramps.len() + dual_tramps.len());

    for &(br_va, cond, tt, tf) in tramps {
        let Some(br_off) = elf.va_to_offset(br_va) else {
            continue;
        };
        if br_off + 4 > buf.len() {
            continue;
        }
        let tva = tramp_base_va + (tramp_code.len() as u64);
        let Some(b_to_tramp) = encode_b(br_va, tva) else {
            continue;
        };
        if let (Some(bcond), Some(buncond)) = (encode_b_cond(tva, tt, cond), encode_b(tva + 4, tf))
        {
            tramp_code.extend_from_slice(&bcond.to_le_bytes());
            tramp_code.extend_from_slice(&buncond.to_le_bytes());
            pending_br_rewrites.push((br_off, b_to_tramp, 0));
        } else if let (Some(bcond_near), Some(b_tf), Some(b_tt)) = (
            encode_b_cond(tva, tva + 8, cond),
            encode_b(tva + 4, tf),
            encode_b(tva + 8, tt),
        ) {
            tramp_code.extend_from_slice(&bcond_near.to_le_bytes());
            tramp_code.extend_from_slice(&b_tf.to_le_bytes());
            tramp_code.extend_from_slice(&b_tt.to_le_bytes());
            pending_br_rewrites.push((br_off, b_to_tramp, 0));
        }
    }

    for dt in dual_tramps {
        let Some(p_off) = elf.va_to_offset(dt.patch_va) else {
            continue;
        };
        if p_off + (dt.clear_after + 1) * 4 > buf.len() {
            continue;
        }
        let tva = tramp_base_va + (tramp_code.len() as u64);
        let Some(b_to_tramp) = encode_b(dt.patch_va, tva) else {
            continue;
        };
        let side_bytes = (dt.side_insns.len() * 4) as u64;
        let b_false_va = tva + 4 + side_bytes;
        let arm_true_va = b_false_va + 4;
        let b_true_va = arm_true_va + side_bytes;
        if let (Some(bcond), Some(b_tf), Some(b_tt)) = (
            encode_b_cond(tva, arm_true_va, dt.cond),
            encode_b(b_false_va, dt.t_false),
            encode_b(b_true_va, dt.t_true),
        ) {
            tramp_code.extend_from_slice(&bcond.to_le_bytes());
            for &sw in &dt.side_insns {
                tramp_code.extend_from_slice(&sw.to_le_bytes());
            }
            tramp_code.extend_from_slice(&b_tf.to_le_bytes());
            for &sw in &dt.side_insns {
                tramp_code.extend_from_slice(&sw.to_le_bytes());
            }
            tramp_code.extend_from_slice(&b_tt.to_le_bytes());
            pending_br_rewrites.push((p_off, b_to_tramp, dt.clear_after));
        }
    }

    if pending_br_rewrites.is_empty() || tramp_code.is_empty() {
        return 0;
    }

    buf.resize(tramp_foff, 0);
    let mut tramp_sz = tramp_code.len() as u64;
    buf.extend_from_slice(&tramp_code);

    for &(p_off, b_w, clear_n) in &pending_br_rewrites {
        buf[p_off..p_off + 4].copy_from_slice(&b_w.to_le_bytes());
        for k in 1..=clear_n {
            let no = p_off + k * 4;
            buf[no..no + 4].copy_from_slice(&NOP.to_le_bytes());
        }
    }

    let ph_o = if let Some(slot_idx) = note_idx.or(stack_idx) {
        e_phoff + slot_idx * e_phentsize
    } else {
        // Relocate Phdr table into the end of our new PT_LOAD segment and append 1 new Phdr slot!
        let aligned_rel = (buf.len() + 7) & !7;
        buf.resize(aligned_rel, 0);
        let new_phoff = buf.len();
        let new_ph_va = tramp_base_va + ((new_phoff - tramp_foff) as u64);
        let old_tbl = buf[e_phoff..e_phoff + e_phnum * e_phentsize].to_vec();
        buf.extend_from_slice(&old_tbl);
        let appended_off = buf.len();
        buf.resize(appended_off + e_phentsize, 0);
        tramp_sz = (buf.len() - tramp_foff) as u64;
        // Update PT_PHDR (p_type == 6) if present so dynamic linker stays consistent
        for idx in 0..e_phnum {
            let po = new_phoff + idx * e_phentsize;
            if r_u32(buf, po) == 6 {
                let total_ph_sz = ((e_phnum + 1) * e_phentsize) as u64;
                buf[po + 8..po + 16].copy_from_slice(&(new_phoff as u64).to_le_bytes());
                buf[po + 16..po + 24].copy_from_slice(&new_ph_va.to_le_bytes());
                buf[po + 24..po + 32].copy_from_slice(&new_ph_va.to_le_bytes());
                buf[po + 32..po + 40].copy_from_slice(&total_ph_sz.to_le_bytes());
                buf[po + 40..po + 48].copy_from_slice(&total_ph_sz.to_le_bytes());
            }
        }
        buf[32..40].copy_from_slice(&(new_phoff as u64).to_le_bytes());
        buf[56..58].copy_from_slice(&((e_phnum + 1) as u16).to_le_bytes());
        appended_off
    };

    buf[ph_o..ph_o + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph_o + 4..ph_o + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[ph_o + 8..ph_o + 16].copy_from_slice(&(tramp_foff as u64).to_le_bytes());
    buf[ph_o + 16..ph_o + 24].copy_from_slice(&tramp_base_va.to_le_bytes());
    buf[ph_o + 24..ph_o + 32].copy_from_slice(&tramp_base_va.to_le_bytes());
    buf[ph_o + 32..ph_o + 40].copy_from_slice(&tramp_sz.to_le_bytes());
    buf[ph_o + 40..ph_o + 48].copy_from_slice(&tramp_sz.to_le_bytes());
    buf[ph_o + 48..ph_o + 56].copy_from_slice(&0x4000u64.to_le_bytes());

    pending_br_rewrites.len()
}

pub fn apply_indirect_patches(elf: &Elf64, res: &IndirectSolveResult, buf: &mut Vec<u8>) -> usize {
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
    for &(va, cond, tt, tf) in &res.patch_csel_br_pairs {
        if let (Some(bcond), Some(buncond)) = (encode_b_cond(va, tt, cond), encode_b(va + 4, tf)) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 8 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&bcond.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&buncond.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, side_w, cond, tt, tf) in &res.patch_hoist_csel_br {
        if let (Some(bcond), Some(buncond)) =
            (encode_b_cond(va + 4, tt, cond), encode_b(va + 8, tf))
        {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 12 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&side_w.to_le_bytes());
                    buf[o + 4..o + 8].copy_from_slice(&bcond.to_le_bytes());
                    buf[o + 8..o + 12].copy_from_slice(&buncond.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, tgt) in &res.patch_single_br {
        if let Some(buncond) = encode_b(va, tgt) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 4 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&buncond.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    for &(va, tgt) in &res.patch_blr_calls {
        if let Some(bl_insn) = encode_bl(va, tgt) {
            if let Some(o) = elf.va_to_offset(va) {
                if o + 4 <= buf.len() {
                    buf[o..o + 4].copy_from_slice(&bl_insn.to_le_bytes());
                    p_cnt += 1;
                }
            }
        }
    }
    p_cnt += apply_trampoline_patches(
        elf,
        &res.patch_tramp_csel_br,
        &res.patch_dual_arm_tramp,
        buf,
    );
    p_cnt
}

/// Pure-Rust static constant propagation solver & patcher for BINOBF and direct `.data` JPT jump tables.
pub fn run_binobf_recover(
    elf: &Elf64,
    elf_name: &str,
    out_md: Option<&str>,
    out_ida: Option<&str>,
    patch_out: Option<&str>,
) -> Result<(), String> {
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
        crate::cli::atomic_write_bytes(std::path::Path::new(pp), &buf)?;
        println!("Patched {} indirect branch sequences -> {}", p_cnt, pp);
    }

    if let Some(p) = out_md {
        let mut md = String::new();
        md.push_str(&format!(
            "# `{}` BINOBF / JPT 全量静态分支还原清单\n\n",
            elf_name
        ));
        md.push_str(&format!(
            "- 含 `BR` 的 FDE 函数：**{}**\n",
            res.funcs_with_br
        ));
        md.push_str(&format!("- 总 `BR` 站点：**{}**\n", res.total_br));
        md.push_str(&format!(
            "- 成功还原 `BR` 站点：**{}**（**{:.2}%**）\n",
            res.resolved.len(),
            pct
        ));
        md.push_str(&format!(
            "- 恢复 `BR -> Target` 总边数：**{}**\n",
            total_edges
        ));
        md.push_str(&format!(
            "- 恢复多路 `switch` 跳表数：**{}**\n",
            res.switch_tables.len()
        ));
        md.push_str(&format!(
            "- 折叠 MBA `BLR` 直接调用站点：**{}**\n",
            res.resolved_blr.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 BINOBF 四元组：**{}**\n",
            res.patch_quads.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 BINOBF 无条件三元组：**{}**\n",
            res.patch_binobf_triples.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 JPT 三元组：**{}**\n",
            res.patch_triples_jpt.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 JPT 无条件二元组：**{}**\n",
            res.patch_jpt_pairs.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 Themis `CSEL+BR` 双路对：**{}**\n",
            res.patch_csel_br_pairs.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁 Themis 指令提升三元组：**{}**\n",
            res.patch_hoist_csel_br.len()
        ));
        md.push_str(&format!(
            "- 可 EOF 零重定位跳板段补丁双目标 `BR`：**{}**\n",
            res.patch_tramp_csel_br.len()
        ));
        md.push_str(&format!(
            "- 可 EOF 双臂副作用复制跳板补丁 `BR`：**{}**\n",
            res.patch_dual_arm_tramp.len()
        ));
        md.push_str(&format!(
            "- 可原位补丁单指令 `BR -> B`：**{}**\n\n",
            res.patch_single_br.len()
        ));
        md.push_str("| `BR` VA | 目标列表 |\n|---|---|\n");
        for (br, tgts) in res.resolved.iter().take(500) {
            let s = tgts
                .iter()
                .map(|t| format!("`0x{:08x}`", t))
                .collect::<Vec<_>>()
                .join(", ");
            md.push_str(&format!("| `0x{:08x}` | {} |\n", br, s));
        }
        crate::cli::write_out_checked(
            Some(p),
            &md,
            &format!(
                "BINOBF/JPT recover: {}/{} BR sites ({:.2}%), {} edges, quads={}, btriples={}, jtriples={}, jpairs={} -> {}",
                res.resolved.len(), res.total_br, pct, total_edges,
                res.patch_quads.len(), res.patch_binobf_triples.len(), res.patch_triples_jpt.len(), res.patch_jpt_pairs.len(), p
            ),
        )?;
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
            let s = tgts
                .iter()
                .map(|t| format!("0x{:08x}", t))
                .collect::<Vec<_>>()
                .join(", ");
            py.push_str(&format!("    0x{:08x}: [{}],\n", br, s));
        }
        py.push_str("}\nn = 0\nfor br, tgts in EDGES.items():\n    idc.set_cmt(br, 'IND_BR -> ' + ', '.join(f'0x{t:08x}' for t in tgts), 0)\n    for t in tgts:\n        ida_xref.add_cref(br, t, ida_xref.fl_JN | ida_xref.XREF_USER)\n        n += 1\nprint(f'Applied {n} xrefs across {len(EDGES)} BR sites')\n");
        py.push_str(&emit_ida_switch_info_py(&res.switch_tables));
        crate::cli::write_out_checked(
            Some(ip),
            &py,
            &format!(
                "Wrote IDA apply script ({} sites, {} switches) -> {}",
                res.resolved.len(),
                res.switch_tables.len(),
                ip
            ),
        )?;
    }
    Ok(())
}

/// Precisely classify indirect-branch usage to distinguish standard Clang/LLVM `PIC_SWITCH` tables
/// (e.g. `libc++_shared.so`) from genuine `BINOBF_ARITH` (`CSEL+LDR+ADD/SUB+BR`) and `.data` `DATA_JPT`
/// pointer-table obfuscation (e.g. `libtersafe.so`, `libthemis.so`).
pub fn classify_indirect_obfuscation(
    scan: &BinobfScanResult,
    solved: &IndirectSolveResult,
) -> (&'static str, bool) {
    let obf_patchables = solved.patch_quads.len()
        + solved.patch_binobf_triples.len()
        + solved.patch_triples_jpt.len()
        + solved.patch_jpt_pairs.len()
        + solved.patch_csel_br_pairs.len()
        + solved.patch_hoist_csel_br.len()
        + solved.patch_tramp_csel_br.len()
        + solved.patch_dual_arm_tramp.len()
        + solved.patch_single_br.len();

    if scan.full_chain_br >= 8 && obf_patchables >= 20 {
        ("BINOBF+JPT", true)
    } else if scan.full_chain_br >= 5
        || (scan.full_chain_br >= 2 && scan.arith_br >= 20 && obf_patchables >= 5)
    {
        ("BINOBF_ARITH", true)
    } else if obf_patchables >= 15
        || (obf_patchables >= 5 && solved.total_br > 0 && obf_patchables * 2 >= solved.total_br)
    {
        ("DATA_JPT", true)
    } else if !solved.switch_tables.is_empty() || scan.total_br >= 10 {
        ("PIC_SWITCH", false)
    } else {
        ("NONE", false)
    }
}

/// Emit a dependency-free Ghidra Python script applying recovered `BR` / `BLR` xrefs and EOL comments.
pub fn emit_ghidra_indirect_py(
    elf_name: &str,
    resolved: &BTreeMap<u64, Vec<u64>>,
    resolved_blr: &BTreeMap<u64, u64>,
) -> String {
    let mut py = format!(
        "# Auto-generated by tersafe-re v{} for Ghidra: indirect BR/BLR xrefs for {}\nfrom ghidra.program.model.symbol import RefType, SourceType\nfrom ghidra.program.model.listing import CodeUnit\n\nbase = currentProgram.getImageBase().getOffset()\nrm = currentProgram.getReferenceManager()\nlisting = currentProgram.getListing()\n\nBR_EDGES = {{\n",
        env!("CARGO_PKG_VERSION"),
        elf_name.replace('\n', " ")
    );
    for (br, tgts) in resolved {
        let s = tgts
            .iter()
            .map(|t| format!("0x{:08x}", t))
            .collect::<Vec<_>>()
            .join(", ");
        py.push_str(&format!("    0x{:08x}: [{}],\n", br, s));
    }
    py.push_str("}\nBLR_EDGES = {\n");
    for (blr, tgt) in resolved_blr {
        py.push_str(&format!("    0x{:08x}: 0x{:08x},\n", blr, tgt));
    }
    py.push_str(
        "}\nfor br_rva, tgts in BR_EDGES.items():\n    from_addr = toAddr(base + br_rva)\n    cu = listing.getCodeUnitAt(from_addr)\n    if cu is not None:\n        cu.setComment(CodeUnit.EOL_COMMENT, 'IND_BR -> ' + ', '.join('0x%08x' % t for t in tgts))\n    for t_rva in tgts:\n        rm.addMemoryReference(from_addr, toAddr(base + t_rva), RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0)\nfor blr_rva, t_rva in BLR_EDGES.items():\n    from_addr = toAddr(base + blr_rva)\n    rm.addMemoryReference(from_addr, toAddr(base + t_rva), RefType.COMPUTED_CALL, SourceType.USER_DEFINED, 0)\nprint('Applied %d BR sites and %d BLR sites in Ghidra' % (len(BR_EDGES), len(BLR_EDGES)))\n",
    );
    py
}

pub fn render_binobf_json(
    elf_name: &str,
    scan: &BinobfScanResult,
    res: &IndirectSolveResult,
) -> String {
    let (kind, is_obf) = classify_indirect_obfuscation(scan, res);
    let mut j = String::from("{\n");
    j.push_str(&format!(
        "  \"file\": \"{}\",\n",
        elf_name.replace('\\', "\\\\").replace('"', "\\\"")
    ));
    j.push_str(&format!("  \"obfuscation_kind\": \"{}\",\n", kind));
    j.push_str(&format!("  \"is_binobf\": {},\n", is_obf));
    j.push_str(&format!("  \"funcs_with_br\": {},\n", res.funcs_with_br));
    j.push_str(&format!("  \"total_br\": {},\n", res.total_br));
    j.push_str(&format!("  \"resolved_br\": {},\n", res.resolved.len()));
    j.push_str(&format!(
        "  \"resolved_blr\": {},\n",
        res.resolved_blr.len()
    ));
    j.push_str(&format!(
        "  \"switch_tables\": {},\n",
        res.switch_tables.len()
    ));
    j.push_str("  \"edges\": {\n");
    for (idx, (br, tgts)) in res.resolved.iter().enumerate() {
        let comma = if idx + 1 < res.resolved.len() {
            ","
        } else {
            ""
        };
        let ts = tgts
            .iter()
            .map(|t| format!("\"0x{:08x}\"", t))
            .collect::<Vec<_>>()
            .join(", ");
        j.push_str(&format!("    \"0x{:08x}\": [{}]{}\n", br, ts, comma));
    }
    j.push_str("  }\n}\n");
    j
}

pub fn run_binobf_recover_ext(
    elf: &Elf64,
    elf_name: &str,
    out_md: Option<&str>,
    out_ida: Option<&str>,
    out_ghidra: Option<&str>,
    out_json: Option<&str>,
    patch_out: Option<&str>,
) -> Result<(), String> {
    run_binobf_recover(elf, elf_name, out_md, out_ida, patch_out)?;
    if out_ghidra.is_some() || out_json.is_some() {
        let scan = scan_binobf(elf);
        let res = solve_binobf_and_jpt(elf);
        if let Some(gp) = out_ghidra {
            let gpy = emit_ghidra_indirect_py(elf_name, &res.resolved, &res.resolved_blr);
            crate::cli::write_out_checked(
                Some(gp),
                &gpy,
                &format!(
                    "Wrote Ghidra apply script ({} sites) -> {}",
                    res.resolved.len(),
                    gp
                ),
            )?;
        }
        if let Some(jp) = out_json {
            let jtxt = render_binobf_json(elf_name, &scan, &res);
            crate::cli::write_out_checked(
                Some(jp),
                &jtxt,
                &format!("Wrote BINOBF/JPT JSON report -> {}", jp),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_block_stack_spill_sccp_resolves_indirect_br() {
        // Function @ 0x1000:
        //   0x1000: ADR  x8, 0x101c       (0x1000_00E8) -> target = 0x101c
        //   0x1004: STR  x8, [sp, #16]    (0xF900_0BE8) -> spill target onto stack slot sp+16
        //   0x1008: B    0x1010           (0x1400_0002) -> cross basic block!
        //   0x100c: NOP                   (0xD503_201F)
        //   0x1010: LDR  x9, [sp, #16]    (0xF940_0BE9) -> reload from stack slot sp+16 in BB2
        //   0x1014: BR   x9               (0xD61F_0120) -> must resolve to 0x101c!
        //   0x1018: NOP                   (0xD503_201F)
        //   0x101c: MOV  w0, #1           (0x5280_0020)
        //   0x1020: RET                   (0xD65F_03C0)
        let mut raw = Vec::new();
        for w in [
            0x1000_00E8u32,
            0xF900_0BE8,
            0x1400_0002,
            0xD503_201F,
            0xF940_0BE9,
            0xD61F_0120,
            0xD503_201F,
            0x5280_0020,
            0xD65F_03C0,
        ] {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::from_raw_arm64(raw, 0x1000).unwrap();
        let solved = solve_binobf_and_jpt(&elf);
        assert_eq!(solved.total_br, 1);
        assert_eq!(solved.resolved.get(&0x1014), Some(&vec![0x101c]));
    }

    #[test]
    fn test_obfuscation_classifier_separates_pic_switch_from_data_jpt() {
        let std_scan = BinobfScanResult {
            total_br: 172,
            arith_br: 48,
            full_chain_br: 0,
            sites_by_func: BTreeMap::new(),
            syscalls: Vec::new(),
            syscall_counts: BTreeMap::new(),
        };
        let mut std_solved = IndirectSolveResult {
            funcs_with_br: 30,
            total_br: 172,
            resolved: BTreeMap::new(),
            resolved_blr: BTreeMap::new(),
            switch_tables: Vec::new(),
            patch_quads: Vec::new(),
            patch_binobf_triples: Vec::new(),
            patch_triples_jpt: Vec::new(),
            patch_jpt_pairs: Vec::new(),
            patch_csel_br_pairs: Vec::new(),
            patch_hoist_csel_br: Vec::new(),
            patch_tramp_csel_br: Vec::new(),
            patch_dual_arm_tramp: Vec::new(),
            patch_single_br: vec![(0x1000, 0x1008), (0x2000, 0x2008)],
            patch_blr_calls: Vec::new(),
        };
        // libc++_shared.so profile: 48 arith_br from PIC switches, only 2 single patches, 0 full_chain
        assert_eq!(
            classify_indirect_obfuscation(&std_scan, &std_solved),
            ("PIC_SWITCH", false)
        );

        // libtersafe.so / libthemis.so profile: hundreds of DATA_JPT patches, 0 arith_br
        let jpt_scan = BinobfScanResult {
            total_br: 2027,
            arith_br: 4,
            full_chain_br: 0,
            sites_by_func: BTreeMap::new(),
            syscalls: Vec::new(),
            syscall_counts: BTreeMap::new(),
        };
        std_solved.total_br = 2027;
        std_solved.patch_jpt_pairs = vec![(0x3000, 0x3020); 1800];
        assert_eq!(
            classify_indirect_obfuscation(&jpt_scan, &std_solved),
            ("DATA_JPT", true)
        );
    }
}
