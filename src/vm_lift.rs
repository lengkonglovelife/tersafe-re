//! Pure-Rust ARM64 VM & Handler semantic IR lifter (decryptor tables, pfn arrays, mUTiVmP switch tables).

use crate::arm64::{decode_b_bl_target, is_b_cond, is_b_uncond, is_bl, is_br, RET};
use crate::elf::{r_i32, r_u32, Elf64};
use crate::tprt_strings::{auto_locate_tprt_pool, extract_handler_steps};
use std::collections::BTreeMap;
use std::path::Path;

pub const DEFAULT_TPRT_TABLE_VA: u64 = 0x0019_B110;
pub const DEFAULT_TPRT_PFN_VA: u64 = 0x001B_7160;
pub const DEFAULT_SECSDK_TABLE_VA: u64 = 0x0004_8B30;

#[derive(Debug, Clone)]
pub struct PfnSlotInfo {
    pub index: usize,
    pub va: u64,
    pub kind: &'static str,
    pub insns: usize,
    pub calls: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VmHandlerIr {
    pub va: u64,
    pub opcodes: Vec<u8>,
    pub class: &'static str,
    pub insns: usize,
    pub alu: Vec<&'static str>,
    pub mem: Vec<&'static str>,
    pub calls: Vec<String>,
}

pub fn lift_tprt_pfn_array(elf: &Elf64, tbl_va: u64) -> Vec<PfnSlotInfo> {
    let slot_count = elf
        .symbols
        .iter()
        .find(|s| s.name == "g_tprt_pfn_array" && s.size >= 8)
        .map(|s| ((s.size / 8) as usize).min(4096))
        .unwrap_or(49);
    let mut out = Vec::with_capacity(slot_count);
    for i in 0..slot_count {
        let fva = elf.read_ptr_resolved(tbl_va + (i as u64) * 8);
        let mut n_ins = 0usize;
        let mut n_ret = 0usize;
        let mut n_b = 0usize;
        let mut n_bl = 0usize;
        let mut n_br = 0usize;
        let mut n_ldr = 0usize;
        let mut n_str = 0usize;
        let mut n_adrp = 0usize;
        let mut calls = Vec::new();

        if let Some(off) = elf.va_to_offset(fva) {
            let max_n = 32usize.min((elf.data.len().saturating_sub(off)) / 4);
            for k in 0..max_n {
                let pc = fva + (k as u64) * 4;
                let w = r_u32(&elf.data, off + k * 4);
                n_ins += 1;
                if w == RET {
                    n_ret += 1;
                    break;
                }
                if is_br(w) {
                    n_br += 1;
                } else if is_bl(w) {
                    n_bl += 1;
                    if let Some((true, tgt)) = decode_b_bl_target(pc, w) {
                        calls.push(format!("0x{:x}", tgt));
                    }
                } else if is_b_uncond(w) {
                    n_b += 1;
                } else if (w & 0x9F00_0000) == 0x9000_0000 {
                    n_adrp += 1;
                } else if is_load(w) {
                    n_ldr += 1;
                } else if is_store(w) {
                    n_str += 1;
                }
            }
        }

        let kind = if n_ins <= 6 && n_ret == 1 {
            if n_ldr > 0 {
                "GETTER_STUB"
            } else if n_str > 0 {
                "SETTER_STUB"
            } else if n_adrp > 0 {
                "CONST_PTR_GETTER"
            } else {
                "TRIVIAL_RET"
            }
        } else if n_b > 0 && n_bl == 0 && n_ret == 0 {
            "TAIL_THUNK"
        } else if n_br > 0 {
            "BINOBF_DISPATCH"
        } else if n_bl >= 2 {
            "HELPER_CALLER"
        } else {
            "INTERNAL_FUNC"
        };

        calls.truncate(4);
        out.push(PfnSlotInfo {
            index: i,
            va: fva,
            kind,
            insns: n_ins,
            calls,
        });
    }
    out
}

fn is_load(w: u32) -> bool {
    // Unsigned imm loads (LDR/LDRB/LDRH/LDRSB/LDRSH/LDRSW)
    let uimm = (w & 0x3B00_0000) == 0x3900_0000 && ((w >> 22) & 3) != 0;
    // Register offset loads
    let reg_ld = (w & 0x3B20_0C00) == 0x3820_0800 && ((w >> 22) & 3) != 0;
    // Unscaled loads (LDUR*)
    let unscaled = (w & 0x3B20_0C00) == 0x3800_0000 && ((w >> 22) & 3) != 0;
    // LDP
    let ldp = (w & 0x3E40_0000) == 0x2840_0000;
    // LDAR/LDAXR
    let ldar = (w & 0x3F40_8000) == 0x0840_8000;
    uimm || reg_ld || unscaled || ldp || ldar
}

fn is_store(w: u32) -> bool {
    let uimm = (w & 0x3B00_0000) == 0x3900_0000 && ((w >> 22) & 3) == 0;
    let reg_st = (w & 0x3B20_0C00) == 0x3820_0800 && ((w >> 22) & 3) == 0;
    let unscaled = (w & 0x3B20_0C00) == 0x3800_0000 && ((w >> 22) & 3) == 0;
    let stp = (w & 0x3E40_0000) == 0x2800_0000;
    let stlr = (w & 0x3F40_8000) == 0x0800_8000;
    uimm || reg_st || unscaled || stp || stlr
}

fn load_mnem(w: u32) -> &'static str {
    let size = (w >> 30) & 3;
    let opc = (w >> 22) & 3;
    if (w & 0x3E40_0000) == 0x2840_0000 {
        return "ldp";
    }
    if (w & 0x3F40_8000) == 0x0840_8000 {
        return "ldar";
    }
    match (size, opc) {
        (0, 1) => "ldrb",
        (0, 2 | 3) => "ldrsb",
        (1, 1) => "ldrh",
        (1, 2 | 3) => "ldrsh",
        (2, 2) => "ldrsw",
        _ => "ldr",
    }
}

fn store_mnem(w: u32) -> &'static str {
    if (w & 0x3E40_0000) == 0x2800_0000 {
        return "stp";
    }
    if (w & 0x3F40_8000) == 0x0800_8000 {
        return "stlr";
    }
    match (w >> 30) & 3 {
        0 => "strb",
        1 => "strh",
        _ => "str",
    }
}

fn is_mul_div(w: u32) -> Option<&'static str> {
    // MADD / MSUB / MUL: 0x1B00_0000 mask 0x7FE0_0000
    if (w & 0x7FE0_0000) == 0x1B00_0000 {
        let ra = (w >> 10) & 0x1F;
        let o0 = (w >> 15) & 1;
        return Some(if o0 == 1 {
            "msub"
        } else if ra == 31 {
            "mul"
        } else {
            "madd"
        });
    }
    // UDIV / SDIV: 0x1AC0_0800 mask 0x7FE0_FC00
    if (w & 0x7FE0_FC00) == 0x1AC0_0800 {
        return Some(if ((w >> 10) & 1) == 1 { "sdiv" } else { "udiv" });
    }
    None
}

fn is_bitwise_or_shift(w: u32) -> Option<&'static str> {
    // Logical (imm)
    if ((w >> 23) & 0x3F) == 0b100100 {
        return match (w >> 29) & 3 {
            0 => Some("and"),
            1 => Some("orr"),
            2 => Some("eor"),
            _ => Some("and"),
        };
    }
    // Logical (shifted reg)
    if (w & 0x1F00_0000) == 0x0A00_0000 {
        let opc = (w >> 29) & 3;
        let n = (w >> 21) & 1;
        return match (opc, n) {
            (0, 0) => Some("and"),
            (0, 1) => Some("bic"),
            (1, 0) => Some("orr"),
            (1, 1) => Some("orn"),
            (2, 0) => Some("eor"),
            _ => Some("eon"),
        };
    }
    // Bitfield (UBFM/SBFM -> LSL/LSR/ASR)
    if (w & 0x1F80_0000) == 0x1300_0000 {
        return if ((w >> 29) & 3) == 0 {
            Some("asr")
        } else {
            Some("lsr")
        };
    }
    // Variable shifts (LSLV/LSRV/ASRV)
    if (w & 0x7FE0_F000) == 0x1AC0_2000 {
        return match (w >> 10) & 3 {
            0 => Some("lsl"),
            1 => Some("lsr"),
            2 => Some("asr"),
            _ => Some("ror"),
        };
    }
    None
}

fn is_add_sub(w: u32) -> Option<&'static str> {
    let is_imm = (w & 0x1F80_0000) == 0x1100_0000;
    let is_reg = (w & 0x1F20_0000) == 0x0B00_0000;
    if is_imm || is_reg {
        let sub = ((w >> 30) & 1) == 1;
        let set_flags = ((w >> 29) & 1) == 1;
        let rd = w & 0x1F;
        if set_flags && rd == 31 {
            return None; // CMP/CMN
        }
        return Some(if sub { "sub" } else { "add" });
    }
    None
}

fn is_cmp_or_csel(w: u32) -> bool {
    let is_cmp_imm = (w & 0x3F80_0000) == 0x3100_0000 && (w & 0x1F) == 31;
    let is_cmp_reg = (w & 0x3F20_0000) == 0x2B00_0000 && (w & 0x1F) == 31;
    let is_csel = (w & 0x1FE0_0000) == 0x1A80_0000;
    is_cmp_imm || is_cmp_reg || is_csel || is_b_cond(w)
}

fn is_float_op(w: u32) -> bool {
    (w & 0x5F20_0000) == 0x1E20_0000
}

pub fn lift_secsdk_mutivmp(
    elf: &Elf64,
    tbl_va: u64,
) -> (Vec<VmHandlerIr>, BTreeMap<&'static str, usize>) {
    let mut cls_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let Some(text) = elf.section(".text") else {
        return (Vec::new(), cls_counts);
    };
    let text_va = text.sh_addr;
    let text_end = text_va + text.sh_size;
    let Some(tbl_off) = elf.va_to_offset(tbl_va) else {
        return (Vec::new(), cls_counts);
    };

    let u64_0 = elf.read_ptr_resolved(tbl_va);
    let is_ptr64 = u64_0 >= text_va && u64_0 < text_end;

    let mut handlers: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for op in 0..256usize {
        let tgt = if is_ptr64 {
            elf.read_ptr_resolved(tbl_va + (op as u64) * 8)
        } else if tbl_off + (op + 1) * 4 <= elf.data.len() {
            let rel = r_i32(&elf.data, tbl_off + op * 4) as i64;
            (tbl_va as i64).wrapping_add(rel) as u64
        } else {
            0
        };
        if tgt >= text_va && tgt < text_end {
            handlers.entry(tgt).or_default().push(op as u8);
        }
    }

    let sorted_vas: Vec<u64> = handlers.keys().copied().collect();
    let mut lifted = Vec::with_capacity(sorted_vas.len());

    for (idx, &hva) in sorted_vas.iter().enumerate() {
        let nxt_va = sorted_vas.get(idx + 1).copied().unwrap_or(hva + 192);
        let span = ((nxt_va.saturating_sub(hva)) as usize).min(192);
        let Some(ho) = elf.va_to_offset(hva) else {
            continue;
        };
        if span < 4 || ho + 4 > elf.data.len() {
            continue;
        }
        let max_n = (span / 4).min((elf.data.len() - ho) / 4);
        let mut n_ins = 0usize;
        let mut has_svc = false;
        let mut has_mul_div = false;
        let mut has_bitwise = false;
        let mut has_float = false;
        let mut has_cond = false;
        let mut has_ld = false;
        let mut has_st = false;
        let mut has_add_sub = false;
        let mut alu = Vec::new();
        let mut mem = Vec::new();
        let mut calls = Vec::new();

        for k in 0..max_n {
            let pc = hva + (k as u64) * 4;
            let w = r_u32(&elf.data, ho + k * 4);
            n_ins += 1;
            if w == 0xD400_0001 {
                has_svc = true;
            } else if is_bl(w) {
                if let Some((true, tgt)) = decode_b_bl_target(pc, w) {
                    if calls.len() < 2 {
                        calls.push(format!("0x{:x}", tgt));
                    }
                } else if calls.len() < 2 {
                    calls.push("bl".to_string());
                }
            } else if (w & 0xFFFF_FC1F) == 0xD63F_0000 {
                // BLR Xn
                let rn = (w >> 5) & 0x1F;
                if calls.len() < 2 {
                    calls.push(format!("x{}", rn));
                }
            }
            if let Some(m) = is_mul_div(w) {
                has_mul_div = true;
                if alu.len() < 3 {
                    alu.push(m);
                }
            } else if let Some(m) = is_bitwise_or_shift(w) {
                has_bitwise = true;
                if alu.len() < 3 {
                    alu.push(m);
                }
            } else if let Some(m) = is_add_sub(w) {
                has_add_sub = true;
                if alu.len() < 3 {
                    alu.push(m);
                }
            }
            if is_float_op(w) {
                has_float = true;
            }
            if is_cmp_or_csel(w) {
                has_cond = true;
            }
            if is_load(w) {
                has_ld = true;
                if mem.len() < 3 {
                    mem.push(load_mnem(w));
                }
            } else if is_store(w) {
                has_st = true;
                if mem.len() < 3 {
                    mem.push(store_mnem(w));
                }
            }
            if is_br(w) || w == RET {
                break;
            }
        }

        let cls = if has_svc {
            "VM_SYSCALL"
        } else if !calls.is_empty() {
            "VM_CALL_HELPER"
        } else if has_mul_div {
            "VM_ARITH_MUL_DIV"
        } else if has_bitwise {
            "VM_BITWISE_LOGIC"
        } else if has_float {
            "VM_FLOAT_OPS"
        } else if has_cond {
            "VM_COND_BRANCH"
        } else if has_st && !has_ld {
            "VM_MEM_STORE"
        } else if has_ld && !has_st {
            "VM_MEM_LOAD"
        } else if has_add_sub {
            "VM_ARITH_ADD_SUB"
        } else if has_ld || has_st {
            "VM_MEM_COPY_MOV"
        } else {
            "VM_NOP_DISPATCH"
        };

        *cls_counts.entry(cls).or_insert(0) += 1;
        lifted.push(VmHandlerIr {
            va: hva,
            opcodes: handlers[&hva].clone(),
            class: cls,
            insns: n_ins,
            alu,
            mem,
            calls,
        });
    }

    (lifted, cls_counts)
}

pub fn run_vm_lift(
    tprt_path: Option<&str>,
    tprt_tbl_opt: Option<u64>,
    tprt_pfn_opt: Option<u64>,
    secsdk_path: Option<&str>,
    secsdk_tbl: u64,
    secsdk_dat: Option<&str>,
    out_file: Option<&str>,
) -> Result<(), String> {
    if tprt_path.is_none() && secsdk_path.is_none() && secsdk_dat.is_none() {
        return Err("vm-lift requires at least one of --tprt, --secsdk, or --secsdk-dat".into());
    }

    let mut md = String::from("# ARM64 VM & Handler Semantic IR Lift Report (pure Rust)\n\n");
    let mut summary_parts = Vec::new();

    if let Some(tp) = tprt_path {
        let data = std::fs::read(tp).map_err(|e| format!("failed to read '{}': {}", tp, e))?;
        let elf = Elf64::parse(data).map_err(|e| format!("failed to parse '{}': {}", tp, e))?;
        let fname = Path::new(tp)
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|| tp.to_string());
        let tprt_tbl = tprt_tbl_opt
            .or_else(|| auto_locate_tprt_pool(&elf).map(|(_, _, _, tbl)| tbl))
            .unwrap_or(DEFAULT_TPRT_TABLE_VA);
        let tprt_pfn = tprt_pfn_opt
            .or_else(|| {
                elf.symbols
                    .iter()
                    .find(|s| s.name == "g_tprt_pfn_array" && s.value != 0)
                    .map(|s| s.value)
            })
            .unwrap_or(DEFAULT_TPRT_PFN_VA);
        let h100 = extract_handler_steps(&elf, tprt_tbl);
        let pfn_slots = lift_tprt_pfn_array(&elf, tprt_pfn);
        let lifted_cnt = h100.iter().filter(|h| h.c_add.is_some()).count();
        let mut pfn_kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
        for s in &pfn_slots {
            *pfn_kinds.entry(s.kind).or_insert(0) += 1;
        }
        println!(
            "[tprt 100 decryptor handlers] lifted algebraic key step for {}/100 handlers",
            lifted_cnt
        );
        let pk_s = pfn_kinds
            .iter()
            .map(|(k, v)| format!("'{}': {}", k, v))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "[tprt g_tprt_pfn_array {} slots] {{{}}}",
            pfn_slots.len(),
            pk_s
        );
        summary_parts.push(format!("tprt={}/100+{}", lifted_cnt, pfn_slots.len()));

        md.push_str(&format!(
            "## 1. {} 100-Handler String Decryptor Table (`0x{:08x}`)\n",
            fname, tprt_tbl
        ));
        md.push_str("# Formula: key = pool[id]; len = pool[id+1] ^ key; out[i] = pool[id+2+i] ^ key; key = (key + i +/- C_ADD) & 0xFF\n");
        for h in &h100 {
            let op_s = if h.is_sub { "sub" } else { "add" };
            let c_s = h
                .c_add
                .map(|c| c.to_string())
                .unwrap_or_else(|| "None".to_string());
            let sd_s = h
                .chk_seed
                .map(|c| c.to_string())
                .unwrap_or_else(|| "None".to_string());
            md.push_str(&format!(
                "  H[{:02}] @ 0x{:08x}: xor={} step=({}, {}) seed={}\n",
                h.index, h.va, h.xor_seen, op_s, c_s, sd_s
            ));
        }

        md.push_str(&format!(
            "\n## 2. {} g_tprt_pfn_array ({} slots @ `0x{:08x}`)\n",
            fname,
            pfn_slots.len(),
            tprt_pfn
        ));
        for s in &pfn_slots {
            md.push_str(&format!(
                "  slot[{:02}] @ 0x{:08x}: {:18} insns={:2} calls={:?}\n",
                s.index, s.va, s.kind, s.insns, s.calls
            ));
        }
        md.push('\n');
    }

    if let Some(sp) = secsdk_path {
        let data = std::fs::read(sp).map_err(|e| format!("failed to read '{}': {}", sp, e))?;
        let elf = Elf64::parse(data).map_err(|e| format!("failed to parse '{}': {}", sp, e))?;
        let fname = Path::new(sp)
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|| sp.to_string());
        let (sec_lifted, sec_cls) = lift_secsdk_mutivmp(&elf, secsdk_tbl);
        let cls_s = sec_cls
            .iter()
            .map(|(k, v)| format!("'{}': {}", k, v))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "[secsdk mUTiVmP @ 0x{:08x}] unique handlers={} across 256 opcodes, classes={{{}}}",
            secsdk_tbl,
            sec_lifted.len(),
            cls_s
        );
        summary_parts.push(format!("secsdk={}", sec_lifted.len()));

        md.push_str(&format!(
            "## 3. {} mUTiVmP (table @ `0x{:08x}`, {} unique handlers / 256 opcodes)\n",
            fname,
            secsdk_tbl,
            sec_lifted.len()
        ));
        md.push_str(&format!("# Semantic classes: {{{}}}\n", cls_s));
        for h in &sec_lifted {
            let mut op_s = h
                .opcodes
                .iter()
                .take(8)
                .map(|x| format!("0x{:02x}", x))
                .collect::<Vec<_>>()
                .join(",");
            if h.opcodes.len() > 8 {
                op_s.push_str("...");
            }
            md.push_str(&format!(
                "  0x{:08x} ops=[{:<28}] {:18} insns={:2} alu={:?} mem={:?} calls={:?}\n",
                h.va, op_s, h.class, h.insns, h.alu, h.mem, h.calls
            ));
        }
        md.push('\n');
    }

    if let Some(dp) = secsdk_dat {
        let unpacked = crate::mutivmp_lift::unpack_mutivmp_dat(Path::new(dp))?;
        println!(
            "[secsdk-dat {}] unpacked embedded DEX ({} B) + lifted {} virtualized methods to pseudo-C",
            unpacked.file_name,
            unpacked.dex_bytes.as_ref().map(|x| x.len()).unwrap_or(0),
            unpacked.methods.len()
        );
        summary_parts.push(format!("vmp_methods={}", unpacked.methods.len()));
        md.push_str(&format!(
            "## 4. `{}` Full Bytecode -> Pseudo-C Decompilation ({} virtualized methods, key=`{}`)\n\n```c\n",
            unpacked.file_name,
            unpacked.methods.len(),
            unpacked.dynamic_key
        ));
        for m in &unpacked.methods {
            md.push_str(&crate::mutivmp_lift::decompile_vmp_method_to_c(
                m,
                unpacked.dex_pool.as_ref(),
            ));
            md.push('\n');
        }
        md.push_str("```\n\n");
    }

    let summary = format!(
        "vm-lift (pure Rust): {} -> {}",
        summary_parts.join(", "),
        out_file.unwrap_or("stdout")
    );
    crate::cli::write_out_checked(out_file, &md, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{Section, Symbol};

    #[test]
    fn test_lift_tprt_pfn_array_caps_huge_symbol_and_classifies_stubs() {
        let mut buf = vec![0u8; 0x100];
        // stub0 @ 0x1000: LDR X0, [X0] (0xF9400000); RET -> GETTER_STUB
        buf[0..4].copy_from_slice(&0xF940_0000u32.to_le_bytes());
        buf[4..8].copy_from_slice(&RET.to_le_bytes());
        // stub1 @ 0x1008: STR X1, [X0] (0xF9000001); RET -> SETTER_STUB
        buf[8..12].copy_from_slice(&0xF900_0001u32.to_le_bytes());
        buf[12..16].copy_from_slice(&RET.to_le_bytes());
        // table @ 0x1040 (file 0x40): [0x1000, 0x1008]
        buf[0x40..0x48].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[0x48..0x50].copy_from_slice(&0x1008u64.to_le_bytes());

        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 0x40,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".data".into(),
                    sh_type: 1,
                    sh_addr: 0x1040,
                    sh_offset: 0x40,
                    sh_size: 0x40,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            vec![Symbol {
                name: "g_tprt_pfn_array".into(),
                value: 0x1040,
                size: u64::MAX, // malformed huge symbol size must be capped to 4096
                bind: 1,
                sym_type: 1,
                shndx: 2,
                table: ".dynsym",
            }],
            Vec::new(),
        );
        let slots = lift_tprt_pfn_array(&elf, 0x1040);
        assert_eq!(slots.len(), 4096);
        assert_eq!(slots[0].kind, "GETTER_STUB");
        assert_eq!(slots[1].kind, "SETTER_STUB");
    }

    #[test]
    fn test_lift_secsdk_mutivmp_extracts_handler_ir() {
        let mut buf = vec![0u8; 0x600];
        // handler @ VA 0x1000 (file 0): ADD X0, X0, #1 (0x91000400); LDR X1, [X2] (0xF9400041); BR X3 (0xD61F0060)
        buf[0..4].copy_from_slice(&0x9100_0400u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0xF940_0041u32.to_le_bytes());
        buf[8..12].copy_from_slice(&0xD61F_0060u32.to_le_bytes());
        // 256-entry i32 rel table @ VA 0x1100 (file 0x100): all pointing to 0x1000 (rel = -0x100)
        for op in 0..256usize {
            let rel = -0x100i32;
            buf[0x100 + op * 4..0x104 + op * 4].copy_from_slice(&rel.to_le_bytes());
        }
        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 0x100,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".rodata".into(),
                    sh_type: 1,
                    sh_addr: 0x1100,
                    sh_offset: 0x100,
                    sh_size: 0x500,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        let (irs, cls) = lift_secsdk_mutivmp(&elf, 0x1100);
        assert_eq!(irs.len(), 1);
        assert_eq!(irs[0].opcodes.len(), 256);
        assert!(irs[0].alu.contains(&"add"));
        assert!(irs[0].mem.contains(&"ldr"));
        assert!(!cls.is_empty());
    }

    #[test]
    fn test_alu_and_mem_opcode_classifiers() {
        assert!(is_load(0xF940_0000));
        assert!(is_store(0xF900_0000));
        assert_eq!(is_mul_div(0x9B02_7C20), Some("mul"));
        assert_eq!(is_mul_div(0x9AC2_0820), Some("udiv"));
        assert_eq!(is_bitwise_or_shift(0xCA02_0020), Some("eor"));
        assert_eq!(is_add_sub(0xD100_0400), Some("sub"));
    }
}
