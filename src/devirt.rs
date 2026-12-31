use crate::elf::{r_u32, Elf64, FdeFunc};
use crate::strings::DecryptedRef;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct JumpTableRun {
    pub start_va: u64,
    pub end_va: u64,
    pub count: usize,
    pub target_min: u64,
    pub target_max: u64,
}

#[derive(Debug, Clone)]
pub struct FuncProfile {
    pub start: u64,
    #[allow(dead_code)]
    pub end: u64,
    pub size: u64,
    pub name: Option<String>,
    pub br_count: usize,
    pub blr_count: usize,
    pub svc_count: usize,
    pub csel_count: usize,
    pub msr_nzcv: usize,
    pub mrs_nzcv: usize,
    pub mba_hits: usize,
    pub cff_state_cmps: usize,
    pub calls_kill: bool,
    pub calls_getpid: bool,
    pub str_refs: Vec<String>,
    pub tag: &'static str,
}

pub struct VmScanStats {
    pub total_br: usize,
    pub total_blr: usize,
    pub total_svc: usize,
    pub total_msr_nzcv: usize,
    pub total_mrs_nzcv: usize,
    pub windows: Vec<(u64, usize, usize, usize, usize, usize)>,
    pub data_text_relocs: usize,
    pub jump_tables: Vec<JumpTableRun>,
}

pub fn scan_vm_and_cff(elf: &Elf64) -> VmScanStats {
    let mut total_br = 0usize;
    let mut total_blr = 0usize;
    let mut total_svc = 0usize;
    let mut total_msr_nzcv = 0usize;
    let mut total_mrs_nzcv = 0usize;
    let mut windows = Vec::new();

    if let Some(text) = elf.section(".text") {
        let base_off = text.sh_offset as usize;
        let base_va = text.sh_addr;
        let len = text.sh_size as usize;
        let win_size = 4096usize;
        let mut off = 0usize;
        while off < len {
            let end = (off + win_size).min(len);
            let (mut wb, mut wbl, mut ws, mut wm, mut wmr) = (0, 0, 0, 0, 0);
            let mut p = off;
            while p + 4 <= end {
                let insn = r_u32(&elf.data, base_off + p);
                if (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
                    wb += 1;
                    total_br += 1;
                } else if (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
                    wbl += 1;
                    total_blr += 1;
                } else if (insn & 0xFFE0_001F) == 0xD400_0001 {
                    ws += 1;
                    total_svc += 1;
                } else if (insn & 0xFFFF_FFE0) == 0xD51B_4200 {
                    wm += 1;
                    total_msr_nzcv += 1;
                } else if (insn & 0xFFFF_FFE0) == 0xD53B_4200 {
                    wmr += 1;
                    total_mrs_nzcv += 1;
                }
                p += 4;
            }
            if wb >= 8 || ws >= 4 || wm >= 4 {
                windows.push((base_va + off as u64, wb, wbl, ws, wm, wmr));
            }
            off += win_size;
        }
        windows.sort_by(|a, b| b.1.cmp(&a.1).then(b.4.cmp(&a.4)).then(b.3.cmp(&a.3)));
    }

    // Group contiguous .data -> .text R_AARCH64_RELATIVE runs (gap <= 16B)
    let (data_start, data_end) = elf
        .section(".data")
        .map(|s| (s.sh_addr, s.sh_addr + s.sh_size))
        .unwrap_or((0, 0));
    let (text_start, text_end) = elf
        .section(".text")
        .map(|s| (s.sh_addr, s.sh_addr + s.sh_size))
        .unwrap_or((0, 0));

    let mut pairs: Vec<(u64, u64)> = elf
        .rela_relative
        .iter()
        .filter(|(&k, &v)| k >= data_start && k < data_end && v >= text_start && v < text_end)
        .map(|(&k, &v)| (k, v))
        .collect();
    pairs.sort_by_key(|p| p.0);

    let mut jump_tables: Vec<JumpTableRun> = Vec::new();
    for (k, v) in &pairs {
        if let Some(last) = jump_tables.last_mut() {
            if k - last.end_va <= 16 {
                last.end_va = *k;
                last.count += 1;
                last.target_min = last.target_min.min(*v);
                last.target_max = last.target_max.max(*v);
                continue;
            }
        }
        jump_tables.push(JumpTableRun {
            start_va: *k,
            end_va: *k,
            count: 1,
            target_min: *v,
            target_max: *v,
        });
    }
    jump_tables.sort_by_key(|b| std::cmp::Reverse(b.count));

    VmScanStats {
        total_br,
        total_blr,
        total_svc,
        total_msr_nzcv,
        total_mrs_nzcv,
        windows,
        data_text_relocs: pairs.len(),
        jump_tables,
    }
}

/// Find PLT stub addresses for kill / getpid via .rela.plt + .dynsym
pub fn find_plt_targets(elf: &Elf64) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    let Some(plt) = elf.section(".plt") else {
        return out;
    };
    let Some(rela_plt) = elf.section(".rela.plt") else {
        return out;
    };
    let Some(dynsym) = elf.section(".dynsym") else {
        return out;
    };
    let Some(dynstr) = elf.section(".dynstr") else {
        return out;
    };

    let mut got_to_sym: BTreeMap<u64, String> = BTreeMap::new();
    let Ok(rela_off) = usize::try_from(rela_plt.sh_offset) else {
        return out;
    };
    let Ok(dsym_off) = usize::try_from(dynsym.sh_offset) else {
        return out;
    };
    let Ok(dsym_ent) = usize::try_from(dynsym.sh_entsize) else {
        return out;
    };
    let Ok(dstr_off) = usize::try_from(dynstr.sh_offset) else {
        return out;
    };
    if rela_off < elf.data.len() && dsym_ent >= 24 {
        let max_cnt = (elf.data.len() - rela_off) / 24;
        let cnt = usize::try_from(rela_plt.sh_size / 24)
            .unwrap_or(max_cnt)
            .min(max_cnt);
        for i in 0..cnt {
            let o = rela_off + i * 24;
            let r_offset = crate::elf::r_u64(&elf.data, o);
            let r_info = crate::elf::r_u64(&elf.data, o + 8);
            let sym_idx = (r_info >> 32) as usize;
            let Some(so) = sym_idx
                .checked_mul(dsym_ent)
                .and_then(|s| dsym_off.checked_add(s))
            else {
                continue;
            };
            if so.saturating_add(4) <= elf.data.len() {
                let st_name = r_u32(&elf.data, so) as usize;
                if let Some(name_off) = dstr_off.checked_add(st_name) {
                    let name = crate::elf::read_cstr(&elf.data, name_off);
                    if !name.is_empty() {
                        got_to_sym.insert(r_offset, name);
                    }
                }
            }
        }
    }

    // Parse AArch64 PLT stubs (ADRP X16, page; LDR X17, [X16, #off]; ADD X16, X16, #off; BR X17)
    let start_va = plt.sh_addr;
    let base_off = plt.sh_offset as usize;
    let len = plt.sh_size as usize;
    let mut p = 0usize;
    while p + 16 <= len {
        let i0 = r_u32(&elf.data, base_off + p);
        let i1 = r_u32(&elf.data, base_off + p + 4);
        let i2 = r_u32(&elf.data, base_off + p + 8);
        let i3 = r_u32(&elf.data, base_off + p + 12);
        if (i0 & 0x9F00_0000) == 0x9000_0000
            && (i1 & 0xFFC0_0000) == 0xF940_0000
            && (i3 == 0xD61F_0220 || (i2 == 0xD61F_0220 && i3 == 0xD503_201F))
        {
            let pc = start_va + p as u64;
            let immlo = ((i0 >> 29) & 3) as i64;
            let immhi = ((i0 >> 5) & 0x7FFFF) as i64;
            let mut pimm = ((immhi << 2) | immlo) << 12;
            if (pimm & (1i64 << 32)) != 0 {
                pimm -= 1i64 << 33;
            }
            let page = ((pc & !0xFFF) as i64 + pimm) as u64;
            let off12 = (((i1 >> 10) & 0xFFF) as u64) * 8;
            if let Some(name) = got_to_sym.get(&(page + off12)) {
                out.insert(pc, name.clone());
            }
            p += 16;
        } else {
            p += 4;
        }
    }
    out
}

pub fn profile_func(
    elf: &Elf64,
    f: &FdeFunc,
    plt_map: &BTreeMap<u64, String>,
    dec_refs: &[DecryptedRef],
) -> FuncProfile {
    let mut br = 0usize;
    let mut blr = 0usize;
    let mut svc = 0usize;
    let mut csel = 0usize;
    let mut msr = 0usize;
    let mut mrs = 0usize;
    let mut mba = 0usize;
    let mut cff_cmps = 0usize;
    let mut calls_kill = false;
    let mut calls_getpid = false;

    if let Some(off) = elf.va_to_offset(f.start) {
        let len = (f.size as usize).min(elf.data.len().saturating_sub(off));
        let mut p = 0usize;
        while p + 4 <= len {
            let pc = f.start + p as u64;
            let ins = r_u32(&elf.data, off + p);
            if (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
                br += 1;
            } else if (ins & 0xFFFF_FC1F) == 0xD63F_0000 {
                blr += 1;
            } else if (ins & 0xFFE0_001F) == 0xD400_0001 {
                svc += 1;
            } else if (ins & 0x7FE0_0C00) == 0x1A80_0000 {
                csel += 1;
            } else if (ins & 0xFFFF_FFE0) == 0xD51B_4200 {
                msr += 1;
            } else if (ins & 0xFFFF_FFE0) == 0xD53B_4200 {
                mrs += 1;
            } else if (ins & 0xFF80_0000) == 0x7100_0000 && (ins & 31) == 31 {
                // SUBS WZR, Wn, #imm (CMP Wn, #imm) — check large random CFF state compare via preceding MOVK
                if p >= 8 {
                    let prev1 = r_u32(&elf.data, off + p - 4);
                    let prev2 = r_u32(&elf.data, off + p - 8);
                    if (prev1 & 0xFFE0_0000) == 0x72A0_0000 && (prev2 & 0xFFE0_0000) == 0x5280_0000
                    {
                        cff_cmps += 1;
                    }
                }
            } else if (ins & 0xFF80_001F) == 0x6B00_001F {
                // CMP Wn, Wm (also used in CFF binary dispatch after MOVZ+MOVK)
                if p >= 8 {
                    let prev1 = r_u32(&elf.data, off + p - 4);
                    let prev2 = r_u32(&elf.data, off + p - 8);
                    if (prev1 & 0xFFE0_0000) == 0x72A0_0000 && (prev2 & 0xFFE0_0000) == 0x5280_0000
                    {
                        cff_cmps += 1;
                    }
                }
            } else if (ins & 0x7FE0_0000) == 0x2A20_0000 {
                // ORN / BIC / EON / MVN (MBA building blocks when paired with ADD/SUB)
                if p + 4 <= len && p >= 4 {
                    let next = r_u32(&elf.data, off + p + 4);
                    if (next & 0x7F80_0000) == 0x0B00_0000 || (next & 0x7F80_0000) == 0x4B00_0000 {
                        mba += 1;
                    }
                }
            } else if (ins & 0xFC00_0000) == 0x9400_0000 || (ins & 0xFC00_0000) == 0x1400_0000 {
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = (pc as i64 + imm * 4) as u64;
                if let Some(sym) = plt_map.get(&tgt) {
                    if sym == "kill" {
                        calls_kill = true;
                    } else if sym == "getpid" {
                        calls_getpid = true;
                    }
                }
            }
            p += 4;
        }
    }

    // Binary search decrypted string refs inside [f.start, f.end)
    let lo = dec_refs.partition_point(|r| r.call_va < f.start);
    let mut str_refs = Vec::new();
    let mut idx = lo;
    while idx < dec_refs.len() && dec_refs[idx].call_va < f.end {
        str_refs.push(dec_refs[idx].text.clone());
        idx += 1;
    }

    let tag = if msr >= 20 && br >= 20 {
        "TRAMP_POOL_CTX"
    } else if cff_cmps >= 2 && mba >= 1 {
        "OLLVM_CFF+MBA"
    } else if cff_cmps >= 2 {
        "OLLVM_CFF"
    } else if br >= 3 && csel >= 1 {
        "INDIRECT_JPT"
    } else if svc > 0 {
        "DIRECT_SYSCALL"
    } else if mba >= 3 {
        "MBA_OBF"
    } else {
        "PLAIN"
    };

    FuncProfile {
        start: f.start,
        end: f.end,
        size: f.size,
        name: elf.addr_to_name.get(&f.start).cloned(),
        br_count: br,
        blr_count: blr,
        svc_count: svc,
        csel_count: csel,
        msr_nzcv: msr,
        mrs_nzcv: mrs,
        mba_hits: mba,
        cff_state_cmps: cff_cmps,
        calls_kill,
        calls_getpid,
        str_refs,
        tag,
    }
}

/// Produce a detailed devirtualization / deobfuscation report for one function
pub fn devirt_single_func(
    elf: &Elf64,
    va: u64,
    plt_map: &BTreeMap<u64, String>,
    dec_refs: &[DecryptedRef],
) -> String {
    let f = elf.find_func_by_va(va).cloned().unwrap_or(FdeFunc {
        start: va,
        end: va + 0x400,
        size: 0x400,
    });
    let prof = profile_func(elf, &f, plt_map, dec_refs);

    let mut out = String::new();
    out.push_str(&format!(
        "=== DEVIRT / DEOBF ANALYSIS: {} @ 0x{:08x}..0x{:08x} (size={} B) ===\n",
        prof.name.as_deref().unwrap_or("<unnamed>"),
        f.start,
        f.end,
        f.size
    ));
    out.push_str(&format!(
        "Protection Tag : {}\nMetrics        : BR={} BLR={} CSEL={} SVC={} MSR_NZCV={} MRS_NZCV={} CFF_STATE_CMPS={} MBA_PATTERNS={}\n",
        prof.tag, prof.br_count, prof.blr_count, prof.csel_count, prof.svc_count, prof.msr_nzcv, prof.mrs_nzcv, prof.cff_state_cmps, prof.mba_hits
    ));
    if prof.calls_kill || prof.calls_getpid {
        out.push_str(&format!(
            "Anti-Tamper    : calls_kill={} calls_getpid={}\n",
            prof.calls_kill, prof.calls_getpid
        ));
    }

    // Extract CFF 32-bit state constants (MOVZ+MOVK pairs)
    let mut state_consts = Vec::new();
    let mut calls = Vec::new();
    let mut jpt_refs = Vec::new();

    if let Some(off) = elf.va_to_offset(f.start) {
        let len = (f.size as usize).min(elf.data.len().saturating_sub(off));
        let mut p = 0usize;
        let mut last_movz: [Option<(u64, u32)>; 32] = [None; 32];
        let mut last_adrp: [Option<(u64, u64)>; 32] = [None; 32];

        while p + 4 <= len {
            let pc = f.start + p as u64;
            let ins = r_u32(&elf.data, off + p);

            // MOVZ Wd, #imm16
            if (ins & 0xFFE0_0000) == 0x5280_0000 {
                let rd = (ins & 31) as usize;
                last_movz[rd] = Some((pc, (ins >> 5) & 0xFFFF));
            }
            // MOVK Wd, #imm16, LSL #16
            else if (ins & 0xFFE0_0000) == 0x72A0_0000 {
                let rd = (ins & 31) as usize;
                if let Some((_, low)) = last_movz[rd] {
                    let full = (((ins >> 5) & 0xFFFF) << 16) | low;
                    state_consts.push((pc, rd, full as i32));
                }
                last_movz[rd] = None;
            }
            // ADRP Xd, page
            else if (ins & 0x9F00_0000) == 0x9000_0000 {
                let rd = (ins & 31) as usize;
                let immlo = ((ins >> 29) & 3) as i64;
                let immhi = ((ins >> 5) & 0x7FFFF) as i64;
                let mut pimm = ((immhi << 2) | immlo) << 12;
                if (pimm & (1i64 << 32)) != 0 {
                    pimm -= 1i64 << 33;
                }
                let page = ((pc & !0xFFF) as i64 + pimm) as u64;
                last_adrp[rd] = Some((pc, page));
            }
            // ADD Xd, Xn, #imm12 -> check if points into .data jump table
            else if (ins & 0xFF80_0000) == 0x9100_0000 {
                let rn = ((ins >> 5) & 31) as usize;
                if let Some((_, page)) = last_adrp[rn] {
                    let sh = if ((ins >> 22) & 1) != 0 { 12 } else { 0 };
                    let va_ref = page + ((((ins >> 10) & 0xFFF) as u64) << sh);
                    if elf.rela_relative.contains_key(&va_ref) {
                        let target = elf.rela_relative[&va_ref];
                        if (0x1C6A80..0x52CB70).contains(&target) {
                            jpt_refs.push((pc, va_ref, target));
                        }
                    }
                }
            }
            // BL target
            else if (ins & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = (pc as i64 + imm * 4) as u64;
                let sym = plt_map
                    .get(&tgt)
                    .or_else(|| elf.addr_to_name.get(&tgt))
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:06x}", tgt));
                calls.push((pc, tgt, sym));
            }
            p += 4;
        }
    }

    if !jpt_refs.is_empty() {
        out.push_str(&format!(
            "\n--- Resolved .data Indirect Jump Table Refs ({}) ---\n",
            jpt_refs.len()
        ));
        for (pc, table_va, first_tgt) in &jpt_refs {
            out.push_str(&format!(
                "  0x{:08x}: table @ 0x{:08x} -> slot[0]=0x{:08x}\n",
                pc, table_va, first_tgt
            ));
            for slot in 0..8u64 {
                let sva = table_va + slot * 8;
                if let Some(&t) = elf.rela_relative.get(&sva) {
                    if (0x1C6A80..0x52CB70).contains(&t) {
                        out.push_str(&format!("      [{slot}] 0x{sva:08x} -> 0x{t:08x}\n"));
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
    }

    let lo = dec_refs.partition_point(|r| r.call_va < f.start);
    let mut fn_strs = Vec::new();
    let mut idx = lo;
    while idx < dec_refs.len() && dec_refs[idx].call_va < f.end {
        fn_strs.push(&dec_refs[idx]);
        idx += 1;
    }
    if !fn_strs.is_empty() {
        out.push_str(&format!(
            "\n--- Decrypted Strings Referenced ({}) ---\n",
            fn_strs.len()
        ));
        for r in fn_strs {
            out.push_str(&format!(
                "  0x{:08x}: id={} ok={} {:?}\n",
                r.call_va, r.str_id, r.checksum_ok, r.text
            ));
        }
    }

    if !calls.is_empty() {
        out.push_str(&format!("\n--- Direct BL Calls ({}) ---\n", calls.len()));
        for (pc, tgt, sym) in &calls {
            out.push_str(&format!("  0x{:08x}: BL 0x{:08x} ({})\n", pc, tgt, sym));
        }
    }

    if !state_consts.is_empty() {
        out.push_str(&format!(
            "\n--- Flattened State-Machine 32-bit Constants ({}) ---\n",
            state_consts.len()
        ));
        let mut uniq: Vec<i32> = state_consts.iter().map(|c| c.2).collect();
        uniq.sort();
        uniq.dedup();
        out.push_str(&format!("  Unique states ({}): ", uniq.len()));
        for (i, s) in uniq.iter().take(40).enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{} (0x{:08x})", s, *s as u32));
        }
        if uniq.len() > 40 {
            out.push_str(&format!(" ... (+{})", uniq.len() - 40));
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_vm_and_devirt_single_func_on_raw_arm64() {
        let mut code = Vec::new();
        // Function @ 0x4000: STP x29,x30,[sp,#-16]!; SVC #0; BR x8; RET
        for w in [0xA9BF_7BFDu32, 0xD400_0001, 0xD61F_0100, 0xD65F_03C0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::from_raw_arm64(code, 0x4000).unwrap();
        let st = scan_vm_and_cff(&elf);
        assert_eq!(st.total_svc, 1);
        assert_eq!(st.total_br, 1);
        let rep = devirt_single_func(&elf, 0x4000, &BTreeMap::new(), &[]);
        assert!(rep.contains("0x00004000"));
    }

    #[test]
    fn test_profile_func_reports_instruction_counts() {
        let mut code = Vec::new();
        for w in [0xA9BF_7BFDu32, 0xD400_0001, 0xD65F_03C0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::from_raw_arm64(code, 0x8000).unwrap();
        let prof = profile_func(&elf, &elf.fdes[0], &BTreeMap::new(), &[]);
        assert_eq!(prof.start, 0x8000);
        assert_eq!(prof.svc_count, 1);
    }
}
