//! Pure-Rust OLLVM opaque predicate folder and CFF deflattening binary patcher.

use crate::arm64::{
    decode_direct_branch_target, decode_mov_const, encode_b, encode_b_cond, encode_mov_w,
    eval_cond32, is_b_cond, is_b_uncond, is_bl, is_br, NOP, RET,
};
use crate::elf::{r_u32, Elf64};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct CffFuncPatches {
    #[allow(dead_code)]
    pub func_va: u64,
    pub patches: Vec<(u64, Vec<u8>)>,
    pub uncond_only_patches: Vec<(u64, Vec<u8>)>,
    pub uncond_cnt: usize,
    pub csel_cnt: usize,
}

/// Fold OLLVM BCF opaque predicates in-place:
///   SUB  wA, wB, #1
///   MUL  wC, wA, wB   (or wB, wA)
///   TST  wC, #1       (ANDS wzr, wC, #1)
///   CCMP wD, #imm, #8, ne
///   CSEL wE, wT, wF, lt/ge  ->  MOV wE, wT (lt) / MOV wE, wF (ge)
pub fn fold_opaque_predicates(elf: &Elf64, buf: &mut [u8]) -> usize {
    let Some(text) = elf.section(".text") else {
        return 0;
    };
    let tv = text.sh_addr;
    let te = tv + text.sh_size;
    let mut folded = 0usize;

    for f in &elf.fdes {
        if f.start < tv || f.start >= te || f.size < 64 {
            continue;
        }
        let Some(fo) = elf.va_to_offset(f.start) else {
            continue;
        };
        let n = (f.size as usize) / 4;
        if n < 5 || fo + n * 4 > elf.data.len() {
            continue;
        }
        for i in 0..=(n - 5) {
            let i0 = r_u32(&elf.data, fo + i * 4);
            let i1 = r_u32(&elf.data, fo + (i + 1) * 4);
            let i2 = r_u32(&elf.data, fo + (i + 2) * 4);
            let i3 = r_u32(&elf.data, fo + (i + 3) * 4);
            let i4 = r_u32(&elf.data, fo + (i + 4) * 4);

            // i0: SUB wA, wB, #1 (32-bit, non-shifted, imm12=1)
            if (i0 & 0xFFFF_FC00) != 0x5100_0400 {
                continue;
            }
            let ra = i0 & 0x1F;
            let rb = (i0 >> 5) & 0x1F;
            if ra >= 31 || rb >= 31 {
                continue;
            }
            // i1: MUL wC, wM1, wM2 (MADD wC, wM1, wM2, wzr)
            if (i1 & 0xFFE0_FC00) != 0x1B00_7C00 {
                continue;
            }
            let rc = i1 & 0x1F;
            let m1 = (i1 >> 5) & 0x1F;
            let m2 = (i1 >> 16) & 0x1F;
            if rc >= 31 || !((m1 == ra && m2 == rb) || (m1 == rb && m2 == ra)) {
                continue;
            }
            // i2: TST wC, #1 (ANDS wzr, wC, #1 -> sf=0, opc=3, N=0, immr=0, imms=0, rd=31)
            if (i2 & 0xFFFF_FC1F) != 0x7200_001F || ((i2 >> 5) & 0x1F) != rc {
                continue;
            }
            // i3: CCMP wD, #imm, #8, ne (32-bit imm: 0x7A40_0800 | cond=1 | nzcv=8 | imm5)
            // Encoding: sf=0, op=1, S=1, 11010010, imm5[20:16], cond[15:12], 10, Rn[9:5], 0, nzcv[3:0]
            let is_ccmp_imm = (i3 & 0xFFE0_0C10) == 0x7A40_0800;
            let is_ccmp_reg = (i3 & 0xFFE0_0C10) == 0x7A40_0000;
            if !is_ccmp_imm && !is_ccmp_reg {
                continue;
            }
            let ccmp_cond = (i3 >> 12) & 0xF;
            let nzcv = i3 & 0xF;
            if ccmp_cond != 1 || nzcv != 8 {
                // ne (1) and N=1,Z=0,C=0,V=0 (8)
                continue;
            }
            // i4: CSEL wE, wT, wF, lt(11)/ge(10)
            if (i4 & 0xFFE0_0C00) != 0x1A80_0000 {
                continue;
            }
            let csel_cond = (i4 >> 12) & 0xF;
            let re = i4 & 0x1F;
            let rt = (i4 >> 5) & 0x1F;
            let rf = (i4 >> 16) & 0x1F;
            if re >= 31 {
                continue;
            }
            let replacement = if csel_cond == 11 {
                Some(encode_mov_w(re, rt))
            } else if csel_cond == 10 {
                Some(encode_mov_w(re, rf))
            } else {
                None
            };
            if let Some(mov_w) = replacement {
                let p = fo + (i + 4) * 4;
                if p + 4 <= buf.len() {
                    buf[p..p + 4].copy_from_slice(&mov_w.to_le_bytes());
                    folded += 1;
                }
            }
        }
    }
    folded
}

fn is_cmp_w(insn: u32) -> Option<(usize, Option<u32>, Option<usize>)> {
    // SUBS wzr, wRn, #imm12 (CMP wRn, #imm)
    if (insn & 0xFF80_001F) == 0x7100_001F {
        let rn = ((insn >> 5) & 0x1F) as usize;
        let sh = ((insn >> 22) & 1) * 12;
        let imm = ((insn >> 10) & 0xFFF) << sh;
        if rn < 31 {
            return Some((rn, Some(imm), None));
        }
    }
    // SUBS wzr, wRn, wRm (CMP wRn, wRm, unshifted)
    if (insn & 0xFFE0_FC1F) == 0x6B00_001F {
        let rn = ((insn >> 5) & 0x1F) as usize;
        let rm = ((insn >> 16) & 0x1F) as usize;
        if rn < 31 && rm < 31 {
            return Some((rn, None, Some(rm)));
        }
    }
    None
}

fn is_mov_w_reg_reg(insn: u32) -> Option<(usize, usize)> {
    if (insn & 0xFFE0_FFE0) == 0x2A00_03E0 {
        let rd = (insn & 0x1F) as usize;
        let rm = ((insn >> 16) & 0x1F) as usize;
        if rd < 31 && rm < 31 {
            return Some((rd, rm));
        }
    }
    None
}

/// Analyze a single function for OLLVM CFF dispatcher patterns and emit per-function patches.
fn collect_cff_for_func(
    raw: &[u8],
    f_start: u64,
    f_end: u64,
    fo: usize,
) -> Option<CffFuncPatches> {
    let n = ((f_end - f_start) as usize) / 4;
    if n < 12 || fo + n * 4 > raw.len() {
        return None;
    }

    let mut insns = Vec::with_capacity(n);
    for i in 0..n {
        insns.push((f_start + (i as u64) * 4, r_u32(raw, fo + i * 4)));
    }

    // 1. Build basic block leaders
    let mut leaders = BTreeSet::new();
    let mut internal_targets = BTreeSet::new();
    leaders.insert(f_start);
    for (i, &(pc, w)) in insns.iter().enumerate() {
        if let Some(t) = decode_direct_branch_target(pc, w) {
            if t >= f_start && t < f_end {
                leaders.insert(t);
                internal_targets.insert(t);
            }
            if !is_b_uncond(w) && i + 1 < insns.len() {
                leaders.insert(insns[i + 1].0);
            }
        } else if (w == RET || is_br(w)) && i + 1 < insns.len() {
            leaders.insert(insns[i + 1].0);
        }
    }

    let sorted_l: Vec<u64> = leaders.iter().copied().collect();
    if sorted_l.len() < 6 {
        return None;
    }
    let mut blocks: BTreeMap<u64, Vec<(u64, u32)>> = BTreeMap::new();
    let mut cur_start = f_start;
    let mut cur = Vec::new();
    for &item in &insns {
        if leaders.contains(&item.0) && !cur.is_empty() {
            blocks.insert(cur_start, cur);
            cur = Vec::new();
            cur_start = item.0;
        }
        cur.push(item);
    }
    if !cur.is_empty() {
        blocks.insert(cur_start, cur);
    }

    // 2. Find most frequent 32-bit CMP state register
    let mut cmp_cnt = [0usize; 32];
    for &(_, w) in &insns {
        if let Some((rn, _, _)) = is_cmp_w(w) {
            cmp_cnt[rn] += 1;
        }
    }
    let mut s_reg = 0usize;
    let mut s_hits = 0usize;
    for (r, &c) in cmp_cnt.iter().enumerate() {
        if c > s_hits {
            s_hits = c;
            s_reg = r;
        }
    }
    if s_hits < 3 {
        return None;
    }

    // 3. Collect unambiguous callee-saved constants (w19..w28)
    let mut regs: [Option<u64>; 32] = [None; 32];
    let mut global_consts: BTreeMap<usize, u32> = BTreeMap::new();
    let mut ambig = BTreeSet::new();
    for &(_, w) in &insns {
        if let Some((rd, is64, val)) = decode_mov_const(w, &regs) {
            if !is64 {
                let v32 = val as u32;
                regs[rd] = Some(v32 as u64);
                // Only record immediate-loaded (not reg-to-reg alias) into global_consts for w19..w28
                let is_mov_reg = (w & 0x7FE0_FFE0) == 0x2A00_03E0;
                if !is_mov_reg && (19..=28).contains(&rd) {
                    if let Some(&prev) = global_consts.get(&rd) {
                        if prev != v32 {
                            ambig.insert(rd);
                        }
                    } else {
                        global_consts.insert(rd, v32);
                    }
                }
            }
        } else {
            let rd = (w & 0x1F) as usize;
            let is_store = (w & 0x3B00_0000) == 0x3900_0000 && ((w >> 22) & 3) == 0;
            let is_branch = is_b_uncond(w) || is_b_cond(w) || (w & 0x7C00_0000) == 0x3400_0000;
            if (19..=28).contains(&rd) && !is_store && !is_branch && is_cmp_w(w).is_none() && w != NOP {
                ambig.insert(rd);
            }
        }
    }
    for r in ambig {
        global_consts.remove(&r);
    }

    // 4. Identify state-register aliases in small dispatcher-like blocks
    let mut s_aliases = BTreeSet::new();
    s_aliases.insert(s_reg);
    for b_ins in blocks.values() {
        if b_ins.len() <= 10 && b_ins.iter().any(|&(_, w)| is_cmp_w(w).is_some()) {
            for &(_, w) in b_ins {
                if let Some((rd, rs)) = is_mov_w_reg_reg(w) {
                    if rs == s_reg {
                        s_aliases.insert(rd);
                    } else if rd == s_reg {
                        s_aliases.insert(rs);
                    }
                }
            }
        }
    }

    let block_order: Vec<u64> = blocks.keys().copied().collect();
    let mut next_block: BTreeMap<u64, u64> = BTreeMap::new();
    for w in block_order.windows(2) {
        next_block.insert(w[0], w[1]);
    }

    // 5. Identify pure dispatcher blocks: (cmp_val, cond4, t_true, t_false)
    let mut disp_info: BTreeMap<u64, (u32, u32, u64, u64)> = BTreeMap::new();
    for (&b_va, b_ins) in &blocks {
        if b_ins.len() > 10 {
            continue;
        }
        let (last_pc, last_w) = b_ins[b_ins.len() - 1];
        if !is_b_cond(last_w) {
            continue;
        }
        let mut local_c: [Option<u64>; 32] = [None; 32];
        for (&r, &v) in &global_consts {
            local_c[r] = Some(v as u64);
        }
        let mut cmp_val: Option<u32> = None;
        let mut pure = true;
        for &(_, w) in &b_ins[..b_ins.len() - 1] {
            if let Some((rd, is64, val)) = decode_mov_const(w, &local_c) {
                if !is64 {
                    local_c[rd] = Some(val & 0xFFFF_FFFF);
                }
            } else if is_mov_w_reg_reg(w).is_some() {
                // Allow register-to-register shuffling
            } else if let Some((rn, imm_opt, rm_opt)) = is_cmp_w(w) {
                if !s_aliases.contains(&rn) {
                    pure = false;
                } else if let Some(imm) = imm_opt {
                    cmp_val = Some(imm);
                } else if let Some(rm) = rm_opt {
                    if let Some(v) = local_c[rm] {
                        cmp_val = Some(v as u32);
                    }
                }
            } else {
                pure = false;
            }
        }
        if pure {
            if let (Some(cval), Some(t_true), Some(&t_false)) = (
                cmp_val,
                decode_direct_branch_target(last_pc, last_w),
                next_block.get(&b_va),
            ) {
                let cond4 = last_w & 0xF;
                if eval_cond32(cond4, 0, 0).is_some() {
                    disp_info.insert(b_va, (cval, cond4, t_true, t_false));
                }
            }
        }
    }

    if disp_info.len() < 2 {
        return None;
    }

    // 6. Pick main dispatcher root with highest incoming edges from non-dispatcher blocks
    let mut in_from_real: BTreeMap<u64, usize> = BTreeMap::new();
    for (&b_va, b_ins) in &blocks {
        if disp_info.contains_key(&b_va) {
            continue;
        }
        let (last_pc, last_w) = b_ins[b_ins.len() - 1];
        if is_b_uncond(last_w) {
            if let Some(t) = decode_direct_branch_target(last_pc, last_w) {
                if disp_info.contains_key(&t) {
                    *in_from_real.entry(t).or_insert(0) += 1;
                }
            }
        }
    }
    let (&disp_root, &root_hits) = in_from_real.iter().max_by_key(|(_, &c)| c)?;
    if root_hits < 2 {
        return None;
    }

    let resolve_state = |state_val: u32| -> Option<u64> {
        let mut cur = disp_root;
        let mut seen = BTreeSet::new();
        for _ in 0..32 {
            if !seen.insert(cur) {
                return None;
            }
            if let Some(&(cval, cond4, tt, tf)) = disp_info.get(&cur) {
                let taken = eval_cond32(cond4, state_val, cval)?;
                cur = if taken { tt } else { tf };
            } else {
                return if cur >= f_start && cur < f_end && blocks.contains_key(&cur) {
                    Some(cur)
                } else {
                    None
                };
            }
        }
        None
    };

    // 7. Collect patches for real blocks jumping straight back to disp_root
    let mut patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut uncond_only_patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut uncond_cnt = 0usize;
    let mut csel_cnt = 0usize;

    for (&b_va, b_ins) in &blocks {
        if disp_info.contains_key(&b_va) || b_ins.len() < 2 {
            continue;
        }
        let (last_pc, last_w) = b_ins[b_ins.len() - 1];
        if !is_b_uncond(last_w) || decode_direct_branch_target(last_pc, last_w) != Some(disp_root) {
            continue;
        }

        let mut lregs: [Option<u64>; 32] = [None; 32];
        for (&r, &v) in &global_consts {
            lregs[r] = Some(v as u64);
        }
        lregs[31] = Some(0);
        let mut last_s_const: Option<u32> = None;
        let mut last_csel_s: Option<(usize, u64, u32, u32, u32)> = None;

        for (idx_i, &(pc, w)) in b_ins[..b_ins.len() - 1].iter().enumerate() {
            if let Some((rd, is64, val)) = decode_mov_const(w, &lregs) {
                let v = if is64 { val } else { val & 0xFFFF_FFFF };
                lregs[rd] = Some(v);
                if !is64 && s_aliases.contains(&rd) {
                    last_s_const = Some(v as u32);
                    last_csel_s = None;
                }
            } else if (w & 0xFFE0_0C00) == 0x1A80_0000 {
                // CSEL wD, w1, w2, cond (32-bit pure CSEL)
                let rd = (w & 0x1F) as usize;
                let r1 = ((w >> 5) & 0x1F) as usize;
                let r2 = ((w >> 16) & 0x1F) as usize;
                let cond4 = (w >> 12) & 0xF;
                if rd < 31 && s_aliases.contains(&rd) && eval_cond32(cond4, 0, 0).is_some() {
                    if let (Some(v1), Some(v2)) = (lregs[r1], lregs[r2]) {
                        last_csel_s = Some((idx_i, pc, cond4, v1 as u32, v2 as u32));
                        last_s_const = None;
                    } else {
                        last_csel_s = None;
                        last_s_const = None;
                    }
                } else if rd < 31 {
                    lregs[rd] = None;
                }
            } else if is_bl(w) || (w & 0xFFFF_FC1F) == 0xD63F_0000 {
                for r in 0..19 {
                    lregs[r] = None;
                }
                if s_reg < 19 {
                    last_s_const = None;
                    last_csel_s = None;
                }
            } else {
                let is_store = (w & 0x3B00_0000) == 0x3900_0000 && ((w >> 22) & 3) == 0;
                let is_stp = (w & 0x3E40_0000) == 0x2800_0000;
                let is_flag = (w & 0x1F00_001F) == 0x1100_001F || (w & 0x1F00_001F) == 0x1200_001F;
                if !is_store && !is_stp && !is_flag && is_cmp_w(w).is_none() && w != NOP {
                    let rd = (w & 0x1F) as usize;
                    if rd < 31 {
                        lregs[rd] = None;
                        if s_aliases.contains(&rd) {
                            last_s_const = None;
                            last_csel_s = None;
                        }
                    }
                }
            }
        }

        // Case 1: Unconditional constant state transition
        if let Some(sv) = last_s_const {
            if let Some(tgt) = resolve_state(sv) {
                if tgt != b_va {
                    if let Some(b_enc) = encode_b(last_pc, tgt) {
                        let bytes = b_enc.to_le_bytes().to_vec();
                        patches.push((last_pc, bytes.clone()));
                        uncond_only_patches.push((last_pc, bytes));
                        uncond_cnt += 1;
                    }
                }
            }
        } else if let Some((idx_i, csel_va, cond4, v1, v2)) = last_csel_s {
            // Case 2: Contiguous CSEL wS, wT, wF, cond; B disp_root
            // Guard: only overwrite CSEL if neither target block immediately compares `s_aliases`
            // (protects nested sub-dispatchers that re-read `wS`!).
            if idx_i == b_ins.len() - 2 && !internal_targets.contains(&last_pc) {
                if let (Some(tt), Some(tf)) = (resolve_state(v1), resolve_state(v2)) {
                    let target_rereads_s = [tt, tf].iter().any(|tva| {
                        blocks
                            .get(tva)
                            .map(|tb| {
                                tb.iter().take(6).any(|&(_, tw)| {
                                    is_cmp_w(tw)
                                        .map(|(rn, _, _)| s_aliases.contains(&rn))
                                        .unwrap_or(false)
                                })
                            })
                            .unwrap_or(false)
                    });
                    if !target_rereads_s {
                        if let (Some(bcond), Some(buncond)) =
                            (encode_b_cond(csel_va, tt, cond4), encode_b(last_pc, tf))
                        {
                            let mut payload = Vec::with_capacity(8);
                            payload.extend_from_slice(&bcond.to_le_bytes());
                            payload.extend_from_slice(&buncond.to_le_bytes());
                            patches.push((csel_va, payload));
                            csel_cnt += 1;
                        }
                    }
                }
            }
        }
    }

    if patches.is_empty() {
        None
    } else {
        Some(CffFuncPatches {
            func_va: f_start,
            patches,
            uncond_only_patches,
            uncond_cnt,
            csel_cnt,
        })
    }
}

pub fn collect_cff_patches(elf: &Elf64, folded_raw: &[u8]) -> Vec<CffFuncPatches> {
    let Some(text) = elf.section(".text") else {
        return Vec::new();
    };
    let tv = text.sh_addr;
    let te = tv + text.sh_size;
    let mut out = Vec::new();
    for f in &elf.fdes {
        if f.start < tv || f.start >= te || f.size < 120 {
            continue;
        }
        let Some(fo) = elf.va_to_offset(f.start) else {
            continue;
        };
        if let Some(fp) = collect_cff_for_func(folded_raw, f.start, f.end, fo) {
            out.push(fp);
        }
    }
    out
}

pub fn apply_cff_patches(elf: &Elf64, patches: &[(u64, Vec<u8>)], buf: &mut [u8]) {
    for (va, payload) in patches {
        if let Some(o) = elf.va_to_offset(*va) {
            if o + payload.len() <= buf.len() {
                buf[o..o + payload.len()].copy_from_slice(payload);
            }
        }
    }
}

pub fn run_deflat_patch(elf: &Elf64, elf_name: &str, out_path: &str) {
    let mut buf = elf.data.clone();
    let opaque = fold_opaque_predicates(elf, &mut buf);
    let folded_raw = buf.clone();
    let funcs = collect_cff_patches(elf, &folded_raw);
    let mut uncond = 0usize;
    let mut csel = 0usize;
    for fp in &funcs {
        apply_cff_patches(elf, &fp.patches, &mut buf);
        uncond += fp.uncond_cnt;
        csel += fp.csel_cnt;
    }
    if let Some(parent) = std::path::Path::new(out_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(out_path, &buf).expect("failed to write deflat-patched SO");
    println!(
        "[{}] opaque_folded={}  funcs_deflattened={}  uncond_edges={}  csel_edges={}  total_patches={} -> {}",
        elf_name,
        opaque,
        funcs.len(),
        uncond,
        csel,
        opaque + uncond + csel,
        out_path
    );
}
