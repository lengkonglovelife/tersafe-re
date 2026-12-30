//! Pure-Rust OLLVM / MBA opaque predicate folder (classical BCF + 72-vector 64-bit bit-vector
//! algebraic equivalence evaluator) and single/dual-state CFF deflattening binary patcher.

use crate::arm64::{
    decode_bitmask_imm, decode_direct_branch_target, decode_mov_const, encode_b, encode_b_cond,
    encode_mov_w, eval_cond32, is_b_cond, is_b_uncond, is_bl, is_br, NOP, RET,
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

fn eval_nzcv_cond(cond: u32, n: bool, z: bool, c: bool, v: bool) -> Option<bool> {
    match cond & 0xF {
        0x0 => Some(z),              // EQ
        0x1 => Some(!z),             // NE
        0x2 => Some(c),              // CS / HS
        0x3 => Some(!c),             // CC / LO
        0x4 => Some(n),              // MI
        0x5 => Some(!n),             // PL
        0x6 => Some(v),              // VS
        0x7 => Some(!v),             // VC
        0x8 => Some(c && !z),        // HI
        0x9 => Some(!c || z),        // LS
        0xA => Some(n == v),         // GE
        0xB => Some(n != v),         // LT
        0xC => Some(!z && (n == v)), // GT
        0xD => Some(z || (n != v)),  // LE
        _ => None,
    }
}

fn add_with_flags(sf: u32, a: u64, b: u64, is_sub: bool) -> (u64, (bool, bool, bool, bool)) {
    if sf == 0 {
        let a32 = a as u32;
        let b32 = b as u32;
        if is_sub {
            let (res, borrow) = a32.overflowing_sub(b32);
            let (_, ovf) = (a32 as i32).overflowing_sub(b32 as i32);
            (res as u64, ((res >> 31) != 0, res == 0, !borrow, ovf))
        } else {
            let (res, carry) = a32.overflowing_add(b32);
            let (_, ovf) = (a32 as i32).overflowing_add(b32 as i32);
            (res as u64, ((res >> 31) != 0, res == 0, carry, ovf))
        }
    } else if is_sub {
        let (res, borrow) = a.overflowing_sub(b);
        let (_, ovf) = (a as i64).overflowing_sub(b as i64);
        (res, ((res >> 63) != 0, res == 0, !borrow, ovf))
    } else {
        let (res, carry) = a.overflowing_add(b);
        let (_, ovf) = (a as i64).overflowing_add(b as i64);
        (res, ((res >> 63) != 0, res == 0, carry, ovf))
    }
}

fn shift_reg_val(sf: u32, val: u64, sh_type: u32, sh_amt: u32) -> u64 {
    if sf == 0 {
        let v = val as u32;
        let amt = sh_amt & 31;
        let r = match sh_type & 3 {
            0 => v.wrapping_shl(amt),
            1 => v.wrapping_shr(amt),
            2 => ((v as i32).wrapping_shr(amt)) as u32,
            _ => v.rotate_right(amt),
        };
        r as u64
    } else {
        let amt = sh_amt & 63;
        match sh_type & 3 {
            0 => val.wrapping_shl(amt),
            1 => val.wrapping_shr(amt),
            2 => ((val as i64).wrapping_shr(amt)) as u64,
            _ => val.rotate_right(amt),
        }
    }
}

#[derive(Clone, Copy)]
struct SliceClassification {
    valid_pure_alu: bool,
    sets_flags: bool,
    has_bitwise_mix: bool,
    has_arith_mix: bool,
}

/// Inspect a straight-line instruction slice `[start..end)` (ending right before `B.cond` or `CSEL`)
/// to verify it consists solely of side-effect-free integer ALU instructions and exhibits
/// Mixed Boolean-Arithmetic (MBA) structure (combining bitwise logic AND arithmetic on registers).
fn classify_mba_alu_slice(slice: &[u32]) -> SliceClassification {
    let mut sets_flags = false;
    let mut has_bitwise_mix = false;
    let mut has_arith_mix = false;

    for &w in slice {
        if w == NOP {
            continue;
        }
        // Reject branches, calls, loads, stores, system instructions
        if is_b_uncond(w)
            || is_b_cond(w)
            || is_bl(w)
            || is_br(w)
            || w == RET
            || (w & 0x7C00_0000) == 0x3400_0000
            || (w & 0x1A00_0000) == 0x1800_0000
            || (w & 0x0A00_0000) == 0x0800_0000
        {
            return SliceClassification {
                valid_pure_alu: false,
                sets_flags: false,
                has_bitwise_mix: false,
                has_arith_mix: false,
            };
        }

        // Shifted-register logical: AND / BIC / ORR / ORN / EOR / EON / ANDS / BICS
        if (w & 0x1F00_0000) == 0x0A00_0000 {
            let opc = (w >> 29) & 3;
            let n_inv = (w >> 21) & 1;
            let rn = (w >> 5) & 0x1F;
            // Plain `MOV rd, rm` is `ORR rd, xzr, rm` (opc=1, n_inv=0, rn=31)
            if !(opc == 1 && n_inv == 0 && rn == 31) {
                has_bitwise_mix = true;
            }
            if opc == 3 {
                sets_flags = true;
            }
            continue;
        }
        // Immediate logical: AND / ORR / EOR / ANDS (bitmask imm)
        if (w & 0x1F80_0000) == 0x1200_0000 {
            has_bitwise_mix = true;
            if ((w >> 29) & 3) == 3 {
                sets_flags = true;
            }
            continue;
        }
        // Shifted-register ADD / ADDS / SUB / SUBS
        if (w & 0x1F20_0000) == 0x0B00_0000 {
            let rd = w & 0x1F;
            let s_bit = (w >> 29) & 1;
            if s_bit == 1 {
                sets_flags = true;
            }
            if rd != 31 {
                has_arith_mix = true;
            }
            continue;
        }
        // Immediate ADD / ADDS / SUB / SUBS
        if (w & 0x1F80_0000) == 0x1100_0000 {
            let rd = w & 0x1F;
            let s_bit = (w >> 29) & 1;
            if s_bit == 1 {
                sets_flags = true;
            }
            if rd != 31 {
                has_arith_mix = true;
            }
            continue;
        }
        // MADD / MSUB / MUL (`0x1B00_0000`)
        if (w & 0x7FE0_0000) == 0x1B00_0000 {
            has_arith_mix = true;
            continue;
        }
        // MOVZ / MOVN / MOVK (`0x1280_0000`)
        if (w & 0x1F80_0000) == 0x1280_0000 {
            continue;
        }
        // UBFM / SBFM (LSL / LSR / ASR imm)
        if (w & 0x5F80_0000) == 0x1300_0000 {
            continue;
        }
        // Anything else is outside our pure integer ALU subset
        return SliceClassification {
            valid_pure_alu: false,
            sets_flags: false,
            has_bitwise_mix: false,
            has_arith_mix: false,
        };
    }

    SliceClassification {
        valid_pure_alu: true,
        sets_flags,
        has_bitwise_mix,
        has_arith_mix,
    }
}

/// Concrete 64-bit ARM64 integer ALU slice evaluator for a single input register assignment.
fn eval_alu_slice_once(slice: &[u32], init_regs: &[u64; 32]) -> Option<(bool, bool, bool, bool)> {
    let mut regs = *init_regs;
    regs[31] = 0;
    let mut nzcv: Option<(bool, bool, bool, bool)> = None;

    for &w in slice {
        if w == NOP {
            continue;
        }
        let sf = (w >> 31) & 1;
        let mask = if sf == 0 { 0xFFFF_FFFF } else { u64::MAX };
        let rd = (w & 0x1F) as usize;
        let rn = ((w >> 5) & 0x1F) as usize;
        let rm = ((w >> 16) & 0x1F) as usize;
        let vn = if rn == 31 { 0 } else { regs[rn] & mask };
        let vm = if rm == 31 { 0 } else { regs[rm] & mask };

        if (w & 0x1F00_0000) == 0x0A00_0000 {
            let opc = (w >> 29) & 3;
            let n_inv = ((w >> 21) & 1) == 1;
            let sh_type = (w >> 22) & 3;
            let sh_amt = (w >> 10) & 0x3F;
            let mut op2 = shift_reg_val(sf, vm, sh_type, sh_amt);
            if n_inv {
                op2 = (!op2) & mask;
            }
            let res = match opc {
                0 | 3 => (vn & op2) & mask,
                1 => (vn | op2) & mask,
                2 => (vn ^ op2) & mask,
                _ => return None,
            };
            if rd < 31 {
                regs[rd] = res;
            }
            if opc == 3 {
                let n_flag = if sf == 0 {
                    ((res as u32) >> 31) != 0
                } else {
                    (res >> 63) != 0
                };
                nzcv = Some((n_flag, res == 0, false, false));
            }
        } else if (w & 0x1F80_0000) == 0x1200_0000 {
            let opc = (w >> 29) & 3;
            let n_bit = (w >> 22) & 1;
            let immr = (w >> 16) & 0x3F;
            let imms = (w >> 10) & 0x3F;
            let bmask = decode_bitmask_imm(sf, n_bit, immr, imms)? & mask;
            let res = match opc {
                0 | 3 => (vn & bmask) & mask,
                1 => (vn | bmask) & mask,
                2 => (vn ^ bmask) & mask,
                _ => return None,
            };
            if rd < 31 {
                regs[rd] = res;
            }
            if opc == 3 {
                let n_flag = if sf == 0 {
                    ((res as u32) >> 31) != 0
                } else {
                    (res >> 63) != 0
                };
                nzcv = Some((n_flag, res == 0, false, false));
            }
        } else if (w & 0x1F20_0000) == 0x0B00_0000 {
            let is_sub = ((w >> 30) & 1) == 1;
            let s_bit = ((w >> 29) & 1) == 1;
            let sh_type = (w >> 22) & 3;
            let sh_amt = (w >> 10) & 0x3F;
            let op2 = shift_reg_val(sf, vm, sh_type, sh_amt);
            let (res, flags) = add_with_flags(sf, vn, op2, is_sub);
            if rd < 31 {
                regs[rd] = res & mask;
            }
            if s_bit {
                nzcv = Some(flags);
            }
        } else if (w & 0x1F80_0000) == 0x1100_0000 {
            let is_sub = ((w >> 30) & 1) == 1;
            let s_bit = ((w >> 29) & 1) == 1;
            let sh = ((w >> 22) & 1) * 12;
            let imm12 = (((w >> 10) & 0xFFF) as u64) << sh;
            let (res, flags) = add_with_flags(sf, vn, imm12, is_sub);
            if rd < 31 {
                regs[rd] = res & mask;
            }
            if s_bit {
                nzcv = Some(flags);
            }
        } else if (w & 0x7FE0_0000) == 0x1B00_0000 {
            let ra = ((w >> 10) & 0x1F) as usize;
            let va = if ra == 31 { 0 } else { regs[ra] & mask };
            let is_msub = ((w >> 15) & 1) == 1;
            let prod = vn.wrapping_mul(vm);
            let res = if is_msub {
                va.wrapping_sub(prod)
            } else {
                va.wrapping_add(prod)
            };
            if rd < 31 {
                regs[rd] = res & mask;
            }
        } else if (w & 0x1F80_0000) == 0x1280_0000 {
            let opc = (w >> 29) & 3;
            let hw = ((w >> 21) & 3) * 16;
            let imm16 = ((w >> 5) & 0xFFFF) as u64;
            if rd < 31 {
                let res = match opc {
                    0 => (!(imm16 << hw)) & mask,
                    2 => (imm16 << hw) & mask,
                    3 => ((regs[rd] & !(0xFFFFu64 << hw)) | (imm16 << hw)) & mask,
                    _ => return None,
                };
                regs[rd] = res;
            }
        } else if (w & 0x5F80_0000) == 0x1300_0000 {
            let is_sig = ((w >> 30) & 1) == 0;
            let immr = (w >> 16) & 0x3F;
            let imms = (w >> 10) & 0x3F;
            let width = if sf == 1 { 64u32 } else { 32u32 };
            if immr >= width || imms >= width {
                return None;
            }
            let res = if imms >= immr {
                let len = imms - immr + 1;
                let extracted = if len == 64 {
                    vn
                } else {
                    (vn >> immr) & ((1u64 << len) - 1)
                };
                if is_sig && len < 64 && ((extracted >> (len - 1)) & 1) == 1 {
                    (extracted | (!0u64 << len)) & mask
                } else {
                    extracted & mask
                }
            } else {
                let lshift = width - immr;
                let len = imms + 1;
                let low = if len == 64 {
                    vn
                } else {
                    vn & ((1u64 << len) - 1)
                };
                (low << lshift) & mask
            };
            if rd < 31 {
                regs[rd] = res;
            }
        } else {
            return None;
        }
    }

    nzcv
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Evaluate `slice` with `cond` across 72 deterministic vectors (8 algebraic boundary vectors +
/// 64 SplitMix64 pseudo-random 64-bit register vectors). Returns `Some(true)` if tautologically
/// true, `Some(false)` if tautologically false, or `None` if input-dependent.
fn evaluate_mba_invariant_cond(slice: &[u32], cond: u32) -> Option<bool> {
    let cls = classify_mba_alu_slice(slice);
    if !cls.valid_pure_alu || !cls.sets_flags || !(cls.has_bitwise_mix && cls.has_arith_mix) {
        return None;
    }

    const BOUNDARIES: [u64; 8] = [
        0,
        1,
        u64::MAX,
        0x7FFF_FFFF_FFFF_FFFF,
        0x8000_0000_0000_0000,
        0x5555_5555_5555_5555,
        0xAAAA_AAAA_AAAA_AAAA,
        0x0000_0000_8000_0001,
    ];

    let mut expected: Option<bool> = None;
    let mut all_z_zero_ident = true;
    let mut seed = 0x2026_1230_A5A5_5A5Au64;

    for trial in 0..72usize {
        let mut regs = [0u64; 32];
        if trial == 0 {
            // Exact all-zero register assignment
        } else if let Some(&b) = BOUNDARIES.get(trial) {
            for (ri, slot) in regs.iter_mut().take(31).enumerate() {
                *slot = b.rotate_left((ri as u32) * 3) ^ (ri as u64);
            }
        } else {
            for slot in regs.iter_mut().take(31) {
                *slot = splitmix64(&mut seed);
            }
        }
        let (n, z, c, v) = eval_alu_slice_once(slice, &regs)?;
        if !z {
            all_z_zero_ident = false;
        }
        let out = eval_nzcv_cond(cond, n, z, c, v)?;
        match expected {
            None => expected = Some(out),
            Some(prev) if prev != out => return None,
            _ => {}
        }
    }
    // One-sided Schwartz-Zippel soundness gate: random 64-bit sampling proves polynomial zero-identity
    // (`LHS - RHS === 0` or `LHS & MASK === 0`, i.e. `Z == true` across all 72 vectors) with error <= 2^-64,
    // while preventing random non-collision (`expr1 != expr2`) from folding input-dependent `NE`/`HI`/`GT` branches.
    if !all_z_zero_ident {
        return None;
    }
    expected
}

/// Fold OLLVM BCF opaque predicates AND 64-bit MBA invariant opaque predicates in-place.
pub fn fold_opaque_predicates(elf: &Elf64, buf: &mut [u8]) -> usize {
    let mut folded = 0usize;

    for (tv, _, tsz) in elf.exec_ranges() {
        let te = tv.saturating_add(tsz as u64);
        for f in &elf.fdes {
            if f.start < tv || f.start >= te || f.size < 20 {
                continue;
            }
            let Some(fo) = elf.va_to_offset(f.start) else {
                continue;
            };
            let n = (f.size as usize) / 4;
            if n < 4 || fo.saturating_add(n * 4) > elf.data.len() {
                continue;
            }

            // Collect intra-function branch targets so we never slice across basic-block join points
            let mut join_indices = BTreeSet::new();
            join_indices.insert(0usize);
            let mut fn_insns = Vec::with_capacity(n);
            for i in 0..n {
                let w = r_u32(&elf.data, fo + i * 4);
                let pc = f.start + (i as u64) * 4;
                if let Some(t) = decode_direct_branch_target(pc, w) {
                    if t >= f.start && t < f.end && ((t - f.start) & 3) == 0 {
                        join_indices.insert(((t - f.start) / 4) as usize);
                    }
                }
                if (is_b_uncond(w) || is_b_cond(w) || is_br(w) || w == RET) && i + 1 < n {
                    join_indices.insert(i + 1);
                }
                fn_insns.push(w);
            }

            let mut patched_idx = BTreeSet::new();

            // Pass 1: Classical OLLVM 5-instruction `x*(x-1) & 1 == 0` BCF template
            if n >= 5 {
                for i in 0..=(n - 5) {
                    let i0 = fn_insns[i];
                    let i1 = fn_insns[i + 1];
                    let i2 = fn_insns[i + 2];
                    let i3 = fn_insns[i + 3];
                    let i4 = fn_insns[i + 4];

                    if (i0 & 0xFFFF_FC00) != 0x5100_0400 {
                        continue;
                    }
                    let ra = i0 & 0x1F;
                    let rb = (i0 >> 5) & 0x1F;
                    if ra >= 31 || rb >= 31 {
                        continue;
                    }
                    if (i1 & 0xFFE0_FC00) != 0x1B00_7C00 {
                        continue;
                    }
                    let rc = i1 & 0x1F;
                    let m1 = (i1 >> 5) & 0x1F;
                    let m2 = (i1 >> 16) & 0x1F;
                    if rc >= 31 || !((m1 == ra && m2 == rb) || (m1 == rb && m2 == ra)) {
                        continue;
                    }
                    if (i2 & 0xFFFF_FC1F) != 0x7200_001F || ((i2 >> 5) & 0x1F) != rc {
                        continue;
                    }
                    let is_ccmp_imm = (i3 & 0xFFE0_0C10) == 0x7A40_0800;
                    let is_ccmp_reg = (i3 & 0xFFE0_0C10) == 0x7A40_0000;
                    if !is_ccmp_imm && !is_ccmp_reg {
                        continue;
                    }
                    let ccmp_cond = (i3 >> 12) & 0xF;
                    let nzcv = i3 & 0xF;
                    if ccmp_cond != 1 || nzcv != 8 {
                        continue;
                    }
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
                            patched_idx.insert(i + 4);
                            folded += 1;
                        }
                    }
                }
            }

            // Pass 2: 72-vector 64-bit MBA algebraic equivalence folder for B.cond and CSEL
            let mut bb_start = 0usize;
            for i in 0..n {
                if join_indices.contains(&i) {
                    bb_start = i;
                }
                if patched_idx.contains(&i) || i < bb_start + 3 {
                    continue;
                }
                let w = fn_insns[i];
                let pc = f.start + (i as u64) * 4;

                let cond_opt = if is_b_cond(w) {
                    Some((w & 0xF, true))
                } else if (w & 0x7FE0_0C00) == 0x1A80_0000 && (w & 0x1F) < 31 {
                    Some(((w >> 12) & 0xF, false))
                } else {
                    None
                };
                let Some((cond, is_branch)) = cond_opt else {
                    continue;
                };

                // Try longest pure-ALU suffix of the current basic block first (up to 14 instructions)
                // so intermediate MBA sub-expressions (`EOR`, `AND`, `ORR`) are included rather than treated as free inputs.
                let min_s = bb_start.max(i.saturating_sub(14));
                let mut inv_res = None;
                for s in min_s..=(i - 3) {
                    if let Some(val) = evaluate_mba_invariant_cond(&fn_insns[s..i], cond) {
                        inv_res = Some(val);
                        break;
                    }
                }
                let Some(always_true) = inv_res else {
                    continue;
                };

                let patch_word = if is_branch {
                    if always_true {
                        decode_direct_branch_target(pc, w).and_then(|tgt| encode_b(pc, tgt))
                    } else {
                        Some(NOP)
                    }
                } else {
                    let sf = (w >> 31) & 1;
                    let rd = w & 0x1F;
                    let rn = (w >> 5) & 0x1F;
                    let rm = (w >> 16) & 0x1F;
                    let chosen = if always_true { rn } else { rm };
                    let mov_opc = if sf == 1 { 0xAA00_03E0 } else { 0x2A00_03E0 };
                    Some(mov_opc | (chosen << 16) | rd)
                };

                if let Some(pw) = patch_word {
                    let p = fo + i * 4;
                    if p + 4 <= buf.len() {
                        buf[p..p + 4].copy_from_slice(&pw.to_le_bytes());
                        patched_idx.insert(i);
                        folded += 1;
                    }
                }
            }
        }
    }
    folded
}

fn is_cmp_w(insn: u32) -> Option<(usize, Option<u32>, Option<usize>)> {
    if (insn & 0xFF80_001F) == 0x7100_001F {
        let rn = ((insn >> 5) & 0x1F) as usize;
        let sh = ((insn >> 22) & 1) * 12;
        let imm = ((insn >> 10) & 0xFFF) << sh;
        if rn < 31 {
            return Some((rn, Some(imm), None));
        }
    }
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

type PatchEdit = (u64, Vec<u8>);
type CffStateCollect = (Vec<PatchEdit>, Vec<PatchEdit>, usize, usize);

fn collect_cff_for_state_reg(
    blocks: &BTreeMap<u64, Vec<(u64, u32)>>,
    insns: &[(u64, u32)],
    internal_targets: &BTreeSet<u64>,
    f_start: u64,
    f_end: u64,
    s_reg: usize,
) -> Option<CffStateCollect> {
    let mut regs: [Option<u64>; 32] = [None; 32];
    let mut global_consts: BTreeMap<usize, u32> = BTreeMap::new();
    let mut ambig = BTreeSet::new();
    for &(_, w) in insns {
        if let Some((rd, is64, val)) = decode_mov_const(w, &regs) {
            if !is64 {
                let v32 = val as u32;
                regs[rd] = Some(v32 as u64);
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
            if (19..=28).contains(&rd)
                && !is_store
                && !is_branch
                && is_cmp_w(w).is_none()
                && w != NOP
            {
                ambig.insert(rd);
            }
        }
    }
    for r in ambig {
        global_consts.remove(&r);
    }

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

    let mut disp_info: BTreeMap<u64, (u32, u32, u64, u64)> = BTreeMap::new();
    for (&b_va, b_ins) in blocks {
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

    let mut in_from_real: BTreeMap<u64, usize> = BTreeMap::new();
    for (&b_va, b_ins) in blocks {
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

    let mut patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut uncond_only_patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut uncond_cnt = 0usize;
    let mut csel_cnt = 0usize;

    for (&b_va, b_ins) in blocks {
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
            } else if (w & 0xBF80_0000) == 0x1100_0000 && (w & 0x1F) < 31 {
                // Constant 32-bit ADD/SUB immediate state update: `ADD/SUB wD, wN, #imm12`
                let is_sub = ((w >> 30) & 1) == 1;
                let rd = (w & 0x1F) as usize;
                let rn = ((w >> 5) & 0x1F) as usize;
                let sh = ((w >> 22) & 1) * 12;
                let imm = ((w >> 10) & 0xFFF) << sh;
                if let Some(base) = lregs[rn].map(|x| x as u32) {
                    let nv = if is_sub {
                        base.wrapping_sub(imm)
                    } else {
                        base.wrapping_add(imm)
                    };
                    lregs[rd] = Some(nv as u64);
                    if s_aliases.contains(&rd) {
                        last_s_const = Some(nv);
                        last_csel_s = None;
                    }
                } else {
                    lregs[rd] = None;
                    if s_aliases.contains(&rd) {
                        last_s_const = None;
                        last_csel_s = None;
                    }
                }
            } else if (w & 0xFFE0_0C00) == 0x1A80_0000 {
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
                for slot in lregs.iter_mut().take(19) {
                    *slot = None;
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
        Some((patches, uncond_only_patches, uncond_cnt, csel_cnt))
    }
}

/// Analyze a single function for single- or dual-state OLLVM CFF dispatcher patterns.
fn collect_cff_for_func(raw: &[u8], f_start: u64, f_end: u64, fo: usize) -> Option<CffFuncPatches> {
    let n = ((f_end.saturating_sub(f_start)) as usize) / 4;
    if n < 12 || fo.saturating_add(n * 4) > raw.len() {
        return None;
    }

    let mut insns = Vec::with_capacity(n.min((raw.len() - fo) / 4));
    for i in 0..n {
        insns.push((f_start + (i as u64) * 4, r_u32(raw, fo + i * 4)));
    }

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

    if leaders.len() < 6 {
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

    // Rank top-2 32-bit CMP state registers (handles dual-dispatcher / nested two-state CFF)
    let mut cmp_cnt = [0usize; 32];
    for &(_, w) in &insns {
        if let Some((rn, _, _)) = is_cmp_w(w) {
            cmp_cnt[rn] += 1;
        }
    }
    let mut ranked: Vec<(usize, usize)> = cmp_cnt
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, c)| c >= 3)
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if ranked.is_empty() {
        return None;
    }

    let mut merged_patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut merged_uncond: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut seen_patch_vas = BTreeSet::new();
    let mut total_uncond = 0usize;
    let mut total_csel = 0usize;

    for &(s_reg, _) in ranked.iter().take(2) {
        if let Some((ps, ups, uc, cc)) =
            collect_cff_for_state_reg(&blocks, &insns, &internal_targets, f_start, f_end, s_reg)
        {
            for (va, bytes) in ps {
                let conflict =
                    (0..(bytes.len() / 4)).any(|k| seen_patch_vas.contains(&(va + (k as u64) * 4)));
                if !conflict {
                    for k in 0..(bytes.len() / 4) {
                        seen_patch_vas.insert(va + (k as u64) * 4);
                    }
                    if bytes.len() == 4 {
                        total_uncond += 1;
                    } else {
                        total_csel += 1;
                    }
                    merged_patches.push((va, bytes));
                }
            }
            for (va, bytes) in ups {
                if !merged_uncond.iter().any(|(uva, _)| *uva == va) {
                    merged_uncond.push((va, bytes));
                }
            }
            let _ = (uc, cc);
        }
    }

    if merged_patches.is_empty() {
        None
    } else {
        Some(CffFuncPatches {
            func_va: f_start,
            patches: merged_patches,
            uncond_only_patches: merged_uncond,
            uncond_cnt: total_uncond,
            csel_cnt: total_csel,
        })
    }
}

pub fn collect_cff_patches(elf: &Elf64, folded_raw: &[u8]) -> Vec<CffFuncPatches> {
    let mut out = Vec::new();
    for (tv, _, tsz) in elf.exec_ranges() {
        let te = tv.saturating_add(tsz as u64);
        for f in &elf.fdes {
            if f.start < tv || f.start >= te || f.size < 100 {
                continue;
            }
            let Some(fo) = elf.va_to_offset(f.start) else {
                continue;
            };
            if let Some(fp) = collect_cff_for_func(folded_raw, f.start, f.end, fo) {
                out.push(fp);
            }
        }
    }
    out
}

pub fn apply_cff_patches(elf: &Elf64, patches: &[(u64, Vec<u8>)], buf: &mut [u8]) {
    for (va, payload) in patches {
        if let Some(o) = elf.va_to_offset(*va) {
            if o.saturating_add(payload.len()) <= buf.len() {
                buf[o..o + payload.len()].copy_from_slice(payload);
            }
        }
    }
}

pub fn run_deflat_patch(elf: &Elf64, elf_name: &str, out_path: &str) -> Result<(), String> {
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
    crate::cli::atomic_write_bytes(std::path::Path::new(out_path), &buf)?;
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mba_bitvec_folder_folds_algebraic_identity_and_preserves_normal_branch() {
        // MBA identity: `(x0 ^ x1) + ((x0 & x1) << 1) == (x0 + x1)` is ALWAYS TRUE for all 64-bit x0, x1!
        //   EOR  x2, x0, x1         (0xCA01_0002)
        //   AND  x3, x0, x1         (0x8A01_0003)
        //   ADD  x4, x2, x3, lsl #1 (0x8B03_0444)
        //   ADD  x5, x0, x1         (0x8B01_0005)
        //   SUBS xzr, x4, x5        (0xEB05_009F) -> CMP x4, x5
        let mba_slice = [
            0xCA01_0002u32,
            0x8A01_0003,
            0x8B03_0444,
            0x8B01_0005,
            0xEB05_009F,
        ];
        assert_eq!(evaluate_mba_invariant_cond(&mba_slice, 0x0), Some(true)); // EQ -> always true
        assert_eq!(evaluate_mba_invariant_cond(&mba_slice, 0x1), Some(false)); // NE -> always false

        // Non-identity (mutated shift `lsl #2`): input-dependent, MUST return None!
        let non_ident = [
            0xCA01_0002u32,
            0x8A01_0003,
            0x8B03_0844,
            0x8B01_0005,
            0xEB05_009F,
        ];
        assert_eq!(evaluate_mba_invariant_cond(&non_ident, 0x0), None);
        assert_eq!(evaluate_mba_invariant_cond(&non_ident, 0x1), None);
    }

    #[test]
    fn test_fold_opaque_predicates_rewrites_mba_bcond_in_raw_image() {
        let mut code = Vec::new();
        // Function @ 0x10000:
        //   STP x29, x30, [sp, #-16]!
        //   EOR x2, x0, x1
        //   AND x3, x0, x1
        //   ADD x4, x2, x3, lsl #1
        //   ADD x5, x0, x1
        //   CMP x4, x5
        //   B.NE +8 (tautologically FALSE -> must fold to NOP!)
        //   LDP x29, x30, [sp], #16
        //   RET
        for w in [
            0xA9BF_7BFDu32,
            0xCA01_0002,
            0x8A01_0003,
            0x8B03_0444,
            0x8B01_0005,
            0xEB05_009F,
            0x5400_0041, // B.NE +8
            0xA8C1_7BFD,
            0xD65F_03C0,
        ] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::from_raw_arm64(code, 0x10000).unwrap();
        let mut patched = elf.data.clone();
        let n = fold_opaque_predicates(&elf, &mut patched);
        assert_eq!(n, 1);
        assert_eq!(r_u32(&patched, 6 * 4), NOP);
    }
}
