//! Zero-dependency AArch64 instruction decoding, encoding, and condition evaluation helpers.

pub const NOP: u32 = 0xD503_201F;
pub const RET: u32 = 0xD65F_03C0;

#[inline]
pub fn sign_extend(val: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return val as i64;
    }
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

/// ARMv8-A `DecodeBitMasks(N, imms, immr, immediate=true)` returning `wmask`.
pub fn decode_bitmask_imm(sf: u32, n: u32, immr: u32, imms: u32) -> Option<u64> {
    let reg_size = if sf != 0 { 64u32 } else { 32u32 };
    let len_input = (n << 6) | ((!imms) & 0x3F);
    if len_input == 0 {
        return None;
    }
    let len = 31u32 - len_input.leading_zeros();
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    // Reserved when all S bits are 1
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    if esize > 64 {
        return None;
    }
    let welem: u64 = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let shift = r % esize;
    let mut rotated = if shift == 0 {
        welem
    } else if esize == 64 {
        welem.rotate_right(shift)
    } else {
        let emask = (1u64 << esize) - 1;
        ((welem >> shift) | (welem << (esize - shift))) & emask
    };
    if esize < 64 {
        let mut pat = rotated;
        let mut cur = esize;
        while cur < 64 {
            pat |= pat << cur;
            cur <<= 1;
        }
        rotated = pat;
    }
    if reg_size == 32 {
        Some(rotated & 0xFFFF_FFFF)
    } else {
        Some(rotated)
    }
}

/// Decode `MOVZ`, `MOVN`, `MOVK`, `ORR Rd, ZR, #imm`, and `ORR Rd, ZR, Rm` (`MOV` register).
/// Returns `(rd, is_64bit, value)`.
pub fn decode_mov_const(insn: u32, cur_regs: &[Option<u64>; 32]) -> Option<(usize, bool, u64)> {
    let sf = (insn >> 31) & 1;
    let is_64 = sf != 0;
    let mask = if is_64 { u64::MAX } else { 0xFFFF_FFFF };
    let rd = (insn & 0x1F) as usize;
    if rd == 31 {
        return None;
    }
    // MOVZ
    if (insn & 0x7F80_0000) == 0x5280_0000 {
        let hw = ((insn >> 21) & 0x3) * 16;
        if !is_64 && hw >= 32 {
            return None;
        }
        let imm16 = ((insn >> 5) & 0xFFFF) as u64;
        return Some((rd, is_64, (imm16 << hw) & mask));
    }
    // MOVN
    if (insn & 0x7F80_0000) == 0x1280_0000 {
        let hw = ((insn >> 21) & 0x3) * 16;
        if !is_64 && hw >= 32 {
            return None;
        }
        let imm16 = ((insn >> 5) & 0xFFFF) as u64;
        return Some((rd, is_64, (!(imm16 << hw)) & mask));
    }
    // MOVK
    if (insn & 0x7F80_0000) == 0x7280_0000 {
        let hw = ((insn >> 21) & 0x3) * 16;
        if !is_64 && hw >= 32 {
            return None;
        }
        let prev = cur_regs[rd]?;
        let imm16 = ((insn >> 5) & 0xFFFF) as u64;
        let clr = !(0xFFFFu64 << hw);
        return Some((rd, is_64, ((prev & clr) | (imm16 << hw)) & mask));
    }
    // ORR Rd, ZR, #bitmask (MOV immediate alias)
    if (insn & 0x7F80_0000) == 0x3200_0000 {
        let rn = ((insn >> 5) & 0x1F) as usize;
        if rn == 31 {
            let n = (insn >> 22) & 1;
            let immr = (insn >> 16) & 0x3F;
            let imms = (insn >> 10) & 0x3F;
            let val = decode_bitmask_imm(sf, n, immr, imms)?;
            return Some((rd, is_64, val & mask));
        }
    }
    // ORR Rd, ZR, Rm (MOV register alias)
    if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
        let rm = ((insn >> 16) & 0x1F) as usize;
        let v = if rm == 31 { Some(0) } else { cur_regs[rm] }?;
        return Some((rd, is_64, v & mask));
    }
    None
}

/// Decode `ADR` (`is_page = false`) or `ADRP` (`is_page = true`).
pub fn decode_adr_adrp(pc: u64, insn: u32) -> Option<(usize, bool, u64)> {
    let rd = (insn & 0x1F) as usize;
    if rd == 31 {
        return None;
    }
    if (insn & 0x9F00_0000) == 0x9000_0000 {
        let immlo = ((insn >> 29) & 0x3) as u64;
        let immhi = ((insn >> 5) & 0x7FFFF) as u64;
        let imm = sign_extend(((immhi << 2) | immlo) << 12, 33);
        let page = ((pc & !0xFFF) as i64).wrapping_add(imm) as u64;
        return Some((rd, true, page));
    }
    if (insn & 0x9F00_0000) == 0x1000_0000 {
        let immlo = ((insn >> 29) & 0x3) as u64;
        let immhi = ((insn >> 5) & 0x7FFFF) as u64;
        let imm = sign_extend((immhi << 2) | immlo, 21);
        let target = (pc as i64).wrapping_add(imm) as u64;
        return Some((rd, false, target));
    }
    None
}

#[inline]
pub fn encode_b(from: u64, to: u64) -> Option<u32> {
    let delta = (to as i64).wrapping_sub(from as i64);
    if (delta & 3) != 0 || !(-0x0800_0000..=0x07FF_FFFC).contains(&delta) {
        return None;
    }
    Some(0x1400_0000 | (((delta >> 2) as u32) & 0x03FF_FFFF))
}

#[inline]
pub fn encode_bl(from: u64, to: u64) -> Option<u32> {
    let delta = (to as i64).wrapping_sub(from as i64);
    if (delta & 3) != 0 || !(-0x0800_0000..=0x07FF_FFFC).contains(&delta) {
        return None;
    }
    Some(0x9400_0000 | (((delta >> 2) as u32) & 0x03FF_FFFF))
}

#[inline]
pub fn is_blr(insn: u32) -> bool {
    (insn & 0xFFFF_FC1F) == 0xD63F_0000
}

#[inline]
pub fn encode_b_cond(from: u64, to: u64, cond4: u32) -> Option<u32> {
    let delta = (to as i64).wrapping_sub(from as i64);
    if (delta & 3) != 0 || !(-0x10_0000..=0xF_FFFC).contains(&delta) {
        return None;
    }
    Some(0x5400_0000 | ((((delta >> 2) as u32) & 0x7_FFFF) << 5) | (cond4 & 0xF))
}

#[inline]
pub fn encode_mov_w(rd: u32, rm: u32) -> u32 {
    0x2A00_03E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)
}

#[inline]
pub fn is_br(insn: u32) -> bool {
    (insn & 0xFFFF_FC1F) == 0xD61F_0000
}

#[inline]
pub fn is_bl(insn: u32) -> bool {
    (insn & 0xFC00_0000) == 0x9400_0000
}

#[inline]
pub fn is_b_uncond(insn: u32) -> bool {
    (insn & 0xFC00_0000) == 0x1400_0000
}

#[inline]
pub fn is_b_cond(insn: u32) -> bool {
    (insn & 0xFF00_0010) == 0x5400_0000
}

#[inline]
pub fn decode_b_bl_target(pc: u64, insn: u32) -> Option<(bool, u64)> {
    let top = insn & 0xFC00_0000;
    if top == 0x9400_0000 || top == 0x1400_0000 {
        let imm = sign_extend((insn & 0x03FF_FFFF) as u64, 26);
        let target = (pc as i64).wrapping_add(imm * 4) as u64;
        return Some((top == 0x9400_0000, target));
    }
    None
}

#[inline]
pub fn decode_direct_branch_target(pc: u64, insn: u32) -> Option<u64> {
    if let Some((_, t)) = decode_b_bl_target(pc, insn) {
        if (insn & 0xFC00_0000) == 0x1400_0000 {
            return Some(t);
        }
        return None;
    }
    // B.<cond>
    if is_b_cond(insn) {
        let imm = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19);
        return Some((pc as i64).wrapping_add(imm * 4) as u64);
    }
    // CBZ / CBNZ
    if (insn & 0x7E00_0000) == 0x3400_0000 {
        let imm = sign_extend(((insn >> 5) & 0x7_FFFF) as u64, 19);
        return Some((pc as i64).wrapping_add(imm * 4) as u64);
    }
    // TBZ / TBNZ
    if (insn & 0x7E00_0000) == 0x3600_0000 {
        let imm = sign_extend(((insn >> 5) & 0x3FFF) as u64, 14);
        return Some((pc as i64).wrapping_add(imm * 4) as u64);
    }
    None
}

#[allow(dead_code)]
pub fn cond_name_lower(cond4: u32) -> &'static str {
    match cond4 & 0xF {
        0 => "eq",
        1 => "ne",
        2 => "cs",
        3 => "cc",
        4 => "mi",
        5 => "pl",
        6 => "vs",
        7 => "vc",
        8 => "hi",
        9 => "ls",
        10 => "ge",
        11 => "lt",
        12 => "gt",
        13 => "le",
        14 => "al",
        _ => "nv",
    }
}

pub fn eval_cond32(cond4: u32, lhs: u32, rhs: u32) -> Option<bool> {
    let sl = lhs as i32;
    let sr = rhs as i32;
    match cond4 & 0xF {
        0 => Some(lhs == rhs),
        1 => Some(lhs != rhs),
        2 => Some(lhs >= rhs),
        3 => Some(lhs < rhs),
        8 => Some(lhs > rhs),
        9 => Some(lhs <= rhs),
        10 => Some(sl >= sr),
        11 => Some(sl < sr),
        12 => Some(sl > sr),
        13 => Some(sl <= sr),
        14 => Some(true),
        _ => None,
    }
}

/// Evaluate 32-bit/64-bit `ADD/SUB/ORR/EOR/AND/BIC/ORN/LSL/LSR` logical immediate or shifted register ops.
pub fn eval_logical_imm(insn: u32, cur_regs: &[Option<u64>; 32]) -> Option<(usize, bool, u64)> {
    let sf = (insn >> 31) & 1;
    let opc = (insn >> 29) & 3;
    let is_64 = sf != 0;
    let mask = if is_64 { u64::MAX } else { 0xFFFF_FFFF };
    // Logical (immediate): bits[28:23] == 0b100100
    if ((insn >> 23) & 0x3F) != 0b100100 {
        return None;
    }
    let rd = (insn & 0x1F) as usize;
    let rn = ((insn >> 5) & 0x1F) as usize;
    if rd == 31 || opc == 3 {
        // ANDS (opc=3) writes flags; ignore as constant fold unless caller handles
        return None;
    }
    let n = (insn >> 22) & 1;
    let immr = (insn >> 16) & 0x3F;
    let imms = (insn >> 10) & 0x3F;
    let imm = decode_bitmask_imm(sf, n, immr, imms)?;
    let lhs = if rn == 31 { 0 } else { cur_regs[rn]? };
    let val = match opc {
        0 => lhs & imm,
        1 => lhs | imm,
        2 => lhs ^ imm,
        _ => return None,
    };
    Some((rd, is_64, val & mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_bitmask_imm() {
        // ORR W0, WZR, #1 -> sf=0, n=0, immr=0, imms=0
        assert_eq!(decode_bitmask_imm(0, 0, 0, 0), Some(1));
        // ORR X0, XZR, #0xFF -> sf=1, n=1, immr=0, imms=7
        assert_eq!(decode_bitmask_imm(1, 1, 0, 7), Some(0xFF));
        // ORR W0, WZR, #0xF000_0000 -> esize=32, s=3 (imms=3), r=4 (immr=4)
        assert_eq!(decode_bitmask_imm(0, 0, 4, 3), Some(0xF000_0000));
        // ORR X0, XZR, #0xFFFF_FFFF_FFFF_FFF0 -> sf=1, n=1, immr=60, imms=59
        assert_eq!(
            decode_bitmask_imm(1, 1, 60, 59),
            Some(0xFFFF_FFFF_FFFF_FFF0)
        );
    }

    #[test]
    fn test_branch_encode_decode() {
        let b = encode_b(0x1000, 0x1040).unwrap();
        assert_eq!(decode_direct_branch_target(0x1000, b), Some(0x1040));
        let b_back = encode_b(0x2000, 0x1F80).unwrap();
        assert_eq!(decode_direct_branch_target(0x2000, b_back), Some(0x1F80));
        let bc = encode_b_cond(0x3000, 0x3020, 11).unwrap();
        assert_eq!(decode_direct_branch_target(0x3000, bc), Some(0x3020));
        assert_eq!(bc & 0xF, 11);
    }

    #[test]
    fn test_eval_cond32() {
        assert_eq!(eval_cond32(0, 42, 42), Some(true));
        assert_eq!(eval_cond32(1, 42, 43), Some(true));
        assert_eq!(eval_cond32(11, (-1i32) as u32, 1), Some(true)); // LT signed
        assert_eq!(eval_cond32(3, (-1i32) as u32, 1), Some(false)); // CC unsigned
        assert_eq!(eval_cond32(8, 0xFFFF_FFFF, 1), Some(true)); // HI unsigned
    }
}
