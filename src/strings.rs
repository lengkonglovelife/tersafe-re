use crate::elf::{r_u32, Elf64};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct Decryptor {
    pub va: u64,
    pub c_xor: u8,
    pub c_add: i16,
}

#[derive(Debug, Clone)]
pub struct DecryptedRef {
    pub call_va: u64,
    pub dec_va: u64,
    pub str_id: u32,
    pub text: String,
    pub checksum_ok: bool,
    pub is_wrapper: bool,
}

/// Decode AArch64 32-bit logical immediate (N=0, immr, imms)
pub fn decode_bitmask_32(n: u32, immr: u32, imms: u32) -> Option<u32> {
    if n != 0 {
        return None;
    }
    let x = ((n << 6) | ((!imms) & 0x3F)) & 0x7F;
    if x == 0 {
        return None;
    }
    let length = 31 - x.leading_zeros();
    if length < 1 {
        return None;
    }
    let levels = (1u32 << length) - 1;
    let s = imms & levels;
    let r = immr & levels;
    let esize = 1u32 << length;
    let mut welem = if s + 1 == 32 {
        u32::MAX
    } else {
        (1u32 << (s + 1)) - 1
    };
    if r != 0 {
        let mask = if esize == 32 {
            u32::MAX
        } else {
            (1u32 << esize) - 1
        };
        welem = ((welem >> r) | (welem << (esize - r))) & mask;
    }
    let mut res = 0u32;
    let mut sh = 0u32;
    while sh < 32 {
        res |= welem << sh;
        sh += esize;
    }
    Some(res)
}

pub fn decode_adr_imm(pc: u64, ins: u32) -> Option<u64> {
    // ADR Xd, label -> op=0 (bit31=0, [28:24]=10000)
    if (ins & 0x9F00_0000) == 0x1000_0000 {
        let immlo = ((ins >> 29) & 3) as i64;
        let immhi = ((ins >> 5) & 0x7FFFF) as i64;
        let mut imm = (immhi << 2) | immlo;
        if (imm & (1i64 << 20)) != 0 {
            imm -= 1i64 << 21;
        }
        return Some((pc as i64 + imm) as u64);
    }
    None
}

pub fn decode_adrp_page(pc: u64, ins: u32) -> Option<u64> {
    if (ins & 0x9F00_0000) == 0x9000_0000 {
        let immlo = ((ins >> 29) & 3) as i64;
        let immhi = ((ins >> 5) & 0x7FFFF) as i64;
        let mut pimm = ((immhi << 2) | immlo) << 12;
        if (pimm & (1i64 << 32)) != 0 {
            pimm -= 1i64 << 33;
        }
        return Some(((pc & !0xFFF) as i64 + pimm) as u64);
    }
    None
}

/// Find the string pool base VA from the first decryptor's first BL helper (supports ADRP+ADD and NOP+ADR)
pub fn find_pool_base(elf: &Elf64, sample_dec_va: u64) -> Option<u64> {
    let off = elf.va_to_offset(sample_dec_va)?;
    let bl_ins = r_u32(&elf.data, off + 16);
    if (bl_ins & 0xFC00_0000) != 0x9400_0000 {
        return None;
    }
    let mut imm = (bl_ins & 0x03FF_FFFF) as i64;
    if (imm & 0x0200_0000) != 0 {
        imm -= 0x0400_0000;
    }
    let helper_va = ((sample_dec_va + 16) as i64 + imm * 4) as u64;
    let h_off = elf.va_to_offset(helper_va)?;
    let ins0 = r_u32(&elf.data, h_off);
    let ins1 = r_u32(&elf.data, h_off + 4);

    // Pattern A: ADRP X0, page; ADD X0, X0, #off (libtersafe.so)
    if let Some(page) = decode_adrp_page(helper_va, ins0) {
        if (ins1 & 0xFF80_0000) == 0x9100_0000 {
            let sh = if ((ins1 >> 22) & 1) != 0 { 12 } else { 0 };
            let add_imm = (((ins1 >> 10) & 0xFFF) as u64) << sh;
            return Some(page + add_imm);
        }
    }
    // Pattern B: ADR X0, label or NOP; ADR X0, label (libtprt.so)
    if let Some(addr) = decode_adr_imm(helper_va, ins0) {
        return Some(addr);
    }
    if ins0 == 0xD503_201F {
        if let Some(addr) = decode_adr_imm(helper_va + 4, ins1) {
            return Some(addr);
        }
    }
    None
}

/// Automatically scan all string decryptor functions inside .text (template match)
pub fn find_all_decryptors(elf: &Elf64) -> (Option<u64>, BTreeMap<u64, Decryptor>) {
    let mut decs = BTreeMap::new();
    let Some(text) = elf.section(".text") else {
        return (None, decs);
    };
    let start_va = text.sh_addr;
    let end_va = text.sh_addr + text.sh_size;
    let mut pc = start_va;
    while pc + 0xE0 <= end_va {
        let off = (text.sh_offset + (pc - start_va)) as usize;
        if off + 0xE0 > elf.data.len() {
            break;
        }
        let w0 = r_u32(&elf.data, off);
        let w1 = r_u32(&elf.data, off + 4);
        let w2 = r_u32(&elf.data, off + 8);
        let w3 = r_u32(&elf.data, off + 12);
        let w4 = r_u32(&elf.data, off + 16);
        let pro_a = w0 == 0xa9be_7bfd && w1 == 0xa901_4ff4 && w2 == 0x9100_03fd;
        let pro_b = w0 == 0xa9be_4ff4 && w1 == 0xa901_7bfd && w2 == 0x9100_43fd;
        if (pro_a || pro_b) && w3 == 0x2a00_03f4 && (w4 & 0xFC00_0000) == 0x9400_0000 {
            let mut mov_consts: [Option<u32>; 32] = [None; 32];
            for k in (0x20..0x98).step_by(4) {
                let ins = r_u32(&elf.data, off + k);
                if (ins & 0xFF00_001F) == 0x5400_0001 && ((ins >> 23) & 1) == 1 {
                    break;
                }
                if (ins & 0xFFE0_0000) == 0x5280_0000 {
                    let rd = (ins & 31) as usize;
                    mov_consts[rd] = Some((ins >> 5) & 0xFFFF);
                }
            }

            let mut c_xor: Option<u8> = None;
            let mut c_add: Option<i16> = None;
            for k in (0x50..0xC0).step_by(4) {
                let ins = r_u32(&elf.data, off + k);
                if (ins & 0xFFC0_0000) == 0x5200_0000 && ((ins >> 5) & 31) == (ins & 31) {
                    if let Some(v) =
                        decode_bitmask_32((ins >> 22) & 1, (ins >> 16) & 0x3F, (ins >> 10) & 0x3F)
                    {
                        if v < 0x100 {
                            c_xor = Some(v as u8);
                        }
                    }
                } else if (ins & 0xFFE0_FC00) == 0x4A00_0000 {
                    let rd = (ins & 31) as usize;
                    let rm = ((ins >> 16) & 31) as usize;
                    if rm != rd {
                        if let Some(v) = mov_consts[rm] {
                            if v < 0x100 {
                                c_xor = Some(v as u8);
                            }
                        }
                    }
                } else if (ins & 0xFF80_0000) == 0x1100_0000 {
                    let rd = ins & 31;
                    let rn = (ins >> 5) & 31;
                    let imm = ((ins >> 10) & 0xFFF) as i16;
                    // Exclude loop index / ptr increments (x14, x15, x10, x11, x8)
                    if k >= 0x74
                        && imm <= 0xFF
                        && (rd == rn || (rd != 14 && rn != 14 && rd != 15 && rn != 10 && rn != 8))
                    {
                        c_add = Some(imm);
                    }
                } else if (ins & 0xFF80_0000) == 0x5100_0000 {
                    let rd = ins & 31;
                    let rn = (ins >> 5) & 31;
                    let imm = ((ins >> 10) & 0xFFF) as i16;
                    if k >= 0x74
                        && imm <= 0xFF
                        && (rd == rn || (rd != 14 && rn != 14 && rd != 15 && rn != 10 && rn != 8))
                    {
                        c_add = Some(-imm);
                    }
                }
                if (ins & 0xFF00_001F) == 0x5400_0001 && ((ins >> 23) & 1) == 1 {
                    break;
                }
            }

            if let Some(add) = c_add {
                decs.insert(
                    pc,
                    Decryptor {
                        va: pc,
                        c_xor: c_xor.unwrap_or(0),
                        c_add: add,
                    },
                );
            }
        }
        pc += 4;
    }

    let pool_base = decs.keys().next().and_then(|&va| find_pool_base(elf, va));
    (pool_base, decs)
}

/// Detect 100-slot pointer dispatch table in .data.rel.ro + router functions (e.g. libtprt.so sub_139A6C)
pub fn find_mod100_routers(elf: &Elf64, decs: &BTreeMap<u64, Decryptor>) -> (Vec<u64>, Vec<u64>) {
    let mut table_100: Vec<u64> = Vec::new();
    let mut routers: Vec<u64> = Vec::new();

    if let Some(dro) = elf.section(".data.rel.ro") {
        let start = dro.sh_addr;
        let end = dro.sh_addr + dro.sh_size;
        let mut va = start;
        while va + 800 <= end {
            let mut ok = true;
            let mut slots = Vec::with_capacity(100);
            for i in 0..100u64 {
                let p = elf.read_ptr_resolved(va + i * 8);
                if !decs.contains_key(&p) {
                    ok = false;
                    break;
                }
                slots.push(p);
            }
            if ok {
                table_100 = slots;
                // Find .text functions referencing `va` via ADRP+ADD or direct ADR
                if let Some(text) = elf.section(".text") {
                    let base_va = text.sh_addr;
                    let base_off = text.sh_offset as usize;
                    let len = text.sh_size as usize;
                    let mut p = 0usize;
                    while p + 8 <= len && base_off + p + 8 <= elf.data.len() {
                        let pc = base_va + p as u64;
                        let ins = r_u32(&elf.data, base_off + p);
                        let mut matched = false;
                        if decode_adr_imm(pc, ins) == Some(va) {
                            matched = true;
                        } else if let Some(page) = decode_adrp_page(pc, ins) {
                            if page == (va & !0xFFF) {
                                for step in 1..=4usize {
                                    if p + step * 4 >= len {
                                        break;
                                    }
                                    let i2 = r_u32(&elf.data, base_off + p + step * 4);
                                    if (i2 & 0xFF80_0000) == 0x9100_0000 {
                                        let sh = if ((i2 >> 22) & 1) != 0 { 12 } else { 0 };
                                        let imm = (((i2 >> 10) & 0xFFF) as u64) << sh;
                                        if page + imm == va {
                                            matched = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if matched {
                            if let Some(f) = elf.find_func_by_va(pc) {
                                if f.size <= 0x80 && !routers.contains(&f.start) {
                                    routers.push(f.start);
                                }
                            }
                        }
                        p += 4;
                    }
                }
                break;
            }
            va += 8;
        }
    }
    (table_100, routers)
}

pub fn decrypt_string(
    elf: &Elf64,
    pool_base: u64,
    str_id: u32,
    dec: &Decryptor,
) -> Option<(bool, String)> {
    let base_off = elf.va_to_offset(pool_base)?;
    let start = base_off.checked_add(str_id as usize)?;
    if start + 3 >= elf.data.len() {
        return None;
    }
    let key0 = elf.data[start];
    let slen = (elf.data[start + 1] ^ key0) as usize;
    if start + 2 + slen >= elf.data.len() {
        return None;
    }
    let mut k = key0 as i32;
    let mut out = Vec::with_capacity(slen);
    let mut chk: u8 = 0xFF;
    for i in 0..slen {
        let ch = elf.data[start + 2 + i] ^ ((k & 0xFF) as u8);
        out.push(ch);
        chk ^= ch;
        let next = ((k + (i as i32)) ^ (dec.c_xor as i32)) + (dec.c_add as i32);
        k = next & 0xFF;
    }
    let stored = elf.data[start + 2 + slen];
    let ok = (stored ^ chk ^ key0) == 0xFF;
    Some((ok, String::from_utf8_lossy(&out).into_owned()))
}

fn try_extract_w0_imm_back(data: &[u8], off: usize) -> Option<u32> {
    let mut low: Option<u32> = None;
    let mut high: u32 = 0;
    for step in 1..=6usize {
        if off < step * 4 {
            break;
        }
        let ins = r_u32(data, off - step * 4);
        if (ins & 0xFFE0_001F) == 0x72A0_0000 {
            high = ((ins >> 5) & 0xFFFF) << 16;
        } else if (ins & 0xFFE0_001F) == 0x5280_0000 {
            low = Some((ins >> 5) & 0xFFFF);
            break;
        } else if (ins & 0xFC00_0000) == 0x9400_0000 || (ins & 0xFFFF_FC1F) == 0xD63F_0000 {
            break;
        }
    }
    low.map(|l| high | l)
}

/// Scan entire .text for all BL/B sites calling any decryptor, wrapper thunk, or mod-100 router
pub fn scan_and_decrypt_all(
    elf: &Elf64,
    pool_base: u64,
    decs: &BTreeMap<u64, Decryptor>,
) -> (Vec<DecryptedRef>, BTreeMap<u64, (u64, u32)>) {
    let mut refs = Vec::new();
    let mut wrappers: BTreeMap<u64, (u64, u32)> = BTreeMap::new();
    let Some(text) = elf.section(".text") else {
        return (refs, wrappers);
    };
    let (table_100, routers) = find_mod100_routers(elf, decs);
    let router_set: BTreeSet<u64> = routers.into_iter().collect();

    let base_va = text.sh_addr;
    let base_off = text.sh_offset as usize;
    let len = text.sh_size as usize;

    // Pass 1: direct BL/B to decryptors OR BL/B to mod-100 router
    for rel in (0..len).step_by(4) {
        let pc = base_va + rel as u64;
        let ins = r_u32(&elf.data, base_off + rel);
        let op = ins & 0xFC00_0000;
        if op == 0x9400_0000 || op == 0x1400_0000 {
            let mut imm = (ins & 0x03FF_FFFF) as i64;
            if (imm & 0x0200_0000) != 0 {
                imm -= 0x0400_0000;
            }
            let tgt = (pc as i64 + imm * 4) as u64;
            if let Some(dec) = decs.get(&tgt) {
                if let Some(sid) = try_extract_w0_imm_back(&elf.data, base_off + rel) {
                    if let Some((ok, text)) = decrypt_string(elf, pool_base, sid, dec) {
                        if op == 0x1400_0000 {
                            wrappers.insert(pc - 4, (tgt, sid));
                        }
                        refs.push(DecryptedRef {
                            call_va: pc,
                            dec_va: tgt,
                            str_id: sid,
                            text,
                            checksum_ok: ok,
                            is_wrapper: op == 0x1400_0000,
                        });
                    }
                }
            } else if router_set.contains(&tgt) && table_100.len() == 100 {
                if let Some(sid) = try_extract_w0_imm_back(&elf.data, base_off + rel) {
                    let dec_va = table_100[(sid % 100) as usize];
                    if let Some(dec) = decs.get(&dec_va) {
                        if let Some((ok, text)) = decrypt_string(elf, pool_base, sid, dec) {
                            if op == 0x1400_0000 {
                                wrappers.insert(pc - 4, (dec_va, sid));
                            }
                            refs.push(DecryptedRef {
                                call_va: pc,
                                dec_va,
                                str_id: sid,
                                text,
                                checksum_ok: ok,
                                is_wrapper: op == 0x1400_0000,
                            });
                        }
                    }
                }
            }
        }
    }

    // Pass 2: resolve calls to wrapper thunks
    let wrapper_targets: BTreeSet<u64> = wrappers.keys().copied().collect();
    if !wrapper_targets.is_empty() {
        for rel in (0..len).step_by(4) {
            let pc = base_va + rel as u64;
            let ins = r_u32(&elf.data, base_off + rel);
            if (ins & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = (pc as i64 + imm * 4) as u64;
                if wrapper_targets.contains(&tgt) {
                    let (dva, sid) = wrappers[&tgt];
                    if let Some(dec) = decs.get(&dva) {
                        if let Some((ok, text)) = decrypt_string(elf, pool_base, sid, dec) {
                            refs.push(DecryptedRef {
                                call_va: pc,
                                dec_va: dva,
                                str_id: sid,
                                text,
                                checksum_ok: ok,
                                is_wrapper: true,
                            });
                        }
                    }
                }
            }
        }
    }

    refs.sort_by_key(|r| r.call_va);
    (refs, wrappers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Section;

    #[test]
    fn test_decode_bitmask_32_and_adr_adrp_helpers() {
        // esize=4 (imms=0b111000=0x38) -> 0x1111_1111; esize=2 (imms=0b111100=0x3C) -> 0x5555_5555
        assert_eq!(decode_bitmask_32(0, 0, 0x38), Some(0x1111_1111));
        assert_eq!(decode_bitmask_32(0, 0, 0x3C), Some(0x5555_5555));
        assert_eq!(decode_bitmask_32(1, 0, 0), None);
        // ADR X0, +0x14 @ 0x2000 -> immlo=0, immhi=5 -> 0x100000A0
        assert_eq!(decode_adr_imm(0x2000, 0x1000_00A0), Some(0x2014));
        // ADRP X0, +0x2000 @ 0x1234 -> page 0x1000 + 0x2000 = 0x3000 (immlo=2 -> bit29..30 = 2 -> 0xD0000000)
        assert_eq!(decode_adrp_page(0x1234, 0xD000_0000), Some(0x3000));
    }

    #[test]
    fn test_decrypt_string_verifies_rolling_checksum() {
        let plain = b"/proc/self/status";
        let key0 = 0x4Bu8;
        let dec = Decryptor {
            va: 0x1000,
            c_xor: 0x27,
            c_add: 13,
        };
        let mut pool = vec![0u8; 8];
        let str_id = pool.len() as u32;
        pool.push(key0);
        pool.push((plain.len() as u8) ^ key0);
        let mut k = key0 as i32;
        let mut chk = 0xFFu8;
        for (i, &ch) in plain.iter().enumerate() {
            pool.push(ch ^ ((k & 0xFF) as u8));
            chk ^= ch;
            k = (((k + i as i32) ^ (dec.c_xor as i32)) + (dec.c_add as i32)) & 0xFF;
        }
        pool.push(chk ^ key0 ^ 0xFF);
        pool.extend_from_slice(&[0u8; 8]);

        let sz = pool.len() as u64;
        let mut elf = Elf64::synthetic_for_test(
            pool,
            vec![Section {
                name: ".rodata".into(),
                sh_type: 1,
                sh_addr: 0x50000,
                sh_offset: 0,
                sh_size: sz,
                sh_link: 0,
                sh_entsize: 0,
            }],
            Vec::new(),
            Vec::new(),
        );
        let (ok, s) = decrypt_string(&elf, 0x50000, str_id, &dec).expect("decrypt ok");
        assert!(ok);
        assert_eq!(s, "/proc/self/status");

        // Flip checksum byte -> checksum_ok must become false
        let chk_idx = (str_id as usize) + 2 + plain.len();
        elf.data[chk_idx] ^= 1;
        let (ok_bad, _) = decrypt_string(&elf, 0x50000, str_id, &dec).expect("still decodes");
        assert!(!ok_bad);
    }

    #[test]
    fn test_try_extract_w0_imm_back_combines_movz_and_movk() {
        let mut code = Vec::new();
        // MOVZ W0, #0x3456 (0x52868AC0); MOVK W0, #0x0012, LSL #16 (0x72A00240); BL target
        code.extend_from_slice(&0x5286_8AC0u32.to_le_bytes());
        code.extend_from_slice(&0x72A0_0240u32.to_le_bytes());
        code.extend_from_slice(&0x9400_0010u32.to_le_bytes());
        assert_eq!(try_extract_w0_imm_back(&code, 8), Some(0x0012_3456));
    }
}
