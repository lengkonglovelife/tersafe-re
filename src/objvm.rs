//! Pure-static `ObjVM` (`0x20220118` / `0x20220623` / `0x20220426` / `0x20221027`)
//! archive extractor, host `__ff_<id>` bridge resolver, split-stream-to-native-AArch64
//! instruction re-encoder, and standalone IDA-ready ARM64 `ET_DYN` ELF64 `.so` rebuilder.
//!
//! Zero external crates, zero Unicorn/dynamic execution required.

use crate::devirt::find_plt_targets;
use crate::elf::{r_u32, Elf64};
use crate::inflate::inflate_raw;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const KEY36: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const MAGIC_A64_ARCHIVE: u32 = 0x2022_0118;
const MAGIC_OBJVM_MAIN: u32 = 0x2022_0623;
const MAGIC_OBJVM_HNDL_A: u32 = 0x2022_0426;
const MAGIC_OBJVM_HNDL_B: u32 = 0x2022_0026;
const MAGIC_OBJVM_SECT: u32 = 0x2022_1027;
const MAGIC_OBJVM_TAIL: u32 = 0x2023_0609;
const MAGIC_CLOUD_XML: u32 = 0x2023_0609;
const MAGIC_DATA_BLOB: u32 = 0x2023_0625;

#[derive(Debug, Clone)]
pub struct ZipEmbeddedEntry {
    pub zip_file_offset: usize,
    pub name: String,
    pub raw_data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ObjVmNativeSection {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ObjVmExportSym {
    pub name: String,
    pub start_off: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct ObjVmModule {
    pub archive_name: String,
    pub arch_tags: (u32, u32, u32),
    pub entry_or_ver: u32,
    pub kv_pairs: Vec<(u32, u32)>,
    pub imports: Vec<(u32, String)>,
    pub exports: Vec<ObjVmExportSym>,
    pub relocs: Vec<(u32, u32)>,
    pub code: Vec<u8>,
    pub handler_table_size: u32,
    pub handler_ids: Vec<u16>,
    pub sections: Vec<ObjVmNativeSection>,
    pub tail_ver: u32,
    pub tail_module: String,
    pub raw_decrypted: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HostFfTable {
    pub table_va: u64,
    pub entries: Vec<(u32, u64)>, // (ff_id, host_fn_va)
}

#[derive(Debug, Clone)]
pub struct RebuiltModuleSummary {
    pub archive_name: String,
    pub rebuilt_so_name: String,
    pub total_insns: usize,
    pub active_handlers: usize,
    pub unknown_handlers: usize,
    pub internal_funcs: usize,
    pub internal_calls_patched: usize,
    pub external_plt_syms: usize,
    pub external_calls_patched: usize,
    pub native_shellcode_secs: usize,
}

#[derive(Debug, Clone)]
pub struct HostFfPrototype {
    pub ff_id: u32,
    pub host_va: u64,
    pub semantic_alias: String,
    pub c_signature: String,
    pub inferred_arity: usize,
    pub source: &'static str, // "PLT_STD_PROTO" | "HOST_SYMBOL" | "PROLOGUE_REG_LIVENESS"
}

#[derive(Debug, Clone)]
pub struct ObjVmStaticReport {
    pub sbox_offset: Option<usize>,
    pub embedded_zips_found: usize,
    pub decrypted_xmls: Vec<(String, usize)>,
    pub host_ff_tables: Vec<HostFfTable>,
    pub host_c_runtime_syms: Vec<(String, u64)>,
    pub ff_prototypes: BTreeMap<u32, HostFfPrototype>,
    pub modules: Vec<ObjVmModule>,
    pub rebuilt: Vec<RebuiltModuleSummary>,
    pub rebuilt_so_paths: Vec<PathBuf>,
}

#[inline]
fn ru16_le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn ru32_le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn ru32_be(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn xor_key36(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    for (i, &c) in raw.iter().enumerate() {
        let d = c ^ KEY36[i % 36];
        if d != 0 {
            out.push(d);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Pure-static scan for embedded PKZIP archives (`PK\x05\x06` EOCD -> Central Directory -> Local Entries).
pub fn extract_embedded_zips(blob: &[u8]) -> Vec<ZipEmbeddedEntry> {
    let mut entries = Vec::new();
    let mut seen_zips = BTreeSet::new();
    let mut pos = 0usize;
    while pos + 22 <= blob.len() {
        let Some(rel) = blob[pos..].windows(4).position(|w| w == b"PK\x05\x06") else {
            break;
        };
        let eocd = pos + rel;
        pos = eocd + 4;
        if eocd + 22 > blob.len() {
            break;
        }
        let total_ents = ru16_le(blob, eocd + 10).unwrap_or(0) as usize;
        let cd_size = ru32_le(blob, eocd + 12).unwrap_or(0) as usize;
        let cd_off = ru32_le(blob, eocd + 16).unwrap_or(0) as usize;
        if total_ents == 0 || total_ents > 4096 || cd_size == 0 {
            continue;
        }
        let Some(cd_abs) = eocd.checked_sub(cd_size) else {
            continue;
        };
        let Some(zip_base) = cd_abs.checked_sub(cd_off) else {
            continue;
        };
        if zip_base + 4 > blob.len() || &blob[zip_base..zip_base + 4] != b"PK\x03\x04" {
            continue;
        }
        if !seen_zips.insert(zip_base) {
            continue;
        }

        let mut cdp = cd_abs;
        for _ in 0..total_ents {
            if cdp + 46 > eocd || &blob[cdp..cdp + 4] != b"PK\x01\x02" {
                break;
            }
            let method = ru16_le(blob, cdp + 10).unwrap_or(0);
            let comp_sz = ru32_le(blob, cdp + 20).unwrap_or(0) as usize;
            let uncomp_sz = ru32_le(blob, cdp + 24).unwrap_or(0) as usize;
            let fn_len = ru16_le(blob, cdp + 28).unwrap_or(0) as usize;
            let ex_len = ru16_le(blob, cdp + 30).unwrap_or(0) as usize;
            let cm_len = ru16_le(blob, cdp + 32).unwrap_or(0) as usize;
            let lhdr_rel = ru32_le(blob, cdp + 42).unwrap_or(0) as usize;
            if cdp + 46 + fn_len > eocd {
                break;
            }
            let fname = String::from_utf8_lossy(&blob[cdp + 46..cdp + 46 + fn_len]).into_owned();
            cdp += 46 + fn_len + ex_len + cm_len;

            let lhdr = zip_base + lhdr_rel;
            if lhdr + 30 > eocd || &blob[lhdr..lhdr + 4] != b"PK\x03\x04" {
                continue;
            }
            let l_fn = ru16_le(blob, lhdr + 26).unwrap_or(0) as usize;
            let l_ex = ru16_le(blob, lhdr + 28).unwrap_or(0) as usize;
            let data_start = lhdr + 30 + l_fn + l_ex;
            if data_start + comp_sz > eocd {
                continue;
            }
            let slice = &blob[data_start..data_start + comp_sz];
            let decoded = match method {
                0 => Ok(slice.to_vec()),
                8 => inflate_raw(slice),
                _ => Err("unsupported zip method".into()),
            };
            if let Ok(raw_data) = decoded {
                if uncomp_sz == 0 || raw_data.len() == uncomp_sz {
                    entries.push(ZipEmbeddedEntry {
                        zip_file_offset: zip_base,
                        name: fname,
                        raw_data,
                    });
                }
            }
        }
    }
    entries
}

/// Locate the 256-byte bijective S-Box used by `sub_1EBAEC` (`out[k] = sbox[in[k] ^ 0x23]`).
pub fn locate_objvm_sbox(
    so_bytes: &[u8],
    first_enc_body_head4: Option<[u8; 4]>,
) -> Option<(usize, [u8; 256])> {
    let is_bijection = |cand: &[u8]| -> bool {
        if cand.len() != 256 {
            return false;
        }
        let mut seen = [0u64; 4];
        for &b in cand {
            let bit = 1u64 << (b & 63);
            let idx = (b >> 6) as usize;
            if (seen[idx] & bit) != 0 {
                return false;
            }
            seen[idx] |= bit;
        }
        seen == [u64::MAX; 4]
    };

    for off in 0..so_bytes.len().saturating_sub(256) {
        let win = &so_bytes[off..off + 256];
        if !is_bijection(win) {
            continue;
        }
        if let Some(h4) = first_enc_body_head4 {
            let d = [
                win[(h4[0] ^ 0x23) as usize],
                win[(h4[1] ^ 0x23) as usize],
                win[(h4[2] ^ 0x23) as usize],
                win[(h4[3] ^ 0x23) as usize],
            ];
            if u32::from_le_bytes(d) != MAGIC_OBJVM_MAIN {
                continue;
            }
        }
        let mut arr = [0u8; 256];
        arr.copy_from_slice(win);
        return Some((off, arr));
    }
    None
}

/// Parse a single decrypted `0x20220623` `ObjVM` module image (`sub_1F081C`).
pub fn parse_objvm_module(archive_name: &str, buf: &[u8]) -> Result<ObjVmModule, String> {
    let mut p = 0usize;
    let rd_u32 = |p: &mut usize| -> Result<u32, String> {
        let v = ru32_le(buf, *p).ok_or_else(|| format!("EOF reading u32 @ 0x{:x}", *p))?;
        *p += 4;
        Ok(v)
    };
    let rd_u16 = |p: &mut usize| -> Result<u16, String> {
        let v = ru16_le(buf, *p).ok_or_else(|| format!("EOF reading u16 @ 0x{:x}", *p))?;
        *p += 2;
        Ok(v)
    };
    let rd_str = |p: &mut usize, max_len: usize| -> Result<String, String> {
        let slen = rd_u32(p)? as usize;
        if slen == 0 || slen > max_len || *p + slen > buf.len() {
            return Err(format!("invalid string len {} @ 0x{:x}", slen, *p));
        }
        let s = xor_key36(&buf[*p..*p + slen]);
        *p += slen;
        Ok(s)
    };

    let m0 = rd_u32(&mut p)?;
    if m0 != MAGIC_OBJVM_MAIN {
        return Err(format!("bad ObjVM magic 0x{:08x}", m0));
    }
    let t1 = rd_u32(&mut p)?;
    let t2 = rd_u32(&mut p)?;
    let t3 = rd_u32(&mut p)?;
    let entry_or_ver = rd_u32(&mut p)?;
    let n_kv = rd_u32(&mut p)? as usize;
    let n_imp = rd_u32(&mut p)? as usize;
    let n_exp = rd_u32(&mut p)? as usize;
    let n_rel = rd_u32(&mut p)? as usize;

    let mut kv_pairs = Vec::with_capacity(n_kv.min(buf.len().saturating_sub(p) / 8));
    for _ in 0..n_kv {
        kv_pairs.push((rd_u32(&mut p)?, rd_u32(&mut p)?));
    }
    let mut imports = Vec::with_capacity(n_imp.min(buf.len().saturating_sub(p) / 8));
    for _ in 0..n_imp {
        imports.push((rd_u32(&mut p)?, rd_str(&mut p, 512)?));
    }
    let mut exports = Vec::with_capacity(n_exp.min(buf.len().saturating_sub(p) / 12));
    for _ in 0..n_exp {
        let name = rd_str(&mut p, 512)?;
        let start_off = rd_u32(&mut p)?;
        let size = rd_u32(&mut p)?;
        exports.push(ObjVmExportSym {
            name,
            start_off,
            size,
        });
    }
    let mut relocs = Vec::with_capacity(n_rel.min(buf.len().saturating_sub(p) / 8));
    for _ in 0..n_rel {
        relocs.push((rd_u32(&mut p)?, rd_u32(&mut p)?));
    }

    let code_sz = rd_u32(&mut p)? as usize;
    if p + code_sz + 8 > buf.len() {
        return Err("code_sz exceeds ObjVM container".into());
    }
    let code = buf[p..p + code_sz].to_vec();
    p += code_sz;
    let _pad_crc = rd_u32(&mut p)?;
    let m_end = rd_u32(&mut p)?;
    if m_end != MAGIC_OBJVM_MAIN {
        return Err(format!("bad ObjVM end magic 0x{:08x}", m_end));
    }

    let mut handler_table_size = 0u32;
    let mut handler_ids = Vec::new();
    if p + 4 <= buf.len() {
        let mh = ru32_le(buf, p).unwrap_or(0);
        if mh == MAGIC_OBJVM_HNDL_A || mh == MAGIC_OBJVM_HNDL_B {
            p += 4;
            let _ver = rd_u32(&mut p)?;
            handler_table_size = rd_u32(&mut p)?;
            let h_bytes = rd_u32(&mut p)? as usize;
            if p + h_bytes + 8 > buf.len() {
                return Err("handler stream exceeds container".into());
            }
            let cnt = h_bytes / 2;
            handler_ids.reserve(cnt);
            for _ in 0..cnt {
                handler_ids.push(rd_u16(&mut p)?);
            }
            let _th1 = rd_u32(&mut p)?;
            let _th2 = rd_u32(&mut p)?;
        }
    }

    let mut sections = Vec::new();
    if p + 8 <= buf.len() && ru32_le(buf, p) == Some(MAGIC_OBJVM_SECT) {
        p += 4;
        let n_sec = rd_u32(&mut p)? as usize;
        for _ in 0..n_sec {
            let name = rd_str(&mut p, 256)?;
            let ssz = rd_u32(&mut p)? as usize;
            if p + ssz > buf.len() {
                return Err("native section exceeds container".into());
            }
            sections.push(ObjVmNativeSection {
                name,
                data: buf[p..p + ssz].to_vec(),
            });
            p += ssz;
        }
        let _end_sec = rd_u32(&mut p)?;
    }

    let mut tail_ver = 0u32;
    let mut tail_module = String::new();
    if p + 8 <= buf.len() && ru32_le(buf, p) == Some(MAGIC_OBJVM_TAIL) {
        p += 4;
        tail_ver = rd_u32(&mut p).unwrap_or(0);
        tail_module = rd_str(&mut p, 128).unwrap_or_default();
        let _ = rd_u32(&mut p);
    }

    Ok(ObjVmModule {
        archive_name: archive_name.to_string(),
        arch_tags: (t1, t2, t3),
        entry_or_ver,
        kv_pairs,
        imports,
        exports,
        relocs,
        code,
        handler_table_size,
        handler_ids,
        sections,
        tail_ver,
        tail_module,
        raw_decrypted: buf.to_vec(),
    })
}

/// Statically scan `.data.rel.ro` / `.data` for `{ u64 ff_id, u64 host_fn_va }` tables
/// (`0x5322b8`, `0x532840`, `0x5344d0`, etc.) using resolved `R_AARCH64_RELATIVE` / `RELR` pointers.
pub fn extract_host_ff_tables(elf: &Elf64) -> Vec<HostFfTable> {
    let mut text_ranges = Vec::new();
    if let Some(tsec) = elf.section(".text") {
        text_ranges.push((tsec.sh_addr, tsec.sh_addr + tsec.sh_size));
    } else if elf.data.len() >= 64 {
        let e_phoff = crate::elf::r_u64(&elf.data, 0x20) as usize;
        let e_phent = crate::elf::r_u16(&elf.data, 0x36) as usize;
        let e_phnum = crate::elf::r_u16(&elf.data, 0x38) as usize;
        for i in 0..e_phnum {
            let b = e_phoff + i * e_phent;
            if b + 56 <= elf.data.len() {
                let pt = crate::elf::r_u32(&elf.data, b);
                let pf = crate::elf::r_u32(&elf.data, b + 4);
                if pt == 1 && (pf & 1) != 0 {
                    let pv = crate::elf::r_u64(&elf.data, b + 16);
                    let pfs = crate::elf::r_u64(&elf.data, b + 32);
                    text_ranges.push((pv, pv + pfs));
                }
            }
        }
    }
    let in_text = |va: u64| -> bool {
        va >= 0x1000 && (va & 3) == 0 && text_ranges.iter().any(|&(s, e)| va >= s && va < e)
    };
    let rd_raw_u64 = |va: u64| -> Option<u64> {
        let off = elf.va_to_offset(va)?;
        if off + 8 <= elf.data.len() {
            Some(crate::elf::r_u64(&elf.data, off))
        } else {
            None
        }
    };

    let mut tables = Vec::new();
    for sec_name in [".data.rel.ro", ".data"] {
        let Some(sec) = elf.section(sec_name) else {
            continue;
        };
        if sec.sh_type == 8 || sec.sh_size < 48 {
            continue;
        }
        let mut va = sec.sh_addr;
        let end_va = sec.sh_addr + sec.sh_size;
        while va + 16 <= end_va {
            let raw_id = rd_raw_u64(va).unwrap_or(u64::MAX);
            let is_rel_id = elf.rela_relative.contains_key(&va);
            let fn_ptr = elf.read_ptr_resolved(va + 8);
            let is_rel_fn = elf.rela_relative.contains_key(&(va + 8));

            if !is_rel_id && is_rel_fn && raw_id <= 4096 && in_text(fn_ptr) {
                let start_va = va;
                let mut entries = Vec::new();
                while va + 16 <= end_va {
                    let rid = rd_raw_u64(va).unwrap_or(u64::MAX);
                    let rel_id = elf.rela_relative.contains_key(&va);
                    let fptr = elf.read_ptr_resolved(va + 8);
                    let rel_fn = elf.rela_relative.contains_key(&(va + 8));
                    if !rel_id && rel_fn && rid <= 4096 && in_text(fptr) {
                        entries.push((rid as u32, fptr));
                        va += 16;
                    } else {
                        break;
                    }
                }
                if entries.len() >= 3 {
                    tables.push(HostFfTable {
                        table_va: start_va,
                        entries,
                    });
                }
            } else {
                va += 8;
            }
        }
    }
    tables
}

/// Statically decode `sub_1FCB2C`-style C runtime / soft-float bridge symbols (`key = (0xC8 + i) & 0xFF`).
pub fn extract_c_runtime_syms(elf: &Elf64) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut exec_ranges: Vec<(u64, usize, usize)> = Vec::new();
    for s in &elf.sections {
        if s.name.starts_with(".text") && s.sh_type != 8 && s.sh_size >= 20 {
            let st = s.sh_offset as usize;
            let en = st.saturating_add(s.sh_size as usize);
            if en <= elf.data.len() {
                exec_ranges.push((s.sh_addr, st, en));
            }
        }
    }
    if exec_ranges.is_empty() {
        return out;
    }
    let (t_addr, t_start, t_end) = exec_ranges[0];

    // Locate helper `sub_1FE560`: `MOV W8, #0xC8` (`0x52801908`) within first 3 instructions of a small function
    let mut dec_helper_va = None;
    let mut off = t_start;
    while off + 20 <= t_end {
        let w1 = ru32_le(&elf.data, off + 4).unwrap_or(0);
        if w1 == 0x5280_1908 {
            let va = t_addr + (off - t_start) as u64;
            dec_helper_va = Some(va);
            break;
        }
        off += 4;
    }
    let Some(helper_va) = dec_helper_va else {
        return out;
    };

    // Find caller with calls to `helper_va` (`sub_1FCB2C`)
    let mut regs = [0u64; 32];
    let mut sp_off = [None::<u64>; 32];
    let mut sp_names: BTreeMap<u64, String> = BTreeMap::new();
    off = t_start;
    while off + 4 <= t_end {
        let va = t_addr + (off - t_start) as u64;
        let w = ru32_le(&elf.data, off).unwrap_or(0);
        if (w & 0x9F00_0000) == 0x9000_0000 {
            let rd = (w & 0x1F) as usize;
            let immlo = ((w >> 29) & 3) as i64;
            let immhi = ((w >> 5) & 0x7FFFF) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            regs[rd] = ((va & !0xFFF) as i64 + (imm << 12)) as u64;
            sp_off[rd] = None;
        } else if (w & 0xFF80_0000) == 0x9100_0000 {
            let rd = (w & 0x1F) as usize;
            let rn = ((w >> 5) & 0x1F) as usize;
            let mut imm = ((w >> 10) & 0xFFF) as u64;
            if ((w >> 22) & 1) != 0 {
                imm <<= 12;
            }
            if rn == 31 {
                sp_off[rd] = Some(imm);
            } else {
                regs[rd] = regs[rn].wrapping_add(imm);
                sp_off[rd] = None;
            }
        } else if (w & 0xFF80_0000) == 0x5280_0000 {
            let rd = (w & 0x1F) as usize;
            regs[rd] = ((w >> 5) & 0xFFFF) as u64;
            sp_off[rd] = None;
        } else if (w & 0xFC00_0000) == 0x9400_0000 {
            let mut imm26 = (w & 0x03FF_FFFF) as i64;
            if (imm26 & (1 << 25)) != 0 {
                imm26 -= 1 << 26;
            }
            let tgt = (va as i64 + (imm26 << 2)) as u64;
            if tgt == helper_va {
                let src_va = regs[0];
                let len = (regs[1] as usize).min(128);
                if let (Some(foff), Some(slot)) = (elf.va_to_offset(src_va), sp_off[2]) {
                    if foff + len <= elf.data.len() {
                        let mut s = Vec::with_capacity(len);
                        let mut k = 0xC8u8;
                        for &b in &elf.data[foff..foff + len] {
                            let c = b ^ k;
                            if c == 0 {
                                break;
                            }
                            s.push(c);
                            k = k.wrapping_add(1);
                        }
                        if !s.is_empty() {
                            sp_names.insert(slot, String::from_utf8_lossy(&s).into_owned());
                        }
                    }
                }
            }
        }
        off += 4;
    }
    for (slot, nm) in sp_names {
        out.push((nm, slot));
    }
    out
}

#[inline]
fn encode_branch_rel(from_va: u64, to_va: u64, is_call: bool) -> Option<u32> {
    let diff = (to_va as i64) - (from_va as i64);
    if (diff & 3) != 0 {
        return None;
    }
    let imm = diff >> 2;
    if !(-(1 << 25)..(1 << 25)).contains(&imm) {
        return None;
    }
    let base = if is_call {
        0x9400_0000u32
    } else {
        0x1400_0000u32
    };
    Some(base | ((imm as u32) & 0x03FF_FFFF))
}

/// Re-encode a single `ObjVM` split-stream `(word, handler_id)` pair into a valid native AArch64 instruction.
pub fn reencode_objvm_insn(
    mut word: u32,
    hid: u16,
    insn_va: u64,
    internal_target_va: Option<u64>,
    external_plt_va: Option<u64>,
) -> (u32, bool) {
    let bit24_mode = (word >> 24) & 3;
    let clear_n32 = |w: u32| -> u32 {
        if (w & 0x8000_0000) == 0 {
            w & !0x0040_0000
        } else {
            w
        }
    };

    let insn = match hid {
        0 => word, // preserve embedded `.rodata` literal pools, C strings & constant tables verbatim!
        12 => (word & 0xC0FF_FFFF) | 0x0800_0000, // STLRB / LDARB
        17 => (word & 0x8000_FFFF) | 0x5AC0_0000, // REV / RBIT / CLZ (1-source)
        22 => (word & 0x801F_FFFF) | 0x0B20_0000, // ADD (extended register)
        23 => (word & 0x807F_FFFF) | 0x1100_0000, // ADD (immediate)
        24 => (word & 0x80DF_FFFF) | 0x0B00_0000, // ADD (shifted register)
        27 => (word & 0x807F_FFFF) | 0x3100_0000, // ADDS (immediate)
        28 => (word & 0x80DF_FFFF) | 0x2B00_0000, // ADDS (shifted register)
        29 => (word & 0x60FF_FFFF) | 0x1000_0000, // ADR
        30 => (word & 0x60FF_FFFF) | 0x9000_0000, // ADRP
        31 => (clear_n32(word) & 0x807F_FFFF) | 0x1200_0000, // AND (immediate)
        32 => (word & 0x80DF_FFFF) | 0x0A00_0000, // AND (shifted register)
        33 => (clear_n32(word) & 0x807F_FFFF) | 0x7200_0000, // ANDS (immediate)
        34 => (word & 0x80DF_FFFF) | 0x6A00_0000, // ANDS (shifted register)
        36 => (word & 0x00FF_FFEF) | 0x5400_0000, // B.<cond>
        37 => {
            if let Some(tva) = internal_target_va.or(external_plt_va) {
                encode_branch_rel(insn_va, tva, false).unwrap_or(0x1400_0000 | (word & 0x03FF_FFFF))
            } else {
                0x1400_0000 | (word & 0x03FF_FFFF)
            }
        }
        38 => (clear_n32(word) & 0x807F_FFFF) | 0x3300_0000, // BFM (BFI / BFXIL)
        39 => (word & 0x80DF_FFFF) | 0x0A20_0000,            // BIC (shifted register)
        41 => {
            if let Some(tva) = internal_target_va.or(external_plt_va) {
                encode_branch_rel(insn_va, tva, true).unwrap_or(0x9400_0000 | (word & 0x03FF_FFFF))
            } else {
                0x9400_0000 | (word & 0x03FF_FFFF)
            }
        }
        42 => 0xD63F_0000 | (word & 0x03E0),      // BLR Xn
        44 => 0xD61F_0000 | (word & 0x03E0),      // BR Xn
        46 => (word & 0x80FF_FFFF) | 0x3500_0000, // CBNZ
        47 => (word & 0x80FF_FFFF) | 0x3400_0000, // CBZ
        50 => (word & 0x801F_F3EF) | 0x7A40_0800, // CCMP (immediate)
        51 => (word & 0x801F_F3EF) | 0x7A40_0000, // CCMP (register)
        54 => (word & 0x801F_F3FF) | 0x1A80_0000, // CSEL
        55 => (word & 0x801F_F3FF) | 0x1A80_0400, // CSINC
        56 => (word & 0x801F_F3FF) | 0x5A80_0000, // CSINV
        57 => (word & 0x801F_F3FF) | 0x5A80_0400, // CSNEG
        60 => (clear_n32(word) & 0x807F_FFFF) | 0x5200_0000, // EOR (immediate)
        61 => (word & 0x80DF_FFFF) | 0x4A00_0000, // EOR (shifted register)
        64 => {
            let n_bit = ((word >> 31) & 1) << 22;
            (word & 0x801F_FFFF) | 0x1380_0000 | n_bit // EXTR / ROR
        }
        67 => (word & 0x81BF_FFFF) | 0x2840_0000, // LDP (GPR)
        69 => {
            if bit24_mode == 1 {
                (word & 0xC03F_FFFF) | 0xB940_0000 // LDR (unsigned imm)
            } else {
                (word & 0xC01F_FFFF) | 0xB840_0000 // LDR (pre/post-index)
            }
        }
        70 => (word & 0xC01F_F3FF) | 0xB860_0800, // LDR (register)
        72 => {
            if bit24_mode == 1 {
                (word & 0x003F_FFFF) | 0x3940_0000 // LDRB (unsigned imm)
            } else {
                (word & 0x001F_FFFF) | 0x3840_0000 // LDRB (pre/post)
            }
        }
        73 => (word & 0x001F_F3FF) | 0x3860_0800, // LDRB (register)
        74 => {
            if bit24_mode == 1 {
                (word & 0x003F_FFFF) | 0x7940_0000 // LDRH (unsigned imm)
            } else {
                (word & 0x001F_FFFF) | 0x7840_0000 // LDRH (pre/post)
            }
        }
        75 => (word & 0x001F_F3FF) | 0x7860_0800, // LDRH (register)
        76 => {
            if bit24_mode == 1 {
                (word & 0x007F_FFFF) | 0x3980_0000 // LDRSB (unsigned imm)
            } else {
                (word & 0x005F_FFFF) | 0x3880_0000 // LDRSB (pre/post)
            }
        }
        77 => (word & 0x005F_F3FF) | 0x38A0_0800, // LDRSB (register)
        78 => {
            if bit24_mode == 1 {
                (word & 0x007F_FFFF) | 0x7980_0000 // LDRSH (unsigned imm)
            } else {
                (word & 0x005F_FFFF) | 0x7880_0000 // LDRSH (pre/post)
            }
        }
        80 => {
            if bit24_mode == 1 {
                (word & 0x003F_FFFF) | 0xB980_0000 // LDRSW (unsigned imm)
            } else {
                (word & 0x001F_FFFF) | 0xB880_0000 // LDRSW (pre/post)
            }
        }
        81 => (word & 0x001F_F3FF) | 0xB8A0_0800, // LDRSW (register)
        82 => (word & 0xC01F_F3FF) | 0xB840_0000, // LDUR (32/64)
        83 => (word & 0x001F_F3FF) | 0x3840_0000, // LDURB
        84 => (word & 0x001F_F3FF) | 0x7840_0000, // LDURH
        87 => (word & 0x001F_F3FF) | 0xB880_0000, // LDURSW
        88 => (word & 0x801F_03FF) | 0x1AC0_2000, // LSLV
        89 => (word & 0x801F_03FF) | 0x1AC0_2400, // LSRV
        90 => (word & 0x801F_7FFF) | 0x1B00_0000, // MADD
        91 => {
            word = clear_n32(word);
            (word & 0x807F_FFFF) | 0x7280_0000 // MOVK
        }
        92 => {
            word = clear_n32(word);
            (word & 0x807F_FFFF) | 0x1280_0000 // MOVN
        }
        93 => {
            word = clear_n32(word);
            (word & 0x807F_FFFF) | 0x5280_0000 // MOVZ
        }
        94 => (word & 0x801F_7FFF) | 0x1B00_8000, // MSUB
        95 => 0xD503_201F,                        // NOP
        96 => (word & 0x80DF_FFFF) | 0x2A20_0000, // ORN (shifted register)
        97 => (clear_n32(word) & 0x807F_FFFF) | 0x3200_0000, // ORR (immediate)
        98 => (word & 0x80DF_FFFF) | 0x2A00_0000, // ORR (shifted register) / MOV
        103 => 0xD65F_0000 | (word & 0x03E0),     // RET
        105 => (word & 0x801F_03FF) | 0x1AC0_2C00, // RORV
        108 => (clear_n32(word) & 0x807F_FFFF) | 0x1300_0000, // SBFM (ASR/SBFX/SXTB/SXTH/SXTW)
        109 => (word & 0x801F_03FF) | 0x1AC0_0C00, // SDIV
        110 => (word & 0x001F_7FFF) | 0x9B20_0000, // SMADDL / SMULL
        112 => (word & 0x001F_03FF) | 0x9B40_7C00, // SMULH
        114 => (word & 0x81BF_FFFF) | 0x2800_0000, // STP (GPR)
        115 => {
            if bit24_mode == 1 {
                (word & 0xC03F_FFFF) | 0xB900_0000 // STR (unsigned imm)
            } else {
                (word & 0xC01F_FFFF) | 0xB800_0000 // STR (pre/post)
            }
        }
        116 => (word & 0xC01F_F3FF) | 0xB820_0800, // STR (register)
        117 => {
            if bit24_mode == 1 {
                (word & 0x003F_FFFF) | 0x3900_0000 // STRB (unsigned imm)
            } else {
                (word & 0x001F_FFFF) | 0x3800_0000 // STRB (pre/post)
            }
        }
        118 => (word & 0x001F_F3FF) | 0x3820_0800, // STRB (register)
        119 => {
            if bit24_mode == 1 {
                (word & 0x003F_FFFF) | 0x7900_0000 // STRH (unsigned imm)
            } else {
                (word & 0x001F_FFFF) | 0x7800_0000 // STRH (pre/post)
            }
        }
        121 => (word & 0xC01F_F3FF) | 0xB800_0000, // STUR
        122 => (word & 0x001F_F3FF) | 0x3800_0000, // STURB
        123 => (word & 0x001F_F3FF) | 0x7800_0000, // STURH
        124 => (word & 0x801F_FFFF) | 0x4B20_0000, // SUB (extended register)
        125 => (word & 0x807F_FFFF) | 0x5100_0000, // SUB (immediate)
        126 => (word & 0x80DF_FFFF) | 0x4B00_0000, // SUB (shifted register)
        130 => (word & 0x801F_FFFF) | 0x6B20_0000, // SUBS (extended register)
        131 => (word & 0x807F_FFFF) | 0x7100_0000, // SUBS (immediate) / CMP
        132 => (word & 0x80DF_FFFF) | 0x6B00_0000, // SUBS (shifted register) / CMP
        133 => (word & 0x80FF_FFFF) | 0x3700_0000, // TBNZ
        134 => (word & 0x80FF_FFFF) | 0x3600_0000, // TBZ
        135 => (clear_n32(word) & 0x807F_FFFF) | 0x5300_0000, // UBFM (LSL/LSR/UBFX/UXTB/UXTH)
        136 => (word & 0x801F_03FF) | 0x1AC0_0800, // UDIV
        137 => (word & 0x001F_7FFF) | 0x9BA0_0000, // UMADDL / UMULL
        139 => (word & 0x001F_03FF) | 0x9BC0_7C00, // UMULH
        140 => (word & 0xC1BF_FFFF) | 0x2C40_0000, // LDP (SIMD&FP)
        141 => {
            if bit24_mode == 1 {
                (word & 0xC0BF_FFFF) | 0x3D40_0000 // LDR (SIMD&FP imm)
            } else {
                (word & 0xC09F_FFFF) | 0x3C40_0000
            }
        }
        142 => (word & 0xC09F_F3FF) | 0x3C60_0800, // LDR (SIMD&FP reg)
        143 => (word & 0xC09F_F3FF) | 0x3C40_0000, // LDUR (SIMD&FP)
        144 => (word & 0xC1BF_FFFF) | 0x2C00_0000, // STP (SIMD&FP)
        145 => {
            if bit24_mode == 1 {
                (word & 0xC0BF_FFFF) | 0x3D00_0000 // STR (SIMD&FP imm)
            } else {
                (word & 0xC09F_FFFF) | 0x3C00_0000
            }
        }
        147 => (word & 0xC1BF_FFFF) | 0x2C40_0000, // LDP (SIMD&FP alias, preserve bit 24 signed-offset)
        _ => return (0xD503_201F, false),
    };
    (insn, true)
}

#[inline]
fn align_up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Reassemble an `ObjVmModule` into a complete, self-contained ARM64 `ET_DYN` ELF64 `.so`
/// with `.dynsym`, `.dynstr`, `.rela.plt`, `.plt`, `.text`, `.text.shellcode`, `.got`, `.dynamic`,
/// `.symtab`, `.strtab`, and `.shstrtab` so IDA Pro 9.x Hex-Rays (`F5`) directly decompiles every function.
pub fn rebuild_objvm_to_native_elf(
    m: &ObjVmModule,
    rebuilt_so_name: &str,
    host_ff_va_map: Option<&BTreeMap<u32, u64>>,
) -> (Vec<u8>, RebuiltModuleSummary) {
    const TEXT_BASE_VA: u64 = 0x0001_0000;
    let n_insns = m.code.len() / 4;

    // 1. Collect unique external import symbol names -> assign PLT/GOT/dynsym index 1..=N
    let mut uniq_ext: Vec<String> = Vec::new();
    let mut ext_set = BTreeSet::new();
    for (_, name) in &m.imports {
        if ext_set.insert(name.clone()) {
            uniq_ext.push(name.clone());
        }
    }
    uniq_ext.sort();

    // Layout inside RX segment (file_off == VA so file_off & VA are 1:1 identical!):
    //   0x0000..text_va : ELF64 header + Phdrs + .dynsym + .dynstr + .rela.plt (page-aligned up to >= 0x10000)
    //   text_va..       : .text (re-encoded ObjVM code, exact 64KB page-aligned start so ADRP page math is preserved!)
    //   after .text     : .plt (16 bytes per unique external symbol)
    //   after .plt      : .shellcode (concatenated native `.text.shellcode_*` sections, 16-byte aligned)
    //   next 0x10000 pg : RW segment (.dynamic + .got)
    let ehdr_end = 64 + 3 * 56;
    // Conservative upper bound for metadata before exact string table construction (`<= 96` B per symbol + 8 KB slack)
    let est_meta_end = ehdr_end + (uniq_ext.len() + m.sections.len() + 80) * 96 + 8192;
    let text_va = align_up(est_meta_end.max(TEXT_BASE_VA as usize), 0x10000) as u64;
    let text_size = n_insns * 4;
    let plt_va = align_up(text_va as usize + text_size, 16) as u64;
    let plt_size = uniq_ext.len() * 16;

    let mut shellcode_blob = Vec::new();
    let mut shellcode_syms: Vec<(String, u64, u64)> = Vec::new();
    let shell_va = align_up(plt_va as usize + plt_size, 16) as u64;
    for sec in &m.sections {
        let cur_off = align_up(shellcode_blob.len(), 16);
        shellcode_blob.resize(cur_off, 0);
        let sva = shell_va + (cur_off as u64);
        let clean = sec
            .name
            .trim_start_matches(".text.")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();
        shellcode_syms.push((clean, sva, sec.data.len() as u64));
        shellcode_blob.extend_from_slice(&sec.data);
    }
    let rx_end = shell_va as usize + shellcode_blob.len();
    let rw_va = align_up(rx_end.max(0x10010), 0x10000) as u64;

    // .dynamic at rw_va, .got right after .dynamic
    let dyn_entries_count = 10usize; // DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, DT_JMPREL, DT_PLTRELSZ, DT_PLTREL, DT_PLTGOT, DT_SONAME, DT_NULL
    let dyn_size = dyn_entries_count * 16;
    let got_va = rw_va + (dyn_size as u64);
    let got_size = (uniq_ext.len() + 3) * 8; // got[0..3] reserved, got[3 + i] for symbol i

    let mut ext_plt_va_map: BTreeMap<String, u64> = BTreeMap::new();
    for (i, sym) in uniq_ext.iter().enumerate() {
        ext_plt_va_map.insert(sym.clone(), plt_va + (i as u64) * 16);
    }

    // Build fast callsite lookup maps
    let mut kv_map: BTreeMap<u32, u32> = BTreeMap::new();
    for &(call_off, tgt_off) in &m.kv_pairs {
        kv_map.insert(call_off, tgt_off);
    }
    let mut imp_map: BTreeMap<u32, &str> = BTreeMap::new();
    for (call_off, name) in &m.imports {
        imp_map.insert(*call_off, name.as_str());
    }

    // 2. Re-encode all instructions
    let mut text_bytes = Vec::with_capacity(text_size);
    let mut active_set = BTreeSet::new();
    let mut unknown_handlers = 0usize;
    let mut internal_calls_patched = 0usize;
    let mut external_calls_patched = 0usize;

    for i in 0..n_insns {
        let pc_off = (i * 4) as u32;
        let insn_va = text_va + (pc_off as u64);
        let word = ru32_le(&m.code, i * 4).unwrap_or(0);
        let hid = m.handler_ids.get(i).copied().unwrap_or(0);
        active_set.insert(hid);

        let int_va = kv_map.get(&pc_off).and_then(|&toff| {
            if (toff as usize) < text_size {
                Some(text_va + (toff as u64))
            } else {
                None
            }
        });
        let ext_va = imp_map
            .get(&pc_off)
            .and_then(|&nm| ext_plt_va_map.get(nm).copied());

        if matches!(hid, 37 | 41) {
            if int_va.is_some() {
                internal_calls_patched += 1;
            } else if ext_va.is_some() {
                external_calls_patched += 1;
            }
        }

        let (native_w, ok) = reencode_objvm_insn(word, hid, insn_va, int_va, ext_va);
        if !ok {
            unknown_handlers += 1;
        }
        push_u32(&mut text_bytes, native_w);
    }

    // 3. Synthesize AArch64 `.plt` stubs:
    //    ADRP X16, got_slot_page
    //    LDR  X17, [X16, #got_slot_page_off]
    //    BR   X17
    //    NOP
    let mut plt_bytes = Vec::with_capacity(plt_size);
    for i in 0..uniq_ext.len() {
        let stub_va = plt_va + (i as u64) * 16;
        let slot_va = got_va + ((i + 3) as u64) * 8;
        let page_diff = ((slot_va & !0xFFF) as i64 - (stub_va & !0xFFF) as i64) >> 12;
        let immlo = ((page_diff as u32) & 3) << 29;
        let immhi = (((page_diff as u32) >> 2) & 0x7FFFF) << 5;
        let adrp_x16 = 0x9000_0010u32 | immlo | immhi;
        let ldr_off = (((slot_va & 0xFFF) / 8) as u32) << 10;
        let ldr_x17 = 0xF940_0211u32 | ldr_off;
        let br_x17 = 0xD61F_0220u32;
        let nop = 0xD503_201Fu32;
        push_u32(&mut plt_bytes, adrp_x16);
        push_u32(&mut plt_bytes, ldr_x17);
        push_u32(&mut plt_bytes, br_x17);
        push_u32(&mut plt_bytes, nop);
    }

    // 4. Reconstruct all internal virtualized function symbols:
    //    (a) direct `kv_pairs` (`BL`/`B`) & `exports`
    //    (b) `ADR` / `ADRP+ADD` function-pointer callback targets inside `.text`
    //    (c) hidden C++ vtable / callback `$x` islands & post-`RET` frame prologues with no incoming intra-function jump
    //    (d) reverse-trimming ONLY trailing `hid == 0` literal pools so functions with inline mid-body `hid == 0` constants are never truncated!
    let mut fn_starts = BTreeSet::new();
    if m.handler_ids.first().copied().unwrap_or(1) != 0 {
        fn_starts.insert(0u32);
    }
    for &(_, tgt) in &m.kv_pairs {
        if (tgt as usize) < text_size && (tgt & 3) == 0 {
            let idx = (tgt / 4) as usize;
            if m.handler_ids.get(idx).copied().unwrap_or(1) != 0 {
                fn_starts.insert(tgt);
            }
        }
    }
    let mut exp_map: BTreeMap<u32, (String, u32)> = BTreeMap::new();
    for ex in &m.exports {
        if (ex.start_off as usize) < text_size {
            fn_starts.insert(ex.start_off);
            exp_map.insert(ex.start_off, (ex.name.clone(), ex.size));
        }
    }

    // Scan re-encoded `.text` for intra-`.text` branch targets and `ADR` / `ADRP+ADD` code pointers
    let mut intra_br_targets = BTreeSet::new();
    let mut adr_code_targets = BTreeSet::new();
    let mut last_adrp_page = [None::<u64>; 32];
    for i in 0..n_insns {
        let hid = m.handler_ids.get(i).copied().unwrap_or(0);
        if hid == 0 {
            last_adrp_page = [None; 32];
            continue;
        }
        let cva = text_va + ((i * 4) as u64);
        let w = ru32_le(&text_bytes, i * 4).unwrap_or(0);
        if (w & 0xFC00_0000) == 0x1400_0000 {
            // Unconditional B (exclude known inter-function tail-call targets in kv_pairs)
            let pc_off = (i * 4) as u32;
            if !kv_map.contains_key(&pc_off) && !imp_map.contains_key(&pc_off) {
                let mut imm = (w & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tva = (cva as i64 + imm * 4) as u64;
                if tva >= text_va && tva < text_va + (text_size as u64) {
                    intra_br_targets.insert((tva - text_va) as u32);
                }
            }
        } else if (w & 0xFF00_0010) == 0x5400_0000 || (w & 0x7E00_0000) == 0x3400_0000 {
            let mut imm = ((w >> 5) & 0x7FFFF) as i64;
            if (imm & 0x40000) != 0 {
                imm -= 0x80000;
            }
            let tva = (cva as i64 + imm * 4) as u64;
            if tva >= text_va && tva < text_va + (text_size as u64) {
                intra_br_targets.insert((tva - text_va) as u32);
            }
        } else if (w & 0x7E00_0000) == 0x3600_0000 {
            let mut imm = ((w >> 5) & 0x3FFF) as i64;
            if (imm & 0x2000) != 0 {
                imm -= 0x4000;
            }
            let tva = (cva as i64 + imm * 4) as u64;
            if tva >= text_va && tva < text_va + (text_size as u64) {
                intra_br_targets.insert((tva - text_va) as u32);
            }
        } else if (w & 0x9F00_0000) == 0x1000_0000 {
            let immlo = ((w >> 29) & 3) as i64;
            let immhi = ((w >> 5) & 0x7FFFF) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            let tva = (cva as i64 + imm) as u64;
            if tva >= text_va && tva < text_va + (text_size as u64) && (tva & 3) == 0 {
                adr_code_targets.insert((tva - text_va) as u32);
            }
        } else if (w & 0x9F00_0000) == 0x9000_0000 {
            let rd = (w & 0x1F) as usize;
            let immlo = ((w >> 29) & 3) as i64;
            let immhi = ((w >> 5) & 0x7FFFF) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            if rd < 31 {
                last_adrp_page[rd] = Some(((cva & !0xFFF) as i64 + (imm << 12)) as u64);
            }
        } else if (w & 0xFF80_0000) == 0x9100_0000 {
            let rd = (w & 0x1F) as usize;
            let rn = ((w >> 5) & 0x1F) as usize;
            let mut imm = ((w >> 10) & 0xFFF) as u64;
            if ((w >> 22) & 1) != 0 {
                imm <<= 12;
            }
            if rn < 31 {
                if let Some(pg) = last_adrp_page[rn] {
                    let tva = pg.wrapping_add(imm);
                    if tva >= text_va && tva < text_va + (text_size as u64) && (tva & 3) == 0 {
                        adr_code_targets.insert((tva - text_va) as u32);
                    }
                }
            }
            if rd < 31 {
                last_adrp_page[rd] = None;
            }
        }
    }

    let is_fn_prologue_word = |w: u32| -> bool {
        // STP Xt1, Xt2, [SP, #simm7]! (pre-index) or STP Xt1, Xt2, [SP, #uimm]
        let is_stp_sp = (w & 0x7E40_03E0) == 0x2800_03E0;
        // SUB SP, SP, #imm12
        let is_sub_sp = (w & 0xFF80_03FF) == 0xD100_03FF;
        // STR Xt, [SP, #simm9]! (pre-index)
        let is_str_sp_pre = (w & 0xFFE0_0C1F) & 0xFFE0_0FE0 == 0xF800_0FE0 && ((w >> 10) & 3) == 3;
        // PACIASP / BTI c
        let is_paciasp = w == 0xD503_233F || w == 0xD503_245F;
        is_stp_sp || is_sub_sp || is_str_sp_pre || is_paciasp
    };

    // Add `ADR`/`ADRP+ADD` referenced code entrypoints preceded by a terminator/data boundary
    for &toff in &adr_code_targets {
        let wi = (toff / 4) as usize;
        if wi < n_insns && m.handler_ids.get(wi).copied().unwrap_or(0) != 0 {
            let prev_hid = if wi > 0 { m.handler_ids[wi - 1] } else { 0 };
            let w0 = ru32_le(&text_bytes, wi * 4).unwrap_or(0);
            if matches!(prev_hid, 0 | 37 | 44 | 103) || is_fn_prologue_word(w0) {
                fn_starts.insert(toff);
            }
        }
    }

    // Add hidden C++ vtable/callback `$x` islands (after `hid == 0` with zero intra-function branch targets inside the island)
    // and back-to-back functions starting with a stack-frame prologue right after an unbranched-over `RET` (`hid == 103`).
    let mut wi = 0usize;
    while wi < n_insns {
        let hid = m.handler_ids[wi];
        if hid != 0 {
            let prev_hid = if wi > 0 { m.handler_ids[wi - 1] } else { 0 };
            let off_u32 = (wi * 4) as u32;
            if !fn_starts.contains(&off_u32) {
                if prev_hid == 0 {
                    // Find end of this contiguous `$x` run
                    let mut r_end = wi + 1;
                    while r_end < n_insns && m.handler_ids[r_end] != 0 {
                        r_end += 1;
                    }
                    let has_incoming_br =
                        (wi..r_end).any(|k| intra_br_targets.contains(&((k * 4) as u32)));
                    if !has_incoming_br {
                        fn_starts.insert(off_u32);
                    }
                } else if matches!(prev_hid, 37 | 103) && !intra_br_targets.contains(&off_u32) {
                    let w0 = ru32_le(&text_bytes, wi * 4).unwrap_or(0);
                    if is_fn_prologue_word(w0) {
                        fn_starts.insert(off_u32);
                    }
                }
            }
        }
        wi += 1;
    }

    let fn_vec: Vec<u32> = fn_starts.into_iter().collect();
    let mod_slug = m
        .archive_name
        .trim_end_matches(".img")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();

    let mut internal_fn_syms: Vec<(String, u64, u64)> = Vec::with_capacity(fn_vec.len());
    for (idx, &st) in fn_vec.iter().enumerate() {
        let raw_next = fn_vec.get(idx + 1).copied().unwrap_or(text_size as u32);
        // Reverse-trim ONLY trailing `hid == 0` embedded `.rodata` literal pools before `raw_next`!
        let st_i = (st / 4) as usize;
        let mut code_end_i = (raw_next / 4) as usize;
        while code_end_i > st_i && m.handler_ids.get(code_end_i - 1).copied().unwrap_or(0) == 0 {
            code_end_i -= 1;
        }
        let trimmed_sz = ((code_end_i.saturating_sub(st_i)) * 4).max(4) as u32;
        let (nm, sz) = if let Some((en, esz)) = exp_map.get(&st) {
            (en.clone(), if *esz > 0 { *esz } else { trimmed_sz })
        } else if st == 0 {
            (format!("{}_entry_000000", mod_slug), trimmed_sz)
        } else {
            (format!("{}_fn_{:06x}", mod_slug, st), trimmed_sz)
        };
        internal_fn_syms.push((nm, text_va + (st as u64), sz as u64));
    }

    // 5. Build `.dynstr`, `.dynsym`, `.rela.plt` inside [0x0200 .. 0x10000)
    let mut dynstr = vec![0u8];
    let add_str = |pool: &mut Vec<u8>, s: &str| -> u32 {
        let off = pool.len() as u32;
        pool.extend_from_slice(s.as_bytes());
        pool.push(0);
        off
    };
    let soname_off = add_str(&mut dynstr, rebuilt_so_name);

    let mut dynsym = vec![0u8; 24]; // STN_UNDEF
    let mut rela_plt = Vec::with_capacity(uniq_ext.len() * 24);
    for (i, ext_nm) in uniq_ext.iter().enumerate() {
        let noff = add_str(&mut dynstr, ext_nm);
        // Elf64_Sym: st_name(4), st_info(1)=STB_GLOBAL|STT_FUNC(0x12), st_other(1)=0, st_shndx(2)=SHN_UNDEF(0), st_value(8)=0, st_size(8)=0
        push_u32(&mut dynsym, noff);
        dynsym.push(0x12);
        dynsym.push(0);
        push_u16(&mut dynsym, 0);
        push_u64(&mut dynsym, 0);
        push_u64(&mut dynsym, 0);

        let sym_idx = (i + 1) as u64;
        let slot_va = got_va + ((i + 3) as u64) * 8;
        // R_AARCH64_JUMP_SLOT = 1026
        push_u64(&mut rela_plt, slot_va);
        push_u64(&mut rela_plt, (sym_idx << 32) | 1026);
        push_u64(&mut rela_plt, 0);
    }
    // Also export shellcode & entry functions in .dynsym (shndx = 4 `.text` or 6 `.shellcode`)
    for (snm, sva, ssz) in internal_fn_syms.iter().take(64) {
        let noff = add_str(&mut dynstr, snm);
        push_u32(&mut dynsym, noff);
        dynsym.push(0x12);
        dynsym.push(0);
        push_u16(&mut dynsym, 4); // .text
        push_u64(&mut dynsym, *sva);
        push_u64(&mut dynsym, *ssz);
    }
    for (snm, sva, ssz) in &shellcode_syms {
        let noff = add_str(&mut dynstr, snm);
        push_u32(&mut dynsym, noff);
        dynsym.push(0x12);
        dynsym.push(0);
        push_u16(&mut dynsym, 6); // .shellcode
        push_u64(&mut dynsym, *sva);
        push_u64(&mut dynsym, *ssz);
    }

    let dynsym_va = align_up(ehdr_end, 8) as u64;
    let dynstr_va = align_up(dynsym_va as usize + dynsym.len(), 8) as u64;
    let rela_plt_va = align_up(dynstr_va as usize + dynstr.len(), 8) as u64;
    let meta_end = rela_plt_va as usize + rela_plt.len();
    assert!(
        meta_end <= text_va as usize,
        "metadata 0x{:x} exceeded text_va 0x{:x}",
        meta_end,
        text_va
    );

    // 6. Build `.dynamic` and `.got` at `rw_va`
    let mut dynamic_bytes = Vec::with_capacity(dyn_size);
    let mut push_dyn = |tag: i64, val: u64| {
        push_u64(&mut dynamic_bytes, tag as u64);
        push_u64(&mut dynamic_bytes, val);
    };
    push_dyn(5, dynstr_va); // DT_STRTAB
    push_dyn(10, dynstr.len() as u64); // DT_STRSZ
    push_dyn(6, dynsym_va); // DT_SYMTAB
    push_dyn(11, 24); // DT_SYMENT
    push_dyn(23, rela_plt_va); // DT_JMPREL
    push_dyn(2, rela_plt.len() as u64); // DT_PLTRELSZ
    push_dyn(20, 7); // DT_PLTREL = DT_RELA
    push_dyn(3, got_va); // DT_PLTGOT
    push_dyn(14, soname_off as u64); // DT_SONAME
    push_dyn(0, 0); // DT_NULL

    let mut got_bytes = vec![0u8; got_size];
    for i in 0..uniq_ext.len() {
        let stub_va = plt_va + (i as u64) * 16;
        let off = (i + 3) * 8;
        got_bytes[off..off + 8].copy_from_slice(&stub_va.to_le_bytes());
    }

    // 7. Build full `.symtab` + `.strtab` (starting with STB_LOCAL AArch64 `$x` / `$d` mapping symbols
    //    so IDA Pro 9.x automatically separates code from embedded `.rodata` C strings & literal pools,
    //    followed by STB_GLOBAL virtualized functions + native shellcode!)
    let mut strtab = vec![0u8];
    let sym_x_name = add_str(&mut strtab, "$x");
    let sym_d_name = add_str(&mut strtab, "$d");
    let mut symtab = vec![0u8; 24]; // STN_UNDEF (index 0, STB_LOCAL)
    let mut local_sym_count = 1u32;

    if !m.handler_ids.is_empty() {
        let mut cur_is_data: Option<bool> = None;
        for (idx, &hid) in m.handler_ids.iter().take(n_insns).enumerate() {
            let is_data = hid == 0;
            if cur_is_data != Some(is_data) {
                cur_is_data = Some(is_data);
                let map_va = text_va + ((idx * 4) as u64);
                push_u32(&mut symtab, if is_data { sym_d_name } else { sym_x_name });
                symtab.push(0x00); // STB_LOCAL | STT_NOTYPE
                symtab.push(0);
                push_u16(&mut symtab, 4); // .text
                push_u64(&mut symtab, map_va);
                push_u64(&mut symtab, 0);
                local_sym_count += 1;
            }
        }
    }
    if plt_size > 0 {
        push_u32(&mut symtab, sym_x_name);
        symtab.push(0x00);
        symtab.push(0);
        push_u16(&mut symtab, 5); // .plt
        push_u64(&mut symtab, plt_va);
        push_u64(&mut symtab, 0);
        local_sym_count += 1;
    }
    if !shellcode_blob.is_empty() {
        push_u32(&mut symtab, sym_x_name);
        symtab.push(0x00);
        symtab.push(0);
        push_u16(&mut symtab, 6); // .shellcode
        push_u64(&mut symtab, shell_va);
        push_u64(&mut symtab, 0);
        local_sym_count += 1;
    }

    for (fnm, fva, fsz) in &internal_fn_syms {
        let noff = add_str(&mut strtab, fnm);
        push_u32(&mut symtab, noff);
        symtab.push(0x12); // STB_GLOBAL | STT_FUNC
        symtab.push(0);
        push_u16(&mut symtab, 4); // .text
        push_u64(&mut symtab, *fva);
        push_u64(&mut symtab, *fsz);
    }
    for (snm, sva, ssz) in &shellcode_syms {
        let noff = add_str(&mut strtab, snm);
        push_u32(&mut symtab, noff);
        symtab.push(0x12);
        symtab.push(0);
        push_u16(&mut symtab, 6); // .shellcode
        push_u64(&mut symtab, *sva);
        push_u64(&mut symtab, *ssz);
    }
    for (i, ext_nm) in uniq_ext.iter().enumerate() {
        let stub_va = plt_va + (i as u64) * 16;
        let plt_sym_name = if let Some(id_str) = ext_nm.strip_prefix("__ff_") {
            if let Ok(fid) = id_str.parse::<u32>() {
                if let Some(hva) = host_ff_va_map.and_then(|mp| mp.get(&fid).copied()) {
                    format!("plt___ff_{}_host_{:06x}", fid, hva)
                } else {
                    format!("plt_{}", ext_nm)
                }
            } else {
                format!("plt_{}", ext_nm)
            }
        } else {
            format!("plt_{}", ext_nm)
        };
        let noff = add_str(&mut strtab, &plt_sym_name);
        push_u32(&mut symtab, noff);
        symtab.push(0x12); // STB_GLOBAL | STT_FUNC
        symtab.push(0);
        push_u16(&mut symtab, 5); // .plt
        push_u64(&mut symtab, stub_va);
        push_u64(&mut symtab, 16);
    }

    let mut shstrtab = vec![0u8];
    let sh_null = 0u32;
    let sh_dynsym = add_str(&mut shstrtab, ".dynsym");
    let sh_dynstr = add_str(&mut shstrtab, ".dynstr");
    let sh_relaplt = add_str(&mut shstrtab, ".rela.plt");
    let sh_text = add_str(&mut shstrtab, ".text");
    let sh_plt = add_str(&mut shstrtab, ".plt");
    let sh_shell = add_str(&mut shstrtab, ".shellcode");
    let sh_dynamic = add_str(&mut shstrtab, ".dynamic");
    let sh_got = add_str(&mut shstrtab, ".got");
    let sh_symtab = add_str(&mut shstrtab, ".symtab");
    let sh_strtab = add_str(&mut shstrtab, ".strtab");
    let sh_shstrtab = add_str(&mut shstrtab, ".shstrtab");

    // 8. Assemble entire file buffer (1:1 file_off == VA for PT_LOADs!)
    let rw_end = got_va as usize + got_bytes.len();
    let symtab_off = align_up(rw_end, 8);
    let strtab_off = align_up(symtab_off + symtab.len(), 8);
    let shstrtab_off = align_up(strtab_off + strtab.len(), 8);
    let shdr_off = align_up(shstrtab_off + shstrtab.len(), 8);
    let num_shdrs = 12usize;
    let total_file_len = shdr_off + num_shdrs * 64;

    let mut img = vec![0u8; total_file_len];

    // ELF64 Header
    img[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&text_va.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&(num_shdrs as u16).to_le_bytes()); // e_shnum
    img[62..64].copy_from_slice(&11u16.to_le_bytes()); // e_shstrndx

    // Program Headers
    let write_phdr =
        |buf: &mut [u8], idx: usize, pt: u32, pf: u32, off: u64, va: u64, sz: u64, al: u64| {
            let base = 64 + idx * 56;
            buf[base..base + 4].copy_from_slice(&pt.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&pf.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&va.to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&va.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes());
            buf[base + 40..base + 48].copy_from_slice(&sz.to_le_bytes());
            buf[base + 48..base + 56].copy_from_slice(&al.to_le_bytes());
        };
    write_phdr(&mut img, 0, 1, 5, 0, 0, rx_end as u64, 0x10000); // PT_LOAD RX
    write_phdr(
        &mut img,
        1,
        1,
        6,
        rw_va,
        rw_va,
        (rw_end as u64) - rw_va,
        0x10000,
    ); // PT_LOAD RW
    write_phdr(&mut img, 2, 2, 6, rw_va, rw_va, dyn_size as u64, 8); // PT_DYNAMIC

    // Copy section payloads
    img[dynsym_va as usize..dynsym_va as usize + dynsym.len()].copy_from_slice(&dynsym);
    img[dynstr_va as usize..dynstr_va as usize + dynstr.len()].copy_from_slice(&dynstr);
    img[rela_plt_va as usize..rela_plt_va as usize + rela_plt.len()].copy_from_slice(&rela_plt);
    img[text_va as usize..text_va as usize + text_bytes.len()].copy_from_slice(&text_bytes);
    img[plt_va as usize..plt_va as usize + plt_bytes.len()].copy_from_slice(&plt_bytes);
    if !shellcode_blob.is_empty() {
        img[shell_va as usize..shell_va as usize + shellcode_blob.len()]
            .copy_from_slice(&shellcode_blob);
    }
    img[rw_va as usize..rw_va as usize + dynamic_bytes.len()].copy_from_slice(&dynamic_bytes);
    img[got_va as usize..got_va as usize + got_bytes.len()].copy_from_slice(&got_bytes);
    img[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    img[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    // Section Headers
    #[allow(clippy::too_many_arguments)]
    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sht: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      sz: u64,
                      link: u32,
                      info: u32,
                      align: u64,
                      entsz: u64| {
        let b = shdr_off + idx * 64;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&sht.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
        buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        buf[b + 44..b + 48].copy_from_slice(&info.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&align.to_le_bytes());
        buf[b + 56..b + 64].copy_from_slice(&entsz.to_le_bytes());
    };
    write_shdr(&mut img, 0, sh_null, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    write_shdr(
        &mut img,
        1,
        sh_dynsym,
        11,
        2,
        dynsym_va,
        dynsym_va,
        dynsym.len() as u64,
        2,
        1,
        8,
        24,
    );
    write_shdr(
        &mut img,
        2,
        sh_dynstr,
        3,
        2,
        dynstr_va,
        dynstr_va,
        dynstr.len() as u64,
        0,
        0,
        1,
        0,
    );
    write_shdr(
        &mut img,
        3,
        sh_relaplt,
        4,
        0x42,
        rela_plt_va,
        rela_plt_va,
        rela_plt.len() as u64,
        1,
        8,
        8,
        24,
    );
    write_shdr(
        &mut img,
        4,
        sh_text,
        1,
        6,
        text_va,
        text_va,
        text_bytes.len() as u64,
        0,
        0,
        16,
        0,
    );
    write_shdr(
        &mut img,
        5,
        sh_plt,
        1,
        6,
        plt_va,
        plt_va,
        plt_bytes.len() as u64,
        0,
        0,
        16,
        16,
    );
    write_shdr(
        &mut img,
        6,
        sh_shell,
        1,
        6,
        shell_va,
        shell_va,
        shellcode_blob.len() as u64,
        0,
        0,
        16,
        0,
    );
    write_shdr(
        &mut img,
        7,
        sh_dynamic,
        6,
        3,
        rw_va,
        rw_va,
        dynamic_bytes.len() as u64,
        2,
        0,
        8,
        16,
    );
    write_shdr(
        &mut img,
        8,
        sh_got,
        1,
        3,
        got_va,
        got_va,
        got_bytes.len() as u64,
        0,
        0,
        8,
        8,
    );
    write_shdr(
        &mut img,
        9,
        sh_symtab,
        2,
        0,
        0,
        symtab_off as u64,
        symtab.len() as u64,
        10,
        local_sym_count,
        8,
        24,
    );
    write_shdr(
        &mut img,
        10,
        sh_strtab,
        3,
        0,
        0,
        strtab_off as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    write_shdr(
        &mut img,
        11,
        sh_shstrtab,
        3,
        0,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );

    let summary = RebuiltModuleSummary {
        archive_name: m.archive_name.clone(),
        rebuilt_so_name: rebuilt_so_name.to_string(),
        total_insns: n_insns,
        active_handlers: active_set.len(),
        unknown_handlers,
        internal_funcs: internal_fn_syms.len(),
        internal_calls_patched,
        external_plt_syms: uniq_ext.len(),
        external_calls_patched,
        native_shellcode_secs: m.sections.len(),
    };
    (img, summary)
}

/// Full pure-static extraction, host table resolution, and native ELF64 `.so` reconstruction on `libtersafe.so`.
pub fn unpack_and_rebuild_objvm_static(
    elf: &Elf64,
    out_dir: &Path,
    stem: &str,
) -> Result<ObjVmStaticReport, String> {
    let zips = extract_embedded_zips(&elf.data);
    if zips.is_empty() {
        return Err("no embedded PKZIP archives found in ELF".into());
    }
    let uniq_zip_offs: BTreeSet<usize> = zips.iter().map(|z| z.zip_file_offset).collect();

    // Find `a64.dat` (Big-Endian magic `0x20220118`)
    let a64_entry = zips
        .iter()
        .find(|e| e.raw_data.len() >= 20 && ru32_be(&e.raw_data, 0) == Some(MAGIC_A64_ARCHIVE));

    let first_body_head4 = a64_entry.and_then(|e| {
        let nlen = ru32_be(&e.raw_data, 8)? as usize;
        let b_off = 8 + 4 + nlen + 4;
        if b_off + 4 <= e.raw_data.len() {
            Some([
                e.raw_data[b_off],
                e.raw_data[b_off + 1],
                e.raw_data[b_off + 2],
                e.raw_data[b_off + 3],
            ])
        } else {
            None
        }
    });

    let sbox_pair = locate_objvm_sbox(&elf.data, first_body_head4)
        .or_else(|| locate_objvm_sbox(&elf.data, None));

    let has_encrypted_xml = zips.iter().any(|ze| {
        ze.raw_data.len() >= 12
            && matches!(
                ru32_be(&ze.raw_data, 0),
                Some(MAGIC_CLOUD_XML | MAGIC_DATA_BLOB)
            )
    });
    if a64_entry.is_none() && !has_encrypted_xml {
        return Err("no embedded PKZIP ObjVM payload found in ELF".into());
    }

    crate::cli::ensure_dir_writable(out_dir)?;

    let mut decrypted_xmls = Vec::new();
    let mut modules = Vec::new();
    let mut rebuilt = Vec::new();
    let mut rebuilt_so_paths = Vec::new();

    let host_ff_tables = extract_host_ff_tables(elf);
    let host_c_runtime_syms = extract_c_runtime_syms(elf);
    let ff_prototypes = infer_host_ff_prototypes(elf, &host_ff_tables);

    let mut main_ff_map = BTreeMap::new();
    let mut r4_ff_map = BTreeMap::new();
    let mut core_ff_map = BTreeMap::new();
    for t in &host_ff_tables {
        if t.entries.len() >= 100 {
            for &(id, va) in &t.entries {
                main_ff_map.insert(id, va);
            }
        } else if t.entries.len() >= 10 {
            for &(id, va) in &t.entries {
                r4_ff_map.insert(id, va);
            }
        } else {
            for &(id, va) in &t.entries {
                core_ff_map.insert(id, va);
            }
        }
    }

    if let Some((_, sbox)) = &sbox_pair {
        // 1. Decrypt all `0x20230609` (`cloud_feature.xml`) and `0x20230625` (`data`) embedded payloads
        for (zi, ze) in zips.iter().enumerate() {
            if ze.raw_data.len() >= 12 {
                let mg = ru32_be(&ze.raw_data, 0).unwrap_or(0);
                let plen = ru32_be(&ze.raw_data, 4).unwrap_or(0) as usize;
                if (mg == MAGIC_CLOUD_XML || mg == MAGIC_DATA_BLOB) && 8 + plen <= ze.raw_data.len()
                {
                    let dec: Vec<u8> = ze.raw_data[8..8 + plen]
                        .iter()
                        .map(|&b| sbox[(b ^ 0x23) as usize])
                        .collect();
                    let safe_nm: String = ze
                        .name
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let out_fn = format!("{}_zip{}_{}", stem, zi, safe_nm);
                    crate::cli::atomic_write_bytes(&out_dir.join(&out_fn), &dec)?;
                    decrypted_xmls.push((out_fn, dec.len()));
                }
            }
        }

        // 2. Unpack all modules inside `a64.dat`
        if let Some(a64_ze) = a64_entry {
            let a64 = &a64_ze.raw_data;
            let count = ru32_be(a64, 4).unwrap_or(0) as usize;
            let mut p = 8usize;
            for _ in 0..count {
                let Some(nlen) = ru32_be(a64, p).map(|v| v as usize) else {
                    break;
                };
                p += 4;
                if p + nlen + 4 > a64.len() {
                    break;
                }
                let mod_name = xor_key36(&a64[p..p + nlen]);
                p += nlen;
                let Some(blen) = ru32_be(a64, p).map(|v| v as usize) else {
                    break;
                };
                p += 4;
                if p + blen > a64.len() {
                    break;
                }
                let dec_body: Vec<u8> = a64[p..p + blen]
                    .iter()
                    .map(|&b| sbox[(b ^ 0x23) as usize])
                    .collect();
                p += blen;

                let safe_img: String = mod_name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                crate::cli::atomic_write_bytes(&out_dir.join(&safe_img), &dec_body)?;

                if let Ok(parsed) = parse_objvm_module(&mod_name, &dec_body) {
                    let so_name = format!("{}_rebuilt.so", safe_img.trim_end_matches(".img"));
                    let is_r4 = mod_name.contains("r4");
                    let mut merged_ff = BTreeMap::new();
                    if is_r4 {
                        merged_ff.extend(main_ff_map.iter().map(|(&k, &v)| (k, v)));
                        merged_ff.extend(core_ff_map.iter().map(|(&k, &v)| (k, v)));
                        merged_ff.extend(r4_ff_map.iter().map(|(&k, &v)| (k, v)));
                    } else {
                        merged_ff.extend(r4_ff_map.iter().map(|(&k, &v)| (k, v)));
                        merged_ff.extend(core_ff_map.iter().map(|(&k, &v)| (k, v)));
                        merged_ff.extend(main_ff_map.iter().map(|(&k, &v)| (k, v)));
                    }
                    let (so_bytes, sum) =
                        rebuild_objvm_to_native_elf(&parsed, &so_name, Some(&merged_ff));
                    let so_out_path = out_dir.join(&so_name);
                    crate::cli::atomic_write_bytes(&so_out_path, &so_bytes)?;
                    rebuilt_so_paths.push(so_out_path);
                    rebuilt.push(sum);
                    modules.push(parsed);
                }
            }
        }
    }

    let report = ObjVmStaticReport {
        sbox_offset: sbox_pair.map(|(o, _)| o),
        embedded_zips_found: uniq_zip_offs.len(),
        decrypted_xmls,
        host_ff_tables,
        host_c_runtime_syms,
        ff_prototypes,
        modules,
        rebuilt,
        rebuilt_so_paths,
    };

    let md = render_objvm_static_markdown(stem, &report);
    crate::cli::atomic_write_bytes(
        &out_dir.join(format!("{}_objvm_static_report.md", stem)),
        md.as_bytes(),
    )?;
    let ida_py = render_objvm_host_ida_py(&report);
    crate::cli::atomic_write_bytes(
        &out_dir.join(format!("{}_objvm_host_ff_ida.py", stem)),
        ida_py.as_bytes(),
    )?;
    let rebuilt_ida_py = render_objvm_rebuilt_ff_types_ida_py(&report);
    crate::cli::atomic_write_bytes(
        &out_dir.join(format!("{}_objvm_rebuilt_ff_ida.py", stem)),
        rebuilt_ida_py.as_bytes(),
    )?;
    let rebuilt_ghidra_py = render_objvm_rebuilt_ff_types_ghidra_py(&report);
    crate::cli::atomic_write_bytes(
        &out_dir.join(format!("{}_objvm_rebuilt_ff_ghidra.py", stem)),
        rebuilt_ghidra_py.as_bytes(),
    )?;

    Ok(report)
}

fn known_libc_prototype(sym: &str) -> Option<(usize, &'static str)> {
    let base = sym
        .split('@')
        .next()
        .unwrap_or(sym)
        .trim_start_matches("__");
    match base {
        "open" => Some((3, "int __cdecl(const char *path, int flags, int mode)")),
        "openat" => Some((
            4,
            "int __cdecl(int dirfd, const char *path, int flags, int mode)",
        )),
        "read" => Some((3, "int64_t __cdecl(int fd, void *buf, uint64_t count)")),
        "write" => Some((
            3,
            "int64_t __cdecl(int fd, const void *buf, uint64_t count)",
        )),
        "close" => Some((1, "int __cdecl(int fd)")),
        "lseek" | "lseek64" => Some((3, "int64_t __cdecl(int fd, int64_t offset, int whence)")),
        "access" => Some((2, "int __cdecl(const char *path, int mode)")),
        "faccessat" => Some((
            4,
            "int __cdecl(int dirfd, const char *path, int mode, int flags)",
        )),
        "stat" | "lstat" => Some((2, "int __cdecl(const char *path, void *statbuf)")),
        "fstat" => Some((2, "int __cdecl(int fd, void *statbuf)")),
        "mmap" | "mmap64" => Some((
            6,
            "void *__cdecl(void *addr, uint64_t len, int prot, int flags, int fd, int64_t off)",
        )),
        "munmap" => Some((2, "int __cdecl(void *addr, uint64_t len)")),
        "mprotect" => Some((3, "int __cdecl(void *addr, uint64_t len, int prot)")),
        "malloc" => Some((1, "void *__cdecl(uint64_t size)")),
        "calloc" => Some((2, "void *__cdecl(uint64_t nmemb, uint64_t size)")),
        "realloc" => Some((2, "void *__cdecl(void *ptr, uint64_t size)")),
        "free" => Some((1, "void __cdecl(void *ptr)")),
        "memcpy" | "memmove" => Some((3, "void *__cdecl(void *dst, const void *src, uint64_t n)")),
        "memset" => Some((3, "void *__cdecl(void *s, int c, uint64_t n)")),
        "memcmp" => Some((3, "int __cdecl(const void *s1, const void *s2, uint64_t n)")),
        "strlen" => Some((1, "uint64_t __cdecl(const char *s)")),
        "strcmp" => Some((2, "int __cdecl(const char *s1, const char *s2)")),
        "strncmp" | "strncasecmp" => {
            Some((3, "int __cdecl(const char *s1, const char *s2, uint64_t n)"))
        }
        "strstr" => Some((2, "char *__cdecl(const char *haystack, const char *needle)")),
        "strchr" | "strrchr" => Some((2, "char *__cdecl(const char *s, int c)")),
        "strcpy" => Some((2, "char *__cdecl(char *dst, const char *src)")),
        "strncpy" => Some((3, "char *__cdecl(char *dst, const char *src, uint64_t n)")),
        "snprintf" => Some((
            4,
            "int __cdecl(char *str, uint64_t size, const char *fmt, ...)",
        )),
        "vsnprintf" => Some((
            4,
            "int __cdecl(char *str, uint64_t size, const char *fmt, void *ap)",
        )),
        "sprintf" => Some((3, "int __cdecl(char *str, const char *fmt, ...)")),
        "sscanf" => Some((3, "int __cdecl(const char *str, const char *fmt, ...)")),
        "fopen" => Some((2, "void *__cdecl(const char *path, const char *mode)")),
        "fgets" => Some((3, "char *__cdecl(char *s, int size, void *stream)")),
        "fread" | "fwrite" => Some((
            4,
            "uint64_t __cdecl(void *ptr, uint64_t size, uint64_t nmemb, void *stream)",
        )),
        "fclose" => Some((1, "int __cdecl(void *stream)")),
        "dlopen" => Some((2, "void *__cdecl(const char *filename, int flags)")),
        "dlsym" => Some((2, "void *__cdecl(void *handle, const char *symbol)")),
        "dlclose" => Some((1, "int __cdecl(void *handle)")),
        "pthread_create" => Some((
            4,
            "int __cdecl(void *thread, const void *attr, void *start_routine, void *arg)",
        )),
        "pthread_once" => Some((2, "int __cdecl(void *once_control, void *init_routine)")),
        "pthread_mutex_lock" | "pthread_mutex_unlock" | "pthread_mutex_destroy" => {
            Some((1, "int __cdecl(void *mutex)"))
        }
        "pthread_mutex_init" => Some((2, "int __cdecl(void *mutex, const void *attr)")),
        "getpid" | "gettid" | "getuid" | "geteuid" | "getppid" => Some((0, "int __cdecl(void)")),
        "kill" => Some((2, "int __cdecl(int pid, int sig)")),
        "prctl" => Some((
            5,
            "int __cdecl(int option, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)",
        )),
        "ptrace" => Some((
            4,
            "int64_t __cdecl(int request, int pid, void *addr, void *data)",
        )),
        "syscall" => Some((4, "int64_t __cdecl(int64_t number, ...)")),
        "getenv" => Some((1, "char *__cdecl(const char *name)")),
        "system_property_get" => Some((2, "int __cdecl(const char *name, char *value)")),
        "android_log_print" => Some((
            4,
            "int __cdecl(int prio, const char *tag, const char *fmt, ...)",
        )),
        _ => None,
    }
}

/// Scan up to 28 entry instructions of `host_va` in `elf` to infer how many argument registers
/// (`x0..x7`) are read before being overwritten (conservative static arity estimation).
fn infer_arm64_func_arity(elf: &Elf64, host_va: u64) -> usize {
    let Some(foff) = elf.va_to_offset(host_va) else {
        return 4;
    };
    let mut clobbered = [false; 8];
    let mut max_read_arg: Option<usize> = None;

    let mark_read = |reg: usize, clob: &[bool; 8], max_r: &mut Option<usize>| {
        if reg < 8 && !clob[reg] {
            *max_r = Some(max_r.map_or(reg, |cur| cur.max(reg)));
        }
    };

    for step in 0..28usize {
        let pos = foff.saturating_add(step * 4);
        if pos.saturating_add(4) > elf.data.len() {
            break;
        }
        let w = r_u32(&elf.data, pos);
        // Stop at RET / unconditional B / BL / BLR / BR (before call args confuse caller's own args!)
        if w == 0xD65F_03C0
            || (w & 0xFC00_0000) == 0x1400_0000
            || (w & 0xFC00_0000) == 0x9400_0000
            || (w & 0xFFFF_FC1F) == 0xD63F_0000
            || (w & 0xFFFF_FC1F) == 0xD61F_0000
        {
            break;
        }
        let rd = (w & 0x1F) as usize;
        let rn = ((w >> 5) & 0x1F) as usize;
        let rm = ((w >> 16) & 0x1F) as usize;

        if (w & 0x7F80_0000) == 0x5280_0000
            || (w & 0x7F80_0000) == 0x1280_0000
            || (w & 0x9F00_0000) == 0x1000_0000
        {
            // MOVZ / MOVN / ADR / ADRP only write rd
            if rd < 8 {
                clobbered[rd] = true;
            }
        } else if (w & 0x3B00_0000) == 0x3900_0000 || (w & 0x3B00_0000) == 0x3800_0000 {
            let is_load = ((w >> 22) & 3) != 0;
            mark_read(rn, &clobbered, &mut max_read_arg);
            if is_load {
                if rd < 8 {
                    clobbered[rd] = true;
                }
            } else {
                mark_read(rd, &clobbered, &mut max_read_arg);
            }
        } else if (w & 0x3A00_0000) == 0x2800_0000 {
            // STP / LDP
            let is_load = ((w >> 22) & 1) == 1;
            let rt2 = ((w >> 10) & 0x1F) as usize;
            mark_read(rn, &clobbered, &mut max_read_arg);
            if is_load {
                if rd < 8 {
                    clobbered[rd] = true;
                }
                if rt2 < 8 {
                    clobbered[rt2] = true;
                }
            } else {
                mark_read(rd, &clobbered, &mut max_read_arg);
                mark_read(rt2, &clobbered, &mut max_read_arg);
            }
        } else if (w & 0x7E00_0000) == 0x3400_0000 || (w & 0x7E00_0000) == 0x3600_0000 {
            // CBZ / CBNZ / TBZ / TBNZ read rt (`rd` bits 0..4)
            mark_read(rd, &clobbered, &mut max_read_arg);
        } else if (w & 0x1F00_0000) == 0x0A00_0000 || (w & 0x1F00_0000) == 0x0B00_0000 {
            // Register ALU reads rn, rm and writes rd
            mark_read(rn, &clobbered, &mut max_read_arg);
            mark_read(rm, &clobbered, &mut max_read_arg);
            if rd < 8 {
                clobbered[rd] = true;
            }
        } else if (w & 0x1F00_0000) == 0x1100_0000
            || (w & 0x1F80_0000) == 0x1200_0000
            || (w & 0x5F80_0000) == 0x1300_0000
        {
            // Immediate ALU / bitfield reads rn and writes rd
            mark_read(rn, &clobbered, &mut max_read_arg);
            if rd < 8 {
                clobbered[rd] = true;
            }
        }
    }

    max_read_arg.map_or(0, |idx| idx + 1)
}

fn sanitize_c_ident(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Infer semantic aliases and C function signatures for all host `__ff_<id>` bindings.
pub fn infer_host_ff_prototypes(
    elf: &Elf64,
    tables: &[HostFfTable],
) -> BTreeMap<u32, HostFfPrototype> {
    let plt_map = find_plt_targets(elf);
    let mut out = BTreeMap::new();

    for t in tables {
        for &(ff_id, fva) in &t.entries {
            if out.contains_key(&ff_id) {
                continue;
            }
            // Also check if `fva` is a tiny 1..3-insn wrapper jumping straight to a PLT stub (`ADRP+LDR+BR` or `B plt`)
            let mut resolved_sym = plt_map
                .get(&fva)
                .cloned()
                .or_else(|| elf.addr_to_name.get(&fva).cloned());
            if resolved_sym.is_none() {
                if let Some(fo) = elf.va_to_offset(fva) {
                    if fo + 4 <= elf.data.len() {
                        let w0 = r_u32(&elf.data, fo);
                        if (w0 & 0xFC00_0000) == 0x1400_0000 {
                            if let Some((false, btgt)) = crate::arm64::decode_b_bl_target(fva, w0) {
                                resolved_sym = plt_map
                                    .get(&btgt)
                                    .cloned()
                                    .or_else(|| elf.addr_to_name.get(&btgt).cloned());
                            }
                        }
                    }
                }
            }

            if let Some(sym) = resolved_sym {
                let clean = sanitize_c_ident(sym.split('@').next().unwrap_or(&sym));
                if let Some((arity, c_sig)) = known_libc_prototype(&sym) {
                    out.insert(
                        ff_id,
                        HostFfPrototype {
                            ff_id,
                            host_va: fva,
                            semantic_alias: format!("__ff_{}_{}", ff_id, clean),
                            c_signature: c_sig.to_string(),
                            inferred_arity: arity,
                            source: "PLT_STD_PROTO",
                        },
                    );
                    continue;
                }
                let arity = infer_arm64_func_arity(elf, fva);
                let params = if arity == 0 {
                    "void".to_string()
                } else {
                    (0..arity)
                        .map(|i| format!("int64_t a{}", i))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.insert(
                    ff_id,
                    HostFfPrototype {
                        ff_id,
                        host_va: fva,
                        semantic_alias: format!("__ff_{}_{}", ff_id, clean),
                        c_signature: format!("int64_t __cdecl({})", params),
                        inferred_arity: arity,
                        source: "HOST_SYMBOL",
                    },
                );
            } else {
                let arity = infer_arm64_func_arity(elf, fva);
                let params = if arity == 0 {
                    "void".to_string()
                } else {
                    (0..arity)
                        .map(|i| format!("int64_t a{}", i))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.insert(
                    ff_id,
                    HostFfPrototype {
                        ff_id,
                        host_va: fva,
                        semantic_alias: format!("__ff_{}_host_{:06x}", ff_id, fva),
                        c_signature: format!("int64_t __cdecl({})", params),
                        inferred_arity: arity,
                        source: "PROLOGUE_REG_LIVENESS",
                    },
                );
            }
        }
    }
    crate::objvm_audit::enrich_host_ff_prototypes(elf, tables, &out)
}

/// Generate an IDAPython 9.x script for any rebuilt `*_rebuilt.so` that renames `__ff_<id>` PLT
/// stubs to their inferred semantic aliases and applies `idc.SetType` C function prototypes.
pub fn render_objvm_rebuilt_ff_types_ida_py(rep: &ObjVmStaticReport) -> String {
    let mut py = format!(
        "# Auto-generated by tersafe-re v{}: apply semantic names & C prototypes to __ff_<id> in *_rebuilt.so\nimport ida_name, idc\n\nFF_PROTOS = [\n",
        env!("CARGO_PKG_VERSION")
    );
    for p in rep.ff_prototypes.values() {
        py.push_str(&format!(
            "    (\"__ff_{}\", \"{}\", \"{}\", 0x{:08x}, \"{}\"),\n",
            p.ff_id, p.semantic_alias, p.c_signature, p.host_va, p.source
        ));
    }
    py.push_str(
        "]\napplied = 0\nfor raw_sym, alias_sym, c_decl, host_va, proto_src in FF_PROTOS:\n    ea = ida_name.get_name_ea(0, raw_sym)\n    if ea != idc.BADADDR:\n        ida_name.set_name(ea, alias_sym, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n        idc.SetType(ea, c_decl + ';')\n        idc.set_cmt(ea, f'[{proto_src}] Host VA 0x{host_va:08x}: {c_decl}', 1)\n        applied += 1\nprint(f'Applied {applied} ObjVM __ff_<id> prototypes & semantic aliases in IDA')\n",
    );
    py
}

/// Generate a Ghidra Python script renaming `__ff_<id>` symbols in `*_rebuilt.so`.
pub fn render_objvm_rebuilt_ff_types_ghidra_py(rep: &ObjVmStaticReport) -> String {
    let mut py = format!(
        "# Auto-generated by tersafe-re v{}: rename __ff_<id> bridge symbols in Ghidra\nfrom ghidra.program.model.symbol import SourceType\n\nst = currentProgram.getSymbolTable()\nFF_MAP = [\n",
        env!("CARGO_PKG_VERSION")
    );
    for p in rep.ff_prototypes.values() {
        py.push_str(&format!(
            "    (\"__ff_{}\", \"{}\", \"Host 0x{:08x} [{}, arity={}]: {}\"),\n",
            p.ff_id, p.semantic_alias, p.host_va, p.source, p.inferred_arity, p.c_signature
        ));
    }
    py.push_str(
        "]\ncnt = 0\nfor old_nm, new_nm, note in FF_MAP:\n    for sym in st.getSymbols(old_nm):\n        sym.setName(new_nm, SourceType.USER_DEFINED)\n        cnt += 1\nprint('Renamed %d ObjVM __ff_<id> symbols in Ghidra' % cnt)\n",
    );
    py
}

pub fn render_objvm_host_ida_py(rep: &ObjVmStaticReport) -> String {
    let mut py = String::from(
        "# Auto-generated by tersafe-re v1.6.0: annotate libtersafe.so __ff_<id> ObjVM host bridge functions\nimport ida_funcs, ida_name, idc\n\n",
    );
    for (ti, tbl) in rep.host_ff_tables.iter().enumerate() {
        let prefix = if tbl.entries.len() >= 100 {
            "objvm_host_main_ff"
        } else if tbl.entries.len() >= 10 {
            "objvm_host_r4_ff"
        } else {
            "objvm_host_core_ff"
        };
        py.push_str(&format!(
            "# Table #{} @ 0x{:08x} ({} entries)\n",
            ti,
            tbl.table_va,
            tbl.entries.len()
        ));
        for &(id, fva) in &tbl.entries {
            py.push_str(&format!(
                "ida_funcs.add_func(0x{:08x})\nida_name.set_name(0x{:08x}, \"{}_{}_{:06x}\", ida_name.SN_NOWARN)\n",
                fva, fva, prefix, id, fva
            ));
        }
    }
    py
}

pub fn render_objvm_static_markdown(stem: &str, rep: &ObjVmStaticReport) -> String {
    let mut md = format!(
        "# `{}` ObjVM 纯静态提取、宿主 `__ff_<id>` 全表映射与原生 ARM64 ELF 重建报告\n\n",
        stem
    );
    md.push_str("## 一、纯静态内嵌归档与 S-Box 逆置换解密总览\n\n");
    md.push_str(&format!(
        "- **256 字节双射 S-Box 文件偏移**：{}\n",
        rep.sbox_offset
            .map(|o| format!("`0x{:06x}` (`sbox[b ^ 0x23]`)", o))
            .unwrap_or_else(|| "未检出".into())
    ));
    md.push_str(&format!(
        "- **内嵌 PKZIP 归档数**：**{}** 个\n",
        rep.embedded_zips_found
    ));
    md.push_str(&format!(
        "- **解出 `ObjVM` (`0x20220623`) 虚拟化模块数**：**{}** 个\n",
        rep.modules.len()
    ));
    let total_ff: usize = rep.host_ff_tables.iter().map(|t| t.entries.len()).sum();
    md.push_str(&format!(
        "- **宿主 `.data.rel.ro` `__ff_<id>` 函数指针表**：**{}** 张表 / 共 **{}** 条宿主绑定\n",
        rep.host_ff_tables.len(),
        total_ff
    ));
    if !rep.decrypted_xmls.is_empty() {
        md.push_str("- **同步解密的本地内置特征库 (`0x20230609` / `0x20230625`)**：\n");
        for (fnm, sz) in &rep.decrypted_xmls {
            md.push_str(&format!("  - `{}`（`{}` B）\n", fnm, sz));
        }
    }
    if !rep.host_c_runtime_syms.is_empty() {
        let preview = rep
            .host_c_runtime_syms
            .iter()
            .take(16)
            .map(|(n, _)| format!("`{}`", n))
            .collect::<Vec<_>>()
            .join(", ");
        md.push_str(&format!(
            "- **宿主 C-Runtime / 软浮点注册符号（共 {} 个）**：{} ...\n",
            rep.host_c_runtime_syms.len(),
            preview
        ));
    }
    md.push('\n');
    md.push_str("| # | 原始容器名 | 重建原生 ELF | 指令总数 | 活跃 Handler 种数 | 未知 Handler | 重建内部函数 | 内部 `BL/B` 重建 | 外部 PLT 符号 | 外部调用重建 | 原生 Shellcode 段 |\n|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for (i, r) in rep.rebuilt.iter().enumerate() {
        md.push_str(&format!(
            "| {} | `{}` | `{}` | {} | {} | {} | **{}** | {} | **{}** | {} | {} |\n",
            i + 1,
            r.archive_name,
            r.rebuilt_so_name,
            r.total_insns,
            r.active_handlers,
            r.unknown_handlers,
            r.internal_funcs,
            r.internal_calls_patched,
            r.external_plt_syms,
            r.external_calls_patched,
            r.native_shellcode_secs
        ));
    }
    md.push('\n');

    // Build lookup maps for __ff_<id> across main & r4 tables
    let mut main_ff_map = BTreeMap::new();
    let mut r4_ff_map = BTreeMap::new();
    let mut core_ff_map = BTreeMap::new();
    for t in &rep.host_ff_tables {
        if t.entries.len() >= 100 {
            for &(id, va) in &t.entries {
                main_ff_map.insert(id, va);
            }
        } else if t.entries.len() >= 10 {
            for &(id, va) in &t.entries {
                r4_ff_map.insert(id, va);
            }
        } else {
            for &(id, va) in &t.entries {
                core_ff_map.insert(id, va);
            }
        }
    }

    for (mi, m) in rep.modules.iter().enumerate() {
        md.push_str(&format!(
            "## 三.{} 模块 `{}` 详细结构（容器 `{}` B，代码 `0x{:x}` B，原生段 {} 个）\n\n- **架构头与版本**：`tags={:?}`, `entry_or_ver=0x{:x}`, `handler_slots={}`, `relocs={}`, `tail_module=\"{}\"` (`ver={}`)\n\n",
            mi + 1,
            m.archive_name,
            m.raw_decrypted.len(),
            m.code.len(),
            m.sections.len(),
            m.arch_tags,
            m.entry_or_ver,
            m.handler_table_size,
            m.relocs.len(),
            m.tail_module,
            m.tail_ver
        ));
        if !m.sections.is_empty() {
            md.push_str(
                "| # | 内嵌原生 AArch64 段名 | 大小 (B) | 指令数 |\n|---:|---|---:|---:|\n",
            );
            for (si, s) in m.sections.iter().enumerate() {
                md.push_str(&format!(
                    "| {} | `{}` | {} | {} |\n",
                    si + 1,
                    s.name,
                    s.data.len(),
                    s.data.len() / 4
                ));
            }
            md.push('\n');
        }

        // Top external imports with resolved host VA!
        let is_r4 = m.archive_name.contains("r4");
        let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, nm) in &m.imports {
            *freq.entry(nm.as_str()).or_insert(0) += 1;
        }
        let mut fvec: Vec<(&str, usize)> = freq.into_iter().collect();
        fvec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));

        md.push_str(&format!(
            "### `{}` 外部导入符号与宿主 `{}.so` VA 绑定表（共 {} 个唯一符号 / {} 处调用）\n\n",
            m.archive_name,
            stem,
            fvec.len(),
            m.imports.len()
        ));
        md.push_str(&format!(
            "| # | 符号名 | 调用次数 | 宿主 `{}.so` 绑定 VA |\n|---:|---|---:|---|\n",
            stem
        ));
        for (idx, (sym, cnt)) in fvec.iter().enumerate() {
            let host_str = if let Some(num_s) = sym.strip_prefix("__ff_") {
                if let Ok(fid) = num_s.parse::<u32>() {
                    let hva = if is_r4 {
                        r4_ff_map
                            .get(&fid)
                            .or_else(|| core_ff_map.get(&fid))
                            .or_else(|| main_ff_map.get(&fid))
                    } else {
                        main_ff_map
                            .get(&fid)
                            .or_else(|| core_ff_map.get(&fid))
                            .or_else(|| r4_ff_map.get(&fid))
                    };
                    hva.map(|v| format!("`0x{:08x}`", v))
                        .unwrap_or_else(|| "动态注册".into())
                } else {
                    "—".into()
                }
            } else {
                "libc / C-Runtime PLT".into()
            };
            md.push_str(&format!(
                "| {} | `{}` | {} | {} |\n",
                idx + 1,
                sym,
                cnt,
                host_str
            ));
        }
        md.push('\n');
    }

    md.push_str("## 四、宿主 `.data.rel.ro` `__ff_<id>` 完整静态映射全表\n\n");
    for (ti, t) in rep.host_ff_tables.iter().enumerate() {
        md.push_str(&format!(
            "### 表 #{} @ `0x{:08x}`（共 {} 项）\n\n| # | `__ff_<id>` | 宿主函数 VA (`{}.so`) | 推导语义别名 | 推导 C 函数原型 |\n|---:|---|---|---|---|---|\n",
            ti + 1,
            t.table_va,
            t.entries.len(),
            stem
        ));
        for (ei, &(fid, fva)) in t.entries.iter().enumerate() {
            let (alias, sig) = rep
                .ff_prototypes
                .get(&fid)
                .map(|p| (p.semantic_alias.as_str(), p.c_signature.as_str()))
                .unwrap_or(("—", "int64_t __cdecl(...)"));
            md.push_str(&format!(
                "| {} | `__ff_{}` | `0x{:08x}` | `{}` | `{}` |\n",
                ei + 1,
                fid,
                fva,
                alias,
                sig
            ));
        }
        md.push('\n');
    }
    md
}

pub fn run_objvm_unpack_cli(so_path: &str, out_dir: &str) -> Result<(), String> {
    let raw = fs::read(so_path).map_err(|e| format!("failed to read '{}': {}", so_path, e))?;
    let elf =
        Elf64::parse(raw).map_err(|e| format!("failed to parse ELF64 '{}': {}", so_path, e))?;
    let stem = Path::new(so_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "libtersafe".into());
    let rep = unpack_and_rebuild_objvm_static(&elf, Path::new(out_dir), &stem)?;
    println!(
        "=== Pure-Static ObjVM Unpack & Native ARM64 ELF Rebuilder ({}) ===",
        so_path
    );
    println!(
        "  S-Box offset:       {}",
        rep.sbox_offset
            .map(|o| format!("0x{:06x}", o))
            .unwrap_or_else(|| "None".into())
    );
    println!("  Embedded ZIPs:      {}", rep.embedded_zips_found);
    println!("  Decrypted XML/Data: {}", rep.decrypted_xmls.len());
    for (nm, sz) in &rep.decrypted_xmls {
        println!("    - {} ({} B)", nm, sz);
    }
    println!(
        "  Host __ff_ tables:  {} ({} total bindings)",
        rep.host_ff_tables.len(),
        rep.host_ff_tables
            .iter()
            .map(|t| t.entries.len())
            .sum::<usize>()
    );
    for r in &rep.rebuilt {
        println!(
            "  [Rebuilt] {:14} -> {:22} | insns={:5} handlers={:2} unk={} funcs={:3} int_calls={:4} ext_plt={:3} ext_calls={:4} shellcode={}",
            r.archive_name,
            r.rebuilt_so_name,
            r.total_insns,
            r.active_handlers,
            r.unknown_handlers,
            r.internal_funcs,
            r.internal_calls_patched,
            r.external_plt_syms,
            r.external_calls_patched,
            r.native_shellcode_secs
        );
    }
    println!("  Output directory:   {}", out_dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_objvm_reencode_core_samples() {
        // Verify arity inference on raw 3-argument function `ADD x0, x0, x1; ADD x0, x0, x2; RET`
        let mut raw_fn = Vec::new();
        for w in [0x8B01_0000u32, 0x8B02_0000, 0xD65F_03C0] {
            raw_fn.extend_from_slice(&w.to_le_bytes());
        }
        let raw_elf = Elf64::from_raw_arm64(raw_fn, 0x2000).unwrap();
        let protos = infer_host_ff_prototypes(
            &raw_elf,
            &[HostFfTable {
                table_va: 0x9000,
                entries: vec![(7, 0x2000)],
            }],
        );
        assert_eq!(protos[&7].inferred_arity, 3);
        assert!(protos[&7]
            .c_signature
            .contains("a0, int64_t a1, int64_t a2"));

        // STP X29, X30, [SP, #-0x10]! (h=114, sample 0xa1bf7bfd)
        let (w_stp, ok1) = reencode_objvm_insn(0xa1bf_7bfd, 114, 0x10000, None, None);
        assert!(ok1);
        assert_eq!(w_stp, 0xA9BF_7BFD);

        // LDP X29, X30, [SP], #0x10 (h=67, sample 0xbc817bfd with garbage bit 30)
        let (w_ldp, ok2) = reencode_objvm_insn(0xbc81_7bfd, 67, 0x10014, None, None);
        assert!(ok2);
        assert_eq!(w_ldp, 0xA8C1_7BFD);

        // MOV W0, WZR (h=98, sample 0x3b3f03e0 with garbage bit 21)
        let (w_mov, ok3) = reencode_objvm_insn(0x3b3f_03e0, 98, 0x10010, None, None);
        assert!(ok3);
        assert_eq!(w_mov, 0x2A1F_03E0);

        // RET (h=103, sample 0xffef7fdc with 27 bits of garbage)
        let (w_ret, ok4) = reencode_objvm_insn(0xffef_7fdc, 103, 0x10018, None, None);
        assert!(ok4);
        assert_eq!(w_ret, 0xD65F_03C0);

        // BL relocation (h=41)
        let (w_bl, ok5) = reencode_objvm_insn(0x3812_3456, 41, 0x1000c, Some(0x1010c), None);
        assert!(ok5);
        assert_eq!(w_bl, 0x9400_0040);

        // hid == 0 embedded `.rodata` literal word must be preserved verbatim (NOT clobbered with NOP!)
        let (w_lit, ok6) = reencode_objvm_insn(0x5748_5F53, 0, 0x10020, None, None); // "S_HW"
        assert!(ok6);
        assert_eq!(w_lit, 0x5748_5F53);
    }

    #[test]
    fn test_objvm_rebuild_preserves_embedded_strings_and_mapping_symbols() {
        // Code layout: 2 instructions (`MOV W0, WZR`, `RET`) + 2 data words (`hid == 0`: `"TEST\0\0\0\0"`)
        let mut code = Vec::new();
        code.extend_from_slice(&0x3b3f_03e0u32.to_le_bytes()); // h=98 MOV W0, WZR
        code.extend_from_slice(&0xffef_7fdcu32.to_le_bytes()); // h=103 RET
        code.extend_from_slice(b"TEST\0\0\0\0");
        let m = ObjVmModule {
            archive_name: "unit.img".into(),
            raw_decrypted: Vec::new(),
            arch_tags: (0, 0, 0),
            entry_or_ver: 1,
            handler_table_size: 148,
            code,
            handler_ids: vec![98, 103, 0, 0],
            relocs: Vec::new(),
            exports: Vec::new(),
            sections: Vec::new(),
            imports: Vec::new(),
            kv_pairs: Vec::new(),
            tail_module: "unit".into(),
            tail_ver: 1,
        };
        let mut host_map = BTreeMap::new();
        host_map.insert(7u32, 0x24A100u64);
        let (elf_bytes, sum) = rebuild_objvm_to_native_elf(&m, "unit_rebuilt.so", Some(&host_map));
        assert_eq!(sum.unknown_handlers, 0);
        assert_eq!(sum.internal_funcs, 1);
        // Embedded `"TEST"` literal in `.text` is preserved verbatim and mapping symbols `$x`/`$d` exist in `.strtab`
        assert!(elf_bytes.windows(5).any(|w| w == b"TEST\0"));
        assert!(elf_bytes.windows(3).any(|w| w == b"$x\0"));
        assert!(elf_bytes.windows(3).any(|w| w == b"$d\0"));
        let parsed = crate::elf::Elf64::parse(elf_bytes).expect("parse rebuilt ELF64");
        // Function st_size trimmed to 8 bytes (2 instructions), excluding trailing 8-byte `hid == 0` literal pool!
        let fn_sym = parsed
            .symbols
            .iter()
            .find(|s| s.name == "unit_entry_000000")
            .expect("rebuilt entry symbol");
        assert_eq!(fn_sym.size, 8);
    }

    #[test]
    fn test_objvm_mid_body_hid0_not_truncated_and_vtable_fn_discovered() {
        // Function 0 (`0x00..0x10`):
        //   0x00: B +8 (-> 0x08, skipping inline 4B hid==0 constant at 0x04!) (hid=37, imm26=2)
        //   0x04: 0xDEADBEEF (hid=0 inline mid-body constant!)
        //   0x08: MOV W0, WZR (hid=98)
        //   0x0c: RET (hid=103)
        //   0x10: 0x00000000 (hid=0 trailing padding)
        // Hidden Function 1 (`0x14..0x20`, no kv_pairs direct BL, unbranched `$x` island!):
        //   0x14: STP X29, X30, [SP, #-0x10]! (hid=114)
        //   0x18: LDP X29, X30, [SP], #0x10 (hid=67)
        //   0x1c: RET (hid=103)
        let words: [u32; 8] = [
            0x1400_0002, // 0: B +8
            0xDEAD_BEEF, // 1: inline data
            0x3b3f_03e0, // 2: MOV W0, WZR
            0xffef_7fdc, // 3: RET
            0x0000_0000, // 4: padding
            0xa1bf_7bfd, // 5: STP X29, X30, [SP, #-0x10]!
            0xbc81_7bfd, // 6: LDP X29, X30, [SP], #0x10
            0xffef_7fdc, // 7: RET
        ];
        let mut code = Vec::with_capacity(words.len() * 4);
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let m = ObjVmModule {
            archive_name: "mid.img".into(),
            raw_decrypted: Vec::new(),
            arch_tags: (0, 0, 0),
            entry_or_ver: 1,
            handler_table_size: 148,
            code,
            handler_ids: vec![37, 0, 98, 103, 0, 114, 67, 103],
            relocs: Vec::new(),
            exports: Vec::new(),
            sections: Vec::new(),
            imports: Vec::new(),
            kv_pairs: Vec::new(),
            tail_module: "mid".into(),
            tail_ver: 1,
        };
        let (elf_bytes, sum) = rebuild_objvm_to_native_elf(&m, "mid_rebuilt.so", None);
        // Must reconstruct BOTH Function 0 (not split at 0x04!) AND Hidden Function 1 at 0x14!
        assert_eq!(sum.internal_funcs, 2);
        let parsed = crate::elf::Elf64::parse(elf_bytes).expect("parse rebuilt ELF64");
        let f0 = parsed
            .symbols
            .iter()
            .find(|s| s.name == "mid_entry_000000")
            .expect("entry fn");
        assert_eq!(f0.size, 16); // full 4 words (0x00..0x10), trailing padding at 0x10 trimmed!
        let f1 = parsed
            .symbols
            .iter()
            .find(|s| s.name == "mid_fn_000014")
            .expect("hidden vtable island fn");
        assert_eq!(f1.size, 12);
    }
}
