//! Overflow-hardened 64-bit ARM64 ELF parser (`Elf64`), `ELF32` architecture detector,
//! and headerless raw ARM64 shellcode / cloud-payload memory view constructor (`from_raw_arm64`).

use crate::arm64::decode_b_bl_target;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub sh_type: u32,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_entsize: u64,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub bind: u8,
    pub sym_type: u8,
    pub shndx: u16,
    pub table: &'static str,
}

#[derive(Debug, Clone)]
pub struct FdeFunc {
    pub start: u64,
    pub end: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ProgramSeg {
    pub p_vaddr: u64,
    pub p_offset: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_flags: u32,
}

#[derive(Debug, Clone)]
pub struct RelocEntry {
    pub r_offset: u64,
    pub r_type: u32,
    pub r_sym: u32,
    pub r_addend: u64,
}

#[derive(Debug, Clone)]
pub struct DynSymEntry {
    pub name: String,
    pub value: u64,
    pub shndx: u16,
}

pub struct Elf64 {
    pub data: Vec<u8>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub rela_relative: BTreeMap<u64, u64>,
    pub addr_to_name: BTreeMap<u64, String>,
    pub fdes: Vec<FdeFunc>,
    pub dt_init: Option<u64>,
    dyn_init_array: Option<(u64, u64)>,
    dyn_relocs: Vec<RelocEntry>,
    dyn_syms: Vec<DynSymEntry>,
    raw_base_va: Option<u64>,
}

#[inline]
pub fn r_u16(b: &[u8], off: usize) -> u16 {
    b.get(off..off.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
pub fn r_i32(b: &[u8], off: usize) -> i32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(i32::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
pub fn r_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
pub fn r_u64(b: &[u8], off: usize) -> u64 {
    b.get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

pub fn read_cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .unwrap_or(b.len());
    String::from_utf8_lossy(&b[off..end]).into_owned()
}

pub fn bind_str(b: u8) -> &'static str {
    match b {
        0 => "LOCAL",
        1 => "GLOBAL",
        2 => "WEAK",
        _ => "OTHER",
    }
}

pub fn type_str(t: u8) -> &'static str {
    match t {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        _ => "OTHER",
    }
}

pub fn shannon_entropy(slice: &[u8]) -> f64 {
    if slice.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in slice {
        counts[b as usize] += 1;
    }
    let len = slice.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Returns true if `data` is a 32-bit ELF (`EI_CLASS == ELFCLASS32`), such as `armeabi-v7a` `.so` files.
pub fn is_elf32_binary(data: &[u8]) -> bool {
    data.len() >= 20 && &data[0..4] == b"\x7fELF" && data[4] == 1
}

fn va_to_off_segs(va: u64, segs: &[ProgramSeg], data_len: usize) -> Option<usize> {
    for seg in segs {
        let seg_end = seg.p_vaddr.saturating_add(seg.p_filesz);
        if va >= seg.p_vaddr && va < seg_end {
            let delta = va - seg.p_vaddr;
            if let Some(foff) = seg.p_offset.checked_add(delta) {
                if let Ok(off) = usize::try_from(foff) {
                    if off < data_len {
                        return Some(off);
                    }
                }
            }
        }
    }
    None
}

type ParsedPhdrs = (
    Vec<ProgramSeg>,
    Option<(usize, usize)>,
    Option<(u64, usize, usize)>,
);

fn parse_program_headers(data: &[u8]) -> ParsedPhdrs {
    let mut loads = Vec::new();
    let mut pt_dyn = None;
    let mut pt_eh_hdr = None;
    if data.len() < 64 {
        return (loads, pt_dyn, pt_eh_hdr);
    }
    let Ok(e_phoff) = usize::try_from(r_u64(data, 32)) else {
        return (loads, pt_dyn, pt_eh_hdr);
    };
    let e_phentsize = r_u16(data, 54) as usize;
    let e_phnum = r_u16(data, 56) as usize;
    if e_phentsize < 56 || e_phoff >= data.len() {
        return (loads, pt_dyn, pt_eh_hdr);
    }
    for i in 0..e_phnum {
        let Some(step) = i.checked_mul(e_phentsize) else {
            break;
        };
        let Some(o) = e_phoff.checked_add(step) else {
            break;
        };
        let Some(end) = o.checked_add(56) else {
            break;
        };
        if end > data.len() {
            break;
        }
        let p_type = r_u32(data, o);
        let p_flags = r_u32(data, o + 4);
        let p_offset = r_u64(data, o + 8);
        let p_vaddr = r_u64(data, o + 16);
        let p_filesz = r_u64(data, o + 32);
        let p_memsz = r_u64(data, o + 40);
        match p_type {
            1 => loads.push(ProgramSeg {
                p_vaddr,
                p_offset,
                p_filesz,
                p_memsz,
                p_flags,
            }),
            2 => {
                if let Ok(off) = usize::try_from(p_offset) {
                    if off < data.len() {
                        let req = usize::try_from(p_filesz).unwrap_or(usize::MAX);
                        let sz = req.min(data.len() - off);
                        pt_dyn = Some((off, sz));
                    }
                }
            }
            0x6474_e550 => {
                if let Ok(off) = usize::try_from(p_offset) {
                    if off < data.len() {
                        let req = usize::try_from(p_filesz).unwrap_or(usize::MAX);
                        let sz = req.min(data.len() - off);
                        pt_eh_hdr = Some((p_vaddr, off, sz));
                    }
                }
            }
            _ => {}
        }
    }
    (loads, pt_dyn, pt_eh_hdr)
}

fn is_arm64_func_prologue(insn: u32) -> bool {
    // PACIASP / PACIBSP / BTI c / BTI jc
    if matches!(insn, 0xD503_233F | 0xD503_237F | 0xD503_245F | 0xD503_24DF) {
        return true;
    }
    // STP Xt1, Xt2, [SP, #-imm]! (64-bit pre-index `1010_1001_10.. .... .... ..11_111. ....`)
    if (insn & 0xFFC0_03E0) == 0xA980_03E0 {
        return true;
    }
    // SUB SP, SP, #imm (`1101_0001_00.. .... .... ..11_1111_1111`)
    if (insn & 0xFF80_03FF) == 0xD100_03FF {
        return true;
    }
    false
}

impl Elf64 {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if is_elf32_binary(&data) {
            return Err(
                "Unsupported 32-bit ELF (ELF32/ARM32) binary; ARM64 ELF64 expected".to_string(),
            );
        }
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
            return Err("Not a valid 64-bit ELF binary".to_string());
        }

        let (loads, pt_dyn, pt_eh_hdr) = parse_program_headers(&data);

        let e_shoff = usize::try_from(r_u64(&data, 40)).unwrap_or(0);
        let e_shentsize = r_u16(&data, 58) as usize;
        let e_shnum = r_u16(&data, 60) as usize;
        let e_shstrndx = r_u16(&data, 62) as usize;

        let shstr_off = if e_shoff > 0 && e_shentsize >= 64 && e_shstrndx < e_shnum {
            e_shstrndx
                .checked_add(1)
                .and_then(|n| n.checked_mul(e_shentsize))
                .and_then(|bytes| e_shoff.checked_add(bytes))
                .filter(|&end| end <= data.len())
                .and_then(|_| {
                    let hdr_pos = e_shoff + e_shstrndx * e_shentsize + 24;
                    usize::try_from(r_u64(&data, hdr_pos)).ok()
                })
                .filter(|&off| off < data.len())
                .unwrap_or(0)
        } else {
            0
        };

        let mut sections = Vec::new();
        if e_shoff > 0 && e_shentsize >= 64 && e_shoff < data.len() {
            for i in 0..e_shnum {
                let Some(step) = i.checked_mul(e_shentsize) else {
                    break;
                };
                let Some(o) = e_shoff.checked_add(step) else {
                    break;
                };
                let Some(end) = o.checked_add(64) else {
                    break;
                };
                if end > data.len() {
                    break;
                }
                let sh_name = r_u32(&data, o) as usize;
                let sh_type = r_u32(&data, o + 4);
                let sh_addr = r_u64(&data, o + 16);
                let sh_offset = r_u64(&data, o + 24);
                let sh_size = r_u64(&data, o + 32);
                let sh_link = r_u32(&data, o + 40);
                let sh_entsize = r_u64(&data, o + 56);
                let name = if shstr_off > 0 {
                    shstr_off
                        .checked_add(sh_name)
                        .filter(|&so| so < data.len())
                        .map(|so| read_cstr(&data, so))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                sections.push(Section {
                    name,
                    sh_type,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    sh_entsize,
                });
            }
        }

        // Synthesize fallback `.text` and `.data` sections for section-stripped packed ELFs
        if !sections.iter().any(|s| s.name == ".text") {
            let mut exec_segs: Vec<&ProgramSeg> = loads
                .iter()
                .filter(|s| (s.p_flags & 1) != 0 && s.p_filesz > 0)
                .collect();
            exec_segs.sort_by_key(|b| std::cmp::Reverse(b.p_filesz));
            for (idx, seg) in exec_segs.iter().enumerate() {
                sections.push(Section {
                    name: if idx == 0 {
                        ".text".to_string()
                    } else {
                        format!(".text.{}", idx)
                    },
                    sh_type: 1,
                    sh_addr: seg.p_vaddr,
                    sh_offset: seg.p_offset,
                    sh_size: seg.p_filesz,
                    sh_link: 0,
                    sh_entsize: 0,
                });
            }
        }
        if !sections.iter().any(|s| s.name == ".data") {
            let rw_segs: Vec<&ProgramSeg> = loads
                .iter()
                .filter(|s| (s.p_flags & 2) != 0 && (s.p_flags & 1) == 0 && s.p_filesz > 0)
                .collect();
            for (idx, seg) in rw_segs.iter().enumerate() {
                let sname = if rw_segs.len() >= 2 && idx == 0 {
                    ".data.rel.ro".to_string()
                } else if (rw_segs.len() >= 2 && idx == 1) || (rw_segs.len() == 1 && idx == 0) {
                    ".data".to_string()
                } else {
                    format!(".data.{}", idx)
                };
                sections.push(Section {
                    name: sname,
                    sh_type: 1,
                    sh_addr: seg.p_vaddr,
                    sh_offset: seg.p_offset,
                    sh_size: seg.p_filesz,
                    sh_link: 0,
                    sh_entsize: 0,
                });
            }
        }

        let mut symbols = Vec::new();
        for sec in &sections {
            let table_name = match sec.sh_type {
                2 => ".symtab",
                11 => ".dynsym",
                _ => continue,
            };
            if sec.sh_entsize < 24 || (sec.sh_link as usize) >= sections.len() {
                continue;
            }
            let Ok(sec_off) = usize::try_from(sec.sh_offset) else {
                continue;
            };
            let Ok(ent_sz) = usize::try_from(sec.sh_entsize) else {
                continue;
            };
            if sec_off >= data.len() {
                continue;
            }
            let strtab = &sections[sec.sh_link as usize];
            let Ok(str_base) = usize::try_from(strtab.sh_offset) else {
                continue;
            };
            let max_possible = (data.len() - sec_off) / ent_sz;
            let count = usize::try_from(sec.sh_size / sec.sh_entsize)
                .unwrap_or(max_possible)
                .min(max_possible);
            for i in 0..count {
                let Some(o) = i.checked_mul(ent_sz).and_then(|s| sec_off.checked_add(s)) else {
                    break;
                };
                if o.saturating_add(24) > data.len() {
                    break;
                }
                let st_name = r_u32(&data, o) as usize;
                let st_info = data[o + 4];
                let st_shndx = r_u16(&data, o + 6);
                let st_value = r_u64(&data, o + 8);
                let st_size = r_u64(&data, o + 16);
                let Some(name_off) = str_base.checked_add(st_name) else {
                    continue;
                };
                let name = read_cstr(&data, name_off);
                if name.is_empty() {
                    continue;
                }
                symbols.push(Symbol {
                    name,
                    value: st_value,
                    size: st_size,
                    bind: st_info >> 4,
                    sym_type: st_info & 0xF,
                    shndx: st_shndx,
                    table: table_name,
                });
            }
        }

        let mut rela_relative = BTreeMap::new();
        for sec in &sections {
            if sec.sh_type == 4 && sec.sh_entsize == 24 {
                let Ok(sec_off) = usize::try_from(sec.sh_offset) else {
                    continue;
                };
                if sec_off >= data.len() {
                    continue;
                }
                let max_cnt = (data.len() - sec_off) / 24;
                let cnt = usize::try_from(sec.sh_size / 24)
                    .unwrap_or(max_cnt)
                    .min(max_cnt);
                for i in 0..cnt {
                    let o = sec_off + i * 24;
                    let r_offset = r_u64(&data, o);
                    let r_info = r_u64(&data, o + 8);
                    let r_addend = r_u64(&data, o + 16);
                    if (r_info & 0xFFFF_FFFF) == 1027 {
                        rela_relative.insert(r_offset, r_addend);
                    }
                }
            }
        }

        let mut dt_init = None;
        let mut dyn_init_array = None;
        let mut dyn_relocs = Vec::new();
        let mut dyn_syms = Vec::new();

        if let Some((d_off, d_sz)) = pt_dyn {
            let mut dt_strtab = None;
            let mut dt_strsz = 0usize;
            let mut dt_symtab = None;
            let mut dt_rela = None;
            let mut dt_relasz = 0usize;
            let mut dt_jmprel = None;
            let mut dt_pltrelsz = 0usize;
            let mut dt_init_arr_va = None;
            let mut dt_init_arr_sz = 0u64;
            let mut dt_hash = None;

            let mut p = 0usize;
            while p.saturating_add(16) <= d_sz {
                let Some(entry_off) = d_off.checked_add(p) else {
                    break;
                };
                if entry_off.saturating_add(16) > data.len() {
                    break;
                }
                let tag = r_u64(&data, entry_off);
                let val = r_u64(&data, entry_off + 8);
                if tag == 0 {
                    break;
                }
                match tag {
                    2 => dt_pltrelsz = usize::try_from(val).unwrap_or(0),
                    4 => dt_hash = Some(val),
                    5 => dt_strtab = Some(val),
                    6 => dt_symtab = Some(val),
                    7 => dt_rela = Some(val),
                    8 => dt_relasz = usize::try_from(val).unwrap_or(0),
                    10 => dt_strsz = usize::try_from(val).unwrap_or(0),
                    12 => {
                        if val != 0 {
                            dt_init = Some(val);
                        }
                    }
                    23 => dt_jmprel = Some(val),
                    25 => dt_init_arr_va = Some(val),
                    27 => dt_init_arr_sz = val,
                    _ => {}
                }
                p += 16;
            }

            if let Some(ia_va) = dt_init_arr_va {
                if dt_init_arr_sz >= 8 {
                    dyn_init_array = Some((ia_va, dt_init_arr_sz));
                }
            }

            let has_sec_rela = sections
                .iter()
                .any(|s| s.sh_type == 4 && s.sh_entsize == 24);
            let mut max_sym_idx = 0usize;
            for (rva_opt, rsz) in [(dt_rela, dt_relasz), (dt_jmprel, dt_pltrelsz)] {
                if let Some(rva) = rva_opt {
                    if let Some(roff) = va_to_off_segs(rva, &loads, data.len()) {
                        let max_cnt = (data.len() - roff) / 24;
                        let cnt = (rsz / 24).min(max_cnt);
                        for i in 0..cnt {
                            let o = roff + i * 24;
                            let r_offset = r_u64(&data, o);
                            let r_info = r_u64(&data, o + 8);
                            let r_addend = r_u64(&data, o + 16);
                            let r_type = (r_info & 0xFFFF_FFFF) as u32;
                            let r_sym = (r_info >> 32) as u32;
                            max_sym_idx = max_sym_idx.max(r_sym as usize);
                            if r_type == 1027 {
                                rela_relative.entry(r_offset).or_insert(r_addend);
                            }
                            if !has_sec_rela {
                                dyn_relocs.push(RelocEntry {
                                    r_offset,
                                    r_type,
                                    r_sym,
                                    r_addend,
                                });
                            }
                        }
                    }
                }
            }

            if !sections.iter().any(|s| s.sh_type == 11) {
                if let (Some(sym_va), Some(str_va)) = (dt_symtab, dt_strtab) {
                    if let (Some(sym_off), Some(str_off)) = (
                        va_to_off_segs(sym_va, &loads, data.len()),
                        va_to_off_segs(str_va, &loads, data.len()),
                    ) {
                        let nchain = dt_hash
                            .and_then(|hva| va_to_off_segs(hva, &loads, data.len()))
                            .filter(|&hoff| hoff.saturating_add(8) <= data.len())
                            .map(|hoff| r_u32(&data, hoff + 4) as usize);
                        let max_avail = (data.len() - sym_off) / 24;
                        let upper = if let Some(nc) = nchain {
                            nc.min(max_avail)
                        } else if str_off > sym_off {
                            ((str_off - sym_off) / 24).min(max_avail)
                        } else {
                            (max_sym_idx.saturating_add(64)).min(4096).min(max_avail)
                        };
                        for i in 0..upper {
                            let o = sym_off + i * 24;
                            if str_off > sym_off && o + 24 > str_off {
                                break;
                            }
                            let st_name = r_u32(&data, o) as usize;
                            let st_info = data[o + 4];
                            let st_shndx = r_u16(&data, o + 6);
                            let st_value = r_u64(&data, o + 8);
                            let st_size = r_u64(&data, o + 16);
                            if dt_strsz > 0 && st_name >= dt_strsz {
                                break;
                            }
                            let Some(name_off) = str_off.checked_add(st_name) else {
                                break;
                            };
                            let name = read_cstr(&data, name_off);
                            dyn_syms.push(DynSymEntry {
                                name: name.clone(),
                                value: st_value,
                                shndx: st_shndx,
                            });
                            if !name.is_empty() {
                                symbols.push(Symbol {
                                    name,
                                    value: st_value,
                                    size: st_size,
                                    bind: st_info >> 4,
                                    sym_type: st_info & 0xF,
                                    shndx: st_shndx,
                                    table: ".dynsym",
                                });
                            }
                        }
                    }
                }
            }
        }

        let mut addr_to_name = BTreeMap::new();
        for s in &symbols {
            if s.shndx != 0 && s.value != 0 && s.sym_type == 2 {
                addr_to_name
                    .entry(s.value)
                    .or_insert_with(|| s.name.clone());
            }
        }
        if let Some(init_va) = dt_init {
            addr_to_name
                .entry(init_va)
                .or_insert_with(|| "_dt_init_proc".to_string());
        }

        let mut fdes = parse_eh_frame_fdes(&data, &sections);
        if fdes.is_empty() {
            if let Some((hdr_va, hdr_off, hdr_sz)) = pt_eh_hdr {
                fdes = parse_eh_frame_via_gnu_hdr(&data, hdr_va, hdr_off, hdr_sz, &loads);
            }
        }

        Ok(Self {
            data,
            sections,
            symbols,
            rela_relative,
            addr_to_name,
            fdes,
            dt_init,
            dyn_init_array,
            dyn_relocs,
            dyn_syms,
            raw_base_va: None,
        })
    }

    /// Construct an `Elf64` analysis view over a headerless raw ARM64 code/memory dump or
    /// cloud-delivered `.bin` payload mapped at `base_va`.
    /// Automatically discovers function entry points via ARM64 prologues and `BL` call targets.
    pub fn from_raw_arm64(data: Vec<u8>, base_va: u64) -> Result<Self, String> {
        if data.len() < 4 {
            return Err("raw ARM64 image must be at least 4 bytes".to_string());
        }
        let img_len = data.len() as u64;
        let end_va = base_va
            .checked_add(img_len)
            .ok_or_else(|| "raw ARM64 base_va + size overflows 64-bit address space".to_string())?;

        let sections = vec![Section {
            name: ".text".to_string(),
            sh_type: 1,
            sh_addr: base_va,
            sh_offset: 0,
            sh_size: img_len,
            sh_link: 0,
            sh_entsize: 0,
        }];

        let mut starts = BTreeSet::new();
        starts.insert(base_va);
        let mut p = 0usize;
        while p + 4 <= data.len() {
            let va = base_va + (p as u64);
            let insn = r_u32(&data, p);
            // Direct BL target inside image
            if (insn & 0xFC00_0000) == 0x9400_0000 {
                if let Some((true, tgt)) = decode_b_bl_target(va, insn) {
                    if tgt >= base_va && tgt + 4 <= end_va && ((tgt - base_va) & 3) == 0 {
                        starts.insert(tgt);
                    }
                }
            }
            // Prologue at start or following RET / UDF / 0-padding / unconditional B
            if is_arm64_func_prologue(insn) {
                let prev_boundary = if p == 0 {
                    true
                } else {
                    let prev = r_u32(&data, p - 4);
                    prev == 0xD65F_03C0
                        || prev == 0xD65F_0FFF
                        || prev == 0
                        || (prev & 0xFC00_0000) == 0x1400_0000
                };
                if prev_boundary {
                    starts.insert(va);
                }
            }
            p += 4;
        }

        let ordered: Vec<u64> = starts.into_iter().collect();
        let mut fdes = Vec::with_capacity(ordered.len());
        let mut symbols = Vec::with_capacity(ordered.len());
        let mut addr_to_name = BTreeMap::new();

        for (idx, &f_start) in ordered.iter().enumerate() {
            let f_end = ordered.get(idx + 1).copied().unwrap_or(end_va);
            if f_end > f_start {
                let sz = f_end - f_start;
                fdes.push(FdeFunc {
                    start: f_start,
                    end: f_end,
                    size: sz,
                });
                let sym_name = format!("raw_sub_{:08x}", f_start);
                addr_to_name.insert(f_start, sym_name.clone());
                symbols.push(Symbol {
                    name: sym_name,
                    value: f_start,
                    size: sz,
                    bind: 1,
                    sym_type: 2,
                    shndx: 1,
                    table: ".raw",
                });
            }
        }

        Ok(Self {
            data,
            sections,
            symbols,
            rela_relative: BTreeMap::new(),
            addr_to_name,
            fdes,
            dt_init: None,
            dyn_init_array: None,
            dyn_relocs: Vec::new(),
            dyn_syms: Vec::new(),
            raw_base_va: Some(base_va),
        })
    }

    #[cfg(test)]
    pub fn is_raw_image(&self) -> bool {
        self.raw_base_va.is_some()
    }

    #[cfg(test)]
    pub(crate) fn synthetic_for_test(
        data: Vec<u8>,
        sections: Vec<Section>,
        symbols: Vec<Symbol>,
        fdes: Vec<FdeFunc>,
    ) -> Self {
        let mut addr_to_name = BTreeMap::new();
        for s in &symbols {
            if s.value != 0 && !s.name.is_empty() {
                addr_to_name
                    .entry(s.value)
                    .or_insert_with(|| s.name.clone());
            }
        }
        Self {
            data,
            sections,
            symbols,
            rela_relative: BTreeMap::new(),
            addr_to_name,
            fdes,
            dt_init: None,
            dyn_init_array: None,
            dyn_relocs: Vec::new(),
            dyn_syms: Vec::new(),
            raw_base_va: None,
        }
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Return `(va, file_offset, size)` for all executable sections / `PF_X` segments.
    pub fn exec_ranges(&self) -> Vec<(u64, usize, usize)> {
        let mut out = Vec::new();
        for s in &self.sections {
            if (s.name == ".text" || s.name.starts_with(".text."))
                && s.sh_type != 8
                && s.sh_size > 0
            {
                if let Ok(off) = usize::try_from(s.sh_offset) {
                    if off < self.data.len() {
                        let req = usize::try_from(s.sh_size).unwrap_or(usize::MAX);
                        let sz = req.min(self.data.len() - off);
                        if sz > 0 {
                            out.push((s.sh_addr, off, sz));
                        }
                    }
                }
            }
        }
        if out.is_empty() {
            for seg in self.program_loads() {
                if (seg.p_flags & 1) != 0 && seg.p_filesz > 0 {
                    if let Ok(off) = usize::try_from(seg.p_offset) {
                        if off < self.data.len() {
                            let req = usize::try_from(seg.p_filesz).unwrap_or(usize::MAX);
                            let sz = req.min(self.data.len() - off);
                            if sz > 0 {
                                out.push((seg.p_vaddr, off, sz));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn is_exec_va(&self, va: u64) -> bool {
        for (sva, _, sz) in self.exec_ranges() {
            if va >= sva && va < sva.saturating_add(sz as u64) {
                return true;
            }
        }
        if let Some(plt) = self.section(".plt") {
            if va >= plt.sh_addr && va < plt.sh_addr.saturating_add(plt.sh_size) {
                return true;
            }
        }
        false
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            if s.sh_type != 8
                && s.sh_size > 0
                && (s.sh_addr != 0 || s.name.starts_with(".text"))
                && va >= s.sh_addr
                && va < s.sh_addr.saturating_add(s.sh_size)
            {
                let delta = va - s.sh_addr;
                if let Some(foff) = s.sh_offset.checked_add(delta) {
                    if let Ok(off) = usize::try_from(foff) {
                        if off < self.data.len() {
                            return Some(off);
                        }
                    }
                }
            }
        }
        va_to_off_segs(va, &self.program_loads(), self.data.len())
    }

    pub fn offset_to_va(&self, off: usize) -> Option<u64> {
        let uoff = off as u64;
        for seg in self.program_loads() {
            if uoff >= seg.p_offset && uoff < seg.p_offset.saturating_add(seg.p_filesz) {
                return seg.p_vaddr.checked_add(uoff - seg.p_offset);
            }
        }
        for s in &self.sections {
            if s.sh_type != 8 && uoff >= s.sh_offset && uoff < s.sh_offset.saturating_add(s.sh_size)
            {
                return s.sh_addr.checked_add(uoff - s.sh_offset);
            }
        }
        None
    }

    pub fn read_ptr_resolved(&self, va: u64) -> u64 {
        if let Some(&addend) = self.rela_relative.get(&va) {
            return addend;
        }
        if let Some(off) = self.va_to_offset(va) {
            if off.saturating_add(8) <= self.data.len() {
                return r_u64(&self.data, off);
            }
        }
        0
    }

    pub fn read_cstr_va(&self, va: u64) -> String {
        if let Some(off) = self.va_to_offset(va) {
            read_cstr(&self.data, off)
        } else {
            String::new()
        }
    }

    pub fn parse_init_array(&self) -> Vec<(u64, u64)> {
        let mut ptrs = Vec::new();
        if let Some(init_va) = self.dt_init {
            ptrs.push((0, init_va));
        }
        if let Some(ia) = self.section(".init_array") {
            let max_cnt = self.data.len() / 8;
            let cnt = usize::try_from(ia.sh_size / 8)
                .unwrap_or(max_cnt)
                .min(max_cnt);
            for i in 0..cnt {
                let Some(slot_va) = ia.sh_addr.checked_add((i as u64) * 8) else {
                    break;
                };
                let target = self.read_ptr_resolved(slot_va);
                if target != 0 {
                    ptrs.push((slot_va, target));
                }
            }
        } else if let Some((ia_va, ia_sz)) = self.dyn_init_array {
            let max_cnt = self.data.len() / 8;
            let cnt = usize::try_from(ia_sz / 8).unwrap_or(max_cnt).min(max_cnt);
            for i in 0..cnt {
                let Some(slot_va) = ia_va.checked_add((i as u64) * 8) else {
                    break;
                };
                let target = self.read_ptr_resolved(slot_va);
                if target != 0 {
                    ptrs.push((slot_va, target));
                }
            }
        }
        ptrs
    }

    pub fn find_func_by_va(&self, va: u64) -> Option<&FdeFunc> {
        let idx = self.fdes.partition_point(|f| f.start <= va);
        if idx > 0 {
            let f = &self.fdes[idx - 1];
            if va >= f.start && va < f.end {
                return Some(f);
            }
        }
        None
    }

    pub fn program_loads(&self) -> Vec<ProgramSeg> {
        if let Some(base) = self.raw_base_va {
            return vec![ProgramSeg {
                p_vaddr: base,
                p_offset: 0,
                p_filesz: self.data.len() as u64,
                p_memsz: self.data.len() as u64,
                p_flags: 5,
            }];
        }
        parse_program_headers(&self.data).0
    }

    pub fn all_relocs(&self) -> Vec<RelocEntry> {
        if !self.dyn_relocs.is_empty() {
            return self.dyn_relocs.clone();
        }
        let mut out = Vec::new();
        for sec in &self.sections {
            if sec.sh_type == 4 && sec.sh_entsize == 24 {
                let Ok(sec_off) = usize::try_from(sec.sh_offset) else {
                    continue;
                };
                if sec_off >= self.data.len() {
                    continue;
                }
                let max_cnt = (self.data.len() - sec_off) / 24;
                let cnt = usize::try_from(sec.sh_size / 24)
                    .unwrap_or(max_cnt)
                    .min(max_cnt);
                for i in 0..cnt {
                    let o = sec_off + i * 24;
                    let r_offset = r_u64(&self.data, o);
                    let r_info = r_u64(&self.data, o + 8);
                    let r_addend = r_u64(&self.data, o + 16);
                    out.push(RelocEntry {
                        r_offset,
                        r_type: (r_info & 0xFFFF_FFFF) as u32,
                        r_sym: (r_info >> 32) as u32,
                        r_addend,
                    });
                }
            }
        }
        out
    }

    pub fn dynsym_entries(&self) -> Vec<DynSymEntry> {
        if !self.dyn_syms.is_empty() {
            return self.dyn_syms.clone();
        }
        let mut out = Vec::new();
        let Some(ds) = self.sections.iter().find(|s| s.sh_type == 11) else {
            return out;
        };
        if ds.sh_entsize < 24 || (ds.sh_link as usize) >= self.sections.len() {
            return out;
        }
        let Ok(sec_off) = usize::try_from(ds.sh_offset) else {
            return out;
        };
        let Ok(ent_sz) = usize::try_from(ds.sh_entsize) else {
            return out;
        };
        if sec_off >= self.data.len() {
            return out;
        }
        let Ok(str_base) = usize::try_from(self.sections[ds.sh_link as usize].sh_offset) else {
            return out;
        };
        let max_cnt = (self.data.len() - sec_off) / ent_sz;
        let count = usize::try_from(ds.sh_size / ds.sh_entsize)
            .unwrap_or(max_cnt)
            .min(max_cnt);
        out.reserve(count);
        for i in 0..count {
            let Some(o) = i.checked_mul(ent_sz).and_then(|s| sec_off.checked_add(s)) else {
                break;
            };
            if o.saturating_add(24) > self.data.len() {
                break;
            }
            let st_name = r_u32(&self.data, o) as usize;
            let st_shndx = r_u16(&self.data, o + 6);
            let st_value = r_u64(&self.data, o + 8);
            let name = str_base
                .checked_add(st_name)
                .map(|no| read_cstr(&self.data, no))
                .unwrap_or_default();
            out.push(DynSymEntry {
                name,
                value: st_value,
                shndx: st_shndx,
            });
        }
        out
    }
}

fn parse_eh_frame_records(
    data: &[u8],
    start_off: usize,
    end_off: usize,
    base_va: u64,
) -> Vec<FdeFunc> {
    let mut fdes = Vec::new();
    let end_off = end_off.min(data.len());
    if start_off >= end_off {
        return fdes;
    }
    let mut pos = start_off;
    while pos.saturating_add(4) <= end_off {
        let len32 = r_u32(data, pos);
        if len32 == 0 {
            break;
        }
        let (hdr_bytes, rec_len): (usize, usize) = if len32 == 0xFFFF_FFFF {
            // DWARF64 extended length marker: 4-byte marker + 8-byte u64 length
            if pos.saturating_add(12) > end_off {
                break;
            }
            let Ok(l64) = usize::try_from(r_u64(data, pos + 4)) else {
                break;
            };
            (12, l64)
        } else {
            (4, len32 as usize)
        };
        let Some(body_start) = pos.checked_add(hdr_bytes) else {
            break;
        };
        let Some(next) = body_start.checked_add(rec_len) else {
            break;
        };
        if next > end_off || next <= pos {
            break;
        }
        if body_start.saturating_add(12) <= next {
            let cie_id = r_u32(data, body_start);
            if cie_id != 0 {
                let pc_field_off = body_start + 4;
                let loc_va = base_va.wrapping_add((pc_field_off - start_off) as u64);
                let rel = r_i32(data, pc_field_off) as i64;
                let range = r_u32(data, pc_field_off + 4) as u64;
                let f_start = loc_va.wrapping_add(rel as u64);
                if range > 0 && f_start > 0 {
                    if let Some(f_end) = f_start.checked_add(range) {
                        fdes.push(FdeFunc {
                            start: f_start,
                            end: f_end,
                            size: range,
                        });
                    }
                }
            }
        }
        pos = next;
    }
    fdes.sort_by_key(|f| f.start);
    fdes
}

fn parse_eh_frame_fdes(data: &[u8], sections: &[Section]) -> Vec<FdeFunc> {
    let Some(eh) = sections.iter().find(|s| s.name == ".eh_frame") else {
        return Vec::new();
    };
    let Ok(start_off) = usize::try_from(eh.sh_offset) else {
        return Vec::new();
    };
    let sz = usize::try_from(eh.sh_size).unwrap_or(data.len());
    let end_off = start_off.saturating_add(sz).min(data.len());
    parse_eh_frame_records(data, start_off, end_off, eh.sh_addr)
}

/// Recover `.eh_frame` FDE functions from `PT_GNU_EH_FRAME` when section headers are stripped.
fn parse_eh_frame_via_gnu_hdr(
    data: &[u8],
    hdr_va: u64,
    hdr_off: usize,
    hdr_sz: usize,
    loads: &[ProgramSeg],
) -> Vec<FdeFunc> {
    if hdr_sz < 12 || hdr_off.saturating_add(12) > data.len() || data[hdr_off] != 1 {
        return Vec::new();
    }
    let eh_ptr_enc = data[hdr_off + 1];
    if eh_ptr_enc == 0x1B {
        let rel = r_i32(data, hdr_off + 4) as i64;
        let eh_va = hdr_va.wrapping_add(4).wrapping_add(rel as u64);
        if let Some(eh_off) = va_to_off_segs(eh_va, loads, data.len()) {
            let seg_end = loads
                .iter()
                .find(|s| eh_va >= s.p_vaddr && eh_va < s.p_vaddr.saturating_add(s.p_filesz))
                .and_then(|s| s.p_offset.checked_add(s.p_filesz))
                .and_then(|e| usize::try_from(e).ok())
                .unwrap_or(data.len())
                .min(data.len());
            return parse_eh_frame_records(data, eh_off, seg_end, eh_va);
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_malformed_overflow_phoff_shoff_never_panics() {
        let mut bogus = vec![0u8; 128];
        bogus[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        // e_phoff = u64::MAX - 8, e_shoff = u64::MAX - 4, huge phnum & shnum
        bogus[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        bogus[40..48].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        bogus[54..56].copy_from_slice(&56u16.to_le_bytes());
        bogus[56..58].copy_from_slice(&65535u16.to_le_bytes());
        bogus[58..60].copy_from_slice(&64u16.to_le_bytes());
        bogus[60..62].copy_from_slice(&65535u16.to_le_bytes());
        bogus[62..64].copy_from_slice(&1u16.to_le_bytes());

        let parsed = Elf64::parse(bogus).expect("overflowing offsets must degrade cleanly");
        assert!(parsed.sections.is_empty());
        assert!(parsed.fdes.is_empty());
    }

    #[test]
    fn test_elf32_detection_gives_explicit_diagnostic() {
        let mut elf32 = vec![0u8; 64];
        elf32[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1, 1, 0]);
        assert!(is_elf32_binary(&elf32));
        let err = Elf64::parse(elf32).err().expect("ELF32 must return Err");
        assert!(err.contains("ELF32"), "got: {}", err);
    }

    #[test]
    fn test_from_raw_arm64_discovers_prologues_and_bl_targets() {
        let mut raw = Vec::new();
        // fn0 @ 0x100000: STP x29, x30, [sp, #-16]!; BL 0x100010; LDP x29, x30, [sp], #16; RET
        raw.extend_from_slice(&0xA9BF_7BFDu32.to_le_bytes());
        raw.extend_from_slice(&0x9400_0003u32.to_le_bytes()); // BL +12 -> 0x100010
        raw.extend_from_slice(&0xA8C1_7BFDu32.to_le_bytes());
        raw.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // fn1 @ 0x100010: MOV w0, #42; RET
        raw.extend_from_slice(&0x5280_0540u32.to_le_bytes());
        raw.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());

        let elf = Elf64::from_raw_arm64(raw, 0x0010_0000).expect("raw arm64 ok");
        assert!(elf.is_raw_image());
        assert_eq!(elf.fdes.len(), 2);
        assert_eq!(elf.fdes[0].start, 0x0010_0000);
        assert_eq!(elf.fdes[0].end, 0x0010_0010);
        assert_eq!(elf.fdes[1].start, 0x0010_0010);
        assert_eq!(elf.va_to_offset(0x0010_0014), Some(20));
    }

    #[test]
    fn test_eh_frame_dwarf64_marker_and_zero_terminator_handled_cleanly() {
        let mut eh = Vec::new();
        // DWARF64 12-byte length header: 0xFFFF_FFFF followed by u64 length = 4, plus 4 payload bytes
        eh.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        eh.extend_from_slice(&4u64.to_le_bytes());
        eh.extend_from_slice(&[0u8; 4]);
        // Zero terminator
        eh.extend_from_slice(&0u32.to_le_bytes());
        let fdes = parse_eh_frame_records(&eh, 0, eh.len(), 0x2000);
        assert!(fdes.is_empty());
    }

    #[test]
    fn test_read_cstr_va_and_offset_roundtrip() {
        let mut ro = vec![0u8; 16];
        ro[4..12].copy_from_slice(b"tersafe\0");
        let elf = Elf64::synthetic_for_test(
            ro,
            vec![Section {
                name: ".rodata".into(),
                sh_type: 1,
                sh_addr: 0x4000,
                sh_offset: 0,
                sh_size: 16,
                sh_link: 0,
                sh_entsize: 0,
            }],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(elf.read_cstr_va(0x4004), "tersafe");
        assert_eq!(elf.offset_to_va(4), Some(0x4004));
    }
}
