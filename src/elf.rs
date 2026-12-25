use std::collections::BTreeMap;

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
}

pub fn r_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
pub fn r_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub fn r_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

pub fn read_cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..].iter().position(|&c| c == 0).map(|p| off + p).unwrap_or(b.len());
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

impl Elf64 {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
            return Err("Not a valid 64-bit ELF binary".to_string());
        }

        let e_shoff = r_u64(&data, 40) as usize;
        let e_shentsize = r_u16(&data, 58) as usize;
        let e_shnum = r_u16(&data, 60) as usize;
        let e_shstrndx = r_u16(&data, 62) as usize;

        let shstr_off = if e_shstrndx < e_shnum {
            r_u64(&data, e_shoff + e_shstrndx * e_shentsize + 24) as usize
        } else {
            0
        };

        let mut sections = Vec::with_capacity(e_shnum);
        for i in 0..e_shnum {
            let o = e_shoff + i * e_shentsize;
            let sh_name = r_u32(&data, o) as usize;
            let sh_type = r_u32(&data, o + 4);
            let sh_addr = r_u64(&data, o + 16);
            let sh_offset = r_u64(&data, o + 24);
            let sh_size = r_u64(&data, o + 32);
            let sh_link = r_u32(&data, o + 40);
            let sh_entsize = r_u64(&data, o + 56);
            let name = if shstr_off > 0 {
                read_cstr(&data, shstr_off + sh_name)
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

        let mut symbols = Vec::new();
        for sec in &sections {
            let table_name = match sec.sh_type {
                2 => ".symtab",
                11 => ".dynsym",
                _ => continue,
            };
            if sec.sh_entsize == 0 || (sec.sh_link as usize) >= sections.len() {
                continue;
            }
            let strtab = &sections[sec.sh_link as usize];
            let str_base = strtab.sh_offset as usize;
            let count = (sec.sh_size / sec.sh_entsize) as usize;
            for i in 0..count {
                let o = sec.sh_offset as usize + i * (sec.sh_entsize as usize);
                let st_name = r_u32(&data, o) as usize;
                let st_info = data[o + 4];
                let st_shndx = r_u16(&data, o + 6);
                let st_value = r_u64(&data, o + 8);
                let st_size = r_u64(&data, o + 16);
                let name = read_cstr(&data, str_base + st_name);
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
                let cnt = (sec.sh_size / 24) as usize;
                for i in 0..cnt {
                    let o = sec.sh_offset as usize + i * 24;
                    let r_offset = r_u64(&data, o);
                    let r_info = r_u64(&data, o + 8);
                    let r_addend = r_u64(&data, o + 16);
                    if (r_info & 0xFFFFFFFF) == 1027 {
                        rela_relative.insert(r_offset, r_addend);
                    }
                }
            }
        }

        let mut addr_to_name = BTreeMap::new();
        for s in &symbols {
            if s.shndx != 0 && s.value != 0 && s.sym_type == 2 {
                addr_to_name.entry(s.value).or_insert_with(|| s.name.clone());
            }
        }

        let fdes = parse_eh_frame_fdes(&data, &sections);

        Ok(Self {
            data,
            sections,
            symbols,
            rela_relative,
            addr_to_name,
            fdes,
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            if s.sh_type != 8 && s.sh_addr != 0 && va >= s.sh_addr && va < s.sh_addr + s.sh_size {
                return Some((s.sh_offset + (va - s.sh_addr)) as usize);
            }
        }
        None
    }

    pub fn read_ptr_resolved(&self, va: u64) -> u64 {
        if let Some(&addend) = self.rela_relative.get(&va) {
            return addend;
        }
        if let Some(off) = self.va_to_offset(va) {
            if off + 8 <= self.data.len() {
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
        if let Some(ia) = self.section(".init_array") {
            let cnt = (ia.sh_size / 8) as usize;
            for i in 0..cnt {
                let slot_va = ia.sh_addr + (i as u64) * 8;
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
        let mut out = Vec::new();
        if self.data.len() < 64 {
            return out;
        }
        let e_phoff = r_u64(&self.data, 32) as usize;
        let e_phentsize = r_u16(&self.data, 54) as usize;
        let e_phnum = r_u16(&self.data, 56) as usize;
        if e_phentsize < 56 {
            return out;
        }
        for i in 0..e_phnum {
            let o = e_phoff + i * e_phentsize;
            if o + 56 > self.data.len() {
                break;
            }
            let p_type = r_u32(&self.data, o);
            if p_type == 1 {
                // PT_LOAD
                let p_offset = r_u64(&self.data, o + 8);
                let p_vaddr = r_u64(&self.data, o + 16);
                let p_filesz = r_u64(&self.data, o + 32);
                let p_memsz = r_u64(&self.data, o + 40);
                out.push(ProgramSeg {
                    p_vaddr,
                    p_offset,
                    p_filesz,
                    p_memsz,
                });
            }
        }
        out
    }

    pub fn all_relocs(&self) -> Vec<RelocEntry> {
        let mut out = Vec::new();
        for sec in &self.sections {
            if sec.sh_type == 4 && sec.sh_entsize == 24 {
                let cnt = (sec.sh_size / 24) as usize;
                for i in 0..cnt {
                    let o = sec.sh_offset as usize + i * 24;
                    if o + 24 > self.data.len() {
                        break;
                    }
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
        let mut out = Vec::new();
        let Some(ds) = self.sections.iter().find(|s| s.sh_type == 11) else {
            return out;
        };
        if ds.sh_entsize < 24 || (ds.sh_link as usize) >= self.sections.len() {
            return out;
        }
        let str_base = self.sections[ds.sh_link as usize].sh_offset as usize;
        let count = (ds.sh_size / ds.sh_entsize) as usize;
        out.reserve(count);
        for i in 0..count {
            let o = ds.sh_offset as usize + i * (ds.sh_entsize as usize);
            if o + 24 > self.data.len() {
                break;
            }
            let st_name = r_u32(&self.data, o) as usize;
            let st_shndx = r_u16(&self.data, o + 6);
            let st_value = r_u64(&self.data, o + 8);
            let name = read_cstr(&self.data, str_base + st_name);
            out.push(DynSymEntry {
                name,
                value: st_value,
                shndx: st_shndx,
            });
        }
        out
    }
}

/// Parse .eh_frame FDEs (standard DWARF CIE/FDE records for AArch64 sdata4 pcrel)
fn parse_eh_frame_fdes(data: &[u8], sections: &[Section]) -> Vec<FdeFunc> {
    let mut fdes = Vec::new();
    let Some(eh) = sections.iter().find(|s| s.name == ".eh_frame") else {
        return fdes;
    };
    let start_off = eh.sh_offset as usize;
    let end_off = (start_off + eh.sh_size as usize).min(data.len());
    let base_va = eh.sh_addr;

    let mut pos = start_off;
    while pos + 4 <= end_off {
        let len = r_u32(data, pos) as usize;
        if len == 0 {
            break;
        }
        let next = pos + 4 + len;
        if next > end_off {
            break;
        }
        let cie_id = r_u32(data, pos + 4);
        if cie_id != 0 {
            // FDE: initial_location (sdata4 pcrel) at pos+8, address_range (udata4) at pos+12
            if pos + 16 <= next {
                let loc_va = base_va + ((pos + 8 - start_off) as u64);
                let rel = r_i32(data, pos + 8) as i64;
                let range = r_u32(data, pos + 12) as u64;
                let f_start = ((loc_va as i64) + rel) as u64;
                if range > 0 && f_start > 0 {
                    fdes.push(FdeFunc {
                        start: f_start,
                        end: f_start + range,
                        size: range,
                    });
                }
            }
        }
        pos = next;
    }
    fdes.sort_by_key(|f| f.start);
    fdes
}
