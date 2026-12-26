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

fn va_to_off_segs(va: u64, segs: &[ProgramSeg], data_len: usize) -> Option<usize> {
    for seg in segs {
        if va >= seg.p_vaddr && va < seg.p_vaddr + seg.p_filesz {
            let off = (seg.p_offset + (va - seg.p_vaddr)) as usize;
            if off < data_len {
                return Some(off);
            }
        }
    }
    None
}

fn parse_program_headers(data: &[u8]) -> (Vec<ProgramSeg>, Option<(usize, usize)>, Option<(u64, usize, usize)>) {
    let mut loads = Vec::new();
    let mut pt_dyn = None;
    let mut pt_eh_hdr = None;
    if data.len() < 64 {
        return (loads, pt_dyn, pt_eh_hdr);
    }
    let e_phoff = r_u64(data, 32) as usize;
    let e_phentsize = r_u16(data, 54) as usize;
    let e_phnum = r_u16(data, 56) as usize;
    if e_phentsize < 56 {
        return (loads, pt_dyn, pt_eh_hdr);
    }
    for i in 0..e_phnum {
        let o = e_phoff + i * e_phentsize;
        if o + 56 > data.len() {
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
                let off = p_offset as usize;
                let sz = (p_filesz as usize).min(data.len().saturating_sub(off));
                pt_dyn = Some((off, sz));
            }
            0x6474_e550 => {
                // PT_GNU_EH_FRAME (.eh_frame_hdr)
                let off = p_offset as usize;
                let sz = (p_filesz as usize).min(data.len().saturating_sub(off));
                pt_eh_hdr = Some((p_vaddr, off, sz));
            }
            _ => {}
        }
    }
    (loads, pt_dyn, pt_eh_hdr)
}

impl Elf64 {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
            return Err("Not a valid 64-bit ELF binary".to_string());
        }

        let (loads, pt_dyn, pt_eh_hdr) = parse_program_headers(&data);

        let e_shoff = r_u64(&data, 40) as usize;
        let e_shentsize = r_u16(&data, 58) as usize;
        let e_shnum = r_u16(&data, 60) as usize;
        let e_shstrndx = r_u16(&data, 62) as usize;

        let shstr_off = if e_shoff > 0
            && e_shentsize >= 64
            && e_shstrndx < e_shnum
            && e_shoff + (e_shstrndx + 1) * e_shentsize <= data.len()
        {
            r_u64(&data, e_shoff + e_shstrndx * e_shentsize + 24) as usize
        } else {
            0
        };

        let mut sections = Vec::new();
        if e_shoff > 0 && e_shentsize >= 64 {
            for i in 0..e_shnum {
                let o = e_shoff + i * e_shentsize;
                if o + 64 > data.len() {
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
        }

        // Synthesize fallback `.text` and `.data` sections for section-stripped packed ELFs (e.g. `libsharewind.so`)
        if !sections.iter().any(|s| s.name == ".text") {
            let mut exec_segs: Vec<&ProgramSeg> =
                loads.iter().filter(|s| (s.p_flags & 1) != 0 && s.p_filesz > 0).collect();
            // Pick largest PF_X segment as primary `.text`, and keep any extra PF_X segments as `.text.extra`
            exec_segs.sort_by(|a, b| b.p_filesz.cmp(&a.p_filesz));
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
            for seg in loads.iter().filter(|s| (s.p_flags & 2) != 0 && (s.p_flags & 1) == 0 && s.p_filesz > 0) {
                sections.push(Section {
                    name: ".data".to_string(),
                    sh_type: 1,
                    sh_addr: seg.p_vaddr,
                    sh_offset: seg.p_offset,
                    sh_size: seg.p_filesz,
                    sh_link: 0,
                    sh_entsize: 0,
                });
                break;
            }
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
                if o + 24 > data.len() {
                    break;
                }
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
                    if o + 24 > data.len() {
                        break;
                    }
                    let r_offset = r_u64(&data, o);
                    let r_info = r_u64(&data, o + 8);
                    let r_addend = r_u64(&data, o + 16);
                    if (r_info & 0xFFFFFFFF) == 1027 {
                        rela_relative.insert(r_offset, r_addend);
                    }
                }
            }
        }

        // Parse PT_DYNAMIC for DT_INIT, DT_INIT_ARRAY, and section-stripped dynamic symbols/relocations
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
            while p + 16 <= d_sz {
                let tag = r_u64(&data, d_off + p);
                let val = r_u64(&data, d_off + p + 8);
                if tag == 0 {
                    break;
                }
                match tag {
                    2 => dt_pltrelsz = val as usize,
                    4 => dt_hash = Some(val),
                    5 => dt_strtab = Some(val),
                    6 => dt_symtab = Some(val),
                    7 => dt_rela = Some(val),
                    8 => dt_relasz = val as usize,
                    10 => dt_strsz = val as usize,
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

            // Merge dynamic relocations from PT_DYNAMIC (handles section-stripped ELFs and
            // partial-section ELFs like `libthemis.so` that keep `.rela.plt` but strip `.rela.dyn`)
            let has_sec_rela = sections.iter().any(|s| s.sh_type == 4 && s.sh_entsize == 24);
            let mut max_sym_idx = 0usize;
            for (rva_opt, rsz) in [(dt_rela, dt_relasz), (dt_jmprel, dt_pltrelsz)] {
                if let Some(rva) = rva_opt {
                    if let Some(roff) = va_to_off_segs(rva, &loads, data.len()) {
                        let cnt = rsz / 24;
                        for i in 0..cnt {
                            let o = roff + i * 24;
                            if o + 24 > data.len() {
                                break;
                            }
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

            // Fallback dynamic symbol table when section headers lack SHT_DYNSYM
            if !sections.iter().any(|s| s.sh_type == 11) {
                if let (Some(sym_va), Some(str_va)) = (dt_symtab, dt_strtab) {
                    if let (Some(sym_off), Some(str_off)) = (
                        va_to_off_segs(sym_va, &loads, data.len()),
                        va_to_off_segs(str_va, &loads, data.len()),
                    ) {
                        let nchain = dt_hash
                            .and_then(|hva| va_to_off_segs(hva, &loads, data.len()))
                            .filter(|&hoff| hoff + 8 <= data.len())
                            .map(|hoff| r_u32(&data, hoff + 4) as usize);
                        let upper = if let Some(nc) = nchain {
                            nc
                        } else if str_off > sym_off {
                            (str_off - sym_off) / 24
                        } else {
                            (max_sym_idx + 64).min(4096)
                        };
                        for i in 0..upper {
                            let o = sym_off + i * 24;
                            if o + 24 > data.len() || (str_off > sym_off && o + 24 > str_off) {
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
                            let name = read_cstr(&data, str_off + st_name);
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
                addr_to_name.entry(s.value).or_insert_with(|| s.name.clone());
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
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Return `(va, file_offset, size)` for all executable sections / `PF_X` segments.
    pub fn exec_ranges(&self) -> Vec<(u64, usize, usize)> {
        let mut out = Vec::new();
        for s in &self.sections {
            if (s.name == ".text" || s.name.starts_with(".text.")) && s.sh_type != 8 && s.sh_size > 0 {
                let off = s.sh_offset as usize;
                let sz = (s.sh_size as usize).min(self.data.len().saturating_sub(off));
                if sz > 0 {
                    out.push((s.sh_addr, off, sz));
                }
            }
        }
        if out.is_empty() {
            for seg in self.program_loads() {
                if (seg.p_flags & 1) != 0 && seg.p_filesz > 0 {
                    let off = seg.p_offset as usize;
                    let sz = (seg.p_filesz as usize).min(self.data.len().saturating_sub(off));
                    if sz > 0 {
                        out.push((seg.p_vaddr, off, sz));
                    }
                }
            }
        }
        out
    }

    pub fn is_exec_va(&self, va: u64) -> bool {
        for (sva, _, sz) in self.exec_ranges() {
            if va >= sva && va < sva + (sz as u64) {
                return true;
            }
        }
        if let Some(plt) = self.section(".plt") {
            if va >= plt.sh_addr && va < plt.sh_addr + plt.sh_size {
                return true;
            }
        }
        false
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            if s.sh_type != 8 && s.sh_size > 0 && (s.sh_addr != 0 || s.name.starts_with(".text")) {
                if va >= s.sh_addr && va < s.sh_addr + s.sh_size {
                    let off = (s.sh_offset + (va - s.sh_addr)) as usize;
                    if off < self.data.len() {
                        return Some(off);
                    }
                }
            }
        }
        va_to_off_segs(va, &self.program_loads(), self.data.len())
    }

    pub fn offset_to_va(&self, off: usize) -> Option<u64> {
        let uoff = off as u64;
        for seg in self.program_loads() {
            if uoff >= seg.p_offset && uoff < seg.p_offset + seg.p_filesz {
                return Some(seg.p_vaddr + (uoff - seg.p_offset));
            }
        }
        for s in &self.sections {
            if s.sh_type != 8 && uoff >= s.sh_offset && uoff < s.sh_offset + s.sh_size {
                return Some(s.sh_addr + (uoff - s.sh_offset));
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
        if let Some(init_va) = self.dt_init {
            ptrs.push((0, init_va));
        }
        if let Some(ia) = self.section(".init_array") {
            let cnt = (ia.sh_size / 8) as usize;
            for i in 0..cnt {
                let slot_va = ia.sh_addr + (i as u64) * 8;
                let target = self.read_ptr_resolved(slot_va);
                if target != 0 {
                    ptrs.push((slot_va, target));
                }
            }
        } else if let Some((ia_va, ia_sz)) = self.dyn_init_array {
            let cnt = (ia_sz / 8) as usize;
            for i in 0..cnt {
                let slot_va = ia_va + (i as u64) * 8;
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
        parse_program_headers(&self.data).0
    }

    pub fn all_relocs(&self) -> Vec<RelocEntry> {
        if !self.dyn_relocs.is_empty() {
            return self.dyn_relocs.clone();
        }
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

fn parse_eh_frame_records(data: &[u8], start_off: usize, end_off: usize, base_va: u64) -> Vec<FdeFunc> {
    let mut fdes = Vec::new();
    let end_off = end_off.min(data.len());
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
        if cie_id != 0 && pos + 16 <= next {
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
        pos = next;
    }
    fdes.sort_by_key(|f| f.start);
    fdes
}

fn parse_eh_frame_fdes(data: &[u8], sections: &[Section]) -> Vec<FdeFunc> {
    let Some(eh) = sections.iter().find(|s| s.name == ".eh_frame") else {
        return Vec::new();
    };
    let start_off = eh.sh_offset as usize;
    let end_off = start_off + eh.sh_size as usize;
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
    if hdr_sz < 12 || hdr_off + 12 > data.len() || data[hdr_off] != 1 {
        return Vec::new();
    }
    let eh_ptr_enc = data[hdr_off + 1];
    // Standard Android NDK AArch64: DW_EH_PE_pcrel | DW_EH_PE_sdata4 (0x1B)
    if eh_ptr_enc == 0x1B {
        let rel = r_i32(data, hdr_off + 4) as i64;
        let eh_va = ((hdr_va as i64 + 4) + rel) as u64;
        if let Some(eh_off) = va_to_off_segs(eh_va, loads, data.len()) {
            // Find end of containing PT_LOAD segment
            let seg_end = loads
                .iter()
                .find(|s| eh_va >= s.p_vaddr && eh_va < s.p_vaddr + s.p_filesz)
                .map(|s| (s.p_offset + s.p_filesz) as usize)
                .unwrap_or(data.len());
            return parse_eh_frame_records(data, eh_off, seg_end, eh_va);
        }
    }
    Vec::new()
}
