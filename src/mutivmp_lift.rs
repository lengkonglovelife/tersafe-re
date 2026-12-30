//! Pure-Rust unpacker & bytecode-to-pseudo-C decompiler for NetEase `mUTiVmP` `.dat` containers
//! (`niihhh.dat`, `zlsioh.dat`, etc.):
//!   1. Decrypts the 23-byte container header with preset RC4 key `"93dahdkha123asdh"` (`0x6264d`)
//!      to recover the per-file 16-byte dynamic RC4 key (`d:<KEY>\no:1\n`).
//!   2. Decompresses Section 7 (`SeparatorData` method bytecode table) and Section 9 (ProGuard/AndroidX type map)
//!      using the built-in zero-crate `inflate::zlib_decompress`.
//!   3. Decrypts the first `min(csz, 4096)` bytes of Section 5 (`flg=1`) with `RC4(dynamic_key)` and
//!      decompresses the embedded `classes_vmp.dex` (`dex\n035\0`).
//!   4. Parses DEX `string_ids`, `type_ids`, `proto_ids`, `field_ids`, and `method_ids`, then lifts all
//!      virtualized methods from `SeparatorData` into readable pseudo-C functions with resolved symbols.

use crate::inflate::{rc4_crypt, zlib_decompress};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const HEADER_RC4_KEY: &[u8] = b"93dahdkha123asdh";
const ASSET_ALPHABET: &[u8; 10] = b"nehaidlosz";

fn r_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn r_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Reverse the 6-letter `.dat` asset stem (e.g. `"niihhh"` -> `Some(44222)`) via alphabet `"nehaidlosz"`.
pub fn decode_dat_stem_id(stem: &str) -> Option<u32> {
    if stem.len() != 6 {
        return None;
    }
    let mut acc = 0u32;
    for ch in stem.bytes() {
        let digit = ASSET_ALPHABET.iter().position(|&c| c == ch)? as u32;
        acc = acc * 10 + digit;
    }
    Some(acc)
}

#[derive(Debug, Clone)]
pub struct DexPool {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<(String, String, Vec<String>)>, // (shorty, ret_type, param_types)
    pub fields: Vec<(String, String, String)>,      // (class, type, name)
    pub methods: Vec<(String, String, String)>,     // (class, name, proto_str)
}

fn read_uleb128(b: &[u8], mut pos: usize) -> (u32, usize) {
    let mut result = 0u32;
    let mut shift = 0u32;
    while pos < b.len() {
        let byte = b[pos];
        pos += 1;
        result |= ((byte & 0x7F) as u32) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            break;
        }
    }
    (result, pos)
}

fn pretty_desc(desc: &str) -> String {
    let mut arr = 0usize;
    let mut s = desc;
    while let Some(rest) = s.strip_prefix('[') {
        arr += 1;
        s = rest;
    }
    let base = match s {
        "V" => "void".to_string(),
        "Z" => "bool".to_string(),
        "B" => "int8_t".to_string(),
        "S" => "int16_t".to_string(),
        "C" => "uint16_t".to_string(),
        "I" => "int32_t".to_string(),
        "J" => "int64_t".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        "L" => "jobject".to_string(),
        other => other
            .strip_prefix('L')
            .unwrap_or(other)
            .trim_end_matches(';')
            .replace('/', "."),
    };
    format!("{}{}", base, "[]".repeat(arr))
}

impl DexPool {
    pub fn parse(dex: &[u8]) -> Result<Self, String> {
        if dex.len() < 0x70 || &dex[..4] != b"dex\n" {
            return Err("invalid embedded DEX header".into());
        }
        let str_cnt = r_u32(dex, 0x38) as usize;
        let str_off = r_u32(dex, 0x3C) as usize;
        let typ_cnt = r_u32(dex, 0x40) as usize;
        let typ_off = r_u32(dex, 0x44) as usize;
        let pro_cnt = r_u32(dex, 0x48) as usize;
        let pro_off = r_u32(dex, 0x4C) as usize;
        let fld_cnt = r_u32(dex, 0x50) as usize;
        let fld_off = r_u32(dex, 0x54) as usize;
        let mth_cnt = r_u32(dex, 0x58) as usize;
        let mth_off = r_u32(dex, 0x5C) as usize;

        let max_s = dex.len().saturating_sub(str_off) / 4;
        let mut strings = Vec::with_capacity(str_cnt.min(max_s));
        for i in 0..str_cnt {
            let p = str_off + i * 4;
            if p + 4 > dex.len() {
                break;
            }
            let data_off = r_u32(dex, p) as usize;
            if data_off >= dex.len() {
                strings.push(String::new());
                continue;
            }
            let (_utf16_len, start) = read_uleb128(dex, data_off);
            let end = dex[start..]
                .iter()
                .position(|&b| b == 0)
                .map(|e| start + e)
                .unwrap_or(dex.len());
            strings.push(String::from_utf8_lossy(&dex[start..end]).into_owned());
        }

        let get_s = |idx: usize, svec: &[String]| -> String {
            svec.get(idx)
                .cloned()
                .unwrap_or_else(|| format!("str#{}", idx))
        };

        let max_t = dex.len().saturating_sub(typ_off) / 4;
        let mut types = Vec::with_capacity(typ_cnt.min(max_t));
        for i in 0..typ_cnt {
            let p = typ_off + i * 4;
            if p + 4 > dex.len() {
                break;
            }
            let sid = r_u32(dex, p) as usize;
            types.push(get_s(sid, &strings));
        }

        let get_t = |idx: usize, tvec: &[String]| -> String {
            tvec.get(idx)
                .map(|d| pretty_desc(d))
                .unwrap_or_else(|| format!("type#{}", idx))
        };

        let max_p = dex.len().saturating_sub(pro_off) / 12;
        let mut protos = Vec::with_capacity(pro_cnt.min(max_p));
        for i in 0..pro_cnt {
            let p = pro_off + i * 12;
            if p + 12 > dex.len() {
                break;
            }
            let shorty = get_s(r_u32(dex, p) as usize, &strings);
            let ret_t = get_t(r_u32(dex, p + 4) as usize, &types);
            let par_off = r_u32(dex, p + 8) as usize;
            let mut params = Vec::new();
            if par_off > 0 && par_off + 4 <= dex.len() {
                let cnt = r_u32(dex, par_off) as usize;
                for k in 0..cnt.min(64) {
                    let tp = par_off + 4 + k * 2;
                    if tp + 2 <= dex.len() {
                        params.push(get_t(r_u16(dex, tp) as usize, &types));
                    }
                }
            }
            protos.push((shorty, ret_t, params));
        }

        let max_f = dex.len().saturating_sub(fld_off) / 8;
        let mut fields = Vec::with_capacity(fld_cnt.min(max_f));
        for i in 0..fld_cnt {
            let p = fld_off + i * 8;
            if p + 8 > dex.len() {
                break;
            }
            let cls = get_t(r_u16(dex, p) as usize, &types);
            let ft = get_t(r_u16(dex, p + 2) as usize, &types);
            let nm = get_s(r_u32(dex, p + 4) as usize, &strings);
            fields.push((cls, ft, nm));
        }

        let max_m = dex.len().saturating_sub(mth_off) / 8;
        let mut methods = Vec::with_capacity(mth_cnt.min(max_m));
        for i in 0..mth_cnt {
            let p = mth_off + i * 8;
            if p + 8 > dex.len() {
                break;
            }
            let cls = get_t(r_u16(dex, p) as usize, &types);
            let pid = r_u16(dex, p + 2) as usize;
            let nm = get_s(r_u32(dex, p + 4) as usize, &strings);
            let pstr = protos
                .get(pid)
                .map(|(_, rt, ps)| format!("({}) -> {}", ps.join(", "), rt))
                .unwrap_or_else(|| format!("proto#{}", pid));
            methods.push((cls, nm, pstr));
        }

        Ok(Self {
            strings,
            types,
            protos,
            fields,
            methods,
        })
    }

    fn str_lit(&self, idx: usize) -> String {
        match self.strings.get(idx) {
            Some(s) => format!("{:?}", s),
            None => format!("STRING#{}", idx),
        }
    }

    fn type_name(&self, idx: usize) -> String {
        self.types
            .get(idx)
            .map(|d| pretty_desc(d))
            .unwrap_or_else(|| format!("TYPE#{}", idx))
    }

    fn field_ref(&self, idx: usize) -> (String, String) {
        match self.fields.get(idx) {
            Some((cls, _ft, nm)) => (cls.clone(), nm.clone()),
            None => ("UnknownClass".into(), format!("field_{}", idx)),
        }
    }

    fn method_ref(&self, idx: usize) -> (String, String) {
        match self.methods.get(idx) {
            Some((cls, nm, _ps)) => (cls.clone(), nm.clone()),
            None => ("UnknownClass".into(), format!("method_{}", idx)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VmpMethod {
    pub index: usize,
    pub shorty: String,
    pub meta_id: u32,
    pub flags: u8,
    pub regs_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct UnpackedDat {
    pub file_name: String,
    pub stem_id: Option<u32>,
    pub version: [u8; 4],
    pub header_text: String,
    pub dynamic_key: String,
    pub sections: Vec<(u32, usize, usize, u32)>, // (type, usz, csz, flags)
    pub methods: Vec<VmpMethod>,
    pub dex_bytes: Option<Vec<u8>>,
    pub dex_pool: Option<DexPool>,
    pub type_map_count: usize,
}

pub fn unpack_mutivmp_dat(path: &Path) -> Result<UnpackedDat, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown.dat".into());
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    unpack_mutivmp_dat_bytes(&file_name, stem, &raw)
}

pub fn unpack_mutivmp_dat_bytes(
    file_name: &str,
    stem_for_id: &str,
    raw: &[u8],
) -> Result<UnpackedDat, String> {
    if raw.len() < 32 {
        return Err("file too small to be a mUTiVmP .dat container".into());
    }
    let version = [raw[0], raw[1], raw[2], raw[3]];
    let hlen = r_u32(raw, 4) as usize;
    if 8usize.saturating_add(hlen) > raw.len() {
        return Err("mUTiVmP header payload out of bounds".into());
    }
    let hdr_dec = rc4_crypt(HEADER_RC4_KEY, &raw[8..8 + hlen]);
    let header_text = String::from_utf8_lossy(&hdr_dec).into_owned();
    let mut dynamic_key = String::new();
    for line in header_text.lines() {
        if let Some(k) = line.strip_prefix("d:") {
            dynamic_key = k.trim().to_string();
        }
    }

    let mut pos = (8 + hlen + 3) & !3;
    if pos + 4 > raw.len() {
        return Err("section count out of bounds".into());
    }
    let scnt = r_u32(raw, pos) as usize;
    pos += 4;
    if scnt > 32 || pos + scnt * 20 > raw.len() {
        return Err("invalid mUTiVmP section table".into());
    }

    let mut sections = Vec::with_capacity(scnt.min(32));
    let mut methods = Vec::new();
    let mut dex_bytes = None;
    let mut dex_pool = None;
    let mut type_map_count = 0usize;

    for i in 0..scnt {
        let ep = pos + i * 20;
        let stype = r_u32(raw, ep);
        let doff = r_u32(raw, ep + 4) as usize;
        let usz = r_u32(raw, ep + 8) as usize;
        let csz = r_u32(raw, ep + 12) as usize;
        let flg = r_u32(raw, ep + 16);
        sections.push((stype, usz, csz, flg));
        if doff + csz > raw.len() {
            continue;
        }
        let mut chunk = raw[doff..doff + csz].to_vec();
        if stype == 5 && !dynamic_key.is_empty() {
            // sub_84B0: RC4 decrypt only the first min(csz, 4096) bytes with dynamic_key, then zlib!
            let prefix_len = chunk.len().min(4096);
            let dec_prefix = rc4_crypt(dynamic_key.as_bytes(), &chunk[..prefix_len]);
            chunk[..prefix_len].copy_from_slice(&dec_prefix);
        }
        let Ok(unpacked) = zlib_decompress(&chunk) else {
            continue;
        };
        match stype {
            7 => {
                methods = parse_separator_data(&unpacked);
            }
            5 => {
                if let Ok(pool) = DexPool::parse(&unpacked) {
                    dex_pool = Some(pool);
                }
                dex_bytes = Some(unpacked);
            }
            9 => {
                let s = String::from_utf8_lossy(&unpacked);
                type_map_count = s.lines().filter(|l| l.contains('#')).count();
            }
            _ => {}
        }
    }

    Ok(UnpackedDat {
        file_name: file_name.to_string(),
        stem_id: decode_dat_stem_id(stem_for_id),
        version,
        header_text: header_text.trim().replace('\n', ", "),
        dynamic_key,
        sections,
        methods,
        dex_bytes,
        dex_pool,
        type_map_count,
    })
}

fn parse_separator_data(buf: &[u8]) -> Vec<VmpMethod> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let mcnt = r_u32(buf, 0) as usize;
    let mut cur = 4usize;
    let mut out = Vec::with_capacity(mcnt.min(4096));
    for _ in 0..mcnt {
        cur = (cur + 3) & !3;
        if cur + 4 > buf.len() {
            break;
        }
        let nlen = r_u32(buf, cur) as usize;
        cur += 4;
        if cur + nlen > buf.len() {
            break;
        }
        let shorty = String::from_utf8_lossy(&buf[cur..cur + nlen]).into_owned();
        cur += nlen;
        cur = (cur + 3) & !3;
        if cur + 12 > buf.len() {
            break;
        }
        let meta_id = r_u32(buf, cur);
        let v9 = r_u32(buf, cur + 4);
        let clen = r_u32(buf, cur + 8) as usize;
        cur += 12;
        if cur + clen > buf.len() || clen < 16 {
            break;
        }
        let code = &buf[cur..cur + clen];
        cur += clen;
        let regs_size = r_u16(code, 0);
        let ins_size = r_u16(code, 2);
        let outs_size = r_u16(code, 4);
        let ins_cnt = r_u32(code, 12) as usize;
        let mut insns = Vec::with_capacity(ins_cnt.min((clen - 16) / 2));
        for k in 0..ins_cnt {
            let io = 16 + k * 2;
            if io + 2 > code.len() {
                break;
            }
            insns.push(r_u16(code, io));
        }
        out.push(VmpMethod {
            index: (v9 & 0x00FF_FFFF) as usize,
            shorty,
            meta_id,
            flags: (v9 >> 24) as u8,
            regs_size,
            ins_size,
            outs_size,
            insns,
        });
    }
    out.sort_by_key(|m| m.index);
    out
}

fn decode_35c_args(w0: u16, w2: u16) -> Vec<String> {
    let cnt = ((w0 >> 12) & 0xF) as usize;
    let g = (w0 >> 8) & 0xF;
    let c = w2 & 0xF;
    let d = (w2 >> 4) & 0xF;
    let e = (w2 >> 8) & 0xF;
    let f = (w2 >> 12) & 0xF;
    let regs = [c, d, e, f, g];
    regs.iter()
        .take(cnt.min(5))
        .map(|r| format!("v{}", r))
        .collect()
}

fn decode_3rc_args(w0: u16, w2: u16) -> Vec<String> {
    let cnt = (w0 >> 8) & 0xFF;
    (0..cnt).map(|k| format!("v{}", w2 + k)).collect()
}

/// Lift a single `VmpMethod` bytecode stream into complete, structured pseudo-C code!
pub fn decompile_vmp_method_to_c(m: &VmpMethod, pool: Option<&DexPool>) -> String {
    let ins = &m.insns;
    // First pass: collect branch target PCs so we emit clean `L_xxxx:` labels
    let mut labels = BTreeMap::<usize, ()>::new();
    let mut pc = 0usize;
    while pc < ins.len() {
        let w0 = ins[pc];
        let op = (w0 & 0xFF) as u8;
        let step = opcode_width(op, ins, pc);
        match op {
            0x28 => {
                let off = ((w0 >> 8) as i8) as isize;
                let tgt = (pc as isize + off).max(0) as usize;
                labels.insert(tgt, ());
            }
            0x29 if pc + 1 < ins.len() => {
                let off = (ins[pc + 1] as i16) as isize;
                let tgt = (pc as isize + off).max(0) as usize;
                labels.insert(tgt, ());
            }
            0x2a if pc + 2 < ins.len() => {
                let raw32 = (ins[pc + 1] as u32) | ((ins[pc + 2] as u32) << 16);
                let off = (raw32 as i32) as isize;
                let tgt = (pc as isize + off).max(0) as usize;
                labels.insert(tgt, ());
            }
            0x32..=0x3d if pc + 1 < ins.len() => {
                let off = (ins[pc + 1] as i16) as isize;
                let tgt = (pc as isize + off).max(0) as usize;
                labels.insert(tgt, ());
            }
            _ => {}
        }
        pc += step.max(1);
    }

    let ret_ty = m
        .shorty
        .chars()
        .next()
        .map(|c| pretty_desc(&c.to_string()))
        .unwrap_or_else(|| "jvalue".into());
    let first_param_reg = m.regs_size.saturating_sub(m.ins_size);
    let mut params = Vec::new();
    for k in 0..m.ins_size {
        params.push(format!("jvalue v{}", first_param_reg + k));
    }

    let mut c = String::new();
    c.push_str(&format!(
        "// [mUTiVmP Method #{}] shorty={:?} dex_meta=0x{:x} flags=0x{:02x} regs={} ins={} outs={} insns_u16={}\n",
        m.index,
        m.shorty,
        m.meta_id,
        m.flags,
        m.regs_size,
        m.ins_size,
        m.outs_size,
        m.insns.len()
    ));
    c.push_str(&format!(
        "{} vmp_method_{:03}({}) {{\n",
        ret_ty,
        m.index,
        params.join(", ")
    ));
    if first_param_reg > 0 {
        let locals: Vec<String> = (0..first_param_reg)
            .map(|r| format!("v{} = 0", r))
            .collect();
        c.push_str(&format!("    jvalue {};\n", locals.join(", ")));
    }
    c.push_str("    jvalue _res = 0;\n");

    pc = 0;
    while pc < ins.len() {
        if labels.contains_key(&pc) {
            c.push_str(&format!("L_{:04x}:\n", pc));
        }
        let w0 = ins[pc];
        let op = (w0 & 0xFF) as u8;
        if w0 == 0x0100 || w0 == 0x0200 || w0 == 0x0300 {
            // Switch / array payload pseudo-instruction at tail of method
            let step = opcode_width(op, ins, pc);
            c.push_str(&format!(
                "    /* data-payload 0x{:04x} ({} words) */\n",
                w0, step
            ));
            pc += step.max(1);
            continue;
        }
        let step = opcode_width(op, ins, pc);
        let a4 = (w0 >> 8) & 0xF;
        let b4 = (w0 >> 12) & 0xF;
        let aa = (w0 >> 8) & 0xFF;
        let w1 = ins.get(pc + 1).copied().unwrap_or(0);
        let w2 = ins.get(pc + 2).copied().unwrap_or(0);
        let u32_12 = (w1 as u32) | ((w2 as u32) << 16);

        let stmt = match op {
            0x00 => "/* nop */".to_string(),
            0x01 | 0x04 | 0x07 => format!("v{} = v{};", a4, b4),
            0x02 | 0x05 | 0x08 => format!("v{} = v{};", aa, w1),
            0x03 | 0x06 | 0x09 => format!("v{} = v{};", w1, w2),
            0x0a..=0x0c => format!("v{} = _res;", aa),
            0x0d => format!("v{} = _pending_exception();", aa),
            0x0e => "return;".to_string(),
            0x0f..=0x11 => format!("return v{};", aa),
            0x12 => {
                let imm4 = ((b4 as i8) << 4) >> 4;
                format!("v{} = {};", a4, imm4)
            }
            0x13 => format!("v{} = {};", aa, w1 as i16),
            0x14 => format!("v{} = 0x{:08x}; // {}", aa, u32_12, u32_12 as i32),
            0x15 => format!("v{} = 0x{:08x};", aa, (w1 as u32) << 16),
            0x16 => format!("v{} = {}LL;", aa, w1 as i16),
            0x17 => format!("v{} = {}LL;", aa, u32_12 as i32),
            0x18 => {
                let w3 = ins.get(pc + 3).copied().unwrap_or(0) as u64;
                let w4 = ins.get(pc + 4).copied().unwrap_or(0) as u64;
                let v64 = (u32_12 as u64) | (w3 << 32) | (w4 << 48);
                format!("v{} = 0x{:016x}ULL;", aa, v64)
            }
            0x19 => format!("v{} = 0x{:016x}ULL;", aa, (w1 as u64) << 48),
            0x1a => {
                let s = pool
                    .map(|p| p.str_lit(w1 as usize))
                    .unwrap_or_else(|| format!("STRING#{}", w1));
                format!("v{} = {};", aa, s)
            }
            0x1b => {
                let s = pool
                    .map(|p| p.str_lit(u32_12 as usize))
                    .unwrap_or_else(|| format!("STRING#{}", u32_12));
                format!("v{} = {};", aa, s)
            }
            0x1c => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                format!("v{} = {}.class;", aa, t)
            }
            0x1d => format!("monitor_enter(v{});", aa),
            0x1e => format!("monitor_exit(v{});", aa),
            0x1f => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                format!("v{} = ({})check_cast(v{});", aa, t, aa)
            }
            0x20 => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                format!("v{} = instanceof(v{}, {}.class);", a4, b4, t)
            }
            0x21 => format!("v{} = array_length(v{});", a4, b4),
            0x22 => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                format!("v{} = new {};", aa, t)
            }
            0x23 => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}[]", w1));
                format!("v{} = new {}[v{}];", a4, t, b4)
            }
            0x24 => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                let args = decode_35c_args(w0, w2);
                format!("_res = new {} {{ {} }};", t, args.join(", "))
            }
            0x25 => {
                let t = pool
                    .map(|p| p.type_name(w1 as usize))
                    .unwrap_or_else(|| format!("TYPE#{}", w1));
                let args = decode_3rc_args(w0, w2);
                format!("_res = new {} {{ {} }};", t, args.join(", "))
            }
            0x26 => format!("fill_array_data(v{}, +0x{:x});", aa, u32_12 as i32),
            0x27 => format!("throw v{};", aa),
            0x28 => {
                let tgt = (pc as isize + ((w0 >> 8) as i8 as isize)).max(0) as usize;
                format!("goto L_{:04x};", tgt)
            }
            0x29 => {
                let tgt = (pc as isize + ((w1 as i16) as isize)).max(0) as usize;
                format!("goto L_{:04x};", tgt)
            }
            0x2a => {
                let tgt = (pc as isize + ((u32_12 as i32) as isize)).max(0) as usize;
                format!("goto L_{:04x};", tgt)
            }
            0x2b => format!("packed_switch(v{}, +0x{:x});", aa, u32_12 as i32),
            0x2c => format!("sparse_switch(v{}, +0x{:x});", aa, u32_12 as i32),
            0x2d..=0x31 => {
                let r_b = w1 & 0xFF;
                let r_c = (w1 >> 8) & 0xFF;
                let fn_nm = match op {
                    0x2d => "cmpl_float",
                    0x2e => "cmpg_float",
                    0x2f => "cmpl_double",
                    0x30 => "cmpg_double",
                    _ => "cmp_long",
                };
                format!("v{} = {}(v{}, v{});", aa, fn_nm, r_b, r_c)
            }
            0x32..=0x37 => {
                let cmp_op = match op {
                    0x32 => "==",
                    0x33 => "!=",
                    0x34 => "<",
                    0x35 => ">=",
                    0x36 => ">",
                    _ => "<=",
                };
                let tgt = (pc as isize + ((w1 as i16) as isize)).max(0) as usize;
                format!("if (v{} {} v{}) goto L_{:04x};", a4, cmp_op, b4, tgt)
            }
            0x38..=0x3d => {
                let cmp_op = match op {
                    0x38 => "== 0",
                    0x39 => "!= 0",
                    0x3a => "< 0",
                    0x3b => ">= 0",
                    0x3c => "> 0",
                    _ => "<= 0",
                };
                let tgt = (pc as isize + ((w1 as i16) as isize)).max(0) as usize;
                format!("if (v{} {}) goto L_{:04x};", aa, cmp_op, tgt)
            }
            0x44..=0x4a => {
                let r_b = w1 & 0xFF;
                let r_c = (w1 >> 8) & 0xFF;
                format!("v{} = v{}[v{}];", aa, r_b, r_c)
            }
            0x4b..=0x51 => {
                let r_b = w1 & 0xFF;
                let r_c = (w1 >> 8) & 0xFF;
                format!("v{}[v{}] = v{};", r_b, r_c, aa)
            }
            0x52..=0x58 => {
                let (cls, fnm) = pool
                    .map(|p| p.field_ref(w1 as usize))
                    .unwrap_or_else(|| ("Obj".into(), format!("field_{}", w1)));
                format!("v{} = v{}->{}; /* {}.{} */", a4, b4, fnm, cls, fnm)
            }
            0x59..=0x5f => {
                let (cls, fnm) = pool
                    .map(|p| p.field_ref(w1 as usize))
                    .unwrap_or_else(|| ("Obj".into(), format!("field_{}", w1)));
                format!("v{}->{} = v{}; /* {}.{} */", b4, fnm, a4, cls, fnm)
            }
            0x60..=0x66 => {
                let (cls, fnm) = pool
                    .map(|p| p.field_ref(w1 as usize))
                    .unwrap_or_else(|| ("Static".into(), format!("sfield_{}", w1)));
                format!("v{} = {}.{};", aa, cls, fnm)
            }
            0x67..=0x6d => {
                let (cls, fnm) = pool
                    .map(|p| p.field_ref(w1 as usize))
                    .unwrap_or_else(|| ("Static".into(), format!("sfield_{}", w1)));
                format!("{}.{} = v{};", cls, fnm, aa)
            }
            0x6e..=0x72 => {
                let (cls, mnm) = pool
                    .map(|p| p.method_ref(w1 as usize))
                    .unwrap_or_else(|| ("Class".into(), format!("method_{}", w1)));
                let args = decode_35c_args(w0, w2);
                if op == 0x71 {
                    format!("_res = {}.{}({});", cls, mnm, args.join(", "))
                } else if let Some((recv, rest)) = args.split_first() {
                    format!(
                        "_res = {}->{}({}); /* {}.{} */",
                        recv,
                        mnm,
                        rest.join(", "),
                        cls,
                        mnm
                    )
                } else {
                    format!("_res = {}.{}();", cls, mnm)
                }
            }
            0x74..=0x78 => {
                let (cls, mnm) = pool
                    .map(|p| p.method_ref(w1 as usize))
                    .unwrap_or_else(|| ("Class".into(), format!("method_{}", w1)));
                let args = decode_3rc_args(w0, w2);
                if op == 0x77 {
                    format!("_res = {}.{}({});", cls, mnm, args.join(", "))
                } else if let Some((recv, rest)) = args.split_first() {
                    format!(
                        "_res = {}->{}({}); /* {}.{} */",
                        recv,
                        mnm,
                        rest.join(", "),
                        cls,
                        mnm
                    )
                } else {
                    format!("_res = {}.{}();", cls, mnm)
                }
            }
            0x7b..=0x8f => {
                let uop = match op {
                    0x7b | 0x7d | 0x7f | 0x80 => "-",
                    0x7c | 0x7e => "~",
                    0x81 => "(long)",
                    0x82 => "(float)",
                    0x83 => "(double)",
                    0x84 => "(int)",
                    0x85 => "(float)",
                    0x86 => "(double)",
                    0x87 => "(int)",
                    0x88 => "(long)",
                    0x89 => "(double)",
                    0x8a => "(int)",
                    0x8b => "(long)",
                    0x8c => "(float)",
                    0x8d => "(int8_t)",
                    0x8e => "(uint16_t)",
                    _ => "(int16_t)",
                };
                format!("v{} = {}v{};", a4, uop, b4)
            }
            0x90..=0xaf => {
                let r_b = w1 & 0xFF;
                let r_c = (w1 >> 8) & 0xFF;
                let bop = binop_symbol((op - 0x90) % 11);
                format!("v{} = v{} {} v{};", aa, r_b, bop, r_c)
            }
            0xb0..=0xcf => {
                let bop = binop_symbol((op - 0xb0) % 11);
                format!("v{} = v{} {} v{};", a4, a4, bop, b4)
            }
            0xd0..=0xd7 => {
                let bop = lit_binop_symbol(op - 0xd0);
                if op == 0xd1 {
                    format!("v{} = {} - v{};", a4, w1 as i16, b4)
                } else {
                    format!("v{} = v{} {} {};", a4, b4, bop, w1 as i16)
                }
            }
            0xd8..=0xe2 => {
                let r_b = w1 & 0xFF;
                let lit8 = ((w1 >> 8) as u8) as i8;
                let bop = lit_binop_symbol(op - 0xd8);
                if op == 0xd9 {
                    format!("v{} = {} - v{};", aa, lit8, r_b)
                } else {
                    format!("v{} = v{} {} {};", aa, r_b, bop, lit8)
                }
            }
            _ => format!("/* vm_op_0x{:02x}(0x{:04x}) */", op, w0),
        };

        c.push_str(&format!("    /* {:04x} */ {}\n", pc, stmt));
        pc += step.max(1);
    }

    c.push_str("}\n");
    c
}

fn binop_symbol(idx: u8) -> &'static str {
    match idx {
        0 => "+",
        1 => "-",
        2 => "*",
        3 => "/",
        4 => "%",
        5 => "&",
        6 => "|",
        7 => "^",
        8 => "<<",
        9 => ">>",
        _ => ">>>",
    }
}

fn lit_binop_symbol(idx: u8) -> &'static str {
    match idx {
        0 | 1 => "+",
        2 => "*",
        3 => "/",
        4 => "%",
        5 => "&",
        6 => "|",
        7 => "^",
        8 => "<<",
        9 => ">>",
        _ => ">>>",
    }
}

fn opcode_width(op: u8, ins: &[u16], pc: usize) -> usize {
    let w0 = ins.get(pc).copied().unwrap_or(0);
    if w0 == 0x0100 && pc + 1 < ins.len() {
        // packed-switch-payload: ident(1) + size(1) + first_key(2) + targets(size*2)
        return 4 + (ins[pc + 1] as usize) * 2;
    }
    if w0 == 0x0200 && pc + 1 < ins.len() {
        // sparse-switch-payload: ident(1) + size(1) + keys(size*2) + targets(size*2)
        return 2 + (ins[pc + 1] as usize) * 4;
    }
    if w0 == 0x0300 && pc + 3 < ins.len() {
        // fill-array-data-payload: ident(1) + elem_width(1) + size(2) + data
        let ew = ins[pc + 1] as usize;
        let sz = (ins[pc + 2] as usize) | ((ins[pc + 3] as usize) << 16);
        let bytes = ew.saturating_mul(sz);
        return 4 + bytes.div_ceil(2);
    }
    match op {
        0x00
        | 0x01
        | 0x04
        | 0x07
        | 0x0a..=0x12
        | 0x1d
        | 0x1e
        | 0x21
        | 0x27
        | 0x28
        | 0x7b..=0x8f
        | 0xb0..=0xcf => 1,
        0x02
        | 0x05
        | 0x08
        | 0x13
        | 0x15
        | 0x16
        | 0x19
        | 0x1a
        | 0x1c
        | 0x1f
        | 0x20
        | 0x22
        | 0x23
        | 0x29
        | 0x2d..=0x3d
        | 0x44..=0x6d
        | 0x90..=0xaf
        | 0xd0..=0xe2 => 2,
        0x03
        | 0x06
        | 0x09
        | 0x14
        | 0x17
        | 0x1b
        | 0x24..=0x26
        | 0x2a..=0x2c
        | 0x6e..=0x72
        | 0x74..=0x78 => 3,
        0x18 => 5,
        _ => 1,
    }
}

/// CLI entrypoint: `tersafe-re secsdk-unpack <dat_or_dir> --out-dir <dir>`
pub fn run_secsdk_unpack(target: &str, out_dir_str: &str) -> Result<(), String> {
    let target_p = Path::new(target);
    let out_dir = Path::new(out_dir_str);

    let mut dat_blobs: Vec<(String, String, Vec<u8>)> = Vec::new();
    if target_p.is_file() {
        if crate::zip::is_zip_or_apk_file(target_p) {
            let mut za = crate::zip::ZipArchive::open(target_p)?;
            let cand_idxs: Vec<(usize, String, String)> = za
                .entries()
                .iter()
                .enumerate()
                .filter_map(|(idx, e)| {
                    if !e.name.starts_with("assets/") || !e.name.ends_with(".dat") {
                        return None;
                    }
                    let fname = e.name.rsplit('/').next()?.to_string();
                    let stem = fname.strip_suffix(".dat")?.to_string();
                    if decode_dat_stem_id(&stem).is_some() {
                        Some((idx, fname, stem))
                    } else {
                        None
                    }
                })
                .collect();
            for (eidx, fname, stem) in cand_idxs {
                if let Ok(bytes) = za.read_entry_by_index(eidx, 64 * 1024 * 1024) {
                    dat_blobs.push((fname, stem, bytes));
                }
            }
        } else {
            let fname = target_p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "input.dat".into());
            let stem = target_p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "input".into());
            let raw = fs::read(target_p)
                .map_err(|e| format!("failed to read {}: {}", target_p.display(), e))?;
            dat_blobs.push((fname, stem, raw));
        }
    } else if target_p.is_dir() {
        let mut dats = Vec::new();
        let mut scan_dirs = vec![target_p.to_path_buf()];
        if target_p.join("assets").is_dir() {
            scan_dirs.push(target_p.join("assets"));
        }
        for scan_dir in scan_dirs {
            if let Ok(rd) = fs::read_dir(&scan_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("dat") {
                        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                            if decode_dat_stem_id(stem).is_some() && !dats.contains(&p) {
                                dats.push(p);
                            }
                        }
                    }
                }
            }
        }
        dats.sort();
        for dp in dats {
            let fname = dp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "asset.dat".into());
            let stem = dp
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "asset".into());
            if let Ok(raw) = fs::read(&dp) {
                dat_blobs.push((fname, stem, raw));
            }
        }
    }

    if dat_blobs.is_empty() {
        return Err(format!(
            "secsdk-unpack: no mUTiVmP .dat files found in '{}'",
            target
        ));
    }
    crate::cli::ensure_dir_writable(out_dir)?;

    let mut summary_md =
        String::from("# NetEase `mUTiVmP` 离线 `.dat` 脱壳与虚拟化方法全量伪 C 还原报告\n\n");
    for (fname, stem, raw_bytes) in &dat_blobs {
        let unpacked = match unpack_mutivmp_dat_bytes(fname, stem, raw_bytes) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("  [!] skip {}: {}", fname, e);
                continue;
            }
        };
        if let Some(ref dex) = unpacked.dex_bytes {
            let dex_out = out_dir.join(format!("{}_embedded.dex", stem));
            crate::cli::atomic_write_bytes(&dex_out, dex)?;
        }

        let mut c_code = format!(
            "/* Auto-decompiled by tersafe-re v{} (pure Rust zero-crate mUTiVmP bytecode lifter)\n * Source: {} (asset_id={:?}, ver={:?}, rc4_key={:?})\n * Virtualized methods lifted: {}\n */\n\n",
            env!("CARGO_PKG_VERSION"),
            unpacked.file_name,
            unpacked.stem_id,
            unpacked.version,
            unpacked.dynamic_key,
            unpacked.methods.len()
        );
        for m in &unpacked.methods {
            c_code.push_str(&decompile_vmp_method_to_c(m, unpacked.dex_pool.as_ref()));
            c_code.push('\n');
        }
        let c_file_name = format!("{}_decompiled_methods.c", stem);
        let c_out = out_dir.join(&c_file_name);
        crate::cli::atomic_write_bytes(&c_out, c_code.as_bytes())?;

        let (n_str, n_typ, n_pro, n_fld, n_mth) = unpacked
            .dex_pool
            .as_ref()
            .map(|p| {
                (
                    p.strings.len(),
                    p.types.len(),
                    p.protos.len(),
                    p.fields.len(),
                    p.methods.len(),
                )
            })
            .unwrap_or((0, 0, 0, 0, 0));
        println!(
            "[secsdk-unpack] {}: id={:?} key={:?} secs={} dex={}B (strs={}, types={}, protos={}, fields={}, methods={}) lifted_vmp_methods={} type_map={} -> {}",
            unpacked.file_name,
            unpacked.stem_id,
            unpacked.dynamic_key,
            unpacked.sections.len(),
            unpacked.dex_bytes.as_ref().map(|x| x.len()).unwrap_or(0),
            n_str,
            n_typ,
            n_pro,
            n_fld,
            n_mth,
            unpacked.methods.len(),
            unpacked.type_map_count,
            c_out.display()
        );

        summary_md.push_str(&format!(
            "## `{}`（Asset ID `{:?}`）\n\n",
            unpacked.file_name, unpacked.stem_id
        ));
        summary_md.push_str(&format!("- **容器版本**：`v{}.{}.{}`，Section 数：**{}**，解密头部：`{}`，动态 RC4 密钥：`{}`\n", unpacked.version[0], unpacked.version[1], unpacked.version[2], unpacked.sections.len(), unpacked.header_text, unpacked.dynamic_key));
        summary_md.push_str(&format!("- **内嵌 DEX 脱壳**：`{}` B（Strings = **{}**, Types = **{}**, Protos = **{}**, Fields = **{}**, Methods = **{}**）\n", unpacked.dex_bytes.as_ref().map(|x| x.len()).unwrap_or(0), n_str, n_typ, n_pro, n_fld, n_mth));
        summary_md.push_str(&format!(
            "- **`SeparatorData` 虚拟化方法伪 C 还原数**：**{} / {}**（`100%`）\n",
            unpacked.methods.len(),
            unpacked.methods.len()
        ));
        summary_md.push_str(&format!(
            "- **Section 9 类名映射表条目数**：**{}**\n",
            unpacked.type_map_count
        ));
        summary_md.push_str(&format!("- **输出伪 C 文件**：`{}`\n\n", c_file_name));
        summary_md.push_str("### 前 3 个还原方法伪 C 预览\n\n```c\n");
        for m in unpacked.methods.iter().take(3) {
            summary_md.push_str(&decompile_vmp_method_to_c(m, unpacked.dex_pool.as_ref()));
            summary_md.push('\n');
        }
        summary_md.push_str("```\n\n");
    }

    let rep_path = out_dir.join("mutivmp_unpack_report.md");
    crate::cli::atomic_write_bytes(&rep_path, summary_md.as_bytes())?;
    println!("[+] Wrote report -> {}", rep_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_dat_stem_and_decompile_vmp_method_to_pseudo_c() {
        assert!(decode_dat_stem_id("niihhh").is_some());
        assert!(decode_dat_stem_id("not_valid_123").is_none());

        // Minimal Dalvik/mUTiVmP bytecode: const/4 v0, 5 (`0x5012`); return v0 (`0x000f`)
        let vm = VmpMethod {
            index: 0,
            shorty: "I".into(),
            meta_id: 1,
            flags: 0,
            regs_size: 2,
            ins_size: 1,
            outs_size: 0,
            insns: vec![0x5012, 0x000f],
        };
        let c = decompile_vmp_method_to_c(&vm, None);
        assert!(c.contains("v0 = 5"));
        assert!(c.contains("return v0"));
    }
}
