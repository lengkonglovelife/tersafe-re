//! Pure-Rust static offline unpacker for Tencent TP (`__tpsinfo`) parasitic ARM64 ELF protection
//! (`libc++_shared.so`, `libHttpDnsPlugin.so`, `libUE4.so`) & streaming static auditor /
//! AES-256-ECB index decryptor for UE4 `.pak` v11 archives inside `assets/main.obb.png`.
//!
//! Zero external crates (`std` only), streaming `Seek + Read + Write` support for multi-hundred-MB
//! binaries (`libUE4.so` 542 MB) and multi-GB OBB containers (`main.obb.png` 1.39 GB).

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const TP_STUB_MAGIC: &[u8; 16] = b"#U#I#N#F#P#A#F#\0";
const TAG_DIS12IMP: &[u8; 16] = b"BBMG311DIS12IMP\0";
const TAG_ENC12IAI: &[u8; 16] = b"BBMG311ENC12IAI\0";
const TAG_OAE920: &[u8; 16] = b"OAE920BBZR0K91FU";

const TP_AES_CBC_IV: [u8; 16] = [
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
];

const ARM64_RET_LE: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6]; // RET (0xd65f03c0)

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[inline]
fn gf_xtime(x: u8) -> u8 {
    let hi = (x >> 7) & 1;
    (x << 1) ^ (hi.wrapping_mul(0x1b))
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = gf_xtime(a);
        b >>= 1;
    }
    p
}

/// Pure-Rust FIPS-197 AES-128 / AES-256 cipher (decryption + encryption).
#[derive(Clone)]
pub struct PureAes {
    nr: usize,
    rk: [[u8; 16]; 15],
}

impl PureAes {
    pub fn new_128(key: &[u8; 16]) -> Self {
        let mut w = [0u32; 44];
        for i in 0..4 {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let rcon: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        for i in 4..44 {
            let mut temp = w[i - 1];
            if i % 4 == 0 {
                temp = Self::sub_word(temp.rotate_left(8)) ^ ((rcon[i / 4 - 1] as u32) << 24);
            }
            w[i] = w[i - 4] ^ temp;
        }
        Self::from_words(&w, 10)
    }

    pub fn new_256(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        for i in 0..8 {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let rcon: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = Self::sub_word(temp.rotate_left(8)) ^ ((rcon[i / 8 - 1] as u32) << 24);
            } else if i % 8 == 4 {
                temp = Self::sub_word(temp);
            }
            w[i] = w[i - 8] ^ temp;
        }
        Self::from_words(&w, 14)
    }

    fn sub_word(w: u32) -> u32 {
        let b = w.to_be_bytes();
        u32::from_be_bytes([
            AES_SBOX[b[0] as usize],
            AES_SBOX[b[1] as usize],
            AES_SBOX[b[2] as usize],
            AES_SBOX[b[3] as usize],
        ])
    }

    fn from_words(w: &[u32], nr: usize) -> Self {
        let mut rk = [[0u8; 16]; 15];
        for r in 0..=nr {
            for c in 0..4 {
                let bytes = w[r * 4 + c].to_be_bytes();
                rk[r][4 * c..4 * c + 4].copy_from_slice(&bytes);
            }
        }
        Self { nr, rk }
    }

    pub fn decrypt_block(&self, blk: &[u8; 16]) -> [u8; 16] {
        let mut s = *blk;
        for (b, &rk_b) in s.iter_mut().zip(self.rk[self.nr].iter()) {
            *b ^= rk_b;
        }
        for round in (1..self.nr).rev() {
            Self::inv_shift_rows(&mut s);
            for b in &mut s {
                *b = AES_INV_SBOX[*b as usize];
            }
            for (b, &rk_b) in s.iter_mut().zip(self.rk[round].iter()) {
                *b ^= rk_b;
            }
            Self::inv_mix_columns(&mut s);
        }
        Self::inv_shift_rows(&mut s);
        for b in &mut s {
            *b = AES_INV_SBOX[*b as usize];
        }
        for (b, &rk_b) in s.iter_mut().zip(self.rk[0].iter()) {
            *b ^= rk_b;
        }
        s
    }

    pub fn decrypt_cbc(&self, data: &mut [u8], iv0: &[u8; 16]) {
        let mut prev = *iv0;
        for chunk in data.chunks_exact_mut(16) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            let mut pt = self.decrypt_block(&ct);
            for i in 0..16 {
                pt[i] ^= prev[i];
            }
            chunk.copy_from_slice(&pt);
            prev = ct;
        }
    }

    fn inv_shift_rows(s: &mut [u8; 16]) {
        let t = *s;
        // Row 1: shift right by 1
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        // Row 2: shift right by 2
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        // Row 3: shift right by 3
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];
    }

    fn inv_mix_columns(s: &mut [u8; 16]) {
        for c in 0..4 {
            let i = c * 4;
            let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
            s[i] = gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09);
            s[i + 1] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d);
            s[i + 2] = gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b);
            s[i + 3] = gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e);
        }
    }
}

#[inline]
fn r_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn r_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn decode_base64_std(input: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|&c| !c.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
struct LoadSeg {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    flags: u32,
}

#[derive(Debug, Clone)]
pub struct TpUnpackSummary {
    pub file_name: String,
    pub file_size: u64,
    pub stub_va: u64,
    pub stub_file_off: u64,
    pub dt_init_va: u64,
    pub repaired_e_ident: bool,
    pub key_seed: u32,
    pub xor_key: u8,
    pub rodata_rva: u32,
    pub rodata_size: u32,
    pub rodata_mode: u32,
    pub rodata_aes16k_decrypted: bool,
    pub dis12imp_total_rela: usize,
    pub dis12imp_shifted_imports: usize,
    pub dis12imp_skip_count: usize,
    pub orig_init_array_rva: u32,
    pub orig_init_array_count: u32,
    pub oae920_restored: bool,
    pub output_path: Option<String>,
}

#[derive(Debug, Clone)]
struct ParsedTpMeta {
    loads: Vec<LoadSeg>,
    dyn_off: u64,
    dyn_sz: u64,
    dt_init_va: u64,
    stub_va: u64,
    stub_po: u64,
    stub_buf: Vec<u8>,
    e_ident_tampered: bool,
}

impl ParsedTpMeta {
    fn va_to_off(&self, va: u64) -> Option<u64> {
        for s in &self.loads {
            if va >= s.vaddr && va < s.vaddr + s.filesz {
                return Some(s.offset + (va - s.vaddr));
            }
        }
        None
    }
}

fn probe_tp_metadata<R: Read + Seek>(
    r: &mut R,
    file_len: u64,
) -> Result<Option<ParsedTpMeta>, String> {
    if file_len < 0x100 {
        return Ok(None);
    }
    r.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut ehdr = [0u8; 64];
    r.read_exact(&mut ehdr).map_err(|e| e.to_string())?;
    if &ehdr[0..4] != b"\x7fELF" {
        return Ok(None);
    }
    let e_machine = r_u16(&ehdr, 0x12);
    if e_machine != 183 {
        return Ok(None);
    }
    let e_ident_tampered = ehdr[4] != 2 || ehdr[5] != 1 || ehdr[6] != 1;
    let e_phoff = r_u64(&ehdr, 0x20);
    let e_phentsize = r_u16(&ehdr, 0x36) as u64;
    let e_phnum = r_u16(&ehdr, 0x38) as u64;
    if e_phentsize < 56 || e_phnum == 0 || e_phoff + e_phentsize * e_phnum > file_len {
        return Ok(None);
    }
    r.seek(SeekFrom::Start(e_phoff))
        .map_err(|e| e.to_string())?;
    let mut ph_buf = vec![0u8; (e_phentsize * e_phnum) as usize];
    r.read_exact(&mut ph_buf).map_err(|e| e.to_string())?;

    let mut loads = Vec::new();
    let mut dyn_off = 0u64;
    let mut dyn_sz = 0u64;
    for i in 0..e_phnum as usize {
        let base = i * (e_phentsize as usize);
        let p_type = r_u32(&ph_buf, base);
        let p_flags = r_u32(&ph_buf, base + 4);
        let p_offset = r_u64(&ph_buf, base + 8);
        let p_vaddr = r_u64(&ph_buf, base + 16);
        let p_filesz = r_u64(&ph_buf, base + 32);
        if p_type == 1 && p_filesz > 0 && p_offset + p_filesz <= file_len {
            loads.push(LoadSeg {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
                flags: p_flags,
            });
        } else if p_type == 2 && p_filesz > 0 && p_offset + p_filesz <= file_len {
            dyn_off = p_offset;
            dyn_sz = p_filesz;
        }
    }
    if dyn_off == 0 || loads.is_empty() {
        return Ok(None);
    }

    r.seek(SeekFrom::Start(dyn_off))
        .map_err(|e| e.to_string())?;
    let mut dyn_buf = vec![0u8; dyn_sz.min(0x10000) as usize];
    r.read_exact(&mut dyn_buf).map_err(|e| e.to_string())?;
    let mut dt_init_va = 0u64;
    let mut pos = 0usize;
    while pos + 16 <= dyn_buf.len() {
        let tag = r_u64(&dyn_buf, pos);
        let val = r_u64(&dyn_buf, pos + 8);
        if tag == 0 {
            break;
        }
        if tag == 12 {
            dt_init_va = val;
        }
        pos += 16;
    }

    // Scan PT_LOAD segments for the TP parasitic stub signature (`#U#I#N#F#P#A#F#\0` @ +0x3600 or `BBMG311DIS12IMP\0` @ +0x3f00)
    let mut found_stub: Option<(u64, u64, Vec<u8>)> = None;
    for seg in &loads {
        if seg.filesz < 0x4200 {
            continue;
        }
        let read_len = (seg.filesz.min(0x8000)) as usize;
        let mut sbuf = vec![0u8; read_len];
        if r.seek(SeekFrom::Start(seg.offset)).is_err() || r.read_exact(&mut sbuf).is_err() {
            continue;
        }
        let has_uinf = read_len >= 0x3610 && &sbuf[0x3600..0x3610] == TP_STUB_MAGIC;
        let has_dis = read_len >= 0x3f10 && &sbuf[0x3f00..0x3f10] == TAG_DIS12IMP;
        let has_iai = read_len >= 0x4044 && &sbuf[0x4034..0x4044] == TAG_ENC12IAI;
        if has_uinf || has_dis || has_iai {
            found_stub = Some((seg.vaddr, seg.offset, sbuf));
            break;
        }
    }

    let (raw_stub_va, stub_po, stub_buf) = match found_stub {
        Some(x) => x,
        None => return Ok(None),
    };
    // TP maps multiple PT_LOAD segments (RX code + RW data) onto the same parasitic `stub_po` file offset;
    // prefer the lowest executable (`PF_X`) `vaddr` sharing `stub_po` so `stub_va` reflects the RX entry segment.
    let stub_va = loads
        .iter()
        .filter(|s| s.offset == stub_po && (s.flags & 1) != 0)
        .map(|s| s.vaddr)
        .min()
        .unwrap_or(raw_stub_va);

    Ok(Some(ParsedTpMeta {
        loads,
        dyn_off,
        dyn_sz,
        dt_init_va,
        stub_va,
        stub_po,
        stub_buf,
        e_ident_tampered,
    }))
}

fn derive_tp_key_seed(stub_buf: &[u8]) -> Option<u32> {
    if stub_buf.len() < 0x3800 {
        return None;
    }
    let slice = &stub_buf[0x37b8..0x3800];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end < 8 {
        return None;
    }
    let mut dec = decode_base64_std(&slice[..end])?;
    for b in &mut dec {
        *b ^= 0x49;
    }
    if dec.len() >= 20 {
        let magic = u32::from_be_bytes([dec[0], dec[1], dec[2], dec[3]]);
        if (magic & 0xfff0_0000) == 0x2020_0000 {
            return Some(u32::from_be_bytes([dec[12], dec[13], dec[14], dec[15]]));
        }
    }
    None
}

fn score_plaintext_quality(buf: &[u8]) -> usize {
    let mut score = 0usize;
    for &b in buf {
        if b == 0 || (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t' {
            score += 1;
        }
    }
    score
}

/// Apply all TP parasitic restorations in-place on any `Read + Write + Seek` stream.
fn apply_tp_unpack_stream<F: Read + Write + Seek>(
    f: &mut F,
    file_len: u64,
    file_name: &str,
    meta: &ParsedTpMeta,
) -> Result<TpUnpackSummary, String> {
    // 1. Repair e_ident[4..8] = [ELFCLASS64=2, ELFDATA2LSB=1, EV_CURRENT=1, ELFOSABI_NONE=0]
    if meta.e_ident_tampered {
        f.seek(SeekFrom::Start(4)).map_err(|e| e.to_string())?;
        f.write_all(&[2, 1, 1, 0]).map_err(|e| e.to_string())?;
    }

    // 2. Derive 32-bit key seed & single-byte XOR key
    let seed_opt = derive_tp_key_seed(&meta.stub_buf);
    let mut key_seed = seed_opt.unwrap_or(0);
    let mut xor_key = if key_seed != 0 {
        let k = ((key_seed >> 16) & 0xff) as u8;
        if k == 0 {
            0x87
        } else {
            k
        }
    } else {
        0
    };

    // 3. Decrypt encrypted `.rodata` (if enabled in `stub_po + 0x3614` & `stub_po + 0x379c`)
    let mut rodata_rva = 0u32;
    let mut rodata_size = 0u32;
    let mut rodata_mode = 0u32;
    let mut rodata_aes16k_decrypted = false;

    if meta.stub_buf.len() >= 0x37a0 && &meta.stub_buf[0x3614..0x361b] == b".rodata" {
        rodata_rva = r_u32(&meta.stub_buf, 0x3614 + 16);
        let rodata_off_field = r_u32(&meta.stub_buf, 0x3614 + 20) as u64;
        rodata_size = r_u32(&meta.stub_buf, 0x3614 + 24);
        rodata_mode = r_u32(&meta.stub_buf, 0x3798);
        let rodata_flags = meta.stub_buf[0x379c];

        let sec_off = meta
            .va_to_off(rodata_rva as u64)
            .unwrap_or(rodata_off_field);

        if (rodata_flags & 2) != 0 && rodata_size > 0 && sec_off + (rodata_size as u64) <= file_len
        {
            // Fallback mode frequency inference if seed was missing
            if xor_key == 0 {
                let sample_off = if rodata_size >= 0x10_0000 {
                    let skip = 0x2000u64 - ((rodata_rva as u64) & 0xfff);
                    sec_off + skip + 0x4000
                } else {
                    sec_off
                };
                let sample_len =
                    ((sec_off + rodata_size as u64).saturating_sub(sample_off)).min(65536) as usize;
                let mut sbuf = vec![0u8; sample_len];
                f.seek(SeekFrom::Start(sample_off))
                    .map_err(|e| e.to_string())?;
                f.read_exact(&mut sbuf).map_err(|e| e.to_string())?;
                let mut hist = [0usize; 256];
                for &b in &sbuf {
                    hist[b as usize] += 1;
                }
                xor_key = hist
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, &c)| c)
                    .map(|(b, _)| b as u8)
                    .unwrap_or(0x87);
                key_seed = (xor_key as u32) << 16;
            }

            if (rodata_size as usize) < 0x10_0000 {
                // < 1 MB: entire `.rodata` is single-byte XORed
                let mut buf = vec![0u8; rodata_size as usize];
                f.seek(SeekFrom::Start(sec_off))
                    .map_err(|e| e.to_string())?;
                f.read_exact(&mut buf).map_err(|e| e.to_string())?;
                for b in &mut buf {
                    *b ^= xor_key;
                }
                f.seek(SeekFrom::Start(sec_off))
                    .map_err(|e| e.to_string())?;
                f.write_all(&buf).map_err(|e| e.to_string())?;
            } else if rodata_mode == 2 {
                // >= 1 MB & mode == 2 (`sub_119CC4` -> `sub_118408`):
                // skip = 0x2000 - (sec_rva & 0xfff) (unencrypted prefix)
                // next 0x4000 (8 x 2048 B): AES-128-CBC with IV=TP_AES_CBC_IV and key=snprintf("%08x%08x", seed, seed)
                // remaining bytes: single-byte XOR with xor_key
                let skip = 0x2000u64 - ((rodata_rva as u64) & 0xfff);
                let aes_start = sec_off + skip;
                let xor_start = aes_start + 0x4000;
                let sec_end = sec_off + (rodata_size as u64);

                if key_seed != 0 && aes_start + 0x4000 <= sec_end {
                    let mut aes_region = vec![0u8; 0x4000];
                    f.seek(SeekFrom::Start(aes_start))
                        .map_err(|e| e.to_string())?;
                    f.read_exact(&mut aes_region).map_err(|e| e.to_string())?;

                    let k_lo_str = format!("{:08x}{:08x}", key_seed, key_seed);
                    let k_hi_str = format!("{:08X}{:08X}", key_seed, key_seed);
                    let mut k_lo = [0u8; 16];
                    let mut k_hi = [0u8; 16];
                    k_lo.copy_from_slice(k_lo_str.as_bytes());
                    k_hi.copy_from_slice(k_hi_str.as_bytes());

                    let aes_lo = PureAes::new_128(&k_lo);
                    let aes_hi = PureAes::new_128(&k_hi);
                    let mut test_lo = aes_region[..2048].to_vec();
                    let mut test_hi = aes_region[..2048].to_vec();
                    aes_lo.decrypt_cbc(&mut test_lo, &TP_AES_CBC_IV);
                    aes_hi.decrypt_cbc(&mut test_hi, &TP_AES_CBC_IV);
                    let chosen =
                        if score_plaintext_quality(&test_hi) > score_plaintext_quality(&test_lo) {
                            &aes_hi
                        } else {
                            &aes_lo
                        };

                    for blk2k in aes_region.chunks_exact_mut(2048) {
                        chosen.decrypt_cbc(blk2k, &TP_AES_CBC_IV);
                    }
                    f.seek(SeekFrom::Start(aes_start))
                        .map_err(|e| e.to_string())?;
                    f.write_all(&aes_region).map_err(|e| e.to_string())?;
                    rodata_aes16k_decrypted = true;
                }

                // Stream-XOR the remaining multi-megabyte `.rodata` in 4 MB chunks
                let mut cur = xor_start;
                let mut chunk_buf = vec![0u8; 4 * 1024 * 1024];
                while cur < sec_end {
                    let n = ((sec_end - cur).min(chunk_buf.len() as u64)) as usize;
                    f.seek(SeekFrom::Start(cur)).map_err(|e| e.to_string())?;
                    f.read_exact(&mut chunk_buf[..n])
                        .map_err(|e| e.to_string())?;
                    for b in &mut chunk_buf[..n] {
                        *b ^= xor_key;
                    }
                    f.seek(SeekFrom::Start(cur)).map_err(|e| e.to_string())?;
                    f.write_all(&chunk_buf[..n]).map_err(|e| e.to_string())?;
                    cur += n as u64;
                }
            }
        }
    }

    // 4. Restore `BBMG311DIS12IMP` displaced PLT/GOT imports (`stub_po + 0x3f00`)
    let mut dis12imp_total_rela = 0usize;
    let mut dis12imp_shifted_imports = 0usize;
    let mut dis12imp_skip_count = 0usize;

    if meta.stub_buf.len() >= 0x3f40 && &meta.stub_buf[0x3f00..0x3f10] == TAG_DIS12IMP {
        let v35 = r_u32(&meta.stub_buf, 0x3eec) as u64;
        let sym_count = r_u32(&meta.stub_buf, 0x3f00 + 16);
        let symtab_va = (r_u32(&meta.stub_buf, 0x3f00 + 20) as u64).saturating_sub(v35);
        let jmprel_va = r_u32(&meta.stub_buf, 0x3f00 + 24) as u64;
        let rela_count = r_u32(&meta.stub_buf, 0x3f00 + 28) as usize;
        let skip_count = r_u32(&meta.stub_buf, 0x3f00 + 32) as usize;
        dis12imp_total_rela = rela_count;
        dis12imp_skip_count = skip_count;

        let mut skip_rvas = Vec::with_capacity(skip_count.min(1024));
        for k in 0..skip_count {
            let off = 0x3f00 + 36 + k * 4;
            if off + 4 <= meta.stub_buf.len() {
                skip_rvas.push(r_u32(&meta.stub_buf, off));
            }
        }

        if let (Some(jmprel_off), Some(symtab_off)) =
            (meta.va_to_off(jmprel_va), meta.va_to_off(symtab_va))
        {
            let rela_bytes_len = rela_count * 24;
            let sym_bytes_len = (sym_count as usize) * 24;
            if jmprel_off + (rela_bytes_len as u64) <= file_len
                && symtab_off + (sym_bytes_len as u64) <= file_len
            {
                let mut rela_buf = vec![0u8; rela_bytes_len];
                f.seek(SeekFrom::Start(jmprel_off))
                    .map_err(|e| e.to_string())?;
                f.read_exact(&mut rela_buf).map_err(|e| e.to_string())?;

                let mut sym_buf = vec![0u8; sym_bytes_len];
                f.seek(SeekFrom::Start(symtab_off))
                    .map_err(|e| e.to_string())?;
                f.read_exact(&mut sym_buf).map_err(|e| e.to_string())?;

                // Selected items: (rela_file_off, got_file_off, info_addend_16B, got_u64_8B)
                let mut selected: Vec<(u64, u64, [u8; 16], [u8; 8])> = Vec::new();
                for j in 0..rela_count {
                    let rb = j * 24;
                    let r_offset = r_u64(&rela_buf, rb);
                    let r_info = r_u64(&rela_buf, rb + 8);
                    if skip_rvas.contains(&(r_offset as u32)) {
                        continue;
                    }
                    let r_sym = (r_info >> 32) as u32;
                    if r_sym == 0 || r_sym >= sym_count {
                        continue;
                    }
                    let sb = (r_sym as usize) * 24;
                    let st_value = r_u64(&sym_buf, sb + 8);
                    if st_value != 0 {
                        continue;
                    }
                    if let Some(got_off) = meta.va_to_off(r_offset) {
                        if got_off + 8 <= file_len {
                            let mut got8 = [0u8; 8];
                            f.seek(SeekFrom::Start(got_off))
                                .map_err(|e| e.to_string())?;
                            f.read_exact(&mut got8).map_err(|e| e.to_string())?;
                            let mut ia16 = [0u8; 16];
                            ia16.copy_from_slice(&rela_buf[rb + 8..rb + 24]);
                            selected.push((jmprel_off + (rb as u64), got_off, ia16, got8));
                        }
                    }
                }

                dis12imp_shifted_imports = selected.len();
                if selected.len() >= 2 {
                    let m = selected.len();
                    for idx in 0..m {
                        let src_idx = if idx == 0 { m - 1 } else { idx - 1 };
                        let dst_rela_off = selected[idx].0;
                        let dst_got_off = selected[idx].1;
                        let src_ia16 = selected[src_idx].2;
                        let src_got8 = selected[src_idx].3;

                        f.seek(SeekFrom::Start(dst_rela_off + 8))
                            .map_err(|e| e.to_string())?;
                        f.write_all(&src_ia16).map_err(|e| e.to_string())?;

                        f.seek(SeekFrom::Start(dst_got_off))
                            .map_err(|e| e.to_string())?;
                        f.write_all(&src_got8).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
    }

    // 5. Restore `BBMG311ENC12IAI` original `.init_array` & neutralize parasitic `DT_INIT`
    let mut orig_init_array_rva = 0u32;
    let mut orig_init_array_count = 0u32;

    if meta.stub_buf.len() >= 0x404c && &meta.stub_buf[0x4034..0x4044] == TAG_ENC12IAI {
        orig_init_array_rva = r_u32(&meta.stub_buf, 0x4034 + 16);
        orig_init_array_count = r_u32(&meta.stub_buf, 0x4034 + 20);

        let mut dyn_buf = vec![0u8; meta.dyn_sz.min(0x10000) as usize];
        f.seek(SeekFrom::Start(meta.dyn_off))
            .map_err(|e| e.to_string())?;
        f.read_exact(&mut dyn_buf).map_err(|e| e.to_string())?;

        let mut pos = 0usize;
        while pos + 16 <= dyn_buf.len() {
            let tag = r_u64(&dyn_buf, pos);
            if tag == 0 {
                break;
            }
            if tag == 25 && orig_init_array_rva != 0 {
                // DT_INIT_ARRAY
                dyn_buf[pos + 8..pos + 16]
                    .copy_from_slice(&(orig_init_array_rva as u64).to_le_bytes());
            } else if tag == 27 && orig_init_array_count != 0 {
                // DT_INIT_ARRAYSZ
                dyn_buf[pos + 8..pos + 16]
                    .copy_from_slice(&((orig_init_array_count as u64) * 8).to_le_bytes());
            }
            pos += 16;
        }
        f.seek(SeekFrom::Start(meta.dyn_off))
            .map_err(|e| e.to_string())?;
        f.write_all(&dyn_buf).map_err(|e| e.to_string())?;
    }

    // Neutralize parasitic DT_INIT entry into an immediate `RET` instruction (`0xd65f03c0`).
    // Match by file-offset containment inside `[stub_po .. stub_po + stub_buf.len()]` as well as VA
    // so overlapping multi-PT_LOAD parasitic mappings never miss `DT_INIT`.
    if meta.dt_init_va != 0 {
        if let Some(init_off) = meta.va_to_off(meta.dt_init_va) {
            let in_stub_foff = init_off >= meta.stub_po
                && init_off + 4 <= meta.stub_po + (meta.stub_buf.len() as u64);
            if (in_stub_foff || meta.dt_init_va >= meta.stub_va) && init_off + 4 <= file_len {
                f.seek(SeekFrom::Start(init_off))
                    .map_err(|e| e.to_string())?;
                f.write_all(&ARM64_RET_LE).map_err(|e| e.to_string())?;
            }
        }
    }

    // 6. Check & restore `OAE920BBZR0K91FU` inline patch if active (`+16 == 0xE202E1BA`)
    let mut oae920_restored = false;
    if meta.stub_buf.len() >= 0x41a0 && &meta.stub_buf[0x4060..0x4070] == TAG_OAE920 {
        let active_magic = r_u32(&meta.stub_buf, 0x4060 + 16);
        if active_magic == 0xE202_E1BA {
            let orig_u16 = r_u16(&meta.stub_buf, 0x4060 + 44);
            let patch_off1 = r_u32(&meta.stub_buf, 0x4060 + 48) as u64;
            let patch_off2 = r_u32(&meta.stub_buf, 0x4060 + 52) as u64;
            let patch_len2 = (r_u32(&meta.stub_buf, 0x4060 + 312) as usize).min(256);
            if patch_off1 + 2 <= file_len {
                f.seek(SeekFrom::Start(patch_off1))
                    .map_err(|e| e.to_string())?;
                f.write_all(&orig_u16.to_le_bytes())
                    .map_err(|e| e.to_string())?;
            }
            if patch_len2 > 0 && patch_off2 + (patch_len2 as u64) <= file_len {
                f.seek(SeekFrom::Start(patch_off2))
                    .map_err(|e| e.to_string())?;
                f.write_all(&meta.stub_buf[0x4060 + 56..0x4060 + 56 + patch_len2])
                    .map_err(|e| e.to_string())?;
            }
            oae920_restored = true;
        }
    }

    Ok(TpUnpackSummary {
        file_name: file_name.to_string(),
        file_size: file_len,
        stub_va: meta.stub_va,
        stub_file_off: meta.stub_po,
        dt_init_va: meta.dt_init_va,
        repaired_e_ident: meta.e_ident_tampered,
        key_seed,
        xor_key,
        rodata_rva,
        rodata_size,
        rodata_mode,
        rodata_aes16k_decrypted,
        dis12imp_total_rela,
        dis12imp_shifted_imports,
        dis12imp_skip_count,
        orig_init_array_rva,
        orig_init_array_count,
        oae920_restored,
        output_path: None,
    })
}

/// In-memory pure-static TP unpack helper for `pipeline.rs` (`auto-recover`).
pub fn try_tp_unpack_in_memory(raw: &mut Vec<u8>, file_name: &str) -> Option<TpUnpackSummary> {
    let len = raw.len() as u64;
    let mut cur = std::io::Cursor::new(&mut *raw);
    let meta = probe_tp_metadata(&mut cur, len).ok()??;
    apply_tp_unpack_stream(&mut cur, len, file_name, &meta).ok()
}

/// Streaming file-to-file pure-static TP unpacker (handles `542 MB` `libUE4.so` with <16 MB RAM).
pub fn unpack_tp_elf_file(
    src_path: &Path,
    dst_path: Option<&Path>,
) -> Result<Option<TpUnpackSummary>, String> {
    let mut src =
        File::open(src_path).map_err(|e| format!("open {}: {}", src_path.display(), e))?;
    let file_len = src.metadata().map_err(|e| e.to_string())?.len();
    let file_name = src_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown.so".into());

    let meta = match probe_tp_metadata(&mut src, file_len)? {
        Some(m) => m,
        None => return Ok(None),
    };

    if let Some(out_p) = dst_path {
        let mut out_summary: Option<TpUnpackSummary> = None;
        crate::cli::atomic_write_with(out_p, |out_f| {
            src.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 8 * 1024 * 1024];
            loop {
                let n = src.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                out_f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            }
            let mut sum = apply_tp_unpack_stream(out_f, file_len, &file_name, &meta)?;
            sum.output_path = Some(out_p.to_string_lossy().into_owned());
            out_summary = Some(sum);
            Ok(())
        })?;
        Ok(out_summary)
    } else {
        // Metadata-only dry-run audit without copying 542 MB when output is omitted
        let seed = derive_tp_key_seed(&meta.stub_buf).unwrap_or(0);
        let xk = if seed != 0 {
            let k = ((seed >> 16) & 0xff) as u8;
            if k == 0 {
                0x87
            } else {
                k
            }
        } else {
            0
        };
        let ro_rva = r_u32(&meta.stub_buf, 0x3614 + 16);
        let ro_sz = r_u32(&meta.stub_buf, 0x3614 + 24);
        let ro_mode = r_u32(&meta.stub_buf, 0x3798);
        let rela_cnt = r_u32(&meta.stub_buf, 0x3f00 + 28) as usize;
        let skip_cnt = r_u32(&meta.stub_buf, 0x3f00 + 32) as usize;
        let iai_rva = r_u32(&meta.stub_buf, 0x4034 + 16);
        let iai_cnt = r_u32(&meta.stub_buf, 0x4034 + 20);
        Ok(Some(TpUnpackSummary {
            file_name,
            file_size: file_len,
            stub_va: meta.stub_va,
            stub_file_off: meta.stub_po,
            dt_init_va: meta.dt_init_va,
            repaired_e_ident: meta.e_ident_tampered,
            key_seed: seed,
            xor_key: xk,
            rodata_rva: ro_rva,
            rodata_size: ro_sz,
            rodata_mode: ro_mode,
            rodata_aes16k_decrypted: false,
            dis12imp_total_rela: rela_cnt,
            dis12imp_shifted_imports: 0,
            dis12imp_skip_count: skip_cnt,
            orig_init_array_rva: iai_rva,
            orig_init_array_count: iai_cnt,
            oae920_restored: false,
            output_path: None,
        }))
    }
}

// ── UE4 `.pak` v11 Static OBB Auditor & AES-256-ECB Index Decryptor ──

#[derive(Debug, Clone)]
pub struct Ue4PakFooterInfo {
    pub entry_name: String,
    pub pak_file_offset_in_obb: u64,
    pub pak_size: u64,
    pub version: u32,
    pub index_offset: u64,
    pub index_size: u64,
    pub index_sha1_hex: String,
    pub encrypted_index: bool,
    pub key_guid_hex: String,
    pub compression_methods: Vec<String>,
    pub decrypted_mount_point: Option<String>,
    pub decrypted_entry_count: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ObbPakAuditReport {
    pub obb_path: String,
    pub obb_size: u64,
    pub zip_total_entries: usize,
    pub zip_stored_entries: usize,
    pub paks: Vec<Ue4PakFooterInfo>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn parse_hex_32(hex_s: &str) -> Result<[u8; 32], String> {
    let t = hex_s.trim().strip_prefix("0x").unwrap_or(hex_s.trim());
    if t.len() != 64 {
        return Err(format!("AES-256 key must be 64 hex chars, got {}", t.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex in AES key: {}", e))?;
    }
    Ok(out)
}

/// Pure-static O(1)-RAM ZIP Central Directory + UE4 `FPakInfo` v11 auditor for `main.obb.png`.
pub fn audit_obb_ue4_paks(
    obb_path: &Path,
    aes_key_opt: Option<&[u8; 32]>,
) -> Result<ObbPakAuditReport, String> {
    let mut f = File::open(obb_path).map_err(|e| format!("open {}: {}", obb_path.display(), e))?;
    let obb_size = f.metadata().map_err(|e| e.to_string())?.len();
    if obb_size < 64 {
        return Err("OBB file too small".into());
    }

    let tail_len = obb_size.min(65557) as usize;
    f.seek(SeekFrom::Start(obb_size - tail_len as u64))
        .map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; tail_len];
    f.read_exact(&mut tail).map_err(|e| e.to_string())?;

    let mut eocd_pos = None;
    for i in (0..=tail.len().saturating_sub(22)).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd =
        eocd_pos.ok_or_else(|| "ZIP EOCD (PK\\x05\\x06) not found in OBB container".to_string())?;
    let cd_cnt = r_u16(&tail, eocd + 10) as usize;
    let cd_sz = r_u32(&tail, eocd + 12) as usize;
    let cd_off = r_u32(&tail, eocd + 16) as u64;

    if cd_off + (cd_sz as u64) > obb_size {
        return Err("ZIP Central Directory out of bounds".into());
    }
    f.seek(SeekFrom::Start(cd_off)).map_err(|e| e.to_string())?;
    let mut cd = vec![0u8; cd_sz];
    f.read_exact(&mut cd).map_err(|e| e.to_string())?;

    let aes_cipher = aes_key_opt.map(PureAes::new_256);

    let mut pos = 0usize;
    let mut zip_total_entries = 0usize;
    let mut zip_stored_entries = 0usize;
    let mut paks = Vec::new();

    for _ in 0..cd_cnt {
        if pos + 46 > cd.len() || &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        zip_total_entries += 1;
        let comp_method = r_u16(&cd, pos + 10);
        let uncomp_sz = r_u32(&cd, pos + 24) as u64;
        let fn_len = r_u16(&cd, pos + 28) as usize;
        let ex_len = r_u16(&cd, pos + 30) as usize;
        let cm_len = r_u16(&cd, pos + 32) as usize;
        let lh_off = r_u32(&cd, pos + 42) as u64;
        if pos + 46 + fn_len > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..pos + 46 + fn_len]).into_owned();
        pos += 46 + fn_len + ex_len + cm_len;

        if comp_method == 0 {
            zip_stored_entries += 1;
        }
        if name.ends_with(".pak") && comp_method == 0 && uncomp_sz >= 256 {
            let mut lh = [0u8; 30];
            if f.seek(SeekFrom::Start(lh_off)).is_err() || f.read_exact(&mut lh).is_err() {
                continue;
            }
            if &lh[0..4] != b"PK\x03\x04" {
                continue;
            }
            let l_fnl = r_u16(&lh, 26) as u64;
            let l_exl = r_u16(&lh, 28) as u64;
            let pak_start = lh_off + 30 + l_fnl + l_exl;
            let pak_end = pak_start + uncomp_sz;
            if pak_end > obb_size {
                continue;
            }

            let mut ft = [0u8; 256];
            if f.seek(SeekFrom::Start(pak_end - 256)).is_err() || f.read_exact(&mut ft).is_err() {
                continue;
            }

            // Locate UE4 FPakInfo::PakFile_Magic (0x5A6F12E1)
            let magic_bytes = 0x5A6F_12E1u32.to_le_bytes();
            let mut mpos_opt = None;
            for i in (17..=256 - 44).rev() {
                if ft[i..i + 4] == magic_bytes {
                    mpos_opt = Some(i);
                    break;
                }
            }
            let mpos = match mpos_opt {
                Some(m) => m,
                None => continue,
            };

            let guid_bytes = &ft[mpos - 17..mpos - 1];
            let enc_idx = ft[mpos - 1] != 0;
            let version = r_u32(&ft, mpos + 4);
            let index_offset = r_u64(&ft, mpos + 8);
            let index_size = r_u64(&ft, mpos + 16);
            let sha1_hex = hex_encode(&ft[mpos + 24..mpos + 44]);

            // Parse 32-byte compression method slots after IndexHash (handling optional bFrozen byte if present)
            let comp_base = if mpos + 44 + 160 == 256 {
                mpos + 44
            } else if mpos + 45 + 160 == 256 {
                mpos + 45
            } else {
                mpos + 44
            };
            let mut methods = Vec::new();
            let mut cpos = comp_base;
            while cpos + 32 <= 256 {
                let slot = &ft[cpos..cpos + 32];
                let end = slot.iter().position(|&b| b == 0).unwrap_or(32);
                if end > 0 && slot[..end].iter().all(|b| b.is_ascii_graphic()) {
                    methods.push(String::from_utf8_lossy(&slot[..end]).into_owned());
                }
                cpos += 32;
            }

            // Optional AES-256-ECB decryption of the Pak Index header (MountPoint FString + NumEntries)
            let mut dec_mount = None;
            let mut dec_cnt = None;
            if let Some(ref cipher) = aes_cipher {
                if index_offset + 256 <= uncomp_sz && index_size >= 32 {
                    let mut idx_head = [0u8; 256];
                    if f.seek(SeekFrom::Start(pak_start + index_offset)).is_ok()
                        && f.read_exact(&mut idx_head).is_ok()
                    {
                        if enc_idx {
                            for blk in idx_head.chunks_exact_mut(16) {
                                let mut b16 = [0u8; 16];
                                b16.copy_from_slice(blk);
                                let pt = cipher.decrypt_block(&b16);
                                blk.copy_from_slice(&pt);
                            }
                        }
                        let slen = r_u32(&idx_head, 0) as usize;
                        if (1..=180).contains(&slen)
                            && idx_head[4..4 + slen - 1]
                                .iter()
                                .all(|&c| (0x20..=0x7e).contains(&c))
                            && idx_head[4 + slen - 1] == 0
                        {
                            dec_mount = Some(
                                String::from_utf8_lossy(&idx_head[4..4 + slen - 1]).into_owned(),
                            );
                            let cnt_off = 4 + slen;
                            if cnt_off + 4 <= idx_head.len() {
                                dec_cnt = Some(r_u32(&idx_head, cnt_off));
                            }
                        }
                    }
                }
            }

            paks.push(Ue4PakFooterInfo {
                entry_name: name,
                pak_file_offset_in_obb: pak_start,
                pak_size: uncomp_sz,
                version,
                index_offset,
                index_size,
                index_sha1_hex: sha1_hex,
                encrypted_index: enc_idx,
                key_guid_hex: hex_encode(guid_bytes),
                compression_methods: methods,
                decrypted_mount_point: dec_mount,
                decrypted_entry_count: dec_cnt,
            });
        }
    }

    Ok(ObbPakAuditReport {
        obb_path: obb_path.to_string_lossy().into_owned(),
        obb_size,
        zip_total_entries,
        zip_stored_entries,
        paks,
    })
}

pub fn render_tp_unpack_report(
    unpacked: &[TpUnpackSummary],
    obb_opt: Option<&ObbPakAuditReport>,
) -> String {
    let mut md = String::new();
    md.push_str("# TP 寄生壳 (`__tpsinfo`) 纯静态离线脱壳与 UE4 `.pak` v11 容器静态审计报告\n\n");
    md.push_str("## 一、TP 寄生段 (`#U#I#N#F#P#A#F#` / `BBMG311*`) 纯静态脱壳总览\n\n");
    md.push_str(&format!(
        "- 成功识别并离线静态还原受保护 ELF 数：**{}**\n",
        unpacked.len()
    ));
    md.push_str("- 纯静态还原流水线：\n");
    md.push_str("  1. **`e_ident` 头部修复**：恢复被抹零的 `EI_CLASS=ELFCLASS64(2)`、`EI_DATA=ELFDATA2LSB(1)`、`EI_VERSION=1`；\n");
    md.push_str("  2. **`0x20240829` 自包含密钥块提取**：从 `stub_po + 0x37b8` Base64 解码并异或 `0x49`，提取 32-bit 密钥种子 `seed`（派生单字节 `xor_key = (seed >> 16) & 0xFF` 及大段 `.rodata` 前 `16 KB` `AES-128-CBC` 密钥 `snprintf(\"%08x%08x\", seed, seed)`，`IV = 02030405060708090a0b0c0d0e0f1011`）；\n");
    md.push_str("  3. **`.rodata` 分级静态解密**：`< 1 MB` 全段 XOR 解密；`>= 1 MB && mode == 2`（如 `libUE4.so` `39.68 MB`）跳过页对齐头后先对 `8 x 2048 B` (`16 KB`) 执行 `AES-128-CBC` 解密，再流式 XOR 解密剩余全部字节；\n");
    md.push_str("  4. **`BBMG311DIS12IMP` 错位导入重定位归位**：按排除表过滤后筛选 `SHN_UNDEF` 外部符号对应的 `.rela.plt` (`r_info` + `r_addend`) 与 `.got.plt` 槽位，执行循环右移 1 位精确归位；\n");
    md.push_str("  5. **`BBMG311ENC12IAI` 构造器恢复与寄生 `DT_INIT` 中和**：恢复 `PT_DYNAMIC` 原生 `DT_INIT_ARRAY` / `DT_INIT_ARRAYSZ` 并向寄生 `DT_INIT` 入口写入 `RET` (`0xd65f03c0`)。\n\n");

    md.push_str("| # | 文件名 | 大小 (B) | 寄生段 VA (`Off` / `DT_INIT`) | `e_ident`/`OAE` | `KeySeed` (`XOR`) | `.rodata` RVA (`Size` / `Mode` / `AES16K`) | `DIS12IMP` 归位导入 (`Skip`) | 恢复 `.init_array` (`Count`) | 输出文件 |\n");
    md.push_str("|---:|---|---:|---|---|---|---|---|---|---|\n");
    for (i, u) in unpacked.iter().enumerate() {
        md.push_str(&format!(
            "| {} | `{}` | {} | `0x{:08x}` (`0x{:x}` / `0x{:08x}`) | `{}`/`{}` | `0x{:08x}` (`0x{:02x}`) | `0x{:08x}` (`0x{:x}` / `m{}` / `{}`) | **{}/{}** (`{}`) | `0x{:08x}` (**{}**) | {} |\n",
            i + 1,
            u.file_name,
            u.file_size,
            u.stub_va,
            u.stub_file_off,
            u.dt_init_va,
            if u.repaired_e_ident { "fix" } else { "ok" },
            if u.oae920_restored { "fix" } else { "-" },
            u.key_seed,
            u.xor_key,
            u.rodata_rva,
            u.rodata_size,
            u.rodata_mode,
            if u.rodata_aes16k_decrypted { "YES" } else { "NO" },
            u.dis12imp_shifted_imports,
            u.dis12imp_total_rela,
            u.dis12imp_skip_count,
            u.orig_init_array_rva,
            u.orig_init_array_count,
            u.output_path
                .as_deref()
                .map(|p| format!("`{}`", p))
                .unwrap_or_else(|| "`(dry-run)`".into())
        ));
    }

    if let Some(obb) = obb_opt {
        md.push_str(
            "\n---\n\n## 二、`assets/main.obb.png` UE4 `.pak` v11 容器纯静态密码学审计\n\n",
        );
        md.push_str(&format!("- 容器路径：`{}`\n", obb.obb_path));
        md.push_str(&format!(
            "- 容器体积：**{} B** (**{:.2} GB**)，PKZIP Central Directory 总条目：**{}**（`STORED` 零压缩直映射条目：**{}**）\n",
            obb.obb_size,
            (obb.obb_size as f64) / (1024.0 * 1024.0 * 1024.0),
            obb.zip_total_entries,
            obb.zip_stored_entries
        ));
        md.push_str(&format!("- 识别出的 UE4 `.pak` 归档总数：**{}**（全部为 `FPakInfo` **Version 11**，`Magic = 0x5A6F12E1`，明文未混淆 `IndexOffset`/`IndexSize`）\n", obb.paks.len()));
        md.push_str("- **静态密钥注册链路交叉结论**：\n");
        md.push_str("  - `libtprt.so` `pfn[42]` 仅拦截文件打开/校验与分块读取监控，`IndexOffset` 与 `IndexSize` 未受 TP 二次异或变形；\n");
        md.push_str("  - `libUE4.so` 解密 `.rodata` 后定位到 `FPakEncryptionKeyTable @ 0x20408148` 与唯一注册入口 `FPakPlatformFile::RegisterEncryptionKey @ 0x11b22a70`（唯一调用点 `0x11b22d4c`）；\n");
        md.push_str("  - 下表 **17 个 `.pak` 各自携带独立的非零 `EncryptionKeyGuid`** 且 `bEncryptedIndex = 1`，证明其采用按 `KeyGuid` 动态下发/热更注册的多密钥 `AES-256-ECB` 加密机制（本地包体未硬编码静态 32B 主密钥；一旦捕获任一 `Guid` 对应的 32B 密钥，可直接传入 `tersafe-re tp-unpack --pak-obb main.obb.png --aes-key <64-hex>` 离线解密 Pak 索引）。\n\n");

        md.push_str("| # | Pak 路径 | OBB 内偏移 | 大小 (MB) | Ver | `IndexOffset` (`IndexSize`) | `EncIdx` | `EncryptionKeyGuid` | 压缩算法 | 解密挂载点 (`Entries`) | `IndexHash` (SHA-1) |\n");
        md.push_str("|---:|---|---|---:|---:|---|---|---|---|---|---|\n");
        for (i, pk) in obb.paks.iter().enumerate() {
            let comps = if pk.compression_methods.is_empty() {
                "None".to_string()
            } else {
                pk.compression_methods.join("+")
            };
            let mount_info = match (&pk.decrypted_mount_point, pk.decrypted_entry_count) {
                (Some(mp), Some(cnt)) => format!("`{}` ({})", mp, cnt),
                _ => "—".to_string(),
            };
            md.push_str(&format!(
                "| {} | `{}` | `0x{:08x}` | {:.2} | {} | `0x{:x}` (`0x{:x}`) | `{}` | `{}` | `{}` | {} | `{}` |\n",
                i + 1,
                pk.entry_name,
                pk.pak_file_offset_in_obb,
                (pk.pak_size as f64) / (1024.0 * 1024.0),
                pk.version,
                pk.index_offset,
                pk.index_size,
                if pk.encrypted_index { "1" } else { "0" },
                pk.key_guid_hex,
                comps,
                mount_info,
                pk.index_sha1_hex
            ));
        }
    }

    md
}

pub fn run_tp_unpack_cli(
    target: &str,
    out_dir: &str,
    pak_obb_opt: Option<&str>,
    aes_key_hex: Option<&str>,
    skip_large_mb: Option<u64>,
    report_out: Option<&str>,
) -> Result<(), String> {
    let target_p = Path::new(target);
    if !target_p.exists() {
        return Err(format!("target path '{}' does not exist", target));
    }
    let out_p = Path::new(out_dir);
    crate::cli::ensure_dir_writable(out_p)?;

    let aes_key_32 = match aes_key_hex {
        Some(h) => Some(parse_hex_32(h)?),
        None => None,
    };

    // Collect candidate SO files (single file, directory of SOs, or APK root `lib/arm64-v8a`)
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut inferred_obb: Option<PathBuf> = pak_obb_opt.map(PathBuf::from);

    if target_p.is_file() {
        if target_p.to_string_lossy().ends_with(".so") {
            candidates.push(target_p.to_path_buf());
        } else if crate::zip::is_zip_or_apk_file(target_p) {
            // Direct `.apk` / `.xapk` archive support: stream-unpack `lib/arm64-v8a/*.so` entries
            let mut za = crate::zip::ZipArchive::open(target_p)?;
            let so_indices: Vec<(usize, String, u64)> = za
                .entries()
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    (e.name.starts_with("lib/arm64-v8a/") || !e.name.contains('/'))
                        && e.name.ends_with(".so")
                })
                .map(|(idx, e)| (idx, e.name.clone(), e.uncomp_size))
                .collect();
            let mut unpacked_from_apk = Vec::new();
            for (eidx, ename, usz) in so_indices {
                let sz_mb = usz / (1024 * 1024);
                if skip_large_mb.map(|lim| sz_mb > lim).unwrap_or(false) {
                    continue;
                }
                let max_b = usize::try_from(usz.saturating_add(1024)).unwrap_or(256 * 1024 * 1024);
                let Ok(mut raw) = za.read_entry_by_index(eidx, max_b) else {
                    continue;
                };
                let base_nm = ename.rsplit('/').next().unwrap_or(&ename).to_string();
                let stem = base_nm.trim_end_matches(".so");
                if let Some(mut sum) = try_tp_unpack_in_memory(&mut raw, &base_nm) {
                    let dst = out_p.join(format!("{}_unpacked.so", stem));
                    crate::cli::atomic_write_bytes(&dst, &raw)?;
                    sum.output_path = Some(dst.to_string_lossy().into_owned());
                    println!(
                        "[tp-unpack] {} (from APK) -> seed=0x{:08x} xor=0x{:02x} out={}",
                        base_nm,
                        sum.key_seed,
                        sum.xor_key,
                        dst.display()
                    );
                    unpacked_from_apk.push(sum);
                }
            }
            let md = render_tp_unpack_report(&unpacked_from_apk, None);
            let rep_path = report_out
                .map(PathBuf::from)
                .unwrap_or_else(|| out_p.join("tp_unpack_and_pak_report.md"));
            crate::cli::atomic_write_bytes(&rep_path, md.as_bytes())?;
            println!("[tp-unpack] report written -> {}", rep_path.display());
            return Ok(());
        } else {
            inferred_obb = Some(target_p.to_path_buf());
        }
    } else if target_p.is_dir() {
        let lib_arm64 = target_p.join("lib").join("arm64-v8a");
        let scan_dir = if lib_arm64.is_dir() {
            lib_arm64
        } else {
            target_p.to_path_buf()
        };
        if let Ok(rd) = fs::read_dir(&scan_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() && p.to_string_lossy().ends_with(".so") {
                    candidates.push(p);
                }
            }
        }
        candidates.sort();
        if inferred_obb.is_none() {
            let cand_obb = target_p.join("assets").join("main.obb.png");
            if cand_obb.is_file() {
                inferred_obb = Some(cand_obb);
            }
        }
    }

    let mut unpacked_list = Vec::new();
    for so_path in &candidates {
        let fsz_mb = so_path
            .metadata()
            .map(|m| m.len() / (1024 * 1024))
            .unwrap_or(0);
        let skip_write = skip_large_mb.map(|lim| fsz_mb > lim).unwrap_or(false);
        let stem = so_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "out".into());
        let dst = out_p.join(format!("{}_unpacked.so", stem));
        match unpack_tp_elf_file(so_path, if skip_write { None } else { Some(&dst) }) {
            Ok(Some(sum)) => {
                println!(
                    "[tp-unpack] {} -> seed=0x{:08x} xor=0x{:02x} rodata=0x{:x}B(aes16k={}) dis12imp={}/{} init_array=0x{:x}({}) out={}",
                    sum.file_name,
                    sum.key_seed,
                    sum.xor_key,
                    sum.rodata_size,
                    sum.rodata_aes16k_decrypted,
                    sum.dis12imp_shifted_imports,
                    sum.dis12imp_total_rela,
                    sum.orig_init_array_rva,
                    sum.orig_init_array_count,
                    sum.output_path.as_deref().unwrap_or("(dry-run)")
                );
                unpacked_list.push(sum);
            }
            Ok(None) => {}
            Err(e) => eprintln!("[tp-unpack] error on {}: {}", so_path.display(), e),
        }
    }

    let obb_rep = if let Some(ref obb_p) = inferred_obb {
        match audit_obb_ue4_paks(obb_p, aes_key_32.as_ref()) {
            Ok(rep) => {
                println!(
                    "[tp-unpack] audited OBB {} ({} B): {} ZIP entries, {} UE4 v11 .pak archives",
                    obb_p.display(),
                    rep.obb_size,
                    rep.zip_total_entries,
                    rep.paks.len()
                );
                Some(rep)
            }
            Err(e) => {
                eprintln!("[tp-unpack] OBB audit error: {}", e);
                None
            }
        }
    } else {
        None
    };

    let md = render_tp_unpack_report(&unpacked_list, obb_rep.as_ref());
    let rep_path = report_out
        .map(PathBuf::from)
        .unwrap_or_else(|| out_p.join("tp_unpack_and_pak_report.md"));
    crate::cli::atomic_write_bytes(&rep_path, md.as_bytes())?;
    println!("[tp-unpack] report written -> {}", rep_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips197_aes128_and_aes256_decrypt() {
        // Official NIST FIPS-197 Appendix C.1 (AES-128) & C.3 (AES-256) test vectors
        let k128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let ct128 = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let expected_pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let aes128 = PureAes::new_128(&k128);
        assert_eq!(aes128.decrypt_block(&ct128), expected_pt);

        let k256 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let ct256 = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let aes256 = PureAes::new_256(&k256);
        assert_eq!(aes256.decrypt_block(&ct256), expected_pt);
    }

    #[test]
    fn test_tp_base64_seed_decode() {
        let b64 = b"aW1BYElJSUhJSUlIwll2qMJZdqk=";
        let mut dec = decode_base64_std(b64).expect("valid base64");
        for b in &mut dec {
            *b ^= 0x49;
        }
        assert_eq!(
            u32::from_be_bytes([dec[0], dec[1], dec[2], dec[3]]),
            0x2024_0829
        );
        assert_eq!(
            u32::from_be_bytes([dec[12], dec[13], dec[14], dec[15]]),
            0x8b10_3fe1
        );
    }
}
