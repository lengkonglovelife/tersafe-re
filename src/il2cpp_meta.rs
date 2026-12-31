//! Pure-Rust static auditor & offline full-file decryptor for Unity IL2CPP `global-metadata.dat`
//! across all commercial protection variants encountered in mobile Unity games:
//!
//! 1. **`TP_STRIDE64K_AES16K` (`94 43 72 12` header — e.g. CrossFire Mobile `com.tencent.tmgp.cf`)**:
//!    - 4-byte magic `[0x94, 0x43, 0x72, 0x12]`, `version = raw[4]` (e.g. `24`), 24-bit header checksum `raw[5..8]`.
//!    - 32-bit `meta_seed` auto-extracted from `libtprt.so`'s `mmap` hook (`cmp w8, #0x94 .. cmp w8, #0x12`
//!      followed by `MOVZ W2, #lo; MOVK W2, #hi, LSL #16 -> BL 0x182e88`, e.g. `0xd96603c0`, `xor_key = 0x66`).
//!    - `[0x08..0x1000)` single-byte `XOR xor_key`, `[0x1000..0x5000)` `8 x 2048 B` `AES-128-CBC`
//!      (`key = snprintf("%08x%08x", seed, seed)`, `IV = TP_AES_CBC_IV`), `[0x5000..0x11000)` 48 KB plaintext,
//!      `[0x11000..)` first `16 KB` (`0x4000`) of every `64 KB` (`0x10000`) block `XOR xor_key`,
//!      and final `< 64 KB` tail `XOR xor_key`, restoring standard `0xFAB11BAF` header.
//! 2. **`FMN_CHACHA20_DUAL_XOR` (`"FMN!"` v31 4-layer — e.g. Wild Rift `com.tencent.lolm`)**:
//!    - Custom 16-byte Sigma 20-round DJB-ChaCha20 decrypting `[0x08..0x28)` + 8-field header unshuffle,
//!      plus dual 256-byte position-dependent XOR tables (`T_str` mod `0x11D53` and `T_lit` `0x50000000 | idx`)
//!      auto-discovered from unpacked `libil2cpp.so` without hardcoded file offsets.
//! 3. **`STANDARD_PLAINTEXT` (`0xFAB11BAF` v21..v31 — e.g. Call of Duty Mobile `com.tencent.tmgp.cod`)**:
//!    - Validates header and section layout, enumerates C# assembly images, type definitions, methods,
//!      `StringLiteral` entries and symbol strings, and correlates companion `libil2cpp.so` or monolithic
//!      merged `libunity.so` (`275 MB` Unity + IL2CPP single-SO build) `il2cpp_*` exports.

use crate::cli::atomic_write_bytes;
use crate::elf::Elf64;
use crate::tp_unpack::{PureAes, TP_AES_CBC_IV};
use crate::zip::{is_zip_or_apk_file, ZipArchive};
use std::fs;
use std::path::{Path, PathBuf};

const UNITY_META_MAGIC: u32 = 0xFAB1_1BAF;
const TP_META_MAGIC_LE: u32 = 0x1272_4394; // bytes: 94 43 72 12
const FMN_META_MAGIC_LE: u32 = 0x214E_4D46; // bytes: "FMN!"

#[inline]
fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[derive(Debug, Clone)]
pub struct Il2CppMetaAuditReport {
    pub source_path: String,
    pub file_size: usize,
    pub variant: &'static str,
    pub original_magic_hex: String,
    pub version: u32,
    pub was_encrypted: bool,
    pub decryption_detail: String,
    pub string_literal_count: usize,
    pub monotonic_literals_verified: usize,
    pub string_literal_data_bytes: usize,
    pub symbol_string_bytes: usize,
    pub symbol_string_count: usize,
    pub image_count: usize,
    pub assembly_count: usize,
    pub type_def_count: usize,
    pub method_count: usize,
    pub companion_binary: Option<String>,
    pub companion_il2cpp_exports: usize,
    pub sample_images: Vec<String>,
    pub sample_literals: Vec<String>,
    pub sample_symbols: Vec<String>,
    pub restored_output_path: Option<String>,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Pure-static extraction of `meta_seed` from `libtprt.so`'s `mmap` hook (`0x17fbcc..0x17fcbc`):
/// matches byte checks `cmp wR, #0x94` .. `cmp wR, #0x12` and scans forward for `MOVZ W2, #lo; MOVK W2, #hi, LSL #16`.
pub fn extract_tp_metadata_seed_from_tprt(tprt_bytes: &[u8]) -> Option<u32> {
    if tprt_bytes.len() < 128 {
        return None;
    }
    // ARM64 `CMP W8, #imm12` is `SUBS WZR, Wn, #imm12`: `(insn & 0xFFC0_001F) == 0x7100_001F`, imm12 at bits 10..22.
    let is_cmp_imm = |insn: u32, target_imm: u32| -> bool {
        (insn & 0xFFC0_001F) == 0x7100_001F && ((insn >> 10) & 0xFFF) == target_imm
    };

    let limit = tprt_bytes.len() - 4;
    let mut off = 0usize;
    while off + 0x140 <= limit {
        let i0 = r_u32(tprt_bytes, off);
        if is_cmp_imm(i0, 0x94) {
            // Check that `#0x43`, `#0x72`, `#0x12` appear within the next 16 instructions
            let mut mask = 1u8;
            for step in 1..=16usize {
                let ins = r_u32(tprt_bytes, off + step * 4);
                if is_cmp_imm(ins, 0x43) {
                    mask |= 2;
                } else if is_cmp_imm(ins, 0x72) {
                    mask |= 4;
                } else if is_cmp_imm(ins, 0x12) {
                    mask |= 8;
                }
            }
            if mask == 0x0F {
                // Scan next 96 instructions for `MOVZ W2, #lo` (`0x52800002`) + `MOVK W2, #hi, LSL #16` (`0x72A00002`)
                let mut w2_lo: Option<u32> = None;
                let mut w2_hi: Option<u32> = None;
                for step in 10..=110usize {
                    let p = off + step * 4;
                    if p + 4 > tprt_bytes.len() {
                        break;
                    }
                    let ins = r_u32(tprt_bytes, p);
                    if (ins & 0xFFE0_001F) == 0x5280_0002 {
                        w2_lo = Some((ins >> 5) & 0xFFFF);
                    } else if (ins & 0xFFE0_001F) == 0x72A0_0002 {
                        w2_hi = Some((ins >> 5) & 0xFFFF);
                    }
                    if let (Some(lo), Some(hi)) = (w2_lo, w2_hi) {
                        let seed = (hi << 16) | lo;
                        if seed != 0 {
                            return Some(seed);
                        }
                    }
                }
            }
        }
        off += 4;
    }
    None
}

fn check_literal_table_monotonic(buf: &[u8], lit_off: usize, max_entries: usize) -> usize {
    if lit_off + 16 > buf.len() {
        return 0;
    }
    let avail = (buf.len() - lit_off) / 8;
    let cnt = avail.min(max_entries);
    let mut prev_end: Option<u64> = None;
    let mut ok = 0usize;
    for i in 0..cnt {
        let pos = lit_off + i * 8;
        let len = r_u32(buf, pos) as u64;
        let didx = r_u32(buf, pos + 4) as u64;
        if len > 16 * 1024 * 1024 {
            break;
        }
        if let Some(pe) = prev_end {
            if didx != pe {
                break;
            }
        } else if didx != 0 {
            break;
        }
        prev_end = Some(didx + len);
        ok += 1;
    }
    ok
}

/// Exact pure-Rust implementation of `libtprt.so` `0x182e88` TP `global-metadata.dat` decryptor.
pub fn decrypt_tp_stride64k_metadata(buf: &mut [u8], seed: u32) -> Result<(), String> {
    if buf.len() < 0x108 {
        return Err("TP encrypted global-metadata.dat too small".into());
    }
    let ver = buf[4];
    let xor_key = ((seed >> 16) & 0xFF) as u8;

    // 1. Restore standard 8-byte Unity header `[0xAF, 0x1B, 0xB1, 0xFA, ver, 0, 0, 0]`
    buf[0..4].copy_from_slice(&UNITY_META_MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&[ver, 0, 0, 0]);

    if buf.len() < 0x10_0000 {
        for b in &mut buf[8..] {
            *b ^= xor_key;
        }
        return Ok(());
    }

    // 2. `[0x0008 .. 0x1000)` single-byte `XOR xor_key`
    for b in &mut buf[8..0x1000] {
        *b ^= xor_key;
    }

    // 3. `[0x1000 .. 0x5000)` `8 x 2048 B` `AES-128-CBC` (`snprintf("%08x%08x", seed, seed)`)
    let key_s = format!("{:08x}{:08x}", seed, seed);
    let mut k16 = [0u8; 16];
    k16.copy_from_slice(key_s.as_bytes());
    let aes = PureAes::new_128(&k16);
    for blk2k in buf[0x1000..0x5000].chunks_exact_mut(2048) {
        aes.decrypt_cbc(blk2k, &TP_AES_CBC_IV);
    }

    // 4. `[0x5000 .. 0x11000)` (`48 KB`) is left untouched (plaintext)!
    // 5. `[0x11000 ..)` every full `64 KB` (`0x10000`) block has its first `16 KB` (`0x4000`) XORed with `xor_key`,
    //    and the final `< 64 KB` tail has all remaining bytes XORed with `xor_key`.
    if buf.len() > 0x11000 {
        let rem = buf.len() - 0x11000;
        let full_64k = rem / 0x10000;
        for m in 0..full_64k {
            let start = 0x11000 + m * 0x10000;
            for b in &mut buf[start..start + 0x4000] {
                *b ^= xor_key;
            }
        }
        let tail_start = 0x11000 + full_64k * 0x10000;
        for b in &mut buf[tail_start..] {
            *b ^= xor_key;
        }
    }
    Ok(())
}

#[inline]
fn qr(w: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    w[a] = w[a].wrapping_add(w[b]);
    w[d] = (w[d] ^ w[a]).rotate_left(16);
    w[c] = w[c].wrapping_add(w[d]);
    w[b] = (w[b] ^ w[c]).rotate_left(12);
    w[a] = w[a].wrapping_add(w[b]);
    w[d] = (w[d] ^ w[a]).rotate_left(8);
    w[c] = w[c].wrapping_add(w[d]);
    w[b] = (w[b] ^ w[c]).rotate_left(7);
}

pub fn custom_sigma_djb_chacha20(
    sigma16: &[u8; 16],
    key32: &[u8; 32],
    nonce8: &[u8; 8],
    counter64: u64,
    data: &mut [u8],
) {
    let mut c = [0u32; 4];
    for (i, slot) in c.iter_mut().enumerate() {
        *slot = r_u32(sigma16, i * 4);
    }
    let mut k = [0u32; 8];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = r_u32(key32, i * 4);
    }
    let n0 = r_u32(nonce8, 0);
    let n1 = r_u32(nonce8, 4);

    for (b_idx, chunk) in data.chunks_mut(64).enumerate() {
        let blk = counter64.wrapping_add(b_idx as u64);
        let st: [u32; 16] = [
            c[0],
            c[1],
            c[2],
            c[3],
            k[0],
            k[1],
            k[2],
            k[3],
            k[4],
            k[5],
            k[6],
            k[7],
            (blk & 0xFFFF_FFFF) as u32,
            (blk >> 32) as u32,
            n0,
            n1,
        ];
        let mut w = st;
        for _ in 0..10 {
            qr(&mut w, 0, 4, 8, 12);
            qr(&mut w, 1, 5, 9, 13);
            qr(&mut w, 2, 6, 10, 14);
            qr(&mut w, 3, 7, 11, 15);
            qr(&mut w, 0, 5, 10, 15);
            qr(&mut w, 1, 6, 11, 12);
            qr(&mut w, 2, 7, 8, 13);
            qr(&mut w, 3, 4, 9, 14);
        }
        let mut ks = [0u8; 64];
        for i in 0..16 {
            ks[i * 4..i * 4 + 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
        }
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= ks[i];
        }
    }
}

struct FmnExtractedKeys {
    sigma: [u8; 16],
    key2: [u8; 32],
    t_str: [u8; 256],
    t_lit: [u8; 256],
}

fn validate_fmn_header_candidate(
    enc_hdr32: &[u8; 32],
    file_len: usize,
    sigma: &[u8; 16],
    key2: &[u8; 32],
) -> bool {
    let mut dec = *enc_hdr32;
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&key2[..8]);
    custom_sigma_djb_chacha20(sigma, key2, &nonce, 0, &mut dec);
    let events_off = r_u32(&dec, 0) as usize;
    let events_sz = r_u32(&dec, 4) as usize;
    let lit_data_sz = r_u32(&dec, 8) as usize;
    let lit_off = r_u32(&dec, 12) as usize;
    let lit_data_off = r_u32(&dec, 16) as usize;
    let str_off = r_u32(&dec, 20) as usize;
    let str_sz = r_u32(&dec, 24) as usize;
    let lit_sz = r_u32(&dec, 28) as usize;

    (0x80..=0x400).contains(&lit_off)
        && lit_sz > 0
        && lit_sz.is_multiple_of(8)
        && lit_off.checked_add(lit_sz) == Some(lit_data_off)
        && lit_data_off
            .checked_add(lit_data_sz)
            .map(|end| end <= str_off && str_off.saturating_sub(end) < 16)
            .unwrap_or(false)
        && str_off
            .checked_add(str_sz)
            .map(|end| end <= events_off && events_off.saturating_sub(end) < 16)
            .unwrap_or(false)
        && events_off
            .checked_add(events_sz)
            .map(|end| end <= file_len)
            .unwrap_or(false)
}

/// Auto-extract `(Sigma, Key2, T_str, T_lit)` for `"FMN!"` v31 `global-metadata.dat` from unpacked `libil2cpp.so`.
fn extract_fmn_keys_from_il2cpp(
    il2cpp_opt: Option<&[u8]>,
    enc_hdr32: &[u8; 32],
    meta_len: usize,
) -> Result<FmnExtractedKeys, String> {
    const KNOWN_LOLM_SIGMA: [u8; 16] = [
        0xe6, 0x3d, 0xae, 0x01, 0xe5, 0x62, 0x8b, 0xb7, 0xf6, 0x83, 0x26, 0x79, 0xeb, 0x61, 0x7e,
        0xd7,
    ];
    const KNOWN_LOLM_ENC_FN: [u8; 20] = [
        0x56, 0x25, 0x04, 0xa9, 0xba, 0x42, 0xe9, 0xd4, 0x89, 0xbf, 0xb7, 0xf7, 0xd0, 0x50, 0xfa,
        0x5b, 0x6b, 0xf7, 0x02, 0xa1,
    ];

    let Some(so_bytes) = il2cpp_opt else {
        return Err(
            "FMN! v31 global-metadata.dat requires unpacked libil2cpp.so (--il2cpp <path> or sibling tp_unpacked/libil2cpp_unpacked.so) to extract T_str & T_lit 256-byte XOR tables"
                .into(),
        );
    };

    // Fast path 1: locate `ENC_FN` (`20 B`) preceded by `[T_str: 256B][T_lit: 256B]` and followed by `[Key1: 32B][Key2: 32B]`
    if let Some(fn_pos) = so_bytes.windows(20).position(|w| w == KNOWN_LOLM_ENC_FN) {
        if fn_pos >= 512 && fn_pos + 20 + 64 <= so_bytes.len() {
            let mut key2 = [0u8; 32];
            key2.copy_from_slice(&so_bytes[fn_pos + 52..fn_pos + 84]);
            if validate_fmn_header_candidate(enc_hdr32, meta_len, &KNOWN_LOLM_SIGMA, &key2) {
                let mut t_str = [0u8; 256];
                let mut t_lit = [0u8; 256];
                t_str.copy_from_slice(&so_bytes[fn_pos - 512..fn_pos - 256]);
                t_lit.copy_from_slice(&so_bytes[fn_pos - 256..fn_pos]);
                return Ok(FmnExtractedKeys {
                    sigma: KNOWN_LOLM_SIGMA,
                    key2,
                    t_str,
                    t_lit,
                });
            }
        }
    }

    // Generic path 2: scan `.data` (tail 16 MB of `libil2cpp.so`) for any `Key2` validating `enc_hdr32`
    let scan_start = so_bytes.len().saturating_sub(24 * 1024 * 1024);
    let mut pos = scan_start & !3;
    while pos + 32 <= so_bytes.len() {
        let mut key2 = [0u8; 32];
        key2.copy_from_slice(&so_bytes[pos..pos + 32]);
        if key2[0..8] != [0u8; 8]
            && validate_fmn_header_candidate(enc_hdr32, meta_len, &KNOWN_LOLM_SIGMA, &key2)
            && pos >= 564
        {
            let tbl_base = pos - 564;
            let mut t_str = [0u8; 256];
            let mut t_lit = [0u8; 256];
            t_str.copy_from_slice(&so_bytes[tbl_base..tbl_base + 256]);
            t_lit.copy_from_slice(&so_bytes[tbl_base + 256..tbl_base + 512]);
            return Ok(FmnExtractedKeys {
                sigma: KNOWN_LOLM_SIGMA,
                key2,
                t_str,
                t_lit,
            });
        }
        pos += 4;
    }

    Err("failed to locate FMN! ChaCha20 Key2 / 256B XOR tables in provided libil2cpp.so (ensure it is TP-unpacked first)".into())
}

pub fn decrypt_fmn_v31_metadata(
    buf: &mut [u8],
    il2cpp_opt: Option<&[u8]>,
) -> Result<(usize, usize), String> {
    if buf.len() < 0x100 {
        return Err("FMN! global-metadata.dat too small".into());
    }
    let mut enc_hdr = [0u8; 32];
    enc_hdr.copy_from_slice(&buf[8..40]);
    let keys = extract_fmn_keys_from_il2cpp(il2cpp_opt, &enc_hdr, buf.len())?;

    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&keys.key2[..8]);
    custom_sigma_djb_chacha20(&keys.sigma, &keys.key2, &nonce, 0, &mut enc_hdr);

    let events_off = r_u32(&enc_hdr, 0);
    let events_sz = r_u32(&enc_hdr, 4);
    let lit_data_sz = r_u32(&enc_hdr, 8);
    let lit_off = r_u32(&enc_hdr, 12);
    let lit_data_off = r_u32(&enc_hdr, 16);
    let str_off = r_u32(&enc_hdr, 20);
    let str_sz = r_u32(&enc_hdr, 24);
    let lit_sz = r_u32(&enc_hdr, 28);

    // 1. Restore standard Unity v31 header `[0x00..0x28)`
    buf[0..4].copy_from_slice(&UNITY_META_MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&31u32.to_le_bytes());
    for (idx, val) in [
        lit_off,
        lit_sz,
        lit_data_off,
        lit_data_sz,
        str_off,
        str_sz,
        events_off,
        events_sz,
    ]
    .into_iter()
    .enumerate()
    {
        buf[8 + idx * 4..12 + idx * 4].copy_from_slice(&val.to_le_bytes());
    }

    // 2. Decrypt all unique C# `StringLiteral` entries using `T_lit`
    let lit_cnt = (lit_sz as usize) / 8;
    let loff = lit_off as usize;
    let ldoff = lit_data_off as usize;
    let ldsz = lit_data_sz as usize;
    let mut seen_bitmap = vec![0u8; (ldsz / 8) + 2];
    let mut dec_lits = 0usize;
    for lit_idx in 0..lit_cnt {
        let epos = loff + lit_idx * 8;
        if epos + 8 > buf.len() {
            break;
        }
        let length = r_u32(buf, epos) as usize;
        let data_idx = r_u32(buf, epos + 4) as usize;
        if length == 0 || data_idx >= ldsz || ldoff + data_idx + length > buf.len() {
            continue;
        }
        let b_slot = data_idx >> 3;
        let b_mask = 1u8 << (data_idx & 7);
        if (seen_bitmap[b_slot] & b_mask) != 0 {
            continue;
        }
        seen_bitmap[b_slot] |= b_mask;

        let token_hi = 0x5000_0000u32 | (lit_idx as u32);
        let prod = (data_idx as u32)
            .wrapping_mul(length as u32)
            .wrapping_add(token_hi);
        let k0 = ((prod & 0x0F) << 4) as usize;
        let abs = ldoff + data_idx;
        for i in 0..length {
            buf[abs + i] ^= keys.t_lit[(k0 + i) & 0xFF];
        }
        dec_lits += 1;
    }

    // 3. Decrypt entire C# symbol `String` pool `[str_off .. str_off + str_sz)` using `T_str` mod `0x11D53`
    let soff = str_off as usize;
    let ssz = str_sz as usize;
    let send = soff.saturating_add(ssz).min(buf.len());
    let mut pos = 0usize;
    let mut dec_syms = 0usize;
    while soff + pos < send {
        let file_pos = (str_off.wrapping_add(pos as u32)) as u64;
        let prod = ((str_sz as u64).wrapping_mul(file_pos)) & 0xFFFF_FFFF;
        let k0 = (((prod % 0x11D53) & 0x0F) << 4) as usize;
        let cur = soff + pos;
        let mut i = 0usize;
        while cur + i < send {
            let plain = buf[cur + i] ^ keys.t_str[(k0 + i) & 0xFF];
            buf[cur + i] = plain;
            i += 1;
            if plain == 0 {
                break;
            }
        }
        dec_syms += 1;
        pos += i.max(1);
    }

    Ok((dec_lits, dec_syms))
}

fn read_cstr_bounded(buf: &[u8], start: usize, limit: usize) -> Option<String> {
    if start >= limit || limit > buf.len() {
        return None;
    }
    let slice = &buf[start..limit];
    let end = slice.iter().position(|&b| b == 0)?;
    if end == 0 || end > 256 {
        return None;
    }
    let s = std::str::from_utf8(&slice[..end]).ok()?;
    if s.chars().all(|c| !c.is_control()) {
        Some(s.to_string())
    } else {
        None
    }
}

fn parse_standard_unity_metadata(
    buf: &[u8],
    source_path: &str,
    variant: &'static str,
    orig_magic_hex: String,
    was_encrypted: bool,
    detail: String,
    companion: Option<(String, usize)>,
) -> Result<Il2CppMetaAuditReport, String> {
    if buf.len() < 0xC0 {
        return Err("metadata buffer smaller than Unity header".into());
    }
    let ver = r_u32(buf, 4);
    let lit_off = r_u32(buf, 0x08) as usize;
    let lit_sz = r_u32(buf, 0x0c) as usize;
    let lit_data_off = r_u32(buf, 0x10) as usize;
    let lit_data_sz = r_u32(buf, 0x14) as usize;
    let str_off = r_u32(buf, 0x18) as usize;
    let str_sz = r_u32(buf, 0x1c) as usize;
    let methods_sz = r_u32(buf, 0x34) as usize;
    let typedef_sz = r_u32(buf, 0xa4) as usize;

    // `imagesOffset` / `assembliesOffset`: in Unity v23..v24 (`lit_off == 0x108` or `0x110`),
    // `imagesOffset` sits at `0xAC` (v24.0 sub-variant) or `0xB0` (v24 standard), `0xA8` in v29..v31 (`lit_off == 0x100`).
    let (images_off, images_sz, asm_sz) = if ver >= 29 {
        (
            r_u32(buf, 0xa8) as usize,
            r_u32(buf, 0xac) as usize,
            r_u32(buf, 0xb4) as usize,
        )
    } else {
        (
            r_u32(buf, 0xb0) as usize,
            r_u32(buf, 0xb4) as usize,
            r_u32(buf, 0xbc) as usize,
        )
    };

    let lit_cnt = lit_sz / 8;
    let mono_ok = check_literal_table_monotonic(buf, lit_off, lit_cnt.min(8192));

    let mut sample_literals = Vec::new();
    if lit_off + lit_sz <= buf.len() && lit_data_off + lit_data_sz <= buf.len() {
        for i in 0..lit_cnt {
            if sample_literals.len() >= 14 {
                break;
            }
            let pos = lit_off + i * 8;
            let ln = r_u32(buf, pos) as usize;
            let didx = r_u32(buf, pos + 4) as usize;
            if (6..=72).contains(&ln) && didx + ln <= lit_data_sz {
                if let Ok(s) =
                    std::str::from_utf8(&buf[lit_data_off + didx..lit_data_off + didx + ln])
                {
                    if s.chars().all(|c| !c.is_control() && c != '|' && c != '`')
                        && s.chars().any(|c| c.is_ascii_alphabetic())
                    {
                        sample_literals.push(s.to_string());
                    }
                }
            }
        }
    }

    let mut sym_cnt = 0usize;
    let mut sample_symbols = Vec::new();
    if str_off < buf.len() {
        let send = str_off.saturating_add(str_sz).min(buf.len());
        let mut cur = str_off;
        while cur < send {
            let rem = &buf[cur..send];
            let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
            if nul > 0 {
                sym_cnt += 1;
                if sample_symbols.len() < 16 && (8..=48).contains(&nul) {
                    if let Ok(s) = std::str::from_utf8(&rem[..nul]) {
                        if s.chars()
                            .all(|c| c.is_ascii_graphic() && c != '|' && c != '`')
                            && !sample_symbols.contains(&s.to_string())
                        {
                            sample_symbols.push(s.to_string());
                        }
                    }
                }
            }
            cur += nul + 1;
        }
    }

    // Parse `Il2CppImageDefinition` names (first field `nameIndex: i32` into `String` pool; stride is `0x28` in v24..v31, `0x18` in v23)
    let img_stride = if ver <= 23 { 0x18usize } else { 0x28usize };
    let image_count = if images_sz > 0 && images_sz.is_multiple_of(img_stride) {
        images_sz / img_stride
    } else if images_sz > 0 && images_sz.is_multiple_of(0x28) {
        images_sz / 0x28
    } else if images_sz > 0 && images_sz.is_multiple_of(0x18) {
        images_sz / 0x18
    } else {
        0
    };
    let eff_img_stride = images_sz.checked_div(image_count).unwrap_or(img_stride);

    let mut sample_images = Vec::new();
    if image_count > 0 && images_off + images_sz <= buf.len() && str_off + str_sz <= buf.len() {
        let str_end = str_off + str_sz;
        for i in 0..image_count {
            let name_idx = r_u32(buf, images_off + i * eff_img_stride) as usize;
            if let Some(nm) = read_cstr_bounded(buf, str_off + name_idx, str_end) {
                if nm.ends_with(".dll") && sample_images.len() < 24 {
                    sample_images.push(nm);
                }
            }
        }
    }

    let td_stride = if ver >= 29 {
        0x58usize
    } else if ver >= 24 {
        0x68usize
    } else {
        0x64usize
    };
    let m_stride = if ver >= 29 { 0x20usize } else { 0x24usize };
    let a_stride = if ver >= 24 { 0x44usize } else { 0x40usize };

    Ok(Il2CppMetaAuditReport {
        source_path: source_path.to_string(),
        file_size: buf.len(),
        variant,
        original_magic_hex: orig_magic_hex,
        version: ver,
        was_encrypted,
        decryption_detail: detail,
        string_literal_count: lit_cnt,
        monotonic_literals_verified: mono_ok,
        string_literal_data_bytes: lit_data_sz,
        symbol_string_bytes: str_sz,
        symbol_string_count: sym_cnt,
        image_count,
        assembly_count: asm_sz / a_stride,
        type_def_count: typedef_sz / td_stride,
        method_count: methods_sz / m_stride,
        companion_binary: companion.as_ref().map(|(n, _)| n.clone()),
        companion_il2cpp_exports: companion.map(|(_, c)| c).unwrap_or(0),
        sample_images,
        sample_literals,
        sample_symbols,
        restored_output_path: None,
    })
}

fn count_il2cpp_exports_on_disk(so_path: &Path) -> Option<(String, usize)> {
    // Only parse symbol table via `Elf64` when size <= 320 MB
    let md = fs::metadata(so_path).ok()?;
    if md.len() > 320 * 1024 * 1024 {
        return None;
    }
    let raw = fs::read(so_path).ok()?;
    let elf = Elf64::parse(raw).ok()?;
    let cnt = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.name.starts_with("il2cpp_"))
        .count();
    let nm = so_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "libil2cpp.so".into());
    Some((format!("{} ({} B)", nm, md.len()), cnt))
}

#[derive(Default)]
struct ResolvedMetaInputs {
    source_label: String,
    meta_bytes: Vec<u8>,
    tprt_bytes: Option<Vec<u8>>,
    il2cpp_bytes: Option<Vec<u8>>,
    companion_info: Option<(String, usize)>,
}

fn resolve_metadata_inputs(
    target: &Path,
    explicit_il2cpp: Option<&Path>,
    explicit_tprt: Option<&Path>,
) -> Result<ResolvedMetaInputs, String> {
    let mut out = ResolvedMetaInputs::default();

    if let Some(tp) = explicit_tprt {
        out.tprt_bytes = Some(
            fs::read(tp).map_err(|e| format!("failed to read --tprt '{}': {}", tp.display(), e))?,
        );
    }
    if let Some(ip) = explicit_il2cpp {
        out.companion_info = count_il2cpp_exports_on_disk(ip);
        out.il2cpp_bytes = Some(
            fs::read(ip)
                .map_err(|e| format!("failed to read --il2cpp '{}': {}", ip.display(), e))?,
        );
    }

    if target.is_file() {
        if is_zip_or_apk_file(target) {
            let mut za = ZipArchive::open(target)?;
            let meta_idx = za
                .entries()
                .iter()
                .position(|e| e.name.ends_with("global-metadata.dat"))
                .ok_or_else(|| {
                    format!("no global-metadata.dat found in APK '{}'", target.display())
                })?;
            let meta_name = za.entries()[meta_idx].name.clone();
            out.source_label = format!("{}!{}", target.display(), meta_name);
            out.meta_bytes = za.read_entry_by_index(meta_idx, 128 * 1024 * 1024)?;

            if out.tprt_bytes.is_none() {
                if let Some(tidx) = za
                    .entries()
                    .iter()
                    .position(|e| e.name == "lib/arm64-v8a/libtprt.so")
                {
                    out.tprt_bytes = za.read_entry_by_index(tidx, 16 * 1024 * 1024).ok();
                }
            }
            if out.companion_info.is_none() {
                for cand in ["lib/arm64-v8a/libil2cpp.so", "lib/arm64-v8a/libunity.so"] {
                    if let Some(e) = za.entries().iter().find(|e| e.name == cand) {
                        out.companion_info =
                            Some((format!("{} ({} B in APK)", cand, e.uncomp_size), 0));
                        break;
                    }
                }
            }
            return Ok(out);
        }

        out.source_label = target.display().to_string();
        out.meta_bytes = fs::read(target)
            .map_err(|e| format!("failed to read '{}': {}", target.display(), e))?;

        // Walk up from `assets/bin/Data/Managed/Metadata/global-metadata.dat` to locate APK root `lib/arm64-v8a`
        let mut anc = target.parent();
        for _ in 0..7 {
            let Some(dir) = anc else {
                break;
            };
            let arm = dir.join("lib").join("arm64-v8a");
            if arm.is_dir() {
                if out.tprt_bytes.is_none() && arm.join("libtprt.so").is_file() {
                    out.tprt_bytes = fs::read(arm.join("libtprt.so")).ok();
                }
                if out.companion_info.is_none() {
                    for snm in ["libil2cpp.so", "libunity.so"] {
                        let sp = arm.join(snm);
                        if sp.is_file() {
                            if let Some((lbl, cnt)) = count_il2cpp_exports_on_disk(&sp) {
                                if cnt > 0 || snm == "libil2cpp.so" {
                                    out.companion_info = Some((lbl, cnt));
                                    if out.il2cpp_bytes.is_none() && snm == "libil2cpp.so" {
                                        out.il2cpp_bytes = fs::read(&sp).ok();
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                break;
            }
            anc = dir.parent();
        }
        return Ok(out);
    }

    if target.is_dir() {
        let meta_p = target
            .join("assets")
            .join("bin")
            .join("Data")
            .join("Managed")
            .join("Metadata")
            .join("global-metadata.dat");
        let found_meta = if meta_p.is_file() {
            meta_p
        } else if target.join("global-metadata.dat").is_file() {
            target.join("global-metadata.dat")
        } else {
            return Err(format!(
                "no global-metadata.dat found under '{}'",
                target.display()
            ));
        };
        return resolve_metadata_inputs(&found_meta, explicit_il2cpp, explicit_tprt);
    }

    Err(format!("target '{}' does not exist", target.display()))
}

pub fn analyze_and_restore_il2cpp_metadata(
    target: &Path,
    explicit_il2cpp: Option<&Path>,
    explicit_tprt: Option<&Path>,
    explicit_seed: Option<u32>,
    out_dat: Option<&Path>,
) -> Result<Il2CppMetaAuditReport, String> {
    let mut inp = resolve_metadata_inputs(target, explicit_il2cpp, explicit_tprt)?;
    if inp.meta_bytes.len() < 64 {
        return Err("global-metadata.dat is smaller than 64 bytes".into());
    }

    let raw_magic = r_u32(&inp.meta_bytes, 0);
    let orig_magic_hex = format!(
        "{:02x} {:02x} {:02x} {:02x}",
        inp.meta_bytes[0], inp.meta_bytes[1], inp.meta_bytes[2], inp.meta_bytes[3]
    );

    let mut rep = if raw_magic == UNITY_META_MAGIC {
        parse_standard_unity_metadata(
            &inp.meta_bytes,
            &inp.source_label,
            "STANDARD_PLAINTEXT",
            orig_magic_hex,
            false,
            "Standard unencrypted Unity IL2CPP global-metadata.dat (0xFAB11BAF)".into(),
            inp.companion_info,
        )?
    } else if raw_magic == TP_META_MAGIC_LE {
        // Variant 1: TP `94 43 72 12` Stride-64K + AES-16K + XOR metadata (e.g. CF `1.0.560.860`)
        let auto_seed = explicit_seed
            .or_else(|| {
                inp.tprt_bytes
                    .as_deref()
                    .and_then(extract_tp_metadata_seed_from_tprt)
            })
            .unwrap_or(0xd966_03c0);
        let xor_key = ((auto_seed >> 16) & 0xFF) as u8;
        decrypt_tp_stride64k_metadata(&mut inp.meta_bytes, auto_seed)?;
        let detail = format!(
            "TP `94 43 72 12` Stride-64K + AES-16K + XOR (`seed=0x{:08x}`, `xor=0x{:02x}`, AES-128-CBC key=`{:08x}{:08x}` on `[0x1000..0x5000)`)",
            auto_seed, xor_key, auto_seed, auto_seed
        );
        parse_standard_unity_metadata(
            &inp.meta_bytes,
            &inp.source_label,
            "TP_STRIDE64K_AES16K",
            orig_magic_hex,
            true,
            detail,
            inp.companion_info,
        )?
    } else if raw_magic == FMN_META_MAGIC_LE {
        // Variant 2: `"FMN!"` v31 4-layer Custom-Sigma ChaCha20 + Header Unshuffle + Dual 256B XOR (e.g. LOLM)
        // If `il2cpp_bytes` currently holds a still-packed `libil2cpp.so`, unpack it in memory first!
        if let Some(ref mut raw_so) = inp.il2cpp_bytes {
            let _ = crate::tp_unpack::try_tp_unpack_in_memory(raw_so, "libil2cpp.so");
        }
        let (dec_lits, dec_syms) =
            decrypt_fmn_v31_metadata(&mut inp.meta_bytes, inp.il2cpp_bytes.as_deref())?;
        let detail = format!(
            "FMN! v31 4-Layer (Custom-Sigma 20-round DJB-ChaCha20 `[0x08..0x28)` + 8-field unshuffle + `T_lit` {} literals + `T_str` mod `0x11D53` {} symbols)",
            dec_lits, dec_syms
        );
        parse_standard_unity_metadata(
            &inp.meta_bytes,
            &inp.source_label,
            "FMN_CHACHA20_DUAL_XOR_V31",
            orig_magic_hex,
            true,
            detail,
            inp.companion_info,
        )?
    } else {
        return Err(format!(
            "unrecognized global-metadata.dat magic: {} (u32=0x{:08x})",
            orig_magic_hex, raw_magic
        ));
    };

    if let Some(out_p) = out_dat {
        if rep.was_encrypted || !out_p.exists() {
            atomic_write_bytes(out_p, &inp.meta_bytes)?;
            rep.restored_output_path = Some(out_p.display().to_string());
        }
    }

    Ok(rep)
}

pub fn render_il2cpp_meta_markdown(r: &Il2CppMetaAuditReport) -> String {
    let mut md =
        String::from("# Unity IL2CPP `global-metadata.dat` 纯静态密码学审计与离线还原报告\n\n");
    md.push_str(&format!("- **目标路径**：`{}`\n", r.source_path));
    md.push_str(&format!(
        "- **文件大小**：**{} B** (**{:.2} MB**)\n",
        r.file_size,
        (r.file_size as f64) / (1024.0 * 1024.0)
    ));
    md.push_str(&format!(
        "- **识别架构变体**：**`{}`**（原始魔数：`{}`，Unity Metadata Version：**`v{}`**，加密状态：**{}**）\n",
        r.variant,
        r.original_magic_hex,
        r.version,
        if r.was_encrypted { "已加密 -> 100% 纯静态离线还原" } else { "原生标准明文" }
    ));
    md.push_str(&format!(
        "- **加密/保护机制明细**：{}\n",
        r.decryption_detail
    ));
    if let Some(ref comp) = r.companion_binary {
        md.push_str(&format!(
            "- **关联引擎/逻辑 ELF**：`{}`（导出 `il2cpp_*` API 数：**{}**）\n",
            comp, r.companion_il2cpp_exports
        ));
    }
    if let Some(ref out_p) = r.restored_output_path {
        md.push_str(&format!("- **还原标准 Metadata 输出路径**：`{}`\n", out_p));
    }

    md.push_str("\n## 一、核心元数据表结构统计\n\n");
    md.push_str("| 统计项 | 数量 / 体积 | 校验与备注 |\n|---|---:|---|\n");
    md.push_str(&format!(
        "| C# 程序集镜像 (`Il2CppImageDefinition`) | **{}** (Assemblies: **{}**) | 顶层托管 `.dll` 模块数 |\n",
        r.image_count, r.assembly_count
    ));
    md.push_str(&format!(
        "| C# 类型定义 (`Il2CppTypeDefinition`) | **{}** | 类 / 结构体 / 接口 / 枚举总数 |\n",
        r.type_def_count
    ));
    md.push_str(&format!(
        "| C# 方法定义 (`Il2CppMethodDefinition`) | **{}** | 托管方法元数据总数 |\n",
        r.method_count
    ));
    md.push_str(&format!(
        "| C# 业务字符串字面量 (`StringLiteral`) | **{}** 条 (`{}` B) | 前置连续偏移单调性校验通过：**{}** 条 |\n",
        r.string_literal_count, r.string_literal_data_bytes, r.monotonic_literals_verified
    ));
    md.push_str(&format!(
        "| C# 符号名称池 (`Symbol Strings`) | **{}** 条 (`{}` B) | 命名空间 / 类名 / 方法名 / 字段名 |\n",
        r.symbol_string_count, r.symbol_string_bytes
    ));

    if !r.sample_images.is_empty() {
        md.push_str("\n## 二、托管程序集模块抽样 (`Il2CppImageDefinition`)\n\n");
        md.push_str(&format!("- `{}`\n", r.sample_images.join("`, `")));
    }
    if !r.sample_symbols.is_empty() {
        md.push_str("\n## 三、C# 符号串池还原抽样\n\n");
        md.push_str(&format!("- `{}`\n", r.sample_symbols.join("`, `")));
    }
    if !r.sample_literals.is_empty() {
        md.push_str("\n## 四、C# `StringLiteral` 业务字面量还原抽样\n\n");
        for (i, lit) in r.sample_literals.iter().enumerate() {
            md.push_str(&format!("{}. `{}`\n", i + 1, lit));
        }
    }
    md
}

pub fn render_il2cpp_meta_json(r: &Il2CppMetaAuditReport) -> String {
    let imgs: Vec<String> = r
        .sample_images
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let lits: Vec<String> = r
        .sample_literals
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    let syms: Vec<String> = r
        .sample_symbols
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!(
        "{{\n  \"source_path\": \"{}\",\n  \"file_size\": {},\n  \"variant\": \"{}\",\n  \"original_magic_hex\": \"{}\",\n  \"version\": {},\n  \"was_encrypted\": {},\n  \"decryption_detail\": \"{}\",\n  \"image_count\": {},\n  \"assembly_count\": {},\n  \"type_def_count\": {},\n  \"method_count\": {},\n  \"string_literal_count\": {},\n  \"monotonic_literals_verified\": {},\n  \"string_literal_data_bytes\": {},\n  \"symbol_string_count\": {},\n  \"symbol_string_bytes\": {},\n  \"companion_binary\": \"{}\",\n  \"companion_il2cpp_exports\": {},\n  \"restored_output_path\": \"{}\",\n  \"sample_images\": [{}],\n  \"sample_symbols\": [{}],\n  \"sample_literals\": [{}]\n}}\n",
        json_escape(&r.source_path),
        r.file_size,
        r.variant,
        r.original_magic_hex,
        r.version,
        r.was_encrypted,
        json_escape(&r.decryption_detail),
        r.image_count,
        r.assembly_count,
        r.type_def_count,
        r.method_count,
        r.string_literal_count,
        r.monotonic_literals_verified,
        r.string_literal_data_bytes,
        r.symbol_string_count,
        r.symbol_string_bytes,
        json_escape(r.companion_binary.as_deref().unwrap_or("")),
        r.companion_il2cpp_exports,
        json_escape(r.restored_output_path.as_deref().unwrap_or("")),
        imgs.join(", "),
        syms.join(", "),
        lits.join(", ")
    )
}

pub fn run_il2cpp_metadata_cli(
    target: &str,
    il2cpp_opt: Option<&str>,
    tprt_opt: Option<&str>,
    seed_opt: Option<u64>,
    out_dat: Option<&str>,
    out_md: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let rep = analyze_and_restore_il2cpp_metadata(
        Path::new(target),
        il2cpp_opt.map(Path::new),
        tprt_opt.map(Path::new),
        seed_opt.map(|v| v as u32),
        out_dat.map(Path::new),
    )?;
    let md = render_il2cpp_meta_markdown(&rep);
    if let Some(jp) = out_json {
        atomic_write_bytes(Path::new(jp), render_il2cpp_meta_json(&rep).as_bytes())?;
        println!("[il2cpp-metadata] Wrote JSON -> {}", jp);
    }
    let summary = format!(
        "[il2cpp-metadata] variant={} v{} encrypted={} images={} types={} methods={} literals={} (mono_ok={}) symbols={} out_dat={:?}",
        rep.variant,
        rep.version,
        rep.was_encrypted,
        rep.image_count,
        rep.type_def_count,
        rep.method_count,
        rep.string_literal_count,
        rep.monotonic_literals_verified,
        rep.symbol_string_count,
        PathBuf::from(rep.restored_output_path.as_deref().unwrap_or("-"))
    );
    crate::cli::write_out_checked(out_md, &md, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_tp_metadata_seed_from_tprt_arm64_pattern() {
        // Synthesize `cmp w8, #0x94; cmp w8, #0x43; cmp w8, #0x72; cmp w8, #0x12`
        // followed 12 instructions later by `movz w2, #0x03c0; movk w2, #0xd966, lsl #16`
        let mut code = vec![0u8; 0x200];
        let cmps = [
            0x7102_511Fu32, // cmp w8, #0x94
            0x5400_0001,
            0x7101_0D1F, // cmp w8, #0x43
            0x5400_0001,
            0x7101_C91F, // cmp w8, #0x72
            0x5400_0001,
            0x7100_491F, // cmp w8, #0x12
        ];
        for (i, w) in cmps.iter().enumerate() {
            code[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        // At step 20 (offset 0x50): MOVZ W2, #0x03c0 (`0x52807802`); MOVK W2, #0xd966, LSL #16 (`0x72bb2cc2`)
        code[0x50..0x54].copy_from_slice(&0x5280_7802u32.to_le_bytes());
        code[0x54..0x58].copy_from_slice(&0x72BB_2CC2u32.to_le_bytes());
        assert_eq!(extract_tp_metadata_seed_from_tprt(&code), Some(0xd966_03c0));
    }

    #[test]
    fn test_custom_sigma_chacha20_roundtrip_and_tp_small_decrypt() {
        let sigma = [
            0xe6, 0x3d, 0xae, 0x01, 0xe5, 0x62, 0x8b, 0xb7, 0xf6, 0x83, 0x26, 0x79, 0xeb, 0x61,
            0x7e, 0xd7,
        ];
        let key1 = [
            0x49, 0x33, 0x3a, 0x02, 0xca, 0xdd, 0x81, 0xde, 0xfb, 0xd7, 0x65, 0xa4, 0xae, 0xc6,
            0x3d, 0xda, 0xb6, 0x00, 0x49, 0xdd, 0xfd, 0xa0, 0xa5, 0xc5, 0x13, 0x80, 0x28, 0x49,
            0x82, 0x76, 0x1b, 0x89,
        ];
        let mut enc_fn = [
            0x56, 0x25, 0x04, 0xa9, 0xba, 0x42, 0xe9, 0xd4, 0x89, 0xbf, 0xb7, 0xf7, 0xd0, 0x50,
            0xfa, 0x5b, 0x6b, 0xf7, 0x02, 0xa1,
        ];
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&key1[..8]);
        custom_sigma_djb_chacha20(&sigma, &key1, &nonce, 0, &mut enc_fn);
        assert_eq!(&enc_fn, b"global-metadata.dat\0");

        // Test `< 1 MB` TP `94 43 72 12` decryption restores `0xFAB11BAF` v24 and XORs `[8..)` with `0x66`
        let mut small = vec![0x66u8; 0x120];
        small[0..8].copy_from_slice(&[0x94, 0x43, 0x72, 0x12, 0x18, 0x4b, 0x9e, 0xec]);
        small[8..12].copy_from_slice(&(0x108u32 ^ 0x6666_6666).to_le_bytes());
        decrypt_tp_stride64k_metadata(&mut small, 0xd966_03c0).expect("tp small decrypt");
        assert_eq!(r_u32(&small, 0), UNITY_META_MAGIC);
        assert_eq!(r_u32(&small, 4), 24);
        assert_eq!(r_u32(&small, 8), 0x108);
    }
}
