//! Pure-Rust offline parser & decryptor for Tencent ACE / Tersafe local `assets/__tp*` & `tpginf.dat` files:
//!   - `tpginf.dat`        (`0x20150428` magic + 32-bit BE GameID)
//!   - `__tpsinfo.t.p.sin` (`0x20150330` magic + Base36 `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` XOR protected SO list)
//!   - `__tpinfo.tsd`      (`\x00\x7fT\x7fS\x7fD\x00` magic + file-ID -> 64-byte SHA256 hex digest table + `.sig` RSA-2048)
//!   - `__tpinfo.tsc`      (`\x00\x7fT\x7fS\x7fC\x00` magic + 12-byte `(xored_id, size_or_len, crc32)` chunk table + `.sig`)
//!   - `__tpinfo.tsa`      (`\x00\x7fT\x7fS\x7fA\x00` magic + RC4 integrity table keyed by `libtprtMobSec.so` CRC32s)
//!   - `__tpcfinfo.tsa`    (272-byte signed config block: 16B header + 256B RSA-2048 signature)
//!   - `__tpinfo.tp`       (12-byte magic `3c 2d 03 e0 a4 fc 20 00` + 32-bit package/DEX token)

use crate::inflate::{crc32_ieee, rc4_crypt};
use std::fs;
use std::path::{Path, PathBuf};

const BASE36_KEY: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const MAGIC_TSD: [u8; 8] = [0x00, 0x7F, b'T', 0x7F, b'S', 0x7F, b'D', 0x00];
const MAGIC_TSC: [u8; 8] = [0x00, 0x7F, b'T', 0x7F, b'S', 0x7F, b'C', 0x00];
const MAGIC_TSA: [u8; 8] = [0x00, 0x7F, b'T', 0x7F, b'S', 0x7F, b'A', 0x00];

#[derive(Debug, Clone)]
pub struct TpAssetsReport {
    pub dir: String,
    pub game_id: Option<u32>,
    pub protected_sos: Vec<String>,
    pub tp_token: Option<u32>,
    pub tpcf_header_hex: Option<String>,
    pub tsd_version: Option<u32>,
    pub tsd_entries: Vec<(u32, String)>,
    pub tsd_sig_hex: Option<String>,
    pub tsc_count: Option<u32>,
    pub tsc_entries: Vec<(u32, u32, u32)>,
    pub tsc_sig_hex: Option<String>,
    pub tsa_entries: Vec<(u32, String)>,
}

fn r_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn r_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn hex_prefix(b: &[u8], max_n: usize) -> String {
    b.iter()
        .take(max_n)
        .map(|x| format!("{:02x}", x))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Decrypt a single `__tpsinfo.t.p.sin` buffer (`0x20150330` BE magic).
pub fn parse_tpsinfo_sin(data: &[u8]) -> Result<Vec<String>, String> {
    if data.len() < 8 {
        return Err("__tpsinfo.t.p.sin too short".into());
    }
    let magic = r_u32_be(data, 0);
    if magic != 0x2015_0330 {
        return Err(format!("unexpected __tpsinfo magic 0x{:08x}", magic));
    }
    let cnt = r_u32_be(data, 4) as usize;
    let mut off = 8usize;
    let mut out = Vec::with_capacity(cnt.min(64));
    for _ in 0..cnt {
        if off + 4 > data.len() {
            break;
        }
        let ln = r_u32_be(data, off) as usize;
        off += 4;
        if off + ln > data.len() {
            return Err("__tpsinfo entry truncated".into());
        }
        let mut dec = Vec::with_capacity(ln);
        for i in 0..ln {
            dec.push(data[off + i] ^ BASE36_KEY[i % BASE36_KEY.len()]);
        }
        off += ln;
        out.push(String::from_utf8_lossy(&dec).into_owned());
    }
    Ok(out)
}

/// Parse `tpginf.dat` (`0x20150428` BE magic + u32 BE GameID).
pub fn parse_tpginf_dat(data: &[u8]) -> Result<u32, String> {
    if data.len() < 8 {
        return Err("tpginf.dat too short".into());
    }
    let magic = r_u32_be(data, 0);
    if magic != 0x2015_0428 {
        return Err(format!("unexpected tpginf.dat magic 0x{:08x}", magic));
    }
    Ok(r_u32_be(data, 4))
}

/// Parse `__tpinfo.tsd` (`\x00\x7fT\x7fS\x7fD\x00` + u32 version/flags + stream of `(u32 id, cstr sha256_hex)`).
pub fn parse_tpinfo_tsd(data: &[u8]) -> Result<(u32, Vec<(u32, String)>), String> {
    if data.len() < 12 || data[..8] != MAGIC_TSD {
        return Err("invalid __tpinfo.tsd magic".into());
    }
    let ver = r_u32_le(data, 8);
    let mut off = 12usize;
    let mut entries = Vec::new();
    while off + 4 < data.len() {
        let id = r_u32_le(data, off);
        off += 4;
        let rel_end = data[off..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(data.len() - off);
        let s = String::from_utf8_lossy(&data[off..off + rel_end]).into_owned();
        off += rel_end + 1;
        entries.push((id, s));
    }
    Ok((ver, entries))
}

pub type TscEntry = (u32, u32, u32);

/// Parse `__tpinfo.tsc` (`\x00\x7fT\x7fS\x7fC\x00` + u32 count + `count * 12B` `(xored_id, len, crc32)`).
pub fn parse_tpinfo_tsc(data: &[u8]) -> Result<(u32, Vec<TscEntry>), String> {
    if data.len() < 12 || data[..8] != MAGIC_TSC {
        return Err("invalid __tpinfo.tsc magic".into());
    }
    let cnt = r_u32_le(data, 8);
    let mut off = 12usize;
    let mut entries = Vec::with_capacity((cnt as usize).min(4096));
    for _ in 0..cnt {
        if off + 12 > data.len() {
            break;
        }
        entries.push((
            r_u32_le(data, off),
            r_u32_le(data, off + 4),
            r_u32_le(data, off + 8),
        ));
        off += 12;
    }
    Ok((cnt, entries))
}

/// Parse & decrypt `__tpinfo.tsa` (`sub_50D520` algorithm: 8B magic + 7*u32 header + RC4 payload).
pub fn parse_tpinfo_tsa(data: &[u8], apk_dir: Option<&Path>) -> Result<Vec<(u32, String)>, String> {
    if data.len() < 36 || data[..8] != MAGIC_TSA {
        return Err("invalid __tpinfo.tsa magic".into());
    }
    let _f0 = r_u32_le(data, 8);
    let k_a = r_u32_le(data, 12);
    let exp_crc = r_u32_le(data, 16);
    let _f3 = r_u32_le(data, 20);
    let pay_len = r_u32_le(data, 24) as usize;
    let pay_off = r_u32_le(data, 28) as usize;
    let k_b = r_u32_le(data, 32);
    if pay_off + pay_len > data.len() {
        return Err("__tpinfo.tsa payload out of bounds".into());
    }
    let enc = &data[pay_off..pay_off + pay_len];
    if crc32_ieee(enc) != exp_crc {
        // Non-fatal if custom CRC seed is used; proceed with key derivation
    }
    let mut c_arm = 0u32;
    let mut c_v7a = 0u32;
    let mut c_x86 = 0u32;
    if let Some(root) = apk_dir {
        for (rel, dst) in [
            ("lib/armeabi/libtprtMobSec.so", &mut c_arm),
            ("lib/armeabi-v7a/libtprtMobSec.so", &mut c_v7a),
            ("lib/x86/libtprtMobSec.so", &mut c_x86),
        ] {
            let p = root.join(rel);
            if let Ok(b) = fs::read(&p) {
                *dst = crc32_ieee(&b);
            }
        }
    }
    let key_str = format!("{:08x}", k_a ^ k_b ^ c_arm ^ c_v7a ^ c_x86);
    let dec = rc4_crypt(key_str.as_bytes(), enc);
    let mut out = Vec::new();
    let mut cur = 0usize;
    while cur + 16 < dec.len() {
        let rec_len = u16::from_le_bytes([dec[cur], dec[cur + 1]]) as usize;
        if rec_len < 13 || cur + rec_len > dec.len() {
            break;
        }
        let file_crc = r_u32_le(&dec, cur + 4);
        let name_slice = &dec[cur + 12..cur + rec_len];
        let nul = name_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_slice.len());
        let fname = String::from_utf8_lossy(&name_slice[..nul]).into_owned();
        out.push((file_crc, fname));
        cur += rec_len;
    }
    Ok(out)
}

/// Analyze an APK root or `assets/` directory containing Tencent TP/ACE files.
pub fn analyze_tp_assets_dir(
    target: &Path,
    apk_dir_opt: Option<&Path>,
) -> Result<TpAssetsReport, String> {
    if crate::zip::is_zip_or_apk_file(target) {
        let mut za = crate::zip::ZipArchive::open(target)?;
        let mut rep = TpAssetsReport {
            dir: target.to_string_lossy().into_owned(),
            game_id: None,
            protected_sos: Vec::new(),
            tp_token: None,
            tpcf_header_hex: None,
            tsd_version: None,
            tsd_entries: Vec::new(),
            tsd_sig_hex: None,
            tsc_count: None,
            tsc_entries: Vec::new(),
            tsc_sig_hex: None,
            tsa_entries: Vec::new(),
        };
        if let Ok(b) = za.read_entry("assets/tpginf.dat", 4 * 1024 * 1024) {
            if let Ok(gid) = parse_tpginf_dat(&b) {
                rep.game_id = Some(gid);
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpsinfo.t.p.sin", 4 * 1024 * 1024) {
            if let Ok(list) = parse_tpsinfo_sin(&b) {
                rep.protected_sos = list;
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tp", 1024 * 1024) {
            if b.len() >= 12 && b[..8] == [0x3C, 0x2D, 0x03, 0xE0, 0xA4, 0xFC, 0x20, 0x00] {
                rep.tp_token = Some(r_u32_be(&b, 8));
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpcfinfo.tsa", 1024 * 1024) {
            if b.len() >= 16 {
                rep.tpcf_header_hex = Some(hex_prefix(&b, 16));
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tsd", 16 * 1024 * 1024) {
            if let Ok((ver, ents)) = parse_tpinfo_tsd(&b) {
                rep.tsd_version = Some(ver);
                rep.tsd_entries = ents;
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tsd.sig", 1024 * 1024) {
            rep.tsd_sig_hex = Some(hex_prefix(&b, 24));
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tsc", 16 * 1024 * 1024) {
            if let Ok((cnt, ents)) = parse_tpinfo_tsc(&b) {
                rep.tsc_count = Some(cnt);
                rep.tsc_entries = ents;
            }
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tsc.sig", 1024 * 1024) {
            rep.tsc_sig_hex = Some(hex_prefix(&b, 24));
        }
        if let Ok(b) = za.read_entry("assets/__tpinfo.tsa", 4 * 1024 * 1024) {
            if let Ok(ents) = parse_tpinfo_tsa(&b, apk_dir_opt) {
                rep.tsa_entries = ents;
            }
        }
        return Ok(rep);
    }

    let assets_dir: PathBuf = if target.is_file() {
        target.parent().unwrap_or(target).to_path_buf()
    } else if target.join("tpginf.dat").is_file() || target.join("__tpinfo.tsd").is_file() {
        target.to_path_buf()
    } else if target.join("assets").is_dir() {
        target.join("assets")
    } else {
        target.to_path_buf()
    };
    let inferred_apk = apk_dir_opt
        .map(|p| p.to_path_buf())
        .or_else(|| assets_dir.parent().map(|p| p.to_path_buf()));

    let mut rep = TpAssetsReport {
        dir: assets_dir.to_string_lossy().into_owned(),
        game_id: None,
        protected_sos: Vec::new(),
        tp_token: None,
        tpcf_header_hex: None,
        tsd_version: None,
        tsd_entries: Vec::new(),
        tsd_sig_hex: None,
        tsc_count: None,
        tsc_entries: Vec::new(),
        tsc_sig_hex: None,
        tsa_entries: Vec::new(),
    };

    if let Ok(b) = fs::read(assets_dir.join("tpginf.dat")) {
        if let Ok(gid) = parse_tpginf_dat(&b) {
            rep.game_id = Some(gid);
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpsinfo.t.p.sin")) {
        if let Ok(list) = parse_tpsinfo_sin(&b) {
            rep.protected_sos = list;
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tp")) {
        if b.len() >= 12 && b[..8] == [0x3C, 0x2D, 0x03, 0xE0, 0xA4, 0xFC, 0x20, 0x00] {
            rep.tp_token = Some(r_u32_be(&b, 8));
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpcfinfo.tsa")) {
        if b.len() >= 16 {
            rep.tpcf_header_hex = Some(hex_prefix(&b, 16));
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tsd")) {
        if let Ok((ver, ents)) = parse_tpinfo_tsd(&b) {
            rep.tsd_version = Some(ver);
            rep.tsd_entries = ents;
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tsd.sig")) {
        rep.tsd_sig_hex = Some(hex_prefix(&b, 24));
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tsc")) {
        if let Ok((cnt, ents)) = parse_tpinfo_tsc(&b) {
            rep.tsc_count = Some(cnt);
            rep.tsc_entries = ents;
        }
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tsc.sig")) {
        rep.tsc_sig_hex = Some(hex_prefix(&b, 24));
    }
    if let Ok(b) = fs::read(assets_dir.join("__tpinfo.tsa")) {
        if let Ok(ents) = parse_tpinfo_tsa(&b, inferred_apk.as_deref()) {
            rep.tsa_entries = ents;
        }
    }

    Ok(rep)
}

pub fn render_tp_assets_markdown(rep: &TpAssetsReport) -> String {
    let mut md = String::new();
    md.push_str("# 本地 `assets/__tp*` 加密壳配置与完整性元数据解码报告\n\n");
    md.push_str(&format!("- **资产目录**：`{}`\n", rep.dir));
    if let Some(gid) = rep.game_id {
        md.push_str(&format!(
            "- **`tpginf.dat` (`0x20150428`)**：Tencent TP GameID = **`{}`** (`0x{:08x}`)\n",
            gid, gid
        ));
    }
    if let Some(tok) = rep.tp_token {
        md.push_str(&format!(
            "- **`__tpinfo.tp` (`3c 2d 03 e0 a4 fc 20 00`)**：Package Token = **`0x{:08x}`**\n",
            tok
        ));
    }
    if let Some(ref h) = rep.tpcf_header_hex {
        md.push_str(&format!(
            "- **`__tpcfinfo.tsa` (272 B = 16 B Header + 256 B RSA-2048)**：`{}`\n",
            h
        ));
    }
    md.push('\n');

    if !rep.protected_sos.is_empty() {
        md.push_str(&format!(
            "## 一、`__tpsinfo.t.p.sin` 解密受保护核心 SO 清单（共 {} 项，Base36 XOR 还原）\n\n",
            rep.protected_sos.len()
        ));
        md.push_str("| # | 受保护目标库路径 |\n|---:|---|\n");
        for (i, s) in rep.protected_sos.iter().enumerate() {
            md.push_str(&format!("| {} | `{}` |\n", i + 1, s));
        }
        md.push('\n');
    }

    if !rep.tsd_entries.is_empty() {
        md.push_str(&format!(
            "## 二、`__tpinfo.tsd` 离线文件 SHA-256 完整性基线表（Version `0x{:x}`，共 {} 项）\n\n",
            rep.tsd_version.unwrap_or(0),
            rep.tsd_entries.len()
        ));
        if let Some(ref sig) = rep.tsd_sig_hex {
            md.push_str(&format!(
                "- 配套 `.tsd.sig` RSA-2048 签名前缀：`{} ...`\n\n",
                sig
            ));
        }
        md.push_str("| # | Path Hash ID | SHA-256 Hex Digest |\n|---:|---|---|\n");
        for (i, (id, sha)) in rep.tsd_entries.iter().take(40).enumerate() {
            md.push_str(&format!("| {} | `0x{:08x}` | `{}` |\n", i + 1, id, sha));
        }
        if rep.tsd_entries.len() > 40 {
            md.push_str(&format!(
                "\n> 其余 {} 项已省略（总计 {} 项 SHA-256 记录）。\n\n",
                rep.tsd_entries.len() - 40,
                rep.tsd_entries.len()
            ));
        } else {
            md.push('\n');
        }
    }

    if !rep.tsc_entries.is_empty() {
        md.push_str(&format!(
            "## 三、`__tpinfo.tsc` 分块 CRC32 校验表（Header Count = {}，解析 {} 项）\n\n",
            rep.tsc_count.unwrap_or(0),
            rep.tsc_entries.len()
        ));
        if let Some(ref sig) = rep.tsc_sig_hex {
            md.push_str(&format!(
                "- 配套 `.tsc.sig` RSA-2048 签名前缀：`{} ...`\n\n",
                sig
            ));
        }
        md.push_str(
            "| # | XORed Entry Key | Size / Span | Expected CRC32 |\n|---:|---|---:|---|\n",
        );
        for (i, (k, sz, crc)) in rep.tsc_entries.iter().take(30).enumerate() {
            md.push_str(&format!(
                "| {} | `0x{:08x}` | {} | `0x{:08x}` |\n",
                i + 1,
                k,
                sz,
                crc
            ));
        }
        if rep.tsc_entries.len() > 30 {
            md.push_str(&format!(
                "\n> 其余 {} 项已省略（总计 {} 项 12B 校验记录）。\n\n",
                rep.tsc_entries.len() - 30,
                rep.tsc_entries.len()
            ));
        }
    }

    if !rep.tsa_entries.is_empty() {
        md.push_str(&format!(
            "## 四、`__tpinfo.tsa` RC4 解密核心文件 CRC 表（共 {} 项）\n\n| # | Expected CRC32 | File Name |\n|---:|---|---|\n",
            rep.tsa_entries.len()
        ));
        for (i, (crc, nm)) in rep.tsa_entries.iter().enumerate() {
            md.push_str(&format!("| {} | `0x{:08x}` | `{}` |\n", i + 1, crc, nm));
        }
    }

    md
}

pub fn render_tp_assets_json(rep: &TpAssetsReport) -> String {
    let gid = rep
        .game_id
        .map(|g| g.to_string())
        .unwrap_or_else(|| "null".into());
    let tok = rep
        .tp_token
        .map(|t| format!("\"0x{:08x}\"", t))
        .unwrap_or_else(|| "null".into());
    let sos = rep
        .protected_sos
        .iter()
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{{\n  \"dir\": \"{}\",\n  \"game_id\": {},\n  \"tp_token\": {},\n  \"protected_sos\": [{}],\n  \"tsd_entries_count\": {},\n  \"tsc_entries_count\": {},\n  \"tsa_entries_count\": {}\n}}\n",
        rep.dir.replace('\\', "\\\\").replace('"', "\\\""),
        gid,
        tok,
        sos,
        rep.tsd_entries.len(),
        rep.tsc_entries.len(),
        rep.tsa_entries.len()
    )
}

pub fn run_tp_assets_ext(
    target: &str,
    apk_dir: Option<&str>,
    out_file: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let rep = analyze_tp_assets_dir(Path::new(target), apk_dir.map(Path::new))?;
    let md = render_tp_assets_markdown(&rep);
    if let Some(jp) = out_json {
        crate::cli::atomic_write_bytes(Path::new(jp), render_tp_assets_json(&rep).as_bytes())?;
        println!("[tp-assets] Wrote JSON -> {}", jp);
    }
    let summary = format!(
        "[tp-assets] game_id={:?} protected_sos={:?} tsd_entries={} tsc_entries={} -> {}",
        rep.game_id,
        rep.protected_sos,
        rep.tsd_entries.len(),
        rep.tsc_entries.len(),
        out_file.unwrap_or("stdout")
    );
    crate::cli::write_out_checked(out_file, &md, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tpsinfo_base36_decrypt() {
        // hpjy __tpsinfo.t.p.sin first entry -> "lib/arm64-v8a/libUE4.so"
        let raw: [u8; 35] = [
            0x20, 0x15, 0x03, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x17, 0x5c, 0x58,
            0x50, 0x1c, 0x55, 0x47, 0x5b, 0x01, 0x0c, 0x14, 0x37, 0x7a, 0x22, 0x6b, 0x29, 0x2f,
            0x25, 0x1d, 0x0c, 0x7e, 0x65, 0x3f, 0x22,
        ];
        let list = parse_tpsinfo_sin(&raw).unwrap();
        assert_eq!(list, vec!["lib/arm64-v8a/libUE4.so"]);
    }
}
