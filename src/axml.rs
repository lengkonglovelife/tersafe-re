//! Pure-Rust zero-dependency Android Manifest (`AndroidManifest.xml` binary AXML `0x00080003`
//! & plaintext XML) parser, packer Application detector, and `META-INF/` certificate inspector.

use crate::zip::{is_zip_or_apk_file, ZipArchive};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ApkManifestInfo {
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub application_class: Option<String>,
    pub detected_packer_shell: Option<&'static str>,
    pub cert_file_name: Option<String>,
    pub cert_sha256: Option<String>,
    pub cert_chars_hex: Option<String>,
    pub cert_subject_hints: Vec<String>,
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest helper.
pub fn sha256_hex(msg: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (msg.len() as u64) * 8;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> u16 {
    b.get(off..off.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

pub fn classify_packer_application(app_cls: &str) -> Option<&'static str> {
    let low = app_cls.to_ascii_lowercase();
    if low.contains("wrapperproxyapplication")
        || low.contains("com.tencent.StubShell")
        || low.contains("txappentry")
    {
        Some("Tencent Legu / YuAnQuan DEX Shell")
    } else if low.contains("com.netease.nis.wrapper") || low.contains("mywrapperproxyapplication") {
        Some("NetEase Yidun (NHP) DEX Shell")
    } else if low.contains("secshell") || low.contains("secneo") || low.contains("bangcle") {
        Some("Bangcle / SecNeo DEX Shell")
    } else if low.contains("stubapp") || low.contains("qihoo") {
        Some("Qihoo 360 Jiagu DEX Shell")
    } else if low.contains("superapplication") || low.contains("ijiami") {
        Some("IJiami DEX Shell")
    } else if low.contains("themis") || low.contains("sharewind") {
        Some("XD / TapTap Themis Shell")
    } else {
        None
    }
}

fn extract_xml_attr(tag_body: &str, attr_key: &str) -> Option<String> {
    for pat in [format!("{}=\"", attr_key), format!("{}='", attr_key)] {
        if let Some(pos) = tag_body.find(&pat) {
            let quote = pat.as_bytes()[pat.len() - 1] as char;
            let rest = &tag_body[pos + pat.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].trim().to_string());
            }
        }
    }
    None
}

fn parse_plaintext_manifest(xml: &str, info: &mut ApkManifestInfo) {
    if let Some(mpos) = xml.find("<manifest") {
        if let Some(mend) = xml[mpos..].find('>') {
            let body = &xml[mpos..mpos + mend];
            if let Some(pkg) = extract_xml_attr(body, "package") {
                if !pkg.is_empty() {
                    info.package_name = Some(pkg);
                }
            }
            if let Some(vn) = extract_xml_attr(body, "android:versionName")
                .or_else(|| extract_xml_attr(body, "versionName"))
            {
                if !vn.is_empty() {
                    info.version_name = Some(vn);
                }
            }
            if let Some(vc) = extract_xml_attr(body, "android:versionCode")
                .or_else(|| extract_xml_attr(body, "versionCode"))
            {
                if let Ok(n) = vc.parse::<u64>() {
                    info.version_code = Some(n);
                }
            }
        }
    }
    if let Some(apos) = xml.find("<application") {
        if let Some(aend) = xml[apos..].find('>') {
            let body = &xml[apos..apos + aend];
            if let Some(cls) =
                extract_xml_attr(body, "android:name").or_else(|| extract_xml_attr(body, "name"))
            {
                if !cls.is_empty() {
                    let full_cls = if cls.starts_with('.') {
                        if let Some(ref p) = info.package_name {
                            format!("{}{}", p, cls)
                        } else {
                            cls
                        }
                    } else {
                        cls
                    };
                    info.detected_packer_shell = classify_packer_application(&full_cls);
                    info.application_class = Some(full_cls);
                }
            }
        }
    }
}

fn read_axml_utf8_len(b: &[u8], pos: &mut usize) -> Option<usize> {
    let first = *b.get(*pos)? as usize;
    *pos += 1;
    if (first & 0x80) != 0 {
        let second = *b.get(*pos)? as usize;
        *pos += 1;
        Some(((first & 0x7F) << 8) | second)
    } else {
        Some(first)
    }
}

fn read_axml_utf16_len(b: &[u8], pos: &mut usize) -> Option<usize> {
    let first = le_u16(b, *pos) as usize;
    if *pos + 2 > b.len() {
        return None;
    }
    *pos += 2;
    if (first & 0x8000) != 0 {
        if *pos + 2 > b.len() {
            return None;
        }
        let second = le_u16(b, *pos) as usize;
        *pos += 2;
        Some(((first & 0x7FFF) << 16) | second)
    } else {
        Some(first)
    }
}

fn decode_axml_string_pool(chunk: &[u8]) -> Vec<String> {
    if chunk.len() < 28 {
        return Vec::new();
    }
    let hdr_size = le_u16(chunk, 2) as usize;
    let str_count = le_u32(chunk, 8) as usize;
    let flags = le_u32(chunk, 16);
    let strings_start = le_u32(chunk, 20) as usize;
    let is_utf8 = (flags & 0x0100) != 0;

    if hdr_size < 28 || strings_start >= chunk.len() {
        return Vec::new();
    }
    let max_cnt = (chunk.len() - hdr_size) / 4;
    let count = str_count.min(max_cnt).min(262_144);
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let Some(off_pos) = hdr_size.checked_add(i * 4) else {
            break;
        };
        if off_pos + 4 > chunk.len() {
            break;
        }
        let rel = le_u32(chunk, off_pos) as usize;
        let Some(mut spos) = strings_start.checked_add(rel) else {
            out.push(String::new());
            continue;
        };
        if spos >= chunk.len() {
            out.push(String::new());
            continue;
        }
        if is_utf8 {
            let _char_len = read_axml_utf8_len(chunk, &mut spos);
            let Some(byte_len) = read_axml_utf8_len(chunk, &mut spos) else {
                out.push(String::new());
                continue;
            };
            let end = spos.saturating_add(byte_len).min(chunk.len());
            out.push(String::from_utf8_lossy(&chunk[spos..end]).into_owned());
        } else {
            let Some(u16_len) = read_axml_utf16_len(chunk, &mut spos) else {
                out.push(String::new());
                continue;
            };
            let capped = u16_len.min((chunk.len().saturating_sub(spos)) / 2);
            let mut u16s = Vec::with_capacity(capped);
            for k in 0..capped {
                u16s.push(le_u16(chunk, spos + k * 2));
            }
            out.push(String::from_utf16_lossy(&u16s));
        }
    }
    out
}

/// Parse either binary Android AXML (`0x00080003`) or plaintext `AndroidManifest.xml` bytes.
pub fn parse_manifest_bytes(data: &[u8]) -> ApkManifestInfo {
    let mut info = ApkManifestInfo::default();
    if data.len() < 8 {
        return info;
    }

    // Plaintext XML check (`<?xml` or `<manifest`)
    let trimmed_start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    if data[trimmed_start..].starts_with(b"<") {
        let xml = String::from_utf8_lossy(data);
        parse_plaintext_manifest(&xml, &mut info);
        return info;
    }

    // Binary ResXMLTree (`0x0008_0003`)
    if le_u32(data, 0) != 0x0008_0003 {
        return info;
    }
    let root_hdr = le_u16(data, 2) as usize;
    let file_sz = (le_u32(data, 4) as usize).min(data.len());
    if root_hdr < 8 || root_hdr >= file_sz {
        return info;
    }

    let mut pool: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut pos = root_hdr;

    while pos.saturating_add(8) <= file_sz {
        let ctype = le_u16(data, pos);
        let chdr = le_u16(data, pos + 2) as usize;
        let csz = le_u32(data, pos + 4) as usize;
        if csz < 8 || chdr < 8 {
            break;
        }
        let Some(next) = pos.checked_add(csz) else {
            break;
        };
        if next > file_sz || next <= pos {
            break;
        }
        let chunk = &data[pos..next];
        match ctype {
            0x0001 => {
                // RES_STRING_POOL_TYPE
                pool = decode_axml_string_pool(chunk);
            }
            0x0180 => {
                // RES_XML_RESOURCE_MAP_TYPE
                if chdr <= chunk.len() {
                    let n = (chunk.len() - chdr) / 4;
                    res_ids.clear();
                    res_ids.reserve(n);
                    for i in 0..n {
                        res_ids.push(le_u32(chunk, chdr + i * 4));
                    }
                }
            }
            // RES_XML_START_ELEMENT_TYPE
            0x0102 if chunk.len() >= 36 => {
                let elem_name_idx = le_u32(chunk, 20) as usize;
                let attr_start = (le_u16(chunk, 24) as usize).saturating_add(16);
                let attr_size = (le_u16(chunk, 26) as usize).max(20);
                let attr_count = le_u16(chunk, 28) as usize;
                let elem_name = pool.get(elem_name_idx).map(String::as_str).unwrap_or("");

                if matches!(elem_name, "manifest" | "application") {
                    for ai in 0..attr_count {
                        let Some(ao) = ai
                            .checked_mul(attr_size)
                            .and_then(|s| attr_start.checked_add(s))
                        else {
                            break;
                        };
                        if ao.saturating_add(20) > chunk.len() {
                            break;
                        }
                        let name_idx = le_u32(chunk, ao + 4) as usize;
                        let raw_val_idx = le_u32(chunk, ao + 8) as usize;
                        let val_type = chunk[ao + 15];
                        let val_data = le_u32(chunk, ao + 16);

                        let aname = pool.get(name_idx).map(String::as_str).unwrap_or("");
                        let res_id = res_ids.get(name_idx).copied().unwrap_or(0);
                        let str_val = if raw_val_idx < pool.len() {
                            Some(pool[raw_val_idx].clone())
                        } else if val_type == 0x03 && (val_data as usize) < pool.len() {
                            Some(pool[val_data as usize].clone())
                        } else {
                            None
                        };

                        if elem_name == "manifest" {
                            if aname == "package" {
                                if let Some(s) = str_val {
                                    if !s.is_empty() {
                                        info.package_name = Some(s);
                                    }
                                }
                            } else if aname == "versionName" || res_id == 0x0101_021c {
                                if let Some(s) = str_val {
                                    if !s.is_empty() {
                                        info.version_name = Some(s);
                                    }
                                }
                            } else if aname == "versionCode" || res_id == 0x0101_021b {
                                if matches!(val_type, 0x10 | 0x11) {
                                    info.version_code = Some(val_data as u64);
                                } else if let Some(ref s) = str_val {
                                    if let Ok(n) = s.parse::<u64>() {
                                        info.version_code = Some(n);
                                    }
                                }
                            }
                        } else if elem_name == "application"
                            && (aname == "name" || res_id == 0x0101_0003)
                            && info.application_class.is_none()
                        {
                            if let Some(cls) = str_val {
                                if !cls.is_empty() {
                                    let full_cls = if cls.starts_with('.') {
                                        if let Some(ref p) = info.package_name {
                                            format!("{}{}", p, cls)
                                        } else {
                                            cls
                                        }
                                    } else {
                                        cls
                                    };
                                    info.detected_packer_shell =
                                        classify_packer_application(&full_cls);
                                    info.application_class = Some(full_cls);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        pos = next;
    }

    info
}

/// Extract SHA-256, embedded DER X.509 certificate hex (for Android `Signature.toCharsString()`),
/// and printable issuer/subject strings from a `META-INF/*.RSA|*.DSA|*.EC` PKCS#7 blob.
pub fn inspect_cert_pkcs7(file_name: &str, blob: &[u8], info: &mut ApkManifestInfo) {
    if blob.is_empty() {
        return;
    }
    info.cert_file_name = Some(file_name.to_string());
    info.cert_sha256 = Some(sha256_hex(blob));

    // Locate inner X.509 DER sequence (`30 82 xx yy 30 82`) if present, else hex-encode up to 1024 bytes
    let mut cert_slice = &blob[..blob.len().min(1024)];
    for i in 0..blob.len().saturating_sub(8) {
        if blob[i] == 0x30 && blob[i + 1] == 0x82 && blob[i + 4] == 0x30 && blob[i + 5] == 0x82 {
            let seq_len = (((blob[i + 2] as usize) << 8) | (blob[i + 3] as usize)) + 4;
            if i > 0 && i + seq_len <= blob.len() {
                cert_slice = &blob[i..i + seq_len.min(2048)];
                break;
            }
        }
    }
    let mut hex = String::with_capacity(cert_slice.len() * 2);
    for &b in cert_slice {
        hex.push_str(&format!("{:02x}", b));
    }
    info.cert_chars_hex = Some(hex);

    // Harvest printable ASCII runs >= 4 chars (captures CN/OU/O subject names)
    let mut hints = Vec::new();
    let mut i = 0usize;
    while i < blob.len() {
        if (0x20..0x7F).contains(&blob[i]) {
            let s = i;
            while i < blob.len() && (0x20..0x7F).contains(&blob[i]) {
                i += 1;
            }
            if i - s >= 4 {
                let txt = String::from_utf8_lossy(&blob[s..i]).trim().to_string();
                if txt.len() >= 4 && !hints.contains(&txt) && hints.len() < 12 {
                    hints.push(txt);
                }
            }
        } else {
            i += 1;
        }
    }
    info.cert_subject_hints = hints;
}

/// Automatically inspect either an unpacked APK directory or a raw `.apk` / `.zip` file.
pub fn inspect_apk_target(target: &Path) -> Option<ApkManifestInfo> {
    if target.is_dir() {
        let mf_path = target.join("AndroidManifest.xml");
        let mut info = if mf_path.is_file() {
            fs::read(&mf_path)
                .ok()
                .map(|b| parse_manifest_bytes(&b))
                .unwrap_or_default()
        } else {
            // If user passed `<apk>/lib/arm64-v8a`, also check `../../AndroidManifest.xml`
            let pmf = target
                .parent()
                .and_then(|p| p.parent())
                .map(|root| root.join("AndroidManifest.xml"))
                .filter(|p| p.is_file())?;
            fs::read(&pmf)
                .ok()
                .map(|b| parse_manifest_bytes(&b))
                .unwrap_or_default()
        };

        let meta_inf = if target.join("META-INF").is_dir() {
            Some(target.join("META-INF"))
        } else {
            target
                .parent()
                .and_then(|p| p.parent())
                .map(|r| r.join("META-INF"))
                .filter(|d| d.is_dir())
        };
        if let Some(mi) = meta_inf {
            if let Ok(rd) = fs::read_dir(mi) {
                for ent in rd.flatten() {
                    let nm = ent.file_name().to_string_lossy().into_owned();
                    let up = nm.to_ascii_uppercase();
                    if up.ends_with(".RSA") || up.ends_with(".DSA") || up.ends_with(".EC") {
                        if let Ok(blob) = fs::read(ent.path()) {
                            inspect_cert_pkcs7(&nm, &blob, &mut info);
                            break;
                        }
                    }
                }
            }
        }
        if info.package_name.is_some() || info.cert_sha256.is_some() {
            return Some(info);
        }
        return None;
    }

    if is_zip_or_apk_file(target) {
        let mut za = ZipArchive::open(target).ok()?;
        let mut info = if let Ok(mf_bytes) = za.read_entry("AndroidManifest.xml", 16 * 1024 * 1024)
        {
            parse_manifest_bytes(&mf_bytes)
        } else {
            ApkManifestInfo::default()
        };
        let cert_entry = za
            .entries()
            .iter()
            .enumerate()
            .find(|(_, e)| {
                let up = e.name.to_ascii_uppercase();
                up.starts_with("META-INF/")
                    && (up.ends_with(".RSA") || up.ends_with(".DSA") || up.ends_with(".EC"))
            })
            .map(|(idx, e)| (idx, e.name.clone()));
        if let Some((cidx, cname)) = cert_entry {
            if let Ok(blob) = za.read_entry_by_index(cidx, 4 * 1024 * 1024) {
                inspect_cert_pkcs7(&cname, &blob, &mut info);
            }
        }
        if info.package_name.is_some() || info.cert_sha256.is_some() {
            return Some(info);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_utf16_str(buf: &mut Vec<u8>, s: &str) {
        let u16s: Vec<u16> = s.encode_utf16().collect();
        buf.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
        for w in u16s {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn test_binary_axml_manifest_parses_package_version_and_packer_shell() {
        let strs = [
            "manifest",
            "package",
            "com.tencent.tmgp.unitgame",
            "versionCode",
            "application",
            "name",
            "com.wrapper.proxyapplication.WrapperProxyApplication",
        ];
        let mut str_blob = Vec::new();
        let mut offsets = Vec::new();
        for s in &strs {
            offsets.push(str_blob.len() as u32);
            push_utf16_str(&mut str_blob, s);
        }
        while (str_blob.len() % 4) != 0 {
            str_blob.push(0);
        }

        // Build RES_STRING_POOL_TYPE (0x0001)
        let pool_hdr_sz = 28u16;
        let strings_start = (pool_hdr_sz as u32) + (strs.len() as u32) * 4;
        let pool_chunk_sz = strings_start + (str_blob.len() as u32);
        let mut pool_chunk = Vec::new();
        pool_chunk.extend_from_slice(&0x0001u16.to_le_bytes());
        pool_chunk.extend_from_slice(&pool_hdr_sz.to_le_bytes());
        pool_chunk.extend_from_slice(&pool_chunk_sz.to_le_bytes());
        pool_chunk.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16LE)
        pool_chunk.extend_from_slice(&strings_start.to_le_bytes());
        pool_chunk.extend_from_slice(&0u32.to_le_bytes());
        for off in offsets {
            pool_chunk.extend_from_slice(&off.to_le_bytes());
        }
        pool_chunk.extend_from_slice(&str_blob);

        // Helper to build RES_XML_START_ELEMENT_TYPE (0x0102)
        let make_elem = |name_idx: u32, attrs: &[(u32, u32, u8, u32)]| -> Vec<u8> {
            let mut c = Vec::new();
            let total_sz = 36 + (attrs.len() as u32) * 20;
            c.extend_from_slice(&0x0102u16.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&total_sz.to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes()); // line
            c.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
            c.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
            c.extend_from_slice(&name_idx.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes()); // attrStart (relative to +16 -> 36)
            c.extend_from_slice(&20u16.to_le_bytes()); // attrSize
            c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            for &(aname, raw_s, vtype, vdata) in attrs {
                c.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
                c.extend_from_slice(&aname.to_le_bytes());
                c.extend_from_slice(&raw_s.to_le_bytes());
                c.extend_from_slice(&8u16.to_le_bytes());
                c.push(0);
                c.push(vtype);
                c.extend_from_slice(&vdata.to_le_bytes());
            }
            c
        };

        let elem_mf = make_elem(0, &[(1, 2, 0x03, 2), (3, 0xFFFF_FFFF, 0x10, 202612)]);
        let elem_app = make_elem(4, &[(5, 6, 0x03, 6)]);

        let total_axml = 8 + pool_chunk.len() + elem_mf.len() + elem_app.len();
        let mut axml = Vec::with_capacity(total_axml);
        axml.extend_from_slice(&0x0008_0003u32.to_le_bytes());
        axml.extend_from_slice(&(total_axml as u32).to_le_bytes());
        axml.extend_from_slice(&pool_chunk);
        axml.extend_from_slice(&elem_mf);
        axml.extend_from_slice(&elem_app);

        let parsed = parse_manifest_bytes(&axml);
        assert_eq!(
            parsed.package_name.as_deref(),
            Some("com.tencent.tmgp.unitgame")
        );
        assert_eq!(parsed.version_code, Some(202612));
        assert_eq!(
            parsed.application_class.as_deref(),
            Some("com.wrapper.proxyapplication.WrapperProxyApplication")
        );
        assert_eq!(
            parsed.detected_packer_shell,
            Some("Tencent Legu / YuAnQuan DEX Shell")
        );
    }

    #[test]
    fn test_parse_plaintext_xml_manifest_and_qihoo_shell_detection() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.demo.game"
    android:versionCode="42"
    android:versionName="2.3.1">
    <application android:name="com.stub.StubApp" />
</manifest>"#;
        let info = parse_manifest_bytes(xml);
        assert_eq!(info.package_name.as_deref(), Some("com.demo.game"));
        assert_eq!(info.version_code, Some(42));
        assert_eq!(info.version_name.as_deref(), Some("2.3.1"));
        assert_eq!(info.application_class.as_deref(), Some("com.stub.StubApp"));
        assert!(info
            .detected_packer_shell
            .unwrap_or("")
            .contains("360 Jiagu"));
    }

    #[test]
    fn test_sha256_fips_vector_and_pkcs7_der_cert_extraction() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut pkcs7 = vec![0x30u8, 0x80, 0x06, 0x09];
        // Embedded inner X.509 DER sequence: 30 82 00 0C 30 82 00 08 ... (total 16 bytes)
        pkcs7.extend_from_slice(&[
            0x30, 0x82, 0x00, 0x0C, 0x30, 0x82, 0x00, 0x08, b'T', b'e', b'n', b'c', b'e', b'n',
            b't', b'!',
        ]);
        let mut info = ApkManifestInfo::default();
        inspect_cert_pkcs7("CERT.RSA", &pkcs7, &mut info);
        assert_eq!(info.cert_file_name.as_deref(), Some("CERT.RSA"));
        assert_eq!(info.cert_sha256.as_ref().map(|s| s.len()), Some(64));
        assert_eq!(
            info.cert_chars_hex.as_deref(),
            Some("3082000c3082000854656e63656e7421")
        );
        assert!(info
            .cert_subject_hints
            .iter()
            .any(|h| h.contains("Tencent")));
    }
}
