//! Pure-Rust TapTap/XD `Themis` (`libthemis-v8.so`) & `Themis Shell Packer` (`libsharewind.so`)
//! string pool decryptor, inline arithmetic-XOR loop solver, and embedded DEX extractor.

use crate::arm64::decode_adr_adrp;
use crate::elf::{r_u32, Elf64};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct ThemisDecryptedString {
    pub va: u64,
    pub kind: &'static str,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct EmbeddedDexInfo {
    pub va: u64,
    pub file_offset: usize,
    pub size: usize,
    pub strings: Vec<String>,
}

fn is_clean_themis_char(b: u8) -> bool {
    matches!(
        b,
        b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'/'
            | b'_'
            | b'-'
            | b'.'
            | b':'
            | b'%'
            | b' '
            | b'$'
            | b';'
            | b'('
            | b')'
            | b'['
    )
}

fn looks_meaningful_reversed_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    let sl = s.to_ascii_lowercase();
    // High-signal prefixes/substrings in Android / JNI / Linux / KeyAttestation / Anti-Cheat
    let strong = [
        "/proc/",
        "/sys/",
        "/dev/",
        "/data/",
        "/system/",
        "/storage/",
        "/linker",
        "../../",
        "java/",
        "javax/",
        "android/",
        "com/",
        "dalvik",
        "ro.",
        "persist.",
        "init.",
        "sys.",
        "frida",
        "xposed",
        "substrate",
        "magisk",
        "zygote",
        "zygisk",
        "riru",
        "linjector",
        "gum-js",
        "android_server",
        "5d8a",
        "libjdwp",
        "themis",
        "alooper",
        "asensor",
        "_zn",
        "1.3.6.1.4.1.",
        "secp256",
        "sha-",
        "x.509",
        "keystore",
        "attest",
        "strongbox",
        "certificate",
        "get",
        "set",
        "isdebug",
        "isvirtual",
        "isexternal",
        ".so",
        ".jar",
        ".dex",
        ".apk",
        ":magisk:",
        ":zygote:",
        "libc_malloc",
        "vndk-sp",
        "rtld_db",
        "/uid_",
        "/pid_",
    ];
    if strong.iter().any(|k| sl.contains(k)) {
        return true;
    }
    // Check camelCase or path/identifier ratio without gibberish punctuation clusters
    let alpha = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let punct = bytes
        .iter()
        .filter(|b| !b.is_ascii_alphanumeric() && **b != b'_')
        .count();
    if bytes.len() >= 6 && alpha * 10 >= bytes.len() * 8 && punct <= 2 {
        // Require at least one vowel in alphabetic runs to avoid random ASCII coincidences
        let vowels = sl
            .bytes()
            .filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
            .count();
        if vowels * 5 >= alpha && !sl.contains(";;") && !sl.contains("((") && !sl.contains("[[") {
            return true;
        }
    }
    false
}

/// Detect whether `elf` contains the `Themis` `sub_10FFB8` reversed-XOR-sub1 cipher
/// (`((src[i] ^ (i & 0xF) ^ 0x15) - 1) & 0xFF` followed by string reversal).
pub fn decrypt_themis_strings(elf: &Elf64) -> BTreeMap<u64, ThemisDecryptedString> {
    let mut out: BTreeMap<u64, ThemisDecryptedString> = BTreeMap::new();

    // 1. Scan `.rodata` and `.data` (or non-exec PT_LOAD segments) for NUL-terminated Themis cipher entries
    let mut scan_ranges: Vec<(u64, usize, usize)> = Vec::new();
    for sec in &elf.sections {
        if (sec.name == ".rodata" || sec.name == ".data") && sec.sh_type != 8 && sec.sh_size > 0 {
            let off = sec.sh_offset as usize;
            let sz = (sec.sh_size as usize).min(elf.data.len().saturating_sub(off));
            if sz > 0 {
                scan_ranges.push((sec.sh_addr, off, sz));
            }
        }
    }
    if scan_ranges.is_empty() {
        for seg in elf.program_loads() {
            if (seg.p_flags & 1) == 0 && seg.p_filesz > 0 {
                let off = seg.p_offset as usize;
                let sz = (seg.p_filesz as usize).min(elf.data.len().saturating_sub(off));
                if sz > 0 {
                    scan_ranges.push((seg.p_vaddr, off, sz));
                }
            }
        }
    }

    let mut reversed_pool_hits: Vec<(u64, String)> = Vec::new();
    let mut strong_anchor_hits = 0usize;

    for (base_va, base_off, sz) in &scan_ranges {
        let slice = &elf.data[*base_off..*base_off + *sz];
        let mut pos = 0usize;
        while pos < slice.len() {
            let rem = &slice[pos..];
            let max_look = rem.len().min(128);
            if let Some(rel_nul) = rem[..max_look].iter().position(|&b| b == 0) {
                if (4..=112).contains(&rel_nul) {
                    let raw = &rem[..rel_nul];
                    let mut dec = Vec::with_capacity(rel_nul);
                    let mut clean = true;
                    for (i, &b) in raw.iter().enumerate() {
                        let c = (b ^ ((i as u8) & 0xF) ^ 0x15).wrapping_sub(1);
                        if !is_clean_themis_char(c) {
                            clean = false;
                            break;
                        }
                        dec.push(c);
                    }
                    if clean {
                        dec.reverse();
                        if let Ok(s) = String::from_utf8(dec) {
                            if looks_meaningful_reversed_str(&s) {
                                if s.starts_with("/proc/")
                                    || s.starts_with("java/security/")
                                    || s.starts_with("ro.debuggable")
                                    || s.contains("gum-js-loop")
                                    || s == "AndroidKeyStore"
                                {
                                    strong_anchor_hits += 1;
                                }
                                reversed_pool_hits.push((*base_va + pos as u64, s));
                            }
                        }
                    }
                }
                pos += rel_nul + 1;
            } else {
                pos += 1;
            }
        }
    }

    // Only commit the global reversed-cipher pool if at least 2 strong anchor strings matched
    // (prevents accidental coincidences on unrelated binaries).
    if strong_anchor_hits >= 2 {
        for (va, text) in reversed_pool_hits {
            out.insert(
                va,
                ThemisDecryptedString {
                    va,
                    kind: "themis_rev_xor15",
                    text,
                },
            );
        }
    }

    // 2. Scan executable code for Themis / Sharewind Packer inline stack decryption loops:
    //    `out[i] = ((blob[i] + step * i) ^ xor_k)` or `~(blob[i] - k * i)`
    //    Look for ADRP+ADD referencing `.rodata`/exe data near small constant loop bounds (4..=64)
    //    and test common Themis/Sharewind step multipliers (`+50 ^ len` used by Themis Shell Packer!).
    for (t_va, t_off, t_sz) in elf.exec_ranges() {
        let mut pages = [None::<u64>; 32];
        let mut p = 0usize;
        while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
            let w = r_u32(&elf.data, t_off + p);
            let pc = t_va + p as u64;
            if let Some((rd, is_page, val)) = decode_adr_adrp(pc, w) {
                pages[rd] = if is_page { Some(val) } else { None };
                if !is_page {
                    try_probe_packer_inline_str(elf, val, &mut out);
                }
            } else if (w & 0xFF80_0000) == 0x9100_0000 {
                let rn = ((w >> 5) & 0x1F) as usize;
                let rd = (w & 0x1F) as usize;
                if let Some(pg) = pages[rn] {
                    let sh = if ((w >> 22) & 1) != 0 { 12 } else { 0 };
                    let target_va = pg.wrapping_add((((w >> 10) & 0xFFF) as u64) << sh);
                    try_probe_packer_inline_str(elf, target_va, &mut out);
                    if rd == rn {
                        pages[rn] = None;
                    }
                }
            }
            p += 4;
        }
    }

    out
}

fn try_probe_packer_inline_str(
    elf: &Elf64,
    va: u64,
    out: &mut BTreeMap<u64, ThemisDecryptedString>,
) {
    if out.contains_key(&va) {
        return;
    }
    let Some(off) = elf.va_to_offset(va) else {
        return;
    };
    if off + 4 > elf.data.len() {
        return;
    }
    // Check Themis Shell Packer inline formula: `((blob[i] + 50 * i) & 0xFF) ^ len` for len in 4..=48
    let max_ln = 48.min(elf.data.len() - off);
    for ln in 5..=max_ln {
        let mut buf = Vec::with_capacity(ln);
        let mut ok = true;
        for i in 0..ln {
            let c = (elf.data[off + i].wrapping_add((50 * i) as u8)) ^ (ln as u8);
            if !(0x20..0x7F).contains(&c) {
                ok = false;
                break;
            }
            buf.push(c);
        }
        if ok {
            if let Ok(s) = String::from_utf8(buf) {
                let alpha = s.bytes().filter(|b| b.is_ascii_alphabetic()).count();
                if s == "THEMIS"
                    || s.starts_with("System Error")
                    || (ln >= 8 && alpha * 10 >= ln * 7 && s.contains(' '))
                {
                    out.insert(
                        va,
                        ThemisDecryptedString {
                            va,
                            kind: "themis_packer_add50_xorlen",
                            text: s,
                        },
                    );
                    return;
                }
            }
        }
    }
}

/// Scan non-executable segments/sections for embedded Android DEX payloads (`dex\n035\0` .. `dex\n039\0`).
pub fn find_embedded_dex_payloads(elf: &Elf64) -> Vec<EmbeddedDexInfo> {
    let mut out = Vec::new();
    let d = &elf.data;
    let mut pos = 0usize;
    while pos + 0x70 <= d.len() {
        if &d[pos..pos + 4] == b"dex\n"
            && d[pos + 7] == 0
            && d[pos + 4..pos + 7].iter().all(|b| b.is_ascii_digit())
        {
            let file_sz = r_u32(d, pos + 32) as usize;
            let hdr_sz = r_u32(d, pos + 36) as usize;
            let endian = r_u32(d, pos + 40);
            if hdr_sz == 0x70
                && endian == 0x1234_5678
                && file_sz >= 0x70
                && pos + file_sz <= d.len()
            {
                let dex = &d[pos..pos + file_sz];
                let str_cnt = r_u32(dex, 56) as usize;
                let str_off = r_u32(dex, 60) as usize;
                let mut strings = Vec::new();
                if str_off + str_cnt * 4 <= dex.len() && str_cnt <= 4096 {
                    for i in 0..str_cnt {
                        let s_data_off = r_u32(dex, str_off + i * 4) as usize;
                        if s_data_off < dex.len() {
                            // Skip ULEB128 utf16_size
                            let mut p = s_data_off;
                            while p < dex.len() && (dex[p] & 0x80) != 0 {
                                p += 1;
                            }
                            p += 1;
                            if p < dex.len() {
                                let end = dex[p..]
                                    .iter()
                                    .position(|&b| b == 0)
                                    .map(|k| p + k)
                                    .unwrap_or(dex.len());
                                let s = String::from_utf8_lossy(&dex[p..end]).into_owned();
                                if s.len() >= 3 {
                                    strings.push(s);
                                }
                            }
                        }
                    }
                }
                let va = elf.offset_to_va(pos).unwrap_or(pos as u64);
                out.push(EmbeddedDexInfo {
                    va,
                    file_offset: pos,
                    size: file_sz,
                    strings,
                });
                pos += file_sz;
                continue;
            }
        }
        pos += 4;
    }
    out
}

pub fn format_themis_report(
    elf_name: &str,
    strs: &BTreeMap<u64, ThemisDecryptedString>,
    dexes: &[EmbeddedDexInfo],
) -> String {
    let mut md = format!(
        "# `{}` Themis 加密字符串池与内嵌载荷还原报告\n\n- 解密字符串总数：**{}**\n- 发现内嵌 DEX 载荷：**{}**\n\n",
        elf_name,
        strs.len(),
        dexes.len()
    );
    if !dexes.is_empty() {
        md.push_str("## 一、内嵌 DEX 载荷明细\n\n");
        for (i, dx) in dexes.iter().enumerate() {
            md.push_str(&format!(
                "### DEX #{}: VA `0x{:08x}` (File Offset `0x{:x}`, Size `{}` B, 字符串 `{}` 条)\n\n",
                i + 1,
                dx.va,
                dx.file_offset,
                dx.size,
                dx.strings.len()
            ));
            for s in &dx.strings {
                md.push_str(&format!("- `{}`\n", s));
            }
            md.push('\n');
        }
    }
    md.push_str(
        "## 二、静态解密字符串清单\n\n| # | VA | 算法类型 | 解密明文 |\n|---:|---|---|---|\n",
    );
    for (i, item) in strs.values().enumerate() {
        let esc = item.text.replace('|', "\\|").replace('`', "'");
        md.push_str(&format!(
            "| {} | `0x{:08x}` | `{}` | `{}` |\n",
            i + 1,
            item.va,
            item.kind,
            esc
        ));
    }
    md
}

pub fn run_themis_strings(
    elf: &Elf64,
    elf_name: &str,
    out_file: Option<&str>,
) -> Result<(), String> {
    let strs = decrypt_themis_strings(elf);
    let dexes = find_embedded_dex_payloads(elf);
    let rep = format_themis_report(elf_name, &strs, &dexes);
    let summary = format!(
        "Themis strings: decrypted={}, embedded_dex={} -> {}",
        strs.len(),
        dexes.len(),
        out_file.unwrap_or("stdout")
    );
    crate::cli::write_out_checked(out_file, &rep, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Section;

    fn encode_themis_rev_xor15(plain: &str) -> Vec<u8> {
        let mut rev: Vec<u8> = plain.as_bytes().to_vec();
        rev.reverse();
        let mut out = Vec::with_capacity(rev.len() + 1);
        for (i, &c) in rev.iter().enumerate() {
            out.push(c.wrapping_add(1) ^ ((i as u8) & 0xF) ^ 0x15);
        }
        out.push(0);
        out
    }

    #[test]
    fn test_decrypt_themis_strings_reversed_pool_with_anchors() {
        let mut ro = Vec::new();
        ro.extend_from_slice(&encode_themis_rev_xor15("/proc/self/maps"));
        let off2 = ro.len() as u64;
        ro.extend_from_slice(&encode_themis_rev_xor15("AndroidKeyStore"));
        let off3 = ro.len() as u64;
        ro.extend_from_slice(&encode_themis_rev_xor15("frida_gum_js"));
        let ro_sz = ro.len() as u64;

        let elf = Elf64::synthetic_for_test(
            ro,
            vec![Section {
                name: ".rodata".into(),
                sh_type: 1,
                sh_addr: 0x10000,
                sh_offset: 0,
                sh_size: ro_sz,
                sh_link: 0,
                sh_entsize: 0,
            }],
            Vec::new(),
            Vec::new(),
        );
        let got = decrypt_themis_strings(&elf);
        assert_eq!(got.len(), 3);
        assert_eq!(got[&0x10000].text, "/proc/self/maps");
        assert_eq!(got[&(0x10000 + off2)].text, "AndroidKeyStore");
        assert_eq!(got[&(0x10000 + off3)].text, "frida_gum_js");
    }

    #[test]
    fn test_themis_packer_inline_add50_xorlen_probe() {
        let plain = b"System Error: hook";
        let ln = plain.len();
        let mut buf = vec![0u8; 64];
        // .text @ 0..16 (VA 0x1000): ADR X0, +0x10 (0x10000080 -> VA 0x1010); RET
        buf[0..4].copy_from_slice(&0x1000_0080u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // inline encrypted blob @ file 0x10 (VA 0x1010)
        for (i, &c) in plain.iter().enumerate() {
            buf[0x10 + i] = (c ^ (ln as u8)).wrapping_sub((50 * i) as u8);
        }
        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 16,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".rodata".into(),
                    sh_type: 1,
                    sh_addr: 0x1010,
                    sh_offset: 0x10,
                    sh_size: 48,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        let got = decrypt_themis_strings(&elf);
        assert_eq!(got[&0x1010].text, "System Error: hook");
        assert_eq!(got[&0x1010].kind, "themis_packer_add50_xorlen");
    }

    #[test]
    fn test_find_embedded_dex_payloads_parses_strings() {
        let mut dex = vec![0u8; 0x90];
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[32..36].copy_from_slice(&0x90u32.to_le_bytes()); // file_size
        dex[36..40].copy_from_slice(&0x70u32.to_le_bytes()); // header_size
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag
        dex[56..60].copy_from_slice(&1u32.to_le_bytes()); // string_ids_size = 1
        dex[60..64].copy_from_slice(&0x70u32.to_le_bytes()); // string_ids_off = 0x70
        dex[0x70..0x74].copy_from_slice(&0x74u32.to_le_bytes()); // string_data_off = 0x74
        dex[0x74] = 15;
        dex[0x75..0x75 + 15].copy_from_slice(b"Lcom/xd/Themis;");

        let elf = Elf64::synthetic_for_test(dex, Vec::new(), Vec::new(), Vec::new());
        let found = find_embedded_dex_payloads(&elf);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].size, 0x90);
        assert_eq!(found[0].strings, vec!["Lcom/xd/Themis;".to_string()]);
    }
}
