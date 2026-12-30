//! Pure-Rust zero-dependency Dalvik Executable (`classes*.dex`) native method auditor &
//! bidirectional JNI binding resolver (Java `ACC_NATIVE` declarations <-> `.so` static `Java_*`
//! exports & runtime `RegisterNatives` tables).

use std::collections::{BTreeMap, BTreeSet};

const ACC_NATIVE: u32 = 0x0100;

#[derive(Debug, Clone)]
pub struct DexNativeMethod {
    pub dex_name: String,
    pub class_descriptor: String,
    pub java_class: String,
    pub method_name: String,
    pub signature: String,
    pub jni_short_sym: String,
    pub jni_long_sym: String,
}

#[derive(Debug, Clone)]
pub struct NativeBindingTarget {
    pub so_name: String,
    pub va: u64,
    pub source: &'static str, // "STATIC_EXPORT" | "DYNAMIC_REGISTER_NATIVES"
}

#[derive(Debug, Clone)]
pub struct DexJniAuditReport {
    pub dex_files_scanned: usize,
    pub total_native_methods: usize,
    pub resolved_count: usize,
    pub unresolved_count: usize,
    pub referenced_libs: Vec<String>,
    pub bindings: Vec<(DexNativeMethod, Option<NativeBindingTarget>)>,
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

fn read_uleb128(b: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7F) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Standard JNI identifier mangling (`_` -> `_1`, `;` -> `_2`, `[` -> `_3`, `/` -> `_`).
pub fn jni_mangle_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '/' => out.push('_'),
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '$' => out.push_str("_00024"),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => out.push_str(&format!("_0{:04x}", c as u32)),
        }
    }
    out
}

pub fn build_jni_symbol_names(
    java_class_slash: &str,
    method_name: &str,
    sig: &str,
) -> (String, String) {
    let short = format!(
        "Java_{}_{}",
        jni_mangle_ident(java_class_slash),
        jni_mangle_ident(method_name)
    );
    let arg_part = sig
        .strip_prefix('(')
        .and_then(|r| r.split(')').next())
        .unwrap_or("");
    let long = if arg_part.is_empty() {
        format!("{}__", short)
    } else {
        format!("{}__{}", short, jni_mangle_ident(arg_part))
    };
    (short, long)
}

fn read_dex_mutf8_string(dex: &[u8], str_data_off: usize) -> Option<String> {
    if str_data_off >= dex.len() {
        return None;
    }
    let mut p = str_data_off;
    let _utf16_len = read_uleb128(dex, &mut p)?;
    let end = dex[p..]
        .iter()
        .position(|&c| c == 0)
        .map(|rel| p + rel)
        .unwrap_or(dex.len());
    Some(String::from_utf8_lossy(&dex[p..end]).into_owned())
}

/// Extract all `ACC_NATIVE` method declarations and referenced native library names from a single DEX image.
pub fn scan_dex_native_methods(
    dex_name: &str,
    dex: &[u8],
) -> Result<(Vec<DexNativeMethod>, BTreeSet<String>), String> {
    if dex.len() < 112 || !dex.starts_with(b"dex\n") {
        return Err(format!("'{}' is not a valid DEX image", dex_name));
    }

    let str_sz = le_u32(dex, 56) as usize;
    let str_off = le_u32(dex, 60) as usize;
    let typ_sz = le_u32(dex, 64) as usize;
    let typ_off = le_u32(dex, 68) as usize;
    let pro_sz = le_u32(dex, 72) as usize;
    let pro_off = le_u32(dex, 76) as usize;
    let mth_sz = le_u32(dex, 88) as usize;
    let mth_off = le_u32(dex, 92) as usize;
    let cls_sz = le_u32(dex, 96) as usize;
    let cls_off = le_u32(dex, 100) as usize;

    let get_str = |idx: usize| -> String {
        if idx >= str_sz {
            return String::new();
        }
        let Some(pos) = idx.checked_mul(4).and_then(|s| str_off.checked_add(s)) else {
            return String::new();
        };
        if pos.saturating_add(4) > dex.len() {
            return String::new();
        }
        let data_off = le_u32(dex, pos) as usize;
        read_dex_mutf8_string(dex, data_off).unwrap_or_default()
    };

    let get_type = |tidx: usize| -> String {
        if tidx >= typ_sz {
            return String::new();
        }
        let Some(pos) = tidx.checked_mul(4).and_then(|s| typ_off.checked_add(s)) else {
            return String::new();
        };
        if pos.saturating_add(4) > dex.len() {
            return String::new();
        }
        let sidx = le_u32(dex, pos) as usize;
        get_str(sidx)
    };

    let get_proto_sig = |pidx: usize| -> String {
        if pidx >= pro_sz {
            return "()V".to_string();
        }
        let Some(pos) = pidx.checked_mul(12).and_then(|s| pro_off.checked_add(s)) else {
            return "()V".to_string();
        };
        if pos.saturating_add(12) > dex.len() {
            return "()V".to_string();
        }
        let ret_type_idx = le_u32(dex, pos + 4) as usize;
        let params_off = le_u32(dex, pos + 8) as usize;
        let mut sig = String::from("(");
        if params_off > 0 && params_off.saturating_add(4) <= dex.len() {
            let cnt = (le_u32(dex, params_off) as usize).min((dex.len() - params_off - 4) / 2);
            for i in 0..cnt {
                let off = params_off + 4 + i * 2;
                let tidx = u16::from_le_bytes([dex[off], dex[off + 1]]) as usize;
                sig.push_str(&get_type(tidx));
            }
        }
        sig.push(')');
        sig.push_str(&get_type(ret_type_idx));
        sig
    };

    // Scan string pool for explicit `lib*.so` references or known security SDK names
    let mut referenced_libs = BTreeSet::new();
    let max_str = str_sz.min(dex.len().saturating_sub(str_off) / 4);
    for si in 0..max_str {
        let s = get_str(si);
        if s.len() >= 4 && s.len() <= 64 {
            if s.starts_with("lib") && s.ends_with(".so") && !s.contains('/') && !s.contains(' ') {
                referenced_libs.insert(s);
            } else if matches!(
                s.as_str(),
                "tersafe"
                    | "tersafe2"
                    | "tprt"
                    | "secsdk"
                    | "qimei"
                    | "tdmqimei"
                    | "themis"
                    | "turinggame"
                    | "CrashSight"
                    | "tgpa"
            ) {
                referenced_libs.insert(format!("lib{}.so", s));
            }
        }
    }

    let max_cls = cls_sz.min(dex.len().saturating_sub(cls_off) / 32);
    let mut natives = Vec::new();

    for ci in 0..max_cls {
        let cpos = cls_off + ci * 32;
        if cpos.saturating_add(32) > dex.len() {
            break;
        }
        let class_idx = le_u32(dex, cpos) as usize;
        let class_data_off = le_u32(dex, cpos + 24) as usize;
        if class_data_off == 0 || class_data_off >= dex.len() {
            continue;
        }
        let cls_desc = get_type(class_idx);
        let java_cls = cls_desc
            .strip_prefix('L')
            .and_then(|x| x.strip_suffix(';'))
            .unwrap_or(&cls_desc)
            .to_string();

        let mut p = class_data_off;
        let Some(static_fields) = read_uleb128(dex, &mut p) else {
            continue;
        };
        let Some(instance_fields) = read_uleb128(dex, &mut p) else {
            continue;
        };
        let Some(direct_methods) = read_uleb128(dex, &mut p) else {
            continue;
        };
        let Some(virtual_methods) = read_uleb128(dex, &mut p) else {
            continue;
        };

        let mut skip_ok = true;
        for _ in 0..(static_fields.saturating_add(instance_fields)) {
            if read_uleb128(dex, &mut p).is_none() || read_uleb128(dex, &mut p).is_none() {
                skip_ok = false;
                break;
            }
        }
        if !skip_ok {
            continue;
        }

        for list_cnt in [direct_methods, virtual_methods] {
            let mut method_idx = 0usize;
            for _ in 0..list_cnt {
                let (Some(diff), Some(acc), Some(_code_off)) = (
                    read_uleb128(dex, &mut p),
                    read_uleb128(dex, &mut p),
                    read_uleb128(dex, &mut p),
                ) else {
                    break;
                };
                method_idx = method_idx.saturating_add(diff as usize);
                if (acc & ACC_NATIVE) != 0 && method_idx < mth_sz {
                    if let Some(mpos) = method_idx
                        .checked_mul(8)
                        .and_then(|x| mth_off.checked_add(x))
                    {
                        if mpos.saturating_add(8) <= dex.len() {
                            let proto_idx =
                                u16::from_le_bytes([dex[mpos + 2], dex[mpos + 3]]) as usize;
                            let name_idx = le_u32(dex, mpos + 4) as usize;
                            let mname = get_str(name_idx);
                            let sig = get_proto_sig(proto_idx);
                            let (short_sym, long_sym) =
                                build_jni_symbol_names(&java_cls, &mname, &sig);
                            natives.push(DexNativeMethod {
                                dex_name: dex_name.to_string(),
                                class_descriptor: cls_desc.clone(),
                                java_class: java_cls.clone(),
                                method_name: mname,
                                signature: sig,
                                jni_short_sym: short_sym,
                                jni_long_sym: long_sym,
                            });
                        }
                    }
                }
            }
        }
    }

    Ok((natives, referenced_libs))
}

/// Align DEX `ACC_NATIVE` methods against static `Java_*` exports and runtime `RegisterNatives` tables.
pub fn correlate_dex_with_native_exports(
    dex_blobs: &[(&str, &[u8])],
    static_exports: &[(String, String, u64)], // (so_name, export_sym, va)
    dynamic_regs: &[(String, String, String, String, u64)], // (so_name, class_slash, method, sig, va)
) -> DexJniAuditReport {
    let mut all_methods = Vec::new();
    let mut libs = BTreeSet::new();
    let mut scanned = 0usize;

    for &(dname, bytes) in dex_blobs {
        if let Ok((ms, ls)) = scan_dex_native_methods(dname, bytes) {
            scanned += 1;
            all_methods.extend(ms);
            libs.extend(ls);
        }
    }

    let mut export_map: BTreeMap<&str, (&str, u64)> = BTreeMap::new();
    for (so, sym, va) in static_exports {
        export_map.entry(sym.as_str()).or_insert((so.as_str(), *va));
    }

    let mut dyn_map: BTreeMap<(String, String, String), (&str, u64)> = BTreeMap::new();
    let mut dyn_short_map: BTreeMap<(String, String), (&str, u64)> = BTreeMap::new();
    for (so, cls, mnm, sig, va) in dynamic_regs {
        let norm_cls = cls
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('.', "/");
        dyn_map
            .entry((norm_cls.clone(), mnm.clone(), sig.clone()))
            .or_insert((so.as_str(), *va));
        dyn_short_map
            .entry((norm_cls, mnm.clone()))
            .or_insert((so.as_str(), *va));
    }

    let mut resolved_count = 0usize;
    let mut bindings = Vec::with_capacity(all_methods.len());

    for m in all_methods {
        let found = if let Some(&(so, va)) = dyn_map
            .get(&(
                m.java_class.clone(),
                m.method_name.clone(),
                m.signature.clone(),
            ))
            .or_else(|| dyn_short_map.get(&(m.java_class.clone(), m.method_name.clone())))
        {
            Some(NativeBindingTarget {
                so_name: so.to_string(),
                va,
                source: "DYNAMIC_REGISTER_NATIVES",
            })
        } else if let Some(&(so, va)) = export_map
            .get(m.jni_long_sym.as_str())
            .or_else(|| export_map.get(m.jni_short_sym.as_str()))
        {
            Some(NativeBindingTarget {
                so_name: so.to_string(),
                va,
                source: "STATIC_EXPORT",
            })
        } else {
            None
        };
        if found.is_some() {
            resolved_count += 1;
        }
        bindings.push((m, found));
    }

    let total = bindings.len();
    DexJniAuditReport {
        dex_files_scanned: scanned,
        total_native_methods: total,
        resolved_count,
        unresolved_count: total.saturating_sub(resolved_count),
        referenced_libs: libs.into_iter().collect(),
        bindings,
    }
}

pub fn render_dex_jni_markdown(rep: &DexJniAuditReport) -> String {
    let mut md = format!(
        "# DEX `native` 方法声明与 Native SO 双向绑定审计报告\n\n- 扫描 DEX 文件数：**{}**\n- Java `native` 方法总数：**{}**（已定位 Native 实现：**{}**，延迟/壳态未绑定：**{}**）\n",
        rep.dex_files_scanned,
        rep.total_native_methods,
        rep.resolved_count,
        rep.unresolved_count
    );
    if !rep.referenced_libs.is_empty() {
        md.push_str(&format!(
            "- DEX 字符串引用的 Native 库：`{}`\n",
            rep.referenced_libs.join("`, `")
        ));
    }
    md.push_str("\n| # | DEX | Java 类 | Native 方法 | 签名 | 绑定状态 | 目标 SO | 函数 VA |\n|---:|---|---|---|---|---|---|---|\n");
    for (i, (m, tgt)) in rep.bindings.iter().take(600).enumerate() {
        if let Some(t) = tgt {
            md.push_str(&format!(
                "| {} | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `0x{:08x}` |\n",
                i + 1,
                m.dex_name,
                m.java_class,
                m.method_name,
                m.signature,
                t.source,
                t.so_name,
                t.va
            ));
        } else {
            md.push_str(&format!(
                "| {} | `{}` | `{}` | `{}` | `{}` | `UNRESOLVED` | — | — |\n",
                i + 1,
                m.dex_name,
                m.java_class,
                m.method_name,
                m.signature
            ));
        }
    }
    md
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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

pub fn render_dex_jni_json(rep: &DexJniAuditReport) -> String {
    let mut j = String::from("{\n");
    j.push_str(&format!(
        "  \"dex_files_scanned\": {},\n",
        rep.dex_files_scanned
    ));
    j.push_str(&format!(
        "  \"total_native_methods\": {},\n",
        rep.total_native_methods
    ));
    j.push_str(&format!("  \"resolved_count\": {},\n", rep.resolved_count));
    j.push_str(&format!(
        "  \"unresolved_count\": {},\n",
        rep.unresolved_count
    ));
    let libs = rep
        .referenced_libs
        .iter()
        .map(|s| format!("\"{}\"", json_esc(s)))
        .collect::<Vec<_>>()
        .join(", ");
    j.push_str(&format!("  \"referenced_libs\": [{}],\n", libs));
    j.push_str("  \"bindings\": [\n");
    for (i, (m, tgt)) in rep.bindings.iter().enumerate() {
        let comma = if i + 1 < rep.bindings.len() { "," } else { "" };
        if let Some(t) = tgt {
            j.push_str(&format!(
                "    {{\"dex\": \"{}\", \"class\": \"{}\", \"descriptor\": \"{}\", \"method\": \"{}\", \"sig\": \"{}\", \"status\": \"{}\", \"so\": \"{}\", \"va\": \"0x{:08x}\"}}{}\n",
                json_esc(&m.dex_name),
                json_esc(&m.java_class),
                json_esc(&m.class_descriptor),
                json_esc(&m.method_name),
                json_esc(&m.signature),
                t.source,
                json_esc(&t.so_name),
                t.va,
                comma
            ));
        } else {
            j.push_str(&format!(
                "    {{\"dex\": \"{}\", \"class\": \"{}\", \"descriptor\": \"{}\", \"method\": \"{}\", \"sig\": \"{}\", \"status\": \"UNRESOLVED\", \"so\": null, \"va\": null}}{}\n",
                json_esc(&m.dex_name),
                json_esc(&m.java_class),
                json_esc(&m.class_descriptor),
                json_esc(&m.method_name),
                json_esc(&m.signature),
                comma
            ));
        }
    }
    j.push_str("  ]\n}\n");
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimal_dex_native_method_extraction_and_jni_correlation() {
        // Construct a minimal valid 256-byte DEX containing 1 class `Lcom/tersafe/Bridge;`
        // with 1 ACC_NATIVE direct method `init()I` and string `"libtersafe.so"`
        let mut dex = vec![0u8; 288];
        dex[0..8].copy_from_slice(b"dex\n035\0");

        // String data items @ 200..260: [0]="I", [1]="Lcom/tersafe/Bridge;", [2]="init", [3]="libtersafe.so"
        let s0 = 200usize;
        dex[s0..s0 + 3].copy_from_slice(&[1, b'I', 0]);
        let s1 = 204usize;
        let cls_b = b"Lcom/tersafe/Bridge;";
        dex[s1] = cls_b.len() as u8;
        dex[s1 + 1..s1 + 1 + cls_b.len()].copy_from_slice(cls_b);
        let s2 = 228usize;
        dex[s2..s2 + 6].copy_from_slice(&[4, b'i', b'n', b'i', b't', 0]);
        let s3 = 236usize;
        let lib_b = b"libtersafe.so";
        dex[s3] = lib_b.len() as u8;
        dex[s3 + 1..s3 + 1 + lib_b.len()].copy_from_slice(lib_b);

        // string_ids @ 112 (4 entries * 4 = 16)
        dex[56..60].copy_from_slice(&4u32.to_le_bytes());
        dex[60..64].copy_from_slice(&112u32.to_le_bytes());
        for (i, off) in [s0, s1, s2, s3].into_iter().enumerate() {
            dex[112 + i * 4..116 + i * 4].copy_from_slice(&(off as u32).to_le_bytes());
        }
        // type_ids @ 128 (2 entries: type[0]="I"->str0, type[1]="Lcom/tersafe/Bridge;"->str1)
        dex[64..68].copy_from_slice(&2u32.to_le_bytes());
        dex[68..72].copy_from_slice(&128u32.to_le_bytes());
        dex[128..132].copy_from_slice(&0u32.to_le_bytes());
        dex[132..136].copy_from_slice(&1u32.to_le_bytes());

        // proto_ids @ 136 (1 entry * 12: shorty=0, return_type=type0("I"), params_off=0)
        dex[72..76].copy_from_slice(&1u32.to_le_bytes());
        dex[76..80].copy_from_slice(&136u32.to_le_bytes());

        // method_ids @ 148 (1 entry * 8: class_idx=1u16, proto_idx=0u16, name_idx=2u32("init"))
        dex[88..92].copy_from_slice(&1u32.to_le_bytes());
        dex[92..96].copy_from_slice(&148u32.to_le_bytes());
        dex[148..150].copy_from_slice(&1u16.to_le_bytes());
        dex[150..152].copy_from_slice(&0u16.to_le_bytes());
        dex[152..156].copy_from_slice(&2u32.to_le_bytes());

        // class_data_item @ 260: static=0, inst=0, direct=1, virt=0; method_diff=0, acc=0x0101 (PUBLIC|NATIVE->ULEB 0x81,0x02), code_off=0
        let cdata = 260usize;
        dex[cdata..cdata + 8].copy_from_slice(&[0, 0, 1, 0, 0, 0x81, 0x02, 0]);

        // class_defs @ 156 (1 entry * 32: class_idx=1, class_data_off=260 @ +24)
        dex[96..100].copy_from_slice(&1u32.to_le_bytes());
        dex[100..104].copy_from_slice(&156u32.to_le_bytes());
        dex[156..160].copy_from_slice(&1u32.to_le_bytes());
        dex[180..184].copy_from_slice(&(cdata as u32).to_le_bytes());

        let rep = correlate_dex_with_native_exports(
            &[("classes.dex", &dex)],
            &[(
                "libtersafe.so".into(),
                "Java_com_tersafe_Bridge_init".into(),
                0x0012_3450,
            )],
            &[],
        );
        assert_eq!(rep.total_native_methods, 1);
        assert_eq!(rep.resolved_count, 1);
        assert!(rep.referenced_libs.contains(&"libtersafe.so".to_string()));
        let (m, tgt) = &rep.bindings[0];
        assert_eq!(m.java_class, "com/tersafe/Bridge");
        assert_eq!(m.method_name, "init");
        assert_eq!(m.signature, "()I");
        assert_eq!(tgt.as_ref().unwrap().va, 0x0012_3450);
    }

    #[test]
    fn test_jni_mangle_escapes_overloaded_arrays_and_inner_classes() {
        let (short, long) = build_jni_symbol_names(
            "com/tencent/tp_core/Sec$Inner",
            "check_env",
            "([BLjava/lang/String;I)Z",
        );
        assert_eq!(short, "Java_com_tencent_tp_1core_Sec_00024Inner_check_1env");
        assert_eq!(
            long,
            "Java_com_tencent_tp_1core_Sec_00024Inner_check_1env___3BLjava_lang_String_2I"
        );
    }
}
