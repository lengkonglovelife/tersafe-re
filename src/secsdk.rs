use crate::devirt::{find_plt_targets, profile_func};
use crate::elf::{bind_str, r_i32, r_u32, Elf64, FdeFunc};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct SecSdkXorStr {
    pub va: u64,
    pub section: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct VmpOpcodeEntry {
    pub opcode: u8,
    pub handler_va: u64,
    pub category: &'static str,
    pub dalvik_guess: &'static str,
    pub calls: Vec<String>,
}

/// Scan `.data` / `.rodata` for high-bit-masked strings encrypted with cyclic XOR `[1..=8] & 0x7F` (sub_AF74 / sub_F3B0 / sub_FC8C / sub_3713C)
pub fn scan_xor18_strings(elf: &Elf64) -> Vec<SecSdkXorStr> {
    let key: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut out = Vec::new();
    for sec_name in [".data", ".rodata"] {
        let Some(sec) = elf.section(sec_name) else {
            continue;
        };
        let off = sec.sh_offset as usize;
        let sz = sec.sh_size as usize;
        if off + sz > elf.data.len() {
            continue;
        }
        let slice = &elf.data[off..off + sz];
        let mut i = 0usize;
        while i < slice.len() {
            if (slice[i] & 0x80) != 0 {
                let mut k = i;
                let mut buf = Vec::new();
                let mut ok = true;
                while k < slice.len() && slice[k] != 0 {
                    let dec = (slice[k] ^ key[(k - i) & 7]) & 0x7F;
                    if (0x20..0x7F).contains(&dec) || dec == b'\n' || dec == b'\t' {
                        buf.push(dec);
                        k += 1;
                    } else {
                        ok = false;
                        break;
                    }
                    if buf.len() > 256 {
                        ok = false;
                        break;
                    }
                }
                if ok && buf.len() >= 4 && k < slice.len() && slice[k] == 0 {
                    if let Ok(s) = String::from_utf8(buf) {
                        out.push(SecSdkXorStr {
                            va: sec.sh_addr + i as u64,
                            section: sec_name.to_string(),
                            text: s,
                        });
                    }
                    i = k + 1;
                    continue;
                }
            }
            i += 1;
        }
    }
    out
}

/// Auto-locate the 256-entry i32 relative jump table in `.rodata` whose resolved targets stay inside one function (InterpretInternal)
pub fn find_256_switch_jtable(elf: &Elf64) -> Option<(u64, u64)> {
    let ro = elf.section(".rodata")?;
    let ro_off = ro.sh_offset as usize;
    let ro_sz = ro.sh_size as usize;
    let text = elf.section(".text")?;
    let t_start = text.sh_addr;
    let t_end = text.sh_addr + text.sh_size;
    let bytes_needed = 256 * 4;
    if ro_sz < bytes_needed || ro_off + ro_sz > elf.data.len() {
        return None;
    }
    let mut off = 0usize;
    while off + bytes_needed <= ro_sz {
        let base_va = ro.sh_addr + off as u64;
        let mut min_t = u64::MAX;
        let mut max_t = 0u64;
        let mut ok = true;
        for idx in 0..256usize {
            let rel = r_i32(&elf.data, ro_off + off + idx * 4) as i64;
            let target = base_va as i64 + rel;
            if target <= t_start as i64 || target >= t_end as i64 || (target & 3) != 0 {
                ok = false;
                break;
            }
            let u = target as u64;
            if u < min_t {
                min_t = u;
            }
            if u > max_t {
                max_t = u;
            }
        }
        if ok && max_t.saturating_sub(min_t) <= 0x6000 {
            if let Some(fde) = elf.find_func_by_va(min_t) {
                if max_t < fde.end {
                    return Some((base_va, fde.start));
                }
            }
        }
        off += 4;
    }
    None
}

fn known_sec_symbol(va: u64) -> Option<&'static str> {
    match va {
        0x0000addc => Some("Java_com_netease_nis_sdkwrapper_Utils_rL_stub"),
        0x0000ae28 => Some("check_LongSparseArray_class"),
        0x0000af74 => Some("decrypt_xor18_string_a"),
        0x0000b1b0 => Some("JNI_OnLoad"),
        0x0000ba40 => Some("VmpLoader_getInstance"),
        0x0000bb24 => Some("VmpLoader_ctor"),
        0x0000f278 => Some("cache_Utils_showRiskMessage_methodID"),
        0x0000f3b0 => Some("decrypt_xor18_string_b"),
        0x0000f7e8 => Some("load_SeparatorData"),
        0x0000f95c => Some("resolve_DexFile_from_SeparatorData"),
        0x0000f9b8 => Some("build_vmp_asset_path_from_id"),
        0x0000fc8c => Some("decrypt_xor18_string_c"),
        0x0000fcfc => Some("Utils_rL_native_dispatcher"),
        0x0002bc78 => Some("throw_ArithmeticException"),
        0x0002be4c => Some("throw_NullPointerException"),
        0x00030374 => Some("vmp_free_frame"),
        0x0003044c => Some("InterpretInternal"),
        0x00033eb0 => Some("vmp_store_local_ref"),
        0x00034d08 => Some("vmp_switch_or_catch_helper"),
        0x00034d70 => Some("vmp_switch_binary_search"),
        0x00035354 => Some("vmp_alloc_vregs"),
        0x000354b4 => Some("vmp_release_frame_refs"),
        0x000355dc => Some("dvmAddToReferenceTable_wrap"),
        0x000356c4 => Some("vmp_scan_ref_table"),
        0x00035df0 => Some("format_object_class_desc"),
        0x00036004 => Some("decrypt_xor18_string_d"),
        0x00036074 => Some("vsnprintf_wrap"),
        0x00036f0c => Some("VmHelper_init_dex_tables"),
        0x0003713c => Some("decrypt_xor18_string_e"),
        0x00037374 => Some("vmp_new_instance_helper"),
        0x000375a0 => Some("dexGetTypeName_with_proxy"),
        0x0003783c => Some("dexGetTypeId_str"),
        0x0003796c => Some("dexGetStringId_str"),
        0x00037bbc => Some("dexGetFieldId_and_resolve"),
        0x00039244 => Some("unmarshal_jvalue_from_jobject"),
        0x0003a164 => Some("dexGetFieldId_fast"),
        0x0003a52c => Some("dexGetProtoId_signature"),
        0x0003ab48 => Some("marshal_jvalue_to_jobject"),
        0x0003d148 => Some("dexGetMethodId_and_invoke"),
        0x0003f034 => Some("vmp_check_cast_helper"),
        0x0003f1ac => Some("VmHelper_ctor"),
        0x0003f1b4 => Some("VmHelper_check_pending_exc"),
        0x0003f1bc => Some("VmHelper_dtor"),
        0x0003f2bc => Some("set_dex_proxy_hook_flag"),
        _ => None,
    }
}

fn decode_bl_target(pc: u64, insn: u32) -> Option<u64> {
    if (insn & 0xFC00_0000) == 0x9400_0000 {
        let mut imm = (insn & 0x03FF_FFFF) as i64;
        if (imm & 0x0200_0000) != 0 {
            imm -= 0x0400_0000;
        }
        return Some((pc as i64 + imm * 4) as u64);
    }
    None
}

fn classify_handler(
    elf: &Elf64,
    handler_va: u64,
    dispatch_va: u64,
    plt_map: &BTreeMap<u64, String>,
) -> (Vec<String>, &'static str, &'static str) {
    let mut calls = Vec::new();
    let mut has_blr = false;
    let mut has_float = false;
    let mut has_div_mul = false;
    let mut has_cond_branch = false;
    let mut has_shift = false;
    let mut has_subword = false;
    let mut has_strstr = false;
    let mut has_fmod = false;
    let mut has_fmodf = false;
    let mut has_new_arr = false;
    let is_0x307f8 = handler_va == 0x000307f8;

    let Some(mut foff) = elf.va_to_offset(handler_va) else {
        return (calls, "UNMAPPED", "unknown");
    };
    let mut cur_va = handler_va;
    let mut seen_calls = Vec::new();
    for _step in 0..38 {
        if foff + 4 > elf.data.len() {
            break;
        }
        let insn = r_u32(&elf.data, foff);
        if let Some(tgt) = decode_bl_target(cur_va, insn) {
            let label = if let Some(plt_nm) = plt_map.get(&tgt) {
                if plt_nm == "strstr" {
                    has_strstr = true;
                } else if plt_nm == "fmod" {
                    has_fmod = true;
                } else if plt_nm == "fmodf" {
                    has_fmodf = true;
                } else if plt_nm == "_Znam" {
                    has_new_arr = true;
                }
                plt_nm.clone()
            } else if let Some(kn) = known_sec_symbol(tgt) {
                kn.to_string()
            } else {
                format!("sub_{:05x}", tgt)
            };
            if !seen_calls.contains(&tgt) {
                seen_calls.push(tgt);
                calls.push(label);
            }
        } else if (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
            has_blr = true;
        } else if (insn & 0x5E00_0000) == 0x1E00_0000 {
            has_float = true;
        } else if (insn & 0x7FE0_0000) == 0x1AC0_0000 || (insn & 0x7F00_0000) == 0x1B00_0000 {
            has_div_mul = true;
        } else if (insn & 0xFF00_0010) == 0x5400_0000 || (insn & 0x7E00_0000) == 0x3400_0000 {
            has_cond_branch = true;
        } else if (insn & 0x7F80_0000) == 0x5300_0000 || (insn & 0x7F80_0000) == 0x1300_0000 {
            has_shift = true;
        } else if (insn & 0x3F00_0000) == 0x3800_0000 || (insn & 0xBFC0_0000) == 0x3900_0000 {
            has_subword = true;
        }
        // Stop at unconditional branch back to dispatcher or RET or BR
        if (insn & 0xFC00_0000) == 0x1400_0000 {
            let mut imm = (insn & 0x03FF_FFFF) as i64;
            if (imm & 0x0200_0000) != 0 {
                imm -= 0x0400_0000;
            }
            let b_tgt = (cur_va as i64 + imm * 4) as u64;
            if b_tgt <= dispatch_va + 0x20 && b_tgt + 0x40 >= dispatch_va {
                break;
            }
            if calls.is_empty() {
                // tail to shared sub-block; keep scanning a few insns if needed or break
                break;
            }
            break;
        }
        if (insn & 0xFFFF_FC1F) == 0xD61F_0000 || insn == 0xD65F_03C0 {
            break;
        }
        foff += 4;
        cur_va += 4;
    }

    let cjoined = calls.join(",");
    let (cat, dalvik) = if is_0x307f8 {
        ("REG_FIELD_SLOT_LOAD", "move / const-slot (shared stub)")
    } else if cjoined.contains("dexGetMethodId") {
        (
            "INVOKE_METHOD",
            "invoke-virtual/super/direct/static/interface",
        )
    } else if cjoined.contains("dexGetFieldId") && has_strstr {
        (
            "FIELD_ACCESS_PKG_GUARD",
            "iget/iput/sget/sput (with package check)",
        )
    } else if cjoined.contains("dexGetFieldId") {
        (
            "FIELD_ACCESS",
            "iget/iput/sget/sput (-wide/-object/-boolean)",
        )
    } else if cjoined.contains("dexGetTypeId") || cjoined.contains("check_cast") {
        (
            "TYPE_CHECK_CONST_CLASS",
            "const-class / check-cast / instance-of",
        )
    } else if cjoined.contains("dexGetStringId") {
        ("CONST_STRING", "const-string / const-string-jumbo")
    } else if cjoined.contains("vmp_switch_binary_search") {
        ("SWITCH_DISPATCH", "packed-switch / sparse-switch")
    } else if cjoined.contains("switch_or_catch") {
        ("SWITCH_OR_THROW", "throw / switch helper")
    } else if has_fmodf {
        ("FLOAT_REM", "rem-float / rem-float/2addr")
    } else if has_fmod {
        ("DOUBLE_REM", "rem-double / rem-double/2addr")
    } else if has_new_arr {
        ("ARRAY_ALLOC", "new-array / filled-new-array")
    } else if cjoined.contains("scan_ref_table") {
        (
            "MONITOR_OR_REF_CHECK",
            "monitor-enter / monitor-exit / ref-guard",
        )
    } else if cjoined.contains("throw_") {
        ("THROW_EXC", "throw NPE / ArithmeticException")
    } else if cjoined.contains("free_frame") || cjoined.contains("release_frame") {
        (
            "RETURN_EXIT",
            "return-void / return / return-wide / return-object",
        )
    } else if cjoined.contains("new_instance") {
        ("NEW_INSTANCE", "new-instance")
    } else if cjoined.contains("store_local_ref") {
        ("OBJ_REF_OP", "move-object / aget-object / aput-object")
    } else if has_blr {
        (
            "JNI_ARRAY_ELEM_OR_LEN",
            "aget/aput/array-length (JNI env vtable)",
        )
    } else if has_float {
        (
            "FLOAT_DOUBLE_ALU_CMP",
            "add/sub/mul/div/cmp/to-float/double",
        )
    } else if has_div_mul {
        ("INT_LONG_MUL_DIV", "mul/div-int/long (+2addr/lit)")
    } else if has_cond_branch {
        ("COND_BRANCH", "if-eq/ne/lt/ge/gt/le / if-*z")
    } else if has_shift {
        (
            "BITSHIFT_OR_CONVERT",
            "shl/shr/ushr / int-to-byte/char/short",
        )
    } else if has_subword {
        ("SUBWORD_OR_CONST", "const/4/16/high16 / move / subword")
    } else {
        ("ALU_OR_MOVE", "add/sub/and/or/xor / goto / nop")
    };
    (calls, cat, dalvik)
}

pub fn decode_bytes_xor18(raw: &[u8]) -> String {
    let key: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut s = String::new();
    for (i, &b) in raw.iter().enumerate() {
        if b == 0 {
            break;
        }
        let ch = (b ^ key[i & 7]) & 0x7F;
        if (0x20..0x7F).contains(&ch) {
            s.push(ch as char);
        } else {
            s.push('?');
        }
    }
    s
}

pub fn run_secsdk_vmp(
    elf: &Elf64,
    elf_name: &str,
    jtable_opt: Option<u64>,
    funcs_out: Option<&str>,
    report_out: Option<&str>,
) -> Result<(), String> {
    let plt_map = find_plt_targets(elf);
    let xor_strs = scan_xor18_strings(elf);
    let (jtable_va, interp_va) = match jtable_opt {
        Some(v) => (
            v,
            elf.find_func_by_va(v)
                .map(|f| f.start)
                .unwrap_or(0x0003044c),
        ),
        None => find_256_switch_jtable(elf).unwrap_or((0x00048b30, 0x0003044c)),
    };

    // Recover the 256-entry opcode table
    let mut opcodes = Vec::new();
    let mut cat_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    if let Some(j_off) = elf.va_to_offset(jtable_va) {
        let mut dispatch_va = interp_va + 0x3a8; // 0x307f4 for 0x3044c
        if let Some(interp_off) = elf.va_to_offset(interp_va) {
            // Find exact BR Xn in first 0x400 bytes of InterpretInternal
            for d in (0..0x400).step_by(4) {
                if interp_off + d + 4 <= elf.data.len()
                    && (r_u32(&elf.data, interp_off + d) & 0xFFFF_FC1F) == 0xD61F_0000
                {
                    dispatch_va = interp_va + d as u64;
                    break;
                }
            }
        }
        for op in 0..=255u8 {
            if j_off + (op as usize) * 4 + 4 > elf.data.len() {
                break;
            }
            let rel = r_i32(&elf.data, j_off + (op as usize) * 4) as i64;
            let tgt = (jtable_va as i64 + rel) as u64;
            let (calls, cat, dalvik) = classify_handler(elf, tgt, dispatch_va, &plt_map);
            *cat_counts.entry(cat).or_insert(0) += 1;
            opcodes.push(VmpOpcodeEntry {
                opcode: op,
                handler_va: tgt,
                category: cat,
                dalvik_guess: dalvik,
                calls,
            });
        }
    }

    // Build complete named functions list: .dynsym defined + reconstructed semantic names + .init_array + .dynsym imports
    let mut defined_syms: Vec<_> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type == 2)
        .collect();
    defined_syms.sort_by_key(|s| (s.value, s.name.clone()));
    let mut obj_syms: Vec<_> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx != 0 && s.value != 0 && s.sym_type != 2)
        .collect();
    obj_syms.sort_by_key(|s| (s.value, s.name.clone()));
    let mut import_syms: Vec<_> = elf
        .symbols
        .iter()
        .filter(|s| s.shndx == 0 || s.value == 0)
        .collect();
    import_syms.sort_by(|a, b| a.name.cmp(&b.name));

    let inits = elf.parse_init_array();

    // Known reconstructed internal functions (semantic recovery via VMP strings/calls/xrefs)
    let mut reconstructed: BTreeMap<u64, (&'static str, &'static str)> = BTreeMap::new();
    let known_desc: &[(u64, &str, &str)] = &[
        (0x00007ac0, "start_entry", "ELF 起始桩入口"),
        (0x00007af4, "_GLOBAL__sub_I_vmp_singleton", ".init_array[2]: 全局 VmpLoader 单例析构注册"),
        (0x00007b10, "_GLOBAL__sub_I_dex_cache_strs", ".init_array[3]: 3个全局 std::string 初始化"),
        (0x00007bf0, "_GLOBAL__sub_I_type_name_map", ".init_array[4]: Proxy 类名映射红黑树初始化"),
        (0x00007c1c, "_GLOBAL__sub_I_eh_globals", ".init_array[5]: STLport C++ 异常 TLS 键初始化"),
        (0x00007ca4, "_GLOBAL__sub_I_global_mutex", ".init_array[6]: 全局互斥锁 pthread_mutex_init"),
        (0x0000addc, "Java_com_netease_nis_sdkwrapper_Utils_rL_stub", "JNI 动态注册目标：Utils.rL(Object[]) -> Utils_rL_native_dispatcher"),
        (0x0000ae28, "check_LongSparseArray_class", "JNI_OnLoad 中检查 androidx/collection/LongSparseArray 是否存在"),
        (0x0000af74, "decrypt_xor18_string_a", "字符串解密器 (XOR [1..8] & 0x7F, OLLVM CFF)"),
        (0x0000b1b0, "JNI_OnLoad", "动态注册 Utils.rL([Ljava/lang/Object;)Ljava/lang/Object; 并初始化风险提示方法 ID"),
        (0x0000b518, "init_noop_1", ".init_array[0] 空桩"),
        (0x0000b51c, "init_noop_2", ".init_array[1] 空桩"),
        (0x0000ba40, "VmpLoader_getInstance", "获取/初始化 VMP 字节码加载器单例 (sizeof=272)"),
        (0x0000bb24, "VmpLoader_ctor", "VMP 加载器构造函数，管理 assets/*.dat 映射与解压缓存"),
        (0x0000f278, "cache_Utils_showRiskMessage_methodID", "缓存 Utils.showRiskMessage(Context, String) 方法 ID"),
        (0x0000f3b0, "decrypt_xor18_string_b", "字符串解密器变体 B (无 CFF)"),
        (0x0000f7e8, "load_SeparatorData", "按方法索引读取并解密 VMP SeparatorData 元数据 (sizeof=80)"),
        (0x0000f95c, "resolve_DexFile_from_SeparatorData", "由 SeparatorData 获取分离 DEX 描述结构"),
        (0x0000f9b8, "build_vmp_asset_path_from_id", "用 0x622ff 十字符码表将 ID%1000000 映射为 assets/%s.dat (如 niihhh.dat / zlsioh.dat)"),
        (0x0000fc8c, "decrypt_xor18_string_c", "字符串解密器变体 C"),
        (0x0000fcfc, "Utils_rL_native_dispatcher", "VMP 总调度：解包 args[0..n-3]/id区间[n-2,n-1]，加载 SeparatorData 后调用 InterpretInternal"),
        (0x0001fa40, "mUTiVmP_DexLoader_Core (.cd1710644725465709622)", "13.7 KB：DEX/SeparatorData 读取、uncompress 解压与校验（内联 NEON BSL 字符串解密）"),
        (0x00023014, "mUTiVmP_Bytecode_Parser (.cd2926304012269664809)", "35.9 KB：VMP 字节码指令流与助记符/寄存器解析器（内联 NEON BSL 解密）"),
        (0x0002bc78, "throw_ArithmeticException", "向 JVM 抛出 java/lang/ArithmeticException"),
        (0x0002be4c, "throw_NullPointerException", "向 JVM 抛出 java/lang/NullPointerException"),
        (0x0002c0c4, "initException_impl", "通用 Java 异常构造器 (initException)"),
        (0x0002da10, "mUTiVmP_DeXAnalYST_Engine (.cd2337349266887635688)", "10.6 KB：DeXAnalYST.h 分离式 DEX 结构/类型/异常解析引擎"),
        (0x00030374, "vmp_free_frame", "VMP 调用栈帧释放"),
        (0x0003044c, "InterpretInternal", "14.9 KB：核心 256-Opcode 字节码解释器 (jtable @ 0x48b30, BR X13)"),
        (0x00033eb0, "vmp_store_local_ref", "将对象写入 VMP 本地引用表并加入 ReferenceTable"),
        (0x00034d08, "vmp_switch_or_catch_helper", "Switch / 异常分发辅助"),
        (0x00034d70, "vmp_switch_binary_search", "packed-switch / sparse-switch 二分查找器"),
        (0x00035354, "vmp_alloc_vregs", "分配并初始化 VMP 虚拟寄存器数组 (8B/slot, 0xDD 填充)"),
        (0x000354b4, "vmp_release_frame_refs", "退出解释器时集中释放 JNI LocalRef"),
        (0x000355dc, "dvmAddToReferenceTable_wrap", "ReferenceTable 包装添加"),
        (0x000356c4, "vmp_scan_ref_table", "遍历引用栈定位重复或空引用"),
        (0x00035df0, "format_object_class_desc", "获取对象类名并拼接调试描述"),
        (0x00036004, "decrypt_xor18_string_d", "字符串解密器变体 D"),
        (0x00036074, "vsnprintf_wrap", "格式化日志包装"),
        (0x00036f0c, "VmHelper_init_dex_tables", "从隔离 DEX Header 初始化 string_ids/type_ids/field_ids/method_ids/proto_ids/class_defs 表"),
        (0x0003713c, "decrypt_xor18_string_e", "字符串解密器变体 E"),
        (0x00037374, "vmp_new_instance_helper", "DEX 类解析与 AllocObject/new-instance 实现"),
        (0x000375a0, "dexGetTypeName_with_proxy", "解析 DexTypeId 类名（含反射 Proxy 类名反查缓存）"),
        (0x0003783c, "dexGetTypeId_str", "dexGetTypeId + dexGetStringId (MUTF-8 描述符)"),
        (0x0003796c, "dexGetStringId_str", "dexGetStringId 读取 DEX 字符串池"),
        (0x00037bbc, "dexGetFieldId_and_resolve", "5.7 KB：DEX 字段解析与 iget/iput/sget/sput 反射读写（含 android/ 包过滤）"),
        (0x00039244, "unmarshal_jvalue_from_jobject", "将 Java Object[] 入参拆箱转换为 VMP 内部 jvalue 寄存器值"),
        (0x0003a164, "dexGetFieldId_fast", "DEX 字段 ID 快速解析"),
        (0x0003a52c, "dexGetProtoId_signature", "根据 DexProtoId 重建方法 JNI 签名"),
        (0x0003ab48, "marshal_jvalue_to_jobject", "将 VMP 返回值 jvalue 装箱为 java/lang/Object 返回 Java 层"),
        (0x0003d148, "dexGetMethodId_and_invoke", "7.9 KB：invoke-* 指令分派（dexGetMethodId/ProtoId + JNI Call*MethodA）"),
        (0x0003f034, "vmp_check_cast_helper", "check-cast / instance-of 类型检查"),
        (0x0003f1ac, "VmHelper_ctor", "VmHelper 构造"),
        (0x0003f1bc, "VmHelper_dtor", "VmHelper 析构"),
        (0x0003f2bc, "set_dex_proxy_hook_flag", "设置 byte_64E40 (Proxy 类追踪开关)"),
    ];
    for &(va, nm, desc) in known_desc {
        reconstructed.insert(va, (nm, desc));
    }

    if let Some(f_path) = funcs_out {
        let mut md = String::new();
        md.push_str(&format!(
            "# `{}` 全部命名函数与符号清单（含反虚拟化重建）\n\n",
            elf_name
        ));
        md.push_str(&format!(
            "- `.dynsym`/`.symtab` 导出函数：**{}** 个（含 `.cd*` 混淆内部名与 STLport/Unwind 运行时）\n- `.dynsym` 导入符号：**{}** 个\n- `.eh_frame` FDE 实存函数：**{}** 个\n- 逆向还原关键内部命名符号：**{}** 个\n- `.init_array` 构造器：**{}** 个\n\n---\n\n",
            defined_syms.len(), import_syms.len(), elf.fdes.len(), reconstructed.len(), inits.len()
        ));

        md.push_str("## 一、逆向重建核心命名函数（VMP 引擎 / JNI / 加密模块）\n\n");
        md.push_str("| VA | Size (B) | 保护标签 | 还原命名 | 功能与 VMP 语义说明 |\n|---|---:|---|---|---|\n");
        for (&va, &(nm, desc)) in &reconstructed {
            let fde = elf.find_func_by_va(va).cloned().unwrap_or(FdeFunc {
                start: va,
                end: va,
                size: defined_syms
                    .iter()
                    .find(|s| s.value == va)
                    .map(|s| s.size)
                    .unwrap_or(0),
            });
            let prof = profile_func(elf, &fde, &plt_map, &[]);
            md.push_str(&format!(
                "| `0x{:08x}` | {} | `{}` | `{}` | {} |\n",
                va, fde.size, prof.tag, nm, desc
            ));
        }

        md.push_str(&format!(
            "\n---\n\n## 二、全部 ELF 已命名导出函数（{} 个）\n\n",
            defined_syms.len()
        ));
        md.push_str("| # | VA | Size (B) | Bind | 保护标签 | 还原别名 | ELF 原始符号名 |\n|---:|---|---:|---|---|---|---|\n");
        for (i, s) in defined_syms.iter().enumerate() {
            let fde = elf.find_func_by_va(s.value).cloned().unwrap_or(FdeFunc {
                start: s.value,
                end: s.value + s.size,
                size: s.size,
            });
            let tag = profile_func(elf, &fde, &plt_map, &[]).tag;
            let alias = reconstructed
                .get(&s.value)
                .map(|x| format!("`{}`", x.0))
                .unwrap_or_else(|| "—".into());
            md.push_str(&format!(
                "| {} | `0x{:08x}` | {} | {} | `{}` | {} | `{}` |\n",
                i + 1,
                s.value,
                s.size,
                bind_str(s.bind),
                tag,
                alias,
                s.name
            ));
        }

        md.push_str("\n---\n\n## 三、`.init_array` 构造器与动态 `RegisterNatives` 绑定表\n\n");
        md.push_str("### 3.1 `.init_array`（7 项）\n\n| # | Slot VA | Target VA | Size (B) | 保护标签 | 还原命名 |\n|---:|---|---|---:|---|---|\n");
        for (i, &(slot, tgt)) in inits.iter().enumerate() {
            let fde = elf.find_func_by_va(tgt).cloned().unwrap_or(FdeFunc {
                start: tgt,
                end: tgt + 4,
                size: 4,
            });
            let tag = profile_func(elf, &fde, &plt_map, &[]).tag;
            let nm = reconstructed.get(&tgt).map(|x| x.0).unwrap_or("—");
            md.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} | `{}` | `{}` |\n",
                i, slot, tgt, fde.size, tag, nm
            ));
        }
        md.push_str("\n### 3.2 `JNI_OnLoad` 动态注册表 (`off_620C0`, 1 项)\n\n| Java 类名 | 方法名 | 签名 | Native 实现 VA | 还原名称 |\n|---|---|---|---|---|\n");
        md.push_str("| `com/netease/nis/sdkwrapper/Utils` | `rL` | `([Ljava/lang/Object;)Ljava/lang/Object;` | `0x0000addc` | `Java_com_netease_nis_sdkwrapper_Utils_rL_stub -> Utils_rL_native_dispatcher (0xfcfc) -> InterpretInternal (0x3044c)` |\n");

        md.push_str(&format!(
            "\n---\n\n## 四、全部 ELF 导出数据对象与 `.dynsym` 导入符号（{} + {} 个）\n\n",
            obj_syms.len(),
            import_syms.len()
        ));
        md.push_str("### 4.1 导出数据对象（前/全量）\n\n| # | VA | Size | Bind | Name |\n|---:|---|---:|---|---|\n");
        for (i, s) in obj_syms.iter().enumerate() {
            md.push_str(&format!(
                "| {} | `0x{:08x}` | {} | {} | `{}` |\n",
                i + 1,
                s.value,
                s.size,
                bind_str(s.bind),
                s.name
            ));
        }
        md.push_str(
            "\n### 4.2 `.dynsym` 导入符号（58 个）\n\n| # | PLT VA | 符号名 |\n|---:|---|---|\n",
        );
        let mut sym_to_plt: BTreeMap<&str, u64> = BTreeMap::new();
        for (&pva, nm) in &plt_map {
            sym_to_plt.insert(nm.as_str(), pva);
        }
        for (i, s) in import_syms.iter().enumerate() {
            let pstr = sym_to_plt
                .get(s.name.as_str())
                .map(|v| format!("`0x{:08x}`", v))
                .unwrap_or_else(|| "—".into());
            md.push_str(&format!("| {} | {} | `{}` |\n", i + 1, pstr, s.name));
        }
        crate::cli::write_out_checked(
            Some(f_path),
            &md,
            &format!("Wrote secsdk named functions list -> {}", f_path),
        )?;
    }

    // Build VMP devirtualization report
    let mut rep = String::new();
    rep.push_str(&format!("# `{}` 反虚拟化与 VMP 深度剖析报告\n\n", elf_name));
    rep.push_str("## 一、模块概览与保护识别\n\n");
    rep.push_str("- **身份归属**：网易易盾 (`NetEase NIS` / `mUTiVmP` / `DeXAnalYST`) Android 加固与 VMP 运行时 (`com/netease/nis/sdkwrapper/Utils.rL`)\n");
    rep.push_str(&format!("- **指令与元数据**：`.text` 258,780 B，`.eh_frame` 共 **{}** 个函数 FDE；OLLVM_CFF 函数主要分布于引导链（`JNI_OnLoad @ 0x0000b1b0`、`decrypt_xor18_string_a @ 0x0000af74`、`vmp_switch_binary_search @ 0x00034d70` 等）；而**核心 VMP 解释器 `InterpretInternal @ 0x0003044c` (14,948 B) 直接以 256 项开关跳转表 `0x{:08x}` (`BR X13`) 暴露，未加 CFF 混淆**。\n", elf.fdes.len(), jtable_va));
    rep.push_str("- **分离式字节码容器**：APK `assets/` 中发现两个匹配的 6 字母 `.dat` 数据包：`assets/niihhh.dat` (54,948 B) 与 `assets/zlsioh.dat` (56,524 B)，由 `build_vmp_asset_path_from_id @ 0x0000f9b8` 按十进制映射加载并用 `uncompress` 解压为隔离 `SeparatorData`。\n\n");

    rep.push_str("## 二、静态加密字符串全量解密（`XOR [1..8] & 0x7F`）\n\n");
    rep.push_str("`libsecsdk.so` 的控制流与反射查找字符串集中存放在 `.data` (`0x62000..0x64d28`) 并置高比特掩码（`| 0x80`），由 `sub_AF74/sub_F3B0/sub_FC8C/sub_36004/sub_3713C` 逐字节与密钥表 `dword_46DD4 = [1,2,3,4,5,6,7,8]` 异或解密：\n\n");
    rep.push_str("| VA | 节区 | 解密明文 |\n|---|---|---|\n");
    for x in &xor_strs {
        let esc = x.text.replace('|', "\\|").replace('\n', "\\n");
        rep.push_str(&format!(
            "| `0x{:08x}` | `{}` | `{}` |\n",
            x.va, x.section, esc
        ));
    }

    // Extract the specific asset mapping strings at 0x622ff & 0x6230a
    if let (Some(o1), Some(o2)) = (elf.va_to_offset(0x000622ff), elf.va_to_offset(0x0006230a)) {
        let dict_s = decode_bytes_xor18(&elf.data[o1..o1 + 10]);
        let tmpl_s = decode_bytes_xor18(&elf.data[o2..o2 + 13]);
        rep.push_str(&format!(
            "\n> **分离字节码资产名生成器 (`0x0000f9b8`) 解密印证**：\n> - `0x000622ff` 编码字典 -> `{}`\n> - `0x0006230a` 路径模板 -> `{}`\n\n",
            dict_s, tmpl_s
        ));
    }

    rep.push_str("## 三、`Utils.rL(Object[])` 调用链与虚拟栈帧结构\n\n```text\nJava: Utils.rL([ this_or_receiver, arg1, ..., argK, sep_start_id, sep_end_id ])\n  └─> 0x0000addc (sub_ADDC stub)\n       └─> 0x0000fcfc (Utils_rL_native_dispatcher)\n            ├─ 取 args[len-2] 与 args[len-1] 计算 Separator ID 与资源文件 ID\n            ├─ 0x0000f9b8 (build_vmp_asset_path_from_id) -> assets/<6chars>.dat (niihhh.dat / zlsioh.dat)\n            ├─ 0x0000f7e8 (load_SeparatorData) -> 解析 VMP 字节码、方法签名、寄存器数量\n            ├─ 0x00036f0c (VmHelper_init_dex_tables) -> 构建隔离 DEX string/type/field/method/proto 指针\n            ├─ 0x00039244 (unmarshal_jvalue_from_jobject) -> 参数拆箱至 jvalue[]\n            ├─ 0x0003044c (InterpretInternal) -> 256-Opcode 解释执行\n            └─ 0x0003ab48 (marshal_jvalue_to_jobject) -> 返回值装箱\n```\n\n");

    rep.push_str(&format!(
        "## 四、`InterpretInternal @ 0x{:08x}` 全量 256-Opcode 跳转表还原（`0x{:08x}`）\n\n",
        interp_va, jtable_va
    ));
    rep.push_str("### 4.1 语义类别分布统计\n\n| 语义分类 | Opcode 数量 | 对应 Dalvik 家族 |\n|---|---:|---|\n");
    for (cat, cnt) in &cat_counts {
        rep.push_str(&format!("| `{}` | {} | — |\n", cat, cnt));
    }
    rep.push_str("\n### 4.2 全部 256 个 VMP Opcode 映射明细（`0x00..0xFF`）\n\n");
    rep.push_str("| Opcode | Handler VA | 语义分类 | 对应 Dalvik 指令推测 | 关键调用目标 |\n|---|---|---|----|---|\n");
    for e in &opcodes {
        let calls_s = if e.calls.is_empty() {
            "—".to_string()
        } else {
            format!(
                "`{}`",
                e.calls
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        rep.push_str(&format!(
            "| `0x{:02x}` ({:3}) | `0x{:08x}` | `{}` | {} | {} |\n",
            e.opcode, e.opcode, e.handler_va, e.category, e.dalvik_guess, calls_s
        ));
    }

    if let Some(rp) = report_out {
        crate::cli::write_out_checked(
            Some(rp),
            &rep,
            &format!(
                "Wrote secsdk VMP devirtualization report ({} opcodes, {} xor strings) -> {}",
                opcodes.len(),
                xor_strs.len(),
                rp
            ),
        )?;
    } else {
        println!(
            "Decoded {} XOR strings, classified {}/256 VMP opcodes @ jtable 0x{:08x}",
            xor_strs.len(),
            opcodes.len(),
            jtable_va
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Section;

    #[test]
    fn test_scan_xor18_strings_decodes_high_bit_cyclic_entries() {
        let key = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let plain = b"com/netease/nis/sdkwrapper/Utils";
        let mut data = vec![0u8; 16];
        for (i, &b) in plain.iter().enumerate() {
            data.push((b ^ key[i & 7]) | 0x80);
        }
        data.push(0);
        data.resize(80, 0);

        let elf = Elf64::synthetic_for_test(
            data,
            vec![Section {
                name: ".data".into(),
                sh_type: 1,
                sh_addr: 0x62000,
                sh_offset: 0,
                sh_size: 80,
                sh_link: 0,
                sh_entsize: 0,
            }],
            Vec::new(),
            Vec::new(),
        );
        let hits = scan_xor18_strings(&elf);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].va, 0x62010);
        assert_eq!(hits[0].text, "com/netease/nis/sdkwrapper/Utils");
    }

    #[test]
    fn test_find_256_switch_jtable_locates_interpreter_table() {
        let mut buf = vec![0u8; 0x2000];
        // .text @ file 0..0x1000, VA 0x30000..0x31000; handlers at 0x30100 + (i % 8)*4
        for off in (0..0x1000).step_by(4) {
            buf[off..off + 4].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        }
        // .rodata @ file 0x1000..0x2000, VA 0x48000..0x49000; jtable @ 0x48040
        let jtbl_va = 0x48040u64;
        let jtbl_off = 0x1040usize;
        for idx in 0..256usize {
            let target = 0x30100i64 + ((idx % 8) as i64) * 4;
            let rel = (target - (jtbl_va as i64)) as i32;
            buf[jtbl_off + idx * 4..jtbl_off + (idx + 1) * 4].copy_from_slice(&rel.to_le_bytes());
        }
        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x30000,
                    sh_offset: 0,
                    sh_size: 0x1000,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".rodata".into(),
                    sh_type: 1,
                    sh_addr: 0x48000,
                    sh_offset: 0x1000,
                    sh_size: 0x1000,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            vec![FdeFunc {
                start: 0x30080,
                end: 0x30800,
                size: 0x780,
            }],
        );
        assert_eq!(find_256_switch_jtable(&elf), Some((0x48040, 0x30080)));
    }

    #[test]
    fn test_decode_bl_target_positive_and_negative() {
        assert_eq!(decode_bl_target(0x1000, 0x9400_0004), Some(0x1010));
        assert_eq!(decode_bl_target(0x1010, 0x97FF_FFFC), Some(0x1000));
        assert_eq!(decode_bl_target(0x1000, 0xD65F_03C0), None);
    }
}
