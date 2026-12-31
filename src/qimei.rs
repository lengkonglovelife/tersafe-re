use crate::devirt::{find_plt_targets, profile_func};
use crate::elf::{r_u16, r_u32, Elf64, FdeFunc};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct PoolString {
    pub offset: u16,
    pub len: u16,
    pub key: u8,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct SyscallHit {
    pub insn_va: u64,
    pub func_va: u64,
    pub nr: u32,
    pub sys_name: &'static str,
}

#[derive(Debug, Clone)]
pub struct JniMethodEntry {
    pub index: usize,
    pub name: String,
    pub sig: String,
    pub fn_va: u64,
    pub flag: u64,
}

pub fn arm64_syscall_name(nr: u32) -> &'static str {
    match nr {
        5 => "setxattr",
        17 => "getcwd",
        25 => "fcntl",
        26 => "inotify_init1",
        27 => "inotify_add_watch",
        28 => "inotify_rm_watch",
        29 => "ioctl",
        43 => "statfs",
        48 => "faccessat",
        56 => "openat",
        57 => "close",
        61 => "getdents64",
        62 => "lseek",
        63 => "read",
        64 => "write",
        71 => "sendfile",
        78 => "readlinkat",
        79 => "newfstatat",
        80 => "fstat",
        93 => "exit",
        94 => "exit_group",
        101 => "nanosleep",
        113 => "clock_gettime",
        117 => "ptrace",
        129 => "kill",
        130 => "tkill",
        131 => "tgkill",
        134 => "rt_sigaction",
        160 => "uname",
        167 => "prctl",
        169 => "gettimeofday",
        172 => "getpid",
        173 => "getppid",
        174 => "getuid",
        175 => "geteuid",
        178 => "gettid",
        198 => "socket",
        200 => "bind",
        203 => "connect",
        215 => "munmap",
        220 => "clone",
        221 => "execve",
        222 => "mmap",
        226 => "mprotect",
        232 => "mincore",
        260 => "wait4",
        270 => "process_vm_readv",
        271 => "process_vm_writev",
        277 => "seccomp",
        278 => "getrandom",
        279 => "memfd_create",
        439 => "faccessat2",
        _ => "sys_unknown",
    }
}

/// Auto-locate and decrypt all entries of the rolling-key `+0x53` string pool (sub_31FA4 @ libtdmqimei.so)
pub fn decrypt_qimei_pool(
    elf: &Elf64,
    hint_va: Option<u64>,
) -> Option<(u64, usize, Vec<PoolString>)> {
    let ro = elf.section(".rodata")?;
    let ro_off = ro.sh_offset as usize;
    let ro_sz = ro.sh_size as usize;
    if ro_off + ro_sz > elf.data.len() {
        return None;
    }

    let try_decode_at = |va: u64, max_len: usize| -> Vec<PoolString> {
        let Some(start) = elf.va_to_offset(va) else {
            return Vec::new();
        };
        let end = (start + max_len).min(ro_off + ro_sz);
        let pool = &elf.data[start..end];
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 3 <= pool.len() {
            let slen = r_u16(pool, pos) as usize;
            if slen == 0 || slen > 1024 || pos + 3 + slen > pool.len() {
                pos += 1;
                continue;
            }
            let k = pool[pos + 2];
            let mut dec = Vec::with_capacity(slen);
            for j in 0..slen {
                dec.push(pool[pos + 3 + j] ^ k.wrapping_add((j as u8).wrapping_mul(83)));
            }
            let trimmed = if dec.last() == Some(&0) && dec.len() >= 2 {
                &dec[..dec.len() - 1]
            } else {
                &dec[..]
            };
            if !trimmed.is_empty()
                && trimmed
                    .iter()
                    .all(|&c| (0x20..0x7F).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r'))
            {
                out.push(PoolString {
                    offset: pos as u16,
                    len: slen as u16,
                    key: k,
                    text: String::from_utf8_lossy(trimmed).into_owned(),
                });
                pos += 3 + slen;
            } else {
                pos += 1;
            }
        }
        out
    };

    if let Some(h) = hint_va {
        let hits = try_decode_at(h, 0x3000);
        if hits.len() >= 50 {
            let span = hits
                .last()
                .map(|x| x.offset as usize + 3 + x.len as usize)
                .unwrap_or(0);
            return Some((h, span, hits));
        }
    }

    // Try standard pool VA 0xd968 first or scan `.rodata` for 10+ consecutive dense matches
    for cand_va in [0x0000d968u64] {
        if cand_va >= ro.sh_addr && cand_va < ro.sh_addr + ro.sh_size {
            let hits = try_decode_at(cand_va, 0x264b);
            if hits.len() >= 100 {
                let span = hits
                    .last()
                    .map(|x| x.offset as usize + 3 + x.len as usize)
                    .unwrap_or(0);
                return Some((cand_va, span, hits));
            }
        }
    }

    // Generic heuristic scan in .rodata
    let ro_bytes = &elf.data[ro_off..ro_off + ro_sz];
    for i in 0..ro_bytes.len().saturating_sub(64) {
        let slen = r_u16(ro_bytes, i) as usize;
        if (4..=64).contains(&slen) && i + 3 + slen <= ro_bytes.len() {
            let k = ro_bytes[i + 2];
            let ok = (0..slen).all(|j| {
                let c = ro_bytes[i + 3 + j] ^ k.wrapping_add((j as u8).wrapping_mul(83));
                (0x20..0x7F).contains(&c) || (j + 1 == slen && c == 0)
            });
            if ok {
                let va = ro.sh_addr + i as u64;
                let hits = try_decode_at(va, 0x3000);
                if hits.len() >= 80 {
                    let span = hits
                        .last()
                        .map(|x| x.offset as usize + 3 + x.len as usize)
                        .unwrap_or(0);
                    return Some((va, span, hits));
                }
            }
        }
    }
    None
}

fn decode_mov_w1_imm(insn: u32) -> Option<u32> {
    // MOV W1, #imm16  == MOVZ W1, #imm16, LSL #0 -> 0x52800001 | (imm16 << 5)
    if (insn & 0xFFE0_001F) == 0x5280_0001 {
        return Some((insn >> 5) & 0xFFFF);
    }
    None
}

fn decode_mov_x8_imm(insn: u32) -> Option<u32> {
    // MOV X8, #imm16 (MOVZ X8, #imm -> 0xD2800008) or MOV W8, #imm16 (0x52800008)
    if (insn & 0x7FE0_001F) == 0x5280_0008 {
        return Some((insn >> 5) & 0xFFFF);
    }
    None
}

pub fn scan_direct_syscalls(elf: &Elf64) -> Vec<SyscallHit> {
    let mut hits = Vec::new();
    for (base_va, off, sz) in elf.exec_ranges() {
        let mut p = 0usize;
        while p + 4 <= sz && off + p + 4 <= elf.data.len() {
            let insn = r_u32(&elf.data, off + p);
            if (insn & 0xFFE0_001F) == 0xD400_0001 {
                let va = base_va + p as u64;
                let mut nr = None;
                for b in 1..=6usize {
                    if p >= b * 4 {
                        if let Some(v) = decode_mov_x8_imm(r_u32(&elf.data, off + p - b * 4)) {
                            nr = Some(v);
                            break;
                        }
                    }
                }
                let n = nr.unwrap_or(u32::MAX);
                let fva = elf.find_func_by_va(va).map(|f| f.start).unwrap_or(va);
                hits.push(SyscallHit {
                    insn_va: va,
                    func_va: fva,
                    nr: n,
                    sys_name: arm64_syscall_name(n),
                });
            }
            p += 4;
        }
    }
    hits
}

fn is_text_va(elf: &Elf64, va: u64) -> bool {
    elf.is_exec_va(va)
}

fn try_extract_jni_table_stride(elf: &Elf64, table_va: u64, stride: u64) -> Vec<JniMethodEntry> {
    let mut out = Vec::new();
    for i in 0..48usize {
        let base = table_va + (i as u64) * stride;
        let np = elf.read_ptr_resolved(base);
        let sp = elf.read_ptr_resolved(base + 8);
        let fp = elf.read_ptr_resolved(base + 16);
        let flag = if stride == 32 {
            let Some(foff) = elf.va_to_offset(base + 24) else {
                break;
            };
            if foff + 8 > elf.data.len() {
                break;
            }
            let f = crate::elf::r_u64(&elf.data, foff);
            if f == u64::MAX {
                break;
            }
            f
        } else {
            0
        };
        if np == 0 || sp == 0 || fp == 0 || !is_text_va(elf, fp) {
            break;
        }
        let nm = elf.read_cstr_va(np);
        let sg = elf.read_cstr_va(sp);
        let valid_name = !nm.is_empty()
            && nm.len() <= 64
            && nm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
        let valid_sig = sg.starts_with('(')
            && sg.contains(')')
            && sg.len() <= 256
            && sg.bytes().all(|b| (0x20..0x7f).contains(&b));
        if !valid_name || !valid_sig {
            break;
        }
        out.push(JniMethodEntry {
            index: i,
            name: nm,
            sig: sg,
            fn_va: fp,
            flag,
        });
    }
    out
}

pub fn extract_qimei_jni_table(
    elf: &Elf64,
    table_opt: Option<u64>,
) -> (u64, u64, Vec<JniMethodEntry>) {
    if let Some(tva) = table_opt {
        let e32 = try_extract_jni_table_stride(elf, tva, 32);
        let e24 = try_extract_jni_table_stride(elf, tva, 24);
        if e32.len() >= e24.len() && !e32.is_empty() {
            return (tva, 32, e32);
        } else if !e24.is_empty() {
            return (tva, 24, e24);
        }
    }

    // Auto-scan .data.rel.ro and .data for best matching 32B or 24B JNINativeMethod table
    let mut best: (u64, u64, Vec<JniMethodEntry>) = (0, 24, Vec::new());
    for sec_name in [".data.rel.ro", ".data"] {
        let Some(sec) = elf.section(sec_name) else {
            continue;
        };
        if sec.sh_type == 8 {
            continue;
        }
        let mut off = 0u64;
        while off + 24 <= sec.sh_size {
            let va = sec.sh_addr + off;
            let fp = elf.read_ptr_resolved(va + 16);
            if is_text_va(elf, fp) {
                for stride in [32u64, 24u64] {
                    let entries = try_extract_jni_table_stride(elf, va, stride);
                    if entries.len() > best.2.len() {
                        best = (va, stride, entries);
                    }
                }
            }
            off += 8;
        }
    }
    if best.2.len() >= 3 {
        best
    } else {
        (0, 24, Vec::new())
    }
}

fn find_qimei_class_name(elf: &Elf64, pool_strs: &[PoolString]) -> String {
    for p in pool_strs {
        if p.text.contains("qimei") && p.text.contains("/U") {
            return p.text.clone();
        }
    }
    for sec_name in [".rodata", ".data"] {
        if let Some(sec) = elf.section(sec_name) {
            if sec.sh_type != 8 && (sec.sh_offset + sec.sh_size) as usize <= elf.data.len() {
                let s = &elf.data[sec.sh_offset as usize..(sec.sh_offset + sec.sh_size) as usize];
                for pat in [
                    b"com/tencent/tdm/qimei/uin/U".as_slice(),
                    b"com/tencent/qimei/uin/U".as_slice(),
                ] {
                    if s.windows(pat.len()).any(|w| w == pat) {
                        return String::from_utf8_lossy(pat).into_owned();
                    }
                }
            }
        }
    }
    "com/tencent/qimei/uin/U".to_string()
}

pub fn run_qimei_analyze(
    elf: &Elf64,
    elf_name: &str,
    pool_va_opt: Option<u64>,
    jni_table_opt: Option<u64>,
    funcs_out: Option<&str>,
    report_out: Option<&str>,
) -> Result<(), String> {
    let plt_map = find_plt_targets(elf);
    let syscalls = scan_direct_syscalls(elf);
    let (pool_va, pool_span, pool_strs) =
        decrypt_qimei_pool(elf, pool_va_opt).unwrap_or((0, 0, Vec::new()));
    let by_off: BTreeMap<u16, String> = pool_strs
        .iter()
        .map(|s| (s.offset, s.text.clone()))
        .collect();

    // Find decryptor function VA: candidate with highest BL incoming edges passing W1 < pool_span
    let mut bl_targets: BTreeMap<u64, Vec<(u64, u16)>> = BTreeMap::new();
    if let Some(text) = elf.section(".text") {
        let base = text.sh_offset as usize;
        let sz = text.sh_size as usize;
        for p in (0..sz).step_by(4) {
            if base + p + 4 > elf.data.len() {
                break;
            }
            let insn = r_u32(&elf.data, base + p);
            if (insn & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (insn & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let pc = text.sh_addr + p as u64;
                let tgt = (pc as i64 + imm * 4) as u64;
                for back in 1..=12usize {
                    if p >= back * 4 {
                        if let Some(w1) = decode_mov_w1_imm(r_u32(&elf.data, base + p - back * 4)) {
                            if (w1 as usize) < pool_span && by_off.contains_key(&(w1 as u16)) {
                                bl_targets.entry(tgt).or_default().push((pc, w1 as u16));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let (dec_va, dec_callsites) = bl_targets
        .into_iter()
        .max_by_key(|(_, v)| v.len())
        .unwrap_or((0x00031fa4, Vec::new()));

    // Group decrypted strings by FDE function
    let mut func_strs: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (call_va, off) in &dec_callsites {
        if let Some(f) = elf.find_func_by_va(*call_va) {
            if let Some(txt) = by_off.get(off) {
                let entry = func_strs.entry(f.start).or_default();
                if !entry.contains(txt) {
                    entry.push(txt.clone());
                }
            }
        }
    }

    // Auto-extract JNI methods (supports 24B standard & 32B versioned tables)
    let (jni_table_va, jni_stride, jni_tbl) = extract_qimei_jni_table(elf, jni_table_opt);
    let qimei_cls = find_qimei_class_name(elf, &pool_strs);
    let qimei_cls_prefix = qimei_cls.replace('/', "_");
    let onload_va = elf
        .symbols
        .iter()
        .find(|s| s.name == "JNI_OnLoad" && s.value != 0)
        .map(|s| s.value)
        .unwrap_or(0);

    // Build semantic function names for stripped functions
    let mut recon: BTreeMap<u64, (String, String)> = BTreeMap::new();
    if onload_va != 0 {
        recon.insert(
            onload_va,
            ("JNI_OnLoad".into(), "动态注册并初始化 QIMEI 运行时".into()),
        );
    }
    // Only apply known Calabiyau-specific offset hints when binary matches libtdmqimei.so layout
    if onload_va == 0x0002306c {
        recon.insert(
            0x00022f40,
            (
                "qimei_jni_init_dispatch".into(),
                "调用 sub_32650/sub_32B0C/sub_8995C 注册 18 个 JNI 方法".into(),
            ),
        );
        recon.insert(
            0x00032650,
            (
                "get_jnienv_checked".into(),
                "向 JavaVM 试探 GetEnv 1.4/1.6/1.2/1.1".into(),
            ),
        );
        recon.insert(
            0x00032b0c,
            (
                "set_global_jnienv".into(),
                "缓存 JavaEnv* 至 qword_B8E98".into(),
            ),
        );
        recon.insert(
            0x0008995c,
            (
                "register_U_natives".into(),
                "解密串池后动态注册 com/tencent/tdm/qimei/uin/U 全部本地方法".into(),
            ),
        );
        recon.insert(
            0x00089580,
            (
                "check_U_u_artMethod_hook".into(),
                "校验 U.u()L... 是否存在 ART Method Hook".into(),
            ),
        );
        recon.insert(
            0x00039068,
            (
                "RegisterNatives_versioned".into(),
                "逐项比对 mnav()I 版本号并调 JNI RegisterNatives".into(),
            ),
        );
        recon.insert(
            0x00031de4,
            (
                "init_rodata_string_pool".into(),
                "malloc(0x264B) 并拷贝 .rodata 字符串密文池至堆区".into(),
            ),
        );
        recon.insert(
            0x0007a5d0,
            (
                "qimei_unified_collector_dispatch".into(),
                "49.9 KB OLLVM+MBA 核心调度器（按模式 0/1/3/6/7 执行设备采集与指纹生成）".into(),
            ),
        );
        recon.insert(
            0x0006f290,
            (
                "qimei_protobuf_or_report_packer".into(),
                "28.7 KB OLLVM 核心序列化/数据打包函数".into(),
            ),
        );
        recon.insert(
            0x00060834,
            (
                "qimei_protobuf_varint_encoder".into(),
                "14.0 KB OLLVM Varint 编码写入器".into(),
            ),
        );
    }
    recon.insert(
        dec_va,
        (
            "decrypt_rodata_pool_str".into(),
            format!(
                "变步长密钥 (+0x53) 解密 .rodata @ 0x{:08x} 字符串池",
                pool_va
            ),
        ),
    );

    for j in &jni_tbl {
        let extra = if jni_stride == 32 {
            format!(" (ver_flag={})", j.flag)
        } else {
            String::new()
        };
        recon.insert(
            j.fn_va,
            (
                format!("Java_{}_{}", qimei_cls_prefix, j.name),
                format!("动态注册 JNI 方法 U.{}{}{}", j.name, j.sig, extra),
            ),
        );
    }
    for s in &syscalls {
        recon.entry(s.func_va).or_insert_with(|| {
            (
                format!("sys_{}_{:x}", s.sys_name, s.func_va),
                format!(
                    "ARM64 直调系统调用 SVC #0 (X8={}, {}) 绕过 libc Hook",
                    s.nr, s.sys_name
                ),
            )
        });
    }
    // Auto-name stripped functions from their decrypted pool strings!
    for (&fva, strs) in &func_strs {
        if recon.contains_key(&fva) {
            continue;
        }
        let joined = strs.join(" | ");
        let auto_nm = if joined.contains("ro.genymotion.version") || joined.contains("persist.vmos")
        {
            format!("qimei_probe_sysprop_emulator_{:05x}", fva)
        } else if joined.contains("MSDKLogin") || joined.contains("qqOpenId") {
            format!("qimei_collect_tencent_accounts_{:05x}", fva)
        } else if joined.contains("locksettings.db") || joined.contains("/data/system/") {
            format!("qimei_collect_sysfile_inodes_{:05x}", fva)
        } else if joined.contains("microvirt") || joined.contains("virtio_net") {
            format!("qimei_check_emulator_artifacts_{:05x}", fva)
        } else if joined.contains("/magisk/.core") || joined.contains("/su/bin/") {
            format!("qimei_check_root_su_paths_{:05x}", fva)
        } else if joined.contains("libepic.so") || joined.contains("xposed") {
            format!("qimei_check_xposed_maps_{:05x}", fva)
        } else if joined.contains("/proc/self/maps") {
            format!("qimei_scan_proc_self_maps_{:05x}", fva)
        } else if joined.contains("AccessibilityManager") {
            format!("qimei_check_accessibility_and_window_{:05x}", fva)
        } else if joined.contains("mInstrumentation") || joined.contains("mCallback") {
            format!("qimei_check_instrumentation_hook_{:05x}", fva)
        } else if joined.contains("artMethod") {
            format!("qimei_check_art_method_hook_{:05x}", fva)
        } else if joined.contains("Ql9nXK6f") {
            format!("qimei_rsa_pubkey_and_md5_init_{:05x}", fva)
        } else if joined.contains("Settings$Secure") || joined.contains("android_id") {
            format!("qimei_read_android_id_{:05x}", fva)
        } else if joined.contains("tun0") || joined.contains("socksProxyHost") {
            format!("qimei_check_vpn_proxy_{:05x}", fva)
        } else if joined.contains("/.magisk/") {
            format!("qimei_check_magisk_mount_{:05x}", fva)
        } else if joined.contains("__system_property_read") {
            format!("qimei_resolve_libc_sysprop_{:05x}", fva)
        } else {
            format!("qimei_logic_{:05x}", fva)
        };
        let preview: String = strs
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join("`, `");
        recon.insert(fva, (auto_nm, format!("引用加密串: `{}`", preview)));
    }

    // Compute live protection tag breakdown from .eh_frame
    let mut cff_count = 0usize;
    let mut cff_mba_count = 0usize;
    let mut mba_count = 0usize;
    let mut max_cff: Option<(u64, u64, usize, usize)> = None;
    for f in &elf.fdes {
        let p = profile_func(elf, f, &plt_map, &[]);
        match p.tag {
            "OLLVM_CFF" => cff_count += 1,
            "OLLVM_CFF+MBA" => cff_mba_count += 1,
            "MBA_OBF" => mba_count += 1,
            _ => {}
        }
        if p.tag.contains("CFF") {
            let replace = max_cff.map(|m| f.size > m.1).unwrap_or(true);
            if replace {
                max_cff = Some((f.start, f.size, p.cff_state_cmps, p.mba_hits));
            }
        }
    }

    if let Some(f_path) = funcs_out {
        let mut md = String::new();
        md.push_str(&format!(
            "# `{}` 全部命名函数与符号清单（含动态 JNI / 串池与 Syscall 重建）\n\n",
            elf_name
        ));
        md.push_str(&format!(
            "- `.dynsym` 显式导出函数：**1** 个 (`JNI_OnLoad @ 0x{:08x}`)\n- 动态注册 JNI 方法 (`{}`)：**{}** 个（表地址 `0x{:08x}`，步长 **{} B**）\n- 直调系统调用 (`SVC #0`)：**{}** 个\n- 基于 `.rodata` 加密串池逆向自动命名函数：**{}** 个\n- `.eh_frame` 总函数 FDE：**{}** 个（含 OLLVM CFF **{}**、CFF+MBA **{}**、MBA **{}**）\n\n---\n\n",
            onload_va, qimei_cls, jni_tbl.len(), jni_table_va, jni_stride, syscalls.len(), recon.len(), elf.fdes.len(), cff_count, cff_mba_count, mba_count
        ));

        md.push_str(&format!(
            "## 一、动态 `RegisterNatives` 完整方法表 (`{}`, `0x{:08x}`, stride={} B)\n\n",
            qimei_cls, jni_table_va, jni_stride
        ));
        if jni_stride == 32 {
            md.push_str("| # | 方法名 | JNI 签名 | 函数 VA | Size (B) | 保护标签 | 版本标志 |\n|---:|---|---|---|---:|---|---:|\n");
        } else {
            md.push_str("| # | 方法名 | JNI 签名 | 函数 VA | Size (B) | 保护标签 |\n|---:|---|---|---|---:|---|\n");
        }
        for j in &jni_tbl {
            let fde = elf.find_func_by_va(j.fn_va).cloned().unwrap_or(FdeFunc {
                start: j.fn_va,
                end: j.fn_va + 8,
                size: 8,
            });
            let tag = profile_func(elf, &fde, &plt_map, &[]).tag;
            if jni_stride == 32 {
                md.push_str(&format!(
                    "| {} | `{}` | `{}` | `0x{:08x}` | {} | `{}` | {} |\n",
                    j.index + 1,
                    j.name,
                    j.sig,
                    j.fn_va,
                    fde.size,
                    tag,
                    j.flag
                ));
            } else {
                md.push_str(&format!(
                    "| {} | `{}` | `{}` | `0x{:08x}` | {} | `{}` |\n",
                    j.index + 1,
                    j.name,
                    j.sig,
                    j.fn_va,
                    fde.size,
                    tag
                ));
            }
        }

        md.push_str("\n---\n\n## 二、直调 Linux ARM64 系统调用 (`SVC #0`)\n\n");
        md.push_str(
            "| SVC 指令 VA | 所属函数 VA | Syscall 号 | 系统调用名 |\n|---|---|---:|---|\n",
        );
        for s in &syscalls {
            md.push_str(&format!(
                "| `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n",
                s.insn_va, s.func_va, s.nr, s.sys_name
            ));
        }

        md.push_str(&format!(
            "\n---\n\n## 三、逆向还原全量命名函数索引（{} 个）\n\n",
            recon.len()
        ));
        md.push_str(
            "| # | VA | Size (B) | 保护标签 | 还原命名 | 职能摘要 |\n|---:|---|---:|---|---|---|\n",
        );
        for (i, (&va, (nm, desc))) in recon.iter().enumerate() {
            let fde = elf.find_func_by_va(va).cloned().unwrap_or(FdeFunc {
                start: va,
                end: va,
                size: 0,
            });
            let tag = profile_func(elf, &fde, &plt_map, &[]).tag;
            md.push_str(&format!(
                "| {} | `0x{:08x}` | {} | `{}` | `{}` | {} |\n",
                i + 1,
                va,
                fde.size,
                tag,
                nm,
                desc.replace('|', "\\|")
            ));
        }

        let imports: Vec<_> = elf
            .symbols
            .iter()
            .filter(|s| s.shndx == 0 || s.value == 0)
            .collect();
        md.push_str(&format!(
            "\n---\n\n## 四、`.init_array`（{} 个）与 `.dynsym` 导入符号（{} 个）\n\n",
            elf.parse_init_array().len(),
            imports.len()
        ));
        md.push_str("| # | Slot VA | Target VA | Size (B) |\n|---:|---|---|---:|\n");
        for (i, (slot, tgt)) in elf.parse_init_array().iter().enumerate() {
            let sz = elf.find_func_by_va(*tgt).map(|f| f.size).unwrap_or(0);
            md.push_str(&format!(
                "| {} | `0x{:08x}` | `0x{:08x}` | {} |\n",
                i, slot, tgt, sz
            ));
        }
        md.push_str("\n| # | PLT VA | 导入符号 |\n|---:|---|---|\n");
        let mut sym_to_plt: BTreeMap<&str, u64> = BTreeMap::new();
        for (&pva, nm) in &plt_map {
            sym_to_plt.insert(nm.as_str(), pva);
        }
        for (i, s) in imports.iter().enumerate() {
            let pstr = sym_to_plt
                .get(s.name.as_str())
                .map(|v| format!("`0x{:08x}`", v))
                .unwrap_or_else(|| "—".into());
            md.push_str(&format!("| {} | {} | `{}` |\n", i + 1, pstr, s.name));
        }

        crate::cli::write_out_checked(
            Some(f_path),
            &md,
            &format!(
                "Wrote qimei named functions list ({} reconstructed) -> {}",
                recon.len(),
                f_path
            ),
        )?;
    }

    if let Some(rp) = report_out {
        let mut rep = String::new();
        rep.push_str(&format!(
            "# `{}` 反混淆、串池全解密与深度分析报告\n\n",
            elf_name
        ));
        rep.push_str("## 一、加壳与混淆特征总结\n\n");
        let max_desc = if let Some((mva, msz, mcmp, mmba)) = max_cff {
            format!("最大函数 `0x{:08x}` 达 {} B、含 {} 个状态比较和 {} 处 MBA，可用 `tersafe-re deflatten` 还原 CFG", mva, msz, mcmp, mmba)
        } else {
            "未检测到大型 CFF 调度器".to_string()
        };
        let onload_tag = elf
            .find_func_by_va(onload_va)
            .map(|f| profile_func(elf, f, &plt_map, &[]).tag)
            .unwrap_or("UNKNOWN");
        rep.push_str(&format!(
            "- **代码混淆（OLLVM Control Flow Flattening + MBA）**：在 {} 个 `.eh_frame` 函数中包含 **{}** 个纯 CFF、**{}** 个 CFF+MBA、**{}** 个 MBA（{}），以及 **{}** 个内联 `SVC #0` 绕过 libc Hook。\n",
            elf.fdes.len(), cff_count, cff_mba_count, mba_count, max_desc, syscalls.len()
        ));
        rep.push_str(&format!(
            "- **符号隐藏**：`.dynsym` 仅导出 `JNI_OnLoad @ 0x{:08x}`（保护标签 `{}`），运行期通过注册表 `0x{:08x}`（步长 {} B）动态注册 `{}` 的 **{}** 个方法，另额外探测 `U.u()` 的 `Executable.artMethod` 防反射 Hook。\n",
            onload_va, onload_tag, jni_table_va, jni_stride, qimei_cls, jni_tbl.len()
        ));
        rep.push_str(&format!(
            "- **高熵加密串池（`.rodata @ 0x{:08x}`, 跨度 {} B）**：采用变步长单字节滚动异或算法：`out[i] = data[i] ^ ((key + i * 83) & 0xFF)`（解密器位于 `0x{:08x}`，全库共 **{}** 处 `BL` 引用），并在首次解密后覆写堆缓存并将 2B 长度头置零实现惰性缓存。\n\n",
            pool_va, pool_span, dec_va, dec_callsites.len()
        ));

        rep.push_str("## 二、静态识别加密字符串全量解密表（共 ");
        rep.push_str(&format!("{} 条）\n\n", pool_strs.len()));
        rep.push_str("| Pool Offset | Len | Init Key | 明文字符串 |\n|---|---:|---|---|\n");
        for p in &pool_strs {
            let esc = p
                .text
                .replace('|', "\\|")
                .replace('\n', "\\n")
                .replace('\t', "\\t");
            rep.push_str(&format!(
                "| `0x{:04x}` ({}) | {} | `0x{:02x}` | `{}` |\n",
                p.offset, p.offset, p.len, p.key, esc
            ));
        }
        crate::cli::write_out_checked(
            Some(rp),
            &rep,
            &format!(
                "Wrote qimei full decrypted report ({} strings, {} syscalls) -> {}",
                pool_strs.len(),
                syscalls.len(),
                rp
            ),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Section;

    #[test]
    fn test_arm64_syscall_name_lookup() {
        assert_eq!(arm64_syscall_name(56), "openat");
        assert_eq!(arm64_syscall_name(117), "ptrace");
        assert_eq!(arm64_syscall_name(279), "memfd_create");
        assert_eq!(arm64_syscall_name(439), "faccessat2");
        assert_eq!(arm64_syscall_name(9999), "sys_unknown");
    }

    #[test]
    fn test_scan_direct_syscalls_extracts_mov_x8_and_w8() {
        let mut raw = Vec::new();
        // MOVZ X8, #56 (0xD2800708); SVC #0 (0xD4000001); RET (0xD65F03C0)
        raw.extend_from_slice(&0xD280_0708u32.to_le_bytes());
        raw.extend_from_slice(&0xD400_0001u32.to_le_bytes());
        raw.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // MOVZ W8, #117 (0x52800EA8); SVC #0 (0xD4000001); RET
        raw.extend_from_slice(&0x5280_0EA8u32.to_le_bytes());
        raw.extend_from_slice(&0xD400_0001u32.to_le_bytes());
        raw.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());

        let elf = Elf64::from_raw_arm64(raw, 0x20_0000).expect("raw arm64");
        let hits = scan_direct_syscalls(&elf);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].nr, 56);
        assert_eq!(hits[0].sys_name, "openat");
        assert_eq!(hits[1].nr, 117);
        assert_eq!(hits[1].sys_name, "ptrace");
    }

    #[test]
    fn test_decrypt_qimei_pool_rolling_add_83() {
        let mut ro_blob = Vec::new();
        for idx in 0..52u8 {
            let plain = format!("/proc/self/qimei_{:02}\0", idx);
            let pb = plain.as_bytes();
            let key = 0x35u8.wrapping_add(idx);
            ro_blob.extend_from_slice(&(pb.len() as u16).to_le_bytes());
            ro_blob.push(key);
            for (j, &b) in pb.iter().enumerate() {
                ro_blob.push(b ^ key.wrapping_add((j as u8).wrapping_mul(83)));
            }
        }
        let ro_len = ro_blob.len() as u64;
        let elf = Elf64::synthetic_for_test(
            ro_blob,
            vec![Section {
                name: ".rodata".into(),
                sh_type: 1,
                sh_addr: 0x1000,
                sh_offset: 0,
                sh_size: ro_len,
                sh_link: 0,
                sh_entsize: 0,
            }],
            Vec::new(),
            Vec::new(),
        );
        let (pva, _span, strs) = decrypt_qimei_pool(&elf, Some(0x1000)).expect("qimei pool");
        assert_eq!(pva, 0x1000);
        assert_eq!(strs.len(), 52);
        assert_eq!(strs[0].text, "/proc/self/qimei_00");
        assert_eq!(strs[51].text, "/proc/self/qimei_51");
    }
}
