//! Pure-Rust security/anti-cheat detection function scanner & IDA 9.x annotator.
//!
//! Combines:
//! - ACE 100-decryptor string pool (`strings.rs`)
//! - libtprt 100-handler rolling-XOR string pool (`tprt_strings.rs`)
//! - QIMEI `+0x53` rolling-XOR string pool (`qimei.rs`) with callsite `w0/w1` backtracking
//! - Static `.data` single-byte XOR loop solver (covers `tencent*` style decryptors)
//! - Static `.rodata`/`.data` ADRP+ADD plaintext string references
//! - Direct `SVC #0` syscalls, sensitive PLT imports, and direct `BL` caller/callee graph
//! - 8-category classification with false-positive guards (e.g. `"Friday"` != `"frida"`)

use crate::arm64::{decode_b_bl_target, decode_bitmask_imm};
use crate::devirt::find_plt_targets;
use crate::elf::{r_u32, Elf64};
use crate::qimei::{decrypt_qimei_pool, scan_direct_syscalls, SyscallHit};
use crate::strings::{decode_adrp_page, find_all_decryptors, scan_and_decrypt_all};
use crate::tprt_strings::{auto_locate_tprt_pool, decrypt_tprt_pool};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const CAT_FRIDA: &str = "Anti-Frida / Hook / Zygisk";
pub const CAT_DEBUG: &str = "Anti-Debug / Ptrace / Seccomp";
pub const CAT_ROOT: &str = "Anti-Root / Magisk / SELinux";
pub const CAT_EMU: &str = "Anti-Emulator / CloudPhone / ExaGear";
pub const CAT_MULTI: &str = "Anti-MultiApp / VirtualSpace";
pub const CAT_INTEG: &str = "APK Integrity / Signature / ClassLoader";
pub const CAT_PROC: &str = "Proc / Maps / Inotify / Env";
pub const CAT_CHEAT: &str = "Anti-Cheat / Switch / Report / Kill-SVC";

#[derive(Debug, Clone, Default)]
pub struct DetectOptions {
    pub tprt_disp: Option<u64>,
    pub tprt_pool: Option<u64>,
    pub tprt_table: Option<u64>,
    pub qimei_pool: Option<u64>,
    pub extra_va_strings: BTreeMap<u64, String>,
    pub extra_ptr_strings: BTreeMap<u64, String>,
}

#[derive(Debug, Clone)]
pub struct DetectionFunc {
    pub va: u64,
    pub size: u64,
    pub export_name: String,
    pub suggested_name: String,
    pub categories: Vec<&'static str>,
    pub matched_strings: BTreeMap<&'static str, Vec<String>>,
    pub svcs: Vec<(u64, u32, &'static str)>,
    pub sensitive_plts: Vec<String>,
    pub callers: Vec<u64>,
    pub callees_count: usize,
    pub score: usize,
}

#[derive(Debug, Clone)]
pub struct DetectReport {
    pub file_name: String,
    pub total_fdes: usize,
    pub total_svcs: usize,
    pub string_source: String,
    pub mapped_str_refs: usize,
    pub xor_data_strings: usize,
    pub category_counts: BTreeMap<&'static str, usize>,
    pub functions: Vec<DetectionFunc>,
    pub all_svcs: Vec<SyscallHit>,
}

fn is_word_boundary_byte(b: u8) -> bool {
    !b.is_ascii_alphanumeric() && b != b'_'
}

fn contains_token_ci(hay: &str, needle: &str) -> bool {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let mut i = 0usize;
    while i + n.len() <= h.len() {
        let mut ok = true;
        for j in 0..n.len() {
            if !h[i + j].eq_ignore_ascii_case(&n[j]) {
                ok = false;
                break;
            }
        }
        if ok {
            let left_ok = i == 0 || is_word_boundary_byte(h[i - 1]);
            let right_ok = i + n.len() == h.len() || is_word_boundary_byte(h[i + n.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Guard against common false positives such as "Friday" matching "frida".
fn contains_frida_ci(s: &str) -> bool {
    let sl = s.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = sl[pos..].find("frida") {
        let idx = pos + rel;
        let after = sl.as_bytes().get(idx + 5).copied();
        // Exclude English weekday "friday"
        if after != Some(b'y') {
            return true;
        }
        pos = idx + 5;
    }
    false
}

pub fn classify_string(s: &str) -> Vec<&'static str> {
    let sl = s.to_ascii_lowercase();
    let mut out = Vec::new();

    // 1. Anti-Frida / Hook / Zygisk
    let frida_sub = [
        "gum-js-loop",
        "pool-frida",
        "linjector",
        "xposed",
        "edxposed",
        "lsposed",
        "substrate",
        "sandhook",
        "dobby",
        "shadowhook",
        "bytehook",
        "xhook",
        "got_hook",
        "inline_hook",
        "inlinehook",
        "elf_hook",
        "artmethod",
        "hookapplication",
        "pmshook",
        "cloudinject",
        "fucksign",
        "zygisk",
        "riru_lsposed",
        "anti_hook",
        "anti_frida",
        "anti_xposed",
        "anti_substrate",
        "anti_taichi",
        "libepic.so",
        "dexfile4open",
        "dexfile10open",
        "openmemory",
        "_zn3art9artmethod12prettymethod",
    ];
    if contains_frida_ci(&sl) || frida_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_FRIDA);
    }

    // 2. Anti-Debug / Ptrace / Seccomp
    let dbg_sub = [
        "tracerpid",
        "ptrace",
        "debugger",
        "isdebuggerconnected",
        "android:debuggable",
        "ro.debuggable",
        "android_server",
        "ida_server",
        "anti_ida",
        "seccomp",
        "anti_debug",
        "anti_profiler",
        "tracer_cracked",
        "libjdwp.so",
        "adb_enabled",
        "service.adb.",
        "android.host.adb",
        "development_settings_enabled",
        "/proc/self/wchan",
    ];
    if dbg_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_DEBUG);
    }

    // 3. Anti-Root / Magisk / SELinux
    let root_sub = [
        "magisk",
        "supersu",
        "superuser",
        "/su/bin",
        "/system/xbin/su",
        "/system/bin/su",
        "/sbin/su",
        "kernelsu",
        "framaroot",
        "kingroot",
        "kingo.root",
        "daemonsu",
        "we-need-root",
        "anti_root",
        "su.white_list",
        "vmos.root.enable",
        "root_manage.enable",
        "selinux",
        "test-keys",
    ];
    if root_sub.iter().any(|k| sl.contains(k)) || contains_token_ci(&sl, "su") {
        // Avoid triggering CAT_ROOT for bare short "su" unless it's a path-like token
        if root_sub.iter().any(|k| sl.contains(k))
            || sl == "su"
            || sl.starts_with("/su")
            || sl.ends_with("/su")
        {
            out.push(CAT_ROOT);
        }
    }

    // 4. Anti-Emulator / CloudPhone / ExaGear
    let emu_sub = [
        "emulator",
        "cloudphone",
        "cloud_phone",
        "exagear",
        "qemu",
        "goldfish",
        "ranchu",
        "genymotion",
        "bluestacks",
        "ldplayer",
        "ldappstore",
        "microvirt",
        "nemuvm",
        "droid4x",
        "ttvm",
        "androvm",
        "vbox",
        "virtualbox",
        "android_x86",
        "x86_64",
        "/system/framework/x86",
        "ro.x8.support",
        "x8.prop",
        "xcpuinfo",
        "virtio",
        "fake_token_sensor",
        "sensor_info_",
        "action_battery_changed",
        "batterymanager",
        "storage.cloud.model",
        "/lxc_container/",
        "/docker",
        "51mnq",
        "androws",
        "init.titan.sh",
    ];
    if emu_sub.iter().any(|k| sl.contains(k))
        || contains_token_ci(&sl, "nox")
        || contains_token_ci(&sl, "ourplayx86")
    {
        out.push(CAT_EMU);
    }

    // 5. Anti-MultiApp / VirtualSpace
    let multi_sub = [
        "anti_virapp",
        "dualaid",
        "excean",
        "weifx.wfx",
        "lbe.parallel",
        "lody.virtual",
        "qihoo.magic",
        "vmos.app",
        "vmos.pro",
        "dkplat",
        "virap2.s.dat",
        "user_tag",
        "force_usertag_scan",
        "va_sig",
        "va_ano.dat",
        "osimg/r/ot01",
        "vprom/sys/sys01",
        "/data/user/0/",
        "/data/data/%s",
        "info.red.virtual",
        "droidplugin",
    ];
    if multi_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_MULTI);
    }

    // 6. APK Integrity / Signature / ClassLoader
    let integ_sub = [
        "getpackageinfo",
        "signatures",
        "certificatefactory",
        "transaction_getpackageinfo",
        "get_signatures",
        "binder path:%s,cert:%s",
        "meta-inf",
        "base.odex.apk",
        "base.apk",
        "pathclassloader",
        "getclassloader",
        "attv_objvm",
        "attest_scan_objvm",
        "donot_delete_me",
        "apk_hash",
        "unpackerinfo",
        "vmp.xx.dat",
        "ace_shell_d",
    ];
    if integ_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_INTEG);
    }

    // 7. Proc / Maps / Inotify / Env
    let proc_sub = [
        "/proc/self/maps",
        "/proc/self/mountinfo",
        "/proc/self/mounts",
        "/proc/self/status",
        "/proc/%u/status",
        "/proc/self/cmdline",
        "/proc/%d/cmdline",
        "/proc/self/fd",
        "/proc/self/task",
        "/proc/self/oom_adj",
        "/proc/cpuinfo",
        "/proc/sys/fs/inotify",
        "/proc/sys/kernel/random/boot_id",
        "inotify",
        "ro.build.fingerprint",
        "android_id",
        "get_secure",
        "minstrumentation",
        "mcallback",
        "tun0",
        "ppp0",
        "http.proxyhost",
        "socksproxyhost",
        "accessibility_service",
        "__system_property_find",
        "__system_property_read",
        "setsecure",
    ];
    if proc_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_PROC);
    }

    // 8. Anti-Cheat / Switch / Report / Kill-SVC
    let cheat_sub = [
        "closeemulatorscan",
        "closecloudphonescan",
        "closeantiprofiler",
        "closeantiblackmodule",
        "closeusertagscan",
        "closedevinfocollect",
        "attunlock1",
        "attunlock3",
        "unlock_root",
        "anti_blackmodule",
        "anti_lose_jnienv",
        "frida_scan",
        "elf_hook_scan",
        "opcode_scan",
        "anoscan",
        "faketoken",
        "enable_gp7_exit_group",
        "vm_gp7service.img",
        "vm_gp7worker.img",
        "getsdkantidata",
        "anticheatexpert.com",
        "gamespeeder",
        "gamehelper",
        "game_cih",
        "gamecheater",
        "gamehacker",
        "luckypatcher",
        "mobileanjian",
        "cyjh.gundam",
        "scriptelf",
        "libtersafeupdate2.so",
        "mrpcs.data",
    ];
    if cheat_sub.iter().any(|k| sl.contains(k)) {
        out.push(CAT_CHEAT);
    }

    out
}

fn is_sensitive_plt(name: &str) -> bool {
    matches!(
        name,
        "ptrace"
            | "inotify_init"
            | "inotify_init1"
            | "inotify_add_watch"
            | "dl_iterate_phdr"
            | "mincore"
            | "prctl"
            | "kill"
            | "tgkill"
            | "abort"
            | "syscall"
            | "popen"
            | "pclose"
            | "dlopen"
            | "dlsym"
            | "stat"
            | "lstat"
            | "statfs"
            | "access"
            | "readlink"
            | "opendir"
            | "readdir"
            | "mprotect"
            | "__system_property_get"
            | "__system_property_find"
            | "__system_property_read"
    )
}

fn resolve_imm_back(data: &[u8], sec_off: usize, idx_bytes: usize, reg: usize) -> Option<u64> {
    let mut movk: BTreeMap<u32, u64> = BTreeMap::new();
    let mut target_reg = reg;
    let steps = (idx_bytes / 4).min(18);
    for k in 1..=steps {
        let p = idx_bytes - k * 4;
        let w = r_u32(data, sec_off + p);
        // Stop at branch/ret unless target is callee-saved
        if ((w & 0xFC00_0000) == 0x9400_0000
            || (w & 0xFC00_0000) == 0x1400_0000
            || w == 0xD65F_03C0)
            && target_reg < 19
        {
            break;
        }
        let rd = (w & 0x1F) as usize;
        if rd != target_reg {
            continue;
        }
        if (w & 0x7F80_0000) == 0x5280_0000 {
            // MOVZ
            let hw = (w >> 21) & 3;
            let imm16 = ((w >> 5) & 0xFFFF) as u64;
            let mut v = imm16 << (hw * 16);
            for (&kh, &ki) in &movk {
                v = (v & !(0xFFFFu64 << (kh * 16))) | (ki << (kh * 16));
            }
            return Some(v);
        }
        if (w & 0x7F80_0000) == 0x7280_0000 {
            // MOVK
            let hw = (w >> 21) & 3;
            let imm16 = ((w >> 5) & 0xFFFF) as u64;
            movk.insert(hw, imm16);
            continue;
        }
        if (w & 0x7FE0_FFE0) == 0x2A00_03E0 {
            // ORR Wd, WZR, Wm (MOV reg, reg)
            let rm = ((w >> 16) & 0x1F) as usize;
            if rm == 31 {
                return Some(0);
            }
            target_reg = rm;
            continue;
        }
        break;
    }
    None
}

/// Statically recover simple single-byte XOR loops mutating `.data` (as used by `tencent*` stubs in `libtdmbeaconid.so`).
fn decrypt_simple_data_xor_loops(elf: &Elf64) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    let Some(data_sec) = elf.section(".data") else {
        return out;
    };
    let Some(text) = elf.section(".text") else {
        return out;
    };
    if data_sec.sh_type == 8 || data_sec.sh_size == 0 || data_sec.sh_size > 0x40000 {
        return out;
    }
    let d_va = data_sec.sh_addr;
    let d_off = data_sec.sh_offset as usize;
    let d_sz = data_sec.sh_size as usize;
    if d_off + d_sz > elf.data.len() {
        return out;
    }
    let mut work = elf.data[d_off..d_off + d_sz].to_vec();
    let t_off = text.sh_offset as usize;
    let t_va = text.sh_addr;
    let t_sz = text.sh_size as usize;

    let mut applied = 0usize;
    let mut p = 0usize;
    while p + 40 <= t_sz && t_off + p + 40 <= elf.data.len() {
        let w0 = r_u32(&elf.data, t_off + p);
        let w1 = r_u32(&elf.data, t_off + p + 4);
        // ADRP Xr, page; ADD Xr, Xr, #off
        if let Some(page) = decode_adrp_page(t_va + p as u64, w0) {
            let rd0 = w0 & 0x1F;
            if (w1 & 0xFF80_0000) == 0x9100_0000 && ((w1 >> 5) & 0x1F) == rd0 && (w1 & 0x1F) == rd0
            {
                let sh = if ((w1 >> 22) & 1) != 0 { 12 } else { 0 };
                let target_va = page + ((((w1 >> 10) & 0xFFF) as u64) << sh);
                if target_va >= d_va && target_va < d_va + data_sec.sh_size {
                    let mut key: Option<u8> = None;
                    let mut max_len: Option<usize> = None;
                    let mut has_ldrb = false;
                    let mut has_strb = false;
                    let mut key_regs: BTreeMap<usize, u8> = BTreeMap::new();
                    for j in 2..18usize {
                        if p + j * 4 + 4 > t_sz {
                            break;
                        }
                        let wi = r_u32(&elf.data, t_off + p + j * 4);
                        // MOVZ Wk, #imm16 (candidate key loaded into register)
                        if (wi & 0x7F80_0000) == 0x5280_0000 {
                            let kr = (wi & 0x1F) as usize;
                            let imm = (wi >> 5) & 0xFFFF;
                            if imm > 0 && imm < 0x100 {
                                key_regs.insert(kr, imm as u8);
                                if key.is_none() {
                                    key = Some(imm as u8);
                                }
                            }
                        }
                        // LDRB Wt, [Xn, Xm] (register offset): 0x3860_6800 with mask 0xFFE0_FC00
                        if (wi & 0xFFE0_FC00) == 0x3860_6800 {
                            has_ldrb = true;
                        }
                        // STRB Wt, [Xn, Xm] (register offset): 0x3820_6800 with mask 0xFFE0_FC00
                        if (wi & 0xFFE0_FC00) == 0x3820_6800 {
                            has_strb = true;
                        }
                        // CMP Xr/Wr, #imm12 -> SUBS XZR/WZR, Rn, #imm (0x7100_001F)
                        if (wi & 0x7F80_001F) == 0x7100_001F {
                            let imm = ((wi >> 10) & 0xFFF) as usize;
                            if (2..=512).contains(&imm) {
                                max_len = Some(imm);
                            }
                        }
                        // EOR Wd, Wn, #bitmask (immediate)
                        if (wi & 0xFF80_0000) == 0x5200_0000 {
                            let n = (wi >> 22) & 1;
                            let immr = (wi >> 16) & 0x3F;
                            let imms = (wi >> 10) & 0x3F;
                            if let Some(v) = decode_bitmask_imm(0, n, immr, imms) {
                                key = Some((v & 0xFF) as u8);
                            }
                        }
                        // EOR Wd, Wn, Wm (shifted register)
                        if (wi & 0x7F20_0000) == 0x4A00_0000 {
                            let rm = ((wi >> 16) & 0x1F) as usize;
                            let rn = ((wi >> 5) & 0x1F) as usize;
                            if let Some(&kv) = key_regs.get(&rm).or_else(|| key_regs.get(&rn)) {
                                key = Some(kv);
                            }
                        }
                        // Conditional branch ending the loop
                        if (wi & 0xFF00_0000) == 0x5400_0000 && has_ldrb && has_strb {
                            break;
                        }
                    }
                    if has_ldrb && has_strb {
                        if let Some(k) = key {
                            let off_in_data = (target_va - d_va) as usize;
                            let len = max_len.unwrap_or_else(|| {
                                let mut c = 0usize;
                                while off_in_data + c < work.len()
                                    && c < 256
                                    && work[off_in_data + c] != 0
                                {
                                    c += 1;
                                }
                                c
                            });
                            if len >= 2 && off_in_data + len <= work.len() {
                                let cand: Vec<u8> = work[off_in_data..off_in_data + len]
                                    .iter()
                                    .map(|&b| b ^ k)
                                    .collect();
                                let trimmed = if cand.last() == Some(&0) {
                                    &cand[..cand.len() - 1]
                                } else {
                                    &cand[..]
                                };
                                if trimmed.len() >= 2
                                    && trimmed.iter().all(|&b| (0x20..0x7F).contains(&b))
                                {
                                    for i in 0..len {
                                        work[off_in_data + i] ^= k;
                                    }
                                    out.insert(
                                        target_va,
                                        String::from_utf8_lossy(trimmed).into_owned(),
                                    );
                                    applied += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        p += 4;
    }
    let _ = applied;
    out
}

fn find_qimei_decryptor_va(elf: &Elf64, pool_va: u64) -> Option<u64> {
    // Heuristic: locate the most frequently BL'd function that references pool_va or has 200+ callers with (w0, w1) imm args
    let text = elf.section(".text")?;
    let t_off = text.sh_offset as usize;
    let t_va = text.sh_addr;
    let t_sz = text.sh_size as usize;
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut p = 0usize;
    while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
        let w = r_u32(&elf.data, t_off + p);
        if let Some((true, tgt)) = decode_b_bl_target(t_va + p as u64, w) {
            if tgt >= t_va && tgt < t_va + t_sz as u64 {
                *counts.entry(tgt).or_insert(0) += 1;
            }
        }
        p += 4;
    }
    let _ = pool_va;
    // Choose a high-frequency callee whose first 24 insns contain `sxtw` or pool ref patterns
    let mut cands: Vec<(usize, u64)> = counts.into_iter().map(|(v, c)| (c, v)).collect();
    cands.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
    for (cnt, va) in cands.into_iter().take(20) {
        if cnt < 40 {
            break;
        }
        if let Some(off) = elf.va_to_offset(va) {
            let lim = 40usize.min((elf.data.len().saturating_sub(off)) / 4);
            let mut has_sxtw = false;
            for i in 0..lim {
                let w = r_u32(&elf.data, off + i * 4);
                // SXTW Xd, Wn == SBFM Xd, Xn, #0, #31 -> 0x93407C00
                if (w & 0xFFFF_FC00) == 0x9340_7C00 {
                    has_sxtw = true;
                    break;
                }
            }
            if has_sxtw && cnt >= 100 {
                return Some(va);
            }
        }
    }
    None
}

fn suggest_func_name(
    va: u64,
    export_name: &str,
    cats: &[&'static str],
    matched: &BTreeMap<&'static str, Vec<String>>,
    svcs: &[(u64, u32, &'static str)],
) -> String {
    if !export_name.is_empty() {
        return export_name.to_string();
    }
    if svcs.iter().any(|x| x.2 == "exit_group") {
        return format!("kill_exit_group_{:x}", va);
    }
    if let Some(c0) = cats.first() {
        let prefix = match *c0 {
            CAT_FRIDA => "det_frida_hook",
            CAT_DEBUG => "det_antidebug",
            CAT_ROOT => "det_root_magisk",
            CAT_EMU => "det_emulator",
            CAT_MULTI => "det_multiapp",
            CAT_INTEG => "det_integrity",
            CAT_PROC => "det_proc_env",
            CAT_CHEAT => "det_anticheat",
            _ => "det_sec",
        };
        if let Some(list) = matched.get(c0) {
            if let Some(first) = list.first() {
                let slug: String = first
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(18)
                    .collect::<String>()
                    .to_ascii_lowercase();
                if !slug.is_empty() {
                    return format!("{}_{}_{:x}", prefix, slug, va);
                }
            }
        }
        return format!("{}_{:x}", prefix, va);
    }
    format!("det_svc_{:x}", va)
}

pub fn scan_detection_functions(
    elf: &Elf64,
    file_name: &str,
    opts: &DetectOptions,
) -> DetectReport {
    let plt_map = find_plt_targets(elf);
    let all_svcs = scan_direct_syscalls(elf);

    let mut func_strings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut string_source = "rodata_plaintext".to_string();
    let mut mapped_str_refs = 0usize;

    // Strategy 1: ACE 100-decryptor string pool (libtersafe.so style)
    let (ace_pool, ace_decs) = find_all_decryptors(elf);
    if let Some(pva) = ace_pool {
        if ace_decs.len() >= 20 {
            let (refs, _wrappers) = scan_and_decrypt_all(elf, pva, &ace_decs);
            for r in &refs {
                if r.checksum_ok {
                    let fva = elf
                        .find_func_by_va(r.call_va)
                        .map(|f| f.start)
                        .unwrap_or(r.call_va);
                    func_strings.entry(fva).or_default().push(r.text.clone());
                    mapped_str_refs += 1;
                }
            }
            string_source = format!("ace_pool(0x{:08x}, {} decryptors)", pva, ace_decs.len());
        }
    }

    // Strategy 2: libtprt 100-handler pool (auto-located via magic 0x51eb851f or explicit options)
    if mapped_str_refs == 0 {
        let tprt_params = match (opts.tprt_disp, opts.tprt_pool, opts.tprt_table) {
            (Some(d), Some(p), Some(t)) => Some((d, p, t)),
            _ => auto_locate_tprt_pool(elf).map(|(auto_d, auto_p, _auto_c, auto_t)| {
                (
                    opts.tprt_disp.unwrap_or(auto_d),
                    opts.tprt_pool.unwrap_or(auto_p),
                    opts.tprt_table.unwrap_or(auto_t),
                )
            }),
        };
        if let Some((disp, pool, table)) = tprt_params {
            if let Ok(res) = decrypt_tprt_pool(elf, disp, pool, table) {
                for (sid, txt) in &res.entries {
                    if let Some(calls) = res.id_to_calls.get(sid) {
                        for &cva in calls {
                            let fva = elf.find_func_by_va(cva).map(|f| f.start).unwrap_or(cva);
                            func_strings.entry(fva).or_default().push(txt.clone());
                            mapped_str_refs += 1;
                        }
                    }
                }
                string_source = format!(
                    "tprt_pool(disp=0x{:08x}, {} strings)",
                    disp,
                    res.entries.len()
                );
            }
        }
    }

    // Strategy 3: QIMEI `+0x53` rolling-XOR pool (auto-detect or explicit --qimei-pool)
    if mapped_str_refs == 0 {
        if let Some((pool_va, _span, entries)) = decrypt_qimei_pool(elf, opts.qimei_pool) {
            let mut off_to_txt: BTreeMap<u32, String> = BTreeMap::new();
            let mut key_off_to_txt: BTreeMap<u32, String> = BTreeMap::new();
            for (idx, e) in entries.iter().enumerate() {
                key_off_to_txt.insert(e.offset as u32, e.text.clone());
                let w0 = (e.offset as u32).saturating_sub((idx as u32) * 3);
                off_to_txt.insert(w0, e.text.clone());
            }
            if let Some(dec_va) = find_qimei_decryptor_va(elf, pool_va) {
                if let Some(text) = elf.section(".text") {
                    let t_off = text.sh_offset as usize;
                    let t_va = text.sh_addr;
                    let t_sz = text.sh_size as usize;
                    let mut p = 0usize;
                    while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
                        let w = r_u32(&elf.data, t_off + p);
                        let pc = t_va + p as u64;
                        if let Some((true, tgt)) = decode_b_bl_target(pc, w) {
                            if tgt == dec_va {
                                let w1 = resolve_imm_back(&elf.data, t_off, p, 1).map(|v| v as u32);
                                let w0 = resolve_imm_back(&elf.data, t_off, p, 0).map(|v| v as u32);
                                let matched = w1
                                    .and_then(|k| key_off_to_txt.get(&k))
                                    .or_else(|| w0.and_then(|k| off_to_txt.get(&k)));
                                if let Some(s) = matched {
                                    let fva =
                                        elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                                    func_strings.entry(fva).or_default().push(s.clone());
                                    mapped_str_refs += 1;
                                }
                            }
                        }
                        p += 4;
                    }
                }
                string_source = format!(
                    "qimei_pool(0x{:08x}, dec=0x{:08x}, {} entries)",
                    pool_va,
                    dec_va,
                    entries.len()
                );
            }
        }
    }

    // Strategy 4: Rebuilt `ObjVM` inner second-layer rolling-XOR (`0x88 / +4`) string pool
    if mapped_str_refs == 0 {
        let inner = crate::objvm_audit::scan_inner_objvm_xor_pool(elf);
        if !inner.callsites.is_empty() {
            for cs in &inner.callsites {
                let fva = elf
                    .find_func_by_va(cs.call_va)
                    .map(|f| f.start)
                    .unwrap_or(cs.func_va);
                func_strings.entry(fva).or_default().push(cs.text.clone());
                mapped_str_refs += 1;
            }
            string_source = format!(
                "objvm_inner_xor_pool(base=0x{:06x}, {} strings, {} refs)",
                inner.pool_base_va.unwrap_or(0),
                inner.strings.len(),
                inner.callsites.len()
            );
        }
    }

    // Always supplement with `.data` single-byte XOR loop solver, Themis pool, Unicorn `.init_array` strings, and `.rodata`/`.data` refs
    let mut xor_data = decrypt_simple_data_xor_loops(elf);
    let themis_map = crate::themis::decrypt_themis_strings(elf);
    let themis_count = themis_map.len();
    for (va, item) in themis_map {
        xor_data.entry(va).or_insert(item.text);
    }
    let init_dyn_count = opts.extra_va_strings.len();
    for (va, txt) in &opts.extra_va_strings {
        xor_data.entry(*va).or_insert_with(|| txt.clone());
    }
    let xor_data_strings = xor_data.len();

    let mut func_plts: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    let mut callers_map: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut callees_map: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();

    for (t_va, t_off, t_sz) in elf.exec_ranges() {
        let mut pages = [None::<u64>; 32];
        let mut p = 0usize;
        while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
            let w = r_u32(&elf.data, t_off + p);
            let pc = t_va + p as u64;
            if let Some(page) = decode_adrp_page(pc, w) {
                pages[(w & 0x1F) as usize] = Some(page);
            } else if (w & 0xFF80_0000) == 0x9100_0000 {
                let rn = ((w >> 5) & 0x1F) as usize;
                let rd = (w & 0x1F) as usize;
                if let Some(page) = pages[rn] {
                    let sh = if ((w >> 22) & 1) != 0 { 12 } else { 0 };
                    let va = page + ((((w >> 10) & 0xFFF) as u64) << sh);
                    if let Some(xs) = xor_data.get(&va) {
                        let fva = elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                        func_strings.entry(fva).or_default().push(xs.clone());
                        mapped_str_refs += 1;
                    } else if let Some(ps) = opts.extra_ptr_strings.get(&va) {
                        let fva = elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                        func_strings.entry(fva).or_default().push(ps.clone());
                        mapped_str_refs += 1;
                    } else if let Some(s) = elf.va_to_offset(va).and_then(|_| {
                        let c = elf.read_cstr_va(va);
                        if c.len() >= 4
                            && c.len() <= 160
                            && c.bytes().all(|b| (0x20..0x7F).contains(&b))
                        {
                            Some(c)
                        } else {
                            None
                        }
                    }) {
                        let fva = elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                        func_strings.entry(fva).or_default().push(s);
                    }
                    if rd == rn {
                        pages[rn] = None;
                    }
                }
            } else if (w & 0xFFC0_0000) == 0xF940_0000 {
                // LDR Xd, [Xn, #uimm*8] — resolve `.bss`/`.data` global `const char*` string pointers!
                let rn = ((w >> 5) & 0x1F) as usize;
                let rd = (w & 0x1F) as usize;
                if let Some(page) = pages[rn] {
                    let slot_va = page + ((((w >> 10) & 0xFFF) as u64) * 8);
                    if let Some(ps) = opts.extra_ptr_strings.get(&slot_va) {
                        let fva = elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                        func_strings.entry(fva).or_default().push(ps.clone());
                        mapped_str_refs += 1;
                    } else if elf.va_to_offset(slot_va).is_some()
                        || elf.rela_relative.contains_key(&slot_va)
                    {
                        let tva = elf.read_ptr_resolved(slot_va);
                        if let Some(xs) = xor_data.get(&tva) {
                            let fva = elf.find_func_by_va(pc).map(|f| f.start).unwrap_or(pc);
                            func_strings.entry(fva).or_default().push(xs.clone());
                            mapped_str_refs += 1;
                        }
                    }
                    if rd == rn {
                        pages[rn] = None;
                    }
                }
            } else if let Some((is_bl, tgt)) = decode_b_bl_target(pc, w) {
                let fva = elf.find_func_by_va(pc).map(|f| f.start);
                if let Some(pname) = plt_map.get(&tgt) {
                    if let Some(fv) = fva {
                        if is_sensitive_plt(pname) {
                            func_plts.entry(fv).or_default().insert(pname.clone());
                        }
                    }
                } else if is_bl {
                    if let Some(fv) = fva {
                        callees_map.entry(fv).or_default().insert(tgt);
                        callers_map.entry(tgt).or_default().insert(fv);
                    }
                }
            }
            p += 4;
        }
    }

    if init_dyn_count > 0 && string_source == "rodata_plaintext" {
        string_source = format!(
            "unicorn_init_datadiv({} strings, {} ptrs)",
            init_dyn_count,
            opts.extra_ptr_strings.len()
        );
    } else if themis_count > 0 && string_source == "rodata_plaintext" {
        string_source = format!("themis_cipher_pool({} strings)", themis_count);
    } else if xor_data_strings > 0 && string_source == "rodata_plaintext" {
        string_source = format!("data_xor_loops({} strings)", xor_data_strings);
    }

    // Group SVCs by enclosing function
    let mut func_svcs: BTreeMap<u64, Vec<(u64, u32, &'static str)>> = BTreeMap::new();
    for s in &all_svcs {
        func_svcs
            .entry(s.func_va)
            .or_default()
            .push((s.insn_va, s.nr, s.sys_name));
    }

    // Collect candidate function VAs
    let mut cand_vas: BTreeSet<u64> = BTreeSet::new();
    cand_vas.extend(func_strings.keys().copied());
    cand_vas.extend(func_svcs.keys().copied());
    for (&fva, plts) in &func_plts {
        if plts.iter().any(|p| {
            matches!(
                p.as_str(),
                "ptrace"
                    | "inotify_init"
                    | "inotify_init1"
                    | "inotify_add_watch"
                    | "dl_iterate_phdr"
                    | "mincore"
                    | "popen"
            )
        }) {
            cand_vas.insert(fva);
        }
    }

    let mut cat_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut functions = Vec::new();

    for fva in cand_vas {
        let fsize = elf
            .find_func_by_va(fva)
            .filter(|f| f.start == fva)
            .map(|f| f.size)
            .unwrap_or(0);
        let export_name = elf.addr_to_name.get(&fva).cloned().unwrap_or_default();

        let mut seen_s = BTreeSet::new();
        let mut uniq_s = Vec::new();
        if let Some(list) = func_strings.get(&fva) {
            for s in list {
                if seen_s.insert(s.clone()) {
                    uniq_s.push(s.clone());
                }
            }
        }

        let mut matched: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        for s in &uniq_s {
            for cat in classify_string(s) {
                matched.entry(cat).or_default().push(s.clone());
            }
        }

        let svcs = func_svcs.get(&fva).cloned().unwrap_or_default();
        let plts: Vec<String> = func_plts
            .get(&fva)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();

        // Syscall & PLT driven classification
        if svcs.iter().any(|x| x.2 == "ptrace" || x.2 == "seccomp")
            || plts.iter().any(|p| p == "ptrace")
        {
            matched
                .entry(CAT_DEBUG)
                .or_default()
                .push("[API/SVC:ptrace/seccomp]".to_string());
        }
        if svcs
            .iter()
            .any(|x| x.2 == "inotify_add_watch" || x.2 == "mincore")
            || plts
                .iter()
                .any(|p| p.starts_with("inotify_") || p == "mincore")
        {
            matched
                .entry(CAT_PROC)
                .or_default()
                .push("[API/SVC:inotify/mincore]".to_string());
        }
        if plts.iter().any(|p| p == "dl_iterate_phdr") {
            matched
                .entry(CAT_FRIDA)
                .or_default()
                .push("[PLT:dl_iterate_phdr]".to_string());
        }
        if svcs
            .iter()
            .any(|x| x.2 == "exit_group" || x.2 == "kill" || x.2 == "tgkill")
        {
            matched
                .entry(CAT_CHEAT)
                .or_default()
                .push(format!("[KILL_SVC:x{}]", svcs.len()));
        }
        if !svcs.is_empty() && matched.is_empty() {
            let tag = svcs
                .iter()
                .map(|x| if x.1 == u32::MAX { "dynamic_x8" } else { x.2 })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(",");
            matched
                .entry(CAT_PROC)
                .or_default()
                .push(format!("[SVC:{}]", tag));
        }

        if matched.is_empty() {
            continue;
        }

        let categories: Vec<&'static str> = matched.keys().copied().collect();
        for &c in &categories {
            *cat_counts.entry(c).or_insert(0) += 1;
        }
        let score =
            matched.values().map(|v| v.len()).sum::<usize>() * 2 + svcs.len() * 3 + plts.len();
        let suggested_name = suggest_func_name(fva, &export_name, &categories, &matched, &svcs);
        let callers: Vec<u64> = callers_map
            .get(&fva)
            .map(|s| s.iter().copied().take(8).collect())
            .unwrap_or_default();
        let callees_count = callees_map.get(&fva).map(|s| s.len()).unwrap_or(0);

        functions.push(DetectionFunc {
            va: fva,
            size: fsize,
            export_name,
            suggested_name,
            categories,
            matched_strings: matched,
            svcs,
            sensitive_plts: plts,
            callers,
            callees_count,
            score,
        });
    }

    functions.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.va.cmp(&b.va)));

    DetectReport {
        file_name: file_name.to_string(),
        total_fdes: elf.fdes.len(),
        total_svcs: all_svcs.len(),
        string_source,
        mapped_str_refs,
        xor_data_strings,
        category_counts: cat_counts,
        functions,
        all_svcs,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_detect_markdown(rep: &DetectReport) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# `{}` 检测功能函数自动扫描报告\n\n",
        rep.file_name
    ));
    md.push_str(&format!("- `.eh_frame` FDE 总数：**{}**\n", rep.total_fdes));
    md.push_str(&format!(
        "- 命中检测/敏感函数：**{}**\n",
        rep.functions.len()
    ));
    md.push_str(&format!("- 直调 `SVC #0` 总数：**{}**\n", rep.total_svcs));
    md.push_str(&format!(
        "- 字符串来源：`{}`（映射引用 **{}**，`.data` XOR 解密 **{}**）\n\n",
        rep.string_source, rep.mapped_str_refs, rep.xor_data_strings
    ));

    md.push_str("## 一、按 8 大检测维度统计\n\n");
    md.push_str("| 检测类别 | 命中函数数 |\n|---|---:|\n");
    for (cat, cnt) in &rep.category_counts {
        md.push_str(&format!("| {} | {} |\n", cat, cnt));
    }

    md.push_str("\n## 二、高置信度检测函数清单（按特征权重排序）\n\n");
    md.push_str("| VA | Size (B) | 建议命名 / 导出 | 类别 | 核心触发特征（串 / SVC / PLT） |\n|---|---:|---|---|---|\n");
    for f in rep.functions.iter().take(200) {
        let mut ev = Vec::new();
        for list in f.matched_strings.values() {
            for s in list.iter().take(3) {
                let clean = s
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
                    .replace('|', "\\|")
                    .replace('`', "'");
                if ev.len() < 5 && !ev.contains(&clean) {
                    ev.push(clean);
                }
            }
        }
        if !f.sensitive_plts.is_empty() {
            ev.push(format!("PLT:{}", f.sensitive_plts.join(",")));
        }
        let cats = f.categories.join("; ");
        let disp_name = if !f.export_name.is_empty() {
            format!("{} (export)", f.export_name)
        } else {
            f.suggested_name.clone()
        };
        md.push_str(&format!(
            "| `0x{:08x}` | {} | `{}` | {} | `{}` |\n",
            f.va,
            f.size,
            disp_name,
            cats,
            ev.join("; ")
        ));
    }
    if !rep.all_svcs.is_empty() {
        md.push_str(&format!(
            "\n## 三、直调 `SVC #0` 明细（共 {} 处）\n\n",
            rep.all_svcs.len()
        ));
        md.push_str("| SVC VA | 所属函数 VA | Syscall 号 | 名称 |\n|---|---|---:|---|\n");
        for s in rep.all_svcs.iter().take(120) {
            let nr_s = if s.nr == u32::MAX {
                "dynamic".to_string()
            } else {
                s.nr.to_string()
            };
            md.push_str(&format!(
                "| `0x{:08x}` | `0x{:08x}` | {} | `{}` |\n",
                s.insn_va, s.func_va, nr_s, s.sys_name
            ));
        }
    }
    md
}

pub fn render_detect_ida_py(rep: &DetectReport) -> String {
    let mut py = String::new();
    py.push_str("# -*- coding: utf-8 -*-\n");
    py.push_str(&format!(
        "# Auto-generated by tersafe-re v{} detect-scan for {}\n",
        env!("CARGO_PKG_VERSION"),
        rep.file_name
    ));
    py.push_str("import ida_funcs, ida_name, idc\n\n");
    py.push_str("ITEMS = [\n");
    for f in rep.functions.iter().take(300) {
        let cats = f.categories.join(" | ");
        let mut samp = Vec::new();
        for list in f.matched_strings.values() {
            for s in list.iter().take(2) {
                if samp.len() < 4 {
                    samp.push(
                        s.replace('\\', "\\\\")
                            .replace('"', "'")
                            .replace(['\n', '\r'], " "),
                    );
                }
            }
        }
        let cmt = format!("[DETECTION: {}] {}", cats, samp.join(", "));
        py.push_str(&format!(
            "    (0x{:08x}, \"{}\", \"{}\"),\n",
            f.va,
            f.suggested_name,
            cmt.chars().take(160).collect::<String>()
        ));
    }
    py.push_str("]\n\nfor ea, name, cmt in ITEMS:\n");
    py.push_str("    if not ida_funcs.get_func(ea):\n        ida_funcs.add_func(ea)\n");
    py.push_str("    ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_FORCE)\n");
    py.push_str("    idc.set_func_cmt(ea, cmt, 1)\n");
    py.push_str("print(f\"[+] Applied {len(ITEMS)} detection annotations.\")\n");
    py
}

pub fn render_detect_ghidra_py(rep: &DetectReport) -> String {
    let mut py = format!(
        "# Auto-generated by tersafe-re v{} for Ghidra: security/anti-cheat annotations for {}\nfrom ghidra.program.model.symbol import SourceType\nfrom ghidra.program.model.listing import CodeUnit\n\nbase = currentProgram.getImageBase().getOffset()\nfm = currentProgram.getFunctionManager()\nlisting = currentProgram.getListing()\n\nITEMS = [\n",
        env!("CARGO_PKG_VERSION"),
        rep.file_name
    );
    for f in &rep.functions {
        let cats = f.categories.join(" | ");
        let cmt = format!("[DETECTION score={}] {}", f.score, cats);
        let do_rename = if f.export_name.is_empty() {
            "True"
        } else {
            "False"
        };
        py.push_str(&format!(
            "    (0x{:08x}, \"{}\", {}, \"{}\"),\n",
            f.va,
            json_escape(&f.suggested_name),
            do_rename,
            json_escape(&cmt)
        ));
    }
    py.push_str(
        "]\ncnt = 0\nfor rva, name, do_ren, cmt in ITEMS:\n    addr = toAddr(base + rva)\n    fn = fm.getFunctionAt(addr)\n    if fn is None:\n        fn = createFunction(addr, name if do_ren else None)\n    if fn is not None and do_ren:\n        fn.setName(name, SourceType.USER_DEFINED)\n    cu = listing.getCodeUnitAt(addr)\n    if cu is not None:\n        cu.setComment(CodeUnit.PLATE_COMMENT, cmt)\n    cnt += 1\nprint('[+] Applied %d detection annotations in Ghidra.' % cnt)\n",
    );
    py
}

pub fn render_detect_json(rep: &DetectReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"file\": \"{}\",\n",
        json_escape(&rep.file_name)
    ));
    out.push_str(&format!("  \"total_fdes\": {},\n", rep.total_fdes));
    out.push_str(&format!("  \"total_svcs\": {},\n", rep.total_svcs));
    out.push_str(&format!(
        "  \"string_source\": \"{}\",\n",
        json_escape(&rep.string_source)
    ));
    out.push_str(&format!(
        "  \"mapped_str_refs\": {},\n",
        rep.mapped_str_refs
    ));
    out.push_str(&format!(
        "  \"xor_data_strings\": {},\n",
        rep.xor_data_strings
    ));
    out.push_str("  \"functions\": [\n");
    for (i, f) in rep.functions.iter().enumerate() {
        let comma = if i + 1 < rep.functions.len() { "," } else { "" };
        let cats = f
            .categories
            .iter()
            .map(|c| format!("\"{}\"", json_escape(c)))
            .collect::<Vec<_>>()
            .join(", ");
        let plts = f
            .sensitive_plts
            .iter()
            .map(|p| format!("\"{}\"", json_escape(p)))
            .collect::<Vec<_>>()
            .join(", ");
        let svcs = f
            .svcs
            .iter()
            .map(|(va, nr, nm)| {
                let nr_s = if *nr == u32::MAX {
                    "null".to_string()
                } else {
                    nr.to_string()
                };
                format!(
                    "{{\"va\":\"0x{:08x}\",\"nr\":{},\"name\":\"{}\"}}",
                    va, nr_s, nm
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut samp = Vec::new();
        for list in f.matched_strings.values() {
            for s in list.iter().take(4) {
                if samp.len() < 12 {
                    samp.push(format!("\"{}\"", json_escape(s)));
                }
            }
        }
        let callers_j = f
            .callers
            .iter()
            .map(|c| format!("\"0x{:08x}\"", c))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "    {{\"va\":\"0x{:08x}\",\"size\":{},\"name\":\"{}\",\"export\":\"{}\",\"score\":{},\"categories\":[{}],\"plts\":[{}],\"svcs\":[{}],\"callers\":[{}],\"callees_count\":{},\"matches\":[{}]}}{}\n",
            f.va,
            f.size,
            json_escape(&f.suggested_name),
            json_escape(&f.export_name),
            f.score,
            cats,
            plts,
            svcs,
            callers_j,
            f.callees_count,
            samp.join(", "),
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn run_detect_scan_ext(
    elf: &Elf64,
    file_name: &str,
    opts: &DetectOptions,
    out_md: Option<&str>,
    out_ida: Option<&str>,
    out_ghidra: Option<&str>,
    out_json: Option<&str>,
) -> Result<(), String> {
    let rep = scan_detection_functions(elf, file_name, opts);
    println!(
        "[detect-scan] {}: FDEs={} matched={} SVCs={} str_src={} (mapped={} xor_data={})",
        rep.file_name,
        rep.total_fdes,
        rep.functions.len(),
        rep.total_svcs,
        rep.string_source,
        rep.mapped_str_refs,
        rep.xor_data_strings
    );
    for (cat, cnt) in &rep.category_counts {
        println!("  - {}: {}", cat, cnt);
    }

    if let Some(p) = out_md {
        crate::cli::atomic_write_bytes(Path::new(p), render_detect_markdown(&rep).as_bytes())?;
        println!("[+] Wrote markdown report -> {}", p);
    }
    if let Some(p) = out_ida {
        crate::cli::atomic_write_bytes(Path::new(p), render_detect_ida_py(&rep).as_bytes())?;
        println!("[+] Wrote IDA 9.x script -> {}", p);
    }
    if let Some(p) = out_ghidra {
        crate::cli::atomic_write_bytes(Path::new(p), render_detect_ghidra_py(&rep).as_bytes())?;
        println!("[+] Wrote Ghidra script -> {}", p);
    }
    if let Some(p) = out_json {
        crate::cli::atomic_write_bytes(Path::new(p), render_detect_json(&rep).as_bytes())?;
        println!("[+] Wrote JSON dump -> {}", p);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friday_is_not_frida() {
        assert!(classify_string("Friday").is_empty());
        assert!(classify_string("Last updated on Friday.").is_empty());
        assert!(classify_string("/data/local/tmp/frida-server").contains(&CAT_FRIDA));
        assert!(classify_string("libfrida-gadget.so").contains(&CAT_FRIDA));
    }

    #[test]
    fn classifies_core_categories() {
        assert!(classify_string("TracerPid").contains(&CAT_DEBUG));
        assert!(classify_string("/data/data/com.topjohnwu.magisk").contains(&CAT_ROOT));
        assert!(classify_string("ro.kernel.qemu").contains(&CAT_EMU));
        assert!(classify_string("com.excean.dualaid.b32").contains(&CAT_MULTI));
        assert!(classify_string("TRANSACTION_getPackageInfo").contains(&CAT_INTEG));
        assert!(classify_string("/proc/self/mountinfo").contains(&CAT_PROC));
        assert!(classify_string("CloseEmulatorScan").contains(&CAT_CHEAT));
    }

    #[test]
    fn json_escape_handles_specials() {
        assert_eq!(json_escape("a\"b\\c\nd\t"), "a\\\"b\\\\c\\nd\\t");
    }

    #[test]
    fn suggest_name_preserves_export_and_kill_stub() {
        let m = BTreeMap::new();
        assert_eq!(
            suggest_func_name(0x1000, "tss_sdk_ioctl", &[CAT_CHEAT], &m, &[]),
            "tss_sdk_ioctl"
        );
        assert_eq!(
            suggest_func_name(
                0x2bed4,
                "",
                &[CAT_CHEAT],
                &m,
                &[(0x2bed4, 94, "exit_group")]
            ),
            "kill_exit_group_2bed4"
        );
    }
}
