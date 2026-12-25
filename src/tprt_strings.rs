//! Pure-Rust static decryptor for `libtprt.so`-style 100-handler rolling-XOR string pools.

use crate::arm64::{decode_b_bl_target, decode_bitmask_imm, decode_mov_const};
use crate::elf::{r_u32, Elf64};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_DISP_VA: u64 = 0x0011_335C;
pub const DEFAULT_POOL_VA: u64 = 0x0017_0C30;
pub const DEFAULT_CACHE_VA: u64 = 0x001B_F758;
pub const DEFAULT_TABLE_VA: u64 = 0x0019_B110;

#[derive(Debug, Clone)]
pub struct HandlerStep {
    pub index: usize,
    pub va: u64,
    pub xor_seen: bool,
    pub c_xor: u8,
    pub is_sub: bool,
    pub c_add: Option<u8>,
    pub chk_seed: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct TprtStringsResult {
    pub total_calls: usize,
    pub bl_calls: usize,
    pub tail_calls: usize,
    pub unique_static_ids: usize,
    pub static_ok: usize,
    pub static_failed: usize,
    pub dyn_found: usize,
    pub seq_found: usize,
    pub uniq_handlers: usize,
    pub h_min: u64,
    pub h_max: u64,
    pub categories: BTreeMap<&'static str, usize>,
    pub entries: BTreeMap<usize, String>,
    pub id_to_calls: BTreeMap<usize, Vec<u64>>,
}

/// Extract the rolling-XOR algebraic step `(c_xor, is_sub, c_add)` for each of the 100 handlers at `tbl_va`.
pub fn extract_handler_steps(elf: &Elf64, tbl_va: u64) -> Vec<HandlerStep> {
    let mut out = Vec::with_capacity(100);
    for idx in 0..100 {
        let hva = elf.read_ptr_resolved(tbl_va + (idx as u64) * 8);
        let mut xor_seen = false;
        let mut c_xor = 0u8;
        let mut is_sub = false;
        let mut c_add: Option<u8> = None;
        let mut chk_seed: Option<u32> = None;

        if let Some(off) = elf.va_to_offset(hva) {
            let max_insns = 60usize.min((elf.data.len().saturating_sub(off)) / 4);
            let mut mov_consts = [None::<u64>; 32];
            for i in 0..max_insns {
                let insn = r_u32(&elf.data, off + i * 4);
                if let Some((rd, _is64, val)) = decode_mov_const(insn, &mov_consts) {
                    mov_consts[rd] = Some(val);
                }
                // EOR (shifted reg, 32-bit/64-bit)
                if (insn & 0x7F20_0000) == 0x4A00_0000 {
                    xor_seen = true;
                    // EOR wR, wR, wRm (when c_xor is loaded into a register)
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    if rd == rn && rd != rm && (rd == 12 || rd == 16 || rd == 17 || rd == 8) {
                        if let Some(v) = mov_consts[rm] {
                            c_xor = (v & 0xFF) as u8;
                        } else {
                            c_xor = idx as u8;
                        }
                    }
                }
                // EOR (immediate) 32-bit: Wd, Wn, #bitmask (e.g. eor w12/w16/w17, wR, #imm)
                if (insn & 0xFF80_0000) == 0x5200_0000 {
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let n = (insn >> 22) & 1;
                    let immr = (insn >> 16) & 0x3F;
                    let imms = (insn >> 10) & 0x3F;
                    if rd == rn && rd < 31 {
                        if let Some(v) = decode_bitmask_imm(0, n, immr, imms) {
                            c_xor = (v & 0xFF) as u8;
                        }
                    }
                }
                // ADD/SUB (immediate) 32-bit: Wd, Wn, #imm12
                let is_add_i = (insn & 0xFF80_0000) == 0x1100_0000;
                let is_sub_i = (insn & 0xFF80_0000) == 0x5100_0000;
                if is_add_i || is_sub_i {
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let sh = ((insn >> 22) & 1) * 12;
                    let imm = (((insn >> 10) & 0xFFF) << sh) as u32;
                    if ((rd == 8 && rn == 12) || (rd == rn && (1..=15).contains(&imm)))
                        && (1..=255).contains(&imm)
                    {
                        c_add = Some(imm as u8);
                        is_sub = is_sub_i;
                    }
                }
                // MOVZ W8, #imm16 (seed)
                if (insn & 0xFFE0_001F) == 0x5280_0008 {
                    chk_seed = Some((insn >> 5) & 0xFFFF);
                }
                // B.NE after finding c_add ends the first loop
                if (insn & 0xFF00_001F) == 0x5400_0001 && c_add.is_some() {
                    break;
                }
            }
            if c_add.is_none() {
                for i in 0..max_insns {
                    let insn = r_u32(&elf.data, off + i * 4);
                    let is_add_i = (insn & 0xFF80_0000) == 0x1100_0000;
                    let is_sub_i = (insn & 0xFF80_0000) == 0x5100_0000;
                    if is_add_i || is_sub_i {
                        let rn = ((insn >> 5) & 0x1F) as usize;
                        let sh = ((insn >> 22) & 1) * 12;
                        let imm = (((insn >> 10) & 0xFFF) << sh) as u32;
                        if (rn == 12 || rn == 9 || rn == 16 || rn == 17) && (1..=255).contains(&imm) {
                            c_add = Some(imm as u8);
                            is_sub = is_sub_i;
                            break;
                        }
                    }
                }
            }
        }

        out.push(HandlerStep {
            index: idx,
            va: hva,
            xor_seen,
            c_xor,
            is_sub,
            c_add,
            chk_seed,
        });
    }
    out
}

fn decrypt_one(pool: &[u8], id: usize, step: &HandlerStep) -> Option<String> {
    if id + 2 > pool.len() {
        return None;
    }
    let c_add = step.c_add?;
    let mut key = pool[id];
    let len = (pool[id + 1] ^ key) as usize;
    if len == 0 || len > 1024 || id + 2 + len > pool.len() {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let prev_key = key;
        let b = pool[id + 2 + i] ^ prev_key;
        out.push(b);
        let mixed = prev_key.wrapping_add(i as u8) ^ step.c_xor;
        key = if step.is_sub {
            mixed.wrapping_sub(c_add)
        } else {
            mixed.wrapping_add(c_add)
        };
    }
    let s = String::from_utf8(out).ok()?;
    if s.chars().all(|c| (!c.is_control()) || matches!(c, '\t' | '\r' | '\n')) {
        Some(s)
    } else {
        None
    }
}

fn is_ascii_printable_str(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| (32..127).contains(&(c as u32)) || matches!(c, '\t' | '\r' | '\n'))
}

fn decode_w0_back(data: &[u8], t_off: usize, p: usize) -> Option<usize> {
    let mut hi_part: Option<u32> = None;
    for back in 1..10usize {
        if p < back * 4 {
            break;
        }
        let w = r_u32(data, t_off + p - back * 4);
        // MOVZ W0, #imm16, LSL #0
        if (w & 0xFFE0_001F) == 0x5280_0000 {
            let lo = (w >> 5) & 0xFFFF;
            return Some(hi_part.map(|h| (h | lo) as usize).unwrap_or(lo as usize));
        }
        // MOVZ W0, #imm16, LSL #16
        if (w & 0xFFE0_001F) == 0x52A0_0000 {
            let hi = ((w >> 5) & 0xFFFF) << 16;
            return Some(hi as usize);
        }
        // MOV W0, WZR
        if w == 0x2A1F_03E0 {
            return Some(0);
        }
        // MOVK W0, #imm16, LSL #16
        if (w & 0xFFE0_001F) == 0x72A0_0000 {
            hi_part = Some(((w >> 5) & 0xFFFF) << 16);
            continue;
        }
        // ORR W0, WZR, #bitmask (MOV W0, #imm alias)
        let dummy = [None; 32];
        if (w & 0xFFE0_03FF) == 0x3200_03E0 {
            if let Some((0, false, v)) = decode_mov_const(w, &dummy) {
                return Some(v as usize);
            }
        }
        // Stop at previous BL/B/RET
        let top = w & 0xFC00_0000;
        if top == 0x9400_0000 || top == 0x1400_0000 || w == 0xD65F_03C0 {
            break;
        }
    }
    hi_part.map(|h| h as usize)
}

pub fn categorize_string(s: &str) -> &'static str {
    let sl = s.to_ascii_lowercase();
    if [
        "frida",
        "gum-js",
        "gmain",
        "27042",
        "xposed",
        "substrate",
        "sandhook",
        "hook",
        "lsposed",
    ]
    .iter()
    .any(|k| sl.contains(k))
    {
        return "anti_hook_frida";
    }
    if ["magisk", "zygisk", "kernelsu", "/su", "superuser", "root"]
        .iter()
        .any(|k| sl.contains(k))
    {
        return "anti_root_magisk";
    }
    if ["ptrace", "tracer", "debug", "gdb", "lldb"]
        .iter()
        .any(|k| sl.contains(k))
    {
        return "anti_debug";
    }
    if [
        "/proc/", "/sys/", "/data/", "/system/", "/sdcard/", ".so", ".dex", ".apk", ".zip", ".jar",
        ".oat",
    ]
    .iter()
    .any(|k| sl.contains(k))
    {
        return "path_file_proc";
    }
    if [
        "com/ace/",
        "com/tencent/",
        "android/",
        "java/",
        "dalvik/",
        "()l",
        "()v",
        "()i",
        "(ljava/",
    ]
    .iter()
    .any(|k| sl.contains(k))
    {
        return "java_jni";
    }
    if [
        "vm", "shell", "dex", "gshell", "tprt", "tersafe", "binobf", "elf", "mprotect", "mmap",
    ]
    .iter()
    .any(|k| sl.contains(k))
    {
        return "vm_shell_core";
    }
    if [
        "emulator",
        "nox",
        "bluestacks",
        "qemu",
        "goldfish",
        "genymotion",
        "virtual",
    ]
    .iter()
    .any(|k| sl.contains(k))
    {
        return "anti_emulator";
    }
    "other"
}

pub fn decrypt_tprt_pool(
    elf: &Elf64,
    disp_va: u64,
    pool_va: u64,
    table_va: u64,
) -> Result<TprtStringsResult, String> {
    let text = elf.section(".text").ok_or("missing .text section")?;
    let pool_off = elf
        .va_to_offset(pool_va)
        .ok_or_else(|| format!("pool VA 0x{:08x} is not mapped in file", pool_va))?;
    let pool_max = 0x10000usize.min(elf.data.len().saturating_sub(pool_off));
    let pool = &elf.data[pool_off..pool_off + pool_max];

    let handlers = extract_handler_steps(elf, table_va);
    let mut uniq_h = BTreeSet::new();
    for h in &handlers {
        if h.va != 0 {
            uniq_h.insert(h.va);
        }
    }
    let h_min = uniq_h.iter().copied().next().unwrap_or(0);
    let h_max = uniq_h.iter().copied().next_back().unwrap_or(0);

    let t_off = text.sh_offset as usize;
    let t_va = text.sh_addr;
    let t_sz = text.sh_size as usize;

    let mut total_calls = 0usize;
    let mut bl_calls = 0usize;
    let mut tail_calls = 0usize;
    let mut id_to_calls: BTreeMap<usize, Vec<u64>> = BTreeMap::new();

    let mut p = 0usize;
    while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
        let w = r_u32(&elf.data, t_off + p);
        let pc = t_va + p as u64;
        if let Some((is_bl, tgt)) = decode_b_bl_target(pc, w) {
            if tgt == disp_va {
                total_calls += 1;
                if is_bl {
                    bl_calls += 1;
                } else {
                    tail_calls += 1;
                }
                if let Some(sid) = decode_w0_back(&elf.data, t_off, p) {
                    id_to_calls.entry(sid).or_default().push(pc);
                }
            }
        }
        p += 4;
    }

    let mut entries: BTreeMap<usize, String> = BTreeMap::new();
    let mut static_ok = 0usize;
    let mut static_failed = 0usize;

    for &sid in id_to_calls.keys() {
        let h = &handlers[sid % 100];
        if let Some(s) = decrypt_one(pool, sid, h) {
            entries.insert(sid, s);
            static_ok += 1;
        } else {
            static_failed += 1;
        }
    }

    // Neighbor sweep to pick up dynamically indexed pool entries
    let mut checked: BTreeSet<usize> = id_to_calls.keys().copied().collect();
    let mut dyn_found = 0usize;
    let static_snapshot: Vec<(usize, usize)> = entries.iter().map(|(&id, s)| (id, s.len())).collect();
    for (sid, txt_len) in static_snapshot {
        let nxt = sid + txt_len + 2;
        for cand in [nxt, nxt.wrapping_add(1), nxt.saturating_sub(1)] {
            if cand < pool.len() && checked.insert(cand) {
                let h = &handlers[cand % 100];
                if let Some(s) = decrypt_one(pool, cand, h) {
                    if s.len() >= 2 && is_ascii_printable_str(&s) {
                        entries.insert(cand, s);
                        dyn_found += 1;
                    }
                }
            }
        }
    }

    // Sequential walk from offset 0
    let mut cur = 0usize;
    let mut seq_found = 0usize;
    while cur < 0x4000 && cur < pool.len() {
        if let Some(existing) = entries.get(&cur) {
            cur += existing.len() + 2;
            continue;
        }
        checked.insert(cur);
        let h = &handlers[cur % 100];
        if let Some(s) = decrypt_one(pool, cur, h) {
            if pool[cur] != 0 && s.len() < 300 && is_ascii_printable_str(&s) {
                let adv = s.len() + 2;
                entries.insert(cur, s);
                seq_found += 1;
                cur += adv;
                continue;
            }
        }
        break;
    }

    let mut categories: BTreeMap<&'static str, usize> = BTreeMap::new();
    for s in entries.values() {
        *categories.entry(categorize_string(s)).or_insert(0) += 1;
    }

    Ok(TprtStringsResult {
        total_calls,
        bl_calls,
        tail_calls,
        unique_static_ids: id_to_calls.len(),
        static_ok,
        static_failed,
        dyn_found,
        seq_found,
        uniq_handlers: uniq_h.len(),
        h_min,
        h_max,
        categories,
        entries,
        id_to_calls,
    })
}

pub fn format_tprt_strings_report(
    elf_name: &str,
    disp_va: u64,
    pool_va: u64,
    cache_va: u64,
    table_va: u64,
    res: &TprtStringsResult,
) -> String {
    let mut buf = String::new();
    buf.push_str(&format!(
        "# {} Decrypted String Pool (pure Rust static 100-handler solver @ 0x{:08x})\n",
        elf_name, disp_va
    ));
    buf.push_str(&format!(
        "# pool_va=0x{:08x} cache_va=0x{:08x} handler_table=0x{:08x} (100 slots, {} unique, 0x{:08x}..0x{:08x})\n",
        pool_va, cache_va, table_va, res.uniq_handlers, res.h_min, res.h_max
    ));
    buf.push_str(&format!(
        "# callsites={} (BL={}, B_TAIL={}) static_ids={} static_ok={} failed={} dyn={} seq={} decrypted_total={}\n",
        res.total_calls,
        res.bl_calls,
        res.tail_calls,
        res.unique_static_ids,
        res.static_ok,
        res.static_failed,
        res.dyn_found,
        res.seq_found,
        res.entries.len()
    ));
    let cat_s = res
        .categories
        .iter()
        .map(|(k, v)| format!("'{}': {}", k, v))
        .collect::<Vec<_>>()
        .join(", ");
    buf.push_str(&format!("# categories={{{}}}\n\n", cat_s));

    for (&sid, s) in &res.entries {
        let cat = categorize_string(s);
        let refs = match res.id_to_calls.get(&sid) {
            Some(v) if !v.is_empty() => v
                .iter()
                .take(3)
                .map(|x| format!("0x{:x}", x))
                .collect::<Vec<_>>()
                .join(","),
            _ => "sweep".to_string(),
        };
        buf.push_str(&format!(
            "id={:5} (0x{:04x}) [h={:02} {:16} refs={}] {:?}\n",
            sid,
            sid,
            sid % 100,
            cat,
            refs,
            s
        ));
    }
    buf
}

pub fn run_tprt_strings(
    elf: &Elf64,
    elf_name: &str,
    disp_va: u64,
    pool_va: u64,
    cache_va: u64,
    table_va: u64,
    out_file: Option<&str>,
) {
    let res = decrypt_tprt_pool(elf, disp_va, pool_va, table_va)
        .unwrap_or_else(|e| {
            eprintln!("tprt-strings error: {}", e);
            std::process::exit(1);
        });

    let report = format_tprt_strings_report(elf_name, disp_va, pool_va, cache_va, table_va, &res);
    let summary = format!(
        "tprt-strings (pure Rust): calls={} (BL={}, B_TAIL={}) handlers={} static={}/{} (failed={}) dyn={} seq={} total_unique={} -> {}",
        res.total_calls,
        res.bl_calls,
        res.tail_calls,
        res.uniq_handlers,
        res.static_ok,
        res.unique_static_ids,
        res.static_failed,
        res.dyn_found,
        res.seq_found,
        res.entries.len(),
        out_file.unwrap_or("stdout")
    );
    crate::write_out(out_file, &report, &summary);
}
