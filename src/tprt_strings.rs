//! Pure-Rust static decryptor for `libtprt.so`-style 100-handler rolling-XOR string pools.

use crate::arm64::{decode_b_bl_target, decode_bitmask_imm, decode_mov_const};
use crate::elf::{r_u32, Elf64};
use crate::strings::{decode_adr_imm, decode_adrp_page};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_DISP_VA: u64 = 0x0011_335C;
pub const DEFAULT_POOL_VA: u64 = 0x0017_0C30;
pub const DEFAULT_CACHE_VA: u64 = 0x001B_F758;
pub const DEFAULT_TABLE_VA: u64 = 0x0019_B110;

fn resolve_const_getter(elf: &Elf64, helper_va: u64) -> Option<u64> {
    let off = elf.va_to_offset(helper_va)?;
    if off + 8 > elf.data.len() {
        return None;
    }
    let ins0 = r_u32(&elf.data, off);
    let ins1 = r_u32(&elf.data, off + 4);
    if let Some(page) = decode_adrp_page(helper_va, ins0) {
        if (ins1 & 0xFF80_0000) == 0x9100_0000 {
            let sh = if ((ins1 >> 22) & 1) != 0 { 12 } else { 0 };
            let add_imm = (((ins1 >> 10) & 0xFFF) as u64) << sh;
            return Some(page + add_imm);
        }
    }
    if let Some(addr) = decode_adr_imm(helper_va, ins0) {
        return Some(addr);
    }
    if ins0 == 0xD503_201F {
        if let Some(addr) = decode_adr_imm(helper_va + 4, ins1) {
            return Some(addr);
        }
    }
    None
}

/// Auto-locate `(disp_va, pool_va, cache_va, table_va)` across any build of `libtprt.so`
/// by matching the `id % 100` magic multiplier `0x51eb851f` (`MOV W8, #0x851F; MOVK W8, #0x51EB, LSL #16; SMULL X8, W0, W8`).
pub fn auto_locate_tprt_pool(elf: &Elf64) -> Option<(u64, u64, u64, u64)> {
    let text = elf.section(".text")?;
    let t_off = text.sh_offset as usize;
    let t_va = text.sh_addr;
    let t_sz = text.sh_size as usize;
    let mut p = 0usize;
    while p + 56 <= t_sz && t_off + p + 56 <= elf.data.len() {
        let w0 = r_u32(&elf.data, t_off + p);
        let w1 = r_u32(&elf.data, t_off + p + 4);
        let w2 = r_u32(&elf.data, t_off + p + 8);
        if w0 == 0x5290_A3E8 && w1 == 0x72AA_3D68 && w2 == 0x9B28_7C08 {
            let disp_va = t_va + p as u64;
            let mut table_va = None;
            let mut has_br = false;
            let mut page_reg = [None::<u64>; 32];
            for k in 3..14usize {
                let pc = disp_va + (k as u64) * 4;
                let wk = r_u32(&elf.data, t_off + p + k * 4);
                if let Some(addr) = decode_adr_imm(pc, wk) {
                    table_va = Some(addr);
                } else if let Some(pg) = decode_adrp_page(pc, wk) {
                    page_reg[(wk & 0x1F) as usize] = Some(pg);
                } else if (wk & 0xFF80_0000) == 0x9100_0000 {
                    let rn = ((wk >> 5) & 0x1F) as usize;
                    if let Some(pg) = page_reg[rn] {
                        let sh = if ((wk >> 22) & 1) != 0 { 12 } else { 0 };
                        let add_imm = (((wk >> 10) & 0xFFF) as u64) << sh;
                        table_va = Some(pg + add_imm);
                    }
                } else if (wk & 0xFFFF_FC1F) == 0xD61F_0000 {
                    has_br = true;
                    break;
                }
            }
            if has_br {
                if let Some(tbl) = table_va {
                    let h0 = elf.read_ptr_resolved(tbl);
                    if let Some(h_off) = elf.va_to_offset(h0) {
                        let mut getters = Vec::new();
                        let lim = 16usize.min((elf.data.len().saturating_sub(h_off)) / 4);
                        for j in 0..lim {
                            let hpc = h0 + (j as u64) * 4;
                            let hw = r_u32(&elf.data, h_off + j * 4);
                            if let Some((true, tgt)) = decode_b_bl_target(hpc, hw) {
                                if let Some(val) = resolve_const_getter(elf, tgt) {
                                    getters.push(val);
                                    if getters.len() == 2 {
                                        break;
                                    }
                                }
                            }
                        }
                        if !getters.is_empty() {
                            let pool_va = getters[0];
                            let cache_va = getters.get(1).copied().unwrap_or(0);
                            return Some((disp_va, pool_va, cache_va, tbl));
                        }
                    }
                }
            }
        }
        p += 4;
    }
    None
}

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
            let mut mix_reg: Option<usize> = None;
            for i in 0..max_insns {
                let insn = r_u32(&elf.data, off + i * 4);
                if let Some((rd, _is64, val)) = decode_mov_const(insn, &mov_consts) {
                    mov_consts[rd] = Some(val);
                }
                // 32-bit ADD (shifted reg, unshifted): Wd, Wn, Wm (`prev_key + idx` into any temp register incl. `w1`)
                if (insn & 0xFFE0_FC00) == 0x0B00_0000 {
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    if rd < 31 && rd != rn && rd != rm {
                        mix_reg = Some(rd);
                    }
                }
                // EOR (shifted reg, 32-bit/64-bit)
                if (insn & 0x7F20_0000) == 0x4A00_0000 {
                    xor_seen = true;
                    // EOR wR, wMix, wRm (when c_xor is loaded into a register)
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let rm = ((insn >> 16) & 0x1F) as usize;
                    let matches_mix = mix_reg == Some(rn)
                        || (rd == rn && rd != rm && matches!(rd, 1 | 8 | 9 | 12 | 16 | 17));
                    if rd < 31 && rd != rm && matches_mix {
                        if let Some(v) = mov_consts[rm] {
                            c_xor = (v & 0xFF) as u8;
                        } else {
                            c_xor = idx as u8;
                        }
                        mix_reg = Some(rd);
                    }
                }
                // EOR (immediate) 32-bit: Wd, Wn, #bitmask (e.g. eor w1/w12/w16/w17, wR, #imm)
                if (insn & 0xFF80_0000) == 0x5200_0000 {
                    let rd = (insn & 0x1F) as usize;
                    let rn = ((insn >> 5) & 0x1F) as usize;
                    let n = (insn >> 22) & 1;
                    let immr = (insn >> 16) & 0x3F;
                    let imms = (insn >> 10) & 0x3F;
                    if (rd == rn || mix_reg == Some(rn)) && rd < 31 {
                        if let Some(v) = decode_bitmask_imm(0, n, immr, imms) {
                            xor_seen = true;
                            c_xor = (v & 0xFF) as u8;
                            mix_reg = Some(rd);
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
                    let imm = ((insn >> 10) & 0xFFF) << sh;
                    let matches_step = mix_reg == Some(rn)
                        || (mix_reg.is_none()
                            && ((rd == 8 && rn == 12) || (rd == rn && (1..=15).contains(&imm))));
                    if matches_step && (1..=255).contains(&imm) {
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
                        let imm = ((insn >> 10) & 0xFFF) << sh;
                        if (mix_reg == Some(rn) || matches!(rn, 1 | 9 | 12 | 16 | 17))
                            && (1..=255).contains(&imm)
                        {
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
    if s.chars()
        .all(|c| (!c.is_control()) || matches!(c, '\t' | '\r' | '\n'))
    {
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

#[allow(clippy::too_many_arguments)]
fn eval_reg_back(
    data: &[u8],
    t_off: usize,
    t_va: u64,
    start_p: usize,
    target_reg: usize,
    leaders: &BTreeSet<u64>,
    func_consts: &[Option<u32>; 32],
    stack_slots: &BTreeMap<(usize, i64), Vec<u32>>,
    elf: &Elf64,
    pool_len: usize,
) -> Vec<usize> {
    let mut hi_part: Option<u32> = None;
    let mut cur_reg = target_reg;
    for back in 1..18usize {
        if start_p < back * 4 {
            break;
        }
        let ins_p = start_p - back * 4;
        let ins_pc = t_va + ins_p as u64;
        let w = r_u32(data, t_off + ins_p);

        // MOVZ Wcur, #imm16, LSL #0
        if (w & 0xFFE0_001F) == (0x5280_0000 | (cur_reg as u32)) {
            let lo = (w >> 5) & 0xFFFF;
            let v = hi_part.map(|h| h | lo).unwrap_or(lo) as usize;
            return vec![v];
        }
        // MOVZ Wcur, #imm16, LSL #16
        if (w & 0xFFE0_001F) == (0x52A0_0000 | (cur_reg as u32)) {
            let hi = ((w >> 5) & 0xFFFF) << 16;
            return vec![hi as usize];
        }
        // MOV Wcur, WZR
        if w == (0x2A1F_03E0 | (cur_reg as u32)) {
            return vec![0];
        }
        // MOVK Wcur, #imm16, LSL #16
        if (w & 0xFFE0_001F) == (0x72A0_0000 | (cur_reg as u32)) {
            hi_part = Some(((w >> 5) & 0xFFFF) << 16);
            if leaders.contains(&ins_pc) {
                break;
            }
            continue;
        }
        // ORR Wcur, WZR, #bitmask
        let dummy = [None; 32];
        if (w & 0xFFE0_03FF) == (0x3200_03E0 | (cur_reg as u32)) {
            if let Some((r, false, v)) = decode_mov_const(w, &dummy) {
                if r == cur_reg {
                    return vec![v as usize];
                }
            }
        }
        // MOV Wcur, Wrm (ORR Wcur, WZR, Wrm)
        if (w & 0xFFE0_FFE0) == 0x2A00_03E0 && ((w & 0x1F) as usize) == cur_reg {
            let rm = ((w >> 16) & 0x1F) as usize;
            if rm == 31 {
                return vec![0];
            }
            cur_reg = rm;
            hi_part = None;
            if leaders.contains(&ins_pc) {
                break;
            }
            continue;
        }
        // CSEL Wcur, Wn, Wm, cond -> resolve BOTH branches!
        if (w & 0xFFE0_0C1F) == (0x1A80_0000 | (cur_reg as u32)) {
            let rn = ((w >> 5) & 0x1F) as usize;
            let rm = ((w >> 16) & 0x1F) as usize;
            let mut out = Vec::new();
            for r_br in [rn, rm] {
                if r_br == 31 {
                    out.push(0);
                } else {
                    for v in eval_reg_back(
                        data,
                        t_off,
                        t_va,
                        ins_p,
                        r_br,
                        leaders,
                        func_consts,
                        stack_slots,
                        elf,
                        pool_len,
                    ) {
                        if !out.contains(&v) {
                            out.push(v);
                        }
                    }
                }
            }
            return out;
        }
        // LDUR Wcur, [X29/SP, #simm9]
        if (w & 0xFFE0_0C1F) == (0xB840_0000 | (cur_reg as u32)) {
            let rn = ((w >> 5) & 0x1F) as usize;
            let mut simm = ((w >> 12) & 0x1FF) as i64;
            if (simm & 0x100) != 0 {
                simm -= 0x200;
            }
            if let Some(vals) = stack_slots.get(&(rn, simm)) {
                return vals.iter().map(|&x| x as usize).collect();
            }
            return Vec::new();
        }
        // LDR Wcur, [X29/SP, #uimm12*4]
        if (w & 0xFFC0_001F) == (0xB940_0000 | (cur_reg as u32)) {
            let rn = ((w >> 5) & 0x1F) as usize;
            let uimm = ((((w >> 10) & 0xFFF) as usize) * 4) as i64;
            if let Some(vals) = stack_slots.get(&(rn, uimm)) {
                return vals.iter().map(|&x| x as usize).collect();
            }
            return Vec::new();
        }
        // LDR Wcur, [Xbase, Xidx, LSL #2] -> static u32[] ID array in .rodata!
        if (w & 0xFFE0_0C1F) == (0xB860_0800 | (cur_reg as u32)) {
            let r_base = ((w >> 5) & 0x1F) as usize;
            // Look back for ADR / ADRP+ADD setting Xbase
            let mut adrp_pg: Option<u64> = None;
            let mut add_off: u64 = 0;
            for b2 in 1..16usize {
                if ins_p < b2 * 4 {
                    break;
                }
                let p2 = ins_p - b2 * 4;
                let pc2 = t_va + p2 as u64;
                let w2 = r_u32(data, t_off + p2);
                if (w2 & 0x1F) as usize == r_base {
                    if let Some(addr) = decode_adr_imm(pc2, w2) {
                        adrp_pg = Some(addr);
                        break;
                    }
                    if let Some(pg) = decode_adrp_page(pc2, w2) {
                        adrp_pg = Some(pg + add_off);
                        break;
                    }
                    if (w2 & 0xFF80_0000) == 0x9100_0000 && (((w2 >> 5) & 0x1F) as usize) == r_base
                    {
                        let sh = if ((w2 >> 22) & 1) != 0 { 12 } else { 0 };
                        add_off = (((w2 >> 10) & 0xFFF) as u64) << sh;
                    }
                }
            }
            if let Some(arr_va) = adrp_pg {
                if let Some(arr_off) = elf.va_to_offset(arr_va) {
                    let mut ids = Vec::new();
                    for k in 0..32usize {
                        if arr_off + (k + 1) * 4 > elf.data.len() {
                            break;
                        }
                        let cand = r_u32(&elf.data, arr_off + k * 4) as usize;
                        if cand > 0 && cand + 2 < pool_len {
                            if !ids.contains(&cand) {
                                ids.push(cand);
                            }
                        } else {
                            break;
                        }
                    }
                    if !ids.is_empty() {
                        return ids;
                    }
                }
            }
            return Vec::new();
        }

        // Stop at BL/BLR/B/RET; if BL/BLR and cur_reg < 19, X0..X18 were clobbered!
        let top = w & 0xFC00_0000;
        let is_blr = (w & 0xFFFF_FC1F) == 0xD63F_0000;
        if top == 0x9400_0000 || is_blr {
            if cur_reg < 19 {
                return Vec::new();
            }
        } else if top == 0x1400_0000 || w == 0xD65F_03C0 || (w & 0xFFFF_FC1F) == 0xD61F_0000 {
            break;
        } else {
            // Any other instruction overwriting `cur_reg` (excluding stores/compares/branches) stops backtracking!
            let is_store = ((w & 0x3B00_0000) == 0x3900_0000 && ((w >> 22) & 3) == 0)
                || (w & 0x3E40_0000) == 0x2800_0000
                || (w & 0x3B20_0C00) == 0x3800_0000 && ((w >> 22) & 3) == 0;
            let is_cond_br = (w & 0xFF00_0010) == 0x5400_0000
                || (w & 0x7E00_0000) == 0x3400_0000
                || (w & 0x7E00_0000) == 0x3600_0000;
            if !is_store && !is_cond_br && ((w & 0x1F) as usize) == cur_reg && cur_reg < 31 {
                return Vec::new();
            }
        }

        // Stop at basic-block leader boundary so we never steal an unrelated W0 from an earlier block!
        if leaders.contains(&ins_pc) {
            break;
        }
    }
    if let Some(h) = hi_part {
        return vec![h as usize];
    }
    if (19..=28).contains(&cur_reg) {
        if let Some(v) = func_consts[cur_reg] {
            return vec![v as usize];
        }
    }
    Vec::new()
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
    let pool_max = 0x40000usize.min(elf.data.len().saturating_sub(pool_off));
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

    // Precompute basic-block leaders across `.text` and per-function callee-saved / stack-slot constants
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    for f in &elf.fdes {
        leaders.insert(f.start);
    }
    let mut q = 0usize;
    while q + 4 <= t_sz && t_off + q + 4 <= elf.data.len() {
        let qw = r_u32(&elf.data, t_off + q);
        let qpc = t_va + q as u64;
        if let Some(tgt) = crate::arm64::decode_direct_branch_target(qpc, qw) {
            if tgt >= t_va && tgt < t_va + t_sz as u64 {
                leaders.insert(tgt);
            }
            if (qw & 0xFC00_0000) != 0x1400_0000 {
                leaders.insert(qpc + 4);
            }
        }
        q += 4;
    }

    let mut total_calls = 0usize;
    let mut bl_calls = 0usize;
    let mut tail_calls = 0usize;
    let mut id_to_calls: BTreeMap<usize, Vec<u64>> = BTreeMap::new();

    // Scan per-FDE (plus any gap callsites) so stack-slot & callee-saved constants propagate cleanly
    let mut visited_pcs: BTreeSet<u64> = BTreeSet::new();
    for f in &elf.fdes {
        if f.start < t_va || f.end > t_va + t_sz as u64 || f.size < 4 {
            continue;
        }
        let f_rel = (f.start - t_va) as usize;
        let f_len = f.size as usize;
        if t_off + f_rel + f_len > elf.data.len() {
            continue;
        }
        let mut has_disp_call = false;
        for off in (0..f_len).step_by(4) {
            let pc = f.start + off as u64;
            let w = r_u32(&elf.data, t_off + f_rel + off);
            if let Some((_, tgt)) = decode_b_bl_target(pc, w) {
                if tgt == disp_va {
                    has_disp_call = true;
                    break;
                }
            }
        }
        if !has_disp_call {
            continue;
        }

        let mut regs = [None::<u64>; 32];
        let mut func_consts = [None::<u32>; 32];
        let mut ambig = [false; 32];
        let mut stack_slots: BTreeMap<(usize, i64), Vec<u32>> = BTreeMap::new();
        for off in (0..f_len).step_by(4) {
            let w = r_u32(&elf.data, t_off + f_rel + off);
            if let Some((rd, is64, val)) = decode_mov_const(w, &regs) {
                regs[rd] = Some(val);
                if !is64 && (19..=28).contains(&rd) {
                    let v32 = val as u32;
                    if let Some(prev) = func_consts[rd] {
                        if prev != v32 {
                            ambig[rd] = true;
                        }
                    } else {
                        func_consts[rd] = Some(v32);
                    }
                }
            } else {
                // STUR Wt, [X29/SP, #simm9]
                if (w & 0xFFE0_0C00) == 0xB800_0000 {
                    let rt = (w & 0x1F) as usize;
                    let rn = ((w >> 5) & 0x1F) as usize;
                    let mut simm = ((w >> 12) & 0x1FF) as i64;
                    if (simm & 0x100) != 0 {
                        simm -= 0x200;
                    }
                    if let Some(v) = if rt == 31 { Some(0) } else { regs[rt] } {
                        let v32 = v as u32;
                        if (v32 as usize) + 2 < pool.len() {
                            let e = stack_slots.entry((rn, simm)).or_default();
                            if !e.contains(&v32) {
                                e.push(v32);
                            }
                        }
                    }
                } else if (w & 0xFFC0_0000) == 0xB900_0000 {
                    // STR Wt, [X29/SP, #uimm12*4]
                    let rt = (w & 0x1F) as usize;
                    let rn = ((w >> 5) & 0x1F) as usize;
                    let uimm = ((((w >> 10) & 0xFFF) as usize) * 4) as i64;
                    if let Some(v) = if rt == 31 { Some(0) } else { regs[rt] } {
                        let v32 = v as u32;
                        if (v32 as usize) + 2 < pool.len() {
                            let e = stack_slots.entry((rn, uimm)).or_default();
                            if !e.contains(&v32) {
                                e.push(v32);
                            }
                        }
                    }
                } else {
                    let rd = (w & 0x1F) as usize;
                    if rd < 31 {
                        regs[rd] = None;
                    }
                }
            }
        }
        for r in 19..=28 {
            if ambig[r] {
                func_consts[r] = None;
            }
        }

        for off in (0..f_len).step_by(4) {
            let p = f_rel + off;
            let pc = f.start + off as u64;
            let w = r_u32(&elf.data, t_off + p);
            if let Some((is_bl, tgt)) = decode_b_bl_target(pc, w) {
                if tgt == disp_va {
                    visited_pcs.insert(pc);
                    total_calls += 1;
                    if is_bl {
                        bl_calls += 1;
                    } else {
                        tail_calls += 1;
                    }
                    let sids = eval_reg_back(
                        &elf.data,
                        t_off,
                        t_va,
                        p,
                        0,
                        &leaders,
                        &func_consts,
                        &stack_slots,
                        elf,
                        pool.len(),
                    );
                    for sid in sids {
                        if sid + 2 < pool.len() {
                            id_to_calls.entry(sid).or_default().push(pc);
                        }
                    }
                }
            }
        }
    }

    let mut p = 0usize;
    while p + 4 <= t_sz && t_off + p + 4 <= elf.data.len() {
        let w = r_u32(&elf.data, t_off + p);
        let pc = t_va + p as u64;
        if !visited_pcs.contains(&pc) {
            if let Some((is_bl, tgt)) = decode_b_bl_target(pc, w) {
                if tgt == disp_va {
                    total_calls += 1;
                    if is_bl {
                        bl_calls += 1;
                    } else {
                        tail_calls += 1;
                    }
                    let empty_fc = [None::<u32>; 32];
                    let empty_ss = BTreeMap::new();
                    for sid in eval_reg_back(
                        &elf.data,
                        t_off,
                        t_va,
                        p,
                        0,
                        &leaders,
                        &empty_fc,
                        &empty_ss,
                        elf,
                        pool.len(),
                    ) {
                        if sid + 2 < pool.len() {
                            id_to_calls.entry(sid).or_default().push(pc);
                        }
                    }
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
    let static_snapshot: Vec<(usize, usize)> =
        entries.iter().map(|(&id, s)| (id, s.len())).collect();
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
) -> Result<(), String> {
    let res = decrypt_tprt_pool(elf, disp_va, pool_va, table_va)?;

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
    crate::cli::write_out_checked(out_file, &report, &summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Section;

    #[test]
    fn test_decrypt_one_supports_rolling_add_and_sub() {
        for is_sub in [false, true] {
            let step = HandlerStep {
                index: 7,
                va: 0x1000,
                xor_seen: true,
                c_xor: 0x5A,
                is_sub,
                c_add: Some(19),
                chk_seed: None,
            };
            let plain = b"ro.build.fingerprint";
            let mut key = 0x73u8;
            let mut pool = vec![0u8; 4];
            let id = pool.len();
            pool.push(key);
            pool.push((plain.len() as u8) ^ key);
            for (i, &ch) in plain.iter().enumerate() {
                pool.push(ch ^ key);
                let mixed = key.wrapping_add(i as u8) ^ step.c_xor;
                key = if is_sub {
                    mixed.wrapping_sub(19)
                } else {
                    mixed.wrapping_add(19)
                };
            }
            assert_eq!(
                decrypt_one(&pool, id, &step).as_deref(),
                Some("ro.build.fingerprint")
            );
        }
    }

    #[test]
    fn test_extract_handler_steps_decodes_eor_and_add_constants() {
        let mut buf = vec![0u8; 0x500];
        // Handler @ VA 0x1000 (file 0):
        // MOVZ W9, #0x37 (0x528006E9); EOR W12, W12, W9 (0x4A09018C); ADD W8, W12, #5 (0x11001588); B.NE +0 (0x54000001)
        let h_insns = [0x5280_06E9u32, 0x4A09_018C, 0x1100_1588, 0x5400_0001];
        for (i, w) in h_insns.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        // 100-entry pointer table @ VA 0x2000 (file 0x100): all pointing to 0x1000
        for idx in 0..100usize {
            buf[0x100 + idx * 8..0x108 + idx * 8].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 0x100,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".data.rel.ro".into(),
                    sh_type: 1,
                    sh_addr: 0x2000,
                    sh_offset: 0x100,
                    sh_size: 0x380,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        let steps = extract_handler_steps(&elf, 0x2000);
        assert_eq!(steps.len(), 100);
        assert!(steps[0].xor_seen);
        assert_eq!(steps[0].c_xor, 0x37);
        assert_eq!(steps[0].c_add, Some(5));
        assert!(!steps[0].is_sub);
    }

    #[test]
    fn test_extract_handler_steps_supports_w1_mix_reg_allocation() {
        let mut buf = vec![0u8; 0x500];
        // CF `libtprt.so` handler shape using `w1` as `mix_reg`:
        // ADD W1, W13, W14 (0x0B0E01A1); MOVZ W9, #0x42 (0x52800849);
        // EOR W1, W1, W9 (0x4A090021); ADD W13, W1, #7 (0x11001C2D); B.NE +0 (0x54000001)
        let h_insns = [
            0x0B0E_01A1u32,
            0x5280_0849,
            0x4A09_0021,
            0x1100_1C2D,
            0x5400_0001,
        ];
        for (i, w) in h_insns.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        for idx in 0..100usize {
            buf[0x100 + idx * 8..0x108 + idx * 8].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 0x100,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".data.rel.ro".into(),
                    sh_type: 1,
                    sh_addr: 0x2000,
                    sh_offset: 0x100,
                    sh_size: 0x380,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        let steps = extract_handler_steps(&elf, 0x2000);
        assert_eq!(steps[0].c_xor, 0x42);
        assert_eq!(steps[0].c_add, Some(7));
        assert!(!steps[0].is_sub);
    }

    #[test]
    fn test_auto_locate_tprt_pool_matches_magic_mod100_dispatcher() {
        let mut buf = vec![0u8; 0x300];
        // Dispatcher @ VA 0x1000 (file 0):
        // w0..w2 = %100 magic, w3 = ADR X9, +0x1F4 (target 0x1200 @ pc=0x100C -> delta=0x1F4: immlo=0, immhi=0x7D -> 0x10000FA9), w4 = BR X9 (0xD61F0120)
        let disp = [
            0x5290_A3E8u32,
            0x72AA_3D68,
            0x9B28_7C08,
            0x1000_0FA9,
            0xD61F_0120,
        ];
        for (i, w) in disp.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        // Handler0 @ VA 0x1040 (file 0x40): BL getter0 (0x1060 -> +8 insns -> 0x94000008); BL getter1 (0x1070 -> +11 insns -> 0x9400000B); RET
        buf[0x40..0x44].copy_from_slice(&0x9400_0008u32.to_le_bytes());
        buf[0x44..0x48].copy_from_slice(&0x9400_000Bu32.to_le_bytes());
        buf[0x48..0x4C].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // getter0 @ VA 0x1060 (file 0x60): ADR X0, +0x200 (0x1260: immlo=0, immhi=0x80 -> 0x10001000); RET
        buf[0x60..0x64].copy_from_slice(&0x1000_1000u32.to_le_bytes());
        buf[0x64..0x68].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // getter1 @ VA 0x1070 (file 0x70): ADR X0, +0x200 (0x1270 -> 0x10001000); RET
        buf[0x70..0x74].copy_from_slice(&0x1000_1000u32.to_le_bytes());
        buf[0x74..0x78].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // Table @ VA 0x1200 (file 0x200): slot[0] = 0x1040
        buf[0x200..0x208].copy_from_slice(&0x1040u64.to_le_bytes());

        let elf = Elf64::synthetic_for_test(
            buf,
            vec![
                Section {
                    name: ".text".into(),
                    sh_type: 1,
                    sh_addr: 0x1000,
                    sh_offset: 0,
                    sh_size: 0x100,
                    sh_link: 0,
                    sh_entsize: 0,
                },
                Section {
                    name: ".data.rel.ro".into(),
                    sh_type: 1,
                    sh_addr: 0x1200,
                    sh_offset: 0x200,
                    sh_size: 0x100,
                    sh_link: 0,
                    sh_entsize: 0,
                },
            ],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(
            auto_locate_tprt_pool(&elf),
            Some((0x1000, 0x1260, 0x1270, 0x1200))
        );
    }
}
