use crate::devirt::profile_func;
use crate::elf::{r_u32, Elf64, FdeFunc};
use crate::strings::{decode_adrp_page, DecryptedRef};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone)]
pub enum Edge {
    Uncond(u64),
    Cond {
        cond: String,
        target: u64,
        fallthrough: u64,
    },
    IndirectBr {
        #[allow(dead_code)]
        reg: usize,
        #[allow(dead_code)]
        jpt_base: Option<u64>,
        targets: Vec<u64>,
    },
    Ret,
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64, // exclusive
    pub insns: Vec<(u64, u32)>,
    pub edge: Option<Edge>,
    pub calls: Vec<String>,
    pub str_literals: Vec<String>,
    pub svcs: usize,
    pub is_dispatcher: bool,
    pub writes_state: Vec<(usize, i32)>, // (reg, state_val)
    pub csel_states: Option<(String, i32, i32)>, // (cond, true_state, false_state)
    pub cmp_const: Option<(usize, i32)>, // CMP Wreg, #const
}

fn cond_name(c: u32) -> &'static str {
    match c & 15 {
        0 => "EQ",
        1 => "NE",
        2 => "CS",
        3 => "CC",
        4 => "MI",
        5 => "PL",
        6 => "VS",
        7 => "VC",
        8 => "HI",
        9 => "LS",
        10 => "GE",
        11 => "LT",
        12 => "GT",
        13 => "LE",
        14 => "AL",
        _ => "NV",
    }
}

fn decode_branch(pc: u64, ins: u32) -> Option<Edge> {
    if ins == 0xD65F_03C0 {
        return Some(Edge::Ret);
    }
    if (ins & 0xFFFF_FC1F) == 0xD61F_0000 {
        return Some(Edge::IndirectBr {
            reg: ((ins >> 5) & 31) as usize,
            jpt_base: None,
            targets: Vec::new(),
        });
    }
    if (ins & 0xFC00_0000) == 0x1400_0000 {
        let mut imm = (ins & 0x03FF_FFFF) as i64;
        if (imm & 0x0200_0000) != 0 {
            imm -= 0x0400_0000;
        }
        return Some(Edge::Uncond((pc as i64 + imm * 4) as u64));
    }
    if (ins & 0xFF00_0010) == 0x5400_0000 {
        let mut imm = ((ins >> 5) & 0x7FFFF) as i64;
        if (imm & 0x40000) != 0 {
            imm -= 0x80000;
        }
        return Some(Edge::Cond {
            cond: cond_name(ins).to_string(),
            target: (pc as i64 + imm * 4) as u64,
            fallthrough: pc + 4,
        });
    }
    // CBZ / CBNZ (32/64)
    if (ins & 0x7E00_0000) == 0x3400_0000 {
        let mut imm = ((ins >> 5) & 0x7FFFF) as i64;
        if (imm & 0x40000) != 0 {
            imm -= 0x80000;
        }
        let is_nz = ((ins >> 24) & 1) != 0;
        let reg = ins & 31;
        let prefix = if (ins >> 31) != 0 { "X" } else { "W" };
        return Some(Edge::Cond {
            cond: format!("{}{}{}==0", if is_nz { "!" } else { "" }, prefix, reg),
            target: (pc as i64 + imm * 4) as u64,
            fallthrough: pc + 4,
        });
    }
    // TBZ / TBNZ
    if (ins & 0x7E00_0000) == 0x3600_0000 {
        let mut imm = ((ins >> 5) & 0x3FFF) as i64;
        if (imm & 0x2000) != 0 {
            imm -= 0x4000;
        }
        let is_nz = ((ins >> 24) & 1) != 0;
        let bit = (((ins >> 31) & 1) << 5) | ((ins >> 19) & 0x1F);
        let reg = ins & 31;
        return Some(Edge::Cond {
            cond: format!("TB{} X{},#{}", if is_nz { "NZ" } else { "Z" }, reg, bit),
            target: (pc as i64 + imm * 4) as u64,
            fallthrough: pc + 4,
        });
    }
    None
}

fn eval_cond_cmp(cond: &str, state: i32, cmp_const: i32) -> bool {
    let s64 = state as i64;
    let c64 = cmp_const as i64;
    let us = state as u32;
    let uc = cmp_const as u32;
    match cond {
        "EQ" => s64 == c64,
        "NE" => s64 != c64,
        "LT" => s64 < c64,
        "LE" => s64 <= c64,
        "GT" => s64 > c64,
        "GE" => s64 >= c64,
        "CC" | "LO" => us < uc,
        "LS" => us <= uc,
        "HI" => us > uc,
        "CS" | "HS" => us >= uc,
        _ => false,
    }
}

pub fn build_blocks(
    elf: &Elf64,
    f: &FdeFunc,
    plt_map: &BTreeMap<u64, String>,
    dec_refs: &[DecryptedRef],
) -> BTreeMap<u64, BasicBlock> {
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(f.start);

    let off = match elf.va_to_offset(f.start) {
        Some(o) => o,
        None => return BTreeMap::new(),
    };
    let len = (f.size as usize).min(elf.data.len().saturating_sub(off));

    // Pass 1: find all block leaders
    for p in (0..len).step_by(4) {
        let pc = f.start + p as u64;
        let ins = r_u32(&elf.data, off + p);
        if let Some(edge) = decode_branch(pc, ins) {
            match edge {
                Edge::Uncond(t) => {
                    if t >= f.start && t < f.end {
                        leaders.insert(t);
                    }
                }
                Edge::Cond {
                    target,
                    fallthrough,
                    ..
                } => {
                    if target >= f.start && target < f.end {
                        leaders.insert(target);
                    }
                    if fallthrough < f.end {
                        leaders.insert(fallthrough);
                    }
                }
                _ => {}
            }
            if pc + 4 < f.end {
                leaders.insert(pc + 4);
            }
        }
    }
    // Also add any .data->.text relocation targets falling inside [f.start, f.end)
    for (&_k, &v) in &elf.rela_relative {
        if v >= f.start && v < f.end {
            leaders.insert(v);
        }
    }

    let leader_vec: Vec<u64> = leaders.into_iter().collect();
    let mut blocks = BTreeMap::new();

    for (idx, &bstart) in leader_vec.iter().enumerate() {
        let bend = leader_vec.get(idx + 1).copied().unwrap_or(f.end);
        let mut insns = Vec::new();
        let mut edge = None;
        let mut calls = Vec::new();
        let mut str_literals = Vec::new();
        let mut svcs = 0usize;

        let mut movz_map: [Option<u32>; 32] = [None; 32];
        let mut const_map: [Option<i32>; 32] = [None; 32];
        let mut adrp_map: [Option<u64>; 32] = [None; 32];
        let mut csel_states: Option<(String, i32, i32)> = None;
        let mut cmp_const: Option<(usize, i32)> = None;
        let mut writes_state: Vec<(usize, i32)> = Vec::new();
        let mut jpt_base_found: Option<u64> = None;

        let mut pc = bstart;
        while pc < bend {
            let p = (pc - f.start) as usize;
            let ins = r_u32(&elf.data, off + p);
            insns.push((pc, ins));

            // String ref check
            let s_idx = dec_refs.partition_point(|r| r.call_va < pc);
            if s_idx < dec_refs.len()
                && dec_refs[s_idx].call_va == pc
                && dec_refs[s_idx].checksum_ok
            {
                let clean: String = dec_refs[s_idx]
                    .text
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect();
                str_literals.push(clean);
            }

            // MOVZ Wd, #imm16
            if (ins & 0xFFE0_0000) == 0x5280_0000 {
                let rd = (ins & 31) as usize;
                let imm = (ins >> 5) & 0xFFFF;
                movz_map[rd] = Some(imm);
                const_map[rd] = Some(imm as i32);
            }
            // MOVN Wd, #imm16
            else if (ins & 0xFFE0_0000) == 0x1280_0000 {
                let rd = (ins & 31) as usize;
                let imm = (ins >> 5) & 0xFFFF;
                const_map[rd] = Some((!imm) as i32);
                movz_map[rd] = None;
            }
            // MOVK Wd, #imm16, LSL #16
            else if (ins & 0xFFE0_0000) == 0x72A0_0000 {
                let rd = (ins & 31) as usize;
                if let Some(low) = movz_map[rd] {
                    let full = ((((ins >> 5) & 0xFFFF) << 16) | low) as i32;
                    const_map[rd] = Some(full);
                    writes_state.push((rd, full));
                }
                movz_map[rd] = None;
            }
            // CSEL Wd, Wn, Wm, cond
            else if (ins & 0xFFE0_0C00) == 0x1A80_0000 {
                let rd = (ins & 31) as usize;
                let rn = ((ins >> 5) & 31) as usize;
                let rm = ((ins >> 16) & 31) as usize;
                let cond = cond_name((ins >> 12) & 15).to_string();
                if let (Some(vt), Some(vf)) = (const_map[rn], const_map[rm]) {
                    if vt.unsigned_abs() > 0xFFFF && vf.unsigned_abs() > 0xFFFF {
                        csel_states = Some((cond, vt, vf));
                        const_map[rd] = None;
                    }
                }
            }
            // CMP Wn, Wm (SUBS WZR, Wn, Wm)
            else if (ins & 0xFFE0_FC1F) == 0x6B00_001F {
                let rn = ((ins >> 5) & 31) as usize;
                let rm = ((ins >> 16) & 31) as usize;
                if let Some(c) = const_map[rm] {
                    if c.unsigned_abs() > 0xFFFF {
                        cmp_const = Some((rn, c));
                    }
                } else if let Some(c) = const_map[rn] {
                    if c.unsigned_abs() > 0xFFFF {
                        cmp_const = Some((rm, c));
                    }
                }
            }
            // ADRP / ADD -> .data jump table
            else if let Some(page) = decode_adrp_page(pc, ins) {
                adrp_map[(ins & 31) as usize] = Some(page);
            } else if (ins & 0xFF80_0000) == 0x9100_0000 {
                let rn = ((ins >> 5) & 31) as usize;
                if let Some(page) = adrp_map[rn] {
                    let sh = if ((ins >> 22) & 1) != 0 { 12 } else { 0 };
                    let target_va = page + ((((ins >> 10) & 0xFFF) as u64) << sh);
                    if let Some(&t) = elf.rela_relative.get(&target_va) {
                        if t >= f.start && t < f.end {
                            jpt_base_found = Some(target_va);
                        }
                    }
                }
            }
            // BL
            else if (ins & 0xFC00_0000) == 0x9400_0000 {
                let mut imm = (ins & 0x03FF_FFFF) as i64;
                if (imm & 0x0200_0000) != 0 {
                    imm -= 0x0400_0000;
                }
                let tgt = (pc as i64 + imm * 4) as u64;
                let sym = plt_map
                    .get(&tgt)
                    .or_else(|| elf.addr_to_name.get(&tgt))
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:06x}", tgt));
                calls.push(sym);
            }
            // SVC #0
            else if (ins & 0xFFE0_001F) == 0xD400_0001 {
                svcs += 1;
            }

            if let Some(mut e) = decode_branch(pc, ins) {
                if let Edge::IndirectBr {
                    ref mut jpt_base,
                    ref mut targets,
                    ..
                } = e
                {
                    *jpt_base = jpt_base_found;
                    if let Some(jb) = jpt_base_found {
                        for slot in 0..64u64 {
                            if let Some(&t) = elf.rela_relative.get(&(jb + slot * 8)) {
                                if t >= f.start && t < f.end {
                                    targets.push(t);
                                } else {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
                edge = Some(e);
                break;
            }
            pc += 4;
        }
        if edge.is_none() && bend < f.end {
            edge = Some(Edge::Uncond(bend));
        }

        let is_pure_ctrl = calls.is_empty() && svcs == 0 && str_literals.is_empty();
        // Dispatcher tree node: either compares state against a 32-bit constant,
        // or is a tiny (<=3 insn) pure conditional/unconditional bridge (e.g. `B.NE disp` / `STR W, [sp]; B disp`)
        let has_state_cmp = cmp_const.is_some();
        let is_tiny_disp_hop = is_pure_ctrl
            && insns.len() <= 3
            && writes_state.is_empty()
            && !matches!(edge, Some(Edge::Ret) | Some(Edge::IndirectBr { .. }))
            && bstart != f.start;
        let is_dispatcher = is_pure_ctrl && (has_state_cmp || is_tiny_disp_hop);

        blocks.insert(
            bstart,
            BasicBlock {
                start: bstart,
                end: bend,
                insns,
                edge,
                calls,
                str_literals,
                svcs,
                is_dispatcher,
                writes_state,
                csel_states,
                cmp_const,
            },
        );
    }

    // Refine dispatcher tree: any block whose BOTH/ONLY outgoing edges stay inside dispatcher blocks and has no side effects is also a dispatcher skeleton node
    let mut changed = true;
    while changed {
        changed = false;
        let disp_set: BTreeSet<u64> = blocks
            .iter()
            .filter(|(_, b)| b.is_dispatcher)
            .map(|(&k, _)| k)
            .collect();
        let keys: Vec<u64> = blocks.keys().copied().collect();
        for k in keys {
            let b = &blocks[&k];
            if b.is_dispatcher
                || k == f.start
                || !b.calls.is_empty()
                || b.svcs > 0
                || !b.str_literals.is_empty()
            {
                continue;
            }
            if !b.writes_state.is_empty() || b.csel_states.is_some() {
                continue;
            }
            let pure_disp_target = match &b.edge {
                Some(Edge::Uncond(t)) => disp_set.contains(t),
                Some(Edge::Cond {
                    target,
                    fallthrough,
                    ..
                }) => disp_set.contains(target) && disp_set.contains(fallthrough),
                _ => false,
            };
            if pure_disp_target && b.insns.len() <= 6 {
                if let Some(bm) = blocks.get_mut(&k) {
                    bm.is_dispatcher = true;
                    changed = true;
                }
            }
        }
    }

    blocks
}

fn simulate_dispatch(
    blocks: &BTreeMap<u64, BasicBlock>,
    dispatch_entry: u64,
    state: i32,
) -> Option<u64> {
    let mut cur = dispatch_entry;
    let mut steps = 0usize;
    let mut active_cmp: Option<i32> = None;
    let mut seen = BTreeSet::new();

    while steps < 64 {
        steps += 1;
        let bb = blocks.get(&cur)?;
        if !bb.is_dispatcher && cur != dispatch_entry {
            return Some(cur);
        }
        if let Some((_, c)) = bb.cmp_const {
            active_cmp = Some(c);
        }
        if !seen.insert((cur, active_cmp)) {
            return None;
        }
        match &bb.edge {
            Some(Edge::Uncond(t)) => cur = *t,
            Some(Edge::Cond {
                cond,
                target,
                fallthrough,
            }) => {
                // If this tiny node holds no CMP of its own, only NE back-edge vs fallthrough
                let next = if let Some(c) = active_cmp {
                    if eval_cond_cmp(cond, state, c) {
                        *target
                    } else {
                        *fallthrough
                    }
                } else {
                    *fallthrough
                };
                cur = next;
            }
            _ => return None,
        }
    }
    None
}

pub fn deflatten_to_reports(
    elf: &Elf64,
    va: u64,
    plt_map: &BTreeMap<u64, String>,
    dec_refs: &[DecryptedRef],
) -> (String, String) {
    let f = elf.find_func_by_va(va).cloned().unwrap_or(FdeFunc {
        start: va,
        end: va + 0x400,
        size: 0x400,
    });
    let prof = profile_func(elf, &f, plt_map, dec_refs);
    let blocks = build_blocks(elf, &f, plt_map, dec_refs);

    let disp_count = blocks.values().filter(|b| b.is_dispatcher).count();
    let biz_blocks: Vec<&BasicBlock> = blocks.values().filter(|b| !b.is_dispatcher).collect();

    // Locate main dispatcher entry (most-targeted dispatcher block or first dispatcher block)
    let mut disp_in_deg: BTreeMap<u64, usize> = BTreeMap::new();
    for b in blocks.values() {
        match &b.edge {
            Some(Edge::Uncond(t)) if blocks.get(t).map(|x| x.is_dispatcher).unwrap_or(false) => {
                *disp_in_deg.entry(*t).or_insert(0) += 1;
            }
            Some(Edge::Cond {
                target,
                fallthrough,
                ..
            }) => {
                if blocks.get(target).map(|x| x.is_dispatcher).unwrap_or(false) {
                    *disp_in_deg.entry(*target).or_insert(0) += 1;
                }
                if blocks
                    .get(fallthrough)
                    .map(|x| x.is_dispatcher)
                    .unwrap_or(false)
                {
                    *disp_in_deg.entry(*fallthrough).or_insert(0) += 1;
                }
            }
            _ => {}
        }
    }
    let main_dispatch = disp_in_deg
        .iter()
        .max_by_key(|x| *x.1)
        .map(|x| *x.0)
        .or_else(|| blocks.values().find(|b| b.is_dispatcher).map(|b| b.start));

    let mut txt = String::new();
    let mut dot = String::new();

    let fname = prof.name.as_deref().unwrap_or("<unnamed>");
    txt.push_str(&format!(
        "====================================================================\n\
         DEFLATTENED CFG & PSEUDO-IR: {} @ 0x{:08x}..0x{:08x} ({} B)\n\
         Tag: {} | Raw BBs: {} (Dispatchers: {}, Business: {}) | BR: {} | SVC: {}\n\
         ====================================================================\n\n",
        fname,
        f.start,
        f.end,
        f.size,
        prof.tag,
        blocks.len(),
        disp_count,
        biz_blocks.len(),
        prof.br_count,
        prof.svc_count
    ));

    dot.push_str(&format!(
        "digraph \"{}_{:08x}\" {{\n  node [shape=box, fontname=\"Consolas\", fontsize=10];\n",
        fname, f.start
    ));

    // Reconstruct edges for every business block via symbolic state dispatch or direct/indirect branch
    let mut resolved_count = 0usize;
    let mut total_biz_edges = 0usize;

    // BFS order from entry block (f.start) for clean reading
    let mut order = Vec::new();
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    q.push_back(f.start);
    visited.insert(f.start);

    let mut block_succs: BTreeMap<u64, Vec<(String, u64)>> = BTreeMap::new();

    for b in &biz_blocks {
        let mut succs: Vec<(String, u64)> = Vec::new();
        match &b.edge {
            Some(Edge::Ret) => {}
            Some(Edge::IndirectBr { targets, .. }) => {
                for (i, &t) in targets.iter().enumerate() {
                    succs.push((format!("jpt[{}]", i), t));
                }
            }
            Some(Edge::Uncond(t)) => {
                if blocks.get(t).map(|x| x.is_dispatcher).unwrap_or(false) {
                    if let Some((cond, ts, fs)) = &b.csel_states {
                        total_biz_edges += 2;
                        if let Some(tt) = simulate_dispatch(&blocks, *t, *ts) {
                            succs.push((format!("if {}", cond), tt));
                            resolved_count += 1;
                        }
                        if let Some(ft) = simulate_dispatch(&blocks, *t, *fs) {
                            succs.push((format!("else !{}", cond), ft));
                            resolved_count += 1;
                        }
                    } else if let Some((_, st)) = b.writes_state.last() {
                        total_biz_edges += 1;
                        if let Some(nt) = simulate_dispatch(&blocks, *t, *st) {
                            succs.push(("next".to_string(), nt));
                            resolved_count += 1;
                        }
                    }
                } else {
                    succs.push(("next".to_string(), *t));
                }
            }
            Some(Edge::Cond {
                cond,
                target,
                fallthrough,
            }) => {
                let t_is_disp = blocks.get(target).map(|x| x.is_dispatcher).unwrap_or(false);
                let f_is_disp = blocks
                    .get(fallthrough)
                    .map(|x| x.is_dispatcher)
                    .unwrap_or(false);
                if t_is_disp || f_is_disp {
                    let disp_entry = if t_is_disp { *target } else { *fallthrough };
                    if let Some((c2, ts, fs)) = &b.csel_states {
                        total_biz_edges += 2;
                        if let Some(tt) = simulate_dispatch(&blocks, disp_entry, *ts) {
                            succs.push((format!("if {}", c2), tt));
                            resolved_count += 1;
                        }
                        if let Some(ft) = simulate_dispatch(&blocks, disp_entry, *fs) {
                            succs.push((format!("else !{}", c2), ft));
                            resolved_count += 1;
                        }
                    } else {
                        if t_is_disp {
                            if let Some((_, st)) = b.writes_state.last() {
                                if let Some(nt) = simulate_dispatch(&blocks, *target, *st) {
                                    succs.push((format!("if {}", cond), nt));
                                    resolved_count += 1;
                                }
                            }
                        } else {
                            succs.push((format!("if {}", cond), *target));
                        }
                        if f_is_disp {
                            if let Some((_, st)) = b.writes_state.last() {
                                if let Some(nt) = simulate_dispatch(&blocks, *fallthrough, *st) {
                                    succs.push((format!("else !{}", cond), nt));
                                    resolved_count += 1;
                                }
                            }
                        } else {
                            succs.push((format!("else !{}", cond), *fallthrough));
                        }
                    }
                } else {
                    succs.push((format!("if {}", cond), *target));
                    succs.push((format!("else !{}", cond), *fallthrough));
                }
            }
            None => {}
        }
        // Fallback: if block still has 0 edges, or is ENTRY falling into a dispatcher, try resolving via state
        if succs.is_empty() && !matches!(b.edge, Some(Edge::Ret)) {
            if let Some(md) = main_dispatch {
                if let Some((cond, ts, fs)) = &b.csel_states {
                    total_biz_edges += 2;
                    if let Some(tt) = simulate_dispatch(&blocks, md, *ts) {
                        succs.push((format!("if {}", cond), tt));
                        resolved_count += 1;
                    }
                    if let Some(ft) = simulate_dispatch(&blocks, md, *fs) {
                        succs.push((format!("else !{}", cond), ft));
                        resolved_count += 1;
                    }
                } else if let Some((_, st)) = b.writes_state.last() {
                    total_biz_edges += 1;
                    if let Some(nt) = simulate_dispatch(&blocks, md, *st) {
                        succs.push(("next".to_string(), nt));
                        resolved_count += 1;
                    }
                }
            }
        }
        // Also if ENTRY block itself had no explicit branch, fall through into block immediately after b.end
        if b.start == f.start && succs.is_empty() {
            if let Some((&next_va, _)) = blocks.range((b.end)..).next() {
                if blocks
                    .get(&next_va)
                    .map(|x| x.is_dispatcher)
                    .unwrap_or(false)
                {
                    if let Some((cond, ts, fs)) = &b.csel_states {
                        total_biz_edges += 2;
                        if let Some(tt) = simulate_dispatch(&blocks, next_va, *ts) {
                            succs.push((format!("if {}", cond), tt));
                            resolved_count += 1;
                        }
                        if let Some(ft) = simulate_dispatch(&blocks, next_va, *fs) {
                            succs.push((format!("else !{}", cond), ft));
                            resolved_count += 1;
                        }
                    } else if let Some((_, st)) = b.writes_state.last() {
                        total_biz_edges += 1;
                        if let Some(nt) = simulate_dispatch(&blocks, next_va, *st) {
                            succs.push(("next".to_string(), nt));
                            resolved_count += 1;
                        }
                    }
                }
            }
        }
        block_succs.insert(b.start, succs);
    }

    while let Some(cur) = q.pop_front() {
        order.push(cur);
        if let Some(succs) = block_succs.get(&cur) {
            for (_, tgt) in succs {
                if blocks.contains_key(tgt) && visited.insert(*tgt) {
                    q.push_back(*tgt);
                }
            }
        }
    }
    // Append any unreached business blocks
    for b in &biz_blocks {
        if visited.insert(b.start) {
            order.push(b.start);
        }
    }

    txt.push_str(&format!(
        "Dispatcher State Edges Resolved: {}/{} (Reachable Recovered Blocks: {})\n\n",
        resolved_count,
        total_biz_edges,
        order.len()
    ));

    for addr in &order {
        let Some(b) = blocks.get(addr) else {
            continue;
        };
        if b.is_dispatcher && *addr != f.start {
            continue;
        }
        let succs = block_succs.get(addr).cloned().unwrap_or_default();
        let entry_mark = if *addr == f.start { " [ENTRY]" } else { "" };
        let ret_mark = if matches!(b.edge, Some(Edge::Ret)) {
            " [RET]"
        } else {
            ""
        };
        txt.push_str(&format!(
            "BB_0x{:08x}{} (0x{:08x}..0x{:08x}, {} insns){}\n",
            b.start,
            entry_mark,
            b.start,
            b.end,
            b.insns.len(),
            ret_mark
        ));
        for c in &b.calls {
            txt.push_str(&format!("  CALL  {}\n", c));
        }
        for s in &b.str_literals {
            txt.push_str(&format!("  STR   {:?}\n", s));
        }
        if b.svcs > 0 {
            txt.push_str(&format!("  SVC   x{}\n", b.svcs));
        }
        for (lbl, tgt) in &succs {
            txt.push_str(&format!("  -> {} => BB_0x{:08x}\n", lbl, tgt));
            dot.push_str(&format!(
                "  \"0x{:08x}\" -> \"0x{:08x}\" [label=\"{}\"];\n",
                b.start,
                tgt,
                lbl.replace('"', "\\\"")
            ));
        }
        if succs.is_empty() && matches!(b.edge, Some(Edge::Ret)) {
            txt.push_str("  -> RETURN\n");
        }
        txt.push('\n');

        let mut label_parts = vec![format!("0x{:08x}", b.start)];
        for c in b.calls.iter().take(3) {
            label_parts.push(format!("call {}", c));
        }
        for s in b.str_literals.iter().take(2) {
            label_parts.push(format!("\\\"{}\\\"", s.replace('"', "'")));
        }
        if matches!(b.edge, Some(Edge::Ret)) {
            label_parts.push("RET".to_string());
        }
        dot.push_str(&format!(
            "  \"0x{:08x}\" [label=\"{}\"];\n",
            b.start,
            label_parts.join("\\n")
        ));
    }

    dot.push_str("}\n");
    (txt, dot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deflatten_to_reports_recovers_cfg_and_emits_dot() {
        let mut code = Vec::new();
        // Entry 0x1000: STP x29, x30, [sp, #-16]!; MOV w8, #1; B 0x100c (disp)
        // Disp  0x100c: CMP w8, #1; B.EQ 0x101c; CMP w8, #2; B.EQ 0x1028
        // B1    0x101c: MOV w0, #7; MOV w8, #2; B 0x100c
        // B2    0x1028: LDP x29, x30, [sp], #16; RET
        for w in [
            0xA9BF_7BFDu32,
            0x5280_0028,
            0x1400_0001,
            0x7100_051F,
            0x5400_0060,
            0x7100_091F,
            0x5400_0060,
            0x5280_00E0,
            0x5280_0048,
            0x17FF_FFFB,
            0xA8C1_7BFD,
            0xD65F_03C0,
        ] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::from_raw_arm64(code, 0x1000).unwrap();
        let (txt, dot) = deflatten_to_reports(&elf, 0x1000, &BTreeMap::new(), &[]);
        assert!(txt.contains("0x00001000"));
        assert!(dot.starts_with("digraph "));
        assert!(dot.contains("0x00001028"));
    }
}
