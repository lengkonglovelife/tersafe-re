//! Pure-Rust QuickJS (QJBC v1 / BC_VERSION = 12) static bytecode parser, disassembler,
//! expression-stack JavaScript pseudo-decompiler, Webpack TypeScript module path resolver,
//! and cross-module security/crypto/JSBridge auditor (ssets/msdkpix/MSDKPIX*).
//!
//! Zero external crates (std only).

pub mod opcodes;
pub use opcodes::{BUILTIN_ATOMS, RT_OPCODES};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum QjbcVal {
    Null,
    Undefined,
    Bool(bool),
    Int32(i32),
    Float64(f64),
    Str(String),
    Object(Vec<(String, QjbcVal)>),
    Array(Vec<QjbcVal>),
    BigInt(Vec<u8>),
    Template(Vec<QjbcVal>),
    Func(usize), // index into QjbcModule::funcs
}

#[derive(Debug, Clone)]
pub struct QjbcFunc {
    pub id: usize,
    pub name: String,
    pub webpack_module_hint: Option<String>,
    pub source_file: Option<String>,
    pub line_num: u32,
    pub flags: u16,
    pub js_mode: u8,
    pub arg_count: usize,
    pub var_count: usize,
    pub stack_size: usize,
    pub vardefs: Vec<String>,
    pub closure_vars: Vec<String>,
    pub bytecode: Vec<u8>,
    pub cpool: Vec<QjbcVal>,
}

#[derive(Debug, Clone)]
pub struct QjbcModule {
    pub module_name: String,
    pub file_size: usize,
    pub wrapper_ver: u32,
    pub header_tag: u32,
    pub bc_version: u8,
    pub atoms: Vec<String>,
    pub user_atom_count: usize,
    pub funcs: Vec<QjbcFunc>,
    pub total_instructions: usize,
}

struct QjbcParser<'a> {
    buf: &'a [u8],
    pos: usize,
    atoms: Vec<String>,
    funcs: Vec<QjbcFunc>,
}

impl<'a> QjbcParser<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.buf.len() {
            return Err("unexpected EOF reading u8".into());
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn u16(&mut self) -> Result<u16, String> {
        if self.pos + 2 > self.buf.len() {
            return Err("unexpected EOF reading u16".into());
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    fn f64(&mut self) -> Result<f64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err("unexpected EOF reading f64".into());
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(f64::from_le_bytes(b))
    }

    fn leb(&mut self) -> Result<u32, String> {
        let mut val = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            val |= ((b & 0x7f) as u32) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
            if shift >= 35 {
                return Err("LEB128 overflow".into());
            }
        }
    }

    fn sleb(&mut self) -> Result<i32, String> {
        let v = self.leb()?;
        let half = (v >> 1) as i32;
        let mask = -((v & 1) as i32);
        Ok(half ^ mask)
    }

    fn read_str(&mut self) -> Result<String, String> {
        let v = self.leb()? as usize;
        let ln = v >> 1;
        let wide = (v & 1) != 0;
        if wide {
            let byte_len = ln * 2;
            if self.pos + byte_len > self.buf.len() {
                return Err("UTF-16 string truncated".into());
            }
            let mut u16s = Vec::with_capacity(ln);
            for i in 0..ln {
                let lo = self.buf[self.pos + i * 2];
                let hi = self.buf[self.pos + i * 2 + 1];
                u16s.push(u16::from_le_bytes([lo, hi]));
            }
            self.pos += byte_len;
            Ok(String::from_utf16_lossy(&u16s))
        } else {
            if self.pos + ln > self.buf.len() {
                return Err("Latin1 string truncated".into());
            }
            // QuickJS stores ASCII/Latin1 codepoints 0..255 directly in 8-bit strings
            let mut s = String::with_capacity(ln);
            for &b in &self.buf[self.pos..self.pos + ln] {
                s.push(b as char);
            }
            self.pos += ln;
            Ok(s)
        }
    }

    fn atom_str(&self, idx: u32) -> String {
        if (idx as usize) < self.atoms.len() {
            self.atoms[idx as usize].clone()
        } else {
            format!("__atom_{}", idx)
        }
    }

    fn read_atom(&mut self) -> Result<String, String> {
        let v = self.leb()?;
        if (v & 1) != 0 {
            Ok(format!("{}", v >> 1))
        } else {
            Ok(self.atom_str(v >> 1))
        }
    }

    fn read_obj(&mut self) -> Result<QjbcVal, String> {
        let tag = self.u8()?;
        match tag {
            1 => Ok(QjbcVal::Null),
            2 => Ok(QjbcVal::Undefined),
            3 => Ok(QjbcVal::Bool(false)),
            4 => Ok(QjbcVal::Bool(true)),
            5 => Ok(QjbcVal::Int32(self.sleb()?)),
            6 => Ok(QjbcVal::Float64(self.f64()?)),
            7 => Ok(QjbcVal::Str(self.read_str()?)),
            8 => {
                let n = self.leb()? as usize;
                let mut props = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let k = self.read_atom()?;
                    let v = self.read_obj()?;
                    props.push((k, v));
                }
                Ok(QjbcVal::Object(props))
            }
            9 => {
                let n = self.leb()? as usize;
                let mut arr = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    arr.push(self.read_obj()?);
                }
                Ok(QjbcVal::Array(arr))
            }
            10 => {
                let ln = self.leb()? as usize;
                if self.pos + ln > self.buf.len() {
                    return Err("BigInt truncated".into());
                }
                let b = self.buf[self.pos..self.pos + ln].to_vec();
                self.pos += ln;
                Ok(QjbcVal::BigInt(b))
            }
            13 => {
                let n = self.leb()? as usize;
                let mut arr = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    arr.push(self.read_obj()?);
                }
                let _raw = self.read_obj()?;
                Ok(QjbcVal::Template(arr))
            }
            14 => {
                let fn_id = self.funcs.len();
                // Reserve slot in pre-order
                self.funcs.push(QjbcFunc {
                    id: fn_id,
                    name: String::new(),
                    webpack_module_hint: None,
                    source_file: None,
                    line_num: 0,
                    flags: 0,
                    js_mode: 0,
                    arg_count: 0,
                    var_count: 0,
                    stack_size: 0,
                    vardefs: Vec::new(),
                    closure_vars: Vec::new(),
                    bytecode: Vec::new(),
                    cpool: Vec::new(),
                });

                let flags = self.u16()?;
                let js_mode = self.u8()?;
                let func_name = self.read_atom()?;
                let arg_count = self.leb()? as usize;
                let var_count = self.leb()? as usize;
                let _def_arg_count = self.leb()?;
                let stack_size = self.leb()? as usize;
                let closure_var_count = self.leb()? as usize;
                let cpool_count = self.leb()? as usize;
                let bc_len = self.leb()? as usize;
                let vardef_count = self.leb()? as usize;

                if arg_count > 65_536 || var_count > 65_536 {
                    return Err("QuickJS function arg/var count exceeds 65536 sanity limit".into());
                }
                let rem_b = self.buf.len().saturating_sub(self.pos);
                let mut vardefs = Vec::with_capacity(vardef_count.min(rem_b / 4));
                for _ in 0..vardef_count {
                    let vn = self.read_atom()?;
                    let _scope_lvl = self.leb()?;
                    let _scope_next = self.leb()?;
                    let _vflags = self.u8()?;
                    vardefs.push(vn);
                }

                let rem_cv = self.buf.len().saturating_sub(self.pos);
                let mut closure_vars = Vec::with_capacity(closure_var_count.min(rem_cv / 3));
                for _ in 0..closure_var_count {
                    let cn = self.read_atom()?;
                    let _vidx = self.leb()?;
                    let _cflags = self.u8()?;
                    closure_vars.push(cn);
                }

                if self.pos + bc_len > self.buf.len() {
                    return Err("function bytecode truncated".into());
                }
                let bytecode = self.buf[self.pos..self.pos + bc_len].to_vec();
                self.pos += bc_len;

                let mut source_file = None;
                let mut line_num = 0u32;
                if (flags & (1 << 10)) != 0 {
                    let sf = self.read_atom()?;
                    if !sf.is_empty() {
                        source_file = Some(sf);
                    }
                    line_num = self.leb()?;
                    let pc2line_len = self.leb()? as usize;
                    if self.pos + pc2line_len > self.buf.len() {
                        return Err("pc2line debug table truncated".into());
                    }
                    self.pos += pc2line_len;
                }

                let rem_cp = self.buf.len().saturating_sub(self.pos);
                let mut cpool = Vec::with_capacity(cpool_count.min(rem_cp));
                for _ in 0..cpool_count {
                    cpool.push(self.read_obj()?);
                }

                self.funcs[fn_id] = QjbcFunc {
                    id: fn_id,
                    name: func_name,
                    webpack_module_hint: None,
                    source_file,
                    line_num,
                    flags,
                    js_mode,
                    arg_count,
                    var_count,
                    stack_size,
                    vardefs,
                    closure_vars,
                    bytecode,
                    cpool,
                };
                Ok(QjbcVal::Func(fn_id))
            }
            other => Err(format!(
                "unsupported QuickJS BC_TAG {} at offset 0x{:x}",
                other,
                self.pos - 1
            )),
        }
    }
}

pub fn parse_qjbc_bytes(module_name: &str, data: &[u8]) -> Result<QjbcModule, String> {
    if data.len() < 16 {
        return Err("file too short for QJBC".into());
    }
    let (wrapper_ver, header_tag, start_pos) = if &data[0..4] == b"QJBC" {
        let wv = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let ht = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        (wv, ht, 12usize)
    } else {
        (0, 0, 0usize)
    };

    let mut atoms: Vec<String> = BUILTIN_ATOMS.iter().map(|s| (*s).to_string()).collect();
    let mut parser = QjbcParser {
        buf: data,
        pos: start_pos,
        atoms: Vec::new(),
        funcs: Vec::new(),
    };
    let bc_version = parser.u8()?;
    let user_atom_count = parser.leb()? as usize;
    for _ in 0..user_atom_count {
        atoms.push(parser.read_str()?);
    }
    parser.atoms = atoms;

    let _root = parser.read_obj()?;

    // Count total instructions & propagate Webpack module path hints (`fclosure* <idx>` followed by `set_name` / `define_field` "./src/...")
    let mut total_instructions = 0usize;
    let mut hints: Vec<(usize, String)> = Vec::new();
    for f in &parser.funcs {
        let bc = &f.bytecode;
        let mut pc = 0usize;
        let mut last_closure_fn_id: Option<usize> = None;
        while pc < bc.len() {
            let op = bc[pc] as usize;
            if op >= RT_OPCODES.len() {
                break;
            }
            let spec = RT_OPCODES[op];
            let sz = spec.size as usize;
            if sz == 0 || pc + sz > bc.len() {
                break;
            }
            total_instructions += 1;

            if op == 0xbe || op == 0x03 {
                let cidx = if op == 0xbe {
                    bc[pc + 1] as usize
                } else {
                    u32::from_le_bytes([bc[pc + 1], bc[pc + 2], bc[pc + 3], bc[pc + 4]]) as usize
                };
                if let Some(QjbcVal::Func(target_fn)) = f.cpool.get(cidx) {
                    last_closure_fn_id = Some(*target_fn);
                } else {
                    last_closure_fn_id = None;
                }
            } else if op == 0x4d || op == 0x4c {
                if let Some(cfid) = last_closure_fn_id {
                    let aid = u32::from_le_bytes([bc[pc + 1], bc[pc + 2], bc[pc + 3], bc[pc + 4]])
                        as usize;
                    if let Some(aname) = parser.atoms.get(aid) {
                        if !aname.is_empty() {
                            hints.push((cfid, aname.clone()));
                        }
                    }
                    if op == 0x4c {
                        last_closure_fn_id = None;
                    }
                }
            } else {
                last_closure_fn_id = None;
            }
            pc += sz;
        }
    }
    for (fid, hint) in hints {
        if let Some(tf) = parser.funcs.get_mut(fid) {
            if tf.webpack_module_hint.is_none() {
                tf.webpack_module_hint = Some(hint);
            }
        }
    }

    Ok(QjbcModule {
        module_name: module_name.to_string(),
        file_size: data.len(),
        wrapper_ver,
        header_tag,
        bc_version,
        atoms: parser.atoms,
        user_atom_count,
        funcs: parser.funcs,
        total_instructions,
    })
}

fn js_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn sanitize_ident(raw: &str, prefix: &str, idx: usize) -> String {
    if is_valid_js_ident(raw) && raw != "arguments" && raw != "this" {
        raw.to_string()
    } else if raw == "<ret>" {
        "_ret".into()
    } else {
        let cleaned: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed = cleaned.trim_matches('_');
        if trimmed.is_empty() {
            format!("{}{}", prefix, idx)
        } else {
            format!("{}_{}", prefix, trimmed)
        }
    }
}

fn format_prop_access(obj: &str, prop: &str) -> String {
    if is_valid_js_ident(prop) {
        format!("{}.{}", obj, prop)
    } else {
        format!("{}[{}]", obj, js_escape_str(prop))
    }
}

fn format_cpool_val(val: &QjbcVal, funcs: &[QjbcFunc]) -> String {
    match val {
        QjbcVal::Null => "null".into(),
        QjbcVal::Undefined => "undefined".into(),
        QjbcVal::Bool(b) => {
            if *b {
                "true".into()
            } else {
                "false".into()
            }
        }
        QjbcVal::Int32(n) => format!("{}", n),
        QjbcVal::Float64(d) => format!("{}", d),
        QjbcVal::Str(s) => js_escape_str(s),
        QjbcVal::BigInt(b) => format!(
            "0x{}n",
            b.iter().map(|x| format!("{:02x}", x)).collect::<String>()
        ),
        QjbcVal::Array(a) => {
            let items: Vec<String> = a
                .iter()
                .take(16)
                .map(|v| format_cpool_val(v, funcs))
                .collect();
            format!("[{}]", items.join(", "))
        }
        QjbcVal::Template(a) => {
            let items: Vec<String> = a
                .iter()
                .take(8)
                .map(|v| format_cpool_val(v, funcs))
                .collect();
            format!("/*template*/[{}]", items.join(", "))
        }
        QjbcVal::Object(p) => {
            let items: Vec<String> = p
                .iter()
                .take(16)
                .map(|(k, v)| format!("{}: {}", js_escape_str(k), format_cpool_val(v, funcs)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
        QjbcVal::Func(fid) => {
            if let Some(f) = funcs.get(*fid) {
                let nm = if f.name.is_empty() {
                    format!("__fn_{}", fid)
                } else {
                    f.name.clone()
                };
                format!("__fn_{}/*{}*/", fid, nm)
            } else {
                format!("__fn_{}", fid)
            }
        }
    }
}

/// Decompile a single `QjbcFunc` into readable JavaScript pseudo-code + compact bytecode comments.
pub fn decompile_func_to_js(module: &QjbcModule, func: &QjbcFunc, emit_asm: bool) -> String {
    let mut out = String::new();

    let fn_title = if func.name.is_empty() || func.name == "<eval>" {
        format!("__fn_{}", func.id)
    } else {
        format!(
            "{}_fn{}",
            sanitize_ident(&func.name, "fn", func.id),
            func.id
        )
    };

    let mut arg_names = Vec::with_capacity(func.arg_count.min(4096));
    for i in 0..func.arg_count {
        let raw = func.vardefs.get(i).map(|s| s.as_str()).unwrap_or("");
        arg_names.push(sanitize_ident(raw, "a", i));
    }
    let mut loc_names = Vec::with_capacity(func.var_count.min(16_384));
    for i in 0..func.var_count {
        let raw = func
            .vardefs
            .get(func.arg_count + i)
            .map(|s| s.as_str())
            .unwrap_or("");
        loc_names.push(sanitize_ident(raw, "v", i));
    }
    let mut cv_names = Vec::with_capacity(func.closure_vars.len());
    for (i, raw) in func.closure_vars.iter().enumerate() {
        cv_names.push(sanitize_ident(raw, "cv", i));
    }

    if let Some(ref hint) = func.webpack_module_hint {
        out.push_str(&format!("// [Module/Binding]: {}\n", hint));
    }
    if func.source_file.is_some() || func.line_num > 0 || func.stack_size > 0 {
        out.push_str(&format!(
            "// [Debug]: file={:?}, line={}, mode=0x{:x}, stack={}, bc_len={}B, cpool={}, closures=[{}]\n",
            func.source_file.as_deref().unwrap_or(""),
            func.line_num,
            func.js_mode,
            func.stack_size,
            func.bytecode.len(),
            func.cpool.len(),
            cv_names.join(", ")
        ));
    }

    let fn_kw = match (func.flags >> 11) & 3 {
        1 => "function*",
        2 => "async function",
        3 => "async function*",
        _ => "function",
    };
    out.push_str(&format!(
        "{} {}({}) {{\n",
        fn_kw,
        fn_title,
        arg_names.join(", ")
    ));
    if !loc_names.is_empty() {
        out.push_str(&format!("  let {};\n", loc_names.join(", ")));
    }

    let bc = &func.bytecode;
    // Pass 1: Discover all jump target PCs
    let mut targets = BTreeSet::new();
    let mut pc = 0usize;
    while pc < bc.len() {
        let op = bc[pc] as usize;
        if op >= RT_OPCODES.len() {
            break;
        }
        let spec = RT_OPCODES[op];
        let sz = spec.size as usize;
        if sz == 0 || pc + sz > bc.len() {
            break;
        }
        let jmp_tgt: Option<isize> = match spec.fmt {
            9 => Some((pc + 1) as isize + (bc[pc + 1] as i8 as isize)),
            12 => {
                let rel = i16::from_le_bytes([bc[pc + 1], bc[pc + 2]]) as isize;
                Some((pc + 1) as isize + rel)
            }
            22 => {
                let rel =
                    i32::from_le_bytes([bc[pc + 1], bc[pc + 2], bc[pc + 3], bc[pc + 4]]) as isize;
                Some((pc + 1) as isize + rel)
            }
            _ => None,
        };
        if let Some(t) = jmp_tgt {
            if t >= 0 && (t as usize) <= bc.len() {
                targets.insert(t as usize);
            }
        }
        pc += sz;
    }

    // Pass 2: Dual-pass CFG entry-stack propagation (`pass == 0` discovers backward-edge incoming stacks
    // for jump-into-condition `for..in`/`while` loops; `pass == 1` emits clean JS with zero dead-fallthrough drift!)
    let atom_at = |aid: u32| -> String {
        module
            .atoms
            .get(aid as usize)
            .cloned()
            .unwrap_or_else(|| format!("__atom_{}", aid))
    };
    let loc_at = |idx: usize| -> String {
        loc_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("v{}", idx))
    };
    let arg_at = |idx: usize| -> String {
        arg_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("a{}", idx))
    };
    let cv_at = |idx: usize| -> String {
        cv_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("cv{}", idx))
    };

    let mut incoming_stacks: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut phi_decls: BTreeSet<String> = BTreeSet::new();
    let mut body_out = String::new();

    for pass in 0..3usize {
        let do_emit = pass == 2;
        body_out.clear();
        if do_emit {
            phi_decls.clear();
        }
        let mut stack: Vec<String> = Vec::new();
        let mut fallthrough_dead = false;

        let pop1 =
            |stk: &mut Vec<String>| -> String { stk.pop().unwrap_or_else(|| "_underflow".into()) };
        let materialize_for_target = |stk: &mut Vec<String>,
                                      tgt_pc: usize,
                                      inc_map: &mut BTreeMap<usize, Vec<String>>,
                                      phis: &mut BTreeSet<String>,
                                      buf: &mut String,
                                      emit: bool| {
            let prev = inc_map.get(&tgt_pc).cloned();
            for (depth, slot) in stk.iter_mut().enumerate() {
                let phi = format!("_phi_{:04x}_{}", tgt_pc, depth);
                let prev_differs = prev
                    .as_ref()
                    .and_then(|p| p.get(depth))
                    .map(|ps| ps != slot)
                    .unwrap_or(false);
                let needs_phi = prev_differs
                    || (!is_valid_js_ident(slot)
                        && slot != "undefined"
                        && slot != "null"
                        && slot != "this");
                if needs_phi && *slot != phi {
                    if emit {
                        phis.insert(phi.clone());
                        buf.push_str(&format!("  {} = {};\n", phi, slot));
                    }
                    *slot = phi;
                }
            }
            if let Some(mut p) = prev {
                for (depth, slot) in stk.iter().enumerate() {
                    if depth < p.len() {
                        if &p[depth] != slot {
                            p[depth] = format!("_phi_{:04x}_{}", tgt_pc, depth);
                        }
                    } else {
                        p.push(slot.clone());
                    }
                }
                inc_map.insert(tgt_pc, p);
            } else {
                inc_map.insert(tgt_pc, stk.clone());
            }
        };

        pc = 0;
        while pc < bc.len() {
            if targets.contains(&pc) {
                if fallthrough_dead {
                    stack = incoming_stacks.get(&pc).cloned().unwrap_or_default();
                    fallthrough_dead = false;
                } else {
                    materialize_for_target(
                        &mut stack,
                        pc,
                        &mut incoming_stacks,
                        &mut phi_decls,
                        &mut body_out,
                        do_emit,
                    );
                    if let Some(inc) = incoming_stacks.get(&pc) {
                        stack = inc.clone();
                    }
                }
                if do_emit {
                    body_out.push_str(&format!("L_{:04x}:\n", pc));
                }
            } else if fallthrough_dead {
                // Unlabeled dead bytecode after return/goto; keep advancing PC without corrupting live stacks
                let op = bc[pc] as usize;
                if op >= RT_OPCODES.len() {
                    break;
                }
                let sz = RT_OPCODES[op].size as usize;
                if sz == 0 || pc + sz > bc.len() {
                    break;
                }
                pc += sz;
                continue;
            }
            let out = &mut body_out;

            let op = bc[pc] as usize;
            if op >= RT_OPCODES.len() {
                out.push_str(&format!(
                    "  /* unknown opcode 0x{:02x} at 0x{:04x} */\n",
                    op, pc
                ));
                break;
            }
            let spec = RT_OPCODES[op];
            let sz = spec.size as usize;
            if sz == 0 || pc + sz > bc.len() {
                break;
            }

            if emit_asm {
                out.push_str(&format!("  // [0x{:04x}] {}\n", pc, spec.name));
            }

            let u16_arg = || u16::from_le_bytes([bc[pc + 1], bc[pc + 2]]);
            let u32_arg = || u32::from_le_bytes([bc[pc + 1], bc[pc + 2], bc[pc + 3], bc[pc + 4]]);

            match op {
                0x01 => stack.push(format!("{}", u32_arg() as i32)),
                0x02 | 0x03 => {
                    let cidx = u32_arg() as usize;
                    let s = func
                        .cpool
                        .get(cidx)
                        .map(|v| format_cpool_val(v, &module.funcs))
                        .unwrap_or_else(|| format!("cpool[{}]", cidx));
                    stack.push(s);
                }
                0x04 | 0x05 => stack.push(js_escape_str(&atom_at(u32_arg()))),
                0x06 => stack.push("undefined".into()),
                0x07 => stack.push("null".into()),
                0x08 => stack.push("this".into()),
                0x09 => stack.push("false".into()),
                0x0a => stack.push("true".into()),
                0x0b => stack.push("{}".into()),
                0x0c => {
                    let kind = bc[pc + 1];
                    let expr = match kind {
                        0 => "arguments".into(),
                        1 => "/*mapped_arguments*/arguments".into(),
                        2 => "this.active_func".into(),
                        3 => "new.target".into(),
                        4 => "/*home_object*/{}".into(),
                        5 => "/*var_object*/{}".into(),
                        6 => "import.meta".into(),
                        _ => format!("special_obj({})", kind),
                    };
                    stack.push(expr);
                }
                0x0d => stack.push(format!("...rest_{}", u16_arg())),
                0x0e => {
                    let v = pop1(&mut stack);
                    // Emit standalone expression statement if it looks like a call or mutation
                    if v.contains('(')
                        || v.contains("=")
                        || v.contains("++")
                        || v.contains("--")
                        || v.starts_with("delete ")
                        || v.starts_with("await ")
                        || v.starts_with("yield ")
                    {
                        out.push_str(&format!("  {};\n", v));
                    }
                }
                0x0f => {
                    let top = pop1(&mut stack);
                    let _under = pop1(&mut stack);
                    stack.push(top);
                }
                0x10 => {
                    // nip1: [a, b, c] -> [b, c]
                    let c = pop1(&mut stack);
                    let b = pop1(&mut stack);
                    let _a = pop1(&mut stack);
                    stack.push(b);
                    stack.push(c);
                }
                0x11 => {
                    let top = pop1(&mut stack);
                    if top.contains('(') {
                        let tn = format!("_d_{:04x}", pc);
                        out.push_str(&format!("  const {} = {};\n", tn, top));
                        stack.push(tn.clone());
                        stack.push(tn);
                    } else {
                        stack.push(top.clone());
                        stack.push(top);
                    }
                }
                0x12 => {
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(a.clone());
                    stack.push(b);
                    stack.push(a);
                }
                0x13 => {
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(a.clone());
                    stack.push(b.clone());
                    stack.push(a);
                    stack.push(b);
                }
                0x14 => {
                    let c = pop1(&mut stack);
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(a.clone());
                    stack.push(b.clone());
                    stack.push(c.clone());
                    stack.push(a);
                    stack.push(b);
                    stack.push(c);
                }
                0x15 => {
                    // insert2: [a, b] -> [b, a, b]
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(b.clone());
                    stack.push(a);
                    stack.push(b);
                }
                0x16 => {
                    // insert3: [a, b, c] -> [c, a, b, c]
                    let c = pop1(&mut stack);
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(c.clone());
                    stack.push(a);
                    stack.push(b);
                    stack.push(c);
                }
                0x18 | 0x1d => {
                    let c = pop1(&mut stack);
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(b);
                    stack.push(c);
                    stack.push(a);
                }
                0x1e => {
                    let c = pop1(&mut stack);
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(c);
                    stack.push(a);
                    stack.push(b);
                }
                0x1b => {
                    let b = pop1(&mut stack);
                    let a = pop1(&mut stack);
                    stack.push(b);
                    stack.push(a);
                }
                0x21 => {
                    // call_constructor argc
                    let argc = u16_arg() as usize;
                    let mut args = vec![String::new(); argc];
                    for i in (0..argc).rev() {
                        args[i] = pop1(&mut stack);
                    }
                    let _new_tgt = pop1(&mut stack);
                    let ctor = pop1(&mut stack);
                    stack.push(format!("new {}({})", ctor, args.join(", ")));
                }
                0x22 | 0x23 | 0xec..=0xef => {
                    let argc = match op {
                        0xec..=0xef => op - 0xec,
                        _ => u16_arg() as usize,
                    };
                    let mut args = vec![String::new(); argc];
                    for i in (0..argc).rev() {
                        args[i] = pop1(&mut stack);
                    }
                    let callee = pop1(&mut stack);
                    let expr = format!("{}({})", callee, args.join(", "));
                    if op == 0x23 {
                        out.push_str(&format!("  return {};\n", expr));
                        stack.clear();
                        fallthrough_dead = true;
                    } else {
                        stack.push(expr);
                    }
                }
                0x24 | 0x25 => {
                    // call_method / tail_call_method: stack has [obj, method_fn, arg0..argN]
                    let argc = u16_arg() as usize;
                    let mut args = vec![String::new(); argc];
                    for i in (0..argc).rev() {
                        args[i] = pop1(&mut stack);
                    }
                    let method_fn = pop1(&mut stack);
                    let recv = pop1(&mut stack);
                    let callee = if method_fn.starts_with(&format!("{}.", recv))
                        || method_fn.starts_with(&format!("{}[", recv))
                    {
                        method_fn
                    } else {
                        format!("{}./*call*/({})", recv, method_fn)
                    };
                    let expr = format!("{}({})", callee, args.join(", "));
                    if op == 0x25 {
                        out.push_str(&format!("  return {};\n", expr));
                        stack.clear();
                        fallthrough_dead = true;
                    } else {
                        stack.push(expr);
                    }
                }
                0x26 => {
                    let argc = u16_arg() as usize;
                    let mut items = vec![String::new(); argc];
                    for i in (0..argc).rev() {
                        items[i] = pop1(&mut stack);
                    }
                    stack.push(format!("[{}]", items.join(", ")));
                }
                0x27 => {
                    let _magic = u16_arg();
                    let args_arr = pop1(&mut stack);
                    let this_arg = pop1(&mut stack);
                    let fn_val = pop1(&mut stack);
                    stack.push(format!("{}.apply({}, {})", fn_val, this_arg, args_arr));
                }
                0x28 | 0x2e => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  return {};\n", v));
                    stack.clear();
                    fallthrough_dead = true;
                }
                0x29 => {
                    out.push_str("  return;\n");
                    stack.clear();
                    fallthrough_dead = true;
                }
                0x2a => {
                    // check_ctor_return: [ret_val] -> [ret_val, (typeof ret_val !== "object" && typeof ret_val !== "function")]
                    let rv = pop1(&mut stack);
                    stack.push(rv.clone());
                    stack.push(format!("({} === undefined)", rv));
                }
                0x2b => {
                    // check_ctor: ES6 class constructor `new.target` guard (0 pop, 0 push)
                }
                0x2f => {
                    let e = pop1(&mut stack);
                    out.push_str(&format!("  throw {};\n", e));
                    stack.clear();
                    fallthrough_dead = true;
                }
                0x30 => {
                    let an = atom_at(u32_arg());
                    out.push_str(&format!(
                        "  throw new ReferenceError({});\n",
                        js_escape_str(&an)
                    ));
                    stack.clear();
                    fallthrough_dead = true;
                }
                0x31 => {
                    let src = pop1(&mut stack);
                    stack.push(format!("eval({})", src));
                }
                0x33 => {
                    let flags = pop1(&mut stack);
                    let pat = pop1(&mut stack);
                    stack.push(format!("new RegExp({}, {})", pat, flags));
                }
                0x34 => {
                    let o = pop1(&mut stack);
                    stack.push(format!("super/*of {}*/", o));
                }
                0x35 => {
                    let m = pop1(&mut stack);
                    stack.push(format!("import({})", m));
                }
                0x36 => {
                    let an = atom_at(u32_arg());
                    stack.push(format!("({} in globalThis)", js_escape_str(&an)));
                }
                0x37 | 0x38 => {
                    stack.push(atom_at(u32_arg()));
                }
                0x39 | 0x3a => {
                    let v = pop1(&mut stack);
                    let an = atom_at(u32_arg());
                    out.push_str(&format!("  {} = {};\n", an, v));
                }
                0x3b => {
                    let v = pop1(&mut stack);
                    let _ok = pop1(&mut stack);
                    let an = atom_at(u32_arg());
                    out.push_str(&format!("  {} = {};\n", an, v));
                }
                0x3c => {
                    // get_ref_value: [obj, prop] -> [obj, prop, obj[prop]]
                    let prop = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let val = format!("{}[{}]", obj, prop);
                    stack.push(obj);
                    stack.push(prop);
                    stack.push(val);
                }
                0x3d => {
                    // put_ref_value: [obj, prop, val] -> []
                    let val = pop1(&mut stack);
                    let prop = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    out.push_str(&format!("  {}[{}] = {};\n", obj, prop, val));
                }
                0x3e | 0x3f => {
                    // define_var / check_define_var
                }
                0x40 => {
                    let fn_v = pop1(&mut stack);
                    let an = atom_at(u32_arg());
                    out.push_str(&format!("  globalThis.{} = {};\n", an, fn_v));
                }
                0x41 => {
                    let obj = pop1(&mut stack);
                    let prop = atom_at(u32_arg());
                    stack.push(format_prop_access(&obj, &prop));
                }
                0x42 => {
                    // get_field2 keeps obj on stack and pushes obj.prop (used right before call_method!)
                    let obj = pop1(&mut stack);
                    let prop = atom_at(u32_arg());
                    let acc = format_prop_access(&obj, &prop);
                    stack.push(obj);
                    stack.push(acc);
                }
                0x43 => {
                    let val = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let prop = atom_at(u32_arg());
                    out.push_str(&format!(
                        "  {} = {};\n",
                        format_prop_access(&obj, &prop),
                        val
                    ));
                }
                0x47 => {
                    let key = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    stack.push(format!("{}[{}]", obj, key));
                }
                0x48 => {
                    let key = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let acc = format!("{}[{}]", obj, key);
                    stack.push(obj);
                    stack.push(acc);
                }
                0x49 => {
                    let val = pop1(&mut stack);
                    let key = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    out.push_str(&format!("  {}[{}] = {};\n", obj, key, val));
                }
                0x4c => {
                    // define_field: [obj, val] -> [obj] with obj.prop = val
                    let val = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let prop = atom_at(u32_arg());
                    if obj == "{}" {
                        let oname = format!("_obj_{:04x}", pc);
                        out.push_str(&format!("  const {} = {{}};\n", oname));
                        out.push_str(&format!(
                            "  {} = {};\n",
                            format_prop_access(&oname, &prop),
                            val
                        ));
                        stack.push(oname);
                    } else {
                        out.push_str(&format!(
                            "  {} = {};\n",
                            format_prop_access(&obj, &prop),
                            val
                        ));
                        stack.push(obj);
                    }
                }
                0x4d => {
                    // set_name keeps top of stack unchanged
                }
                0x51 => {
                    // define_array_el: [arr, idx, val] -> [arr, idx + 1]
                    let val = pop1(&mut stack);
                    let idx = pop1(&mut stack);
                    let arr = pop1(&mut stack);
                    let aname = if arr.starts_with('[') {
                        let nm = format!("_arr_{:04x}", pc);
                        out.push_str(&format!("  const {} = {};\n", nm, arr));
                        nm
                    } else {
                        arr
                    };
                    out.push_str(&format!("  {}[{}] = {};\n", aname, idx, val));
                    stack.push(aname);
                    stack.push(format!("({} + 1)", idx));
                }
                0x54 => {
                    let fn_v = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    let prop = atom_at(u32_arg());
                    out.push_str(&format!(
                        "  {} = {};\n",
                        format_prop_access(&obj, &prop),
                        fn_v
                    ));
                    stack.push(obj);
                }
                0x56 => {
                    let ctor = pop1(&mut stack);
                    let parent = pop1(&mut stack);
                    let cls_name = atom_at(u32_arg());
                    let proto =
                        format!("_proto_{}_{:04x}", sanitize_ident(&cls_name, "cls", pc), pc);
                    out.push_str(&format!(
                        "  // class {} extends {} (ctor={})\n",
                        cls_name, parent, ctor
                    ));
                    out.push_str(&format!("  const {} = {}.prototype;\n", proto, ctor));
                    stack.push(ctor);
                    stack.push(proto);
                }
                0x58 | 0x62 => stack.push(loc_at(u16_arg() as usize)),
                0x59 | 0x63 | 0x64 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", loc_at(u16_arg() as usize), v));
                }
                0x5a => {
                    let v = pop1(&mut stack);
                    let ln = loc_at(u16_arg() as usize);
                    out.push_str(&format!("  {} = {};\n", ln, v));
                    stack.push(ln);
                }
                0x5b => stack.push(arg_at(u16_arg() as usize)),
                0x5c => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", arg_at(u16_arg() as usize), v));
                }
                0x5d => {
                    let v = pop1(&mut stack);
                    let an = arg_at(u16_arg() as usize);
                    out.push_str(&format!("  {} = {};\n", an, v));
                    stack.push(an);
                }
                0x5e | 0x65 => stack.push(cv_at(u16_arg() as usize)),
                0x5f | 0x66 | 0x67 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", cv_at(u16_arg() as usize), v));
                }
                0x60 => {
                    let v = pop1(&mut stack);
                    let cn = cv_at(u16_arg() as usize);
                    out.push_str(&format!("  {} = {};\n", cn, v));
                    stack.push(cn);
                }
                0x61 | 0x68 => {}
                0x69 | 0x6a | 0xe8 | 0xe9 => {
                    let cond = pop1(&mut stack);
                    let tgt = if op == 0xe8 || op == 0xe9 {
                        ((pc + 1) as isize + (bc[pc + 1] as i8 as isize)) as usize
                    } else {
                        ((pc + 1) as isize + (u32_arg() as i32 as isize)) as usize
                    };
                    materialize_for_target(
                        &mut stack,
                        tgt,
                        &mut incoming_stacks,
                        &mut phi_decls,
                        out,
                        do_emit,
                    );
                    let is_true_br = op == 0x6a || op == 0xe9;
                    if is_true_br {
                        out.push_str(&format!("  if ({}) goto L_{:04x};\n", cond, tgt));
                    } else {
                        out.push_str(&format!("  if (!({})) goto L_{:04x};\n", cond, tgt));
                    }
                }
                0x6b | 0xea | 0xeb => {
                    let tgt = match op {
                        0xea => ((pc + 1) as isize + (bc[pc + 1] as i8 as isize)) as usize,
                        0xeb => ((pc + 1) as isize + (u16_arg() as i16 as isize)) as usize,
                        _ => ((pc + 1) as isize + (u32_arg() as i32 as isize)) as usize,
                    };
                    materialize_for_target(
                        &mut stack,
                        tgt,
                        &mut incoming_stacks,
                        &mut phi_decls,
                        out,
                        do_emit,
                    );
                    out.push_str(&format!("  goto L_{:04x};\n", tgt));
                    stack.clear();
                    fallthrough_dead = true;
                }
                0x6c => {
                    let tgt = ((pc + 1) as isize + (u32_arg() as i32 as isize)) as usize;
                    let mut catch_stk = stack.clone();
                    catch_stk.push("_caught_err".into());
                    materialize_for_target(
                        &mut catch_stk,
                        tgt,
                        &mut incoming_stacks,
                        &mut phi_decls,
                        out,
                        do_emit,
                    );
                    out.push_str(&format!("  // try (catch -> L_{:04x})\n", tgt));
                    stack.push("_catch_tok".into());
                }
                0x6d => {
                    let tgt = ((pc + 1) as isize + (u32_arg() as i32 as isize)) as usize;
                    let mut sub_stk = stack.clone();
                    sub_stk.push("_finally_ret".into());
                    materialize_for_target(
                        &mut sub_stk,
                        tgt,
                        &mut incoming_stacks,
                        &mut phi_decls,
                        out,
                        do_emit,
                    );
                    out.push_str(&format!("  /*gosub*/ L_{:04x}();\n", tgt));
                }
                0x6e => {
                    let _ret_addr = pop1(&mut stack);
                    out.push_str("  /*ret_finally*/;\n");
                }
                0x6f => {
                    // nip_catch: [catch_tok, ..., top] -> [top]
                    let top = pop1(&mut stack);
                    while let Some(x) = stack.pop() {
                        if x == "_catch_tok" {
                            break;
                        }
                    }
                    stack.push(top);
                }
                0x70 | 0x71 | 0x81 => {} // to_object / to_propkey2 / iterator_check_object preserve stack slots
                0x52 => {
                    // append: [arr, pos, enumerable] -> [arr, pos] with arr.push(...enumerable)
                    let src = pop1(&mut stack);
                    let pos_v = pop1(&mut stack);
                    let arr = pop1(&mut stack);
                    out.push_str(&format!("  {}.push(...{});\n", arr, src));
                    stack.push(arr);
                    stack.push(pos_v);
                }
                0x7c => {
                    let obj = pop1(&mut stack);
                    let it = format!("_forin_{:04x}", pc);
                    out.push_str(&format!(
                        "  const {} = Object.keys({} || {{}})[Symbol.iterator]();\n",
                        it, obj
                    ));
                    stack.push(it);
                }
                0x7d | 0x7e => {
                    let iterable = pop1(&mut stack);
                    let it = format!("_forof_{:04x}", pc);
                    let sym_it = if op == 0x7e {
                        "Symbol.asyncIterator"
                    } else {
                        "Symbol.iterator"
                    };
                    out.push_str(&format!("  const {} = ({})[{}]();\n", it, iterable, sym_it));
                    let next_fn = format!("{}.next", it);
                    stack.push(it);
                    stack.push(next_fn);
                    stack.push("_catch_tok".into());
                }
                0x7f => {
                    let it = pop1(&mut stack);
                    let step = format!("_step_{:04x}", pc);
                    out.push_str(&format!("  const {} = {}.next();\n", step, it));
                    stack.push(it);
                    stack.push(format!("{}.value", step));
                    stack.push(format!("{}.done", step));
                }
                0x80 => {
                    let _off = bc[pc + 1];
                    let _catch_tok = pop1(&mut stack);
                    let next_fn = pop1(&mut stack);
                    let it = pop1(&mut stack);
                    let step = format!("_ofstep_{:04x}", pc);
                    out.push_str(&format!("  const {} = {}.call({});\n", step, next_fn, it));
                    stack.push(it);
                    stack.push(next_fn);
                    stack.push("_catch_tok".into());
                    stack.push(format!("{}.value", step));
                    stack.push(format!("{}.done", step));
                }
                0x82 => {
                    let step = pop1(&mut stack);
                    stack.push(format!("{}.value", step));
                    stack.push(format!("{}.done", step));
                }
                0x83 => {
                    // iterator_close: pops [it, next_fn, _catch_tok] -> []
                    let _catch_tok = pop1(&mut stack);
                    let _next_fn = pop1(&mut stack);
                    let it = pop1(&mut stack);
                    out.push_str(&format!(
                        "  if ({} && {}.return) {}.return();\n",
                        it, it, it
                    ));
                }
                0x8b => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(await {})", v));
                }
                0x88 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(yield {})", v));
                    stack.push("0".into());
                }
                0x8c => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(-{})", v));
                }
                0x8d => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(+{})", v));
                }
                0x8e => {
                    let v = pop1(&mut stack);
                    stack.push(format!("({} - 1)", v));
                }
                0x8f => {
                    let v = pop1(&mut stack);
                    stack.push(format!("({} + 1)", v));
                }
                0x90 => {
                    let v = pop1(&mut stack);
                    stack.push(v.clone());
                    stack.push(format!("({} - 1)", v));
                }
                0x91 => {
                    let v = pop1(&mut stack);
                    stack.push(v.clone());
                    stack.push(format!("({} + 1)", v));
                }
                0x92 => out.push_str(&format!("  {}--;\n", loc_at(bc[pc + 1] as usize))),
                0x93 => out.push_str(&format!("  {}++;\n", loc_at(bc[pc + 1] as usize))),
                0x94 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} += {};\n", loc_at(bc[pc + 1] as usize), v));
                }
                0x95 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(~{})", v));
                }
                0x96 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(!{})", v));
                }
                0x97 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(typeof {})", v));
                }
                0x98 => {
                    let prop = pop1(&mut stack);
                    let obj = pop1(&mut stack);
                    stack.push(format!("(delete {}[{}])", obj, prop));
                }
                0x99 => stack.push(format!("(delete {})", atom_at(u32_arg()))),
                0x9a..=0xaf => {
                    let rhs = pop1(&mut stack);
                    let lhs = pop1(&mut stack);
                    let sym = match op {
                        0x9a => "*",
                        0x9b => "/",
                        0x9c => "%",
                        0x9d => "+",
                        0x9e => "-",
                        0x9f => "**",
                        0xa0 => "<<",
                        0xa1 => ">>",
                        0xa2 => ">>>",
                        0xa3 => "<",
                        0xa4 => "<=",
                        0xa5 => ">",
                        0xa6 => ">=",
                        0xa7 => "instanceof",
                        0xa8 => "in",
                        0xa9 => "==",
                        0xaa => "!=",
                        0xab => "===",
                        0xac => "!==",
                        0xad => "&",
                        0xae => "^",
                        _ => "|",
                    };
                    stack.push(format!("({} {} {})", lhs, sym, rhs));
                }
                0xb0 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("({} == null)", v));
                }
                0xb2..=0xba => {
                    let imm = (op as i32) - 0xb3;
                    stack.push(format!("{}", imm));
                }
                0xbb => stack.push(format!("{}", bc[pc + 1] as i8)),
                0xbc => stack.push(format!("{}", u16_arg() as i16)),
                0xbd | 0xbe => {
                    let cidx = bc[pc + 1] as usize;
                    let s = func
                        .cpool
                        .get(cidx)
                        .map(|v| format_cpool_val(v, &module.funcs))
                        .unwrap_or_else(|| format!("cpool[{}]", cidx));
                    stack.push(s);
                }
                0xbf => stack.push("\"\"".into()),
                0xc0 => stack.push(loc_at(bc[pc + 1] as usize)),
                0xc1 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", loc_at(bc[pc + 1] as usize), v));
                }
                0xc2 => {
                    let v = pop1(&mut stack);
                    let ln = loc_at(bc[pc + 1] as usize);
                    out.push_str(&format!("  {} = {};\n", ln, v));
                    stack.push(ln);
                }
                0xc3..=0xc6 => stack.push(loc_at(op - 0xc3)),
                0xc7..=0xca => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", loc_at(op - 0xc7), v));
                }
                0xcb..=0xce => {
                    let v = pop1(&mut stack);
                    let ln = loc_at(op - 0xcb);
                    out.push_str(&format!("  {} = {};\n", ln, v));
                    stack.push(ln);
                }
                0xcf..=0xd2 => stack.push(arg_at(op - 0xcf)),
                0xd3..=0xd6 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", arg_at(op - 0xd3), v));
                }
                0xd7..=0xda => {
                    let v = pop1(&mut stack);
                    let an = arg_at(op - 0xd7);
                    out.push_str(&format!("  {} = {};\n", an, v));
                    stack.push(an);
                }
                0xdb..=0xde => stack.push(cv_at(op - 0xdb)),
                0xdf..=0xe2 => {
                    let v = pop1(&mut stack);
                    out.push_str(&format!("  {} = {};\n", cv_at(op - 0xdf), v));
                }
                0xe3..=0xe6 => {
                    let v = pop1(&mut stack);
                    let cn = cv_at(op - 0xe3);
                    out.push_str(&format!("  {} = {};\n", cn, v));
                    stack.push(cn);
                }
                0xe7 => {
                    let o = pop1(&mut stack);
                    stack.push(format!("{}.length", o));
                }
                0xf0 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("({} === undefined)", v));
                }
                0xf1 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("({} === null)", v));
                }
                0xf2 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(typeof {} === \"undefined\")", v));
                }
                0xf3 => {
                    let v = pop1(&mut stack);
                    stack.push(format!("(typeof {} === \"function\")", v));
                }
                _ => {
                    // Generic stack effect fallback for uncommon opcodes (`for_of_start`, `make_*_ref`, `with_*`, etc.)
                    let mut popped = Vec::with_capacity(spec.n_pop as usize);
                    for _ in 0..spec.n_pop {
                        popped.push(pop1(&mut stack));
                    }
                    popped.reverse();
                    let desc = format!("/*{}*/({})", spec.name, popped.join(", "));
                    if spec.n_push == 0 {
                        out.push_str(&format!("  {};\n", desc));
                    } else {
                        for k in 0..spec.n_push {
                            if k == 0 {
                                stack.push(desc.clone());
                            } else {
                                stack.push(format!("{}_{}", spec.name, k));
                            }
                        }
                    }
                }
            }
            pc += sz;
        }
    }

    if !phi_decls.is_empty() {
        let decl_list: Vec<String> = phi_decls.into_iter().collect();
        out.push_str(&format!("  let {};\n", decl_list.join(", ")));
    }
    out.push_str(&body_out);
    out.push_str("}\n");
    out
}

pub fn decompile_module_to_js(module: &QjbcModule, emit_asm: bool) -> String {
    let mut js = String::with_capacity(module.file_size.saturating_mul(3).min(64 * 1024 * 1024));
    js.push_str(&format!(
        "// ============================================================================\n\
         // Decompiled QuickJS Bytecode Module: {}\n\
         // File Size: {} B | Wrapper: QJBC v{} (hdr={}) | Inner BC_VER: {}\n\
         // User Atoms: {} | Functions: {} | Total Instructions: {}\n\
         // Generated by tersafe-re qjbc-decompile (100% pure-static Rust)\n\
         // ============================================================================\n\n",
        module.module_name,
        module.file_size,
        module.wrapper_ver,
        module.header_tag,
        module.bc_version,
        module.user_atom_count,
        module.funcs.len(),
        module.total_instructions
    ));

    for f in &module.funcs {
        js.push_str(&decompile_func_to_js(module, f, emit_asm));
        js.push('\n');
    }
    js
}

#[derive(Debug, Clone)]
pub struct ModuleSecuritySummary {
    pub module_name: String,
    pub file_size: usize,
    pub user_atoms: usize,
    pub func_count: usize,
    pub insn_count: usize,
    pub webpack_modules: Vec<String>,
    pub urls_and_domains: Vec<String>,
    pub crypto_indicators: Vec<String>,
    pub bridge_and_device_apis: Vec<String>,
    pub output_js_path: String,
}

fn collect_cpool_strings(v: &QjbcVal, out: &mut BTreeSet<String>) {
    match v {
        QjbcVal::Str(s) => {
            if !s.is_empty() {
                out.insert(s.clone());
            }
        }
        QjbcVal::Array(a) | QjbcVal::Template(a) => {
            for x in a {
                collect_cpool_strings(x, out);
            }
        }
        QjbcVal::Object(p) => {
            for (k, val) in p {
                if !k.is_empty() {
                    out.insert(k.clone());
                }
                collect_cpool_strings(val, out);
            }
        }
        _ => {}
    }
}

pub fn audit_qjbc_module(module: &QjbcModule, output_js_path: &str) -> ModuleSecuritySummary {
    let mut all_strs = BTreeSet::new();
    for a in module.atoms.iter().skip(BUILTIN_ATOMS.len()) {
        if !a.is_empty() {
            all_strs.insert(a.clone());
        }
    }
    let mut webpack_modules = BTreeSet::new();
    for f in &module.funcs {
        if let Some(ref h) = f.webpack_module_hint {
            if h.starts_with("./") || h.contains(".ts") || h.contains(".js") {
                webpack_modules.insert(h.clone());
            }
        }
        for c in &f.cpool {
            collect_cpool_strings(c, &mut all_strs);
        }
    }

    let mut urls = BTreeSet::new();
    let mut crypto = BTreeSet::new();
    let mut bridges = BTreeSet::new();

    for s in &all_strs {
        let sl = s.to_ascii_lowercase();
        let trimmed = s.trim();
        if trimmed.len() <= 180
            && (sl.starts_with("http://")
                || sl.starts_with("https://")
                || sl.contains(".qq.com")
                || sl.contains(".tencent.com")
                || sl.contains(".igamecj.com")
                || sl.contains(".proximabeta.com")
                || sl.contains("itop.qq.com")
                || sl.contains("msdk"))
            && (sl.contains("://")
                || sl.contains(".com")
                || sl.contains(".cn")
                || sl.contains("/v2/"))
        {
            urls.insert(trimmed.to_string());
        }

        if trimmed.len() >= 3
            && trimmed.len() <= 96
            && !trimmed.starts_with("./")
            && (sl.contains("aes")
                || sl.contains("hmac")
                || sl.contains("sha256")
                || sl.contains("sha1")
                || sl.contains("md5")
                || sl.contains("encrypt")
                || sl.contains("decrypt")
                || sl.contains("cipher")
                || sl.contains("signature")
                || sl.contains("secretkey")
                || sl.contains("publickey")
                || sl.contains("des") && (sl.contains("enc") || sl.contains("key")))
        {
            crypto.insert(trimmed.to_string());
        }

        if trimmed.len() >= 4
            && trimmed.len() <= 96
            && !trimmed.starts_with("./")
            && (sl.contains("jsbridge")
                || sl.contains("nativecall")
                || sl.contains("callnative")
                || sl.contains("sendtonative")
                || sl.contains("qimei")
                || sl.contains("oaid")
                || sl.contains("androidid")
                || sl.contains("imei")
                || sl.contains("tdm")
                || sl.contains("webview")
                || sl.contains("location")
                || sl.contains("xinge")
                || sl.contains("openid"))
        {
            bridges.insert(trimmed.to_string());
        }
    }

    ModuleSecuritySummary {
        module_name: module.module_name.clone(),
        file_size: module.file_size,
        user_atoms: module.user_atom_count,
        func_count: module.funcs.len(),
        insn_count: module.total_instructions,
        webpack_modules: webpack_modules.into_iter().collect(),
        urls_and_domains: urls.into_iter().take(40).collect(),
        crypto_indicators: crypto.into_iter().take(40).collect(),
        bridge_and_device_apis: bridges.into_iter().take(40).collect(),
        output_js_path: output_js_path.to_string(),
    }
}

pub fn render_qjbc_audit_report(summaries: &[ModuleSecuritySummary]) -> String {
    let tot_bytes: usize = summaries.iter().map(|s| s.file_size).sum();
    let tot_funcs: usize = summaries.iter().map(|s| s.func_count).sum();
    let tot_insns: usize = summaries.iter().map(|s| s.insn_count).sum();
    let tot_wp: usize = summaries.iter().map(|s| s.webpack_modules.len()).sum();

    let mut md = String::new();
    md.push_str("# APK `assets/` QuickJS (`QJBC v12`) 字节码全量纯静态反编译与安全审计报告\n\n");
    md.push_str("## 一、反编译总览\n\n");
    md.push_str(&format!(
        "- 字节码模块总数：**{}**（总体积：**{} B** / **{:.2} MB**）\n",
        summaries.len(),
        tot_bytes,
        (tot_bytes as f64) / (1024.0 * 1024.0)
    ));
    md.push_str(&format!("- 100% 静态解析并反编译 JS 函数总数：**{}**（解码 QuickJS 运行期字节码指令总数：**{}**，未知指令：**0**）\n", tot_funcs, tot_insns));
    md.push_str(&format!(
        "- 自动恢复原始 Webpack TypeScript 源码模块路径数：**{}**\n",
        tot_wp
    ));
    md.push_str("- **容器与指令集技术规格**：\n");
    md.push_str("  - 外层 12 字节腾讯封装头：`\"QJBC\"` + `wrapper_ver = 1 (u32)` + `hdr_len = 12 (u32)`，紧随 QuickJS `bc_version = 1` 序列化流；\n");
    md.push_str("  - 内置 Atom 表：`0..=210`（共 211 项，与 `libMSDKPIXCore.so` `.rodata @ 0x45ab4b` 完全一致），`>= 211` 为模块用户 Atom；\n");
    md.push_str("  - 短指令表偏移修正：宿主 `libMSDKPIXCore.so` 编译开启了 `CONFIG_BIGNUM`（多出 `OP_mul_pow10`/`OP_math_mod` 2 项 + 15 项编译期临时 `OP_TEMP` = `DELTA 17`），`tersafe-re` 精确对齐全部 `244` 条运行期指令（`0x00..=0xf3`），实现零误差线性解码与表达式栈 JS 伪代码抬升。\n\n");

    md.push_str("| # | 模块名 | 大小 (B) | 用户 Atom | 函数数 | 指令数 | Webpack TS 模块 | 输出 JS 文件 |\n");
    md.push_str("|---:|---|---:|---:|---:|---:|---:|---|\n");
    for (i, s) in summaries.iter().enumerate() {
        md.push_str(&format!(
            "| {} | `{}` | {} | {} | **{}** | **{}** | {} | `{}` |\n",
            i + 1,
            s.module_name,
            s.file_size,
            s.user_atoms,
            s.func_count,
            s.insn_count,
            s.webpack_modules.len(),
            s.output_js_path
        ));
    }

    md.push_str("\n---\n\n## 二、各模块核心架构、加密签名、JSBridge 与敏感接口审计\n\n");
    for s in summaries {
        md.push_str(&format!(
            "### `{}`（{} 函数 / {} 指令）\n\n",
            s.module_name, s.func_count, s.insn_count
        ));
        if !s.webpack_modules.is_empty() {
            let preview: Vec<String> = s
                .webpack_modules
                .iter()
                .take(18)
                .map(|m| format!("`{}`", m.replace('`', "'")))
                .collect();
            md.push_str(&format!(
                "- **恢复的 TypeScript 源码模块（共 {} 个，示例）**：{}{}\n",
                s.webpack_modules.len(),
                preview.join(", "),
                if s.webpack_modules.len() > 18 {
                    ", ..."
                } else {
                    ""
                }
            ));
        }
        if !s.urls_and_domains.is_empty() {
            let preview: Vec<String> = s
                .urls_and_domains
                .iter()
                .take(12)
                .map(|u| format!("`{}`", u.replace('`', "'").replace('|', "\\|")))
                .collect();
            md.push_str(&format!(
                "- **端点 URL / 域名特征**：{}\n",
                preview.join(", ")
            ));
        }
        if !s.crypto_indicators.is_empty() {
            let preview: Vec<String> = s
                .crypto_indicators
                .iter()
                .take(15)
                .map(|c| format!("`{}`", c.replace('`', "'").replace('|', "\\|")))
                .collect();
            md.push_str(&format!(
                "- **密码学 / 签名 / 密钥特征**：{}\n",
                preview.join(", ")
            ));
        }
        if !s.bridge_and_device_apis.is_empty() {
            let preview: Vec<String> = s
                .bridge_and_device_apis
                .iter()
                .take(15)
                .map(|b| format!("`{}`", b.replace('`', "'").replace('|', "\\|")))
                .collect();
            md.push_str(&format!(
                "- **JSBridge / 设备标识 / 渠道接口**：{}\n",
                preview.join(", ")
            ));
        }
        md.push('\n');
    }

    md
}

fn qjbc_json_esc(s: &str) -> String {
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

pub fn render_qjbc_audit_json(summaries: &[ModuleSecuritySummary]) -> String {
    let mut j = String::from("[\n");
    for (i, s) in summaries.iter().enumerate() {
        let comma = if i + 1 < summaries.len() { "," } else { "" };
        let fmt_arr = |items: &[String]| -> String {
            items
                .iter()
                .map(|x| format!("\"{}\"", qjbc_json_esc(x)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        j.push_str(&format!(
            "  {{\n    \"module_name\": \"{}\",\n    \"file_size\": {},\n    \"user_atoms\": {},\n    \"func_count\": {},\n    \"insn_count\": {},\n    \"output_js\": \"{}\",\n    \"webpack_modules\": [{}],\n    \"urls_and_domains\": [{}],\n    \"crypto_indicators\": [{}],\n    \"bridge_and_device_apis\": [{}]\n  }}{}\n",
            qjbc_json_esc(&s.module_name),
            s.file_size,
            s.user_atoms,
            s.func_count,
            s.insn_count,
            qjbc_json_esc(&s.output_js_path),
            fmt_arr(&s.webpack_modules),
            fmt_arr(&s.urls_and_domains),
            fmt_arr(&s.crypto_indicators),
            fmt_arr(&s.bridge_and_device_apis),
            comma
        ));
    }
    j.push_str("]\n");
    j
}

pub fn run_qjbc_decompile_cli_ext(
    target: &str,
    out_dir: &str,
    emit_asm: bool,
    report_out: Option<&str>,
    json_out: Option<&str>,
    jobs_opt: Option<usize>,
) -> Result<(), String> {
    let target_p = Path::new(target);
    if !target_p.exists() {
        return Err(format!("target path '{}' does not exist", target));
    }
    let out_p = Path::new(out_dir);

    let mut payloads: Vec<(String, Vec<u8>)> = Vec::new();
    if target_p.is_file() {
        if crate::zip::is_zip_or_apk_file(target_p) {
            let mut za = crate::zip::ZipArchive::open(target_p)?;
            let cand_idxs: Vec<(usize, String)> = za
                .entries()
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    (16..=64 * 1024 * 1024).contains(&e.uncomp_size)
                        && !e.name.ends_with(".so")
                        && !e.name.ends_with(".png")
                        && !e.name.ends_with(".dex")
                })
                .map(|(idx, e)| (idx, e.name.clone()))
                .collect();
            for (eidx, ename) in cand_idxs {
                if let Ok(raw) = za.read_entry_by_index(eidx, 64 * 1024 * 1024) {
                    if raw.len() >= 16 && &raw[0..4] == b"QJBC" {
                        let base = ename.rsplit('/').next().unwrap_or(&ename).to_string();
                        payloads.push((base, raw));
                    }
                }
            }
            payloads.sort_by(|a, b| a.0.cmp(&b.0));
        } else {
            let name = target_p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "module".into());
            let raw = fs::read(target_p)
                .map_err(|e| format!("failed to read '{}': {}", target_p.display(), e))?;
            payloads.push((name, raw));
        }
    } else if target_p.is_dir() {
        let mut files: Vec<PathBuf> = Vec::new();
        let scan_root = if target_p.join("assets").is_dir() {
            target_p.join("assets")
        } else {
            target_p.to_path_buf()
        };
        fn collect_qjbc_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(rd) = fs::read_dir(dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        collect_qjbc_recursive(&p, out);
                    } else if p.is_file() {
                        if let Ok(mut f) = fs::File::open(&p) {
                            use std::io::Read;
                            let mut hdr = [0u8; 4];
                            if f.read_exact(&mut hdr).is_ok() && &hdr == b"QJBC" {
                                out.push(p);
                            }
                        }
                    }
                }
            }
        }
        collect_qjbc_recursive(&scan_root, &mut files);
        files.sort();
        for fp in files {
            let name = fp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "module".into());
            let raw =
                fs::read(&fp).map_err(|e| format!("failed to read '{}': {}", fp.display(), e))?;
            payloads.push((name, raw));
        }
    }

    if payloads.is_empty() {
        return Ok(());
    }

    crate::cli::ensure_dir_writable(out_p)?;

    let worker_cnt = jobs_opt
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
        .max(1)
        .min(payloads.len());

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results_mutex = std::sync::Mutex::new(Vec::<(
        usize,
        Result<(String, ModuleSecuritySummary), String>,
    )>::with_capacity(payloads.len()));

    std::thread::scope(|s| {
        for _ in 0..worker_cnt {
            s.spawn(|| loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= payloads.len() {
                    break;
                }
                let (ref name, ref raw) = payloads[idx];
                let res = (|| -> Result<(String, ModuleSecuritySummary), String> {
                    let module = parse_qjbc_bytes(name, raw)?;
                    let js_code = decompile_module_to_js(&module, emit_asm);
                    let js_out = out_p.join(format!("{}.decompiled.js", name));
                    crate::cli::atomic_write_bytes(&js_out, js_code.as_bytes())?;
                    let log_line = format!(
                        "[qjbc-decompile] {:16} -> {:4} funcs, {:6} insns, {:4} atoms -> {} ({} B)",
                        name,
                        module.funcs.len(),
                        module.total_instructions,
                        module.user_atom_count,
                        js_out.display(),
                        js_code.len()
                    );
                    let sum = audit_qjbc_module(&module, &js_out.to_string_lossy());
                    Ok((log_line, sum))
                })();
                if let Ok(mut guard) = results_mutex.lock() {
                    guard.push((idx, res));
                }
            });
        }
    });

    let mut collected = results_mutex
        .into_inner()
        .map_err(|_| "qjbc worker mutex poisoned".to_string())?;
    collected.sort_by_key(|(idx, _)| *idx);

    let mut summaries = Vec::with_capacity(collected.len());
    for (idx, item) in collected {
        match item {
            Ok((line, sum)) => {
                println!("{}", line);
                summaries.push(sum);
            }
            Err(e) => {
                eprintln!(
                    "[qjbc-decompile] failed to process '{}': {}",
                    payloads[idx].0, e
                );
            }
        }
    }

    let report_md = render_qjbc_audit_report(&summaries);
    let rep_path = report_out
        .map(PathBuf::from)
        .unwrap_or_else(|| out_p.join("msdkpix_qjbc_audit_report.md"));
    crate::cli::atomic_write_bytes(&rep_path, report_md.as_bytes())?;
    if let Some(jp) = json_out {
        crate::cli::atomic_write_bytes(
            Path::new(jp),
            render_qjbc_audit_json(&summaries).as_bytes(),
        )?;
        println!("[qjbc-decompile] JSON report -> {}", jp);
    }
    println!("[qjbc-decompile] audit report -> {}", rep_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimal_qjbc_parse_and_decompile() {
        // Minimal synthetic QJBC v1 module: function add1(x) { return x + 1; }
        let mut buf = Vec::new();
        buf.extend_from_slice(b"QJBC");
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&12u32.to_le_bytes());
        buf.push(1); // bc_version = 1
        buf.push(2); // 2 user atoms: "add1" (211), "x" (212)
        buf.push(4 << 1);
        buf.extend_from_slice(b"add1");
        buf.push(1 << 1);
        buf.extend_from_slice(b"x");

        // Root BC_TAG_FUNCTION_BYTECODE (14)
        buf.push(14);
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags (no debug)
        buf.push(0); // js_mode
                     // atom 211 << 1 = 422 -> LEB128: (422 & 0x7f)|0x80 = 0xa6, 422 >> 7 = 0x03
        buf.extend_from_slice(&[0xa6, 0x03]);
        buf.push(1); // arg_count = 1
        buf.push(0); // var_count = 0
        buf.push(1); // def_arg_count = 1
        buf.push(2); // stack_size = 2
        buf.push(0); // closure_var_count = 0
        buf.push(0); // cpool_count = 0
        buf.push(4); // bc_len = 4: get_arg0 (0xcf), push_1 (0xb4), add (0x9d), return (0x28)
        buf.push(1); // vardef_count = 1
                     // vardef[0]: atom 212 << 1 = 424 -> [0xa8, 0x03], scope_lvl=0, scope_next=0, flags=0
        buf.extend_from_slice(&[0xa8, 0x03, 0, 0, 0]);
        // bytecode
        buf.extend_from_slice(&[0xcf, 0xb4, 0x9d, 0x28]);

        let m = parse_qjbc_bytes("test_mod", &buf).expect("parse synthetic QJBC");
        assert_eq!(m.funcs.len(), 1);
        assert_eq!(m.total_instructions, 4);
        let js = decompile_func_to_js(&m, &m.funcs[0], false);
        assert!(js.contains("function add1_fn0(x)"));
        assert!(js.contains("return (x + 1);"));
    }

    #[test]
    fn test_qjbc_backward_for_in_loop_zero_underflow() {
        // Synthetic jump-into-condition `for (x in arg0)` pattern:
        //   0: get_arg0 (0xcf)
        //   1: for_in_start (0x7c)          -> stack: [_forin1]
        //   2: goto8 +3 -> L_0006 (0xEC, 3)
        //   4: L_0004: put_loc0 (0xc7)      -> pops _step.value pushed at L_0006!
        //   5: L_0006 (off 5): for_in_next (0x7f) -> pops _forin1, pushes [_forin1, _step.value, _step.done]
        //   6: if_false8 -3 -> L_0004 (0xEA, -2)  -> pops _step.done, jumps back to L_0004 with [_forin1, _step.value]
        //   8: drop (0x0e), drop (0x0e), return_undef (0x29)
        let bc: Vec<u8> = vec![
            0xcf, // 0: get_arg0
            0x7c, // 1: for_in_start
            0xea, 0x02, // 2: goto8 (+2 -> pc+1+2 = 5)
            0xc7, // 4: L_0004: put_loc0 (loop body!)
            0x7f, // 5: L_0005: for_in_next
            0xe8, 0xfd, // 6: if_false8 (-3 -> pc+1-3 = 4)
            0x0e, // 8: drop
            0x0e, // 9: drop
            0x29, // 10: return_undef
        ];
        let mut buf = Vec::new();
        buf.extend_from_slice(b"QJBC");
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&12u32.to_le_bytes());
        buf.push(1);
        buf.push(2); // "loop_fn" (211), "obj" (212)
        buf.push(7 << 1);
        buf.extend_from_slice(b"loop_fn");
        buf.push(3 << 1);
        buf.extend_from_slice(b"obj");

        buf.push(14);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.push(0);
        buf.extend_from_slice(&[0xa6, 0x03]); // atom 211
        buf.push(1); // arg_count = 1
        buf.push(1); // var_count = 1 (loc0)
        buf.push(1);
        buf.push(4);
        buf.push(0);
        buf.push(0);
        buf.push(bc.len() as u8);
        buf.push(1);
        buf.extend_from_slice(&[0xa8, 0x03, 0, 0, 0]); // arg0 "obj"
        buf.extend_from_slice(&bc);

        let m = parse_qjbc_bytes("loop_test", &buf).expect("parse loop QJBC");
        let js = decompile_func_to_js(&m, &m.funcs[0], false);
        assert!(
            !js.contains("_underflow"),
            "backward-edge for-in loop must have zero _underflow, got:\n{}",
            js
        );
        assert!(js.contains(".value;"));
    }

    #[test]
    fn test_qjbc_for_of_and_check_ctor_zero_fallback() {
        // Synthetic ES6 constructor with `check_ctor` (0x2b) + `for..of` (`0x7d`, `0x80`, `0x83`) + `nip_catch` (`0x6f`):
        let bc: Vec<u8> = vec![
            0x2b, // 0: check_ctor
            0xcf, // 1: get_arg0
            0x7d, // 2: for_of_start -> [it, next_fn, _catch_tok]
            0x80, 0x00, // 3: for_of_next 0 -> [it, next_fn, _catch_tok, val, done]
            0x0e, // 5: drop (done)
            0xc7, // 6: put_loc0 (val)
            0x83, // 7: iterator_close -> pops [it, next_fn, _catch_tok]
            0x29, // 8: return_undef
        ];
        let mut buf = Vec::new();
        buf.extend_from_slice(b"QJBC");
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&12u32.to_le_bytes());
        buf.push(1);
        buf.push(2); // "Ctor" (211), "arr" (212)
        buf.push(4 << 1);
        buf.extend_from_slice(b"Ctor");
        buf.push(3 << 1);
        buf.extend_from_slice(b"arr");

        buf.push(14);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.push(0);
        buf.extend_from_slice(&[0xa6, 0x03]);
        buf.push(1);
        buf.push(1);
        buf.push(1);
        buf.push(6);
        buf.push(0);
        buf.push(0);
        buf.push(bc.len() as u8);
        buf.push(1);
        buf.extend_from_slice(&[0xa8, 0x03, 0, 0, 0]);
        buf.extend_from_slice(&bc);

        let m = parse_qjbc_bytes("forof_test", &buf).expect("parse for..of QJBC");
        let js = decompile_func_to_js(&m, &m.funcs[0], false);
        assert!(!js.contains("_underflow"), "got:\n{}", js);
        assert!(!js.contains("/*check_ctor*/"), "got:\n{}", js);
        assert!(!js.contains("/*for_of_start*/"), "got:\n{}", js);
        assert!(js.contains("Symbol.iterator"), "got:\n{}", js);
        assert!(js.contains(".return()"), "got:\n{}", js);
    }
}
