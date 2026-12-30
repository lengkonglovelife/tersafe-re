//! Strict, zero-dependency CLI parser, path-conflict validator, and atomic file publisher.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Sentinel prefix used when `<subcmd> -h` or `<subcmd> --help` is requested (exits with status 0).
pub const SUBCOMMAND_HELP_PREFIX: &str = "__SUBCOMMAND_HELP__:";

/// Parsed arguments for a single CLI subcommand.
#[derive(Debug, Clone)]
pub struct ParsedCli {
    pub positionals: Vec<String>,
    values: BTreeMap<String, String>,
    multi_values: BTreeMap<String, Vec<String>>,
    bools: BTreeSet<String>,
}

impl ParsedCli {
    pub fn positional(&self, idx: usize) -> Option<&str> {
        self.positionals.get(idx).map(String::as_str)
    }

    pub fn require_positional(&self, idx: usize, label: &str) -> Result<&str, String> {
        self.positional(idx)
            .ok_or_else(|| format!("missing required argument <{}>", label))
    }

    pub fn opt(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    pub fn require_opt(&self, flag: &str) -> Result<&str, String> {
        self.opt(flag)
            .ok_or_else(|| format!("missing required option '{}'", flag))
    }

    pub fn opt_va(&self, flag: &str) -> Result<Option<u64>, String> {
        match self.opt(flag) {
            Some(v) => parse_va_checked(v)
                .map(Some)
                .map_err(|e| format!("invalid value for '{}': {}", flag, e)),
            None => Ok(None),
        }
    }

    pub fn require_va(&self, flag: &str) -> Result<u64, String> {
        let raw = self.require_opt(flag)?;
        parse_va_checked(raw).map_err(|e| format!("invalid value for '{}': {}", flag, e))
    }

    pub fn opt_u64(&self, flag: &str) -> Result<Option<u64>, String> {
        match self.opt(flag) {
            Some(v) => v
                .trim()
                .parse::<u64>()
                .map(Some)
                .map_err(|_| format!("invalid integer value '{}' for '{}'", v, flag)),
            None => Ok(None),
        }
    }

    pub fn opt_usize_nonzero(&self, flag: &str) -> Result<Option<usize>, String> {
        match self.opt(flag) {
            Some(v) => {
                let n = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid positive integer '{}' for '{}'", v, flag))?;
                if n == 0 {
                    return Err(format!("option '{}' must be >= 1, got 0", flag));
                }
                Ok(Some(n))
            }
            None => Ok(None),
        }
    }

    pub fn multi(&self, flag: &str) -> &[String] {
        self.multi_values
            .get(flag)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.bools.contains(flag)
    }
}

/// Returns true if `token` looks like a CLI option flag (e.g. `--out`, `-h`) rather than a value.
fn looks_like_option_token(token: &str) -> bool {
    token != "-"
        && (token.starts_with("--")
            || (token.starts_with('-') && token.len() > 1 && !token.as_bytes()[1].is_ascii_digit()))
}

/// Strictly parse subcommand tokens (`args[2..]`).
/// - Supports `-h` / `--help` on every subcommand (signals clean `exit(0)` help display).
/// - Supports POSIX `--` end-of-options delimiter so file paths starting with `-` work cleanly.
/// - Rejects missing values (`--out` at end, or `--out --other-flag`).
/// - Rejects duplicate single-value or boolean options.
/// - Rejects unknown `--*` / `-*` options and unexpected extra positional arguments.
pub fn parse_subcommand_args(
    cmd: &str,
    tokens: &[String],
    max_positionals: usize,
    value_flags: &[&str],
    multi_value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<ParsedCli, String> {
    let mut positionals = Vec::new();
    let mut values = BTreeMap::new();
    let mut multi_values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut bools = BTreeSet::new();
    let mut positional_only = false;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !positional_only && tok == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if !positional_only && matches!(tok.as_str(), "-h" | "--help") {
            return Err(format!("{}{}", SUBCOMMAND_HELP_PREFIX, cmd));
        }
        if !positional_only && looks_like_option_token(tok) {
            if bool_flags.contains(&tok.as_str()) {
                if !bools.insert(tok.clone()) {
                    return Err(format!("duplicate option '{}' for command '{}'", tok, cmd));
                }
                i += 1;
            } else if value_flags.contains(&tok.as_str()) {
                if values.contains_key(tok) {
                    return Err(format!("duplicate option '{}' for command '{}'", tok, cmd));
                }
                let val = tokens
                    .get(i + 1)
                    .ok_or_else(|| format!("option '{}' requires a value", tok))?;
                if val.is_empty() || looks_like_option_token(val) {
                    return Err(format!(
                        "option '{}' requires a value, found '{}'",
                        tok, val
                    ));
                }
                values.insert(tok.clone(), val.clone());
                i += 2;
            } else if multi_value_flags.contains(&tok.as_str()) {
                let val = tokens
                    .get(i + 1)
                    .ok_or_else(|| format!("option '{}' requires a value", tok))?;
                if val.is_empty() || looks_like_option_token(val) {
                    return Err(format!(
                        "option '{}' requires a value, found '{}'",
                        tok, val
                    ));
                }
                multi_values
                    .entry(tok.clone())
                    .or_default()
                    .push(val.clone());
                i += 2;
            } else {
                return Err(format!("unknown option '{}' for command '{}'", tok, cmd));
            }
        } else {
            if positionals.len() >= max_positionals {
                return Err(format!(
                    "unexpected positional argument '{}' for command '{}'",
                    tok, cmd
                ));
            }
            positionals.push(tok.clone());
            i += 1;
        }
    }

    Ok(ParsedCli {
        positionals,
        values,
        multi_values,
        bools,
    })
}

/// Parse a hexadecimal (`0x...`) or decimal 64-bit virtual address without panicking.
pub fn parse_va_checked(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty virtual address".into());
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() {
            return Err(format!("invalid hex virtual address '{}'", s));
        }
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex virtual address '{}'", s))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("invalid decimal virtual address '{}'", s))
    }
}

/// Parse a single `<start:end>` memory watch range without panicking.
pub fn parse_watch_range_checked(spec: &str) -> Result<(u64, u64), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 2 {
        return Err(format!(
            "invalid --watch range '{}': expected <start:end>",
            spec
        ));
    }
    let start = parse_va_checked(parts[0])
        .map_err(|e| format!("invalid --watch start in '{}': {}", spec, e))?;
    let end = parse_va_checked(parts[1])
        .map_err(|e| format!("invalid --watch end in '{}': {}", spec, e))?;
    if start >= end {
        return Err(format!(
            "invalid --watch range '{}': start (0x{:x}) must be strictly less than end (0x{:x})",
            spec, start, end
        ));
    }
    Ok((start, end))
}

/// Parse all `--watch <start:end>` specifications.
pub fn parse_watch_ranges_checked(specs: &[String]) -> Result<Vec<(u64, u64)>, String> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        out.push(parse_watch_range_checked(s)?);
    }
    Ok(out)
}

/// Build a normalized comparison key for path collision checks (handles non-existent target files).
pub fn normalize_path_key(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };

    let mut lexical = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = lexical.pop();
            }
            other => lexical.push(other.as_os_str()),
        }
    }

    let resolved = if let Ok(c) = fs::canonicalize(&lexical) {
        c
    } else {
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cur: &Path = &lexical;
        let mut base_canon = None;
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                tail.push(name.to_os_string());
            }
            if let Ok(c) = fs::canonicalize(parent) {
                base_canon = Some(c);
                break;
            }
            cur = parent;
        }
        if let Some(mut b) = base_canon {
            for comp in tail.into_iter().rev() {
                b.push(comp);
            }
            b
        } else {
            lexical
        }
    };

    let s = resolved.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Reject collisions between input paths and output paths, duplicate output targets, or
/// output directories nested inside an input directory tree (preventing directory self-pollution).
pub fn ensure_no_path_conflicts(inputs: &[&Path], outputs: &[(&str, &Path)]) -> Result<(), String> {
    let mut input_keys = Vec::with_capacity(inputs.len());
    for &inp in inputs {
        let is_dir = fs::metadata(inp).map(|m| m.is_dir()).unwrap_or(false);
        input_keys.push((normalize_path_key(inp), inp.display().to_string(), is_dir));
    }

    let mut seen_outputs: BTreeMap<String, (&str, String)> = BTreeMap::new();
    for &(label, out_p) in outputs {
        let key = normalize_path_key(out_p);
        for (ik, inp_disp, inp_is_dir) in &input_keys {
            if &key == ik {
                return Err(format!(
                    "output '{}' ('{}') conflicts with input path '{}'",
                    label,
                    out_p.display(),
                    inp_disp
                ));
            }
            if *inp_is_dir && !ik.is_empty() {
                let prefix = format!("{}/", ik);
                if key.starts_with(&prefix) {
                    return Err(format!(
                        "output '{}' ('{}') cannot be nested inside input directory '{}'",
                        label,
                        out_p.display(),
                        inp_disp
                    ));
                }
            }
        }
        if let Some((prev_label, prev_disp)) = seen_outputs.get(&key) {
            return Err(format!(
                "output '{}' ('{}') conflicts with output '{}' ('{}')",
                label,
                out_p.display(),
                prev_label,
                prev_disp
            ));
        }
        seen_outputs.insert(key, (label, out_p.display().to_string()));
    }
    Ok(())
}

/// Validate that `dir` can be created or already exists as a directory (never panicking if an ancestor is a regular file).
pub fn ensure_dir_writable(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur_opt = Some(dir);
    while let Some(cur) = cur_opt {
        if cur.as_os_str().is_empty() {
            break;
        }
        if let Ok(md) = fs::metadata(cur) {
            if !md.is_dir() {
                return Err(format!(
                    "cannot create directory '{}': '{}' exists and is not a directory",
                    dir.display(),
                    cur.display()
                ));
            }
            break;
        }
        cur_opt = cur.parent();
    }
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory '{}': {}", dir.display(), e))
}

/// Atomically create, populate (via `writer`, supporting `Read + Write + Seek` streaming!), flush (`sync_all`),
/// and publish `path` via sibling temporary file rename. Automatically cleans up the temp file on any error.
pub fn atomic_write_with<F>(path: &Path, writer: F) -> Result<(), String>
where
    F: FnOnce(&mut File) -> Result<(), String>,
{
    if path.as_os_str().is_empty() {
        return Err("output file path cannot be empty".into());
    }
    if let Ok(md) = fs::metadata(path) {
        if md.is_dir() {
            return Err(format!(
                "cannot write file '{}': target path is an existing directory",
                path.display()
            ));
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir_writable(parent)?;

    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid output file path '{}'", path.display()))?
        .to_string_lossy();
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tersafe_tmp.{}.{}", file_name, pid, seq));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create temporary file '{}': {}",
                    tmp_path.display(),
                    e
                )
            })?;
        writer(&mut f)?;
        f.sync_all()
            .map_err(|e| format!("failed to flush '{}': {}", tmp_path.display(), e))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to publish output file '{}': {}",
            path.display(),
            e
        ));
    }

    Ok(())
}

/// Atomically write `data` to `path` via a sibling temporary file + `sync_all` + `rename`.
pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    atomic_write_with(path, |f| {
        f.write_all(data)
            .map_err(|e| format!("failed to write '{}': {}", path.display(), e))
    })
}

/// Checked text output helper: atomically writes to `path` if given, or prints to stdout.
pub fn write_out_checked(path: Option<&str>, content: &str, summary: &str) -> Result<(), String> {
    if let Some(p) = path {
        atomic_write_bytes(Path::new(p), content.as_bytes())?;
        println!("{}", summary);
    } else {
        print!("{}", content);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_cli_missing_option_value_at_end_and_before_next_flag() {
        let e1 = parse_subcommand_args(
            "symbols",
            &svec(&["foo.so", "--out"]),
            1,
            &["--out"],
            &[],
            &[],
        )
        .unwrap_err();
        assert!(e1.contains("requires a value"), "got: {}", e1);

        let e2 = parse_subcommand_args(
            "vm-funcs",
            &svec(&["foo.so", "--out", "--named-only"]),
            1,
            &["--out"],
            &[],
            &["--named-only"],
        )
        .unwrap_err();
        assert!(e2.contains("requires a value"), "got: {}", e2);
    }

    #[test]
    fn test_cli_rejects_duplicate_options_and_unknown_flags() {
        let e1 = parse_subcommand_args(
            "symbols",
            &svec(&["foo.so", "--out", "a.md", "--out", "b.md"]),
            1,
            &["--out"],
            &[],
            &[],
        )
        .unwrap_err();
        assert!(e1.contains("duplicate option '--out'"), "got: {}", e1);

        let e2 = parse_subcommand_args(
            "vm-funcs",
            &svec(&["foo.so", "--named-only", "--named-only"]),
            1,
            &["--out"],
            &[],
            &["--named-only"],
        )
        .unwrap_err();
        assert!(
            e2.contains("duplicate option '--named-only'"),
            "got: {}",
            e2
        );

        let e3 = parse_subcommand_args("info", &svec(&["foo.so", "--bogus"]), 1, &[], &[], &[])
            .unwrap_err();
        assert!(e3.contains("unknown option '--bogus'"), "got: {}", e3);
    }

    #[test]
    fn test_subcommand_help_and_double_dash_escape() {
        let h = parse_subcommand_args("symbols", &svec(&["--help"]), 1, &["--out"], &[], &[])
            .unwrap_err();
        assert_eq!(h, format!("{}symbols", SUBCOMMAND_HELP_PREFIX));

        let p = parse_subcommand_args(
            "symbols",
            &svec(&["--out", "rep.md", "--", "-leading-dash.so"]),
            1,
            &["--out"],
            &[],
            &[],
        )
        .expect("double dash allows leading-dash filename");
        assert_eq!(p.require_positional(0, "elf").unwrap(), "-leading-dash.so");
        assert_eq!(p.opt("--out"), Some("rep.md"));
    }

    #[test]
    fn test_watch_range_missing_sep_non_numeric_and_reversed() {
        assert!(parse_watch_range_checked("0x1000").is_err());
        assert!(parse_watch_range_checked("0x1000:0x2000:0x3000").is_err());
        assert!(parse_watch_range_checked("abc:0x2000").is_err());
        assert!(parse_watch_range_checked("0x1000:xyz").is_err());
        assert!(parse_watch_range_checked("0x2000:0x2000").is_err());
        assert!(parse_watch_range_checked("0x3000:0x1000").is_err());
        assert_eq!(
            parse_watch_range_checked("0x1000:0x2000").unwrap(),
            (0x1000, 0x2000)
        );
    }

    #[test]
    fn test_path_conflict_rejects_input_overwrite_duplicate_and_nested_dir() {
        let dir = std::env::temp_dir().join(format!("tersafe_cli_conf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let inp = dir.join("input.so");
        fs::write(&inp, b"dummy").unwrap();

        let e1 = ensure_no_path_conflicts(&[&inp], &[("--out", &inp)]).unwrap_err();
        assert!(e1.contains("conflicts with input"), "got: {}", e1);

        let out_a = dir.join("report.md");
        let out_a_dup = dir.join(".").join("report.md");
        let e2 =
            ensure_no_path_conflicts(&[&inp], &[("--out-md", &out_a), ("--out-json", &out_a_dup)])
                .unwrap_err();
        assert!(e2.contains("conflicts with output"), "got: {}", e2);

        let nested_out = dir.join("sub_out");
        let e3 = ensure_no_path_conflicts(&[&dir], &[("--out-dir", &nested_out)]).unwrap_err();
        assert!(e3.contains("nested inside input directory"), "got: {}", e3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_atomic_write_rejects_regular_file_as_parent_and_cleans_up_on_err() {
        let dir = std::env::temp_dir().join(format!("tersafe_cli_parent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let blocker_file = dir.join("not_a_dir");
        fs::write(&blocker_file, b"not a directory").unwrap();

        let impossible_child = blocker_file.join("output.txt");
        let err = atomic_write_bytes(&impossible_child, b"hello").unwrap_err();
        assert!(err.contains("not a directory"), "got: {}", err);

        let target = dir.join("never_published.bin");
        let cb_err = atomic_write_with(&target, |f| {
            f.write_all(b"partial").unwrap();
            Err("simulated mid-stream failure".into())
        })
        .unwrap_err();
        assert!(cb_err.contains("simulated mid-stream failure"));
        assert!(!target.exists());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tersafe_tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_atomic_write_publishes_and_replaces_cleanly_without_leftover_tmp() {
        let dir = std::env::temp_dir().join(format!("tersafe_cli_atomic_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("summary.json");

        atomic_write_bytes(&target, b"v1").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1");
        atomic_write_bytes(&target, b"v2_replaced").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2_replaced");

        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tersafe_tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
