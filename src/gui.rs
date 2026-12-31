//! Zero-crate pure-Rust local Desktop GUI Workbench server (`tersafe-re gui` & Windows double-click launch).
//!
//! Architecture & UX Features:
//! - Loopback-only (`127.0.0.1`) multi-threaded HTTP/1.1 JSON server with per-session 128-bit CSRF protection.
//! - Native Win32 UTF-16 Wide FFI (`GetOpenFileNameW` / `SHBrowseForFolderW` + `SetConsoleOutputCP(65001)`)
//!   eliminating GBK/CP936 mojibake on Chinese Windows paths and opening native dialogs instantaneously.
//! - Zero-latency built-in disk & workspace browser (`/api/fs-list`), `<40ms` smart target capability radar
//!   (`/api/probe-target`), in-memory 8-category security detection scanner (`/api/detect-scan`),
//!   end-to-end ObjVM + `__ff_` + `cloud_feature.xml` auditor (`/api/objvm-audit`), standalone `cloud_feature.xml`
//!   pseudo-C translator (`/api/cloud-rules`), 4-pool ELF64 inspector (`/api/elf-inspect`), and streaming
//!   cancellable background task runner (`/api/run-job`, `/api/job-status`, `/api/kill-job`, `/api/read-artifact`).

use crate::axml;
use crate::cli::ensure_no_path_conflicts;
use crate::detect::{
    render_detect_ghidra_py, render_detect_ida_py, render_detect_json, scan_detection_functions,
    DetectOptions,
};
use crate::elf::{is_elf32_binary, shannon_entropy, Elf64};
use crate::gui_html::WORKBENCH_HTML_TEMPLATE;
use crate::objvm::extract_embedded_zips;
use crate::objvm_audit::{
    extract_cloud_feature_bundles_from_so, json_escape, parse_cloud_feature_xml,
    render_cloud_rules_json, render_objvm_deep_audit_json, render_objvm_deep_audit_markdown,
    render_objvm_deep_ida9_py, run_objvm_deep_audit, scan_inner_objvm_xor_pool,
};
use crate::qimei::{decrypt_qimei_pool, scan_direct_syscalls};
use crate::strings::{find_all_decryptors, scan_and_decrypt_all};
use crate::themis::decrypt_themis_strings;
use crate::tprt_strings::{auto_locate_tprt_pool, decrypt_tprt_pool};
use crate::unicorn_ffi::UnicornApi;
use crate::zip;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct AsyncJob {
    status: &'static str, // "RUNNING" | "DONE" | "FAILED" | "STOPPED"
    pid: Option<u32>,
    started: Instant,
    finished_ms: Option<u128>,
    output: String,
    out_target: Option<PathBuf>,
    artifacts: Vec<String>,
}

struct GuiServerState {
    csrf_token: String,
    html_page: String,
    jobs: Mutex<BTreeMap<String, AsyncJob>>,
}

#[derive(Debug, Clone)]
struct WorkspacePreset {
    group: String,
    label: String,
    path: String,
    kind: &'static str,
    size_bytes: u64,
}

/// Detect on Windows whether `tersafe-re.exe` was double-clicked from Explorer (sole process in its console)
/// rather than invoked from an existing PowerShell / CMD session.
#[cfg(windows)]
pub fn is_standalone_double_click_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(lpdwProcessList: *mut u32, dwProcessCount: u32) -> u32;
    }
    let mut pids = [0u32; 4];
    // SAFETY: `pids` is a valid writable stack array of 4 `u32` elements matching `dwProcessCount = 4`.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 4) };
    count == 1
}

#[cfg(not(windows))]
pub fn is_standalone_double_click_console() -> bool {
    false
}

#[cfg(windows)]
fn ensure_windows_utf8_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
        fn SetConsoleCP(wCodePageID: u32) -> i32;
    }
    // SAFETY: Setting UTF-8 codepage (65001) on current console takes plain integer value and has no memory safety preconditions.
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

#[cfg(not(windows))]
fn ensure_windows_utf8_console() {}

fn generate_csrf_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0x2026_1231_9988_7766);
    let pid = std::process::id() as u128;
    let mix1 = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835) ^ (pid << 32);
    let mix2 = mix1.rotate_left(47).wrapping_add(0xBF58_476D_1CE4_E5B9);
    format!("{:016x}{:016x}", mix1 as u64, mix2 as u64)
}

/// Truncate a byte slice to at most `max_bytes` without splitting a multi-byte UTF-8 sequence.
pub fn truncate_utf8_safe(bytes: &[u8], max_bytes: usize) -> &[u8] {
    if bytes.len() <= max_bytes {
        return bytes;
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    &bytes[..end]
}

/// Parse a string field from a flat JSON object (`{"key": "value"}`) without external crates,
/// supporting full `\uXXXX` escapes including UTF-16 surrogate pairs.
pub fn extract_json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = body[search_from..].find(&needle) {
        let k_end = search_from + rel + needle.len();
        search_from = k_end;
        let rest = body[k_end..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            continue;
        };
        let val_s = after_colon.trim_start();
        let after_quote = val_s.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = after_quote.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(out);
            }
            if c == '\\' {
                match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            hex.push(chars.next()?);
                        }
                        if let Ok(code) = u16::from_str_radix(&hex, 16) {
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Check for trailing low surrogate `\uDC00..\uDFFF`
                                let mut combined = None;
                                if chars.peek() == Some(&'\\') {
                                    let _ = chars.next();
                                    if chars.peek() == Some(&'u') {
                                        let _ = chars.next();
                                        let mut low_hex = String::with_capacity(4);
                                        for _ in 0..4 {
                                            if let Some(hc) = chars.next() {
                                                low_hex.push(hc);
                                            }
                                        }
                                        if let Ok(low) = u16::from_str_radix(&low_hex, 16) {
                                            if (0xDC00..=0xDFFF).contains(&low) {
                                                let cp = 0x10000u32
                                                    + (((code as u32 - 0xD800) << 10)
                                                        | (low as u32 - 0xDC00));
                                                combined = char::from_u32(cp);
                                            }
                                        }
                                    }
                                }
                                if let Some(ch) = combined {
                                    out.push(ch);
                                }
                            } else if let Some(uc) = char::from_u32(code as u32) {
                                out.push(uc);
                            }
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        return None;
    }
    None
}

fn launch_desktop_app_window(url: &str) {
    #[cfg(windows)]
    {
        let app_arg = format!("--app={}", url);
        let candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ];
        for bin in candidates {
            if Path::new(bin).is_file()
                && Command::new(bin)
                    .args([&app_arg, "--window-size=1520,940", "--new-window"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .is_ok()
            {
                return;
            }
        }
        let _ = Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(windows)]
#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: *mut core::ffi::c_void,
    h_instance: *mut core::ffi::c_void,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: *const core::ffi::c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut core::ffi::c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[cfg(windows)]
#[repr(C)]
struct BrowseInfoW {
    hwnd_owner: *mut core::ffi::c_void,
    pidl_root: *const core::ffi::c_void,
    psz_display_name: *mut u16,
    lpsz_title: *const u16,
    ul_flags: u32,
    lpfn: *const core::ffi::c_void,
    l_param: isize,
    i_image: i32,
}

/// Pure Win32 Wide (`UTF-16LE`) native file picker (`GetOpenFileNameW`), zero child processes, zero GBK mojibake.
fn native_pick_file_dialog(initial_hint: Option<&str>) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        #[link(name = "comdlg32")]
        extern "system" {
            fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetForegroundWindow() -> *mut core::ffi::c_void;
        }

        let mut file_buf = vec![0u16; 4096];
        let filter_wide: Vec<u16> = "逆向目标 (*.so;*.apk;*.xapk;*.xml;*.dex;*.dat;*.qjbc;*.bin)\0*.so;*.apk;*.xapk;*.xml;*.dex;*.dat;*.qjbc;*.bin\0所有文件 (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title_wide: Vec<u16> = "选择分析目标文件\0".encode_utf16().collect();

        let init_dir_wide: Option<Vec<u16>> = initial_hint.and_then(|h| {
            let p = Path::new(h);
            let dir = if p.is_dir() {
                Some(p)
            } else {
                p.parent().filter(|d| d.is_dir())
            }?;
            let mut v: Vec<u16> = dir.as_os_str().encode_wide().collect();
            v.push(0);
            Some(v)
        });

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            // SAFETY: `GetForegroundWindow` takes no arguments and returns an opaque window handle (or null).
            hwnd_owner: unsafe { GetForegroundWindow() },
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter_wide.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: init_dir_wide
                .as_ref()
                .map(|v| v.as_ptr())
                .unwrap_or(std::ptr::null()),
            lpstr_title: title_wide.as_ptr(),
            // OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
            flags: 0x0008_0000 | 0x0000_1000 | 0x0000_0800 | 0x0000_0008,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        // SAFETY: `ofn` points to a fully initialized `OpenFileNameW` struct whose wide string pointers
        // (`filter_wide`, `title_wide`, `init_dir_wide`, `file_buf`) outlive the synchronous Win32 call.
        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok == 0 {
            return Ok(String::new());
        }
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        Ok(OsString::from_wide(&file_buf[..end])
            .to_string_lossy()
            .into_owned())
    }
    #[cfg(not(windows))]
    {
        let _ = initial_hint;
        Err("请使用内置磁盘浏览器或直接粘贴路径".into())
    }
}

/// Pure Win32 Wide (`UTF-16LE`) native folder picker (`SHBrowseForFolderW` + `SHGetPathFromIDListW`), zero GBK mojibake.
fn native_pick_folder_dialog() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(pvReserved: *mut core::ffi::c_void, dwCoInit: u32) -> i32;
            fn CoTaskMemFree(pv: *mut core::ffi::c_void);
        }
        #[link(name = "shell32")]
        extern "system" {
            fn SHBrowseForFolderW(lpbi: *mut BrowseInfoW) -> *mut core::ffi::c_void;
            fn SHGetPathFromIDListW(pidl: *const core::ffi::c_void, pszPath: *mut u16) -> i32;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetForegroundWindow() -> *mut core::ffi::c_void;
        }

        let mut disp_buf = vec![0u16; 260];
        let mut path_buf = vec![0u16; 4096];
        let title_wide: Vec<u16> = "选择目标目录或输出目录\0".encode_utf16().collect();

        // SAFETY: Initializes COM in STA mode on this worker thread (`COINIT_APARTMENTTHREADED = 2`),
        // opens the shell folder browser with valid wide buffers, resolves the PIDL to a wide path, and frees PIDL.
        unsafe {
            let _ = CoInitializeEx(std::ptr::null_mut(), 2);
            let mut bi = BrowseInfoW {
                hwnd_owner: GetForegroundWindow(),
                pidl_root: std::ptr::null(),
                psz_display_name: disp_buf.as_mut_ptr(),
                lpsz_title: title_wide.as_ptr(),
                // BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX
                ul_flags: 0x0000_0001 | 0x0000_0040 | 0x0000_0010,
                lpfn: std::ptr::null(),
                l_param: 0,
                i_image: 0,
            };
            let pidl = SHBrowseForFolderW(&mut bi);
            if pidl.is_null() {
                return Ok(String::new());
            }
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok == 0 {
                return Ok(String::new());
            }
        }
        let end = path_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(path_buf.len());
        Ok(OsString::from_wide(&path_buf[..end])
            .to_string_lossy()
            .into_owned())
    }
    #[cfg(not(windows))]
    {
        Err("请使用内置磁盘浏览器或直接粘贴目录路径".into())
    }
}

fn discover_workspace_roots() -> Vec<PathBuf> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut roots = Vec::new();
    let wb = PathBuf::from(r"D:\germini\卡拉彼丘");
    if wb.is_dir() {
        roots.push(wb);
    }
    if !roots.contains(&cwd) {
        roots.push(cwd.clone());
    }
    if let Some(p1) = cwd.parent() {
        let pb = p1.to_path_buf();
        if !roots.contains(&pb) {
            roots.push(pb);
        }
        if let Some(p2) = p1.parent() {
            let pb2 = p2.to_path_buf();
            if !roots.contains(&pb2) {
                roots.push(pb2);
            }
        }
    }
    roots
}

fn friendly_game_group_label(dir_name: &str) -> String {
    let low = dir_name.to_ascii_lowercase();
    if low.contains("com.idreamsky.klbqm") {
        format!("卡拉彼丘 ({})", dir_name)
    } else if low.contains("com.tencent.tmgp.sgame") {
        format!("王者荣耀 ({})", dir_name)
    } else if low.contains("com.tencent.tmgp.hpjy") {
        format!("和平精英 ({})", dir_name)
    } else if low.contains("com.tencent.tmgp.dfm") {
        format!("三角洲行动 ({})", dir_name)
    } else if low.contains("com.tencent.lolm") {
        format!("英雄联盟手游 ({})", dir_name)
    } else if low.contains("com.tencent.tmgp.cf") {
        format!("穿越火线:枪战王者 ({})", dir_name)
    } else if low.contains("com.tencent.tmgp.cod") {
        format!("使命召唤手游 ({})", dir_name)
    } else {
        dir_name.to_string()
    }
}

fn discover_workspace_presets() -> (String, Vec<WorkspacePreset>) {
    let roots = discover_workspace_roots();
    let default_out = roots
        .iter()
        .find_map(|r| {
            let mid = r.join("中间文件目录");
            if mid.is_dir() {
                Some(mid)
            } else {
                None
            }
        })
        .unwrap_or_else(|| env::temp_dir().join("tersafe_re_gui_out"));

    let mut seen_paths = BTreeMap::new();
    let mut presets = Vec::new();

    for root in &roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        let mut entries_sorted: Vec<_> = rd.flatten().collect();
        entries_sorted.sort_by_key(|e| e.file_name().to_string_lossy().to_ascii_lowercase());
        for ent in entries_sorted {
            let p = ent.path();
            if p.is_dir() {
                let dir_name = ent.file_name().to_string_lossy().into_owned();
                let group_title = friendly_game_group_label(&dir_name);
                let arm_dir = p.join("lib").join("arm64-v8a");
                if arm_dir.is_dir() {
                    let root_disp = p.display().to_string();
                    if !seen_paths.contains_key(&root_disp) {
                        seen_paths.insert(root_disp.clone(), true);
                        presets.push(WorkspacePreset {
                            group: group_title.clone(),
                            label: "整包目录 (APK Root)".to_string(),
                            path: root_disp,
                            kind: "apk_dir",
                            size_bytes: 0,
                        });
                    }
                    for so_nm in [
                        "libtersafe.so",
                        "libtersafe2.so",
                        "libtprt.so",
                        "libsecsdk.so",
                        "libqimei.so",
                        "libtdmqimei.so",
                        "libTDataMaster.so",
                        "libturinggame.so",
                        "libtgpa.so",
                        "libsaf.so",
                        "libgamemaster.so",
                        "libcgsdk-shell.so",
                        "libthemis.so",
                        "libil2cpp.so",
                        "libunity.so",
                        "libUE4.so",
                    ] {
                        let sp = arm_dir.join(so_nm);
                        if let Ok(md) = fs::metadata(&sp) {
                            if md.is_file() {
                                let disp = sp.display().to_string();
                                if !seen_paths.contains_key(&disp) {
                                    seen_paths.insert(disp.clone(), true);
                                    presets.push(WorkspacePreset {
                                        group: group_title.clone(),
                                        label: so_nm.to_string(),
                                        path: disp,
                                        kind: "so",
                                        size_bytes: md.len(),
                                    });
                                }
                            }
                        }
                    }
                    let meta_p = p
                        .join("assets")
                        .join("bin")
                        .join("Data")
                        .join("Managed")
                        .join("Metadata")
                        .join("global-metadata.dat");
                    if let Ok(md) = fs::metadata(&meta_p) {
                        if md.is_file() {
                            let disp = meta_p.display().to_string();
                            if !seen_paths.contains_key(&disp) {
                                seen_paths.insert(disp.clone(), true);
                                presets.push(WorkspacePreset {
                                    group: group_title.clone(),
                                    label: "global-metadata.dat".to_string(),
                                    path: disp,
                                    kind: "il2cpp_meta",
                                    size_bytes: md.len(),
                                });
                            }
                        }
                    }
                }
            } else if let Ok(md) = fs::metadata(&p) {
                if md.is_file() {
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let kind = match ext.as_str() {
                        "so" => Some("so"),
                        "apk" | "xapk" => Some("apk"),
                        "xml" => Some("xml"),
                        _ => None,
                    };
                    if let Some(k) = kind {
                        let disp = p.display().to_string();
                        if !seen_paths.contains_key(&disp) {
                            seen_paths.insert(disp.clone(), true);
                            let grp = root
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "工作区文件".into());
                            presets.push(WorkspacePreset {
                                group: grp,
                                label: ent.file_name().to_string_lossy().into_owned(),
                                path: disp,
                                kind: k,
                                size_bytes: md.len(),
                            });
                        }
                    }
                }
            }
        }
    }
    presets.truncate(256);
    (default_out.display().to_string(), presets)
}

/// Built-in zero-latency local filesystem listing endpoint (`/api/fs-list`).
fn handle_fs_list(dir_req: &str) -> Result<String, String> {
    let roots = discover_workspace_roots();
    let mut bookmarks_j = Vec::new();
    for r in &roots {
        if r.is_dir() {
            let nm = r
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| r.display().to_string());
            bookmarks_j.push(format!(
                "{{\"label\":\"{}\",\"path\":\"{}\"}}",
                json_escape(&nm),
                json_escape(&r.display().to_string())
            ));
            let out_sub = r.join("成果");
            if out_sub.is_dir() {
                bookmarks_j.push(format!(
                    "{{\"label\":\"成果目录\",\"path\":\"{}\"}}",
                    json_escape(&out_sub.display().to_string())
                ));
            }
        }
    }

    let trimmed = dir_req.trim();
    if trimmed.is_empty() || trimmed == "__ROOT__" {
        let mut entries_j = Vec::new();
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:\\", letter as char);
                if Path::new(&drive).is_dir() {
                    entries_j.push(format!(
                        "{{\"name\":\"本地磁盘 ({}:)\",\"path\":\"{}\",\"is_dir\":true,\"size\":0,\"kind\":\"drive\"}}",
                        letter as char,
                        json_escape(&drive)
                    ));
                }
            }
        }
        #[cfg(not(windows))]
        {
            entries_j.push(
                "{\"name\":\"/\",\"path\":\"/\",\"is_dir\":true,\"size\":0,\"kind\":\"drive\"}"
                    .to_string(),
            );
        }
        return Ok(format!(
            "{{\"current_dir\":\"\",\"parent_dir\":\"\",\"bookmarks\":[{}],\"entries\":[{}]}}",
            bookmarks_j.join(","),
            entries_j.join(",")
        ));
    }

    let target = Path::new(trimmed);
    let browse_dir = if target.is_dir() {
        target.to_path_buf()
    } else if let Some(parent) = target.parent().filter(|p| p.is_dir()) {
        parent.to_path_buf()
    } else {
        return Err(format!("目录不存在: {}", trimmed));
    };

    let parent_str = browse_dir
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "__ROOT__".to_string());

    let rd = fs::read_dir(&browse_dir)
        .map_err(|e| format!("无法读取目录 '{}': {}", browse_dir.display(), e))?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        let nm = ent.file_name().to_string_lossy().into_owned();
        let Ok(md) = ent.metadata() else {
            continue;
        };
        if md.is_dir() {
            if nm == ".git" || nm == "target" {
                continue;
            }
            dirs.push((nm, p.display().to_string()));
        } else if md.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let kind = match ext.as_str() {
                "so" => "so",
                "apk" | "xapk" => "apk",
                "xml" => "xml",
                "dex" => "dex",
                "dat" => "dat",
                "qjbc" => "qjbc",
                "bin" => "bin",
                "md" | "json" | "py" => "doc",
                _ => "other",
            };
            files.push((nm, p.display().to_string(), md.len(), kind));
        }
    }
    dirs.sort_by_key(|a| a.0.to_ascii_lowercase());
    files.sort_by_key(|a| a.0.to_ascii_lowercase());

    let mut entries_j = Vec::with_capacity(dirs.len() + files.len());
    for (nm, full) in dirs.into_iter().take(300) {
        entries_j.push(format!(
            "{{\"name\":\"{}\",\"path\":\"{}\",\"is_dir\":true,\"size\":0,\"kind\":\"dir\"}}",
            json_escape(&nm),
            json_escape(&full)
        ));
    }
    for (nm, full, sz, kind) in files.into_iter().take(500) {
        entries_j.push(format!(
            "{{\"name\":\"{}\",\"path\":\"{}\",\"is_dir\":false,\"size\":{},\"kind\":\"{}\"}}",
            json_escape(&nm),
            json_escape(&full),
            sz,
            kind
        ));
    }

    Ok(format!(
        "{{\"current_dir\":\"{}\",\"parent_dir\":\"{}\",\"bookmarks\":[{}],\"entries\":[{}]}}",
        json_escape(&browse_dir.display().to_string()),
        json_escape(&parent_str),
        bookmarks_j.join(","),
        entries_j.join(",")
    ))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Fast `<40ms` smart target inspection radar (`/api/probe-target`).
fn handle_probe_target(path_str: &str) -> Result<String, String> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return Err("路径为空".into());
    }
    if trimmed.contains('\u{FFFD}') {
        return Err("路径包含编码损坏替换符 ()，请重新通过文件浏览器选择路径".into());
    }
    let tp = Path::new(trimmed);
    if !tp.exists() {
        return Err(format!("路径不存在: {}", trimmed));
    }
    let disp_name = tp
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| trimmed.to_string());

    if tp.is_dir() {
        let mf = axml::inspect_apk_target(tp);
        let arm64_dir = tp.join("lib").join("arm64-v8a");
        let mut libs_j = Vec::new();
        if arm64_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&arm64_dir) {
                let mut rows = Vec::new();
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("so") {
                        let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                        rows.push((
                            ent.file_name().to_string_lossy().into_owned(),
                            p.display().to_string(),
                            sz,
                        ));
                    }
                }
                rows.sort_by_key(|b| std::cmp::Reverse(b.2));
                for (nm, fp, sz) in rows.into_iter().take(64) {
                    libs_j.push(format!(
                        "{{\"name\":\"{}\",\"path\":\"{}\",\"size\":{}}}",
                        json_escape(&nm),
                        json_escape(&fp),
                        sz
                    ));
                }
            }
        }
        let mut dex_cnt = 0usize;
        if let Ok(rd) = fs::read_dir(tp) {
            for ent in rd.flatten() {
                let nm = ent.file_name().to_string_lossy().into_owned();
                if nm.starts_with("classes") && nm.ends_with(".dex") {
                    dex_cnt += 1;
                }
            }
        }
        let is_apk_dir = mf.is_some() || !libs_j.is_empty() || dex_cnt > 0;
        let kind = if is_apk_dir { "apk_dir" } else { "dir" };
        return Ok(format!(
            "{{\"target_kind\":\"{}\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":0,\"dex_count\":{},\"package_name\":\"{}\",\"version_name\":\"{}\",\"packer_shell\":\"{}\",\"cert_sha256\":\"{}\",\"arm64_libs\":[{}]}}",
            kind,
            json_escape(&disp_name),
            json_escape(trimmed),
            dex_cnt,
            json_escape(mf.as_ref().and_then(|m| m.package_name.as_deref()).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.version_name.as_deref()).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.detected_packer_shell).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.cert_sha256.as_deref()).unwrap_or("")),
            libs_j.join(",")
        ));
    }

    let md = fs::metadata(tp).map_err(|e| format!("无法读取文件属性: {}", e))?;
    let fsize = md.len();

    if zip::is_zip_or_apk_file(tp) {
        let mf = axml::inspect_apk_target(tp);
        let mut libs_j = Vec::new();
        let mut dex_cnt = 0usize;
        if let Ok(za) = zip::ZipArchive::open(tp) {
            for e in za.entries() {
                if !e.name.contains('/')
                    && e.name.starts_with("classes")
                    && e.name.ends_with(".dex")
                {
                    dex_cnt += 1;
                } else if e.name.starts_with("lib/arm64-v8a/") && e.name.ends_with(".so") {
                    let snm = e.name.rsplit('/').next().unwrap_or(&e.name);
                    libs_j.push(format!(
                        "{{\"name\":\"{}\",\"path\":\"\",\"size\":{}}}",
                        json_escape(snm),
                        e.uncomp_size
                    ));
                }
            }
        }
        return Ok(format!(
            "{{\"target_kind\":\"apk\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{},\"dex_count\":{},\"package_name\":\"{}\",\"version_name\":\"{}\",\"packer_shell\":\"{}\",\"cert_sha256\":\"{}\",\"arm64_libs\":[{}]}}",
            json_escape(&disp_name),
            json_escape(trimmed),
            fsize,
            dex_cnt,
            json_escape(mf.as_ref().and_then(|m| m.package_name.as_deref()).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.version_name.as_deref()).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.detected_packer_shell).unwrap_or("")),
            json_escape(mf.as_ref().and_then(|m| m.cert_sha256.as_deref()).unwrap_or("")),
            libs_j.join(",")
        ));
    }

    // Read up to 64 MB for instant in-memory binary probe
    if fsize <= 64 * 1024 * 1024 {
        let raw = fs::read(tp).map_err(|e| format!("读取失败: {}", e))?;
        if raw.starts_with(b"\x7fELF") {
            if is_elf32_binary(&raw) {
                return Ok(format!(
                    "{{\"target_kind\":\"elf32\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
                    json_escape(&disp_name),
                    json_escape(trimmed),
                    fsize
                ));
            }
            let elf = Elf64::parse(raw).map_err(|e| format!("ELF64 解析失败: {}", e))?;
            let emb_zips = extract_embedded_zips(&elf.data);
            let has_objvm = emb_zips
                .iter()
                .any(|e| e.name.ends_with("a64.dat") || e.name.ends_with(".img"));
            let has_cloud_xml = emb_zips.iter().any(|e| e.name.ends_with(".xml"));
            let is_tp_packed = contains_subslice(&elf.data, b"BBMG311")
                || contains_subslice(&elf.data, b"#U#I#N#F#P#A#F#");

            let (ace_p, ace_d) = find_all_decryptors(&elf);
            let pool_hint = if ace_p.is_some() && ace_d.len() >= 10 {
                "ACE 100-Decryptor"
            } else if auto_locate_tprt_pool(&elf).is_some() {
                "libtprt 100-Handler"
            } else if !scan_inner_objvm_xor_pool(&elf).strings.is_empty() {
                "ObjVM Inner 0x88/+4 XOR"
            } else if decrypt_qimei_pool(&elf, None)
                .map(|(_, _, v)| v.len() >= 8)
                .unwrap_or(false)
            {
                "QIMEI +0x53 Rolling XOR"
            } else if !decrypt_themis_strings(&elf).is_empty() {
                "Themis Reversed XOR"
            } else {
                "Standard .rodata"
            };

            let mut exp_cnt = 0usize;
            let mut imp_cnt = 0usize;
            let mut sdk_ver = String::new();
            for s in &elf.symbols {
                if s.shndx != 0 && s.value != 0 {
                    if s.sym_type == 2 {
                        exp_cnt += 1;
                    } else if s.name == "g_AllTssExportFunc" {
                        let vp = elf.read_ptr_resolved(s.value + 8);
                        if vp != 0 {
                            sdk_ver = elf.read_cstr_va(vp);
                        }
                    }
                } else if !s.name.is_empty() {
                    imp_cnt += 1;
                }
            }
            let svc_cnt = scan_direct_syscalls(&elf).len();
            return Ok(format!(
                "{{\"target_kind\":\"elf64\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{},\"section_count\":{},\"fde_count\":{},\"export_count\":{},\"import_count\":{},\"svc_count\":{},\"sdk_version\":\"{}\",\"has_objvm\":{},\"has_cloud_xml\":{},\"is_tp_packed\":{},\"string_pool_hint\":\"{}\"}}",
                json_escape(&disp_name),
                json_escape(trimmed),
                fsize,
                elf.sections.len(),
                elf.fdes.len(),
                exp_cnt,
                imp_cnt,
                svc_cnt,
                json_escape(&sdk_ver),
                has_objvm,
                has_cloud_xml,
                is_tp_packed,
                pool_hint
            ));
        }
        if raw.starts_with(b"QJBC") {
            return Ok(format!(
                "{{\"target_kind\":\"qjbc\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&disp_name),
                json_escape(trimmed),
                fsize
            ));
        }
        if raw.starts_with(b"dex\n") {
            return Ok(format!(
                "{{\"target_kind\":\"dex\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&disp_name),
                json_escape(trimmed),
                fsize
            ));
        }
        if disp_name.eq_ignore_ascii_case("global-metadata.dat")
            || raw.starts_with(&[0xaf, 0x1b, 0xb1, 0xfa])
            || raw.starts_with(&[0x94, 0x43, 0x72, 0x12])
            || raw.starts_with(b"FMN!")
        {
            return Ok(format!(
                "{{\"target_kind\":\"il2cpp_meta\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&disp_name),
                json_escape(trimmed),
                fsize
            ));
        }
        let head_str = String::from_utf8_lossy(truncate_utf8_safe(&raw, 1024));
        if head_str.contains("<dev") || head_str.contains("<feature") || disp_name.ends_with(".xml")
        {
            return Ok(format!(
                "{{\"target_kind\":\"cloud_xml\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
                json_escape(&disp_name),
                json_escape(trimmed),
                fsize
            ));
        }
    }

    Ok(format!(
        "{{\"target_kind\":\"other\",\"display_name\":\"{}\",\"full_path\":\"{}\",\"size_bytes\":{}}}",
        json_escape(&disp_name),
        json_escape(trimmed),
        fsize
    ))
}

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_json_ok(stream: &mut TcpStream, json_body: &str) {
    write_http_response(
        stream,
        "200 OK",
        "application/json; charset=utf-8",
        json_body.as_bytes(),
    );
}

fn write_json_err(stream: &mut TcpStream, status: &str, msg: &str) {
    let body = format!("{{\"error\": \"{}\"}}", json_escape(msg));
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
    );
}

fn handle_elf_inspect(path: &str) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| format!("读取失败 '{}': {}", path, e))?;
    let elf = Elf64::parse(raw).map_err(|e| format!("ELF64 解析失败 '{}': {}", path, e))?;
    let fname = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());

    let mut secs_j = Vec::new();
    for s in &elf.sections {
        if s.name.is_empty() {
            continue;
        }
        let ent = if s.sh_type != 8
            && (s.sh_offset as usize).saturating_add(s.sh_size as usize) <= elf.data.len()
        {
            shannon_entropy(&elf.data[s.sh_offset as usize..(s.sh_offset + s.sh_size) as usize])
        } else {
            0.0
        };
        secs_j.push(format!(
            "{{\"name\":\"{}\",\"va\":\"0x{:08x}\",\"offset\":\"0x{:08x}\",\"size\":{},\"entropy\":{:.4}}}",
            json_escape(&s.name),
            s.sh_addr,
            s.sh_offset,
            s.sh_size,
            ent
        ));
    }

    let mut exps_j = Vec::new();
    let mut imps_j = Vec::new();
    for s in &elf.symbols {
        if s.shndx != 0 && s.value != 0 && s.sym_type == 2 {
            exps_j.push((s.value, s.size, s.name.clone()));
        } else if s.shndx == 0 && !s.name.is_empty() {
            imps_j.push(s.name.clone());
        }
    }
    exps_j.sort_by_key(|x| x.0);
    imps_j.sort();
    imps_j.dedup();

    // Auto-decrypt strings across all 5 supported encrypted string pools!
    let mut pool_kind = "无加密串池";
    let mut strs_j: Vec<String> = Vec::new();

    let (ace_pool, ace_decs) = find_all_decryptors(&elf);
    if let Some(pb) = ace_pool {
        let (refs, _) = scan_and_decrypt_all(&elf, pb, &ace_decs);
        if !refs.is_empty() {
            pool_kind = "ACE 100-Decryptor";
            for r in refs.iter().filter(|r| r.checksum_ok) {
                strs_j.push(format!(
                    "{{\"site\":\"0x{:08x} (#{})\",\"text\":\"{}\"}}",
                    r.call_va,
                    r.str_id,
                    json_escape(&r.text)
                ));
            }
        }
    }
    if strs_j.is_empty() {
        if let Some((disp, pool, _cache, table)) = auto_locate_tprt_pool(&elf) {
            if let Ok(res) = decrypt_tprt_pool(&elf, disp, pool, table) {
                if !res.entries.is_empty() {
                    pool_kind = "libtprt 100-Handler";
                    for (sid, txt) in &res.entries {
                        strs_j.push(format!(
                            "{{\"site\":\"id={}\",\"text\":\"{}\"}}",
                            sid,
                            json_escape(txt)
                        ));
                    }
                }
            }
        }
    }
    if strs_j.is_empty() {
        let inner = scan_inner_objvm_xor_pool(&elf);
        if !inner.strings.is_empty() {
            pool_kind = "ObjVM Inner 0x88/+4 XOR";
            for s in &inner.strings {
                strs_j.push(format!(
                    "{{\"site\":\"off={} (0x{:05x})\",\"text\":\"{}\"}}",
                    s.pool_offset,
                    s.ea,
                    json_escape(&s.text)
                ));
            }
        }
    }
    if strs_j.is_empty() {
        if let Some((_, _, entries)) = decrypt_qimei_pool(&elf, None) {
            if entries.len() >= 8 {
                pool_kind = "QIMEI +0x53 Rolling XOR";
                for e in &entries {
                    strs_j.push(format!(
                        "{{\"site\":\"off=0x{:04x}\",\"text\":\"{}\"}}",
                        e.offset,
                        json_escape(&e.text)
                    ));
                }
            }
        }
    }
    if strs_j.is_empty() {
        let th = decrypt_themis_strings(&elf);
        if !th.is_empty() {
            pool_kind = "Themis XOR";
            for (va, item) in th {
                strs_j.push(format!(
                    "{{\"site\":\"0x{:08x}\",\"text\":\"{}\"}}",
                    va,
                    json_escape(&item.text)
                ));
            }
        }
    }

    let inits = elf.parse_init_array();
    let init_j: Vec<String> = inits
        .iter()
        .map(|(sl, tg)| format!("{{\"slot\":\"0x{:08x}\",\"target\":\"0x{:08x}\"}}", sl, tg))
        .collect();

    let svcs = scan_direct_syscalls(&elf);
    let svc_j: Vec<String> = svcs
        .iter()
        .take(500)
        .map(|s| {
            format!(
                "{{\"va\":\"0x{:08x}\",\"func_va\":\"0x{:08x}\",\"nr\":{},\"name\":\"{}\"}}",
                s.insn_va,
                s.func_va,
                if s.nr == u32::MAX { -1i64 } else { s.nr as i64 },
                s.sys_name
            )
        })
        .collect();

    let exp_str: Vec<String> = exps_j
        .iter()
        .map(|(v, sz, n)| {
            format!(
                "{{\"va\":\"0x{:08x}\",\"size\":{},\"name\":\"{}\"}}",
                v,
                sz,
                json_escape(n)
            )
        })
        .collect();
    let imp_str: Vec<String> = imps_j
        .iter()
        .map(|n| format!("\"{}\"", json_escape(n)))
        .collect();

    Ok(format!(
        "{{\"file_name\":\"{}\",\"file_size\":{},\"fde_count\":{},\"string_pool_kind\":\"{}\",\"sections\":[{}],\"exports\":[{}],\"imports\":[{}],\"strings\":[{}],\"init_array\":[{}],\"svcs\":[{}]}}",
        json_escape(&fname),
        elf.data.len(),
        elf.fdes.len(),
        pool_kind,
        secs_j.join(","),
        exp_str.join(","),
        imp_str.join(","),
        strs_j.join(","),
        init_j.join(","),
        svc_j.join(",")
    ))
}

fn handle_detect_scan(path: &str) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| format!("读取失败 '{}': {}", path, e))?;
    let elf = Elf64::parse(raw).map_err(|e| format!("ELF64 解析失败 '{}': {}", path, e))?;
    let fname = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let rep = scan_detection_functions(&elf, &fname, &DetectOptions::default());
    let rep_json = render_detect_json(&rep);
    let ida_py = render_detect_ida_py(&rep);
    let ghidra_py = render_detect_ghidra_py(&rep);
    let cat_j: Vec<String> = rep
        .category_counts
        .iter()
        .map(|(k, v)| format!("{{\"category\":\"{}\",\"count\":{}}}", json_escape(k), v))
        .collect();
    Ok(format!(
        "{{\"report\":{},\"categories\":[{}],\"ida9_script\":\"{}\",\"ghidra_script\":\"{}\"}}",
        rep_json,
        cat_j.join(","),
        json_escape(&ida_py),
        json_escape(&ghidra_py)
    ))
}

fn collect_output_artifacts(out_path: &Path) -> Vec<String> {
    let mut list = Vec::new();
    if out_path.is_file() {
        list.push(out_path.display().to_string());
        return list;
    }
    if out_path.is_dir() {
        if let Ok(rd) = fs::read_dir(out_path) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        if matches!(ext, "md" | "py" | "json" | "xml" | "txt" | "so" | "dat") {
                            list.push(p.display().to_string());
                        }
                    }
                } else if p.is_dir() {
                    if let Ok(sub) = fs::read_dir(&p) {
                        for se in sub.flatten() {
                            let sp = se.path();
                            if sp.is_file() {
                                if let Some(ext) = sp.extension().and_then(|e| e.to_str()) {
                                    if matches!(ext, "md" | "py" | "json" | "xml" | "so") {
                                        list.push(sp.display().to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    list.sort();
    list.truncate(40);
    list
}

fn terminate_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn spawn_cli_background_job(
    state: Arc<GuiServerState>,
    cmd: &str,
    target: &str,
    out: &str,
    extra: &str,
) -> Result<String, String> {
    if target.contains('\u{FFFD}') || out.contains('\u{FFFD}') {
        return Err("路径包含乱码替换符 ()，请重新选择有效路径".into());
    }
    let exe = env::current_exe().map_err(|e| format!("failed to locate current_exe: {}", e))?;
    let stem = Path::new(target)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".into());

    let out_base = if out.is_empty() {
        env::temp_dir().join(format!("tersafe_gui_{}_{}", cmd, stem))
    } else {
        PathBuf::from(out)
    };

    let mut argv: Vec<String> = vec![cmd.to_string(), target.to_string()];
    match cmd {
        "auto-recover" | "objvm-audit" | "objvm-unpack" | "tp-unpack" | "qjbc-decompile"
        | "secsdk-unpack" => {
            argv.push("--out-dir".into());
            argv.push(out_base.display().to_string());
        }
        "detect-scan" => {
            let _ = fs::create_dir_all(&out_base);
            argv.extend([
                "--out-md".into(),
                out_base
                    .join(format!("{}_detect.md", stem))
                    .display()
                    .to_string(),
                "--out-ida".into(),
                out_base
                    .join(format!("{}_detect_ida.py", stem))
                    .display()
                    .to_string(),
                "--out-ghidra".into(),
                out_base
                    .join(format!("{}_detect_ghidra.py", stem))
                    .display()
                    .to_string(),
                "--out-json".into(),
                out_base
                    .join(format!("{}_detect.json", stem))
                    .display()
                    .to_string(),
            ]);
        }
        "binobf-recover" => {
            let _ = fs::create_dir_all(&out_base);
            argv.extend([
                "--out".into(),
                out_base
                    .join(format!("{}_binobf.md", stem))
                    .display()
                    .to_string(),
                "--ida".into(),
                out_base
                    .join(format!("{}_binobf_ida.py", stem))
                    .display()
                    .to_string(),
                "--ghidra".into(),
                out_base
                    .join(format!("{}_binobf_ghidra.py", stem))
                    .display()
                    .to_string(),
                "--patch-out".into(),
                out_base
                    .join(format!("{}_patched.so", stem))
                    .display()
                    .to_string(),
            ]);
        }
        "deflat-patch" => {
            let p = if out_base.extension().and_then(|e| e.to_str()) == Some("so") {
                out_base.clone()
            } else {
                let _ = fs::create_dir_all(&out_base);
                out_base.join(format!("{}_deflat.so", stem))
            };
            argv.extend(["--out".into(), p.display().to_string()]);
        }
        "apk-audit" | "cloud-rules" | "tp-assets" => {
            let _ = fs::create_dir_all(&out_base);
            argv.extend([
                "--out".into(),
                out_base
                    .join(format!("{}_{}.md", stem, cmd.replace('-', "_")))
                    .display()
                    .to_string(),
                "--out-json".into(),
                out_base
                    .join(format!("{}_{}.json", stem, cmd.replace('-', "_")))
                    .display()
                    .to_string(),
            ]);
        }
        "il2cpp-metadata" => {
            let _ = fs::create_dir_all(&out_base);
            argv.extend([
                "--out-dat".into(),
                out_base
                    .join("global-metadata_restored.dat")
                    .display()
                    .to_string(),
                "--out".into(),
                out_base
                    .join(format!("{}_il2cpp_metadata.md", stem))
                    .display()
                    .to_string(),
                "--out-json".into(),
                out_base
                    .join(format!("{}_il2cpp_metadata.json", stem))
                    .display()
                    .to_string(),
            ]);
        }
        "export-named" => {
            let _ = fs::create_dir_all(&out_base);
            argv.extend([
                "--out".into(),
                out_base
                    .join(format!("{}_named_functions.md", stem))
                    .display()
                    .to_string(),
            ]);
        }
        "emu" => {}
        _ => return Err(format!("不支持的后台任务命令 '{}'", cmd)),
    }

    for tok in extra.split_whitespace() {
        argv.push(tok.to_string());
    }

    let job_id = format!("job_{}", JOB_SEQ.fetch_add(1, Ordering::Relaxed));
    let cmd_line_preview = format!("$ tersafe-re {}\n\n", argv.join(" "));
    {
        let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(
            job_id.clone(),
            AsyncJob {
                status: "RUNNING",
                pid: None,
                started: Instant::now(),
                finished_ms: None,
                output: cmd_line_preview,
                out_target: Some(out_base.clone()),
                artifacts: Vec::new(),
            },
        );
    }

    let jid_clone = job_id.clone();
    thread::spawn(move || {
        let child_res = Command::new(&exe)
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        match child_res {
            Ok(mut child) => {
                let child_pid = child.id();
                {
                    let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(j) = jobs.get_mut(&jid_clone) {
                        j.pid = Some(child_pid);
                    }
                }
                let st_out = Arc::clone(&state);
                let jid_out = jid_clone.clone();
                let t_stdout = child.stdout.take().map(|out_pipe| {
                    thread::spawn(move || {
                        let reader = BufReader::new(out_pipe);
                        for line in reader.lines().map_while(Result::ok) {
                            let mut jobs = st_out.jobs.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(j) = jobs.get_mut(&jid_out) {
                                j.output.push_str(&line);
                                j.output.push('\n');
                            }
                        }
                    })
                });

                let st_err = Arc::clone(&state);
                let jid_err = jid_clone.clone();
                let t_stderr = child.stderr.take().map(|err_pipe| {
                    thread::spawn(move || {
                        let reader = BufReader::new(err_pipe);
                        for line in reader.lines().map_while(Result::ok) {
                            let mut jobs = st_err.jobs.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(j) = jobs.get_mut(&jid_err) {
                                j.output.push_str(&line);
                                j.output.push('\n');
                            }
                        }
                    })
                });

                let wait_res = child.wait();
                if let Some(h) = t_stdout {
                    let _ = h.join();
                }
                if let Some(h) = t_stderr {
                    let _ = h.join();
                }

                let ok = wait_res.map(|s| s.success()).unwrap_or(false);
                let arts = collect_output_artifacts(&out_base);
                let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(j) = jobs.get_mut(&jid_clone) {
                    j.finished_ms = Some(j.started.elapsed().as_millis());
                    j.pid = None;
                    if j.status != "STOPPED" {
                        j.status = if ok { "DONE" } else { "FAILED" };
                    }
                    j.artifacts = arts;
                }
            }
            Err(e) => {
                let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(j) = jobs.get_mut(&jid_clone) {
                    j.finished_ms = Some(j.started.elapsed().as_millis());
                    j.status = "FAILED";
                    j.output.push_str(&format!("启动失败: {}\n", e));
                }
            }
        }
    });

    Ok(job_id)
}

fn handle_client(mut stream: TcpStream, state: Arc<GuiServerState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    while buf.len() < 65536 {
        let Ok(n) = stream.read(&mut chunk) else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
            break;
        }
    }
    let Some(h_end) = header_end else {
        return;
    };
    let head_str = String::from_utf8_lossy(&buf[..h_end]).into_owned();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let raw_path = req_parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len = 0usize;
    let mut client_token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "content-length" {
                content_len = vt.parse::<usize>().unwrap_or(0).min(2 * 1024 * 1024);
            } else if kl == "x-tersafe-token" {
                client_token = vt.to_string();
            }
        }
    }

    while buf.len() < h_end + content_len {
        let Ok(n) = stream.read(&mut chunk) else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (h_end + content_len).min(buf.len());
    let body_str = String::from_utf8_lossy(&buf[h_end..body_end]).into_owned();

    if method == "GET" && (path == "/" || path == "/index.html") {
        write_http_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            state.html_page.as_bytes(),
        );
        return;
    }

    if method == "GET" && path == "/favicon.ico" {
        write_http_response(&mut stream, "204 No Content", "image/x-icon", b"");
        return;
    }

    if method != "POST" || !path.starts_with("/api/") {
        write_json_err(&mut stream, "404 Not Found", "unknown route");
        return;
    }
    if client_token != state.csrf_token {
        write_json_err(&mut stream, "403 Forbidden", "invalid session CSRF token");
        return;
    }

    match path {
        "/api/status" => {
            let unicorn_ok = UnicornApi::load(None).is_ok();
            let (def_out, presets) = discover_workspace_presets();
            let preset_j: Vec<String> = presets
                .iter()
                .map(|p| {
                    format!(
                        "{{\"group\":\"{}\",\"label\":\"{}\",\"path\":\"{}\",\"kind\":\"{}\",\"size\":{}}}",
                        json_escape(&p.group),
                        json_escape(&p.label),
                        json_escape(&p.path),
                        p.kind,
                        p.size_bytes
                    )
                })
                .collect();
            let resp = format!(
                "{{\"version\":\"{}\",\"unicorn_ready\":{},\"default_out_dir\":\"{}\",\"presets\":[{}]}}",
                env!("CARGO_PKG_VERSION"),
                unicorn_ok,
                json_escape(&def_out),
                preset_j.join(",")
            );
            write_json_ok(&mut stream, &resp);
        }
        "/api/fs-list" => {
            let dir_req = extract_json_str(&body_str, "dir").unwrap_or_default();
            match handle_fs_list(&dir_req) {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/probe-target" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            match handle_probe_target(&p) {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/pick-file" => {
            let hint = extract_json_str(&body_str, "initial_dir");
            match native_pick_file_dialog(hint.as_deref()) {
                Ok(p) => write_json_ok(
                    &mut stream,
                    &format!("{{\"path\":\"{}\"}}", json_escape(&p)),
                ),
                Err(e) => write_json_err(&mut stream, "500 Internal Server Error", &e),
            }
        }
        "/api/pick-folder" => match native_pick_folder_dialog() {
            Ok(p) => write_json_ok(
                &mut stream,
                &format!("{{\"path\":\"{}\"}}", json_escape(&p)),
            ),
            Err(e) => write_json_err(&mut stream, "500 Internal Server Error", &e),
        },
        "/api/open-explorer" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            let tp = Path::new(&p);
            #[cfg(windows)]
            {
                if tp.is_file() {
                    let _ = Command::new("explorer.exe")
                        .arg(format!("/select,{}", tp.display()))
                        .spawn();
                } else {
                    let _ = fs::create_dir_all(tp);
                    let _ = Command::new("explorer.exe").arg(tp).spawn();
                }
            }
            #[cfg(not(windows))]
            {
                let dir = if tp.is_file() {
                    tp.parent().unwrap_or(tp)
                } else {
                    tp
                };
                let _ = fs::create_dir_all(dir);
            }
            write_json_ok(&mut stream, "{\"ok\":true}");
        }
        "/api/detect-scan" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            match handle_detect_scan(&p) {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/objvm-audit" => {
            let Some(so_path) = extract_json_str(&body_str, "so_path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing so_path");
                return;
            };
            let Some(out_dir) = extract_json_str(&body_str, "out_dir") else {
                write_json_err(&mut stream, "400 Bad Request", "missing out_dir");
                return;
            };
            if let Err(e) = ensure_no_path_conflicts(
                &[Path::new(&so_path)],
                &[("--out-dir", Path::new(&out_dir))],
            ) {
                write_json_err(&mut stream, "400 Bad Request", &e);
                return;
            }
            let res = (|| -> Result<String, String> {
                let raw =
                    fs::read(&so_path).map_err(|e| format!("读取失败 '{}': {}", so_path, e))?;
                let elf = Elf64::parse(raw)
                    .map_err(|e| format!("ELF64 解析失败 '{}': {}", so_path, e))?;
                let fname = Path::new(&so_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "libtersafe.so".into());
                let stem = fname.trim_end_matches(".so");
                let odir = Path::new(&out_dir);
                let rep = run_objvm_deep_audit(&elf, &fname, odir)?;
                let md = render_objvm_deep_audit_markdown(&rep);
                let js = render_objvm_deep_audit_json(&rep);
                let ida_py = render_objvm_deep_ida9_py(&rep);
                crate::cli::atomic_write_bytes(
                    &odir.join(format!("{}_objvm_deep_audit_report.md", stem)),
                    md.as_bytes(),
                )?;
                crate::cli::atomic_write_bytes(
                    &odir.join(format!("{}_objvm_deep_audit.json", stem)),
                    js.as_bytes(),
                )?;
                Ok(format!(
                    "{{\"audit\":{},\"out_dir\":\"{}\",\"ida9_script\":\"{}\"}}",
                    js,
                    json_escape(&out_dir),
                    json_escape(&ida_py)
                ))
            })();
            match res {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/cloud-rules" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            let res = (|| -> Result<String, String> {
                let raw = fs::read(&p).map_err(|e| format!("读取失败 '{}': {}", p, e))?;
                let fname = Path::new(&p)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "cloud_feature.xml".into());
                let bundles = if raw.starts_with(b"\x7fELF") {
                    let b =
                        extract_cloud_feature_bundles_from_so(&raw, fname.trim_end_matches(".so"));
                    if b.is_empty() {
                        return Err("未在该 ELF 中发现内嵌加密的 cloud_feature.xml 规则包".into());
                    }
                    b
                } else {
                    let txt = String::from_utf8_lossy(&raw);
                    vec![parse_cloud_feature_xml(&fname, &txt)?]
                };
                Ok(format!(
                    "{{\"bundles\":{}}}",
                    render_cloud_rules_json(&bundles)
                ))
            })();
            match res {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/elf-inspect" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            match handle_elf_inspect(&p) {
                Ok(resp) => write_json_ok(&mut stream, &resp),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/run-job" => {
            let cmd = extract_json_str(&body_str, "cmd").unwrap_or_default();
            let target = extract_json_str(&body_str, "target").unwrap_or_default();
            let out = extract_json_str(&body_str, "out").unwrap_or_default();
            let extra = extract_json_str(&body_str, "extra").unwrap_or_default();
            match spawn_cli_background_job(Arc::clone(&state), &cmd, &target, &out, &extra) {
                Ok(jid) => write_json_ok(&mut stream, &format!("{{\"job_id\":\"{}\"}}", jid)),
                Err(e) => write_json_err(&mut stream, "400 Bad Request", &e),
            }
        }
        "/api/kill-job" => {
            let jid = extract_json_str(&body_str, "job_id").unwrap_or_default();
            let pid_to_kill = {
                let mut jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(j) = jobs.get_mut(&jid) {
                    if j.status == "RUNNING" {
                        j.status = "STOPPED";
                        j.finished_ms = Some(j.started.elapsed().as_millis());
                        j.output.push_str("\n[已由用户手动中止任务]\n");
                        j.pid.take()
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(pid) = pid_to_kill {
                terminate_process_tree(pid);
            }
            write_json_ok(&mut stream, "{\"ok\":true}");
        }
        "/api/job-status" => {
            let jid = extract_json_str(&body_str, "job_id").unwrap_or_default();
            let jobs = state.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let Some(j) = jobs.get(&jid) else {
                write_json_err(&mut stream, "404 Not Found", "unknown job_id");
                return;
            };
            let elapsed = j
                .finished_ms
                .unwrap_or_else(|| j.started.elapsed().as_millis());
            let arts: Vec<String> = j
                .artifacts
                .iter()
                .map(|a| format!("\"{}\"", json_escape(a)))
                .collect();
            let out_dir_s = j
                .out_target
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let resp = format!(
                "{{\"status\":\"{}\",\"elapsed_ms\":{},\"out_dir\":\"{}\",\"output\":\"{}\",\"artifacts\":[{}]}}",
                j.status,
                elapsed,
                json_escape(&out_dir_s),
                json_escape(&j.output),
                arts.join(",")
            );
            write_json_ok(&mut stream, &resp);
        }
        "/api/read-artifact" => {
            let Some(p) = extract_json_str(&body_str, "path") else {
                write_json_err(&mut stream, "400 Bad Request", "missing path");
                return;
            };
            match fs::read(&p) {
                Ok(bytes) => {
                    if bytes.starts_with(b"\x7fELF") {
                        write_json_ok(
                            &mut stream,
                            &format!(
                                "{{\"is_binary_elf\":true,\"size\":{},\"content\":\"[ARM64 ELF 二进制产物 ({} B) — 点击上方『载入为当前目标』可直接在工作台透视其符号、字符串与检测函数]\"}}",
                                bytes.len(),
                                bytes.len()
                            ),
                        );
                    } else {
                        let slice = truncate_utf8_safe(&bytes, 256 * 1024);
                        let txt = String::from_utf8_lossy(slice);
                        write_json_ok(
                            &mut stream,
                            &format!(
                                "{{\"is_binary_elf\":false,\"size\":{},\"content\":\"{}\"}}",
                                bytes.len(),
                                json_escape(&txt)
                            ),
                        );
                    }
                }
                Err(e) => write_json_err(
                    &mut stream,
                    "400 Bad Request",
                    &format!("读取失败 '{}': {}", p, e),
                ),
            }
        }
        _ => write_json_err(&mut stream, "404 Not Found", "unknown API endpoint"),
    }
}

/// Start the `tersafe-re` Desktop GUI Workbench server on `host:port` (defaults to `127.0.0.1` + auto/17890).
pub fn run_gui_server(host: Option<&str>, port: Option<u16>, no_open: bool) -> Result<(), String> {
    ensure_windows_utf8_console();
    let bind_host = host.unwrap_or("127.0.0.1");
    let listener = match port {
        Some(p) => TcpListener::bind((bind_host, p))
            .map_err(|e| format!("failed to bind GUI server on {}:{}: {}", bind_host, p, e))?,
        None => TcpListener::bind((bind_host, 17890))
            .or_else(|_| TcpListener::bind((bind_host, 0)))
            .map_err(|e| format!("failed to bind GUI server on {}: {}", bind_host, e))?,
    };
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query GUI socket address: {}", e))?;
    let url = format!("http://{}/", local_addr);

    let csrf_token = generate_csrf_token();
    let html_page = WORKBENCH_HTML_TEMPLATE
        .replace("__VERSION__", env!("CARGO_PKG_VERSION"))
        .replace("__CSRF_TOKEN__", &csrf_token);

    let state = Arc::new(GuiServerState {
        csrf_token,
        html_page,
        jobs: Mutex::new(BTreeMap::new()),
    });

    println!(
        "=== tersafe-re v{} Desktop GUI Workbench ===",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Listening URL:  {}", url);
    println!("  Security Mode:  Loopback + per-session CSRF token active");
    println!("  Press Ctrl+C to stop the GUI workbench.");

    if !no_open {
        launch_desktop_app_window(&url);
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_client(stream, st));
            }
            Err(e) => {
                eprintln!("GUI socket accept warning: {}", e);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_json_str_escapes_cjk_and_surrogate_pairs() {
        let body = r#"{"so_path": "D:\\germini\\卡拉彼丘\\libtersafe.so", "escaped_cjk": "\u5361\u62c9\u5f7c\u4e18", "emoji": "\ud83d\ude80", "out_dir": "D:\\out\\test \"q\"", "num": 123}"#;
        assert_eq!(
            extract_json_str(body, "so_path").as_deref(),
            Some(r"D:\germini\卡拉彼丘\libtersafe.so")
        );
        assert_eq!(
            extract_json_str(body, "escaped_cjk").as_deref(),
            Some("卡拉彼丘")
        );
        assert_eq!(extract_json_str(body, "emoji").as_deref(), Some("🚀"));
        assert_eq!(
            extract_json_str(body, "out_dir").as_deref(),
            Some(r#"D:\out\test "q""#)
        );
        assert!(extract_json_str(body, "num").is_none());
        assert!(extract_json_str(body, "missing").is_none());
    }

    #[test]
    fn test_truncate_utf8_safe_never_splits_multibyte_cjk() {
        let s = "D:\\germini\\卡拉彼丘\\libtersafe.so";
        let bytes = s.as_bytes();
        // '卡' starts at index 11 (3 bytes: 11, 12, 13). Cutting at 12 or 13 must roll back to 11!
        let cut12 = truncate_utf8_safe(bytes, 12);
        assert_eq!(std::str::from_utf8(cut12).unwrap(), "D:\\germini\\");
        let cut14 = truncate_utf8_safe(bytes, 14);
        assert_eq!(std::str::from_utf8(cut14).unwrap(), "D:\\germini\\卡");
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn test_win32_wide_dialog_struct_abi_sizes() {
        assert_eq!(std::mem::size_of::<OpenFileNameW>(), 152);
        assert_eq!(std::mem::size_of::<BrowseInfoW>(), 64);
    }
}
