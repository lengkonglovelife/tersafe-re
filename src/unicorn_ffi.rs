//! Zero-dependency dynamic FFI loader for Unicorn Engine 2.x (ARM64).
//! Loads `unicorn.dll` (Windows) / `libunicorn.so.2` (Linux) / `libunicorn.dylib` (macOS) at runtime.

#![allow(dead_code)]

use std::env;
use std::ffi::{c_void, CString};
use std::path::{Path, PathBuf};
use std::ptr;

pub const UC_ARCH_ARM64: i32 = 2;
pub const UC_MODE_ARM: i32 = 0;
pub const UC_PROT_ALL: u32 = 7;

pub const UC_HOOK_INTR: i32 = 1;
pub const UC_HOOK_CODE: i32 = 4;
pub const UC_HOOK_MEM_UNMAPPED: i32 = 112;
pub const UC_HOOK_MEM_WRITE: i32 = 2048;

pub const UC_ARM64_REG_X0: i32 = 199;
pub const UC_ARM64_REG_X1: i32 = 200;
pub const UC_ARM64_REG_X2: i32 = 201;
pub const UC_ARM64_REG_X3: i32 = 202;
pub const UC_ARM64_REG_X4: i32 = 203;
pub const UC_ARM64_REG_X5: i32 = 204;
pub const UC_ARM64_REG_X6: i32 = 205;
pub const UC_ARM64_REG_X7: i32 = 206;
pub const UC_ARM64_REG_X8: i32 = 207;
pub const UC_ARM64_REG_X29: i32 = 1;
pub const UC_ARM64_REG_X30: i32 = 2;
pub const UC_ARM64_REG_NZCV: i32 = 3;
pub const UC_ARM64_REG_SP: i32 = 4;
pub const UC_ARM64_REG_LR: i32 = 2;
pub const UC_ARM64_REG_PC: i32 = 260;
pub const UC_ARM64_REG_CPACR_EL1: i32 = 261;
pub const UC_ARM64_REG_TPIDR_EL0: i32 = 262;

pub type UcHandle = *mut c_void;
pub type UcHook = usize;

pub type UcCodeCb = extern "C" fn(uc: UcHandle, address: u64, size: u32, user_data: *mut c_void);
pub type UcIntrCb = extern "C" fn(uc: UcHandle, intno: u32, user_data: *mut c_void);
pub type UcMemUnmappedCb = extern "C" fn(
    uc: UcHandle,
    access: i32,
    address: u64,
    size: i32,
    value: i64,
    user_data: *mut c_void,
) -> bool;
pub type UcMemWriteCb = extern "C" fn(
    uc: UcHandle,
    access: i32,
    address: u64,
    size: i32,
    value: i64,
    user_data: *mut c_void,
);

type FnUcVersion = unsafe extern "C" fn(*mut u32, *mut u32) -> u32;
type FnUcOpen = unsafe extern "C" fn(i32, i32, *mut UcHandle) -> i32;
type FnUcClose = unsafe extern "C" fn(UcHandle) -> i32;
type FnUcMemMap = unsafe extern "C" fn(UcHandle, u64, usize, u32) -> i32;
type FnUcMemWrite = unsafe extern "C" fn(UcHandle, u64, *const u8, usize) -> i32;
type FnUcMemRead = unsafe extern "C" fn(UcHandle, u64, *mut u8, usize) -> i32;
type FnUcRegRead = unsafe extern "C" fn(UcHandle, i32, *mut c_void) -> i32;
type FnUcRegWrite = unsafe extern "C" fn(UcHandle, i32, *const c_void) -> i32;
type FnUcHookAddRange =
    unsafe extern "C" fn(UcHandle, *mut UcHook, i32, *const c_void, *mut c_void, u64, u64) -> i32;
type FnUcEmuStart = unsafe extern "C" fn(UcHandle, u64, u64, u64, usize) -> i32;
type FnUcEmuStop = unsafe extern "C" fn(UcHandle) -> i32;
type FnUcStrerror = unsafe extern "C" fn(i32) -> *const i8;

#[cfg(windows)]
mod dynlib {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    pub struct Lib {
        handle: *mut c_void,
    }

    unsafe impl Send for Lib {}
    unsafe impl Sync for Lib {}

    impl Lib {
        pub fn open(path: &Path) -> Option<Self> {
            let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
            wide.push(0);
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }

        pub fn open_name(name: &str) -> Option<Self> {
            let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
            wide.push(0);
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }

        pub fn sym(&self, name: &str) -> Option<*mut c_void> {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            let p = unsafe { GetProcAddress(self.handle, bytes.as_ptr()) };
            if p.is_null() {
                None
            } else {
                Some(p)
            }
        }
    }

    impl Drop for Lib {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    FreeLibrary(self.handle);
                }
            }
        }
    }
}

#[cfg(unix)]
mod dynlib {
    use std::ffi::{c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const RTLD_NOW: i32 = 2;

    extern "C" {
        fn dlopen(filename: *const i8, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const i8) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }

    pub struct Lib {
        handle: *mut c_void,
    }

    unsafe impl Send for Lib {}
    unsafe impl Sync for Lib {}

    impl Lib {
        pub fn open(path: &Path) -> Option<Self> {
            let c = CString::new(path.as_os_str().as_bytes()).ok()?;
            let h = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }

        pub fn open_name(name: &str) -> Option<Self> {
            let c = CString::new(name).ok()?;
            let h = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }

        pub fn sym(&self, name: &str) -> Option<*mut c_void> {
            let c = CString::new(name).ok()?;
            let p = unsafe { dlsym(self.handle, c.as_ptr()) };
            if p.is_null() {
                None
            } else {
                Some(p)
            }
        }
    }

    impl Drop for Lib {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    dlclose(self.handle);
                }
            }
        }
    }
}

pub struct UnicornApi {
    _lib: dynlib::Lib,
    pub loaded_from: String,
    uc_version: FnUcVersion,
    uc_open: FnUcOpen,
    uc_close: FnUcClose,
    uc_mem_map: FnUcMemMap,
    uc_mem_write: FnUcMemWrite,
    uc_mem_read: FnUcMemRead,
    uc_reg_read: FnUcRegRead,
    uc_reg_write: FnUcRegWrite,
    uc_hook_add: FnUcHookAddRange,
    uc_emu_start: FnUcEmuStart,
    uc_emu_stop: FnUcEmuStop,
    uc_strerror: FnUcStrerror,
}

fn load_sym<T: Copy>(lib: &dynlib::Lib, name: &str) -> Result<T, String> {
    let p = lib
        .sym(name)
        .ok_or_else(|| format!("missing symbol '{}' in Unicorn shared library", name))?;
    Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
}

fn discover_auto_candidates() -> Vec<PathBuf> {
    let mut cands = Vec::new();
    if let Ok(env_p) = env::var("UNICORN_LIB") {
        if !env_p.trim().is_empty() {
            cands.push(PathBuf::from(env_p));
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            #[cfg(windows)]
            cands.push(dir.join("unicorn.dll"));
            #[cfg(target_os = "linux")]
            {
                cands.push(dir.join("libunicorn.so.2"));
                cands.push(dir.join("libunicorn.so"));
            }
            #[cfg(target_os = "macos")]
            {
                cands.push(dir.join("libunicorn.2.dylib"));
                cands.push(dir.join("libunicorn.dylib"));
            }
        }
    }

    #[cfg(windows)]
    {
        for root_env in ["APPDATA", "LOCALAPPDATA"] {
            if let Ok(base) = env::var(root_env) {
                let p = PathBuf::from(base);
                let py_roots = [p.join("Python"), p.join("Programs").join("Python")];
                for pr in &py_roots {
                    if let Ok(rd) = std::fs::read_dir(pr) {
                        for entry in rd.flatten() {
                            let epath = entry.path();
                            let d1 = epath
                                .join("site-packages")
                                .join("unicorn")
                                .join("lib")
                                .join("unicorn.dll");
                            let d2 = epath
                                .join("Lib")
                                .join("site-packages")
                                .join("unicorn")
                                .join("lib")
                                .join("unicorn.dll");
                            if d1.is_file() {
                                cands.push(d1);
                            }
                            if d2.is_file() {
                                cands.push(d2);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        for dir in [
            "/usr/local/lib",
            "/usr/lib",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/opt/homebrew/lib",
        ] {
            let p = Path::new(dir);
            for name in [
                "libunicorn.so.2",
                "libunicorn.so",
                "libunicorn.2.dylib",
                "libunicorn.dylib",
            ] {
                let cand = p.join(name);
                if cand.is_file() {
                    cands.push(cand);
                }
            }
        }
    }

    cands
}

impl UnicornApi {
    /// Load Unicorn Engine 2.x shared library.
    /// When `override_path` (`--unicorn-lib`) is explicitly provided, strictly attempts ONLY that
    /// path and returns an immediate error if it cannot be opened (never silently falling back).
    pub fn load(override_path: Option<&str>) -> Result<Self, String> {
        let (lib, loaded_from) = if let Some(explicit) = override_path {
            let trimmed = explicit.trim();
            if trimmed.is_empty() {
                return Err("--unicorn-lib path must not be empty".to_string());
            }
            let p = Path::new(trimmed);
            if !p.is_file() {
                return Err(format!(
                    "explicit --unicorn-lib '{}' does not exist or is not a regular file",
                    trimmed
                ));
            }
            let lib = dynlib::Lib::open(p).ok_or_else(|| {
                format!(
                    "failed to open explicit --unicorn-lib '{}' as a native shared library",
                    trimmed
                )
            })?;
            (lib, p.to_string_lossy().into_owned())
        } else {
            let mut chosen: Option<(dynlib::Lib, String)> = None;
            for path in discover_auto_candidates() {
                if path.is_file() {
                    if let Some(lib) = dynlib::Lib::open(&path) {
                        chosen = Some((lib, path.to_string_lossy().into_owned()));
                        break;
                    }
                }
            }

            if chosen.is_none() {
                let names: &[&str] = if cfg!(windows) {
                    &["unicorn.dll"]
                } else if cfg!(target_os = "macos") {
                    &["libunicorn.2.dylib", "libunicorn.dylib"]
                } else {
                    &["libunicorn.so.2", "libunicorn.so"]
                };
                for nm in names {
                    if let Some(lib) = dynlib::Lib::open_name(nm) {
                        chosen = Some((lib, (*nm).to_string()));
                        break;
                    }
                }
            }

            chosen.ok_or_else(|| {
                "could not locate Unicorn Engine 2.x shared library (unicorn.dll / libunicorn.so.2). Pass --unicorn-lib <path> or set UNICORN_LIB.".to_string()
            })?
        };

        Ok(Self {
            uc_version: load_sym(&lib, "uc_version")?,
            uc_open: load_sym(&lib, "uc_open")?,
            uc_close: load_sym(&lib, "uc_close")?,
            uc_mem_map: load_sym(&lib, "uc_mem_map")?,
            uc_mem_write: load_sym(&lib, "uc_mem_write")?,
            uc_mem_read: load_sym(&lib, "uc_mem_read")?,
            uc_reg_read: load_sym(&lib, "uc_reg_read")?,
            uc_reg_write: load_sym(&lib, "uc_reg_write")?,
            uc_hook_add: load_sym(&lib, "uc_hook_add")?,
            uc_emu_start: load_sym(&lib, "uc_emu_start")?,
            uc_emu_stop: load_sym(&lib, "uc_emu_stop")?,
            uc_strerror: load_sym(&lib, "uc_strerror")?,
            loaded_from,
            _lib: lib,
        })
    }

    pub fn version(&self) -> (u32, u32, u32) {
        let mut major = 0u32;
        let mut minor = 0u32;
        let packed = unsafe { (self.uc_version)(&mut major, &mut minor) };
        (major, minor, packed)
    }

    pub fn strerror(&self, err: i32) -> String {
        let p = unsafe { (self.uc_strerror)(err) };
        if p.is_null() {
            return format!("uc_err({})", err);
        }
        unsafe { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }

    pub fn open_arm64(&self) -> Result<UcHandle, String> {
        let mut uc: UcHandle = ptr::null_mut();
        let err = unsafe { (self.uc_open)(UC_ARCH_ARM64, UC_MODE_ARM, &mut uc) };
        if err != 0 {
            Err(self.strerror(err))
        } else {
            Ok(uc)
        }
    }

    pub fn close(&self, uc: UcHandle) {
        if !uc.is_null() {
            unsafe {
                (self.uc_close)(uc);
            }
        }
    }

    pub fn mem_map(&self, uc: UcHandle, addr: u64, size: usize, perms: u32) -> Result<(), String> {
        let err = unsafe { (self.uc_mem_map)(uc, addr, size, perms) };
        if err != 0 {
            Err(format!(
                "mem_map(0x{:x}, 0x{:x}): {}",
                addr,
                size,
                self.strerror(err)
            ))
        } else {
            Ok(())
        }
    }

    pub fn mem_write(&self, uc: UcHandle, addr: u64, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        let err = unsafe { (self.uc_mem_write)(uc, addr, bytes.as_ptr(), bytes.len()) };
        if err != 0 {
            Err(format!(
                "mem_write(0x{:x}, {}): {}",
                addr,
                bytes.len(),
                self.strerror(err)
            ))
        } else {
            Ok(())
        }
    }

    pub fn mem_read(&self, uc: UcHandle, addr: u64, out: &mut [u8]) -> Result<(), String> {
        if out.is_empty() {
            return Ok(());
        }
        let err = unsafe { (self.uc_mem_read)(uc, addr, out.as_mut_ptr(), out.len()) };
        if err != 0 {
            Err(format!(
                "mem_read(0x{:x}, {}): {}",
                addr,
                out.len(),
                self.strerror(err)
            ))
        } else {
            Ok(())
        }
    }

    pub fn reg_read_u64(&self, uc: UcHandle, reg: i32) -> u64 {
        let mut val = 0u64;
        unsafe {
            (self.uc_reg_read)(uc, reg, (&mut val as *mut u64).cast());
        }
        val
    }

    pub fn reg_write_u64(&self, uc: UcHandle, reg: i32, val: u64) {
        unsafe {
            (self.uc_reg_write)(uc, reg, (&val as *const u64).cast());
        }
    }

    pub fn hook_add_code(
        &self,
        uc: UcHandle,
        cb: UcCodeCb,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, String> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.uc_hook_add)(
                uc,
                &mut hh,
                UC_HOOK_CODE,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        if err != 0 {
            Err(format!("hook_add_code: {}", self.strerror(err)))
        } else {
            Ok(hh)
        }
    }

    pub fn hook_add_intr(
        &self,
        uc: UcHandle,
        cb: UcIntrCb,
        user_data: *mut c_void,
    ) -> Result<UcHook, String> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.uc_hook_add)(
                uc,
                &mut hh,
                UC_HOOK_INTR,
                cb as *const c_void,
                user_data,
                1,
                0,
            )
        };
        if err != 0 {
            Err(format!("hook_add_intr: {}", self.strerror(err)))
        } else {
            Ok(hh)
        }
    }

    pub fn hook_add_mem_unmapped(
        &self,
        uc: UcHandle,
        cb: UcMemUnmappedCb,
        user_data: *mut c_void,
    ) -> Result<UcHook, String> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.uc_hook_add)(
                uc,
                &mut hh,
                UC_HOOK_MEM_UNMAPPED,
                cb as *const c_void,
                user_data,
                1,
                0,
            )
        };
        if err != 0 {
            Err(format!("hook_add_mem_unmapped: {}", self.strerror(err)))
        } else {
            Ok(hh)
        }
    }

    pub fn hook_add_mem_write(
        &self,
        uc: UcHandle,
        cb: UcMemWriteCb,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, String> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.uc_hook_add)(
                uc,
                &mut hh,
                UC_HOOK_MEM_WRITE,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        if err != 0 {
            Err(format!("hook_add_mem_write: {}", self.strerror(err)))
        } else {
            Ok(hh)
        }
    }

    pub fn emu_start(
        &self,
        uc: UcHandle,
        begin: u64,
        until: u64,
        count: usize,
    ) -> Result<(), String> {
        let err = unsafe { (self.uc_emu_start)(uc, begin, until, 0, count) };
        if err != 0 {
            Err(self.strerror(err))
        } else {
            Ok(())
        }
    }

    pub fn emu_stop(&self, uc: UcHandle) {
        unsafe {
            (self.uc_emu_stop)(uc);
        }
    }
}

/// Keep unused CString import warning-free on Windows builds.
#[allow(dead_code)]
fn _keep_cstring() -> Option<CString> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_explicit_invalid_unicorn_lib_never_falls_back_to_system() {
        let err1 = UnicornApi::load(Some(""))
            .err()
            .expect("empty override must fail");
        assert!(err1.contains("must not be empty"), "got: {}", err1);

        let err2 = UnicornApi::load(Some("/definitely/nonexistent/unicorn_v170.dll"))
            .err()
            .expect("missing explicit path must fail without fallback");
        assert!(err2.contains("explicit --unicorn-lib"), "got: {}", err2);
    }
}
