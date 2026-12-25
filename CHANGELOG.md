# Changelog

## v1.1.0

### Added
- **`src/detect.rs`** — pure-Rust security/anti-cheat detection function scanner & IDA 9.x annotator:
  - Auto-integrates ACE 100-decryptor string pools (`strings.rs`), `libtprt` 100-handler rolling-XOR pools (`tprt_strings.rs`), QIMEI `+0x53` pools (`qimei.rs`, with automatic decryptor detection and callsite `w0`/`w1` backtracking), static `.data` single-byte XOR loop recovery, and `.rodata`/`.data` `ADRP+ADD` plaintext string references.
  - Scans direct `SVC #0` syscalls, sensitive PLT imports (`ptrace`, `inotify_*`, `dl_iterate_phdr`, `mincore`, `prctl`, `popen`, `stat`/`lstat`/`statfs`, etc.), and direct `BL` caller/callee relationships.
  - Classifies functions across 8 security categories with false-positive guards (e.g., `"Friday"` does not trigger `"frida"`).
  - Exports structured Markdown reports, JSON dumps (with callers, callee counts, exports, SVCs, PLTs, and matched strings), and ready-to-run IDA 9.x IDAPython rename/comment scripts.
- **New CLI subcommand**: `tersafe-re detect-scan <elf> [--out-md <md>] [--out-ida <py>] [--out-json <json>] [--tprt-disp <va>] [--tprt-pool <va>] [--tprt-table <va>] [--qimei-pool <va>]`.
- **Expanded ARM64 syscall table** in `src/qimei.rs` (`getcwd`, `fcntl`, `inotify_*`, `ioctl`, `statfs`, `getdents64`, `ptrace`, `tkill`, `tgkill`, `execve`, `seccomp`, `getrandom`, `memfd_create`, `faccessat2`, etc.).
- **New unit tests** covering `"Friday"` false-positive filtering, 8-category classification, JSON escaping, and suggested naming rules (7/7 passing).

## v1.0.0

- Initial pure-Rust zero-crate release with 15 modules and 19 CLI subcommands covering ELF64 parsing, ACE/`libtprt`/QIMEI string decryption, VM/CFF analysis & deobfuscation patching, `mUTiVmP` / `tprt` IR lifting, BINOBF/JPT recovery, cross-platform Unicorn Engine 2.x FFI emulation, and 4-stage gated `auto-recover` pipeline.
