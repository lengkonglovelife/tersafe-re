# Changelog

## v1.2.0

### Added
- **Zero-crate DEFLATE/Zlib, RC4 & CRC32 (`src/inflate.rs`)**:
  - Pure-Rust `std`-only RFC 1950/1951 inflate decompressor (stored, fixed Huffman, and dynamic Huffman blocks), RC4 stream cipher, and IEEE 802.3 CRC32.
- **Full `mUTiVmP` `.dat` unpacker & bytecode-to-pseudo-C decompiler (`src/mutivmp_lift.rs`, `secsdk-unpack`, `vm-lift --secsdk-dat`)**:
  - Decrypts container headers (`"93dahdkha123asdh"`) to extract dynamic 16-byte RC4 keys (`d:<KEY>`), unpacks embedded `classes_vmp.dex` (`RC4(first 4096 B) + zlib`), parses DEX constant pools (`string_ids`/`type_ids`/`proto_ids`/`field_ids`/`method_ids`), and lifts 100% of `SeparatorData` virtualized methods into structured pseudo-C with resolved class/method/field names and branch labels.
- **Offline `assets/__tp*` & `tpginf.dat` decoder (`src/tp_assets.rs`, `tp-assets`)**:
  - Decodes `tpginf.dat` (`0x20150428` GameID), `__tpsinfo.t.p.sin` (`0x20150330` + Base36 `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` XOR protected SO list), `__tpinfo.tsd` (SHA-256 baseline table), `__tpinfo.tsc` (12-byte chunk CRC table), `__tpinfo.tsa` (RC4 integrity table), `__tpcfinfo.tsa`, and `__tpinfo.tp`.
- **Runtime `mmap`/JIT snapshot dumper & background thread C++ vtable introspection (`src/emu.rs`)**:
  - Added `--dump-jit <dir>` and `--run-threads` to `emu` (and wired automatic JIT dumping into `auto-recover`), resolving `Thread::RunTrampoline` `vtable[2]` real entry VAs and `arg+24` thread names, dumping `.bin` snapshots, and emitting IDA 9.x segment loader scripts (`<stem>_ida_load_mmap.py`).
- **Multi-way compiler `switch` jump-table solver, basic-block/stack/`CSEL` string propagation & nested-CFF fallback gate (`src/binobf.rs`, `src/tprt_strings.rs`, `src/deflat_patch.rs`, `src/pipeline.rs`)**:
  - Solves AArch64 relative & pointer `switch` jump tables (`LDRB/LDRSB/LDRH/LDRSH/LDRSW/LDR` + `ADD LSL #sh`) and emits `ida_nalt.switch_info_t` descriptors for Hex-Rays `F5`.
  - Propagates `libtprt` string IDs across `CSEL`, callee-saved registers, stack frame slots (`STUR/STR -> LDUR/LDR`), and `.rodata` `u32[]` arrays while stopping strictly at basic-block leaders (eliminating cross-block false positives).
  - Protects nested CFF sub-dispatchers that re-read state registers and adds automatic unconditional-only CFF patch fallback in `auto-recover`.

## v1.1.1

### Fixed & Improved
- **Cross-version zero-arg `libtprt` auto-locator (`src/tprt_strings.rs`, `src/vm_lift.rs`, `src/main.rs`)**:
  - Added `auto_locate_tprt_pool(elf)` matching the `MOV W8, #0x851F; MOVK W8, #0x51EB, LSL #16; SMULL X8, W0, W8` (`% 100` magic multiplier) dispatcher signature, handler pointer table (`ADR` / `ADRP+ADD`), and getter `BL` targets across both BINOBF-protected and unobfuscated `libtprt.so` builds without manual `--disp`/`--pool`/`--table` offsets.
  - Added automatic `.dynsym` lookup for `g_tprt_pfn_array` in `vm-lift` and removed hardcoded version-specific fallback addresses.
- **Static `.data` register-indexed XOR loop recovery (`src/detect.rs`)**:
  - Fixed AArch64 `LDRB`/`STRB Wt, [Xn, Xm]` bitmask (`0xFFE0_FC00 == 0x3860_6800` / `0x3820_6800`) and added `EOR (shifted register)` key-register tracking so `.data` byte-XOR loops (e.g., `libtdmbeaconid.so` `tencent*` initializers) are 100% decrypted statically without requiring dynamic emulation.
- **Integrated detection scanning in `auto-recover` (`src/pipeline.rs`)**:
  - `auto-recover` now automatically invokes `scan_detection_functions` per target ELF, emits `<stem>_detection_report.md`, appends `# 3. Auto-detected security / anti-cheat functions` annotations into `<stem>_ida_apply_all.py`, and records `detection_funcs` counts in `pipeline_summary.json` and `pipeline_summary.md`.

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
