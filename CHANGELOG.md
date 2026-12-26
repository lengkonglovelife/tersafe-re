# Changelog

## v1.6.0

### Added & Improved
- **Pure-Static Tencent ACE `ObjVM` (`0x20220623`) Unpacker, `__ff_<id>` Host Table Mapper & Native ARM64 `ET_DYN` ELF Recompiler (`src/objvm.rs`, `objvm-unpack`, `src/pipeline.rs`)**:
  - Statically locates the 256-byte bijective permutation S-Box in `libtersafe.so`, decrypts all embedded PKZIP archives (`a64.dat` -> `vm_main.img`, `vm_r4.img`, `vm_x_task.img`, plus local encrypted `cloud_feature.xml` rule bundles) without running any emulator.
  - Scans `.data.rel.ro` to recover all host `__ff_<id> -> libtersafe.so VA` bridge tables (`323` bindings across `vm_main`, `vm_r4`, and `vm_x_task`) and emits IDAPython host annotator scripts.
  - Re-encodes 100% of split-stream `ObjVM` virtualized instructions (`77,671` instructions across 78 handlers, `0` unknown opcodes) back into standard AArch64 machine code with reconstructed internal `BL`/`B` targets, synthesized `.dynsym`/`.plt` external import stubs, and appended `0x20221027` native shellcode sections (`1,480` virtualized functions cleanly decompilable via IDA Pro 9.5 Hex-Rays `F5`).
- **Pure-Static TP Parasitic ELF Unpacker (`__tpsinfo` / `#U#I#N#F#P#A#F#` / `BBMG311*`) & UE4 `.pak` v11 Static OBB Auditor (`src/tp_unpack.rs`, `tp-unpack`, `src/pipeline.rs`)**:
  - Built-in zero-crate FIPS-197 `AES-128` & `AES-256` implementation (`PureAes`).
  - Extracts the self-contained `0x20240829` Base64-XOR key block from `stub_po + 0x37b8` to derive both the 32-bit key seed (`AES-128-CBC` key `snprintf("%08x%08x", seed, seed)`, `IV = 07a9f185f4786e155fb0f746b3a69c82` for the leading `16 KB` of multi-MB `.rodata`) and the single-byte XOR key (`(seed >> 16) & 0xFF`).
  - Supports `<16 MB` RAM streaming file-to-file unpacking of `500+ MB` binaries (`libUE4.so`, `libc++_shared.so`, `libHttpDnsPlugin.so`): repairs `e_ident`, decrypts `.rodata`, cyclically right-shifts `BBMG311DIS12IMP` displaced `.rela.plt` + `.got.plt` `SHN_UNDEF` imports, restores `BBMG311ENC12IAI` original `DT_INIT_ARRAY`/`DT_INIT_ARRAYSZ`, neutralizes parasitic `DT_INIT`, and checks `OAE920BBZR0K91FU` inline patches.
  - Performs `O(1)`-RAM `Seek`-based PKZIP Central Directory + `FPakInfo` v11 footer auditing across multi-GB `main.obb.png` containers and supports offline `--aes-key <64hex>` `AES-256-ECB` Pak Index decryption.
- **Cross-Block Iterative Worklist SCCP Constant Propagation & Dual-Arm Trampoline `BR` Closure (`src/binobf.rs`)**:
  - Upgrades intra-function constant propagation to a 40-round iterative basic-block meet-over-paths solver across dynamically split `BR` target edges (`regs`, `adrp_pages`, `data_bases`, and `stack_consts`).
  - Adds `DualArmTramp` (`patch_dual_arm_tramp`) to duplicate 1..6 relocatable `NZCV`-clobbering side instructions into two conditional arms inside the EOF executable trampoline segment, plus automatic EOF `Elf64_Phdr` table relocation when spare `PT_NOTE`/`PT_GNU_STACK` slots are exhausted (boosting `libthemis.so` resolved `BR`s to **`1,900/2,027` (`93.73%`) / `1,891` patched** and `libtersafe.so` patched indirect branches to **`7,582`**).
- **Pure-Static QuickJS (`QJBC v1` / `BC_VERSION = 12`) Bytecode Disassembler & Structured JS Pseudo-Decompiler (`src/qjbc.rs`, `qjbc-decompile`)**:
  - Parses Tencent `12`-byte `"QJBC"` wrappers, `211` non-BigNum built-in QuickJS atoms, user atom tables, and recursive `JSFunctionBytecode` closure trees with exact `244`-entry runtime short-opcode alignment (`0` invalid instructions across `5,526` functions / `192,328` instructions in `assets/msdkpix/MSDKPIX*`).
  - Lifts stack bytecode into structured JavaScript pseudo-code, automatically propagates Webpack TypeScript source module path bindings (`527` `.ts`/`.js` module paths recovered), and generates cross-module URL/crypto/JSBridge security audit reports.

## v1.5.0

### Added & Improved
- **Zero-relocation EOF `PT_LOAD` Trampoline Segment Patching & `nzcv_epoch` Flag-Liveness Solver (`src/binobf.rs`)**:
  - Converts spare `PT_NOTE` / `PT_GNU_STACK` program headers into a page-aligned executable `PT_LOAD (PF_R | PF_X)` trampoline segment at EOF without shifting any existing virtual addresses.
  - Snapshots 2-way branch conditions in place at `CSEL/CSINC/CSINV/CSNEG` sites (`MOV Wd, #1; B.cond +8; MOV Wd, #0`) and redirects distant or `NZCV`-clobbered `BR` sites to EOF `CBNZ + B` stubs, boosting physically patched indirect branches on `ThemisLite` (`libthemis.so`) from `176` to **`1,750`** (`gate = PASS`).
- **Expanded Conditional-Select (`CSINC/CSINV/CSNEG`), `{0, 1}` Boolean-Pair Jump-Table Solver & Partial-Section `DT_RELA` Merge (`src/binobf.rs`, `src/elf.rs`)**:
  - Widened AArch64 conditional-select mask to `0x7FE0_0800` (`op2 = 0/1`), prevented non-GPR-writing instructions (`B imm26`, `STP`, SIMD/FP `V0..V31` loads/stores, `SYS/HINT`) from clobbering callee-saved jump-table base registers, added `UBFM/SBFM` folding, and added `{0, 1}` boolean table-index + single-`CSEL` unique in-function target-pair resolution.
  - Always merges `PT_DYNAMIC` `DT_RELA` `R_AARCH64_RELATIVE` entries even when partial section headers (e.g. `.rela.plt` without `.rela.dyn`) remain present.
- **Tencent ACE `ObjVM` (`0x20220623` + `0x20220426`) Runtime Container Harvester, Symbol Decryptor & Native Shellcode Extractor (`src/emu.rs`, `src/pipeline.rs`)**:
  - Hooks `free`, `memset`, and `munmap` in Unicorn to intercept transient `ob_x.zip` `ObjVM` split-stream bytecode containers before destruction.
  - Decrypts Base36-XOR (`"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"`) external `__ff_<id>` / libc / C++ ABI symbol tables, reconstructs internal virtualized function boundaries from internal call relocations, extracts embedded `0x20221027` native AArch64 crypto/anti-hook shellcode sections, and emits `<stem>_objvm_functions.md` plus IDA 9.x segment & function loader scripts.

## v1.4.0

### Added & Improved
- **Unicorn `.init_array` `.datadiv_decode` string & `.bss` pointer-slot harvester (`src/emu.rs`, `src/detect.rs`, `src/pipeline.rs`, `src/main.rs`)**:
  - Diffs writable `.data`/`.bss` memory before and after Unicorn `.init_array`/`DT_INIT` execution to recover unrolled MBA-XOR strings (such as Tencent TuringShield `TuringFD` `(~b & K) | (b & ~K)` `.datadiv_decode` constructors) and 8-byte global `const char*` pointer slots.
  - Feeds both direct `ADRP+ADD` and pointer-indirect `ADRP+LDR` string references into `scan_detection_functions`, exports `<stem>_init_decrypted_strings.md`, and emits `ida_bytes.patch_bytes` + `ida_bytes.create_strlit` `.data` restoration commands in `<stem>_ida_apply_all.py`.
- **`ThemisLite` Dual-`CSEL` jump-table solver, extended-register folding & bypass-instruction hoisting (`src/binobf.rs`)**:
  - Correlates paired same-condition `CSEL` registers (`table[csel_idx] ± csel_delta`) used by `ThemisLite` (`libthemis.so`) 2-way obfuscated dispatchers instead of cartesian-multiplying false targets.
  - Added AArch64 `ADD/SUB (extended register: UXTW/SXTW)` constant folding, inter-function `.text` single-target `BR -> B` patching, and safe 2-slot bypass hoisting (`[Arith Xrn; SideInsn; BR Xrn] -> [SideInsn; B.<cond> t1; B t2]` when `SideInsn` does not touch `NZCV` or `Xrn`).

## v1.3.0

### Added & Improved
- **TapTap / XD `Themis` string decryptor & embedded DEX extractor (`src/themis.rs`, `themis-strings`)**:
  - Automatically decrypts `Themis` reversed-XOR-sub1 string pools (`((b ^ (i & 0xF) ^ 0x15) - 1)` + `reverse`), Themis Shell Packer inline `((b + 50 * i) & 0xFF) ^ len` strings, and extracts embedded DEX payloads from ELF data segments while feeding decrypted references into `detect-scan` and `auto-recover`.
- **Themis `.data + (&anchor + mask64)` indirect-branch solver & 2nd-order MBA `BLR -> BL` call folder (`src/binobf.rs`, `src/arm64.rs`)**:
  - Added shadow memory/stack (`STR/LDR uimm` & `STUR/LDUR simm9`) 64-bit constant propagation for PIE relocation-free `.data` masked jump targets, shifted-register arithmetic (`LSL/LSR/ASR`), and `MADD/MSUB` folding; patches single `BR -> B`, `CSEL + BR -> B.<cond>; B`, and constant MBA `BLR -> BL` in place.
  - Updated `emit_ida_switch_info_py` for IDA 9.5 compatibility (`getattr(ida_nalt, 'SWI_DEFAULT', 1)`).
- **Section-stripped ELF fallback & `DT_INIT` emulation (`src/elf.rs`, `src/qimei.rs`, `src/emu.rs`)**:
  - Automatically synthesizes executable/data ranges from `PT_LOAD` and recovers `DT_INIT`, `DT_INIT_ARRAY`, `DT_SYMTAB`/`DT_STRTAB`, `DT_RELA`/`DT_JMPREL`, and `.eh_frame` FDEs (`PT_GNU_EH_FRAME`) when section headers are stripped.
  - Added dynamic `PT_LOAD` `/proc/self/maps` VFS generation, zero-dependency `sscanf`, `lseek (62)`, and self-unpacking segment modification capture in `src/emu.rs`.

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
