# Changelog

## v1.9.0

### Added & Improved
- **`*D*S*V*M*Q*B*D*` (`libtprt`-Delegated) Multi-Section TP Parasitic Unpacker, `PERM32` 512KB Block Unshuffler & Dual-`DIS12IMP` Constructor Recovery (`src/tp_unpack.rs`, `src/pipeline.rs`)**:
  - Added pure-static seed derivation `SEED = LE32(__tpinfo.tp[8..12]) ^ CRC32(shell_app_class)` (auto-scoring `"com.ace.gshell.AceApplication"`, Manifest `Application`, and TP loader classes against the first `2048 B` AES block) for delegated `*D*S*V*M*Q*B*D*` builds without inline Base64 seed blocks (e.g., CrossFire Mobile `libil2cpp.so`).
  - Upgraded `#U#I#N#F#P#A#F#` parsing to scan `0x12345678 .. 0x78563412` sentinel-framed section tables (`1..=12` slots) and decrypt **all** protected sections (both `.text` and `.rodata`) using exact page alignment `skip = (((rva + 0x1000) & !0xfff) - rva) + 0x1000`.
  - Added automatic extraction of 8-nibble bijection `PERM32` (e.g., `0x65702341` -> `[6,5,7,0,2,3,4,1]`) from sibling/APK `libtprt.so`'s `"Txy*"` config table and implemented `libtprt.so` `0x1830ac` streaming `512 KB` (`8 x 64 KB`, `16 KB` window) XOR + block unshuffling plus `< 64 KB` tail XOR.
  - Added fallback original `.init_array` recovery from secondary `BBMG311DIS12IMP` + `EEMG311DIS12IMP` tags and fixed split-stub `stub_va` (`±0x20000`) `DT_INIT` neutralization.
- **Pure-Rust Unity IL2CPP `global-metadata.dat` Multi-Variant Static Decryptor & Auditor (`src/il2cpp_meta.rs`, `il2cpp-metadata`, `src/pipeline.rs`, GUI)**:
  - **TP `94 43 72 12` Stride-64K + AES-16K + XOR Variant (v24 — CrossFire Mobile)**: Auto-extracts `meta_seed` (e.g., `0xd96603c0`) from `libtprt.so`'s `mmap` hook (`cmp w8, #0x94 .. #0x12 -> MOVZ/MOVK W2`), restores `0xFAB11BAF` header, and decrypts `[0x08..0x1000)` `XOR`, `[0x1000..0x5000)` `8 x 2048 B` `AES-128-CBC`, 64KB-strided 16KB `XOR` windows (`[0x11000..)`), and tail bytes with 100% monotonic `StringLiteral` verification.
  - **`"FMN!"` v31 4-Layer Variant (Wild Rift / LOLM)**: Auto-discovers custom 16-byte Sigma, `Key2`, and dual 256-byte XOR pools (`T_str` mod `0x11D53` & `T_lit` `0x50000000 | idx`) from unpacked `libil2cpp.so` without hardcoded file offsets, decrypting `[0x08..0x28)` via 20-round DJB-ChaCha20, unshuffling 8 header fields, and restoring all C# literals and symbol strings.
  - **Standard Plaintext v21..v31 & Monolithic Merged `libunity.so` Audit (Call of Duty Mobile)**: Audits C# images, assemblies, types, methods, literals, and symbol pools while correlating standalone `libil2cpp.so` or merged `libunity.so` (`275 MB`) `il2cpp_*` exports.
- **Register-Independent `libtprt` 100-Handler Rolling-XOR Step Extractor (`src/tprt_strings.rs`)**:
  - Added `ADD Wd, Wn, Wm` -> `EOR` -> `ADD/SUB` `mix_reg` dataflow tracking to support Clang register allocations using `w1` (raising CF `libtprt.so` static string recovery from `116/359` to **`359/359` (100%)** while preserving 100% parity across all prior games).
- **7-Game Commercial Sample Roster & Desktop GUI Workbench Enhancements (`src/gui.rs`, `src/gui_html.rs`, `README.md`)**:
  - Added friendly Chinese game grouping across all 7 tested titles (`卡拉彼丘`, `王者荣耀`, `和平精英`, `三角洲行动`, `英雄联盟手游`, `穿越火线:枪战王者`, `使命召唤手游`), expanded preset capacity from `48` to `256`, added security/engine SOs + `global-metadata.dat` discovery, and integrated `il2cpp-metadata` into GUI target probing and one-click batch tasks.

## v1.8.0

### Added & Improved
- **Zero-Crate Local Desktop GUI Workbench (`src/gui.rs`, `src/gui_html.rs`, `tersafe-re gui`, Windows Double-Click Auto-Launch)**:
  - Built a pure-Rust multi-threaded `127.0.0.1` loopback HTTP/1.1 + JSON server protected by per-session 128-bit CSRF tokens (`X-Tersafe-Token`), native Edge/Chrome `--app=` standalone desktop window launching, Windows `GetConsoleProcessList` double-click Explorer detection (preserving strict CLI usage exit semantics in terminal sessions), native Windows File/Folder pickers, Explorer reveal, and automatic local sample preset discovery.
  - Integrated 4 interactive tabs: **ObjVM × `__ff_` × `cloud_feature` Deep Audit**, **`cloud_feature.xml` v2/v3 Pseudo-C Auditor**, **ELF64 Section Entropy / Symbols / `SVC #0` / 4-Engine Decrypted String Inspector**, and **Streaming Background Full-CLI Task Runner**.
- **Pure-Rust `ObjVM` Inner Rolling-XOR (`0x88 / +4`) String Pool & Callsite Recovery (`src/objvm_audit.rs`, `src/detect.rs`)**:
  - Automatically scans rebuilt `ObjVM` ELF `.rodata` for `[seed][len^seed][chk^seed][cipher...]` entries using `(~xor_acc) == chk` validation, auto-calibrates `pool_base` and `base_delta` (`0..=64`, covering both zero-offset `vm_main` pools and `+7`-header `libtprt` `timeout_looper` pools), locates the inner decryptor function, resolves `MOV W0, #offset -> BL decryptor` callsites, and feeds decrypted strings directly into `detect-scan` Strategy 4.
- **Host `vm_ctx` (`ctx[47]` @ `+0x178`) ABI Slot Dataflow & Verified `__ff_<id>` Semantic Prototype Upgrade (`src/objvm_audit.rs`, `src/objvm.rs`)**:
  - Detects host `CMP W1, #7` + `LDR [X0, #0x178]` `vm_ctx` slot helpers, tracks `MOV W1, #slot` constants, correlates host ACE decrypted strings and PLT targets, and layers flavor-aware (`libtersafe.so` vs `libtprt.so`) IDA 9.5 verified C prototypes onto `__ff_<id>` bridges (`__ff_163`/`__ff_164` cross-VM strategy bus, `__ff_63` raw `syscall`, `__ff_65` symbol resolver, `vm_report_data2_ext` `0x24000000` bitmap packer, etc.), emitting turnkey `*_ida9_deep_audit.py` scripts.
- **Rebuilt `ObjVM` Behavioral Scanner, Cloud Strategy Bus & Raw Syscall Kill-Chain Auditor (`src/objvm_audit.rs`, `objvm-audit`, `src/pipeline.rs`)**:
  - Statically identifies 12 built-in `ObjVM` scanners/tasks (`CommDatScaner` `IsEnabled`, `FridaScaner` `0x58000050` `LDR X16,#8` trampoline check, `RoDataScaner` `0xACC9725E`, `GotChecker`, `VirappScaner`, `CertScaner` `APK Sig Block 42`, `AttestScaner` `9067`, `EmulatorScaner`, `r4_attest_task`, `timeout_looper`, `vm_hb`), extracts `__ff_163`/`__ff_164` strategy switch IDs, decodes `__ff_63(215 = munmap, __ff_65("connect"), 4096)` network kill-switches & `134 = rt_sigaction`, recovers hardcoded `package_name -> ACE GameID` tables, and automatically emits deep audit artifacts during `auto-recover`.
- **`cloud_feature.xml` (`cpfc.zip` v2 / `cpfc3.zip` v3) Extractor, `key="B"` Decoy Stripper & Host Pseudo-C Translator (`src/objvm_audit.rs`, `cloud-rules`)**:
  - Extracts and S-Box decrypts embedded `cpfc.zip`/`cpfc3.zip` rule archives (or parses standalone XML files with unquoted numeric attributes), strips `key="B"` anti-analysis decoy elements from `match_part` denominators, computes exact `min_hits_required` under strict `(100 * hit) / valid > percent`, translates `<element type=1..10>` (including `type=9 DevCnt` -> `fstatat("/proc/self/ns/mnt").st_dev > N`) into host pseudo-C expressions, and locates 6 host complementary probes (`ksu_mtp` `prctl+mincore`, `zygisk_anonymous`, `att_dev_flash`, `cp_comm`, `cps_new`, `cps_new3`).

## v1.7.0

### Added, Hardened & Improved (16-Item Architecture Closure)
- **Zero-Crash Binary Parser Hardening, Adler-32 Verification & `ELF32` Graceful Handling (`src/elf.rs`, `src/inflate.rs`, `src/vm_lift.rs`, `src/emu.rs`, `src/qjbc/mod.rs`)**:
  - Replaced unchecked `off + size` / `count * entsize` arithmetic across `src/elf.rs` with `checked_add`/`checked_mul` and safe `usize::try_from` bounds (including explicit DWARF64 `0xFFFF_FFFF` 12-byte CIE/FDE length skips in `.eh_frame`), and capped untrusted header-driven `Vec::with_capacity` allocations across all parsers.
  - Added RFC 1950 trailing big-endian **Adler-32** verification and a `256 MiB` (`DEFAULT_MAX_INFLATE_BYTES`) decompression output cap to `src/inflate.rs`.
  - Added `is_elf32_binary` to cleanly skip 32-bit `armeabi-v7a` `.so` libraries during mixed-ABI directory/APK batch runs and report explicit architecture diagnostics on single-file invocations.
- **Zero Production `.unwrap()` / `.expect()` / `panic!()` Compiler Gate (`src/main.rs` + all modules)**:
  - Eliminated the remaining 9 production `.unwrap()` calls (`inflate.rs`, `qjbc`, `mutivmp_lift.rs`, `devirt.rs`, `cfg.rs`) and enforced `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented))]` at the crate root.
- **Strict `--unicorn-lib` Path Contract & Cross-FFI `catch_unwind` Isolation (`src/unicorn_ffi.rs`, `src/emu.rs`)**:
  - When `--unicorn-lib <path>` is explicitly specified, `UnicornApi::load` now attempts strictly `<path>` and returns an immediate diagnostic error on failure instead of silently falling back to system/Python `unicorn` libraries.
  - Wrapped all `extern "C"` Unicorn hook callbacks (`cb_stub`, `cb_jni`, `cb_intr`, `cb_watch`) in `std::panic::catch_unwind` (calling `emu_stop` on panic to prevent cross-FFI unwind UB) and replaced raw pointer `as` casts with `.cast()`.
- **Streaming Atomic Large-ELF Publishing, Lazy Directory Creation & Subcommand CLI Ergonomics (`src/cli.rs`, `src/tp_unpack.rs`, `src/objvm.rs`, `src/main.rs`)**:
  - Added `cli::atomic_write_with` (`Read + Write + Seek` sibling `.tersafe_tmp.<pid>.<seq>` + `sync_all` + `fs::rename`) and migrated `tp_unpack.rs` so multi-hundred-MB unpacked ELFs publish atomically without partial files on failure; made `objvm.rs` create `out_dir` lazily only after confirming a real ObjVM / encrypted XML payload exists.
  - Added per-subcommand `-h` / `--help` (exiting `0`), POSIX `--` option termination, and nested parent/child input-output directory self-pollution blocking.
- **Zero-Crate Direct `.apk` / `.xapk` Streaming Reader, Binary AXML / PKCS#7 Cert Inspector & `apk-audit` (`src/zip.rs`, `src/axml.rs`, `src/dex_audit.rs`)**:
  - Implemented a pure-Rust `Seek`-based ZIP32/ZIP64 Central Directory streaming reader with Stored/DEFLATE decompression and IEEE CRC-32 verification, enabling `auto-recover`, `tp-unpack`, `tp-assets`, `secsdk-unpack`, `qjbc-decompile`, and `apk-audit` to inspect raw `.apk` files directly without pre-unpacking.
  - Implemented a pure-Rust Android binary XML (`0x00080003` AXML, UTF-8 & UTF-16LE string pools) and plaintext manifest parser with packer `Application` shell classification, FIPS 180-4 SHA-256 & DER certificate extraction from `META-INF/*.RSA|*.DSA|*.EC`, and a `classes*.dex` `ACC_NATIVE` <-> `.so` (`Java_*` exports + `RegisterNatives`) bidirectional binding auditor.
- **Real APK Context Unicorn Injection, Full Component Chaining & Accurate Indirect-Branch Classification (`src/pipeline.rs`, `src/emu.rs`, `src/binobf.rs`)**:
  - `auto-recover` now automatically injects the real APK `package_name` (overridable via `--pkg`), `versionName`, `versionCode`, `META-INF/` DER certificate hex (`PackageInfo.signatures`), and `<apk>/assets` VFS into all 4 Unicorn emulation stages.
  - Recursively runs `export-named` + `detect-scan` on `ObjVM`-rebuilt native child `.so` binaries (`objvm_detection_funcs`), and automatically chains `tp-assets`, `secsdk-unpack`, `qjbc-decompile`, and `dex_jni_binding_audit.{md,json}` in full-APK runs.
  - Replaced the old single-ratio `is_binobf` heuristic with `classify_indirect_obfuscation` (`NONE`, `PIC_SWITCH`, `BINOBF_ARITH`, `DATA_JPT`, `BINOBF+JPT`), eliminating false positives on standard Clang C++ switch tables (`libc++_shared.so`) while accurately flagging `.data` pointer-table obfuscation (`libtersafe.so`, `libthemis.so`).
- **Cross-Block Stack-Slot SCCP, 72-Vector MBA Opaque-Predicate Folder, ObjVM `__ff_<id>` C Prototypes & Raw ARM64 Mode (`src/binobf.rs`, `src/deflat_patch.rs`, `src/objvm.rs`, `src/elf.rs`)**:
  - Extended `BlockEntryConsts` in `binobf.rs` to propagate 32/64-bit `STR/STUR/STP` -> `LDR/LDUR/LDRSW/LDP` across `SP(31)` and `FP(29)` stack slots for constants, `data_bases`, and `mem_vals`.
  - Added a 72-vector (8 boundary + 64 SplitMix64 64-bit vectors) pure-ALU Mixed-Boolean-Arithmetic (MBA) opaque-predicate folder and dual-state-register CFF deflattening to `deflat_patch.rs` (gated by Unicorn equivalence in `auto-recover`).
  - Added 50+ libc/POSIX/pthread/Android C function prototypes and 28-instruction ARM64 entry `x0..x7` read-before-write arity inference to `objvm.rs`, emitting `*_objvm_rebuilt_ff_{ida,ghidra}.py` (`idc.SetType` / Ghidra function signatures).
  - Added `Elf64::from_raw_arm64(data, base_va)` with automatic prologue + `BL`-target function discovery (`--raw-arm64 [--base-va <va>]`) for headerless memory dumps and cloud `.bin` payloads.
- **Multi-Core `std::thread::scope` Concurrency, IDA + Ghidra Dual Scripts, Modular `qjbc/` Split & 100% Module Unit-Test Coverage**:
  - Added zero-crate `--jobs <N>` worker-pool parallelism with deterministic primary-key result ordering to `auto-recover` and `qjbc-decompile`.
  - Added Ghidra headless/Jython/PyGhidra script emission (`*_ghidra_apply_all.py`, `--ghidra`, `--out-ghidra`) alongside IDA 9.x scripts, plus `--out-json` outputs across `tp-assets`, `qjbc-decompile`, `binobf-recover`, and `apk-audit`.
  - Split `src/qjbc.rs` into `src/qjbc/{mod.rs, opcodes.rs}`, added `.gitattributes` (`* text=auto eol=lf`) for cross-platform SHA-256 parity, removed placeholder repository URLs, and achieved **100% module unit-test coverage (`74/74` tests across all 28 `.rs` files)**.

## v1.6.1

### Fixed & Hardened
- **Dedicated Strict CLI Parser, Path-Conflict Guard & Atomic File Publisher (`src/cli.rs`, `src/main.rs`)**:
  - Separated CLI parsing and checked I/O helpers from `src/main.rs` into `src/cli.rs` and removed string-cloning sort keys in symbol report generation.
  - Rejects missing option values (at end of argv or immediately before another `-*`/`--*` flag), duplicate options, unknown options, malformed/non-numeric/reversed `--watch <start:end>` ranges, output-vs-input path overwrites, and duplicate output paths within a command with clean `exit(1)` diagnostics instead of `panic!` (`exit(101)`).
  - Publishes all output artifacts atomically via sibling temporary files + `sync_all()` + `fs::rename`, cleanly reporting non-directory ancestor blockers without panicking.
- **Empty-Batch Report Preservation & Verified Artifact Registration (`src/pipeline.rs` + 14 modules)**:
  - `auto-recover` now aborts early with a non-zero error when `0` `.so` files match an empty directory or `--only` filter, preserving any pre-existing `pipeline_summary.json` and `pipeline_summary.md` byte-for-byte.
  - Eliminated all 19 unchecked `let _ = fs::write(...)` calls across the codebase; artifact paths (`patched_so`, `ida_script`, stage outputs) are recorded in manifests only after atomic disk writes succeed, and `BatchStatus::Partial` returns a non-zero status when any target or artifact write fails.
- **MSRV `1.87` Alignment, Codebase Formatting & CI Gates (`Cargo.toml`, `.github/workflows/ci.yml`, `README.md`)**:
  - Declared `rust-version = "1.87"` in `Cargo.toml` and `README.md` (matching `Cargo.lock` v4 and `is_multiple_of`), formatted all 24 Rust source files with `rustfmt` (`cargo fmt --all -- --check` clean), added `rustfmt` and strict `clippy -- -D warnings` steps to CI, and expanded unit tests to `26/26`.

## v1.6.0

### Added & Improved
- **Pure-Static Tencent ACE `ObjVM` (`0x20220623`) Unpacker, Embedded `.rodata` (`$x`/`$d`) Preserver, `__ff_<id>` Host Table Mapper & Native ARM64 `ET_DYN` ELF Recompiler (`src/objvm.rs`, `objvm-unpack`, `src/pipeline.rs`)**:
  - Statically locates the 256-byte bijective permutation S-Box in `libtersafe.so` and `libtprt.so`, decrypting all embedded PKZIP archives (`a64.dat` -> `vm_main.img`, `vm_r4.img`, `vm_x_task.img`, `timeout_looper.img`, `vm_hb.img`, plus local encrypted `cloud_feature.xml` rule bundles) without running any emulator.
  - Scans `.data.rel.ro` (including synthesized multi-`PF_W` segments on section-stripped ELFs) to recover all host `__ff_<id> -> Host VA` bridge tables (`479` total bindings across `libtersafe.so` and `libtprt.so`), embeds `plt___ff_<id>_host_<va>` symbols directly in `.symtab`, and emits IDAPython host annotator scripts.
  - Preserves interleaved `hid == 0` embedded `.rodata` literal pools and C strings verbatim (`784` embedded C strings / `49,036` B non-zero constant data across 6 modules), emits AArch64 ELF ABI `$x`/`$d` mapping symbols in `.symtab`, reverse-trims trailing literal pools without truncating inline mid-function constants, discovers hidden C++ vtable/callback `$x` islands & post-`RET` frame prologues (`0` orphan `$x` islands), and re-encodes 100% of split-stream `ObjVM` virtualized instructions (`98,886` `$x` instructions across `119,918` slots, `0` unknown opcodes, `0` bad decodes) into standard ARM64 `.so` binaries (`1,729` `.text`/`.shellcode` functions cleanly decompiled via IDA Pro 9.5 Hex-Rays `F5` with `0` failures and `339` functions rendering inline plaintext C string literals).
- **Pure-Static TP Parasitic ELF Unpacker (`__tpsinfo` / `#U#I#N#F#P#A#F#` / `BBMG311*`) & UE4 `.pak` v11 Static OBB Auditor (`src/tp_unpack.rs`, `tp-unpack`, `src/pipeline.rs`)**:
  - Built-in zero-crate FIPS-197 `AES-128` & `AES-256` implementation (`PureAes`).
  - Extracts the self-contained `0x20240829` Base64-XOR key block from `stub_po + 0x37b8` to derive both the 32-bit key seed (`AES-128-CBC` key `snprintf("%08x%08x", seed, seed)`, verified `libtprt.so` `IV = 02030405060708090a0b0c0d0e0f1011` for the leading `16 KB` of multi-MB `.rodata`) and the single-byte XOR key (`(seed >> 16) & 0xFF`).
  - Supports `<16 MB` RAM streaming file-to-file unpacking of `500+ MB` binaries (`libUE4.so`, `libc++_shared.so`, `libHttpDnsPlugin.so`): repairs `e_ident`, decrypts `.rodata`, cyclically right-shifts `BBMG311DIS12IMP` displaced `.rela.plt` + `.got.plt` `SHN_UNDEF` imports, restores `BBMG311ENC12IAI` original `DT_INIT_ARRAY`/`DT_INIT_ARRAYSZ` (with exact `stub_va` check on overlapping `PT_LOAD` stubs -> `0` init errors), and neutralizes parasitic `DT_INIT`.
  - Performs `O(1)`-RAM `Seek`-based PKZIP Central Directory + `FPakInfo` v11 footer auditing across multi-GB `main.obb.png` containers and supports offline `--aes-key <64hex>` `AES-256-ECB` Pak Index decryption.
- **Cross-Block Iterative Worklist SCCP Constant Propagation & Dual-Arm Trampoline `BR` Closure (`src/binobf.rs`)**:
  - Upgrades intra-function constant propagation to a 40-round monotone basic-block meet-over-paths solver across dynamically split `BR` target edges (`regs`, `adrp_pages`, `data_bases`, and `stack_consts`).
  - Adds `DualArmTramp` (`patch_dual_arm_tramp`) to duplicate 1..6 relocatable `NZCV`-clobbering side instructions into two conditional arms inside the EOF executable trampoline segment, plus automatic EOF `Elf64_Phdr` table relocation when spare `PT_NOTE`/`PT_GNU_STACK` slots are exhausted (boosting `libthemis.so` resolved `BR`s to **`1,900/2,027` (`93.73%`) / `1,891` patched** and `libtersafe.so` patched indirect branches to **`7,582`**).
- **Pure-Static QuickJS (`QJBC v1` / `BC_VERSION = 12`) Bytecode Disassembler & 3-Pass SSA-Phi Zero-Underflow JS Decompiler (`src/qjbc.rs`, `qjbc-decompile`)**:
  - Recursively scans APK `assets/` by `"QJBC"` magic (discovering `assets/msdkpix/MSDKPIX*`, `assets/metaJs/applet_loader_entrance`, and `assets/verifier`), parses `211` built-in QuickJS atoms, user atom tables, and recursive `JSFunctionBytecode` closure trees (`(flags >> 11) & 3` `func_kind`) with exact `244`-entry runtime short-opcode alignment (`0` invalid instructions across `10` modules / `5,585` functions / `196,013` instructions).
  - Implements a 3-pass deterministic SSA-Phi (`_phi_<target_pc>_<depth>`) control-flow stack propagator with `OP_catch` (`_caught_err`), `OP_gosub` (`_finally_ret`), `OP_for_of_start`/`OP_iterator_close`/`OP_check_ctor` lowering and dead-fallthrough pruning, achieving **`0` `_underflow` and `0` generic opcode fallbacks across all `5,585` functions (`100.000%` stack balance)** while recovering `527` Webpack TypeScript module paths.
- **Multi-`PF_W` Section-Stripped ELF Synthesis, APK-Root `auto-recover` Integration & Zero-Warning Clippy Cleanliness (`src/elf.rs`, `src/pipeline.rs`, `src/strings.rs`, all 23 modules)**:
  - Synthesizes `.data.rel.ro` + `.data` across all writable `PT_LOAD` segments on section-stripped Android NDK ELFs, auto-discovers `lib/arm64-v8a/*.so` + `assets/` `QJBC` modules when `auto-recover` targets an unpacked APK root, hardens IDAPython identifier/comment escaping and malformed section bounds, and passes `cargo clippy --all-targets -- -D warnings` with `0` errors and `0` warnings and `18/18` unit tests.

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
