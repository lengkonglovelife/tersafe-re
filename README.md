# tersafe-re

`tersafe-re` 是一个面向 **Android `.apk` / `.xapk` 归档、ARM64 ELF 原生库、无头 Raw ARM64 镜像与内嵌虚拟化/字节码资产** 的 **纯 Rust 一体化** 静态分析、离线脱壳、字符串解密、反混淆、反虚拟化、`ObjVM × __ff_<id> × cloud_feature.xml` 端到端深度穿透审计、QuickJS 字节码反编译、DEX↔JNI 双向绑定审计、检测功能函数扫描、IDA Pro / Ghidra 双平台脚本生成、**零依赖本地桌面 GUI 工作台**与 Unicorn 动态模拟多核自动化恢复工具。

- **零外部 Rust crate 依赖**（仅使用 Rust 标准库 `std`，启用编译器级 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented))]`，生产代码 `0` 处 `.unwrap()` / `.expect()` / `panic!()`，全文件流式原子发布）
- **零 Python 运行时依赖**（ZIP/APK 流式直读、二进制 `AndroidManifest.xml` (AXML) 与 PKCS#7 签名解析、`classes*.dex` 审计、静态脱壳、反虚拟化重建、QuickJS 反编译、检测扫描、MBA 代数折叠与动态模拟流水线全部纯 Rust 实现）
- **单二进制交付**，动态模拟模块在运行时按需通过原生 C FFI 加载 `libunicorn` 共享库（全回调 `catch_unwind` 隔离；静态脱壳、APK/AXML/DEX 审计、反虚拟化重建、QuickJS 反编译、字符串解密、检测扫描、IR 提升与静态补丁无需任何动态库）

> 已测试游戏：王者荣耀 卡拉彼丘 和平精英 三角洲行动 英雄联盟手游 穿越火线：枪战王者 使命召唤手游（没有云下发的bin or so 的包体 所以没做云下发 后续继续继续测试更多游戏）

## 版本与变更

当前版本：**`v1.9.0`**（MSRV `Rust 1.87+`，`cargo fmt --check` 零差异，`cargo clippy --all-targets -- -D warnings` 在 `deny(unwrap_used, expect_used, panic)` 下零警告，32 个纯 Rust 源文件实现 **100% 模块测试覆盖 / `84/84` 单元测试全部通过**；详见 [CHANGELOG.md](CHANGELOG.md)）。

- `v1.9.0` 新增 **跨游戏 TP `*D*S*V*M*Q*B*D*` (`libtprt` 委托型) 双段加密与 `PERM32` 半字节块置换静态脱壳器**、**Unity IL2CPP `global-metadata.dat` 三大变体（`94437212` / `FMN!` / `0xFAB11BAF`）全自动离线解密与审计引擎（`il2cpp-metadata`）**、**`libtprt` 混合寄存器无关串池提取** 与 **7 款商业游戏全量样本工作台**（32 个纯 Rust 源文件 / 31 个 CLI 子命令）：
  1. **`*D*S*V*M*Q*B*D*` 委托型 TP 寄生壳纯静态种子推导、多段解密与 `PERM32` 512KB 半字节块逆置换（`tp_unpack.rs`）**：针对无内联 Base64 密钥块的新型委托壳（如《穿越火线：枪战王者》`libil2cpp.so`），纯静态按 `SEED = LE32(__tpinfo.tp[8..12]) ^ CRC32(shell_app_class)`（如 `com.ace.gshell.AceApplication` -> `0xa25073ee`）推导 32-bit 密钥种子；动态解析 `0x12345678 .. 0x78563412` 哨兵段表同时解密 `.text` 与 `.rodata`；自动从同包 `libtprt.so` `"Txy*"` 配置块提取 `PERM32`（如 `0x65702341` -> `[6,5,7,0,2,3,4,1]`），精确逆转每 `512 KB` (`8 x 64 KB`) 前 `16 KB` 的 `XOR + 半字节块置换` 与 `< 64 KB` 尾部异或，并支持双 `BBMG311DIS12IMP` (`EEMG311DIS12IMP`) 原始 `.init_array` 构造器恢复；
  2. **Unity IL2CPP `global-metadata.dat` 跨游戏变体纯静态解密与审计引擎（`il2cpp_meta.rs`, `il2cpp-metadata`, `pipeline.rs`）**：统一支持三大架构——① **TP `94 43 72 12` `Stride-64K + AES-16K + XOR` (v24，如 CF)**：自动从 `libtprt.so` `mmap` Hook 提取 32-bit `meta_seed`（如 `0xd96603c0`），还原 `0xFAB11BAF` 头部、`[0x08..0x1000)` `XOR`、`[0x1000..0x5000)` `8 x 2048B AES-128-CBC`、64KB 跨步 16KB `XOR` 与尾部；② **`"FMN!"` v31 四重加密（如 LOLM）**：从脱壳 `libil2cpp.so` 零硬编码自动定位私有 16B Sigma、`Key2` 与双 256B 表 `T_str`/`T_lit`，执行 20 轮 DJB-ChaCha20、8 字段 Header 重排及全量 `StringLiteral` / C# 符号池解密；③ **标准明文 v21..v31 + 单体合包 `libunity.so` 关联审计（如 CODM 275MB `libunity.so`）**；
  3. **`libtprt` 100-Handler 寄存器无关 `mix_reg` 数据流追踪（`tprt_strings.rs`）**：支持 Clang 将 `prev_key + idx` 分配至任意临时寄存器（如 `w1`）的编译器变体，CF `libtprt.so` 静态串池提取率由 `116/359` 提升至 **`359/359` (100%)**；
  4. **7 款商业游戏样本清单与桌面 GUI 工作台增强（`gui.rs`, `gui_html.rs`）**：自动识别并分组展示全部 7 款实测商业游戏（卡拉彼丘、王者荣耀、和平精英、三角洲行动、英雄联盟手游、穿越火线：枪战王者、使命召唤手游）及其全部安全/引擎 SO 与 `global-metadata.dat`，新增 `il2cpp-metadata` 可视化一键解密任务。

- `v1.8.0` 新增 **零依赖桌面 GUI 工作台（`tersafe-re gui` / Windows 双击直启）** 与 **`ObjVM × __ff_<id> × cloud_feature.xml` 端到端深度语义穿透引擎**（31 个纯 Rust 源文件 / 30 个 CLI 子命令）：
  1. **`ObjVM` 内部二层滚动 XOR (`0x88 / +4`) 字符串池与调用点还原引擎（`objvm_audit.rs`, `detect.rs`）**：纯静态扫描重建 `ObjVM` ELF `.rodata` 的 `[seed][len^seed][chk^seed][cipher...]` 二层加密串池，通过 `(~xor_acc) == chk` 校验和门禁、`MOV W0, #offset -> BL decryptor` 自动定位 `pool_base` 与 `base_delta`（兼容 `0` 偏移与 `libtprt` `+7` 头部偏移），全自动还原 `vm_main` / `timeout_looper` 等模块内全部加密字符串及调用点，并作为第 4 路解密源无缝注入 `detect-scan`；
  2. **宿主 `vm_ctx` (`ctx[47]` @ `+0x178`) ABI 槽位数据流追踪与 IDA 9.5 实证 `__ff_<id>` 语义原型库（`objvm_audit.rs`, `objvm.rs`）**：静态识别宿主 `CMP W1, #7` + `LDR [X0, #0x178]` 槽位读写辅助函数、回溯 `MOV W1, #slot`、融合宿主 ACE 串池与 PLT 引用，并内置区分 `libtersafe.so` 与 `libtprt.so` 的实证 C 函数签名库（覆盖 `__ff_163`/`__ff_164` 跨 VM 云策略总线、`__ff_63` 原始 `syscall`、`__ff_65` 符号解析、`vm_report_data2_ext` `0x24000000` 位图封包器等），一键产出可直接加载到重建 IDB 的 `*_ida9_deep_audit.py`；
  3. **重建 `ObjVM` 12 大内建扫描器、跨 VM 云策略开关、`munmap(connect)` 断网熔断链与 `GameID` 映射静态审计（`objvm_audit.rs`, `objvm-audit`, `pipeline.rs`）**：自动识别 `CommDatScaner` (`IsEnabled` 防 Hook)、`FridaScaner`（含 `0x58000050` `LDR X16,#8` 跳板字节特征）、`RoDataScaner` (`0xACC9725E`)、`GotChecker`、`VirappScaner`、`CertScaner` (`APK Sig Block 42`)、`AttestScaner` (`9067`)、`EmulatorScaner` 等内建扫描器，提取 `__ff_163`/`__ff_164` 策略键（如 `2025091501`、`8983173`、`587539456..587539465`）、`__ff_63(215=munmap, __ff_65("connect"), 4096)` 原生断网杀链及硬编码 `package_name -> GameID` 表，并在 `auto-recover` 流水线中自动产出深度审计报告；
  4. **`cloud_feature.xml` (`cpfc.zip` v2 / `cpfc3.zip` v3) 纯静态提取、`key="B"` 反分析诱饵剥离与宿主伪 C 规则翻译器（`objvm_audit.rs`, `cloud-rules`）**：兼容无引号数值属性 XML，自动剔除分母与命中计数之外的 `key="B"` 诱饵条目，按宿主严格大于不等式 `(100 * hit) / valid > percent` 精确计算最小触发阈值 `min_hits_required`，将 `<element type=1..10>`（含 `type=9 DevCnt` -> `fstatat("/proc/self/ns/mnt").st_dev > N`）逐条翻译为宿主等价伪 C 表达式，并自动定位宿主 6 类互补探针（`ksu_mtp` `prctl+mincore`、`zygisk_anonymous`、`att_dev_flash` 等）；
  5. **零依赖本地桌面 GUI 工作台（`gui.rs`, `gui_html.rs`, `tersafe-re gui`）**：纯 `std::net::TcpListener` 仅绑定 `127.0.0.1` 的多线程 HTTP/JSON 服务 + 会话级 CSRF 令牌校验，支持 Windows 资源管理器双击 `tersafe-re.exe` 自动以 Edge/Chrome `--app=` 独立桌面窗口拉起、原生 Windows 文件/目录选择框与资源管理器定位、工作区样本自动发现，集成 **ObjVM 深度穿透**、**`cloud_feature.xml` 伪 C 审计**、**ELF64 & 4 引擎加密串池透视** 与 **全 CLI 异步后台任务执行器** 四大交互工作台。

- `v1.7.0` 一次性完成 **四大领域 16 项架构封版升级**（28 个纯 Rust 源文件 / 27 个 CLI 子命令）：
  1. **零崩溃二进制安全、严格 FFI 契约与流式原子 I/O（`elf.rs`, `inflate.rs`, `unicorn_ffi.rs`, `emu.rs`, `cli.rs`, `tp_unpack.rs`, `objvm.rs`）**：全解析器 `checked_add`/`checked_mul` 溢出防护（含 `.eh_frame` `0xFFFF_FFFF` DWARF64 标记）与动态 `with_capacity` 上限保护；`inflate.rs` 补齐 RFC 1950 大端 **Adler-32** 完整性校验与 `256 MiB` 膨胀炸弹拦截；显式识别 **`ELF32` (`armeabi-v7a`)** 并在混编包批处理中优雅跳过；彻底清零全库最后 9 处生产 `.unwrap()` 并启用编译器 `deny(unwrap_used, expect_used, panic)` 硬门禁；显式 `--unicorn-lib <path>` 严格锁定指定路径（绝不静默回退系统库），全部 `extern "C"` Unicorn 回调包裹 `catch_unwind` + `emu_stop`；`tp-unpack` 数百 MB 级脱壳产物升级为 `atomic_write_with` 流式原子发布，`objvm` 延迟建目录杜绝空目录污染；全子命令支持 `<subcmd> -h/--help`（退出码 `0`）、POSIX `--` 分隔符与父子嵌套目录自污染拦截；
  2. **原包 `.apk` 流式直读、二进制 AXML / 签名提取与全组件闭环串联（`zip.rs`, `axml.rs`, `dex_audit.rs`, `pipeline.rs`, `binobf.rs`）**：内置零依赖 ZIP32/ZIP64 Central Directory 流式归档读取器（CRC-32 校验）与 Android 二进制 XML (`0x00080003` AXML) + `META-INF/*.RSA|*.DSA|*.EC` PKCS#7 证书 SHA-256/DER 解析器及 `apk-audit` 子命令；`auto-recover` 自动将真实 `package_name`、`versionName`、`versionCode`、签名证书 Hex 与 `assets/` VFS 注入全部 4 处 Unicorn 调用，递归对 `ObjVM` 重建出的原生子 `.so` 执行 `export-named` + `detect-scan`（记录 `objvm_detection_funcs`），并在整包模式下自动串联 `tp-assets`、`secsdk-unpack`（`mUTiVmP` `.dat` 脱壳与伪 C 反编译）、并发 `qjbc-decompile` 与 `classes*.dex` `ACC_NATIVE` ↔ Native SO `Java_*` / `RegisterNatives` 双向绑定审计；重构 `classify_indirect_obfuscation` 精确区分编译器常规 `PIC_SWITCH`（如 `libc++_shared.so` -> `is_binobf = false`）与 `DATA_JPT` / `BINOBF_ARITH` / `BINOBF+JPT`（如 `libtersafe.so` / `libthemis.so` -> `is_binobf = true`）；
  3. **跨块栈槽指针/常量传播、72 向量 MBA 不透明谓词折叠、ObjVM 宿主 C 原型推导与无头 Raw ARM64 加载（`binobf.rs`, `deflat_patch.rs`, `objvm.rs`, `elf.rs`）**：跨块 Worklist SCCP 新增 `SP(31)` / `FP(29)` 32/64-bit `STR/STUR/STP` -> `LDR/LDUR/LDRSW/LDP` 跨块常量、`data_bases` 与 `mem_vals` 传播；`deflat_patch.rs` 新增 72 组 64-bit 位向量（8 组代数极值 + 64 组确定性 SplitMix64）纯算术逻辑 MBA 恒真/恒假谓词折叠器（带位运算+算术混合门控与 Unicorn 等价性门控）及双状态寄存器 CFF 去平坦化；`objvm.rs` 内置 50+ 标准 libc/POSIX/pthread/Android C 函数签名库与 28 指令入口 `x0..x7` 参数活跃度推导，自动生成 `*_objvm_rebuilt_ff_{ida,ghidra}.py`（自动 `SetType`）；`Elf64::from_raw_arm64` + `--raw-arm64 [--base-va <va>]` 支持无 ELF 头内存 Dump / 云下发 `.bin` 载荷直接接入全部静态分析命令；
  4. **零依赖多核并发引擎、IDA + Ghidra 双平台脚本、结构化 JSON、模块化拆分与跨平台 LF 一致性（`pipeline.rs`, `qjbc/`, `.gitattributes`）**：基于 `std::thread::scope` 实现 `--jobs <N>` 多核并发调度（确定性主键归并排序）；同步输出 IDAPython 9.x 与 **Ghidra** (`*_ghidra_apply_all.py`, `--ghidra`, `--out-ghidra`) 批处理标注脚本，为 `tp-assets`、`qjbc-decompile`、`binobf-recover`、`apk-audit` 补齐 `--out-json`；将 4,000+ 行 `qjbc` 拆分为 `src/qjbc/{mod.rs, opcodes.rs}`，建立 `.gitattributes` (`* text=auto eol=lf`) 确保跨平台 SHA-256 100% 一致。
- `v1.6.1` 新增独立 CLI 参数校验、路径冲突防护、原子临时文件发布器与空批次报告保护。
- `v1.6.0` 新增三大 100% 纯静态离线脱壳与反虚拟化重编译模块（`objvm-unpack`、`tp-unpack`、`qjbc-decompile`）及跨基本块迭代 Worklist SCCP + 双臂跳板补丁（`DualArmTramp`）。
- `v1.3.0` ~ `v1.5.0` 新增 EOF `PT_LOAD` 免重定位跳板段补丁、`ObjVM` 运行时拦截器、Unicorn `.init_array` `.datadiv_decode` 字符串提取与 `Themis` / `ThemisLite` 反虚拟化。
- `v1.0.0` ~ `v1.2.0` 构建纯 Rust 零依赖 ELF64 解析、Zlib/RC4/CRC32、`mUTiVmP` 伪 C 反编译、`tp-assets`、8 维安全检测扫描器 `detect-scan` 与 Unicorn Engine 2.x FFI 动态模拟门控流水线。

## 模块架构

```text
tersafe-re v1.9.0 (Pure Rust, zero crates, zero Python, 0 prod unwrap/panic, MSRV 1.87)
└── src/
    ├── main.rs            CLI 顶层分发、Windows 双击 GUI 直启、子命令 --help 与符号报表导出
    ├── gui.rs             零依赖 127.0.0.1 多线程 GUI 服务端、CSRF 防护、Windows 原生文件框与异步任务池
    ├── gui_html.rs        离线内嵌暗色桌面逆向工作台前端 (ObjVM 穿透 / 云规则伪 C / ELF 透视 / 任务台)
    ├── cli.rs             严格参数/范围解析、POSIX `--`、父子路径自污染拦截与流式原子发布器
    ├── zip.rs             零依赖 ZIP32/ZIP64 Central Directory 流式读取器 (.apk/.xapk/.zip + CRC-32)
    ├── axml.rs            Android 二进制 AXML (0x00080003) 清单、加固壳识别、PKCS#7 证书与 SHA-256
    ├── dex_audit.rs       classes*.dex ACC_NATIVE 方法解析与 Native SO Java_*/RegisterNatives 双向审计
    ├── il2cpp_meta.rs     Unity IL2CPP global-metadata.dat 跨变体 (94437212 / FMN! / 明文) 纯静态解密与审计器
    ├── arm64.rs           AArch64 官方位域解码 (DecodeBitMasks) / 编码 / 条件求值
    ├── elf.rs             溢出加固 ELF64、ELF32 识别、无节表回退、FDE 与无头 Raw ARM64 镜像构造器
    ├── inflate.rs         零依赖 RFC 1950/1951 Zlib/DEFLATE 解压器 (含 Adler-32 & 膨胀上限)、RC4 与 CRC32
    ├── objvm.rs           腾讯 ACE ObjVM 纯静态提取、$x/$d 映射、__ff_<id> C 原型推导与原生 ELF 重编译
    ├── objvm_audit.rs     ObjVM 二层 0x88/+4 串池、__ff_ 语义原型、12 扫描器/策略开关与 cloud_feature 伪 C 引擎
    ├── tp_unpack.rs       TP 寄生壳流式原子脱壳器 (.apk 直读)、FIPS-197 AES-128/256 与 UE4 Pak 审计器
    ├── qjbc/
    │   ├── mod.rs         QuickJS (QJBC v12) .apk/目录并发发现、3 轮 SSA Phi 零下溢 JS 反编译与 JSON 审计
    │   └── opcodes.rs     211 项内建 Atom 表与 244 条运行期字节码指令规范表
    ├── strings.rs         ACE 100-decryptor 字符串池静态识别与校验解密
    ├── tprt_strings.rs    libtprt 100-handler 串池跨版本自动定位与 CSEL/栈槽/数组传播解密
    ├── themis.rs          TapTap/XD Themis 反转异或串池、Packer 内联串解密与内嵌 DEX 提取
    ├── tp_assets.rs       .apk/目录 assets/__tp* 与 tpginf.dat 离线壳配置、Base36/RC4 与 JSON 导出
    ├── detect.rs          8 大维度安全检测功能函数自动扫描、分类、JSON/MD 与 IDA 9.x + Ghidra 脚本生成
    ├── devirt.rs          VM / CFF / Trampoline 热点扫描与函数特征分类
    ├── vm_lift.rs         解密 handler 代数步进 / pfn 数组 / mUTiVmP opcode 与伪 C 提升
    ├── mutivmp_lift.rs    .apk/目录 NetEase mUTiVmP .dat 双层 RC4+Zlib 脱壳、内嵌 DEX 与伪 C 反编译
    ├── cfg.rs             控制流平坦化 (CFF) 恢复与 Graphviz DOT 导出
    ├── deflat_patch.rs    72 向量 64-bit MBA 不透明谓词代数折叠与单/双状态寄存器 CFF 去平坦化补丁
    ├── secsdk.rs          NetEase mUTiVmP 256-opcode 跳转表静态分析
    ├── qimei.rs           QIMEI 滚动 XOR 解密、24B/32B RegisterNatives 与完整 ARM64 SVC 扫描
    ├── binobf.rs          跨块跨栈槽 Worklist SCCP 间跳/switch 求解、混淆分类器、双臂跳板与 IDA/Ghidra/JSON
    ├── unicorn_ffi.rs     严格路径契约跨平台零依赖 Unicorn Engine 2.x 动态库 FFI 加载器
    ├── emu.rs             FFI catch_unwind 加固 ARM64 模拟器（真实 APK 包名/签名/assets VFS 注入与 JIT 转储）
    └── pipeline.rs        std::thread::scope 多核 4 阶段全自动恢复流水线（APK 全链路闭环 + IDA/Ghidra 双输出）
```

## 快速开始

### 1. 编译与验证单文件二进制

需要 Rust 1.87+（匹配 `Cargo.toml` `rust-version = "1.87"` 与 `Cargo.lock` v4）：

```bash
git clone <repo-url> tersafe-re
cd tersafe-re
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

输出产物：`target/release/tersafe-re`（Windows 为 `target/release/tersafe-re.exe`）。任意子命令均支持 `<subcommand> --help` 查看详细用法。

### 2. 可选动态模拟环境

所有纯静态分析、`.apk` 直读审计、脱壳、反虚拟化重编译、QuickJS 反编译、字符串解密、检测函数扫描与静态补丁能力开箱即用。如需启用 `emu` 与 `auto-recover` 中的 Unicorn 动态门控，请确保系统中存在 Unicorn Engine 2.x 动态库（或通过 `--unicorn-lib <path>` 显式指定），然后运行：

```bash
./target/release/tersafe-re emu-check
```

## CLI 命令参考（31 个子命令 + 桌面 GUI 工作台）

所有单二进制静态分析子命令均支持附加 `--raw-arm64 [--base-va <hex>]` 直接分析无 ELF 头的内存转储或 `.bin` ARM64 指令流。

### 桌面 GUI 工作台

| 命令 | 说明 |
|---|---|
| `tersafe-re gui [--host <ip>] [--port <port>] [--no-open]` | 启动零依赖本地桌面逆向工作台（默认绑定 `127.0.0.1` + CSRF 令牌防护，自动拉起独立 `--app` 桌面窗口；Windows 下直接双击 `tersafe-re.exe` 亦可自动进入 GUI 模式） |

### APK/DEX 审计、静态脱壳、反虚拟化重建、ObjVM/云规则深度穿透、字节码反编译、检测扫描与补丁（无需动态库）

| 命令 | 说明 |
|---|---|
| `tersafe-re apk-audit <apk_file\|apk_dir> [--out <md>] [--out-json <json>]` | **纯静态**流式直读 `.apk` 归档或解包目录，解析二进制 `AndroidManifest.xml`（包名/版本/加固壳 `Application`）、`META-INF` 证书 SHA-256/DER、`lib/*` 架构分布与全包 `classes*.dex` `ACC_NATIVE` ↔ Native SO 双向绑定表 |
| `tersafe-re objvm-audit <so> --out-dir <dir> [--out <report.md>] [--out-json <ledger.json>]` | **纯静态**执行 `ObjVM × __ff_<id> × cloud_feature.xml` 端到端深度穿透：重建全部子 ELF、解密内部二层 `0x88/+4` 滚动 XOR 串池与调用点、升级宿主 `__ff_<id>` 实证 C 原型、提取 12 大内建扫描器 / 跨 VM 云策略开关 / `munmap(connect)` 杀链 / `GameID` 表、翻译 `cloud_feature.xml` 伪 C 规则并生成 `*_ida9_deep_audit.py` |
| `tersafe-re cloud-rules <so\|xml> [--out <report.md>] [--out-json <rules.json>]` | **纯静态**从宿主 `.so` 提取解密 `cpfc.zip`/`cpfc3.zip`（或直接解析明文 `cloud_feature.xml`），剥离 `key="B"` 诱饵条目，计算 `match_part` 精确最小命中数并将 `<element type=1..10>` 逐条翻译为宿主伪 C 表达式 |
| `tersafe-re objvm-unpack <so> --out-dir <dir>` | **纯静态**提取并解密内嵌 `ObjVM` 容器与 `cloud_feature.xml`，保留 `.rodata`（`$x`/`$d`）、推导宿主 `__ff_<id>` C 函数签名（输出 IDA + Ghidra 类型脚本）并重编译为原生 ARM64 `.so` |
| `tersafe-re tp-unpack <so\|apk_file\|apk_dir> --out-dir <dir> [--pak-obb <obb>] [--aes-key <64hex>] [--skip-large-mb <mb>] [--out <md>]` | **纯静态**流式原子脱壳 `.apk` 或目录内 TP 寄生保护 ELF（含内联 Base64 种子与 `*D*S*V*M*Q*B*D*` 委托种子、`.text`+`.rodata` 多段解密、`PERM32` 512KB 半字节块逆置换、`DIS12IMP` 导入归位与双 `DIS12IMP`/`ENC12IAI` 构造器恢复）并静态审计/解密 UE4 `.pak` v11 |
| `tersafe-re il2cpp-metadata <dat\|apk_file\|apk_dir> [--il2cpp <unpacked.so>] [--tprt <libtprt.so>] [--seed <hex>] [--out-dat <restored.dat>] [--out <md>] [--out-json <json>]` | **纯静态**审计并离线解密 Unity IL2CPP `global-metadata.dat`（自动识别 TP `94437212` `Stride-64K + AES-16K + XOR`、`"FMN!"` v31 四层私有 Sigma ChaCha20 + 双 256B 异或表、以及标准 `0xFAB11BAF` 明文与单体合包 `libunity.so`） |
| `tersafe-re qjbc-decompile <qjbc\|apk_file\|dir> --out-dir <dir> [--jobs <N>] [--emit-asm] [--out <md>] [--out-json <json>]` | **纯静态**多核并发发现并反编译 `.apk` 或目录内 QuickJS (`QJBC v12`) 字节码为 100% 栈平衡 JS 伪代码，输出 Markdown 与 JSON 安全审计报告 |
| `tersafe-re tp-assets <apk_file\|assets_or_apk_dir> [--apk-dir <dir>] [--out <md>] [--out-json <json>]` | 离线解码 `.apk` 或目录内 `tpginf.dat`、`__tpsinfo.t.p.sin`、`__tpinfo.tsd/.tsc/.tsa/.tp` 与 `__tpcfinfo.tsa` |
| `tersafe-re secsdk-unpack <dat\|apk_file\|dir> --out-dir <dir>` | 双层 RC4 + Zlib 脱壳 `.apk` 或目录内 `mUTiVmP` `.dat` 容器，提取内嵌 DEX 并将全部虚拟化方法反编译为伪 C 代码 |
| `tersafe-re detect-scan <elf> [--out-md <md>] [--out-ida <py>] [--out-ghidra <py>] [--out-json <json>]` | 跨串池 + `.data` XOR + `SVC #0` + PLT 自动扫描并分类 8 大检测类别，导出报告与 IDA 9.x / Ghidra 标注脚本 |
| `tersafe-re binobf-recover <elf> [--out <md>] [--out-json <json>] [--ida <py>] [--ghidra <py>] [--patch-out <so>]` | 跨块跨栈槽 Worklist SCCP 间跳/switch 求解、混淆类型判定、IDA/Ghidra 脚本与原位/双臂跳板补丁 |
| `tersafe-re jpt-recover <elf> [--out <md>] [--out-json <json>] [--ida <py>] [--ghidra <py>] [--patch-out <so>]` | `binobf-recover` 的语义别名，专用于 `.data` JPT 跳表还原 |
| `tersafe-re deflat-patch <so> --out <patched.so>` | 执行 72 向量 64-bit MBA 不透明谓词折叠与单/双状态寄存器 CFF 去平坦化二进制补丁 |
| `tersafe-re info <elf>` | 输出 ELF64（或 `--raw-arm64`）节信息、香农熵、FDE 与 `.init_array` |
| `tersafe-re symbols <elf> [--out <md>]` | 导出定义符号、对象与导入符号清单 |
| `tersafe-re scan-vm <elf>` | 扫描 `BR`/`BLR`/`SVC`/`NZCV` 密度与 4KB 热点窗口 |
| `tersafe-re decrypt-strings <elf> [--out <txt>]` | 静态解密 ACE 100-decryptor 字符串池 |
| `tersafe-re tprt-strings <so> [--out <txt>] [--disp <va>] [--pool <va>] [--cache <va>] [--table <va>]` | 纯 Rust 静态解密 `libtprt` 100-handler 滚加 XOR 字符串池（零参数跨版本自动定位） |
| `tersafe-re themis-strings <so> [--out <txt>]` | 静态解密 `Themis` / `ThemisLite` 反转异或串池、Packer 内联串并提取内嵌隐藏 DEX |
| `tersafe-re vm-funcs <elf> [--named-only] [--out <md>]` | 分类并导出疑似 VM/CFF/跳表函数 |
| `tersafe-re vm-lift [--tprt <so>] [--secsdk <so>] [--secsdk-dat <dat>] [--out <txt>]` | 提取解密表代数步进、函数指针表分类、`mUTiVmP` opcode 语义 IR 与 `.dat` 全方法伪 C 提升 |
| `tersafe-re devirt <elf> --va <addr> [--out <txt>]` | 对单个函数执行静态反虚拟化剖析 |
| `tersafe-re deflatten <elf> --va <addr> [--out <txt>] [--dot <file.dot>]` | 恢复 CFF 控制流并可选导出 Graphviz DOT |
| `tersafe-re export-named <elf> --out <md>` | 导出完整命名函数表（导出/导入/FDE/构造器/直调 SVC） |
| `tersafe-re secsdk-vmp <elf> [--jtable <va>] [--funcs-out <md>] [--out <md>]` | 分析 NetEase `mUTiVmP` 256-opcode 跳转表 |
| `tersafe-re qimei-analyze <elf> [--pool <va>] [--jni-table <va>] [--funcs-out <md>] [--out <md>]` | 分析 QIMEI 滚动 XOR 字符串、JNI 表与直调 SVC |
| `tersafe-re binobf-scan <elf> [--out <md>]` | 扫描 `ADD/SUB+BR` 特征与直调 `SVC #0` |

### 动态 Unicorn FFI 与多核全链路自动化流水线

| 命令 | 说明 |
|---|---|
| `tersafe-re emu-check [--unicorn-lib <path>]` | 检测并打印原生 Unicorn Engine 2.x 动态库版本与路径（显式指定路径时严格校验不静默回退） |
| `tersafe-re emu <so> [--deep] [--pkg <name>] [--assets-dir <dir>] [--dump-jit <dir>] [--run-threads] [--unicorn-lib <path>]` | 执行 `.init_array` 与 `JNI_OnLoad`；解析后台线程 C++ 虚表真实入口并导出 `mmap`/JIT 内存快照 |
| `tersafe-re auto-recover <apk_file\|apk_dir\|so\|raw.bin> --out-dir <dir> [--cache-dir <dir>] [--jobs <N>] [--pkg <name>] [--only <list>] [--batch-id <id>] [--skip-patch] [--raw-arm64 --base-va <va>] [--unicorn-lib <path>]` | 多核全链路 4 阶段恢复流水线（支持直接传入未解包 `.apk`：自动提取 AXML 包名/签名/assets 注入 Unicorn，串联 TP 脱壳 + ObjVM 重建与子 SO 递归检测扫描 + `tp-assets` + `secsdk-unpack` + `qjbc-decompile` + DEX↔JNI 双向审计 + Unicorn 门控补丁 + IDA 9.x & Ghidra 双脚本原子发布） |

## 常用示例

```bash
# 启动零依赖本地桌面 GUI 工作台（Windows 下也可直接双击 tersafe-re.exe）
tersafe-re gui

# 对 libtersafe.so / libtprt.so 执行 ObjVM × __ff_<id> × 二层 XOR 串池 × cloud_feature.xml 全量深度穿透审计 + IDA 9.x 脚本导出
tersafe-re objvm-audit ./libs/libtersafe.so --out-dir ./out/objvm_deep

# 单独提取或解析 cloud_feature.xml，自动剥离 key="B" 诱饵并输出两代规则包 25 组云手机厂商 / 988 条规则伪 C 判定表
tersafe-re cloud-rules ./libs/libtersafe.so --out ./out/cloud_rules.md --out-json ./out/cloud_rules.json

# 直接传入未解包 .apk（或解包目录），多核并发跑通 APK 清单/证书 + TP 脱壳 + ObjVM 重建与深度审计 + QJBC + DEX↔JNI 审计 + IDA/Ghidra 脚本
tersafe-re auto-recover ./game.apk --out-dir ./out/game_full --cache-dir ./out/patched --jobs 8

# 快速静态审计 .apk 包名、加固壳 Application、签名 SHA-256 与全包 DEX native 方法绑定覆盖率
tersafe-re apk-audit ./game.apk --out ./out/apk_audit.md --out-json ./out/apk_audit.json

# 纯静态提取并重编译 libtersafe.so 内全部 ObjVM 虚拟机载荷，同时生成 IDA + Ghidra __ff_<id> C 函数原型脚本
tersafe-re objvm-unpack ./libs/libtersafe.so --out-dir ./out/objvm_static

# 直接分析无 ELF 头的 ARM64 内存转储或云端热更二进制块
tersafe-re detect-scan ./dump_0x78a00000.bin --raw-arm64 --base-va 0x78a00000 --out-md ./out/dump_detect.md
```

## 开源许可

MIT License — 详见 [LICENSE](LICENSE)。
