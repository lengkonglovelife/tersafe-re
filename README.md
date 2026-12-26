# tersafe-re

`tersafe-re` 是一个面向 **Android ARM64 ELF 原生库与内嵌虚拟化/字节码资产** 的 **纯 Rust 一体化** 逆向分析、纯静态脱壳、字符串解密、反混淆、反虚拟化、QuickJS 字节码反编译、检测功能函数扫描、Unicorn 动态模拟与自动化恢复工具。

- **零外部 Rust crate 依赖**（仅使用 Rust 标准库 `std`）
- **零 Python 运行时依赖**（静态分析、离线脱壳、解密、补丁、ObjVM 原生重编译、QuickJS 反编译、检测函数扫描、IR 提升与动态模拟流水线全部纯 Rust 实现）
- **单二进制交付**，动态模拟模块在运行时按需通过原生 C FFI 加载 `libunicorn` 共享库（静态脱壳、反虚拟化重建、QuickJS 反编译、字符串解密、检测扫描、IR 提升与静态补丁无需任何动态库）

> 已测试游戏：王者荣耀 卡拉彼丘 和平精英 没有云下发的bin or so 的包体 所以没做云下发 后续继续继续测试更多游戏

## 版本与变更

当前版本：**`v1.6.0`**（详见 [CHANGELOG.md](CHANGELOG.md)）。

- `v1.6.0` 新增三大 **100% 纯静态离线脱壳与反虚拟化重编译模块**（`objvm-unpack`、`tp-unpack`、`qjbc-decompile`）及 **跨基本块迭代 Worklist SCCP 常量传播 + 双臂副作用复制跳板（`DualArmTramp`）**（23 个纯 Rust 模块 / 26 个 CLI 子命令）：
  1. **腾讯 ACE `ObjVM` (`0x20220623`) 全静态提取、`__ff_<id>` 宿主桥接表映射与原生 ARM64 `ET_DYN` ELF 重编译器（`src/objvm.rs`, `objvm-unpack`）**：无需运行模拟器，自动定位 256 字节双射置换 S-Box 解密内嵌 PKZIP 载荷（如 `vm_main.img`、`vm_r4.img`、`vm_x_task.img` 与本地 `cloud_feature.xml` 规则库），静态扫描 `.data.rel.ro` 提取全部宿主 `__ff_<id> -> Host VA` 函数指针表，并将全部分流虚拟化指令（`77,671` 条指令、`0` 未知 Handler）重编码为带 `.dynsym`/`.plt` 与内嵌原生 Shellcode 节的标准 ARM64 `.so`，可直接拖入 IDA Pro 9.x Hex-Rays `F5` 反编译出 `1,480` 个可读 C 函数；
  2. **TP 寄生 ELF 壳 (`__tpsinfo` / `#U#I#N#F#P#A#F#` / `BBMG311*`) 纯静态流式脱壳器与 UE4 `.pak` v11 容器静态审计器（`src/tp_unpack.rs`, `tp-unpack`）**：内置纯 Rust 标准 FIPS-197 `AES-128/256`，从寄生段自包含 `0x20240829` Base64-XOR 密钥块提取 32-bit 种子，支持 `<16 MB` 内存流式还原数百 MB 级 ELF（修复 `e_ident`、分级解密 `.rodata` 的 `16 KB AES-128-CBC` + 全段 XOR、循环右移归位 `BBMG311DIS12IMP` 错位 `.rela.plt`/`.got.plt` 外部导入、恢复 `BBMG311ENC12IAI` 原生 `.init_array` 并中和寄生 `DT_INIT`），同时支持 `O(1)` 内存静态审计 GB 级 `main.obb.png` 内全部 UE4 `.pak` v11 `FPakInfo` 密码学元数据及 `--aes-key` `AES-256-ECB` 索引解密；
  3. **跨基本块迭代 Worklist SCCP 常量传播与双臂副作用复制跳板补丁（`src/binobf.rs`）**：在函数内沿动态发现的 `BR` 边执行 40 轮迭代交汇（Meet-Over-Paths）寄存器/页基址/数据表基址/栈槽 64-bit 常量传播，新增 `DualArmTramp` 双臂跳板（处理目标计算与 `BR` 之间存在改写 `NZCV` 指令的场景）与自动 EOF `Phdr` 扩容（`libthemis.so` 间跳还原率跃升至 **`93.73%` / `1,891` 处补丁**，`libtersafe.so` 物理补丁跃升至 **`7,582` 处**，Unicorn 门禁 `100% PASS`）；
  4. **QuickJS (`QJBC v1` / `BC_VERSION=12`) 字节码纯静态反汇编与结构化 JS 伪代码反编译器（`src/qjbc.rs`, `qjbc-decompile`）**：精确修正宿主 `CONFIG_BIGNUM` 与短指令表偏移（`211` 项内建 Atom + `244` 条运行期指令零误差线性解码），递归提升表达式求值栈生成结构化 JavaScript 伪代码，自动关联恢复原始 Webpack TypeScript 源码模块路径，并输出跨模块 URL/加密签名/JSBridge 安全审计报告。
- `v1.5.0` 新增免重定位 EOF `PT_LOAD` 跳板段补丁、`CSINC/CSINV/CSNEG` + 1-bit 布尔对跳表求解、部分裁剪节表 ELF `DT_RELA` 合并，以及 `ObjVM` 运行时内存拦截器。
- `v1.4.0` 新增 Unicorn `.init_array` `.datadiv_decode` 运行时字符串与 `.bss` 指针表全自动提取回填、以及 `ThemisLite` 双 `CSEL` 跳表关联与旁路指令提升补丁。
- `v1.3.0` 新增 TapTap / 心动网络 `Themis` 反作弊引擎三层混淆反虚拟化与无节表加壳 ELF 自适应恢复。
- `v1.2.0` 内置零依赖 RFC 1950/1951 Zlib/DEFLATE 解压器、RC4/CRC32、`secsdk-unpack` (`mUTiVmP` 伪 C 反编译)、`tp-assets`、JIT 快照与多路 `switch_info_t` 重建。
- `v1.1.0` ~ `v1.1.1` 新增 8 大维度安全检测函数扫描器 `detect-scan` 与 `libtprt` 零参数跨版本自动定位。

## 模块架构

```text
tersafe-re v1.6.0 (Pure Rust, zero crates, zero Python)
└── src/
    ├── main.rs          CLI 入口与 26 个子命令调度
    ├── arm64.rs         AArch64 官方位域解码 (DecodeBitMasks) / 编码 / 条件求值
    ├── elf.rs           ELF64、节表、无节表 PT_DYNAMIC/PT_GNU_EH_FRAME 回退与 FDE 解析
    ├── inflate.rs       零依赖 RFC 1950/1951 Zlib/DEFLATE 解压器、RC4 与 IEEE CRC32
    ├── objvm.rs         腾讯 ACE ObjVM 纯静态提取、__ff_<id> 宿主映射与原生 ARM64 ELF 重编译器
    ├── tp_unpack.rs     TP 寄生壳流式纯静态脱壳器、纯 Rust FIPS-197 AES-128/256 与 UE4 Pak 审计器
    ├── qjbc.rs          QuickJS (QJBC v12) 字节码纯静态解析、表达式栈 JS 反编译器与安全审计器
    ├── strings.rs       ACE 100-decryptor 字符串池静态识别与校验解密
    ├── tprt_strings.rs  libtprt 100-handler 串池跨版本自动定位与 CSEL/栈槽/数组传播解密
    ├── themis.rs        TapTap/XD Themis 反转异或串池、Packer 内联串解密与内嵌 DEX 提取
    ├── tp_assets.rs     assets/__tp* 与 tpginf.dat 离线壳配置、Base36/RC4 与完整性表解码
    ├── detect.rs        8 大维度安全检测功能函数自动扫描、分类、JSON/MD 与 IDA 9.x 脚本生成
    ├── devirt.rs        VM / CFF / Trampoline 热点扫描与函数特征分类
    ├── vm_lift.rs       解密 handler 代数步进 / pfn 数组 / mUTiVmP opcode 与伪 C 提升
    ├── mutivmp_lift.rs  NetEase mUTiVmP .dat 容器双层 RC4+Zlib 脱壳、内嵌 DEX 解析与伪 C 反编译
    ├── cfg.rs           控制流平坦化 (CFF) 恢复与 Graphviz DOT 导出
    ├── deflat_patch.rs  OLLVM BCF 不透明谓词折叠与嵌套安全 CFF 去平坦化原位补丁
    ├── secsdk.rs        NetEase mUTiVmP 256-opcode 跳转表静态分析
    ├── qimei.rs         QIMEI 滚动 XOR 解密、24B/32B RegisterNatives 与完整 ARM64 SVC 扫描
    ├── binobf.rs        跨块 Worklist SCCP 间跳/switch 求解、EOF/双臂跳板段与原位补丁
    ├── unicorn_ffi.rs   跨平台零依赖 Unicorn Engine 2.x 动态库 FFI 加载器
    ├── emu.rs           纯 Rust ARM64 ELF 模拟器（VFS / JNI / SVC / 线程虚表解析 / mmap JIT 转储）
    └── pipeline.rs      4 阶段全自动恢复流水线（集成 TP 静态脱壳 + ObjVM 重建 + Unicorn 门控补丁）
```

## 快速开始

### 1. 编译单文件二进制

需要 Rust 1.70+：

```bash
git clone https://github.com/your-org/tersafe-re.git
cd tersafe-re
cargo test --locked
cargo build --release --locked
```

输出产物：`target/release/tersafe-re`（Windows 为 `target/release/tersafe-re.exe`）。

### 2. 可选动态模拟环境

所有纯静态分析、脱壳、反虚拟化重编译、QuickJS 反编译、字符串解密、检测函数扫描与静态补丁能力开箱即用。如需启用 `emu` 与 `auto-recover` 中的 Unicorn 动态门控，请确保系统中存在 Unicorn Engine 2.x 动态库（`unicorn.dll` / `libunicorn.so.2` / `libunicorn.dylib`），然后运行：

```bash
./target/release/tersafe-re emu-check
```

## CLI 命令参考（26 个子命令）

### 静态脱壳、反虚拟化重建、字节码反编译、检测扫描与补丁（无需动态库）

| 命令 | 说明 |
|---|---|
| `tersafe-re objvm-unpack <so> --out-dir <dir>` | **纯静态**提取并解密 `libtersafe.so` 内嵌 `ObjVM` (`vm_main` / `vm_r4` / `vm_x_task` + `cloud_feature.xml`)，映射宿主 `__ff_<id>` 表并重编译为可直接 IDA Hex-Rays `F5` 的原生 ARM64 `.so` |
| `tersafe-re tp-unpack <so\|apk_dir> --out-dir <dir> [--pak-obb <main.obb.png>] [--aes-key <64hex>] [--skip-large-mb <mb>] [--out <md>]` | **纯静态**流式脱壳 TP 寄生保护 ELF（`AES-128-CBC` + XOR `.rodata` 解密、`DIS12IMP` 导入归位、`ENC12IAI` 构造器恢复）并静态审计/解密 `main.obb.png` 内全部 UE4 `.pak` v11 |
| `tersafe-re qjbc-decompile <qjbc_file\|dir> --out-dir <dir> [--emit-asm] [--out <md>]` | **纯静态**反编译 QuickJS (`QJBC v12`) 字节码模块为结构化 JavaScript 伪代码，恢复 Webpack TS 模块路径并输出安全审计报告 |
| `tersafe-re info <elf>` | 输出 ELF64 节信息、香农熵、FDE 与 `.init_array` |
| `tersafe-re symbols <elf> [--out <md>]` | 导出定义符号、对象与导入符号清单 |
| `tersafe-re scan-vm <elf>` | 扫描 `BR`/`BLR`/`SVC`/`NZCV` 密度与 4KB 热点窗口 |
| `tersafe-re decrypt-strings <elf> [--out <txt>]` | 静态解密 ACE 100-decryptor 字符串池 |
| `tersafe-re tprt-strings <so> [--out <txt>] [--disp <va>] [--pool <va>] [--cache <va>] [--table <va>]` | 纯 Rust 静态解密 `libtprt` 100-handler 滚加 XOR 字符串池（零参数跨版本自动定位） |
| `tersafe-re themis-strings <so> [--out <txt>]` | 静态解密 `Themis` / `ThemisLite` 反转异或串池、Packer 内联串并提取内嵌隐藏 DEX |
| `tersafe-re tp-assets <assets_or_apk_dir> [--apk-dir <dir>] [--out <md>]` | 离线解码 `tpginf.dat`、`__tpsinfo.t.p.sin`、`__tpinfo.tsd/.tsc/.tsa/.tp` 与 `__tpcfinfo.tsa` |
| `tersafe-re secsdk-unpack <dat\|apk_or_assets_dir> --out-dir <dir>` | 双层 RC4 + Zlib 脱壳 `mUTiVmP` `.dat` 容器，提取内嵌 DEX 并将全部虚拟化方法反编译为伪 C 代码 |
| `tersafe-re detect-scan <elf> [--out-md <md>] [--out-ida <py>] [--out-json <json>]` | 跨串池 + `.data` XOR + `SVC #0` + PLT 自动扫描并分类 8 大检测类别，导出报告与 IDA 9.x 标注脚本 |
| `tersafe-re vm-funcs <elf> [--named-only] [--out <md>]` | 分类并导出疑似 VM/CFF/跳表函数 |
| `tersafe-re vm-lift [--tprt <so>] [--secsdk <so>] [--secsdk-dat <dat>] [--out <txt>]` | 提取解密表代数步进、函数指针表分类、`mUTiVmP` opcode 语义 IR 与 `.dat` 全方法伪 C 提升 |
| `tersafe-re devirt <elf> --va <addr> [--out <txt>]` | 对单个函数执行静态反虚拟化剖析 |
| `tersafe-re deflatten <elf> --va <addr> [--out <txt>] [--dot <file.dot>]` | 恢复 CFF 控制流并可选导出 Graphviz DOT |
| `tersafe-re deflat-patch <so> --out <patched.so>` | 执行 OLLVM 不透明谓词折叠与 CFF 去平坦化二进制补丁 |
| `tersafe-re export-named <elf> --out <md>` | 导出完整命名函数表（导出/导入/FDE/构造器/直调 SVC） |
| `tersafe-re secsdk-vmp <elf> [--jtable <va>] [--funcs-out <md>] [--out <md>]` | 分析 NetEase `mUTiVmP` 256-opcode 跳转表 |
| `tersafe-re qimei-analyze <elf> [--pool <va>] [--jni-table <va>] [--funcs-out <md>] [--out <md>]` | 分析 QIMEI 滚动 XOR 字符串、JNI 表与直调 SVC |
| `tersafe-re binobf-scan <elf> [--out <md>]` | 扫描 `ADD/SUB+BR` 特征与直调 `SVC #0` |
| `tersafe-re binobf-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]` | 跨块 Worklist SCCP 间接跳转求解、IDAPython 脚本与原位/双臂跳板补丁 |
| `tersafe-re jpt-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]` | `binobf-recover` 的语义别名，专用于 `.data` JPT 跳表还原 |

### 动态 Unicorn FFI 与自动化流水线

| 命令 | 说明 |
|---|---|
| `tersafe-re emu-check [--unicorn-lib <path>]` | 检测并打印原生 Unicorn Engine 2.x 动态库版本与路径 |
| `tersafe-re emu <so> [--deep] [--pkg <name>] [--assets-dir <dir>] [--dump-jit <dir>] [--run-threads]` | 执行 `.init_array` 与 `JNI_OnLoad`；解析后台线程 C++ 虚表真实入口并导出 `mmap`/JIT 内存快照 |
| `tersafe-re auto-recover <so\|dir> --out-dir <dir> [--cache-dir <dir>] [--only <list>] [--skip-patch]` | 4 阶段全自动恢复流水线（TP 静态脱壳 + ObjVM 原生重建 + 检测扫描 -> 动态自省 -> Unicorn 门控补丁 -> JSON/MD/IDA 输出） |

## 常用示例

```bash
# 纯静态提取并重编译 libtersafe.so 内全部 ObjVM 虚拟机载荷为可 IDA F5 的原生 ARM64 .so
tersafe-re objvm-unpack ./libs/libtersafe.so --out-dir ./out/objvm_static

# 纯静态脱壳 APK 内全部 TP 寄生保护 ELF (含 500MB+ libUE4.so) 并审计 main.obb.png UE4 Pak v11
tersafe-re tp-unpack ./apk_unpacked_dir --out-dir ./out/tp_unpacked

# 纯静态反编译 assets/msdkpix/ 全部 QuickJS QJBC v12 字节码模块为可读 JS + 安全审计报告
tersafe-re qjbc-decompile ./apk_unpacked_dir/assets/msdkpix --out-dir ./out/msdkpix_js

# 一键全自动分析与门控补丁（输出 JSON 清单、Markdown 汇总与 IDA 9.x 脚本）
tersafe-re auto-recover ./libs --out-dir ./out --cache-dir ./patched
```

## 开源许可

MIT License — 详见 [LICENSE](LICENSE)。
