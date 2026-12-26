# tersafe-re
 `已测试游戏：王者荣耀 卡拉彼丘 和平精英 没有云下发的bin or so 的包体 所以没做云下发 后续继续继续测试更多游戏  `
`tersafe-re` 是一个面向 **Android ARM64 ELF 原生库** 的 **纯 Rust 一体化** 逆向分析、字符串解密、反混淆、反虚拟化、检测功能函数扫描、Unicorn 动态模拟与自动化恢复工具。

- **零外部 Rust crate 依赖**（仅使用 Rust 标准库 `std`）
- **零 Python 运行时依赖**（静态分析、解密、补丁、检测函数扫描、IR 提升与动态模拟流水线全部纯 Rust 实现）
- **单二进制交付**，动态模拟模块在运行时按需通过原生 C FFI 加载 `libunicorn` 共享库（静态分析、解密、检测扫描、IR 提升与静态补丁无需任何动态库）

## 版本与变更

当前版本：**`v1.2.0`**（详见 [CHANGELOG.md](CHANGELOG.md)）。

- `v1.2.0` 完成离线全链路自动恢复封顶升级（19 个纯 Rust 模块 / 22 个 CLI 子命令）：
  1. **内置零依赖 RFC 1950/1951 Zlib/DEFLATE 解压器、RC4 与 CRC32（`src/inflate.rs`）**；
  2. **新增 `secsdk-unpack` 与 `vm-lift --secsdk-dat`（`src/mutivmp_lift.rs`）**：双层 RC4 + Zlib 离线脱壳 NetEase `mUTiVmP` `.dat` 虚拟化容器，提取内嵌 `classes_vmp.dex` 常量池并将全部 `SeparatorData` 虚拟化方法字节码流直接反编译为完整伪 C 代码；
  3. **新增 `tp-assets`（`src/tp_assets.rs`）**：离线解码 `tpginf.dat`、`__tpsinfo.t.p.sin`（Base36 异或受保护 SO 清单）、`__tpinfo.tsd`（SHA-256 基线表）、`__tpinfo.tsc`（CRC32 分块表）、`__tpinfo.tsa`（RC4 完整性表）与 `__tpcfinfo.tsa` / `__tpinfo.tp`；
  4. **运行时 `mmap`/JIT 内存快照与后台线程虚表入口深挖（`src/emu.rs`）**：支持 `--dump-jit <dir>` 与 `--run-threads`，自动解引用 C++ `Thread::RunTrampoline` 的 `vtable[2]` 真实业务函数与 `arg+24` 线程名，导出 `.bin` 内存快照与 IDA 9.x 段挂载脚本；
  5. **多路 `switch` 跳表重建、跨块字符串 ID 传播与嵌套 CFF 降级门控（`src/binobf.rs`, `src/tprt_strings.rs`, `src/deflat_patch.rs`, `src/pipeline.rs`）**：生成 Hex-Rays `ida_nalt.switch_info_t` 多分支描述符，支持 `CSEL`/栈槽/`.rodata` ID 表回溯并消灭跨基本块假阳性，支持双层 CFF 寄存器重读保护与无条件边自动降级门控。
- `v1.1.1` 实现 `libtprt` 100-handler 串池与 `g_tprt_pfn_array` 的**跨版本零参数字节码特征自动定位**、修复 `.data` 寄存器变址单字节 XOR 循环静态解密，并将 `detect-scan` 集成至 `auto-recover`。
- `v1.1.0` 新增 `src/detect.rs` 与 `detect-scan` 子命令，支持一键自动识别并分类 8 大类安全检测函数。

## 模块架构

```text
tersafe-re v1.2.0 (Pure Rust, zero crates, zero Python)
└── src/
    ├── main.rs          CLI 入口与 22 个子命令调度
    ├── arm64.rs         AArch64 官方位域解码 (DecodeBitMasks) / 编码 / 条件求值
    ├── elf.rs           ELF64、节表、符号表、PT_LOAD、RELA 与 .eh_frame FDE 解析
    ├── inflate.rs       零依赖 RFC 1950/1951 Zlib/DEFLATE 解压器、RC4 与 IEEE CRC32
    ├── strings.rs       ACE 100-decryptor 字符串池静态识别与校验解密
    ├── tprt_strings.rs  libtprt 100-handler 串池跨版本自动定位与 CSEL/栈槽/数组传播解密
    ├── tp_assets.rs     assets/__tp* 与 tpginf.dat 离线壳配置、Base36/RC4 与完整性表解码
    ├── detect.rs        8 大维度安全检测功能函数自动扫描、分类、JSON/MD 与 IDA 9.x 脚本生成
    ├── devirt.rs        VM / CFF / Trampoline 热点扫描与函数特征分类
    ├── vm_lift.rs       解密 handler 代数步进 / pfn 数组 / mUTiVmP opcode 与伪 C 提升
    ├── mutivmp_lift.rs  NetEase mUTiVmP .dat 容器双层 RC4+Zlib 脱壳、内嵌 DEX 解析与伪 C 反编译
    ├── cfg.rs           控制流平坦化 (CFF) 恢复与 Graphviz DOT 导出
    ├── deflat_patch.rs  OLLVM BCF 不透明谓词折叠与嵌套安全 CFF 去平坦化原位补丁
    ├── secsdk.rs        NetEase mUTiVmP 256-opcode 跳转表静态分析
    ├── qimei.rs         QIMEI 滚动 XOR 解密、24B/32B RegisterNatives 与完整 ARM64 SVC 扫描
    ├── binobf.rs        BINOBF / JPT / 多路 switch 跳表静态求解、switch_info_t 与原位补丁
    ├── unicorn_ffi.rs   跨平台零依赖 Unicorn Engine 2.x 动态库 FFI 加载器
    ├── emu.rs           纯 Rust ARM64 ELF 模拟器（VFS / JNI / SVC / 线程虚表解析 / mmap JIT 转储）
    └── pipeline.rs      4 阶段全自动恢复流水线与内存态逐函数 Unicorn 降级门控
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

静态分析、字符串解密、检测函数扫描、IR 提升、BINOBF/JPT/CFF 补丁等能力开箱即用。如需启用 `emu` 与 `auto-recover` 中的 Unicorn 动态门控，请确保系统中存在 Unicorn Engine 2.x 动态库（`unicorn.dll` / `libunicorn.so.2` / `libunicorn.dylib`），然后运行：

```bash
./target/release/tersafe-re emu-check
```

动态库查找顺序：
1. `--unicorn-lib <path>` 参数
2. 环境变量 `UNICORN_LIB`
3. 可执行文件同级目录
4. 系统库搜索路径与常见 Python `unicorn/lib` 安装目录

## CLI 命令参考（22 个子命令）

### 静态分析、资产脱壳、检测扫描与补丁（无需动态库）

| 命令 | 说明 |
|---|---|
| `tersafe-re info <elf>` | 输出 ELF64 节信息、香农熵、FDE 与 `.init_array` |
| `tersafe-re symbols <elf> [--out <md>]` | 导出定义符号、对象与导入符号清单 |
| `tersafe-re scan-vm <elf>` | 扫描 `BR`/`BLR`/`SVC`/`NZCV` 密度与 4KB 热点窗口 |
| `tersafe-re decrypt-strings <elf> [--out <txt>]` | 静态解密 ACE 100-decryptor 字符串池 |
| `tersafe-re tprt-strings <so> [--out <txt>] [--disp <va>] [--pool <va>] [--cache <va>] [--table <va>]` | 纯 Rust 静态解密 `libtprt` 100-handler 滚加 XOR 字符串池（默认零参数跨版本自动定位 + `CSEL`/栈槽/数组回溯） |
| `tersafe-re tp-assets <assets_or_apk_dir> [--apk-dir <dir>] [--out <md>]` | 离线解码 `tpginf.dat`、`__tpsinfo.t.p.sin`、`__tpinfo.tsd/.tsc/.tsa/.tp` 与 `__tpcfinfo.tsa` |
| `tersafe-re secsdk-unpack <dat\|apk_or_assets_dir> --out-dir <dir>` | 双层 RC4 + Zlib 脱壳 `mUTiVmP` `.dat` 容器，提取内嵌 DEX 并将全部虚拟化方法反编译为伪 C 代码 |
| `tersafe-re detect-scan <elf> [--out-md <md>] [--out-ida <py>] [--out-json <json>] [--tprt-disp <va>] [--tprt-pool <va>] [--tprt-table <va>] [--qimei-pool <va>]` | 跨串池 + `.data` XOR + `SVC #0` + PLT 自动扫描并分类 8 大检测类别，导出报告与 IDA 9.x 标注脚本 |
| `tersafe-re vm-funcs <elf> [--named-only] [--out <md>]` | 分类并导出疑似 VM/CFF/跳表函数 |
| `tersafe-re vm-lift [--tprt <so>] [--tprt-table <va>] [--tprt-pfn <va>] [--secsdk <so>] [--secsdk-table <va>] [--secsdk-dat <dat>] [--out <txt>]` | 提取解密表代数步进、函数指针表分类、`mUTiVmP` opcode 语义 IR 与 `.dat` 全方法伪 C 提升 |
| `tersafe-re devirt <elf> --va <addr> [--out <txt>]` | 对单个函数执行静态反虚拟化剖析 |
| `tersafe-re deflatten <elf> --va <addr> [--out <txt>] [--dot <file.dot>]` | 恢复 CFF 控制流并可选导出 Graphviz DOT |
| `tersafe-re deflat-patch <so> --out <patched.so>` | 执行 OLLVM 不透明谓词折叠与 CFF 去平坦化二进制补丁 |
| `tersafe-re export-named <elf> --out <md>` | 导出完整命名函数表（导出/导入/FDE/构造器/直调 SVC） |
| `tersafe-re secsdk-vmp <elf> [--jtable <va>] [--funcs-out <md>] [--out <md>]` | 分析 NetEase `mUTiVmP` 256-opcode 跳转表 |
| `tersafe-re qimei-analyze <elf> [--pool <va>] [--jni-table <va>] [--funcs-out <md>] [--out <md>]` | 分析 QIMEI 滚动 XOR 字符串、JNI 表与直调 SVC |
| `tersafe-re binobf-scan <elf> [--out <md>]` | 扫描 `ADD/SUB+BR` 特征与直调 `SVC #0` |
| `tersafe-re binobf-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]` | BINOBF / JPT 间接跳转求解、IDAPython 脚本与原位补丁 |
| `tersafe-re jpt-recover <elf> [--out <md>] [--ida <py>] [--patch-out <so>]` | `binobf-recover` 的语义别名，专用于 `.data` JPT 跳表还原 |

### 动态 Unicorn FFI 与自动化流水线

| 命令 | 说明 |
|---|---|
| `tersafe-re emu-check [--unicorn-lib <path>]` | 检测并打印原生 Unicorn Engine 2.x 动态库版本与路径 |
| `tersafe-re emu <so> [--deep] [--pkg <name>] [--assets-dir <dir>] [--dump-jit <dir>] [--run-threads] [--watch <start:end>] [--unicorn-lib <path>]` | 执行 `.init_array` 与 `JNI_OnLoad`；支持解析后台线程 C++ 虚表真实入口、微执行线程并导出 `mmap`/JIT 内存快照与 IDA 段挂载脚本 |
| `tersafe-re auto-recover <so\|dir> --out-dir <dir> [--cache-dir <dir>] [--only <list>] [--skip-patch] [--unicorn-lib <path>]` | 4 阶段全自动恢复流水线（静态分诊 + 检测函数扫描 -> 动态自省 -> 内存态逐函数 Unicorn 门控补丁 -> JSON/MD/IDA 一体化输出） |

## 常用示例

```bash
# 一键全自动分析与门控补丁（输出 JSON 清单、Markdown 汇总与 IDA 脚本）
tersafe-re auto-recover ./libs --out-dir ./out --cache-dir ./patched

# 扫描安全检测功能函数并同时输出报告、JSON 与 IDA 9.x 标注脚本
tersafe-re detect-scan ./libs/libtersafe.so \
  --out-md ./out/detect_tersafe.md \
  --out-json ./out/detect_tersafe.json \
  --out-ida ./out/ida_mark_tersafe.py

# 纯 Rust 静态解密隐藏字符串池与语义 IR 提升
tersafe-re tprt-strings ./libs/libtprt.so --out ./out/tprt_strings.txt
tersafe-re vm-lift --tprt ./libs/libtprt.so --secsdk ./libs/libsecsdk.so --out ./out/vm_ir.txt

# OLLVM 不透明谓词折叠与 CFF 去平坦化补丁
tersafe-re deflat-patch ./libs/libsample.so --out ./patched/libsample_patched.so
```

## 开源许可

MIT License — 详见 [LICENSE](LICENSE)。
