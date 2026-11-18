# Sea Tool — 轻量原生数字取证与数据恢复桌面软件

**Sea Tool** 是基于 Rust 与 [Slint](https://slint.dev/)（`fluent-light` 样式）构建的跨平台原生桌面取证软件，参考司法部行业标准 **SF/T 0146-2023**、**SF/Z JD0400002-2015** 与 **GB/T 29361**，实现四阶段聚焦工作流（`01 案件` → `02 结构` → `03 文件` → `04 报告`）。

## 核心特性与合规红线

1. **纯原生桌面形态**：编译为独立桌面可执行文件，无浏览器/WebView 套壳。
2. **只读证据打开**：`.dd` / `.raw` / `.img` / `.vhd`（Fixed & Dynamic）/ `.E01`（EWF）全部以严格只读句柄打开，绝不向源镜像写入任何字节。
3. **物理隔离拦截**：案件隔离目录独立存储于工作文件夹；加载镜像前执行规范化绝对路径前缀校验，位于案件目录及子目录内的镜像立即阻断并写入 `ISOLATION_BLOCK`（`BLOCKED`）审计日志。
4. **固定 4 MB 分块流式哈希**：采用 `4,194,304` 字节固定缓冲区分块计算并复核 `SHA-256` / `MD5`，内存占用恒定，支持实时进度汇报。
5. **只读追加审计日志**：关键动作以 `append` 模式逐行写入 `audit_log.jsonl`，无删改或清空入口。
6. **纯 Markdown 报告**：仅导出标准 `.md` 六章节取证报告与 `.csv` 全盘文件哈希清单，不提供 HTML 报告导出。

## 工程结构

```text
SeaTool/
├── Cargo.toml
├── build.rs                      # Slint fluent-light 编译配置
├── Makefile                      # 跨平台一键构建、测试与打包入口
├── README.md
├── scripts/
│   ├── build.ps1                 # Windows/MinGW 构建、测试、Smoke 与 ZIP 打包脚本
│   └── gnu_linker.rs             # 中文路径下 MinGW GNU 链接器 ASCII 参数重映射器
├── ui/
│   ├── main_window.slint         # Layout B 主窗口（顶部 34px + 侧轨 62px + 主画布 + 底部 25px）
│   ├── stage_case.slint          # 01 案件（三态渐进状态机）
│   ├── stage_struct.slint        # 02 结构（引导异常重定位 + 扇区分布条 + 裁剪参数表）
│   ├── stage_files.slint         # 03 文件（动态非零筛选胶囊 + 文件表 + 可折叠 310px 详情栏）
│   └── stage_report.slint        # 04 报告（全宽 Markdown 预览与倒序只读审计日志）
├── src/
│   ├── lib.rs
│   ├── main.rs                   # 原生 GUI 入口、异步线程调度与 --smoke-check
│   ├── types.rs                  # 共享数据结构与 BPB 物理扇区换算模型
│   ├── case_store.rs             # 001 递增建案、物理隔离守护与纯文本 JSON 持久化
│   ├── hasher.rs                 # 4 MB 分块流式 SHA-256 / MD5 固定与复核器
│   ├── sector_probe.rs           # RAW/VHD/E01 容器、0x1FE 体检、512B 55AA 扫描与 BPB 核算
│   ├── fs_scanner.rs             # NTFS (已删除/隐藏/ADS) & FAT12/16/32 (0xE5/LFN)、魔数比对、EXIF GPS
│   ├── strings_ioc.rs            # 4 KB Strings/Hex 提取与六类敏感线索确定性正则引擎
│   ├── audit_logger.rs           # 只读追加 audit_log.jsonl 记录器
│   └── md_reporter.rs            # 纯 Markdown (.md) 报告与 CSV 清单导出器
└── tests/
    └── forensic_acceptance.rs    # 物理隔离、五类检材 E2E 验收与异常文件鲁棒性测试
```

## 环境依赖与构建运行

- **Rust 工具链**：Rust `>= 1.92`（Windows MinGW GNU 或 MSVC；Linux / WSL 通用）。
- **可选外部工具**：若系统 `PATH` 中已安装 The Sleuth Kit (`fls`)，状态栏会标识 TSK 可用；未安装时自动使用内置纯 Rust NTFS / FAT / EWF 解析引擎，无需额外运行库即可独立运行。

### Windows (PowerShell / mingw32-make)

```powershell
# 运行单元测试与五类检材端到端验收测试
mingw32-make test
# 或: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 test

# 编译独立发行可执行文件 (输出至 dist/SeaTool.exe)
mingw32-make release

# 启动原生桌面程序
mingw32-make run

# 运行自检 smoke test 并生成交付源码压缩包
mingw32-make smoke
mingw32-make package
```

### Linux / WSL

```bash
make test
make release
./dist/SeaTool
```

## 测试检材操作指南

1. **新建/打开案件（`01 案件`）**：输入取证对象、取证人员并选择工作文件夹路径，点击「创建案件」生成 `<序号>-<对象>` 隔离目录；在右侧列表单击高亮、双击或按 `Enter` 打开已有案件。
2. **加载并固定证据源**：选择位于案件目录之外的 `.vhd` / `.dd` / `.raw` / `.img` / `.E01` 镜像，观察 `4 MB` 流式 `SHA-256` 进度条；可随时在状态 ③ 点击「复核哈希」二次验证整盘一致性。
3. **引导异常排查与备份 DBR 重定位（`02 结构`）**：
   - 面对首扇区 `0x1FE` 抹除镜像（如 `DRF2024.vhd`），程序自动跳转至 `02 结构` 展示红色诊断条并挂载 `#63` 有效分区。
   - 面对格式化空卷镜像（如 `Format-2.vhd`），在顶部「引导扇区」下拉框切换至扫描找回的 `#512` 备份 DBR，即刻在内存中无损重建目录树。
4. **异常筛查与正则提取（`03 文件`）**：使用顶部动态非零筛选胶囊（`敏感线索`、`已删除`、`隐藏`、`ADS流`、`签名不符`、`已标记`）与中英文搜索框定位目标文件；在右侧详情栏查看默认置前的 `Strings` 原文、`Hex`、16 字节魔数比对、EXIF GPS 与六类正则线索，打标后点击「导出副本」隔离提取至 `exports/`。
5. **只读日志与纯 Markdown 报告（`04 报告`）**：切换查看 `Markdown 报告 (.md)` 与倒序 `审计日志`，点击「导出报告 (.md)」生成六章节取证报告至 `reports/`。
