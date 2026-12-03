# Sea Tool — 电子数据只读检验勘验与 TB 级 MCP 取证平台

基于 **Rust + Slint 1.18.1 (`fluent-light`)** 构建的原生桌面电子数据检验与本地 MCP 取证分析平台，面向涉案存储介质提供只读隔离勘验、单趟流式哈希与全盘特征索引、多分区深度文件系统与未分配空间恢复、11 源超时间线分析、密码学防篡改审计链及本地受控 `seatool-mcp` 工具服务。

## 核心技术架构（P0 / P1 / P2）

### 1. P0 多容器只读块设备与单趟流式流水线
- **统一块设备抽象 (`VirtualBlockDevice`)**：原生支持 **RAW/dd/512/4Kn**、**Fixed/Dynamic/Differencing VHD**（Footer/Header 验证与父链映射）、**64 TiB 稀疏 VHDX**（64-bit BAT + 只读内存 `"loge"` 日志回放，零磁盘写回）、**EnCase E01 / Ex01**（zlib chunk + 索引偏移缓存），并扩展支持 **BitLocker (`bitlocker.rs`)**、**跨盘复合卷 / LVM2 / RAID 池 (`composite.rs`, `pool.rs`)**、**逻辑归档 (`logical_zip.rs`)** 与 **内存转储镜像 (`memory_raw.rs`)**。
- **单趟 4 MiB 流式流水线 (`run_single_pass_pipeline`)**：单次顺序 I/O 同步完成全盘 **SHA-256 + MD5 + BLAKE3** 三哈希校验、候选 DBR 扇区采集与 **64 KiB 跨块重叠去重 (`BoundaryDeduplicator`)** 原始串 IOC 扫描。配合 `SinglePassPageCache` 页缓存复用，`DRF2024.vhd` 实盘装载核态 `ReadOps < 200`、总读盘放大比 `<= 1.05x`。
- **只读与写隔离铁律**：严格通过只读打开、设备物理磁盘拦截（记 `ISOLATION_BLOCK`）与工作区隔离保障检材零修改。

### 2. P1 TB 级 SQLite WAL / FTS5 索引与 Slint 原生虚拟滚动
- **零内存全量拷贝 (`PagedSqliteIndex` + `PagedSqliteFileModel`)**：案件索引持久化至 `case_index.db`（WAL 模式 + PRAGMA 调优 + `fts5` trigram 子串检索引擎）。UI 列表固定按 **128 行/页、最多 24 页 LRU、8,192 行稀疏键集锚点** 懒加载翻页，支持 `150 ms` 搜索防抖与 `rusqlite::InterruptHandle` 陈旧查询抢占取消，百万行工况常驻内存可控且首屏 `< 50 ms`。
- **4 KB 任意偏移懒加载查看器**：文件详情支持 `上一页 4KB / 下一页 4KB` 十六进制与可视化串窗口分页，按需直接经由缓存 `VirtualBlockDevice` 读取，不加载大文件全文。

### 3. 深度文件系统勘验、雕刻恢复与规则研判
- **多分区全盘勘验与虚像 DBR 重定位**：支持单盘多分区自动联合扫描（如 FAT32 + NTFS），并支持正常多分区盘与受损引导盘的交互式虚拟 DBR 切换与恢复。
- **深度取证语义**：解析 **NTFS `$I30` 索引 Slack、`$LogFile` (`RSTR/RCRD`)、`$UsnJrnl`、`$Recycle.Bin` (`$I`)、Timestomping 双时间戳对抗** 与 **FAT32 长/短文件名还原、删除簇再分配屏蔽与 UTC+8→UTC 时间归一化**；额外覆盖 **exFAT、EXT4、LVM2 (`lvm2.rs`)、OpenZFS (`zfs.rs`，含 vdev/LZ4 MOS/SPA History)** 及 **嵌入式只读文件系统 (`embedded_ro.rs`：SquashFS/UBIFS/JFFS2/CramFS)** 只读解析。
- **二进制/数据库/IoT 工件深度解析 (`parsers/binary_inspect.rs`)**：支持 **SQLite 3 删除记录与 freeblock 恢复**、**BoltDB / bbolt (`0xED0CDAED`)** 键值页解析，以及 **ESP32 LittleFS v2 / NVS** 分区提取分析。
- **全盘位图掩码雕刻 (`carver`)**：基于 `DiskAllocationMap` 仅扫描未分配簇（杜绝 `$UpCase` 等系统元文件误雕刻），覆盖 **OLE2/DOC、OOXML/ZIP、JPEG、PNG、GIF (`GIF87a`/`GIF89a`)、PDF、SQLite 3、PE/EXE** 8 类文件魔数与边界校验。
- **TOML/YARA 规则引擎 (`RulesEngine`) 与容器深扫 (`container_scan`)**：内嵌标准规则与结构化校验器（**Luhn 银行卡、中国身份证 18 位校验码、手机号、RFC IP/邮箱/URL 及 XML 命名空间噪声剔除**），支持 ZIP/OOXML/OLE2 二进制文档提取分析。
- **11 源超级时间线与密码学审计链**：融合 `FS_MACB`、`NTFS $UsnJrnl`、`$LogFile`、`$Recycle.Bin`、`Registry Hive (SYSTEM/SAM/NTUSER.DAT)`、`Windows EVTX`（含 `SYSTEM\TimeZoneInformation\Bias` 自动时区感知）、`Linux 日志`、`EXIF 元数据`、`浏览器历史`、`Windows LNK` 与 `Windows Prefetch`，提供 **MAD 异常突发簇检测**、原生 Slint 突发柱状图、**TSK Bodyfile v3** 导出及 **SHA-256 哈希链 + 可选 Ed25519 签名（支持 Windows DPAPI 私钥保护与 `04 报告`“一键验真”）**。

### 4. P2 桌面嵌入式本地 MCP 服务与 AI 执行实时方向监控 (`SeaTool.exe` + `seatool-mcp`)
- **桌面原生内嵌 + 双传输/桥接兼容**：`SeaTool.exe` 内置 `127.0.0.1:<port>`（默认 `8787`）Streamable HTTP + live SSE 取证服务（`05 MCP` 页面一键启停、自动随软件启动、工作区与当前打开案件实时同步）；同时保留独立 `seatool-mcp` 的 `--stdio`、`--http` 及 `--bridge http://127.0.0.1:<port>/mcp`（推荐通过 `SEATOOL_MCP_TOKEN` 环境变量传递令牌，亦兼容 `--token`）桥接模式，支持 JSON-RPC 批处理、按会话隔离的 SSE `notifications/progress` 进度流与会话超时回收，让 Claude Desktop / Cursor 等客户端均可穿透同一受控网关接入。
- **AI 执行大致方向实时可视化**：将每一次工具调用、资源读取、流式进度通知（`notifications/progress`）与安全拦截映射为 **5 阶段取证罗盘**（`01 案件定位` → `02 卷结构探查` → `03 文件勘验` → `04 线索与验真` → `05 报告固定`）、压缩宏观轨迹、200 条有界实时执行流及单步语义检查器（支持一键定位至目标文件/卷结构/报告），并在 `01–04` 阶段顶部与底部提供不打断视线的实时 AI 方向胶囊与 HUD 状态条；AI 追加的批注会即时同步至 `03 文件` 详情栏与 `04 报告` 审计表。
- **40 个取证工具、16 类资源（1 静态 + 15 模板）与 5 套研判提示词**：
  - **工具目录（均具备完整 `inputSchema` 字段描述、`outputSchema`、`annotations` 与统一 `limit`/`cursor`/`max_bytes`/`response_format` 预算保护）**：
    - 多来源案件管理与入库：`seatool_create_case`、`seatool_register_evidence_source`、`seatool_ingest_source`、`seatool_list_cases`、`seatool_list_sources`、`seatool_get_source_detail`
    - 卷结构与原始字节检索：`seatool_get_volume_analysis`、`seatool_read_sector_window`、`seatool_virtual_dbr_preview`、`seatool_parse_sector_template`、`seatool_search_raw_bytes`
    - 文件与目录勘验：`seatool_list_dir_tree`、`seatool_list_files`、`seatool_read_file_window`、`seatool_list_carved_hits`、`seatool_read_carved_window`
    - 线索、主机工件、跨源关联与时间线：`seatool_query_iocs`、`seatool_correlate_iocs`、`seatool_correlate_hashes`、`seatool_query_timeline`、`seatool_get_host_artifacts`、`seatool_scan_rules`、`seatool_check_egress_dlp`
    - 证据图谱与标注：`seatool_add_bookmark`、`seatool_add_evidence_edge`、`seatool_get_evidence_graph`、`seatool_append_file_annotation`、`seatool_pin_finding`、`seatool_list_findings`
    - 工件细查：`seatool_query_sqlite`、`seatool_search_text`、`seatool_inspect_pcap`
    - 验真、审计与沙箱导出：`seatool_verify_evidence_integrity`、`seatool_query_audit_log`、`seatool_generate_report_preview`、`seatool_export_isolated_copy`、`seatool_export_carved_hit`、`seatool_export_raw_range`、`seatool_export_raw_image`、`seatool_export_markdown_report`
  - **资源与模板**：静态 `forensic://cases`，以及 `meta` / `volume` / `audit-log` / `report.md` / `file/{file_id}/metadata` / `file/{file_id}/window` / `iocs/summary` / `timeline` / `carved` / `artifacts` / `graph` / `sources` / `sources/{source_id}` / `correlations/iocs` / `correlations/hashes` 15 个参数化模板。
  - **研判提示词**：`forensic_triage_boot_and_fs`、`forensic_deleted_and_ads_hunt`、`forensic_ioc_and_exfil_correlation`、`forensic_court_ready_md_review`、`forensic_multi_source_correlation`。
- **安全纵深防御与错误/限流策略**：
  - 传输安全：严格绑定 `127.0.0.1`、强制 `Host` 白名单、存在 `Origin` 时强制本地来源校验（非本地 `403`）、256-bit Bearer `401` 常量时间鉴权、支持 `SEATOOL_MCP_TOKEN` 环境变量并脱敏日志输出。
  - 数据防注入与防泄密：集成 **5 层非信任文本净化 + Unicode RLO/Tag 剥离 + 随机 Nonce 围栏**、窗口 **Hex 与 ASCII 双列同步 PII 脱敏**（默认 `masked`，`raw` 需显式 `--allow-raw-pii`）、以及 **4 级 Egress DLP 外发阻断 (`seatool_check_egress_dlp` / `EGRESS_DLP_BLOCK`)**。
  - 预算与错误模型：所有列表工具受 `limit (1..=100)` 与 `max_bytes (2048..=131072)` 双重字节预算约束；文件窗口上限 `32768 B`、扇区窗口上限 `32` 扇区、雕复窗口上限 `16384 B`、隔离导出上限 `256 MB` 且需显式 `human_approved=true`；业务/策略错误统一返回 MCP `isError: true` 并附带 `error_code`（`-32001..-32016`）与可操作 `recovery_hint`。
  - 评测集：提供 10 道独立只读多跳取证评测题（`tests/mcp_evaluation.xml`）及多来源跨盘关联评测集（`tests/mcp_multi_source_evaluation.xml`）。

## 仓库目录结构

- `src/main.rs`：Slint 原生桌面端主入口、`PagedSqliteFileModel` 虚拟滚动、150 ms 搜索防抖与后台流水线调度
- `src/lib.rs`：`load_and_analyze_evidence` 单趟集成流水线、`relocate_virtual_dbr`、`PagedSqliteIndex`
- `src/ingest_queue.rs`：多来源案件队列化并发安全入库调度器与每案件串行互斥锁
- `src/bin/seatool_mcp.rs`：`seatool-mcp` 无头取证 MCP 服务二进制入口
- `src/block_dev/`：`VirtualBlockDevice` 及 RAW / VHD / VHDX / E01-Ex01 / BitLocker / Composite / Pool / LogicalZip / MemoryRaw 只读容器实现
- `src/pipeline.rs`：单趟 4 MiB 流式三哈希、候选 DBR 采集与 64 KiB 跨边界 IOC 去重
- `src/fs/`、`src/fs_scanner.rs`、`src/sector_probe.rs`：MBR/GPT/DBR 探针及 FAT/NTFS/exFAT/EXT4/LVM2/OpenZFS/嵌入式只读文件系统深度恢复解析器
- `src/carver.rs`、`src/container_scan.rs`：`DiskAllocationMap` 掩码雕刻与办公文档/压缩包解析
- `src/parsers/`、`src/timeline.rs`：Registry Hive / EVTX / SQLite/BoltDB/ESP32 二进制工件解析与 11 源超时间线 MAD 突发分析 / Bodyfile 导出
- `src/rules_engine.rs`、`src/strings_ioc.rs`：TOML/YARA 规则引擎、6 类校验器、PII 脱敏与 4 KB 串/Hex 提取
- `src/case_sqlite.rs`、`src/case_store.rs`、`src/audit_logger.rs`、`src/md_reporter.rs`：SQLite WAL/FTS5 索引、案件沙箱、SHA-256/Ed25519 审计链及 Markdown/CSV 报告生成
- `src/mcp/`：MCP Schema、Dispatcher Handlers、嵌入式运行时管理 (`runtime.rs`)、Stdio→HTTP 桥接 (`bridge.rs`)、5 阶段语义遥测 (`telemetry.rs`)、5 层提示注入防御/游标签名、Axum HTTP/SSE 传输与 Egress DLP 网关
- `ui/`：Slint `=1.18.1` (`fluent-light`) 界面视图 (`theme_widgets.slint`, `main_window.slint`, `stage_case.slint`, `stage_struct.slint`, `stage_files.slint`, `stage_report.slint`, `stage_mcp.slint`)
- `scripts/build.ps1`：支持 `SEA_TOOL_BUILD_SLOT` 隔离构建的工作区编译、测试、Smoke 验收与打包脚本
- `tests/`：`forensic_acceptance.rs`、`upgrade_verification.rs`、`p0_p1_verification.rs` 与 `multi_source_upgrade.rs` 端到端取证及回归验证套件

## 构建、验收与运行

```powershell
# 使用独立编译槽检查 / 构建 / 全量测试 / 冒烟测试 / 发布打包
$env:SEA_TOOL_BUILD_SLOT = 'bp'
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 check
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 smoke
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 package

# 启动本地 MCP Server（stdio / 严格回环 HTTP / 通过 SEATOOL_MCP_TOKEN 桥接至已运行的 SeaTool.exe）
.\dist\seatool-mcp.exe --workspace <cases_dir> --stdio
$env:SEATOOL_MCP_TOKEN = '<bearer_token>'
.\dist\seatool-mcp.exe --workspace <cases_dir> --http 127.0.0.1:8787
.\dist\seatool-mcp.exe --bridge http://127.0.0.1:8787/mcp
```

### MCP 典型调用示例（JSON-RPC 2.0）

```json
// 1. 分页列出案件并输出紧凑 Markdown 表格
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"seatool_list_cases","arguments":{"limit":20,"response_format":"markdown"}}}

// 2. 检索含敏感线索的文件并按偏移读取脱敏窗口
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seatool_list_files","arguments":{"case_id":"001-DiskCase","filter_pill":"has_iocs","limit":25,"max_bytes":32768}}}

// 3. 外发威胁情报前执行 4 级 Egress DLP 校验（内网/PII 自动阻断并记入审计链）
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"seatool_check_egress_dlp","arguments":{"case_id":"001-DiskCase","target":"virustotal","payload":"198.51.100.42"}}}
```

Windows 的 `package` 命令在项目根目录生成课程源码包 `2024080903010_徐海洋_ForensicTool.zip`，在 `dist\SeaTool-Windows-x64.zip` 生成可运行的便携包。解压便携包后可直接启动 `SeaTool.exe` 或配置同目录下的 `seatool-mcp.exe`。构建机上的案件、检材及本地配置不随包分发。


## 课程验收与复核

| 课程环节 | 可复核的结果 |
| --- | --- |
| 新建、重开案件 | 案件元数据记录编号、人员、对象和创建时间，各案件使用独立目录。 |
| 只读加载 RAW | 从案件目录外加载镜像，在卷结构页查看分区起点和文件系统。需要独立解析结果时启用下述 Sleuth Kit 检查。 |
| 固定与复核 | 保存原始镜像的流式 SHA-256。延迟计算的来源第一次计算用于建立基线，再次读取才产生一致或不一致结论。 |
| 浏览文件 | 在文件页选择目录、按扩展名筛选，核对文件名、长度和修改、访问、创建时间。 |
| 导出副本 | 选中文件导出到案件的 exports 目录。用独立哈希或已知内容比对副本，再检查审计记录。 |
| 审计 | 在报告页查看案件操作记录、操作人、时间、对象与结果，并验证审计链。 |
| Markdown 报告 | 导出后打开 .md，核对案件信息、哈希及复核结论、文件与日志摘要、签名栏。 |

需要按课程要求实际调用 Sleuth Kit 时，解压官方 Windows 工具包，将环境变量设为含 mmls.exe、fsstat.exe 的 bin 目录，再从同一 PowerShell 启动桌面程序或 MCP。两个程序均从该目录直接调用工具。单文件 .dd、.raw、.img 入库后，桌面卷结构参数和 MCP 的 seatool_get_volume_analysis 会同时提供 mmls 分区摘要、fsstat 活动卷文件系统类型。未配置时使用内置解析器。外部工具未识别镜像或超时时会在参数中标明。[Sleuth Kit 官方下载](https://www.sleuthkit.org/sleuthkit/download.php)

```powershell
$env:SEATOOL_TSK_BIN = 'D:\Tools\sleuthkit\bin'
.\dist\SeaTool.exe
```

应用层只读和目录隔离可用原件前后哈希及归档内容复核。课程演示如要求案件库与检材分属不同物理介质，需在部署时分别选择存储设备。应用本身不能代替硬件写保护。
