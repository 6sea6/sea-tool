# Sea Tool — 电子数据只读检验勘验与 TB 级 MCP 取证平台

基于 **Rust + Slint 1.18.1 (`fluent-light`)** 构建的原生桌面电子数据检验与本地 MCP 取证分析平台，面向涉案存储介质提供只读隔离勘验、单趟流式哈希与全盘特征索引、多分区深度文件系统与未分配空间恢复、6 源超时间线分析、密码学防篡改审计链及本地受控 `seatool-mcp` 工具服务。

## 核心技术架构（P0 / P1 / P2）

### 1. P0 多容器只读块设备与单趟流式流水线
- **统一块设备抽象 (`VirtualBlockDevice`)**：原生支持 **RAW/dd/512/4Kn**、**Fixed/Dynamic/Differencing VHD**（Footer/Header 验证与父链映射）、**64 TiB 稀疏 VHDX**（64-bit BAT + 只读内存 `"loge"` 日志回放，零磁盘写回）、**EnCase E01 / Ex01**（zlib chunk + 索引偏移缓存）。
- **单趟 4 MiB 流式流水线 (`run_single_pass_pipeline`)**：单次顺序 I/O 同步完成全盘 **SHA-256 + MD5 + BLAKE3** 三哈希校验、候选 DBR 扇区采集与 **64 KiB 跨块重叠去重 (`BoundaryDeduplicator`)** 原始串 IOC 扫描。配合 `SinglePassPageCache` 页缓存复用，`DRF2024.vhd` 实盘装载核态 `ReadOps < 200`、总读盘放大比 `<= 1.05x`。
- **只读与写隔离铁律**：严格通过只读打开、设备物理磁盘拦截（记 `ISOLATION_BLOCK`）与工作区隔离保障检材零修改。

### 2. P1 TB 级 SQLite WAL / FTS5 索引与 Slint 原生虚拟滚动
- **零内存全量拷贝 (`PagedSqliteIndex` + `PagedSqliteFileModel`)**：案件索引持久化至 `case_index.db`（WAL 模式 + PRAGMA 调优 + `fts5` trigram 子串检索引擎）。UI 列表固定按 **128 行/页、最多 24 页 LRU、8,192 行稀疏键集锚点** 懒加载翻页，支持 `150 ms` 搜索防抖与 `rusqlite::InterruptHandle` 陈旧查询抢占取消，百万行工况常驻内存可控且首屏 `< 50 ms`。
- **4 KB 任意偏移懒加载查看器**：文件详情支持 `上一页 4KB / 下一页 4KB` 十六进制与可视化串窗口分页，按需直接经由缓存 `VirtualBlockDevice` 读取，不加载大文件全文。

### 3. 深度文件系统勘验、雕刻恢复与规则研判
- **多分区全盘勘验与虚像 DBR 重定位**：支持单盘多分区自动联合扫描（如 FAT32 + NTFS），并支持正常多分区盘与受损引导盘的交互式虚拟 DBR 切换与恢复。
- **深度取证语义**：解析 **NTFS `$I30` 索引 Slack、`$LogFile` (`RSTR/RCRD`)、`$UsnJrnl`、`$Recycle.Bin` (`$I`)、Timestomping 双时间戳对抗** 与 **FAT32 长/短文件名还原、删除簇再分配屏蔽与 UTC+8→UTC 时间归一化**；额外覆盖 exFAT 与 EXT4 只读解析。
- **全盘位图掩码雕刻 (`carver`)**：基于 `DiskAllocationMap` 仅扫描未分配簇（杜绝 `$UpCase` 等系统元文件误雕刻），覆盖 **OLE2/DOC、OOXML/ZIP、JPEG、PNG、PDF、SQLite3、GIF** 7 类文件魔数与边界校验。
- **TOML/YARA 规则引擎 (`RulesEngine`) 与容器深扫 (`container_scan`)**：内嵌标准规则与结构化校验器（**Luhn 银行卡、中国身份证 18 位校验码、手机号、RFC IP/邮箱/URL 及 XML 命名空间噪声剔除**），支持 ZIP/OOXML/OLE2 二进制文档提取分析。
- **6 源超级时间线与密码学审计链**：融合 `FS MAC`、`NTFS $UsnJrnl`、`$LogFile`、`$Recycle.Bin`、`Registry Hive (SYSTEM/SAM/NTUSER.DAT)`、`Windows EVTX`（含 `SYSTEM\TimeZoneInformation\Bias` 自动时区感知），提供 **MAD 异常突发簇检测**、原生 Slint 突发柱状图、**TSK Bodyfile v3** 导出及 **SHA-256 哈希链 + 可选 Ed25519 签名（`04 报告` 支持“一键验真”）**。

### 4. P2 本地受控取证 MCP 服务 (`seatool-mcp`)
- **双传输兼容**：完整实现 JSON-RPC 2.0 规范，支持 `--stdio` 与强制 `127.0.0.1:<port>` 的 Streamable HTTP + live SSE 传输（拒绝 `0.0.0.0`/非本地地址、强制 `Host`/`Origin` `403` 防 DNS 重绑定、256-bit Bearer `401` 常量时间鉴权）。
- **12 个取证工具与安全纵深防御**：涵盖案件浏览、分区分析、游标分页检索（HMAC-SHA256 防篡改 `-32004` 与快照代次失效 `-32005`）、窗口读取、IOC 查询、虚像 DBR 预览、完整性复核、报告生成（严禁 `.html/.htm` `-32015`）及安全隔离导出（严格沙箱与防路径穿越 `-32016`）；集成 **5 层非信任文本净化 + Unicode RLO/Tag 剥离**、窗口 PII 同步脱敏、以及 **4 级 Egress DLP 外发阻断 (`EGRESS_DLP_BLOCK`)**。

## 仓库目录结构

- `src/main.rs`：Slint 原生桌面端主入口、`PagedSqliteFileModel` 虚拟滚动、150 ms 搜索防抖与后台流水线调度
- `src/lib.rs`：`load_and_analyze_evidence` 单趟集成流水线、`relocate_virtual_dbr`、`PagedSqliteIndex`
- `src/bin/seatool_mcp.rs`：`seatool-mcp` 无头取证 MCP 服务二进制入口
- `src/block_dev/`：`VirtualBlockDevice` 及 RAW / VHD / VHDX / E01-Ex01 只读容器实现
- `src/pipeline.rs`：单趟 4 MiB 流式三哈希、候选 DBR 采集与 64 KiB 跨边界 IOC 去重
- `src/fs/`、`src/fs_scanner.rs`、`src/sector_probe.rs`：MBR/GPT/DBR 探针及 FAT/NTFS/exFAT/EXT4 深度恢复解析器
- `src/carver.rs`、`src/container_scan.rs`：`DiskAllocationMap` 掩码雕刻与办公文档/压缩包解析
- `src/parsers/`、`src/timeline.rs`：Registry Hive / EVTX 解析与 6 源超时间线 MAD 突发分析 / Bodyfile 导出
- `src/rules_engine.rs`、`src/strings_ioc.rs`：TOML/YARA 规则引擎、6 类校验器、PII 脱敏与 4 KB 串/Hex 提取
- `src/case_sqlite.rs`、`src/case_store.rs`、`src/audit_logger.rs`、`src/md_reporter.rs`：SQLite WAL/FTS5 索引、案件沙箱、SHA-256/Ed25519 审计链及 Markdown/CSV 报告生成
- `src/mcp/`：MCP Schema、Dispatcher Handlers、5 层提示注入防御/游标签名、Axum HTTP/SSE 传输与 Egress DLP 网关
- `ui/`：Slint `=1.18.1` (`fluent-light`) 界面视图 (`theme_widgets.slint`, `main_window.slint`, `stage_*.slint`)
- `scripts/build.ps1`：支持 `SEA_TOOL_BUILD_SLOT` 隔离构建的工作区编译、测试、Smoke 验收与打包脚本
- `tests/`：`forensic_acceptance.rs` 与 `upgrade_verification.rs` 端到端取证及 P0/P1/P2 验证套件

## 构建、验收与运行

```powershell
# 使用独立编译槽检查 / 构建 / 全量测试 / 冒烟测试 / 发布打包
$env:SEA_TOOL_BUILD_SLOT = 'bp'
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 check
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 smoke
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 package

# 启动本地 MCP Server（stdio 或严格回环 HTTP）
.\dist\seatool-mcp.exe --workspace <cases_dir> --stdio
.\dist\seatool-mcp.exe --workspace <cases_dir> --http 127.0.0.1:8787
```

打包产物位于 `dist\SeaTool.exe`、`dist\seatool-mcp.exe` 及压缩归档包 `2024080903010_徐海洋_ForensicTool.zip`。
