//! In-process embedded MCP HTTP/SSE runtime manager, client configuration builders,
//! and loopback connectivity self-check for the Sea Tool desktop application.

use crate::mcp::handlers::McpServer;
use crate::mcp::http_transport::{
    read_http_body_sync, serve_with_listener_observed, validate_loopback_bind_addr, McpRequestProcessor,
};
use crate::mcp::schema::{
    prompt_definitions, resource_templates, static_resources, tool_definitions, ClientInfo,
    JsonRpcRequest, JsonRpcResponse, JSONRPC_INTERNAL_ERROR, MCP_PROTOCOL_VERSION,
};
use crate::mcp::telemetry::{classify_mcp_request, McpActivityEvent, McpActivityObserver};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct RunningHandle {
    bound_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

/// Manages an embedded `127.0.0.1:<port>` Streamable HTTP + live SSE MCP server inside `SeaTool.exe`.
pub struct EmbeddedMcpManager {
    server: Arc<McpServer>,
    observer: Arc<dyn McpActivityObserver>,
    running: Mutex<Option<RunningHandle>>,
}

impl EmbeddedMcpManager {
    pub fn new(
        workspace_root: PathBuf,
        allow_raw_pii: bool,
        observer: Arc<dyn McpActivityObserver>,
    ) -> Self {
        let server = Arc::new(McpServer::with_observer(
            workspace_root,
            allow_raw_pii,
            Some(Arc::clone(&observer)),
        ));
        Self {
            server,
            observer,
            running: Mutex::new(None),
        }
    }

    pub fn server(&self) -> &Arc<McpServer> {
        &self.server
    }

    pub fn set_workspace_root(&self, root: PathBuf) {
        self.server.set_workspace_root(root);
    }

    pub fn set_active_case_id(&self, case_id: Option<String>) {
        self.server.set_active_case_id(case_id);
    }

    pub fn set_allow_raw_pii(&self, allow: bool) {
        self.server.set_allow_raw_pii(allow);
    }

    pub fn ensure_min_call_id(&self, min_id: u64) {
        self.server.ensure_min_call_id(min_id);
    }

    pub fn is_running(&self) -> bool {
        self.running
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn bound_port(&self) -> Option<u16> {
        self.running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.bound_addr.port()))
    }

    pub fn endpoint_url(&self) -> Option<String> {
        self.running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| format!("http://{}/mcp", h.bound_addr)))
    }

    /// Starts (or restarts) the embedded loopback HTTP/SSE MCP server on `127.0.0.1:<port>`.
    pub fn start(&self, port: u16, bearer_token: String) -> Result<SocketAddr, String> {
        if bearer_token.trim().is_empty() {
            let msg = "Bearer token 不能为空".to_string();
            self.observer.on_event(McpActivityEvent::ServerStateChanged {
                running: false,
                endpoint: String::new(),
                error: Some(msg.clone()),
            });
            return Err(msg);
        }

        self.stop();

        let bind_str = format!("127.0.0.1:{port}");
        let addr = match validate_loopback_bind_addr(&bind_str) {
            Ok(a) => a,
            Err(e) => {
                self.observer.on_event(McpActivityEvent::ServerStateChanged {
                    running: false,
                    endpoint: String::new(),
                    error: Some(e.clone()),
                });
                return Err(e);
            }
        };

        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<SocketAddr, String>>(1);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let server = Arc::clone(&self.server);
        let observer = Arc::clone(&self.observer);
        let token = bearer_token;

        let join_handle = std::thread::Builder::new()
            .name("seatool-embedded-mcp".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("启动 Tokio 运行时失败: {e}")));
                        return;
                    }
                };

                rt.block_on(async move {
                    let listener = match TcpListener::bind(addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!(
                                "绑定 127.0.0.1:{} 失败: {e}",
                                addr.port()
                            )));
                            return;
                        }
                    };
                    let actual_addr = match listener.local_addr() {
                        Ok(a) => a,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("获取监听端口失败: {e}")));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(actual_addr));
                    let _ = serve_with_listener_observed(
                        listener,
                        server,
                        token,
                        async move {
                            let _ = stop_rx.await;
                        },
                        Some(observer),
                    )
                    .await;
                });

                // Bound shutdown timeout so open SSE client sockets cannot hang UI teardown
                rt.shutdown_timeout(Duration::from_millis(400));
            })
            .map_err(|e| format!("创建嵌入式 MCP 线程失败: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(actual_addr)) => {
                let endpoint = format!("http://{actual_addr}/mcp");
                if let Ok(mut guard) = self.running.lock() {
                    *guard = Some(RunningHandle {
                        bound_addr: actual_addr,
                        shutdown_tx: Some(stop_tx),
                        join_handle: Some(join_handle),
                    });
                }
                self.observer.on_event(McpActivityEvent::ServerStateChanged {
                    running: true,
                    endpoint,
                    error: None,
                });
                Ok(actual_addr)
            }
            Ok(Err(err)) => {
                let _ = stop_tx.send(());
                let _ = join_handle.join();
                self.observer.on_event(McpActivityEvent::ServerStateChanged {
                    running: false,
                    endpoint: String::new(),
                    error: Some(err.clone()),
                });
                Err(err)
            }
            Err(_) => {
                let _ = stop_tx.send(());
                let _ = join_handle.join();
                let err = "嵌入式 MCP 线程初始化意外中断".to_string();
                self.observer.on_event(McpActivityEvent::ServerStateChanged {
                    running: false,
                    endpoint: String::new(),
                    error: Some(err.clone()),
                });
                Err(err)
            }
        }
    }

    /// Stops the embedded MCP server if running and waits cleanly for teardown.
    pub fn stop(&self) {
        let handle_opt = self.running.lock().ok().and_then(|mut g| g.take());
        if let Some(mut handle) = handle_opt {
            if let Some(tx) = handle.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(jh) = handle.join_handle.take() {
                let _ = jh.join();
            }
            self.observer.on_event(McpActivityEvent::ServerStateChanged {
                running: false,
                endpoint: String::new(),
                error: None,
            });
        }
    }

    /// Executes a single MCP tool locally in-process (bypassing HTTP) so investigators can
    /// manually parameter-test tools directly from the desktop UI without an external AI client.
    pub fn invoke_local_tool_call(
        &self,
        tool_name: &str,
        arguments: Value,
    ) -> Result<(u64, JsonRpcResponse), String> {
        if !arguments.is_object() {
            return Err("工具参数必须是 JSON Object（例如 {\"case_id\": \"001\"}）".to_string());
        }
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({
                "name": tool_name,
                "arguments": arguments,
                "_meta": {
                    "intent": "桌面端手动填参单测"
                }
            })),
        };
        let client = ClientInfo {
            name: "seatool-gui-tester".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let resp = match self.server.handle_json_rpc(req, Some(&client), None) {
            Ok(Some(r)) => r,
            Ok(None) => JsonRpcResponse::ok(json!(1), json!({})),
            Err(mcp_err) => {
                JsonRpcResponse::err(json!(1), mcp_err.code, mcp_err.message, mcp_err.data)
            }
        };
        let call_id = self.server.latest_call_id();
        if resp.error.is_none() && resp.result.is_none() {
            return Ok((
                call_id,
                JsonRpcResponse::err(
                    json!(1),
                    JSONRPC_INTERNAL_ERROR,
                    "工具返回空响应",
                    None,
                ),
            ));
        }
        Ok((call_id, resp))
    }
}

/// Structured tool entry derived directly from `tool_definitions()` and `classify_mcp_request()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolCatalogEntry {
    pub index: usize,
    pub name: String,
    pub title: String,
    pub description: String,
    pub phase_idx: usize,
    pub phase_code: String,
    pub phase_label: String,
    pub is_mutating: bool,
    pub perm_label: String,
    pub schema_json_pretty: String,
    pub sample_args_json: String,
}

fn default_arg_value_for_property(prop_name: &str, prop_schema: &Value, case_id: &str) -> Value {
    match prop_name {
        "case_id" => return json!(case_id),
        "file_id" | "hit_id" => return json!(1),
        "target_sector" | "start_sector" | "sector" | "start_offset" | "offset" => return json!(0),
        "sector_count" => return json!(1),
        "length" => return json!(256),
        "mode" => return json!("both"),
        "template" => return json!("auto"),
        "query" => return json!("55 AA"),
        "payload" => return json!("198.51.100.42"),
        "tag" => return json!("Notable"),
        "note" => return json!("桌面端手动核验备注"),
        "justification" => return json!("桌面端只读沙箱复核"),
        "human_approved" => return json!(false),
        "dry_run" => return json!(true),
        "include_builtin" => return json!(true),
        "title" => return json!("关键证据结论标题"),
        "category" => return json!("卷结构异常"),
        "evidence_anchor" => return json!("LBA #0"),
        "raw_excerpt" => return json!("55 AA"),
        "reasoning" => return json!("待补充取证推理说明"),
        "source_type" => return json!("file"),
        "source_id" => return json!("1"),
        "relation" => return json!("Corroborates"),
        "target_type" => return json!("ioc"),
        "target_id" => return json!("1"),
        "format" => return json!("md"),
        _ => {}
    }

    if let Some(def_val) = prop_schema.get("default") {
        if !def_val.is_null() {
            return def_val.clone();
        }
    }
    if let Some(first_enum) = prop_schema
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|v| !v.is_null()))
    {
        return first_enum.clone();
    }
    let ty = prop_schema.get("type");
    let primary_ty = if let Some(s) = ty.and_then(Value::as_str) {
        s
    } else if let Some(arr) = ty.and_then(Value::as_array) {
        arr.iter()
            .filter_map(Value::as_str)
            .find(|s| *s != "null")
            .unwrap_or("string")
    } else {
        "string"
    };
    match primary_ty {
        "integer" => prop_schema
            .get("minimum")
            .and_then(Value::as_i64)
            .map(Value::from)
            .unwrap_or_else(|| json!(0)),
        "boolean" => json!(false),
        "array" => json!([]),
        "object" => json!({}),
        _ => json!(""),
    }
}

fn build_sample_tool_arguments(tool: &Value, active_case_id: Option<&str>) -> String {
    let tool_name = tool.get("name").and_then(Value::as_str).unwrap_or("");
    let case_id = active_case_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("001");
    let mut args = Map::new();
    let props = tool
        .pointer("/inputSchema/properties")
        .and_then(Value::as_object);

    if let Some(props_map) = props {
        if props_map.contains_key("case_id") {
            args.insert("case_id".to_string(), json!(case_id));
        }
        if let Some(req_arr) = tool
            .pointer("/inputSchema/required")
            .and_then(Value::as_array)
        {
            for req_key in req_arr.iter().filter_map(Value::as_str) {
                if args.contains_key(req_key) {
                    continue;
                }
                let pschema = props_map.get(req_key).unwrap_or(&Value::Null);
                args.insert(
                    req_key.to_string(),
                    default_arg_value_for_property(req_key, pschema, case_id),
                );
            }
        }
        // Ergonomic defaults for tools with conditional / commonly filled optional inputs
        match tool_name {
            "seatool_read_sector_window" => {
                args.insert("start_sector".to_string(), json!(0));
                args.insert("sector_count".to_string(), json!(1));
            }
            "seatool_parse_sector_template" => {
                args.insert("start_sector".to_string(), json!(0));
                args.insert("template".to_string(), json!("auto"));
            }
            "seatool_read_file_window" | "seatool_read_carved_window" => {
                args.insert("offset".to_string(), json!(0));
                args.insert("length".to_string(), json!(256));
                args.insert("mode".to_string(), json!("both"));
            }
            "seatool_search_raw_bytes" => {
                args.insert("mode".to_string(), json!("hex"));
                args.insert("encoding".to_string(), json!("auto"));
                args.insert("limit".to_string(), json!(25));
            }
            "seatool_search_text" => {
                args.insert("query".to_string(), json!("error"));
            }
            "seatool_virtual_dbr_preview" => {
                args.insert("dry_run".to_string(), json!(true));
            }
            "seatool_add_bookmark" => {
                args.insert("sector".to_string(), json!(0));
            }
            "seatool_scan_rules" => {
                args.insert("include_builtin".to_string(), json!(true));
            }
            "seatool_export_markdown_report" => {
                args.insert("format".to_string(), json!("md"));
            }
            _ => {}
        }
    }

    serde_json::to_string_pretty(&Value::Object(args)).unwrap_or_else(|_| "{}".to_string())
}

fn localize_tool_catalog_zh(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        // 01 案件定位
        "seatool_list_cases" => Some((
            "列出物理隔离取证案件",
            "分页浏览只读工作区内的取证案件列表，用于获取有效 case_id 及其固证状态。",
        )),
        "seatool_get_host_artifacts" => Some((
            "查询主机与操作系统工件",
            "按游标分页查询 Windows 注册表 / UserAssist / SAM / USBSTOR / 浏览器 / LNK / Prefetch 与 Linux 主机日志。",
        )),
        "seatool_get_evidence_graph" => Some((
            "获取锚点书签与因果关联图",
            "返回物理扇区固定书签（含区域 SHA-256 实时校验状态）及人为/AI 建立的因果关联有向边。",
        )),
        // 02 卷结构探查
        "seatool_get_volume_analysis" => Some((
            "读取卷结构与分区引导参数",
            "返回磁盘容器元信息、MBR/GPT 分区表、候选 DBR 扇区、活动 BPB 参数及防注入消毒异常诊断信息。",
        )),
        "seatool_read_sector_window" => Some((
            "只读查看原始磁盘扇区十六进制",
            "从原始只读镜像直接读取最多 32 个 LBA 扇区（<= 32 KiB），输出脱敏 Hex 与 ASCII 对照视图。",
        )),
        "seatool_virtual_dbr_preview" => Some((
            "虚拟内存 DBR 探针与重定位",
            "试算候选 DBR 扇区 BPB 参数（dry_run=true 为只读探针；dry_run=false 可重建索引并更新纪元）。",
        )),
        "seatool_parse_sector_template" => Some((
            "二进制取证模板解析扇区",
            "按 WinHex 风格解码 MBR/EBR、GPT、FAT12/16/32、NTFS BPB、FAT 目录项（LFN/0xE5）或 1024B MFT 记录。",
        )),
        // 03 深度取证检索
        "seatool_list_files" => Some((
            "检索与筛选全盘文件索引",
            "支持游标分页、FTS5 三元组全文检索、目录/后缀筛选、已删除/隐藏/ADS/签名伪装等标签过滤。",
        )),
        "seatool_read_file_window" => Some((
            "只读分页读取文件内容窗口",
            "直接从只读镜像任意偏移读取 <= 32 KiB 数据，支持十六进制、脱敏字符串及文档正文提取模式。",
        )),
        "seatool_query_iocs" => Some((
            "查询已校验的敏感正则线索 (IOC)",
            "按类别与出境 DLP 分级（L0..L3）分页查询已提取的正则线索及对应 SHA-256 指纹摘要。",
        )),
        "seatool_list_dir_tree" => Some((
            "列出分区与层级目录统计树",
            "返回各分区的目录分布、文件计数及异常文件统计，辅助快速锁定重点目录范围。",
        )),
        "seatool_query_timeline" => Some((
            "检索多源超级时间线事件",
            "统一检索 MACB、USN 日志、$LogFile、回收站、注册表、EVTX、浏览器、LNK 与 Prefetch 事件。",
        )),
        "seatool_list_carved_hits" => Some((
            "列出未分配区文件雕复命中",
            "检索自由扇区/未分配空间中基于魔数签名雕复恢复的文件片段及其偏移与完整性评估。",
        )),
        "seatool_read_carved_window" => Some((
            "只读查看未分配区雕复数据窗",
            "按雕复命中记录 ID 从物理偏移只读读取原始字节窗口，用于人工验真残留内容。",
        )),
        "seatool_scan_rules" => Some((
            "自定义关键词 / YARA / TOML 规则扫描",
            "对已索引文件与文本语料执行动态关键词、正则或 YARA 规则扫描，支持持久化入库并记入审计日志。",
        )),
        "seatool_search_raw_bytes" => Some((
            "物理全盘十六进制与多编码搜索",
            "按 4 MiB 分块（含跨边界重叠与零页跳过）只读扫盘，并行搜索 UTF-8 / GBK / UTF-16LE 与 Hex 序列。",
        )),
        "seatool_query_sqlite" => Some((
            "只读查询 SQLite 工件",
            "按文件 ID 查看数据库结构或执行单条只读 SQL，自动读取同目录 WAL。",
        )),
        "seatool_search_text" => Some((
            "跨文件搜索解码文本",
            "按目录、扩展名或正则过滤，返回匹配位置、行号和脱敏片段。",
        )),
        "seatool_inspect_pcap" => Some((
            "只读检查网络抓包",
            "检查 PCAP 或 PCAPNG 的包统计、帧字段、方向流及 HTTP 负载哈希。",
        )),
        // 04 线索与验真
        "seatool_verify_evidence_integrity" => Some((
            "复核原始镜像 SHA-256 与审计链",
            "按 4 MiB 流式校验源镜像 SHA-256/MD5/BLAKE3 与预期封存值，并验证 audit_log.jsonl 哈希链与签名。",
        )),
        "seatool_append_file_annotation" => Some((
            "追加只写型取证研判批注",
            "向 case_index.db 追加不可篡改的证据标记（Notable/Bookmark/FollowUp）与人工研判说明。",
        )),
        "seatool_add_bookmark" => Some((
            "创建物理扇区 SHA-256 锚点书签",
            "对关键扇区或偏移加盖区域 SHA-256 密码学快照书签，作为防篡改固定物证锚点。",
        )),
        "seatool_add_evidence_edge" => Some((
            "建立证据因果关联边",
            "记录证据实体之间的推导/雕复/印证/时间冲突等有向推理关系，构建完整证据链图谱。",
        )),
        "seatool_check_egress_dlp" => Some((
            "执行外发数据 DLP 安全分级门禁",
            "在向外部威胁情报查询前评估外发内容分级（L0..L3），自动拦截内网 IP 与敏感个人隐私。",
        )),
        "seatool_pin_finding" => Some((
            "登记关键线索至案件证据篮",
            "执行防幻觉真实性校验后，将物理锚点或文件线索以「待核验」状态录入 Stage 04 证据篮供人工复核。",
        )),
        "seatool_list_findings" => Some((
            "查询案件证据篮与人工复核状态",
            "只读列出证据篮中全部待核验/已验真/已排除线索列表及各状态统计计数。",
        )),
        "seatool_query_audit_log" => Some((
            "检索并验真取证操作审计链",
            "逆序查询只读审计日志，按操作人与动作筛选，并校验证据链连续性与 Ed25519 签名。",
        )),
        // 05 固定与报告
        "seatool_generate_report_preview" => Some((
            "生成纯 Markdown 报告预览",
            "在内存中渲染标准六章节纯文本 Markdown 取证报告预览（支持章节筛选、脱敏策略与已验真定案结论）。",
        )),
        "seatool_export_isolated_copy" => Some((
            "物理隔离导出涉案文件副本",
            "仅在校验哈希一致性与人类批准后，只读提取涉案文件至案件 exports/ 目录并计算双哈希凭证。",
        )),
        "seatool_export_markdown_report" => Some((
            "导出正式 Markdown / CSV / Bodyfile",
            "将完整报告（含按需哈希回填与证据篮结论）、CSV 清单或 Bodyfile 写入 reports/（严禁 HTML）。",
        )),
        "seatool_export_carved_hit" => Some((
            "导出未分配区雕复文件副本",
            "在人类审批确认后，按物理偏移只读提取未分配空间雕复片段至隔离区并生成校验指纹。",
        )),
        "seatool_export_raw_range" => Some((
            "只读导出任意磁盘字节区间",
            "按字节偏移与长度（<= 256 MiB）只读截取扇区区间副本至 exports/，自动计算 SHA-256 与 MD5。",
        )),
        "seatool_export_raw_image" => Some((
            "转换证据容器或分区为 RAW (.dd)",
            "将 E01/VHD/VHDX 全盘或指定分区流式只读还原为标准 .dd 原始镜像（需人工批准）。",
        )),
        // 多源异构证据池与跨源关联
        "seatool_list_sources" => Some((
            "列出案件多源异构检材清单",
            "分页列出案件证据池中的全部磁盘、复合磁盘、逻辑备份包、内存转储与独立工件（支持按分组/类型过滤）。",
        )),
        "seatool_get_source_detail" => Some((
            "获取单个检材详情与卷摘要",
            "返回指定 source_id 检材的只读元数据、时区校准、容器格式、解析层级、哈希状态与卷结构摘要。",
        )),
        "seatool_correlate_iocs" => Some((
            "跨源关联共享敏感线索 (IOC)",
            "跨多个检材（与主体分组）关联同一 IP/邮箱/URL/域名等 IOC 碰撞命中，支撑同伙与通联研判。",
        )),
        "seatool_correlate_hashes" => Some((
            "跨源关联相同 SHA-256 文件碰撞",
            "跨多个异构检材检索具有完全相同 SHA-256 指纹的文件样本，定位跨设备传播的载荷或共享文件。",
        )),
        "seatool_create_case" => Some((
            "创建独立取证案件目录",
            "在工作区下创建新的物理隔离案件目录，初始化 case_meta.json 与防篡改审计链。",
        )),
        "seatool_ingest_source" => Some((
            "执行已登记检材只读分级入库",
            "将 L0 已登记检材按 L1/L2/L3 深度只读解析并原子发布到 case_index.db（支持按需升级）。",
        )),
        "seatool_register_evidence_source" => Some((
            "向案件证据池注册新只读检材",
            "经人工确认后执行物理隔离检查并将新外部检材注册进案件证据池（严格只读，不修改源介质）。",
        )),
        _ => None,
    }
}

/// Builds the full grouped catalog of registered MCP tools (single-sourced from `tool_definitions`
/// and `classify_mcp_request`) ordered by investigation phase `01..05`.
pub fn build_structured_tool_catalog(active_case_id: Option<&str>) -> Vec<McpToolCatalogEntry> {
    let defs = tool_definitions();
    let mut staging: Vec<(usize, usize, McpToolCatalogEntry)> = defs
        .into_iter()
        .enumerate()
        .map(|(orig_idx, def)| {
            let name = def
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let raw_title = def
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(&name);
            let raw_desc = def
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let (title, description) = match localize_tool_catalog_zh(&name) {
                Some((zh_title, zh_desc)) => (zh_title.to_string(), zh_desc.to_string()),
                None => (raw_title.to_string(), raw_desc.to_string()),
            };
            let intent = classify_mcp_request(
                "tools/call",
                Some(&json!({ "name": name, "arguments": {} })),
            );
            let phase_idx = intent.as_ref().map(|i| i.phase.index()).unwrap_or(0);
            let phase_code = format!("{:02}", phase_idx + 1);
            let phase_name = intent
                .as_ref()
                .map(|i| i.phase.label())
                .unwrap_or("案件定位");
            let phase_label = format!("{phase_code} {phase_name}");
            let read_only = def
                .pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let is_mutating = !read_only;
            let perm_label = if is_mutating {
                "导出/标注".to_string()
            } else {
                "只读".to_string()
            };
            let schema_json_pretty =
                serde_json::to_string_pretty(&def).unwrap_or_else(|_| "{}".to_string());
            let sample_args_json = build_sample_tool_arguments(&def, active_case_id);
            (
                phase_idx,
                orig_idx,
                McpToolCatalogEntry {
                    index: 0,
                    name,
                    title,
                    description,
                    phase_idx,
                    phase_code,
                    phase_label,
                    is_mutating,
                    perm_label,
                    schema_json_pretty,
                    sample_args_json,
                },
            )
        })
        .collect();

    staging.sort_by_key(|(phase_idx, orig_idx, _)| (*phase_idx, *orig_idx));
    staging
        .into_iter()
        .enumerate()
        .map(|(idx, (_, _, mut entry))| {
            entry.index = idx;
            entry
        })
        .collect()
}

impl Drop for EmbeddedMcpManager {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Locates the sibling `seatool-mcp(.exe)` binary for Stdio Bridge configuration generation.
pub fn resolve_bridge_binary_path() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "seatool-mcp.exe"
    } else {
        "seatool-mcp"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(bin_name);
            if sibling.is_file() {
                return sibling;
            }
            // Fallback for cargo target/debug vs target/debug/deps
            if let Some(grand) = parent.parent() {
                let up_sibling = grand.join(bin_name);
                if up_sibling.is_file() {
                    return up_sibling;
                }
            }
            return sibling;
        }
    }
    PathBuf::from(bin_name)
}

/// Builds a Streamable HTTP MCP client config snippet (Cursor / VS Code / Antigravity).
pub fn build_http_client_config_json(port: u16, token: &str) -> String {
    let cfg = json!({
        "mcpServers": {
            "sea-tool": {
                "type": "streamable-http",
                "url": format!("http://127.0.0.1:{port}/mcp"),
                "headers": {
                    "Authorization": format!("Bearer {token}"),
                    "Origin": "http://127.0.0.1"
                }
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

/// Builds a Stdio Bridge MCP client config snippet (Claude Desktop / stdio-only hosts).
/// Passes the Bearer secret via `SEATOOL_MCP_TOKEN` environment variable rather than CLI argv.
pub fn build_stdio_bridge_config_json(bridge_exe: &Path, port: u16, token: &str) -> String {
    let cmd_str = bridge_exe.to_string_lossy().to_string();
    let cfg = json!({
        "mcpServers": {
            "sea-tool": {
                "command": cmd_str,
                "args": [
                    "--bridge",
                    format!("http://127.0.0.1:{port}/mcp")
                ],
                "env": {
                    "SEATOOL_MCP_TOKEN": token
                }
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

/// Builds a compact catalog summary of all 35 tools, 16 resources (1 static + 15 templates), and 5 forensic prompts.
pub fn build_tool_catalog_summary() -> String {
    let mut lines = Vec::new();
    let tools = tool_definitions();
    lines.push(format!("=== 取证工具 ({}) ===", tools.len()));
    for (idx, t) in tools.iter().enumerate() {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
        let title = t.get("title").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("{:02}. {} — {}", idx + 1, name, title));
    }

    lines.push(String::new());
    let static_res = static_resources();
    let tmpl_res = resource_templates();
    lines.push(format!(
        "=== 取证资源 ({}) ===",
        static_res.len() + tmpl_res.len()
    ));
    for r in static_res {
        let uri = r.get("uri").and_then(Value::as_str).unwrap_or("");
        let name = r.get("name").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("- {uri} ({name})"));
    }
    for t in tmpl_res {
        let uri = t.get("uriTemplate").and_then(Value::as_str).unwrap_or("");
        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("- {uri} ({name})"));
    }

    lines.push(String::new());
    let prompts = prompt_definitions();
    lines.push(format!("=== 研判提示词模板 ({}) ===", prompts.len()));
    for p in prompts {
        let name = p.get("name").and_then(Value::as_str).unwrap_or("");
        let title = p.get("title").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("- {name} — {title}"));
    }

    lines.join("\n")
}

/// Executes a loopback HTTP JSON-RPC self-check (`initialize` -> `tools/list` -> `seatool_list_cases`,
/// and optionally `seatool_get_volume_analysis` if `active_case_id` is provided).
pub fn run_loopback_self_check(
    port: u16,
    token: &str,
    active_case_id: Option<&str>,
) -> Result<String, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    let (init_resp, sid) = post_loopback_json_rpc(
        addr,
        token,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "clientInfo": { "name": "seatool-selfcheck", "version": "1.0" }
            }
        }),
    )?;
    if let Some(err) = init_resp.get("error") {
        return Err(format!("initialize 返回错误: {err}"));
    }

    let (tools_resp, _) = post_loopback_json_rpc(
        addr,
        token,
        sid.as_deref(),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )?;
    let tools_arr = tools_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("tools/list 响应缺少 tools 数组: {tools_resp}"))?;
    let tool_count = tools_arr.len();
    for tool in tools_arr {
        let tname = tool
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        if tool.pointer("/inputSchema/properties/intent").is_none() {
            return Err(format!("工具 `{tname}` 缺少 inputSchema.properties.intent 字段"));
        }
        if tool.pointer("/annotations/permissionLevel").is_none() {
            return Err(format!("工具 `{tname}` 缺少 annotations.permissionLevel 注解"));
        }
    }

    let (cases_resp, _) = post_loopback_json_rpc(
        addr,
        token,
        sid.as_deref(),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "seatool_list_cases",
                "arguments": {}
            }
        }),
    )?;
    if let Some(err) = cases_resp.get("error") {
        return Err(format!("seatool_list_cases 返回错误: {err}"));
    }
    if cases_resp
        .get("result")
        .and_then(|r| r.get("isError"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(format!(
            "seatool_list_cases 执行失败: {}",
            cases_resp["result"]["content"]
        ));
    }
    let case_total = cases_resp
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .and_then(|sc| sc.get("total_matching"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut vol_note = String::new();
    if let Some(cid) = active_case_id.filter(|s| !s.trim().is_empty()) {
        let (vol_resp, _) = post_loopback_json_rpc(
            addr,
            token,
            sid.as_deref(),
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "seatool_get_volume_analysis",
                    "arguments": { "case_id": cid }
                }
            }),
        )?;
        if vol_resp.get("error").is_none() {
            let parts = vol_resp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|sc| sc.get("partitions"))
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            vol_note = format!("，当前案件 {cid} 卷结构可访问 ({parts} 分区)");
        }
    }

    if let Some(session_id) = sid.as_deref() {
        let _ = delete_loopback_session(addr, token, session_id);
    }

    Ok(format!(
        "连通性自检通过：{tool_count} 个取证工具就绪，工作区发现 {case_total} 个案件{vol_note}"
    ))
}

fn post_loopback_json_rpc(
    addr: SocketAddr,
    token: &str,
    session_id: Option<&str>,
    payload: &Value,
) -> Result<(Value, Option<String>), String> {
    let body = serde_json::to_string(payload).map_err(|e| format!("序列化请求失败: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("无法连接本地 MCP 服务 ({addr}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req = format!(
        "POST /mcp HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Origin: http://127.0.0.1\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n",
        addr.port(),
        body.len()
    );
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(&body);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送自检请求失败: {e}"))?;
    stream.flush().map_err(|e| format!("刷新请求失败: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("读取响应状态失败: {e}"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut resp_sid: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("读取响应头失败: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if kl == "mcp-session-id" && !val.is_empty() {
                resp_sid = Some(val);
            }
        }
    }

    let raw_body = read_http_body_sync(&mut reader, is_chunked, content_length)?;

    if status_code != 200 {
        return Err(format!(
            "HTTP {status_code}: {}",
            String::from_utf8_lossy(&raw_body)
        ));
    }
    let val: Value = serde_json::from_slice(&raw_body)
        .map_err(|e| format!("解析响应 JSON 失败: {e}"))?;
    Ok((val, resp_sid))
}

fn delete_loopback_session(addr: SocketAddr, token: &str, sid: &str) -> Result<(), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("连接失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "DELETE /mcp HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Origin: http://127.0.0.1\r\n\
         Authorization: Bearer {token}\r\n\
         Mcp-Session-Id: {sid}\r\n\
         Connection: close\r\n\r\n",
        addr.port()
    );
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_store::create_case;
    use crate::mcp::http_transport::generate_random_bearer_token;
    use crate::mcp::telemetry::McpDirectionTracker;
    use tempfile::TempDir;

    struct CollectingObserver(Arc<Mutex<McpDirectionTracker>>);

    impl McpActivityObserver for CollectingObserver {
        fn on_event(&self, event: McpActivityEvent) {
            self.0.lock().unwrap().apply_event(event);
        }
    }

    #[test]
    fn embedded_mcp_manager_starts_self_checks_syncs_workspace_and_stops_cleanly() {
        let tmp = TempDir::new().unwrap();
        let ws1 = tmp.path().join("ws1");
        let ws2 = tmp.path().join("ws2");
        std::fs::create_dir_all(&ws1).unwrap();
        create_case(&ws2, "TargetDisk", "alice").unwrap();

        let tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let obs: Arc<dyn McpActivityObserver> = Arc::new(CollectingObserver(Arc::clone(&tracker)));
        let mgr = EmbeddedMcpManager::new(ws1, false, obs);
        let tok = generate_random_bearer_token().unwrap();

        let addr = mgr.start(0, tok.clone()).unwrap();
        assert!(mgr.is_running());
        assert_eq!(mgr.bound_port(), Some(addr.port()));

        let res1 = run_loopback_self_check(addr.port(), &tok, None).unwrap();
        assert!(res1.contains("40 个取证工具就绪"));
        assert!(res1.contains("0 个案件"));

        // Dynamic workspace + active case switch
        mgr.set_workspace_root(ws2);
        mgr.set_active_case_id(Some("001-TargetDisk".to_string()));
        let res2 = run_loopback_self_check(addr.port(), &tok, None).unwrap();
        assert!(res2.contains("1 个案件"));

        let snap = tracker.lock().unwrap().clone();
        assert!(snap.server_running);
        assert!(snap.total_calls >= 6);
        assert!(!snap.records.is_empty());

        mgr.stop();
        assert!(!mgr.is_running());
        assert!(!tracker.lock().unwrap().server_running);

        // Verify config helpers
        let http_cfg = build_http_client_config_json(8787, &tok);
        assert!(http_cfg.contains("http://127.0.0.1:8787/mcp"));
        assert!(http_cfg.contains("Origin"));
        let bridge_cfg = build_stdio_bridge_config_json(Path::new("seatool-mcp.exe"), 8787, &tok);
        assert!(bridge_cfg.contains("--bridge"));
        assert!(bridge_cfg.contains("SEATOOL_MCP_TOKEN"));
        assert!(!bridge_cfg.contains("\"--token\""));
        assert!(build_tool_catalog_summary().contains("seatool_list_cases"));
        assert!(build_tool_catalog_summary().contains("seatool_check_egress_dlp"));
    }

    #[test]
    fn structured_tool_catalog_covers_all_phases_permissions_and_sample_args() {
        let catalog = build_structured_tool_catalog(Some("002-DiskCase"));
        assert_eq!(catalog.len(), 40);

        let mut phase_seen = [false; 5];
        let mut saw_readonly = false;
        let mut saw_mutating = false;
        let mut prev_phase = 0usize;

        for (i, entry) in catalog.iter().enumerate() {
            assert_eq!(entry.index, i);
            assert!(entry.phase_idx < 5);
            assert!(entry.phase_idx >= prev_phase, "catalog must be sorted by phase");
            prev_phase = entry.phase_idx;
            phase_seen[entry.phase_idx] = true;

            if entry.is_mutating {
                saw_mutating = true;
                assert_eq!(entry.perm_label, "导出/标注");
            } else {
                saw_readonly = true;
                assert_eq!(entry.perm_label, "只读");
            }

            let schema_val: Value =
                serde_json::from_str(&entry.schema_json_pretty).expect("valid schema json");
            assert_eq!(schema_val["name"].as_str(), Some(entry.name.as_str()));

            let sample_val: Value =
                serde_json::from_str(&entry.sample_args_json).expect("valid sample args json");
            let obj = sample_val.as_object().expect("sample args must be JSON object");
            if schema_val
                .pointer("/inputSchema/properties/case_id")
                .is_some()
            {
                assert_eq!(
                    obj.get("case_id").and_then(Value::as_str),
                    Some("002-DiskCase"),
                    "tool {} should prefill active case_id",
                    entry.name
                );
            }
            if let Some(req) = schema_val
                .pointer("/inputSchema/required")
                .and_then(Value::as_array)
            {
                for r in req.iter().filter_map(Value::as_str) {
                    assert!(
                        obj.contains_key(r),
                        "tool {} sample args missing required key '{}'",
                        entry.name,
                        r
                    );
                }
            }
        }

        assert_eq!(phase_seen, [true; 5], "all 01..05 phases must be represented");
        assert!(saw_readonly && saw_mutating);
        assert!(
            catalog.iter().all(|e| {
                e.title.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
                    && e.description.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
            }),
            "all catalog tools must expose Chinese title and description"
        );
    }

    #[test]
    fn invoke_local_tool_call_runs_without_http_and_emits_telemetry() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        create_case(&ws, "LocalUnitTest", "tester").unwrap();

        let tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let obs: Arc<dyn McpActivityObserver> = Arc::new(CollectingObserver(Arc::clone(&tracker)));
        let mgr = EmbeddedMcpManager::new(ws, false, obs);
        assert!(!mgr.is_running());

        // Non-object arguments rejected cleanly
        let err = mgr.invoke_local_tool_call("seatool_list_cases", json!([1, 2])).unwrap_err();
        assert!(err.contains("JSON Object"));

        // Valid tool call succeeds without HTTP server running
        let (call_id, resp) = mgr.invoke_local_tool_call("seatool_list_cases", json!({})).unwrap();
        assert!(call_id >= 1);
        assert!(resp.error.is_none());
        let total_cases = resp
            .result
            .as_ref()
            .and_then(|r| r.pointer("/structuredContent/total_matching"))
            .and_then(Value::as_u64);
        assert_eq!(total_cases, Some(1));

        // Unknown argument still returns MCP tool error and records trace
        let (err_call_id, err_resp) = mgr
            .invoke_local_tool_call("seatool_list_cases", json!({ "bogus_param": 123 }))
            .unwrap();
        assert!(err_call_id > call_id);
        assert_eq!(
            err_resp
                .result
                .as_ref()
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let snap = tracker.lock().unwrap();
        assert_eq!(snap.total_calls, 2);
        let latest = snap.records.front().unwrap();
        assert_eq!(latest.call_id, err_call_id);
        assert_eq!(
            latest.client_intent.as_deref(),
            Some("桌面端手动填参单测")
        );
    }
}
