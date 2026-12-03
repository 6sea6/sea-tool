//! Real-time MCP execution telemetry, semantic forensic phase classification,
//! and macro-direction tracking for the Sea Tool desktop UI.

use crate::mcp::schema::JSONRPC_INVALID_PARAMS;
use crate::mcp::security::{redact_text_for_policy, sanitize_untrusted_text, RedactionPolicy};
use crate::types::{
    ERR_EVIDENCE_HALLUCINATION_BLOCKED, ERR_EXPORT_SIZE_EXCEEDED, ERR_HTML_EXPORT_FORBIDDEN,
    ERR_HUMAN_APPROVAL_REQUIRED, ERR_INVALID_ARGUMENT, ERR_INVALID_CURSOR, ERR_ISOLATION_BLOCK,
    ERR_OFFSET_OUT_OF_RANGE, ERR_PATH_TRAVERSAL_BLOCKED, ERR_POLICY_RAW_PII_FORBIDDEN,
    ERR_READ_LIMIT_EXCEEDED,
};
use chrono::Utc;
use encoding_rs::GB18030;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

pub const MAX_TRACE_RECORDS: usize = 200;

/// Five high-level forensic investigation phases surfaced to the investigator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(usize)]
pub enum ForensicPhase {
    Discovery = 0,
    Structure = 1,
    Files = 2,
    IocVerify = 3,
    Report = 4,
}

impl ForensicPhase {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Discovery => "案件定位",
            Self::Structure => "卷结构探查",
            Self::Files => "文件勘验",
            Self::IocVerify => "线索与验真",
            Self::Report => "报告固定",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Discovery => "定位",
            Self::Structure => "结构",
            Self::Files => "文件",
            Self::IocVerify => "线索",
            Self::Report => "报告",
        }
    }
}

/// Execution outcome of an observed MCP call or security check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpCallStatus {
    Running,
    Success,
    Blocked,
    Error,
}

impl McpCallStatus {
    pub fn code(self) -> i32 {
        match self {
            Self::Running => 0,
            Self::Success => 1,
            Self::Blocked => 2,
            Self::Error => 3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "执行中",
            Self::Success => "完成",
            Self::Blocked => "已拦截",
            Self::Error => "异常",
        }
    }
}

/// Real-time activity events emitted by `http_transport`, `McpServer`, and `EmbeddedMcpManager`.
#[derive(Debug, Clone)]
pub enum McpActivityEvent {
    ServerStateChanged {
        running: bool,
        endpoint: String,
        error: Option<String>,
    },
    SessionConnected {
        session_id: String,
        client_label: String,
        active_sessions: usize,
    },
    SessionDisconnected {
        session_id: String,
        active_sessions: usize,
    },
    SecurityRejected {
        timestamp_hms: String,
        status_code: u16,
        reason: String,
    },
    CallStarted {
        call_id: u64,
        timestamp_hms: String,
        actor: String,
        rpc_method: String,
        target_name: String,
        phase: ForensicPhase,
        direction_title: String,
        phase_caption: String,
        case_id: Option<String>,
        file_id: Option<usize>,
        sector: Option<u64>,
        args_summary: String,
        client_intent: Option<String>,
        request_json_redacted: Value,
        is_mutating: bool,
    },
    CallProgress {
        call_id: u64,
        done: u64,
        total: Option<u64>,
        message: String,
    },
    CallFinished {
        call_id: u64,
        status: McpCallStatus,
        duration_ms: u64,
        result_summary: String,
        error_code: Option<i32>,
        case_mutated: Option<String>,
        response_bytes: usize,
        detail: Option<Arc<McpTraceDetail>>,
    },
    CaseDataMutated {
        case_id: String,
    },
}

/// Observer interface implemented by the desktop UI bridge or test collectors.
pub trait McpActivityObserver: Send + Sync + 'static {
    fn on_event(&self, event: McpActivityEvent);
}

/// Adaptive Tab-1 preview mode for the right-hand high-density inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(i32)]
pub enum McpPreviewKind {
    #[default]
    General = 0,
    SearchHits = 1,
    VolumeProps = 2,
    SandboxExport = 3,
}

mod hex_bytes_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(d)?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        hex::decode(raw.trim()).map_err(serde::de::Error::custom)
    }
}

mod bool_bits_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(flags: &[bool], s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(flags.len());
        for &b in flags {
            out.push(if b { '1' } else { '0' });
        }
        s.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<bool>, D::Error> {
        let raw = String::deserialize(d)?;
        Ok(raw.bytes().map(|b| b == b'1').collect())
    }
}

/// Hit address entry + redacted aligned byte window for Hex+ASCII/UTF-8/GBK inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSearchHitPreview {
    #[serde(default)]
    pub hit_index: usize,
    #[serde(default)]
    pub byte_offset: u64,
    #[serde(default)]
    pub offset_hex: String,
    #[serde(default)]
    pub sector: u64,
    #[serde(default)]
    pub sector_offset: u64,
    #[serde(default)]
    pub summary_snippet: String,
    #[serde(default)]
    pub window_base_offset: u64,
    #[serde(default, with = "hex_bytes_serde")]
    pub redacted_window_bytes: Vec<u8>,
    #[serde(default, with = "bool_bits_serde")]
    pub masked_flags: Vec<bool>,
    #[serde(default)]
    pub highlight_rel_start: usize,
    #[serde(default)]
    pub highlight_rel_end: usize,
    #[serde(default)]
    pub fallback_hex: String,
    #[serde(default)]
    pub fallback_ascii: String,
}

/// One 16-byte line split cleanly into pre / highlighted-hit / post spans for Hex and text columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexCompareLine {
    pub offset_hex: String,
    pub hex_pre: String,
    pub hex_hit: String,
    pub hex_post: String,
    pub text_pre: String,
    pub text_hit: String,
    pub text_post: String,
    pub has_hit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAnomalyBadge {
    pub label: String,
    pub severity: i32, // 0: ok, 1: warn, 2: critical
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPartitionPreviewRow {
    pub index_label: String,
    pub start_sector: String,
    pub end_sector: String,
    pub sector_count: String,
    pub fs_type: String,
    pub status_label: String,
    pub is_anomaly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpKvParam {
    pub key: String,
    pub value: String,
    pub extra: String,
    pub is_anomaly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSandboxExportPreview {
    pub sandbox_abs_path: String,
    pub sandbox_rel_path: String,
    pub size_bytes: u64,
    pub size_human: String,
    pub sha256: String,
    pub source_desc: String,
    pub verify_note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDlpRuleHit {
    pub rule_name: String,
    pub count: usize,
    pub before_sample: String,
    pub after_sample: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDlpTelemetry {
    pub total_hits: usize,
    pub rules: Vec<McpDlpRuleHit>,
    pub summary_comparison: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInjectionScanTelemetry {
    pub status: String, // "clean" | "neutralized" | "hallucination_blocked"
    pub suspicious_count: usize,
    pub matched_rules: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpSecurityAuditView {
    pub readonly_badge: String,
    pub readonly_detail: String,
    pub readonly_is_alert: bool,
    pub redaction_policy: String,
    pub dlp_total_masks: usize,
    pub dlp_rules: Vec<(String, usize)>,
    pub dlp_telemetry: McpDlpTelemetry,
    pub dlp_summary: String,
    pub prompt_badge: String,
    pub prompt_detail: String,
    pub prompt_is_warn: bool,
    pub injection_scan: McpInjectionScanTelemetry,
    pub has_custody: bool,
    pub source_image_sha256: String,
    pub artifact_label: String,
    pub artifact_sha256: String,
    pub audit_seq_label: String,
    pub audit_entry_hash: String,
    pub audit_prev_hash: String,
}

/// Formats JSON cleanly for UI inspection, bounded to `max_bytes`.
pub fn cap_pretty_json(val: &Value, max_bytes: usize) -> String {
    let pretty = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string());
    if pretty.len() <= max_bytes {
        return pretty;
    }
    let mut end = max_bytes;
    while end > 0 && !pretty.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n... [TRUNCATED FOR DISPLAY]", &pretty[..end])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpTraceDetail {
    pub request_json: Value,
    #[serde(skip_serializing)]
    pub request_json_pretty: String,
    pub response_json: Value,
    #[serde(skip_serializing)]
    pub response_json_pretty: String,
    pub preview_kind: McpPreviewKind,
    pub search_hits: Vec<McpSearchHitPreview>,
    pub vol_anomalies: Vec<McpAnomalyBadge>,
    pub vol_anomaly_note: String,
    pub vol_partitions: Vec<McpPartitionPreviewRow>,
    pub vol_params: Vec<McpKvParam>,
    pub export_info: Option<McpSandboxExportPreview>,
    pub security: McpSecurityAuditView,
}

impl McpTraceDetail {
    pub fn populate_pretty_json_if_empty(&mut self) {
        if self.request_json_pretty.is_empty() && !self.request_json.is_null() {
            self.request_json_pretty = cap_pretty_json(&self.request_json, 64 * 1024);
        }
        if self.response_json_pretty.is_empty() && !self.response_json.is_null() {
            self.response_json_pretty = cap_pretty_json(&self.response_json, 128 * 1024);
        }
    }
}

impl Default for McpTraceDetail {
    fn default() -> Self {
        Self {
            request_json: Value::Null,
            request_json_pretty: String::new(),
            response_json: Value::Null,
            response_json_pretty: String::new(),
            preview_kind: McpPreviewKind::General,
            search_hits: Vec::new(),
            vol_anomalies: Vec::new(),
            vol_anomaly_note: String::new(),
            vol_partitions: Vec::new(),
            vol_params: Vec::new(),
            export_info: None,
            security: McpSecurityAuditView::default(),
        }
    }
}

/// Interactive collapsible line node rendered inside Tab 2 `[原始报文 JSON]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldableJsonLine {
    pub line_no: usize,
    pub indent: String,
    pub fold_path: String,
    pub is_foldable: bool,
    pub is_folded: bool,
    pub text: String,
}

/// Semantic intent extracted from an incoming JSON-RPC request.
#[derive(Debug, Clone)]
pub struct ParsedMcpIntent {
    pub rpc_method: String,
    pub target_name: String,
    pub phase: ForensicPhase,
    pub direction_title: String,
    pub phase_caption: String,
    pub case_id: Option<String>,
    pub file_id: Option<usize>,
    pub sector: Option<u64>,
    pub args_summary: String,
    pub client_intent: Option<String>,
    pub request_json_redacted: Value,
    pub is_mutating: bool,
}

/// Single step record stored in the bounded live execution trace ring buffer.
#[derive(Debug, Clone)]
pub struct McpTraceRecord {
    pub call_id: u64,
    pub timestamp_hms: String,
    pub actor: String,
    pub rpc_method: String,
    pub target_name: String,
    pub phase: ForensicPhase,
    pub direction_title: String,
    pub phase_caption: String,
    pub case_id: Option<String>,
    pub file_id: Option<usize>,
    pub sector: Option<u64>,
    pub args_summary: String,
    pub client_intent: Option<String>,
    pub result_summary: String,
    pub duration_ms: u64,
    pub response_bytes: usize,
    pub payload_bytes: usize,
    pub estimated_tokens: usize,
    pub dlp_hits: McpDlpTelemetry,
    pub injection_scan: McpInjectionScanTelemetry,
    pub export_sha256: Option<String>,
    pub status: McpCallStatus,
    pub error_code: Option<i32>,
    pub retry_count: u8,
    pub is_mutating: bool,
    pub detail: Arc<McpTraceDetail>,
}

impl McpTraceRecord {
    pub fn payload_badge_text(&self) -> String {
        let bytes = self.payload_bytes.max(self.response_bytes);
        if self.status == McpCallStatus::Running || bytes == 0 {
            return String::new();
        }
        format_bytes_and_tokens(bytes)
    }

    pub fn retry_badge_text(&self) -> String {
        match self.retry_count {
            0 => String::new(),
            1 => "参数重试".to_string(),
            n => format!("参数重试 ×{n}"),
        }
    }
}

pub fn format_bytes_and_tokens(bytes: usize) -> String {
    let tok = (bytes.saturating_add(3)) / 4;
    let size_part = if bytes >= 1024 * 1024 {
        format!("{:.2} MB", (bytes as f64) / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{bytes} B")
    };
    format!("{size_part} · ~{tok} tok")
}

pub fn format_size_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", (bytes as f64) / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn is_param_error_code(code: i32) -> bool {
    matches!(
        code,
        JSONRPC_INVALID_PARAMS
            | ERR_INVALID_ARGUMENT
            | ERR_OFFSET_OUT_OF_RANGE
            | ERR_READ_LIMIT_EXCEEDED
            | ERR_INVALID_CURSOR
    )
}

/// Stateful macro-direction & bounded trace aggregator for the UI.
#[derive(Debug, Clone)]
pub struct McpDirectionTracker {
    pub server_running: bool,
    pub endpoint: String,
    pub server_error: Option<String>,
    pub active_client: String,
    pub active_sessions: usize,
    pub current_phase: Option<ForensicPhase>,
    pub phase_counts: [usize; 5],
    pub phase_captions: [String; 5],
    pub trajectory_runs: Vec<(ForensicPhase, usize)>,
    pub active_call_id: Option<u64>,
    pub direction_headline: String,
    pub active_case_hint: String,
    pub live_progress_ratio: f32,
    pub live_progress_text: String,
    pub has_live_progress: bool,
    pub total_calls: usize,
    pub blocked_calls: usize,
    pub mutating_calls: usize,
    pub last_event_was_block: bool,
    pub records: VecDeque<McpTraceRecord>,
    in_flight: Vec<(u64, Option<(f32, String)>)>,
    synthetic_id_counter: u64,
}

impl Default for McpDirectionTracker {
    fn default() -> Self {
        Self {
            server_running: false,
            endpoint: String::new(),
            server_error: None,
            active_client: String::new(),
            active_sessions: 0,
            current_phase: None,
            phase_counts: [0; 5],
            phase_captions: Default::default(),
            trajectory_runs: Vec::new(),
            active_call_id: None,
            direction_headline: "等待 AI 客户端连接或工具调用...".to_string(),
            active_case_hint: String::new(),
            live_progress_ratio: 0.0,
            live_progress_text: String::new(),
            has_live_progress: false,
            total_calls: 0,
            blocked_calls: 0,
            mutating_calls: 0,
            last_event_was_block: false,
            records: VecDeque::with_capacity(MAX_TRACE_RECORDS),
            in_flight: Vec::new(),
            synthetic_id_counter: 1_000_000_000,
        }
    }
}

impl McpDirectionTracker {
    fn sync_in_flight_progress(&mut self) {
        self.active_call_id = self.in_flight.last().map(|(id, _)| *id);
        if let Some((_, Some((ratio, msg)))) = self
            .in_flight
            .iter()
            .rev()
            .find(|(_, prog)| prog.is_some())
        {
            self.has_live_progress = true;
            self.live_progress_ratio = *ratio;
            self.live_progress_text = msg.clone();
        } else {
            self.has_live_progress = false;
            self.live_progress_ratio = 0.0;
            self.live_progress_text.clear();
        }
    }

    /// Applies one telemetry event and returns `Some(case_id)` if the call mutated case data on disk.
    pub fn apply_event(&mut self, evt: McpActivityEvent) -> Option<String> {
        match evt {
            McpActivityEvent::ServerStateChanged {
                running,
                endpoint,
                error,
            } => {
                self.server_running = running;
                self.endpoint = endpoint;
                self.server_error = error;
                if !running {
                    self.active_sessions = 0;
                    self.in_flight.clear();
                    self.sync_in_flight_progress();
                }
                None
            }
            McpActivityEvent::SessionConnected {
                session_id: _,
                client_label,
                active_sessions,
            } => {
                self.active_sessions = active_sessions;
                if !client_label.trim().is_empty() {
                    self.active_client = client_label;
                }
                None
            }
            McpActivityEvent::SessionDisconnected {
                session_id: _,
                active_sessions,
            } => {
                self.active_sessions = active_sessions;
                None
            }
            McpActivityEvent::SecurityRejected {
                timestamp_hms,
                status_code,
                reason,
            } => {
                self.total_calls += 1;
                self.blocked_calls += 1;
                self.last_event_was_block = true;
                self.direction_headline = format!("安全门拦截 HTTP {status_code}：{reason}");

                self.synthetic_id_counter += 1;
                let rec = McpTraceRecord {
                    call_id: self.synthetic_id_counter,
                    timestamp_hms,
                    actor: "http-guard".to_string(),
                    rpc_method: "http/auth".to_string(),
                    target_name: format!("HTTP {status_code}"),
                    phase: self.current_phase.unwrap_or(ForensicPhase::Discovery),
                    direction_title: format!("拦截未授权或跨源请求 (HTTP {status_code})"),
                    phase_caption: "安全拦截".to_string(),
                    case_id: None,
                    file_id: None,
                    sector: None,
                    args_summary: reason.clone(),
                    client_intent: None,
                    result_summary: format!("HTTP {status_code}: {reason}"),
                    duration_ms: 0,
                    response_bytes: 0,
                    payload_bytes: 0,
                    estimated_tokens: 0,
                    dlp_hits: McpDlpTelemetry::default(),
                    injection_scan: McpInjectionScanTelemetry {
                        status: "clean".to_string(),
                        suspicious_count: 0,
                        matched_rules: Vec::new(),
                        detail: reason.clone(),
                    },
                    export_sha256: None,
                    status: McpCallStatus::Blocked,
                    error_code: Some(status_code as i32),
                    retry_count: 0,
                    is_mutating: false,
                    detail: Arc::new(McpTraceDetail {
                        request_json: json!({
                            "method": "http/auth",
                            "status_code": status_code,
                            "reason": reason,
                        }),
                        request_json_pretty: serde_json::to_string_pretty(&json!({
                            "method": "http/auth",
                            "status_code": status_code,
                            "reason": reason,
                        }))
                        .unwrap_or_default(),
                        security: McpSecurityAuditView {
                            readonly_badge: format!("rb · HTTP 安全门已拦截 ({status_code})"),
                            readonly_detail: reason.clone(),
                            readonly_is_alert: true,
                            redaction_policy: "masked".to_string(),
                            prompt_badge: "HTTP Origin/Bearer 校验未通过".to_string(),
                            prompt_detail: reason,
                            prompt_is_warn: true,
                            ..Default::default()
                        },
                        ..Default::default()
                    }),
                };
                self.push_record(rec);
                None
            }
            McpActivityEvent::CallStarted {
                call_id,
                timestamp_hms,
                actor,
                rpc_method,
                target_name,
                phase,
                direction_title,
                phase_caption,
                case_id,
                file_id,
                sector,
                args_summary,
                client_intent,
                request_json_redacted,
                is_mutating,
            } => {
                self.total_calls += 1;
                self.current_phase = Some(phase);
                self.phase_counts[phase.index()] += 1;
                self.phase_captions[phase.index()] = phase_caption.clone();
                self.bump_trajectory(phase);

                // Detect parameter-error retry against recent invocations of the same tool by the same actor.
                let retry_count = if rpc_method == "tools/call" {
                    self.records
                        .iter()
                        .filter(|r| r.actor == actor)
                        .take(8)
                        .find(|r| {
                            r.rpc_method == "tools/call"
                                && r.target_name == target_name
                                && (r.case_id == case_id
                                    || r.case_id.is_none()
                                    || case_id.is_none())
                        })
                        .and_then(|prev| {
                            if prev.status == McpCallStatus::Error
                                && prev.error_code.is_some_and(is_param_error_code)
                            {
                                Some(prev.retry_count.saturating_add(1).max(1))
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0)
                } else {
                    0
                };

                if let Some((_, prog)) = self.in_flight.iter_mut().find(|(id, _)| *id == call_id) {
                    *prog = None;
                } else {
                    self.in_flight.push((call_id, None));
                }
                self.direction_headline = direction_title.clone();
                if let Some(cid) = &case_id {
                    if !cid.trim().is_empty() {
                        self.active_case_hint = cid.clone();
                    }
                }
                if self.active_client.is_empty() && !actor.is_empty() {
                    self.active_client = actor.clone();
                }
                self.last_event_was_block = false;
                self.sync_in_flight_progress();

                let req_pretty = serde_json::to_string_pretty(&request_json_redacted)
                    .unwrap_or_else(|_| args_summary.clone());
                let running_resp = json!({ "status": "running" });

                self.push_record(McpTraceRecord {
                    call_id,
                    timestamp_hms,
                    actor,
                    rpc_method,
                    target_name,
                    phase,
                    direction_title,
                    phase_caption,
                    case_id,
                    file_id,
                    sector,
                    args_summary,
                    client_intent,
                    result_summary: "正在执行...".to_string(),
                    duration_ms: 0,
                    response_bytes: 0,
                    payload_bytes: 0,
                    estimated_tokens: 0,
                    dlp_hits: McpDlpTelemetry::default(),
                    injection_scan: McpInjectionScanTelemetry {
                        status: "pending".to_string(),
                        suspicious_count: 0,
                        matched_rules: Vec::new(),
                        detail: "等待调用执行完毕后汇总扫描状态".to_string(),
                    },
                    export_sha256: None,
                    status: McpCallStatus::Running,
                    error_code: None,
                    retry_count,
                    is_mutating,
                    detail: Arc::new(McpTraceDetail {
                        request_json: request_json_redacted,
                        request_json_pretty: req_pretty,
                        response_json: running_resp,
                        response_json_pretty: "{\n  \"status\": \"running\"\n}".to_string(),
                        security: McpSecurityAuditView {
                            readonly_badge: "rb · 物理检材只读锁生效".to_string(),
                            readonly_detail: "调用执行中，已开启检材只读约束".to_string(),
                            redaction_policy: "masked".to_string(),
                            prompt_badge: "等待响应扫描".to_string(),
                            ..Default::default()
                        },
                        ..Default::default()
                    }),
                });
                None
            }
            McpActivityEvent::CallProgress {
                call_id,
                done,
                total,
                message,
            } => {
                let ratio = total
                    .filter(|t| *t > 0)
                    .map(|t| ((done as f64) / (t as f64)).clamp(0.0, 1.0) as f32)
                    .unwrap_or(0.0);
                if let Some((_, prog)) = self.in_flight.iter_mut().find(|(id, _)| *id == call_id) {
                    *prog = Some((ratio, message.clone()));
                }
                self.sync_in_flight_progress();
                if let Some(rec) = self.records.iter_mut().find(|r| r.call_id == call_id) {
                    if rec.status == McpCallStatus::Running {
                        rec.result_summary = if let Some(t) = total.filter(|v| *v > 0) {
                            let pct = ((done as f64) / (t as f64) * 100.0).min(100.0);
                            format!("{pct:.1}% · {message}")
                        } else {
                            message
                        };
                    }
                }
                None
            }
            McpActivityEvent::CallFinished {
                call_id,
                status,
                duration_ms,
                result_summary,
                error_code,
                case_mutated,
                response_bytes,
                detail,
            } => {
                if status == McpCallStatus::Blocked {
                    self.blocked_calls += 1;
                    self.last_event_was_block = true;
                    self.direction_headline = format!("安全策略拦截：{result_summary}");
                } else if status == McpCallStatus::Error {
                    self.direction_headline = format!("执行异常：{result_summary}");
                }
                if status == McpCallStatus::Success {
                    if let Some(rec) = self.records.iter().find(|r| r.call_id == call_id) {
                        if rec.is_mutating {
                            self.mutating_calls += 1;
                        }
                    }
                }

                if let Some(rec) = self.records.iter_mut().find(|r| r.call_id == call_id) {
                    rec.status = status;
                    rec.duration_ms = duration_ms;
                    rec.result_summary = result_summary;
                    rec.error_code = error_code;
                    rec.response_bytes = response_bytes;
                    rec.payload_bytes = response_bytes;
                    rec.estimated_tokens = (response_bytes.saturating_add(3)) / 4;
                    if let Some(d) = detail {
                        rec.dlp_hits = d.security.dlp_telemetry.clone();
                        rec.injection_scan = d.security.injection_scan.clone();
                        rec.export_sha256 = d
                            .export_info
                            .as_ref()
                            .map(|e| e.sha256.clone())
                            .filter(|s| !s.is_empty());
                        rec.detail = d;
                    }
                }

                self.in_flight.retain(|(id, _)| *id != call_id);
                self.sync_in_flight_progress();
                case_mutated
            }
            McpActivityEvent::CaseDataMutated { case_id } => Some(case_id),
        }
    }

    pub fn push_record(&mut self, rec: McpTraceRecord) {
        if self.records.len() >= MAX_TRACE_RECORDS {
            self.records.pop_back();
        }
        self.records.push_front(rec);
    }

    pub fn bump_trajectory(&mut self, phase: ForensicPhase) {
        if let Some((last_phase, cnt)) = self.trajectory_runs.last_mut() {
            if *last_phase == phase {
                *cnt += 1;
            } else {
                self.trajectory_runs.push((phase, 1));
            }
        } else {
            self.trajectory_runs.push((phase, 1));
        }
        if self.trajectory_runs.len() > 64 {
            let drop_n = self.trajectory_runs.len() - 64;
            self.trajectory_runs.drain(0..drop_n);
        }
    }

    pub fn has_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    pub fn next_synthetic_id(&mut self) -> u64 {
        self.synthetic_id_counter += 1;
        self.synthetic_id_counter
    }

    pub fn bump_synthetic_id_counter(&mut self, min_id: u64) {
        if min_id > self.synthetic_id_counter {
            self.synthetic_id_counter = min_id;
        }
    }

    /// Replaces trace & phase telemetry from a persisted case snapshot while keeping live
    /// embedded HTTP server & session connectivity metadata intact.
    pub fn replace_telemetry_preserving_runtime(&mut self, loaded: McpDirectionTracker) {
        if !loaded.active_client.is_empty() {
            self.active_client = loaded.active_client;
        } else if self.active_sessions == 0 {
            self.active_client.clear();
        }
        self.current_phase = loaded.current_phase;
        self.phase_counts = loaded.phase_counts;
        self.phase_captions = loaded.phase_captions;
        self.trajectory_runs = loaded.trajectory_runs;
        self.direction_headline = loaded.direction_headline;
        self.active_case_hint = loaded.active_case_hint;
        self.total_calls = loaded.total_calls;
        self.blocked_calls = loaded.blocked_calls;
        self.mutating_calls = loaded.mutating_calls;
        self.last_event_was_block = loaded.last_event_was_block;
        self.records = loaded.records;
        self.in_flight.clear();
        self.sync_in_flight_progress();
        self.bump_synthetic_id_counter(loaded.synthetic_id_counter);
    }

    /// Ensures no existing record in `self.records` collides with `reserved_call_id`.
    pub fn avoid_call_id_collision(&mut self, reserved_call_id: u64) {
        let has_dup = self.records.iter().any(|r| r.call_id == reserved_call_id);
        if !has_dup {
            return;
        }
        let used: HashSet<u64> = self.records.iter().map(|r| r.call_id).collect();
        for rec in self.records.iter_mut() {
            if rec.call_id == reserved_call_id {
                loop {
                    self.synthetic_id_counter += 1;
                    if self.synthetic_id_counter != reserved_call_id
                        && !used.contains(&self.synthetic_id_counter)
                    {
                        rec.call_id = self.synthetic_id_counter;
                        break;
                    }
                }
            }
        }
    }

    /// Formats a compressed macro trajectory string (e.g. `案件定位 → 卷结构探查 (×2) → 文件勘验 (×4)`).
    pub fn trajectory_text(&self) -> String {
        if self.trajectory_runs.is_empty() {
            return "尚未形成分析轨迹".to_string();
        }
        let start = self.trajectory_runs.len().saturating_sub(12);
        let segs: Vec<String> = self.trajectory_runs[start..]
            .iter()
            .map(|(phase, count)| {
                if *count > 1 {
                    format!("{} (×{count})", phase.label())
                } else {
                    phase.label().to_string()
                }
            })
            .collect();
        segs.join(" → ")
    }

    /// Clears only the in-memory UI telemetry buffers (never touches immutable `audit_log.jsonl`).
    pub fn clear_view(&mut self) {
        self.current_phase = None;
        self.phase_counts = [0; 5];
        self.phase_captions = Default::default();
        self.trajectory_runs.clear();
        self.active_call_id = None;
        self.direction_headline = if self.server_running {
            "监控视图已清空 · 等待下一次 AI 指令".to_string()
        } else {
            "监控视图已清空".to_string()
        };
        self.active_case_hint.clear();
        self.in_flight.clear();
        self.sync_in_flight_progress();
        self.total_calls = 0;
        self.blocked_calls = 0;
        self.mutating_calls = 0;
        self.last_event_was_block = false;
        self.records.clear();
    }
}

pub fn current_hms_utc() -> String {
    Utc::now().format("%H:%M:%S").to_string()
}

pub fn is_security_block_error(code: i32) -> bool {
    matches!(
        code,
        ERR_ISOLATION_BLOCK
            | ERR_POLICY_RAW_PII_FORBIDDEN
            | ERR_EXPORT_SIZE_EXCEEDED
            | ERR_HUMAN_APPROVAL_REQUIRED
            | ERR_HTML_EXPORT_FORBIDDEN
            | ERR_PATH_TRAVERSAL_BLOCKED
            | ERR_EVIDENCE_HALLUCINATION_BLOCKED
    )
}

fn sanitize_and_cap(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text_for_policy(raw, RedactionPolicy::Masked);
    let (cleaned, _) = sanitize_untrusted_text(&redacted, false);
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &cleaned[..end])
}

fn extract_client_intent(params: Option<&Value>) -> Option<String> {
    let raw = params
        .and_then(|p| p.pointer("/arguments/intent"))
        .or_else(|| params.and_then(|p| p.pointer("/_meta/intent")))
        .or_else(|| params.and_then(|p| p.pointer("/_meta/toolSummary")))
        .and_then(Value::as_str)?
        .trim();
    if raw.is_empty() {
        return None;
    }
    Some(sanitize_and_cap(raw, 160))
}

fn sanitize_redact_json_value(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            let redacted = redact_text_for_policy(s, RedactionPolicy::Masked);
            let (cleaned, _) = sanitize_untrusted_text(&redacted, true);
            Value::String(cleaned)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(k.clone(), sanitize_redact_json_value(val));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn build_request_json_redacted(method: &str, params: Option<&Value>) -> Value {
    let safe_params = params
        .map(sanitize_redact_json_value)
        .unwrap_or_else(|| json!({}));
    json!({
        "method": method,
        "params": safe_params,
    })
}

struct IntentDraft {
    rpc_method: String,
    target_name: String,
    phase: ForensicPhase,
    direction_title: String,
    phase_caption: String,
    case_id: Option<String>,
    file_id: Option<usize>,
    sector: Option<u64>,
    args_summary: String,
    is_mutating: bool,
}

impl IntentDraft {
    fn finalize(self, client_intent: Option<String>, request_json_redacted: Value) -> ParsedMcpIntent {
        ParsedMcpIntent {
            rpc_method: self.rpc_method,
            target_name: self.target_name,
            phase: self.phase,
            direction_title: self.direction_title,
            phase_caption: self.phase_caption,
            case_id: self.case_id,
            file_id: self.file_id,
            sector: self.sector,
            args_summary: self.args_summary,
            client_intent,
            request_json_redacted,
            is_mutating: self.is_mutating,
        }
    }
}

/// Classifies an incoming MCP JSON-RPC request into semantic investigation direction & phase.
/// Returns `None` for heartbeats (`ping`) and one-way `notifications/*`.
pub fn classify_mcp_request(method: &str, params: Option<&Value>) -> Option<ParsedMcpIntent> {
    if method == "ping" || method.starts_with("notifications/") {
        return None;
    }

    let client_intent = extract_client_intent(params);
    let request_json_redacted = build_request_json_redacted(method, params);

    let draft = match method {
        "initialize" => {
            let client = params
                .and_then(|p| p.get("clientInfo"))
                .and_then(|ci| ci.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("MCP 客户端");
            IntentDraft {
                rpc_method: method.to_string(),
                target_name: "initialize".to_string(),
                phase: ForensicPhase::Discovery,
                direction_title: format!("与客户端 {client} 建立 MCP 取证会话"),
                phase_caption: "会话握手".to_string(),
                case_id: None,
                file_id: None,
                sector: None,
                args_summary: sanitize_and_cap(
                    &params.map(|v| v.to_string()).unwrap_or_default(),
                    360,
                ),
                is_mutating: false,
            }
        }
        "tools/list" | "resources/list" | "resources/templates/list" | "prompts/list" => {
            let desc = match method {
                "tools/list" => "发现可用取证工具集",
                "resources/list" => "浏览静态取证资源目录",
                "resources/templates/list" => "获取案件资源 URI 模板",
                _ => "获取取证研判提示词模板",
            };
            IntentDraft {
                rpc_method: method.to_string(),
                target_name: method.to_string(),
                phase: ForensicPhase::Discovery,
                direction_title: desc.to_string(),
                phase_caption: "发现能力".to_string(),
                case_id: None,
                file_id: None,
                sector: None,
                args_summary: "{}".to_string(),
                is_mutating: false,
            }
        }
        "tools/call" => {
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown_tool");
            let args = params.and_then(|p| p.get("arguments"));
            classify_tool_call(tool_name, args)
        }
        "resources/read" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or("");
            classify_resource_read(uri)
        }
        "prompts/get" => {
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown_prompt");
            let case_id = params
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("case_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let (phase, direction_title, caption) = match name {
                "forensic_triage_boot_and_fs" => (
                    ForensicPhase::Structure,
                    "加载引导扇区与多分区初筛工作流".to_string(),
                    "引导初筛模板".to_string(),
                ),
                "forensic_deleted_and_ads_hunt" => (
                    ForensicPhase::Files,
                    "加载删除文件与 NTFS ADS 狩猎工作流".to_string(),
                    "深扫狩猎模板".to_string(),
                ),
                "forensic_ioc_and_exfil_correlation" => (
                    ForensicPhase::IocVerify,
                    "加载 IOC 研判与 DLP 防外泄关联工作流".to_string(),
                    "IOC 关联模板".to_string(),
                ),
                "forensic_court_ready_md_review" => (
                    ForensicPhase::Report,
                    "加载完整性验真与法庭 Markdown 报告审阅模板".to_string(),
                    "报告审阅模板".to_string(),
                ),
                other => (
                    ForensicPhase::Discovery,
                    format!("请求未知提示词模板 {other}"),
                    "提示词".to_string(),
                ),
            };
            IntentDraft {
                rpc_method: method.to_string(),
                target_name: name.to_string(),
                phase,
                direction_title,
                phase_caption: caption,
                case_id,
                file_id: None,
                sector: None,
                args_summary: sanitize_and_cap(
                    &params.map(|v| v.to_string()).unwrap_or_default(),
                    360,
                ),
                is_mutating: false,
            }
        }
        other => IntentDraft {
            rpc_method: other.to_string(),
            target_name: other.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("处理 MCP 请求 {other}"),
            phase_caption: other.to_string(),
            case_id: None,
            file_id: None,
            sector: None,
            args_summary: sanitize_and_cap(
                &params.map(|v| v.to_string()).unwrap_or_default(),
                360,
            ),
            is_mutating: false,
        },
    };

    Some(draft.finalize(client_intent, request_json_redacted))
}

fn has_cursor_arg(args: Option<&Value>) -> bool {
    args.and_then(|a| a.get("cursor"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn page_suffix(args: Option<&Value>) -> &'static str {
    if has_cursor_arg(args) {
        " (续页)"
    } else {
        ""
    }
}

fn window_extra_tags(args: Option<&Value>) -> String {
    let mut parts = Vec::new();
    if let Some(enc) = args
        .and_then(|a| a.get("encoding").or_else(|| a.get("text_encoding")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
    {
        parts.push(enc.to_string());
    }
    if let Some(rm) = args
        .and_then(|a| a.get("redaction_mode"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("masked"))
    {
        parts.push(rm.to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" · {}", parts.join(" · "))
    }
}

fn classify_tool_call(tool_name: &str, args: Option<&Value>) -> IntentDraft {
    let case_id = args
        .and_then(|a| a.get("case_id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let file_id = args
        .and_then(|a| a.get("file_id"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let sector = args
        .and_then(|a| a.get("target_sector").or_else(|| a.get("start_sector")))
        .and_then(Value::as_u64);
    let args_raw = if let Some(Value::Object(obj)) = args {
        if obj.contains_key("bitlocker_recovery_key") || obj.contains_key("bitlocker_fvek") {
            let mut scrubbed = obj.clone();
            if scrubbed.contains_key("bitlocker_recovery_key") {
                scrubbed.insert(
                    "bitlocker_recovery_key".to_string(),
                    Value::String("[REDACTED_RECOVERY_KEY]".to_string()),
                );
            }
            if scrubbed.contains_key("bitlocker_fvek") {
                scrubbed.insert(
                    "bitlocker_fvek".to_string(),
                    Value::String("[REDACTED_FVEK]".to_string()),
                );
            }
            Value::Object(scrubbed).to_string()
        } else {
            Value::Object(obj.clone()).to_string()
        }
    } else {
        args.map(|v| v.to_string()).unwrap_or_else(|| "{}".to_string())
    };
    let args_summary = sanitize_and_cap(&args_raw, 400);
    let pg = page_suffix(args);

    match tool_name {
        "seatool_list_cases" => {
            let q = args
                .and_then(|a| a.get("search_query"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let title = if q.is_empty() {
                format!("枚举工作区已有取证案件{pg}")
            } else {
                format!("按关键字 \"{}\" 检索案件{pg}", sanitize_and_cap(q, 40))
            };
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Discovery,
                direction_title: title,
                phase_caption: "枚举案件".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_get_volume_analysis" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Structure,
            direction_title: format!(
                "探查{}的分区布局、引导异常与 BPB 参数",
                case_ref(case_id.as_deref())
            ),
            phase_caption: "分区与 BPB".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_read_sector_window" => {
            let sec = sector.unwrap_or(0);
            let cnt = args.and_then(|a| a.get("sector_count")).and_then(Value::as_u64).unwrap_or(1);
            let extra = window_extra_tags(args);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Structure,
                direction_title: format!("只读查看扇区 #{sec} (共 {cnt} 扇区{extra})"),
                phase_caption: format!("读扇区 #{sec}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_virtual_dbr_preview" => {
            let sec = sector.unwrap_or(0);
            let dry_run = args.and_then(|a| a.get("dry_run")).and_then(Value::as_bool).unwrap_or(true);
            let title = if dry_run {
                format!("预演虚拟重定位 DBR 至扇区 #{sec} (只读预览)")
            } else {
                format!("执行内存虚拟重定位 DBR 至扇区 #{sec} 并重建索引")
            };
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Structure,
                direction_title: title,
                phase_caption: if dry_run {
                    format!("预演 DBR #{sec}")
                } else {
                    format!("重定位 #{sec}")
                },
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: !dry_run,
            }
        }
        "seatool_list_files" => {
            let pill = args
                .and_then(|a| a.get("filter_pill"))
                .and_then(Value::as_str)
                .unwrap_or("all");
            let q = args
                .and_then(|a| a.get("search_query"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let pill_zh = match pill {
                "has_iocs" => "含敏感线索文件",
                "deleted" => "已删除恢复文件",
                "hidden" => "隐藏属性文件",
                "ads" => "NTFS ADS 交换流",
                "sig_mismatch" => "扩展名伪装/签名不符文件",
                "tagged" => "已打标重点文件",
                _ => "全盘文件索引",
            };
            let title = if q.is_empty() {
                format!("筛选并浏览{pill_zh}{pg}")
            } else {
                format!("在{pill_zh}中搜索 \"{}\"{pg}", sanitize_and_cap(q, 36))
            };
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Files,
                direction_title: title,
                phase_caption: pill_zh.to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_read_file_window" => {
            let fid = file_id.unwrap_or(0);
            let off = args.and_then(|a| a.get("offset")).and_then(Value::as_u64).unwrap_or(0);
            let mode = args.and_then(|a| a.get("mode").or_else(|| a.get("view"))).and_then(Value::as_str).unwrap_or("auto");
            let extra = window_extra_tags(args);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Files,
                direction_title: format!("按需读取文件 #{fid} 窗口 (偏移 0x{off:X}, {mode}{extra})"),
                phase_caption: format!("读文件 #{fid}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_query_iocs" => {
            let cat = args.and_then(|a| a.get("category")).and_then(Value::as_str);
            let pub_only = args.and_then(|a| a.get("public_only")).and_then(Value::as_bool).unwrap_or(false);
            let scope_label = if pub_only { "仅公网 L0/L1" } else { "全部作用域" };
            let cat_label = cat.unwrap_or("全类别");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::IocVerify,
                direction_title: format!("检索 IOC 指标 ({cat_label} · {scope_label}){pg}"),
                phase_caption: format!("IOC:{cat_label}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_verify_evidence_integrity" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::IocVerify,
            direction_title: format!(
                "流式复核{}镜像哈希与防篡改审计链",
                case_ref(case_id.as_deref())
            ),
            phase_caption: "哈希与链验真".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_append_file_annotation" => {
            let fid = file_id.unwrap_or(0);
            let tag = args.and_then(|a| a.get("tag")).and_then(Value::as_str).unwrap_or("Notable");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("为文件 #{fid} 追加研判标注 [{tag}]"),
                phase_caption: format!("标注 #{fid}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_generate_report_preview" => {
            let sec = args.and_then(|a| a.get("section")).and_then(Value::as_u64);
            let sec_txt = sec.map(|s| format!("第 {s} 节")).unwrap_or_else(|| "完整".to_string());
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("预览纯 Markdown 取证报告 ({sec_txt})"),
                phase_caption: "预览报告".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_export_isolated_copy" => {
            let fid = file_id.unwrap_or(0);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("向隔离沙箱导出文件 #{fid} 只读副本"),
                phase_caption: format!("导出 #{fid}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_export_markdown_report" => {
            let fmt = args.and_then(|a| a.get("format")).and_then(Value::as_str).unwrap_or("md");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("固化导出案件报告 ({fmt}) 至 reports/"),
                phase_caption: format!("导出 .{fmt}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_list_dir_tree" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Files,
            direction_title: format!("浏览{}分区与目录层级树{pg}", case_ref(case_id.as_deref())),
            phase_caption: "目录树".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_query_timeline" => {
            let src = args.and_then(|a| a.get("source")).and_then(Value::as_str).unwrap_or("全部来源");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Files,
                direction_title: format!("检索多源超级时间线 ({src}){pg}"),
                phase_caption: "超级时间线".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_list_carved_hits" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Files,
            direction_title: format!("列出{}未分配空间雕复命中{pg}", case_ref(case_id.as_deref())),
            phase_caption: "签名雕复".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_read_carved_window" => {
            let hid = args.and_then(|a| a.get("hit_id")).and_then(Value::as_u64).unwrap_or(0);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Files,
                direction_title: format!("按需查看雕复命中 #{hid} 数据窗口"),
                phase_caption: format!("雕复 #{hid}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_export_carved_hit" => {
            let hid = args.and_then(|a| a.get("hit_id")).and_then(Value::as_u64).unwrap_or(0);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("向隔离沙箱导出雕复命中 #{hid}"),
                phase_caption: format!("导出雕复 #{hid}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_get_host_artifacts" => {
            let cat = args.and_then(|a| a.get("category")).and_then(Value::as_str).unwrap_or("全类别");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Discovery,
                direction_title: format!("读取主机与 OS 工件 ({cat}){pg}"),
                phase_caption: "系统工件".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_add_bookmark" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Report,
            direction_title: format!("锚定扇区摘要并写入证据书签"),
            phase_caption: "证据书签".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_add_evidence_edge" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Report,
            direction_title: "向因果图谱追加取证关联边".to_string(),
            phase_caption: "因果图谱".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_get_evidence_graph" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("读取{}证据书签与因果图谱", case_ref(case_id.as_deref())),
            phase_caption: "证据图谱".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_scan_rules" => {
            let persist = args.and_then(|a| a.get("persist")).and_then(Value::as_bool).unwrap_or(false);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::IocVerify,
                direction_title: if persist {
                    "执行自定义规则/关键词扫描并落盘线索".to_string()
                } else {
                    "执行自定义规则/关键词只读扫描".to_string()
                },
                phase_caption: "规则扫描".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: persist,
            }
        }
        "seatool_query_audit_log" => {
            let has_before = args.and_then(|a| a.get("before_seq")).and_then(Value::as_u64).is_some();
            let audit_pg = if has_before { " (续页)" } else { pg };
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("检索{}审计日志与哈希链状态{audit_pg}", case_ref(case_id.as_deref())),
                phase_caption: "审计检索".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_check_egress_dlp" => {
            let target = args
                .and_then(|a| a.get("target"))
                .and_then(Value::as_str)
                .unwrap_or("external_threat_intel");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::IocVerify,
                direction_title: format!("执行 4 级外发 DLP 分类校验 (目标: {target})"),
                phase_caption: "DLP 校验".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_parse_sector_template" => {
            let sec = sector.unwrap_or(0);
            let tmpl = args
                .and_then(|a| a.get("template"))
                .and_then(Value::as_str)
                .unwrap_or("auto");
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Structure,
                direction_title: format!("按结构化模板 ({tmpl}) 解析扇区 #{sec}"),
                phase_caption: format!("模板 #{sec}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_search_raw_bytes" => {
            let queries_list: Vec<&str> = args
                .and_then(|a| a.get("queries"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let enc_arg = args
                .and_then(|a| a.get("encoding").or_else(|| a.get("text_encoding")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let ci = args
                .and_then(|a| a.get("case_insensitive"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let queries_has_non_hex = !queries_list.is_empty()
                && queries_list
                    .iter()
                    .any(|s| s.bytes().any(|b| !b.is_ascii_hexdigit() && b != b' '));
            let mode = args
                .and_then(|a| a.get("mode"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(if enc_arg.is_some() || ci || queries_has_non_hex {
                    "text"
                } else {
                    "hex"
                });
            let enc = enc_arg.unwrap_or("auto");
            let start_off = args.and_then(|a| a.get("start_offset")).and_then(Value::as_u64).unwrap_or(0);
            let off_suffix = if start_off > 0 {
                format!(" @0x{start_off:X}")
            } else {
                String::new()
            };
            let mode_enc = if mode.eq_ignore_ascii_case("text") {
                format!("text/{enc}")
            } else {
                mode.to_string()
            };
            let q = args
                .and_then(|a| a.get("query"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let title = if queries_list.len() > 1 {
                format!(
                    "全盘批量搜索 ({mode_enc}: \"{}\" 等 {} 词{off_suffix})",
                    sanitize_and_cap(queries_list[0], 24),
                    queries_list.len()
                )
            } else {
                let single = if q.is_empty() && !queries_list.is_empty() {
                    queries_list[0]
                } else {
                    q
                };
                format!("全盘原始搜索 ({mode_enc}: \"{}\"{off_suffix})", sanitize_and_cap(single, 32))
            };
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Structure,
                direction_title: title,
                phase_caption: if queries_list.len() > 1 {
                    format!("批量搜索 ×{}", queries_list.len())
                } else {
                    "原始字节搜索".to_string()
                },
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: false,
            }
        }
        "seatool_export_raw_range" => {
            let off = args
                .and_then(|a| a.get("start_offset"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let len = args
                .and_then(|a| a.get("length"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("只读选块导出 [0x{off:X}, +{len} B] 至 exports/"),
                phase_caption: "选块导出".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_export_raw_image" => {
            let pidx = args
                .and_then(|a| a.get("partition_index"))
                .and_then(Value::as_u64);
            let scope = pidx
                .map(|p| format!("分区 #{p}"))
                .unwrap_or_else(|| "全盘逻辑镜像".to_string());
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::Report,
                direction_title: format!("只读转存 {scope} 为标准 RAW (.dd) 并双哈希复核"),
                phase_caption: "转存 .dd".to_string(),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_pin_finding" => {
            let title = args
                .and_then(|a| a.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("取证结论");
            let anchor = args
                .and_then(|a| a.get("evidence_anchor"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let anchor_short = sanitize_and_cap(anchor, 28);
            let title_short = sanitize_and_cap(title, 20);
            IntentDraft {
                rpc_method: "tools/call".to_string(),
                target_name: tool_name.to_string(),
                phase: ForensicPhase::IocVerify,
                direction_title: format!("登记关键线索至证据篮 ({anchor_short})"),
                phase_caption: format!("证据篮: {title_short}"),
                case_id,
                file_id,
                sector,
                args_summary,
                is_mutating: true,
            }
        }
        "seatool_list_findings" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::IocVerify,
            direction_title: format!(
                "查询{}证据篮线索与人工复核状态{pg}",
                case_ref(case_id.as_deref())
            ),
            phase_caption: "查询证据篮".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_list_sources" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("枚举{}的多源异构检材清单{pg}", case_ref(case_id.as_deref())),
            phase_caption: "枚举检材源".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_get_source_detail" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Structure,
            direction_title: format!("查看{}单个检材详情与卷摘要", case_ref(case_id.as_deref())),
            phase_caption: "检材详情".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_correlate_iocs" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::IocVerify,
            direction_title: format!("检索{}跨源敏感线索 (IOC) 碰撞{pg}", case_ref(case_id.as_deref())),
            phase_caption: "跨源 IOC 关联".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_correlate_hashes" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::IocVerify,
            direction_title: format!("检索{}跨源同源物理文件 SHA-256 碰撞{pg}", case_ref(case_id.as_deref())),
            phase_caption: "跨源哈希碰撞".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        "seatool_create_case" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: "在只读工作区创建新的独立取证案件目录".to_string(),
            phase_caption: "创建独立案件".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_ingest_source" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("对{}内已登记检材执行只读分级入库与索引构建", case_ref(case_id.as_deref())),
            phase_caption: "检材分级入库".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_register_evidence_source" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("登记并分级入库外部只读检材到{}", case_ref(case_id.as_deref())),
            phase_caption: "登记外部检材".to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: true,
        },
        "seatool_query_sqlite" | "seatool_search_text" | "seatool_inspect_pcap" => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: tool_name.to_owned(),
            phase: ForensicPhase::Files,
            direction_title: match tool_name {
                "seatool_query_sqlite" => "只读查询 SQLite 证据",
                "seatool_search_text" => "搜索索引文件文本",
                _ => "只读检查网络抓包",
            }.to_owned(),
            phase_caption: "证据内容检查".to_owned(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
        other => IntentDraft {
            rpc_method: "tools/call".to_string(),
            target_name: other.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: format!("调用未知工具 {other}"),
            phase_caption: other.to_string(),
            case_id,
            file_id,
            sector,
            args_summary,
            is_mutating: false,
        },
    }
}

fn classify_resource_read(uri: &str) -> IntentDraft {
    let trimmed = uri.trim();
    let rest = trimmed.strip_prefix("forensic://").unwrap_or(trimmed);
    let path_only = rest.split('?').next().unwrap_or(rest);

    if path_only == "cases" {
        return IntentDraft {
            rpc_method: "resources/read".to_string(),
            target_name: trimmed.to_string(),
            phase: ForensicPhase::Discovery,
            direction_title: "读取工作区案件总览资源 forensic://cases".to_string(),
            phase_caption: "案件资源".to_string(),
            case_id: None,
            file_id: None,
            sector: None,
            args_summary: sanitize_and_cap(trimmed, 300),
            is_mutating: false,
        };
    }

    let segs: Vec<&str> = path_only.split('/').collect();
    let case_id = if segs.len() >= 2 && segs[0] == "case" {
        Some(segs[1].to_string())
    } else {
        None
    };

    let (phase, direction_title, caption, file_id) = match segs.get(2..) {
        Some(["meta"]) => (
            ForensicPhase::Discovery,
            format!("读取{}元数据资源", case_ref(case_id.as_deref())),
            "案件元数据".to_string(),
            None,
        ),
        Some(["volume"]) => (
            ForensicPhase::Structure,
            format!("读取{}卷与分区结构资源", case_ref(case_id.as_deref())),
            "卷资源".to_string(),
            None,
        ),
        Some(["file", fid_s, "metadata"]) => {
            let fid = fid_s.parse::<usize>().ok();
            (
                ForensicPhase::Files,
                format!("读取文件 #{} 元数据资源", fid_s),
                format!("文件 #{fid_s}"),
                fid,
            )
        }
        Some(["file", fid_s, "window"]) => {
            let fid = fid_s.parse::<usize>().ok();
            (
                ForensicPhase::Files,
                format!("读取文件 #{} 数据窗口资源", fid_s),
                format!("窗口 #{fid_s}"),
                fid,
            )
        }
        Some(["iocs", "summary"]) => (
            ForensicPhase::IocVerify,
            format!("读取{} IOC 分类汇总资源", case_ref(case_id.as_deref())),
            "IOC 汇总".to_string(),
            None,
        ),
        Some(["audit-log"]) => (
            ForensicPhase::Report,
            format!("读取{}防篡改审计日志资源", case_ref(case_id.as_deref())),
            "审计日志".to_string(),
            None,
        ),
        Some(["report.md"]) => (
            ForensicPhase::Report,
            format!("读取{} Markdown 取证报告资源", case_ref(case_id.as_deref())),
            "报告资源".to_string(),
            None,
        ),
        Some(["timeline"]) => (
            ForensicPhase::Files,
            format!("读取{}超级时间线资源", case_ref(case_id.as_deref())),
            "时间线资源".to_string(),
            None,
        ),
        Some(["carved"]) => (
            ForensicPhase::Files,
            format!("读取{}雕复命中资源", case_ref(case_id.as_deref())),
            "雕复资源".to_string(),
            None,
        ),
        Some(["artifacts"]) => (
            ForensicPhase::Discovery,
            format!("读取{}主机工件资源", case_ref(case_id.as_deref())),
            "工件资源".to_string(),
            None,
        ),
        Some(["graph"]) => (
            ForensicPhase::Discovery,
            format!("读取{}证据因果图谱资源", case_ref(case_id.as_deref())),
            "图谱资源".to_string(),
            None,
        ),
        _ => (
            ForensicPhase::Discovery,
            format!("读取取证资源 {}", sanitize_and_cap(trimmed, 80)),
            "读取资源".to_string(),
            None,
        ),
    };

    IntentDraft {
        rpc_method: "resources/read".to_string(),
        target_name: trimmed.to_string(),
        phase,
        direction_title,
        phase_caption: caption,
        case_id,
        file_id,
        sector: None,
        args_summary: sanitize_and_cap(trimmed, 300),
        is_mutating: false,
    }
}

fn case_ref(case_id: Option<&str>) -> String {
    match case_id {
        Some(c) if !c.trim().is_empty() => format!("案件 {c} "),
        _ => "目标案件".to_string(),
    }
}

/// Produces a concise human-readable summary of a successful JSON-RPC response payload.
pub fn summarize_mcp_result(method: &str, target_name: &str, result: &Value) -> String {
    match method {
        "initialize" => {
            let proto = result
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            format!("会话初始化成功 (MCP {proto})")
        }
        "tools/list" => {
            let n = result
                .get("tools")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            format!("已返回 {n} 个取证工具定义")
        }
        "resources/list" => {
            let n = result
                .get("resources")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            format!("已返回 {n} 个静态资源")
        }
        "resources/templates/list" => {
            let n = result
                .get("resourceTemplates")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            format!("已返回 {n} 个资源模板")
        }
        "prompts/list" => {
            let n = result
                .get("prompts")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            format!("已返回 {n} 个研判工作流模板")
        }
        "resources/read" => {
            let n = result
                .get("contents")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            format!("已读取 {n} 段资源内容")
        }
        "prompts/get" => "已下发取证研判工作流指引".to_string(),
        "tools/call" => {
            let sc = result.get("structuredContent").unwrap_or(result);
            match target_name {
                "seatool_list_cases" => {
                    let ret = sc
                        .get("cases")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let total = sc.get("total_matching").and_then(Value::as_u64).unwrap_or(ret as u64);
                    format!("返回 {ret}/{total} 个匹配案件")
                }
                "seatool_get_volume_analysis" => {
                    let parts = sc
                        .get("partitions")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let active = sc.get("active_dbr_sector").and_then(Value::as_u64).unwrap_or(0);
                    let anom = sc.get("has_boot_anomaly").and_then(Value::as_bool).unwrap_or(false);
                    format!(
                        "{parts} 个分区 · 活动 DBR #{active}{}",
                        if anom { " · 检出引导异常" } else { "" }
                    )
                }
                "seatool_list_files" => {
                    let ret = sc
                        .get("items")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let has_more = sc
                        .get("page_info")
                        .and_then(|p| p.get("has_more"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    format!(
                        "返回 {ret} 条文件记录{}",
                        if has_more { "（仍有下一页）" } else { "" }
                    )
                }
                "seatool_read_file_window" | "seatool_read_sector_window" => {
                    let bytes = sc.get("bytes_read").and_then(Value::as_u64).unwrap_or(0);
                    let mode = sc
                        .get("redaction_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("masked");
                    format!("已脱敏读取 {bytes} B ({mode})")
                }
                "seatool_query_iocs" => {
                    let ret = sc
                        .get("items")
                        .and_then(Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    format!("命中 {ret} 条脱敏 IOC")
                }
                "seatool_virtual_dbr_preview" => {
                    let dry = sc.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                    let sec = sc.get("target_sector").and_then(Value::as_u64).unwrap_or(0);
                    if dry {
                        format!("已完成扇区 #{sec} 只读 DBR 预演")
                    } else {
                        let cnt = sc.get("detected_file_count").and_then(Value::as_u64).unwrap_or(0);
                        format!("已切换至扇区 #{sec}，检出 {cnt} 项文件")
                    }
                }
                "seatool_verify_evidence_integrity" => {
                    let img_ok = sc
                        .get("image_verification")
                        .and_then(|v| v.get("is_match"))
                        .and_then(Value::as_bool);
                    let chain_ok = sc
                        .get("audit_chain")
                        .and_then(|v| v.get("valid"))
                        .and_then(Value::as_bool);
                    format!(
                        "镜像校验={} · 审计链校验={}",
                        img_ok.map(|b| if b { "通过" } else { "不一致" }).unwrap_or("跳过"),
                        chain_ok.map(|b| if b { "完整" } else { "断链" }).unwrap_or("跳过")
                    )
                }
                "seatool_generate_report_preview" => {
                    let trunc = sc
                        .get("truncated_by_budget")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if trunc {
                        "已生成报告预览（受字节预算截断）".to_string()
                    } else {
                        "已生成纯 Markdown 报告预览".to_string()
                    }
                }
                "seatool_append_file_annotation" => {
                    let tag = sc
                        .get("annotation")
                        .and_then(|a| a.get("tag"))
                        .and_then(Value::as_str)
                        .unwrap_or("已写入");
                    format!("批注已写入数据库并记入审计链 ({tag})")
                }
                "seatool_export_isolated_copy" => {
                    let rel = sc
                        .get("export_record")
                        .and_then(|r| r.get("export_rel_path"))
                        .and_then(Value::as_str)
                        .unwrap_or("exports/");
                    format!("已提取只读副本至 {rel}")
                }
                "seatool_export_markdown_report" => {
                    let rel = sc
                        .get("report_rel_path")
                        .and_then(Value::as_str)
                        .unwrap_or("reports/");
                    format!("已导出至 {rel}")
                }
                "seatool_list_dir_tree" => {
                    let n = sc.get("nodes").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {n} 个目录层级节点")
                }
                "seatool_query_timeline" => {
                    let n = sc.get("events").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {n} 条时间线事件")
                }
                "seatool_list_carved_hits" => {
                    let n = sc.get("hits").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {n} 条雕复命中")
                }
                "seatool_read_carved_window" => {
                    let bytes = sc.get("bytes_read").and_then(Value::as_u64).unwrap_or(0);
                    format!("已脱敏读取雕复数据 {bytes} B")
                }
                "seatool_export_carved_hit" => {
                    let rel = sc
                        .get("export_record")
                        .and_then(|r| r.get("export_rel_path"))
                        .and_then(Value::as_str)
                        .unwrap_or("exports/");
                    format!("已导出雕复命中至 {rel}")
                }
                "seatool_get_host_artifacts" => {
                    let n = sc.get("artifacts").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {n} 条主机与 OS 工件")
                }
                "seatool_add_bookmark" => "已生成物理扇区哈希锚点并保存书签".to_string(),
                "seatool_add_evidence_edge" => "已追加因果关联边至图谱".to_string(),
                "seatool_get_evidence_graph" => {
                    let b = sc.get("bookmarks").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    let e = sc.get("edges").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {b} 条书签与 {e} 条因果边")
                }
                "seatool_scan_rules" => {
                    let n = sc.get("matched_hits").and_then(Value::as_u64).unwrap_or(0);
                    format!("规则扫描命中 {n} 处线索")
                }
                "seatool_query_audit_log" => {
                    let n = sc.get("entries").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("返回 {n} 条审计日志")
                }
                "seatool_check_egress_dlp" => {
                    let allowed = sc.get("allowed").and_then(Value::as_bool).unwrap_or(false);
                    let tier = sc.get("tier").and_then(Value::as_str).unwrap_or("L3RawEvidence");
                    if allowed {
                        format!("DLP 放行 ({tier})")
                    } else {
                        format!("DLP 拦截 ({tier})")
                    }
                }
                "seatool_parse_sector_template" => {
                    let lbl = sc
                        .get("template_label")
                        .and_then(Value::as_str)
                        .unwrap_or("扇区模板");
                    let sec = sc.get("start_sector").and_then(Value::as_u64).unwrap_or(0);
                    format!("已完成扇区 #{sec} {lbl} 解析")
                }
                "seatool_search_raw_bytes" => {
                    let n = sc.get("total_hits").and_then(Value::as_u64).unwrap_or(0);
                    let r = sc.get("returned_hits").and_then(Value::as_u64).unwrap_or(n);
                    if r < n {
                        format!("全盘搜索共命中 {n} 处偏移 (当前返回 {r} 条)")
                    } else {
                        format!("全盘搜索命中 {n} 处偏移")
                    }
                }
                "seatool_export_raw_range" => {
                    let rel = sc
                        .get("export_rel_path")
                        .and_then(Value::as_str)
                        .unwrap_or("exports/");
                    let sz = sc.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
                    format!("已选块导出 {sz} B 至 {rel}")
                }
                "seatool_export_raw_image" => {
                    let rel = sc
                        .get("export_rel_path")
                        .and_then(Value::as_str)
                        .unwrap_or("exports/");
                    let ok = sc.get("verified_match").and_then(Value::as_bool);
                    let vtxt = match ok {
                        Some(true) => "双哈希一致",
                        Some(false) => "哈希异常",
                        None => "未启用回读复核",
                    };
                    format!("已转存至 {rel} ({vtxt})")
                }
                "seatool_pin_finding" => {
                    let fid = sc.get("finding").and_then(|f| f.get("id")).and_then(Value::as_u64).unwrap_or(0);
                    let cat = sc.get("finding").and_then(|f| f.get("category")).and_then(Value::as_str).unwrap_or("");
                    format!("已登记线索 #{fid} [{cat}] 至证据篮 (待核验)")
                }
                "seatool_list_findings" => {
                    let total = sc.get("counts").and_then(|c| c.get("total")).and_then(Value::as_u64).unwrap_or(0);
                    let verified = sc.get("counts").and_then(|c| c.get("verified")).and_then(Value::as_u64).unwrap_or(0);
                    let pending = sc.get("counts").and_then(|c| c.get("pending")).and_then(Value::as_u64).unwrap_or(0);
                    let excluded = sc.get("counts").and_then(|c| c.get("excluded")).and_then(Value::as_u64).unwrap_or(0);
                    format!("证据篮共 {total} 条（已验真 {verified} / 待核验 {pending} / 已排除 {excluded}）")
                }
                "seatool_list_sources" => {
                    let ret = sc.get("returned_count").and_then(Value::as_u64).unwrap_or(0);
                    let total = sc.get("total_matching").and_then(Value::as_u64).unwrap_or(ret);
                    format!("返回 {ret}/{total} 个检材源")
                }
                "seatool_get_source_detail" => {
                    let sid = sc.get("source").and_then(|s| s.get("source_id")).and_then(Value::as_str).unwrap_or("");
                    let files = sc.get("source").and_then(|s| s.get("file_count")).and_then(Value::as_u64).unwrap_or(0);
                    format!("检材 {sid} 详情（{files} 个文件/条目）")
                }
                "seatool_correlate_iocs" => {
                    let total = sc.get("total_matching").and_then(Value::as_u64).unwrap_or(0);
                    format!("检出 {total} 组跨源 IOC 碰撞")
                }
                "seatool_correlate_hashes" => {
                    let total = sc.get("total_matching").and_then(Value::as_u64).unwrap_or(0);
                    format!("检出 {total} 组跨源 SHA-256 文件碰撞")
                }
                "seatool_create_case" => {
                    let cid = sc.get("case_id").and_then(Value::as_str).unwrap_or("");
                    format!("已创建案件 {cid}")
                }
                "seatool_ingest_source" => {
                    let sid = sc.get("source_id").and_then(Value::as_str).unwrap_or("");
                    let files = sc.get("file_count").and_then(Value::as_u64).unwrap_or(0);
                    let iocs = sc.get("ioc_count").and_then(Value::as_u64).unwrap_or(0);
                    format!("检材 {sid} 入库完成（{files} 文件，{iocs} IOC）")
                }
                "seatool_register_evidence_source" => {
                    let n = sc.get("registered_sources").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
                    format!("已登记 {n} 份外部只读检材")
                }
                _ => "工具执行完成".to_string(),
            }
        }
        _ => "调用完成".to_string(),
    }
}

fn utf8_seq_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if (0xC2..=0xDF).contains(&b) {
        2
    } else if (0xE0..=0xEF).contains(&b) {
        3
    } else if (0xF0..=0xF4).contains(&b) {
        4
    } else {
        0
    }
}

fn try_decode_utf8_at(bytes: &[u8], pos: usize, unmasked_end: usize) -> Option<(char, usize)> {
    let n = utf8_seq_len(bytes[pos]);
    if n < 2 || pos + n > unmasked_end {
        return None;
    }
    let s = std::str::from_utf8(&bytes[pos..pos + n]).ok()?;
    let ch = s.chars().next()?;
    if ch.is_control() || ch == '\u{FFFD}' {
        None
    } else {
        Some((ch, n))
    }
}

fn try_decode_gbk_at(bytes: &[u8], pos: usize, unmasked_end: usize) -> Option<(char, usize)> {
    let b0 = bytes[pos];
    if !(0x81..=0xFE).contains(&b0) {
        return None;
    }
    if pos + 2 <= unmasked_end {
        let b1 = bytes[pos + 1];
        if (0x40..=0xFE).contains(&b1) && b1 != 0x7F {
            let (cow, had_err) = GB18030.decode_without_bom_handling(&bytes[pos..pos + 2]);
            if !had_err {
                let mut chars = cow.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    if !ch.is_control() && ch != '\u{FFFD}' {
                        return Some((ch, 2));
                    }
                }
            }
        }
        if (0x30..=0x39).contains(&b1) && pos + 4 <= unmasked_end {
            let b2 = bytes[pos + 2];
            let b3 = bytes[pos + 3];
            if (0x81..=0xFE).contains(&b2) && (0x30..=0x39).contains(&b3) {
                let (cow, had_err) = GB18030.decode_without_bom_handling(&bytes[pos..pos + 4]);
                if !had_err {
                    let mut chars = cow.chars();
                    if let (Some(ch), None) = (chars.next(), chars.next()) {
                        if !ch.is_control() && ch != '\u{FFFD}' {
                            return Some((ch, 4));
                        }
                    }
                }
            }
        }
    }
    None
}

fn decode_window_tokens(bytes: &[u8], masked_flags: &[bool], encoding_mode: i32) -> Vec<(usize, usize, char)> {
    let mut tokens = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        if masked_flags.get(pos).copied().unwrap_or(false) {
            tokens.push((pos, pos + 1, '*'));
            pos += 1;
            continue;
        }
        let mut unmasked_end = pos;
        while unmasked_end < bytes.len() && !masked_flags.get(unmasked_end).copied().unwrap_or(false) {
            unmasked_end += 1;
        }
        let b = bytes[pos];
        if (0x20..=0x7E).contains(&b) {
            tokens.push((pos, pos + 1, b as char));
            pos += 1;
            continue;
        }
        match encoding_mode {
            1 => {
                if let Some((ch, len)) = try_decode_utf8_at(bytes, pos, unmasked_end) {
                    tokens.push((pos, pos + len, ch));
                    pos += len;
                    continue;
                }
            }
            2 => {
                if let Some((ch, len)) = try_decode_gbk_at(bytes, pos, unmasked_end) {
                    tokens.push((pos, pos + len, ch));
                    pos += len;
                    continue;
                }
            }
            3 => {}
            _ => {
                if let Some((ch, len)) = try_decode_utf8_at(bytes, pos, unmasked_end) {
                    tokens.push((pos, pos + len, ch));
                    pos += len;
                    continue;
                }
                if let Some((ch, len)) = try_decode_gbk_at(bytes, pos, unmasked_end) {
                    tokens.push((pos, pos + len, ch));
                    pos += len;
                    continue;
                }
            }
        }
        tokens.push((pos, pos + 1, '.'));
        pos += 1;
    }
    tokens
}

/// Formats an aligned byte window into 16-byte Hex + ASCII/UTF-8/GBK dual-column rows
/// with clean pre / highlighted-hit / post spans.
/// `encoding_mode`: `0` = Auto (UTF-8 + GBK + ASCII), `1` = UTF-8, `2` = GBK/GB18030, `3` = ASCII.
pub fn format_hex_compare_rows(hit: &McpSearchHitPreview, encoding_mode: i32) -> Vec<HexCompareLine> {
    if hit.redacted_window_bytes.is_empty() {
        if hit.fallback_hex.is_empty() && hit.fallback_ascii.is_empty() {
            return Vec::new();
        }
        return vec![HexCompareLine {
            offset_hex: hit.offset_hex.clone(),
            hex_pre: String::new(),
            hex_hit: hit.fallback_hex.clone(),
            hex_post: String::new(),
            text_pre: String::new(),
            text_hit: hit.fallback_ascii.clone(),
            text_post: String::new(),
            has_hit: !hit.fallback_hex.is_empty() || !hit.fallback_ascii.is_empty(),
        }];
    }

    let bytes = &hit.redacted_window_bytes;
    let tokens = decode_window_tokens(bytes, &hit.masked_flags, encoding_mode);
    let hit_s = hit.highlight_rel_start.min(bytes.len());
    let hit_e = hit.highlight_rel_end.min(bytes.len());
    let has_valid_hit = hit_s < hit_e;

    let mut rows = Vec::with_capacity(bytes.len().div_ceil(16));
    let mut tok_idx = 0usize;

    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let row_base = row_idx * 16;
        let row_end = row_base + chunk.len();
        let abs_offset = hit.window_base_offset.saturating_add(row_base as u64);

        let mut hex_pre = String::with_capacity(52);
        let mut hex_hit = String::with_capacity(24);
        let mut hex_post = String::with_capacity(52);
        let mut row_has_hit = false;

        for (i, &b) in chunk.iter().enumerate() {
            let abs_i = row_base + i;
            let sep = if i == 0 {
                ""
            } else if i == 8 {
                "  "
            } else {
                " "
            };
            let byte_txt = if hit.masked_flags.get(abs_i).copied().unwrap_or(false) {
                "XX".to_string()
            } else {
                format!("{b:02X}")
            };

            if !has_valid_hit {
                hex_pre.push_str(sep);
                hex_pre.push_str(&byte_txt);
            } else if abs_i < hit_s {
                hex_pre.push_str(sep);
                hex_pre.push_str(&byte_txt);
            } else if abs_i < hit_e {
                row_has_hit = true;
                if hex_hit.is_empty() {
                    hex_pre.push_str(sep);
                } else {
                    hex_hit.push_str(sep);
                }
                hex_hit.push_str(&byte_txt);
            } else {
                hex_post.push_str(sep);
                hex_post.push_str(&byte_txt);
            }
        }

        let mut text_pre = String::with_capacity(16);
        let mut text_hit = String::with_capacity(16);
        let mut text_post = String::with_capacity(16);

        while tok_idx < tokens.len() && tokens[tok_idx].0 < row_base {
            tok_idx += 1;
        }
        let mut cur = tok_idx;
        while cur < tokens.len() && tokens[cur].0 < row_end {
            let (ts, te, ch) = tokens[cur];
            if !has_valid_hit {
                text_pre.push(ch);
            } else if ts < hit_e && te > hit_s {
                row_has_hit = true;
                text_hit.push(ch);
            } else if te <= hit_s {
                text_pre.push(ch);
            } else {
                text_post.push(ch);
            }
            cur += 1;
        }
        tok_idx = cur;

        rows.push(HexCompareLine {
            offset_hex: format!("0x{abs_offset:08X}"),
            hex_pre,
            hex_hit,
            hex_post,
            text_pre,
            text_hit,
            text_post,
            has_hit: row_has_hit,
        });
    }

    rows
}

fn format_json_primitive(val: &Value) -> String {
    match val {
        Value::String(s) => {
            if s.chars().count() > 280 {
                let head: String = s.chars().take(280).collect();
                let mut quoted = serde_json::to_string(&format!("{head}…")).unwrap_or_default();
                if quoted.len() > 2 {
                    quoted.push_str(&format!(" (共 {} 字符)", s.chars().count()));
                }
                quoted
            } else {
                serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
            }
        }
        _ => serde_json::to_string(val).unwrap_or_else(|_| "null".to_string()),
    }
}

fn push_json_lines_walk(
    val: &Value,
    path: &str,
    depth: usize,
    key_prefix: Option<&str>,
    comma: &str,
    collapsed: &HashSet<String>,
    max_lines: usize,
    out: &mut Vec<FoldableJsonLine>,
    truncated: &mut bool,
) {
    if out.len() >= max_lines {
        *truncated = true;
        return;
    }
    let indent = "  ".repeat(depth);
    let prefix = match key_prefix {
        Some(k) => {
            let kq = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
            format!("{kq}: ")
        }
        None => String::new(),
    };

    match val {
        Value::Object(map) => {
            if map.is_empty() {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: String::new(),
                    is_foldable: false,
                    is_folded: false,
                    text: format!("{prefix}{{}}{comma}"),
                });
                return;
            }
            if collapsed.contains(path) {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: path.to_string(),
                    is_foldable: true,
                    is_folded: true,
                    text: format!("{prefix}{{ ... ({} 字段) }}{comma}", map.len()),
                });
                return;
            }
            out.push(FoldableJsonLine {
                line_no: out.len() + 1,
                indent: indent.clone(),
                fold_path: path.to_string(),
                is_foldable: true,
                is_folded: false,
                text: format!("{prefix}{{"),
            });
            let total = map.len();
            for (idx, (k, child)) in map.iter().enumerate() {
                if out.len() >= max_lines {
                    *truncated = true;
                    break;
                }
                let child_comma = if idx + 1 < total { "," } else { "" };
                let child_path = format!("{path}.{k}");
                push_json_lines_walk(
                    child,
                    &child_path,
                    depth + 1,
                    Some(k),
                    child_comma,
                    collapsed,
                    max_lines,
                    out,
                    truncated,
                );
            }
            if out.len() < max_lines {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: String::new(),
                    is_foldable: false,
                    is_folded: false,
                    text: format!("}}{comma}"),
                });
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: String::new(),
                    is_foldable: false,
                    is_folded: false,
                    text: format!("{prefix}[]{comma}"),
                });
                return;
            }
            if collapsed.contains(path) {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: path.to_string(),
                    is_foldable: true,
                    is_folded: true,
                    text: format!("{prefix}[ ... ({} 项) ]{comma}", arr.len()),
                });
                return;
            }
            out.push(FoldableJsonLine {
                line_no: out.len() + 1,
                indent: indent.clone(),
                fold_path: path.to_string(),
                is_foldable: true,
                is_folded: false,
                text: format!("{prefix}["),
            });
            let total = arr.len();
            for (idx, child) in arr.iter().enumerate() {
                if out.len() >= max_lines {
                    *truncated = true;
                    break;
                }
                let child_comma = if idx + 1 < total { "," } else { "" };
                let child_path = format!("{path}[{idx}]");
                push_json_lines_walk(
                    child,
                    &child_path,
                    depth + 1,
                    None,
                    child_comma,
                    collapsed,
                    max_lines,
                    out,
                    truncated,
                );
            }
            if out.len() < max_lines {
                out.push(FoldableJsonLine {
                    line_no: out.len() + 1,
                    indent,
                    fold_path: String::new(),
                    is_foldable: false,
                    is_folded: false,
                    text: format!("]{comma}"),
                });
            }
        }
        other => {
            out.push(FoldableJsonLine {
                line_no: out.len() + 1,
                indent,
                fold_path: String::new(),
                is_foldable: false,
                is_folded: false,
                text: format!("{prefix}{}{comma}", format_json_primitive(other)),
            });
        }
    }
}

/// Renders a JSON `Value` into interactive foldable lines up to `max_lines`.
pub fn render_foldable_json_lines(
    val: &Value,
    collapsed: &HashSet<String>,
    max_lines: usize,
) -> Vec<FoldableJsonLine> {
    let cap = max_lines.max(16);
    let mut out = Vec::new();
    let mut truncated = false;
    push_json_lines_walk(val, "$", 0, None, "", collapsed, cap, &mut out, &mut truncated);
    if truncated {
        out.push(FoldableJsonLine {
            line_no: out.len() + 1,
            indent: String::new(),
            fold_path: String::new(),
            is_foldable: false,
            is_folded: false,
            text: "... (超出展示行数上限，请点击节点折叠或复制完整 JSON)".to_string(),
        });
    }
    out
}

/// Collects container paths at `depth >= target_depth` for quick `[折叠内层]` action.
pub fn collect_fold_paths_at_depth(val: &Value, target_depth: usize) -> HashSet<String> {
    fn walk(v: &Value, path: &str, depth: usize, target_depth: usize, out: &mut HashSet<String>) {
        match v {
            Value::Object(map) if !map.is_empty() => {
                if depth >= target_depth {
                    out.insert(path.to_string());
                } else {
                    for (k, child) in map {
                        walk(child, &format!("{path}.{k}"), depth + 1, target_depth, out);
                    }
                }
            }
            Value::Array(arr) if !arr.is_empty() => {
                if depth >= target_depth {
                    out.insert(path.to_string());
                } else {
                    for (idx, child) in arr.iter().enumerate() {
                        walk(child, &format!("{path}[{idx}]"), depth + 1, target_depth, out);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = HashSet::new();
    walk(val, "$", 0, target_depth, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn telemetry_classifies_all_phases_compresses_trajectory_and_caps_ring_buffer() {
        let intent_case = classify_mcp_request(
            "tools/call",
            Some(&json!({"name": "seatool_list_cases", "arguments": {"search_query": "DRF"}})),
        )
        .unwrap();
        assert_eq!(intent_case.phase, ForensicPhase::Discovery);
        assert!(!intent_case.is_mutating);

        let intent_struct = classify_mcp_request(
            "tools/call",
            Some(&json!({"name": "seatool_get_volume_analysis", "arguments": {"case_id": "001-DRF"}})),
        )
        .unwrap();
        assert_eq!(intent_struct.phase, ForensicPhase::Structure);
        assert_eq!(intent_struct.case_id.as_deref(), Some("001-DRF"));

        let intent_file = classify_mcp_request(
            "tools/call",
            Some(&json!({"name": "seatool_read_file_window", "arguments": {"case_id": "001-DRF", "file_id": 7}})),
        )
        .unwrap();
        assert_eq!(intent_file.phase, ForensicPhase::Files);
        assert_eq!(intent_file.file_id, Some(7));

        let intent_ioc = classify_mcp_request(
            "tools/call",
            Some(&json!({"name": "seatool_verify_evidence_integrity", "arguments": {"case_id": "001-DRF"}})),
        )
        .unwrap();
        assert_eq!(intent_ioc.phase, ForensicPhase::IocVerify);

        let intent_rep = classify_mcp_request(
            "tools/call",
            Some(&json!({"name": "seatool_append_file_annotation", "arguments": {"case_id": "001-DRF", "file_id": 7, "tag": "Notable", "note": "C2"}})),
        )
        .unwrap();
        assert_eq!(intent_rep.phase, ForensicPhase::Report);
        assert!(intent_rep.is_mutating);

        // Ping and notifications are ignored
        assert!(classify_mcp_request("ping", None).is_none());
        assert!(classify_mcp_request("notifications/initialized", None).is_none());

        // Trajectory compression + progress + security block
        let mut tracker = McpDirectionTracker::default();
        tracker.apply_event(McpActivityEvent::ServerStateChanged {
            running: true,
            endpoint: "http://127.0.0.1:8787/mcp".to_string(),
            error: None,
        });

        for i in 1..=205u64 {
            let phase = if i <= 2 {
                ForensicPhase::Discovery
            } else {
                ForensicPhase::Files
            };
            tracker.apply_event(McpActivityEvent::CallStarted {
                call_id: i,
                timestamp_hms: "10:00:00".to_string(),
                actor: "mcp:cursor".to_string(),
                rpc_method: "tools/call".to_string(),
                target_name: "seatool_list_files".to_string(),
                phase,
                direction_title: format!("step {i}"),
                phase_caption: "文件".to_string(),
                case_id: Some("001-DRF".to_string()),
                file_id: Some(i as usize),
                sector: None,
                args_summary: "{}".to_string(),
                client_intent: None,
                request_json_redacted: json!({}),
                is_mutating: false,
            });
            tracker.apply_event(McpActivityEvent::CallProgress {
                call_id: i,
                done: 50,
                total: Some(100),
                message: "50%".to_string(),
            });
            assert!(tracker.has_live_progress);
            tracker.apply_event(McpActivityEvent::CallFinished {
                call_id: i,
                status: McpCallStatus::Success,
                duration_ms: 12,
                result_summary: "ok".to_string(),
                error_code: None,
                case_mutated: None,
                response_bytes: 512,
                detail: None,
            });
        }

        assert_eq!(tracker.records.len(), MAX_TRACE_RECORDS);
        assert_eq!(tracker.trajectory_runs.len(), 2);
        assert!(tracker.trajectory_text().contains("案件定位 (×2) → 文件勘验 (×203)"));

        tracker.apply_event(McpActivityEvent::SecurityRejected {
            timestamp_hms: "10:01:00".to_string(),
            status_code: 403,
            reason: "bad Origin".to_string(),
        });
        assert_eq!(tracker.blocked_calls, 1);
        assert!(tracker.last_event_was_block);
    }

    #[test]
    fn telemetry_intent_size_badge_and_retry_detection() {
        let with_arg_intent = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_list_files",
                "arguments": {
                    "case_id": "001-DRF",
                    "intent": "定位手机取证目录中的可疑脚本 192.168.1.5"
                }
            })),
        )
        .unwrap();
        let ci = with_arg_intent.client_intent.as_deref().unwrap();
        assert!(ci.contains("定位手机取证目录"));
        assert!(!ci.contains("192.168.1.5"));
        assert!(ci.contains("[RFC1918_PRIVATE]"));

        let with_meta_intent = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_get_volume_analysis",
                "arguments": { "case_id": "001-DRF" },
                "_meta": { "intent": "检查镜像是否存在 wipe" }
            })),
        )
        .unwrap();
        assert_eq!(
            with_meta_intent.client_intent.as_deref(),
            Some("检查镜像是否存在 wipe")
        );

        let mut tracker = McpDirectionTracker::default();
        tracker.apply_event(McpActivityEvent::CallStarted {
            call_id: 1,
            timestamp_hms: "10:00:00".into(),
            actor: "mcp:cli".into(),
            rpc_method: "tools/call".into(),
            target_name: "seatool_list_files".into(),
            phase: ForensicPhase::Files,
            direction_title: "list".into(),
            phase_caption: "文件".into(),
            case_id: Some("001-DRF".into()),
            file_id: None,
            sector: None,
            args_summary: "{}".into(),
            client_intent: Some("first try".into()),
            request_json_redacted: json!({}),
            is_mutating: false,
        });
        tracker.apply_event(McpActivityEvent::CallFinished {
            call_id: 1,
            status: McpCallStatus::Error,
            duration_ms: 8,
            result_summary: "bad param".into(),
            error_code: Some(ERR_INVALID_ARGUMENT),
            case_mutated: None,
            response_bytes: 1434,
            detail: None,
        });
        assert_eq!(tracker.records[0].retry_count, 0);
        assert_eq!(tracker.records[0].payload_badge_text(), "1.4 KB · ~359 tok");

        tracker.apply_event(McpActivityEvent::CallStarted {
            call_id: 2,
            timestamp_hms: "10:00:01".into(),
            actor: "mcp:cli".into(),
            rpc_method: "tools/call".into(),
            target_name: "seatool_list_files".into(),
            phase: ForensicPhase::Files,
            direction_title: "list".into(),
            phase_caption: "文件".into(),
            case_id: Some("001-DRF".into()),
            file_id: None,
            sector: None,
            args_summary: "{}".into(),
            client_intent: Some("retry fixed".into()),
            request_json_redacted: json!({}),
            is_mutating: false,
        });
        assert_eq!(tracker.records[0].retry_count, 1);
        assert_eq!(tracker.records[0].retry_badge_text(), "参数重试");
    }

    #[test]
    fn hex_compare_supports_utf8_gbk_chinese_masking_and_highlight() {
        let utf8_bytes = "PRE中文POST".as_bytes().to_vec(); // "中文" at [3..9)
        let masked_utf8 = vec![false; utf8_bytes.len()];
        let hit_utf8 = McpSearchHitPreview {
            hit_index: 1,
            byte_offset: 0x1003,
            offset_hex: "0x00001003".into(),
            sector: 8,
            sector_offset: 3,
            summary_snippet: "中文".into(),
            window_base_offset: 0x1000,
            redacted_window_bytes: utf8_bytes,
            masked_flags: masked_utf8,
            highlight_rel_start: 3,
            highlight_rel_end: 9,
            fallback_hex: String::new(),
            fallback_ascii: String::new(),
        };
        let rows = format_hex_compare_rows(&hit_utf8, 0);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].has_hit);
        assert_eq!(rows[0].text_pre, "PRE");
        assert_eq!(rows[0].text_hit, "中文");
        assert_eq!(rows[0].text_post, "POST");
        assert!(rows[0].hex_pre.starts_with("50 52 45"));
        assert_eq!(rows[0].hex_hit, "E4 B8 AD E6 96  87");
        assert!(rows[0].hex_post.trim().starts_with("50 4F 53 54"));

        // GBK bytes + masked byte test
        let (gbk_zh, _, _) = GB18030.encode("取证");
        let mut gbk_buf = b"A".to_vec();
        gbk_buf.extend_from_slice(&gbk_zh); // 4 bytes at [1..5)
        gbk_buf.extend_from_slice(b"*Z");
        let mut flags = vec![false; gbk_buf.len()];
        flags[5] = true; // mask '*' at index 5
        let hit_gbk = McpSearchHitPreview {
            hit_index: 1,
            byte_offset: 1,
            offset_hex: "0x00000001".into(),
            sector: 0,
            sector_offset: 1,
            summary_snippet: "取证".into(),
            window_base_offset: 0,
            redacted_window_bytes: gbk_buf,
            masked_flags: flags,
            highlight_rel_start: 1,
            highlight_rel_end: 5,
            fallback_hex: String::new(),
            fallback_ascii: String::new(),
        };
        let rows_gbk = format_hex_compare_rows(&hit_gbk, 2);
        assert_eq!(rows_gbk[0].text_pre, "A");
        assert_eq!(rows_gbk[0].text_hit, "取证");
        assert_eq!(rows_gbk[0].text_post, "*Z");
        assert!(rows_gbk[0].hex_post.contains("XX"));
    }

    #[test]
    fn foldable_json_collapses_and_expands_nested_paths() {
        let v = json!({
            "method": "tools/call",
            "params": {
                "name": "seatool_list_files",
                "arguments": { "case_id": "001", "limit": 10 },
                "items": [1, 2, 3]
            }
        });
        let all_lines = render_foldable_json_lines(&v, &HashSet::new(), 200);
        assert!(all_lines.iter().any(|l| l.text.contains("\"case_id\": \"001\"")));

        let depth2 = collect_fold_paths_at_depth(&v, 2);
        assert!(depth2.contains("$.params.arguments"));
        assert!(depth2.contains("$.params.items"));
        let folded_lines = render_foldable_json_lines(&v, &depth2, 200);
        assert!(!folded_lines.iter().any(|l| l.text.contains("\"case_id\": \"001\"")));
        assert!(folded_lines.iter().any(|l| l.is_folded && l.text.contains("2 字段")));
        assert!(folded_lines.iter().any(|l| l.is_folded && l.text.contains("3 项")));
    }

    #[test]
    fn telemetry_disambiguates_search_window_cursor_and_interleaved_progress() {
        let s_utf8 = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_search_raw_bytes",
                "arguments": { "case_id": "002", "mode": "text", "encoding": "utf8", "query": "电话" }
            })),
        )
        .unwrap();
        let s_gbk = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_search_raw_bytes",
                "arguments": { "case_id": "002", "mode": "text", "encoding": "gb18030", "query": "电话", "start_offset": 4096 }
            })),
        )
        .unwrap();
        let s_batch = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_search_raw_bytes",
                "arguments": { "case_id": "002", "queries": ["电话", "地址"] }
            })),
        )
        .unwrap();
        assert_ne!(s_utf8.direction_title, s_gbk.direction_title);
        assert!(s_utf8.direction_title.contains("text/utf8"));
        assert!(s_gbk.direction_title.contains("text/gb18030"));
        assert!(s_gbk.direction_title.contains("@0x1000"));
        assert!(s_batch.direction_title.contains("全盘批量搜索"));
        assert!(s_batch.direction_title.contains("text/auto"));
        assert!(s_batch.direction_title.contains("等 2 词"));

        let w_raw = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_read_file_window",
                "arguments": { "case_id": "002", "file_id": 24, "mode": "both", "redaction_mode": "raw" }
            })),
        )
        .unwrap();
        assert!(w_raw.direction_title.contains("raw"));

        let tl_next = classify_mcp_request(
            "tools/call",
            Some(&json!({
                "name": "seatool_query_timeline",
                "arguments": { "case_id": "002", "cursor": "opaque_cursor_token" }
            })),
        )
        .unwrap();
        assert!(tl_next.direction_title.ends_with("(续页)"));

        // Concurrent calls must not clobber or clear in-flight progress of slower scanning calls
        let mut tracker = McpDirectionTracker::default();
        let mk_start = |call_id: u64, title: &str| McpActivityEvent::CallStarted {
            call_id,
            timestamp_hms: "16:41:38".into(),
            actor: "mcp:client".into(),
            rpc_method: "tools/call".into(),
            target_name: "seatool_search_raw_bytes".into(),
            phase: ForensicPhase::Structure,
            direction_title: title.into(),
            phase_caption: "搜索".into(),
            case_id: Some("002".into()),
            file_id: None,
            sector: None,
            args_summary: "{}".into(),
            client_intent: None,
            request_json_redacted: json!({}),
            is_mutating: false,
        };
        let mk_done = |call_id: u64| McpActivityEvent::CallFinished {
            call_id,
            status: McpCallStatus::Success,
            duration_ms: 10,
            result_summary: "ok".into(),
            error_code: None,
            case_mutated: None,
            response_bytes: 256,
            detail: None,
        };

        tracker.apply_event(mk_start(1, "slow scan"));
        tracker.apply_event(McpActivityEvent::CallProgress {
            call_id: 1,
            done: 40,
            total: Some(100),
            message: "40%".into(),
        });
        assert!(tracker.has_live_progress);
        assert_eq!(tracker.live_progress_text, "40%");

        tracker.apply_event(mk_start(2, "fast query"));
        assert!(tracker.has_live_progress);
        assert_eq!(tracker.live_progress_text, "40%");

        tracker.apply_event(mk_done(2));
        assert_eq!(tracker.active_call_id, Some(1));
        assert!(tracker.has_live_progress);

        tracker.apply_event(McpActivityEvent::CallProgress {
            call_id: 1,
            done: 80,
            total: Some(100),
            message: "80%".into(),
        });
        assert_eq!(tracker.live_progress_text, "80%");
        assert!((tracker.live_progress_ratio - 0.8).abs() < 0.01);

        tracker.apply_event(mk_done(1));
        assert_eq!(tracker.active_call_id, None);
        assert!(!tracker.has_live_progress);
    }
}
