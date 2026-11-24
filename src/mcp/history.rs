//! Per-case persistent MCP execution process store (`<case_dir>/mcp_traces.jsonl`).
//!
//! Preserves 5-phase compass progress, compressed trajectory runs, up to `MAX_TRACE_RECORDS`
//! full trace steps + right-hand inspector details (search hits, volume props, sandbox export,
//! request/response JSON, and security/DLP/custody audit views) across application restarts,
//! plus read-only hydration from legacy `audit_log.jsonl` when `mcp_traces.jsonl` does not yet exist.

use crate::audit_logger::{read_logs_desc, AuditEntry};
use crate::case_store::{load_case_meta, normalize_existing_path};
use crate::mcp::security::resolve_case_dir;
use crate::mcp::telemetry::{
    cap_pretty_json, classify_mcp_request, current_hms_utc, is_param_error_code, ForensicPhase,
    McpActivityEvent, McpActivityObserver, McpAnomalyBadge, McpCallStatus, McpDirectionTracker,
    McpDlpTelemetry, McpInjectionScanTelemetry, McpKvParam, McpPreviewKind, McpSecurityAuditView,
    McpTraceDetail, McpTraceRecord, MAX_TRACE_RECORDS,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const MCP_TRACES_FILENAME: &str = "mcp_traces.jsonl";
const MCP_TRACES_LOCK_FILENAME: &str = "mcp_traces.jsonl.lock";
const COMPACT_TRIGGER_LINES: usize = MAX_TRACE_RECORDS * 2;
const MAX_PENDING_UNSCOPED: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct PersistedMcpRecord {
    call_id: u64,
    timestamp_hms: String,
    recorded_at_utc: String,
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
    result_summary: String,
    duration_ms: u64,
    response_bytes: usize,
    payload_bytes: usize,
    estimated_tokens: usize,
    dlp_hits: McpDlpTelemetry,
    injection_scan: McpInjectionScanTelemetry,
    export_sha256: Option<String>,
    status: McpCallStatus,
    error_code: Option<i32>,
    retry_count: u8,
    is_mutating: bool,
    detail: McpTraceDetail,
}

impl Default for PersistedMcpRecord {
    fn default() -> Self {
        Self {
            call_id: 0,
            timestamp_hms: String::new(),
            recorded_at_utc: String::new(),
            actor: String::new(),
            rpc_method: String::new(),
            target_name: String::new(),
            phase: ForensicPhase::Discovery,
            direction_title: String::new(),
            phase_caption: String::new(),
            case_id: None,
            file_id: None,
            sector: None,
            args_summary: String::new(),
            client_intent: None,
            result_summary: String::new(),
            duration_ms: 0,
            response_bytes: 0,
            payload_bytes: 0,
            estimated_tokens: 0,
            dlp_hits: McpDlpTelemetry::default(),
            injection_scan: McpInjectionScanTelemetry::default(),
            export_sha256: None,
            status: McpCallStatus::Success,
            error_code: None,
            retry_count: 0,
            is_mutating: false,
            detail: McpTraceDetail::default(),
        }
    }
}

impl PersistedMcpRecord {
    fn from_record(rec: &McpTraceRecord) -> Self {
        Self {
            call_id: rec.call_id,
            timestamp_hms: rec.timestamp_hms.clone(),
            recorded_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            actor: rec.actor.clone(),
            rpc_method: rec.rpc_method.clone(),
            target_name: rec.target_name.clone(),
            phase: rec.phase,
            direction_title: rec.direction_title.clone(),
            phase_caption: rec.phase_caption.clone(),
            case_id: rec.case_id.clone(),
            file_id: rec.file_id,
            sector: rec.sector,
            args_summary: rec.args_summary.clone(),
            client_intent: rec.client_intent.clone(),
            result_summary: rec.result_summary.clone(),
            duration_ms: rec.duration_ms,
            response_bytes: rec.response_bytes,
            payload_bytes: rec.payload_bytes,
            estimated_tokens: rec.estimated_tokens,
            dlp_hits: rec.dlp_hits.clone(),
            injection_scan: rec.injection_scan.clone(),
            export_sha256: rec.export_sha256.clone(),
            status: rec.status,
            error_code: rec.error_code,
            retry_count: rec.retry_count,
            is_mutating: rec.is_mutating,
            detail: (*rec.detail).clone(),
        }
    }

    fn into_record(mut self) -> McpTraceRecord {
        self.detail.populate_pretty_json_if_empty();
        McpTraceRecord {
            call_id: self.call_id,
            timestamp_hms: self.timestamp_hms,
            actor: self.actor,
            rpc_method: self.rpc_method,
            target_name: self.target_name,
            phase: self.phase,
            direction_title: self.direction_title,
            phase_caption: self.phase_caption,
            case_id: self.case_id,
            file_id: self.file_id,
            sector: self.sector,
            args_summary: self.args_summary,
            client_intent: self.client_intent,
            result_summary: self.result_summary,
            duration_ms: self.duration_ms,
            response_bytes: self.response_bytes,
            payload_bytes: self.payload_bytes,
            estimated_tokens: self.estimated_tokens,
            dlp_hits: self.dlp_hits,
            injection_scan: self.injection_scan,
            export_sha256: self.export_sha256,
            status: self.status,
            error_code: self.error_code,
            retry_count: self.retry_count,
            is_mutating: self.is_mutating,
            detail: Arc::new(self.detail),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PersistedMcpLine {
    Reset {
        cleared_at_utc: String,
    },
    Summary {
        total_calls: usize,
        blocked_calls: usize,
        mutating_calls: usize,
        phase_counts: [usize; 5],
        phase_captions: [String; 5],
        trajectory_runs: Vec<(ForensicPhase, usize)>,
        current_phase: Option<ForensicPhase>,
        direction_headline: String,
        active_client: String,
        active_case_hint: String,
        last_event_was_block: bool,
    },
    Trace(PersistedMcpRecord),
}

pub struct LoadedCaseMcpState {
    pub tracker: McpDirectionTracker,
    pub max_call_id: u64,
    pub has_persisted_file: bool,
    pub file_mtime: Option<SystemTime>,
}

fn lock_mcp_traces(case_dir: &Path) -> Result<File, String> {
    let lock_path = case_dir.join(MCP_TRACES_LOCK_FILENAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("打开 MCP 过程锁文件失败 ({}): {e}", lock_path.display()))?;
    file.lock()
        .map_err(|e| format!("获取 MCP 过程写锁失败 ({}): {e}", lock_path.display()))?;
    Ok(file)
}

fn write_atomic_jsonl(case_dir: &Path, lines: &[PersistedMcpLine]) -> Result<Option<SystemTime>, String> {
    let dest = case_dir.join(MCP_TRACES_FILENAME);
    let mut tmp = tempfile::NamedTempFile::new_in(case_dir)
        .map_err(|e| format!("创建临时 MCP 过程文件失败: {e}"))?;
    {
        let mut writer = std::io::BufWriter::new(tmp.as_file_mut());
        for line in lines {
            let encoded = serde_json::to_string(line)
                .map_err(|e| format!("序列化 MCP 过程记录失败: {e}"))?;
            writeln!(writer, "{encoded}")
                .map_err(|e| format!("写入临时 MCP 过程文件失败: {e}"))?;
        }
        writer
            .flush()
            .map_err(|e| format!("刷新临时 MCP 过程文件失败: {e}"))?;
    }
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("同步 MCP 过程文件失败: {e}"))?;
    tmp.persist(&dest)
        .map_err(|e| format!("持久化 {} 失败: {e}", dest.display()))?;
    Ok(fs::metadata(&dest).and_then(|m| m.modified()).ok())
}

fn apply_summary_to_tracker(tracker: &mut McpDirectionTracker, line: &PersistedMcpLine) {
    if let PersistedMcpLine::Summary {
        total_calls,
        blocked_calls,
        mutating_calls,
        phase_counts,
        phase_captions,
        trajectory_runs,
        current_phase,
        direction_headline,
        active_client,
        active_case_hint,
        last_event_was_block,
    } = line
    {
        tracker.total_calls = *total_calls;
        tracker.blocked_calls = *blocked_calls;
        tracker.mutating_calls = *mutating_calls;
        tracker.phase_counts = *phase_counts;
        tracker.phase_captions = phase_captions.clone();
        tracker.trajectory_runs = trajectory_runs.clone();
        tracker.current_phase = *current_phase;
        tracker.direction_headline = direction_headline.clone();
        tracker.active_client = active_client.clone();
        tracker.active_case_hint = active_case_hint.clone();
        tracker.last_event_was_block = *last_event_was_block;
    }
}

fn apply_completed_record_to_tracker(tracker: &mut McpDirectionTracker, rec: McpTraceRecord) {
    tracker.total_calls += 1;
    tracker.current_phase = Some(rec.phase);
    tracker.phase_counts[rec.phase.index()] += 1;
    if !rec.phase_caption.is_empty() {
        tracker.phase_captions[rec.phase.index()] = rec.phase_caption.clone();
    }
    tracker.bump_trajectory(rec.phase);

    if let Some(cid) = &rec.case_id {
        if !cid.trim().is_empty() {
            tracker.active_case_hint = cid.clone();
        }
    }
    if !rec.actor.is_empty() && rec.actor != "http-guard" {
        if tracker.active_client.is_empty() || tracker.active_client != rec.actor {
            tracker.active_client = rec.actor.clone();
        }
    }

    match rec.status {
        McpCallStatus::Blocked => {
            tracker.blocked_calls += 1;
            tracker.last_event_was_block = true;
            if rec.rpc_method == "http/auth" {
                tracker.direction_headline = format!("安全门拦截 {}：{}", rec.target_name, rec.args_summary);
            } else {
                tracker.direction_headline = format!("安全策略拦截：{}", rec.result_summary);
            }
        }
        McpCallStatus::Error => {
            tracker.last_event_was_block = false;
            tracker.direction_headline = format!("执行异常：{}", rec.result_summary);
        }
        McpCallStatus::Success => {
            tracker.last_event_was_block = false;
            tracker.direction_headline = rec.direction_title.clone();
            if rec.is_mutating {
                tracker.mutating_calls += 1;
            }
        }
        McpCallStatus::Running => {
            tracker.last_event_was_block = false;
            tracker.direction_headline = rec.direction_title.clone();
        }
    }

    tracker.push_record(rec);
}

fn normalize_loaded_call_ids(tracker: &mut McpDirectionTracker) -> u64 {
    let mut seen: HashSet<u64> = HashSet::with_capacity(tracker.records.len());
    let mut max_normal: u64 = 0;
    let mut max_synth: u64 = 1_000_000_000;

    // First pass (oldest -> newest): record valid unique IDs so newly generated IDs avoid them.
    for rec in tracker.records.iter().rev() {
        if rec.call_id >= 1_000_000_000 && rec.call_id <= i32::MAX as u64 {
            if seen.insert(rec.call_id) {
                max_synth = max_synth.max(rec.call_id);
            }
        } else if rec.call_id >= 1 && rec.call_id < 1_000_000_000 && seen.insert(rec.call_id) {
            max_normal = max_normal.max(rec.call_id);
        }
    }

    // Second pass (oldest -> newest): assign sequential unique IDs to any duplicate/invalid IDs.
    let mut assigned: HashSet<u64> = HashSet::with_capacity(tracker.records.len());
    let mut next_normal = max_normal;
    for rec in tracker.records.iter_mut().rev() {
        let valid_bounds = rec.call_id >= 1 && rec.call_id <= i32::MAX as u64;
        if valid_bounds && assigned.insert(rec.call_id) {
            if rec.call_id < 1_000_000_000 {
                max_normal = max_normal.max(rec.call_id);
            } else {
                max_synth = max_synth.max(rec.call_id);
            }
            continue;
        }
        loop {
            next_normal = next_normal.saturating_add(1);
            if next_normal >= 1_000_000_000 {
                next_normal = 1;
            }
            if !seen.contains(&next_normal) && assigned.insert(next_normal) {
                rec.call_id = next_normal;
                seen.insert(next_normal);
                max_normal = max_normal.max(next_normal);
                break;
            }
        }
    }

    tracker.bump_synthetic_id_counter(max_synth);
    max_normal
}

fn read_persisted_lines_locked(traces_path: &Path) -> Result<(Vec<PersistedMcpLine>, usize), String> {
    let file = File::open(traces_path)
        .map_err(|e| format!("打开 {} 失败: {e}", traces_path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    let mut raw_line_count = 0usize;
    for raw in reader.lines() {
        let line = raw.map_err(|e| format!("读取 {} 行失败: {e}", traces_path.display()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        raw_line_count += 1;
        if let Ok(parsed) = serde_json::from_str::<PersistedMcpLine>(trimmed) {
            lines.push(parsed);
        }
    }
    Ok((lines, raw_line_count))
}

fn compact_lines_after_last_reset(lines: Vec<PersistedMcpLine>) -> Vec<PersistedMcpLine> {
    let mut last_reset: Option<String> = None;
    let mut active_lines: Vec<PersistedMcpLine> = Vec::new();

    for line in lines {
        match line {
            PersistedMcpLine::Reset { cleared_at_utc } => {
                last_reset = Some(cleared_at_utc);
                active_lines.clear();
            }
            other => active_lines.push(other),
        }
    }

    let trace_count = active_lines
        .iter()
        .filter(|l| matches!(l, PersistedMcpLine::Trace(_)))
        .count();

    if trace_count <= MAX_TRACE_RECORDS {
        let mut out = Vec::with_capacity(active_lines.len() + 1);
        if let Some(ts) = last_reset {
            out.push(PersistedMcpLine::Reset { cleared_at_utc: ts });
        }
        out.extend(active_lines);
        return out;
    }

    let fold_traces = trace_count - MAX_TRACE_RECORDS;
    let mut summary_tracker = McpDirectionTracker::default();
    let mut kept_traces: Vec<PersistedMcpLine> = Vec::with_capacity(MAX_TRACE_RECORDS);
    let mut folded = 0usize;

    for line in active_lines {
        match line {
            s @ PersistedMcpLine::Summary { .. } => {
                apply_summary_to_tracker(&mut summary_tracker, &s);
            }
            PersistedMcpLine::Trace(rec) => {
                if folded < fold_traces {
                    apply_completed_record_to_tracker(&mut summary_tracker, rec.into_record());
                    folded += 1;
                } else {
                    kept_traces.push(PersistedMcpLine::Trace(rec));
                }
            }
            PersistedMcpLine::Reset { .. } => {}
        }
    }

    let mut out = Vec::with_capacity(kept_traces.len() + 2);
    if summary_tracker.total_calls > 0 {
        out.push(PersistedMcpLine::Summary {
            total_calls: summary_tracker.total_calls,
            blocked_calls: summary_tracker.blocked_calls,
            mutating_calls: summary_tracker.mutating_calls,
            phase_counts: summary_tracker.phase_counts,
            phase_captions: summary_tracker.phase_captions,
            trajectory_runs: summary_tracker.trajectory_runs,
            current_phase: summary_tracker.current_phase,
            direction_headline: summary_tracker.direction_headline,
            active_client: summary_tracker.active_client,
            active_case_hint: summary_tracker.active_case_hint,
            last_event_was_block: summary_tracker.last_event_was_block,
        });
    } else if let Some(ts) = last_reset {
        out.push(PersistedMcpLine::Reset { cleared_at_utc: ts });
    }
    out.extend(kept_traces);
    out
}

/// Appends finished MCP trace records to `<case_dir>/mcp_traces.jsonl`, compacting cleanly
/// if the file grows beyond `COMPACT_TRIGGER_LINES`.
pub fn append_case_mcp_records(
    case_dir: &Path,
    records: &[McpTraceRecord],
) -> Result<Option<SystemTime>, String> {
    if records.is_empty() || !case_dir.join("case_meta.json").is_file() {
        return Ok(None);
    }
    let _lock = lock_mcp_traces(case_dir)?;
    let traces_path = case_dir.join(MCP_TRACES_FILENAME);
    let existing_lines = if traces_path.is_file() {
        let file = File::open(&traces_path)
            .map_err(|e| format!("读取 {} 失败: {e}", traces_path.display()))?;
        BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .count()
    } else {
        0
    };

    {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&traces_path)
            .map_err(|e| format!("打开 {} 失败: {e}", traces_path.display()))?;
        for rec in records {
            let line = PersistedMcpLine::Trace(PersistedMcpRecord::from_record(rec));
            let json_line = serde_json::to_string(&line)
                .map_err(|e| format!("序列化 MCP 过程记录失败: {e}"))?;
            writeln!(file, "{json_line}")
                .map_err(|e| format!("写入 {} 失败: {e}", traces_path.display()))?;
        }
        file.flush()
            .map_err(|e| format!("刷新 {} 失败: {e}", traces_path.display()))?;
    }

    if existing_lines + records.len() > COMPACT_TRIGGER_LINES {
        if let Ok((parsed, _)) = read_persisted_lines_locked(&traces_path) {
            let compacted = compact_lines_after_last_reset(parsed);
            return write_atomic_jsonl(case_dir, &compacted);
        }
    }

    Ok(fs::metadata(&traces_path).and_then(|m| m.modified()).ok())
}

/// Writes an explicit view-clear marker to `<case_dir>/mcp_traces.jsonl` without touching `audit_log.jsonl`.
pub fn clear_case_mcp_traces(case_dir: &Path) -> Result<Option<SystemTime>, String> {
    if !case_dir.join("case_meta.json").is_file() {
        return Ok(None);
    }
    let _lock = lock_mcp_traces(case_dir)?;
    let reset_line = PersistedMcpLine::Reset {
        cleared_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    };
    write_atomic_jsonl(case_dir, &[reset_line])
}

/// Hydrates historical MCP steps from `<case_dir>/audit_log.jsonl` when `mcp_traces.jsonl`
/// does not exist yet (e.g. cases recorded before persistence was added).
fn hydrate_records_from_legacy_audit(case_dir: &Path) -> Result<Vec<McpTraceRecord>, String> {
    let entries = read_logs_desc(case_dir)?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    let meta_opt = load_case_meta(case_dir).ok();
    let case_id = meta_opt.as_ref().map(|m| m.case_id.clone());
    let source_sha = meta_opt
        .as_ref()
        .and_then(|m| m.source_image.as_ref())
        .map(|s| s.initial_sha256.clone())
        .unwrap_or_default();

    let mut asc_entries: Vec<AuditEntry> = entries
        .into_iter()
        .filter(|e| {
            (e.actor.starts_with("mcp:") || e.action.starts_with("MCP_"))
                && e.action != "MCP_EXPORT_JUSTIFICATION"
        })
        .collect();
    asc_entries.sort_by_key(|e| e.seq);

    let mut out = Vec::with_capacity(asc_entries.len());
    for entry in asc_entries {
        let (tool_name, err_code, err_msg) =
            parse_legacy_audit_tool(&entry.action, &entry.target);
        let status = match entry.status.as_str() {
            "BLOCKED" => McpCallStatus::Blocked,
            "WARN" => McpCallStatus::Error,
            _ => McpCallStatus::Success,
        };
        let intent_params = json!({
            "name": tool_name,
            "arguments": {
                "case_id": case_id.clone().unwrap_or_default(),
            }
        });
        let intent = classify_mcp_request("tools/call", Some(&intent_params));
        let phase = intent
            .as_ref()
            .map(|i| i.phase)
            .unwrap_or(ForensicPhase::Discovery);
        let direction_title = intent
            .as_ref()
            .map(|i| i.direction_title.clone())
            .unwrap_or_else(|| format!("历史 MCP 操作 {}", tool_name));
        let phase_caption = intent
            .as_ref()
            .map(|i| i.phase_caption.clone())
            .unwrap_or_else(|| phase.short_label().to_string());
        let is_mutating = intent.as_ref().is_some_and(|i| i.is_mutating);

        let timestamp_hms = extract_hms_from_utc_str(&entry.time);
        let result_summary = if let Some(msg) = &err_msg {
            msg.clone()
        } else if status == McpCallStatus::Blocked {
            format!("安全门拦截: {}", entry.target)
        } else if status == McpCallStatus::Error {
            format!("执行异常: {}", entry.target)
        } else {
            format!("已固化于审计日志 Seq #{}", entry.seq)
        };

        let req_json = json!({
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": { "case_id": case_id.clone().unwrap_or_default() },
                "_recovered_from_audit_seq": entry.seq
            }
        });
        let resp_json = json!({
            "recovered_from": "audit_log.jsonl",
            "seq": entry.seq,
            "time_utc": entry.time,
            "actor": entry.actor,
            "action": entry.action,
            "target": entry.target,
            "status": entry.status,
            "entry_sha256": entry.entry_sha256,
        });

        let mut detail = McpTraceDetail {
            request_json: req_json,
            request_json_pretty: String::new(),
            response_json: resp_json,
            response_json_pretty: String::new(),
            preview_kind: McpPreviewKind::General,
            vol_anomalies: vec![McpAnomalyBadge {
                label: format!("历史 MCP 记录 · 恢复自审计日志 Seq #{}", entry.seq),
                severity: match status {
                    McpCallStatus::Blocked | McpCallStatus::Error => 2,
                    _ => 0,
                },
            }],
            vol_params: vec![
                McpKvParam {
                    key: "记录时间 (UTC)".to_string(),
                    value: entry.time.clone(),
                    extra: String::new(),
                    is_anomaly: false,
                },
                McpKvParam {
                    key: "执行客户端".to_string(),
                    value: entry.actor.clone(),
                    extra: entry.action.clone(),
                    is_anomaly: false,
                },
                McpKvParam {
                    key: "审计目标详情".to_string(),
                    value: entry.target.clone(),
                    extra: entry.status.clone(),
                    is_anomaly: status != McpCallStatus::Success,
                },
            ],
            security: McpSecurityAuditView {
                readonly_badge: if status == McpCallStatus::Blocked {
                    format!(
                        "rb · 安全门拦截 ({})",
                        err_code.map(|c| c.to_string()).unwrap_or_default()
                    )
                } else {
                    "rb · 物理检材只读锁生效".to_string()
                },
                readonly_detail: "此历史过程恢复自不可篡改的 audit_log.jsonl 哈希保管链记录"
                    .to_string(),
                readonly_is_alert: status == McpCallStatus::Blocked,
                redaction_policy: "masked".to_string(),
                dlp_summary: "历史审计日志摘要恢复".to_string(),
                prompt_badge: "审计链已固化".to_string(),
                prompt_detail: "已绑定防篡改 SHA-256 审计链节点".to_string(),
                has_custody: true,
                source_image_sha256: source_sha.clone(),
                audit_seq_label: format!(
                    "Seq #{} · {} ({})",
                    entry.seq, entry.action, entry.status
                ),
                audit_entry_hash: entry.entry_sha256.clone(),
                audit_prev_hash: entry.prev_hash.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        detail.populate_pretty_json_if_empty();
        let resp_bytes = detail.response_json_pretty.len();

        out.push(McpTraceRecord {
            call_id: entry.seq.max(1),
            timestamp_hms,
            actor: entry.actor,
            rpc_method: "tools/call".to_string(),
            target_name: tool_name,
            phase,
            direction_title,
            phase_caption,
            case_id: case_id.clone(),
            file_id: None,
            sector: None,
            args_summary: entry.target,
            client_intent: None,
            result_summary,
            duration_ms: 0,
            response_bytes: resp_bytes,
            payload_bytes: resp_bytes,
            estimated_tokens: (resp_bytes.saturating_add(3)) / 4,
            dlp_hits: McpDlpTelemetry::default(),
            injection_scan: McpInjectionScanTelemetry {
                status: "clean".to_string(),
                suspicious_count: 0,
                matched_rules: Vec::new(),
                detail: "恢复自审计日志".to_string(),
            },
            export_sha256: None,
            status,
            error_code: err_code,
            retry_count: 0,
            is_mutating,
            detail: Arc::new(detail),
        });
    }

    Ok(out)
}

fn extract_hms_from_utc_str(utc_str: &str) -> String {
    let parts: Vec<&str> = utc_str.split_whitespace().collect();
    if parts.len() >= 2 && parts[1].contains(':') {
        parts[1].to_string()
    } else {
        current_hms_utc()
    }
}

fn parse_legacy_audit_tool(action: &str, target: &str) -> (String, Option<i32>, Option<String>) {
    let mut err_code: Option<i32> = None;
    let mut err_msg: Option<String> = None;
    let mut base_target = target.trim();

    if let Some((head, tail)) = target.split_once(" [err=") {
        base_target = head.trim();
        let inner = tail.trim_end_matches(']');
        if let Some((c_str, msg)) = inner.split_once(':') {
            err_code = c_str.trim().parse::<i32>().ok();
            err_msg = Some(msg.trim().to_string());
        } else {
            err_msg = Some(inner.to_string());
        }
    } else if let Some(rest) = target.strip_prefix("err=") {
        let mut split = rest.splitn(2, ' ');
        err_code = split.next().and_then(|c| c.trim().parse::<i32>().ok());
        err_msg = split.next().map(|m| m.trim().to_string());
        base_target = "";
    }

    let tool = match action {
        "MCP_TOOL_CALL" | "MCP_PIN_FINDING" => {
            if !base_target.is_empty() {
                base_target.to_string()
            } else {
                "seatool_pin_finding".to_string()
            }
        }
        "MCP_EXPORT_COPY" | "FILE_EXPORT" => "seatool_export_isolated_copy".to_string(),
        "MCP_EXPORT_REPORT" | "REPORT_EXPORT_MD" | "REPORT_EXPORT_CSV" => {
            "seatool_export_markdown_report".to_string()
        }
        "MCP_EXPORT_CARVED" | "CARVED_EXPORT" => "seatool_export_carved_hit".to_string(),
        "MCP_ADD_BOOKMARK" | "BOOKMARK_ADD" => "seatool_add_bookmark".to_string(),
        "MCP_ADD_EDGE" | "ADD_EVIDENCE_EDGE" => "seatool_add_evidence_edge".to_string(),
        "MCP_EXPORT_RAW_RANGE" | "RAW_RANGE_EXPORT" => "seatool_export_raw_range".to_string(),
        "MCP_EXPORT_RAW_IMAGE" | "RAW_IMAGE_EXPORT" => "seatool_export_raw_image".to_string(),
        "ANNOTATION_ADD" => "seatool_append_file_annotation".to_string(),
        "VIRTUAL_DBR_RELOCATE" => "seatool_virtual_dbr_preview".to_string(),
        "SHA256_STREAM_VERIFY" | "SHA256_REVERIFY_PASS" | "SHA256_REVERIFY_FAIL" => {
            "seatool_verify_evidence_integrity".to_string()
        }
        "CUSTOM_RULE_SCAN" => "seatool_scan_rules".to_string(),
        "EGRESS_DLP_BLOCK" => "seatool_check_egress_dlp".to_string(),
        "ISOLATION_BLOCK" => "seatool_get_volume_analysis".to_string(),
        other => other.to_string(),
    };

    (tool, err_code, err_msg)
}

/// Ensures `<case_dir>/mcp_traces.jsonl` is initialized from legacy `audit_log.jsonl` BEFORE a new
/// MCP call appends to `audit_log.jsonl`, avoiding any duplicate entry.
pub fn ensure_legacy_hydrated_if_missing(case_dir: &Path) -> Result<(), String> {
    if !case_dir.join("case_meta.json").is_file() {
        return Ok(());
    }
    let traces_path = case_dir.join(MCP_TRACES_FILENAME);
    if traces_path.is_file() {
        return Ok(());
    }
    let _lock = lock_mcp_traces(case_dir)?;
    if traces_path.is_file() {
        return Ok(());
    }
    let legacy = hydrate_records_from_legacy_audit(case_dir)?;
    if legacy.is_empty() {
        return Ok(());
    }
    let lines: Vec<PersistedMcpLine> = legacy
        .iter()
        .map(|rec| PersistedMcpLine::Trace(PersistedMcpRecord::from_record(rec)))
        .collect();
    let compacted = compact_lines_after_last_reset(lines);
    let _ = write_atomic_jsonl(case_dir, &compacted)?;
    Ok(())
}

/// Loads a case's persisted MCP process (`mcp_traces.jsonl`, or legacy `audit_log.jsonl` fallback).
pub fn load_case_mcp_tracker(case_dir: &Path) -> Result<LoadedCaseMcpState, String> {
    let traces_path = case_dir.join(MCP_TRACES_FILENAME);
    let mut tracker = McpDirectionTracker::default();

    if traces_path.is_file() {
        let _lock = lock_mcp_traces(case_dir)?;
        let file_mtime = fs::metadata(&traces_path).and_then(|m| m.modified()).ok();
        let (lines, _) = read_persisted_lines_locked(&traces_path)?;
        let mut saw_reset = false;
        for line in lines {
            match line {
                PersistedMcpLine::Reset { .. } => {
                    tracker.clear_view();
                    tracker.direction_headline = "监控视图已清空".to_string();
                    saw_reset = true;
                }
                s @ PersistedMcpLine::Summary { .. } => {
                    apply_summary_to_tracker(&mut tracker, &s);
                }
                PersistedMcpLine::Trace(prec) => {
                    apply_completed_record_to_tracker(&mut tracker, prec.into_record());
                }
            }
        }
        if tracker.total_calls > 0 && tracker.active_case_hint.trim().is_empty() {
            if let Ok(meta) = load_case_meta(case_dir) {
                tracker.active_case_hint = meta.case_id;
            }
        }
        if saw_reset && tracker.total_calls == 0 {
            tracker.active_case_hint.clear();
        }
        let max_call_id = normalize_loaded_call_ids(&mut tracker);
        return Ok(LoadedCaseMcpState {
            tracker,
            max_call_id,
            has_persisted_file: true,
            file_mtime,
        });
    }

    let legacy = hydrate_records_from_legacy_audit(case_dir)?;
    for rec in legacy {
        apply_completed_record_to_tracker(&mut tracker, rec);
    }
    if tracker.total_calls > 0 && tracker.active_case_hint.trim().is_empty() {
        if let Ok(meta) = load_case_meta(case_dir) {
            tracker.active_case_hint = meta.case_id;
        }
    }
    let max_call_id = normalize_loaded_call_ids(&mut tracker);
    Ok(LoadedCaseMcpState {
        tracker,
        max_call_id,
        has_persisted_file: false,
        file_mtime: None,
    })
}

fn case_has_legacy_mcp_audit(case_dir: &Path) -> bool {
    let log_path = case_dir.join("audit_log.jsonl");
    let Ok(file) = File::open(&log_path) else {
        return false;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed) {
            if (entry.actor.starts_with("mcp:") || entry.action.starts_with("MCP_"))
                && entry.action != "MCP_EXPORT_JUSTIFICATION"
            {
                return true;
            }
        }
    }
    false
}

/// Scans `workspace_root` to find the most recently active MCP case to restore at startup.
///
/// Honors `preferred_case_dir` when it holds MCP traces and no other case was updated more
/// recently than `config_mtime` (e.g. by an external `seatool-mcp` CLI invocation).
pub fn find_most_recent_mcp_case(
    workspace_root: &Path,
    preferred_case_dir: Option<&Path>,
    config_mtime: Option<SystemTime>,
) -> Option<PathBuf> {
    if !workspace_root.is_dir() {
        return None;
    }
    let pref_canon = preferred_case_dir
        .filter(|p| p.join("case_meta.json").is_file())
        .map(normalize_existing_path);

    let mut trace_candidates: Vec<(SystemTime, bool, PathBuf)> = Vec::new();
    let mut legacy_candidates: Vec<(SystemTime, bool, PathBuf)> = Vec::new();

    if let Ok(entries) = fs::read_dir(workspace_root) {
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let dir = entry.path();
            if !dir.join("case_meta.json").is_file() {
                continue;
            }
            let canon = normalize_existing_path(&dir);
            let is_pref = pref_canon.as_ref().is_some_and(|p| p == &canon);
            let traces_path = canon.join(MCP_TRACES_FILENAME);
            if traces_path.is_file() {
                let mtime = fs::metadata(&traces_path)
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                trace_candidates.push((mtime, is_pref, canon));
            } else if case_has_legacy_mcp_audit(&canon) {
                let mtime = fs::metadata(canon.join("audit_log.jsonl"))
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                legacy_candidates.push((mtime, is_pref, canon));
            }
        }
    }

    let pref_has_mcp = trace_candidates.iter().any(|(_, is_p, _)| *is_p)
        || legacy_candidates.iter().any(|(_, is_p, _)| *is_p);
    if pref_has_mcp {
        if let Some(pref_dir) = &pref_canon {
            let newer_external = config_mtime.is_some_and(|cfg_t| {
                trace_candidates
                    .iter()
                    .any(|(mt, is_p, _)| !*is_p && *mt > cfg_t)
            });
            if !newer_external {
                return Some(pref_dir.clone());
            }
        }
    }

    if !trace_candidates.is_empty() {
        trace_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        return trace_candidates.into_iter().next().map(|(_, _, p)| p);
    }

    if !legacy_candidates.is_empty() {
        legacy_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        return legacy_candidates.into_iter().next().map(|(_, _, p)| p);
    }

    None
}

struct InFlightEntry {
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
    retry_count: u8,
}

struct RecentActorOutcome {
    rpc_method: String,
    target_name: String,
    case_id: Option<String>,
    status: McpCallStatus,
    error_code: Option<i32>,
    retry_count: u8,
}

struct RecorderInner {
    workspace_root: PathBuf,
    fallback_case_dir: Option<PathBuf>,
    last_targeted_case_dir: Option<PathBuf>,
    last_written_case_dir: Option<PathBuf>,
    last_written_mtime: Option<SystemTime>,
    in_flight: HashMap<u64, InFlightEntry>,
    recent_by_actor: HashMap<String, VecDeque<RecentActorOutcome>>,
    pending_unscoped: Vec<McpTraceRecord>,
    hydrated_or_checked_cases: HashSet<PathBuf>,
    synthetic_id_counter: u64,
}

impl RecorderInner {
    fn ensure_hydrated_once(&mut self, norm_dir: &Path) {
        if self.hydrated_or_checked_cases.contains(norm_dir) {
            return;
        }
        if ensure_legacy_hydrated_if_missing(norm_dir).is_ok() {
            self.hydrated_or_checked_cases.insert(norm_dir.to_path_buf());
        }
    }
}

/// Thread-safe persistence coordinator invoked by both the desktop UI observer and headless `seatool-mcp`.
pub struct McpCaseRecorder {
    inner: Mutex<RecorderInner>,
}

impl McpCaseRecorder {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            inner: Mutex::new(RecorderInner {
                workspace_root,
                fallback_case_dir: None,
                last_targeted_case_dir: None,
                last_written_case_dir: None,
                last_written_mtime: None,
                in_flight: HashMap::new(),
                recent_by_actor: HashMap::new(),
                pending_unscoped: Vec::new(),
                hydrated_or_checked_cases: HashSet::new(),
                synthetic_id_counter: 1_000_000_000,
            }),
        }
    }

    pub fn set_workspace_root(&self, root: PathBuf) {
        if let Ok(mut g) = self.inner.lock() {
            g.workspace_root = root;
        }
    }

    pub fn set_fallback_case_dir(&self, case_dir: Option<PathBuf>) {
        if let Ok(mut g) = self.inner.lock() {
            g.fallback_case_dir = case_dir.map(|p| normalize_existing_path(&p));
        }
    }

    pub fn resolve_case_dir_for_id(&self, case_id: &str) -> Option<PathBuf> {
        let trimmed = case_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        let ws = self.inner.lock().ok()?.workspace_root.clone();
        resolve_case_dir(&ws, trimmed)
            .ok()
            .map(|p| normalize_existing_path(&p))
    }

    pub fn note_loaded_case(&self, case_dir: &Path, mtime: Option<SystemTime>, max_synth_id: u64) {
        if let Ok(mut g) = self.inner.lock() {
            let norm = normalize_existing_path(case_dir);
            g.last_written_case_dir = Some(norm);
            g.last_written_mtime = mtime;
            if max_synth_id > g.synthetic_id_counter {
                g.synthetic_id_counter = max_synth_id;
            }
        }
    }

    pub fn last_written_info(&self) -> (Option<PathBuf>, Option<SystemTime>) {
        self.inner
            .lock()
            .map(|g| (g.last_written_case_dir.clone(), g.last_written_mtime))
            .unwrap_or((None, None))
    }

    /// Prepares `<case_dir>/mcp_traces.jsonl` on `CallStarted` before the tool mutates `audit_log.jsonl`.
    pub fn prepare_case_before_call(&self, case_dir: &Path) {
        let mut g = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let norm = normalize_existing_path(case_dir);
        g.ensure_hydrated_once(&norm);
        if !g.pending_unscoped.is_empty() {
            let drained = std::mem::take(&mut g.pending_unscoped);
            if let Ok(mtime) = append_case_mcp_records(&norm, &drained) {
                g.last_written_case_dir = Some(norm.clone());
                g.last_written_mtime = mtime;
            }
        }
        g.last_targeted_case_dir = Some(norm);
    }

    /// Clears persisted MCP trace state for `case_dir` (without touching `audit_log.jsonl`).
    pub fn clear_case(&self, case_dir: &Path) -> Result<Option<SystemTime>, String> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| "MCP recorder lock poisoned".to_string())?;
        let norm = normalize_existing_path(case_dir);
        g.pending_unscoped.clear();
        if g.last_targeted_case_dir.as_ref() == Some(&norm) {
            g.last_targeted_case_dir = None;
        }
        let mtime = clear_case_mcp_traces(&norm)?;
        g.last_written_case_dir = Some(norm);
        g.last_written_mtime = mtime;
        Ok(mtime)
    }

    /// Flushes any trailing unscoped calls (e.g. `seatool_list_cases`) to the active/last target case.
    pub fn flush_pending(&self) -> Option<PathBuf> {
        let mut g = self.inner.lock().ok()?;
        if g.pending_unscoped.is_empty() {
            return None;
        }
        let target = g
            .last_targeted_case_dir
            .clone()
            .or_else(|| g.fallback_case_dir.clone())?;
        if !target.join("case_meta.json").is_file() {
            return None;
        }
        g.ensure_hydrated_once(&target);
        let drained = std::mem::take(&mut g.pending_unscoped);
        if let Ok(mtime) = append_case_mcp_records(&target, &drained) {
            g.last_written_case_dir = Some(target.clone());
            g.last_written_mtime = mtime;
            return Some(target);
        }
        None
    }

    /// Processes one `McpActivityEvent` and persists finished trace records to `<case_dir>/mcp_traces.jsonl`.
    /// Returns `Some(written_case_dir)` whenever records were persisted to disk.
    pub fn on_event(&self, evt: &McpActivityEvent) -> Option<PathBuf> {
        let mut g = self.inner.lock().ok()?;
        match evt {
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
                let retry_count = if rpc_method == "tools/call" {
                    g.recent_by_actor
                        .get(actor)
                        .and_then(|q| {
                            q.iter().take(8).find(|prev| {
                                prev.rpc_method == "tools/call"
                                    && prev.target_name == *target_name
                                    && (prev.case_id == *case_id
                                        || prev.case_id.is_none()
                                        || case_id.is_none())
                            })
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

                if let Some(cid) = case_id.as_deref().filter(|s| !s.trim().is_empty()) {
                    let ws = g.workspace_root.clone();
                    if let Ok(dir) = resolve_case_dir(&ws, cid) {
                        let norm = normalize_existing_path(&dir);
                        g.ensure_hydrated_once(&norm);
                    }
                }

                g.in_flight.insert(
                    *call_id,
                    InFlightEntry {
                        timestamp_hms: timestamp_hms.clone(),
                        actor: actor.clone(),
                        rpc_method: rpc_method.clone(),
                        target_name: target_name.clone(),
                        phase: *phase,
                        direction_title: direction_title.clone(),
                        phase_caption: phase_caption.clone(),
                        case_id: case_id.clone(),
                        file_id: *file_id,
                        sector: *sector,
                        args_summary: args_summary.clone(),
                        client_intent: client_intent.clone(),
                        request_json_redacted: request_json_redacted.clone(),
                        is_mutating: *is_mutating,
                        retry_count,
                    },
                );
                None
            }
            McpActivityEvent::CallFinished {
                call_id,
                status,
                duration_ms,
                result_summary,
                error_code,
                case_mutated: _,
                response_bytes,
                detail,
            } => {
                let start = g.in_flight.remove(call_id)?;
                let actor_q = g.recent_by_actor.entry(start.actor.clone()).or_default();
                if actor_q.len() >= 16 {
                    actor_q.pop_back();
                }
                actor_q.push_front(RecentActorOutcome {
                    rpc_method: start.rpc_method.clone(),
                    target_name: start.target_name.clone(),
                    case_id: start.case_id.clone(),
                    status: *status,
                    error_code: *error_code,
                    retry_count: start.retry_count,
                });

                let detail_arc = detail.clone().unwrap_or_else(|| {
                    Arc::new(McpTraceDetail {
                        request_json: start.request_json_redacted.clone(),
                        request_json_pretty: cap_pretty_json(&start.request_json_redacted, 64 * 1024),
                        ..Default::default()
                    })
                });

                let rec = McpTraceRecord {
                    call_id: *call_id,
                    timestamp_hms: start.timestamp_hms,
                    actor: start.actor,
                    rpc_method: start.rpc_method,
                    target_name: start.target_name,
                    phase: start.phase,
                    direction_title: start.direction_title,
                    phase_caption: start.phase_caption,
                    case_id: start.case_id,
                    file_id: start.file_id,
                    sector: start.sector,
                    args_summary: start.args_summary,
                    client_intent: start.client_intent,
                    result_summary: result_summary.clone(),
                    duration_ms: *duration_ms,
                    response_bytes: *response_bytes,
                    payload_bytes: *response_bytes,
                    estimated_tokens: (response_bytes.saturating_add(3)) / 4,
                    dlp_hits: detail_arc.security.dlp_telemetry.clone(),
                    injection_scan: detail_arc.security.injection_scan.clone(),
                    export_sha256: detail_arc
                        .export_info
                        .as_ref()
                        .map(|e| e.sha256.clone())
                        .filter(|s| !s.is_empty()),
                    status: *status,
                    error_code: *error_code,
                    retry_count: start.retry_count,
                    is_mutating: start.is_mutating,
                    detail: detail_arc,
                };

                let explicit_dir = rec
                    .case_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|cid| resolve_case_dir(&g.workspace_root, cid).ok())
                    .map(|p| normalize_existing_path(&p));

                if let Some(target_dir) = explicit_dir {
                    g.ensure_hydrated_once(&target_dir);
                    let mut batch = std::mem::take(&mut g.pending_unscoped);
                    batch.push(rec);
                    g.last_targeted_case_dir = Some(target_dir.clone());
                    if let Ok(mtime) = append_case_mcp_records(&target_dir, &batch) {
                        g.last_written_case_dir = Some(target_dir.clone());
                        g.last_written_mtime = mtime;
                        return Some(target_dir);
                    }
                    return None;
                }

                // Unscoped call (e.g. initialize, tools/list, seatool_list_cases): buffer until a
                // case-scoped call establishes the target case (or flush on shutdown).
                if rec.case_id.is_none() {
                    if g.pending_unscoped.len() >= MAX_PENDING_UNSCOPED {
                        g.pending_unscoped.remove(0);
                    }
                    g.pending_unscoped.push(rec);
                }
                None
            }
            McpActivityEvent::SecurityRejected {
                timestamp_hms,
                status_code,
                reason,
            } => {
                g.synthetic_id_counter += 1;
                let call_id = g.synthetic_id_counter;
                let req_json = json!({
                    "method": "http/auth",
                    "status_code": status_code,
                    "reason": reason,
                });
                let rec = McpTraceRecord {
                    call_id,
                    timestamp_hms: timestamp_hms.clone(),
                    actor: "http-guard".to_string(),
                    rpc_method: "http/auth".to_string(),
                    target_name: format!("HTTP {status_code}"),
                    phase: ForensicPhase::Discovery,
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
                    error_code: Some(*status_code as i32),
                    retry_count: 0,
                    is_mutating: false,
                    detail: Arc::new(McpTraceDetail {
                        request_json_pretty: serde_json::to_string_pretty(&req_json)
                            .unwrap_or_default(),
                        request_json: req_json,
                        security: McpSecurityAuditView {
                            readonly_badge: format!("rb · HTTP 安全门已拦截 ({status_code})"),
                            readonly_detail: reason.clone(),
                            readonly_is_alert: true,
                            redaction_policy: "masked".to_string(),
                            prompt_badge: "HTTP Origin/Bearer 校验未通过".to_string(),
                            prompt_detail: reason.clone(),
                            prompt_is_warn: true,
                            ..Default::default()
                        },
                        ..Default::default()
                    }),
                };

                let target_opt = g
                    .last_targeted_case_dir
                    .clone()
                    .or_else(|| g.fallback_case_dir.clone());
                if let Some(target_dir) = target_opt {
                    if target_dir.join("case_meta.json").is_file() {
                        g.ensure_hydrated_once(&target_dir);
                        let mut batch = std::mem::take(&mut g.pending_unscoped);
                        batch.push(rec);
                        if let Ok(mtime) = append_case_mcp_records(&target_dir, &batch) {
                            g.last_written_case_dir = Some(target_dir.clone());
                            g.last_written_mtime = mtime;
                            return Some(target_dir);
                        }
                        g.pending_unscoped = batch;
                        if g.pending_unscoped.len() > MAX_PENDING_UNSCOPED {
                            let excess = g.pending_unscoped.len() - MAX_PENDING_UNSCOPED;
                            g.pending_unscoped.drain(0..excess);
                        }
                        return None;
                    }
                }
                if g.pending_unscoped.len() >= MAX_PENDING_UNSCOPED {
                    g.pending_unscoped.remove(0);
                }
                g.pending_unscoped.push(rec);
                None
            }
            McpActivityEvent::ServerStateChanged { .. }
            | McpActivityEvent::SessionConnected { .. }
            | McpActivityEvent::SessionDisconnected { .. }
            | McpActivityEvent::CallProgress { .. }
            | McpActivityEvent::CaseDataMutated { .. } => None,
        }
    }
}

impl Drop for McpCaseRecorder {
    fn drop(&mut self) {
        let _ = self.flush_pending();
    }
}

/// Minimal `McpActivityObserver` used by headless `seatool-mcp` CLI modes (`--stdio`, `--http`,
/// and offline `--bridge` fallback) so CLI sessions also persist case MCP traces cleanly.
pub struct HeadlessTraceObserver {
    recorder: Arc<McpCaseRecorder>,
}

impl HeadlessTraceObserver {
    pub fn new(recorder: Arc<McpCaseRecorder>) -> Self {
        Self { recorder }
    }
}

impl McpActivityObserver for HeadlessTraceObserver {
    fn on_event(&self, event: McpActivityEvent) {
        let _ = self.recorder.on_event(&event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_logger::{append_log, AuditStatus};
    use crate::case_store::create_case;
    use crate::mcp::handlers::McpServer;
    use crate::mcp::http_transport::McpRequestProcessor;
    use crate::mcp::schema::JsonRpcRequest;
    use tempfile::TempDir;

    #[test]
    fn persists_and_reloads_case_mcp_process_across_restarts_and_compacts_cleanly() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("CASES");
        let meta1 = create_case(&ws, "TargetAlpha", "alice").unwrap();
        let meta2 = create_case(&ws, "TargetBeta", "alice").unwrap();
        let dir1 = PathBuf::from(&meta1.case_dir);
        let dir2 = PathBuf::from(&meta2.case_dir);

        // Simulate Session 1 using McpCaseRecorder + HeadlessTraceObserver
        let recorder = Arc::new(McpCaseRecorder::new(ws.clone()));
        let obs: Arc<dyn McpActivityObserver> =
            Arc::new(HeadlessTraceObserver::new(Arc::clone(&recorder)));
        let srv = McpServer::with_observer(ws.clone(), false, Some(obs));

        let call = |id: u64, method: &str, params: Value| {
            srv.handle_json_rpc(
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(id)),
                    method: method.to_string(),
                    params: Some(params),
                },
                None,
                None,
            )
        };

        // Preamble + case 001 calls
        let _ = call(
            1,
            "initialize",
            json!({"clientInfo": {"name": "cursor-test", "version": "1.0"}}),
        );
        let _ = call(2, "tools/list", json!({}));
        let _ = call(
            3,
            "tools/call",
            json!({"name": "seatool_list_cases", "arguments": {}}),
        );
        let _ = call(
            4,
            "tools/call",
            json!({
                "name": "seatool_list_findings",
                "arguments": {"case_id": meta1.case_id, "intent": "check findings"}
            }),
        );
        // Invalid call on case 002 (no evidence bound -> error recorded for case 002)
        let _ = call(
            5,
            "tools/call",
            json!({"name": "seatool_get_volume_analysis", "arguments": {"case_id": meta2.case_id}}),
        );
        recorder.flush_pending();

        // Reload Case 001 in a fresh tracker (simulating program restart)
        let loaded1 = load_case_mcp_tracker(&dir1).unwrap();
        assert!(loaded1.has_persisted_file);
        assert_eq!(loaded1.tracker.total_calls, 4); // initialize + tools/list + list_cases + list_findings
        assert_eq!(loaded1.tracker.active_case_hint, meta1.case_id);
        assert!(loaded1.tracker.active_client.contains("cursor-test"));
        assert_eq!(loaded1.tracker.records.len(), 4);
        assert_eq!(loaded1.tracker.records[0].target_name, "seatool_list_findings");
        assert_eq!(
            loaded1.tracker.records[0].client_intent.as_deref(),
            Some("check findings")
        );
        assert!(!loaded1.tracker.records[0].detail.request_json_pretty.is_empty());
        assert!(!loaded1.tracker.records[0].detail.response_json_pretty.is_empty());

        // Case 002 remained isolated with only its own call
        let loaded2 = load_case_mcp_tracker(&dir2).unwrap();
        assert_eq!(loaded2.tracker.total_calls, 1);
        assert_eq!(loaded2.tracker.records[0].target_name, "seatool_get_volume_analysis");
        assert_eq!(loaded2.tracker.records[0].status, McpCallStatus::Error);

        // Most recent case finder honors preferred case when no newer external trace exists
        let recent = find_most_recent_mcp_case(&ws, Some(&dir1), None).unwrap();
        assert_eq!(normalize_existing_path(&recent), normalize_existing_path(&dir1));

        // Test compaction > 400 lines preserves exact total_calls while capping records to 200
        let sample_rec = loaded1.tracker.records[0].clone();
        let bulk: Vec<McpTraceRecord> = (10..420u64)
            .map(|cid| {
                let mut r = sample_rec.clone();
                r.call_id = cid;
                r
            })
            .collect();
        append_case_mcp_records(&dir1, &bulk).unwrap();
        let compacted = load_case_mcp_tracker(&dir1).unwrap();
        assert_eq!(compacted.tracker.total_calls, 4 + bulk.len());
        assert_eq!(compacted.tracker.records.len(), MAX_TRACE_RECORDS);
        // Ensure every ID is unique and positive
        let unique_ids: HashSet<u64> = compacted.tracker.records.iter().map(|r| r.call_id).collect();
        assert_eq!(unique_ids.len(), MAX_TRACE_RECORDS);

        // Clear view stays cleared across reload and leaves audit_log.jsonl untouched
        let audit_before = read_logs_desc(&dir1).unwrap().len();
        clear_case_mcp_traces(&dir1).unwrap();
        let after_clear = load_case_mcp_tracker(&dir1).unwrap();
        assert_eq!(after_clear.tracker.total_calls, 0);
        assert!(after_clear.tracker.records.is_empty());
        assert_eq!(read_logs_desc(&dir1).unwrap().len(), audit_before);
    }

    #[test]
    fn legacy_audit_log_hydrates_mcp_process_without_duplicating_new_calls() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("CASES");
        let meta = create_case(&ws, "LegacyDisk", "alice").unwrap();
        let dir = PathBuf::from(&meta.case_dir);

        // Simulate legacy audit entries recorded before mcp_traces.jsonl existed
        append_log(
            &dir,
            "mcp:antigravity-client/v1.0.0",
            "MCP_TOOL_CALL",
            "seatool_get_volume_analysis",
            AuditStatus::Success,
        )
        .unwrap();
        append_log(
            &dir,
            "mcp:antigravity-client/v1.0.0",
            "MCP_TOOL_CALL",
            "seatool_read_file_window [err=-32011: Policy error: redaction_mode='raw' forbidden]",
            AuditStatus::Blocked,
        )
        .unwrap();

        let hydrated = load_case_mcp_tracker(&dir).unwrap();
        assert!(!hydrated.has_persisted_file);
        assert_eq!(hydrated.tracker.total_calls, 2);
        assert_eq!(hydrated.tracker.blocked_calls, 1);
        assert!(hydrated.tracker.last_event_was_block);
        assert_eq!(hydrated.tracker.phase_counts[ForensicPhase::Structure.index()], 1);
        assert_eq!(hydrated.tracker.phase_counts[ForensicPhase::Files.index()], 1);
        assert_eq!(
            hydrated.tracker.records[0].target_name,
            "seatool_read_file_window"
        );
        assert_eq!(hydrated.tracker.records[0].error_code, Some(-32011));

        // Now run a live call with McpCaseRecorder: legacy entries are migrated once, new call appended once
        let recorder = Arc::new(McpCaseRecorder::new(ws.clone()));
        let obs: Arc<dyn McpActivityObserver> =
            Arc::new(HeadlessTraceObserver::new(Arc::clone(&recorder)));
        let srv = McpServer::with_observer(ws.clone(), false, Some(obs));
        srv.ensure_min_call_id(hydrated.max_call_id);
        let _ = srv.handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_list_findings",
                    "arguments": {"case_id": meta.case_id}
                })),
            },
            None,
            None,
        );

        let after_new = load_case_mcp_tracker(&dir).unwrap();
        assert!(after_new.has_persisted_file);
        assert_eq!(after_new.tracker.total_calls, 3);
        assert_eq!(after_new.tracker.records[0].target_name, "seatool_list_findings");
    }

    #[test]
    fn embedded_manager_multi_restart_preserves_traces_without_call_id_collision() {
        use crate::mcp::runtime::EmbeddedMcpManager;

        struct PairedObserver {
            recorder: Arc<McpCaseRecorder>,
            tracker: Arc<Mutex<McpDirectionTracker>>,
        }

        impl McpActivityObserver for PairedObserver {
            fn on_event(&self, event: McpActivityEvent) {
                if let McpActivityEvent::CallStarted {
                    case_id: Some(cid), ..
                } = &event
                {
                    if let Some(target_dir) = self.recorder.resolve_case_dir_for_id(cid) {
                        self.recorder.prepare_case_before_call(&target_dir);
                    }
                }
                let _ = self.recorder.on_event(&event);
                let _ = self.tracker.lock().unwrap().apply_event(event);
            }
        }

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("CASES");
        let meta = create_case(&ws, "MultiRestartTarget", "alice").unwrap();
        let case_dir = PathBuf::from(&meta.case_dir);

        // --- Session 1 ---
        let tracker1 = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let recorder1 = Arc::new(McpCaseRecorder::new(ws.clone()));
        recorder1.set_fallback_case_dir(Some(case_dir.clone()));
        let obs1: Arc<dyn McpActivityObserver> = Arc::new(PairedObserver {
            recorder: Arc::clone(&recorder1),
            tracker: Arc::clone(&tracker1),
        });
        let mgr1 = EmbeddedMcpManager::new(ws.clone(), false, obs1);
        mgr1.set_active_case_id(Some(meta.case_id.clone()));
        let _ = mgr1.server().handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "initialize".to_string(),
                params: Some(json!({"clientInfo": {"name": "session-1", "version": "1.0"}})),
            },
            None,
            None,
        );
        let _ = mgr1.server().handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_list_findings",
                    "arguments": {"case_id": meta.case_id, "intent": "session 1 check"}
                })),
            },
            None,
            None,
        );
        mgr1.stop();
        recorder1.flush_pending();
        drop(mgr1);
        drop(recorder1);

        // --- Session 2 (restart, restore into fresh tracker + bump min call_id) ---
        let loaded = load_case_mcp_tracker(&case_dir).unwrap();
        assert_eq!(loaded.tracker.total_calls, 2);
        assert_eq!(loaded.tracker.records.len(), 2);

        let tracker2 = Arc::new(Mutex::new(McpDirectionTracker::default()));
        {
            let mut g = tracker2.lock().unwrap();
            g.replace_telemetry_preserving_runtime(loaded.tracker);
        }
        let recorder2 = Arc::new(McpCaseRecorder::new(ws.clone()));
        recorder2.note_loaded_case(&case_dir, loaded.file_mtime, loaded.max_call_id);
        let obs2: Arc<dyn McpActivityObserver> = Arc::new(PairedObserver {
            recorder: Arc::clone(&recorder2),
            tracker: Arc::clone(&tracker2),
        });
        let mgr2 = EmbeddedMcpManager::new(ws.clone(), false, obs2);
        mgr2.ensure_min_call_id(loaded.max_call_id);
        let _ = mgr2.server().handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_get_volume_analysis",
                    "arguments": {"case_id": meta.case_id}
                })),
            },
            None,
            None,
        );
        mgr2.stop();
        recorder2.flush_pending();

        {
            let g2 = tracker2.lock().unwrap();
            assert_eq!(g2.total_calls, 3);
            assert_eq!(g2.records.len(), 3);
            let ids: HashSet<u64> = g2.records.iter().map(|r| r.call_id).collect();
            assert_eq!(ids.len(), 3, "session 2 must not collide with session 1 call_ids");
        }

        // --- Session 3 (reload after second close) ---
        let loaded3 = load_case_mcp_tracker(&case_dir).unwrap();
        assert_eq!(loaded3.tracker.total_calls, 3);
        assert_eq!(loaded3.tracker.records.len(), 3);
        let ids3: HashSet<u64> = loaded3.tracker.records.iter().map(|r| r.call_id).collect();
        assert_eq!(ids3.len(), 3);
        assert_eq!(
            loaded3.tracker.records[0].target_name,
            "seatool_get_volume_analysis"
        );
        assert_eq!(loaded3.tracker.records[1].target_name, "seatool_list_findings");
        assert_eq!(loaded3.tracker.records[2].rpc_method, "initialize");
    }
}
