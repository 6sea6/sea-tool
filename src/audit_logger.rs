//! 只读追加审计日志记录器（audit_log.jsonl）
//! 严格遵守合规红线：仅允许以只读追加模式（O_APPEND）逐行写入 JSONL，
//! 程序内不提供任何日志修改、截断、清空或删除入口。

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStatus {
    Success,
    Warn,
    Blocked,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Warn => "WARN",
            Self::Blocked => "BLOCKED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub time: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub status: String,
}

/// 以只读追加模式（append(true)）向案件目录 audit_log.jsonl 写入单条审计事件。
/// 绝不以截断或覆写方式打开日志文件。
pub fn append_log(
    case_dir: &Path,
    actor: &str,
    action: &str,
    target: &str,
    status: AuditStatus,
) -> Result<AuditEntry, String> {
    let log_path = case_dir.join("audit_log.jsonl");
    let next_seq = count_logs(case_dir) as u64 + 1;
    let entry = AuditEntry {
        seq: next_seq,
        time: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        actor: if actor.trim().is_empty() {
            "取证员".to_string()
        } else {
            actor.trim().to_string()
        },
        action: action.to_string(),
        target: target.to_string(),
        status: status.as_str().to_string(),
    };

    let line = serde_json::to_string(&entry)
        .map_err(|e| format!("序列化审计日志失败: {e}"))?;

    // 合规红线埋点：必须使用 append(true)，禁止 truncate(true)
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("只读追加写入 audit_log.jsonl 失败: {e}"))?;

    writeln!(file, "{line}")
        .and_then(|_| file.flush())
        .map_err(|e| format!("刷新 audit_log.jsonl 失败: {e}"))?;

    Ok(entry)
}

/// 统计当前案件 audit_log.jsonl 中已记录的审计条数。
pub fn count_logs(case_dir: &Path) -> usize {
    let log_path = case_dir.join("audit_log.jsonl");
    let Ok(file) = File::open(&log_path) else {
        return 0;
    };
    let reader = BufReader::new(file);
    reader
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .count()
}

/// 读取审计日志并按序号倒序排列，供 04 报告页只读表格展示。
pub fn read_logs_desc(case_dir: &Path) -> Result<Vec<AuditEntry>, String> {
    let log_path = case_dir.join("audit_log.jsonl");
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(&log_path).map_err(|e| format!("读取 audit_log.jsonl 失败: {e}"))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| format!("读取审计日志行失败: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(item) = serde_json::from_str::<AuditEntry>(trimmed) {
            entries.push(item);
        }
    }
    entries.sort_by(|a, b| b.seq.cmp(&a.seq));
    Ok(entries)
}

/// 只读复制 audit_log.jsonl 到用户指定导出目标路径（绝不修改源文件）。
pub fn export_logs_jsonl(case_dir: &Path, dest_path: &Path) -> Result<(), String> {
    let log_path = case_dir.join("audit_log.jsonl");
    if !log_path.exists() {
        return Err("当前案件尚无审计日志文件。".to_string());
    }
    fs::copy(&log_path, dest_path)
        .map(|_| ())
        .map_err(|e| format!("导出审计日志失败: {e}"))
}
