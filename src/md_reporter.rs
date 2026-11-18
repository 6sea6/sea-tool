//! 纯 Markdown (.md) 报告与全盘文件哈希清单 (.csv) 导出模块
//! 严格遵守合规红线 #6：报告模块仅输出标准纯文本 Markdown (.md) 或 CSV 清单，严禁任何 HTML 导出。

use crate::audit_logger::{append_log, AuditEntry, AuditStatus};
use crate::case_store::CaseMeta;
use crate::types::{AuditChainReport, CarvedHit, ForensicFileEntry, VolumeAnalysis};
use chrono::{DateTime, NaiveDateTime, Utc};
use std::fs;
use std::path::{Path, PathBuf};

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn escape_csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// 严禁导出 `.html` / `.htm` 格式（合规红线 #6）
fn reject_html_path(dest: &Path) -> Result<(), String> {
    let is_html_ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
        .unwrap_or(false);
    let is_html_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            let lower = n.trim().to_ascii_lowercase();
            lower.ends_with(".html") || lower.ends_with(".htm")
        })
        .unwrap_or(false);
    if is_html_ext || is_html_name {
        return Err(
            "合规红线拦截：仅允许导出纯 Markdown (.md) 报告或 CSV 清单，禁止导出 HTML 格式。"
                .to_string(),
        );
    }
    Ok(())
}

/// 将任意含时区偏移或裸 UTC 时间戳规范化为统一的 `YYYY-MM-DD HH:MM:SS UTC` 格式。
pub fn normalize_csv_utc_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return "-".to_string();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S UTC").to_string();
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S %:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
    }
    let without_utc = trimmed
        .strip_suffix("UTC")
        .or_else(|| trimmed.strip_suffix("utc"))
        .or_else(|| trimmed.strip_suffix("(UTC)"))
        .map(str::trim)
        .unwrap_or(trimmed);
    if let Ok(naive) = NaiveDateTime::parse_from_str(without_utc, "%Y-%m-%d %H:%M:%S") {
        return format!("{} UTC", naive.format("%Y-%m-%d %H:%M:%S"));
    }
    trimmed.to_string()
}

/// 生成符合标准六章节规范的纯 Markdown (.md) 取证报告文本（v1 兼容入口）。
pub fn generate_markdown_report(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
) -> String {
    generate_markdown_report_v2(meta, volume, files, logs_desc, None, &[], None)
}

/// 生成增强版六章节纯 Markdown (.md) 取证报告文本，支持附带审计哈希链验真凭证、
/// 未分配区签名雕复命中及多源超级时间线摘要。
pub fn generate_markdown_report_v2(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
    chain: Option<&AuditChainReport>,
    carved: &[CarvedHit],
    timeline_summary: Option<&str>,
) -> String {
    let mut md = String::with_capacity(8192);
    md.push_str(&format!(
        "# Sea Tool 数字取证与数据恢复报告 — {}\n\n",
        meta.case_name
    ));
    md.push_str(&format!(
        "> 生成时间：{}  \n> 案件编号：`{}`  \n> 合规基线：SF/T 0146-2023 · SF/Z JD0400002-2015 · GB/T 29361\n\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        meta.case_id
    ));

    // 一、案件与原始证据固定信息
    md.push_str("## 一、案件与原始证据固定信息\n\n");
    md.push_str("| 项目 | 取证记录值 |\n| :--- | :--- |\n");
    md.push_str(&format!("| 主检/取证人员 | {} |\n", escape_md_cell(&meta.actor)));
    md.push_str(&format!(
        "| 取证对象 | {} |\n",
        escape_md_cell(&meta.target_object)
    ));
    md.push_str(&format!("| 案件创建时间 | {} |\n", meta.created_at_utc));
    md.push_str(&format!("| 案件物理隔离目录 | `{}` |\n", meta.case_dir));

    if let Some(src) = &meta.source_image {
        let verify_conclusion = match (src.verify_passed, &src.verified_sha256) {
            (Some(true), Some(v)) => format!(
                "已复核一致（`{v}`，复核时间 {}）",
                src.verified_at_utc.as_deref().unwrap_or("-")
            ),
            (Some(false), Some(v)) => format!("**复核不一致**（实测 `{v}`）"),
            _ => "尚未执行二次复核（已锁定初算流式 SHA-256）".to_string(),
        };
        md.push_str(&format!("| 原始证据只读路径 | `{}` |\n", src.path));
        md.push_str(&format!(
            "| 容器格式与逻辑规模 | {} / {} 字节 |\n",
            src.container_format, src.total_bytes
        ));
        md.push_str(&format!("| 初算 SHA-256 (4 MB 分块) | `{}` |\n", src.initial_sha256));
        md.push_str(&format!("| 初算 MD5 (4 MB 分块) | `{}` |\n", src.initial_md5));
        md.push_str(&format!("| SHA-256 复核一致性结论 | {} |\n", verify_conclusion));
    } else {
        md.push_str("| 原始证据状态 | 尚未加载原始证据镜像 |\n");
    }
    if let Some(report) = chain {
        let chain_status = if report.valid {
            format!(
                "通过（{}/{} 条完整）",
                report.verified_entries, report.total_entries
            )
        } else {
            format!(
                "**断链异常**（断裂序号 seq={}）",
                report
                    .broken_at_seq
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "未知".to_string())
            )
        };
        md.push_str(&format!("| 审计链完整性验真 | {} |\n", chain_status));
        md.push_str(&format!("| 审计链头 SHA-256 | `{}` |\n", report.head_sha256));
        if let Some(sig_ok) = report.signature_verified {
            md.push_str(&format!(
                "| 审计 Ed25519 签名校验 | {} |\n",
                if sig_ok { "验签通过" } else { "**验签失败**" }
            ));
        }
    }
    md.push('\n');

    // 二、卷结构参数
    md.push_str("## 二、卷结构参数\n\n");
    if let Some(vol) = volume {
        md.push_str(&format!(
            "- **当前激活引导扇区 (DBR)**：`#{}`\n",
            vol.active_dbr_sector
        ));
        md.push_str(&format!(
            "- **逻辑扇区大小**：{} 字节\n",
            vol.container.logical_sector_size
        ));
        if let Some(vhd_ok) = vol.container.vhd_checksum_valid {
            md.push_str(&format!(
                "- **VHD 页脚校验和**：{}\n",
                if vhd_ok { "有效" } else { "**校验失败**" }
            ));
        }
        if vol.container.vhdx_log_replayed_pages > 0 {
            md.push_str(&format!(
                "- **VHDX 内存只读日志回放页数**：{} 页\n",
                vol.container.vhdx_log_replayed_pages
            ));
        }
        if vol.has_boot_anomaly {
            md.push_str(&format!("- **引导异常诊断记录**：{}\n", vol.anomaly_message));
        } else {
            md.push_str("- **引导异常诊断记录**：未检出 0x1FE 签名抹除或空卷格式化异常\n");
        }
        md.push_str(&format!("- **解析引擎**：{}\n", vol.tsk_status));
        if !vol.candidate_dbrs.is_empty() {
            let list: Vec<String> = vol.candidate_dbrs.iter().map(|c| c.label.clone()).collect();
            md.push_str(&format!(
                "- **探测到的引导扇区候选**：{}\n",
                list.join("；")
            ));
        }
        md.push('\n');

        if !vol.partitions.is_empty() {
            md.push_str("| 分区序号 | 起始扇区 | 扇区总数 | 分区类型 | 可引导 |\n");
            md.push_str("| ---: | ---: | ---: | :--- | :--- |\n");
            for p in &vol.partitions {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    p.index,
                    p.start_sector,
                    p.sector_count,
                    escape_md_cell(&p.type_desc),
                    if p.bootable { "是" } else { "否" }
                ));
            }
            md.push('\n');
        }

        if !vol.struct_params.is_empty() {
            md.push_str("| 结构参数 | 精确数值 / 扇区偏移 |\n| :--- | :--- |\n");
            for kv in &vol.struct_params {
                md.push_str(&format!(
                    "| {} | `{}` |\n",
                    escape_md_cell(&kv.key),
                    escape_md_cell(&kv.value)
                ));
            }
            md.push('\n');
        }
    } else {
        md.push_str("尚未解析文件系统卷结构。\n\n");
    }

    // 三、重点与异常证据清单
    md.push_str("## 三、重点与异常证据清单\n\n");
    let notable_files: Vec<&ForensicFileEntry> = files
        .iter()
        .filter(|f| f.is_notable_or_anomalous() || f.timestomp_anomaly.is_some())
        .collect();
    if notable_files.is_empty() {
        md.push_str("当前解析卷下未检出异常特征、敏感正则命中或人工重点标记文件。\n\n");
    } else {
        md.push_str("| 文件路径 | 大小 (B) | 状态/异常特征 | 人工标记 | GPS 坐标 | 敏感正则线索 | SHA-256 (前16位) |\n");
        md.push_str("| :--- | ---: | :--- | :--- | :--- | :--- | :--- |\n");
        for f in notable_files.iter().take(2000) {
            let gps = f.exif_gps.as_deref().unwrap_or("-");
            let ioc_str = if f.iocs.is_empty() {
                "-".to_string()
            } else {
                f.iocs
                    .iter()
                    .map(|c| format!("[{}] {}", c.category, c.value))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let mut status_detail = f.status_label.clone();
            if let Some(ts) = &f.timestomp_anomaly {
                status_detail.push_str(&format!(" [Timestomp: {ts}]"));
            }
            if let Some(orig) = &f.recycle_orig_path {
                status_detail.push_str(&format!(" [原路径: {orig}]"));
            }
            let sha_prefix: String = f.sha256.chars().take(16).collect();
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | `{}` |\n",
                escape_md_cell(&f.path),
                f.size,
                escape_md_cell(&status_detail),
                f.tag.short_label(),
                escape_md_cell(gps),
                escape_md_cell(&ioc_str),
                sha_prefix
            ));
        }
        if notable_files.len() > 2000 {
            md.push_str(&format!(
                "\n> 注：重点异常文件共 {} 条，报告节选展示前 2000 条，完整清单请查看导出 CSV 或 `case_index.db`。\n",
                notable_files.len()
            ));
        }
        md.push('\n');
    }

    if !carved.is_empty() {
        md.push_str("### 未分配区文件雕复命中\n\n");
        md.push_str("| 序号 | 签名类型 | 磁盘偏移 (B) | 起始扇区 | 估算大小 (B) | 完整度 | SHA-256 (前16位) | 备注 |\n");
        md.push_str("| ---: | :--- | ---: | ---: | ---: | :--- | :--- | :--- |\n");
        for hit in carved.iter().take(1000) {
            let sha_prefix = hit
                .sha256
                .as_deref()
                .map(|s| s.chars().take(16).collect::<String>())
                .unwrap_or_else(|| "-".to_string());
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | `{}` | {} |\n",
                hit.id,
                escape_md_cell(&hit.signature_kind),
                hit.disk_offset,
                hit.sector,
                hit.estimated_size,
                escape_md_cell(&hit.completeness),
                sha_prefix,
                escape_md_cell(&hit.note)
            ));
        }
        md.push('\n');
    }

    if let Some(summary) = timeline_summary.map(str::trim).filter(|s| !s.is_empty()) {
        md.push_str("### 多源超级时间线与突发异常摘要\n\n");
        md.push_str(summary);
        md.push_str("\n\n");
    }

    // 四、已导出文件副本记录
    md.push_str("## 四、已导出文件副本记录\n\n");
    if meta.exported_files.is_empty() {
        md.push_str("暂未执行涉案文件副本提取导出操作。\n\n");
    } else {
        md.push_str(
            "| 镜像内原路径 | 隔离导出相对路径 | 大小 (B) | 导出副本 SHA-256 | 导出时间 |\n",
        );
        md.push_str("| :--- | :--- | ---: | :--- | :--- |\n");
        for rec in &meta.exported_files {
            md.push_str(&format!(
                "| `{}` | `{}` | {} | `{}` | {} |\n",
                escape_md_cell(&rec.source_path),
                escape_md_cell(&rec.export_rel_path),
                rec.size_bytes,
                rec.sha256,
                rec.exported_at_utc
            ));
        }
        md.push('\n');
    }

    // 五、取证审计日志摘要
    md.push_str("## 五、取证审计日志摘要\n\n");
    if let Some(report) = chain {
        md.push_str(&format!(
            "- **审计哈希链验真结论**：{}（`head_sha256`: `{}`）\n",
            escape_md_cell(&report.detail),
            report.head_sha256
        ));
        if let Some(seq) = report.broken_at_seq {
            md.push_str(&format!("- **断链告警位置**：`seq={seq}`\n"));
        }
        md.push('\n');
    }
    if logs_desc.is_empty() {
        md.push_str("暂无审计日志。\n\n");
    } else {
        md.push_str("| 序号 | UTC 时间 | 操作人 | 动作 | 操作对象 | 状态 |\n");
        md.push_str("| ---: | :--- | :--- | :--- | :--- | :--- |\n");
        for entry in logs_desc.iter().take(50) {
            md.push_str(&format!(
                "| {} | {} | {} | `{}` | {} | `{}` |\n",
                entry.seq,
                entry.time,
                escape_md_cell(&entry.actor),
                entry.action,
                escape_md_cell(&entry.target),
                entry.status
            ));
        }
        md.push('\n');
    }

    // 六、取证人员确认栏
    md.push_str("## 六、取证人员确认栏\n\n");
    md.push_str("- 取证人员签名：______________________\n");
    md.push_str("- 复核人签名：________________________\n");
    md.push_str("- 签署日期：______ 年 ____ 月 ____ 日\n");

    md
}

/// 导出纯 Markdown 报告到案件 `reports/report_<案件名>.md`（无条件拦截 `.html` / `.htm`）。
pub fn export_markdown_report(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    markdown_content: &str,
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        reject_html_path(p)?;
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("report_{case_name}.md"))
    };
    reject_html_path(&dest)?;

    fs::write(&dest, markdown_content)
        .map_err(|e| format!("写入 Markdown 报告失败 ({}): {e}", dest.display()))?;

    append_log(
        case_dir,
        actor,
        "REPORT_EXPORT_MD",
        &dest.to_string_lossy().replace('\\', "/"),
        AuditStatus::Success,
    )?;

    Ok(dest)
}

/// 导出全盘文件哈希清单 CSV 到案件 `reports/files_hash_<案件名>.csv`
/// （无条件拦截 `.html` / `.htm`，并将 `修改时间(UTC)` 统一归一化为 UTC）。
pub fn export_csv_manifest(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    files: &[ForensicFileEntry],
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        reject_html_path(p)?;
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("files_hash_{case_name}.csv"))
    };
    reject_html_path(&dest)?;

    let mut csv = String::with_capacity(files.len() * 160 + 128);
    // 写入 UTF-8 BOM 以便 Windows Excel 直接正确显示中文列名与路径
    csv.push('\u{FEFF}');
    csv.push_str("文件路径,大小(字节),修改时间(UTC),状态,物理位置,SHA-256,标记,GPS坐标,敏感线索\n");
    for f in files {
        let ioc_str = f
            .iocs
            .iter()
            .map(|c| format!("[{}] {}", c.category, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        let mtime_utc_norm = normalize_csv_utc_timestamp(&f.mtime_utc);
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            escape_csv_cell(&f.path),
            f.size,
            escape_csv_cell(&mtime_utc_norm),
            escape_csv_cell(&f.status_label),
            escape_csv_cell(&f.physical_location),
            escape_csv_cell(&f.sha256),
            escape_csv_cell(f.tag.short_label()),
            escape_csv_cell(f.exif_gps.as_deref().unwrap_or("")),
            escape_csv_cell(&ioc_str),
        ));
    }

    fs::write(&dest, csv).map_err(|e| format!("写入 CSV 清单失败 ({}): {e}", dest.display()))?;

    append_log(
        case_dir,
        actor,
        "CSV_MANIFEST_EXPORT",
        &format!(
            "{} ({} 条记录)",
            dest.to_string_lossy().replace('\\', "/"),
            files.len()
        ),
        AuditStatus::Success,
    )?;

    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_logger::{append_log, verify_audit_chain};
    use crate::case_store::create_case;
    use tempfile::TempDir;

    #[test]
    fn reporter_v2_and_unconditional_html_rejection_and_csv_utc() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "报告V2验证", "徐海洋").unwrap();
        let case_dir = Path::new(&meta.case_dir);

        append_log(case_dir, "徐海洋", "VERIFY", "img.vhd", AuditStatus::Success).unwrap();
        let chain = verify_audit_chain(case_dir).unwrap();
        assert!(chain.valid);

        let mut f = ForensicFileEntry::default();
        f.id = 1;
        f.path = "/三刀.txt".to_string();
        f.size = 268;
        f.mtime_utc = "2023-09-04 19:54:42 +08:00".to_string();
        f.status_label = "已删除/隐藏".to_string();
        f.is_deleted = true;
        f.is_hidden = true;
        f.sha256 = "ab".repeat(32);

        let carved = vec![CarvedHit {
            id: 1,
            signature_kind: "OLE2".to_string(),
            disk_offset: 48640,
            sector: 95,
            estimated_size: 4096,
            completeness: "Intact".to_string(),
            sha256: Some("cd".repeat(32)),
            blake3: None,
            partition_index: Some(0),
            note: "FAT32 unallocated".to_string(),
        }];

        let logs = crate::audit_logger::read_logs_desc(case_dir).unwrap();
        let md = generate_markdown_report_v2(
            &meta,
            None,
            &[f.clone()],
            &logs,
            Some(&chain),
            &carved,
            Some("检测到 1 个时间突发窗口"),
        );
        assert!(md.contains(&chain.head_sha256));
        assert!(md.contains("未分配区文件雕复命中"));
        assert!(md.contains("多源超级时间线与突发异常摘要"));

        let csv_path =
            export_csv_manifest(case_dir, &meta.case_name, &meta.actor, &[f.clone()], None)
                .unwrap();
        let csv_text = fs::read_to_string(&csv_path).unwrap();
        assert!(csv_text.contains("修改时间(UTC)"));
        assert!(csv_text.contains("2023-09-04 11:54:42 UTC"));

        // Reject .html and .htm unconditionally on both markdown and csv exports
        assert!(export_markdown_report(
            case_dir,
            &meta.case_name,
            &meta.actor,
            &md,
            Some(&tmp.path().join("bad.HTM")),
        )
        .unwrap_err()
        .contains("禁止导出 HTML"));

        assert!(export_csv_manifest(
            case_dir,
            &meta.case_name,
            &meta.actor,
            &[f],
            Some(&tmp.path().join("bad.html")),
        )
        .unwrap_err()
        .contains("禁止导出 HTML"));
    }
}
