//! 纯 Markdown (.md) 报告与全盘文件哈希清单 (.csv) 导出模块
//! 严格遵守合规红线 #6：报告模块仅输出标准纯文本 Markdown (.md)，严禁提供 HTML 报告导出。

use crate::audit_logger::{append_log, AuditEntry, AuditStatus};
use crate::case_store::CaseMeta;
use crate::types::{ForensicFileEntry, VolumeAnalysis};
use chrono::Utc;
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

/// 生成符合标准六章节规范的纯 Markdown (.md) 取证报告文本
pub fn generate_markdown_report(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
) -> String {
    let mut md = String::with_capacity(8192);
    md.push_str(&format!("# Sea Tool 数字取证与数据恢复报告 — {}\n\n", meta.case_name));
    md.push_str(&format!(
        "> 生成时间：{}  \n> 案件编号：`{}`  \n> 合规基线：SF/T 0146-2023 · SF/Z JD0400002-2015 · GB/T 29361\n\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        meta.case_id
    ));

    // 一、案件与原始证据固定信息
    md.push_str("## 一、案件与原始证据固定信息\n\n");
    md.push_str("| 项目 | 取证记录值 |\n| :--- | :--- |\n");
    md.push_str(&format!("| 主检/取证人员 | {} |\n", escape_md_cell(&meta.actor)));
    md.push_str(&format!("| 取证对象 | {} |\n", escape_md_cell(&meta.target_object)));
    md.push_str(&format!("| 案件创建时间 | {} |\n", meta.created_at_utc));
    md.push_str(&format!("| 案件物理隔离目录 | `{}` |\n", meta.case_dir));

    if let Some(src) = &meta.source_image {
        let verify_conclusion = match (src.verify_passed, &src.verified_sha256) {
            (Some(true), Some(v)) => format!("已复核一致（`{v}`，复核时间 {}）", src.verified_at_utc.as_deref().unwrap_or("-")),
            (Some(false), Some(v)) => format!("**复核不一致**（实测 `{v}`）"),
            _ => "尚未执行二次复核（已锁定初算流式 SHA-256）".to_string(),
        };
        md.push_str(&format!("| 原始证据只读路径 | `{}` |\n", src.path));
        md.push_str(&format!("| 容器格式与逻辑规模 | {} / {} 字节 |\n", src.container_format, src.total_bytes));
        md.push_str(&format!("| 初算 SHA-256 (4 MB 分块) | `{}` |\n", src.initial_sha256));
        md.push_str(&format!("| 初算 MD5 (4 MB 分块) | `{}` |\n", src.initial_md5));
        md.push_str(&format!("| SHA-256 复核一致性结论 | {} |\n", verify_conclusion));
    } else {
        md.push_str("| 原始证据状态 | 尚未加载原始证据镜像 |\n");
    }
    md.push('\n');

    // 二、卷结构参数
    md.push_str("## 二、卷结构参数\n\n");
    if let Some(vol) = volume {
        md.push_str(&format!("- **当前激活引导扇区 (DBR)**：`#{}`\n", vol.active_dbr_sector));
        if vol.has_boot_anomaly {
            md.push_str(&format!("- **引导异常诊断记录**：{}\n", vol.anomaly_message));
        } else {
            md.push_str("- **引导异常诊断记录**：未检出 0x1FE 签名抹除或空卷格式化异常\n");
        }
        md.push_str(&format!("- **解析引擎**：{}\n", vol.tsk_status));
        if !vol.candidate_dbrs.is_empty() {
            let list: Vec<String> = vol.candidate_dbrs.iter().map(|c| c.label.clone()).collect();
            md.push_str(&format!("- **探测到的引导扇区候选**：{}\n", list.join("；")));
        }
        md.push('\n');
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
        .filter(|f| f.is_notable_or_anomalous())
        .collect();
    if notable_files.is_empty() {
        md.push_str("当前解析卷下未检出异常特征、敏感正则命中或人工重点标记文件。\n\n");
    } else {
        md.push_str("| 文件路径 | 大小 (B) | 状态/异常特征 | 人工标记 | GPS 坐标 | 敏感正则线索 | SHA-256 (前16位) |\n");
        md.push_str("| :--- | ---: | :--- | :--- | :--- | :--- | :--- |\n");
        for f in &notable_files {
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
            let sha_prefix: String = f.sha256.chars().take(16).collect();
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | `{}` |\n",
                escape_md_cell(&f.path),
                f.size,
                escape_md_cell(&f.status_label),
                f.tag.short_label(),
                escape_md_cell(gps),
                escape_md_cell(&ioc_str),
                sha_prefix
            ));
        }
        md.push('\n');
    }

    // 四、已导出文件副本记录
    md.push_str("## 四、已导出文件副本记录\n\n");
    if meta.exported_files.is_empty() {
        md.push_str("暂未执行涉案文件副本提取导出操作。\n\n");
    } else {
        md.push_str("| 镜像内原路径 | 隔离导出相对路径 | 大小 (B) | 导出副本 SHA-256 | 导出时间 |\n");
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

/// 导出纯 Markdown 报告到案件 `reports/report_<案件名>.md`（禁止导出 HTML）
pub fn export_markdown_report(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    markdown_content: &str,
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        if p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
            .unwrap_or(false)
        {
            return Err("合规红线拦截：仅允许导出纯 Markdown (.md) 报告，禁止导出 HTML 格式。".to_string());
        }
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("report_{case_name}.md"))
    };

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
pub fn export_csv_manifest(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    files: &[ForensicFileEntry],
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("files_hash_{case_name}.csv"))
    };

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
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            escape_csv_cell(&f.path),
            f.size,
            escape_csv_cell(&f.mtime_utc),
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
        &format!("{} ({} 条记录)", dest.to_string_lossy().replace('\\', "/"), files.len()),
        AuditStatus::Success,
    )?;

    Ok(dest)
}
