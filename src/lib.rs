pub mod audit_logger;
pub mod block_dev;
pub mod carver;
pub mod case_sqlite;
pub mod case_store;
pub mod container_scan;
pub mod evidence_graph;
pub mod fs;
pub mod fs_scanner;
pub mod hasher;
pub mod mcp;
pub mod md_reporter;
pub mod parsers;
pub mod pipeline;
pub mod rules_engine;
pub mod sector_probe;
pub mod strings_ioc;
pub mod timeline;
pub mod types;

use crate::audit_logger::{append_log, AuditStatus};
use crate::case_store::{check_physical_isolation, load_case_meta, save_case_meta, save_manifest, ManifestCache, SourceEvidenceMeta};
use crate::fs_scanner::{probe_tsk_status, scan_filesystem};
use crate::hasher::stream_hash_file;
use crate::sector_probe::{open_image_stream, probe_volume};
use crate::types::{ForensicFileEntry, VolumeAnalysis};
use std::path::Path;

/// 端到端装载并固定原始证据镜像的核心协调入口：
/// 1. 校验物理隔离（违规立即写入 ISOLATION_BLOCK / BLOCKED 并中止）；
/// 2. 4 MB 分块流式计算 SHA-256 / MD5 固定证据；
/// 3. 只读挂载容器，执行引导异常体检与文件系统扫描（含空卷检测）；
/// 4. 写入 case_meta.json、manifest.json 与只读审计日志。
pub fn load_and_analyze_evidence<F>(
    case_dir: &Path,
    evidence_path: &Path,
    override_dbr_sector: Option<u64>,
    mut on_hash_progress: F,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String>
where
    F: FnMut(u64, u64),
{
    let mut meta = load_case_meta(case_dir)?;

    if let Err(err_msg) = check_physical_isolation(case_dir, evidence_path) {
        let _ = append_log(
            case_dir,
            &meta.actor,
            "ISOLATION_BLOCK",
            &evidence_path.to_string_lossy().replace('\\', "/"),
            AuditStatus::Blocked,
        );
        return Err(err_msg);
    }

    let hash_res = stream_hash_file(evidence_path, &mut on_hash_progress)?;
    let stream = open_image_stream(evidence_path)?;
    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume(stream.as_ref(), override_dbr_sector, tsk_status)?;
    let files = scan_filesystem(
        stream.as_ref(),
        volume
            .bpb
            .as_ref()
            .ok_or_else(|| "未获得有效 BPB 参数。".to_string())?,
    )?;

    // 若当前激活卷没有任何可见或已删除文件，提示空卷异常（例如 Format-2.vhd 格式化清除了 FDT）
    if files.is_empty() {
        volume.empty_volume_detected = true;
        volume.has_boot_anomaly = true;
        let msg = format!(
            "检测到引导扇区 #{} 下文件目录表为空（可能已被格式化清空），已扫描到 {} 个候选引导扇区，请尝试切换重定位。",
            volume.active_dbr_sector,
            volume.candidate_dbrs.len()
        );
        if volume.anomaly_message.is_empty() {
            volume.anomaly_message = msg;
        } else {
            volume.anomaly_message.push(' ');
            volume.anomaly_message.push_str(&msg);
        }
    }

    let norm_ev_path = crate::case_store::normalize_existing_path(evidence_path)
        .to_string_lossy()
        .replace('\\', "/");

    meta.source_image = Some(SourceEvidenceMeta {
        path: norm_ev_path.clone(),
        container_format: volume.container.format_name.clone(),
        total_bytes: hash_res.total_bytes,
        initial_sha256: hash_res.sha256.clone(),
        initial_md5: hash_res.md5,
        verified_sha256: None,
        verified_at_utc: None,
        verify_passed: None,
    });
    meta.active_dbr_sector = Some(volume.active_dbr_sector);
    save_case_meta(case_dir, &meta)?;

    save_manifest(
        case_dir,
        &ManifestCache {
            dbr_sector: volume.active_dbr_sector,
            volume: volume.clone(),
            files: files.clone(),
        },
    )?;

    append_log(
        case_dir,
        &meta.actor,
        "EVIDENCE_LOAD_RO",
        &format!("{} [{}]", norm_ev_path, volume.container.format_name),
        AuditStatus::Success,
    )?;
    append_log(
        case_dir,
        &meta.actor,
        "SHA256_STREAM_FIX",
        &format!("SHA-256: {} ({} B)", hash_res.sha256, hash_res.total_bytes),
        AuditStatus::Success,
    )?;
    if volume.has_boot_anomaly {
        append_log(
            case_dir,
            &meta.actor,
            "BOOT_ANOMALY_DETECTED",
            &volume.anomaly_message,
            AuditStatus::Warn,
        )?;
    }

    Ok((volume, files))
}

/// 在内存中切换虚拟引导扇区起点（DBR 重定位），不修改原始证据任意字节
pub fn relocate_virtual_dbr(
    case_dir: &Path,
    new_dbr_sector: u64,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String> {
    let mut meta = load_case_meta(case_dir)?;
    let src = meta
        .source_image
        .as_ref()
        .ok_or_else(|| "当前案件尚未绑定只读原始证据镜像。".to_string())?;
    let ev_path = Path::new(&src.path);
    let stream = open_image_stream(ev_path)?;
    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume(stream.as_ref(), Some(new_dbr_sector), tsk_status)?;
    let files = scan_filesystem(
        stream.as_ref(),
        volume
            .bpb
            .as_ref()
            .ok_or_else(|| "重定位目标扇区未包含有效 BPB。".to_string())?,
    )?;

    if files.is_empty() {
        volume.empty_volume_detected = true;
        volume.has_boot_anomaly = true;
        let msg = format!("扇区 #{new_dbr_sector} 下文件目录表为空。");
        if volume.anomaly_message.is_empty() {
            volume.anomaly_message = msg;
        } else {
            volume.anomaly_message.push(' ');
            volume.anomaly_message.push_str(&msg);
        }
    } else if volume.sector0_sig_wiped {
        volume.has_boot_anomaly = true;
    } else {
        // 已成功重定位到非空备份 DBR 时，仍保留异常重定位条以便查看或再次切换
        volume.has_boot_anomaly = true;
        if volume.anomaly_message.is_empty() {
            volume.anomaly_message = format!(
                "已通过内存虚拟重定位挂载备份引导扇区 #{new_dbr_sector}，恢复检出 {} 个文件项。",
                files.len()
            );
        }
    }

    meta.active_dbr_sector = Some(new_dbr_sector);
    save_case_meta(case_dir, &meta)?;
    save_manifest(
        case_dir,
        &ManifestCache {
            dbr_sector: new_dbr_sector,
            volume: volume.clone(),
            files: files.clone(),
        },
    )?;

    append_log(
        case_dir,
        &meta.actor,
        "VIRTUAL_DBR_RELOCATE",
        &format!("重定位至引导扇区 #{new_dbr_sector} (检出 {} 个文件)", files.len()),
        AuditStatus::Success,
    )?;

    Ok((volume, files))
}
