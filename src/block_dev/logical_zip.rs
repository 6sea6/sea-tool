//! Read-only logical archive (`.zip` mobile/device backups) & logical directory ingestion.

use crate::block_dev::open_readonly;
use crate::fs::{analyze_magic_header_impl, extract_exif_gps_impl, format_status_label, split_ext_and_parent};
use crate::parsers::browser_parser::{parse_browser_history_sqlite, parse_chromium_bookmarks};
use crate::rules_engine::RulesEngine;
use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_strings_4kb, is_noise_namespace_url,
};
use crate::types::{
    ContainerInfo, EvidenceTag, ForensicFileEntry, HostArtifactRecord, IngestTier, IocClue,
    IocHitRecord, PartitionInfo, SectorSegment, TimelineEvent, TimelineSource,
    TimezoneConfig, VolumeAnalysis,
};
use chrono::NaiveDateTime;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use zip::ZipArchive;

pub const ZIP_EXTENT_MAGIC: &[u8; 4] = b"ZIP0";
pub const DIR_EXTENT_MAGIC: &[u8; 4] = b"DIR0";
const MAX_L2_ENTRY_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZIP_STREAM_SKIP_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct LogicalScanOutput {
    pub volume: VolumeAnalysis,
    pub files: Vec<ForensicFileEntry>,
    pub iocs: Vec<IocHitRecord>,
    pub timeline: Vec<TimelineEvent>,
    pub host_artifacts: Vec<HostArtifactRecord>,
}

fn normalize_logical_path(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let trimmed = slash.trim_start_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn zip_datetime_to_utc(dt: Option<zip::DateTime>, tz: &TimezoneConfig) -> (String, Option<i64>) {
    let Some(zdt) = dt else {
        return ("-".to_string(), None);
    };
    let Some(date) = chrono::NaiveDate::from_ymd_opt(
        zdt.year() as i32,
        zdt.month() as u32,
        zdt.day() as u32,
    ) else {
        return ("-".to_string(), None);
    };
    let Some(time) = chrono::NaiveTime::from_hms_opt(
        zdt.hour() as u32,
        zdt.minute() as u32,
        zdt.second() as u32,
    ) else {
        return ("-".to_string(), None);
    };
    let naive = NaiveDateTime::new(date, time);
    let utc_secs = naive.and_utc().timestamp() - (tz.utc_offset_seconds as i64);
    let Some(utc_dt) = chrono::DateTime::<chrono::Utc>::from_timestamp(utc_secs, 0) else {
        return ("-".to_string(), None);
    };
    (
        utc_dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        Some(utc_secs * 1000),
    )
}

fn is_text_like_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt" | "log" | "json" | "xml" | "ini" | "cfg" | "conf" | "prop" | "properties" | "csv"
            | "html" | "htm" | "md" | "sql" | "yaml" | "yml" | "plist" | "sh" | "bat" | "ps1"
    )
}

fn build_logical_volume(
    format_name: &str,
    logical_size: u64,
    entry_count: usize,
    tz: &TimezoneConfig,
) -> VolumeAnalysis {
    VolumeAnalysis {
        container: ContainerInfo {
            format_name: format_name.to_string(),
            logical_size,
            logical_sector_size: 512,
            ..Default::default()
        },
        sector0_sig_wiped: false,
        empty_volume_detected: entry_count == 0,
        has_boot_anomaly: false,
        anomaly_message: String::new(),
        partitions: vec![PartitionInfo {
            index: 0,
            start_sector: 0,
            sector_count: logical_size.div_ceil(512),
            type_desc: format_name.to_string(),
            bootable: false,
        }],
        candidate_dbrs: Vec::new(),
        active_dbr_sector: 0,
        bpb: None,
        sector_segments: vec![SectorSegment {
            name: format!("{format_name} ({entry_count} files)"),
            start_sector: 0,
            sector_count: logical_size.div_ceil(512).max(1),
            color_hex: "#0F766E".to_string(),
            border_color_hex: "#0A4F4A".to_string(),
        }],
        struct_params: vec![
            crate::types::KeyValuePair {
                key: "容器类型".to_string(),
                value: format_name.to_string(),
            },
            crate::types::KeyValuePair {
                key: "索引文件条目".to_string(),
                value: entry_count.to_string(),
            },
            crate::types::KeyValuePair {
                key: "时间归一化时区".to_string(),
                value: format!("{} ({})", tz.label, tz.source),
            },
        ],
        tsk_status: format!("Native {format_name}"),
    }
}

/// Scans a `.zip` archive or logical directory read-only into `LogicalScanOutput`.
pub fn scan_logical_archive(
    path: &Path,
    source_id: &str,
    tz: &TimezoneConfig,
    tier: IngestTier,
    cancel: Option<&AtomicBool>,
) -> Result<LogicalScanOutput, String> {
    if path.is_dir() {
        return scan_logical_dir(path, source_id, tz, tier, cancel);
    }
    scan_logical_zip(path, source_id, tz, tier, cancel)
}

/// Scans a `.zip` logical extraction package (e.g. mobile `Image.zip`) strictly read-only.
pub fn scan_logical_zip(
    zip_path: &Path,
    source_id: &str,
    tz: &TimezoneConfig,
    tier: IngestTier,
    cancel: Option<&AtomicBool>,
) -> Result<LogicalScanOutput, String> {
    let file = open_readonly(zip_path)?;
    let archive_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("无法以 ZIP 逻辑包打开 {}: {e}", zip_path.display()))?;

    let deep_mode = tier >= IngestTier::L2Artifacts;
    let rules = RulesEngine::new_default();
    let mut files = Vec::new();
    let mut iocs = Vec::new();
    let mut timeline = Vec::new();
    let mut host_artifacts = Vec::new();
    let mut seen_iocs: HashSet<(usize, String, String, u64)> = HashSet::new();
    let mut encrypted_count = 0usize;

    for idx in 0..archive.len() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }
        let ze_err = match archive.by_index(idx) {
            Ok(z) => {
                drop(z);
                None
            }
            Err(open_err) => Some(open_err.to_string()),
        };
        if let Some(open_err) = ze_err {
            if let Ok(raw_ze) = archive.by_index_raw(idx) {
                if !raw_ze.is_dir() {
                    encrypted_count += 1;
                    let raw_name = raw_ze.name().to_string();
                    let full_path = normalize_logical_path(&raw_name);
                    let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);
                    let size = raw_ze.size();
                    let (mtime_utc, mtime_ms) = zip_datetime_to_utc(raw_ze.last_modified(), tz);
                    let physical_location =
                        format!("ZIP#{} @0x{:X} (加密)", idx, raw_ze.data_start());
                    let file_id = files.len() + 1;
                    files.push(ForensicFileEntry {
                        id: file_id,
                        source_id: source_id.to_string(),
                        path: full_path.clone(),
                        parent_dir,
                        name: disp_name,
                        extension,
                        size,
                        mtime_utc: mtime_utc.clone(),
                        is_deleted: false,
                        status_label: "加密 (ZIP)".to_string(),
                        recoverability_note: format!(
                            "ZIP 条目受密码保护或压缩方式受限: {open_err}"
                        ),
                        physical_location: physical_location.clone(),
                        header_magic_desc: "加密 ZIP 条目（需口令解密）".to_string(),
                        sha256: "Pending".to_string(),
                        fs_kind: "ZIP".to_string(),
                        first_cluster: Some(idx as u32),
                        recoverability_state: "Encrypted".to_string(),
                        integrity_pct: 0,
                        ..Default::default()
                    });
                    if let Some(ms) = mtime_ms {
                        timeline.push(TimelineEvent {
                            id: 0,
                            source_id: source_id.to_string(),
                            timestamp_utc: mtime_utc,
                            epoch_millis: ms,
                            source: TimelineSource::FilesystemMacb,
                            macb_flags: "M...".to_string(),
                            file_id: Some(file_id),
                            partition_index: Some(0),
                            path_or_subject: full_path,
                            event_type: "ARCHIVE_ENTRY_MTIME".to_string(),
                            detail: format!("加密 (ZIP) | size={size} B"),
                            physical_location,
                            is_timestomp_suspect: false,
                        });
                    }
                }
            }
            continue;
        }
        let Ok(mut ze) = archive.by_index(idx) else {
            continue;
        };
        if ze.is_dir() {
            continue;
        }
        let raw_name = ze.name().to_string();
        let full_path = normalize_logical_path(&raw_name);
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);
        let size = ze.size();
        let (mtime_utc, mtime_ms) = zip_datetime_to_utc(ze.last_modified(), tz);

        let mut extent_blob = Vec::with_capacity(4 + raw_name.len());
        extent_blob.extend_from_slice(ZIP_EXTENT_MAGIC);
        extent_blob.extend_from_slice(raw_name.as_bytes());

        let physical_location = format!("ZIP#{} @0x{:X}", idx, ze.data_start());
        let file_id = files.len() + 1;

        let mut sha256 = "Pending".to_string();
        let mut md5 = None;
        let mut blake3_hex = None;
        let mut header_hex_16 = String::new();
        let mut header_magic_desc = if size == 0 {
            "空文件".to_string()
        } else {
            format!("待按需解析 ({})", extension)
        };
        let mut sig_mismatch = false;
        let mut sig_mismatch_detail = String::new();
        let mut strings_preview = String::new();
        let mut has_visible_strings = false;
        let mut searchable_text = String::new();
        let mut entry_clues: Vec<IocClue> = Vec::new();
        let mut exif_gps = None;

        // Read small or relevant entries boundedly without OOMing on 9GB archives
        let read_limit: usize = if deep_mode && size <= MAX_L2_ENTRY_READ_BYTES {
            let lower_name = disp_name.to_ascii_lowercase();
            let is_browser_db =
                matches!(lower_name.as_str(), "history" | "places.sqlite" | "bookmarks");
            if is_browser_db || size <= 512 * 1024 || is_text_like_ext(&extension) {
                size as usize
            } else {
                4096
            }
        } else if size > 0 && size <= 16_384 {
            size as usize
        } else {
            0
        };

        if read_limit > 0 {
            let mut buf = vec![0u8; read_limit];
            let mut read_n = 0usize;
            while read_n < read_limit {
                match ze.read(&mut buf[read_n..]) {
                    Ok(0) => break,
                    Ok(n) => read_n += n,
                    Err(_) => break,
                }
            }
            buf.truncate(read_n);
            if !buf.is_empty() {
                let (h16, desc, mm, mmd) = analyze_magic_header_impl(&buf, &extension);
                header_hex_16 = h16;
                header_magic_desc = desc;
                sig_mismatch = mm;
                sig_mismatch_detail = mmd;
                exif_gps = extract_exif_gps_impl(&buf);

                if read_n as u64 == size {
                    sha256 = hex::encode(Sha256::digest(&buf));
                    md5 = Some(hex::encode(Md5::digest(&buf)));
                    blake3_hex = Some(blake3::hash(&buf).to_hex().to_string());
                }

                let (s_prev, has_vis) = extract_strings_4kb(&buf[..buf.len().min(4096)]);
                strings_preview = s_prev;
                has_visible_strings = has_vis;

                if deep_mode && (is_text_like_ext(&extension) || has_vis) {
                    searchable_text = extract_searchable_text(&buf);
                    let mut hits = rules.scan_bytes(&buf, Some(file_id), None);
                    for clue in extract_ioc_clues(&searchable_text) {
                        if clue.category == "URL" && is_noise_namespace_url(&clue.value) {
                            continue;
                        }
                        if !entry_clues
                            .iter()
                            .any(|c| c.category == clue.category && c.value == clue.value)
                        {
                            entry_clues.push(clue);
                        }
                    }
                    for mut h in hits.drain(..) {
                        if h.category == "URL" && is_noise_namespace_url(&h.value) {
                            continue;
                        }
                        if !entry_clues
                            .iter()
                            .any(|c| c.category == h.category && c.value == h.value)
                        {
                            entry_clues.push(IocClue {
                                category: h.category.clone(),
                                value: h.value.clone(),
                            });
                        }
                        if seen_iocs.insert((
                            file_id,
                            h.category.clone(),
                            h.value.clone(),
                            h.file_offset,
                        )) {
                            h.source_id = source_id.to_string();
                            h.file_id = Some(file_id);
                            iocs.push(h);
                        }
                    }
                }

                if deep_mode {
                    let lower_name = disp_name.to_ascii_lowercase();
                    if (lower_name == "history" || lower_name == "places.sqlite")
                        && buf.starts_with(b"SQLite format 3\0")
                    {
                        let mut parsed = parse_browser_history_sqlite(
                            &buf,
                            &full_path,
                            Some(file_id),
                            Some(0),
                        );
                        for a in &mut parsed.artifacts {
                            a.source_id = source_id.to_string();
                        }
                        for e in &mut parsed.timeline_events {
                            e.source_id = source_id.to_string();
                        }
                        host_artifacts.extend(parsed.artifacts);
                        timeline.extend(parsed.timeline_events);
                    } else if lower_name == "bookmarks" && read_n as u64 == size {
                        let mut parsed =
                            parse_chromium_bookmarks(&buf, &full_path, Some(file_id), Some(0));
                        for a in &mut parsed.artifacts {
                            a.source_id = source_id.to_string();
                        }
                        for e in &mut parsed.timeline_events {
                            e.source_id = source_id.to_string();
                        }
                        host_artifacts.extend(parsed.artifacts);
                        timeline.extend(parsed.timeline_events);
                    }
                }
            }
        }

        let status_label = format_status_label(false, false, false, sig_mismatch);
        files.push(ForensicFileEntry {
            id: file_id,
            source_id: source_id.to_string(),
            path: full_path.clone(),
            parent_dir,
            name: disp_name,
            extension,
            size,
            mtime_utc: mtime_utc.clone(),
            atime_utc: "-".to_string(),
            ctime_utc: "-".to_string(),
            etime_utc: String::new(),
            status_label: status_label.clone(),
            is_deleted: false,
            is_hidden: false,
            is_ads: false,
            sig_mismatch,
            sig_mismatch_detail,
            recoverability_note: String::new(),
            physical_location: physical_location.clone(),
            header_hex_16,
            header_magic_desc,
            sha256,
            strings_preview,
            hex_preview: String::new(),
            has_visible_strings,
            searchable_text,
            iocs: entry_clues,
            exif_gps,
            tag: EvidenceTag::None,
            fs_kind: "ZIP".to_string(),
            part_start_sector: 0,
            mft_record_num: None,
            ads_stream_name: None,
            first_cluster: Some(idx as u32),
            first_sector: None,
            partition_index: 0,
            extent_blob,
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            timestomp_anomaly: None,
            recycle_orig_path: None,
            deleted_at_utc: None,
            blake3: blake3_hex,
            md5,
            doc_metadata: Vec::new(),
        });

        if let Some(ms) = mtime_ms {
            timeline.push(TimelineEvent {
                id: 0,
                source_id: source_id.to_string(),
                timestamp_utc: mtime_utc,
                epoch_millis: ms,
                source: TimelineSource::FilesystemMacb,
                macb_flags: "M...".to_string(),
                file_id: Some(file_id),
                partition_index: Some(0),
                path_or_subject: full_path,
                event_type: "ARCHIVE_ENTRY_MTIME".to_string(),
                detail: format!("{status_label} | size={size} B"),
                physical_location,
                is_timestomp_suspect: false,
            });
        }
    }

    for (i, h) in iocs.iter_mut().enumerate() {
        h.id = (i + 1) as u64;
    }
    timeline.sort_by_key(|e| e.epoch_millis);
    for (i, ev) in timeline.iter_mut().enumerate() {
        ev.id = (i + 1) as u64;
    }
    for (i, a) in host_artifacts.iter_mut().enumerate() {
        a.id = (i + 1) as u64;
    }

    let mut volume = build_logical_volume("ZIP Logical Archive", archive_size, files.len(), tz);
    if encrypted_count > 0 {
        let msg = format!(
            "发现 {encrypted_count} 个加密 ZIP 条目（已保留元数据索引，读取内容需口令解密）"
        );
        volume.has_boot_anomaly = true;
        volume.anomaly_message = msg.clone();
        volume.struct_params.push(crate::types::KeyValuePair {
            key: "加密条目诊断".to_string(),
            value: msg,
        });
    }
    Ok(LogicalScanOutput {
        volume,
        files,
        iocs,
        timeline,
        host_artifacts,
    })
}

/// Scans a local logical directory strictly read-only.
pub fn scan_logical_dir(
    root_dir: &Path,
    source_id: &str,
    tz: &TimezoneConfig,
    tier: IngestTier,
    cancel: Option<&AtomicBool>,
) -> Result<LogicalScanOutput, String> {
    if !root_dir.is_dir() {
        return Err(format!("逻辑目录不存在: {}", root_dir.display()));
    }
    let deep_mode = tier >= IngestTier::L2Artifacts;
    let rules = RulesEngine::new_default();
    let mut files = Vec::new();
    let mut iocs = Vec::new();
    let mut timeline = Vec::new();
    let mut total_size = 0u64;
    let mut stack = vec![root_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<_> = rd.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            let Ok(ft) = entry.file_type() else { continue };
            let p = entry.path();
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let rel = p
                .strip_prefix(root_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let full_path = normalize_logical_path(&rel);
            let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            let size = meta.len();
            total_size = total_size.saturating_add(size);

            let (mtime_utc, mtime_ms) = meta
                .modified()
                .ok()
                .and_then(|st| {
                    let dt: chrono::DateTime<chrono::Utc> = st.into();
                    Some((dt.format("%Y-%m-%d %H:%M:%S").to_string(), Some(dt.timestamp_millis())))
                })
                .unwrap_or_else(|| ("-".to_string(), None));

            let abs_str = p.to_string_lossy().replace('\\', "/");
            let mut extent_blob = Vec::with_capacity(4 + abs_str.len());
            extent_blob.extend_from_slice(DIR_EXTENT_MAGIC);
            extent_blob.extend_from_slice(abs_str.as_bytes());

            let file_id = files.len() + 1;
            let mut sha256 = "Pending".to_string();
            let mut header_hex_16 = String::new();
            let mut header_magic_desc = String::new();
            let mut sig_mismatch = false;
            let mut sig_mismatch_detail = String::new();
            let mut strings_preview = String::new();
            let mut has_visible_strings = false;
            let mut searchable_text = String::new();
            let mut entry_clues = Vec::new();

            if size > 0 && size <= 512 * 1024 {
                if let Ok(buf) = fs::read(&p) {
                    let (h16, desc, mm, mmd) = analyze_magic_header_impl(&buf, &extension);
                    header_hex_16 = h16;
                    header_magic_desc = desc;
                    sig_mismatch = mm;
                    sig_mismatch_detail = mmd;
                    sha256 = hex::encode(Sha256::digest(&buf));
                    let (sp, hv) = extract_strings_4kb(&buf[..buf.len().min(4096)]);
                    strings_preview = sp;
                    has_visible_strings = hv;
                    if deep_mode && (is_text_like_ext(&extension) || hv) {
                        searchable_text = extract_searchable_text(&buf);
                        for mut h in rules.scan_bytes(&buf, Some(file_id), None) {
                            if h.category == "URL" && is_noise_namespace_url(&h.value) {
                                continue;
                            }
                            if !entry_clues.iter().any(|c: &IocClue| c.category == h.category && c.value == h.value) {
                                entry_clues.push(IocClue {
                                    category: h.category.clone(),
                                    value: h.value.clone(),
                                });
                            }
                            h.source_id = source_id.to_string();
                            iocs.push(h);
                        }
                    }
                }
            }

            files.push(ForensicFileEntry {
                id: file_id,
                source_id: source_id.to_string(),
                path: full_path.clone(),
                parent_dir,
                name: disp_name,
                extension,
                size,
                mtime_utc: mtime_utc.clone(),
                atime_utc: "-".to_string(),
                ctime_utc: "-".to_string(),
                status_label: format_status_label(false, false, false, sig_mismatch),
                sig_mismatch,
                sig_mismatch_detail,
                physical_location: abs_str,
                header_hex_16,
                header_magic_desc,
                sha256,
                strings_preview,
                has_visible_strings,
                searchable_text,
                iocs: entry_clues,
                fs_kind: "DIR".to_string(),
                extent_blob,
                recoverability_state: "Intact".to_string(),
                integrity_pct: 100,
                ..Default::default()
            });

            if let Some(ms) = mtime_ms {
                timeline.push(TimelineEvent {
                    id: 0,
                    source_id: source_id.to_string(),
                    timestamp_utc: mtime_utc,
                    epoch_millis: ms,
                    source: TimelineSource::FilesystemMacb,
                    macb_flags: "M...".to_string(),
                    file_id: Some(file_id),
                    partition_index: Some(0),
                    path_or_subject: full_path,
                    event_type: "DIR_FILE_MTIME".to_string(),
                    detail: format!("size={size} B"),
                    physical_location: "LogicalDir".to_string(),
                    is_timestomp_suspect: false,
                });
            }
        }
    }

    for (i, h) in iocs.iter_mut().enumerate() {
        h.id = (i + 1) as u64;
    }
    timeline.sort_by_key(|e| e.epoch_millis);
    for (i, ev) in timeline.iter_mut().enumerate() {
        ev.id = (i + 1) as u64;
    }

    let volume = build_logical_volume("Logical Directory", total_size, files.len(), tz);
    Ok(LogicalScanOutput {
        volume,
        files,
        iocs,
        timeline,
        host_artifacts: Vec::new(),
    })
}

/// Reads an arbitrary byte window from a `ZIP0`-anchored entry inside `zip_path` strictly read-only.
fn resolve_zip_raw_name(entry: &ForensicFileEntry) -> String {
    if entry.extent_blob.starts_with(ZIP_EXTENT_MAGIC) {
        String::from_utf8_lossy(&entry.extent_blob[ZIP_EXTENT_MAGIC.len()..]).to_string()
    } else {
        entry.path.trim_start_matches('/').to_string()
    }
}

fn open_zip_entry_reader<'a>(
    archive: &'a mut ZipArchive<std::io::BufReader<std::fs::File>>,
    raw_name: &str,
) -> Result<zip::read::ZipFile<'a, std::io::BufReader<std::fs::File>>, String> {
    let trimmed = raw_name.trim_start_matches('/');
    let lookup_idx = archive
        .index_for_name(raw_name)
        .or_else(|| archive.index_for_name(trimmed))
        .ok_or_else(|| format!("ZIP 包中未找到条目 '{raw_name}'"))?;
    archive
        .by_index(lookup_idx)
        .map_err(|e| format!("打开 ZIP 条目 '{raw_name}' 失败: {e}"))
}

pub fn read_zip_entry_window(
    zip_path: &Path,
    entry: &ForensicFileEntry,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if max_len == 0 || entry.size == 0 || offset >= entry.size {
        return Ok(Vec::new());
    }
    if offset > MAX_ZIP_STREAM_SKIP_BYTES {
        return Err(format!(
            "ZIP 逻辑包流式窗口偏移 {offset} 超过安全上限 ({MAX_ZIP_STREAM_SKIP_BYTES} B)。"
        ));
    }

    let raw_name = resolve_zip_raw_name(entry);
    let file = open_readonly(zip_path)?;
    let reader = std::io::BufReader::with_capacity(256 * 1024, file);
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| format!("打开 ZIP 逻辑包失败 ({}): {e}", zip_path.display()))?;
    let mut ze = open_zip_entry_reader(&mut archive, &raw_name)?;

    // Stream skip `offset` bytes using a 128 KiB scratch buffer
    let mut skipped = 0u64;
    let mut skip_buf = vec![0u8; 128 * 1024];
    while skipped < offset {
        let step = ((offset - skipped) as usize).min(skip_buf.len());
        let n = ze
            .read(&mut skip_buf[..step])
            .map_err(|e| format!("读取 ZIP 条目跳过偏移失败: {e}"))?;
        if n == 0 {
            return Ok(Vec::new());
        }
        skipped += n as u64;
    }

    let want = (entry.size - offset).min(max_len as u64) as usize;
    let mut out = vec![0u8; want];
    let mut done = 0usize;
    while done < want {
        let n = ze
            .read(&mut out[done..])
            .map_err(|e| format!("读取 ZIP 条目窗口失败: {e}"))?;
        if n == 0 {
            break;
        }
        done += n;
    }
    out.truncate(done);
    Ok(out)
}

/// Streams `[offset, offset + length)` of a ZIP entry into `writer` in a single archive open.
/// Returns `(bytes_written, sha256_hex_of_written_slice, blake3_hex_of_written_slice)`.
pub fn stream_zip_entry_slice_to_writer(
    zip_path: &Path,
    entry: &ForensicFileEntry,
    offset: u64,
    length: u64,
    writer: &mut dyn std::io::Write,
) -> Result<(u64, String, String), String> {
    use sha2::Digest;

    if offset > MAX_ZIP_STREAM_SKIP_BYTES {
        return Err(format!(
            "ZIP 逻辑包流式导出偏移 {offset} 超过安全上限 ({MAX_ZIP_STREAM_SKIP_BYTES} B)。"
        ));
    }
    let raw_name = resolve_zip_raw_name(entry);
    let file = open_readonly(zip_path)?;
    let reader = std::io::BufReader::with_capacity(256 * 1024, file);
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| format!("打开 ZIP 逻辑包失败 ({}): {e}", zip_path.display()))?;
    let mut ze = open_zip_entry_reader(&mut archive, &raw_name)?;

    let target_len = entry.size.saturating_sub(offset).min(length);
    if ze.size() != entry.size {
        return Err("ZIP 条目长度与案件索引不一致".into());
    }
    let mut buf = vec![0u8; 256 * 1024];
    let mut skipped = 0u64;
    while target_len > 0 && skipped < offset {
        let step = ((offset - skipped) as usize).min(buf.len());
        let n = ze
            .read(&mut buf[..step])
            .map_err(|e| format!("读取 ZIP 条目跳过偏移失败: {e}"))?;
        if n == 0 {
            return Err("ZIP 条目读取提前结束".into());
        }
        skipped += n as u64;
    }

    let mut sha = sha2::Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut written = 0u64;
    while written < target_len {
        let step = ((target_len - written) as usize).min(buf.len());
        let n = ze
            .read(&mut buf[..step])
            .map_err(|e| format!("流式读取 ZIP 条目失败: {e}"))?;
        if n == 0 {
            return Err("ZIP 条目读取提前结束".into());
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("写入流式导出目标失败: {e}"))?;
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        written += n as u64;
    }
    if skipped + written == entry.size {
        // zip checks the CRC only on the final non-empty read that returns EOF.
        let n = ze.read(&mut buf[..1]).map_err(|e| format!("ZIP 条目 CRC 校验失败: {e}"))?;
        if n != 0 {
            return Err("ZIP 条目超出登记长度".into());
        }
    }
    writer
        .flush()
        .map_err(|e| format!("刷新导出文件缓冲失败: {e}"))?;
    Ok((
        written,
        hex::encode(sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

/// Computes `(total_bytes, sha256_hex, blake3_hex)` over an entire ZIP entry in a single pass.
pub fn hash_zip_entry_streaming(
    zip_path: &Path,
    entry: &ForensicFileEntry,
) -> Result<(u64, String, String), String> {
    let mut sink = std::io::sink();
    stream_zip_entry_slice_to_writer(zip_path, entry, 0, u64::MAX, &mut sink)
}

fn open_logical_dir_entry(root: &Path, entry: &ForensicFileEntry) -> Result<std::fs::File, String> {
    let path = if let Some(bytes) = entry.extent_blob.strip_prefix(DIR_EXTENT_MAGIC) {
        std::str::from_utf8(bytes).map_err(|e| format!("目录文件路径编码无效: {e}"))?
    } else {
        entry.physical_location.as_str()
    };
    let root = fs::canonicalize(root).map_err(|e| format!("定位逻辑检材目录失败: {e}"))?;
    let file = fs::canonicalize(path).map_err(|e| format!("定位目录文件失败: {e}"))?;
    if file == root || !file.starts_with(&root) {
        return Err("目录文件已离开登记的检材根目录".into());
    }
    open_readonly(&file)
}

/// Reads an arbitrary byte window from a `DIR0`-anchored local file strictly read-only.
pub fn read_logical_dir_window(
    root: &Path,
    entry: &ForensicFileEntry,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if max_len == 0 || entry.size == 0 || offset >= entry.size {
        return Ok(Vec::new());
    }
    let f = open_logical_dir_entry(root, entry)?;
    let want = (entry.size - offset).min(max_len as u64) as usize;
    let mut out = vec![0u8; want];
    let n = crate::block_dev::positioned_read(&f, offset, &mut out)
        .map_err(|e| format!("读取逻辑目录文件失败: {e}"))?;
    out.truncate(n);
    Ok(out)
}

/// Streams `[offset, offset + length)` of a `DIR0`-anchored local file directly into `writer`.
pub fn stream_logical_dir_slice_to_writer(
    root: &Path,
    entry: &ForensicFileEntry,
    offset: u64,
    length: u64,
    writer: &mut dyn std::io::Write,
) -> Result<(u64, String, String), String> {
    use sha2::Digest;

    let f = open_logical_dir_entry(root, entry)?;
    let mut sha = sha2::Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut written = 0u64;
    let avail_total = entry.size.saturating_sub(offset).min(length);
    while written < avail_total {
        let step = ((avail_total - written) as usize).min(buf.len());
        let n = crate::block_dev::positioned_read(&f, offset + written, &mut buf[..step])
            .map_err(|e| format!("流式读取逻辑目录文件失败: {e}"))?;
        if n == 0 {
            return Err(format!("逻辑目录文件读取提前结束：应有 {avail_total} 字节，实际 {written} 字节"));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("写入逻辑目录导出目标失败: {e}"))?;
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        written += n as u64;
    }
    writer
        .flush()
        .map_err(|e| format!("刷新逻辑目录导出缓冲失败: {e}"))?;
    Ok((
        written,
        hex::encode(sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Builds a minimal valid ZIP containing one ZipCrypto-encrypted entry (`flag bit 0 = 1`)
    /// so `archive.by_index` returns an error while `archive.by_index_raw` succeeds.
    fn build_minimal_encrypted_zip(filename: &str, ciphertext: &[u8]) -> Vec<u8> {
        let name = filename.as_bytes();
        let mut out = Vec::new();
        // Local file header (30 bytes + name)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0001u16.to_le_bytes()); // bit 0 = encrypted
        out.extend_from_slice(&0u16.to_le_bytes()); // store
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes()); // comp size
        out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes()); // uncomp size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(ciphertext);

        let cd_offset = out.len() as u32;
        // Central directory header (46 bytes + name)
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0001u16.to_le_bytes()); // bit 0 = encrypted
        out.extend_from_slice(&0u16.to_le_bytes()); // store
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name);
        let cd_size = (out.len() as u32) - cd_offset;

        // End of central directory
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn encrypted_zip_indexes_entries_as_encrypted_with_volume_anomaly() {
        let tmp = TempDir::new().unwrap();
        let zip_path = tmp.path().join("locked.zip");
        let bytes = build_minimal_encrypted_zip("secret/flag.txt", b"123456789012CIPHERTEXT");
        fs::write(&zip_path, &bytes).unwrap();

        let out = scan_logical_zip(
            &zip_path,
            "src-zip",
            &TimezoneConfig::default(),
            IngestTier::L1FastStructure,
            None,
        )
        .unwrap();
        assert_eq!(out.files.len(), 1, "{:?}", out.files);
        assert_eq!(out.files[0].name, "flag.txt");
        assert_eq!(out.files[0].recoverability_state, "Encrypted");
        assert!(out.volume.has_boot_anomaly);
        assert!(out.volume.anomaly_message.contains("加密 ZIP"), "{}", out.volume.anomaly_message);
        assert!(out
            .volume
            .struct_params
            .iter()
            .any(|p| p.key == "加密条目诊断" && p.value.contains("1 个加密 ZIP 条目")));
    }
}
