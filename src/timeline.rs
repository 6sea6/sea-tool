//! Multi-source forensic super-timeline aggregator, TSK Bodyfile exporter, and MAD burst detector.

use crate::types::{ForensicFileEntry, TimelineEvent, TimelineSource, TimezoneConfig};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// 时间分布分桶与 MAD 突发异常检测结果
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineBucket {
    pub bucket_start_utc: String,
    pub epoch_millis: i64,
    pub event_count: usize,
    pub modified_z_score: f64,
    pub is_burst_anomaly: bool,
}

/// 将常见时间戳字符串解析为 UTC Epoch 毫秒
pub fn parse_timestamp_utc_millis(ts: &str) -> Option<i64> {
    let trimmed = ts.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }
    let clean = trimmed.strip_suffix(" UTC").unwrap_or(trimmed).trim();
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y:%m:%d %H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(clean, fmt) {
            return Some(ndt.and_utc().timestamp_millis());
        }
    }
    None
}

/// 使用指定 `TimezoneConfig` 将本地时间字符串（如未修正的 FAT/EXIF 本地时间）换算为 UTC 字符串与毫秒时间戳
pub fn normalize_local_timestamp_to_utc(
    local_ts: &str,
    tz: &TimezoneConfig,
) -> Option<(String, i64)> {
    let local_ms = parse_timestamp_utc_millis(local_ts)?;
    let utc_ms = local_ms - (tz.utc_offset_seconds as i64) * 1000;
    let dt = DateTime::<Utc>::from_timestamp_millis(utc_ms)?;
    Some((dt.format("%Y-%m-%d %H:%M:%S").to_string(), utc_ms))
}

/// Aggregates timeline events normalized via `TimezoneConfig`.
pub fn merge_timeline_events(
    mut events: Vec<TimelineEvent>,
    _tz: &TimezoneConfig,
) -> Vec<TimelineEvent> {
    for ev in &mut events {
        if ev.epoch_millis == 0 && !ev.timestamp_utc.is_empty() && ev.timestamp_utc != "-" {
            if let Some(ms) = parse_timestamp_utc_millis(&ev.timestamp_utc) {
                ev.epoch_millis = ms;
            }
        }
        if ev.timestamp_utc.is_empty() && ev.epoch_millis > 0 {
            if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ev.epoch_millis) {
                ev.timestamp_utc = dt.format("%Y-%m-%d %H:%M:%S").to_string();
            }
        }
    }

    events.sort_by(|a, b| {
        a.epoch_millis
            .cmp(&b.epoch_millis)
            .then_with(|| a.path_or_subject.cmp(&b.path_or_subject))
            .then_with(|| a.event_type.cmp(&b.event_type))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut seen: HashSet<(TimelineSource, i64, String, String, String)> = HashSet::new();
    let mut deduped = Vec::with_capacity(events.len());
    for mut ev in events {
        let key = (
            ev.source,
            ev.epoch_millis,
            ev.path_or_subject.clone(),
            ev.macb_flags.clone(),
            ev.event_type.clone(),
        );
        if seen.insert(key) {
            ev.id = (deduped.len() + 1) as u64;
            deduped.push(ev);
        }
    }
    deduped
}

/// 聚合文件系统 MACB + 回收站 `$I` + `$UsnJrnl` + `$LogFile` + 注册表 Hive + EVTX + EXIF 为统一超级时间线
pub fn build_super_timeline(
    files: &[ForensicFileEntry],
    extra_events: &[TimelineEvent],
    tz: &TimezoneConfig,
) -> Vec<TimelineEvent> {
    let mut all = Vec::with_capacity(files.len() * 2 + extra_events.len());

    for f in files {
        let mut by_ts: BTreeMap<i64, (String, String)> = BTreeMap::new();
        for (flag, ts_str) in [
            ('M', f.mtime_utc.as_str()),
            ('A', f.atime_utc.as_str()),
            ('C', f.ctime_utc.as_str()),
        ] {
            if let Some(ms) = parse_timestamp_utc_millis(ts_str) {
                let entry = by_ts
                    .entry(ms)
                    .or_insert_with(|| (ts_str.trim().to_string(), String::new()));
                entry.1.push(flag);
            }
        }
        let is_timestomp = f.timestomp_anomaly.is_some();
        for (ms, (ts_str, flags)) in by_ts {
            let mut detail = format!("{} | size={} B", f.status_label, f.size);
            if let Some(ref ts_anom) = f.timestomp_anomaly {
                detail.push_str(&format!(" | Timestomp: {ts_anom}"));
            }
            all.push(TimelineEvent {
                id: 0,
                timestamp_utc: ts_str,
                epoch_millis: ms,
                source: TimelineSource::FilesystemMacb,
                macb_flags: flags,
                file_id: Some(f.id),
                partition_index: Some(f.partition_index),
                path_or_subject: f.path.clone(),
                event_type: if f.is_deleted {
                    "FS_DELETED_MACB".to_string()
                } else {
                    "FS_MACB".to_string()
                },
                detail,
                physical_location: f.physical_location.clone(),
                is_timestomp_suspect: is_timestomp,
            });
        }

        if let Some(ref del_ts) = f.deleted_at_utc {
            if let Some(ms) = parse_timestamp_utc_millis(del_ts) {
                let orig = f.recycle_orig_path.as_deref().unwrap_or(&f.path);
                all.push(TimelineEvent {
                    id: 0,
                    timestamp_utc: del_ts.clone(),
                    epoch_millis: ms,
                    source: TimelineSource::RecycleBin,
                    macb_flags: "DEL".to_string(),
                    file_id: Some(f.id),
                    partition_index: Some(f.partition_index),
                    path_or_subject: orig.to_string(),
                    event_type: "RECYCLE_BIN_DELETE".to_string(),
                    detail: format!("RecycleBin metadata {} -> {}", f.name, orig),
                    physical_location: f.physical_location.clone(),
                    is_timestomp_suspect: false,
                });
            }
        }
    }

    all.extend(extra_events.iter().cloned());
    merge_timeline_events(all, tz)
}

fn sanitize_bodyfile_path(path: &str) -> String {
    path.replace('|', "_").replace(['\r', '\n'], " ")
}

/// 导出标准 11 列 **TSK Bodyfile** (`0|path|inode|mode|UID|GID|size|atime|mtime|ctime|crtime`)，兼容 `mactime` / `Timesketch`
pub fn export_tsk_bodyfile(events: &[TimelineEvent]) -> String {
    let mut lines = Vec::with_capacity(events.len());
    for ev in events {
        let secs = if ev.epoch_millis > 0 {
            ev.epoch_millis / 1000
        } else {
            0
        };
        let flags = ev.macb_flags.to_ascii_uppercase();
        let has_a = flags.contains('A');
        let has_m = flags.contains('M');
        let has_c = flags.contains('C');
        let has_b = flags.contains('B');
        let any_macb = has_a || has_m || has_c || has_b;

        let atime = if has_a { secs } else { 0 };
        let mtime = if has_m || !any_macb { secs } else { 0 };
        let ctime = if has_c { secs } else { 0 };
        let crtime = if has_b { secs } else { 0 };

        let inode = ev.file_id.map(|id| id as u64).unwrap_or(ev.id);
        let name = sanitize_bodyfile_path(&ev.path_or_subject);
        lines.push(format!(
            "0|{name}|{inode}|r/rrwxrwxrwx|0|0|0|{atime}|{mtime}|{ctime}|{crtime}"
        ));
    }
    lines.join("\n")
}

/// 直接基于 `ForensicFileEntry` 导出标准 11 列 TSK Bodyfile（保留真实大小与 inode）
pub fn export_files_tsk_bodyfile(files: &[ForensicFileEntry]) -> String {
    let mut lines = Vec::with_capacity(files.len());
    for f in files {
        let atime = parse_timestamp_utc_millis(&f.atime_utc)
            .map(|ms| (ms / 1000).max(0))
            .unwrap_or(0);
        let mtime = parse_timestamp_utc_millis(&f.mtime_utc)
            .map(|ms| (ms / 1000).max(0))
            .unwrap_or(0);
        let ctime = parse_timestamp_utc_millis(&f.ctime_utc)
            .map(|ms| (ms / 1000).max(0))
            .unwrap_or(0);
        let crtime = ctime;
        let inode = f.mft_record_num.unwrap_or(f.id as u64);
        let name = sanitize_bodyfile_path(&f.path);
        lines.push(format!(
            "0|{name}|{inode}|r/rrwxrwxrwx|0|0|{}|{atime}|{mtime}|{ctime}|{crtime}",
            f.size
        ));
    }
    lines.join("\n")
}

fn compute_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// 基于修正 Z 分数 `M_i = 0.6745 * (x_i - median) / max(MAD, 1.0) >= 3.5` 检测时间线突发异常窗口
pub fn detect_timeline_bursts(events: &[TimelineEvent], bucket_secs: i64) -> Vec<TimelineBucket> {
    let bucket_ms = bucket_secs.max(1).saturating_mul(1000);
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for ev in events {
        if ev.epoch_millis <= 0 {
            continue;
        }
        let bucket_epoch = ev.epoch_millis.div_euclid(bucket_ms) * bucket_ms;
        *counts.entry(bucket_epoch).or_insert(0) += 1;
    }
    if counts.is_empty() {
        return Vec::new();
    }

    let mut sorted_vals: Vec<f64> = counts.values().map(|&c| c as f64).collect();
    sorted_vals.sort_by(|a, b| a.total_cmp(b));
    let median = compute_median(&sorted_vals);

    let mut abs_devs: Vec<f64> = counts
        .values()
        .map(|&c| (c as f64 - median).abs())
        .collect();
    abs_devs.sort_by(|a, b| a.total_cmp(b));
    let mad = compute_median(&abs_devs);
    let denom = mad.max(1.0);

    counts
        .into_iter()
        .map(|(bucket_epoch, event_count)| {
            let z = 0.6745 * ((event_count as f64) - median) / denom;
            let bucket_start_utc = DateTime::<Utc>::from_timestamp_millis(bucket_epoch)
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "1970-01-01 00:00:00".to_string());
            TimelineBucket {
                bucket_start_utc,
                epoch_millis: bucket_epoch,
                event_count,
                modified_z_score: z,
                is_burst_anomaly: z >= 3.5,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event(ts: &str, source: TimelineSource, path: &str, macb: &str) -> TimelineEvent {
        let ms = parse_timestamp_utc_millis(ts).unwrap();
        TimelineEvent {
            id: 0,
            timestamp_utc: ts.to_string(),
            epoch_millis: ms,
            source,
            macb_flags: macb.to_string(),
            file_id: Some(1),
            partition_index: Some(0),
            path_or_subject: path.to_string(),
            event_type: "TEST".to_string(),
            detail: "detail".to_string(),
            physical_location: "LBA#0".to_string(),
            is_timestomp_suspect: false,
        }
    }

    #[test]
    fn merges_six_sources_and_exports_11_col_tsk_bodyfile() {
        let tz = TimezoneConfig::default();
        let events = vec![
            mk_event("2024-04-29 03:10:00", TimelineSource::FilesystemMacb, "/a.txt", "MAC"),
            mk_event("2024-04-29 03:11:00", TimelineSource::NtfsUsnJournal, "/a.txt", "USN"),
            mk_event("2024-04-29 03:12:00", TimelineSource::NtfsLogFile, "$LogFile", "LOG"),
            mk_event("2024-04-29 03:13:00", TimelineSource::RecycleBin, "G:\\齐河.jpg", "DEL"),
            mk_event("2024-04-29 03:14:00", TimelineSource::RegistryHive, "USBSTOR", "REG"),
            mk_event("2024-04-29 03:15:00", TimelineSource::WindowsEvtx, "Security/4688", "EVTX"),
            mk_event("2024-04-29 03:09:00", TimelineSource::ExifMetadata, "/photo.jpg", "EXIF"),
        ];
        let merged = merge_timeline_events(events, &tz);
        assert_eq!(merged.len(), 7);
        assert_eq!(merged[0].source, TimelineSource::ExifMetadata);
        assert_eq!(merged[6].source, TimelineSource::WindowsEvtx);

        let bodyfile = export_tsk_bodyfile(&merged);
        let lines: Vec<&str> = bodyfile.lines().collect();
        assert_eq!(lines.len(), 7);
        for line in lines {
            let cols: Vec<&str> = line.split('|').collect();
            assert_eq!(cols.len(), 11, "bodyfile line must have 11 columns: {line}");
            assert_eq!(cols[0], "0");
        }
    }

    #[test]
    fn mad_burst_detection_identifies_mass_deletion_spike() {
        let tz = TimezoneConfig::default();
        let mut events = Vec::new();
        // 5 baseline minutes with 2 events each
        for min in 0..5 {
            for k in 0..2 {
                events.push(mk_event(
                    &format!("2024-04-29 03:0{min}:0{k}"),
                    TimelineSource::FilesystemMacb,
                    &format!("/normal_{min}_{k}.txt"),
                    "M",
                ));
            }
        }
        // Burst minute at 03:05 with 40 events
        for k in 0..40 {
            events.push(mk_event(
                &format!("2024-04-29 03:05:{:02}", k % 60),
                TimelineSource::NtfsUsnJournal,
                &format!("/deleted_{k}.txt"),
                "DEL",
            ));
        }

        let merged = merge_timeline_events(events, &tz);
        let buckets = detect_timeline_bursts(&merged, 60);
        assert_eq!(buckets.len(), 6);
        let anomalies: Vec<&TimelineBucket> =
            buckets.iter().filter(|b| b.is_burst_anomaly).collect();
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].event_count, 40);
        assert!(anomalies[0].modified_z_score >= 3.5);
        assert_eq!(anomalies[0].bucket_start_utc, "2024-04-29 03:05:00");
    }
}
