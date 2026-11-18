#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Utc;
use i_slint_backend_winit::{winit, EventResult, WinitWindowAccessor};
use rusqlite::InterruptHandle;
use sea_tool::audit_logger::{
    append_log, count_logs, export_logs_jsonl, read_logs_desc, verify_audit_chain, AuditStatus,
};
use sea_tool::block_dev::open_image_device;
use sea_tool::case_sqlite::{
    query_files_count_on_conn, query_files_page_on_conn, read_entry_window, CaseSqliteStore,
    FileFilterCounts, FileFilterPill, FileQueryFilter, FileSortBy,
};
use sea_tool::case_store::{
    create_case_with_code, default_config_path, list_cases, load_case_meta, load_config,
    load_manifest, save_case_meta, save_config, save_manifest, update_manifest_tag, AppConfig,
    CaseMeta, CaseSummary, ManifestCache,
};
use sea_tool::fs_scanner::export_entry_copy_from_device;
use sea_tool::hasher::reverify_file_hash;
use sea_tool::md_reporter::{export_markdown_report, generate_markdown_report_v2};
use sea_tool::strings_ioc::{extract_strings_window, format_hex_window};
use sea_tool::timeline::{detect_timeline_bursts, TimelineBucket};
use sea_tool::types::{
    AuditChainReport, CarvedHit, EvidenceTag, ForensicFileEntry, TimelineEvent, TimelineSource,
    VirtualBlockDevice, VolumeAnalysis,
};
use sea_tool::{
    load_and_analyze_evidence, relocate_virtual_dbr, PagedSqliteIndex, UI_PAGE_ROWS,
};
use slint::{Color, Model, ModelNotify, ModelRc, ModelTracker, SharedString, Timer, TimerMode, VecModel};
use std::any::Any;
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use winit::window::ResizeDirection;

slint::include_modules!();

/// Slint virtual-scrolling `Model` backed by `PagedSqliteIndex` (`128` rows/page, `24`-page LRU cap,
/// sparse `8,192`-row keyset anchors) so `1,000,000+` rows never materialize into `VecModel`.
struct PagedSqliteFileModel {
    inner: Mutex<Option<Arc<PagedSqliteIndex>>>,
    notify: ModelNotify,
}

impl PagedSqliteFileModel {
    fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            notify: ModelNotify::default(),
        }
    }

    fn bind_index(&self, idx: Option<Arc<PagedSqliteIndex>>) {
        *self.inner.lock().unwrap() = idx;
        self.notify.reset();
    }

    fn reset_with_snapshot(
        &self,
        filter: FileQueryFilter,
        total_rows: usize,
        page0: Option<Vec<ForensicFileEntry>>,
    ) {
        if let Some(idx) = self.inner.lock().unwrap().as_ref() {
            idx.reset_with_snapshot(filter, total_rows, page0);
        }
        self.notify.reset();
    }

    fn invalidate_pages(&self) {
        if let Some(idx) = self.inner.lock().unwrap().as_ref() {
            idx.invalidate_pages();
        }
        self.notify.reset();
    }
}

fn entry_to_row_item(f: &ForensicFileEntry) -> FileRowItem {
    FileRowItem {
        id: f.id as i32,
        path: SharedString::from(&f.path),
        size_text: SharedString::from(format_human_bytes(f.size)),
        mtime_utc: SharedString::from(&f.mtime_utc),
        status_label: SharedString::from(&f.status_label),
        tag_label: SharedString::from(f.tag.short_label()),
        is_anomalous: f.is_deleted || f.is_hidden || f.is_ads || f.sig_mismatch || f.has_iocs(),
    }
}

impl Model for PagedSqliteFileModel {
    type Data = FileRowItem;

    fn row_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .map(|idx| idx.row_count())
            .unwrap_or(0)
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let idx = self.inner.lock().unwrap().clone()?;
        idx.get_row(row).map(|e| entry_to_row_item(&e))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct AppState {
    config_path: PathBuf,
    config: AppConfig,
    cases: Vec<CaseSummary>,
    active_case: Option<CaseMeta>,
    active_volume: Option<VolumeAnalysis>,
    active_device: Option<Arc<dyn VirtualBlockDevice>>,
    selected_entry: Option<ForensicFileEntry>,
    preview_offset: u64,
    last_chain_report: Option<AuditChainReport>,
}

fn parse_hex_color(hex: &str) -> Color {
    let h = hex.trim_start_matches('#');
    if h.len() == 6 {
        let r = u8::from_str_radix(&h[0..2], 16).unwrap_or(148);
        let g = u8::from_str_radix(&h[2..4], 16).unwrap_or(163);
        let b = u8::from_str_radix(&h[4..6], 16).unwrap_or(184);
        Color::from_rgb_u8(r, g, b)
    } else {
        Color::from_rgb_u8(148, 163, 184)
    }
}

fn format_human_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn show_toast(win: &MainWindow, msg: &str, is_error: bool) {
    win.set_toast_message(SharedString::from(msg));
    win.set_toast_is_error(is_error);
}

fn timeline_source_short(src: TimelineSource) -> &'static str {
    match src {
        TimelineSource::FilesystemMacb => "FS_MACB",
        TimelineSource::NtfsUsnJournal => "UsnJrnl",
        TimelineSource::NtfsLogFile => "LogFile",
        TimelineSource::RecycleBin => "RecycleBin",
        TimelineSource::RegistryHive => "Registry",
        TimelineSource::WindowsEvtx => "EVTX",
        TimelineSource::ExifMetadata => "EXIF",
    }
}

fn build_file_query_filter(win: &MainWindow) -> FileQueryFilter {
    let pill = match win.get_active_pill() {
        1 => FileFilterPill::HasIocs,
        2 => FileFilterPill::Deleted,
        3 => FileFilterPill::Hidden,
        4 => FileFilterPill::Ads,
        5 => FileFilterPill::SigMismatch,
        6 => FileFilterPill::Tagged,
        _ => FileFilterPill::All,
    };
    let dir_idx = win.get_dir_index();
    let parent_dir = if dir_idx > 0 {
        win.get_dir_options()
            .row_data(dir_idx as usize)
            .map(|s| s.to_string())
    } else {
        None
    };
    let ext_idx = win.get_ext_index();
    let extension = if ext_idx > 0 {
        win.get_ext_options()
            .row_data(ext_idx as usize)
            .map(|s| s.to_string())
    } else {
        None
    };
    FileQueryFilter {
        pill,
        parent_dir,
        extension,
        search_query: win.get_file_search_query().trim().to_string(),
        sort_by: FileSortBy::Id,
    }
}

fn load_report_notable_files(case_dir: &Path) -> Vec<ForensicFileEntry> {
    let Ok(store) = CaseSqliteStore::open_or_create(case_dir) else {
        return Vec::new();
    };
    let counts = store.get_filter_counts().unwrap_or_default();
    if counts.all <= 5000 {
        return store
            .query_files_page(&FileQueryFilter::default(), 0, 5000, None)
            .unwrap_or_default();
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for pill in [
        FileFilterPill::Tagged,
        FileFilterPill::SigMismatch,
        FileFilterPill::HasIocs,
        FileFilterPill::Ads,
        FileFilterPill::Deleted,
        FileFilterPill::Hidden,
    ] {
        let f = FileQueryFilter {
            pill,
            ..Default::default()
        };
        if let Ok(rows) = store.query_files_page(&f, 0, 500, None) {
            for r in rows {
                if seen.insert(r.id) {
                    out.push(r);
                }
            }
        }
        if out.len() >= 2000 {
            break;
        }
    }
    out
}

fn export_all_files_csv_paged(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
) -> Result<PathBuf, String> {
    let store = CaseSqliteStore::open_or_create(case_dir)?;
    let total = store.query_files_count(&FileQueryFilter::default())?;
    if total <= 50_000 {
        let all = store.query_files_page(&FileQueryFilter::default(), 0, total.max(1), None)?;
        return sea_tool::md_reporter::export_csv_manifest(case_dir, case_name, actor, &all, None);
    }
    // Stream large datasets (>50k rows) cleanly via cursor without loading everything into RAM
    let reports_dir = case_dir.join("reports");
    fs::create_dir_all(&reports_dir).map_err(|e| format!("创建 reports 目录失败: {e}"))?;
    let dest = reports_dir.join(format!("files_hash_{case_name}.csv"));
    let mut file = fs::File::create(&dest).map_err(|e| format!("创建 CSV 导出文件失败: {e}"))?;
    use std::io::Write;
    file.write_all(b"\xEF\xBB\xBF")
        .map_err(|e| format!("写入 CSV BOM 失败: {e}"))?;
    writeln!(
        file,
        "ID,文件路径,大小(B),修改时间(UTC),状态,人工标记,SHA-256,物理位置,GPS坐标,敏感线索"
    )
    .map_err(|e| format!("写入 CSV 表头失败: {e}"))?;

    let mut after_id: Option<usize> = None;
    loop {
        let (batch, has_more) =
            store.query_files_cursor(&FileQueryFilter::default(), after_id, None, 2000)?;
        if batch.is_empty() {
            break;
        }
        for f in &batch {
            let ioc_str: String = f
                .iocs
                .iter()
                .map(|c| format!("[{}] {}", c.category, c.value))
                .collect::<Vec<_>>()
                .join("; ");
            let line = format!(
                "{},\"{}\",{},{},\"{}\",\"{}\",{},\"{}\",\"{}\",\"{}\"",
                f.id,
                f.path.replace('"', "\"\""),
                f.size,
                sea_tool::md_reporter::normalize_csv_utc_timestamp(&f.mtime_utc),
                f.status_label.replace('"', "\"\""),
                f.tag.short_label(),
                f.sha256,
                f.physical_location.replace('"', "\"\""),
                f.exif_gps.as_deref().unwrap_or("").replace('"', "\"\""),
                ioc_str.replace('"', "\"\""),
            );
            writeln!(file, "{line}").map_err(|e| format!("写入 CSV 行失败: {e}"))?;
        }
        after_id = batch.last().map(|b| b.id);
        if !has_more {
            break;
        }
    }
    let _ = append_log(
        case_dir,
        actor,
        "EXPORT_CSV",
        &dest.to_string_lossy().replace('\\', "/"),
        AuditStatus::Success,
    );
    Ok(dest)
}

fn format_timeline_summary_md(events: &[TimelineEvent], buckets: &[TimelineBucket]) -> Option<String> {
    if events.is_empty() {
        return None;
    }
    let anomalies: Vec<&TimelineBucket> = buckets.iter().filter(|b| b.is_burst_anomaly).collect();
    let mut lines = vec![format!(
        "- 共聚合 **{}** 条时间线事件，切分为 **{}** 个 60s 时间窗口，其中检出 **{}** 处 MAD 突发异常窗口（`M_i >= 3.5`）。",
        events.len(),
        buckets.len(),
        anomalies.len()
    )];
    for b in anomalies.iter().take(10) {
        lines.push(format!(
            "  - 突发窗口 `{}` UTC：{} 条事件（修正 Z = {:.2}）",
            b.bucket_start_utc, b.event_count, b.modified_z_score
        ));
    }
    Some(lines.join("\n"))
}

fn select_display_bursts(buckets: &[TimelineBucket]) -> Vec<TimelineBurstBucketItem> {
    if buckets.is_empty() {
        return Vec::new();
    }
    let chosen: Vec<&TimelineBucket> = if buckets.len() <= 24 {
        buckets.iter().collect()
    } else {
        let mut out = Vec::with_capacity(24);
        for b in buckets {
            if b.is_burst_anomaly && out.len() < 12 {
                out.push(b);
            }
        }
        let step = (buckets.len() / (24 - out.len()).max(1)).max(1);
        for (i, b) in buckets.iter().enumerate() {
            if out.len() >= 24 {
                break;
            }
            if i % step == 0 && !out.iter().any(|x| x.epoch_millis == b.epoch_millis) {
                out.push(b);
            }
        }
        out.sort_by_key(|b| b.epoch_millis);
        out
    };

    let max_cnt = chosen
        .iter()
        .map(|b| b.event_count)
        .max()
        .unwrap_or(1)
        .max(1) as f32;

    chosen
        .into_iter()
        .map(|b| {
            let short_label = b
                .bucket_start_utc
                .get(11..16)
                .unwrap_or(&b.bucket_start_utc)
                .to_string();
            TimelineBurstBucketItem {
                label: SharedString::from(short_label),
                count: b.event_count as i32,
                z_score_text: SharedString::from(format!("Z={:.1}", b.modified_z_score)),
                bar_ratio: (b.event_count as f32) / max_cnt,
                is_anomaly: b.is_burst_anomaly,
            }
        })
        .collect()
}

fn refresh_case_list_ui(win: &MainWindow, state: &mut AppState) {
    let root_str = win.get_workspace_root().to_string();
    let root_path = PathBuf::from(root_str.trim());
    let time_idx = win.get_time_filter_index();
    let time_filter = match time_idx {
        1 => "近 3 天",
        2 => "近 7 天",
        3 => "30 天内",
        _ => "全部时间",
    };
    let query = win.get_case_search_query().to_string();

    if root_str.trim().is_empty() || !root_path.exists() {
        state.cases.clear();
        win.set_case_list(ModelRc::new(VecModel::default()));
        win.set_selected_case_index(-1);
        return;
    }

    let list = list_cases(&root_path, time_filter, &query);
    let items: Vec<CaseListItem> = list
        .iter()
        .map(|c| CaseListItem {
            case_dir: SharedString::from(c.case_dir.to_string_lossy().as_ref()),
            case_name: SharedString::from(&c.case_name),
            target_object: SharedString::from(&c.target_object),
            actor: SharedString::from(&c.actor),
            created_at: SharedString::from(&c.created_at_utc),
            is_fixed: c.is_fixed,
        })
        .collect();
    let len = items.len() as i32;
    state.cases = list;
    win.set_case_list(ModelRc::new(VecModel::from(items)));
    let cur = win.get_selected_case_index();
    if len == 0 {
        win.set_selected_case_index(-1);
    } else if cur < 0 || cur >= len {
        win.set_selected_case_index(0);
    }
}

fn sync_audit_count_and_report_ui(win: &MainWindow, state: &AppState) {
    let Some(meta) = &state.active_case else {
        win.set_audit_count(0);
        win.set_markdown_preview(SharedString::from(""));
        win.set_audit_rows(ModelRc::new(VecModel::default()));
        win.set_chain_verified_once(false);
        win.set_chain_valid(true);
        win.set_chain_badge_text(SharedString::from(""));
        return;
    };
    let case_dir = Path::new(&meta.case_dir);
    let count = count_logs(case_dir);
    win.set_audit_count(count as i32);

    let logs = read_logs_desc(case_dir).unwrap_or_default();
    let rows: Vec<AuditRowItem> = logs
        .iter()
        .map(|e| AuditRowItem {
            seq: SharedString::from(e.seq.to_string()),
            time: SharedString::from(&e.time),
            actor: SharedString::from(&e.actor),
            action: SharedString::from(&e.action),
            target: SharedString::from(&e.target),
            status: SharedString::from(&e.status),
        })
        .collect();
    win.set_audit_rows(ModelRc::new(VecModel::from(rows)));

    let files = load_report_notable_files(case_dir);
    let (carved, timeline_summary) = if let Ok(store) = CaseSqliteStore::open_or_create(case_dir) {
        let carved: Vec<CarvedHit> = store.query_carved_hits(0, 1000).unwrap_or_default();
        let events: Vec<TimelineEvent> = store.query_timeline_events(0, 5000).unwrap_or_default();
        let buckets = detect_timeline_bursts(&events, 60);
        let summary = format_timeline_summary_md(&events, &buckets);
        (carved, summary)
    } else {
        (Vec::new(), None)
    };

    let md = generate_markdown_report_v2(
        meta,
        state.active_volume.as_ref(),
        &files,
        &logs,
        state.last_chain_report.as_ref(),
        &carved,
        timeline_summary.as_deref(),
    );
    win.set_markdown_preview(SharedString::from(md));
}

fn sync_struct_ui(win: &MainWindow, vol: &VolumeAnalysis) {
    win.set_has_boot_anomaly(vol.has_boot_anomaly);
    win.set_anomaly_message(SharedString::from(&vol.anomaly_message));
    win.set_tsk_status(SharedString::from(&vol.tsk_status));

    let tz_val = vol
        .struct_params
        .iter()
        .find(|kv| kv.key == "时间归一化时区")
        .map(|kv| format!("{} -> UTC", kv.value))
        .unwrap_or_else(|| "UTC+08:00 (Default) -> UTC".to_string());
    win.set_timezone_badge(SharedString::from(tz_val));

    let dbr_labels: Vec<SharedString> = vol
        .candidate_dbrs
        .iter()
        .map(|c| SharedString::from(&c.label))
        .collect();
    let sel_dbr = vol
        .candidate_dbrs
        .iter()
        .position(|c| c.sector == vol.active_dbr_sector)
        .unwrap_or(0) as i32;
    win.set_dbr_options(ModelRc::new(VecModel::from(dbr_labels)));
    win.set_selected_dbr_index(sel_dbr);

    let total_secs: u64 = vol
        .sector_segments
        .iter()
        .map(|s| s.sector_count.max(1))
        .sum::<u64>()
        .max(1);
    let segs: Vec<SectorSegmentItem> = vol
        .sector_segments
        .iter()
        .map(|s| {
            let ratio = ((s.sector_count.max(1) as f64) / (total_secs as f64)) * 100.0;
            let visual_weight = (ratio.sqrt() * 2.0).max(1.2) as f32;
            let end = s.start_sector + s.sector_count.saturating_sub(1);
            let border_hex = if s.border_color_hex.is_empty() {
                "#CBD5E1"
            } else {
                &s.border_color_hex
            };
            SectorSegmentItem {
                name: SharedString::from(&s.name),
                range_text: SharedString::from(format!("#{}..#{}", s.start_sector, end)),
                color: parse_hex_color(&s.color_hex),
                border_color: parse_hex_color(border_hex),
                weight: visual_weight,
            }
        })
        .collect();
    win.set_sector_segments(ModelRc::new(VecModel::from(segs)));

    let part_rows: Vec<PartitionRowItem> = vol
        .partitions
        .iter()
        .map(|p| PartitionRowItem {
            index: SharedString::from(p.index.to_string()),
            start_sector: SharedString::from(format!("#{}", p.start_sector)),
            sector_count: SharedString::from(p.sector_count.to_string()),
            type_desc: SharedString::from(&p.type_desc),
            bootable: SharedString::from(if p.bootable { "活动" } else { "-" }),
        })
        .collect();
    win.set_partitions(ModelRc::new(VecModel::from(part_rows)));

    let kv_rows: Vec<KeyValueItem> = vol
        .struct_params
        .iter()
        .map(|kv| KeyValueItem {
            key: SharedString::from(&kv.key),
            value: SharedString::from(&kv.value),
        })
        .collect();
    win.set_struct_params(ModelRc::new(VecModel::from(kv_rows)));
}

fn sync_carved_and_timeline_ui(win: &MainWindow, case_dir: &Path) {
    let Ok(store) = CaseSqliteStore::open_or_create(case_dir) else {
        win.set_carved_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_bursts(ModelRc::new(VecModel::default()));
        win.set_timeline_burst_summary(SharedString::from(""));
        return;
    };

    let carved = store.query_carved_hits(0, 2000).unwrap_or_default();
    let carved_items: Vec<CarvedRowItem> = carved
        .iter()
        .map(|h| {
            let sha_prefix: String = h
                .sha256
                .as_deref()
                .map(|s| s.chars().take(16).collect())
                .unwrap_or_else(|| "-".to_string());
            CarvedRowItem {
                id: h.id as i32,
                signature_kind: SharedString::from(&h.signature_kind),
                offset_text: SharedString::from(format!("0x{:08X}", h.disk_offset)),
                sector_text: SharedString::from(format!("#{}", h.sector)),
                size_text: SharedString::from(format_human_bytes(h.estimated_size)),
                completeness: SharedString::from(&h.completeness),
                sha256_prefix: SharedString::from(sha_prefix),
                note: SharedString::from(&h.note),
            }
        })
        .collect();
    win.set_carved_rows(ModelRc::new(VecModel::from(carved_items)));

    let events = store.query_timeline_events(0, 5000).unwrap_or_default();
    let buckets = detect_timeline_bursts(&events, 60);
    let anomaly_count = buckets.iter().filter(|b| b.is_burst_anomaly).count();
    let burst_summary = if events.is_empty() {
        String::new()
    } else if anomaly_count > 0 {
        format!(
            "共 {} 事件 / {} 窗口 · 检测到 {} 处突发异常 (M >= 3.5)",
            events.len(),
            buckets.len(),
            anomaly_count
        )
    } else {
        format!("共 {} 事件 / {} 窗口 · 分布平稳", events.len(), buckets.len())
    };
    win.set_timeline_burst_summary(SharedString::from(burst_summary));
    win.set_timeline_bursts(ModelRc::new(VecModel::from(select_display_bursts(&buckets))));

    let tl_items: Vec<TimelineRowItem> = events
        .iter()
        .map(|ev| TimelineRowItem {
            id: ev.id as i32,
            timestamp_utc: SharedString::from(&ev.timestamp_utc),
            source: SharedString::from(timeline_source_short(ev.source)),
            macb: SharedString::from(&ev.macb_flags),
            subject: SharedString::from(&ev.path_or_subject),
            event_type: SharedString::from(&ev.event_type),
            detail: SharedString::from(&ev.detail),
            is_suspect: ev.is_timestomp_suspect,
        })
        .collect();
    win.set_timeline_rows(ModelRc::new(VecModel::from(tl_items)));
}

fn update_window_preview_ui(
    win: &MainWindow,
    entry: &ForensicFileEntry,
    dev: Option<&Arc<dyn VirtualBlockDevice>>,
    offset: u64,
) {
    let clamped_off = if entry.size == 0 {
        0
    } else {
        offset.min(entry.size.saturating_sub(1))
    };

    let (strings_text, has_vis, hex_text, byte_end) = if entry.size == 0 {
        let (s, hv) = extract_strings_window(&[]);
        (s, hv, format_hex_window(&[], 0), 0u64)
    } else if entry.recoverability_state == "IndexSlack" || entry.extent_blob.is_empty() {
        (
            entry.strings_preview.clone(),
            entry.has_visible_strings,
            format_hex_window(&[], 0),
            entry.size.min(4096),
        )
    } else if let Some(d) = dev {
        match read_entry_window(d.as_ref(), entry, clamped_off, 4096) {
            Ok(bytes) => {
                let (s, hv) = extract_strings_window(&bytes);
                let h = format_hex_window(&bytes, clamped_off);
                let end = clamped_off.saturating_add(bytes.len() as u64);
                (s, hv, h, end)
            }
            Err(err) => (
                format!("读取窗口失败: {err}"),
                false,
                format_hex_window(&[], clamped_off),
                clamped_off,
            ),
        }
    } else {
        (
            entry.strings_preview.clone(),
            entry.has_visible_strings,
            format_hex_window(&[], 0),
            entry.size.min(4096),
        )
    };

    win.set_sel_strings_text(SharedString::from(strings_text));
    win.set_sel_hex_text(SharedString::from(hex_text));
    if clamped_off == 0 {
        win.set_show_hex_mode(!has_vis);
    }
    win.set_preview_window_label(SharedString::from(format!(
        "0x{clamped_off:08X}..0x{byte_end:08X} / {}",
        format_human_bytes(entry.size)
    )));
    win.set_can_prev_window(clamped_off > 0 && !entry.extent_blob.is_empty());
    win.set_can_next_window(byte_end < entry.size && !entry.extent_blob.is_empty());
}

fn sync_file_detail_ui(
    win: &MainWindow,
    entry: Option<&ForensicFileEntry>,
    dev: Option<&Arc<dyn VirtualBlockDevice>>,
    offset: u64,
) {
    let Some(f) = entry else {
        win.set_has_selected_file(false);
        win.set_selected_file_id(-1);
        win.set_sel_iocs(ModelRc::new(VecModel::default()));
        win.set_preview_window_label(SharedString::from("0x00000000..0x00001000 / 0 B"));
        win.set_can_prev_window(false);
        win.set_can_next_window(false);
        return;
    };
    win.set_has_selected_file(true);
    win.set_selected_file_id(f.id as i32);
    win.set_sel_path(SharedString::from(&f.path));
    win.set_sel_mac_time(SharedString::from(format!(
        "M {} · A {} · C {}",
        f.mtime_utc, f.atime_utc, f.ctime_utc
    )));
    win.set_sel_physical_loc(SharedString::from(&f.physical_location));
    win.set_sel_header_sig(SharedString::from(format!(
        "{} | {}",
        f.header_magic_desc, f.header_hex_16
    )));
    win.set_sel_sha256(SharedString::from(&f.sha256));

    update_window_preview_ui(win, f, dev, offset);

    let ioc_rows: Vec<IocItem> = f
        .iocs
        .iter()
        .map(|c| IocItem {
            category: SharedString::from(&c.category),
            value: SharedString::from(&c.value),
        })
        .collect();
    win.set_sel_iocs(ModelRc::new(VecModel::from(ioc_rows)));
    win.set_sel_mismatch_alert(SharedString::from(&f.sig_mismatch_detail));
    win.set_sel_deleted_alert(SharedString::from(&f.recoverability_note));
    win.set_sel_exif_gps(SharedString::from(f.exif_gps.as_deref().unwrap_or("")));
    win.set_sel_tag_index(f.tag.to_index());
}

fn sync_filter_badges_and_dropdowns(
    win: &MainWindow,
    case_dir: Option<&Path>,
    reset_dropdowns: bool,
) {
    let Some(cdir) = case_dir else {
        win.set_count_all(0);
        win.set_count_ioc(0);
        win.set_count_deleted(0);
        win.set_count_hidden(0);
        win.set_count_ads(0);
        win.set_count_mismatch(0);
        win.set_count_tagged(0);
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(cdir) else {
        return;
    };
    let counts: FileFilterCounts = store.get_filter_counts().unwrap_or_default();
    win.set_count_all(counts.all as i32);
    win.set_count_ioc(counts.has_iocs as i32);
    win.set_count_deleted(counts.deleted as i32);
    win.set_count_hidden(counts.hidden as i32);
    win.set_count_ads(counts.ads as i32);
    win.set_count_mismatch(counts.sig_mismatch as i32);
    win.set_count_tagged(counts.tagged as i32);

    let pill = win.get_active_pill();
    let pill_valid = match pill {
        1 => counts.has_iocs > 0,
        2 => counts.deleted > 0,
        3 => counts.hidden > 0,
        4 => counts.ads > 0,
        5 => counts.sig_mismatch > 0,
        6 => counts.tagged > 0,
        _ => true,
    };
    if !pill_valid {
        win.set_active_pill(0);
    }

    if reset_dropdowns {
        let (dirs, exts) = store.list_distinct_dirs_and_exts().unwrap_or_default();
        let mut dir_opts = vec![SharedString::from("全部目录")];
        dir_opts.extend(dirs.into_iter().take(500).map(SharedString::from));
        let mut ext_opts = vec![SharedString::from("全部后缀")];
        ext_opts.extend(exts.into_iter().take(500).map(SharedString::from));
        win.set_dir_options(ModelRc::new(VecModel::from(dir_opts)));
        win.set_ext_options(ModelRc::new(VecModel::from(ext_opts)));
        win.set_dir_index(0);
        win.set_ext_index(0);
    }
}

fn apply_loaded_case_ui(
    win: &MainWindow,
    state: &mut AppState,
    file_model: &PagedSqliteFileModel,
) {
    let Some(meta) = state.active_case.clone() else {
        win.set_case_state(0);
        win.set_active_stage(0);
        win.set_active_case_name(SharedString::from(""));
        win.set_active_case_dir(SharedString::from(""));
        win.set_source_filename(SharedString::from(""));
        win.set_source_path(SharedString::from(""));
        win.set_sha256_prefix(SharedString::from(""));
        win.set_has_boot_anomaly(false);
        file_model.bind_index(None);
        sync_filter_badges_and_dropdowns(win, None, true);
        sync_file_detail_ui(win, None, None, 0);
        win.set_carved_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_bursts(ModelRc::new(VecModel::default()));
        win.set_timeline_burst_summary(SharedString::from(""));
        sync_audit_count_and_report_ui(win, state);
        return;
    };

    let case_dir = PathBuf::from(&meta.case_dir);
    win.set_active_case_name(SharedString::from(&meta.case_name));
    win.set_active_case_id(SharedString::from(&meta.case_id));
    win.set_active_target_object(SharedString::from(&meta.target_object));
    win.set_active_actor(SharedString::from(&meta.actor));
    win.set_active_created_at(SharedString::from(&meta.created_at_utc));
    win.set_active_case_dir(SharedString::from(&meta.case_dir));
    win.set_isolation_error(SharedString::from(""));

    if let Some(src) = &meta.source_image {
        let fname = Path::new(&src.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&src.path);
        let prefix: String = src.initial_sha256.chars().take(16).collect();
        win.set_case_state(2);
        win.set_source_filename(SharedString::from(fname));
        win.set_source_path(SharedString::from(&src.path));
        win.set_source_format_size(SharedString::from(format!(
            "{} · {} ({} B)",
            src.container_format,
            format_human_bytes(src.total_bytes),
            src.total_bytes
        )));
        win.set_source_sha256(SharedString::from(&src.initial_sha256));
        win.set_source_md5(SharedString::from(&src.initial_md5));
        win.set_sha256_prefix(SharedString::from(prefix));

        match (src.verify_passed, &src.verified_sha256) {
            (Some(true), Some(v)) => {
                win.set_verify_state(1);
                win.set_verify_status_text(SharedString::from(format!(
                    "复核通过：整盘 4 MB 流式 SHA-256 与初算指纹完全一致 ({v})"
                )));
            }
            (Some(false), Some(v)) => {
                win.set_verify_state(2);
                win.set_verify_status_text(SharedString::from(format!(
                    "复核告警：实测 SHA-256 ({v}) 与初算指纹不一致！"
                )));
            }
            _ => {
                win.set_verify_state(0);
                win.set_verify_status_text(SharedString::from(""));
            }
        }
    } else {
        win.set_case_state(1);
        win.set_source_filename(SharedString::from(""));
        win.set_source_path(SharedString::from(""));
        win.set_sha256_prefix(SharedString::from(""));
        win.set_has_boot_anomaly(false);
        win.set_verify_state(0);
        win.set_verify_status_text(SharedString::from(""));
    }

    if let Some(vol) = &state.active_volume {
        sync_struct_ui(win, vol);
    }

    if meta.source_image.is_some() {
        sync_filter_badges_and_dropdowns(win, Some(&case_dir), true);
        let filter = build_file_query_filter(win);
        if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
            if let Ok(idx) = PagedSqliteIndex::open(&store, filter) {
                file_model.bind_index(Some(Arc::new(idx)));
            }
        }
        sync_carved_and_timeline_ui(win, &case_dir);
    } else {
        file_model.bind_index(None);
        sync_filter_badges_and_dropdowns(win, None, true);
        win.set_carved_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_bursts(ModelRc::new(VecModel::default()));
        win.set_timeline_burst_summary(SharedString::from(""));
    }

    state.selected_entry = None;
    state.preview_offset = 0;
    sync_file_detail_ui(win, None, None, 0);
    win.set_detail_open(false);
    sync_audit_count_and_report_ui(win, state);
}

fn run_load_evidence_async(
    win: &MainWindow,
    state_rc: Arc<Mutex<AppState>>,
    file_model: Rc<PagedSqliteFileModel>,
    evidence_path: PathBuf,
) {
    let case_dir_str = {
        let st = state_rc.lock().unwrap();
        let Some(meta) = &st.active_case else {
            return;
        };
        meta.case_dir.clone()
    };
    let case_dir = PathBuf::from(&case_dir_str);

    win.set_isolation_error(SharedString::from(""));
    win.set_toast_message(SharedString::from(""));
    win.set_is_busy(true);
    win.set_progress_value(0.0);
    win.set_progress_text(SharedString::from("准备只读装载并启动单趟 4 MB 流式流水线..."));

    let weak = win.as_weak();
    let state_for_ui = state_rc.clone();
    // Send handle via Rc wrapper only on event loop; keep thread Send-safe
    let _ = &file_model;

    std::thread::spawn(move || {
        let weak_prog = weak.clone();
        let result = load_and_analyze_evidence(&case_dir, &evidence_path, None, |done, total| {
            let ratio = if total > 0 {
                (done as f32) / (total as f32)
            } else {
                0.0
            };
            let pct = (ratio * 100.0).min(100.0);
            let txt = format!(
                "单趟 4 MB 流式固定与结构扫描：{pct:.1}% ({} / {})",
                format_human_bytes(done),
                format_human_bytes(total)
            );
            let _ = weak_prog.upgrade_in_event_loop(move |w| {
                w.set_progress_value(ratio);
                w.set_progress_text(SharedString::from(txt));
            });
        });

        let cached_dev = if result.is_ok() {
            open_image_device(&evidence_path).ok()
        } else {
            None
        };

        let state_handle = state_for_ui;
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_is_busy(false);
            match result {
                Ok((volume, _files)) => {
                    let has_anomaly = volume.has_boot_anomaly;
                    if let Ok(updated_meta) = load_case_meta(&case_dir) {
                        let mut st = state_handle.lock().unwrap();
                        st.active_case = Some(updated_meta);
                        st.active_volume = Some(volume);
                        st.active_device = cached_dev;
                        st.selected_entry = None;
                        st.preview_offset = 0;
                        st.last_chain_report = None;
                        // Extract existing PagedSqliteFileModel from MainWindow's file_rows model
                        let model_rc = w.get_file_rows();
                        if let Some(m) = model_rc.as_any().downcast_ref::<PagedSqliteFileModel>() {
                            let filter = FileQueryFilter::default();
                            if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
                                if let Ok(idx) = PagedSqliteIndex::open(&store, filter) {
                                    m.bind_index(Some(Arc::new(idx)));
                                }
                            }
                            sync_case_loaded_inner(&w, &mut st, m);
                        }
                        w.set_active_stage(if has_anomaly { 1 } else { 2 });
                        show_toast(&w, "只读证据单趟固定与多分区深度索引完成", false);
                    }
                }
                Err(err) => {
                    if err.contains("物理隔离") {
                        w.set_isolation_error(SharedString::from(&err));
                    } else {
                        show_toast(&w, &err, true);
                    }
                    let st = state_handle.lock().unwrap();
                    sync_audit_count_and_report_ui(&w, &st);
                }
            }
        });
    });
}

fn sync_case_loaded_inner(
    w: &MainWindow,
    st: &mut AppState,
    file_model: &PagedSqliteFileModel,
) {
    let Some(meta) = st.active_case.clone() else { return };
    let case_dir = PathBuf::from(&meta.case_dir);
    w.set_active_case_name(SharedString::from(&meta.case_name));
    w.set_active_case_id(SharedString::from(&meta.case_id));
    w.set_active_target_object(SharedString::from(&meta.target_object));
    w.set_active_actor(SharedString::from(&meta.actor));
    w.set_active_created_at(SharedString::from(&meta.created_at_utc));
    w.set_active_case_dir(SharedString::from(&meta.case_dir));
    w.set_isolation_error(SharedString::from(""));

    if let Some(src) = &meta.source_image {
        let fname = Path::new(&src.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&src.path);
        let prefix: String = src.initial_sha256.chars().take(16).collect();
        w.set_case_state(2);
        w.set_source_filename(SharedString::from(fname));
        w.set_source_path(SharedString::from(&src.path));
        w.set_source_format_size(SharedString::from(format!(
            "{} · {} ({} B)",
            src.container_format,
            format_human_bytes(src.total_bytes),
            src.total_bytes
        )));
        w.set_source_sha256(SharedString::from(&src.initial_sha256));
        w.set_source_md5(SharedString::from(&src.initial_md5));
        w.set_sha256_prefix(SharedString::from(prefix));
        w.set_verify_state(0);
        w.set_verify_status_text(SharedString::from(""));
    }

    if let Some(vol) = &st.active_volume {
        sync_struct_ui(w, vol);
    }
    sync_filter_badges_and_dropdowns(w, Some(&case_dir), true);
    let filter = build_file_query_filter(w);
    if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
        if let Ok(idx) = PagedSqliteIndex::open(&store, filter) {
            file_model.bind_index(Some(Arc::new(idx)));
        }
    }
    sync_carved_and_timeline_ui(w, &case_dir);
    sync_file_detail_ui(w, None, None, 0);
    w.set_detail_open(false);
    sync_audit_count_and_report_ui(w, st);
}

fn run_relocate_dbr_async(
    win: &MainWindow,
    state_rc: Arc<Mutex<AppState>>,
    target_sector: u64,
    stay_stage: i32,
) {
    let case_dir = {
        let st = state_rc.lock().unwrap();
        let Some(meta) = &st.active_case else { return };
        PathBuf::from(&meta.case_dir)
    };
    win.set_is_busy(true);
    win.set_progress_value(0.2);
    win.set_progress_text(SharedString::from(format!(
        "正在内存中切换虚拟引导扇区至 #{target_sector}..."
    )));

    let weak = win.as_weak();
    let st_bg = state_rc.clone();
    std::thread::spawn(move || {
        let res = relocate_virtual_dbr(&case_dir, target_sector);
        let updated_meta = load_case_meta(&case_dir).ok();
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_is_busy(false);
            match res {
                Ok((new_vol, new_files)) => {
                    let count = new_files.len();
                    let mut st = st_bg.lock().unwrap();
                    if let Some(m) = updated_meta {
                        st.active_case = Some(m);
                    }
                    st.active_volume = Some(new_vol);
                    st.selected_entry = None;
                    st.preview_offset = 0;
                    let model_rc = w.get_file_rows();
                    if let Some(m) = model_rc.as_any().downcast_ref::<PagedSqliteFileModel>() {
                        sync_case_loaded_inner(&w, &mut st, m);
                    }
                    w.set_active_stage(stay_stage);
                    show_toast(
                        &w,
                        &format!("已切换虚拟引导扇区至 #{target_sector}，检出 {count} 项文件"),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    });
}

fn main() -> Result<(), slint::PlatformError> {
    let _ = slint::BackendSelector::new()
        .backend_name("winit".into())
        .select();

    let smoke_check = std::env::args().any(|a| a == "--smoke-check");
    let config_path = default_config_path();
    let config = load_config(&config_path);

    let default_ws = if config.workspace_root.trim().is_empty() {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("CASES")
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        config.workspace_root.clone()
    };

    let win = MainWindow::new()?;
    win.set_workspace_root(SharedString::from(default_ws));
    win.set_new_actor(SharedString::from(&config.last_actor));

    let file_model: Rc<PagedSqliteFileModel> = Rc::new(PagedSqliteFileModel::new());
    win.set_file_rows(ModelRc::from(file_model.clone()));

    // 无边框窗口控制：顶栏拖拽、双击最大化/还原、最小化、关闭及四边/四角缩放热区
    {
        let last_drag_down: Arc<Mutex<Option<(Instant, Option<winit::dpi::PhysicalPosition<i32>>)>>> =
            Arc::new(Mutex::new(None));
        let last_max_toggle: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));

        win.window().on_winit_window_event({
            let weak = win.as_weak();
            move |_slint_win, event| {
                if matches!(event, winit::event::WindowEvent::Resized(_)) {
                    if let Some(w) = weak.upgrade() {
                        if let Some(is_max) = w.window().with_winit_window(|ww| ww.is_maximized()) {
                            if w.get_is_window_maximized() != is_max {
                                w.set_is_window_maximized(is_max);
                            }
                        }
                    }
                }
                EventResult::Propagate
            }
        });

        let weak = win.as_weak();
        let last_down = last_drag_down.clone();
        let last_toggle = last_max_toggle.clone();
        win.on_window_drag_start(move || {
            let Some(w) = weak.upgrade() else { return };
            w.window().with_winit_window(|ww| {
                let pos = ww.outer_position().ok();
                let mut guard = last_down.lock().unwrap();
                let is_dbl_click = if let Some((prev_t, prev_pos)) = *guard {
                    let close_time = prev_t.elapsed() < Duration::from_millis(350);
                    let same_pos = match (prev_pos, pos) {
                        (Some(a), Some(b)) => (a.x - b.x).abs() <= 4 && (a.y - b.y).abs() <= 4,
                        _ => true,
                    };
                    close_time && same_pos
                } else {
                    false
                };

                if is_dbl_click {
                    *guard = None;
                    let next = !ww.is_maximized();
                    ww.set_maximized(next);
                    w.set_is_window_maximized(next);
                    *last_toggle.lock().unwrap() = Some(Instant::now());
                } else {
                    *guard = Some((Instant::now(), pos));
                    let _ = ww.drag_window();
                }
            });
        });

        let weak = win.as_weak();
        let last_toggle = last_max_toggle.clone();
        win.on_window_toggle_maximize(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut t_guard = last_toggle.lock().unwrap();
            if let Some(prev) = *t_guard {
                if prev.elapsed() < Duration::from_millis(160) {
                    return;
                }
            }
            w.window().with_winit_window(|ww| {
                let next = !ww.is_maximized();
                ww.set_maximized(next);
                w.set_is_window_maximized(next);
            });
            *t_guard = Some(Instant::now());
        });

        let weak = win.as_weak();
        win.on_window_minimize(move || {
            let Some(w) = weak.upgrade() else { return };
            w.window().with_winit_window(|ww| {
                ww.set_minimized(true);
            });
        });

        win.on_window_close(move || {
            let _ = slint::quit_event_loop();
        });

        let weak = win.as_weak();
        win.on_window_resize(move |dir_code| {
            let Some(w) = weak.upgrade() else { return };
            let dir = match dir_code {
                0 => ResizeDirection::North,
                1 => ResizeDirection::South,
                2 => ResizeDirection::West,
                3 => ResizeDirection::East,
                4 => ResizeDirection::NorthWest,
                5 => ResizeDirection::NorthEast,
                6 => ResizeDirection::SouthWest,
                7 => ResizeDirection::SouthEast,
                _ => return,
            };
            w.window().with_winit_window(|ww| {
                let _ = ww.drag_resize_window(dir);
            });
        });
    }

    let state = Arc::new(Mutex::new(AppState {
        config_path,
        config,
        cases: Vec::new(),
        active_case: None,
        active_volume: None,
        active_device: None,
        selected_entry: None,
        preview_offset: 0,
        last_chain_report: None,
    }));

    {
        let mut st = state.lock().unwrap();
        refresh_case_list_ui(&win, &mut st);
    }

    // 选择工作文件夹
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_pick_workspace_dir(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut dlg = rfd::FileDialog::new().set_title("选择 Sea Tool 案件隔离工作文件夹");
            let cur = w.get_workspace_root().to_string();
            if !cur.trim().is_empty() && Path::new(cur.trim()).exists() {
                dlg = dlg.set_directory(cur.trim());
            }
            if let Some(dir) = dlg.pick_folder() {
                let norm = dir.to_string_lossy().replace('\\', "/");
                w.set_workspace_root(SharedString::from(&norm));
                let mut st = st_rc.lock().unwrap();
                st.config.workspace_root = norm;
                let _ = save_config(&st.config_path, &st.config);
                refresh_case_list_ui(&w, &mut st);
            }
        });
    }

    // 新建案件
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_create_case_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let case_code = w.get_new_case_code().to_string();
            let target = w.get_new_target_object().to_string();
            let actor = w.get_new_actor().to_string();
            let ws = w.get_workspace_root().to_string();
            match create_case_with_code(Path::new(ws.trim()), Some(&case_code), &target, &actor) {
                Ok(meta) => {
                    let mut st = st_rc.lock().unwrap();
                    st.config.workspace_root = ws.trim().to_string();
                    st.config.last_actor = actor.trim().to_string();
                    let _ = save_config(&st.config_path, &st.config);
                    st.active_case = Some(meta);
                    st.active_volume = None;
                    st.active_device = None;
                    st.selected_entry = None;
                    st.preview_offset = 0;
                    st.last_chain_report = None;
                    apply_loaded_case_ui(&w, &mut st, &fm);
                    w.set_active_stage(0);
                    w.set_new_case_code(SharedString::from(""));
                    w.set_new_target_object(SharedString::from(""));
                    show_toast(&w, "案件隔离目录创建成功", false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // 检索或时间筛选已有案件
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_case_filter_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            refresh_case_list_ui(&w, &mut st);
        });
    }

    // 打开已有案件（双击行 / Enter / 点击打开按钮）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_open_case_at(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let case_dir = {
                let st = st_rc.lock().unwrap();
                if idx < 0 || (idx as usize) >= st.cases.len() {
                    return;
                }
                st.cases[idx as usize].case_dir.clone()
            };
            match load_case_meta(&case_dir) {
                Ok(meta) => {
                    let has_sqlite = case_dir.join("case_index.db").is_file();
                    let vol_opt = if has_sqlite {
                        CaseSqliteStore::open_or_create(&case_dir)
                            .ok()
                            .and_then(|s| s.load_volume_state().ok().flatten())
                            .map(|(_, _, v)| v)
                    } else if let Ok(Some(legacy)) = load_manifest(&case_dir) {
                        // Migrate legacy manifest.json once into SQLite WAL without blocking UI on VecModel
                        let _ = save_manifest(
                            &case_dir,
                            &ManifestCache {
                                dbr_sector: legacy.dbr_sector,
                                volume: legacy.volume.clone(),
                                files: legacy.files,
                            },
                        );
                        Some(legacy.volume)
                    } else {
                        None
                    };

                    let cached_dev = meta
                        .source_image
                        .as_ref()
                        .and_then(|s| open_image_device(Path::new(&s.path)).ok());

                    let mut st = st_rc.lock().unwrap();
                    st.active_case = Some(meta.clone());
                    st.active_device = cached_dev;
                    st.selected_entry = None;
                    st.preview_offset = 0;
                    st.last_chain_report = None;
                    if let Some(vol) = vol_opt {
                        let has_anomaly = vol.has_boot_anomaly;
                        st.active_volume = Some(vol);
                        apply_loaded_case_ui(&w, &mut st, &fm);
                        if meta.source_image.is_some() {
                            w.set_active_stage(if has_anomaly { 1 } else { 2 });
                        } else {
                            w.set_active_stage(0);
                        }
                    } else {
                        st.active_volume = None;
                        apply_loaded_case_ui(&w, &mut st, &fm);
                        w.set_active_stage(0);
                    }
                    show_toast(&w, &format!("已打开案件 {}", meta.case_name), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // 切换案件 / 关闭案件回到状态 ①
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        let back_home = move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            st.active_case = None;
            st.active_volume = None;
            st.active_device = None;
            st.selected_entry = None;
            st.preview_offset = 0;
            st.last_chain_report = None;
            apply_loaded_case_ui(&w, &mut st, &fm);
            refresh_case_list_ui(&w, &mut st);
        };
        let back_home2 = back_home.clone();
        win.on_switch_case_clicked(back_home);
        win.on_close_case_clicked(back_home2);
    }

    // 浏览选择只读镜像文件
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_pick_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("选择只读原始磁盘镜像")
                .add_filter(
                    "取证镜像文件",
                    &["dd", "raw", "img", "vhd", "vhdx", "e01", "E01", "ex01", "bin"],
                )
                .add_filter("所有文件", &["*"])
                .pick_file();
            if let Some(path) = picked {
                run_load_evidence_async(&w, st_rc.clone(), fm.clone(), path);
            }
        });
    }

    // 复核哈希（二次 4 MB 分块流式重算 SHA-256）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_reverify_hash_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let (case_dir, actor, ev_path, expected_sha) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                (
                    PathBuf::from(&meta.case_dir),
                    meta.actor.clone(),
                    PathBuf::from(&src.path),
                    src.initial_sha256.clone(),
                )
            };

            w.set_is_busy(true);
            w.set_progress_value(0.0);
            w.set_progress_text(SharedString::from("正在执行 4 MB 流式 SHA-256 复核..."));

            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let weak_prog = weak_bg.clone();
                let res = reverify_file_hash(&ev_path, &expected_sha, |done, total| {
                    let ratio = if total > 0 { (done as f32) / (total as f32) } else { 0.0 };
                    let txt = format!(
                        "复核哈希中：{:.1}% ({} / {})",
                        ratio * 100.0,
                        format_human_bytes(done),
                        format_human_bytes(total)
                    );
                    let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                        ui.set_progress_value(ratio);
                        ui.set_progress_text(SharedString::from(txt));
                    });
                });

                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_is_busy(false);
                    match res {
                        Ok(r) => {
                            let mut st = st_bg.lock().unwrap();
                            if let Some(meta) = &mut st.active_case {
                                if let Some(src) = &mut meta.source_image {
                                    src.verified_sha256 = Some(r.computed_sha256.clone());
                                    src.verified_at_utc =
                                        Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string());
                                    src.verify_passed = Some(r.is_match);
                                }
                                let _ = save_case_meta(&case_dir, meta);
                            }
                            let action = if r.is_match {
                                "SHA256_REVERIFY_PASS"
                            } else {
                                "SHA256_REVERIFY_FAIL"
                            };
                            let status = if r.is_match {
                                AuditStatus::Success
                            } else {
                                AuditStatus::Warn
                            };
                            let _ = append_log(
                                &case_dir,
                                &actor,
                                action,
                                &format!("SHA-256: {}", r.computed_sha256),
                                status,
                            );
                            let model_rc = ui.get_file_rows();
                            if let Some(m) =
                                model_rc.as_any().downcast_ref::<PagedSqliteFileModel>()
                            {
                                apply_loaded_case_ui(&ui, &mut st, m);
                            }
                            show_toast(
                                &ui,
                                if r.is_match {
                                    "SHA-256 复核一致通过"
                                } else {
                                    "警告：复核哈希与初算不一致！"
                                },
                                !r.is_match,
                            );
                        }
                        Err(e) => show_toast(&ui, &e, true),
                    }
                });
            });
        });
    }

    // 卸载源文件回到状态 ②
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_unload_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(meta) = &mut st.active_case else {
                return;
            };
            let case_dir = PathBuf::from(&meta.case_dir);
            let old_src = meta
                .source_image
                .as_ref()
                .map(|s| s.path.clone())
                .unwrap_or_default();
            meta.source_image = None;
            meta.active_dbr_sector = None;
            let _ = save_case_meta(&case_dir, meta);
            let _ = fs::remove_file(case_dir.join("manifest.json"));
            let _ = fs::remove_file(case_dir.join("case_index.db"));
            let _ = fs::remove_file(case_dir.join("case_index.db-wal"));
            let _ = fs::remove_file(case_dir.join("case_index.db-shm"));
            let _ = append_log(
                &case_dir,
                &meta.actor,
                "EVIDENCE_UNLOAD",
                &old_src,
                AuditStatus::Success,
            );
            st.active_volume = None;
            st.active_device = None;
            st.selected_entry = None;
            st.preview_offset = 0;
            st.last_chain_report = None;
            apply_loaded_case_ui(&w, &mut st, &fm);
            w.set_active_stage(0);
            show_toast(&w, "已卸载当前源文件（保留案件打开）", false);
        });
    }

    // Stage 02: 异步内存切换虚拟引导扇区（备份 DBR 重定位）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_relocate_dbr(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let target_sector = {
                let st = st_rc.lock().unwrap();
                let Some(vol) = &st.active_volume else { return };
                if idx < 0 || (idx as usize) >= vol.candidate_dbrs.len() {
                    return;
                }
                vol.candidate_dbrs[idx as usize].sector
            };
            run_relocate_dbr_async(&w, st_rc.clone(), target_sector, 1);
        });
    }

    // Stage 02: 点击分区列表行切换至对应分区 DBR
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_partition_clicked(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let target_sector = {
                let st = st_rc.lock().unwrap();
                let Some(vol) = &st.active_volume else { return };
                if idx < 0 || (idx as usize) >= vol.partitions.len() {
                    return;
                }
                vol.partitions[idx as usize].start_sector
            };
            run_relocate_dbr_async(&w, st_rc.clone(), target_sector, 1);
        });
    }

    // Stage 03: 150 ms 防抖定时器 + AtomicU64 代际号 + rusqlite::InterruptHandle 取消在途长查询
    {
        let search_gen = Arc::new(AtomicU64::new(0));
        let active_interrupt: Arc<Mutex<Option<InterruptHandle>>> = Arc::new(Mutex::new(None));
        let debounce_timer = Rc::new(RefCell::new(Timer::default()));

        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        let gen_arc = search_gen.clone();
        let int_arc = active_interrupt.clone();

        win.on_file_filter_changed(move || {
            let my_gen = gen_arc.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(ih) = int_arc.lock().unwrap().take() {
                ih.interrupt();
            }

            let weak_t = weak.clone();
            let st_t = st_rc.clone();
            let fm_t = fm.clone();
            let gen_t = gen_arc.clone();
            let int_t = int_arc.clone();

            debounce_timer.borrow().start(
                TimerMode::SingleShot,
                Duration::from_millis(150),
                move || {
                    let Some(w) = weak_t.upgrade() else { return };
                    if gen_t.load(Ordering::SeqCst) != my_gen {
                        return;
                    }
                    let case_dir = {
                        let st = st_t.lock().unwrap();
                        let Some(meta) = &st.active_case else { return };
                        PathBuf::from(&meta.case_dir)
                    };
                    let filter = build_file_query_filter(&w);
                    let weak_bg = w.as_weak();
                    let gen_bg = gen_t.clone();
                    let int_bg = int_t.clone();
                    let _ = &fm_t;

                    std::thread::spawn(move || {
                        if gen_bg.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
                            return;
                        };
                        let Ok(conn) = store.open_read_connection() else {
                            return;
                        };
                        let ih = conn.get_interrupt_handle();
                        *int_bg.lock().unwrap() = Some(ih);

                        let count_res = query_files_count_on_conn(&conn, &filter);
                        if gen_bg.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        let page_res = if count_res.is_ok() {
                            query_files_page_on_conn(&conn, &filter, 0, UI_PAGE_ROWS, None)
                        } else {
                            Ok(Vec::new())
                        };
                        *int_bg.lock().unwrap() = None;

                        if gen_bg.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        if let (Ok(total), Ok(page0)) = (count_res, page_res) {
                            let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                                if gen_bg.load(Ordering::SeqCst) != my_gen {
                                    return;
                                }
                                let model_rc = ui.get_file_rows();
                                if let Some(m) =
                                    model_rc.as_any().downcast_ref::<PagedSqliteFileModel>()
                                {
                                    m.reset_with_snapshot(filter, total, Some(page0));
                                }
                            });
                        }
                    });
                },
            );
        });
    }

    // Stage 03: 点击文件行按 ID 从 SQLite 加载并按 4 KB 窗口懒加载详情
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_file_row_clicked(move |id| {
            let Some(w) = weak.upgrade() else { return };
            let (case_dir, cached_dev) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                (PathBuf::from(&meta.case_dir), st.active_device.clone())
            };
            let entry_opt = CaseSqliteStore::open_or_create(&case_dir)
                .ok()
                .and_then(|s| s.get_file_by_id(id.max(0) as usize).ok().flatten());
            let mut st = st_rc.lock().unwrap();
            st.selected_entry = entry_opt.clone();
            st.preview_offset = 0;
            sync_file_detail_ui(&w, st.selected_entry.as_ref(), cached_dev.as_ref(), 0);
        });
    }

    // Stage 03: 详情栏任意偏移 4 KB 懒加载上一页/下一页
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_prev_window_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = st.selected_entry.clone() else { return };
            let next_off = st.preview_offset.saturating_sub(4096);
            st.preview_offset = next_off;
            let dev = st.active_device.clone();
            update_window_preview_ui(&w, &entry, dev.as_ref(), next_off);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_next_window_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = st.selected_entry.clone() else { return };
            let next_off = st.preview_offset.saturating_add(4096);
            if next_off < entry.size {
                st.preview_offset = next_off;
                let dev = st.active_device.clone();
                update_window_preview_ui(&w, &entry, dev.as_ref(), next_off);
            }
        });
    }

    // Stage 03: 三级打标即时写回 SQLite WAL 与审计日志
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_tag_changed(move |tag_idx| {
            let Some(w) = weak.upgrade() else { return };
            let new_tag = EvidenceTag::from_index(tag_idx.max(0) as usize);
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = &mut st.selected_entry else {
                return;
            };
            let file_id = entry.id;
            let file_path = entry.path.clone();
            entry.tag = new_tag;
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let actor = meta.actor.clone();

            if let Err(e) = update_manifest_tag(&case_dir, file_id, new_tag) {
                show_toast(&w, &e, true);
                return;
            }
            let _ = append_log(
                &case_dir,
                &actor,
                "TAG_UPDATE",
                &format!("{file_path} -> {}", new_tag.display_label()),
                AuditStatus::Success,
            );
            fm.invalidate_pages();
            sync_filter_badges_and_dropdowns(&w, Some(&case_dir), false);
            sync_audit_count_and_report_ui(&w, &st);
        });
    }

    // Stage 03: 异步流式导出文件副本至 exports/（复用缓存 Arc<dyn VirtualBlockDevice>）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_copy_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let (case_dir, actor, src_path, bpb, entry, cached_dev) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                let Some(vol) = &st.active_volume else { return };
                let Some(bpb) = vol.bpb.clone() else { return };
                let Some(entry) = st.selected_entry.clone() else { return };
                (
                    PathBuf::from(&meta.case_dir),
                    meta.actor.clone(),
                    PathBuf::from(&src.path),
                    bpb,
                    entry,
                    st.active_device.clone(),
                )
            };

            w.set_is_busy(true);
            w.set_progress_value(0.3);
            w.set_progress_text(SharedString::from(format!("正在流式隔离导出 {}...", entry.name)));

            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let dev_res = match cached_dev {
                    Some(d) => Ok(d),
                    None => open_image_device(&src_path),
                };
                let res = dev_res.and_then(|dev| {
                    export_entry_copy_from_device(dev.as_ref(), &bpb, &entry, &case_dir, &actor)
                });

                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_is_busy(false);
                    match res {
                        Ok(rec) => {
                            let mut st = st_bg.lock().unwrap();
                            if let Some(meta) = &mut st.active_case {
                                meta.exported_files.push(rec.clone());
                                let _ = save_case_meta(&case_dir, meta);
                            }
                            sync_audit_count_and_report_ui(&ui, &st);
                            show_toast(
                                &ui,
                                &format!(
                                    "已提取只读副本至 {} (SHA-256: {}...)",
                                    rec.export_rel_path,
                                    &rec.sha256[..12.min(rec.sha256.len())]
                                ),
                                false,
                            );
                        }
                        Err(e) => show_toast(&ui, &e, true),
                    }
                });
            });
        });
    }

    // Stage 03: 导出全盘文件哈希清单 CSV
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_csv_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            match export_all_files_csv_paged(&case_dir, &meta.case_name, &meta.actor) {
                Ok(path) => {
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(
                        &w,
                        &format!("已导出全盘哈希清单: {}", path.to_string_lossy()),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 04: 刷新报告与只读日志
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_refresh_report(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            sync_audit_count_and_report_ui(&w, &st);
        });
    }

    // Stage 04: 一键验真（验证 audit_log.jsonl SHA-256 哈希链与可选 Ed25519 签名）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_verify_chain_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            match verify_audit_chain(&case_dir) {
                Ok(report) => {
                    let head_prefix: String = report.head_sha256.chars().take(12).collect();
                    let badge = if report.valid {
                        format!(
                            "链完整 {}/{} · head={}",
                            report.verified_entries, report.total_entries, head_prefix
                        )
                    } else {
                        format!(
                            "断链告警 seq={}",
                            report
                                .broken_at_seq
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "?".to_string())
                        )
                    };
                    w.set_chain_verified_once(true);
                    w.set_chain_valid(report.valid);
                    w.set_chain_badge_text(SharedString::from(&badge));
                    let valid = report.valid;
                    let detail = report.detail.clone();
                    st.last_chain_report = Some(report);
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(&w, &detail, !valid);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 04: 导出日志 (.jsonl)
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_logs_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let default_name = format!("audit_log_{}.jsonl", meta.case_name);
            let dest = rfd::FileDialog::new()
                .set_title("导出只读审计日志 (.jsonl)")
                .set_directory(case_dir.join("reports"))
                .set_file_name(&default_name)
                .add_filter("JSON Lines 审计日志", &["jsonl"])
                .save_file();
            if let Some(p) = dest {
                match export_logs_jsonl(&case_dir, &p) {
                    Ok(()) => show_toast(&w, &format!("审计日志已只读导出至 {}", p.display()), false),
                    Err(e) => show_toast(&w, &e, true),
                }
            }
        });
    }

    // Stage 04: 仅导出纯 Markdown (.md) 报告
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_markdown_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let logs = read_logs_desc(&case_dir).unwrap_or_default();
            let files = load_report_notable_files(&case_dir);
            let (carved, timeline_summary) =
                if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
                    let carved = store.query_carved_hits(0, 1000).unwrap_or_default();
                    let events = store.query_timeline_events(0, 5000).unwrap_or_default();
                    let buckets = detect_timeline_bursts(&events, 60);
                    (carved, format_timeline_summary_md(&events, &buckets))
                } else {
                    (Vec::new(), None)
                };
            let md = generate_markdown_report_v2(
                meta,
                st.active_volume.as_ref(),
                &files,
                &logs,
                st.last_chain_report.as_ref(),
                &carved,
                timeline_summary.as_deref(),
            );
            match export_markdown_report(&case_dir, &meta.case_name, &meta.actor, &md, None) {
                Ok(dest) => {
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(
                        &w,
                        &format!("纯 Markdown 报告已导出至 {}", dest.to_string_lossy()),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    if smoke_check {
        let timer = Timer::default();
        let weak = win.as_weak();
        timer.start(TimerMode::SingleShot, Duration::from_millis(80), move || {
            if let Some(w) = weak.upgrade() {
                let _ = w.hide();
            }
            let _ = slint::quit_event_loop();
        });
        win.run()
    } else {
        win.run()
    }
}
