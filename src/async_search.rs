//! Zero UI-thread I/O async search, virtual paging, and persistent per-case read-worker runtime.
//!
//! Architecture:
//! - 4 persistent read-only SQLite workers per active case (`SQLITE_OPEN_READ_ONLY`, warm 16 MiB
//!   page cache + 16 MiB `mmap_size`, `prepare_cached` statement cache, zero write-lock/DDL overhead)
//! - Background `HotFileIndex` (Everything/Nucleo SoA + string pool + pre-sorted permutations) for
//!   sub-5 ms Stage-1 metadata/1–2 char CJK search & O(1) random page jumps
//! - Stage-2 interruptible FTS5/body search merged in RAM without SQLite `TEMP B-TREE FOR ORDER BY`
//! - `AsyncFileListModel` & `AsyncTimelineModel` returning instant placeholders on cache miss and
//!   prefetching adjacent pages off the UI thread

use crate::{
    apply_detail_bundle_ui, apply_window_preview_result_ui, format_epoch_with_tz,
    format_human_bytes, select_display_bursts_with_ranges, shorten_recycle_dir, showing_case,
    timeline_source_short, truncate_ui_chars, AppState, FileRowItem, MainWindow, TimelineRowItem,
};
use rusqlite::InterruptHandle;
use sea_tool::block_dev::{read_source_entry_window, DevicePool};
use sea_tool::case_sqlite::{
    get_file_by_id_on_conn, list_file_annotations_on_conn, open_read_connection_at,
    query_anchor_id_on_conn, query_file_list_rows_by_ids_on_conn, query_file_list_rows_on_conn,
    query_files_count_capped_on_conn, query_files_count_on_conn,
    query_stage2_body_match_ids_on_conn, query_timeline_anchor_on_conn,
    query_timeline_count_capped_on_conn, query_timeline_count_on_conn,
    query_timeline_filtered_on_conn, read_entry_window, timeline_distribution_on_conn,
    FileListRow, FileQueryFilter, FileSortBy, TimelineQueryFilter,
};
use sea_tool::case_store::SourceEvidenceMeta;
use sea_tool::hot_index::{HotFileIndex, PrefixSearchCache};
use sea_tool::strings_ioc::{
    decode_bytes_with_encoding, extract_strings_window, format_hex_window, TextEncoding,
};
use sea_tool::types::{FileAnnotation, ForensicFileEntry, TimelineEvent, VirtualBlockDevice};
use sea_tool::{inspect_entry_on_demand, UI_ANCHOR_STRIDE, UI_PAGE_LRU_CAP, UI_PAGE_ROWS};
use slint::{Model, ModelNotify, ModelRc, ModelTracker, SharedString, VecModel, Weak};
use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

const CAPPED_COUNT_LIMIT: usize = 10_000;
const STAGE2_MAX_IDS: usize = 50_000;

struct LruPageCache<T> {
    cap: usize,
    map: HashMap<usize, Vec<T>>,
    order: VecDeque<usize>,
}

impl<T> LruPageCache<T> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    fn get(&mut self, page_idx: usize) -> Option<&Vec<T>> {
        if self.map.contains_key(&page_idx) {
            if let Some(pos) = self.order.iter().position(|&p| p == page_idx) {
                self.order.remove(pos);
            }
            self.order.push_back(page_idx);
            self.map.get(&page_idx)
        } else {
            None
        }
    }

    fn contains(&self, page_idx: usize) -> bool {
        self.map.contains_key(&page_idx)
    }

    fn put(&mut self, page_idx: usize, rows: Vec<T>) {
        if self.map.contains_key(&page_idx) {
            if let Some(pos) = self.order.iter().position(|&p| p == page_idx) {
                self.order.remove(pos);
            }
            self.order.push_back(page_idx);
            self.map.insert(page_idx, rows);
            return;
        }
        while self.map.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            } else {
                break;
            }
        }
        self.order.push_back(page_idx);
        self.map.insert(page_idx, rows);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FilePageReq {
    pub gen: u64,
    pub page_idx: usize,
    pub is_prefetch: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TimelinePageReq {
    pub gen: u64,
    pub page_idx: usize,
    pub is_prefetch: bool,
}

struct FileModelInner {
    generation: u64,
    total_rows: usize,
    pages: LruPageCache<FileRowItem>,
    inflight: HashSet<usize>,
    page_tx: Option<mpsc::Sender<FilePageReq>>,
}

/// Zero UI-thread I/O virtual-scrolling Slint `Model` for `StageFiles` file list.
pub struct AsyncFileListModel {
    inner: Mutex<FileModelInner>,
    multi_partition: AtomicBool,
    multi_source: AtomicBool,
    notify: ModelNotify,
}

impl AsyncFileListModel {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(FileModelInner {
                generation: 0,
                total_rows: 0,
                pages: LruPageCache::new(UI_PAGE_LRU_CAP),
                inflight: HashSet::new(),
                page_tx: None,
            }),
            multi_partition: AtomicBool::new(false),
            multi_source: AtomicBool::new(false),
            notify: ModelNotify::default(),
        }
    }

    pub fn set_multi_partition(&self, multi: bool) {
        self.multi_partition.store(multi, Ordering::Relaxed);
    }

    pub fn is_multi_partition(&self) -> bool {
        self.multi_partition.load(Ordering::Relaxed)
    }

    pub fn set_multi_source(&self, multi: bool) {
        self.multi_source.store(multi, Ordering::Relaxed);
    }

    pub fn is_multi_source(&self) -> bool {
        self.multi_source.load(Ordering::Relaxed)
    }

    pub fn attach_page_sender(&self, tx: Option<mpsc::Sender<FilePageReq>>) {
        let mut g = self.inner.lock().unwrap();
        g.page_tx = tx;
        if g.page_tx.is_none() {
            g.total_rows = 0;
            g.pages.clear();
            g.inflight.clear();
        }
        drop(g);
        self.notify.reset();
    }

    pub fn apply_snapshot(&self, gen: u64, total_rows: usize, page0: Vec<FileRowItem>) {
        {
            let mut g = self.inner.lock().unwrap();
            g.generation = gen;
            g.total_rows = total_rows;
            g.pages.clear();
            g.inflight.clear();
            if !page0.is_empty() {
                g.pages.put(0, page0);
            }
        }
        self.notify.reset();
    }

    pub fn update_total_rows(&self, gen: u64, exact_total: usize) {
        let delta = {
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || g.total_rows == exact_total {
                return;
            }
            let prev = g.total_rows;
            g.total_rows = exact_total;
            (prev, exact_total)
        };
        if delta.1 > delta.0 {
            self.notify.row_added(delta.0, delta.1 - delta.0);
        } else {
            self.notify.row_removed(delta.1, delta.0 - delta.1);
        }
    }

    pub fn install_page(&self, gen: u64, page_idx: usize, rows: Vec<FileRowItem>) {
        let count = {
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen {
                return;
            }
            g.inflight.remove(&page_idx);
            let n = rows.len();
            if n == 0 {
                return;
            }
            g.pages.put(page_idx, rows);
            n
        };
        let base = page_idx * UI_PAGE_ROWS;
        for offset in 0..count {
            self.notify.row_changed(base + offset);
        }
    }

    pub fn invalidate_pages(&self) {
        {
            let mut g = self.inner.lock().unwrap();
            g.pages.clear();
            g.inflight.clear();
        }
        self.notify.reset();
    }

    /// Updates the displayed tag label of a single file in cached pages without full reload.
    pub fn patch_row_tag(&self, file_id: usize, tag_label: &str) {
        let changed_row = {
            let mut g = self.inner.lock().unwrap();
            let mut found = None;
            let fid = file_id as i32;
            for (&page_idx, page) in g.pages.map.iter_mut() {
                if let Some((in_page, row)) = page.iter_mut().enumerate().find(|(_, r)| r.id == fid)
                {
                    row.tag_label = SharedString::from(tag_label);
                    found = Some(page_idx * UI_PAGE_ROWS + in_page);
                    break;
                }
            }
            found
        };
        if let Some(row_idx) = changed_row {
            self.notify.row_changed(row_idx);
        }
    }

    fn placeholder_row() -> FileRowItem {
        FileRowItem {
            id: -1,
            path: SharedString::default(),
            size_text: SharedString::from("..."),
            mtime_utc: SharedString::from("-"),
            status_label: SharedString::from("加载中"),
            tag_label: SharedString::from("-"),
            is_anomalous: false,
            part_badge: SharedString::default(),
            part_tone: 0,
            source_badge: SharedString::default(),
            is_group_start: false,
            tree_branch: SharedString::default(),
            file_name: SharedString::from("正在异步加载…"),
            parent_crumb: SharedString::from("后台读取索引页"),
            origin_badge: SharedString::default(),
            origin_is_warn: false,
        }
    }
}

impl Model for AsyncFileListModel {
    type Data = FileRowItem;

    fn row_count(&self) -> usize {
        self.inner.lock().unwrap().total_rows
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let mut g = self.inner.lock().unwrap();
        if row >= g.total_rows {
            return None;
        }
        let page_idx = row / UI_PAGE_ROWS;
        let in_page = row % UI_PAGE_ROWS;
        let gen = g.generation;
        let total_rows = g.total_rows;

        if let Some(item) = g.pages.get(page_idx).and_then(|p| p.get(in_page)).cloned() {
            // Proactive adjacent page prefetching off UI thread
            if let Some(tx) = g.page_tx.clone() {
                if in_page >= UI_PAGE_ROWS.saturating_sub(32) {
                    let next_p = page_idx + 1;
                    if next_p * UI_PAGE_ROWS < total_rows
                        && !g.pages.contains(next_p)
                        && g.inflight.insert(next_p)
                    {
                        let _ = tx.send(FilePageReq {
                            gen,
                            page_idx: next_p,
                            is_prefetch: true,
                        });
                    }
                } else if in_page < 32 && page_idx > 0 {
                    let prev_p = page_idx - 1;
                    if !g.pages.contains(prev_p) && g.inflight.insert(prev_p) {
                        let _ = tx.send(FilePageReq {
                            gen,
                            page_idx: prev_p,
                            is_prefetch: true,
                        });
                    }
                }
            }
            return Some(item);
        }

        // Cache miss: NEVER run SQLite on UI thread; queue async load + return instant placeholder
        if let Some(tx) = g.page_tx.clone() {
            if g.inflight.insert(page_idx) {
                let _ = tx.send(FilePageReq {
                    gen,
                    page_idx,
                    is_prefetch: false,
                });
            }
        }
        Some(Self::placeholder_row())
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct TimelineModelInner {
    generation: u64,
    total_rows: usize,
    pages: LruPageCache<TimelineRowItem>,
    inflight: HashSet<usize>,
    page_tx: Option<mpsc::Sender<TimelinePageReq>>,
}

/// Zero UI-thread I/O virtual-scrolling Slint `Model` for `StageFiles` Super Timeline.
pub struct AsyncTimelineModel {
    inner: Mutex<TimelineModelInner>,
    notify: ModelNotify,
}

impl AsyncTimelineModel {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(TimelineModelInner {
                generation: 0,
                total_rows: 0,
                pages: LruPageCache::new(UI_PAGE_LRU_CAP),
                inflight: HashSet::new(),
                page_tx: None,
            }),
            notify: ModelNotify::default(),
        }
    }

    pub fn attach_page_sender(&self, tx: Option<mpsc::Sender<TimelinePageReq>>) {
        let mut g = self.inner.lock().unwrap();
        g.page_tx = tx;
        if g.page_tx.is_none() {
            g.total_rows = 0;
            g.pages.clear();
            g.inflight.clear();
        }
        drop(g);
        self.notify.reset();
    }

    pub fn apply_snapshot(&self, gen: u64, total_rows: usize, page0: Vec<TimelineRowItem>) {
        {
            let mut g = self.inner.lock().unwrap();
            g.generation = gen;
            g.total_rows = total_rows;
            g.pages.clear();
            g.inflight.clear();
            if !page0.is_empty() {
                g.pages.put(0, page0);
            }
        }
        self.notify.reset();
    }

    pub fn update_total_rows(&self, gen: u64, exact_total: usize) {
        let delta = {
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen || g.total_rows == exact_total {
                return;
            }
            let prev = g.total_rows;
            g.total_rows = exact_total;
            (prev, exact_total)
        };
        if delta.1 > delta.0 {
            self.notify.row_added(delta.0, delta.1 - delta.0);
        } else {
            self.notify.row_removed(delta.1, delta.0 - delta.1);
        }
    }

    pub fn install_page(&self, gen: u64, page_idx: usize, rows: Vec<TimelineRowItem>) {
        let count = {
            let mut g = self.inner.lock().unwrap();
            if g.generation != gen {
                return;
            }
            g.inflight.remove(&page_idx);
            let n = rows.len();
            if n == 0 {
                return;
            }
            g.pages.put(page_idx, rows);
            n
        };
        let base = page_idx * UI_PAGE_ROWS;
        for offset in 0..count {
            self.notify.row_changed(base + offset);
        }
    }

    fn placeholder_row() -> TimelineRowItem {
        TimelineRowItem {
            id: -1,
            file_id: -1,
            timestamp_utc: SharedString::from("..."),
            source: SharedString::from("-"),
            macb: SharedString::from("...."),
            subject: SharedString::from("正在异步加载时间线页…"),
            event_type: SharedString::default(),
            detail: SharedString::default(),
            is_suspect: false,
        }
    }
}

impl Model for AsyncTimelineModel {
    type Data = TimelineRowItem;

    fn row_count(&self) -> usize {
        self.inner.lock().unwrap().total_rows
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let mut g = self.inner.lock().unwrap();
        if row >= g.total_rows {
            return None;
        }
        let page_idx = row / UI_PAGE_ROWS;
        let in_page = row % UI_PAGE_ROWS;
        let gen = g.generation;
        let total_rows = g.total_rows;

        if let Some(item) = g.pages.get(page_idx).and_then(|p| p.get(in_page)).cloned() {
            if let Some(tx) = g.page_tx.clone() {
                if in_page >= UI_PAGE_ROWS.saturating_sub(32) {
                    let next_p = page_idx + 1;
                    if next_p * UI_PAGE_ROWS < total_rows
                        && !g.pages.contains(next_p)
                        && g.inflight.insert(next_p)
                    {
                        let _ = tx.send(TimelinePageReq {
                            gen,
                            page_idx: next_p,
                            is_prefetch: true,
                        });
                    }
                } else if in_page < 32 && page_idx > 0 {
                    let prev_p = page_idx - 1;
                    if !g.pages.contains(prev_p) && g.inflight.insert(prev_p) {
                        let _ = tx.send(TimelinePageReq {
                            gen,
                            page_idx: prev_p,
                            is_prefetch: true,
                        });
                    }
                }
            }
            return Some(item);
        }

        if let Some(tx) = g.page_tx.clone() {
            if g.inflight.insert(page_idx) {
                let _ = tx.send(TimelinePageReq {
                    gen,
                    page_idx,
                    is_prefetch: false,
                });
            }
        }
        Some(Self::placeholder_row())
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn format_parent_crumb_light(f: &FileListRow, multi_partition: bool) -> String {
    let dir_human = if f.parent_dir.trim().is_empty() || f.parent_dir == "/" {
        "根目录 /".to_string()
    } else if let Some(short) = shorten_recycle_dir(&f.parent_dir) {
        let rid = short.rsplit('-').next().unwrap_or("");
        format!("{short} (回收站 SID-{rid})")
    } else {
        f.parent_dir.clone()
    };

    if multi_partition || f.partition_index > 0 {
        format!(
            "分区{} ({} · #{}) › {}",
            f.partition_index.max(1),
            f.fs_kind,
            f.part_start_sector,
            dir_human
        )
    } else if !f.fs_kind.is_empty() {
        format!("{} (#{}) › {}", f.fs_kind, f.part_start_sector, dir_human)
    } else {
        dir_human
    }
}

fn compute_origin_badge_light(f: &FileListRow) -> (String, bool) {
    if let Some(orig) = f
        .recycle_orig_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let role = if f.name.starts_with("$I") {
            " · $I元数据"
        } else if f.name.starts_with("$R") {
            " · $R数据体"
        } else {
            ""
        };
        return (format!("← 原路径: {orig}{role}"), false);
    }
    if f.recoverability_state.starts_with("IndexSlack") {
        return ("$I30索引残留 · 无数据体".to_string(), true);
    }
    if f.is_ads {
        let stream = f
            .ads_stream_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!(":{s}"))
            .unwrap_or_default();
        return (format!("ADS备用流{stream}"), true);
    }
    if f.recoverability_state == "Overwritten" {
        return ("簇已覆写 (0%)".to_string(), true);
    }
    if f.recoverability_state == "PartialReallocated" {
        return (format!("部分覆写 ({}%有效)", f.integrity_pct), true);
    }
    if f.is_deleted && f.size == 0 {
        return ("空目录项".to_string(), false);
    }
    (String::new(), false)
}

pub(crate) fn format_utc_str_with_tz(utc_str: &str, tz_override_secs: Option<i32>) -> String {
    let Some(offset_secs) = tz_override_secs else {
        return utc_str.to_string();
    };
    let trimmed = utc_str.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return utc_str.to_string();
    }
    if let Some(offset) = chrono::FixedOffset::east_opt(offset_secs) {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
            return naive
                .and_utc()
                .with_timezone(&offset)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
        }
    }
    utc_str.to_string()
}

#[cfg(test)]
mod tz_str_tests {
    use super::format_utc_str_with_tz;

    #[test]
    fn utc_string_shifts_only_when_override_is_set() {
        assert_eq!(
            format_utc_str_with_tz("2026-11-24 08:30:00", None),
            "2026-11-24 08:30:00"
        );
        assert_eq!(
            format_utc_str_with_tz("2026-11-24 08:30:00", Some(8 * 3600)),
            "2026-11-24 16:30:00"
        );
        assert_eq!(format_utc_str_with_tz("-", Some(8 * 3600)), "-");
    }
}

fn list_row_to_ui_item(
    f: &FileListRow,
    is_group_start: bool,
    tree_branch: &str,
    multi_partition: bool,
    multi_source: bool,
    tz_override_secs: Option<i32>,
) -> FileRowItem {
    let disp_part = f.partition_index.max(1);
    let (part_badge, part_tone) = if multi_partition || f.partition_index > 0 {
        let tone = match disp_part {
            1 => 1,
            2 => 2,
            _ => 3,
        };
        (format!("P{disp_part}·{}", f.fs_kind), tone)
    } else {
        (f.fs_kind.clone(), 0)
    };
    let file_name = if f.name.trim().is_empty() {
        f.path.as_str()
    } else {
        f.name.as_str()
    };
    let (origin_badge, origin_is_warn) = compute_origin_badge_light(f);
    let source_badge = if multi_source && !f.source_id.is_empty() {
        SharedString::from(&f.source_id)
    } else {
        SharedString::default()
    };

    FileRowItem {
        id: f.id as i32,
        path: SharedString::from(&f.path),
        size_text: SharedString::from(format_human_bytes(f.size)),
        mtime_utc: SharedString::from(format_utc_str_with_tz(&f.mtime_utc, tz_override_secs)),
        status_label: SharedString::from(&f.status_label),
        tag_label: SharedString::from(f.tag.short_label()),
        is_anomalous: f.is_deleted || f.is_hidden || f.is_ads || f.sig_mismatch || f.has_iocs(),
        part_badge: SharedString::from(part_badge),
        part_tone,
        source_badge,
        is_group_start,
        tree_branch: SharedString::from(tree_branch),
        file_name: SharedString::from(file_name),
        parent_crumb: SharedString::from(format_parent_crumb_light(f, multi_partition)),
        origin_badge: SharedString::from(truncate_ui_chars(&origin_badge, 26)),
        origin_is_warn,
    }
}

/// Formats a fetched page slice (optionally padded with 1 preceding row and/or 1 trailing row)
/// into UI `FileRowItem`s with exact cross-page `Hierarchy` grouping and tree branch glyphs.
fn format_file_page_with_boundaries(
    rows: &[FileListRow],
    has_prev_pad: bool,
    page_cap: usize,
    sort_by: FileSortBy,
    multi_partition: bool,
    multi_source: bool,
    tz_override_secs: Option<i32>,
) -> Vec<FileRowItem> {
    let start = usize::from(has_prev_pad);
    if start >= rows.len() {
        return Vec::new();
    }
    let end = (start + page_cap).min(rows.len());
    let mut out = Vec::with_capacity(end - start);
    let is_hier = sort_by == FileSortBy::Hierarchy;

    for i in start..end {
        let entry = &rows[i];
        if is_hier {
            let prev = if i > 0 { Some(&rows[i - 1]) } else { None };
            let next = rows.get(i + 1);
            let is_group_start = match prev {
                Some(p) => {
                    p.source_id != entry.source_id
                        || p.partition_index != entry.partition_index
                        || p.parent_dir != entry.parent_dir
                }
                None => true,
            };
            let tree_branch = match next {
                Some(n)
                    if n.source_id == entry.source_id
                        && n.partition_index == entry.partition_index
                        && n.parent_dir == entry.parent_dir =>
                {
                    "├─"
                }
                _ => "└─",
            };
            out.push(list_row_to_ui_item(
                entry,
                is_group_start,
                tree_branch,
                multi_partition,
                multi_source,
                tz_override_secs,
            ));
        } else {
            out.push(list_row_to_ui_item(
                entry,
                false,
                "",
                multi_partition,
                multi_source,
                tz_override_secs,
            ));
        }
    }
    out
}

fn format_timeline_rows(events: &[TimelineEvent], tz_override_secs: Option<i32>) -> Vec<TimelineRowItem> {
    events
        .iter()
        .map(|ev| TimelineRowItem {
            id: ev.id as i32,
            file_id: ev.file_id.map(|id| id as i32).unwrap_or(-1),
            timestamp_utc: SharedString::from(format_epoch_with_tz(
                ev.epoch_millis,
                tz_override_secs,
                &ev.timestamp_utc,
            )),
            source: SharedString::from(timeline_source_short(ev.source)),
            macb: SharedString::from(&ev.macb_flags),
            subject: SharedString::from(&ev.path_or_subject),
            event_type: SharedString::from(&ev.event_type),
            detail: SharedString::from(&ev.detail),
            is_suspect: ev.is_timestomp_suspect,
        })
        .collect()
}

struct ActiveFileQueryState {
    generation: u64,
    filter: FileQueryFilter,
    multi_partition: bool,
    multi_source: bool,
    tz_override_secs: Option<i32>,
    matched_ids: Option<Arc<Vec<u32>>>,
    anchors: BTreeMap<usize, usize>,
}

struct ActiveTimelineQueryState {
    generation: u64,
    filter: TimelineQueryFilter,
    tz_override_secs: Option<i32>,
    anchors: BTreeMap<usize, (i64, u64)>,
}

struct FileSearchTask {
    gen: u64,
    filter: FileQueryFilter,
    multi_partition: bool,
    multi_source: bool,
    tz_override_secs: Option<i32>,
    clear_selection: bool,
}

enum TimelineWorkerCmd {
    LoadBursts,
    Search {
        gen: u64,
        filter: TimelineQueryFilter,
        tz_override_secs: Option<i32>,
    },
    FetchPage(TimelinePageReq),
}

pub struct WindowPreviewPayload {
    pub strings_text: String,
    pub has_vis: bool,
    pub hex_text: String,
    pub raw_bytes: Vec<u8>,
    pub clamped_off: u64,
    pub byte_end: u64,
    pub entry_size: u64,
    pub has_extents: bool,
}

pub struct DetailBundlePayload {
    pub entry: Option<ForensicFileEntry>,
    pub annotations: Vec<FileAnnotation>,
    pub window: Option<WindowPreviewPayload>,
}

enum DetailWorkerCmd {
    LoadDetail {
        gen: u64,
        file_id: usize,
        dev: Option<Arc<dyn VirtualBlockDevice>>,
        encoding: TextEncoding,
    },
    LoadWindow {
        gen: u64,
        entry: ForensicFileEntry,
        dev: Option<Arc<dyn VirtualBlockDevice>>,
        offset: u64,
        encoding: TextEncoding,
    },
}

fn read_window_via_pool_or_dev(
    case_dir: &Path,
    pool: Option<&DevicePool>,
    source: Option<&SourceEvidenceMeta>,
    dev: Option<&Arc<dyn VirtualBlockDevice>>,
    entry: &ForensicFileEntry,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    if let (Some(p), Some(src)) = (pool, source) {
        return read_source_entry_window(case_dir, p, src, entry, offset, len);
    }
    if let Some(d) = dev {
        return read_entry_window(d.as_ref(), entry, offset, len);
    }
    Err("只读证据句柄未就绪".to_string())
}

fn compute_window_preview_off_thread(
    case_dir: &Path,
    entry: &ForensicFileEntry,
    pool: Option<&DevicePool>,
    source: Option<&SourceEvidenceMeta>,
    dev: Option<&Arc<dyn VirtualBlockDevice>>,
    offset: u64,
    encoding: TextEncoding,
) -> WindowPreviewPayload {
    let clamped_off = if entry.size == 0 {
        0
    } else {
        offset.min(entry.size.saturating_sub(1))
    };

    let (strings_text, has_vis, hex_text, byte_end, raw_bytes) = if entry.size == 0 {
        let (s, hv) = extract_strings_window(&[]);
        (s, hv, format_hex_window(&[], 0), 0u64, Vec::new())
    } else if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        (
            entry.strings_preview.clone(),
            entry.has_visible_strings,
            format_hex_window(&[], 0),
            entry.size.min(4096),
            Vec::new(),
        )
    } else if encoding == TextEncoding::Auto
        && clamped_off == 0
        && (entry.header_hex_16.starts_with("D0 CF 11 E0")
            || entry.header_hex_16.starts_with("50 4B 03 04"))
        && !entry.strings_preview.trim().is_empty()
    {
        let hex_bytes = read_window_via_pool_or_dev(case_dir, pool, source, dev, entry, 0, 4096)
            .unwrap_or_default();
        (
            entry.strings_preview.clone(),
            true,
            format_hex_window(&hex_bytes, 0),
            entry.size.min(4096),
            hex_bytes,
        )
    } else if entry.extent_blob.is_empty() {
        (
            entry.strings_preview.clone(),
            entry.has_visible_strings,
            format_hex_window(&[], 0),
            entry.size.min(4096),
            Vec::new(),
        )
    } else if source.is_some() || dev.is_some() {
        match read_window_via_pool_or_dev(case_dir, pool, source, dev, entry, clamped_off, 4096) {
            Ok(bytes) => {
                let (s, hv) = if encoding != TextEncoding::Auto {
                    decode_bytes_with_encoding(&bytes, encoding)
                } else {
                    extract_strings_window(&bytes)
                };
                let h = format_hex_window(&bytes, clamped_off);
                let end = clamped_off.saturating_add(bytes.len() as u64);
                (s, hv, h, end, bytes)
            }
            Err(err) => (
                format!("读取窗口失败: {err}"),
                false,
                format_hex_window(&[], clamped_off),
                clamped_off,
                Vec::new(),
            ),
        }
    } else {
        (
            entry.strings_preview.clone(),
            entry.has_visible_strings,
            format_hex_window(&[], 0),
            entry.size.min(4096),
            Vec::new(),
        )
    };

    WindowPreviewPayload {
        strings_text,
        has_vis,
        hex_text,
        raw_bytes,
        clamped_off,
        byte_end,
        entry_size: entry.size,
        has_extents: !entry.extent_blob.is_empty(),
    }
}

fn format_count_status(count: usize, capped: bool, searching: bool) -> String {
    let base = if capped {
        format!("{count}+ 项")
    } else {
        format!("{count} 项")
    };
    if searching {
        format!("{base} · 检索正文…")
    } else {
        base
    }
}

/// Persistent per-case multi-worker read runtime owning warm read-only SQLite connections,
/// generation-tagged `InterruptHandle`s, and the background `HotFileIndex`.
pub struct CaseQueryRuntime {
    alive: Arc<AtomicBool>,
    hot_load_gen: Arc<AtomicU64>,
    file_search_gen: Arc<AtomicU64>,
    file_search_interrupt: Arc<Mutex<(u64, Option<InterruptHandle>)>>,
    hot_index: Arc<Mutex<Option<Arc<HotFileIndex>>>>,
    hot_ready: Arc<AtomicBool>,
    file_search_tx: mpsc::Sender<FileSearchTask>,
    file_page_tx: mpsc::Sender<FilePageReq>,

    tl_search_gen: Arc<AtomicU64>,
    tl_search_interrupt: Arc<Mutex<(u64, Option<InterruptHandle>)>>,
    tl_cmd_tx: mpsc::Sender<TimelineWorkerCmd>,
    tl_page_tx: mpsc::Sender<TimelinePageReq>,

    detail_gen: Arc<AtomicU64>,
    detail_tx: mpsc::Sender<DetailWorkerCmd>,
}

impl CaseQueryRuntime {
    pub fn start(
        case_dir: PathBuf,
        win_weak: Weak<MainWindow>,
        state_rc: Arc<Mutex<AppState>>,
    ) -> Self {
        let alive = Arc::new(AtomicBool::new(true));
        let hot_load_gen = Arc::new(AtomicU64::new(1));
        let file_search_gen = Arc::new(AtomicU64::new(0));
        let file_search_interrupt: Arc<Mutex<(u64, Option<InterruptHandle>)>> =
            Arc::new(Mutex::new((0, None)));
        let hot_index: Arc<Mutex<Option<Arc<HotFileIndex>>>> = Arc::new(Mutex::new(None));
        let hot_ready = Arc::new(AtomicBool::new(false));
        let active_file_query = Arc::new(Mutex::new(ActiveFileQueryState {
            generation: 0,
            filter: FileQueryFilter::default(),
            multi_partition: false,
            multi_source: false,
            tz_override_secs: None,
            matched_ids: None,
            anchors: BTreeMap::new(),
        }));

        let tl_search_gen = Arc::new(AtomicU64::new(0));
        let tl_search_interrupt: Arc<Mutex<(u64, Option<InterruptHandle>)>> =
            Arc::new(Mutex::new((0, None)));
        let active_tl_query = Arc::new(Mutex::new(ActiveTimelineQueryState {
            generation: 0,
            filter: TimelineQueryFilter::default(),
            tz_override_secs: None,
            anchors: BTreeMap::new(),
        }));

        let detail_gen = Arc::new(AtomicU64::new(0));

        // Background one-shot loader for HotFileIndex (does not block Worker 1 startup searches)
        {
            let cdir = case_dir.clone();
            let hot_slot = Arc::clone(&hot_index);
            let ready_flag = Arc::clone(&hot_ready);
            let alive_flag = Arc::clone(&alive);
            let load_gen = Arc::clone(&hot_load_gen);
            std::thread::spawn(move || {
                if !alive_flag.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(conn) = open_read_connection_at(&cdir) else {
                    return;
                };
                if !alive_flag.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(Some(idx)) = HotFileIndex::load_from_conn(&conn, Some((&load_gen, 1))) {
                    if alive_flag.load(Ordering::Relaxed) {
                        *hot_slot.lock().unwrap() = Some(Arc::new(idx));
                        ready_flag.store(true, Ordering::Release);
                    }
                }
            });
        }

        // Worker 1: File Search & Filter Worker (persistent warm read-only connection)
        let (file_search_tx, file_search_rx) = mpsc::channel::<FileSearchTask>();
        {
            let cdir = case_dir.clone();
            let weak = win_weak.clone();
            let st_rc = Arc::clone(&state_rc);
            let alive_f = Arc::clone(&alive);
            let gen_atom = Arc::clone(&file_search_gen);
            let int_slot = Arc::clone(&file_search_interrupt);
            let hot_slot = Arc::clone(&hot_index);
            let active_q = Arc::clone(&active_file_query);

            std::thread::spawn(move || {
                let mut conn_opt = open_read_connection_at(&cdir).ok();
                let mut prefix_cache = PrefixSearchCache::default();

                while let Ok(mut task) = file_search_rx.recv() {
                    // Coalesce queued burst searches -> keep only newest
                    while let Ok(newer) = file_search_rx.try_recv() {
                        task = newer;
                    }
                    if !alive_f.load(Ordering::Relaxed) {
                        break;
                    }
                    if gen_atom.load(Ordering::SeqCst) != task.gen {
                        continue;
                    }
                    if conn_opt.is_none() {
                        conn_opt = open_read_connection_at(&cdir).ok();
                    }
                    let Some(conn) = conn_opt.as_ref() else {
                        continue;
                    };

                    let hot_opt = hot_slot.lock().unwrap().clone();
                    let gen = task.gen;
                    let multi = task.multi_partition;
                    let multi_src = task.multi_source;
                    let has_query = !task.filter.search_query.trim().is_empty();

                    if let Some(hot) = hot_opt {
                        // === Path A: HotFileIndex Stage-1 (< 5 ms RAM metadata) + Stage-2 (FTS5/body) ===
                        let Some(stage1) = hot.search_metadata(
                            &task.filter,
                            &mut prefix_cache,
                            Some((&gen_atom, gen)),
                        ) else {
                            continue;
                        };
                        if gen_atom.load(Ordering::SeqCst) != gen {
                            continue;
                        }

                        let total1 = stage1.matched_ids.len();
                        let take_n = (UI_PAGE_ROWS + 1).min(total1);
                        let raw_page0 = query_file_list_rows_by_ids_on_conn(
                            conn,
                            &stage1.matched_ids[..take_n],
                        )
                        .unwrap_or_default();
                        let page0_items = format_file_page_with_boundaries(
                            &raw_page0,
                            false,
                            UI_PAGE_ROWS,
                            task.filter.sort_by,
                            multi,
                            multi_src,
                            task.tz_override_secs,
                        );

                        {
                            let mut aq = active_q.lock().unwrap();
                            aq.generation = gen;
                            aq.filter = task.filter.clone();
                            aq.multi_partition = multi;
                            aq.multi_source = multi_src;
                            aq.tz_override_secs = task.tz_override_secs;
                            aq.matched_ids = Some(Arc::clone(&stage1.matched_ids));
                            aq.anchors.clear();
                        }

                        if gen_atom.load(Ordering::SeqCst) != gen {
                            continue;
                        }
                        let status1 = format_count_status(total1, false, has_query);
                        {
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let st_ui = Arc::clone(&st_rc);
                            let gen_check = Arc::clone(&gen_atom);
                            let clear_sel = task.clear_selection;
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                if let Some(m) = ui
                                    .get_file_rows()
                                    .as_any()
                                    .downcast_ref::<AsyncFileListModel>()
                                {
                                    m.apply_snapshot(gen, total1, page0_items);
                                }
                                ui.set_file_list_status(SharedString::from(status1));
                                if clear_sel {
                                    let mut st = st_ui.lock().unwrap();
                                    st.selected_entry = None;
                                    st.preview_offset = 0;
                                    crate::clear_file_detail_ui(&ui);
                                }
                            });
                        }

                        // Stage 2: interruptible FTS5 / body & IOC search (only when query non-empty)
                        if has_query {
                            let ih = conn.get_interrupt_handle();
                            {
                                let mut ig = int_slot.lock().unwrap();
                                if gen_atom.load(Ordering::SeqCst) != gen {
                                    continue;
                                }
                                *ig = (gen, Some(ih));
                            }
                            let extra_res = query_stage2_body_match_ids_on_conn(
                                conn,
                                &task.filter,
                                STAGE2_MAX_IDS,
                            );
                            {
                                let mut ig = int_slot.lock().unwrap();
                                if ig.0 == gen {
                                    ig.1 = None;
                                }
                            }
                            if gen_atom.load(Ordering::SeqCst) != gen {
                                continue;
                            }

                            let merged_opt = extra_res.ok().and_then(|extra_ids| {
                                hot.merge_stage2_file_ids(
                                    &task.filter,
                                    &stage1.matched_rows,
                                    &extra_ids,
                                )
                            });

                            if let Some(merged_ids) = merged_opt {
                                let total2 = merged_ids.len();
                                let take2 = (UI_PAGE_ROWS + 1).min(total2);
                                let raw2 = query_file_list_rows_by_ids_on_conn(
                                    conn,
                                    &merged_ids[..take2],
                                )
                                .unwrap_or_default();
                                let items2 = format_file_page_with_boundaries(
                                    &raw2,
                                    false,
                                    UI_PAGE_ROWS,
                                    task.filter.sort_by,
                                    multi,
                                    multi_src,
                                    task.tz_override_secs,
                                );
                                {
                                    let mut aq = active_q.lock().unwrap();
                                    if aq.generation == gen {
                                        aq.matched_ids = Some(merged_ids);
                                    }
                                }
                                let status2 = format_count_status(total2, false, false);
                                let weak_ui = weak.clone();
                                let cdir_ui = cdir.clone();
                                let gen_check = Arc::clone(&gen_atom);
                                let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                    if gen_check.load(Ordering::SeqCst) != gen
                                        || !showing_case(&ui, &cdir_ui)
                                    {
                                        return;
                                    }
                                    if let Some(m) = ui
                                        .get_file_rows()
                                        .as_any()
                                        .downcast_ref::<AsyncFileListModel>()
                                    {
                                        m.apply_snapshot(gen, total2, items2);
                                    }
                                    ui.set_file_list_status(SharedString::from(status2));
                                });
                            } else {
                                // Stage 2 added 0 new rows -> only clear the "检索正文…" indicator
                                let status_done = format_count_status(total1, false, false);
                                let weak_ui = weak.clone();
                                let cdir_ui = cdir.clone();
                                let gen_check = Arc::clone(&gen_atom);
                                let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                    if gen_check.load(Ordering::SeqCst) != gen
                                        || !showing_case(&ui, &cdir_ui)
                                    {
                                        return;
                                    }
                                    ui.set_file_list_status(SharedString::from(status_done));
                                });
                            }
                        }
                    } else {
                        // === Path B: Out-of-Core Warm SQLite (Phase 1 instant page0 + capped count -> Phase 2 exact count) ===
                        let ih = conn.get_interrupt_handle();
                        {
                            let mut ig = int_slot.lock().unwrap();
                            if gen_atom.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            *ig = (gen, Some(ih));
                        }

                        // Phase 1: page0 FIRST (narrow 20-col projection), then fast capped count!
                        let page0_res = query_file_list_rows_on_conn(
                            conn,
                            &task.filter,
                            0,
                            UI_PAGE_ROWS + 1,
                            None,
                        );
                        if gen_atom.load(Ordering::SeqCst) != gen {
                            let mut ig = int_slot.lock().unwrap();
                            if ig.0 == gen {
                                ig.1 = None;
                            }
                            continue;
                        }
                        let capped_res = if let Ok(ref p0) = page0_res {
                            if p0.len() <= UI_PAGE_ROWS {
                                // Result fits entirely on page 0 -> exact count already known with ZERO extra SQL!
                                Ok((p0.len(), false))
                            } else {
                                query_files_count_capped_on_conn(
                                    conn,
                                    &task.filter,
                                    CAPPED_COUNT_LIMIT,
                                )
                            }
                        } else {
                            Err(String::new())
                        };

                        if gen_atom.load(Ordering::SeqCst) != gen {
                            let mut ig = int_slot.lock().unwrap();
                            if ig.0 == gen {
                                ig.1 = None;
                            }
                            continue;
                        }

                        let mut need_exact_count = false;
                        if let (Ok(raw_p0), Ok((capped_total, is_capped))) = (page0_res, capped_res)
                        {
                            need_exact_count = is_capped;
                            let items0 = format_file_page_with_boundaries(
                                &raw_p0,
                                false,
                                UI_PAGE_ROWS,
                                task.filter.sort_by,
                                multi,
                                multi_src,
                                task.tz_override_secs,
                            );
                            {
                                let mut aq = active_q.lock().unwrap();
                                aq.generation = gen;
                                aq.filter = task.filter.clone();
                                aq.multi_partition = multi;
                                aq.multi_source = multi_src;
                                aq.tz_override_secs = task.tz_override_secs;
                                aq.matched_ids = None;
                                aq.anchors.clear();
                            }
                            let status1 = format_count_status(capped_total, is_capped, false);
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let st_ui = Arc::clone(&st_rc);
                            let gen_check = Arc::clone(&gen_atom);
                            let clear_sel = task.clear_selection;
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                if let Some(m) = ui
                                    .get_file_rows()
                                    .as_any()
                                    .downcast_ref::<AsyncFileListModel>()
                                {
                                    m.apply_snapshot(gen, capped_total, items0);
                                }
                                ui.set_file_list_status(SharedString::from(status1));
                                if clear_sel {
                                    let mut st = st_ui.lock().unwrap();
                                    st.selected_entry = None;
                                    st.preview_offset = 0;
                                    crate::clear_file_detail_ui(&ui);
                                }
                            });
                        }

                        // Phase 2: Async exact count (only when > CAPPED_COUNT_LIMIT)
                        if need_exact_count && gen_atom.load(Ordering::SeqCst) == gen {
                            if let Ok(exact_total) = query_files_count_on_conn(conn, &task.filter) {
                                if gen_atom.load(Ordering::SeqCst) == gen {
                                    let status_exact =
                                        format_count_status(exact_total, false, false);
                                    let weak_ui = weak.clone();
                                    let cdir_ui = cdir.clone();
                                    let gen_check = Arc::clone(&gen_atom);
                                    let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                        if gen_check.load(Ordering::SeqCst) != gen
                                            || !showing_case(&ui, &cdir_ui)
                                        {
                                            return;
                                        }
                                        if let Some(m) = ui
                                            .get_file_rows()
                                            .as_any()
                                            .downcast_ref::<AsyncFileListModel>()
                                        {
                                            m.update_total_rows(gen, exact_total);
                                        }
                                        ui.set_file_list_status(SharedString::from(status_exact));
                                    });
                                }
                            }
                        }

                        {
                            let mut ig = int_slot.lock().unwrap();
                            if ig.0 == gen {
                                ig.1 = None;
                            }
                        }
                    }
                }
            });
        }

        // Worker 2: File Page Prefetch Worker (persistent warm read-only connection)
        let (file_page_tx, file_page_rx) = mpsc::channel::<FilePageReq>();
        {
            let cdir = case_dir.clone();
            let weak = win_weak.clone();
            let alive_f = Arc::clone(&alive);
            let gen_atom = Arc::clone(&file_search_gen);
            let active_q = Arc::clone(&active_file_query);

            std::thread::spawn(move || {
                let mut conn_opt = open_read_connection_at(&cdir).ok();
                while let Ok(first) = file_page_rx.recv() {
                    if !alive_f.load(Ordering::Relaxed) {
                        break;
                    }
                    // Coalesce burst scroll requests; keep at most last 4 visible pages (LIFO priority)
                    let mut batch = vec![first];
                    while let Ok(more) = file_page_rx.try_recv() {
                        batch.push(more);
                    }
                    let cur_gen = gen_atom.load(Ordering::SeqCst);
                    let mut ordered: Vec<FilePageReq> = Vec::new();
                    let mut seen = HashSet::new();
                    for req in batch.into_iter().rev() {
                        if req.gen != cur_gen {
                            continue;
                        }
                        if seen.insert(req.page_idx) {
                            ordered.push(req);
                            if ordered.len() >= 4 {
                                break;
                            }
                        }
                    }
                    // Serve non-prefetch (visible) pages before prefetch pages
                    ordered.sort_by_key(|r| r.is_prefetch);

                    if conn_opt.is_none() {
                        conn_opt = open_read_connection_at(&cdir).ok();
                    }
                    let Some(conn) = conn_opt.as_ref() else {
                        continue;
                    };

                    for req in ordered {
                        if !alive_f.load(Ordering::Relaxed)
                            || gen_atom.load(Ordering::SeqCst) != req.gen
                        {
                            break;
                        }
                        let (filter, multi, multi_src, tz_override, matched_ids_opt, anchor_start) = {
                            let aq = active_q.lock().unwrap();
                            if aq.generation != req.gen {
                                continue;
                            }
                            let pstart = req.page_idx * UI_PAGE_ROWS;
                            let fetch_start = pstart.saturating_sub(1);
                            let anc = aq
                                .anchors
                                .range(..fetch_start)
                                .next_back()
                                .map(|(&r, &id)| (r, id));
                            (
                                aq.filter.clone(),
                                aq.multi_partition,
                                aq.multi_source,
                                aq.tz_override_secs,
                                aq.matched_ids.clone(),
                                anc,
                            )
                        };

                        let page_start = req.page_idx * UI_PAGE_ROWS;
                        let has_prev_pad = page_start > 0;
                        let fetch_start = page_start.saturating_sub(1);
                        let fetch_limit = UI_PAGE_ROWS + usize::from(has_prev_pad) + 1;

                        let rows_opt = if let Some(ids) = matched_ids_opt {
                            if page_start >= ids.len() {
                                None
                            } else {
                                let end = (fetch_start + fetch_limit).min(ids.len());
                                query_file_list_rows_by_ids_on_conn(conn, &ids[fetch_start..end])
                                    .ok()
                            }
                        } else {
                            // Out-of-core sparse keyset anchor stepping on background thread
                            let mut anchor_row_opt = anchor_start.map(|(r, _)| r);
                            let mut anchor_id = anchor_start.map(|(_, id)| id);
                            let mut cancelled = false;
                            loop {
                                if gen_atom.load(Ordering::SeqCst) != req.gen {
                                    cancelled = true;
                                    break;
                                }
                                let base_row = anchor_row_opt.map(|r| r + 1).unwrap_or(0);
                                let gap = fetch_start.saturating_sub(base_row);
                                if gap < UI_ANCHOR_STRIDE {
                                    break;
                                }
                                let step_off = UI_ANCHOR_STRIDE - 1;
                                let next_anchor_row = base_row + step_off;
                                let Ok(Some(next_aid)) =
                                    query_anchor_id_on_conn(conn, &filter, step_off, anchor_id)
                                else {
                                    break;
                                };
                                {
                                    let mut aq = active_q.lock().unwrap();
                                    if aq.generation == req.gen {
                                        aq.anchors.insert(next_anchor_row, next_aid);
                                    }
                                }
                                anchor_row_opt = Some(next_anchor_row);
                                anchor_id = Some(next_aid);
                            }
                            if cancelled {
                                break;
                            }
                            let base_row = anchor_row_opt.map(|r| r + 1).unwrap_or(0);
                            let rel_off = fetch_start.saturating_sub(base_row);
                            let fetched = query_file_list_rows_on_conn(
                                conn,
                                &filter,
                                rel_off,
                                fetch_limit,
                                anchor_id,
                            )
                            .ok();
                            if let Some(ref list) = fetched {
                                if let Some(last) = list.last() {
                                    let last_idx = fetch_start + list.len() - 1;
                                    if (last_idx + 1) % UI_ANCHOR_STRIDE == 0 {
                                        let mut aq = active_q.lock().unwrap();
                                        if aq.generation == req.gen {
                                            aq.anchors.insert(last_idx, last.id);
                                        }
                                    }
                                }
                            }
                            fetched
                        };

                        if gen_atom.load(Ordering::SeqCst) != req.gen {
                            break;
                        }
                        if let Some(raw_rows) = rows_opt {
                            let items = format_file_page_with_boundaries(
                                &raw_rows,
                                has_prev_pad,
                                UI_PAGE_ROWS,
                                filter.sort_by,
                                multi,
                                multi_src,
                                tz_override,
                            );
                            if items.is_empty() {
                                continue;
                            }
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let gen_check = Arc::clone(&gen_atom);
                            let p_idx = req.page_idx;
                            let r_gen = req.gen;
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != r_gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                if let Some(m) = ui
                                    .get_file_rows()
                                    .as_any()
                                    .downcast_ref::<AsyncFileListModel>()
                                {
                                    m.install_page(r_gen, p_idx, items);
                                }
                            });
                        }
                    }
                }
            });
        }

        // Worker 3: Timeline Async Search, Burst Distribution & Paging Worker
        let (tl_cmd_tx, tl_cmd_rx) = mpsc::channel::<TimelineWorkerCmd>();
        let (tl_page_tx, tl_page_rx) = mpsc::channel::<TimelinePageReq>();
        {
            // Forward page requests into unified timeline worker channel
            let tx_fwd = tl_cmd_tx.clone();
            let alive_f = Arc::clone(&alive);
            std::thread::spawn(move || {
                while let Ok(req) = tl_page_rx.recv() {
                    if !alive_f.load(Ordering::Relaxed) {
                        break;
                    }
                    if tx_fwd.send(TimelineWorkerCmd::FetchPage(req)).is_err() {
                        break;
                    }
                }
            });
        }
        {
            let cdir = case_dir.clone();
            let weak = win_weak.clone();
            let st_rc = Arc::clone(&state_rc);
            let alive_f = Arc::clone(&alive);
            let gen_atom = Arc::clone(&tl_search_gen);
            let int_slot = Arc::clone(&tl_search_interrupt);
            let active_tl = Arc::clone(&active_tl_query);

            std::thread::spawn(move || {
                let mut conn_opt = open_read_connection_at(&cdir).ok();
                while let Ok(first) = tl_cmd_rx.recv() {
                    if !alive_f.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut cmds = vec![first];
                    while let Ok(more) = tl_cmd_rx.try_recv() {
                        cmds.push(more);
                    }
                    if conn_opt.is_none() {
                        conn_opt = open_read_connection_at(&cdir).ok();
                    }
                    let Some(conn) = conn_opt.as_ref() else {
                        continue;
                    };

                    // Separate bursts, keep only newest Search, and keep up to 4 newest FetchPage for current gen
                    let mut run_bursts = false;
                    let mut latest_search: Option<(u64, TimelineQueryFilter, Option<i32>)> = None;
                    let mut page_reqs: Vec<TimelinePageReq> = Vec::new();
                    for cmd in cmds {
                        match cmd {
                            TimelineWorkerCmd::LoadBursts => run_bursts = true,
                            TimelineWorkerCmd::Search {
                                gen,
                                filter,
                                tz_override_secs,
                            } => {
                                latest_search = Some((gen, filter, tz_override_secs));
                            }
                            TimelineWorkerCmd::FetchPage(r) => page_reqs.push(r),
                        }
                    }

                    if run_bursts && alive_f.load(Ordering::Relaxed) {
                        if let Ok((total_events, buckets)) = timeline_distribution_on_conn(conn, 60)
                        {
                            let anomaly_count =
                                buckets.iter().filter(|b| b.is_burst_anomaly).count();
                            let burst_summary = if total_events == 0 {
                                String::new()
                            } else if anomaly_count > 0 {
                                format!(
                                    "共 {} 事件 / {} 窗口 · 检测到 {} 处突发异常 (M >= 3.5)",
                                    total_events,
                                    buckets.len(),
                                    anomaly_count
                                )
                            } else {
                                format!("共 {} 事件 / {} 窗口 · 分布平稳", total_events, buckets.len())
                            };
                            let (burst_items, burst_ranges) =
                                select_display_bursts_with_ranges(&buckets);
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let st_ui = Arc::clone(&st_rc);
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if !showing_case(&ui, &cdir_ui) {
                                    return;
                                }
                                st_ui.lock().unwrap().timeline_bucket_ranges = burst_ranges;
                                ui.set_timeline_burst_summary(SharedString::from(burst_summary));
                                ui.set_timeline_bursts(ModelRc::new(VecModel::from(burst_items)));
                            });
                        }
                    }

                    if let Some((gen, filter, tz_override_secs)) = latest_search {
                        if gen_atom.load(Ordering::SeqCst) == gen {
                            let ih = conn.get_interrupt_handle();
                            {
                                let mut ig = int_slot.lock().unwrap();
                                if gen_atom.load(Ordering::SeqCst) != gen {
                                    continue;
                                }
                                *ig = (gen, Some(ih));
                            }

                            let page0_res = query_timeline_filtered_on_conn(
                                conn,
                                &filter,
                                0,
                                UI_PAGE_ROWS,
                                None,
                            );
                            if gen_atom.load(Ordering::SeqCst) != gen {
                                let mut ig = int_slot.lock().unwrap();
                                if ig.0 == gen {
                                    ig.1 = None;
                                }
                                continue;
                            }
                            let capped_res = if let Ok(ref p0) = page0_res {
                                if p0.len() < UI_PAGE_ROWS {
                                    Ok((p0.len(), false))
                                } else {
                                    query_timeline_count_capped_on_conn(
                                        conn,
                                        &filter,
                                        CAPPED_COUNT_LIMIT,
                                    )
                                }
                            } else {
                                Err(String::new())
                            };

                            let mut need_exact = false;
                            if gen_atom.load(Ordering::SeqCst) == gen {
                                if let (Ok(ev0), Ok((capped_n, is_capped))) =
                                    (page0_res, capped_res)
                                {
                                    need_exact = is_capped;
                                    let items0 = format_timeline_rows(&ev0, tz_override_secs);
                                    {
                                        let mut aq = active_tl.lock().unwrap();
                                        aq.generation = gen;
                                        aq.filter = filter.clone();
                                        aq.tz_override_secs = tz_override_secs;
                                        aq.anchors.clear();
                                    }
                                    let st_text = format_count_status(capped_n, is_capped, false);
                                    let weak_ui = weak.clone();
                                    let cdir_ui = cdir.clone();
                                    let gen_check = Arc::clone(&gen_atom);
                                    let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                        if gen_check.load(Ordering::SeqCst) != gen
                                            || !showing_case(&ui, &cdir_ui)
                                        {
                                            return;
                                        }
                                        if let Some(m) = ui
                                            .get_timeline_rows()
                                            .as_any()
                                            .downcast_ref::<AsyncTimelineModel>()
                                        {
                                            m.apply_snapshot(gen, capped_n, items0);
                                        }
                                        ui.set_timeline_status(SharedString::from(st_text));
                                    });
                                }
                            }

                            if need_exact && gen_atom.load(Ordering::SeqCst) == gen {
                                if let Ok(exact_n) = query_timeline_count_on_conn(conn, &filter) {
                                    if gen_atom.load(Ordering::SeqCst) == gen {
                                        let st_text = format_count_status(exact_n, false, false);
                                        let weak_ui = weak.clone();
                                        let cdir_ui = cdir.clone();
                                        let gen_check = Arc::clone(&gen_atom);
                                        let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                            if gen_check.load(Ordering::SeqCst) != gen
                                                || !showing_case(&ui, &cdir_ui)
                                            {
                                                return;
                                            }
                                            if let Some(m) = ui
                                                .get_timeline_rows()
                                                .as_any()
                                                .downcast_ref::<AsyncTimelineModel>()
                                            {
                                                m.update_total_rows(gen, exact_n);
                                            }
                                            ui.set_timeline_status(SharedString::from(st_text));
                                        });
                                    }
                                }
                            }

                            {
                                let mut ig = int_slot.lock().unwrap();
                                if ig.0 == gen {
                                    ig.1 = None;
                                }
                            }
                        }
                    }

                    // Serve deduplicated timeline pages for current generation
                    let cur_gen = gen_atom.load(Ordering::SeqCst);
                    let mut dedup: Vec<TimelinePageReq> = Vec::new();
                    let mut seen = HashSet::new();
                    for req in page_reqs.into_iter().rev() {
                        if req.gen != cur_gen {
                            continue;
                        }
                        if seen.insert(req.page_idx) {
                            dedup.push(req);
                            if dedup.len() >= 4 {
                                break;
                            }
                        }
                    }
                    dedup.sort_by_key(|r| r.is_prefetch);

                    for req in dedup {
                        if !alive_f.load(Ordering::Relaxed)
                            || gen_atom.load(Ordering::SeqCst) != req.gen
                        {
                            break;
                        }
                        let (filter, tz_secs, anc_start) = {
                            let aq = active_tl.lock().unwrap();
                            if aq.generation != req.gen {
                                continue;
                            }
                            let pstart = req.page_idx * UI_PAGE_ROWS;
                            let anc = aq.anchors.range(..pstart).next_back().map(|(&r, &a)| (r, a));
                            (aq.filter.clone(), aq.tz_override_secs, anc)
                        };

                        let page_start = req.page_idx * UI_PAGE_ROWS;
                        let mut anc_row_opt = anc_start.map(|(r, _)| r);
                        let mut anc_val = anc_start.map(|(_, a)| a);
                        let mut cancelled = false;
                        loop {
                            if gen_atom.load(Ordering::SeqCst) != req.gen {
                                cancelled = true;
                                break;
                            }
                            let base = anc_row_opt.map(|r| r + 1).unwrap_or(0);
                            if page_start.saturating_sub(base) < UI_ANCHOR_STRIDE {
                                break;
                            }
                            let step_off = UI_ANCHOR_STRIDE - 1;
                            let next_row = base + step_off;
                            let Ok(Some(next_anc)) =
                                query_timeline_anchor_on_conn(conn, &filter, step_off, anc_val)
                            else {
                                break;
                            };
                            {
                                let mut aq = active_tl.lock().unwrap();
                                if aq.generation == req.gen {
                                    aq.anchors.insert(next_row, next_anc);
                                }
                            }
                            anc_row_opt = Some(next_row);
                            anc_val = Some(next_anc);
                        }
                        if cancelled || gen_atom.load(Ordering::SeqCst) != req.gen {
                            break;
                        }

                        let base = anc_row_opt.map(|r| r + 1).unwrap_or(0);
                        let rel_off = page_start.saturating_sub(base);
                        if let Ok(events) = query_timeline_filtered_on_conn(
                            conn,
                            &filter,
                            rel_off,
                            UI_PAGE_ROWS,
                            anc_val,
                        ) {
                            if let Some(last) = events.last() {
                                let last_idx = page_start + events.len() - 1;
                                if (last_idx + 1) % UI_ANCHOR_STRIDE == 0 {
                                    let mut aq = active_tl.lock().unwrap();
                                    if aq.generation == req.gen {
                                        aq.anchors.insert(last_idx, (last.epoch_millis, last.id));
                                    }
                                }
                            }
                            if events.is_empty() || gen_atom.load(Ordering::SeqCst) != req.gen {
                                continue;
                            }
                            let items = format_timeline_rows(&events, tz_secs);
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let gen_check = Arc::clone(&gen_atom);
                            let p_idx = req.page_idx;
                            let r_gen = req.gen;
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != r_gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                if let Some(m) = ui
                                    .get_timeline_rows()
                                    .as_any()
                                    .downcast_ref::<AsyncTimelineModel>()
                                {
                                    m.install_page(r_gen, p_idx, items);
                                }
                            });
                        }
                    }
                }
            });
        }

        // Worker 4: Async File Detail & 4 KB Window Loader (persistent warm read-only connection)
        let (detail_tx, detail_rx) = mpsc::channel::<DetailWorkerCmd>();
        {
            let cdir = case_dir.clone();
            let weak = win_weak;
            let st_rc = state_rc;
            let alive_f = Arc::clone(&alive);
            let dgen = Arc::clone(&detail_gen);

            std::thread::spawn(move || {
                let mut conn_opt = open_read_connection_at(&cdir).ok();
                while let Ok(mut cmd) = detail_rx.recv() {
                    // Always skip superseded detail/window requests
                    while let Ok(newer) = detail_rx.try_recv() {
                        cmd = newer;
                    }
                    if !alive_f.load(Ordering::Relaxed) {
                        break;
                    }
                    match cmd {
                        DetailWorkerCmd::LoadDetail {
                            gen,
                            file_id,
                            dev,
                            encoding,
                        } => {
                            if dgen.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            if conn_opt.is_none() {
                                conn_opt = open_read_connection_at(&cdir).ok();
                            }
                            let Some(conn) = conn_opt.as_ref() else {
                                continue;
                            };
                            let mut entry = get_file_by_id_on_conn(conn, file_id).ok().flatten();
                            if dgen.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            let (pool, case_meta_opt) = {
                                let st = st_rc.lock().unwrap();
                                (Arc::clone(&st.device_pool), st.active_case.clone())
                            };
                            let source_opt = entry.as_ref().and_then(|e| {
                                case_meta_opt.as_ref().and_then(|m| {
                                    if e.source_id.trim().is_empty() {
                                        m.active_source().cloned()
                                    } else {
                                        m.find_source(&e.source_id)
                                            .or_else(|| m.active_source())
                                            .cloned()
                                    }
                                })
                            });
                            let resolved_dev = source_opt
                                .as_ref()
                                .and_then(|s| pool.get_or_open(&cdir, s).ok())
                                .or_else(|| dev.clone());
                            if let (Some(e), Some(d)) = (entry.as_mut(), resolved_dev.as_ref()) {
                                if e.sha256 == "Pending" || e.header_hex_16.is_empty() || e.md5.is_none() {
                                    inspect_entry_on_demand(d.as_ref(), e);
                                }
                            }
                            let (annotations, window) = match entry.as_ref() {
                                Some(e) => {
                                    let anns = list_file_annotations_on_conn(conn, e.id)
                                        .unwrap_or_default();
                                    let win_p = compute_window_preview_off_thread(
                                        &cdir,
                                        e,
                                        Some(pool.as_ref()),
                                        source_opt.as_ref(),
                                        resolved_dev.as_ref(),
                                        0,
                                        encoding,
                                    );
                                    (anns, Some(win_p))
                                }
                                None => (Vec::new(), None),
                            };
                            if dgen.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            let payload = DetailBundlePayload {
                                entry,
                                annotations,
                                window,
                            };
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let st_ui = Arc::clone(&st_rc);
                            let gen_check = Arc::clone(&dgen);
                            let dev_ui = resolved_dev.or(dev);
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                apply_detail_bundle_ui(&ui, &st_ui, payload, dev_ui.as_ref());
                            });
                        }
                        DetailWorkerCmd::LoadWindow {
                            gen,
                            entry,
                            dev,
                            offset,
                            encoding,
                        } => {
                            if dgen.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            let (pool, case_meta_opt) = {
                                let st = st_rc.lock().unwrap();
                                (Arc::clone(&st.device_pool), st.active_case.clone())
                            };
                            let source_opt = case_meta_opt.as_ref().and_then(|m| {
                                if entry.source_id.trim().is_empty() {
                                    m.active_source().cloned()
                                } else {
                                    m.find_source(&entry.source_id)
                                        .or_else(|| m.active_source())
                                        .cloned()
                                }
                            });
                            let payload = compute_window_preview_off_thread(
                                &cdir,
                                &entry,
                                Some(pool.as_ref()),
                                source_opt.as_ref(),
                                dev.as_ref(),
                                offset,
                                encoding,
                            );
                            if dgen.load(Ordering::SeqCst) != gen {
                                continue;
                            }
                            let weak_ui = weak.clone();
                            let cdir_ui = cdir.clone();
                            let gen_check = Arc::clone(&dgen);
                            let _ = weak_ui.upgrade_in_event_loop(move |ui| {
                                if gen_check.load(Ordering::SeqCst) != gen
                                    || !showing_case(&ui, &cdir_ui)
                                {
                                    return;
                                }
                                apply_window_preview_result_ui(&ui, &payload);
                            });
                        }
                    }
                }
            });
        }

        Self {
            alive,
            hot_load_gen,
            file_search_gen,
            file_search_interrupt,
            hot_index,
            hot_ready,
            file_search_tx,
            file_page_tx,
            tl_search_gen,
            tl_search_interrupt,
            tl_cmd_tx,
            tl_page_tx,
            detail_gen,
            detail_tx,
        }
    }

    pub fn is_hot_index_ready(&self) -> bool {
        self.hot_ready.load(Ordering::Acquire)
    }

    pub fn file_page_sender(&self) -> mpsc::Sender<FilePageReq> {
        self.file_page_tx.clone()
    }

    pub fn timeline_page_sender(&self) -> mpsc::Sender<TimelinePageReq> {
        self.tl_page_tx.clone()
    }

    /// Cancels any in-flight file search and returns the fresh generation number.
    pub fn cancel_file_search(&self) -> u64 {
        let next = self.file_search_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let mut ig = self.file_search_interrupt.lock().unwrap();
        if let Some(ih) = ig.1.take() {
            ih.interrupt();
        }
        ig.0 = next;
        next
    }

    pub fn current_file_search_gen(&self) -> u64 {
        self.file_search_gen.load(Ordering::SeqCst)
    }

    pub fn submit_file_search(
        &self,
        gen: u64,
        filter: FileQueryFilter,
        multi_partition: bool,
        multi_source: bool,
        tz_override_secs: Option<i32>,
        clear_selection: bool,
    ) {
        let _ = self.file_search_tx.send(FileSearchTask {
            gen,
            filter,
            multi_partition,
            multi_source,
            tz_override_secs,
            clear_selection,
        });
    }

    pub fn cancel_timeline_search(&self) -> u64 {
        let next = self.tl_search_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let mut ig = self.tl_search_interrupt.lock().unwrap();
        if let Some(ih) = ig.1.take() {
            ih.interrupt();
        }
        ig.0 = next;
        next
    }

    pub fn current_timeline_search_gen(&self) -> u64 {
        self.tl_search_gen.load(Ordering::SeqCst)
    }

    pub fn submit_timeline_search(
        &self,
        gen: u64,
        filter: TimelineQueryFilter,
        tz_override_secs: Option<i32>,
    ) {
        let _ = self.tl_cmd_tx.send(TimelineWorkerCmd::Search {
            gen,
            filter,
            tz_override_secs,
        });
    }

    pub fn request_timeline_bursts(&self) {
        let _ = self.tl_cmd_tx.send(TimelineWorkerCmd::LoadBursts);
    }

    pub fn request_file_detail(
        &self,
        file_id: usize,
        dev: Option<Arc<dyn VirtualBlockDevice>>,
        encoding: TextEncoding,
    ) {
        let gen = self.detail_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.detail_tx.send(DetailWorkerCmd::LoadDetail {
            gen,
            file_id,
            dev,
            encoding,
        });
    }

    pub fn request_file_window(
        &self,
        entry: ForensicFileEntry,
        dev: Option<Arc<dyn VirtualBlockDevice>>,
        offset: u64,
        encoding: TextEncoding,
    ) {
        let gen = self.detail_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.detail_tx.send(DetailWorkerCmd::LoadWindow {
            gen,
            entry,
            dev,
            offset,
            encoding,
        });
    }

    pub fn update_hot_tag(&self, file_id: usize, is_tagged: bool) {
        if let Some(hot) = self.hot_index.lock().unwrap().as_ref() {
            hot.update_tag_flag(file_id, is_tagged);
        }
    }

    pub fn mark_hot_iocs(&self, file_ids: &[usize]) {
        if let Some(hot) = self.hot_index.lock().unwrap().as_ref() {
            hot.mark_has_iocs_batch(file_ids);
        }
    }
}

impl Drop for CaseQueryRuntime {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        self.hot_load_gen.fetch_add(1, Ordering::SeqCst);
        self.file_search_gen.fetch_add(1, Ordering::SeqCst);
        self.tl_search_gen.fetch_add(1, Ordering::SeqCst);
        self.detail_gen.fetch_add(1, Ordering::SeqCst);
        if let Some(ih) = self.file_search_interrupt.lock().unwrap().1.take() {
            ih.interrupt();
        }
        if let Some(ih) = self.tl_search_interrupt.lock().unwrap().1.take() {
            ih.interrupt();
        }
    }
}
