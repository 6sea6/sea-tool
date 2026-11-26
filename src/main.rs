#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::{DateTime, FixedOffset};
use i_slint_backend_winit::{winit, EventResult, WinitWindowAccessor};
use sea_tool::audit_logger::{
    append_log, export_logs_jsonl, read_logs_desc, AuditStatus,
};
use sea_tool::block_dev::{open_image_device, DevicePool};
use sea_tool::case_sqlite::{
    read_entry_window, CaseSqliteStore, FileFilterCounts, FileFilterPill, FileQueryFilter,
    FileSortBy, MagicCategoryCounts, NewFindingDraft, TimelineQueryFilter,
};
use sea_tool::case_store::{
    create_case_with_code, default_config_path, discover_directory_sources, list_cases,
    load_case_meta, load_config, load_legacy_json_manifest, register_composite_source,
    register_source, register_sources_batch, remove_source, resolve_default_workspace_root,
    save_case_meta, save_config, save_manifest, set_source_timezone, unload_source,
    update_manifest_tag, update_source_meta, AppConfig, CaseMeta, CaseSummary, ExportRecord,
    ManifestCache,
};
use sea_tool::ingest_queue::{IngestQueueEvent, IngestQueueManager, SourceIngestOptions};
use sea_tool::evidence_graph::capture_sector_anchor;
use sea_tool::fs_scanner::{
    export_entry_copy_from_device, stage_readonly_preview_copy, validate_safe_open_entry,
};
use sea_tool::hasher::verify_case_source_cancellable;
use sea_tool::mcp::handlers::McpServer;
use sea_tool::mcp::history::{
    find_most_recent_mcp_case, load_case_mcp_tracker, McpCaseRecorder, MCP_TRACES_FILENAME,
};
use sea_tool::mcp::http_transport::generate_random_bearer_token;
use sea_tool::mcp::runtime::{
    build_http_client_config_json, build_stdio_bridge_config_json, build_structured_tool_catalog,
    build_tool_catalog_summary, resolve_bridge_binary_path, run_loopback_self_check,
    EmbeddedMcpManager, McpToolCatalogEntry,
};
use sea_tool::mcp::security::{mask_raw_preview_bytes, resolve_case_dir, RedactionPolicy};
use sea_tool::mcp::telemetry::{
    collect_fold_paths_at_depth, current_hms_utc, format_hex_compare_rows, format_size_human,
    render_foldable_json_lines, ForensicPhase, McpActivityEvent, McpActivityObserver,
    McpAnomalyBadge, McpCallStatus, McpDirectionTracker, McpDlpTelemetry,
    McpInjectionScanTelemetry, McpKvParam, McpPreviewKind, McpSandboxExportPreview,
    McpSearchHitPreview, McpSecurityAuditView, McpTraceDetail, McpTraceRecord,
};
use sea_tool::md_reporter::{
    export_bodyfile_report, export_markdown_report, generate_case_report_with_options,
    inspect_and_persist_file_id, parse_markdown_blocks, ReportRenderOptions, ReportScope,
};
use sea_tool::rules_engine::RulesEngine;
use sea_tool::sector_workbench::{
    export_raw_dd_image_cancellable, export_raw_range_from_device, parse_sector_template,
    search_raw_bytes_on_device, RawSearchHit, RawSearchMode, RawSearchQuery, SectorTemplateKind,
};
use sea_tool::strings_ioc::{
    decode_bytes_with_encoding, extract_strings_window, format_hex_window, format_hex_window_len,
    TextEncoding,
};
use sea_tool::timeline::TimelineBucket;
use sea_tool::types::{
    decode_extents, CausalEdgeKind, CompositeDiskConfig, CompositeLayout, EvidenceBookmark,
    EvidenceKind, EvidenceTag, FindingCategory, FindingRecord, FindingStatus, ForensicFileEntry,
    IngestTier, SourceParseStatus, TimelineSource, VirtualBlockDevice, VolumeAnalysis,
    SPARSE_EXTENT_DISK_OFFSET,
};
use sea_tool::{
    load_and_analyze_evidence_cancellable, relocate_source_virtual_dbr, verify_case_expected_hash,
    MagicCategory,
};
use md5::Md5;
use sha2::{Digest, Sha256};
use slint::{
    Color, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak,
};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use winit::window::ResizeDirection;

slint::include_modules!();

mod async_search;
mod content_preview;
mod ui_support;

use async_search::{
    format_utc_str_with_tz, AsyncFileListModel, AsyncTimelineModel, CaseQueryRuntime,
    DetailBundlePayload, WindowPreviewPayload,
};
#[cfg(test)]
pub(crate) use ui_support::dir_tree::build_visible_dir_tree_nodes;
pub(crate) use ui_support::dir_tree::{
    shorten_recycle_dir, sync_dir_tree_ui_from_state, tree_node_expand_key,
};
use ui_support::graph_inspector::{
    clear_graph_quick_inspect_ui, parse_anchor_physical_offset, request_graph_node_preview,
    resolve_graph_quick_inspect,
};
#[cfg(test)]
use ui_support::graph_layout::GraphNodeMeta;
use ui_support::graph_layout::{
    build_evidence_graph_layout, parse_sector_from_node_id, resolve_graph_node_meta,
};
use ui_support::hex_rows::build_structured_hex_rows;
use ui_support::nav_history::{NavHistory, NavSnapshot};
use ui_support::win_platform::{win_clipboard, win_shell_open};

pub(crate) struct AppState {
    config_path: PathBuf,
    config: AppConfig,
    all_cases_root: Option<PathBuf>,
    all_cases_cache: Vec<CaseSummary>,
    cases: Vec<CaseSummary>,
    active_case: Option<CaseMeta>,
    active_volume: Option<VolumeAnalysis>,
    active_device: Option<Arc<dyn VirtualBlockDevice>>,
    pub(crate) device_pool: Arc<DevicePool>,
    ingest_queue: Option<IngestQueueManager>,
    ingest_event_rx: Option<std::sync::mpsc::Receiver<IngestQueueEvent>>,
    scope_choices: Vec<(Option<String>, Option<String>)>,
    pub(crate) active_scope_source_id: Option<String>,
    pub(crate) active_scope_group: Option<String>,
    struct_source_ids: Vec<String>,
    report_scope_choices: Vec<ReportScope>,
    report_scope: ReportScope,
    composite_draft_paths: Vec<PathBuf>,
    query_runtime: Option<Arc<CaseQueryRuntime>>,
    selected_entry: Option<ForensicFileEntry>,
    preview_offset: u64,
    verify_report_chain: bool,
    tz_override_secs: Option<i32>,
    timeline_bucket_ranges: Vec<(i64, i64)>,
    active_timeline_bucket: Option<(i64, i64)>,
    magic_cat_choices: Vec<Option<MagicCategory>>,
    pub(crate) dir_tree_raw: Vec<sea_tool::DirTreeEntry>,
    pub(crate) dir_tree_total_files: usize,
    pub(crate) expanded_tree_keys: HashSet<(i32, String)>,
    workbench_sector: u64,
    workbench_bytes_cache: Vec<u8>,
    workbench_byte_offset: u64,
    nav_history: NavHistory,
    busy_cancel: Option<Arc<AtomicBool>>,
    workspace_auto_maximized_once: bool,
    user_customized_window_layout: bool,
    raw_search_cancel: Option<Arc<AtomicBool>>,
    raw_search_hits_cache: Vec<RawSearchHit>,
}

fn showing_case(win: &MainWindow, dir: &Path) -> bool {
    Path::new(win.get_active_case_dir().as_str()) == dir
}
fn showing_source(
    win: &MainWindow,
    dir: &Path,
    source: &sea_tool::case_store::SourceEvidenceMeta,
) -> bool {
    showing_case(win, dir)
        && win.get_source_path().as_str() == source.path
        && win.get_source_sha256().as_str() == source.initial_sha256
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

pub(crate) fn format_human_bytes(bytes: u64) -> String {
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

thread_local! {
    static TOAST_DISMISS_TIMER: RefCell<Option<Timer>> = const { RefCell::new(None) };
}

fn capture_current_nav_snapshot(win: &MainWindow, st: &AppState) -> NavSnapshot {
    let pinned = MCP_INSPECTOR_UI_STATE.with(|cell| cell.borrow().pinned_preview_record.clone());
    let mut snap = NavSnapshot {
        stage: win.get_active_stage(),
        struct_subview: win.get_struct_subview(),
        files_subview: win.get_files_subview(),
        report_tab: win.get_report_tab(),
        workbench_sector: st.workbench_sector,
        selected_file_id: win.get_selected_file_id(),
        selected_carved_id: win.get_selected_carved_id(),
        selected_timeline_event_id: win.get_selected_timeline_event_id(),
        selected_timeline_file_id: win.get_selected_timeline_file_id(),
        selected_graph_node_id: win.get_selected_graph_node_id().to_string(),
        selected_graph_edge_id: win.get_selected_graph_edge_id(),
        graph_inspector_open: win.get_graph_inspector_open(),
        selected_finding_id: win.get_selected_finding_id(),
        mcp_left_main_tab: win.get_mcp_left_main_tab(),
        mcp_inspector_mode: win.get_mcp_inspector_mode(),
        mcp_inspector_tab: win.get_mcp_inspector_tab(),
        mcp_selected_call_id: win.get_mcp_selected_call_id(),
        mcp_selected_finding_card_id: win.get_mcp_selected_finding_card_id(),
        mcp_pinned_preview: pinned,
        label: String::new(),
    };
    snap.label = snap.compute_label();
    snap
}

fn sync_nav_chrome_ui(win: &MainWindow, st: &AppState) {
    win.set_nav_back_label(SharedString::from(st.nav_history.back_label()));
    win.set_nav_forward_label(SharedString::from(st.nav_history.forward_label()));
    win.set_nav_jump_target(SharedString::from(st.nav_history.current_target_hint.as_str()));
    win.set_nav_banner_visible(st.nav_history.banner_visible);
}

fn record_jump_snapshot(win: &MainWindow, st: &mut AppState, target_hint: impl Into<String>) {
    let snap = capture_current_nav_snapshot(win, st);
    st.nav_history.push_jump(snap, target_hint);
    sync_nav_chrome_ui(win, st);
}

fn restore_nav_snapshot(
    win: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    mcp_tracker: &Arc<Mutex<McpDirectionTracker>>,
    snap: &NavSnapshot,
) {
    win.set_struct_subview(snap.struct_subview);
    win.set_files_subview(snap.files_subview);
    win.set_report_tab(snap.report_tab);
    win.set_active_stage(snap.stage);

    match snap.stage {
        1 => {
            if snap.struct_subview == 1 {
                let mut st = st_rc.lock().unwrap();
                st.workbench_sector = snap.workbench_sector;
                refresh_sector_workbench_ui(win, &mut st);
            }
        }
        2 => match snap.files_subview {
            0 if snap.selected_file_id >= 0 => {
                win.set_show_detail_pane(true);
                win.set_selected_file_id(snap.selected_file_id);
                let enc = current_file_encoding(win);
                let st = st_rc.lock().unwrap();
                if let Some(rt) = st.query_runtime.as_ref() {
                    rt.request_file_detail(
                        snap.selected_file_id as usize,
                        st.active_device.clone(),
                        enc,
                    );
                }
            }
            1 if snap.selected_carved_id > 0 => {
                win.set_selected_carved_id(snap.selected_carved_id);
                win.invoke_carved_row_clicked(snap.selected_carved_id);
            }
            2 => {
                win.set_selected_timeline_event_id(snap.selected_timeline_event_id);
                win.set_selected_timeline_file_id(snap.selected_timeline_file_id);
            }
            3 => {
                win.set_graph_inspector_open(snap.graph_inspector_open);
                if !snap.selected_graph_node_id.is_empty() {
                    populate_graph_quick_inspector_by_id(
                        win,
                        st_rc,
                        &snap.selected_graph_node_id,
                        snap.graph_inspector_open,
                    );
                } else if snap.selected_graph_edge_id >= 0 {
                    win.set_selected_graph_edge_id(snap.selected_graph_edge_id);
                    let case_dir_opt = {
                        let st = st_rc.lock().unwrap();
                        st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
                    };
                    sync_artifacts_and_graph_ui(win, case_dir_opt.as_deref());
                }
            }
            _ => {}
        },
        3 => {
            win.set_selected_finding_id(snap.selected_finding_id);
            let st = st_rc.lock().unwrap();
            sync_audit_count_and_report_ui(win, &st);
        }
        4 => {
            win.set_mcp_left_main_tab(snap.mcp_left_main_tab);
            win.set_mcp_inspector_mode(snap.mcp_inspector_mode);
            win.set_mcp_inspector_tab(snap.mcp_inspector_tab);
            win.set_mcp_selected_finding_card_id(snap.mcp_selected_finding_card_id);
            win.set_mcp_selected_call_id(snap.mcp_selected_call_id);
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().pinned_preview_record = snap.mcp_pinned_preview.clone();
            });
            let telemetry_snap = mcp_tracker.lock().unwrap().clone();
            sync_mcp_telemetry_ui(win, &telemetry_snap);
            let st = st_rc.lock().unwrap();
            sync_mcp_findings_and_assets_ui(win, &st, &telemetry_snap.active_case_hint);
        }
        _ => {}
    }
}

fn populate_graph_quick_inspector_by_id(
    win: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    node_id: &str,
    open_drawer: bool,
) {
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        clear_graph_quick_inspect_ui(win);
        if !open_drawer {
            win.set_graph_inspector_open(false);
        }
        return;
    }

    let (case_dir_opt, cached_dev, tz_secs) = {
        let st = st_rc.lock().unwrap();
        (
            st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)),
            st.active_device.clone(),
            st.tz_override_secs,
        )
    };
    let Some(case_dir) = case_dir_opt else {
        clear_graph_quick_inspect_ui(win);
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
        return;
    };
    let edges = store.list_edges().unwrap_or_default();
    let bookmarks = store.list_bookmarks().unwrap_or_default();
    let findings = store.list_findings(None, None, 0, 500).unwrap_or_default();
    let sec_sz = cached_dev
        .as_ref()
        .map(|d| d.sector_size().max(512) as u64)
        .unwrap_or(512);
    let (data, preview_src) = resolve_graph_quick_inspect(
        trimmed,
        &store,
        &edges,
        &bookmarks,
        &findings,
        sec_sz,
        tz_secs,
    );

    win.set_selected_graph_node_id(SharedString::from(data.node_id.as_str()));
    win.set_selected_graph_edge_id(-1);
    win.set_selected_graph_title(SharedString::from(format!(
        "{} · {} · {}",
        data.kind_label, data.node_id, data.title
    )));
    win.set_selected_graph_detail(SharedString::from(if !data.primary_anchor.is_empty() {
        data.primary_anchor.as_str()
    } else {
        data.subtitle.as_str()
    }));
    win.set_selected_graph_can_jump(data.can_jump_primary);
    win.set_graph_inspector_open(open_drawer);
    data.apply_static_ui(win);
    let enc = current_file_encoding(win);
    request_graph_node_preview(win, preview_src, cached_dev, enc);
}

fn begin_cancellable_busy(win: &MainWindow, st: &mut AppState, text: &str) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    st.busy_cancel = Some(Arc::clone(&flag));
    win.set_can_cancel_busy(true);
    win.set_is_busy(true);
    win.set_progress_value(0.0);
    win.set_progress_text(SharedString::from(text));
    flag
}

fn finish_cancellable_busy(win: &MainWindow, st: &mut AppState) {
    st.busy_cancel = None;
    win.set_can_cancel_busy(false);
    win.set_is_busy(false);
}

fn show_toast(win: &MainWindow, msg: &str, is_error: bool) {
    show_toast_with_path(win, msg, is_error, None);
}

fn show_toast_with_path(win: &MainWindow, msg: &str, is_error: bool, action_path: Option<&Path>) {
    win.set_toast_message(SharedString::from(msg));
    win.set_toast_is_error(is_error);
    let action_str = action_path
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    win.set_toast_action_path(SharedString::from(action_str));
    if msg.is_empty() {
        return;
    }
    let expected = SharedString::from(msg);
    let weak = win.as_weak();
    let timeout = if is_error {
        Duration::from_millis(7000)
    } else if action_path.is_some() {
        Duration::from_millis(6500)
    } else {
        Duration::from_millis(4500)
    };
    TOAST_DISMISS_TIMER.with(|cell| {
        let mut opt = cell.borrow_mut();
        let timer = opt.get_or_insert_with(Timer::default);
        timer.start(TimerMode::SingleShot, timeout, move || {
            if let Some(w) = weak.upgrade() {
                if w.get_toast_message() == expected {
                    w.set_toast_message(SharedString::from(""));
                    w.set_toast_action_path(SharedString::from(""));
                }
            }
        });
    });
}

fn timeline_source_short(src: TimelineSource) -> &'static str {
    match src {
        TimelineSource::FilesystemMacb => "FS_MACB",
        TimelineSource::NtfsUsnJournal => "UsnJrnl",
        TimelineSource::NtfsLogFile => "LogFile",
        TimelineSource::RecycleBin => "RecycleBin",
        TimelineSource::RegistryHive => "Registry",
        TimelineSource::WindowsEvtx => "EVTX",
        TimelineSource::LinuxLog => "LinuxLog",
        TimelineSource::ExifMetadata => "EXIF",
        TimelineSource::BrowserHistory => "Browser",
        TimelineSource::WindowsLnk => "LNK",
        TimelineSource::WindowsPrefetch => "Prefetch",
    }
}

fn parse_u64_hex_or_dec(raw: &str) -> Result<u64, String> {
    let s = raw.trim().trim_start_matches('#').replace('_', "");
    if s.is_empty() {
        return Err("请输入有效数值。".to_string());
    }
    if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_s.trim(), 16)
            .map_err(|_| format!("十六进制数值 '{raw}' 格式无效。"))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("十进制数值 '{raw}' 格式无效。"))
    }
}

fn current_file_encoding(win: &MainWindow) -> TextEncoding {
    TextEncoding::from_index(win.get_file_encoding_index())
}

pub(crate) fn entry_first_physical_sector(
    entry: &ForensicFileEntry,
    sec_size: u64,
) -> Option<u64> {
    entry.first_sector.or_else(|| {
        decode_extents(&entry.extent_blob)
            .ok()
            .into_iter()
            .flatten()
            .find(|(_, disk_off, _)| *disk_off != SPARSE_EXTENT_DISK_OFFSET)
            .map(|(_, disk_off, _)| disk_off / sec_size.max(512))
    })
}

fn build_file_query_filter(win: &MainWindow, state: &AppState) -> FileQueryFilter {
    let pill = match win.get_active_pill() {
        1 => FileFilterPill::HasIocs,
        2 => FileFilterPill::Deleted,
        3 => FileFilterPill::Hidden,
        4 => FileFilterPill::Ads,
        5 => FileFilterPill::SigMismatch,
        6 => FileFilterPill::Tagged,
        _ => FileFilterPill::All,
    };
    let raw_pf = win.get_selected_partition_filter();
    let partition_index = if raw_pf >= 0 {
        Some(raw_pf as usize)
    } else {
        None
    };
    let tree_dir = win.get_selected_dir_filter().trim().to_string();
    let parent_dir = if !tree_dir.is_empty() {
        Some(tree_dir)
    } else {
        let dir_idx = win.get_dir_index();
        if dir_idx > 0 {
            win.get_dir_options()
                .row_data(dir_idx as usize)
                .map(|s| s.to_string())
        } else {
            None
        }
    };
    let ext_idx = win.get_ext_index();
    let extension = if ext_idx > 0 {
        win.get_ext_options()
            .row_data(ext_idx as usize)
            .map(|s| s.to_string())
    } else {
        None
    };
    let magic_category = state
        .magic_cat_choices
        .get(win.get_magic_type_index().max(0) as usize)
        .copied()
        .flatten();
    let sort_by = match win.get_sort_index() {
        1 => FileSortBy::Id,
        2 => FileSortBy::SizeDesc,
        3 => FileSortBy::MtimeDesc,
        _ => FileSortBy::Hierarchy,
    };
    FileQueryFilter {
        source_id: state.active_scope_source_id.clone(),
        group_name: state.active_scope_group.clone(),
        pill,
        partition_index,
        parent_dir,
        path_prefix: None,
        name_pattern: None,
        extension,
        magic_category,
        search_query: win.get_file_search_query().trim().to_string(),
        sort_by,
    }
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

fn select_display_bursts_with_ranges(
    buckets: &[TimelineBucket],
) -> (Vec<TimelineBurstBucketItem>, Vec<(i64, i64)>) {
    if buckets.is_empty() {
        return (Vec::new(), Vec::new());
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

    let mut items = Vec::with_capacity(chosen.len());
    let mut ranges = Vec::with_capacity(chosen.len());
    for b in chosen {
        let short_label = b
            .bucket_start_utc
            .get(11..16)
            .unwrap_or(&b.bucket_start_utc)
            .to_string();
        items.push(TimelineBurstBucketItem {
            label: SharedString::from(short_label),
            count: b.event_count as i32,
            z_score_text: SharedString::from(format!("Z={:.1}", b.modified_z_score)),
            bar_ratio: (b.event_count as f32) / max_cnt,
            is_anomaly: b.is_burst_anomaly,
        });
        ranges.push((b.epoch_millis, b.epoch_millis.saturating_add(60_000)));
    }
    (items, ranges)
}

fn format_epoch_with_tz(epoch_ms: i64, offset_secs: Option<i32>, fallback_utc: &str) -> String {
    if let Some(off) = offset_secs {
        if epoch_ms > 0 {
            if let (Some(dt), Some(fixed)) = (
                DateTime::from_timestamp_millis(epoch_ms),
                FixedOffset::east_opt(off),
            ) {
                return dt
                    .with_timezone(&fixed)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string();
            }
        }
    }
    fallback_utc.to_string()
}

fn apply_case_list_filter_cached(win: &MainWindow, state: &mut AppState) {
    let root_str = win.get_workspace_root().to_string();
    let root_path = PathBuf::from(root_str.trim());
    if root_str.trim().is_empty() || !root_path.exists() {
        state.all_cases_root = None;
        state.all_cases_cache.clear();
        state.cases.clear();
        win.set_case_list(ModelRc::new(VecModel::default()));
        win.set_selected_case_index(-1);
        return;
    }

    if state.all_cases_root.as_deref() != Some(root_path.as_path()) {
        state.all_cases_cache = list_cases(&root_path, "全部时间", "");
        state.all_cases_root = Some(root_path);
    }

    let time_filter = match win.get_time_filter_index() {
        1 => "近 3 天",
        2 => "近 7 天",
        3 => "30 天内",
        _ => "全部时间",
    };
    let query = win.get_case_search_query().to_string();
    let list = sea_tool::case_store::filter_case_summaries(
        &state.all_cases_cache,
        time_filter,
        &query,
    );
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

fn refresh_case_list_ui(win: &MainWindow, state: &mut AppState) {
    state.all_cases_root = None;
    apply_case_list_filter_cached(win, state);
    let active_hint = win.get_mcp_active_case_hint().to_string();
    sync_mcp_findings_and_assets_ui(win, state, &active_hint);
}

fn build_md_raw_lines_model(markdown: &str) -> ModelRc<SharedString> {
    if markdown.is_empty() {
        return ModelRc::new(VecModel::default());
    }
    let lines: Vec<SharedString> = markdown.lines().map(SharedString::from).collect();
    ModelRc::new(VecModel::from(lines))
}

fn build_md_block_model(markdown: &str) -> ModelRc<MdBlockItem> {
    let items: Vec<MdBlockItem> = parse_markdown_blocks(markdown)
        .into_iter()
        .map(|b| {
            let mut c = b.cells.into_iter();
            let c0 = SharedString::from(c.next().unwrap_or_default());
            let c1 = SharedString::from(c.next().unwrap_or_default());
            let c2 = SharedString::from(c.next().unwrap_or_default());
            let c3 = SharedString::from(c.next().unwrap_or_default());
            let c4 = SharedString::from(c.next().unwrap_or_default());
            let c5 = SharedString::from(c.next().unwrap_or_default());
            let c6 = SharedString::from(c.next().unwrap_or_default());
            let c7 = SharedString::from(c.next().unwrap_or_default());
            MdBlockItem {
                kind: b.kind,
                text: SharedString::from(b.text),
                lead: SharedString::from(b.lead),
                marker: SharedString::from(b.marker),
                indent_level: b.indent_level,
                alt_row: b.alt_row,
                is_last_row: b.is_last_row,
                col_count: b.col_count,
                c0,
                c1,
                c2,
                c3,
                c4,
                c5,
                c6,
                c7,
                s0: b.stretches[0],
                s1: b.stretches[1],
                s2: b.stretches[2],
                s3: b.stretches[3],
                s4: b.stretches[4],
                s5: b.stretches[5],
                s6: b.stretches[6],
                s7: b.stretches[7],
                m0: b.monospace[0],
                m1: b.monospace[1],
                m2: b.monospace[2],
                m3: b.monospace[3],
                m4: b.monospace[4],
                m5: b.monospace[5],
                m6: b.monospace[6],
                m7: b.monospace[7],
            }
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

fn sync_findings_ledger_ui(win: &MainWindow, case_dir: Option<&Path>) {
    let Some(cdir) = case_dir else {
        win.set_finding_rows(ModelRc::new(VecModel::default()));
        win.set_finding_pending_count(0);
        win.set_finding_verified_count(0);
        win.set_finding_excluded_count(0);
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(cdir) else {
        return;
    };
    let counts = store.get_finding_counts().unwrap_or_default();
    win.set_finding_pending_count(counts.pending as i32);
    win.set_finding_verified_count(counts.verified as i32);
    win.set_finding_excluded_count(counts.excluded as i32);

    let filter_status = match win.get_finding_filter_idx() {
        1 => Some(FindingStatus::Pending),
        2 => Some(FindingStatus::Verified),
        3 => Some(FindingStatus::Excluded),
        _ => None,
    };
    let records = store
        .list_findings(filter_status, None, 0, 500)
        .unwrap_or_default();
    let rows: Vec<FindingRowItem> = records
        .into_iter()
        .map(|f| {
            let can_jump = f.resolved_file_id.is_some()
                || f.resolved_sector.is_some()
                || f.resolved_byte_offset.is_some();
            FindingRowItem {
                id: f.id as i32,
                title: SharedString::from(&f.title),
                category: SharedString::from(f.category.as_str()),
                evidence_anchor: SharedString::from(&f.evidence_anchor),
                anchor_kind: SharedString::from(&f.anchor_kind),
                raw_excerpt: SharedString::from(&f.raw_excerpt),
                reasoning: SharedString::from(&f.reasoning),
                status: SharedString::from(f.status.as_str()),
                status_label: SharedString::from(f.status.display_label()),
                actor: SharedString::from(&f.actor),
                reviewer_note: SharedString::from(&f.reviewer_note),
                created_at: SharedString::from(&f.created_at_utc),
                can_jump,
            }
        })
        .collect();
    win.set_finding_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_audit_count_and_report_ui(win: &MainWindow, state: &AppState) {
    let Some(meta) = &state.active_case else {
        win.set_audit_count(0);
        win.set_markdown_preview(SharedString::from(""));
        win.set_markdown_raw_lines(ModelRc::new(VecModel::default()));
        win.set_markdown_blocks(ModelRc::new(VecModel::default()));
        win.set_audit_rows(ModelRc::new(VecModel::default()));
        win.set_chain_verified_once(false);
        win.set_chain_valid(true);
        win.set_chain_badge_text(SharedString::from(""));
        sync_findings_ledger_ui(win, None);
        sync_mcp_findings_and_assets_ui(win, state, "");
        return;
    };
    let case_dir = Path::new(&meta.case_dir);
    win.set_chain_verified_once(state.verify_report_chain);
    let concise_only = win.get_report_concise_mode();
    let snapshot = match sea_tool::md_reporter::case_report_snapshot_with_options(
        case_dir,
        state.verify_report_chain,
        ReportRenderOptions {
            concise_only,
            backfill_pending_hashes: false,
            scope: state.report_scope.clone(),
        },
    ) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let msg = format!("生成报告失败：{error}");
                win.set_chain_valid(false);
                win.set_chain_badge_text(SharedString::from(&error));
                win.set_markdown_blocks(build_md_block_model(&msg));
                win.set_markdown_raw_lines(build_md_raw_lines_model(&msg));
                win.set_markdown_preview(SharedString::from(msg));
                win.set_audit_count(0);
                win.set_audit_rows(ModelRc::new(VecModel::default()));
                sync_findings_ledger_ui(win, Some(case_dir));
                sync_mcp_findings_and_assets_ui(win, state, "");
                return;
            }
        };
    if let Some(chain) = &snapshot.chain {
        win.set_chain_valid(chain.valid);
        win.set_chain_badge_text(SharedString::from(&chain.detail));
    }
    win.set_audit_count(snapshot.logs.len() as i32);
    let rows: Vec<AuditRowItem> = snapshot
        .logs
        .iter()
        .map(|e| AuditRowItem {
            seq: SharedString::from(e.seq.to_string()),
            time: SharedString::from(&e.time),
            actor: SharedString::from(&e.actor),
            action: SharedString::from(&e.action),
            target: SharedString::from(&e.target),
            status: SharedString::from(&e.status),
            is_mcp_actor: e.actor.starts_with("mcp:"),
        })
        .collect();
    win.set_audit_rows(ModelRc::new(VecModel::from(rows)));

    win.set_markdown_blocks(build_md_block_model(&snapshot.markdown));
    win.set_markdown_raw_lines(build_md_raw_lines_model(&snapshot.markdown));
    win.set_markdown_preview(SharedString::from(snapshot.markdown));
    sync_findings_ledger_ui(win, Some(case_dir));
    sync_mcp_findings_and_assets_ui(win, state, "");
}

fn format_auto_timezone_badge(vol: &VolumeAnalysis) -> String {
    vol.struct_params
        .iter()
        .find(|kv| kv.key == "时间归一化时区")
        .map(|kv| kv.value.trim_end_matches(" (Default)").trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UTC+08:00".to_string())
}

fn sync_struct_ui(win: &MainWindow, vol: &VolumeAnalysis) {
    win.set_has_boot_anomaly(vol.has_boot_anomaly);
    win.set_anomaly_message(SharedString::from(&vol.anomaly_message));
    win.set_tsk_status(SharedString::from(&vol.tsk_status));

    let raw_fs = vol
        .bpb
        .as_ref()
        .map(|b| b.fs_kind.as_str())
        .or_else(|| {
            vol.candidate_dbrs
                .iter()
                .find(|c| c.sector == vol.active_dbr_sector)
                .map(|c| c.fs_kind.as_str())
        })
        .unwrap_or("");
    let upper_fs = raw_fs.trim().to_ascii_uppercase();
    let fs_family = if upper_fs.starts_with("EXFAT") {
        "exFAT"
    } else if upper_fs.starts_with("FAT") {
        "FAT"
    } else if upper_fs.starts_with("NTFS") {
        "NTFS"
    } else if upper_fs.starts_with("EXT") {
        "EXT4"
    } else {
        ""
    };
    win.set_active_fs_family(SharedString::from(fs_family));

    let tz_val = format_auto_timezone_badge(vol);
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
            is_active: p.start_sector == vol.active_dbr_sector,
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

fn sync_artifacts_and_graph_ui(win: &MainWindow, case_dir: Option<&Path>) {
    let Some(cdir) = case_dir else {
        win.set_host_artifacts(ModelRc::new(VecModel::default()));
        win.set_artifact_cat_options(ModelRc::new(VecModel::from(vec![SharedString::from("全部类别")])));
        win.set_artifact_cat_index(0);
        win.set_evidence_bookmarks(ModelRc::new(VecModel::default()));
        win.set_evidence_edges(ModelRc::new(VecModel::default()));
        win.set_edge_node_options(ModelRc::new(VecModel::default()));
        win.set_graph_nodes(ModelRc::new(VecModel::default()));
        win.set_graph_segments(ModelRc::new(VecModel::default()));
        win.set_graph_arrows(ModelRc::new(VecModel::default()));
        win.set_graph_edge_badges(ModelRc::new(VecModel::default()));
        win.set_graph_canvas_width(640.0);
        win.set_graph_canvas_height(280.0);
        win.set_selected_graph_node_id(SharedString::from(""));
        win.set_selected_graph_edge_id(-1);
        win.set_selected_graph_title(SharedString::from(""));
        win.set_selected_graph_detail(SharedString::from(""));
        win.set_selected_graph_can_jump(false);
        clear_graph_quick_inspect_ui(win);
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(cdir) else {
        return;
    };
    let all_arts = store.list_host_artifacts(None, None, 0, 2000).unwrap_or_default();
    let mut cats = BTreeSet::new();
    for a in &all_arts {
        if !a.category.trim().is_empty() {
            cats.insert(a.category.clone());
        }
    }
    let prev_cat = {
        let idx = win.get_artifact_cat_index();
        if idx > 0 {
            win.get_artifact_cat_options()
                .row_data(idx as usize)
                .map(|s| s.to_string())
        } else {
            None
        }
    };
    let mut cat_opts = vec![SharedString::from("全部类别")];
    for c in &cats {
        cat_opts.push(SharedString::from(c.as_str()));
    }
    let next_idx = prev_cat
        .as_ref()
        .and_then(|sel| cat_opts.iter().position(|o| o.as_str() == sel))
        .unwrap_or(0);
    let active_cat_filter = if next_idx > 0 {
        Some(cat_opts[next_idx].to_string())
    } else {
        None
    };
    win.set_artifact_cat_options(ModelRc::new(VecModel::from(cat_opts)));
    win.set_artifact_cat_index(next_idx as i32);

    let art_rows: Vec<HostArtifactRowItem> = all_arts
        .into_iter()
        .filter(|a| active_cat_filter.as_deref().is_none_or(|c| a.category == c))
        .map(|a| HostArtifactRowItem {
            id: a.id as i32,
            os_family: SharedString::from(&a.os_family),
            category: SharedString::from(&a.category),
            subject: SharedString::from(&a.subject),
            detail: SharedString::from(&a.detail),
            timestamp_utc: SharedString::from(a.timestamp_utc.as_deref().unwrap_or("-")),
            source_path: SharedString::from(&a.source_path),
        })
        .collect();
    win.set_host_artifacts(ModelRc::new(VecModel::from(art_rows)));

    let bookmarks = store.list_bookmarks().unwrap_or_default();
    let bm_rows: Vec<BookmarkRowItem> = bookmarks
        .iter()
        .map(|bm| BookmarkRowItem {
            id: bm.id as i32,
            title: SharedString::from(&bm.title),
            location_text: SharedString::from(format!(
                "LBA #{} (0x{:X})",
                bm.anchor.start_sector, bm.anchor.byte_offset
            )),
            sha256_prefix: SharedString::from(
                bm.anchor.region_sha256.chars().take(16).collect::<String>(),
            ),
            note: SharedString::from(&bm.note),
            created_at: SharedString::from(&bm.created_at_utc),
        })
        .collect();
    win.set_evidence_bookmarks(ModelRc::new(VecModel::from(bm_rows)));

    let edges = store.list_edges().unwrap_or_default();
    let edge_rows: Vec<EdgeRowItem> = edges
        .iter()
        .map(|e| EdgeRowItem {
            id: e.id as i32,
            from_node: SharedString::from(&e.from_node),
            kind: SharedString::from(format!("{:?}", e.kind)),
            to_node: SharedString::from(&e.to_node),
            rationale: SharedString::from(&e.rationale),
            created_at: SharedString::from(&e.created_at_utc),
        })
        .collect();
    win.set_evidence_edges(ModelRc::new(VecModel::from(edge_rows)));

    let findings = store.list_findings(None, None, 0, 500).unwrap_or_default();
    let bookmarks_map: HashMap<u64, &EvidenceBookmark> =
        bookmarks.iter().map(|b| (b.id, b)).collect();
    let findings_map: HashMap<u64, &FindingRecord> =
        findings.iter().map(|f| (f.id, f)).collect();
    let layout = build_evidence_graph_layout(&edges, |nid| {
        resolve_graph_node_meta(nid, &store, &bookmarks_map, &findings_map)
    });

    let prev_node_id = win.get_selected_graph_node_id().to_string();
    let prev_edge_id = win.get_selected_graph_edge_id();

    if let Some(nd) = (!prev_node_id.is_empty())
        .then(|| layout.nodes.iter().find(|n| n.node_id.as_str() == prev_node_id))
        .flatten()
    {
        win.set_selected_graph_node_id(nd.node_id.clone());
        win.set_selected_graph_edge_id(-1);
        win.set_selected_graph_title(SharedString::from(format!(
            "{} · {} · {}",
            nd.kind_label, nd.node_id, nd.title
        )));
        win.set_selected_graph_detail(nd.detail_summary.clone());
        win.set_selected_graph_can_jump(nd.can_jump);
    } else if let Some(bm) = prev_node_id
        .strip_prefix("bm:")
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|bid| bookmarks_map.get(&bid))
    {
        let sha_p: String = bm.anchor.region_sha256.chars().take(16).collect();
        win.set_selected_graph_node_id(SharedString::from(format!("bm:{}", bm.id)));
        win.set_selected_graph_edge_id(-1);
        win.set_selected_graph_title(SharedString::from(format!("书签 #{} · {}", bm.id, bm.title)));
        win.set_selected_graph_detail(SharedString::from(format!(
            "LBA #{} (0x{:X}) · SHA-256 {}{}",
            bm.anchor.start_sector,
            bm.anchor.byte_offset,
            sha_p,
            if bm.note.is_empty() {
                String::new()
            } else {
                format!(" · {}", bm.note)
            }
        )));
        win.set_selected_graph_can_jump(true);
    } else if let Some(bd) = (prev_edge_id >= 0)
        .then(|| layout.badges.iter().find(|b| b.edge_id == prev_edge_id))
        .flatten()
    {
        win.set_selected_graph_node_id(SharedString::from(""));
        win.set_selected_graph_edge_id(bd.edge_id);
        win.set_selected_graph_title(bd.header_text.clone());
        win.set_selected_graph_detail(bd.rationale.clone());
        win.set_selected_graph_can_jump(false);
    } else if let Some(first_bd) = layout.badges.first() {
        win.set_selected_graph_node_id(SharedString::from(""));
        win.set_selected_graph_edge_id(first_bd.edge_id);
        win.set_selected_graph_title(first_bd.header_text.clone());
        win.set_selected_graph_detail(first_bd.rationale.clone());
        win.set_selected_graph_can_jump(false);
    } else {
        win.set_selected_graph_node_id(SharedString::from(""));
        win.set_selected_graph_edge_id(-1);
        win.set_selected_graph_title(SharedString::from(""));
        win.set_selected_graph_detail(SharedString::from(""));
        win.set_selected_graph_can_jump(false);
    }

    let final_node_id = win.get_selected_graph_node_id().to_string();
    if final_node_id.is_empty() {
        clear_graph_quick_inspect_ui(win);
    } else {
        let (q_data, _) = resolve_graph_quick_inspect(
            &final_node_id,
            &store,
            &edges,
            &bookmarks,
            &findings,
            512,
            None,
        );
        q_data.apply_static_ui(win);
    }

    let mut seen_nodes: HashSet<String> = HashSet::new();
    let mut node_opts: Vec<SharedString> = Vec::new();
    let mut push_opt = |id: String, desc: String| {
        if node_opts.len() < 120 && seen_nodes.insert(id.clone()) {
            node_opts.push(SharedString::from(format!("{id} · {desc}")));
        }
    };
    for bm in &bookmarks {
        push_opt(format!("bm:{}", bm.id), bm.title.clone());
    }
    for f in &findings {
        if let Some(fid) = f.resolved_file_id {
            push_opt(format!("file:{fid}"), f.title.clone());
        }
        push_opt(format!("finding:{}", f.id), f.title.clone());
    }
    for n in &layout.nodes {
        push_opt(n.node_id.to_string(), n.title.to_string());
    }
    let carved_brief = store.query_carved_hits(0, 60).unwrap_or_default();
    for c in &carved_brief {
        push_opt(
            format!("carved:{}", c.id),
            format!("{} (#{})", c.signature_kind, c.sector),
        );
    }
    win.set_edge_node_options(ModelRc::new(VecModel::from(node_opts)));

    win.set_graph_nodes(ModelRc::new(VecModel::from(layout.nodes)));
    win.set_graph_segments(ModelRc::new(VecModel::from(layout.segments)));
    win.set_graph_arrows(ModelRc::new(VecModel::from(layout.arrows)));
    win.set_graph_edge_badges(ModelRc::new(VecModel::from(layout.badges)));
    win.set_graph_canvas_width(layout.canvas_width);
    win.set_graph_canvas_height(layout.canvas_height);
}

fn build_timeline_query_filter(win: &MainWindow, state: &AppState) -> TimelineQueryFilter {
    let source = match win.get_tl_source_index() {
        1 => Some(TimelineSource::FilesystemMacb),
        2 => Some(TimelineSource::NtfsUsnJournal),
        3 => Some(TimelineSource::NtfsLogFile),
        4 => Some(TimelineSource::RecycleBin),
        5 => Some(TimelineSource::RegistryHive),
        6 => Some(TimelineSource::WindowsEvtx),
        7 => Some(TimelineSource::LinuxLog),
        8 => Some(TimelineSource::ExifMetadata),
        9 => Some(TimelineSource::BrowserHistory),
        10 => Some(TimelineSource::WindowsLnk),
        11 => Some(TimelineSource::WindowsPrefetch),
        _ => None,
    };
    let (start_ms, end_ms) = match state.active_timeline_bucket {
        Some((s, e)) => (Some(s), Some(e)),
        None => (None, None),
    };
    TimelineQueryFilter {
        source_id: state.active_scope_source_id.clone(),
        group_name: state.active_scope_group.clone(),
        source,
        start_ms,
        end_ms,
        search_query: win.get_tl_search_query().trim().to_string(),
        timestomp_only: win.get_tl_suspect_only(),
    }
}

fn trigger_timeline_search_async(win: &MainWindow, state: &AppState) {
    let Some(rt) = state.query_runtime.as_ref() else {
        return;
    };
    let filter = build_timeline_query_filter(win, state);
    let gen = rt.cancel_timeline_search();
    win.set_timeline_status(SharedString::from("检索中…"));
    rt.submit_timeline_search(gen, filter, state.tz_override_secs);
}

fn sync_carved_ui_only(win: &MainWindow, case_dir: &Path) {
    let Ok(store) = CaseSqliteStore::open_or_create(case_dir) else {
        win.set_carved_rows(ModelRc::new(VecModel::default()));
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
    let cur_carved_id = win.get_selected_carved_id();
    if cur_carved_id > 0 && !carved.iter().any(|h| h.id as i32 == cur_carved_id) {
        win.set_selected_carved_id(-1);
        win.set_carved_preview_text(SharedString::from(""));
    }
    win.set_carved_rows(ModelRc::new(VecModel::from(carved_items)));
}

pub(crate) fn clear_file_detail_ui(win: &MainWindow) {
    content_preview::update(win, None, None, TextEncoding::Auto);
    win.set_has_selected_file(false);
    win.set_selected_file_id(-1);
    win.set_sel_md5(SharedString::from(""));
    win.set_sel_has_sector(false);
    win.set_sel_hex_rows(ModelRc::new(VecModel::default()));
    win.set_sel_pinned_finding_id(-1);
    win.set_sel_iocs(ModelRc::new(VecModel::default()));
    win.set_sel_doc_meta(ModelRc::new(VecModel::default()));
    win.set_sel_annotations(ModelRc::new(VecModel::default()));
    win.set_preview_window_label(SharedString::from("0x00000000..0x00001000 / 0 B"));
    win.set_can_prev_window(false);
    win.set_can_next_window(false);
}

pub(crate) fn apply_window_preview_result_ui(win: &MainWindow, payload: &WindowPreviewPayload) {
    win.set_sel_strings_text(SharedString::from(&payload.strings_text));
    win.set_sel_hex_text(SharedString::from(&payload.hex_text));
    let hex_rows = build_structured_hex_rows(&payload.raw_bytes, payload.clamped_off, None, 256);
    win.set_sel_hex_rows(ModelRc::new(VecModel::from(hex_rows)));
    if payload.clamped_off == 0 && win.get_file_encoding_index() == 0 {
        win.set_show_hex_mode(!payload.has_vis);
    } else if win.get_file_encoding_index() > 0 {
        win.set_show_hex_mode(false);
    }
    win.set_preview_window_label(SharedString::from(format!(
        "0x{:08X}..0x{:08X} / {}",
        payload.clamped_off,
        payload.byte_end,
        format_human_bytes(payload.entry_size)
    )));
    win.set_can_prev_window(payload.clamped_off > 0 && payload.has_extents);
    win.set_can_next_window(payload.byte_end < payload.entry_size && payload.has_extents);
}

pub(crate) fn apply_detail_bundle_ui(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    payload: DetailBundlePayload,
    dev: Option<&Arc<dyn VirtualBlockDevice>>,
) {
    let Some(f) = payload.entry else {
        let mut st = state_rc.lock().unwrap();
        st.selected_entry = None;
        st.preview_offset = 0;
        drop(st);
        clear_file_detail_ui(win);
        return;
    };

    let (tz_secs, case_dir_opt) = {
        let mut st = state_rc.lock().unwrap();
        st.selected_entry = Some(f.clone());
        st.preview_offset = 0;
        (
            st.tz_override_secs,
            st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)),
        )
    };

    let enc = current_file_encoding(win);
    content_preview::update(win, Some(&f), dev, enc);
    win.set_has_selected_file(true);
    win.set_selected_file_id(f.id as i32);
    let ext = f.extension.trim_start_matches('.');
    let kind = if ext.is_empty() {
        "无扩展名".to_owned()
    } else {
        ext.to_uppercase()
    };
    win.set_sel_summary(FileSummary {
        kind: kind.into(),
        size_text: format_human_bytes(f.size).into(),
        status: f.status_label.as_str().into(),
        modified: format_utc_str_with_tz(&f.mtime_utc, tz_secs).into(),
    });
    win.set_sel_path(SharedString::from(&f.path));
    win.set_sel_mac_time(SharedString::from(format!(
        "M {} · A {} · C {}",
        format_utc_str_with_tz(&f.mtime_utc, tz_secs),
        format_utc_str_with_tz(&f.atime_utc, tz_secs),
        format_utc_str_with_tz(&f.ctime_utc, tz_secs)
    )));
    let loc_text = if f.partition_index > 0 {
        format!(
            "分区{} ({}) · {}",
            f.partition_index, f.fs_kind, f.physical_location
        )
    } else {
        f.physical_location.clone()
    };
    win.set_sel_physical_loc(SharedString::from(loc_text));
    win.set_sel_header_sig(SharedString::from(format!(
        "{} | {}",
        f.header_magic_desc, f.header_hex_16
    )));
    win.set_sel_sha256(SharedString::from(&f.sha256));
    win.set_sel_md5(SharedString::from(f.md5.as_deref().unwrap_or("")));
    let sec_size = dev.map(|d| d.sector_size().max(512) as u64).unwrap_or(512);
    win.set_sel_has_sector(entry_first_physical_sector(&f, sec_size).is_some());

    if let Some(ref wpay) = payload.window {
        apply_window_preview_result_ui(win, wpay);
    }

    let ioc_rows: Vec<IocItem> = f
        .iocs
        .iter()
        .map(|c| IocItem {
            category: SharedString::from(&c.category),
            value: SharedString::from(&c.value),
        })
        .collect();
    win.set_sel_iocs(ModelRc::new(VecModel::from(ioc_rows)));

    let doc_meta_rows: Vec<KeyValueItem> = f
        .doc_metadata
        .iter()
        .map(|kv| KeyValueItem {
            key: SharedString::from(&kv.key),
            value: SharedString::from(&kv.value),
        })
        .collect();
    win.set_sel_doc_meta(ModelRc::new(VecModel::from(doc_meta_rows)));

    let ann_rows: Vec<FileAnnotationItem> = payload
        .annotations
        .into_iter()
        .rev()
        .map(|ann| FileAnnotationItem {
            actor: SharedString::from(&ann.actor),
            tag_label: SharedString::from(ann.tag.short_label()),
            note: SharedString::from(&ann.note),
            created_at: SharedString::from(&ann.created_at_utc),
        })
        .collect();
    win.set_sel_annotations(ModelRc::new(VecModel::from(ann_rows)));

    win.set_sel_mismatch_alert(SharedString::from(&f.sig_mismatch_detail));
    win.set_sel_deleted_alert(SharedString::from(&f.recoverability_note));
    win.set_sel_exif_gps(SharedString::from(f.exif_gps.as_deref().unwrap_or("")));
    win.set_sel_tag_index(f.tag.to_ui_index());
    let pinned_id = case_dir_opt
        .and_then(|cdir| CaseSqliteStore::open_or_create(&cdir).ok())
        .and_then(|s| s.list_findings(None, None, 0, 500).ok())
        .and_then(|list| list.into_iter().find(|r| r.resolved_file_id == Some(f.id)))
        .map(|r| r.id as i32)
        .unwrap_or(-1);
    win.set_sel_pinned_finding_id(pinned_id);
}

fn source_parse_status_label(st: SourceParseStatus) -> &'static str {
    match st {
        SourceParseStatus::Registered => "已登记",
        SourceParseStatus::Queued => "排队中",
        SourceParseStatus::Parsing => "解析中",
        SourceParseStatus::ReadyL1 => "L1就绪",
        SourceParseStatus::ReadyL2 => "L2就绪",
        SourceParseStatus::ReadyL3 => "L3就绪",
        SourceParseStatus::Error => "异常",
        SourceParseStatus::Detached => "已卸载",
    }
}

fn tz_index_to_offset_secs(idx: i32) -> i32 {
    match idx {
        0 => 0,
        2 => 9 * 3600,
        3 => -5 * 3600,
        4 => -8 * 3600,
        _ => 8 * 3600,
    }
}

fn ensure_case_ingest_queue(state: &mut AppState, case_dir: &Path) {
    if state.ingest_queue.is_some() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel::<IngestQueueEvent>();
    let rules = Arc::new(RulesEngine::new_default());
    state.ingest_queue = Some(IngestQueueManager::new(
        case_dir.to_path_buf(),
        rules,
        Some(tx),
    ));
    state.ingest_event_rx = Some(rx);
}

/// Registers one or more user-selected evidence files into the active case pool and enqueues them.
fn register_and_enqueue_picked_files(
    win: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    paths: Vec<PathBuf>,
    allow_carver_single: bool,
) {
    if paths.is_empty() {
        return;
    }
    let run_carver = allow_carver_single && paths.len() == 1;
    let mut st = st_rc.lock().unwrap();
    let Some(case_dir) = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)) else {
        show_toast(win, "请先新建或打开取证案件", true);
        return;
    };

    let mut added_ids: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut isolation_err: Option<String> = None;

    for path in &paths {
        match register_source(&case_dir, path, None, None, None, None) {
            Ok((meta, src)) => {
                added_ids.push(src.source_id.clone());
                st.active_case = Some(meta);
            }
            Err(e) => {
                if e.contains("物理隔离") && isolation_err.is_none() {
                    isolation_err = Some(e.clone());
                }
                errors.push(format!("{}: {e}", path.display()));
            }
        }
    }

    if let Some(iso) = isolation_err {
        win.set_isolation_error(SharedString::from(&iso));
    }

    if added_ids.is_empty() {
        let msg = errors
            .into_iter()
            .next()
            .unwrap_or_else(|| "未能登记所选证据文件".to_string());
        show_toast(win, &msg, true);
        return;
    }

    let jobs: Vec<(String, SourceIngestOptions)> = added_ids
        .iter()
        .map(|sid| {
            (
                sid.clone(),
                SourceIngestOptions {
                    tier: IngestTier::L2Artifacts,
                    run_rules: true,
                    run_carver,
                    compute_sha256: false,
                },
            )
        })
        .collect();
    ensure_case_ingest_queue(&mut st, &case_dir);
    if let Some(ref q) = st.ingest_queue {
        q.enqueue_batch(jobs);
    }

    let status_msg = if added_ids.len() == 1 {
        format!("已加入入库队列: {}", added_ids[0])
    } else {
        format!("批量入库排队中：共 {} 个检材", added_ids.len())
    };
    win.set_ingest_queue_running(true);
    win.set_ingest_queue_paused(false);
    win.set_ingest_queue_status(SharedString::from(&status_msg));
    win.set_case_state(2);
    sync_multi_source_ui(win, &mut st);

    let toast_msg = if errors.is_empty() {
        format!("已登记 {} 个检材并启动后台队列解析", added_ids.len())
    } else {
        format!(
            "已登记 {} 个检材（{} 个失败：{}）",
            added_ids.len(),
            errors.len(),
            errors[0]
        )
    };
    show_toast(win, &toast_msg, !errors.is_empty());
}

fn sync_multi_source_ui(win: &MainWindow, state: &mut AppState) {
    let Some(meta) = state.active_case.clone() else {
        state.scope_choices = vec![(None, None)];
        state.struct_source_ids.clear();
        state.report_scope_choices = vec![ReportScope::All];
        state.active_scope_source_id = None;
        state.active_scope_group = None;
        state.report_scope = ReportScope::All;
        win.set_source_rows(ModelRc::new(VecModel::default()));
        win.set_selected_source_id(SharedString::from(""));
        win.set_scope_options(ModelRc::new(VecModel::from(vec![SharedString::from("全部检材")])));
        win.set_scope_index(0);
        win.set_struct_source_options(ModelRc::new(VecModel::default()));
        win.set_struct_source_index(0);
        win.set_report_scope_options(ModelRc::new(VecModel::from(vec![SharedString::from("整案报告")])));
        win.set_report_scope_index(0);
        if let Some(m) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
            m.set_multi_source(false);
        }
        return;
    };

    let active_sid = meta
        .active_source_id
        .clone()
        .or_else(|| meta.sources.first().map(|s| s.source_id.clone()))
        .unwrap_or_default();
    let multi_src = meta.sources.len() > 1;
    if let Some(m) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
        m.set_multi_source(multi_src);
    }

    let rows: Vec<SourceRowItem> = meta
        .sources
        .iter()
        .map(|s| {
            let dname = if s.display_name.trim().is_empty() {
                Path::new(&s.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&s.path)
                    .to_string()
            } else {
                s.display_name.clone()
            };
            let tz_label = s
                .timezone_label
                .clone()
                .unwrap_or_else(|| "自动".to_string());
            SourceRowItem {
                source_id: SharedString::from(&s.source_id),
                display_name: SharedString::from(dname),
                group_name: SharedString::from(&s.group_name),
                kind_label: SharedString::from(s.kind.display_label()),
                status_label: SharedString::from(source_parse_status_label(s.parse_status)),
                tier_label: SharedString::from(s.parse_tier.as_str()),
                size_text: SharedString::from(format_human_bytes(s.total_bytes)),
                tz_label: SharedString::from(tz_label),
                file_count: s.file_count as i32,
                ioc_count: s.ioc_count as i32,
                is_active: s.source_id == active_sid,
                is_error: matches!(s.parse_status, SourceParseStatus::Error),
            }
        })
        .collect();
    win.set_source_rows(ModelRc::new(VecModel::from(rows)));
    win.set_selected_source_id(SharedString::from(&active_sid));

    let groups = meta.groups();
    let mut scope_opts = vec![SharedString::from("全部检材")];
    let mut scope_choices: Vec<(Option<String>, Option<String>)> = vec![(None, None)];
    for g in &groups {
        scope_opts.push(SharedString::from(format!("分组: {g}")));
        scope_choices.push((None, Some(g.clone())));
    }
    for s in &meta.sources {
        let name = if s.display_name.trim().is_empty() {
            s.source_id.as_str()
        } else {
            s.display_name.as_str()
        };
        scope_opts.push(SharedString::from(format!("检材: {} · {}", s.source_id, name)));
        scope_choices.push((Some(s.source_id.clone()), None));
    }
    let scope_sel = scope_choices
        .iter()
        .position(|(sid, grp)| *sid == state.active_scope_source_id && *grp == state.active_scope_group)
        .unwrap_or(0);
    if scope_sel == 0 {
        state.active_scope_source_id = None;
        state.active_scope_group = None;
    }
    state.scope_choices = scope_choices;
    win.set_scope_options(ModelRc::new(VecModel::from(scope_opts)));
    win.set_scope_index(scope_sel as i32);

    let mut struct_opts = Vec::new();
    let mut struct_ids = Vec::new();
    for s in &meta.sources {
        if matches!(s.kind, EvidenceKind::DiskImage | EvidenceKind::CompositeDisk) {
            let name = if s.display_name.trim().is_empty() {
                s.source_id.as_str()
            } else {
                s.display_name.as_str()
            };
            struct_opts.push(SharedString::from(format!("{} · {}", s.source_id, name)));
            struct_ids.push(s.source_id.clone());
        }
    }
    let struct_idx = struct_ids
        .iter()
        .position(|sid| sid == &active_sid)
        .unwrap_or(0);
    state.struct_source_ids = struct_ids;
    win.set_struct_source_options(ModelRc::new(VecModel::from(struct_opts)));
    win.set_struct_source_index(struct_idx as i32);

    let mut rpt_opts = vec![SharedString::from("整案报告")];
    let mut rpt_choices = vec![ReportScope::All];
    for g in &groups {
        rpt_opts.push(SharedString::from(format!("按分组: {g}")));
        rpt_choices.push(ReportScope::Group(g.clone()));
    }
    for s in &meta.sources {
        let name = if s.display_name.trim().is_empty() {
            s.source_id.as_str()
        } else {
            s.display_name.as_str()
        };
        rpt_opts.push(SharedString::from(format!("按检材: {} · {}", s.source_id, name)));
        rpt_choices.push(ReportScope::Source(s.source_id.clone()));
    }
    let rpt_idx = rpt_choices
        .iter()
        .position(|r| r == &state.report_scope)
        .unwrap_or(0);
    if rpt_idx == 0 {
        state.report_scope = ReportScope::All;
    }
    state.report_scope_choices = rpt_choices;
    win.set_report_scope_options(ModelRc::new(VecModel::from(rpt_opts)));
    win.set_report_scope_index(rpt_idx as i32);
}

fn sync_cross_collisions_ui(
    win: &MainWindow,
    case_dir: Option<&Path>,
    group_filter: Option<&str>,
) {
    let Some(cdir) = case_dir else {
        win.set_cross_ioc_collisions(ModelRc::new(VecModel::default()));
        win.set_cross_hash_collisions(ModelRc::new(VecModel::default()));
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(cdir) else {
        win.set_cross_ioc_collisions(ModelRc::new(VecModel::default()));
        win.set_cross_hash_collisions(ModelRc::new(VecModel::default()));
        return;
    };

    let (_, ioc_cols) = store
        .query_cross_source_ioc_collisions(None, false, 2, group_filter, 0, 200)
        .unwrap_or_default();
    let ioc_rows: Vec<CrossCollisionItem> = ioc_cols
        .into_iter()
        .map(|c| {
            let first = c.sample_hits.first();
            let sample_paths: String = c
                .sample_hits
                .iter()
                .filter_map(|h| h.file_path.as_deref())
                .take(2)
                .collect::<Vec<_>>()
                .join("; ");
            CrossCollisionItem {
                kind_label: SharedString::from(c.category),
                key_text: SharedString::from(c.value),
                detail_text: SharedString::from(if sample_paths.is_empty() {
                    format!("{:?}", c.scope)
                } else {
                    sample_paths
                }),
                source_count: c.source_count as i32,
                hit_count: c.hit_count as i32,
                sources_text: SharedString::from(c.source_ids.join(", ")),
                jump_file_id: first.and_then(|h| h.file_id).map(|id| id as i32).unwrap_or(-1),
                jump_source_id: SharedString::from(
                    first.map(|h| h.source_id.as_str()).unwrap_or(""),
                ),
            }
        })
        .collect();
    win.set_cross_ioc_collisions(ModelRc::new(VecModel::from(ioc_rows)));

    let (_, hash_cols) = store
        .query_cross_source_hash_collisions(2, 0, None, group_filter, 0, 200)
        .unwrap_or_default();
    let hash_rows: Vec<CrossCollisionItem> = hash_cols
        .into_iter()
        .map(|c| {
            let first = c.entries.first();
            let sample_paths: String = c
                .entries
                .iter()
                .map(|e| format!("{}:{}", e.source_id, e.path))
                .take(2)
                .collect::<Vec<_>>()
                .join(" | ");
            CrossCollisionItem {
                kind_label: SharedString::from("SHA256"),
                key_text: SharedString::from(c.sha256),
                detail_text: SharedString::from(format!(
                    "{} ({})",
                    sample_paths,
                    format_human_bytes(c.file_size)
                )),
                source_count: c.source_count as i32,
                hit_count: c.entry_count as i32,
                sources_text: SharedString::from(c.source_ids.join(", ")),
                jump_file_id: first.map(|e| e.file_id as i32).unwrap_or(-1),
                jump_source_id: SharedString::from(
                    first.map(|e| e.source_id.as_str()).unwrap_or(""),
                ),
            }
        })
        .collect();
    win.set_cross_hash_collisions(ModelRc::new(VecModel::from(hash_rows)));
}

fn restart_case_query_runtime(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    state: &mut AppState,
    case_dir: &Path,
) {
    let rt = CaseQueryRuntime::start(case_dir.to_path_buf(), win.as_weak(), Arc::clone(state_rc));
    if let Some(fm) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
        fm.attach_page_sender(Some(rt.file_page_sender()));
    }
    if let Some(tm) = win.get_timeline_rows().as_any().downcast_ref::<AsyncTimelineModel>() {
        tm.attach_page_sender(Some(rt.timeline_page_sender()));
    }
    state.query_runtime = Some(Arc::new(rt));
}

fn sync_filter_badges_and_dropdowns(
    win: &MainWindow,
    case_dir: Option<&Path>,
    reset_dropdowns: bool,
    state: &mut AppState,
) {
    let Some(cdir) = case_dir else {
        win.set_count_all(0);
        win.set_count_ioc(0);
        win.set_count_deleted(0);
        win.set_count_hidden(0);
        win.set_count_ads(0);
        win.set_count_mismatch(0);
        win.set_count_tagged(0);
        win.set_count_timeline_all(0);
        state.dir_tree_raw.clear();
        state.dir_tree_total_files = 0;
        state.expanded_tree_keys.clear();
        state.magic_cat_choices = vec![None];
        win.set_dir_tree_nodes(ModelRc::new(VecModel::default()));
        win.set_magic_type_options(ModelRc::new(VecModel::from(vec![SharedString::from("全部类型")])));
        win.set_magic_type_index(0);
        win.set_selected_tree_index(0);
        win.set_selected_partition_filter(-1);
        win.set_selected_dir_filter(SharedString::from(""));
        win.set_active_scope_label(SharedString::from(""));
        return;
    };
    let Ok(store) = CaseSqliteStore::open_or_create(cdir) else {
        state.magic_cat_choices = vec![None];
        return;
    };
    let counts: FileFilterCounts = store
        .get_filter_counts_scoped(
            state.active_scope_source_id.as_deref(),
            state.active_scope_group.as_deref(),
        )
        .unwrap_or_default();
    win.set_count_all(counts.all as i32);
    win.set_count_ioc(counts.has_iocs as i32);
    win.set_count_deleted(counts.deleted as i32);
    win.set_count_hidden(counts.hidden as i32);
    win.set_count_ads(counts.ads as i32);
    win.set_count_mismatch(counts.sig_mismatch as i32);
    win.set_count_tagged(counts.tagged as i32);
    win.set_count_timeline_all(
        store
            .query_timeline_count_with_filter(&TimelineQueryFilter {
                source_id: state.active_scope_source_id.clone(),
                group_name: state.active_scope_group.clone(),
                ..Default::default()
            })
            .unwrap_or(0) as i32,
    );

    let mcounts: MagicCategoryCounts = store
        .get_magic_category_counts_scoped(
            state.active_scope_source_id.as_deref(),
            state.active_scope_group.as_deref(),
        )
        .unwrap_or_default();
    let mut magic_opts = vec![SharedString::from("全部类型")];
    let mut magic_choices: Vec<Option<MagicCategory>> = vec![None];
    for (cat, cnt) in [
        (MagicCategory::Document, mcounts.document),
        (MagicCategory::Image, mcounts.image),
        (MagicCategory::Archive, mcounts.archive),
        (MagicCategory::Executable, mcounts.executable),
        (MagicCategory::Database, mcounts.database),
        (MagicCategory::Text, mcounts.text),
        (MagicCategory::Other, mcounts.other),
    ] {
        if cnt > 0 {
            magic_opts.push(SharedString::from(format!("{} ({cnt})", cat.display_label())));
            magic_choices.push(Some(cat));
        }
    }
    win.set_magic_type_options(ModelRc::new(VecModel::from(magic_opts)));
    if reset_dropdowns || (win.get_magic_type_index() as usize) >= magic_choices.len() {
        win.set_magic_type_index(0);
    }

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

    let tree_entries = store.list_partition_dir_tree_scoped(None, None).unwrap_or_default();
    let mut part_set: BTreeSet<usize> = BTreeSet::new();
    let mut src_set: BTreeSet<String> = BTreeSet::new();
    let mut grp_set: BTreeSet<String> = BTreeSet::new();
    for item in &tree_entries {
        part_set.insert(item.partition_index);
        if !item.source_id.trim().is_empty() {
            src_set.insert(item.source_id.clone());
        }
        if !item.group_name.trim().is_empty() {
            grp_set.insert(item.group_name.clone());
        }
    }
    let multi_partition = part_set.len() > 1;
    let multi_source = src_set.len() > 1
        || state
            .active_case
            .as_ref()
            .is_some_and(|m| m.sources.len() > 1);
    let model_rc = win.get_file_rows();
    if let Some(m) = model_rc.as_any().downcast_ref::<AsyncFileListModel>() {
        m.set_multi_partition(multi_partition);
        m.set_multi_source(multi_source);
    }

    if reset_dropdowns {
        state.expanded_tree_keys.clear();
        if src_set.len() <= 1 {
            for pidx in &part_set {
                state.expanded_tree_keys.insert((*pidx as i32, String::new()));
            }
        } else {
            for grp in &grp_set {
                state.expanded_tree_keys.insert((-2, grp.clone()));
            }
            for sid in &src_set {
                state.expanded_tree_keys.insert((-1, sid.clone()));
            }
        }
        win.set_selected_tree_index(0);
        win.set_selected_partition_filter(-1);
        win.set_selected_dir_filter(SharedString::from(""));
        win.set_active_scope_label(SharedString::from(""));
    }
    state.dir_tree_raw = tree_entries;
    state.dir_tree_total_files = counts.all;
    sync_dir_tree_ui_from_state(win, state);

    let dir_depth = |p: &str| -> usize {
        p.trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .count()
    };
    let is_priority_dir = |p: &str| -> bool {
        let lower = p.to_ascii_lowercase();
        let depth = dir_depth(p);
        depth <= 2 || ((lower.starts_with("/users/") || lower.starts_with("/$recycle.bin")) && depth <= 4)
    };

    if reset_dropdowns {
        let (mut dirs, exts) = store
            .list_distinct_dirs_and_exts_scoped(
                state.active_scope_source_id.as_deref(),
                state.active_scope_group.as_deref(),
            )
            .unwrap_or_default();
        if dirs.len() > 500 {
            dirs.sort_by(|a, b| {
                let pa = is_priority_dir(a);
                let pb = is_priority_dir(b);
                pb.cmp(&pa)
                    .then_with(|| dir_depth(a).cmp(&dir_depth(b)))
                    .then_with(|| a.cmp(b))
            });
            dirs.truncate(500);
            dirs.sort();
        }
        let mut dir_opts = vec![SharedString::from("全部目录")];
        dir_opts.extend(dirs.into_iter().take(500).map(SharedString::from));
        let mut ext_opts = vec![SharedString::from("全部后缀")];
        ext_opts.extend(exts.into_iter().take(500).map(SharedString::from));
        win.set_dir_options(ModelRc::new(VecModel::from(dir_opts)));
        win.set_ext_options(ModelRc::new(VecModel::from(ext_opts)));
        win.set_dir_index(0);
        win.set_ext_index(0);
        win.set_selected_partition_filter(-1);
        win.set_selected_dir_filter(SharedString::from(""));
        win.set_active_scope_label(SharedString::from(""));
        win.set_selected_tree_index(0);
    }
    state.magic_cat_choices = magic_choices;
}

fn sync_verification_ui(win: &MainWindow, src: &sea_tool::case_store::SourceEvidenceMeta) {
    if let Some(exp) = src.expected_hash.as_deref() {
        win.set_expected_hash_input(SharedString::from(exp));
    }
    let mut parts_ok: Vec<String> = Vec::new();
    let mut parts_err: Vec<String> = Vec::new();

    match (src.verify_passed, &src.verified_sha256) {
        (Some(true), Some(v)) => {
            parts_ok.push(format!("流式复核通过：SHA-256 与初算一致 ({v})"));
        }
        (Some(false), Some(v)) => {
            parts_err.push(format!("复核告警：实测 SHA-256 ({v}) 与初算不一致！"));
        }
        _ if src.verification_error.is_some() => {
            parts_err.push(src.verification_error.clone().unwrap_or_default());
        }
        _ => {}
    }

    if let Some(exp) = src.expected_hash.as_deref().filter(|s| !s.trim().is_empty()) {
        match src.expected_hash_match {
            Some(true) => parts_ok.push(format!("现场预期哈希比对一致 ({exp})")),
            Some(false) => parts_err.push(format!("现场预期哈希比对不一致！预期 {exp}")),
            None => {}
        }
    }

    if !parts_err.is_empty() {
        win.set_verify_state(2);
        win.set_verify_status_text(SharedString::from(parts_err.join("\n")));
    } else if !parts_ok.is_empty() {
        win.set_verify_state(1);
        win.set_verify_status_text(SharedString::from(parts_ok.join("\n")));
    } else {
        win.set_verify_state(0);
        win.set_verify_status_text(SharedString::from(""));
    }
}

fn refresh_sector_workbench_ui(win: &MainWindow, state: &mut AppState) {
    let dev = match state.active_device.clone().or_else(|| {
        state
            .active_case
            .as_ref()
            .and_then(|m| m.source_image.as_ref())
            .and_then(|s| open_image_device(Path::new(&s.path)).ok())
    }) {
        Some(d) => {
            if state.active_device.is_none() {
                state.active_device = Some(Arc::clone(&d));
            }
            d
        }
        None => {
            state.workbench_bytes_cache.clear();
            win.set_sector_location_label(SharedString::from("未加载可读原始镜像"));
            win.set_sector_hex_text(SharedString::from(""));
            win.set_sector_hex_rows(ModelRc::new(VecModel::default()));
            win.set_selected_template_field_idx(-1);
            win.set_sector_decoded_text(SharedString::from(""));
            win.set_sector_template_title(SharedString::from(""));
            win.set_sector_template_summary(SharedString::from(""));
            win.set_sector_template_fields(ModelRc::new(VecModel::default()));
            return;
        }
    };

    let sec_size = dev.sector_size().max(512) as u64;
    let total_sectors = (dev.logical_size() / sec_size).max(1);
    let sec = state.workbench_sector.min(total_sectors.saturating_sub(1));
    state.workbench_sector = sec;
    let byte_off = sec.saturating_mul(sec_size);
    let read_cap = (sec_size * 2)
        .min(4096)
        .min(dev.logical_size().saturating_sub(byte_off)) as usize;
    let mut buf = vec![0u8; read_cap];
    let read_n = dev.read_at(byte_off, &mut buf).unwrap_or(0);
    buf.truncate(read_n);
    state.workbench_bytes_cache = buf.clone();
    state.workbench_byte_offset = byte_off;

    let enc = TextEncoding::from_index(win.get_sector_encoding_index());
    let (decoded, _) = decode_bytes_with_encoding(&buf, enc);
    let hex_txt = format_hex_window_len(&buf, byte_off, buf.len().max(512));
    let hex_rows = build_structured_hex_rows(&buf, byte_off, None, 256);

    win.set_sector_jump_input(SharedString::from(format!("#{sec}")));
    win.set_sector_location_label(SharedString::from(format!(
        "LBA #{sec} / 共 {total_sectors} 扇区 · 偏移 0x{byte_off:08X} ({read_n} B)"
    )));
    win.set_sector_hex_text(SharedString::from(hex_txt));
    win.set_sector_hex_rows(ModelRc::new(VecModel::from(hex_rows)));
    win.set_selected_template_field_idx(-1);
    win.set_sector_decoded_text(SharedString::from(decoded));
    win.set_raw_export_offset(SharedString::from(format!("0x{byte_off:X}")));

    let tmpl_kind = SectorTemplateKind::from_index(win.get_sector_template_index());
    match parse_sector_template(dev.as_ref(), sec, tmpl_kind) {
        Ok(parsed) => {
            win.set_sector_template_title(SharedString::from(format!(
                "{} · LBA #{} (0x{:08X})",
                parsed.template_label, parsed.start_sector, parsed.byte_offset
            )));
            win.set_sector_template_summary(SharedString::from(parsed.summary));
            let rows: Vec<TemplateFieldItem> = parsed
                .fields
                .into_iter()
                .map(|f| {
                    let rel_offset = f
                        .offset_hex
                        .trim()
                        .strip_prefix("0x")
                        .or_else(|| f.offset_hex.trim().strip_prefix("0X"))
                        .and_then(|h| i32::from_str_radix(h, 16).ok())
                        .unwrap_or(-1);
                    TemplateFieldItem {
                        offset_hex: SharedString::from(f.offset_hex),
                        rel_offset,
                        size_bytes: f.size_bytes as i32,
                        size_text: SharedString::from(if f.size_bytes > 0 {
                            format!("{} B", f.size_bytes)
                        } else {
                            "-".to_string()
                        }),
                        name: SharedString::from(f.name),
                        raw_hex: SharedString::from(f.raw_hex),
                        value: SharedString::from(f.value),
                    }
                })
                .collect();
            win.set_sector_template_fields(ModelRc::new(VecModel::from(rows)));
        }
        Err(err) => {
            win.set_sector_template_title(SharedString::from("模板解析失败"));
            win.set_sector_template_summary(SharedString::from(err));
            win.set_sector_template_fields(ModelRc::new(VecModel::default()));
        }
    }
}

fn sync_raw_search_hits_ui(win: &MainWindow, hits: &[RawSearchHit]) {
    let items: Vec<RawSearchHitItem> = hits
        .iter()
        .map(|h| RawSearchHitItem {
            hit_index: h.hit_index as i32,
            location_text: SharedString::from(format!(
                "#{} · 偏移 0x{:08X} (LBA #{}+0x{:03X})",
                h.hit_index + 1,
                h.byte_offset,
                h.sector,
                h.sector_offset
            )),
            sector: h.sector as i32,
            hex_context: SharedString::from(&h.hex_context),
            ascii_context: SharedString::from(&h.ascii_context),
        })
        .collect();
    win.set_raw_search_hits(ModelRc::new(VecModel::from(items)));
}

fn dispatch_file_search_async(win: &MainWindow, state: &AppState, clear_selection: bool) {
    let Some(rt) = state.query_runtime.as_ref() else {
        return;
    };
    let (multi_partition, multi_source) = win
        .get_file_rows()
        .as_any()
        .downcast_ref::<AsyncFileListModel>()
        .map(|m| (m.is_multi_partition(), m.is_multi_source()))
        .unwrap_or((false, false));
    let filter = build_file_query_filter(win, state);
    let gen = rt.cancel_file_search();
    win.set_file_list_status(SharedString::from("检索中…"));
    rt.submit_file_search(
        gen,
        filter,
        multi_partition,
        multi_source,
        state.tz_override_secs,
        clear_selection,
    );
}

fn apply_loaded_case_ui(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    state: &mut AppState,
) {
    let Some(meta) = state.active_case.clone() else {
        win.set_case_state(0);
        win.set_active_stage(0);
        state.nav_history.clear();
        sync_nav_chrome_ui(win, state);
        win.set_pending_replace_evidence_path(SharedString::from(""));
        win.set_active_case_name(SharedString::from(""));
        win.set_active_case_dir(SharedString::from(""));
        win.set_source_filename(SharedString::from(""));
        win.set_source_path(SharedString::from(""));
        win.set_sha256_prefix(SharedString::from(""));
        win.set_has_boot_anomaly(false);
        win.set_active_fs_family(SharedString::from(""));
        win.set_timezone_badge(SharedString::from("UTC+08:00"));
        state.query_runtime = None;
        state.ingest_queue = None;
        state.ingest_event_rx = None;
        state.active_scope_source_id = None;
        state.active_scope_group = None;
        state.report_scope = ReportScope::All;
        state.composite_draft_paths.clear();
        win.set_ingest_queue_running(false);
        win.set_ingest_queue_paused(false);
        win.set_ingest_queue_progress(0.0);
        win.set_ingest_queue_status(SharedString::from(""));
        sync_multi_source_ui(win, state);
        sync_cross_collisions_ui(win, None, None);
        if let Some(fm) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
            fm.attach_page_sender(None);
        }
        if let Some(tm) = win.get_timeline_rows().as_any().downcast_ref::<AsyncTimelineModel>() {
            tm.attach_page_sender(None);
        }
        win.set_file_list_status(SharedString::from(""));
        win.set_timeline_status(SharedString::from(""));
        win.set_selected_timeline_event_id(-1);
        win.set_selected_timeline_file_id(-1);
        sync_filter_badges_and_dropdowns(win, None, true, state);
        clear_file_detail_ui(win);
        win.set_carved_rows(ModelRc::new(VecModel::default()));
        win.set_selected_carved_id(-1);
        win.set_carved_preview_text(SharedString::from(""));
        win.set_timeline_bursts(ModelRc::new(VecModel::default()));
        win.set_timeline_burst_summary(SharedString::from(""));
        win.set_timeline_bucket_filter_label(SharedString::from(""));
        state.timeline_bucket_ranges.clear();
        state.active_timeline_bucket = None;
        state.workbench_sector = 0;
        state.workbench_bytes_cache.clear();
        if let Some(c) = state.raw_search_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        state.raw_search_hits_cache.clear();
        win.set_raw_search_running(false);
        win.set_raw_search_status(SharedString::from(""));
        win.set_raw_search_hits(ModelRc::new(VecModel::default()));
        win.set_expected_hash_input(SharedString::from(""));
        sync_artifacts_and_graph_ui(win, None);
        sync_audit_count_and_report_ui(win, state);
        return;
    };

    state.nav_history.clear();
    sync_nav_chrome_ui(win, state);
    win.set_pending_replace_evidence_path(SharedString::from(""));
    let case_dir = PathBuf::from(&meta.case_dir);
    win.set_active_case_name(SharedString::from(&meta.case_name));
    win.set_active_case_id(SharedString::from(&meta.case_id));
    win.set_active_target_object(SharedString::from(&meta.target_object));
    win.set_active_actor(SharedString::from(&meta.actor));
    win.set_active_created_at(SharedString::from(&meta.created_at_utc));
    win.set_active_case_dir(SharedString::from(&meta.case_dir));
    win.set_isolation_error(SharedString::from(""));

    let has_sources = !meta.sources.is_empty() || meta.source_image.is_some();
    if let Some(src) = meta.active_source().or(meta.source_image.as_ref()) {
        let fname = Path::new(&src.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&src.path);
        let prefix: String = src.initial_sha256.chars().take(16).collect();
        win.set_case_state(2);
        win.set_source_filename(SharedString::from(fname));
        win.set_source_path(SharedString::from(&src.path));
        win.set_source_format_size(SharedString::from(format!(
            "{} ({}) · {} ({} B)",
            src.container_format,
            src.kind.display_label(),
            format_human_bytes(src.total_bytes),
            src.total_bytes
        )));
        win.set_source_sha256(SharedString::from(&src.initial_sha256));
        win.set_source_md5(SharedString::from(&src.initial_md5));
        win.set_sha256_prefix(SharedString::from(prefix));

        sync_verification_ui(win, src);
    } else {
        win.set_case_state(1);
        win.set_source_filename(SharedString::from(""));
        win.set_source_path(SharedString::from(""));
        win.set_sha256_prefix(SharedString::from(""));
        win.set_has_boot_anomaly(false);
        win.set_active_fs_family(SharedString::from(""));
        win.set_timezone_badge(SharedString::from("UTC+08:00"));
        win.set_verify_state(0);
        win.set_verify_status_text(SharedString::from(""));
    }

    sync_multi_source_ui(win, state);

    if let Some(vol) = state.active_volume.clone() {
        sync_struct_ui(win, &vol);
        if state.workbench_sector == 0 && vol.active_dbr_sector > 0 && win.get_struct_subview() == 0
        {
            state.workbench_sector = 0;
        }
        refresh_sector_workbench_ui(win, state);
    }

    state.active_timeline_bucket = None;
    win.set_timeline_bucket_filter_label(SharedString::from(""));
    win.set_selected_timeline_event_id(-1);
    win.set_selected_timeline_file_id(-1);
    win.set_selected_carved_id(-1);
    win.set_carved_preview_text(SharedString::from(""));

    if has_sources {
        sync_filter_badges_and_dropdowns(win, Some(&case_dir), true, state);
        restart_case_query_runtime(win, state_rc, state, &case_dir);
        dispatch_file_search_async(win, state, false);
        if let Some(rt) = state.query_runtime.as_ref() {
            rt.request_timeline_bursts();
        }
        trigger_timeline_search_async(win, state);
        sync_carved_ui_only(win, &case_dir);
        sync_artifacts_and_graph_ui(win, Some(&case_dir));
        sync_cross_collisions_ui(win, Some(&case_dir), state.active_scope_group.as_deref());
    } else {
        state.query_runtime = None;
        state.ingest_queue = None;
        state.ingest_event_rx = None;
        state.active_scope_source_id = None;
        state.active_scope_group = None;
        state.report_scope = ReportScope::All;
        state.composite_draft_paths.clear();
        win.set_ingest_queue_running(false);
        win.set_ingest_queue_paused(false);
        win.set_ingest_queue_progress(0.0);
        win.set_ingest_queue_status(SharedString::from(""));
        sync_multi_source_ui(win, state);
        sync_cross_collisions_ui(win, None, None);
        if let Some(fm) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
            fm.attach_page_sender(None);
        }
        if let Some(tm) = win.get_timeline_rows().as_any().downcast_ref::<AsyncTimelineModel>() {
            tm.attach_page_sender(None);
        }
        win.set_file_list_status(SharedString::from(""));
        win.set_timeline_status(SharedString::from(""));
        win.set_selected_timeline_event_id(-1);
        win.set_selected_timeline_file_id(-1);
        sync_filter_badges_and_dropdowns(win, None, true, state);
        win.set_carved_rows(ModelRc::new(VecModel::default()));
        win.set_timeline_bursts(ModelRc::new(VecModel::default()));
        win.set_timeline_burst_summary(SharedString::from(""));
        state.timeline_bucket_ranges.clear();
        sync_artifacts_and_graph_ui(win, None);
    }

    state.selected_entry = None;
    state.preview_offset = 0;
    clear_file_detail_ui(win);
    sync_audit_count_and_report_ui(win, state);
}

fn run_load_evidence_async(
    win: &MainWindow,
    state_rc: Arc<Mutex<AppState>>,
    evidence_path: PathBuf,
) {
    if win.get_is_busy() {
        return;
    }
    let (case_dir_str, cancel_flag) = {
        let mut st = state_rc.lock().unwrap();
        let Some(case_dir_str) = st.active_case.as_ref().map(|m| m.case_dir.clone()) else {
            return;
        };
        let flag = begin_cancellable_busy(win, &mut st, "正在装载并解析镜像...");
        (case_dir_str, flag)
    };
    let case_dir = PathBuf::from(&case_dir_str);

    let expected_hash_opt = {
        let s = win.get_expected_hash_input().trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    win.set_isolation_error(SharedString::from(""));
    win.set_toast_message(SharedString::from(""));
    win.set_toast_action_path(SharedString::from(""));
    win.set_pending_replace_evidence_path(SharedString::from(""));

    let weak = win.as_weak();
    let state_for_ui = state_rc.clone();

    std::thread::spawn(move || {
        let weak_prog = weak.clone();
        let result = load_and_analyze_evidence_cancellable(
            &case_dir,
            &evidence_path,
            None,
            Some(cancel_flag.as_ref()),
            |done, total| {
                let ratio = if total > 0 {
                    (done as f32) / (total as f32)
                } else {
                    0.0
                };
                let pct = (ratio * 100.0).min(100.0);
                let txt = format!(
                    "解析中：{pct:.1}% ({} / {})",
                    format_human_bytes(done),
                    format_human_bytes(total)
                );
                let origin = case_dir.clone();
                let _ = weak_prog.upgrade_in_event_loop(move |w| {
                    if !showing_case(&w, &origin) {
                        return;
                    }
                    w.set_progress_value(ratio);
                    w.set_progress_text(SharedString::from(txt));
                });
            },
        );

        let mut expected_err: Option<String> = None;
        let mut expected_matched: Option<bool> = None;
        if result.is_ok() {
            if let Some(ref exp) = expected_hash_opt {
                match verify_case_expected_hash(&case_dir, exp) {
                    Ok((_algo, m, _norm)) => expected_matched = Some(m),
                    Err(e) => expected_err = Some(e),
                }
            }
        }

        let cached_dev = if result.is_ok() {
            open_image_device(&evidence_path).ok()
        } else {
            None
        };

        let state_handle = state_for_ui;
        let _ = weak.upgrade_in_event_loop(move |w| {
            {
                let mut st = state_handle.lock().unwrap();
                finish_cancellable_busy(&w, &mut st);
            }
            if !showing_case(&w, &case_dir) {
                return;
            }
            match result {
                Ok((volume, _files)) => {
                    let has_anomaly = volume.has_boot_anomaly;
                    if let Ok(updated_meta) = load_case_meta(&case_dir) {
                        if updated_meta.active_dbr_sector != Some(volume.active_dbr_sector)
                            || !updated_meta.source_image.as_ref().is_some_and(|s|
                                Path::new(&s.path) == sea_tool::case_store::normalize_existing_path(&evidence_path)) {
                            return;
                        }
                        let mut st = state_handle.lock().unwrap();
                        st.active_case = Some(updated_meta);
                        st.active_volume = Some(volume);
                        st.active_device = cached_dev;
                        st.selected_entry = None;
                        st.preview_offset = 0;
                        st.workbench_sector = 0;
                        st.verify_report_chain = false;
                        apply_loaded_case_ui(&w, &state_handle, &mut st);
                        let should_max = expected_matched != Some(false)
                            && expected_err.is_none()
                            && should_auto_maximize_workspace(&mut st);
                        drop(st);
                        if should_max {
                            maximize_window_once(&w);
                        }
                        if expected_matched == Some(false) || expected_err.is_some() {
                            w.set_active_stage(0);
                            if let Some(err) = expected_err {
                                show_toast(&w, &err, true);
                            } else {
                                show_toast(&w, "告警：原始镜像哈希与现场预期哈希不一致！", true);
                            }
                        } else {
                            w.set_active_stage(if has_anomaly { 1 } else { 2 });
                            show_toast(&w, "证据导入完成", false);
                        }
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

fn run_relocate_dbr_async(
    win: &MainWindow,
    state_rc: Arc<Mutex<AppState>>,
    target_sector: u64,
    stay_stage: i32,
) {
    if win.get_is_busy() {
        return;
    }
    let (case_dir, active_sid) = {
        let st = state_rc.lock().unwrap();
        let Some(meta) = &st.active_case else { return };
        let sid = meta
            .active_source_id
            .clone()
            .unwrap_or_else(|| "src-001".to_string());
        (PathBuf::from(&meta.case_dir), sid)
    };
    win.set_is_busy(true);
    win.set_progress_value(0.2);
    win.set_progress_text(SharedString::from(format!(
        "正在内存中切换虚拟引导扇区至 #{target_sector}..."
    )));

    let weak = win.as_weak();
    let st_bg = state_rc.clone();
    std::thread::spawn(move || {
        let res = relocate_source_virtual_dbr(&case_dir, &active_sid, target_sector);
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_is_busy(false);
            if !showing_case(&w, &case_dir) {
                return;
            }
            match res {
                Ok((new_vol, new_files)) => {
                    let count = new_files.len();
                    let mut st = st_bg.lock().unwrap();
                    let Ok(meta) = load_case_meta(&case_dir) else { return };
                    st.active_case = Some(meta);
                    st.active_volume = Some(new_vol);
                    st.selected_entry = None;
                    st.preview_offset = 0;
                    apply_loaded_case_ui(&w, &st_bg, &mut st);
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

fn truncate_ui_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn should_auto_maximize_workspace(st: &mut AppState) -> bool {
    if st.workspace_auto_maximized_once || st.user_customized_window_layout {
        return false;
    }
    st.workspace_auto_maximized_once = true;
    true
}

fn maximize_window_once(win: &MainWindow) {
    let mut ran = false;
    win.window().with_winit_window(|ww| {
        if !ww.is_maximized() {
            ww.set_maximized(true);
        }
        ran = true;
    });
    if ran {
        win.set_is_window_maximized(true);
    }
}

fn open_case_from_dir(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    mcp_ctx: &McpPersistenceCtx,
    case_dir: &Path,
    jump_to_default_stage: bool,
) -> Result<CaseMeta, String> {
    let meta = load_case_meta(case_dir)?;
    let has_sqlite = case_dir.join("case_index.db").is_file();
    let vol_opt = if has_sqlite {
        CaseSqliteStore::open_or_create(case_dir).ok().and_then(|s| {
            meta.active_source_id
                .as_deref()
                .and_then(|sid| s.load_source_volume(sid).ok().flatten())
                .map(|(_, v)| v)
                .or_else(|| s.load_volume_state().ok().flatten().map(|(_, _, v)| v))
        })
    } else if let Ok(Some(legacy)) = load_legacy_json_manifest(case_dir) {
        let _ = save_manifest(
            case_dir,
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

    let mut st = state_rc.lock().unwrap();
    st.device_pool.clear();
    let cached_dev = meta
        .active_source()
        .or(meta.source_image.as_ref())
        .and_then(|s| st.device_pool.get_or_open(case_dir, s).ok());
    st.ingest_queue = None;
    st.ingest_event_rx = None;
    st.active_scope_source_id = None;
    st.active_scope_group = None;
    st.report_scope = ReportScope::All;
    st.composite_draft_paths.clear();
    st.active_case = Some(meta.clone());
    st.active_device = cached_dev;
    st.selected_entry = None;
    st.preview_offset = 0;
    st.verify_report_chain = false;
    let has_any_source = !meta.sources.is_empty() || meta.source_image.is_some();
    if let Some(vol) = vol_opt {
        let has_anomaly = vol.has_boot_anomaly;
        st.active_volume = Some(vol);
        apply_loaded_case_ui(win, state_rc, &mut st);
        if jump_to_default_stage {
            if has_any_source {
                win.set_active_stage(if has_anomaly { 1 } else { 2 });
            } else {
                win.set_active_stage(0);
            }
        }
    } else {
        st.active_volume = None;
        apply_loaded_case_ui(win, state_rc, &mut st);
        if jump_to_default_stage {
            win.set_active_stage(if !meta.sources.is_empty() { 2 } else { 0 });
        }
    }
    let should_max = jump_to_default_stage
        && has_any_source
        && should_auto_maximize_workspace(&mut st);
    drop(st);
    if should_max {
        maximize_window_once(win);
    }
    mcp_ctx.manager.set_active_case_id(Some(meta.case_id.clone()));
    mcp_ctx.recorder.set_fallback_case_dir(Some(case_dir.to_path_buf()));
    let (same_loaded, prev_mtime) = {
        let lm = mcp_ctx.loaded_meta.lock().unwrap();
        let same = lm
            .loaded_case_dir
            .as_deref()
            .map(|d| same_case_path(d, case_dir))
            .unwrap_or(false);
        (same, lm.loaded_file_mtime)
    };
    let disk_mtime = read_mcp_traces_mtime(case_dir);
    if !same_loaded || disk_mtime != prev_mtime {
        if let Some(res) = load_and_apply_case_mcp(case_dir, Some(&meta.case_id), mcp_ctx) {
            if !same_loaded {
                MCP_INSPECTOR_UI_STATE.with(|cell| {
                    cell.borrow_mut().pinned_preview_record = None;
                });
                win.set_mcp_selected_call_id(-1);
                win.set_mcp_inspector_mode(0);
            }
            sync_mcp_telemetry_ui(win, &res.snapshot);
            {
                let st_sync = state_rc.lock().unwrap();
                sync_mcp_findings_and_assets_ui(win, &st_sync, &res.snapshot.active_case_hint);
            }
            if res.has_activity {
                persist_last_mcp_case_dir(state_rc, case_dir);
            }
        }
    } else if disk_mtime.is_some()
        || !mcp_ctx.tracker.lock().unwrap().records.is_empty()
    {
        persist_last_mcp_case_dir(state_rc, case_dir);
    }
    Ok(meta)
}

fn sync_mcp_config_ui(win: &MainWindow, cfg: &AppConfig, active_port: u16) {
    let effective_port = if active_port > 0 {
        active_port
    } else {
        cfg.mcp_port.max(1)
    };
    win.set_mcp_port_text(SharedString::from(effective_port.to_string()));
    win.set_mcp_endpoint(SharedString::from(format!(
        "http://127.0.0.1:{effective_port}/mcp"
    )));
    win.set_mcp_bearer_token(SharedString::from(&cfg.mcp_bearer_token));
    win.set_mcp_workspace_root(SharedString::from(&cfg.workspace_root));
    win.set_mcp_auto_start(cfg.mcp_auto_start);
    win.set_mcp_allow_raw_pii(cfg.mcp_allow_raw_pii);

    let bridge_exe = resolve_bridge_binary_path();
    win.set_mcp_http_config_json(SharedString::from(build_http_client_config_json(
        effective_port,
        &cfg.mcp_bearer_token,
    )));
    win.set_mcp_bridge_config_json(SharedString::from(build_stdio_bridge_config_json(
        &bridge_exe,
        effective_port,
        &cfg.mcp_bearer_token,
    )));
    win.set_mcp_tool_catalog_text(SharedString::from(build_tool_catalog_summary()));
}

fn jump_label_for_record(rec: &McpTraceRecord) -> Option<String> {
    let cid = rec.case_id.as_deref().filter(|s| !s.trim().is_empty())?;
    if matches!(
        rec.target_name.as_str(),
        "seatool_pin_finding" | "seatool_list_findings"
    ) {
        return Some("查看案件证据篮".to_string());
    }
    if let Some(fid) = rec.file_id {
        return Some(format!("定位至文件 #{fid}"));
    }
    let label = match rec.phase {
        ForensicPhase::Structure => "查看卷结构",
        ForensicPhase::Report => "查看报告与日志",
        ForensicPhase::IocVerify => "查看文件线索",
        ForensicPhase::Discovery | ForensicPhase::Files => {
            if cid.is_empty() {
                return None;
            }
            "打开目标案件"
        }
    };
    Some(label.to_string())
}

struct McpInspectorUiState {
    last_call_id: i32,
    selected_hit_idx: usize,
    hex_encoding_mode: i32,
    req_folded: HashSet<String>,
    resp_folded: HashSet<String>,
    pinned_preview_record: Option<McpTraceRecord>,
    last_synced_case_hint: String,
    manual_catalog_cache: Vec<McpToolCatalogEntry>,
}

impl Default for McpInspectorUiState {
    fn default() -> Self {
        Self {
            last_call_id: -1,
            selected_hit_idx: 0,
            hex_encoding_mode: 0,
            req_folded: HashSet::new(),
            resp_folded: HashSet::new(),
            pinned_preview_record: None,
            last_synced_case_hint: String::new(),
            manual_catalog_cache: Vec::new(),
        }
    }
}

thread_local! {
    static MCP_INSPECTOR_UI_STATE: RefCell<McpInspectorUiState> =
        RefCell::new(McpInspectorUiState::default());
}

fn finding_phase_label(cat: FindingCategory) -> &'static str {
    match cat {
        FindingCategory::VolumeAnomaly | FindingCategory::OffsetHit => "02 卷结构探查",
        FindingCategory::EvidenceFile => "03 文件勘验",
        FindingCategory::CorrelatedClue => "04 线索与验真",
    }
}

fn resolve_mcp_target_case(
    win: &MainWindow,
    state: &AppState,
    active_case_hint: &str,
) -> Option<(PathBuf, CaseMeta, Option<VolumeAnalysis>)> {
    if let Some(meta) = &state.active_case {
        let dir = PathBuf::from(&meta.case_dir);
        let vol = state.active_volume.clone().or_else(|| {
            CaseSqliteStore::open_or_create(&dir)
                .ok()
                .and_then(|s| s.load_volume_state().ok().flatten())
                .map(|(_, _, v)| v)
        });
        return Some((dir, meta.clone(), vol));
    }

    let ws_root = resolve_default_workspace_root(&state.config);
    let hint = active_case_hint.trim();
    let ui_hint = win.get_mcp_active_case_hint().to_string();
    let fallback_label = win.get_mcp_findings_case_label().to_string();
    let candidate = if !hint.is_empty() {
        hint
    } else if !ui_hint.trim().is_empty() {
        ui_hint.trim()
    } else if !fallback_label.trim().is_empty() {
        fallback_label.trim()
    } else {
        return None;
    };

    let dir = resolve_case_dir(&ws_root, candidate).ok()?;
    let meta = load_case_meta(&dir).ok()?;
    let vol = CaseSqliteStore::open_or_create(&dir)
        .ok()
        .and_then(|s| s.load_volume_state().ok().flatten())
        .map(|(_, _, v)| v);
    Some((dir, meta, vol))
}

fn apply_selected_catalog_tool_ui(
    win: &MainWindow,
    entry: &McpToolCatalogEntry,
    reset_args: bool,
) {
    win.set_mcp_selected_tool_idx(entry.index as i32);
    win.set_mcp_sel_tool_catalog_name(SharedString::from(&entry.name));
    win.set_mcp_sel_tool_catalog_title(SharedString::from(&entry.title));
    win.set_mcp_sel_tool_catalog_phase(SharedString::from(&entry.phase_label));
    win.set_mcp_sel_tool_catalog_perm(SharedString::from(&entry.perm_label));
    win.set_mcp_sel_tool_catalog_mutating(entry.is_mutating);
    win.set_mcp_sel_tool_catalog_desc(SharedString::from(&entry.description));
    win.set_mcp_sel_tool_schema_json(SharedString::from(&entry.schema_json_pretty));
    if reset_args {
        win.set_mcp_manual_tool_args_json(SharedString::from(&entry.sample_args_json));
        win.set_mcp_manual_tool_status(SharedString::from(""));
        win.set_mcp_manual_tool_is_error(false);
    }
}

fn apply_tool_phase_filter_ui(win: &MainWindow, catalog: &[McpToolCatalogEntry]) {
    let phase_filter = win.get_mcp_tool_phase_filter();
    let mut last_phase: Option<usize> = None;
    let items: Vec<McpToolCatalogUiItem> = catalog
        .iter()
        .filter(|e| phase_filter < 0 || e.phase_idx as i32 == phase_filter)
        .map(|e| {
            let group_header = if last_phase != Some(e.phase_idx) {
                last_phase = Some(e.phase_idx);
                e.phase_label.clone()
            } else {
                String::new()
            };
            McpToolCatalogUiItem {
                tool_idx: e.index as i32,
                group_header: SharedString::from(group_header),
                phase_code: SharedString::from(&e.phase_code),
                phase_label: SharedString::from(&e.phase_label),
                tool_name: SharedString::from(&e.name),
                tool_title: SharedString::from(&e.title),
                short_desc: SharedString::from(truncate_ui_chars(&e.description, 88)),
                is_mutating: e.is_mutating,
                perm_label: SharedString::from(&e.perm_label),
            }
        })
        .collect();
    win.set_mcp_tool_items(ModelRc::new(VecModel::from(items)));
}

fn sync_mcp_findings_and_assets_ui(
    win: &MainWindow,
    state: &AppState,
    active_case_hint: &str,
) {
    let target = resolve_mcp_target_case(win, state, active_case_hint);
    let target_case_id = target.as_ref().map(|(_, m, _)| m.case_id.clone());
    win.set_mcp_findings_case_label(SharedString::from(
        target
            .as_ref()
            .map(|(_, m, _)| m.case_name.as_str())
            .unwrap_or(""),
    ));

    // 1. 同步 Tab C 顶部：仅绑定并展示当前唯一目标案件（不允许在此跨案切换）
    let case_chips: Vec<McpCaseChipUiItem> = match &target {
        Some((_, meta, _)) => {
            let is_fixed = meta.source_image.is_some();
            let label = if is_fixed {
                format!("当前案件：{} [已固证]", meta.case_name)
            } else {
                format!("当前案件：{} [未绑镜像]", meta.case_name)
            };
            vec![McpCaseChipUiItem {
                case_id: SharedString::from(&meta.case_id),
                label: SharedString::from(label),
                is_active: true,
                is_fixed,
            }]
        }
        None => Vec::new(),
    };
    win.set_mcp_discovered_cases_count(case_chips.len() as i32);
    win.set_mcp_asset_cases(ModelRc::new(VecModel::from(case_chips)));

    if let Some((_, meta, vol_opt)) = &target {
        if let Some(src) = &meta.source_image {
            let fname = Path::new(&src.path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&src.path);
            let headline = format!(
                "{} · {} · {} ({} B)",
                fname,
                src.container_format,
                format_size_human(src.total_bytes),
                src.total_bytes
            );
            win.set_mcp_has_mounted_volume(true);
            win.set_mcp_mounted_volume_headline(SharedString::from(headline));

            if let Some(vol) = vol_opt {
                let fs_name = vol
                    .bpb
                    .as_ref()
                    .map(|b| b.fs_kind.as_str())
                    .unwrap_or("未识别");
                let has_anom = vol.has_boot_anomaly || vol.sector0_sig_wiped;
                let mut sub = format!(
                    "活动 DBR #{} · FS: {} · 候选备份 {} 个",
                    vol.active_dbr_sector,
                    fs_name,
                    vol.candidate_dbrs.len()
                );
                if has_anom && !vol.anomaly_message.trim().is_empty() {
                    sub.push_str(&format!(" · ⚠ {}", truncate_ui_chars(&vol.anomaly_message, 64)));
                }
                win.set_mcp_mounted_volume_has_anomaly(has_anom);
                win.set_mcp_mounted_volume_subline(SharedString::from(sub));

                let sec_sz = vol.container.logical_sector_size.max(512) as u64;
                let mut parts: Vec<McpAssetPartUiItem> = vol
                    .partitions
                    .iter()
                    .map(|p| {
                        let end = p
                            .start_sector
                            .saturating_add(p.sector_count.saturating_sub(1));
                        let bytes = p.sector_count.saturating_mul(sec_sz);
                        McpAssetPartUiItem {
                            part_label: SharedString::from(format!("#{}", p.index)),
                            range_text: SharedString::from(format!(
                                "LBA #{}..#{} ({} 扇区)",
                                p.start_sector, end, p.sector_count
                            )),
                            size_text: SharedString::from(format_size_human(bytes)),
                            fs_type: SharedString::from(&p.type_desc),
                            is_anomaly: has_anom && p.start_sector == vol.active_dbr_sector,
                        }
                    })
                    .collect();
                if parts.is_empty() {
                    if let Some(bpb) = &vol.bpb {
                        let end = bpb
                            .dbr_sector
                            .saturating_add(bpb.total_sectors.saturating_sub(1));
                        let bytes = bpb
                            .total_sectors
                            .saturating_mul(bpb.bytes_per_sector.max(512) as u64);
                        parts.push(McpAssetPartUiItem {
                            part_label: SharedString::from("Vol0"),
                            range_text: SharedString::from(format!(
                                "DBR #{}..#{} ({} 扇区)",
                                bpb.dbr_sector, end, bpb.total_sectors
                            )),
                            size_text: SharedString::from(format_size_human(bytes)),
                            fs_type: SharedString::from(&bpb.fs_kind),
                            is_anomaly: has_anom,
                        });
                    }
                }
                win.set_mcp_asset_partitions(ModelRc::new(VecModel::from(parts)));
            } else {
                win.set_mcp_mounted_volume_has_anomaly(false);
                win.set_mcp_mounted_volume_subline(SharedString::from(
                    "已绑定源镜像（等待卷结构分析或索引加载）",
                ));
                win.set_mcp_asset_partitions(ModelRc::new(VecModel::default()));
            }
        } else {
            win.set_mcp_has_mounted_volume(false);
            win.set_mcp_mounted_volume_headline(SharedString::from(""));
            win.set_mcp_mounted_volume_subline(SharedString::from(""));
            win.set_mcp_mounted_volume_has_anomaly(false);
            win.set_mcp_asset_partitions(ModelRc::new(VecModel::default()));
        }
    } else {
        win.set_mcp_has_mounted_volume(false);
        win.set_mcp_mounted_volume_headline(SharedString::from(""));
        win.set_mcp_mounted_volume_subline(SharedString::from(""));
        win.set_mcp_mounted_volume_has_anomaly(false);
        win.set_mcp_asset_partitions(ModelRc::new(VecModel::default()));
    }

    // 2. 同步 Tab C 工具目录（单源自 tool_definitions + classify_mcp_request）
    let catalog = build_structured_tool_catalog(target_case_id.as_deref());
    win.set_mcp_tool_total_count(catalog.len() as i32);
    apply_tool_phase_filter_ui(win, &catalog);
    let cur_tool_idx = win.get_mcp_selected_tool_idx();
    if cur_tool_idx < 0 {
        if let Some(first) = catalog.first() {
            apply_selected_catalog_tool_ui(win, first, true);
        }
    } else if let Some(selected) = catalog.get(cur_tool_idx as usize) {
        apply_selected_catalog_tool_ui(win, selected, false);
    }
    MCP_INSPECTOR_UI_STATE.with(|cell| {
        cell.borrow_mut().manual_catalog_cache = catalog;
    });

    // 3. 同步 Tab B 本案勘验发现 (pinned findings + 系统里程碑)
    let Some((case_dir, meta, vol_opt)) = target else {
        win.set_mcp_findings_total_count(0);
        win.set_mcp_finding_cards(ModelRc::new(VecModel::default()));
        return;
    };

    let mut all_cards: Vec<McpFindingCardUiItem> = Vec::new();
    if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
        if let Ok(records) = store.list_findings(None, None, 0, 500) {
            for f in records {
                let status_code = match f.status {
                    FindingStatus::Pending => 0,
                    FindingStatus::Verified => 1,
                    FindingStatus::Excluded => 2,
                };
                all_cards.push(McpFindingCardUiItem {
                    card_id: f.id as i32,
                    is_milestone: false,
                    milestone_kind: 0,
                    milestone_index: 0,
                    title: SharedString::from(&f.title),
                    phase_label: SharedString::from(finding_phase_label(f.category)),
                    category_label: SharedString::from(f.category.as_str()),
                    anchor_text: SharedString::from(&f.evidence_anchor),
                    raw_excerpt: SharedString::from(truncate_ui_chars(&f.raw_excerpt, 200)),
                    reasoning: SharedString::from(&f.reasoning),
                    status_code,
                    status_label: SharedString::from(f.status.display_label()),
                    meta_text: SharedString::from(format!(
                        "{} · {} · 来源: {}",
                        f.actor, f.created_at_utc, f.verification_source
                    )),
                });
            }
        }
    }

    if let Some(vol) = &vol_opt {
        if vol.has_boot_anomaly || vol.sector0_sig_wiped {
            let sec_sz = vol.container.logical_sector_size.max(512) as u64;
            let byte_off = vol.active_dbr_sector.saturating_mul(sec_sz);
            let title = if vol.has_boot_anomaly {
                format!("卷异常点 · 活动 DBR #{} 引导异常", vol.active_dbr_sector)
            } else {
                "0 号扇区引导签名抹除告警 (55 AA 缺失)".to_string()
            };
            let fs_name = vol
                .bpb
                .as_ref()
                .map(|b| b.fs_kind.as_str())
                .unwrap_or("未识别");
            all_cards.push(McpFindingCardUiItem {
                card_id: -1,
                is_milestone: true,
                milestone_kind: 1,
                milestone_index: 0,
                title: SharedString::from(title),
                phase_label: SharedString::from("02 卷结构探查"),
                category_label: SharedString::from("卷异常点"),
                anchor_text: SharedString::from(format!(
                    "0x{:08X} (LBA #{})",
                    byte_off, vol.active_dbr_sector
                )),
                raw_excerpt: SharedString::from(format!(
                    "活动 DBR #{}; 候选备份 {} 个{}",
                    vol.active_dbr_sector,
                    vol.candidate_dbrs.len(),
                    if vol.sector0_sig_wiped {
                        "; LBA #0 0x1FE (55 AA) 异常"
                    } else {
                        ""
                    }
                )),
                reasoning: SharedString::from(&vol.anomaly_message),
                status_code: 3,
                status_label: SharedString::from("系统固化"),
                meta_text: SharedString::from(format!(
                    "容器: {} · 文件系统: {}",
                    vol.container.format_name, fs_name
                )),
            });
        }
    }

    for (idx, exp) in meta.exported_files.iter().enumerate() {
        let fname = Path::new(&exp.export_rel_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&exp.export_rel_path);
        all_cards.push(McpFindingCardUiItem {
            card_id: -((idx + 2) as i32),
            is_milestone: true,
            milestone_kind: 2,
            milestone_index: idx as i32,
            title: SharedString::from(format!("已导出隔离沙箱副本 #{} · {}", idx + 1, fname)),
            phase_label: SharedString::from("05 报告固定"),
            category_label: SharedString::from("沙箱副本"),
            anchor_text: SharedString::from(&exp.export_rel_path),
            raw_excerpt: SharedString::from(format!("SHA-256: {}", exp.sha256)),
            reasoning: SharedString::from(format!(
                "源自 {} · 大小 {} ({} B) · 只读隔离至 exports/",
                exp.source_path,
                format_size_human(exp.size_bytes),
                exp.size_bytes
            )),
            status_code: 3,
            status_label: SharedString::from("系统固化"),
            meta_text: SharedString::from(format!("导出时间: {}", exp.exported_at_utc)),
        });
    }

    win.set_mcp_findings_total_count(all_cards.len() as i32);
    let f_filter = win.get_mcp_findings_filter();
    let filtered_cards: Vec<McpFindingCardUiItem> = all_cards
        .into_iter()
        .filter(|c| match f_filter {
            1 => !c.is_milestone,
            2 => !c.is_milestone && c.status_code == 0,
            3 => !c.is_milestone && c.status_code == 1,
            4 => c.is_milestone,
            _ => true,
        })
        .collect();
    win.set_mcp_finding_cards(ModelRc::new(VecModel::from(filtered_cards)));
}

fn jump_workbench_to_sector_recorded(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    sec: u64,
    target_hint: &str,
    toast_msg: &str,
) {
    let mut st = st_rc.lock().unwrap();
    let has_evidence = st.active_device.is_some()
        || st
            .active_case
            .as_ref()
            .is_some_and(|m| m.source_image.is_some());
    if !has_evidence {
        show_toast(w, "请先打开含原始镜像的案件", true);
        return;
    }
    record_jump_snapshot(w, &mut st, target_hint);
    st.workbench_sector = sec;
    refresh_sector_workbench_ui(w, &mut st);
    drop(st);
    w.set_struct_subview(1);
    w.set_active_stage(1);
    show_toast(w, toast_msg, false);
}

fn jump_bookmark_by_id(w: &MainWindow, st_rc: &Arc<Mutex<AppState>>, bm_id: u64) {
    let case_dir_opt = {
        let st = st_rc.lock().unwrap();
        st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
    };
    let Some(case_dir) = case_dir_opt else { return };
    let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
    let bookmarks = store.list_bookmarks().unwrap_or_default();
    let Some(bm) = bookmarks.into_iter().find(|b| b.id == bm_id) else {
        show_toast(w, &format!("未找到书签 #{bm_id}"), true);
        return;
    };
    jump_workbench_to_sector_recorded(
        w,
        st_rc,
        bm.anchor.start_sector,
        &format!("书签 #{} · {} (LBA #{})", bm.id, bm.title, bm.anchor.start_sector),
        &format!("已定位书签 #{} · LBA #{}", bm.id, bm.anchor.start_sector),
    );
}

fn jump_carved_sector_by_id(w: &MainWindow, st_rc: &Arc<Mutex<AppState>>, carved_id: u64) {
    let case_dir_opt = {
        let st = st_rc.lock().unwrap();
        st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
    };
    let Some(case_dir) = case_dir_opt else { return };
    let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
    let Ok(Some(hit)) = store.get_carved_hit_by_id(carved_id) else {
        show_toast(w, &format!("未找到雕复命中 #{carved_id}"), true);
        return;
    };
    jump_workbench_to_sector_recorded(
        w,
        st_rc,
        hit.sector,
        &format!("雕复 #{} {} · LBA #{}", hit.id, hit.signature_kind, hit.sector),
        &format!("已定位雕复命中 #{} · LBA #{}", hit.id, hit.sector),
    );
}

fn jump_to_case_file_ui(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    fid: usize,
    target_hint: &str,
    toast_msg: Option<&str>,
) {
    let needs_filter_reset = w.get_active_pill() != 0
        || w.get_selected_partition_filter() >= 0
        || !w.get_selected_dir_filter().is_empty()
        || !w.get_file_search_query().is_empty()
        || w.get_dir_index() > 0
        || w.get_ext_index() > 0
        || w.get_magic_type_index() > 0;
    {
        let mut st = st_rc.lock().unwrap();
        record_jump_snapshot(w, &mut st, target_hint);
        if needs_filter_reset {
            w.set_active_pill(0);
            w.set_selected_tree_index(0);
            w.set_selected_partition_filter(-1);
            w.set_selected_dir_filter(SharedString::from(""));
            w.set_dir_index(0);
            w.set_ext_index(0);
            w.set_magic_type_index(0);
            w.set_active_scope_label(SharedString::from(""));
            w.set_file_search_query(SharedString::from(""));
            dispatch_file_search_async(w, &st, false);
        }
    }
    w.set_show_detail_pane(true);
    w.set_files_subview(0);
    w.set_active_stage(2);
    w.invoke_file_row_clicked(fid as i32);
    if let Some(msg) = toast_msg {
        show_toast(w, msg, false);
    }
}

fn jump_to_finding_anchor_ui(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    finding_id: i32,
) {
    if finding_id <= 0 {
        return;
    }
    let (case_dir_opt, has_evidence, sec_sz) = {
        let st = st_rc.lock().unwrap();
        (
            st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)),
            st.active_device.is_some()
                || st
                    .active_case
                    .as_ref()
                    .is_some_and(|m| m.source_image.is_some()),
            st.active_device
                .as_ref()
                .map(|d| d.sector_size().max(512) as u64)
                .unwrap_or(512),
        )
    };
    let Some(case_dir) = case_dir_opt else { return };
    let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
    let Ok(Some(rec)) = store.get_finding_by_id(finding_id as u64) else {
        show_toast(w, &format!("未找到线索 #{finding_id}"), true);
        return;
    };
    if !has_evidence {
        show_toast(w, "请先打开含原始镜像的案件", true);
        return;
    }
    let target_fid = rec.resolved_file_id.or_else(|| {
        store
            .find_file_by_anchor_path(&rec.evidence_anchor)
            .ok()
            .flatten()
            .map(|e| e.id)
    });
    if let Some(fid) = target_fid {
        if matches!(store.get_file_by_id(fid), Ok(Some(_))) {
            jump_to_case_file_ui(
                w,
                st_rc,
                fid,
                &format!("线索 #{} 涉案文件 #{fid} ({})", rec.id, rec.evidence_anchor),
                Some(&format!("已定位线索 #{} 涉案文件 #{fid}", rec.id)),
            );
            return;
        }
    }
    let sec = rec.resolved_sector.or_else(|| {
        rec.resolved_byte_offset
            .or_else(|| parse_anchor_physical_offset(&rec.evidence_anchor, sec_sz))
            .map(|off| off / sec_sz)
    });
    if let Some(s) = sec {
        jump_workbench_to_sector_recorded(
            w,
            st_rc,
            s,
            &format!("线索 #{} 物理扇区 LBA #{s}", rec.id),
            &format!("已定位线索 #{} 物理扇区 LBA #{s}", rec.id),
        );
    } else {
        show_toast(w, "该线索暂无底层文件或扇区锚点可定位", true);
    }
}

fn open_case_file_preview(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    file_id_opt: Option<usize>,
) {
    if w.get_is_busy() {
        return;
    }
    let (case_dir, actor, source, bpb, existing_exports, cached_dev, entry_opt) = {
        let st = st_rc.lock().unwrap();
        let Some(meta) = &st.active_case else { return };
        let Some(src) = &meta.source_image else { return };
        let bpb = st
            .active_volume
            .as_ref()
            .and_then(|v| v.bpb.clone())
            .unwrap_or_default();
        let entry_opt = match file_id_opt {
            Some(fid) => st
                .selected_entry
                .as_ref()
                .filter(|e| e.id == fid)
                .cloned()
                .or_else(|| {
                    CaseSqliteStore::open_or_create(Path::new(&meta.case_dir))
                        .ok()
                        .and_then(|s| s.get_file_by_id(fid).ok().flatten())
                }),
            None => st.selected_entry.clone(),
        };
        (
            PathBuf::from(&meta.case_dir),
            meta.actor.clone(),
            src.clone(),
            bpb,
            meta.exported_files.clone(),
            st.active_device.clone(),
            entry_opt,
        )
    };

    let Some(entry) = entry_opt else {
        show_toast(w, "请先选择需要打开的文件。", false);
        return;
    };

    if let Err((is_sec_block, msg)) = validate_safe_open_entry(&entry) {
        if is_sec_block {
            let _ = append_log(
                &case_dir,
                &actor,
                "FILE_OPEN_BLOCKED",
                &entry.path,
                AuditStatus::Blocked,
            );
            let st = st_rc.lock().unwrap();
            sync_audit_count_and_report_ui(w, &st);
        }
        show_toast(w, &msg, is_sec_block);
        return;
    }

    let reusable_export = existing_exports.into_iter().rev().find(|r| {
        r.source_path == entry.path
            && r.size_bytes == entry.size
            && Path::new(&r.export_abs_path).is_file()
            && (entry.sha256.len() != 64 || r.sha256 == entry.sha256)
    });

    w.set_is_busy(true);
    w.set_progress_value(0.35);
    w.set_progress_text(SharedString::from(format!("正在准备只读打开 {}...", entry.name)));

    let weak_bg = w.as_weak();
    let st_bg = st_rc.clone();
    std::thread::spawn(move || {
        let mut newly_exported: Option<ExportRecord> = None;
        let export_abs_res: Result<PathBuf, String> = match reusable_export {
            Some(rec) => Ok(PathBuf::from(rec.export_abs_path)),
            None => {
                let dev_res = match cached_dev {
                    Some(d) => Ok(d),
                    None => open_image_device(Path::new(&source.path)),
                };
                dev_res
                    .and_then(|dev| {
                        export_entry_copy_from_device(
                            dev.as_ref(),
                            &bpb,
                            &entry,
                            &case_dir,
                            &actor,
                        )
                    })
                    .map(|rec| {
                        let p = PathBuf::from(&rec.export_abs_path);
                        newly_exported = Some(rec);
                        p
                    })
            }
        };

        let open_res: Result<String, String> = export_abs_res.and_then(|exp_path| {
            if let Some(rec) = newly_exported {
                sea_tool::case_store::update_source_meta(&case_dir, &source, |m| {
                    m.exported_files.push(rec)
                })?;
            }
            let preview_path = stage_readonly_preview_copy(&case_dir, &entry, &exp_path)?;
            win_shell_open::open_path_with_default_app(&preview_path)?;
            let preview_name = preview_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| entry.name.clone());
            let _ = append_log(
                &case_dir,
                &actor,
                "FILE_OPEN_PREVIEW",
                &format!("{} -> exports/.preview/{preview_name}", entry.path),
                AuditStatus::Success,
            );
            Ok(preview_name)
        });

        let _ = weak_bg.upgrade_in_event_loop(move |ui| {
            ui.set_is_busy(false);
            if !showing_source(&ui, &case_dir, &source) {
                return;
            }
            let mut st = st_bg.lock().unwrap();
            if let Ok(meta) = load_case_meta(&case_dir) {
                st.active_case = Some(meta);
            }
            sync_audit_count_and_report_ui(&ui, &st);
            match open_res {
                Ok(preview_name) => show_toast(
                    &ui,
                    &format!("已调用系统默认程序只读打开: {preview_name}"),
                    false,
                ),
                Err(err) => show_toast(&ui, &err, true),
            }
        });
    });
}

fn export_case_file_copy(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    file_id_opt: Option<usize>,
) {
    if w.get_is_busy() {
        return;
    }
    let (case_dir, actor, source, bpb, entry, cached_dev) = {
        let st = st_rc.lock().unwrap();
        let Some(meta) = &st.active_case else { return };
        let Some(src) = &meta.source_image else { return };
        let Some(vol) = &st.active_volume else { return };
        let bpb = vol.bpb.clone().unwrap_or_default();
        let entry_opt = match file_id_opt {
            Some(fid) => st
                .selected_entry
                .as_ref()
                .filter(|e| e.id == fid)
                .cloned()
                .or_else(|| {
                    CaseSqliteStore::open_or_create(Path::new(&meta.case_dir))
                        .ok()
                        .and_then(|s| s.get_file_by_id(fid).ok().flatten())
                }),
            None => st.selected_entry.clone(),
        };
        let Some(entry) = entry_opt else {
            show_toast(w, "未找到可导出的目标文件。", true);
            return;
        };
        (
            PathBuf::from(&meta.case_dir),
            meta.actor.clone(),
            src.clone(),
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
            None => open_image_device(Path::new(&source.path)),
        };
        let res = dev_res.and_then(|dev| {
            let rec = export_entry_copy_from_device(dev.as_ref(), &bpb, &entry, &case_dir, &actor)?;
            sea_tool::case_store::update_source_meta(&case_dir, &source, |m| {
                m.exported_files.push(rec.clone())
            })?;
            Ok(rec)
        });

        let _ = weak_bg.upgrade_in_event_loop(move |ui| {
            ui.set_is_busy(false);
            if !showing_source(&ui, &case_dir, &source) {
                return;
            }
            match res {
                Ok(rec) => {
                    let mut st = st_bg.lock().unwrap();
                    if let Ok(meta) = load_case_meta(&case_dir) {
                        st.active_case = Some(meta);
                    }
                    sync_audit_count_and_report_ui(&ui, &st);
                    show_toast_with_path(
                        &ui,
                        &format!(
                            "已提取只读副本至 {} (SHA-256: {}...)",
                            rec.export_rel_path,
                            &rec.sha256[..12.min(rec.sha256.len())]
                        ),
                        false,
                        Some(Path::new(&rec.export_abs_path)),
                    );
                }
                Err(e) => show_toast(&ui, &e, true),
            }
        });
    });
}

fn execute_mcp_record_jump(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    mgr: &Arc<EmbeddedMcpManager>,
    mcp: &McpPersistenceCtx,
    rec: &McpTraceRecord,
    fallback_finding_id: Option<i32>,
) {
    if let Some(cid) = rec.case_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let already_open = {
            let st = st_rc.lock().unwrap();
            st.active_case
                .as_ref()
                .map(|m| m.case_id == cid || m.case_name == cid)
                .unwrap_or(false)
        };
        if !already_open {
            let ws_root = mgr.server().workspace_root_path();
            match resolve_case_dir(&ws_root, cid) {
                Ok(case_dir) => {
                    if let Err(e) = open_case_from_dir(w, st_rc, mcp, &case_dir, false) {
                        show_toast(w, &e, true);
                        return;
                    }
                }
                Err(e) => {
                    show_toast(w, &e.message, true);
                    return;
                }
            }
        }
    }

    if matches!(
        rec.target_name.as_str(),
        "seatool_pin_finding" | "seatool_list_findings"
    ) {
        {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "04 案件证据篮");
            sync_audit_count_and_report_ui(w, &st);
        }
        w.set_report_tab(2);
        w.set_active_stage(if w.get_case_state() >= 1 { 3 } else { 0 });
        return;
    }

    if matches!(
        rec.target_name.as_str(),
        "seatool_add_bookmark"
            | "seatool_add_evidence_edge"
            | "seatool_get_evidence_graph"
            | "seatool_get_host_artifacts"
    ) {
        let case_dir_opt = {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "03 证据与工件因果图谱");
            st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
        };
        sync_artifacts_and_graph_ui(w, case_dir_opt.as_deref());
        w.set_files_subview(3);
        w.set_active_stage(if w.get_case_state() == 2 { 2 } else { 0 });
        return;
    }

    if let Some(fid) = rec.file_id {
        if w.get_case_state() == 2 {
            let in_store = {
                let st = st_rc.lock().unwrap();
                st.active_case.as_ref().is_some_and(|m| {
                    CaseSqliteStore::open_or_create(Path::new(&m.case_dir))
                        .ok()
                        .and_then(|s| s.get_file_by_id(fid).ok().flatten())
                        .is_some()
                })
            };
            if in_store {
                let hint = if rec.args_summary.is_empty() {
                    format!("涉案文件 #{fid}")
                } else {
                    format!("涉案文件 #{fid} · {}", rec.args_summary)
                };
                jump_to_case_file_ui(
                    w,
                    st_rc,
                    fid,
                    &hint,
                    Some(&format!("已定位涉案文件 #{fid}")),
                );
                return;
            }
            if let Some(sec) = rec.sector {
                jump_workbench_to_sector_recorded(
                    w,
                    st_rc,
                    sec,
                    &format!("涉案文件 #{fid} 关联扇区 LBA #{sec}"),
                    &format!("文件 #{fid} 属跨分区记录，已定位 LBA #{sec}"),
                );
                return;
            }
        }
        let mut st = st_rc.lock().unwrap();
        record_jump_snapshot(w, &mut st, "01 案件（等待装载源镜像）");
        drop(st);
        w.set_active_stage(0);
        return;
    }

    if let Some(sec) = rec.sector {
        if w.get_case_state() == 2 {
            jump_workbench_to_sector_recorded(
                w,
                st_rc,
                sec,
                &format!("物理扇区 LBA #{sec}"),
                &format!("已定位物理扇区 LBA #{sec}"),
            );
            return;
        }
    }

    if let Some(find_id) = fallback_finding_id.filter(|&id| id > 0) {
        {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, &format!("04 证据篮 · 线索 #{find_id}"));
            sync_audit_count_and_report_ui(w, &st);
        }
        w.set_selected_finding_id(find_id);
        w.set_report_tab(2);
        w.set_active_stage(if w.get_case_state() >= 1 { 3 } else { 0 });
        return;
    }

    match rec.phase {
        ForensicPhase::Structure => {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "02 卷与分区结构");
            drop(st);
            w.set_active_stage(if w.get_case_state() == 2 { 1 } else { 0 });
        }
        ForensicPhase::Report => {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "04 取证勘验报告");
            sync_audit_count_and_report_ui(w, &st);
            drop(st);
            w.set_active_stage(if w.get_case_state() >= 1 { 3 } else { 0 });
        }
        ForensicPhase::IocVerify => {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "04 案件证据篮");
            sync_audit_count_and_report_ui(w, &st);
            drop(st);
            w.set_report_tab(2);
            w.set_active_stage(if w.get_case_state() >= 1 { 3 } else { 0 });
        }
        ForensicPhase::Discovery | ForensicPhase::Files => {
            let mut st = st_rc.lock().unwrap();
            record_jump_snapshot(w, &mut st, "01 案件总览");
            drop(st);
            w.set_active_stage(0);
        }
    }
}

fn build_device_hex_preview_hit(
    dev: &dyn VirtualBlockDevice,
    hit_index: usize,
    byte_offset: u64,
    highlight_len: usize,
    snippet: String,
    policy: RedactionPolicy,
) -> Option<McpSearchHitPreview> {
    let total = dev.logical_size();
    if byte_offset >= total {
        return None;
    }
    let sec_sz = dev.sector_size().max(512) as u64;
    let lead = 32u64;
    let win_base = byte_offset.saturating_sub(lead) & !0xFu64;
    let avail = total.saturating_sub(win_base).min(256) as usize;
    if avail == 0 {
        return None;
    }
    let mut raw = vec![0u8; avail];
    let n = dev.read_at(win_base, &mut raw).ok()?;
    raw.truncate(n);
    if raw.is_empty() {
        return None;
    }
    let (redacted_window_bytes, masked_flags) = mask_raw_preview_bytes(&raw, policy);
    let hl_start = (byte_offset.saturating_sub(win_base) as usize).min(redacted_window_bytes.len());
    let hl_end = hl_start
        .saturating_add(highlight_len.max(1))
        .min(redacted_window_bytes.len());
    Some(McpSearchHitPreview {
        hit_index,
        byte_offset,
        offset_hex: format!("0x{byte_offset:08X}"),
        sector: byte_offset / sec_sz,
        sector_offset: byte_offset % sec_sz,
        summary_snippet: snippet,
        window_base_offset: win_base,
        redacted_window_bytes,
        masked_flags,
        highlight_rel_start: hl_start,
        highlight_rel_end: hl_end,
        fallback_hex: String::new(),
        fallback_ascii: String::new(),
    })
}

fn build_finding_anchor_preview_record(
    win: &MainWindow,
    state: &AppState,
    active_case_hint: &str,
    card_id: i32,
    milestone_kind: i32,
    milestone_index: i32,
) -> Result<McpTraceRecord, String> {
    let Some((case_dir, meta, vol_opt)) = resolve_mcp_target_case(win, state, active_case_hint)
    else {
        return Err("未能定位目标案件目录".to_string());
    };
    let policy = if state.config.mcp_allow_raw_pii {
        RedactionPolicy::Raw
    } else {
        RedactionPolicy::Masked
    };
    let dev_opt: Option<Arc<dyn VirtualBlockDevice>> = if state
        .active_case
        .as_ref()
        .is_some_and(|m| m.case_id == meta.case_id)
        && state.active_device.is_some()
    {
        state.active_device.clone()
    } else {
        meta.source_image
            .as_ref()
            .and_then(|s| open_image_device(Path::new(&s.path)).ok())
    };
    let sec_sz = dev_opt
        .as_ref()
        .map(|d| d.sector_size().max(512) as u64)
        .or_else(|| {
            vol_opt
                .as_ref()
                .map(|v| v.container.logical_sector_size.max(512) as u64)
        })
        .unwrap_or(512);

    let mut security = McpSecurityAuditView {
        readonly_badge: "rb 只读物理句柄就绪".to_string(),
        readonly_detail: "仅以只读文件描述符读取目标镜像物理区域，严禁任何写盘操作。".to_string(),
        readonly_is_alert: false,
        redaction_policy: format!("{policy:?}").to_ascii_lowercase(),
        dlp_total_masks: 0,
        dlp_rules: Vec::new(),
        dlp_telemetry: McpDlpTelemetry::default(),
        dlp_summary: match policy {
            RedactionPolicy::Raw => "原始视图 (已开启 allow_raw_pii)".to_string(),
            _ => "已启用 Hex/文本脱敏掩码".to_string(),
        },
        prompt_badge: "本地核验直读".to_string(),
        prompt_detail: "来自本地 SQLite / 只读镜像直接预览，未经过外部 AI 指令上下文。".to_string(),
        prompt_is_warn: false,
        injection_scan: McpInjectionScanTelemetry {
            status: "clean".to_string(),
            suspicious_count: 0,
            matched_rules: Vec::new(),
            detail: "来自本地 SQLite / 只读镜像直接预览，未经过外部 AI 指令上下文。".to_string(),
        },
        has_custody: true,
        source_image_sha256: meta
            .source_image
            .as_ref()
            .map(|s| s.initial_sha256.clone())
            .unwrap_or_default(),
        artifact_label: String::new(),
        artifact_sha256: String::new(),
        audit_seq_label: String::new(),
        audit_entry_hash: String::new(),
        audit_prev_hash: String::new(),
    };
    if let Ok(logs) = read_logs_desc(&case_dir) {
        if let Some(latest) = logs.first() {
            security.audit_seq_label =
                format!("Seq #{} · {} ({})", latest.seq, latest.action, latest.status);
            security.audit_entry_hash = latest.entry_sha256.clone();
            security.audit_prev_hash = latest.prev_hash.clone();
        }
    }

    if milestone_kind == 2 {
        let idx = usize::try_from(milestone_index).map_err(|_| "无效导出副本序号".to_string())?;
        let exp = meta
            .exported_files
            .get(idx)
            .ok_or_else(|| format!("未找到沙箱导出副本 #{}", idx + 1))?;
        security.artifact_label = format!("导出产物 ({})", exp.export_rel_path);
        security.artifact_sha256 = exp.sha256.clone();
        let req_json = serde_json::json!({
            "milestone": format!("sandbox_export#{}", idx + 1),
            "case_id": meta.case_id,
            "export_rel_path": exp.export_rel_path,
        });
        let resp_json = serde_json::to_value(exp).unwrap_or_else(|_| serde_json::json!({}));
        let detail = McpTraceDetail {
            request_json: req_json.clone(),
            request_json_pretty: serde_json::to_string_pretty(&req_json).unwrap_or_default(),
            response_json: resp_json.clone(),
            response_json_pretty: serde_json::to_string_pretty(&resp_json).unwrap_or_default(),
            preview_kind: McpPreviewKind::SandboxExport,
            export_info: Some(McpSandboxExportPreview {
                sandbox_abs_path: exp.export_abs_path.clone(),
                sandbox_rel_path: exp.export_rel_path.clone(),
                size_bytes: exp.size_bytes,
                size_human: format_size_human(exp.size_bytes),
                sha256: exp.sha256.clone(),
                source_desc: exp.source_path.clone(),
                verify_note: format!(
                    "沙箱只读固化副本 #{} · 导出于 {}",
                    idx + 1,
                    exp.exported_at_utc
                ),
            }),
            security,
            ..McpTraceDetail::default()
        };
        return Ok(McpTraceRecord {
            call_id: 0,
            timestamp_hms: current_hms_utc(),
            actor: meta.actor.clone(),
            rpc_method: "ui/finding_anchor".to_string(),
            target_name: "finding_anchor_preview".to_string(),
            phase: ForensicPhase::Report,
            direction_title: format!("沙箱导出副本 #{} · {}", idx + 1, exp.export_rel_path),
            phase_caption: String::new(),
            case_id: Some(meta.case_id.clone()),
            file_id: None,
            sector: None,
            args_summary: exp.export_rel_path.clone(),
            client_intent: Some("审阅沙箱导出隔离路径与 SHA-256".to_string()),
            result_summary: format!("{} · SHA-256 已固化", format_size_human(exp.size_bytes)),
            duration_ms: 0,
            response_bytes: detail.response_json_pretty.len(),
            payload_bytes: detail.response_json_pretty.len(),
            estimated_tokens: (detail.response_json_pretty.len() + 3) / 4,
            dlp_hits: detail.security.dlp_telemetry.clone(),
            injection_scan: detail.security.injection_scan.clone(),
            export_sha256: Some(exp.sha256.clone()),
            status: McpCallStatus::Success,
            error_code: None,
            retry_count: 0,
            is_mutating: false,
            detail: Arc::new(detail),
        });
    }

    if milestone_kind == 1 {
        let vol = vol_opt.ok_or_else(|| "当前案件尚未生成卷结构分析".to_string())?;
        let dbr_off = vol.active_dbr_sector.saturating_mul(sec_sz);
        let mut hits = Vec::new();
        if let Some(dev) = &dev_opt {
            if let Some(h) = build_device_hex_preview_hit(
                dev.as_ref(),
                1,
                dbr_off,
                16,
                format!("活动 DBR #{} 扇区首部", vol.active_dbr_sector),
                policy,
            ) {
                hits.push(h);
            }
            if vol.sector0_sig_wiped {
                if let Some(h) = build_device_hex_preview_hit(
                    dev.as_ref(),
                    hits.len() + 1,
                    0x1FE.min(dev.logical_size().saturating_sub(1)),
                    2,
                    "LBA #0 0x1FE (55 AA 引导签名位置)".to_string(),
                    policy,
                ) {
                    hits.push(h);
                }
            }
        }
        let mut detail = McpTraceDetail {
            request_json: serde_json::json!({
                "milestone": "volume_anomaly",
                "case_id": meta.case_id,
                "active_dbr_sector": vol.active_dbr_sector,
            }),
            response_json: serde_json::to_value(&vol).unwrap_or_else(|_| serde_json::json!({})),
            security,
            ..McpTraceDetail::default()
        };
        detail.request_json_pretty =
            serde_json::to_string_pretty(&detail.request_json).unwrap_or_default();
        detail.response_json_pretty =
            serde_json::to_string_pretty(&detail.response_json).unwrap_or_default();
        if !hits.is_empty() {
            detail.preview_kind = McpPreviewKind::SearchHits;
            detail.search_hits = hits;
        } else {
            detail.preview_kind = McpPreviewKind::VolumeProps;
            detail.vol_anomaly_note = vol.anomaly_message.clone();
            if vol.has_boot_anomaly {
                detail.vol_anomalies.push(McpAnomalyBadge {
                    label: format!("活动 DBR #{} 引导异常", vol.active_dbr_sector),
                    severity: 2,
                });
            }
            if vol.sector0_sig_wiped {
                detail.vol_anomalies.push(McpAnomalyBadge {
                    label: "0 号扇区 0x1FE (55 AA) 签名异常".to_string(),
                    severity: 2,
                });
            }
        }
        return Ok(McpTraceRecord {
            call_id: 0,
            timestamp_hms: current_hms_utc(),
            actor: meta.actor.clone(),
            rpc_method: "ui/finding_anchor".to_string(),
            target_name: "finding_anchor_preview".to_string(),
            phase: ForensicPhase::Structure,
            direction_title: format!("卷异常点锚点预览 · 活动 DBR #{}", vol.active_dbr_sector),
            phase_caption: String::new(),
            case_id: Some(meta.case_id.clone()),
            file_id: None,
            sector: Some(vol.active_dbr_sector),
            args_summary: format!("0x{dbr_off:08X} (LBA #{})", vol.active_dbr_sector),
            client_intent: Some("在右侧 Hex 与结构详情中复核卷引导异常".to_string()),
            result_summary: vol.anomaly_message.clone(),
            duration_ms: 0,
            response_bytes: detail.response_json_pretty.len(),
            payload_bytes: detail.response_json_pretty.len(),
            estimated_tokens: (detail.response_json_pretty.len() + 3) / 4,
            dlp_hits: detail.security.dlp_telemetry.clone(),
            injection_scan: detail.security.injection_scan.clone(),
            export_sha256: None,
            status: McpCallStatus::Success,
            error_code: None,
            retry_count: 0,
            is_mutating: false,
            detail: Arc::new(detail),
        });
    }

    if card_id <= 0 {
        return Err("无效线索或里程碑标识".to_string());
    }
    let store = CaseSqliteStore::open_or_create(&case_dir)?;
    let rec: FindingRecord = store
        .get_finding_by_id(card_id as u64)?
        .ok_or_else(|| format!("未找到线索 #{card_id}"))?;

    if let Some(sha) = &rec.anchor_sha256 {
        security.artifact_label = format!("线索 #{} 锚点哈希", rec.id);
        security.artifact_sha256 = sha.clone();
    }

    let mut preview_hits = Vec::new();
    let mut resolved_fid = rec.resolved_file_id;
    let mut resolved_sec = rec.resolved_sector;

    if let Some(dev) = &dev_opt {
        let phys_off = rec
            .resolved_byte_offset
            .or_else(|| rec.resolved_sector.map(|s| s.saturating_mul(sec_sz)))
            .or_else(|| parse_anchor_physical_offset(&rec.evidence_anchor, sec_sz));
        if let Some(off) = phys_off {
            resolved_sec.get_or_insert(off / sec_sz);
            if let Some(h) = build_device_hex_preview_hit(
                dev.as_ref(),
                1,
                off,
                16,
                format!("线索 #{} 物理锚点 {}", rec.id, rec.evidence_anchor),
                policy,
            ) {
                preview_hits.push(h);
            }
        } else {
            let entry_opt = if let Some(fid) = resolved_fid {
                store.get_file_by_id(fid).ok().flatten()
            } else {
                store.find_file_by_anchor_path(&rec.evidence_anchor).ok().flatten()
            };
            if let Some(entry) = entry_opt {
                resolved_fid = Some(entry.id);
                if resolved_sec.is_none() {
                    resolved_sec = entry.first_sector;
                }
                if security.artifact_sha256.is_empty() && !entry.sha256.is_empty() {
                    security.artifact_label = format!("涉案文件 #{} ({})", entry.id, entry.name);
                    security.artifact_sha256 = entry.sha256.clone();
                }
                if let Ok(raw) = read_entry_window(dev.as_ref(), &entry, 0, 256) {
                    if !raw.is_empty() {
                        let (redacted_window_bytes, masked_flags) =
                            mask_raw_preview_bytes(&raw, policy);
                        let hl_end = 16usize.min(redacted_window_bytes.len());
                        preview_hits.push(McpSearchHitPreview {
                            hit_index: 1,
                            byte_offset: 0,
                            offset_hex: "0x00000000".to_string(),
                            sector: entry.first_sector.unwrap_or(0),
                            sector_offset: 0,
                            summary_snippet: format!(
                                "涉案文件 #{} {} 首部 256 B ({} B)",
                                entry.id, entry.path, entry.size
                            ),
                            window_base_offset: 0,
                            redacted_window_bytes,
                            masked_flags,
                            highlight_rel_start: 0,
                            highlight_rel_end: hl_end,
                            fallback_hex: String::new(),
                            fallback_ascii: String::new(),
                        });
                    }
                }
            }
        }
    }

    let req_json = serde_json::json!({
        "finding_id": rec.id,
        "case_id": rec.case_id,
        "evidence_anchor": rec.evidence_anchor,
        "anchor_kind": rec.anchor_kind,
    });
    let resp_json = serde_json::to_value(&rec).unwrap_or_else(|_| serde_json::json!({}));
    let mut detail = McpTraceDetail {
        request_json: req_json.clone(),
        request_json_pretty: serde_json::to_string_pretty(&req_json).unwrap_or_default(),
        response_json: resp_json.clone(),
        response_json_pretty: serde_json::to_string_pretty(&resp_json).unwrap_or_default(),
        security,
        ..McpTraceDetail::default()
    };
    if !preview_hits.is_empty() {
        detail.preview_kind = McpPreviewKind::SearchHits;
        detail.search_hits = preview_hits;
    } else {
        detail.preview_kind = McpPreviewKind::General;
        detail.vol_params = vec![
            McpKvParam {
                key: "线索标题".into(),
                value: rec.title.clone(),
                extra: rec.category.as_str().to_string(),
                is_anomaly: false,
            },
            McpKvParam {
                key: "证据锚点".into(),
                value: rec.evidence_anchor.clone(),
                extra: rec.anchor_kind.clone(),
                is_anomaly: false,
            },
            McpKvParam {
                key: "原始摘录".into(),
                value: rec.raw_excerpt.clone(),
                extra: String::new(),
                is_anomaly: false,
            },
            McpKvParam {
                key: "AI 推理说明".into(),
                value: rec.reasoning.clone(),
                extra: String::new(),
                is_anomaly: false,
            },
            McpKvParam {
                key: "复核状态".into(),
                value: rec.status.display_label().to_string(),
                extra: rec.verification_source.clone(),
                is_anomaly: false,
            },
        ];
    }

    let phase = match rec.category {
        FindingCategory::VolumeAnomaly | FindingCategory::OffsetHit => ForensicPhase::Structure,
        FindingCategory::EvidenceFile => ForensicPhase::Files,
        FindingCategory::CorrelatedClue => ForensicPhase::IocVerify,
    };

    Ok(McpTraceRecord {
        call_id: 0,
        timestamp_hms: current_hms_utc(),
        actor: rec.actor.clone(),
        rpc_method: "ui/finding_anchor".to_string(),
        target_name: "finding_anchor_preview".to_string(),
        phase,
        direction_title: format!("线索 #{} · {}", rec.id, rec.title),
        phase_caption: String::new(),
        case_id: Some(rec.case_id.clone()),
        file_id: resolved_fid,
        sector: resolved_sec,
        args_summary: rec.evidence_anchor.clone(),
        client_intent: Some(format!("锚点核验: {}", rec.evidence_anchor)),
        result_summary: rec.raw_excerpt.clone(),
        duration_ms: 0,
        response_bytes: detail.response_json_pretty.len(),
        payload_bytes: detail.response_json_pretty.len(),
        estimated_tokens: (detail.response_json_pretty.len() + 3) / 4,
        dlp_hits: detail.security.dlp_telemetry.clone(),
        injection_scan: detail.security.injection_scan.clone(),
        export_sha256: rec.anchor_sha256.clone(),
        status: McpCallStatus::Success,
        error_code: None,
        retry_count: 0,
        is_mutating: false,
        detail: Arc::new(detail),
    })
}

fn update_case_finding_status_and_sync(
    win: &MainWindow,
    state: &AppState,
    active_case_hint: &str,
    finding_id: i32,
    status_str: &str,
    reviewer_note: Option<&str>,
    from_stage_mcp: bool,
) {
    if finding_id <= 0 {
        return;
    }
    let Ok(next_status) = FindingStatus::parse_str(status_str) else {
        show_toast(win, "无效的复核状态值", true);
        return;
    };
    let (case_dir, meta, actor) = if from_stage_mcp {
        let Some((dir, m, _)) = resolve_mcp_target_case(win, state, active_case_hint) else {
            show_toast(win, "未定位到目标案件，请先打开或选择案件", true);
            return;
        };
        let reviewer = state
            .active_case
            .as_ref()
            .map(|c| c.actor.clone())
            .filter(|a| !a.trim().is_empty())
            .or_else(|| {
                let last = state.config.last_actor.trim();
                (!last.is_empty()).then(|| last.to_string())
            })
            .unwrap_or_else(|| m.actor.clone());
        (dir, m, reviewer)
    } else {
        let Some(m) = &state.active_case else {
            return;
        };
        (PathBuf::from(&m.case_dir), m.clone(), m.actor.clone())
    };

    let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
        show_toast(win, "打开案件索引库失败", true);
        return;
    };
    match store.update_finding_status(finding_id as u64, next_status, &actor, reviewer_note) {
        Ok(Some(updated)) => {
            if next_status == FindingStatus::Verified {
                if let Some(fid) = updated.resolved_file_id {
                    let _ = inspect_and_persist_file_id(
                        &case_dir,
                        state.active_device.as_deref(),
                        fid,
                    );
                }
            }
            let _ = append_log(
                &case_dir,
                &actor,
                "FINDING_STATUS_UPDATE",
                &format!(
                    "finding#{} '{}' -> {} ({})",
                    updated.id,
                    updated.title,
                    updated.status.as_str(),
                    updated.status.display_label()
                ),
                AuditStatus::Success,
            );
            if state
                .active_case
                .as_ref()
                .is_some_and(|cur| cur.case_id == meta.case_id)
            {
                sync_audit_count_and_report_ui(win, state);
            }
            sync_mcp_findings_and_assets_ui(win, state, active_case_hint);
            show_toast(
                win,
                &format!("线索 #{} 已标记为「{}」", updated.id, updated.status.display_label()),
                false,
            );
        }
        Ok(None) => show_toast(win, &format!("未找到线索 #{finding_id}"), true),
        Err(e) => show_toast(win, &e, true),
    }
}

fn default_mcp_inspector_state() -> McpInspectorState {
    McpInspectorState {
        client_intent: SharedString::default(),
        payload_badge: SharedString::default(),
        retry_badge: SharedString::default(),
        preview_kind: McpPreviewKind::General as i32,
        vol_anomaly_note: SharedString::default(),
        export_abs_path: SharedString::default(),
        export_rel_path: SharedString::default(),
        export_size_text: SharedString::default(),
        export_sha256: SharedString::default(),
        export_source_desc: SharedString::default(),
        export_verify_note: SharedString::default(),
        req_json_raw: SharedString::default(),
        resp_json_raw: SharedString::default(),
        req_meta_label: SharedString::default(),
        resp_meta_label: SharedString::default(),
        readonly_badge: SharedString::default(),
        readonly_detail: SharedString::default(),
        readonly_is_alert: false,
        redaction_policy: SharedString::default(),
        dlp_total_masks: 0,
        dlp_summary: SharedString::default(),
        prompt_badge: SharedString::default(),
        prompt_detail: SharedString::default(),
        prompt_is_warn: false,
        has_custody: false,
        source_image_sha256: SharedString::default(),
        artifact_label: SharedString::default(),
        artifact_sha256: SharedString::default(),
        audit_seq_label: SharedString::default(),
        audit_entry_hash: SharedString::default(),
        audit_prev_hash: SharedString::default(),
    }
}

fn sync_mcp_telemetry_ui(win: &MainWindow, tracker: &McpDirectionTracker) {
    win.set_mcp_running(tracker.server_running);
    if !tracker.endpoint.is_empty() {
        win.set_mcp_endpoint(SharedString::from(&tracker.endpoint));
    }
    win.set_mcp_server_error(SharedString::from(
        tracker.server_error.as_deref().unwrap_or(""),
    ));
    win.set_mcp_active_sessions(tracker.active_sessions as i32);
    win.set_mcp_active_client(SharedString::from(&tracker.active_client));

    let ai_exec = tracker.active_call_id.is_some();
    win.set_mcp_ai_executing(ai_exec);
    win.set_mcp_has_block(tracker.last_event_was_block);
    win.set_mcp_has_activity(tracker.total_calls > 0 || ai_exec);

    win.set_mcp_current_phase_idx(
        tracker
            .current_phase
            .map(|p| p.index() as i32)
            .unwrap_or(-1),
    );
    win.set_mcp_phase0_count(tracker.phase_counts[0] as i32);
    win.set_mcp_phase1_count(tracker.phase_counts[1] as i32);
    win.set_mcp_phase2_count(tracker.phase_counts[2] as i32);
    win.set_mcp_phase3_count(tracker.phase_counts[3] as i32);
    win.set_mcp_phase4_count(tracker.phase_counts[4] as i32);
    win.set_mcp_phase0_caption(SharedString::from(&tracker.phase_captions[0]));
    win.set_mcp_phase1_caption(SharedString::from(&tracker.phase_captions[1]));
    win.set_mcp_phase2_caption(SharedString::from(&tracker.phase_captions[2]));
    win.set_mcp_phase3_caption(SharedString::from(&tracker.phase_captions[3]));
    win.set_mcp_phase4_caption(SharedString::from(&tracker.phase_captions[4]));

    win.set_mcp_direction_headline(SharedString::from(&tracker.direction_headline));
    let phase_prefix = tracker
        .current_phase
        .map(|p| p.short_label())
        .unwrap_or("MCP");
    win.set_mcp_short_direction(SharedString::from(format!(
        "{phase_prefix}: {}",
        truncate_ui_chars(&tracker.direction_headline, 18)
    )));
    win.set_mcp_trajectory_text(SharedString::from(tracker.trajectory_text()));
    win.set_mcp_active_case_hint(SharedString::from(&tracker.active_case_hint));
    win.set_mcp_has_live_progress(tracker.has_live_progress);
    win.set_mcp_live_progress_ratio(tracker.live_progress_ratio);
    win.set_mcp_live_progress_text(SharedString::from(&tracker.live_progress_text));
    win.set_mcp_total_calls(tracker.total_calls as i32);
    win.set_mcp_blocked_calls(tracker.blocked_calls as i32);

    let filter = win.get_mcp_trace_filter();
    let filtered: Vec<&McpTraceRecord> = tracker
        .records
        .iter()
        .filter(|r| match filter {
            1 => r.status == McpCallStatus::Running,
            2 => matches!(r.status, McpCallStatus::Blocked | McpCallStatus::Error),
            3 => r.is_mutating,
            _ => true,
        })
        .collect();

    let rows: Vec<McpTraceRowItem> = filtered
        .iter()
        .map(|r| {
            let mut ctx_parts = Vec::new();
            if let Some(cid) = &r.case_id {
                ctx_parts.push(cid.clone());
            }
            if let Some(fid) = r.file_id {
                ctx_parts.push(format!("file #{fid}"));
            }
            if let Some(sec) = r.sector {
                ctx_parts.push(format!("sec #{sec}"));
            }
            let context_text = if ctx_parts.is_empty() {
                r.actor.clone()
            } else {
                ctx_parts.join(" · ")
            };
            let dur = if r.status == McpCallStatus::Running {
                "...".to_string()
            } else {
                format!("{} ms", r.duration_ms)
            };
            McpTraceRowItem {
                call_id: r.call_id as i32,
                time: SharedString::from(&r.timestamp_hms),
                phase_idx: r.phase.index() as i32,
                phase_label: SharedString::from(r.phase.label()),
                direction_title: SharedString::from(&r.direction_title),
                tool_name: SharedString::from(&r.target_name),
                context_text: SharedString::from(context_text),
                result_summary: SharedString::from(&r.result_summary),
                duration_text: SharedString::from(dur),
                status_code: r.status.code(),
                status_label: SharedString::from(r.status.label()),
                actor: SharedString::from(&r.actor),
                args_summary: SharedString::from(&r.args_summary),
                client_intent: SharedString::from(r.client_intent.as_deref().unwrap_or("")),
                payload_badge: SharedString::from(r.payload_badge_text()),
                retry_badge: SharedString::from(r.retry_badge_text()),
                target_case_id: SharedString::from(r.case_id.as_deref().unwrap_or("")),
                target_file_id: r.file_id.map(|v| v as i32).unwrap_or(-1),
                target_sector: r.sector.map(|v| v as i32).unwrap_or(-1),
                is_mutating: r.is_mutating,
            }
        })
        .collect();
    win.set_mcp_trace_rows(ModelRc::new(VecModel::from(rows)));

    let pinned_preview = MCP_INSPECTOR_UI_STATE.with(|cell| cell.borrow().pinned_preview_record.clone());
    let cur_sel = win.get_mcp_selected_call_id();
    let trace_selected = if cur_sel > 0 {
        tracker
            .records
            .iter()
            .find(|r| r.call_id as i32 == cur_sel)
            .or_else(|| filtered.first().copied())
            .or_else(|| tracker.records.front())
    } else {
        filtered.first().copied().or_else(|| tracker.records.front())
    };
    let selected_rec: Option<&McpTraceRecord> = pinned_preview.as_ref().or(trace_selected);

    if let Some(rec) = selected_rec {
        win.set_mcp_selected_call_id(rec.call_id as i32);
        win.set_mcp_has_selected_trace(true);
        win.set_mcp_sel_title(SharedString::from(&rec.direction_title));
        win.set_mcp_sel_tool_name(SharedString::from(&rec.target_name));
        win.set_mcp_sel_status_label(SharedString::from(rec.status.label()));
        win.set_mcp_sel_status_code(rec.status.code());
        win.set_mcp_sel_actor(SharedString::from(&rec.actor));
        win.set_mcp_sel_duration(SharedString::from(if rec.status == McpCallStatus::Running {
            "执行中".to_string()
        } else {
            format!("{} ms", rec.duration_ms)
        }));
        win.set_mcp_sel_phase_label(SharedString::from(rec.phase.label()));
        win.set_mcp_sel_time(SharedString::from(&rec.timestamp_hms));
        win.set_mcp_sel_case_id(SharedString::from(rec.case_id.as_deref().unwrap_or("")));
        win.set_mcp_sel_args(SharedString::from(&rec.args_summary));
        win.set_mcp_sel_result(SharedString::from(&rec.result_summary));
        if let Some(lbl) = jump_label_for_record(rec) {
            win.set_mcp_sel_can_jump(true);
            win.set_mcp_sel_jump_label(SharedString::from(lbl));
        } else {
            win.set_mcp_sel_can_jump(false);
            win.set_mcp_sel_jump_label(SharedString::from(""));
        }

        let (sel_hit_idx, enc_mode, req_folded, resp_folded) = MCP_INSPECTOR_UI_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            let cid_i32 = rec.call_id as i32;
            if st.last_call_id != cid_i32 {
                st.last_call_id = cid_i32;
                st.selected_hit_idx = 0;
                st.req_folded.clear();
                st.resp_folded.clear();
            }
            if !rec.detail.search_hits.is_empty() && st.selected_hit_idx >= rec.detail.search_hits.len() {
                st.selected_hit_idx = 0;
            }
            (
                st.selected_hit_idx,
                st.hex_encoding_mode,
                st.req_folded.clone(),
                st.resp_folded.clone(),
            )
        });
        win.set_mcp_selected_search_hit_idx(sel_hit_idx as i32);
        win.set_mcp_hex_encoding_mode(enc_mode);

        let d = &rec.detail;
        let search_hit_rows: Vec<McpSearchHitUiItem> = d
            .search_hits
            .iter()
            .map(|h| McpSearchHitUiItem {
                hit_index: h.hit_index as i32,
                offset_hex: SharedString::from(&h.offset_hex),
                sector_text: SharedString::from(format!("LBA #{} +0x{:X}", h.sector, h.sector_offset)),
                snippet: SharedString::from(&h.summary_snippet),
            })
            .collect();
        win.set_mcp_search_hits(ModelRc::new(VecModel::from(search_hit_rows)));

        let hex_rows: Vec<McpHexCompareUiRow> = d
            .search_hits
            .get(sel_hit_idx)
            .map(|h| {
                format_hex_compare_rows(h, enc_mode)
                    .into_iter()
                    .map(|l| McpHexCompareUiRow {
                        offset_hex: SharedString::from(l.offset_hex),
                        hex_pre: SharedString::from(l.hex_pre),
                        hex_hit: SharedString::from(l.hex_hit),
                        hex_post: SharedString::from(l.hex_post),
                        text_pre: SharedString::from(l.text_pre),
                        text_hit: SharedString::from(l.text_hit),
                        text_post: SharedString::from(l.text_post),
                        has_hit: l.has_hit,
                    })
                    .collect()
            })
            .unwrap_or_default();
        win.set_mcp_hex_compare_rows(ModelRc::new(VecModel::from(hex_rows)));

        let anom_rows: Vec<McpAnomalyUiBadge> = d
            .vol_anomalies
            .iter()
            .map(|b| McpAnomalyUiBadge {
                label: SharedString::from(&b.label),
                severity: b.severity,
            })
            .collect();
        win.set_mcp_vol_anomalies(ModelRc::new(VecModel::from(anom_rows)));

        let part_rows: Vec<McpVolPartUiRow> = d
            .vol_partitions
            .iter()
            .map(|p| McpVolPartUiRow {
                index_label: SharedString::from(&p.index_label),
                start_sector: SharedString::from(&p.start_sector),
                end_sector: SharedString::from(&p.end_sector),
                sector_count: SharedString::from(&p.sector_count),
                fs_type: SharedString::from(&p.fs_type),
                status_label: SharedString::from(&p.status_label),
                is_anomaly: p.is_anomaly,
            })
            .collect();
        win.set_mcp_vol_partitions(ModelRc::new(VecModel::from(part_rows)));

        let kv_rows: Vec<McpKvUiRow> = d
            .vol_params
            .iter()
            .map(|kv| McpKvUiRow {
                key: SharedString::from(&kv.key),
                value: SharedString::from(&kv.value),
                extra: SharedString::from(&kv.extra),
                is_anomaly: kv.is_anomaly,
            })
            .collect();
        win.set_mcp_vol_params(ModelRc::new(VecModel::from(kv_rows)));

        let req_lines = render_foldable_json_lines(&d.request_json, &req_folded, 400);
        let resp_lines = render_foldable_json_lines(&d.response_json, &resp_folded, 600);
        let req_meta_label = format!(
            "{} · {} 行",
            format_size_human(d.request_json_pretty.len() as u64),
            req_lines.len()
        );
        let resp_meta_label = format!(
            "{} · {} 行",
            format_size_human(rec.response_bytes.max(d.response_json_pretty.len()) as u64),
            resp_lines.len()
        );

        let req_line_rows: Vec<McpJsonLineUiRow> = req_lines
            .into_iter()
            .map(|l| McpJsonLineUiRow {
                line_no: l.line_no as i32,
                indent: SharedString::from(l.indent),
                fold_path: SharedString::from(l.fold_path),
                is_foldable: l.is_foldable,
                is_folded: l.is_folded,
                text: SharedString::from(l.text),
            })
            .collect();
        let resp_line_rows: Vec<McpJsonLineUiRow> = resp_lines
            .into_iter()
            .map(|l| McpJsonLineUiRow {
                line_no: l.line_no as i32,
                indent: SharedString::from(l.indent),
                fold_path: SharedString::from(l.fold_path),
                is_foldable: l.is_foldable,
                is_folded: l.is_folded,
                text: SharedString::from(l.text),
            })
            .collect();
        win.set_mcp_req_json_lines(ModelRc::new(VecModel::from(req_line_rows)));
        win.set_mcp_resp_json_lines(ModelRc::new(VecModel::from(resp_line_rows)));

        let dlp_rows: Vec<McpDlpHitUiRow> = if !d.security.dlp_telemetry.rules.is_empty() {
            d.security
                .dlp_telemetry
                .rules
                .iter()
                .map(|r| {
                    let diff = if r.before_sample.is_empty() && r.after_sample.is_empty() {
                        String::new()
                    } else {
                        format!("摘要对比: {} → {}", r.before_sample, r.after_sample)
                    };
                    McpDlpHitUiRow {
                        rule_name: SharedString::from(&r.rule_name),
                        mask_count_text: SharedString::from(format!("×{}", r.count)),
                        diff_sample: SharedString::from(diff),
                    }
                })
                .collect()
        } else {
            d.security
                .dlp_rules
                .iter()
                .map(|(name, cnt)| McpDlpHitUiRow {
                    rule_name: SharedString::from(name),
                    mask_count_text: SharedString::from(format!("×{cnt}")),
                    diff_sample: SharedString::default(),
                })
                .collect()
        };
        win.set_mcp_dlp_hits(ModelRc::new(VecModel::from(dlp_rows)));

        let (exp_abs, exp_rel, exp_sz, exp_sha, exp_src, exp_note) = if let Some(exp) = &d.export_info {
            (
                SharedString::from(&exp.sandbox_abs_path),
                SharedString::from(&exp.sandbox_rel_path),
                SharedString::from(&exp.size_human),
                SharedString::from(&exp.sha256),
                SharedString::from(&exp.source_desc),
                SharedString::from(&exp.verify_note),
            )
        } else {
            (
                SharedString::default(),
                SharedString::default(),
                SharedString::default(),
                SharedString::default(),
                SharedString::default(),
                SharedString::default(),
            )
        };

        win.set_mcp_inspector_state(McpInspectorState {
            client_intent: SharedString::from(rec.client_intent.as_deref().unwrap_or("")),
            payload_badge: SharedString::from(rec.payload_badge_text()),
            retry_badge: SharedString::from(rec.retry_badge_text()),
            preview_kind: d.preview_kind as i32,
            vol_anomaly_note: SharedString::from(&d.vol_anomaly_note),
            export_abs_path: exp_abs,
            export_rel_path: exp_rel,
            export_size_text: exp_sz,
            export_sha256: exp_sha,
            export_source_desc: exp_src,
            export_verify_note: exp_note,
            req_json_raw: SharedString::from(&d.request_json_pretty),
            resp_json_raw: SharedString::from(&d.response_json_pretty),
            req_meta_label: SharedString::from(req_meta_label),
            resp_meta_label: SharedString::from(resp_meta_label),
            readonly_badge: SharedString::from(&d.security.readonly_badge),
            readonly_detail: SharedString::from(&d.security.readonly_detail),
            readonly_is_alert: d.security.readonly_is_alert,
            redaction_policy: SharedString::from(&d.security.redaction_policy),
            dlp_total_masks: d.security.dlp_total_masks as i32,
            dlp_summary: SharedString::from(&d.security.dlp_summary),
            prompt_badge: SharedString::from(&d.security.prompt_badge),
            prompt_detail: SharedString::from(&d.security.prompt_detail),
            prompt_is_warn: d.security.prompt_is_warn,
            has_custody: d.security.has_custody,
            source_image_sha256: SharedString::from(&d.security.source_image_sha256),
            artifact_label: SharedString::from(&d.security.artifact_label),
            artifact_sha256: SharedString::from(&d.security.artifact_sha256),
            audit_seq_label: SharedString::from(&d.security.audit_seq_label),
            audit_entry_hash: SharedString::from(&d.security.audit_entry_hash),
            audit_prev_hash: SharedString::from(&d.security.audit_prev_hash),
        });
    } else {
        win.set_mcp_selected_call_id(-1);
        win.set_mcp_has_selected_trace(false);
        win.set_mcp_sel_can_jump(false);
        win.set_mcp_sel_jump_label(SharedString::from(""));
        MCP_INSPECTOR_UI_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.last_call_id = -1;
            st.selected_hit_idx = 0;
            st.req_folded.clear();
            st.resp_folded.clear();
        });
        win.set_mcp_inspector_state(default_mcp_inspector_state());
        win.set_mcp_search_hits(ModelRc::new(VecModel::from(Vec::<McpSearchHitUiItem>::new())));
        win.set_mcp_hex_compare_rows(ModelRc::new(VecModel::from(Vec::<McpHexCompareUiRow>::new())));
        win.set_mcp_vol_anomalies(ModelRc::new(VecModel::from(Vec::<McpAnomalyUiBadge>::new())));
        win.set_mcp_vol_partitions(ModelRc::new(VecModel::from(Vec::<McpVolPartUiRow>::new())));
        win.set_mcp_vol_params(ModelRc::new(VecModel::from(Vec::<McpKvUiRow>::new())));
        win.set_mcp_req_json_lines(ModelRc::new(VecModel::from(Vec::<McpJsonLineUiRow>::new())));
        win.set_mcp_resp_json_lines(ModelRc::new(VecModel::from(Vec::<McpJsonLineUiRow>::new())));
        win.set_mcp_dlp_hits(ModelRc::new(VecModel::from(Vec::<McpDlpHitUiRow>::new())));
    }
}

fn carved_hit_ext(kind: &str) -> &'static str {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("jpeg") || lower.contains("jpg") {
        "jpg"
    } else if lower.contains("png") {
        "png"
    } else if lower.contains("gif") {
        "gif"
    } else if lower.contains("bmp") {
        "bmp"
    } else if lower.contains("pdf") {
        "pdf"
    } else if lower.contains("zip") || lower.contains("ooxml") || lower.contains("docx") {
        "zip"
    } else if lower.contains("ole2") || lower.contains("doc") {
        "doc"
    } else if lower.contains("rar") {
        "rar"
    } else if lower.contains("7z") {
        "7z"
    } else if lower.contains("sqlite") {
        "sqlite"
    } else if lower.contains("elf") {
        "elf"
    } else if lower.contains("pe") || lower.contains("mz") || lower.contains("exe") {
        "exe"
    } else {
        "bin"
    }
}

fn spawn_custom_rule_scan(
    w: &MainWindow,
    st_rc: &Arc<Mutex<AppState>>,
    toml_src: Option<String>,
    yara_src: Option<String>,
    audit_action: &'static str,
) {
    if w.get_is_busy() {
        return;
    }
    let engine = RulesEngine::new_default();
    if let Some(ref ts) = toml_src {
        if let Err(e) = engine.reload_toml(ts) {
            show_toast(w, &e, true);
            return;
        }
    }
    if let Some(ref ys) = yara_src {
        if let Err(e) = engine.reload_yara(ys) {
            show_toast(w, &e, true);
            return;
        }
    }
    let (case_dir, actor, src_opt, cached_dev, cancel_flag) = {
        let mut st = st_rc.lock().unwrap();
        let Some(case_dir_str) = st.active_case.as_ref().map(|m| m.case_dir.clone()) else {
            show_toast(w, "请先打开案件并装载镜像。", true);
            return;
        };
        let (actor, src_opt) = {
            let meta = st.active_case.as_ref().unwrap();
            (meta.actor.clone(), meta.source_image.clone())
        };
        let cached_dev = st.active_device.clone();
        let cancel_flag = begin_cancellable_busy(w, &mut st, "正在流式并行执行自定义规则与关键词扫描...");
        (PathBuf::from(&case_dir_str), actor, src_opt, cached_dev, cancel_flag)
    };

    let has_yara = yara_src.is_some();
    let weak = w.as_weak();
    let st_bg = st_rc.clone();
    std::thread::spawn(move || {
        let weak_prog = weak.clone();
        let cdir_prog = case_dir.clone();
        let scan_res: Result<(usize, usize, usize, Vec<usize>), String> = (|| {
            let dev_opt = cached_dev.or_else(|| {
                src_opt
                    .as_ref()
                    .and_then(|s| open_image_device(Path::new(&s.path)).ok())
            });
            let (scanned, matched) = sea_tool::scan_case_files_with_rules_cancellable(
                &case_dir,
                &engine,
                dev_opt.as_deref(),
                true,
                has_yara,
                None,
                2000,
                Some(cancel_flag.as_ref()),
                |done, total| {
                    let ratio = if total > 0 {
                        (done as f32 / total as f32).clamp(0.05, 0.95)
                    } else {
                        0.5
                    };
                    let txt = format!("并行规则扫描进度：{done} / {total} 项文件");
                    let origin = cdir_prog.clone();
                    let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                        if showing_case(&ui, &origin) {
                            ui.set_progress_value(ratio);
                            ui.set_progress_text(SharedString::from(txt));
                        }
                    });
                },
            )?;
            let store = CaseSqliteStore::open_or_create(&case_dir)?;
            let persisted = store.append_custom_iocs_and_refresh_files(&matched)?;
            let mut hit_fids: Vec<usize> = matched.iter().filter_map(|h| h.file_id).collect();
            hit_fids.sort_unstable();
            hit_fids.dedup();
            let _ = append_log(
                &case_dir,
                &actor,
                audit_action,
                &format!("scanned={scanned} matched={} persisted={persisted}", matched.len()),
                AuditStatus::Success,
            );
            Ok((scanned, matched.len(), persisted, hit_fids))
        })();

        let _ = weak.upgrade_in_event_loop(move |ui| {
            {
                let mut st = st_bg.lock().unwrap();
                finish_cancellable_busy(&ui, &mut st);
            }
            if !showing_case(&ui, &case_dir) {
                return;
            }
            match scan_res {
                Ok((scanned, matched, persisted, hit_fids)) => {
                    let enc = current_file_encoding(&ui);
                    let mut st = st_bg.lock().unwrap();
                    sync_filter_badges_and_dropdowns(&ui, Some(&case_dir), false, &mut st);
                    if let Some(rt) = st.query_runtime.as_ref() {
                        rt.mark_hot_iocs(&hit_fids);
                    }
                    if let Some(m) = ui.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
                        m.invalidate_pages();
                    }
                    dispatch_file_search_async(&ui, &st, false);
                    if let (Some(sel), Some(rt)) = (st.selected_entry.as_ref(), st.query_runtime.as_ref()) {
                        rt.request_file_detail(sel.id, st.active_device.clone(), enc);
                    }
                    sync_audit_count_and_report_ui(&ui, &st);
                    show_toast(
                        &ui,
                        &format!("规则扫描完成：检查 {scanned} 项，命中 {matched} 条，新入库 {persisted} 条线索"),
                        false,
                    );
                }
                Err(e) => show_toast(&ui, &e, true),
            }
        });
    });
}

fn sync_mutated_case_into_ui(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    mutated_case_id: &str,
) {
    let mut st = state_rc.lock().unwrap();
    let Some(cur_meta) = st.active_case.clone() else {
        return;
    };
    if cur_meta.case_id != mutated_case_id && cur_meta.case_name != mutated_case_id {
        return;
    }

    let case_dir = PathBuf::from(&cur_meta.case_dir);
    if let Ok(fresh_meta) = load_case_meta(&case_dir) {
        if let Some(source) = &fresh_meta.source_image {
            sync_verification_ui(win, source);
        }
        st.active_case = Some(fresh_meta);
    }
    if let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) {
        if let Ok(Some((_, _, vol))) = store.load_volume_state() {
            st.active_volume = Some(vol.clone());
            sync_struct_ui(win, &vol);
        }
    }

    sync_filter_badges_and_dropdowns(win, Some(&case_dir), false, &mut st);
    if st
        .active_case
        .as_ref()
        .is_some_and(|m| m.source_image.is_some())
    {
        let enc = current_file_encoding(win);
        let rt = CaseQueryRuntime::start(case_dir.clone(), win.as_weak(), Arc::clone(state_rc));
        if let Some(fm) = win.get_file_rows().as_any().downcast_ref::<AsyncFileListModel>() {
            fm.attach_page_sender(Some(rt.file_page_sender()));
        }
        if let Some(tm) = win.get_timeline_rows().as_any().downcast_ref::<AsyncTimelineModel>() {
            tm.attach_page_sender(Some(rt.timeline_page_sender()));
        }
        st.query_runtime = Some(Arc::new(rt));
        dispatch_file_search_async(win, &st, false);
        if let Some(rt) = st.query_runtime.as_ref() {
            rt.request_timeline_bursts();
        }
        trigger_timeline_search_async(win, &st);
        sync_carved_ui_only(win, &case_dir);
        sync_artifacts_and_graph_ui(win, Some(&case_dir));
        if let (Some(sel), Some(rt)) = (st.selected_entry.as_ref(), st.query_runtime.as_ref()) {
            rt.request_file_detail(sel.id, st.active_device.clone(), enc);
        }
    }
    sync_audit_count_and_report_ui(win, &st);
}

#[derive(Debug, Default)]
struct McpLoadedCaseMeta {
    loaded_case_dir: Option<PathBuf>,
    loaded_file_mtime: Option<std::time::SystemTime>,
}

#[derive(Clone)]
struct McpPersistenceCtx {
    tracker: Arc<Mutex<McpDirectionTracker>>,
    loaded_meta: Arc<Mutex<McpLoadedCaseMeta>>,
    recorder: Arc<McpCaseRecorder>,
    manager: Arc<EmbeddedMcpManager>,
}

fn same_case_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn read_mcp_traces_mtime(case_dir: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(case_dir.join(MCP_TRACES_FILENAME))
        .and_then(|m| m.modified())
        .ok()
}

fn persist_last_mcp_case_dir(state_rc: &Arc<Mutex<AppState>>, case_dir: &Path) {
    let norm = case_dir.to_string_lossy().replace('\\', "/");
    let to_save = {
        let mut st = state_rc.lock().unwrap();
        let existing = st.config.last_mcp_case_dir.trim();
        if !existing.is_empty() && same_case_path(Path::new(existing), case_dir) {
            None
        } else {
            st.config.last_mcp_case_dir = norm;
            Some((st.config_path.clone(), st.config.clone()))
        }
    };
    if let Some((path, cfg)) = to_save {
        let _ = save_config(&path, &cfg);
    }
}

struct McpLoadApplyResult {
    snapshot: McpDirectionTracker,
    has_activity: bool,
}

fn load_and_apply_case_mcp(
    case_dir: &Path,
    fallback_case_hint: Option<&str>,
    mcp_ctx: &McpPersistenceCtx,
) -> Option<McpLoadApplyResult> {
    let loaded = load_case_mcp_tracker(case_dir).ok()?;
    let has_activity = loaded.has_persisted_file
        || !loaded.tracker.records.is_empty()
        || loaded.tracker.total_calls > 0;
    let loaded_hint = loaded.tracker.active_case_hint.clone();
    let max_call_id = loaded.max_call_id;
    let file_mtime = loaded.file_mtime;

    let snapshot = {
        let mut guard = mcp_ctx.tracker.lock().unwrap();
        if guard.has_in_flight() {
            return None;
        }
        guard.replace_telemetry_preserving_runtime(loaded.tracker);
        if !loaded_hint.trim().is_empty() {
            guard.active_case_hint = loaded_hint;
        } else {
            guard.active_case_hint = fallback_case_hint.unwrap_or("").trim().to_string();
        }
        guard.clone()
    };

    {
        let mut lm = mcp_ctx.loaded_meta.lock().unwrap();
        lm.loaded_case_dir = Some(case_dir.to_path_buf());
        lm.loaded_file_mtime = file_mtime;
    }
    mcp_ctx
        .recorder
        .note_loaded_case(case_dir, file_mtime, max_call_id);
    mcp_ctx.manager.ensure_min_call_id(max_call_id);

    Some(McpLoadApplyResult {
        snapshot,
        has_activity,
    })
}

fn maybe_refresh_mcp_on_focus(
    win: &MainWindow,
    state_rc: &Arc<Mutex<AppState>>,
    mcp_ctx: &McpPersistenceCtx,
) {
    if mcp_ctx.tracker.lock().unwrap().has_in_flight() {
        return;
    }
    let (loaded_dir_opt, loaded_mtime) = {
        let lm = mcp_ctx.loaded_meta.lock().unwrap();
        (lm.loaded_case_dir.clone(), lm.loaded_file_mtime)
    };
    let has_active_case = state_rc.lock().unwrap().active_case.is_some();

    if let Some(loaded_dir) = loaded_dir_opt.as_ref() {
        let disk_mtime = read_mcp_traces_mtime(loaded_dir);
        if disk_mtime != loaded_mtime {
            let hint_fallback = loaded_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string());
            if let Some(res) =
                load_and_apply_case_mcp(loaded_dir, hint_fallback.as_deref(), mcp_ctx)
            {
                let active_cid = if has_active_case {
                    state_rc
                        .lock()
                        .unwrap()
                        .active_case
                        .as_ref()
                        .map(|m| m.case_id.clone())
                } else {
                    None
                };
                if let Some(ref cid) = active_cid {
                    sync_mutated_case_into_ui(win, state_rc, cid);
                }
                sync_mcp_telemetry_ui(win, &res.snapshot);
                let st = state_rc.lock().unwrap();
                sync_mcp_findings_and_assets_ui(win, &st, &res.snapshot.active_case_hint);
            }
            return;
        }
        if has_active_case {
            return;
        }
    }

    let (ws_root, preferred, cfg_mtime) = {
        let st = state_rc.lock().unwrap();
        let ws = resolve_default_workspace_root(&st.config);
        let pref = (!st.config.last_mcp_case_dir.trim().is_empty())
            .then(|| PathBuf::from(st.config.last_mcp_case_dir.trim()));
        let mtime = std::fs::metadata(&st.config_path)
            .and_then(|m| m.modified())
            .ok();
        (ws, pref, mtime)
    };
    if let Some(recent_dir) = find_most_recent_mcp_case(&ws_root, preferred.as_deref(), cfg_mtime) {
        let already_same = loaded_dir_opt
            .as_ref()
            .map(|d| same_case_path(d, &recent_dir))
            .unwrap_or(false);
        if already_same {
            return;
        }
        let recent_mtime = read_mcp_traces_mtime(&recent_dir);
        if loaded_dir_opt.is_some()
            && match (recent_mtime, loaded_mtime) {
                (Some(r), Some(l)) => r <= l,
                (None, _) => true,
                _ => false,
            }
        {
            return;
        }
        let hint_fallback = recent_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        if let Some(res) = load_and_apply_case_mcp(&recent_dir, hint_fallback.as_deref(), mcp_ctx)
        {
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().pinned_preview_record = None;
            });
            win.set_mcp_selected_call_id(-1);
            win.set_mcp_inspector_mode(0);
            if res.has_activity {
                persist_last_mcp_case_dir(state_rc, &recent_dir);
            }
            sync_mcp_telemetry_ui(win, &res.snapshot);
            let st = state_rc.lock().unwrap();
            sync_mcp_findings_and_assets_ui(win, &st, &res.snapshot.active_case_hint);
        }
    }
}

struct UiMcpObserver {
    win_weak: Weak<MainWindow>,
    tracker: Arc<Mutex<McpDirectionTracker>>,
    loaded_meta: Arc<Mutex<McpLoadedCaseMeta>>,
    recorder: Arc<McpCaseRecorder>,
    server_ref: Arc<std::sync::OnceLock<Arc<McpServer>>>,
    pending_mutated_case: Arc<Mutex<BTreeSet<String>>>,
    pending_written_case: Arc<Mutex<Option<PathBuf>>>,
    state_rc: Arc<Mutex<AppState>>,
    refresh_queued: Arc<AtomicBool>,
}

impl McpActivityObserver for UiMcpObserver {
    fn on_event(&self, event: McpActivityEvent) {
        if let McpActivityEvent::CallStarted {
            call_id,
            case_id: Some(cid),
            ..
        } = &event
        {
            if let Some(target_dir) = self.recorder.resolve_case_dir_for_id(cid) {
                self.recorder.prepare_case_before_call(&target_dir);
                let needs_reload = {
                    let lm = self.loaded_meta.lock().unwrap();
                    match lm.loaded_case_dir.as_deref() {
                        Some(cur) if same_case_path(cur, &target_dir) => {
                            read_mcp_traces_mtime(&target_dir) != lm.loaded_file_mtime
                        }
                        _ => true,
                    }
                };
                if needs_reload && !self.tracker.lock().unwrap().has_in_flight() {
                    if let Ok(loaded) = load_case_mcp_tracker(&target_dir) {
                        let loaded_hint = loaded.tracker.active_case_hint.clone();
                        let max_call_id = loaded.max_call_id;
                        let file_mtime = loaded.file_mtime;
                        let applied = {
                            let mut guard = self.tracker.lock().unwrap();
                            if !guard.has_in_flight() {
                                guard.replace_telemetry_preserving_runtime(loaded.tracker);
                                guard.avoid_call_id_collision(*call_id);
                                if !loaded_hint.trim().is_empty() {
                                    guard.active_case_hint = loaded_hint;
                                } else {
                                    guard.active_case_hint = cid.clone();
                                }
                                true
                            } else {
                                false
                            }
                        };
                        if applied {
                            {
                                let mut lm = self.loaded_meta.lock().unwrap();
                                lm.loaded_case_dir = Some(target_dir.clone());
                                lm.loaded_file_mtime = file_mtime;
                            }
                            self.recorder.note_loaded_case(
                                &target_dir,
                                file_mtime,
                                max_call_id,
                            );
                            if let Some(server) = self.server_ref.get() {
                                server.ensure_min_call_id(max_call_id);
                            }
                        }
                    }
                }
            }
        }

        if let Some(written_dir) = self.recorder.on_event(&event) {
            let new_mtime = read_mcp_traces_mtime(&written_dir);
            {
                let mut lm = self.loaded_meta.lock().unwrap();
                let is_same = lm
                    .loaded_case_dir
                    .as_deref()
                    .map(|d| same_case_path(d, &written_dir))
                    .unwrap_or(false);
                if is_same || lm.loaded_case_dir.is_none() {
                    lm.loaded_case_dir = Some(written_dir.clone());
                    lm.loaded_file_mtime = new_mtime;
                }
            }
            *self.pending_written_case.lock().unwrap() = Some(written_dir);
        }

        let mutated_opt = {
            let mut guard = self.tracker.lock().unwrap();
            guard.apply_event(event)
        };
        if let Some(cid) = mutated_opt {
            self.pending_mutated_case.lock().unwrap().insert(cid);
        }

        if !self.refresh_queued.swap(true, Ordering::SeqCst) {
            let weak = self.win_weak.clone();
            let tracker_rc = Arc::clone(&self.tracker);
            let mutated_rc = Arc::clone(&self.pending_mutated_case);
            let written_rc = Arc::clone(&self.pending_written_case);
            let state_rc = Arc::clone(&self.state_rc);
            let queued_flag = Arc::clone(&self.refresh_queued);

            let _ = weak.upgrade_in_event_loop(move |ui| {
                queued_flag.store(false, Ordering::SeqCst);
                if let Some(written_dir) = written_rc.lock().unwrap().take() {
                    persist_last_mcp_case_dir(&state_rc, &written_dir);
                }
                let snap = tracker_rc.lock().unwrap().clone();
                sync_mcp_telemetry_ui(&ui, &snap);

                let mutated = std::mem::take(&mut *mutated_rc.lock().unwrap());
                let has_mutated = !mutated.is_empty();
                for cid in mutated {
                    sync_mutated_case_into_ui(&ui, &state_rc, &cid);
                }
                let hint_changed = MCP_INSPECTOR_UI_STATE.with(|cell| {
                    let mut st_ui = cell.borrow_mut();
                    if st_ui.last_synced_case_hint != snap.active_case_hint {
                        if !st_ui.last_synced_case_hint.trim().is_empty()
                            && !snap.active_case_hint.trim().is_empty()
                        {
                            st_ui.pinned_preview_record = None;
                        }
                        st_ui.last_synced_case_hint = snap.active_case_hint.clone();
                        true
                    } else {
                        false
                    }
                });
                if has_mutated || hint_changed {
                    let st = state_rc.lock().unwrap();
                    sync_mcp_findings_and_assets_ui(&ui, &st, &snap.active_case_hint);
                }
            });
        }
    }
}

/// 无头命令行一键建案并只读固定分析镜像（`SeaTool --init-case ...`），供批处理或自动化测试前置使用。
fn try_run_init_case_cli(args: &[String]) -> Option<i32> {
    if !args.iter().any(|a| a == "--init-case") {
        return None;
    }

    let mut workspace: Option<PathBuf> = None;
    let mut case_code = String::new();
    let mut target = String::new();
    let mut actor = String::new();
    let mut evidence: Option<PathBuf> = None;
    let mut out_json: Option<PathBuf> = None;

    let mut idx = 1usize;
    while idx < args.len() {
        let a = args[idx].as_str();
        match a {
            "--init-case" => {}
            "--workspace" => {
                idx += 1;
                if idx < args.len() {
                    workspace = Some(PathBuf::from(&args[idx]));
                }
            }
            "--case-code" => {
                idx += 1;
                if idx < args.len() {
                    case_code = args[idx].clone();
                }
            }
            "--target" => {
                idx += 1;
                if idx < args.len() {
                    target = args[idx].clone();
                }
            }
            "--actor" => {
                idx += 1;
                if idx < args.len() {
                    actor = args[idx].clone();
                }
            }
            "--evidence" => {
                idx += 1;
                if idx < args.len() {
                    evidence = Some(PathBuf::from(&args[idx]));
                }
            }
            "--out" => {
                idx += 1;
                if idx < args.len() {
                    out_json = Some(PathBuf::from(&args[idx]));
                }
            }
            _ => {}
        }
        idx += 1;
    }

    let res: Result<serde_json::Value, String> = (|| {
        let cfg_path = default_config_path();
        let mut cfg = load_config(&cfg_path);
        let ws = workspace.unwrap_or_else(|| resolve_default_workspace_root(&cfg));
        let ws_norm = ws.to_string_lossy().replace('\\', "/");

        if cfg.workspace_root.trim().is_empty() {
            cfg.workspace_root = ws_norm.clone();
        }
        if !actor.trim().is_empty() {
            cfg.last_actor = actor.trim().to_string();
        }
        if cfg.mcp_port == 0 {
            cfg.mcp_port = 8787;
        }
        if cfg.mcp_bearer_token.trim().is_empty() {
            if let Ok(tok) = generate_random_bearer_token() {
                cfg.mcp_bearer_token = tok;
            }
        }
        let _ = save_config(&cfg_path, &cfg);

        let target_eff = if target.trim().is_empty() {
            evidence
                .as_ref()
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
                .unwrap_or("现场移动存储介质")
                .to_string()
        } else {
            target.trim().to_string()
        };
        let actor_eff = if actor.trim().is_empty() {
            if cfg.last_actor.trim().is_empty() {
                "取证员".to_string()
            } else {
                cfg.last_actor.clone()
            }
        } else {
            actor.trim().to_string()
        };

        let meta = create_case_with_code(
            &ws,
            Some(case_code.as_str()).filter(|s| !s.trim().is_empty()),
            &target_eff,
            &actor_eff,
        )?;
        let case_dir = PathBuf::from(&meta.case_dir);

        let mut vol_summary = serde_json::Value::Null;
        let mut file_count = 0usize;
        if let Some(ev_path) = evidence.as_ref() {
            let (vol, files) =
                load_and_analyze_evidence_cancellable(&case_dir, ev_path, None, None, |_, _| {})?;
            file_count = files.len();
            vol_summary = serde_json::json!({
                "container_format": vol.container.format_name,
                "partitions": vol.partitions.len(),
                "active_dbr_sector": vol.active_dbr_sector,
                "has_boot_anomaly": vol.has_boot_anomaly,
            });
        }
        let fresh_meta = load_case_meta(&case_dir).unwrap_or(meta);
        Ok(serde_json::json!({
            "ok": true,
            "workspace_root": ws_norm,
            "case_id": fresh_meta.case_id,
            "case_name": fresh_meta.case_name,
            "case_dir": fresh_meta.case_dir,
            "file_count": file_count,
            "source_image": fresh_meta.source_image,
            "volume": vol_summary,
        }))
    })();

    match res {
        Ok(val) => {
            let json_str = serde_json::to_string_pretty(&val).unwrap_or_default();
            if let Some(out_p) = out_json {
                let _ = fs::write(out_p, &json_str);
            }
            println!("{json_str}");
            Some(0)
        }
        Err(err) => {
            let val = serde_json::json!({ "ok": false, "error": err });
            let json_str = serde_json::to_string_pretty(&val).unwrap_or_default();
            if let Some(out_p) = out_json {
                let _ = fs::write(out_p, &json_str);
            }
            eprintln!("{err}");
            Some(1)
        }
    }
}

fn apply_native_window_icons(win: &MainWindow) -> bool {
    const ICON_PNG: &[u8] = include_bytes!("../ui/assets/seatool.png");
    let Ok(decoded) = image::load_from_memory(ICON_PNG) else {
        return false;
    };
    let rgba_big = decoded
        .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
        .into_rgba8();
    let rgba_small = decoded
        .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
        .into_rgba8();
    let big_icon = winit::window::Icon::from_rgba(rgba_big.into_raw(), 64, 64).ok();
    let small_icon = winit::window::Icon::from_rgba(rgba_small.into_raw(), 32, 32).ok();

    win.window()
        .with_winit_window(|ww| {
            #[cfg(windows)]
            {
                use winit::platform::windows::WindowExtWindows;
                if let Some(big) = big_icon {
                    ww.set_taskbar_icon(Some(big));
                }
            }
            if let Some(small) = small_icon {
                ww.set_window_icon(Some(small));
            }
        })
        .is_some()
}

fn main() -> Result<(), slint::PlatformError> {
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(code) = try_run_init_case_cli(&raw_args) {
        if code == 0 {
            return Ok(());
        }
        std::process::exit(code);
    }

    #[cfg(target_os = "windows")]
    {
        use winit::platform::windows::{Color, CornerPreference, WindowAttributesExtWindows};

        let backend = i_slint_backend_winit::Backend::builder()
            .with_window_attributes_hook(|attributes| {
                attributes
                    .with_transparent(false)
                    .with_undecorated_shadow(true)
                    .with_corner_preference(CornerPreference::Round)
                    .with_border_color(Some(Color::from_rgb(0xcb, 0xd5, 0xe1)))
            })
            .build()?;
        slint::platform::set_platform(Box::new(backend)).map_err(|error| error.to_string())?;
    }
    #[cfg(not(target_os = "windows"))]
    let _ = slint::BackendSelector::new()
        .backend_name("winit".into())
        .select();

    let smoke_check = raw_args.iter().any(|a| a == "--smoke-check");
    let config_path = default_config_path();
    let mut config = load_config(&config_path);
    let mut config_dirty = false;
    if config.mcp_port == 0 {
        config.mcp_port = 8787;
        config_dirty = true;
    }
    if config.mcp_bearer_token.trim().is_empty() {
        if let Ok(tok) = generate_random_bearer_token() {
            config.mcp_bearer_token = tok;
            config_dirty = true;
        }
    }

    let default_ws = resolve_default_workspace_root(&config)
        .to_string_lossy()
        .replace('\\', "/");
    if config.workspace_root.trim().is_empty() {
        config.workspace_root = default_ws.clone();
        config_dirty = true;
    }
    if config_dirty {
        let _ = save_config(&config_path, &config);
    }

    let win = MainWindow::new()?;
    win.set_native_window_border(cfg!(target_os = "windows"));
    win.set_workspace_root(SharedString::from(&default_ws));
    win.set_new_actor(SharedString::from(&config.last_actor));

    let file_model: Rc<AsyncFileListModel> = Rc::new(AsyncFileListModel::new());
    win.set_file_rows(ModelRc::from(file_model.clone()));
    let timeline_model: Rc<AsyncTimelineModel> = Rc::new(AsyncTimelineModel::new());
    win.set_timeline_rows(ModelRc::from(timeline_model.clone()));

    let state = Arc::new(Mutex::new(AppState {
        config_path,
        config: config.clone(),
        all_cases_root: None,
        all_cases_cache: Vec::new(),
        cases: Vec::new(),
        active_case: None,
        active_volume: None,
        active_device: None,
        device_pool: Arc::new(DevicePool::default()),
        ingest_queue: None,
        ingest_event_rx: None,
        scope_choices: vec![(None, None)],
        active_scope_source_id: None,
        active_scope_group: None,
        struct_source_ids: Vec::new(),
        report_scope_choices: vec![ReportScope::All],
        report_scope: ReportScope::All,
        composite_draft_paths: Vec::new(),
        selected_entry: None,
        preview_offset: 0,
        verify_report_chain: false,
        tz_override_secs: None,
        timeline_bucket_ranges: Vec::new(),
        active_timeline_bucket: None,
        query_runtime: None,
        magic_cat_choices: vec![None],
        dir_tree_raw: Vec::new(),
        dir_tree_total_files: 0,
        expanded_tree_keys: HashSet::new(),
        workbench_sector: 0,
        workbench_bytes_cache: Vec::new(),
        workbench_byte_offset: 0,
        nav_history: NavHistory::default(),
        busy_cancel: None,
        workspace_auto_maximized_once: false,
        user_customized_window_layout: false,
        raw_search_cancel: None,
        raw_search_hits_cache: Vec::new(),
    }));

    let mcp_tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
    let mcp_loaded_meta = Arc::new(Mutex::new(McpLoadedCaseMeta::default()));
    let mcp_recorder = Arc::new(McpCaseRecorder::new(PathBuf::from(&default_ws)));
    let mcp_server_ref = Arc::new(std::sync::OnceLock::new());
    let mcp_pending_mutated = Arc::new(Mutex::new(BTreeSet::new()));
    let mcp_pending_written = Arc::new(Mutex::new(None));
    let mcp_refresh_queued = Arc::new(AtomicBool::new(false));
    let mcp_observer: Arc<dyn McpActivityObserver> = Arc::new(UiMcpObserver {
        win_weak: win.as_weak(),
        tracker: Arc::clone(&mcp_tracker),
        loaded_meta: Arc::clone(&mcp_loaded_meta),
        recorder: Arc::clone(&mcp_recorder),
        server_ref: Arc::clone(&mcp_server_ref),
        pending_mutated_case: Arc::clone(&mcp_pending_mutated),
        pending_written_case: Arc::clone(&mcp_pending_written),
        state_rc: Arc::clone(&state),
        refresh_queued: Arc::clone(&mcp_refresh_queued),
    });
    let mcp_manager = Arc::new(EmbeddedMcpManager::new(
        PathBuf::from(&default_ws),
        config.mcp_allow_raw_pii,
        mcp_observer,
    ));
    let _ = mcp_server_ref.set(Arc::clone(mcp_manager.server()));
    let mcp_ctx = McpPersistenceCtx {
        tracker: Arc::clone(&mcp_tracker),
        loaded_meta: Arc::clone(&mcp_loaded_meta),
        recorder: Arc::clone(&mcp_recorder),
        manager: Arc::clone(&mcp_manager),
    };
    {
        let (preferred_opt, cfg_mtime) = {
            let st = state.lock().unwrap();
            let pref = (!st.config.last_mcp_case_dir.trim().is_empty())
                .then(|| PathBuf::from(st.config.last_mcp_case_dir.trim()));
            let mtime = std::fs::metadata(&st.config_path)
                .and_then(|m| m.modified())
                .ok();
            (pref, mtime)
        };
        if let Some(recent_dir) = find_most_recent_mcp_case(
            Path::new(&default_ws),
            preferred_opt.as_deref(),
            cfg_mtime,
        ) {
            let hint_fallback = recent_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string());
            if let Some(res) =
                load_and_apply_case_mcp(&recent_dir, hint_fallback.as_deref(), &mcp_ctx)
            {
                if res.has_activity {
                    persist_last_mcp_case_dir(&state, &recent_dir);
                }
            }
        }
    }

    sync_mcp_config_ui(&win, &config, config.mcp_port);
    win.set_mcp_workspace_root(SharedString::from(&default_ws));
    if config.mcp_auto_start && !smoke_check {
        match mcp_manager.start(config.mcp_port, config.mcp_bearer_token.clone()) {
            Ok(addr) => {
                sync_mcp_config_ui(&win, &config, addr.port());
                win.set_mcp_workspace_root(SharedString::from(&default_ws));
            }
            Err(err) => {
                win.set_mcp_server_error(SharedString::from(err));
                win.set_mcp_setup_drawer_open(true);
            }
        }
    }
    {
        let snap = mcp_tracker.lock().unwrap().clone();
        sync_mcp_telemetry_ui(&win, &snap);
        let st = state.lock().unwrap();
        sync_mcp_findings_and_assets_ui(&win, &st, &snap.active_case_hint);
    }

    // 无边框窗口控制：顶栏拖拽、双击最大化/还原、最小化、关闭及四边/四角缩放热区
    {
        let last_drag_down: Arc<Mutex<Option<(Instant, Option<winit::dpi::PhysicalPosition<i32>>)>>> =
            Arc::new(Mutex::new(None));
        let last_max_toggle: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let icon_applied = Arc::new(AtomicBool::new(false));
        let has_focused_once = Arc::new(AtomicBool::new(false));
        let initial_win_size: Arc<Mutex<Option<winit::dpi::PhysicalSize<u32>>>> =
            Arc::new(Mutex::new(None));
        let mcp_focus = mcp_ctx.clone();
        let last_mcp_focus_refresh = Arc::new(Mutex::new(Option::<Instant>::None));
        let alt_only_held = Arc::new(AtomicBool::new(false));

        win.window().on_winit_window_event({
            let weak = win.as_weak();
            let st_drop = state.clone();
            let icon_flag = Arc::clone(&icon_applied);
            let focused_flag = Arc::clone(&has_focused_once);
            let init_sz = Arc::clone(&initial_win_size);
            let alt_flag = Arc::clone(&alt_only_held);
            move |_slint_win, event| {
                if !icon_flag.load(Ordering::Relaxed) {
                    if let Some(w) = weak.upgrade() {
                        if apply_native_window_icons(&w) {
                            icon_flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
                match event {
                    winit::event::WindowEvent::ModifiersChanged(mods) => {
                        let s = mods.state();
                        alt_flag.store(
                            s.alt_key() && !s.control_key() && !s.super_key(),
                            Ordering::Relaxed,
                        );
                    }
                    winit::event::WindowEvent::MouseInput {
                        state: winit::event::ElementState::Pressed,
                        button,
                        ..
                    } => match button {
                        winit::event::MouseButton::Back => {
                            if let Some(w) = weak.upgrade() {
                                w.invoke_navigate_back_clicked();
                            }
                            return EventResult::PreventDefault;
                        }
                        winit::event::MouseButton::Forward => {
                            if let Some(w) = weak.upgrade() {
                                w.invoke_navigate_forward_clicked();
                            }
                            return EventResult::PreventDefault;
                        }
                        _ => {}
                    },
                    winit::event::WindowEvent::KeyboardInput {
                        event: key_ev,
                        ..
                    } if key_ev.state == winit::event::ElementState::Pressed && !key_ev.repeat => {
                        match &key_ev.logical_key {
                            winit::keyboard::Key::Named(winit::keyboard::NamedKey::ArrowLeft)
                                if alt_flag.load(Ordering::Relaxed) =>
                            {
                                if let Some(w) = weak.upgrade() {
                                    w.invoke_navigate_back_clicked();
                                }
                                return EventResult::PreventDefault;
                            }
                            winit::keyboard::Key::Named(winit::keyboard::NamedKey::ArrowRight)
                                if alt_flag.load(Ordering::Relaxed) =>
                            {
                                if let Some(w) = weak.upgrade() {
                                    w.invoke_navigate_forward_clicked();
                                }
                                return EventResult::PreventDefault;
                            }
                            winit::keyboard::Key::Named(winit::keyboard::NamedKey::Escape) => {
                                if let Some(w) = weak.upgrade() {
                                    if w.get_active_stage() == 2
                                        && w.get_files_subview() == 3
                                        && w.get_graph_inspector_open()
                                    {
                                        w.set_graph_inspector_open(false);
                                        return EventResult::PreventDefault;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    winit::event::WindowEvent::Focused(false) => {
                        alt_flag.store(false, Ordering::Relaxed);
                    }
                    winit::event::WindowEvent::Resized(new_size) => {
                        if let Some(w) = weak.upgrade() {
                            let was_max = w.get_is_window_maximized();
                            if let Some(is_max) =
                                w.window().with_winit_window(|ww| ww.is_maximized())
                            {
                                if !is_max {
                                    let customized = if was_max {
                                        true
                                    } else if focused_flag.load(Ordering::Relaxed) {
                                        let guard = init_sz.lock().unwrap();
                                        guard.is_some_and(|s| s != *new_size)
                                    } else {
                                        *init_sz.lock().unwrap() = Some(*new_size);
                                        false
                                    };
                                    if customized {
                                        if let Ok(mut st) = st_drop.try_lock() {
                                            st.user_customized_window_layout = true;
                                        }
                                    }
                                }
                                if was_max != is_max {
                                    w.set_is_window_maximized(is_max);
                                }
                            }
                        }
                    }
                    winit::event::WindowEvent::Focused(true) => {
                        focused_flag.store(true, Ordering::Relaxed);
                        if let Some(w) = weak.upgrade() {
                            if w.get_case_state() == 0 && !w.get_is_busy() {
                                if let Ok(mut st) = st_drop.try_lock() {
                                    refresh_case_list_ui(&w, &mut st);
                                }
                            }
                            let should_check = {
                                let mut ts = last_mcp_focus_refresh.lock().unwrap();
                                let now = Instant::now();
                                if ts
                                    .map(|prev| {
                                        now.duration_since(prev) >= Duration::from_millis(800)
                                    })
                                    .unwrap_or(true)
                                {
                                    *ts = Some(now);
                                    true
                                } else {
                                    false
                                }
                            };
                            if should_check {
                                maybe_refresh_mcp_on_focus(&w, &st_drop, &mcp_focus);
                            }
                        }
                    }
                    winit::event::WindowEvent::DroppedFile(dropped_path) => {
                        if let Some(w) = weak.upgrade() {
                            if !w.get_is_busy() {
                                let case_st = w.get_case_state();
                                let stage = w.get_active_stage();
                                if case_st == 1 {
                                    run_load_evidence_async(
                                        &w,
                                        st_drop.clone(),
                                        dropped_path.clone(),
                                    );
                                } else if case_st == 2 && stage == 0 {
                                    w.set_pending_replace_evidence_path(SharedString::from(
                                        dropped_path.to_string_lossy().as_ref(),
                                    ));
                                    show_toast(&w, "已选择新镜像，请在卡片内点击「确认替换」", false);
                                } else if case_st == 0 {
                                    show_toast(&w, "请先创建或打开案件，再拖入原始证据镜像", true);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                EventResult::Propagate
            }
        });

        let weak = win.as_weak();
        let last_down = last_drag_down.clone();
        let last_toggle = last_max_toggle.clone();
        let st_dbl = state.clone();
        win.on_window_drag_start(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut restored_by_user = false;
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
                    if !next {
                        restored_by_user = true;
                    }
                } else {
                    *guard = Some((Instant::now(), pos));
                    let _ = ww.drag_window();
                }
            });
            if restored_by_user {
                if let Ok(mut st) = st_dbl.lock() {
                    st.user_customized_window_layout = true;
                }
            }
        });

        let weak = win.as_weak();
        let last_toggle = last_max_toggle.clone();
        let st_tog = state.clone();
        win.on_window_toggle_maximize(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut t_guard = last_toggle.lock().unwrap();
            if let Some(prev) = *t_guard {
                if prev.elapsed() < Duration::from_millis(160) {
                    return;
                }
            }
            let mut restored_by_user = false;
            w.window().with_winit_window(|ww| {
                let next = !ww.is_maximized();
                ww.set_maximized(next);
                w.set_is_window_maximized(next);
                if !next {
                    restored_by_user = true;
                }
            });
            if restored_by_user {
                if let Ok(mut st) = st_tog.lock() {
                    st.user_customized_window_layout = true;
                }
            }
            *t_guard = Some(Instant::now());
        });

        let weak = win.as_weak();
        win.on_window_minimize(move || {
            let Some(w) = weak.upgrade() else { return };
            w.window().with_winit_window(|ww| {
                ww.set_minimized(true);
            });
        });

        {
            let mgr_close = Arc::clone(&mcp_manager);
            let mcp_close = mcp_ctx.clone();
            let st_close = Arc::clone(&state);
            win.on_window_close(move || {
                mgr_close.stop();
                if let Some(written_dir) = mcp_close.recorder.flush_pending() {
                    persist_last_mcp_case_dir(&st_close, &written_dir);
                }
                let _ = slint::quit_event_loop();
            });
        }

        let weak = win.as_weak();
        let st_rsz = state.clone();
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
            if let Ok(mut st) = st_rsz.lock() {
                st.user_customized_window_layout = true;
            }
            w.window().with_winit_window(|ww| {
                let _ = ww.drag_resize_window(dir);
            });
        });
    }

    {
        let mut st = state.lock().unwrap();
        refresh_case_list_ui(&win, &mut st);
    }

    // 选择工作文件夹
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mcp = mcp_ctx.clone();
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
                mcp.manager.set_workspace_root(dir.clone());
                mcp.recorder.set_workspace_root(dir.clone());
                let has_active_case = {
                    let mut st = st_rc.lock().unwrap();
                    st.config.workspace_root = norm;
                    let _ = save_config(&st.config_path, &st.config);
                    let active_port = mcp.manager.bound_port().unwrap_or(st.config.mcp_port);
                    sync_mcp_config_ui(&w, &st.config, active_port);
                    refresh_case_list_ui(&w, &mut st);
                    st.active_case.is_some()
                };
                if !has_active_case {
                    mcp.recorder.set_fallback_case_dir(None);
                    if !mcp.tracker.lock().unwrap().has_in_flight() {
                        MCP_INSPECTOR_UI_STATE.with(|cell| {
                            cell.borrow_mut().pinned_preview_record = None;
                        });
                        w.set_mcp_selected_call_id(-1);
                        w.set_mcp_inspector_mode(0);
                        if let Some(recent_dir) = find_most_recent_mcp_case(&dir, None, None) {
                            let hint_fallback = recent_dir
                                .file_name()
                                .and_then(|s| s.to_str())
                                .map(|s| s.to_string());
                            if let Some(res) = load_and_apply_case_mcp(
                                &recent_dir,
                                hint_fallback.as_deref(),
                                &mcp,
                            ) {
                                if res.has_activity {
                                    persist_last_mcp_case_dir(&st_rc, &recent_dir);
                                }
                                sync_mcp_telemetry_ui(&w, &res.snapshot);
                                let st = st_rc.lock().unwrap();
                                sync_mcp_findings_and_assets_ui(
                                    &w,
                                    &st,
                                    &res.snapshot.active_case_hint,
                                );
                            }
                        } else {
                            let snap = {
                                let mut guard = mcp.tracker.lock().unwrap();
                                guard.clear_view();
                                guard.clone()
                            };
                            {
                                let mut lm = mcp.loaded_meta.lock().unwrap();
                                lm.loaded_case_dir = None;
                                lm.loaded_file_mtime = None;
                            }
                            sync_mcp_telemetry_ui(&w, &snap);
                            let st = st_rc.lock().unwrap();
                            sync_mcp_findings_and_assets_ui(&w, &st, "");
                        }
                    }
                }
            }
        });
    }

    // 新建案件
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mcp = mcp_ctx.clone();
        win.on_create_case_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let case_code = w.get_new_case_code().to_string();
            let target = w.get_new_target_object().to_string();
            let actor = w.get_new_actor().to_string();
            let ws = w.get_workspace_root().to_string();
            match create_case_with_code(Path::new(ws.trim()), Some(&case_code), &target, &actor) {
                Ok(meta) => {
                    let case_id = meta.case_id.clone();
                    let case_dir = PathBuf::from(&meta.case_dir);
                    {
                        let mut st = st_rc.lock().unwrap();
                        st.config.workspace_root = ws.trim().to_string();
                        st.config.last_actor = actor.trim().to_string();
                        let _ = save_config(&st.config_path, &st.config);
                        st.active_case = Some(meta);
                        st.active_volume = None;
                        st.active_device = None;
                        st.selected_entry = None;
                        st.preview_offset = 0;
                        st.verify_report_chain = false;
                        mcp.manager.set_workspace_root(PathBuf::from(ws.trim()));
                        mcp.manager.set_active_case_id(Some(case_id.clone()));
                        let active_port = mcp.manager.bound_port().unwrap_or(st.config.mcp_port);
                        sync_mcp_config_ui(&w, &st.config, active_port);
                        apply_loaded_case_ui(&w, &st_rc, &mut st);
                        refresh_case_list_ui(&w, &mut st);
                    }
                    mcp.recorder.set_workspace_root(PathBuf::from(ws.trim()));
                    mcp.recorder.set_fallback_case_dir(Some(case_dir.clone()));
                    if !mcp.tracker.lock().unwrap().has_in_flight() {
                        MCP_INSPECTOR_UI_STATE.with(|cell| {
                            cell.borrow_mut().pinned_preview_record = None;
                        });
                        w.set_mcp_selected_call_id(-1);
                        w.set_mcp_inspector_mode(0);
                        let snap = {
                            let mut guard = mcp.tracker.lock().unwrap();
                            guard.clear_view();
                            guard.active_case_hint = case_id;
                            guard.clone()
                        };
                        {
                            let mut lm = mcp.loaded_meta.lock().unwrap();
                            lm.loaded_case_dir = Some(case_dir.clone());
                            lm.loaded_file_mtime = None;
                        }
                        mcp.recorder.note_loaded_case(&case_dir, None, 0);
                        sync_mcp_telemetry_ui(&w, &snap);
                        let st = st_rc.lock().unwrap();
                        sync_mcp_findings_and_assets_ui(&w, &st, &snap.active_case_hint);
                    }
                    w.set_active_stage(0);
                    w.set_new_case_code(SharedString::from(""));
                    w.set_new_target_object(SharedString::from(""));
                    show_toast(&w, "案件隔离目录创建成功", false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // 检索或时间筛选已有案件（零磁盘遍历，纯内存缓存过滤）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_case_filter_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            apply_case_list_filter_cached(&w, &mut st);
        });
    }

    // 显式刷新或工作目录路径变更时重新扫描磁盘案件列表
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_refresh_cases_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            refresh_case_list_ui(&w, &mut st);
        });
    }

    // 打开已有案件（双击行 / Enter / 点击打开按钮）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mcp = mcp_ctx.clone();
        win.on_open_case_at(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let case_dir = {
                let st = st_rc.lock().unwrap();
                if idx < 0 || (idx as usize) >= st.cases.len() {
                    return;
                }
                st.cases[idx as usize].case_dir.clone()
            };
            if !case_dir.exists() {
                let mut st = st_rc.lock().unwrap();
                refresh_case_list_ui(&w, &mut st);
                show_toast(&w, "该案件目录已不存在，已自动刷新案件列表", true);
                return;
            }
            match open_case_from_dir(&w, &st_rc, &mcp, &case_dir, true) {
                Ok(meta) => show_toast(&w, &format!("已打开案件 {}", meta.case_name), false),
                Err(e) => {
                    if let Ok(mut st) = st_rc.try_lock() {
                        refresh_case_list_ui(&w, &mut st);
                    }
                    show_toast(&w, &e, true);
                }
            }
        });
    }

    // 切换案件 / 关闭案件回到状态 ①
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        let mcp_rec = Arc::clone(&mcp_recorder);
        let back_home = move || {
            let Some(w) = weak.upgrade() else { return };
            mgr.set_active_case_id(None);
            mcp_rec.set_fallback_case_dir(None);
            let mut st = st_rc.lock().unwrap();
            st.active_case = None;
            st.active_volume = None;
            st.active_device = None;
            st.selected_entry = None;
            st.preview_offset = 0;
            st.verify_report_chain = false;
            apply_loaded_case_ui(&w, &st_rc, &mut st);
            refresh_case_list_ui(&w, &mut st);
        };
        let back_home2 = back_home.clone();
        win.on_switch_case_clicked(back_home);
        win.on_close_case_clicked(back_home2);
    }

    // Chrome: 双向全上下文跳转历史堆栈 (Back / Forward) & 取消后台长任务
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_navigate_back_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let target_opt = {
                let mut st = st_rc.lock().unwrap();
                let cur = capture_current_nav_snapshot(&w, &st);
                let pop = st.nav_history.pop_back(cur);
                sync_nav_chrome_ui(&w, &st);
                pop
            };
            if let Some(prev) = target_opt {
                restore_nav_snapshot(&w, &st_rc, &tracker_rc, &prev);
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_navigate_forward_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let target_opt = {
                let mut st = st_rc.lock().unwrap();
                let cur = capture_current_nav_snapshot(&w, &st);
                let pop = st.nav_history.pop_forward(cur);
                sync_nav_chrome_ui(&w, &st);
                pop
            };
            if let Some(next) = target_opt {
                restore_nav_snapshot(&w, &st_rc, &tracker_rc, &next);
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_dismiss_nav_banner_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            st.nav_history.dismiss_banner();
            sync_nav_chrome_ui(&w, &st);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_cancel_busy_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            if let Some(ref c) = st.busy_cancel {
                c.store(true, Ordering::Relaxed);
                w.set_progress_text(SharedString::from("正在取消任务，请稍候..."));
            }
        });
    }

    // 浏览选择只读镜像或多种取证证据（支持单选或多选）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_pick_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("选择只读原始证据文件（支持单选或多选）")
                .add_filter(
                    "数字取证证据",
                    &["dd", "raw", "img", "vhd", "vhdx", "e01", "E01", "ex01", "bin", "zip", "lime", "dmp", "apk", "tar", "gz"],
                )
                .add_filter("所有文件", &["*"])
                .pick_files();
            let Some(paths) = picked else { return };
            if paths.len() == 1 {
                let p = &paths[0];
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !matches!(ext.as_str(), "zip" | "lime" | "dmp" | "apk" | "tar" | "gz") {
                    run_load_evidence_async(&w, st_rc.clone(), p.clone());
                    return;
                }
            }
            register_and_enqueue_picked_files(&w, &st_rc, paths, false);
        });
    }

    // Stage 01: 替换镜像二次确认流程
    {
        let weak = win.as_weak();
        win.on_pick_replace_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("选择要替换的新原始磁盘镜像")
                .add_filter(
                    "取证镜像文件",
                    &["dd", "raw", "img", "vhd", "vhdx", "e01", "E01", "ex01", "bin"],
                )
                .add_filter("所有文件", &["*"])
                .pick_file();
            if let Some(path) = picked {
                w.set_pending_replace_evidence_path(SharedString::from(
                    path.to_string_lossy().as_ref(),
                ));
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_confirm_replace_evidence(move || {
            let Some(w) = weak.upgrade() else { return };
            let raw = w.get_pending_replace_evidence_path().trim().to_string();
            w.set_pending_replace_evidence_path(SharedString::from(""));
            if raw.is_empty() {
                return;
            }
            run_load_evidence_async(&w, st_rc.clone(), PathBuf::from(raw));
        });
    }
    {
        let weak = win.as_weak();
        win.on_cancel_replace_evidence(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_pending_replace_evidence_path(SharedString::from(""));
        });
    }

    // 复核哈希（二次 4 MB 分块流式重算 SHA-256）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_reverify_hash_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            if w.get_is_busy() {
                return;
            }
            let (case_dir, actor, source, cancel_flag) = {
                let mut st = st_rc.lock().unwrap();
                let (case_dir_str, actor, src) = {
                    let Some(meta) = &st.active_case else { return };
                    let Some(src) = &meta.source_image else { return };
                    (meta.case_dir.clone(), meta.actor.clone(), src.clone())
                };
                let flag = begin_cancellable_busy(
                    &w,
                    &mut st,
                    "正在执行 4 MB 流式 SHA-256 复核...",
                );
                (PathBuf::from(&case_dir_str), actor, src, flag)
            };

            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let weak_prog = weak_bg.clone();
                let res = verify_case_source_cancellable(
                    &case_dir,
                    &source,
                    Some(cancel_flag.as_ref()),
                    |done, total| {
                        let ratio = if total > 0 { (done as f32) / (total as f32) } else { 0.0 };
                        let txt = format!(
                            "复核哈希中：{:.1}% ({} / {})",
                            ratio * 100.0,
                            format_human_bytes(done),
                            format_human_bytes(total)
                        );
                        let origin = case_dir.clone();
                        let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                            if !showing_case(&ui, &origin) {
                                return;
                            }
                            ui.set_progress_value(ratio);
                            ui.set_progress_text(SharedString::from(txt));
                        });
                    },
                );

                let cancelled = res.is_err() && cancel_flag.load(Ordering::Relaxed);
                let (action, status) = if cancelled {
                    ("SHA256_REVERIFY_CANCEL", AuditStatus::Warn)
                } else {
                    match &res {
                        Ok(r) if r.is_match => ("SHA256_REVERIFY_PASS", AuditStatus::Success),
                        _ => ("SHA256_REVERIFY_FAIL", AuditStatus::Warn),
                    }
                };
                let audit_text = match &res {
                    Ok(r) => format!("SHA-256: {}", r.computed_sha256),
                    Err(e) => e.clone(),
                };
                let res = append_log(&case_dir, &actor, action, &audit_text, status).and(res);
                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    {
                        let mut st = st_bg.lock().unwrap();
                        finish_cancellable_busy(&ui, &mut st);
                    }
                    if !showing_source(&ui, &case_dir, &source) {
                        return;
                    }
                    let mut st = st_bg.lock().unwrap();
                    if let Ok(meta) = load_case_meta(&case_dir) {
                        st.active_case = Some(meta);
                    }
                    match res {
                        Ok(r) => {
                            if let Some(src) = st
                                .active_case
                                .as_ref()
                                .and_then(|m| m.source_image.as_ref())
                            {
                                sync_verification_ui(&ui, src);
                            }
                            sync_audit_count_and_report_ui(&ui, &st);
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
                        Err(e) => {
                            sync_audit_count_and_report_ui(&ui, &st);
                            if !cancelled {
                                ui.set_verify_state(2);
                                ui.set_verify_status_text(SharedString::from(&e));
                            }
                            show_toast(&ui, &e, !cancelled);
                        }
                    }
                });
            });
        });
    }

    // Stage 01 P2: 现场封存预期 MD5 / SHA-256 比对核验
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_verify_expected_hash_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let exp = w.get_expected_hash_input().trim().to_string();
            let case_dir = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                PathBuf::from(&meta.case_dir)
            };
            match verify_case_expected_hash(&case_dir, &exp) {
                Ok((algo, matched, norm)) => {
                    let mut st = st_rc.lock().unwrap();
                    if let Ok(fresh) = load_case_meta(&case_dir) {
                        if let Some(src) = &fresh.source_image {
                            sync_verification_ui(&w, src);
                        }
                        st.active_case = Some(fresh);
                    }
                    sync_audit_count_and_report_ui(&w, &st);
                    let msg = if matched {
                        format!("{algo} 预期哈希比对一致 ({norm})")
                    } else {
                        format!("告警：{algo} 预期哈希与初算指纹不一致！")
                    };
                    show_toast(&w, &msg, !matched);
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Stage 01 P2: 只读容器/镜像流式转存为标准 RAW (.dd) 并双哈希回读复核
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_raw_image_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            if w.get_is_busy() {
                return;
            }
            let (case_dir, actor, source, cached_dev, cancel_flag) = {
                let mut st = st_rc.lock().unwrap();
                let (case_dir_str, actor, src) = {
                    let Some(meta) = &st.active_case else { return };
                    let Some(src) = &meta.source_image else { return };
                    (meta.case_dir.clone(), meta.actor.clone(), src.clone())
                };
                let cached_dev = st.active_device.clone();
                let flag = begin_cancellable_busy(
                    &w,
                    &mut st,
                    "正在只读转存标准 RAW (.dd) 并准备双哈希复核...",
                );
                (PathBuf::from(&case_dir_str), actor, src, cached_dev, flag)
            };

            let stem = Path::new(&source.path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("converted_image");
            let out_name = format!("{stem}_converted.dd");

            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let weak_prog = weak_bg.clone();
                let cdir_prog = case_dir.clone();
                let res = (|| {
                    let dev = match cached_dev {
                        Some(d) => d,
                        None => open_image_device(Path::new(&source.path))?,
                    };
                    export_raw_dd_image_cancellable(
                        dev.as_ref(),
                        &case_dir,
                        &actor,
                        None,
                        Some(&out_name),
                        true,
                        Some(cancel_flag.as_ref()),
                        |done, total, stage| {
                            let ratio = if total > 0 {
                                (done as f32) / (total as f32)
                            } else {
                                0.0
                            };
                            let txt = format!(
                                "{stage}：{:.1}% ({} / {})",
                                ratio * 100.0,
                                format_human_bytes(done),
                                format_human_bytes(total)
                            );
                            let origin = cdir_prog.clone();
                            let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                                if showing_case(&ui, &origin) {
                                    ui.set_progress_value(ratio);
                                    ui.set_progress_text(SharedString::from(txt));
                                }
                            });
                        },
                    )
                })();

                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    {
                        let mut st = st_bg.lock().unwrap();
                        finish_cancellable_busy(&ui, &mut st);
                    }
                    if !showing_source(&ui, &case_dir, &source) {
                        return;
                    }
                    let mut st = st_bg.lock().unwrap();
                    if let Ok(meta) = load_case_meta(&case_dir) {
                        st.active_case = Some(meta);
                    }
                    sync_audit_count_and_report_ui(&ui, &st);
                    match res {
                        Ok(exp) => {
                            let ok = exp.verified_match.unwrap_or(true);
                            let dest = case_dir.join(&exp.record.export_rel_path);
                            show_toast_with_path(
                                &ui,
                                &format!(
                                    "已转存至 {} ({} · MD5={}... · 双哈希复核={})",
                                    exp.record.export_rel_path,
                                    format_human_bytes(exp.total_bytes),
                                    &exp.source_md5[..10.min(exp.source_md5.len())],
                                    if ok { "一致" } else { "异常" }
                                ),
                                !ok,
                                Some(&dest),
                            );
                        }
                        Err(err) => show_toast(&ui, &err, true),
                    }
                });
            });
        });
    }

    // 卸载源文件回到状态 ②
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_unload_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(meta) = &mut st.active_case else {
                return;
            };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Some(source)=meta.source_image.as_ref() else {return;};
            match unload_source(&case_dir,source) {
                Ok(fresh)=>*meta=fresh,
                Err(e)=>{show_toast(&w,&e,true);return;}
            }
            st.active_volume = None;
            st.active_device = None;
            st.selected_entry = None;
            st.preview_offset = 0;
            st.verify_report_chain = false;
            apply_loaded_case_ui(&w, &st_rc, &mut st);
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

    // Stage 02 P2: WinHex 级只读底层扇区工作台（偏移/扇区跳转、快捷锚点、8 种二进制模板、模数搜索、位置管理器、选块导出）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_open_sector_workbench(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            refresh_sector_workbench_ui(&w, &mut st);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_partition_workbench(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let target_part = {
                let st = st_rc.lock().unwrap();
                st.active_volume
                    .as_ref()
                    .and_then(|vol| {
                        (idx >= 0).then(|| vol.partitions.get(idx as usize)).flatten()
                    })
                    .map(|p| (p.index, p.start_sector))
            };
            w.set_sector_template_index(0);
            if let Some((p_idx, sec)) = target_part {
                jump_workbench_to_sector_recorded(
                    &w,
                    &st_rc,
                    sec,
                    &format!("分区 #{p_idx} 起始扇区 LBA #{sec}"),
                    &format!("已定位分区 #{p_idx} · LBA #{sec}"),
                );
            } else {
                let mut st = st_rc.lock().unwrap();
                record_jump_snapshot(&w, &mut st, "底层扇区工作台");
                refresh_sector_workbench_ui(&w, &mut st);
                drop(st);
                w.set_struct_subview(1);
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_sector_jump_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let raw = w.get_sector_jump_input().trim().to_string();
            let is_hex_byte_off = raw.starts_with("0x") || raw.starts_with("0X");
            let val = match parse_u64_hex_or_dec(&raw) {
                Ok(v) => v,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            let mut st = st_rc.lock().unwrap();
            let sec_size = st
                .active_device
                .as_ref()
                .map(|d| d.sector_size().max(512) as u64)
                .unwrap_or(512);
            st.workbench_sector = if is_hex_byte_off {
                val / sec_size
            } else {
                val
            };
            refresh_sector_workbench_ui(&w, &mut st);
            if is_hex_byte_off {
                w.set_raw_export_offset(SharedString::from(format!("0x{val:X}")));
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_sector_step_clicked(move |delta| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            if delta < 0 {
                st.workbench_sector = st.workbench_sector.saturating_sub(delta.unsigned_abs() as u64);
            } else {
                st.workbench_sector = st.workbench_sector.saturating_add(delta as u64);
            }
            refresh_sector_workbench_ui(&w, &mut st);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_sector_anchor_clicked(move |kind| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            match kind {
                0 => {
                    st.workbench_sector = 0;
                    w.set_sector_template_index(0);
                }
                1 => {
                    st.workbench_sector = 1;
                    w.set_sector_template_index(0);
                }
                2 => {
                    st.workbench_sector = st
                        .active_volume
                        .as_ref()
                        .map(|v| v.active_dbr_sector)
                        .unwrap_or(0);
                    w.set_sector_template_index(0);
                }
                3 => {
                    // FAT1 or NTFS $MFT physical sector
                    if let Some(bpb) = st.active_volume.as_ref().and_then(|v| v.bpb.as_ref()) {
                        if let Some(fat1) = bpb.fat1_sector {
                            st.workbench_sector = fat1;
                            w.set_sector_template_index(0);
                        } else if let Some(mft) = bpb.mft_start_sector {
                            st.workbench_sector = mft;
                            w.set_sector_template_index(SectorTemplateKind::MftRecord.to_index());
                        }
                    }
                }
                4 => {
                    if let Some(bpb) = st.active_volume.as_ref().and_then(|v| v.bpb.as_ref()) {
                        if let Some(fdt) = bpb.fdt_sector {
                            st.workbench_sector = fdt;
                            w.set_sector_template_index(SectorTemplateKind::FatDir.to_index());
                        }
                    }
                }
                _ => {}
            }
            refresh_sector_workbench_ui(&w, &mut st);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_sector_view_params_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            refresh_sector_workbench_ui(&w, &mut st);
        });
    }
    // Stage 02: 点击结构化模板字段高亮对应十六进制字节区间
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_template_field_clicked(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let highlight = if idx >= 0 {
                w.get_sector_template_fields()
                    .row_data(idx as usize)
                    .and_then(|fld| {
                        if fld.rel_offset >= 0 && fld.size_bytes > 0 {
                            let s = fld.rel_offset as usize;
                            let e = s.saturating_add(fld.size_bytes as usize);
                            Some((s, e))
                        } else {
                            None
                        }
                    })
            } else {
                None
            };
            let st = st_rc.lock().unwrap();
            let rows = build_structured_hex_rows(
                &st.workbench_bytes_cache,
                st.workbench_byte_offset,
                highlight,
                256,
            );
            w.set_sector_hex_rows(ModelRc::new(VecModel::from(rows)));
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_bookmark_current_sector_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Some(dev) = st.active_device.clone().or_else(|| {
                meta.source_image
                    .as_ref()
                    .and_then(|s| open_image_device(Path::new(&s.path)).ok())
            }) else {
                show_toast(&w, "当前未加载只读镜像。", true);
                return;
            };
            let sec_size = dev.sector_size().max(512) as u64;
            let off = st.workbench_sector.saturating_mul(sec_size);
            let len = sec_size.min(dev.logical_size().saturating_sub(off));
            let anchor = match capture_sector_anchor(dev.as_ref(), None, off, len) {
                Ok(a) => a,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
            let title = format!("Sector LBA #{}", st.workbench_sector);
            let note = w.get_sector_template_summary().to_string();
            match store.insert_bookmark(
                None,
                None,
                EvidenceTag::Bookmark,
                &title,
                &note,
                &anchor,
                &meta.actor,
            ) {
                Ok(bm) => {
                    let _ = append_log(
                        &case_dir,
                        &meta.actor,
                        "ADD_BOOKMARK",
                        &format!(
                            "bm#{} LBA#{} sha256={}",
                            bm.id, anchor.start_sector, anchor.region_sha256
                        ),
                        AuditStatus::Success,
                    );
                    sync_artifacts_and_graph_ui(&w, Some(&case_dir));
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(
                        &w,
                        &format!("已锚定物理扇区 LBA #{} 为书签 #{}", anchor.start_sector, bm.id),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_raw_range_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            if w.get_is_busy() {
                return;
            }
            let off = match parse_u64_hex_or_dec(w.get_raw_export_offset().as_str()) {
                Ok(v) => v,
                Err(e) => {
                    show_toast(&w, &format!("起始偏移无效：{e}"), true);
                    return;
                }
            };
            let len = match parse_u64_hex_or_dec(w.get_raw_export_length().as_str()) {
                Ok(v) => v,
                Err(e) => {
                    show_toast(&w, &format!("导出字节数无效：{e}"), true);
                    return;
                }
            };
            let (case_dir, actor, source, cached_dev) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                (
                    PathBuf::from(&meta.case_dir),
                    meta.actor.clone(),
                    src.clone(),
                    st.active_device.clone(),
                )
            };

            w.set_is_busy(true);
            w.set_progress_value(0.35);
            w.set_progress_text(SharedString::from(format!(
                "正在只读导出数据块 [0x{off:X}, +{len} B]..."
            )));

            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let res = (|| {
                    let dev = match cached_dev {
                        Some(d) => d,
                        None => open_image_device(Path::new(&source.path))?,
                    };
                    export_raw_range_from_device(dev.as_ref(), &case_dir, &actor, off, len, None)
                })();

                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_is_busy(false);
                    if !showing_source(&ui, &case_dir, &source) {
                        return;
                    }
                    let mut st = st_bg.lock().unwrap();
                    if let Ok(meta) = load_case_meta(&case_dir) {
                        st.active_case = Some(meta);
                    }
                    sync_audit_count_and_report_ui(&ui, &st);
                    match res {
                        Ok(exp) => {
                            let dest = case_dir.join(&exp.record.export_rel_path);
                            show_toast_with_path(
                                &ui,
                                &format!(
                                    "已只读导出数据块至 {} ({} B · MD5={}...)",
                                    exp.record.export_rel_path,
                                    exp.record.size_bytes,
                                    &exp.md5[..10.min(exp.md5.len())]
                                ),
                                false,
                                Some(&dest),
                            );
                        }
                        Err(e) => show_toast(&ui, &e, true),
                    }
                });
            });
        });
    }
    {
        let weak = win.as_weak();
        win.on_raw_search_preset_clicked(move |preset| {
            let Some(w) = weak.upgrade() else { return };
            w.set_raw_search_mode(0);
            match preset {
                0 => {
                    w.set_raw_search_query(SharedString::from("55 AA"));
                    w.set_raw_search_mod(SharedString::from("512"));
                    w.set_raw_search_rem(SharedString::from("510"));
                }
                1 => {
                    w.set_raw_search_query(SharedString::from("F8 FF FF 0F"));
                    w.set_raw_search_mod(SharedString::from("512"));
                    w.set_raw_search_rem(SharedString::from("0"));
                }
                _ => {
                    w.set_raw_search_query(SharedString::from("46 49 4C 45"));
                    w.set_raw_search_mod(SharedString::from("512"));
                    w.set_raw_search_rem(SharedString::from("0"));
                }
            }
            w.invoke_raw_search_clicked();
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_raw_search_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            if w.get_raw_search_running() {
                if let Some(c) = st_rc.lock().unwrap().raw_search_cancel.as_ref() {
                    c.store(true, Ordering::Relaxed);
                }
                w.set_raw_search_status(SharedString::from("正在中止搜索..."));
                return;
            }

            let q_str = w.get_raw_search_query().trim().to_string();
            if q_str.is_empty() {
                show_toast(&w, "请输入 Hex 字节特征或文本关键字。", true);
                return;
            }
            let mode = if w.get_raw_search_mode() == 1 {
                RawSearchMode::Text
            } else {
                RawSearchMode::Hex
            };
            let mod_str = w.get_raw_search_mod().trim().to_string();
            let rem_str = w.get_raw_search_rem().trim().to_string();
            let offset_mod = if mod_str.is_empty() {
                None
            } else {
                match parse_u64_hex_or_dec(&mod_str) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        show_toast(&w, &format!("模数格式错误：{e}"), true);
                        return;
                    }
                }
            };
            let offset_rem = if rem_str.is_empty() {
                None
            } else {
                match parse_u64_hex_or_dec(&rem_str) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        show_toast(&w, &format!("余数格式错误：{e}"), true);
                        return;
                    }
                }
            };
            let enc = TextEncoding::from_index(w.get_sector_encoding_index());

            let (case_dir, source, cached_dev, cancel) = {
                let mut st = st_rc.lock().unwrap();
                let (cdir, src_clone) = {
                    let Some(meta) = &st.active_case else { return };
                    let Some(src) = &meta.source_image else { return };
                    (PathBuf::from(&meta.case_dir), src.clone())
                };
                if let Some(old_c) = st.raw_search_cancel.take() {
                    old_c.store(true, Ordering::Relaxed);
                }
                let cancel = Arc::new(AtomicBool::new(false));
                st.raw_search_cancel = Some(Arc::clone(&cancel));
                (cdir, src_clone, st.active_device.clone(), cancel)
            };

            w.set_raw_search_running(true);
            w.set_raw_search_status(SharedString::from("正在流式扫描只读镜像..."));

            let req = RawSearchQuery {
                query: q_str,
                mode,
                encoding: enc,
                case_insensitive: true,
                offset_mod,
                offset_rem,
                start_offset: 0,
                max_hits: 500,
                max_scan_bytes: None,
                context_bytes: None,
            };
            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let weak_prog = weak_bg.clone();
                let cdir_prog = case_dir.clone();
                let mut last_tick = Instant::now();
                let res = (|| {
                    let dev = match cached_dev {
                        Some(d) => d,
                        None => open_image_device(Path::new(&source.path))?,
                    };
                    search_raw_bytes_on_device(
                        dev.as_ref(),
                        &req,
                        Some(&cancel),
                        |done, total| {
                            if last_tick.elapsed() >= Duration::from_millis(120) || done >= total {
                                last_tick = Instant::now();
                                let txt = format!(
                                    "流式扫描进度：{} / {}",
                                    format_human_bytes(done),
                                    format_human_bytes(total)
                                );
                                let origin = cdir_prog.clone();
                                let _ = weak_prog.upgrade_in_event_loop(move |ui| {
                                    if showing_case(&ui, &origin) {
                                        ui.set_raw_search_status(SharedString::from(txt));
                                    }
                                });
                            }
                        },
                    )
                })();

                let was_cancelled = cancel.load(Ordering::Relaxed);
                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_raw_search_running(false);
                    if !showing_source(&ui, &case_dir, &source) {
                        return;
                    }
                    match res {
                        Ok((hits, truncated)) => {
                            let cnt = hits.len();
                            let status = if was_cancelled {
                                format!("已中止 · 保留 {cnt} 处命中（点击条目跳转扇区，× 可剔除干扰项）")
                            } else if truncated {
                                format!("命中达上限 {cnt}+ 处（点击跳转扇区，× 可剔除干扰项）")
                            } else {
                                format!("共定位 {cnt} 处命中（点击跳转扇区，× 可剔除干扰项）")
                            };
                            ui.set_raw_search_status(SharedString::from(status));
                            sync_raw_search_hits_ui(&ui, &hits);
                            let mut st = st_bg.lock().unwrap();
                            st.raw_search_hits_cache = hits;
                        }
                        Err(err) => {
                            ui.set_raw_search_status(SharedString::from(&err));
                            show_toast(&ui, &err, true);
                        }
                    }
                });
            });
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_raw_search_hit_clicked(move |hit_idx| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(hit) = st
                .raw_search_hits_cache
                .iter()
                .find(|h| h.hit_index as i32 == hit_idx)
                .cloned()
            else {
                return;
            };
            st.workbench_sector = hit.sector;
            refresh_sector_workbench_ui(&w, &mut st);
            w.set_raw_export_offset(SharedString::from(format!("0x{:X}", hit.byte_offset)));
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_remove_raw_search_hit(move |hit_idx| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            st.raw_search_hits_cache
                .retain(|h| h.hit_index as i32 != hit_idx);
            sync_raw_search_hits_ui(&w, &st.raw_search_hits_cache);
            w.set_raw_search_status(SharedString::from(format!(
                "位置管理器剩余 {} 处命中（点击条目跳转扇区）",
                st.raw_search_hits_cache.len()
            )));
        });
    }

    // Stage 03: 离散筛选 0 ms 立即触发 + 文本输入自适应防抖（40/90/140 ms）+ 持久化只读 Worker & HotFileIndex
    {
        let file_debounce_timer = Rc::new(RefCell::new(Timer::default()));

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = file_debounce_timer.clone();
            win.on_file_filter_changed(move || {
                let Some(w) = weak.upgrade() else { return };
                timer.borrow().stop();
                let st = st_rc.lock().unwrap();
                dispatch_file_search_async(&w, &st, true);
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = file_debounce_timer.clone();
            win.on_file_search_edited(move || {
                let Some(w) = weak.upgrade() else { return };
                let (my_gen, hot_ready) = {
                    let st = st_rc.lock().unwrap();
                    let Some(rt) = st.query_runtime.as_ref() else {
                        return;
                    };
                    (rt.cancel_file_search(), rt.is_hot_index_ready())
                };
                w.set_file_list_status(SharedString::from("检索中…"));
                let count_all = w.get_count_all().max(0) as usize;
                let delay_ms = if hot_ready || count_all <= 20_000 {
                    40
                } else if count_all <= 200_000 {
                    90
                } else {
                    140
                };

                let weak_t = weak.clone();
                let st_t = st_rc.clone();
                timer.borrow().start(
                    TimerMode::SingleShot,
                    Duration::from_millis(delay_ms),
                    move || {
                        let Some(w) = weak_t.upgrade() else { return };
                        let st = st_t.lock().unwrap();
                        let Some(rt) = st.query_runtime.as_ref() else {
                            return;
                        };
                        if rt.current_file_search_gen() != my_gen {
                            return;
                        }
                        let (multi_partition, multi_source) = w
                            .get_file_rows()
                            .as_any()
                            .downcast_ref::<AsyncFileListModel>()
                            .map(|m| (m.is_multi_partition(), m.is_multi_source()))
                            .unwrap_or((false, false));
                        let filter = build_file_query_filter(&w, &st);
                        rt.submit_file_search(
                            my_gen,
                            filter,
                            multi_partition,
                            multi_source,
                            st.tz_override_secs,
                            true,
                        );
                    },
                );
            });
        }
    }

    // Stage 03: 归属目录树节点点击、按需折叠/展开与作用范围清除
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_tree_node_clicked(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            if idx < 0 {
                return;
            }
            let Some(node) = w.get_dir_tree_nodes().row_data(idx as usize) else {
                return;
            };
            w.set_selected_tree_index(idx);
            w.set_selected_partition_filter(node.partition_filter);
            w.set_selected_dir_filter(node.dir_filter.clone());
            w.set_dir_index(0);
            let scope = match node.node_kind {
                -2 => format!("分组 · {}", node.group_filter),
                -1 => format!("检材 · {}", node.source_filter),
                1 => {
                    if node.source_filter.is_empty() {
                        node.label.to_string()
                    } else {
                        format!("{} · {}", node.source_filter, node.label)
                    }
                }
                2 => {
                    if node.source_filter.is_empty() {
                        format!("P{} · {}", node.partition_filter.max(1), node.dir_filter)
                    } else {
                        format!(
                            "{} P{} · {}",
                            node.source_filter,
                            node.partition_filter.max(1),
                            node.dir_filter
                        )
                    }
                }
                _ => String::new(),
            };
            w.set_active_scope_label(SharedString::from(scope));
            {
                let mut st = st_rc.lock().unwrap();
                match node.node_kind {
                    0 => {
                        st.active_scope_source_id = None;
                        st.active_scope_group = None;
                    }
                    -2 => {
                        st.active_scope_source_id = None;
                        st.active_scope_group = (!node.group_filter.is_empty())
                            .then(|| node.group_filter.to_string());
                    }
                    _ => {
                        st.active_scope_source_id = (!node.source_filter.is_empty())
                            .then(|| node.source_filter.to_string());
                        st.active_scope_group = if st.active_scope_source_id.is_none()
                            && !node.group_filter.is_empty()
                        {
                            Some(node.group_filter.to_string())
                        } else {
                            None
                        };
                    }
                }
                if let Some(pos) = st.scope_choices.iter().position(|(sid, grp)| {
                    *sid == st.active_scope_source_id && *grp == st.active_scope_group
                }) {
                    w.set_scope_index(pos as i32);
                }
                if node.has_children && !node.is_expanded {
                    st.expanded_tree_keys.insert(tree_node_expand_key(&node));
                    sync_dir_tree_ui_from_state(&w, &st);
                }
            }
            w.invoke_file_filter_changed();
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_tree_node_toggle_expand(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            if idx < 0 {
                return;
            }
            let Some(node) = w.get_dir_tree_nodes().row_data(idx as usize) else {
                return;
            };
            if !node.has_children {
                return;
            }
            let key = tree_node_expand_key(&node);
            let mut st = st_rc.lock().unwrap();
            if st.expanded_tree_keys.contains(&key) {
                st.expanded_tree_keys.remove(&key);
            } else {
                st.expanded_tree_keys.insert(key);
            }
            sync_dir_tree_ui_from_state(&w, &st);
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_clear_scope_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_selected_tree_index(0);
            w.set_selected_partition_filter(-1);
            w.set_selected_dir_filter(SharedString::from(""));
            w.set_dir_index(0);
            w.set_scope_index(0);
            w.set_active_scope_label(SharedString::from(""));
            {
                let mut st = st_rc.lock().unwrap();
                st.active_scope_source_id = None;
                st.active_scope_group = None;
            }
            w.invoke_file_filter_changed();
        });
    }

    // Stage 03: 点击文件行异步通过常驻 Worker 4 按 ID 加载详情与首 4 KB 窗口（零 UI 线程 SQLite/磁盘 I/O）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_file_row_clicked(move |id| {
            let Some(w) = weak.upgrade() else { return };
            if id < 0 {
                return;
            }
            w.set_show_detail_pane(true);
            w.set_selected_file_id(id);
            let enc = current_file_encoding(&w);
            let st = st_rc.lock().unwrap();
            if let Some(rt) = st.query_runtime.as_ref() {
                rt.request_file_detail(id as usize, st.active_device.clone(), enc);
            }
        });
    }
    // Stage 03: 文件列表键盘上下键步进选中
    {
        let weak = win.as_weak();
        win.on_file_list_step(move |delta| {
            let Some(w) = weak.upgrade() else { return };
            let rows = w.get_file_rows();
            let count = rows.row_count();
            if count == 0 {
                return;
            }
            let cur_id = w.get_selected_file_id();
            let mut cur_idx: Option<usize> = None;
            for i in 0..count {
                if let Some(r) = rows.row_data(i) {
                    if r.id == cur_id && cur_id >= 0 {
                        cur_idx = Some(i);
                        break;
                    }
                }
            }
            let start = match cur_idx {
                Some(idx) => {
                    if delta >= 0 {
                        (idx + 1).min(count.saturating_sub(1))
                    } else {
                        idx.saturating_sub(1)
                    }
                }
                None => 0,
            };
            let mut target_id = None;
            if delta >= 0 {
                for i in start..count {
                    if let Some(r) = rows.row_data(i) {
                        if r.id >= 0 {
                            target_id = Some(r.id);
                            break;
                        }
                    }
                }
            } else {
                for i in (0..=start).rev() {
                    if let Some(r) = rows.row_data(i) {
                        if r.id >= 0 {
                            target_id = Some(r.id);
                            break;
                        }
                    }
                }
            }
            if let Some(fid) = target_id {
                w.invoke_file_row_clicked(fid);
            }
        });
    }

    // Stage 03: 双击文件行或点击“打开文件”，只读提取并安全交由系统默认程序打开
    {
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_file_row_double_clicked(move |id| {
                let Some(w) = weak.upgrade() else { return };
                open_case_file_preview(&w, &st_rc, Some(id.max(0) as usize));
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_open_selected_clicked(move || {
                let Some(w) = weak.upgrade() else { return };
                open_case_file_preview(&w, &st_rc, None);
            });
        }
    }

    // Stage 03: 详情栏任意偏移 4 KB 异步懒加载上一页/下一页 + 手动字符集切换 + 定位物理扇区 + 导出当前块
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_prev_window_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let enc = current_file_encoding(&w);
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = st.selected_entry.clone() else { return };
            let next_off = st.preview_offset.saturating_sub(4096);
            st.preview_offset = next_off;
            let dev = st.active_device.clone();
            if let Some(rt) = st.query_runtime.as_ref() {
                rt.request_file_window(entry, dev, next_off, enc);
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_next_window_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let enc = current_file_encoding(&w);
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = st.selected_entry.clone() else { return };
            let next_off = st.preview_offset.saturating_add(4096);
            if next_off < entry.size {
                st.preview_offset = next_off;
                let dev = st.active_device.clone();
                if let Some(rt) = st.query_runtime.as_ref() {
                    rt.request_file_window(entry, dev, next_off, enc);
                }
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_file_encoding_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let enc = current_file_encoding(&w);
            let (entry, dev, offset, rt) = {
                let st = st_rc.lock().unwrap();
                let Some(e) = st.selected_entry.clone() else { return };
                (
                    e,
                    st.active_device.clone(),
                    st.preview_offset,
                    st.query_runtime.clone(),
                )
            };
            content_preview::update(&w, Some(&entry), dev.as_ref(), enc);
            if let Some(rt) = rt {
                rt.request_file_window(entry, dev, offset, enc);
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_selected_file_sector(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let sec_jump_opt = {
                let Some(entry) = st.selected_entry.clone() else { return };
                let sec_size = st
                    .active_device
                    .as_ref()
                    .map(|d| d.sector_size().max(512) as u64)
                    .unwrap_or(512);
                entry_first_physical_sector(&entry, sec_size)
                    .map(|s| (s, entry.name.clone(), entry.size))
            };
            let Some((sec, ename, esize)) = sec_jump_opt else {
                show_toast(&w, "该文件为常驻/虚拟记录，无独立物理扇区。", true);
                return;
            };
            w.set_sector_template_index(0);
            if esize > 0 && esize <= 256 * 1024 * 1024 {
                w.set_raw_export_length(SharedString::from(esize.to_string()));
            }
            drop(st);
            jump_workbench_to_sector_recorded(
                &w,
                &st_rc,
                sec,
                &format!("{} 首物理扇区 LBA #{sec}", ename),
                &format!("已定位至 {} 首物理扇区 LBA #{sec}", ename),
            );
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_selected_window_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            if w.get_is_busy() {
                return;
            }
            let (case_dir, actor, source, entry, offset, cached_dev) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                let Some(entry) = st.selected_entry.clone() else { return };
                (
                    PathBuf::from(&meta.case_dir),
                    meta.actor.clone(),
                    src.clone(),
                    entry,
                    st.preview_offset,
                    st.active_device.clone(),
                )
            };
            if entry.size == 0 || entry.extent_blob.is_empty() {
                show_toast(&w, "当前文件无物理数据区间可供选块导出。", true);
                return;
            }
            let dev = match cached_dev.or_else(|| open_image_device(Path::new(&source.path)).ok()) {
                Some(d) => d,
                None => {
                    show_toast(&w, "无法读取源镜像。", true);
                    return;
                }
            };
            let bytes = match read_entry_window(dev.as_ref(), &entry, offset, 4096) {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    show_toast(&w, "当前窗口为空（0 B）。", true);
                    return;
                }
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            let exports_dir = case_dir.join("exports");
            if let Err(e) = fs::create_dir_all(&exports_dir) {
                show_toast(&w, &format!("创建 exports 目录失败: {e}"), true);
                return;
            }
            let fname = format!("file{}_win_0x{:08X}_{}B.bin", entry.id, offset, bytes.len());
            let dest_abs = exports_dir.join(&fname);
            if let Err(e) = fs::write(&dest_abs, &bytes) {
                show_toast(&w, &format!("写入窗口块失败: {e}"), true);
                return;
            }
            let sha256_hex = hex::encode(Sha256::digest(&bytes));
            let md5_hex = hex::encode(Md5::digest(&bytes));
            let rec = ExportRecord {
                source_path: format!("{}@0x{:X}+{}", entry.path, offset, bytes.len()),
                export_rel_path: format!("exports/{fname}"),
                export_abs_path: dest_abs.to_string_lossy().replace('\\', "/"),
                size_bytes: bytes.len() as u64,
                sha256: sha256_hex.clone(),
                exported_at_utc: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            };
            let _ = update_source_meta(&case_dir, &source, |m| m.exported_files.push(rec.clone()));
            let _ = append_log(
                &case_dir,
                &actor,
                "EXPORT_RAW_RANGE",
                &format!(
                    "{} [0x{offset:X}+{}] -> {} sha256={sha256_hex} md5={md5_hex}",
                    entry.path,
                    bytes.len(),
                    rec.export_rel_path
                ),
                AuditStatus::Success,
            );
            let mut st = st_rc.lock().unwrap();
            if let Ok(meta) = load_case_meta(&case_dir) {
                st.active_case = Some(meta);
            }
            sync_audit_count_and_report_ui(&w, &st);
            show_toast_with_path(
                &w,
                &format!(
                    "已导出当前 4KB 窗口至 {} (MD5={}...)",
                    rec.export_rel_path,
                    &md5_hex[..10.min(md5_hex.len())]
                ),
                false,
                Some(&dest_abs),
            );
        });
    }

    // Stage 03: 三级打标 O(1) 原地刷新（写回 SQLite WAL + 更新热索引位图 + 单行补丁 + 徽章增量，避免全表扫描与全量报告重建）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let fm = file_model.clone();
        win.on_tag_changed(move |tag_idx| {
            let Some(w) = weak.upgrade() else { return };
            let new_tag = EvidenceTag::from_ui_index(tag_idx.max(0) as usize);
            let mut st = st_rc.lock().unwrap();
            let Some(entry) = &mut st.selected_entry else {
                return;
            };
            let prev_tagged = entry.tag != EvidenceTag::None;
            let next_tagged = new_tag != EvidenceTag::None;
            let file_id = entry.id;
            let file_path = entry.path.clone();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let actor = meta.actor.clone();

            if let Err(e) = update_manifest_tag(&case_dir, file_id, new_tag) {
                show_toast(&w, &e, true);
                return;
            }
            if let Some(entry) = &mut st.selected_entry {
                entry.tag = new_tag;
            }
            let _ = append_log(
                &case_dir,
                &actor,
                "TAG_UPDATE",
                &format!("{file_path} -> {}", new_tag.display_label()),
                AuditStatus::Success,
            );
            if let Some(rt) = st.query_runtime.as_ref() {
                rt.update_hot_tag(file_id, next_tagged);
            }
            fm.patch_row_tag(file_id, new_tag.short_label());
            if prev_tagged != next_tagged {
                let cur = w.get_count_tagged();
                let updated = if next_tagged { cur + 1 } else { (cur - 1).max(0) };
                w.set_count_tagged(updated);
                if updated == 0 && w.get_active_pill() == 6 {
                    w.set_active_pill(0);
                }
            }
            w.set_audit_count(w.get_audit_count() + 1);
            if prev_tagged != next_tagged && w.get_active_pill() == 6 {
                dispatch_file_search_async(&w, &st, false);
            }
        });
    }

    // Stage 03: 异步流式导出文件副本至 exports/（复用缓存 Arc<dyn VirtualBlockDevice>）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_copy_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            export_case_file_copy(&w, &st_rc, None);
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
                    show_toast_with_path(
                        &w,
                        &format!("已导出全盘哈希清单: {}", path.to_string_lossy()),
                        false,
                        Some(&path),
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
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_report_concise_mode_changed(move |concise| {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            sync_audit_count_and_report_ui(&w, &st);
            show_toast(
                &w,
                if concise {
                    "已切换至「精简交付」报告视图（仅呈现已验真结论与人工固定证据）"
                } else {
                    "已切换至「完整报告」技术视图"
                },
                false,
            );
        });
    }

    // Stage 04: 一键验真（验证 audit_log.jsonl SHA-256 哈希链与可选 Ed25519 签名）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_verify_chain_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            if st.active_case.is_none() {
                return;
            }
            st.verify_report_chain = true;
            sync_audit_count_and_report_ui(&w, &st);
            show_toast(&w, w.get_chain_badge_text().as_str(), !w.get_chain_valid());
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
                    Ok(()) => show_toast_with_path(
                        &w,
                        &format!("审计日志已只读导出至 {}", p.display()),
                        false,
                        Some(&p),
                    ),
                    Err(e) => show_toast(&w, &e, true),
                }
            }
        });
    }

    // Stage 04: 导出纯 Markdown (.md) 报告（另存为对话框 + 合规路径校验）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_markdown_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let default_name = format!(
                "{}_report_{}.md",
                meta.case_name,
                chrono::Utc::now().format("%Y%m%d_%H%M%S")
            );
            let reports_dir = case_dir.join("reports");
            let _ = fs::create_dir_all(&reports_dir);
            let chosen = rfd::FileDialog::new()
                .set_title("导出纯 Markdown 取证报告 (.md)")
                .set_directory(&reports_dir)
                .set_file_name(&default_name)
                .add_filter("Markdown 报告", &["md"])
                .save_file();
            let Some(dest_path) = chosen else {
                return;
            };
            let concise_only = w.get_report_concise_mode();
            let md = match generate_case_report_with_options(
                &case_dir,
                true,
                ReportRenderOptions {
                    concise_only,
                    backfill_pending_hashes: true,
                    scope: st.report_scope.clone(),
                },
            ) {
                Ok(md) => md,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            match export_markdown_report(
                &case_dir,
                &meta.case_name,
                &meta.actor,
                &md,
                Some(&dest_path),
            ) {
                Ok(dest) => {
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast_with_path(
                        &w,
                        &format!("纯 Markdown 报告已导出至 {}", dest.to_string_lossy()),
                        false,
                        Some(&dest),
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 04: 案件证据篮 (Findings Ledger) 筛选与人工验真/排除切换
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_finding_filter_changed(move |_idx| {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let cdir = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir));
            sync_findings_ledger_ui(&w, cdir.as_deref());
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_set_finding_status(move |finding_id, status_str, reviewer_note| {
            let Some(w) = weak.upgrade() else { return };
            let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
            let st = st_rc.lock().unwrap();
            let note_str = reviewer_note.to_string();
            update_case_finding_status_and_sync(
                &w,
                &st,
                &hint,
                finding_id,
                status_str.as_str(),
                Some(note_str.as_str()),
                false,
            );
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_finding_anchor(move |finding_id| {
            let Some(w) = weak.upgrade() else { return };
            if finding_id <= 0 {
                return;
            }
            w.set_selected_finding_id(finding_id);
            jump_to_finding_anchor_ui(&w, &st_rc, finding_id);
        });
    }
    // Stage 04: 从证据篮卡片跳转到 Stage 03 因果图谱定位并展开对应 finding:<id> 节点快速透视
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_finding_graph(move |finding_id| {
            let Some(w) = weak.upgrade() else { return };
            if finding_id <= 0 {
                return;
            }
            let node_id = format!("finding:{finding_id}");
            let case_dir_opt = {
                let mut st = st_rc.lock().unwrap();
                if !st
                    .active_case
                    .as_ref()
                    .is_some_and(|m| m.source_image.is_some())
                {
                    show_toast(&w, "请先打开含原始镜像的案件", true);
                    return;
                }
                w.set_selected_finding_id(finding_id);
                record_jump_snapshot(&w, &mut st, &format!("证据图谱节点 {node_id}"));
                st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
            };
            w.set_selected_graph_node_id(SharedString::from(node_id.as_str()));
            sync_artifacts_and_graph_ui(&w, case_dir_opt.as_deref());
            w.set_files_subview(3);
            w.set_active_stage(2);
            populate_graph_quick_inspector_by_id(&w, &st_rc, &node_id, true);
            show_toast(&w, &format!("已在证据图谱中定位结论 #{finding_id}"), false);
        });
    }

    // Stage 03 P1: 追加人工研判批注（轻量持久化 + 异步刷新当前详情，避免全表目录树与报告重建）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_add_annotation_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let draft = w.get_annotation_draft().trim().to_string();
            if draft.is_empty() {
                show_toast(&w, "请输入研判批注内容。", true);
                return;
            }
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let Some(entry) = &st.selected_entry else {
                show_toast(&w, "请先选择需要批注的文件。", true);
                return;
            };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
                show_toast(&w, "打开案件索引库失败。", true);
                return;
            };
            if let Err(e) = store.append_file_annotation(entry.id, entry.tag, &draft, &meta.actor) {
                show_toast(&w, &e, true);
                return;
            }
            let _ = append_log(
                &case_dir,
                &meta.actor,
                "FILE_ANNOTATION",
                &format!("file#{} [{}] {}", entry.id, entry.name, draft),
                AuditStatus::Success,
            );
            w.set_annotation_draft(SharedString::from(""));
            w.set_audit_count(w.get_audit_count() + 1);
            let enc = current_file_encoding(&w);
            if let Some(rt) = st.query_runtime.as_ref() {
                rt.request_file_detail(entry.id, st.active_device.clone(), enc);
            }
            show_toast(&w, "人工研判批注已持久化至 case_index.db", false);
        });
    }

    // Stage 03 P1: 为选中文件创建物理扇区锚点书签
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_bookmark_selected_file_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let Some(entry) = &st.selected_entry else {
                show_toast(&w, "请先选择文件。", true);
                return;
            };
            let case_dir = PathBuf::from(&meta.case_dir);
            let dev = match st.active_device.clone().or_else(|| {
                meta.source_image
                    .as_ref()
                    .and_then(|s| open_image_device(Path::new(&s.path)).ok())
            }) {
                Some(d) => d,
                None => {
                    show_toast(&w, "当前案件未打开可读原始镜像。", true);
                    return;
                }
            };
            let sec_size = dev.sector_size().max(512) as u64;
            let Some(offset) = entry
                .first_sector
                .map(|s| s.saturating_mul(sec_size))
                .or_else(|| {
                    decode_extents(&entry.extent_blob)
                        .ok()
                        .into_iter()
                        .flatten()
                        .find(|(_, disk_off, _)| *disk_off != SPARSE_EXTENT_DISK_OFFSET)
                        .map(|(_, disk_off, _)| disk_off)
                })
            else {
                show_toast(&w, "该条目为常驻/虚拟索引条目，无独立物理扇区锚点。", true);
                return;
            };
            let anchor_len = 512u64.min(dev.logical_size().saturating_sub(offset));
            let anchor = match capture_sector_anchor(dev.as_ref(), Some(entry.partition_index), offset, anchor_len) {
                Ok(a) => a,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
                show_toast(&w, "打开案件数据库失败。", true);
                return;
            };
            match store.insert_bookmark(
                Some(entry.id),
                None,
                EvidenceTag::Bookmark,
                &entry.name,
                &format!("锚定文件 {} ({})", entry.path, entry.physical_location),
                &anchor,
                &meta.actor,
            ) {
                Ok(bm) => {
                    let _ = append_log(
                        &case_dir,
                        &meta.actor,
                        "ADD_BOOKMARK",
                        &format!("bm#{} '{}' @LBA#{} sha256={}", bm.id, bm.title, anchor.start_sector, anchor.region_sha256),
                        AuditStatus::Success,
                    );
                    sync_artifacts_and_graph_ui(&w, Some(&case_dir));
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(&w, &format!("已添加物理锚点书签 #{} (LBA #{})", bm.id, anchor.start_sector), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 03 P0.2: 一键将选中文件固定至 Stage 04 案件证据篮（并按需计算真实 SHA-256）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_pin_selected_file_to_findings(move || {
            let Some(w) = weak.upgrade() else { return };
            let (meta, mut entry, dev_opt, draft_note) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = st.active_case.clone() else { return };
                let Some(entry) = st.selected_entry.clone() else {
                    show_toast(&w, "请先选择需要固定至证据篮的文件。", true);
                    return;
                };
                let dev = st.active_device.clone().or_else(|| {
                    meta.source_image
                        .as_ref()
                        .and_then(|s| open_image_device(Path::new(&s.path)).ok())
                });
                (meta, entry, dev, w.get_annotation_draft().trim().to_string())
            };
            let case_dir = PathBuf::from(&meta.case_dir);
            if let Ok(store_ro) = CaseSqliteStore::open_or_create(&case_dir) {
                if let Ok(existing_list) = store_ro.list_findings(None, None, 0, 500) {
                    if let Some(existing) = existing_list
                        .into_iter()
                        .find(|f| f.resolved_file_id == Some(entry.id))
                    {
                        w.set_sel_pinned_finding_id(existing.id as i32);
                        let mut st = st_rc.lock().unwrap();
                        record_jump_snapshot(
                            &w,
                            &mut st,
                            &format!("04 证据篮 · 结论 #{}", existing.id),
                        );
                        sync_audit_count_and_report_ui(&w, &st);
                        drop(st);
                        w.set_report_tab(2);
                        w.set_selected_finding_id(existing.id as i32);
                        w.set_active_stage(3);
                        show_toast(
                            &w,
                            &format!("已在证据篮中，跳转至结论 #{}", existing.id),
                            false,
                        );
                        return;
                    }
                }
            }
            if let Ok(Some(enriched)) =
                inspect_and_persist_file_id(&case_dir, dev_opt.as_deref(), entry.id)
            {
                entry = enriched;
            }
            let sec_sz = dev_opt
                .as_ref()
                .map(|d| d.sector_size().max(512) as u64)
                .unwrap_or(512);
            let resolved_byte_offset = decode_extents(&entry.extent_blob)
                .ok()
                .into_iter()
                .flatten()
                .find(|(_, disk_off, _)| *disk_off != SPARSE_EXTENT_DISK_OFFSET)
                .map(|(_, disk_off, _)| disk_off)
                .or_else(|| entry.first_sector.map(|s| s.saturating_mul(sec_sz)));
            let resolved_sector = entry
                .first_sector
                .or_else(|| resolved_byte_offset.map(|off| off / sec_sz));
            let anchor_sha256 =
                (!entry.sha256.is_empty() && entry.sha256 != "Pending").then(|| entry.sha256.clone());
            let raw_excerpt = format!(
                "路径={} | 大小={} B | UTC修改={} | 状态={} | SHA-256={} | 位置={}",
                entry.path,
                entry.size,
                entry.mtime_utc,
                entry.status_label,
                entry.sha256,
                entry.physical_location
            );
            let reasoning = if draft_note.is_empty() {
                "采证人员在 Stage 03 文件查验视图手动固定该文件为关键物证，并已核验物理锚点与哈希值。".to_string()
            } else {
                draft_note.clone()
            };
            let draft = NewFindingDraft {
                case_id: meta.case_id.clone(),
                source_id: entry.source_id.clone(),
                title: format!("人工固定证据：{}", entry.name),
                category: FindingCategory::EvidenceFile,
                evidence_anchor: entry.path.clone(),
                anchor_kind: "file".to_string(),
                resolved_file_id: Some(entry.id),
                resolved_byte_offset,
                resolved_sector,
                anchor_sha256,
                raw_excerpt,
                reasoning,
                verification_source: "SeaTool UI 人工固定".to_string(),
                actor: meta.actor.clone(),
            };
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else {
                show_toast(&w, "打开案件索引库失败。", true);
                return;
            };
            match store.insert_finding(&draft) {
                Ok(inserted) => {
                    let review_msg = if draft_note.is_empty() {
                        "采证人员在文件查验视图手动固定"
                    } else {
                        draft_note.as_str()
                    };
                    let _ = store.update_finding_status(
                        inserted.id,
                        FindingStatus::Verified,
                        &meta.actor,
                        Some(review_msg),
                    );
                    let _ = append_log(
                        &case_dir,
                        &meta.actor,
                        "FINDING_PIN_MANUAL",
                        &format!("finding#{} file#{} '{}'", inserted.id, entry.id, entry.path),
                        AuditStatus::Success,
                    );
                    if !draft_note.is_empty() {
                        w.set_annotation_draft(SharedString::from(""));
                    }
                    w.set_sel_pinned_finding_id(inserted.id as i32);
                    if let (Some(sec), Some(ref dev)) = (resolved_sector, dev_opt.as_ref()) {
                        let existing_bms = store.list_bookmarks().unwrap_or_default();
                        let bm_id_opt = if let Some(existing_bm) = existing_bms
                            .into_iter()
                            .find(|bm| bm.anchor.start_sector == sec)
                        {
                            Some(existing_bm.id)
                        } else {
                            let byte_off =
                                resolved_byte_offset.unwrap_or_else(|| sec.saturating_mul(sec_sz));
                            let len = sec_sz.min(dev.logical_size().saturating_sub(byte_off));
                            capture_sector_anchor(
                                dev.as_ref(),
                                Some(entry.partition_index),
                                byte_off,
                                len,
                            )
                            .ok()
                            .and_then(|anchor| {
                                store
                                    .insert_bookmark(
                                        Some(entry.id),
                                        None,
                                        EvidenceTag::Bookmark,
                                        &entry.name,
                                        &format!(
                                            "固定结论 #{} 自动捕获扇区锚点 ({})",
                                            inserted.id, entry.path
                                        ),
                                        &anchor,
                                        &meta.actor,
                                    )
                                    .ok()
                                    .map(|bm| bm.id)
                            })
                        };
                        if let Some(bm_id) = bm_id_opt {
                            let _ = store.insert_edge(
                                &format!("finding:{}", inserted.id),
                                &format!("bm:{bm_id}"),
                                CausalEdgeKind::Corroborates,
                                "固定证据篮结论时自动锚定物理扇区书签",
                            );
                        }
                    }
                    let mut st = st_rc.lock().unwrap();
                    st.selected_entry = Some(entry.clone());
                    if let Some(sha_txt) = Some(entry.sha256.as_str()).filter(|s| !s.is_empty()) {
                        w.set_sel_sha256(SharedString::from(sha_txt));
                    }
                    if let Some(md5_txt) = entry.md5.as_deref() {
                        w.set_sel_md5(SharedString::from(md5_txt));
                    }
                    sync_artifacts_and_graph_ui(&w, Some(&case_dir));
                    sync_audit_count_and_report_ui(&w, &st);
                    sync_mcp_findings_and_assets_ui(&w, &st, "");
                    show_toast(
                        &w,
                        &format!("已将「{}」加入案件证据篮（#{}，已验真）", entry.name, inserted.id),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 03 P1: 自定义关键词扫描并持久化
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_custom_scan_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let raw = w.get_custom_scan_query().to_string();
            let keywords: Vec<String> = raw
                .split(|c| matches!(c, ',' | '，' | ';' | '；' | '\n'))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if keywords.is_empty() {
                show_toast(&w, "请先输入至少一个关键词（支持逗号或分号分隔）。", true);
                return;
            }
            let mut toml_buf = String::new();
            for (idx, kw) in keywords.iter().enumerate() {
                let pat = serde_json::to_string(&regex::escape(kw)).unwrap_or_else(|_| format!("\"{kw}\""));
                let note = serde_json::to_string(&format!("关键词命中: {kw}")).unwrap_or_else(|_| "\"Keyword hit\"".to_string());
                toml_buf.push_str(&format!(
                    "[[rules]]\nid = \"ui_kw_{idx}\"\ncategory = \"KeywordHit\"\npattern = {pat}\ncase_insensitive = true\nnote = {note}\n\n"
                ));
            }
            spawn_custom_rule_scan(&w, &st_rc, Some(toml_buf), None, "CUSTOM_RULE_SCAN");
        });
    }

    // Stage 03 P1: 导入外部 .toml / .yar / .yara 规则扫描
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_load_rules_file_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let Some(path) = rfd::FileDialog::new()
                .set_title("选择 TOML 或 YARA 取证检测规则文件")
                .add_filter("取证规则 (*.toml, *.yar, *.yara)", &["toml", "yar", "yara"])
                .pick_file()
            else {
                return;
            };
            let content = match fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    show_toast(&w, &format!("读取规则文件失败: {e}"), true);
                    return;
                }
            };
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "toml" {
                spawn_custom_rule_scan(&w, &st_rc, Some(content), None, "LOAD_RULES_SCAN");
            } else {
                spawn_custom_rule_scan(&w, &st_rc, None, Some(content), "LOAD_RULES_SCAN");
            }
        });
    }

    // Stage 03 P1: 手动切换时间线展示时区覆盖
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_timezone_override_changed(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let (override_opt, disp_lbl) = match idx {
                1 => (Some(8 * 3600), "UTC+08"),
                2 => (Some(9 * 3600), "UTC+09"),
                3 => (Some(-5 * 3600), "UTC-05"),
                4 => (Some(-8 * 3600), "UTC-08"),
                _ => (None, "UTC"),
            };
            st.tz_override_secs = override_opt;
            let src_badge = st
                .active_volume
                .as_ref()
                .map(format_auto_timezone_badge)
                .unwrap_or_else(|| "UTC+08:00".to_string());
            w.set_timezone_badge(SharedString::from(src_badge));
            w.set_display_tz_label(SharedString::from(disp_lbl));
            if let Some(f) = st.selected_entry.clone() {
                let mut summary = w.get_sel_summary();
                summary.modified = format_utc_str_with_tz(&f.mtime_utc, override_opt).into();
                w.set_sel_summary(summary);
                w.set_sel_mac_time(SharedString::from(format!(
                    "M {} · A {} · C {}",
                    format_utc_str_with_tz(&f.mtime_utc, override_opt),
                    format_utc_str_with_tz(&f.atime_utc, override_opt),
                    format_utc_str_with_tz(&f.ctime_utc, override_opt)
                )));
            }
            dispatch_file_search_async(&w, &st, false);
            trigger_timeline_search_async(&w, &st);
        });
    }

    // Stage 03 P1: 点击雕复残留行查看首 4 KB Strings/Hex 预览
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_carved_row_clicked(move |hit_id| {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
            let Ok(Some(hit)) = store.get_carved_hit_by_id(hit_id.max(0) as u64) else { return };
            let dev_opt = st.active_device.clone().or_else(|| {
                meta.source_image
                    .as_ref()
                    .and_then(|s| open_image_device(Path::new(&s.path)).ok())
            });
            let preview_text = if let Some(dev) = dev_opt {
                let to_read = (hit.estimated_size.max(512)).min(4096) as usize;
                let max_avail = dev.logical_size().saturating_sub(hit.disk_offset);
                let len = (to_read as u64).min(max_avail) as usize;
                let mut buf = vec![0u8; len];
                match dev.read_at(hit.disk_offset, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        let (s, has_s) = extract_strings_window(&buf);
                        let h = format_hex_window(&buf, hit.disk_offset);
                        if has_s {
                            format!("=== 可见字符串 ===\n{s}\n\n=== 十六进制 ===\n{h}")
                        } else {
                            h
                        }
                    }
                    Err(e) => format!("读取雕复扇区失败: {e}"),
                }
            } else {
                "当前未加载只读数据源，无法读取扇区数据。".to_string()
            };
            w.set_selected_carved_id(hit_id);
            w.set_carved_preview_text(SharedString::from(preview_text));
        });
    }

    // Stage 03 P1: 隔离导出雕复命中文件
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_carved_clicked(move |hit_id| {
            let Some(w) = weak.upgrade() else { return };
            if w.get_is_busy() {
                return;
            }
            let (case_dir, actor, src, cached_dev, hit) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                let case_dir = PathBuf::from(&meta.case_dir);
                let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
                let Ok(Some(hit)) = store.get_carved_hit_by_id(hit_id.max(0) as u64) else {
                    show_toast(&w, "未找到指定雕复命中。", true);
                    return;
                };
                if hit.estimated_size == 0 || hit.estimated_size > 256 * 1024 * 1024 {
                    show_toast(&w, "雕复命中大小异常或超过 256 MB 导出上限。", true);
                    return;
                }
                (case_dir, meta.actor.clone(), src.clone(), st.active_device.clone(), hit)
            };

            w.set_is_busy(true);
            w.set_progress_value(0.35);
            w.set_progress_text(SharedString::from(format!("正在隔离导出雕复命中 #{}...", hit.id)));
            let weak_bg = w.as_weak();
            let st_bg = st_rc.clone();
            std::thread::spawn(move || {
                let res: Result<ExportRecord, String> = (|| {
                    let dev = match cached_dev {
                        Some(d) => d,
                        None => open_image_device(Path::new(&src.path))?,
                    };
                    let exports_dir = case_dir.join("exports");
                    fs::create_dir_all(&exports_dir).map_err(|e| format!("创建 exports 目录失败: {e}"))?;
                    let safe_kind = hit
                        .signature_kind
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
                        .collect::<String>();
                    let ext = carved_hit_ext(&hit.signature_kind);
                    let fname = format!("carved_{}_{safe_kind}.{ext}", hit.id);
                    let dest_abs = exports_dir.join(&fname);
                    let mut file = fs::File::create(&dest_abs)
                        .map_err(|e| format!("创建导出文件失败: {e}"))?;
                    let mut hasher = Sha256::new();
                    let mut buf = vec![0u8; 64 * 1024];
                    let total = hit
                        .estimated_size
                        .min(dev.logical_size().saturating_sub(hit.disk_offset));
                    let mut written = 0u64;
                    while written < total {
                        let to_read = ((total - written) as usize).min(buf.len());
                        let n = dev
                            .read_at(hit.disk_offset + written, &mut buf[..to_read])
                            .map_err(|e| format!("读取雕复数据失败: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        file.write_all(&buf[..n]).map_err(|e| format!("写入导出文件失败: {e}"))?;
                        hasher.update(&buf[..n]);
                        written += n as u64;
                    }
                    file.flush().map_err(|e| format!("刷新导出文件失败: {e}"))?;
                    let sha256 = hex::encode(hasher.finalize());
                    let rec = ExportRecord {
                        source_path: format!("carved://{}/sector_{}", hit.id, hit.sector),
                        export_rel_path: format!("exports/{fname}"),
                        export_abs_path: dest_abs.to_string_lossy().replace('\\', "/"),
                        size_bytes: written,
                        sha256: sha256.clone(),
                        exported_at_utc: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                    };
                    update_source_meta(&case_dir, &src, |m| m.exported_files.push(rec.clone()))?;
                    let _ = append_log(
                        &case_dir,
                        &actor,
                        "EXPORT_CARVED",
                        &format!("{} -> {} ({written} B, sha256={sha256})", rec.source_path, rec.export_rel_path),
                        AuditStatus::Success,
                    );
                    Ok(rec)
                })();

                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_is_busy(false);
                    if !showing_source(&ui, &case_dir, &src) {
                        return;
                    }
                    match res {
                        Ok(rec) => {
                            let mut st = st_bg.lock().unwrap();
                            if let Ok(meta) = load_case_meta(&case_dir) {
                                st.active_case = Some(meta);
                            }
                            sync_audit_count_and_report_ui(&ui, &st);
                            show_toast_with_path(
                                &ui,
                                &format!("雕复命中已隔离导出至 {} ({} B)", rec.export_rel_path, rec.size_bytes),
                                false,
                                Some(Path::new(&rec.export_abs_path)),
                            );
                        }
                        Err(e) => show_toast(&ui, &e, true),
                    }
                });
            });
        });
    }

    // Stage 03 P1: 为雕复命中添加物理扇区锚点书签
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_bookmark_carved_clicked(move |hit_id| {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
            let Ok(Some(hit)) = store.get_carved_hit_by_id(hit_id.max(0) as u64) else {
                show_toast(&w, "未找到雕复命中记录。", true);
                return;
            };
            let Some(dev) = st.active_device.clone().or_else(|| {
                meta.source_image
                    .as_ref()
                    .and_then(|s| open_image_device(Path::new(&s.path)).ok())
            }) else {
                show_toast(&w, "只读数据源未就绪。", true);
                return;
            };
            let anchor_len = 512u64.min(dev.logical_size().saturating_sub(hit.disk_offset));
            let anchor = match capture_sector_anchor(dev.as_ref(), hit.partition_index, hit.disk_offset, anchor_len) {
                Ok(a) => a,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            match store.insert_bookmark(
                None,
                Some(hit.id),
                EvidenceTag::Bookmark,
                &format!("Carved #{} {}", hit.id, hit.signature_kind),
                &hit.note,
                &anchor,
                &meta.actor,
            ) {
                Ok(bm) => {
                    let _ = append_log(
                        &case_dir,
                        &meta.actor,
                        "ADD_BOOKMARK",
                        &format!("bm#{} carved#{} @LBA#{} sha256={}", bm.id, hit.id, anchor.start_sector, anchor.region_sha256),
                        AuditStatus::Success,
                    );
                    sync_artifacts_and_graph_ui(&w, Some(&case_dir));
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(&w, &format!("已添加雕复锚点书签 #{}", bm.id), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 03 P1: 异步虚拟化时间线筛选（离散条件 0 ms，搜索框 100 ms 防抖 + InterruptHandle）、MAD 突发窗口联动、跳转文件与 Bodyfile 导出
    {
        let tl_debounce_timer = Rc::new(RefCell::new(Timer::default()));
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = tl_debounce_timer.clone();
            win.on_timeline_filter_changed(move || {
                let Some(w) = weak.upgrade() else { return };
                timer.borrow().stop();
                let st = st_rc.lock().unwrap();
                trigger_timeline_search_async(&w, &st);
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = tl_debounce_timer.clone();
            win.on_timeline_search_edited(move || {
                let Some(w) = weak.upgrade() else { return };
                let my_gen = {
                    let st = st_rc.lock().unwrap();
                    let Some(rt) = st.query_runtime.as_ref() else {
                        return;
                    };
                    rt.cancel_timeline_search()
                };
                w.set_timeline_status(SharedString::from("检索中…"));
                let weak_t = weak.clone();
                let st_t = st_rc.clone();
                timer.borrow().start(
                    TimerMode::SingleShot,
                    Duration::from_millis(100),
                    move || {
                        let Some(w) = weak_t.upgrade() else { return };
                        let st = st_t.lock().unwrap();
                        let Some(rt) = st.query_runtime.as_ref() else {
                            return;
                        };
                        if rt.current_timeline_search_gen() != my_gen {
                            return;
                        }
                        let filter = build_timeline_query_filter(&w, &st);
                        rt.submit_timeline_search(my_gen, filter, st.tz_override_secs);
                    },
                );
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = tl_debounce_timer.clone();
            win.on_timeline_burst_clicked(move |idx| {
                let Some(w) = weak.upgrade() else { return };
                timer.borrow().stop();
                let mut st = st_rc.lock().unwrap();
                if idx < 0 || (idx as usize) >= st.timeline_bucket_ranges.len() {
                    return;
                }
                let range = st.timeline_bucket_ranges[idx as usize];
                st.active_timeline_bucket = Some(range);
                let lbl = w
                    .get_timeline_bursts()
                    .row_data(idx as usize)
                    .map(|b| format!("{} UTC", b.label))
                    .unwrap_or_else(|| "已选窗口".to_string());
                w.set_timeline_bucket_filter_label(SharedString::from(lbl));
                trigger_timeline_search_async(&w, &st);
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = tl_debounce_timer.clone();
            win.on_clear_timeline_bucket_clicked(move || {
                let Some(w) = weak.upgrade() else { return };
                timer.borrow().stop();
                let mut st = st_rc.lock().unwrap();
                st.active_timeline_bucket = None;
                w.set_timeline_bucket_filter_label(SharedString::from(""));
                trigger_timeline_search_async(&w, &st);
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let timer = tl_debounce_timer.clone();
            win.on_focus_timeline_window_clicked(move |event_id, mins| {
                let Some(w) = weak.upgrade() else { return };
                if event_id <= 0 || mins <= 0 {
                    return;
                }
                timer.borrow().stop();
                let case_dir_opt = {
                    let st = st_rc.lock().unwrap();
                    st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
                };
                let Some(case_dir) = case_dir_opt else { return };
                let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
                match store.get_timeline_event_epoch(event_id as i64) {
                    Ok(Some((epoch_ms, ts_utc))) if epoch_ms > 0 => {
                        let span_ms = (mins as i64).saturating_mul(60_000);
                        let mut st = st_rc.lock().unwrap();
                        st.active_timeline_bucket = Some((
                            epoch_ms.saturating_sub(span_ms),
                            epoch_ms.saturating_add(span_ms),
                        ));
                        w.set_timeline_bucket_filter_label(SharedString::from(format!(
                            "±{mins}m @ {ts_utc}"
                        )));
                        trigger_timeline_search_async(&w, &st);
                    }
                    _ => show_toast(&w, "该时间线事件缺少有效 UTC 毫秒时间戳，无法聚焦时间窗。", true),
                }
            });
        }
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_carved_sector_clicked(move |hit_id| {
            let Some(w) = weak.upgrade() else { return };
            if hit_id <= 0 {
                return;
            }
            jump_carved_sector_by_id(&w, &st_rc, hit_id as u64);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_timeline_row_clicked(move |fid| {
            let Some(w) = weak.upgrade() else { return };
            if fid < 0 {
                return;
            }
            jump_to_case_file_ui(
                &w,
                &st_rc,
                fid as usize,
                &format!("涉案文件 #{fid}"),
                None,
            );
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_bodyfile_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            match export_bodyfile_report(&case_dir, &meta.case_name, &meta.actor, None) {
                Ok(dest) => {
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast_with_path(
                        &w,
                        &format!("已导出 TSK Bodyfile 至 {}", dest.to_string_lossy()),
                        false,
                        Some(&dest),
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 03 P1: 工件分类筛选与因果关联图添加边
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_artifact_filter_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            if let Some(meta) = &st.active_case {
                sync_artifacts_and_graph_ui(&w, Some(Path::new(&meta.case_dir)));
            }
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_add_evidence_edge_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let from_node = w.get_edge_from_text().trim().to_string();
            let to_node = w.get_edge_to_text().trim().to_string();
            let rationale = w.get_edge_rationale_text().trim().to_string();
            if from_node.is_empty() || to_node.is_empty() {
                show_toast(&w, "请填写起点节点与终点节点（例如 file:12 / bm:1）。", true);
                return;
            }
            let kind = match w.get_edge_kind_index() {
                1 => CausalEdgeKind::CarvedFrom,
                2 => CausalEdgeKind::Corroborates,
                3 => CausalEdgeKind::TimestompContradicts,
                _ => CausalEdgeKind::DerivedFrom,
            };
            let st = st_rc.lock().unwrap();
            let Some(meta) = &st.active_case else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
            match store.insert_edge(&from_node, &to_node, kind, &rationale) {
                Ok(_) => {
                    let _ = append_log(
                        &case_dir,
                        &meta.actor,
                        "ADD_EVIDENCE_EDGE",
                        &format!("{from_node} -[{kind:?}]-> {to_node}"),
                        AuditStatus::Success,
                    );
                    w.set_edge_from_text(SharedString::from(""));
                    w.set_edge_to_text(SharedString::from(""));
                    w.set_edge_rationale_text(SharedString::from(""));
                    sync_artifacts_and_graph_ui(&w, Some(&case_dir));
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(&w, "已追加因果关联边", false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }
    // Stage 03: 图谱节点快选填充起点/终点输入框
    {
        let weak = win.as_weak();
        win.on_fill_edge_endpoint(move |picker_idx, which| {
            let Some(w) = weak.upgrade() else { return };
            if picker_idx < 0 {
                return;
            }
            let opts = w.get_edge_node_options();
            let Some(raw) = opts.row_data(picker_idx as usize) else {
                return;
            };
            let s = raw.as_str();
            let nid = s
                .split_once(" · ")
                .map(|(id, _)| id)
                .unwrap_or(s)
                .trim();
            if which == 0 {
                w.set_edge_from_text(SharedString::from(nid));
            } else {
                w.set_edge_to_text(SharedString::from(nid));
            }
        });
    }
    {
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_bookmark_jump_sector(move |bm_id| {
                let Some(w) = weak.upgrade() else { return };
                if bm_id <= 0 {
                    return;
                }
                jump_bookmark_by_id(&w, &st_rc, bm_id as u64);
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_node_selected(move |raw_node_id| {
                let Some(w) = weak.upgrade() else { return };
                populate_graph_quick_inspector_by_id(&w, &st_rc, &raw_node_id, true);
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_open_file_clicked(move |fid| {
                let Some(w) = weak.upgrade() else { return };
                if fid < 0 {
                    return;
                }
                open_case_file_preview(&w, &st_rc, Some(fid as usize));
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_export_file_clicked(move |fid| {
                let Some(w) = weak.upgrade() else { return };
                if fid < 0 {
                    return;
                }
                export_case_file_copy(&w, &st_rc, Some(fid as usize));
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_jump_sector_clicked(move |raw_node_id| {
                let Some(w) = weak.upgrade() else { return };
                let node_id = raw_node_id.trim().to_string();
                let (case_dir_opt, sec_sz) = {
                    let st = st_rc.lock().unwrap();
                    (
                        st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)),
                        st.active_device
                            .as_ref()
                            .map(|d| d.sector_size().max(512) as u64)
                            .unwrap_or(512),
                    )
                };
                if let Some((raw_prefix, raw_rest)) = node_id.split_once(':') {
                    let prefix = raw_prefix.trim().to_ascii_lowercase();
                    let rest = raw_rest.trim();
                    match prefix.as_str() {
                        "bm" => {
                            if let Ok(bid) = rest.parse::<u64>() {
                                jump_bookmark_by_id(&w, &st_rc, bid);
                            }
                            return;
                        }
                        "carved" => {
                            if let Ok(cid) = rest.parse::<u64>() {
                                jump_carved_sector_by_id(&w, &st_rc, cid);
                            }
                            return;
                        }
                        "file" => {
                            if let (Ok(fid), Some(cdir)) = (rest.parse::<usize>(), case_dir_opt.as_ref()) {
                                if let Ok(store) = CaseSqliteStore::open_or_create(cdir) {
                                    if let Ok(Some(entry)) = store.get_file_by_id(fid) {
                                        if let Some(sec) = entry_first_physical_sector(&entry, sec_sz) {
                                            jump_workbench_to_sector_recorded(
                                                &w,
                                                &st_rc,
                                                sec,
                                                &format!("文件 #{} ({}) 扇区 LBA #{sec}", entry.id, entry.name),
                                                &format!("已定位 {} 首物理扇区 LBA #{sec}", entry.name),
                                            );
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(sec) = parse_sector_from_node_id(&node_id, sec_sz) {
                    jump_workbench_to_sector_recorded(
                        &w,
                        &st_rc,
                        sec,
                        &format!("物理扇区 LBA #{sec}"),
                        &format!("已定位物理扇区 LBA #{sec}"),
                    );
                }
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let tracker_rc = Arc::clone(&mcp_tracker);
            win.on_graph_finding_status_clicked(move |finding_id, status_str| {
                let Some(w) = weak.upgrade() else { return };
                let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
                let case_dir_opt = {
                    let st = st_rc.lock().unwrap();
                    update_case_finding_status_and_sync(
                        &w,
                        &st,
                        &hint,
                        finding_id,
                        status_str.as_str(),
                        None,
                        false,
                    );
                    st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir))
                };
                sync_artifacts_and_graph_ui(&w, case_dir_opt.as_deref());
                populate_graph_quick_inspector_by_id(
                    &w,
                    &st_rc,
                    &format!("finding:{finding_id}"),
                    true,
                );
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_finding_anchor_jump_clicked(move |finding_id| {
                let Some(w) = weak.upgrade() else { return };
                jump_to_finding_anchor_ui(&w, &st_rc, finding_id);
            });
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            win.on_graph_node_activate(move |raw_node_id| {
                let Some(w) = weak.upgrade() else { return };
                let node_id = raw_node_id.trim().to_string();
                let Some((raw_prefix, raw_rest)) = node_id.split_once(':') else {
                    return;
                };
                let prefix = raw_prefix.trim().to_ascii_lowercase();
                let rest = raw_rest.trim();

                match prefix.as_str() {
                    "bm" => {
                        if let Ok(bid) = rest.parse::<u64>() {
                            jump_bookmark_by_id(&w, &st_rc, bid);
                        }
                    }
                    "file" => {
                        let Ok(fid) = rest.parse::<usize>() else { return };
                        let (case_dir_opt, has_evidence, sec_sz) = {
                            let st = st_rc.lock().unwrap();
                            (
                                st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)),
                                st.active_device.is_some()
                                    || st
                                        .active_case
                                        .as_ref()
                                        .is_some_and(|m| m.source_image.is_some()),
                                st.active_device
                                    .as_ref()
                                    .map(|d| d.sector_size().max(512) as u64)
                                    .unwrap_or(512),
                            )
                        };
                        let Some(case_dir) = case_dir_opt else { return };
                        let Ok(store) = CaseSqliteStore::open_or_create(&case_dir) else { return };
                        if matches!(store.get_file_by_id(fid), Ok(Some(_))) {
                            if has_evidence {
                                jump_to_case_file_ui(
                                    &w,
                                    &st_rc,
                                    fid,
                                    &format!("涉案文件 #{fid}"),
                                    Some(&format!("已定位涉案文件 #{fid}")),
                                );
                            } else {
                                show_toast(&w, "请先打开含原始镜像的案件", true);
                            }
                            return;
                        }
                        let findings = store.list_findings(None, None, 0, 500).unwrap_or_default();
                        if let Some(sec) = findings
                            .into_iter()
                            .find(|f| f.resolved_file_id == Some(fid))
                            .and_then(|f| {
                                f.resolved_sector
                                    .or_else(|| f.resolved_byte_offset.map(|off| off / sec_sz))
                            })
                        {
                            jump_workbench_to_sector_recorded(
                                &w,
                                &st_rc,
                                sec,
                                &format!("跨分区文件 #{fid} 关联扇区 LBA #{sec}"),
                                &format!("文件 #{fid} 属跨分区记录，已定位关联扇区 LBA #{sec}"),
                            );
                        } else {
                            show_toast(
                                &w,
                                "该文件属于未挂载分区，可切换分区或查看关联书签扇区",
                                true,
                            );
                        }
                    }
                    "finding" => {
                        let Ok(fid) = rest.parse::<i32>() else { return };
                        {
                            let mut st = st_rc.lock().unwrap();
                            record_jump_snapshot(
                                &w,
                                &mut st,
                                &format!("04 证据篮 · 结论 #{fid}"),
                            );
                            sync_audit_count_and_report_ui(&w, &st);
                        }
                        w.set_selected_finding_id(fid);
                        w.set_report_tab(2);
                        w.set_active_stage(if w.get_case_state() >= 1 { 3 } else { 0 });
                    }
                    "carved" => {
                        if let Ok(cid) = rest.parse::<i32>() {
                            {
                                let mut st = st_rc.lock().unwrap();
                                record_jump_snapshot(&w, &mut st, &format!("雕复命中 #{cid}"));
                            }
                            w.set_files_subview(1);
                            w.set_active_stage(2);
                            w.set_selected_carved_id(cid);
                            w.invoke_carved_row_clicked(cid);
                            show_toast(&w, &format!("已定位雕复命中 #{cid}"), false);
                        }
                    }
                    "sector" | "lba" | "offset" => {
                        let sec_sz = {
                            let st = st_rc.lock().unwrap();
                            st.active_device
                                .as_ref()
                                .map(|d| d.sector_size().max(512) as u64)
                                .unwrap_or(512)
                        };
                        if let Some(sec) = parse_sector_from_node_id(&node_id, sec_sz) {
                            jump_workbench_to_sector_recorded(
                                &w,
                                &st_rc,
                                sec,
                                &format!("物理扇区 LBA #{sec}"),
                                &format!("已定位物理扇区 LBA #{sec}"),
                            );
                        }
                    }
                    _ => {}
                }
            });
        }
    }

    // Stage 05: 本地嵌入式 MCP 服务控制、接入配置复制、连通性自检与实时执行监控回调
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        win.on_mcp_toggle_server(move |port_text| {
            let Some(w) = weak.upgrade() else { return };
            if mgr.is_running() {
                mgr.stop();
                w.set_mcp_selfcheck_result(SharedString::from(""));
                show_toast(&w, "本地嵌入式 MCP 服务已停止", false);
                return;
            }
            let Ok(port) = port_text.trim().parse::<u16>() else {
                show_toast(&w, "请输入有效端口号 (1..65535)", true);
                return;
            };
            if port == 0 {
                show_toast(&w, "嵌入式 MCP 端口号必须 >= 1", true);
                return;
            }
            let (cfg_snapshot, token) = {
                let mut st = st_rc.lock().unwrap();
                st.config.mcp_port = port;
                if st.config.mcp_bearer_token.trim().is_empty() {
                    if let Ok(tok) = generate_random_bearer_token() {
                        st.config.mcp_bearer_token = tok;
                    }
                }
                let _ = save_config(&st.config_path, &st.config);
                (st.config.clone(), st.config.mcp_bearer_token.clone())
            };
            match mgr.start(port, token) {
                Ok(addr) => {
                    sync_mcp_config_ui(&w, &cfg_snapshot, addr.port());
                    w.set_mcp_selfcheck_result(SharedString::from(""));
                    show_toast(&w, &format!("本地 MCP 服务已启动: http://{addr}/mcp"), false);
                }
                Err(err) => {
                    show_toast(&w, &err, true);
                }
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        win.on_mcp_rotate_token(move || {
            let Some(w) = weak.upgrade() else { return };
            let new_tok = match generate_random_bearer_token() {
                Ok(t) => t,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            let cfg_snapshot = {
                let mut st = st_rc.lock().unwrap();
                st.config.mcp_bearer_token = new_tok.clone();
                let _ = save_config(&st.config_path, &st.config);
                st.config.clone()
            };
            let was_running = mgr.is_running();
            let port = mgr.bound_port().unwrap_or(cfg_snapshot.mcp_port);
            if was_running {
                if let Err(e) = mgr.start(port, new_tok) {
                    show_toast(&w, &e, true);
                    return;
                }
            }
            sync_mcp_config_ui(&w, &cfg_snapshot, port);
            show_toast(
                &w,
                if was_running {
                    "已轮换 256-bit Bearer 令牌并平滑重启 MCP 服务"
                } else {
                    "已生成新的 256-bit Bearer 令牌"
                },
                false,
            );
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        win.on_mcp_toggle_auto_start(move || {
            let Some(w) = weak.upgrade() else { return };
            let cfg_snapshot = {
                let mut st = st_rc.lock().unwrap();
                st.config.mcp_auto_start = !st.config.mcp_auto_start;
                let _ = save_config(&st.config_path, &st.config);
                st.config.clone()
            };
            let port = mgr.bound_port().unwrap_or(cfg_snapshot.mcp_port);
            sync_mcp_config_ui(&w, &cfg_snapshot, port);
            show_toast(
                &w,
                if cfg_snapshot.mcp_auto_start {
                    "已开启随软件启动自动运行本地 MCP"
                } else {
                    "已关闭自动启动 MCP，可随时手动启停"
                },
                false,
            );
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        win.on_mcp_toggle_raw_pii(move || {
            let Some(w) = weak.upgrade() else { return };
            let cfg_snapshot = {
                let mut st = st_rc.lock().unwrap();
                st.config.mcp_allow_raw_pii = !st.config.mcp_allow_raw_pii;
                let _ = save_config(&st.config_path, &st.config);
                st.config.clone()
            };
            mgr.set_allow_raw_pii(cfg_snapshot.mcp_allow_raw_pii);
            let port = mgr.bound_port().unwrap_or(cfg_snapshot.mcp_port);
            sync_mcp_config_ui(&w, &cfg_snapshot, port);
            show_toast(
                &w,
                if cfg_snapshot.mcp_allow_raw_pii {
                    "注意：已允许 MCP 客户端显式请求 raw PII 原文"
                } else {
                    "已强制启用 MCP 全链路 PII 脱敏保护"
                },
                cfg_snapshot.mcp_allow_raw_pii,
            );
        });
    }

    {
        let weak = win.as_weak();
        win.global::<UiActions>().on_copy_text(move |text| {
            let Some(w) = weak.upgrade() else { return };
            match win_clipboard::copy_text(text.as_str()) {
                Ok(()) => show_toast(&w, "已复制到剪贴板", false),
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        win.global::<UiActions>()
            .on_open_path_in_folder(move |raw_path| {
                let Some(w) = weak.upgrade() else { return };
                let target = PathBuf::from(raw_path.as_str());
                if let Err(e) = win_shell_open::open_folder_or_select_file(&target) {
                    show_toast(&w, &e, true);
                }
            });
    }

    {
        let weak = win.as_weak();
        win.on_mcp_copy_text(move |label, text| {
            let Some(w) = weak.upgrade() else { return };
            match win_clipboard::copy_text(text.as_str()) {
                Ok(()) => show_toast(&w, &format!("已复制{}到剪贴板", label), false),
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        win.on_mcp_run_selfcheck(move || {
            let Some(w) = weak.upgrade() else { return };
            let Some(port) = mgr.bound_port() else {
                show_toast(&w, "请先启动本地 MCP 服务后再自检", true);
                return;
            };
            let (token, active_cid) = {
                let st = st_rc.lock().unwrap();
                (
                    st.config.mcp_bearer_token.clone(),
                    st.active_case.as_ref().map(|m| m.case_name.clone()),
                )
            };
            w.set_mcp_selfcheck_result(SharedString::from("正在执行本地回环 JSON-RPC 连通性自检..."));
            let weak_bg = w.as_weak();
            std::thread::spawn(move || {
                let res = run_loopback_self_check(port, &token, active_cid.as_deref());
                let _ = weak_bg.upgrade_in_event_loop(move |ui| match res {
                    Ok(msg) => {
                        ui.set_mcp_selfcheck_result(SharedString::from(&msg));
                        show_toast(&ui, &msg, false);
                    }
                    Err(e) => {
                        ui.set_mcp_selfcheck_result(SharedString::from(&e));
                        show_toast(&ui, &e, true);
                    }
                });
            });
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mcp = mcp_ctx.clone();
        win.on_mcp_clear_monitor(move || {
            let Some(w) = weak.upgrade() else { return };
            let loaded_dir_opt = mcp.loaded_meta.lock().unwrap().loaded_case_dir.clone();
            let target_dir_opt = loaded_dir_opt
                .or_else(|| {
                    let hint = mcp.tracker.lock().unwrap().active_case_hint.clone();
                    mcp.recorder.resolve_case_dir_for_id(&hint)
                })
                .or_else(|| {
                    st_rc
                        .lock()
                        .unwrap()
                        .active_case
                        .as_ref()
                        .map(|m| PathBuf::from(&m.case_dir))
                });
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().pinned_preview_record = None;
            });
            if let Some(target_dir) = target_dir_opt.as_ref() {
                match mcp.recorder.clear_case(target_dir) {
                    Ok(new_mtime) => {
                        let mut lm = mcp.loaded_meta.lock().unwrap();
                        lm.loaded_case_dir = Some(target_dir.clone());
                        lm.loaded_file_mtime = new_mtime;
                    }
                    Err(e) => {
                        show_toast(&w, &format!("清空 MCP 持久记录失败: {e}"), true);
                    }
                }
            }
            let snap = {
                let mut guard = mcp.tracker.lock().unwrap();
                guard.clear_view();
                guard.clone()
            };
            if let Some(target_dir) = target_dir_opt.as_ref() {
                persist_last_mcp_case_dir(&st_rc, target_dir);
            }
            w.set_mcp_selected_call_id(-1);
            w.set_mcp_inspector_mode(0);
            w.set_mcp_hud_visible(true);
            sync_mcp_telemetry_ui(&w, &snap);
            let st = st_rc.lock().unwrap();
            sync_mcp_findings_and_assets_ui(&w, &st, &snap.active_case_hint);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_trace_filter_changed(move |filter_idx| {
            let Some(w) = weak.upgrade() else { return };
            w.set_mcp_trace_filter(filter_idx);
            let snap = tracker_rc.lock().unwrap().clone();
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_trace_row_clicked(move |call_id| {
            let Some(w) = weak.upgrade() else { return };
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().pinned_preview_record = None;
            });
            w.set_mcp_inspector_mode(0);
            w.set_mcp_selected_call_id(call_id);
            let snap = tracker_rc.lock().unwrap().clone();
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_select_search_hit(move |hit_idx| {
            let Some(w) = weak.upgrade() else { return };
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().selected_hit_idx = hit_idx.max(0) as usize;
            });
            let snap = tracker_rc.lock().unwrap().clone();
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_hex_encoding_changed(move |mode| {
            let Some(w) = weak.upgrade() else { return };
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                cell.borrow_mut().hex_encoding_mode = mode;
            });
            let snap = tracker_rc.lock().unwrap().clone();
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_toggle_json_fold(move |sec, path| {
            let Some(w) = weak.upgrade() else { return };
            let path_str = path.to_string();
            if !path_str.is_empty() {
                MCP_INSPECTOR_UI_STATE.with(|cell| {
                    let mut st = cell.borrow_mut();
                    let set = if sec == 0 {
                        &mut st.req_folded
                    } else {
                        &mut st.resp_folded
                    };
                    if !set.remove(&path_str) {
                        set.insert(path_str);
                    }
                });
            }
            let snap = tracker_rc.lock().unwrap().clone();
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_json_fold_preset(move |preset| {
            let Some(w) = weak.upgrade() else { return };
            let sel_id = w.get_mcp_selected_call_id();
            let snap = tracker_rc.lock().unwrap().clone();
            let pinned_opt =
                MCP_INSPECTOR_UI_STATE.with(|cell| cell.borrow().pinned_preview_record.clone());
            let rec_opt = pinned_opt.as_ref().or_else(|| {
                snap.records
                    .iter()
                    .find(|r| r.call_id as i32 == sel_id)
                    .or_else(|| snap.records.front())
            });
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                let mut st = cell.borrow_mut();
                if preset == 0 {
                    st.req_folded.clear();
                    st.resp_folded.clear();
                } else if let Some(rec) = rec_opt {
                    st.req_folded = collect_fold_paths_at_depth(&rec.detail.request_json, 2);
                    st.resp_folded = collect_fold_paths_at_depth(&rec.detail.response_json, 2);
                }
            });
            sync_mcp_telemetry_ui(&w, &snap);
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        let mgr = Arc::clone(&mcp_manager);
        let mcp = mcp_ctx.clone();
        win.on_mcp_jump_to_target(move || {
            let Some(w) = weak.upgrade() else { return };
            let sel_id = w.get_mcp_selected_call_id();
            let rec_opt = MCP_INSPECTOR_UI_STATE
                .with(|cell| cell.borrow().pinned_preview_record.clone())
                .or_else(|| {
                    let guard = tracker_rc.lock().unwrap();
                    guard
                        .records
                        .iter()
                        .find(|r| r.call_id as i32 == sel_id)
                        .cloned()
                });
            let Some(rec) = rec_opt else { return };
            let card_id = w.get_mcp_selected_finding_card_id();
            let fallback_finding = (rec.target_name == "finding_anchor_preview" && card_id > 0)
                .then_some(card_id);
            execute_mcp_record_jump(&w, &st_rc, &mgr, &mcp, &rec, fallback_finding);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_mcp_phase_clicked(move |phase_idx| {
            let Some(w) = weak.upgrade() else { return };
            match phase_idx {
                1 => {
                    let next_stage = if w.get_case_state() == 2 { 1 } else { 0 };
                    let mut st = st_rc.lock().unwrap();
                    record_jump_snapshot(&w, &mut st, "02 卷与分区结构");
                    drop(st);
                    w.set_active_stage(next_stage);
                }
                2 => {
                    let next_stage = if w.get_case_state() == 2 { 2 } else { 0 };
                    let mut st = st_rc.lock().unwrap();
                    record_jump_snapshot(&w, &mut st, "03 文件取证工作区");
                    drop(st);
                    w.set_active_stage(next_stage);
                }
                3 => {
                    if w.get_case_state() >= 1 {
                        let mut st = st_rc.lock().unwrap();
                        record_jump_snapshot(&w, &mut st, "04 案件证据篮");
                        sync_audit_count_and_report_ui(&w, &st);
                        drop(st);
                        w.set_report_tab(2);
                        w.set_active_stage(3);
                    } else {
                        let mut st = st_rc.lock().unwrap();
                        record_jump_snapshot(&w, &mut st, "01 案件");
                        drop(st);
                        w.set_active_stage(0);
                    }
                }
                4 => {
                    if w.get_case_state() >= 1 {
                        let mut st = st_rc.lock().unwrap();
                        record_jump_snapshot(&w, &mut st, "04 取证勘验报告");
                        sync_audit_count_and_report_ui(&w, &st);
                        drop(st);
                        w.set_report_tab(0);
                        w.set_active_stage(3);
                    } else {
                        let mut st = st_rc.lock().unwrap();
                        record_jump_snapshot(&w, &mut st, "01 案件");
                        drop(st);
                        w.set_active_stage(0);
                    }
                }
                _ => {
                    let mut st = st_rc.lock().unwrap();
                    record_jump_snapshot(&w, &mut st, "01 案件");
                    drop(st);
                    w.set_active_stage(0);
                }
            }
        });
    }

    // Stage 05 新增：主视图 Tab A/B/C 切换、本案勘验发现、检材目录与手动工具单测工作台
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_left_main_tab_changed(move |tab_idx| {
            let Some(w) = weak.upgrade() else { return };
            w.set_mcp_left_main_tab(tab_idx);
            let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
            let st = st_rc.lock().unwrap();
            sync_mcp_findings_and_assets_ui(&w, &st, &hint);
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_findings_filter_changed(move |filter_idx| {
            let Some(w) = weak.upgrade() else { return };
            w.set_mcp_findings_filter(filter_idx);
            let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
            let st = st_rc.lock().unwrap();
            sync_mcp_findings_and_assets_ui(&w, &st, &hint);
        });
    }
    {
        fn pin_mcp_finding_preview(
            w: &MainWindow,
            st_rc: &Arc<Mutex<AppState>>,
            tracker_rc: &Arc<Mutex<McpDirectionTracker>>,
            card_id: i32,
            milestone_kind: i32,
            milestone_index: i32,
        ) -> Option<McpTraceRecord> {
            let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
            let preview_res = {
                let st = st_rc.lock().unwrap();
                build_finding_anchor_preview_record(
                    w,
                    &st,
                    &hint,
                    card_id,
                    milestone_kind,
                    milestone_index,
                )
            };
            match preview_res {
                Ok(rec) => {
                    MCP_INSPECTOR_UI_STATE.with(|cell| {
                        let mut ui_st = cell.borrow_mut();
                        ui_st.pinned_preview_record = Some(rec.clone());
                        ui_st.selected_hit_idx = 0;
                        ui_st.req_folded.clear();
                        ui_st.resp_folded.clear();
                    });
                    w.set_mcp_selected_finding_card_id(card_id);
                    w.set_mcp_selected_call_id(0);
                    w.set_mcp_inspector_mode(0);
                    w.set_mcp_inspector_tab(0);
                    let snap = tracker_rc.lock().unwrap().clone();
                    sync_mcp_telemetry_ui(w, &snap);
                    Some(rec)
                }
                Err(e) => {
                    show_toast(w, &e, true);
                    None
                }
            }
        }

        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let tracker_rc = Arc::clone(&mcp_tracker);
            win.on_mcp_finding_anchor_clicked(move |card_id, milestone_kind, milestone_index| {
                let Some(w) = weak.upgrade() else { return };
                let _ = pin_mcp_finding_preview(
                    &w,
                    &st_rc,
                    &tracker_rc,
                    card_id,
                    milestone_kind,
                    milestone_index,
                );
            });
        }
        {
            let weak = win.as_weak();
            let st_rc = state.clone();
            let tracker_rc = Arc::clone(&mcp_tracker);
            let mgr = Arc::clone(&mcp_manager);
            let mcp = mcp_ctx.clone();
            win.on_mcp_finding_direct_jump_clicked(move |card_id, milestone_kind, milestone_index| {
                let Some(w) = weak.upgrade() else { return };
                if let Some(rec) = pin_mcp_finding_preview(
                    &w,
                    &st_rc,
                    &tracker_rc,
                    card_id,
                    milestone_kind,
                    milestone_index,
                ) {
                    execute_mcp_record_jump(
                        &w,
                        &st_rc,
                        &mgr,
                        &mcp,
                        &rec,
                        (card_id > 0).then_some(card_id),
                    );
                }
            });
        }
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_finding_status_clicked(move |finding_id, status_str| {
            let Some(w) = weak.upgrade() else { return };
            let hint = tracker_rc.lock().unwrap().active_case_hint.clone();
            let st = st_rc.lock().unwrap();
            update_case_finding_status_and_sync(
                &w,
                &st,
                &hint,
                finding_id,
                status_str.as_str(),
                None,
                true,
            );
        });
    }
    {
        let weak = win.as_weak();
        win.on_mcp_asset_case_clicked(move |_case_id| {
            let Some(w) = weak.upgrade() else { return };
            show_toast(
                &w,
                "当前视图已锁定为「01 案件」中打开的案件，如需切换请前往「01 案件」。",
                false,
            );
        });
    }
    {
        let weak = win.as_weak();
        win.on_mcp_tool_phase_filter_changed(move |phase_idx| {
            let Some(w) = weak.upgrade() else { return };
            w.set_mcp_tool_phase_filter(phase_idx);
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                let cache = cell.borrow().manual_catalog_cache.clone();
                apply_tool_phase_filter_ui(&w, &cache);
            });
        });
    }
    {
        let weak = win.as_weak();
        win.on_mcp_tool_item_clicked(move |tool_idx| {
            let Some(w) = weak.upgrade() else { return };
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                let cache = cell.borrow();
                if let Some(entry) = cache.manual_catalog_cache.get(tool_idx as usize) {
                    apply_selected_catalog_tool_ui(&w, entry, true);
                }
            });
            w.set_mcp_inspector_mode(1);
        });
    }
    {
        let weak = win.as_weak();
        win.on_mcp_reset_manual_tool_args(move || {
            let Some(w) = weak.upgrade() else { return };
            let cur_idx = w.get_mcp_selected_tool_idx();
            MCP_INSPECTOR_UI_STATE.with(|cell| {
                let cache = cell.borrow();
                if let Some(entry) = cache.manual_catalog_cache.get(cur_idx as usize) {
                    apply_selected_catalog_tool_ui(&w, entry, true);
                }
            });
        });
    }
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let mgr = Arc::clone(&mcp_manager);
        let tracker_rc = Arc::clone(&mcp_tracker);
        win.on_mcp_run_manual_tool_clicked(move |raw_args| {
            let Some(w) = weak.upgrade() else { return };
            let tool_name = w.get_mcp_sel_tool_catalog_name().to_string();
            if tool_name.trim().is_empty() {
                return;
            }
            let parsed_val: serde_json::Value =
                match serde_json::from_str::<serde_json::Value>(raw_args.as_str()) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    let msg = "参数必须是 JSON 对象（例如 {\"case_id\": \"001\"}）".to_string();
                    w.set_mcp_manual_tool_is_error(true);
                    w.set_mcp_manual_tool_status(SharedString::from(&msg));
                    show_toast(&w, &msg, true);
                    return;
                }
                Err(e) => {
                    let msg = format!("JSON 参数解析失败: {e}");
                    w.set_mcp_manual_tool_is_error(true);
                    w.set_mcp_manual_tool_status(SharedString::from(&msg));
                    show_toast(&w, &msg, true);
                    return;
                }
            };

            w.set_mcp_manual_tool_running(true);
            w.set_mcp_manual_tool_is_error(false);
            w.set_mcp_manual_tool_status(SharedString::from(format!("正在执行 {tool_name}...")));

            let weak_bg = w.as_weak();
            let mgr_bg = Arc::clone(&mgr);
            let tracker_bg = Arc::clone(&tracker_rc);
            let st_bg = Arc::clone(&st_rc);
            std::thread::spawn(move || {
                let outcome = mgr_bg.invoke_local_tool_call(&tool_name, parsed_val);
                let _ = weak_bg.upgrade_in_event_loop(move |ui| {
                    ui.set_mcp_manual_tool_running(false);
                    match outcome {
                        Ok((call_id, resp)) => {
                            let is_err = resp.error.is_some()
                                || resp
                                    .result
                                    .as_ref()
                                    .and_then(|r| r.get("isError"))
                                    .and_then(serde_json::Value::as_bool)
                                    == Some(true);
                            let status_msg = if let Some(err) = &resp.error {
                                format!("单测被拒绝 ({}): {}", err.code, err.message)
                            } else if is_err {
                                let err_txt = resp
                                    .result
                                    .as_ref()
                                    .and_then(|r| r.pointer("/content/0/text"))
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("工具返回 isError=true");
                                format!("单测返回异常: {}", truncate_ui_chars(err_txt, 140))
                            } else {
                                format!("单测完成 (Call #{call_id})，已在右侧三栏检查器呈现结果")
                            };
                            MCP_INSPECTOR_UI_STATE.with(|cell| {
                                cell.borrow_mut().pinned_preview_record = None;
                            });
                            ui.set_mcp_manual_tool_is_error(is_err);
                            ui.set_mcp_manual_tool_status(SharedString::from(&status_msg));
                            ui.set_mcp_selected_call_id(call_id as i32);
                            ui.set_mcp_inspector_mode(0);
                            ui.set_mcp_inspector_tab(0);
                            let snap = tracker_bg.lock().unwrap().clone();
                            sync_mcp_telemetry_ui(&ui, &snap);
                            {
                                let st = st_bg.lock().unwrap();
                                sync_mcp_findings_and_assets_ui(&ui, &st, &snap.active_case_hint);
                            }
                            show_toast(&ui, &status_msg, is_err);
                        }
                        Err(err_msg) => {
                            ui.set_mcp_manual_tool_is_error(true);
                            ui.set_mcp_manual_tool_status(SharedString::from(&err_msg));
                            show_toast(&ui, &err_msg, true);
                        }
                    }
                });
            });
        });
    }

    // 多检材证据池、目录发现、阵列组建、后台队列调度、跨源碰撞、作用域切换与报告范围切换回调
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_add_single_source_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("添加证据源（支持多选：磁盘镜像 / ZIP归档 / 内存转储 / 独立安装包）")
                .add_filter(
                    "数字取证证据",
                    &["dd", "raw", "img", "vhd", "vhdx", "e01", "E01", "ex01", "bin", "zip", "lime", "dmp", "apk", "tar", "gz"],
                )
                .add_filter("所有文件", &["*"])
                .pick_files();
            let Some(paths) = picked else { return };
            register_and_enqueue_picked_files(&w, &st_rc, paths, true);
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_import_folder_sources_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("选择包含多个嫌疑人/服务器证据目录的根文件夹")
                .pick_folder();
            let Some(root_dir) = picked else { return };
            let cands = match discover_directory_sources(&root_dir) {
                Ok(c) => c,
                Err(e) => {
                    show_toast(&w, &e, true);
                    return;
                }
            };
            if cands.is_empty() {
                show_toast(&w, "该目录下未发现可识别的取证证据文件", true);
                return;
            }
            let mut st = st_rc.lock().unwrap();
            let Some(case_dir) = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)) else {
                return;
            };
            match register_sources_batch(&case_dir, &cands) {
                Ok((meta, added)) => {
                    let count = added.len();
                    let jobs: Vec<(String, SourceIngestOptions)> = added
                        .iter()
                        .map(|s| {
                            (
                                s.source_id.clone(),
                                SourceIngestOptions {
                                    tier: IngestTier::L2Artifacts,
                                    run_rules: true,
                                    run_carver: false,
                                    compute_sha256: false,
                                },
                            )
                        })
                        .collect();
                    st.active_case = Some(meta);
                    ensure_case_ingest_queue(&mut st, &case_dir);
                    if let Some(ref q) = st.ingest_queue {
                        q.enqueue_batch(jobs);
                    }
                    w.set_case_state(2);
                    w.set_ingest_queue_running(count > 0);
                    w.set_ingest_queue_paused(false);
                    w.set_ingest_queue_status(SharedString::from(format!("批量入库排队中：共 {count} 个检材")));
                    sync_multi_source_ui(&w, &mut st);
                    show_toast(&w, &format!("已登记 {count} 个检材并启动队列解析"), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_pick_composite_members_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("按磁盘顺序多选组成 JBOD / RAID 阵列的磁盘镜像")
                .add_filter("磁盘镜像", &["dd", "raw", "img", "bin", "001", "e01", "E01"])
                .add_filter("所有文件", &["*"])
                .pick_files();
            let Some(paths) = picked else { return };
            let mut st = st_rc.lock().unwrap();
            let summary = format!("{} 个成员盘: {}", paths.len(), paths.iter().filter_map(|p| p.file_name()?.to_str()).collect::<Vec<_>>().join(" + "));
            st.composite_draft_paths = paths;
            w.set_composite_members_summary(SharedString::from(summary));
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_create_composite_source_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let layout = match w.get_composite_layout_index() {
                1 => CompositeLayout::Raid0,
                2 => CompositeLayout::Raid5LeftSymmetric,
                _ => CompositeLayout::Jbod,
            };
            let stripe_kb = w.get_composite_stripe_kb().trim().parse::<u64>().unwrap_or(64).max(1);
            let group_name = w.get_composite_group_name().trim().to_string();
            let mut st = st_rc.lock().unwrap();
            if st.composite_draft_paths.len() < 2 {
                show_toast(&w, "请先选择至少 2 个成员磁盘镜像", true);
                return;
            }
            let Some(case_dir) = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)) else {
                return;
            };
            let member_paths: Vec<String> = st
                .composite_draft_paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            let cfg = CompositeDiskConfig {
                layout,
                stripe_size_bytes: stripe_kb * 1024,
                data_offset_bytes: 0,
                member_paths,
                member_source_ids: Vec::new(),
            };
            let display = format!("{}-阵列({}盘)", layout.display_label(), cfg.member_paths.len());
            match register_composite_source(
                &case_dir,
                &display,
                (!group_name.is_empty()).then_some(group_name.as_str()),
                cfg,
            ) {
                Ok((meta, src)) => {
                    let sid = src.source_id.clone();
                    st.composite_draft_paths.clear();
                    st.active_case = Some(meta);
                    w.set_composite_members_summary(SharedString::from(""));
                    w.set_show_composite_panel(false);
                    ensure_case_ingest_queue(&mut st, &case_dir);
                    if let Some(ref q) = st.ingest_queue {
                        q.enqueue(
                            sid.clone(),
                            SourceIngestOptions {
                                tier: IngestTier::L2Artifacts,
                                run_rules: true,
                                run_carver: false,
                                compute_sha256: false,
                            },
                        );
                    }
                    w.set_ingest_queue_running(true);
                    sync_multi_source_ui(&w, &mut st);
                    show_toast(&w, &format!("已组建逻辑阵列源 {sid} 并加入入库队列"), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_start_batch_ingest_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(meta) = st.active_case.clone() else { return };
            let case_dir = PathBuf::from(&meta.case_dir);
            let pending: Vec<(String, SourceIngestOptions)> = meta
                .sources
                .iter()
                .filter(|s| {
                    matches!(
                        s.parse_status,
                        SourceParseStatus::Registered | SourceParseStatus::Queued | SourceParseStatus::Error
                    )
                })
                .map(|s| {
                    (
                        s.source_id.clone(),
                        SourceIngestOptions {
                            tier: IngestTier::L2Artifacts,
                            run_rules: true,
                            run_carver: false,
                            compute_sha256: false,
                        },
                    )
                })
                .collect();
            let target_jobs = if pending.is_empty() {
                meta.sources
                    .iter()
                    .map(|s| {
                        (
                            s.source_id.clone(),
                            SourceIngestOptions {
                                tier: IngestTier::L3DeepFull,
                                run_rules: true,
                                run_carver: true,
                                compute_sha256: false,
                            },
                        )
                    })
                    .collect()
            } else {
                pending
            };
            if target_jobs.is_empty() {
                return;
            }
            let n = target_jobs.len();
            ensure_case_ingest_queue(&mut st, &case_dir);
            if let Some(ref q) = st.ingest_queue {
                q.enqueue_batch(target_jobs);
            }
            w.set_ingest_queue_running(true);
            w.set_ingest_queue_paused(false);
            w.set_ingest_queue_status(SharedString::from(format!("已启动批量队列 ({n} 个检材)")));
            show_toast(&w, &format!("已提交 {n} 个检材入库"), false);
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_toggle_pause_ingest_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            if let Some(ref q) = st.ingest_queue {
                let paused = w.get_ingest_queue_paused();
                if paused {
                    q.resume();
                    w.set_ingest_queue_paused(false);
                } else {
                    q.pause();
                    w.set_ingest_queue_paused(true);
                }
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_cancel_ingest_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            if let Some(ref q) = st.ingest_queue {
                q.cancel_all();
                w.set_ingest_queue_status(SharedString::from("正在取消剩余入库任务..."));
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        let switch_active = move |sid: String, stay_on_struct: bool| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let Some(mut meta) = st.active_case.clone() else { return };
            if meta.set_active_source(&sid).is_err() {
                return;
            }
            let case_dir = PathBuf::from(&meta.case_dir);
            let _ = save_case_meta(&case_dir, &meta);
            let src_opt = meta.active_source().cloned();
            let cached_dev = src_opt
                .as_ref()
                .and_then(|s| st.device_pool.get_or_open(&case_dir, s).ok());
            let vol_opt = CaseSqliteStore::open_or_create(&case_dir)
                .ok()
                .and_then(|s| s.load_source_volume(&sid).ok().flatten())
                .map(|(_, v)| v);
            st.active_case = Some(meta.clone());
            st.active_device = cached_dev;
            st.active_volume = vol_opt.clone();
            st.workbench_sector = 0;
            if let Some(src) = src_opt.as_ref() {
                let fname = Path::new(&src.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&src.path);
                let prefix: String = src.initial_sha256.chars().take(16).collect();
                w.set_source_filename(SharedString::from(fname));
                w.set_source_path(SharedString::from(&src.path));
                w.set_source_format_size(SharedString::from(format!(
                    "{} ({}) · {} ({} B)",
                    src.container_format,
                    src.kind.display_label(),
                    format_human_bytes(src.total_bytes),
                    src.total_bytes
                )));
                w.set_source_sha256(SharedString::from(&src.initial_sha256));
                w.set_source_md5(SharedString::from(&src.initial_md5));
                w.set_sha256_prefix(SharedString::from(prefix));
                sync_verification_ui(&w, src);
            }
            if let Some(vol) = vol_opt {
                sync_struct_ui(&w, &vol);
                refresh_sector_workbench_ui(&w, &mut st);
            }
            sync_multi_source_ui(&w, &mut st);
            if stay_on_struct {
                w.set_active_stage(1);
            }
            show_toast(&w, &format!("已切换当前检材为 {sid}"), false);
        };
        let sw1 = switch_active.clone();
        win.on_select_source_clicked(move |sid| {
            sw1(sid.to_string(), false);
        });
        let st_rc2 = state.clone();
        let weak2 = win.as_weak();
        win.on_struct_source_changed(move |idx| {
            let sid_opt = {
                let st = st_rc2.lock().unwrap();
                st.struct_source_ids.get(idx.max(0) as usize).cloned()
            };
            if let Some(sid) = sid_opt {
                switch_active(sid, true);
            } else if let Some(w) = weak2.upgrade() {
                show_toast(&w, "未找到所选磁盘检材", true);
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_calibrate_source_tz_clicked(move |sid, tz_idx| {
            let Some(w) = weak.upgrade() else { return };
            let offset_secs = tz_index_to_offset_secs(tz_idx);
            let mut st = st_rc.lock().unwrap();
            let Some(case_dir) = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)) else {
                return;
            };
            match set_source_timezone(&case_dir, sid.as_str(), Some(offset_secs)) {
                Ok(meta) => {
                    st.active_case = Some(meta);
                    sync_multi_source_ui(&w, &mut st);
                    sync_filter_badges_and_dropdowns(&w, Some(&case_dir), false, &mut st);
                    restart_case_query_runtime(&w, &st_rc, &mut st, &case_dir);
                    dispatch_file_search_async(&w, &st, false);
                    trigger_timeline_search_async(&w, &st);
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(&w, &format!("已校准检材 {} 时区偏移", sid.as_str()), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_remove_source_clicked(move |sid| {
            let Some(w) = weak.upgrade() else { return };
            let sid_str = sid.to_string();
            let mut st = st_rc.lock().unwrap();
            let Some(case_dir) = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir)) else {
                return;
            };
            if let Some(ref q) = st.ingest_queue {
                q.cancel_source(&sid_str);
            }
            if st
                .active_case
                .as_ref()
                .is_some_and(|m| m.find_source(&sid_str).is_some())
            {
                st.device_pool.invalidate_source(&sid_str);
            }
            match remove_source(&case_dir, &sid_str) {
                Ok(meta) => {
                    st.active_case = Some(meta.clone());
                    let new_active = meta.active_source().cloned();
                    st.active_device = new_active
                        .as_ref()
                        .and_then(|s| st.device_pool.get_or_open(&case_dir, s).ok());
                    st.active_volume = new_active.as_ref().and_then(|s| {
                        CaseSqliteStore::open_or_create(&case_dir)
                            .ok()
                            .and_then(|db| db.load_source_volume(&s.source_id).ok().flatten())
                            .map(|(_, v)| v)
                    });
                    apply_loaded_case_ui(&w, &st_rc, &mut st);
                    show_toast(&w, &format!("已从案件移除检材 {sid_str}"), false);
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_scope_changed(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            let (sid_opt, grp_opt) = st
                .scope_choices
                .get(idx.max(0) as usize)
                .cloned()
                .unwrap_or((None, None));
            st.active_scope_source_id = sid_opt.clone();
            st.active_scope_group = grp_opt.clone();
            w.set_selected_partition_filter(-1);
            w.set_selected_dir_filter(SharedString::from(""));
            w.set_dir_index(0);
            let lbl = match (sid_opt.as_deref(), grp_opt.as_deref()) {
                (Some(s), _) => format!("检材 · {s}"),
                (None, Some(g)) => format!("分组 · {g}"),
                (None, None) => String::new(),
            };
            w.set_active_scope_label(SharedString::from(lbl));
            let cdir = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir));
            sync_filter_badges_and_dropdowns(&w, cdir.as_deref(), true, &mut st);
            dispatch_file_search_async(&w, &st, true);
            trigger_timeline_search_async(&w, &st);
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_refresh_collisions_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let st = st_rc.lock().unwrap();
            let cdir = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir));
            sync_cross_collisions_ui(&w, cdir.as_deref(), st.active_scope_group.as_deref());
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_jump_collision_file(move |fid| {
            let Some(w) = weak.upgrade() else { return };
            if fid <= 0 {
                return;
            }
            w.set_files_subview(0);
            w.set_show_detail_pane(true);
            w.set_selected_file_id(fid);
            let enc = current_file_encoding(&w);
            let st = st_rc.lock().unwrap();
            if let Some(rt) = st.query_runtime.as_ref() {
                rt.request_file_detail(fid as usize, st.active_device.clone(), enc);
            }
        });
    }

    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_report_scope_changed(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            if let Some(scope) = st.report_scope_choices.get(idx.max(0) as usize).cloned() {
                st.report_scope = scope;
                sync_audit_count_and_report_ui(&w, &st);
            }
        });
    }

    let ingest_poll_timer = Timer::default();
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        ingest_poll_timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
            let Some(w) = weak.upgrade() else { return };
            let mut events = Vec::new();
            let snap_opt;
            let case_dir_opt;
            {
                let st = st_rc.lock().unwrap();
                case_dir_opt = st.active_case.as_ref().map(|m| PathBuf::from(&m.case_dir));
                if let Some(ref rx) = st.ingest_event_rx {
                    while let Ok(ev) = rx.try_recv() {
                        events.push(ev);
                    }
                }
                snap_opt = st.ingest_queue.as_ref().map(|q| q.snapshot());
            }
            if events.is_empty() {
                return;
            }
            let mut needs_source_refresh = false;
            let mut queue_drained = false;
            for ev in events {
                match ev {
                    IngestQueueEvent::Started { source_id, tier } => {
                        w.set_ingest_queue_running(true);
                        w.set_ingest_queue_progress(0.05);
                        w.set_ingest_queue_status(SharedString::from(format!(
                            "正在解析 {source_id} ({})...",
                            tier.as_str()
                        )));
                        needs_source_refresh = true;
                    }
                    IngestQueueEvent::Progress { source_id, pct, stage } => {
                        w.set_ingest_queue_running(true);
                        w.set_ingest_queue_progress((pct as f32) / 100.0);
                        w.set_ingest_queue_status(SharedString::from(format!("{source_id}: {stage}")));
                    }
                    IngestQueueEvent::Completed { source_id, summary } => {
                        w.set_ingest_queue_progress(1.0);
                        w.set_ingest_queue_status(SharedString::from(format!(
                            "{source_id} 完成：{} 文件 / {} IOC",
                            summary.file_count, summary.ioc_count
                        )));
                        needs_source_refresh = true;
                    }
                    IngestQueueEvent::Failed { source_id, error } => {
                        w.set_ingest_queue_status(SharedString::from(format!("{source_id} 失败：{error}")));
                        needs_source_refresh = true;
                    }
                    IngestQueueEvent::Cancelled { source_id } => {
                        w.set_ingest_queue_status(SharedString::from(format!("{source_id} 已取消")));
                        needs_source_refresh = true;
                    }
                    IngestQueueEvent::QueueDrained => {
                        queue_drained = true;
                        needs_source_refresh = true;
                    }
                }
            }
            if let Some(snap) = snap_opt {
                let busy = snap.active_source_id.is_some() || !snap.queued_source_ids.is_empty();
                w.set_ingest_queue_running(busy);
                w.set_ingest_queue_paused(snap.paused);
            } else if queue_drained {
                w.set_ingest_queue_running(false);
            }
            if needs_source_refresh {
                if let Some(cdir) = case_dir_opt {
                    if let Ok(fresh_meta) = load_case_meta(&cdir) {
                        let mut st = st_rc.lock().unwrap();
                        if st
                            .active_case
                            .as_ref()
                            .is_some_and(|m| m.case_dir == fresh_meta.case_dir)
                        {
                            st.active_case = Some(fresh_meta.clone());
                            if st.active_volume.is_none() {
                                if let Some(sid) = fresh_meta.active_source_id.as_deref() {
                                    st.active_volume = CaseSqliteStore::open_or_create(&cdir)
                                        .ok()
                                        .and_then(|db| db.load_source_volume(sid).ok().flatten())
                                        .map(|(_, v)| v);
                                    if let Some(vol) = st.active_volume.clone() {
                                        sync_struct_ui(&w, &vol);
                                    }
                                }
                            }
                            sync_multi_source_ui(&w, &mut st);
                            sync_filter_badges_and_dropdowns(&w, Some(&cdir), false, &mut st);
                            if queue_drained {
                                restart_case_query_runtime(&w, &st_rc, &mut st, &cdir);
                                dispatch_file_search_async(&w, &st, false);
                                if let Some(rt) = st.query_runtime.as_ref() {
                                    rt.request_timeline_bursts();
                                }
                                trigger_timeline_search_async(&w, &st);
                                sync_cross_collisions_ui(
                                    &w,
                                    Some(&cdir),
                                    st.active_scope_group.as_deref(),
                                );
                                sync_audit_count_and_report_ui(&w, &st);
                                w.set_ingest_queue_running(false);
                                w.set_ingest_queue_status(SharedString::from("多检材队列入库已完成"));
                            }
                        }
                    }
                }
            }
        });
    }

    let run_res = if smoke_check {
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
    };
    mcp_manager.stop();
    if let Some(written_dir) = mcp_ctx.recorder.flush_pending() {
        persist_last_mcp_case_dir(&state, &written_dir);
    }
    run_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_tool::types::EvidenceEdge;

    #[test]
    fn case_switch_and_audit_refresh_discard_stale_results() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, WindowAdapter};
        use slint::Rgb8Pixel;
        thread_local! {
            static LAST_SW_WIN: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
        }
        struct TestPlatform;
        impl Platform for TestPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                let sw = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
                LAST_SW_WIN.with(|cell| *cell.borrow_mut() = Some(sw.clone()));
                Ok(sw)
            }
        }
        slint::platform::set_platform(Box::new(TestPlatform)).unwrap();
        let win = MainWindow::new().unwrap();
        let sw = LAST_SW_WIN
            .with(|cell| cell.borrow_mut().take())
            .expect("software window created");
        let origin = Path::new("cases/A");
        let source: sea_tool::case_store::SourceEvidenceMeta =
            serde_json::from_value(serde_json::json!({
                "path": "evidence/image.dd", "container_format":"RAW", "total_bytes":4,
                "initial_sha256":"original", "initial_md5":"md5"
            }))
            .unwrap();
        win.set_active_case_dir("cases/A".into());
        win.set_source_path(source.path.as_str().into());
        win.set_source_sha256("original".into());
        assert!(showing_source(&win, origin, &source));
        win.set_active_case_dir("cases/B".into());
        assert!(!showing_source(&win, origin, &source));
        win.set_active_case_dir("cases/A".into());
        win.set_source_sha256("replacement".into());
        assert!(!showing_source(&win, origin, &source));

        let temp = tempfile::tempdir().unwrap();
        let meta = sea_tool::case_store::create_case(temp.path(), "audit", "tester").unwrap();
        let log = Path::new(&meta.case_dir).join("audit_log.jsonl");
        let state = AppState {
            config_path: temp.path().join("config.json"),
            config: AppConfig::default(),
            all_cases_root: None,
            all_cases_cache: Vec::new(),
            cases: Vec::new(),
            active_case: Some(meta),
            active_volume: None,
            active_device: None,
            device_pool: Arc::new(DevicePool::default()),
            ingest_queue: None,
            ingest_event_rx: None,
            scope_choices: vec![(None, None)],
            active_scope_source_id: None,
            active_scope_group: None,
            struct_source_ids: Vec::new(),
            report_scope_choices: vec![ReportScope::All],
            report_scope: ReportScope::All,
            composite_draft_paths: Vec::new(),
            selected_entry: None,
            preview_offset: 0,
            verify_report_chain: true,
            tz_override_secs: None,
            timeline_bucket_ranges: Vec::new(),
            active_timeline_bucket: None,
            query_runtime: None,
            magic_cat_choices: vec![None],
            dir_tree_raw: Vec::new(),
            dir_tree_total_files: 0,
            expanded_tree_keys: HashSet::new(),
            workbench_sector: 0,
            workbench_bytes_cache: Vec::new(),
            workbench_byte_offset: 0,
            nav_history: NavHistory::default(),
            busy_cancel: None,
            workspace_auto_maximized_once: false,
            user_customized_window_layout: false,
            raw_search_cancel: None,
            raw_search_hits_cache: Vec::new(),
        };
        sync_audit_count_and_report_ui(&win, &state);
        assert!(win.get_chain_valid());
        fs::write(log, "").unwrap();
        sync_audit_count_and_report_ui(&win, &state);
        assert!(win.get_chain_verified_once());
        assert!(!win.get_chain_valid());
        assert!(win.get_markdown_preview().contains("审计日志为空"));
        assert!(win.get_markdown_blocks().row_count() > 0);

        // Verify Browse Mode renders vertically aligned table columns across variable-length rows
        let table_md = "\
## 三、重点与异常证据清单

| 文件路径 | 大小 (B) | 状态/异常特征 | 人工标记 | GPS 坐标 | 敏感正则线索 | SHA-256 (前16位) |
| :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| `/素材/7134-唐子炳20110202.doc` | 47104 | 隐藏 | Notable | - | - | `2d4d43d7d5357b08` |
| `/名单.txt` | 67 | 已删除 | FollowUp | - | - | `1be2b3990b410ca4` |
| `/$RECYCLE.BIN/S-1-5-21-1776474705-227779399-2655430044-1002/$IFARRUB.jpg` | 48 | 正常 [原路径: G:\\齐河.jpg] | Notable | - | - | `6afc75518700276d` |
| `/00008-741583176.png` | 1464124 | 正常 | - | - | [IP] ::ce; [IP] ::99 | `bf4e1e98d9482eb2` |
";
        win.set_case_state(2);
        win.set_active_stage(3);
        win.set_report_tab(0);
        win.set_markdown_raw_mode(false);
        win.set_markdown_blocks(build_md_block_model(table_md));
        sw.set_size(slint::PhysicalSize::new(1280, 780));
        win.show().unwrap();

        let (w, h) = (1280usize, 780usize);
        let mut frame = vec![Rgb8Pixel::new(255, 255, 255); w * h];
        for _ in 0..2 {
            slint::platform::update_timers_and_animations();
            sw.draw_if_needed(|renderer| {
                renderer.render(&mut frame, w);
            });
        }

        if let Ok(dump_path) = std::env::var("SEA_TOOL_TEST_REPORT_PNG") {
            let mut rgb_bytes = Vec::with_capacity(w * h * 3);
            for px in &frame {
                rgb_bytes.push(px.r);
                rgb_bytes.push(px.g);
                rgb_bytes.push(px.b);
            }
            if let Some(img) = image::RgbImage::from_raw(w as u32, h as u32, rgb_bytes) {
                img.save(dump_path).unwrap();
            }
        }

        let px_at = |x: usize, y: usize| frame[y * w + x];
        let is_hdr_bg = |p: Rgb8Pixel| p.r == 0xF1 && p.g == 0xF5 && p.b == 0xF9;
        let is_border = |p: Rgb8Pixel| {
            (p.r == 0xCB && p.g == 0xD5 && p.b == 0xE1)
                || (p.r == 0xE2 && p.g == 0xE8 && p.b == 0xF0)
        };

        // Locate header band y-range inside the StageReport canvas (x = 120..1200)
        let hdr_ys: Vec<usize> = (100..650)
            .filter(|&y| {
                let bg_hits = (140..1180).step_by(8).filter(|&x| is_hdr_bg(px_at(x, y))).count();
                bg_hits > 60
            })
            .collect();
        assert!(
            hdr_ys.len() >= 12,
            "expected table header band >=12px tall, got {}",
            hdr_ys.len()
        );
        let hdr_mid_y = hdr_ys[hdr_ys.len() / 2];
        let hdr_start_y = hdr_ys[0];
        let hdr_end_y = *hdr_ys.last().unwrap();

        // Find all 8 vertical table column borders (outer left + 6 internal + outer right)
        let table_cols: Vec<usize> = (90..1260)
            .filter(|&x| {
                (hdr_start_y..=hdr_end_y)
                    .all(|y| is_border(px_at(x, y)))
            })
            .collect();
        assert_eq!(
            table_cols.len(),
            8,
            "expected 8 vertical borders for 7-col table at y={hdr_mid_y}, found {table_cols:?}"
        );

        // Verify all 8 vertical borders align continuously down into data rows (>= 90px below header)
        let data_check_end = (hdr_end_y + 95).min(h - 20);
        for &col_x in &table_cols {
            for y in hdr_start_y..=data_check_end {
                let p = px_at(col_x, y);
                assert!(
                    is_border(p),
                    "vertical divider misaligned at x={col_x}, y={y}: rgb=({}, {}, {})",
                    p.r,
                    p.g,
                    p.b
                );
            }
        }

        // Verify Markdown `---:` column (col 1: "大小 (B)" / "47104") renders left-aligned in preview
        let col1_left = table_cols[1];
        let col1_right = table_cols[2];
        let col1_w = col1_right.saturating_sub(col1_left);
        let is_ink = |p: Rgb8Pixel| p.r < 180 && p.g < 180 && p.b < 180;
        let first_ink_x = ((col1_left + 2)..(col1_right - 2))
            .find(|&x| ((hdr_end_y + 3)..=(hdr_end_y + 26)).any(|y| is_ink(px_at(x, y))))
            .expect("expected rendered text ink in col 1 first data row");
        assert!(
            first_ink_x.saturating_sub(col1_left) <= 20 && first_ink_x < col1_left + col1_w / 3,
            "expected col 1 text to be left-aligned near x={col1_left}..{}, got first ink at x={first_ink_x}",
            col1_right
        );

        if let Ok(graph_png) = std::env::var("SEA_TOOL_TEST_GRAPH_PNG") {
            let case_004 = Path::new("dist/CASES/004-2");
            if case_004.is_dir() {
                sync_artifacts_and_graph_ui(&win, Some(case_004));
                win.set_case_state(2);
                win.set_active_stage(2);
                win.set_files_subview(3);
                let (gw, gh) = (1440usize, 860usize);
                sw.set_size(slint::PhysicalSize::new(gw as u32, gh as u32));
                let mut gframe = vec![Rgb8Pixel::new(255, 255, 255); gw * gh];
                for _ in 0..2 {
                    slint::platform::update_timers_and_animations();
                    sw.draw_if_needed(|renderer| {
                        renderer.render(&mut gframe, gw);
                    });
                }
                let mut rgb_bytes = Vec::with_capacity(gw * gh * 3);
                for px in &gframe {
                    rgb_bytes.push(px.r);
                    rgb_bytes.push(px.g);
                    rgb_bytes.push(px.b);
                }
                if let Some(p) = Path::new(&graph_png).parent() {
                    let _ = fs::create_dir_all(p);
                }
                if let Some(img) = image::RgbImage::from_raw(gw as u32, gh as u32, rgb_bytes) {
                    img.save(&graph_png).unwrap();
                }
            }
        }
    }

    #[test]
    fn collapsible_dir_tree_handles_virtual_ancestors_and_expansion() {
        let raw = vec![
            sea_tool::DirTreeEntry {
                source_id: "src-001".to_string(),
                source_name: "disk".to_string(),
                group_name: "默认".to_string(),
                partition_index: 2,
                fs_kind: "NTFS".to_string(),
                part_start_sector: 2048,
                parent_dir: "/".to_string(),
                file_count: 3,
                anomaly_count: 0,
            },
            sea_tool::DirTreeEntry {
                source_id: "src-001".to_string(),
                source_name: "disk".to_string(),
                group_name: "默认".to_string(),
                partition_index: 2,
                fs_kind: "NTFS".to_string(),
                part_start_sector: 2048,
                parent_dir: "/Users/John Doe/Desktop".to_string(),
                file_count: 4,
                anomaly_count: 1,
            },
            sea_tool::DirTreeEntry {
                source_id: "src-001".to_string(),
                source_name: "disk".to_string(),
                group_name: "默认".to_string(),
                partition_index: 2,
                fs_kind: "NTFS".to_string(),
                part_start_sector: 2048,
                parent_dir: "/Users/John Doe/Downloads".to_string(),
                file_count: 2,
                anomaly_count: 0,
            },
        ];

        let mut expanded = HashSet::new();
        expanded.insert((2i32, String::new())); // Expand partition 2 only

        let initial = build_visible_dir_tree_nodes(&raw, 9, &expanded);
        assert_eq!(initial.len(), 4); // 全部文件, 分区2, 根目录 /, Users
        assert_eq!(initial[0].label.as_str(), "全部文件");
        assert!(initial[1].is_expanded);
        assert_eq!(initial[2].label.as_str(), "根目录 /");
        assert!(!initial[2].has_children);
        assert_eq!(initial[3].label.as_str(), "Users");
        assert_eq!(initial[3].count_text.as_str(), "6");
        assert!(initial[3].has_children);
        assert!(!initial[3].is_expanded);
        assert!(initial[3].has_anomaly);

        // Expand /Users -> reveals virtual ancestor John Doe (subtree=6), Desktop/Downloads stay hidden
        expanded.insert((2i32, "/Users".to_string()));
        let lvl2 = build_visible_dir_tree_nodes(&raw, 9, &expanded);
        assert_eq!(lvl2.len(), 5);
        assert_eq!(lvl2[4].label.as_str(), "John Doe");
        assert!(lvl2[4].has_children);
        assert!(!lvl2[4].is_expanded);

        // Expand /Users/John Doe -> reveals Desktop and Downloads leaves
        expanded.insert((2i32, "/Users/John Doe".to_string()));
        let lvl3 = build_visible_dir_tree_nodes(&raw, 9, &expanded);
        assert_eq!(lvl3.len(), 7);
        assert_eq!(lvl3[5].label.as_str(), "Desktop");
        assert!(!lvl3[5].has_children);
        assert!(lvl3[5].has_anomaly);
        assert_eq!(lvl3[6].label.as_str(), "Downloads");
        assert_eq!(lvl3[6].count_text.as_str(), "2");
    }

    #[test]
    fn evidence_graph_layout_handles_fan_in_cycles_and_disjoint_chains() {
        let mk = |id: u64, from: &str, kind: CausalEdgeKind, to: &str| EvidenceEdge {
            id,
            from_node: from.to_string(),
            kind,
            to_node: to.to_string(),
            rationale: format!("rationale-{id}"),
            created_at_utc: "2026-11-24 00:00:00 UTC".to_string(),
        };
        let edges = vec![
            // Disjoint 1-edge chain first (should sort AFTER the larger connected component)
            mk(1, "bm:1", CausalEdgeKind::Corroborates, "file:14"),
            // Larger fan-in + skip + cycle component
            mk(2, "file:17", CausalEdgeKind::TimestompContradicts, "file:10"),
            mk(3, "file:15", CausalEdgeKind::Corroborates, "file:10"),
            mk(4, "file:10", CausalEdgeKind::DerivedFrom, "finding:3"),
            mk(5, "file:17", CausalEdgeKind::CarvedFrom, "finding:3"),
            mk(6, "finding:3", CausalEdgeKind::Corroborates, "file:17"),
            // Second disjoint chain
            mk(7, "bm:6", CausalEdgeKind::Corroborates, "bm:5"),
        ];

        let layout = build_evidence_graph_layout(&edges, |nid| GraphNodeMeta {
            kind_code: if nid.starts_with("bm:") { 1 } else if nid.starts_with("finding:") { 2 } else { 0 },
            kind_label: "节点",
            title: nid.to_string(),
            subtitle: nid.to_string(),
            detail_summary: nid.to_string(),
            can_jump: true,
        });

        assert_eq!(layout.nodes.len(), 8);
        assert_eq!(layout.badges.len(), 7);
        assert_eq!(layout.arrows.len(), 7);
        assert!(layout.canvas_width >= 640.0);
        assert!(layout.canvas_height >= 240.0);

        for nd in &layout.nodes {
            assert!(nd.x.is_finite() && nd.y.is_finite() && nd.w > 0.0 && nd.h > 0.0);
            assert!(nd.x >= 0.0 && nd.y >= 0.0);
            assert!(nd.x + nd.w <= layout.canvas_width + 0.5);
            assert!(nd.y + nd.h <= layout.canvas_height + 0.5);
        }
        for seg in &layout.segments {
            assert!(seg.x.is_finite() && seg.y.is_finite() && seg.w >= 2.0 && seg.h >= 2.0);
        }
        for arr in &layout.arrows {
            assert!(arr.x.is_finite() && arr.y.is_finite() && arr.x >= 0.0 && arr.y >= 0.0);
        }

        // Verify largest component (file:17 / finding:3) renders above disjoint bm:1 chain
        let f10 = layout.nodes.iter().find(|n| n.node_id == "file:10").unwrap();
        let bm1 = layout.nodes.iter().find(|n| n.node_id == "bm:1").unwrap();
        assert!(f10.y < bm1.y, "expected larger component above smaller component");

        // Zero overlap between any two node cards
        for i in 0..layout.nodes.len() {
            for j in (i + 1)..layout.nodes.len() {
                let a = &layout.nodes[i];
                let b = &layout.nodes[j];
                let sep = a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y;
                assert!(sep, "nodes overlap: {} and {}", a.node_id, b.node_id);
            }
        }

        // Zero overlap between any two edge badges and between any badge and node card
        const BADGE_W: f32 = 76.0;
        const BADGE_H: f32 = 22.0;
        for i in 0..layout.badges.len() {
            let bi = &layout.badges[i];
            for j in (i + 1)..layout.badges.len() {
                let bj = &layout.badges[j];
                let sep = bi.x + BADGE_W <= bj.x
                    || bj.x + BADGE_W <= bi.x
                    || bi.y + BADGE_H <= bj.y
                    || bj.y + BADGE_H <= bi.y;
                assert!(sep, "badges overlap: #{} and #{}", bi.edge_id, bj.edge_id);
            }
            for nd in &layout.nodes {
                let sep = bi.x + BADGE_W <= nd.x
                    || nd.x + nd.w <= bi.x
                    || bi.y + BADGE_H <= nd.y
                    || nd.y + nd.h <= bi.y;
                assert!(sep, "badge #{} overlaps node {}", bi.edge_id, nd.node_id);
            }
        }
    }

    #[test]
    fn auto_maximize_triggers_only_once_and_respects_user_split_layout() {
        let make_state = |customized: bool| {
            let temp = tempfile::tempdir().unwrap();
            AppState {
                config_path: temp.path().join("config.json"),
                config: AppConfig::default(),
                all_cases_root: None,
                all_cases_cache: Vec::new(),
                cases: Vec::new(),
                active_case: None,
                active_volume: None,
                active_device: None,
                device_pool: Arc::new(DevicePool::default()),
                ingest_queue: None,
                ingest_event_rx: None,
                scope_choices: vec![(None, None)],
                active_scope_source_id: None,
                active_scope_group: None,
                struct_source_ids: Vec::new(),
                report_scope_choices: vec![ReportScope::All],
                report_scope: ReportScope::All,
                composite_draft_paths: Vec::new(),
                query_runtime: None,
                selected_entry: None,
                preview_offset: 0,
                verify_report_chain: false,
                tz_override_secs: None,
                timeline_bucket_ranges: Vec::new(),
                active_timeline_bucket: None,
                magic_cat_choices: vec![None],
                dir_tree_raw: Vec::new(),
                dir_tree_total_files: 0,
                expanded_tree_keys: HashSet::new(),
                workbench_sector: 0,
                workbench_bytes_cache: Vec::new(),
                workbench_byte_offset: 0,
                nav_history: NavHistory::default(),
                busy_cancel: None,
                workspace_auto_maximized_once: false,
                user_customized_window_layout: customized,
                raw_search_cancel: None,
                raw_search_hits_cache: Vec::new(),
            }
        };

        let mut fresh = make_state(false);
        assert!(should_auto_maximize_workspace(&mut fresh));
        assert!(!should_auto_maximize_workspace(&mut fresh));

        let mut split_screen = make_state(true);
        assert!(!should_auto_maximize_workspace(&mut split_screen));
    }
}
