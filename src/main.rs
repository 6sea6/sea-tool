#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Utc;
use sea_tool::audit_logger::{
    append_log, count_logs, export_logs_jsonl, read_logs_desc, AuditStatus,
};
use sea_tool::case_store::{
    create_case_with_code, default_config_path, list_cases, load_case_meta, load_config,
    load_manifest, save_case_meta, save_config, update_manifest_tag, AppConfig, CaseMeta,
    CaseSummary,
};
use sea_tool::fs_scanner::export_entry_copy;
use sea_tool::hasher::reverify_file_hash;
use sea_tool::md_reporter::{export_csv_manifest, export_markdown_report, generate_markdown_report};
use sea_tool::sector_probe::open_image_stream;
use sea_tool::types::{EvidenceTag, ForensicFileEntry, VolumeAnalysis};
use sea_tool::{load_and_analyze_evidence, relocate_virtual_dbr};
use i_slint_backend_winit::{winit, EventResult, WinitWindowAccessor};
use slint::{Color, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use winit::window::ResizeDirection;

slint::include_modules!();

struct AppState {
    config_path: PathBuf,
    config: AppConfig,
    cases: Vec<CaseSummary>,
    active_case: Option<CaseMeta>,
    active_volume: Option<VolumeAnalysis>,
    all_files: Vec<ForensicFileEntry>,
    selected_file_id: Option<usize>,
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

    let md = generate_markdown_report(
        meta,
        state.active_volume.as_ref(),
        &state.all_files,
        &logs,
    );
    win.set_markdown_preview(SharedString::from(md));
}

fn sync_struct_ui(win: &MainWindow, vol: &VolumeAnalysis) {
    win.set_has_boot_anomaly(vol.has_boot_anomaly);
    win.set_anomaly_message(SharedString::from(&vol.anomaly_message));
    win.set_tsk_status(SharedString::from(&vol.tsk_status));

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
            // 对小元数据扇区区段施加保底比例，确保 DBR/FAT/FDT 视觉可点击与可辨识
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

fn sync_file_detail_ui(win: &MainWindow, entry: Option<&ForensicFileEntry>) {
    let Some(f) = entry else {
        win.set_has_selected_file(false);
        win.set_selected_file_id(-1);
        win.set_sel_iocs(ModelRc::new(VecModel::default()));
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
    win.set_sel_strings_text(SharedString::from(&f.strings_preview));
    win.set_sel_hex_text(SharedString::from(&f.hex_preview));
    // Strings 排在前面并作为默认激活项；若文件无可见字符则自动回退显示 Hex
    win.set_show_hex_mode(!f.has_visible_strings);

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

fn rebuild_file_filter_options_and_list(win: &MainWindow, state: &mut AppState, reset_dropdowns: bool) {
    let files = &state.all_files;
    let count_all = files.len() as i32;
    let count_ioc = files.iter().filter(|f| f.has_iocs()).count() as i32;
    let count_deleted = files.iter().filter(|f| f.is_deleted).count() as i32;
    let count_hidden = files.iter().filter(|f| f.is_hidden).count() as i32;
    let count_ads = files.iter().filter(|f| f.is_ads).count() as i32;
    let count_mismatch = files.iter().filter(|f| f.sig_mismatch).count() as i32;
    let count_tagged = files.iter().filter(|f| f.tag.is_tagged()).count() as i32;

    win.set_count_all(count_all);
    win.set_count_ioc(count_ioc);
    win.set_count_deleted(count_deleted);
    win.set_count_hidden(count_hidden);
    win.set_count_ads(count_ads);
    win.set_count_mismatch(count_mismatch);
    win.set_count_tagged(count_tagged);

    // 若当前激活的异常胶囊数量归零，自动切回“全部”
    let pill = win.get_active_pill();
    let pill_valid = match pill {
        1 => count_ioc > 0,
        2 => count_deleted > 0,
        3 => count_hidden > 0,
        4 => count_ads > 0,
        5 => count_mismatch > 0,
        6 => count_tagged > 0,
        _ => true,
    };
    if !pill_valid {
        win.set_active_pill(0);
    }

    if reset_dropdowns {
        let mut dirs = BTreeSet::new();
        let mut exts = BTreeSet::new();
        for f in files {
            dirs.insert(f.parent_dir.clone());
            if !f.extension.is_empty() {
                exts.insert(f.extension.clone());
            }
        }
        let mut dir_opts = vec![SharedString::from("全部目录")];
        dir_opts.extend(dirs.into_iter().map(SharedString::from));
        let mut ext_opts = vec![SharedString::from("全部后缀")];
        ext_opts.extend(exts.into_iter().map(SharedString::from));
        win.set_dir_options(ModelRc::new(VecModel::from(dir_opts)));
        win.set_ext_options(ModelRc::new(VecModel::from(ext_opts)));
        win.set_dir_index(0);
        win.set_ext_index(0);
    }

    let active_pill = win.get_active_pill();
    let dir_idx = win.get_dir_index();
    let ext_idx = win.get_ext_index();
    let dir_filter = if dir_idx > 0 {
        win.get_dir_options()
            .row_data(dir_idx as usize)
            .map(|s| s.to_string())
    } else {
        None
    };
    let ext_filter = if ext_idx > 0 {
        win.get_ext_options()
            .row_data(ext_idx as usize)
            .map(|s| s.to_string())
    } else {
        None
    };
    let query = win.get_file_search_query().to_string().trim().to_lowercase();

    let filtered_rows: Vec<FileRowItem> = files
        .iter()
        .filter(|f| match active_pill {
            1 => f.has_iocs(),
            2 => f.is_deleted,
            3 => f.is_hidden,
            4 => f.is_ads,
            5 => f.sig_mismatch,
            6 => f.tag.is_tagged(),
            _ => true,
        })
        .filter(|f| {
            dir_filter
                .as_deref()
                .map(|d| f.parent_dir == d)
                .unwrap_or(true)
        })
        .filter(|f| {
            ext_filter
                .as_deref()
                .map(|e| f.extension == e)
                .unwrap_or(true)
        })
        .filter(|f| {
            if query.is_empty() {
                return true;
            }
            if f.path.to_lowercase().contains(&query)
                || f.strings_preview.to_lowercase().contains(&query)
                || f.searchable_text.to_lowercase().contains(&query)
                || f.exif_gps
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&query)
            {
                return true;
            }
            f.iocs
                .iter()
                .any(|c| c.value.to_lowercase().contains(&query) || c.category.to_lowercase().contains(&query))
        })
        .map(|f| FileRowItem {
            id: f.id as i32,
            path: SharedString::from(&f.path),
            size_text: SharedString::from(format_human_bytes(f.size)),
            mtime_utc: SharedString::from(&f.mtime_utc),
            status_label: SharedString::from(&f.status_label),
            tag_label: SharedString::from(f.tag.short_label()),
            is_anomalous: f.is_deleted || f.is_hidden || f.is_ads || f.sig_mismatch || f.has_iocs(),
        })
        .collect();

    win.set_file_rows(ModelRc::new(VecModel::from(filtered_rows)));
}

fn apply_loaded_case_ui(win: &MainWindow, state: &mut AppState) {
    let Some(meta) = state.active_case.clone() else {
        win.set_case_state(0);
        win.set_active_stage(0);
        win.set_active_case_name(SharedString::from(""));
        win.set_active_case_dir(SharedString::from(""));
        win.set_source_filename(SharedString::from(""));
        win.set_source_path(SharedString::from(""));
        win.set_sha256_prefix(SharedString::from(""));
        win.set_has_boot_anomaly(false);
        sync_audit_count_and_report_ui(win, state);
        return;
    };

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
    rebuild_file_filter_options_and_list(win, state, true);
    sync_file_detail_ui(win, None);
    win.set_detail_open(false);
    sync_audit_count_and_report_ui(win, state);
}

fn run_load_evidence_async(
    win: &MainWindow,
    state_rc: Arc<Mutex<AppState>>,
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
    win.set_progress_text(SharedString::from("准备只读装载并分块计算 SHA-256..."));

    let weak = win.as_weak();
    let state_for_ui = state_rc.clone();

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
                "4 MB 流式 SHA-256 固定中：{pct:.1}% ({} / {})",
                format_human_bytes(done),
                format_human_bytes(total)
            );
            let _ = weak_prog.upgrade_in_event_loop(move |w| {
                w.set_progress_value(ratio);
                w.set_progress_text(SharedString::from(txt));
            });
        });

        let state_handle = state_for_ui;
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_is_busy(false);
            match result {
                Ok((volume, files)) => {
                    let has_anomaly = volume.has_boot_anomaly;
                    if let Ok(updated_meta) = load_case_meta(&case_dir) {
                        let mut st = state_handle.lock().unwrap();
                        st.active_case = Some(updated_meta);
                        st.active_volume = Some(volume);
                        st.all_files = files;
                        st.selected_file_id = None;
                        apply_loaded_case_ui(&w, &mut st);
                        // 规范要求：若检出引导异常自动切至 02 结构，否则切至 03 文件
                        w.set_active_stage(if has_anomaly { 1 } else { 2 });
                        show_toast(&w, "只读证据固定与全盘结构扫描完成", false);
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
        all_files: Vec::new(),
        selected_file_id: None,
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
                    st.all_files.clear();
                    st.selected_file_id = None;
                    apply_loaded_case_ui(&w, &mut st);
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
                    let manifest = load_manifest(&case_dir).ok().flatten();
                    let mut st = st_rc.lock().unwrap();
                    st.active_case = Some(meta.clone());
                    if let Some(cache) = manifest {
                        let has_anomaly = cache.volume.has_boot_anomaly;
                        st.active_volume = Some(cache.volume);
                        st.all_files = cache.files;
                        st.selected_file_id = None;
                        apply_loaded_case_ui(&w, &mut st);
                        if meta.source_image.is_some() {
                            w.set_active_stage(if has_anomaly { 1 } else { 2 });
                        } else {
                            w.set_active_stage(0);
                        }
                    } else {
                        st.active_volume = None;
                        st.all_files.clear();
                        st.selected_file_id = None;
                        apply_loaded_case_ui(&w, &mut st);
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
        let back_home = move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            st.active_case = None;
            st.active_volume = None;
            st.all_files.clear();
            st.selected_file_id = None;
            apply_loaded_case_ui(&w, &mut st);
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
        win.on_pick_evidence_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .set_title("选择只读原始磁盘镜像")
                .add_filter(
                    "取证镜像文件",
                    &["dd", "raw", "img", "vhd", "e01", "E01", "ex01", "bin"],
                )
                .add_filter("所有文件", &["*"])
                .pick_file();
            if let Some(path) = picked {
                run_load_evidence_async(&w, st_rc.clone(), path);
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
                            apply_loaded_case_ui(&ui, &mut st);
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
            let _ = append_log(
                &case_dir,
                &meta.actor,
                "EVIDENCE_UNLOAD",
                &old_src,
                AuditStatus::Success,
            );
            st.active_volume = None;
            st.all_files.clear();
            st.selected_file_id = None;
            apply_loaded_case_ui(&w, &mut st);
            w.set_active_stage(0);
            show_toast(&w, "已卸载当前源文件（保留案件打开）", false);
        });
    }

    // Stage 02: 内存切换虚拟引导扇区（备份 DBR 重定位）
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_relocate_dbr(move |idx| {
            let Some(w) = weak.upgrade() else { return };
            let (case_dir, target_sector) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(vol) = &st.active_volume else { return };
                if idx < 0 || (idx as usize) >= vol.candidate_dbrs.len() {
                    return;
                }
                (
                    PathBuf::from(&meta.case_dir),
                    vol.candidate_dbrs[idx as usize].sector,
                )
            };

            match relocate_virtual_dbr(&case_dir, target_sector) {
                Ok((new_vol, new_files)) => {
                    let count = new_files.len();
                    let updated_meta = load_case_meta(&case_dir).ok();
                    let mut st = st_rc.lock().unwrap();
                    if let Some(m) = updated_meta {
                        st.active_case = Some(m);
                    }
                    st.active_volume = Some(new_vol);
                    st.all_files = new_files;
                    st.selected_file_id = None;
                    apply_loaded_case_ui(&w, &mut st);
                    w.set_active_stage(1);
                    show_toast(
                        &w,
                        &format!("已切换虚拟引导扇区至 #{target_sector}，检出 {count} 项文件"),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
        });
    }

    // Stage 03: 文件筛选变更
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_file_filter_changed(move || {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            rebuild_file_filter_options_and_list(&w, &mut st, false);
        });
    }

    // Stage 03: 点击文件行展示详情
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_file_row_clicked(move |id| {
            let Some(w) = weak.upgrade() else { return };
            let mut st = st_rc.lock().unwrap();
            st.selected_file_id = Some(id as usize);
            let entry = st.all_files.iter().find(|f| f.id == id as usize).cloned();
            sync_file_detail_ui(&w, entry.as_ref());
        });
    }

    // Stage 03: 三级打标即时写回 manifest.json 与审计日志
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_tag_changed(move |tag_idx| {
            let Some(w) = weak.upgrade() else { return };
            let new_tag = EvidenceTag::from_index(tag_idx.max(0) as usize);
            let mut st = st_rc.lock().unwrap();
            let Some(file_id) = st.selected_file_id else {
                return;
            };
            let Some(case_dir_str) = st.active_case.as_ref().map(|m| m.case_dir.clone()) else {
                return;
            };
            let actor = st
                .active_case
                .as_ref()
                .map(|m| m.actor.clone())
                .unwrap_or_default();
            let file_path = if let Some(entry) = st.all_files.iter_mut().find(|f| f.id == file_id) {
                entry.tag = new_tag;
                entry.path.clone()
            } else {
                return;
            };
            let case_dir = PathBuf::from(&case_dir_str);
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
            rebuild_file_filter_options_and_list(&w, &mut st, false);
            sync_audit_count_and_report_ui(&w, &st);
        });
    }

    // Stage 03: 导出文件副本至 exports/
    {
        let weak = win.as_weak();
        let st_rc = state.clone();
        win.on_export_copy_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let (case_dir, actor, src_path, bpb, entry) = {
                let st = st_rc.lock().unwrap();
                let Some(meta) = &st.active_case else { return };
                let Some(src) = &meta.source_image else { return };
                let Some(vol) = &st.active_volume else { return };
                let Some(bpb) = vol.bpb.clone() else { return };
                let Some(fid) = st.selected_file_id else { return };
                let Some(entry) = st.all_files.iter().find(|f| f.id == fid).cloned() else {
                    return;
                };
                (
                    PathBuf::from(&meta.case_dir),
                    meta.actor.clone(),
                    PathBuf::from(&src.path),
                    bpb,
                    entry,
                )
            };

            let res = open_image_stream(&src_path).and_then(|stream| {
                export_entry_copy(stream.as_ref(), &bpb, &entry, &case_dir, &actor)
            });

            match res {
                Ok(rec) => {
                    let mut st = st_rc.lock().unwrap();
                    if let Some(meta) = &mut st.active_case {
                        meta.exported_files.push(rec.clone());
                        let _ = save_case_meta(&case_dir, meta);
                    }
                    sync_audit_count_and_report_ui(&w, &st);
                    show_toast(
                        &w,
                        &format!("已提取只读副本至 {} (SHA-256: {}...)", rec.export_rel_path, &rec.sha256[..12]),
                        false,
                    );
                }
                Err(e) => show_toast(&w, &e, true),
            }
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
            match export_csv_manifest(&case_dir, &meta.case_name, &meta.actor, &st.all_files, None) {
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
            let md = generate_markdown_report(
                meta,
                st.active_volume.as_ref(),
                &st.all_files,
                &logs,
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
