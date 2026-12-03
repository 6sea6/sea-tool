use crate::async_search::format_utc_str_with_tz;
use crate::content_preview::{is_supported_image_prefix, try_decode_entry_image, try_decode_image_slice};
use crate::ui_support::graph_layout::{
    causal_kind_visuals, parse_sector_from_node_id, resolve_graph_node_meta,
};
use crate::ui_support::hex_rows::build_structured_hex_rows;
use crate::{
    entry_first_physical_sector, format_human_bytes, GraphNeighborUiItem, GraphQuickInspectState,
    KeyValueItem, MainWindow,
};
use sea_tool::case_sqlite::{read_entry_window, CaseSqliteStore};
use sea_tool::strings_ioc::{decode_bytes_with_encoding, extract_strings_window, TextEncoding};
use sea_tool::types::{
    decode_extents, EvidenceBookmark, EvidenceEdge, FindingRecord, FindingStatus,
    ForensicFileEntry, VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel, Weak,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};

#[derive(Clone, Debug, Default)]
pub(crate) struct GraphInspectNeighbor {
    pub(crate) edge_id: i32,
    pub(crate) direction_label: String,
    pub(crate) rel_label: String,
    pub(crate) tone: i32,
    pub(crate) peer_node_id: String,
    pub(crate) peer_kind_label: String,
    pub(crate) peer_title: String,
    pub(crate) rationale: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GraphQuickInspectData {
    pub(crate) has_node: bool,
    pub(crate) node_id: String,
    pub(crate) kind_code: i32,
    pub(crate) kind_label: String,
    pub(crate) title: String,
    pub(crate) subtitle: String,
    pub(crate) status_badge: String,
    pub(crate) status_tone: i32, // 0: teal/neutral, 1: verified/good, 2: warn/pending, 3: alert/excluded
    pub(crate) primary_anchor: String,
    pub(crate) sha256: String,
    pub(crate) alert_banner: String,
    pub(crate) narrative_title: String,
    pub(crate) narrative_body: String,
    pub(crate) excerpt_text: String,
    pub(crate) can_jump_primary: bool,
    pub(crate) jump_primary_label: String,
    pub(crate) file_id: i32,
    pub(crate) finding_id: i32,
    pub(crate) finding_status_code: i32,
    pub(crate) has_finding_anchor_jump: bool,
    pub(crate) carved_id: i32,
    pub(crate) jump_sector: Option<u64>,
    pub(crate) sector_label: String,
    pub(crate) kv_items: Vec<(String, String)>,
    pub(crate) neighbors: Vec<GraphInspectNeighbor>,
}

#[derive(Clone, Debug, Default)]
pub(crate) enum GraphPreviewSource {
    #[default]
    None,
    FileEntry(ForensicFileEntry),
    RawDiskRange {
        source_id: Option<String>,
        byte_offset: u64,
        byte_len: u64,
    },
}

pub(crate) fn parse_anchor_physical_offset(anchor: &str, sector_size: u64) -> Option<u64> {
    let trimmed = anchor.trim();
    if trimmed.is_empty() {
        return None;
    }
    let head = trimmed.split("..").next().unwrap_or(trimmed).trim();
    let lower = head.to_ascii_lowercase();
    if let Some(hex_body) = lower.strip_prefix("0x") {
        let hex_digits: String = hex_body
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if !hex_digits.is_empty() {
            return u64::from_str_radix(&hex_digits, 16).ok();
        }
    }
    for prefix in [
        "lba #", "lba#", "lba:", "sector:", "sector #", "sec #", "lba ",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let digits: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(sec) = digits.parse::<u64>() {
                return Some(sec.saturating_mul(sector_size.max(512)));
            }
        }
    }
    None
}

pub(crate) fn resolve_graph_quick_inspect(
    raw_node_id: &str,
    store: &CaseSqliteStore,
    edges: &[EvidenceEdge],
    bookmarks: &[EvidenceBookmark],
    findings: &[FindingRecord],
    sector_size: u64,
    tz_override_secs: Option<i32>,
) -> (GraphQuickInspectData, GraphPreviewSource) {
    let node_id = raw_node_id.trim().to_string();
    if node_id.is_empty() {
        return (GraphQuickInspectData::default(), GraphPreviewSource::None);
    }

    let bookmarks_map: HashMap<u64, &EvidenceBookmark> =
        bookmarks.iter().map(|b| (b.id, b)).collect();
    let findings_map: HashMap<u64, &FindingRecord> =
        findings.iter().map(|f| (f.id, f)).collect();
    let meta = resolve_graph_node_meta(&node_id, store, &bookmarks_map, &findings_map);

    let neighbors = edges
        .iter()
        .filter_map(|e| {
            let (direction_label, peer_id) = if e.from_node == node_id {
                ("→ 出边".to_string(), e.to_node.clone())
            } else if e.to_node == node_id {
                ("← 入边".to_string(), e.from_node.clone())
            } else {
                return None;
            };
            let peer_meta = resolve_graph_node_meta(&peer_id, store, &bookmarks_map, &findings_map);
            let (tone, rel_label) = causal_kind_visuals(e.kind);
            Some(GraphInspectNeighbor {
                edge_id: e.id as i32,
                direction_label,
                rel_label: rel_label.to_string(),
                tone,
                peer_node_id: peer_id,
                peer_kind_label: peer_meta.kind_label.to_string(),
                peer_title: peer_meta.title,
                rationale: e.rationale.clone(),
            })
        })
        .collect::<Vec<_>>();

    let mut data = GraphQuickInspectData {
        has_node: true,
        node_id: node_id.clone(),
        kind_code: meta.kind_code,
        kind_label: meta.kind_label.to_string(),
        title: meta.title.clone(),
        subtitle: meta.subtitle.clone(),
        status_tone: 0,
        file_id: -1,
        finding_id: -1,
        finding_status_code: -1,
        carved_id: -1,
        neighbors,
        ..GraphQuickInspectData::default()
    };
    let mut preview = GraphPreviewSource::None;

    let Some((raw_prefix, raw_rest)) = node_id.split_once(':') else {
        data.primary_anchor = node_id.clone();
        data.narrative_title = "线索节点说明".to_string();
        data.narrative_body = meta.detail_summary;
        return (data, preview);
    };
    let prefix = raw_prefix.trim().to_ascii_lowercase();
    let rest = raw_rest.trim();

    match prefix.as_str() {
        "file" => {
            if let Ok(fid) = rest.parse::<usize>() {
                if let Ok(Some(entry)) = store.get_file_by_id(fid) {
                    let first_sec = entry_first_physical_sector(&entry, sector_size);
                    let mut alerts = Vec::new();
                    if entry.sig_mismatch && !entry.sig_mismatch_detail.trim().is_empty() {
                        alerts.push(format!("扩展名伪装：{}", entry.sig_mismatch_detail.trim()));
                    }
                    if !entry.recoverability_note.trim().is_empty() {
                        alerts.push(entry.recoverability_note.trim().to_string());
                    }
                    if let Some(ts_anom) = entry.timestomp_anomaly.as_deref().filter(|s| !s.trim().is_empty()) {
                        alerts.push(format!("时间戳异常：{}", ts_anom.trim()));
                    }

                    data.status_badge = entry.status_label.clone();
                    data.status_tone = if !alerts.is_empty() || entry.is_deleted || entry.sig_mismatch {
                        2
                    } else {
                        1
                    };
                    data.primary_anchor = entry.path.clone();
                    data.sha256 = if entry.sha256 == "Pending" || entry.sha256 == "IndexSlackOnly" {
                        String::new()
                    } else {
                        entry.sha256.clone()
                    };
                    data.alert_banner = alerts.join("；");
                    data.can_jump_primary = true;
                    data.jump_primary_label = "定位至文件视图 →".to_string();
                    data.file_id = entry.id as i32;
                    data.jump_sector = first_sec;
                    data.sector_label = first_sec.map(|s| format!("LBA #{s}")).unwrap_or_default();

                    data.kv_items.push((
                        "大小与分区".to_string(),
                        format!(
                            "{} ({} B) · 分区 {} ({})",
                            format_human_bytes(entry.size),
                            entry.size,
                            entry.partition_index,
                            entry.fs_kind
                        ),
                    ));
                    data.kv_items
                        .push(("物理位置".to_string(), entry.physical_location.clone()));
                    data.kv_items.push((
                        "MAC 时间".to_string(),
                        format!(
                            "M {} / A {} / C {}",
                            format_utc_str_with_tz(&entry.mtime_utc, tz_override_secs),
                            format_utc_str_with_tz(&entry.atime_utc, tz_override_secs),
                            format_utc_str_with_tz(&entry.ctime_utc, tz_override_secs),
                        ),
                    ));
                    if !entry.header_magic_desc.is_empty() || !entry.header_hex_16.is_empty() {
                        data.kv_items.push((
                            "文件头签名".to_string(),
                            format!("{} | {}", entry.header_magic_desc, entry.header_hex_16),
                        ));
                    }
                    if let Some(md5) = entry.md5.as_deref().filter(|s| !s.is_empty()) {
                        data.kv_items.push(("MD5".to_string(), md5.to_string()));
                    }
                    if let Some(gps) = entry.exif_gps.as_deref().filter(|s| !s.is_empty()) {
                        data.kv_items.push(("EXIF GPS".to_string(), gps.to_string()));
                    }
                    if let Some(orig) = entry.recycle_orig_path.as_deref().filter(|s| !s.is_empty()) {
                        data.kv_items.push(("回收站原路径".to_string(), orig.to_string()));
                    }
                    if !entry.iocs.is_empty() {
                        let ioc_str = entry
                            .iocs
                            .iter()
                            .take(6)
                            .map(|c| format!("[{}] {}", c.category, c.value))
                            .collect::<Vec<_>>()
                            .join("；");
                        data.kv_items.push((
                            format!("IOC 线索 ({})", entry.iocs.len()),
                            ioc_str,
                        ));
                    }
                    for dm in entry.doc_metadata.iter().take(4) {
                        data.kv_items
                            .push((format!("文档·{}", dm.key), dm.value.clone()));
                    }

                    let anns = store.list_file_annotations(entry.id).unwrap_or_default();
                    if !anns.is_empty() {
                        data.narrative_title = format!("人工 / AI 研判批注 ({})", anns.len());
                        data.narrative_body = anns
                            .iter()
                            .rev()
                            .take(5)
                            .map(|a| format!("[{}] {} · {}: {}", a.tag.short_label(), a.actor, a.created_at_utc, a.note))
                            .collect::<Vec<_>>()
                            .join("\n");
                    } else if let Some(rel_f) = findings
                        .iter()
                        .find(|f| f.resolved_file_id == Some(entry.id))
                    {
                        data.narrative_title = format!("关联勘验结论 #{}", rel_f.id);
                        data.narrative_body = rel_f.reasoning.clone();
                        data.excerpt_text = rel_f.raw_excerpt.clone();
                    }
                    preview = GraphPreviewSource::FileEntry(entry);
                    return (data, preview);
                }

                // Cross-partition file referenced via a persisted FindingRecord
                if let Some(f) = findings
                    .iter()
                    .find(|f| f.resolved_file_id == Some(fid))
                {
                    let sec = f
                        .resolved_sector
                        .or_else(|| f.resolved_byte_offset.map(|off| off / sector_size.max(512)));
                    data.status_badge = "跨分区记录".to_string();
                    data.status_tone = 2;
                    data.primary_anchor = f.evidence_anchor.clone();
                    data.sha256 = f.anchor_sha256.clone().unwrap_or_default();
                    data.alert_banner =
                        "该文件属于当前未挂载分区，可通过物理扇区查看底层字节。".to_string();
                    data.narrative_title = format!("关联结论 #{} ({})", f.id, f.status.display_label());
                    data.narrative_body = f.reasoning.clone();
                    data.excerpt_text = f.raw_excerpt.clone();
                    data.jump_sector = sec;
                    data.sector_label = sec.map(|s| format!("LBA #{s}")).unwrap_or_default();
                    data.can_jump_primary = sec.is_some();
                    data.jump_primary_label = if sec.is_some() {
                        "定位关联扇区 →".to_string()
                    } else {
                        String::new()
                    };
                    if let Some(off) = f.resolved_byte_offset.or_else(|| sec.map(|s| s * sector_size.max(512))) {
                        preview = GraphPreviewSource::RawDiskRange {
                            source_id: Some(f.source_id.clone()),
                            byte_offset: off,
                            byte_len: sector_size.max(512),
                        };
                    }
                    return (data, preview);
                }
            }
            data.status_badge = "未解析文件".to_string();
            data.status_tone = 2;
            data.primary_anchor = node_id;
            data.narrative_title = "说明".to_string();
            data.narrative_body = meta.detail_summary;
        }
        "finding" => {
            if let Ok(fid) = rest.parse::<u64>() {
                if let Some(f) = findings_map.get(&fid) {
                    let (st_code, st_tone) = match f.status {
                        FindingStatus::Pending => (0, 2),
                        FindingStatus::Verified => (1, 1),
                        FindingStatus::Excluded => (2, 3),
                    };
                    data.finding_id = f.id as i32;
                    data.finding_status_code = st_code;
                    data.status_badge = f.status.display_label().to_string();
                    data.status_tone = st_tone;
                    data.primary_anchor = f.evidence_anchor.clone();
                    data.sha256 = f.anchor_sha256.clone().unwrap_or_default();
                    data.narrative_title = "推理依据".to_string();
                    data.narrative_body = if f.reviewer_note.trim().is_empty() {
                        f.reasoning.clone()
                    } else {
                        format!("{} \n[复核意见] {}", f.reasoning, f.reviewer_note)
                    };
                    data.excerpt_text = f.raw_excerpt.clone();
                    data.can_jump_primary = true;
                    data.jump_primary_label = "定位至证据篮 →".to_string();

                    let resolved_sec = f.resolved_sector.or_else(|| {
                        f.resolved_byte_offset
                            .or_else(|| parse_anchor_physical_offset(&f.evidence_anchor, sector_size))
                            .map(|off| off / sector_size.max(512))
                    });
                    data.jump_sector = resolved_sec;
                    data.sector_label = resolved_sec.map(|s| format!("LBA #{s}")).unwrap_or_default();

                    if let Some(ref_fid) = f.resolved_file_id {
                        if let Ok(Some(entry)) = store.get_file_by_id(ref_fid) {
                            data.file_id = entry.id as i32;
                            data.has_finding_anchor_jump = true;
                            if data.sha256.is_empty() && entry.sha256 != "Pending" {
                                data.sha256 = entry.sha256.clone();
                            }
                            if data.jump_sector.is_none() {
                                data.jump_sector = entry_first_physical_sector(&entry, sector_size);
                                data.sector_label = data
                                    .jump_sector
                                    .map(|s| format!("LBA #{s}"))
                                    .unwrap_or_default();
                            }
                            preview = GraphPreviewSource::FileEntry(entry);
                        }
                    }
                    if matches!(preview, GraphPreviewSource::None) {
                        if let Some(off) = f
                            .resolved_byte_offset
                            .or_else(|| resolved_sec.map(|s| s.saturating_mul(sector_size.max(512))))
                        {
                            data.has_finding_anchor_jump = true;
                            preview = GraphPreviewSource::RawDiskRange {
                                source_id: Some(f.source_id.clone()),
                                byte_offset: off,
                                byte_len: sector_size.max(512),
                            };
                        } else if let Ok(Some(entry)) = store.find_file_by_anchor_path(&f.evidence_anchor) {
                            data.file_id = entry.id as i32;
                            data.has_finding_anchor_jump = true;
                            preview = GraphPreviewSource::FileEntry(entry);
                        }
                    } else if data.jump_sector.is_some() || data.file_id >= 0 {
                        data.has_finding_anchor_jump = true;
                    }

                    data.kv_items
                        .push(("线索分类".to_string(), f.category.as_str().to_string()));
                    data.kv_items.push((
                        "提交来源".to_string(),
                        format!("{} · {}", f.verification_source, f.actor),
                    ));
                    data.kv_items
                        .push(("记录时间".to_string(), f.created_at_utc.clone()));
                    if !f.reviewer_note.trim().is_empty() {
                        data.kv_items
                            .push(("复核意见".to_string(), f.reviewer_note.clone()));
                    }
                    return (data, preview);
                }
            }
            data.status_badge = "未找到结论".to_string();
            data.status_tone = 2;
            data.primary_anchor = node_id;
        }
        "bm" => {
            if let Ok(bid) = rest.parse::<u64>() {
                if let Some(bm) = bookmarks_map.get(&bid) {
                    data.status_badge = "物理锚点".to_string();
                    data.status_tone = 1;
                    data.primary_anchor = format!(
                        "LBA #{} · 0x{:08X} ({} B)",
                        bm.anchor.start_sector, bm.anchor.byte_offset, bm.anchor.byte_len
                    );
                    data.sha256 = bm.anchor.region_sha256.clone();
                    data.jump_sector = Some(bm.anchor.start_sector);
                    data.sector_label = format!("LBA #{}", bm.anchor.start_sector);
                    data.can_jump_primary = true;
                    data.jump_primary_label = "定位至扇区工作台 →".to_string();
                    data.narrative_title = "书签说明".to_string();
                    data.narrative_body = if bm.note.trim().is_empty() {
                        format!("由 {} 于 {} 锚定", bm.actor, bm.created_at_utc)
                    } else {
                        bm.note.clone()
                    };
                    data.kv_items
                        .push(("标记者".to_string(), format!("{} · {}", bm.actor, bm.created_at_utc)));
                    if let Some(fid) = bm.file_id {
                        data.kv_items
                            .push(("关联文件".to_string(), format!("file:{fid}")));
                        if let Ok(Some(entry)) = store.get_file_by_id(fid) {
                            data.file_id = entry.id as i32;
                        }
                    }
                    if let Some(cid) = bm.carved_hit_id {
                        data.kv_items
                            .push(("关联雕复".to_string(), format!("carved:{cid}")));
                        data.carved_id = cid as i32;
                    }
                    preview = GraphPreviewSource::RawDiskRange {
                        source_id: Some(bm.source_id.clone()),
                        byte_offset: bm.anchor.byte_offset,
                        byte_len: bm.anchor.byte_len.clamp(512, 4096),
                    };
                    return (data, preview);
                }
            }
            data.status_badge = "未知书签".to_string();
            data.status_tone = 2;
            data.primary_anchor = node_id;
        }
        "carved" => {
            if let Ok(cid) = rest.parse::<u64>() {
                if let Ok(Some(hit)) = store.get_carved_hit_by_id(cid) {
                    data.carved_id = hit.id as i32;
                    data.status_badge = hit.completeness.clone();
                    data.status_tone = if hit.completeness == "Complete" { 1 } else { 2 };
                    data.primary_anchor = format!(
                        "LBA #{} · 0x{:08X} ({})",
                        hit.sector,
                        hit.disk_offset,
                        format_human_bytes(hit.estimated_size)
                    );
                    data.sha256 = hit.sha256.clone().unwrap_or_default();
                    data.jump_sector = Some(hit.sector);
                    data.sector_label = format!("LBA #{}", hit.sector);
                    data.can_jump_primary = true;
                    data.jump_primary_label = "定位至雕复视图 →".to_string();
                    data.narrative_title = "雕复探测说明".to_string();
                    data.narrative_body = hit.note.clone();
                    data.kv_items
                        .push(("签名类型".to_string(), hit.signature_kind.clone()));
                    data.kv_items.push((
                        "估算大小".to_string(),
                        format!("{} ({} B)", format_human_bytes(hit.estimated_size), hit.estimated_size),
                    ));
                    data.kv_items.push((
                        "物理范围".to_string(),
                        format!("LBA #{} (0x{:08X})", hit.sector, hit.disk_offset),
                    ));
                    preview = GraphPreviewSource::RawDiskRange {
                        source_id: Some(hit.source_id.clone()),
                        byte_offset: hit.disk_offset,
                        byte_len: hit.estimated_size.clamp(512, 16 * 1024 * 1024),
                    };
                    return (data, preview);
                }
            }
            data.status_badge = "未知雕复".to_string();
            data.status_tone = 2;
            data.primary_anchor = node_id;
        }
        "sector" | "lba" | "offset" => {
            if let Some(sec) = parse_sector_from_node_id(&node_id, sector_size) {
                let off = if prefix == "offset" {
                    parse_anchor_physical_offset(rest, sector_size)
                        .unwrap_or_else(|| sec.saturating_mul(sector_size.max(512)))
                } else {
                    sec.saturating_mul(sector_size.max(512))
                };
                data.status_badge = "物理位置".to_string();
                data.status_tone = 0;
                data.primary_anchor = format!("LBA #{sec} · 0x{off:08X}");
                data.jump_sector = Some(sec);
                data.sector_label = format!("LBA #{sec}");
                data.can_jump_primary = true;
                data.jump_primary_label = "定位至扇区工作台 →".to_string();
                data.narrative_title = "磁盘扇区信息".to_string();
                data.narrative_body = format!("物理扇区 LBA #{sec}（字节偏移 0x{off:08X}）");
                preview = GraphPreviewSource::RawDiskRange {
                    source_id: None,
                    byte_offset: off,
                    byte_len: sector_size.max(512),
                };
            } else {
                data.primary_anchor = node_id;
            }
        }
        _ => {
            data.primary_anchor = node_id;
            data.narrative_title = "节点摘要".to_string();
            data.narrative_body = meta.detail_summary;
        }
    }

    (data, preview)
}

impl GraphQuickInspectData {
    pub(crate) fn apply_static_ui(&self, win: &MainWindow) {
        win.set_graph_inspect_state(GraphQuickInspectState {
            has_node: self.has_node,
            node_id: SharedString::from(&self.node_id),
            kind_code: self.kind_code,
            kind_label: SharedString::from(&self.kind_label),
            title: SharedString::from(&self.title),
            subtitle: SharedString::from(&self.subtitle),
            status_badge: SharedString::from(&self.status_badge),
            status_tone: self.status_tone,
            primary_anchor: SharedString::from(&self.primary_anchor),
            sha256: SharedString::from(&self.sha256),
            alert_banner: SharedString::from(&self.alert_banner),
            narrative_title: SharedString::from(&self.narrative_title),
            narrative_body: SharedString::from(&self.narrative_body),
            excerpt_text: SharedString::from(&self.excerpt_text),
            can_jump_primary: self.can_jump_primary,
            jump_primary_label: SharedString::from(&self.jump_primary_label),
            file_id: self.file_id,
            finding_id: self.finding_id,
            finding_status_code: self.finding_status_code,
            has_finding_anchor_jump: self.has_finding_anchor_jump,
            carved_id: self.carved_id,
            has_sector_jump: self.jump_sector.is_some(),
            sector_label: SharedString::from(&self.sector_label),
        });
        let kv_rows: Vec<KeyValueItem> = self
            .kv_items
            .iter()
            .map(|(k, v)| KeyValueItem {
                key: SharedString::from(k),
                value: SharedString::from(v),
            })
            .collect();
        win.set_graph_inspect_kv(ModelRc::new(VecModel::from(kv_rows)));

        let nb_rows: Vec<GraphNeighborUiItem> = self
            .neighbors
            .iter()
            .map(|n| GraphNeighborUiItem {
                edge_id: n.edge_id,
                direction_label: SharedString::from(&n.direction_label),
                rel_label: SharedString::from(&n.rel_label),
                tone: n.tone,
                peer_node_id: SharedString::from(&n.peer_node_id),
                peer_kind_label: SharedString::from(&n.peer_kind_label),
                peer_title: SharedString::from(&n.peer_title),
                rationale: SharedString::from(&n.rationale),
            })
            .collect();
        win.set_graph_inspect_neighbors(ModelRc::new(VecModel::from(nb_rows)));
    }
}

pub(crate) fn clear_graph_quick_inspect_ui(win: &MainWindow) {
    GraphQuickInspectData::default().apply_static_ui(win);
    win.set_graph_inspect_image(Image::default());
    win.set_graph_inspect_strings(SharedString::from(""));
    win.set_graph_inspect_preview_note(SharedString::from(""));
    win.set_graph_inspect_hex_rows(ModelRc::new(VecModel::default()));
}

static GRAPH_PREVIEW_GEN: AtomicU64 = AtomicU64::new(0);

struct GraphPreviewRequest {
    generation: u64,
    window: Weak<MainWindow>,
    source: GraphPreviewSource,
    device: Option<Arc<dyn VirtualBlockDevice>>,
    encoding: TextEncoding,
}

struct GraphPreviewPayload {
    image: Option<image::RgbaImage>,
    strings_text: String,
    preview_note: String,
    hex_bytes: Vec<u8>,
    base_offset: u64,
}

fn read_graph_preview_payload(
    source: &GraphPreviewSource,
    device: Option<&dyn VirtualBlockDevice>,
    encoding: TextEncoding,
) -> GraphPreviewPayload {
    match source {
        GraphPreviewSource::None => GraphPreviewPayload {
            image: None,
            strings_text: String::new(),
            preview_note: String::new(),
            hex_bytes: Vec::new(),
            base_offset: 0,
        },
        GraphPreviewSource::FileEntry(entry) => {
            if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: String::new(),
                    preview_note: "仅恢复到目录记录，无数据区可预览。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: 0,
                };
            }
            if entry.size == 0 {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: String::new(),
                    preview_note: "文件为空（0 B）。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: 0,
                };
            }
            if entry.recoverability_state == "Overwritten" {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: String::new(),
                    preview_note: "原文件已被覆盖，无法预览数据。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: 0,
                };
            }
            let Some(dev) = device else {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: entry.strings_preview.clone(),
                    preview_note: "只读镜像句柄未就绪，仅展示索引元数据。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: 0,
                };
            };
            let prefix = match read_entry_window(dev, entry, 0, 8192) {
                Ok(b) => b,
                Err(e) => {
                    return GraphPreviewPayload {
                        image: None,
                        strings_text: entry.strings_preview.clone(),
                        preview_note: e,
                        hex_bytes: Vec::new(),
                        base_offset: 0,
                    };
                }
            };
            let hex_bytes = prefix[..prefix.len().min(256)].to_vec();
            let base_offset = decode_extents(&entry.extent_blob)
                .ok()
                .into_iter()
                .flatten()
                .find(|(_, disk_off, _)| *disk_off != SPARSE_EXTENT_DISK_OFFSET)
                .map(|(_, disk_off, _)| disk_off)
                .unwrap_or(0);

            if let Some(img_res) = try_decode_entry_image(entry, dev, &prefix) {
                return match img_res {
                    Ok(rgba) => GraphPreviewPayload {
                        image: Some(rgba),
                        strings_text: String::new(),
                        preview_note: format!("图片只读内嵌预览 ({})", format_human_bytes(entry.size)),
                        hex_bytes,
                        base_offset,
                    },
                    Err(e) => {
                        let (s, _) = extract_strings_window(&prefix);
                        GraphPreviewPayload {
                            image: None,
                            strings_text: s,
                            preview_note: e,
                            hex_bytes,
                            base_offset,
                        }
                    }
                };
            }

            let ext = entry.extension.trim_start_matches('.').to_ascii_lowercase();
            let is_doc = entry.header_hex_16.starts_with("D0 CF 11 E0")
                || (matches!(ext.as_str(), "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "tmp")
                    && entry.header_hex_16.starts_with("50 4B 03 04"));
            if is_doc && entry.has_visible_strings && !entry.strings_preview.trim().is_empty() {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: entry.strings_preview.clone(),
                    preview_note: "文档提取文本摘录".to_string(),
                    hex_bytes,
                    base_offset,
                };
            }
            let (decoded, enc_used) = if encoding != TextEncoding::Auto {
                let (txt, _) = decode_bytes_with_encoding(&prefix, encoding);
                (txt, "手动编码")
            } else if let Some((enc, skip)) = encoding_rs::Encoding::for_bom(&prefix) {
                (
                    enc.decode_without_bom_handling(&prefix[skip..]).0.into_owned(),
                    "BOM 自动识别",
                )
            } else if let Ok(txt) = std::str::from_utf8(&prefix) {
                (txt.to_owned(), "UTF-8")
            } else {
                let (s, has_s) = extract_strings_window(&prefix);
                if has_s {
                    (s, "可见字符串提取")
                } else {
                    (String::new(), "二进制内容")
                }
            };
            let is_binary_noise = decoded
                .chars()
                .take(512)
                .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                .count()
                > 8;
            let strings_text = if is_binary_noise {
                let (s, _) = extract_strings_window(&prefix);
                s
            } else {
                decoded
            };
            let preview_note = if strings_text.trim().is_empty() {
                "二进制文件（请切换至「十六进制」或点击「打开文件」）".to_string()
            } else {
                format!("{enc_used} · 首 {} B", prefix.len())
            };
            GraphPreviewPayload {
                image: None,
                strings_text,
                preview_note,
                hex_bytes,
                base_offset,
            }
        }
        GraphPreviewSource::RawDiskRange {
            byte_offset,
            byte_len,
            ..
        } => {
            let Some(dev) = device else {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: String::new(),
                    preview_note: "只读镜像句柄未就绪，无法读取物理扇区数据。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: *byte_offset,
                };
            };
            let avail = dev.logical_size().saturating_sub(*byte_offset);
            let win_len = (*byte_len).clamp(512, 4096).min(avail) as usize;
            if win_len == 0 {
                return GraphPreviewPayload {
                    image: None,
                    strings_text: String::new(),
                    preview_note: "物理偏移超出镜像范围。".to_string(),
                    hex_bytes: Vec::new(),
                    base_offset: *byte_offset,
                };
            }
            let mut buf = vec![0u8; win_len];
            let n = match dev.read_at(*byte_offset, &mut buf) {
                Ok(n) => n,
                Err(e) => {
                    return GraphPreviewPayload {
                        image: None,
                        strings_text: String::new(),
                        preview_note: format!("读取扇区失败: {e}"),
                        hex_bytes: Vec::new(),
                        base_offset: *byte_offset,
                    };
                }
            };
            buf.truncate(n);
            let hex_bytes = buf[..buf.len().min(256)].to_vec();

            if *byte_len <= 16 * 1024 * 1024 && is_supported_image_prefix(&buf) {
                let full_len = (*byte_len).min(avail) as usize;
                let mut img_buf = if full_len <= buf.len() {
                    buf[..full_len].to_vec()
                } else {
                    let mut all = vec![0u8; full_len];
                    let rn = dev.read_at(*byte_offset, &mut all).unwrap_or(0);
                    all.truncate(rn);
                    all
                };
                if let Some(Ok(rgba)) = try_decode_image_slice(std::mem::take(&mut img_buf)) {
                    return GraphPreviewPayload {
                        image: Some(rgba),
                        strings_text: String::new(),
                        preview_note: format!("物理区图片预览 (0x{:08X})", byte_offset),
                        hex_bytes,
                        base_offset: *byte_offset,
                    };
                }
            }

            let (s, has_s) = extract_strings_window(&buf);
            let preview_note = if has_s {
                format!("物理偏移 0x{:08X} 可见字符串 ({} B)", byte_offset, buf.len())
            } else {
                format!("物理偏移 0x{:08X} 首 {} B 原始数据", byte_offset, buf.len())
            };
            GraphPreviewPayload {
                image: None,
                strings_text: if has_s { s } else { String::new() },
                preview_note,
                hex_bytes,
                base_offset: *byte_offset,
            }
        }
    }
}

pub(crate) fn request_graph_node_preview(
    window: &MainWindow,
    source: GraphPreviewSource,
    device: Option<Arc<dyn VirtualBlockDevice>>,
    encoding: TextEncoding,
) {
    let generation = GRAPH_PREVIEW_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    window.set_graph_inspect_image(Image::default());
    window.set_graph_inspect_strings(SharedString::from(""));
    window.set_graph_inspect_hex_rows(ModelRc::new(VecModel::default()));

    if matches!(source, GraphPreviewSource::None) {
        window.set_graph_inspect_preview_note(SharedString::from(""));
        return;
    }
    window.set_graph_inspect_preview_note(SharedString::from("正在读取底层只读预览…"));

    static WORKER: OnceLock<mpsc::Sender<GraphPreviewRequest>> = OnceLock::new();
    let sender = WORKER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<GraphPreviewRequest>();
        std::thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                if GRAPH_PREVIEW_GEN.load(Ordering::Relaxed) != req.generation {
                    continue;
                }
                let payload =
                    read_graph_preview_payload(&req.source, req.device.as_deref(), req.encoding);
                if GRAPH_PREVIEW_GEN.load(Ordering::Relaxed) != req.generation {
                    continue;
                }
                let gen = req.generation;
                let _ = req.window.upgrade_in_event_loop(move |ui| {
                    if GRAPH_PREVIEW_GEN.load(Ordering::Relaxed) != gen {
                        return;
                    }
                    if let Some(rgba) = payload.image {
                        let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                            rgba.as_raw(),
                            rgba.width(),
                            rgba.height(),
                        );
                        ui.set_graph_inspect_image(Image::from_rgba8(buf));
                    } else {
                        ui.set_graph_inspect_image(Image::default());
                    }
                    ui.set_graph_inspect_strings(SharedString::from(&payload.strings_text));
                    ui.set_graph_inspect_preview_note(SharedString::from(&payload.preview_note));
                    let hex_rows = build_structured_hex_rows(
                        &payload.hex_bytes,
                        payload.base_offset,
                        None,
                        256,
                    );
                    ui.set_graph_inspect_hex_rows(ModelRc::new(VecModel::from(hex_rows)));
                });
            }
        });
        tx
    });

    if sender
        .send(GraphPreviewRequest {
            generation,
            window: window.as_weak(),
            source,
            device,
            encoding,
        })
        .is_err()
    {
        window.set_graph_inspect_preview_note(SharedString::from("无法启动图谱只读预览工作线程。"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_tool::case_sqlite::NewFindingDraft;
    use sea_tool::evidence_graph::capture_sector_anchor;
    use sea_tool::types::{
        CausalEdgeKind, ContainerInfo, EvidenceTag, FindingCategory, IocClue,
    };

    struct TestMemDev {
        data: Vec<u8>,
        info: ContainerInfo,
    }

    impl TestMemDev {
        fn new(data: Vec<u8>, sector_size: u32) -> Self {
            let logical_size = data.len() as u64;
            Self {
                data,
                info: ContainerInfo {
                    format_name: "RAW".to_string(),
                    logical_size,
                    logical_sector_size: sector_size,
                    ..Default::default()
                },
            }
        }
    }

    impl VirtualBlockDevice for TestMemDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }

        fn sector_size(&self) -> u32 {
            self.info.logical_sector_size
        }

        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let avail = (self.data.len() - off).min(buf.len());
            buf[..avail].copy_from_slice(&self.data[off..off + avail]);
            Ok(avail)
        }
    }

    #[test]
    fn resolves_rich_metadata_and_neighbors_for_all_graph_node_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let store = CaseSqliteStore::open_or_create(dir.path()).unwrap();

        let file_entry = ForensicFileEntry {
            id: 10,
            path: "/Users/Alice/secret.txt".to_string(),
            parent_dir: "/Users/Alice".to_string(),
            name: "secret.txt".to_string(),
            extension: ".txt".to_string(),
            size: 128,
            mtime_utc: "2026-11-24 10:00:00".to_string(),
            atime_utc: "2026-11-24 10:01:00".to_string(),
            ctime_utc: "2026-11-24 09:59:00".to_string(),
            status_label: "正常".to_string(),
            physical_location: "LBA #2048".to_string(),
            header_hex_16: "53 45 43 52".to_string(),
            header_magic_desc: "ASCII Text".to_string(),
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            iocs: vec![IocClue {
                category: "IP".to_string(),
                value: "198.51.100.42".to_string(),
            }],
            partition_index: 1,
            fs_kind: "NTFS".to_string(),
            first_sector: Some(2048),
            recoverability_state: "Intact".to_string(),
            ..ForensicFileEntry::default()
        };
        store.insert_files_batch(&[file_entry]).unwrap();

        let mut disk = vec![0u8; 4096];
        disk[2048..2060].copy_from_slice(b"HELLO_ANCHOR");
        let dev = TestMemDev::new(disk, 512);
        let anchor = capture_sector_anchor(&dev, Some(1), 2048, 512).unwrap();
        let bm = store
            .insert_bookmark(
                Some(10),
                None,
                EvidenceTag::Bookmark,
                "Secret Header",
                "Anchor around secret",
                &anchor,
                "analyst",
            )
            .unwrap();

        let finding = store
            .insert_finding(&NewFindingDraft {
                case_id: "c1".to_string(),
                source_id: "src-001".to_string(),
                title: "外联配置线索".to_string(),
                category: FindingCategory::EvidenceFile,
                evidence_anchor: "/Users/Alice/secret.txt".to_string(),
                anchor_kind: "file".to_string(),
                resolved_file_id: Some(10),
                resolved_byte_offset: Some(2048),
                resolved_sector: Some(4),
                anchor_sha256: Some("bbbb".repeat(16)),
                raw_excerpt: "198.51.100.42".to_string(),
                reasoning: "文件含外部 IP 线索".to_string(),
                verification_source: "MCP".to_string(),
                actor: "mcp".to_string(),
            })
            .unwrap();

        let edge = store
            .insert_edge(
                &format!("bm:{}", bm.id),
                "file:10",
                CausalEdgeKind::Corroborates,
                "书签印证涉案文件",
            )
            .unwrap();
        let edge2 = store
            .insert_edge(
                "file:10",
                &format!("finding:{}", finding.id),
                CausalEdgeKind::DerivedFrom,
                "从文件提炼结论",
            )
            .unwrap();

        let edges = vec![edge, edge2];
        let bookmarks = vec![bm.clone()];
        let findings = vec![finding.clone()];

        let (file_info, file_src) = resolve_graph_quick_inspect(
            "file:10",
            &store,
            &edges,
            &bookmarks,
            &findings,
            512,
            None,
        );
        assert!(file_info.has_node);
        assert_eq!(file_info.file_id, 10);
        assert_eq!(file_info.jump_sector, Some(2048));
        assert_eq!(file_info.neighbors.len(), 2);
        assert!(matches!(file_src, GraphPreviewSource::FileEntry(_)));

        let (finding_info, finding_src) = resolve_graph_quick_inspect(
            &format!("finding:{}", finding.id),
            &store,
            &edges,
            &bookmarks,
            &findings,
            512,
            None,
        );
        assert_eq!(finding_info.finding_id, finding.id as i32);
        assert_eq!(finding_info.finding_status_code, 0);
        assert!(finding_info.has_finding_anchor_jump);
        assert_eq!(finding_info.file_id, 10);
        assert_eq!(finding_info.narrative_body, "文件含外部 IP 线索");
        assert!(matches!(finding_src, GraphPreviewSource::FileEntry(_)));

        let (bm_info, bm_src) = resolve_graph_quick_inspect(
            &format!("bm:{}", bm.id),
            &store,
            &edges,
            &bookmarks,
            &findings,
            512,
            None,
        );
        assert_eq!(bm_info.jump_sector, Some(anchor.start_sector));
        assert!(matches!(bm_src, GraphPreviewSource::RawDiskRange { .. }));

        let (sec_info, sec_src) = resolve_graph_quick_inspect(
            "sector:16",
            &store,
            &edges,
            &bookmarks,
            &findings,
            512,
            None,
        );
        assert_eq!(sec_info.jump_sector, Some(16));
        assert!(sec_info.can_jump_primary);
        assert!(matches!(
            sec_src,
            GraphPreviewSource::RawDiskRange {
                byte_offset: 8192,
                byte_len: 512,
                ..
            }
        ));
    }
}
