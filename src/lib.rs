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
use crate::block_dev::{open_image_device, DeviceAsImageStream, ShardedLruCache};
use crate::case_sqlite::{
    query_anchor_id_on_conn, query_files_count_on_conn, query_files_page_on_conn, CaseSqliteStore,
    FileQueryFilter,
};
use crate::case_store::{
    check_physical_isolation, load_case_meta, save_case_meta, SourceEvidenceMeta,
};
use crate::container_scan::{scan_container_bytes, ZipBombLimits};
use crate::fs_scanner::{
    probe_tsk_status, read_entry_bytes_via_device, scan_all_partitions_with_tz,
    scan_partition_with_tz, FsScanOutput,
};
use crate::hasher::stream_hash_file;
use crate::parsers::evtx_parser::parse_evtx_bytes;
use crate::parsers::reg_hive::parse_registry_hive;
use crate::pipeline::{run_single_pass_pipeline, ChunkFrame, PipelineConfig};
use crate::rules_engine::RulesEngine;
use crate::sector_probe::probe_volume_with_candidates;
use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, is_noise_namespace_url,
};
use crate::timeline::{
    build_super_timeline, detect_timeline_bursts, parse_timestamp_utc_millis,
};
use crate::types::{
    ContainerInfo, ExtentMap, ForensicFileEntry, IocClue, IocHitRecord, IocScope,
    KeyValuePair, TimelineEvent, TimelineSource, TimezoneConfig, VirtualBlockDevice,
    VolumeAnalysis,
};
use roaring::RoaringTreemap;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};

const CACHE_PAGE_SIZE: usize = 4096;
const MAX_CACHED_NONZERO_PAGES: usize = 8192; // 32 MiB bounded cap
const MAX_RAW_STREAM_IOCS: usize = 50_000;
const MAX_DEEP_INSPECT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const LARGE_DISK_HASH_DEFER_THRESHOLD: u64 = 2 * 1024 * 1024 * 1024;
const LARGE_FILE_HASH_DEFER_BYTES: u64 = 128 * 1024 * 1024;

pub const UI_PAGE_ROWS: usize = 128;
pub const UI_PAGE_LRU_CAP: usize = 24;
pub const UI_ANCHOR_STRIDE: usize = 8192;

#[inline]
fn is_all_zero_4k(slice: &[u8]) -> bool {
    slice
        .chunks_exact(8)
        .all(|c| u64::from_ne_bytes(c.try_into().unwrap()) == 0)
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Bounded single-pass 4 KiB page cache + zero-page tracker eliminating redundant disk I/O
/// between `run_single_pass_pipeline`, `probe_volume`, FS scan, container scan, and carving.
struct SinglePassPageCache {
    scanned_ranges: Mutex<Vec<(u64, u64)>>,
    non_zero_pages: Mutex<RoaringTreemap>,
    cached_pages: ShardedLruCache<u64, Arc<[u8; CACHE_PAGE_SIZE]>>,
}

impl SinglePassPageCache {
    fn new() -> Self {
        Self {
            scanned_ranges: Mutex::new(Vec::new()),
            non_zero_pages: Mutex::new(RoaringTreemap::new()),
            cached_pages: ShardedLruCache::new(MAX_CACHED_NONZERO_PAGES),
        }
    }

    fn ingest_frame(&self, frame: &ChunkFrame) {
        let s = frame.core_start_offset;
        let e = frame.core_end_offset;
        if e <= s {
            return;
        }
        let core = frame.core_slice();
        let first_page = s.div_ceil(CACHE_PAGE_SIZE as u64);
        let end_page = e / CACHE_PAGE_SIZE as u64;
        let mut nz_pages = Vec::new();

        for page_idx in first_page..end_page {
            let page_byte = page_idx * CACHE_PAGE_SIZE as u64;
            let local_off = (page_byte - s) as usize;
            if local_off + CACHE_PAGE_SIZE > core.len() {
                break;
            }
            let slice = &core[local_off..local_off + CACHE_PAGE_SIZE];
            if !is_all_zero_4k(slice) {
                nz_pages.push(page_idx);
                let mut arr = [0u8; CACHE_PAGE_SIZE];
                arr.copy_from_slice(slice);
                self.cached_pages.put(page_idx, Arc::new(arr));
            }
        }

        if !nz_pages.is_empty() {
            let mut nz = self.non_zero_pages.lock().unwrap();
            for p in nz_pages {
                nz.insert(p);
            }
        }

        let mut ranges = self.scanned_ranges.lock().unwrap();
        if let Some(last) = ranges.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                return;
            }
        }
        ranges.push((s, e));
        ranges.sort_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (rs, re) in ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if rs <= last.1 {
                    last.1 = last.1.max(re);
                    continue;
                }
            }
            merged.push((rs, re));
        }
        *ranges = merged;
    }

    fn is_byte_range_scanned(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return true;
        }
        let ranges = self.scanned_ranges.lock().unwrap();
        let idx = ranges.partition_point(|r| r.0 <= start);
        if let Some(prev) = idx.checked_sub(1).and_then(|i| ranges.get(i)) {
            start >= prev.0 && end <= prev.1
        } else {
            false
        }
    }

    fn is_page_scanned(&self, page_idx: u64) -> bool {
        let start = page_idx * CACHE_PAGE_SIZE as u64;
        let end = start + CACHE_PAGE_SIZE as u64;
        self.is_byte_range_scanned(start, end)
    }

    fn is_range_provably_zero(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let first_page = offset / CACHE_PAGE_SIZE as u64;
        let last_page = offset.saturating_add(len - 1) / CACHE_PAGE_SIZE as u64;
        let cov_start = first_page * CACHE_PAGE_SIZE as u64;
        let cov_end = (last_page + 1) * CACHE_PAGE_SIZE as u64;
        if !self.is_byte_range_scanned(cov_start, cov_end) {
            return false;
        }
        let nz = self.non_zero_pages.lock().unwrap();
        let mut it = nz.iter();
        it.advance_to(first_page);
        !matches!(it.next(), Some(hit) if hit <= last_page)
    }

    fn is_page_provably_zero(&self, page_idx: u64) -> bool {
        if !self.is_page_scanned(page_idx) {
            return false;
        }
        !self.non_zero_pages.lock().unwrap().contains(page_idx)
    }
}

/// Read-through `VirtualBlockDevice` wrapper backed by `SinglePassPageCache`.
struct SinglePassCachedDevice {
    inner: Arc<dyn VirtualBlockDevice>,
    cache: Arc<SinglePassPageCache>,
}

impl SinglePassCachedDevice {
    fn new(inner: Arc<dyn VirtualBlockDevice>, cache: Arc<SinglePassPageCache>) -> Self {
        Self { inner, cache }
    }
}

impl VirtualBlockDevice for SinglePassCachedDevice {
    fn logical_size(&self) -> u64 {
        self.inner.logical_size()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn container_info(&self) -> &ContainerInfo {
        self.inner.container_info()
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        self.inner.extent_map()
    }

    fn is_zero_range(&self, offset: u64, len: u64) -> bool {
        self.inner.is_zero_range(offset, len) || self.cache.is_range_provably_zero(offset, len)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let total = self.inner.logical_size();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min((total - offset) as usize);
        if self.is_zero_range(offset, to_read as u64) {
            buf[..to_read].fill(0);
            return Ok(to_read);
        }

        let mut pos = 0usize;
        let mut pending_miss: Option<(usize, u64, usize)> = None;

        while pos < to_read {
            let cur_off = offset + pos as u64;
            let page_idx = cur_off / CACHE_PAGE_SIZE as u64;
            let in_page = (cur_off % CACHE_PAGE_SIZE as u64) as usize;
            let take = (CACHE_PAGE_SIZE - in_page).min(to_read - pos);

            if self.cache.is_page_provably_zero(page_idx) {
                if let Some((m_dst, m_off, m_len)) = pending_miss.take() {
                    let n = self.inner.read_at(m_off, &mut buf[m_dst..m_dst + m_len])?;
                    if n < m_len {
                        return Ok(m_dst + n);
                    }
                }
                buf[pos..pos + take].fill(0);
            } else if let Some(page_arc) = self.cache.cached_pages.get(&page_idx) {
                if let Some((m_dst, m_off, m_len)) = pending_miss.take() {
                    let n = self.inner.read_at(m_off, &mut buf[m_dst..m_dst + m_len])?;
                    if n < m_len {
                        return Ok(m_dst + n);
                    }
                }
                buf[pos..pos + take].copy_from_slice(&page_arc[in_page..in_page + take]);
            } else {
                match &mut pending_miss {
                    Some((_, _, m_len)) => {
                        *m_len += take;
                    }
                    None => {
                        pending_miss = Some((pos, cur_off, take));
                    }
                }
            }
            pos += take;
        }

        if let Some((m_dst, m_off, m_len)) = pending_miss {
            let n = self.inner.read_at(m_off, &mut buf[m_dst..m_dst + m_len])?;
            return Ok(m_dst + n);
        }

        Ok(to_read)
    }
}

fn classify_clue_scope(category: &str, value: &str) -> IocScope {
    if category == "IP" {
        let host = value
            .trim()
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(value)
            .split(':')
            .next()
            .unwrap_or(value);
        if let Ok(ip) = host.parse::<IpAddr>() {
            let non_pub = match ip {
                IpAddr::V4(v4) => {
                    let [a, b, ..] = v4.octets();
                    a == 10
                        || (a == 172 && (16..=31).contains(&b))
                        || (a == 192 && b == 168)
                        || (a == 169 && b == 254)
                        || a == 127
                        || a == 0
                        || (a == 100 && (64..=127).contains(&b))
                        || a >= 224
                }
                IpAddr::V6(v6) => {
                    v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.is_multicast()
                        || v6.is_unique_local()
                        || v6.is_unicast_link_local()
                        || v6
                            .to_ipv4_mapped()
                            .map(|v4: Ipv4Addr| v4.is_private() || v4.is_loopback())
                            .unwrap_or(false)
                }
            };
            return if non_pub {
                IocScope::PrivateOrReserved
            } else {
                IocScope::PublicRoutable
            };
        }
        return IocScope::Unknown;
    }
    if category == "URL" {
        let lower = value.trim().to_ascii_lowercase();
        let after = lower.split_once("://").map(|(_, r)| r).unwrap_or(&lower);
        let host = after
            .split('/')
            .next()
            .unwrap_or(after)
            .split('@')
            .last()
            .unwrap_or(after)
            .split(':')
            .next()
            .unwrap_or(after);
        if host == "localhost"
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.ends_with(".lan")
        {
            return IocScope::PrivateOrReserved;
        }
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            return if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                IocScope::PrivateOrReserved
            } else {
                IocScope::PublicRoutable
            };
        }
        if let Ok(v6) = host.parse::<Ipv6Addr>() {
            return if v6.is_loopback() || v6.is_unique_local() {
                IocScope::PrivateOrReserved
            } else {
                IocScope::PublicRoutable
            };
        }
        return IocScope::PublicRoutable;
    }
    if matches!(category, "邮箱" | "手机号" | "银行卡" | "身份证" | "凭据" | "JWT" | "私钥") {
        return IocScope::LocalArtifact;
    }
    IocScope::Unknown
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn merge_ioc_clue(clues: &mut Vec<IocClue>, category: String, value: String) {
    if category == "URL" && is_noise_namespace_url(&value) {
        return;
    }
    if !clues.iter().any(|c| c.category == category && c.value == value) {
        clues.push(IocClue { category, value });
    }
}

fn inspect_registry_and_evtx(
    dev: &dyn VirtualBlockDevice,
    files: &[ForensicFileEntry],
) -> (Option<TimezoneConfig>, Vec<TimelineEvent>) {
    let mut detected_tz: Option<TimezoneConfig> = None;
    let mut extra_events: Vec<TimelineEvent> = Vec::new();

    for entry in files {
        if entry.size < 512
            || entry.size > MAX_DEEP_INSPECT_FILE_BYTES
            || entry.extent_blob.is_empty()
            || entry.recoverability_state == "IndexSlack"
            || entry.recoverability_state == "Overwritten"
        {
            continue;
        }
        let upper_name = entry.name.to_ascii_uppercase();
        let is_hive_name = matches!(
            upper_name.as_str(),
            "SYSTEM" | "SAM" | "NTUSER.DAT" | "SOFTWARE" | "SECURITY"
        );
        let is_evtx_name = entry.extension == "evtx";
        if !is_hive_name && !is_evtx_name {
            continue;
        }

        let Ok(bytes) = read_entry_bytes_via_device(dev, entry, 0, entry.size as usize) else {
            continue;
        };
        if bytes.starts_with(b"regf") {
            if let Ok(summary) = parse_registry_hive(&bytes, &entry.name) {
                if let Some(tz) = summary.detected_timezone {
                    if upper_name == "SYSTEM" || detected_tz.is_none() {
                        detected_tz = Some(tz);
                    }
                }
                for mut ev in summary.timeline_events {
                    ev.file_id = Some(entry.id);
                    ev.partition_index = Some(entry.partition_index);
                    extra_events.push(ev);
                }
            }
        } else if bytes.starts_with(b"ElfFile\0") {
            if let Ok(evs) = parse_evtx_bytes(&bytes) {
                for mut ev in evs {
                    ev.file_id = Some(entry.id);
                    ev.partition_index = Some(entry.partition_index);
                    extra_events.push(ev);
                }
            }
        }
    }

    (detected_tz, extra_events)
}

fn enrich_documents_and_collect_iocs(
    dev: &dyn VirtualBlockDevice,
    files: &mut [ForensicFileEntry],
    rules_engine: &RulesEngine,
    raw_stream_iocs: &[IocHitRecord],
) -> Vec<IocHitRecord> {
    let mut all_iocs: Vec<IocHitRecord> = Vec::new();
    let mut seen_file_ioc: HashSet<(usize, String, String, u64)> = HashSet::new();

    for entry in files.iter_mut() {
        entry
            .iocs
            .retain(|c| !(c.category == "URL" && is_noise_namespace_url(&c.value)));

        let is_container_ext = matches!(
            entry.extension.as_str(),
            "doc" | "docx" | "xlsx" | "pptx" | "zip" | "tmp"
        );
        let is_large_text_candidate =
            entry.size > 256 * 1024 && entry.size <= MAX_DEEP_INSPECT_FILE_BYTES;
        let can_read = entry.size > 0
            && entry.size <= MAX_DEEP_INSPECT_FILE_BYTES
            && !entry.extent_blob.is_empty()
            && entry.recoverability_state != "IndexSlack"
            && entry.recoverability_state != "Overwritten";

        if can_read && (is_container_ext || is_large_text_candidate) {
            if let Ok(bytes) = read_entry_bytes_via_device(dev, entry, 0, entry.size as usize) {
                let first_disk_off = entry.first_sector.map(|s| s.saturating_mul(512));
                if is_container_ext {
                    match scan_container_bytes(
                        &bytes,
                        &entry.name,
                        &ZipBombLimits::default(),
                        Some(rules_engine),
                    ) {
                        Ok(res) => {
                            if !res.extracted_text.trim().is_empty() {
                                if !entry.has_visible_strings
                                    || matches!(
                                        entry.extension.as_str(),
                                        "docx" | "xlsx" | "pptx" | "zip"
                                    )
                                    || res.extracted_text.len() > entry.searchable_text.len()
                                {
                                    entry.strings_preview =
                                        truncate_utf8_prefix(&res.extracted_text, 4096);
                                    entry.has_visible_strings = true;
                                }
                                entry.searchable_text = res.extracted_text;
                            }
                            for clue in res.ioc_clues {
                                merge_ioc_clue(&mut entry.iocs, clue.category, clue.value);
                            }
                            for mut hit in res.iocs {
                                if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                                    continue;
                                }
                                hit.file_id = Some(entry.id);
                                hit.disk_offset =
                                    first_disk_off.map(|b| b.saturating_add(hit.file_offset));
                                if seen_file_ioc.insert((
                                    entry.id,
                                    hit.category.clone(),
                                    hit.value.clone(),
                                    hit.file_offset,
                                )) {
                                    all_iocs.push(hit);
                                }
                            }
                        }
                        Err(_) => {
                            let full_text = extract_searchable_text(&bytes);
                            if full_text.len() > entry.searchable_text.len() {
                                entry.searchable_text = full_text;
                            }
                            for clue in extract_ioc_clues(&entry.searchable_text) {
                                merge_ioc_clue(&mut entry.iocs, clue.category, clue.value);
                            }
                            for mut hit in
                                rules_engine.scan_bytes(&bytes, Some(entry.id), first_disk_off)
                            {
                                if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                                    continue;
                                }
                                merge_ioc_clue(
                                    &mut entry.iocs,
                                    hit.category.clone(),
                                    hit.value.clone(),
                                );
                                hit.file_id = Some(entry.id);
                                if seen_file_ioc.insert((
                                    entry.id,
                                    hit.category.clone(),
                                    hit.value.clone(),
                                    hit.file_offset,
                                )) {
                                    all_iocs.push(hit);
                                }
                            }
                        }
                    }
                } else {
                    for mut hit in rules_engine.scan_bytes(&bytes, Some(entry.id), first_disk_off) {
                        if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                            continue;
                        }
                        merge_ioc_clue(&mut entry.iocs, hit.category.clone(), hit.value.clone());
                        hit.file_id = Some(entry.id);
                        if seen_file_ioc.insert((
                            entry.id,
                            hit.category.clone(),
                            hit.value.clone(),
                            hit.file_offset,
                        )) {
                            all_iocs.push(hit);
                        }
                    }
                }
            }
        }

        // Ensure every clue in `entry.iocs` has a corresponding row in `file_iocs`
        for clue in &entry.iocs {
            let already = all_iocs.iter().any(|h| {
                h.file_id == Some(entry.id)
                    && h.category == clue.category
                    && h.value == clue.value
            });
            if !already {
                all_iocs.push(IocHitRecord {
                    id: 0,
                    file_id: Some(entry.id),
                    category: clue.category.clone(),
                    value: clue.value.clone(),
                    value_sha256: sha256_hex_bytes(clue.value.as_bytes()),
                    scope: classify_clue_scope(&clue.category, &clue.value),
                    rule_id: None,
                    file_offset: 0,
                    disk_offset: entry.first_sector.map(|s| s.saturating_mul(512)),
                    validator_note: "extracted".to_string(),
                });
            }
        }
    }

    // Append deduplicated raw-stream hits discovered during single-pass pipeline
    let mut seen_raw: HashSet<(String, String, u64)> = all_iocs
        .iter()
        .filter_map(|h| {
            h.disk_offset
                .map(|d| (h.category.clone(), h.value.clone(), d))
        })
        .collect();
    for hit in raw_stream_iocs {
        if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
            continue;
        }
        let disk_off = hit.disk_offset.unwrap_or(hit.file_offset);
        if seen_raw.insert((hit.category.clone(), hit.value.clone(), disk_off)) {
            let mut copy = hit.clone();
            copy.file_id = None;
            copy.file_offset = disk_off;
            copy.disk_offset = Some(disk_off);
            all_iocs.push(copy);
        }
    }

    for (idx, hit) in all_iocs.iter_mut().enumerate() {
        hit.id = (idx + 1) as u64;
    }
    all_iocs
}

fn collect_exif_timeline_events(files: &[ForensicFileEntry]) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for entry in files {
        if let Some(gps) = &entry.exif_gps {
            if let Some(ms) = parse_timestamp_utc_millis(&entry.mtime_utc) {
                out.push(TimelineEvent {
                    id: 0,
                    timestamp_utc: entry.mtime_utc.clone(),
                    epoch_millis: ms,
                    source: TimelineSource::ExifMetadata,
                    macb_flags: "EXIF".to_string(),
                    file_id: Some(entry.id),
                    partition_index: Some(entry.partition_index),
                    path_or_subject: entry.path.clone(),
                    event_type: "EXIF_GPS_METADATA".to_string(),
                    detail: format!("GPS: {gps}"),
                    physical_location: entry.physical_location.clone(),
                    is_timestomp_suspect: false,
                });
            }
        }
    }
    out
}

fn append_volume_analysis_notes(
    volume: &mut VolumeAnalysis,
    tz: &TimezoneConfig,
    carved_count: usize,
    timeline_count: usize,
    burst_count: usize,
    extra_notes: &[String],
) {
    volume.struct_params.push(KeyValuePair {
        key: "时间归一化时区".to_string(),
        value: format!("{} ({})", tz.label, tz.source),
    });
    if carved_count > 0 {
        volume.struct_params.push(KeyValuePair {
            key: "未分配区雕复命中".to_string(),
            value: format!("{carved_count} 条结构定界残留"),
        });
    }
    if timeline_count > 0 {
        volume.struct_params.push(KeyValuePair {
            key: "超级时间线 / 突发窗口".to_string(),
            value: format!("{timeline_count} 条事件 ({burst_count} 处 MAD 突发异常)"),
        });
    }
    for (idx, note) in extra_notes.iter().take(4).enumerate() {
        volume.struct_params.push(KeyValuePair {
            key: format!("深度解析注记 #{}", idx + 1),
            value: note.clone(),
        });
    }
}

/// 端到端单趟装载并固定原始证据镜像的核心协调入口：
/// 1. 校验物理隔离（违规立即写入 `ISOLATION_BLOCK` / `BLOCKED` 并中止）；
/// 2. 仅打开一次只读 `VirtualBlockDevice` 并运行单趟 4 MiB 流式流水线（哈希 + DBR 探测 + IOC 滑窗 + 4 KiB 零页缓存）；
/// 3. 复用候选 DBR 探测卷结构并扫描全部分区（多分区联合发现 / 单分区保持空卷检测）；
/// 4. 穿透文档/归档容器、运行 `RulesEngine` 校验、执行受 `DiskAllocationMap` 屏蔽的未分配区雕复；
/// 5. 解析 Registry/EVTX 修正时区并聚合并检测 6 源超级时间线突发窗口，原子写入 SQLite WAL (`case_index.db`) 与加密链审计日志。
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

    let dev: Arc<dyn VirtualBlockDevice> = open_image_device(evidence_path)?;
    let page_cache = Arc::new(SinglePassPageCache::new());
    let rules_engine = Arc::new(RulesEngine::new_default());
    let mut raw_stream_iocs: Vec<IocHitRecord> = Vec::new();

    let pipeline_out = run_single_pass_pipeline(
        Arc::clone(&dev),
        Some(evidence_path),
        &PipelineConfig::default(),
        |frame| {
            page_cache.ingest_frame(frame);
            if raw_stream_iocs.len() < MAX_RAW_STREAM_IOCS {
                let dedup = frame.deduplicator();
                let mut hits =
                    rules_engine.scan_bytes(&frame.data, None, Some(frame.buf_start_offset));
                for hit in hits.drain(..) {
                    let local_start = hit.file_offset as usize;
                    let local_end = local_start.saturating_add(hit.value.len().max(1));
                    if dedup.accepts_local_end(local_end) {
                        raw_stream_iocs.push(hit);
                        if raw_stream_iocs.len() >= MAX_RAW_STREAM_IOCS {
                            break;
                        }
                    }
                }
            }
            Ok(())
        },
        |done, total| on_hash_progress(done, total),
    )?;

    let hash_res = if let Some(ch) = pipeline_out.container_hash {
        on_hash_progress(ch.total_bytes, ch.total_bytes);
        ch
    } else {
        stream_hash_file(evidence_path, &mut |_, _| {})?
    };

    let cached_dev: Arc<dyn VirtualBlockDevice> =
        Arc::new(SinglePassCachedDevice::new(Arc::clone(&dev), Arc::clone(&page_cache)));
    let cached_stream = DeviceAsImageStream(Arc::clone(&cached_dev));

    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume_with_candidates(
        &cached_stream,
        override_dbr_sector,
        Some(pipeline_out.candidate_dbrs),
        tsk_status,
    )?;

    let mut tz = TimezoneConfig::default();
    let skip_hash_above = if cached_dev.logical_size() > LARGE_DISK_HASH_DEFER_THRESHOLD {
        Some(LARGE_FILE_HASH_DEFER_BYTES)
    } else {
        None
    };

    let mut fs_out: FsScanOutput = if override_dbr_sector.is_none() && volume.partitions.len() > 1 {
        scan_all_partitions_with_tz(&cached_stream, &volume, &tz)?
    } else {
        let bpb = volume
            .bpb
            .as_ref()
            .ok_or_else(|| "未获得有效 BPB 参数。".to_string())?;
        let vol_start = if bpb.volume_start_sector > 0 {
            bpb.volume_start_sector
        } else {
            bpb.dbr_sector
        };
        let part_idx = volume
            .partitions
            .iter()
            .find(|p| p.start_sector == vol_start || p.start_sector == bpb.dbr_sector)
            .map(|p| p.index)
            .unwrap_or(0);
        scan_partition_with_tz(&cached_stream, bpb, part_idx, &tz, skip_hash_above)?
    };

    // Inspect Registry Hives & EVTX streams; if SYSTEM\TimeZoneInformation\Bias differs, re-normalize FAT/exFAT
    let (detected_reg_tz, mut parser_events) =
        inspect_registry_and_evtx(cached_dev.as_ref(), &fs_out.files);
    if let Some(reg_tz) = detected_reg_tz {
        if reg_tz.utc_offset_seconds != tz.utc_offset_seconds {
            tz = reg_tz;
            fs_out = if override_dbr_sector.is_none() && volume.partitions.len() > 1 {
                scan_all_partitions_with_tz(&cached_stream, &volume, &tz)?
            } else {
                let bpb = volume
                    .bpb
                    .as_ref()
                    .ok_or_else(|| "未获得有效 BPB 参数。".to_string())?;
                let vol_start = if bpb.volume_start_sector > 0 {
                    bpb.volume_start_sector
                } else {
                    bpb.dbr_sector
                };
                let part_idx = volume
                    .partitions
                    .iter()
                    .find(|p| p.start_sector == vol_start || p.start_sector == bpb.dbr_sector)
                    .map(|p| p.index)
                    .unwrap_or(0);
                scan_partition_with_tz(&cached_stream, bpb, part_idx, &tz, skip_hash_above)?
            };
            let (_, refreshed_parser_evs) =
                inspect_registry_and_evtx(cached_dev.as_ref(), &fs_out.files);
            parser_events = refreshed_parser_evs;
        } else {
            tz = reg_tz;
        }
    }

    if fs_out.files.is_empty() {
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

    let all_iocs = enrich_documents_and_collect_iocs(
        cached_dev.as_ref(),
        &mut fs_out.files,
        &rules_engine,
        &raw_stream_iocs,
    );

    let carved_hits = carver::carve_unallocated(cached_dev.as_ref(), &fs_out.alloc_map)?;

    let mut extra_timeline = fs_out.deep_timeline;
    extra_timeline.extend(parser_events);
    extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
    let super_timeline = build_super_timeline(&fs_out.files, &extra_timeline, &tz);
    let bursts = detect_timeline_bursts(&super_timeline, 60);
    let anomaly_bursts = bursts.iter().filter(|b| b.is_burst_anomaly).count();

    append_volume_analysis_notes(
        &mut volume,
        &tz,
        carved_hits.len(),
        super_timeline.len(),
        anomaly_bursts,
        &fs_out.extra_notes,
    );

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

    let store = CaseSqliteStore::open_or_create(case_dir)?;
    store.replace_case_index(
        volume.active_dbr_sector,
        &volume,
        &fs_out.files,
        &all_iocs,
        &carved_hits,
        &super_timeline,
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

    Ok((volume, fs_out.files))
}

/// 在内存中切换虚拟引导扇区起点（DBR 重定位），复用已缓存候选列表与 SQLite WAL 索引，不重扫整盘、不修改原始证据任意字节。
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

    if let Err(err_msg) = check_physical_isolation(case_dir, ev_path) {
        let _ = append_log(
            case_dir,
            &meta.actor,
            "ISOLATION_BLOCK",
            &src.path,
            AuditStatus::Blocked,
        );
        return Err(err_msg);
    }

    let store = CaseSqliteStore::open_or_create(case_dir)?;
    let cached_cands = store
        .load_volume_state()?
        .map(|(_, _, v)| v.candidate_dbrs);
    let existing_carved = store.query_carved_hits(0, 5000).unwrap_or_default();

    let dev = open_image_device(ev_path)?;
    let stream = DeviceAsImageStream(Arc::clone(&dev));
    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume_with_candidates(
        &stream,
        Some(new_dbr_sector),
        cached_cands,
        tsk_status,
    )?;

    let bpb = volume
        .bpb
        .as_ref()
        .ok_or_else(|| "重定位目标扇区未包含有效 BPB。".to_string())?
        .clone();
    let vol_start = if bpb.volume_start_sector > 0 {
        bpb.volume_start_sector
    } else {
        bpb.dbr_sector
    };
    let part_idx = volume
        .partitions
        .iter()
        .find(|p| p.start_sector == vol_start || p.start_sector == bpb.dbr_sector)
        .map(|p| p.index)
        .unwrap_or(0);

    let mut tz = TimezoneConfig::default();
    let skip_hash_above = if dev.logical_size() > LARGE_DISK_HASH_DEFER_THRESHOLD {
        Some(LARGE_FILE_HASH_DEFER_BYTES)
    } else {
        None
    };

    let mut fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
    let (detected_reg_tz, mut parser_events) =
        inspect_registry_and_evtx(dev.as_ref(), &fs_out.files);
    if let Some(reg_tz) = detected_reg_tz {
        if reg_tz.utc_offset_seconds != tz.utc_offset_seconds {
            tz = reg_tz;
            fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
            let (_, refreshed) = inspect_registry_and_evtx(dev.as_ref(), &fs_out.files);
            parser_events = refreshed;
        } else {
            tz = reg_tz;
        }
    }

    let rules_engine = RulesEngine::new_default();
    let all_iocs = enrich_documents_and_collect_iocs(
        dev.as_ref(),
        &mut fs_out.files,
        &rules_engine,
        &[],
    );

    let mut extra_timeline = fs_out.deep_timeline;
    extra_timeline.extend(parser_events);
    extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
    let super_timeline = build_super_timeline(&fs_out.files, &extra_timeline, &tz);
    let bursts = detect_timeline_bursts(&super_timeline, 60);
    let anomaly_bursts = bursts.iter().filter(|b| b.is_burst_anomaly).count();

    append_volume_analysis_notes(
        &mut volume,
        &tz,
        existing_carved.len(),
        super_timeline.len(),
        anomaly_bursts,
        &fs_out.extra_notes,
    );

    if fs_out.files.is_empty() {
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
    } else if volume
        .partitions
        .iter()
        .any(|p| p.start_sector == new_dbr_sector)
    {
        // Primary healthy partition DBR selected: clear relocation anomaly banner
        volume.has_boot_anomaly = false;
        volume.anomaly_message.clear();
    } else {
        volume.has_boot_anomaly = true;
        if volume.anomaly_message.is_empty() {
            volume.anomaly_message = format!(
                "已通过内存虚拟重定位挂载备份引导扇区 #{new_dbr_sector}，恢复检出 {} 个文件项。",
                fs_out.files.len()
            );
        }
    }

    meta.active_dbr_sector = Some(new_dbr_sector);
    save_case_meta(case_dir, &meta)?;
    store.replace_case_index(
        new_dbr_sector,
        &volume,
        &fs_out.files,
        &all_iocs,
        &existing_carved,
        &super_timeline,
    )?;

    append_log(
        case_dir,
        &meta.actor,
        "VIRTUAL_DBR_RELOCATE",
        &format!(
            "重定位至引导扇区 #{new_dbr_sector} (检出 {} 个文件)",
            fs_out.files.len()
        ),
        AuditStatus::Success,
    )?;

    Ok((volume, fs_out.files))
}

/// Out-of-core paged SQLite file-list index with 128-row pages, 24-page LRU cache (`<= 3,072` rows),
/// and sparse keyset anchors every 8,192 rows (`OFFSET < 8,192` at 1M+ rows).
pub struct PagedSqliteIndex {
    conn: Mutex<Connection>,
    filter: Mutex<FileQueryFilter>,
    total_rows: std::sync::atomic::AtomicUsize,
    pages: Mutex<PagedLruState>,
    anchors: Mutex<BTreeMap<usize, usize>>,
}

struct PagedLruState {
    cap: usize,
    map: std::collections::HashMap<usize, Vec<ForensicFileEntry>>,
    order: VecDeque<usize>,
}

impl PagedLruState {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: std::collections::HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    fn get(&mut self, page_idx: usize) -> Option<&Vec<ForensicFileEntry>> {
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

    fn put(&mut self, page_idx: usize, rows: Vec<ForensicFileEntry>) {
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

impl PagedSqliteIndex {
    /// Opens a dedicated read connection on `store` and initializes a bounded 24-page LRU index.
    pub fn open(store: &CaseSqliteStore, filter: FileQueryFilter) -> Result<Self, String> {
        let conn = store.open_read_connection()?;
        let total = query_files_count_on_conn(&conn, &filter)?;
        Ok(Self {
            conn: Mutex::new(conn),
            filter: Mutex::new(filter),
            total_rows: std::sync::atomic::AtomicUsize::new(total),
            pages: Mutex::new(PagedLruState::new(UI_PAGE_LRU_CAP)),
            anchors: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn row_count(&self) -> usize {
        self.total_rows.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn cached_page_count(&self) -> usize {
        self.pages.lock().unwrap().map.len()
    }

    pub fn cached_row_count(&self) -> usize {
        self.pages
            .lock()
            .unwrap()
            .map
            .values()
            .map(Vec::len)
            .sum()
    }

    pub fn anchor_count(&self) -> usize {
        self.anchors.lock().unwrap().len()
    }

    /// Resets the paged cache with pre-computed async query results (`total_rows`, optional `page0`).
    pub fn reset_with_snapshot(
        &self,
        filter: FileQueryFilter,
        total_rows: usize,
        page0: Option<Vec<ForensicFileEntry>>,
    ) {
        *self.filter.lock().unwrap() = filter;
        self.total_rows
            .store(total_rows, std::sync::atomic::Ordering::Relaxed);
        self.anchors.lock().unwrap().clear();
        let mut pages = self.pages.lock().unwrap();
        pages.clear();
        if let Some(rows) = page0 {
            pages.put(0, rows);
        }
    }

    /// Invalidates all cached pages without resetting the filter (e.g., after tag update).
    pub fn invalidate_pages(&self) {
        self.pages.lock().unwrap().clear();
    }

    /// Fetches row `row_idx` using the 24-page LRU cache and sparse 8,192-row keyset anchors.
    pub fn get_row(&self, row_idx: usize) -> Option<ForensicFileEntry> {
        if row_idx >= self.row_count() {
            return None;
        }
        let page_idx = row_idx / UI_PAGE_ROWS;
        let in_page = row_idx % UI_PAGE_ROWS;

        {
            let mut pages = self.pages.lock().unwrap();
            if let Some(page) = pages.get(page_idx) {
                return page.get(in_page).cloned();
            }
        }

        let page_start = page_idx * UI_PAGE_ROWS;
        let filter = self.filter.lock().unwrap().clone();
        let conn = self.conn.lock().unwrap();

        let (mut anchor_row_opt, mut anchor_id) = {
            let anchors = self.anchors.lock().unwrap();
            if let Some((&arow, &aid)) = anchors.range(..page_start).next_back() {
                (Some(arow), Some(aid))
            } else {
                (None, None)
            }
        };

        // Step sparse keyset anchors every UI_ANCHOR_STRIDE (8,192) rows when jumping far ahead
        loop {
            let base_row = anchor_row_opt.map(|r| r + 1).unwrap_or(0);
            let gap = page_start.saturating_sub(base_row);
            if gap < UI_ANCHOR_STRIDE {
                break;
            }
            let step_offset = UI_ANCHOR_STRIDE - 1;
            let next_anchor_row = base_row + step_offset;
            let Some(next_aid) = query_anchor_id_on_conn(&conn, &filter, step_offset, anchor_id).ok().flatten() else {
                break;
            };
            self.anchors.lock().unwrap().insert(next_anchor_row, next_aid);
            anchor_row_opt = Some(next_anchor_row);
            anchor_id = Some(next_aid);
        }

        let base_row = anchor_row_opt.map(|r| r + 1).unwrap_or(0);
        let rel_offset = page_start.saturating_sub(base_row);
        let rows = query_files_page_on_conn(&conn, &filter, rel_offset, UI_PAGE_ROWS, anchor_id).ok()?;
        drop(conn);

        if let Some(last) = rows.last() {
            let last_row_idx = page_start + rows.len() - 1;
            if (last_row_idx + 1) % UI_ANCHOR_STRIDE == 0 {
                self.anchors.lock().unwrap().insert(last_row_idx, last.id);
            }
        }

        let item = rows.get(in_page).cloned();
        self.pages.lock().unwrap().put(page_idx, rows);
        item
    }
}
