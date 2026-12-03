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
pub mod hot_index;
pub mod ingest_queue;
pub mod mcp;
pub mod md_reporter;
pub mod parsers;
pub mod pipeline;
pub mod rules_engine;
pub mod sector_probe;
pub mod sector_workbench;
pub mod strings_ioc;
pub mod timeline;
mod tsk;
pub mod types;

pub use crate::block_dev::{read_source_entry_window, DevicePool};
pub use crate::fs::{
    classify_magic_category, compute_entry_md5_streaming, inspect_entry_on_demand, MagicCategory,
};
pub use crate::ingest_queue::{
    ingest_source_tiered, IngestJobState, IngestQueueEvent, IngestQueueManager,
    IngestQueueSnapshot, SourceIngestOptions, SourceIngestSummary,
};
pub use crate::md_reporter::ReportScope;
pub use crate::strings_ioc::TextEncoding;
pub use crate::types::{
    CompositeDiskConfig, CompositeLayout, EvidenceKind, FindingCategory, FindingCounts,
    FindingRecord, FindingStatus, IngestTier, SourceParseStatus,
    ERR_EVIDENCE_HALLUCINATION_BLOCKED, ERR_SOURCE_NOT_FOUND,
};

use crate::audit_logger::{append_log, AuditStatus};
use crate::block_dev::{open_image_device, DeviceAsImageStream, ShardedLruCache};
use crate::case_sqlite::{
    query_anchor_id_on_conn, query_files_count_on_conn, query_files_page_on_conn, CaseSqliteStore,
    FileQueryFilter, FileSortBy,
};
pub use crate::case_sqlite::DirTreeEntry;
use crate::case_store::{
    check_physical_isolation, load_case_meta, lock_case, write_meta_mirror, SourceEvidenceMeta,
};
use crate::container_scan::{scan_container_bytes, ZipBombLimits};
use crate::fs_scanner::{
    probe_tsk_status, read_entry_bytes_via_device, read_entry_bytes_via_device_with_bitlocker,
    scan_all_partitions_with_options, scan_partition_with_tz, FsScanOutput,
};
use crate::hasher::{hash_parts_cancellable, image_paths};
use crate::parsers::browser_parser::{parse_browser_history_sqlite, parse_chromium_bookmarks};
use crate::parsers::evtx_parser::parse_evtx_bytes;
use crate::parsers::linux_artifacts::inspect_linux_artifacts_with_bitlocker;
use crate::parsers::lnk_parser::parse_lnk_to_forensic_records;
use crate::parsers::prefetch_parser::parse_prefetch_to_forensic_records;
use crate::parsers::reg_hive::parse_registry_hive;
use crate::pipeline::{run_single_pass_pipeline_cancellable, ChunkFrame, PipelineConfig};
use crate::rules_engine::RulesEngine;
use crate::sector_probe::probe_volume_with_candidates;
use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_searchable_text_deep,
    is_noise_namespace_url,
};
use crate::timeline::{
    build_super_timeline, detect_timeline_bursts, parse_timestamp_utc_millis,
};
use crate::types::{
    ContainerInfo, ExtentMap, ForensicFileEntry, HostArtifactRecord, IocClue, IocHitRecord,
    IocScope, KeyValuePair, TimelineEvent, TimelineSource, TimezoneConfig, VirtualBlockDevice,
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
pub(crate) const LARGE_DISK_HASH_DEFER_THRESHOLD: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const LARGE_FILE_HASH_DEFER_BYTES: u64 = 128 * 1024 * 1024;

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

pub(crate) fn has_fat_or_exfat_files(files: &[ForensicFileEntry]) -> bool {
    files.iter().any(|f| {
        let upper = f.fs_kind.to_ascii_uppercase();
        upper.starts_with("FAT") || upper == "EXFAT"
    })
}

fn is_priority_evtx_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "security.evtx"
            | "system.evtx"
            | "application.evtx"
            | "microsoft-windows-powershell%4operational.evtx"
            | "microsoft-windows-taskscheduler%4operational.evtx"
            | "microsoft-windows-terminalservices-localsessionmanager%4operational.evtx"
    )
}

pub(crate) fn build_prioritized_super_timeline(
    files: &[ForensicFileEntry],
    extra_timeline: &[TimelineEvent],
    tz: &TimezoneConfig,
) -> Vec<TimelineEvent> {
    const TIMELINE_FILE_CAP: usize = 50_000;
    if files.len() <= TIMELINE_FILE_CAP {
        return build_super_timeline(files, extra_timeline, tz);
    }
    let mut selected_flags = vec![false; files.len()];
    let mut other_indices = Vec::with_capacity(files.len());
    for (idx, f) in files.iter().enumerate() {
        let lower_path = f.path.to_ascii_lowercase();
        if f.is_deleted
            || f.is_hidden
            || f.is_ads
            || lower_path.starts_with("/users/")
            || lower_path.contains("/$recycle.bin/")
        {
            selected_flags[idx] = true;
        } else {
            other_indices.push(idx);
        }
    }
    if other_indices.len() > TIMELINE_FILE_CAP {
        other_indices.select_nth_unstable_by(TIMELINE_FILE_CAP, |&a, &b| {
            files[b].mtime_utc.cmp(&files[a].mtime_utc)
        });
        other_indices.truncate(TIMELINE_FILE_CAP);
    }
    for idx in other_indices {
        selected_flags[idx] = true;
    }
    let subset: Vec<ForensicFileEntry> = files
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| selected_flags[idx].then(|| f.clone()))
        .collect();
    build_super_timeline(&subset, extra_timeline, tz)
}

fn path_matches_os_root(lower_path: &str, prefix: &str) -> bool {
    if lower_path.starts_with(prefix) {
        return true;
    }
    if let Some(rest) = lower_path.strip_prefix('/') {
        if let Some(slash) = rest.find('/') {
            return rest[slash..].starts_with(prefix);
        }
    }
    false
}

pub(crate) fn inspect_os_artifacts(
    dev: &dyn VirtualBlockDevice,
    files: &[ForensicFileEntry],
) -> (
    Option<TimezoneConfig>,
    Vec<TimelineEvent>,
    Vec<HostArtifactRecord>,
) {
    inspect_os_artifacts_with_bitlocker(dev, &[], files)
}

pub(crate) fn inspect_os_artifacts_with_bitlocker(
    dev: &dyn VirtualBlockDevice,
    bl_devs: &[(u64, std::sync::Arc<dyn VirtualBlockDevice>)],
    files: &[ForensicFileEntry],
) -> (
    Option<TimezoneConfig>,
    Vec<TimelineEvent>,
    Vec<HostArtifactRecord>,
) {
    let mut detected_tz: Option<TimezoneConfig> = None;
    let mut extra_events: Vec<TimelineEvent> = Vec::new();
    let mut artifacts: Vec<HostArtifactRecord> = Vec::new();
    let large_disk = dev.logical_size() >= LARGE_DISK_HASH_DEFER_THRESHOLD;
    let mut evtx_candidates: Vec<usize> = Vec::new();
    let mut browser_sqlite_candidates: Vec<usize> = Vec::new();
    let mut browser_bookmark_candidates: Vec<usize> = Vec::new();
    let mut lnk_candidates: Vec<usize> = Vec::new();
    let mut pf_candidates: Vec<usize> = Vec::new();

    for (idx, entry) in files.iter().enumerate() {
        if entry.size < 64
            || entry.size > MAX_DEEP_INSPECT_FILE_BYTES
            || entry.extent_blob.is_empty()
            || entry.recoverability_state == "IndexSlack"
            || entry.recoverability_state == "Overwritten"
        {
            continue;
        }
        let upper_name = entry.name.to_ascii_uppercase();
        let lower_name = entry.name.to_ascii_lowercase();
        let lower_path = entry.path.to_ascii_lowercase();
        let is_hive_name = matches!(
            upper_name.as_str(),
            "SYSTEM" | "SAM" | "NTUSER.DAT" | "SOFTWARE" | "SECURITY"
        );
        let is_evtx_name = entry.extension == "evtx";

        if (path_matches_os_root(&lower_path, "/users/")
            || path_matches_os_root(&lower_path, "/home/"))
            && (lower_name == "history" || lower_name == "places.sqlite")
            && entry.size >= 1024
        {
            browser_sqlite_candidates.push(idx);
            continue;
        }
        if (path_matches_os_root(&lower_path, "/users/")
            || path_matches_os_root(&lower_path, "/home/"))
            && lower_name == "bookmarks"
        {
            browser_bookmark_candidates.push(idx);
            continue;
        }
        if entry.extension == "lnk" && entry.size >= 76 && entry.size <= 512 * 1024 {
            lnk_candidates.push(idx);
            continue;
        }
        if entry.extension == "pf"
            && entry.size >= 128
            && entry.size <= 4 * 1024 * 1024
            && lower_path.contains("/prefetch/")
        {
            pf_candidates.push(idx);
            continue;
        }

        if entry.size < 512 || (!is_hive_name && !is_evtx_name) {
            continue;
        }
        if is_evtx_name {
            evtx_candidates.push(idx);
            continue;
        }

        let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        else {
            continue;
        };
        if bytes.starts_with(b"regf") {
            if let Ok(summary) = parse_registry_hive(&bytes, &entry.name) {
                if let Some(tz) = summary.detected_timezone {
                    artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "WindowsHost".to_string(),
                        subject: format!("{}:TimeZone", entry.name),
                        detail: format!("{} ({})", tz.label, tz.source),
                        timestamp_utc: None,
                        source_path: entry.path.clone(),
                        file_id: Some(entry.id),
                    });
                    if upper_name == "SYSTEM" || detected_tz.is_none() {
                        detected_tz = Some(tz);
                    }
                }
                for usb in summary.usbstor_devices {
                    artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "WindowsUsb".to_string(),
                        subject: format!("{} / {}", usb.device_class, usb.friendly_name),
                        detail: format!("serial={} ({})", usb.serial_number, usb.friendly_name),
                        timestamp_utc: if usb.last_write_utc == "-" {
                            None
                        } else {
                            Some(usb.last_write_utc)
                        },
                        source_path: entry.path.clone(),
                        file_id: Some(entry.id),
                    });
                }
                for acct in summary.sam_accounts {
                    artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "WindowsUser".to_string(),
                        subject: acct.username,
                        detail: format!("RID={} logon_count={}", acct.rid, acct.logon_count),
                        timestamp_utc: if acct.last_logon_utc == "-" {
                            None
                        } else {
                            Some(acct.last_logon_utc)
                        },
                        source_path: entry.path.clone(),
                        file_id: Some(entry.id),
                    });
                }
                for ua in summary.userassist_entries {
                    artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "UserAssist".to_string(),
                        subject: ua.decoded_name,
                        detail: format!("run_count={} guid={}", ua.run_count, ua.guid),
                        timestamp_utc: if ua.last_exec_utc == "-" {
                            None
                        } else {
                            Some(ua.last_exec_utc)
                        },
                        source_path: entry.path.clone(),
                        file_id: Some(entry.id),
                    });
                }
                for mut ev in summary.timeline_events {
                    ev.file_id = Some(entry.id);
                    ev.partition_index = Some(entry.partition_index);
                    extra_events.push(ev);
                }
            }
        }
    }

    if large_disk && evtx_candidates.len() > 16 {
        evtx_candidates.sort_by_key(|&idx| {
            let lower = files[idx].name.to_ascii_lowercase();
            (!is_priority_evtx_name(&lower), idx)
        });
        evtx_candidates.truncate(16);
    }

    for idx in evtx_candidates {
        let entry = &files[idx];
        let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        else {
            continue;
        };
        if bytes.starts_with(b"ElfFile\0") {
            if let Ok(evs) = parse_evtx_bytes(&bytes) {
                for mut ev in evs {
                    ev.file_id = Some(entry.id);
                    ev.partition_index = Some(entry.partition_index);
                    extra_events.push(ev);
                }
            }
        }
    }

    for idx in browser_sqlite_candidates {
        let entry = &files[idx];
        if let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        {
            let parsed = parse_browser_history_sqlite(
                &bytes,
                &entry.path,
                Some(entry.id),
                Some(entry.partition_index),
            );
            artifacts.extend(parsed.artifacts);
            extra_events.extend(parsed.timeline_events);
        }
    }

    for idx in browser_bookmark_candidates {
        let entry = &files[idx];
        if let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        {
            let parsed = parse_chromium_bookmarks(
                &bytes,
                &entry.path,
                Some(entry.id),
                Some(entry.partition_index),
            );
            artifacts.extend(parsed.artifacts);
            extra_events.extend(parsed.timeline_events);
        }
    }

    if lnk_candidates.len() > 200 {
        lnk_candidates.sort_by_key(|&idx| {
            let lower = files[idx].path.to_ascii_lowercase();
            let priority = if lower.contains("/recent/") {
                0usize
            } else if lower.contains("/desktop/") {
                1
            } else {
                2
            };
            (priority, idx)
        });
        lnk_candidates.truncate(200);
    }
    for idx in lnk_candidates {
        let entry = &files[idx];
        if let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        {
            let (arts, evs) = parse_lnk_to_forensic_records(
                &bytes,
                &entry.path,
                Some(entry.id),
                Some(entry.partition_index),
            );
            artifacts.extend(arts);
            extra_events.extend(evs);
        }
    }

    pf_candidates.truncate(250);
    for idx in pf_candidates {
        let entry = &files[idx];
        if let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        {
            let (arts, evs) = parse_prefetch_to_forensic_records(
                &bytes,
                &entry.path,
                Some(entry.id),
                Some(entry.partition_index),
            );
            artifacts.extend(arts);
            extra_events.extend(evs);
        }
    }

    let (linux_tz, linux_evs, linux_arts) =
        inspect_linux_artifacts_with_bitlocker(dev, bl_devs, files);
    if detected_tz.is_none() {
        detected_tz = linux_tz;
    }
    extra_events.extend(linux_evs);
    artifacts.extend(linux_arts);

    (detected_tz, extra_events, artifacts)
}

pub fn is_compressed_media_or_binary(entry: &ForensicFileEntry) -> bool {
    let hdr = entry.header_hex_16.as_str();
    let magic_media = hdr.starts_with("89 50 4E 47") // PNG
        || hdr.starts_with("FF D8 FF") // JPEG
        || hdr.starts_with("47 49 46 38") // GIF
        || hdr.starts_with("42 4D") // BMP
        || hdr.starts_with("52 49 46 46") // RIFF (WebP / AVI / WAV)
        || hdr.starts_with("1F 8B") // GZIP
        || hdr.starts_with("52 61 72 21") // RAR
        || hdr.starts_with("37 7A BC AF"); // 7z
    if magic_media {
        return true;
    }
    let ext = entry.extension.trim_start_matches('.').to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "bmp"
            | "webp"
            | "ico"
            | "tif"
            | "tiff"
            | "heic"
            | "mp3"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "wmv"
            | "flv"
            | "wav"
            | "flac"
            | "aac"
            | "ogg"
            | "m4a"
            | "7z"
            | "rar"
            | "gz"
            | "bz2"
            | "xz"
            | "zst"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut pos = 0usize;
    let limit = haystack.len() - needle.len();
    while pos <= limit {
        if let Some(rel) = haystack[pos..=limit].iter().position(|&b| b == first) {
            let idx = pos + rel;
            if haystack[idx..idx + needle.len()] == *needle {
                return Some(idx);
            }
            pos = idx + 1;
        } else {
            break;
        }
    }
    None
}

pub(crate) fn locate_clue_offset_in_bytes(raw: &[u8], value: &str) -> u64 {
    if raw.is_empty() || value.is_empty() {
        return 0;
    }
    if let Some(idx) = find_subslice(raw, value.as_bytes()) {
        return idx as u64;
    }
    let utf16le: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    if let Some(idx) = find_subslice(raw, &utf16le) {
        return idx as u64;
    }
    0
}

fn resolve_entry_disk_offset(entry: &ForensicFileEntry, file_offset: u64) -> Option<u64> {
    if let Ok(runs) = crate::types::decode_extents(&entry.extent_blob) {
        for (logical, disk, len) in runs {
            if disk != crate::types::SPARSE_EXTENT_DISK_OFFSET
                && file_offset >= logical
                && file_offset < logical.saturating_add(len)
            {
                return Some(disk.saturating_add(file_offset - logical));
            }
        }
    }
    entry
        .first_sector
        .map(|s| s.saturating_mul(512).saturating_add(file_offset))
}

fn is_container_candidate(entry: &ForensicFileEntry) -> bool {
    entry.header_hex_16.starts_with("D0 CF 11 E0")
        || entry.header_hex_16.starts_with("50 4B 03 04")
        || matches!(
            entry.extension.as_str(),
            "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "zip" | "apk" | "jar" | "ipa"
                | "tmp"
        )
}

pub fn is_structured_binary_candidate(entry: &ForensicFileEntry) -> bool {
    entry.header_hex_16.starts_with("53 51 4C 69")
        || entry.header_hex_16.starts_with("4D 5A")
        || entry.header_hex_16.starts_with("D4 C3 B2 A1")
        || entry.header_hex_16.starts_with("A1 B2 C3 D4")
        || entry.header_hex_16.starts_with("1F 8B 08")
        || entry.header_hex_16.starts_with("23 21")
        || entry.name.eq_ignore_ascii_case("db")
        || matches!(
            entry.name.to_ascii_lowercase().as_str(),
            "history"
                | "web data"
                | "login data"
                | "cookies"
                | "favicons"
                | "top sites"
                | "shortcuts"
                | "network action predictor"
        )
        || matches!(
            entry.extension.as_str(),
            "sqlite"
                | "sqlite3"
                | "db"
                | "db3"
                | "bbolt"
                | "bolt"
                | "exe"
                | "dll"
                | "sys"
                | "pcap"
                | "cap"
                | "bin"
                | "gz"
                | "tgz"
                | "sh"
        )
}

pub fn is_placeholder_preview(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.starts_with("(空文件，无字节内容)")
        || t.starts_with("(未提取到")
        || t.starts_with("[$I30 Slack]")
}

/// Resolves human-readable extracted text for `entry` (`searchable_text` -> live container/text
/// extraction from block device or `preloaded_bytes` -> clean `strings_preview`), suppressing placeholder strings.
pub fn resolve_entry_extracted_text_with_bytes(
    dev: Option<&dyn VirtualBlockDevice>,
    entry: &ForensicFileEntry,
    preloaded_bytes: Option<&[u8]>,
) -> (String, bool) {
    resolve_entry_extracted_text_with_wal(dev, entry, preloaded_bytes, None)
}

/// Resolves human-readable extracted text for `entry` with an optional SQLite `-wal` sidecar buffer.
pub fn resolve_entry_extracted_text_with_wal(
    dev: Option<&dyn VirtualBlockDevice>,
    entry: &ForensicFileEntry,
    preloaded_bytes: Option<&[u8]>,
    wal_bytes: Option<&[u8]>,
) -> (String, bool) {
    let is_container_ext = is_container_candidate(entry);
    let is_structured_bin = is_structured_binary_candidate(entry);
    if !is_container_ext
        && !is_structured_bin
        && !entry.searchable_text.trim().is_empty()
        && !is_placeholder_preview(&entry.searchable_text)
    {
        return (entry.searchable_text.clone(), true);
    }

    let can_read_dev = entry.size > 0
        && entry.size <= MAX_DEEP_INSPECT_FILE_BYTES
        && !entry.extent_blob.is_empty()
        && entry.recoverability_state != "IndexSlack"
        && entry.recoverability_state != "Overwritten";
    let owned_bytes = if preloaded_bytes.is_none()
        && can_read_dev
        && (is_container_ext || is_structured_bin || !is_compressed_media_or_binary(entry))
    {
        dev.and_then(|d| read_entry_bytes_via_device(d, entry, 0, entry.size as usize).ok())
    } else {
        None
    };

    if let Some(bytes) = preloaded_bytes.or(owned_bytes.as_deref()) {
        if is_container_ext {
            if let Ok(res) =
                scan_container_bytes(bytes, &entry.name, &ZipBombLimits::default(), None)
            {
                let mut text = res.extracted_text;
                if !res.metadata.is_empty() {
                    let meta_summary = res
                        .metadata
                        .iter()
                        .map(|(k, v)| format!("{k}: {v}"))
                        .collect::<Vec<_>>()
                        .join(" | ");
                    if !meta_summary.is_empty() {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&meta_summary);
                    }
                }
                if !text.trim().is_empty() {
                    return (text, true);
                }
            }
        }
        if let Some(structured) =
            crate::parsers::binary_inspect::try_extract_structured_binary_with_wal(
                bytes,
                wal_bytes,
                &entry.name,
            )
        {
            if !structured.trim().is_empty() {
                return (structured, true);
            }
        }
        let text = extract_searchable_text_deep(bytes, MAX_DEEP_INSPECT_FILE_BYTES as usize, 1024 * 1024);
        if !text.trim().is_empty() && !is_placeholder_preview(&text) {
            return (text, true);
        }
    }

    if !entry.searchable_text.trim().is_empty() && !is_placeholder_preview(&entry.searchable_text) {
        return (entry.searchable_text.clone(), true);
    }
    if !entry.strings_preview.trim().is_empty() && !is_placeholder_preview(&entry.strings_preview) {
        return (entry.strings_preview.clone(), true);
    }
    (String::new(), false)
}

/// Resolves human-readable extracted text for `entry` (`searchable_text` -> live container/text
/// extraction from block device -> clean `strings_preview`), suppressing placeholder strings.
pub fn resolve_entry_extracted_text(
    dev: Option<&dyn VirtualBlockDevice>,
    entry: &ForensicFileEntry,
) -> (String, bool) {
    resolve_entry_extracted_text_with_bytes(dev, entry, None)
}

pub(crate) fn enrich_documents_and_collect_iocs(
    dev: &dyn VirtualBlockDevice,
    files: &mut [ForensicFileEntry],
    rules_engine: &RulesEngine,
    raw_stream_iocs: &[IocHitRecord],
) -> Vec<IocHitRecord> {
    enrich_documents_and_collect_iocs_with_bitlocker(dev, &[], files, rules_engine, raw_stream_iocs)
}

pub(crate) fn enrich_documents_and_collect_iocs_with_bitlocker(
    dev: &dyn VirtualBlockDevice,
    bl_devs: &[(u64, std::sync::Arc<dyn VirtualBlockDevice>)],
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

        let is_container_ext = is_container_candidate(entry);
        let is_compressed_media = !is_container_ext && is_compressed_media_or_binary(entry);
        let is_large_text_candidate = !is_compressed_media
            && entry.size > 256 * 1024
            && entry.size <= MAX_DEEP_INSPECT_FILE_BYTES;
        let can_read = entry.size > 0
            && entry.size <= MAX_DEEP_INSPECT_FILE_BYTES
            && !entry.extent_blob.is_empty()
            && entry.recoverability_state != "IndexSlack"
            && entry.recoverability_state != "Overwritten";
        let mut cached_bytes: Option<Vec<u8>> = None;

        if is_compressed_media && !entry.searchable_text.is_empty() {
            let first_disk_off = entry.first_sector.map(|s| s.saturating_mul(512));
            for mut hit in rules_engine.scan_bytes(
                entry.searchable_text.as_bytes(),
                Some(entry.id),
                first_disk_off,
            ) {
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

        if can_read && (is_container_ext || is_large_text_candidate) {
            if let Ok(bytes) =
                read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
            {
                let first_disk_off = entry.first_sector.map(|s| s.saturating_mul(512));
                if is_container_ext {
                    match scan_container_bytes(
                        &bytes,
                        &entry.name,
                        &ZipBombLimits::default(),
                        Some(rules_engine),
                    ) {
                        Ok(res) => {
                            if !res.metadata.is_empty() {
                                for (k, v) in res.metadata {
                                    if !entry
                                        .doc_metadata
                                        .iter()
                                        .any(|kv| kv.key == k && kv.value == v)
                                    {
                                        entry.doc_metadata.push(crate::types::KeyValuePair {
                                            key: k,
                                            value: v,
                                        });
                                    }
                                }
                            }
                            if !res.extracted_text.trim().is_empty() {
                                entry.strings_preview =
                                    truncate_utf8_prefix(&res.extracted_text, 4096);
                                entry.has_visible_strings = true;
                                entry.searchable_text = res.extracted_text;
                            }
                            if !entry.doc_metadata.is_empty() {
                                let meta_summary = entry
                                    .doc_metadata
                                    .iter()
                                    .map(|kv| format!("{}: {}", kv.key, kv.value))
                                    .collect::<Vec<_>>()
                                    .join(" | ");
                                if !entry.searchable_text.is_empty() {
                                    entry.searchable_text.push('\n');
                                }
                                entry.searchable_text.push_str(&meta_summary);
                                if is_placeholder_preview(&entry.strings_preview) {
                                    entry.strings_preview =
                                        truncate_utf8_prefix(&meta_summary, 4096);
                                    entry.has_visible_strings = true;
                                }
                            }
                            for clue in res.ioc_clues {
                                merge_ioc_clue(&mut entry.iocs, clue.category, clue.value);
                            }
                            for mut hit in res.iocs {
                                if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                                    continue;
                                }
                                hit.file_id = Some(entry.id);
                                hit.disk_offset = resolve_entry_disk_offset(entry, hit.file_offset)
                                    .or_else(|| first_disk_off.map(|b| b.saturating_add(hit.file_offset)));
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
                            if !full_text.trim().is_empty() {
                                if is_placeholder_preview(&entry.strings_preview)
                                    || full_text.len() > entry.searchable_text.len()
                                {
                                    entry.strings_preview = truncate_utf8_prefix(&full_text, 4096);
                                    entry.has_visible_strings = true;
                                }
                                if full_text.len() > entry.searchable_text.len() {
                                    entry.searchable_text = full_text;
                                }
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
                cached_bytes = Some(bytes);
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
                if cached_bytes.is_none() && can_read {
                    cached_bytes = read_entry_bytes_via_device_with_bitlocker(
                        dev,
                        bl_devs,
                        entry,
                        0,
                        entry.size as usize,
                    )
                    .ok();
                }
                let file_offset = cached_bytes
                    .as_deref()
                    .map(|raw| locate_clue_offset_in_bytes(raw, &clue.value))
                    .unwrap_or(0);
                all_iocs.push(IocHitRecord {
                    id: 0,
                    source_id: String::new(),
                    file_id: Some(entry.id),
                    category: clue.category.clone(),
                    value: clue.value.clone(),
                    value_sha256: sha256_hex_bytes(clue.value.as_bytes()),
                    scope: classify_clue_scope(&clue.category, &clue.value),
                    rule_id: None,
                    file_offset,
                    disk_offset: resolve_entry_disk_offset(entry, file_offset),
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

pub(crate) fn collect_exif_timeline_events(files: &[ForensicFileEntry]) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for entry in files {
        if let Some(gps) = &entry.exif_gps {
            if let Some(ms) = parse_timestamp_utc_millis(&entry.mtime_utc) {
                out.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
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

pub(crate) fn append_volume_analysis_notes(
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
    let mut seen_notes = HashSet::new();
    let mut note_idx = 0usize;
    for note in extra_notes {
        if seen_notes.insert(note.as_str()) {
            note_idx += 1;
            volume.struct_params.push(KeyValuePair {
                key: format!("深度解析注记 #{note_idx}"),
                value: note.clone(),
            });
            if note_idx >= 4 {
                break;
            }
        }
    }
}

pub(crate) fn collect_fast_mode_user_iocs(
    dev: &dyn VirtualBlockDevice,
    files: &mut [ForensicFileEntry],
    rules_engine: &RulesEngine,
) -> Vec<IocHitRecord> {
    collect_fast_mode_user_iocs_with_bitlocker(dev, &[], files, rules_engine)
}

pub(crate) fn collect_fast_mode_user_iocs_with_bitlocker(
    dev: &dyn VirtualBlockDevice,
    bl_devs: &[(u64, std::sync::Arc<dyn VirtualBlockDevice>)],
    files: &mut [ForensicFileEntry],
    rules_engine: &RulesEngine,
) -> Vec<IocHitRecord> {
    const MAX_FAST_IOC_FILES: usize = 500;
    const MAX_FAST_IOC_FILE_BYTES: u64 = 512 * 1024;

    let mut candidates: Vec<(u8, usize)> = Vec::new();
    for (idx, entry) in files.iter().enumerate() {
        if entry.size == 0
            || entry.size > MAX_FAST_IOC_FILE_BYTES
            || entry.extent_blob.is_empty()
            || entry.recoverability_state == "IndexSlack"
            || entry.recoverability_state == "Overwritten"
        {
            continue;
        }
        let lower_name = entry.name.to_ascii_lowercase();
        let lower_path = entry.path.to_ascii_lowercase();
        let is_zone_ads = entry.is_ads && lower_name.ends_with(":zone.identifier");
        let is_user_or_recycle = path_matches_os_root(&lower_path, "/users/")
            || lower_path.contains("/$recycle.bin/")
            || path_matches_os_root(&lower_path, "/home/")
            || path_matches_os_root(&lower_path, "/root/")
            || path_matches_os_root(&lower_path, "/etc/")
            || path_matches_os_root(&lower_path, "/var/log/")
            || path_matches_os_root(&lower_path, "/opt/")
            || path_matches_os_root(&lower_path, "/tmp/")
            || path_matches_os_root(&lower_path, "/srv/")
            || path_matches_os_root(&lower_path, "/var/www/");
        let is_text_ext = matches!(
            entry.extension.as_str(),
            "txt" | "log" | "ps1" | "bat" | "cmd" | "url" | "ini" | "json" | "html" | "htm"
                | "csv" | "reg" | "conf" | "cfg" | "sh" | "py" | "yaml" | "yml" | "env"
                | "service" | "cron" | "hosts" | "passwd"
        ) || matches!(
            lower_name.as_str(),
            "hosts" | "passwd" | "shadow" | "sudoers" | "authorized_keys" | ".bash_history"
        );
        if !is_zone_ads && !(is_user_or_recycle && is_text_ext) {
            continue;
        }
        let tier = if is_zone_ads
            || lower_path.contains("/$recycle.bin/")
            || lower_path.contains("/powershell/")
            || lower_path.contains("/desktop/")
            || lower_path.contains("/documents/")
            || lower_path.contains("/downloads/")
            || path_matches_os_root(&lower_path, "/home/")
            || path_matches_os_root(&lower_path, "/root/")
            || path_matches_os_root(&lower_path, "/etc/")
        {
            0u8
        } else {
            1u8
        };
        candidates.push((tier, idx));
    }

    candidates.sort_by_key(|&(tier, idx)| (tier, idx));
    candidates.truncate(MAX_FAST_IOC_FILES);

    let mut all_iocs: Vec<IocHitRecord> = Vec::new();
    let mut seen_file_ioc: HashSet<(usize, String, String, u64)> = HashSet::new();

    for (_, idx) in candidates {
        let entry = &mut files[idx];
        let Ok(bytes) =
            read_entry_bytes_via_device_with_bitlocker(dev, bl_devs, entry, 0, entry.size as usize)
        else {
            continue;
        };
        let first_disk_off = entry.first_sector.map(|s| s.saturating_mul(512));
        for mut hit in rules_engine.scan_bytes(&bytes, Some(entry.id), first_disk_off) {
            if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                continue;
            }
            merge_ioc_clue(&mut entry.iocs, hit.category.clone(), hit.value.clone());
            hit.file_id = Some(entry.id);
            if hit.disk_offset.is_none() {
                hit.disk_offset = resolve_entry_disk_offset(entry, hit.file_offset);
            }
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

    for (idx, hit) in all_iocs.iter_mut().enumerate() {
        hit.id = (idx + 1) as u64;
    }
    all_iocs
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
    on_hash_progress: F,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String>
where
    F: FnMut(u64, u64),
{
    load_and_analyze_evidence_cancellable(
        case_dir,
        evidence_path,
        override_dbr_sector,
        None,
        on_hash_progress,
    )
}

/// Cancellable variant of `load_and_analyze_evidence`. When `cancel` flips to `true`, aborts before case DB writes.
pub fn load_and_analyze_evidence_cancellable<F>(
    case_dir: &Path,
    evidence_path: &Path,
    override_dbr_sector: Option<u64>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    mut on_hash_progress: F,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String>
where
    F: FnMut(u64, u64),
{
    let check_cancel = || -> Result<(), String> {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            Err("任务已由取证人员取消".to_string())
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    let initial_meta = load_case_meta(case_dir)?;

    if let Err(err_msg) = check_physical_isolation(case_dir, evidence_path) {
        let _ = append_log(
            case_dir,
            &initial_meta.actor,
            "ISOLATION_BLOCK",
            &evidence_path.to_string_lossy().replace('\\', "/"),
            AuditStatus::Blocked,
        );
        return Err(err_msg);
    }

    let dev: Arc<dyn VirtualBlockDevice> = open_image_device(evidence_path)?;
    let paths = image_paths(dev.as_ref(), evidence_path);
    for path in &paths {
        check_physical_isolation(case_dir, path)?;
    }

    let is_large_disk =
        dev.logical_size() >= LARGE_DISK_HASH_DEFER_THRESHOLD && override_dbr_sector.is_none();
    let tsk_status = probe_tsk_status();
    let fast_volume_opt = if is_large_disk {
        let raw_stream = DeviceAsImageStream(Arc::clone(&dev));
        probe_volume_with_candidates(&raw_stream, None, Some(Vec::new()), tsk_status.clone()).ok()
    } else {
        None
    };

    let used_fast_mount = fast_volume_opt.is_some();
    let (
        mut volume,
        mut fs_out,
        mut all_iocs,
        carved_hits,
        mut super_timeline,
        host_artifacts,
        hash_res,
        parts,
    ) = if let Some(mut volume) = fast_volume_opt {
        on_hash_progress(5, 100);
        let mut parts = Vec::with_capacity(paths.len());
        let mut total_part_bytes: u64 = 0;
        for p in &paths {
            let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            total_part_bytes = total_part_bytes.saturating_add(sz);
            parts.push(crate::case_store::EvidencePart {
                path: p.clone(),
                size: sz,
                sha256: "Pending".to_string(),
            });
        }
        let hash_res = crate::hasher::HashResult {
            sha256: "Pending".to_string(),
            md5: dev
                .container_info()
                .e01_embedded_md5
                .clone()
                .unwrap_or_else(|| "Pending".to_string()),
            blake3: "Pending".to_string(),
            total_bytes: total_part_bytes,
        };

        let raw_stream = DeviceAsImageStream(Arc::clone(&dev));
        let mut tz = TimezoneConfig::default();
        let skip_fast = Some(0u64);

        let mut fs_out: FsScanOutput = if volume.partitions.len() > 1 {
            scan_all_partitions_with_options(&raw_stream, &volume, &tz, skip_fast)?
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
            scan_partition_with_tz(&raw_stream, bpb, part_idx, &tz, skip_fast)?
        };
        on_hash_progress(65, 100);

        let (detected_reg_tz, mut parser_events, mut host_artifacts) =
            inspect_os_artifacts(dev.as_ref(), &fs_out.files);
        if let Some(reg_tz) = detected_reg_tz {
            if reg_tz.utc_offset_seconds != tz.utc_offset_seconds
                && has_fat_or_exfat_files(&fs_out.files)
            {
                tz = reg_tz;
                fs_out = if volume.partitions.len() > 1 {
                    scan_all_partitions_with_options(&raw_stream, &volume, &tz, skip_fast)?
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
                    scan_partition_with_tz(&raw_stream, bpb, part_idx, &tz, skip_fast)?
                };
                let (_, refreshed_parser_evs, refreshed_artifacts) =
                    inspect_os_artifacts(dev.as_ref(), &fs_out.files);
                parser_events = refreshed_parser_evs;
                host_artifacts = refreshed_artifacts;
            } else {
                tz = reg_tz;
            }
        }
        on_hash_progress(75, 100);
        check_cancel()?;

        let rules_engine = RulesEngine::new_default();
        let all_iocs =
            collect_fast_mode_user_iocs(dev.as_ref(), &mut fs_out.files, &rules_engine);
        let carved_hits: Vec<crate::types::CarvedHit> = Vec::new();

        let mut extra_timeline = std::mem::take(&mut fs_out.deep_timeline);
        extra_timeline.extend(parser_events);
        extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
        let super_timeline =
            build_prioritized_super_timeline(&fs_out.files, &extra_timeline, &tz);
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
        volume.struct_params.push(KeyValuePair {
            key: "整盘快速挂载模式".to_string(),
            value: "大镜像 (>= 2 GiB) 已启用元数据结构优先扫描，单文件哈希/预览按需实时读取"
                .to_string(),
        });
        on_hash_progress(85, 100);

        (
            volume,
            fs_out,
            all_iocs,
            carved_hits,
            super_timeline,
            host_artifacts,
            hash_res,
            parts,
        )
    } else {
        let page_cache = Arc::new(SinglePassPageCache::new());
        let rules_engine = Arc::new(RulesEngine::new_default());
        let mut raw_stream_iocs: Vec<IocHitRecord> = Vec::new();

        let pipeline_out = run_single_pass_pipeline_cancellable(
            Arc::clone(&dev),
            Some(evidence_path),
            &PipelineConfig::default(),
            cancel,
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
        check_cancel()?;

        let (hash_res, parts) = if let Some(hash) =
            pipeline_out.container_hash.filter(|_| paths.len() == 1)
        {
            on_hash_progress(hash.total_bytes, hash.total_bytes);
            let part = crate::case_store::EvidencePart {
                path: paths[0].clone(),
                size: hash.total_bytes,
                sha256: hash.sha256.clone(),
            };
            (hash, vec![part])
        } else {
            hash_parts_cancellable(&paths, cancel, &mut on_hash_progress)?
        };
        check_cancel()?;

        let cached_dev: Arc<dyn VirtualBlockDevice> =
            Arc::new(SinglePassCachedDevice::new(Arc::clone(&dev), Arc::clone(&page_cache)));
        let cached_stream = DeviceAsImageStream(Arc::clone(&cached_dev));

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

        let mut fs_out: FsScanOutput = if override_dbr_sector.is_none() && volume.partitions.len() > 1
        {
            scan_all_partitions_with_options(&cached_stream, &volume, &tz, skip_hash_above)?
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

        // Inspect Registry Hives, EVTX, & Linux artifacts; if OS timezone differs, re-normalize FAT/exFAT
        let (detected_reg_tz, mut parser_events, mut host_artifacts) =
            inspect_os_artifacts(cached_dev.as_ref(), &fs_out.files);
        if let Some(reg_tz) = detected_reg_tz {
            if reg_tz.utc_offset_seconds != tz.utc_offset_seconds
                && has_fat_or_exfat_files(&fs_out.files)
            {
                tz = reg_tz;
                fs_out = if override_dbr_sector.is_none() && volume.partitions.len() > 1 {
                    scan_all_partitions_with_options(&cached_stream, &volume, &tz, skip_hash_above)?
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
                let (_, refreshed_parser_evs, refreshed_artifacts) =
                    inspect_os_artifacts(cached_dev.as_ref(), &fs_out.files);
                parser_events = refreshed_parser_evs;
                host_artifacts = refreshed_artifacts;
            } else {
                tz = reg_tz;
            }
        }

        if fs_out.files.is_empty() {
            let orphan_cands = crate::sector_probe::scan_orphan_fat_tables(
                &cached_stream,
                &volume.candidate_dbrs,
            );
            let orphan_count = orphan_cands.len();
            for c in orphan_cands {
                if !volume.candidate_dbrs.iter().any(|x| x.sector == c.sector) {
                    volume.candidate_dbrs.push(c);
                }
            }
            volume.empty_volume_detected = true;
            volume.has_boot_anomaly = true;
            let orphan_hint = if orphan_count > 0 {
                format!("（含 {orphan_count} 组孤儿 FAT32 虚拟重组候选）")
            } else {
                String::new()
            };
            let msg = format!(
                "检测到引导扇区 #{} 下文件目录表为空（可能已被格式化清空），已扫描到 {} 个候选引导扇区{orphan_hint}，请尝试切换重定位。",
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

        check_cancel()?;
        let all_iocs = enrich_documents_and_collect_iocs(
            cached_dev.as_ref(),
            &mut fs_out.files,
            &rules_engine,
            &raw_stream_iocs,
        );

        check_cancel()?;
        let carved_hits = carver::carve_unallocated(cached_dev.as_ref(), &fs_out.alloc_map)?;

        let mut extra_timeline = std::mem::take(&mut fs_out.deep_timeline);
        extra_timeline.extend(parser_events);
        extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
        let super_timeline =
            build_prioritized_super_timeline(&fs_out.files, &extra_timeline, &tz);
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

        (
            volume,
            fs_out,
            all_iocs,
            carved_hits,
            super_timeline,
            host_artifacts,
            hash_res,
            parts,
        )
    };

    check_cancel()?;
    tsk::annotate_raw(&mut volume, evidence_path);
    let norm_ev_path = crate::case_store::normalize_existing_path(evidence_path)
        .to_string_lossy()
        .replace('\\', "/");

    let _guard = lock_case(case_dir)?;
    let previous = load_case_meta(case_dir)?;
    check_snapshot_binding(&initial_meta, &previous)?;
    let mut meta = previous.clone();
    meta.source_image = Some(SourceEvidenceMeta {
        source_id: "src-001".to_string(),
        display_name: evidence_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("evidence")
            .to_string(),
        group_name: "默认分组".to_string(),
        kind: crate::types::EvidenceKind::DiskImage,
        path: norm_ev_path.clone(),
        container_format: volume.container.format_name.clone(),
        total_bytes: hash_res.total_bytes,
        initial_sha256: hash_res.sha256.clone(),
        initial_md5: hash_res.md5,
        parts,
        parse_status: crate::types::SourceParseStatus::ReadyL3,
        parse_tier: crate::types::IngestTier::L3DeepFull,
        active_dbr_sector: Some(volume.active_dbr_sector),
        added_at_utc: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        file_count: fs_out.files.len(),
        ioc_count: all_iocs.len(),
        ..Default::default()
    });
    meta.active_dbr_sector = Some(volume.active_dbr_sector);
    meta.sources.clear();
    meta.normalize_sources();

    let store = CaseSqliteStore::open_or_create(case_dir)?;
    store.publish_index(
        volume.active_dbr_sector,
        &volume,
        &mut fs_out.files,
        &mut all_iocs,
        &carved_hits,
        &mut super_timeline,
        Some(&previous),
        Some(&meta),
    )?;
    store.save_host_artifacts(&host_artifacts)?;
    write_meta_mirror(case_dir, &meta)?;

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
        if used_fast_mount { "SHA256_DEFERRED" } else { "SHA256_STREAM_FIX" },
        &format!("SHA-256: {} ({} B)", hash_res.sha256, hash_res.total_bytes),
        if used_fast_mount { AuditStatus::Warn } else { AuditStatus::Success },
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
    if used_fast_mount {
        on_hash_progress(100, 100);
    }

    Ok((volume, fs_out.files))
}

fn check_snapshot_binding(
    before: &case_store::CaseMeta,
    after: &case_store::CaseMeta,
) -> Result<(), String> {
    let binding = |meta: &case_store::CaseMeta| {
        meta.source_image
            .as_ref()
            .map(|s| (s.path.clone(), s.initial_sha256.clone()))
    };
    if binding(before) != binding(after) || before.active_dbr_sector != after.active_dbr_sector {
        return Err("案件镜像或卷已切换，请重新执行操作".into());
    }
    Ok(())
}

/// 在内存中切换虚拟引导扇区起点（DBR 重定位），复用已缓存候选列表与 SQLite WAL 索引，不重扫整盘、不修改原始证据任意字节。
pub fn relocate_virtual_dbr(
    case_dir: &Path,
    new_dbr_sector: u64,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String> {
    let initial_meta = load_case_meta(case_dir)?;
    let src = initial_meta
        .source_image
        .as_ref()
        .ok_or_else(|| "当前案件尚未绑定只读原始证据镜像。".to_string())?;
    let ev_path = Path::new(&src.path);

    if let Err(err_msg) = check_physical_isolation(case_dir, ev_path) {
        let _ = append_log(
            case_dir,
            &initial_meta.actor,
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
    let existing_carved = store.query_carved_hits(0, usize::MAX)?;

    let dev = open_image_device(ev_path)?;
    let stream = DeviceAsImageStream(Arc::clone(&dev));
    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume_with_candidates(
        &stream,
        Some(new_dbr_sector),
        cached_cands,
        tsk_status,
    )?;

    tsk::annotate_raw(&mut volume, ev_path);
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
    let is_large_disk = dev.logical_size() >= LARGE_DISK_HASH_DEFER_THRESHOLD;
    let skip_hash_above = if is_large_disk {
        Some(0u64)
    } else {
        None
    };

    let mut fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
    let (detected_reg_tz, mut parser_events, mut host_artifacts) =
        inspect_os_artifacts(dev.as_ref(), &fs_out.files);
    if let Some(reg_tz) = detected_reg_tz {
        if reg_tz.utc_offset_seconds != tz.utc_offset_seconds
            && has_fat_or_exfat_files(&fs_out.files)
        {
            tz = reg_tz;
            fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
            let (_, refreshed, refreshed_arts) =
                inspect_os_artifacts(dev.as_ref(), &fs_out.files);
            parser_events = refreshed;
            host_artifacts = refreshed_arts;
        } else {
            tz = reg_tz;
        }
    }

    let mut all_iocs = if is_large_disk {
        Vec::new()
    } else {
        let rules_engine = RulesEngine::new_default();
        enrich_documents_and_collect_iocs(
            dev.as_ref(),
            &mut fs_out.files,
            &rules_engine,
            &[],
        )
    };

    let mut extra_timeline = fs_out.deep_timeline;
    extra_timeline.extend(parser_events);
    extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
    let mut super_timeline =
        build_prioritized_super_timeline(&fs_out.files, &extra_timeline, &tz);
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

    let _guard = lock_case(case_dir)?;
    let previous = load_case_meta(case_dir)?;
    check_snapshot_binding(&initial_meta, &previous)?;
    let mut meta = previous.clone();
    meta.active_dbr_sector = Some(new_dbr_sector);
    if let Some(aid) = meta.active_source_id.clone() {
        if let Some(s) = meta.sources.iter_mut().find(|s| s.source_id == aid) {
            s.active_dbr_sector = Some(new_dbr_sector);
            s.dbr_override = true;
        }
    } else if let Some(s) = meta.sources.first_mut() {
        s.active_dbr_sector = Some(new_dbr_sector);
        s.dbr_override = true;
    }
    meta.normalize_sources();
    store.publish_index(
        new_dbr_sector,
        &volume,
        &mut fs_out.files,
        &mut all_iocs,
        &existing_carved,
        &mut super_timeline,
        Some(&previous),
        Some(&meta),
    )?;
    store.save_host_artifacts(&host_artifacts)?;
    write_meta_mirror(case_dir, &meta)?;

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

/// Multi-source DBR virtual relocation scoped to a specific `source_id`.
/// Commits via `publish_source_index` so other sources in the case remain intact.
pub fn relocate_source_virtual_dbr(
    case_dir: &Path,
    source_id: &str,
    new_dbr_sector: u64,
) -> Result<(VolumeAnalysis, Vec<ForensicFileEntry>), String> {
    let initial_meta = load_case_meta(case_dir)?;
    if initial_meta.sources.len() <= 1
        && initial_meta.active_source_id.as_deref().unwrap_or("src-001") == source_id
    {
        return relocate_virtual_dbr(case_dir, new_dbr_sector);
    }
    let src = initial_meta
        .find_source(source_id)
        .cloned()
        .ok_or_else(|| format!("未找到检材 '{source_id}'。"))?;
    if !matches!(
        src.kind,
        crate::types::EvidenceKind::DiskImage | crate::types::EvidenceKind::CompositeDisk
    ) {
        return Err(format!(
            "检材 '{}' ({}) 不支持引导扇区重定位。",
            src.source_id,
            src.kind.display_label()
        ));
    }
    let pool = DevicePool::new(2);
    let dev = pool.get_or_open(case_dir, &src)?;
    let store = CaseSqliteStore::open_or_create(case_dir)?;
    let cached_cands = store
        .load_source_volume(source_id)?
        .map(|(_, v)| v.candidate_dbrs);

    let stream = DeviceAsImageStream(Arc::clone(&dev));
    let tsk_status = probe_tsk_status();
    let mut volume = probe_volume_with_candidates(
        &stream,
        Some(new_dbr_sector),
        cached_cands,
        tsk_status,
    )?;
    tsk::annotate_raw(&mut volume, Path::new(&src.path));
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

    let mut tz = src
        .timezone_offset_secs
        .map(|off| TimezoneConfig {
            utc_offset_seconds: off,
            label: src.timezone_label.clone().unwrap_or_default(),
            source: "SourceOverride".to_string(),
        })
        .unwrap_or_default();
    let is_large_disk = dev.logical_size() >= LARGE_DISK_HASH_DEFER_THRESHOLD;
    let skip_hash_above = if is_large_disk { Some(0u64) } else { None };
    let mut fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
    let (detected_reg_tz, mut parser_events, mut host_artifacts) =
        inspect_os_artifacts(dev.as_ref(), &fs_out.files);
    if src.timezone_offset_secs.is_none() {
        if let Some(reg_tz) = detected_reg_tz {
            if reg_tz.utc_offset_seconds != tz.utc_offset_seconds
                && has_fat_or_exfat_files(&fs_out.files)
            {
                tz = reg_tz;
                fs_out = scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?;
                let (_, r_ev, r_ha) = inspect_os_artifacts(dev.as_ref(), &fs_out.files);
                parser_events = r_ev;
                host_artifacts = r_ha;
            } else {
                tz = reg_tz;
            }
        }
    }

    let mut all_iocs = if is_large_disk {
        Vec::new()
    } else {
        let rules_engine = RulesEngine::new_default();
        enrich_documents_and_collect_iocs(dev.as_ref(), &mut fs_out.files, &rules_engine, &[])
    };
    let mut extra_timeline = std::mem::take(&mut fs_out.deep_timeline);
    extra_timeline.extend(parser_events);
    extra_timeline.extend(collect_exif_timeline_events(&fs_out.files));
    let mut super_timeline = build_prioritized_super_timeline(&fs_out.files, &extra_timeline, &tz);
    let bursts = detect_timeline_bursts(&super_timeline, 60);
    let anomaly_bursts = bursts.iter().filter(|b| b.is_burst_anomaly).count();
    append_volume_analysis_notes(
        &mut volume,
        &tz,
        0,
        super_timeline.len(),
        anomaly_bursts,
        &fs_out.extra_notes,
    );

    for f in &mut fs_out.files {
        f.source_id = source_id.to_string();
    }
    for h in &mut all_iocs {
        h.source_id = source_id.to_string();
    }
    for t in &mut super_timeline {
        t.source_id = source_id.to_string();
    }
    for ha in &mut host_artifacts {
        ha.source_id = source_id.to_string();
    }

    let _guard = lock_case(case_dir)?;
    let mut meta = load_case_meta(case_dir)?;
    if let Some(s) = meta.find_source_mut(source_id) {
        s.active_dbr_sector = Some(new_dbr_sector);
        s.dbr_override = true;
        s.file_count = fs_out.files.len();
        s.ioc_count = all_iocs.len();
    }
    if meta.active_source_id.as_deref() == Some(source_id) {
        meta.active_dbr_sector = Some(new_dbr_sector);
        meta.source_image = meta.find_source(source_id).cloned();
    }
    meta.normalize_sources();
    crate::case_store::save_meta_locked(case_dir, &meta)?;

    let mut existing_carved = store
        .query_carved_hits_scoped(None, None, Some(source_id), None, 0, usize::MAX)
        .unwrap_or_default();
    store.publish_source_index(
        source_id,
        new_dbr_sector,
        &volume,
        &mut fs_out.files,
        &mut all_iocs,
        &mut existing_carved,
        &mut super_timeline,
        &mut host_artifacts,
        &meta,
    )?;
    write_meta_mirror(case_dir, &meta)?;

    append_log(
        case_dir,
        &meta.actor,
        "VIRTUAL_DBR_RELOCATE",
        &format!(
            "source_id={source_id} 重定位至引导扇区 #{new_dbr_sector} (检出 {} 个文件)",
            fs_out.files.len()
        ),
        AuditStatus::Success,
    )?;

    Ok((volume, fs_out.files))
}

/// Compares a user-supplied known MD5 (32 hex) or SHA-256 (64 hex) against the bound evidence
/// image of `case_dir`, persists the verdict on `SourceEvidenceMeta`, and writes an audit record.
pub fn verify_case_expected_hash(
    case_dir: &Path,
    expected_hash: &str,
) -> Result<(&'static str, bool, String), String> {
    let meta = load_case_meta(case_dir)?;
    let src = meta
        .source_image
        .as_ref()
        .ok_or_else(|| "当前案件尚未装载原始证据镜像。".to_string())?;
    let cleaned: String = expected_hash
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() == 64 && src.initial_sha256 == "Pending" {
        return Err("当前大镜像采用快速挂载模式（整盘 SHA-256 延迟计算），暂不可直接比对 SHA-256；可比对 E01 内嵌 MD5 或先执行整盘校验。".to_string());
    }
    if cleaned.len() == 32 && src.initial_md5 == "Pending" {
        return Err("当前大镜像采用快速挂载模式（整盘 MD5 延迟计算），暂不可直接比对 MD5；请先执行整盘校验。".to_string());
    }
    let (algo, matched) =
        crate::case_store::check_expected_hash(expected_hash, &src.initial_md5, &src.initial_sha256)?;
    let observed = if algo == "MD5" {
        src.initial_md5.clone()
    } else {
        src.initial_sha256.clone()
    };
    crate::case_store::update_source_meta(case_dir, src, |m| {
        if let Some(s) = m.source_image.as_mut() {
            s.expected_hash = Some(format!("{algo}:{cleaned}"));
            s.expected_hash_match = Some(matched);
        }
    })?;
    let detail = format!("expected {algo}={cleaned} vs actual={observed} => match={matched}");
    let _ = append_log(
        case_dir,
        &meta.actor,
        if matched {
            "EXPECTED_HASH_MATCH"
        } else {
            "EXPECTED_HASH_MISMATCH"
        },
        &detail,
        if matched {
            AuditStatus::Success
        } else {
            AuditStatus::Warn
        },
    );
    Ok((algo, matched, observed))
}

/// Streams indexed case files in bounded keyset-cursor batches and scans them in parallel across
/// CPU cores using `engine`, checking both indexed `strings_preview` snippets and on-disk byte
/// windows (`<= 256 KiB`), without the old 5,000-file truncation or empty `searchable_text` bug.
#[allow(clippy::too_many_arguments)]
pub fn scan_case_files_with_rules<F>(
    case_dir: &Path,
    engine: &RulesEngine,
    dev: Option<&dyn VirtualBlockDevice>,
    custom_only: bool,
    has_yara_rules: bool,
    max_files: Option<usize>,
    max_matches: usize,
    on_progress: F,
) -> Result<(usize, Vec<IocHitRecord>), String>
where
    F: FnMut(usize, usize),
{
    scan_case_files_with_rules_cancellable(
        case_dir,
        engine,
        dev,
        custom_only,
        has_yara_rules,
        max_files,
        max_matches,
        None,
        on_progress,
    )
}

/// Cancellable variant of `scan_case_files_with_rules`.
#[allow(clippy::too_many_arguments)]
pub fn scan_case_files_with_rules_cancellable<F>(
    case_dir: &Path,
    engine: &RulesEngine,
    dev: Option<&dyn VirtualBlockDevice>,
    custom_only: bool,
    has_yara_rules: bool,
    max_files: Option<usize>,
    max_matches: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    on_progress: F,
) -> Result<(usize, Vec<IocHitRecord>), String>
where
    F: FnMut(usize, usize),
{
    scan_case_files_with_rules_filtered(
        case_dir,
        engine,
        dev,
        &FileQueryFilter::default(),
        None,
        custom_only,
        has_yara_rules,
        max_files,
        max_matches,
        cancel,
        on_progress,
    )
}

/// Scoped, filter-aware custom rule scan supporting `source_id`, `group_name`,
/// `parent_dir`, `path_prefix`, `extension`, `pill`, and explicit `file_ids`.
#[allow(clippy::too_many_arguments)]
pub fn scan_case_files_with_rules_filtered<F>(
    case_dir: &Path,
    engine: &RulesEngine,
    dev: Option<&dyn VirtualBlockDevice>,
    filter: &FileQueryFilter,
    explicit_file_ids: Option<&[usize]>,
    custom_only: bool,
    has_yara_rules: bool,
    max_files: Option<usize>,
    max_matches: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    mut on_progress: F,
) -> Result<(usize, Vec<IocHitRecord>), String>
where
    F: FnMut(usize, usize),
{
    let conn = crate::case_sqlite::open_read_connection_at(case_dir)?;
    let explicit_rows = if let Some(ids) = explicit_file_ids.filter(|s| !s.is_empty()) {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        Some(store.query_files_by_ids(
            ids,
            filter.source_id.as_deref(),
            filter.group_name.as_deref(),
        )?)
    } else {
        None
    };
    let total_files = match &explicit_rows {
        Some(rows) => rows.len(),
        None => query_files_count_on_conn(&conn, filter).unwrap_or(0),
    };
    let target_total = max_files.map(|m| m.min(total_files)).unwrap_or(total_files);
    let bundle = engine.snapshot();
    let case_meta_opt = load_case_meta(case_dir).ok();
    let pool = crate::block_dev::DevicePool::default();
    let workers = std::thread::available_parallelism()
        .map(|p| p.get().min(8))
        .unwrap_or(1);

    let mut after_id: Option<usize> = None;
    let mut explicit_offset = 0usize;
    let mut scanned = 0usize;
    let mut matched: Vec<IocHitRecord> = Vec::new();
    const SCAN_BATCH_ROWS: usize = 512;

    loop {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }
        if matched.len() >= max_matches {
            break;
        }
        let remaining = match max_files {
            Some(cap) => {
                if scanned >= cap {
                    break;
                }
                (cap - scanned).min(SCAN_BATCH_ROWS)
            }
            None => SCAN_BATCH_ROWS,
        };
        let (batch, has_more) = if let Some(rows) = &explicit_rows {
            if explicit_offset >= rows.len() {
                (Vec::new(), false)
            } else {
                let end = (explicit_offset + remaining).min(rows.len());
                let slice = rows[explicit_offset..end].to_vec();
                explicit_offset = end;
                (slice, explicit_offset < rows.len())
            }
        } else {
            let (b, more) = crate::case_sqlite::query_files_cursor_on_conn(
                &conn,
                filter,
                after_id,
                None,
                remaining,
            )?;
            after_id = b.last().map(|f| f.id);
            (b, more)
        };
        if batch.is_empty() {
            break;
        }
        let batch_len = batch.len();

        let scan_one = |entry: &ForensicFileEntry| -> Vec<IocHitRecord> {
            let base_off = entry.first_sector.map(|s| s.saturating_mul(512));
            let (text_src, _) = resolve_entry_extracted_text(dev, entry);
            let mut file_hits = if !text_src.is_empty() {
                bundle.scan_bytes_with_context(text_src.as_bytes(), Some(entry.id), base_off)
            } else {
                Vec::new()
            };
            let skip_raw_media = !has_yara_rules && is_compressed_media_or_binary(entry);
            if file_hits.is_empty()
                && !skip_raw_media
                && entry.size > 0
                && entry.size <= 256 * 1024
                && !entry.extent_blob.is_empty()
            {
                let raw_opt = if let Some(src) = case_meta_opt
                    .as_ref()
                    .and_then(|m| m.find_source(&entry.source_id))
                    .filter(|s| {
                        dev.is_none()
                            || s.kind == crate::types::EvidenceKind::LogicalArchive
                            || entry
                                .extent_blob
                                .starts_with(crate::block_dev::BLKR_EXTENT_MAGIC)
                            || case_meta_opt.as_ref().is_some_and(|m| m.sources.len() > 1)
                    })
                {
                    crate::block_dev::read_source_entry_window(
                        case_dir,
                        &pool,
                        src,
                        entry,
                        0,
                        entry.size as usize,
                    )
                    .ok()
                } else if let Some(d) = dev {
                    crate::case_sqlite::read_entry_window(d, entry, 0, entry.size as usize).ok()
                } else {
                    None
                };
                if let Some(raw) = raw_opt {
                    file_hits = bundle.scan_bytes_with_context(&raw, Some(entry.id), base_off);
                }
            }
            if custom_only {
                file_hits.retain(|h| {
                    h.rule_id
                        .as_deref()
                        .is_some_and(|id| id.starts_with("toml.") || id.starts_with("yara."))
                });
            }
            for hit in &mut file_hits {
                hit.file_id = Some(entry.id);
            }
            file_hits
        };

        let batch_hits: Vec<Vec<IocHitRecord>> = if batch.len() >= 32 && workers > 1 {
            let chunk_sz = batch.len().div_ceil(workers);
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for sub in batch.chunks(chunk_sz) {
                    handles.push(s.spawn(move || {
                        let mut out = Vec::new();
                        for entry in sub {
                            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                                break;
                            }
                            let hits = scan_one(entry);
                            if !hits.is_empty() {
                                out.push(hits);
                            }
                        }
                        out
                    }));
                }
                let mut flat = Vec::new();
                for h in handles {
                    if let Ok(part) = h.join() {
                        flat.extend(part);
                    }
                }
                flat
            })
        } else {
            let mut out = Vec::new();
            for entry in &batch {
                if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                    break;
                }
                let hits = scan_one(entry);
                if !hits.is_empty() {
                    out.push(hits);
                }
            }
            out
        };
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }

        for hits in batch_hits {
            for hit in hits {
                matched.push(hit);
                if matched.len() >= max_matches {
                    break;
                }
            }
            if matched.len() >= max_matches {
                break;
            }
        }

        scanned += batch_len;
        on_progress(scanned, target_total.max(scanned));
        if !has_more {
            break;
        }
    }

    Ok((scanned, matched))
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

    pub fn current_sort_by(&self) -> FileSortBy {
        self.filter.lock().unwrap().sort_by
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


#[cfg(test)]
pub(crate) fn assert_pure_volume_import(data: &[u8], fs_kind: &str, expected: usize) {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("disk.img");
    std::fs::write(&path, data).unwrap();
    let meta = case_store::create_case(tmp.path(), "volume", "tester").unwrap();
    let dir = Path::new(&meta.case_dir);
    let (vol, files) = load_and_analyze_evidence(dir, &path, None, |_, _| {}).unwrap();
    assert_eq!(vol.bpb.unwrap().fs_kind, fs_kind);
    assert!(!vol.has_boot_anomaly);
    assert_eq!(files.len(), expected);
    assert_eq!(
        CaseSqliteStore::open_or_create(dir)
            .unwrap()
            .query_files_count(&FileQueryFilter::default())
            .unwrap(),
        expected
    );
}

#[cfg(test)]
mod ioc_filter_tests {
    use super::*;

    #[test]
    fn large_png_skips_raw_idat_ioc_noise_but_keeps_metadata_iocs() {
        let mut raw_png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        raw_png.resize(300 * 1024, 0x00);
        // Embed fake IPv6 stubs and an IPv4 inside raw compressed IDAT region (> 256 KB)
        let noise = b" 98:: ::ce ::99 198.51.100.77 ";
        raw_png[1024..1024 + noise.len()].copy_from_slice(noise);
        let tmp = tempfile::TempDir::new().unwrap();
        let img_path = tmp.path().join("png_disk.img");
        std::fs::write(&img_path, &raw_png).unwrap();
        let dev = crate::block_dev::open_image_device(&img_path).unwrap();

        let mut png_noise_only = ForensicFileEntry::default();
        png_noise_only.id = 1;
        png_noise_only.name = "00000-916266754.png".to_string();
        png_noise_only.path = "/00000-916266754.png".to_string();
        png_noise_only.extension = "png".to_string();
        png_noise_only.size = raw_png.len() as u64;
        png_noise_only.header_hex_16 = "89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52".to_string();
        png_noise_only.extent_blob =
            crate::types::encode_extents(&[(0, 0, raw_png.len() as u64)]);
        png_noise_only.first_sector = Some(0);
        png_noise_only.searchable_text = String::new();

        let mut png_with_meta_ioc = png_noise_only.clone();
        png_with_meta_ioc.id = 2;
        png_with_meta_ioc.name = "meta.png".to_string();
        png_with_meta_ioc.path = "/meta.png".to_string();
        png_with_meta_ioc.searchable_text = "Comment: c2=2001:db8::1".to_string();

        let mut files = vec![png_noise_only, png_with_meta_ioc];
        let engine = RulesEngine::new_default();
        let all_iocs = enrich_documents_and_collect_iocs(dev.as_ref(), &mut files, &engine, &[]);

        assert!(
            files[0].iocs.is_empty(),
            "large PNG without metadata IOCs must not pick up raw IDAT noise: {:?}",
            files[0].iocs
        );
        assert!(
            files[1]
                .iocs
                .iter()
                .any(|c| c.category == "IP" && c.value == "2001:db8::1"),
            "PNG with real metadata IOC must retain it: {:?}",
            files[1].iocs
        );
        assert!(all_iocs.iter().all(|h| h.file_id != Some(1)));
    }

    #[test]
    fn lvm2_prefixed_paths_match_os_roots_and_fast_iocs() {
        assert!(path_matches_os_root("/ubuntu-lv/etc/tor/torrc", "/etc/"));
        assert!(path_matches_os_root("/etc/tor/torrc", "/etc/"));
        assert!(path_matches_os_root("/vg0-root/home/admin/.bash_history", "/home/"));
        assert!(!path_matches_os_root("/ubuntu-lv/var/cache/apt/pkg.bin", "/etc/"));

        let tmp = tempfile::TempDir::new().unwrap();
        let cfg = b"c2_url=http://198.51.100.42:8080/beacon\nadmin_ip=203.0.113.99\n";
        let mut raw = vec![0u8; 512];
        raw[..cfg.len()].copy_from_slice(cfg);
        let img_path = tmp.path().join("lvm2_fast_ioc.img");
        std::fs::write(&img_path, &raw).unwrap();
        let dev = crate::block_dev::open_image_device(&img_path).unwrap();

        let mut e = ForensicFileEntry::default();
        e.id = 1;
        e.name = "c2.conf".to_string();
        e.path = "/ubuntu-lv/etc/c2.conf".to_string();
        e.extension = "conf".to_string();
        e.size = cfg.len() as u64;
        e.extent_blob = crate::types::encode_extents(&[(0, 0, cfg.len() as u64)]);
        e.first_sector = Some(0);

        let mut files = vec![e];
        let engine = RulesEngine::new_default();
        let hits = collect_fast_mode_user_iocs(dev.as_ref(), &mut files, &engine);
        assert!(
            hits.iter().any(|h| h.value.contains("198.51.100.42")),
            "expected LVM2-prefixed /ubuntu-lv/etc/ file to yield IOCs: {hits:?}"
        );
    }
}
