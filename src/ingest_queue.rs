//! Multi-source heterogeneous evidence ingestion pipeline (L1 / L2 / L3 tiered)
//! and bounded background ingest queue manager (`IngestQueueManager`).

use crate::audit_logger::{append_log, AuditStatus};
use crate::block_dev::logical_zip::scan_logical_archive;
use crate::block_dev::memory_raw::{probe_memory_dump, probe_standalone_artifact, LinearFileDevice};
use crate::block_dev::{DeviceAsImageStream, DevicePool};
use crate::case_sqlite::CaseSqliteStore;
use crate::case_store::{
    check_source_isolation, load_case_meta, lock_case, update_case_source_entry,
    write_meta_mirror, EvidencePart, SourceEvidenceMeta,
};
use crate::fs_scanner::{
    probe_tsk_status, scan_all_partitions_with_context, scan_partition_with_tz, FsScanOutput,
};
use crate::hasher::{hash_parts_cancellable, image_paths};
use crate::rules_engine::RulesEngine;
use crate::strings_ioc::extract_ioc_clues;
use crate::timeline::detect_timeline_bursts;
use crate::types::{
    CarvedHit, EvidenceKind, HostArtifactRecord, IngestTier, IocClue, SourceParseStatus,
    TimelineEvent, TimezoneConfig, VirtualBlockDevice,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIngestOptions {
    pub tier: IngestTier,
    pub run_rules: bool,
    pub run_carver: bool,
    pub compute_sha256: bool,
}

impl Default for SourceIngestOptions {
    fn default() -> Self {
        Self {
            tier: IngestTier::L3DeepFull,
            run_rules: true,
            run_carver: true,
            compute_sha256: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceIngestSummary {
    pub source_id: String,
    pub kind: EvidenceKind,
    pub tier: IngestTier,
    pub parse_status: SourceParseStatus,
    pub file_count: usize,
    pub ioc_count: usize,
    pub carved_count: usize,
    pub timeline_count: usize,
    pub host_artifact_count: usize,
    pub total_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Extracts concise volume/filesystem diagnostic warnings from a `VolumeAnalysis`.
pub fn extract_volume_warnings(volume: &crate::types::VolumeAnalysis) -> Vec<String> {
    const MARKERS: &[&str] = &[
        "全零",
        "无效",
        "失败",
        "未检测到",
        "ZFS",
        "BitLocker",
        "LUKS",
        "受限",
        "截断",
        "抹除",
        "不支持",
        "跳过",
    ];
    let mut out = Vec::new();
    let mut push_unique = |msg: String| {
        let trimmed = msg.trim();
        if !trimmed.is_empty() && !out.iter().any(|x: &String| x == trimmed) && out.len() < 8 {
            out.push(trimmed.to_string());
        }
    };
    if !volume.anomaly_message.trim().is_empty() {
        push_unique(volume.anomaly_message.clone());
    }
    for kv in &volume.struct_params {
        if MARKERS.iter().any(|m| kv.value.contains(m)) {
            push_unique(kv.value.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestJobState {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum IngestQueueEvent {
    Started {
        source_id: String,
        tier: IngestTier,
    },
    Progress {
        source_id: String,
        pct: u8,
        stage: String,
    },
    Completed {
        source_id: String,
        summary: SourceIngestSummary,
    },
    Failed {
        source_id: String,
        error: String,
    },
    Cancelled {
        source_id: String,
    },
    QueueDrained,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IngestQueueSnapshot {
    pub active_source_id: Option<String>,
    pub queued_source_ids: Vec<String>,
    pub paused: bool,
    pub completed_count: usize,
    pub failed_count: usize,
    pub cancelled_count: usize,
    pub last_error: Option<String>,
}

fn format_utc_offset(secs: i32) -> String {
    if secs == 0 {
        return "UTC+0".to_string();
    }
    let sign = if secs >= 0 { '+' } else { '-' };
    let abs = secs.unsigned_abs();
    let h = abs / 3600;
    let m = (abs % 3600) / 60;
    if m == 0 {
        format!("UTC{sign}{h}")
    } else {
        format!("UTC{sign}{h}:{m:02}")
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn mark_source_status(
    case_dir: &Path,
    store: &CaseSqliteStore,
    source_id: &str,
    status: SourceParseStatus,
    tier: IngestTier,
    err_opt: Option<String>,
) {
    let _ = update_case_source_entry(case_dir, source_id, |s| {
        s.parse_status = status;
        s.parse_tier = tier;
        s.parse_error = err_opt.clone();
    });
    if let Ok(meta) = load_case_meta(case_dir) {
        if let Some(src) = meta.find_source(source_id) {
            let _ = store.upsert_evidence_source(src, None);
        }
    }
}

fn acquire_case_ingest_lock(case_dir: &Path) -> Arc<Mutex<()>> {
    static CASE_INGEST_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let canonical = case_dir
        .canonicalize()
        .unwrap_or_else(|_| case_dir.to_path_buf());
    let map = CASE_INGEST_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(canonical)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Executes tiered (L1 / L2 / L3) read-only ingestion for one registered `source_id` inside `case_dir`.
/// Commits atomically via `CaseSqliteStore::publish_source_index` without disturbing other sources.
pub fn ingest_source_tiered<F>(
    case_dir: &Path,
    source_id: &str,
    opts: SourceIngestOptions,
    rules: Option<&RulesEngine>,
    cancel: Option<&AtomicBool>,
    mut on_event: F,
) -> Result<SourceIngestSummary, String>
where
    F: FnMut(IngestQueueEvent),
{
    if is_cancelled(cancel) {
        return Err("检材入库任务已取消".to_string());
    }

    let case_lock = acquire_case_ingest_lock(case_dir);
    let _case_ingest_guard = case_lock.lock().unwrap_or_else(|e| e.into_inner());

    let meta = load_case_meta(case_dir)?;
    let source: SourceEvidenceMeta = meta
        .find_source(source_id)
        .cloned()
        .ok_or_else(|| format!("未在案件 '{}' 中找到检材 '{source_id}'。", meta.case_id))?;

    // Physical isolation / derived-export sandbox checks before any read-only open
    if let Err(err) = check_source_isolation(case_dir, &source) {
        let _ = append_log(
            case_dir,
            &meta.actor,
            "ISOLATION_BLOCK",
            &source.path,
            AuditStatus::Blocked,
        );
        if let Ok(store) = CaseSqliteStore::open_or_create(case_dir) {
            mark_source_status(
                case_dir,
                &store,
                source_id,
                SourceParseStatus::Error,
                opts.tier,
                Some(err.clone()),
            );
        }
        on_event(IngestQueueEvent::Failed {
            source_id: source_id.to_string(),
            error: err.clone(),
        });
        return Err(err);
    }

    let parsing_status = SourceParseStatus::Parsing;
    let ready_status = match opts.tier {
        IngestTier::L0Registered | IngestTier::L1FastStructure => SourceParseStatus::ReadyL1,
        IngestTier::L2Artifacts => SourceParseStatus::ReadyL2,
        IngestTier::L3DeepFull => SourceParseStatus::ReadyL3,
    };

    let store = CaseSqliteStore::open_or_create(case_dir)?;
    mark_source_status(
        case_dir,
        &store,
        source_id,
        parsing_status,
        opts.tier,
        None,
    );
    on_event(IngestQueueEvent::Started {
        source_id: source_id.to_string(),
        tier: opts.tier,
    });
    on_event(IngestQueueEvent::Progress {
        source_id: source_id.to_string(),
        pct: 10,
        stage: format!("开始 {} 解析...", source.kind.display_label()),
    });

    let owned_rules;
    let eff_rules = if let Some(r) = rules {
        r
    } else {
        owned_rules = RulesEngine::new_default();
        &owned_rules
    };

    let eff_tz = if let Some(off) = source.timezone_offset_secs {
        TimezoneConfig {
            utc_offset_seconds: off,
            label: source
                .timezone_label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format_utc_offset(off)),
            source: "SourceOverride".to_string(),
        }
    } else {
        TimezoneConfig::default()
    };

    let res = run_ingest_inner(
        case_dir,
        &meta,
        &source,
        &store,
        opts,
        eff_tz,
        ready_status,
        eff_rules,
        cancel,
        &mut on_event,
    );

    if let Err(ref err_msg) = res {
        if is_cancelled(cancel) {
            mark_source_status(
                case_dir,
                &store,
                source_id,
                SourceParseStatus::Registered,
                source.parse_tier,
                Some("任务已取消".to_string()),
            );
            on_event(IngestQueueEvent::Cancelled {
                source_id: source_id.to_string(),
            });
        } else {
            mark_source_status(
                case_dir,
                &store,
                source_id,
                SourceParseStatus::Error,
                opts.tier,
                Some(err_msg.clone()),
            );
            on_event(IngestQueueEvent::Failed {
                source_id: source_id.to_string(),
                error: err_msg.clone(),
            });
        }
    } else if let Ok(ref summary) = res {
        on_event(IngestQueueEvent::Completed {
            source_id: source_id.to_string(),
            summary: summary.clone(),
        });
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn run_ingest_inner(
    case_dir: &Path,
    meta: &crate::case_store::CaseMeta,
    source: &SourceEvidenceMeta,
    store: &CaseSqliteStore,
    opts: SourceIngestOptions,
    mut tz: TimezoneConfig,
    ready_status: SourceParseStatus,
    eff_rules: &RulesEngine,
    cancel: Option<&AtomicBool>,
    on_event: &mut dyn FnMut(IngestQueueEvent),
) -> Result<SourceIngestSummary, String> {
    let source_id = source.source_id.as_str();
    let pool = DevicePool::new(4);

    let mut total_bytes = source.total_bytes;
    let mut sha256_str = source.initial_sha256.clone();
    let mut md5_str = source.initial_md5.clone();
    let mut parts_updated: Vec<EvidencePart> = source.parts.clone();
    let mut active_dbr_opt = source.active_dbr_sector;
    let mut unlocked_bitlocker_spec: Option<crate::types::BitLockerUnlockSpec> =
        source.bitlocker_info.clone();

    let (volume, mut files, mut iocs, mut carved, mut timeline, mut host_artifacts) = match source
        .kind
    {
        EvidenceKind::DiskImage | EvidenceKind::CompositeDisk => {
            let dev = pool.get_or_open(case_dir, source)?;
            let logical_sz = dev.logical_size();
            if total_bytes == 0 {
                total_bytes = logical_sz;
            }
            if source.kind == EvidenceKind::DiskImage
                && opts.compute_sha256
                && (sha256_str.is_empty() || sha256_str == "Pending")
            {
                let paths = image_paths(dev.as_ref(), Path::new(&source.path));
                if !paths.is_empty() {
                    if let Ok((hres, plist)) =
                        hash_parts_cancellable(&paths, cancel, &mut |_, _| {})
                    {
                        sha256_str = hres.sha256;
                        if !hres.md5.is_empty() {
                            md5_str = hres.md5;
                        }
                        if hres.total_bytes > 0 {
                            total_bytes = hres.total_bytes;
                        }
                        parts_updated = plist;
                    }
                }
            } else if parts_updated.is_empty() && source.kind == EvidenceKind::DiskImage {
                let paths = image_paths(dev.as_ref(), Path::new(&source.path));
                let mut total_p = 0u64;
                for p in &paths {
                    let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                    total_p = total_p.saturating_add(sz);
                    parts_updated.push(EvidencePart {
                        path: p.clone(),
                        size: sz,
                        sha256: if sha256_str.is_empty() {
                            "Pending".to_string()
                        } else {
                            sha256_str.clone()
                        },
                    });
                }
                if total_bytes == 0 && total_p > 0 {
                    total_bytes = total_p;
                }
            }
            if sha256_str.is_empty() {
                sha256_str = "Pending".to_string();
            }
            if md5_str.is_empty() {
                md5_str = dev
                    .container_info()
                    .e01_embedded_md5
                    .clone()
                    .unwrap_or_else(|| "Pending".to_string());
            }

            if is_cancelled(cancel) {
                return Err("检材入库任务已取消".to_string());
            }

            on_event(IngestQueueEvent::Progress {
                source_id: source_id.to_string(),
                pct: 30,
                stage: "探测分区与卷结构...".to_string(),
            });

            let stream = DeviceAsImageStream(Arc::clone(&dev));
            let tsk_status = probe_tsk_status();
            let dbr_override_sector = if source.dbr_override {
                source.active_dbr_sector
            } else {
                None
            };
            let mut vol = crate::sector_probe::probe_volume_with_candidates(
                &stream,
                dbr_override_sector,
                None,
                tsk_status,
            )?;
            active_dbr_opt = Some(vol.active_dbr_sector);

            let is_large = logical_sz >= crate::LARGE_DISK_HASH_DEFER_THRESHOLD;
            let skip_hash_above = match opts.tier {
                IngestTier::L0Registered | IngestTier::L1FastStructure => Some(0u64),
                IngestTier::L2Artifacts | IngestTier::L3DeepFull => {
                    if is_large {
                        Some(0u64)
                    } else {
                        Some(crate::LARGE_FILE_HASH_DEFER_BYTES)
                    }
                }
            };

            let bl_creds = crate::block_dev::get_bitlocker_credentials(case_dir, source_id);
            let mut fs_out: FsScanOutput = if (vol.partitions.len() > 1 || vol.bpb.is_none())
                && dbr_override_sector.is_none()
            {
                let bundle = scan_all_partitions_with_context(
                    &dev,
                    &vol,
                    &tz,
                    skip_hash_above,
                    &bl_creds,
                )?;
                if let Some(spec) = bundle.bitlocker_spec {
                    unlocked_bitlocker_spec = Some(spec);
                }
                bundle.fs_out
            } else {
                let bpb = vol
                    .bpb
                    .as_ref()
                    .ok_or_else(|| "未获得有效 BPB 参数。".to_string())?
                    .clone();
                let vol_start = if bpb.volume_start_sector > 0 {
                    bpb.volume_start_sector
                } else {
                    bpb.dbr_sector
                };
                let part_idx = vol
                    .partitions
                    .iter()
                    .find(|p| p.start_sector == vol_start || p.start_sector == bpb.dbr_sector)
                    .map(|p| p.index)
                    .unwrap_or(0);
                scan_partition_with_tz(&stream, &bpb, part_idx, &tz, skip_hash_above)?
            };

            if is_cancelled(cancel) {
                return Err("检材入库任务已取消".to_string());
            }

            let mut parser_events: Vec<TimelineEvent> = Vec::new();
            let mut host_arts: Vec<HostArtifactRecord> = Vec::new();
            if opts.tier != IngestTier::L1FastStructure {
                on_event(IngestQueueEvent::Progress {
                    source_id: source_id.to_string(),
                    pct: 55,
                    stage: "提取注册表/EVTX/浏览器等主机工件...".to_string(),
                });
                let (detected_reg_tz, pevs, harts) =
                    crate::inspect_os_artifacts(dev.as_ref(), &fs_out.files);
                parser_events = pevs;
                host_arts = harts;
                if source.timezone_offset_secs.is_none() {
                    if let Some(reg_tz) = detected_reg_tz {
                        if reg_tz.utc_offset_seconds != tz.utc_offset_seconds
                            && crate::has_fat_or_exfat_files(&fs_out.files)
                        {
                            tz = reg_tz;
                            fs_out = if (vol.partitions.len() > 1 || vol.bpb.is_none())
                                && dbr_override_sector.is_none()
                            {
                                let bundle = scan_all_partitions_with_context(
                                    &dev,
                                    &vol,
                                    &tz,
                                    skip_hash_above,
                                    &bl_creds,
                                )?;
                                if let Some(spec) = bundle.bitlocker_spec {
                                    unlocked_bitlocker_spec = Some(spec);
                                }
                                bundle.fs_out
                            } else {
                                let bpb = vol.bpb.as_ref().unwrap().clone();
                                let vol_start = if bpb.volume_start_sector > 0 {
                                    bpb.volume_start_sector
                                } else {
                                    bpb.dbr_sector
                                };
                                let part_idx = vol
                                    .partitions
                                    .iter()
                                    .find(|p| {
                                        p.start_sector == vol_start || p.start_sector == bpb.dbr_sector
                                    })
                                    .map(|p| p.index)
                                    .unwrap_or(0);
                                scan_partition_with_tz(
                                    &stream,
                                    &bpb,
                                    part_idx,
                                    &tz,
                                    skip_hash_above,
                                )?
                            };
                            let (_, r_evs, r_arts) =
                                crate::inspect_os_artifacts(dev.as_ref(), &fs_out.files);
                            parser_events = r_evs;
                            host_arts = r_arts;
                        } else {
                            tz = reg_tz;
                        }
                    }
                }
            }

            if is_cancelled(cancel) {
                return Err("检材入库任务已取消".to_string());
            }

            let iocs = if opts.run_rules && opts.tier != IngestTier::L1FastStructure {
                on_event(IngestQueueEvent::Progress {
                    source_id: source_id.to_string(),
                    pct: 72,
                    stage: "扫描敏感特征与文档 IOC...".to_string(),
                });
                if is_large {
                    crate::collect_fast_mode_user_iocs(dev.as_ref(), &mut fs_out.files, eff_rules)
                } else {
                    crate::enrich_documents_and_collect_iocs(
                        dev.as_ref(),
                        &mut fs_out.files,
                        eff_rules,
                        &[],
                    )
                }
            } else {
                Vec::new()
            };

            let carved = if opts.run_carver && opts.tier == IngestTier::L3DeepFull {
                on_event(IngestQueueEvent::Progress {
                    source_id: source_id.to_string(),
                    pct: 85,
                    stage: "雕复未分配扇区签名...".to_string(),
                });
                let max_scan_bytes = if is_large {
                    Some(8u64 * 1024 * 1024 * 1024)
                } else {
                    None
                };
                let max_hits = if is_large { 5_000 } else { usize::MAX };
                crate::carver::carve_unallocated_cancellable(
                    dev.as_ref(),
                    &fs_out.alloc_map,
                    max_scan_bytes,
                    max_hits,
                    cancel,
                )?
            } else {
                Vec::new()
            };

            let mut extra_tl = std::mem::take(&mut fs_out.deep_timeline);
            extra_tl.extend(parser_events);
            extra_tl.extend(crate::collect_exif_timeline_events(&fs_out.files));
            let tl = crate::build_prioritized_super_timeline(&fs_out.files, &extra_tl, &tz);
            let bursts = detect_timeline_bursts(&tl, 60);
            let anomaly_bursts = bursts.iter().filter(|b| b.is_burst_anomaly).count();
            crate::append_volume_analysis_notes(
                &mut vol,
                &tz,
                carved.len(),
                tl.len(),
                anomaly_bursts,
                &fs_out.extra_notes,
            );

            (vol, fs_out.files, iocs, carved, tl, host_arts)
        }
        EvidenceKind::LogicalArchive => {
            on_event(IngestQueueEvent::Progress {
                source_id: source_id.to_string(),
                pct: 35,
                stage: "扫描逻辑归档/目录条目...".to_string(),
            });
            let p = Path::new(&source.path);
            let mut lout = scan_logical_archive(p, source_id, &tz, opts.tier, cancel)?;
            if total_bytes == 0 {
                if p.is_dir() {
                    total_bytes = lout.files.iter().map(|f| f.size).sum();
                } else {
                    total_bytes = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                }
            }
            if !p.is_dir()
                && opts.compute_sha256
                && (sha256_str.is_empty() || sha256_str == "Pending")
            {
                if let Ok((hres, plist)) =
                    hash_parts_cancellable(&[p.to_path_buf()], cancel, &mut |_, _| {})
                {
                    sha256_str = hres.sha256;
                    if !hres.md5.is_empty() {
                        md5_str = hres.md5;
                    }
                    total_bytes = hres.total_bytes;
                    parts_updated = plist;
                }
            }
            if sha256_str.is_empty() {
                sha256_str = if p.is_dir() {
                    "LogicalDir".to_string()
                } else {
                    "Pending".to_string()
                };
            }
            if md5_str.is_empty() {
                md5_str = "Pending".to_string();
            }

            if opts.run_rules && opts.tier != IngestTier::L1FastStructure {
                let mut seen: HashSet<(Option<usize>, String, String)> = lout
                    .iocs
                    .iter()
                    .map(|h| (h.file_id, h.category.clone(), h.value.clone()))
                    .collect();
                for f in &mut lout.files {
                    let hay = if !f.searchable_text.is_empty() {
                        f.searchable_text.as_bytes()
                    } else {
                        f.strings_preview.as_bytes()
                    };
                    if hay.is_empty() {
                        continue;
                    }
                    let hits = eff_rules.scan_bytes(hay, Some(f.id), None);
                    for mut h in hits {
                        h.source_id = source_id.to_string();
                        if !f
                            .iocs
                            .iter()
                            .any(|c| c.category == h.category && c.value == h.value)
                        {
                            f.iocs.push(IocClue {
                                category: h.category.clone(),
                                value: h.value.clone(),
                            });
                        }
                        if seen.insert((h.file_id, h.category.clone(), h.value.clone())) {
                            lout.iocs.push(h);
                        }
                    }
                    for clue in extract_ioc_clues(&f.searchable_text) {
                        if !f
                            .iocs
                            .iter()
                            .any(|c| c.category == clue.category && c.value == clue.value)
                        {
                            f.iocs.push(clue);
                        }
                    }
                }
            }

            let tl = if lout.timeline.is_empty() {
                crate::build_prioritized_super_timeline(&lout.files, &[], &tz)
            } else {
                lout.timeline
            };
            (
                lout.volume,
                lout.files,
                lout.iocs,
                Vec::<CarvedHit>::new(),
                tl,
                lout.host_artifacts,
            )
        }
        EvidenceKind::MemoryDump => {
            on_event(IngestQueueEvent::Progress {
                source_id: source_id.to_string(),
                pct: 40,
                stage: "解析易失性内存段与字符串特征...".to_string(),
            });
            let p = Path::new(&source.path);
            let dev = LinearFileDevice::open(p, "MemoryDump")?;
            if total_bytes == 0 {
                total_bytes = dev.logical_size();
            }
            if opts.compute_sha256 && (sha256_str.is_empty() || sha256_str == "Pending") {
                if let Ok((hres, plist)) =
                    hash_parts_cancellable(&[p.to_path_buf()], cancel, &mut |_, _| {})
                {
                    sha256_str = hres.sha256;
                    if !hres.md5.is_empty() {
                        md5_str = hres.md5;
                    }
                    total_bytes = hres.total_bytes;
                    parts_updated = plist;
                }
            }
            if sha256_str.is_empty() {
                sha256_str = "Pending".to_string();
            }
            if md5_str.is_empty() {
                md5_str = "Pending".to_string();
            }
            let scan_iocs = opts.run_rules && opts.tier != IngestTier::L1FastStructure;
            let (vol, files, iocs) = probe_memory_dump(&dev, p, source_id, scan_iocs, eff_rules);
            let tl = crate::build_prioritized_super_timeline(&files, &[], &tz);
            (vol, files, iocs, Vec::new(), tl, Vec::new())
        }
        EvidenceKind::StandaloneArtifact => {
            on_event(IngestQueueEvent::Progress {
                source_id: source_id.to_string(),
                pct: 40,
                stage: "分析固件/单件内部特征与清单...".to_string(),
            });
            let p = Path::new(&source.path);
            let dev = LinearFileDevice::open(p, "StandaloneArtifact")?;
            if total_bytes == 0 {
                total_bytes = dev.logical_size();
            }
            if opts.compute_sha256 && (sha256_str.is_empty() || sha256_str == "Pending") {
                if let Ok((hres, plist)) =
                    hash_parts_cancellable(&[p.to_path_buf()], cancel, &mut |_, _| {})
                {
                    sha256_str = hres.sha256;
                    if !hres.md5.is_empty() {
                        md5_str = hres.md5;
                    }
                    total_bytes = hres.total_bytes;
                    parts_updated = plist;
                }
            }
            let (vol, files, iocs) = probe_standalone_artifact(&dev, p, source_id, eff_rules);
            if sha256_str.is_empty() || sha256_str == "Pending" {
                if let Some(first) = files.first() {
                    if !first.sha256.is_empty() && first.sha256 != "Pending" {
                        sha256_str = first.sha256.clone();
                    }
                    if let Some(m) = first.md5.as_deref() {
                        md5_str = m.to_string();
                    }
                }
            }
            if sha256_str.is_empty() {
                sha256_str = "Pending".to_string();
            }
            if md5_str.is_empty() {
                md5_str = "Pending".to_string();
            }
            let tl = crate::build_prioritized_super_timeline(&files, &[], &tz);
            (vol, files, iocs, Vec::new(), tl, Vec::new())
        }
    };

    if is_cancelled(cancel) {
        return Err("检材入库任务已取消".to_string());
    }

    on_event(IngestQueueEvent::Progress {
        source_id: source_id.to_string(),
        pct: 92,
        stage: "原子提交单源索引快照...".to_string(),
    });

    for f in &mut files {
        f.source_id = source_id.to_string();
    }
    for h in &mut iocs {
        h.source_id = source_id.to_string();
    }
    for c in &mut carved {
        c.source_id = source_id.to_string();
    }
    for t in &mut timeline {
        t.source_id = source_id.to_string();
    }
    for ha in &mut host_artifacts {
        ha.source_id = source_id.to_string();
    }

    let file_count = files.len();
    let mut ioc_count = iocs.len();
    let carved_count = carved.len();
    let timeline_count = timeline.len();
    let host_artifact_count = host_artifacts.len();

    let dbr_val = active_dbr_opt.unwrap_or(volume.active_dbr_sector);
    let pre_meta = {
        let _guard = lock_case(case_dir)?;
        let mut latest = load_case_meta(case_dir)?;
        let eff_fmt = if volume.container.format_name.trim().is_empty() {
            source.container_format.clone()
        } else {
            volume.container.format_name.clone()
        };
        if let Some(s) = latest.find_source_mut(source_id) {
            s.container_format = eff_fmt;
            s.total_bytes = total_bytes;
            s.initial_sha256 = sha256_str.clone();
            s.initial_md5 = md5_str.clone();
            if !parts_updated.is_empty() {
                s.parts = parts_updated;
            }
            s.parse_status = ready_status;
            s.parse_tier = opts.tier;
            s.parse_error = None;
            s.active_dbr_sector = active_dbr_opt;
            s.bitlocker_info = unlocked_bitlocker_spec.clone();
            s.file_count = file_count;
            s.ioc_count = ioc_count;
            if s.added_at_utc.is_empty() {
                s.added_at_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
            }
        }
        if latest.active_source_id.as_deref() == Some(source_id) {
            latest.active_dbr_sector = active_dbr_opt;
            latest.source_image = latest.find_source(source_id).cloned();
        }
        latest.normalize_sources();
        latest
    };

    store.publish_source_index(
        source_id,
        dbr_val,
        &volume,
        &mut files,
        &mut iocs,
        &mut carved,
        &mut timeline,
        &mut host_artifacts,
        &pre_meta,
    )?;

    if let Ok(counts_map) = store.source_entry_counts() {
        if let Some(&(db_files, db_iocs)) = counts_map.get(source_id) {
            ioc_count = ioc_count.max(db_iocs);
            let _ = db_files;
        }
    }
    let updated_meta = {
        let _guard = lock_case(case_dir)?;
        let mut latest = load_case_meta(case_dir)?;
        if let Some(s) = latest.find_source_mut(source_id) {
            s.container_format = pre_meta
                .find_source(source_id)
                .map(|p| p.container_format.clone())
                .unwrap_or_else(|| s.container_format.clone());
            s.total_bytes = total_bytes;
            s.initial_sha256 = sha256_str.clone();
            s.initial_md5 = md5_str.clone();
            if let Some(pm_src) = pre_meta.find_source(source_id) {
                s.parts = pm_src.parts.clone();
                if !pm_src.added_at_utc.is_empty() {
                    s.added_at_utc = pm_src.added_at_utc.clone();
                }
            }
            s.parse_status = ready_status;
            s.parse_tier = opts.tier;
            s.parse_error = None;
            s.active_dbr_sector = active_dbr_opt;
            s.bitlocker_info = unlocked_bitlocker_spec.clone();
            s.file_count = file_count;
            s.ioc_count = ioc_count;
        }
        if latest.active_source_id.as_deref() == Some(source_id) {
            latest.active_dbr_sector = active_dbr_opt;
            latest.source_image = latest.find_source(source_id).cloned();
        }
        latest.normalize_sources();
        crate::case_store::save_meta_locked(case_dir, &latest)?;
        if let Some(s) = latest.find_source(source_id) {
            let _ = store.upsert_evidence_source(s, None);
        }
        latest
    };
    write_meta_mirror(case_dir, &updated_meta)?;

    let _ = append_log(
        case_dir,
        &meta.actor,
        "SOURCE_INGEST",
        &format!(
            "source_id={source_id} kind={} tier={} files={file_count} iocs={ioc_count} carved={carved_count} tl={timeline_count}",
            source.kind.as_str(),
            opts.tier.as_str(),
        ),
        AuditStatus::Success,
    );

    let warnings = extract_volume_warnings(&volume);
    Ok(SourceIngestSummary {
        source_id: source_id.to_string(),
        kind: source.kind,
        tier: opts.tier,
        parse_status: ready_status,
        file_count,
        ioc_count,
        carved_count,
        timeline_count,
        host_artifact_count,
        total_bytes,
        sha256: sha256_str,
        warnings,
    })
}

struct QueueState {
    case_dir: PathBuf,
    queue: VecDeque<(String, SourceIngestOptions)>,
    active_source_id: Option<String>,
    paused: bool,
    shutdown: bool,
    source_cancels: HashMap<String, Arc<AtomicBool>>,
    completed_count: usize,
    failed_count: usize,
    cancelled_count: usize,
    last_error: Option<String>,
    rules: Arc<RulesEngine>,
    event_tx: Option<mpsc::Sender<IngestQueueEvent>>,
}

struct QueueShared {
    mu: Mutex<QueueState>,
    cv: Condvar,
}

/// Persistent single-case background worker queue scheduling tiered (`L1 -> L2 -> L3`) ingestion.
pub struct IngestQueueManager {
    shared: Arc<QueueShared>,
    worker: Option<JoinHandle<()>>,
}

impl IngestQueueManager {
    pub fn new(
        case_dir: PathBuf,
        rules: Arc<RulesEngine>,
        event_tx: Option<mpsc::Sender<IngestQueueEvent>>,
    ) -> Self {
        let shared = Arc::new(QueueShared {
            mu: Mutex::new(QueueState {
                case_dir,
                queue: VecDeque::new(),
                active_source_id: None,
                paused: false,
                shutdown: false,
                source_cancels: HashMap::new(),
                completed_count: 0,
                failed_count: 0,
                cancelled_count: 0,
                last_error: None,
                rules,
                event_tx,
            }),
            cv: Condvar::new(),
        });

        let bg = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("ingest-queue-worker".to_string())
            .spawn(move || Self::worker_loop(bg))
            .ok();

        Self { shared, worker }
    }

    fn worker_loop(shared: Arc<QueueShared>) {
        loop {
            let (case_dir, source_id, opts, cancel_flag, rules, event_tx) = {
                let mut st = match shared.mu.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                loop {
                    if st.shutdown {
                        return;
                    }
                    if !st.paused {
                        if let Some((sid, o)) = st.queue.pop_front() {
                            let cflag = st
                                .source_cancels
                                .entry(sid.clone())
                                .or_insert_with(|| Arc::new(AtomicBool::new(false)));
                            cflag.store(false, Ordering::Relaxed);
                            let cclone = Arc::clone(cflag);
                            st.active_source_id = Some(sid.clone());
                            break (
                                st.case_dir.clone(),
                                sid,
                                o,
                                cclone,
                                Arc::clone(&st.rules),
                                st.event_tx.clone(),
                            );
                        }
                    }
                    st = match shared.cv.wait(st) {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
            };

            let res = ingest_source_tiered(
                &case_dir,
                &source_id,
                opts,
                Some(rules.as_ref()),
                Some(cancel_flag.as_ref()),
                |ev| {
                    if let Some(ref tx) = event_tx {
                        let _ = tx.send(ev);
                    }
                },
            );

            if let Ok(mut st) = shared.mu.lock() {
                st.active_source_id = None;
                match res {
                    Ok(_) => st.completed_count += 1,
                    Err(e) => {
                        if cancel_flag.load(Ordering::Relaxed) {
                            st.cancelled_count += 1;
                        } else {
                            st.failed_count += 1;
                            st.last_error = Some(e);
                        }
                    }
                }
                if st.queue.is_empty() {
                    if let Some(ref tx) = st.event_tx {
                        let _ = tx.send(IngestQueueEvent::QueueDrained);
                    }
                }
            }
        }
    }

    pub fn enqueue(&self, source_id: String, opts: SourceIngestOptions) {
        if let Ok(mut st) = self.shared.mu.lock() {
            if st.active_source_id.as_deref() == Some(source_id.as_str()) {
                return;
            }
            if !st.queue.iter().any(|(s, _)| s == &source_id) {
                st.queue.push_back((source_id, opts));
                self.shared.cv.notify_all();
            }
        }
    }

    pub fn enqueue_batch(&self, items: Vec<(String, SourceIngestOptions)>) {
        if let Ok(mut st) = self.shared.mu.lock() {
            for (sid, opts) in items {
                if st.active_source_id.as_deref() != Some(sid.as_str())
                    && !st.queue.iter().any(|(s, _)| s == &sid)
                {
                    st.queue.push_back((sid, opts));
                }
            }
            self.shared.cv.notify_all();
        }
    }

    pub fn prioritize(&self, source_id: &str, opts: SourceIngestOptions) {
        if let Ok(mut st) = self.shared.mu.lock() {
            if st.active_source_id.as_deref() == Some(source_id) {
                return;
            }
            st.queue.retain(|(s, _)| s != source_id);
            st.queue.push_front((source_id.to_string(), opts));
            self.shared.cv.notify_all();
        }
    }

    pub fn pause(&self) {
        if let Ok(mut st) = self.shared.mu.lock() {
            st.paused = true;
            self.shared.cv.notify_all();
        }
    }

    pub fn resume(&self) {
        if let Ok(mut st) = self.shared.mu.lock() {
            st.paused = false;
            self.shared.cv.notify_all();
        }
    }

    pub fn cancel_source(&self, source_id: &str) {
        if let Ok(mut st) = self.shared.mu.lock() {
            st.queue.retain(|(s, _)| s != source_id);
            if let Some(flag) = st.source_cancels.get(source_id) {
                flag.store(true, Ordering::Relaxed);
            }
            self.shared.cv.notify_all();
        }
    }

    pub fn cancel_all(&self) {
        if let Ok(mut st) = self.shared.mu.lock() {
            st.queue.clear();
            for flag in st.source_cancels.values() {
                flag.store(true, Ordering::Relaxed);
            }
            self.shared.cv.notify_all();
        }
    }

    pub fn snapshot(&self) -> IngestQueueSnapshot {
        match self.shared.mu.lock() {
            Ok(st) => IngestQueueSnapshot {
                active_source_id: st.active_source_id.clone(),
                queued_source_ids: st.queue.iter().map(|(s, _)| s.clone()).collect(),
                paused: st.paused,
                completed_count: st.completed_count,
                failed_count: st.failed_count,
                cancelled_count: st.cancelled_count,
                last_error: st.last_error.clone(),
            },
            Err(_) => IngestQueueSnapshot::default(),
        }
    }
}

impl Drop for IngestQueueManager {
    fn drop(&mut self) {
        if let Ok(mut st) = self.shared.mu.lock() {
            st.shutdown = true;
            st.queue.clear();
            for flag in st.source_cancels.values() {
                flag.store(true, Ordering::Relaxed);
            }
            self.shared.cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}
