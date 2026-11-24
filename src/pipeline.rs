//! Single-pass streaming pipeline (`RingPrefetcher`, `HashActor`, `BoundaryDeduplicator`, `run_single_pass_pipeline`).

use crate::block_dev::{open_readonly, positioned_read, DeviceAsImageStream};
use crate::hasher::{HashResult, STREAM_CHUNK_BYTES};
use crate::sector_probe::{parse_bpb_at_sector, SECTOR_SIZE};
use crate::types::{CandidateDbr, ExtentKind, VirtualBlockDevice};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

/// Configuration parameters for the bounded single-pass streaming pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Chunk size per streaming frame (default 4 MiB).
    pub chunk_bytes: usize,
    /// Overlap window prepended to contiguous frames (default 64 KiB).
    pub overlap_bytes: usize,
    /// Boundary safety margin `delta` for exact deduplication (default 1 KiB).
    pub boundary_margin_bytes: usize,
    /// Bounded ring queue slot count (default 16).
    pub ring_slots: usize,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            chunk_bytes: 4 * 1024 * 1024,
            overlap_bytes: 64 * 1024,
            boundary_margin_bytes: 1024,
            ring_slots: 16,
        }
    }
}

/// Exact zero-duplicate / zero-miss boundary acceptance predicate:
/// `S_k - delta_L(k) < G_end <= E_k - delta_R(k)`
/// with `P_k = 0` and `delta_L(k) = 0` forced after any `ExtentKind::Zero` gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryDeduplicator {
    pub buf_start: u64,
    pub core_start: u64,
    pub core_end: u64,
    pub delta_left: u64,
    pub delta_right: u64,
}

impl BoundaryDeduplicator {
    /// Returns `true` iff a match ending at global disk byte offset `global_end`
    /// belongs exclusively to this frame.
    #[inline]
    pub fn accepts_global_end(&self, global_end: u64) -> bool {
        let lower = self.core_start.saturating_sub(self.delta_left);
        let upper = self.core_end.saturating_sub(self.delta_right);
        global_end > lower && global_end <= upper
    }

    /// Returns `true` iff a match ending at local buffer offset `local_end`
    /// (relative to `frame.data[0]`) belongs exclusively to this frame.
    #[inline]
    pub fn accepts_local_end(&self, local_end: usize) -> bool {
        self.accepts_global_end(self.buf_start.saturating_add(local_end as u64))
    }

    /// Converts a local `[local_start, local_end)` range inside `frame.data` to
    /// global disk byte offsets `(global_start, global_end)`.
    #[inline]
    pub fn local_to_global(&self, local_start: usize, local_end: usize) -> (u64, u64) {
        (
            self.buf_start.saturating_add(local_start as u64),
            self.buf_start.saturating_add(local_end as u64),
        )
    }
}

/// One streaming buffer produced by `RingPrefetcher` (`[overlap (P_k) | core (E_k - S_k)]`).
#[derive(Debug, Clone)]
pub struct ChunkFrame {
    pub frame_index: u64,
    pub buf_start_offset: u64,
    pub core_start_offset: u64,
    pub core_end_offset: u64,
    pub overlap_len: usize,
    pub delta_left: u64,
    pub delta_right: u64,
    pub preceded_by_zero_gap: bool,
    pub data: Arc<Vec<u8>>,
}

impl ChunkFrame {
    /// Non-overlapping core bytes `[S_k, E_k)` of this frame.
    #[inline]
    pub fn core_slice(&self) -> &[u8] {
        &self.data[self.overlap_len..]
    }

    /// Returns the exact boundary deduplicator for matches scanned across `self.data`.
    #[inline]
    pub fn deduplicator(&self) -> BoundaryDeduplicator {
        BoundaryDeduplicator {
            buf_start: self.buf_start_offset,
            core_start: self.core_start_offset,
            core_end: self.core_end_offset,
            delta_left: self.delta_left,
            delta_right: self.delta_right,
        }
    }
}

/// Summary statistics and outputs produced by `run_single_pass_pipeline`.
#[derive(Debug, Clone)]
pub struct PipelineOutput {
    pub logical_hash: HashResult,
    pub container_hash: Option<HashResult>,
    pub candidate_dbrs: Vec<CandidateDbr>,
    pub bytes_read_from_disk: u64,
    pub zero_bytes_skipped: u64,
    pub frames_processed: u64,
}

/// Computes merged contiguous non-zero spans `[start, end)` from a device's `ExtentMap`.
pub fn collect_allocated_spans(dev: &dyn VirtualBlockDevice) -> (Vec<(u64, u64)>, u64) {
    let logical_size = dev.logical_size();
    let Some(ext_map) = dev.extent_map() else {
        if logical_size == 0 {
            return (Vec::new(), 0);
        }
        return (vec![(0, logical_size)], 0);
    };

    let mut spans: Vec<(u64, u64)> = Vec::new();
    for e in ext_map.iter_allocated() {
        if e.kind == ExtentKind::Zero || e.len == 0 {
            continue;
        }
        let s = e.logical_offset.min(logical_size);
        let end = e.logical_offset.saturating_add(e.len).min(logical_size);
        if end <= s {
            continue;
        }
        if let Some(last) = spans.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        spans.push((s, end));
    }

    let allocated_total: u64 = spans.iter().map(|(s, e)| e - s).sum();
    let zero_skipped = logical_size.saturating_sub(allocated_total);
    (spans, zero_skipped)
}

/// Bounded asynchronous ring prefetcher yielding allocated `ChunkFrame`s while skipping `ExtentKind::Zero` gaps.
pub struct RingPrefetcher {
    rx: Receiver<Result<ChunkFrame, String>>,
    handle: Option<std::thread::JoinHandle<u64>>,
    pub zero_bytes_skipped: u64,
}

impl RingPrefetcher {
    pub fn start(dev: Arc<dyn VirtualBlockDevice>, config: &PipelineConfig) -> Self {
        Self::start_cancellable(dev, config, None)
    }

    pub fn start_cancellable(
        dev: Arc<dyn VirtualBlockDevice>,
        config: &PipelineConfig,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        let ring_slots = config.ring_slots.max(1);
        let chunk_bytes = config.chunk_bytes.max(512);
        let overlap_cap = config.overlap_bytes;
        let margin = config.boundary_margin_bytes as u64;
        let (spans, zero_bytes_skipped) = collect_allocated_spans(dev.as_ref());

        let (tx, rx) = mpsc::sync_channel::<Result<ChunkFrame, String>>(ring_slots);
        let handle = std::thread::spawn(move || {
            let mut frame_index: u64 = 0;
            let mut bytes_read: u64 = 0;
            let mut prev_span_end: Option<u64> = None;

            for (span_start, span_end) in spans {
                if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return bytes_read;
                }
                let mut prev_tail: Vec<u8> = Vec::new();
                let mut cur = span_start;
                let gap_before_span = prev_span_end.map(|pe| pe < span_start).unwrap_or(false);

                while cur < span_end {
                    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return bytes_read;
                    }
                    let core_len = ((span_end - cur) as usize).min(chunk_bytes);
                    let core_end = cur + core_len as u64;
                    let is_span_first = cur == span_start;
                    let has_contiguous_pred = !is_span_first;
                    let has_contiguous_succ = core_end < span_end;

                    // Force P_k = 0 and delta_L = 0 at start or immediately after any ExtentKind::Zero gap!
                    let overlap_len = if has_contiguous_pred {
                        prev_tail.len().min(overlap_cap)
                    } else {
                        0
                    };
                    let delta_left = if has_contiguous_pred { margin } else { 0 };
                    let delta_right = if has_contiguous_succ { margin } else { 0 };

                    let mut buf = vec![0u8; overlap_len + core_len];
                    if overlap_len > 0 {
                        let tail_start = prev_tail.len() - overlap_len;
                        buf[..overlap_len].copy_from_slice(&prev_tail[tail_start..]);
                    }

                    if let Err(e) = dev.read_exact_at(cur, &mut buf[overlap_len..]) {
                        let _ = tx.send(Err(e));
                        return bytes_read;
                    }
                    bytes_read += core_len as u64;

                    let keep_tail = overlap_cap.min(buf.len());
                    prev_tail.clear();
                    if keep_tail > 0 {
                        prev_tail.extend_from_slice(&buf[buf.len() - keep_tail..]);
                    }

                    let frame = ChunkFrame {
                        frame_index,
                        buf_start_offset: cur - overlap_len as u64,
                        core_start_offset: cur,
                        core_end_offset: core_end,
                        overlap_len,
                        delta_left,
                        delta_right,
                        preceded_by_zero_gap: is_span_first && (gap_before_span || span_start > 0),
                        data: Arc::new(buf),
                    };
                    if tx.send(Ok(frame)).is_err() {
                        return bytes_read;
                    }
                    frame_index += 1;
                    cur = core_end;
                }
                prev_span_end = Some(span_end);
            }
            bytes_read
        });

        Self {
            rx,
            handle: Some(handle),
            zero_bytes_skipped,
        }
    }

    /// Receives the next `ChunkFrame`, returning `None` when the stream completes.
    pub fn next_frame(&self) -> Option<Result<ChunkFrame, String>> {
        self.rx.recv().ok()
    }

    /// Joins the prefetcher thread and returns total non-zero bytes read from the virtual device.
    pub fn finish(mut self) -> u64 {
        drop(self.rx);
        self.handle
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or(0)
    }
}

struct HashMsg {
    core_start: u64,
    core_end: u64,
    overlap_len: usize,
    data: Arc<Vec<u8>>,
}

fn feed_zeros(
    sha: &mut Sha256,
    md5: &mut Md5,
    b3: &mut blake3::Hasher,
    mut count: u64,
    zero_buf: &[u8],
    abort: Option<&AtomicBool>,
) -> bool {
    while count > 0 {
        if abort.is_some_and(|a| a.load(Ordering::Relaxed)) {
            return false;
        }
        let take = (count as usize).min(zero_buf.len());
        let z = &zero_buf[..take];
        sha.update(z);
        md5.update(z);
        b3.update(z);
        count -= take as u64;
    }
    true
}

/// Execution options controlling whether virtual sparse holes are fed into `logical_hash`.
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    /// When `true` (default for RAW/Fixed VHD and <=16 GiB images), feeds synthetic zero bytes for
    /// skipped `ExtentKind::Zero` gaps into `logical_hash` so it equals a flat image hash.
    /// Set to `false` on sparse TB-scale virtual containers to hash only allocated extents.
    pub hash_virtual_zeros: bool,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            hash_virtual_zeros: true,
        }
    }
}

/// Runs the bounded single-pass streaming pipeline (`RingPrefetcher` -> `HashActor` + inline `0x55AA` DBR scan + `on_frame` callback).
/// Achieves ~1.0x read amplification over allocated extents while skipping `ExtentKind::Zero` holes.
pub fn run_single_pass_pipeline<F, P>(
    dev: Arc<dyn VirtualBlockDevice>,
    source_path: Option<&Path>,
    config: &PipelineConfig,
    on_frame: F,
    on_progress: P,
) -> Result<PipelineOutput, String>
where
    F: FnMut(&ChunkFrame) -> Result<(), String>,
    P: FnMut(u64, u64),
{
    run_single_pass_pipeline_cancellable(dev, source_path, config, None, on_frame, on_progress)
}

/// Cancellable variant of `run_single_pass_pipeline`.
pub fn run_single_pass_pipeline_cancellable<F, P>(
    dev: Arc<dyn VirtualBlockDevice>,
    source_path: Option<&Path>,
    config: &PipelineConfig,
    cancel: Option<&AtomicBool>,
    on_frame: F,
    on_progress: P,
) -> Result<PipelineOutput, String>
where
    F: FnMut(&ChunkFrame) -> Result<(), String>,
    P: FnMut(u64, u64),
{
    let is_sparse_virtual = !dev.container_info().format_name.starts_with("RAW")
        && dev.container_info().format_name != "Fixed VHD";
    let default_zeros = !(is_sparse_virtual && dev.logical_size() > 16 * 1024 * 1024 * 1024);
    run_single_pass_pipeline_with_options_cancellable(
        dev,
        source_path,
        config,
        &PipelineOptions {
            hash_virtual_zeros: default_zeros,
        },
        cancel,
        on_frame,
        on_progress,
    )
}

/// Configurable variant of `run_single_pass_pipeline` allowing explicit sparse zero hashing control.
pub fn run_single_pass_pipeline_with_options<F, P>(
    dev: Arc<dyn VirtualBlockDevice>,
    source_path: Option<&Path>,
    config: &PipelineConfig,
    options: &PipelineOptions,
    on_frame: F,
    on_progress: P,
) -> Result<PipelineOutput, String>
where
    F: FnMut(&ChunkFrame) -> Result<(), String>,
    P: FnMut(u64, u64),
{
    run_single_pass_pipeline_with_options_cancellable(
        dev,
        source_path,
        config,
        options,
        None,
        on_frame,
        on_progress,
    )
}

/// Cancellable & configurable single-pass streaming pipeline.
pub fn run_single_pass_pipeline_with_options_cancellable<F, P>(
    dev: Arc<dyn VirtualBlockDevice>,
    source_path: Option<&Path>,
    config: &PipelineConfig,
    options: &PipelineOptions,
    cancel: Option<&AtomicBool>,
    mut on_frame: F,
    mut on_progress: P,
) -> Result<PipelineOutput, String>
where
    F: FnMut(&ChunkFrame) -> Result<(), String>,
    P: FnMut(u64, u64),
{
    let logical_size = dev.logical_size();
    let format_name = dev.container_info().format_name.clone();
    let hash_virtual_zeros = options.hash_virtual_zeros;
    let aborted = Arc::new(AtomicBool::new(false));
    let prefetcher =
        RingPrefetcher::start_cancellable(Arc::clone(&dev), config, Some(Arc::clone(&aborted)));
    let zero_bytes_skipped = prefetcher.zero_bytes_skipped;
    let stream_adapter = DeviceAsImageStream(Arc::clone(&dev));

    let (hash_tx, hash_rx) = mpsc::sync_channel::<HashMsg>(config.ring_slots.max(1));

    let mut dbr_map: BTreeMap<u64, CandidateDbr> = BTreeMap::new();
    let mut frames_processed: u64 = 0;
    let mut callback_err: Option<String> = None;

    on_progress(0, logical_size);

    let aborted_worker = Arc::clone(&aborted);
    let hash_scope_res = std::thread::scope(|s| {
        let hash_worker = s.spawn(move || -> Result<(HashResult, Option<HashResult>), String> {
            let zero_buf = vec![0u8; STREAM_CHUNK_BYTES];
            let mut sha = Sha256::new();
            let mut md5 = Md5::new();
            let mut b3 = blake3::Hasher::new();
            let mut cursor: u64 = 0;

            while let Ok(msg) = hash_rx.recv() {
                if aborted_worker.load(Ordering::Relaxed) {
                    return Err("任务已由取证人员取消".to_string());
                }
                if hash_virtual_zeros && msg.core_start > cursor {
                    if !feed_zeros(
                        &mut sha,
                        &mut md5,
                        &mut b3,
                        msg.core_start - cursor,
                        &zero_buf,
                        Some(&aborted_worker),
                    ) {
                        return Err("任务已由取证人员取消".to_string());
                    }
                }
                cursor = cursor.max(msg.core_start);
                let core = &msg.data[msg.overlap_len..];
                if !core.is_empty() {
                    sha.update(core);
                    md5.update(core);
                    b3.update(core);
                    cursor = cursor.max(msg.core_end);
                }
            }

            if aborted_worker.load(Ordering::Relaxed) {
                return Err("任务已由取证人员取消".to_string());
            }

            if hash_virtual_zeros && cursor < logical_size {
                if !feed_zeros(
                    &mut sha,
                    &mut md5,
                    &mut b3,
                    logical_size - cursor,
                    &zero_buf,
                    Some(&aborted_worker),
                ) {
                    return Err("任务已由取证人员取消".to_string());
                }
            }

            let mut container_res = None;
            if let Some(p) = source_path {
                if format_name.starts_with("RAW") {
                    if let Ok(meta) = std::fs::metadata(p) {
                        if meta.len() == logical_size {
                            let s_c = sha.clone();
                            let m_c = md5.clone();
                            let b_c = b3.clone();
                            container_res = Some(HashResult {
                                sha256: hex::encode(s_c.finalize()),
                                md5: hex::encode(m_c.finalize()),
                                blake3: b_c.finalize().to_hex().to_string(),
                                total_bytes: logical_size,
                            });
                        }
                    }
                } else if format_name == "Fixed VHD" {
                    if let Ok(f) = open_readonly(p) {
                        if let Ok(meta) = f.metadata() {
                            let flen = meta.len();
                            if flen >= logical_size && flen - logical_size <= 4096 {
                                let mut s_c = sha.clone();
                                let mut m_c = md5.clone();
                                let mut b_c = b3.clone();
                                let tail_len = (flen - logical_size) as usize;
                                let mut tail = vec![0u8; tail_len];
                                let read_ok = if tail_len == 0 {
                                    true
                                } else {
                                    positioned_read(&f, logical_size, &mut tail).ok()
                                        == Some(tail_len)
                                };
                                if read_ok {
                                    s_c.update(&tail);
                                    m_c.update(&tail);
                                    b_c.update(&tail);
                                    container_res = Some(HashResult {
                                        sha256: hex::encode(s_c.finalize()),
                                        md5: hex::encode(m_c.finalize()),
                                        blake3: b_c.finalize().to_hex().to_string(),
                                        total_bytes: flen,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            let logical_res = HashResult {
                sha256: hex::encode(sha.finalize()),
                md5: hex::encode(md5.finalize()),
                blake3: b3.finalize().to_hex().to_string(),
                total_bytes: logical_size,
            };
            Ok((logical_res, container_res))
        });

        while let Some(frame_res) = prefetcher.next_frame() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                aborted.store(true, Ordering::Relaxed);
                callback_err = Some("任务已由取证人员取消".to_string());
                break;
            }
            match frame_res {
                Ok(frame) => {
                    let _ = hash_tx.send(HashMsg {
                        core_start: frame.core_start_offset,
                        core_end: frame.core_end_offset,
                        overlap_len: frame.overlap_len,
                        data: Arc::clone(&frame.data),
                    });

                    // Inline 0x55AA DBR probe on 512-byte aligned sectors inside frame.core_slice()
                    let core = frame.core_slice();
                    let align_skip =
                        ((SECTOR_SIZE - (frame.core_start_offset % SECTOR_SIZE)) % SECTOR_SIZE) as usize;
                    let mut pos = align_skip;
                    while pos + (SECTOR_SIZE as usize) <= core.len() {
                        let s = &core[pos..pos + 512];
                        if s[510] == 0x55
                            && s[511] == 0xAA
                            && (&s[3..11] == b"NTFS    " || s[0] == 0xEB || s[0] == 0xE9)
                        {
                            let sec = (frame.core_start_offset + pos as u64) / SECTOR_SIZE;
                            if let Some(bpb) = parse_bpb_at_sector(&stream_adapter, sec) {
                                dbr_map.entry(sec).or_insert_with(|| CandidateDbr {
                                    sector: sec,
                                    label: format!("#{sec} · {} (备份/候选 DBR)", bpb.fs_kind),
                                    fs_kind: bpb.fs_kind,
                                    is_primary_active: false,
                                });
                            }
                        }
                        pos += SECTOR_SIZE as usize;
                    }

                    if let Err(e) = on_frame(&frame) {
                        aborted.store(true, Ordering::Relaxed);
                        callback_err = Some(e);
                        break;
                    }
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        aborted.store(true, Ordering::Relaxed);
                        callback_err = Some("任务已由取证人员取消".to_string());
                        break;
                    }
                    frames_processed += 1;
                    on_progress(frame.core_end_offset, logical_size);
                }
                Err(e) => {
                    aborted.store(true, Ordering::Relaxed);
                    callback_err = Some(e);
                    break;
                }
            }
        }

        drop(hash_tx);
        hash_worker
            .join()
            .unwrap_or_else(|_| Err("HashActor 线程意外中断。".to_string()))
    });

    let bytes_read_from_disk = prefetcher.finish();
    if let Some(e) = callback_err {
        return Err(e);
    }
    let (logical_hash, container_hash) = hash_scope_res?;
    on_progress(logical_size, logical_size);

    Ok(PipelineOutput {
        logical_hash,
        container_hash,
        candidate_dbrs: dbr_map.into_values().collect(),
        bytes_read_from_disk,
        zero_bytes_skipped,
        frames_processed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::{RawBlockDevice, VhdBlockDevice};
    use crate::hasher::stream_hash_file;
    use std::fs;
    use tempfile::TempDir;

    /// Synthetic sparse-aware in-memory VirtualBlockDevice for deterministic pipeline boundary & zero-gap tests.
    struct MockSparseDevice {
        data: Vec<u8>,
        extents: crate::types::ExtentMap,
        info: crate::types::ContainerInfo,
        reads: std::sync::atomic::AtomicU64,
    }

    impl MockSparseDevice {
        fn new(data: Vec<u8>, hole_ranges: &[(u64, u64)]) -> Self {
            let len = data.len() as u64;
            let mut ext = crate::types::ExtentMap::new(len);
            let mut cur = 0u64;
            for &(hs, he) in hole_ranges {
                if hs > cur {
                    ext.push(crate::types::ExtentEntry {
                        logical_offset: cur,
                        disk_offset: cur,
                        len: hs - cur,
                        kind: ExtentKind::Mapped,
                    });
                }
                ext.push(crate::types::ExtentEntry {
                    logical_offset: hs,
                    disk_offset: 0,
                    len: he - hs,
                    kind: ExtentKind::Zero,
                });
                cur = he;
            }
            if cur < len {
                ext.push(crate::types::ExtentEntry {
                    logical_offset: cur,
                    disk_offset: cur,
                    len: len - cur,
                    kind: ExtentKind::Mapped,
                });
            }
            ext.sort_and_merge();
            Self {
                data,
                extents: ext,
                info: crate::types::ContainerInfo {
                    format_name: "RAW (.dd)".to_string(),
                    logical_size: len,
                    ..Default::default()
                },
                reads: std::sync::atomic::AtomicU64::new(0),
            }
        }
    }

    impl VirtualBlockDevice for MockSparseDevice {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }
        fn container_info(&self) -> &crate::types::ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let off = (offset as usize).min(self.data.len());
            let take = buf.len().min(self.data.len() - off);
            buf[..take].copy_from_slice(&self.data[off..off + take]);
            Ok(take)
        }
        fn extent_map(&self) -> Option<&crate::types::ExtentMap> {
            Some(&self.extents)
        }
    }

    #[test]
    fn boundary_deduplicator_zero_dup_zero_miss_across_4mb_and_zero_gap() {
        // Test exact partition at 4MB - 1024, cross-4MB boundary, and EOF across two non-overlapping runs
        let chunk_sz = 4 * 1024 * 1024usize;
        let token = b"NEEDLE_IOC_TOKEN"; // 16 bytes

        let run_case = |offsets: &[usize]| -> Vec<u64> {
            let mut disk = vec![b'.'; chunk_sz * 2 + 512];
            for &off in offsets {
                disk[off..off + token.len()].copy_from_slice(token);
            }
            let dev = Arc::new(MockSparseDevice::new(disk, &[]));
            let cfg = PipelineConfig::default();
            let mut hits: Vec<u64> = Vec::new();
            let out = run_single_pass_pipeline(
                dev,
                None,
                &cfg,
                |frame| {
                    let dedup = frame.deduplicator();
                    for (pos, win) in frame.data.windows(token.len()).enumerate() {
                        if win == token {
                            let local_end = pos + token.len();
                            if dedup.accepts_local_end(local_end) {
                                let (g_start, _) = dedup.local_to_global(pos, local_end);
                                hits.push(g_start);
                            }
                        }
                    }
                    Ok(())
                },
                |_, _| {},
            )
            .unwrap();
            assert_eq!(out.frames_processed, 3);
            hits
        };

        // Case A: exact 4MB - 1024 boundary end, inside (4MB - 1024, 4MB), crossing 4MB, and EOF
        let offsets_a = [
            100,
            chunk_sz - 1040, // ends at 4MB - 1024 (accepted exclusively by frame 0)
            chunk_sz - 500,  // ends inside (4MB - 1024, 4MB) (accepted exclusively by frame 1)
            chunk_sz - 8,    // crosses 4MB boundary! (accepted exclusively by frame 1)
            chunk_sz + 16,   // inside frame 1
            chunk_sz + 900,
            chunk_sz * 2 + 496, // ends at exact EOF (accepted exclusively by frame 2)
        ];
        assert_eq!(
            run_case(&offsets_a),
            offsets_a.iter().map(|&x| x as u64).collect::<Vec<_>>()
        );

        // Case B: 1 byte past boundary (ends at 4MB - 1023) and starting at exact 4MB
        let offsets_b = [
            chunk_sz - 1039, // ends at 4MB - 1023 (accepted exclusively by frame 1)
            chunk_sz,        // starts at exact 4MB (accepted exclusively by frame 1)
        ];
        assert_eq!(
            run_case(&offsets_b),
            offsets_b.iter().map(|&x| x as u64).collect::<Vec<_>>()
        );
    }

    #[test]
    fn boundary_deduplicator_resets_overlap_after_zero_gap() {
        // Place half-token BEFORE a 1 MiB Zero gap and half-token AFTER the gap:
        // Overlap MUST be forced to 0 after the Zero gap so the two halves NEVER stitch into a false match!
        let mut disk = vec![0u8; 3 * 1024 * 1024];
        disk[1024 * 1024 - 4..1024 * 1024].copy_from_slice(b"ABCD");
        disk[2 * 1024 * 1024..2 * 1024 * 1024 + 4].copy_from_slice(b"EFGH");

        let dev = Arc::new(MockSparseDevice::new(
            disk,
            &[(1024 * 1024, 2 * 1024 * 1024)],
        ));
        let cfg = PipelineConfig::default();
        let mut found_false_stitch = false;
        let mut frames = Vec::new();
        let out = run_single_pass_pipeline(
            dev.clone(),
            None,
            &cfg,
            |frame| {
                frames.push((
                    frame.core_start_offset,
                    frame.overlap_len,
                    frame.delta_left,
                    frame.preceded_by_zero_gap,
                ));
                if frame.data.windows(8).any(|w| w == b"ABCDEFGH") {
                    found_false_stitch = true;
                }
                Ok(())
            },
            |_, _| {},
        )
        .unwrap();

        assert!(!found_false_stitch);
        assert_eq!(out.zero_bytes_skipped, 1024 * 1024);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1], (2 * 1024 * 1024, 0, 0, true));
    }

    #[test]
    fn single_pass_pipeline_computes_exact_fixed_vhd_container_hash_and_candidate_dbrs() {
        let tmp = TempDir::new().unwrap();
        let mut raw_disk = vec![0u8; 5 * 1024 * 1024];
        // Write valid FAT16 DBR at sector 63
        let dbr = &mut raw_disk[63 * 512..64 * 512];
        dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        dbr[3..11].copy_from_slice(b"MSDOS5.0");
        dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        dbr[13] = 4;
        dbr[14..16].copy_from_slice(&1u16.to_le_bytes());
        dbr[16] = 2;
        dbr[17..19].copy_from_slice(&512u16.to_le_bytes());
        dbr[19..21].copy_from_slice(&4000u16.to_le_bytes());
        dbr[21] = 0xF8;
        dbr[22..24].copy_from_slice(&8u16.to_le_bytes());
        dbr[0x26] = 0x29;
        dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
        dbr[510] = 0x55;
        dbr[511] = 0xAA;

        let mut footer = [0u8; 512];
        footer[0..8].copy_from_slice(b"conectix");
        footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        footer[40..48].copy_from_slice(&(raw_disk.len() as u64).to_be_bytes());
        footer[48..56].copy_from_slice(&(raw_disk.len() as u64).to_be_bytes());
        footer[60..64].copy_from_slice(&2u32.to_be_bytes());
        let sum: u32 = footer.iter().map(|&b| b as u32).sum();
        footer[64..68].copy_from_slice(&(!sum).to_be_bytes());

        let mut vhd = raw_disk.clone();
        vhd.extend_from_slice(&footer);
        let vhd_path = tmp.path().join("single_pass.vhd");
        fs::write(&vhd_path, &vhd).unwrap();

        let expected_file_hash = stream_hash_file(&vhd_path, |_, _| {}).unwrap();
        let dev = Arc::new(VhdBlockDevice::open(&vhd_path).unwrap());
        let out = run_single_pass_pipeline(
            dev,
            Some(&vhd_path),
            &PipelineConfig::default(),
            |_| Ok(()),
            |_, _| {},
        )
        .unwrap();

        assert_eq!(out.container_hash.unwrap(), expected_file_hash);
        assert!(out.candidate_dbrs.iter().any(|c| c.sector == 63));
        assert_eq!(out.bytes_read_from_disk, raw_disk.len() as u64);

        // Also verify RawBlockDevice path
        let raw_path = tmp.path().join("plain.dd");
        fs::write(&raw_path, &raw_disk).unwrap();
        let raw_dev = Arc::new(RawBlockDevice::open(&raw_path).unwrap());
        let raw_out = run_single_pass_pipeline(
            raw_dev,
            Some(&raw_path),
            &PipelineConfig::default(),
            |_| Ok(()),
            |_, _| {},
        )
        .unwrap();
        let expected_raw_hash = stream_hash_file(&raw_path, |_, _| {}).unwrap();
        assert_eq!(raw_out.logical_hash, expected_raw_hash);
        assert_eq!(raw_out.container_hash.unwrap(), expected_raw_hash);
    }

    #[test]
    fn sparse_1tib_device_skips_zero_holes_without_disk_reads() {
        struct Sparse1TibMock {
            extents: crate::types::ExtentMap,
            info: crate::types::ContainerInfo,
            reads: std::sync::atomic::AtomicU64,
        }
        impl VirtualBlockDevice for Sparse1TibMock {
            fn logical_size(&self) -> u64 {
                1u64 << 40
            }
            fn container_info(&self) -> &crate::types::ContainerInfo {
                &self.info
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
                // Only allocated extent at 512 MiB .. 513 MiB should ever be read
                assert!(offset >= 512 * 1024 * 1024 && offset < 513 * 1024 * 1024);
                self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                buf.fill(0x5A);
                Ok(buf.len())
            }
            fn extent_map(&self) -> Option<&crate::types::ExtentMap> {
                Some(&self.extents)
            }
        }

        let logical_1tib = 1u64 << 40;
        let alloc_off = 512 * 1024 * 1024u64;
        let alloc_len = 1024 * 1024u64;
        let mut ext = crate::types::ExtentMap::new(logical_1tib);
        ext.push(crate::types::ExtentEntry {
            logical_offset: 0,
            disk_offset: 0,
            len: alloc_off,
            kind: ExtentKind::Zero,
        });
        ext.push(crate::types::ExtentEntry {
            logical_offset: alloc_off,
            disk_offset: 0x40_0000,
            len: alloc_len,
            kind: ExtentKind::Mapped,
        });
        ext.push(crate::types::ExtentEntry {
            logical_offset: alloc_off + alloc_len,
            disk_offset: 0,
            len: logical_1tib - (alloc_off + alloc_len),
            kind: ExtentKind::Zero,
        });

        let dev = Arc::new(Sparse1TibMock {
            extents: ext,
            info: crate::types::ContainerInfo {
                format_name: "VHDX".to_string(),
                logical_size: logical_1tib,
                ..Default::default()
            },
            reads: std::sync::atomic::AtomicU64::new(0),
        });

        let out = run_single_pass_pipeline(
            dev.clone(),
            None,
            &PipelineConfig::default(),
            |f| {
                assert_eq!(f.core_start_offset, alloc_off);
                assert_eq!(f.overlap_len, 0);
                Ok(())
            },
            |_, _| {},
        )
        .unwrap();

        assert_eq!(out.bytes_read_from_disk, alloc_len);
        assert_eq!(out.zero_bytes_skipped, logical_1tib - alloc_len);
        assert_eq!(out.frames_processed, 1);
        assert_eq!(dev.reads.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
