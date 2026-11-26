//! Segmented E01/Ex01/L01 read-only block device with bounded handle pool and paged chunk tables.

use crate::block_dev::{open_readonly, positioned_read, LruMap, ShardedLruCache};
use crate::types::{ContainerInfo, ExtentEntry, ExtentKind, ExtentMap, VirtualBlockDevice};
use ewf::{EwfReader, SegmentBacking, SegmentSource};
use md5::{Digest, Md5};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Hard ceiling on simultaneously open OS file descriptors across EWF segments.
pub const MAX_EWF_OPEN_FDS: usize = 64;
/// Paged chunk-table resident memory budget (8 MiB).
pub const MAX_EWF_TABLE_CACHE_BYTES: usize = 8 * 1024 * 1024;
/// 16-shard decompressed chunk LRU memory budget (128 MiB).
pub const MAX_EWF_CHUNK_CACHE_BYTES: usize = 128 * 1024 * 1024;
/// Images strictly smaller than 32 MiB run quick synchronous MD5 verification at open;
/// larger images defer verification to async/cancellable `verify_ewf_device`.
pub const EWF_SYNC_VERIFY_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024;

/// Bounded LRU pool of read-only segment `File` descriptors (`max_open_fds <= 64`).
pub struct SegmentHandlePool {
    paths: Vec<PathBuf>,
    max_open_fds: usize,
    lru: Mutex<LruMap<usize, Arc<File>>>,
    total_opens: AtomicU64,
}

impl std::fmt::Debug for SegmentHandlePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentHandlePool")
            .field("segment_count", &self.paths.len())
            .field("max_open_fds", &self.max_open_fds)
            .field("open_fd_count", &self.open_fd_count())
            .finish()
    }
}

impl SegmentHandlePool {
    pub fn new(paths: Vec<PathBuf>, max_open_fds: usize) -> Self {
        let cap = max_open_fds.clamp(1, MAX_EWF_OPEN_FDS);
        Self {
            paths,
            max_open_fds: cap,
            lru: Mutex::new(LruMap::new(cap)),
            total_opens: AtomicU64::new(0),
        }
    }

    pub fn max_open_fds(&self) -> usize {
        self.max_open_fds
    }

    pub fn segment_count(&self) -> usize {
        self.paths.len()
    }

    pub fn open_fd_count(&self) -> usize {
        self.lru
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn total_opens(&self) -> u64 {
        self.total_opens.load(Ordering::Relaxed)
    }

    fn acquire(&self, seg_idx: usize) -> io::Result<Arc<File>> {
        {
            let mut guard = self
                .lru
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(file) = guard.get(&seg_idx) {
                return Ok(Arc::clone(file));
            }
        }

        let path = self.paths.get(seg_idx).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("segment index {seg_idx} out of bounds"),
            )
        })?;
        let file = open_readonly(path).map_err(io::Error::other)?;
        let arc_file = Arc::new(file);
        self.total_opens.fetch_add(1, Ordering::Relaxed);

        let mut guard = self
            .lru
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(&seg_idx) {
            return Ok(Arc::clone(existing));
        }
        guard.put(seg_idx, Arc::clone(&arc_file));
        Ok(arc_file)
    }

    pub fn read_at(&self, seg_idx: usize, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let file = self.acquire(seg_idx)?;
        positioned_read(&file, offset, buf)
    }
}

struct PooledSegmentBacking {
    pool: Arc<SegmentHandlePool>,
    seg_idx: usize,
    len: u64,
}

impl SegmentBacking for PooledSegmentBacking {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.pool.read_at(self.seg_idx, offset, buf)
    }

    fn len(&self) -> u64 {
        self.len
    }
}

/// Discovers sibling EWF segments (`.E01`..`.EZZ`, `.Ex01`..`.EzZZ`, `.L01`..`.LZZ`, `.Lx01`..`.LzZZ`)
/// in segment order without opening all handles simultaneously.
pub fn discover_ewf_segments(first_path: &Path) -> Result<Vec<PathBuf>, String> {
    let stem = first_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("无法识别 EWF 分片文件名: {}", first_path.display()))?;
    let parent = match first_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let ext = first_path
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty())
        .unwrap_or("E01");

    let prefix = ext.chars().next().unwrap_or('E').to_ascii_uppercase();
    let is_v2_ext = ext.len() == 4;

    let mut matches: Vec<(String, PathBuf)> = Vec::new();
    let dir_entries = std::fs::read_dir(parent)
        .map_err(|e| format!("枚举 EWF 分片目录失败 ({}): {e}", parent.display()))?;

    for ent in dir_entries.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let Some(p_stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !p_stem.eq_ignore_ascii_case(stem) {
            continue;
        }
        let Some(p_ext) = p.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let up = p_ext.to_ascii_uppercase();
        let bytes = up.as_bytes();
        let valid_seg = if is_v2_ext {
            bytes.len() == 4
                && bytes[0] == prefix as u8
                && matches!(bytes[1], b'X'..=b'Z')
                && ((bytes[2].is_ascii_digit() && bytes[3].is_ascii_digit())
                    || (bytes[2].is_ascii_alphabetic() && bytes[3].is_ascii_alphabetic()))
        } else {
            bytes.len() == 3
                && bytes[0] == prefix as u8
                && ((bytes[1].is_ascii_digit() && bytes[2].is_ascii_digit())
                    || (bytes[1].is_ascii_alphabetic() && bytes[2].is_ascii_alphabetic()))
        };
        if valid_seg {
            matches.push((up, p));
        }
    }

    if matches.is_empty() {
        if first_path.is_file() {
            return Ok(vec![first_path.to_path_buf()]);
        }
        return Err(format!("未找到 EWF 分片文件: {}", first_path.display()));
    }

    matches.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(matches.into_iter().map(|(_, p)| p).collect())
}

/// Outcome returned by cancellable full-image EWF MD5 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EwfVerifyOutcome {
    pub computed_md5: String,
    pub embedded_md5: Option<String>,
    pub md5_match: Option<bool>,
    pub bytes_verified: u64,
}

/// Read-only EWF (.E01/.Ex01/.L01) paged virtual block device (`max_fd <= 64`, sharded LRU cache).
pub struct EwfPagedDevice {
    backing_paths: Vec<PathBuf>,
    reader: Option<Arc<EwfReader>>,
    pool: Option<Arc<SegmentHandlePool>>,
    chunk_cache: Option<ShardedLruCache<u64, Arc<Vec<u8>>>>,
    chunk_size: u64,
    info: ContainerInfo,
    logical_size: u64,
    extents: ExtentMap,
}

impl std::fmt::Debug for EwfPagedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwfPagedDevice")
            .field("logical_size", &self.logical_size)
            .field("chunk_size", &self.chunk_size)
            .field("format_name", &self.info.format_name)
            .field("pool", &self.pool)
            .finish()
    }
}

fn verify_ewf_reader_cancellable<F>(
    reader: &EwfReader,
    logical_size: u64,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<EwfVerifyOutcome, String>
where
    F: FnMut(u64, u64),
{
    let step = (reader.chunk_size() as usize).max(32 * 1024).min(4 * 1024 * 1024);
    let mut buf = vec![0u8; step];
    let mut md5 = Md5::new();
    let mut offset: u64 = 0;

    on_progress(0, logical_size);
    while offset < logical_size {
        if cancel.load(Ordering::Relaxed) {
            return Err("EWF 异步校验已取消。".to_string());
        }
        let want = ((logical_size - offset) as usize).min(step);
        let n = reader
            .read_at(&mut buf[..want], offset)
            .map_err(|e| format!("EWF 校验读取失败 (offset={offset}): {e}"))?;
        if n == 0 {
            return Err(format!("EWF 校验提前遇到 EOF (offset={offset}/{logical_size})"));
        }
        md5.update(&buf[..n]);
        offset += n as u64;
        on_progress(offset, logical_size);
    }

    let computed_bytes: [u8; 16] = md5.finalize().into();
    let computed_md5 = hex::encode(computed_bytes);
    let stored = reader.stored_hashes();
    let embedded_md5 = stored.md5.map(hex::encode);
    let md5_match = stored.md5.map(|s| s == computed_bytes);

    Ok(EwfVerifyOutcome {
        computed_md5,
        embedded_md5,
        md5_match,
        bytes_verified: offset,
    })
}

/// Performs cancellable streaming MD5 verification over an already-mounted `EwfPagedDevice`.
pub fn verify_ewf_device<F>(
    dev: &EwfPagedDevice,
    cancel: &AtomicBool,
    on_progress: F,
) -> Result<EwfVerifyOutcome, String>
where
    F: FnMut(u64, u64),
{
    let Some(reader) = &dev.reader else {
        return Err("EwfPagedDevice 未挂载有效 EWF 读取器。".to_string());
    };
    verify_ewf_reader_cancellable(reader, dev.logical_size, cancel, on_progress)
}

impl EwfPagedDevice {
    /// Placeholder constructor stub preserved for compatibility.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64) -> Self {
        Self {
            backing_paths: Vec::new(),
            reader: None,
            pool: None,
            chunk_cache: None,
            chunk_size: 32 * 1024,
            info,
            logical_size,
            extents: ExtentMap::new(logical_size),
        }
    }

    /// Opens single- or multi-segment `.E01`/`.Ex01`/`.L01`/`.Lx01` strictly read-only.
    /// Open file descriptors are bounded at `<= 64`, chunk tables are lazy-paged (`<= 8 MiB`),
    /// decompressed chunks use a 16-shard LRU (`<= 128 MiB`), and images `>= 32 MiB` skip
    /// blocking `verify()` at mount time.
    pub fn open(path: &Path) -> Result<Self, String> {
        let segments = discover_ewf_segments(path)?;
        let first_file = open_readonly(&segments[0])?;
        let mut sig = [0u8; 8];
        let sig_n = positioned_read(&first_file, 0, &mut sig)
            .map_err(|e| format!("读取 EWF 文件头失败: {e}"))?;
        drop(first_file);
        if sig_n < 8 {
            return Err("EWF 文件长度不足 8 字节。".to_string());
        }

        let is_v1_evf = &sig == b"EVF\x09\x0d\x0a\xff\x00";
        let is_v1_lvf = &sig == b"LVF\x09\x0d\x0a\xff\x00";
        let is_v2 = &sig == b"EVF2\x0d\x0a\x81\x00" || &sig == b"LEF2\x0d\x0a\x81\x00";

        if !is_v1_evf && !is_v1_lvf && !is_v2 {
            return Err("未检测到有效的 EWF (EVF/LVF/EVF2/LEF2) 文件头签名。".to_string());
        }
        if is_v1_lvf {
            return Err("EWF v1 逻辑证据容器 (.L01 / LVF) 不包含磁盘扇区卷，请使用 .E01/.Ex01/.Lx01 容器。".to_string());
        }

        let mut pool_opt: Option<Arc<SegmentHandlePool>> = None;
        let reader = if is_v2 {
            EwfReader::open_segments_with_cache_size(&segments, 16)
                .map_err(|e| format!("EWF2 (.Ex01/.Lx01) 容器解析失败: {e}"))?
        } else {
            let mut lens = Vec::with_capacity(segments.len());
            for seg in &segments {
                let meta = std::fs::metadata(seg)
                    .map_err(|e| format!("读取 EWF 分片元数据失败 ({}): {e}", seg.display()))?;
                lens.push(meta.len());
            }
            let pool = Arc::new(SegmentHandlePool::new(segments.clone(), MAX_EWF_OPEN_FDS));
            let sources: Vec<SegmentSource> = lens
                .into_iter()
                .enumerate()
                .map(|(seg_idx, len)| {
                    SegmentSource::from_backing(Arc::new(PooledSegmentBacking {
                        pool: Arc::clone(&pool),
                        seg_idx,
                        len,
                    }))
                })
                .collect();
            pool_opt = Some(pool);
            EwfReader::open_lazy_from_sources(sources)
                .map_err(|e| format!("E01 容器解析失败（文件可能被截断或校验损坏）: {e}"))?
        };

        let logical_size = reader.total_size();
        if logical_size < 512 {
            return Err("EWF 容器内嵌逻辑磁盘大小异常（不足 512 字节）。".to_string());
        }
        let chunk_size = reader.chunk_size().max(512);
        let stored = reader.stored_hashes();
        let embedded_md5 = stored.md5.map(hex::encode);

        let (md5_verified, status_text) = if logical_size < EWF_SYNC_VERIFY_THRESHOLD_BYTES {
            match verify_ewf_reader_cancellable(
                &reader,
                logical_size,
                &AtomicBool::new(false),
                |_, _| {},
            ) {
                Ok(vr) => match vr.md5_match {
                    Some(true) => (
                        Some(true),
                        format!("采集 MD5 一致通过 ({})", vr.computed_md5),
                    ),
                    Some(false) => (
                        Some(false),
                        format!(
                            "采集 MD5 校验不一致（内嵌 {}, 实算 {}）",
                            vr.embedded_md5.as_deref().unwrap_or("-"),
                            vr.computed_md5
                        ),
                    ),
                    None => (
                        None,
                        format!("E01 未内嵌采集 MD5（实算 {}）", vr.computed_md5),
                    ),
                },
                Err(e) => (None, format!("E01 内嵌哈希核对受限: {e}")),
            }
        } else {
            (
                None,
                format!(
                    "已跳过同步阻塞校验（逻辑容量 {} >= 32 MiB，支持异步 verify_ewf_device 核验）",
                    logical_size
                ),
            )
        };

        let sig_label = if is_v2 {
            if &sig == b"LEF2\x0d\x0a\x81\x00" {
                "LEF2 0D 0A 81 00"
            } else {
                "EVF2 0D 0A 81 00"
            }
        } else {
            "EVF 09 0D 0A FF 00"
        };
        let format_name = if is_v2 {
            if &sig == b"LEF2\x0d\x0a\x81\x00" {
                "EWF2 (.Lx01)".to_string()
            } else {
                "EWF2 (.Ex01)".to_string()
            }
        } else {
            "EWF (.E01)".to_string()
        };

        let max_chunks_in_cache = (MAX_EWF_CHUNK_CACHE_BYTES / (chunk_size as usize)).max(16);
        let chunk_cache = ShardedLruCache::new(max_chunks_in_cache);

        let present_bytes = (reader.chunk_count() as u64)
            .saturating_mul(chunk_size)
            .min(logical_size);
        let mut extents = ExtentMap::new(logical_size);
        if present_bytes > 0 {
            extents.push(ExtentEntry {
                logical_offset: 0,
                disk_offset: 0,
                len: present_bytes,
                kind: ExtentKind::Indirect,
            });
        }
        if present_bytes < logical_size {
            extents.push(ExtentEntry {
                logical_offset: present_bytes,
                disk_offset: 0,
                len: logical_size - present_bytes,
                kind: ExtentKind::Zero,
            });
        }

        let info = ContainerInfo {
            format_name,
            logical_size,
            e01_evf_signature: Some(sig_label.to_string()),
            e01_embedded_md5: embedded_md5,
            e01_md5_verified: md5_verified,
            e01_md5_status_text: Some(status_text),
            ..Default::default()
        };

        Ok(Self {
            backing_paths: segments,
            reader: Some(Arc::new(reader)),
            pool: pool_opt,
            chunk_cache: Some(chunk_cache),
            chunk_size,
            info,
            logical_size,
            extents,
        })
    }

    pub fn segment_pool(&self) -> Option<&Arc<SegmentHandlePool>> {
        self.pool.as_ref()
    }

    pub fn resident_table_bytes(&self) -> usize {
        self.reader
            .as_ref()
            .map(|r| r.resident_table_bytes())
            .unwrap_or(0)
    }

    pub fn max_table_cache_bytes(&self) -> usize {
        MAX_EWF_TABLE_CACHE_BYTES
    }

    pub fn max_chunk_cache_bytes(&self) -> usize {
        MAX_EWF_CHUNK_CACHE_BYTES
    }

    pub fn chunk_cache_len(&self) -> usize {
        self.chunk_cache.as_ref().map(|c| c.len()).unwrap_or(0)
    }
}

impl VirtualBlockDevice for EwfPagedDevice {
    fn backing_paths(&self) -> &[PathBuf] {
        &self.backing_paths
    }

    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let Some(reader) = &self.reader else {
            return Err("EwfPagedDevice 未绑定有效 EWF 读取器。".to_string());
        };
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(buf.len());
        let Some(cache) = &self.chunk_cache else {
            return reader
                .read_at(&mut buf[..to_read], offset)
                .map_err(|e| format!("EWF 读取失败: {e}"));
        };

        let mut done = 0usize;
        while done < to_read {
            let cur = offset + done as u64;
            let chunk_id = cur / self.chunk_size;
            let in_chunk = (cur % self.chunk_size) as usize;
            let chunk_start = chunk_id * self.chunk_size;
            let chunk_valid_len =
                ((self.logical_size - chunk_start).min(self.chunk_size)) as usize;
            let take = (chunk_valid_len - in_chunk).min(to_read - done);
            if take == 0 {
                break;
            }

            let page = if let Some(cached) = cache.get(&chunk_id) {
                cached
            } else {
                let mut raw_page = vec![0u8; chunk_valid_len];
                let mut got = 0usize;
                while got < chunk_valid_len {
                    let n = reader
                        .read_at(&mut raw_page[got..], chunk_start + got as u64)
                        .map_err(|e| format!("EWF 读取块 #{chunk_id} 失败: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                if got < chunk_valid_len {
                    return Err(format!("EWF 块 #{chunk_id} 提前结束：{got}/{chunk_valid_len} 字节"));
                }
                let arc_page = Arc::new(raw_page);
                cache.put(chunk_id, Arc::clone(&arc_page));
                arc_page
            };

            if in_chunk < page.len() {
                let copy_len = take.min(page.len() - in_chunk);
                buf[done..done + copy_len].copy_from_slice(&page[in_chunk..in_chunk + copy_len]);
                done += copy_len;
                if copy_len < take {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(done)
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    fn adler32_ewf(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + byte as u32) % MOD;
            b = (b + a) % MOD;
        }
        (b << 16) | a
    }

    fn make_sec_desc(ty: &str, next: u64, size: u64) -> [u8; 76] {
        let mut sec = [0u8; 76];
        let tb = ty.as_bytes();
        sec[..tb.len().min(16)].copy_from_slice(&tb[..tb.len().min(16)]);
        sec[16..24].copy_from_slice(&next.to_le_bytes());
        sec[24..32].copy_from_slice(&size.to_le_bytes());
        let crc = adler32_ewf(&sec[..72]);
        sec[72..76].copy_from_slice(&crc.to_le_bytes());
        sec
    }

    fn build_two_segment_e01(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // Split 2 chunks: chunk 0 in E01, chunk 1 in E02!
        let chunk_size = 32768usize;
        assert_eq!(raw.len(), chunk_size * 2);

        let compress = |slice: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(slice).unwrap();
            enc.finish().unwrap()
        };

        let c0 = compress(&raw[..chunk_size]);
        let c1 = compress(&raw[chunk_size..]);

        // Segment 1 (.E01): header + volume + sectors(c0) + table(1 entry) + next
        let mut s1 = Vec::new();
        s1.extend_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
        s1.push(1);
        s1.extend_from_slice(&1u16.to_le_bytes());
        s1.extend_from_slice(&0u16.to_le_bytes());

        let vol_off = s1.len() as u64;
        let sec_off = vol_off + 76 + 1052;
        s1.extend_from_slice(&make_sec_desc("volume", sec_off, 76 + 1052));
        let mut vol = [0u8; 1052];
        vol[0] = 1;
        vol[4..8].copy_from_slice(&2u32.to_le_bytes()); // 2 chunks total
        vol[8..12].copy_from_slice(&64u32.to_le_bytes());
        vol[12..16].copy_from_slice(&512u32.to_le_bytes());
        vol[16..20].copy_from_slice(&128u32.to_le_bytes());
        let vcrc = adler32_ewf(&vol[..1048]);
        vol[1048..1052].copy_from_slice(&vcrc.to_le_bytes());
        s1.extend_from_slice(&vol);

        let tbl_off = sec_off + 76 + c0.len() as u64;
        s1.extend_from_slice(&make_sec_desc("sectors", tbl_off, 76 + c0.len() as u64));
        let c0_data_off = sec_off + 76;
        s1.extend_from_slice(&c0);

        let next_off = tbl_off + 76 + 24 + 4 + 4;
        s1.extend_from_slice(&make_sec_desc("table", next_off, 76 + 24 + 4 + 4));
        let mut thdr = [0u8; 24];
        thdr[0..4].copy_from_slice(&1u32.to_le_bytes());
        let tcrc = adler32_ewf(&thdr[..20]);
        thdr[20..24].copy_from_slice(&tcrc.to_le_bytes());
        s1.extend_from_slice(&thdr);
        let e0 = (c0_data_off as u32) | 0x8000_0000;
        s1.extend_from_slice(&e0.to_le_bytes());
        let ecrc = adler32_ewf(&e0.to_le_bytes());
        s1.extend_from_slice(&ecrc.to_le_bytes());
        s1.extend_from_slice(&make_sec_desc("next", next_off, 76));

        // Segment 2 (.E02): header + sectors(c1) + table(1 entry) + hash + done
        let mut s2 = Vec::new();
        s2.extend_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
        s2.push(1);
        s2.extend_from_slice(&2u16.to_le_bytes());
        s2.extend_from_slice(&0u16.to_le_bytes());

        let s2_sec_off = s2.len() as u64;
        let s2_tbl_off = s2_sec_off + 76 + c1.len() as u64;
        s2.extend_from_slice(&make_sec_desc("sectors", s2_tbl_off, 76 + c1.len() as u64));
        let c1_data_off = s2_sec_off + 76;
        s2.extend_from_slice(&c1);

        let s2_hash_off = s2_tbl_off + 76 + 24 + 4 + 4;
        s2.extend_from_slice(&make_sec_desc("table", s2_hash_off, 76 + 24 + 4 + 4));
        s2.extend_from_slice(&thdr);
        let e1 = (c1_data_off as u32) | 0x8000_0000;
        s2.extend_from_slice(&e1.to_le_bytes());
        let e1crc = adler32_ewf(&e1.to_le_bytes());
        s2.extend_from_slice(&e1crc.to_le_bytes());

        let s2_done_off = s2_hash_off + 76 + 36;
        s2.extend_from_slice(&make_sec_desc("hash", s2_done_off, 76 + 36));
        let mut hbody = [0u8; 36];
        let digest = Md5::digest(raw);
        hbody[..16].copy_from_slice(&digest);
        let hcrc = adler32_ewf(&hbody[..32]);
        hbody[32..36].copy_from_slice(&hcrc.to_le_bytes());
        s2.extend_from_slice(&hbody);
        s2.extend_from_slice(&make_sec_desc("done", s2_done_off, 76));

        (s1, s2)
    }

    #[test]
    fn segment_handle_pool_caps_open_fds_at_64() {
        let tmp = TempDir::new().unwrap();
        let mut paths = Vec::new();
        for i in 0..100 {
            let p = tmp.path().join(format!("seg_{i:03}.bin"));
            fs::write(&p, [i as u8; 16]).unwrap();
            paths.push(p);
        }

        let pool = SegmentHandlePool::new(paths, MAX_EWF_OPEN_FDS);
        let mut buf = [0u8; 4];
        for i in 0..100 {
            let n = pool.read_at(i, 0, &mut buf).unwrap();
            assert_eq!(n, 4);
            assert_eq!(buf, [i as u8; 4]);
            assert!(pool.open_fd_count() <= 64);
        }
        assert_eq!(pool.open_fd_count(), 64);
        // Re-reading a recently used handle reuses cached FD without reopening
        let opens_before = pool.total_opens();
        pool.read_at(99, 0, &mut buf).unwrap();
        assert_eq!(pool.total_opens(), opens_before);
    }

    #[test]
    fn multi_segment_e01_opens_reads_and_verifies_cancellably() {
        let tmp = TempDir::new().unwrap();
        let mut raw = vec![0u8; 65_536];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = ((i * 13 + 7) & 0xFF) as u8;
        }
        let (s1, s2) = build_two_segment_e01(&raw);
        let e01 = tmp.path().join("multi.E01");
        let e02 = tmp.path().join("multi.E02");
        fs::write(&e01, s1).unwrap();
        fs::write(&e02, s2).unwrap();

        let dev = EwfPagedDevice::open(&e01).unwrap();
        assert_eq!(dev.logical_size(), 65_536);
        assert_eq!(dev.container_info().e01_md5_verified, Some(true));
        assert!(dev.resident_table_bytes() <= dev.max_table_cache_bytes());
        assert_eq!(dev.segment_pool().unwrap().segment_count(), 2);

        let mut out = vec![0u8; 65_536];
        dev.read_exact_at(0, &mut out).unwrap();
        assert_eq!(out, raw);

        // Verify cancellable verify_ewf_device
        let cancel_flag = AtomicBool::new(false);
        let outcome = verify_ewf_device(&dev, &cancel_flag, |_, _| {}).unwrap();
        assert_eq!(outcome.md5_match, Some(true));
        assert_eq!(outcome.bytes_verified, 65_536);

        let cancelled = AtomicBool::new(true);
        assert!(verify_ewf_device(&dev, &cancelled, |_, _| {}).is_err());
        crate::hasher::assert_compound_verification(&dev, &e01, &e02);
    }

    #[test]
    fn large_e01_skips_blocking_sync_verify_and_supports_async_verify() {
        let tmp = TempDir::new().unwrap();
        let chunk_size = 32768usize;
        let chunk_count = 1024usize; // 1024 * 32 KiB = 32 MiB (>= threshold!)
        let total_size = (chunk_count * chunk_size) as u64;
        let zero_chunk = vec![0u8; chunk_size];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&zero_chunk).unwrap();
        let zc = enc.finish().unwrap();

        let mut e01 = Vec::new();
        e01.extend_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
        e01.push(1);
        e01.extend_from_slice(&1u16.to_le_bytes());
        e01.extend_from_slice(&0u16.to_le_bytes());

        let vol_off = e01.len() as u64;
        let sec_off = vol_off + 76 + 1052;
        e01.extend_from_slice(&make_sec_desc("volume", sec_off, 76 + 1052));
        let mut vol = [0u8; 1052];
        vol[0] = 1;
        vol[4..8].copy_from_slice(&(chunk_count as u32).to_le_bytes());
        vol[8..12].copy_from_slice(&64u32.to_le_bytes());
        vol[12..16].copy_from_slice(&512u32.to_le_bytes());
        vol[16..24].copy_from_slice(&((total_size / 512) as u64).to_le_bytes());
        let vcrc = adler32_ewf(&vol[..1048]);
        vol[1048..1052].copy_from_slice(&vcrc.to_le_bytes());
        e01.extend_from_slice(&vol);

        // Reuse the same compressed zero chunk bytes at sectors_data_off for all 1024 chunks!
        let tbl_off = sec_off + 76 + zc.len() as u64;
        e01.extend_from_slice(&make_sec_desc("sectors", tbl_off, 76 + zc.len() as u64));
        let data_off = sec_off + 76;
        e01.extend_from_slice(&zc);

        let tbl_body_len = 24 + chunk_count * 4 + 4;
        let hash_off = tbl_off + 76 + tbl_body_len as u64;
        e01.extend_from_slice(&make_sec_desc("table", hash_off, 76 + tbl_body_len as u64));
        let mut thdr = [0u8; 24];
        thdr[0..4].copy_from_slice(&(chunk_count as u32).to_le_bytes());
        let tcrc = adler32_ewf(&thdr[..20]);
        thdr[20..24].copy_from_slice(&tcrc.to_le_bytes());
        e01.extend_from_slice(&thdr);
        let entry_val = (data_off as u32) | 0x8000_0000;
        let mut entries_raw = Vec::with_capacity(chunk_count * 4);
        for _ in 0..chunk_count {
            entries_raw.extend_from_slice(&entry_val.to_le_bytes());
        }
        let ecrc = adler32_ewf(&entries_raw);
        e01.extend_from_slice(&entries_raw);
        e01.extend_from_slice(&ecrc.to_le_bytes());

        let done_off = hash_off + 76 + 36;
        e01.extend_from_slice(&make_sec_desc("hash", done_off, 76 + 36));
        let mut md5 = Md5::new();
        for _ in 0..chunk_count {
            md5.update(&zero_chunk);
        }
        let mut hbody = [0u8; 36];
        hbody[..16].copy_from_slice(&md5.finalize());
        let hcrc = adler32_ewf(&hbody[..32]);
        hbody[32..36].copy_from_slice(&hcrc.to_le_bytes());
        e01.extend_from_slice(&hbody);
        e01.extend_from_slice(&make_sec_desc("done", done_off, 76));

        let p = tmp.path().join("big32m.E01");
        fs::write(&p, e01).unwrap();

        let dev = EwfPagedDevice::open(&p).unwrap();
        assert_eq!(dev.logical_size(), total_size);
        // >= 32 MiB skips blocking sync verify at mount
        assert_eq!(dev.container_info().e01_md5_verified, None);
        assert!(dev.container_info().e01_embedded_md5.is_some());

        let cancel = AtomicBool::new(false);
        let res = verify_ewf_device(&dev, &cancel, |_, _| {}).unwrap();
        assert_eq!(res.md5_match, Some(true));
        assert_eq!(res.bytes_verified, total_size);
    }
}
