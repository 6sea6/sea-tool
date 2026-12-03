//! Bounded read-only device handle pool and unified heterogeneous entry reader.

use crate::block_dev::logical_zip::{
    hash_zip_entry_streaming, read_logical_dir_window, read_zip_entry_window,
    stream_logical_dir_slice_to_writer, stream_zip_entry_slice_to_writer, DIR_EXTENT_MAGIC,
    ZIP_EXTENT_MAGIC,
};
use crate::block_dev::{
    decode_bitlocker_extent, get_bitlocker_credentials, open_image_device, BitLockerBlockDevice,
    CompositeBlockDevice, LinearFileDevice, LruMap,
};
use crate::case_sqlite::read_entry_window;
use crate::case_store::{check_physical_isolation, check_source_isolation, SourceEvidenceMeta};
use crate::fs::embedded_ro::read_embedded_ro_window;
use crate::types::{EvidenceKind, ForensicFileEntry, VirtualBlockDevice};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const DEFAULT_POOL_CAPACITY: usize = 16;

/// Bounded LRU pool of open read-only `VirtualBlockDevice` handles keyed by `(source_id, path)`.
pub struct DevicePool {
    cache: Mutex<LruMap<(PathBuf, String, String), Arc<dyn VirtualBlockDevice>>>,
    bl_cache: Mutex<LruMap<(PathBuf, String, String, u64), Arc<dyn VirtualBlockDevice>>>,
}

impl Default for DevicePool {
    fn default() -> Self {
        Self::new(DEFAULT_POOL_CAPACITY)
    }
}

impl DevicePool {
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: Mutex::new(LruMap::new(capacity.max(2))),
            bl_cache: Mutex::new(LruMap::new(capacity.max(2))),
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.cache.lock() {
            *g = LruMap::new(DEFAULT_POOL_CAPACITY);
        }
        if let Ok(mut g) = self.bl_cache.lock() {
            *g = LruMap::new(DEFAULT_POOL_CAPACITY);
        }
    }

    pub fn invalidate_source(&self, source_id: &str) {
        if let Ok(mut g) = self.cache.lock() {
            let _ = source_id;
            *g = LruMap::new(DEFAULT_POOL_CAPACITY);
        }
        if let Ok(mut g) = self.bl_cache.lock() {
            *g = LruMap::new(DEFAULT_POOL_CAPACITY);
        }
    }

    /// Opens (or returns cached) read-only block/linear device for `source` after enforcing isolation.
    pub fn get_or_open(
        &self,
        case_dir: &Path,
        source: &SourceEvidenceMeta,
    ) -> Result<Arc<dyn VirtualBlockDevice>, String> {
        if source.kind == EvidenceKind::LogicalArchive {
            return Err(format!(
                "检材 {} ({}) 属于逻辑归档/目录，无底层块设备。",
                source.source_id, source.display_name
            ));
        }

        let key = (case_dir.to_path_buf(), source.source_id.clone(), source.path.clone());
        if let Ok(mut g) = self.cache.lock() {
            if let Some(dev) = g.get(&key) {
                return Ok(Arc::clone(dev));
            }
        }

        check_source_isolation(case_dir, source)?;
        let opened: Arc<dyn VirtualBlockDevice> = match source.kind {
            EvidenceKind::DiskImage => {
                let p = Path::new(&source.path);
                open_image_device(p)?
            }
            EvidenceKind::CompositeDisk => {
                let cfg = source.composite_config.as_ref().ok_or_else(|| {
                    format!("复合磁盘 {} 缺少成员配置。", source.source_id)
                })?;
                for mp in &cfg.member_paths {
                    if !mp.trim().is_empty() {
                        check_physical_isolation(case_dir, Path::new(mp))?;
                    }
                }
                Arc::new(CompositeBlockDevice::open(cfg)?)
            }
            EvidenceKind::MemoryDump => {
                let p = Path::new(&source.path);
                Arc::new(LinearFileDevice::open(p, "Memory Dump")?)
            }
            EvidenceKind::StandaloneArtifact => {
                let p = Path::new(&source.path);
                Arc::new(LinearFileDevice::open(p, "Standalone Artifact")?)
            }
            EvidenceKind::LogicalArchive => unreachable!(),
        };

        if let Ok(mut g) = self.cache.lock() {
            g.put(key, Arc::clone(&opened));
        }
        Ok(opened)
    }

    /// Returns a cached read-only `BitLockerBlockDevice` unlocked using runtime in-memory credentials.
    pub fn get_or_open_bitlocker(
        &self,
        case_dir: &Path,
        source: &SourceEvidenceMeta,
        part_start_byte: u64,
    ) -> Result<Arc<dyn VirtualBlockDevice>, String> {
        let key = (case_dir.to_path_buf(), source.source_id.clone(), source.path.clone(), part_start_byte);
        if let Ok(mut g) = self.bl_cache.lock() {
            if let Some(hit) = g.get(&key) {
                return Ok(Arc::clone(hit));
            }
        }
        let inner = self.get_or_open(case_dir, source)?;
        let creds = get_bitlocker_credentials(case_dir, &source.source_id);
        let part_start_sector = part_start_byte / inner.sector_size().max(512) as u64;
        if creds.is_empty() {
            return Err(format!(
                "检材 {} 的 BitLocker 分区 (offset=0x{part_start_byte:X}) 尚未在当前进程缓存解锁密钥，请重新传入恢复密钥或 FVEK。",
                source.source_id
            ));
        }

        // Priority order:
        // 1. Exact partition_start_sector match
        // 2. Explicit partition_index match/entries without resolved sector yet (e.g. FVEK passed via bitlocker_partition_index)
        // 3. Unscoped wildcard entries (neither partition_index nor partition_start_sector set)
        // 4. All remaining cached credentials for this source (e.g. another partition's key)
        let mut ordered = Vec::with_capacity(creds.len());
        let mut used = vec![false; creds.len()];
        for bucket in 0..4u8 {
            for (idx, c) in creds.iter().enumerate() {
                if used[idx] {
                    continue;
                }
                let take = match bucket {
                    0 => c.partition_start_sector == Some(part_start_sector),
                    1 => c.partition_start_sector.is_none() && c.partition_index.is_some(),
                    2 => c.partition_start_sector.is_none() && c.partition_index.is_none(),
                    _ => true,
                };
                if take {
                    used[idx] = true;
                    ordered.push(c.clone());
                }
            }
        }

        let part_len = inner.logical_size().saturating_sub(part_start_byte);
        let mut last_err: Option<String> = None;
        for cand in &ordered {
            match BitLockerBlockDevice::open(
                Arc::clone(&inner),
                part_start_byte,
                part_len,
                None,
                cand,
            ) {
                Ok(bl) => {
                    if cand.partition_start_sector != Some(part_start_sector) {
                        let mut resolved = cand.clone();
                        resolved.partition_start_sector = Some(part_start_sector);
                        crate::block_dev::register_bitlocker_credential(
                            case_dir,
                            &source.source_id,
                            resolved,
                        );
                    }
                    let arc: Arc<dyn VirtualBlockDevice> = Arc::new(bl);
                    if let Ok(mut g) = self.bl_cache.lock() {
                        g.put(key, Arc::clone(&arc));
                    }
                    return Ok(arc);
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            format!(
                "检材 {} 的 BitLocker 分区 (offset=0x{part_start_byte:X}) 解锁失败。",
                source.source_id
            )
        }))
    }
}

fn resolve_device_and_entry<'e>(
    case_dir: &Path,
    pool: &DevicePool,
    source: &SourceEvidenceMeta,
    entry: &'e ForensicFileEntry,
) -> Result<(Arc<dyn VirtualBlockDevice>, Cow<'e, ForensicFileEntry>), String> {
    if let Some((part_start_byte, inner_blob)) = decode_bitlocker_extent(&entry.extent_blob) {
        let bl_dev = pool.get_or_open_bitlocker(case_dir, source, part_start_byte)?;
        let mut inner_entry = entry.clone();
        inner_entry.extent_blob = inner_blob.to_vec();
        return Ok((bl_dev, Cow::Owned(inner_entry)));
    }
    let dev = pool.get_or_open(case_dir, source)?;
    Ok((dev, Cow::Borrowed(entry)))
}

/// Reads up to `max_len` bytes at `offset` from any heterogeneous `ForensicFileEntry`
/// (`DiskImage`, `CompositeDisk`, `LogicalArchive` ZIP/DIR, `MemoryDump`, or `StandaloneArtifact`).
pub fn read_source_entry_window(
    case_dir: &Path,
    pool: &DevicePool,
    source: &SourceEvidenceMeta,
    entry: &ForensicFileEntry,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if entry.extent_blob.starts_with(ZIP_EXTENT_MAGIC) {
        check_source_isolation(case_dir, source)?;
        return read_zip_entry_window(Path::new(&source.path), entry, offset, max_len);
    }
    if entry.extent_blob.starts_with(DIR_EXTENT_MAGIC) {
        check_source_isolation(case_dir, source)?;
        return read_logical_dir_window(Path::new(&source.path), entry, offset, max_len);
    }
    if source.kind == EvidenceKind::LogicalArchive {
        check_source_isolation(case_dir, source)?;
        let p = Path::new(&source.path);
        if p.is_dir() {
            return read_logical_dir_window(Path::new(&source.path), entry, offset, max_len);
        }
        return read_zip_entry_window(p, entry, offset, max_len);
    }
    let (dev, resolved_entry) = resolve_device_and_entry(case_dir, pool, source, entry)?;
    let _ = read_embedded_ro_window;
    read_entry_window(dev.as_ref(), resolved_entry.as_ref(), offset, max_len)
}

/// Streams `[offset, offset + length)` of `entry` across ANY registered source kind (ZIP, Logical
/// Directory, DiskImage, CompositeDisk, MemoryDump, StandaloneArtifact) into `writer`, returning
/// `(bytes_written, sha256_hex, blake3_hex)`.
pub fn stream_source_entry_slice_to_writer(
    case_dir: &Path,
    pool: &DevicePool,
    source: &SourceEvidenceMeta,
    entry: &ForensicFileEntry,
    offset: u64,
    length: u64,
    writer: &mut dyn std::io::Write,
) -> Result<(u64, String, String), String> {
    if entry.extent_blob.starts_with(ZIP_EXTENT_MAGIC) {
        check_source_isolation(case_dir, source)?;
        return stream_zip_entry_slice_to_writer(Path::new(&source.path), entry, offset, length, writer);
    }
    if entry.extent_blob.starts_with(DIR_EXTENT_MAGIC) {
        check_source_isolation(case_dir, source)?;
        return stream_logical_dir_slice_to_writer(Path::new(&source.path), entry, offset, length, writer);
    }
    if source.kind == EvidenceKind::LogicalArchive {
        check_source_isolation(case_dir, source)?;
        let p = Path::new(&source.path);
        if p.is_dir() {
            return stream_logical_dir_slice_to_writer(Path::new(&source.path), entry, offset, length, writer);
        }
        return stream_zip_entry_slice_to_writer(p, entry, offset, length, writer);
    }

    use sha2::Digest;
    let (dev, resolved_entry) = resolve_device_and_entry(case_dir, pool, source, entry)?;
    let target_len = entry.size.saturating_sub(offset).min(length);
    let mut sha = sha2::Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut written = 0u64;
    const CHUNK: usize = 256 * 1024;
    while written < target_len {
        let want = ((target_len - written) as usize).min(CHUNK);
        let buf = read_entry_window(dev.as_ref(), resolved_entry.as_ref(), offset + written, want)?;
        if buf.is_empty() || buf.len() > want {
            return Err(format!("导出不完整：应有 {target_len} 字节，已读取 {written} 字节"));
        }
        writer
            .write_all(&buf)
            .map_err(|e| format!("写入流式导出目标失败: {e}"))?;
        sha.update(&buf);
        b3.update(&buf);
        written += buf.len() as u64;
    }
    writer
        .flush()
        .map_err(|e| format!("刷新导出目标缓冲失败: {e}"))?;
    Ok((
        written,
        hex::encode(sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

/// Computes `(total_bytes, sha256_hex, blake3_hex)` across an entire registered source entry in
/// a single streaming pass without buffering the file in RAM.
pub fn hash_source_entry_streaming(
    case_dir: &Path,
    pool: &DevicePool,
    source: &SourceEvidenceMeta,
    entry: &ForensicFileEntry,
) -> Result<(u64, String, String), String> {
    if entry.extent_blob.starts_with(ZIP_EXTENT_MAGIC) {
        check_source_isolation(case_dir, source)?;
        return hash_zip_entry_streaming(Path::new(&source.path), entry);
    }
    if source.kind == EvidenceKind::LogicalArchive && !Path::new(&source.path).is_dir() {
        check_source_isolation(case_dir, source)?;
        return hash_zip_entry_streaming(Path::new(&source.path), entry);
    }
    let mut sink = std::io::sink();
    stream_source_entry_slice_to_writer(case_dir, pool, source, entry, 0, entry.size, &mut sink)
}
