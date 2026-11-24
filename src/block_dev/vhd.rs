//! Fixed, Dynamic, and Differencing VHD read-only block device with BAT/bitmap caching.

use crate::block_dev::{open_readonly, positioned_read, positioned_read_exact, ShardedLruCache};
use crate::types::{ContainerInfo, ExtentEntry, ExtentKind, ExtentMap, VirtualBlockDevice};
use chrono::DateTime;
use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const SECTOR_SIZE: u64 = 512;
const VHD_EPOCH_UNIX: i64 = 946_684_800; // 2000-01-01 00:00:00 UTC
const MAX_PARENT_CHAIN_DEPTH: usize = 16;

/// 16-shard LRU cache holding raw sector bitmaps for Dynamic/Differencing VHD blocks.
#[derive(Debug)]
pub struct DynamicVhdBitmapCache {
    inner: ShardedLruCache<usize, Arc<Vec<u8>>>,
}

impl DynamicVhdBitmapCache {
    pub fn new(capacity_blocks: usize) -> Self {
        Self {
            inner: ShardedLruCache::new(capacity_blocks.max(16)),
        }
    }

    pub fn get(&self, block_idx: usize) -> Option<Arc<Vec<u8>>> {
        self.inner.get(&block_idx)
    }

    pub fn put(&self, block_idx: usize, bitmap: Arc<Vec<u8>>) {
        self.inner.put(block_idx, bitmap);
    }

    pub fn cached_blocks(&self) -> usize {
        self.inner.len()
    }
}

#[derive(Debug)]
struct DynamicVhdMeta {
    block_size: u32,
    bitmap_bytes: u32,
    bat: Vec<u32>,
    bitmap_cache: DynamicVhdBitmapCache,
}

/// Read-only VHD virtual block device (Fixed / Dynamic / Differencing parent chains).
#[derive(Debug)]
pub struct VhdBlockDevice {
    backing_paths: Vec<PathBuf>,
    file: Option<File>,
    info: ContainerInfo,
    logical_size: u64,
    dynamic: Option<DynamicVhdMeta>,
    parent: Option<Arc<VhdBlockDevice>>,
    extents: ExtentMap,
    disk_read_ops: AtomicU64,
}

#[derive(Debug, Clone)]
struct ParsedVhdFooter {
    data_offset: u64,
    current_size: u64,
    disk_type: u32,
    checksum_valid: bool,
    creation_timestamp: String,
    creator_app: String,
    unique_id: [u8; 16],
}

fn parse_vhd_footer(footer: &[u8; 512]) -> Result<ParsedVhdFooter, String> {
    if &footer[0..8] != b"conectix" {
        return Err("VHD 镜像未检测到有效的末尾 conectix Footer 签名。".to_string());
    }
    let data_offset = u64::from_be_bytes(footer[16..24].try_into().unwrap());
    let timestamp = u32::from_be_bytes(footer[24..28].try_into().unwrap());
    let current_size = u64::from_be_bytes(footer[48..56].try_into().unwrap());
    let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());
    let stored_checksum = u32::from_be_bytes(footer[64..68].try_into().unwrap());

    let sum: u32 = footer
        .iter()
        .enumerate()
        .filter(|&(i, _)| !(64..68).contains(&i))
        .map(|(_, &b)| b as u32)
        .sum();
    let checksum_valid = (!sum) == stored_checksum;

    let unix_ts = VHD_EPOCH_UNIX + (timestamp as i64);
    let creation_timestamp = DateTime::from_timestamp(unix_ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("vhd_ts:{timestamp}"));

    let app = String::from_utf8_lossy(&footer[28..32])
        .trim_end_matches('\0')
        .to_string();
    let os = String::from_utf8_lossy(&footer[36..40])
        .trim_end_matches('\0')
        .to_string();
    let creator_app = match (app.trim().is_empty(), os.trim().is_empty()) {
        (false, false) => format!("{app} ({os})"),
        (false, true) => app,
        (true, false) => os,
        (true, true) => "unknown".to_string(),
    };

    let mut unique_id = [0u8; 16];
    unique_id.copy_from_slice(&footer[68..84]);

    Ok(ParsedVhdFooter {
        data_offset,
        current_size,
        disk_type,
        checksum_valid,
        creation_timestamp,
        creator_app,
        unique_id,
    })
}

fn decode_utf16_be(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn resolve_differencing_parent(
    file: &File,
    file_len: u64,
    dyn_hdr: &[u8; 1024],
    child_path: &Path,
) -> Result<PathBuf, String> {
    let parent_dir = child_path.parent().unwrap_or_else(|| Path::new("."));
    let mut candidates: Vec<String> = Vec::new();

    // Parent locator entries at offset 576..768 (8 * 24B)
    for i in 0..8 {
        let off = 576 + i * 24;
        let code = &dyn_hdr[off..off + 4];
        let data_len = u32::from_be_bytes(dyn_hdr[off + 8..off + 12].try_into().unwrap()) as usize;
        let data_off = u64::from_be_bytes(dyn_hdr[off + 16..off + 24].try_into().unwrap());
        if data_len == 0 || data_len > 4096 || data_off + data_len as u64 > file_len - 512 {
            continue;
        }
        let mut raw = vec![0u8; data_len];
        if positioned_read(file, data_off, &mut raw).ok() != Some(data_len) {
            continue;
        }
        if code == b"W2ru" || code == b"W2ku" {
            let s = decode_utf16_le(&raw);
            if !s.is_empty() {
                candidates.push(s);
            }
        } else if code == b"Wi2r" || code == b"Wi2k" {
            let s = String::from_utf8_lossy(&raw)
                .trim_end_matches('\0')
                .to_string();
            if !s.is_empty() {
                candidates.push(s);
            }
        }
    }

    let unicode_name = decode_utf16_be(&dyn_hdr[64..576]);
    if !unicode_name.is_empty() {
        candidates.push(unicode_name);
    }

    for cand in &candidates {
        let norm = cand.replace('\\', "/");
        let p = Path::new(&norm);
        if p.is_relative() {
            let joined = parent_dir.join(p);
            if joined.exists() {
                return Ok(joined);
            }
        } else if p.exists() {
            return Ok(p.to_path_buf());
        }
        if let Some(fname) = p.file_name() {
            let sibling = parent_dir.join(fname);
            if sibling.exists() {
                return Ok(sibling);
            }
        }
    }

    Err(format!(
        "无法定位 Differencing VHD 的父镜像文件（候选路径: {:?}）",
        candidates
    ))
}

impl VhdBlockDevice {
    /// Placeholder constructor stub preserved for compatibility.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64) -> Self {
        Self {
            backing_paths: Vec::new(),
            file: None,
            info,
            logical_size,
            dynamic: None,
            parent: None,
            extents: ExtentMap::new(logical_size),
            disk_read_ops: AtomicU64::new(0),
        }
    }

    /// Opens a Fixed, Dynamic, or Differencing VHD strictly read-only.
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut visited = HashSet::new();
        Self::open_with_visited(path, &mut visited, 0)
    }

    fn open_with_visited(
        path: &Path,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
    ) -> Result<Self, String> {
        if depth > MAX_PARENT_CHAIN_DEPTH {
            return Err("Differencing VHD 父链深度超过安全上限 (16)。".to_string());
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !visited.insert(canonical) {
            return Err(format!(
                "检测到 Differencing VHD 父链循环引用 ({})。",
                path.display()
            ));
        }

        let file = open_readonly(path)?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("读取 VHD 元数据失败: {e}"))?
            .len();
        if file_len < 512 {
            return Err("VHD 文件不足 512 字节，无法读取页脚。".to_string());
        }

        let mut footer_buf = [0u8; 512];
        positioned_read_exact(&file, file_len - 512, &mut footer_buf)
            .map_err(|e| format!("读取 VHD 末尾页脚失败: {e}"))?;
        let footer = parse_vhd_footer(&footer_buf)?;

        match footer.disk_type {
            2 => {
                // Fixed VHD
                let raw_data_len = file_len - 512;
                if raw_data_len < SECTOR_SIZE || raw_data_len < footer.current_size {
                    return Err(format!(
                        "Fixed VHD 镜像已截断（Footer 声明 {} 字节，实际数据区仅 {raw_data_len} 字节）。",
                        footer.current_size
                    ));
                }
                let logical_size = if footer.current_size > 0 {
                    footer.current_size
                } else {
                    raw_data_len
                };
                let mut extents = ExtentMap::new(logical_size);
                extents.push(ExtentEntry {
                    logical_offset: 0,
                    disk_offset: 0,
                    len: logical_size,
                    kind: ExtentKind::Mapped,
                });

                Ok(Self {
                    backing_paths: vec![path.to_path_buf()],
                    file: Some(file),
                    info: ContainerInfo {
                        format_name: "Fixed VHD".to_string(),
                        logical_size,
                        vhd_checksum_valid: Some(footer.checksum_valid),
                        vhd_creation_timestamp: Some(footer.creation_timestamp),
                        vhd_creator_app: Some(footer.creator_app),
                        ..Default::default()
                    },
                    logical_size,
                    dynamic: None,
                    parent: None,
                    extents,
                    disk_read_ops: AtomicU64::new(0),
                })
            }
            3 | 4 => {
                // Dynamic VHD (3) or Differencing VHD (4)
                if footer.data_offset.saturating_add(1024) > file_len - 512 {
                    return Err("Dynamic/Differencing VHD 头部偏移越界（镜像已截断）。".to_string());
                }
                let mut dyn_hdr = [0u8; 1024];
                positioned_read_exact(&file, footer.data_offset, &mut dyn_hdr)
                    .map_err(|e| format!("读取 VHD cxsparse 头失败: {e}"))?;
                if &dyn_hdr[0..8] != b"cxsparse" {
                    return Err("Dynamic/Differencing VHD 缺少 cxsparse 块分配头签名。".to_string());
                }
                let table_offset = u64::from_be_bytes(dyn_hdr[16..24].try_into().unwrap());
                let max_entries = u32::from_be_bytes(dyn_hdr[28..32].try_into().unwrap()) as usize;
                let block_size = u32::from_be_bytes(dyn_hdr[32..36].try_into().unwrap());
                if block_size == 0 || (block_size as u64) % SECTOR_SIZE != 0 {
                    return Err("Dynamic/Differencing VHD 块大小非法。".to_string());
                }
                let bat_bytes = max_entries.saturating_mul(4);
                if table_offset.saturating_add(bat_bytes as u64) > file_len - 512 {
                    return Err("Dynamic/Differencing VHD BAT 分配表被截断。".to_string());
                }
                let mut bat_raw = vec![0u8; bat_bytes];
                positioned_read_exact(&file, table_offset, &mut bat_raw)
                    .map_err(|e| format!("读取 VHD BAT 表失败: {e}"))?;
                let mut bat = Vec::with_capacity(max_entries);
                for chunk in bat_raw.chunks_exact(4) {
                    bat.push(u32::from_be_bytes(chunk.try_into().unwrap()));
                }

                let sectors_per_block = block_size / (SECTOR_SIZE as u32);
                let raw_bm_bytes = sectors_per_block.div_ceil(8);
                let bitmap_bytes = raw_bm_bytes.div_ceil(512) * 512;

                let parent_dev = if footer.disk_type == 4 {
                    let parent_path =
                        resolve_differencing_parent(&file, file_len, &dyn_hdr, path)?;
                    let pdev = Arc::new(Self::open_with_visited(
                        &parent_path,
                        visited,
                        depth + 1,
                    )?);
                    // Validate Parent Unique ID if specified
                    let expected_parent_id = &dyn_hdr[40..56];
                    if expected_parent_id.iter().any(|&b| b != 0) {
                        let mut p_footer = [0u8; 512];
                        if let Some(pf) = &pdev.file {
                            let plen = pf.metadata().map(|m| m.len()).unwrap_or(0);
                            if plen >= 512 && positioned_read(pf, plen - 512, &mut p_footer).ok() == Some(512) {
                                let pf_parsed = parse_vhd_footer(&p_footer)?;
                                if pf_parsed.unique_id != expected_parent_id {
                                    return Err("Differencing VHD 父镜像 UniqueID 不匹配。".to_string());
                                }
                            }
                        }
                    }
                    Some(pdev)
                } else {
                    None
                };

                let logical_size = footer.current_size;
                let mut extents = ExtentMap::new(logical_size);
                let bs = block_size as u64;
                let total_blocks = logical_size.div_ceil(bs) as usize;
                for block_idx in 0..total_blocks {
                    let l_off = (block_idx as u64) * bs;
                    let len = bs.min(logical_size - l_off);
                    let bat_entry = bat.get(block_idx).copied().unwrap_or(u32::MAX);
                    if bat_entry == u32::MAX {
                        let parent_zero = parent_dev
                            .as_ref()
                            .map(|p| p.is_zero_range(l_off, len))
                            .unwrap_or(true);
                        extents.push(ExtentEntry {
                            logical_offset: l_off,
                            disk_offset: 0,
                            len,
                            kind: if parent_zero {
                                ExtentKind::Zero
                            } else {
                                ExtentKind::Indirect
                            },
                        });
                    } else {
                        let disk_off = (bat_entry as u64) * SECTOR_SIZE + (bitmap_bytes as u64);
                        extents.push(ExtentEntry {
                            logical_offset: l_off,
                            disk_offset: disk_off,
                            len,
                            kind: ExtentKind::Indirect,
                        });
                    }
                }
                extents.sort_and_merge();

                let fmt_name = if footer.disk_type == 4 {
                    "Differencing VHD".to_string()
                } else {
                    "Dynamic VHD".to_string()
                };

                let mut backing_paths = vec![path.to_path_buf()];
                if let Some(parent) = &parent_dev { backing_paths.extend_from_slice(parent.backing_paths()); }
                Ok(Self {
                    backing_paths,
                    file: Some(file),
                    info: ContainerInfo {
                        format_name: fmt_name,
                        logical_size,
                        vhd_checksum_valid: Some(footer.checksum_valid),
                        vhd_creation_timestamp: Some(footer.creation_timestamp),
                        vhd_creator_app: Some(footer.creator_app),
                        ..Default::default()
                    },
                    logical_size,
                    dynamic: Some(DynamicVhdMeta {
                        block_size,
                        bitmap_bytes,
                        bat,
                        bitmap_cache: DynamicVhdBitmapCache::new(4096),
                    }),
                    parent: parent_dev,
                    extents,
                    disk_read_ops: AtomicU64::new(0),
                })
            }
            other => Err(format!("暂不支持的 VHD 磁盘类型代码: {other}")),
        }
    }

    /// Number of physical disk read operations issued on this VHD handle (excludes cache hits & sparse skips).
    pub fn disk_read_ops(&self) -> u64 {
        self.disk_read_ops.load(Ordering::Relaxed)
    }

    /// Reference to the 16-shard sector-bitmap cache (for Dynamic/Differencing VHDs).
    pub fn bitmap_cache(&self) -> Option<&DynamicVhdBitmapCache> {
        self.dynamic.as_ref().map(|d| &d.bitmap_cache)
    }

    fn load_block_bitmap(
        &self,
        file: &File,
        dyn_meta: &DynamicVhdMeta,
        block_idx: usize,
        block_file_base: u64,
    ) -> Result<Arc<Vec<u8>>, String> {
        if let Some(cached) = dyn_meta.bitmap_cache.get(block_idx) {
            return Ok(cached);
        }
        let mut bm = vec![0u8; dyn_meta.bitmap_bytes as usize];
        self.disk_read_ops.fetch_add(1, Ordering::Relaxed);
        let n = positioned_read(file, block_file_base, &mut bm)
            .map_err(|e| format!("读取 Dynamic VHD 块位图失败 (block={block_idx}): {e}"))?;
        if n < bm.len() {
            return Err("VHD 已分配区提前结束".into());
        }
        let arc_bm = Arc::new(bm);
        dyn_meta.bitmap_cache.put(block_idx, Arc::clone(&arc_bm));
        Ok(arc_bm)
    }
}

#[inline]
fn is_sector_present_in_bitmap(bm: &[u8], sec_in_block: usize) -> bool {
    let byte_idx = sec_in_block >> 3;
    if byte_idx >= bm.len() {
        return false;
    }
    let mask = 1u8 << (7 - (sec_in_block & 7));
    (bm[byte_idx] & mask) != 0
}

impl VirtualBlockDevice for VhdBlockDevice {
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
        let Some(file) = &self.file else {
            return Err("VhdBlockDevice 未绑定只读文件句柄。".to_string());
        };
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(buf.len());

        let Some(dyn_meta) = &self.dynamic else {
            // Fixed VHD: direct contiguous backing offset
            self.disk_read_ops.fetch_add(1, Ordering::Relaxed);
            return positioned_read(file, offset, &mut buf[..to_read])
                .map_err(|e| format!("读取 Fixed VHD 失败 (offset={offset}): {e}"));
        };

        let mut done = 0usize;
        let block_size = dyn_meta.block_size as u64;
        while done < to_read {
            let cur = offset + done as u64;
            let block_idx = (cur / block_size) as usize;
            let in_block = cur % block_size;
            let chunk_len = ((block_size - in_block) as usize).min(to_read - done);

            let bat_entry = dyn_meta.bat.get(block_idx).copied().unwrap_or(u32::MAX);
            if bat_entry == u32::MAX {
                if let Some(parent) = &self.parent {
                    let mut p_done = 0usize;
                    while p_done < chunk_len {
                        let n = parent.read_at(
                            cur + p_done as u64,
                            &mut buf[done + p_done..done + chunk_len],
                        )?;
                        if n == 0 {
                            return Err("VHD 父盘数据提前结束".into());
                        }
                        p_done += n;
                    }
                } else {
                    buf[done..done + chunk_len].fill(0);
                }
                done += chunk_len;
                continue;
            }

            let block_file_base = (bat_entry as u64) * SECTOR_SIZE;
            let bm = self.load_block_bitmap(file, dyn_meta, block_idx, block_file_base)?;

            // Coalesce contiguous set/unset sector runs to minimize disk syscalls
            let mut cursor_in_chunk = 0usize;
            while cursor_in_chunk < chunk_len {
                let abs_in_block = in_block + cursor_in_chunk as u64;
                let start_sec = (abs_in_block / SECTOR_SIZE) as usize;
                let off_in_first_sec = (abs_in_block % SECTOR_SIZE) as usize;
                let present = is_sector_present_in_bitmap(&bm, start_sec);

                let mut run_bytes = (SECTOR_SIZE as usize - off_in_first_sec)
                    .min(chunk_len - cursor_in_chunk);
                let mut next_sec = start_sec + 1;
                while cursor_in_chunk + run_bytes < chunk_len {
                    if is_sector_present_in_bitmap(&bm, next_sec) != present {
                        break;
                    }
                    let add = (SECTOR_SIZE as usize).min(chunk_len - cursor_in_chunk - run_bytes);
                    run_bytes += add;
                    next_sec += 1;
                }

                let dst_slice = &mut buf[done + cursor_in_chunk..done + cursor_in_chunk + run_bytes];
                if present {
                    let data_pos = block_file_base
                        + (dyn_meta.bitmap_bytes as u64)
                        + abs_in_block;
                    self.disk_read_ops.fetch_add(1, Ordering::Relaxed);
                    let n = positioned_read(file, data_pos, dst_slice)
                        .map_err(|e| format!("读取 VHD 数据运行块失败: {e}"))?;
                    if n < run_bytes {
                        return Err("VHD 已分配区提前结束".into());
                    }
                } else if let Some(parent) = &self.parent {
                    let logical_run_start = cur + cursor_in_chunk as u64;
                    let mut p_done = 0usize;
                    while p_done < run_bytes {
                        let n = parent.read_at(
                            logical_run_start + p_done as u64,
                            &mut dst_slice[p_done..],
                        )?;
                        if n == 0 {
                            return Err("VHD 父盘数据提前结束".into());
                        }
                        p_done += n;
                    }
                } else {
                    dst_slice.fill(0);
                }

                cursor_in_chunk += run_bytes;
            }

            done += chunk_len;
        }
        Ok(to_read)
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn build_footer(
        current_size: u64,
        data_offset: u64,
        disk_type: u32,
        unique_id: [u8; 16],
        bad_checksum: bool,
    ) -> [u8; 512] {
        let mut f = [0u8; 512];
        f[0..8].copy_from_slice(b"conectix");
        f[8..12].copy_from_slice(&0x0000_0002u32.to_be_bytes());
        f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        f[16..24].copy_from_slice(&data_offset.to_be_bytes());
        f[24..28].copy_from_slice(&747_143_617u32.to_be_bytes()); // 2023-09-04 11:53:37 UTC
        f[28..32].copy_from_slice(b"win ");
        f[32..36].copy_from_slice(&0x000A_0000u32.to_be_bytes());
        f[36..40].copy_from_slice(b"Wi2k");
        f[40..48].copy_from_slice(&current_size.to_be_bytes());
        f[48..56].copy_from_slice(&current_size.to_be_bytes());
        f[60..64].copy_from_slice(&disk_type.to_be_bytes());
        f[68..84].copy_from_slice(&unique_id);
        let sum: u32 = f.iter().map(|&b| b as u32).sum();
        let csum = if bad_checksum { !sum ^ 1 } else { !sum };
        f[64..68].copy_from_slice(&csum.to_be_bytes());
        f
    }

    fn build_dynamic_vhd_bytes(
        block_size: u32,
        total_blocks: usize,
        allocated_blocks: &[(usize, &[u8], &[u8])], // (block_idx, bitmap, payload)
        unique_id: [u8; 16],
        parent_info: Option<([u8; 16], &str)>,
    ) -> Vec<u8> {
        let logical_size = (total_blocks as u64) * (block_size as u64);
        let disk_type = if parent_info.is_some() { 4 } else { 3 };
        let footer = build_footer(logical_size, 512, disk_type, unique_id, false);

        let mut img = Vec::new();
        img.extend_from_slice(&footer); // header copy at 0..512

        // Dynamic Disk Header at 512..1536
        let mut dyn_hdr = [0u8; 1024];
        dyn_hdr[0..8].copy_from_slice(b"cxsparse");
        dyn_hdr[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        dyn_hdr[16..24].copy_from_slice(&1536u64.to_be_bytes()); // table_offset
        dyn_hdr[24..28].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        dyn_hdr[28..32].copy_from_slice(&(total_blocks as u32).to_be_bytes());
        dyn_hdr[32..36].copy_from_slice(&block_size.to_be_bytes());
        if let Some((pid, pname)) = parent_info {
            dyn_hdr[40..56].copy_from_slice(&pid);
            let mut u16_be = Vec::new();
            for code in pname.encode_utf16() {
                u16_be.extend_from_slice(&code.to_be_bytes());
            }
            let len = u16_be.len().min(512);
            dyn_hdr[64..64 + len].copy_from_slice(&u16_be[..len]);
        }
        img.extend_from_slice(&dyn_hdr);

        let bat_offset = img.len();
        let bat_len = ((total_blocks * 4 + 511) / 512) * 512;
        img.resize(bat_offset + bat_len, 0xFF);

        let sectors_per_block = block_size / 512;
        let bm_bytes = (((sectors_per_block + 7) / 8 + 511) / 512) * 512;

        for &(bidx, bm, payload) in allocated_blocks {
            let block_off = img.len();
            let bat_val = ((block_off / 512) as u32).to_be_bytes();
            img[bat_offset + bidx * 4..bat_offset + bidx * 4 + 4].copy_from_slice(&bat_val);
            let mut bm_padded = vec![0u8; bm_bytes as usize];
            let bm_copy_len = bm.len().min(bm_padded.len());
            bm_padded[..bm_copy_len].copy_from_slice(&bm[..bm_copy_len]);
            img.extend_from_slice(&bm_padded);
            let mut data_padded = vec![0u8; block_size as usize];
            let data_copy_len = payload.len().min(data_padded.len());
            data_padded[..data_copy_len].copy_from_slice(&payload[..data_copy_len]);
            img.extend_from_slice(&data_padded);
        }

        img.extend_from_slice(&footer);
        img
    }

    #[test]
    fn vhd_footer_checksum_and_timestamp_validation() {
        let tmp = TempDir::new().unwrap();
        let good_path = tmp.path().join("good.vhd");
        let mut good = vec![0u8; 4096];
        good.extend_from_slice(&build_footer(4096, u64::MAX, 2, [1; 16], false));
        fs::write(&good_path, &good).unwrap();
        let dev = VhdBlockDevice::open(&good_path).unwrap();
        assert_eq!(dev.container_info().vhd_checksum_valid, Some(true));
        assert_eq!(
            dev.container_info().vhd_creation_timestamp.as_deref(),
            Some("2023-09-04 11:53:37 UTC")
        );
        assert!(dev
            .container_info()
            .vhd_creator_app
            .as_deref()
            .unwrap()
            .contains("win"));

        let bad_path = tmp.path().join("bad_csum.vhd");
        let mut bad = vec![0u8; 4096];
        bad.extend_from_slice(&build_footer(4096, u64::MAX, 2, [1; 16], true));
        fs::write(&bad_path, &bad).unwrap();
        let dev_bad = VhdBlockDevice::open(&bad_path).unwrap();
        assert_eq!(dev_bad.container_info().vhd_checksum_valid, Some(false));
    }

    #[test]
    fn dynamic_vhd_run_coalescing_reduces_2mib_block_to_at_most_2_syscalls() {
        let tmp = TempDir::new().unwrap();
        let block_size = 2 * 1024 * 1024; // 2 MiB = 4096 sectors
        let bm = vec![0xFFu8; 512]; // all 4096 sectors set!
        let mut payload = vec![0u8; block_size as usize];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xFF) as u8;
        }
        let vhd_bytes = build_dynamic_vhd_bytes(
            block_size,
            4, // 8 MiB virtual disk: blocks 0,2,3 unallocated (0xFFFFFFFF), block 1 allocated
            &[(1, &bm, &payload)],
            [0x11; 16],
            None,
        );
        let path = tmp.path().join("dyn2mb.vhd");
        fs::write(&path, vhd_bytes).unwrap();

        let dev = VhdBlockDevice::open(&path).unwrap();
        let ext = dev.extent_map().unwrap();
        assert!(ext.is_range_zero(0, block_size as u64));
        assert!(ext.is_range_zero(2 * block_size as u64, 2 * block_size as u64));

        // Reading unallocated block 0 costs 0 syscalls
        let mut zbuf = vec![0xAAu8; block_size as usize];
        let ops_before_z = dev.disk_read_ops();
        dev.read_exact_at(0, &mut zbuf).unwrap();
        assert!(zbuf.iter().all(|&b| b == 0));
        assert_eq!(dev.disk_read_ops(), ops_before_z);

        // Reading full 2 MiB allocated block 1 costs <= 2 syscalls (1 bitmap + 1 coalesced data)!
        let mut out = vec![0u8; block_size as usize];
        let ops_before = dev.disk_read_ops();
        dev.read_exact_at(block_size as u64, &mut out).unwrap();
        let ops_used = dev.disk_read_ops() - ops_before;
        assert!(ops_used <= 2, "expected <= 2 syscalls, got {ops_used}");
        assert_eq!(out, payload);

        // Second read hits cached bitmap -> only 1 syscall!
        let ops_cached_before = dev.disk_read_ops();
        dev.read_exact_at(block_size as u64, &mut out).unwrap();
        assert_eq!(dev.disk_read_ops() - ops_cached_before, 1);
    }

    #[test]
    fn differencing_vhd_reads_child_overlay_and_falls_back_to_parent() {
        let tmp = TempDir::new().unwrap();
        let block_size = 64 * 1024u32; // 128 sectors
        let parent_id = [0xAA; 16];
        let child_id = [0xBB; 16];

        let mut parent_data = vec![0u8; (block_size as usize) * 2];
        parent_data[0..512].fill(0x11);
        parent_data[512..1024].fill(0x22);
        parent_data[block_size as usize..block_size as usize + 512].fill(0x33);

        let mut parent_vhd = parent_data.clone();
        parent_vhd.extend_from_slice(&build_footer(
            parent_data.len() as u64,
            u64::MAX,
            2,
            parent_id,
            false,
        ));
        let parent_path = tmp.path().join("base.vhd");
        fs::write(&parent_path, parent_vhd).unwrap();

        // Child modifies ONLY sector 1 (bytes 512..1024) of block 0, leaving sector 0 & block 1 to parent
        let mut child_bm = vec![0u8; 512];
        child_bm[0] = 0x40; // bit 6 = sector 1
        let mut child_payload = vec![0u8; block_size as usize];
        child_payload[512..1024].fill(0x99);
        let child_bytes = build_dynamic_vhd_bytes(
            block_size,
            2,
            &[(0, &child_bm, &child_payload)],
            child_id,
            Some((parent_id, "base.vhd")),
        );
        let child_path = tmp.path().join("diff.vhd");
        fs::write(&child_path, child_bytes).unwrap();

        let dev = VhdBlockDevice::open(&child_path).unwrap();
        assert_eq!(dev.container_info().format_name, "Differencing VHD");
        let mut out = vec![0u8; 1024];
        dev.read_exact_at(0, &mut out).unwrap();
        assert!(out[0..512].iter().all(|&b| b == 0x11));
        assert!(out[512..1024].iter().all(|&b| b == 0x99));

        let mut blk1 = vec![0u8; 512];
        dev.read_exact_at(block_size as u64, &mut blk1).unwrap();
        assert!(blk1.iter().all(|&b| b == 0x33));
        crate::hasher::assert_compound_verification(&dev, &child_path, &parent_path);
    }
}
