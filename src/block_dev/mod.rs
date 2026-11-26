//! Unified read-only virtual block device layer (`VirtualBlockDevice` implementations).

pub mod bitlocker;
pub mod composite;
pub mod ewf_paged;
pub mod logical_zip;
pub mod memory_raw;
pub mod pool;
pub mod raw;
pub mod vhd;
pub mod vhdx;

pub use bitlocker::{
    clear_bitlocker_credentials, decode_bitlocker_extent, derive_recovery_stretch_key,
    encode_bitlocker_extent, get_bitlocker_credentials, parse_fvek_hex, parse_recovery_password,
    probe_bitlocker_header, register_bitlocker_credential, BitLockerBlockDevice,
    BitLockerCipherMode, BitLockerHeaderInfo, BLKR_EXTENT_MAGIC,
};
pub use composite::CompositeBlockDevice;
pub use ewf_paged::{verify_ewf_device, EwfPagedDevice, EwfVerifyOutcome, SegmentHandlePool};
pub use logical_zip::{
    hash_zip_entry_streaming, read_logical_dir_window, read_zip_entry_window, scan_logical_archive,
    scan_logical_dir, scan_logical_zip, stream_logical_dir_slice_to_writer,
    stream_zip_entry_slice_to_writer, LogicalScanOutput, DIR_EXTENT_MAGIC, ZIP_EXTENT_MAGIC,
};
pub use memory_raw::{probe_memory_dump, probe_standalone_artifact, LinearFileDevice};
pub use pool::{
    hash_source_entry_streaming, read_source_entry_window, stream_source_entry_slice_to_writer,
    DevicePool,
};
pub use raw::RawBlockDevice;
pub use vhd::{DynamicVhdBitmapCache, VhdBlockDevice};
pub use vhdx::{VhdxBlockDevice, VhdxMemoryOverlay};

use crate::types::{ContainerInfo, ExtentMap, VirtualBlockDevice};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Compile-time Castagnoli CRC-32C lookup table (reflected polynomial `0x82F63B78`).
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes Castagnoli CRC-32C (`0x82F63B78`) used by VHDX headers and log entries.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Incremental Castagnoli CRC-32C update over `data` starting from prior `crc`.
#[inline]
pub fn crc32c_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        let idx = ((c as u8) ^ b) as usize;
        c = (c >> 8) ^ CRC32C_TABLE[idx];
    }
    !c
}

/// Computes standard IEEE 802.3 CRC-32 (`0xEDB88320`) used by GPT headers.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Strictly opens an image file in read-only mode (`read(true).write(false)`).
pub(crate) fn open_readonly(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .write(false)
        .open(path)
        .map_err(|e| format!("只读打开证据镜像失败 ({}): {e}", path.display()))
}

/// Cursor-free positioned read on an open read-only file handle.
pub(crate) fn positioned_read(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut total = 0usize;
        while total < buf.len() {
            match file.seek_read(&mut buf[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut total = 0usize;
        while total < buf.len() {
            match file.read_at(&mut buf[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}

/// Exact positioned read helper returning `UnexpectedEof` if fewer bytes exist.
pub(crate) fn positioned_read_exact(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let n = positioned_read(file, offset, buf)?;
    if n < buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "short read at file offset {offset}: got {n} of {} bytes",
                buf.len()
            ),
        ));
    }
    Ok(())
}

// ============================================================================
// O(1) LRU and 16-Shard Concurrent LRU Cache
// ============================================================================

struct LruNode<K, V> {
    key: K,
    val: V,
    prev: Option<usize>,
    next: Option<usize>,
}

pub(crate) struct LruMap<K, V> {
    cap: usize,
    map: HashMap<K, usize>,
    nodes: Vec<Option<LruNode<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> LruMap<K, V> {
    pub(crate) fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            map: HashMap::with_capacity(cap),
            nodes: Vec::with_capacity(cap),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_ref().expect("valid LRU node");
            (n.prev, n.next)
        };
        if let Some(p) = prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(nx) = next {
            if let Some(nn) = self.nodes[nx].as_mut() {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(n) = self.nodes[idx].as_mut() {
            n.prev = None;
            n.next = None;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(n) = self.nodes[idx].as_mut() {
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(hn) = self.nodes[h].as_mut() {
                hn.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    pub(crate) fn get(&mut self, key: &K) -> Option<&V> {
        let idx = *self.map.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|n| &n.val)
    }

    pub(crate) fn put(&mut self, key: K, val: V) -> Option<(K, V)> {
        if let Some(&idx) = self.map.get(&key) {
            if let Some(n) = self.nodes[idx].as_mut() {
                n.val = val;
            }
            self.move_to_front(idx);
            return None;
        }

        let evicted = if self.map.len() >= self.cap {
            if let Some(tail_idx) = self.tail {
                self.unlink(tail_idx);
                let old = self.nodes[tail_idx].take().expect("tail node exists");
                self.map.remove(&old.key);
                self.free.push(tail_idx);
                Some((old.key, old.val))
            } else {
                None
            }
        } else {
            None
        };

        let slot = if let Some(idx) = self.free.pop() {
            self.nodes[idx] = Some(LruNode {
                key: key.clone(),
                val,
                prev: None,
                next: None,
            });
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(LruNode {
                key: key.clone(),
                val,
                prev: None,
                next: None,
            }));
            idx
        };

        self.push_front(slot);
        self.map.insert(key, slot);
        evicted
    }
}

/// Thread-safe 16-shard LRU cache reducing lock contention across concurrent workers.
pub struct ShardedLruCache<K, V> {
    shards: [Mutex<LruMap<K, V>>; 16],
}

impl<K: Eq + Hash + Clone, V: Clone> ShardedLruCache<K, V> {
    pub fn new(total_capacity: usize) -> Self {
        let per_shard = total_capacity.max(16).div_ceil(16);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(LruMap::new(per_shard))),
        }
    }

    #[inline]
    fn shard_index(key: &K) -> usize {
        let mut h = DefaultHasher::new();
        key.hash(&mut h);
        (h.finish() as usize) & 0x0F
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let idx = Self::shard_index(key);
        let mut guard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(key).cloned()
    }

    pub fn put(&self, key: K, val: V) {
        let idx = Self::shard_index(&key);
        let mut guard = self.shards[idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.put(key, val);
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<K, V> std::fmt::Debug for ShardedLruCache<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedLruCache")
            .field("shards", &16)
            .finish()
    }
}

// ============================================================================
// Adapter & Unified Read-Only Container Detector
// ============================================================================

/// Adapter bridging `Arc<dyn VirtualBlockDevice>` to legacy `crate::sector_probe::ImageStream`.
pub struct DeviceAsImageStream(pub Arc<dyn VirtualBlockDevice>);

impl crate::sector_probe::ImageStream for DeviceAsImageStream {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf).map_err(io::Error::other)
    }

    fn logical_size(&self) -> u64 {
        self.0.logical_size()
    }

    fn container_info(&self) -> &ContainerInfo {
        self.0.container_info()
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        self.0.extent_map()
    }
}

/// Strictly opens RAW/512e/4Kn, Fixed/Dynamic/Differencing VHD, VHDX (up to 64 TiB),
/// or multi-segment EWF (.E01/.Ex01/.L01) in read-only mode.
pub fn open_image_device(path: &Path) -> Result<Arc<dyn VirtualBlockDevice>, String> {
    let file = open_readonly(path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取镜像文件大小失败: {e}"))?;
    let file_len = meta.len();
    if file_len == 0 {
        return Err("证据文件长度为 0 字节，无法挂载解析。".to_string());
    }

    let mut head = [0u8; 16];
    let head_len = positioned_read(&file, 0, &mut head)
        .map_err(|e| format!("读取镜像头部字节失败: {e}"))?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // 1. EWF / E01 / Ex01 / L01 / Lx01
    let is_evf_sig = head_len >= 8
        && (&head[..8] == b"EVF\x09\x0d\x0a\xff\x00"
            || &head[..8] == b"LVF\x09\x0d\x0a\xff\x00"
            || &head[..8] == b"EVF2\x0d\x0a\x81\x00"
            || &head[..8] == b"LEF2\x0d\x0a\x81\x00");
    if is_evf_sig || matches!(ext.as_str(), "e01" | "ex01" | "l01" | "lx01") {
        if !is_evf_sig {
            return Err("扩展名为 EWF 取证镜像，但未检测到有效的 EVF 文件头签名（文件可能已损坏或非 E01 容器）。".to_string());
        }
        let dev = EwfPagedDevice::open(path)?;
        return Ok(Arc::new(dev));
    }

    // 2. VHDX (`vhdxfile`)
    let is_vhdx_sig = head_len >= 8 && &head[..8] == b"vhdxfile";
    if is_vhdx_sig || ext == "vhdx" {
        if !is_vhdx_sig {
            return Err("VHDX 镜像未检测到有效的 vhdxfile 文件头签名。".to_string());
        }
        let dev = VhdxBlockDevice::open(path)?;
        return Ok(Arc::new(dev));
    }

    // 3. VHD (`conectix` footer in trailing 512 bytes)
    if file_len >= 512 {
        let mut footer = [0u8; 512];
        let fn_read = positioned_read(&file, file_len - 512, &mut footer)
            .map_err(|e| format!("读取 VHD 末尾页脚失败: {e}"))?;
        if fn_read == 512 && &footer[0..8] == b"conectix" {
            let dev = VhdBlockDevice::open(path)?;
            return Ok(Arc::new(dev));
        }
    }

    if ext == "vhd" {
        return Err("VHD 镜像未检测到有效的末尾 conectix Footer 签名（文件可能已截断或非 VHD 格式）。".to_string());
    }

    // 4. RAW / DD / IMG (512e / 4Kn)
    if file_len < 512 {
        return Err(format!(
            "镜像文件过小（仅 {file_len} 字节，不足单扇区 512 字节），无法作为磁盘镜像解析。"
        ));
    }
    drop(file);
    let dev = RawBlockDevice::open(path)?;
    Ok(Arc::new(dev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn castagnoli_crc32c_matches_rfc3720_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        let seq: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&seq), 0x46DD_794E);
        // Verify CRC-32C differs from IEEE CRC-32 (`crc32fast`)
        assert_ne!(crc32c(b"123456789"), crc32_ieee(b"123456789"));
    }

    #[test]
    fn lru_map_evicts_least_recently_used() {
        let mut lru = LruMap::new(2);
        assert!(lru.put(1u32, "a").is_none());
        assert!(lru.put(2u32, "b").is_none());
        // Touch 1 so 2 becomes LRU
        assert_eq!(lru.get(&1), Some(&"a"));
        let evicted = lru.put(3u32, "c");
        assert_eq!(evicted, Some((2, "b")));
        assert_eq!(lru.get(&1), Some(&"a"));
        assert_eq!(lru.get(&3), Some(&"c"));
        assert_eq!(lru.get(&2), None);
    }
}
