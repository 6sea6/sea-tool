//! 64 TiB-capable VHDX read-only block device with in-memory log replay overlay.

use crate::block_dev::{crc32c, open_readonly, positioned_read};
use crate::types::{ContainerInfo, ExtentEntry, ExtentKind, ExtentMap, VirtualBlockDevice};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const VHDX_PAGE_SIZE: usize = 4096;
const MAX_VHDX_LOG_BYTES: u32 = 64 * 1024 * 1024;
const MAX_VHDX_LOGICAL_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024; // 64 TiB

// Little-endian GUID constants per MS-VHDX specification
const GUID_BAT_REGION: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const GUID_METADATA_REGION: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const GUID_META_FILE_PARAMS: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const GUID_META_VIRTUAL_DISK_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const GUID_META_LOGICAL_SECTOR_SIZE: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

const PAYLOAD_BLOCK_NOT_PRESENT: u64 = 0;
const PAYLOAD_BLOCK_UNDEFINED: u64 = 1;
const PAYLOAD_BLOCK_ZERO: u64 = 2;
const PAYLOAD_BLOCK_UNMAPPED: u64 = 3;
const PAYLOAD_BLOCK_FULLY_PRESENT: u64 = 6;
const PAYLOAD_BLOCK_PARTIALLY_PRESENT: u64 = 7;

/// In-memory read-only overlay produced by replaying dirty VHDX `"loge"` entries without modifying disk.
#[derive(Debug, Clone, Default)]
pub struct VhdxMemoryOverlay {
    pub replayed_pages: BTreeMap<u64, [u8; 4096]>,
}

/// Read-only VHDX virtual block device (64-bit BAT + read-only memory log replay).
#[derive(Debug)]
pub struct VhdxBlockDevice {
    file: Option<File>,
    file_len: u64,
    info: ContainerInfo,
    logical_size: u64,
    sector_size: u32,
    block_size: u32,
    chunk_ratio: u64,
    has_interleaved_sb: bool,
    bat: Vec<u64>,
    overlay: VhdxMemoryOverlay,
    extents: ExtentMap,
    disk_read_ops: AtomicU64,
}

#[derive(Debug, Clone)]
struct VhdxHeader {
    sequence_number: u64,
    log_guid: [u8; 16],
    log_length: u32,
    log_offset: u64,
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn parse_vhdx_header(buf: &[u8; 4096]) -> Option<VhdxHeader> {
    if &buf[0..4] != b"head" {
        return None;
    }
    let stored_crc = u32_le(&buf[4..8]);
    let mut tmp = *buf;
    tmp[4..8].fill(0);
    if crc32c(&tmp) != stored_crc {
        return None;
    }
    let version = u16_le(&buf[66..68]);
    if version != 1 {
        return None;
    }
    let sequence_number = u64_le(&buf[8..16]);
    let mut log_guid = [0u8; 16];
    log_guid.copy_from_slice(&buf[48..64]);
    let log_length = u32_le(&buf[68..72]);
    let log_offset = u64_le(&buf[72..80]);

    Some(VhdxHeader {
        sequence_number,
        log_guid,
        log_length,
        log_offset,
    })
}

fn read_circular(buf: &[u8], start: usize, len: usize) -> Vec<u8> {
    let n = buf.len();
    let mut out = Vec::with_capacity(len);
    let mut pos = start % n;
    let mut rem = len;
    while rem > 0 {
        let take = rem.min(n - pos);
        out.extend_from_slice(&buf[pos..pos + take]);
        pos = (pos + take) % n;
        rem -= take;
    }
    out
}

fn replay_vhdx_log_into_memory(
    file: &File,
    file_len: u64,
    hdr: &VhdxHeader,
) -> Result<VhdxMemoryOverlay, String> {
    let mut overlay = VhdxMemoryOverlay::default();
    if hdr.log_guid.iter().all(|&b| b == 0) || hdr.log_length == 0 {
        return Ok(overlay);
    }
    if hdr.log_length > MAX_VHDX_LOG_BYTES || (hdr.log_length as usize) % VHDX_PAGE_SIZE != 0 {
        return Err(format!("VHDX 日志区长度异常: {} B", hdr.log_length));
    }
    if hdr.log_offset.saturating_add(hdr.log_length as u64) > file_len {
        return Err("VHDX 日志区超出物理文件末尾（文件可能被截断）。".to_string());
    }

    let mut log_buf = vec![0u8; hdr.log_length as usize];
    let n = positioned_read(file, hdr.log_offset, &mut log_buf)
        .map_err(|e| format!("读取 VHDX 日志区失败: {e}"))?;
    if n < log_buf.len() {
        return Err("读取 VHDX 日志区发生截断。".to_string());
    }

    struct ValidEntry {
        slot_off: usize,
        tail: usize,
        ops: Vec<(u64, [u8; 4096])>,
    }

    let mut entries_by_seq: HashMap<u64, ValidEntry> = HashMap::new();
    let log_len = log_buf.len();

    for slot_off in (0..log_len).step_by(VHDX_PAGE_SIZE) {
        let s = &log_buf[slot_off..slot_off + 64];
        if &s[0..4] != b"loge" {
            continue;
        }
        let stored_crc = u32_le(&s[4..8]);
        let entry_len = u32_le(&s[8..12]) as usize;
        let tail = u32_le(&s[12..16]) as usize;
        let seq = u64_le(&s[16..24]);
        let desc_count = u32_le(&s[24..28]) as usize;
        if seq == 0
            || entry_len < VHDX_PAGE_SIZE
            || entry_len % VHDX_PAGE_SIZE != 0
            || entry_len > log_len
            || tail >= log_len
            || tail % VHDX_PAGE_SIZE != 0
        {
            continue;
        }
        if &s[32..48] != &hdr.log_guid {
            continue;
        }

        let mut raw_entry = read_circular(&log_buf, slot_off, entry_len);
        raw_entry[4..8].fill(0);
        if crc32c(&raw_entry) != stored_crc {
            continue;
        }

        let desc_total_bytes = match desc_count.checked_mul(32).and_then(|v| v.checked_add(64)) {
            Some(v) if v <= entry_len => v,
            _ => continue,
        };
        let desc_sectors = desc_total_bytes.div_ceil(VHDX_PAGE_SIZE);
        let mut data_sec_idx = desc_sectors;
        let mut ops = Vec::new();
        let mut valid_entry = true;

        for d_idx in 0..desc_count {
            let d_off = 64 + d_idx * 32;
            let d = &raw_entry[d_off..d_off + 32];
            let d_sig = &d[0..4];
            let d_seq = u64_le(&d[24..32]);
            let file_offset = u64_le(&d[16..24]);
            if d_seq != seq || file_offset % (VHDX_PAGE_SIZE as u64) != 0 {
                valid_entry = false;
                break;
            }
            if d_sig == b"zero" {
                let zero_len = u64_le(&d[8..16]).min(64 * 1024 * 1024);
                let mut zoff = 0u64;
                while zoff < zero_len {
                    ops.push((file_offset + zoff, [0u8; 4096]));
                    zoff += VHDX_PAGE_SIZE as u64;
                }
            } else if d_sig == b"desc" {
                let data_off = data_sec_idx * VHDX_PAGE_SIZE;
                if data_off + VHDX_PAGE_SIZE > raw_entry.len() {
                    valid_entry = false;
                    break;
                }
                let ds = &raw_entry[data_off..data_off + VHDX_PAGE_SIZE];
                if &ds[0..4] != b"data" {
                    valid_entry = false;
                    break;
                }
                let seq_hi = u32_le(&ds[4..8]) as u64;
                let seq_lo = u32_le(&ds[4092..4096]) as u64;
                if ((seq_hi << 32) | seq_lo) != seq {
                    valid_entry = false;
                    break;
                }
                let mut page = [0u8; 4096];
                page[0..8].copy_from_slice(&d[8..16]); // leading_bytes
                page[8..4092].copy_from_slice(&ds[8..4092]); // middle 4084 bytes
                page[4092..4096].copy_from_slice(&d[4..8]); // trailing_bytes
                ops.push((file_offset, page));
                data_sec_idx += 1;
            } else {
                valid_entry = false;
                break;
            }
        }

        if valid_entry {
            entries_by_seq.insert(
                seq,
                ValidEntry {
                    slot_off,
                    tail,
                    ops,
                },
            );
        }
    }

    if let Some(&max_seq) = entries_by_seq.keys().max() {
        // Walk backwards from max_seq to find the active contiguous chain (respecting tail if present)
        let head_tail = entries_by_seq[&max_seq].tail;
        let mut min_seq = max_seq;
        while min_seq > 1 && entries_by_seq.contains_key(&(min_seq - 1)) {
            if entries_by_seq[&min_seq].slot_off == head_tail {
                break;
            }
            min_seq -= 1;
        }
        for seq in min_seq..=max_seq {
            if let Some(entry) = entries_by_seq.get(&seq) {
                for &(target_off, page) in &entry.ops {
                    overlay.replayed_pages.insert(target_off, page);
                }
            }
        }
    }

    Ok(overlay)
}

fn read_physical_with_overlay(
    file: &File,
    file_len: u64,
    overlay: &VhdxMemoryOverlay,
    disk_read_ops: Option<&AtomicU64>,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, String> {
    if offset >= file_len || buf.is_empty() {
        return Ok(0);
    }
    let to_read = ((file_len - offset) as usize).min(buf.len());
    let mut done = 0usize;
    while done < to_read {
        let cur = offset + done as u64;
        let page_base = cur & !((VHDX_PAGE_SIZE as u64) - 1);
        let in_page = (cur - page_base) as usize;

        if let Some(page) = overlay.replayed_pages.get(&page_base) {
            let take = (VHDX_PAGE_SIZE - in_page).min(to_read - done);
            buf[done..done + take].copy_from_slice(&page[in_page..in_page + take]);
            done += take;
            continue;
        }

        // Find how far until the next overlay page so we read contiguously from disk
        let next_overlay = overlay
            .replayed_pages
            .range((page_base + 1)..)
            .next()
            .map(|(&k, _)| k);
        let max_disk = match next_overlay {
            Some(ov_off) if ov_off < offset + to_read as u64 => (ov_off - cur) as usize,
            _ => to_read - done,
        };
        if let Some(ops) = disk_read_ops {
            ops.fetch_add(1, Ordering::Relaxed);
        }
        let n = positioned_read(file, cur, &mut buf[done..done + max_disk])
            .map_err(|e| format!("读取 VHDX 物理文件失败 (offset={cur}): {e}"))?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

fn read_physical_exact_with_overlay(
    file: &File,
    file_len: u64,
    overlay: &VhdxMemoryOverlay,
    offset: u64,
    buf: &mut [u8],
) -> Result<(), String> {
    let n = read_physical_with_overlay(file, file_len, overlay, None, offset, buf)?;
    if n < buf.len() {
        return Err(format!(
            "VHDX 物理读取越界 (offset={offset}, got={n}, expected={})",
            buf.len()
        ));
    }
    Ok(())
}

fn parse_region_table(
    file: &File,
    file_len: u64,
    overlay: &VhdxMemoryOverlay,
) -> Result<((u64, u32), (u64, u32)), String> {
    let mut reg_buf = vec![0u8; 64 * 1024];
    for reg_off in [0x30000u64, 0x40000u64] {
        if reg_off + 64 * 1024 > file_len {
            continue;
        }
        if read_physical_exact_with_overlay(file, file_len, overlay, reg_off, &mut reg_buf).is_err()
        {
            continue;
        }
        if &reg_buf[0..4] != b"regi" {
            continue;
        }
        let stored_crc = u32_le(&reg_buf[4..8]);
        let mut check = reg_buf.clone();
        check[4..8].fill(0);
        if crc32c(&check) != stored_crc {
            continue;
        }

        let entry_count = (u32_le(&reg_buf[8..12]) as usize).min(2047);
        let mut bat_region = None;
        let mut meta_region = None;
        for i in 0..entry_count {
            let off = 16 + i * 32;
            let guid = &reg_buf[off..off + 16];
            let f_off = u64_le(&reg_buf[off + 16..off + 24]);
            let len = u32_le(&reg_buf[off + 24..off + 28]);
            if guid == GUID_BAT_REGION {
                bat_region = Some((f_off, len));
            } else if guid == GUID_METADATA_REGION {
                meta_region = Some((f_off, len));
            }
        }
        if let (Some(b), Some(m)) = (bat_region, meta_region) {
            return Ok((b, m));
        }
    }
    Err("VHDX 未找到有效的 Region Table（缺少 BAT 或 Metadata 区域）。".to_string())
}

impl VhdxBlockDevice {
    /// Placeholder constructor stub preserved for compatibility.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64, sector_size: u32) -> Self {
        Self {
            file: None,
            file_len: 0,
            info,
            logical_size,
            sector_size,
            block_size: 32 * 1024 * 1024,
            chunk_ratio: 128,
            has_interleaved_sb: true,
            bat: Vec::new(),
            overlay: VhdxMemoryOverlay::default(),
            extents: ExtentMap::new(logical_size),
            disk_read_ops: AtomicU64::new(0),
        }
    }

    /// Opens a VHDX container strictly read-only, supporting up to 64 TiB, dual CRC-32C header validation,
    /// in-memory circular log replay, and 64-bit BAT zero-skipping `ExtentMap`.
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = open_readonly(path)?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("读取 VHDX 元数据失败: {e}"))?
            .len();
        if file_len < 0x40000 {
            return Err("VHDX 文件过小（不足 256 KiB 容器头部区域）。".to_string());
        }

        let mut sig = [0u8; 8];
        crate::block_dev::positioned_read_exact(&file, 0, &mut sig)
            .map_err(|e| format!("读取 VHDX 文件头失败: {e}"))?;
        if &sig != b"vhdxfile" {
            return Err("VHDX 镜像缺少 vhdxfile 文件标识签名。".to_string());
        }

        let mut h1_buf = [0u8; 4096];
        let mut h2_buf = [0u8; 4096];
        crate::block_dev::positioned_read_exact(&file, 0x10000, &mut h1_buf)
            .map_err(|e| format!("读取 VHDX Header 1 失败: {e}"))?;
        crate::block_dev::positioned_read_exact(&file, 0x20000, &mut h2_buf)
            .map_err(|e| format!("读取 VHDX Header 2 失败: {e}"))?;

        let h1 = parse_vhdx_header(&h1_buf);
        let h2 = parse_vhdx_header(&h2_buf);
        let active_hdr = match (h1, h2) {
            (Some(a), Some(b)) => {
                if a.sequence_number >= b.sequence_number {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err("VHDX 双 Header (0x10000 / 0x20000) CRC-32C 校验均失败。".to_string());
            }
        };

        let overlay = replay_vhdx_log_into_memory(&file, file_len, &active_hdr)?;
        let ((bat_off, bat_len), (meta_off, meta_len)) =
            parse_region_table(&file, file_len, &overlay)?;

        // Parse Metadata Table (capped at 1 MiB)
        let meta_read_len = (meta_len as usize).clamp(64 * 1024, 4 * 1024 * 1024);
        if meta_off.saturating_add(meta_read_len as u64) > file_len && overlay.replayed_pages.is_empty() {
            return Err("VHDX Metadata 区域越界。".to_string());
        }
        let meta_avail = (file_len.saturating_sub(meta_off) as usize).min(meta_read_len);
        let mut meta_buf = vec![0u8; meta_avail];
        read_physical_exact_with_overlay(&file, file_len, &overlay, meta_off, &mut meta_buf)?;
        if meta_buf.len() < 32 || &meta_buf[0..8] != b"metadata" {
            return Err("VHDX Metadata 区域缺少 metadata 签名。".to_string());
        }
        let meta_count = (u16_le(&meta_buf[10..12]) as usize).min(2047);

        let mut block_size: Option<u32> = None;
        let mut has_parent = false;
        let mut virtual_disk_size: Option<u64> = None;
        let mut logical_sector_size: u32 = 512;

        for i in 0..meta_count {
            let e_off = 32 + i * 32;
            if e_off + 32 > meta_buf.len() {
                break;
            }
            let guid = &meta_buf[e_off..e_off + 16];
            let item_off = u32_le(&meta_buf[e_off + 16..e_off + 20]) as usize;
            let item_len = u32_le(&meta_buf[e_off + 20..e_off + 24]) as usize;
            if item_off + item_len > meta_buf.len() {
                continue;
            }
            let item = &meta_buf[item_off..item_off + item_len];
            if guid == GUID_META_FILE_PARAMS && item.len() >= 8 {
                block_size = Some(u32_le(&item[0..4]));
                let flags = u32_le(&item[4..8]);
                has_parent = (flags & 0x02) != 0;
            } else if guid == GUID_META_VIRTUAL_DISK_SIZE && item.len() >= 8 {
                virtual_disk_size = Some(u64_le(&item[0..8]));
            } else if guid == GUID_META_LOGICAL_SECTOR_SIZE && item.len() >= 4 {
                logical_sector_size = u32_le(&item[0..4]);
            }
        }

        if has_parent {
            return Err("暂不支持含父链的 Differencing VHDX。".to_string());
        }
        let block_size = block_size.ok_or_else(|| "VHDX 缺少 File Parameters 元数据。".to_string())?;
        if block_size == 0 || !block_size.is_power_of_two() || block_size > 256 * 1024 * 1024 {
            return Err(format!("VHDX 块大小非法: {block_size}"));
        }
        let logical_size =
            virtual_disk_size.ok_or_else(|| "VHDX 缺少 Virtual Disk Size 元数据。".to_string())?;
        if logical_size == 0 || logical_size > MAX_VHDX_LOGICAL_BYTES {
            return Err(format!("VHDX 逻辑容量超出范围 (0..64 TiB): {logical_size}"));
        }
        if !matches!(logical_sector_size, 512 | 4096) {
            return Err(format!("VHDX 逻辑扇区大小非法: {logical_sector_size}"));
        }

        let chunk_ratio = ((1u64 << 23) * (logical_sector_size as u64)) / (block_size as u64);
        let data_blocks = logical_size.div_ceil(block_size as u64);
        let bat_len_aligned = (bat_len as usize) - ((bat_len as usize) % 8);
        let mut bat_raw = vec![0u8; bat_len_aligned];
        read_physical_exact_with_overlay(&file, file_len, &overlay, bat_off, &mut bat_raw)?;

        let mut bat = Vec::with_capacity(bat_len_aligned / 8);
        for c in bat_raw.chunks_exact(8) {
            bat.push(u64_le(c));
        }

        let has_interleaved_sb = if data_blocks > chunk_ratio {
            bat.len() as u64 >= data_blocks + (data_blocks - 1) / chunk_ratio
        } else {
            true
        };

        let mut extents = ExtentMap::new(logical_size);
        let bs = block_size as u64;
        for p in 0..data_blocks {
            let l_off = p * bs;
            let len = bs.min(logical_size - l_off);
            let bat_idx = if has_interleaved_sb {
                (p + p / chunk_ratio) as usize
            } else {
                p as usize
            };
            let entry = bat.get(bat_idx).copied().unwrap_or(0);
            let state = entry & 0x7;
            let file_offset = entry & 0xFFFF_FFFF_FFF0_0000;
            if matches!(
                state,
                PAYLOAD_BLOCK_FULLY_PRESENT | PAYLOAD_BLOCK_PARTIALLY_PRESENT
            ) && file_offset > 0
            {
                let touches_overlay = overlay
                    .replayed_pages
                    .range(file_offset..file_offset.saturating_add(len))
                    .next()
                    .is_some();
                extents.push(ExtentEntry {
                    logical_offset: l_off,
                    disk_offset: file_offset,
                    len,
                    kind: if touches_overlay || state == PAYLOAD_BLOCK_PARTIALLY_PRESENT {
                        ExtentKind::Indirect
                    } else {
                        ExtentKind::Mapped
                    },
                });
            } else {
                extents.push(ExtentEntry {
                    logical_offset: l_off,
                    disk_offset: 0,
                    len,
                    kind: ExtentKind::Zero,
                });
            }
        }
        extents.sort_and_merge();

        let replayed_count = overlay.replayed_pages.len();
        let info = ContainerInfo {
            format_name: if logical_sector_size == 4096 {
                "VHDX (4Kn)".to_string()
            } else {
                "VHDX".to_string()
            },
            logical_size,
            logical_sector_size,
            vhdx_log_replayed_pages: replayed_count,
            ..Default::default()
        };

        Ok(Self {
            file: Some(file),
            file_len,
            info,
            logical_size,
            sector_size: logical_sector_size,
            block_size,
            chunk_ratio,
            has_interleaved_sb,
            bat,
            overlay,
            extents,
            disk_read_ops: AtomicU64::new(0),
        })
    }

    pub fn disk_read_ops(&self) -> u64 {
        self.disk_read_ops.load(Ordering::Relaxed)
    }

    pub fn overlay(&self) -> &VhdxMemoryOverlay {
        &self.overlay
    }

    #[inline]
    fn bat_entry_for_payload(&self, payload_block: u64) -> u64 {
        let bat_idx = if self.has_interleaved_sb {
            (payload_block + payload_block / self.chunk_ratio) as usize
        } else {
            payload_block as usize
        };
        self.bat.get(bat_idx).copied().unwrap_or(0)
    }
}

impl VirtualBlockDevice for VhdxBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let Some(file) = &self.file else {
            return Err("VhdxBlockDevice 未绑定只读文件句柄。".to_string());
        };
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(buf.len());
        let bs = self.block_size as u64;
        let mut done = 0usize;

        while done < to_read {
            let cur = offset + done as u64;
            let p_block = cur / bs;
            let in_block = cur % bs;
            let chunk_len = ((bs - in_block) as usize).min(to_read - done);

            let entry = self.bat_entry_for_payload(p_block);
            let state = entry & 0x7;
            let file_offset = entry & 0xFFFF_FFFF_FFF0_0000;

            match state {
                PAYLOAD_BLOCK_NOT_PRESENT
                | PAYLOAD_BLOCK_UNDEFINED
                | PAYLOAD_BLOCK_ZERO
                | PAYLOAD_BLOCK_UNMAPPED => {
                    buf[done..done + chunk_len].fill(0);
                    done += chunk_len;
                }
                PAYLOAD_BLOCK_FULLY_PRESENT | PAYLOAD_BLOCK_PARTIALLY_PRESENT
                    if file_offset > 0 =>
                {
                    let phys_off = file_offset + in_block;
                    let n = read_physical_with_overlay(
                        file,
                        self.file_len,
                        &self.overlay,
                        Some(&self.disk_read_ops),
                        phys_off,
                        &mut buf[done..done + chunk_len],
                    )?;
                    if n < chunk_len {
                        buf[done + n..done + chunk_len].fill(0);
                    }
                    done += chunk_len;
                }
                _ => {
                    buf[done..done + chunk_len].fill(0);
                    done += chunk_len;
                }
            }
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

    fn make_vhdx_header(seq: u64, log_guid: [u8; 16], log_offset: u64, log_length: u32) -> [u8; 4096] {
        let mut h = [0u8; 4096];
        h[0..4].copy_from_slice(b"head");
        h[8..16].copy_from_slice(&seq.to_le_bytes());
        h[48..64].copy_from_slice(&log_guid);
        h[66..68].copy_from_slice(&1u16.to_le_bytes()); // version = 1
        h[68..72].copy_from_slice(&log_length.to_le_bytes());
        h[72..80].copy_from_slice(&log_offset.to_le_bytes());
        let crc = crc32c(&h);
        h[4..8].copy_from_slice(&crc.to_le_bytes());
        h
    }

    fn make_log_entry(
        seq: u64,
        tail: u32,
        log_guid: [u8; 16],
        target_file_offset: u64,
        page_payload: &[u8; 4096],
    ) -> [u8; 8192] {
        let mut entry = [0u8; 8192];
        entry[0..4].copy_from_slice(b"loge");
        entry[8..12].copy_from_slice(&8192u32.to_le_bytes()); // entry_length
        entry[12..16].copy_from_slice(&tail.to_le_bytes());
        entry[16..24].copy_from_slice(&seq.to_le_bytes());
        entry[24..28].copy_from_slice(&1u32.to_le_bytes()); // descriptor_count = 1
        entry[32..48].copy_from_slice(&log_guid);

        // Descriptor at 64..96 ("desc")
        let d = &mut entry[64..96];
        d[0..4].copy_from_slice(b"desc");
        d[4..8].copy_from_slice(&page_payload[4092..4096]); // trailing_bytes
        d[8..16].copy_from_slice(&page_payload[0..8]); // leading_bytes
        d[16..24].copy_from_slice(&target_file_offset.to_le_bytes());
        d[24..32].copy_from_slice(&seq.to_le_bytes());

        // Data sector at 4096..8192 ("data")
        let ds = &mut entry[4096..8192];
        ds[0..4].copy_from_slice(b"data");
        ds[4..8].copy_from_slice(&((seq >> 32) as u32).to_le_bytes());
        ds[8..4092].copy_from_slice(&page_payload[8..4092]);
        ds[4092..4096].copy_from_slice(&((seq & 0xFFFF_FFFF) as u32).to_le_bytes());

        let crc = crc32c(&entry);
        entry[4..8].copy_from_slice(&crc.to_le_bytes());
        entry
    }

    #[test]
    fn synthetic_1tib_sparse_vhdx_with_memory_log_replay_and_zero_disk_reads_on_unmapped() {
        let tmp = TempDir::new().unwrap();
        let vhdx_path = tmp.path().join("sparse_1tib.vhdx");

        // Layout (1 MiB aligned regions, compact physical file ~4.1 MiB representing 1 TiB logical):
        // 0x000000..0x060000: header / region tables
        // 0x100000..0x200000: Circular Log ("loge", 1 MiB)
        // 0x200000..0x300000: Metadata Region (1 MiB)
        // 0x300000..0x400000: BAT Region (1 MiB, covers 32,768 payload blocks @ 32 MiB/block = 1 TiB!)
        // 0x400000..0x420000: Partial payload backing for block 5 (or 1 MiB block at 0x400000)
        // Actually use block_size = 32 MiB, virtual_disk_size = 1 TiB (1 << 40),
        // and place payload for block 5 at 0x400000 (just 4 KiB+ on disk? make file extend to 0x400000 + 8192)
        let logical_1tib: u64 = 1u64 << 40;
        let block_size: u32 = 32 * 1024 * 1024;
        let log_offset: u64 = 0x10_0000;
        let log_length: u32 = 0x10_0000;
        let meta_offset: u64 = 0x20_0000;
        let meta_len: u32 = 0x10_0000;
        let bat_offset: u64 = 0x30_0000;
        let bat_len: u32 = 0x10_0000; // 131,072 u64 entries (> 33,023 needed for 1 TiB!)
        let payload_file_off: u64 = 0x40_0000;

        let log_guid: [u8; 16] = [0x42; 16];
        let mut img = vec![0u8; (payload_file_off + 8192) as usize];

        // 0: vhdxfile identifier
        img[0..8].copy_from_slice(b"vhdxfile");

        // Dual headers: H1 seq=1 (stale), H2 seq=7 (active with dirty log)
        let h1 = make_vhdx_header(1, [0; 16], log_offset, log_length);
        let h2 = make_vhdx_header(7, log_guid, log_offset, log_length);
        img[0x1_0000..0x1_1000].copy_from_slice(&h1);
        img[0x2_0000..0x2_1000].copy_from_slice(&h2);

        // Region table at 0x30000
        let mut reg = vec![0u8; 64 * 1024];
        reg[0..4].copy_from_slice(b"regi");
        reg[8..12].copy_from_slice(&2u32.to_le_bytes());
        // Entry 0: BAT
        reg[16..32].copy_from_slice(&GUID_BAT_REGION);
        reg[32..40].copy_from_slice(&bat_offset.to_le_bytes());
        reg[40..44].copy_from_slice(&bat_len.to_le_bytes());
        reg[44..48].copy_from_slice(&1u32.to_le_bytes());
        // Entry 1: Metadata
        reg[48..64].copy_from_slice(&GUID_METADATA_REGION);
        reg[64..72].copy_from_slice(&meta_offset.to_le_bytes());
        reg[72..76].copy_from_slice(&meta_len.to_le_bytes());
        reg[76..80].copy_from_slice(&1u32.to_le_bytes());
        let reg_crc = crc32c(&reg);
        reg[4..8].copy_from_slice(&reg_crc.to_le_bytes());
        img[0x3_0000..0x4_0000].copy_from_slice(&reg);

        // Metadata region at 0x200000
        let mo = meta_offset as usize;
        img[mo..mo + 8].copy_from_slice(b"metadata");
        img[mo + 10..mo + 12].copy_from_slice(&3u16.to_le_bytes());
        // Item 0: File Parameters (offset 4096, len 8)
        img[mo + 32..mo + 48].copy_from_slice(&GUID_META_FILE_PARAMS);
        img[mo + 48..mo + 52].copy_from_slice(&4096u32.to_le_bytes());
        img[mo + 52..mo + 56].copy_from_slice(&8u32.to_le_bytes());
        img[mo + 4096..mo + 4100].copy_from_slice(&block_size.to_le_bytes());
        // Item 1: Virtual Disk Size = 1 TiB (offset 4128, len 8)
        img[mo + 64..mo + 80].copy_from_slice(&GUID_META_VIRTUAL_DISK_SIZE);
        img[mo + 80..mo + 84].copy_from_slice(&4128u32.to_le_bytes());
        img[mo + 84..mo + 88].copy_from_slice(&8u32.to_le_bytes());
        img[mo + 4128..mo + 4136].copy_from_slice(&logical_1tib.to_le_bytes());
        // Item 2: Logical Sector Size = 512 (offset 4160, len 4)
        img[mo + 96..mo + 112].copy_from_slice(&GUID_META_LOGICAL_SECTOR_SIZE);
        img[mo + 112..mo + 116].copy_from_slice(&4160u32.to_le_bytes());
        img[mo + 116..mo + 120].copy_from_slice(&4u32.to_le_bytes());
        img[mo + 4160..mo + 4164].copy_from_slice(&512u32.to_le_bytes());

        // BAT entry for payload block 5 -> FULLY_PRESENT (6) at payload_file_off (0x400000)
        // Note: chunk_ratio = 128, so payload block 5 sits at BAT index 5.
        let bat_val = payload_file_off | PAYLOAD_BLOCK_FULLY_PRESENT;
        let bo = bat_offset as usize + 5 * 8;
        img[bo..bo + 8].copy_from_slice(&bat_val.to_le_bytes());

        // Write stale bytes at payload_file_off..+4096 on disk, and real updated page ONLY in log!
        img[payload_file_off as usize..payload_file_off as usize + 4096].fill(0xAA);
        img[payload_file_off as usize + 4096..payload_file_off as usize + 8192].fill(0x55);

        let mut log_replayed_page = [0xCCu8; 4096];
        log_replayed_page[0..16].copy_from_slice(b"VHDX_LOG_OVERLAY");
        log_replayed_page[4090..4096].copy_from_slice(b"TAIL99");
        let log_entry = make_log_entry(10, 0, log_guid, payload_file_off, &log_replayed_page);
        img[log_offset as usize..log_offset as usize + 8192].copy_from_slice(&log_entry);

        fs::write(&vhdx_path, &img).unwrap();
        let before_meta_len = fs::metadata(&vhdx_path).unwrap().len();

        let dev = VhdxBlockDevice::open(&vhdx_path).unwrap();
        assert_eq!(dev.logical_size(), logical_1tib);
        assert_eq!(dev.container_info().vhdx_log_replayed_pages, 1);

        // Reading unmapped block 0 or block 10000 issues ZERO disk reads!
        let mut unmapped = vec![0xFFu8; 65_536];
        let ops_before = dev.disk_read_ops();
        dev.read_exact_at(0, &mut unmapped).unwrap();
        dev.read_exact_at(10_000u64 * (block_size as u64), &mut unmapped).unwrap();
        assert!(unmapped.iter().all(|&b| b == 0));
        assert_eq!(dev.disk_read_ops(), ops_before);

        // Reading block 5 returns replayed memory overlay for page 0 + on-disk 0x55 for page 1!
        let block5_off = 5u64 * (block_size as u64);
        let mut blk5 = vec![0u8; 8192];
        dev.read_exact_at(block5_off, &mut blk5).unwrap();
        assert_eq!(&blk5[0..16], b"VHDX_LOG_OVERLAY");
        assert_eq!(&blk5[4090..4096], b"TAIL99");
        assert!(blk5[4096..8192].iter().all(|&b| b == 0x55));

        // Verify disk file was NOT modified by log replay
        assert_eq!(fs::metadata(&vhdx_path).unwrap().len(), before_meta_len);
        let raw_on_disk = fs::read(&vhdx_path).unwrap();
        assert!(raw_on_disk[payload_file_off as usize..payload_file_off as usize + 4096]
            .iter()
            .all(|&b| b == 0xAA));
    }
}
