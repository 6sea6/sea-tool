//! FAT12/16/32 cluster-ownership conflict detection, coalesced cluster runs,
//! paged FAT table (> 64 MiB), timezone normalization, and deleted-file integrity model.

use crate::fs::{
    coalesce_extent_runs, format_status_label, inspect_runs_streaming_for_path,
    split_ext_and_parent,
};
use crate::types::{
    encode_extents, BpbMetrics, DiskAllocationMap, EvidenceTag, ForensicFileEntry,
    TimezoneConfig, VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use chrono::{Duration, NaiveDate, NaiveTime};
use encoding_rs::GB18030;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};

const FAT_PAGE_BYTES: usize = 1024 * 1024;
const FAT_PAGE_CACHE_CAP: usize = 32;
const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;

/// Maps each active allocated FAT cluster index to the owning file or directory path.
#[derive(Debug, Clone, Default)]
pub struct FatClusterOwnerMap {
    owners: HashMap<u32, String>,
}

impl FatClusterOwnerMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_chain(&mut self, clusters: &[u32], owner_path: &str) {
        for &c in clusters {
            self.owners.entry(c).or_insert_with(|| owner_path.to_string());
        }
    }

    pub fn owner_of(&self, cluster: u32) -> Option<&str> {
        self.owners.get(&cluster).map(String::as_str)
    }

    pub fn is_owned(&self, cluster: u32) -> bool {
        self.owners.contains_key(&cluster)
    }

    pub fn len(&self) -> usize {
        self.owners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }
}

/// Complete FAT scan output including allocation bitmap and FAT1/FAT2 parity check.
#[derive(Debug, Clone)]
pub struct FatScanResult {
    pub files: Vec<ForensicFileEntry>,
    pub alloc_map: DiskAllocationMap,
    pub fat_parity_mismatch: usize,
    pub notes: Vec<String>,
}

/// Converts DOS local `(date, time)` and optional 10ms tenths into a normalized UTC timestamp string.
pub fn fat_dos_datetime_to_utc(
    date: u16,
    time: u16,
    tenth_secs: u8,
    tz: &TimezoneConfig,
) -> String {
    if date == 0 {
        return "-".to_string();
    }
    let year = 1980 + ((date >> 9) & 0x7F) as i32;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let min = ((time >> 5) & 0x3F) as u32;
    let sec = ((time & 0x1F) * 2) as u32;

    let Some(d) = NaiveDate::from_ymd_opt(year, month.max(1), day.max(1)) else {
        return "-".to_string();
    };
    let Some(t) = NaiveTime::from_hms_opt(hour.min(23), min.min(59), sec.min(59)) else {
        return format!("{year:04}-{month:02}-{day:02} 00:00:00");
    };
    let mut dt = d.and_time(t);
    if tenth_secs > 0 && tenth_secs < 200 {
        dt += Duration::seconds((tenth_secs / 100) as i64);
    }
    // Local time = UTC + utc_offset_seconds  ==>  UTC = Local - utc_offset_seconds
    let utc_dt = dt - Duration::seconds(tz.utc_offset_seconds as i64);
    utc_dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

struct PagedFatTable<'a> {
    dev: &'a dyn VirtualBlockDevice,
    fs_kind: String,
    fat1_byte_off: u64,
    fat2_byte_off: Option<u64>,
    fat_total_bytes: u64,
    pages: RefCell<HashMap<u64, Vec<u8>>>,
    fifo: RefCell<VecDeque<u64>>,
}

impl<'a> PagedFatTable<'a> {
    fn new(dev: &'a dyn VirtualBlockDevice, bpb: &BpbMetrics) -> Result<Self, String> {
        let fat1_sec = bpb
            .fat1_sector
            .ok_or_else(|| "缺少 FAT1 起始扇区参数。".to_string())?;
        let sec_bytes = (bpb.bytes_per_sector as u64).max(512);
        let fat_total_bytes = bpb.sectors_per_fat.saturating_mul(sec_bytes);
        if fat_total_bytes == 0 {
            return Err("FAT 表字节长度为 0。".to_string());
        }
        let fat1_byte_off = fat1_sec.saturating_mul(512);
        let fat2_byte_off = if bpb.num_fats >= 2 {
            bpb.fat2_sector.map(|s| s.saturating_mul(512))
        } else {
            None
        };
        Ok(Self {
            dev,
            fs_kind: bpb.fs_kind.clone(),
            fat1_byte_off,
            fat2_byte_off,
            fat_total_bytes,
            pages: RefCell::new(HashMap::new()),
            fifo: RefCell::new(VecDeque::new()),
        })
    }

    fn read_byte(&self, fat_offset: u64) -> Result<u8, String> {
        if fat_offset >= self.fat_total_bytes {
            return Ok(0);
        }
        let page_idx = fat_offset / FAT_PAGE_BYTES as u64;
        let in_page = (fat_offset % FAT_PAGE_BYTES as u64) as usize;

        if let Some(page) = self.pages.borrow().get(&page_idx) {
            return Ok(page.get(in_page).copied().unwrap_or(0));
        }

        let page_byte_start = page_idx * FAT_PAGE_BYTES as u64;
        let want = (self.fat_total_bytes - page_byte_start).min(FAT_PAGE_BYTES as u64) as usize;
        let mut buf = vec![0u8; want];
        let n = self
            .dev
            .read_at(self.fat1_byte_off.saturating_add(page_byte_start), &mut buf)?;
        buf.truncate(n);

        let val = buf.get(in_page).copied().unwrap_or(0);
        let mut pages = self.pages.borrow_mut();
        let mut fifo = self.fifo.borrow_mut();
        if pages.len() >= FAT_PAGE_CACHE_CAP {
            if let Some(evict) = fifo.pop_front() {
                pages.remove(&evict);
            }
        }
        pages.insert(page_idx, buf);
        fifo.push_back(page_idx);
        Ok(val)
    }

    fn read_u16_le(&self, off: u64) -> Result<u16, String> {
        let b0 = self.read_byte(off)?;
        let b1 = self.read_byte(off + 1)?;
        Ok(u16::from_le_bytes([b0, b1]))
    }

    fn read_u32_le(&self, off: u64) -> Result<u32, String> {
        let page_idx = off / FAT_PAGE_BYTES as u64;
        let in_page = (off % FAT_PAGE_BYTES as u64) as usize;
        if let Some(page) = self.pages.borrow().get(&page_idx) {
            if in_page + 4 <= page.len() {
                return Ok(u32::from_le_bytes([
                    page[in_page],
                    page[in_page + 1],
                    page[in_page + 2],
                    page[in_page + 3],
                ]));
            }
        }
        let b0 = self.read_byte(off)?;
        let b1 = self.read_byte(off + 1)?;
        let b2 = self.read_byte(off + 2)?;
        let b3 = self.read_byte(off + 3)?;
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    fn entry_raw(&self, cluster: u32) -> Result<u32, String> {
        match self.fs_kind.as_str() {
            "FAT12" => {
                let off = ((cluster as u64) * 3) / 2;
                if off + 1 >= self.fat_total_bytes {
                    return Ok(0);
                }
                let raw = self.read_u16_le(off)?;
                if cluster % 2 == 0 {
                    Ok((raw & 0x0FFF) as u32)
                } else {
                    Ok((raw >> 4) as u32)
                }
            }
            "FAT16" => {
                let off = (cluster as u64) * 2;
                if off + 1 >= self.fat_total_bytes {
                    return Ok(0);
                }
                Ok(self.read_u16_le(off)? as u32)
            }
            _ => {
                let off = (cluster as u64) * 4;
                if off + 3 >= self.fat_total_bytes {
                    return Ok(0);
                }
                Ok(self.read_u32_le(off)? & 0x0FFF_FFFF)
            }
        }
    }

    fn is_bad_cluster(&self, val: u32) -> bool {
        match self.fs_kind.as_str() {
            "FAT12" => val == 0x0FF7,
            "FAT16" => val == 0xFFF7,
            _ => val == 0x0FFF_FFF7,
        }
    }

    fn is_eoc(&self, val: u32) -> bool {
        match self.fs_kind.as_str() {
            "FAT12" => val >= 0x0FF8,
            "FAT16" => val >= 0xFFF8,
            _ => val >= 0x0FFF_FFF8,
        }
    }

    fn next_cluster(&self, cluster: u32) -> Result<Option<u32>, String> {
        let val = self.entry_raw(cluster)?;
        if val == 0 || self.is_eoc(val) || self.is_bad_cluster(val) {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    /// Streams FAT1 vs FAT2 comparison across valid cluster entries and populates `alloc_map`
    /// for every non-zero FAT entry (so carving skips active/bad/reserved clusters).
    fn scan_alloc_and_check_parity(
        &self,
        max_cluster: u32,
        data_start_byte: u64,
        cluster_bytes: u64,
        alloc_map: &mut DiskAllocationMap,
    ) -> Result<usize, String> {
        let valid_bytes = match self.fs_kind.as_str() {
            "FAT12" => (((max_cluster as u64 + 2) * 3 + 1) / 2).min(self.fat_total_bytes),
            "FAT16" => ((max_cluster as u64 + 2) * 2).min(self.fat_total_bytes),
            _ => ((max_cluster as u64 + 2) * 4).min(self.fat_total_bytes),
        };

        // Mark FAT1 vs FAT2 parity in streaming 1 MiB chunks
        let mut mismatch_count = 0usize;
        if let Some(fat2_off) = self.fat2_byte_off {
            let mut off = 0u64;
            let mut b1 = Vec::new();
            let mut b2 = Vec::new();
            while off < valid_bytes {
                let step = (valid_bytes - off).min(FAT_PAGE_BYTES as u64) as usize;
                b1.resize(step, 0);
                b2.resize(step, 0);
                let n1 = self.dev.read_at(self.fat1_byte_off + off, &mut b1)?;
                let n2 = self.dev.read_at(fat2_off + off, &mut b2)?;
                let cmp_len = n1.min(n2);
                if b1[..cmp_len] != b2[..cmp_len] {
                    // Count mismatched 4-byte/2-byte entries approximately by differing words
                    for (x, y) in b1[..cmp_len].chunks(4).zip(b2[..cmp_len].chunks(4)) {
                        if x != y {
                            mismatch_count += 1;
                        }
                    }
                }
                off += step as u64;
            }
        }

        // Mark non-zero FAT entries into DiskAllocationMap in fast 1 MiB sequential chunks
        // skipping all-zero 4 KiB blocks for TB-scale speed.
        let mut run_start: Option<u32> = None;
        let flush_run = |rs: u32, end_excl: u32, alloc_map: &mut DiskAllocationMap| {
            let count = (end_excl - rs) as u64;
            if count > 0 {
                let byte_off = data_start_byte + ((rs as u64) - 2) * cluster_bytes;
                alloc_map.mark_byte_range(byte_off, count * cluster_bytes);
            }
        };

        if self.fs_kind == "FAT12" {
            for c in 2..=max_cluster {
                let v = self.entry_raw(c)?;
                if v != 0 {
                    if run_start.is_none() {
                        run_start = Some(c);
                    }
                } else if let Some(rs) = run_start.take() {
                    flush_run(rs, c, alloc_map);
                }
            }
            if let Some(rs) = run_start {
                flush_run(rs, max_cluster + 1, alloc_map);
            }
        } else {
            let entry_bytes: u64 = if self.fs_kind == "FAT16" { 2 } else { 4 };
            let mut off = 2 * entry_bytes;
            let mut chunk = Vec::new();
            while off < valid_bytes {
                let step = (valid_bytes - off).min(FAT_PAGE_BYTES as u64) as usize;
                let aligned_step = (step / entry_bytes as usize) * entry_bytes as usize;
                if aligned_step == 0 {
                    break;
                }
                chunk.resize(aligned_step, 0);
                let n = self.dev.read_at(self.fat1_byte_off + off, &mut chunk)?;
                let valid_n = (n / entry_bytes as usize) * entry_bytes as usize;
                if valid_n == 0 {
                    break;
                }
                let base_cluster = (off / entry_bytes) as u32;
                let mut local = 0usize;
                while local < valid_n {
                    // Fast skip 4 KiB all-zero regions
                    if local + 4096 <= valid_n && chunk[local..local + 4096].iter().all(|&b| b == 0) {
                        if let Some(rs) = run_start.take() {
                            let cur_c = base_cluster + (local as u32 / entry_bytes as u32);
                            flush_run(rs, cur_c.min(max_cluster + 1), alloc_map);
                        }
                        local += 4096;
                        continue;
                    }
                    let sub_end = (local + 4096).min(valid_n);
                    for pos in (local..sub_end).step_by(entry_bytes as usize) {
                        let c = base_cluster + (pos as u32 / entry_bytes as u32);
                        if c > max_cluster {
                            break;
                        }
                        let val = if entry_bytes == 2 {
                            u16::from_le_bytes([chunk[pos], chunk[pos + 1]]) as u32
                        } else {
                            u32::from_le_bytes([
                                chunk[pos],
                                chunk[pos + 1],
                                chunk[pos + 2],
                                chunk[pos + 3],
                            ]) & 0x0FFF_FFFF
                        };
                        if val != 0 {
                            if run_start.is_none() {
                                run_start = Some(c);
                            }
                        } else if let Some(rs) = run_start.take() {
                            flush_run(rs, c, alloc_map);
                        }
                    }
                    local = sub_end;
                }
                off += valid_n as u64;
            }
            if let Some(rs) = run_start {
                flush_run(rs, max_cluster + 1, alloc_map);
            }
        }

        Ok(mismatch_count)
    }
}

fn fat_max_cluster(bpb: &BpbMetrics, dev_logical_size: u64, data_start_byte: u64) -> u32 {
    let cluster_bytes = (bpb.sectors_per_cluster as u64).max(1) * (bpb.bytes_per_sector as u64).max(512);
    let vol_start = if bpb.volume_start_sector > 0 {
        bpb.volume_start_sector
    } else {
        bpb.dbr_sector
    };
    let vol_end_byte = vol_start
        .saturating_mul(512)
        .saturating_add(bpb.total_sectors.saturating_mul((bpb.bytes_per_sector as u64).max(512)))
        .min(dev_logical_size);
    let data_bytes = vol_end_byte.saturating_sub(data_start_byte);
    let count = data_bytes / cluster_bytes;
    let by_fat = match bpb.fs_kind.as_str() {
        "FAT12" => (bpb.sectors_per_fat * (bpb.bytes_per_sector as u64).max(512) * 2) / 3,
        "FAT16" => (bpb.sectors_per_fat * (bpb.bytes_per_sector as u64).max(512)) / 2,
        _ => (bpb.sectors_per_fat * (bpb.bytes_per_sector as u64).max(512)) / 4,
    };
    let usable = count.min(by_fat.saturating_sub(2));
    usable.saturating_add(1).min(u32::MAX as u64) as u32
}

#[inline]
fn cluster_byte_offset(data_start_byte: u64, cluster_bytes: u64, cluster: u32) -> Option<u64> {
    if cluster < 2 {
        return None;
    }
    Some(data_start_byte + ((cluster as u64) - 2) * cluster_bytes)
}

/// Reads a sequence of clusters using coalesced contiguous `dev.read_at` calls.
fn read_clusters_coalesced(
    dev: &dyn VirtualBlockDevice,
    data_start_byte: u64,
    cluster_bytes: u64,
    clusters: &[u32],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if clusters.is_empty() || max_bytes == 0 {
        return Ok(Vec::new());
    }
    let mut raw_runs = Vec::with_capacity(clusters.len());
    let mut logical = 0u64;
    for &c in clusters {
        if logical >= max_bytes as u64 {
            break;
        }
        let Some(disk_off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) else {
            break;
        };
        let take = cluster_bytes.min(max_bytes as u64 - logical);
        raw_runs.push((logical, disk_off, take));
        logical += take;
    }
    let merged = coalesce_extent_runs(raw_runs);
    let mut out = Vec::with_capacity(logical as usize);
    for (_, disk_off, len) in merged {
        let mut buf = vec![0u8; len as usize];
        let n = dev.read_at(disk_off, &mut buf)?;
        buf.truncate(n);
        out.extend_from_slice(&buf);
        if n < len as usize {
            break;
        }
    }
    Ok(out)
}

fn decode_lfn_slot(slot: &[u8]) -> String {
    let mut code_units = Vec::with_capacity(13);
    for range in [(1, 11), (14, 26), (28, 32)] {
        for pair in slot[range.0..range.1].chunks_exact(2) {
            let v = u16::from_le_bytes([pair[0], pair[1]]);
            if v == 0x0000 || v == 0xFFFF {
                return String::from_utf16_lossy(&code_units);
            }
            code_units.push(v);
        }
    }
    String::from_utf16_lossy(&code_units)
}

fn decode_sfn_name(slot: &[u8], is_deleted: bool) -> String {
    let mut raw_base = slot[0..8].to_vec();
    if is_deleted && raw_base[0] == 0xE5 {
        raw_base[0] = b'_';
    } else if raw_base[0] == 0x05 {
        raw_base[0] = 0xE5;
    }
    let trimmed_base_len = raw_base
        .iter()
        .rposition(|&b| b != b' ')
        .map(|p| p + 1)
        .unwrap_or(0);
    let (base_cow, _, _) = GB18030.decode(&raw_base[..trimmed_base_len]);
    let mut base = base_cow.into_owned();
    if (slot[12] & 0x08) != 0 {
        base = base.to_ascii_lowercase();
    }

    let raw_ext = &slot[8..11];
    let trimmed_ext_len = raw_ext
        .iter()
        .rposition(|&b| b != b' ')
        .map(|p| p + 1)
        .unwrap_or(0);
    if trimmed_ext_len == 0 {
        return base;
    }
    let (ext_cow, _, _) = GB18030.decode(&raw_ext[..trimmed_ext_len]);
    let mut ext = ext_cow.into_owned();
    if (slot[12] & 0x10) != 0 {
        ext = ext.to_ascii_lowercase();
    }
    format!("{base}.{ext}")
}

fn sfn_checksum(sfn11: &[u8]) -> u8 {
    sfn11
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

#[derive(Debug, Clone)]
struct ParsedFatEntry {
    full_path: String,
    is_deleted: bool,
    is_dir: bool,
    is_hidden: bool,
    first_cluster: u32,
    file_size: u64,
    mtime_utc: String,
    atime_utc: String,
    ctime_utc: String,
}

fn looks_like_fat_dir_block(buf: &[u8]) -> bool {
    if buf.len() < 32 {
        return false;
    }
    let mut valid_slots = 0usize;
    for slot in buf.chunks_exact(32).take(16) {
        let fb = slot[0];
        if fb == 0x00 {
            return valid_slots > 0;
        }
        let attr = slot[11];
        if attr == 0x0F {
            if slot[12] == 0 && slot[26] == 0 && slot[27] == 0 {
                valid_slots += 1;
                continue;
            }
            return false;
        }
        if fb == 0xE5 || fb == b'.' || (0x20..=0x7E).contains(&fb) || fb >= 0x80 {
            if (attr & 0xC0) == 0 {
                valid_slots += 1;
                continue;
            }
        }
        return false;
    }
    valid_slots > 0
}

fn parse_dir_slots(
    bpb: &BpbMetrics,
    dir_bytes: &[u8],
    parent_path: &str,
    force_deleted: bool,
    parent_hidden: bool,
    tz: &TimezoneConfig,
) -> Vec<ParsedFatEntry> {
    let mut out = Vec::new();
    let mut active_lfn: Vec<(u8, u8, String)> = Vec::new();
    let mut deleted_lfn: Vec<(u8, String)> = Vec::new();

    for slot in dir_bytes.chunks_exact(32) {
        let first_byte = slot[0];
        if first_byte == 0x00 {
            break;
        }
        let attr = slot[11];

        if attr == 0x0F {
            let seq = first_byte;
            let cs = slot[13];
            let piece = decode_lfn_slot(slot);
            if seq == 0xE5 {
                active_lfn.clear();
                deleted_lfn.push((cs, piece));
            } else {
                deleted_lfn.clear();
                if (seq & 0x40) != 0 {
                    active_lfn.clear();
                }
                active_lfn.push((seq & 0x1F, cs, piece));
            }
            continue;
        }

        if (attr & 0x08) != 0 {
            active_lfn.clear();
            deleted_lfn.clear();
            continue;
        }

        let is_deleted = force_deleted || first_byte == 0xE5;
        let is_dir = (attr & 0x10) != 0;
        let is_hidden = parent_hidden || ((attr & 0x02) != 0);

        let name = if first_byte == 0xE5 {
            let recovered_lfn = if let Some(&(last_cs, _)) = deleted_lfn.last() {
                let pieces: Vec<String> = deleted_lfn
                    .iter()
                    .rev()
                    .take_while(|(cs, _)| *cs == last_cs)
                    .map(|(_, s)| s.clone())
                    .collect();
                if pieces.is_empty() {
                    None
                } else {
                    Some(pieces.join(""))
                }
            } else {
                None
            };
            active_lfn.clear();
            deleted_lfn.clear();
            recovered_lfn.unwrap_or_else(|| decode_sfn_name(slot, true))
        } else {
            let cs = sfn_checksum(&slot[0..11]);
            let lfn_name = if !active_lfn.is_empty()
                && active_lfn.iter().all(|(_, lcs, _)| *lcs == cs)
            {
                let mut sorted = active_lfn.clone();
                sorted.sort_by_key(|(seq, _, _)| *seq);
                Some(sorted.into_iter().map(|(_, _, p)| p).collect::<String>())
            } else {
                None
            };
            active_lfn.clear();
            deleted_lfn.clear();
            lfn_name.unwrap_or_else(|| decode_sfn_name(slot, false))
        };

        if name == "." || name == ".." || name.trim().is_empty() {
            continue;
        }

        let hi_cluster = if bpb.fs_kind == "FAT32" {
            u16::from_le_bytes([slot[20], slot[21]]) as u32
        } else {
            0
        };
        let lo_cluster = u16::from_le_bytes([slot[26], slot[27]]) as u32;
        let first_cluster = (hi_cluster << 16) | lo_cluster;
        let file_size = u32::from_le_bytes([slot[28], slot[29], slot[30], slot[31]]) as u64;

        let ctime_utc = fat_dos_datetime_to_utc(
            u16::from_le_bytes([slot[16], slot[17]]),
            u16::from_le_bytes([slot[14], slot[15]]),
            slot[13],
            tz,
        );
        let atime_utc =
            fat_dos_datetime_to_utc(u16::from_le_bytes([slot[18], slot[19]]), 0, 0, tz);
        let mtime_utc = fat_dos_datetime_to_utc(
            u16::from_le_bytes([slot[24], slot[25]]),
            u16::from_le_bytes([slot[22], slot[23]]),
            0,
            tz,
        );

        let full_path = if parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{parent_path}/{name}")
        };

        out.push(ParsedFatEntry {
            full_path,
            is_deleted,
            is_dir,
            is_hidden,
            first_cluster,
            file_size,
            mtime_utc,
            atime_utc,
            ctime_utc,
        });
    }
    out
}

fn collect_active_cluster_chain(
    fat: &PagedFatTable<'_>,
    first_cluster: u32,
    max_cluster: u32,
    max_clusters_limit: usize,
) -> Result<Vec<u32>, String> {
    if first_cluster < 2 || first_cluster > max_cluster {
        return Ok(Vec::new());
    }
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = Some(first_cluster);
    while let Some(c) = cur {
        if c < 2 || c > max_cluster || !seen.insert(c) || chain.len() >= max_clusters_limit {
            break;
        }
        chain.push(c);
        cur = fat.next_cluster(c)?;
    }
    Ok(chain)
}

/// Scans a FAT12/16/32 volume with coalesced cluster I/O, >64 MiB paged FAT support,
/// cluster reallocation protection, deleted subdirectory traversal, and timezone conversion.
pub fn scan_fat_with_recovery(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    tz: &TimezoneConfig,
) -> Result<Vec<ForensicFileEntry>, String> {
    Ok(scan_fat_with_recovery_full(dev, bpb, partition_index, tz, None)?.files)
}

/// Full FAT scan returning entries, `DiskAllocationMap`, FAT1/FAT2 parity mismatch count, and notes.
pub fn scan_fat_with_recovery_full(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Result<FatScanResult, String> {
    let fat = PagedFatTable::new(dev, bpb)?;
    let sec_bytes = (bpb.bytes_per_sector as u64).max(512);
    let cluster_bytes = (bpb.sectors_per_cluster as u64).max(1) * sec_bytes;
    let data_start_sec = bpb
        .data_start_sector
        .ok_or_else(|| "缺少 FAT 数据区起始扇区参数。".to_string())?;
    let data_start_byte = data_start_sec.saturating_mul(512);
    let vol_start_sector = if bpb.volume_start_sector > 0 {
        bpb.volume_start_sector
    } else {
        bpb.dbr_sector
    };
    let max_cluster = fat_max_cluster(bpb, dev.logical_size(), data_start_byte);

    let mut alloc_map = DiskAllocationMap::new(512);
    let meta_start_byte = vol_start_sector.saturating_mul(512);
    if data_start_byte > meta_start_byte {
        alloc_map.mark_byte_range(meta_start_byte, data_start_byte - meta_start_byte);
    }

    let fat_parity_mismatch =
        fat.scan_alloc_and_check_parity(max_cluster, data_start_byte, cluster_bytes, &mut alloc_map)?;
    let mut notes = Vec::new();
    if fat_parity_mismatch > 0 {
        notes.push(format!(
            "FAT1 与 FAT2 存在 {fat_parity_mismatch} 处簇表项差异（建议进一步核查异常覆盖）。"
        ));
    }

    let mut owner_map = FatClusterOwnerMap::new();
    let mut visited_active_dirs: HashSet<u32> = HashSet::new();
    let mut active_files: Vec<(ParsedFatEntry, Vec<u32>)> = Vec::new();
    let mut deleted_files: Vec<ParsedFatEntry> = Vec::new();
    let mut deleted_dirs: Vec<ParsedFatEntry> = Vec::new();

    // Pass 1: Read root directory and recursively traverse active subdirectories
    let root_bytes = if bpb.fs_kind == "FAT32" {
        let rc = bpb.root_cluster.max(2);
        visited_active_dirs.insert(rc);
        let max_dir_clusters = (MAX_DIR_BYTES as u64 / cluster_bytes.max(1)).max(1) as usize;
        let mut chain = collect_active_cluster_chain(&fat, rc, max_cluster, max_dir_clusters)?;
        if chain.is_empty() && rc >= 2 && rc <= max_cluster {
            chain.push(rc);
        }
        owner_map.insert_chain(&chain, "/");
        for &c in &chain {
            if let Some(off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) {
                alloc_map.mark_byte_range(off, cluster_bytes);
            }
        }
        read_clusters_coalesced(dev, data_start_byte, cluster_bytes, &chain, MAX_DIR_BYTES)?
    } else {
        let fdt_sec = bpb
            .fdt_sector
            .ok_or_else(|| "缺少 FDT 根目录起始扇区参数。".to_string())?;
        let root_len = (bpb.root_entries as usize) * 32;
        let mut buf = vec![0u8; root_len];
        let n = dev.read_at(fdt_sec.saturating_mul(512), &mut buf)?;
        buf.truncate(n);
        buf
    };

    let mut active_dir_queue: VecDeque<(String, Vec<u8>, bool)> = VecDeque::new();
    active_dir_queue.push_back(("/".to_string(), root_bytes, false));

    while let Some((dir_path, dir_bytes, parent_hidden)) = active_dir_queue.pop_front() {
        let items = parse_dir_slots(bpb, &dir_bytes, &dir_path, false, parent_hidden, tz);
        for item in items {
            if item.is_dir {
                if item.is_deleted {
                    deleted_dirs.push(item);
                } else if item.first_cluster >= 2
                    && item.first_cluster <= max_cluster
                    && visited_active_dirs.insert(item.first_cluster)
                {
                    let max_dir_clusters =
                        (MAX_DIR_BYTES as u64 / cluster_bytes.max(1)).max(1) as usize;
                    let mut chain = collect_active_cluster_chain(
                        &fat,
                        item.first_cluster,
                        max_cluster,
                        max_dir_clusters,
                    )?;
                    if chain.is_empty() {
                        chain.push(item.first_cluster);
                    }
                    owner_map.insert_chain(&chain, &item.full_path);
                    for &c in &chain {
                        if let Some(off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) {
                            alloc_map.mark_byte_range(off, cluster_bytes);
                        }
                    }
                    let sub_bytes = read_clusters_coalesced(
                        dev,
                        data_start_byte,
                        cluster_bytes,
                        &chain,
                        MAX_DIR_BYTES,
                    )?;
                    let dir_is_hidden = item.is_hidden;
                    active_dir_queue.push_back((item.full_path, sub_bytes, dir_is_hidden));
                }
            } else if item.is_deleted {
                deleted_files.push(item);
            } else {
                let needed_clusters = if item.file_size == 0 {
                    0usize
                } else {
                    ((item.file_size + cluster_bytes - 1) / cluster_bytes) as usize
                };
                let mut chain = Vec::new();
                if item.first_cluster >= 2 && item.first_cluster <= max_cluster && needed_clusters > 0 {
                    let first_raw = fat.entry_raw(item.first_cluster)?;
                    if first_raw == 0 {
                        // Tolerate synthetic/unlinked active files whose FAT chain is zeroed (e.g. legacy test images)
                        for i in 0..needed_clusters {
                            let c = item.first_cluster.saturating_add(i as u32);
                            if c > max_cluster {
                                break;
                            }
                            chain.push(c);
                        }
                    } else {
                        chain = collect_active_cluster_chain(
                            &fat,
                            item.first_cluster,
                            max_cluster,
                            needed_clusters + 64,
                        )?;
                    }
                }
                owner_map.insert_chain(&chain, &item.full_path);
                for &c in &chain {
                    if let Some(off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) {
                        alloc_map.mark_byte_range(off, cluster_bytes);
                    }
                }
                active_files.push((item, chain));
            }
        }
    }

    // Pass 2: Recurse into deleted subdirectories (after FatClusterOwnerMap is complete!) with cycle guard
    let mut visited_deleted_dirs: HashSet<u32> = HashSet::new();
    let mut del_dir_queue: VecDeque<ParsedFatEntry> = deleted_dirs.into_iter().collect();
    while let Some(ddir) = del_dir_queue.pop_front() {
        if ddir.first_cluster < 2
            || ddir.first_cluster > max_cluster
            || !visited_deleted_dirs.insert(ddir.first_cluster)
            || visited_active_dirs.contains(&ddir.first_cluster)
        {
            continue;
        }
        // Only inspect clusters NOT owned by any active file/dir
        let max_del_dir_clusters = (256 * 1024 / cluster_bytes.max(1)).clamp(1, 64) as usize;
        let mut del_dir_clusters = Vec::new();
        for i in 0..max_del_dir_clusters {
            let c = ddir.first_cluster.saturating_add(i as u32);
            if c > max_cluster || owner_map.is_owned(c) || fat.entry_raw(c)? != 0 {
                break;
            }
            let Some(off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) else {
                break;
            };
            let mut probe = vec![0u8; cluster_bytes.min(512) as usize];
            let n = dev.read_at(off, &mut probe)?;
            if n < 32 || !looks_like_fat_dir_block(&probe[..n]) {
                break;
            }
            del_dir_clusters.push(c);
            if probe[..n].chunks_exact(32).any(|s| s[0] == 0x00) {
                break;
            }
        }
        if del_dir_clusters.is_empty() {
            continue;
        }
        let sub_bytes = read_clusters_coalesced(
            dev,
            data_start_byte,
            cluster_bytes,
            &del_dir_clusters,
            MAX_DIR_BYTES,
        )?;
        for child in parse_dir_slots(bpb, &sub_bytes, &ddir.full_path, true, ddir.is_hidden, tz) {
            if child.is_dir {
                del_dir_queue.push_back(child);
            } else {
                deleted_files.push(child);
            }
        }
    }

    let mut entries = Vec::with_capacity(active_files.len() + deleted_files.len());

    // Build active ForensicFileEntry records using coalesced extent runs
    for (item, chain) in active_files {
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&item.full_path);
        let mut raw_runs = Vec::with_capacity(chain.len());
        let mut logical_pos = 0u64;
        for &c in &chain {
            if logical_pos >= item.file_size {
                break;
            }
            if let Some(disk_off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) {
                let take = cluster_bytes.min(item.file_size - logical_pos);
                raw_runs.push((logical_pos, disk_off, take));
                logical_pos += take;
            }
        }
        if logical_pos < item.file_size {
            raw_runs.push((
                logical_pos,
                SPARSE_EXTENT_DISK_OFFSET,
                item.file_size - logical_pos,
            ));
        }
        let runs = coalesce_extent_runs(raw_runs);
        let extent_blob = encode_extents(&runs);
        let inspect = if skip_hash_above_bytes == Some(0) {
            crate::fs::metadata_only_inspect(dev, item.file_size, &extension)?
        } else {
            inspect_runs_streaming_for_path(
                dev,
                &runs,
                item.file_size,
                &extension,
                &item.full_path,
                false,
                skip_hash_above_bytes,
            )?
        };

        let first_sector = if item.first_cluster >= 2 {
            bpb.cluster_to_sector(item.first_cluster)
        } else {
            None
        };
        let physical_location = match first_sector {
            Some(sec) => format!("首簇 #{} · 扇区 #{sec}", item.first_cluster),
            None => "空文件 (簇 #0)".to_string(),
        };
        let status_label =
            format_status_label(false, item.is_hidden, false, inspect.sig_mismatch);

        entries.push(ForensicFileEntry {
            id: 0,
            source_id: String::new(),
            path: item.full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: item.file_size,
            mtime_utc: item.mtime_utc,
            atime_utc: item.atime_utc,
            ctime_utc: item.ctime_utc,
            etime_utc: String::new(),
            status_label,
            is_deleted: false,
            is_hidden: item.is_hidden,
            is_ads: false,
            sig_mismatch: inspect.sig_mismatch,
            sig_mismatch_detail: inspect.sig_mismatch_detail,
            recoverability_note: String::new(),
            physical_location,
            header_hex_16: inspect.header_hex_16,
            header_magic_desc: inspect.header_magic_desc,
            sha256: inspect.sha256,
            strings_preview: inspect.strings_preview,
            hex_preview: inspect.hex_preview,
            has_visible_strings: inspect.has_visible_strings,
            searchable_text: inspect.searchable_text,
            iocs: inspect.iocs,
            exif_gps: inspect.exif_gps,
            tag: EvidenceTag::None,
            fs_kind: bpb.fs_kind.clone(),
            part_start_sector: vol_start_sector,
            mft_record_num: None,
            ads_stream_name: None,
            first_cluster: if item.first_cluster >= 2 {
                Some(item.first_cluster)
            } else {
                None
            },
            first_sector,
            partition_index,
            extent_blob,
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            timestomp_anomaly: None,
            recycle_orig_path: None,
            deleted_at_utc: None,
            blake3: inspect.blake3,
            md5: inspect.md5,
            doc_metadata: Vec::new(),
        });
    }

    // Build deleted ForensicFileEntry records with per-cluster reallocation isolation
    for item in deleted_files {
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&item.full_path);
        let first_sector = if item.first_cluster >= 2 {
            bpb.cluster_to_sector(item.first_cluster)
        } else {
            None
        };
        let physical_location = match first_sector {
            Some(sec) => format!("首簇 #{} · 扇区 #{sec}", item.first_cluster),
            None => "空文件 (簇 #0)".to_string(),
        };

        let needed_clusters = if item.file_size == 0 || item.first_cluster < 2 {
            0usize
        } else {
            ((item.file_size + cluster_bytes - 1) / cluster_bytes) as usize
        };

        let mut raw_runs = Vec::with_capacity(needed_clusters.max(1));
        let mut intact_clusters = 0usize;
        let mut reallocated_clusters = 0usize;
        let mut conflict_owners: Vec<String> = Vec::new();
        let mut first_conflict_cluster: Option<u32> = None;

        if needed_clusters > 0 {
            // Determine candidate cluster sequence:
            // If first_cluster has an intact unowned FAT chain, follow it; otherwise walk contiguous clusters.
            let first_raw = fat.entry_raw(item.first_cluster)?;
            let mut candidate_clusters = Vec::with_capacity(needed_clusters);
            if first_raw != 0 && !fat.is_bad_cluster(first_raw) && !owner_map.is_owned(item.first_cluster) {
                let mut cur = Some(item.first_cluster);
                let mut seen = HashSet::new();
                while let Some(c) = cur {
                    if candidate_clusters.len() >= needed_clusters || c < 2 || c > max_cluster || !seen.insert(c) {
                        break;
                    }
                    candidate_clusters.push(c);
                    cur = fat.next_cluster(c)?;
                }
                // Fill remaining expected clusters contiguously if FAT chain ended early
                while candidate_clusters.len() < needed_clusters {
                    let next_c = candidate_clusters.last().copied().unwrap_or(item.first_cluster) + 1;
                    if next_c > max_cluster {
                        break;
                    }
                    candidate_clusters.push(next_c);
                }
            } else {
                for i in 0..needed_clusters {
                    let c = item.first_cluster.saturating_add(i as u32);
                    if c > max_cluster {
                        break;
                    }
                    candidate_clusters.push(c);
                }
            }

            let mut logical_pos = 0u64;
            for c in candidate_clusters {
                if logical_pos >= item.file_size {
                    break;
                }
                let take = cluster_bytes.min(item.file_size - logical_pos);
                let owned_by = owner_map.owner_of(c);
                let fat_val = fat.entry_raw(c)?;
                let contaminated = owned_by.is_some()
                    || fat.is_bad_cluster(fat_val)
                    || (first_raw == 0 && fat_val != 0);

                if contaminated {
                    reallocated_clusters += 1;
                    if first_conflict_cluster.is_none() {
                        first_conflict_cluster = Some(c);
                    }
                    if let Some(owner) = owned_by {
                        if conflict_owners.len() < 3 && !conflict_owners.iter().any(|o| o == owner) {
                            conflict_owners.push(owner.to_string());
                        }
                    }
                    raw_runs.push((logical_pos, SPARSE_EXTENT_DISK_OFFSET, take));
                } else if let Some(disk_off) = cluster_byte_offset(data_start_byte, cluster_bytes, c) {
                    intact_clusters += 1;
                    raw_runs.push((logical_pos, disk_off, take));
                } else {
                    reallocated_clusters += 1;
                    raw_runs.push((logical_pos, SPARSE_EXTENT_DISK_OFFSET, take));
                }
                logical_pos += take;
            }
            if logical_pos < item.file_size {
                raw_runs.push((
                    logical_pos,
                    SPARSE_EXTENT_DISK_OFFSET,
                    item.file_size - logical_pos,
                ));
            }
        }

        let (recoverability_state, integrity_pct) = if item.file_size == 0 {
            ("Intact".to_string(), 100u8)
        } else if needed_clusters == 0 || intact_clusters == 0 {
            ("Overwritten".to_string(), 0u8)
        } else if reallocated_clusters == 0 && intact_clusters >= needed_clusters {
            ("Intact".to_string(), 100u8)
        } else {
            let pct = ((intact_clusters * 100) / needed_clusters.max(1)).clamp(1, 99) as u8;
            ("PartialReallocated".to_string(), pct)
        };

        let runs = coalesce_extent_runs(raw_runs);
        let extent_blob = encode_extents(&runs);
        let inspect = if skip_hash_above_bytes == Some(0) {
            crate::fs::metadata_only_inspect(dev, item.file_size, &extension)?
        } else {
            inspect_runs_streaming_for_path(
                dev,
                &runs,
                item.file_size,
                &extension,
                &item.full_path,
                true,
                skip_hash_above_bytes,
            )?
        };

        let recoverability_note = if item.file_size == 0 || item.first_cluster < 2 {
            "0xE5 已删除空文件项。".to_string()
        } else if recoverability_state == "Intact" {
            format!(
                "0xE5 已删除目录项，{} 个簇均未被占用（首簇 #{}），已无损提取 {} 字节 (100%)。",
                intact_clusters, item.first_cluster, item.file_size
            )
        } else if recoverability_state == "Overwritten" {
            let owner_desc = if conflict_owners.is_empty() {
                "当前 FAT 已非空".to_string()
            } else {
                format!("已被 {} 等占用", conflict_owners.join(", "))
            };
            format!(
                "0xE5 已删除目录项，目标簇（首簇 #{}）已全部重分配覆写（{}），已置零屏蔽防止串读污染 (0%)。",
                item.first_cluster, owner_desc
            )
        } else {
            let owner_desc = if conflict_owners.is_empty() {
                format!("簇 #{} 起部分 FAT 非空", first_conflict_cluster.unwrap_or(item.first_cluster))
            } else {
                format!("部分已被 {} 占用", conflict_owners.join(", "))
            };
            format!(
                "0xE5 已删除目录项，共 {needed_clusters} 簇，其中 {reallocated_clusters} 簇已被重分配（{owner_desc}，已置零隔离），剩余 {intact_clusters} 簇有效 ({integrity_pct}%)。"
            )
        };

        // Do not raise spurious sig_mismatch on completely overwritten/zeroed deleted files
        let (sig_mismatch, sig_mismatch_detail) = if recoverability_state == "Overwritten" {
            (false, String::new())
        } else {
            (inspect.sig_mismatch, inspect.sig_mismatch_detail)
        };
        let status_label = format_status_label(true, item.is_hidden, false, sig_mismatch);

        entries.push(ForensicFileEntry {
            id: 0,
            source_id: String::new(),
            path: item.full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: item.file_size,
            mtime_utc: item.mtime_utc,
            atime_utc: item.atime_utc,
            ctime_utc: item.ctime_utc,
            etime_utc: String::new(),
            status_label,
            is_deleted: true,
            is_hidden: item.is_hidden,
            is_ads: false,
            sig_mismatch,
            sig_mismatch_detail,
            recoverability_note,
            physical_location,
            header_hex_16: inspect.header_hex_16,
            header_magic_desc: inspect.header_magic_desc,
            sha256: inspect.sha256,
            strings_preview: inspect.strings_preview,
            hex_preview: inspect.hex_preview,
            has_visible_strings: inspect.has_visible_strings,
            searchable_text: inspect.searchable_text,
            iocs: inspect.iocs,
            exif_gps: inspect.exif_gps,
            tag: EvidenceTag::None,
            fs_kind: bpb.fs_kind.clone(),
            part_start_sector: vol_start_sector,
            mft_record_num: None,
            ads_stream_name: None,
            first_cluster: if item.first_cluster >= 2 {
                Some(item.first_cluster)
            } else {
                None
            },
            first_sector,
            partition_index,
            extent_blob,
            recoverability_state,
            integrity_pct,
            timestomp_anomaly: None,
            recycle_orig_path: None,
            deleted_at_utc: None,
            blake3: inspect.blake3,
            md5: inspect.md5,
            doc_metadata: Vec::new(),
        });
    }

    for (idx, item) in entries.iter_mut().enumerate() {
        item.id = idx + 1;
    }

    Ok(FatScanResult {
        files: entries,
        alloc_map,
        fat_parity_mismatch,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::read_from_extent_blob;
    use crate::types::ContainerInfo;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingMemDev {
        data: Vec<u8>,
        info: ContainerInfo,
        read_ops: AtomicUsize,
    }

    impl CountingMemDev {
        fn new(data: Vec<u8>) -> Self {
            Self {
                info: ContainerInfo {
                    format_name: "MEM".to_string(),
                    logical_size: data.len() as u64,
                    ..Default::default()
                },
                data,
                read_ops: AtomicUsize::new(0),
            }
        }

        fn ops(&self) -> usize {
            self.read_ops.load(Ordering::Relaxed)
        }
    }

    impl VirtualBlockDevice for CountingMemDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }

        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            self.read_ops.fetch_add(1, Ordering::Relaxed);
            if offset >= self.data.len() as u64 {
                return Ok(0);
            }
            let avail = (self.data.len() as u64 - offset) as usize;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
            Ok(n)
        }
    }

    fn write_sfn(
        slot: &mut [u8],
        name11: &[u8; 11],
        attr: u8,
        cluster: u32,
        size: u32,
        deleted: bool,
    ) {
        slot.fill(0);
        slot[0..11].copy_from_slice(name11);
        if deleted {
            slot[0] = 0xE5;
        }
        slot[11] = attr;
        // 2023-09-04 19:54:42 local (UTC+8 => 11:54:42 UTC)
        let date: u16 = ((2023 - 1980) << 9) | (9 << 5) | 4;
        let time: u16 = (19 << 11) | (54 << 5) | (42 / 2);
        slot[14..16].copy_from_slice(&time.to_le_bytes());
        slot[16..18].copy_from_slice(&date.to_le_bytes());
        slot[18..20].copy_from_slice(&date.to_le_bytes());
        slot[22..24].copy_from_slice(&time.to_le_bytes());
        slot[24..26].copy_from_slice(&date.to_le_bytes());
        slot[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        slot[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        slot[28..32].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn fat32_coalesced_reads_reallocation_protection_deleted_subdir_and_tz() {
        // Build a synthetic FAT32 partition with 512 B clusters (1 sector/cluster)
        let total_sectors = 4096usize;
        let mut disk = vec![0u8; total_sectors * 512];
        let reserved = 32u32;
        let spf = 32u64;
        let fat1_sec = reserved as u64;
        let fat2_sec = fat1_sec + spf;
        let data_start_sec = fat2_sec + spf; // 96

        let bpb = BpbMetrics {
            fs_kind: "FAT32".to_string(),
            dbr_sector: 0,
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            reserved_sectors: reserved,
            num_fats: 2,
            sectors_per_fat: spf,
            root_entries: 0,
            root_cluster: 2,
            total_sectors: total_sectors as u64,
            fat1_sector: Some(fat1_sec),
            fat2_sector: Some(fat2_sec),
            fdt_sector: Some(data_start_sec),
            data_start_sector: Some(data_start_sec),
            volume_start_sector: 0,
            ..Default::default()
        };

        let set_fat = |disk: &mut [u8], cluster: u32, val: u32| {
            for fsec in [fat1_sec, fat2_sec] {
                let off = (fsec as usize) * 512 + (cluster as usize) * 4;
                disk[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
        };

        set_fat(&mut disk, 0, 0x0FFF_FFF8);
        set_fat(&mut disk, 1, 0x0FFF_FFFF);
        set_fat(&mut disk, 2, 0x0FFF_FFFF); // root dir cluster #2

        // Active file BIG.BIN: 200 contiguous clusters (#100..#299 = 102,400 bytes)
        for c in 100..299 {
            set_fat(&mut disk, c, c + 1);
        }
        set_fat(&mut disk, 299, 0x0FFF_FFFF);
        let big_off = (data_start_sec as usize + (100 - 2)) * 512;
        disk[big_off..big_off + 102_400].fill(b'A');

        // Active file INDEXER.DAT owns cluster #6
        set_fat(&mut disk, 6, 0x0FFF_FFFF);
        let c6_off = (data_start_sec as usize + (6 - 2)) * 512;
        disk[c6_off..c6_off + 67].copy_from_slice(b"SECRET_ACTIVE_INDEXER_DATA_DO_NOT_LEAK_TO_DELETED_FILE_0123456789!!");

        // Active file NEWDOC.BIN owns clusters #7..#10 (4 clusters)
        for c in 7..10 {
            set_fat(&mut disk, c, c + 1);
        }
        set_fat(&mut disk, 10, 0x0FFF_FFFF);
        for c in 7..=10 {
            let off = (data_start_sec as usize + (c as usize - 2)) * 512;
            disk[off..off + 512].fill(b'X');
        }

        // Deleted file OVERWRIT.TXT (cluster #6, 67 B) -> 100% reallocated to INDEXER.DAT!
        // Deleted file PARTIAL.TXT (clusters #7..#12 = 6 clusters = 3072 B): #7..#10 reallocated, #11..#12 intact!
        for c in 11..=12 {
            let off = (data_start_sec as usize + (c as usize - 2)) * 512;
            disk[off..off + 512].fill(b'Z');
        }

        // Deleted subdirectory OLDDIR at cluster #20 (unallocated) containing deleted file INSIDE.TXT at #21
        let ddir_off = (data_start_sec as usize + (20 - 2)) * 512;
        write_sfn(&mut disk[ddir_off..ddir_off + 32], b"INSIDE  TXT", 0x20, 21, 16, true);
        let c21_off = (data_start_sec as usize + (21 - 2)) * 512;
        disk[c21_off..c21_off + 16].copy_from_slice(b"recovered_nested");

        // Write root directory entries in cluster #2
        let root_off = (data_start_sec as usize) * 512;
        write_sfn(&mut disk[root_off..root_off + 32], b"BIG     BIN", 0x20, 100, 102_400, false);
        write_sfn(&mut disk[root_off + 32..root_off + 64], b"INDEXER DAT", 0x20, 6, 67, false);
        write_sfn(&mut disk[root_off + 64..root_off + 96], b"NEWDOC  BIN", 0x20, 7, 2048, false);
        write_sfn(&mut disk[root_off + 96..root_off + 128], b"OVERWRITTXT", 0x20, 6, 67, true);
        write_sfn(&mut disk[root_off + 128..root_off + 160], b"PARTIAL TXT", 0x20, 7, 3072, true);
        write_sfn(&mut disk[root_off + 160..root_off + 192], b"OLDDIR     ", 0x10, 20, 0, true);

        let dev = CountingMemDev::new(disk);
        let tz = TimezoneConfig::default(); // UTC+08:00
        let res = scan_fat_with_recovery_full(&dev, &bpb, 1, &tz, None).unwrap();

        // Coalesced reads: scanning 200+ clusters took tiny number of read_at calls!
        assert!(dev.ops() < 25, "expected <25 read ops, got {}", dev.ops());

        // Timezone normalization: 19:54:42 local UTC+8 -> 11:54:42 UTC
        let big = res.files.iter().find(|f| f.name == "BIG.BIN").unwrap();
        assert_eq!(big.mtime_utc, "2023-09-04 11:54:42");
        assert_eq!(big.recoverability_state, "Intact");
        assert_eq!(big.integrity_pct, 100);
        assert_eq!(big.partition_index, 1);

        // Overwritten deleted file must NOT contain INDEXER.DAT bytes
        let ov = res.files.iter().find(|f| f.name == "_VERWRIT.TXT").unwrap();
        assert_eq!(ov.recoverability_state, "Overwritten");
        assert_eq!(ov.integrity_pct, 0);
        let ov_bytes = read_from_extent_blob(&dev, &ov.extent_blob, ov.size, 0, 67).unwrap();
        assert!(ov_bytes.iter().all(|&b| b == 0), "contaminated bytes leaked!");

        // PartialReallocated file: first 2048 bytes zeroed, last 1024 bytes intact ('Z')
        let part = res.files.iter().find(|f| f.name == "_ARTIAL.TXT").unwrap();
        assert_eq!(part.recoverability_state, "PartialReallocated");
        assert_eq!(part.integrity_pct, 33); // 2 of 6 clusters intact
        let p_bytes = read_from_extent_blob(&dev, &part.extent_blob, part.size, 0, 3072).unwrap();
        assert!(p_bytes[..2048].iter().all(|&b| b == 0));
        assert!(p_bytes[2048..].iter().all(|&b| b == b'Z'));

        // Deleted subdirectory recursion
        let nested = res.files.iter().find(|f| f.name == "_NSIDE.TXT").unwrap();
        assert!(nested.is_deleted);
        assert!(nested.path.contains("_LDDIR/_NSIDE.TXT"));
        assert_eq!(nested.recoverability_state, "Intact");
        assert!(nested.strings_preview.contains("recovered_nested"));

        // Cluster #100..#299 allocated in DiskAllocationMap; cluster #21 (deleted) unallocated!
        let c100_byte = (data_start_sec + 98) * 512;
        assert!(res.alloc_map.is_byte_allocated(c100_byte));
        let c21_byte = (data_start_sec + 19) * 512;
        assert!(!res.alloc_map.is_byte_allocated(c21_byte));
    }

    #[test]
    fn fat32_paged_table_exceeds_64mib_without_truncation() {
        // Virtual block device reporting a > 64 MiB FAT region without allocating 100 MB in RAM
        struct VirtualBigFatDev {
            info: ContainerInfo,
            fat_sec: u64,
            data_sec: u64,
            root_dir_sector_data: [u8; 512],
            file_data: Vec<u8>,
        }
        impl VirtualBlockDevice for VirtualBigFatDev {
            fn logical_size(&self) -> u64 {
                16u64 * 1024 * 1024 * 1024
            }
            fn container_info(&self) -> &ContainerInfo {
                &self.info
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
                buf.fill(0);
                // Put FAT cluster entry #17_000_000 (at FAT offset 68_000_000 > 64 MiB!) as EOC
                let fat_start = self.fat_sec * 512;
                let target_fat_off = fat_start + 17_000_000u64 * 4;
                let eoc = 0x0FFF_FFFFu32.to_le_bytes();
                for i in 0..4 {
                    let p = target_fat_off + i as u64;
                    if p >= offset && p < offset + buf.len() as u64 {
                        buf[(p - offset) as usize] = eoc[i];
                    }
                }
                let root_off = self.data_sec * 512;
                if offset == root_off {
                    let n = buf.len().min(512);
                    buf[..n].copy_from_slice(&self.root_dir_sector_data[..n]);
                }
                let file_off = (self.data_sec + (17_000_000 - 2)) * 512;
                if offset >= file_off && offset < file_off + self.file_data.len() as u64 {
                    let s = (offset - file_off) as usize;
                    let n = buf.len().min(self.file_data.len() - s);
                    buf[..n].copy_from_slice(&self.file_data[s..s + n]);
                }
                Ok(buf.len())
            }
        }

        let fat_sec = 32u64;
        let spf = 140_000u64; // > 70 MiB FAT1!
        let data_sec = fat_sec + spf;
        let mut root_sec = [0u8; 512];
        let payload = b"beyond-64mib-fat-table-cluster";
        write_sfn(&mut root_sec[0..32], b"HIGHCLUSTXT", 0x20, 17_000_000, payload.len() as u32, false);

        let dev = VirtualBigFatDev {
            info: ContainerInfo {
                format_name: "VIRTUAL".to_string(),
                logical_size: 16u64 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            fat_sec,
            data_sec,
            root_dir_sector_data: root_sec,
            file_data: payload.to_vec(),
        };
        let bpb = BpbMetrics {
            fs_kind: "FAT32".to_string(),
            dbr_sector: 0,
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            reserved_sectors: 32,
            num_fats: 1,
            sectors_per_fat: spf,
            root_entries: 0,
            root_cluster: 2,
            total_sectors: 1_000_000_000,
            fat1_sector: Some(fat_sec),
            fat2_sector: None,
            fdt_sector: Some(data_sec),
            data_start_sector: Some(data_sec),
            ..Default::default()
        };

        let files = scan_fat_with_recovery(&dev, &bpb, 0, &TimezoneConfig::default()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].strings_preview.contains("beyond-64mib-fat-table-cluster"));
    }
}
