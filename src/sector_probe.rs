//! 底层容器识别、扇区体检（0x1FE 签名检查）、备份 DBR 扫描（含 FAT32/NTFS 备份修复）、
//! MBR/EBR 扩展链、4Kn GPT 识别与 BPB 数学换算模块。
//! 严格遵守只读原则：所有容器句柄仅以只读方式打开，重定位仅在内存中更新虚拟偏移起点。

use crate::block_dev::{crc32_ieee, open_image_device, DeviceAsImageStream};
use crate::types::{
    BpbMetrics, CandidateDbr, ContainerInfo, ExtentKind, ExtentMap, KeyValuePair, PartitionInfo,
    SectorSegment, VolumeAnalysis,
};
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub const SECTOR_SIZE: u64 = 512;

/// 只读抽象镜像流接口：屏蔽 RAW/4Kn、Fixed/Dynamic/Differencing VHD、VHDX 与 E01/Ex01 容器差异
pub trait ImageStream: Send + Sync {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    fn logical_size(&self) -> u64;
    fn container_info(&self) -> &ContainerInfo;

    /// 可选稀疏区间映射，允许流式扫描器跳过已知零空洞，避免无效读盘。
    fn extent_map(&self) -> Option<&ExtentMap> {
        None
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.read_at(offset + done as u64, &mut buf[done..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "读取扇区时超出镜像逻辑边界",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// 针对任意分区/DBR 起点的只读 Seek+Read 切片适配器（供 ntfs crate 直接挂载读取）
pub struct PartitionSlice<'a> {
    stream: &'a dyn ImageStream,
    base_offset: u64,
    length: u64,
    cursor: u64,
}

impl<'a> PartitionSlice<'a> {
    pub fn new(stream: &'a dyn ImageStream, base_offset: u64, length: u64) -> Self {
        let max_len = stream.logical_size().saturating_sub(base_offset);
        Self {
            stream,
            base_offset,
            length: length.min(max_len),
            cursor: 0,
        }
    }
}

impl<'a> Read for PartitionSlice<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let avail = (self.length - self.cursor) as usize;
        let to_read = buf.len().min(avail);
        let n = self
            .stream
            .read_at(self.base_offset + self.cursor, &mut buf[..to_read])?;
        self.cursor += n as u64;
        Ok(n)
    }
}

impl<'a> Seek for PartitionSlice<'a> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next: i128 = match pos {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(d) => self.length as i128 + d as i128,
            SeekFrom::Current(d) => self.cursor as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "试图将只读分区游标定位到负偏移",
            ));
        }
        self.cursor = next as u64;
        Ok(self.cursor)
    }
}

/// 严格以只读方式识别并打开 RAW/4Kn、Fixed/Dynamic/Differencing VHD、VHDX 或 E01/Ex01 取证容器。
/// 底层通过 `block_dev::open_image_device` 挂载统一虚拟块设备。
pub fn open_image_stream(path: &Path) -> Result<Box<dyn ImageStream>, String> {
    let dev = open_image_device(path)?;
    Ok(Box::new(DeviceAsImageStream(dev)))
}

fn read_sector(stream: &dyn ImageStream, sector: u64) -> Option<[u8; 512]> {
    let offset = sector.checked_mul(SECTOR_SIZE)?;
    if offset + SECTOR_SIZE > stream.logical_size() {
        return None;
    }
    let mut buf = [0u8; 512];
    stream.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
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

fn has_ntfs_file_sig(stream: &dyn ImageStream, mft_start_sector: u64) -> bool {
    let Some(mft_byte_off) = mft_start_sector.checked_mul(SECTOR_SIZE) else {
        return false;
    };
    let mut mft_sig = [0u8; 4];
    stream.read_at(mft_byte_off, &mut mft_sig).ok() == Some(4) && &mft_sig == b"FILE"
}

fn has_fat32_fat1_sig(stream: &dyn ImageStream, fat1_sector: u64, media: u8) -> bool {
    let Some(byte_off) = fat1_sector.checked_mul(SECTOR_SIZE) else {
        return false;
    };
    let mut sig = [0u8; 4];
    if stream.read_at(byte_off, &mut sig).ok() != Some(4) {
        return false;
    }
    sig[0] == media && sig[1] == 0xFF && sig[2] == 0xFF && (sig[3] == 0x0F || sig[3] == 0xFF)
}

fn extract_fat_label_or_oem(sec: &[u8; 512], is_fat32: bool) -> String {
    let label_slice = if is_fat32 && sec[66] == 0x29 {
        &sec[71..82]
    } else if !is_fat32 && sec[38] == 0x29 {
        &sec[43..54]
    } else {
        &sec[3..11]
    };
    let s = String::from_utf8_lossy(label_slice).trim().to_string();
    if s.is_empty() || s.eq_ignore_ascii_case("NO NAME") {
        String::from_utf8_lossy(&sec[3..11]).trim().to_string()
    } else {
        s
    }
}

/// NTFS encodes record sizes as clusters (positive) or log2(bytes) (negative).
/// Bound allocations from on-disk BPB fields to 64 KiB, the maximum NTFS record size supported here.
pub(crate) fn ntfs_record_bytes(encoded: i8, cluster_bytes: u32) -> Option<u32> {
    let bytes = if encoded < 0 {
        1u32.checked_shl(u32::from(encoded.unsigned_abs()))?
    } else {
        u32::from(encoded as u8).checked_mul(cluster_bytes)?
    };
    (bytes.is_power_of_two() && (512..=65536).contains(&bytes)).then_some(bytes)
}

/// 依据 FAT/NTFS 引导扇区 BPB 参数精准核算各关键物理扇区号：
/// - 支持 FAT32 备份 DBR（如 #134 -> `volume_start_sector = 128`, `FAT1 = #2046`, `FDT = #8320`），同时保留独立 DBR（如 Format-2.vhd `#512`）语义；
/// - 支持 NTFS 卷尾备份 DBR（如 #505,983 -> `volume_start_sector = 409728`, `$MFT = #441813`）。
pub fn parse_bpb_at_sector(stream: &dyn ImageStream, dbr_sector: u64) -> Option<BpbMetrics> {
    let sec = read_sector(stream, dbr_sector)?;
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }

    let bytes_per_sector = u16_le(&sec[11..13]) as u32;
    let sectors_per_cluster = sec[13] as u32;
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() || sectors_per_cluster > 128
    {
        return None;
    }
    let sector_factor = (bytes_per_sector as u64) / SECTOR_SIZE;

    // 1. 尝试解析 NTFS DBR（OEM ID == "NTFS    "），含卷尾备份 DBR 溯源
    if &sec[3..11] == b"NTFS    " {
        let total_sectors = u64_le(&sec[40..48]);
        let mft_lcn = u64_le(&sec[48..56]);
        let mft_mirr_lcn = u64_le(&sec[56..64]);
        let raw_rec = sec[64] as i8;
        let mft_record_size = ntfs_record_bytes(raw_rec, sectors_per_cluster * bytes_per_sector)?;
        if total_sectors == 0 || mft_lcn == 0 {
            return None;
        }

        let mft_rel_sectors = mft_lcn
            .checked_mul(sectors_per_cluster as u64)?
            .checked_mul(sector_factor)?;
        let mirr_rel_sectors = mft_mirr_lcn
            .checked_mul(sectors_per_cluster as u64)?
            .checked_mul(sector_factor)?;

        let primary_mft = dbr_sector.checked_add(mft_rel_sectors)?;
        let (volume_start_sector, mft_start_sector, mft_mirr_start_sector) =
            if has_ntfs_file_sig(stream, primary_mft) {
                (
                    dbr_sector,
                    primary_mft,
                    dbr_sector.saturating_add(mirr_rel_sectors),
                )
            } else {
                // 可能是 NTFS 卷尾备份引导扇区（通常位于 volume_start + total_sectors 或 + total_sectors - 1）
                let scaled_total = total_sectors.checked_mul(sector_factor)?;
                let mut candidates = Vec::with_capacity(2);
                if let Some(c1) = dbr_sector.checked_sub(scaled_total) {
                    candidates.push(c1);
                }
                if let Some(c2) = dbr_sector.checked_sub(scaled_total.saturating_sub(sector_factor))
                {
                    if !candidates.contains(&c2) {
                        candidates.push(c2);
                    }
                }
                let mut matched = None;
                for cand_start in candidates {
                    let Some(cand_mft) = cand_start.checked_add(mft_rel_sectors) else {
                        continue;
                    };
                    if cand_mft < dbr_sector && has_ntfs_file_sig(stream, cand_mft) {
                        matched = Some((
                            cand_start,
                            cand_mft,
                            cand_start.saturating_add(mirr_rel_sectors),
                        ));
                        break;
                    }
                }
                matched?
            };

        return Some(BpbMetrics {
            fs_kind: "NTFS".to_string(),
            dbr_sector,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors: u16_le(&sec[14..16]) as u32,
            num_fats: 0,
            sectors_per_fat: 0,
            root_entries: 0,
            root_cluster: 0,
            total_sectors,
            fat1_sector: None,
            fat2_sector: None,
            fdt_sector: None,
            data_start_sector: None,
            mft_start_sector: Some(mft_start_sector),
            mft_mirr_start_sector: Some(mft_mirr_start_sector),
            mft_record_size: Some(mft_record_size),
            volume_start_sector,
            oem_or_label: "NTFS".to_string(),
        });
    }

    // 2. 尝试解析 FAT12 / FAT16 / FAT32 DBR
    if sec[0] != 0xEB && sec[0] != 0xE9 {
        return None;
    }
    let reserved_sectors = u16_le(&sec[14..16]) as u32;
    let num_fats = sec[16];
    let root_entries = u16_le(&sec[17..19]) as u32;
    let total_16 = u16_le(&sec[19..21]) as u64;
    let media = sec[21];
    let spf_16 = u16_le(&sec[22..24]) as u64;
    let total_32 = u32_le(&sec[32..36]) as u64;
    let spf_32 = u32_le(&sec[36..40]) as u64;
    let root_cluster = u32_le(&sec[44..48]);

    if reserved_sectors == 0 || !(1..=4).contains(&num_fats) {
        return None;
    }
    if !matches!(media, 0xF0 | 0xF8..=0xFF) {
        return None;
    }

    let total_sectors = if total_16 != 0 { total_16 } else { total_32 };
    let sectors_per_fat = if spf_16 != 0 { spf_16 } else { spf_32 };
    if total_sectors == 0 || sectors_per_fat == 0 {
        return None;
    }

    let root_dir_sectors =
        ((root_entries as u64) * 32 + (bytes_per_sector as u64 - 1)) / (bytes_per_sector as u64);
    let fat_total = (num_fats as u64) * sectors_per_fat;
    let min_meta = reserved_sectors as u64 + fat_total + root_dir_sectors;
    if total_sectors <= min_meta {
        return None;
    }

    let has_fat16_label = &sec[0x36..0x39] == b"FAT";
    let has_fat32_label = &sec[0x52..0x57] == b"FAT32";
    let has_ext_sig =
        sec[0x26] == 0x28 || sec[0x26] == 0x29 || sec[0x42] == 0x28 || sec[0x42] == 0x29;
    if !has_fat16_label && !has_fat32_label && !has_ext_sig {
        return None;
    }

    let data_clusters = (total_sectors - min_meta) / (sectors_per_cluster as u64);
    let fs_kind = if spf_16 == 0 || root_entries == 0 {
        "FAT32".to_string()
    } else if data_clusters < 4085 {
        "FAT12".to_string()
    } else {
        "FAT16".to_string()
    };

    // FAT32 备份 DBR 检测（如 #134 = #128 + 6）：依据 BPB_BkBootSec 与 BPB_HiddSec / FAT1 签名溯源真实卷起点
    let mut volume_start_sector = dbr_sector;
    if fs_kind == "FAT32" {
        let bk_boot_sec = u16_le(&sec[50..52]) as u64;
        let hidd_sec = u32_le(&sec[28..32]) as u64;
        if bk_boot_sec > 0 && dbr_sector >= bk_boot_sec * sector_factor {
            let cand_vol = dbr_sector - bk_boot_sec * sector_factor;
            let dbr_fat1 = dbr_sector + (reserved_sectors as u64) * sector_factor;
            let cand_fat1 = cand_vol + (reserved_sectors as u64) * sector_factor;
            let dbr_has_fat1 = has_fat32_fat1_sig(stream, dbr_fat1, media);
            let cand_has_fat1 = has_fat32_fat1_sig(stream, cand_fat1, media);
            let hidd_matches = cand_vol == hidd_sec * sector_factor
                || (sector_factor > 1 && cand_vol == hidd_sec);
            if (cand_has_fat1 && !dbr_has_fat1) || (hidd_matches && !dbr_has_fat1) {
                volume_start_sector = cand_vol;
            }
        }
    }

    let fat1_sector = volume_start_sector + (reserved_sectors as u64) * sector_factor;
    let fat2_sector = if num_fats >= 2 {
        fat1_sector + sectors_per_fat * sector_factor
    } else {
        fat1_sector
    };
    if fat1_sector * SECTOR_SIZE >= stream.logical_size() {
        return None;
    }

    let fat_total_512 = fat_total * sector_factor;
    let (fdt_sector, data_start_sector) = if fs_kind == "FAT32" {
        let data_start =
            volume_start_sector + (reserved_sectors as u64) * sector_factor + fat_total_512;
        let rc = if root_cluster >= 2 { root_cluster } else { 2 };
        let fdt = data_start + ((rc - 2) as u64) * (sectors_per_cluster as u64) * sector_factor;
        (fdt, data_start)
    } else {
        let fdt = volume_start_sector + (reserved_sectors as u64) * sector_factor + fat_total_512;
        let data_start = fdt + root_dir_sectors * sector_factor;
        (fdt, data_start)
    };

    let oem_or_label = extract_fat_label_or_oem(&sec, fs_kind == "FAT32");

    Some(BpbMetrics {
        fs_kind,
        dbr_sector,
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        num_fats,
        sectors_per_fat,
        root_entries,
        root_cluster,
        total_sectors,
        fat1_sector: Some(fat1_sector),
        fat2_sector: Some(fat2_sector),
        fdt_sector: Some(fdt_sector),
        data_start_sector: Some(data_start_sector),
        mft_start_sector: None,
        mft_mirr_start_sector: None,
        mft_record_size: None,
        volume_start_sector,
        oem_or_label,
    })
}

fn mbr_type_desc(part_type: u8) -> String {
    match part_type {
        0x01 => "FAT12".to_string(),
        0x04 | 0x06 | 0x0E => "FAT16".to_string(),
        0x07 => "NTFS / exFAT".to_string(),
        0x0B | 0x0C => "FAT32".to_string(),
        0x27 => "Windows 恢复环境 (WinRE / NTFS)".to_string(),
        0x83 => "Linux / EXT4".to_string(),
        0xEE => "GPT 保护分区".to_string(),
        other => format!("MBR 类型 0x{other:02X}"),
    }
}

fn is_extended_mbr_type(part_type: u8) -> bool {
    matches!(part_type, 0x05 | 0x0F | 0x85)
}

fn probe_zfs_vdev_label(stream: &dyn ImageStream, start_sector: u64) -> Option<crate::fs::zfs::ZfsPoolSummary> {
    crate::fs::zfs::probe_zfs_pool_summary(stream, start_sector)
}

fn detect_special_partition_kind(stream: &dyn ImageStream, start_sector: u64) -> Option<&'static str> {
    let base = start_sector.saturating_mul(SECTOR_SIZE);
    let mut head = [0u8; 2048];
    let n = stream.read_at(base, &mut head).ok()?;
    if n >= 11 && &head[3..11] == b"-FVE-FS-" {
        return Some("BitLocker 加密卷");
    }
    if n >= 6 && &head[0..6] == b"LUKS\xba\xbe" {
        return Some("LUKS 加密卷");
    }
    // LVM2 PV label can sit in sector 0..=3 at offset +24 (commonly sector 1 + 0x18 = 0x218)
    for sec_off in [0usize, 512, 1024, 1536] {
        if sec_off + 32 <= n
            && &head[sec_off..sec_off + 8] == b"LABELONE"
            && &head[sec_off + 24..sec_off + 32] == b"LVM2 001"
        {
            return Some("LVM2 物理卷 (PV)");
        }
    }
    if probe_zfs_vdev_label(stream, start_sector).is_some() {
        return Some("ZFS 存储池成员卷");
    }
    None
}

fn parse_mbr_partitions(stream: &dyn ImageStream, sector0: &[u8; 512]) -> Vec<PartitionInfo> {
    let sig_valid = sector0[510] == 0x55 && sector0[511] == 0xAA;
    let total_sectors = stream.logical_size() / SECTOR_SIZE;
    let mut parts = Vec::new();

    if !sig_valid {
        // When 0x55AA is wiped, reject if any non-zero partition entry has an invalid boot flag
        for idx in 0..4 {
            let off = 0x1BE + idx * 16;
            let entry = &sector0[off..off + 16];
            if entry.iter().any(|&b| b != 0) && entry[0] != 0x00 && entry[0] != 0x80 {
                return Vec::new();
            }
        }
    }

    for idx in 0..4 {
        let off = 0x1BE + idx * 16;
        let boot_flag = sector0[off];
        let part_type = sector0[off + 4];
        let start_lba = u32_le(&sector0[off + 8..off + 12]) as u64;
        let count = u32_le(&sector0[off + 12..off + 16]) as u64;
        if part_type == 0 || start_lba == 0 || count == 0 {
            continue;
        }
        if boot_flag != 0x00 && boot_flag != 0x80 {
            continue;
        }
        if start_lba >= total_sectors {
            continue;
        }
        if !sig_valid {
            // Require plausible non-overlapping bounds when MBR signature is wiped
            let end_lba = start_lba.saturating_add(count).min(total_sectors);
            let overlaps = parts.iter().any(|p: &PartitionInfo| {
                let p_end = p.start_sector.saturating_add(p.sector_count);
                start_lba < p_end && p.start_sector < end_lba
            });
            if overlaps {
                continue;
            }
        }

        if is_extended_mbr_type(part_type) {
            // Walk EBR extended partition chain safely with cycle detection
            let ext_base = start_lba;
            let mut cur_ebr = ext_base;
            let mut visited = HashSet::new();
            for _ in 0..128 {
                if !visited.insert(cur_ebr) || cur_ebr >= total_sectors {
                    break;
                }
                let Some(ebr) = read_sector(stream, cur_ebr) else {
                    break;
                };
                if ebr[510] != 0x55 || ebr[511] != 0xAA {
                    break;
                }
                // Entry 0: logical partition relative to cur_ebr
                let l_type = ebr[0x1BE + 4];
                let l_rel_start = u32_le(&ebr[0x1BE + 8..0x1BE + 12]) as u64;
                let l_count = u32_le(&ebr[0x1BE + 12..0x1BE + 16]) as u64;
                if l_type != 0 && l_rel_start > 0 && l_count > 0 {
                    let abs_start = cur_ebr.saturating_add(l_rel_start);
                    if abs_start < total_sectors {
                        parts.push(PartitionInfo {
                            index: parts.len() + 1,
                            start_sector: abs_start,
                            sector_count: l_count.min(total_sectors - abs_start),
                            type_desc: format!("逻辑分区 ({})", mbr_type_desc(l_type)),
                            bootable: ebr[0x1BE] == 0x80,
                        });
                    }
                }
                // Entry 1: link to next EBR relative to ext_base
                let n_type = ebr[0x1CE + 4];
                let n_rel_start = u32_le(&ebr[0x1CE + 8..0x1CE + 12]) as u64;
                let n_count = u32_le(&ebr[0x1CE + 12..0x1CE + 16]) as u64;
                if !is_extended_mbr_type(n_type) || n_rel_start == 0 || n_count == 0 {
                    break;
                }
                cur_ebr = ext_base.saturating_add(n_rel_start);
            }
            continue;
        }

        parts.push(PartitionInfo {
            index: parts.len() + 1,
            start_sector: start_lba,
            sector_count: count.min(total_sectors - start_lba),
            type_desc: mbr_type_desc(part_type),
            bootable: boot_flag == 0x80,
        });
    }

    if !sig_valid && !parts.is_empty() {
        // Confirm at least one recovered MBR partition entry maps to real on-disk filesystem or volume metadata
        let has_real_target = parts.iter().any(|p| {
            probe_volume_geometry(stream, p.start_sector).is_some()
                || detect_special_partition_kind(stream, p.start_sector).is_some()
        });
        if !has_real_target {
            return Vec::new();
        }
    }
    parts
}

fn check_gpt_header_at(stream: &dyn ImageStream, byte_off: u64) -> Option<([u8; 512], bool)> {
    if byte_off + 512 > stream.logical_size() {
        return None;
    }
    let mut hdr = [0u8; 512];
    stream.read_exact_at(byte_off, &mut hdr).ok()?;
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let header_size = u32_le(&hdr[12..16]) as usize;
    let stored_crc = u32_le(&hdr[16..20]);
    let crc_valid = if (92..=512).contains(&header_size) && stored_crc != 0 {
        let mut check = hdr[..header_size].to_vec();
        check[16..20].fill(0);
        crc32_ieee(&check) == stored_crc
    } else {
        stored_crc == 0
    };
    Some((hdr, crc_valid))
}

fn gpt_type_desc(guid: &[u8]) -> String {
    // Little-endian GPT Partition Type GUIDs
    const EFI_SYSTEM: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];
    const MS_BASIC_DATA: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    const LINUX_FS: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    const OPENZFS_MEMBER: [u8; 16] = [
        0xC3, 0x8C, 0x89, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73, 0x66,
        0x31,
    ];
    const FREEBSD_ZFS: [u8; 16] = [
        0xBA, 0x7C, 0x6E, 0x51, 0xCF, 0x6E, 0xD6, 0x11, 0x8F, 0xF8, 0x00, 0x02, 0x2D, 0x09, 0x71,
        0x2B,
    ];
    const LINUX_LVM: [u8; 16] = [
        0x79, 0xD3, 0xD6, 0xE6, 0x07, 0xF5, 0xC2, 0x44, 0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9,
        0x28,
    ];
    const LINUX_SWAP: [u8; 16] = [
        0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F,
        0x4F,
    ];
    if guid == EFI_SYSTEM {
        "EFI 系统分区".to_string()
    } else if guid == MS_BASIC_DATA {
        "GPT 基本数据分区".to_string()
    } else if guid == LINUX_FS {
        "GPT Linux 分区".to_string()
    } else if guid == OPENZFS_MEMBER {
        "ZFS 存储池成员分区".to_string()
    } else if guid == FREEBSD_ZFS {
        "FreeBSD ZFS 分区".to_string()
    } else if guid == LINUX_LVM {
        "GPT Linux LVM 分区".to_string()
    } else if guid == LINUX_SWAP {
        "Linux Swap 分区".to_string()
    } else {
        "GPT 分区".to_string()
    }
}

fn parse_gpt_partitions(stream: &dyn ImageStream) -> Vec<PartitionInfo> {
    let mut probe_offsets: Vec<(u64, u64)> = if stream.container_info().logical_sector_size == 4096
    {
        vec![(4096, 4096), (512, 512)]
    } else {
        vec![(512, 512), (4096, 4096)]
    };

    let mut chosen: Option<([u8; 512], u64)> = None;
    for (off, sec_sz) in probe_offsets.drain(..) {
        if let Some((hdr, crc_ok)) = check_gpt_header_at(stream, off) {
            if crc_ok {
                chosen = Some((hdr, sec_sz));
                break;
            }
            if chosen.is_none() {
                chosen = Some((hdr, sec_sz));
            }
        }
    }

    let Some((hdr, gpt_sec_size)) = chosen else {
        return Vec::new();
    };
    let part_lba = u64_le(&hdr[72..80]);
    let num_entries = u32_le(&hdr[80..84]).min(128) as usize;
    let entry_size = u32_le(&hdr[84..88]) as usize;
    if !(128..=512).contains(&entry_size) || num_entries == 0 {
        return Vec::new();
    }

    let Some(table_off) = part_lba.checked_mul(gpt_sec_size) else {
        return Vec::new();
    };
    let mut table = vec![0u8; num_entries * entry_size];
    if stream.read_at(table_off, &mut table).is_err() {
        return Vec::new();
    }

    let scale = gpt_sec_size / SECTOR_SIZE;
    let total_512_sectors = stream.logical_size() / SECTOR_SIZE;
    let mut parts = Vec::new();
    for i in 0..num_entries {
        let e = &table[i * entry_size..(i + 1) * entry_size];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64_le(&e[32..40]);
        let last_lba = u64_le(&e[40..48]);
        if first_lba == 0 || last_lba < first_lba {
            continue;
        }
        let start_sector = first_lba.saturating_mul(scale);
        let sector_count = (last_lba - first_lba + 1).saturating_mul(scale);
        if start_sector >= total_512_sectors {
            continue;
        }
        parts.push(PartitionInfo {
            index: parts.len() + 1,
            start_sector,
            sector_count: sector_count.min(total_512_sectors - start_sector),
            type_desc: gpt_type_desc(&e[0..16]),
            bootable: false,
        });
    }
    parts
}

fn scan_allocated_range_for_dbrs(
    stream: &dyn ImageStream,
    range_start: u64,
    range_end: u64,
    buf: &mut [u8],
    found: &mut BTreeMap<u64, BpbMetrics>,
) {
    let aligned_start = ((range_start + SECTOR_SIZE - 1) / SECTOR_SIZE) * SECTOR_SIZE;
    let aligned_end = (range_end / SECTOR_SIZE) * SECTOR_SIZE;
    if aligned_end <= aligned_start {
        return;
    }

    let mut cur = aligned_start;
    while cur < aligned_end {
        let remain = (aligned_end - cur) as usize;
        let to_read = remain.min(buf.len());
        let to_read_aligned = to_read - (to_read % SECTOR_SIZE as usize);
        if to_read_aligned == 0 {
            break;
        }
        let Ok(n) = stream.read_at(cur, &mut buf[..to_read_aligned]) else {
            break;
        };
        let sectors_read = n / (SECTOR_SIZE as usize);
        if sectors_read == 0 {
            break;
        }
        let base_sec = cur / SECTOR_SIZE;
        for i in 0..sectors_read {
            let s = &buf[i * 512..(i + 1) * 512];
            if s[510] == 0x55 && s[511] == 0xAA {
                if &s[3..11] == b"NTFS    " || s[0] == 0xEB || s[0] == 0xE9 {
                    let candidate_sec = base_sec + i as u64;
                    if let Some(bpb) = parse_bpb_at_sector(stream, candidate_sec) {
                        found.insert(candidate_sec, bpb);
                    }
                }
            }
        }
        cur += (sectors_read as u64) * SECTOR_SIZE;
    }
}

/// 按 `offset % 512 == 510` 流式扫描镜像中的有效 `55 AA` 引导扇区（DBR）候选集合。
/// 若底层设备暴露 `ExtentMap`，自动跳过全部 `ExtentKind::Zero` 稀疏空洞，避免无效读盘。
pub fn scan_candidate_dbrs(
    stream: &dyn ImageStream,
    primary_hint: Option<u64>,
) -> Vec<CandidateDbr> {
    const SCAN_CHUNK: usize = 4 * 1024 * 1024;
    let logical_size = stream.logical_size();
    let mut found: BTreeMap<u64, BpbMetrics> = BTreeMap::new();
    let mut buf = vec![0u8; SCAN_CHUNK];

    if let Some(ext_map) = stream.extent_map() {
        let mut merged_span: Option<(u64, u64)> = None;
        for entry in ext_map.iter_allocated() {
            if entry.kind == ExtentKind::Zero || entry.len == 0 {
                continue;
            }
            let s = entry.logical_offset;
            let e = entry.logical_offset.saturating_add(entry.len).min(logical_size);
            if let Some((ms, me)) = merged_span {
                if s <= me {
                    merged_span = Some((ms, me.max(e)));
                    continue;
                }
                scan_allocated_range_for_dbrs(stream, ms, me, &mut buf, &mut found);
            }
            merged_span = Some((s, e));
        }
        if let Some((ms, me)) = merged_span {
            scan_allocated_range_for_dbrs(stream, ms, me, &mut buf, &mut found);
        }
    } else {
        scan_allocated_range_for_dbrs(stream, 0, logical_size, &mut buf, &mut found);
    }

    found
        .into_iter()
        .map(|(sec, bpb)| {
            let is_primary = primary_hint == Some(sec);
            let role = if is_primary {
                "主引导扇区"
            } else {
                "备份/候选 DBR"
            };
            CandidateDbr {
                sector: sec,
                label: format!("#{sec} · {} ({role})", bpb.fs_kind),
                fs_kind: bpb.fs_kind,
                is_primary_active: is_primary,
            }
        })
        .collect()
}

/// 根据当前激活的 BPB 生成水平扇区分布条与按文件系统裁剪的双列键值参数
pub fn build_structure_presentation(
    container: &ContainerInfo,
    bpb: &BpbMetrics,
) -> (Vec<SectorSegment>, Vec<KeyValuePair>) {
    let mut segments = Vec::new();
    let mut params = Vec::new();
    let vol_start = bpb.volume_start_sector;

    if bpb.fs_kind == "NTFS" {
        if vol_start > 0 {
            segments.push(SectorSegment {
                name: "MBR/保留".to_string(),
                start_sector: 0,
                sector_count: vol_start,
                color_hex: "#DBEAFE".to_string(),
                border_color_hex: "#93C5FD".to_string(),
            });
        }
        let mft_sec = bpb.mft_start_sector.unwrap_or(vol_start + 8);
        segments.push(SectorSegment {
            name: "NTFS DBR".to_string(),
            start_sector: vol_start,
            sector_count: (mft_sec.saturating_sub(vol_start)).max(1),
            color_hex: "#DBEAFE".to_string(),
            border_color_hex: "#93C5FD".to_string(),
        });
        let mft_span = ((bpb.sectors_per_cluster as u64) * 16).max(64);
        segments.push(SectorSegment {
            name: "$MFT".to_string(),
            start_sector: mft_sec,
            sector_count: mft_span,
            color_hex: "#FEF3C7".to_string(),
            border_color_hex: "#FCD34D".to_string(),
        });
        let used_end = mft_sec + mft_span;
        let rem = vol_start
            .saturating_add(bpb.total_sectors)
            .saturating_sub(used_end)
            .max(1);
        segments.push(SectorSegment {
            name: "数据区".to_string(),
            start_sector: used_end,
            sector_count: rem,
            color_hex: "#F1F5F9".to_string(),
            border_color_hex: "#CBD5E1".to_string(),
        });

        let cluster_bytes = bpb.bytes_per_sector * bpb.sectors_per_cluster;
        params.push(KeyValuePair {
            key: "文件系统".to_string(),
            value: "NTFS".to_string(),
        });
        params.push(KeyValuePair {
            key: "DBR 起始扇区".to_string(),
            value: format!("#{}", bpb.dbr_sector),
        });
        if vol_start != bpb.dbr_sector {
            params.push(KeyValuePair {
                key: "卷真实起始扇区".to_string(),
                value: format!("#{vol_start} (备份 DBR 溯源)"),
            });
        }
        params.push(KeyValuePair {
            key: "每扇区字节数".to_string(),
            value: format!("{} B", bpb.bytes_per_sector),
        });
        params.push(KeyValuePair {
            key: "簇大小".to_string(),
            value: format!("{} B ({} 扇区)", cluster_bytes, bpb.sectors_per_cluster),
        });
        if let Some(mft) = bpb.mft_start_sector {
            params.push(KeyValuePair {
                key: "$MFT 起始扇区".to_string(),
                value: format!("#{mft}"),
            });
        }
        if let Some(mirr) = bpb.mft_mirr_start_sector {
            params.push(KeyValuePair {
                key: "$MFTMirr 起始扇区".to_string(),
                value: format!("#{mirr}"),
            });
        }
    } else if bpb.fs_kind == "EXT4" {
        segments.push(SectorSegment { name: "EXT4 卷".into(), start_sector: vol_start,
            sector_count:bpb.total_sectors, color_hex:"#DBEAFE".into(),border_color_hex:"#93C5FD".into() });
        params.push(KeyValuePair {key:"文件系统".into(),value:"EXT4".into()});
        params.push(KeyValuePair {key:"块大小".into(),value:format!("{} B", bpb.sectors_per_cluster * bpb.bytes_per_sector)});
    } else if matches!(bpb.fs_kind.as_str(), "SquashFS" | "CramFS" | "RomFS") {
        segments.push(SectorSegment {
            name: format!("{} 卷", bpb.fs_kind),
            start_sector: vol_start,
            sector_count: bpb.total_sectors.max(1),
            color_hex: "#EDE9FE".to_string(),
            border_color_hex: "#C4B5FD".to_string(),
        });
        params.push(KeyValuePair {
            key: "文件系统".to_string(),
            value: bpb.fs_kind.clone(),
        });
        if !bpb.oem_or_label.is_empty() {
            params.push(KeyValuePair {
                key: "卷标/压缩信息".to_string(),
                value: bpb.oem_or_label.clone(),
            });
        }
    } else {
        if vol_start > 0 {
            segments.push(SectorSegment {
                name: "MBR".to_string(),
                start_sector: 0,
                sector_count: vol_start,
                color_hex: "#DBEAFE".to_string(),
                border_color_hex: "#93C5FD".to_string(),
            });
        }
        if bpb.reserved_sectors > 0 {
            segments.push(SectorSegment {
                name: "保留区/DBR".to_string(),
                start_sector: vol_start,
                sector_count: bpb.reserved_sectors as u64,
                color_hex: "#DBEAFE".to_string(),
                border_color_hex: "#93C5FD".to_string(),
            });
        }
        if let Some(f1) = bpb.fat1_sector {
            segments.push(SectorSegment {
                name: "FAT1".to_string(),
                start_sector: f1,
                sector_count: bpb.sectors_per_fat,
                color_hex: "#DFF5F2".to_string(),
                border_color_hex: "#99F6E4".to_string(),
            });
        }
        if bpb.num_fats >= 2 {
            if let Some(f2) = bpb.fat2_sector {
                segments.push(SectorSegment {
                    name: "FAT2".to_string(),
                    start_sector: f2,
                    sector_count: bpb.sectors_per_fat,
                    color_hex: "#DFF5F2".to_string(),
                    border_color_hex: "#99F6E4".to_string(),
                });
            }
        }
        let fdt_sec = bpb.fdt_sector.unwrap_or(vol_start);
        let data_sec = bpb.data_start_sector.unwrap_or(fdt_sec);
        let fdt_span = if bpb.fs_kind == "FAT32" {
            bpb.sectors_per_cluster as u64
        } else {
            data_sec.saturating_sub(fdt_sec).max(1)
        };
        segments.push(SectorSegment {
            name: "FDT 根目录".to_string(),
            start_sector: fdt_sec,
            sector_count: fdt_span,
            color_hex: "#FEF3C7".to_string(),
            border_color_hex: "#FCD34D".to_string(),
        });
        let data_rem = vol_start
            .saturating_add(bpb.total_sectors)
            .saturating_sub(data_sec)
            .max(1);
        segments.push(SectorSegment {
            name: "数据簇区".to_string(),
            start_sector: data_sec,
            sector_count: data_rem,
            color_hex: "#F1F5F9".to_string(),
            border_color_hex: "#CBD5E1".to_string(),
        });

        params.push(KeyValuePair {
            key: "文件系统".to_string(),
            value: bpb.fs_kind.clone(),
        });
        params.push(KeyValuePair {
            key: "DBR 起始扇区".to_string(),
            value: format!("#{}", bpb.dbr_sector),
        });
        if vol_start != bpb.dbr_sector {
            params.push(KeyValuePair {
                key: "卷真实起始扇区".to_string(),
                value: format!("#{vol_start} (备份 DBR 溯源)"),
            });
        }
        params.push(KeyValuePair {
            key: "每扇区字节数".to_string(),
            value: format!("{} B", bpb.bytes_per_sector),
        });
        params.push(KeyValuePair {
            key: "每簇扇区数".to_string(),
            value: format!(
                "{} ({} B)",
                bpb.sectors_per_cluster,
                bpb.bytes_per_sector * bpb.sectors_per_cluster
            ),
        });
        params.push(KeyValuePair {
            key: "保留扇区数".to_string(),
            value: bpb.reserved_sectors.to_string(),
        });
        params.push(KeyValuePair {
            key: "FAT1 起始扇区".to_string(),
            value: format!("#{}", bpb.fat1_sector.unwrap_or(0)),
        });
        params.push(KeyValuePair {
            key: "FAT2 起始扇区".to_string(),
            value: if bpb.num_fats >= 2 {
                format!("#{}", bpb.fat2_sector.unwrap_or(0))
            } else {
                "无（单 FAT）".to_string()
            },
        });
        params.push(KeyValuePair {
            key: "FDT 根目录扇区".to_string(),
            value: format!("#{}", bpb.fdt_sector.unwrap_or(0)),
        });
        params.push(KeyValuePair {
            key: "数据区首扇区".to_string(),
            value: format!("#{}", bpb.data_start_sector.unwrap_or(0)),
        });
    }

    if let Some(valid) = container.vhd_checksum_valid {
        params.push(KeyValuePair {
            key: "VHD Footer 校验".to_string(),
            value: if valid { "通过" } else { "校验和不匹配" }.to_string(),
        });
    }
    if let Some(ts) = &container.vhd_creation_timestamp {
        params.push(KeyValuePair {
            key: "VHD 创建时间".to_string(),
            value: ts.clone(),
        });
    }
    if let Some(app) = &container.vhd_creator_app {
        params.push(KeyValuePair {
            key: "VHD 创建程序".to_string(),
            value: app.clone(),
        });
    }
    if container.vhdx_log_replayed_pages > 0 {
        params.push(KeyValuePair {
            key: "VHDX 只读日志回放".to_string(),
            value: format!("{} 页 (内存叠层)", container.vhdx_log_replayed_pages),
        });
    }
    if let Some(evf) = &container.e01_evf_signature {
        params.push(KeyValuePair {
            key: "E01 EVF 头签名".to_string(),
            value: evf.clone(),
        });
    }
    if let Some(md5_st) = &container.e01_md5_status_text {
        params.push(KeyValuePair {
            key: "E01 采集 MD5 校验".to_string(),
            value: md5_st.clone(),
        });
    }

    (segments, params)
}

fn is_fat32_fat_header(sec: &[u8]) -> bool {
    if sec.len() < 12 {
        return false;
    }
    let e2 = u32_le(&sec[8..12]) & 0x0FFF_FFFF;
    matches!(sec[0], 0xF0 | 0xF8)
        && sec[1] == 0xFF
        && sec[2] == 0xFF
        && sec[3] == 0x0F
        && sec[4] == 0xFF
        && sec[5] == 0xFF
        && sec[6] == 0xFF
        && (sec[7] & 0x0F) == 0x0F
        && e2 >= 3
        && e2 != 0x0FFF_FFF7
}

fn is_valid_fat_dir_sector(sec: &[u8], max_file_bytes: u64) -> bool {
    if sec.len() < 32 {
        return false;
    }
    let mut valid_83 = 0usize;
    let slots = (sec.len() / 32).min(16);
    for i in 0..slots {
        let slot = &sec[i * 32..(i + 1) * 32];
        if slot[0] == 0x00 {
            break;
        }
        let attr = slot[11];
        if attr == 0x0F {
            if slot[12] != 0x00 || slot[26] != 0x00 || slot[27] != 0x00 {
                return false;
            }
            if slot[0] != 0xE5 && !(1..=31).contains(&(slot[0] & 0x3F)) {
                return false;
            }
            continue;
        }
        if (attr & 0xC0) != 0 {
            return false;
        }
        let name_check_slice = if slot[0] == 0xE5 {
            &slot[1..11]
        } else {
            if slot[0] < 0x20 && slot[0] != 0x05 {
                return false;
            }
            &slot[1..11]
        };
        if name_check_slice.iter().any(|&b| b < 0x20) {
            return false;
        }
        if slot[1..11].iter().all(|&b| b == b' ') && slot[0] == b' ' {
            return false;
        }
        let fsize = u32_le(&slot[28..32]) as u64;
        if (attr & 0x18) != 0 && fsize != 0 {
            return false;
        }
        if fsize > max_file_bytes {
            return false;
        }
        let wrt_date = u16_le(&slot[24..26]);
        if wrt_date != 0 {
            let month = (wrt_date >> 5) & 0x0F;
            let day = wrt_date & 0x1F;
            if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
                return false;
            }
        }
        valid_83 += 1;
    }
    valid_83 >= 1
}

fn trace_fat32_chain_len(fat1_prefix: &[u8], start_cluster: u32) -> u64 {
    let mut cur = start_cluster;
    let mut len = 0u64;
    while cur >= 2 && len < 256 {
        let off = (cur as usize).saturating_mul(4);
        if off + 4 > fat1_prefix.len() {
            return len;
        }
        let next = u32_le(&fat1_prefix[off..off + 4]) & 0x0FFF_FFFF;
        if next == 0 {
            return 0;
        }
        len += 1;
        if next >= 0x0FFF_FFF8 || next == 0x0FFF_FFF7 {
            break;
        }
        if next == cur {
            break;
        }
        cur = next;
    }
    len
}

fn infer_orphan_fat32_spc(
    stream: &dyn ImageStream,
    fat1_sector: u64,
    spf: u64,
    fdt_sector: u64,
    fdt_sec: &[u8; 512],
    logical_sectors: u64,
) -> u32 {
    struct ProbeItem {
        first_cluster: u32,
        is_dir: bool,
        file_size: u64,
        ext: String,
    }
    let mut items = Vec::new();
    for i in 0..16 {
        let slot = &fdt_sec[i * 32..(i + 1) * 32];
        if slot[0] == 0x00 {
            break;
        }
        if slot[11] == 0x0F || (slot[11] & 0x08) != 0 {
            continue;
        }
        let clus_hi = u16_le(&slot[20..22]) as u32;
        let clus_lo = u16_le(&slot[26..28]) as u32;
        let first_cluster = (clus_hi << 16) | clus_lo;
        if first_cluster < 2 {
            continue;
        }
        let is_dir = (slot[11] & 0x10) != 0;
        let file_size = u32_le(&slot[28..32]) as u64;
        let ext = String::from_utf8_lossy(&slot[8..11])
            .trim()
            .to_ascii_lowercase();
        items.push(ProbeItem {
            first_cluster,
            is_dir,
            file_size,
            ext,
        });
        if items.len() >= 12 {
            break;
        }
    }

    let prefix_sectors = spf.min(64) as usize;
    let mut fat1_prefix = vec![0u8; prefix_sectors * 512];
    if let Some(fat1_off) = fat1_sector.checked_mul(SECTOR_SIZE) {
        let _ = stream.read_at(fat1_off, &mut fat1_prefix);
    }

    let mut best_spc = 8u32;
    let mut best_score = i64::MIN;
    let avail_data_sectors = logical_sectors.saturating_sub(fdt_sector);
    let max_clus_from_fdt_items = items
        .iter()
        .map(|it| it.first_cluster as u64)
        .max()
        .unwrap_or(2);

    for spc in [8u32, 4, 16, 2, 32, 1, 64] {
        let max_fit_clusters = avail_data_sectors / (spc as u64);
        if max_fit_clusters == 0 || max_clus_from_fdt_items.saturating_sub(1) > max_fit_clusters {
            continue;
        }
        let mut score = 0i64;
        let cluster_bytes = (spc as u64) * SECTOR_SIZE;
        for it in &items {
            if !it.is_dir && it.file_size > 0 {
                let chain = trace_fat32_chain_len(&fat1_prefix, it.first_cluster);
                if chain > 0 && chain < 256 {
                    let min_b = (chain - 1) * cluster_bytes;
                    let max_b = chain * cluster_bytes;
                    if it.file_size > min_b && it.file_size <= max_b {
                        score += 40;
                    } else if it.file_size > max_b {
                        score -= 20;
                    }
                }
            }
            let target_sec = fdt_sector + ((it.first_cluster as u64) - 2) * (spc as u64);
            if let Some(tsec) = read_sector(stream, target_sec) {
                if it.is_dir {
                    let dot_clus = ((u16_le(&tsec[20..22]) as u32) << 16)
                        | (u16_le(&tsec[26..28]) as u32);
                    if &tsec[0..11] == b".          "
                        && (tsec[11] & 0x10) != 0
                        && dot_clus == it.first_cluster
                    {
                        score += 200;
                    }
                    if &tsec[32..43] == b"..         " && (tsec[43] & 0x10) != 0 {
                        score += 100;
                    }
                } else if it.file_size > 0 {
                    let kind = crate::fs::detect_magic_kind(&tsec);
                    let matched = matches!(
                        (it.ext.as_str(), kind),
                        ("jpg" | "jpeg", crate::fs::MagicKind::Jpeg)
                            | ("png", crate::fs::MagicKind::Png)
                            | ("gif", crate::fs::MagicKind::Gif)
                            | ("bmp", crate::fs::MagicKind::Bmp)
                            | ("pdf", crate::fs::MagicKind::Pdf)
                            | ("doc" | "xls" | "ppt" | "tmp", crate::fs::MagicKind::Ole2)
                            | (
                                "docx" | "xlsx" | "pptx" | "zip",
                                crate::fs::MagicKind::ZipOrOoxml
                            )
                            | ("rar", crate::fs::MagicKind::Rar)
                            | ("7z", crate::fs::MagicKind::SevenZip)
                            | ("gz" | "tgz", crate::fs::MagicKind::Gzip)
                            | ("exe" | "dll", crate::fs::MagicKind::PeExecutable)
                            | ("sqlite" | "db", crate::fs::MagicKind::Sqlite)
                    );
                    if matched {
                        score += 80;
                    } else if kind != crate::fs::MagicKind::Unknown {
                        score += 15;
                    }
                }
            }
        }
        if score > best_score {
            best_score = score;
            best_spc = spc;
        }
    }
    best_spc
}

/// 当原始与备份 DBR 均被格式化破坏时，依据残留孤儿 FAT32 表头（`F8 FF FF 0F`）定位配对 FAT1/FAT2 与 FDT 并重建虚拟 BPB。
pub fn probe_orphan_fat32_at_fat1(stream: &dyn ImageStream, fat1_sector: u64) -> Option<BpbMetrics> {
    let fat1_sec = read_sector(stream, fat1_sector)?;
    if !is_fat32_fat_header(&fat1_sec) {
        return None;
    }
    let logical_size = stream.logical_size();
    let logical_sectors = logical_size / SECTOR_SIZE;
    const MAX_SPF: u64 = 131_072;
    const CHUNK_SECTORS: usize = 2048;

    let search_end_sec = (fat1_sector + MAX_SPF).min(logical_sectors);
    let mut chunk_buf = vec![0u8; CHUNK_SECTORS * 512];
    let mut cur_sec = fat1_sector + 1;

    while cur_sec < search_end_sec {
        let remain_secs = (search_end_sec - cur_sec).min(CHUNK_SECTORS as u64) as usize;
        let to_read = remain_secs * 512;
        let off = cur_sec.checked_mul(SECTOR_SIZE)?;
        let Ok(n) = stream.read_at(off, &mut chunk_buf[..to_read]) else {
            break;
        };
        let got_secs = n / 512;
        if got_secs == 0 {
            break;
        }
        for i in 0..got_secs {
            let s = &chunk_buf[i * 512..(i + 1) * 512];
            if s[0..4] == fat1_sec[0..4]
                && s[8..12] == fat1_sec[8..12]
                && is_fat32_fat_header(s)
            {
                let fat2_sector = cur_sec + i as u64;
                let spf = fat2_sector - fat1_sector;
                let Some(fdt_sector) = fat2_sector.checked_add(spf) else {
                    continue;
                };
                if spf < 1 || fdt_sector >= logical_sectors {
                    continue;
                }
                let Some(fdt_sec) = read_sector(stream, fdt_sector) else {
                    continue;
                };
                if !is_valid_fat_dir_sector(&fdt_sec, logical_size) {
                    continue;
                }
                let spc = infer_orphan_fat32_spc(
                    stream,
                    fat1_sector,
                    spf,
                    fdt_sector,
                    &fdt_sec,
                    logical_sectors,
                );
                let max_data_secs_by_fat =
                    ((spf * 512) / 4).saturating_sub(2).saturating_mul(spc as u64);
                let rem_disk_secs = logical_sectors.saturating_sub(fat1_sector);
                let total_sectors = (2 * spf + max_data_secs_by_fat)
                    .min(rem_disk_secs)
                    .max(2 * spf + spc as u64);

                let mut vol_label = String::new();
                for idx in 0..16 {
                    let slot = &fdt_sec[idx * 32..(idx + 1) * 32];
                    if slot[0] == 0x00 {
                        break;
                    }
                    if slot[11] == 0x08 && slot[0] != 0xE5 {
                        vol_label = String::from_utf8_lossy(&slot[0..11]).trim().to_string();
                        break;
                    }
                }
                let oem_or_label = if vol_label.is_empty() {
                    "虚拟FAT32重组".to_string()
                } else {
                    format!("{vol_label} (虚拟FAT32重组)")
                };

                return Some(BpbMetrics {
                    fs_kind: "FAT32".to_string(),
                    dbr_sector: fat1_sector,
                    bytes_per_sector: 512,
                    sectors_per_cluster: spc,
                    reserved_sectors: 0,
                    num_fats: 2,
                    sectors_per_fat: spf,
                    root_entries: 0,
                    root_cluster: 2,
                    total_sectors,
                    fat1_sector: Some(fat1_sector),
                    fat2_sector: Some(fat2_sector),
                    fdt_sector: Some(fdt_sector),
                    data_start_sector: Some(fdt_sector),
                    mft_start_sector: None,
                    mft_mirr_start_sector: None,
                    mft_record_size: None,
                    volume_start_sector: fat1_sector,
                    oem_or_label,
                });
            }
        }
        cur_sec += got_secs as u64;
    }
    None
}

fn scan_range_for_orphan_fat(
    stream: &dyn ImageStream,
    range_start: u64,
    range_end: u64,
    known_fat1: &HashSet<u64>,
    buf: &mut [u8],
    out: &mut Vec<CandidateDbr>,
    skip_until_sector: &mut u64,
) {
    let aligned_start = ((range_start + SECTOR_SIZE - 1) / SECTOR_SIZE) * SECTOR_SIZE;
    let aligned_end = (range_end / SECTOR_SIZE) * SECTOR_SIZE;
    if aligned_end <= aligned_start {
        return;
    }
    let mut cur = aligned_start;
    while cur < aligned_end {
        let base_sec = cur / SECTOR_SIZE;
        if base_sec + ((buf.len() / 512) as u64) <= *skip_until_sector {
            cur = (*skip_until_sector).saturating_mul(SECTOR_SIZE);
            continue;
        }
        let remain = (aligned_end - cur) as usize;
        let to_read = remain.min(buf.len());
        let to_read_aligned = to_read - (to_read % 512);
        if to_read_aligned == 0 {
            break;
        }
        let Ok(n) = stream.read_at(cur, &mut buf[..to_read_aligned]) else {
            break;
        };
        let sectors_read = n / 512;
        if sectors_read == 0 {
            break;
        }
        for i in 0..sectors_read {
            let cand_sec = base_sec + i as u64;
            if cand_sec < *skip_until_sector || known_fat1.contains(&cand_sec) {
                continue;
            }
            let s = &buf[i * 512..(i + 1) * 512];
            if is_fat32_fat_header(s) {
                if let Some(bpb) = probe_orphan_fat32_at_fat1(stream, cand_sec) {
                    let fat2 = bpb.fat2_sector.unwrap_or(cand_sec);
                    let fdt = bpb.fdt_sector.unwrap_or(cand_sec);
                    out.push(CandidateDbr {
                        sector: cand_sec,
                        label: format!(
                            "#{cand_sec} · FAT32 (孤儿FAT重构: FAT2 #{fat2}, FDT #{fdt}, SPC={})",
                            bpb.sectors_per_cluster
                        ),
                        fs_kind: "FAT32".to_string(),
                        is_primary_active: false,
                    });
                    *skip_until_sector = fdt.saturating_add(1);
                }
            }
        }
        cur += (sectors_read as u64) * SECTOR_SIZE;
    }
}

/// 在常规目录为空或无 DBR 签名时，扫描已分配扇区寻找孤儿 FAT32 表（`F8 FF FF 0F`）以生成可重定位虚拟 BPB 候选。
pub fn scan_orphan_fat_tables(
    stream: &dyn ImageStream,
    existing_cands: &[CandidateDbr],
) -> Vec<CandidateDbr> {
    let mut known_fat1 = HashSet::new();
    for c in existing_cands {
        if let Some(bpb) = parse_bpb_at_sector(stream, c.sector) {
            if let Some(f1) = bpb.fat1_sector {
                known_fat1.insert(f1);
            }
        }
    }

    const SCAN_CHUNK: usize = 4 * 1024 * 1024;
    let logical_size = stream.logical_size();
    let mut buf = vec![0u8; SCAN_CHUNK];
    let mut out = Vec::new();
    let mut skip_until_sector = 0u64;

    if let Some(ext_map) = stream.extent_map() {
        let mut merged_span: Option<(u64, u64)> = None;
        for entry in ext_map.iter_allocated() {
            if entry.kind == ExtentKind::Zero || entry.len == 0 {
                continue;
            }
            let s = entry.logical_offset;
            let e = entry.logical_offset.saturating_add(entry.len).min(logical_size);
            if let Some((ms, me)) = merged_span {
                if s <= me {
                    merged_span = Some((ms, me.max(e)));
                    continue;
                }
                scan_range_for_orphan_fat(
                    stream,
                    ms,
                    me,
                    &known_fat1,
                    &mut buf,
                    &mut out,
                    &mut skip_until_sector,
                );
            }
            merged_span = Some((s, e));
        }
        if let Some((ms, me)) = merged_span {
            scan_range_for_orphan_fat(
                stream,
                ms,
                me,
                &known_fat1,
                &mut buf,
                &mut out,
                &mut skip_until_sector,
            );
        }
    } else {
        scan_range_for_orphan_fat(
            stream,
            0,
            logical_size,
            &known_fat1,
            &mut buf,
            &mut out,
            &mut skip_until_sector,
        );
    }
    out
}

fn probe_volume_geometry(stream: &dyn ImageStream, sector: u64) -> Option<BpbMetrics> {
    if let Some(bpb) = parse_bpb_at_sector(stream, sector) {
        return Some(bpb);
    }
    let dev = crate::fs_scanner::ImageStreamDeviceAdapter { stream };
    if let Some(bpb) = crate::fs::exfat::probe_exfat_bpb(&dev, sector) {
        return Some(bpb);
    }
    if let Some(sb) = crate::fs::ext4::probe_ext4_superblock(&dev, sector) {
        return Some(BpbMetrics {
            fs_kind: "EXT4".into(),
            dbr_sector: sector,
            volume_start_sector: sector,
            bytes_per_sector: 512,
            sectors_per_cluster: (sb.block_size / 512) as u32,
            total_sectors: sb.blocks_count.checked_mul(sb.block_size / 512)?,
            oem_or_label: sb.volume_name,
            ..Default::default()
        });
    }
    if let Some(bpb) = crate::fs::embedded_ro::probe_embedded_ro_bpb(&dev, sector) {
        return Some(bpb);
    }
    probe_orphan_fat32_at_fat1(stream, sector)
}

/// 探测整盘引导状态、分区与初始激活 DBR（支持单趟流水线预扫描候选列表 `precomputed_candidates` 以消除二次全盘读放大）。
pub fn probe_volume_with_candidates(
    stream: &dyn ImageStream,
    override_dbr_sector: Option<u64>,
    precomputed_candidates: Option<Vec<CandidateDbr>>,
    tsk_status: String,
) -> Result<VolumeAnalysis, String> {
    let sector0 = read_sector(stream, 0)
        .ok_or_else(|| "无法读取镜像 0 号扇区（文件不足 512 字节）。".to_string())?;
    let sector0_sig_wiped = sector0[510] != 0x55 || sector0[511] != 0xAA;

    let mut partitions = parse_gpt_partitions(stream);
    if partitions.is_empty() {
        let mbr_parts = parse_mbr_partitions(stream, &sector0);
        partitions = mbr_parts
            .into_iter()
            .filter(|p| p.type_desc != "GPT 保护分区")
            .collect();
    }

    let sector0_is_dbr = probe_volume_geometry(stream, 0).is_some();
    let default_hint = if let Some(first_part) = partitions.first() {
        Some(first_part.start_sector)
    } else if sector0_is_dbr {
        Some(0)
    } else {
        None
    };

    let mut direct_partition_cands: Vec<CandidateDbr> = Vec::new();
    let mut has_recognized_partition = false;
    if precomputed_candidates.is_none() && override_dbr_sector.is_none() && !partitions.is_empty() {
        for p in &partitions {
            let mut probe_secs = vec![p.start_sector];
            if p.sector_count > 16 {
                probe_secs.push(p.start_sector.saturating_add(6));
                probe_secs.push(p.start_sector.saturating_add(p.sector_count - 1));
            }
            for sec in probe_secs {
                if direct_partition_cands.iter().any(|c| c.sector == sec) {
                    continue;
                }
                if let Some(bpb) = probe_volume_geometry(stream, sec) {
                    has_recognized_partition = true;
                    direct_partition_cands.push(CandidateDbr {
                        sector: sec,
                        label: format!("#{sec} · {}", bpb.fs_kind),
                        fs_kind: bpb.fs_kind,
                        is_primary_active: default_hint == Some(sec),
                    });
                }
            }
            if detect_special_partition_kind(stream, p.start_sector).is_some() {
                has_recognized_partition = true;
            }
        }
    }

    let mut candidate_dbrs = match precomputed_candidates {
        Some(mut cands) => {
            for c in &mut cands {
                c.is_primary_active = default_hint == Some(c.sector);
                if !c.label.contains("孤儿FAT") {
                    let role = if c.is_primary_active {
                        "主引导扇区"
                    } else {
                        "备份/候选 DBR"
                    };
                    c.label = format!("#{} · {} ({role})", c.sector, c.fs_kind);
                }
            }
            cands
        }
        None if override_dbr_sector.is_some() => Vec::new(),
        None if has_recognized_partition => direct_partition_cands,
        None => scan_candidate_dbrs(stream, default_hint),
    };

    for sector in partitions
        .iter()
        .map(|p| p.start_sector)
        .chain(override_dbr_sector.into_iter())
        .chain(std::iter::once(0))
    {
        if candidate_dbrs.iter().any(|c| c.sector == sector) {
            continue;
        }
        if let Some(bpb) = probe_volume_geometry(stream, sector) {
            candidate_dbrs.push(CandidateDbr {
                sector,
                label: format!("#{sector} · {}", bpb.fs_kind),
                fs_kind: bpb.fs_kind,
                is_primary_active: default_hint == Some(sector),
            });
        }
    }
    if candidate_dbrs.is_empty() && override_dbr_sector.is_none() && !has_recognized_partition {
        let orphan_cands = scan_orphan_fat_tables(stream, &candidate_dbrs);
        candidate_dbrs.extend(orphan_cands);
    }
    if partitions.is_empty() && candidate_dbrs.is_empty() && override_dbr_sector.is_none() {
        if let Some(kind_note) = detect_special_partition_kind(stream, 0) {
            partitions.push(PartitionInfo {
                index: 0,
                start_sector: 0,
                sector_count: stream.logical_size() / SECTOR_SIZE,
                type_desc: kind_note.to_string(),
                bootable: false,
            });
        }
    }
    let mut special_notes = Vec::new();
    let mut special_struct_params: Vec<KeyValuePair> = Vec::new();
    let mut first_special_sector: Option<u64> = None;
    for part in &mut partitions {
        if let Some(kind_note) = detect_special_partition_kind(stream, part.start_sector) {
            if first_special_sector.is_none() {
                first_special_sector = Some(part.start_sector);
            }
            if !part.type_desc.contains(kind_note) {
                part.type_desc = format!("{} [{}]", part.type_desc, kind_note);
            }
            let zfs_pool_suffix = if kind_note.contains("ZFS") {
                if let Some(zfs_sum) = probe_zfs_vdev_label(stream, part.start_sector) {
                    for (idx, n) in zfs_sum.format_diagnostic_notes().into_iter().enumerate() {
                        special_struct_params.push(KeyValuePair {
                            key: format!("ZFS 分区 #{} 诊断[{}]", part.index, idx + 1),
                            value: n,
                        });
                    }
                    if !zfs_sum.pool_name.is_empty() {
                        format!("（池名: {}）", zfs_sum.pool_name)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            special_notes.push(format!(
                "分区 #{} (LBA #{}) 检测到 {}{} 容器签名，{}。",
                part.index,
                part.start_sector,
                kind_note,
                zfs_pool_suffix,
                if kind_note.contains("LVM2") {
                    "已交由原生 LVM2 VG/LV 解析器挂载逻辑卷"
                } else if kind_note.contains("ZFS") {
                    "已提取只读 vdev/MOS 元数据（数据集文件树暂需 ZFS 池重组工具）"
                } else {
                    "需专用密钥/卷管理解析"
                }
            ));
        }
    }

    let part_active_sector = if override_dbr_sector.is_none() && !partitions.is_empty() {
        partitions
            .iter()
            .find(|p| candidate_dbrs.iter().any(|c| c.sector == p.start_sector))
            .map(|p| p.start_sector)
    } else {
        None
    };

    if candidate_dbrs.is_empty()
        || (override_dbr_sector.is_none()
            && !partitions.is_empty()
            && part_active_sector.is_none()
            && first_special_sector.is_some())
    {
        if override_dbr_sector.is_none() {
            if let Some(spec_sec) = first_special_sector {
                return Ok(VolumeAnalysis {
                    container: stream.container_info().clone(),
                    sector0_sig_wiped,
                    empty_volume_detected: false,
                    has_boot_anomaly: sector0_sig_wiped,
                    anomaly_message: special_notes.join(" "),
                    partitions,
                    candidate_dbrs,
                    active_dbr_sector: spec_sec,
                    bpb: None,
                    sector_segments: Vec::new(),
                    struct_params: special_struct_params,
                    tsk_status,
                });
            }
        }
        if candidate_dbrs.is_empty() {
            return Err("未在镜像内探测到支持的文件系统卷或引导扇区：请确认该文件为有效磁盘取证镜像。".to_string());
        }
    }

    let active_dbr_sector = if let Some(forced) = override_dbr_sector {
        if probe_volume_geometry(stream, forced).is_some() {
            forced
        } else {
            return Err(format!("指定重定位扇区 #{forced} 不是有效的引导扇区。"));
        }
    } else if let Some(part_sec) = part_active_sector {
        part_sec
    } else if let Some(hint) = default_hint {
        if candidate_dbrs.iter().any(|c| c.sector == hint) {
            hint
        } else {
            candidate_dbrs[0].sector
        }
    } else {
        candidate_dbrs[0].sector
    };

    for c in &mut candidate_dbrs {
        c.is_primary_active = c.sector == active_dbr_sector;
        if !c.label.contains("孤儿FAT") {
            let role = if c.is_primary_active {
                "主引导扇区"
            } else {
                "备份/候选 DBR"
            };
            c.label = format!("#{} · {} ({role})", c.sector, c.fs_kind);
        }
    }
    candidate_dbrs.sort_by_key(|c| {
        let is_part = partitions.iter().any(|p| p.start_sector == c.sector);
        (!c.is_primary_active, !is_part, c.sector)
    });

    let bpb = probe_volume_geometry(stream, active_dbr_sector)
        .ok_or_else(|| format!("解析扇区 #{active_dbr_sector} 的 BPB 参数失败。"))?;
    let (sector_segments, mut struct_params) =
        build_structure_presentation(stream.container_info(), &bpb);

    let sector0_sig_wiped = sector0_sig_wiped
        && !(active_dbr_sector == 0
            && matches!(
                bpb.fs_kind.as_str(),
                "EXT4" | "SquashFS" | "CramFS" | "RomFS"
            ));
    let mut anomaly_msgs = Vec::new();
    if sector0_sig_wiped {
        anomaly_msgs.push(format!(
            "检测到 0 号扇区 0x1FE..0x1FF 引导签名抹除（当前为 {:02X} {:02X}），已自动{}有效引导扇区 #{}。",
            sector0[510],
            sector0[511],
            if partitions.is_empty() {
                "扫描并定位"
            } else {
                "从保留分区表恢复并定位"
            },
            active_dbr_sector
        ));
    }
    anomaly_msgs.extend(special_notes);
    struct_params.extend(special_struct_params);

    Ok(VolumeAnalysis {
        container: stream.container_info().clone(),
        sector0_sig_wiped,
        empty_volume_detected: false,
        has_boot_anomaly: sector0_sig_wiped,
        anomaly_message: anomaly_msgs.join(" "),
        partitions,
        candidate_dbrs,
        active_dbr_sector,
        bpb: Some(bpb),
        sector_segments,
        struct_params,
        tsk_status,
    })
}

/// 探测整盘引导状态、分区与初始激活 DBR（兼容入口，内部调用 `probe_volume_with_candidates`）。
pub fn probe_volume(
    stream: &dyn ImageStream,
    override_dbr_sector: Option<u64>,
    tsk_status: String,
) -> Result<VolumeAnalysis, String> {
    probe_volume_with_candidates(stream, override_dbr_sector, None, tsk_status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::crc32_ieee;
    use std::fs;
    use tempfile::TempDir;

    fn make_fat32_dbr(
        reserved: u16,
        spf: u32,
        total_sectors: u32,
        hidd_sec: u32,
        bk_boot_sec: u16,
    ) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        s[3..11].copy_from_slice(b"MSWIN4.1");
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 1; // 1 sector/cluster
        s[14..16].copy_from_slice(&reserved.to_le_bytes());
        s[16] = 2; // NumFATs
        s[21] = 0xF8;
        s[28..32].copy_from_slice(&hidd_sec.to_le_bytes());
        s[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        s[36..40].copy_from_slice(&spf.to_le_bytes());
        s[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster
        s[50..52].copy_from_slice(&bk_boot_sec.to_le_bytes());
        s[66] = 0x29;
        s[71..82].copy_from_slice(b"MYPHOTO    ");
        s[82..90].copy_from_slice(b"FAT32   ");
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    #[test]
    fn fat32_backup_dbr_134_resolves_to_primary_fat1_and_fdt_while_standalone_stays_intact() {
        let tmp = TempDir::new().unwrap();
        // Simulate DRF2024 layout: FAT32 starts at #128, reserved=1918, spf=3137 -> FAT1=#2046, FDT=#8320
        let mut disk = vec![0u8; 10_000 * 512];
        let dbr = make_fat32_dbr(1918, 3137, 409_600, 128, 6);
        disk[128 * 512..129 * 512].copy_from_slice(&dbr);
        disk[134 * 512..135 * 512].copy_from_slice(&dbr);
        // FAT1 signature at #2046 (= 128 + 1918)
        disk[2046 * 512..2046 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);

        // Also place a standalone FAT32 DBR at #9000 (like Format-2.vhd #512) with its own FAT1 at #9032
        let standalone = make_fat32_dbr(32, 100, 900, 9000, 6);
        disk[9000 * 512..9001 * 512].copy_from_slice(&standalone);
        disk[9032 * 512..9032 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);

        let p = tmp.path().join("fat32_backup.dd");
        fs::write(&p, &disk).unwrap();
        let stream = open_image_stream(&p).unwrap();

        let bpb128 = parse_bpb_at_sector(stream.as_ref(), 128).unwrap();
        assert_eq!(bpb128.volume_start_sector, 128);
        assert_eq!(bpb128.fat1_sector, Some(2046));
        assert_eq!(bpb128.fdt_sector, Some(8320));

        let bpb134 = parse_bpb_at_sector(stream.as_ref(), 134).unwrap();
        assert_eq!(bpb134.dbr_sector, 134);
        assert_eq!(bpb134.volume_start_sector, 128);
        assert_eq!(bpb134.fat1_sector, Some(2046));
        assert_eq!(bpb134.fat2_sector, Some(5183));
        assert_eq!(bpb134.fdt_sector, Some(8320));
        assert_eq!(bpb134.data_start_sector, Some(8320));

        let bpb_standalone = parse_bpb_at_sector(stream.as_ref(), 9000).unwrap();
        assert_eq!(bpb_standalone.volume_start_sector, 9000);
        assert_eq!(bpb_standalone.fat1_sector, Some(9032));
    }

    #[test]
    fn ntfs_trailing_backup_dbr_resolves_volume_start_and_mft() {
        let tmp = TempDir::new().unwrap();
        // Partition starts at #100, total_sectors=999, backup DBR at #1099 (= 100 + 999), $MFT at lcn=4 (8 spc -> +32 = #132)
        let mut disk = vec![0u8; 1200 * 512];
        let mut dbr = [0u8; 512];
        dbr[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        dbr[3..11].copy_from_slice(b"NTFS    ");
        dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        dbr[13] = 8;
        dbr[21] = 0xF8;
        dbr[40..48].copy_from_slice(&999u64.to_le_bytes());
        dbr[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT LCN 4 -> +32 sectors
        dbr[56..64].copy_from_slice(&2u64.to_le_bytes());
        dbr[64] = (-10i8) as u8;
        dbr[510] = 0x55;
        dbr[511] = 0xAA;

        disk[100 * 512..101 * 512].copy_from_slice(&dbr);
        disk[1099 * 512..1100 * 512].copy_from_slice(&dbr);
        disk[132 * 512..132 * 512 + 4].copy_from_slice(b"FILE");

        let p = tmp.path().join("ntfs_backup.dd");
        fs::write(&p, &disk).unwrap();
        let stream = open_image_stream(&p).unwrap();

        let primary = parse_bpb_at_sector(stream.as_ref(), 100).unwrap();
        assert_eq!(primary.volume_start_sector, 100);
        assert_eq!(primary.mft_start_sector, Some(132));

        let backup = parse_bpb_at_sector(stream.as_ref(), 1099).unwrap();
        assert_eq!(backup.dbr_sector, 1099);
        assert_eq!(backup.volume_start_sector, 100);
        assert_eq!(backup.mft_start_sector, Some(132));
        assert_eq!(backup.mft_mirr_start_sector, Some(116));
    }

    #[test]
    fn mbr_ebr_chain_is_cycle_safe_and_4kn_gpt_scales_lbas() {
        let tmp = TempDir::new().unwrap();
        // 1. MBR + EBR chain with a deliberate cycle back to EBR 1
        let mut mbr_disk = vec![0u8; 2000 * 512];
        mbr_disk[510] = 0x55;
        mbr_disk[511] = 0xAA;
        // Primary entry 0: FAT32 at 63
        mbr_disk[0x1BE + 4] = 0x0C;
        mbr_disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&63u32.to_le_bytes());
        mbr_disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&400u32.to_le_bytes());
        // Extended entry 1: 0x0F at 500
        mbr_disk[0x1CE + 4] = 0x0F;
        mbr_disk[0x1CE + 8..0x1CE + 12].copy_from_slice(&500u32.to_le_bytes());
        mbr_disk[0x1CE + 12..0x1CE + 16].copy_from_slice(&1000u32.to_le_bytes());

        // EBR 1 at sector 500 -> logical at +63 (563), next EBR at ext_base + 300 (800)
        mbr_disk[500 * 512 + 510] = 0x55;
        mbr_disk[500 * 512 + 511] = 0xAA;
        mbr_disk[500 * 512 + 0x1BE + 4] = 0x07;
        mbr_disk[500 * 512 + 0x1BE + 8..500 * 512 + 0x1BE + 12].copy_from_slice(&63u32.to_le_bytes());
        mbr_disk[500 * 512 + 0x1BE + 12..500 * 512 + 0x1BE + 16].copy_from_slice(&200u32.to_le_bytes());
        mbr_disk[500 * 512 + 0x1CE + 4] = 0x05;
        mbr_disk[500 * 512 + 0x1CE + 8..500 * 512 + 0x1CE + 12].copy_from_slice(&300u32.to_le_bytes());
        mbr_disk[500 * 512 + 0x1CE + 12..500 * 512 + 0x1CE + 16].copy_from_slice(&400u32.to_le_bytes());

        // EBR 2 at sector 800 -> logical at +63 (863), cycle link back to ext_base + 0 (500)!
        mbr_disk[800 * 512 + 510] = 0x55;
        mbr_disk[800 * 512 + 511] = 0xAA;
        mbr_disk[800 * 512 + 0x1BE + 4] = 0x83;
        mbr_disk[800 * 512 + 0x1BE + 8..800 * 512 + 0x1BE + 12].copy_from_slice(&63u32.to_le_bytes());
        mbr_disk[800 * 512 + 0x1BE + 12..800 * 512 + 0x1BE + 16].copy_from_slice(&300u32.to_le_bytes());
        mbr_disk[800 * 512 + 0x1CE + 4] = 0x05;
        mbr_disk[800 * 512 + 0x1CE + 8..800 * 512 + 0x1CE + 12].copy_from_slice(&0u32.to_le_bytes());

        let mbr_path = tmp.path().join("ebr_cycle.dd");
        fs::write(&mbr_path, &mbr_disk).unwrap();
        let mbr_stream = open_image_stream(&mbr_path).unwrap();
        let mut s0 = [0u8; 512];
        s0.copy_from_slice(&mbr_disk[..512]);
        let parts = parse_mbr_partitions(mbr_stream.as_ref(), &s0);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].start_sector, 63);
        assert_eq!(parts[1].start_sector, 563);
        assert_eq!(parts[2].start_sector, 863);

        // 2. 4Kn GPT at byte 4096 with partition LBA 10..19 -> 512-byte start_sector=80, count=80
        let mut gpt4k = vec![0u8; 32 * 4096];
        gpt4k[0x1BE + 4] = 0xEE;
        gpt4k[510] = 0x55;
        gpt4k[511] = 0xAA;
        {
            let hdr = &mut gpt4k[4096..4096 + 92];
            hdr[0..8].copy_from_slice(b"EFI PART");
            hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
            hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
            hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition array at LBA 2 (8192)
            hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
            hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
            let crc = crc32_ieee(&hdr[0..92]);
            hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        // Entry 0 at byte 8192
        gpt4k[8192..8208].copy_from_slice(&[
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26,
            0x99, 0xC7,
        ]);
        gpt4k[8192 + 32..8192 + 40].copy_from_slice(&10u64.to_le_bytes());
        gpt4k[8192 + 40..8192 + 48].copy_from_slice(&19u64.to_le_bytes());

        let gpt_path = tmp.path().join("gpt4kn.dd");
        fs::write(&gpt_path, &gpt4k).unwrap();
        let gpt_stream = open_image_stream(&gpt_path).unwrap();
        assert_eq!(gpt_stream.container_info().logical_sector_size, 4096);
        let gparts = parse_gpt_partitions(gpt_stream.as_ref());
        assert_eq!(gparts.len(), 1);
        assert_eq!(gparts[0].start_sector, 80); // 10 * (4096/512)
        assert_eq!(gparts[0].sector_count, 80); // 10 * 8
    }

    #[test]
    fn probe_volume_with_candidates_uses_precomputed_list_without_rescan() {
        let tmp = TempDir::new().unwrap();
        let mut disk = vec![0u8; 4096 * 512];
        disk[0x1BE] = 0x80;
        disk[0x1BE + 4] = 0x0C;
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&128u32.to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&3900u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let dbr = make_fat32_dbr(32, 30, 3900, 128, 6);
        disk[128 * 512..129 * 512].copy_from_slice(&dbr);
        disk[160 * 512..160 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);

        let p = tmp.path().join("precomp.dd");
        fs::write(&p, &disk).unwrap();
        let stream = open_image_stream(&p).unwrap();

        let pre = vec![CandidateDbr {
            sector: 128,
            fs_kind: "FAT32".to_string(),
            label: "pre".to_string(),
            is_primary_active: false,
        }];
        let vol = probe_volume_with_candidates(
            stream.as_ref(),
            None,
            Some(pre),
            "builtin".to_string(),
        )
        .unwrap();
        assert_eq!(vol.active_dbr_sector, 128);
        assert_eq!(vol.candidate_dbrs.len(), 1);
        assert!(vol.candidate_dbrs[0].is_primary_active);
    }

    #[test]
    fn multipartition_bios_grub_plus_ext4_ignores_stray_mid_disk_fat_dbr() {
        let tmp = TempDir::new().unwrap();
        let mut disk = vec![0u8; 4096 * 512];
        // MBR P1: bios_grub (zeroed sector 128)
        disk[0x1BE + 4] = 0xEF;
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&128u32.to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&128u32.to_le_bytes());
        // MBR P2: Linux EXT4 starting at sector 256
        disk[0x1CE + 4] = 0x83;
        disk[0x1CE + 8..0x1CE + 12].copy_from_slice(&256u32.to_le_bytes());
        disk[0x1CE + 12..0x1CE + 16].copy_from_slice(&2048u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // EXT4 superblock at P2 + 1024 bytes (sector 256 * 512 + 1024)
        let sb_off = 256 * 512 + 1024;
        disk[sb_off..sb_off + 4].copy_from_slice(&64u32.to_le_bytes()); // inodes_count
        disk[sb_off + 0x04..sb_off + 0x08].copy_from_slice(&256u32.to_le_bytes()); // blocks_lo
        disk[sb_off + 0x18..sb_off + 0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_block_size (4096)
        disk[sb_off + 0x20..sb_off + 0x24].copy_from_slice(&256u32.to_le_bytes()); // blocks_per_group
        disk[sb_off + 0x28..sb_off + 0x2C].copy_from_slice(&64u32.to_le_bytes()); // inodes_per_group
        disk[sb_off + 0x38..sb_off + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
        disk[sb_off + 0x58..sb_off + 0x5A].copy_from_slice(&256u16.to_le_bytes()); // inode_size

        // Stray mid-disk FAT32 DBR at sector 1000 (55 AA hits first during scan_candidate_dbrs!)
        let stray_dbr = make_fat32_dbr(32, 30, 1000, 1000, 6);
        disk[1000 * 512..1001 * 512].copy_from_slice(&stray_dbr);

        let p = tmp.path().join("bios_grub_ext4_stray.dd");
        fs::write(&p, &disk).unwrap();
        let stream = open_image_stream(&p).unwrap();

        let vol = probe_volume_with_candidates(stream.as_ref(), None, None, "builtin".to_string())
            .unwrap();
        assert_eq!(
            vol.active_dbr_sector, 256,
            "P1 bios_grub must fall through to P2 EXT4 #256 instead of stray mid-disk DBR #1000"
        );
        assert_eq!(vol.bpb.as_ref().unwrap().fs_kind, "EXT4");
        assert_eq!(vol.candidate_dbrs[0].sector, 256);
        assert!(vol.candidate_dbrs[0].is_primary_active);
        assert!(vol.candidate_dbrs.iter().skip(1).all(|c| !c.is_primary_active));
    }

    #[test]
    fn gpt_zfs_vdev_label_detected_with_pool_name() {
        let tmp = TempDir::new().unwrap();
        let mut disk = vec![0u8; 4096 * 512];
        // Protective MBR
        disk[0x1BE + 4] = 0xEE;
        disk[510] = 0x55;
        disk[511] = 0xAA;
        // GPT Header at LBA 1
        {
            let hdr = &mut disk[512..512 + 92];
            hdr[0..8].copy_from_slice(b"EFI PART");
            hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
            hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
            hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
            hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
            hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
            let crc = crc32_ieee(&hdr[0..92]);
            hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        // Entry 0 at LBA 2 (1024): OpenZFS member GUID, LBA 2048..4000
        let ent = &mut disk[1024..1024 + 128];
        ent[0..16].copy_from_slice(&[
            0xC3, 0x8C, 0x89, 0x6A, 0xD2, 0x1D, 0xB2, 0x11, 0x99, 0xA6, 0x08, 0x00, 0x20, 0x73,
            0x66, 0x31,
        ]);
        ent[32..40].copy_from_slice(&2048u64.to_le_bytes());
        ent[40..48].copy_from_slice(&4000u64.to_le_bytes());

        // ZFS vdev label at partition base (2048*512) + 0x4000 (nvlist) and + 0x20000 (uberblock)
        let part_base = 2048 * 512;
        let nv_off = part_base + 0x4000;
        let nv_sample = b"\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x24\x00\x00\x00\x20\x00\x00\x00\x07version\x00\x00\x00\x00\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x13\x88\x00\x00\x00\x2c\x00\x00\x00\x28\x00\x00\x00\x04name\x00\x00\x00\x09\x00\x00\x00\x01\x00\x00\x00\x0dpgscup2026-js\x00\x00\x00";
        disk[nv_off..nv_off + nv_sample.len()].copy_from_slice(nv_sample);
        let ub_off = part_base + 0x20000;
        disk[ub_off..ub_off + 4].copy_from_slice(&0x00BA_B10Cu32.to_le_bytes());

        let p = tmp.path().join("zfs_pool.dd");
        fs::write(&p, &disk).unwrap();
        let stream = open_image_stream(&p).unwrap();

        let vol = probe_volume_with_candidates(stream.as_ref(), None, None, "builtin".to_string())
            .unwrap();
        assert!(vol.bpb.is_none());
        assert_eq!(vol.active_dbr_sector, 2048);
        assert!(vol.partitions[0].type_desc.contains("ZFS"));
        assert!(vol.anomaly_message.contains("ZFS"));
        assert!(vol.anomaly_message.contains("pgscup2026-js"));
    }
}
