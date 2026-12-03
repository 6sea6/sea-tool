//! 文件系统遍历、多分区融合与恢复引擎：
//! 封装纯 Rust 只读 NTFS 流式解析、NTFS 深度残留取证、FAT12/16/32 簇重分配剔除恢复、
//! exFAT 与 EXT4 解析，支持任意偏移 `extent_blob` 读取与 64 KiB 流式安全导出。

use crate::audit_logger::{append_log, AuditStatus};
use crate::block_dev::{encode_bitlocker_extent, probe_bitlocker_header, BitLockerBlockDevice};
use crate::case_store::ExportRecord;
use crate::fs::embedded_ro::{
    probe_embedded_ro_bpb, read_embedded_ro_window, scan_embedded_ro_volume_full,
    CRAM_EXTENT_MAGIC, SQFS_EXTENT_MAGIC,
};
use crate::fs::exfat::{probe_exfat_bpb, scan_exfat_volume_full};
use crate::fs::ext4::{probe_ext4_superblock, scan_ext4_volume_full};
use crate::fs::fat_recovery::scan_fat_with_recovery_full;
use crate::fs::ntfs_deep::analyze_and_enrich_ntfs;
use crate::fs::ntfs_stream::scan_ntfs_streaming_full;
use crate::fs::{
    analyze_magic_header_impl, extract_exif_gps_impl, read_from_extent_blob,
    read_from_runs,
};
use crate::sector_probe::{parse_bpb_at_sector, ImageStream, PartitionSlice, SECTOR_SIZE};
use crate::types::{
    decode_extents, encode_extents, BitLockerCredential, BitLockerUnlockSpec, BpbMetrics,
    ContainerInfo, DiskAllocationMap, ForensicFileEntry, TimelineEvent, TimezoneConfig,
    VirtualBlockDevice, VolumeAnalysis,
};
use chrono::Utc;
use ntfs::{Ntfs, NtfsAttributeType};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const EXPORT_STREAM_CHUNK: usize = 64 * 1024;

/// Unified output produced by scanning a partition or multi-partition volume.
#[derive(Debug, Clone)]
pub struct FsScanOutput {
    pub files: Vec<ForensicFileEntry>,
    pub alloc_map: DiskAllocationMap,
    pub deep_timeline: Vec<TimelineEvent>,
    pub extra_notes: Vec<String>,
}

/// Unified output produced by multi-partition scanning with optional unlocked BitLocker metadata.
pub struct PartitionScanBundle {
    pub fs_out: FsScanOutput,
    pub bitlocker_spec: Option<BitLockerUnlockSpec>,
    pub bitlocker_devs: Vec<(u64, Arc<dyn VirtualBlockDevice>)>,
}

/// Reports built-in pure-Rust parser status without spawning external shell commands (Zero-Shell invariant).
pub fn probe_tsk_status() -> String {
    "内置纯 Rust 多分区流式解析引擎 (NTFS/FAT/exFAT/EXT4/SquashFS/CramFS/RomFS/BitLocker · Zero-Shell 只读模式)".to_string()
}

/// 比对文件起始 16 字节魔数与文件扩展名，检出后缀伪装（例如 OLE2 文档伪装为 .jpg）
pub fn analyze_magic_header(bytes: &[u8], ext: &str) -> (String, String, bool, String) {
    analyze_magic_header_impl(bytes, ext)
}

/// 从图像 EXIF 中提取 GPS 经纬度坐标
pub fn extract_exif_gps(bytes: &[u8]) -> Option<String> {
    extract_exif_gps_impl(bytes)
}

/// Adapter exposing any legacy `&dyn ImageStream` as `&dyn VirtualBlockDevice`.
pub(crate) struct ImageStreamDeviceAdapter<'a> {
    pub(crate) stream: &'a dyn ImageStream,
}

impl<'a> VirtualBlockDevice for ImageStreamDeviceAdapter<'a> {
    fn logical_size(&self) -> u64 {
        self.stream.logical_size()
    }

    fn sector_size(&self) -> u32 {
        self.stream.container_info().logical_sector_size.max(512)
    }

    fn container_info(&self) -> &ContainerInfo {
        self.stream.container_info()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        self.stream
            .read_at(offset, buf)
            .map_err(|e| format!("读取只读镜像偏移 0x{offset:X} 失败: {e}"))
    }
}

/// Adapter exposing `&dyn VirtualBlockDevice` as `&dyn ImageStream` for legacy fallbacks.
struct DeviceImageStreamAdapter<'a> {
    dev: &'a dyn VirtualBlockDevice,
}

impl<'a> ImageStream for DeviceImageStreamAdapter<'a> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.dev
            .read_at(offset, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn logical_size(&self) -> u64 {
        self.dev.logical_size()
    }

    fn container_info(&self) -> &ContainerInfo {
        self.dev.container_info()
    }
}

/// Scans a single partition with timezone normalization, optional large-file hash deferral,
/// allocation bitmap extraction, and deep NTFS artifact enrichment.
pub fn scan_partition_with_tz(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Result<FsScanOutput, String> {
    let dev = ImageStreamDeviceAdapter { stream };
    scan_partition_via_device(&dev, bpb, partition_index, tz, skip_hash_above_bytes)
}

/// Device-native partition scanner usable directly with `Arc<dyn VirtualBlockDevice>`.
pub fn scan_partition_via_device(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Result<FsScanOutput, String> {
    let kind_upper = bpb.fs_kind.to_ascii_uppercase();
    if kind_upper == "NTFS" {
        let mut ntfs_res =
            scan_ntfs_streaming_full(dev, bpb, partition_index, skip_hash_above_bytes)?;
        let deep_timeline = match analyze_and_enrich_ntfs(
            dev,
            bpb,
            partition_index,
            &mut ntfs_res.files,
            &ntfs_res.record_timings,
        ) {
            Ok(deep) => {
                ntfs_res.extra_notes.extend(deep.notes);
                deep.timeline_events
            }
            Err(e) => {
                ntfs_res
                    .extra_notes
                    .push(format!("NTFS 深度元数据扫描部分受限: {e}"));
                Vec::new()
            }
        };
        for (idx, f) in ntfs_res.files.iter_mut().enumerate() {
            f.id = idx + 1;
        }
        return Ok(FsScanOutput {
            files: ntfs_res.files,
            alloc_map: ntfs_res.alloc_map,
            deep_timeline,
            extra_notes: ntfs_res.extra_notes,
        });
    }

    if kind_upper == "EXFAT" {
        let (mut files, alloc_map, extra_notes) =
            scan_exfat_volume_full(dev, bpb, partition_index, tz, skip_hash_above_bytes)?;
        for (idx, f) in files.iter_mut().enumerate() {
            f.id = idx + 1;
        }
        return Ok(FsScanOutput {
            files,
            alloc_map,
            deep_timeline: Vec::new(),
            extra_notes,
        });
    }

    if matches!(kind_upper.as_str(), "EXT4" | "EXT3" | "EXT2") {
        let start_sec = if bpb.volume_start_sector > 0 {
            bpb.volume_start_sector
        } else {
            bpb.dbr_sector
        };
        let (mut files, alloc_map, extra_notes) =
            scan_ext4_volume_full(dev, start_sec, partition_index, skip_hash_above_bytes)?;
        for (idx, f) in files.iter_mut().enumerate() {
            f.id = idx + 1;
        }
        return Ok(FsScanOutput {
            files,
            alloc_map,
            deep_timeline: Vec::new(),
            extra_notes,
        });
    }

    if matches!(kind_upper.as_str(), "SQUASHFS" | "CRAMFS" | "ROMFS") {
        let start_sec = if bpb.volume_start_sector > 0 {
            bpb.volume_start_sector
        } else {
            bpb.dbr_sector
        };
        let (mut files, alloc_map, extra_notes) =
            scan_embedded_ro_volume_full(dev, start_sec, partition_index, skip_hash_above_bytes)?;
        for (idx, f) in files.iter_mut().enumerate() {
            f.id = idx + 1;
        }
        return Ok(FsScanOutput {
            files,
            alloc_map,
            deep_timeline: Vec::new(),
            extra_notes,
        });
    }

    let mut fat_res =
        scan_fat_with_recovery_full(dev, bpb, partition_index, tz, skip_hash_above_bytes)?;
    for (idx, f) in fat_res.files.iter_mut().enumerate() {
        f.id = idx + 1;
    }
    Ok(FsScanOutput {
        files: fat_res.files,
        alloc_map: fat_res.alloc_map,
        deep_timeline: Vec::new(),
        extra_notes: fat_res.notes,
    })
}

/// Scans all partitions in `volume` when `volume.partitions.len() > 1` (probing FAT/NTFS/exFAT/EXT4
/// per partition and merging files, `DiskAllocationMap`, and `deep_timeline`); for single/zero
/// partition images, scans `volume.bpb` directly so empty-volume detection (e.g. `Format-2.vhd`) is preserved.
pub fn scan_all_partitions_with_tz(
    stream: &dyn ImageStream,
    volume: &VolumeAnalysis,
    tz: &TimezoneConfig,
) -> Result<FsScanOutput, String> {
    scan_all_partitions_with_options(stream, volume, tz, None)
}

/// Scans all partitions in `volume` with configurable `skip_hash_above_bytes` (pass `Some(0)` for
/// metadata-only fast mounting on large disks). In multi-partition disks, a single failing partition
/// records a warning note and allows remaining partitions to finish instead of aborting the whole disk.
/// Scans an LVM2 Physical Volume partition (`part_start_sector`) by resolving linear VG/LV maps
/// and running native filesystem scanners (EXT4 / FAT / exFAT) inside each Logical Volume,
/// remapping file extents, sectors, and allocation bitmaps back to physical disk offsets.
fn scan_lvm2_pv_partition(
    dev: &dyn VirtualBlockDevice,
    part_start_sector: u64,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Option<Result<FsScanOutput, String>> {
    let vg_opt = match crate::fs::lvm2::probe_lvm2_volume_group(dev, part_start_sector) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let vg = vg_opt?;

    let mut out_files: Vec<ForensicFileEntry> = Vec::new();
    let mut out_alloc = DiskAllocationMap::new(512);
    let mut out_timeline: Vec<TimelineEvent> = Vec::new();
    let mut out_notes: Vec<String> = Vec::new();

    out_notes.push(format!(
        "LVM2 PV (UUID={}) -> VG '{}' (extent_size={} 扇区, 检出 {} 个逻辑卷)",
        vg.pv_uuid,
        vg.vg_name,
        vg.extent_size_sectors,
        vg.logical_volumes.len()
    ));
    out_notes.extend(vg.notes.clone());

    for lv in &vg.logical_volumes {
        let lv_dev = crate::fs::lvm2::Lvm2LogicalVolumeDevice::new(dev, lv.clone());
        let lv_res: Option<Result<FsScanOutput, String>> =
            if crate::fs::ext4::probe_ext4_superblock(&lv_dev, 0).is_some() {
                Some(
                    crate::fs::ext4::scan_ext4_volume_full(
                        &lv_dev,
                        0,
                        partition_index,
                        skip_hash_above_bytes,
                    )
                    .map(|(files, alloc_map, extra_notes)| FsScanOutput {
                        files,
                        alloc_map,
                        deep_timeline: Vec::new(),
                        extra_notes,
                    }),
                )
            } else {
                let lv_stream = LvStreamAdapter { dev: &lv_dev };
                if let Some(bpb) = parse_bpb_at_sector(&lv_stream, 0)
                    .or_else(|| probe_exfat_bpb(&lv_dev, 0))
                    .or_else(|| probe_embedded_ro_bpb(&lv_dev, 0))
                {
                    Some(scan_partition_via_device(
                        &lv_dev,
                        &bpb,
                        partition_index,
                        tz,
                        skip_hash_above_bytes,
                    ))
                } else {
                    None
                }
            };

        match lv_res {
            Some(Ok(mut sub)) => {
                crate::fs::lvm2::remap_lv_file_entries_to_disk(lv, &mut sub.files);
                crate::fs::lvm2::remap_lv_alloc_map_to_disk(lv, &sub.alloc_map, &mut out_alloc);
                let lv_prefix = format!("/{}", lv.lv_name);
                for f in &mut sub.files {
                    if !f.path.starts_with(&lv_prefix) {
                        f.path = if f.path == "/" {
                            lv_prefix.clone()
                        } else {
                            format!("{lv_prefix}{}", f.path)
                        };
                    }
                    if f.parent_dir == "/" {
                        f.parent_dir = lv_prefix.clone();
                    } else if !f.parent_dir.starts_with(&lv_prefix) {
                        f.parent_dir = format!("{lv_prefix}{}", f.parent_dir);
                    }
                }
                for ev in &mut sub.deep_timeline {
                    ev.file_id = ev.file_id.map(|id| out_files.len() + id);
                }
                out_notes.push(format!(
                    "LVM2 LV {}/{}: 检出 {} 个文件",
                    lv.vg_name,
                    lv.lv_name,
                    sub.files.len()
                ));
                out_files.extend(sub.files);
                out_timeline.extend(sub.deep_timeline);
                out_notes.extend(sub.extra_notes);
            }
            Some(Err(e)) => {
                out_notes.push(format!(
                    "LVM2 LV {}/{} 文件系统解析失败: {e}",
                    lv.vg_name, lv.lv_name
                ));
            }
            None => {
                out_notes.push(format!(
                    "LVM2 LV {}/{} 未检测到 EXT4/FAT/NTFS/exFAT 卷头（可能为 Swap 或加密卷）。",
                    lv.vg_name, lv.lv_name
                ));
            }
        }
    }

    if out_files.is_empty() && vg.logical_volumes.is_empty() {
        return None;
    }
    for (idx, f) in out_files.iter_mut().enumerate() {
        f.id = idx + 1;
    }
    Some(Ok(FsScanOutput {
        files: out_files,
        alloc_map: out_alloc,
        deep_timeline: out_timeline,
        extra_notes: out_notes,
    }))
}

struct LvStreamAdapter<'a> {
    dev: &'a dyn VirtualBlockDevice,
}

impl<'a> ImageStream for LvStreamAdapter<'a> {
    fn logical_size(&self) -> u64 {
        self.dev.logical_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.dev.read_at(offset, buf).map_err(std::io::Error::other)
    }
    fn container_info(&self) -> &crate::types::ContainerInfo {
        self.dev.container_info()
    }
}

fn select_matching_bitlocker_cred<'a>(
    creds: &'a [BitLockerCredential],
    partition_index: usize,
    start_sector: u64,
) -> Option<&'a BitLockerCredential> {
    creds
        .iter()
        .find(|c| c.partition_start_sector == Some(start_sector))
        .or_else(|| creds.iter().find(|c| c.partition_index == Some(partition_index)))
        .or_else(|| {
            creds
                .iter()
                .find(|c| c.partition_index.is_none() && c.partition_start_sector.is_none())
        })
        .or_else(|| if creds.len() == 1 { creds.first() } else { None })
}

fn scan_bitlocker_partition(
    parent_dev: &Arc<dyn VirtualBlockDevice>,
    part_start_sector: u64,
    part_sector_count: u64,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
    creds: &[BitLockerCredential],
) -> Option<Result<(FsScanOutput, BitLockerUnlockSpec, u64, Arc<dyn VirtualBlockDevice>), String>> {
    let part_start_byte = part_start_sector.saturating_mul(SECTOR_SIZE);
    let _hdr = probe_bitlocker_header(parent_dev.as_ref(), part_start_byte)?;
    let cred = select_matching_bitlocker_cred(creds, partition_index, part_start_sector)?;
    let part_bytes = part_sector_count.saturating_mul(SECTOR_SIZE);

    let bl_concrete = match BitLockerBlockDevice::open(
        Arc::clone(parent_dev),
        part_start_byte,
        part_bytes,
        Some(partition_index),
        cred,
    ) {
        Ok(d) => Arc::new(d),
        Err(e) => return Some(Err(e)),
    };
    let unlock_spec = bl_concrete.unlock_spec.clone();
    let bl_dev: Arc<dyn VirtualBlockDevice> = bl_concrete;
    let bl_stream = LvStreamAdapter { dev: bl_dev.as_ref() };

    let inner_res = if let Some(bpb) = parse_bpb_at_sector(&bl_stream, 0)
        .or_else(|| probe_exfat_bpb(bl_dev.as_ref(), 0))
        .or_else(|| probe_embedded_ro_bpb(bl_dev.as_ref(), 0))
    {
        scan_partition_via_device(bl_dev.as_ref(), &bpb, partition_index, tz, skip_hash_above_bytes)
    } else if probe_ext4_superblock(bl_dev.as_ref(), 0).is_some() {
        scan_ext4_volume_full(bl_dev.as_ref(), 0, partition_index, skip_hash_above_bytes).map(
            |(files, alloc_map, extra_notes)| FsScanOutput {
                files,
                alloc_map,
                deep_timeline: Vec::new(),
                extra_notes,
            },
        )
    } else {
        Err("BitLocker 卷解密后扇区 0 未识别出有效 NTFS/FAT/exFAT/EXT4/SquashFS/CramFS/RomFS 文件系统（若使用手动 FVEK，请核对传入的是已解封 FVEK 而非 VMK，或核对目标分区编号）。".to_string())
    };

    Some(inner_res.map(|mut out| {
        let sec_sz = bl_dev.sector_size().max(512) as u64;
        for f in &mut out.files {
            if f.extent_blob.is_empty() && f.size > 0 {
                if let Some(sec) = f.first_sector {
                    f.extent_blob = encode_extents(&[(0, sec.saturating_mul(sec_sz), f.size)]);
                }
            }
            if !f.extent_blob.is_empty() {
                f.extent_blob = encode_bitlocker_extent(part_start_byte, &f.extent_blob);
            }
            f.part_start_sector = part_start_sector;
            f.physical_location = format!("BitLocker@{} | {}", part_start_sector, f.physical_location);
        }
        out.extra_notes.insert(
            0,
            format!(
                "BitLocker 分区 #{} (LBA #{}) 已只读解密挂载: {} (方式={})",
                partition_index,
                part_start_sector,
                unlock_spec.encryption_method.as_deref().unwrap_or("BitLocker"),
                unlock_spec.unlock_mode.as_deref().unwrap_or("key")
            ),
        );
        (out, unlock_spec, part_start_byte, bl_dev)
    }))
}

fn scan_partition_generic(
    dev: &dyn VirtualBlockDevice,
    stream: &dyn ImageStream,
    bitlocker_parent: Option<&Arc<dyn VirtualBlockDevice>>,
    part: &crate::types::PartitionInfo,
    active_bpb: Option<&BpbMetrics>,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
    bitlocker_creds: &[BitLockerCredential],
) -> (
    Option<Result<FsScanOutput, String>>,
    Option<(BitLockerUnlockSpec, u64, Arc<dyn VirtualBlockDevice>)>,
) {
    if let Some(bpb) = active_bpb {
        return (
            Some(scan_partition_via_device(dev, bpb, part.index, tz, skip_hash_above_bytes)),
            None,
        );
    }
    if let Some(bpb) = parse_bpb_at_sector(stream, part.start_sector) {
        return (
            Some(scan_partition_via_device(dev, &bpb, part.index, tz, skip_hash_above_bytes)),
            None,
        );
    }
    if let Some(exfat_bpb) = probe_exfat_bpb(dev, part.start_sector) {
        return (
            Some(scan_partition_via_device(dev, &exfat_bpb, part.index, tz, skip_hash_above_bytes)),
            None,
        );
    }
    if probe_ext4_superblock(dev, part.start_sector).is_some() {
        let res = scan_ext4_volume_full(dev, part.start_sector, part.index, skip_hash_above_bytes)
            .map(|(files, alloc_map, extra_notes)| FsScanOutput {
                files,
                alloc_map,
                deep_timeline: Vec::new(),
                extra_notes,
            });
        return (Some(res), None);
    }
    if let Some(ro_bpb) = probe_embedded_ro_bpb(dev, part.start_sector) {
        return (
            Some(scan_partition_via_device(dev, &ro_bpb, part.index, tz, skip_hash_above_bytes)),
            None,
        );
    }
    if let Some(parent_arc) = bitlocker_parent {
        if let Some(bl_res) = scan_bitlocker_partition(
            parent_arc,
            part.start_sector,
            part.sector_count,
            part.index,
            tz,
            skip_hash_above_bytes,
            bitlocker_creds,
        ) {
            return match bl_res {
                Ok((out, spec, part_start_byte, bl_dev)) => {
                    (Some(Ok(out)), Some((spec, part_start_byte, bl_dev)))
                }
                Err(e) => (Some(Err(e)), None),
            };
        }
    }
    if let Some(res) = scan_lvm2_pv_partition(
        dev,
        part.start_sector,
        part.index,
        tz,
        skip_hash_above_bytes,
    ) {
        return (Some(res), None);
    }
    (None, None)
}

/// Device-native partition scanner supporting multi-partition disks, Embedded RO filesystems,
/// LVM2 PVs, and BitLocker partitions when runtime credentials are provided.
pub fn scan_all_partitions_with_context(
    dev: &Arc<dyn VirtualBlockDevice>,
    volume: &VolumeAnalysis,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
    bitlocker_creds: &[BitLockerCredential],
) -> Result<PartitionScanBundle, String> {
    let stream = LvStreamAdapter { dev: dev.as_ref() };
    scan_all_partitions_inner(
        dev.as_ref(),
        &stream,
        Some(dev),
        volume,
        tz,
        skip_hash_above_bytes,
        bitlocker_creds,
    )
}

/// Scans **all** recognized MBR/GPT partitions on a multi-partition image and merges their files,
pub fn scan_all_partitions_with_options(
    stream: &dyn ImageStream,
    volume: &VolumeAnalysis,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Result<FsScanOutput, String> {
    let dev = ImageStreamDeviceAdapter { stream };
    Ok(scan_all_partitions_inner(
        &dev,
        stream,
        None,
        volume,
        tz,
        skip_hash_above_bytes,
        &[],
    )?
    .fs_out)
}

fn scan_all_partitions_inner(
    dev: &dyn VirtualBlockDevice,
    stream: &dyn ImageStream,
    bitlocker_parent: Option<&Arc<dyn VirtualBlockDevice>>,
    volume: &VolumeAnalysis,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
    bitlocker_creds: &[BitLockerCredential],
) -> Result<PartitionScanBundle, String> {
    let mut merged_files: Vec<ForensicFileEntry> = Vec::new();
    let mut merged_alloc = DiskAllocationMap::new(512);
    let mut merged_timeline: Vec<TimelineEvent> = Vec::new();
    let mut merged_notes: Vec<String> = Vec::new();
    let mut bitlocker_spec_out: Option<BitLockerUnlockSpec> = None;
    let mut bitlocker_devs_out: Vec<(u64, Arc<dyn VirtualBlockDevice>)> = Vec::new();

    // Mark MBR/GPT sector 0 metadata
    merged_alloc.mark_byte_range(0, 512);

    if volume.partitions.len() <= 1 {
        let part_idx = volume.partitions.first().map(|p| p.index).unwrap_or(0);
        if let Some(bpb) = volume.bpb.as_ref() {
            let out = scan_partition_via_device(dev, bpb, part_idx, tz, skip_hash_above_bytes)?;
            return Ok(PartitionScanBundle {
                fs_out: out,
                bitlocker_spec: None,
                bitlocker_devs: Vec::new(),
            });
        }
        let fallback_part = volume.partitions.first().cloned().unwrap_or(crate::types::PartitionInfo {
            index: 0,
            start_sector: 0,
            sector_count: dev.logical_size() / SECTOR_SIZE,
            type_desc: "Volume".to_string(),
            bootable: false,
        });
        let (part_res, bl_unlocked) = scan_partition_generic(
            dev,
            stream,
            bitlocker_parent,
            &fallback_part,
            None,
            tz,
            skip_hash_above_bytes,
            bitlocker_creds,
        );
        if let Some(res) = part_res {
            let out = res?;
            let (bl_spec, bl_devs) = match bl_unlocked {
                Some((spec, p_start, bl_dev)) => (Some(spec), vec![(p_start, bl_dev)]),
                None => (None, Vec::new()),
            };
            return Ok(PartitionScanBundle {
                fs_out: out,
                bitlocker_spec: bl_spec,
                bitlocker_devs: bl_devs,
            });
        }
        if probe_bitlocker_header(dev, fallback_part.start_sector.saturating_mul(SECTOR_SIZE)).is_some() {
            merged_notes.push(format!(
                "分区 #{} (LBA #{}) 检测到 BitLocker (-FVE-FS-) 加密卷；请提供 48 位恢复密钥或 FVEK 后重新入库以只读解密挂载。",
                fallback_part.index, fallback_part.start_sector
            ));
            return Ok(PartitionScanBundle {
                fs_out: FsScanOutput {
                    files: Vec::new(),
                    alloc_map: merged_alloc,
                    deep_timeline: Vec::new(),
                    extra_notes: merged_notes,
                },
                bitlocker_spec: None,
                bitlocker_devs: Vec::new(),
            });
        }
        if fallback_part.type_desc.contains("ZFS")
            || fallback_part.type_desc.contains("LUKS")
            || volume.anomaly_message.contains("ZFS")
            || volume.anomaly_message.contains("LUKS")
        {
            if !volume.anomaly_message.trim().is_empty() {
                merged_notes.push(volume.anomaly_message.clone());
            } else {
                merged_notes.push(format!(
                    "分区 #{} (LBA #{}, 类型 {}) 检测到 {}，当前版本暂不支持自动挂载文件树。",
                    fallback_part.index, fallback_part.start_sector, fallback_part.type_desc, fallback_part.type_desc
                ));
            }
            return Ok(PartitionScanBundle {
                fs_out: FsScanOutput {
                    files: Vec::new(),
                    alloc_map: merged_alloc,
                    deep_timeline: Vec::new(),
                    extra_notes: merged_notes,
                },
                bitlocker_spec: None,
                bitlocker_devs: Vec::new(),
            });
        }
        return Err("未获得有效 BPB 参数。".to_string());
    }

    let mut succeeded_partitions = 0usize;
    let mut last_part_err: Option<String> = None;

    for part in &volume.partitions {
        let active_matches_part = volume.bpb.as_ref().filter(|b| {
            let vol_s = if b.volume_start_sector > 0 {
                b.volume_start_sector
            } else {
                b.dbr_sector
            };
            vol_s == part.start_sector || b.dbr_sector == part.start_sector
        });

        let (part_res, bl_unlocked) = scan_partition_generic(
            dev,
            stream,
            bitlocker_parent,
            part,
            active_matches_part,
            tz,
            skip_hash_above_bytes,
            bitlocker_creds,
        );
        if let Some((spec, p_start, bl_dev)) = bl_unlocked {
            if bitlocker_spec_out.is_none() {
                bitlocker_spec_out = Some(spec);
            }
            bitlocker_devs_out.push((p_start, bl_dev));
        }

        let part_out_opt = match part_res {
            Some(Ok(out)) => {
                succeeded_partitions += 1;
                Some(out)
            }
            Some(Err(e)) => {
                merged_notes.push(format!(
                    "分区 #{} (起始扇区 #{}, 类型 {}) 扫描受限并跳过: {e}",
                    part.index, part.start_sector, part.type_desc
                ));
                last_part_err = Some(e);
                None
            }
            None => {
                if probe_bitlocker_header(dev, part.start_sector.saturating_mul(SECTOR_SIZE)).is_some() {
                    merged_notes.push(format!(
                        "分区 #{} (起始扇区 #{}) 为 BitLocker (-FVE-FS-) 加密卷（未提供解锁密钥，已保留原始加密分卷视图）。",
                        part.index, part.start_sector
                    ));
                } else {
                    merged_notes.push(format!(
                        "分区 #{} (起始扇区 #{}, 类型 {}) 未识别到可挂载文件系统，已跳过。",
                        part.index, part.start_sector, part.type_desc
                    ));
                }
                None
            }
        };

        if let Some(mut out) = part_out_opt {
            for ev in &mut out.deep_timeline {
                ev.file_id = ev.file_id.map(|id| merged_files.len() + id);
            }
            *merged_alloc.inner_mut() |= out.alloc_map.inner();
            merged_files.extend(out.files);
            merged_timeline.extend(out.deep_timeline);
            merged_notes.extend(out.extra_notes);
        }
    }

    if succeeded_partitions == 0 && merged_files.is_empty() {
        if let Some(err) = last_part_err {
            return Err(err);
        }
        if !merged_notes.is_empty()
            && volume.partitions.iter().any(|p| {
                p.type_desc.contains("BitLocker")
                    || p.type_desc.contains("ZFS")
                    || p.type_desc.contains("LUKS")
            })
        {
            return Ok(PartitionScanBundle {
                fs_out: FsScanOutput {
                    files: Vec::new(),
                    alloc_map: merged_alloc,
                    deep_timeline: Vec::new(),
                    extra_notes: merged_notes,
                },
                bitlocker_spec: bitlocker_spec_out,
                bitlocker_devs: bitlocker_devs_out,
            });
        }
        return Err("多分区卷中未能成功解析任何文件系统。".to_string());
    }

    for (idx, f) in merged_files.iter_mut().enumerate() {
        f.id = idx + 1;
    }
    for (idx, ev) in merged_timeline.iter_mut().enumerate() {
        ev.id = (idx + 1) as u64;
    }

    Ok(PartitionScanBundle {
        fs_out: FsScanOutput {
            files: merged_files,
            alloc_map: merged_alloc,
            deep_timeline: merged_timeline,
            extra_notes: merged_notes,
        },
        bitlocker_spec: bitlocker_spec_out,
        bitlocker_devs: bitlocker_devs_out,
    })
}

/// 扫描指定激活引导扇区下的文件系统，返回结构化取证文件条目列表（兼容旧调用签名）。
pub fn scan_filesystem(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
) -> Result<Vec<ForensicFileEntry>, String> {
    Ok(scan_partition_with_tz(stream, bpb, 0, &TimezoneConfig::default(), None)?.files)
}

/// Reads an arbitrary `[offset, offset + len)` byte window of `entry` directly via
/// `entry.extent_blob` using $O(\log N)$ binary search without full-file allocation.
pub fn read_entry_bytes_via_device(
    dev: &dyn VirtualBlockDevice,
    entry: &ForensicFileEntry,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    if len == 0 || offset >= entry.size {
        return Ok(Vec::new());
    }
    if entry.extent_blob.is_empty() {
        if entry.recoverability_state == "IndexSlack" {
            return Err("该条目仅从 $I30 索引 Slack 恢复文件名与元数据，无物理数据流映射。".to_string());
        }
        return Err(format!("文件 {} 缺少 extent_blob 映射信息，无法按偏移读取。", entry.path));
    }
    if entry.extent_blob.starts_with(SQFS_EXTENT_MAGIC)
        || entry.extent_blob.starts_with(CRAM_EXTENT_MAGIC)
    {
        return read_embedded_ro_window(dev, &entry.extent_blob, offset, len);
    }
    read_from_extent_blob(dev, &entry.extent_blob, entry.size, offset, len)
}

/// Reads an arbitrary byte window from `entry`, transparently routing `BLKR`-wrapped BitLocker
/// extents to the matching unlocked `BitLockerBlockDevice` when provided.
pub fn read_entry_bytes_via_device_with_bitlocker(
    dev: &dyn VirtualBlockDevice,
    bl_devs: &[(u64, Arc<dyn VirtualBlockDevice>)],
    entry: &ForensicFileEntry,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    if let Some((part_start, inner_blob)) = crate::block_dev::decode_bitlocker_extent(&entry.extent_blob) {
        if let Some((_, bl_dev)) = bl_devs.iter().find(|(ps, _)| *ps == part_start) {
            let mut inner_entry = entry.clone();
            inner_entry.extent_blob = inner_blob.to_vec();
            return read_entry_bytes_via_device(bl_dev.as_ref(), &inner_entry, offset, len);
        }
        return Err(format!(
            "文件 '{}' 位于 BitLocker 加密分区（偏移 0x{:X}），尚未解锁该分区。",
            entry.path, part_start
        ));
    }
    read_entry_bytes_via_device(dev, entry, offset, len)
}

fn prepare_export_dest(
    case_dir: &Path,
    entry: &ForensicFileEntry,
) -> Result<(std::path::PathBuf, String), String> {
    let exports_dir = case_dir.join("exports");
    fs::create_dir_all(&exports_dir)
        .map_err(|e| format!("创建案件 exports 目录失败: {e}"))?;

    let invalid = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];
    let safe_base: String = entry
        .name
        .chars()
        .map(|c| if invalid.contains(&c) || c.is_control() { '_' } else { c })
        .collect();
    let safe_base = if safe_base.trim().is_empty() {
        format!("file_{}", entry.id)
    } else {
        safe_base
    };

    let dest_path = exports_dir.join(&safe_base);
    Ok((dest_path, safe_base))
}

/// Streams a file entry in 64 KiB chunks from `VirtualBlockDevice` into `case_dir/exports/`
/// so multi-GiB files export safely without OOM.
pub fn export_entry_copy_from_device(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    entry: &ForensicFileEntry,
    case_dir: &Path,
    actor: &str,
) -> Result<ExportRecord, String> {
    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return Err(
            "该条目仅包含 NTFS $I30 索引页 Slack 元数据残片（无文件实体数据流），不支持导出文件副本。"
                .to_string(),
        );
    }
    let (dest_path, safe_base) = prepare_export_dest(case_dir, entry)?;
    let mut out_file = tempfile::NamedTempFile::new_in(dest_path.parent().ok_or("缺少导出目录")?)
        .map_err(|e| format!("创建导出临时文件失败: {e}"))?;
    let mut sha = Sha256::new();
    let mut written: u64 = 0;

    if !entry.extent_blob.is_empty() {
        let runs = decode_extents(&entry.extent_blob)?;
        let mut offset = 0u64;
        while offset < entry.size {
            let step = (entry.size - offset).min(EXPORT_STREAM_CHUNK as u64) as usize;
            let chunk = read_from_runs(dev, &runs, entry.size, offset, step)?;
            if chunk.is_empty() {
                break;
            }
            out_file
                .write_all(&chunk)
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            sha.update(&chunk);
            written += chunk.len() as u64;
            offset += chunk.len() as u64;
        }
    } else if entry.size > 0 && entry.fs_kind == "NTFS" {
        let rec_num = entry
            .mft_record_num
            .ok_or_else(|| "NTFS 文件缺少 MFT 记录编号，无法导出。".to_string())?;
        let vol_start = if entry.part_start_sector > 0 {
            entry.part_start_sector
        } else if bpb.volume_start_sector > 0 {
            bpb.volume_start_sector
        } else {
            bpb.dbr_sector
        };
        let stream_adapter = DeviceImageStreamAdapter { dev };
        let base_byte = vol_start * SECTOR_SIZE;
        let part_bytes = bpb
            .total_sectors
            .saturating_mul(bpb.bytes_per_sector.max(512) as u64)
            .max(dev.logical_size().saturating_sub(base_byte));
        let mut slice = PartitionSlice::new(&stream_adapter, base_byte, part_bytes);
        let ntfs =
            Ntfs::new(&mut slice).map_err(|e| format!("重新挂载 NTFS 提取数据流失败: {e}"))?;
        let tf = ntfs
            .file(&mut slice, rec_num)
            .map_err(|e| format!("读取 NTFS MFT #{rec_num} 失败: {e}"))?;
        let sname = entry.ads_stream_name.as_deref().unwrap_or("");
        let mut found = false;
        let mut iter = tf.attributes();
        while let Some(res) = iter.next(&mut slice) {
            let item = res.map_err(|e| format!("遍历 $DATA 属性失败: {e}"))?;
            let attr = item
                .to_attribute()
                .map_err(|e| format!("解析 $DATA 属性失败: {e}"))?;
            if matches!(attr.ty(), Ok(NtfsAttributeType::Data)) {
                let attr_name = attr.name().map(|n| n.to_string_lossy()).unwrap_or_default();
                if attr_name == sname || attr_name.eq_ignore_ascii_case(sname) {
                    let val = attr
                        .value(&mut slice)
                        .map_err(|e| format!("定位 $DATA 数据值失败: {e}"))?;
                    let mut attached = val.attach(&mut slice);
                    let mut buf = [0u8; EXPORT_STREAM_CHUNK];
                    loop {
                        let n = attached
                            .read(&mut buf)
                            .map_err(|e| format!("读取 NTFS 数据流失败: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        out_file
                            .write_all(&buf[..n])
                            .map_err(|e| format!("写入导出文件失败: {e}"))?;
                        sha.update(&buf[..n]);
                        written += n as u64;
                    }
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(format!("未找到 MFT #{rec_num} 的 $DATA 流 ({sname})。"));
        }
    } else if entry.size > 0 {
        if let Some(first_sec) = entry.first_sector {
            let start_byte = first_sec * SECTOR_SIZE;
            let mut offset = 0u64;
            let mut buf = vec![0u8; EXPORT_STREAM_CHUNK];
            while offset < entry.size {
                let step = (entry.size - offset).min(EXPORT_STREAM_CHUNK as u64) as usize;
                let n = dev.read_at(start_byte + offset, &mut buf[..step])?;
                if n == 0 {
                    break;
                }
                out_file
                    .write_all(&buf[..n])
                    .map_err(|e| format!("写入导出文件失败: {e}"))?;
                sha.update(&buf[..n]);
                written += n as u64;
                offset += n as u64;
            }
        }
    }

    out_file
        .flush()
        .map_err(|e| format!("刷新导出副本失败: {e}"))?;

    let sha256 = hex::encode(sha.finalize());
    finish_entry_copy(out_file, &dest_path, &safe_base, entry, case_dir, actor, written, sha256)
}

/// Publish an export atomically. Two callers requesting the same filename both retain their copy.
pub fn publish_export_copy(mut out_file: tempfile::NamedTempFile, dest_path: &Path) -> Result<PathBuf, String> {
    out_file.as_file().sync_all().map_err(|e| e.to_string())?;
    let mut candidate = dest_path.to_path_buf();
    let mut suffix = 0u64;
    loop {
        match out_file.persist_noclobber(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
                out_file = err.file;
                suffix += 1;
                let stem = dest_path.file_stem().unwrap_or_default().to_string_lossy();
                let ext = dest_path
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy()))
                    .unwrap_or_default();
                candidate = dest_path.with_file_name(format!("{stem}_{suffix}{ext}"));
            }
            Err(err) => return Err(format!("发布导出副本失败: {}", err.error)),
        }
    }
}

/// Use the same source-aware reader as MCP, preserving legacy NTFS resident stream recovery.
pub fn export_source_entry_copy(
    pool: &crate::block_dev::DevicePool,
    source: &crate::case_store::SourceEvidenceMeta,
    entry: &ForensicFileEntry,
    case_dir: &Path,
    actor: &str,
) -> Result<ExportRecord, String> {
    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return Err("该条目仅有索引元数据，无法导出正文。".into());
    }
    // Legacy rows may not carry the normalized source id yet.
    let mut resolved = std::borrow::Cow::Borrowed(entry);
    if entry.source_id.is_empty() {
        resolved.to_mut().source_id = source.source_id.clone();
    }
    let entry = resolved.as_ref();
    if entry.extent_blob.is_empty() && entry.size > 0 && entry.fs_kind == "NTFS" {
        let dev = pool.get_or_open(case_dir, source)?;
        let store = crate::case_sqlite::CaseSqliteStore::open_or_create(case_dir)?;
        let vol = store.load_source_volume(&source.source_id)?.map(|(_, v)| v);
        let bpb = vol.and_then(|v| v.bpb).unwrap_or_default();
        export_entry_copy_from_device(dev.as_ref(), &bpb, entry, case_dir, actor)
    } else {
        let (dest, name) = prepare_export_dest(case_dir, entry)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dest.parent().ok_or("缺少导出目录")?)
            .map_err(|err| err.to_string())?;
        let (written, digest, _) = crate::block_dev::stream_source_entry_slice_to_writer(
            case_dir, pool, source, entry, 0, entry.size, &mut tmp,
        )?;
        finish_entry_copy(tmp, &dest, &name, entry, case_dir, actor, written, digest)
    }
}

fn finish_entry_copy(
    out_file: tempfile::NamedTempFile, dest_path: &Path, safe_base: &str, entry: &ForensicFileEntry,
    case_dir: &Path, actor: &str, written: u64, sha256: String,
) -> Result<ExportRecord, String> {
    if written != entry.size {
        return Err(format!(
            "导出不完整：应有 {} 字节，实际读取 {written} 字节",
            entry.size
        ));
    }
    if entry.sha256.len() == 64 && !entry.sha256.eq_ignore_ascii_case(&sha256) {
        return Err("导出内容与索引 SHA-256 不一致".into());
    }
    let dest_path = publish_export_copy(out_file, dest_path)?;
    let file_name = dest_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| safe_base.to_owned());
    let rel_path = format!("exports/{file_name}");
    let abs_path = dest_path.to_string_lossy().replace('\\', "/");

    let source_path = if entry.source_id.is_empty() {
        entry.path.clone()
    } else {
        format!("[{}] {}", entry.source_id, entry.path)
    };
    append_log(
        case_dir,
        actor,
        "FILE_EXPORT",
        &format!(
            "{} -> {} (SHA-256: {})",
            source_path,
            rel_path,
            &sha256[..16]
        ),
        AuditStatus::Success,
    )?;

    Ok(ExportRecord {
        source_path,
        export_rel_path: rel_path,
        export_abs_path: abs_path,
        size_bytes: written,
        sha256,
        exported_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    })
}

/// 将选中文件的完整数据流从原始镜像只读提取保存到案件目录 `exports/` 子目录，
/// 计算导出副本 SHA-256 并写入 `FILE_EXPORT` 只读审计日志。
pub fn export_entry_copy(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
    entry: &ForensicFileEntry,
    case_dir: &Path,
    actor: &str,
) -> Result<ExportRecord, String> {
    let dev = ImageStreamDeviceAdapter { stream };
    export_entry_copy_from_device(&dev, bpb, entry, case_dir, actor)
}

const BLOCKED_OPEN_EXTS: &[&str] = &[
    "exe", "dll", "sys", "drv", "com", "scr", "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "msi", "msp", "pif", "lnk", "reg", "cpl", "msc", "jar",
    "inf", "scf", "url", "chm", "vxd", "ocx", "ade", "adp", "bas", "crt", "hlp", "ins", "isp",
    "mda", "mdb", "mde", "mdt", "mdw", "mdz", "ops", "pcd", "prf", "prg", "shb", "shs", "vb",
    "vsmacros", "ws", "application", "appref-ms", "iso", "vhd", "vhdx", "vmdk", "img", "dd",
    "raw", "e01",
];

fn sanitize_preview_component(raw: &str, fallback_id: usize) -> String {
    let invalid = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];
    let clean: String = raw
        .chars()
        .map(|c| if invalid.contains(&c) || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = clean.trim().trim_matches('.');
    if trimmed.is_empty() {
        format!("file_{fallback_id}")
    } else {
        trimmed.to_string()
    }
}

/// Checks whether a `ForensicFileEntry` can be safely extracted and opened in an external OS viewer.
/// Returns `Err((is_security_block, human_message))` when unsafe or non-openable.
pub fn validate_safe_open_entry(entry: &ForensicFileEntry) -> Result<(), (bool, String)> {
    let ext = entry.extension.trim().trim_start_matches('.').to_ascii_lowercase();
    let name_ext = Path::new(&entry.name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let hex = entry.header_hex_16.trim().to_ascii_uppercase();
    let exec_magic = hex.starts_with("4D 5A")
        || hex.starts_with("7F 45 4C 46")
        || hex.starts_with("CA FE BA BE")
        || hex.starts_with("FE ED FA CE")
        || hex.starts_with("FE ED FA CF")
        || hex.starts_with("CE FA ED FE")
        || hex.starts_with("CF FA ED FE")
        || hex.starts_with("4C 00 00 00 01 14 02 00");

    if exec_magic
        || BLOCKED_OPEN_EXTS.contains(&ext.as_str())
        || BLOCKED_OPEN_EXTS.contains(&name_ext.as_str())
    {
        return Err((
            true,
            "安全拦截：禁止直接打开可执行程序、脚本、快捷方式或磁盘镜像，请使用右侧 Strings / Hex 只读检视。"
                .to_string(),
        ));
    }

    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return Err((
            false,
            "该条目仅来自 NTFS $I30 索引 Slack 元数据残片（无文件实体数据流），无法作为文件打开。"
                .to_string(),
        ));
    }

    if entry.size == 0 || entry.recoverability_state == "Overwritten" {
        return Err((
            false,
            "该条目数据区为空或簇链已被后续写入完全覆写（0% 有效），无法打开文件正文。"
                .to_string(),
        ));
    }

    if entry.name.starts_with("$I")
        && entry.recycle_orig_path.is_some()
        && infer_preview_extension(entry).is_none()
    {
        let orig = entry.recycle_orig_path.as_deref().unwrap_or("");
        return Err((
            false,
            format!(
                "{} 是回收站 $I 元数据索引记录（原路径: {orig}），请直接双击同目录下配对的 $R 数据文件查看内容。",
                entry.name
            ),
        ));
    }

    Ok(())
}

/// Infers a safe viewer file extension from `header_hex_16` (and penetrated text hints)
/// when a recoverable file uses `.tmp`/empty extension or spoofed extension.
pub fn infer_preview_extension(entry: &ForensicFileEntry) -> Option<&'static str> {
    let hex = entry.header_hex_16.trim().to_ascii_uppercase();
    let preview_lower = if !entry.searchable_text.is_empty() {
        entry.searchable_text.to_ascii_lowercase()
    } else {
        entry.strings_preview.to_ascii_lowercase()
    };

    if hex.starts_with("D0 CF 11 E0") {
        if preview_lower.contains("workbook") && !preview_lower.contains("worddocument") {
            return Some("xls");
        }
        if preview_lower.contains("powerpoint document") {
            return Some("ppt");
        }
        return Some("doc");
    }
    if hex.starts_with("50 4B 03 04") {
        if preview_lower.contains("word/") || preview_lower.contains("document.xml") {
            return Some("docx");
        }
        if preview_lower.contains("xl/") || preview_lower.contains("workbook.xml") {
            return Some("xlsx");
        }
        if preview_lower.contains("ppt/") || preview_lower.contains("slides/") {
            return Some("pptx");
        }
        return Some("zip");
    }
    if hex.starts_with("FF D8 FF") {
        return Some("jpg");
    }
    if hex.starts_with("89 50 4E 47") {
        return Some("png");
    }
    if hex.starts_with("47 49 46 38") {
        return Some("gif");
    }
    if hex.starts_with("42 4D") {
        return Some("bmp");
    }
    if hex.starts_with("25 50 44 46") {
        return Some("pdf");
    }
    if hex.starts_with("52 49 46 46") {
        let bytes: Vec<&str> = hex.split_whitespace().collect();
        if bytes.len() >= 12 {
            let tag = [bytes[8], bytes[9], bytes[10], bytes[11]];
            if tag == ["57", "45", "42", "50"] {
                return Some("webp");
            }
            if tag == ["57", "41", "56", "45"] {
                return Some("wav");
            }
        }
    }
    None
}

fn clear_readonly_if_exists(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn set_readonly_flag(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(path, perms);
    }
}

/// Copies an exported evidence file into `case_dir/exports/.preview/` with read-only permissions
/// so external apps never mutate canonical `exports/` hashes, while resolving `.tmp`/partial files cleanly.
pub fn stage_readonly_preview_copy(
    case_dir: &Path,
    entry: &ForensicFileEntry,
    exported_abs_path: &Path,
) -> Result<PathBuf, String> {
    if !exported_abs_path.is_file() {
        return Err(format!(
            "导出副本不存在，无法打开预览: {}",
            exported_abs_path.display()
        ));
    }

    let preview_dir = case_dir.join("exports").join(".preview");
    fs::create_dir_all(&preview_dir)
        .map_err(|e| format!("创建只读预览缓存目录失败: {e}"))?;

    let raw_stem = Path::new(&entry.name)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&entry.name);
    let safe_stem = sanitize_preview_component(raw_stem, entry.id);

    let magic_ext = infer_preview_extension(entry);
    let hex_upper = entry.header_hex_16.trim().to_ascii_uppercase();
    if entry.recoverability_state == "PartialReallocated"
        && magic_ext.is_none()
        && hex_upper.starts_with("00 00 00 00")
    {
        let raw_bytes = fs::read(exported_abs_path)
            .map_err(|e| format!("读取部分覆写副本失败: {e}"))?;
        let first_nz = raw_bytes.iter().position(|&b| b != 0).unwrap_or(raw_bytes.len());
        let mut extracted_chunks = Vec::new();
        for chunk in raw_bytes[first_nz..].chunks(256 * 1024).take(16) {
            let txt = crate::strings_ioc::extract_searchable_text(chunk);
            if !txt.trim().is_empty() {
                extracted_chunks.push(txt);
            }
        }
        let recovered_body = if extracted_chunks.is_empty() {
            entry.strings_preview.clone()
        } else {
            extracted_chunks.join("\n")
        };

        let dest = preview_dir.join(format!("{safe_stem}_id{}.recovered.txt", entry.id));
        clear_readonly_if_exists(&dest);
        let content = format!(
            "\u{FEFF}== Sea Tool 部分覆写文件只读文本恢复 ==\r\n原路径: {}\r\n文件大小: {} B\r\n完整性: {}% ({})\r\n说明: 文件头部簇已被覆写清零，以下为剩余未覆写簇提取出的可读文本。\r\n========================================\r\n\r\n{}\r\n",
            entry.path,
            entry.size,
            entry.integrity_pct,
            entry.recoverability_note,
            recovered_body.replace("\r\n", "\n").replace('\n', "\r\n")
        );
        fs::write(&dest, content.as_bytes())
            .map_err(|e| format!("写入只读恢复文本副本失败: {e}"))?;
        set_readonly_flag(&dest);
        return Ok(dest);
    }

    let raw_ext = entry.extension.trim().trim_start_matches('.').to_ascii_lowercase();
    let generic_ext = matches!(raw_ext.as_str(), "" | "tmp" | "bak" | "old" | "dat" | "bin");
    let target_ext = if generic_ext || entry.sig_mismatch {
        magic_ext.unwrap_or(if raw_ext.is_empty() {
            if entry.has_visible_strings { "txt" } else { "bin" }
        } else {
            raw_ext.as_str()
        })
    } else {
        raw_ext.as_str()
    };

    let dest = preview_dir.join(format!("{safe_stem}_id{}.{target_ext}", entry.id));
    if let (Ok(dest_meta), Ok(src_meta)) = (fs::metadata(&dest), fs::metadata(exported_abs_path)) {
        if dest_meta.is_file()
            && dest_meta.len() == src_meta.len()
            && dest_meta.permissions().readonly()
        {
            return Ok(dest);
        }
    }
    clear_readonly_if_exists(&dest);
    if fs::copy(exported_abs_path, &dest).is_err() {
        for idx in 1..32 {
            let alt = preview_dir.join(format!("{safe_stem}_id{}_{idx}.{target_ext}", entry.id));
            if fs::copy(exported_abs_path, &alt).is_ok() {
                set_readonly_flag(&alt);
                return Ok(alt);
            }
        }
        fs::copy(exported_abs_path, &dest)
            .map_err(|e| format!("生成只读预览副本失败: {e}"))?;
    }
    set_readonly_flag(&dest);
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{encode_extents, PartitionInfo, SPARSE_EXTENT_DISK_OFFSET};
    use tempfile::TempDir;

    struct MemDev {
        data: Vec<u8>,
        info: ContainerInfo,
    }
    impl VirtualBlockDevice for MemDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }
        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            if offset >= self.data.len() as u64 {
                return Ok(0);
            }
            let n = ((self.data.len() as u64) - offset).min(buf.len() as u64) as usize;
            buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
            Ok(n)
        }
    }

    #[test]
    fn probe_tsk_status_uses_pure_rust_without_shell() {
        let status = probe_tsk_status();
        assert!(status.contains("纯 Rust"));
        assert!(status.contains("Zero-Shell"));
    }

    #[test]
    fn extent_arbitrary_offset_read_and_streaming_export_64k_chunks() {
        let tmp = TempDir::new().unwrap();
        let case_dir = tmp.path().join("case");
        fs::create_dir_all(&case_dir).unwrap();

        let mut disk = vec![0u8; 256 * 1024];
        // Fragment 1: logical [0..70_000) at disk 16_384
        for i in 0..70_000 {
            disk[16_384 + i] = (i % 251) as u8;
        }
        // Fragment 2: logical [70_000..74_096) sparse zeroes
        // Fragment 3: logical [74_096..140_000) at disk 120_000
        for i in 0..65_904 {
            disk[120_000 + i] = ((i + 7) % 251) as u8;
        }

        let runs = vec![
            (0u64, 16_384u64, 70_000u64),
            (70_000u64, SPARSE_EXTENT_DISK_OFFSET, 4_096u64),
            (74_096u64, 120_000u64, 65_904u64),
        ];
        let entry = ForensicFileEntry {
            id: 1,
            path: "/big_fragmented.bin".to_string(),
            parent_dir: "/".to_string(),
            name: "big_fragmented.bin".to_string(),
            extension: "bin".to_string(),
            size: 140_000,
            extent_blob: encode_extents(&runs),
            fs_kind: "FAT32".to_string(),
            ..Default::default()
        };

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };

        // Arbitrary offset read straddling fragment 1 -> sparse gap -> fragment 3
        let slice = read_entry_bytes_via_device(&dev, &entry, 69_990, 4120).unwrap();
        assert_eq!(slice.len(), 4120);
        assert_eq!(slice[0], (69_990 % 251) as u8);
        assert!(slice[10..10 + 4096].iter().all(|&b| b == 0));
        assert_eq!(slice[10 + 4096], (7 % 251) as u8);

        // Streaming 64 KiB export
        let bpb = BpbMetrics::default();
        let rec = export_entry_copy_from_device(&dev, &bpb, &entry, &case_dir, "tester").unwrap();
        assert_eq!(rec.size_bytes, 140_000);
        let exported = fs::read(&rec.export_abs_path).unwrap();
        assert_eq!(exported.len(), 140_000);
        assert_eq!(hex::encode(Sha256::digest(&exported)), rec.sha256);
    }

    #[test]
    fn partial_reads_retry_and_incomplete_exports_never_publish() {
        struct ShortDevice(MemDev);
        impl VirtualBlockDevice for ShortDevice {
            fn logical_size(&self) -> u64 {
                self.0.logical_size()
            }
            fn container_info(&self) -> &ContainerInfo {
                self.0.container_info()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
                let len = buf.len().min(2);
                self.0.read_at(offset, &mut buf[..len])
            }
        }
        let tmp = TempDir::new().unwrap();
        let dev = ShortDevice(MemDev {
            data: b"ABCD".to_vec(),
            info: ContainerInfo::default(),
        });
        let mut entry = ForensicFileEntry {
            id: 1,
            name: "proof.txt".into(),
            path: "/proof.txt".into(),
            size: 4,
            extent_blob: encode_extents(&[(0, 0, 4)]),
            sha256: crate::hasher::hash_bytes(b"ABCD").sha256,
            ..Default::default()
        };
        let bpb = BpbMetrics::default();
        let rec = export_entry_copy_from_device(&dev, &bpb, &entry, tmp.path(), "test").unwrap();
        assert_eq!(fs::read(rec.export_abs_path).unwrap(), b"ABCD");
        assert_eq!(
            crate::case_sqlite::read_entry_window(&dev, &entry, 0, 4).unwrap(),
            b"ABCD"
        );
        entry.sha256 = "0".repeat(64);
        assert!(export_entry_copy_from_device(&dev, &bpb, &entry, tmp.path(), "test").is_err());
        entry.size = 5;
        entry.extent_blob = encode_extents(&[(0, 0, 5)]);
        assert!(export_entry_copy_from_device(&dev, &bpb, &entry, tmp.path(), "test").is_err());
        entry.sha256.clear();
        entry.extent_blob = encode_extents(&[(0, 0, 4)]);
        assert!(export_entry_copy_from_device(&dev, &bpb, &entry, tmp.path(), "test").is_err());
        assert_eq!(fs::read_dir(tmp.path().join("exports")).unwrap().count(), 1);
        assert_eq!(crate::audit_logger::count_logs(tmp.path()), 1);
    }

    #[test]
    fn multi_partition_scan_merges_fat16_and_ext4_with_alloc_map() {
        let mut disk = vec![0u8; 512 * 512]; // 256 KiB
        // Partition 1 at sector 2: FAT16
        let p1_sec = 2usize;
        let dbr = &mut disk[p1_sec * 512..(p1_sec + 1) * 512];
        dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        dbr[13] = 1; // 1 sec/cluster
        dbr[14..16].copy_from_slice(&1u16.to_le_bytes());
        dbr[16] = 1;
        dbr[17..19].copy_from_slice(&16u16.to_le_bytes());
        dbr[19..21].copy_from_slice(&100u16.to_le_bytes());
        dbr[21] = 0xF8;
        dbr[22..24].copy_from_slice(&1u16.to_le_bytes());
        dbr[0x26] = 0x29;
        dbr[0x36..0x39].copy_from_slice(b"FAT");
        dbr[510] = 0x55;
        dbr[511] = 0xAA;
        // FAT1 at sector 3, FDT at sector 4 (16*32=512B), data_start at sector 5
        disk[3 * 512..3 * 512 + 6].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        disk[5 * 512..5 * 512 + 9].copy_from_slice(b"part1_fat");
        let fdt = &mut disk[4 * 512..4 * 512 + 32];
        fdt[0..11].copy_from_slice(b"P1      TXT");
        fdt[11] = 0x20;
        fdt[26..28].copy_from_slice(&2u16.to_le_bytes());
        fdt[28..32].copy_from_slice(&9u32.to_le_bytes());

        // Partition 2 at sector 128 (64 KiB offset): minimal EXT4 with 1024 B blocks
        let p2_sec = 128usize;
        let p2_off = p2_sec * 512;
        let bs = 1024usize;
        let sb = &mut disk[p2_off + 1024..p2_off + 2048];
        sb[0x00..0x04].copy_from_slice(&16u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // first_data_block=1 for 1K blocks
        sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // 1024 B blocks
        sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&16u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes());
        sb[0x60..0x64].copy_from_slice(&0x0040u32.to_le_bytes());

        // BGDT at block 2 (p2_off + 2048): block_bitmap=3, inode_bitmap=4, inode_table=5
        disk[p2_off + 2 * bs..p2_off + 2 * bs + 4].copy_from_slice(&3u32.to_le_bytes());
        disk[p2_off + 2 * bs + 4..p2_off + 2 * bs + 8].copy_from_slice(&4u32.to_le_bytes());
        disk[p2_off + 2 * bs + 8..p2_off + 2 * bs + 12].copy_from_slice(&5u32.to_le_bytes());
        disk[p2_off + 3 * bs] = 0xFF;

        // Root inode #2 at block 5 + 128 -> dir block 10
        let i2_off = p2_off + 5 * bs + 128;
        disk[i2_off..i2_off + 2].copy_from_slice(&0x4000u16.to_le_bytes());
        disk[i2_off + 4..i2_off + 8].copy_from_slice(&(bs as u32).to_le_bytes());
        disk[i2_off + 0x1A..i2_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
        disk[i2_off + 0x20..i2_off + 0x24].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        disk[i2_off + 0x28..i2_off + 0x2A].copy_from_slice(&0xF30Au16.to_le_bytes());
        disk[i2_off + 0x2A..i2_off + 0x2C].copy_from_slice(&1u16.to_le_bytes());
        disk[i2_off + 0x34..i2_off + 0x38].copy_from_slice(&0u32.to_le_bytes());
        disk[i2_off + 0x38..i2_off + 0x3A].copy_from_slice(&1u16.to_le_bytes());
        disk[i2_off + 0x3C..i2_off + 0x40].copy_from_slice(&10u32.to_le_bytes());

        // File inode #12 -> block 11
        let i12_off = p2_off + 5 * bs + 11 * 128;
        disk[i12_off..i12_off + 2].copy_from_slice(&0x8000u16.to_le_bytes());
        disk[i12_off + 4..i12_off + 8].copy_from_slice(&10u32.to_le_bytes());
        disk[i12_off + 0x1A..i12_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
        disk[i12_off + 0x20..i12_off + 0x24].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        disk[i12_off + 0x28..i12_off + 0x2A].copy_from_slice(&0xF30Au16.to_le_bytes());
        disk[i12_off + 0x2A..i12_off + 0x2C].copy_from_slice(&1u16.to_le_bytes());
        disk[i12_off + 0x38..i12_off + 0x3A].copy_from_slice(&1u16.to_le_bytes());
        disk[i12_off + 0x3C..i12_off + 0x40].copy_from_slice(&11u32.to_le_bytes());
        disk[p2_off + 11 * bs..p2_off + 11 * bs + 10].copy_from_slice(b"part2_ext4");

        // Dir block 10
        let d10 = &mut disk[p2_off + 10 * bs..p2_off + 11 * bs];
        d10[0..4].copy_from_slice(&12u32.to_le_bytes());
        d10[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
        d10[6] = 6;
        d10[7] = 1;
        d10[8..14].copy_from_slice(b"p2.txt");

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let stream = DeviceImageStreamAdapter { dev: &dev };
        let bpb1 = parse_bpb_at_sector(&stream, p1_sec as u64).unwrap();
        let vol = VolumeAnalysis {
            container: dev.info.clone(),
            sector0_sig_wiped: false,
            empty_volume_detected: false,
            has_boot_anomaly: false,
            anomaly_message: String::new(),
            partitions: vec![
                PartitionInfo {
                    index: 1,
                    start_sector: p1_sec as u64,
                    sector_count: 100,
                    type_desc: "FAT16".to_string(),
                    bootable: true,
                },
                PartitionInfo {
                    index: 2,
                    start_sector: p2_sec as u64,
                    sector_count: 256,
                    type_desc: "EXT4".to_string(),
                    bootable: false,
                },
            ],
            candidate_dbrs: Vec::new(),
            active_dbr_sector: p1_sec as u64,
            bpb: Some(bpb1),
            sector_segments: Vec::new(),
            struct_params: Vec::new(),
            tsk_status: probe_tsk_status(),
        };

        let merged = scan_all_partitions_with_tz(&stream, &vol, &TimezoneConfig::default()).unwrap();
        assert_eq!(merged.files.len(), 2);
        assert!(merged.files.iter().any(|f| f.name == "P1.TXT" && f.partition_index == 1));
        assert!(merged.files.iter().any(|f| f.name == "p2.txt" && f.partition_index == 2));
        assert!(merged.alloc_map.is_byte_allocated(5 * 512));
        assert!(merged.alloc_map.is_byte_allocated((p2_off + 11 * bs) as u64));

        // Verify skip_hash_above_bytes defers large-file hashing to "Pending" without OOM
        let bpb_p1 = vol.bpb.as_ref().unwrap();
        let deferred = scan_partition_with_tz(
            &stream,
            bpb_p1,
            1,
            &TimezoneConfig::default(),
            Some(4),
        )
        .unwrap();
        assert_eq!(deferred.files[0].sha256, "Pending");
        assert!(deferred.files[0].blake3.is_none());
    }

    #[test]
    fn safe_preview_blocks_executables_infers_tmp_doc_and_recovers_partial_tmp() {
        let tmp = TempDir::new().unwrap();
        let case_dir = tmp.path().join("case");
        fs::create_dir_all(case_dir.join("exports")).unwrap();

        // 1. Disguised PE executable with .jpg extension must be blocked as security block
        let disguised_exe = ForensicFileEntry {
            id: 100,
            name: "avatar.jpg".to_string(),
            extension: "jpg".to_string(),
            size: 4096,
            header_hex_16: "4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00".to_string(),
            ..Default::default()
        };
        let err = validate_safe_open_entry(&disguised_exe).unwrap_err();
        assert!(err.0, "disguised MZ header must trigger security block");

        // Script extension must be blocked
        let ps1 = ForensicFileEntry {
            id: 101,
            name: "run.ps1".to_string(),
            extension: "ps1".to_string(),
            size: 120,
            header_hex_16: "77 72 69 74 65 2D 68 6F 73 74".to_string(),
            ..Default::default()
        };
        assert!(validate_safe_open_entry(&ps1).unwrap_err().0);

        // Recycle Bin $I stub must return non-security informative guidance
        let recycle_i = ForensicFileEntry {
            id: 102,
            name: "$IFARRUB.jpg".to_string(),
            extension: "jpg".to_string(),
            size: 48,
            header_hex_16: "02 00 00 00 00 00 00 00".to_string(),
            recycle_orig_path: Some("G:\\齐河.jpg".to_string()),
            ..Default::default()
        };
        let err_i = validate_safe_open_entry(&recycle_i).unwrap_err();
        assert!(!err_i.0);
        assert!(err_i.1.contains("$R"));

        // 2. Intact OLE2 .tmp must resolve to read-only .doc under exports/.preview
        let intact_tmp = ForensicFileEntry {
            id: 17,
            path: "/素材/_WRL2937.tmp".to_string(),
            name: "_WRL2937.tmp".to_string(),
            extension: "tmp".to_string(),
            size: 512,
            header_hex_16: "D0 CF 11 E0 A1 B1 1A E1 00 00 00 00 00 00 00 00".to_string(),
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            ..Default::default()
        };
        validate_safe_open_entry(&intact_tmp).unwrap();
        let exported_doc = case_dir.join("exports").join("_WRL2937.tmp");
        fs::write(&exported_doc, b"\xD0\xCF\x11\xE0dummy_ole2").unwrap();
        let preview_doc = stage_readonly_preview_copy(&case_dir, &intact_tmp, &exported_doc).unwrap();
        assert_eq!(preview_doc.extension().and_then(|s| s.to_str()), Some("doc"));
        assert!(fs::metadata(&preview_doc).unwrap().permissions().readonly());
        clear_readonly_if_exists(&preview_doc);

        // 3. Header-zeroed PartialReallocated .tmp must extract surviving UTF-16LE text to .recovered.txt
        let partial_tmp = ForensicFileEntry {
            id: 16,
            path: "/素材/_WRD2917.tmp".to_string(),
            name: "_WRD2917.tmp".to_string(),
            extension: "tmp".to_string(),
            size: 6144,
            header_hex_16: "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00".to_string(),
            recoverability_state: "PartialReallocated".to_string(),
            integrity_pct: 89,
            recoverability_note: "前10簇重分配覆写".to_string(),
            ..Default::default()
        };
        let mut partial_bytes = vec![0u8; 5120];
        for ch in "制表：被保险人经办人 李长琦".encode_utf16() {
            partial_bytes.extend_from_slice(&ch.to_le_bytes());
        }
        let exported_partial = case_dir.join("exports").join("_WRD2917.tmp");
        fs::write(&exported_partial, &partial_bytes).unwrap();
        let recovered_txt =
            stage_readonly_preview_copy(&case_dir, &partial_tmp, &exported_partial).unwrap();
        assert!(recovered_txt
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".recovered.txt"));
        let txt_content = fs::read_to_string(&recovered_txt).unwrap();
        assert!(txt_content.contains("李长琦"));
        clear_readonly_if_exists(&recovered_txt);
    }

    #[test]
    fn bitlocker_blkr_entry_reads_from_unlocked_device() {
        use std::sync::Arc;

        let raw_dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: 0x20_0000,
                ..Default::default()
            },
            data: vec![0u8; 0x20_0000],
        };
        let mut bl_plain = vec![0u8; 4096];
        let expected = b"DECRYPTED_BLKR_HELLO";
        bl_plain[128..128 + expected.len()].copy_from_slice(expected);
        let bl_dev: Arc<dyn VirtualBlockDevice> = Arc::new(MemDev {
            info: ContainerInfo {
                format_name: "BITLOCKER".to_string(),
                logical_size: bl_plain.len() as u64,
                ..Default::default()
            },
            data: bl_plain,
        });

        let vol_offset = 0x10_0000u64;
        let entry = ForensicFileEntry {
            id: 42,
            path: "/vault.txt".to_string(),
            name: "vault.txt".to_string(),
            extension: "txt".to_string(),
            size: expected.len() as u64,
            extent_blob: crate::block_dev::bitlocker::encode_bitlocker_extent(
                vol_offset,
                &encode_extents(&[(0u64, 128u64, expected.len() as u64)]),
            ),
            ..Default::default()
        };

        let got = read_entry_bytes_via_device_with_bitlocker(
            &raw_dev,
            &[(vol_offset, bl_dev)],
            &entry,
            0,
            expected.len(),
        )
        .unwrap();
        assert_eq!(got, expected);

        let err = read_entry_bytes_via_device_with_bitlocker(&raw_dev, &[], &entry, 0, expected.len())
            .unwrap_err();
        assert!(err.contains("BitLocker") || err.contains("解锁"), "{err}");
    }
}
