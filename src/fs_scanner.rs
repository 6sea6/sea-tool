//! 文件系统遍历、多分区融合与恢复引擎：
//! 封装纯 Rust 只读 NTFS 流式解析、NTFS 深度残留取证、FAT12/16/32 簇重分配剔除恢复、
//! exFAT 与 EXT4 解析，支持任意偏移 `extent_blob` 读取与 64 KiB 流式安全导出。

use crate::audit_logger::{append_log, AuditStatus};
use crate::case_store::ExportRecord;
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
    decode_extents, BpbMetrics, ContainerInfo, DiskAllocationMap, ForensicFileEntry,
    TimelineEvent, TimezoneConfig, VirtualBlockDevice, VolumeAnalysis,
};
use chrono::Utc;
use ntfs::{Ntfs, NtfsAttributeType};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const EXPORT_STREAM_CHUNK: usize = 64 * 1024;

/// Unified output produced by scanning a partition or multi-partition volume.
#[derive(Debug, Clone)]
pub struct FsScanOutput {
    pub files: Vec<ForensicFileEntry>,
    pub alloc_map: DiskAllocationMap,
    pub deep_timeline: Vec<TimelineEvent>,
    pub extra_notes: Vec<String>,
}

/// Reports built-in pure-Rust parser status without spawning external shell commands (Zero-Shell invariant).
pub fn probe_tsk_status() -> String {
    "内置纯 Rust 多分区流式解析引擎 (NTFS/FAT/exFAT/EXT4 · Zero-Shell 只读模式)".to_string()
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
struct ImageStreamDeviceAdapter<'a> {
    stream: &'a dyn ImageStream,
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
    let dev = ImageStreamDeviceAdapter { stream };
    let mut merged_files: Vec<ForensicFileEntry> = Vec::new();
    let mut merged_alloc = DiskAllocationMap::new(512);
    let mut merged_timeline: Vec<TimelineEvent> = Vec::new();
    let mut merged_notes: Vec<String> = Vec::new();

    // Mark MBR/GPT sector 0 metadata
    merged_alloc.mark_byte_range(0, 512);

    if volume.partitions.len() <= 1 {
        let part_idx = volume.partitions.first().map(|p| p.index).unwrap_or(0);
        if let Some(bpb) = volume.bpb.as_ref() {
            let out = scan_partition_via_device(&dev, bpb, part_idx, tz, None)?;
            return Ok(out);
        }
        if let Some(part) = volume.partitions.first() {
            if let Some(exfat_bpb) = probe_exfat_bpb(&dev, part.start_sector) {
                return scan_partition_via_device(&dev, &exfat_bpb, part.index, tz, None);
            }
            if probe_ext4_superblock(&dev, part.start_sector).is_some() {
                let (mut files, alloc_map, notes) =
                    scan_ext4_volume_full(&dev, part.start_sector, part.index, None)?;
                for (idx, f) in files.iter_mut().enumerate() {
                    f.id = idx + 1;
                }
                return Ok(FsScanOutput {
                    files,
                    alloc_map,
                    deep_timeline: Vec::new(),
                    extra_notes: notes,
                });
            }
        }
        return Err("未获得有效 BPB 参数。".to_string());
    }

    for part in &volume.partitions {
        let active_matches_part = volume.bpb.as_ref().filter(|b| {
            let vol_s = if b.volume_start_sector > 0 {
                b.volume_start_sector
            } else {
                b.dbr_sector
            };
            vol_s == part.start_sector || b.dbr_sector == part.start_sector
        });

        let part_out_opt: Option<FsScanOutput> = if let Some(bpb) = active_matches_part {
            Some(scan_partition_via_device(&dev, bpb, part.index, tz, None)?)
        } else if let Some(bpb) = parse_bpb_at_sector(stream, part.start_sector) {
            Some(scan_partition_via_device(&dev, &bpb, part.index, tz, None)?)
        } else if let Some(exfat_bpb) = probe_exfat_bpb(&dev, part.start_sector) {
            Some(scan_partition_via_device(
                &dev,
                &exfat_bpb,
                part.index,
                tz,
                None,
            )?)
        } else if probe_ext4_superblock(&dev, part.start_sector).is_some() {
            let (files, alloc_map, extra_notes) =
                scan_ext4_volume_full(&dev, part.start_sector, part.index, None)?;
            Some(FsScanOutput {
                files,
                alloc_map,
                deep_timeline: Vec::new(),
                extra_notes,
            })
        } else {
            merged_notes.push(format!(
                "分区 #{} (起始扇区 #{}, 类型 {}) 未识别到可挂载文件系统，已跳过。",
                part.index, part.start_sector, part.type_desc
            ));
            None
        };

        if let Some(out) = part_out_opt {
            *merged_alloc.inner_mut() |= out.alloc_map.inner();
            merged_files.extend(out.files);
            merged_timeline.extend(out.deep_timeline);
            merged_notes.extend(out.extra_notes);
        }
    }

    for (idx, f) in merged_files.iter_mut().enumerate() {
        f.id = idx + 1;
    }
    for (idx, ev) in merged_timeline.iter_mut().enumerate() {
        ev.id = (idx + 1) as u64;
    }

    Ok(FsScanOutput {
        files: merged_files,
        alloc_map: merged_alloc,
        deep_timeline: merged_timeline,
        extra_notes: merged_notes,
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
    read_from_extent_blob(dev, &entry.extent_blob, entry.size, offset, len)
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

    let mut dest_path = exports_dir.join(&safe_base);
    if dest_path.exists() {
        let stem = Path::new(&safe_base)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let ext = Path::new(&safe_base)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        for idx in 1..1000 {
            let candidate = if ext.is_empty() {
                format!("{stem}_{idx}")
            } else {
                format!("{stem}_{idx}.{ext}")
            };
            let p = exports_dir.join(candidate);
            if !p.exists() {
                dest_path = p;
                break;
            }
        }
    }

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
    let (dest_path, safe_base) = prepare_export_dest(case_dir, entry)?;
    let mut out_file =
        File::create(&dest_path).map_err(|e| format!("创建导出副本失败: {e}"))?;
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
        let vol_start = if bpb.volume_start_sector > 0 {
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
        let ntfs = Ntfs::new(&mut slice)
            .map_err(|e| format!("重新挂载 NTFS 提取数据流失败: {e}"))?;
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
                let attr_name = attr
                    .name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default();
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
    let file_name = dest_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| safe_base.clone());
    let rel_path = format!("exports/{file_name}");
    let abs_path = dest_path.to_string_lossy().replace('\\', "/");

    append_log(
        case_dir,
        actor,
        "FILE_EXPORT",
        &format!("{} -> {} (SHA-256: {})", entry.path, rel_path, &sha256[..16]),
        AuditStatus::Success,
    )?;

    Ok(ExportRecord {
        source_path: entry.path.clone(),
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
}
