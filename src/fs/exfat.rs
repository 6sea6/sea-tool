//! Pure-Rust exFAT filesystem parser:
//! - VBR 11-sector boot checksum verification
//! - `AllocationBitmap` (`0x81`) extraction into `DiskAllocationMap`
//! - `NoFatChain` (`0x02` / `0x03`) contiguous cluster runs
//! - `0x85` per-timestamp UTC offset (`CreateUtcOffset`, `LastModifiedUtcOffset`, `LastAccessedUtcOffset`)
//! - Deleted entry (`0x05`/`0x40`/`0x41`) recovery with bitmap reallocation protection

use crate::fs::{
    coalesce_extent_runs, format_status_label, inspect_runs_streaming_for_path,
    split_ext_and_parent, u16_le, u32_le, u64_le,
};
use crate::types::{
    encode_extents, BpbMetrics, DiskAllocationMap, EvidenceTag, ForensicFileEntry,
    TimezoneConfig, VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use chrono::{Duration, NaiveDate, NaiveTime};
use std::collections::{HashSet, VecDeque};

/// Computes the standard Microsoft exFAT VBR checksum over sectors `0..=10` (skipping bytes 106, 107, 112).
pub fn compute_exfat_vbr_checksum(sectors_0_to_10: &[u8]) -> u32 {
    let mut checksum: u32 = 0;
    for (idx, &byte) in sectors_0_to_10.iter().enumerate() {
        if idx == 106 || idx == 107 || idx == 112 {
            continue;
        }
        checksum = checksum.rotate_right(1).wrapping_add(byte as u32);
    }
    checksum
}

/// Verifies the 11-sector exFAT VBR checksum against sector `+11`.
pub fn verify_exfat_vbr_checksum(
    dev: &dyn VirtualBlockDevice,
    part_start_byte: u64,
    bytes_per_sector: usize,
) -> Result<bool, String> {
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return Ok(false);
    }
    let mut region = vec![0u8; bytes_per_sector * 12];
    let n = dev.read_at(part_start_byte, &mut region)?;
    if n < region.len() {
        return Ok(false);
    }
    let expected = compute_exfat_vbr_checksum(&region[..bytes_per_sector * 11]);
    let sec11 = &region[bytes_per_sector * 11..bytes_per_sector * 12];
    Ok(sec11
        .chunks_exact(4)
        .all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == expected))
}

/// Probes `start_sector` (in 512-byte LBAs) for an exFAT VBR and synthesizes `BpbMetrics`.
pub fn probe_exfat_bpb(dev: &dyn VirtualBlockDevice, start_sector: u64) -> Option<BpbMetrics> {
    let mut vbr = [0u8; 512];
    let byte_off = start_sector.checked_mul(512)?;
    if dev.read_at(byte_off, &mut vbr).ok()? < 512 {
        return None;
    }
    if vbr[510] != 0x55 || vbr[511] != 0xAA || &vbr[3..11] != b"EXFAT   " {
        return None;
    }
    let bps_shift = vbr[108];
    let spc_shift = vbr[109];
    if !(9..=12).contains(&bps_shift) || bps_shift as u16 + spc_shift as u16 > 25 {
        return None;
    }
    let bytes_per_sector = 1u32 << bps_shift;
    let sectors_per_cluster = 1u32 << spc_shift;
    let sec_factor = (bytes_per_sector as u64) / 512;

    let vol_len = u64_le(&vbr[72..80]);
    let fat_off = u32_le(&vbr[80..84]) as u64;
    let fat_len = u32_le(&vbr[84..88]) as u64;
    let heap_off = u32_le(&vbr[88..92]) as u64;
    let root_cluster = u32_le(&vbr[96..100]);
    let num_fats = vbr[110];

    if vol_len == 0 || fat_len == 0 || root_cluster < 2 {
        return None;
    }

    let fat1_sector = start_sector + fat_off * sec_factor;
    let fat2_sector = if num_fats >= 2 {
        fat1_sector + fat_len * sec_factor
    } else {
        fat1_sector
    };
    let data_start_sector = start_sector + heap_off * sec_factor;
    let fdt_sector = data_start_sector
        + ((root_cluster as u64) - 2) * (sectors_per_cluster as u64) * sec_factor;

    Some(BpbMetrics {
        fs_kind: "exFAT".to_string(),
        dbr_sector: start_sector,
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors: fat_off as u32,
        num_fats,
        sectors_per_fat: fat_len,
        root_entries: 0,
        root_cluster,
        total_sectors: vol_len,
        fat1_sector: Some(fat1_sector),
        fat2_sector: Some(fat2_sector),
        fdt_sector: Some(fdt_sector),
        data_start_sector: Some(data_start_sector),
        mft_start_sector: None,
        mft_mirr_start_sector: None,
        mft_record_size: None,
        volume_start_sector: start_sector,
        oem_or_label: "EXFAT".to_string(),
    })
}

fn exfat_ts_to_utc(ts: u32, ten_ms: u8, utc_offset_byte: u8, fallback_tz: &TimezoneConfig) -> String {
    if ts == 0 {
        return "-".to_string();
    }
    let sec = ((ts & 0x1F) * 2).min(59);
    let min = ((ts >> 5) & 0x3F).min(59);
    let hour = ((ts >> 11) & 0x1F).min(23);
    let day = ((ts >> 16) & 0x1F).max(1);
    let month = ((ts >> 21) & 0x0F).max(1);
    let year = 1980 + ((ts >> 25) & 0x7F) as i32;

    let Some(d) = NaiveDate::from_ymd_opt(year, month, day) else {
        return "-".to_string();
    };
    let Some(t) = NaiveTime::from_hms_opt(hour, min, sec) else {
        return "-".to_string();
    };
    let mut dt = d.and_time(t);
    if ten_ms > 0 && ten_ms < 200 {
        dt += Duration::seconds((ten_ms / 100) as i64);
    }

    let offset_secs = if (utc_offset_byte & 0x80) != 0 {
        let signed = (((utc_offset_byte & 0x7F) as i8) << 1) >> 1;
        (signed as i32) * 900
    } else {
        fallback_tz.utc_offset_seconds
    };

    let utc_dt = dt - Duration::seconds(offset_secs as i64);
    utc_dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

struct ExfatParams {
    vol_start_sector: u64,
    vol_base_byte: u64,
    bytes_per_sector: u64,
    cluster_bytes: u64,
    fat_byte_off: u64,
    heap_byte_off: u64,
    cluster_count: u32,
    root_cluster: u32,
}

fn read_exfat_params(dev: &dyn VirtualBlockDevice, bpb: &BpbMetrics) -> Result<ExfatParams, String> {
    let vol_start_sector = if bpb.volume_start_sector > 0 {
        bpb.volume_start_sector
    } else {
        bpb.dbr_sector
    };
    let vol_base_byte = vol_start_sector.saturating_mul(512);
    let mut vbr = [0u8; 512];
    if dev.read_at(vol_base_byte, &mut vbr)? < 512 || &vbr[3..11] != b"EXFAT   " {
        return Err("无效的 exFAT 引导扇区签名。".to_string());
    }
    let bps_shift = vbr[108];
    let spc_shift = vbr[109];
    if !(9..=12).contains(&bps_shift) || spc_shift > 25 {
        return Err("非法的 exFAT 扇区/簇位移参数。".to_string());
    }
    let bytes_per_sector = 1u64 << bps_shift;
    let cluster_bytes = bytes_per_sector << spc_shift;
    let fat_off_secs = u32_le(&vbr[80..84]) as u64;
    let heap_off_secs = u32_le(&vbr[88..92]) as u64;
    let cluster_count = u32_le(&vbr[92..96]);
    let root_cluster = u32_le(&vbr[96..100]);

    Ok(ExfatParams {
        vol_start_sector,
        vol_base_byte,
        bytes_per_sector,
        cluster_bytes,
        fat_byte_off: vol_base_byte + fat_off_secs * bytes_per_sector,
        heap_byte_off: vol_base_byte + heap_off_secs * bytes_per_sector,
        cluster_count,
        root_cluster,
    })
}

fn read_exfat_fat_entry(dev: &dyn VirtualBlockDevice, params: &ExfatParams, cluster: u32) -> Result<u32, String> {
    let off = params.fat_byte_off + (cluster as u64) * 4;
    let mut b = [0u8; 4];
    if dev.read_at(off, &mut b)? < 4 {
        return Ok(0);
    }
    Ok(u32::from_le_bytes(b))
}

fn build_exfat_cluster_list(
    dev: &dyn VirtualBlockDevice,
    params: &ExfatParams,
    first_cluster: u32,
    data_len: u64,
    no_fat_chain: bool,
) -> Result<Vec<u32>, String> {
    if first_cluster < 2 || data_len == 0 {
        return Ok(Vec::new());
    }
    let needed = ((data_len + params.cluster_bytes - 1) / params.cluster_bytes) as usize;
    let max_c = params.cluster_count.saturating_add(1);
    let mut clusters = Vec::with_capacity(needed.min(65_536));

    if no_fat_chain {
        for i in 0..needed {
            let c = first_cluster.saturating_add(i as u32);
            if c > max_c {
                break;
            }
            clusters.push(c);
        }
        return Ok(clusters);
    }

    let mut seen = HashSet::new();
    let mut cur = Some(first_cluster);
    while let Some(c) = cur {
        if c < 2 || c > max_c || !seen.insert(c) || clusters.len() >= needed + 16 {
            break;
        }
        clusters.push(c);
        let next = read_exfat_fat_entry(dev, params, c)?;
        cur = if next == 0 || next >= 0xFFFF_FFF7 {
            None
        } else {
            Some(next)
        };
    }
    Ok(clusters)
}

fn read_exfat_clusters(
    dev: &dyn VirtualBlockDevice,
    params: &ExfatParams,
    clusters: &[u32],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut raw = Vec::with_capacity(clusters.len());
    let mut logical = 0u64;
    for &c in clusters {
        if logical >= max_bytes as u64 || c < 2 {
            break;
        }
        let disk_off = params.heap_byte_off + ((c as u64) - 2) * params.cluster_bytes;
        let take = params.cluster_bytes.min(max_bytes as u64 - logical);
        raw.push((logical, disk_off, take));
        logical += take;
    }
    let merged = coalesce_extent_runs(raw);
    let mut out = Vec::with_capacity(logical as usize);
    for (_, d_off, d_len) in merged {
        let mut buf = vec![0u8; d_len as usize];
        let n = dev.read_at(d_off, &mut buf)?;
        buf.truncate(n);
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct ExfatParsedItem {
    full_path: String,
    is_deleted: bool,
    is_dir: bool,
    is_hidden: bool,
    no_fat_chain: bool,
    first_cluster: u32,
    size: u64,
    mtime_utc: String,
    atime_utc: String,
    ctime_utc: String,
}

fn parse_exfat_dir_set(
    dir_bytes: &[u8],
    parent_path: &str,
    force_deleted: bool,
    tz: &TimezoneConfig,
) -> (Vec<ExfatParsedItem>, Option<(u32, u64)>) {
    let mut items = Vec::new();
    let mut bitmap_loc: Option<(u32, u64)> = None;
    let slots: Vec<&[u8]> = dir_bytes.chunks_exact(32).collect();
    let mut i = 0usize;

    while i < slots.len() {
        let s = slots[i];
        let etype = s[0];
        if etype == 0x00 {
            break;
        }
        // AllocationBitmap (0x81)
        if etype == 0x81 {
            let fc = u32_le(&s[20..24]);
            let len = u64_le(&s[24..32]);
            bitmap_loc = Some((fc, len));
            i += 1;
            continue;
        }
        // File Directory Entry: 0x85 (active) or 0x05 (deleted)
        if etype == 0x85 || etype == 0x05 {
            let is_deleted = force_deleted || etype == 0x05;
            let sec_count = s[1] as usize;
            let file_attrs = u16_le(&s[4..6]);
            let is_dir = (file_attrs & 0x0010) != 0;
            let is_hidden = (file_attrs & 0x0002) != 0;

            let ctime_utc = exfat_ts_to_utc(u32_le(&s[8..12]), s[20], s[22], tz);
            let mtime_utc = exfat_ts_to_utc(u32_le(&s[12..16]), s[21], s[23], tz);
            let atime_utc = exfat_ts_to_utc(u32_le(&s[16..20]), 0, s[24], tz);

            let expected_stream_type = if etype == 0x85 { 0xC0 } else { 0x40 };
            let expected_name_type = if etype == 0x85 { 0xC1 } else { 0x41 };

            if sec_count >= 2 && i + sec_count < slots.len() {
                let st = slots[i + 1];
                if st[0] == expected_stream_type || st[0] == 0xC0 || st[0] == 0x40 {
                    let flags = st[1];
                    let no_fat_chain = (flags & 0x02) != 0;
                    let name_len = st[3] as usize;
                    let first_cluster = u32_le(&st[20..24]);
                    let data_len = u64_le(&st[24..32]);

                    let mut name_units = Vec::with_capacity(name_len);
                    for j in 2..=sec_count {
                        let ns = slots[i + j];
                        if ns[0] != expected_name_type && ns[0] != 0xC1 && ns[0] != 0x41 {
                            break;
                        }
                        for pair in ns[2..32].chunks_exact(2) {
                            if name_units.len() >= name_len {
                                break;
                            }
                            let u = u16_le(pair);
                            if u == 0 {
                                break;
                            }
                            name_units.push(u);
                        }
                    }
                    let name = String::from_utf16_lossy(&name_units);
                    if !name.is_empty() && name != "." && name != ".." {
                        let full_path = if parent_path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{parent_path}/{name}")
                        };
                        items.push(ExfatParsedItem {
                            full_path,
                            is_deleted,
                            is_dir,
                            is_hidden,
                            no_fat_chain,
                            first_cluster,
                            size: data_len,
                            mtime_utc,
                            atime_utc,
                            ctime_utc,
                        });
                    }
                    i += 1 + sec_count;
                    continue;
                }
            }
        }
        i += 1;
    }

    (items, bitmap_loc)
}

/// Scans an exFAT volume into forensic file entries (preserving wave 1 skeleton signature).
pub fn scan_exfat_volume(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    let (files, _, _) = scan_exfat_volume_full(
        dev,
        bpb,
        partition_index,
        &TimezoneConfig::default(),
        None,
    )?;
    Ok(files)
}

/// Full exFAT volume scan returning files, `DiskAllocationMap` (`AllocationBitmap`), and notes.
pub fn scan_exfat_volume_full(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    tz: &TimezoneConfig,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    let params = read_exfat_params(dev, bpb)?;
    let mut notes = Vec::new();
    match verify_exfat_vbr_checksum(dev, params.vol_base_byte, params.bytes_per_sector as usize) {
        Ok(true) => {}
        Ok(false) => notes.push("exFAT VBR 11-扇区校验和不匹配（可能被修改或非标准格式化）。".to_string()),
        Err(e) => notes.push(format!("exFAT VBR 校验跳过: {e}")),
    }

    let mut alloc_map = DiskAllocationMap::new(512);
    if params.heap_byte_off > params.vol_base_byte {
        alloc_map.mark_byte_range(params.vol_base_byte, params.heap_byte_off - params.vol_base_byte);
    }

    let root_clusters = build_exfat_cluster_list(
        dev,
        &params,
        params.root_cluster,
        16 * 1024 * 1024,
        false,
    )?;
    let root_clusters = if root_clusters.is_empty() {
        vec![params.root_cluster]
    } else {
        root_clusters
    };
    let root_bytes = read_exfat_clusters(dev, &params, &root_clusters, 16 * 1024 * 1024)?;
    let (root_items, bitmap_loc) = parse_exfat_dir_set(&root_bytes, "/", false, tz);

    // Load AllocationBitmap (0x81) into DiskAllocationMap & track allocated clusters
    let mut bitmap_allocated: HashSet<u32> = HashSet::new();
    if let Some((bm_fc, bm_len)) = bitmap_loc {
        let bm_clusters = build_exfat_cluster_list(dev, &params, bm_fc, bm_len, true)?;
        let bm_bytes = read_exfat_clusters(dev, &params, &bm_clusters, bm_len.min(64 * 1024 * 1024) as usize)?;
        for (byte_idx, &b) in bm_bytes.iter().enumerate() {
            if b == 0 {
                continue;
            }
            for bit in 0..8 {
                if (b & (1u8 << bit)) != 0 {
                    let cluster = (byte_idx as u32) * 8 + bit + 2;
                    if cluster <= params.cluster_count.saturating_add(1) {
                        bitmap_allocated.insert(cluster);
                        let off = params.heap_byte_off + ((cluster as u64) - 2) * params.cluster_bytes;
                        alloc_map.mark_byte_range(off, params.cluster_bytes);
                    }
                }
            }
        }
    }

    let mut dir_queue: VecDeque<ExfatParsedItem> = VecDeque::new();
    let mut file_items: Vec<ExfatParsedItem> = Vec::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    visited_dirs.insert(params.root_cluster);

    for it in root_items {
        if it.is_dir {
            dir_queue.push_back(it);
        } else {
            file_items.push(it);
        }
    }

    while let Some(dir) = dir_queue.pop_front() {
        if dir.first_cluster < 2 || !visited_dirs.insert(dir.first_cluster) {
            continue;
        }
        let dir_len = if dir.size > 0 { dir.size } else { params.cluster_bytes };
        let clusters = build_exfat_cluster_list(
            dev,
            &params,
            dir.first_cluster,
            dir_len,
            dir.no_fat_chain || dir.is_deleted,
        )?;
        let dbytes = read_exfat_clusters(dev, &params, &clusters, 8 * 1024 * 1024)?;
        let (sub_items, _) = parse_exfat_dir_set(&dbytes, &dir.full_path, dir.is_deleted, tz);
        for sub in sub_items {
            if sub.is_dir {
                dir_queue.push_back(sub);
            } else {
                file_items.push(sub);
            }
        }
    }

    let mut entries = Vec::with_capacity(file_items.len());
    for (idx, item) in file_items.into_iter().enumerate() {
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&item.full_path);
        let clusters = if item.size == 0 || item.first_cluster < 2 {
            Vec::new()
        } else if item.is_deleted {
            let needed = ((item.size + params.cluster_bytes - 1) / params.cluster_bytes) as usize;
            (0..needed)
                .map(|i| item.first_cluster.saturating_add(i as u32))
                .filter(|&c| c <= params.cluster_count.saturating_add(1))
                .collect()
        } else {
            build_exfat_cluster_list(
                dev,
                &params,
                item.first_cluster,
                item.size,
                item.no_fat_chain,
            )?
        };

        let mut raw_runs = Vec::with_capacity(clusters.len());
        let mut logical = 0u64;
        let mut intact_cnt = 0usize;
        let mut reallocated_cnt = 0usize;

        for &c in &clusters {
            if logical >= item.size {
                break;
            }
            let take = params.cluster_bytes.min(item.size - logical);
            if item.is_deleted && bitmap_allocated.contains(&c) {
                reallocated_cnt += 1;
                raw_runs.push((logical, SPARSE_EXTENT_DISK_OFFSET, take));
            } else {
                intact_cnt += 1;
                let disk_off = params.heap_byte_off + ((c as u64) - 2) * params.cluster_bytes;
                raw_runs.push((logical, disk_off, take));
                if !item.is_deleted {
                    alloc_map.mark_byte_range(disk_off, params.cluster_bytes);
                }
            }
            logical += take;
        }
        if logical < item.size {
            raw_runs.push((logical, SPARSE_EXTENT_DISK_OFFSET, item.size - logical));
        }

        let runs = coalesce_extent_runs(raw_runs);
        let extent_blob = encode_extents(&runs);
        let inspect = if skip_hash_above_bytes == Some(0) {
            crate::fs::metadata_only_inspect(dev, item.size, &extension)?
        } else {
            inspect_runs_streaming_for_path(
                dev,
                &runs,
                item.size,
                &extension,
                &item.full_path,
                item.is_deleted,
                skip_hash_above_bytes,
            )?
        };

        let (recoverability_state, integrity_pct) = if !item.is_deleted || item.size == 0 {
            ("Intact".to_string(), 100u8)
        } else if intact_cnt == 0 {
            ("Overwritten".to_string(), 0u8)
        } else if reallocated_cnt == 0 {
            ("Intact".to_string(), 100u8)
        } else {
            let tot = intact_cnt + reallocated_cnt;
            ("PartialReallocated".to_string(), ((intact_cnt * 100) / tot).clamp(1, 99) as u8)
        };

        let first_sector = if item.first_cluster >= 2 {
            Some(
                (params.heap_byte_off + ((item.first_cluster as u64) - 2) * params.cluster_bytes)
                    / 512,
            )
        } else {
            None
        };
        let physical_location = match first_sector {
            Some(sec) => format!(
                "exFAT 簇 #{} · 扇区 #{sec}{}",
                item.first_cluster,
                if item.no_fat_chain { " (NoFatChain)" } else { "" }
            ),
            None => "exFAT 空文件".to_string(),
        };

        let recoverability_note = if item.is_deleted {
            format!("exFAT 已删除项，完整度 {integrity_pct}% ({recoverability_state})。")
        } else {
            String::new()
        };

        entries.push(ForensicFileEntry {
            id: idx + 1,
            source_id: String::new(),
            path: item.full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: item.size,
            mtime_utc: item.mtime_utc,
            atime_utc: item.atime_utc,
            ctime_utc: item.ctime_utc,
            etime_utc: String::new(),
            status_label: format_status_label(
                item.is_deleted,
                item.is_hidden,
                false,
                inspect.sig_mismatch,
            ),
            is_deleted: item.is_deleted,
            is_hidden: item.is_hidden,
            is_ads: false,
            sig_mismatch: inspect.sig_mismatch,
            sig_mismatch_detail: inspect.sig_mismatch_detail,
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
            fs_kind: "exFAT".to_string(),
            part_start_sector: params.vol_start_sector,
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

    Ok((entries, alloc_map, notes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ContainerInfo;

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
    fn exfat_vbr_checksum_nofatchain_utc_offset_0x85_and_deleted() {
        let mut disk = vec![0u8; 512 * 512]; // 256 KiB
        // VBR at sector 0
        disk[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        disk[3..11].copy_from_slice(b"EXFAT   ");
        disk[72..80].copy_from_slice(&512u64.to_le_bytes()); // volume length
        disk[80..84].copy_from_slice(&24u32.to_le_bytes()); // fat_offset = 24
        disk[84..88].copy_from_slice(&8u32.to_le_bytes()); // fat_length = 8
        disk[88..92].copy_from_slice(&32u32.to_le_bytes()); // cluster_heap_offset = 32
        disk[92..96].copy_from_slice(&100u32.to_le_bytes()); // cluster_count = 100
        disk[96..100].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        disk[108] = 9; // 512 B/sector
        disk[109] = 1; // 2 sectors/cluster = 1024 B/cluster
        disk[110] = 1; // 1 FAT
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // Compute 11-sector checksum and write to sector 11
        let csum = compute_exfat_vbr_checksum(&disk[0..11 * 512]);
        for chunk in disk[11 * 512..12 * 512].chunks_exact_mut(4) {
            chunk.copy_from_slice(&csum.to_le_bytes());
        }

        // Cluster 2 = root dir (offset 32*512 = 16384), cluster 3 = AllocationBitmap, clusters 4..5 = active file, cluster 6 = deleted file
        let fat_off = 24 * 512;
        disk[fat_off + 8..fat_off + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cluster 2 EOC
        disk[fat_off + 12..fat_off + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // cluster 3 EOC

        let heap = 32 * 512;
        let cluster_off = |c: usize| heap + (c - 2) * 1024;

        // AllocationBitmap at cluster 3: mark clusters 2,3,4,5 allocated (bits 0,1,2,3 = 0x0F), cluster 6 free!
        disk[cluster_off(3)] = 0x0F;

        // Active file "hello.txt" at clusters 4..5 with NoFatChain=0x03, 1500 B
        let payload_a = vec![b'E'; 1500];
        disk[cluster_off(4)..cluster_off(4) + 1500].copy_from_slice(&payload_a);
        // Deleted file "gone.txt" at cluster 6 (free in bitmap), 12 B
        disk[cluster_off(6)..cluster_off(6) + 12].copy_from_slice(b"exfat_del_ok");

        let root = cluster_off(2);
        // Slot 0: AllocationBitmap (0x81)
        disk[root] = 0x81;
        disk[root + 20..root + 24].copy_from_slice(&3u32.to_le_bytes());
        disk[root + 24..root + 32].copy_from_slice(&16u64.to_le_bytes());

        // DOS ts: 2023-09-04 19:54:42 with UTC+8 offset byte = 0x80 | 32 = 0xA0 (32 * 15min = +8h)
        let ts: u32 = (((2023 - 1980) as u32) << 25)
            | (9 << 21)
            | (4 << 16)
            | (19 << 11)
            | (54 << 5)
            | (42 / 2);

        // Active entry (slots 1..=3): 0x85, 0xC0 (NoFatChain=0x03), 0xC1
        let s1 = root + 32;
        disk[s1] = 0x85;
        disk[s1 + 1] = 2; // 2 secondary entries
        disk[s1 + 12..s1 + 16].copy_from_slice(&ts.to_le_bytes());
        disk[s1 + 23] = 0x80 | 32; // UTC+08:00
        let s2 = root + 64;
        disk[s2] = 0xC0;
        disk[s2 + 1] = 0x03; // AllocationPossible | NoFatChain!
        disk[s2 + 3] = 9; // "hello.txt"
        disk[s2 + 20..s2 + 24].copy_from_slice(&4u32.to_le_bytes());
        disk[s2 + 24..s2 + 32].copy_from_slice(&1500u64.to_le_bytes());
        let s3 = root + 96;
        disk[s3] = 0xC1;
        for (i, ch) in "hello.txt".encode_utf16().enumerate() {
            disk[s3 + 2 + i * 2..s3 + 4 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Deleted entry (slots 4..=6): 0x05, 0x40, 0x41
        let d1 = root + 128;
        disk[d1] = 0x05;
        disk[d1 + 1] = 2;
        disk[d1 + 12..d1 + 16].copy_from_slice(&ts.to_le_bytes());
        disk[d1 + 23] = 0x80 | 32;
        let d2 = root + 160;
        disk[d2] = 0x40;
        disk[d2 + 1] = 0x03;
        disk[d2 + 3] = 8; // "gone.txt"
        disk[d2 + 20..d2 + 24].copy_from_slice(&6u32.to_le_bytes());
        disk[d2 + 24..d2 + 32].copy_from_slice(&12u64.to_le_bytes());
        let d3 = root + 192;
        disk[d3] = 0x41;
        for (i, ch) in "gone.txt".encode_utf16().enumerate() {
            disk[d3 + 2 + i * 2..d3 + 4 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let bpb = probe_exfat_bpb(&dev, 0).expect("exFAT VBR must probe");
        let (files, alloc, notes) =
            scan_exfat_volume_full(&dev, &bpb, 1, &TimezoneConfig::default(), None).unwrap();
        assert!(notes.is_empty(), "checksum should validate cleanly: {notes:?}");
        assert_eq!(files.len(), 2);

        let hello = files.iter().find(|f| f.name == "hello.txt").unwrap();
        assert_eq!(hello.size, 1500);
        assert_eq!(hello.mtime_utc, "2023-09-04 11:54:42");
        assert!(hello.physical_location.contains("NoFatChain"));
        assert!(alloc.is_byte_allocated(cluster_off(4) as u64));
        assert!(!alloc.is_byte_allocated(cluster_off(6) as u64));

        let gone = files.iter().find(|f| f.name == "gone.txt").unwrap();
        assert!(gone.is_deleted);
        assert_eq!(gone.recoverability_state, "Intact");
        assert!(gone.strings_preview.contains("exfat_del_ok"));
        crate::assert_pure_volume_import(&dev.data, "exFAT", 2);
    }
}
