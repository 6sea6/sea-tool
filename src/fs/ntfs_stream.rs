//! Streaming 4 MiB `$MFT` parser supporting unbounded record counts (> 65,536),
//! USA Fixup, `$ATTRIBUTE_LIST` (`0x20`) split attributes, resident/non-resident `$DATA`
//! extent blobs, `$Bitmap` (`#6`) allocation masking, and streaming SHA-256 / BLAKE3.

use crate::fs::{
    coalesce_extent_runs, format_status_label, inspect_runs_streaming, ntfs_ticks_to_utc,
    split_ext_and_parent, u16_le, u32_le, u64_le, ContentInspect,
};
use crate::types::{
    encode_extents, BpbMetrics, DiskAllocationMap, EvidenceTag, ForensicFileEntry,
    VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use std::collections::{HashMap, HashSet};

const MFT_STREAM_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Raw NTFS timestamps captured per MFT record for Timestomping validation.
#[derive(Debug, Clone, Default)]
pub struct NtfsTimingSnapshot {
    pub si_c: u64,
    pub si_m: u64,
    pub si_e: u64,
    pub si_a: u64,
    pub fn_c: u64,
    pub fn_m: u64,
    pub fn_e: u64,
    pub fn_a: u64,
    pub path: String,
    pub is_deleted: bool,
}

/// Complete NTFS streaming scan result.
#[derive(Debug, Clone)]
pub struct NtfsScanResult {
    pub files: Vec<ForensicFileEntry>,
    pub alloc_map: DiskAllocationMap,
    pub extra_notes: Vec<String>,
    pub mft_records_total: u64,
    pub record_timings: HashMap<u64, NtfsTimingSnapshot>,
}

/// Applies NTFS Update Sequence Array (USA) fixup to an MFT record or INDX/RSTR/RCRD buffer.
pub fn apply_usa_fixup(buf: &mut [u8]) -> Result<(), String> {
    if buf.len() < 48 {
        return Err("buffer too short for NTFS USA fixup".to_string());
    }
    let usa_off = u16_le(&buf[4..6]) as usize;
    let usa_cnt = u16_le(&buf[6..8]) as usize;
    if usa_off < 8 || usa_cnt < 2 || usa_off + usa_cnt * 2 > buf.len() {
        return Err(format!(
            "invalid USA header: offset={usa_off}, count={usa_cnt}, len={}",
            buf.len()
        ));
    }
    let usn = [buf[usa_off], buf[usa_off + 1]];
    for s in 1..usa_cnt {
        let sec_end = s * 512 - 2;
        if sec_end + 2 > buf.len() {
            break;
        }
        if buf[sec_end] != usn[0] || buf[sec_end + 1] != usn[1] {
            return Err(format!(
                "USA sequence mismatch at sector {s} (expected {:02X}{:02X}, got {:02X}{:02X})",
                usn[0], usn[1], buf[sec_end], buf[sec_end + 1]
            ));
        }
        buf[sec_end] = buf[usa_off + s * 2];
        buf[sec_end + 1] = buf[usa_off + s * 2 + 1];
    }
    Ok(())
}

/// Decodes NTFS non-resident Data Runs into `(Option<lcn>, cluster_count)` (`None` = sparse zero run).
pub fn parse_data_runs(run_bytes: &[u8]) -> Result<Vec<(Option<u64>, u64)>, String> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut cur_lcn: i64 = 0;

    while pos < run_bytes.len() {
        let header = run_bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_len = (header & 0x0F) as usize;
        let off_len = (header >> 4) as usize;
        if len_len == 0 || len_len > 8 || off_len > 8 {
            return Err(format!("invalid NTFS data run header 0x{header:02X}"));
        }
        if pos + len_len + off_len > run_bytes.len() {
            return Err("truncated NTFS data run".to_string());
        }
        let mut len_buf = [0u8; 8];
        len_buf[..len_len].copy_from_slice(&run_bytes[pos..pos + len_len]);
        let cluster_count = u64::from_le_bytes(len_buf);
        pos += len_len;

        if off_len == 0 {
            runs.push((None, cluster_count));
        } else {
            let sign_bit = (run_bytes[pos + off_len - 1] & 0x80) != 0;
            let mut off_buf = if sign_bit { [0xFFu8; 8] } else { [0u8; 8] };
            off_buf[..off_len].copy_from_slice(&run_bytes[pos..pos + off_len]);
            let delta = i64::from_le_bytes(off_buf);
            pos += off_len;

            cur_lcn = cur_lcn
                .checked_add(delta)
                .ok_or_else(|| "NTFS data run LCN overflow".to_string())?;
            if cur_lcn < 0 {
                return Err(format!("negative NTFS LCN {cur_lcn}"));
            }
            runs.push((Some(cur_lcn as u64), cluster_count));
        }
    }
    Ok(runs)
}

pub(crate) fn stream_ntfs_attr_runs_to_extent_runs(
    cluster_runs: &[(Option<u64>, u64)],
    vol_base_byte: u64,
    cluster_bytes: u64,
    real_size: u64,
) -> Vec<(u64, u64, u64)> {
    let mut raw = Vec::with_capacity(cluster_runs.len());
    let mut logical = 0u64;
    for &(lcn_opt, count) in cluster_runs {
        if logical >= real_size {
            break;
        }
        let run_bytes = count.saturating_mul(cluster_bytes);
        let take = run_bytes.min(real_size - logical);
        let disk_off = match lcn_opt {
            Some(lcn) => vol_base_byte.saturating_add(lcn.saturating_mul(cluster_bytes)),
            None => SPARSE_EXTENT_DISK_OFFSET,
        };
        raw.push((logical, disk_off, take));
        logical += take;
    }
    coalesce_extent_runs(raw)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct AttrListEntry {
    pub(crate) attr_type: u32,
    pub(crate) name: String,
    pub(crate) lowest_vcn: u64,
    pub(crate) mft_rec_num: u64,
    pub(crate) instance: u16,
}

pub(crate) fn parse_attribute_list_entries(raw: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= raw.len() {
        let attr_type = u32_le(&raw[pos..pos + 4]);
        let rec_len = u16_le(&raw[pos + 4..pos + 6]) as usize;
        if rec_len < 26 || pos + rec_len > raw.len() {
            break;
        }
        let name_len = raw[pos + 6] as usize;
        let name_off = raw[pos + 7] as usize;
        let lowest_vcn = u64_le(&raw[pos + 8..pos + 16]);
        let mft_ref = u64_le(&raw[pos + 16..pos + 24]);
        let mft_rec_num = mft_ref & 0x0000_FFFF_FFFF_FFFF;
        let instance = u16_le(&raw[pos + 24..pos + 26]);
        let name = if name_len > 0 && name_off + name_len * 2 <= rec_len {
            let units: Vec<u16> = raw[pos + name_off..pos + name_off + name_len * 2]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::new()
        };
        out.push(AttrListEntry {
            attr_type,
            name,
            lowest_vcn,
            mft_rec_num,
            instance,
        });
        pos += rec_len;
    }
    out
}

#[derive(Debug, Clone)]
struct ParsedStdInfo {
    ctime: u64,
    mtime: u64,
    etime: u64,
    atime: u64,
    file_attrs: u32,
}

#[derive(Debug, Clone)]
struct ParsedFileName {
    parent_rec: u64,
    name: String,
    namespace: u8,
    ctime: u64,
    mtime: u64,
    etime: u64,
    atime: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct ParsedDataFrag {
    name: String,
    instance: u16,
    attr_flags: u16,
    is_resident: bool,
    lowest_vcn: u64,
    real_size: u64,
    /// Exact disk extent runs for resident data OR cluster runs for non-resident data
    resident_disk_runs: Vec<(u64, u64, u64)>,
    nonres_cluster_runs: Vec<(Option<u64>, u64)>,
}

#[derive(Debug, Clone)]
struct ParsedAttrListBlob {
    is_resident: bool,
    resident_bytes: Vec<u8>,
    nonres_runs: Vec<(Option<u64>, u64)>,
    real_size: u64,
}

#[derive(Debug, Clone, Default)]
struct ParsedMftRecord {
    flags: u16,
    base_rec_num: u64,
    first_disk_sector: Option<u64>,
    std_info: Option<ParsedStdInfo>,
    file_names: Vec<ParsedFileName>,
    data_frags: Vec<ParsedDataFrag>,
    attr_lists: Vec<ParsedAttrListBlob>,
}

#[inline]
fn namespace_rank(ns: u8) -> u8 {
    match ns {
        1 => 4, // Win32
        3 => 3, // Win32 & DOS
        0 => 2, // POSIX
        _ => 1, // DOS
    }
}

/// Maps a byte range `[off_in_rec .. off_in_rec + len)` inside an MFT record onto exact physical
/// disk byte offsets, accounting for both MFT cluster boundaries and USA fixup word relocation!
fn map_mft_resident_to_disk_runs(
    rec_disk_pieces: &[(u64, u64)],
    usa_off: usize,
    usa_cnt: usize,
    val_off_in_rec: usize,
    val_len: u64,
) -> Vec<(u64, u64, u64)> {
    if val_len == 0 {
        return Vec::new();
    }
    let rec_offset_to_disk = |rec_pos: usize| -> Option<u64> {
        let mut cursor = 0usize;
        for &(disk_base, piece_len) in rec_disk_pieces {
            let plen = piece_len as usize;
            if rec_pos < cursor + plen {
                return Some(disk_base + (rec_pos - cursor) as u64);
            }
            cursor += plen;
        }
        None
    };

    let mut raw = Vec::with_capacity(val_len as usize);
    for i in 0..val_len as usize {
        let rec_pos = val_off_in_rec + i;
        let sec_idx = rec_pos / 512 + 1;
        let in_sec = rec_pos % 512;
        let actual_rec_pos = if (in_sec == 510 || in_sec == 511) && sec_idx < usa_cnt {
            usa_off + sec_idx * 2 + (in_sec - 510)
        } else {
            rec_pos
        };
        let disk_off = rec_offset_to_disk(actual_rec_pos).unwrap_or(SPARSE_EXTENT_DISK_OFFSET);
        raw.push((i as u64, disk_off, 1u64));
    }
    coalesce_extent_runs(raw)
}

fn parse_mft_record_attrs(
    rec: &[u8],
    rec_disk_pieces: &[(u64, u64)],
) -> Result<ParsedMftRecord, String> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return Err("not a FILE record".to_string());
    }
    let usa_off = u16_le(&rec[4..6]) as usize;
    let usa_cnt = u16_le(&rec[6..8]) as usize;
    let first_attr_off = u16_le(&rec[20..22]) as usize;
    let flags = u16_le(&rec[22..24]);
    let base_ref = u64_le(&rec[32..40]);
    let base_rec_num = base_ref & 0x0000_FFFF_FFFF_FFFF;

    let mut out = ParsedMftRecord {
        flags,
        base_rec_num,
        first_disk_sector: rec_disk_pieces.first().map(|p| p.0 / 512),
        ..Default::default()
    };

    let mut pos = first_attr_off;
    while pos + 16 <= rec.len() {
        let attr_type = u32_le(&rec[pos..pos + 4]);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = u32_le(&rec[pos + 4..pos + 8]) as usize;
        if attr_len < 16 || pos + attr_len > rec.len() {
            break;
        }
        let attr = &rec[pos..pos + attr_len];
        let non_resident = attr[8] != 0;
        let name_len = attr[9] as usize;
        let name_off = u16_le(&attr[10..12]) as usize;
        let attr_flags = u16_le(&attr[12..14]);
        let instance = u16_le(&attr[14..16]);

        let attr_name = if name_len > 0 && name_off + name_len * 2 <= attr_len {
            let units: Vec<u16> = attr[name_off..name_off + name_len * 2]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::new()
        };

        match attr_type {
            0x10 if !non_resident && attr_len >= 24 => {
                let val_len = u32_le(&attr[16..20]) as usize;
                let val_off = u16_le(&attr[20..22]) as usize;
                if val_off + val_len <= attr_len && val_len >= 36 {
                    let v = &attr[val_off..val_off + val_len];
                    out.std_info = Some(ParsedStdInfo {
                        ctime: u64_le(&v[0..8]),
                        mtime: u64_le(&v[8..16]),
                        etime: u64_le(&v[16..24]),
                        atime: u64_le(&v[24..32]),
                        file_attrs: u32_le(&v[32..36]),
                    });
                }
            }
            0x20 => {
                if !non_resident && attr_len >= 24 {
                    let val_len = u32_le(&attr[16..20]) as usize;
                    let val_off = u16_le(&attr[20..22]) as usize;
                    if val_off + val_len <= attr_len {
                        out.attr_lists.push(ParsedAttrListBlob {
                            is_resident: true,
                            resident_bytes: attr[val_off..val_off + val_len].to_vec(),
                            nonres_runs: Vec::new(),
                            real_size: val_len as u64,
                        });
                    }
                } else if non_resident && attr_len >= 64 {
                    let run_off = u16_le(&attr[32..34]) as usize;
                    let real_size = u64_le(&attr[48..56]);
                    if run_off <= attr_len {
                        if let Ok(runs) = parse_data_runs(&attr[run_off..]) {
                            out.attr_lists.push(ParsedAttrListBlob {
                                is_resident: false,
                                resident_bytes: Vec::new(),
                                nonres_runs: runs,
                                real_size,
                            });
                        }
                    }
                }
            }
            0x30 if !non_resident && attr_len >= 24 => {
                let val_len = u32_le(&attr[16..20]) as usize;
                let val_off = u16_le(&attr[20..22]) as usize;
                if val_off + val_len <= attr_len && val_len >= 66 {
                    let v = &attr[val_off..val_off + val_len];
                    let nlen = v[64] as usize;
                    let ns = v[65];
                    if 66 + nlen * 2 <= val_len {
                        let units: Vec<u16> = v[66..66 + nlen * 2]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        out.file_names.push(ParsedFileName {
                            parent_rec: u64_le(&v[0..8]) & 0x0000_FFFF_FFFF_FFFF,
                            ctime: u64_le(&v[8..16]),
                            mtime: u64_le(&v[16..24]),
                            etime: u64_le(&v[24..32]),
                            atime: u64_le(&v[32..40]),
                            name: String::from_utf16_lossy(&units),
                            namespace: ns,
                        });
                    }
                }
            }
            0x80 => {
                if !non_resident && attr_len >= 24 {
                    let val_len = u32_le(&attr[16..20]) as u64;
                    let val_off = u16_le(&attr[20..22]) as usize;
                    if val_off + (val_len as usize) <= attr_len {
                        let disk_runs = map_mft_resident_to_disk_runs(
                            rec_disk_pieces,
                            usa_off,
                            usa_cnt,
                            pos + val_off,
                            val_len,
                        );
                        out.data_frags.push(ParsedDataFrag {
                            name: attr_name,
                            instance,
                            attr_flags,
                            is_resident: true,
                            lowest_vcn: 0,
                            real_size: val_len,
                            resident_disk_runs: disk_runs,
                            nonres_cluster_runs: Vec::new(),
                        });
                    }
                } else if non_resident && attr_len >= 64 {
                    let lowest_vcn = u64_le(&attr[16..24]);
                    let run_off = u16_le(&attr[32..34]) as usize;
                    let real_size = u64_le(&attr[48..56]);
                    if run_off <= attr_len {
                        if let Ok(runs) = parse_data_runs(&attr[run_off..]) {
                            out.data_frags.push(ParsedDataFrag {
                                name: attr_name,
                                instance,
                                attr_flags,
                                is_resident: false,
                                lowest_vcn,
                                real_size,
                                resident_disk_runs: Vec::new(),
                                nonres_cluster_runs: runs,
                            });
                        }
                    }
                }
            }
            _ => {}
        }

        pos += attr_len;
    }

    Ok(out)
}

pub(crate) fn read_mft_record_at(
    dev: &dyn VirtualBlockDevice,
    mft_runs: &[(Option<u64>, u64)],
    vol_base_byte: u64,
    cluster_bytes: u64,
    rec_size: usize,
    rec_num: u64,
) -> Result<Vec<u8>, String> {
    let target_off = rec_num.saturating_mul(rec_size as u64);
    let extent_runs = stream_ntfs_attr_runs_to_extent_runs(
        mft_runs,
        vol_base_byte,
        cluster_bytes,
        target_off + rec_size as u64,
    );
    let mut rec = crate::fs::read_from_runs(
        dev,
        &extent_runs,
        target_off + rec_size as u64,
        target_off,
        rec_size,
    )?;
    if rec.len() < rec_size {
        return Err(format!("short read on MFT record #{rec_num}"));
    }
    apply_usa_fixup(&mut rec)?;
    Ok(rec)
}

/// Computes exact disk pieces `[(disk_byte, len)]` covering byte range `[mft_byte_off .. mft_byte_off + rec_size)` in `$MFT`.
fn mft_record_disk_pieces(
    mft_extent_runs: &[(u64, u64, u64)],
    mft_byte_off: u64,
    rec_size: u64,
) -> Vec<(u64, u64)> {
    let mut pieces = Vec::new();
    let mut pos = mft_byte_off;
    let end = mft_byte_off + rec_size;
    let mut idx = mft_extent_runs.partition_point(|r| r.0 <= pos).saturating_sub(1);
    while pos < end && idx < mft_extent_runs.len() {
        let (r_log, r_disk, r_len) = mft_extent_runs[idx];
        let r_end = r_log + r_len;
        if r_end <= pos {
            idx += 1;
            continue;
        }
        if r_log > pos {
            break;
        }
        let in_run = pos - r_log;
        let take = (r_len - in_run).min(end - pos);
        let disk_off = if r_disk == SPARSE_EXTENT_DISK_OFFSET {
            SPARSE_EXTENT_DISK_OFFSET
        } else {
            r_disk + in_run
        };
        pieces.push((disk_off, take));
        pos += take;
        idx += 1;
    }
    pieces
}

/// Populates `DiskAllocationMap` by streaming MFT `#6` (`$Bitmap`) in 1 MiB chunks.
fn load_ntfs_bitmap_into_alloc_map(
    dev: &dyn VirtualBlockDevice,
    bitmap_rec: Option<&ParsedMftRecord>,
    vol_base_byte: u64,
    cluster_bytes: u64,
    alloc_map: &mut DiskAllocationMap,
) -> Result<(), String> {
    let Some(rec) = bitmap_rec else {
        return Ok(());
    };
    let mut frags: Vec<&ParsedDataFrag> = rec
        .data_frags
        .iter()
        .filter(|d| d.name.is_empty())
        .collect();
    frags.sort_by_key(|f| f.lowest_vcn);
    let Some(first) = frags.first() else {
        return Ok(());
    };
    let total_size = first.real_size;
    if total_size == 0 {
        return Ok(());
    }

    let extent_runs = if first.is_resident {
        first.resident_disk_runs.clone()
    } else {
        let mut all_cluster_runs = Vec::new();
        for f in frags {
            all_cluster_runs.extend_from_slice(&f.nonres_cluster_runs);
        }
        stream_ntfs_attr_runs_to_extent_runs(&all_cluster_runs, vol_base_byte, cluster_bytes, total_size)
    };

    const BITMAP_CHUNK: u64 = 1024 * 1024;
    let mut offset = 0u64;
    let mut run_start_lcn: Option<u64> = None;
    let flush_lcn = |start: u64, end_excl: u64, alloc_map: &mut DiskAllocationMap| {
        if end_excl > start {
            alloc_map.mark_byte_range(
                vol_base_byte + start * cluster_bytes,
                (end_excl - start) * cluster_bytes,
            );
        }
    };

    while offset < total_size {
        let want = (total_size - offset).min(BITMAP_CHUNK) as usize;
        let chunk = crate::fs::read_from_runs(dev, &extent_runs, total_size, offset, want)?;
        let base_byte_idx = offset;
        let mut i = 0usize;
        while i < chunk.len() {
            let b = chunk[i];
            if b == 0x00 {
                if let Some(rs) = run_start_lcn.take() {
                    let cur_lcn = (base_byte_idx + i as u64) * 8;
                    flush_lcn(rs, cur_lcn, alloc_map);
                }
                i += 1;
                continue;
            }
            if b == 0xFF {
                let first_lcn = (base_byte_idx + i as u64) * 8;
                if run_start_lcn.is_none() {
                    run_start_lcn = Some(first_lcn);
                }
                i += 1;
                continue;
            }
            for bit in 0..8 {
                let lcn = (base_byte_idx + i as u64) * 8 + bit;
                if (b & (1u8 << bit)) != 0 {
                    if run_start_lcn.is_none() {
                        run_start_lcn = Some(lcn);
                    }
                } else if let Some(rs) = run_start_lcn.take() {
                    flush_lcn(rs, lcn, alloc_map);
                }
            }
            i += 1;
        }
        offset += chunk.len() as u64;
    }

    if let Some(rs) = run_start_lcn {
        flush_lcn(rs, total_size * 8, alloc_map);
    }

    Ok(())
}

/// Scans an NTFS `$MFT` sequentially in 4 MiB chunks without any 65,536-record limit.
pub fn scan_ntfs_streaming(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    Ok(scan_ntfs_streaming_full(dev, bpb, partition_index, None)?.files)
}

fn metadata_only_inspect(
    dev: &dyn VirtualBlockDevice,
    size: u64,
    ext: &str,
) -> Result<ContentInspect, String> {
    if size == 0 {
        return inspect_runs_streaming(dev, &[], 0, ext, None);
    }
    let desc = if ext.is_empty() {
        "待按需解析".to_string()
    } else {
        format!("待按需解析 (.{ext})")
    };
    Ok(ContentInspect {
        sha256: "Pending".to_string(),
        md5: None,
        blake3: None,
        header_hex_16: String::new(),
        header_magic_desc: desc,
        sig_mismatch: false,
        sig_mismatch_detail: String::new(),
        strings_preview: String::new(),
        hex_preview: String::new(),
        has_visible_strings: false,
        searchable_text: String::new(),
        iocs: Vec::new(),
        exif_gps: None,
    })
}

/// Full NTFS streaming scan returning entries, `$Bitmap` `DiskAllocationMap`, timing snapshots, and notes.
pub fn scan_ntfs_streaming_full(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<NtfsScanResult, String> {
    let vol_start_sector = if bpb.volume_start_sector > 0 {
        bpb.volume_start_sector
    } else {
        bpb.dbr_sector
    };
    let vol_base_byte = vol_start_sector.saturating_mul(512);
    let sec_bytes = (bpb.bytes_per_sector as u64).max(512);
    let cluster_bytes = (bpb.sectors_per_cluster as u64).max(1) * sec_bytes;
    let mft_rec_size = bpb.mft_record_size.unwrap_or(1024).max(512) as usize;
    let mft_start_byte = bpb
        .mft_start_sector
        .ok_or_else(|| "缺少 NTFS $MFT 起始扇区参数。".to_string())?
        .saturating_mul(512);

    // 1. Bootstrap MFT record #0 ($MFT)
    let mut rec0_bytes = vec![0u8; mft_rec_size];
    let n0 = dev.read_at(mft_start_byte, &mut rec0_bytes)?;
    if n0 < mft_rec_size || &rec0_bytes[0..4] != b"FILE" {
        return Err(format!(
            "挂载 NTFS 分区失败：扇区 #{} 未找到有效 $MFT FILE 记录头。",
            mft_start_byte / 512
        ));
    }
    apply_usa_fixup(&mut rec0_bytes)?;
    let rec0_parsed = parse_mft_record_attrs(&rec0_bytes, &[(mft_start_byte, mft_rec_size as u64)])?;

    let mut mft_data_frags: Vec<(u64, Vec<(Option<u64>, u64)>, u64)> = Vec::new();
    for frag in &rec0_parsed.data_frags {
        if frag.name.is_empty() && !frag.is_resident {
            mft_data_frags.push((frag.lowest_vcn, frag.nonres_cluster_runs.clone(), frag.real_size));
        }
    }

    // Bootstrap $MFT $ATTRIBUTE_LIST if $MFT itself spans extension records
    if !rec0_parsed.attr_lists.is_empty() && !mft_data_frags.is_empty() {
        let init_runs = mft_data_frags[0].1.clone();
        let mut ext_mft_recs: HashSet<u64> = HashSet::new();
        for al in &rec0_parsed.attr_lists {
            let list_bytes = if al.is_resident {
                al.resident_bytes.clone()
            } else {
                let eruns = stream_ntfs_attr_runs_to_extent_runs(
                    &al.nonres_runs,
                    vol_base_byte,
                    cluster_bytes,
                    al.real_size,
                );
                crate::fs::read_from_runs(dev, &eruns, al.real_size, 0, al.real_size as usize)?
            };
            for item in parse_attribute_list_entries(&list_bytes) {
                if item.attr_type == 0x80 && item.name.is_empty() && item.mft_rec_num != 0 {
                    ext_mft_recs.insert(item.mft_rec_num);
                }
            }
        }
        for ext_rec in ext_mft_recs {
            if let Ok(ext_bytes) =
                read_mft_record_at(dev, &init_runs, vol_base_byte, cluster_bytes, mft_rec_size, ext_rec)
            {
                if let Ok(parsed_ext) = parse_mft_record_attrs(&ext_bytes, &[]) {
                    for frag in parsed_ext.data_frags {
                        if frag.name.is_empty() && !frag.is_resident {
                            mft_data_frags.push((frag.lowest_vcn, frag.nonres_cluster_runs, frag.real_size));
                        }
                    }
                }
            }
        }
    }

    mft_data_frags.sort_by_key(|f| f.0);
    let mft_real_size = mft_data_frags
        .first()
        .map(|f| f.2)
        .unwrap_or(mft_rec_size as u64 * 16);
    let mut mft_cluster_runs: Vec<(Option<u64>, u64)> = Vec::new();
    for (_, runs, _) in mft_data_frags {
        mft_cluster_runs.extend(runs);
    }
    if mft_cluster_runs.is_empty() {
        return Err("NTFS $MFT 缺少 $DATA 数据运行列表。".to_string());
    }

    let mft_extent_runs = stream_ntfs_attr_runs_to_extent_runs(
        &mft_cluster_runs,
        vol_base_byte,
        cluster_bytes,
        mft_real_size,
    );
    let total_records = mft_real_size / mft_rec_size as u64;

    // 2. Single 4 MiB sequential streaming pass over entire $MFT (NO 65,536 cap!)
    let mut base_records: HashMap<u64, ParsedMftRecord> = HashMap::new();
    let mut ext_records: HashMap<u64, Vec<ParsedMftRecord>> = HashMap::new();
    let mut extra_notes: Vec<String> = Vec::new();

    let mut cur_mft_off: u64 = 0;
    let chunk_aligned = ((MFT_STREAM_CHUNK_BYTES / mft_rec_size) * mft_rec_size).max(mft_rec_size);
    while cur_mft_off < mft_real_size {
        let want = (mft_real_size - cur_mft_off).min(chunk_aligned as u64) as usize;
        let chunk = crate::fs::read_from_runs(dev, &mft_extent_runs, mft_real_size, cur_mft_off, want)?;
        if chunk.len() < mft_rec_size {
            break;
        }
        let complete_recs = chunk.len() / mft_rec_size;
        for i in 0..complete_recs {
            let rec_num = (cur_mft_off / mft_rec_size as u64) + i as u64;
            let raw_slice = &chunk[i * mft_rec_size..(i + 1) * mft_rec_size];
            if &raw_slice[0..4] != b"FILE" {
                continue;
            }
            let mut rec_buf = raw_slice.to_vec();
            if apply_usa_fixup(&mut rec_buf).is_err() {
                continue;
            }
            let rec_byte_off = rec_num * mft_rec_size as u64;
            let disk_pieces =
                mft_record_disk_pieces(&mft_extent_runs, rec_byte_off, mft_rec_size as u64);
            let Ok(parsed) = parse_mft_record_attrs(&rec_buf, &disk_pieces) else {
                continue;
            };
            if parsed.base_rec_num != 0 && parsed.base_rec_num != rec_num {
                ext_records
                    .entry(parsed.base_rec_num)
                    .or_default()
                    .push(parsed);
            } else {
                base_records.insert(rec_num, parsed);
            }
        }
        cur_mft_off += (complete_recs * mft_rec_size) as u64;
    }

    // Merge extension records ($ATTRIBUTE_LIST splits) into their base MFT records
    for (base_rec_num, exts) in ext_records {
        if let Some(base) = base_records.get_mut(&base_rec_num) {
            for ext in exts {
                if base.std_info.is_none() {
                    base.std_info = ext.std_info;
                }
                base.file_names.extend(ext.file_names);
                base.data_frags.extend(ext.data_frags);
            }
        }
    }

    // 3. Populate DiskAllocationMap from $Bitmap (#6) + $MFT (#0) + DBR
    let mut alloc_map = DiskAllocationMap::new(512);
    alloc_map.mark_byte_range(vol_base_byte, sec_bytes);
    for &(_, d_off, d_len) in &mft_extent_runs {
        if d_off != SPARSE_EXTENT_DISK_OFFSET {
            alloc_map.mark_byte_range(d_off, d_len);
        }
    }
    load_ntfs_bitmap_into_alloc_map(
        dev,
        base_records.get(&6),
        vol_base_byte,
        cluster_bytes,
        &mut alloc_map,
    )?;

    // Build parent directory tree from best-namespace $FILE_NAME
    let mut tree: HashMap<u64, (u64, String, &ParsedFileName)> = HashMap::new();
    for (&rec_num, rec) in &base_records {
        let mut best: Option<&ParsedFileName> = None;
        for fn_entry in &rec.file_names {
            if best
                .map(|b| namespace_rank(fn_entry.namespace) > namespace_rank(b.namespace))
                .unwrap_or(true)
            {
                best = Some(fn_entry);
            }
        }
        if let Some(best_fn) = best {
            tree.insert(
                rec_num,
                (best_fn.parent_rec, best_fn.name.clone(), best_fn),
            );
        }
    }

    let build_full_path = |rec_num: u64| -> Option<String> {
        let (parent_rec, name, _) = tree.get(&rec_num)?;
        if rec_num == 5 {
            return Some("/".to_string());
        }
        let mut segs = vec![name.clone()];
        let mut cur = *parent_rec;
        let mut seen = HashSet::new();
        seen.insert(rec_num);
        for _ in 0..128 {
            if cur == 5 {
                break;
            }
            if !seen.insert(cur) {
                break;
            }
            if let Some((p_parent, p_name, _)) = tree.get(&cur) {
                if p_name == "$Extend" {
                    return None;
                }
                segs.push(p_name.clone());
                cur = *p_parent;
            } else {
                segs.push(format!("[未链接目录_MFT#{cur}]"));
                break;
            }
        }
        segs.reverse();
        Some(format!("/{}", segs.join("/")))
    };

    let has_hidden_user_ancestor = |rec_num: u64| -> bool {
        let Some((mut cur, _, _)) = tree.get(&rec_num) else {
            return false;
        };
        let mut seen = HashSet::new();
        seen.insert(rec_num);
        for _ in 0..128 {
            if cur == 5 || !seen.insert(cur) {
                break;
            }
            if let Some(anc) = base_records.get(&cur) {
                if let Some(si) = &anc.std_info {
                    // Inherit user-set HIDDEN attribute (0x0002) while excluding OS HIDDEN|SYSTEM directories ($RECYCLE.BIN, System Volume Information)
                    if (si.file_attrs & 0x0002) != 0 && (si.file_attrs & 0x0004) == 0 {
                        return true;
                    }
                }
            }
            if let Some((next_parent, _, _)) = tree.get(&cur) {
                cur = *next_parent;
            } else {
                break;
            }
        }
        false
    };

    let mut entries = Vec::new();
    let mut record_timings = HashMap::new();

    // Sort record keys deterministically
    let mut rec_keys: Vec<u64> = base_records.keys().copied().collect();
    rec_keys.sort_unstable();

    for rec_num in rec_keys {
        if rec_num < 16 && rec_num != 5 {
            continue;
        }
        let Some(base_path) = build_full_path(rec_num) else {
            continue;
        };
        if base_path.starts_with("/$Extend") || base_path == "/$RmMetadata" {
            continue;
        }
        let rec = &base_records[&rec_num];
        let is_deleted = (rec.flags & 0x0001) == 0;
        let is_dir = (rec.flags & 0x0002) != 0;

        let ancestor_hidden = has_hidden_user_ancestor(rec_num);
        let (mtime_utc, atime_utc, ctime_utc, etime_utc, is_hidden, si_c, si_m, si_e, si_a) =
            if let Some(si) = &rec.std_info {
                (
                    ntfs_ticks_to_utc(si.mtime),
                    ntfs_ticks_to_utc(si.atime),
                    ntfs_ticks_to_utc(si.ctime),
                    ntfs_ticks_to_utc(si.etime),
                    ancestor_hidden || (si.file_attrs & 0x0002) != 0,
                    si.ctime,
                    si.mtime,
                    si.etime,
                    si.atime,
                )
            } else {
                ("-".into(), "-".into(), "-".into(), "-".into(), ancestor_hidden, 0, 0, 0, 0)
            };

        if let Some((_, _, best_fn)) = tree.get(&rec_num) {
            record_timings.insert(
                rec_num,
                NtfsTimingSnapshot {
                    si_c,
                    si_m,
                    si_e,
                    si_a,
                    fn_c: best_fn.ctime,
                    fn_m: best_fn.mtime,
                    fn_e: best_fn.etime,
                    fn_a: best_fn.atime,
                    path: base_path.clone(),
                    is_deleted,
                },
            );
        }

        // Group $DATA fragments by stream name (merging split extents sorted by lowest_vcn)
        let mut stream_groups: HashMap<String, Vec<&ParsedDataFrag>> = HashMap::new();
        for frag in &rec.data_frags {
            stream_groups
                .entry(frag.name.clone())
                .or_default()
                .push(frag);
        }

        if is_dir {
            stream_groups.retain(|sname, _| !sname.is_empty());
        } else if stream_groups.is_empty() && !is_deleted {
            continue;
        }

        // Handle deleted record with zero $DATA attributes cleanly
        if stream_groups.is_empty() && is_deleted && !is_dir {
            let (parent_dir, name, extension) = split_ext_and_parent(&base_path);
            let inspect = inspect_runs_streaming(dev, &[], 0, &extension, skip_hash_above_bytes)?;
            let phys_sec = rec.first_disk_sector;
            let physical_location = match phys_sec {
                Some(s) => format!("MFT #{rec_num} · 扇区 #{s}"),
                None => format!("MFT #{rec_num}"),
            };
            entries.push(ForensicFileEntry {
                id: 0,
                path: base_path,
                parent_dir,
                name,
                extension,
                size: 0,
                mtime_utc,
                atime_utc,
                ctime_utc,
                etime_utc: etime_utc.clone(),
                status_label: format_status_label(true, is_hidden, false, false),
                is_deleted: true,
                is_hidden,
                is_ads: false,
                sig_mismatch: false,
                sig_mismatch_detail: String::new(),
                recoverability_note: format!(
                    "NTFS MFT 记录 #{rec_num} 已标记删除（IN_USE=0，无保留 $DATA 流）。"
                ),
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
                fs_kind: "NTFS".to_string(),
                part_start_sector: vol_start_sector,
                mft_record_num: Some(rec_num),
                ads_stream_name: None,
                first_cluster: None,
                first_sector: phys_sec,
                partition_index,
                extent_blob: Vec::new(),
                recoverability_state: "Intact".to_string(),
                integrity_pct: 100,
                timestomp_anomaly: None,
                recycle_orig_path: None,
                deleted_at_utc: None,
                blake3: inspect.blake3,
                md5: inspect.md5,
                doc_metadata: Vec::new(),
            });
            continue;
        }

        let mut stream_names: Vec<String> = stream_groups.keys().cloned().collect();
        stream_names.sort();
        let fast_metadata_only = skip_hash_above_bytes == Some(0);

        for sname in stream_names {
            if matches!(sname.as_str(), "$Bad" | "$J" | "$Max" | "$SDS" | "$ObjId") {
                continue;
            }
            let mut frags = stream_groups.remove(&sname).unwrap();
            frags.sort_by_key(|f| f.lowest_vcn);
            let is_resident = frags.first().map(|f| f.is_resident).unwrap_or(false);
            let val_len = frags.first().map(|f| f.real_size).unwrap_or(0);
            let is_compressed = !is_resident && frags.iter().any(|f| (f.attr_flags & 0x0001) != 0);

            let extent_runs = if is_resident {
                frags[0].resident_disk_runs.clone()
            } else {
                let mut cluster_runs = Vec::new();
                for f in &frags {
                    cluster_runs.extend_from_slice(&f.nonres_cluster_runs);
                }
                let runs = stream_ntfs_attr_runs_to_extent_runs(
                    &cluster_runs,
                    vol_base_byte,
                    cluster_bytes,
                    val_len,
                );
                if !is_deleted {
                    for &(_, d_off, d_len) in &runs {
                        if d_off != SPARSE_EXTENT_DISK_OFFSET {
                            alloc_map.mark_byte_range(d_off, d_len);
                        }
                    }
                }
                runs
            };

            let extent_blob = encode_extents(&extent_runs);
            let is_ads = !sname.is_empty();
            let full_path = if is_ads {
                if base_path == "/" {
                    format!("/:{sname}")
                } else {
                    format!("{base_path}:{sname}")
                }
            } else {
                base_path.clone()
            };
            let (parent_dir, name, extension) = split_ext_and_parent(&full_path);

            let mut recoverability_state = "Intact".to_string();
            let mut inspect_err_note: Option<String> = None;
            let inspect = if fast_metadata_only {
                metadata_only_inspect(dev, val_len, &extension)?
            } else {
                match inspect_runs_streaming(
                    dev,
                    &extent_runs,
                    val_len,
                    &extension,
                    skip_hash_above_bytes,
                ) {
                    Ok(ok) => ok,
                    Err(err) => {
                        recoverability_state = if is_compressed {
                            "Compressed".to_string()
                        } else {
                            "Partial".to_string()
                        };
                        inspect_err_note = Some(err);
                        metadata_only_inspect(dev, val_len, &extension)?
                    }
                }
            };

            let phys_sector = extent_runs
                .iter()
                .find(|r| r.1 != SPARSE_EXTENT_DISK_OFFSET)
                .map(|r| r.1 / 512)
                .or(rec.first_disk_sector);

            let physical_location = match phys_sector {
                Some(sec) => {
                    if is_resident {
                        format!("MFT #{rec_num} (常驻扇区 #{sec})")
                    } else {
                        format!("MFT #{rec_num} · 扇区 #{sec}")
                    }
                }
                None => format!("MFT #{rec_num}"),
            };

            let mut note_parts = Vec::new();
            if is_deleted {
                note_parts.push(format!(
                    "NTFS MFT 记录 #{rec_num} 虽标记未分配（IN_USE=0），但其数据流（{val_len} B）仍可只读提取恢复。"
                ));
            }
            if is_compressed {
                note_parts.push("NTFS 压缩属性".to_string());
            }
            if let Some(err) = inspect_err_note {
                note_parts.push(format!("流式读取受限（已降级元数据模式）: {err}"));
            }
            let recoverability_note = note_parts.join(" | ");
            let status_label =
                format_status_label(is_deleted, is_hidden, is_ads, inspect.sig_mismatch);

            entries.push(ForensicFileEntry {
                id: 0,
                path: full_path,
                parent_dir,
                name,
                extension,
                size: val_len,
                mtime_utc: mtime_utc.clone(),
                atime_utc: atime_utc.clone(),
                ctime_utc: ctime_utc.clone(),
                etime_utc: etime_utc.clone(),
                status_label,
                is_deleted,
                is_hidden,
                is_ads,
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
                fs_kind: "NTFS".to_string(),
                part_start_sector: vol_start_sector,
                mft_record_num: Some(rec_num),
                ads_stream_name: if sname.is_empty() { None } else { Some(sname) },
                first_cluster: None,
                first_sector: phys_sector,
                partition_index,
                extent_blob,
                recoverability_state,
                integrity_pct: 100,
                timestomp_anomaly: None,
                recycle_orig_path: None,
                deleted_at_utc: None,
                blake3: inspect.blake3,
                md5: inspect.md5,
                doc_metadata: Vec::new(),
            });
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    for (idx, item) in entries.iter_mut().enumerate() {
        item.id = idx + 1;
    }

    if total_records > 65_536 {
        extra_notes.push(format!(
            "NTFS 流式 $MFT 已突破旧版 65,536 条截断上限，共解析 {total_records} 条 MFT 记录。"
        ));
    }

    Ok(NtfsScanResult {
        files: entries,
        alloc_map,
        extra_notes,
        mft_records_total: total_records,
        record_timings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::read_from_extent_blob;
    use crate::types::ContainerInfo;

    struct SparseMemNtfsDev {
        logical_size: u64,
        info: ContainerInfo,
        /// (offset, bytes) sparse backing blocks
        regions: Vec<(u64, Vec<u8>)>,
    }

    impl SparseMemNtfsDev {
        fn new(logical_size: u64) -> Self {
            Self {
                logical_size,
                info: ContainerInfo {
                    format_name: "MEM".to_string(),
                    logical_size,
                    ..Default::default()
                },
                regions: Vec::new(),
            }
        }
        fn put(&mut self, offset: u64, data: Vec<u8>) {
            self.regions.push((offset, data));
        }
    }

    impl VirtualBlockDevice for SparseMemNtfsDev {
        fn logical_size(&self) -> u64 {
            self.logical_size
        }
        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            if offset >= self.logical_size {
                return Ok(0);
            }
            let n = ((self.logical_size - offset) as usize).min(buf.len());
            buf[..n].fill(0);
            let req_end = offset + n as u64;
            for (r_off, r_data) in &self.regions {
                let r_end = r_off + r_data.len() as u64;
                if r_end <= offset || *r_off >= req_end {
                    continue;
                }
                let ov_start = offset.max(*r_off);
                let ov_end = req_end.min(r_end);
                let src_s = (ov_start - r_off) as usize;
                let dst_s = (ov_start - offset) as usize;
                let len = (ov_end - ov_start) as usize;
                buf[dst_s..dst_s + len].copy_from_slice(&r_data[src_s..src_s + len]);
            }
            Ok(n)
        }
    }

    fn apply_usa(rec: &mut [u8], usn: u16) {
        let usa_off = u16_le(&rec[4..6]) as usize;
        let usa_cnt = u16_le(&rec[6..8]) as usize;
        rec[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
        for s in 1..usa_cnt {
            let sec_end = s * 512 - 2;
            let orig = [rec[sec_end], rec[sec_end + 1]];
            rec[usa_off + s * 2..usa_off + s * 2 + 2].copy_from_slice(&orig);
            rec[sec_end..sec_end + 2].copy_from_slice(&usn.to_le_bytes());
        }
    }

    fn encode_run(lcn: u64, clusters: u64) -> Vec<u8> {
        let lb = clusters.to_le_bytes();
        let ll = (1..=8).rev().find(|&i| lb[i - 1] != 0).unwrap_or(1);
        let ob = lcn.to_le_bytes();
        let mut ol = (1..=8).rev().find(|&i| ob[i - 1] != 0).unwrap_or(1);
        // NTFS LCN offsets are signed little-endian: pad a zero MSB if bit 7 is set
        if ol < 8 && (ob[ol - 1] & 0x80) != 0 {
            ol += 1;
        }
        let mut v = vec![((ol as u8) << 4) | (ll as u8)];
        v.extend_from_slice(&lb[..ll]);
        v.extend_from_slice(&ob[..ol]);
        v.push(0);
        v
    }

    fn push_res_attr(rec: &mut Vec<u8>, ty: u32, inst: u16, val: &[u8]) {
        let val_off = 24usize;
        let total = (val_off + val.len() + 7) & !7;
        let s = rec.len();
        rec.resize(s + total, 0);
        let a = &mut rec[s..s + total];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        a[8] = 0;
        a[14..16].copy_from_slice(&inst.to_le_bytes());
        a[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
        a[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
        a[val_off..val_off + val.len()].copy_from_slice(val);
    }

    fn push_nonres_attr(
        rec: &mut Vec<u8>,
        ty: u32,
        inst: u16,
        lowest_vcn: u64,
        lcn: u64,
        clusters: u64,
        real_size: u64,
    ) {
        let run = encode_run(lcn, clusters);
        let run_off = 64usize;
        let total = (run_off + run.len() + 7) & !7;
        let s = rec.len();
        rec.resize(s + total, 0);
        let a = &mut rec[s..s + total];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        a[8] = 1;
        a[14..16].copy_from_slice(&inst.to_le_bytes());
        a[16..24].copy_from_slice(&lowest_vcn.to_le_bytes());
        a[24..32].copy_from_slice(&(lowest_vcn + clusters - 1).to_le_bytes());
        a[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
        a[40..48].copy_from_slice(&(clusters * 4096).to_le_bytes());
        a[48..56].copy_from_slice(&real_size.to_le_bytes());
        a[56..64].copy_from_slice(&real_size.to_le_bytes());
        a[run_off..run_off + run.len()].copy_from_slice(&run);
    }

    fn make_fn_val(parent: u64, name: &str) -> Vec<u8> {
        let u16s: Vec<u16> = name.encode_utf16().collect();
        let mut v = vec![0u8; 66 + u16s.len() * 2];
        v[0..8].copy_from_slice(&(parent | (1u64 << 48)).to_le_bytes());
        v[64] = u16s.len() as u8;
        v[65] = 1;
        for (i, c) in u16s.iter().enumerate() {
            v[66 + i * 2..68 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        v
    }

    fn make_base_rec(flags: u16, base_ref: u64) -> Vec<u8> {
        let mut rec = vec![0u8; 56];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[20..22].copy_from_slice(&56u16.to_le_bytes());
        rec[22..24].copy_from_slice(&flags.to_le_bytes());
        rec[28..32].copy_from_slice(&1024u32.to_le_bytes());
        rec[32..40].copy_from_slice(&base_ref.to_le_bytes());
        rec
    }

    fn finalize_rec(mut rec: Vec<u8>, usn: u16) -> Vec<u8> {
        rec.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let used = rec.len() as u32;
        rec.resize(1024, 0);
        rec[24..28].copy_from_slice(&used.to_le_bytes());
        apply_usa(&mut rec, usn);
        rec
    }

    #[test]
    fn ntfs_streaming_exceeds_65536_cap_handles_attr_list_and_bitmap() {
        // Simulate an NTFS volume with 66,000 MFT records (well past legacy 65,536 limit!)
        let total_records = 66_000u64;
        let mft_len = total_records * 1024;
        let mft_clusters = (mft_len + 4095) / 4096;
        let mft_lcn = 10u64;
        let cluster_size = 4096u64;
        let mut dev = SparseMemNtfsDev::new(512 * 1024 * 1024);

        // #0 $MFT
        let mut r0 = make_base_rec(0x0001, 0);
        push_res_attr(&mut r0, 0x30, 1, &make_fn_val(5, "$MFT"));
        push_nonres_attr(&mut r0, 0x80, 2, 0, mft_lcn, mft_clusters, mft_len);
        dev.put(mft_lcn * cluster_size, finalize_rec(r0, 1));

        // #5 root
        let mut r5 = make_base_rec(0x0003, 0);
        push_res_attr(&mut r5, 0x30, 1, &make_fn_val(5, "."));
        dev.put(mft_lcn * cluster_size + 5 * 1024, finalize_rec(r5, 1));

        // #6 $Bitmap: mark LCN 20_000 allocated (bit 20_000 -> byte 2500 bit 0)
        let mut bitmap_bytes = vec![0u8; 4096];
        bitmap_bytes[2500] = 0x01; // LCN 20_000
        let mut r6 = make_base_rec(0x0001, 0);
        push_res_attr(&mut r6, 0x30, 1, &make_fn_val(5, "$Bitmap"));
        push_nonres_attr(&mut r6, 0x80, 2, 0, 18_000, 1, 4096);
        dev.put(mft_lcn * cluster_size + 6 * 1024, finalize_rec(r6, 1));
        dev.put(18_000 * cluster_size, bitmap_bytes);

        // Record #65_900 beyond 65,536 cap, split via extension record #65_901 ($ATTRIBUTE_LIST)
        let mut r_big = make_base_rec(0x0001, 0);
        push_res_attr(&mut r_big, 0x10, 1, &vec![0u8; 48]);
        push_res_attr(&mut r_big, 0x30, 2, &make_fn_val(5, "beyond_65k_split.txt"));
        push_nonres_attr(&mut r_big, 0x80, 3, 0, 20_000, 1, 4120);
        dev.put(mft_lcn * cluster_size + 65_900 * 1024, finalize_rec(r_big, 7));

        let mut r_ext = make_base_rec(0x0001, 65_900);
        push_nonres_attr(&mut r_ext, 0x80, 4, 1, 20_001, 1, 4120);
        dev.put(mft_lcn * cluster_size + 65_901 * 1024, finalize_rec(r_ext, 8));

        let mut part_a = vec![b'P'; 4096];
        part_a[4090..4096].copy_from_slice(b"BRIDGE");
        dev.put(20_000 * cluster_size, part_a);
        dev.put(20_001 * cluster_size, vec![b'Q'; 24]);

        let bpb = BpbMetrics {
            fs_kind: "NTFS".to_string(),
            dbr_sector: 0,
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            total_sectors: 1_000_000,
            mft_start_sector: Some((mft_lcn * cluster_size) / 512),
            mft_record_size: Some(1024),
            ..Default::default()
        };

        let res = scan_ntfs_streaming_full(&dev, &bpb, 2, None).unwrap();
        assert_eq!(res.mft_records_total, 66_000);
        let entry = res
            .files
            .iter()
            .find(|f| f.name == "beyond_65k_split.txt")
            .expect("must recover MFT #65,900 beyond legacy 65,536 cap");
        assert_eq!(entry.size, 4120);
        assert_eq!(entry.partition_index, 2);

        // Verify split extents across LCN 20_000 & 20_001 read seamlessly via extent_blob
        let tail = read_from_extent_blob(&dev, &entry.extent_blob, entry.size, 4090, 30).unwrap();
        assert_eq!(&tail[..6], b"BRIDGE");
        assert!(tail[6..].iter().all(|&b| b == b'Q'));

        // Verify $Bitmap LCN 20_000 is marked allocated in DiskAllocationMap, while LCN 25_000 is unallocated
        assert!(res.alloc_map.is_byte_allocated(20_000 * cluster_size));
        assert!(!res.alloc_map.is_byte_allocated(25_000 * cluster_size));
    }
}
