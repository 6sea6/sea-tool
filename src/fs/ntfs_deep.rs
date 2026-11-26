//! Deep NTFS artifact parsers:
//! - `$Recycle.Bin` `$I` (v1/v2) / `$R` pairing & `sig_mismatch` exemption
//! - `$I30` (`$INDEX_ALLOCATION`) slack carving for deleted/reused entries
//! - `$UsnJrnl:$J` sparse-skipping `USN_RECORD_V2`/`V3` timeline extraction
//! - `$LogFile` `RSTR` + `RCRD` USA-fixup transaction extraction
//! - `$SI` vs `$FN` Timestomping detection (exempting benign cross-volume copies)

use crate::fs::ntfs_stream::{
    apply_usa_fixup, parse_attribute_list_entries, parse_data_runs, read_mft_record_at,
    stream_ntfs_attr_runs_to_extent_runs, NtfsTimingSnapshot,
};
use crate::fs::{
    format_status_label, ntfs_ticks_to_epoch_millis, ntfs_ticks_to_utc, read_from_runs,
    split_ext_and_parent, u16_le, u32_le, u64_le,
};
use crate::types::{
    BpbMetrics, EvidenceTag, ForensicFileEntry, TimelineEvent, TimelineSource, VirtualBlockDevice,
};
use std::collections::{HashMap, HashSet};

/// Parsed `$Recycle.Bin` `$I` metadata record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleParsedInfo {
    pub version: u64,
    pub orig_size: u64,
    pub deleted_at_utc: String,
    pub deleted_epoch_millis: i64,
    pub orig_path: String,
}

/// Summary of `$LogFile` `RSTR` and `RCRD` transaction parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFileSummary {
    pub rstr_pages: usize,
    pub rcrd_pages: usize,
    pub transaction_records: usize,
    pub distinct_transactions: usize,
    pub last_lsn: u64,
    pub ops_summary: Vec<String>,
}

/// Summary of deep NTFS metadata artifacts recovered from a volume.
#[derive(Debug, Clone, Default)]
pub struct NtfsDeepReport {
    pub i30_slack_names: Vec<String>,
    pub timeline_events: Vec<TimelineEvent>,
    pub timestomp_findings: Vec<(u64, String)>,
    pub i30_slack_entries: Vec<ForensicFileEntry>,
    pub usn_record_count: usize,
    pub logfile_summary: LogFileSummary,
    pub notes: Vec<String>,
}

/// Parses a Windows `$Recycle.Bin` `$I*` metadata file (Version 1: Vista/Win7, Version 2: Win10/11).
pub fn parse_recycle_i_file(bytes: &[u8]) -> Option<RecycleParsedInfo> {
    if bytes.len() < 28 {
        return None;
    }
    let version = u64_le(&bytes[0..8]);
    let orig_size = u64_le(&bytes[8..16]);
    let deleted_ticks = u64_le(&bytes[16..24]);
    let deleted_at_utc = ntfs_ticks_to_utc(deleted_ticks);
    let deleted_epoch_millis = ntfs_ticks_to_epoch_millis(deleted_ticks).unwrap_or(0);

    let orig_path = match version {
        1 => {
            if bytes.len() < 544 {
                return None;
            }
            let raw = &bytes[24..544];
            let mut units = Vec::new();
            for pair in raw.chunks_exact(2) {
                let u = u16_le(pair);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            String::from_utf16_lossy(&units)
        }
        2 => {
            let char_len = u32_le(&bytes[24..28]) as usize;
            if char_len == 0 || char_len > 32_768 || 28 + char_len * 2 > bytes.len() {
                return None;
            }
            let raw = &bytes[28..28 + char_len * 2];
            let mut units = Vec::with_capacity(char_len);
            for pair in raw.chunks_exact(2) {
                let u = u16_le(pair);
                if u == 0 {
                    break;
                }
                units.push(u);
            }
            String::from_utf16_lossy(&units)
        }
        _ => return None,
    };

    if orig_path.trim().is_empty() {
        return None;
    }

    Some(RecycleParsedInfo {
        version,
        orig_size,
        deleted_at_utc,
        deleted_epoch_millis,
        orig_path,
    })
}

/// Checks `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps for Timestomping anomalies.
/// Exempts benign cross-volume copy (`M_si < C_fn` alone).
pub fn check_timestomp(
    si_c: u64,
    si_m: u64,
    si_e: u64,
    si_a: u64,
    fn_c: u64,
    fn_m: u64,
    fn_e: u64,
) -> Option<String> {
    const TWO_SECS_TICKS: u64 = 20_000_000;
    const SUBSEC_MOD: u64 = 10_000_000;
    let mut reasons = Vec::new();

    if si_c > 0 && fn_c > 0 && si_c.saturating_add(TWO_SECS_TICKS) < fn_c {
        reasons.push(format!(
            "$SI 创建时间 ({}) 早于 $FN 创建时间 ({}) 超过 2 秒",
            ntfs_ticks_to_utc(si_c),
            ntfs_ticks_to_utc(fn_c)
        ));
    }

    if si_m > 0 && si_e > 0 && si_m > si_e.saturating_add(TWO_SECS_TICKS) {
        reasons.push(format!(
            "$SI 修改时间 ({}) 晚于 $SI MFT变更时间 ({}) 超过 2 秒",
            ntfs_ticks_to_utc(si_m),
            ntfs_ticks_to_utc(si_e)
        ));
    }

    // All-zero 100ns subsecond truncation in $SI while $FN preserves real subsecond ticks
    let si_all_zero_subsec = si_c > 0
        && si_m > 0
        && si_e > 0
        && (si_c % SUBSEC_MOD == 0)
        && (si_m % SUBSEC_MOD == 0)
        && (si_e % SUBSEC_MOD == 0)
        && (si_a == 0 || si_a % SUBSEC_MOD == 0);
    let fn_has_subsec =
        (fn_c % SUBSEC_MOD != 0) || (fn_m % SUBSEC_MOD != 0) || (fn_e % SUBSEC_MOD != 0);
    if si_all_zero_subsec && fn_has_subsec {
        reasons.push("$SI 时间戳 100ns 小数位全零抹除（与 $FN 纳秒精度不符）".to_string());
    }

    if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("；"))
    }
}

#[inline]
fn is_plausible_nt_timestamp(ticks: u64) -> bool {
    // 1980-01-01 to 2100-01-01 in Windows FILETIME ticks
    const MIN_1980: u64 = 119_600_064_000_000_000;
    const MAX_2100: u64 = 157_469_184_000_000_000;
    (MIN_1980..=MAX_2100).contains(&ticks)
}

fn validate_fn_candidate(
    slice: &[u8],
    expected_parent_rec: u64,
    max_len: usize,
) -> Option<(u64, u64, u64, u64, u32, u8, String, usize)> {
    if slice.len() < 68 {
        return None;
    }
    let parent_ref = u64_le(&slice[0..8]);
    let parent_rec = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_seq = parent_ref >> 48;
    if parent_rec != expected_parent_rec || parent_seq == 0 {
        return None;
    }

    let ctime = u64_le(&slice[8..16]);
    let mtime = u64_le(&slice[16..24]);
    let etime = u64_le(&slice[24..32]);
    let atime = u64_le(&slice[32..40]);
    if !is_plausible_nt_timestamp(ctime)
        || !is_plausible_nt_timestamp(mtime)
        || !is_plausible_nt_timestamp(etime)
    {
        return None;
    }
    if atime != 0 && !is_plausible_nt_timestamp(atime) {
        return None;
    }

    let alloc_size = u64_le(&slice[40..48]);
    let real_size = u64_le(&slice[48..56]);
    if real_size > alloc_size && alloc_size > 0 && real_size > 1024 * 1024 * 1024 * 1024 {
        return None;
    }
    let file_attrs = u32_le(&slice[56..60]);
    let name_len = slice[64] as usize;
    let namespace = slice[65];
    if name_len == 0 || name_len > 255 || namespace > 3 {
        return None;
    }
    let fn_total = 66 + name_len * 2;
    if fn_total > max_len || fn_total > slice.len() {
        return None;
    }

    let mut units = Vec::with_capacity(name_len);
    for pair in slice[66..fn_total].chunks_exact(2) {
        let code = u16_le(pair);
        if code == 0 {
            return None;
        }
        units.push(code);
    }
    let name = String::from_utf16(&units).ok()?;
    if name == "."
        || name == ".."
        || name.trim().is_empty()
        || name.chars().any(|c| {
            c.is_control()
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return None;
    }

    Some((
        real_size, ctime, mtime, atime, file_attrs, namespace, name, fn_total,
    ))
}

/// Scans the slack tail (`[entries_end .. allocated_size)`) of a single NTFS `INDX` buffer
/// for deleted/reused directory entries (handles both intact `INDEX_ENTRY` and `End`-shifted `$FILE_NAME`).
pub fn scan_i30_indx_buffer_slack(
    indx_buf: &[u8],
    dir_rec_num: u64,
    parent_dir_path: &str,
    indx_sector: u64,
    partition_index: usize,
    vol_start_sector: u64,
) -> Vec<ForensicFileEntry> {
    if indx_buf.len() < 64 || &indx_buf[0..4] != b"INDX" {
        return Vec::new();
    }
    let mut buf = indx_buf.to_vec();
    if apply_usa_fixup(&mut buf).is_err() {
        return Vec::new();
    }

    let entries_end = u32_le(&buf[28..32]) as usize;
    let alloc_size = u32_le(&buf[32..36]) as usize;
    let slack_start = 24usize.saturating_add(entries_end);
    let slack_end = 24usize.saturating_add(alloc_size).min(buf.len());
    if slack_start >= slack_end || slack_end - slack_start < 68 {
        return Vec::new();
    }

    #[derive(Clone)]
    struct SlackCandidate {
        mft_rec: Option<u64>,
        real_size: u64,
        ctime: u64,
        mtime: u64,
        atime: u64,
        file_attrs: u32,
        namespace: u8,
        name: String,
        pos: usize,
    }

    let mut raw_hits: Vec<SlackCandidate> = Vec::new();
    let mut pos = slack_start;
    while pos + 68 <= slack_end {
        let mut matched_full = false;
        if pos + 84 <= slack_end {
            let mft_ref = u64_le(&buf[pos..pos + 8]);
            let mft_rec = mft_ref & 0x0000_FFFF_FFFF_FFFF;
            let entry_len = u16_le(&buf[pos + 8..pos + 10]) as usize;
            let key_len = u16_le(&buf[pos + 10..pos + 12]) as usize;
            let flags = u32_le(&buf[pos + 12..pos + 16]);
            if entry_len >= 80
                && entry_len <= 700
                && entry_len % 8 == 0
                && key_len >= 68
                && 16 + key_len <= entry_len
                && pos + 16 + key_len <= slack_end
                && (flags & 0x0002) == 0
            {
                if let Some((real_size, ctime, mtime, atime, file_attrs, ns, name, _)) =
                    validate_fn_candidate(&buf[pos + 16..pos + 16 + key_len], dir_rec_num, key_len)
                {
                    raw_hits.push(SlackCandidate {
                        mft_rec: if mft_rec > 0 { Some(mft_rec) } else { None },
                        real_size,
                        ctime,
                        mtime,
                        atime,
                        file_attrs,
                        namespace: ns,
                        name,
                        pos,
                    });
                    pos += entry_len;
                    matched_full = true;
                }
            }
        }
        if !matched_full {
            if let Some((real_size, ctime, mtime, atime, file_attrs, ns, name, fn_len)) =
                validate_fn_candidate(&buf[pos..slack_end], dir_rec_num, slack_end - pos)
            {
                raw_hits.push(SlackCandidate {
                    mft_rec: None,
                    real_size,
                    ctime,
                    mtime,
                    atime,
                    file_attrs,
                    namespace: ns,
                    name,
                    pos,
                });
                pos += ((fn_len + 7) & !7).max(8);
            } else {
                pos += 8;
            }
        }
    }

    // Deduplicate DOS 8.3 aliases when Win32/POSIX long name exists for same (mtime, real_size)
    let long_keys: HashSet<(u64, u64)> = raw_hits
        .iter()
        .filter(|h| h.namespace != 2)
        .map(|h| (h.mtime, h.real_size))
        .collect();
    let mut seen_names = HashSet::new();
    let mut out = Vec::new();

    for hit in raw_hits {
        if hit.namespace == 2 && long_keys.contains(&(hit.mtime, hit.real_size)) {
            continue;
        }
        if !seen_names.insert(hit.name.clone()) {
            continue;
        }
        let full_path = if parent_dir_path == "/" {
            format!("/{}", hit.name)
        } else {
            format!("{parent_dir_path}/{}", hit.name)
        };
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);
        let is_hidden = (hit.file_attrs & 0x0002) != 0;
        let mtime_utc = ntfs_ticks_to_utc(hit.mtime);
        let atime_utc = ntfs_ticks_to_utc(hit.atime);
        let ctime_utc = ntfs_ticks_to_utc(hit.ctime);
        let mft_note = hit
            .mft_rec
            .map(|m| format!("，关联原 MFT #{m}"))
            .unwrap_or_default();

        out.push(ForensicFileEntry {
            id: 0,
            source_id: String::new(),
            path: full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: hit.real_size,
            mtime_utc,
            atime_utc,
            ctime_utc,
            etime_utc: String::new(),
            status_label: format_status_label(true, is_hidden, false, false),
            is_deleted: true,
            is_hidden,
            is_ads: false,
            sig_mismatch: false,
            sig_mismatch_detail: String::new(),
            recoverability_note: format!(
                "从目录 MFT #{dir_rec_num} 的 $I30 索引页 Slack（扇区 #{indx_sector} +0x{:X}）恢复已抹除文件名与元数据（原大小 {} B{mft_note}）。",
                hit.pos, hit.real_size
            ),
            physical_location: format!(
                "$I30 Slack (MFT #{dir_rec_num} · INDX 扇区 #{indx_sector} +0x{:X})",
                hit.pos
            ),
            header_hex_16: "(索引 Slack 残留)".to_string(),
            header_magic_desc: "$I30 目录索引 Slack 元数据残片".to_string(),
            sha256: "IndexSlackOnly".to_string(),
            strings_preview: format!("[$I30 Slack] {} ({} B)", hit.name, hit.real_size),
            hex_preview: String::new(),
            has_visible_strings: false,
            searchable_text: hit.name.clone(),
            iocs: Vec::new(),
            exif_gps: None,
            tag: EvidenceTag::None,
            fs_kind: "NTFS".to_string(),
            part_start_sector: vol_start_sector,
            mft_record_num: hit.mft_rec,
            ads_stream_name: None,
            first_cluster: None,
            first_sector: None,
            partition_index,
            extent_blob: Vec::new(),
            recoverability_state: "IndexSlack".to_string(),
            integrity_pct: 0,
            timestomp_anomaly: None,
            recycle_orig_path: None,
            deleted_at_utc: None,
            blake3: None,
            md5: None,
            doc_metadata: Vec::new(),
        });
    }

    out
}

fn format_usn_reason(reason: u32) -> String {
    let mut parts = Vec::new();
    let flags = [
        (0x0000_0001, "DATA_OVERWRITE"),
        (0x0000_0002, "DATA_EXTEND"),
        (0x0000_0004, "DATA_TRUNCATION"),
        (0x0000_0100, "FILE_CREATE"),
        (0x0000_0200, "FILE_DELETE"),
        (0x0000_1000, "RENAME_OLD_NAME"),
        (0x0000_2000, "RENAME_NEW_NAME"),
        (0x0000_8000, "BASIC_INFO_CHANGE"),
        (0x8000_0000, "CLOSE"),
    ];
    for (bit, label) in flags {
        if (reason & bit) != 0 {
            parts.push(label);
        }
    }
    if parts.is_empty() {
        format!("0x{reason:08X}")
    } else {
        parts.join("|")
    }
}

/// Parses `USN_RECORD_V2` and `USN_RECORD_V3` records from a non-sparse `$UsnJrnl:$J` slice.
pub fn parse_usn_journal_chunk(
    data: &[u8],
    base_offset: u64,
    partition_index: usize,
) -> Vec<TimelineEvent> {
    let mut events = Vec::new();
    let mut pos = 0usize;
    while pos + 60 <= data.len() {
        // Fast skip 8-byte aligned zero padding
        let rec_len = u32_le(&data[pos..pos + 4]) as usize;
        if rec_len == 0 {
            pos += 8;
            continue;
        }
        let major_ver = u16_le(&data[pos + 4..pos + 6]);
        if (major_ver != 2 && major_ver != 3)
            || rec_len < 60
            || rec_len > 4096
            || (rec_len % 8) != 0
            || pos + rec_len > data.len()
        {
            pos += 8;
            continue;
        }

        if major_ver == 2 {
            let file_ref = u64_le(&data[pos + 8..pos + 16]) & 0x0000_FFFF_FFFF_FFFF;
            let usn = u64_le(&data[pos + 24..pos + 32]);
            let ts = u64_le(&data[pos + 32..pos + 40]);
            let reason = u32_le(&data[pos + 40..pos + 44]);
            let name_len = u16_le(&data[pos + 56..pos + 58]) as usize;
            let name_off = u16_le(&data[pos + 58..pos + 60]) as usize;
            if name_off >= 60 && name_off + name_len <= rec_len && name_len % 2 == 0 {
                let units: Vec<u16> = data[pos + name_off..pos + name_off + name_len]
                    .chunks_exact(2)
                    .map(u16_le)
                    .collect();
                let name = String::from_utf16_lossy(&units);
                let ts_utc = ntfs_ticks_to_utc(ts);
                let epoch_ms = ntfs_ticks_to_epoch_millis(ts).unwrap_or(0);
                let reason_str = format_usn_reason(reason);
                events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: ts_utc,
                    epoch_millis: epoch_ms,
                    source: TimelineSource::NtfsUsnJournal,
                    macb_flags: if (reason & 0x0100) != 0 {
                        "B...".to_string()
                    } else if (reason & 0x0007) != 0 {
                        "M...".to_string()
                    } else {
                        "..C.".to_string()
                    },
                    file_id: None,
                    partition_index: Some(partition_index),
                    path_or_subject: name,
                    event_type: format!("USN_V2:{reason_str}"),
                    detail: format!("USN={usn}, MFT=#{file_ref}"),
                    physical_location: format!("$UsnJrnl:$J +0x{:X}", base_offset + pos as u64),
                    is_timestomp_suspect: false,
                });
            }
        } else if major_ver == 3 && pos + 76 <= data.len() && rec_len >= 76 {
            let file_ref = u64_le(&data[pos + 8..pos + 16]) & 0x0000_FFFF_FFFF_FFFF;
            let usn = u64_le(&data[pos + 40..pos + 48]);
            let ts = u64_le(&data[pos + 48..pos + 56]);
            let reason = u32_le(&data[pos + 56..pos + 60]);
            let name_len = u16_le(&data[pos + 72..pos + 74]) as usize;
            let name_off = u16_le(&data[pos + 74..pos + 76]) as usize;
            if name_off >= 76 && name_off + name_len <= rec_len && name_len % 2 == 0 {
                let units: Vec<u16> = data[pos + name_off..pos + name_off + name_len]
                    .chunks_exact(2)
                    .map(u16_le)
                    .collect();
                let name = String::from_utf16_lossy(&units);
                events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: ntfs_ticks_to_utc(ts),
                    epoch_millis: ntfs_ticks_to_epoch_millis(ts).unwrap_or(0),
                    source: TimelineSource::NtfsUsnJournal,
                    macb_flags: "..C.".to_string(),
                    file_id: None,
                    partition_index: Some(partition_index),
                    path_or_subject: name,
                    event_type: format!("USN_V3:{}", format_usn_reason(reason)),
                    detail: format!("USN={usn}, MFT=#{file_ref}"),
                    physical_location: format!("$UsnJrnl:$J +0x{:X}", base_offset + pos as u64),
                    is_timestomp_suspect: false,
                });
            }
        }
        pos += rec_len;
    }
    events
}

fn ntfs_log_op_name(op: u16) -> &'static str {
    match op {
        0x00 => "Noop",
        0x02 => "InitFileRec",
        0x03 => "DeallocFileRec",
        0x04 => "WriteEOF",
        0x05 => "CreateAttr",
        0x06 => "DeleteAttr",
        0x07 => "UpdateResVal",
        0x08 => "UpdateNonResVal",
        0x0D => "AddIndexRoot",
        0x0E => "DelIndexRoot",
        0x0F => "AddIndexAlloc",
        0x10 => "DelIndexAlloc",
        0x15 => "SetBitsInBitmap",
        0x16 => "ClearBitsInBitmap",
        0x1D => "UpdateFileNameRoot",
        0x1E => "UpdateFileNameAlloc",
        _ => "LogOp",
    }
}

#[inline]
fn is_plausible_lsn(lsn: u64) -> bool {
    lsn > 0 && (lsn >> 48) == 0
}

/// Parses `$LogFile` `RSTR` + `RCRD` 4 KiB pages with USA Fixup, counting Redo/Undo transactions.
pub fn parse_logfile_pages(data: &[u8], _partition_index: usize) -> LogFileSummary {
    let mut summary = LogFileSummary::default();
    let mut txn_ids = HashSet::new();
    let mut op_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut spill_bytes: usize = 0;

    for page_raw in data.chunks_exact(4096) {
        if &page_raw[0..4] == b"RSTR" {
            let mut page = page_raw.to_vec();
            if apply_usa_fixup(&mut page).is_ok() {
                summary.rstr_pages += 1;
                let lsn = u64_le(&page[48..56]);
                if is_plausible_lsn(lsn) && lsn > summary.last_lsn {
                    summary.last_lsn = lsn;
                }
            }
        } else if &page_raw[0..4] == b"RCRD" {
            let mut page = page_raw.to_vec();
            if apply_usa_fixup(&mut page).is_err() {
                spill_bytes = 0;
                continue;
            }
            summary.rcrd_pages += 1;
            let last_end_lsn = u64_le(&page[8..16]);
            if is_plausible_lsn(last_end_lsn) && last_end_lsn > summary.last_lsn {
                summary.last_lsn = last_end_lsn;
            }
            let usa_off = u16_le(&page[4..6]) as usize;
            let usa_cnt = u16_le(&page[6..8]) as usize;
            let rec_start = ((usa_off + usa_cnt * 2 + 7) & !7).clamp(0x40, 4096);
            let next_rec_off = u16_le(&page[24..26]) as usize;
            let page_limit = if next_rec_off > rec_start && next_rec_off <= 4096 {
                next_rec_off
            } else {
                4096
            };

            let mut pos = rec_start;
            if spill_bytes > 0 {
                let data_area = 4096usize.saturating_sub(rec_start);
                if spill_bytes >= data_area {
                    spill_bytes -= data_area;
                    continue;
                }
                pos = rec_start + ((spill_bytes + 7) & !7);
                spill_bytes = 0;
            }

            while pos + 48 <= page_limit {
                let this_lsn = u64_le(&page[pos..pos + 8]);
                let client_data_len = u32_le(&page[pos + 24..pos + 28]) as usize;
                let rec_flags = u16_le(&page[pos + 28..pos + 30]);
                let rec_type = u32_le(&page[pos + 32..pos + 36]);
                let txn_id = u32_le(&page[pos + 36..pos + 40]);

                let is_cont = (rec_flags & 1) != 0;
                let max_data = if is_cont { 65536 } else { 4096 };
                if !is_plausible_lsn(this_lsn)
                    || !matches!(rec_type, 1 | 2)
                    || client_data_len == 0
                    || client_data_len > max_data
                {
                    break;
                }
                if this_lsn > summary.last_lsn {
                    summary.last_lsn = this_lsn;
                }
                if rec_type == 1 && pos + 52 <= page_limit && client_data_len >= 4 {
                    let redo_op = u16_le(&page[pos + 48..pos + 50]);
                    let undo_op = u16_le(&page[pos + 50..pos + 52]);
                    summary.transaction_records += 1;
                    txn_ids.insert(txn_id);
                    if redo_op != 0 {
                        *op_counts.entry(ntfs_log_op_name(redo_op)).or_insert(0) += 1;
                    }
                    if undo_op != 0 && undo_op != redo_op {
                        *op_counts.entry(ntfs_log_op_name(undo_op)).or_insert(0) += 1;
                    }
                }
                let step = ((48 + client_data_len) + 7) & !7;
                if step == 0 {
                    break;
                }
                if is_cont && pos.saturating_add(step) > 4096 {
                    spill_bytes = pos.saturating_add(48 + client_data_len).saturating_sub(4096);
                    break;
                }
                pos += step;
            }
        }
    }

    summary.distinct_transactions = txn_ids.len();
    let mut ops_vec: Vec<_> = op_counts.into_iter().collect();
    ops_vec.sort_by(|a, b| b.1.cmp(&a.1));
    summary.ops_summary = ops_vec
        .into_iter()
        .take(6)
        .map(|(k, v)| format!("{k}:{v}"))
        .collect();
    summary
}

struct MftMiniRecord {
    is_dir: bool,
    parent_rec: u64,
    name: String,
    data_runs: HashMap<String, (Vec<(Option<u64>, u64)>, u64, Option<Vec<u8>>)>,
    indx_alloc_runs: Vec<(u64, Vec<(Option<u64>, u64)>)>,
    attr_lists: Vec<(bool, Vec<u8>, Vec<(Option<u64>, u64)>, u64)>,
}

fn parse_mini_record(rec: &[u8]) -> Option<(u64, MftMiniRecord)> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let first_attr = u16_le(&rec[20..22]) as usize;
    let flags = u16_le(&rec[22..24]);
    let base_ref = u64_le(&rec[32..40]) & 0x0000_FFFF_FFFF_FFFF;

    let mut out = MftMiniRecord {
        is_dir: (flags & 0x0002) != 0,
        parent_rec: 5,
        name: String::new(),
        data_runs: HashMap::new(),
        indx_alloc_runs: Vec::new(),
        attr_lists: Vec::new(),
    };
    let mut best_ns_rank = 0u8;
    let mut pos = first_attr;
    while pos + 16 <= rec.len() {
        let ty = u32_le(&rec[pos..pos + 4]);
        if ty == 0xFFFF_FFFF {
            break;
        }
        let alen = u32_le(&rec[pos + 4..pos + 8]) as usize;
        if alen < 16 || pos + alen > rec.len() {
            break;
        }
        let attr = &rec[pos..pos + alen];
        let nonres = attr[8] != 0;
        let nlen = attr[9] as usize;
        let noff = u16_le(&attr[10..12]) as usize;
        let aname = if nlen > 0 && noff + nlen * 2 <= alen {
            let u: Vec<u16> = attr[noff..noff + nlen * 2]
                .chunks_exact(2)
                .map(u16_le)
                .collect();
            String::from_utf16_lossy(&u)
        } else {
            String::new()
        };

        if ty == 0x30 && !nonres && alen >= 24 {
            let vlen = u32_le(&attr[16..20]) as usize;
            let voff = u16_le(&attr[20..22]) as usize;
            if voff + vlen <= alen && vlen >= 66 {
                let v = &attr[voff..voff + vlen];
                let fn_len = v[64] as usize;
                let ns = v[65];
                let rank = match ns {
                    1 => 4,
                    3 => 3,
                    0 => 2,
                    _ => 1,
                };
                if rank > best_ns_rank && 66 + fn_len * 2 <= vlen {
                    best_ns_rank = rank;
                    out.parent_rec = u64_le(&v[0..8]) & 0x0000_FFFF_FFFF_FFFF;
                    let u: Vec<u16> = v[66..66 + fn_len * 2]
                        .chunks_exact(2)
                        .map(u16_le)
                        .collect();
                    out.name = String::from_utf16_lossy(&u);
                }
            }
        } else if ty == 0x20 {
            if !nonres && alen >= 24 {
                let vlen = u32_le(&attr[16..20]) as usize;
                let voff = u16_le(&attr[20..22]) as usize;
                if voff + vlen <= alen {
                    out.attr_lists
                        .push((true, attr[voff..voff + vlen].to_vec(), Vec::new(), vlen as u64));
                }
            } else if nonres && alen >= 64 {
                let roff = u16_le(&attr[32..34]) as usize;
                let rsize = u64_le(&attr[48..56]);
                if roff <= alen {
                    if let Ok(runs) = parse_data_runs(&attr[roff..]) {
                        out.attr_lists.push((false, Vec::new(), runs, rsize));
                    }
                }
            }
        } else if ty == 0x80 {
            if !nonres && alen >= 24 {
                let vlen = u32_le(&attr[16..20]) as usize;
                let voff = u16_le(&attr[20..22]) as usize;
                if voff + vlen <= alen {
                    out.data_runs.insert(
                        aname,
                        (Vec::new(), vlen as u64, Some(attr[voff..voff + vlen].to_vec())),
                    );
                }
            } else if nonres && alen >= 64 {
                let lvcn = u64_le(&attr[16..24]);
                let roff = u16_le(&attr[32..34]) as usize;
                let rsize = u64_le(&attr[48..56]);
                if roff <= alen {
                    if let Ok(runs) = parse_data_runs(&attr[roff..]) {
                        let entry = out.data_runs.entry(aname).or_insert((Vec::new(), 0, None));
                        if lvcn == 0 {
                            entry.1 = rsize;
                        }
                        entry.0.extend(runs);
                    }
                }
            }
        } else if ty == 0xA0 && nonres && alen >= 64 && aname == "$I30" {
            let lvcn = u64_le(&attr[16..24]);
            let roff = u16_le(&attr[32..34]) as usize;
            if roff <= alen {
                if let Ok(runs) = parse_data_runs(&attr[roff..]) {
                    out.indx_alloc_runs.push((lvcn, runs));
                }
            }
        }

        pos += alen;
    }

    Some((base_ref, out))
}

/// Inspects deep NTFS metadata structures (`$UsnJrnl:$J`, `$LogFile`, `$I30`, `$Recycle.Bin`).
pub fn analyze_ntfs_deep(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
) -> Result<NtfsDeepReport, String> {
    analyze_ntfs_deep_with_partition(dev, bpb, 0, None)
}

fn analyze_ntfs_deep_with_partition(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    timings: Option<&HashMap<u64, NtfsTimingSnapshot>>,
) -> Result<NtfsDeepReport, String> {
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

    let mut rec0_bytes = vec![0u8; mft_rec_size];
    let n0 = dev.read_at(mft_start_byte, &mut rec0_bytes)?;
    if n0 < mft_rec_size || &rec0_bytes[0..4] != b"FILE" {
        return Err("analyze_ntfs_deep: 无效的 $MFT 主记录头。".to_string());
    }
    apply_usa_fixup(&mut rec0_bytes)?;
    let (_, rec0) = parse_mini_record(&rec0_bytes)
        .ok_or_else(|| "analyze_ntfs_deep: 解析 $MFT 主记录失败。".to_string())?;
    let Some((mut mft_runs, mft_real_size, _)) = rec0.data_runs.get("").cloned() else {
        return Err("analyze_ntfs_deep: $MFT 缺少 $DATA 流。".to_string());
    };
    // Support $MFT extension records via $ATTRIBUTE_LIST if present
    if !rec0.attr_lists.is_empty() {
        let init_runs = mft_runs.clone();
        let mut ext_recs = HashSet::new();
        for (is_res, res_bytes, nruns, rsize) in &rec0.attr_lists {
            let list_raw = if *is_res {
                res_bytes.clone()
            } else {
                let er = stream_ntfs_attr_runs_to_extent_runs(
                    nruns,
                    vol_base_byte,
                    cluster_bytes,
                    *rsize,
                );
                read_from_runs(dev, &er, *rsize, 0, *rsize as usize)?
            };
            for item in parse_attribute_list_entries(&list_raw) {
                if item.attr_type == 0x80 && item.name.is_empty() && item.mft_rec_num != 0 {
                    ext_recs.insert(item.mft_rec_num);
                }
            }
        }
        for ext_id in ext_recs {
            if let Ok(eb) =
                read_mft_record_at(dev, &init_runs, vol_base_byte, cluster_bytes, mft_rec_size, ext_id)
            {
                if let Some((_, parsed_e)) = parse_mini_record(&eb) {
                    if let Some((eruns, _, _)) = parsed_e.data_runs.get("") {
                        mft_runs.extend(eruns.clone());
                    }
                }
            }
        }
    }

    let mft_extents =
        stream_ntfs_attr_runs_to_extent_runs(&mft_runs, vol_base_byte, cluster_bytes, mft_real_size);

    let mut records: HashMap<u64, MftMiniRecord> = HashMap::new();
    let mut ext_records: HashMap<u64, Vec<MftMiniRecord>> = HashMap::new();
    const STREAM_CHUNK: usize = 4 * 1024 * 1024;
    let chunk_aligned = ((STREAM_CHUNK / mft_rec_size) * mft_rec_size).max(mft_rec_size);
    let mut off = 0u64;
    while off < mft_real_size {
        let want = (mft_real_size - off).min(chunk_aligned as u64) as usize;
        let chunk = read_from_runs(dev, &mft_extents, mft_real_size, off, want)?;
        if chunk.len() < mft_rec_size {
            break;
        }
        let cnt = chunk.len() / mft_rec_size;
        for i in 0..cnt {
            let rec_num = (off / mft_rec_size as u64) + i as u64;
            let raw = &chunk[i * mft_rec_size..(i + 1) * mft_rec_size];
            if &raw[0..4] != b"FILE" {
                continue;
            }
            let mut copy = raw.to_vec();
            if apply_usa_fixup(&mut copy).is_err() {
                continue;
            }
            if let Some((base_ref, mini)) = parse_mini_record(&copy) {
                if base_ref != 0 && base_ref != rec_num {
                    ext_records.entry(base_ref).or_default().push(mini);
                } else {
                    records.insert(rec_num, mini);
                }
            }
        }
        off += (cnt * mft_rec_size) as u64;
    }

    for (base_id, exts) in ext_records {
        if let Some(base) = records.get_mut(&base_id) {
            for ext in exts {
                base.indx_alloc_runs.extend(ext.indx_alloc_runs);
                for (k, (r, sz, res)) in ext.data_runs {
                    let e = base.data_runs.entry(k).or_insert((Vec::new(), 0, None));
                    e.0.extend(r);
                    if e.1 == 0 {
                        e.1 = sz;
                    }
                    if e.2.is_none() {
                        e.2 = res;
                    }
                }
            }
        }
    }

    let build_path = |rec_num: u64| -> String {
        if rec_num == 5 {
            return "/".to_string();
        }
        let Some(node) = records.get(&rec_num) else {
            return format!("/MFT#{rec_num}");
        };
        let mut segs = vec![node.name.clone()];
        let mut cur = node.parent_rec;
        let mut seen = HashSet::new();
        seen.insert(rec_num);
        for _ in 0..64 {
            if cur == 5 || !seen.insert(cur) {
                break;
            }
            if let Some(p) = records.get(&cur) {
                segs.push(p.name.clone());
                cur = p.parent_rec;
            } else {
                break;
            }
        }
        segs.reverse();
        format!("/{}", segs.join("/"))
    };

    let mut report = NtfsDeepReport::default();

    // 1. Scan $I30 ($INDEX_ALLOCATION) Slack across all directories (including root #5)
    let mut dir_ids: Vec<u64> = records
        .iter()
        .filter(|(_, r)| r.is_dir && !r.indx_alloc_runs.is_empty())
        .map(|(&id, _)| id)
        .collect();
    dir_ids.sort_unstable();

    for dir_id in dir_ids {
        let dir_path = build_path(dir_id);
        if dir_path.starts_with("/$Extend") {
            continue;
        }
        let dir_rec = &records[&dir_id];
        let mut sorted_allocs = dir_rec.indx_alloc_runs.clone();
        sorted_allocs.sort_by_key(|a| a.0);

        for (_, runs) in sorted_allocs {
            for (lcn_opt, count) in runs {
                let Some(start_lcn) = lcn_opt else {
                    continue;
                };
                // Read INDX buffers in 4096-byte pages
                let total_bytes = count.saturating_mul(cluster_bytes);
                let base_disk_off = vol_base_byte + start_lcn.saturating_mul(cluster_bytes);
                let num_pages = total_bytes / 4096;
                if num_pages == 0 || num_pages > 16384 {
                    continue;
                }
                let mut buf = vec![0u8; (num_pages * 4096) as usize];
                let n = dev.read_at(base_disk_off, &mut buf)?;
                buf.truncate(n);
                for (p_idx, page) in buf.chunks_exact(4096).enumerate() {
                    let indx_sec = (base_disk_off + (p_idx as u64) * 4096) / 512;
                    let found = scan_i30_indx_buffer_slack(
                        page,
                        dir_id,
                        &dir_path,
                        indx_sec,
                        partition_index,
                        vol_start_sector,
                    );
                    for entry in found {
                        report.i30_slack_names.push(entry.name.clone());
                        report.i30_slack_entries.push(entry);
                    }
                }
            }
        }
    }

    // 2. Parse $LogFile (#2) RSTR + RCRD
    if let Some(log_rec) = records.get(&2) {
        if let Some((runs, real_size, res_opt)) = log_rec.data_runs.get("") {
            let cap_size = (*real_size).min(64 * 1024 * 1024);
            let log_bytes = if let Some(res) = res_opt {
                res.clone()
            } else {
                let eruns = stream_ntfs_attr_runs_to_extent_runs(
                    runs,
                    vol_base_byte,
                    cluster_bytes,
                    cap_size,
                );
                read_from_runs(dev, &eruns, cap_size, 0, cap_size as usize)?
            };
            let log_sum = parse_logfile_pages(&log_bytes, partition_index);
            if log_sum.rstr_pages > 0 || log_sum.rcrd_pages > 0 {
                let detail = format!(
                    "RSTR={}, RCRD={}, Redo/Undo记录={}, 事务数={}, Ops=[{}]",
                    log_sum.rstr_pages,
                    log_sum.rcrd_pages,
                    log_sum.transaction_records,
                    log_sum.distinct_transactions,
                    log_sum.ops_summary.join(", ")
                );
                report.notes.push(format!("NTFS $LogFile 解析: {detail}"));
                report.timeline_events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: "-".to_string(),
                    epoch_millis: 0,
                    source: TimelineSource::NtfsLogFile,
                    macb_flags: "..C.".to_string(),
                    file_id: None,
                    partition_index: Some(partition_index),
                    path_or_subject: "/$LogFile".to_string(),
                    event_type: "LOGFILE_SUMMARY".to_string(),
                    detail,
                    physical_location: format!("MFT #2 (LSN 0x{:X})", log_sum.last_lsn),
                    is_timestomp_suspect: false,
                });
            }
            report.logfile_summary = log_sum;
        }
    }

    // 3. Parse $UsnJrnl:$J (skip sparse zero regions!)
    for rec in records.values() {
        if rec.name == "$UsnJrnl" {
            if let Some((runs, real_size, res_opt)) = rec.data_runs.get("$J") {
                if let Some(res) = res_opt {
                    let evs = parse_usn_journal_chunk(res, 0, partition_index);
                    report.usn_record_count += evs.len();
                    report.timeline_events.extend(evs);
                } else {
                    let mut vcn_bytes = 0u64;
                    for &(lcn_opt, count) in runs {
                        let run_bytes = count.saturating_mul(cluster_bytes);
                        if vcn_bytes >= *real_size {
                            break;
                        }
                        let Some(lcn) = lcn_opt else {
                            vcn_bytes += run_bytes;
                            continue; // Skip sparse zero hole completely!
                        };
                        let disk_off = vol_base_byte + lcn.saturating_mul(cluster_bytes);
                        let valid_len = run_bytes.min(*real_size - vcn_bytes).min(32 * 1024 * 1024);
                        let mut buf = vec![0u8; valid_len as usize];
                        let n = dev.read_at(disk_off, &mut buf)?;
                        buf.truncate(n);
                        if !buf.iter().all(|&b| b == 0) {
                            let evs = parse_usn_journal_chunk(&buf, vcn_bytes, partition_index);
                            report.usn_record_count += evs.len();
                            report.timeline_events.extend(evs);
                        }
                        vcn_bytes += run_bytes;
                    }
                }
            }
        }
    }

    // 4. Timestomping validation from timings snapshot (if provided)
    if let Some(tmap) = timings {
        let mut keys: Vec<u64> = tmap.keys().copied().collect();
        keys.sort_unstable();
        for rec_num in keys {
            let t = &tmap[&rec_num];
            if let Some(reason) = check_timestomp(
                t.si_c, t.si_m, t.si_e, t.si_a, t.fn_c, t.fn_m, t.fn_e,
            ) {
                report.timestomp_findings.push((rec_num, reason));
            }
        }
    }

    for (idx, ev) in report.timeline_events.iter_mut().enumerate() {
        ev.id = (idx + 1) as u64;
    }

    Ok(report)
}

/// Runs deep NTFS analysis and enriches `files` with `$Recycle.Bin` `$I`/`$R` metadata,
/// `$I` `sig_mismatch` exemptions, `$I30` slack recovered files, and Timestomping flags.
pub fn analyze_and_enrich_ntfs(
    dev: &dyn VirtualBlockDevice,
    bpb: &BpbMetrics,
    partition_index: usize,
    files: &mut Vec<ForensicFileEntry>,
    timings: &HashMap<u64, NtfsTimingSnapshot>,
) -> Result<NtfsDeepReport, String> {
    let large_disk = dev.logical_size() >= 2 * 1024 * 1024 * 1024;
    let mut report = if large_disk {
        let mut fast = NtfsDeepReport::default();
        let mut keys: Vec<u64> = timings.keys().copied().collect();
        keys.sort_unstable();
        for rec_num in keys {
            let t = &timings[&rec_num];
            if let Some(reason) = check_timestomp(
                t.si_c, t.si_m, t.si_e, t.si_a, t.fn_c, t.fn_m, t.fn_e,
            ) {
                fast.timestomp_findings.push((rec_num, reason));
            }
        }
        fast.notes.push(
            "大镜像快速模式：已执行 MFT Timestomping 与 $Recycle.Bin 配对，跳过全盘 $I30/$LogFile/$UsnJrnl 深度遍历"
                .to_string(),
        );
        fast
    } else {
        analyze_ntfs_deep_with_partition(dev, bpb, partition_index, Some(timings))?
    };

    // 1. Apply Timestomping findings to matching entries
    let finding_map: HashMap<u64, String> = report.timestomp_findings.iter().cloned().collect();
    for entry in files.iter_mut() {
        if let Some(mft_num) = entry.mft_record_num {
            if let Some(reason) = finding_map.get(&mft_num) {
                entry.timestomp_anomaly = Some(reason.clone());
                if entry.recoverability_note.is_empty() {
                    entry.recoverability_note = format!("[Timestomping 疑似伪造] {reason}");
                } else {
                    entry
                        .recoverability_note
                        .push_str(&format!(" | [Timestomping 疑似伪造] {reason}"));
                }
            }
        }
    }

    // 2. Parse $Recycle.Bin $I* files, exempt sig_mismatch, and pair $R* entries
    let mut paired_by_dir_suffix: HashMap<(String, String), RecycleParsedInfo> = HashMap::new();
    for entry in files.iter_mut() {
        let lower_path = entry.path.to_ascii_lowercase();
        let lower_name = entry.name.to_ascii_lowercase();
        if !lower_path.contains("/$recycle.bin/") || !lower_name.starts_with("$i") {
            continue;
        }
        if entry.size < 28 || entry.size > 65_536 || entry.extent_blob.is_empty() {
            continue;
        }
        if let Ok(raw) = crate::fs::read_from_extent_blob(
            dev,
            &entry.extent_blob,
            entry.size,
            0,
            entry.size as usize,
        ) {
            if let Some(info) = parse_recycle_i_file(&raw) {
                let suffix = entry.name[2..].to_string();
                paired_by_dir_suffix.insert((entry.parent_dir.clone(), suffix), info.clone());

                entry.recycle_orig_path = Some(info.orig_path.clone());
                entry.deleted_at_utc = Some(info.deleted_at_utc.clone());
                // Exempt $I* metadata file from sig_mismatch false positive!
                entry.sig_mismatch = false;
                entry.sig_mismatch_detail.clear();
                entry.header_magic_desc =
                    format!("Windows 回收站 $I v{} 元数据文件", info.version);
                entry.status_label =
                    format_status_label(entry.is_deleted, entry.is_hidden, entry.is_ads, false);
                let note = format!(
                    "回收站元数据 ($I v{}): 原路径 `{}`，原大小 {} B，删除时间 {} UTC。",
                    info.version, info.orig_path, info.orig_size, info.deleted_at_utc
                );
                entry.recoverability_note = note.clone();

                report.timeline_events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: info.deleted_at_utc.clone(),
                    epoch_millis: info.deleted_epoch_millis,
                    source: TimelineSource::RecycleBin,
                    macb_flags: "DEL".to_string(),
                    file_id: Some(entry.id),
                    partition_index: Some(partition_index),
                    path_or_subject: info.orig_path.clone(),
                    event_type: "RECYCLE_BIN_DELETE".to_string(),
                    detail: format!("{} -> {} ({} B)", entry.name, info.orig_path, info.orig_size),
                    physical_location: entry.physical_location.clone(),
                    is_timestomp_suspect: false,
                });
            }
        }
    }

    // Apply paired metadata onto $R* data files
    for entry in files.iter_mut() {
        let lower_path = entry.path.to_ascii_lowercase();
        let lower_name = entry.name.to_ascii_lowercase();
        if !lower_path.contains("/$recycle.bin/") || !lower_name.starts_with("$r") {
            continue;
        }
        let suffix = entry.name[2..].to_string();
        if let Some(info) = paired_by_dir_suffix.get(&(entry.parent_dir.clone(), suffix)) {
            entry.recycle_orig_path = Some(info.orig_path.clone());
            entry.deleted_at_utc = Some(info.deleted_at_utc.clone());
            let pair_note = format!(
                "已配对回收站 $I 元数据：原路径 `{}`，删除时间 {} UTC。",
                info.orig_path, info.deleted_at_utc
            );
            if entry.recoverability_note.is_empty() {
                entry.recoverability_note = pair_note;
            } else {
                entry.recoverability_note.push_str(&format!(" | {pair_note}"));
            }
        }
    }

    // 3. Append $I30 Slack entries that do NOT collide with active existing entries in same path
    let existing_active_paths: HashSet<String> = files
        .iter()
        .filter(|f| !f.is_deleted)
        .map(|f| f.path.to_ascii_lowercase())
        .collect();
    let existing_all_keys: HashSet<(String, u64)> = files
        .iter()
        .map(|f| (f.path.to_ascii_lowercase(), f.size))
        .collect();

    for slack_entry in &report.i30_slack_entries {
        let lp = slack_entry.path.to_ascii_lowercase();
        if !existing_active_paths.contains(&lp)
            && !existing_all_keys.contains(&(lp, slack_entry.size))
        {
            files.push(slack_entry.clone());
        }
    }

    for (idx, ev) in report.timeline_events.iter_mut().enumerate() {
        ev.id = (idx + 1) as u64;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycle_bin_v2_parses_orig_path_and_exempts_mismatch() {
        // Construct Win10 v2 $I header for "G:\\齐河.jpg" (19,124 bytes, 2023-09-04 13:39:15 UTC)
        let orig_path = "G:\\齐河.jpg";
        let path_u16: Vec<u16> = orig_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u64.to_le_bytes()); // version 2
        buf.extend_from_slice(&19_124u64.to_le_bytes());
        // 2023-09-04 13:39:15 UTC = unix 1693834755
        let nt_ticks = (1_693_834_755u64 + 11_644_473_600u64) * 10_000_000u64;
        buf.extend_from_slice(&nt_ticks.to_le_bytes());
        buf.extend_from_slice(&(path_u16.len() as u32).to_le_bytes());
        for u in path_u16 {
            buf.extend_from_slice(&u.to_le_bytes());
        }

        let parsed = parse_recycle_i_file(&buf).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.orig_size, 19_124);
        assert_eq!(parsed.orig_path, "G:\\齐河.jpg");
        assert_eq!(parsed.deleted_at_utc, "2023-09-04 13:39:15");
    }

    #[test]
    fn i30_indx_slack_recovers_orphaned_and_end_shifted_records() {
        let mut indx = vec![0u8; 4096];
        indx[0..4].copy_from_slice(b"INDX");
        indx[4..6].copy_from_slice(&40u16.to_le_bytes()); // USA off
        indx[6..8].copy_from_slice(&9u16.to_le_bytes()); // USA cnt (1 + 8 sectors)
        // INDEX_HEADER at 24: entries_off=40, entries_end=96, alloc=4072
        indx[24..28].copy_from_slice(&40u32.to_le_bytes());
        indx[28..32].copy_from_slice(&96u32.to_le_bytes());
        indx[32..36].copy_from_slice(&4072u32.to_le_bytes());

        // Place an intact deleted INDEX_ENTRY at slack offset 24 + 96 = 120 for "通讯录.txt" (363 B)
        let pos = 120usize;
        let name_u16: Vec<u16> = "通讯录.txt".encode_utf16().collect();
        let key_len = 66 + name_u16.len() * 2;
        let entry_len = ((16 + key_len) + 7) & !7;
        indx[pos..pos + 8].copy_from_slice(&(42u64 | (1u64 << 48)).to_le_bytes());
        indx[pos + 8..pos + 10].copy_from_slice(&(entry_len as u16).to_le_bytes());
        indx[pos + 10..pos + 12].copy_from_slice(&(key_len as u16).to_le_bytes());
        indx[pos + 12..pos + 16].copy_from_slice(&0u32.to_le_bytes());

        let fn_off = pos + 16;
        indx[fn_off..fn_off + 8].copy_from_slice(&(5u64 | (5u64 << 48)).to_le_bytes()); // parent = 5 (root)
        let nt = (1_693_834_755u64 + 11_644_473_600u64) * 10_000_000u64;
        for t in [8usize, 16, 24, 32] {
            indx[fn_off + t..fn_off + t + 8].copy_from_slice(&nt.to_le_bytes());
        }
        indx[fn_off + 40..fn_off + 48].copy_from_slice(&512u64.to_le_bytes());
        indx[fn_off + 48..fn_off + 56].copy_from_slice(&363u64.to_le_bytes());
        indx[fn_off + 56..fn_off + 60].copy_from_slice(&0x20u32.to_le_bytes());
        indx[fn_off + 64] = name_u16.len() as u8;
        indx[fn_off + 65] = 1; // Win32
        for (i, ch) in name_u16.iter().enumerate() {
            indx[fn_off + 66 + i * 2..fn_off + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Also place a headerless End-shifted $FILE_NAME at offset 256 (16-byte header overwritten!)
        let fn_only = 256usize;
        let name2: Vec<u16> = "遗失名单.csv".encode_utf16().collect();
        indx[fn_only..fn_only + 8].copy_from_slice(&(5u64 | (5u64 << 48)).to_le_bytes());
        for t in [8usize, 16, 24, 32] {
            indx[fn_only + t..fn_only + t + 8].copy_from_slice(&nt.to_le_bytes());
        }
        indx[fn_only + 40..fn_only + 48].copy_from_slice(&512u64.to_le_bytes());
        indx[fn_only + 48..fn_only + 56].copy_from_slice(&128u64.to_le_bytes());
        indx[fn_only + 56..fn_only + 60].copy_from_slice(&0x20u32.to_le_bytes());
        indx[fn_only + 64] = name2.len() as u8;
        indx[fn_only + 65] = 1;
        for (i, ch) in name2.iter().enumerate() {
            indx[fn_only + 66 + i * 2..fn_only + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Apply USA fixup manually before scanning
        let usn = 3u16;
        indx[40..42].copy_from_slice(&usn.to_le_bytes());
        for s in 1..9 {
            let se = s * 512 - 2;
            let orig = [indx[se], indx[se + 1]];
            indx[40 + s * 2..40 + s * 2 + 2].copy_from_slice(&orig);
            indx[se..se + 2].copy_from_slice(&usn.to_le_bytes());
        }

        let hits = scan_i30_indx_buffer_slack(&indx, 5, "/", 410_013, 2, 409_728);
        assert_eq!(hits.len(), 2);
        let h1 = hits.iter().find(|h| h.name == "通讯录.txt").unwrap();
        assert_eq!(h1.size, 363);
        assert_eq!(h1.recoverability_state, "IndexSlack");
        assert!(h1.is_deleted);
        assert_eq!(h1.mft_record_num, Some(42));
        let h2 = hits.iter().find(|h| h.name == "遗失名单.csv").unwrap();
        assert_eq!(h2.size, 128);
        assert_eq!(h2.recoverability_state, "IndexSlack");
    }

    #[test]
    fn timestomp_flags_backdate_future_and_zero_subsec_but_exempts_cross_volume_copy() {
        let base: u64 = 133_380_000_000_000_000;
        let frac: u64 = 123_456_7;

        // 1. Benign cross-volume copy: M_si < C_fn, while C_si == C_fn -> MUST NOT flag!
        assert!(check_timestomp(
            base + frac,
            base - 500_000_000,
            base + frac,
            base + frac,
            base + frac,
            base - 500_000_000,
            base + frac,
        )
        .is_none());

        // 2. Backdated $SI creation: C_si + 2s < C_fn -> MUST flag!
        let f1 = check_timestomp(
            base - 50_000_000,
            base + frac,
            base + frac,
            base + frac,
            base + frac,
            base + frac,
            base + frac,
        );
        assert!(f1.is_some());

        // 3. M_si > E_si + 2s -> MUST flag!
        let f2 = check_timestomp(
            base + frac,
            base + 50_000_000,
            base + frac,
            base + frac,
            base + frac,
            base + frac,
            base + frac,
        );
        assert!(f2.is_some());

        // 4. All-zero 100ns truncation in $SI vs fractional $FN -> MUST flag!
        let f3 = check_timestomp(
            base,
            base,
            base,
            base,
            base + frac,
            base + frac,
            base + frac,
        );
        assert!(f3.is_some());
    }

    #[test]
    fn usn_and_logfile_parsers_extract_events_and_transactions() {
        // USN_RECORD_V2 after 64 bytes of zero padding
        let mut usn_buf = vec![0u8; 256];
        let pos = 64usize;
        let name_u16: Vec<u16> = "evil.exe".encode_utf16().collect();
        let rec_len = (60 + name_u16.len() * 2 + 7) & !7;
        usn_buf[pos..pos + 4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        usn_buf[pos + 4..pos + 6].copy_from_slice(&2u16.to_le_bytes());
        usn_buf[pos + 8..pos + 16].copy_from_slice(&88u64.to_le_bytes());
        usn_buf[pos + 24..pos + 32].copy_from_slice(&1024u64.to_le_bytes());
        let nt = (1_693_834_755u64 + 11_644_473_600u64) * 10_000_000u64;
        usn_buf[pos + 32..pos + 40].copy_from_slice(&nt.to_le_bytes());
        usn_buf[pos + 40..pos + 44].copy_from_slice(&0x0000_0200u32.to_le_bytes()); // FILE_DELETE
        usn_buf[pos + 56..pos + 58].copy_from_slice(&((name_u16.len() * 2) as u16).to_le_bytes());
        usn_buf[pos + 58..pos + 60].copy_from_slice(&60u16.to_le_bytes());
        for (i, ch) in name_u16.iter().enumerate() {
            usn_buf[pos + 60 + i * 2..pos + 62 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        let usn_events = parse_usn_journal_chunk(&usn_buf, 4096, 1);
        assert_eq!(usn_events.len(), 1);
        assert_eq!(usn_events[0].path_or_subject, "evil.exe");
        assert!(usn_events[0].event_type.contains("FILE_DELETE"));

        // $LogFile 1 RSTR + 1 RCRD page
        let mut log_pages = vec![0u8; 8192];
        let rstr = &mut log_pages[0..4096];
        rstr[0..4].copy_from_slice(b"RSTR");
        rstr[4..6].copy_from_slice(&40u16.to_le_bytes());
        rstr[6..8].copy_from_slice(&9u16.to_le_bytes());
        rstr[48..56].copy_from_slice(&500u64.to_le_bytes());
        rstr[40..42].copy_from_slice(&1u16.to_le_bytes());
        for s in 1..9 {
            rstr[s * 512 - 2..s * 512].copy_from_slice(&1u16.to_le_bytes());
        }

        let rcrd = &mut log_pages[4096..8192];
        rcrd[0..4].copy_from_slice(b"RCRD");
        rcrd[4..6].copy_from_slice(&40u16.to_le_bytes());
        rcrd[6..8].copy_from_slice(&9u16.to_le_bytes());
        rcrd[24..26].copy_from_slice(&128u16.to_le_bytes()); // next_rec_off
        let rpos = 64usize;
        rcrd[rpos..rpos + 8].copy_from_slice(&501u64.to_le_bytes()); // this_lsn
        rcrd[rpos + 24..rpos + 28].copy_from_slice(&16u32.to_le_bytes()); // client_data_len
        rcrd[rpos + 32..rpos + 36].copy_from_slice(&1u32.to_le_bytes()); // ClientRecord
        rcrd[rpos + 36..rpos + 40].copy_from_slice(&7u32.to_le_bytes()); // txn_id
        rcrd[rpos + 48..rpos + 50].copy_from_slice(&0x0010u16.to_le_bytes()); // DelIndexAlloc
        rcrd[40..42].copy_from_slice(&2u16.to_le_bytes());
        for s in 1..9 {
            rcrd[s * 512 - 2..s * 512].copy_from_slice(&2u16.to_le_bytes());
        }

        let summary = parse_logfile_pages(&log_pages, 1);
        assert_eq!(summary.rstr_pages, 1);
        assert_eq!(summary.rcrd_pages, 1);
        assert_eq!(summary.transaction_records, 1);
        assert_eq!(summary.distinct_transactions, 1);
        assert_eq!(summary.last_lsn, 501);

        // Multi-page continuation RCRD record whose spilled bytes on page 2 look like a fake Win64 kernel pointer
        let mut multi_pages = vec![0u8; 3 * 4096];
        multi_pages[0..4096].copy_from_slice(&log_pages[0..4096]);
        let rcrd1 = &mut multi_pages[4096..8192];
        rcrd1[0..4].copy_from_slice(b"RCRD");
        rcrd1[4..6].copy_from_slice(&40u16.to_le_bytes());
        rcrd1[6..8].copy_from_slice(&9u16.to_le_bytes());
        rcrd1[24..26].copy_from_slice(&4096u16.to_le_bytes());
        rcrd1[64..72].copy_from_slice(&501u64.to_le_bytes());
        rcrd1[64 + 24..64 + 28].copy_from_slice(&5000u32.to_le_bytes());
        rcrd1[64 + 28..64 + 30].copy_from_slice(&1u16.to_le_bytes()); // LFS_RECORD_MULTI_PAGE
        rcrd1[64 + 32..64 + 36].copy_from_slice(&1u32.to_le_bytes());
        rcrd1[64 + 36..64 + 40].copy_from_slice(&9u32.to_le_bytes());
        rcrd1[64 + 48..64 + 50].copy_from_slice(&0x0010u16.to_le_bytes());
        rcrd1[40..42].copy_from_slice(&3u16.to_le_bytes());
        for s in 1..9 {
            rcrd1[s * 512 - 2..s * 512].copy_from_slice(&3u16.to_le_bytes());
        }
        let rcrd2 = &mut multi_pages[8192..12288];
        rcrd2[0..4].copy_from_slice(b"RCRD");
        rcrd2[4..6].copy_from_slice(&40u16.to_le_bytes());
        rcrd2[6..8].copy_from_slice(&9u16.to_le_bytes());
        rcrd2[24..26].copy_from_slice(&2048u16.to_le_bytes());
        rcrd2[64..72].copy_from_slice(&0xFFFF_F805_1122_3344u64.to_le_bytes());
        rcrd2[64 + 24..64 + 28].copy_from_slice(&16u32.to_le_bytes());
        rcrd2[64 + 32..64 + 36].copy_from_slice(&1u32.to_le_bytes());
        rcrd2[64 + 36..64 + 40].copy_from_slice(&99u32.to_le_bytes());
        rcrd2[40..42].copy_from_slice(&4u16.to_le_bytes());
        for s in 1..9 {
            rcrd2[s * 512 - 2..s * 512].copy_from_slice(&4u16.to_le_bytes());
        }
        let multi_summary = parse_logfile_pages(&multi_pages, 1);
        assert_eq!(multi_summary.rcrd_pages, 2);
        assert_eq!(multi_summary.transaction_records, 1);
        assert_eq!(multi_summary.last_lsn, 501);
    }

    #[test]
    fn analyze_and_enrich_exempts_recycle_i_mismatch_and_pairs_r_file() {
        use crate::types::{encode_extents, ContainerInfo};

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

        // Construct minimal NTFS $MFT #0 so analyze_and_enrich_ntfs scans cleanly
        let mut disk = vec![0u8; 64 * 4096];
        let mft_off = 4 * 4096;
        let mut r0 = vec![0u8; 1024];
        r0[0..4].copy_from_slice(b"FILE");
        r0[4..6].copy_from_slice(&48u16.to_le_bytes());
        r0[6..8].copy_from_slice(&3u16.to_le_bytes());
        r0[20..22].copy_from_slice(&56u16.to_le_bytes());
        r0[22..24].copy_from_slice(&1u16.to_le_bytes());
        r0[28..32].copy_from_slice(&1024u32.to_le_bytes());
        // $DATA non-resident run pointing to LCN 4, 1 cluster, 1024 bytes
        let a = &mut r0[56..];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&72u32.to_le_bytes());
        a[8] = 1;
        a[32..34].copy_from_slice(&64u16.to_le_bytes());
        a[40..48].copy_from_slice(&4096u64.to_le_bytes());
        a[48..56].copy_from_slice(&1024u64.to_le_bytes());
        a[56..64].copy_from_slice(&1024u64.to_le_bytes());
        a[64..68].copy_from_slice(&[0x11, 0x01, 0x04, 0x00]);
        a[72..76].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        r0[24..28].copy_from_slice(&132u32.to_le_bytes());
        r0[48..50].copy_from_slice(&1u16.to_le_bytes());
        r0[510..512].copy_from_slice(&1u16.to_le_bytes());
        r0[1022..1024].copy_from_slice(&1u16.to_le_bytes());
        disk[mft_off..mft_off + 1024].copy_from_slice(&r0);

        // Place v2 $IFARRUB.jpg bytes at disk offset 20 * 4096
        let orig_path = "G:\\齐河.jpg";
        let path_u16: Vec<u16> = orig_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut ibuf = Vec::new();
        ibuf.extend_from_slice(&2u64.to_le_bytes());
        ibuf.extend_from_slice(&19_124u64.to_le_bytes());
        let nt_ticks = (1_693_834_755u64 + 11_644_473_600u64) * 10_000_000u64;
        ibuf.extend_from_slice(&nt_ticks.to_le_bytes());
        ibuf.extend_from_slice(&(path_u16.len() as u32).to_le_bytes());
        for u in path_u16 {
            ibuf.extend_from_slice(&u.to_le_bytes());
        }
        let i_off = 20 * 4096;
        disk[i_off..i_off + ibuf.len()].copy_from_slice(&ibuf);

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let bpb = BpbMetrics {
            fs_kind: "NTFS".to_string(),
            dbr_sector: 0,
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            total_sectors: 512,
            mft_start_sector: Some((mft_off / 512) as u64),
            mft_record_size: Some(1024),
            ..Default::default()
        };

        let mut files = vec![
            ForensicFileEntry {
                id: 1,
                path: "/$Recycle.Bin/S-1-5-21-1001/$IFARRUB.jpg".to_string(),
                parent_dir: "/$Recycle.Bin/S-1-5-21-1001".to_string(),
                name: "$IFARRUB.jpg".to_string(),
                extension: "jpg".to_string(),
                size: ibuf.len() as u64,
                sig_mismatch: true,
                sig_mismatch_detail: "JPEG mismatch".to_string(),
                extent_blob: encode_extents(&[(0, i_off as u64, ibuf.len() as u64)]),
                fs_kind: "NTFS".to_string(),
                mft_record_num: Some(46),
                ..Default::default()
            },
            ForensicFileEntry {
                id: 2,
                path: "/$Recycle.Bin/S-1-5-21-1001/$RFARRUB.jpg".to_string(),
                parent_dir: "/$Recycle.Bin/S-1-5-21-1001".to_string(),
                name: "$RFARRUB.jpg".to_string(),
                extension: "jpg".to_string(),
                size: 19_124,
                fs_kind: "NTFS".to_string(),
                mft_record_num: Some(43),
                ..Default::default()
            },
        ];

        let report = analyze_and_enrich_ntfs(&dev, &bpb, 2, &mut files, &HashMap::new()).unwrap();
        assert!(!files[0].sig_mismatch, "$I* must be exempted from sig_mismatch");
        assert_eq!(files[0].recycle_orig_path.as_deref(), Some("G:\\齐河.jpg"));
        assert_eq!(files[0].deleted_at_utc.as_deref(), Some("2023-09-04 13:39:15"));
        assert_eq!(files[1].recycle_orig_path.as_deref(), Some("G:\\齐河.jpg"));
        assert!(report
            .timeline_events
            .iter()
            .any(|e| e.source == TimelineSource::RecycleBin && e.path_or_subject == "G:\\齐河.jpg"));
    }
}
