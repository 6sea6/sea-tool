//! Deep filesystem parsing and recovery subsystems.

pub mod exfat;
pub mod ext4;
pub mod fat_recovery;
pub mod ntfs_deep;
pub mod ntfs_stream;

use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_strings_4kb, format_hex_4kb,
    SEARCH_TEXT_BYTES_LIMIT,
};
use crate::types::{
    IocClue, SPARSE_EXTENT_DISK_OFFSET, VirtualBlockDevice, decode_extents,
};
use chrono::{DateTime, Utc};
use exif::{In, Reader as ExifReader, Tag, Value as ExifValue};
use sha2::{Digest, Sha256};
use std::io::Cursor;

#[inline]
pub(crate) fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
pub(crate) fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
pub(crate) fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Converts Windows NT 100ns ticks since 1601-01-01 to `"YYYY-MM-DD HH:MM:SS"` UTC.
pub(crate) fn ntfs_ticks_to_utc(nt_ticks: u64) -> String {
    if nt_ticks == 0 {
        return "-".to_string();
    }
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_secs = (nt_ticks / 10_000_000) as i64;
    let unix_secs = total_secs - EPOCH_DIFF_SECS;
    if let Some(dt) = DateTime::<Utc>::from_timestamp(unix_secs, 0) {
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        "-".to_string()
    }
}

/// Converts Windows NT 100ns ticks since 1601-01-01 to Unix epoch milliseconds.
pub(crate) fn ntfs_ticks_to_epoch_millis(nt_ticks: u64) -> Option<i64> {
    if nt_ticks == 0 {
        return None;
    }
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_ms = (nt_ticks / 10_000) as i64;
    let unix_ms = total_ms.checked_sub(EPOCH_DIFF_SECS * 1000)?;
    Some(unix_ms)
}

/// Converts Unix seconds + nanoseconds to `"YYYY-MM-DD HH:MM:SS"` (with fractional `.nnnnnnnnn` when non-zero).
pub(crate) fn unix_ns_to_utc(secs: i64, nsec: u32) -> String {
    if secs == 0 && nsec == 0 {
        return "-".to_string();
    }
    if let Some(dt) = DateTime::<Utc>::from_timestamp(secs, nsec.min(999_999_999)) {
        if nsec > 0 {
            dt.format("%Y-%m-%d %H:%M:%S%.9f").to_string()
        } else {
            dt.format("%Y-%m-%d %H:%M:%S").to_string()
        }
    } else {
        "-".to_string()
    }
}

/// Parses `"YYYY-MM-DD HH:MM:SS"` (with optional subseconds) into Unix epoch milliseconds.
#[allow(dead_code)]
pub(crate) fn utc_str_to_epoch_millis(ts: &str) -> i64 {
    let trimmed = ts.trim().trim_end_matches("UTC").trim();
    if trimmed.is_empty() || trimmed == "-" {
        return 0;
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f") {
        return ndt.and_utc().timestamp_millis();
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return ndt.and_utc().timestamp_millis();
    }
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MagicKind {
    Jpeg,
    Png,
    Gif,
    Bmp,
    Ole2,
    ZipOrOoxml,
    Rar,
    SevenZip,
    Gzip,
    Pdf,
    PeExecutable,
    Elf,
    Sqlite,
    Unknown,
}

impl MagicKind {
    pub(crate) fn desc(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG 图像 (FF D8 FF)",
            Self::Png => "PNG 图像 (89 50 4E 47)",
            Self::Gif => "GIF 图像 (47 49 46 38)",
            Self::Bmp => "BMP 位图 (42 4D)",
            Self::Ole2 => "OLE2 复合文档 / DOC / XLS (D0 CF 11 E0)",
            Self::ZipOrOoxml => "ZIP / OOXML 文档 (50 4B 03 04)",
            Self::Rar => "RAR 压缩包 (52 61 72 21)",
            Self::SevenZip => "7z 压缩包 (37 7A BC AF)",
            Self::Gzip => "GZIP 压缩流 (1F 8B 08)",
            Self::Pdf => "PDF 文档 (25 50 44 46)",
            Self::PeExecutable => "Windows PE 可执行文件 (4D 5A)",
            Self::Elf => "Linux ELF 可执行文件 (7F 45 4C 46)",
            Self::Sqlite => "SQLite 数据库 (53 51 4C 69 74 65)",
            Self::Unknown => "未命中典型二进制魔数（可能为文本或原始数据）",
        }
    }
}

pub(crate) fn detect_magic_kind(bytes: &[u8]) -> MagicKind {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        MagicKind::Jpeg
    } else if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        MagicKind::Png
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        MagicKind::Gif
    } else if bytes.starts_with(b"BM") && bytes.len() >= 6 {
        MagicKind::Bmp
    } else if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        MagicKind::Ole2
    } else if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        MagicKind::ZipOrOoxml
    } else if bytes.starts_with(b"Rar!\x1A\x07") {
        MagicKind::Rar
    } else if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        MagicKind::SevenZip
    } else if bytes.starts_with(&[0x1F, 0x8B, 0x08]) {
        MagicKind::Gzip
    } else if bytes.starts_with(b"%PDF") {
        MagicKind::Pdf
    } else if bytes.starts_with(b"MZ") {
        MagicKind::PeExecutable
    } else if bytes.starts_with(&[0x7F, b'E', b'L', b'F']) {
        MagicKind::Elf
    } else if bytes.starts_with(b"SQLite format 3\0") {
        MagicKind::Sqlite
    } else {
        MagicKind::Unknown
    }
}

/// Compares the leading 16 bytes magic header against file extension.
pub(crate) fn analyze_magic_header_impl(bytes: &[u8], ext: &str) -> (String, String, bool, String) {
    let head = &bytes[..bytes.len().min(16)];
    let hex16 = head
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let kind = detect_magic_kind(head);
    let desc = kind.desc().to_string();
    let e = ext.to_ascii_lowercase();

    if head.is_empty() {
        return ("(空)".to_string(), "空文件".to_string(), false, String::new());
    }

    let mismatch_msg = match kind {
        MagicKind::Ole2
            if !matches!(
                e.as_str(),
                "doc" | "xls" | "ppt" | "msg" | "msi" | "ole" | "bin" | "tmp" | ""
            ) =>
        {
            Some(format!(
                "文件头为 OLE2 复合文档 (D0 CF 11 E0)，但扩展名为 .{e}，存在典型后缀伪装藏匿！"
            ))
        }
        MagicKind::Jpeg if !matches!(e.as_str(), "jpg" | "jpeg" | "jfif" | "bin" | "") => {
            Some(format!("文件头为 JPEG 图像 (FF D8 FF)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Png if !matches!(e.as_str(), "png" | "bin" | "") => {
            Some(format!("文件头为 PNG 图像 (89 50 4E 47)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Pdf if !matches!(e.as_str(), "pdf" | "bin" | "") => {
            Some(format!("文件头为 PDF 文档 (25 50 44 46)，与扩展名 .{e} 不符！"))
        }
        MagicKind::ZipOrOoxml
            if !matches!(
                e.as_str(),
                "zip" | "docx" | "xlsx" | "pptx" | "jar" | "apk" | "odt" | "ods" | "bin" | ""
            ) =>
        {
            Some(format!(
                "文件头为 ZIP/OOXML 容器 (50 4B 03 04)，与扩展名 .{e} 不符！"
            ))
        }
        MagicKind::PeExecutable
            if !matches!(e.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx" | "bin" | "") =>
        {
            Some(format!(
                "文件头为 Windows PE 可执行程序 (4D 5A)，与扩展名 .{e} 不符！"
            ))
        }
        MagicKind::Sqlite
            if !matches!(e.as_str(), "sqlite" | "sqlite3" | "db" | "db3" | "bin" | "") =>
        {
            Some(format!("文件头为 SQLite 数据库，与扩展名 .{e} 不符！"))
        }
        _ => {
            let expected_mismatch = match e.as_str() {
                "jpg" | "jpeg" if kind != MagicKind::Jpeg => Some("JPEG 扩展名与实际文件头不符"),
                "png" if kind != MagicKind::Png => Some("PNG 扩展名与实际文件头不符"),
                "gif" if kind != MagicKind::Gif => Some("GIF 扩展名与实际文件头不符"),
                "pdf" if kind != MagicKind::Pdf => Some("PDF 扩展名与实际文件头不符"),
                "zip" | "docx" | "xlsx" | "pptx" if kind != MagicKind::ZipOrOoxml => {
                    Some("ZIP/OOXML 扩展名与实际文件头不符")
                }
                "exe" | "dll" if kind != MagicKind::PeExecutable => {
                    Some("PE 可执行扩展名与实际文件头不符")
                }
                "doc" | "xls" | "ppt" if kind != MagicKind::Ole2 => {
                    Some("OLE2 扩展名与实际文件头不符")
                }
                _ => None,
            };
            expected_mismatch.map(|prefix| format!("{prefix}（实测魔数：{}）。", kind.desc()))
        }
    };

    if let Some(msg) = mismatch_msg {
        (hex16, desc, true, msg)
    } else {
        (hex16, desc, false, String::new())
    }
}

fn dms_to_decimal(vals: &[exif::Rational], ref_str: &str) -> Option<(f64, String)> {
    if vals.len() < 3 {
        return None;
    }
    let deg = vals[0].to_f64();
    let min = vals[1].to_f64();
    let sec = vals[2].to_f64();
    let mut dec = deg + min / 60.0 + sec / 3600.0;
    let r = ref_str.trim().to_ascii_uppercase();
    if r == "S" || r == "W" {
        dec = -dec;
    }
    let fmt = format!("{deg:.0}°{min:02.0}'{sec:04.1}\"{r}");
    Some((dec, fmt))
}

/// Extracts EXIF GPS coordinates from image headers.
pub(crate) fn extract_exif_gps_impl(bytes: &[u8]) -> Option<String> {
    if !(bytes.starts_with(&[0xFF, 0xD8])
        || bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47])
        || bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*"))
    {
        return None;
    }
    let mut cursor = Cursor::new(bytes);
    let exif = ExifReader::new().read_from_container(&mut cursor).ok()?;

    let lat_field = exif.get_field(Tag::GPSLatitude, In::PRIMARY)?;
    let lon_field = exif.get_field(Tag::GPSLongitude, In::PRIMARY)?;
    let lat_ref = exif
        .get_field(Tag::GPSLatitudeRef, In::PRIMARY)
        .map(|f| f.display_value().to_string())
        .unwrap_or_else(|| "N".to_string());
    let lon_ref = exif
        .get_field(Tag::GPSLongitudeRef, In::PRIMARY)
        .map(|f| f.display_value().to_string())
        .unwrap_or_else(|| "E".to_string());

    let ExifValue::Rational(lat_vals) = &lat_field.value else {
        return None;
    };
    let ExifValue::Rational(lon_vals) = &lon_field.value else {
        return None;
    };

    let (lat_dec, lat_dms) = dms_to_decimal(lat_vals, &lat_ref)?;
    let (lon_dec, lon_dms) = dms_to_decimal(lon_vals, &lon_ref)?;
    Some(format!("{lat_dec:.6}, {lon_dec:.6} ({lat_dms}, {lon_dms})"))
}

pub(crate) fn split_ext_and_parent(full_path: &str) -> (String, String, String) {
    let (base_part, ads_part) = match full_path.rfind(':') {
        Some(idx) if idx > full_path.rfind('/').unwrap_or(0) => {
            (&full_path[..idx], Some(&full_path[idx + 1..]))
        }
        _ => (full_path, None),
    };
    let (parent_dir, base_name) = match base_part.rfind('/') {
        Some(pos) => {
            let p = if pos == 0 { "/" } else { &base_part[..pos] };
            (p.to_string(), base_part[pos + 1..].to_string())
        }
        None => ("/".to_string(), base_part.to_string()),
    };
    let ext_source = ads_part.unwrap_or(&base_name);
    let extension = match ext_source.rfind('.') {
        Some(dot) if dot + 1 < ext_source.len() => ext_source[dot + 1..].to_ascii_lowercase(),
        _ => String::new(),
    };
    let display_name = match ads_part {
        Some(ads) => format!("{base_name}:{ads}"),
        None => base_name,
    };
    (parent_dir, display_name, extension)
}

pub(crate) fn format_status_label(
    is_deleted: bool,
    is_hidden: bool,
    is_ads: bool,
    sig_mismatch: bool,
) -> String {
    let mut tags = Vec::new();
    if is_deleted {
        tags.push("已删除");
    }
    if is_ads {
        tags.push("ADS流");
    }
    if is_hidden {
        tags.push("隐藏");
    }
    if sig_mismatch {
        tags.push("签名不符");
    }
    if tags.is_empty() {
        "正常".to_string()
    } else {
        tags.join(" · ")
    }
}

pub(crate) struct ContentInspect {
    pub(crate) sha256: String,
    pub(crate) blake3: Option<String>,
    pub(crate) header_hex_16: String,
    pub(crate) header_magic_desc: String,
    pub(crate) sig_mismatch: bool,
    pub(crate) sig_mismatch_detail: String,
    pub(crate) strings_preview: String,
    pub(crate) hex_preview: String,
    pub(crate) has_visible_strings: bool,
    pub(crate) searchable_text: String,
    pub(crate) iocs: Vec<IocClue>,
    pub(crate) exif_gps: Option<String>,
}

/// Coalesces adjacent contiguous `(logical_offset, disk_offset, len)` runs into minimal physical spans.
pub(crate) fn coalesce_extent_runs(runs: Vec<(u64, u64, u64)>) -> Vec<(u64, u64, u64)> {
    let mut out: Vec<(u64, u64, u64)> = Vec::with_capacity(runs.len());
    for (log_off, disk_off, len) in runs {
        if len == 0 {
            continue;
        }
        if let Some(last) = out.last_mut() {
            let log_end = last.0.saturating_add(last.2);
            if log_end == log_off {
                let both_sparse =
                    last.1 == SPARSE_EXTENT_DISK_OFFSET && disk_off == SPARSE_EXTENT_DISK_OFFSET;
                let both_contig = last.1 != SPARSE_EXTENT_DISK_OFFSET
                    && disk_off != SPARSE_EXTENT_DISK_OFFSET
                    && last.1.saturating_add(last.2) == disk_off;
                if both_sparse || both_contig {
                    last.2 = last.2.saturating_add(len);
                    continue;
                }
            }
        }
        out.push((log_off, disk_off, len));
    }
    out
}

/// Reads an arbitrary `[offset, offset + len)` byte window from sorted `(logical_offset, disk_offset, len)` runs
/// via binary search ($O(\log N)$) without allocating the full file.
pub(crate) fn read_from_runs(
    dev: &dyn VirtualBlockDevice,
    runs: &[(u64, u64, u64)],
    total_size: u64,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    if len == 0 || offset >= total_size {
        return Ok(Vec::new());
    }
    let want = (len as u64).min(total_size - offset) as usize;
    let mut out = vec![0u8; want];
    if runs.is_empty() {
        return Ok(out);
    }

    let mut filled = 0usize;
    let mut idx = runs.partition_point(|r| r.0 <= offset).saturating_sub(1);
    while filled < want && idx < runs.len() {
        let cur_logical = offset + filled as u64;
        let (r_log, r_disk, r_len) = runs[idx];
        let r_end = r_log.saturating_add(r_len);
        if r_end <= cur_logical {
            idx += 1;
            continue;
        }
        if r_log > cur_logical {
            let gap = ((r_log - cur_logical) as usize).min(want - filled);
            filled += gap;
            continue;
        }
        let in_run = cur_logical - r_log;
        let avail = (r_len - in_run) as usize;
        let take = avail.min(want - filled);
        if r_disk != SPARSE_EXTENT_DISK_OFFSET {
            let disk_pos = r_disk.saturating_add(in_run);
            let n = dev.read_at(disk_pos, &mut out[filled..filled + take])?;
            if n < take {
                out[filled + n..filled + take].fill(0);
            }
        }
        filled += take;
        idx += 1;
    }
    Ok(out)
}

/// Reads an arbitrary window from a binary `extent_blob`.
pub(crate) fn read_from_extent_blob(
    dev: &dyn VirtualBlockDevice,
    extent_blob: &[u8],
    total_size: u64,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let runs = decode_extents(extent_blob)?;
    read_from_runs(dev, &runs, total_size, offset, len)
}

/// Inspects file content by streaming coalesced extent runs in bounded chunks (<= 1 MiB)
/// so multi-GiB files never OOM. Skips full hashing when `total_size > skip_hash_above_bytes`.
pub(crate) fn inspect_runs_streaming(
    dev: &dyn VirtualBlockDevice,
    runs: &[(u64, u64, u64)],
    total_size: u64,
    ext: &str,
    skip_hash_above_bytes: Option<u64>,
) -> Result<ContentInspect, String> {
    if total_size == 0 || runs.is_empty() {
        let sha256 = if skip_hash_above_bytes.map(|l| total_size > l).unwrap_or(false) {
            "Pending".to_string()
        } else {
            hex::encode(Sha256::digest([]))
        };
        let blake3 = if sha256 == "Pending" {
            None
        } else {
            Some(blake3::hash(&[]).to_hex().to_string())
        };
        let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
            analyze_magic_header_impl(&[], ext);
        let (strings_preview, has_visible_strings) = extract_strings_4kb(&[]);
        let hex_preview = format_hex_4kb(&[]);
        return Ok(ContentInspect {
            sha256,
            blake3,
            header_hex_16,
            header_magic_desc,
            sig_mismatch,
            sig_mismatch_detail,
            strings_preview,
            hex_preview,
            has_visible_strings,
            searchable_text: String::new(),
            iocs: Vec::new(),
            exif_gps: None,
        });
    }

    let skip_full_hash = skip_hash_above_bytes
        .map(|limit| total_size > limit)
        .unwrap_or(false);
    let stream_limit = if skip_full_hash {
        (SEARCH_TEXT_BYTES_LIMIT as u64).min(total_size)
    } else {
        total_size
    };

    const IO_CHUNK: usize = 1024 * 1024;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut preview_sample =
        Vec::with_capacity(SEARCH_TEXT_BYTES_LIMIT.min(total_size as usize + 64));
    let mut buf = Vec::new();
    let mut cur_logical: u64 = 0;

    for &(r_log, r_disk, r_len) in runs {
        if cur_logical >= stream_limit {
            break;
        }
        if r_log > cur_logical {
            let mut gap_rem = (r_log - cur_logical).min(stream_limit - cur_logical);
            while gap_rem > 0 {
                let step = gap_rem.min(IO_CHUNK as u64) as usize;
                buf.resize(step, 0);
                buf[..step].fill(0);
                if !skip_full_hash {
                    sha.update(&buf[..step]);
                    b3.update(&buf[..step]);
                }
                if preview_sample.len() < SEARCH_TEXT_BYTES_LIMIT {
                    let take = (SEARCH_TEXT_BYTES_LIMIT - preview_sample.len()).min(step);
                    preview_sample.extend_from_slice(&buf[..take]);
                }
                cur_logical += step as u64;
                gap_rem -= step as u64;
            }
        }
        let r_end = r_log.saturating_add(r_len).min(stream_limit);
        while cur_logical < r_end {
            let step = (r_end - cur_logical).min(IO_CHUNK as u64) as usize;
            buf.resize(step, 0);
            if r_disk == SPARSE_EXTENT_DISK_OFFSET {
                buf[..step].fill(0);
            } else {
                let disk_off = r_disk.saturating_add(cur_logical - r_log);
                let n = dev.read_at(disk_off, &mut buf[..step])?;
                if n < step {
                    buf[n..step].fill(0);
                }
            }
            if !skip_full_hash {
                sha.update(&buf[..step]);
                b3.update(&buf[..step]);
            }
            if preview_sample.len() < SEARCH_TEXT_BYTES_LIMIT {
                let take = (SEARCH_TEXT_BYTES_LIMIT - preview_sample.len()).min(step);
                preview_sample.extend_from_slice(&buf[..take]);
            }
            cur_logical += step as u64;
        }
    }

    // Pad trailing zero bytes up to `stream_limit` if runs ended early
    if cur_logical < stream_limit {
        let mut rem = stream_limit - cur_logical;
        while rem > 0 {
            let step = rem.min(IO_CHUNK as u64) as usize;
            buf.resize(step, 0);
            buf[..step].fill(0);
            if !skip_full_hash {
                sha.update(&buf[..step]);
                b3.update(&buf[..step]);
            }
            if preview_sample.len() < SEARCH_TEXT_BYTES_LIMIT {
                let take = (SEARCH_TEXT_BYTES_LIMIT - preview_sample.len()).min(step);
                preview_sample.extend_from_slice(&buf[..take]);
            }
            rem -= step as u64;
        }
    }

    let (sha256, blake3) = if skip_full_hash {
        ("Pending".to_string(), None)
    } else {
        (
            hex::encode(sha.finalize()),
            Some(b3.finalize().to_hex().to_string()),
        )
    };

    Ok(inspect_preview_slice(&preview_sample, ext, sha256, blake3))
}

pub(crate) fn inspect_preview_slice(
    preview_sample: &[u8],
    ext: &str,
    sha256: String,
    blake3: Option<String>,
) -> ContentInspect {
    let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
        analyze_magic_header_impl(preview_sample, ext);
    let (strings_preview, has_visible_strings) = extract_strings_4kb(preview_sample);
    let hex_preview = format_hex_4kb(preview_sample);
    let searchable = extract_searchable_text(preview_sample);
    let iocs = extract_ioc_clues(&searchable);
    let exif_gps = extract_exif_gps_impl(preview_sample);

    ContentInspect {
        sha256,
        blake3,
        header_hex_16,
        header_magic_desc,
        sig_mismatch,
        sig_mismatch_detail,
        strings_preview,
        hex_preview,
        has_visible_strings,
        searchable_text: searchable,
        iocs,
        exif_gps,
    }
}
