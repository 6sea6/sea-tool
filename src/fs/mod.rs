//! Deep filesystem parsing and recovery subsystems.

pub mod embedded_ro;
pub mod exfat;
pub mod ext4;
pub mod fat_recovery;
pub mod lvm2;
pub mod ntfs_deep;
pub mod ntfs_stream;
pub mod zfs;

use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_strings_4kb, format_hex_4kb,
    SEARCH_TEXT_BYTES_LIMIT,
};
use crate::types::{
    decode_extents, ForensicFileEntry, IocClue, VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use chrono::{DateTime, Utc};
use exif::{In, Reader as ExifReader, Tag, Value as ExifValue};
use md5::Md5;
use serde::{Deserialize, Serialize};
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

/// 真实文件头魔数大类（对应 Autopsy "Sort Files by Type"）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MagicCategory {
    Document = 1,
    Image = 2,
    Archive = 3,
    Executable = 4,
    Database = 5,
    Text = 6,
    Other = 7,
}

impl MagicCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Image => "image",
            Self::Archive => "archive",
            Self::Executable => "executable",
            Self::Database => "database",
            Self::Text => "text",
            Self::Other => "other",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Document => "文档",
            Self::Image => "图片",
            Self::Archive => "压缩包",
            Self::Executable => "可执行程序",
            Self::Database => "数据库",
            Self::Text => "纯文本",
            Self::Other => "其他二进制",
        }
    }

    pub fn from_str_opt(s: &str) -> Result<Option<Self>, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "all" => Ok(None),
            "document" | "doc" | "docs" | "office" => Ok(Some(Self::Document)),
            "image" | "img" | "images" | "picture" => Ok(Some(Self::Image)),
            "archive" | "zip" | "compressed" => Ok(Some(Self::Archive)),
            "executable" | "exe" | "binary" | "bin" => Ok(Some(Self::Executable)),
            "database" | "db" | "sqlite" => Ok(Some(Self::Database)),
            "text" | "txt" | "plain" => Ok(Some(Self::Text)),
            "other" | "unknown" => Ok(Some(Self::Other)),
            other => Err(format!(
                "无效的 magic_type '{other}'：期望 all | document | image | archive | executable | database | text | other。"
            )),
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Document),
            2 => Some(Self::Image),
            3 => Some(Self::Archive),
            4 => Some(Self::Executable),
            5 => Some(Self::Database),
            6 => Some(Self::Text),
            7 => Some(Self::Other),
            _ => None,
        }
    }
}

/// 依据检测到的真实文件头描述（配合 OOXML 扩展名区分文档/压缩包与可见文本标记）归类真实文件大类。
/// 与 SQLite `magic_category_sql_cond` 保持 100% 语义一致。
pub fn classify_magic_category(
    header_magic_desc: &str,
    extension: &str,
    has_visible_strings: bool,
) -> MagicCategory {
    let ext = extension.trim().trim_start_matches('.').to_ascii_lowercase();
    if header_magic_desc.contains("图像") || header_magic_desc.contains("位图") {
        MagicCategory::Image
    } else if header_magic_desc.contains("OLE2")
        || header_magic_desc.contains("PDF")
        || (header_magic_desc.contains("OOXML")
            && matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp"))
    {
        MagicCategory::Document
    } else if header_magic_desc.contains("压缩") || header_magic_desc.contains("OOXML") {
        MagicCategory::Archive
    } else if header_magic_desc.contains("可执行") {
        MagicCategory::Executable
    } else if header_magic_desc.contains("SQLite") {
        MagicCategory::Database
    } else if has_visible_strings
        && (header_magic_desc.is_empty() || header_magic_desc.starts_with("未命中"))
    {
        MagicCategory::Text
    } else if header_magic_desc.starts_with("待按需解析") {
        match ext.as_str() {
            "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "ico" | "tif" | "tiff"
            | "heic" | "svg" => MagicCategory::Image,
            "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "rtf" | "odt"
            | "ods" | "odp" | "wps" => MagicCategory::Document,
            "zip" | "rar" | "7z" | "gz" | "tar" | "bz2" | "xz" | "cab" | "iso" => {
                MagicCategory::Archive
            }
            "exe" | "dll" | "sys" | "msi" | "scr" | "com" | "elf" | "so" | "bat" | "cmd" => {
                MagicCategory::Executable
            }
            "db" | "sqlite" | "sqlite3" | "mdb" | "accdb" | "edb" | "evtx" => {
                MagicCategory::Database
            }
            "txt" | "log" | "csv" | "json" | "xml" | "ini" | "cfg" | "conf" | "md"
            | "html" | "htm" | "js" | "ts" | "py" | "ps1" | "reg" | "sh" | "yml"
            | "yaml" => MagicCategory::Text,
            _ => MagicCategory::Other,
        }
    } else {
        MagicCategory::Other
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
        MagicKind::Gif if !matches!(e.as_str(), "gif" | "bin" | "") => {
            Some(format!("文件头为 GIF 图像 (GIF87a/89a)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Bmp if !matches!(e.as_str(), "bmp" | "dib" | "bin" | "") => {
            Some(format!("文件头为 BMP 位图 (42 4D)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Rar if !matches!(e.as_str(), "rar" | "cbr" | "bin" | "") => {
            Some(format!("文件头为 RAR 压缩包 (Rar!)，与扩展名 .{e} 不符！"))
        }
        MagicKind::SevenZip if !matches!(e.as_str(), "7z" | "cb7" | "bin" | "") => {
            Some(format!("文件头为 7z 压缩包 (37 7A BC AF)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Gzip if !matches!(e.as_str(), "gz" | "gzip" | "tgz" | "svgz" | "bin" | "") => {
            Some(format!("文件头为 GZIP 压缩流 (1F 8B 08)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Elf if !matches!(e.as_str(), "elf" | "so" | "bin" | "") => {
            Some(format!("文件头为 Linux ELF 可执行程序 (7F 45 4C 46)，与扩展名 .{e} 不符！"))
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
                "bmp" if kind != MagicKind::Bmp => Some("BMP 扩展名与实际文件头不符"),
                "pdf" if kind != MagicKind::Pdf => Some("PDF 扩展名与实际文件头不符"),
                "rar" if kind != MagicKind::Rar => Some("RAR 扩展名与实际文件头不符"),
                "7z" if kind != MagicKind::SevenZip => Some("7z 扩展名与实际文件头不符"),
                "gz" | "tgz" if kind != MagicKind::Gzip => Some("GZIP 扩展名与实际文件头不符"),
                "elf" if kind != MagicKind::Elf => Some("ELF 扩展名与实际文件头不符"),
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
    pub(crate) md5: Option<String>,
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
            return Err(format!("文件在偏移 {cur_logical} 处缺少区段映射"));
        }
        let in_run = cur_logical - r_log;
        let avail = (r_len - in_run) as usize;
        let take = avail.min(want - filled);
        if r_disk != SPARSE_EXTENT_DISK_OFFSET {
            let disk_pos = r_disk.saturating_add(in_run);
            dev.read_exact_at(disk_pos, &mut out[filled..filled + take])?;
        }
        filled += take;
        idx += 1;
    }
    if filled < want {
        return Err(format!("文件在偏移 {} 处缺少区段映射", offset + filled as u64));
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

/// Returns true for standard read-only OS boilerplate directories (headers, locales, docs,
/// kernel modules, WinSxS) where bulk ingest can store a compact 4 KiB head preview instead of
/// 256 KiB of searchable text while keeping the full file readable on demand via `read_file_window`.
pub(crate) fn is_os_boilerplate_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    if norm == "/usr/lib/os-release" || norm.ends_with("/usr/lib/os-release") {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "/usr/include/",
        "/usr/src/",
        "/usr/share/",
        "/usr/lib/",
        "/lib/modules/",
        "/lib/firmware/",
        "/windows/winsxs/",
        "/windows/servicing/",
        "/windows/installer/",
        "/windows/assembly/",
        "/windows/system32/catroot",
        "/windows/syswow64/",
    ];
    PREFIXES
        .iter()
        .any(|p| norm.starts_with(p) || norm.contains(p))
}

/// Fast-mount placeholder inspection used in `L1FastStructure` (`skip_hash_above_bytes == Some(0)`)
/// so large multi-partition volumes do not read file payloads into RAM during structure indexing.
pub(crate) fn metadata_only_inspect(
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

/// Inspects file content by streaming coalesced extent runs in bounded chunks (<= 1 MiB)
/// so multi-GiB files never OOM. Skips full hashing when `total_size > skip_hash_above_bytes`.
pub(crate) fn inspect_runs_streaming(
    dev: &dyn VirtualBlockDevice,
    runs: &[(u64, u64, u64)],
    total_size: u64,
    ext: &str,
    skip_hash_above_bytes: Option<u64>,
) -> Result<ContentInspect, String> {
    let gen_hex = skip_hash_above_bytes.is_none();
    inspect_runs_streaming_inner(
        dev,
        runs,
        total_size,
        ext,
        skip_hash_above_bytes,
        SEARCH_TEXT_BYTES_LIMIT,
        SEARCH_TEXT_BYTES_LIMIT,
        gen_hex,
    )
}

/// Path-aware variant of `inspect_runs_streaming` that keeps bulk ingest fast and compact for
/// standard read-only OS boilerplate files while preserving full 256 KiB extraction for user,
/// config, `/etc`, `/var`, `/home`, `/root`, `/users`, and deleted artifacts.
pub(crate) fn inspect_runs_streaming_for_path(
    dev: &dyn VirtualBlockDevice,
    runs: &[(u64, u64, u64)],
    total_size: u64,
    ext: &str,
    path: &str,
    is_deleted: bool,
    skip_hash_above_bytes: Option<u64>,
) -> Result<ContentInspect, String> {
    let gen_hex = skip_hash_above_bytes.is_none();
    let is_boilerplate = skip_hash_above_bytes.is_some() && !is_deleted && is_os_boilerplate_path(path);
    let sample_cap = if is_boilerplate { 4_096 } else { SEARCH_TEXT_BYTES_LIMIT };
    let text_cap = if is_boilerplate { 1_024 } else { SEARCH_TEXT_BYTES_LIMIT };
    inspect_runs_streaming_inner(
        dev,
        runs,
        total_size,
        ext,
        skip_hash_above_bytes,
        sample_cap,
        text_cap,
        gen_hex,
    )
}

fn inspect_runs_streaming_inner(
    dev: &dyn VirtualBlockDevice,
    runs: &[(u64, u64, u64)],
    total_size: u64,
    ext: &str,
    skip_hash_above_bytes: Option<u64>,
    sample_cap: usize,
    searchable_cap: usize,
    generate_hex_preview: bool,
) -> Result<ContentInspect, String> {
    if total_size == 0 {
        let sha256 = if skip_hash_above_bytes.map(|l| total_size > l).unwrap_or(false) {
            "Pending".to_string()
        } else {
            hex::encode(Sha256::digest([]))
        };
        let md5 = if sha256 == "Pending" {
            None
        } else {
            Some(hex::encode(Md5::digest([])))
        };
        let blake3 = if sha256 == "Pending" {
            None
        } else {
            Some(blake3::hash(&[]).to_hex().to_string())
        };
        let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
            analyze_magic_header_impl(&[], ext);
        let (strings_preview, has_visible_strings) = extract_strings_4kb(&[]);
        let hex_preview = if generate_hex_preview {
            format_hex_4kb(&[])
        } else {
            String::new()
        };
        return Ok(ContentInspect {
            sha256,
            md5,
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
    let sample_cap = sample_cap.max(4_096);
    let stream_limit = if skip_full_hash {
        (sample_cap as u64).min(total_size)
    } else {
        total_size
    };

    const IO_CHUNK: usize = 1024 * 1024;
    let mut sha = Sha256::new();
    let mut md5_h = Md5::new();
    let mut b3 = blake3::Hasher::new();
    let mut preview_sample = Vec::with_capacity(sample_cap.min(total_size as usize + 64));
    let mut buf = Vec::new();
    let mut cur_logical: u64 = 0;

    for &(r_log, r_disk, r_len) in runs {
        if cur_logical >= stream_limit {
            break;
        }
        if r_log > cur_logical {
            return Err(format!("文件在偏移 {cur_logical} 处缺少区段映射"));
        }
        let r_end = r_log.saturating_add(r_len).min(stream_limit);
        while cur_logical < r_end {
            let step = (r_end - cur_logical).min(IO_CHUNK as u64) as usize;
            buf.resize(step, 0);
            if r_disk == SPARSE_EXTENT_DISK_OFFSET {
                buf[..step].fill(0);
            } else {
                let disk_off = r_disk.saturating_add(cur_logical - r_log);
                dev.read_exact_at(disk_off, &mut buf[..step])?;
            }
            if !skip_full_hash {
                sha.update(&buf[..step]);
                md5_h.update(&buf[..step]);
                b3.update(&buf[..step]);
            }
            if preview_sample.len() < sample_cap {
                let take = (sample_cap - preview_sample.len()).min(step);
                preview_sample.extend_from_slice(&buf[..take]);
            }
            cur_logical += step as u64;
        }
    }

    if cur_logical < stream_limit {
        return Err(format!("文件在偏移 {cur_logical} 处缺少区段映射"));
    }

    let (sha256, md5, blake3) = if skip_full_hash {
        ("Pending".to_string(), None, None)
    } else {
        (
            hex::encode(sha.finalize()),
            Some(hex::encode(md5_h.finalize())),
            Some(b3.finalize().to_hex().to_string()),
        )
    };

    Ok(inspect_preview_slice_with_options(
        &preview_sample,
        ext,
        sha256,
        md5,
        blake3,
        searchable_cap,
        generate_hex_preview,
    ))
}

/// Computes single-file MD5 on-demand from `extent_blob` (bounded to <= 64 MiB) as a fallback
/// for legacy `case_index.db` rows indexed before the `md5` column was added.
pub fn compute_entry_md5_streaming(
    dev: &dyn VirtualBlockDevice,
    entry: &ForensicFileEntry,
) -> Option<String> {
    if let Some(ref existing) = entry.md5 {
        if !existing.is_empty() {
            return Some(existing.clone());
        }
    }
    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return None;
    }
    if entry.size == 0 {
        return Some(hex::encode(Md5::digest([])));
    }
    if entry.size > 64 * 1024 * 1024 || entry.extent_blob.is_empty() {
        return None;
    }
    let runs = decode_extents(&entry.extent_blob).ok()?;
    let mut md5_h = Md5::new();
    let mut buf = Vec::new();
    let mut cur = 0u64;
    for &(r_log, r_disk, r_len) in &runs {
        if cur >= entry.size || r_log > cur {
            break;
        }
        let r_end = r_log.saturating_add(r_len).min(entry.size);
        while cur < r_end {
            let step = (r_end - cur).min(256 * 1024) as usize;
            buf.resize(step, 0);
            if r_disk == SPARSE_EXTENT_DISK_OFFSET {
                buf[..step].fill(0);
            } else {
                dev.read_exact_at(r_disk.saturating_add(cur - r_log), &mut buf[..step]).ok()?;
            }
            md5_h.update(&buf[..step]);
            cur += step as u64;
        }
    }
    if cur == entry.size {
        Some(hex::encode(md5_h.finalize()))
    } else {
        None
    }
}

#[allow(dead_code)]
pub(crate) fn inspect_preview_slice(
    preview_sample: &[u8],
    ext: &str,
    sha256: String,
    md5: Option<String>,
    blake3: Option<String>,
) -> ContentInspect {
    inspect_preview_slice_with_options(
        preview_sample,
        ext,
        sha256,
        md5,
        blake3,
        SEARCH_TEXT_BYTES_LIMIT,
        true,
    )
}

fn inspect_preview_slice_with_options(
    preview_sample: &[u8],
    ext: &str,
    sha256: String,
    md5: Option<String>,
    blake3: Option<String>,
    searchable_cap: usize,
    generate_hex_preview: bool,
) -> ContentInspect {
    let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
        analyze_magic_header_impl(preview_sample, ext);
    let (strings_preview, has_visible_strings) = extract_strings_4kb(preview_sample);
    let hex_preview = if generate_hex_preview {
        format_hex_4kb(preview_sample)
    } else {
        String::new()
    };
    let mut searchable = extract_searchable_text(preview_sample);
    if searchable.len() > searchable_cap {
        let mut end = searchable_cap;
        while end > 0 && !searchable.is_char_boundary(end) {
            end -= 1;
        }
        searchable.truncate(end);
    }
    let iocs = extract_ioc_clues(&searchable);
    let exif_gps = extract_exif_gps_impl(preview_sample);

    ContentInspect {
        sha256,
        md5,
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

/// Populates missing magic header, signature mismatch, EXIF GPS, and cryptographic hashes
/// on demand for a file entry that was fast-mounted in metadata-only mode.
pub fn inspect_entry_on_demand(dev: &dyn VirtualBlockDevice, entry: &mut ForensicFileEntry) {
    if entry.recoverability_state == "IndexSlack" {
        return;
    }
    if entry.size == 0 {
        if entry.sha256.is_empty() || entry.sha256 == "Pending" {
            entry.sha256 = hex::encode(Sha256::digest([]));
        }
        if entry.md5.is_none() {
            entry.md5 = Some(hex::encode(Md5::digest([])));
        }
        if entry.blake3.is_none() {
            entry.blake3 = Some(blake3::hash(&[]).to_hex().to_string());
        }
        if entry.header_hex_16.is_empty() {
            let (hex16, magic_desc, mismatch, mismatch_detail) =
                analyze_magic_header_impl(&[], &entry.extension);
            entry.header_hex_16 = hex16;
            entry.header_magic_desc = magic_desc;
            entry.sig_mismatch = mismatch;
            entry.sig_mismatch_detail = mismatch_detail;
            entry.status_label = format_status_label(
                entry.is_deleted,
                entry.is_hidden,
                entry.is_ads,
                entry.sig_mismatch,
            );
        }
        return;
    }
    if entry.extent_blob.is_empty() {
        return;
    }
    let Ok(runs) = decode_extents(&entry.extent_blob) else {
        return;
    };

    if entry.header_hex_16.is_empty() {
        let runs_cov = runs
            .last()
            .map(|r| r.0.saturating_add(r.2))
            .unwrap_or(0)
            .min(entry.size);
        let head_len = runs_cov.min(64 * 1024) as usize;
        if head_len > 0 {
            if let Ok(head) = read_from_runs(dev, &runs, runs_cov, 0, head_len) {
                let (hex16, magic_desc, mismatch, mismatch_detail) =
                    analyze_magic_header_impl(&head, &entry.extension);
                entry.header_hex_16 = hex16;
                entry.header_magic_desc = magic_desc;
                entry.sig_mismatch = mismatch;
                entry.sig_mismatch_detail = mismatch_detail;
                if entry.exif_gps.is_none() {
                    entry.exif_gps = extract_exif_gps_impl(&head);
                }
                entry.status_label = format_status_label(
                    entry.is_deleted,
                    entry.is_hidden,
                    entry.is_ads,
                    entry.sig_mismatch,
                );
            }
        }
    }

    if (entry.sha256 == "Pending" || entry.md5.is_none() || entry.blake3.is_none())
        && entry.size <= 64 * 1024 * 1024
    {
        const ON_DEMAND_CHUNK: usize = 256 * 1024;
        let mut sha = Sha256::new();
        let mut md5_h = Md5::new();
        let mut b3 = blake3::Hasher::new();
        let mut buf = Vec::new();
        let mut cur = 0u64;
        let mut ok = true;
        for &(r_log, r_disk, r_len) in &runs {
            if cur >= entry.size || r_log > cur {
                break;
            }
            let r_end = r_log.saturating_add(r_len).min(entry.size);
            while cur < r_end {
                let step = (r_end - cur).min(ON_DEMAND_CHUNK as u64) as usize;
                buf.resize(step, 0);
                if r_disk == SPARSE_EXTENT_DISK_OFFSET {
                    buf[..step].fill(0);
                } else if dev
                    .read_exact_at(r_disk.saturating_add(cur - r_log), &mut buf[..step])
                    .is_err()
                {
                    ok = false;
                    break;
                }
                sha.update(&buf[..step]);
                md5_h.update(&buf[..step]);
                b3.update(&buf[..step]);
                cur += step as u64;
            }
            if !ok {
                break;
            }
        }
        if ok && cur == entry.size {
            entry.sha256 = hex::encode(sha.finalize());
            entry.md5 = Some(hex::encode(md5_h.finalize()));
            entry.blake3 = Some(b3.finalize().to_hex().to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{analyze_magic_header_impl, classify_magic_category, MagicCategory};

    #[test]
    fn magic_mismatch_checks_all_extended_binary_signatures() {
        assert!(analyze_magic_header_impl(b"Rar!\x1A\x07\x01\x00", "txt").2);
        assert!(!analyze_magic_header_impl(b"Rar!\x1A\x07\x01\x00", "rar").2);
        assert!(analyze_magic_header_impl(b"7z\xBC\xAF\x27\x1C\x00\x04", "jpg").2);
        assert!(analyze_magic_header_impl(b"\x1F\x8B\x08\x00\x00\x00\x00\x00", "pdf").2);
        assert!(analyze_magic_header_impl(b"\x7FELF\x02\x01\x01\x00", "jpg").2);
        assert!(!analyze_magic_header_impl(b"\x7FELF\x02\x01\x01\x00", "").2);
        assert!(analyze_magic_header_impl(b"GIF89a\x01\x00\x01\x00", "png").2);
        assert!(analyze_magic_header_impl(b"BM\x36\x00\x00\x00\x00\x00", "jpg").2);
        assert!(analyze_magic_header_impl(b"plain text data", "rar").2);
        assert!(analyze_magic_header_impl(b"plain text data", "7z").2);
        assert!(analyze_magic_header_impl(b"plain text data", "gz").2);
        assert!(analyze_magic_header_impl(b"plain text data", "bmp").2);
    }

    #[test]
    fn fast_mount_placeholder_classifies_magic_category_by_extension() {
        assert_eq!(
            classify_magic_category("待按需解析 (.jpg)", "jpg", false),
            MagicCategory::Image
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.pdf)", "pdf", false),
            MagicCategory::Document
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.zip)", "zip", false),
            MagicCategory::Archive
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.exe)", "exe", false),
            MagicCategory::Executable
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.evtx)", "evtx", false),
            MagicCategory::Database
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.ps1)", "ps1", false),
            MagicCategory::Text
        );
        assert_eq!(
            classify_magic_category("待按需解析 (.lnk)", "lnk", false),
            MagicCategory::Other
        );
    }
}
