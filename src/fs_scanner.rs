//! 文件系统遍历与恢复引擎：
//! 封装可选 TSK (`fls`) 探测与纯 Rust NTFS / FAT12 / FAT16 / FAT32 只读解析引擎，
//! 支持已删除文件恢复、隐藏属性识别、NTFS ADS 流检出、16 字节魔数伪装检测、
//! JPEG EXIF GPS 提取以及只读隔离导出副本。

use crate::audit_logger::{append_log, AuditStatus};
use crate::case_store::ExportRecord;
use crate::sector_probe::{ImageStream, PartitionSlice, SECTOR_SIZE};
use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_strings_4kb, format_hex_4kb,
    SEARCH_TEXT_BYTES_LIMIT,
};
use crate::types::{BpbMetrics, EvidenceTag, ForensicFileEntry};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use encoding_rs::GB18030;
use exif::{In, Reader as ExifReader, Tag, Value as ExifValue};
use ntfs::structured_values::{NtfsFileAttributeFlags, NtfsFileNamespace};
use ntfs::{Ntfs, NtfsAttributeType, NtfsFileFlags};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::process::Command;

pub fn probe_tsk_status() -> String {
    if let Ok(out) = Command::new("fls").arg("-V").output() {
        if out.status.success() {
            let ver = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = ver.lines().next() {
                return format!("TSK 可用 ({})", first.trim());
            }
            return "TSK fls 可用".to_string();
        }
    }
    "内置纯 Rust 扇区/MFT/FAT 解析器 (TSK 兼容模式)".to_string()
}

fn ntfs_time_to_utc(nt_ticks: u64) -> String {
    if nt_ticks == 0 {
        return "-".to_string();
    }
    // 1601-01-01 到 1970-01-01 相差 11,644,473,600 秒
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_secs = (nt_ticks / 10_000_000) as i64;
    let unix_secs = total_secs - EPOCH_DIFF_SECS;
    if let Some(dt) = DateTime::<Utc>::from_timestamp(unix_secs, 0) {
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        "-".to_string()
    }
}

fn fat_dos_datetime_to_str(date: u16, time: u16) -> String {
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
    let Some(dt) = NaiveDateTime::parse_from_str(
        &format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            d.format("%Y"),
            month,
            day,
            hour.min(23),
            min.min(59),
            sec.min(59)
        ),
        "%Y-%m-%d %H:%M:%S",
    )
    .ok() else {
        return format!("{year:04}-{month:02}-{day:02} 00:00:00");
    };
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MagicKind {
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
    fn desc(self) -> &'static str {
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

fn detect_magic_kind(bytes: &[u8]) -> MagicKind {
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

/// 比对文件起始 16 字节魔数与文件扩展名，检出后缀伪装（例如 OLE2 文档伪装为 .jpg）
pub fn analyze_magic_header(bytes: &[u8], ext: &str) -> (String, String, bool, String) {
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
        MagicKind::Ole2 if !matches!(e.as_str(), "doc" | "xls" | "ppt" | "msg" | "msi" | "ole" | "bin" | "") => {
            Some(format!("文件头为 OLE2 复合文档 (D0 CF 11 E0)，但扩展名为 .{e}，存在典型后缀伪装藏匿！"))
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
            Some(format!("文件头为 ZIP/OOXML 容器 (50 4B 03 04)，与扩展名 .{e} 不符！"))
        }
        MagicKind::PeExecutable if !matches!(e.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx" | "bin" | "") => {
            Some(format!("文件头为 Windows PE 可执行程序 (4D 5A)，与扩展名 .{e} 不符！"))
        }
        MagicKind::Sqlite if !matches!(e.as_str(), "sqlite" | "sqlite3" | "db" | "db3" | "bin" | "") => {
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
                "exe" | "dll" if kind != MagicKind::PeExecutable => Some("PE 可执行扩展名与实际文件头不符"),
                "doc" | "xls" | "ppt" if kind != MagicKind::Ole2 => Some("OLE2 扩展名与实际文件头不符"),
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

/// 从图像 EXIF 中提取 GPS 经纬度坐标
pub fn extract_exif_gps(bytes: &[u8]) -> Option<String> {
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
    Some(format!(
        "{lat_dec:.6}, {lon_dec:.6} ({lat_dms}, {lon_dms})"
    ))
}

fn split_ext_and_parent(full_path: &str) -> (String, String, String) {
    // 兼容 NTFS ADS 流路径 `<parent>/<file>:<stream>`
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

fn format_status_label(is_deleted: bool, is_hidden: bool, is_ads: bool, sig_mismatch: bool) -> String {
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

struct ContentInspect {
    sha256: String,
    header_hex_16: String,
    header_magic_desc: String,
    sig_mismatch: bool,
    sig_mismatch_detail: String,
    strings_preview: String,
    hex_preview: String,
    has_visible_strings: bool,
    searchable_text: String,
    iocs: Vec<crate::types::IocClue>,
    exif_gps: Option<String>,
}

fn inspect_file_reader<R: Read>(
    reader: &mut R,
    expected_size: u64,
    ext: &str,
) -> Result<ContentInspect, String> {
    let mut sha = Sha256::new();
    let mut preview_sample = Vec::with_capacity(SEARCH_TEXT_BYTES_LIMIT.min(expected_size as usize + 64));
    let mut buf = [0u8; 65536];
    let mut remaining = expected_size;
    loop {
        let max_to_read = if expected_size == 0 {
            0
        } else {
            buf.len().min(remaining as usize)
        };
        if max_to_read == 0 {
            break;
        }
        let n = reader
            .read(&mut buf[..max_to_read])
            .map_err(|e| format!("读取文件数据流失败: {e}"))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        if preview_sample.len() < SEARCH_TEXT_BYTES_LIMIT {
            let take = (SEARCH_TEXT_BYTES_LIMIT - preview_sample.len()).min(n);
            preview_sample.extend_from_slice(&buf[..take]);
        }
        remaining -= n as u64;
    }

    let sha256 = hex::encode(sha.finalize());
    let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
        analyze_magic_header(&preview_sample, ext);
    let (strings_preview, has_visible_strings) = extract_strings_4kb(&preview_sample);
    let hex_preview = format_hex_4kb(&preview_sample);
    let searchable = extract_searchable_text(&preview_sample);
    let iocs = extract_ioc_clues(&searchable);
    let exif_gps = extract_exif_gps(&preview_sample);

    Ok(ContentInspect {
        sha256,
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
    })
}

/// 扫描指定激活引导扇区下的文件系统，返回结构化取证文件条目列表。
pub fn scan_filesystem(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
) -> Result<Vec<ForensicFileEntry>, String> {
    if bpb.fs_kind == "NTFS" {
        scan_ntfs_volume(stream, bpb)
    } else {
        scan_fat_volume(stream, bpb)
    }
}

#[derive(Debug, Clone)]
struct MftNode {
    parent_rec: u64,
    name: String,
}

fn namespace_rank(ns: NtfsFileNamespace) -> u8 {
    match ns {
        NtfsFileNamespace::Win32 => 4,
        NtfsFileNamespace::Win32AndDos => 3,
        NtfsFileNamespace::Posix => 2,
        NtfsFileNamespace::Dos => 1,
    }
}

fn scan_ntfs_volume(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
) -> Result<Vec<ForensicFileEntry>, String> {
    let base_byte = bpb.dbr_sector * SECTOR_SIZE;
    let part_bytes = bpb
        .total_sectors
        .saturating_mul(bpb.bytes_per_sector as u64)
        .max(stream.logical_size().saturating_sub(base_byte));
    let mut slice = PartitionSlice::new(stream, base_byte, part_bytes);
    let ntfs = Ntfs::new(&mut slice)
        .map_err(|e| format!("挂载 NTFS 分区失败 (DBR #{}): {e}", bpb.dbr_sector))?;

    let rec_size = ntfs.file_record_size() as u64;
    let mft_rec0 = ntfs
        .file(&mut slice, 0)
        .map_err(|e| format!("读取 NTFS $MFT 主记录失败: {e}"))?;
    let mut mft_data_len = rec_size * 128;
    {
        let mut iter = mft_rec0.attributes();
        while let Some(Ok(item)) = iter.next(&mut slice) {
            if let Ok(attr) = item.to_attribute() {
                if matches!(attr.ty(), Ok(NtfsAttributeType::Data)) && attr.name_length() == 0 {
                    mft_data_len = attr.value_length();
                    break;
                }
            }
        }
    }
    let total_records = (mft_data_len / rec_size.max(1)).min(65_536);

    // 第一遍遍历：收集所有 MFT 记录的父节点、最优长文件名（Win32 优先于 DOS 8.3）
    let mut tree: HashMap<u64, MftNode> = HashMap::new();
    for rec_num in 0..total_records {
        let Ok(file) = ntfs.file(&mut slice, rec_num) else {
            continue;
        };
        let mut best: Option<(u8, u64, String)> = None;

        let mut iter = file.attributes();
        while let Some(Ok(item)) = iter.next(&mut slice) {
            let Ok(attr) = item.to_attribute() else {
                continue;
            };
            if matches!(attr.ty(), Ok(NtfsAttributeType::FileName)) {
                if let Ok(fn_val) =
                    attr.structured_value::<_, ntfs::structured_values::NtfsFileName>(&mut slice)
                {
                    let rank = namespace_rank(fn_val.namespace());
                    let name = fn_val.name().to_string_lossy();
                    let parent_rec = fn_val.parent_directory_reference().file_record_number();
                    if best.as_ref().map(|b| rank > b.0).unwrap_or(true) {
                        best = Some((rank, parent_rec, name));
                    }
                }
            }
        }
        if let Some((_, parent_rec, name)) = best {
            tree.insert(
                rec_num,
                MftNode {
                    parent_rec,
                    name,
                },
            );
        }
    }

    let build_full_path = |rec_num: u64| -> Option<String> {
        let node = tree.get(&rec_num)?;
        if rec_num == 5 {
            return Some("/".to_string());
        }
        let mut segs = vec![node.name.clone()];
        let mut cur = node.parent_rec;
        let mut seen = HashSet::new();
        seen.insert(rec_num);
        for _ in 0..64 {
            if cur == 5 {
                break;
            }
            if !seen.insert(cur) {
                break;
            }
            if let Some(p) = tree.get(&cur) {
                if p.name == "$Extend" {
                    return None;
                }
                segs.push(p.name.clone());
                cur = p.parent_rec;
            } else {
                segs.push(format!("[未链接目录_MFT#{cur}]"));
                break;
            }
        }
        segs.reverse();
        Some(format!("/{}", segs.join("/")))
    };

    let mut entries = Vec::new();
    let mut next_id = 1usize;

    // 第二遍遍历：解析属性、时间、隐藏标志、已删除记录与全部 $DATA / ADS 备用数据流
    for rec_num in 0..total_records {
        // 跳过 NTFS 内核元数据记录 0..=4 与 6..=15（保留 5 号根目录检查其潜在 ADS 流）
        if rec_num < 16 && rec_num != 5 {
            continue;
        }
        let Some(base_path) = build_full_path(rec_num) else {
            continue;
        };
        let Ok(file) = ntfs.file(&mut slice, rec_num) else {
            continue;
        };
        let is_deleted = !file.flags().contains(NtfsFileFlags::IN_USE);
        let is_dir = file.is_directory();
        if base_path.starts_with("/$Extend") || base_path == "/$RmMetadata" {
            continue;
        }

        let (mtime_utc, atime_utc, ctime_utc, is_hidden) = match file.info() {
            Ok(info) => (
                ntfs_time_to_utc(info.modification_time().nt_timestamp()),
                ntfs_time_to_utc(info.access_time().nt_timestamp()),
                ntfs_time_to_utc(info.creation_time().nt_timestamp()),
                info.file_attributes()
                    .contains(NtfsFileAttributeFlags::HIDDEN),
            ),
            Err(_) => ("-".into(), "-".into(), "-".into(), false),
        };

        // 先收集所有 $DATA 流元数据，释放迭代器后再逐流读取字节内容
        let mut data_streams: Vec<(String, u16, u64, bool)> = Vec::new();
        {
            let mut iter = file.attributes();
            while let Some(Ok(item)) = iter.next(&mut slice) {
                let Ok(attr) = item.to_attribute() else {
                    continue;
                };
                if matches!(attr.ty(), Ok(NtfsAttributeType::Data)) {
                    let sname = attr
                        .name()
                        .map(|n| n.to_string_lossy())
                        .unwrap_or_default();
                    data_streams.push((
                        sname,
                        attr.instance(),
                        attr.value_length(),
                        attr.is_resident(),
                    ));
                }
            }
        }

        // 目录仅保留命名 ADS 流；普通文件保留无名主数据流 + 所有命名 ADS 流
        if is_dir {
            data_streams.retain(|(sname, _, _, _)| !sname.is_empty());
        } else if data_streams.is_empty() && !is_deleted {
            continue;
        }

        for (sname, instance_id, val_len, is_resident) in data_streams {
            if matches!(sname.as_str(), "$Bad" | "$J" | "$Max" | "$SDS" | "$ObjId") {
                continue;
            }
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

            // 查找对应实例 ID 的 $DATA 属性并读取字节流与物理扇区定位
            let mut stream_pos_byte: Option<u64> = None;
            let inspect_res = {
                let target_file = ntfs.file(&mut slice, rec_num).ok();
                let mut found_inspect: Option<Result<ContentInspect, String>> = None;
                if let Some(tf) = target_file {
                    let mut raw_iter = tf.attributes();
                    while let Some(Ok(item)) = raw_iter.next(&mut slice) {
                        if let Ok(attr) = item.to_attribute() {
                            if matches!(attr.ty(), Ok(NtfsAttributeType::Data))
                                && attr.instance() == instance_id
                            {
                                let matched_resident = attr.is_resident();
                                let matched_attr_pos = attr.position().value().map(|v| v.get());
                                if let Ok(val) = attr.value(&mut slice) {
                                    stream_pos_byte = val
                                        .data_position()
                                        .value()
                                        .map(|p| p.get())
                                        .or(matched_attr_pos);
                                    let mut attached = val.attach(&mut slice);
                                    found_inspect = Some(inspect_file_reader(
                                        &mut attached,
                                        val_len,
                                        &extension,
                                    ));
                                } else if matched_resident {
                                    stream_pos_byte = matched_attr_pos;
                                }
                                break;
                            }
                        }
                    }
                }
                found_inspect.unwrap_or_else(|| {
                    Ok(ContentInspect {
                        sha256: hex::encode(Sha256::digest([])),
                        header_hex_16: "(无数据流)".to_string(),
                        header_magic_desc: "未读取到数据流".to_string(),
                        sig_mismatch: false,
                        sig_mismatch_detail: String::new(),
                        strings_preview: "(未读取到文件数据流)".to_string(),
                        hex_preview: String::new(),
                        has_visible_strings: false,
                        searchable_text: String::new(),
                        iocs: Vec::new(),
                        exif_gps: None,
                    })
                })
            }?;

            let phys_sector = stream_pos_byte
                .or_else(|| file.position().value().map(|p| p.get()))
                .map(|off| bpb.dbr_sector + off / SECTOR_SIZE);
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

            let recoverability_note = if is_deleted {
                if val_len == 0 || !inspect_res.header_hex_16.is_empty() {
                    format!("NTFS MFT 记录 #{rec_num} 虽标记未分配（IN_USE=0），但其数据流（{val_len} B）仍可只读提取恢复。")
                } else {
                    format!("NTFS MFT 记录 #{rec_num} 已删除，数据区可能部分被覆盖。")
                }
            } else {
                String::new()
            };

            let status_label =
                format_status_label(is_deleted, is_hidden, is_ads, inspect_res.sig_mismatch);

            entries.push(ForensicFileEntry {
                id: next_id,
                path: full_path,
                parent_dir,
                name,
                extension,
                size: val_len,
                mtime_utc: mtime_utc.clone(),
                atime_utc: atime_utc.clone(),
                ctime_utc: ctime_utc.clone(),
                status_label,
                is_deleted,
                is_hidden,
                is_ads,
                sig_mismatch: inspect_res.sig_mismatch,
                sig_mismatch_detail: inspect_res.sig_mismatch_detail,
                recoverability_note,
                physical_location,
                header_hex_16: inspect_res.header_hex_16,
                header_magic_desc: inspect_res.header_magic_desc,
                sha256: inspect_res.sha256,
                strings_preview: inspect_res.strings_preview,
                hex_preview: inspect_res.hex_preview,
                has_visible_strings: inspect_res.has_visible_strings,
                searchable_text: inspect_res.searchable_text,
                iocs: inspect_res.iocs,
                exif_gps: inspect_res.exif_gps,
                tag: EvidenceTag::None,
                fs_kind: "NTFS".to_string(),
                part_start_sector: bpb.dbr_sector,
                mft_record_num: Some(rec_num),
                ads_stream_name: if sname.is_empty() { None } else { Some(sname) },
                first_cluster: None,
                first_sector: phys_sector,
                ..Default::default()
            });
            next_id += 1;
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    for (idx, item) in entries.iter_mut().enumerate() {
        item.id = idx + 1;
    }
    Ok(entries)
}

fn read_fat_table(stream: &dyn ImageStream, bpb: &BpbMetrics) -> Result<Vec<u8>, String> {
    let fat1_sec = bpb
        .fat1_sector
        .ok_or_else(|| "缺少 FAT1 起始扇区参数。".to_string())?;
    let fat_bytes = (bpb.sectors_per_fat as usize).saturating_mul(bpb.bytes_per_sector as usize);
    let mut buf = vec![0u8; fat_bytes.min(64 * 1024 * 1024)];
    let n = stream
        .read_at(fat1_sec * SECTOR_SIZE, &mut buf)
        .map_err(|e| format!("读取 FAT1 分配表失败: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

fn fat_next_cluster(fat: &[u8], fs_kind: &str, cluster: u32) -> Option<u32> {
    match fs_kind {
        "FAT12" => {
            let off = (cluster as usize * 3) / 2;
            if off + 1 >= fat.len() {
                return None;
            }
            let raw = u16::from_le_bytes([fat[off], fat[off + 1]]);
            let val = if cluster % 2 == 0 { raw & 0x0FFF } else { raw >> 4 } as u32;
            if val == 0 || val >= 0x0FF8 {
                None
            } else {
                Some(val)
            }
        }
        "FAT16" => {
            let off = cluster as usize * 2;
            if off + 1 >= fat.len() {
                return None;
            }
            let val = u16::from_le_bytes([fat[off], fat[off + 1]]) as u32;
            if val == 0 || val >= 0xFFF8 {
                None
            } else {
                Some(val)
            }
        }
        _ => {
            let off = cluster as usize * 4;
            if off + 3 >= fat.len() {
                return None;
            }
            let val = u32::from_le_bytes([fat[off], fat[off + 1], fat[off + 2], fat[off + 3]])
                & 0x0FFF_FFFF;
            if val == 0 || val >= 0x0FFF_FFF8 {
                None
            } else {
                Some(val)
            }
        }
    }
}

fn fat_cluster_entry_raw(fat: &[u8], fs_kind: &str, cluster: u32) -> u32 {
    match fs_kind {
        "FAT12" => {
            let off = (cluster as usize * 3) / 2;
            if off + 1 >= fat.len() {
                return 0;
            }
            let raw = u16::from_le_bytes([fat[off], fat[off + 1]]);
            if cluster % 2 == 0 {
                (raw & 0x0FFF) as u32
            } else {
                (raw >> 4) as u32
            }
        }
        "FAT16" => {
            let off = cluster as usize * 2;
            if off + 1 >= fat.len() {
                return 0;
            }
            u16::from_le_bytes([fat[off], fat[off + 1]]) as u32
        }
        _ => {
            let off = cluster as usize * 4;
            if off + 3 >= fat.len() {
                return 0;
            }
            u32::from_le_bytes([fat[off], fat[off + 1], fat[off + 2], fat[off + 3]]) & 0x0FFF_FFFF
        }
    }
}

fn read_fat_file_bytes(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
    fat: &[u8],
    first_cluster: u32,
    file_size: u64,
    is_deleted: bool,
) -> Result<Vec<u8>, String> {
    if file_size == 0 || first_cluster < 2 {
        return Ok(Vec::new());
    }
    let capped_size = (file_size as usize).min(stream.logical_size() as usize);
    let cluster_bytes = (bpb.sectors_per_cluster as usize) * (bpb.bytes_per_sector as usize);
    let first_entry = fat_cluster_entry_raw(fat, &bpb.fs_kind, first_cluster);

    // 若为已删除文件或 FAT 首簇表项已被清空（0x0000），从首簇起始扇区按文件长度连续提取
    if is_deleted || first_entry == 0 {
        let Some(start_sec) = bpb.cluster_to_sector(first_cluster) else {
            return Ok(Vec::new());
        };
        let start_byte = start_sec * SECTOR_SIZE;
        let avail = stream.logical_size().saturating_sub(start_byte) as usize;
        let to_read = capped_size.min(avail);
        let mut out = vec![0u8; to_read];
        let n = stream
            .read_at(start_byte, &mut out)
            .map_err(|e| format!("连续提取已删除文件数据区失败: {e}"))?;
        out.truncate(n);
        return Ok(out);
    }

    let mut out = Vec::with_capacity(capped_size);
    let mut cur = Some(first_cluster);
    let mut visited = HashSet::new();
    while let Some(c) = cur {
        if out.len() >= capped_size || !visited.insert(c) {
            break;
        }
        let Some(sec) = bpb.cluster_to_sector(c) else {
            break;
        };
        let need = (capped_size - out.len()).min(cluster_bytes);
        let mut buf = vec![0u8; need];
        let n = stream
            .read_at(sec * SECTOR_SIZE, &mut buf)
            .map_err(|e| format!("读取簇 #{c} 数据失败: {e}"))?;
        out.extend_from_slice(&buf[..n]);
        cur = fat_next_cluster(fat, &bpb.fs_kind, c);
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

fn scan_fat_dir_bytes(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
    fat: &[u8],
    dir_bytes: &[u8],
    parent_path: &str,
    visited_dirs: &mut HashSet<u32>,
    out: &mut Vec<ForensicFileEntry>,
) -> Result<(), String> {
    let mut active_lfn: Vec<(u8, u8, String)> = Vec::new();
    let mut deleted_lfn: Vec<(u8, String)> = Vec::new();

    for slot in dir_bytes.chunks_exact(32) {
        let first_byte = slot[0];
        if first_byte == 0x00 {
            break;
        }
        let attr = slot[11];

        // VFAT 长文件名槽位（attr == 0x0F）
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

        // 跳过卷标项
        if (attr & 0x08) != 0 {
            active_lfn.clear();
            deleted_lfn.clear();
            continue;
        }

        let is_deleted = first_byte == 0xE5;
        let is_dir = (attr & 0x10) != 0;
        let is_hidden = (attr & 0x02) != 0;

        let name = if is_deleted {
            let recovered_lfn = if let Some(&(last_cs, _)) = deleted_lfn.last() {
                let pieces: Vec<String> = deleted_lfn
                    .iter()
                    .rev()
                    .take_while(|(cs, _)| *cs == last_cs)
                    .map(|(_, s)| s.clone())
                    .collect();
                // 从最后出现（最接近 SFN，序号 #1）反向拼接回最先出现的高序号槽位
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
                Some(
                    sorted
                        .into_iter()
                        .map(|(_, _, p)| p)
                        .collect::<String>(),
                )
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

        let ctime_utc =
            fat_dos_datetime_to_str(u16::from_le_bytes([slot[16], slot[17]]), u16::from_le_bytes([slot[14], slot[15]]));
        let atime_utc = fat_dos_datetime_to_str(u16::from_le_bytes([slot[18], slot[19]]), 0);
        let mtime_utc =
            fat_dos_datetime_to_str(u16::from_le_bytes([slot[24], slot[25]]), u16::from_le_bytes([slot[22], slot[23]]));

        let full_path = if parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{parent_path}/{name}")
        };

        if is_dir {
            if !is_deleted && first_cluster >= 2 && visited_dirs.insert(first_cluster) {
                let cluster_bytes =
                    (bpb.sectors_per_cluster as usize) * (bpb.bytes_per_sector as usize);
                let mut sub_bytes = Vec::new();
                let mut cur = Some(first_cluster);
                let mut loop_guard = HashSet::new();
                while let Some(c) = cur {
                    if !loop_guard.insert(c) || sub_bytes.len() > 8 * 1024 * 1024 {
                        break;
                    }
                    if let Some(sec) = bpb.cluster_to_sector(c) {
                        let mut chunk = vec![0u8; cluster_bytes];
                        if let Ok(n) = stream.read_at(sec * SECTOR_SIZE, &mut chunk) {
                            sub_bytes.extend_from_slice(&chunk[..n]);
                        }
                    }
                    cur = fat_next_cluster(fat, &bpb.fs_kind, c);
                }
                scan_fat_dir_bytes(
                    stream,
                    bpb,
                    fat,
                    &sub_bytes,
                    &full_path,
                    visited_dirs,
                    out,
                )?;
            }
            continue;
        }

        let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);
        let data_bytes = read_fat_file_bytes(stream, bpb, fat, first_cluster, file_size, is_deleted)?;
        let mut cursor = Cursor::new(&data_bytes);
        let inspect = inspect_file_reader(&mut cursor, data_bytes.len() as u64, &extension)?;

        let first_sector = if first_cluster >= 2 {
            bpb.cluster_to_sector(first_cluster)
        } else {
            None
        };
        let physical_location = match first_sector {
            Some(sec) => format!("首簇 #{first_cluster} · 扇区 #{sec}"),
            None => "空文件 (簇 #0)".to_string(),
        };

        let recoverability_note = if is_deleted {
            if let Some(sec) = first_sector {
                let fat_val = fat_cluster_entry_raw(fat, &bpb.fs_kind, first_cluster);
                if fat_val == 0 {
                    format!("0xE5 已删除目录项，FAT 首簇 #{first_cluster}（扇区 #{sec}）未被占用，已无损连续提取 {file_size} 字节。")
                } else {
                    format!("0xE5 已删除目录项，首簇 #{first_cluster}（扇区 #{sec}）当前 FAT 表项非空 (0x{fat_val:X})，内容可能部分覆写。")
                }
            } else {
                "0xE5 已删除空文件项。".to_string()
            }
        } else {
            String::new()
        };

        let status_label = format_status_label(is_deleted, is_hidden, false, inspect.sig_mismatch);

        out.push(ForensicFileEntry {
            id: 0,
            path: full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: file_size,
            mtime_utc,
            atime_utc,
            ctime_utc,
            status_label,
            is_deleted,
            is_hidden,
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
            fs_kind: bpb.fs_kind.clone(),
            part_start_sector: bpb.dbr_sector,
            mft_record_num: None,
            ads_stream_name: None,
            first_cluster: if first_cluster >= 2 { Some(first_cluster) } else { None },
            first_sector,
            ..Default::default()
        });
    }

    Ok(())
}

fn scan_fat_volume(
    stream: &dyn ImageStream,
    bpb: &BpbMetrics,
) -> Result<Vec<ForensicFileEntry>, String> {
    let fat = read_fat_table(stream, bpb)?;
    let mut visited_dirs = HashSet::new();
    let mut entries = Vec::new();

    let root_bytes = if bpb.fs_kind == "FAT32" {
        let cluster_bytes = (bpb.sectors_per_cluster as usize) * (bpb.bytes_per_sector as usize);
        let mut buf = Vec::new();
        let mut cur = Some(bpb.root_cluster.max(2));
        let mut guard = HashSet::new();
        while let Some(c) = cur {
            if !guard.insert(c) || buf.len() > 8 * 1024 * 1024 {
                break;
            }
            if let Some(sec) = bpb.cluster_to_sector(c) {
                let mut chunk = vec![0u8; cluster_bytes];
                if let Ok(n) = stream.read_at(sec * SECTOR_SIZE, &mut chunk) {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            cur = fat_next_cluster(&fat, &bpb.fs_kind, c);
        }
        buf
    } else {
        let fdt_sec = bpb
            .fdt_sector
            .ok_or_else(|| "缺少 FDT 根目录起始扇区参数。".to_string())?;
        let root_len = (bpb.root_entries as usize) * 32;
        let mut buf = vec![0u8; root_len];
        let n = stream
            .read_at(fdt_sec * SECTOR_SIZE, &mut buf)
            .map_err(|e| format!("读取 FDT 根目录失败: {e}"))?;
        buf.truncate(n);
        buf
    };

    scan_fat_dir_bytes(
        stream,
        bpb,
        &fat,
        &root_bytes,
        "/",
        &mut visited_dirs,
        &mut entries,
    )?;

    for (idx, item) in entries.iter_mut().enumerate() {
        item.id = idx + 1;
    }
    Ok(entries)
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

    let mut out_file =
        File::create(&dest_path).map_err(|e| format!("创建导出副本失败: {e}"))?;
    let mut sha = Sha256::new();
    let mut written: u64 = 0;

    if entry.fs_kind == "NTFS" {
        let rec_num = entry
            .mft_record_num
            .ok_or_else(|| "NTFS 文件缺少 MFT 记录编号，无法导出。".to_string())?;
        let base_byte = bpb.dbr_sector * SECTOR_SIZE;
        let part_bytes = bpb
            .total_sectors
            .saturating_mul(bpb.bytes_per_sector as u64)
            .max(stream.logical_size().saturating_sub(base_byte));
        let mut slice = PartitionSlice::new(stream, base_byte, part_bytes);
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
                    let mut buf = [0u8; 65536];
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
    } else {
        let fat = read_fat_table(stream, bpb)?;
        let bytes = if let Some(fc) = entry.first_cluster {
            read_fat_file_bytes(stream, bpb, &fat, fc, entry.size, entry.is_deleted)?
        } else {
            Vec::new()
        };
        out_file
            .write_all(&bytes)
            .map_err(|e| format!("写入 FAT 导出文件失败: {e}"))?;
        sha.update(&bytes);
        written = bytes.len() as u64;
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
