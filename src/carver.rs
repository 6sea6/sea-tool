//! Unallocated-space and slack-aware structure-length file carving engine.
//! Masked strictly by `DiskAllocationMap` (`is_byte_allocated` / `is_byte_range_all_unallocated`)
//! so active allocated blocks (e.g. NTFS `$UpCase`) are never carved.

use aho_corasick::AhoCorasick;
use crate::types::{CarvedHit, DiskAllocationMap, VirtualBlockDevice};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::sync::OnceLock;

const MAX_CARVE_FILE_BYTES: usize = 32 * 1024 * 1024;
const SCAN_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigPattern {
    Jpeg = 0,
    Png = 1,
    Pdf = 2,
    Zip = 3,
    Ole2 = 4,
    Sqlite = 5,
    Pe = 6,
    Gif = 7,
}

impl SigPattern {
    fn from_id(id: usize) -> Self {
        match id {
            0 => Self::Jpeg,
            1 => Self::Png,
            2 => Self::Pdf,
            3 => Self::Zip,
            4 => Self::Ole2,
            5 => Self::Sqlite,
            6 => Self::Pe,
            _ => Self::Gif,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
            Self::Pdf => "PDF",
            Self::Zip => "ZIP/OOXML",
            Self::Ole2 => "OLE2",
            Self::Sqlite => "SQLite",
            Self::Pe => "PE",
            Self::Gif => "GIF",
        }
    }
}

fn carver_automaton() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        let patterns: &[&[u8]] = &[
            &[0xFF, 0xD8, 0xFF],                                     // JPEG
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],       // PNG
            b"%PDF-",                                                // PDF
            &[0x50, 0x4B, 0x03, 0x04],                               // ZIP / OOXML
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],       // OLE2
            b"SQLite format 3\0",                                    // SQLite 3
            b"MZ",                                                   // PE
            b"GIF87a",                                               // GIF87a
            b"GIF89a",                                               // GIF89a
        ];
        AhoCorasick::new(patterns).expect("valid static carver signatures")
    })
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
#[inline]
fn u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
#[inline]
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

struct ParsedCarveSpan {
    size: u64,
    complete: bool,
    note: String,
}

fn parse_jpeg_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 4 || !buf.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return None;
    }
    let m3 = buf[3];
    let valid_first = (0xE0..=0xEF).contains(&m3)
        || matches!(m3, 0xDB | 0xC0 | 0xC1 | 0xC2 | 0xC4 | 0xFE | 0xDD);
    if !valid_first {
        return None;
    }

    let limit = buf.len().min(MAX_CARVE_FILE_BYTES);
    let mut pos = 2usize;
    let mut skipped_app1_thumb = false;

    while pos + 1 < limit {
        if buf[pos] != 0xFF {
            return None;
        }
        while pos < limit && buf[pos] == 0xFF {
            pos += 1;
        }
        if pos >= limit {
            break;
        }
        let marker = buf[pos];
        pos += 1;

        if marker == 0xD9 {
            return Some(ParsedCarveSpan {
                size: pos as u64,
                complete: true,
                note: if skipped_app1_thumb {
                    "已跳过 APP1 EXIF 缩略图 EOI 定位主图 FF D9".to_string()
                } else {
                    "完整 JPEG 结构定界 (SOI..EOI)".to_string()
                },
            });
        }
        if marker == 0x00 {
            return None;
        }
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if pos + 2 > limit {
            break;
        }
        let seg_len = u16_be(&buf[pos..pos + 2]) as usize;
        if seg_len < 2 || pos + seg_len > limit {
            return Some(ParsedCarveSpan {
                size: limit as u64,
                complete: false,
                note: "JPEG 段在窗口边界截断".to_string(),
            });
        }
        if marker == 0xE1 && seg_len > 16 {
            // Check if APP1 EXIF payload actually contains an embedded thumbnail FF D9
            let app1 = &buf[pos + 2..pos + seg_len];
            if app1.windows(2).any(|w| w == [0xFF, 0xD9]) {
                skipped_app1_thumb = true;
            }
        }
        pos += seg_len;

        if marker == 0xDA {
            // Scan entropy-coded scan stream until unescaped 0xFF 0xD9 (or next marker != 0x00 / RSTn)
            while pos + 1 < limit {
                if buf[pos] == 0xFF {
                    let next = buf[pos + 1];
                    if next == 0x00 || next == 0xFF || (0xD0..=0xD7).contains(&next) {
                        pos += if next == 0xFF { 1 } else { 2 };
                        continue;
                    }
                    if next == 0xD9 {
                        return Some(ParsedCarveSpan {
                            size: (pos + 2) as u64,
                            complete: true,
                            note: if skipped_app1_thumb {
                                "已跳过 APP1 EXIF 缩略图 EOI 定位主图 FF D9".to_string()
                            } else {
                                "完整 JPEG 扫描流定界 (SOS..EOI)".to_string()
                            },
                        });
                    }
                    // Another marker (e.g. progressive SOS or DNL)
                    break;
                }
                pos += 1;
            }
        }
    }

    Some(ParsedCarveSpan {
        size: limit as u64,
        complete: false,
        note: "JPEG 未见主图 EOI (FF D9)".to_string(),
    })
}

fn parse_png_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 33 || !buf.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return None;
    }
    let limit = buf.len().min(MAX_CARVE_FILE_BYTES);
    let mut pos = 8usize;
    let mut first = true;
    let mut crc_ok_count = 0usize;

    while pos + 12 <= limit {
        let len = u32_be(&buf[pos..pos + 4]) as usize;
        let ctype = &buf[pos + 4..pos + 8];
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if first {
            if ctype != b"IHDR" || len != 13 {
                return None;
            }
            first = false;
        }
        if len > MAX_CARVE_FILE_BYTES || pos + 12 + len > limit {
            return Some(ParsedCarveSpan {
                size: limit as u64,
                complete: false,
                note: format!("PNG Chunk 在边界截断 (已校验 {crc_ok_count} 块 CRC)"),
            });
        }
        let stored_crc = u32_be(&buf[pos + 8 + len..pos + 12 + len]);
        let calc_crc = crc32fast::hash(&buf[pos + 4..pos + 8 + len]);
        if stored_crc != calc_crc {
            if crc_ok_count == 0 {
                return None;
            }
            return Some(ParsedCarveSpan {
                size: pos as u64,
                complete: false,
                note: format!("PNG Chunk CRC 校验中断于 +0x{pos:X}"),
            });
        }
        crc_ok_count += 1;
        pos += 12 + len;
        if ctype == b"IEND" {
            return Some(ParsedCarveSpan {
                size: pos as u64,
                complete: true,
                note: format!("完整 PNG 块链 CRC 校验至 IEND ({crc_ok_count} Chunks)"),
            });
        }
    }

    None
}

fn parse_pdf_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 16 || !buf.starts_with(b"%PDF-") {
        return None;
    }
    if !buf[5].is_ascii_digit() {
        return None;
    }
    let limit = buf.len().min(MAX_CARVE_FILE_BYTES);
    let mut last_eof_end: Option<usize> = None;
    let mut i = 5usize;
    let mut zero_run = 0usize;

    while i + 5 <= limit {
        if buf[i] == 0 {
            zero_run += 1;
            if zero_run >= 8192 && last_eof_end.is_some() {
                break;
            }
            i += 1;
            continue;
        }
        zero_run = 0;
        if &buf[i..i + 5] == b"%%EOF" {
            let mut end = i + 5;
            while end < limit && (buf[end] == b'\r' || buf[end] == b'\n') && end < i + 7 {
                end += 1;
            }
            last_eof_end = Some(end);
            i = end;
            continue;
        }
        // Stop before a separate contiguous PDF file starts if we already found an %%EOF
        if last_eof_end.is_some() && i + 5 <= limit && &buf[i..i + 5] == b"%PDF-" {
            break;
        }
        i += 1;
    }

    match last_eof_end {
        Some(end) => Some(ParsedCarveSpan {
            size: end as u64,
            complete: true,
            note: "完整 PDF 结构定界 (%%EOF)".to_string(),
        }),
        None => Some(ParsedCarveSpan {
            size: limit.min(256 * 1024) as u64,
            complete: false,
            note: "PDF 头部有效但未发现 %%EOF 尾标".to_string(),
        }),
    }
}

fn parse_zip_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 30 || !buf.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return None;
    }
    let ver = u16_le(&buf[4..6]) & 0xFF;
    let method = u16_le(&buf[8..10]);
    let fn_len = u16_le(&buf[26..28]) as usize;
    if ver > 63 || fn_len == 0 || fn_len > 512 {
        return None;
    }
    if !matches!(method, 0 | 8 | 9 | 12 | 14 | 98 | 99) {
        return None;
    }

    let limit = buf.len().min(MAX_CARVE_FILE_BYTES);
    let mut pos = 30usize;
    while pos + 22 <= limit {
        if &buf[pos..pos + 4] == [0x50, 0x4B, 0x05, 0x06] {
            let disk_no = u16_le(&buf[pos + 4..pos + 6]);
            let cd_disk = u16_le(&buf[pos + 6..pos + 8]);
            let cd_size = u32_le(&buf[pos + 12..pos + 16]) as usize;
            let cd_off = u32_le(&buf[pos + 16..pos + 20]) as usize;
            let cmt_len = u16_le(&buf[pos + 20..pos + 22]) as usize;
            if disk_no == 0 && cd_disk == 0 && cd_off + cd_size <= pos {
                let cd_valid = if cd_size == 0 {
                    cd_off == pos
                } else {
                    cd_off + 4 <= pos && &buf[cd_off..cd_off + 4] == [0x50, 0x4B, 0x01, 0x02]
                };
                if cd_valid {
                    let total = (pos + 22 + cmt_len).min(limit);
                    return Some(ParsedCarveSpan {
                        size: total as u64,
                        complete: pos + 22 + cmt_len <= limit,
                        note: "ZIP/OOXML 通过 EOCD 与中央目录校验".to_string(),
                    });
                }
            }
        }
        pos += 1;
    }

    Some(ParsedCarveSpan {
        size: limit.min(256 * 1024) as u64,
        complete: false,
        note: "ZIP 本地文件头有效但未在窗口内找到 EOCD".to_string(),
    })
}

fn parse_ole2_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 512 || !buf.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return None;
    }
    let byte_order = u16_le(&buf[28..30]);
    let sec_shift = u16_le(&buf[30..32]);
    if byte_order != 0xFFFE || (sec_shift != 9 && sec_shift != 12) {
        return None;
    }
    let sec_size = 1usize << sec_shift;
    let num_fat_secs = u32_le(&buf[44..48]) as usize;
    let dir_first_sec = u32_le(&buf[48..52]);
    let mini_fat_first = u32_le(&buf[60..64]);
    let first_difat = u32_le(&buf[68..72]);
    let num_difat = u32_le(&buf[72..76]) as usize;

    let mut max_sec_id: u32 = 0;
    if dir_first_sec < 0xFFFF_FFFC {
        max_sec_id = max_sec_id.max(dir_first_sec);
    }
    if mini_fat_first < 0xFFFF_FFFC {
        max_sec_id = max_sec_id.max(mini_fat_first);
    }

    let mut fat_sec_ids = Vec::new();
    for i in 0..109 {
        let off = 76 + i * 4;
        let id = u32_le(&buf[off..off + 4]);
        if id < 0xFFFF_FFFC {
            fat_sec_ids.push(id);
            max_sec_id = max_sec_id.max(id);
        }
    }

    // Follow extra DIFAT sectors if present
    let mut cur_difat = first_difat;
    for _ in 0..num_difat.min(64) {
        if cur_difat >= 0xFFFF_FFFC {
            break;
        }
        max_sec_id = max_sec_id.max(cur_difat);
        let d_off = ((cur_difat as usize) + 1) * sec_size;
        if d_off + sec_size > buf.len() {
            break;
        }
        let entries_per_difat = (sec_size / 4) - 1;
        for j in 0..entries_per_difat {
            let id = u32_le(&buf[d_off + j * 4..d_off + (j + 1) * 4]);
            if id < 0xFFFF_FFFC {
                fat_sec_ids.push(id);
                max_sec_id = max_sec_id.max(id);
            }
        }
        cur_difat = u32_le(&buf[d_off + entries_per_difat * 4..d_off + sec_size]);
    }

    let entries_per_fat = (sec_size / 4) as u32;
    for (fat_idx, &fat_sec_id) in fat_sec_ids.iter().take(num_fat_secs.max(1).min(4096)).enumerate() {
        let f_off = ((fat_sec_id as usize) + 1) * sec_size;
        if f_off + sec_size > buf.len() {
            continue;
        }
        for k in 0..entries_per_fat {
            let pos = f_off + (k as usize) * 4;
            let val = u32_le(&buf[pos..pos + 4]);
            if val != 0xFFFF_FFFF {
                let global_sec = (fat_idx as u32) * entries_per_fat + k;
                max_sec_id = max_sec_id.max(global_sec);
            }
        }
    }

    let estimated = ((max_sec_id as u64) + 2) * (sec_size as u64);
    let complete = estimated <= buf.len() as u64;
    Some(ParsedCarveSpan {
        size: estimated.min(MAX_CARVE_FILE_BYTES as u64),
        complete,
        note: format!(
            "OLE2 DIFAT/FAT 定界 (扇区大小 {sec_size} B, 最大扇区 #{max_sec_id})"
        ),
    })
}

fn parse_sqlite_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 100 || !buf.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let raw_ps = u16_be(&buf[16..18]) as u64;
    let page_size = if raw_ps == 1 { 65536 } else { raw_ps };
    if !page_size.is_power_of_two() || !(512..=65536).contains(&page_size) {
        return None;
    }
    let db_size_pages = u32_be(&buf[28..32]) as u64;
    let (est, complete, note) = if db_size_pages > 0 {
        let sz = page_size.saturating_mul(db_size_pages);
        (
            sz,
            sz <= buf.len() as u64,
            format!("SQLite 3 定界 ({page_size} B × {db_size_pages} 页 = {sz} B)"),
        )
    } else {
        (
            page_size,
            false,
            format!("SQLite 3 头部页大小 {page_size} B (页计数为 0)"),
        )
    };
    Some(ParsedCarveSpan {
        size: est.min(MAX_CARVE_FILE_BYTES as u64),
        complete,
        note,
    })
}

fn parse_pe_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 128 || !buf.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = u32_le(&buf[60..64]) as usize;
    if !(64..=4096).contains(&e_lfanew) || e_lfanew + 24 > buf.len() {
        return None;
    }
    if &buf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let num_sections = u16_le(&buf[coff + 2..coff + 4]) as usize;
    let opt_size = u16_le(&buf[coff + 16..coff + 18]) as usize;
    if num_sections == 0 || num_sections > 96 || opt_size < 96 {
        return None;
    }
    let opt = coff + 20;
    let sec_tbl = opt + opt_size;
    if sec_tbl + num_sections * 40 > buf.len() {
        return None;
    }
    let opt_magic = u16_le(&buf[opt..opt + 2]);
    if opt_magic != 0x010B && opt_magic != 0x020B {
        return None;
    }
    let size_of_headers = u32_le(&buf[opt + 60..opt + 64]) as u64;
    let mut max_end = size_of_headers;

    // Optional Security Certificate Table (DataDirectory[4] uses raw file offset!)
    let (num_rva_off, sec_dir_off) = if opt_magic == 0x010B {
        (opt + 92, opt + 128)
    } else {
        (opt + 108, opt + 144)
    };
    if num_rva_off + 4 <= sec_tbl && sec_dir_off + 8 <= sec_tbl {
        let num_rva = u32_le(&buf[num_rva_off..num_rva_off + 4]);
        if num_rva > 4 {
            let cert_off = u32_le(&buf[sec_dir_off..sec_dir_off + 4]) as u64;
            let cert_sz = u32_le(&buf[sec_dir_off + 4..sec_dir_off + 8]) as u64;
            if cert_off > 0 && cert_sz > 0 {
                max_end = max_end.max(cert_off.saturating_add(cert_sz));
            }
        }
    }

    for i in 0..num_sections {
        let row = sec_tbl + i * 40;
        let raw_sz = u32_le(&buf[row + 16..row + 20]) as u64;
        let raw_ptr = u32_le(&buf[row + 20..row + 24]) as u64;
        if raw_sz > 0 {
            max_end = max_end.max(raw_ptr.saturating_add(raw_sz));
        }
    }

    Some(ParsedCarveSpan {
        size: max_end.min(MAX_CARVE_FILE_BYTES as u64),
        complete: max_end <= buf.len() as u64,
        note: format!("PE 节表 ({num_sections} 节) 与签名表边界定界"),
    })
}

fn skip_gif_subblocks(buf: &[u8], mut pos: usize, limit: usize) -> Option<usize> {
    while pos < limit {
        let sz = buf[pos] as usize;
        pos += 1;
        if sz == 0 {
            return Some(pos);
        }
        if pos + sz > limit {
            return None;
        }
        pos += sz;
    }
    None
}

fn parse_gif_span(buf: &[u8]) -> Option<ParsedCarveSpan> {
    if buf.len() < 14 || (!buf.starts_with(b"GIF87a") && !buf.starts_with(b"GIF89a")) {
        return None;
    }
    let width = u16_le(&buf[6..8]);
    let height = u16_le(&buf[8..10]);
    if width == 0 || height == 0 {
        return None;
    }
    let limit = buf.len().min(MAX_CARVE_FILE_BYTES);
    let packed = buf[10];
    let mut pos = 13usize;
    if (packed & 0x80) != 0 {
        let gct_entries = 1usize << (((packed & 0x07) as usize) + 1);
        let gct_bytes = gct_entries.saturating_mul(3);
        if pos + gct_bytes > limit {
            return Some(ParsedCarveSpan {
                size: limit as u64,
                complete: false,
                note: format!("GIF 头部 ({width}x{height}) 但在全局调色板处截断"),
            });
        }
        pos += gct_bytes;
    }

    let mut frame_count = 0usize;
    while pos < limit {
        match buf[pos] {
            0x3B => {
                if frame_count == 0 {
                    return None;
                }
                return Some(ParsedCarveSpan {
                    size: (pos + 1) as u64,
                    complete: true,
                    note: format!("完整 GIF 结构定界 ({width}x{height}, {frame_count} 帧, 含 0x3B 尾标)"),
                });
            }
            0x21 => {
                if pos + 2 >= limit {
                    return Some(ParsedCarveSpan {
                        size: limit as u64,
                        complete: false,
                        note: format!("GIF 扩展块截断 ({width}x{height})"),
                    });
                }
                let Some(next_pos) = skip_gif_subblocks(buf, pos + 2, limit) else {
                    return Some(ParsedCarveSpan {
                        size: limit as u64,
                        complete: false,
                        note: format!("GIF 扩展子块未闭合 ({width}x{height})"),
                    });
                };
                pos = next_pos;
            }
            0x2C => {
                if pos + 10 >= limit {
                    return Some(ParsedCarveSpan {
                        size: limit as u64,
                        complete: false,
                        note: format!("GIF 图像描述符截断 ({width}x{height})"),
                    });
                }
                let l_packed = buf[pos + 9];
                pos += 10;
                if (l_packed & 0x80) != 0 {
                    let lct_entries = 1usize << (((l_packed & 0x07) as usize) + 1);
                    let lct_bytes = lct_entries.saturating_mul(3);
                    if pos + lct_bytes >= limit {
                        return Some(ParsedCarveSpan {
                            size: limit as u64,
                            complete: false,
                            note: format!("GIF 局部调色板截断 ({width}x{height})"),
                        });
                    }
                    pos += lct_bytes;
                }
                if pos >= limit {
                    break;
                }
                let lzw_min = buf[pos];
                if !(2..=12).contains(&lzw_min) {
                    return None;
                }
                pos += 1;
                frame_count += 1;
                let Some(next_pos) = skip_gif_subblocks(buf, pos, limit) else {
                    return Some(ParsedCarveSpan {
                        size: limit as u64,
                        complete: false,
                        note: format!("GIF LZW 图像数据未闭合 ({width}x{height})"),
                    });
                };
                pos = next_pos;
            }
            _ => {
                if frame_count > 0 {
                    return Some(ParsedCarveSpan {
                        size: pos as u64,
                        complete: false,
                        note: format!("GIF 未发现 0x3B 尾标 ({width}x{height}, {frame_count} 帧)"),
                    });
                }
                return None;
            }
        }
    }

    if frame_count > 0 {
        Some(ParsedCarveSpan {
            size: limit as u64,
            complete: false,
            note: format!("GIF 数据超窗未发现 0x3B 尾标 ({width}x{height}, {frame_count} 帧)"),
        })
    } else {
        None
    }
}

fn parse_signature_span(sig: SigPattern, slice: &[u8]) -> Option<ParsedCarveSpan> {
    match sig {
        SigPattern::Jpeg => parse_jpeg_span(slice),
        SigPattern::Png => parse_png_span(slice),
        SigPattern::Pdf => parse_pdf_span(slice),
        SigPattern::Zip => parse_zip_span(slice),
        SigPattern::Ole2 => parse_ole2_span(slice),
        SigPattern::Sqlite => parse_sqlite_span(slice),
        SigPattern::Pe => parse_pe_span(slice),
        SigPattern::Gif => parse_gif_span(slice),
    }
}

/// Removes inner carved hits strictly enclosed inside a complete outer ZIP/OOXML or OLE2 hit.
fn deduplicate_nested_hits(mut hits: Vec<CarvedHit>) -> Vec<CarvedHit> {
    hits.sort_by_key(|h| (h.disk_offset, Reverse(h.estimated_size)));
    let mut kept: Vec<CarvedHit> = Vec::with_capacity(hits.len());
    for hit in hits {
        let hit_end = hit.disk_offset.saturating_add(hit.estimated_size);
        let contained_in_outer = kept.iter().any(|outer| {
            let is_container =
                outer.signature_kind == "ZIP/OOXML" || outer.signature_kind == "OLE2";
            let outer_end = outer.disk_offset.saturating_add(outer.estimated_size);
            is_container
                && outer.completeness == "Complete"
                && hit.disk_offset > outer.disk_offset
                && hit.disk_offset < outer_end
                && (hit_end <= outer_end || hit.completeness != "Complete")
        });
        if !contained_in_outer {
            kept.push(hit);
        }
    }
    for (idx, hit) in kept.iter_mut().enumerate() {
        hit.id = (idx + 1) as u64;
    }
    kept
}

/// Carves structure-length-aware file signatures from an in-memory buffer region,
/// strictly skipping any byte offsets marked allocated in `alloc_map`.
pub fn carve_buffer_region(
    data: &[u8],
    base_disk_offset: u64,
    alloc_map: Option<&DiskAllocationMap>,
    partition_index: Option<usize>,
) -> Vec<CarvedHit> {
    let ac = carver_automaton();
    let mut hits = Vec::new();
    let mut min_next_offset = 0usize;

    for m in ac.find_iter(data) {
        let start = m.start();
        let disk_off = base_disk_offset.saturating_add(start as u64);
        if let Some(map) = alloc_map {
            if map.is_byte_allocated(disk_off) {
                continue;
            }
        }
        // Avoid redundant matches inside an already accepted outer non-container hit
        if start < min_next_offset {
            // Still allow nested ZIP check? No, outer containers handle deduplication cleanly.
        }
        let sig = SigPattern::from_id(m.pattern().as_usize());
        let Some(mut parsed) = parse_signature_span(sig, &data[start..]) else {
            continue;
        };

        let mut completeness = if parsed.complete {
            "Complete".to_string()
        } else {
            "Partial".to_string()
        };

        // Clamp against any subsequent allocated unit if carved body collides with active data
        if let Some(map) = alloc_map {
            let unit = map.unit_bytes().max(1);
            let mut probe = disk_off;
            let end_off = disk_off.saturating_add(parsed.size);
            while probe < end_off {
                if map.is_byte_allocated(probe) {
                    let clamped = probe - disk_off;
                    if clamped > 0 {
                        parsed.size = clamped;
                        completeness = "TruncatedAtAllocated".to_string();
                        parsed.note.push_str("（遇已分配簇截断）");
                    }
                    break;
                }
                let step = unit - (probe % unit);
                probe = probe.saturating_add(step);
            }
        }

        let avail_bytes = parsed.size.min((data.len() - start) as u64) as usize;
        let payload = &data[start..start + avail_bytes];
        let sha256 = Some(hex::encode(Sha256::digest(payload)));
        let blake3 = Some(blake3::hash(payload).to_hex().to_string());

        if sig != SigPattern::Zip && sig != SigPattern::Ole2 && parsed.complete {
            min_next_offset = min_next_offset.max(start + avail_bytes);
        }

        hits.push(CarvedHit {
            id: 0,
            source_id: String::new(),
            signature_kind: sig.label().to_string(),
            disk_offset: disk_off,
            sector: disk_off / 512,
            estimated_size: parsed.size,
            completeness,
            sha256,
            blake3,
            partition_index,
            note: parsed.note,
        });
    }

    deduplicate_nested_hits(hits)
}

/// Carves supported file signatures from unallocated blocks across `dev`,
/// strictly masked by `DiskAllocationMap` and skipping `ExtentKind::Zero` regions.
pub fn carve_unallocated(
    dev: &dyn VirtualBlockDevice,
    alloc_map: &DiskAllocationMap,
) -> Result<Vec<CarvedHit>, String> {
    carve_unallocated_cancellable(dev, alloc_map, None, usize::MAX, None)
}

pub fn carve_unallocated_cancellable(
    dev: &dyn VirtualBlockDevice,
    alloc_map: &DiskAllocationMap,
    max_scan_bytes: Option<u64>,
    max_hits: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<CarvedHit>, String> {
    let total_bytes = dev.logical_size();
    let scan_limit = max_scan_bytes
        .map(|limit| limit.min(total_bytes))
        .unwrap_or(total_bytes);
    let unit = alloc_map.unit_bytes().max(512);
    let ac = carver_automaton();
    let mut hits = Vec::new();
    let mut cursor: u64 = 0;

    while cursor < scan_limit && hits.len() < max_hits {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("未分配区签名雕复已取消".to_string());
        }
        // Jump over any contiguous run of allocated units in O(log N) instead of unit-by-unit
        if alloc_map.is_byte_allocated(cursor) {
            let next_unalloc = alloc_map.next_unallocated_byte_from(cursor);
            cursor = if next_unalloc > cursor {
                next_unalloc
            } else {
                cursor.saturating_add(unit - (cursor % unit))
            };
            continue;
        }
        let span_probe_len = (scan_limit - cursor).min(SCAN_CHUNK_BYTES as u64);
        if alloc_map.is_byte_range_all_allocated(cursor, span_probe_len) {
            cursor = cursor.saturating_add(span_probe_len);
            continue;
        }
        if dev.is_zero_range(cursor, span_probe_len) {
            cursor = cursor.saturating_add(span_probe_len);
            continue;
        }

        // Find contiguous unallocated run up to SCAN_CHUNK_BYTES
        let span_start = cursor;
        let mut span_end = cursor;
        while span_end < scan_limit && (span_end - span_start) < SCAN_CHUNK_BYTES as u64 {
            if alloc_map.is_byte_allocated(span_end) {
                break;
            }
            let step = (unit - (span_end % unit)).min(scan_limit - span_end);
            span_end += step;
        }

        let chunk_len = (span_end - span_start) as usize;
        if chunk_len == 0 {
            cursor = cursor.saturating_add(unit);
            continue;
        }

        let mut chunk = vec![0u8; chunk_len];
        let n = dev.read_at(span_start, &mut chunk)?;
        chunk.truncate(n);
        if chunk.iter().all(|&b| b == 0) {
            cursor = span_end;
            continue;
        }

        for m in ac.find_iter(&chunk) {
            if hits.len() >= max_hits
                || cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            {
                break;
            }
            let local_start = m.start();
            let disk_off = span_start + local_start as u64;
            if alloc_map.is_byte_allocated(disk_off) {
                continue;
            }
            let sig = SigPattern::from_id(m.pattern().as_usize());

            // Quick header rejection on raw chunk before reading an extended lookahead window
            if parse_signature_span(sig, &chunk[local_start..]).is_none() {
                continue;
            }

            // Read lookahead window up to MAX_CARVE_FILE_BYTES if needed to resolve structure end across chunk boundary
            let remain_disk = (total_bytes - disk_off).min(MAX_CARVE_FILE_BYTES as u64) as usize;
            let window_buf: Vec<u8>;
            let view: &[u8] = if chunk.len() - local_start >= remain_disk {
                &chunk[local_start..]
            } else {
                let mut lb = vec![0u8; remain_disk];
                let ln = dev.read_at(disk_off, &mut lb)?;
                lb.truncate(ln);
                window_buf = lb;
                &window_buf
            };

            let Some(mut parsed) = parse_signature_span(sig, view) else {
                continue;
            };
            let mut completeness = if parsed.complete {
                "Complete".to_string()
            } else {
                "Partial".to_string()
            };

            // Respect DiskAllocationMap boundary along the carved length
            let mut probe = disk_off;
            let end_off = disk_off.saturating_add(parsed.size);
            while probe < end_off {
                if alloc_map.is_byte_allocated(probe) {
                    let clamped = probe - disk_off;
                    if clamped > 0 {
                        parsed.size = clamped;
                        completeness = "TruncatedAtAllocated".to_string();
                        parsed.note.push_str("（遇已分配簇截断）");
                    }
                    break;
                }
                probe = probe.saturating_add(unit - (probe % unit));
            }

            let avail = (parsed.size as usize).min(view.len());
            let payload = &view[..avail];
            hits.push(CarvedHit {
                id: 0,
                source_id: String::new(),
                signature_kind: sig.label().to_string(),
                disk_offset: disk_off,
                sector: disk_off / 512,
                estimated_size: parsed.size,
                completeness,
                sha256: Some(hex::encode(Sha256::digest(payload))),
                blake3: Some(blake3::hash(payload).to_hex().to_string()),
                partition_index: None,
                note: parsed.note,
            });
        }

        cursor = span_end;
    }

    Ok(deduplicate_nested_hits(hits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ContainerInfo;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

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

    fn make_minimal_png() -> Vec<u8> {
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let push_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], body: &[u8]| {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            let start = out.len();
            out.extend_from_slice(ctype);
            out.extend_from_slice(body);
            let crc = crc32fast::hash(&out[start..]);
            out.extend_from_slice(&crc.to_be_bytes());
        };
        push_chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn carver_skips_allocated_upcase_and_handles_all_7_structure_lengths() {
        let mut disk = vec![0u8; 256 * 1024];
        let mut alloc = DiskAllocationMap::new(512);

        // Put a fake JPEG inside allocated region at offset 4096 (simulating NTFS $UpCase!)
        disk[4096..4104].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9]);
        alloc.mark_byte_range(4096, 4096);

        // 1. JPEG with APP1 EXIF containing an embedded thumbnail FF D8 ... FF D9 before main EOI!
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let thumb = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22, 0xFF, 0xD9];
        let app1_body = [b"Exif\0\0".as_slice(), thumb.as_slice()].concat();
        jpeg.extend_from_slice(&((app1_body.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&app1_body);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0, 0, 0x12, 0x34, 0xFF, 0xD9]);
        let jpg_off = 16 * 1024;
        disk[jpg_off..jpg_off + jpeg.len()].copy_from_slice(&jpeg);

        // 2. PNG
        let png = make_minimal_png();
        let png_off = 32 * 1024;
        disk[png_off..png_off + png.len()].copy_from_slice(&png);

        // 3. PDF
        let pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
        let pdf_off = 48 * 1024;
        disk[pdf_off..pdf_off + pdf.len()].copy_from_slice(pdf);

        // 4. ZIP containing a stored PNG (tests EOCD + nested inner hit deduplication!)
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("inner.png", opts).unwrap();
            zw.write_all(&png).unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_buf.into_inner();
        let zip_off = 64 * 1024;
        disk[zip_off..zip_off + zip_bytes.len()].copy_from_slice(&zip_bytes);

        // 5. OLE2 (512B header + FAT at sector 0 + data sector 1 => 3 * 512 = 1536 bytes)
        let ole_off = 80 * 1024;
        disk[ole_off..ole_off + 8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        disk[ole_off + 28..ole_off + 30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        disk[ole_off + 30..ole_off + 32].copy_from_slice(&9u16.to_le_bytes());
        disk[ole_off + 44..ole_off + 48].copy_from_slice(&1u32.to_le_bytes()); // num_fat = 1
        disk[ole_off + 48..ole_off + 52].copy_from_slice(&1u32.to_le_bytes()); // dir_first_sec = 1
        disk[ole_off + 60..ole_off + 64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        disk[ole_off + 68..ole_off + 72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        for i in 0..109 {
            let v = if i == 0 { 0u32 } else { 0xFFFF_FFFFu32 };
            disk[ole_off + 76 + i * 4..ole_off + 80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        // FAT sector at ole_off + 512: mark sector 0 (FATSECT=0xFFFFFFFD) and sector 1 (ENDOFCHAIN=0xFFFFFFFE), rest FREESECT (0xFFFFFFFF)
        disk[ole_off + 512..ole_off + 1024].fill(0xFF);
        disk[ole_off + 512..ole_off + 516].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
        disk[ole_off + 516..ole_off + 520].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

        // 6. SQLite 3 (page_size=4096, db_size_pages=3 => 12288 bytes)
        let sq_off = 96 * 1024;
        disk[sq_off..sq_off + 16].copy_from_slice(b"SQLite format 3\0");
        disk[sq_off + 16..sq_off + 18].copy_from_slice(&4096u16.to_be_bytes());
        disk[sq_off + 28..sq_off + 32].copy_from_slice(&3u32.to_be_bytes());

        // 7. PE (MZ + PE\0\0 + 1 section ending at 1024 + cert table ending at 1280)
        let pe_off = 128 * 1024;
        disk[pe_off..pe_off + 2].copy_from_slice(b"MZ");
        disk[pe_off + 60..pe_off + 64].copy_from_slice(&64u32.to_le_bytes());
        let nt = pe_off + 64;
        disk[nt..nt + 4].copy_from_slice(b"PE\0\0");
        disk[nt + 6..nt + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        disk[nt + 20..nt + 22].copy_from_slice(&224u16.to_le_bytes()); // PE32 optional hdr
        let opt = nt + 24;
        disk[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        disk[opt + 60..opt + 64].copy_from_slice(&512u32.to_le_bytes());
        disk[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        disk[opt + 128..opt + 132].copy_from_slice(&1024u32.to_le_bytes()); // cert off
        disk[opt + 132..opt + 136].copy_from_slice(&256u32.to_le_bytes()); // cert sz => 1280
        let sec_row = opt + 224;
        disk[sec_row + 16..sec_row + 20].copy_from_slice(&512u32.to_le_bytes()); // raw_sz
        disk[sec_row + 20..sec_row + 24].copy_from_slice(&512u32.to_le_bytes()); // raw_ptr

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };

        let hits = carve_unallocated(&dev, &alloc).unwrap();

        // Allocated fake JPEG at 4096 must NEVER appear!
        assert!(!hits.iter().any(|h| h.disk_offset == 4096));

        // Nested PNG inside ZIP at zip_off must be deduplicated!
        assert_eq!(
            hits.iter().filter(|h| h.signature_kind == "PNG").count(),
            1,
            "nested PNG inside ZIP should be deduplicated"
        );

        let j_hit = hits.iter().find(|h| h.signature_kind == "JPEG").unwrap();
        assert_eq!(j_hit.estimated_size, jpeg.len() as u64);
        assert_eq!(j_hit.completeness, "Complete");

        let p_hit = hits.iter().find(|h| h.signature_kind == "PNG").unwrap();
        assert_eq!(p_hit.estimated_size, png.len() as u64);

        let pdf_hit = hits.iter().find(|h| h.signature_kind == "PDF").unwrap();
        assert_eq!(pdf_hit.estimated_size, pdf.len() as u64);

        let zip_hit = hits.iter().find(|h| h.signature_kind == "ZIP/OOXML").unwrap();
        assert_eq!(zip_hit.estimated_size, zip_bytes.len() as u64);

        let ole_hit = hits.iter().find(|h| h.signature_kind == "OLE2").unwrap();
        assert_eq!(ole_hit.estimated_size, 1536);

        let sq_hit = hits.iter().find(|h| h.signature_kind == "SQLite").unwrap();
        assert_eq!(sq_hit.estimated_size, 12288);

        let pe_hit = hits.iter().find(|h| h.signature_kind == "PE").unwrap();
        assert_eq!(pe_hit.estimated_size, 1280);
    }

    #[test]
    fn incomplete_inner_zip_extending_past_outer_container_is_deduplicated() {
        // 1. Multi-entry outer Complete OLE2 containing an inner PK\x03\x04 local header
        let mut disk = vec![0u8; 32 * 1024];
        let ole_off = 4096;
        disk[ole_off..ole_off + 8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        disk[ole_off + 28..ole_off + 30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        disk[ole_off + 30..ole_off + 32].copy_from_slice(&9u16.to_le_bytes());
        disk[ole_off + 44..ole_off + 48].copy_from_slice(&1u32.to_le_bytes());
        disk[ole_off + 48..ole_off + 52].copy_from_slice(&1u32.to_le_bytes());
        disk[ole_off + 60..ole_off + 64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        disk[ole_off + 68..ole_off + 72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        for i in 0..109 {
            let v = if i == 0 { 0u32 } else { 0xFFFF_FFFFu32 };
            disk[ole_off + 76 + i * 4..ole_off + 80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        disk[ole_off + 512..ole_off + 1024].fill(0xFF);
        disk[ole_off + 512..ole_off + 516].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
        disk[ole_off + 516..ole_off + 520].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

        // 2. Multi-entry Complete ZIP created with ZipWriter (2 inner PK\x03\x04 local headers;
        //    the 2nd PK\x03\x04 fails relative EOCD check and extends past outer_end as Truncated)
        let mut zip_cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_cur);
            let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(b"<w:document>first entry</w:document>").unwrap();
            zw.start_file("word/styles.xml", opts).unwrap();
            zw.write_all(b"<w:styles>second entry</w:styles>").unwrap();
            zw.finish().unwrap();
        }
        let multi_zip = zip_cur.into_inner();
        let zip_off = 16384;
        disk[zip_off..zip_off + multi_zip.len()].copy_from_slice(&multi_zip);
        // Inner PK\x03\x04 inside Complete OLE2 as well
        let inner_pk_off = ole_off + 1100;
        disk[inner_pk_off..inner_pk_off + 30].copy_from_slice(&multi_zip[0..30]);
        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let hits = carve_unallocated(&dev, &DiskAllocationMap::new(512)).unwrap();
        let ole_hits: Vec<_> = hits.iter().filter(|h| h.signature_kind == "OLE2").collect();
        let zip_hits: Vec<_> = hits.iter().filter(|h| h.signature_kind == "ZIP/OOXML").collect();
        assert_eq!(ole_hits.len(), 1);
        assert_eq!(ole_hits[0].completeness, "Complete");
        assert_eq!(zip_hits.len(), 1, "expected only outer Complete ZIP/OOXML hit, got {hits:?}");
        assert_eq!(zip_hits[0].disk_offset, zip_off as u64);
        assert_eq!(zip_hits[0].completeness, "Complete");

        // Also ensure synthetic Truncated hit inside Complete OLE2 extending past outer_end is dropped
        let raw_hits = vec![
            CarvedHit {
                id: 1,
                source_id: String::new(),
                signature_kind: "OLE2".to_string(),
                disk_offset: 4096,
                sector: 8,
                estimated_size: 1536,
                completeness: "Complete".to_string(),
                sha256: None,
                blake3: None,
                partition_index: Some(1),
                note: String::new(),
            },
            CarvedHit {
                id: 2,
                source_id: String::new(),
                signature_kind: "ZIP/OOXML".to_string(),
                disk_offset: 4096 + 1024,
                sector: 10,
                estimated_size: 4096,
                completeness: "Truncated".to_string(),
                sha256: None,
                blake3: None,
                partition_index: Some(1),
                note: String::new(),
            },
        ];
        let dedup = deduplicate_nested_hits(raw_hits);
        assert_eq!(dedup.len(), 1);
        assert_eq!(dedup[0].signature_kind, "OLE2");
    }

    #[test]
    fn gif_carving_detects_structure_and_respects_allocation_mask() {
        let mut gif89 = Vec::new();
        gif89.extend_from_slice(b"GIF89a");
        gif89.extend_from_slice(&2u16.to_le_bytes()); // width = 2
        gif89.extend_from_slice(&2u16.to_le_bytes()); // height = 2
        gif89.push(0x80); // GCT present, 2 entries (6 bytes)
        gif89.push(0x00);
        gif89.push(0x00);
        gif89.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF]); // 6B GCT
        gif89.extend_from_slice(&[0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00]); // GCE ext
        gif89.push(0x2C); // Image descriptor
        gif89.extend_from_slice(&[0u8; 9]); // x,y,w,h,packed
        gif89.push(0x02); // LZW min code size
        gif89.extend_from_slice(&[0x02, 0x4C, 0x01, 0x00]); // 2-byte data sub-block + 0x00 terminator
        gif89.push(0x3B); // trailer

        let mut disk = vec![0u8; 16 * 512];
        // Unallocated GIF89a at sector 4 (2048)
        let unalloc_off = 4 * 512;
        disk[unalloc_off..unalloc_off + gif89.len()].copy_from_slice(&gif89);
        // Allocated GIF87a at sector 1 (512) -> must be masked out
        let mut gif87 = gif89.clone();
        gif87[..6].copy_from_slice(b"GIF87a");
        disk[512..512 + gif87.len()].copy_from_slice(&gif87);

        let mut alloc = DiskAllocationMap::new(512);
        alloc.mark_allocated(1);
        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let hits = carve_unallocated(&dev, &alloc).unwrap();
        let gif_hits: Vec<_> = hits.iter().filter(|h| h.signature_kind == "GIF").collect();
        assert_eq!(gif_hits.len(), 1);
        assert_eq!(gif_hits[0].disk_offset, unalloc_off as u64);
        assert_eq!(gif_hits[0].estimated_size, gif89.len() as u64);
        assert_eq!(gif_hits[0].completeness, "Complete");
    }
}
