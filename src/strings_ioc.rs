//! 4 KB 分块 / 任意偏移懒加载窗口 Strings/Hex 读取与高精度确定性线索提取引擎
//! 严格避免生成任何编造语义摘要，仅忠实展示真实解码原文、可见片段、Hex 与命中线索。

use crate::types::IocClue;
use encoding_rs::{GB18030, UTF_16LE};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub const PREVIEW_BYTES_LIMIT: usize = 4096;
pub const SEARCH_TEXT_BYTES_LIMIT: usize = 256 * 1024;

/// 字符集解码与原始文本搜索编码模式（对应 WinHex 手动字符集切换：ASCII / UTF-8 / GB18030 / UTF-16LE）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextEncoding {
    #[default]
    Auto,
    Ascii,
    Utf8,
    Gb18030,
    Utf16Le,
}

impl TextEncoding {
    pub fn from_str_opt(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "ascii" | "latin1" => Ok(Self::Ascii),
            "utf8" | "utf-8" | "utf_8" => Ok(Self::Utf8),
            "gb18030" | "gbk" | "gb2312" | "cp936" | "ansi" => Ok(Self::Gb18030),
            "utf16le" | "utf-16le" | "utf_16le" | "ucs2le" | "ucs-2le" | "utf16" | "utf-16" => {
                Ok(Self::Utf16Le)
            }
            other => Err(format!(
                "不支持的编码 '{other}'：期望 auto | utf-8 | gbk | utf-16le | ascii（兼容别名 utf8 / gb18030 / utf16le）。"
            )),
        }
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Ascii,
            2 => Self::Utf8,
            3 => Self::Gb18030,
            4 => Self::Utf16Le,
            _ => Self::Auto,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Ascii => 1,
            Self::Utf8 => 2,
            Self::Gb18030 => 3,
            Self::Utf16Le => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ascii => "ascii",
            Self::Utf8 => "utf8",
            Self::Gb18030 => "gb18030",
            Self::Utf16Le => "utf16le",
        }
    }

    /// Standard MIME/MCP-friendly encoding name (`"auto"` | `"utf-8"` | `"gbk"` | `"utf-16le"` | `"ascii"`).
    pub fn canonical_mcp_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ascii => "ascii",
            Self::Utf8 => "utf-8",
            Self::Gb18030 => "gbk",
            Self::Utf16Le => "utf-16le",
        }
    }

    /// Encodes a search string into target byte sequence for raw disk/sector byte searching.
    pub fn encode_text(self, text: &str) -> Vec<u8> {
        match self {
            Self::Auto | Self::Utf8 | Self::Ascii => text.as_bytes().to_vec(),
            Self::Gb18030 => GB18030.encode(text).0.into_owned(),
            Self::Utf16Le => {
                let mut out = Vec::with_capacity(text.len() * 2);
                for u in text.encode_utf16() {
                    out.extend_from_slice(&u.to_le_bytes());
                }
                out
            }
        }
    }
}

fn sanitize_manual_decoded(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\r' {
            continue;
        }
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{FFFD}') {
            out.push(ch);
        } else {
            out.push('.');
        }
    }
    out
}

/// 按指定字符集将字节切片解码为可读文本；`TextEncoding::Auto` 复用智能多编码嗅探。
pub fn decode_bytes_with_encoding(bytes: &[u8], encoding: TextEncoding) -> (String, bool) {
    if bytes.is_empty() {
        return ("(空数据流：0 字节)".to_string(), false);
    }
    match encoding {
        TextEncoding::Auto => extract_strings_window(bytes),
        TextEncoding::Ascii => {
            let mut out = String::with_capacity(bytes.len());
            let mut printable = 0usize;
            for &b in bytes {
                if b == b'\r' {
                    continue;
                }
                if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\t' {
                    out.push(b as char);
                    if (0x21..=0x7E).contains(&b) {
                        printable += 1;
                    }
                } else {
                    out.push('.');
                }
            }
            (out, printable > 0)
        }
        TextEncoding::Utf8 => {
            let decoded = String::from_utf8_lossy(bytes);
            let out = sanitize_manual_decoded(&decoded);
            let has_vis = out.chars().any(|c| c != '.' && !c.is_whitespace());
            (out, has_vis)
        }
        TextEncoding::Gb18030 => {
            let (cow, _, _) = GB18030.decode(bytes);
            let out = sanitize_manual_decoded(&cow);
            let has_vis = out.chars().any(|c| c != '.' && !c.is_whitespace());
            (out, has_vis)
        }
        TextEncoding::Utf16Le => {
            let body = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
                &bytes[2..]
            } else {
                bytes
            };
            let even_len = (body.len() / 2) * 2;
            let (cow, _, _) = UTF_16LE.decode(&body[..even_len]);
            let out = sanitize_manual_decoded(&cow);
            let has_vis = out.chars().any(|c| c != '.' && !c.is_whitespace());
            (out, has_vis)
        }
    }
}

/// 格式化前 4 KB 字节为标准十六进制 + ASCII 对照视图（每行 16 字节，大写 Hex）
pub fn format_hex_4kb(bytes: &[u8]) -> String {
    format_hex_window_len(bytes, 0, PREVIEW_BYTES_LIMIT)
}

/// 格式化任意偏移起点的 4 KB 窗口字节为标准十六进制 + ASCII 对照视图（支持按页懒加载）
pub fn format_hex_window(bytes: &[u8], base_offset: u64) -> String {
    format_hex_window_len(bytes, base_offset, PREVIEW_BYTES_LIMIT)
}

/// 格式化任意偏移与最大字节长度窗口的十六进制 + ASCII 对照视图
pub fn format_hex_window_len(bytes: &[u8], base_offset: u64, max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    if slice.is_empty() {
        return "(空数据流：0 字节)".to_string();
    }
    let mut out = String::with_capacity(slice.len() * 5);
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let offset = base_offset.saturating_add((row_idx * 16) as u64);
        out.push_str(&format!("{offset:08X}  "));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if i < chunk.len() {
                out.push_str(&format!("{:02X} ", chunk[i]));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7E).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    out.trim_end_matches('\n').to_string()
}

fn is_text_char_printable(c: char) -> bool {
    c != '\u{FFFD}' && (c == '\n' || c == '\r' || c == '\t' || !c.is_control())
}

fn printable_ratio(s: &str) -> f64 {
    let mut total = 0usize;
    let mut ok = 0usize;
    for c in s.chars() {
        total += 1;
        if is_text_char_printable(c) {
            ok += 1;
        }
    }
    if total == 0 {
        0.0
    } else {
        ok as f64 / total as f64
    }
}

fn is_cjk_ideograph(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
}

fn is_cjk_or_fullwidth(c: char) -> bool {
    is_cjk_ideograph(c)
        || ('\u{3000}'..='\u{303F}').contains(&c)
        || ('\u{FF00}'..='\u{FFEF}').contains(&c)
}

pub(crate) fn is_binary_string_char(c: char) -> bool {
    (' '..='~').contains(&c) || is_cjk_or_fullwidth(c) || c == '\t'
}

fn is_valid_run(trimmed: &str, min_ascii_chars: usize, min_cjk_chars: usize) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let total_chars = trimmed.chars().count();
    let cjk_chars = trimmed.chars().filter(|&c| is_cjk_ideograph(c)).count();
    let fullwidth_chars = trimmed.chars().filter(|&c| is_cjk_or_fullwidth(c)).count();
    cjk_chars >= min_cjk_chars
        || (fullwidth_chars >= min_cjk_chars && total_chars >= 3)
        || total_chars >= min_ascii_chars
}

fn try_decode_clean_utf8(slice: &[u8]) -> Option<String> {
    for trim in 0..=3.min(slice.len()) {
        let sub = &slice[..slice.len() - trim];
        if let Ok(text) = std::str::from_utf8(sub) {
            if !text.trim().is_empty() && printable_ratio(text) >= 0.88 {
                return Some(text.replace("\r\n", "\n"));
            }
            return None;
        }
    }
    None
}

fn try_decode_clean_utf16le(slice: &[u8]) -> Option<String> {
    if slice.len() >= 2 && slice[0] == 0xFF && slice[1] == 0xFE {
        let body = &slice[2..((slice.len() - 2) / 2) * 2 + 2];
        let (cow, _, had_errors) = UTF_16LE.decode(body);
        if !had_errors && !cow.trim().is_empty() && printable_ratio(&cow) >= 0.80 {
            return Some(cow.replace("\r\n", "\n"));
        }
    }
    if slice.len() >= 8 {
        let even_len = (slice.len() / 2) * 2;
        let sample = &slice[..even_len.min(256)];
        let pairs = sample.len() / 2;
        let zero_hi = sample
            .chunks_exact(2)
            .filter(|p| p[1] == 0x00 && (p[0].is_ascii_graphic() || p[0].is_ascii_whitespace()))
            .count();
        if pairs >= 4 && zero_hi * 10 >= pairs * 7 {
            let (cow, _, had_errors) = UTF_16LE.decode(&slice[..even_len]);
            if !had_errors && printable_ratio(&cow) >= 0.85 {
                return Some(cow.replace("\r\n", "\n"));
            }
        }
    }
    None
}

fn try_decode_clean_gb18030(slice: &[u8]) -> Option<String> {
    for trim in 0..=3.min(slice.len()) {
        let sub = &slice[..slice.len() - trim];
        if let Some(decoded) = GB18030.decode_without_bom_handling_and_without_replacement(sub) {
            let s = decoded.as_ref();
            let has_cjk = s.chars().any(is_cjk_ideograph);
            let has_stray_nul_or_ctrl = s
                .chars()
                .any(|c| c != '\n' && c != '\r' && c != '\t' && c.is_control());
            if !has_stray_nul_or_ctrl
                && (has_cjk || s.is_ascii())
                && !s.trim().is_empty()
                && printable_ratio(s) >= 0.92
            {
                return Some(s.replace("\r\n", "\n"));
            }
            return None;
        }
    }
    None
}

/// Attempts full-slice clean text decoding across UTF-16LE, UTF-8, and GB18030 without 4 KiB chunk boundaries.
pub fn try_decode_clean_text(slice: &[u8]) -> Option<String> {
    try_decode_clean_utf16le(slice)
        .or_else(|| try_decode_clean_utf8(slice))
        .or_else(|| try_decode_clean_gb18030(slice))
}

fn extract_ascii_and_utf8_runs(
    slice: &[u8],
    min_ascii_chars: usize,
    min_cjk_chars: usize,
) -> Vec<(usize, usize, String)> {
    let mut runs = Vec::new();
    let mut current = String::new();
    let mut run_start = 0usize;
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            if current.is_empty() {
                run_start = i;
            }
            current.push(b as char);
            i += 1;
            continue;
        }
        if b >= 0xC2 {
            let remain = &slice[i..slice.len().min(i + 4)];
            let mut matched_len = 0usize;
            for len in 2..=remain.len() {
                if let Ok(ch_str) = std::str::from_utf8(&remain[..len]) {
                    if let Some(ch) = ch_str.chars().next() {
                        if is_cjk_or_fullwidth(ch) {
                            if current.is_empty() {
                                run_start = i;
                            }
                            current.push(ch);
                            matched_len = len;
                            break;
                        }
                    }
                }
            }
            if matched_len > 0 {
                i += matched_len;
                continue;
            }
        }
        let trimmed = current.trim();
        if is_valid_run(trimmed, min_ascii_chars, min_cjk_chars) {
            runs.push((run_start, i, trimmed.to_string()));
        }
        current.clear();
        i += 1;
    }
    let trimmed = current.trim();
    if is_valid_run(trimmed, min_ascii_chars, min_cjk_chars) {
        runs.push((run_start, slice.len(), trimmed.to_string()));
    }
    runs
}

fn is_ascii_word_like_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'.' | b',' | b':' | b';' | b'-' | b'_' | b'/' | b'=' | b'(' | b')' | b'\'' | b'"'
        )
}

fn is_utf16le_delim(slice: &[u8], byte_idx: usize) -> bool {
    if byte_idx + 2 > slice.len() {
        return false;
    }
    let code = u16::from_le_bytes([slice[byte_idx], slice[byte_idx + 1]]);
    code <= 0x001F
}

fn extract_utf16le_runs(
    slice: &[u8],
    min_ascii_chars: usize,
    min_cjk_chars: usize,
) -> Vec<String> {
    let mut runs = Vec::new();
    for align in [0usize, 1usize] {
        if slice.len() <= align + 1 {
            continue;
        }
        let mut current = String::new();
        let mut run_start = align;
        let mut idx = align;
        while idx + 1 < slice.len() {
            let code = u16::from_le_bytes([slice[idx], slice[idx + 1]]);
            if let Some(ch) = char::from_u32(code as u32) {
                if is_binary_string_char(ch) && (code < 0x80 || is_cjk_or_fullwidth(ch)) {
                    if current.is_empty() {
                        run_start = idx;
                    }
                    current.push(ch);
                    idx += 2;
                    continue;
                }
            }
            maybe_push_utf16le_run(
                slice,
                run_start,
                idx,
                &current,
                min_ascii_chars,
                min_cjk_chars,
                &mut runs,
            );
            current.clear();
            idx += 2;
        }
        maybe_push_utf16le_run(
            slice,
            run_start,
            idx,
            &current,
            min_ascii_chars,
            min_cjk_chars,
            &mut runs,
        );
    }
    runs
}

fn maybe_push_utf16le_run(
    slice: &[u8],
    run_start: usize,
    run_end: usize,
    current: &str,
    min_ascii_chars: usize,
    min_cjk_chars: usize,
    out: &mut Vec<String>,
) {
    let trimmed = current.trim();
    if !is_valid_run(trimmed, min_ascii_chars, min_cjk_chars) {
        return;
    }
    let char_count = trimmed.chars().count();
    let ascii_count = trimmed
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\t')
        .count();
    if ascii_count < min_ascii_chars {
        let prev_delim = (run_start >= 2 && is_utf16le_delim(slice, run_start - 2))
            || (run_start == 2 && slice[0] == 0xFF && slice[1] == 0xFE)
            || (run_start < 2 && slice.len() <= 512);
        let next_delim = (run_end + 2 <= slice.len() && is_utf16le_delim(slice, run_end))
            || (run_end + 2 > slice.len() && slice.len() <= 512);

        if ascii_count == 0 {
            // 防止将纯 ASCII 英文单词（如 "parameters"）按偶数字节误拆为 UTF-16LE CJK 乱码
            let all_ascii_word = slice[run_start..run_end]
                .iter()
                .all(|&b| is_ascii_word_like_byte(b));
            if all_ascii_word && !(prev_delim && next_delim) {
                return;
            }
        }

        // 2 字符短 CJK 表项需双侧或小缓冲边界定界；3..11 字符需至少一侧 UTF-16LE 控制/NUL 边界，杜绝 PNG 压缩熵噪声
        if char_count <= 2 {
            if !(prev_delim && next_delim) {
                return;
            }
        } else if char_count < 12 && !(prev_delim || next_delim) {
            return;
        }
    }
    out.push(trimmed.to_string());
}

fn is_gb2312_pair(b0: u8, b1: u8) -> bool {
    ((0xB0..=0xF7).contains(&b0) || (0xA1..=0xA9).contains(&b0)) && (0xA1..=0xFE).contains(&b1)
}

fn extract_gb18030_runs(slice: &[u8], utf8_cjk_spans: &[(usize, usize)]) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current = String::new();
    let mut run_start = 0usize;
    let mut i = 0usize;

    let overlaps_utf8_cjk = |start: usize, end: usize| {
        utf8_cjk_spans
            .iter()
            .any(|&(s, e)| start < e && end > s)
    };

    while i < slice.len() {
        let b = slice[i];
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            if current.is_empty() {
                run_start = i;
            }
            current.push(b as char);
            i += 1;
            continue;
        }
        if i + 1 < slice.len() && is_gb2312_pair(b, slice[i + 1]) {
            if let Some(decoded) =
                GB18030.decode_without_bom_handling_and_without_replacement(&slice[i..i + 2])
            {
                let ch = decoded.chars().next();
                if let Some(c) = ch {
                    if decoded.chars().count() == 1 && is_binary_string_char(c) {
                        if current.is_empty() {
                            run_start = i;
                        }
                        current.push(c);
                        i += 2;
                        continue;
                    }
                }
            }
        }
        maybe_push_gb_run(slice, run_start, i, &current, &overlaps_utf8_cjk, &mut runs);
        current.clear();
        i += 1;
    }
    maybe_push_gb_run(
        slice,
        run_start,
        slice.len(),
        &current,
        &overlaps_utf8_cjk,
        &mut runs,
    );
    runs
}

fn maybe_push_gb_run(
    slice: &[u8],
    run_start: usize,
    run_end: usize,
    current: &str,
    overlaps_utf8_cjk: &dyn Fn(usize, usize) -> bool,
    out: &mut Vec<String>,
) {
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return;
    }
    let cjk_count = trimmed.chars().filter(|&c| is_cjk_ideograph(c)).count();
    if cjk_count < 2 || overlaps_utf8_cjk(run_start, run_end) {
        return;
    }
    let mut max_consec_cjk = 0usize;
    let mut cur_consec_cjk = 0usize;
    let mut ascii_word_count = 0usize;
    for ch in trimmed.chars() {
        if is_cjk_ideograph(ch) {
            cur_consec_cjk += 1;
            max_consec_cjk = max_consec_cjk.max(cur_consec_cjk);
        } else {
            cur_consec_cjk = 0;
            if ch.is_ascii_alphanumeric()
                || matches!(ch, ' ' | ':' | '.' | ',' | '-' | '_' | '/' | '=')
            {
                ascii_word_count += 1;
            }
        }
    }
    let prev_delim = (run_start > 0 && matches!(slice[run_start - 1], 0x00 | b'\r' | b'\n' | b'\t'))
        || (run_start == 0 && slice.len() <= 512);
    let next_delim = (run_end < slice.len()
        && matches!(slice[run_end], 0x00 | b'\r' | b'\n' | b'\t'))
        || (run_end == slice.len() && slice.len() <= 512);
    if (cjk_count >= 6 && max_consec_cjk >= 3)
        || (cjk_count >= 3 && max_consec_cjk >= 2 && (prev_delim || next_delim))
        || (cjk_count >= 2
            && max_consec_cjk >= 2
            && ((prev_delim && next_delim) || ascii_word_count >= 6))
    {
        out.push(trimmed.to_string());
    }
}

/// 若为 PNG 文件，仅抽取非压缩元数据块（tEXt/iTXt/eXIf 等）避免 IDAT 压缩字节污染检索文本
fn extract_png_metadata_text(slice: &[u8]) -> Option<String> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !slice.starts_with(PNG_SIG) || slice.len() < 16 {
        return None;
    }
    let mut pos = 8usize;
    let mut parts = Vec::new();
    let mut saw_chunk = false;
    while pos + 12 <= slice.len() {
        let chunk_len =
            u32::from_be_bytes([slice[pos], slice[pos + 1], slice[pos + 2], slice[pos + 3]])
                as usize;
        let chunk_type = &slice[pos + 4..pos + 8];
        if !chunk_type.iter().all(|b| b.is_ascii_alphabetic()) {
            break;
        }
        saw_chunk = true;
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(chunk_len).min(slice.len());
        let payload = &slice[data_start..data_end];
        if matches!(chunk_type, b"tEXt" | b"iTXt" | b"eXIf") {
            for (_, _, run) in extract_ascii_and_utf8_runs(payload, 4, 2) {
                parts.push(run);
            }
        }
        if chunk_type == b"IEND" || data_start + chunk_len + 4 > slice.len() {
            break;
        }
        pos = data_start + chunk_len + 4;
    }
    if saw_chunk {
        Some(parts.join("\n"))
    } else {
        None
    }
}

/// 抽取文件前 4 KB 的真实 Strings 预览（纯文本优先直接解码，二进制提取 >=4 ASCII 或 >=2 CJK 连续可打印片段）。
/// 返回 `(预览文本, 是否存在可见字符串)`；若为 `false`，UI 自动回退展示 Hex。
pub fn extract_strings_4kb(bytes: &[u8]) -> (String, bool) {
    extract_strings_window(bytes)
}

/// 抽取任意 4 KB 窗口字节的 Strings 预览，供 SQLite/块设备按页懒加载使用。
pub fn extract_strings_window(bytes: &[u8]) -> (String, bool) {
    let slice = &bytes[..bytes.len().min(PREVIEW_BYTES_LIMIT)];
    if slice.is_empty() {
        return ("(空文件，无字节内容)".to_string(), false);
    }

    if let Some(t) = try_decode_clean_utf16le(slice) {
        return (t, true);
    }
    if let Some(t) = try_decode_clean_utf8(slice) {
        return (t, true);
    }
    if let Some(t) = try_decode_clean_gb18030(slice) {
        return (t, true);
    }

    let utf8_runs = extract_ascii_and_utf8_runs(slice, 4, 2);
    let utf8_cjk_spans: Vec<(usize, usize)> = utf8_runs
        .iter()
        .filter(|(_, _, r)| r.chars().any(is_cjk_ideograph))
        .map(|(s, e, _)| (*s, *e))
        .collect();

    let mut seen = HashSet::new();
    let mut combined = Vec::new();
    for run in utf8_runs
        .into_iter()
        .map(|(_, _, r)| r)
        .chain(extract_utf16le_runs(slice, 4, 2))
        .chain(extract_gb18030_runs(slice, &utf8_cjk_spans))
    {
        if seen.insert(run.clone()) {
            combined.push(run);
        }
    }

    if combined.is_empty() {
        (
            "(未提取到长度 >= 4 的可见 Strings 片段，请查看 Hex 视图)".to_string(),
            false,
        )
    } else {
        (combined.join("\n"), true)
    }
}

/// 构建用于关键词检索与正则匹配的跨编码文本（覆盖高置信度 UTF-8 / UTF-16LE / GB18030 连续可打印片段，彻底消除二进制乱码膨胀）。
pub fn extract_searchable_text(bytes: &[u8]) -> String {
    extract_searchable_text_with_limits(bytes, SEARCH_TEXT_BYTES_LIMIT, usize::MAX)
}

/// 按需深度文本提取（面向 `seatool_read_file_window(mode="extracted_text")` 等按需调用，不受 256 KiB 入库扫描截断限制）。
pub fn extract_searchable_text_deep(
    bytes: &[u8],
    max_scan_bytes: usize,
    max_out_bytes: usize,
) -> String {
    extract_searchable_text_with_limits(bytes, max_scan_bytes, max_out_bytes)
}

fn extract_searchable_text_with_limits(
    bytes: &[u8],
    max_scan_bytes: usize,
    max_out_bytes: usize,
) -> String {
    let slice = &bytes[..bytes.len().min(max_scan_bytes)];
    if slice.is_empty() || max_out_bytes == 0 {
        return String::new();
    }
    if let Some(png_text) = extract_png_metadata_text(slice) {
        return png_text;
    }

    let mut parts = Vec::new();
    let mut cur_len = 0usize;
    if let Some(t) = try_decode_clean_utf16le(slice) {
        parts.push(t);
    } else if let Some(t) = try_decode_clean_utf8(slice) {
        parts.push(t);
    } else if let Some(t) = try_decode_clean_gb18030(slice) {
        parts.push(t);
    } else {
        let utf8_runs = extract_ascii_and_utf8_runs(slice, 4, 2);
        let utf8_cjk_spans: Vec<(usize, usize)> = utf8_runs
            .iter()
            .filter(|(_, _, r)| r.chars().any(is_cjk_ideograph))
            .map(|(s, e, _)| (*s, *e))
            .collect();
        let mut seen = HashSet::new();
        for run in utf8_runs
            .into_iter()
            .map(|(_, _, r)| r)
            .chain(extract_utf16le_runs(slice, 4, 2))
            .chain(extract_gb18030_runs(slice, &utf8_cjk_spans))
        {
            if seen.insert(run.clone()) {
                let add = run.len() + usize::from(!parts.is_empty());
                if cur_len.saturating_add(add) > max_out_bytes {
                    break;
                }
                cur_len = cur_len.saturating_add(add);
                parts.push(run);
            }
        }
    }
    let mut joined = parts.join("\n");
    if joined.len() > max_out_bytes {
        let mut end = max_out_bytes;
        while end > 0 && !joined.is_char_boundary(end) {
            end -= 1;
        }
        joined.truncate(end);
    }
    joined
}

/// 校验 Luhn Mod-10 算法
pub(crate) fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

/// 校验银行卡号（IIN 62/4/51-55 + 长度 16..=19 + 非全同数字 + Luhn Mod-10）
pub(crate) fn is_valid_bank_card(digits: &str) -> bool {
    let rb = digits.as_bytes();
    if !(16..=19).contains(&rb.len()) || !rb.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let iin_ok = rb.starts_with(b"62")
        || rb[0] == b'4'
        || (rb[0] == b'5' && (b'1'..=b'5').contains(&rb[1]));
    if !iin_ok {
        return false;
    }
    if rb.iter().all(|&b| b == rb[0]) {
        return false;
    }
    luhn_valid(digits)
}

/// 过滤 XML / OOXML / W3C / PURL 等文档模板命名空间噪声 URL
pub(crate) fn is_noise_namespace_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("ftp://"))
        .unwrap_or(&lower);
    let host = without_scheme
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    matches!(
        host,
        "schemas.openxmlformats.org"
            | "schemas.microsoft.com"
            | "www.w3.org"
            | "w3.org"
            | "purl.org"
            | "purl.oclc.org"
            | "ns.adobe.com"
            | "schemas.xmlsoap.org"
    ) || host.ends_with(".schemas.openxmlformats.org")
        || host.ends_with(".schemas.microsoft.com")
}

/// 六类确定性敏感线索正则引擎：
/// `IP` / `邮箱` / `URL` / `手机号` / `银行卡` / `凭据`
pub fn extract_ioc_clues(text: &str) -> Vec<IocClue> {
    static RE_IP: OnceLock<Regex> = OnceLock::new();
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_CRED: OnceLock<Regex> = OnceLock::new();

    let re_ip = RE_IP.get_or_init(|| {
        Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b",
        )
        .unwrap()
    });
    let re_email = RE_EMAIL
        .get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());
    let re_url = RE_URL.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:https?://|ftp://)[^\s"'<>]+|\b(?:[a-z0-9-]+\.)+(?:org|com|net|cn|io|gov)\b"#,
        )
        .unwrap()
    });
    let re_cred = RE_CRED.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:password|passwd|pwd|ftp_login|api_key|token|secret)\s*[:=]\s*[^\s,;]+",
        )
        .unwrap()
    });

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut push_clue = |category: &str, value: &str| {
        let key = (category.to_string(), value.to_string());
        if seen.insert(key) {
            out.push(IocClue {
                category: category.to_string(),
                value: value.to_string(),
            });
        }
    };

    let bytes = text.as_bytes();

    // 1. IP（带可选端口）
    for m in re_ip.find_iter(text) {
        let prev_dot = m.start() > 0 && bytes[m.start() - 1] == b'.';
        let next_bad = m.end() < bytes.len()
            && (bytes[m.end()] == b'.' || bytes[m.end()].is_ascii_digit());
        if !prev_dot && !next_bad {
            push_clue("IP", m.as_str());
        }
    }

    // 2. 邮箱（并记录匹配区间以排除后续 URL 误匹配邮箱域名）
    let mut email_ranges = Vec::new();
    for m in re_email.find_iter(text) {
        email_ranges.push((m.start(), m.end()));
        push_clue("邮箱", m.as_str());
    }

    // 3. URL（排除邮箱后缀及 XML/OOXML 命名空间噪声 URL）
    for m in re_url.find_iter(text) {
        let overlaps_email = email_ranges
            .iter()
            .any(|&(es, ee)| m.start() >= es && m.end() <= ee);
        let preceded_by_at = m.start() > 0 && bytes[m.start() - 1] == b'@';
        if overlaps_email || preceded_by_at {
            continue;
        }
        let cleaned = m
            .as_str()
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']' | '"' | '\''));
        if !cleaned.is_empty() && !is_noise_namespace_url(cleaned) {
            push_clue("URL", cleaned);
        }
    }

    // 4 & 5. 手机号 `(?<!\d)1[3-9]\d{9}(?!\d)` 与 银行卡（强制 Luhn Mod-10 + IIN）
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let run = &text[start..i];
        let rb = run.as_bytes();
        if rb.len() == 11 && rb[0] == b'1' && (b'3'..=b'9').contains(&rb[1]) {
            push_clue("手机号", run);
        } else if is_valid_bank_card(run) {
            push_clue("银行卡", run);
        }
    }

    // 5.5 固定电话 / 区域短号（如 010-12345678 / 0755-88886666 / 430-232213 / 430-2334121）
    static RE_LANDLINE: OnceLock<Regex> = OnceLock::new();
    let re_landline = RE_LANDLINE.get_or_init(|| {
        Regex::new(r"(?:^|[^\d-])((?:0\d{2,3}|\d{3,4})-\d{6,8})(?:$|[^\d-])").unwrap()
    });
    for caps in re_landline.captures_iter(text) {
        if let Some(m) = caps.get(1) {
            let raw = m.as_str();
            if let Some((area, sub)) = raw.split_once('-') {
                let is_year_like = area.len() == 4
                    && !area.starts_with('0')
                    && (area.starts_with("19") || area.starts_with("20"));
                let sub_b = sub.as_bytes();
                let all_same_sub = !sub_b.is_empty() && sub_b.iter().all(|&b| b == sub_b[0]);
                if !is_year_like && !all_same_sub {
                    push_clue("电话", raw);
                }
            }
        }
    }

    // 6. 凭据
    for m in re_cred.find_iter(text) {
        let cleaned = m
            .as_str()
            .trim_end_matches(|c| matches!(c, '.' | '"' | '\'' | ')'));
        push_clue("凭据", cleaned);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_strings_window_paging_work() {
        let data = b"hello_window_payload_1234";
        let hex = format_hex_window(data, 0x1000);
        assert!(hex.starts_with("00001000  "));
        let (s, has) = extract_strings_window(data);
        assert!(has);
        assert!(s.contains("hello_window_payload_1234"));
    }

    #[test]
    fn binary_png_stream_produces_no_gb18030_garbage_kanji() {
        // 构造真实 PNG 头 + tEXt 块 + 高熵伪随机 IDAT 块
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let ihdr_data = [0u8; 13];
        png.extend_from_slice(&(ihdr_data.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&ihdr_data);
        png.extend_from_slice(&[0u8; 4]);

        let text_data = b"parameters\x00steps: 20, sampler: Euler a";
        png.extend_from_slice(&(text_data.len() as u32).to_be_bytes());
        png.extend_from_slice(b"tEXt");
        png.extend_from_slice(text_data);
        png.extend_from_slice(&[0u8; 4]);

        let mut idat = Vec::with_capacity(65536);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..65536 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            idat.push((x >> 24) as u8);
        }
        png.extend_from_slice(&(idat.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&idat);
        png.extend_from_slice(&[0u8; 4]);

        let text = extract_searchable_text(&png);
        assert!(text.contains("parameters"));
        assert!(text.contains("steps: 20, sampler: Euler a"));
        assert!(!text.chars().any(is_cjk_ideograph));

        // 无 PNG 头的纯随机高熵二进制也不得产生大段 GB18030 汉字垃圾
        let raw_text = extract_searchable_text(&idat);
        let cjk_count = raw_text.chars().filter(|&c| is_cjk_ideograph(c)).count();
        assert!(cjk_count < 64, "too many false CJK chars in random stream: {cjk_count}");
    }

    #[test]
    fn utf16le_extracts_short_cjk_table_cells_and_fullwidth_punct() {
        let mut buf = vec![0x07, 0x00]; // Word table cell delimiter
        for u in "姓名：张三！".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&[0x07, 0x00]);
        for u in "金额".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&[0x0D, 0x00]);

        let (preview, has_vis) = extract_strings_4kb(&buf);
        assert!(has_vis);
        assert!(preview.contains("姓名：张三！"), "got: {preview}");
        assert!(preview.contains("金额"), "got: {preview}");

        let search = extract_searchable_text(&buf);
        assert!(search.contains("姓名：张三！"));
        assert!(search.contains("金额"));
    }

    #[test]
    fn ioc_clues_enforce_luhn_and_filter_xml_namespaces() {
        let sample = "
            card_bad=6222021900047712889
            card_zero=0000000000000000
            card_ok=6222021900047712880
            ns1=http://schemas.openxmlformats.org/drawingml/2006/main
            ns2=https://schemas.microsoft.com/office/word/2010/wordprocessingCanvas
            ns3=http://www.w3.org/2001/XMLSchema-instance
            ns4=http://purl.org/dc/elements/1.1/
            real=https://c2.example.cn/api/v1
        ";
        let clues = extract_ioc_clues(sample);
        let cards: Vec<&str> = clues
            .iter()
            .filter(|c| c.category == "银行卡")
            .map(|c| c.value.as_str())
            .collect();
        assert_eq!(cards, vec!["6222021900047712880"]);

        let urls: Vec<&str> = clues
            .iter()
            .filter(|c| c.category == "URL")
            .map(|c| c.value.as_str())
            .collect();
        assert_eq!(urls, vec!["https://c2.example.cn/api/v1"]);
    }
}
