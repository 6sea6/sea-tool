//! 4 KB 分块 Strings/Hex 读取与六类确定性敏感线索正则提取引擎
//! 严格避免生成任何编造语义摘要，仅忠实展示真实解码原文、>=4 字符可见片段、Hex 与命中线索。

use crate::types::IocClue;
use encoding_rs::{GB18030, UTF_16LE};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub const PREVIEW_BYTES_LIMIT: usize = 4096;
pub const SEARCH_TEXT_BYTES_LIMIT: usize = 256 * 1024;

/// 格式化前 4 KB 字节为标准十六进制 + ASCII 对照视图（每行 16 字节，大写 Hex）
pub fn format_hex_4kb(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(PREVIEW_BYTES_LIMIT)];
    if slice.is_empty() {
        return "(空数据流：0 字节)".to_string();
    }
    let mut out = String::with_capacity(slice.len() * 5);
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let offset = row_idx * 16;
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

fn try_decode_clean_utf8(slice: &[u8]) -> Option<String> {
    // 兼容 4 KB 截断处可能切断最后一个多字节 UTF-8 字符的边界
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
    // 无 BOM 时仅当存在明显 ASCII-in-UTF16LE 模式（奇数位大量为 0x00 且偶数位可打印）才识别为纯 UTF-16LE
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
            // 仅当包含非 ASCII 汉字或高比例文本字符时采纳 GB18030 纯文本判定
            let has_cjk = s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c));
            if (has_cjk || s.is_ascii()) && !s.trim().is_empty() && printable_ratio(s) >= 0.90 {
                return Some(s.replace("\r\n", "\n"));
            }
            return None;
        }
    }
    None
}

fn is_binary_string_char(c: char) -> bool {
    (' '..='~').contains(&c) || ('\u{4E00}'..='\u{9FFF}').contains(&c) || c == '\t'
}

fn extract_ascii_and_utf8_runs(slice: &[u8], min_chars: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current = String::new();
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            current.push(b as char);
            i += 1;
            continue;
        }
        if b >= 0xC2 {
            // 尝试按 UTF-8 汉字提取
            let remain = &slice[i..slice.len().min(i + 4)];
            let mut matched_len = 0usize;
            for len in 2..=remain.len() {
                if let Ok(ch_str) = std::str::from_utf8(&remain[..len]) {
                    if let Some(ch) = ch_str.chars().next() {
                        if ('\u{4E00}'..='\u{9FFF}').contains(&ch)
                            || ('\u{3000}'..='\u{303F}').contains(&ch)
                            || ('\u{FF00}'..='\u{FFEF}').contains(&ch)
                        {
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
        if current.chars().count() >= min_chars {
            let trimmed = current.trim();
            if trimmed.chars().count() >= min_chars {
                runs.push(trimmed.to_string());
            }
        }
        current.clear();
        i += 1;
    }
    if current.chars().count() >= min_chars {
        let trimmed = current.trim();
        if trimmed.chars().count() >= min_chars {
            runs.push(trimmed.to_string());
        }
    }
    runs
}

fn extract_utf16le_runs(slice: &[u8], min_chars: usize) -> Vec<String> {
    let mut runs = Vec::new();
    for align in [0usize, 1usize] {
        if slice.len() <= align + 1 {
            continue;
        }
        let mut current = String::new();
        for pair in slice[align..].chunks_exact(2) {
            let code = u16::from_le_bytes([pair[0], pair[1]]);
            if let Some(ch) = char::from_u32(code as u32) {
                if is_binary_string_char(ch)
                    && (code < 0x80 || ('\u{4E00}'..='\u{9FFF}').contains(&ch))
                {
                    current.push(ch);
                    continue;
                }
            }
            if current.chars().count() >= min_chars {
                let trimmed = current.trim();
                if trimmed.chars().count() >= min_chars {
                    runs.push(trimmed.to_string());
                }
            }
            current.clear();
        }
        if current.chars().count() >= min_chars {
            let trimmed = current.trim();
            if trimmed.chars().count() >= min_chars {
                runs.push(trimmed.to_string());
            }
        }
    }
    runs
}

/// 抽取文件前 4 KB 的真实 Strings 预览（纯文本优先直接解码，二进制提取 >=4 字符连续可打印/汉字片段）。
/// 返回 `(预览文本, 是否存在可见字符串)`；若为 `false`，UI 自动回退展示 Hex。
pub fn extract_strings_4kb(bytes: &[u8]) -> (String, bool) {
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

    let mut seen = HashSet::new();
    let mut combined = Vec::new();
    for run in extract_ascii_and_utf8_runs(slice, 4)
        .into_iter()
        .chain(extract_utf16le_runs(slice, 4))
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

/// 构建用于关键词检索与正则匹配的跨编码文本（同时覆盖 UTF-8 / GB18030 与 UTF-16LE 字符串）。
pub fn extract_searchable_text(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(SEARCH_TEXT_BYTES_LIMIT)];
    if slice.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    if let Some(t) = try_decode_clean_utf16le(slice) {
        parts.push(t);
    } else if let Some(t) = try_decode_clean_utf8(slice) {
        parts.push(t);
    } else if let Some(t) = try_decode_clean_gb18030(slice) {
        parts.push(t);
    } else {
        let ascii_runs = extract_ascii_and_utf8_runs(slice, 4);
        if !ascii_runs.is_empty() {
            parts.push(ascii_runs.join("\n"));
        }
        let u16_runs = extract_utf16le_runs(slice, 4);
        if !u16_runs.is_empty() {
            parts.push(u16_runs.join("\n"));
        }
        // 补充 GB18030 连续字节以兼容混合/部分损坏文档中的中文检索
        let (gb_lossy, _, _) = GB18030.decode(slice);
        let gb_cjk: String = gb_lossy
            .chars()
            .filter(|c| is_text_char_printable(*c))
            .collect();
        if gb_cjk.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c)) {
            parts.push(gb_cjk);
        }
    }
    parts.join("\n")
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

    // 3. URL（显式排除含 `@` 的邮箱域名后缀）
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
        if !cleaned.is_empty() {
            push_clue("URL", cleaned);
        }
    }

    // 4 & 5. 手机号 `(?<!\d)1[3-9]\d{9}(?!\d)` 与 银行卡 `(?<!\d)(?:62|4\d|5[1-5])\d{14,17}(?!\d)`
    // 通过遍历连续十进制数字段等价实现精确数字边界判定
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
        } else if (16..=19).contains(&rb.len())
            && (rb.starts_with(b"62")
                || rb[0] == b'4'
                || (rb[0] == b'5' && (b'1'..=b'5').contains(&rb[1])))
        {
            push_clue("银行卡", run);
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
