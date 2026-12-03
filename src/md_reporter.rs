//! 纯 Markdown (.md) 报告与全盘文件哈希清单 (.csv) 导出模块
//! 严格遵守合规红线 #6：报告模块仅输出标准纯文本 Markdown (.md) 或 CSV 清单，严禁任何 HTML 导出。

use crate::audit_logger::{append_log, AuditEntry, AuditStatus};
use crate::case_store::CaseMeta;
use crate::types::{
    AuditChainReport, CarvedHit, CrossSourceHashCollision, CrossSourceIocCollision,
    EvidenceBookmark, EvidenceEdge, EvidenceKind, FileAnnotation, FindingRecord, FindingStatus,
    ForensicFileEntry, HostArtifactRecord, VolumeAnalysis,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn escape_csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// 严禁导出 `.html` / `.htm` 格式（合规红线 #6）
fn reject_html_path(dest: &Path) -> Result<(), String> {
    let is_html_ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
        .unwrap_or(false);
    let is_html_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            let lower = n.trim().to_ascii_lowercase();
            lower.ends_with(".html") || lower.ends_with(".htm")
        })
        .unwrap_or(false);
    if is_html_ext || is_html_name {
        return Err(
            "合规红线拦截：仅允许导出纯 Markdown (.md) 报告或 CSV 清单，禁止导出 HTML 格式。"
                .to_string(),
        );
    }
    Ok(())
}

/// 将任意含时区偏移或裸 UTC 时间戳规范化为统一的 `YYYY-MM-DD HH:MM:SS UTC` 格式。
pub fn normalize_csv_utc_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return "-".to_string();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S UTC").to_string();
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S %:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return dt.with_timezone(&Utc).format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
    }
    let without_utc = trimmed
        .strip_suffix("UTC")
        .or_else(|| trimmed.strip_suffix("utc"))
        .or_else(|| trimmed.strip_suffix("(UTC)"))
        .map(str::trim)
        .unwrap_or(trimmed);
    if let Ok(naive) = NaiveDateTime::parse_from_str(without_utc, "%Y-%m-%d %H:%M:%S") {
        return format!("{} UTC", naive.format("%Y-%m-%d %H:%M:%S"));
    }
    trimmed.to_string()
}

use crate::timeline::TimelineBucket;

fn format_timeline_summary_md(total: usize, buckets: &[TimelineBucket]) -> Option<String> {
    if total == 0 {
        return None;
    }
    let anomalies: Vec<&TimelineBucket> = buckets.iter().filter(|b| b.is_burst_anomaly).collect();
    let mut lines = vec![format!(
        "- 共聚合 **{}** 条时间线事件，切分为 **{}** 个 60s 时间窗口，其中检出 **{}** 处 MAD 突发异常窗口（`M_i >= 3.5`）。",
        total,
        buckets.len(),
        anomalies.len()
    )];
    for b in anomalies.iter().take(10) {
        lines.push(format!(
            "  - 突发窗口 `{}` UTC：{} 条事件（修正 Z = {:.2}）",
            b.bucket_start_utc, b.event_count, b.modified_z_score
        ));
    }
    if anomalies.len() > 10 {
        lines.push(format!(
            "  - 另有 {} 个异常窗口未展开。",
            anomalies.len() - 10
        ));
    }
    Some(lines.join("\n"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct MarkdownRenderBlock {
    pub kind: i32, // 0=H1, 1=H2, 2=H3, 3=Quote, 4=Paragraph, 5=Bullet, 6=TableHeader, 7=TableRow, 8=CodeBlock, 9=Rule
    pub text: String,
    pub lead: String,
    pub marker: String,
    pub indent_level: i32,
    pub alt_row: bool,
    pub is_last_row: bool,
    pub col_count: i32,
    pub cells: [String; 8],
    pub stretches: [f32; 8],
    pub monospace: [bool; 8],
    pub align_right: [bool; 8],
}

impl Default for MarkdownRenderBlock {
    fn default() -> Self {
        Self {
            kind: 4,
            text: String::new(),
            lead: String::new(),
            marker: String::new(),
            indent_level: 0,
            alt_row: false,
            is_last_row: false,
            col_count: 0,
            cells: Default::default(),
            stretches: [1.0; 8],
            monospace: [false; 8],
            align_right: [false; 8],
        }
    }
}

const MAX_MD_TABLE_COLS: usize = 8;
const MAX_PREVIEW_TABLE_ROWS: usize = 500;

fn clean_inline_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let ch = chars[i];

        // 1. Backslash escapes (\|, \*, \`, \_, \\)
        if ch == '\\' && i + 1 < len {
            let next = chars[i + 1];
            if matches!(next, '|' | '*' | '`' | '_' | '\\' | '[' | ']') {
                out.push(next);
                i += 2;
                continue;
            }
        }

        // 2. Inline code spans `...` (unescape GFM table `\|` inside code spans)
        if ch == '`' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '`') {
                let end = i + 1 + rel_end;
                let mut k = i + 1;
                while k < end {
                    if chars[k] == '\\' && k + 1 < end && chars[k + 1] == '|' {
                        out.push('|');
                        k += 2;
                    } else {
                        out.push(chars[k]);
                        k += 1;
                    }
                }
                i = end + 1;
                continue;
            }
        }

        // 3. Bold spans **...**
        if ch == '*' && i + 1 < len && chars[i + 1] == '*' {
            let mut j = i + 2;
            let mut found = None;
            while j + 1 < len {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '*' && chars[j + 1] == '*' {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end) = found {
                let inner: String = chars[i + 2..end].iter().collect();
                out.push_str(&clean_inline_markdown(&inner));
                i = end + 2;
                continue;
            }
        }

        // 4. Underscore bold __...__ (preserve signature underline runs like ______)
        if ch == '_' && i + 1 < len && chars[i + 1] == '_' {
            let mut j = i + 2;
            let mut found = None;
            let mut has_non_underscore = false;
            while j + 1 < len {
                if chars[j] == '\\' {
                    j += 2;
                    has_non_underscore = true;
                    continue;
                }
                if chars[j] == '_' && chars[j + 1] == '_' {
                    if has_non_underscore {
                        found = Some(j);
                    }
                    break;
                }
                if chars[j] != '_' {
                    has_non_underscore = true;
                }
                j += 1;
            }
            if let Some(end) = found {
                let inner: String = chars[i + 2..end].iter().collect();
                out.push_str(&clean_inline_markdown(&inner));
                i = end + 2;
                continue;
            }
        }

        // 5. Markdown links [label](url)
        if ch == '[' {
            if let Some(rel_close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close_br = i + 1 + rel_close_br;
                if close_br + 1 < len && chars[close_br + 1] == '(' {
                    if let Some(rel_close_par) = chars[close_br + 2..].iter().position(|&c| c == ')') {
                        let close_par = close_br + 2 + rel_close_par;
                        let url: String = chars[close_br + 2..close_par].iter().collect();
                        if !url.contains(['\n', '\r']) {
                            let label: String = chars[i + 1..close_br].iter().collect();
                            out.push_str(&clean_inline_markdown(&label));
                            i = close_par + 1;
                            continue;
                        }
                    }
                }
            }
        }

        out.push(ch);
        i += 1;
    }

    out
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    for marker in ['-', '*', '_'] {
        let mut count = 0usize;
        let mut valid = true;
        for ch in trimmed.chars() {
            if ch == marker {
                count += 1;
            } else if !ch.is_whitespace() {
                valid = false;
                break;
            }
        }
        if valid && count >= 3 {
            return true;
        }
    }
    false
}

fn split_table_cells(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut start = 0;
    if chars.first() == Some(&'|') {
        start = 1;
    }

    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut i = start;
    let mut ended_with_unescaped_pipe = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() && chars[i + 1] == '|' {
            cur.push('\\');
            cur.push('|');
            i += 2;
            ended_with_unescaped_pipe = false;
            continue;
        }
        if ch == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
            ended_with_unescaped_pipe = i + 1 == chars.len();
            i += 1;
            continue;
        }
        cur.push(ch);
        ended_with_unescaped_pipe = false;
        i += 1;
    }
    if !ended_with_unescaped_pipe {
        cells.push(cur.trim().to_string());
    }
    cells
}

fn parse_table_separator(line: &str) -> Option<Vec<bool>> {
    let trimmed = line.trim();
    if !trimmed.contains('|') || !trimmed.contains('-') {
        return None;
    }
    let raw_cells = split_table_cells(trimmed);
    if raw_cells.is_empty() {
        return None;
    }
    let mut alignments = Vec::with_capacity(raw_cells.len());
    for cell in raw_cells {
        let c = cell.trim();
        if c.is_empty() {
            return None;
        }
        let body = c.strip_prefix(':').unwrap_or(c);
        let right = body.ends_with(':') && !c.starts_with(':');
        let dashes = body.strip_suffix(':').unwrap_or(body);
        if dashes.is_empty() || !dashes.chars().all(|ch| ch == '-') {
            return None;
        }
        alignments.push(right);
    }
    Some(alignments)
}

fn is_monospace_cell(raw_cell: &str, cleaned_cell: &str) -> bool {
    let raw = raw_cell.trim();
    let clean = cleaned_cell.trim();
    if clean.is_empty() || clean == "-" {
        return false;
    }
    if raw.starts_with('`') && raw.ends_with('`') && raw.len() >= 2 {
        return true;
    }
    if clean.starts_with("0x") || clean.starts_with("0X") || clean.starts_with("LBA #") {
        return true;
    }
    if let Some(rest) = clean.strip_prefix('#') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    if clean.len() >= 12 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    if clean.len() >= 19
        && clean.as_bytes().get(4) == Some(&b'-')
        && clean.as_bytes().get(7) == Some(&b'-')
        && clean.chars().take(4).all(|c| c.is_ascii_digit())
    {
        return true;
    }
    clean
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | '.' | '-' | '+' | ':'))
        && clean.chars().any(|c| c.is_ascii_digit())
}

fn visual_cell_width(s: &str) -> f32 {
    let w: f32 = s
        .chars()
        .map(|c| if c.is_ascii() { 1.0 } else { 1.8 })
        .sum();
    w.clamp(4.0, 36.0)
}

fn clamp_table_row_cells(raw_cells: Vec<String>, col_count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(col_count);
    for idx in 0..col_count {
        if idx + 1 == col_count && raw_cells.len() > col_count {
            let joined = raw_cells[idx..].join(" · ");
            out.push(joined);
        } else {
            out.push(raw_cells.get(idx).cloned().unwrap_or_default());
        }
    }
    out
}

fn parse_list_item(line: &str) -> Option<(i32, String, &str)> {
    let leading_spaces = line.chars().take_while(|&c| c == ' ').count();
    let indent_level = if leading_spaces >= 2 { 1 } else { 0 };
    let after_spaces = &line[leading_spaces..];

    for prefix in ["- ", "* ", "+ "] {
        if let Some(rest) = after_spaces.strip_prefix(prefix) {
            let marker = if indent_level > 0 { "◦" } else { "•" };
            return Some((indent_level, marker.to_string(), rest.trim_start()));
        }
    }

    let digit_len = after_spaces
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digit_len > 0 && digit_len <= 4 {
        let rem = &after_spaces[digit_len..];
        if let Some(rest) = rem.strip_prefix(". ") {
            let marker = format!("{}.", &after_spaces[..digit_len]);
            return Some((indent_level, marker, rest.trim_start()));
        }
    }
    None
}

fn split_bold_lead(raw_body: &str) -> (String, String) {
    if let Some(after_open) = raw_body.strip_prefix("**") {
        if let Some(end_idx) = after_open.find("**") {
            let label = &after_open[..end_idx];
            let after_close = &after_open[end_idx + 2..];
            if !label.is_empty() && label.chars().count() <= 26 {
                if let Some(rest) = after_close.strip_prefix('：') {
                    return (
                        format!("{}：", clean_inline_markdown(label)),
                        clean_inline_markdown(rest.trim_start()),
                    );
                }
                if let Some(rest) = after_close.strip_prefix(':') {
                    return (
                        format!("{}: ", clean_inline_markdown(label)),
                        clean_inline_markdown(rest.trim_start()),
                    );
                }
                if label.ends_with('：') || label.ends_with(':') {
                    return (
                        format!("{} ", clean_inline_markdown(label)),
                        clean_inline_markdown(after_close.trim_start()),
                    );
                }
            }
        }
    }
    (String::new(), clean_inline_markdown(raw_body))
}

/// 将纯 Markdown 文本解析为可用于桌面浏览模式渲染的结构化块列表。
pub fn parse_markdown_blocks(markdown: &str) -> Vec<MarkdownRenderBlock> {
    let normalized = markdown.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut blocks = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code blocks ```
        if trimmed.starts_with("```") {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() {
                if lines[i].trim().starts_with("```") {
                    i += 1;
                    break;
                }
                code_lines.push(lines[i]);
                i += 1;
            }
            blocks.push(MarkdownRenderBlock {
                kind: 8,
                text: code_lines.join("\n"),
                ..Default::default()
            });
            continue;
        }

        // Headings
        if let Some(rest) = trimmed.strip_prefix("#### ").or_else(|| trimmed.strip_prefix("### ")) {
            blocks.push(MarkdownRenderBlock {
                kind: 2,
                text: clean_inline_markdown(rest.trim()),
                ..Default::default()
            });
            i += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("## ") {
            blocks.push(MarkdownRenderBlock {
                kind: 1,
                text: clean_inline_markdown(rest.trim()),
                ..Default::default()
            });
            i += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# ") {
            blocks.push(MarkdownRenderBlock {
                kind: 0,
                text: clean_inline_markdown(rest.trim()),
                ..Default::default()
            });
            i += 1;
            continue;
        }

        // Horizontal rule
        if is_horizontal_rule(trimmed) {
            blocks.push(MarkdownRenderBlock {
                kind: 9,
                ..Default::default()
            });
            i += 1;
            continue;
        }

        // Blockquotes
        if trimmed.starts_with('>') {
            let mut quote_lines = Vec::new();
            while i < lines.len() {
                let qt = lines[i].trim();
                if !qt.starts_with('>') {
                    break;
                }
                let content = qt.strip_prefix('>').unwrap_or("");
                let content = content.strip_prefix(' ').unwrap_or(content).trim_end();
                quote_lines.push(clean_inline_markdown(content));
                i += 1;
            }
            blocks.push(MarkdownRenderBlock {
                kind: 3,
                text: quote_lines.join("\n"),
                ..Default::default()
            });
            continue;
        }

        // GFM pipe tables
        if trimmed.contains('|') && i + 1 < lines.len() {
            if let Some(sep_align) = parse_table_separator(lines[i + 1]) {
                let raw_headers = split_table_cells(trimmed);
                let col_count = raw_headers.len().clamp(1, MAX_MD_TABLE_COLS);
                let headers_raw_clamped = clamp_table_row_cells(raw_headers, col_count);
                let headers_clean: Vec<String> = headers_raw_clamped
                    .iter()
                    .map(|c| clean_inline_markdown(c))
                    .collect();

                let mut align_right = [false; 8];
                for c in 0..col_count {
                    align_right[c] = *sep_align.get(c).unwrap_or(&false);
                }

                i += 2;
                let mut raw_rows = Vec::new();
                while i < lines.len() {
                    let row_t = lines[i].trim();
                    if row_t.is_empty()
                        || !row_t.contains('|')
                        || row_t.starts_with('#')
                        || row_t.starts_with("```")
                        || row_t.starts_with('>')
                        || parse_table_separator(row_t).is_some()
                    {
                        break;
                    }
                    raw_rows.push(clamp_table_row_cells(split_table_cells(row_t), col_count));
                    i += 1;
                }

                let total_data_rows = raw_rows.len();
                let emitted_count = total_data_rows.min(MAX_PREVIEW_TABLE_ROWS);

                let mut col_widths = vec![4.0f32; col_count];
                for (c, h) in headers_clean.iter().enumerate() {
                    col_widths[c] = col_widths[c].max(visual_cell_width(h));
                }

                let mut cleaned_rows = Vec::with_capacity(emitted_count);
                let mut mono_rows = Vec::with_capacity(emitted_count);
                for raw_row in raw_rows.iter().take(emitted_count) {
                    let mut clean_cells = Vec::with_capacity(col_count);
                    let mut mono_flags = [false; 8];
                    for (c, raw_cell) in raw_row.iter().enumerate() {
                        let cleaned = clean_inline_markdown(raw_cell);
                        col_widths[c] = col_widths[c].max(visual_cell_width(&cleaned));
                        mono_flags[c] = is_monospace_cell(raw_cell, &cleaned);
                        clean_cells.push(cleaned);
                    }
                    cleaned_rows.push(clean_cells);
                    mono_rows.push(mono_flags);
                }

                let col_scores: Vec<f32> = col_widths.iter().map(|&w| w + 3.0).collect();
                let total_score: f32 = col_scores.iter().sum::<f32>().max(1.0);
                let mut stretches = [0.0f32; 8];
                for c in 0..col_count {
                    stretches[c] = col_scores[c] / total_score;
                }

                let mut header_cells_arr: [String; 8] = Default::default();
                for (c, h) in headers_clean.into_iter().enumerate() {
                    header_cells_arr[c] = h;
                }
                blocks.push(MarkdownRenderBlock {
                    kind: 6,
                    col_count: col_count as i32,
                    cells: header_cells_arr,
                    stretches,
                    align_right,
                    is_last_row: emitted_count == 0,
                    ..Default::default()
                });

                for (r_idx, (clean_cells, mono_flags)) in
                    cleaned_rows.into_iter().zip(mono_rows).enumerate()
                {
                    let mut row_arr: [String; 8] = Default::default();
                    for (c, val) in clean_cells.into_iter().enumerate() {
                        row_arr[c] = val;
                    }
                    blocks.push(MarkdownRenderBlock {
                        kind: 7,
                        alt_row: r_idx % 2 == 1,
                        is_last_row: r_idx + 1 == emitted_count,
                        col_count: col_count as i32,
                        cells: row_arr,
                        stretches,
                        monospace: mono_flags,
                        align_right,
                        ..Default::default()
                    });
                }

                if total_data_rows > MAX_PREVIEW_TABLE_ROWS {
                    blocks.push(MarkdownRenderBlock {
                        kind: 3,
                        text: format!(
                            "本表共 {total_data_rows} 行，浏览模式已展示前 {MAX_PREVIEW_TABLE_ROWS} 行以保持流畅；完整记录请点击「导出报告 (.md)」或切换至「源码」视图查看。"
                        ),
                        ..Default::default()
                    });
                }
                continue;
            }
        }

        // Bullet / ordered list items
        if let Some((indent_level, marker, raw_body)) = parse_list_item(line) {
            let (lead, text) = split_bold_lead(raw_body);
            blocks.push(MarkdownRenderBlock {
                kind: 5,
                text,
                lead,
                marker,
                indent_level,
                ..Default::default()
            });
            i += 1;
            continue;
        }

        // Paragraph lines merged cleanly
        let mut para = String::new();
        while i < lines.len() {
            let raw_p = lines[i];
            let pt = raw_p.trim();
            if pt.is_empty()
                || pt.starts_with('#')
                || pt.starts_with('>')
                || pt.starts_with("```")
                || is_horizontal_rule(pt)
                || parse_list_item(raw_p).is_some()
                || (pt.contains('|')
                    && i + 1 < lines.len()
                    && parse_table_separator(lines[i + 1]).is_some())
            {
                break;
            }
            if !para.is_empty() {
                if para.ends_with("  ") {
                    while para.ends_with(' ') {
                        para.pop();
                    }
                    para.push('\n');
                } else {
                    para.push(' ');
                }
            }
            para.push_str(raw_p.trim_start());
            i += 1;
        }
        if !para.is_empty() {
            blocks.push(MarkdownRenderBlock {
                kind: 4,
                text: clean_inline_markdown(para.trim_end()),
                ..Default::default()
            });
        }
    }

    blocks
}

fn truncate_cell_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return escape_md_cell(trimmed);
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    format!("{}...", escape_md_cell(&truncated))
}

fn format_u64_grouped(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn render_single_volume_section(md: &mut String, vol: &VolumeAnalysis) {
    md.push_str(&format!(
        "- **当前激活引导扇区 (DBR)**：`#{}`\n",
        vol.active_dbr_sector
    ));
    md.push_str(&format!(
        "- **逻辑扇区大小**：{} 字节\n",
        vol.container.logical_sector_size
    ));
    if let Some(vhd_ok) = vol.container.vhd_checksum_valid {
        md.push_str(&format!(
            "- **VHD 页脚校验和**：{}\n",
            if vhd_ok { "有效" } else { "**校验失败**" }
        ));
    }
    if vol.container.vhdx_log_replayed_pages > 0 {
        md.push_str(&format!(
            "- **VHDX 内存只读日志回放页数**：{} 页\n",
            vol.container.vhdx_log_replayed_pages
        ));
    }
    if vol.has_boot_anomaly || vol.sector0_sig_wiped {
        let msg = if vol.anomaly_message.trim().is_empty() {
            "检出 0x1FE 引导签名抹除或卷结构异常".to_string()
        } else {
            vol.anomaly_message.clone()
        };
        md.push_str(&format!("- **引导异常诊断记录**：{msg}\n"));
    } else {
        md.push_str("- **引导异常诊断记录**：未检出 0x1FE 签名抹除或空卷格式化异常\n");
    }
    md.push_str(&format!("- **解析引擎**：{}\n", vol.tsk_status));
    if !vol.candidate_dbrs.is_empty() {
        let list: Vec<String> = vol.candidate_dbrs.iter().map(|c| c.label.clone()).collect();
        md.push_str(&format!(
            "- **探测到的引导扇区候选**：{}\n",
            list.join("；")
        ));
    }
    md.push('\n');

    if !vol.partitions.is_empty() {
        md.push_str("| 分区序号 | 起始扇区 | 扇区总数 | 分区类型 | 可引导 |\n");
        md.push_str("| ---: | ---: | ---: | :--- | :--- |\n");
        for p in &vol.partitions {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                p.index,
                format_u64_grouped(p.start_sector),
                format_u64_grouped(p.sector_count),
                escape_md_cell(&p.type_desc),
                if p.bootable { "是" } else { "否" }
            ));
        }
        md.push('\n');
    }

    if !vol.struct_params.is_empty() {
        md.push_str("| 结构参数 | 精确数值 / 扇区偏移 |\n| :--- | :--- |\n");
        for kv in &vol.struct_params {
            md.push_str(&format!(
                "| {} | `{}` |\n",
                escape_md_cell(&kv.key),
                escape_md_cell(&kv.value)
            ));
        }
        md.push('\n');
    }
}

#[derive(Default)]
struct ReportExtras<'a> {
    host_artifacts: &'a [HostArtifactRecord],
    annotations: &'a [FileAnnotation],
    bookmarks: &'a [EvidenceBookmark],
    edges: &'a [EvidenceEdge],
    findings: &'a [FindingRecord],
    cross_source_iocs: &'a [CrossSourceIocCollision],
    cross_source_hashes: &'a [CrossSourceHashCollision],
    source_volumes: &'a [(String, VolumeAnalysis)],
    scope: ReportScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum ReportScope {
    #[default]
    All,
    Group(String),
    Source(String),
}

impl ReportScope {
    fn includes(&self, src: &crate::case_store::SourceEvidenceMeta) -> bool {
        match self {
            Self::All => true,
            Self::Source(id) => id.trim().is_empty() || src.source_id == id.trim(),
            Self::Group(name) => {
                let group = name.trim().trim_end_matches('/');
                group.is_empty() || src.group_name == group
                    || src.group_name.strip_prefix(group).is_some_and(|rest| rest.starts_with('/'))
            }
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::All => "整案全量范围".to_string(),
            Self::Group(g) => format!("按主体分组：{g}"),
            Self::Source(s) => format!("按单个检材：{s}"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ReportRenderOptions {
    pub concise_only: bool,
    pub backfill_pending_hashes: bool,
    pub scope: ReportScope,
}

pub struct CaseReportSnapshot {
    pub markdown: String,
    pub logs: Vec<AuditEntry>,
    pub chain: Option<AuditChainReport>,
}

const MAX_ON_DEMAND_HASH_BACKFILL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REPORT_BACKFILL_BATCH: usize = 2000;
const MAX_REPORT_BACKFILL_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

fn needs_hash_backfill(f: &ForensicFileEntry) -> bool {
    (f.sha256.is_empty() || f.sha256 == "Pending")
        && f.size <= MAX_ON_DEMAND_HASH_BACKFILL_BYTES
        && (!f.extent_blob.is_empty() || f.size == 0)
        && f.recoverability_state != "IndexSlack"
        && f.recoverability_state != "Overwritten"
}

/// Inspects pending file hashes on demand from the case's read-only evidence image
/// (up to 64 MiB per file and 250 files per export) and persists results back to SQLite.
pub fn backfill_pending_hashes_for_case(
    case_dir: &Path,
    files: &mut [ForensicFileEntry],
) -> usize {
    let pending_indices: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, f)| needs_hash_backfill(f))
        .map(|(idx, _)| idx)
        .take(MAX_REPORT_BACKFILL_BATCH)
        .collect();
    if pending_indices.is_empty() {
        return 0;
    }
    let Ok(meta) = crate::case_store::load_case_meta(case_dir) else {
        return 0;
    };
    let pool = crate::block_dev::DevicePool::new(8);
    let mut budget_remaining = MAX_REPORT_BACKFILL_TOTAL_BYTES;
    let mut updated = Vec::with_capacity(pending_indices.len());
    for idx in pending_indices {
        let entry = &mut files[idx];
        if entry.size > budget_remaining && !updated.is_empty() {
            continue;
        }
        let src_meta = meta
            .entry_source(&entry.source_id)
            .filter(|s| {
                matches!(
                    s.kind,
                    EvidenceKind::DiskImage | EvidenceKind::CompositeDisk
                )
            });
        let Some(src_meta) = src_meta else {
            continue;
        };
        let Ok(dev) = pool.get_or_open(case_dir, src_meta) else {
            continue;
        };
        budget_remaining = budget_remaining.saturating_sub(entry.size);
        crate::fs::inspect_entry_on_demand(dev.as_ref(), entry);
        if !entry.sha256.is_empty() && entry.sha256 != "Pending" {
            updated.push(entry.clone());
        }
    }
    if updated.is_empty() {
        return 0;
    }
    match crate::case_sqlite::CaseSqliteStore::open_or_create(case_dir) {
        Ok(store) => store.update_file_inspection_batch(&updated).unwrap_or(0),
        Err(_) => 0,
    }
}

/// Inspects a single file by ID on demand (computing SHA-256 / MD5 / BLAKE3 and header magic)
/// and persists the computed fields back to `files` when still `Pending`.
pub fn inspect_and_persist_file_id(
    case_dir: &Path,
    pool: &crate::block_dev::DevicePool,
    file_id: usize,
) -> Result<Option<ForensicFileEntry>, String> {
    let store = crate::case_sqlite::CaseSqliteStore::open_or_create(case_dir)?;
    let Some(mut entry) = store.get_file_by_id(file_id)? else {
        return Ok(None);
    };
    if !needs_hash_backfill(&entry) {
        return Ok(Some(entry));
    }
    let meta = crate::case_store::load_case_meta(case_dir)?;
    let source = meta.entry_source(&entry.source_id).ok_or("文件所属检材不可用。")?;
    if source.kind == EvidenceKind::LogicalArchive || crate::block_dev::decode_bitlocker_extent(&entry.extent_blob).is_some() {
        let (size, sha, blake3) = crate::block_dev::hash_source_entry_streaming(case_dir, pool, source, &entry)?;
        if size != entry.size { return Err("检材读取长度与索引不符".into()); }
        entry.sha256 = sha;
        entry.blake3 = Some(blake3);
    } else {
        let dev = pool.get_or_open(case_dir, source)?;
        crate::fs::inspect_entry_on_demand(dev.as_ref(), &mut entry);
    }
    if !entry.sha256.is_empty() && entry.sha256 != "Pending" {
        let _ = store.update_file_inspection_batch(std::slice::from_ref(&entry))?;
    }
    Ok(Some(entry))
}

pub fn generate_case_report(case_dir: &Path, verify: bool) -> Result<String, String> {
    Ok(case_report_snapshot(case_dir, verify)?.markdown)
}

pub fn generate_case_report_with_options(
    case_dir: &Path,
    verify: bool,
    opts: ReportRenderOptions,
) -> Result<String, String> {
    Ok(case_report_snapshot_with_options(case_dir, verify, opts)?.markdown)
}

pub fn case_report_snapshot(case_dir: &Path, verify: bool) -> Result<CaseReportSnapshot, String> {
    case_report_snapshot_with_options(case_dir, verify, ReportRenderOptions::default())
}

pub fn case_report_snapshot_with_options(
    case_dir: &Path,
    verify: bool,
    opts: ReportRenderOptions,
) -> Result<CaseReportSnapshot, String> {
    let _guard = crate::case_store::lock_case(case_dir)?;
    let meta = crate::case_store::load_case_meta(case_dir)?;
    let (scope_sid, scope_grp): (Option<String>, Option<String>) = match &opts.scope {
        ReportScope::All => (None, None),
        ReportScope::Group(g) => {
            let trimmed = g.trim();
            if trimmed.is_empty() {
                (None, None)
            } else {
                (None, Some(trimmed.to_string()))
            }
        }
        ReportScope::Source(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                (None, None)
            } else {
                (Some(trimmed.to_string()), None)
            }
        }
    };
    let allowed_sids: Option<HashSet<String>> = match &opts.scope {
        ReportScope::All => None,
        ReportScope::Source(s) if !s.trim().is_empty() => {
            let mut set = HashSet::new();
            set.insert(s.trim().to_string());
            Some(set)
        }
        ReportScope::Group(g) if !g.trim().is_empty() => {
            let set: HashSet<String> = meta
                .sources
                .iter()
                .filter(|s| opts.scope.includes(s))
                .map(|s| s.source_id.clone())
                .collect();
            Some(set)
        }
        _ => None,
    };

    let (
        volume,
        notable_total,
        mut files,
        carved_total,
        carved,
        timeline,
        host_artifacts,
        annotations,
        bookmarks,
        edges,
        findings,
        cross_source_iocs,
        cross_source_hashes,
        source_volumes,
    ) = {
        let store = crate::case_sqlite::CaseSqliteStore::open_or_create(case_dir)?.read_snapshot()?;
        // Only reuse the legacy global state when it can be attributed to this scope.
        let allow_case_volume = allowed_sids.is_none() || (meta.sources.len() <= 1
            && meta.source_image.as_ref().is_some_and(|src| opts.scope.includes(src)));
        let mut volume = if let Some(ref sid) = scope_sid {
            store.load_source_volume(sid)?.map(|(_, v)| v)
        } else {
            None
        };
        if volume.is_none() && allow_case_volume {
            volume = store.load_volume_state()?.map(|(_, _, v)| v);
        }
        let mut source_volumes = store.list_source_volumes()?;
        if let Some(ref allow) = allowed_sids {
            source_volumes.retain(|(sid, _)| allow.contains(sid));
        }
        let (mut notable_total, mut files, carved_total) = store
            .report_notable_files_scoped(scope_sid.as_deref(), scope_grp.as_deref())?;
        if volume.is_none() && allow_case_volume && meta.source_image.is_some() {
            if let Some(old) = crate::case_store::load_manifest(case_dir)? {
                volume = Some(old.volume);
                files = old
                    .files
                    .into_iter()
                    .filter(|f| f.is_notable_or_anomalous() || f.timestomp_anomaly.is_some())
                    .collect();
                if let Some(ref allow) = allowed_sids {
                    files.retain(|f| allow.contains(&f.source_id));
                }
                notable_total = files.len();
                files.truncate(2000);
            }
        }
        let carved = store.query_carved_hits_scoped(
            None,
            None,
            scope_sid.as_deref(),
            scope_grp.as_deref(),
            0,
            1000,
        )?;
        let (total, buckets) =
            store.timeline_distribution_scoped(60, scope_sid.as_deref(), scope_grp.as_deref())?;
        let timeline = format_timeline_summary_md(total, &buckets);
        let host_artifacts = store
            .list_host_artifacts_scoped(
                None,
                None,
                scope_sid.as_deref(),
                scope_grp.as_deref(),
                0,
                500,
            )?;
        let annotations = store.list_annotations_scoped(None, scope_sid.as_deref(), scope_grp.as_deref(), 500)?;
        let mut bookmarks = store.list_bookmarks()?;
        let mut edges = store.list_edges()?;
        let findings = store.list_findings_scoped(None, None, scope_sid.as_deref(), scope_grp.as_deref(), 0, 500)?;
        if let Some(ref allow) = allowed_sids {
            bookmarks.retain(|b| allow.contains(&b.source_id));
            let mut allowed_nodes = HashSet::new();
            let nodes: HashSet<&str> = edges.iter().flat_map(|e| [e.from_node.as_str(), e.to_node.as_str()]).collect();
            for node in nodes {
                if store.graph_node_source(node)?.is_some_and(|sid| allow.contains(&sid)) {
                    allowed_nodes.insert(node.to_owned());
                }
            }
            edges.retain(|edge| allowed_nodes.contains(&edge.from_node) && allowed_nodes.contains(&edge.to_node));
        }
        let (cross_iocs, cross_hashes) = if scope_sid.is_none() && meta.sources.len() > 1 {
            let ci = store
                .query_cross_source_ioc_collisions(None, true, 2, scope_grp.as_deref(), 0, 100)
                ?.1;
            let ch = store
                .query_cross_source_hash_collisions(2, 1, None, scope_grp.as_deref(), 0, 100)
                ?.1;
            (ci, ch)
        } else {
            (Vec::new(), Vec::new())
        };
        (
            volume,
            notable_total,
            files,
            carved_total,
            carved,
            timeline,
            host_artifacts,
            annotations,
            bookmarks,
            edges,
            findings,
            cross_iocs,
            cross_hashes,
            source_volumes,
        )
    };
    if opts.backfill_pending_hashes {
        let _ = backfill_pending_hashes_for_case(case_dir, &mut files);
    }
    let (logs, chain) = crate::audit_logger::report_audit_snapshot(case_dir, verify)?;
    let extras = ReportExtras {
        host_artifacts: &host_artifacts,
        annotations: &annotations,
        bookmarks: &bookmarks,
        edges: &edges,
        findings: &findings,
        cross_source_iocs: &cross_source_iocs,
        cross_source_hashes: &cross_source_hashes,
        source_volumes: &source_volumes,
        scope: opts.scope.clone(),
    };
    let markdown = render_report(
        &meta,
        volume.as_ref(),
        &files,
        &logs,
        chain.as_ref(),
        &carved,
        timeline.as_deref(),
        Some((notable_total, carved_total)),
        Some(&extras),
        opts.concise_only,
    );
    Ok(CaseReportSnapshot {
        markdown,
        logs,
        chain,
    })
}

/// 生成符合标准六章节规范的纯 Markdown (.md) 取证报告文本（v1 兼容入口）。
pub fn generate_markdown_report(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
) -> String {
    generate_markdown_report_v2(meta, volume, files, logs_desc, None, &[], None)
}

/// 生成增强版六章节纯 Markdown (.md) 取证报告文本，支持附带审计哈希链验真凭证、
/// 未分配区签名雕复命中及多源超级时间线摘要。
pub fn generate_markdown_report_v2(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
    chain: Option<&AuditChainReport>,
    carved: &[CarvedHit],
    timeline_summary: Option<&str>,
) -> String {
    render_report(
        meta,
        volume,
        files,
        logs_desc,
        chain,
        carved,
        timeline_summary,
        None,
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_report(
    meta: &CaseMeta,
    volume: Option<&VolumeAnalysis>,
    files: &[ForensicFileEntry],
    logs_desc: &[AuditEntry],
    chain: Option<&AuditChainReport>,
    carved: &[CarvedHit],
    timeline_summary: Option<&str>,
    totals: Option<(usize, usize)>,
    extras: Option<&ReportExtras<'_>>,
    concise_only: bool,
) -> String {
    let mut md = String::with_capacity(8192);
    md.push_str(&format!(
        "# Sea Tool 数字取证与数据恢复报告 — {}\n\n",
        meta.case_name
    ));
    let is_multi_source = meta.sources.len() > 1;
    let scope_label = extras
        .map(|e| e.scope.display_label())
        .unwrap_or_else(|| ReportScope::All.display_label());
    let mode_label = if concise_only {
        "精简交付版（仅含已验真结论与人工固定证据）"
    } else {
        "完整技术版（含全量异常清单与主机工件）"
    };
    md.push_str(&format!(
        "> 生成时间：{}  \n> 案件编号：`{}`  \n> 报告视图：{mode_label}  \n> 报告范围：{scope_label}  \n> 合规基线：SF/T 0146-2023 · SF/Z JD0400002-2015 · GB/T 29361\n\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        meta.case_id
    ));

    // 执行摘要 (Executive Summary) —— 便于审阅人首屏直达核心定案结论与完整性概要
    let all_findings: &[FindingRecord] = extras.map(|e| e.findings).unwrap_or(&[]);
    let verified_findings: Vec<&FindingRecord> = all_findings
        .iter()
        .filter(|f| f.status == FindingStatus::Verified)
        .collect();
    let pending_findings_cnt = all_findings
        .iter()
        .filter(|f| f.status == FindingStatus::Pending)
        .count();
    let excluded_findings_cnt = all_findings
        .iter()
        .filter(|f| f.status == FindingStatus::Excluded)
        .count();
    let tagged_cnt = files
        .iter()
        .filter(|f| f.tag != crate::types::EvidenceTag::None)
        .count();
    let total_notable_cnt = totals.map(|t| t.0).unwrap_or_else(|| {
        files
            .iter()
            .filter(|f| f.is_notable_or_anomalous() || f.timestomp_anomaly.is_some())
            .count()
    });
    let total_carved_cnt = totals.map(|t| t.1).unwrap_or(carved.len());
    let host_art_cnt = extras.map(|e| e.host_artifacts.len()).unwrap_or(0);
    let candidates: Vec<_> = if meta.sources.is_empty() {
        meta.source_image.iter().collect()
    } else {
        meta.sources.iter().collect()
    };
    let scoped_sources: Vec<_> = candidates.into_iter()
        .filter(|src| extras.is_none_or(|e| e.scope.includes(src))).collect();
    let primary_src = scoped_sources.first().copied();
    let src_digest_brief = if scoped_sources.len() > 1 {
        let total_bytes_sum: u64 = scoped_sources.iter().map(|s| s.total_bytes).sum();
        let parsed_cnt = scoped_sources
            .iter()
            .filter(|s| {
                matches!(
                    s.parse_status,
                    crate::types::SourceParseStatus::ReadyL1
                        | crate::types::SourceParseStatus::ReadyL2
                        | crate::types::SourceParseStatus::ReadyL3
                )
            })
            .count();
        let verified_cnt = scoped_sources
            .iter()
            .filter(|s| s.verify_passed == Some(true))
            .count();
        let hashed_cnt = scoped_sources
            .iter()
            .filter(|s| {
                s.verify_passed != Some(true)
                    && !crate::hasher::is_pending_hash(&s.initial_sha256)
            })
            .count();
        let pending_cnt = scoped_sources
            .len()
            .saturating_sub(verified_cnt + hashed_cnt);
        format!(
            "共 {} 份异构检材（已解析 {} 份），总固定物理规模 {} 字节（SHA-256 已复核 {} / 已初算 {} / 待计算 {}）",
            scoped_sources.len(),
            parsed_cnt,
            format_u64_grouped(total_bytes_sum),
            verified_cnt,
            hashed_cnt,
            pending_cnt
        )
    } else {
        primary_src
            .map(|s| {
                let sz_str = format_u64_grouped(s.total_bytes);
                if let Some(verified) = s
                    .verified_sha256
                    .as_deref()
                    .filter(|v| !crate::hasher::is_pending_hash(v))
                {
                    let status = match s.verify_passed {
                        Some(true) => "已复核一致",
                        Some(false) => "复核不一致",
                        None => "已复核",
                    };
                    format!(
                        "{} / {} 字节（SHA-256 `{}...`，{status}）",
                        s.container_format,
                        sz_str,
                        verified.chars().take(16).collect::<String>()
                    )
                } else if !crate::hasher::is_pending_hash(&s.initial_sha256) {
                    format!(
                        "{} / {} 字节（初算 SHA-256 `{}...`，待二次复核）",
                        s.container_format,
                        sz_str,
                        s.initial_sha256.chars().take(16).collect::<String>()
                    )
                } else {
                    format!(
                        "{} / {} 字节（初算 MD5 `{}`，全盘 SHA-256 待复核）",
                        s.container_format, sz_str, s.initial_md5
                    )
                }
            })
            .unwrap_or_else(|| "未挂载镜像".to_string())
    };
    let audit_brief = chain
        .map(|c| {
            if c.valid {
                format!("通过（{}/{} 条）", c.verified_entries, c.total_entries)
            } else {
                format!("异常：{}", c.detail)
            }
        })
        .unwrap_or_else(|| format!("已记录 {} 条审计事件", logs_desc.len()));

    md.push_str("### 执行摘要 (Executive Summary)\n\n");
    md.push_str(&format!("- **固定原始证据**：{src_digest_brief}\n"));
    md.push_str(&format!(
        "- **案件证据篮定案结论**：共登记 {} 条（**已验真 {} 条** · 待核验 {} 条 · 已排除 {} 条）\n",
        all_findings.len(),
        verified_findings.len(),
        pending_findings_cnt,
        excluded_findings_cnt
    ));
    md.push_str(&format!(
        "- **重点与异常规模**：人工标记文件 {tagged_cnt} 个 · 系统重点异常文件 {total_notable_cnt} 条 · 未分配区雕复命中 {total_carved_cnt} 条 · 解析主机/应用工件 {host_art_cnt} 条\n"
    ));
    md.push_str(&format!("- **审计链完整性**：{audit_brief}\n"));
    if !verified_findings.is_empty() {
        md.push_str("- **已验真核心结论速览**：\n");
        for vf in verified_findings.iter().take(10) {
            let note_suffix = if vf.reviewer_note.trim().is_empty() {
                String::new()
            } else {
                format!("（复核意见：{}）", escape_md_cell(vf.reviewer_note.trim()))
            };
            md.push_str(&format!(
                "  - **#{} [{}]** {} — 锚点 `{}`{note_suffix}\n",
                vf.id,
                escape_md_cell(vf.category.as_str()),
                escape_md_cell(&vf.title),
                escape_md_cell(&vf.evidence_anchor)
            ));
        }
        if verified_findings.len() > 10 {
            md.push_str(&format!(
                "  - *（其余 {} 条已验真结论详见下文「案件证据篮与验真结论」表）*\n",
                verified_findings.len() - 10
            ));
        }
    }
    md.push('\n');

    // 一、案件与原始证据固定信息
    md.push_str("## 一、案件与原始证据固定信息\n\n");
    md.push_str("| 项目 | 取证记录值 |\n| :--- | :--- |\n");
    md.push_str(&format!("| 主检/取证人员 | {} |\n", escape_md_cell(&meta.actor)));
    md.push_str(&format!(
        "| 取证对象 | {} |\n",
        escape_md_cell(&meta.target_object)
    ));
    md.push_str(&format!("| 案件创建时间 | {} |\n", meta.created_at_utc));
    md.push_str(&format!("| 案件物理隔离目录 | `{}` |\n", meta.case_dir));

    if scoped_sources.len() > 1 {
        let total_bytes_sum: u64 = scoped_sources.iter().map(|s| s.total_bytes).sum();
        let verified_cnt = scoped_sources
            .iter()
            .filter(|s| s.verify_passed == Some(true))
            .count();
        let hashed_cnt = scoped_sources
            .iter()
            .filter(|s| {
                s.verify_passed != Some(true)
                    && !crate::hasher::is_pending_hash(&s.initial_sha256)
            })
            .count();
        let pending_cnt = scoped_sources
            .len()
            .saturating_sub(verified_cnt + hashed_cnt);
        md.push_str(&format!(
            "| 纳入报告检材数量 | {} 份异构检材（详见下方多源检材清单） |\n",
            scoped_sources.len()
        ));
        md.push_str(&format!(
            "| 合计物理规模 | {} 字节 |\n",
            format_u64_grouped(total_bytes_sum)
        ));
        if let Some(first_src) = primary_src {
            md.push_str(&format!(
                "| 首检材只读路径 (`{}`) | `{}` |\n",
                escape_md_cell(&first_src.source_id),
                first_src.path
            ));
        }
        md.push_str(&format!(
            "| 全案 SHA-256 固定状态 | 已二次复核 {verified_cnt} 份 · 已初算待复核 {hashed_cnt} 份 · 延迟待算 {pending_cnt} 份 |\n"
        ));
    } else if let Some(src) = primary_src {
        let verify_conclusion = match (src.verify_passed, &src.verified_sha256) {
            (Some(true), Some(v)) => format!(
                "已复核一致（`{v}`，复核时间 {}）",
                src.verified_at_utc.as_deref().unwrap_or("-")
            ),
            (Some(false), Some(v)) => format!("**复核不一致**（实测 `{v}`）"),
            _ if src.verification_error.is_some() => format!(
                "**无法完成复核** {}",
                src.verification_error.as_deref().unwrap_or_default()
            ),
            _ if crate::hasher::is_pending_hash(&src.initial_sha256) => {
                "尚未计算初算 SHA-256（延迟哈希，请执行完整性复核以锁定基线）".to_string()
            }
            _ => "尚未执行二次复核（已锁定初算流式 SHA-256）".to_string(),
        };
        md.push_str(&format!("| 原始证据只读路径 | `{}` |\n", src.path));
        md.push_str(&format!(
            "| 容器格式与已固定物理字节数 | {} / {} 字节 |\n",
            src.container_format,
            format_u64_grouped(src.total_bytes)
        ));
        if src.parts.len() > 1 {
            md.push_str(&format!(
                "| 固定范围 | {} 个物理文件，按清单顺序连接字节流计算总摘要 |\n",
                src.parts.len()
            ));
            for (index, part) in src.parts.iter().enumerate() {
                md.push_str(&format!(
                    "| 组成文件 {} | `{}` · {} B · SHA-256 `{}` |\n",
                    index + 1,
                    escape_md_cell(&part.path.display().to_string()),
                    format_u64_grouped(part.size),
                    part.sha256
                ));
            }
        }
        md.push_str(&format!("| 初算 SHA-256 (4 MB 分块) | `{}` |\n", src.initial_sha256));
        md.push_str(&format!("| 初算 MD5 (4 MB 分块) | `{}` |\n", src.initial_md5));
        if let Some(exp) = src.expected_hash.as_deref().filter(|s| !s.trim().is_empty()) {
            let exp_conclusion = match src.expected_hash_match {
                Some(true) => format!("一致（现场预期 `{exp}`）"),
                Some(false) => format!("**不一致**（现场预期 `{exp}`）"),
                None => format!("待核验（`{exp}`）"),
            };
            md.push_str(&format!("| 现场封存预期哈希比对 | {} |\n", exp_conclusion));
        }
        md.push_str(&format!("| SHA-256 复核一致性结论 | {} |\n", verify_conclusion));
    } else {
        md.push_str("| 原始证据状态 | 尚未加载原始证据镜像 |\n");
    }
    if let Some(report) = chain {
        let chain_status = if report.valid {
            format!(
                "通过（{}/{} 条完整）",
                report.verified_entries, report.total_entries
            )
        } else if report.total_entries == 0 {
            report.detail.clone()
        } else {
            format!(
                "**断链异常**（断裂序号 seq={}）",
                report
                    .broken_at_seq
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "未知".to_string())
            )
        };
        md.push_str(&format!("| 审计链完整性验真 | {} |\n", chain_status));
        md.push_str(&format!("| 审计链头 SHA-256 | `{}` |\n", report.head_sha256));
        if let Some(sig_ok) = report.signature_verified {
            md.push_str(&format!(
                "| 审计 Ed25519 签名校验 | {} |\n",
                if sig_ok { "验签通过" } else { "**验签失败**" }
            ));
        }
    }
    md.push('\n');

    if meta.sources.len() > 1 {
        md.push_str("### 多源异构检材清单 (Multi-Source Evidence Inventory)\n\n");
        md.push_str("| 检材 ID | 主体分组 | 名称 | 类型 | 解析状态 / 层级 | 时区 | 物理规模 (B) | SHA-256 (前16位) |\n");
        md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- |\n");
        for src in &scoped_sources {
            let tz_str = src
                .timezone_label
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("-");
            let sha_p: String = if let Some(v) = src
                .verified_sha256
                .as_deref()
                .filter(|s| !crate::hasher::is_pending_hash(s))
            {
                v.chars().take(16).collect()
            } else if crate::hasher::is_pending_hash(&src.initial_sha256) {
                "Pending".to_string()
            } else {
                src.initial_sha256.chars().take(16).collect()
            };
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} ({}) | {} | {} | `{}` |\n",
                escape_md_cell(&src.source_id),
                escape_md_cell(&src.group_name),
                escape_md_cell(&src.display_name),
                escape_md_cell(src.kind.display_label()),
                escape_md_cell(src.parse_status.as_str()),
                escape_md_cell(src.parse_tier.as_str()),
                escape_md_cell(tz_str),
                format_u64_grouped(src.total_bytes),
                escape_md_cell(&sha_p),
            ));
        }
        md.push('\n');
    }

    // 二、卷结构参数
    md.push_str("## 二、卷结构参数\n\n");
    if scoped_sources.len() > 1 {
        let mut vol_by_sid: std::collections::HashMap<&str, &VolumeAnalysis> = extras
            .map(|e| {
                e.source_volumes
                    .iter()
                    .map(|(sid, v)| (sid.as_str(), v))
                    .collect()
            })
            .unwrap_or_default();
        if vol_by_sid.is_empty() {
            if let Some(fallback_vol) = volume {
                let fallback_sid = meta
                    .active_source_id
                    .as_deref()
                    .or_else(|| scoped_sources.first().map(|s| s.source_id.as_str()));
                if let Some(sid) = fallback_sid {
                    vol_by_sid.insert(sid, fallback_vol);
                }
            }
        }
        md.push_str("### 多源卷结构与引导异常总览 (Multi-Source Volume Summary)\n\n");
        md.push_str("| 检材 ID | 名称 | 激活 DBR | 逻辑扇区 (B) | 分区数 | 引导异常诊断 | 解析引擎 |\n");
        md.push_str("| :--- | :--- | ---: | ---: | ---: | :--- | :--- |\n");
        for src in &scoped_sources {
            if let Some(vol) = vol_by_sid.get(src.source_id.as_str()).copied() {
                let anomaly_col = if vol.has_boot_anomaly || vol.sector0_sig_wiped {
                    let msg = if vol.anomaly_message.trim().is_empty() {
                        "检出 0x1FE 引导签名抹除或卷结构异常".to_string()
                    } else {
                        vol.anomaly_message.clone()
                    };
                    format!("**异常**：{}", escape_md_cell(&msg))
                } else {
                    "正常（无 0x1FE 抹除或空卷异常）".to_string()
                };
                md.push_str(&format!(
                    "| `{}` | {} | #{} | {} | {} | {} | {} |\n",
                    escape_md_cell(&src.source_id),
                    escape_md_cell(&src.display_name),
                    vol.active_dbr_sector,
                    vol.container.logical_sector_size,
                    vol.partitions.len(),
                    anomaly_col,
                    escape_md_cell(&vol.tsk_status),
                ));
            } else {
                md.push_str(&format!(
                    "| `{}` | {} | - | - | 0 | 尚未解析 ({} / {}) | - |\n",
                    escape_md_cell(&src.source_id),
                    escape_md_cell(&src.display_name),
                    escape_md_cell(src.parse_status.as_str()),
                    escape_md_cell(src.parse_tier.as_str()),
                ));
            }
        }
        md.push('\n');

        for src in &scoped_sources {
            if let Some(vol) = vol_by_sid.get(src.source_id.as_str()).copied() {
                md.push_str(&format!(
                    "#### `[{}]` {}\n\n",
                    escape_md_cell(&src.source_id),
                    escape_md_cell(&src.display_name)
                ));
                render_single_volume_section(&mut md, vol);
            }
        }
    } else {
        let single_vol = primary_src
            .and_then(|s| {
                extras.and_then(|e| {
                    e.source_volumes
                        .iter()
                        .find(|(sid, _)| sid == &s.source_id)
                        .map(|(_, v)| v)
                })
            })
            .or(volume);
        if let Some(vol) = single_vol {
            render_single_volume_section(&mut md, vol);
        } else {
            md.push_str("尚未解析文件系统卷结构。\n\n");
        }
    }

    // 三、重点与异常证据清单
    md.push_str("## 三、重点与异常证据清单\n\n");

    // 优先呈现：案件证据篮与验真结论（避免被技术明细长表淹没）
    if let Some(ext) = extras {
        if !ext.findings.is_empty() {
            let total_f = ext.findings.len();
            let verified_cnt = ext
                .findings
                .iter()
                .filter(|f| f.status == FindingStatus::Verified)
                .count();
            let pending_cnt = ext
                .findings
                .iter()
                .filter(|f| f.status == FindingStatus::Pending)
                .count();
            let excluded_cnt = ext
                .findings
                .iter()
                .filter(|f| f.status == FindingStatus::Excluded)
                .count();
            md.push_str("### 案件证据篮与验真结论\n\n");
            if concise_only {
                md.push_str(&format!(
                    "> 精简交付模式：共登记 {total_f} 条线索，本表仅呈现 **已验真 ({verified_cnt} 条)** 定案证据（待核验 {pending_cnt} 条、已排除 {excluded_cnt} 条未纳入正式交付结论）。\n\n"
                ));
            } else {
                md.push_str(&format!(
                    "> 共登记 {total_f} 条关键线索（已验真 {verified_cnt} 条 · 待核验 {pending_cnt} 条 · 已排除 {excluded_cnt} 条；已排除线索不纳入定案证据表）。\n\n"
                ));
            }
            let active_findings: Vec<&FindingRecord> = ext
                .findings
                .iter()
                .filter(|f| {
                    if concise_only {
                        f.status == FindingStatus::Verified
                    } else {
                        f.status != FindingStatus::Excluded
                    }
                })
                .collect();
            if !active_findings.is_empty() {
                md.push_str("| 编号 | 复核状态 | 类别 | 结论标题 | 证据锚点 | 原始摘录 | 推理依据 | 复核意见 |\n");
                md.push_str("| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
                for f in active_findings.iter().take(200) {
                    let rev = if f.reviewer_note.trim().is_empty() {
                        "-".to_string()
                    } else {
                        truncate_cell_chars(f.reviewer_note.trim(), 80)
                    };
                    let anchor_cell = if is_multi_source && !f.source_id.is_empty() {
                        format!("[{}] {}", f.source_id, f.evidence_anchor)
                    } else {
                        f.evidence_anchor.clone()
                    };
                    md.push_str(&format!(
                        "| #{} | {} | {} | {} | `{}` | {} | {} | {} |\n",
                        f.id,
                        f.status.display_label(),
                        escape_md_cell(f.category.as_str()),
                        truncate_cell_chars(&f.title, 80),
                        escape_md_cell(&anchor_cell),
                        truncate_cell_chars(&f.raw_excerpt, 140),
                        truncate_cell_chars(&f.reasoning, 160),
                        rev,
                    ));
                }
                md.push('\n');
            } else if concise_only {
                md.push_str("当前暂无已验真定案线索（请先在「04 报告 · 案件证据篮」完成人工验真或通过「加入证据篮」固定关键文件）。\n\n");
            }
        }

        if !ext.cross_source_iocs.is_empty() || !ext.cross_source_hashes.is_empty() {
            md.push_str("### 跨源关联与碰撞摘要 (Cross-Source Correlation)\n\n");
            if !ext.cross_source_iocs.is_empty() {
                md.push_str("#### 跨源敏感线索 (IOC) 碰撞\n\n");
                md.push_str("| 类别 | IOC 值 | 作用域 | 跨源数 | 关联检材 | 样本路径 |\n");
                md.push_str("| :--- | :--- | :--- | ---: | :--- | :--- |\n");
                for c in ext.cross_source_iocs.iter().take(100) {
                    let sids = c.source_ids.join(", ");
                    let sample = c
                        .sample_hits
                        .iter()
                        .filter_map(|h| h.file_path.as_deref())
                        .take(3)
                        .collect::<Vec<_>>()
                        .join("; ");
                    let scope_label = match c.scope {
                        crate::types::IocScope::PublicRoutable => "PublicRoutable",
                        crate::types::IocScope::PrivateOrReserved => "PrivateOrReserved",
                        crate::types::IocScope::LocalArtifact => "LocalArtifact",
                        crate::types::IocScope::Unknown => "Unknown",
                    };
                    md.push_str(&format!(
                        "| {} | `{}` | {} | {} | {} | {} |\n",
                        escape_md_cell(&c.category),
                        escape_md_cell(&c.value),
                        escape_md_cell(scope_label),
                        c.source_count,
                        escape_md_cell(&sids),
                        truncate_cell_chars(if sample.is_empty() { "-" } else { &sample }, 120),
                    ));
                }
                md.push('\n');
            }
            if !ext.cross_source_hashes.is_empty() {
                md.push_str("#### 跨源同源物理文件 (SHA-256) 碰撞\n\n");
                md.push_str("| SHA-256 (前16位) | 大小 (B) | 跨源数 | 关联检材 | 路径样本 |\n");
                md.push_str("| :--- | ---: | ---: | :--- | :--- |\n");
                for c in ext.cross_source_hashes.iter().take(100) {
                    let sha_p: String = c.sha256.chars().take(16).collect();
                    let sids = c.source_ids.join(", ");
                    let paths = c
                        .entries
                        .iter()
                        .take(3)
                        .map(|f| format!("[{}] {}", f.source_id, f.path))
                        .collect::<Vec<_>>()
                        .join("; ");
                    md.push_str(&format!(
                        "| `{}` | {} | {} | {} | {} |\n",
                        escape_md_cell(&sha_p),
                        format_u64_grouped(c.file_size),
                        c.source_count,
                        escape_md_cell(&sids),
                        truncate_cell_chars(&paths, 140),
                    ));
                }
                md.push('\n');
            }
        }
    }

    let verified_file_ids: std::collections::HashSet<usize> = extras
        .map(|ext| {
            ext.findings
                .iter()
                .filter(|f| f.status == FindingStatus::Verified)
                .filter_map(|f| f.resolved_file_id)
                .collect()
        })
        .unwrap_or_default();

    let notable_files: Vec<&ForensicFileEntry> = files
        .iter()
        .filter(|f| {
            if concise_only {
                f.tag != crate::types::EvidenceTag::None || verified_file_ids.contains(&f.id)
            } else {
                totals.is_some() || f.is_notable_or_anomalous() || f.timestomp_anomaly.is_some()
            }
        })
        .collect();
    if notable_files.is_empty() {
        if concise_only {
            md.push_str("> 当前处于「精简交付」模式：仅展示人工重点标记或与已验真定案线索关联的涉案文件（当前共 0 条）；完整异常清单与系统工件请切换至「完整报告」模式或查看 `case_index.db`。\n\n");
        } else {
            md.push_str("当前解析卷下未检出异常特征、敏感正则命中或人工重点标记文件。\n\n");
        }
    } else {
        if concise_only {
            md.push_str("> 说明（精简交付模式）：本表仅列示经采证人员手动标记（Notable/Bookmark/FollowUp）或与已验真线索直接关联的涉案文件；已跳过自动化扫描长尾噪音。\n\n");
        } else {
            md.push_str("> 说明：本表按取证优先级（人工标记 → 签名伪装/IOC/回收站/GPS → 已删除 → 非系统 ADS → 用户目录异常）排列，已自动过滤 Windows 系统目录常规隐藏项、`WofCompressedData` 系统压缩流及系统安装时间戳噪声；全量文件清单保留于 `case_index.db` 与 CSV 导出。\n\n");
        }
        md.push_str("| 文件路径 | 大小 (B) | 状态/异常特征 | 人工标记 | GPS 坐标 | 敏感正则线索 | SHA-256 (前16位) |\n");
        md.push_str("| :--- | ---: | :--- | :--- | :--- | :--- | :--- |\n");
        for f in notable_files.iter().take(2000) {
            let gps = f.exif_gps.as_deref().unwrap_or("-");
            let ioc_str = if f.iocs.is_empty() {
                "-".to_string()
            } else {
                f.iocs
                    .iter()
                    .map(|c| format!("[{}] {}", c.category, c.value))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let mut status_detail = f.status_label.clone();
            if let Some(ts) = &f.timestomp_anomaly {
                status_detail.push_str(&format!(" [Timestomp: {ts}]"));
            }
            if let Some(orig) = &f.recycle_orig_path {
                status_detail.push_str(&format!(" [原路径: {orig}]"));
            }
            let path_cell = if is_multi_source && !f.source_id.is_empty() {
                format!("[{}] {}", f.source_id, f.path)
            } else {
                f.path.clone()
            };
            let sha_prefix: String = f.sha256.chars().take(16).collect();
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | `{}` |\n",
                escape_md_cell(&path_cell),
                format_u64_grouped(f.size),
                escape_md_cell(&status_detail),
                f.tag.short_label(),
                escape_md_cell(gps),
                escape_md_cell(&ioc_str),
                sha_prefix
            ));
        }
        let total = if concise_only {
            notable_files.len()
        } else {
            totals.map(|t| t.0).unwrap_or(notable_files.len())
        };
        if total > 2000 {
            md.push_str(&format!(
                "\n> 注：重点异常文件共 {} 条，报告展示前 2000 条，省略 {} 条，完整清单请查看导出 CSV 或 `case_index.db`。\n",
                total,total-2000
            ));
        }
        md.push('\n');
    }

    if !concise_only && !carved.is_empty() {
        md.push_str("### 未分配区文件雕复命中\n\n");
        md.push_str("| 序号 | 签名类型 | 磁盘偏移 (B) | 起始扇区 | 估算大小 (B) | 完整度 | SHA-256 (前16位) | 备注 |\n");
        md.push_str("| ---: | :--- | ---: | ---: | ---: | :--- | :--- | :--- |\n");
        for hit in carved.iter().take(1000) {
            let sha_prefix = hit
                .sha256
                .as_deref()
                .map(|s| s.chars().take(16).collect::<String>())
                .unwrap_or_else(|| "-".to_string());
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | `{}` | {} |\n",
                hit.id,
                escape_md_cell(&hit.signature_kind),
                format_u64_grouped(hit.disk_offset),
                format_u64_grouped(hit.sector),
                format_u64_grouped(hit.estimated_size),
                escape_md_cell(&hit.completeness),
                sha_prefix,
                escape_md_cell(&hit.note)
            ));
        }
        let total = totals.map(|t| t.1).unwrap_or(carved.len());
        if total > 1000 {
            md.push_str(&format!(
                "共 {total} 条雕复命中，展示 1000 条，省略 {} 条。\n",
                total - 1000
            ));
        }
        md.push('\n');
    }

    if let Some(summary) = timeline_summary.map(str::trim).filter(|s| !s.is_empty()) {
        md.push_str("### 多源超级时间线与突发异常摘要\n\n");
        md.push_str(summary);
        md.push_str("\n\n");
    }

    if !concise_only {
        let doc_meta_rows: Vec<(&str, &str, &str)> = notable_files
            .iter()
            .flat_map(|f| {
                f.doc_metadata
                    .iter()
                    .map(move |kv| (f.path.as_str(), kv.key.as_str(), kv.value.as_str()))
            })
            .take(200)
            .collect();
        if !doc_meta_rows.is_empty() {
            md.push_str("### 文档内部元数据摘录\n\n");
            md.push_str("| 文件路径 | 属性键 | 属性值 |\n| :--- | :--- | :--- |\n");
            for (path, k, v) in doc_meta_rows {
                md.push_str(&format!(
                    "| `{}` | {} | {} |\n",
                    escape_md_cell(path),
                    escape_md_cell(k),
                    escape_md_cell(v)
                ));
            }
            md.push('\n');
        }
    }

    if let Some(ext) = extras {
        if !ext.host_artifacts.is_empty() {
            if concise_only {
                md.push_str(&format!(
                    "### 主机与操作系统工件摘要\n\n> 精简交付模式已折叠 {} 条自动化解析的主机/浏览器/LNK/Prefetch 原始工件记录；完整明细请切换至「完整报告」模式或通过 `seatool_get_host_artifacts` 检索。\n\n",
                    ext.host_artifacts.len()
                ));
            } else {
                md.push_str("### 主机与操作系统工件摘要\n\n");
                md.push_str("| 系统 | 类别 | 主体 | 详情 | UTC 时间 | 来源路径 |\n");
                md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
                for a in ext.host_artifacts.iter().take(300) {
                    md.push_str(&format!(
                        "| {} | {} | {} | {} | {} | `{}` |\n",
                        escape_md_cell(&a.os_family),
                        escape_md_cell(&a.category),
                        escape_md_cell(&a.subject),
                        escape_md_cell(&a.detail),
                        escape_md_cell(a.timestamp_utc.as_deref().unwrap_or("-")),
                        escape_md_cell(&a.source_path)
                    ));
                }
                md.push('\n');
            }
        }

        if !ext.annotations.is_empty() {
            md.push_str("### 人工与 AI 研判批注记录\n\n");
            md.push_str("| 文件 ID | 标记 | 操作人 | 批注内容 | 时间 |\n");
            md.push_str("| ---: | :--- | :--- | :--- | :--- |\n");
            for ann in ext.annotations.iter().take(200) {
                md.push_str(&format!(
                    "| #{} | {} | {} | {} | {} |\n",
                    ann.file_id,
                    escape_md_cell(ann.tag.short_label()),
                    escape_md_cell(&ann.actor),
                    escape_md_cell(&ann.note),
                    escape_md_cell(&ann.created_at_utc)
                ));
            }
            md.push('\n');
        }

        let (retained_findings, omitted_findings): (Vec<&FindingRecord>, Vec<&FindingRecord>) =
            ext.findings.iter().partition(|f| {
                if concise_only {
                    f.status == FindingStatus::Verified
                } else {
                    f.status != FindingStatus::Excluded
                }
            });
        let matches_finding =
            |bm: &crate::types::EvidenceBookmark, f: &FindingRecord| -> bool {
                bm.file_id == f.resolved_file_id
                    && Some(bm.anchor.byte_offset) == f.resolved_byte_offset
                    && bm.title == f.title
            };
        let mut omitted_nodes: std::collections::HashSet<String> = omitted_findings
            .iter()
            .map(|f| format!("finding:{}", f.id))
            .collect();
        let mut visible_bookmarks: Vec<&crate::types::EvidenceBookmark> =
            Vec::with_capacity(ext.bookmarks.len());
        for bm in ext.bookmarks {
            if omitted_findings.iter().any(|f| matches_finding(bm, f))
                && !retained_findings.iter().any(|f| matches_finding(bm, f))
            {
                omitted_nodes.insert(format!("bm:{}", bm.id));
            } else {
                visible_bookmarks.push(bm);
            }
        }
        let visible_edges: Vec<&crate::types::EvidenceEdge> = ext
            .edges
            .iter()
            .filter(|e| !omitted_nodes.contains(&e.from_node) && !omitted_nodes.contains(&e.to_node))
            .collect();

        if !visible_bookmarks.is_empty() || !visible_edges.is_empty() {
            md.push_str("### 证据锚点书签与因果关联图\n\n");
            if !visible_bookmarks.is_empty() {
                md.push_str("| 书签 ID | 标题 | 扇区 / 偏移 | 区域 SHA-256 (前16位) | 备注 |\n");
                md.push_str("| ---: | :--- | :--- | :--- | :--- |\n");
                for bm in visible_bookmarks {
                    let sha_p: String = bm.anchor.region_sha256.chars().take(16).collect();
                    md.push_str(&format!(
                        "| #{} | {} | LBA #{} (`0x{:X}`) | `{}` | {} |\n",
                        bm.id,
                        escape_md_cell(&bm.title),
                        bm.anchor.start_sector,
                        bm.anchor.byte_offset,
                        sha_p,
                        escape_md_cell(&bm.note)
                    ));
                }
                md.push('\n');
            }
            if !visible_edges.is_empty() {
                md.push_str("| 关联边 ID | 起点 | 关系 | 终点 | 研判依据 |\n");
                md.push_str("| ---: | :--- | :--- | :--- | :--- |\n");
                for e in visible_edges {
                    md.push_str(&format!(
                        "| #{} | `{}` | `{:?}` | `{}` | {} |\n",
                        e.id,
                        escape_md_cell(&e.from_node),
                        e.kind,
                        escape_md_cell(&e.to_node),
                        escape_md_cell(&e.rationale)
                    ));
                }
                md.push('\n');
            }
        }
    }

    // 四、已导出文件副本记录
    md.push_str("## 四、已导出文件副本记录\n\n");
    if extras.is_some_and(|e| !matches!(e.scope, ReportScope::All)) {
        md.push_str("下列导出登记属于整案台账。\n\n");
    }
    if meta.exported_files.is_empty() {
        md.push_str("暂未执行涉案文件副本提取导出操作。\n\n");
    } else {
        md.push_str(
            "| 镜像内原路径 | 隔离导出相对路径 | 大小 (B) | 导出副本 SHA-256 | 导出时间 |\n",
        );
        md.push_str("| :--- | :--- | ---: | :--- | :--- |\n");
        for rec in &meta.exported_files {
            md.push_str(&format!(
                "| `{}` | `{}` | {} | `{}` | {} |\n",
                escape_md_cell(&rec.source_path),
                escape_md_cell(&rec.export_rel_path),
                format_u64_grouped(rec.size_bytes),
                rec.sha256,
                rec.exported_at_utc
            ));
        }
        md.push('\n');
    }

    // 五、取证审计日志摘要
    md.push_str("## 五、取证审计日志摘要\n\n");
    if extras.is_some_and(|e| !matches!(e.scope, ReportScope::All)) {
        md.push_str("审计链覆盖整个案件，以下日志按整案顺序列出。\n\n");
    }
    if let Some(report) = chain {
        md.push_str(&format!(
            "- **审计哈希链验真结论**：{}（`head_sha256`: `{}`）\n",
            escape_md_cell(&report.detail),
            report.head_sha256
        ));
        if let Some(seq) = report.broken_at_seq {
            md.push_str(&format!("- **断链告警位置**：`seq={seq}`\n"));
        }
        md.push('\n');
    }
    if logs_desc.is_empty() {
        md.push_str("暂无审计日志。\n\n");
    } else {
        md.push_str("| 序号 | UTC 时间 | 操作人 | 动作 | 操作对象 | 状态 |\n");
        md.push_str("| ---: | :--- | :--- | :--- | :--- | :--- |\n");
        for entry in logs_desc.iter().take(50) {
            md.push_str(&format!(
                "| {} | {} | {} | `{}` | {} | `{}` |\n",
                entry.seq,
                entry.time,
                escape_md_cell(&entry.actor),
                entry.action,
                escape_md_cell(&entry.target),
                entry.status
            ));
        }
        if logs_desc.len() > 50 {
            md.push_str(&format!(
                "共 {} 条日志，展示最近 50 条，省略 {} 条。\n",
                logs_desc.len(),
                logs_desc.len() - 50
            ));
        }
        md.push('\n');
    }

    // 六、取证人员确认栏
    md.push_str("## 六、取证人员确认栏\n\n");
    md.push_str("### 工具方法与 AI 辅助披露 (SWGDE / Daubert)\n\n");
    let ai_proposed_cnt = all_findings
        .iter()
        .filter(|f| f.verification_source.to_ascii_lowercase().contains("mcp") || f.actor.to_ascii_lowercase().contains("mcp"))
        .count();
    md.push_str(&format!(
        "- **取证软件与解析引擎**：SeaTool `v{}`（纯 Rust 只读虚拟块设备映射、MBR/GPT/EWF/VHD/VHDX 与原生 NTFS/FAT/exFAT/ext4 解析、EVTX/Registry/Browser/LNK/Prefetch 工件提取）。\n",
        env!("CARGO_PKG_VERSION")
    ));
    md.push_str("- **只读与可重复性声明**：全流程以 `FILE_READ_ONLY` 只读句柄访问原始镜像（严禁任何回写），所有副本导出与审计日志均以 SHA-256 链式校验固定，第三方工具可独立复现全部哈希与扇区偏移结论。\n");
    md.push_str(&format!(
        "- **AI / MCP 辅助检验边界披露**：本案证据篮中由外部 AI/MCP 辅助提交的候选项共 {ai_proposed_cnt} 条（人工验真共 {} 条、待核验 {} 条、已排除 {} 条）。系统强制所有 AI 提交线索以「待核验」入库，并校验其物理路径/扇区与哈希锚点真实存在于 `case_index.db`；仅经人工复核置为「已验真」或由主检人员直接固定的证据纳入本案定案结论。\n\n",
        verified_findings.len(),
        pending_findings_cnt,
        excluded_findings_cnt
    ));
    md.push_str("- 取证人员签名：______________________\n");
    md.push_str("- 复核人签名：________________________\n");
    md.push_str("- 签署日期：______ 年 ____ 月 ____ 日\n");

    md
}

/// 导出纯 Markdown 报告到案件 `reports/report_<案件名>.md`（无条件拦截 `.html` / `.htm`）。
pub fn export_markdown_report(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    markdown_content: &str,
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        reject_html_path(p)?;
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("report_{case_name}.md"))
    };
    reject_html_path(&dest)?;

    fs::write(&dest, markdown_content)
        .map_err(|e| format!("写入 Markdown 报告失败 ({}): {e}", dest.display()))?;

    append_log(
        case_dir,
        actor,
        "REPORT_EXPORT_MD",
        &dest.to_string_lossy().replace('\\', "/"),
        AuditStatus::Success,
    )?;

    Ok(dest)
}

/// 导出全盘文件哈希清单 CSV 到案件 `reports/files_hash_<案件名>.csv`
/// （无条件拦截 `.html` / `.htm`，并将 `修改时间(UTC)` 统一归一化为 UTC）。
pub fn export_csv_manifest(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    files: &[ForensicFileEntry],
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        reject_html_path(p)?;
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("files_hash_{case_name}.csv"))
    };
    reject_html_path(&dest)?;

    let group_by_sid: HashMap<String, String> = crate::case_store::load_case_meta(case_dir)
        .map(|m| {
            m.sources
                .into_iter()
                .map(|s| (s.source_id, s.group_name))
                .collect()
        })
        .unwrap_or_default();

    let mut csv = String::with_capacity(files.len() * 176 + 160);
    // 写入 UTF-8 BOM 以便 Windows Excel 直接正确显示中文列名与路径
    csv.push('\u{FEFF}');
    csv.push_str("文件路径,检材ID,分组,大小(字节),修改时间(UTC),状态,物理位置,SHA-256,标记,GPS坐标,敏感线索\n");
    for f in files {
        let sid = if f.source_id.trim().is_empty() {
            "src-001"
        } else {
            f.source_id.as_str()
        };
        let grp = group_by_sid.get(sid).map(String::as_str).unwrap_or("");
        let ioc_str = f
            .iocs
            .iter()
            .map(|c| format!("[{}] {}", c.category, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        let mtime_utc_norm = normalize_csv_utc_timestamp(&f.mtime_utc);
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            escape_csv_cell(&f.path),
            escape_csv_cell(sid),
            escape_csv_cell(grp),
            f.size,
            escape_csv_cell(&mtime_utc_norm),
            escape_csv_cell(&f.status_label),
            escape_csv_cell(&f.physical_location),
            escape_csv_cell(&f.sha256),
            escape_csv_cell(f.tag.short_label()),
            escape_csv_cell(f.exif_gps.as_deref().unwrap_or("")),
            escape_csv_cell(&ioc_str),
        ));
    }

    fs::write(&dest, csv).map_err(|e| format!("写入 CSV 清单失败 ({}): {e}", dest.display()))?;

    append_log(
        case_dir,
        actor,
        "CSV_MANIFEST_EXPORT",
        &format!(
            "{} ({} 条记录)",
            dest.to_string_lossy().replace('\\', "/"),
            files.len()
        ),
        AuditStatus::Success,
    )?;

    Ok(dest)
}

/// 导出标准 11 列 TSK Bodyfile 时间线到案件 `reports/timeline_<案件名>.body`（无条件拦截 `.html` / `.htm`）。
pub fn export_bodyfile_report(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let store = crate::case_sqlite::CaseSqliteStore::open_or_create(case_dir)?;
    let events = store.query_timeline_events(0, usize::MAX)?;
    export_bodyfile_from_events(case_dir, case_name, actor, &events, custom_dest)
}

pub fn export_bodyfile_from_events(
    case_dir: &Path,
    case_name: &str,
    actor: &str,
    events: &[crate::types::TimelineEvent],
    custom_dest: Option<&Path>,
) -> Result<PathBuf, String> {
    let dest = if let Some(p) = custom_dest {
        reject_html_path(p)?;
        p.to_path_buf()
    } else {
        let reports_dir = case_dir.join("reports");
        fs::create_dir_all(&reports_dir)
            .map_err(|e| format!("创建 reports 目录失败: {e}"))?;
        reports_dir.join(format!("timeline_{case_name}.body"))
    };
    reject_html_path(&dest)?;

    let body = crate::timeline::export_tsk_bodyfile(events);
    fs::write(&dest, body)
        .map_err(|e| format!("写入 Bodyfile 报告失败 ({}): {e}", dest.display()))?;

    append_log(
        case_dir,
        actor,
        "REPORT_EXPORT_BODYFILE",
        &format!(
            "{} ({} 条事件)",
            dest.to_string_lossy().replace('\\', "/"),
            events.len()
        ),
        AuditStatus::Success,
    )?;

    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_logger::{append_log, verify_audit_chain};
    use crate::case_store::create_case;
    use tempfile::TempDir;

    #[test]
    fn reporter_v2_and_unconditional_html_rejection_and_csv_utc() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "报告V2验证", "徐海洋").unwrap();
        let case_dir = Path::new(&meta.case_dir);

        append_log(case_dir, "徐海洋", "VERIFY", "img.vhd", AuditStatus::Success).unwrap();
        let chain = verify_audit_chain(case_dir).unwrap();
        assert!(chain.valid);

        let mut f = ForensicFileEntry::default();
        f.id = 1;
        f.path = "/三刀.txt".to_string();
        f.size = 268;
        f.mtime_utc = "2023-09-04 19:54:42 +08:00".to_string();
        f.status_label = "已删除/隐藏".to_string();
        f.is_deleted = true;
        f.is_hidden = true;
        f.sha256 = "ab".repeat(32);

        let carved = vec![CarvedHit {
            id: 1,
            source_id: String::new(),
            signature_kind: "OLE2".to_string(),
            disk_offset: 48640,
            sector: 95,
            estimated_size: 4096,
            completeness: "Intact".to_string(),
            sha256: Some("cd".repeat(32)),
            blake3: None,
            partition_index: Some(0),
            note: "FAT32 unallocated".to_string(),
        }];

        let logs = crate::audit_logger::read_logs_desc(case_dir).unwrap();
        let md = generate_markdown_report_v2(
            &meta,
            None,
            &[f.clone()],
            &logs,
            Some(&chain),
            &carved,
            Some("检测到 1 个时间突发窗口"),
        );
        assert!(md.contains(&chain.head_sha256));
        assert!(md.contains("未分配区文件雕复命中"));
        assert!(md.contains("多源超级时间线与突发异常摘要"));

        let csv_path =
            export_csv_manifest(case_dir, &meta.case_name, &meta.actor, &[f.clone()], None)
                .unwrap();
        let csv_text = fs::read_to_string(&csv_path).unwrap();
        assert!(csv_text.contains("修改时间(UTC)"));
        assert!(csv_text.contains("2023-09-04 11:54:42 UTC"));

        // Reject .html and .htm unconditionally on both markdown and csv exports
        assert!(export_markdown_report(
            case_dir,
            &meta.case_name,
            &meta.actor,
            &md,
            Some(&tmp.path().join("bad.HTM")),
        )
        .unwrap_err()
        .contains("禁止导出 HTML"));

        assert!(export_csv_manifest(
            case_dir,
            &meta.case_name,
            &meta.actor,
            &[f],
            Some(&tmp.path().join("bad.html")),
        )
        .unwrap_err()
        .contains("禁止导出 HTML"));
    }

    #[test]
    fn parse_markdown_blocks_renders_report_headings_quotes_bullets_and_tables() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "浏览模式验证", "徐海洋").unwrap();
        let case_dir = Path::new(&meta.case_dir);
        append_log(case_dir, "徐海洋", "OPEN", "a|b.txt", AuditStatus::Success).unwrap();

        let vol = VolumeAnalysis {
            container: crate::types::ContainerInfo::default(),
            sector0_sig_wiped: false,
            empty_volume_detected: false,
            has_boot_anomaly: false,
            anomaly_message: String::new(),
            partitions: Vec::new(),
            candidate_dbrs: Vec::new(),
            active_dbr_sector: 128,
            bpb: None,
            sector_segments: Vec::new(),
            struct_params: Vec::new(),
            tsk_status: "Native Rust".to_string(),
        };

        let mut f = ForensicFileEntry::default();
        f.id = 1;
        f.path = "/目录/pipe|name.txt".to_string();
        f.size = 512;
        f.mtime_utc = "2024-01-02 03:04:05 UTC".to_string();
        f.status_label = "正常".to_string();
        f.is_hidden = true;
        f.sha256 = "0123456789abcdef".repeat(4);

        let logs = crate::audit_logger::read_logs_desc(case_dir).unwrap();
        let md = generate_markdown_report_v2(&meta, Some(&vol), &[f], &logs, None, &[], None);
        let blocks = parse_markdown_blocks(&md);

        assert!(blocks.iter().any(|b| b.kind == 0 && b.text.contains("浏览模式验证")));
        assert!(blocks.iter().any(|b| b.kind == 3 && b.text.contains("合规基线")));
        assert!(blocks.iter().any(|b| b.kind == 1 && b.text == "一、案件与原始证据固定信息"));
        assert!(blocks.iter().any(|b| b.kind == 5
            && b.lead == "当前激活引导扇区 (DBR)："
            && b.text == "#128"));
        let notable_hdr = blocks
            .iter()
            .find(|b| b.kind == 6 && b.col_count == 7 && b.cells[0] == "文件路径")
            .expect("notable files table header");
        let pipe_row = blocks
            .iter()
            .find(|b| b.kind == 7 && b.col_count == 7 && b.cells[0].contains("pipe|name.txt"))
            .expect("escaped pipe in table cell must not split columns");
        assert_eq!(notable_hdr.stretches, pipe_row.stretches);
        let stretch_sum: f32 = pipe_row.stretches[..7].iter().sum();
        assert!((stretch_sum - 1.0).abs() < 1e-4, "sum={stretch_sum}");
        assert_eq!(pipe_row.stretches[7], 0.0);
        assert!(pipe_row.monospace[0]);
        assert!(pipe_row.align_right[1]);
        assert!(pipe_row.monospace[6]);
        assert!(blocks
            .iter()
            .any(|b| b.kind == 5 && b.text.contains("______________________")));

        // Verify 500-row table cap + truncation quote notice
        let mut big_md = String::from("| # | Name |\n| ---: | :--- |\n");
        for idx in 1..=510 {
            big_md.push_str(&format!("| {idx} | row-{idx} |\n"));
        }
        let big_blocks = parse_markdown_blocks(&big_md);
        let row_blocks: Vec<_> = big_blocks.iter().filter(|b| b.kind == 7).collect();
        assert_eq!(row_blocks.len(), MAX_PREVIEW_TABLE_ROWS);
        assert!(row_blocks.last().unwrap().is_last_row);
        assert!(big_blocks
            .iter()
            .any(|b| b.kind == 3 && b.text.contains("共 510 行")));
    }

    #[test]
    fn backfill_pending_hashes_on_export_persists_real_sha256() {
        use crate::case_sqlite::CaseSqliteStore;
        use crate::case_store::{save_case_meta, SourceEvidenceMeta};
        use crate::types::encode_extents;
        use md5::Md5;
        use sha2::{Digest, Sha256};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let img_path = tmp.path().join("evidence_backfill.img");
        let payload = b"FORENSIC_BACKFILL_PAYLOAD_0123456789ABCDEF";
        let mut disk = vec![0u8; 4096];
        disk[..payload.len()].copy_from_slice(payload);
        fs::write(&img_path, &disk).unwrap();

        let expected_sha = hex::encode(Sha256::digest(payload));
        let expected_md5 = hex::encode(Md5::digest(payload));

        let mut meta = create_case(&ws, "按需哈希回填验证", "采证员").unwrap();
        let case_dir = PathBuf::from(&meta.case_dir);
        meta.source_image = Some(SourceEvidenceMeta {
            path: img_path.to_string_lossy().to_string(),
            container_format: "Raw".to_string(),
            total_bytes: disk.len() as u64,
            initial_sha256: "00".repeat(32),
            initial_md5: "00".repeat(16),
            ..Default::default()
        });
        save_case_meta(&case_dir, &meta).unwrap();

        let mut f = ForensicFileEntry::default();
        f.id = 1;
        f.path = "/Users/alice/secret.txt".to_string();
        f.parent_dir = "/Users/alice".to_string();
        f.name = "secret.txt".to_string();
        f.extension = "txt".to_string();
        f.size = payload.len() as u64;
        f.is_deleted = true;
        f.status_label = "已删除".to_string();
        f.sha256 = "Pending".to_string();
        f.extent_blob = encode_extents(&[(0, 0, payload.len() as u64)]);

        let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
        store.insert_files_batch(&[f]).unwrap();

        // Preview mode defaults to fast non-backfill
        let preview_md = generate_case_report(&case_dir, false).unwrap();
        assert!(preview_md.contains("`Pending`"));

        // Export mode backfills Pending hashes and persists them to SQLite
        let export_md = generate_case_report_with_options(
            &case_dir,
            false,
            ReportRenderOptions {
                concise_only: false,
                backfill_pending_hashes: true,
                ..Default::default()
            },
        )
        .unwrap();
        let sha_prefix: String = expected_sha.chars().take(16).collect();
        assert!(
            export_md.contains(&sha_prefix),
            "expected backfilled SHA-256 prefix {sha_prefix} in report:\n{export_md}"
        );
        assert!(
            !export_md.contains("`Pending`"),
            "formal report should not contain `Pending` for backfilled file"
        );

        let updated = store.get_file_by_id(1).unwrap().unwrap();
        assert_eq!(updated.sha256, expected_sha);
        assert_eq!(updated.md5.as_deref(), Some(expected_md5.as_str()));
        assert!(!updated.header_hex_16.is_empty());
    }

    #[test]
    fn concise_report_mode_highlights_verified_findings_and_adds_disclosure() {
        use crate::case_sqlite::{CaseSqliteStore, NewFindingDraft};
        use crate::types::{EvidenceTag, FindingCategory, HostArtifactRecord};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "精简交付报告验证", "采证员").unwrap();
        let case_dir = PathBuf::from(&meta.case_dir);
        let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();

        let mut pinned_file = ForensicFileEntry::default();
        pinned_file.id = 1;
        pinned_file.path = "/Users/bob/evidence.docx".to_string();
        pinned_file.parent_dir = "/Users/bob".to_string();
        pinned_file.name = "evidence.docx".to_string();
        pinned_file.extension = "docx".to_string();
        pinned_file.size = 1024;
        pinned_file.tag = EvidenceTag::Notable;
        pinned_file.sha256 = "aa".repeat(32);

        let mut noise_deleted = ForensicFileEntry::default();
        noise_deleted.id = 2;
        noise_deleted.path = "/Windows/Temp/noise_deleted.tmp".to_string();
        noise_deleted.parent_dir = "/Windows/Temp".to_string();
        noise_deleted.name = "noise_deleted.tmp".to_string();
        noise_deleted.extension = "tmp".to_string();
        noise_deleted.size = 64;
        noise_deleted.is_deleted = true;
        noise_deleted.status_label = "已删除".to_string();
        noise_deleted.sha256 = "bb".repeat(32);

        store
            .insert_files_batch(&[pinned_file, noise_deleted])
            .unwrap();
        store
            .save_host_artifacts(&[HostArtifactRecord {
                id: 0,
                source_id: String::new(),
                os_family: "windows".to_string(),
                category: "WindowsHost".to_string(),
                subject: "SYSTEM:TimeZone".to_string(),
                detail: "UTC+08:00".to_string(),
                timestamp_utc: None,
                source_path: "/Windows/System32/config/SYSTEM".to_string(),
                file_id: None,
            }])
            .unwrap();

        let verified = store
            .insert_finding(&NewFindingDraft {
                case_id: meta.case_id.clone(),
                source_id: "src-001".to_string(),
                title: "已确认恶意文档".to_string(),
                category: FindingCategory::EvidenceFile,
                evidence_anchor: "/Users/bob/evidence.docx".to_string(),
                anchor_kind: "file".to_string(),
                resolved_file_id: Some(1),
                resolved_byte_offset: Some(4096),
                resolved_sector: Some(8),
                anchor_sha256: Some("aa".repeat(32)),
                raw_excerpt: "DOCX macro stream".to_string(),
                reasoning: "Matched key doc".to_string(),
                verification_source: "mcp:seatool-mcp".to_string(),
                actor: "mcp:test".to_string(),
            })
            .unwrap();
        store
            .update_finding_status(
                verified.id,
                FindingStatus::Verified,
                "采证员",
                Some("经人工核对确认有效"),
            )
            .unwrap();

        let _pending = store
            .insert_finding(&NewFindingDraft {
                case_id: meta.case_id.clone(),
                source_id: "src-001".to_string(),
                title: "待核验杂项猜测".to_string(),
                category: FindingCategory::CorrelatedClue,
                evidence_anchor: "/Windows/Temp/noise_deleted.tmp".to_string(),
                anchor_kind: "file".to_string(),
                resolved_file_id: Some(2),
                resolved_byte_offset: None,
                resolved_sector: None,
                anchor_sha256: Some("bb".repeat(32)),
                raw_excerpt: "tmp".to_string(),
                reasoning: "unverified guess".to_string(),
                verification_source: "mcp:seatool-mcp".to_string(),
                actor: "mcp:test".to_string(),
            })
            .unwrap();

        let full_md = generate_case_report_with_options(
            &case_dir,
            false,
            ReportRenderOptions {
                concise_only: false,
                backfill_pending_hashes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(full_md.contains("### 执行摘要 (Executive Summary)"));
        assert!(full_md.contains("### 工具方法与 AI 辅助披露 (SWGDE / Daubert)"));
        assert!(full_md.contains("noise_deleted.tmp"));
        assert!(full_md.contains("待核验杂项猜测"));

        // Findings section precedes long notable table inside Section III
        let pos_findings = full_md.find("### 案件证据篮与验真结论").unwrap();
        let pos_table_hdr = full_md.find("| 文件路径 | 大小 (B) |").unwrap();
        assert!(pos_findings < pos_table_hdr);

        let concise_md = generate_case_report_with_options(
            &case_dir,
            false,
            ReportRenderOptions {
                concise_only: true,
                backfill_pending_hashes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(concise_md.contains("已确认恶意文档"));
        assert!(concise_md.contains("经人工核对确认有效"));
        assert!(concise_md.contains("evidence.docx"));
        assert!(!concise_md.contains("noise_deleted.tmp"));
        assert!(!concise_md.contains("待核验杂项猜测"));
        assert!(concise_md.contains("精简交付模式已折叠"));
    }

    #[test]
    fn ready_l3_source_counts_as_parsed_in_multi_source_report() {
        use crate::case_store::{save_case_meta, SourceEvidenceMeta};
        use crate::types::SourceParseStatus;

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let mut meta = create_case(&ws, "ReadyL3计数验证", "采证员").unwrap();
        let case_dir = PathBuf::from(&meta.case_dir);
        meta.sources = vec![
            SourceEvidenceMeta {
                source_id: "src-001".to_string(),
                display_name: "disk1.img".to_string(),
                path: tmp.path().join("d1.img").to_string_lossy().to_string(),
                total_bytes: 512,
                initial_sha256: "aa".repeat(32),
                parse_status: SourceParseStatus::ReadyL3,
                ..Default::default()
            },
            SourceEvidenceMeta {
                source_id: "src-002".to_string(),
                display_name: "disk2.img".to_string(),
                path: tmp.path().join("d2.img").to_string_lossy().to_string(),
                total_bytes: 512,
                initial_sha256: "bb".repeat(32),
                parse_status: SourceParseStatus::ReadyL1,
                ..Default::default()
            },
        ];
        save_case_meta(&case_dir, &meta).unwrap();

        let md = generate_case_report_with_options(
            &case_dir,
            false,
            ReportRenderOptions {
                concise_only: false,
                backfill_pending_hashes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(md.contains("共 2 份异构检材（已解析 2 份）"), "{md}");
    }
}
