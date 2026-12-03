//! 受 Zip-Bomb 熔断保护的 OOXML（.docx/.xlsx/.pptx）/ ZIP / OLE2（.doc/.xls/.ppt/.tmp）流式穿透扫描器

use crate::rules_engine::RulesEngine;
use crate::strings_ioc::{extract_ioc_clues, extract_searchable_text};
use crate::types::{IocClue, IocHitRecord};
use cfb::CompoundFile;
use encoding_rs::{GB18030, UTF_16LE, WINDOWS_1252};
use std::io::{Cursor, Read};
use zip::{CompressionMethod, ZipArchive};

/// 嵌套归档与文档扫描安全熔断上限（防 Zip-Bomb / OOM）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipBombLimits {
    pub max_member_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_nesting_depth: usize,
    pub max_entry_count: usize,
}

impl Default for ZipBombLimits {
    fn default() -> Self {
        Self {
            max_member_bytes: 32 * 1024 * 1024, // 32 MiB
            max_compression_ratio: 50,          // 50:1
            max_nesting_depth: 3,
            max_entry_count: 1024,
        }
    }
}

/// 兼容 Wave 1 骨架别名
pub type ContainerScanLimits = ZipBombLimits;

/// 容器穿透扫描结果
#[derive(Debug, Clone, Default)]
pub struct ContainerScanResult {
    pub container_kind: String,
    pub extracted_text: String,
    pub metadata: Vec<(String, String)>,
    pub iocs: Vec<IocHitRecord>,
    pub ioc_clues: Vec<IocClue>,
    pub entries_scanned: usize,
    pub aborted_reason: Option<String>,
}

/// 穿透扫描 ZIP / OOXML / OLE2 容器字节流（默认规则引擎）
pub fn scan_container_bytes(
    bytes: &[u8],
    filename_hint: &str,
    limits: &ZipBombLimits,
    rules: Option<&RulesEngine>,
) -> Result<ContainerScanResult, String> {
    let mut res = ContainerScanResult::default();
    scan_container_recursive(bytes, filename_hint, 0, limits, &mut res)?;

    let combined_for_ioc = if res.metadata.is_empty() {
        res.extracted_text.clone()
    } else {
        let meta_lines: Vec<String> = res
            .metadata
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        format!("{}\n{}", res.extracted_text, meta_lines.join("\n"))
    };

    let default_engine;
    let engine = match rules {
        Some(e) => e,
        None => {
            default_engine = RulesEngine::new_default();
            &default_engine
        }
    };
    res.iocs = engine.scan_bytes(combined_for_ioc.as_bytes(), None, None);
    res.ioc_clues = extract_ioc_clues(&combined_for_ioc);
    Ok(res)
}

fn scan_container_recursive(
    bytes: &[u8],
    filename_hint: &str,
    depth: usize,
    limits: &ZipBombLimits,
    out: &mut ContainerScanResult,
) -> Result<(), String> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        scan_zip_or_ooxml(bytes, filename_hint, depth, limits, out)
    } else if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        scan_ole2(bytes, filename_hint, depth, limits, out)
    } else {
        Err(format!(
            "不支持的容器格式 `{filename_hint}`（非 ZIP/OOXML 或 OLE2 CFB）"
        ))
    }
}

fn read_bounded(
    reader: &mut dyn Read,
    declared_size: Option<u64>,
    compressed_size: Option<u64>,
    is_compressed: bool,
    limits: &ZipBombLimits,
) -> Result<Vec<u8>, String> {
    if let Some(decl) = declared_size {
        if decl > limits.max_member_bytes {
            return Err(format!(
                "Zip-Bomb 熔断：成员声明大小 {decl} B 超过上限 {} B",
                limits.max_member_bytes
            ));
        }
        if is_compressed && decl > 4096 {
            match compressed_size {
                Some(0) => {
                    return Err("Zip-Bomb 熔断：压缩流声明压缩大小为 0 但展开非空".to_string());
                }
                Some(cs) if decl > cs.saturating_mul(limits.max_compression_ratio) => {
                    return Err(format!(
                        "Zip-Bomb 熔断：成员压缩比 {}:1 超过上限 {}:1",
                        decl / cs.max(1),
                        limits.max_compression_ratio
                    ));
                }
                _ => {}
            }
        }
    }

    let cap = declared_size
        .unwrap_or(4096)
        .min(limits.max_member_bytes)
        .min(1024 * 1024) as usize;
    let mut buf = Vec::with_capacity(cap);
    let mut chunk = [0u8; 8192];
    let mut total_read = 0u64;

    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("读取容器数据流失败: {e}"))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > limits.max_member_bytes {
            return Err(format!(
                "Zip-Bomb 熔断：实际解压流超过单成员上限 {} B",
                limits.max_member_bytes
            ));
        }
        if is_compressed && total_read > 4096 {
            match compressed_size {
                Some(0) => {
                    return Err("Zip-Bomb 熔断：压缩流实际读取超过阈值但压缩大小声明为 0".to_string());
                }
                Some(cs) if total_read > cs.saturating_mul(limits.max_compression_ratio) => {
                    return Err(format!(
                        "Zip-Bomb 熔断：实际解压比 {}:1 超过上限 {}:1",
                        total_read / cs.max(1),
                        limits.max_compression_ratio
                    ));
                }
                _ => {}
            }
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn scan_zip_or_ooxml(
    bytes: &[u8],
    filename_hint: &str,
    depth: usize,
    limits: &ZipBombLimits,
    out: &mut ContainerScanResult,
) -> Result<(), String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("ZIP/OOXML 打开失败 `{filename_hint}`: {e}"))?;

    if archive.len() > limits.max_entry_count {
        return Err(format!(
            "Zip-Bomb 熔断：归档成员数 {} 超过上限 {}",
            archive.len(),
            limits.max_entry_count
        ));
    }

    let mut is_ooxml = false;
    let mut is_apk = false;
    let mut has_xlsx_sheets = false;
    let mut shared_strings_idx: Option<usize> = None;
    let mut manifest_lines: Vec<String> = Vec::new();
    let total_entries = archive.len();
    for idx in 0..total_entries {
        if let Some(name) = archive.name_for_index(idx) {
            let lower = name.to_ascii_lowercase().replace('\\', "/");
            if lower == "word/document.xml"
                || lower == "xl/sharedstrings.xml"
                || lower.starts_with("xl/worksheets/")
                || lower.starts_with("ppt/slides/")
                || lower == "[content_types].xml"
            {
                is_ooxml = true;
            }
            if lower == "xl/sharedstrings.xml" {
                shared_strings_idx = Some(idx);
            }
            if lower.starts_with("xl/worksheets/sheet") && lower.ends_with(".xml") {
                has_xlsx_sheets = true;
            }
            if lower == "androidmanifest.xml" || lower == "classes.dex" {
                is_apk = true;
            }
            if !name.ends_with('/') && manifest_lines.len() < 200 {
                manifest_lines.push(name.replace('\\', "/"));
            }
        }
    }
    if out.container_kind.is_empty() {
        out.container_kind = if is_ooxml {
            "OOXML"
        } else if is_apk {
            "APK"
        } else {
            "ZIP"
        }
        .to_string();
    }
    if !is_ooxml && !manifest_lines.is_empty() {
        let mut hdr = format!("[{} Archive Manifest: {total_entries} entries]", out.container_kind);
        for item in &manifest_lines {
            hdr.push('\n');
            hdr.push_str(item);
        }
        if total_entries > manifest_lines.len() {
            hdr.push_str(&format!("\n... (+{} more entries)", total_entries - manifest_lines.len()));
        }
        if !out.extracted_text.is_empty() {
            out.extracted_text.push('\n');
        }
        out.extracted_text.push_str(&hdr);
    }

    let archive_budget = limits.max_member_bytes.saturating_mul(4);
    let mut total_archive_bytes = 0u64;
    let mut extra_text_budget = 2 * 1024 * 1024usize;
    let mut xlsx_shared_strings: Vec<String> = Vec::new();
    if let Some(ss_idx) = shared_strings_idx {
        if let Ok(mut ss_entry) = archive.by_index(ss_idx) {
            let is_comp = ss_entry.compression() != CompressionMethod::Stored;
            let dsz = ss_entry.size();
            let csz = ss_entry.compressed_size();
            if let Ok(ss_bytes) = read_bounded(&mut ss_entry, Some(dsz), Some(csz), is_comp, limits)
            {
                total_archive_bytes = total_archive_bytes.saturating_add(ss_bytes.len() as u64);
                xlsx_shared_strings = parse_xlsx_shared_strings(&String::from_utf8_lossy(&ss_bytes));
            }
        }
    }

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("ZIP 成员 #{idx} 读取失败: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().replace('\\', "/");
        let lower = name.to_ascii_lowercase();
        let is_compressed = entry.compression() != CompressionMethod::Stored;
        let decl_size = entry.size();
        let comp_size = entry.compressed_size();

        let is_ooxml_target = lower == "word/document.xml"
            || (lower.starts_with("word/header") && lower.ends_with(".xml"))
            || (lower.starts_with("word/footer") && lower.ends_with(".xml"))
            || lower == "word/comments.xml"
            || lower == "xl/sharedstrings.xml"
            || (lower.starts_with("xl/worksheets/sheet") && lower.ends_with(".xml"))
            || (lower.starts_with("ppt/slides/slide") && lower.ends_with(".xml"))
            || (lower.starts_with("ppt/notesslides/notesslide") && lower.ends_with(".xml"))
            || lower == "docprops/core.xml"
            || lower == "docprops/app.xml";

        let is_nested_container = lower.ends_with(".zip")
            || lower.ends_with(".docx")
            || lower.ends_with(".xlsx")
            || lower.ends_with(".pptx")
            || lower.ends_with(".doc")
            || lower.ends_with(".xls")
            || lower.ends_with(".ppt");

        let is_plain_text_entry = !is_ooxml
            && matches!(
                lower.rsplit('.').next(),
                Some(
                    "txt"
                        | "csv"
                        | "tsv"
                        | "json"
                        | "xml"
                        | "log"
                        | "md"
                        | "ini"
                        | "cfg"
                        | "conf"
                        | "yaml"
                        | "yml"
                        | "ps1"
                        | "bat"
                        | "cmd"
                        | "sh"
                        | "py"
                        | "sql"
                        | "html"
                        | "htm"
                        | "properties"
                        | "pem"
                        | "crt"
                        | "plist"
                )
            );

        let is_apk_or_bin_strings_entry = !is_ooxml
            && !is_plain_text_entry
            && decl_size <= 2 * 1024 * 1024
            && (lower == "androidmanifest.xml"
                || (lower.starts_with("classes") && lower.ends_with(".dex"))
                || lower.ends_with(".so")
                || lower.ends_with(".arsc"));

        // 对压缩炸弹测试：即使条目后缀未知，也要校验其压缩比与声明上限
        if !is_ooxml_target && !is_nested_container && !is_plain_text_entry && !is_apk_or_bin_strings_entry {
            if decl_size > limits.max_member_bytes
                || (is_compressed
                    && decl_size > 4096
                    && (comp_size == 0
                        || decl_size > comp_size.saturating_mul(limits.max_compression_ratio)))
            {
                return Err(format!(
                    "Zip-Bomb 熔断：成员 `{name}` 触发大小或压缩比阈值"
                ));
            }
            continue;
        }

        let payload = read_bounded(
            &mut entry,
            Some(decl_size),
            Some(comp_size),
            is_compressed,
            limits,
        )?;
        total_archive_bytes = total_archive_bytes.saturating_add(payload.len() as u64);
        if total_archive_bytes > archive_budget {
            return Err(format!(
                "Zip-Bomb 熔断：归档累计解压字节超过总预算 {archive_budget} B"
            ));
        }
        out.entries_scanned += 1;

        if is_nested_container {
            if depth + 1 >= limits.max_nesting_depth {
                return Err(format!(
                    "Zip-Bomb 熔断：嵌套归档 `{name}` 深度 {} 达到或超过上限 {}",
                    depth + 1,
                    limits.max_nesting_depth
                ));
            }
            scan_container_recursive(&payload, &name, depth + 1, limits, out)?;
            continue;
        }

        if is_ooxml_target {
            if lower == "xl/sharedstrings.xml" && has_xlsx_sheets && !xlsx_shared_strings.is_empty()
            {
                continue;
            }
            let xml_str = String::from_utf8_lossy(&payload);
            if lower == "docprops/core.xml" || lower == "docprops/app.xml" {
                extract_ooxml_core_meta(&xml_str, &mut out.metadata);
            }
            let extracted_sheet = if lower.starts_with("xl/worksheets/sheet")
                && lower.ends_with(".xml")
            {
                let rows = extract_xlsx_sheet_rows(&xml_str, &xlsx_shared_strings);
                if rows.trim().is_empty() {
                    None
                } else {
                    Some(format!("--- [{name}] ---\n{}", rows.trim()))
                }
            } else {
                None
            };
            let block = extracted_sheet.unwrap_or_else(|| strip_xml_tags(&xml_str).trim().to_string());
            if !block.trim().is_empty() {
                if !out.extracted_text.is_empty() {
                    out.extracted_text.push('\n');
                }
                out.extracted_text.push_str(block.trim());
            }
        } else if is_plain_text_entry || is_apk_or_bin_strings_entry {
            if extra_text_budget == 0 {
                continue;
            }
            let text = extract_searchable_text(&payload);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                let take = trimmed.len().min(extra_text_budget);
                let mut end = take;
                while end > 0 && !trimmed.is_char_boundary(end) {
                    end -= 1;
                }
                if end > 0 {
                    if !out.extracted_text.is_empty() {
                        out.extracted_text.push('\n');
                    }
                    out.extracted_text.push_str(&format!("--- [{name}] ---\n{}", &trimmed[..end]));
                    extra_text_budget = extra_text_budget.saturating_sub(end);
                }
            }
        }
    }

    Ok(())
}

fn decode_xml_entities_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            let mut ent = String::new();
            let mut closed = false;
            for _ in 0..12 {
                let Some(&nc) = chars.peek() else { break };
                chars.next();
                if nc == ';' {
                    closed = true;
                    break;
                }
                if nc.is_whitespace() || nc == '<' {
                    ent.push(nc);
                    break;
                }
                ent.push(nc);
            }
            if closed {
                if let Some(ch) = decode_xml_entity(&ent) {
                    out.push(ch);
                    continue;
                }
                if let Some(dec) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    if let Ok(cp) = u32::from_str_radix(dec, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            continue;
                        }
                    }
                } else if let Some(dec) = ent.strip_prefix('#') {
                    if let Ok(cp) = dec.parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            continue;
                        }
                    }
                }
                out.push('&');
                out.push_str(&ent);
                out.push(';');
            } else {
                out.push('&');
                out.push_str(&ent);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(si_start) = rest.find("<si") {
        let after_open = &rest[si_start + 3..];
        let Some(gt) = after_open.find('>') else {
            break;
        };
        let body_start = &after_open[gt + 1..];
        let Some(si_end) = body_start.find("</si>") else {
            break;
        };
        let si_body = &body_start[..si_end];
        let mut cell_text = String::new();
        let mut cur = si_body;
        while let Some(t_idx) = cur.find("<t") {
            let after_t = &cur[t_idx + 2..];
            let next_ch = after_t.chars().next();
            if !matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n')) {
                cur = &cur[t_idx + 2..];
                continue;
            }
            let Some(t_gt) = after_t.find('>') else {
                break;
            };
            if after_t[..t_gt].ends_with('/') {
                cur = &after_t[t_gt + 1..];
                continue;
            }
            let t_body = &after_t[t_gt + 1..];
            let Some(t_end) = t_body.find("</t>") else {
                break;
            };
            cell_text.push_str(&decode_xml_entities_str(&t_body[..t_end]));
            cur = &t_body[t_end + 4..];
        }
        out.push(cell_text);
        rest = &body_start[si_end + 5..];
    }
    out
}

fn extract_xlsx_tag_text(cell_body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let idx = cell_body.find(&open)?;
    let after = &cell_body[idx + open.len()..];
    let gt = after.find('>')?;
    if after[..gt].ends_with('/') {
        return Some(String::new());
    }
    let inner = &after[gt + 1..];
    let end = inner.find(&close)?;
    Some(decode_xml_entities_str(inner[..end].trim()))
}

fn extract_xlsx_sheet_rows(xml: &str, shared_strings: &[String]) -> String {
    let mut rows_out = Vec::new();
    let mut rest = xml;
    while let Some(r_idx) = rest.find("<row") {
        let after_r = &rest[r_idx + 4..];
        if !matches!(after_r.chars().next(), Some('>' | ' ' | '\t' | '\r' | '\n')) {
            rest = &rest[r_idx + 4..];
            continue;
        }
        let Some(r_gt) = after_r.find('>') else {
            break;
        };
        if after_r[..r_gt].ends_with('/') {
            rest = &after_r[r_gt + 1..];
            continue;
        }
        let r_body_all = &after_r[r_gt + 1..];
        let Some(r_end) = r_body_all.find("</row>") else {
            break;
        };
        let row_body = &r_body_all[..r_end];
        let mut cells = Vec::new();
        let mut cur = row_body;
        while let Some(c_idx) = cur.find("<c") {
            let after_c = &cur[c_idx + 2..];
            if !matches!(after_c.chars().next(), Some('>' | ' ' | '\t' | '\r' | '\n')) {
                cur = &cur[c_idx + 2..];
                continue;
            }
            let Some(c_gt) = after_c.find('>') else {
                break;
            };
            let attrs = &after_c[..c_gt];
            if attrs.ends_with('/') {
                cur = &after_c[c_gt + 1..];
                continue;
            }
            let c_inner_all = &after_c[c_gt + 1..];
            let Some(c_end) = c_inner_all.find("</c>") else {
                break;
            };
            let c_body = &c_inner_all[..c_end];
            let is_shared = attrs.contains("t=\"s\"") || attrs.contains("t='s'");
            let is_inline = attrs.contains("t=\"inlineStr\"") || attrs.contains("t='inlineStr'");
            let val = if is_inline {
                extract_xlsx_tag_text(c_body, "t").unwrap_or_default()
            } else if is_shared {
                if let Some(raw_idx) = extract_xlsx_tag_text(c_body, "v") {
                    raw_idx
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .and_then(|i| shared_strings.get(i))
                        .cloned()
                        .unwrap_or(raw_idx)
                } else {
                    String::new()
                }
            } else {
                extract_xlsx_tag_text(c_body, "v")
                    .or_else(|| extract_xlsx_tag_text(c_body, "t"))
                    .unwrap_or_default()
            };
            if !val.is_empty() {
                cells.push(val);
            }
            cur = &c_inner_all[c_end + 4..];
        }
        if !cells.is_empty() {
            rows_out.push(cells.join("\t"));
        }
        rest = &r_body_all[r_end + 6..];
    }
    rows_out.join("\n")
}

/// 剥离 OOXML/XML 标签并保留段落/表格边界换行，避免连续 `<w:t>` 拆分 Token
pub fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len() / 2);
    let mut in_tag = false;
    let mut tag_buf = String::new();
    let mut entity_buf = String::new();
    let mut in_entity = false;

    for ch in xml.chars() {
        if in_tag {
            if ch == '>' {
                in_tag = false;
                let t = tag_buf.trim();
                let lower = t.to_ascii_lowercase();
                if lower.starts_with("/w:p")
                    || lower.starts_with("/w:tr")
                    || lower.starts_with("/si")
                    || lower.starts_with("/row")
                    || lower.starts_with("/a:p")
                    || lower.starts_with("w:br")
                {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                } else if lower.starts_with("/w:tc") || lower.starts_with("w:tab") {
                    out.push('\t');
                } else if lower.starts_with("/c") && !out.ends_with('\n') && !out.ends_with('\t') {
                    out.push(' ');
                }
                tag_buf.clear();
            } else {
                tag_buf.push(ch);
            }
            continue;
        }
        if ch == '<' {
            if in_entity {
                out.push('&');
                out.push_str(&entity_buf);
                entity_buf.clear();
                in_entity = false;
            }
            in_tag = true;
            tag_buf.clear();
            continue;
        }
        if in_entity {
            if ch == ';' {
                if let Some(decoded) = decode_xml_entity(&entity_buf) {
                    out.push(decoded);
                } else {
                    out.push('&');
                    out.push_str(&entity_buf);
                    out.push(';');
                }
                entity_buf.clear();
                in_entity = false;
            } else if entity_buf.len() < 12 && !ch.is_whitespace() {
                entity_buf.push(ch);
            } else {
                out.push('&');
                out.push_str(&entity_buf);
                out.push(ch);
                entity_buf.clear();
                in_entity = false;
            }
            continue;
        }
        if ch == '&' {
            in_entity = true;
            entity_buf.clear();
        } else {
            out.push(ch);
        }
    }
    if in_entity {
        out.push('&');
        out.push_str(&entity_buf);
    }
    out
}

fn decode_xml_entity(ent: &str) -> Option<char> {
    match ent {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ if ent.starts_with("#x") || ent.starts_with("#X") => {
            u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
        }
        _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

fn extract_ooxml_core_meta(xml: &str, meta: &mut Vec<(String, String)>) {
    for (tag, label) in [
        ("dc:creator", "Author"),
        ("cp:lastModifiedBy", "LastModifiedBy"),
        ("dc:title", "Title"),
        ("dc:subject", "Subject"),
        ("dcterms:created", "Created"),
        ("dcterms:modified", "Modified"),
        ("Application", "Application"),
        ("Company", "Company"),
        ("Template", "Template"),
    ] {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        if let Some(s) = xml.find(&open) {
            if let Some(gt) = xml[s..].find('>') {
                let val_start = s + gt + 1;
                if let Some(e) = xml[val_start..].find(&close) {
                    let val = strip_xml_tags(&xml[val_start..val_start + e])
                        .trim()
                        .to_string();
                    if !val.is_empty() {
                        meta.push((label.to_string(), val));
                    }
                }
            }
        }
    }
}

fn scan_ole2(
    bytes: &[u8],
    filename_hint: &str,
    depth: usize,
    limits: &ZipBombLimits,
    out: &mut ContainerScanResult,
) -> Result<(), String> {
    let mut comp = CompoundFile::open(Cursor::new(bytes))
        .map_err(|e| format!("OLE2 CFB 解析失败 `{filename_hint}`: {e}"))?;
    if out.container_kind.is_empty() {
        out.container_kind = "OLE2".to_string();
    }

    let mut stream_paths = Vec::new();
    for entry in comp.walk() {
        if stream_paths.len() >= limits.max_entry_count {
            return Err(format!(
                "OLE2 熔断：流条目数超过上限 {}",
                limits.max_entry_count
            ));
        }
        if entry.is_stream() {
            stream_paths.push((entry.path().to_path_buf(), entry.len()));
        }
    }

    let mut word_doc: Option<Vec<u8>> = None;
    let mut table0: Option<Vec<u8>> = None;
    let mut table1: Option<Vec<u8>> = None;
    let mut other_streams: Vec<(String, Vec<u8>)> = Vec::new();

    for (path, decl_len) in stream_paths {
        if decl_len > limits.max_member_bytes {
            return Err(format!(
                "OLE2 熔断：流 `{}` 大小 {} B 超过上限 {} B",
                path.display(),
                decl_len,
                limits.max_member_bytes
            ));
        }
        let Ok(mut stream) = comp.open_stream(&path) else {
            continue;
        };
        let data = read_bounded(&mut stream, Some(decl_len), None, false, limits)?;
        out.entries_scanned += 1;

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if name == "WordDocument" {
            word_doc = Some(data);
        } else if name == "0Table" {
            table0 = Some(data);
        } else if name == "1Table" {
            table1 = Some(data);
        } else if name.ends_with("SummaryInformation") {
            parse_ole2_summary_info(&data, &mut out.metadata);
        } else {
            other_streams.push((name, data));
        }
    }

    let mut word_text_extracted = false;
    if let Some(ref wd) = word_doc {
        if let Some(text) = extract_word97_piece_table_text(wd, table0.as_deref(), table1.as_deref())
        {
            if !text.trim().is_empty() {
                if !out.extracted_text.is_empty() {
                    out.extracted_text.push('\n');
                }
                out.extracted_text.push_str(text.trim());
                word_text_extracted = true;
            }
        }
        if !word_text_extracted {
            let fallback = extract_searchable_text(wd);
            if !fallback.trim().is_empty() {
                if !out.extracted_text.is_empty() {
                    out.extracted_text.push('\n');
                }
                out.extracted_text.push_str(fallback.trim());
            }
        }
        // 检查 Word 流或表流中是否嵌入 OOXML 残片
        if let Some(pk_pos) = find_zip_magic(wd) {
            if depth + 1 < limits.max_nesting_depth {
                let _ = scan_zip_or_ooxml(&wd[pk_pos..], "embedded.zip", depth + 1, limits, out);
            }
        }
    }

    for (name, data) in other_streams {
        if let Some(pk_pos) = find_zip_magic(&data) {
            if depth + 1 < limits.max_nesting_depth {
                let _ = scan_zip_or_ooxml(&data[pk_pos..], &name, depth + 1, limits, out);
            }
        }
        if !word_text_extracted || !matches!(name.as_str(), "Data" | "CompObj") {
            let text = extract_searchable_text(&data);
            if !text.trim().is_empty() {
                if !out.extracted_text.is_empty() {
                    out.extracted_text.push('\n');
                }
                out.extracted_text.push_str(text.trim());
            }
        }
    }

    Ok(())
}

fn find_zip_magic(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"PK\x03\x04")
}

/// 解析 Word 97-2003 FIB + Clx (`PlcfPcd`) 片段表，还原完整正文（跨越 > 4 KB 限制）
fn extract_word97_piece_table_text(
    word_doc: &[u8],
    table0: Option<&[u8]>,
    table1: Option<&[u8]>,
) -> Option<String> {
    if word_doc.len() < 0x01AA {
        return None;
    }
    let w_ident = u16::from_le_bytes([word_doc[0], word_doc[1]]);
    if w_ident != 0xA5EC && w_ident != 0xA5DC {
        return None;
    }
    let flags = u16::from_le_bytes([word_doc[0x0A], word_doc[0x0B]]);
    let use_table1 = (flags & 0x0200) != 0;
    let table = if use_table1 {
        table1.or(table0)?
    } else {
        table0.or(table1)?
    };

    let fc_clx = u32::from_le_bytes(word_doc[0x01A2..0x01A6].try_into().ok()?) as usize;
    let lcb_clx = u32::from_le_bytes(word_doc[0x01A6..0x01AA].try_into().ok()?) as usize;
    if lcb_clx < 8 || fc_clx.checked_add(lcb_clx)? > table.len() {
        return None;
    }
    let clx = &table[fc_clx..fc_clx + lcb_clx];
    let mut pos = 0usize;
    while pos < clx.len() && clx[pos] == 0x01 {
        if pos + 3 > clx.len() {
            return None;
        }
        let cb = u16::from_le_bytes([clx[pos + 1], clx[pos + 2]]) as usize;
        pos += 3 + cb;
    }
    if pos + 5 > clx.len() || clx[pos] != 0x02 {
        return None;
    }
    let lcb = u32::from_le_bytes(clx[pos + 1..pos + 5].try_into().ok()?) as usize;
    pos += 5;
    if lcb < 16 || pos.checked_add(lcb)? > clx.len() {
        return None;
    }
    let plcf = &clx[pos..pos + lcb];
    let n = (lcb - 4) / 12;
    if n == 0 || 4 * (n + 1) + 8 * n != lcb {
        return None;
    }

    let mut out = String::new();
    for k in 0..n {
        let cp_start = u32::from_le_bytes(plcf[k * 4..(k + 1) * 4].try_into().ok()?);
        let cp_end = u32::from_le_bytes(plcf[(k + 1) * 4..(k + 2) * 4].try_into().ok()?);
        if cp_end <= cp_start {
            continue;
        }
        let char_len = (cp_end - cp_start) as usize;
        let pcd_off = 4 * (n + 1) + k * 8;
        let fc_raw = u32::from_le_bytes(plcf[pcd_off + 2..pcd_off + 6].try_into().ok()?);
        let is_compressed = (fc_raw & 0x4000_0000) != 0;
        if is_compressed {
            let byte_off = ((fc_raw & 0x3FFF_FFFF) / 2) as usize;
            let byte_end = byte_off.saturating_add(char_len).min(word_doc.len());
            if byte_off < byte_end {
                let (cow, _, _) = WINDOWS_1252.decode(&word_doc[byte_off..byte_end]);
                push_word_clean_chars(&cow, &mut out);
            }
        } else {
            let byte_off = fc_raw as usize;
            let byte_end = byte_off
                .saturating_add(char_len.saturating_mul(2))
                .min(word_doc.len());
            if byte_off + 1 < byte_end {
                let even_end = byte_off + ((byte_end - byte_off) / 2) * 2;
                let (cow, _, _) = UTF_16LE.decode(&word_doc[byte_off..even_end]);
                push_word_clean_chars(&cow, &mut out);
            }
        }
    }
    Some(out)
}

fn push_word_clean_chars(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '\r' | '\u{000B}' => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            '\u{0007}' => out.push('\t'),
            '\t' | '\n' => out.push(ch),
            c if !c.is_control() && c != '\u{FFFD}' => out.push(c),
            _ => {}
        }
    }
}

fn parse_ole2_summary_info(data: &[u8], meta: &mut Vec<(String, String)>) {
    if data.len() < 48 {
        return;
    }
    let byte_order = u16::from_le_bytes([data[0], data[1]]);
    if byte_order != 0xFFFE {
        return;
    }
    let os_major = data[4];
    let os_minor = data[5];
    let os_platform = u16::from_le_bytes([data[6], data[7]]);
    let os_desc = match os_platform {
        0 => Some(format!("Win16 {os_major}.{os_minor}")),
        1 => Some(format!("macOS {os_major}.{os_minor}")),
        2 => Some(format!("Win32 {os_major}.{os_minor}")),
        _ => None,
    };
    if let Some(os_str) = os_desc {
        meta.push(("CreatedOS".to_string(), os_str));
    }

    let num_sections = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
    if num_sections == 0 || data.len() < 48 {
        return;
    }
    let sec_offset = u32::from_le_bytes([data[44], data[45], data[46], data[47]]) as usize;
    if sec_offset + 8 > data.len() {
        return;
    }
    let prop_count = u32::from_le_bytes(
        data[sec_offset + 4..sec_offset + 8]
            .try_into()
            .unwrap_or([0; 4]),
    ) as usize;
    let prop_count = prop_count.min(64);
    for i in 0..prop_count {
        let entry_off = sec_offset + 8 + i * 8;
        if entry_off + 8 > data.len() {
            break;
        }
        let prop_id = u32::from_le_bytes(data[entry_off..entry_off + 4].try_into().unwrap());
        let rel_off = u32::from_le_bytes(data[entry_off + 4..entry_off + 8].try_into().unwrap())
            as usize;
        let val_off = sec_offset.saturating_add(rel_off);
        if val_off + 8 > data.len() {
            continue;
        }
        let prop_type = u32::from_le_bytes(data[val_off..val_off + 4].try_into().unwrap());
        let label = match prop_id {
            2 => "Title",
            3 => "Subject",
            4 => "Author",
            5 => "Keywords",
            6 => "Comments",
            7 => "Template",
            8 => "LastSavedBy",
            12 => "Created",
            13 => "LastSaved",
            18 => "AppName",
            _ => continue,
        };
        if prop_type == 30 && val_off + 8 <= data.len() {
            // VT_LPSTR: try UTF-8, then GB18030 (CP936 superset), then Windows-1252
            let len = u32::from_le_bytes(data[val_off + 4..val_off + 8].try_into().unwrap()) as usize;
            let end = val_off + 8 + len.min(data.len() - (val_off + 8));
            let raw = &data[val_off + 8..end];
            let trimmed = raw
                .split(|&b| b == 0)
                .next()
                .unwrap_or(raw);
            let decoded = match std::str::from_utf8(trimmed) {
                Ok(utf8) => utf8.to_string(),
                Err(_) => {
                    let (gb_cow, _, gb_err) = GB18030.decode(trimmed);
                    if !gb_err {
                        gb_cow.into_owned()
                    } else {
                        WINDOWS_1252.decode(trimmed).0.into_owned()
                    }
                }
            };
            let s = decoded.trim().to_string();
            if !s.is_empty() {
                meta.push((label.to_string(), s));
            }
        } else if prop_type == 31 && val_off + 8 <= data.len() {
            // VT_LPWSTR
            let chars = u32::from_le_bytes(data[val_off + 4..val_off + 8].try_into().unwrap()) as usize;
            let byte_len = chars.saturating_mul(2).min(data.len() - (val_off + 8));
            let even_len = (byte_len / 2) * 2;
            let (cow, _, _) = UTF_16LE.decode(&data[val_off + 8..val_off + 8 + even_len]);
            let s = cow.trim_end_matches('\0').trim().to_string();
            if !s.is_empty() {
                meta.push((label.to_string(), s));
            }
        } else if prop_type == 64 && val_off + 12 <= data.len() {
            // VT_FILETIME (100ns since 1601-01-01 UTC)
            let ft = u64::from_le_bytes(data[val_off + 4..val_off + 12].try_into().unwrap());
            if let Some((utc_str, _)) = crate::parsers::filetime_to_utc(ft) {
                meta.push((label.to_string(), format!("{utc_str} UTC")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn build_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            for (name, data, method) in entries {
                let opts = SimpleFileOptions::default().compression_method(*method);
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn docx_ooxml_penetration_strips_xml_and_extracts_iocs() {
        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                <w:body>
                    <w:p><w:r><w:t>涉案人张二头银行卡 6222021900047712880</w:t></w:r></w:p>
                    <w:p><w:r><w:t>外联地址 https://exfil.example.cn/upload</w:t></w:r></w:p>
                </w:body>
            </w:document>"#.as_bytes();
        let core_xml = br#"<cp:coreProperties><dc:creator>Phaedrus Zhang</dc:creator></cp:coreProperties>"#;
        let bytes = build_zip(&[
            ("word/document.xml", doc_xml, CompressionMethod::Deflated),
            ("docProps/core.xml", core_xml, CompressionMethod::Deflated),
        ]);

        let res = scan_container_bytes(&bytes, "evidence.docx", &ZipBombLimits::default(), None).unwrap();
        assert_eq!(res.container_kind, "OOXML");
        assert!(res.extracted_text.contains("6222021900047712880"));
        assert!(res.extracted_text.contains("https://exfil.example.cn/upload"));
        assert!(res.metadata.iter().any(|(k, v)| k == "Author" && v == "Phaedrus Zhang"));
        assert!(res.iocs.iter().any(|h| h.category == "银行卡" && h.value == "6222021900047712880"));
        assert!(res.iocs.iter().any(|h| h.category == "URL" && h.value == "https://exfil.example.cn/upload"));
        assert!(!res.iocs.iter().any(|h| h.value.contains("openxmlformats.org")));
    }

    #[test]
    fn zip_bomb_ratio_and_depth_circuit_breakers_trip_safely() {
        // 1. 超过 50:1 压缩比熔断
        let bomb_payload = vec![b'A'; 200_000];
        let bomb_zip = build_zip(&[("payload.txt", &bomb_payload, CompressionMethod::Deflated)]);
        let err = scan_container_bytes(&bomb_zip, "bomb.zip", &ZipBombLimits::default(), None)
            .unwrap_err();
        assert!(err.contains("熔断") || err.contains("压缩比"), "unexpected err: {err}");

        // 2. 超过嵌套深度 3 熔断
        let inner = build_zip(&[("leaf.txt", b"hello", CompressionMethod::Stored)]);
        let lvl2 = build_zip(&[("inner.zip", &inner, CompressionMethod::Stored)]);
        let lvl1 = build_zip(&[("lvl2.zip", &lvl2, CompressionMethod::Stored)]);
        let lvl0 = build_zip(&[("lvl1.zip", &lvl1, CompressionMethod::Stored)]);
        let depth_err = scan_container_bytes(&lvl0, "nested.zip", &ZipBombLimits::default(), None)
            .unwrap_err();
        assert!(depth_err.contains("深度"), "unexpected depth err: {depth_err}");
    }

    #[test]
    fn ole2_word_doc_over_4kb_stream_penetrates_piece_table_and_text() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut comp = CompoundFile::create(&mut buf).unwrap();
            // 构造跨 > 4KB 的 WordDocument UTF-16LE 正文与流
            let mut body_u16 = Vec::new();
            let filler = "车损清单记录行-".repeat(400); // > 5600 chars = > 11KB UTF-16LE
            let full_text = format!("{filler}\r涉案卡号6222021900047712880\rhttps://c2.example.cn/doc\r");
            let cp_count = full_text.encode_utf16().count() as u32;
            for u in full_text.encode_utf16() {
                body_u16.extend_from_slice(&u.to_le_bytes());
            }

            let mut wd = vec![0u8; 0x0200];
            wd[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
            wd[0x0A..0x0C].copy_from_slice(&0x0200u16.to_le_bytes()); // fWhichTblStm = 1Table
            let text_off = 0x0200u32;
            wd.extend_from_slice(&body_u16);

            // 构造 1Table 中的 Clx -> Pcdt -> PlcfPcd (n=1)
            let plcf_lcb = 16u32;
            let mut t1 = Vec::new();
            t1.push(0x02);
            t1.extend_from_slice(&plcf_lcb.to_le_bytes());
            t1.extend_from_slice(&0u32.to_le_bytes()); // cp[0]
            t1.extend_from_slice(&cp_count.to_le_bytes()); // cp[1]
            t1.extend_from_slice(&[0u8; 2]); // PCD flags
            t1.extend_from_slice(&text_off.to_le_bytes()); // fc (UTF-16LE)
            t1.extend_from_slice(&[0u8; 2]); // prm

            wd[0x01A2..0x01A6].copy_from_slice(&0u32.to_le_bytes());
            wd[0x01A6..0x01AA].copy_from_slice(&(t1.len() as u32).to_le_bytes());

            comp.create_stream("WordDocument").unwrap().write_all(&wd).unwrap();
            comp.create_stream("1Table").unwrap().write_all(&t1).unwrap();
            comp.flush().unwrap();
        }
        let ole_bytes = buf.into_inner();
        let res = scan_container_bytes(&ole_bytes, "damage.doc", &ZipBombLimits::default(), None).unwrap();
        assert_eq!(res.container_kind, "OLE2");
        assert!(res.extracted_text.contains("6222021900047712880"));
        assert!(res.extracted_text.contains("https://c2.example.cn/doc"));
        assert!(res.iocs.iter().any(|h| h.category == "银行卡"));
        assert!(res.iocs.iter().any(|h| h.category == "URL"));
    }

    #[test]
    fn xlsx_resolves_utf8_shared_strings_and_numeric_cells() {
        let ss_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3">
                <si><t>下级真实姓名</t></si>
                <si><t>提现金额</t></si>
                <si><t>郑秀荣</t></si>
            </sst>"#.as_bytes();
        let sheet_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                <sheetData>
                    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
                    <row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>4174.82</v></c></row>
                </sheetData>
            </worksheet>"#.as_bytes();
        let bytes = build_zip(&[
            ("xl/sharedStrings.xml", ss_xml, CompressionMethod::Deflated),
            ("xl/worksheets/sheet1.xml", sheet_xml, CompressionMethod::Deflated),
        ]);
        let res = scan_container_bytes(&bytes, "withdraw.xlsx", &ZipBombLimits::default(), None).unwrap();
        assert_eq!(res.container_kind, "OOXML");
        assert!(res.extracted_text.contains("下级真实姓名\t提现金额"), "{}", res.extracted_text);
        assert!(res.extracted_text.contains("郑秀荣\t4174.82"), "{}", res.extracted_text);
    }
}
