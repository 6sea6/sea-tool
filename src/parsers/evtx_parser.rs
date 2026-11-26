//! Pure-Rust Windows EVTX (`ElfFile\0` / `64 KB ElfChnk\0` / BinXML) event log parser.

use crate::parsers::filetime_to_utc;
use crate::types::{TimelineEvent, TimelineSource};
use encoding_rs::{UTF_16LE, WINDOWS_1252};
use std::collections::HashMap;

const EVTX_FILE_SIG: &[u8; 8] = b"ElfFile\0";
const EVTX_CHUNK_SIG: &[u8; 8] = b"ElfChnk\0";
const EVTX_CHUNK_SIZE: usize = 65536;
const EVTX_FIRST_CHUNK_OFFSET: usize = 4096;
const EVTX_RECORD_MAGIC: u32 = 0x0000_2A2A;

pub const HIGHLIGHT_EVENT_IDS: &[u16] = &[4624, 4625, 4688, 4720, 1102, 7045, 20001];

#[derive(Debug, Clone)]
pub struct EvtxEventRecord {
    pub record_id: u64,
    pub event_id: u16,
    pub is_highlighted: bool,
    pub timestamp_utc: String,
    pub epoch_millis: i64,
    pub provider: String,
    pub channel: String,
    pub computer: String,
    pub fields: Vec<(String, String)>,
    pub physical_location: String,
}

pub fn is_highlighted_event_id(event_id: u16) -> bool {
    HIGHLIGHT_EVENT_IDS.contains(&event_id)
}

pub fn event_id_label(event_id: u16) -> String {
    match event_id {
        4624 => "EVTX_4624_LOGON_SUCCESS [HIGHLIGHT]".to_string(),
        4625 => "EVTX_4625_LOGON_FAILURE [HIGHLIGHT]".to_string(),
        4688 => "EVTX_4688_PROCESS_CREATE [HIGHLIGHT]".to_string(),
        4720 => "EVTX_4720_USER_CREATED [HIGHLIGHT]".to_string(),
        1102 => "EVTX_1102_AUDIT_LOG_CLEARED [HIGHLIGHT]".to_string(),
        7045 => "EVTX_7045_SERVICE_INSTALLED [HIGHLIGHT]".to_string(),
        20001 => "EVTX_20001_USB_DRIVER_INSTALL [HIGHLIGHT]".to_string(),
        other => format!("EVTX_{other}"),
    }
}

/// Parses raw `.evtx` file bytes and extracts forensic timeline events.
pub fn parse_evtx_bytes(bytes: &[u8]) -> Result<Vec<TimelineEvent>, String> {
    let records = parse_evtx_detailed(bytes)?;
    let mut events = Vec::with_capacity(records.len());
    for (idx, rec) in records.into_iter().enumerate() {
        let mut details = Vec::new();
        if !rec.provider.is_empty() {
            details.push(format!("Provider={}", rec.provider));
        }
        for (k, v) in &rec.fields {
            if !v.is_empty() {
                details.push(format!("{k}={v}"));
            }
        }
        let subject = if rec.computer.is_empty() && rec.channel.is_empty() {
            format!("EventID={}", rec.event_id)
        } else if rec.channel.is_empty() {
            format!("{} (EventID={})", rec.computer, rec.event_id)
        } else {
            format!("{} / {} (EventID={})", rec.channel, rec.computer, rec.event_id)
        };
        events.push(TimelineEvent {
            id: (idx + 1) as u64,
            source_id: String::new(),
            timestamp_utc: rec.timestamp_utc,
            epoch_millis: rec.epoch_millis,
            source: TimelineSource::WindowsEvtx,
            macb_flags: if rec.is_highlighted {
                "EVTX*".to_string()
            } else {
                "EVTX".to_string()
            },
            file_id: None,
            partition_index: None,
            path_or_subject: subject,
            event_type: event_id_label(rec.event_id),
            detail: details.join("; "),
            physical_location: rec.physical_location,
            is_timestomp_suspect: false,
        });
    }
    Ok(events)
}

/// 解析 `.evtx` 为结构化事件记录列表
pub fn parse_evtx_detailed(bytes: &[u8]) -> Result<Vec<EvtxEventRecord>, String> {
    if bytes.len() < EVTX_FIRST_CHUNK_OFFSET || &bytes[0..8] != EVTX_FILE_SIG {
        return Err("无效 EVTX 文件：缺少 `ElfFile\\0` 文件头或长度不足".to_string());
    }

    let mut out = Vec::new();
    let mut chunk_idx = 0usize;
    let mut offset = EVTX_FIRST_CHUNK_OFFSET;

    while offset + 512 <= bytes.len() {
        let chunk_end = (offset + EVTX_CHUNK_SIZE).min(bytes.len());
        let chunk = &bytes[offset..chunk_end];
        if !chunk.starts_with(EVTX_CHUNK_SIG) {
            offset += EVTX_CHUNK_SIZE;
            chunk_idx += 1;
            continue;
        }
        let free_off_spec = u32::from_le_bytes(chunk[0x30..0x34].try_into().unwrap()) as usize;
        let free_off_legacy = u32::from_le_bytes(chunk[0x28..0x2C].try_into().unwrap()) as usize;
        let free_space_off = if free_off_spec >= 512 && free_off_spec <= chunk.len() {
            free_off_spec
        } else if free_off_legacy >= 512 && free_off_legacy <= chunk.len() {
            free_off_legacy
        } else {
            chunk.len()
        };
        let limit = free_space_off.clamp(512, chunk.len());

        let mut rec_off = 512usize;
        while rec_off + 28 <= limit {
            let magic = u32::from_le_bytes(chunk[rec_off..rec_off + 4].try_into().unwrap());
            if magic != EVTX_RECORD_MAGIC {
                break;
            }
            let rec_size =
                u32::from_le_bytes(chunk[rec_off + 4..rec_off + 8].try_into().unwrap()) as usize;
            if rec_size < 28 || rec_off + rec_size > limit {
                break;
            }
            let record_id =
                u64::from_le_bytes(chunk[rec_off + 8..rec_off + 16].try_into().unwrap());
            let written_ft =
                u64::from_le_bytes(chunk[rec_off + 16..rec_off + 24].try_into().unwrap());
            let binxml_end = rec_off + rec_size - 4;
            let binxml_start = rec_off + 24;

            let (ts_utc, epoch_ms) =
                filetime_to_utc(written_ft).unwrap_or_else(|| ("1970-01-01 00:00:00".to_string(), 0));

            let parsed = decode_binxml_record(chunk, binxml_start, binxml_end);
            let event_id = parsed.event_id;
            out.push(EvtxEventRecord {
                record_id,
                event_id,
                is_highlighted: is_highlighted_event_id(event_id),
                timestamp_utc: parsed.time_created_utc.unwrap_or(ts_utc),
                epoch_millis: parsed.time_created_epoch_ms.unwrap_or(epoch_ms),
                provider: parsed.provider,
                channel: parsed.channel,
                computer: parsed.computer,
                fields: parsed.fields,
                physical_location: format!(
                    "evtx_chunk#{chunk_idx}+0x{rec_off:X} rec#{record_id}"
                ),
            });

            rec_off += rec_size;
        }

        offset += EVTX_CHUNK_SIZE;
        chunk_idx += 1;
    }

    Ok(out)
}

#[derive(Debug, Default)]
struct ParsedBinXmlFields {
    event_id: u16,
    provider: String,
    channel: String,
    computer: String,
    time_created_utc: Option<String>,
    time_created_epoch_ms: Option<i64>,
    fields: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
enum SubValue {
    Null,
    Str(String),
    Int(i64),
    UInt(u64),
    FileTime(u64),
    Hex(String),
}

impl SubValue {
    fn as_text(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Str(s) => s.clone(),
            Self::Int(v) => v.to_string(),
            Self::UInt(v) => v.to_string(),
            Self::FileTime(ft) => filetime_to_utc(*ft)
                .map(|(s, _)| s)
                .unwrap_or_else(|| ft.to_string()),
            Self::Hex(h) => h.clone(),
        }
    }

    fn as_u16(&self) -> Option<u16> {
        match self {
            Self::UInt(v) => u16::try_from(*v).ok(),
            Self::Int(v) => u16::try_from(*v).ok(),
            Self::Str(s) => s.trim().parse::<u16>().ok(),
            _ => None,
        }
    }
}

fn read_chunk_name(chunk: &[u8], name_off: usize) -> Option<(String, usize)> {
    if name_off + 8 > chunk.len() {
        return None;
    }
    let char_count = u16::from_le_bytes([chunk[name_off + 6], chunk[name_off + 7]]) as usize;
    let str_start = name_off + 8;
    let byte_len = char_count.saturating_mul(2);
    if str_start + byte_len > chunk.len() {
        return None;
    }
    let (cow, _, _) = UTF_16LE.decode(&chunk[str_start..str_start + byte_len]);
    let mut total_inline_len = 8 + byte_len;
    if str_start + byte_len + 2 <= chunk.len()
        && chunk[str_start + byte_len] == 0
        && chunk[str_start + byte_len + 1] == 0
    {
        total_inline_len += 2;
    }
    Some((cow.into_owned(), total_inline_len))
}

fn decode_sub_value(val_type: u8, raw: &[u8]) -> SubValue {
    match val_type {
        0x00 => SubValue::Null,
        0x01 => {
            let even = (raw.len() / 2) * 2;
            let (cow, _, _) = UTF_16LE.decode(&raw[..even]);
            SubValue::Str(cow.trim_end_matches('\0').to_string())
        }
        0x02 => {
            let (cow, _, _) = WINDOWS_1252.decode(raw);
            SubValue::Str(cow.trim_end_matches('\0').to_string())
        }
        0x03 if !raw.is_empty() => SubValue::Int((raw[0] as i8) as i64),
        0x04 if !raw.is_empty() => SubValue::UInt(raw[0] as u64),
        0x05 if raw.len() >= 2 => SubValue::Int(i16::from_le_bytes([raw[0], raw[1]]) as i64),
        0x06 if raw.len() >= 2 => SubValue::UInt(u16::from_le_bytes([raw[0], raw[1]]) as u64),
        0x07 if raw.len() >= 4 => {
            SubValue::Int(i32::from_le_bytes(raw[0..4].try_into().unwrap()) as i64)
        }
        0x08 if raw.len() >= 4 => {
            SubValue::UInt(u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64)
        }
        0x09 if raw.len() >= 8 => SubValue::Int(i64::from_le_bytes(raw[0..8].try_into().unwrap())),
        0x0A if raw.len() >= 8 => {
            SubValue::UInt(u64::from_le_bytes(raw[0..8].try_into().unwrap()))
        }
        0x11 if raw.len() >= 8 => {
            SubValue::FileTime(u64::from_le_bytes(raw[0..8].try_into().unwrap()))
        }
        0x14 if raw.len() >= 4 => {
            SubValue::Hex(format!("0x{:x}", u32::from_le_bytes(raw[0..4].try_into().unwrap())))
        }
        0x15 if raw.len() >= 8 => {
            SubValue::Hex(format!("0x{:x}", u64::from_le_bytes(raw[0..8].try_into().unwrap())))
        }
        _ => {
            if raw.len() >= 2 && raw.len() % 2 == 0 {
                let (cow, _, _) = UTF_16LE.decode(raw);
                SubValue::Str(cow.trim_end_matches('\0').to_string())
            } else {
                SubValue::Hex(hex::encode(raw))
            }
        }
    }
}

fn decode_binxml_record(chunk: &[u8], start: usize, end: usize) -> ParsedBinXmlFields {
    let mut out = ParsedBinXmlFields::default();
    let mut elem_stack: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut pos = start;
    parse_binxml_stream(chunk, &mut pos, end, &[], 0, &mut elem_stack, &mut out);
    out
}

fn parse_binxml_stream(
    chunk: &[u8],
    pos: &mut usize,
    end: usize,
    subs: &[SubValue],
    depth: usize,
    elem_stack: &mut Vec<(String, HashMap<String, String>)>,
    out: &mut ParsedBinXmlFields,
) {
    if depth > 24 {
        return;
    }
    let mut steps = 0usize;
    while *pos < end && steps < 4096 {
        steps += 1;
        let tok = chunk[*pos];
        *pos += 1;

        match tok {
            0x00 => break, // EOF
            0x0F => {
                // FragmentHeader: major, minor, flags (3 bytes)
                if *pos + 3 > end {
                    break;
                }
                *pos += 3;
            }
            0x01 | 0x41 => {
                // OpenStartElement(has_attrs = 0x40)
                let has_attrs = (tok & 0x40) != 0;
                if *pos + 10 > end {
                    break;
                }
                let _dep_id = u16::from_le_bytes([chunk[*pos], chunk[*pos + 1]]);
                *pos += 2;
                let _data_size = u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap());
                *pos += 4;
                let name_off = u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap()) as usize;
                *pos += 4;
                let elem_name = if let Some((n, inline_len)) = read_chunk_name(chunk, name_off) {
                    if name_off == *pos {
                        *pos = (*pos + inline_len).min(end);
                    }
                    n
                } else {
                    String::new()
                };

                let mut attrs = HashMap::new();
                if has_attrs && *pos + 4 <= end {
                    let attr_list_size =
                        u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap()) as usize;
                    *pos += 4;
                    let attr_end = (*pos).saturating_add(attr_list_size).min(end);
                    while *pos < attr_end {
                        let atok = chunk[*pos];
                        *pos += 1;
                        if atok != 0x06 && atok != 0x46 {
                            break;
                        }
                        if *pos + 4 > attr_end {
                            break;
                        }
                        let aname_off =
                            u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap()) as usize;
                        *pos += 4;
                        let attr_name =
                            if let Some((n, inline_len)) = read_chunk_name(chunk, aname_off) {
                                if aname_off == *pos {
                                    *pos = (*pos + inline_len).min(attr_end);
                                }
                                n
                            } else {
                                String::new()
                            };
                        let attr_val = read_inline_value_or_sub(chunk, pos, attr_end, subs);
                        if !attr_name.is_empty() {
                            if elem_name == "Provider" && attr_name == "Name" {
                                out.provider = attr_val.as_text();
                            } else if elem_name == "TimeCreated" && attr_name == "SystemTime" {
                                if let SubValue::FileTime(ft) = attr_val {
                                    if let Some((s, ms)) = filetime_to_utc(ft) {
                                        out.time_created_utc = Some(s);
                                        out.time_created_epoch_ms = Some(ms);
                                    }
                                }
                            }
                            attrs.insert(attr_name, attr_val.as_text());
                        }
                    }
                    *pos = attr_end;
                }
                elem_stack.push((elem_name, attrs));
            }
            0x02 => {
                // CloseStartElementTag
            }
            0x03 | 0x04 => {
                // CloseEmptyElementTag / CloseElementTag
                elem_stack.pop();
            }
            0x05 | 0x45 => {
                // Inline ValueText
                let val = read_value_payload(chunk, pos, end);
                record_element_value(elem_stack, &val, out);
            }
            0x0D | 0x0E => {
                // NormalSubstitution / OptionalSubstitution
                if *pos + 3 > end {
                    break;
                }
                let sub_id = u16::from_le_bytes([chunk[*pos], chunk[*pos + 1]]) as usize;
                let _val_type = chunk[*pos + 2];
                *pos += 3;
                if let Some(val) = subs.get(sub_id) {
                    record_element_value(elem_stack, val, out);
                }
            }
            0x0C => {
                // TemplateInstance: 1B unk + 4B template_id + 4B template_def_offset
                if *pos + 9 > end {
                    break;
                }
                *pos += 1;
                let _template_id = u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap());
                *pos += 4;
                let def_off = u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap()) as usize;
                *pos += 4;

                let mut tmpl_body_range: Option<(usize, usize)> = None;
                if def_off + 28 <= chunk.len() {
                    let hdr_size = if chunk.get(def_off + 24) == Some(&0x0F) {
                        24usize
                    } else if chunk.get(def_off + 20) == Some(&0x0F) {
                        20usize
                    } else {
                        24usize
                    };
                    let data_size = if hdr_size == 24 {
                        u32::from_le_bytes(chunk[def_off + 20..def_off + 24].try_into().unwrap())
                            as usize
                    } else {
                        u32::from_le_bytes(chunk[def_off + 16..def_off + 20].try_into().unwrap())
                            as usize
                    };
                    let body_start = def_off + hdr_size;
                    let body_end = body_start.saturating_add(data_size).min(chunk.len());
                    if def_off == *pos {
                        *pos = body_end.min(end);
                    }
                    tmpl_body_range = Some((body_start, body_end));
                }

                // 解析替换值数组
                if *pos + 4 > end {
                    break;
                }
                let num_vals =
                    (u32::from_le_bytes(chunk[*pos..*pos + 4].try_into().unwrap()) as usize)
                        .min(256);
                *pos += 4;
                let mut descs = Vec::with_capacity(num_vals);
                for _ in 0..num_vals {
                    if *pos + 4 > end {
                        break;
                    }
                    let sz = u16::from_le_bytes([chunk[*pos], chunk[*pos + 1]]) as usize;
                    let vt = chunk[*pos + 2];
                    *pos += 4;
                    descs.push((sz, vt));
                }
                let mut new_subs = Vec::with_capacity(descs.len());
                for (sz, vt) in descs {
                    let v_end = (*pos).saturating_add(sz).min(end);
                    let raw = &chunk[*pos..v_end];
                    *pos = v_end;
                    new_subs.push(decode_sub_value(vt, raw));
                }

                if let Some((b_start, b_end)) = tmpl_body_range {
                    let mut tmpl_pos = b_start;
                    parse_binxml_stream(
                        chunk,
                        &mut tmpl_pos,
                        b_end,
                        &new_subs,
                        depth + 1,
                        elem_stack,
                        out,
                    );
                }
            }
            _ => {
                // 未识别 token：安全推进
            }
        }
    }
}

fn read_inline_value_or_sub(
    chunk: &[u8],
    pos: &mut usize,
    end: usize,
    subs: &[SubValue],
) -> SubValue {
    if *pos >= end {
        return SubValue::Null;
    }
    let tok = chunk[*pos];
    *pos += 1;
    match tok {
        0x05 | 0x45 => read_value_payload(chunk, pos, end),
        0x0D | 0x0E => {
            if *pos + 3 <= end {
                let sub_id = u16::from_le_bytes([chunk[*pos], chunk[*pos + 1]]) as usize;
                *pos += 3;
                subs.get(sub_id).cloned().unwrap_or(SubValue::Null)
            } else {
                SubValue::Null
            }
        }
        _ => SubValue::Null,
    }
}

fn read_value_payload(chunk: &[u8], pos: &mut usize, end: usize) -> SubValue {
    if *pos >= end {
        return SubValue::Null;
    }
    let val_type = chunk[*pos];
    *pos += 1;
    if val_type == 0x01 && *pos + 2 <= end {
        let chars = u16::from_le_bytes([chunk[*pos], chunk[*pos + 1]]) as usize;
        *pos += 2;
        let byte_len = chars.saturating_mul(2).min(end - *pos);
        let raw = &chunk[*pos..*pos + byte_len];
        *pos += byte_len;
        decode_sub_value(0x01, raw)
    } else if matches!(val_type, 0x06) && *pos + 2 <= end {
        let raw = &chunk[*pos..*pos + 2];
        *pos += 2;
        decode_sub_value(0x06, raw)
    } else if matches!(val_type, 0x08) && *pos + 4 <= end {
        let raw = &chunk[*pos..*pos + 4];
        *pos += 4;
        decode_sub_value(0x08, raw)
    } else if matches!(val_type, 0x11) && *pos + 8 <= end {
        let raw = &chunk[*pos..*pos + 8];
        *pos += 8;
        decode_sub_value(0x11, raw)
    } else {
        SubValue::Null
    }
}

fn record_element_value(
    elem_stack: &[(String, HashMap<String, String>)],
    val: &SubValue,
    out: &mut ParsedBinXmlFields,
) {
    let Some((elem_name, attrs)) = elem_stack.last() else {
        return;
    };
    match elem_name.as_str() {
        "EventID" => {
            if let Some(id) = val.as_u16() {
                out.event_id = id;
            }
        }
        "Channel" => {
            let s = val.as_text();
            if !s.is_empty() {
                out.channel = s;
            }
        }
        "Computer" => {
            let s = val.as_text();
            if !s.is_empty() {
                out.computer = s;
            }
        }
        "Data" => {
            let key = attrs
                .get("Name")
                .cloned()
                .unwrap_or_else(|| "Data".to_string());
            let txt = val.as_text();
            if !txt.is_empty() {
                out.fields.push((key, txt));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_inline_name(chunk: &mut Vec<u8>, name: &str) -> u32 {
        let off = chunk.len() as u32;
        chunk.extend_from_slice(&0u32.to_le_bytes()); // next
        chunk.extend_from_slice(&0u16.to_le_bytes()); // hash
        let chars: Vec<u16> = name.encode_utf16().collect();
        chunk.extend_from_slice(&(chars.len() as u16).to_le_bytes());
        for c in chars {
            chunk.extend_from_slice(&c.to_le_bytes());
        }
        chunk.extend_from_slice(&0u16.to_le_bytes()); // null terminator
        off
    }

    fn build_inline_evtx_event(
        chunk: &mut Vec<u8>,
        record_id: u64,
        ft: u64,
        event_id: u16,
        channel: &str,
        computer: &str,
        data_name: &str,
        data_val: &str,
    ) {
        let rec_start = chunk.len();
        chunk.extend_from_slice(&EVTX_RECORD_MAGIC.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // placeholder size
        chunk.extend_from_slice(&record_id.to_le_bytes());
        chunk.extend_from_slice(&ft.to_le_bytes());

        // Fragment header
        chunk.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);

        let push_text_elem = |c: &mut Vec<u8>, tag: &str, val_type: u8, payload: &[u8]| {
            c.push(0x01);
            c.extend_from_slice(&0xFFFFu16.to_le_bytes());
            c.extend_from_slice(&0u32.to_le_bytes());
            let name_off = (c.len() + 4) as u32;
            c.extend_from_slice(&name_off.to_le_bytes());
            push_inline_name(c, tag);
            c.push(0x02);
            c.push(0x05);
            c.push(val_type);
            c.extend_from_slice(payload);
            c.push(0x04);
        };

        let mut eid_payload = Vec::new();
        eid_payload.extend_from_slice(&event_id.to_le_bytes());
        push_text_elem(chunk, "EventID", 0x06, &eid_payload);

        let encode_utf16_val = |s: &str| -> Vec<u8> {
            let u: Vec<u16> = s.encode_utf16().collect();
            let mut v = Vec::with_capacity(2 + u.len() * 2);
            v.extend_from_slice(&(u.len() as u16).to_le_bytes());
            for ch in u {
                v.extend_from_slice(&ch.to_le_bytes());
            }
            v
        };

        push_text_elem(chunk, "Channel", 0x01, &encode_utf16_val(channel));
        push_text_elem(chunk, "Computer", 0x01, &encode_utf16_val(computer));

        // <Data Name="...">val</Data>
        chunk.push(0x41);
        chunk.extend_from_slice(&0xFFFFu16.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes());
        let data_name_off = (chunk.len() + 4) as u32;
        chunk.extend_from_slice(&data_name_off.to_le_bytes());
        push_inline_name(chunk, "Data");
        let attr_size_pos = chunk.len();
        chunk.extend_from_slice(&0u32.to_le_bytes());
        let attr_start = chunk.len();
        chunk.push(0x06);
        let attr_name_off = (chunk.len() + 4) as u32;
        chunk.extend_from_slice(&attr_name_off.to_le_bytes());
        push_inline_name(chunk, "Name");
        chunk.push(0x05);
        chunk.push(0x01);
        chunk.extend_from_slice(&encode_utf16_val(data_name));
        let attr_len = (chunk.len() - attr_start) as u32;
        chunk[attr_size_pos..attr_size_pos + 4].copy_from_slice(&attr_len.to_le_bytes());
        chunk.push(0x02);
        chunk.push(0x05);
        chunk.push(0x01);
        chunk.extend_from_slice(&encode_utf16_val(data_val));
        chunk.push(0x04);

        chunk.push(0x00); // EOF

        let rec_size = (chunk.len() - rec_start + 4) as u32;
        chunk[rec_start + 4..rec_start + 8].copy_from_slice(&rec_size.to_le_bytes());
        chunk.extend_from_slice(&rec_size.to_le_bytes());
    }

    #[test]
    fn parses_evtx_chunks_and_highlights_forensic_event_ids() {
        let mut evtx = vec![0u8; EVTX_FIRST_CHUNK_OFFSET];
        evtx[0..8].copy_from_slice(EVTX_FILE_SIG);

        let mut chunk = vec![0u8; 512];
        chunk[0..8].copy_from_slice(EVTX_CHUNK_SIG);

        let ft_base = 133_383_100_000_000_000u64;
        for (idx, &eid) in HIGHLIGHT_EVENT_IDS.iter().enumerate() {
            build_inline_evtx_event(
                &mut chunk,
                (idx + 1) as u64,
                ft_base + (idx as u64) * 10_000_000,
                eid,
                "Security",
                "WIN-FORENSICS",
                "CommandLine",
                &format!("cmd_{eid}.exe"),
            );
        }
        build_inline_evtx_event(
            &mut chunk,
            99,
            ft_base + 90_000_000,
            1000,
            "Application",
            "WIN-FORENSICS",
            "AppName",
            "notepad.exe",
        );

        let free_off = chunk.len() as u32;
        chunk[0x28..0x2C].copy_from_slice(&128u32.to_le_bytes());
        chunk[0x30..0x34].copy_from_slice(&free_off.to_le_bytes());
        chunk.resize(EVTX_CHUNK_SIZE, 0);
        evtx.extend_from_slice(&chunk);

        let events = parse_evtx_bytes(&evtx).unwrap();
        assert_eq!(events.len(), HIGHLIGHT_EVENT_IDS.len() + 1);
        assert!(events
            .iter()
            .all(|e| e.source == TimelineSource::WindowsEvtx));

        let highlighted: Vec<&TimelineEvent> = events
            .iter()
            .filter(|e| e.event_type.contains("[HIGHLIGHT]"))
            .collect();
        assert_eq!(highlighted.len(), HIGHLIGHT_EVENT_IDS.len());
        assert!(events
            .iter()
            .any(|e| e.event_type == "EVTX_4688_PROCESS_CREATE [HIGHLIGHT]" && e.detail.contains("cmd_4688.exe")));
        assert!(events
            .iter()
            .any(|e| e.event_type == "EVTX_1102_AUDIT_LOG_CLEARED [HIGHLIGHT]"));
    }
}
