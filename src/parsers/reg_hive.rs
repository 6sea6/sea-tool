//! Pure-Rust Windows Registry Hive (`regf` / `hbin` NK/VK) parser
//! Extracts `TimeZoneInformation\Bias`, `SYSTEM\...\Enum\USBSTOR`, `SAM` accounts, and `NTUSER.DAT\...\UserAssist` (ROT13).

use crate::parsers::{filetime_to_utc, rot13_decode};
use crate::types::{TimelineEvent, TimelineSource, TimezoneConfig};
use encoding_rs::{UTF_16LE, WINDOWS_1252};
use std::collections::HashSet;

const HBIN_BASE_OFFSET: usize = 0x1000;
const INVALID_CELL_OFFSET: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbStorRecord {
    pub device_class: String,
    pub serial_number: String,
    pub friendly_name: String,
    pub last_write_utc: String,
    pub epoch_millis: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamAccountRecord {
    pub username: String,
    pub rid: u32,
    pub logon_count: u16,
    pub last_logon_utc: String,
    pub epoch_millis: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAssistRecord {
    pub guid: String,
    pub decoded_name: String,
    pub run_count: u32,
    pub last_exec_utc: String,
    pub epoch_millis: i64,
}

/// Parsed summary from a Windows Registry Hive file.
#[derive(Debug, Clone, Default)]
pub struct RegistryHiveSummary {
    pub root_key_name: String,
    pub detected_timezone: Option<TimezoneConfig>,
    pub usbstor_devices: Vec<UsbStorRecord>,
    pub sam_accounts: Vec<SamAccountRecord>,
    pub userassist_entries: Vec<UserAssistRecord>,
    pub timeline_events: Vec<TimelineEvent>,
}

#[derive(Debug, Clone)]
struct NkKey {
    name: String,
    last_write_ft: u64,
    subkey_list_off: u32,
    value_count: u32,
    values_list_off: u32,
}

#[derive(Debug, Clone)]
struct VkValue {
    name: String,
    data_type: u32,
    data: Vec<u8>,
}

fn read_cell(bytes: &[u8], rel_off: u32) -> Option<&[u8]> {
    if rel_off == INVALID_CELL_OFFSET {
        return None;
    }
    let abs_off = HBIN_BASE_OFFSET.checked_add(rel_off as usize)?;
    if abs_off + 8 > bytes.len() {
        return None;
    }
    let raw_size = i32::from_le_bytes(bytes[abs_off..abs_off + 4].try_into().ok()?);
    if raw_size >= 0 {
        return None; // unallocated or zero cell
    }
    let cell_size = raw_size.unsigned_abs() as usize;
    if cell_size < 8 {
        return None;
    }
    let end = abs_off.checked_add(cell_size)?.min(bytes.len());
    if end <= abs_off + 4 {
        return None;
    }
    Some(&bytes[abs_off + 4..end])
}

fn decode_reg_name(raw: &[u8], is_ascii: bool) -> String {
    if is_ascii {
        let (cow, _, _) = WINDOWS_1252.decode(raw);
        cow.trim_end_matches('\0').to_string()
    } else {
        let even_len = (raw.len() / 2) * 2;
        let (cow, _, _) = UTF_16LE.decode(&raw[..even_len]);
        cow.trim_end_matches('\0').to_string()
    }
}

fn parse_nk(bytes: &[u8], rel_off: u32) -> Option<NkKey> {
    let p = read_cell(bytes, rel_off)?;
    if p.len() < 0x4C || !p.starts_with(b"nk") {
        return None;
    }
    let flags = u16::from_le_bytes([p[2], p[3]]);
    let last_write_ft = u64::from_le_bytes(p[4..12].try_into().ok()?);
    let subkey_list_off = u32::from_le_bytes(p[0x1C..0x20].try_into().ok()?);
    let value_count = u32::from_le_bytes(p[0x24..0x28].try_into().ok()?);
    let values_list_off = u32::from_le_bytes(p[0x28..0x2C].try_into().ok()?);
    let name_len = u16::from_le_bytes([p[0x48], p[0x49]]) as usize;
    let name_end = (0x4C + name_len).min(p.len());
    let name = decode_reg_name(&p[0x4C..name_end], (flags & 0x0020) != 0);
    Some(NkKey {
        name,
        last_write_ft,
        subkey_list_off,
        value_count,
        values_list_off,
    })
}

fn collect_subkey_offsets(
    bytes: &[u8],
    list_off: u32,
    visited: &mut HashSet<u32>,
    depth: usize,
    out: &mut Vec<u32>,
) {
    if list_off == INVALID_CELL_OFFSET || depth > 16 || !visited.insert(list_off) {
        return;
    }
    let Some(p) = read_cell(bytes, list_off) else {
        return;
    };
    if p.len() < 4 {
        return;
    }
    let count = u16::from_le_bytes([p[2], p[3]]) as usize;
    match &p[0..2] {
        b"lf" | b"lh" => {
            for i in 0..count {
                let off = 4 + i * 8;
                if off + 4 > p.len() {
                    break;
                }
                let child = u32::from_le_bytes(p[off..off + 4].try_into().unwrap());
                out.push(child);
            }
        }
        b"li" => {
            for i in 0..count {
                let off = 4 + i * 4;
                if off + 4 > p.len() {
                    break;
                }
                let child = u32::from_le_bytes(p[off..off + 4].try_into().unwrap());
                out.push(child);
            }
        }
        b"ri" => {
            for i in 0..count {
                let off = 4 + i * 4;
                if off + 4 > p.len() {
                    break;
                }
                let sub_list = u32::from_le_bytes(p[off..off + 4].try_into().unwrap());
                collect_subkey_offsets(bytes, sub_list, visited, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn read_vk_data(bytes: &[u8], data_len_raw: u32, data_off: u32) -> Vec<u8> {
    if (data_len_raw & 0x8000_0000) != 0 {
        let len = (data_len_raw & 0x7FFF_FFFF).min(4) as usize;
        return data_off.to_le_bytes()[..len].to_vec();
    }
    let len = data_len_raw as usize;
    if len == 0 {
        return Vec::new();
    }
    let Some(cell) = read_cell(bytes, data_off) else {
        return Vec::new();
    };
    if cell.len() >= 8 && cell.starts_with(b"db") {
        let seg_count = u16::from_le_bytes([cell[2], cell[3]]) as usize;
        let list_off = u32::from_le_bytes(cell[4..8].try_into().unwrap_or([0xFF; 4]));
        if let Some(list_cell) = read_cell(bytes, list_off) {
            let mut joined = Vec::with_capacity(len.min(1024 * 1024));
            for i in 0..seg_count {
                if i * 4 + 4 > list_cell.len() || joined.len() >= len {
                    break;
                }
                let seg_off = u32::from_le_bytes(list_cell[i * 4..i * 4 + 4].try_into().unwrap());
                if let Some(seg) = read_cell(bytes, seg_off) {
                    let take = (len - joined.len()).min(seg.len());
                    joined.extend_from_slice(&seg[..take]);
                }
            }
            return joined;
        }
    }
    let take = len.min(cell.len());
    cell[..take].to_vec()
}

fn parse_values(bytes: &[u8], nk: &NkKey) -> Vec<VkValue> {
    if nk.value_count == 0 || nk.values_list_off == INVALID_CELL_OFFSET {
        return Vec::new();
    }
    let Some(list_cell) = read_cell(bytes, nk.values_list_off) else {
        return Vec::new();
    };
    let count = (nk.value_count as usize).min(list_cell.len() / 4);
    let mut vals = Vec::with_capacity(count);
    for i in 0..count {
        let vk_off = u32::from_le_bytes(list_cell[i * 4..i * 4 + 4].try_into().unwrap());
        let Some(vp) = read_cell(bytes, vk_off) else {
            continue;
        };
        if vp.len() < 0x14 || !vp.starts_with(b"vk") {
            continue;
        }
        let name_len = u16::from_le_bytes([vp[2], vp[3]]) as usize;
        let data_len_raw = u32::from_le_bytes(vp[4..8].try_into().unwrap());
        let data_off = u32::from_le_bytes(vp[8..12].try_into().unwrap());
        let data_type = u32::from_le_bytes(vp[12..16].try_into().unwrap());
        let flags = u16::from_le_bytes([vp[16], vp[17]]);
        let name = if name_len == 0 {
            "(Default)".to_string()
        } else {
            let end = (0x14 + name_len).min(vp.len());
            decode_reg_name(&vp[0x14..end], (flags & 0x0001) != 0)
        };
        let data = read_vk_data(bytes, data_len_raw, data_off);
        vals.push(VkValue {
            name,
            data_type,
            data,
        });
    }
    vals
}

fn decode_reg_string(val: &VkValue) -> String {
    let even_len = (val.data.len() / 2) * 2;
    let (cow, _, _) = UTF_16LE.decode(&val.data[..even_len]);
    cow.trim_end_matches('\0').trim().to_string()
}

fn decode_reg_dword_i32(val: &VkValue) -> Option<i32> {
    if val.data.len() >= 4 {
        Some(i32::from_le_bytes(val.data[0..4].try_into().ok()?))
    } else {
        None
    }
}

/// Parses raw `regf` hive bytes into timezone info and timeline events.
pub fn parse_registry_hive(bytes: &[u8], hive_name: &str) -> Result<RegistryHiveSummary, String> {
    if bytes.len() < HBIN_BASE_OFFSET + 32 || &bytes[0..4] != b"regf" {
        return Err(format!("无效注册表 Hive `{hive_name}`：缺少 `regf` 签名或长度不足"));
    }
    if &bytes[HBIN_BASE_OFFSET..HBIN_BASE_OFFSET + 4] != b"hbin" {
        return Err(format!("无效注册表 Hive `{hive_name}`：缺少 `hbin` 块头"));
    }
    let root_off = u32::from_le_bytes(bytes[0x24..0x28].try_into().unwrap());
    let root_nk = parse_nk(bytes, root_off)
        .ok_or_else(|| format!("注册表 Hive `{hive_name}` 根 NK 节点解析失败"))?;

    let mut summary = RegistryHiveSummary {
        root_key_name: root_nk.name.clone(),
        ..Default::default()
    };
    let mut visited_nk = HashSet::new();
    let mut sam_rid_names: Vec<(u32, String, u64)> = Vec::new();
    let mut sam_user_records: Vec<(u32, u16, Option<u64>, Option<String>, u64)> = Vec::new();

    walk_nk(
        bytes,
        root_off,
        &[],
        hive_name,
        0,
        &mut visited_nk,
        &mut summary,
        &mut sam_rid_names,
        &mut sam_user_records,
    );

    // 关联 SAM Names -> RID 与 Users\<RID> F/V 数据
    for (rid, logon_count, last_logon_ft, v_username, nk_ft) in sam_user_records {
        let uname = sam_rid_names
            .iter()
            .find(|(r, _, _)| *r == rid)
            .map(|(_, n, _)| n.clone())
            .or(v_username)
            .unwrap_or_else(|| format!("RID_{rid:08X}"));

        let ts_ft = last_logon_ft.filter(|&ft| ft > 0).unwrap_or(nk_ft);
        if let Some((ts_utc, epoch_ms)) = filetime_to_utc(ts_ft) {
            summary.sam_accounts.push(SamAccountRecord {
                username: uname.clone(),
                rid,
                logon_count,
                last_logon_utc: ts_utc.clone(),
                epoch_millis: epoch_ms,
            });
            summary.timeline_events.push(TimelineEvent {
                id: 0,
                source_id: String::new(),
                timestamp_utc: ts_utc,
                epoch_millis: epoch_ms,
                source: TimelineSource::RegistryHive,
                macb_flags: "REG".to_string(),
                file_id: None,
                partition_index: None,
                path_or_subject: format!("{hive_name}\\SAM\\Users\\{uname}"),
                event_type: "SAM_ACCOUNT".to_string(),
                detail: format!("SAM account={uname} RID={rid} logon_count={logon_count}"),
                physical_location: format!("registry:{hive_name}"),
                is_timestomp_suspect: false,
            });
        }
    }

    // 若 SAM 仅含 Names 键而无 Users\<RID> 键，仍补充记录
    for (rid, uname, nk_ft) in sam_rid_names {
        if !summary.sam_accounts.iter().any(|s| s.username == uname) {
            if let Some((ts_utc, epoch_ms)) = filetime_to_utc(nk_ft) {
                summary.sam_accounts.push(SamAccountRecord {
                    username: uname.clone(),
                    rid,
                    logon_count: 0,
                    last_logon_utc: ts_utc.clone(),
                    epoch_millis: epoch_ms,
                });
                summary.timeline_events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: ts_utc,
                    epoch_millis: epoch_ms,
                    source: TimelineSource::RegistryHive,
                    macb_flags: "REG".to_string(),
                    file_id: None,
                    partition_index: None,
                    path_or_subject: format!("{hive_name}\\SAM\\Names\\{uname}"),
                    event_type: "SAM_ACCOUNT".to_string(),
                    detail: format!("SAM account={uname} RID={rid}"),
                    physical_location: format!("registry:{hive_name}"),
                    is_timestomp_suspect: false,
                });
            }
        }
    }

    summary.timeline_events.sort_by_key(|e| e.epoch_millis);
    for (idx, ev) in summary.timeline_events.iter_mut().enumerate() {
        ev.id = (idx + 1) as u64;
    }

    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn walk_nk(
    bytes: &[u8],
    rel_off: u32,
    parent_segs: &[String],
    hive_name: &str,
    depth: usize,
    visited_nk: &mut HashSet<u32>,
    summary: &mut RegistryHiveSummary,
    sam_rid_names: &mut Vec<(u32, String, u64)>,
    sam_user_records: &mut Vec<(u32, u16, Option<u64>, Option<String>, u64)>,
) {
    if depth > 64 || !visited_nk.insert(rel_off) {
        return;
    }
    let Some(nk) = parse_nk(bytes, rel_off) else {
        return;
    };
    let mut cur_segs = parent_segs.to_vec();
    cur_segs.push(nk.name.clone());
    let full_path = cur_segs.join("\\");
    let lower_segs: Vec<String> = cur_segs.iter().map(|s| s.to_ascii_lowercase()).collect();

    let values = parse_values(bytes, &nk);

    // 1. TimeZoneInformation\Bias
    if lower_segs.last().map(|s| s == "timezoneinformation").unwrap_or(false) {
        let bias_val = values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case("Bias"))
            .or_else(|| values.iter().find(|v| v.name.eq_ignore_ascii_case("ActiveTimeBias")));
        if let Some(v) = bias_val {
            if let Some(bias_min) = decode_reg_dword_i32(v) {
                let tz = TimezoneConfig::from_bias_minutes(
                    bias_min,
                    "Registry:TimeZoneInformation",
                );
                if let Some((ts_utc, epoch_ms)) = filetime_to_utc(nk.last_write_ft) {
                    summary.timeline_events.push(TimelineEvent {
                        id: 0,
                        source_id: String::new(),
                        timestamp_utc: ts_utc,
                        epoch_millis: epoch_ms,
                        source: TimelineSource::RegistryHive,
                        macb_flags: "REG".to_string(),
                        file_id: None,
                        partition_index: None,
                        path_or_subject: format!("{hive_name}\\{full_path}"),
                        event_type: "REGISTRY_TIMEZONE".to_string(),
                        detail: format!("TimeZoneInformation Bias={bias_min}m -> {}", tz.label),
                        physical_location: format!("registry:{hive_name}"),
                        is_timestomp_suspect: false,
                    });
                }
                summary.detected_timezone = Some(tz);
            }
        }
    }

    // 2. SYSTEM\...\Enum\USBSTOR\<DeviceClass>\<Serial>
    if let Some(usbstor_idx) = lower_segs.iter().position(|s| s == "usbstor") {
        if cur_segs.len() == usbstor_idx + 3 {
            let device_class = cur_segs[usbstor_idx + 1].clone();
            let serial = cur_segs[usbstor_idx + 2].clone();
            let friendly = values
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case("FriendlyName"))
                .or_else(|| values.iter().find(|v| v.name.eq_ignore_ascii_case("DeviceDesc")))
                .map(decode_reg_string)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| device_class.clone());
            if let Some((ts_utc, epoch_ms)) = filetime_to_utc(nk.last_write_ft) {
                summary.usbstor_devices.push(UsbStorRecord {
                    device_class: device_class.clone(),
                    serial_number: serial.clone(),
                    friendly_name: friendly.clone(),
                    last_write_utc: ts_utc.clone(),
                    epoch_millis: epoch_ms,
                });
                summary.timeline_events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: ts_utc,
                    epoch_millis: epoch_ms,
                    source: TimelineSource::RegistryHive,
                    macb_flags: "REG".to_string(),
                    file_id: None,
                    partition_index: None,
                    path_or_subject: format!("{hive_name}\\{full_path}"),
                    event_type: "USBSTOR_DEVICE".to_string(),
                    detail: format!(
                        "USBSTOR FriendlyName={friendly} Device={device_class} Serial={serial}"
                    ),
                    physical_location: format!("registry:{hive_name}"),
                    is_timestomp_suspect: false,
                });
            }
        }
    }

    // 3. SAM Users & Names
    if let Some(users_idx) = lower_segs.iter().position(|s| s == "users") {
        let in_sam_users = users_idx > 0 && lower_segs.iter().any(|s| s == "sam");
        if in_sam_users && cur_segs.len() == users_idx + 3 && lower_segs[users_idx + 1] == "names" {
            let uname = cur_segs[users_idx + 2].clone();
            let rid = values
                .iter()
                .find(|v| v.name == "(Default)")
                .map(|v| v.data_type)
                .unwrap_or(0);
            sam_rid_names.push((rid, uname, nk.last_write_ft));
        } else if in_sam_users
            && cur_segs.len() == users_idx + 2
            && lower_segs[users_idx + 1] != "names"
        {
            if let Ok(rid) = u32::from_str_radix(&cur_segs[users_idx + 1], 16) {
                let mut logon_count = 0u16;
                let mut last_logon_ft = None;
                let mut v_username = None;
                if let Some(f_val) = values.iter().find(|v| v.name == "F") {
                    if f_val.data.len() >= 0x44 {
                        let ft = u64::from_le_bytes(f_val.data[0x08..0x10].try_into().unwrap());
                        if ft > 0 {
                            last_logon_ft = Some(ft);
                        }
                        logon_count = u16::from_le_bytes(f_val.data[0x42..0x44].try_into().unwrap());
                    }
                }
                if let Some(v_val) = values.iter().find(|v| v.name == "V") {
                    v_username = extract_sam_v_username(&v_val.data);
                }
                sam_user_records.push((rid, logon_count, last_logon_ft, v_username, nk.last_write_ft));
            }
        }
    }

    // 4. NTUSER.DAT UserAssist\<GUID>\Count
    if let Some(ua_idx) = lower_segs.iter().position(|s| s == "userassist") {
        if cur_segs.len() >= ua_idx + 3 && lower_segs.last().map(|s| s == "count").unwrap_or(false) {
            let guid = cur_segs[cur_segs.len() - 2].clone();
            for val in &values {
                if val.name == "(Default)" {
                    continue;
                }
                let decoded_name = rot13_decode(&val.name);
                let (run_count, exec_ft) = if val.data.len() >= 72 {
                    let rc = u32::from_le_bytes(val.data[4..8].try_into().unwrap());
                    let ft = u64::from_le_bytes(val.data[60..68].try_into().unwrap());
                    (rc, if ft > 0 { ft } else { nk.last_write_ft })
                } else if val.data.len() >= 16 {
                    let raw_rc = u32::from_le_bytes(val.data[4..8].try_into().unwrap());
                    let rc = raw_rc.saturating_sub(5);
                    let ft = u64::from_le_bytes(val.data[8..16].try_into().unwrap());
                    (rc, if ft > 0 { ft } else { nk.last_write_ft })
                } else {
                    (0, nk.last_write_ft)
                };
                if let Some((ts_utc, epoch_ms)) = filetime_to_utc(exec_ft) {
                    summary.userassist_entries.push(UserAssistRecord {
                        guid: guid.clone(),
                        decoded_name: decoded_name.clone(),
                        run_count,
                        last_exec_utc: ts_utc.clone(),
                        epoch_millis: epoch_ms,
                    });
                    summary.timeline_events.push(TimelineEvent {
                        id: 0,
                        source_id: String::new(),
                        timestamp_utc: ts_utc,
                        epoch_millis: epoch_ms,
                        source: TimelineSource::RegistryHive,
                        macb_flags: "EXEC".to_string(),
                        file_id: None,
                        partition_index: None,
                        path_or_subject: decoded_name.clone(),
                        event_type: "USERASSIST_EXEC".to_string(),
                        detail: format!("UserAssist GUID={guid} runs={run_count} target={decoded_name}"),
                        physical_location: format!("registry:{hive_name}\\{full_path}"),
                        is_timestomp_suspect: false,
                    });
                }
            }
        }
    }

    if nk.subkey_list_off != INVALID_CELL_OFFSET {
        let mut list_visited = HashSet::new();
        let mut child_offsets = Vec::new();
        collect_subkey_offsets(
            bytes,
            nk.subkey_list_off,
            &mut list_visited,
            0,
            &mut child_offsets,
        );
        for child_off in child_offsets {
            walk_nk(
                bytes,
                child_off,
                &cur_segs,
                hive_name,
                depth + 1,
                visited_nk,
                summary,
                sam_rid_names,
                sam_user_records,
            );
        }
    }
}

fn extract_sam_v_username(v_data: &[u8]) -> Option<String> {
    if v_data.len() < 0x18 {
        return None;
    }
    let uname_rel = u32::from_le_bytes(v_data[0x0C..0x10].try_into().ok()?) as usize;
    let uname_len = u32::from_le_bytes(v_data[0x10..0x14].try_into().ok()?) as usize;
    let abs_start = 0xCCusize.checked_add(uname_rel)?;
    let abs_end = abs_start.checked_add(uname_len)?;
    if abs_end <= v_data.len() && uname_len >= 2 {
        let even = (uname_len / 2) * 2;
        let (cow, _, _) = UTF_16LE.decode(&v_data[abs_start..abs_start + even]);
        let s = cow.trim_end_matches('\0').trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SynthHiveBuilder {
        buf: Vec<u8>,
    }

    impl SynthHiveBuilder {
        fn new() -> Self {
            let mut buf = vec![0u8; 0x2000];
            buf[0..4].copy_from_slice(b"regf");
            buf[0x1000..0x1004].copy_from_slice(b"hbin");
            buf[0x1008..0x100C].copy_from_slice(&0x1000u32.to_le_bytes());
            Self { buf }
        }

        fn alloc_cell(&mut self, payload: &[u8]) -> u32 {
            let total = (4 + payload.len() + 7) & !7;
            let abs = self.buf.len();
            self.buf.resize(abs + total, 0);
            let neg_size = -(total as i32);
            self.buf[abs..abs + 4].copy_from_slice(&neg_size.to_le_bytes());
            self.buf[abs + 4..abs + 4 + payload.len()].copy_from_slice(payload);
            (abs - 0x1000) as u32
        }

        fn add_vk(&mut self, name: &str, data_type: u32, data: &[u8]) -> u32 {
            let name_bytes = name.as_bytes();
            let (data_len_raw, data_off) = if data.len() <= 4 {
                let mut inline = [0u8; 4];
                inline[..data.len()].copy_from_slice(data);
                (0x8000_0000 | (data.len() as u32), u32::from_le_bytes(inline))
            } else {
                (data.len() as u32, self.alloc_cell(data))
            };
            let mut p = vec![0u8; 0x14 + name_bytes.len()];
            p[0..2].copy_from_slice(b"vk");
            p[2..4].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            p[4..8].copy_from_slice(&data_len_raw.to_le_bytes());
            p[8..12].copy_from_slice(&data_off.to_le_bytes());
            p[12..16].copy_from_slice(&data_type.to_le_bytes());
            p[16..18].copy_from_slice(&0x0001u16.to_le_bytes()); // ASCII name
            p[0x14..].copy_from_slice(name_bytes);
            self.alloc_cell(&p)
        }

        fn add_nk(&mut self, name: &str, ft: u64, subkeys: &[u32], vks: &[u32]) -> u32 {
            let subkey_list_off = if subkeys.is_empty() {
                INVALID_CELL_OFFSET
            } else {
                let mut lp = vec![0u8; 4 + subkeys.len() * 4];
                lp[0..2].copy_from_slice(b"li");
                lp[2..4].copy_from_slice(&(subkeys.len() as u16).to_le_bytes());
                for (i, &k) in subkeys.iter().enumerate() {
                    lp[4 + i * 4..8 + i * 4].copy_from_slice(&k.to_le_bytes());
                }
                self.alloc_cell(&lp)
            };
            let values_list_off = if vks.is_empty() {
                INVALID_CELL_OFFSET
            } else {
                let mut vp = vec![0u8; vks.len() * 4];
                for (i, &v) in vks.iter().enumerate() {
                    vp[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                self.alloc_cell(&vp)
            };
            let name_bytes = name.as_bytes();
            let mut p = vec![0u8; 0x4C + name_bytes.len()];
            p[0..2].copy_from_slice(b"nk");
            p[2..4].copy_from_slice(&0x0020u16.to_le_bytes()); // ASCII name
            p[4..12].copy_from_slice(&ft.to_le_bytes());
            p[0x14..0x18].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
            p[0x1C..0x20].copy_from_slice(&subkey_list_off.to_le_bytes());
            p[0x24..0x28].copy_from_slice(&(vks.len() as u32).to_le_bytes());
            p[0x28..0x2C].copy_from_slice(&values_list_off.to_le_bytes());
            p[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            p[0x4C..].copy_from_slice(name_bytes);
            self.alloc_cell(&p)
        }

        fn finish(mut self, root_off: u32) -> Vec<u8> {
            self.buf[0x24..0x28].copy_from_slice(&root_off.to_le_bytes());
            let total_hbin = (self.buf.len() - 0x1000) as u32;
            self.buf[0x28..0x2C].copy_from_slice(&total_hbin.to_le_bytes());
            self.buf[0x1008..0x100C].copy_from_slice(&total_hbin.to_le_bytes());
            self.buf
        }
    }

    #[test]
    fn parses_timezone_usbstor_sam_and_userassist_rot13() {
        let ft = 133_383_000_000_000_000u64; // 2023-09-05 UTC
        let mut b = SynthHiveBuilder::new();

        // TimeZoneInformation -> Bias = -480 (UTC+08:00)
        let vk_bias = b.add_vk("Bias", 4, &(-480i32).to_le_bytes());
        let nk_tzi = b.add_nk("TimeZoneInformation", ft, &[], &[vk_bias]);
        let nk_ctrl = b.add_nk("Control", ft, &[nk_tzi], &[]);

        // Enum\USBSTOR\Disk&Ven_SanDisk\SD123456
        let mut fn_utf16 = Vec::new();
        for u in "SanDisk Cruzer USB".encode_utf16() {
            fn_utf16.extend_from_slice(&u.to_le_bytes());
        }
        let vk_fn = b.add_vk("FriendlyName", 1, &fn_utf16);
        let nk_serial = b.add_nk("SD123456&0", ft, &[], &[vk_fn]);
        let nk_dev = b.add_nk("Disk&Ven_SanDisk", ft, &[nk_serial], &[]);
        let nk_usbstor = b.add_nk("USBSTOR", ft, &[nk_dev], &[]);
        let nk_enum = b.add_nk("Enum", ft, &[nk_usbstor], &[]);
        let nk_cs1 = b.add_nk("ControlSet001", ft, &[nk_ctrl, nk_enum], &[]);

        // SAM\Domains\Account\Users\Names\sandao + 000003E9
        let vk_rid = b.add_vk("", 1001, &[]);
        let nk_sandao = b.add_nk("sandao", ft, &[], &[vk_rid]);
        let nk_names = b.add_nk("Names", ft, &[nk_sandao], &[]);
        let mut f_bin = vec![0u8; 80];
        f_bin[0x08..0x10].copy_from_slice(&ft.to_le_bytes());
        f_bin[0x42..0x44].copy_from_slice(&17u16.to_le_bytes());
        let vk_f = b.add_vk("F", 3, &f_bin);
        let nk_rid_key = b.add_nk("000003E9", ft, &[], &[vk_f]);
        let nk_users = b.add_nk("Users", ft, &[nk_names, nk_rid_key], &[]);
        let nk_acct = b.add_nk("Account", ft, &[nk_users], &[]);
        let nk_dom = b.add_nk("Domains", ft, &[nk_acct], &[]);
        let nk_sam = b.add_nk("SAM", ft, &[nk_dom], &[]);

        // Explorer\UserAssist\{CEBFF5CD}\Count -> "P:\Gbbyf\grfg.rkr" (ROT13 of "C:\Tools\test.exe")
        let mut ua_bin = vec![0u8; 72];
        ua_bin[4..8].copy_from_slice(&9u32.to_le_bytes());
        ua_bin[60..68].copy_from_slice(&ft.to_le_bytes());
        let vk_ua = b.add_vk("P:\\Gbbyf\\grfg.rkr", 3, &ua_bin);
        let nk_count = b.add_nk("Count", ft, &[], &[vk_ua]);
        let nk_guid = b.add_nk("{CEBFF5CD}", ft, &[nk_count], &[]);
        let nk_ua = b.add_nk("UserAssist", ft, &[nk_guid], &[]);
        let nk_exp = b.add_nk("Explorer", ft, &[nk_ua], &[]);

        let nk_root = b.add_nk("ROOT", ft, &[nk_cs1, nk_sam, nk_exp], &[]);
        let hive = b.finish(nk_root);

        let sum = parse_registry_hive(&hive, "TEST_HIVE").unwrap();
        let tz = sum.detected_timezone.expect("timezone detected");
        assert_eq!(tz.utc_offset_seconds, 28_800);
        assert_eq!(tz.label, "UTC+08:00");

        assert_eq!(sum.usbstor_devices.len(), 1);
        assert_eq!(sum.usbstor_devices[0].serial_number, "SD123456&0");
        assert_eq!(sum.usbstor_devices[0].friendly_name, "SanDisk Cruzer USB");

        assert_eq!(sum.sam_accounts.len(), 1);
        assert_eq!(sum.sam_accounts[0].username, "sandao");
        assert_eq!(sum.sam_accounts[0].logon_count, 17);

        assert_eq!(sum.userassist_entries.len(), 1);
        assert_eq!(sum.userassist_entries[0].decoded_name, "C:\\Tools\\test.exe");
        assert_eq!(sum.userassist_entries[0].run_count, 9);

        assert!(sum
            .timeline_events
            .iter()
            .all(|e| e.source == TimelineSource::RegistryHive));
    }
}
