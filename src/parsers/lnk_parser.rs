//! Pure-Rust MS-SHLLINK (`.lnk`) binary forensic parser.
//! Extracts link target paths, timestamps, volume serial numbers, command arguments,
//! and Distributed Link Tracking (`TrackerDataBlock` `0xA0000003`) NetBIOS machine names.

use crate::parsers::filetime_to_utc;
use crate::types::{HostArtifactRecord, TimelineEvent, TimelineSource};
use encoding_rs::{GB18030, UTF_16LE};

const LNK_HEADER_SIZE: u32 = 0x0000_004C;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const FLAG_HAS_LINK_TARGET_ID_LIST: u32 = 0x0001;
const FLAG_HAS_LINK_INFO: u32 = 0x0002;
const FLAG_HAS_NAME: u32 = 0x0004;
const FLAG_HAS_RELATIVE_PATH: u32 = 0x0008;
const FLAG_HAS_WORKING_DIR: u32 = 0x0010;
const FLAG_HAS_ARGUMENTS: u32 = 0x0020;
const FLAG_HAS_ICON_LOCATION: u32 = 0x0040;
const FLAG_IS_UNICODE: u32 = 0x0080;

const TRACKER_DATA_BLOCK_SIG: u32 = 0xA000_0003;
const ENV_VAR_DATA_BLOCK_SIG: u32 = 0xA000_0001;

#[derive(Debug, Clone, Default)]
pub struct ParsedLnkInfo {
    pub local_base_path: Option<String>,
    pub common_path_suffix: Option<String>,
    pub drive_serial_hex: Option<String>,
    pub volume_label: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub machine_id: Option<String>,
    pub target_size: u32,
    pub timestamps: Vec<(&'static str, String, i64)>,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr_ansi(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    if end == 0 {
        return None;
    }
    let (decoded, _, _) = GB18030.decode(&tail[..end]);
    let s = decoded.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn read_cstr_utf16(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let mut byte_len = 0usize;
    while byte_len + 1 < tail.len() {
        if tail[byte_len] == 0 && tail[byte_len + 1] == 0 {
            break;
        }
        byte_len += 2;
    }
    if byte_len == 0 {
        return None;
    }
    let (decoded, _, _) = UTF_16LE.decode(&tail[..byte_len]);
    let s = decoded.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn read_string_data(buf: &[u8], pos: &mut usize, is_unicode: bool) -> Option<String> {
    let char_count = read_u16_le(buf, *pos)? as usize;
    *pos += 2;
    let byte_len = if is_unicode { char_count * 2 } else { char_count };
    let slice = buf.get(*pos..*pos + byte_len)?;
    *pos += byte_len;
    let decoded = if is_unicode {
        let (s, _, _) = UTF_16LE.decode(slice);
        s.into_owned()
    } else {
        let (s, _, _) = GB18030.decode(slice);
        s.into_owned()
    };
    let clean = decoded.trim_matches('\0').trim().to_string();
    (!clean.is_empty()).then_some(clean)
}

/// Parses raw `.lnk` bytes into structured `ParsedLnkInfo`.
pub fn parse_lnk_bytes(bytes: &[u8]) -> Option<ParsedLnkInfo> {
    if bytes.len() < 76 {
        return None;
    }
    if read_u32_le(bytes, 0)? != LNK_HEADER_SIZE || bytes.get(4..20)? != LNK_CLSID {
        return None;
    }

    let flags = read_u32_le(bytes, 0x14)?;
    let creation_ft = read_u64_le(bytes, 0x1C)?;
    let access_ft = read_u64_le(bytes, 0x24)?;
    let write_ft = read_u64_le(bytes, 0x2C)?;
    let target_size = read_u32_le(bytes, 0x34)?;

    let mut info = ParsedLnkInfo {
        target_size,
        ..Default::default()
    };
    for (mac, ft) in [
        ("TargetCreated", creation_ft),
        ("TargetAccessed", access_ft),
        ("TargetModified", write_ft),
    ] {
        if let Some((utc, ms)) = filetime_to_utc(ft) {
            info.timestamps.push((mac, utc, ms));
        }
    }

    let mut pos = 76usize;
    if flags & FLAG_HAS_LINK_TARGET_ID_LIST != 0 {
        let id_list_size = read_u16_le(bytes, pos)? as usize;
        pos = pos.checked_add(2 + id_list_size)?;
    }

    if flags & FLAG_HAS_LINK_INFO != 0 && pos + 28 <= bytes.len() {
        let li_size = read_u32_le(bytes, pos)? as usize;
        if li_size >= 28 && pos + li_size <= bytes.len() {
            let li = &bytes[pos..pos + li_size];
            let li_hdr_size = read_u32_le(li, 4).unwrap_or(28);
            let li_flags = read_u32_le(li, 8).unwrap_or(0);
            let vol_id_off = read_u32_le(li, 12).unwrap_or(0) as usize;
            let local_base_off = read_u32_le(li, 16).unwrap_or(0) as usize;
            let common_suffix_off = read_u32_le(li, 24).unwrap_or(0) as usize;

            if li_flags & 0x01 != 0 {
                if vol_id_off + 16 <= li.len() {
                    if let Some(serial) = read_u32_le(li, vol_id_off + 8) {
                        if serial != 0 {
                            info.drive_serial_hex = Some(format!("{serial:08X}"));
                        }
                    }
                    let lbl_off = read_u32_le(li, vol_id_off + 12).unwrap_or(0) as usize;
                    if lbl_off == 0x14 && vol_id_off + 20 <= li.len() {
                        let uni_off = read_u32_le(li, vol_id_off + 16).unwrap_or(0) as usize;
                        info.volume_label = read_cstr_utf16(li, vol_id_off + uni_off);
                    } else if lbl_off > 0 {
                        info.volume_label = read_cstr_ansi(li, vol_id_off + lbl_off);
                    }
                }
                if li_hdr_size >= 0x24 {
                    let local_uni_off = read_u32_le(li, 28).unwrap_or(0) as usize;
                    let common_uni_off = read_u32_le(li, 32).unwrap_or(0) as usize;
                    if local_uni_off > 0 {
                        info.local_base_path = read_cstr_utf16(li, local_uni_off);
                    }
                    if common_uni_off > 0 {
                        info.common_path_suffix = read_cstr_utf16(li, common_uni_off);
                    }
                }
                if info.local_base_path.is_none() && local_base_off > 0 {
                    info.local_base_path = read_cstr_ansi(li, local_base_off);
                }
                if info.common_path_suffix.is_none() && common_suffix_off > 0 {
                    info.common_path_suffix = read_cstr_ansi(li, common_suffix_off);
                }
            }
            pos += li_size;
        }
    }

    let is_unicode = flags & FLAG_IS_UNICODE != 0;
    if flags & FLAG_HAS_NAME != 0 {
        let _ = read_string_data(bytes, &mut pos, is_unicode);
    }
    if flags & FLAG_HAS_RELATIVE_PATH != 0 {
        info.relative_path = read_string_data(bytes, &mut pos, is_unicode);
    }
    if flags & FLAG_HAS_WORKING_DIR != 0 {
        info.working_dir = read_string_data(bytes, &mut pos, is_unicode);
    }
    if flags & FLAG_HAS_ARGUMENTS != 0 {
        info.arguments = read_string_data(bytes, &mut pos, is_unicode);
    }
    if flags & FLAG_HAS_ICON_LOCATION != 0 {
        let _ = read_string_data(bytes, &mut pos, is_unicode);
    }

    // ExtraData blocks
    while pos + 4 <= bytes.len() {
        let blk_size = read_u32_le(bytes, pos).unwrap_or(0) as usize;
        if blk_size < 4 || pos + blk_size > bytes.len() {
            break;
        }
        if blk_size >= 8 {
            let sig = read_u32_le(bytes, pos + 4).unwrap_or(0);
            if sig == TRACKER_DATA_BLOCK_SIG && blk_size >= 0x20 {
                let raw_mid = &bytes[pos + 0x10..pos + 0x20];
                let end = raw_mid.iter().position(|&b| b == 0).unwrap_or(raw_mid.len());
                let mid = String::from_utf8_lossy(&raw_mid[..end]).trim().to_string();
                if !mid.is_empty() {
                    info.machine_id = Some(mid);
                }
            } else if sig == ENV_VAR_DATA_BLOCK_SIG && info.local_base_path.is_none() && blk_size >= 788 {
                info.local_base_path = read_cstr_utf16(bytes, pos + 268)
                    .or_else(|| read_cstr_ansi(bytes, pos + 8));
            }
        }
        pos += blk_size;
    }

    Some(info)
}

/// Converts raw `.lnk` file bytes into normalized `HostArtifactRecord` + `TimelineEvent`s.
pub fn parse_lnk_to_forensic_records(
    bytes: &[u8],
    source_path: &str,
    file_id: Option<usize>,
    partition_index: Option<usize>,
) -> (Vec<HostArtifactRecord>, Vec<TimelineEvent>) {
    let mut arts = Vec::new();
    let mut events = Vec::new();
    let Some(parsed) = parse_lnk_bytes(bytes) else {
        return (arts, events);
    };
    let target = match (&parsed.local_base_path, &parsed.common_path_suffix, &parsed.relative_path) {
        (Some(base), Some(suf), _) if !suf.is_empty() => format!("{base}\\{suf}"),
        (Some(base), _, _) => base.clone(),
        (None, _, Some(rel)) => rel.clone(),
        _ => "(unknown target)".to_string(),
    };
    let mut detail_parts = vec![format!("target={target}")];
    if parsed.target_size > 0 {
        detail_parts.push(format!("size={}B", parsed.target_size));
    }
    if let Some(mid) = &parsed.machine_id {
        detail_parts.push(format!("machine={mid}"));
    }
    if let Some(ser) = &parsed.drive_serial_hex {
        detail_parts.push(format!("vol_serial={ser}"));
    }
    if let Some(args) = &parsed.arguments {
        detail_parts.push(format!("args={args}"));
    }
    let primary_ts = parsed
        .timestamps
        .iter()
        .find(|(k, _, _)| *k == "TargetModified")
        .or_else(|| parsed.timestamps.first())
        .map(|(_, utc, _)| utc.clone());

    arts.push(HostArtifactRecord {
        id: 0,
        source_id: String::new(),
        os_family: "windows".to_string(),
        category: "WindowsLnk".to_string(),
        subject: target.clone(),
        detail: detail_parts.join(" | "),
        timestamp_utc: primary_ts,
        source_path: source_path.to_string(),
        file_id,
    });

    for (kind, utc, ms) in parsed.timestamps {
        events.push(TimelineEvent {
            id: 0,
            source_id: String::new(),
            timestamp_utc: utc,
            epoch_millis: ms,
            source: TimelineSource::WindowsLnk,
            macb_flags: match kind {
                "TargetCreated" => "B",
                "TargetAccessed" => "A",
                _ => "M",
            }
            .to_string(),
            file_id,
            partition_index,
            path_or_subject: target.clone(),
            event_type: format!("LNK_{kind}"),
            detail: detail_parts.join(" "),
            physical_location: source_path.to_string(),
            is_timestomp_suspect: false,
        });
    }
    (arts, events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_shllink_with_linkinfo_args_and_tracker_machine_id() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        buf.extend_from_slice(&LNK_CLSID);
        // Flags: HasLinkInfo | HasRelativePath | HasArguments | IsUnicode
        let flags = FLAG_HAS_LINK_INFO | FLAG_HAS_RELATIVE_PATH | FLAG_HAS_ARGUMENTS | FLAG_IS_UNICODE;
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0x20u32.to_le_bytes()); // FileAttributes
        // Creation, Access, Write FILETIMEs (~2024-01-01 00:00:00 UTC = 133485408000000000)
        let ft: u64 = 133_485_408_000_000_000;
        buf.extend_from_slice(&ft.to_le_bytes());
        buf.extend_from_slice(&ft.to_le_bytes());
        buf.extend_from_slice(&ft.to_le_bytes());
        buf.extend_from_slice(&4096u32.to_le_bytes()); // FileSize
        buf.extend_from_slice(&[0u8; 76 - 56]);
        assert_eq!(buf.len(), 76);

        // LinkInfo section
        let local_path = b"C:\\Users\\John Doe\\Documents\\accountNum.zip\0";
        let vol_id_len = 17u32; // fixed 16 bytes + 1 byte NUL label
        let vol_id_off = 28u32;
        let local_base_off = vol_id_off + vol_id_len;
        let common_suffix_off = local_base_off + local_path.len() as u32;
        let li_size = common_suffix_off + 1;
        buf.extend_from_slice(&li_size.to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes()); // header size
        buf.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&vol_id_off.to_le_bytes());
        buf.extend_from_slice(&local_base_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&common_suffix_off.to_le_bytes());
        // VolumeID
        buf.extend_from_slice(&vol_id_len.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes()); // DRIVE_FIXED
        buf.extend_from_slice(&0xCAFE_BEEFu32.to_le_bytes());
        buf.extend_from_slice(&16u32.to_le_bytes()); // VolumeLabelOffset
        buf.push(0); // empty label
        buf.extend_from_slice(local_path);
        buf.push(0); // empty suffix

        // StringData: RelativePath + Arguments (UTF-16LE)
        let write_utf16_sd = |out: &mut Vec<u8>, s: &str| {
            let units: Vec<u16> = s.encode_utf16().collect();
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                out.extend_from_slice(&u.to_le_bytes());
            }
        };
        write_utf16_sd(&mut buf, "..\\Documents\\accountNum.zip");
        write_utf16_sd(&mut buf, "-pSecret");

        // TrackerDataBlock (0x60 = 96 bytes)
        buf.extend_from_slice(&96u32.to_le_bytes());
        buf.extend_from_slice(&TRACKER_DATA_BLOCK_SIG.to_le_bytes());
        buf.extend_from_slice(&88u32.to_le_bytes()); // Length
        buf.extend_from_slice(&0u32.to_le_bytes()); // Version
        let mut mid = [0u8; 16];
        let host = b"desktop-0j3s8c2";
        mid[..host.len()].copy_from_slice(host);
        buf.extend_from_slice(&mid);
        buf.extend_from_slice(&[0u8; 96 - 32]); // Droid GUIDs
        buf.extend_from_slice(&0u32.to_le_bytes()); // Terminal block

        let parsed = parse_lnk_bytes(&buf).expect("valid LNK");
        assert_eq!(
            parsed.local_base_path.as_deref(),
            Some("C:\\Users\\John Doe\\Documents\\accountNum.zip")
        );
        assert_eq!(parsed.drive_serial_hex.as_deref(), Some("CAFEBEEF"));
        assert_eq!(parsed.arguments.as_deref(), Some("-pSecret"));
        assert_eq!(parsed.machine_id.as_deref(), Some("desktop-0j3s8c2"));

        let (arts, evs) = parse_lnk_to_forensic_records(
            &buf,
            "/Users/John Doe/AppData/Roaming/Microsoft/Windows/Recent/accountNum.lnk",
            Some(99),
            Some(2),
        );
        assert_eq!(arts.len(), 1);
        assert_eq!(arts[0].category, "WindowsLnk");
        assert!(arts[0].detail.contains("desktop-0j3s8c2"));
        assert_eq!(evs.len(), 3);
        assert!(evs.iter().all(|e| e.source == TimelineSource::WindowsLnk));
    }
}
