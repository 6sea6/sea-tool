//! WinHex-class read-only sector workbench:
//! - Structured binary sector templates (MBR, EBR Chain, GPT, FAT BPB, NTFS BPB, FAT Dir, NTFS MFT)
//! - Full-disk streaming raw byte / Hex / multi-encoding text search with offset modulo filtering
//! - Read-only isolated byte-range block export (`exports/`)
//! - Read-only container/partition conversion to standard RAW `.dd` with dual-hash verification

use crate::audit_logger::{append_log, AuditStatus};
use crate::case_store::{load_case_meta, update_source_meta, ExportRecord, SourceEvidenceMeta};
use crate::fs::ntfs_ticks_to_utc;
use crate::hasher::STREAM_CHUNK_BYTES;
use crate::strings_ioc::TextEncoding;
use crate::types::{ExtentKind, VirtualBlockDevice};
use chrono::Utc;
use encoding_rs::{GB18030, UTF_16LE};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
#[cfg(test)]
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_RAW_EXPORT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_RAW_SEARCH_HITS: usize = 1000;
const MAX_SEARCH_PATTERN_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectorTemplateKind {
    #[default]
    Auto,
    Mbr,
    EbrChain,
    Gpt,
    FatBpb,
    NtfsBpb,
    FatDir,
    MftRecord,
    Ext4Superblock,
    Lvm2Pv,
    Esp32Pt,
}

impl SectorTemplateKind {
    pub fn from_str_opt(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "mbr" => Ok(Self::Mbr),
            "ebr" | "ebr_chain" | "ebrchain" => Ok(Self::EbrChain),
            "gpt" => Ok(Self::Gpt),
            "fat" | "fat_bpb" | "fatbpb" | "fat16" | "fat32" => Ok(Self::FatBpb),
            "ntfs" | "ntfs_bpb" | "ntfsbpb" => Ok(Self::NtfsBpb),
            "fat_dir" | "fatdir" | "fdt" => Ok(Self::FatDir),
            "mft" | "mft_record" | "mftrecord" | "ntfs_mft" | "ntfsmft" => Ok(Self::MftRecord),
            "ext4" | "ext4_superblock" | "ext4_sb" | "ext4superblock" => Ok(Self::Ext4Superblock),
            "lvm2" | "lvm2_pv" | "lvm_pv" | "lvm2pv" => Ok(Self::Lvm2Pv),
            "esp32" | "esp32_pt" | "esp32_partition_table" | "esp32pt" => Ok(Self::Esp32Pt),
            other => Err(format!(
                "不支持的扇区模板 '{other}'：期望 auto | mbr | ebr_chain | gpt | fat_bpb | ntfs_bpb | fat_dir | mft_record | ext4_superblock | lvm2_pv | esp32_pt。"
            )),
        }
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Mbr,
            2 => Self::EbrChain,
            3 => Self::Gpt,
            4 => Self::FatBpb,
            5 => Self::NtfsBpb,
            6 => Self::FatDir,
            7 => Self::MftRecord,
            8 => Self::Ext4Superblock,
            9 => Self::Lvm2Pv,
            10 => Self::Esp32Pt,
            _ => Self::Auto,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Mbr => 1,
            Self::EbrChain => 2,
            Self::Gpt => 3,
            Self::FatBpb => 4,
            Self::NtfsBpb => 5,
            Self::FatDir => 6,
            Self::MftRecord => 7,
            Self::Ext4Superblock => 8,
            Self::Lvm2Pv => 9,
            Self::Esp32Pt => 10,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mbr => "mbr",
            Self::EbrChain => "ebr_chain",
            Self::Gpt => "gpt",
            Self::FatBpb => "fat_bpb",
            Self::NtfsBpb => "ntfs_bpb",
            Self::FatDir => "fat_dir",
            Self::MftRecord => "mft_record",
            Self::Ext4Superblock => "ext4_superblock",
            Self::Lvm2Pv => "lvm2_pv",
            Self::Esp32Pt => "esp32_pt",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Auto => "自动识别",
            Self::Mbr => "MBR 分区表",
            Self::EbrChain => "EBR 扩展链",
            Self::Gpt => "GPT 分区表",
            Self::FatBpb => "FAT12/16/32 BPB",
            Self::NtfsBpb => "NTFS BPB",
            Self::FatDir => "FAT 32B 目录项 (FDT)",
            Self::MftRecord => "NTFS MFT 记录 (1024B)",
            Self::Ext4Superblock => "EXT4 超级块 (1024B)",
            Self::Lvm2Pv => "LVM2 物理卷 (PV/VG)",
            Self::Esp32Pt => "ESP32 分区表",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemplateField {
    pub offset_hex: String,
    pub size_bytes: usize,
    pub name: String,
    pub raw_hex: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedSectorTemplate {
    pub template_kind: SectorTemplateKind,
    pub template_label: String,
    pub start_sector: u64,
    pub byte_offset: u64,
    pub summary: String,
    pub fields: Vec<TemplateField>,
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn fmt_hex_bytes(slice: &[u8]) -> String {
    let take = slice.len().min(16);
    let mut s = slice[..take]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if slice.len() > take {
        s.push_str(" ...");
    }
    s
}

fn push_field(
    fields: &mut Vec<TemplateField>,
    offset: usize,
    slice: &[u8],
    name: impl Into<String>,
    value: impl Into<String>,
) {
    fields.push(TemplateField {
        offset_hex: format!("0x{offset:03X}"),
        size_bytes: slice.len(),
        name: name.into(),
        raw_hex: fmt_hex_bytes(slice),
        value: value.into(),
    });
}

fn mbr_type_desc(code: u8) -> &'static str {
    match code {
        0x00 => "空表项 (0x00)",
        0x01 => "FAT12 (0x01)",
        0x04 => "FAT16 <32MB (0x04)",
        0x05 => "扩展分区 CHS (0x05)",
        0x06 => "FAT16 (0x06)",
        0x07 => "NTFS / exFAT / HPFS (0x07)",
        0x0B => "FAT32 CHS (0x0B)",
        0x0C => "FAT32 LBA (0x0C)",
        0x0E => "FAT16 LBA (0x0E)",
        0x0F => "扩展分区 LBA (0x0F)",
        0x11 | 0x14 | 0x16 => "隐藏 FAT (0x1x)",
        0x17 => "隐藏 NTFS (0x17)",
        0x1B | 0x1C => "隐藏 FAT32 (0x1B/1C)",
        0x82 => "Linux Swap (0x82)",
        0x83 => "Linux Native / EXT (0x83)",
        0x8E => "Linux LVM (0x8E)",
        0xEE => "GPT 保护性分区 (0xEE)",
        0xEF => "EFI 系统分区 (0xEF)",
        _ => "其他分区类型",
    }
}

fn decode_chs(b: &[u8]) -> (u16, u8, u8) {
    let head = b[0];
    let sector = b[1] & 0x3F;
    let cyl = (((b[1] & 0xC0) as u16) << 2) | (b[2] as u16);
    (cyl, head, sector)
}

fn format_guid_le(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    let d1 = u32_le(&b[0..4]);
    let d2 = u16_le(&b[4..6]);
    let d3 = u16_le(&b[6..8]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn gpt_type_name(guid_str: &str) -> &'static str {
    match guid_str {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI 系统分区 (ESP)",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft 保留分区 (MSR)",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft 基本数据分区",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux 文件系统数据",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux Swap 分区",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM 物理卷 (PV)",
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => "Linux x86-64 根文件系统",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows 恢复环境 (WinRE)",
        _ => "GPT 分区",
    }
}

fn human_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn looks_like_fat_bpb(sec: &[u8]) -> bool {
    if sec.len() < 512 {
        return false;
    }
    let bps = u16_le(&sec[11..13]);
    let spc = sec[13];
    let num_fats = sec[16];
    let reserved = u16_le(&sec[14..16]);
    matches!(bps, 512 | 1024 | 2048 | 4096)
        && spc > 0
        && spc.is_power_of_two()
        && (1..=2).contains(&num_fats)
        && reserved >= 1
        && (sec[0] == 0xEB || sec[0] == 0xE9)
        && (&sec[3..11] != b"NTFS    ")
        && (&sec[3..11] != b"EXFAT   ")
}

fn looks_like_fat_dir_sector(sec: &[u8]) -> bool {
    if sec.len() < 512 {
        return false;
    }
    let mut valid_entries = 0usize;
    for chunk in sec.chunks_exact(32) {
        let first = chunk[0];
        if first == 0x00 {
            break;
        }
        let attr = chunk[11];
        if attr == 0x0F {
            if chunk[12] == 0 && u16_le(&chunk[26..28]) == 0 {
                valid_entries += 1;
            }
        } else if (attr & 0xC0) == 0
            && (first == 0xE5 || (0x20..=0x7E).contains(&first))
            && chunk[1..11].iter().all(|&b| b >= 0x20 || b == 0)
        {
            valid_entries += 1;
        }
    }
    valid_entries >= 2
}

fn detect_auto_template(dev: &dyn VirtualBlockDevice, start_sector: u64, sec: &[u8]) -> SectorTemplateKind {
    if sec.len() >= 8 && &sec[0..8] == b"EFI PART" {
        return SectorTemplateKind::Gpt;
    }
    if sec.len() >= 11 && &sec[3..11] == b"NTFS    " {
        return SectorTemplateKind::NtfsBpb;
    }
    if sec.len() >= 4 && (&sec[0..4] == b"FILE" || &sec[0..4] == b"BAAD") {
        return SectorTemplateKind::MftRecord;
    }
    if sec.len() >= 32 && sec[0] == 0xAA && sec[1] == 0x50 {
        return SectorTemplateKind::Esp32Pt;
    }
    if sec.len() >= 32 && &sec[0..8] == b"LABELONE" && &sec[24..32] == b"LVM2 001" {
        return SectorTemplateKind::Lvm2Pv;
    }
    if sec.len() >= 0x3A && u16_le(&sec[0x38..0x3A]) == 0xEF53 {
        return SectorTemplateKind::Ext4Superblock;
    }
    if start_sector == 0 {
        // Check if sector 0 is protective MBR (0xEE) or standard MBR
        let has_valid_part = (0..4).any(|i| {
            let e = &sec[446 + i * 16..462 + i * 16];
            e[4] != 0 && u32_le(&e[12..16]) > 0
        });
        if has_valid_part || !looks_like_fat_bpb(sec) {
            return SectorTemplateKind::Mbr;
        }
    }
    if looks_like_fat_bpb(sec) {
        return SectorTemplateKind::FatBpb;
    }
    if looks_like_fat_dir_sector(sec) {
        return SectorTemplateKind::FatDir;
    }
    // Probe adjacent +512/+1024 bytes for LVM2 PV header or EXT4 superblock at partition start
    let sec_size = dev.sector_size().max(512) as u64;
    let byte_off = start_sector.saturating_mul(sec_size);
    let mut probe = [0u8; 2048];
    if let Ok(pn) = dev.read_at(byte_off, &mut probe) {
        for off in [512usize, 1024, 1536] {
            if off + 32 <= pn
                && &probe[off..off + 8] == b"LABELONE"
                && &probe[off + 24..off + 32] == b"LVM2 001"
            {
                return SectorTemplateKind::Lvm2Pv;
            }
        }
        if pn >= 1024 + 0x3A && u16_le(&probe[1024 + 0x38..1024 + 0x3A]) == 0xEF53 {
            return SectorTemplateKind::Ext4Superblock;
        }
    }
    // Check if this is an EBR sector (entries 2..3 zero, entry 0 or 1 active, 55 AA)
    if sec.len() >= 512 && sec[510] == 0x55 && sec[511] == 0xAA {
        let e2_zero = sec[478..494].iter().all(|&b| b == 0);
        let e3_zero = sec[494..510].iter().all(|&b| b == 0);
        if e2_zero && e3_zero && sec[450] != 0 {
            return SectorTemplateKind::Mbr;
        }
    }
    SectorTemplateKind::Mbr
}

fn parse_mbr_template(sec: &[u8], start_sector: u64, byte_offset: u64) -> ParsedSectorTemplate {
    let mut fields = Vec::new();
    let is_all_ff = sec.iter().all(|&b| b == 0xFF);
    let is_all_zero = sec.iter().all(|&b| b == 0x00);
    if is_all_ff || is_all_zero {
        let label = if is_all_ff {
            "全 0xFF 擦除态扇区（常见于未写入 Flash/NVS，无有效 MBR/引导代码）"
        } else {
            "全零空扇区（无引导代码与分区表）"
        };
        push_field(&mut fields, 0, &sec[0..16], "扇区填充状态 (0x000..0x1FF)", label);
        return ParsedSectorTemplate {
            template_kind: SectorTemplateKind::Mbr,
            template_label: SectorTemplateKind::Mbr.display_label().to_string(),
            start_sector,
            byte_offset,
            summary: format!("扇区 #{start_sector} (0x{byte_offset:X}) · {label}"),
            fields,
        };
    }

    let boot_non_zero = sec[0..440].iter().any(|&b| b != 0);
    push_field(
        &mut fields,
        0,
        &sec[0..16],
        "引导代码区 (0x000..0x1B7)",
        if boot_non_zero {
            "含有效 x86 引导代码（展示前 16B）"
        } else {
            "全零（无 MBR 引导代码）"
        },
    );
    let disk_sig = u32_le(&sec[440..444]);
    push_field(
        &mut fields,
        440,
        &sec[440..444],
        "Windows 磁盘签名",
        format!("0x{disk_sig:08X}"),
    );
    let cp_flag = u16_le(&sec[444..446]);
    push_field(
        &mut fields,
        444,
        &sec[444..446],
        "保留 / 写保护标志",
        format!("0x{cp_flag:04X}"),
    );

    let mut active_parts = 0usize;
    let mut has_ext = false;
    let mut is_gpt_prot = false;
    for i in 0..4 {
        let base = 446 + i * 16;
        let e = &sec[base..base + 16];
        let boot = e[0];
        let (sc, sh, ss) = decode_chs(&e[1..4]);
        let ptype = e[4];
        let (ec, eh, es) = decode_chs(&e[5..8]);
        let start_lba = u32_le(&e[8..12]);
        let total_sec = u32_le(&e[12..16]);

        if ptype == 0 && start_lba == 0 && total_sec == 0 {
            push_field(&mut fields, base, e, format!("分区表项 #{}", i + 1), "空（未分配）");
            continue;
        }
        active_parts += 1;
        if ptype == 0x05 || ptype == 0x0F {
            has_ext = true;
        }
        if ptype == 0xEE {
            is_gpt_prot = true;
        }
        let boot_str = match boot {
            0x80 => "活动 (0x80)",
            0x00 => "非活动 (0x00)",
            other => {
                let _ = other;
                "异常标志"
            }
        };
        push_field(
            &mut fields,
            base,
            e,
            format!("分区表项 #{} · {}", i + 1, mbr_type_desc(ptype)),
            format!(
                "{boot_str} | 起始 LBA #{start_lba} (0x{:X}) | 扇区数 {total_sec} ({}) | CHS ({sc},{sh},{ss})->({ec},{eh},{es})",
                (start_lba as u64) * 512,
                human_size((total_sec as u64) * 512),
            ),
        );
    }

    let sig_ok = sec[510] == 0x55 && sec[511] == 0xAA;
    push_field(
        &mut fields,
        510,
        &sec[510..512],
        "扇区结束签名 (0x1FE)",
        if sig_ok {
            "55 AA (有效)"
        } else {
            "签名缺失或被抹除（非 55 AA）！"
        },
    );

    let summary = format!(
        "扇区 #{start_sector} (0x{byte_offset:X}) · 检出 {active_parts} 个有效 MBR 表项 · 签名 {}{}{}",
        if sig_ok { "55 AA 正常" } else { "异常/抹除" },
        if is_gpt_prot { " · GPT 保护性 MBR（请切至 GPT 模板查看 LBA #1）" } else { "" },
        if has_ext { " · 含扩展分区（可切至 EBR 扩展链模板逐级展开）" } else { "" }
    );
    ParsedSectorTemplate {
        template_kind: SectorTemplateKind::Mbr,
        template_label: SectorTemplateKind::Mbr.display_label().to_string(),
        start_sector,
        byte_offset,
        summary,
        fields,
    }
}

fn parse_ebr_chain_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let total_sectors = dev.logical_size() / sec_size;
    let mut fields = Vec::new();
    let mut ext_base_opt: Option<(u64, u64)> = None;

    if start_sector == 0 {
        let mut mbr = vec![0u8; 512];
        dev.read_exact_at(0, &mut mbr)?;
        for i in 0..4 {
            let e = &mbr[446 + i * 16..462 + i * 16];
            let ptype = e[4];
            let lba = u32_le(&e[8..12]) as u64;
            let cnt = u32_le(&e[12..16]) as u64;
            if (ptype == 0x05 || ptype == 0x0F) && lba > 0 {
                ext_base_opt = Some((lba, cnt));
                push_field(
                    &mut fields,
                    446 + i * 16,
                    e,
                    format!("MBR 表项 #{} (扩展分区总入口)", i + 1),
                    format!(
                        "{} | 扩展分区基址 LBA #{lba} (0x{:X}) | 总扇区 {cnt} ({})",
                        mbr_type_desc(ptype),
                        lba * sec_size,
                        human_size(cnt * sec_size)
                    ),
                );
                break;
            }
        }
    } else {
        ext_base_opt = Some((start_sector, total_sectors.saturating_sub(start_sector)));
    }

    let Some((ext_base, _)) = ext_base_opt else {
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::EbrChain,
            template_label: SectorTemplateKind::EbrChain.display_label().to_string(),
            start_sector,
            byte_offset: start_sector.saturating_mul(sec_size),
            summary: "扇区 #0 MBR 中未发现扩展分区表项 (0x05 / 0x0F)。".to_string(),
            fields,
        });
    };

    let mut cur_ebr = ext_base;
    let mut visited = HashSet::new();
    let mut logical_count = 0usize;
    let mut buf = vec![0u8; 512];

    for hop in 1..=32usize {
        if cur_ebr >= total_sectors || !visited.insert(cur_ebr) {
            break;
        }
        if dev.read_exact_at(cur_ebr.saturating_mul(sec_size), &mut buf).is_err() {
            break;
        }
        let sig_ok = buf[510] == 0x55 && buf[511] == 0xAA;
        let e1 = &buf[446..462];
        let e2 = &buf[462..478];
        let ptype1 = e1[4];
        let rel1 = u32_le(&e1[8..12]) as u64;
        let cnt1 = u32_le(&e1[12..16]) as u64;

        if ptype1 != 0 && cnt1 > 0 {
            logical_count += 1;
            let abs_lba = cur_ebr.saturating_add(rel1);
            push_field(
                &mut fields,
                446,
                e1,
                format!("EBR #{hop} (LBA #{cur_ebr}) 表项1 · 逻辑分区 #{logical_count}"),
                format!(
                    "{} | 相对当前 EBR +{rel1} => 物理 LBA #{abs_lba} (0x{:X}) | 扇区数 {cnt1} ({}) | 签名 {}",
                    mbr_type_desc(ptype1),
                    abs_lba * sec_size,
                    human_size(cnt1 * sec_size),
                    if sig_ok { "55 AA" } else { "异常" }
                ),
            );
        } else {
            push_field(
                &mut fields,
                446,
                e1,
                format!("EBR #{hop} (LBA #{cur_ebr}) 表项1"),
                format!("空表项 | 签名 {}", if sig_ok { "55 AA" } else { "异常" }),
            );
        }

        let ptype2 = e2[4];
        let rel2 = u32_le(&e2[8..12]) as u64;
        if (ptype2 == 0x05 || ptype2 == 0x0F) && rel2 > 0 {
            let next_ebr = ext_base.saturating_add(rel2);
            push_field(
                &mut fields,
                462,
                e2,
                format!("EBR #{hop} (LBA #{cur_ebr}) 表项2 · 下一级指针"),
                format!(
                    "相对扩展基址 #{ext_base} +{rel2} => 下一 EBR LBA #{next_ebr} (0x{:X})",
                    next_ebr * sec_size
                ),
            );
            cur_ebr = next_ebr;
        } else {
            push_field(
                &mut fields,
                462,
                e2,
                format!("EBR #{hop} (LBA #{cur_ebr}) 表项2 · 链尾结束"),
                "全零（扩展分区链表终止）",
            );
            break;
        }
    }

    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::EbrChain,
        template_label: SectorTemplateKind::EbrChain.display_label().to_string(),
        start_sector: ext_base,
        byte_offset: ext_base.saturating_mul(sec_size),
        summary: format!(
            "扩展分区基址 LBA #{ext_base} · 遍历 {} 级 EBR · 解析出 {logical_count} 个逻辑分区",
            visited.len()
        ),
        fields,
    })
}

fn parse_gpt_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let mut target_lba = start_sector;
    let mut hdr = vec![0u8; 512];
    dev.read_exact_at(target_lba.saturating_mul(sec_size), &mut hdr)?;
    if &hdr[0..8] != b"EFI PART" && target_lba == 0 && dev.logical_size() >= sec_size * 2 {
        let mut lba1 = vec![0u8; 512];
        if dev.read_exact_at(sec_size, &mut lba1).is_ok() && &lba1[0..8] == b"EFI PART" {
            hdr = lba1;
            target_lba = 1;
        }
    }

    let mut fields = Vec::new();
    let sig_ok = &hdr[0..8] == b"EFI PART";
    push_field(
        &mut fields,
        0,
        &hdr[0..8],
        "GPT 签名",
        if sig_ok {
            "\"EFI PART\" (有效)"
        } else {
            "未检测到 \"EFI PART\" 签名"
        },
    );
    if !sig_ok {
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::Gpt,
            template_label: SectorTemplateKind::Gpt.display_label().to_string(),
            start_sector: target_lba,
            byte_offset: target_lba.saturating_mul(sec_size),
            summary: format!("扇区 #{target_lba} 未发现有效 GPT 分区表头 (EFI PART)。"),
            fields,
        });
    }

    let rev = u32_le(&hdr[8..12]);
    let hdr_size = u32_le(&hdr[12..16]);
    let hdr_crc = u32_le(&hdr[16..20]);
    let my_lba = u64_le(&hdr[24..32]);
    let alt_lba = u64_le(&hdr[32..40]);
    let first_usable = u64_le(&hdr[40..48]);
    let last_usable = u64_le(&hdr[48..56]);
    let disk_guid = format_guid_le(&hdr[56..72]);
    let part_entry_lba = u64_le(&hdr[72..80]);
    let num_entries = u32_le(&hdr[80..84]);
    let entry_size = u32_le(&hdr[84..88]);
    let entries_crc = u32_le(&hdr[88..92]);

    push_field(&mut fields, 8, &hdr[8..12], "GPT 修订版本", format!("0x{rev:08X}"));
    push_field(&mut fields, 12, &hdr[12..16], "头大小 (HeaderSize)", format!("{hdr_size} B"));
    push_field(&mut fields, 16, &hdr[16..20], "头 CRC32", format!("0x{hdr_crc:08X}"));
    push_field(&mut fields, 24, &hdr[24..32], "当前头 LBA (MyLBA)", format!("#{my_lba}"));
    push_field(&mut fields, 32, &hdr[32..40], "备份头 LBA (AlternateLBA)", format!("#{alt_lba}"));
    push_field(
        &mut fields,
        40,
        &hdr[40..56],
        "可用 LBA 范围",
        format!("#{first_usable} .. #{last_usable}"),
    );
    push_field(&mut fields, 56, &hdr[56..72], "磁盘 GUID", disk_guid);
    push_field(
        &mut fields,
        72,
        &hdr[72..80],
        "分区表数组起始 LBA",
        format!("#{part_entry_lba} (0x{:X})", part_entry_lba.saturating_mul(sec_size)),
    );
    push_field(
        &mut fields,
        80,
        &hdr[80..88],
        "分区表项数 / 每项字节",
        format!("{num_entries} 项 × {entry_size} B (数组 CRC32 0x{entries_crc:08X})"),
    );

    let mut valid_parts = 0usize;
    let capped_entries = (num_entries as usize).min(128);
    let esz = entry_size as usize;
    if (128..=512).contains(&esz) && capped_entries > 0 {
        let arr_off = part_entry_lba.saturating_mul(sec_size);
        let arr_len = capped_entries.saturating_mul(esz);
        if arr_off < dev.logical_size() {
            let mut arr = vec![0u8; arr_len.min((dev.logical_size() - arr_off) as usize)];
            if dev.read_at(arr_off, &mut arr).is_ok() {
                for i in 0..(arr.len() / esz) {
                    let e = &arr[i * esz..(i + 1) * esz];
                    if e[0..16].iter().all(|&b| b == 0) {
                        continue;
                    }
                    valid_parts += 1;
                    let tguid = format_guid_le(&e[0..16]);
                    let uguid = format_guid_le(&e[16..32]);
                    let flba = u64_le(&e[32..40]);
                    let llba = u64_le(&e[40..48]);
                    let cnt = llba.saturating_sub(flba).saturating_add(1);
                    let name_u16: Vec<u16> = e[56..128.min(esz)]
                        .chunks_exact(2)
                        .map(|c| u16_le(c))
                        .take_while(|&u| u != 0)
                        .collect();
                    let pname = String::from_utf16_lossy(&name_u16);
                    push_field(
                        &mut fields,
                        i * esz,
                        &e[0..16],
                        format!("GPT 分区 #{valid_parts} · {}", gpt_type_name(&tguid)),
                        format!(
                            "LBA #{flba}..#{llba} ({cnt} 扇区 / {}) | 名称: '{}' | 分区GUID: {uguid}",
                            human_size(cnt.saturating_mul(sec_size)),
                            if pname.is_empty() { "-" } else { pname.as_str() }
                        ),
                    );
                }
            }
        }
    }

    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::Gpt,
        template_label: SectorTemplateKind::Gpt.display_label().to_string(),
        start_sector: target_lba,
        byte_offset: target_lba.saturating_mul(sec_size),
        summary: format!(
            "GPT 头位于 LBA #{target_lba} (备份头 #{alt_lba}) · 有效分区 {valid_parts} 个"
        ),
        fields,
    })
}

fn parse_fat_bpb_template(sec: &[u8], start_sector: u64, byte_offset: u64) -> ParsedSectorTemplate {
    let mut fields = Vec::new();
    let oem = String::from_utf8_lossy(&sec[3..11]).trim().to_string();
    let bps = u16_le(&sec[11..13]) as u64;
    let spc = sec[13] as u64;
    let reserved = u16_le(&sec[14..16]) as u64;
    let num_fats = sec[16] as u64;
    let root_entries = u16_le(&sec[17..19]) as u64;
    let tot16 = u16_le(&sec[19..21]) as u64;
    let media = sec[21];
    let spf16 = u16_le(&sec[22..24]) as u64;
    let spt = u16_le(&sec[24..26]);
    let heads = u16_le(&sec[26..28]);
    let hidden = u32_le(&sec[28..32]) as u64;
    let tot32 = u32_le(&sec[32..36]) as u64;

    let is_fat32 = spf16 == 0 && root_entries == 0;
    let spf = if is_fat32 { u32_le(&sec[36..40]) as u64 } else { spf16 };
    let total_sec = if tot16 != 0 { tot16 } else { tot32 };

    push_field(&mut fields, 0, &sec[0..3], "跳转指令 (JMP)", fmt_hex_bytes(&sec[0..3]));
    push_field(&mut fields, 3, &sec[3..11], "OEM 标识", oem);
    push_field(&mut fields, 11, &sec[11..13], "每扇区字节数 (BytesPerSector)", format!("{bps} B"));
    push_field(&mut fields, 13, &sec[13..14], "每簇扇区数 (SectorsPerCluster)", format!("{spc} ({} B/簇)", spc * bps));
    push_field(&mut fields, 14, &sec[14..16], "保留扇区数 (ReservedSectors)", format!("{reserved}"));
    push_field(&mut fields, 16, &sec[16..17], "FAT 表数量 (NumFATs)", format!("{num_fats}"));
    push_field(&mut fields, 17, &sec[17..19], "根目录最大项数 (RootEntryCount)", format!("{root_entries}"));
    push_field(&mut fields, 21, &sec[21..22], "介质描述符 (Media)", format!("0x{media:02X}"));
    push_field(
        &mut fields,
        if is_fat32 { 36 } else { 22 },
        if is_fat32 { &sec[36..40] } else { &sec[22..24] },
        "单 FAT 表扇区数 (SectorsPerFAT)",
        format!("{spf}"),
    );
    push_field(&mut fields, 24, &sec[24..28], "几何参数 (SPT / Heads)", format!("{spt} 扇区/道 · {heads} 磁头"));
    push_field(&mut fields, 28, &sec[28..32], "隐藏扇区数 (HiddenSectors)", format!("{hidden} (物理起点参照)"));
    push_field(
        &mut fields,
        if tot16 != 0 { 19 } else { 32 },
        if tot16 != 0 { &sec[19..21] } else { &sec[32..36] },
        "分区总扇区数 (TotalSectors)",
        format!("{total_sec} ({})", human_size(total_sec.saturating_mul(bps.max(512)))),
    );

    let mut fs_kind_str = if is_fat32 { "FAT32" } else { "FAT16/12" }.to_string();
    let mut root_cluster = 2u64;
    if is_fat32 {
        root_cluster = u32_le(&sec[44..48]) as u64;
        let fsinfo = u16_le(&sec[48..50]);
        let backup_dbr = u16_le(&sec[50..52]);
        let serial = u32_le(&sec[67..71]);
        let label = String::from_utf8_lossy(&sec[71..82]).trim().to_string();
        let fstype = String::from_utf8_lossy(&sec[82..90]).trim().to_string();
        if !fstype.is_empty() {
            fs_kind_str = fstype;
        }
        push_field(&mut fields, 44, &sec[44..48], "根目录首簇号 (RootCluster)", format!("#{root_cluster}"));
        push_field(&mut fields, 48, &sec[48..50], "FSInfo 扇区 (相对)", format!("逻辑 #{fsinfo} / 物理 #{}", start_sector + fsinfo as u64));
        push_field(&mut fields, 50, &sec[50..52], "备份 DBR 扇区 (相对)", format!("逻辑 #{backup_dbr} / 物理 #{}", start_sector + backup_dbr as u64));
        push_field(&mut fields, 67, &sec[67..71], "卷序列号 (VolumeSerial)", format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF));
        push_field(&mut fields, 71, &sec[71..82], "卷标 / 类型标识", format!("'{label}' · {fs_kind_str}"));
    } else {
        let serial = u32_le(&sec[39..43]);
        let label = String::from_utf8_lossy(&sec[43..54]).trim().to_string();
        let fstype = String::from_utf8_lossy(&sec[54..62]).trim().to_string();
        if !fstype.is_empty() {
            fs_kind_str = fstype;
        }
        push_field(&mut fields, 39, &sec[39..43], "卷序列号 (VolumeSerial)", format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF));
        push_field(&mut fields, 43, &sec[43..54], "卷标 / 类型标识", format!("'{label}' · {fs_kind_str}"));
    }

    // Exact FAT1 / FAT2 / FDT / Cluster 2 math (matching Lab 5)
    let bps_eff = bps.max(512);
    let fat1_log = reserved;
    let fat1_phys = start_sector.saturating_add(fat1_log);
    let fat2_log = reserved.saturating_add(spf);
    let fat2_phys = start_sector.saturating_add(fat2_log);
    let root_dir_sectors = if bps_eff > 0 {
        (root_entries * 32 + bps_eff - 1) / bps_eff
    } else {
        0
    };
    let fdt_log = reserved.saturating_add(num_fats.saturating_mul(spf));
    let fdt_phys = start_sector.saturating_add(fdt_log);
    let data_log = fdt_log.saturating_add(root_dir_sectors);
    let data_phys = start_sector.saturating_add(data_log);
    let root_fdt_phys = if is_fat32 && root_cluster >= 2 {
        data_phys.saturating_add((root_cluster - 2).saturating_mul(spc))
    } else {
        fdt_phys
    };

    push_field(
        &mut fields,
        0,
        &[],
        "推算 · FAT1 位置",
        format!("逻辑 #{fat1_log} | 物理 LBA #{fat1_phys} (0x{:X})", fat1_phys * bps_eff),
    );
    if num_fats >= 2 {
        push_field(
            &mut fields,
            0,
            &[],
            "推算 · FAT2 位置",
            format!("逻辑 #{fat2_log} | 物理 LBA #{fat2_phys} (0x{:X})", fat2_phys * bps_eff),
        );
    }
    push_field(
        &mut fields,
        0,
        &[],
        "推算 · 根目录 FDT 位置",
        format!("逻辑 #{} | 物理 LBA #{root_fdt_phys} (0x{:X})", root_fdt_phys.saturating_sub(start_sector), root_fdt_phys * bps_eff),
    );
    push_field(
        &mut fields,
        0,
        &[],
        "推算 · 数据区首簇 (#2)",
        format!("逻辑 #{data_log} | 物理 LBA #{data_phys} (0x{:X})", data_phys * bps_eff),
    );
    let sig_ok = sec[510] == 0x55 && sec[511] == 0xAA;
    push_field(&mut fields, 510, &sec[510..512], "结束签名 (0x1FE)", if sig_ok { "55 AA (有效)" } else { "异常" });

    ParsedSectorTemplate {
        template_kind: SectorTemplateKind::FatBpb,
        template_label: SectorTemplateKind::FatBpb.display_label().to_string(),
        start_sector,
        byte_offset,
        summary: format!(
            "{fs_kind_str} DBR @ LBA #{start_sector} · FAT1 #{fat1_phys} · FDT #{root_fdt_phys} · {spc} 扇区/簇"
        ),
        fields,
    }
}

fn parse_ntfs_bpb_template(sec: &[u8], start_sector: u64, byte_offset: u64) -> ParsedSectorTemplate {
    let mut fields = Vec::new();
    let oem = String::from_utf8_lossy(&sec[3..11]).to_string();
    let bps = u16_le(&sec[11..13]) as u64;
    let spc = sec[13] as u64;
    let media = sec[21];
    let spt = u16_le(&sec[24..26]);
    let heads = u16_le(&sec[26..28]);
    let hidden = u32_le(&sec[28..32]) as u64;
    let total_sec = u64_le(&sec[40..48]);
    let mft_lcn = u64_le(&sec[48..56]);
    let mftmirr_lcn = u64_le(&sec[56..64]);
    let record_size = |encoded| {
        crate::sector_probe::ntfs_record_bytes(encoded, (spc * bps) as u32)
            .map(|n| format!("{n} B"))
            .unwrap_or_else(|| "无效或不支持".to_string())
    };
    let mft_rec_bytes = record_size(sec[64] as i8);
    let idx_rec_bytes = record_size(sec[68] as i8);
    let serial64 = u64_le(&sec[72..80]);

    let bps_eff = bps.max(512);
    let mft_phys = start_sector.saturating_add(mft_lcn.saturating_mul(spc));
    let mirr_phys = start_sector.saturating_add(mftmirr_lcn.saturating_mul(spc));

    push_field(&mut fields, 0, &sec[0..3], "跳转指令 (JMP)", fmt_hex_bytes(&sec[0..3]));
    push_field(&mut fields, 3, &sec[3..11], "OEM 标识", format!("'{oem}'"));
    push_field(&mut fields, 11, &sec[11..13], "每扇区字节数 (BytesPerSector)", format!("{bps} B"));
    push_field(&mut fields, 13, &sec[13..14], "每簇扇区数 (SectorsPerCluster)", format!("{spc} ({} B/簇)", spc * bps_eff));
    push_field(&mut fields, 21, &sec[21..22], "介质描述符", format!("0x{media:02X}"));
    push_field(&mut fields, 24, &sec[24..28], "几何参数 (SPT / Heads)", format!("{spt} / {heads}"));
    push_field(&mut fields, 28, &sec[28..32], "隐藏扇区数 (HiddenSectors)", format!("{hidden}"));
    push_field(
        &mut fields,
        40,
        &sec[40..48],
        "卷总扇区数 (TotalSectors)",
        format!("{total_sec} ({}) · 备份 DBR #{}", human_size(total_sec.saturating_mul(bps_eff)), start_sector.saturating_add(total_sec)),
    );
    push_field(
        &mut fields,
        48,
        &sec[48..56],
        "$MFT 起始簇 / 物理扇区",
        format!("LCN #{mft_lcn} => 物理 LBA #{mft_phys} (0x{:X})", mft_phys.saturating_mul(bps_eff)),
    );
    push_field(
        &mut fields,
        56,
        &sec[56..64],
        "$MFTMirr 起始簇 / 物理扇区",
        format!("LCN #{mftmirr_lcn} => 物理 LBA #{mirr_phys} (0x{:X})", mirr_phys.saturating_mul(bps_eff)),
    );
    push_field(&mut fields, 64, &sec[64..65], "MFT 记录大小", format!("{mft_rec_bytes} (原始 0x{:02X})", sec[64]));
    push_field(&mut fields, 68, &sec[68..69], "索引缓冲区大小", format!("{idx_rec_bytes} (原始 0x{:02X})", sec[68]));
    push_field(&mut fields, 72, &sec[72..80], "卷序列号 (64-bit)", format!("0x{serial64:016X}"));
    let sig_ok = sec[510] == 0x55 && sec[511] == 0xAA;
    push_field(&mut fields, 510, &sec[510..512], "结束签名 (0x1FE)", if sig_ok { "55 AA (有效)" } else { "异常" });

    ParsedSectorTemplate {
        template_kind: SectorTemplateKind::NtfsBpb,
        template_label: SectorTemplateKind::NtfsBpb.display_label().to_string(),
        start_sector,
        byte_offset,
        summary: format!(
            "NTFS DBR @ LBA #{start_sector} · $MFT LBA #{mft_phys} · 每簇 {} B · MFT {mft_rec_bytes}",
            spc * bps_eff
        ),
        fields,
    }
}

fn fmt_fat_dos_datetime(date_raw: u16, time_raw: u16) -> String {
    if date_raw == 0 {
        return "-".to_string();
    }
    let year = 1980 + ((date_raw >> 9) & 0x7F);
    let month = (date_raw >> 5) & 0x0F;
    let day = date_raw & 0x1F;
    let hour = (time_raw >> 11) & 0x1F;
    let min = (time_raw >> 5) & 0x3F;
    let sec = (time_raw & 0x1F) * 2;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

fn decode_lfn_chunk(entry: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(13);
    for off in [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
        let code = u16_le(&entry[off..off + 2]);
        if code == 0x0000 || code == 0xFFFF {
            break;
        }
        u16s.push(code);
    }
    String::from_utf16_lossy(&u16s)
}

fn parse_fat_dir_template(sec: &[u8], start_sector: u64, byte_offset: u64) -> ParsedSectorTemplate {
    let mut fields = Vec::new();
    let mut lfn_parts: Vec<String> = Vec::new();
    let mut count_sfn = 0usize;
    let mut count_del = 0usize;

    for idx in 0..16usize {
        let off = idx * 32;
        let e = &sec[off..off + 32];
        if e[0] == 0x00 {
            push_field(&mut fields, off, &e[0..1], format!("目录项 #{idx} (0x00)"), "目录表结束标记");
            break;
        }
        let is_del = e[0] == 0xE5;
        let attr = e[11];
        if attr == 0x0F {
            let frag = decode_lfn_chunk(e);
            let seq = e[0];
            lfn_parts.push(frag.clone());
            push_field(
                &mut fields,
                off,
                &e[0..12],
                format!("目录项 #{idx} · 长文件名 LFN (序 0x{seq:02X})"),
                format!("{}片段: \"{frag}\" | 校验和 0x{:02X}", if is_del { "[已删除 0xE5] " } else { "" }, e[13]),
            );
            continue;
        }

        count_sfn += 1;
        if is_del {
            count_del += 1;
        }
        let raw_name = &e[0..8];
        let raw_ext = &e[8..11];
        let base: String = raw_name
            .iter()
            .enumerate()
            .map(|(i, &b)| if i == 0 && b == 0xE5 { '?' } else { b as char })
            .collect::<String>()
            .trim_end()
            .to_string();
        let ext_s: String = raw_ext.iter().map(|&b| b as char).collect::<String>().trim_end().to_string();
        let sfn = if ext_s.is_empty() { base } else { format!("{base}.{ext_s}") };
        let lfn_joined = if !lfn_parts.is_empty() {
            lfn_parts.reverse();
            let s = lfn_parts.concat();
            lfn_parts.clear();
            Some(s)
        } else {
            None
        };

        let mut flags = String::new();
        if attr & 0x01 != 0 { flags.push('R'); }
        if attr & 0x02 != 0 { flags.push('H'); }
        if attr & 0x04 != 0 { flags.push('S'); }
        if attr & 0x08 != 0 { flags.push('V'); }
        if attr & 0x10 != 0 { flags.push('D'); }
        if attr & 0x20 != 0 { flags.push('A'); }
        if flags.is_empty() { flags.push('-'); }

        let c_time = fmt_fat_dos_datetime(u16_le(&e[16..18]), u16_le(&e[14..16]));
        let m_time = fmt_fat_dos_datetime(u16_le(&e[24..26]), u16_le(&e[22..24]));
        let clus_hi = u16_le(&e[20..22]) as u32;
        let clus_lo = u16_le(&e[26..28]) as u32;
        let first_clus = (clus_hi << 16) | clus_lo;
        let size = u32_le(&e[28..32]);

        let lfn_note = lfn_joined
            .map(|l| format!(" (LFN: \"{l}\")"))
            .unwrap_or_default();
        push_field(
            &mut fields,
            off,
            e,
            format!(
                "目录项 #{idx} · {}{sfn}{lfn_note}",
                if is_del { "[已删 0xE5] " } else { "" }
            ),
            format!(
                "属性 [{flags}] (0x{attr:02X}) | 首簇 #{first_clus} | 大小 {size} B | 改 {m_time} | 建 {c_time}"
            ),
        );
    }

    ParsedSectorTemplate {
        template_kind: SectorTemplateKind::FatDir,
        template_label: SectorTemplateKind::FatDir.display_label().to_string(),
        start_sector,
        byte_offset,
        summary: format!(
            "FAT 目录扇区 @ LBA #{start_sector} · 解析 {count_sfn} 条短文件名项（含 {count_del} 条 0xE5 已删除项）"
        ),
        fields,
    }
}

fn ntfs_attr_type_name(t: u32) -> &'static str {
    match t {
        0x10 => "$STANDARD_INFORMATION",
        0x20 => "$ATTRIBUTE_LIST",
        0x30 => "$FILE_NAME",
        0x40 => "$OBJECT_ID",
        0x50 => "$SECURITY_DESCRIPTOR",
        0x60 => "$VOLUME_NAME",
        0x70 => "$VOLUME_INFORMATION",
        0x80 => "$DATA",
        0x90 => "$INDEX_ROOT",
        0xA0 => "$INDEX_ALLOCATION",
        0xB0 => "$BITMAP",
        0xC0 => "$REPARSE_POINT",
        _ => "其他属性",
    }
}

fn parse_mft_record_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let byte_offset = start_sector.saturating_mul(sec_size);
    let mut rec = vec![0u8; 1024.min(dev.logical_size().saturating_sub(byte_offset) as usize)];
    let n = dev.read_at(byte_offset, &mut rec)?;
    rec.truncate(n);

    let mut fields = Vec::new();
    if rec.len() < 48 {
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::MftRecord,
            template_label: SectorTemplateKind::MftRecord.display_label().to_string(),
            start_sector,
            byte_offset,
            summary: "剩余字节不足 48 B，无法解析 MFT 记录头。".to_string(),
            fields,
        });
    }

    let sig = String::from_utf8_lossy(&rec[0..4]).to_string();
    let is_valid = sig == "FILE" || sig == "BAAD";
    push_field(
        &mut fields,
        0,
        &rec[0..4],
        "MFT 记录签名",
        if is_valid { format!("\"{sig}\"") } else { format!("非 FILE 签名 ({sig})") },
    );
    if !is_valid {
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::MftRecord,
            template_label: SectorTemplateKind::MftRecord.display_label().to_string(),
            start_sector,
            byte_offset,
            summary: format!("扇区 #{start_sector} 不是标准 NTFS MFT FILE 记录。"),
            fields,
        });
    }

    let usa_off = u16_le(&rec[4..6]) as usize;
    let usa_cnt = u16_le(&rec[6..8]) as usize;
    let lsn = u64_le(&rec[8..16]);
    let seq_num = u16_le(&rec[16..18]);
    let link_cnt = u16_le(&rec[18..20]);
    let first_attr = u16_le(&rec[20..22]) as usize;
    let flags = u16_le(&rec[22..24]);
    let used_sz = u32_le(&rec[24..28]);
    let alloc_sz = u32_le(&rec[28..32]);
    let base_ref = u64_le(&rec[32..40]) & 0x0000_FFFF_FFFF_FFFF;

    // Apply in-memory USA fixup safely before walking attributes
    if usa_off >= 42 && usa_cnt >= 2 && usa_off + usa_cnt * 2 <= rec.len() {
        let usn = u16_le(&rec[usa_off..usa_off + 2]);
        for s in 1..usa_cnt {
            let end_pos = s * 512;
            if end_pos <= rec.len() && u16_le(&rec[end_pos - 2..end_pos]) == usn {
                let fix = &rec[usa_off + s * 2..usa_off + s * 2 + 2].to_vec();
                rec[end_pos - 2..end_pos].copy_from_slice(fix);
            }
        }
    }

    let in_use = (flags & 0x0001) != 0;
    let is_dir = (flags & 0x0002) != 0;
    push_field(&mut fields, 4, &rec[4..8], "更新序列数组 (USA)", format!("偏移 0x{usa_off:X} · {usa_cnt} 项"));
    push_field(&mut fields, 8, &rec[8..16], "$LogFile LSN", format!("{lsn}"));
    push_field(&mut fields, 16, &rec[16..20], "序列号 / 硬链接数", format!("Seq={seq_num} · Links={link_cnt}"));
    push_field(&mut fields, 20, &rec[20..22], "首属性偏移", format!("0x{first_attr:02X}"));
    push_field(
        &mut fields,
        22,
        &rec[22..24],
        "记录标志 (Flags)",
        format!(
            "0x{flags:04X} ({} · {})",
            if in_use { "在用 InUse" } else { "已删除 Deleted" },
            if is_dir { "目录 Directory" } else { "文件 File" }
        ),
    );
    push_field(&mut fields, 24, &rec[24..32], "已用 / 分配大小", format!("{used_sz} B / {alloc_sz} B · Base MFT #{base_ref}"));

    let mut pos = first_attr;
    let limit = (used_sz as usize).min(rec.len());
    let mut attr_count = 0usize;
    let mut detected_name = String::new();

    while pos + 16 <= limit {
        let atype = u32_le(&rec[pos..pos + 4]);
        if atype == 0xFFFF_FFFF {
            break;
        }
        let alen = u32_le(&rec[pos + 4..pos + 8]) as usize;
        if alen < 16 || pos + alen > rec.len() {
            break;
        }
        attr_count += 1;
        let non_res = rec[pos + 8] != 0;
        let name_len = rec[pos + 9] as usize;
        let name_off = u16_le(&rec[pos + 10..pos + 12]) as usize;
        let attr_name = if name_len > 0 && pos + name_off + name_len * 2 <= pos + alen {
            let u16s: Vec<u16> = rec[pos + name_off..pos + name_off + name_len * 2]
                .chunks_exact(2)
                .map(u16_le)
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            String::new()
        };

        let mut detail = if non_res && alen >= 56 {
            let real_sz = u64_le(&rec[pos + 48..pos + 56]);
            let run_off = u16_le(&rec[pos + 32..pos + 34]) as usize;
            format!("非常驻 (Non-Resident) | 实际大小 {real_sz} B | DataRuns @ +0x{run_off:X}")
        } else if !non_res && alen >= 24 {
            let val_len = u32_le(&rec[pos + 16..pos + 20]) as usize;
            let val_off = u16_le(&rec[pos + 20..pos + 22]) as usize;
            let body = if pos + val_off + val_len <= pos + alen {
                &rec[pos + val_off..pos + val_off + val_len]
            } else {
                &[]
            };
            match atype {
                0x10 if body.len() >= 36 => {
                    let c = ntfs_ticks_to_utc(u64_le(&body[0..8]));
                    let m = ntfs_ticks_to_utc(u64_le(&body[8..16]));
                    let e = ntfs_ticks_to_utc(u64_le(&body[16..24]));
                    let a = ntfs_ticks_to_utc(u64_le(&body[24..32]));
                    let dos = u32_le(&body[32..36]);
                    format!("常驻 | C={c} | M={m} | E={e} | A={a} | DOS=0x{dos:X}")
                }
                0x30 if body.len() >= 66 => {
                    let parent_mft = u64_le(&body[0..8]) & 0x0000_FFFF_FFFF_FFFF;
                    let fn_len = body[64] as usize;
                    let ns = body[65];
                    let fname = if 66 + fn_len * 2 <= body.len() {
                        let u16s: Vec<u16> = body[66..66 + fn_len * 2]
                            .chunks_exact(2)
                            .map(u16_le)
                            .collect();
                        String::from_utf16_lossy(&u16s)
                    } else {
                        String::new()
                    };
                    if detected_name.is_empty() || ns != 2 {
                        detected_name = fname.clone();
                    }
                    let c = ntfs_ticks_to_utc(u64_le(&body[8..16]));
                    let m = ntfs_ticks_to_utc(u64_le(&body[16..24]));
                    format!("常驻 | 文件名=\"{fname}\" (父 MFT #{parent_mft}, ns={ns}) | C={c} | M={m}")
                }
                _ => format!("常驻 (Resident) | 值长 {val_len} B"),
            }
        } else {
            format!("长度 {alen} B")
        };

        if !attr_name.is_empty() {
            detail = format!("流名 \":{attr_name}\" | {detail}");
        }
        push_field(
            &mut fields,
            pos,
            &rec[pos..pos + 16.min(alen)],
            format!("属性 0x{atype:02X} {}", ntfs_attr_type_name(atype)),
            detail,
        );
        pos += alen;
    }

    let summary = format!(
        "NTFS MFT 记录 @ LBA #{start_sector} · {} · {} · {} 个属性{}",
        if in_use { "在用" } else { "已删除" },
        if is_dir { "目录" } else { "文件" },
        attr_count,
        if detected_name.is_empty() {
            String::new()
        } else {
            format!(" · \"{detected_name}\"")
        }
    );
    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::MftRecord,
        template_label: SectorTemplateKind::MftRecord.display_label().to_string(),
        start_sector,
        byte_offset,
        summary,
        fields,
    })
}

/// Parses sector(s) starting at `start_sector` using the requested binary forensic template.
pub fn parse_sector_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
    kind: SectorTemplateKind,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let total_sectors = dev.logical_size() / sec_size;
    if start_sector >= total_sectors {
        return Err(format!(
            "起始扇区 #{start_sector} 超出镜像范围（共 {total_sectors} 个扇区）。"
        ));
    }

    let byte_offset = start_sector.saturating_mul(sec_size);
    let mut sec = vec![0u8; 512];
    dev.read_exact_at(byte_offset, &mut sec)?;

    let effective = match kind {
        SectorTemplateKind::Auto => detect_auto_template(dev, start_sector, &sec),
        other => other,
    };

    match effective {
        SectorTemplateKind::Auto | SectorTemplateKind::Mbr => {
            Ok(parse_mbr_template(&sec, start_sector, byte_offset))
        }
        SectorTemplateKind::EbrChain => parse_ebr_chain_template(dev, start_sector),
        SectorTemplateKind::Gpt => parse_gpt_template(dev, start_sector),
        SectorTemplateKind::FatBpb => Ok(parse_fat_bpb_template(&sec, start_sector, byte_offset)),
        SectorTemplateKind::NtfsBpb => Ok(parse_ntfs_bpb_template(&sec, start_sector, byte_offset)),
        SectorTemplateKind::FatDir => Ok(parse_fat_dir_template(&sec, start_sector, byte_offset)),
        SectorTemplateKind::MftRecord => parse_mft_record_template(dev, start_sector),
        SectorTemplateKind::Ext4Superblock => parse_ext4_superblock_template(dev, start_sector),
        SectorTemplateKind::Lvm2Pv => parse_lvm2_pv_template(dev, start_sector),
        SectorTemplateKind::Esp32Pt => parse_esp32_pt_template(dev, start_sector),
    }
}

fn parse_ext4_superblock_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let base_off = start_sector.saturating_mul(sec_size);
    let mut buf = vec![0u8; 2048.min(dev.logical_size().saturating_sub(base_off) as usize)];
    let n = dev.read_at(base_off, &mut buf)?;
    buf.truncate(n);

    // Support both direct superblock sector (part_start + 2 -> +0x38 == 0xEF53)
    // and partition boot sector (part_start -> +1024 + 0x38 == 0xEF53)
    let (sb_off, sb): (u64, &[u8]) = if buf.len() >= 1024 && u16_le(&buf[0x38..0x3A]) == 0xEF53 {
        (base_off, &buf[..1024])
    } else if buf.len() >= 2048 && u16_le(&buf[1024 + 0x38..1024 + 0x3A]) == 0xEF53 {
        (base_off + 1024, &buf[1024..2048])
    } else {
        let mut fields = Vec::new();
        if buf.len() >= 0x3A {
            fields.push(TemplateField {
                offset_hex: "0x38".to_string(),
                size_bytes: 2,
                name: "EXT4 魔数 (s_magic)".to_string(),
                raw_hex: format!("{:02X} {:02X}", buf[0x38], buf[0x39]),
                value: format!("无效（0x{:04X}，期望 0xEF53）", u16_le(&buf[0x38..0x3A])),
            });
        }
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::Ext4Superblock,
            template_label: SectorTemplateKind::Ext4Superblock.display_label().to_string(),
            start_sector,
            byte_offset: base_off,
            summary: format!("扇区 #{start_sector} (+0/+1024B) 未检测到有效 EXT4 超级块魔数 0xEF53。"),
            fields,
        });
    };

    let inodes_count = u32_le(&sb[0x00..0x04]);
    let blocks_lo = u32_le(&sb[0x04..0x08]) as u64;
    let incompat = u32_le(&sb[0x60..0x64]);
    let is_64 = (incompat & 0x0080) != 0;
    let blocks_hi = if is_64 && sb.len() >= 0x154 {
        u32_le(&sb[0x150..0x154]) as u64
    } else {
        0
    };
    let total_blocks = blocks_lo | (blocks_hi << 32);
    let log_bs = u32_le(&sb[0x18..0x1C]).min(10);
    let block_size = 1024u64 << log_bs;
    let bpg = u32_le(&sb[0x20..0x24]);
    let ipg = u32_le(&sb[0x28..0x2C]);
    let rev = u32_le(&sb[0x4C..0x50]);
    let inode_size = if rev >= 1 { u16_le(&sb[0x58..0x5A]) } else { 128 };
    let desc_size = if is_64 { u16_le(&sb[0xFE..0x100]).max(64) } else { 32 };
    let u = &sb[0x68..0x78];
    let uuid_str = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    );
    let vol_raw = &sb[0x78..0x88];
    let vol_end = vol_raw.iter().position(|&b| b == 0).unwrap_or(vol_raw.len());
    let vol_name = String::from_utf8_lossy(&vol_raw[..vol_end]).trim().to_string();
    let mnt_raw = &sb[0x88..0xC8];
    let mnt_end = mnt_raw.iter().position(|&b| b == 0).unwrap_or(mnt_raw.len());
    let last_mnt = String::from_utf8_lossy(&mnt_raw[..mnt_end]).trim().to_string();

    let fields = vec![
        TemplateField {
            offset_hex: "0x38".to_string(),
            size_bytes: 2,
            name: "s_magic".to_string(),
            raw_hex: format!("{:02X} {:02X}", sb[0x38], sb[0x39]),
            value: "0xEF53 (EXT2/3/4 有效)".to_string(),
        },
        TemplateField {
            offset_hex: "0x18".to_string(),
            size_bytes: 4,
            name: "块大小 (block_size)".to_string(),
            raw_hex: fmt_hex_bytes(&sb[0x18..0x1C]),
            value: format!("{block_size} B (s_log_block_size={log_bs})"),
        },
        TemplateField {
            offset_hex: "0x00".to_string(),
            size_bytes: 4,
            name: "总 Inode / 总块数".to_string(),
            raw_hex: fmt_hex_bytes(&sb[0x00..0x08]),
            value: format!(
                "inodes={inodes_count}, blocks={total_blocks} ({})",
                human_size(total_blocks.saturating_mul(block_size))
            ),
        },
        TemplateField {
            offset_hex: "0x20".to_string(),
            size_bytes: 12,
            name: "块组参数".to_string(),
            raw_hex: fmt_hex_bytes(&sb[0x20..0x2C]),
            value: format!("blocks_per_group={bpg}, inodes_per_group={ipg}, inode_size={inode_size}B, desc_size={desc_size}B"),
        },
        TemplateField {
            offset_hex: "0x60".to_string(),
            size_bytes: 4,
            name: "不兼容特性 (s_feature_incompat)".to_string(),
            raw_hex: fmt_hex_bytes(&sb[0x60..0x64]),
            value: format!("0x{incompat:08X} (64bit={is_64})"),
        },
        TemplateField {
            offset_hex: "0x68".to_string(),
            size_bytes: 16,
            name: "卷 UUID (s_uuid)".to_string(),
            raw_hex: fmt_hex_bytes(u),
            value: uuid_str.clone(),
        },
        TemplateField {
            offset_hex: "0x78".to_string(),
            size_bytes: 16,
            name: "卷标 / 最近挂载点".to_string(),
            raw_hex: fmt_hex_bytes(vol_raw),
            value: format!(
                "label='{}', last_mounted='{}'",
                if vol_name.is_empty() { "<无>" } else { &vol_name },
                if last_mnt.is_empty() { "<无>" } else { &last_mnt }
            ),
        },
    ];

    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::Ext4Superblock,
        template_label: SectorTemplateKind::Ext4Superblock.display_label().to_string(),
        start_sector,
        byte_offset: sb_off,
        summary: format!(
            "EXT4 超级块 @0x{sb_off:X}: block_size={block_size}B, total_blocks={total_blocks} ({}), uuid={uuid_str}",
            human_size(total_blocks.saturating_mul(block_size))
        ),
        fields,
    })
}

fn parse_lvm2_pv_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let byte_offset = start_sector.saturating_mul(sec_size);
    let pv_opt = crate::fs::lvm2::probe_lvm2_pv(dev, start_sector).or_else(|| {
        if start_sector > 0 {
            crate::fs::lvm2::probe_lvm2_pv(dev, start_sector - 1)
        } else {
            None
        }
    });
    let Some(pv) = pv_opt else {
        return Ok(ParsedSectorTemplate {
            template_kind: SectorTemplateKind::Lvm2Pv,
            template_label: SectorTemplateKind::Lvm2Pv.display_label().to_string(),
            start_sector,
            byte_offset,
            summary: format!("扇区 #{start_sector} 未检测到有效 LVM2 PV 标签 (LABELONE / LVM2 001)。"),
            fields: Vec::new(),
        });
    };

    let mut fields = vec![
        TemplateField {
            offset_hex: "0x00".to_string(),
            size_bytes: 8,
            name: "LVM2 标签签名".to_string(),
            raw_hex: "4C 41 42 45 4C 4F 4E 45".to_string(),
            value: "LABELONE / LVM2 001".to_string(),
        },
        TemplateField {
            offset_hex: "0x20".to_string(),
            size_bytes: 32,
            name: "PV UUID".to_string(),
            raw_hex: String::new(),
            value: pv.pv_uuid.clone(),
        },
        TemplateField {
            offset_hex: "0x48".to_string(),
            size_bytes: 16,
            name: "数据区与元数据区".to_string(),
            raw_hex: String::new(),
            value: format!(
                "pe_start={} B ({} sectors), mda_offset={} B, mda_size={} B",
                pv.pe_start_bytes,
                pv.pe_start_bytes / 512,
                pv.mda_offset_bytes,
                pv.mda_size_bytes
            ),
        },
    ];

    let mut summary = format!(
        "LVM2 PV (UUID={}) @LBA#{start_sector}, pe_start={} B",
        pv.pv_uuid, pv.pe_start_bytes
    );
    if let Ok(text) = crate::fs::lvm2::read_lvm2_vg_metadata_text(dev, &pv) {
        if let Ok(vg) = crate::fs::lvm2::parse_lvm2_vg_metadata(&pv, &text) {
            summary = format!(
                "LVM2 PV -> VG '{}' (extent_size={} sectors, {} 个 LV)",
                vg.vg_name,
                vg.extent_size_sectors,
                vg.logical_volumes.len()
            );
            for (idx, lv) in vg.logical_volumes.iter().enumerate() {
                fields.push(TemplateField {
                    offset_hex: format!("LV#{idx}"),
                    size_bytes: 0,
                    name: format!("逻辑卷 {}/{}", lv.vg_name, lv.lv_name),
                    raw_hex: String::new(),
                    value: format!(
                        "{} ({} 个物理段, 首个物理偏移 0x{:X})",
                        human_size(lv.total_bytes),
                        lv.runs.len(),
                        lv.runs.first().map(|r| r.disk_byte_start).unwrap_or(0)
                    ),
                });
            }
        }
    }

    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::Lvm2Pv,
        template_label: SectorTemplateKind::Lvm2Pv.display_label().to_string(),
        start_sector,
        byte_offset,
        summary,
        fields,
    })
}

fn parse_esp32_pt_template(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
) -> Result<ParsedSectorTemplate, String> {
    let sec_size = dev.sector_size().max(512) as u64;
    let byte_offset = start_sector.saturating_mul(sec_size);
    let mut raw = vec![0u8; 3072.min(dev.logical_size().saturating_sub(byte_offset) as usize)];
    let n = dev.read_at(byte_offset, &mut raw)?;
    raw.truncate(n);

    let mut fields = Vec::new();
    let mut entry_count = 0usize;
    let mut md5_marker = false;
    for idx in 0..16 {
        let off = idx * 32;
        if off + 32 > raw.len() {
            break;
        }
        let ent = &raw[off..off + 32];
        if ent[0] == 0xEB && ent[1] == 0xEB {
            md5_marker = true;
            fields.push(TemplateField {
                offset_hex: format!("0x{off:03X}"),
                size_bytes: 32,
                name: "MD5 校验区块 (0xEBEB)".to_string(),
                raw_hex: fmt_hex_bytes(&ent[16..32]),
                value: format!("MD5={}", hex::encode(&ent[16..32])),
            });
            break;
        }
        if ent[0] != 0xAA || ent[1] != 0x50 {
            break;
        }
        entry_count += 1;
        let ptype = ent[2];
        let subtype = ent[3];
        let part_off = u32_le(&ent[4..8]);
        let part_sz = u32_le(&ent[8..12]);
        let lbl_raw = &ent[12..28];
        let lbl_end = lbl_raw.iter().position(|&b| b == 0).unwrap_or(lbl_raw.len());
        let label = String::from_utf8_lossy(&lbl_raw[..lbl_end]).to_string();
        let flags = u32_le(&ent[28..32]);
        let type_str = match ptype {
            0x00 => "app",
            0x01 => "data",
            _ => "other",
        };
        fields.push(TemplateField {
            offset_hex: format!("0x{off:03X}"),
            size_bytes: 32,
            name: format!("分区 #{idx} '{label}'"),
            raw_hex: fmt_hex_bytes(ent),
            value: format!(
                "type=0x{ptype:02X}({type_str}), subtype=0x{subtype:02X}, offset=0x{part_off:06X}, size=0x{part_sz:06X} ({}), flags=0x{flags:08X}",
                human_size(part_sz as u64)
            ),
        });
    }

    let summary = if entry_count == 0 {
        format!("扇区 #{start_sector} 未检测到有效 ESP32 分区表魔数 0xAA50。")
    } else {
        format!(
            "ESP32 分区表 @0x{byte_offset:X}: 检出 {entry_count} 个分区条目{}",
            if md5_marker { "（含 0xEBEB MD5 校验尾）" } else { "" }
        )
    };

    Ok(ParsedSectorTemplate {
        template_kind: SectorTemplateKind::Esp32Pt,
        template_label: SectorTemplateKind::Esp32Pt.display_label().to_string(),
        start_sector,
        byte_offset,
        summary,
        fields,
    })
}

// ============================================================================
// Full-Disk Raw Byte / Hex / Multi-Encoding Search with Offset Modulo Filter
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawSearchMode {
    #[default]
    Hex,
    Text,
}

#[derive(Debug, Clone)]
pub struct RawSearchQuery {
    pub query: String,
    pub mode: RawSearchMode,
    pub encoding: TextEncoding,
    pub case_insensitive: bool,
    pub offset_mod: Option<u64>,
    pub offset_rem: Option<u64>,
    pub start_offset: u64,
    pub max_hits: usize,
    pub max_scan_bytes: Option<u64>,
    pub context_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawSearchHit {
    pub hit_index: usize,
    pub byte_offset: u64,
    pub offset_hex: String,
    pub offset_dec: u64,
    pub sector: u64,
    pub sector_index: u64,
    pub sector_offset: u64,
    pub matched_encoding: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub matched_query: String,
    pub matched_len: usize,
    pub hex_context: String,
    pub ascii_context: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context_text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawSearchOutcome {
    pub hits: Vec<RawSearchHit>,
    pub total_hits: u64,
    pub truncated: bool,
    pub scanned_end_offset: u64,
    pub scan_limit_reached: bool,
    pub per_query_hits: BTreeMap<String, u64>,
    pub first_omitted_offset: Option<u64>,
}

pub(crate) fn raw_search_hit_quotas(queries: &[String], limit: usize) -> BTreeMap<String, usize> {
    let mut quotas = BTreeMap::new();
    for query in queries {
        quotas.entry(query.clone()).or_insert(0);
    }
    let count = quotas.len().max(1);
    for (i, quota) in quotas.values_mut().enumerate() {
        *quota = (limit / count + usize::from(i < limit % count)).max(1);
    }
    quotas
}

/// Parses Hex string such as `"55 AA"`, `"F8FFFF0F"`, `"0x55, 0xAA"` into raw bytes.
pub fn parse_hex_pattern(raw: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(raw.len());
    for token in raw.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '-')) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
        cleaned.push_str(stripped);
    }
    if cleaned.is_empty() {
        return Err("请输入有效的十六进制字节串（例如 55 AA 或 F8 FF FF 0F）。".to_string());
    }
    if cleaned.len() % 2 != 0 {
        return Err("十六进制字节串长度必须为偶数个字符。".to_string());
    }
    let bytes = hex::decode(&cleaned).map_err(|e| format!("十六进制字节串格式无效: {e}"))?;
    if bytes.len() > MAX_SEARCH_PATTERN_BYTES {
        return Err(format!("搜索特征长度不能超过 {MAX_SEARCH_PATTERN_BYTES} 字节。"));
    }
    Ok(bytes)
}

fn match_at(hay: &[u8], pat: &[u8], ascii_nocase: bool) -> bool {
    if hay.len() < pat.len() {
        return false;
    }
    if !ascii_nocase {
        hay[..pat.len()] == *pat
    } else {
        hay[..pat.len()]
            .iter()
            .zip(pat.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
    }
}

pub fn decode_context_preview_with_encoding(slice: &[u8], enc_label: &str) -> String {
    let base_enc = enc_label.split_whitespace().next().unwrap_or(enc_label);
    let decoded = match base_enc.to_ascii_lowercase().as_str() {
        "gbk" | "gb18030" | "gb2312" => GB18030.decode(slice).0.into_owned(),
        "utf-16le" | "utf16le" => UTF_16LE.decode(slice).0.into_owned(),
        "utf-8" | "utf8" => String::from_utf8_lossy(slice).into_owned(),
        _ => slice
            .iter()
            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
            .collect(),
    };
    decoded
        .chars()
        .map(|c| {
            if c == '\u{FFFD}' || c.is_control() {
                '.'
            } else {
                c
            }
        })
        .collect()
}

fn format_hit_contexts(
    buf: &[u8],
    local_pos: usize,
    pat_len: usize,
    enc_label: &str,
    ctx_bytes: usize,
) -> (String, String) {
    let half = ctx_bytes.clamp(8, 512);
    let ctx_start = local_pos.saturating_sub(half);
    let ctx_end = local_pos.saturating_add(pat_len).saturating_add(half).min(buf.len());
    let slice = &buf[ctx_start..ctx_end];
    let hex_ctx = slice
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let preview = decode_context_preview_with_encoding(slice, enc_label);
    (hex_ctx, preview)
}

struct SearchPatternSpec {
    enc_label: &'static str,
    bytes: Vec<u8>,
    ascii_nocase: bool,
    query_tag: Option<String>,
}

impl SearchPatternSpec {
    fn format_matched_encoding(&self) -> String {
        match &self.query_tag {
            Some(tag) => format!("{} [{tag}]", self.enc_label),
            None => self.enc_label.to_string(),
        }
    }
}

fn build_patterns_for_single_query(
    q_str: &str,
    query: &RawSearchQuery,
    include_query_tag: bool,
) -> Result<Vec<SearchPatternSpec>, String> {
    let tag = include_query_tag.then(|| q_str.to_string());
    match query.mode {
        RawSearchMode::Hex => {
            let pat = parse_hex_pattern(q_str)?;
            Ok(vec![SearchPatternSpec {
                enc_label: "hex",
                bytes: pat,
                ascii_nocase: false,
                query_tag: tag,
            }])
        }
        RawSearchMode::Text => {
            if q_str.is_empty() {
                return Err("请输入搜索文本。".to_string());
            }
            if query.encoding != TextEncoding::Auto {
                let bytes = query.encoding.encode_text(q_str);
                if bytes.is_empty() || bytes.len() > MAX_SEARCH_PATTERN_BYTES {
                    return Err(format!(
                        "搜索字节长度须在 1..={MAX_SEARCH_PATTERN_BYTES} 字节内。"
                    ));
                }
                let ascii_nocase = query.case_insensitive
                    && matches!(query.encoding, TextEncoding::Ascii | TextEncoding::Utf8);
                return Ok(vec![SearchPatternSpec {
                    enc_label: query.encoding.canonical_mcp_str(),
                    bytes,
                    ascii_nocase,
                    query_tag: tag,
                }]);
            }

            let mut specs: Vec<SearchPatternSpec> = Vec::new();
            let utf8_bytes = q_str.as_bytes().to_vec();
            if utf8_bytes.is_empty() || utf8_bytes.len() > MAX_SEARCH_PATTERN_BYTES {
                return Err(format!(
                    "搜索字节长度须在 1..={MAX_SEARCH_PATTERN_BYTES} 字节内。"
                ));
            }
            specs.push(SearchPatternSpec {
                enc_label: "utf-8",
                bytes: utf8_bytes,
                ascii_nocase: query.case_insensitive,
                query_tag: tag.clone(),
            });

            let (gbk_cow, _, had_unmappable) = GB18030.encode(q_str);
            let gbk_bytes = gbk_cow.into_owned();
            if !had_unmappable
                && !gbk_bytes.is_empty()
                && gbk_bytes.len() <= MAX_SEARCH_PATTERN_BYTES
                && !specs.iter().any(|s| s.bytes == gbk_bytes)
            {
                specs.push(SearchPatternSpec {
                    enc_label: "gbk",
                    bytes: gbk_bytes,
                    ascii_nocase: false,
                    query_tag: tag.clone(),
                });
            }

            let u16_bytes = TextEncoding::Utf16Le.encode_text(q_str);
            if !u16_bytes.is_empty()
                && u16_bytes.len() <= MAX_SEARCH_PATTERN_BYTES
                && !specs.iter().any(|s| s.bytes == u16_bytes)
            {
                specs.push(SearchPatternSpec {
                    enc_label: "utf-16le",
                    bytes: u16_bytes,
                    ascii_nocase: false,
                    query_tag: tag,
                });
            }
            Ok(specs)
        }
    }
}

fn build_search_patterns(query: &RawSearchQuery) -> Result<Vec<SearchPatternSpec>, String> {
    build_patterns_for_single_query(&query.query, query, false)
}

/// Streams a `VirtualBlockDevice` in 4 MiB chunks with boundary overlap, skipping unallocated
/// sparse zero holes when applicable, supporting concurrent multi-encoding deduplicated matching
/// and returning bounded hits alongside the exact/capped total hit count.
pub fn search_raw_bytes_extended_on_device<F>(
    dev: &dyn VirtualBlockDevice,
    query: &RawSearchQuery,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<RawSearchOutcome, String>
where
    F: FnMut(u64, u64),
{
    let specs = build_search_patterns(query)?;
    run_search_specs_on_device(dev, specs, query, None, cancel, on_progress)
}

/// Streams a `VirtualBlockDevice` once to concurrently match multiple queries (each across all
/// configured encodings when `encoding == TextEncoding::Auto`), tagging each hit with its
/// matched encoding and query label.
pub fn search_raw_bytes_multi_on_device<F>(
    dev: &dyn VirtualBlockDevice,
    queries: &[String],
    base_query: &RawSearchQuery,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<RawSearchOutcome, String>
where
    F: FnMut(u64, u64),
{
    search_raw_bytes_multi_on_device_with_dedup(
        dev,
        queries,
        base_query,
        None,
        cancel,
        on_progress,
    )
}

/// Like [`search_raw_bytes_multi_on_device`], with optional per-query spatial deduplication window
/// (`dedup_within_bytes`) to avoid micro-stepping in dense repeated structures.
pub fn search_raw_bytes_multi_on_device_with_dedup<F>(
    dev: &dyn VirtualBlockDevice,
    queries: &[String],
    base_query: &RawSearchQuery,
    dedup_within_bytes: Option<u64>,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<RawSearchOutcome, String>
where
    F: FnMut(u64, u64),
{
    if queries.is_empty() {
        return Err("请至少提供一个搜索关键词。".to_string());
    }
    let include_tag = queries.len() > 1;
    let mut specs: Vec<SearchPatternSpec> = Vec::new();
    for q in queries {
        let sub = build_patterns_for_single_query(q, base_query, include_tag)?;
        for s in sub {
            if !specs
                .iter()
                .any(|ex| ex.bytes == s.bytes && ex.ascii_nocase == s.ascii_nocase)
            {
                specs.push(s);
            }
        }
    }
    run_search_specs_on_device(
        dev,
        specs,
        base_query,
        dedup_within_bytes,
        cancel,
        on_progress,
    )
}

fn run_search_specs_on_device<F>(
    dev: &dyn VirtualBlockDevice,
    specs: Vec<SearchPatternSpec>,
    query: &RawSearchQuery,
    dedup_within_bytes: Option<u64>,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> Result<RawSearchOutcome, String>
where
    F: FnMut(u64, u64),
{
    const MAX_COUNTED_SCAN_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_COUNTED_TOTAL_HITS: u64 = 100_000;

    let min_pat_len = specs.iter().map(|s| s.bytes.len()).min().unwrap_or(1);
    let max_pat_len = specs.iter().map(|s| s.bytes.len()).max().unwrap_or(1);
    let all_zero = specs
        .iter()
        .any(|s| s.bytes.iter().all(|&b| b == 0));
    let ctx_bytes = query.context_bytes.unwrap_or(64);

    let mod_filter = match query.offset_mod {
        Some(0) => return Err("偏移模数不能为 0。".to_string()),
        Some(m) => {
            let r = query.offset_rem.unwrap_or(0);
            if r >= m {
                return Err(format!("偏移余数 ({r}) 必须小于模数 ({m})。"));
            }
            Some((m, r))
        }
        None => None,
    };

    let logical_size = dev.logical_size();
    let sec_size = dev.sector_size().max(512) as u64;
    let scan_end = match query.max_scan_bytes {
        Some(limit) if limit > 0 => query.start_offset.saturating_add(limit).min(logical_size),
        _ => logical_size,
    };
    if query.start_offset >= logical_size || scan_end <= query.start_offset || logical_size < min_pat_len as u64 {
        return Ok(RawSearchOutcome {
            hits: Vec::new(),
            total_hits: 0,
            truncated: false,
            scanned_end_offset: query.start_offset.min(logical_size),
            scan_limit_reached: false,
            per_query_hits: BTreeMap::new(),
            first_omitted_offset: None,
        });
    }

    let max_hits = query.max_hits.clamp(1, MAX_RAW_SEARCH_HITS);
    let distinct_queries: Vec<String> = {
        let mut seen = Vec::new();
        for s in &specs {
            let key = s.query_tag.clone().unwrap_or_else(|| query.query.clone());
            if !seen.contains(&key) {
                seen.push(key);
            }
        }
        seen
    };
    let quotas = raw_search_hit_quotas(&distinct_queries, max_hits);
    let overlap = max_pat_len.saturating_sub(1);
    let mut first_byte_mask = [false; 256];
    for s in &specs {
        let b0 = s.bytes[0];
        if s.ascii_nocase {
            first_byte_mask[b0.to_ascii_lowercase() as usize] = true;
            first_byte_mask[b0.to_ascii_uppercase() as usize] = true;
        } else {
            first_byte_mask[b0 as usize] = true;
        }
    }

    let mut exact_pats: Vec<&[u8]> = Vec::new();
    let mut exact_spec_idx: Vec<usize> = Vec::new();
    let mut nocase_pats: Vec<&[u8]> = Vec::new();
    let mut nocase_spec_idx: Vec<usize> = Vec::new();
    for (idx, s) in specs.iter().enumerate() {
        if s.ascii_nocase {
            nocase_pats.push(&s.bytes);
            nocase_spec_idx.push(idx);
        } else {
            exact_pats.push(&s.bytes);
            exact_spec_idx.push(idx);
        }
    }
    let ac_exact = if exact_pats.is_empty() {
        None
    } else {
        Some(
            aho_corasick::AhoCorasickBuilder::new()
                .match_kind(aho_corasick::MatchKind::Standard)
                .build(&exact_pats)
                .map_err(|e| format!("构建精确字节搜索自动机失败: {e}"))?,
        )
    };
    let ac_nocase = if nocase_pats.is_empty() {
        None
    } else {
        Some(
            aho_corasick::AhoCorasickBuilder::new()
                .match_kind(aho_corasick::MatchKind::Standard)
                .ascii_case_insensitive(true)
                .build(&nocase_pats)
                .map_err(|e| format!("构建大小写折叠搜索自动机失败: {e}"))?,
        )
    };

    let ranges: Vec<(u64, u64)> = if let Some(emap) = dev.extent_map() {
        let mut out = Vec::new();
        for e in &emap.entries {
            if !all_zero && e.kind == ExtentKind::Zero {
                continue;
            }
            let r_start = e.logical_offset.max(query.start_offset);
            let r_end = e.logical_offset.saturating_add(e.len).min(scan_end);
            if r_end > r_start {
                out.push((r_start, r_end));
            }
        }
        out
    } else {
        vec![(query.start_offset, scan_end)]
    };

    let estimated_scan_bytes: u64 = ranges.iter().map(|(s, e)| e.saturating_sub(*s)).sum();
    let continue_counting_after_cap =
        !all_zero && estimated_scan_bytes <= MAX_COUNTED_SCAN_BYTES;

    let mut hits = Vec::new();
    let mut total_hits: u64 = 0;
    let mut truncated = false;
    let mut first_omitted_offset = None;
    let mut per_query_hits: BTreeMap<String, u64> = BTreeMap::new();
    let mut per_query_kept: BTreeMap<String, usize> = BTreeMap::new();
    let mut last_emitted_by_query: BTreeMap<String, u64> = BTreeMap::new();
    let dedup_win = dedup_within_bytes.filter(|&d| d > 0);
    let mut last_scanned_pos = query.start_offset;
    let mut stopped_by_hit_cap = false;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES + overlap];

    'outer: for (r_start, r_end) in ranges {
        let mut pos = r_start;
        while pos < r_end {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                last_scanned_pos = pos;
                break 'outer;
            }
            let read_len = ((r_end - pos) as usize).min(STREAM_CHUNK_BYTES + overlap);
            let n = dev.read_at(pos, &mut buf[..read_len])?;
            if n < min_pat_len {
                last_scanned_pos = pos.saturating_add(n as u64).min(scan_end);
                break;
            }
            // Only emit hits starting inside `[pos, pos + step)` to guarantee zero duplicates across overlap
            let step = STREAM_CHUNK_BYTES.min(n);
            let scan_limit = (n - min_pat_len + 1).min(step);

            if let Some((m, r)) = mod_filter {
                let cur_rem = pos % m;
                let first_delta = if r >= cur_rem { r - cur_rem } else { m - cur_rem + r };
                let mut local = first_delta;
                while (local as usize) < scan_limit {
                    let li = local as usize;
                    if first_byte_mask[buf[li] as usize] {
                        if let Some(matched) = specs
                            .iter()
                            .find(|s| match_at(&buf[li..], &s.bytes, s.ascii_nocase))
                        {
                            let abs_off = pos + local;
                            let qkey = matched
                                .query_tag
                                .clone()
                                .unwrap_or_else(|| query.query.clone());
                            let suppressed = dedup_win.is_some_and(|d| {
                                last_emitted_by_query
                                    .get(&qkey)
                                    .is_some_and(|&prev| abs_off.saturating_sub(prev) < d)
                            });
                            if !suppressed {
                                total_hits += 1;
                                *per_query_hits.entry(qkey.clone()).or_insert(0) += 1;
                                let kept_for_q = per_query_kept.get(&qkey).copied().unwrap_or(0);
                                if hits.len() < max_hits && kept_for_q < quotas[&qkey] {
                                    let (ctx_hex, ctx_preview) = format_hit_contexts(
                                        &buf[..n],
                                        li,
                                        matched.bytes.len(),
                                        matched.enc_label,
                                        ctx_bytes,
                                    );
                                    let sec = abs_off / sec_size;
                                    hits.push(RawSearchHit {
                                        hit_index: hits.len() + 1,
                                        byte_offset: abs_off,
                                        offset_hex: format!("0x{abs_off:08X}"),
                                        offset_dec: abs_off,
                                        sector: sec,
                                        sector_index: sec,
                                        sector_offset: abs_off % sec_size,
                                        matched_encoding: matched.format_matched_encoding(),
                                        matched_query: qkey.clone(),
                                        matched_len: matched.bytes.len(),
                                        hex_context: ctx_hex.clone(),
                                        ascii_context: ctx_preview.clone(),
                                        context_text: ctx_preview.clone(),
                                        context_hex: ctx_hex,
                                        context_preview: ctx_preview,
                                    });
                                    per_query_kept.insert(qkey.clone(), kept_for_q + 1);
                                    last_emitted_by_query.insert(qkey, abs_off);
                                } else {
                                    truncated = true;
                                    first_omitted_offset.get_or_insert(abs_off);
                                    let all_saturated = hits.len() >= max_hits
                                        || distinct_queries.iter().all(|k| {
                                            per_query_kept.get(k).copied().unwrap_or(0)
                                                >= quotas[k]
                                        });
                                    if all_saturated
                                        && (!continue_counting_after_cap
                                            || total_hits >= MAX_COUNTED_TOTAL_HITS)
                                    {
                                        stopped_by_hit_cap = true;
                                        last_scanned_pos = pos + local + 1;
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    }
                    local = local.saturating_add(m);
                }
            } else {
                const ZERO_PAGE: usize = 4096;
                const SUB_RUN_CAP: usize = 64 * 1024;
                let mut page_pos = 0usize;
                while page_pos < scan_limit {
                    if !all_zero {
                        let check_end = (page_pos + ZERO_PAGE + overlap).min(n);
                        if is_slice_all_zero_fast(&buf[page_pos..check_end]) {
                            page_pos += ZERO_PAGE;
                            continue;
                        }
                    }
                    let run_start = page_pos;
                    let mut run_end = (page_pos + ZERO_PAGE).min(scan_limit);
                    while run_end < scan_limit && (run_end - run_start) < SUB_RUN_CAP {
                        if !all_zero {
                            let check_end = (run_end + ZERO_PAGE + overlap).min(n);
                            if is_slice_all_zero_fast(&buf[run_end..check_end]) {
                                break;
                            }
                        }
                        run_end = (run_end + ZERO_PAGE).min(scan_limit);
                    }

                    let search_slice_end = (run_end + overlap).min(n);
                    let window = &buf[run_start..search_slice_end];
                    let mut candidates: Vec<(usize, usize)> = Vec::new();
                    if let Some(ac) = &ac_exact {
                        for m in ac.find_overlapping_iter(window) {
                            let abs_li = run_start + m.start();
                            if abs_li < run_end {
                                candidates.push((abs_li, exact_spec_idx[m.pattern().as_usize()]));
                            }
                        }
                    }
                    if let Some(ac) = &ac_nocase {
                        for m in ac.find_overlapping_iter(window) {
                            let abs_li = run_start + m.start();
                            if abs_li < run_end {
                                candidates.push((abs_li, nocase_spec_idx[m.pattern().as_usize()]));
                            }
                        }
                    }
                    candidates.sort_unstable();
                    candidates.dedup_by_key(|x| x.0);

                    for (li, s_idx) in candidates {
                        let matched = &specs[s_idx];
                        let abs_off = pos + li as u64;
                        let qkey = matched
                            .query_tag
                            .clone()
                            .unwrap_or_else(|| query.query.clone());
                        if dedup_win.is_some_and(|d| {
                            last_emitted_by_query
                                .get(&qkey)
                                .is_some_and(|&prev| abs_off.saturating_sub(prev) < d)
                        }) {
                            continue;
                        }
                        total_hits += 1;
                        *per_query_hits.entry(qkey.clone()).or_insert(0) += 1;
                        let kept_for_q = per_query_kept.get(&qkey).copied().unwrap_or(0);
                        if hits.len() < max_hits && kept_for_q < quotas[&qkey] {
                            let (ctx_hex, ctx_preview) = format_hit_contexts(
                                &buf[..n],
                                li,
                                matched.bytes.len(),
                                matched.enc_label,
                                ctx_bytes,
                            );
                            let sec = abs_off / sec_size;
                            hits.push(RawSearchHit {
                                hit_index: hits.len() + 1,
                                byte_offset: abs_off,
                                offset_hex: format!("0x{abs_off:08X}"),
                                offset_dec: abs_off,
                                sector: sec,
                                sector_index: sec,
                                sector_offset: abs_off % sec_size,
                                matched_encoding: matched.format_matched_encoding(),
                                matched_query: qkey.clone(),
                                matched_len: matched.bytes.len(),
                                hex_context: ctx_hex.clone(),
                                ascii_context: ctx_preview.clone(),
                                context_text: ctx_preview.clone(),
                                context_hex: ctx_hex,
                                context_preview: ctx_preview,
                            });
                            per_query_kept.insert(qkey.clone(), kept_for_q + 1);
                            last_emitted_by_query.insert(qkey, abs_off);
                        } else {
                            truncated = true;
                            first_omitted_offset.get_or_insert(abs_off);
                            let all_saturated = hits.len() >= max_hits
                                || distinct_queries.iter().all(|k| {
                                    per_query_kept.get(k).copied().unwrap_or(0) >= quotas[k]
                                });
                            if all_saturated
                                && (!continue_counting_after_cap
                                    || total_hits >= MAX_COUNTED_TOTAL_HITS)
                            {
                                stopped_by_hit_cap = true;
                                last_scanned_pos = pos + li as u64 + 1;
                                break 'outer;
                            }
                        }
                    }
                    page_pos = run_end;
                }
            }

            pos = pos.saturating_add(step as u64).min(r_end);
            last_scanned_pos = pos;
            on_progress(pos.min(scan_end), scan_end);
        }
    }

    if !stopped_by_hit_cap && !cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        last_scanned_pos = scan_end;
    }
    let scan_limit_reached = scan_end < logical_size && !stopped_by_hit_cap;
    on_progress(last_scanned_pos.min(scan_end), scan_end);
    Ok(RawSearchOutcome {
        hits,
        total_hits,
        truncated,
        scanned_end_offset: last_scanned_pos.min(logical_size),
        scan_limit_reached,
        per_query_hits,
        first_omitted_offset,
    })
}

fn is_slice_all_zero_fast(slice: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { slice.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Backward-compatible wrapper returning `(hits, truncated)` for desktop GUI / existing callers.
struct SliceBlockDevice<'a> {
    data: &'a [u8],
    info: crate::types::ContainerInfo,
}

impl<'a> VirtualBlockDevice for SliceBlockDevice<'a> {
    fn logical_size(&self) -> u64 {
        self.data.len() as u64
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn container_info(&self) -> &crate::types::ContainerInfo {
        &self.info
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let off = offset as usize;
        if off >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let take = (self.data.len() - off).min(buf.len());
        buf[..take].copy_from_slice(&self.data[off..off + take]);
        Ok(take)
    }
}

/// Searches an in-memory byte slice for one or more queries using the exact same engine as device raw search.
pub fn search_raw_bytes_slice_multi(
    data: &[u8],
    queries: &[String],
    base_query: &RawSearchQuery,
) -> Result<RawSearchOutcome, String> {
    let dev = SliceBlockDevice {
        data,
        info: crate::types::ContainerInfo {
            format_name: "LogicalEntrySlice".to_string(),
            logical_size: data.len() as u64,
            logical_sector_size: 512,
            ..Default::default()
        },
    };
    if queries.len() > 1 {
        search_raw_bytes_multi_on_device(&dev, queries, base_query, None, |_, _| {})
    } else {
        search_raw_bytes_extended_on_device(&dev, base_query, None, |_, _| {})
    }
}

pub fn search_raw_bytes_on_device<F>(
    dev: &dyn VirtualBlockDevice,
    query: &RawSearchQuery,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<(Vec<RawSearchHit>, bool), String>
where
    F: FnMut(u64, u64),
{
    let out = search_raw_bytes_extended_on_device(dev, query, cancel, on_progress)?;
    Ok((out.hits, out.truncated))
}

// ============================================================================
// Read-Only Isolated Block Export & VHD/VHDX/E01 -> RAW (.dd) Export
// ============================================================================

fn sanitize_export_filename(raw: &str, fallback: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || (!c.is_ascii() && !c.is_control()) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

// Stream exactly the declared extent. A short successful read may be retried, but EOF
// before the extent boundary must never produce a valid evidence copy.
fn copy_device_range(
    dev: &dyn VirtualBlockDevice,
    start: u64,
    length: u64,
    buffer: &mut [u8],
    mut consume: impl FnMut(&[u8], u64) -> Result<(), String>,
) -> Result<(), String> {
    if length == 0 || start.checked_add(length).is_none_or(|end| end > dev.logical_size()) {
        return Err("导出范围为空或越过检材逻辑末尾".into());
    }
    let mut done = 0u64;
    while done < length {
        let n = (length - done).min(buffer.len() as u64) as usize;
        dev.read_exact_at(start + done, &mut buffer[..n])?;
        done += n as u64;
        consume(&buffer[..n], done)?;
    }
    Ok(())
}

fn stage_export(case_dir: &Path, name: &str) -> Result<(tempfile::NamedTempFile, PathBuf), String> {
    let dest = crate::mcp::security::resolve_sandboxed_output_path(&case_dir.join("exports"), name)
        .map_err(|e| e.message)?;
    let file = tempfile::NamedTempFile::new_in(dest.parent().ok_or("缺少导出目录")?)
        .map_err(|e| format!("创建导出临时文件失败: {e}"))?;
    Ok((file, dest))
}

fn published_rel_path(path: &Path) -> String {
    format!("exports/{}", path.file_name().unwrap_or_default().to_string_lossy())
}

fn carved_ext_for_kind(kind: &str) -> &'static str {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("jpeg") || lower.contains("jpg") {
        "jpg"
    } else if lower.contains("png") {
        "png"
    } else if lower.contains("gif") {
        "gif"
    } else if lower.contains("bmp") {
        "bmp"
    } else if lower.contains("pdf") {
        "pdf"
    } else if lower.contains("zip") || lower.contains("ooxml") || lower.contains("docx") {
        "zip"
    } else if lower.contains("ole2") || lower.contains("doc") {
        "doc"
    } else if lower.contains("rar") {
        "rar"
    } else if lower.contains("7z") {
        "7z"
    } else if lower.contains("sqlite") {
        "sqlite"
    } else if lower.contains("elf") {
        "elf"
    } else if lower.contains("pe") || lower.contains("mz") || lower.contains("exe") {
        "exe"
    } else {
        "bin"
    }
}

/// Publishes a complete, hash-checked carved extent from its indexed source.
pub fn export_carved_copy(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    source: &crate::case_store::SourceEvidenceMeta,
    hit: &crate::types::CarvedHit,
    actor: &str,
    audit_action: &str,
) -> Result<ExportRecord, String> {
    if hit.estimated_size > MAX_RAW_EXPORT_BYTES {
        return Err("雕复导出超过 256 MiB 上限".into());
    }
    let kind: String = hit.signature_kind.chars().map(|c| {
        if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }
    }).collect();
    let filename = format!("carved_{}_{kind}.{}", hit.id, carved_ext_for_kind(&hit.signature_kind));
    let (mut file, dest) = stage_export(case_dir, &filename)?;
    let mut sha = Sha256::new();
    copy_device_range(dev, hit.disk_offset, hit.estimated_size, &mut vec![0; 64 * 1024], |chunk, _| {
        file.write_all(chunk).map_err(|e| format!("写入雕复导出文件失败: {e}"))?;
        sha.update(chunk);
        Ok(())
    })?;
    let digest = hex::encode(sha.finalize());
    if hit.sha256.as_deref().is_some_and(|hash| hash.len() == 64 && !digest.eq_ignore_ascii_case(hash)) {
        return Err("雕复导出内容与索引 SHA-256 不一致".into());
    }
    let dest = crate::fs_scanner::publish_export_copy(file, &dest)?;
    let record = ExportRecord {
        source_path: format!("[{}] carved://{}/sector_{}", source.source_id, hit.id, hit.sector),
        export_rel_path: published_rel_path(&dest),
        export_abs_path: dest.to_string_lossy().replace('\\', "/"),
        size_bytes: hit.estimated_size,
        sha256: digest,
        exported_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    };
    update_source_meta(case_dir, source, |m| m.exported_files.push(record.clone()))?;
    append_log(case_dir, actor, audit_action, &format!("{} -> {} ({} B, sha256={})",
        record.source_path, record.export_rel_path, record.size_bytes, record.sha256), AuditStatus::Success)?;
    Ok(record)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawRangeExportResult {
    pub record: ExportRecord,
    pub md5: String,
    pub start_offset: u64,
    pub start_sector: u64,
}

fn register_raw_export(case_dir: &Path, source: Option<&SourceEvidenceMeta>, record: &ExportRecord) -> Result<(), String> {
    // Raw-device callers can supply an arbitrary device without registering it in a case.
    // Never infer its identity from whichever evidence is currently selected in the UI.
    if let Some(src) = source {
        update_source_meta(case_dir, src, |m| m.exported_files.push(record.clone()))?;
    } else if case_dir.join("case_meta.json").exists() || case_dir.join("case_index.db").exists() {
        let _guard = crate::case_store::lock_case(case_dir)?;
        let mut meta = load_case_meta(case_dir)?;
        meta.exported_files.push(record.clone());
        crate::case_store::save_meta_locked(case_dir, &meta)?;
    }
    Ok(())
}

fn raw_source_label(source: Option<&SourceEvidenceMeta>, locator: String) -> String {
    match source {
        Some(src) => format!("[{}] {locator}", src.source_id),
        None => locator,
    }
}

/// Strictly read-only copies `[start_offset, start_offset + length)` from `dev` into
/// `case_dir/exports/<filename>`, computing SHA-256 + MD5 and appending an audit log entry.
pub fn export_raw_range_from_device(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    actor: &str,
    start_offset: u64,
    length: u64,
    output_name: Option<&str>,
) -> Result<RawRangeExportResult, String> {
    export_raw_range_for_source(dev, case_dir, None, actor, start_offset, length, output_name)
}

pub fn export_raw_range_for_source(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    source: Option<&SourceEvidenceMeta>,
    actor: &str,
    start_offset: u64,
    length: u64,
    output_name: Option<&str>,
) -> Result<RawRangeExportResult, String> {
    if length == 0 {
        return Err("导出长度必须大于 0 字节。".to_string());
    }
    if length > MAX_RAW_EXPORT_BYTES {
        return Err(format!(
            "单次选块导出上限为 {} B (256 MiB)，当前请求 {length} B。",
            MAX_RAW_EXPORT_BYTES
        ));
    }
    let logical_size = dev.logical_size();
    if start_offset >= logical_size {
        return Err(format!(
            "起始偏移 0x{start_offset:X} 超出镜像逻辑大小 (0x{logical_size:X})。"
        ));
    }
    let actual_len = length;
    let sec_size = dev.sector_size().max(512) as u64;
    let start_sector = start_offset / sec_size;

    let fallback = format!("block_0x{start_offset:08X}_{actual_len}B.bin");
    let safe_name = sanitize_export_filename(output_name.unwrap_or(""), &fallback);
    let (mut file, dest) = stage_export(case_dir, &safe_name)?;
    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    copy_device_range(dev, start_offset, actual_len, &mut vec![0; 64 * 1024], |chunk, _| {
        file.write_all(chunk).map_err(|e| format!("写入选块导出文件失败: {e}"))?;
        sha.update(chunk);
        md5.update(chunk);
        Ok(())
    })?;
    let dest_abs = crate::fs_scanner::publish_export_copy(file, &dest)?;
    let written = actual_len;
    let sha256_hex = hex::encode(sha.finalize());
    let md5_hex = hex::encode(md5.finalize());
    let rel_path = published_rel_path(&dest_abs);
    let rec = ExportRecord {
        source_path: raw_source_label(source, format!("raw://0x{start_offset:X}+{written}")),
        export_rel_path: rel_path.clone(),
        export_abs_path: dest_abs.to_string_lossy().replace('\\', "/"),
        size_bytes: written,
        sha256: sha256_hex.clone(),
        exported_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    };

    register_raw_export(case_dir, source, &rec)
        .map_err(|e| format!("副本已写入 {rel_path}，登记台账失败: {e}"))?;
    append_log(
        case_dir,
        actor,
        "EXPORT_RAW_RANGE",
        &format!(
            "{} ({written} B) -> {rel_path} sha256={sha256_hex} md5={md5_hex}",
            rec.source_path
        ),
        AuditStatus::Success,
    ).map_err(|e| format!("副本已登记为 {rel_path}，审计写入失败: {e}"))?;

    Ok(RawRangeExportResult {
        record: rec,
        md5: md5_hex,
        start_offset,
        start_sector,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawImageExportResult {
    pub record: ExportRecord,
    pub source_sha256: String,
    pub source_md5: String,
    pub target_sha256: Option<String>,
    pub target_md5: Option<String>,
    pub verified_match: Option<bool>,
    pub partition_index: Option<usize>,
    pub start_sector: u64,
    pub total_bytes: u64,
}

/// Read-only streams the full logical disk (or a single partition) from any supported container
/// (RAW/VHD/VHDX/E01) into an isolated RAW `.dd` copy under `case_dir/exports/`, optionally
/// performing full read-back SHA-256 + MD5 verification (Lab 1-B / Lab 4).
#[allow(clippy::too_many_arguments)]
pub fn export_raw_dd_image<F>(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    actor: &str,
    partition_range: Option<(usize, u64, u64)>,
    output_name: Option<&str>,
    verify_after_write: bool,
    on_progress: F,
) -> Result<RawImageExportResult, String>
where
    F: FnMut(u64, u64, &'static str),
{
    export_raw_dd_image_cancellable(
        dev,
        case_dir,
        actor,
        partition_range,
        output_name,
        verify_after_write,
        None,
        on_progress,
    )
}

/// Cancellable variant of `export_raw_dd_image`; removes any partial output on cancellation.
#[allow(clippy::too_many_arguments)]
pub fn export_raw_dd_image_cancellable<F>(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    actor: &str,
    partition_range: Option<(usize, u64, u64)>,
    output_name: Option<&str>,
    verify_after_write: bool,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    on_progress: F,
) -> Result<RawImageExportResult, String>
where
    F: FnMut(u64, u64, &'static str),
{
    export_raw_dd_image_for_source(dev, case_dir, None, actor, partition_range, output_name, verify_after_write, cancel, on_progress)
}

#[allow(clippy::too_many_arguments)]
pub fn export_raw_dd_image_for_source<F>(
    dev: &dyn VirtualBlockDevice,
    case_dir: &Path,
    source: Option<&SourceEvidenceMeta>,
    actor: &str,
    partition_range: Option<(usize, u64, u64)>,
    output_name: Option<&str>,
    verify_after_write: bool,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    mut on_progress: F,
) -> Result<RawImageExportResult, String>
where
    F: FnMut(u64, u64, &'static str),
{
    // PartitionInfo stores sector counts in normalized 512-byte units, including 4Kn.
    let sec_size = crate::sector_probe::SECTOR_SIZE;
    let logical_size = dev.logical_size();
    let (part_idx_opt, start_sector, start_byte, total_bytes, default_name) = match partition_range {
        Some((pidx, s_sec, s_cnt)) => {
            let s_byte = s_sec.saturating_mul(sec_size);
            if s_byte >= logical_size {
                return Err(format!("分区 #{pidx} 起始扇区 #{s_sec} 超出镜像范围。"));
            }
            let len = s_cnt.checked_mul(sec_size).ok_or("分区长度溢出")?;
            (Some(pidx), s_sec, s_byte, len, format!("partition_{pidx}_LBA{s_sec}.dd"))
        }
        None => (None, 0, 0, logical_size, "converted_image.dd".to_string()),
    };
    if total_bytes == 0 {
        return Err("待转存镜像区间为空（0 字节）。".to_string());
    }

    let mut safe_name = sanitize_export_filename(output_name.unwrap_or(""), &default_name);
    if !safe_name.to_ascii_lowercase().ends_with(".dd")
        && !safe_name.to_ascii_lowercase().ends_with(".img")
        && !safe_name.to_ascii_lowercase().ends_with(".raw")
    {
        safe_name.push_str(".dd");
    }
    let (mut file, dest) = stage_export(case_dir, &safe_name)?;
    let mut src_sha = Sha256::new();
    let mut src_md5 = Md5::new();
    let mut buf = vec![0; STREAM_CHUNK_BYTES];
    let check_cancel = || {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            Err("任务已由取证人员取消".to_string())
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    on_progress(0, total_bytes, "转存 RAW (.dd)");
    copy_device_range(dev, start_byte, total_bytes, &mut buf, |chunk, done| {
        check_cancel()?;
        file.write_all(chunk).map_err(|e| format!("写入 RAW 镜像失败: {e}"))?;
        src_sha.update(chunk);
        src_md5.update(chunk);
        on_progress(done, total_bytes, "转存 RAW (.dd)");
        Ok(())
    })?;
    let source_sha256 = hex::encode(src_sha.finalize());
    let source_md5 = hex::encode(src_md5.finalize());
    let (target_sha256, target_md5, verified_match) = if verify_after_write {
        file.as_file().sync_all().map_err(|e| format!("刷盘 RAW 镜像失败: {e}"))?;
        let mut reader = file.reopen().map_err(|e| format!("复核打开 RAW 镜像失败: {e}"))?;
        let mut dst_sha = Sha256::new();
        let mut dst_md5 = Md5::new();
        let mut vdone = 0u64;
        on_progress(0, total_bytes, "双哈希复核");
        loop {
            check_cancel()?;
            let n = reader.read(&mut buf).map_err(|e| format!("复核读取 RAW 镜像失败: {e}"))?;
            if n == 0 {
                break;
            }
            dst_sha.update(&buf[..n]);
            dst_md5.update(&buf[..n]);
            vdone += n as u64;
            on_progress(vdone, total_bytes, "双哈希复核");
        }
        let d_sha = hex::encode(dst_sha.finalize());
        let d_md5 = hex::encode(dst_md5.finalize());
        if vdone != total_bytes || d_sha != source_sha256 || d_md5 != source_md5 {
            return Err("RAW 导出副本长度或回读哈希不一致".into());
        }
        (Some(d_sha), Some(d_md5), Some(true))
    } else {
        (None, None, None)
    };
    check_cancel()?;
    let dest_abs = crate::fs_scanner::publish_export_copy(file, &dest)?;
    let done = total_bytes;
    let rel_path = published_rel_path(&dest_abs);
    let src_tag = match part_idx_opt {
        Some(p) => format!("image://partition_{p}@LBA_{start_sector}"),
        None => "image://full_logical_disk".to_string(),
    };
    let rec = ExportRecord {
        source_path: raw_source_label(source, src_tag),
        export_rel_path: rel_path.clone(),
        export_abs_path: dest_abs.to_string_lossy().replace('\\', "/"),
        size_bytes: done,
        sha256: source_sha256.clone(),
        exported_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    };
    register_raw_export(case_dir, source, &rec)
        .map_err(|e| format!("副本已写入 {rel_path}，登记台账失败: {e}"))?;
    append_log(
        case_dir,
        actor,
        "EXPORT_RAW_IMAGE",
        &format!(
            "{} -> {rel_path} ({done} B) sha256={source_sha256} md5={source_md5} verified={verified_match:?}",
            rec.source_path
        ),
        AuditStatus::Success,
    ).map_err(|e| format!("副本已登记为 {rel_path}，审计写入失败: {e}"))?;

    Ok(RawImageExportResult {
        record: rec,
        source_sha256,
        source_md5,
        target_sha256,
        target_md5,
        verified_match,
        partition_index: part_idx_opt,
        start_sector,
        total_bytes: done,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::open_image_device;
    use crate::case_store::create_case;
    use tempfile::TempDir;

    fn build_test_disk_image() -> Vec<u8> {
        let mut disk = vec![0u8; 4096 * 512]; // 2 MiB
        // Sector 0: MBR with Primary FAT16 @63 (len 1000) + Extended @1100 (len 2000)
        disk[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        // Entry 1: Active FAT16 @63
        let e1 = &mut disk[446..462];
        e1[0] = 0x80;
        e1[4] = 0x06;
        e1[8..12].copy_from_slice(&63u32.to_le_bytes());
        e1[12..16].copy_from_slice(&1000u32.to_le_bytes());
        // Entry 2: Extended @1100
        let e2 = &mut disk[462..478];
        e2[4] = 0x0F;
        e2[8..12].copy_from_slice(&1100u32.to_le_bytes());
        e2[12..16].copy_from_slice(&2000u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // EBR #1 at sector 1100 -> Logical #1 at +63 (1163), Next EBR at ext_base + 500 (1600)
        let ebr1 = &mut disk[1100 * 512..1101 * 512];
        ebr1[446 + 4] = 0x06;
        ebr1[446 + 8..446 + 12].copy_from_slice(&63u32.to_le_bytes());
        ebr1[446 + 12..446 + 16].copy_from_slice(&400u32.to_le_bytes());
        ebr1[462 + 4] = 0x05;
        ebr1[462 + 8..462 + 12].copy_from_slice(&500u32.to_le_bytes());
        ebr1[462 + 12..462 + 16].copy_from_slice(&500u32.to_le_bytes());
        ebr1[510] = 0x55;
        ebr1[511] = 0xAA;

        // EBR #2 at sector 1600 -> Logical #2 at +63 (1663), end of chain
        let ebr2 = &mut disk[1600 * 512..1601 * 512];
        ebr2[446 + 4] = 0x0C;
        ebr2[446 + 8..446 + 12].copy_from_slice(&63u32.to_le_bytes());
        ebr2[446 + 12..446 + 16].copy_from_slice(&300u32.to_le_bytes());
        ebr2[510] = 0x55;
        ebr2[511] = 0xAA;

        // Sector 63: FAT32 BPB
        let dbr = &mut disk[63 * 512..64 * 512];
        dbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        dbr[3..11].copy_from_slice(b"MSDOS5.0");
        dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        dbr[13] = 1;
        dbr[14..16].copy_from_slice(&32u16.to_le_bytes());
        dbr[16] = 2;
        dbr[21] = 0xF8;
        dbr[28..32].copy_from_slice(&63u32.to_le_bytes());
        dbr[32..36].copy_from_slice(&1000u32.to_le_bytes());
        dbr[36..40].copy_from_slice(&100u32.to_le_bytes());
        dbr[44..48].copy_from_slice(&2u32.to_le_bytes());
        dbr[48..50].copy_from_slice(&1u16.to_le_bytes());
        dbr[50..52].copy_from_slice(&6u16.to_le_bytes());
        dbr[67..71].copy_from_slice(&0xABCD_1234u32.to_le_bytes());
        dbr[71..82].copy_from_slice(b"SEATOOL_VOL");
        dbr[82..90].copy_from_slice(b"FAT32   ");
        dbr[510] = 0x55;
        dbr[511] = 0xAA;

        // Orphan FAT1 signature at sector 95 (63 + 32)
        disk[95 * 512..95 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);

        // FDT directory sector at sector 295 (63 + 32 + 2*100) with LFN + deleted 0xE5 SFN
        let fdt = &mut disk[295 * 512..296 * 512];
        // LFN entry 0: "hello.txt"
        fdt[0] = 0x41;
        let lfn_chars: Vec<u16> = "hello.txt".encode_utf16().chain(std::iter::once(0)).collect();
        let lfn_offs = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (i, &off) in lfn_offs.iter().enumerate() {
            let v = lfn_chars.get(i).copied().unwrap_or(0xFFFF);
            fdt[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        fdt[11] = 0x0F;
        // SFN entry 1: deleted 0xE5 "HELLO   TXT", cluster 5, size 125
        let sfn = &mut fdt[32..64];
        sfn[0..11].copy_from_slice(b"\xE5ELLO   TXT");
        sfn[11] = 0x20;
        sfn[26..28].copy_from_slice(&5u16.to_le_bytes());
        sfn[28..32].copy_from_slice(&125u32.to_le_bytes());

        // NTFS BPB at sector 500 + MFT Record at sector 516 (500 + 2*8)
        let nb = &mut disk[500 * 512..501 * 512];
        nb[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        nb[3..11].copy_from_slice(b"NTFS    ");
        nb[11..13].copy_from_slice(&512u16.to_le_bytes());
        nb[13] = 8;
        nb[40..48].copy_from_slice(&2000u64.to_le_bytes());
        nb[48..56].copy_from_slice(&2u64.to_le_bytes()); // MFT LCN 2 -> 500 + 16 = 516
        nb[56..64].copy_from_slice(&4u64.to_le_bytes());
        nb[64] = (-10i8) as u8; // 1024 B
        nb[68] = 1;
        nb[72..80].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        nb[510] = 0x55;
        nb[511] = 0xAA;

        // MFT FILE record at sector 516 (1024 B)
        let mft = &mut disk[516 * 512..518 * 512];
        mft[0..4].copy_from_slice(b"FILE");
        mft[4..6].copy_from_slice(&48u16.to_le_bytes());
        mft[6..8].copy_from_slice(&3u16.to_le_bytes());
        mft[20..22].copy_from_slice(&56u16.to_le_bytes());
        mft[22..24].copy_from_slice(&0x0001u16.to_le_bytes()); // InUse file
        mft[24..28].copy_from_slice(&160u32.to_le_bytes());
        mft[28..32].copy_from_slice(&1024u32.to_le_bytes());
        // Resident $DATA with ADS name "secret"
        let a = &mut mft[56..56 + 48];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&48u32.to_le_bytes());
        a[8] = 0; // resident
        a[9] = 6; // "secret"
        a[10..12].copy_from_slice(&24u16.to_le_bytes());
        a[16..20].copy_from_slice(&4u32.to_le_bytes()); // val_len = 4
        a[20..22].copy_from_slice(&36u16.to_le_bytes()); // val_off = 36
        for (i, u) in "secret".encode_utf16().enumerate() {
            a[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        a[36..40].copy_from_slice(b"DATA");
        mft[104..108].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        // UTF-16LE needle at sector 700
        let needle_u16: Vec<u8> = "关键取证线索"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        disk[700 * 512 + 16..700 * 512 + 16 + needle_u16.len()].copy_from_slice(&needle_u16);

        disk
    }

    #[test]
    fn truncated_exports_cannot_pass_readback_or_replace_an_existing_copy() {
        struct ShortDevice {
            readable: usize,
            info: crate::types::ContainerInfo,
        }
        impl VirtualBlockDevice for ShortDevice {
            fn sector_size(&self) -> u32 { 4096 }
            fn logical_size(&self) -> u64 { 8192 }
            fn container_info(&self) -> &crate::types::ContainerInfo { &self.info }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
                let n = self.readable.saturating_sub(offset as usize).min(buf.len()).min(37);
                for (i, byte) in buf[..n].iter_mut().enumerate() {
                    *byte = ((offset + i as u64) / 512) as u8;
                }
                Ok(n)
            }
        }
        let mut dev = ShortDevice { readable: 1024, info: Default::default() };
        let ws = TempDir::new().unwrap();
        let meta = create_case(ws.path(), "export", "tester").unwrap();
        let case_dir = PathBuf::from(meta.case_dir);
        let exports = case_dir.join("exports");
        fs::write(exports.join("prev.dd"), b"prior evidence").unwrap();

        assert!(export_raw_dd_image(&dev, &case_dir, "tester", None, Some("prev.dd"), true, |_, _, _| {}).is_err());
        assert!(export_raw_range_from_device(&dev, &case_dir, "tester", 512, 1024, None).is_err());
        assert_eq!(fs::read(exports.join("prev.dd")).unwrap(), b"prior evidence");
        assert_eq!(fs::read_dir(&exports).unwrap().count(), 1);

        dev.readable = 8192;
        let result = export_raw_dd_image(&dev, &case_dir, "tester", Some((1, 8, 2)), Some("prev.dd"), true, |_, _, _| {}).unwrap();
        assert_eq!(result.verified_match, Some(true));
        assert_eq!(result.total_bytes, 1024);
        let bytes = fs::read(&result.record.export_abs_path).unwrap();
        assert_eq!(&bytes[..512], &[8; 512]);
        assert_eq!(&bytes[512..], &[9; 512]);
        assert_eq!(fs::read(exports.join("prev.dd")).unwrap(), b"prior evidence");
    }

    #[test]
    fn templates_modulo_search_and_read_only_exports_work_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("workbench.dd");
        fs::write(&img_path, build_test_disk_image()).unwrap();
        let dev = open_image_device(&img_path).unwrap();

        // 1. MBR + EBR 2-hop chain
        let mbr = parse_sector_template(dev.as_ref(), 0, SectorTemplateKind::Mbr).unwrap();
        assert!(mbr.summary.contains("2 个有效 MBR 表项"));
        let ebr = parse_sector_template(dev.as_ref(), 0, SectorTemplateKind::EbrChain).unwrap();
        assert!(ebr.summary.contains("2 个逻辑分区"));
        assert!(ebr.fields.iter().any(|f| f.value.contains("#1163")));
        assert!(ebr.fields.iter().any(|f| f.value.contains("#1663")));

        // 2. FAT32 BPB & FDT directory with LFN + deleted 0xE5
        let fat = parse_sector_template(dev.as_ref(), 63, SectorTemplateKind::Auto).unwrap();
        assert_eq!(fat.template_kind, SectorTemplateKind::FatBpb);
        assert!(fat.summary.contains("FAT1 #95") && fat.summary.contains("FDT #295"));
        let fdt = parse_sector_template(dev.as_ref(), 295, SectorTemplateKind::FatDir).unwrap();
        assert!(fdt.fields.iter().any(|f| f.name.contains("hello.txt") && f.value.contains("首簇 #5")));

        // 3. NTFS BPB & MFT Record with ADS ":secret"
        let ntfs = parse_sector_template(dev.as_ref(), 500, SectorTemplateKind::Auto).unwrap();
        assert_eq!(ntfs.template_kind, SectorTemplateKind::NtfsBpb);
        assert!(ntfs.summary.contains("$MFT LBA #516"));
        let mft = parse_sector_template(dev.as_ref(), 516, SectorTemplateKind::Auto).unwrap();
        assert_eq!(mft.template_kind, SectorTemplateKind::MftRecord);
        assert!(mft.fields.iter().any(|f| f.value.contains(":secret")));

        // 4. Modulo raw hex search: 55 AA at offset % 512 == 510, F8FFFF0F at offset % 512 == 0
        let (sig_hits, _) = search_raw_bytes_on_device(
            dev.as_ref(),
            &RawSearchQuery {
                query: "55 AA".to_string(),
                mode: RawSearchMode::Hex,
                encoding: TextEncoding::Auto,
                case_insensitive: false,
                offset_mod: Some(512),
                offset_rem: Some(510),
                start_offset: 0,
                max_hits: 50,
                max_scan_bytes: None,
                context_bytes: None,
            },
            None,
            |_, _| {},
        )
        .unwrap();
        let sectors: Vec<u64> = sig_hits.iter().map(|h| h.sector).collect();
        assert_eq!(sectors, vec![0, 63, 500, 1100, 1600]);

        let (fat_hits, _) = search_raw_bytes_on_device(
            dev.as_ref(),
            &RawSearchQuery {
                query: "F8FFFF0F".to_string(),
                mode: RawSearchMode::Hex,
                encoding: TextEncoding::Auto,
                case_insensitive: false,
                offset_mod: Some(512),
                offset_rem: Some(0),
                start_offset: 0,
                max_hits: 10,
                max_scan_bytes: None,
                context_bytes: None,
            },
            None,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(fat_hits.len(), 1);
        assert_eq!(fat_hits[0].sector, 95);

        // 5. Multi-encoding UTF-16LE text search
        let (txt_hits, _) = search_raw_bytes_on_device(
            dev.as_ref(),
            &RawSearchQuery {
                query: "关键取证线索".to_string(),
                mode: RawSearchMode::Text,
                encoding: TextEncoding::Utf16Le,
                case_insensitive: false,
                offset_mod: None,
                offset_rem: None,
                start_offset: 0,
                max_hits: 10,
                max_scan_bytes: None,
                context_bytes: None,
            },
            None,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(txt_hits.len(), 1);
        assert_eq!(txt_hits[0].sector, 700);
        assert_eq!(txt_hits[0].sector_offset, 16);

        // 6. Isolated raw block export + full RAW .dd export with dual-hash verification
        let ws = TempDir::new().unwrap();
        let meta = create_case(ws.path(), "wb", "tester").unwrap();
        let case_dir = PathBuf::from(&meta.case_dir);
        let blk = export_raw_range_from_device(
            dev.as_ref(),
            &case_dir,
            "tester",
            63 * 512,
            512,
            Some("dbr_63.bin"),
        )
        .unwrap();
        assert_eq!(blk.record.size_bytes, 512);
        assert_eq!(blk.md5.len(), 32);
        assert!(Path::new(&blk.record.export_abs_path).is_file());

        let dd = export_raw_dd_image(
            dev.as_ref(),
            &case_dir,
            "tester",
            Some((1, 63, 1000)),
            Some("part1.dd"),
            true,
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(dd.verified_match, Some(true));
        assert_eq!(dd.total_bytes, 1000 * 512);
        assert_eq!(dd.target_md5.as_deref(), Some(dd.source_md5.as_str()));
    }

    #[test]
    fn parses_ext4_esp32_templates_and_multi_query_aho_corasick_with_zero_skip() {
        let mut disk = vec![0u8; 256 * 512];

        // Sector 10: EXT4 superblock at +1024 (sector 12 overall) inside partition at LBA 10
        let sb_off = 12 * 512;
        disk[sb_off..sb_off + 4].copy_from_slice(&4096u32.to_le_bytes()); // inodes
        disk[sb_off + 0x04..sb_off + 0x08].copy_from_slice(&8192u32.to_le_bytes()); // blocks
        disk[sb_off + 0x18..sb_off + 0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096B block
        disk[sb_off + 0x20..sb_off + 0x24].copy_from_slice(&8192u32.to_le_bytes());
        disk[sb_off + 0x28..sb_off + 0x2C].copy_from_slice(&2048u32.to_le_bytes());
        disk[sb_off + 0x38..sb_off + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        disk[sb_off + 0x78..sb_off + 0x82].copy_from_slice(b"lvm_ext4_v");

        // Sector 20: ESP32 Partition Table (0xAA 0x50 entries + 0xEB 0xEB MD5 tail)
        let esp_off = 20 * 512;
        disk[esp_off] = 0xAA;
        disk[esp_off + 1] = 0x50;
        disk[esp_off + 2] = 0x01; // data
        disk[esp_off + 3] = 0x02; // nvs
        disk[esp_off + 4..esp_off + 8].copy_from_slice(&0x9000u32.to_le_bytes());
        disk[esp_off + 8..esp_off + 12].copy_from_slice(&0x5000u32.to_le_bytes());
        disk[esp_off + 12..esp_off + 15].copy_from_slice(b"nvs");
        disk[esp_off + 32] = 0xEB;
        disk[esp_off + 33] = 0xEB;

        // Multi-query markers separated by large all-zero gap
        disk[40 * 512..40 * 512 + 12].copy_from_slice(b"ALPHA_NEEDLE");
        disk[200 * 512..200 * 512 + 11].copy_from_slice(b"beta_needle");

        let ws = TempDir::new().unwrap();
        let raw_p = ws.path().join("templates.img");
        fs::write(&raw_p, &disk).unwrap();
        let dev = crate::block_dev::open_image_device(&raw_p).unwrap();

        let ext4_parsed = parse_sector_template(dev.as_ref(), 10, SectorTemplateKind::Auto).unwrap();
        assert_eq!(ext4_parsed.template_kind, SectorTemplateKind::Ext4Superblock);
        assert!(ext4_parsed.summary.contains("4096B"));

        let esp_parsed = parse_sector_template(dev.as_ref(), 20, SectorTemplateKind::Auto).unwrap();
        assert_eq!(esp_parsed.template_kind, SectorTemplateKind::Esp32Pt);
        assert!(esp_parsed.fields.iter().any(|f| f.name.contains("nvs")));

        let out = search_raw_bytes_multi_on_device(
            dev.as_ref(),
            &["ALPHA_NEEDLE".to_string(), "BETA_NEEDLE".to_string()],
            &RawSearchQuery {
                query: String::new(),
                mode: RawSearchMode::Text,
                encoding: TextEncoding::Ascii,
                case_insensitive: true,
                offset_mod: None,
                offset_rem: None,
                start_offset: 0,
                max_hits: 10,
                max_scan_bytes: None,
                context_bytes: Some(16),
            },
            None,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(out.hits.len(), 2);
        assert_eq!(out.hits[0].sector, 40);
        assert_eq!(out.hits[1].sector, 200);
    }

    #[test]
    fn all_ff_and_zero_sectors_do_not_misclassify_as_x86_mbr() {
        let mut disk = vec![0xFFu8; 2 * 512];
        disk[512..1024].fill(0x00);
        let ws = TempDir::new().unwrap();
        let raw_p = ws.path().join("erased.img");
        fs::write(&raw_p, &disk).unwrap();
        let dev = crate::block_dev::open_image_device(&raw_p).unwrap();

        for lba in [0u64, 1u64] {
            let auto_p = parse_sector_template(dev.as_ref(), lba, SectorTemplateKind::Auto).unwrap();
            assert!(!auto_p.summary.contains("含有效 x86 引导代码"), "{auto_p:?}");
            let mbr_p =
                parse_sector_template(dev.as_ref(), lba, SectorTemplateKind::Mbr)
                    .unwrap();
            assert!(!mbr_p.summary.contains("含有效 x86 引导代码"), "{mbr_p:?}");
        }
    }
}
