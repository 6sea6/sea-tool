//! Read-only linear file device & probes for volatile memory dumps (LiME/DMP/RAW) and standalone firmware/artifacts.

use crate::block_dev::{open_readonly, positioned_read};
use crate::container_scan::{scan_container_bytes, ZipBombLimits};
use crate::fs::{analyze_magic_header_impl, split_ext_and_parent};
use crate::rules_engine::RulesEngine;
use crate::strings_ioc::{
    extract_ioc_clues, extract_searchable_text, extract_strings_4kb, is_noise_namespace_url,
};
use crate::types::{
    encode_extents, ContainerInfo, EvidenceTag, ForensicFileEntry, IocClue, IocHitRecord,
    KeyValuePair, PartitionInfo, SectorSegment, VirtualBlockDevice, VolumeAnalysis,
};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Read-only linear byte device supporting files of any size >= 1 byte (e.g. memory dumps, firmware, `.apk`).
#[derive(Debug)]
pub struct LinearFileDevice {
    file: File,
    backing: Vec<PathBuf>,
    info: ContainerInfo,
    logical_size: u64,
}

impl LinearFileDevice {
    pub fn open(path: &Path, label: &str) -> Result<Self, String> {
        let file = open_readonly(path)?;
        let len = file
            .metadata()
            .map_err(|e| format!("读取文件元数据失败: {e}"))?
            .len();
        if len == 0 {
            return Err("证据文件长度为 0 字节，无法只读打开。".to_string());
        }
        let info = ContainerInfo {
            format_name: label.to_string(),
            logical_size: len,
            logical_sector_size: 512,
            ..Default::default()
        };
        Ok(Self {
            file,
            backing: vec![path.to_path_buf()],
            info,
            logical_size: len,
        })
    }
}

impl VirtualBlockDevice for LinearFileDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn backing_paths(&self) -> &[PathBuf] {
        &self.backing
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.logical_size - offset) as usize;
        positioned_read(&self.file, offset, &mut buf[..want])
            .map_err(|e| format!("读取线性证据字节失败: {e}"))
    }
}

#[derive(Debug, Clone)]
pub struct LimeRange {
    pub file_data_offset: u64,
    pub phys_start: u64,
    pub phys_end: u64,
    pub len: u64,
}

/// Parses LiME (`0x4C694D45` little-endian `EMiL`) 32-byte range headers sequentially.
pub fn parse_lime_ranges(dev: &dyn VirtualBlockDevice) -> Vec<LimeRange> {
    let total = dev.logical_size();
    let mut ranges = Vec::new();
    let mut cursor = 0u64;
    let mut hdr = [0u8; 32];

    while cursor + 32 <= total && ranges.len() < 1024 {
        if dev.read_exact_at(cursor, &mut hdr).is_err() {
            break;
        }
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if magic != 0x4C69_4D45 {
            break;
        }
        let _version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let s_addr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let e_addr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        if e_addr < s_addr {
            break;
        }
        let len = e_addr.saturating_sub(s_addr).saturating_add(1);
        let data_off = cursor + 32;
        if data_off.saturating_add(len) > total {
            break;
        }
        ranges.push(LimeRange {
            file_data_offset: data_off,
            phys_start: s_addr,
            phys_end: e_addr,
            len,
        });
        cursor = data_off.saturating_add(len);
    }
    ranges
}

/// Probes a volatile memory dump (`LiME` / Windows crash dump / raw RAM) into `VolumeAnalysis`,
/// virtual segment `ForensicFileEntry` records, and optional IOC hits.
pub fn probe_memory_dump(
    dev: &dyn VirtualBlockDevice,
    path: &Path,
    source_id: &str,
    scan_iocs: bool,
    rules: &RulesEngine,
) -> (VolumeAnalysis, Vec<ForensicFileEntry>, Vec<IocHitRecord>) {
    let total_size = dev.logical_size();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("memory.dmp")
        .to_string();
    let mut head = [0u8; 32];
    let _ = dev.read_at(0, &mut head);

    let lime_ranges = parse_lime_ranges(dev);
    let mem_kind = if !lime_ranges.is_empty() {
        "LiME Linux Memory Dump"
    } else if head.starts_with(b"PAGEDU64") || head.starts_with(b"PAGEDUMP") {
        "Windows Kernel Crash Dump"
    } else if head.starts_with(b"MDMP") {
        "Windows Minidump (MDMP)"
    } else {
        "Raw Volatile Memory Image"
    };

    let mut partitions = Vec::new();
    let mut segments = Vec::new();
    let mut files = Vec::new();
    let mut iocs = Vec::new();

    if !lime_ranges.is_empty() {
        for (idx, r) in lime_ranges.iter().enumerate() {
            let start_sec = r.file_data_offset / 512;
            let sec_cnt = r.len.div_ceil(512);
            partitions.push(PartitionInfo {
                index: idx + 1,
                start_sector: start_sec,
                sector_count: sec_cnt,
                type_desc: format!("LiME RAM 0x{:X}..0x{:X}", r.phys_start, r.phys_end),
                bootable: false,
            });
            segments.push(SectorSegment {
                name: format!("RAM#{} (0x{:X})", idx + 1, r.phys_start),
                start_sector: start_sec,
                sector_count: sec_cnt.max(1),
                color_hex: "#0F766E".to_string(),
                border_color_hex: "#0A4F4A".to_string(),
            });
        }
        // Create one unified entry + per-range entries so investigator can read any segment or whole dump
        let runs: Vec<(u64, u64, u64)> = {
            let mut acc = 0u64;
            lime_ranges
                .iter()
                .map(|r| {
                    let item = (acc, r.file_data_offset, r.len);
                    acc += r.len;
                    item
                })
                .collect()
        };
        let payload_len: u64 = lime_ranges.iter().map(|r| r.len).sum();
        files.push(ForensicFileEntry {
            id: 1,
            source_id: source_id.to_string(),
            path: format!("/{file_name}"),
            parent_dir: "/".to_string(),
            name: file_name.clone(),
            extension: path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("lime")
                .to_ascii_lowercase(),
            size: payload_len,
            status_label: "内存镜像".to_string(),
            physical_location: format!("LiME ({} 段)", lime_ranges.len()),
            header_hex_16: head[..16]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
            header_magic_desc: mem_kind.to_string(),
            sha256: "Pending".to_string(),
            fs_kind: "LiME".to_string(),
            first_sector: Some(0),
            extent_blob: encode_extents(&runs),
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            ..Default::default()
        });
    } else {
        let sec_cnt = total_size.div_ceil(512).max(1);
        partitions.push(PartitionInfo {
            index: 0,
            start_sector: 0,
            sector_count: sec_cnt,
            type_desc: mem_kind.to_string(),
            bootable: false,
        });
        segments.push(SectorSegment {
            name: mem_kind.to_string(),
            start_sector: 0,
            sector_count: sec_cnt,
            color_hex: "#0F766E".to_string(),
            border_color_hex: "#0A4F4A".to_string(),
        });
        files.push(ForensicFileEntry {
            id: 1,
            source_id: source_id.to_string(),
            path: format!("/{file_name}"),
            parent_dir: "/".to_string(),
            name: file_name.clone(),
            extension: path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("dmp")
                .to_ascii_lowercase(),
            size: total_size,
            status_label: "内存镜像".to_string(),
            physical_location: "Offset 0x0".to_string(),
            header_hex_16: head[..16]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
            header_magic_desc: mem_kind.to_string(),
            sha256: "Pending".to_string(),
            fs_kind: "RAM".to_string(),
            first_sector: Some(0),
            extent_blob: encode_extents(&[(0, 0, total_size)]),
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            ..Default::default()
        });
    }

    if scan_iocs {
        const CHUNK: usize = 2 * 1024 * 1024;
        const OVERLAP: usize = 4096;
        let max_scan = total_size.min(512 * 1024 * 1024);
        let mut off = 0u64;
        let mut seen = std::collections::HashSet::new();
        while off < max_scan && iocs.len() < 10_000 {
            let win_len = ((max_scan - off) as usize).min(CHUNK + OVERLAP);
            let mut buf = vec![0u8; win_len];
            let Ok(n) = dev.read_at(off, &mut buf) else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.truncate(n);
            for mut hit in rules.scan_bytes(&buf, Some(1), Some(off)) {
                if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                    continue;
                }
                let abs_off = off + hit.file_offset;
                if seen.insert((hit.category.clone(), hit.value.clone(), abs_off)) {
                    hit.source_id = source_id.to_string();
                    hit.file_id = Some(1);
                    hit.file_offset = abs_off;
                    hit.disk_offset = Some(abs_off);
                    if let Some(f) = files.first_mut() {
                        if !f
                            .iocs
                            .iter()
                            .any(|c| c.category == hit.category && c.value == hit.value)
                        {
                            f.iocs.push(IocClue {
                                category: hit.category.clone(),
                                value: hit.value.clone(),
                            });
                        }
                    }
                    iocs.push(hit);
                }
            }
            if n <= OVERLAP || off + (CHUNK as u64) >= max_scan {
                break;
            }
            off += CHUNK as u64;
        }
        for (i, h) in iocs.iter_mut().enumerate() {
            h.id = (i + 1) as u64;
        }
    }

    let vol = VolumeAnalysis {
        container: ContainerInfo {
            format_name: mem_kind.to_string(),
            logical_size: total_size,
            logical_sector_size: 512,
            ..Default::default()
        },
        sector0_sig_wiped: false,
        empty_volume_detected: false,
        has_boot_anomaly: false,
        anomaly_message: String::new(),
        partitions,
        candidate_dbrs: Vec::new(),
        active_dbr_sector: 0,
        bpb: None,
        sector_segments: segments,
        struct_params: vec![
            KeyValuePair {
                key: "内存格式".to_string(),
                value: mem_kind.to_string(),
            },
            KeyValuePair {
                key: "内存总规模".to_string(),
                value: format!("{total_size} B"),
            },
            KeyValuePair {
                key: "识别段数".to_string(),
                value: lime_ranges.len().max(1).to_string(),
            },
        ],
        tsk_status: format!("Memory ({mem_kind})"),
    };

    (vol, files, iocs)
}

/// Probes a standalone binary/firmware/APK artifact into `VolumeAnalysis`, 1 `ForensicFileEntry`, and `IocHitRecord`s.
pub fn probe_standalone_artifact(
    dev: &dyn VirtualBlockDevice,
    path: &Path,
    source_id: &str,
    rules: &RulesEngine,
) -> (VolumeAnalysis, Vec<ForensicFileEntry>, Vec<IocHitRecord>) {
    let total_size = dev.logical_size();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.bin")
        .to_string();
    let full_path = format!("/{file_name}");
    let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);

    let read_cap = total_size.min(32 * 1024 * 1024) as usize;
    let mut raw = vec![0u8; read_cap];
    let n = dev.read_at(0, &mut raw).unwrap_or(0);
    raw.truncate(n);

    let (header_hex_16, header_magic_desc, sig_mismatch, sig_mismatch_detail) =
        analyze_magic_header_impl(&raw, &extension);

    let sha256 = hex::encode(Sha256::digest(&raw));
    let md5 = Some(hex::encode(Md5::digest(&raw)));
    let blake3_hex = Some(blake3::hash(&raw).to_hex().to_string());

    let (strings_preview, has_visible_strings) = extract_strings_4kb(&raw[..raw.len().min(4096)]);
    let mut searchable_text = extract_searchable_text(&raw);
    let mut doc_metadata = Vec::new();
    let mut iocs = rules.scan_bytes(&raw, Some(1), Some(0));
    let mut clues = extract_ioc_clues(&searchable_text);

    if raw.starts_with(b"PK\x03\x04") || raw.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        if let Ok(cscan) = scan_container_bytes(&raw, &disp_name, &ZipBombLimits::default(), Some(rules)) {
            if !cscan.extracted_text.trim().is_empty() {
                if !searchable_text.is_empty() {
                    searchable_text.push('\n');
                }
                searchable_text.push_str(&cscan.extracted_text);
            }
            for (k, v) in cscan.metadata {
                doc_metadata.push(KeyValuePair { key: k, value: v });
            }
            for hit in cscan.iocs {
                if !iocs
                    .iter()
                    .any(|h| h.category == hit.category && h.value == hit.value)
                {
                    iocs.push(hit);
                }
            }
            for c in cscan.ioc_clues {
                if !clues.iter().any(|x| x.category == c.category && x.value == c.value) {
                    clues.push(c);
                }
            }
        }
    }

    iocs.retain(|h| !(h.category == "URL" && is_noise_namespace_url(&h.value)));
    for (idx, h) in iocs.iter_mut().enumerate() {
        h.id = (idx + 1) as u64;
        h.source_id = source_id.to_string();
        h.file_id = Some(1);
        if !clues.iter().any(|c| c.category == h.category && c.value == h.value) {
            clues.push(IocClue {
                category: h.category.clone(),
                value: h.value.clone(),
            });
        }
    }

    let entry = ForensicFileEntry {
        id: 1,
        source_id: source_id.to_string(),
        path: full_path,
        parent_dir,
        name: disp_name,
        extension,
        size: total_size,
        status_label: if sig_mismatch {
            "单件 · 签名不符".to_string()
        } else {
            "单件".to_string()
        },
        sig_mismatch,
        sig_mismatch_detail,
        physical_location: "Offset 0x0".to_string(),
        header_hex_16,
        header_magic_desc: header_magic_desc.clone(),
        sha256,
        strings_preview,
        has_visible_strings,
        searchable_text,
        iocs: clues,
        tag: EvidenceTag::None,
        fs_kind: "ARTIFACT".to_string(),
        first_sector: Some(0),
        extent_blob: encode_extents(&[(0, 0, total_size)]),
        recoverability_state: "Intact".to_string(),
        integrity_pct: 100,
        blake3: blake3_hex,
        md5,
        doc_metadata,
        ..Default::default()
    };

    let sec_cnt = total_size.div_ceil(512).max(1);
    let vol = VolumeAnalysis {
        container: ContainerInfo {
            format_name: format!("Standalone Artifact ({header_magic_desc})"),
            logical_size: total_size,
            logical_sector_size: 512,
            ..Default::default()
        },
        sector0_sig_wiped: false,
        empty_volume_detected: false,
        has_boot_anomaly: false,
        anomaly_message: String::new(),
        partitions: vec![PartitionInfo {
            index: 0,
            start_sector: 0,
            sector_count: sec_cnt,
            type_desc: header_magic_desc.clone(),
            bootable: false,
        }],
        candidate_dbrs: Vec::new(),
        active_dbr_sector: 0,
        bpb: None,
        sector_segments: vec![SectorSegment {
            name: format!("{file_name} ({total_size} B)"),
            start_sector: 0,
            sector_count: sec_cnt,
            color_hex: "#0F766E".to_string(),
            border_color_hex: "#0A4F4A".to_string(),
        }],
        struct_params: vec![
            KeyValuePair {
                key: "单件文件名".to_string(),
                value: file_name,
            },
            KeyValuePair {
                key: "魔数识别".to_string(),
                value: header_magic_desc,
            },
            KeyValuePair {
                key: "大小".to_string(),
                value: format!("{total_size} B"),
            },
        ],
        tsk_status: "Standalone Artifact".to_string(),
    };

    (vol, vec![entry], iocs)
}
