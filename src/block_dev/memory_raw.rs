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
    let mut extra_params: Vec<KeyValuePair> = Vec::new();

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
        // Index /mem.lime with raw 1:1 linear extent so search_raw_bytes offsets align with file reads,
        // plus one segment entry per LiME RAM payload range.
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
            size: total_size,
            status_label: "内存镜像".to_string(),
            physical_location: format!("LiME Raw 1:1 ({} 段)", lime_ranges.len()),
            header_hex_16: head[..16]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
            header_magic_desc: mem_kind.to_string(),
            sha256: "Pending".to_string(),
            fs_kind: "LiME".to_string(),
            first_sector: Some(0),
            extent_blob: encode_extents(&[(0, 0, total_size)]),
            recoverability_state: "Intact".to_string(),
            integrity_pct: 100,
            ..Default::default()
        });
        for (idx, r) in lime_ranges.iter().enumerate() {
            let seg_name = format!("ram_{idx}_0x{:X}.bin", r.phys_start);
            files.push(ForensicFileEntry {
                id: idx + 2,
                source_id: source_id.to_string(),
                path: format!("/lime_segments/{seg_name}"),
                parent_dir: "/lime_segments".to_string(),
                name: seg_name,
                extension: "bin".to_string(),
                size: r.len,
                status_label: "内存段".to_string(),
                physical_location: format!(
                    "LiME RAM#{} 0x{:X}..0x{:X} @0x{:X}",
                    idx + 1,
                    r.phys_start,
                    r.phys_end,
                    r.file_data_offset
                ),
                header_magic_desc: "LiME RAM Segment Payload".to_string(),
                sha256: "Pending".to_string(),
                fs_kind: "LiME".to_string(),
                part_start_sector: r.file_data_offset / 512,
                first_sector: Some(r.file_data_offset / 512),
                partition_index: idx + 1,
                extent_blob: encode_extents(&[(0, r.file_data_offset, r.len)]),
                recoverability_state: "Intact".to_string(),
                integrity_pct: 100,
                ..Default::default()
            });
        }
    } else {
        let mut parsed_pagedump = false;
        if head.starts_with(b"PAGEDU64") && total_size >= 8192 {
            let mut hdr = vec![0u8; 8192];
            if dev.read_at(0, &mut hdr).unwrap_or(0) >= 0x1000 {
                let u32_at = |o: usize| u32::from_le_bytes(hdr[o..o + 4].try_into().unwrap());
                let u64_at = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
                let major = u32_at(0x08);
                let minor = u32_at(0x0C);
                let dtb = u64_at(0x10);
                let pfn_db = u64_at(0x18);
                let ps_loaded = u64_at(0x20);
                let ps_active = u64_at(0x28);
                let num_procs = u32_at(0x34);
                let kdbg = u64_at(0x80);
                let num_runs = u64_at(0x88);
                let num_pages = u64_at(0x90);
                let sys_time_ft = u64_at(0xFA8);

                extra_params.push(KeyValuePair {
                    key: "Windows 构建版本".to_string(),
                    value: format!("Major {major} · Build {minor} · CPUs {num_procs}"),
                });
                extra_params.push(KeyValuePair {
                    key: "内核页目录基址 (DTB)".to_string(),
                    value: format!("0x{dtb:X}"),
                });
                extra_params.push(KeyValuePair {
                    key: "KdDebuggerDataBlock".to_string(),
                    value: format!("0x{kdbg:X}"),
                });
                extra_params.push(KeyValuePair {
                    key: "PsActiveProcessHead".to_string(),
                    value: format!("0x{ps_active:X}"),
                });
                extra_params.push(KeyValuePair {
                    key: "PsLoadedModuleList".to_string(),
                    value: format!("0x{ps_loaded:X}"),
                });
                extra_params.push(KeyValuePair {
                    key: "MmPfnDatabase".to_string(),
                    value: format!("0x{pfn_db:X}"),
                });
                if sys_time_ft > 116_444_736_000_000_000 {
                    let unix_100ns = sys_time_ft - 116_444_736_000_000_000;
                    let secs = (unix_100ns / 10_000_000) as i64;
                    let nsecs = ((unix_100ns % 10_000_000) * 100) as u32;
                    if let Some(utc_dt) = chrono::DateTime::from_timestamp(secs, nsecs) {
                        let utc_plus_8 = utc_dt + chrono::Duration::hours(8);
                        extra_params.push(KeyValuePair {
                            key: "系统转储时间 (UTC)".to_string(),
                            value: utc_dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                        });
                        extra_params.push(KeyValuePair {
                            key: "系统转储时间 (UTC+8)".to_string(),
                            value: utc_plus_8.format("%Y-%m-%d-%H:%M:%S").to_string(),
                        });
                    }
                }
                if (1..=512).contains(&num_runs) && 0x98 + (num_runs as usize) * 16 <= 0xFA0 {
                    extra_params.push(KeyValuePair {
                        key: "物理内存页数 / 段数".to_string(),
                        value: format!("{num_pages} pages ({num_runs} runs)"),
                    });
                    let mut file_off = 8192u64;
                    for r_idx in 0..(num_runs as usize).min(64) {
                        let base_page = u64_at(0x98 + r_idx * 16);
                        let page_cnt = u64_at(0x98 + r_idx * 16 + 8);
                        let run_bytes = page_cnt.saturating_mul(4096);
                        let start_sec = file_off / 512;
                        let sec_cnt = run_bytes.div_ceil(512).max(1);
                        let phys_start = base_page.saturating_mul(4096);
                        let phys_end = phys_start.saturating_add(run_bytes);
                        partitions.push(PartitionInfo {
                            index: r_idx + 1,
                            start_sector: start_sec,
                            sector_count: sec_cnt,
                            type_desc: format!("Physical RAM 0x{phys_start:X}..0x{phys_end:X}"),
                            bootable: false,
                        });
                        segments.push(SectorSegment {
                            name: format!("RAM#{} (0x{phys_start:X})", r_idx + 1),
                            start_sector: start_sec,
                            sector_count: sec_cnt,
                            color_hex: "#0F766E".to_string(),
                            border_color_hex: "#0A4F4A".to_string(),
                        });
                        file_off = file_off.saturating_add(run_bytes);
                    }
                    parsed_pagedump = true;
                }
            }
        }
        if !parsed_pagedump {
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
        }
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

    let mut struct_params = vec![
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
            value: if lime_ranges.is_empty() {
                partitions.len().max(1).to_string()
            } else {
                lime_ranges.len().to_string()
            },
        },
    ];
    struct_params.extend(extra_params);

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
        struct_params,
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

    let mut entries = vec![entry];
    let sec_cnt = total_size.div_ceil(512).max(1);
    let mut partitions = vec![PartitionInfo {
        index: 0,
        start_sector: 0,
        sector_count: sec_cnt,
        type_desc: header_magic_desc.clone(),
        bootable: false,
    }];
    let mut sector_segments = vec![SectorSegment {
        name: format!("{file_name} ({total_size} B)"),
        start_sector: 0,
        sector_count: sec_cnt,
        color_hex: "#0F766E".to_string(),
        border_color_hex: "#0A4F4A".to_string(),
    }];
    let mut struct_params = vec![
        KeyValuePair {
            key: "单件文件名".to_string(),
            value: file_name,
        },
        KeyValuePair {
            key: "魔数识别".to_string(),
            value: header_magic_desc.clone(),
        },
        KeyValuePair {
            key: "大小".to_string(),
            value: format!("{total_size} B"),
        },
    ];
    let mut tsk_status = "Standalone Artifact".to_string();
    let mut format_name = format!("Standalone Artifact ({header_magic_desc})");

    if let Some((pt_off, esp_parts, lfs_files)) =
        crate::parsers::binary_inspect::extract_esp32_flash_index(&raw)
    {
        partitions.clear();
        sector_segments.clear();
        format_name = "ESP32 Flash Image".to_string();
        tsk_status = format!("ESP32 Flash ({} partitions, {} LittleFS files)", esp_parts.len(), lfs_files.len());
        struct_params.push(KeyValuePair {
            key: "ESP32 分区表偏移".to_string(),
            value: format!("0x{pt_off:X}"),
        });
        struct_params.push(KeyValuePair {
            key: "ESP32 分区数量".to_string(),
            value: esp_parts.len().to_string(),
        });
        struct_params.push(KeyValuePair {
            key: "LittleFS 提取文件数".to_string(),
            value: lfs_files.len().to_string(),
        });

        let mut next_fid = 2usize;
        let mut next_ioc_id = (iocs.len() + 1) as u64;
        let mut push_indexed_slice = |full_path: String,
                                      fs_kind: &str,
                                      bytes_slice: &[u8],
                                      runs: Vec<(u64, u64, u64)>,
                                      p_idx: usize,
                                      phys_loc: String| {
            let fid = next_fid;
            next_fid += 1;
            let (pdir, name, ext) = split_ext_and_parent(&full_path);
            let (hhex, hmagic, sig_mm, sig_mm_detail) = analyze_magic_header_impl(bytes_slice, &ext);
            let sha = hex::encode(Sha256::digest(bytes_slice));
            let f_md5 = Some(hex::encode(Md5::digest(bytes_slice)));
            let f_b3 = Some(blake3::hash(bytes_slice).to_hex().to_string());
            let (sprev, hvis) =
                extract_strings_4kb(&bytes_slice[..bytes_slice.len().min(4096)]);
            let stext = extract_searchable_text(bytes_slice);
            let mut f_clues = extract_ioc_clues(&stext);
            let first_disk_off = runs.first().map(|r| r.1).unwrap_or(0);
            for mut hit in rules.scan_bytes(bytes_slice, Some(fid), Some(first_disk_off)) {
                if hit.category == "URL" && is_noise_namespace_url(&hit.value) {
                    continue;
                }
                hit.id = next_ioc_id;
                next_ioc_id += 1;
                hit.source_id = source_id.to_string();
                hit.file_id = Some(fid);
                if !f_clues
                    .iter()
                    .any(|c| c.category == hit.category && c.value == hit.value)
                {
                    f_clues.push(IocClue {
                        category: hit.category.clone(),
                        value: hit.value.clone(),
                    });
                }
                iocs.push(hit);
            }
            let first_sec = runs.first().map(|r| r.1 / 512);
            entries.push(ForensicFileEntry {
                id: fid,
                source_id: source_id.to_string(),
                path: full_path,
                parent_dir: pdir,
                name,
                extension: ext,
                size: bytes_slice.len() as u64,
                status_label: if sig_mm {
                    "正常 · 签名不符".to_string()
                } else {
                    "正常".to_string()
                },
                sig_mismatch: sig_mm,
                sig_mismatch_detail: sig_mm_detail,
                physical_location: phys_loc,
                header_hex_16: hhex,
                header_magic_desc: hmagic,
                sha256: sha,
                strings_preview: sprev,
                has_visible_strings: hvis,
                searchable_text: stext,
                iocs: f_clues,
                tag: EvidenceTag::None,
                fs_kind: fs_kind.to_string(),
                part_start_sector: runs.first().map(|r| r.1 / 512).unwrap_or(0),
                first_sector: first_sec,
                partition_index: p_idx,
                extent_blob: encode_extents(&runs),
                recoverability_state: "Intact".to_string(),
                integrity_pct: 100,
                blake3: f_b3,
                md5: f_md5,
                ..Default::default()
            });
        };

        for (idx, p) in esp_parts.iter().enumerate() {
            let p_start = p.offset as usize;
            let p_end = p_start.saturating_add(p.size as usize).min(raw.len());
            let start_sec = (p.offset as u64) / 512;
            let p_secs = (p.size as u64).div_ceil(512).max(1);
            let ptype_label = match p.ptype {
                0x00 => "app",
                0x01 => "data",
                _ => "other",
            };
            partitions.push(PartitionInfo {
                index: idx + 1,
                start_sector: start_sec,
                sector_count: p_secs,
                type_desc: format!("ESP32 {} ({ptype_label}/0x{:02X})", p.label, p.subtype),
                bootable: false,
            });
            sector_segments.push(SectorSegment {
                name: format!("{} (0x{:X})", p.label, p.offset),
                start_sector: start_sec,
                sector_count: p_secs,
                color_hex: "#0F766E".to_string(),
                border_color_hex: "#0A4F4A".to_string(),
            });
            if p_start < raw.len() && p_end > p_start {
                let p_slice = &raw[p_start..p_end];
                push_indexed_slice(
                    format!("/partitions/{}.bin", p.label),
                    "ESP32_PART",
                    p_slice,
                    vec![(0, p_start as u64, p_slice.len() as u64)],
                    idx + 1,
                    format!("ESP32 {} @0x{:X}", p.label, p.offset),
                );
            }
        }

        for lf in &lfs_files {
            let mut file_bytes = Vec::with_capacity(lf.size);
            for &(_, d_off, d_len) in &lf.runs {
                let s = d_off as usize;
                let e = s.saturating_add(d_len as usize).min(raw.len());
                if s < raw.len() && e > s {
                    file_bytes.extend_from_slice(&raw[s..e]);
                }
            }
            let part_idx = esp_parts
                .iter()
                .position(|p| p.label == lf.partition_label)
                .map(|i| i + 1)
                .unwrap_or(0);
            let clean_rel = lf.path.trim_start_matches('/');
            let first_off = lf.runs.first().map(|r| r.1).unwrap_or(0);
            push_indexed_slice(
                format!("/littlefs/{}/{}", lf.partition_label, clean_rel),
                "LittleFS2",
                &file_bytes,
                lf.runs.clone(),
                part_idx,
                format!("LittleFS2 ({}) @0x{first_off:X}", lf.partition_label),
            );
        }
    }

    let vol = VolumeAnalysis {
        container: ContainerInfo {
            format_name,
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
        sector_segments,
        struct_params,
        tsk_status,
    };

    (vol, entries, iocs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::open_image_device;
    use crate::rules_engine::RulesEngine;
    use std::fs;
    use tempfile::TempDir;

    fn push_lfs_tag(blk: &mut [u8], pos: &mut usize, prev: &mut u32, type3: u16, id: u16, data: &[u8]) {
        let tag: u32 = ((type3 as u32 & 0x7FF) << 20)
            | ((id as u32 & 0x3FF) << 10)
            | (data.len() as u32 & 0x3FF);
        let raw = tag ^ *prev;
        *prev = tag;
        blk[*pos..*pos + 4].copy_from_slice(&raw.to_be_bytes());
        *pos += 4;
        blk[*pos..*pos + data.len()].copy_from_slice(data);
        *pos += data.len();
    }

    #[test]
    fn windows_pagedu64_header_extracts_timestamp_runs_and_kernel_addrs() {
        let mut dmp = vec![0u8; 8192];
        dmp[0..8].copy_from_slice(b"PAGEDU64");
        dmp[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
        dmp[0x0C..0x10].copy_from_slice(&26100u32.to_le_bytes());
        dmp[0x10..0x18].copy_from_slice(&0x1AA000u64.to_le_bytes());
        dmp[0x18..0x20].copy_from_slice(&0xFFFF_FA80_0000_0000u64.to_le_bytes());
        dmp[0x20..0x28].copy_from_slice(&0xFFFF_F800_1234_5000u64.to_le_bytes());
        dmp[0x28..0x30].copy_from_slice(&0xFFFF_F800_1234_6000u64.to_le_bytes());
        dmp[0x34..0x38].copy_from_slice(&4u32.to_le_bytes());
        dmp[0x80..0x88].copy_from_slice(&0xFFFF_F800_1234_0000u64.to_le_bytes());
        dmp[0x88..0x8C].copy_from_slice(&1u32.to_le_bytes()); // NumberOfRuns
        dmp[0x90..0x98].copy_from_slice(&2u64.to_le_bytes()); // NumberOfPages
        dmp[0x98..0xA0].copy_from_slice(&1u64.to_le_bytes()); // run0 base page
        dmp[0xA0..0xA8].copy_from_slice(&2u64.to_le_bytes()); // run0 page count
        // 2026-04-22 14:56:27 UTC = 134213433870000000 in 100ns since 1601-01-01
        let filetime_2026_04_22_145627z: u64 = 134_213_433_870_000_000;
        dmp[0xFA8..0xFB0].copy_from_slice(&filetime_2026_04_22_145627z.to_le_bytes());

        let ws = TempDir::new().unwrap();
        let dmp_path = ws.path().join("mem.dmp");
        fs::write(&dmp_path, &dmp).unwrap();
        let dev = open_image_device(&dmp_path).unwrap();
        let rules = RulesEngine::new_default();

        let (vol, _entries, _iocs) =
            probe_memory_dump(dev.as_ref(), &dmp_path, "src-mem", false, &rules);
        let joined: String = vol
            .struct_params
            .iter()
            .map(|kv| format!("{}={}", kv.key, kv.value))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Major 15") && joined.contains("26100"), "{joined}");
        assert!(joined.contains("2026-04-22 14:56:27 UTC"), "{joined}");
        assert!(joined.contains("2026-04-22-22:56:27"), "{joined}");
        assert!(joined.contains("PsActiveProcessHead"), "{joined}");
        assert!(joined.contains("2 pages (1 runs)"), "{joined}");
    }

    #[test]
    fn esp32_flash_indexes_partitions_and_littlefs_files_first_class() {
        let mut flash = vec![0xFFu8; 0x20000];
        let pt = 0x8000usize;
        flash[pt..pt + 2].copy_from_slice(&[0xAA, 0x50]);
        flash[pt + 2] = 0x01;
        flash[pt + 3] = 0x02;
        flash[pt + 4..pt + 8].copy_from_slice(&0x9000u32.to_le_bytes());
        flash[pt + 8..pt + 12].copy_from_slice(&0x5000u32.to_le_bytes());
        flash[pt + 12..pt + 15].copy_from_slice(b"nvs");

        let p2 = pt + 32;
        flash[p2..p2 + 2].copy_from_slice(&[0xAA, 0x50]);
        flash[p2 + 2] = 0x01;
        flash[p2 + 3] = 0x82; // spiffs/littlefs
        flash[p2 + 4..p2 + 8].copy_from_slice(&0x10000u32.to_le_bytes());
        flash[p2 + 8..p2 + 12].copy_from_slice(&0x10000u32.to_le_bytes());
        flash[p2 + 12..p2 + 18].copy_from_slice(b"spiffs");

        // LittleFS v2 block 0 in spiffs partition @ 0x10000
        let lfs = &mut flash[0x10000..0x11000];
        lfs[0..4].copy_from_slice(&1u32.to_le_bytes());
        let mut pos = 4usize;
        let mut prev = 0xFFFF_FFFFu32;
        push_lfs_tag(lfs, &mut pos, &mut prev, 0x000, 0, b"littlefs");
        push_lfs_tag(lfs, &mut pos, &mut prev, 0x001, 1, b"config.json");
        let cfg = br#"{"device":"ESP32-TEST"}"#;
        push_lfs_tag(lfs, &mut pos, &mut prev, 0x201, 1, cfg);

        let ws = TempDir::new().unwrap();
        let bin_path = ws.path().join("esp32_flash.bin");
        fs::write(&bin_path, &flash).unwrap();
        let dev = open_image_device(&bin_path).unwrap();
        let rules = RulesEngine::new_default();

        let (vol, entries, _iocs) =
            probe_standalone_artifact(dev.as_ref(), &bin_path, "src-esp", &rules);
        assert!(vol.partitions.len() >= 2, "{:?}", vol.partitions);
        assert!(entries.iter().any(|e| e.path == "/partitions/nvs.bin"), "{entries:?}");
        assert!(entries.iter().any(|e| e.path == "/partitions/spiffs.bin"), "{entries:?}");
        let cfg_entry = entries
            .iter()
            .find(|e| e.path == "/littlefs/spiffs/config.json")
            .expect("missing LittleFS config.json");
        assert_eq!(cfg_entry.size, cfg.len() as u64);
        assert!(!cfg_entry.extent_blob.is_empty());
    }

    #[test]
    fn lime_header_exposes_one_to_one_mem_lime_and_segment_entries() {
        let tmp = TempDir::new().unwrap();
        let lime_path = tmp.path().join("mem.lime");
        let mut raw = Vec::new();
        // LiME v1 header (32B): magic=0x4C694D45, ver=1, s_addr=0x1000, e_addr=0x11FF (512B), reserved=0
        raw.extend_from_slice(&0x4C69_4D45u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0x1000u64.to_le_bytes());
        raw.extend_from_slice(&0x11FFu64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&vec![0xABu8; 512]);
        fs::write(&lime_path, &raw).unwrap();

        let dev = open_image_device(&lime_path).unwrap();
        let rules = RulesEngine::default();
        let (vol, entries, _iocs) = probe_memory_dump(dev.as_ref(), &lime_path, "src-lime", false, &rules);
        assert!(vol.partitions.iter().any(|p| p.type_desc.contains("LiME")));

        let full = entries
            .iter()
            .find(|e| e.path == "/mem.lime")
            .expect("missing /mem.lime");
        assert_eq!(full.size, raw.len() as u64);
        assert_eq!(
            crate::types::decode_extents(&full.extent_blob).unwrap(),
            vec![(0u64, 0u64, raw.len() as u64)]
        );

        let seg = entries
            .iter()
            .find(|e| e.path.starts_with("/lime_segments/ram_0_0x1000"))
            .expect("missing segment entry");
        assert_eq!(seg.size, 512);
        assert_eq!(
            crate::types::decode_extents(&seg.extent_blob).unwrap(),
            vec![(0u64, 32u64, 512u64)]
        );
    }
}
