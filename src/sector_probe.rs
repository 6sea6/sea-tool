//! 底层容器识别、扇区体检（0x1FE 签名检查）、512 字节备份 DBR 扫描与 BPB 数学换算模块
//! 严格遵守只读原则：所有容器句柄仅以只读方式打开，重定位仅在内存中更新虚拟偏移起点。

use crate::types::{
    BpbMetrics, CandidateDbr, ContainerInfo, KeyValuePair, PartitionInfo, SectorSegment,
    VolumeAnalysis,
};
use ewf::EwfReader;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

pub const SECTOR_SIZE: u64 = 512;

/// 只读抽象镜像流接口：屏蔽 RAW/DD、Fixed/Dynamic VHD 与 E01 压缩取证容器差异
pub trait ImageStream: Send + Sync {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    fn logical_size(&self) -> u64;
    fn container_info(&self) -> &ContainerInfo;

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.read_at(offset + done as u64, &mut buf[done..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "读取扇区时超出镜像逻辑边界",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// 针对任意分区/DBR 起点的只读 Seek+Read 切片适配器（供 ntfs crate 直接挂载读取）
pub struct PartitionSlice<'a> {
    stream: &'a dyn ImageStream,
    base_offset: u64,
    length: u64,
    cursor: u64,
}

impl<'a> PartitionSlice<'a> {
    pub fn new(stream: &'a dyn ImageStream, base_offset: u64, length: u64) -> Self {
        let max_len = stream.logical_size().saturating_sub(base_offset);
        Self {
            stream,
            base_offset,
            length: length.min(max_len),
            cursor: 0,
        }
    }
}

impl<'a> Read for PartitionSlice<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let avail = (self.length - self.cursor) as usize;
        let to_read = buf.len().min(avail);
        let n = self
            .stream
            .read_at(self.base_offset + self.cursor, &mut buf[..to_read])?;
        self.cursor += n as u64;
        Ok(n)
    }
}

impl<'a> Seek for PartitionSlice<'a> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next: i128 = match pos {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(d) => self.length as i128 + d as i128,
            SeekFrom::Current(d) => self.cursor as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "试图将只读分区游标定位到负偏移",
            ));
        }
        self.cursor = next as u64;
        Ok(self.cursor)
    }
}

fn positioned_read(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut total = 0usize;
        while total < buf.len() {
            match file.seek_read(&mut buf[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut total = 0usize;
        while total < buf.len() {
            match file.read_at(&mut buf[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}

struct RawStream {
    file: File,
    logical_size: u64,
    info: ContainerInfo,
}

impl ImageStream for RawStream {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let max_len = ((self.logical_size - offset) as usize).min(buf.len());
        positioned_read(&self.file, offset, &mut buf[..max_len])
    }

    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }
}

struct DynamicVhdMeta {
    block_size: u32,
    bitmap_bytes: u32,
    bat: Vec<u32>,
}

struct VhdStream {
    file: File,
    logical_size: u64,
    dynamic: Option<DynamicVhdMeta>,
    info: ContainerInfo,
}

impl ImageStream for VhdStream {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(buf.len());
        let Some(dyn_meta) = &self.dynamic else {
            // Fixed VHD: 数据区从文件偏移 0 连续映射到逻辑字节 [0..logical_size)
            return positioned_read(&self.file, offset, &mut buf[..to_read]);
        };

        let mut done = 0usize;
        let block_size = dyn_meta.block_size as u64;
        while done < to_read {
            let cur = offset + done as u64;
            let block_idx = (cur / block_size) as usize;
            let in_block = cur % block_size;
            let chunk_len = ((block_size - in_block) as usize).min(to_read - done);

            if block_idx >= dyn_meta.bat.len() || dyn_meta.bat[block_idx] == u32::MAX {
                buf[done..done + chunk_len].fill(0);
                done += chunk_len;
                continue;
            }

            let block_file_base = (dyn_meta.bat[block_idx] as u64) * SECTOR_SIZE;
            // Dynamic VHD 每个数据块前有一个扇区对齐的位图区
            let mut sector_offset_in_chunk = 0usize;
            while sector_offset_in_chunk < chunk_len {
                let abs_in_block = in_block + sector_offset_in_chunk as u64;
                let sec_in_block = (abs_in_block / SECTOR_SIZE) as usize;
                let off_in_sec = (abs_in_block % SECTOR_SIZE) as usize;
                let piece = (SECTOR_SIZE as usize - off_in_sec)
                    .min(chunk_len - sector_offset_in_chunk);

                let mut bm_byte = [0u8; 1];
                let bm_byte_idx = sec_in_block / 8;
                let bm_bit_mask = 1u8 << (7 - (sec_in_block % 8));
                if (bm_byte_idx as u32) < dyn_meta.bitmap_bytes {
                    let _ = positioned_read(&self.file, block_file_base + bm_byte_idx as u64, &mut bm_byte)?;
                }
                if (bm_byte[0] & bm_bit_mask) == 0 {
                    buf[done + sector_offset_in_chunk..done + sector_offset_in_chunk + piece].fill(0);
                } else {
                    let data_pos = block_file_base
                        + dyn_meta.bitmap_bytes as u64
                        + (sec_in_block as u64) * SECTOR_SIZE
                        + off_in_sec as u64;
                    let n = positioned_read(
                        &self.file,
                        data_pos,
                        &mut buf[done + sector_offset_in_chunk..done + sector_offset_in_chunk + piece],
                    )?;
                    if n < piece {
                        buf[done + sector_offset_in_chunk + n..done + sector_offset_in_chunk + piece]
                            .fill(0);
                    }
                }
                sector_offset_in_chunk += piece;
            }
            done += chunk_len;
        }
        Ok(to_read)
    }

    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }
}

struct EwfStream {
    reader: Arc<EwfReader>,
    logical_size: u64,
    info: ContainerInfo,
}

impl ImageStream for EwfStream {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let max_len = ((self.logical_size - offset) as usize).min(buf.len());
        self.reader
            .read_at(&mut buf[..max_len], offset)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("E01 读取失败: {e}")))
    }

    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }
}

/// 严格以只读方式识别并打开 RAW/DD/IMG、Fixed/Dynamic VHD 或 E01 取证容器。
pub fn open_image_stream(path: &Path) -> Result<Box<dyn ImageStream>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(false)
        .open(path)
        .map_err(|e| format!("只读打开证据镜像失败 ({}): {e}", path.display()))?;

    let meta = file
        .metadata()
        .map_err(|e| format!("读取镜像文件大小失败: {e}"))?;
    let file_len = meta.len();
    if file_len == 0 {
        return Err("证据文件长度为 0 字节，无法挂载解析。".to_string());
    }

    let mut head = [0u8; 16];
    let head_len = positioned_read(&file, 0, &mut head)
        .map_err(|e| format!("读取镜像头部字节失败: {e}"))?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // 1. 识别 EWF / E01 容器（EVF 头签名 `EVF 09 0D 0A FF 00`）
    let is_evf_sig = head_len >= 8
        && (&head[..8] == b"EVF\x09\x0d\x0a\xff\x00"
            || &head[..8] == b"LVF\x09\x0d\x0a\xff\x00"
            || &head[..8] == b"EVF2\x0d\x0a\x81\x00");
    if is_evf_sig || matches!(ext.as_str(), "e01" | "ex01" | "l01") {
        if !is_evf_sig {
            return Err("扩展名为 EWF 取证镜像，但未检测到有效的 EVF 文件头签名（文件可能已损坏或非 E01 容器）。".to_string());
        }
        let reader = EwfReader::open(path)
            .map_err(|e| format!("E01 容器解析失败（文件可能被截断或校验损坏）: {e}"))?;
        let logical_size = reader.total_size();
        if logical_size < SECTOR_SIZE {
            return Err("E01 容器内嵌逻辑磁盘大小异常（不足 512 字节）。".to_string());
        }
        let stored = reader.stored_hashes();
        let embedded_md5 = stored.md5.map(hex::encode);
        let (md5_verified, status_text) = match reader.verify() {
            Ok(vr) => match vr.md5_match {
                Some(true) => (
                    Some(true),
                    format!("采集 MD5 一致通过 ({})", hex::encode(vr.computed_md5)),
                ),
                Some(false) => (
                    Some(false),
                    format!(
                        "采集 MD5 校验不一致（内嵌 {}, 实算 {}）",
                        embedded_md5.as_deref().unwrap_or("-"),
                        hex::encode(vr.computed_md5)
                    ),
                ),
                None => (
                    None,
                    format!(
                        "E01 未内嵌采集 MD5（实算 {}）",
                        hex::encode(vr.computed_md5)
                    ),
                ),
            },
            Err(e) => (None, format!("E01 内嵌哈希核对受限: {e}")),
        };
        return Ok(Box::new(EwfStream {
            reader: Arc::new(reader),
            logical_size,
            info: ContainerInfo {
                format_name: "EWF (.E01)".to_string(),
                logical_size,
                e01_evf_signature: Some("EVF 09 0D 0A FF 00".to_string()),
                e01_embedded_md5: embedded_md5,
                e01_md5_verified: md5_verified,
                e01_md5_status_text: Some(status_text),
                ..Default::default()
            },
        }));
    }

    // 2. 识别 VHD 容器（末尾 512 字节 `conectix` Footer）
    if file_len >= 512 {
        let mut footer = [0u8; 512];
        let fn_read = positioned_read(&file, file_len - 512, &mut footer)
            .map_err(|e| format!("读取 VHD 末尾页脚失败: {e}"))?;
        if fn_read == 512 && &footer[0..8] == b"conectix" {
            let current_size = u64::from_be_bytes(footer[48..56].try_into().unwrap());
            let data_offset = u64::from_be_bytes(footer[16..24].try_into().unwrap());
            let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());

            if disk_type == 2 {
                // Fixed VHD
                let raw_data_len = file_len - 512;
                if raw_data_len < SECTOR_SIZE || raw_data_len < current_size {
                    return Err(format!(
                        "Fixed VHD 镜像已截断（Footer 声明 {current_size} 字节，实际数据区仅 {raw_data_len} 字节）。"
                    ));
                }
                let logical_size = if current_size > 0 { current_size } else { raw_data_len };
                return Ok(Box::new(VhdStream {
                    file,
                    logical_size,
                    dynamic: None,
                    info: ContainerInfo {
                        format_name: "Fixed VHD".to_string(),
                        logical_size,
                        e01_evf_signature: None,
                        e01_embedded_md5: None,
                        e01_md5_verified: None,
                        e01_md5_status_text: None,
                        ..Default::default()
                    },
                }));
            } else if disk_type == 3 {
                // Dynamic VHD
                if data_offset + 1024 > file_len - 512 {
                    return Err("Dynamic VHD 头部偏移越界（镜像已截断）。".to_string());
                }
                let mut dyn_hdr = [0u8; 1024];
                positioned_read(&file, data_offset, &mut dyn_hdr)
                    .map_err(|e| format!("读取 Dynamic VHD cxsparse 头失败: {e}"))?;
                if &dyn_hdr[0..8] != b"cxsparse" {
                    return Err("Dynamic VHD 缺少 cxsparse 块分配头签名。".to_string());
                }
                let table_offset = u64::from_be_bytes(dyn_hdr[16..24].try_into().unwrap());
                let max_entries = u32::from_be_bytes(dyn_hdr[28..32].try_into().unwrap()) as usize;
                let block_size = u32::from_be_bytes(dyn_hdr[32..36].try_into().unwrap());
                if block_size == 0 || (block_size as u64) % SECTOR_SIZE != 0 {
                    return Err("Dynamic VHD 块大小非法。".to_string());
                }
                let bat_bytes = max_entries.saturating_mul(4);
                if table_offset + bat_bytes as u64 > file_len - 512 {
                    return Err("Dynamic VHD BAT 分配表被截断。".to_string());
                }
                let mut bat_raw = vec![0u8; bat_bytes];
                positioned_read(&file, table_offset, &mut bat_raw)
                    .map_err(|e| format!("读取 Dynamic VHD BAT 表失败: {e}"))?;
                let mut bat = Vec::with_capacity(max_entries);
                for chunk in bat_raw.chunks_exact(4) {
                    bat.push(u32::from_be_bytes(chunk.try_into().unwrap()));
                }
                let sectors_per_block = block_size / SECTOR_SIZE as u32;
                let raw_bm_bytes = (sectors_per_block + 7) / 8;
                let bitmap_bytes = ((raw_bm_bytes + 511) / 512) * 512;
                return Ok(Box::new(VhdStream {
                    file,
                    logical_size: current_size,
                    dynamic: Some(DynamicVhdMeta {
                        block_size,
                        bitmap_bytes,
                        bat,
                    }),
                    info: ContainerInfo {
                        format_name: "Dynamic VHD".to_string(),
                        logical_size: current_size,
                        e01_evf_signature: None,
                        e01_embedded_md5: None,
                        e01_md5_verified: None,
                        e01_md5_status_text: None,
                        ..Default::default()
                    },
                }));
            } else {
                return Err(format!("暂不支持的 VHD 磁盘类型代码: {disk_type}"));
            }
        }
    }

    if ext == "vhd" {
        return Err("VHD 镜像未检测到有效的末尾 conectix Footer 签名（文件可能已截断或非 VHD 格式）。".to_string());
    }

    // 3. RAW / DD / IMG 原始扇区镜像
    if file_len < SECTOR_SIZE {
        return Err(format!(
            "镜像文件过小（仅 {file_len} 字节，不足单扇区 512 字节），无法作为磁盘镜像解析。"
        ));
    }
    Ok(Box::new(RawStream {
        file,
        logical_size: file_len,
        info: ContainerInfo {
            format_name: format!("RAW (.{})", if ext.is_empty() { "raw" } else { &ext }),
            logical_size: file_len,
            e01_evf_signature: None,
            e01_embedded_md5: None,
            e01_md5_verified: None,
            e01_md5_status_text: None,
            ..Default::default()
        },
    }))
}

fn read_sector(stream: &dyn ImageStream, sector: u64) -> Option<[u8; 512]> {
    let offset = sector.checked_mul(SECTOR_SIZE)?;
    if offset + SECTOR_SIZE > stream.logical_size() {
        return None;
    }
    let mut buf = [0u8; 512];
    stream.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// 依据 FAT/NTFS 引导扇区 BPB 参数精准核算各关键物理扇区号：
/// - FAT1 = DBR + Reserved
/// - FAT2 = FAT1 + SectorsPerFAT
/// - FDT = DBR + Reserved + NumFATs * SectorsPerFAT（FAT32 则为根目录首簇物理扇区）
/// - DataStart = FDT + ceil(RootEntries * 32 / BytesPerSector)
pub fn parse_bpb_at_sector(stream: &dyn ImageStream, dbr_sector: u64) -> Option<BpbMetrics> {
    let sec = read_sector(stream, dbr_sector)?;
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }

    let bytes_per_sector = u16_le(&sec[11..13]) as u32;
    let sectors_per_cluster = sec[13] as u32;
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() || sectors_per_cluster > 128 {
        return None;
    }

    // 1. 尝试解析 NTFS DBR（OEM ID == "NTFS    "）
    if &sec[3..11] == b"NTFS    " {
        let total_sectors = u64_le(&sec[40..48]);
        let mft_lcn = u64_le(&sec[48..56]);
        let mft_mirr_lcn = u64_le(&sec[56..64]);
        let raw_rec = sec[64] as i8;
        let mft_record_size = if raw_rec < 0 {
            1u32 << ((-raw_rec) as u32)
        } else {
            (raw_rec as u32) * sectors_per_cluster * bytes_per_sector
        };
        if total_sectors == 0 || mft_lcn == 0 {
            return None;
        }
        let sector_factor = (bytes_per_sector as u64) / SECTOR_SIZE;
        let mft_start_sector = dbr_sector + mft_lcn * (sectors_per_cluster as u64) * sector_factor;
        let mft_mirr_start_sector =
            dbr_sector + mft_mirr_lcn * (sectors_per_cluster as u64) * sector_factor;

        // 验证 $MFT 真实位置必须存在 "FILE" 记录头，排除卷尾备份引导扇区误判
        let mut mft_sig = [0u8; 4];
        let mft_byte_off = mft_start_sector.checked_mul(SECTOR_SIZE)?;
        if stream.read_at(mft_byte_off, &mut mft_sig).ok()? < 4 || &mft_sig != b"FILE" {
            return None;
        }

        return Some(BpbMetrics {
            fs_kind: "NTFS".to_string(),
            dbr_sector,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors: u16_le(&sec[14..16]) as u32,
            num_fats: 0,
            sectors_per_fat: 0,
            root_entries: 0,
            root_cluster: 0,
            total_sectors,
            fat1_sector: None,
            fat2_sector: None,
            fdt_sector: None,
            data_start_sector: None,
            mft_start_sector: Some(mft_start_sector),
            mft_mirr_start_sector: Some(mft_mirr_start_sector),
            mft_record_size: Some(mft_record_size),
            ..Default::default()
        });
    }

    // 2. 尝试解析 FAT12 / FAT16 / FAT32 DBR
    if sec[0] != 0xEB && sec[0] != 0xE9 {
        return None;
    }
    let reserved_sectors = u16_le(&sec[14..16]) as u32;
    let num_fats = sec[16];
    let root_entries = u16_le(&sec[17..19]) as u32;
    let total_16 = u16_le(&sec[19..21]) as u64;
    let media = sec[21];
    let spf_16 = u16_le(&sec[22..24]) as u64;
    let total_32 = u32_le(&sec[32..36]) as u64;
    let spf_32 = u32_le(&sec[36..40]) as u64;
    let root_cluster = u32_le(&sec[44..48]);

    if reserved_sectors == 0 || !(1..=4).contains(&num_fats) {
        return None;
    }
    if !matches!(media, 0xF0 | 0xF8..=0xFF) {
        return None;
    }

    let total_sectors = if total_16 != 0 { total_16 } else { total_32 };
    let sectors_per_fat = if spf_16 != 0 { spf_16 } else { spf_32 };
    if total_sectors == 0 || sectors_per_fat == 0 {
        return None;
    }

    let root_dir_sectors =
        ((root_entries as u64) * 32 + (bytes_per_sector as u64 - 1)) / (bytes_per_sector as u64);
    let fat_total = (num_fats as u64) * sectors_per_fat;
    let min_meta = reserved_sectors as u64 + fat_total + root_dir_sectors;
    if total_sectors <= min_meta {
        return None;
    }

    let has_fat16_label = &sec[0x36..0x39] == b"FAT";
    let has_fat32_label = &sec[0x52..0x57] == b"FAT32";
    let has_ext_sig = sec[0x26] == 0x28 || sec[0x26] == 0x29 || sec[0x42] == 0x28 || sec[0x42] == 0x29;
    if !has_fat16_label && !has_fat32_label && !has_ext_sig {
        return None;
    }

    let fat1_sector = dbr_sector + reserved_sectors as u64;
    let fat2_sector = if num_fats >= 2 {
        fat1_sector + sectors_per_fat
    } else {
        fat1_sector
    };
    if fat1_sector * SECTOR_SIZE >= stream.logical_size() {
        return None;
    }

    let data_clusters = (total_sectors - min_meta) / (sectors_per_cluster as u64);
    let fs_kind = if spf_16 == 0 || root_entries == 0 {
        "FAT32".to_string()
    } else if data_clusters < 4085 {
        "FAT12".to_string()
    } else {
        "FAT16".to_string()
    };

    let (fdt_sector, data_start_sector) = if fs_kind == "FAT32" {
        let data_start = dbr_sector + reserved_sectors as u64 + fat_total;
        let rc = if root_cluster >= 2 { root_cluster } else { 2 };
        let fdt = data_start + ((rc - 2) as u64) * (sectors_per_cluster as u64);
        (fdt, data_start)
    } else {
        let fdt = dbr_sector + reserved_sectors as u64 + fat_total;
        let data_start = fdt + root_dir_sectors;
        (fdt, data_start)
    };

    Some(BpbMetrics {
        fs_kind,
        dbr_sector,
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        num_fats,
        sectors_per_fat,
        root_entries,
        root_cluster,
        total_sectors,
        fat1_sector: Some(fat1_sector),
        fat2_sector: Some(fat2_sector),
        fdt_sector: Some(fdt_sector),
        data_start_sector: Some(data_start_sector),
        mft_start_sector: None,
        mft_mirr_start_sector: None,
        mft_record_size: None,
        ..Default::default()
    })
}

fn parse_mbr_partitions(stream: &dyn ImageStream, sector0: &[u8; 512]) -> Vec<PartitionInfo> {
    let total_sectors = stream.logical_size() / SECTOR_SIZE;
    let mut parts = Vec::new();
    for idx in 0..4 {
        let off = 0x1BE + idx * 16;
        let boot_flag = sector0[off];
        let part_type = sector0[off + 4];
        let start_lba = u32_le(&sector0[off + 8..off + 12]) as u64;
        let count = u32_le(&sector0[off + 12..off + 16]) as u64;
        if part_type == 0 || start_lba == 0 || count == 0 {
            continue;
        }
        if boot_flag != 0x00 && boot_flag != 0x80 {
            continue;
        }
        if start_lba >= total_sectors {
            continue;
        }
        let type_desc = match part_type {
            0x01 => "FAT12".to_string(),
            0x04 | 0x06 | 0x0E => "FAT16".to_string(),
            0x07 => "NTFS / exFAT".to_string(),
            0x0B | 0x0C => "FAT32".to_string(),
            0xEE => "GPT 保护分区".to_string(),
            other => format!("MBR 类型 0x{other:02X}"),
        };
        parts.push(PartitionInfo {
            index: parts.len() + 1,
            start_sector: start_lba,
            sector_count: count.min(total_sectors - start_lba),
            type_desc,
            bootable: boot_flag == 0x80,
        });
    }
    parts
}

fn parse_gpt_partitions(stream: &dyn ImageStream) -> Vec<PartitionInfo> {
    let Some(hdr) = read_sector(stream, 1) else {
        return Vec::new();
    };
    if &hdr[0..8] != b"EFI PART" {
        return Vec::new();
    }
    let part_lba = u64_le(&hdr[72..80]);
    let num_entries = u32_le(&hdr[80..84]).min(128) as usize;
    let entry_size = u32_le(&hdr[84..88]) as usize;
    if entry_size < 128 || entry_size > 512 {
        return Vec::new();
    }
    let mut table = vec![0u8; num_entries * entry_size];
    if stream.read_at(part_lba * SECTOR_SIZE, &mut table).is_err() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    for i in 0..num_entries {
        let e = &table[i * entry_size..(i + 1) * entry_size];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64_le(&e[32..40]);
        let last_lba = u64_le(&e[40..48]);
        if first_lba == 0 || last_lba < first_lba {
            continue;
        }
        parts.push(PartitionInfo {
            index: parts.len() + 1,
            start_sector: first_lba,
            sector_count: last_lba - first_lba + 1,
            type_desc: "GPT 分区".to_string(),
            bootable: false,
        });
    }
    parts
}

/// 按 `offset % 512 == 510` 顺序流式扫描镜像中的有效 `55 AA` 引导扇区（DBR）候选集合。
/// 采用 4 MB 流式分块读取，防止内存溢出。
pub fn scan_candidate_dbrs(
    stream: &dyn ImageStream,
    primary_hint: Option<u64>,
) -> Vec<CandidateDbr> {
    const SCAN_CHUNK: usize = 4 * 1024 * 1024;
    let logical_size = stream.logical_size();
    let total_sectors = logical_size / SECTOR_SIZE;
    let mut found: BTreeMap<u64, BpbMetrics> = BTreeMap::new();

    let mut buf = vec![0u8; SCAN_CHUNK];
    let mut sec_idx: u64 = 0;
    while sec_idx < total_sectors {
        let remain_bytes = ((total_sectors - sec_idx) * SECTOR_SIZE) as usize;
        let to_read = remain_bytes.min(SCAN_CHUNK);
        let Ok(n) = stream.read_at(sec_idx * SECTOR_SIZE, &mut buf[..to_read]) else {
            break;
        };
        let sectors_read = n / (SECTOR_SIZE as usize);
        if sectors_read == 0 {
            break;
        }
        for i in 0..sectors_read {
            let s = &buf[i * 512..(i + 1) * 512];
            if s[510] == 0x55 && s[511] == 0xAA {
                let candidate_sec = sec_idx + i as u64;
                if let Some(bpb) = parse_bpb_at_sector(stream, candidate_sec) {
                    found.insert(candidate_sec, bpb);
                }
            }
        }
        sec_idx += sectors_read as u64;
    }

    found
        .into_iter()
        .map(|(sec, bpb)| {
            let is_primary = primary_hint == Some(sec);
            let role = if is_primary {
                "主引导扇区"
            } else {
                "备份/候选 DBR"
            };
            CandidateDbr {
                sector: sec,
                label: format!("#{sec} · {} ({role})", bpb.fs_kind),
                fs_kind: bpb.fs_kind,
                is_primary_active: is_primary,
            }
        })
        .collect()
}

/// 根据当前激活的 BPB 生成水平扇区分布条与按文件系统裁剪的双列键值参数
pub fn build_structure_presentation(
    container: &ContainerInfo,
    bpb: &BpbMetrics,
) -> (Vec<SectorSegment>, Vec<KeyValuePair>) {
    let mut segments = Vec::new();
    let mut params = Vec::new();

    if bpb.fs_kind == "NTFS" {
        if bpb.dbr_sector > 0 {
            segments.push(SectorSegment {
                name: "MBR/保留".to_string(),
                start_sector: 0,
                sector_count: bpb.dbr_sector,
                color_hex: "#DBEAFE".to_string(),
                border_color_hex: "#93C5FD".to_string(),
            });
        }
        let mft_sec = bpb.mft_start_sector.unwrap_or(bpb.dbr_sector + 8);
        segments.push(SectorSegment {
            name: "NTFS DBR".to_string(),
            start_sector: bpb.dbr_sector,
            sector_count: (mft_sec.saturating_sub(bpb.dbr_sector)).max(1),
            color_hex: "#DBEAFE".to_string(),
            border_color_hex: "#93C5FD".to_string(),
        });
        let mft_span = ((bpb.sectors_per_cluster as u64) * 16).max(64);
        segments.push(SectorSegment {
            name: "$MFT".to_string(),
            start_sector: mft_sec,
            sector_count: mft_span,
            color_hex: "#FEF3C7".to_string(),
            border_color_hex: "#FCD34D".to_string(),
        });
        let used_end = mft_sec + mft_span;
        let rem = bpb
            .dbr_sector
            .saturating_add(bpb.total_sectors)
            .saturating_sub(used_end)
            .max(1);
        segments.push(SectorSegment {
            name: "数据区".to_string(),
            start_sector: used_end,
            sector_count: rem,
            color_hex: "#F1F5F9".to_string(),
            border_color_hex: "#CBD5E1".to_string(),
        });

        let cluster_bytes = bpb.bytes_per_sector * bpb.sectors_per_cluster;
        params.push(KeyValuePair {
            key: "文件系统".to_string(),
            value: "NTFS".to_string(),
        });
        params.push(KeyValuePair {
            key: "DBR 起始扇区".to_string(),
            value: format!("#{}", bpb.dbr_sector),
        });
        params.push(KeyValuePair {
            key: "每扇区字节数".to_string(),
            value: format!("{} B", bpb.bytes_per_sector),
        });
        params.push(KeyValuePair {
            key: "簇大小".to_string(),
            value: format!("{} B ({} 扇区)", cluster_bytes, bpb.sectors_per_cluster),
        });
        if let Some(mft) = bpb.mft_start_sector {
            params.push(KeyValuePair {
                key: "$MFT 起始扇区".to_string(),
                value: format!("#{mft}"),
            });
        }
        if let Some(mirr) = bpb.mft_mirr_start_sector {
            params.push(KeyValuePair {
                key: "$MFTMirr 起始扇区".to_string(),
                value: format!("#{mirr}"),
            });
        }
    } else {
        if bpb.dbr_sector > 0 {
            segments.push(SectorSegment {
                name: "MBR".to_string(),
                start_sector: 0,
                sector_count: bpb.dbr_sector,
                color_hex: "#DBEAFE".to_string(),
                border_color_hex: "#93C5FD".to_string(),
            });
        }
        segments.push(SectorSegment {
            name: "保留区/DBR".to_string(),
            start_sector: bpb.dbr_sector,
            sector_count: bpb.reserved_sectors as u64,
            color_hex: "#DBEAFE".to_string(),
            border_color_hex: "#93C5FD".to_string(),
        });
        if let Some(f1) = bpb.fat1_sector {
            segments.push(SectorSegment {
                name: "FAT1".to_string(),
                start_sector: f1,
                sector_count: bpb.sectors_per_fat,
                color_hex: "#DFF5F2".to_string(),
                border_color_hex: "#99F6E4".to_string(),
            });
        }
        if bpb.num_fats >= 2 {
            if let Some(f2) = bpb.fat2_sector {
                segments.push(SectorSegment {
                    name: "FAT2".to_string(),
                    start_sector: f2,
                    sector_count: bpb.sectors_per_fat,
                    color_hex: "#DFF5F2".to_string(),
                    border_color_hex: "#99F6E4".to_string(),
                });
            }
        }
        let fdt_sec = bpb.fdt_sector.unwrap_or(bpb.dbr_sector);
        let data_sec = bpb.data_start_sector.unwrap_or(fdt_sec);
        let fdt_span = if bpb.fs_kind == "FAT32" {
            bpb.sectors_per_cluster as u64
        } else {
            data_sec.saturating_sub(fdt_sec).max(1)
        };
        segments.push(SectorSegment {
            name: "FDT 根目录".to_string(),
            start_sector: fdt_sec,
            sector_count: fdt_span,
            color_hex: "#FEF3C7".to_string(),
            border_color_hex: "#FCD34D".to_string(),
        });
        let data_rem = bpb
            .dbr_sector
            .saturating_add(bpb.total_sectors)
            .saturating_sub(data_sec)
            .max(1);
        segments.push(SectorSegment {
            name: "数据簇区".to_string(),
            start_sector: data_sec,
            sector_count: data_rem,
            color_hex: "#F1F5F9".to_string(),
            border_color_hex: "#CBD5E1".to_string(),
        });

        params.push(KeyValuePair {
            key: "文件系统".to_string(),
            value: bpb.fs_kind.clone(),
        });
        params.push(KeyValuePair {
            key: "DBR 起始扇区".to_string(),
            value: format!("#{}", bpb.dbr_sector),
        });
        params.push(KeyValuePair {
            key: "每扇区字节数".to_string(),
            value: format!("{} B", bpb.bytes_per_sector),
        });
        params.push(KeyValuePair {
            key: "每簇扇区数".to_string(),
            value: format!(
                "{} ({} B)",
                bpb.sectors_per_cluster,
                bpb.bytes_per_sector * bpb.sectors_per_cluster
            ),
        });
        params.push(KeyValuePair {
            key: "保留扇区数".to_string(),
            value: bpb.reserved_sectors.to_string(),
        });
        params.push(KeyValuePair {
            key: "FAT1 起始扇区".to_string(),
            value: format!("#{}", bpb.fat1_sector.unwrap_or(0)),
        });
        params.push(KeyValuePair {
            key: "FAT2 起始扇区".to_string(),
            value: if bpb.num_fats >= 2 {
                format!("#{}", bpb.fat2_sector.unwrap_or(0))
            } else {
                "无（单 FAT）".to_string()
            },
        });
        params.push(KeyValuePair {
            key: "FDT 根目录扇区".to_string(),
            value: format!("#{}", bpb.fdt_sector.unwrap_or(0)),
        });
        params.push(KeyValuePair {
            key: "数据区首扇区".to_string(),
            value: format!("#{}", bpb.data_start_sector.unwrap_or(0)),
        });
    }

    if let Some(evf) = &container.e01_evf_signature {
        params.push(KeyValuePair {
            key: "E01 EVF 头签名".to_string(),
            value: evf.clone(),
        });
    }
    if let Some(md5_st) = &container.e01_md5_status_text {
        params.push(KeyValuePair {
            key: "E01 采集 MD5 校验".to_string(),
            value: md5_st.clone(),
        });
    }

    (segments, params)
}

/// 探测整盘引导状态、分区与初始激活 DBR（支持首扇区 0x1FE 抹除自动回退与指定虚拟重定位扇区）
pub fn probe_volume(
    stream: &dyn ImageStream,
    override_dbr_sector: Option<u64>,
    tsk_status: String,
) -> Result<VolumeAnalysis, String> {
    let sector0 = read_sector(stream, 0)
        .ok_or_else(|| "无法读取镜像 0 号扇区（文件不足 512 字节）。".to_string())?;
    let sector0_sig_wiped = sector0[510] != 0x55 || sector0[511] != 0xAA;

    let mut partitions = parse_gpt_partitions(stream);
    if partitions.is_empty() {
        let mbr_parts = parse_mbr_partitions(stream, &sector0);
        // 过滤 GPT 保护分区占位项
        partitions = mbr_parts
            .into_iter()
            .filter(|p| p.type_desc != "GPT 保护分区")
            .collect();
    }

    // 检查 0 号扇区自身是否为超软盘引导卷（无 MBR 分区表）
    let sector0_is_dbr = parse_bpb_at_sector(stream, 0).is_some();
    let default_hint = if let Some(first_part) = partitions.first() {
        Some(first_part.start_sector)
    } else if sector0_is_dbr {
        Some(0)
    } else {
        None
    };

    let candidate_dbrs = scan_candidate_dbrs(stream, default_hint);
    if candidate_dbrs.is_empty() {
        return Err("未在镜像内探测到有效的 FAT/NTFS 引导扇区（DBR）或分区表：请确认该文件为有效磁盘取证镜像。".to_string());
    }

    let active_dbr_sector = if let Some(forced) = override_dbr_sector {
        if parse_bpb_at_sector(stream, forced).is_some() {
            forced
        } else {
            return Err(format!("指定重定位扇区 #{forced} 不是有效的引导扇区。"));
        }
    } else if let Some(hint) = default_hint {
        if candidate_dbrs.iter().any(|c| c.sector == hint) {
            hint
        } else {
            candidate_dbrs[0].sector
        }
    } else {
        candidate_dbrs[0].sector
    };

    let bpb = parse_bpb_at_sector(stream, active_dbr_sector)
        .ok_or_else(|| format!("解析扇区 #{active_dbr_sector} 的 BPB 参数失败。"))?;
    let (sector_segments, struct_params) =
        build_structure_presentation(stream.container_info(), &bpb);

    let mut anomaly_msgs = Vec::new();
    if sector0_sig_wiped {
        anomaly_msgs.push(format!(
            "检测到 0 号扇区 0x1FE..0x1FF 引导签名抹除（当前为 {:02X} {:02X}），已自动扫描并定位有效引导扇区 #{}。",
            sector0[510], sector0[511], active_dbr_sector
        ));
    }

    Ok(VolumeAnalysis {
        container: stream.container_info().clone(),
        sector0_sig_wiped,
        empty_volume_detected: false,
        has_boot_anomaly: sector0_sig_wiped,
        anomaly_message: anomaly_msgs.join(" "),
        partitions,
        candidate_dbrs,
        active_dbr_sector,
        bpb: Some(bpb),
        sector_segments,
        struct_params,
        tsk_status,
    })
}
