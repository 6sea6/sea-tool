//! Raw / 512e / 4Kn read-only block device with sparse range detection.

use crate::block_dev::{crc32_ieee, open_readonly, positioned_read};
use crate::types::{ContainerInfo, ExtentEntry, ExtentKind, ExtentMap, VirtualBlockDevice};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Read-only raw image virtual block device (supports 512B and 4Kn sector geometry).
#[derive(Debug)]
pub struct RawBlockDevice {
    file: Option<File>,
    info: ContainerInfo,
    logical_size: u64,
    sector_size: u32,
    extents: ExtentMap,
    disk_read_ops: AtomicU64,
}

impl RawBlockDevice {
    /// Placeholder constructor stub preserved for compatibility.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64, sector_size: u32) -> Self {
        Self {
            file: None,
            info,
            logical_size,
            sector_size,
            extents: ExtentMap::new(logical_size),
            disk_read_ops: AtomicU64::new(0),
        }
    }

    /// Opens a raw/DD/IMG disk image strictly read-only, detecting 512e/4Kn GPT geometry
    /// and extracting host sparse holes (`FSCTL_QUERY_ALLOCATED_RANGES` on Windows).
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = open_readonly(path)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("读取 RAW 镜像元数据失败: {e}"))?;
        let file_len = meta.len();
        if file_len < 512 {
            return Err(format!(
                "镜像文件过小（仅 {file_len} 字节，不足单扇区 512 字节），无法作为磁盘镜像解析。"
            ));
        }

        let sector_size = detect_raw_sector_size(&file, file_len);
        let extents = detect_raw_extents(&file, &meta, file_len);

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let label = if ext.is_empty() { "raw" } else { &ext };
        let geom_tag = if sector_size == 4096 { " [4Kn]" } else { "" };

        let info = ContainerInfo {
            format_name: format!("RAW (.{label}){geom_tag}"),
            logical_size: file_len,
            logical_sector_size: sector_size,
            ..Default::default()
        };

        Ok(Self {
            file: Some(file),
            info,
            logical_size: file_len,
            sector_size,
            extents,
            disk_read_ops: AtomicU64::new(0),
        })
    }

    /// Number of physical disk read calls issued by `read_at` (for sparse zero-skip verification).
    pub fn disk_read_ops(&self) -> u64 {
        self.disk_read_ops.load(Ordering::Relaxed)
    }
}

impl VirtualBlockDevice for RawBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let Some(file) = &self.file else {
            return Err("RawBlockDevice 未绑定只读文件句柄。".to_string());
        };
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = ((self.logical_size - offset) as usize).min(buf.len());
        if self.extents.is_range_zero(offset, to_read as u64) {
            buf[..to_read].fill(0);
            return Ok(to_read);
        }

        let mut done = 0usize;
        while done < to_read {
            let cur = offset + done as u64;
            let remain = to_read - done;
            if let Some(entry) = self.extents.lookup(cur) {
                let in_entry = cur - entry.logical_offset;
                let avail = (entry.len - in_entry).min(remain as u64) as usize;
                if entry.kind == ExtentKind::Zero {
                    buf[done..done + avail].fill(0);
                    done += avail;
                    continue;
                }
                self.disk_read_ops.fetch_add(1, Ordering::Relaxed);
                let n = positioned_read(file, cur, &mut buf[done..done + avail])
                    .map_err(|e| format!("读取 RAW 镜像失败 (offset={cur}): {e}"))?;
                if n < avail {
                    return Err(format!("RAW 镜像在偏移 {} 提前结束", cur + n as u64));
                }
                done += avail;
            } else {
                self.disk_read_ops.fetch_add(1, Ordering::Relaxed);
                let n = positioned_read(file, cur, &mut buf[done..to_read])
                    .map_err(|e| format!("读取 RAW 镜像失败 (offset={cur}): {e}"))?;
                done += n;
                if n < remain {
                    break;
                }
            }
        }
        Ok(done)
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}

fn verify_gpt_header_slice(sec: &[u8]) -> bool {
    if sec.len() < 92 || &sec[0..8] != b"EFI PART" {
        return false;
    }
    let header_size = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) as usize;
    if header_size < 92 || header_size > sec.len() {
        return false;
    }
    let stored_crc = u32::from_le_bytes([sec[16], sec[17], sec[18], sec[19]]);
    let mut check = sec[..header_size].to_vec();
    check[16..20].fill(0);
    crc32_ieee(&check) == stored_crc
}

/// Detects logical sector size (512 vs 4096) via GPT `EFI PART` + `HeaderCRC32` at byte 512 or 4096,
/// with a BPB `bytes_per_sector == 4096` fallback for raw superfloppy/partition images.
fn detect_raw_sector_size(file: &File, file_len: u64) -> u32 {
    if file_len >= 1024 {
        let mut s512 = [0u8; 512];
        if positioned_read(file, 512, &mut s512).ok() == Some(512)
            && verify_gpt_header_slice(&s512)
        {
            return 512;
        }
    }
    if file_len >= 8192 {
        let mut s4096 = [0u8; 512];
        if positioned_read(file, 4096, &mut s4096).ok() == Some(512)
            && verify_gpt_header_slice(&s4096)
        {
            return 4096;
        }
    }
    // Fallback: raw partition image starting directly with a 4Kn DBR
    let mut s0 = [0u8; 512];
    if positioned_read(file, 0, &mut s0).ok() == Some(512)
        && s0[510] == 0x55
        && s0[511] == 0xAA
        && (&s0[3..11] == b"NTFS    " || &s0[3..11] == b"EXFAT   " || s0[0] == 0xEB || s0[0] == 0xE9)
    {
        let bps = u16::from_le_bytes([s0[11], s0[12]]) as u32;
        if bps == 4096 {
            return 4096;
        }
    }
    512
}

fn fallback_mapped_extents(file_len: u64) -> ExtentMap {
    let mut map = ExtentMap::new(file_len);
    map.push(ExtentEntry {
        logical_offset: 0,
        disk_offset: 0,
        len: file_len,
        kind: ExtentKind::Mapped,
    });
    map
}

#[cfg(windows)]
fn detect_raw_extents(file: &File, meta: &std::fs::Metadata, file_len: u64) -> ExtentMap {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
    const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
    const ERROR_MORE_DATA: i32 = 234;

    if (meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) == 0 {
        return fallback_mapped_extents(file_len);
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileAllocatedRangeBuffer {
        file_offset: i64,
        length: i64,
    }

    extern "system" {
        fn DeviceIoControl(
            hDevice: *mut core::ffi::c_void,
            dwIoControlCode: u32,
            lpInBuffer: *const core::ffi::c_void,
            nInBufferSize: u32,
            lpOutBuffer: *mut core::ffi::c_void,
            nOutBufferSize: u32,
            lpBytesReturned: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    let mut map = ExtentMap::new(file_len);
    let mut cursor: u64 = 0;
    let mut out_buf = [FileAllocatedRangeBuffer {
        file_offset: 0,
        length: 0,
    }; 256];
    let rec_size = std::mem::size_of::<FileAllocatedRangeBuffer>();

    for _ in 0..65_536 {
        if cursor >= file_len {
            break;
        }
        let query = FileAllocatedRangeBuffer {
            file_offset: cursor as i64,
            length: (file_len - cursor) as i64,
        };
        let mut bytes_returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_QUERY_ALLOCATED_RANGES,
                (&query as *const FileAllocatedRangeBuffer).cast(),
                std::mem::size_of::<FileAllocatedRangeBuffer>() as u32,
                out_buf.as_mut_ptr().cast(),
                (out_buf.len() * rec_size) as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        let last_err = std::io::Error::last_os_error().raw_os_error();
        let more_data = ok == 0 && last_err == Some(ERROR_MORE_DATA);
        if ok == 0 && !more_data {
            return fallback_mapped_extents(file_len);
        }

        let count = (bytes_returned as usize) / rec_size;
        if count == 0 {
            break;
        }

        let mut next_cursor = cursor;
        for range in &out_buf[..count] {
            if range.file_offset < 0 || range.length <= 0 {
                continue;
            }
            let r_start = (range.file_offset as u64).min(file_len);
            let r_end = r_start.saturating_add(range.length as u64).min(file_len);
            if r_start > next_cursor {
                map.push(ExtentEntry {
                    logical_offset: next_cursor,
                    disk_offset: 0,
                    len: r_start - next_cursor,
                    kind: ExtentKind::Zero,
                });
            }
            if r_end > r_start {
                map.push(ExtentEntry {
                    logical_offset: r_start,
                    disk_offset: r_start,
                    len: r_end - r_start,
                    kind: ExtentKind::Mapped,
                });
                next_cursor = r_end;
            }
        }
        if next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
        if !more_data {
            break;
        }
    }

    if cursor < file_len {
        map.push(ExtentEntry {
            logical_offset: cursor,
            disk_offset: 0,
            len: file_len - cursor,
            kind: ExtentKind::Zero,
        });
    }
    map.sort_and_merge();
    if map.entries.is_empty() {
        return fallback_mapped_extents(file_len);
    }
    map
}

#[cfg(not(windows))]
fn detect_raw_extents(_file: &File, _meta: &std::fs::Metadata, file_len: u64) -> ExtentMap {
    fallback_mapped_extents(file_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};
    use tempfile::TempDir;

    fn build_gpt_header(sector_size: usize) -> Vec<u8> {
        let mut disk = vec![0u8; sector_size * 4];
        // Protective MBR
        disk[0x1BE + 4] = 0xEE;
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let hdr = &mut disk[sector_size..sector_size + 92];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
        let crc = crc32_ieee(&hdr[0..92]);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        disk
    }

    #[test]
    fn raw_detects_512_and_4kn_gpt_headers() {
        let tmp = TempDir::new().unwrap();
        let p512 = tmp.path().join("disk512.raw");
        fs::write(&p512, build_gpt_header(512)).unwrap();
        let dev512 = RawBlockDevice::open(&p512).unwrap();
        assert_eq!(dev512.sector_size(), 512);
        assert_eq!(dev512.container_info().logical_sector_size, 512);

        let p4k = tmp.path().join("disk4kn.raw");
        fs::write(&p4k, build_gpt_header(4096)).unwrap();
        let dev4k = RawBlockDevice::open(&p4k).unwrap();
        assert_eq!(dev4k.sector_size(), 4096);
        assert_eq!(dev4k.container_info().logical_sector_size, 4096);
    }

    #[cfg(windows)]
    #[test]
    fn raw_sparse_file_maps_holes_with_zero_disk_reads() {
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::io::AsRawHandle;
        const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
        extern "system" {
            fn DeviceIoControl(
                hDevice: *mut core::ffi::c_void,
                dwIoControlCode: u32,
                lpInBuffer: *const core::ffi::c_void,
                nInBufferSize: u32,
                lpOutBuffer: *mut core::ffi::c_void,
                nOutBufferSize: u32,
                lpBytesReturned: *mut u32,
                lpOverlapped: *mut core::ffi::c_void,
            ) -> i32;
        }

        let tmp = TempDir::new().unwrap();
        let sp_path = tmp.path().join("sparse.dd");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&sp_path)
                .unwrap();
            let mut bytes_ret = 0u32;
            let set_ok = unsafe {
                DeviceIoControl(
                    f.as_raw_handle(),
                    FSCTL_SET_SPARSE,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_ret,
                    std::ptr::null_mut(),
                )
            };
            if set_ok == 0 {
                // Non-NTFS temp drive fallback: still verify RawBlockDevice opens cleanly
                f.write_all(&vec![0u8; 4096]).unwrap();
                let dev = RawBlockDevice::open(&sp_path).unwrap();
                assert_eq!(dev.logical_size(), 4096);
                return;
            }
            // Write 64 KiB at 0, leave 2 MiB sparse hole, write 64 KiB at 2 MiB + 64 KiB
            f.write_all(&[0xAAu8; 65_536]).unwrap();
            f.seek(SeekFrom::Start(2 * 1024 * 1024 + 65_536)).unwrap();
            f.write_all(&[0xBBu8; 65_536]).unwrap();
            f.flush().unwrap();
        }

        let meta = fs::metadata(&sp_path).unwrap();
        let dev = RawBlockDevice::open(&sp_path).unwrap();
        if (meta.file_attributes() & 0x0200) != 0 {
            let ext = dev.extent_map().unwrap();
            assert!(ext.is_range_zero(256 * 1024, 1024 * 1024));
            let mut hole_buf = vec![0xFFu8; 65_536];
            let ops_before = dev.disk_read_ops();
            let n = dev.read_at(512 * 1024, &mut hole_buf).unwrap();
            assert_eq!(n, 65_536);
            assert!(hole_buf.iter().all(|&b| b == 0));
            assert_eq!(dev.disk_read_ops(), ops_before);
        }
    }
}
