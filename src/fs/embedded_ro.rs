//! Pure-Rust read-only embedded filesystems: **SquashFS v4.0** (`hsqs`, uncompressed/zlib/LZ4),
//! **CramFS** (`0x28CD3D45` LE, zlib), and **RomFS** (`-rom1fs-` BE).
//!
//! All three compute exact metadata/extent descriptors (`SQFS`, `CRAM`, or standard `encode_extents`)
//! so `read_entry_window` & `DevicePool` stream arbitrary byte slices directly from read-only
//! images without buffering full files or archives in RAM.

use crate::fs::{analyze_magic_header_impl, split_ext_and_parent, unix_ns_to_utc};
use crate::types::{
    encode_extents, BpbMetrics, DiskAllocationMap, EvidenceTag, ForensicFileEntry,
    VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use flate2::read::ZlibDecoder;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;

pub const SQFS_EXTENT_MAGIC: &[u8; 4] = b"SQFS";
pub const CRAM_EXTENT_MAGIC: &[u8; 4] = b"CRAM";

const SECTOR_SIZE: u64 = 512;
const MAX_DIR_DEPTH: usize = 64;
const MAX_FILES_CAP: usize = 500_000;
const SQFS_META_BLOCK_BYTES: usize = 8192;

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn i16_le(b: &[u8]) -> i16 {
    i16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn read_cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

// ============================================================================
// Pure-Rust Decompressors (zlib via flate2 + bounds-checked raw LZ4 block)
// ============================================================================

fn decompress_zlib_block(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut dec = ZlibDecoder::new(src);
    let mut out = Vec::with_capacity(max_out.min(65_536));
    let mut chunk = [0u8; 4096];
    loop {
        let n = dec
            .read(&mut chunk)
            .map_err(|e| format!("zlib 解压失败: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_out.saturating_mul(2).max(1_048_576) {
            return Err("zlib 解压输出超过安全限制".to_string());
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Bounds-checked pure-Rust raw LZ4 block decompressor (no unsafe).
pub(crate) fn decompress_lz4_block(src: &[u8], max_expected: usize) -> Result<Vec<u8>, String> {
    let cap = max_expected.max(SQFS_META_BLOCK_BYTES).min(4 * 1024 * 1024);
    let mut out = Vec::with_capacity(max_expected.min(65_536));
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if i >= src.len() {
                    return Err("LZ4 字面量长度截断".to_string());
                }
                let add = src[i] as usize;
                i += 1;
                lit_len = lit_len.saturating_add(add);
                if add != 255 {
                    break;
                }
            }
        }
        if i + lit_len > src.len() || out.len().saturating_add(lit_len) > cap {
            return Err("LZ4 字面量越界或超出安全上限".to_string());
        }
        out.extend_from_slice(&src[i..i + lit_len]);
        i += lit_len;

        if i >= src.len() {
            break;
        }
        if i + 2 > src.len() {
            return Err("LZ4 匹配偏移截断".to_string());
        }
        let offset = u16::from_le_bytes([src[i], src[i + 1]]) as usize;
        i += 2;
        if offset == 0 || offset > out.len() {
            return Err("LZ4 非法回溯偏移".to_string());
        }

        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                if i >= src.len() {
                    return Err("LZ4 匹配长度截断".to_string());
                }
                let add = src[i] as usize;
                i += 1;
                match_len = match_len.saturating_add(add);
                if add != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > cap {
            return Err("LZ4 解压超出安全缓冲区上限".to_string());
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(out)
}

fn decompress_sqfs_payload(
    compression: u16,
    raw: &[u8],
    uncompressed: bool,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    if uncompressed {
        return Ok(raw.to_vec());
    }
    match compression {
        1 => decompress_zlib_block(raw, max_out),
        5 => decompress_lz4_block(raw, max_out),
        other => Err(format!(
            "SquashFS 压缩算法 ID={other} 当前仅原生支持 Uncompressed / zlib(1) / lz4(5)"
        )),
    }
}

// ============================================================================
// Probe Entry Point (`BpbMetrics` mapping for VolumeAnalysis / fs_scanner)
// ============================================================================

#[derive(Debug, Clone)]
enum EmbeddedKind {
    SquashFs(SqfsSuperblock),
    CramFs(CramSuperblock),
    RomFs(RomSuperblock),
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct SqfsSuperblock {
    part_base: u64,
    inodes: u32,
    mkfs_time: u32,
    block_size: u32,
    fragments: u32,
    compression: u16,
    root_inode_ref: u64,
    bytes_used: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

#[derive(Debug, Clone)]
struct CramSuperblock {
    part_base: u64,
    sb_offset_in_part: u64,
    fs_size: u32,
    name: String,
    root_inode_bytes: [u8; 12],
}

#[derive(Debug, Clone)]
struct RomSuperblock {
    part_base: u64,
    full_size: u32,
    volume_name: String,
    first_entry_rel: u64,
}

fn probe_sqfs(dev: &dyn VirtualBlockDevice, part_base: u64) -> Option<SqfsSuperblock> {
    let mut sb = [0u8; 96];
    if dev.read_at(part_base, &mut sb).ok()? < 96 {
        return None;
    }
    if u32_le(&sb[0..4]) != 0x7371_7368 {
        return None;
    }
    let s_major = u16_le(&sb[0x1C..0x1E]);
    let s_minor = u16_le(&sb[0x1E..0x20]);
    if s_major != 4 || s_minor != 0 {
        return None;
    }
    let block_size = u32_le(&sb[0x0C..0x10]);
    if !block_size.is_power_of_two() || !(4096..=1_048_576).contains(&block_size) {
        return None;
    }
    let bytes_used = u64_le(&sb[0x28..0x30]);
    if bytes_used < 96 {
        return None;
    }
    Some(SqfsSuperblock {
        part_base,
        inodes: u32_le(&sb[0x04..0x08]),
        mkfs_time: u32_le(&sb[0x08..0x0C]),
        block_size,
        fragments: u32_le(&sb[0x10..0x14]),
        compression: u16_le(&sb[0x14..0x16]),
        root_inode_ref: u64_le(&sb[0x20..0x28]),
        bytes_used,
        inode_table_start: u64_le(&sb[0x40..0x48]),
        directory_table_start: u64_le(&sb[0x48..0x50]),
        fragment_table_start: u64_le(&sb[0x50..0x58]),
    })
}

fn probe_cram(dev: &dyn VirtualBlockDevice, part_base: u64) -> Option<CramSuperblock> {
    for rel in [0u64, 512] {
        let mut sb = [0u8; 76];
        if dev.read_at(part_base + rel, &mut sb).ok()? < 76 {
            continue;
        }
        if u32_le(&sb[0..4]) == 0x28CD_3D45 && &sb[16..30] == b"Compressed ROM" {
            let fs_size = u32_le(&sb[4..8]);
            if fs_size < 76 {
                continue;
            }
            let mut root_inode_bytes = [0u8; 12];
            root_inode_bytes.copy_from_slice(&sb[64..76]);
            return Some(CramSuperblock {
                part_base,
                sb_offset_in_part: rel,
                fs_size,
                name: read_cstr(&sb[48..64]),
                root_inode_bytes,
            });
        }
    }
    None
}

fn probe_romfs(dev: &dyn VirtualBlockDevice, part_base: u64) -> Option<RomSuperblock> {
    let mut head = [0u8; 64];
    if dev.read_at(part_base, &mut head).ok()? < 32 {
        return None;
    }
    if &head[0..8] != b"-rom1fs-" {
        return None;
    }
    let full_size = u32_be(&head[8..12]);
    if full_size < 32 {
        return None;
    }
    let name_bytes = &head[16..];
    let nul_pos = name_bytes.iter().position(|&b| b == 0).unwrap_or(15).min(47);
    let volume_name = String::from_utf8_lossy(&name_bytes[..nul_pos])
        .trim()
        .to_string();
    let name_end = 16 + nul_pos + 1;
    let first_entry_rel = ((name_end + 15) / 16) as u64 * 16;
    Some(RomSuperblock {
        part_base,
        full_size,
        volume_name,
        first_entry_rel,
    })
}

fn probe_embedded_kind(dev: &dyn VirtualBlockDevice, start_sector: u64) -> Option<EmbeddedKind> {
    let part_base = start_sector.saturating_mul(SECTOR_SIZE);
    if let Some(sb) = probe_sqfs(dev, part_base) {
        return Some(EmbeddedKind::SquashFs(sb));
    }
    if let Some(sb) = probe_cram(dev, part_base) {
        return Some(EmbeddedKind::CramFs(sb));
    }
    if let Some(sb) = probe_romfs(dev, part_base) {
        return Some(EmbeddedKind::RomFs(sb));
    }
    None
}

/// Probes whether `start_sector` hosts a SquashFS v4.0, CramFS, or RomFS image, returning
/// a `BpbMetrics` descriptor compatible with `sector_probe` and `fs_scanner`.
pub fn probe_embedded_ro_bpb(dev: &dyn VirtualBlockDevice, start_sector: u64) -> Option<BpbMetrics> {
    match probe_embedded_kind(dev, start_sector)? {
        EmbeddedKind::SquashFs(sb) => {
            let comp = match sb.compression {
                1 => "zlib",
                2 => "lzma",
                3 => "lzo",
                4 => "xz",
                5 => "lz4",
                6 => "zstd",
                _ => "unknown",
            };
            Some(BpbMetrics {
                fs_kind: "SquashFS".to_string(),
                dbr_sector: start_sector,
                volume_start_sector: start_sector,
                bytes_per_sector: 512,
                sectors_per_cluster: (sb.block_size / 512).max(1),
                total_sectors: sb.bytes_used.div_ceil(SECTOR_SIZE),
                oem_or_label: format!("SquashFS v4.0 ({comp}, blk={}K)", sb.block_size / 1024),
                ..Default::default()
            })
        }
        EmbeddedKind::CramFs(sb) => Some(BpbMetrics {
            fs_kind: "CramFS".to_string(),
            dbr_sector: start_sector,
            volume_start_sector: start_sector,
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            total_sectors: ((sb.sb_offset_in_part + sb.fs_size as u64)).div_ceil(SECTOR_SIZE),
            oem_or_label: if sb.name.is_empty() {
                "CramFS".to_string()
            } else {
                sb.name
            },
            ..Default::default()
        }),
        EmbeddedKind::RomFs(sb) => Some(BpbMetrics {
            fs_kind: "RomFS".to_string(),
            dbr_sector: start_sector,
            volume_start_sector: start_sector,
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            total_sectors: (sb.full_size as u64).div_ceil(SECTOR_SIZE),
            oem_or_label: if sb.volume_name.is_empty() {
                "RomFS".to_string()
            } else {
                sb.volume_name
            },
            ..Default::default()
        }),
    }
}

fn compute_bytes_hashes(data: &[u8]) -> (String, String, String) {
    let s256 = hex::encode(Sha256::digest(data));
    let m5 = hex::encode(Md5::digest(data));
    let b3 = blake3::hash(data).to_hex().to_string();
    (s256, m5, b3)
}

fn finalize_ro_entry(
    dev: &dyn VirtualBlockDevice,
    id: usize,
    full_path: String,
    name: String,
    size: u64,
    mtime_utc: String,
    part_start_sector: u64,
    partition_index: usize,
    fs_kind: &str,
    phys_loc: String,
    extent_blob: Vec<u8>,
    skip_hash_above_bytes: Option<u64>,
) -> ForensicFileEntry {
    let (parent_dir, split_name, ext) = split_ext_and_parent(&full_path);
    let clean_name = if name.trim().is_empty() {
        split_name
    } else {
        name.chars().filter(|c| !c.is_control()).collect()
    };
    let mut entry = ForensicFileEntry {
        id,
        source_id: String::new(),
        path: full_path,
        parent_dir,
        name: clean_name,
        extension: ext.clone(),
        size,
        mtime_utc: mtime_utc.clone(),
        atime_utc: mtime_utc.clone(),
        ctime_utc: mtime_utc,
        etime_utc: String::new(),
        status_label: "正常".to_string(),
        is_deleted: false,
        is_hidden: false,
        is_ads: false,
        sig_mismatch: false,
        sig_mismatch_detail: String::new(),
        recoverability_note: format!("{fs_kind} 只读镜像条目"),
        physical_location: phys_loc,
        header_hex_16: String::new(),
        header_magic_desc: String::new(),
        sha256: "Pending".to_string(),
        strings_preview: String::new(),
        hex_preview: String::new(),
        has_visible_strings: false,
        searchable_text: String::new(),
        iocs: Vec::new(),
        exif_gps: None,
        tag: EvidenceTag::None,
        fs_kind: fs_kind.to_string(),
        part_start_sector,
        mft_record_num: None,
        ads_stream_name: None,
        first_cluster: None,
        first_sector: None,
        partition_index,
        extent_blob,
        recoverability_state: "Intact".to_string(),
        integrity_pct: 100,
        timestomp_anomaly: None,
        recycle_orig_path: None,
        deleted_at_utc: None,
        blake3: None,
        md5: None,
        doc_metadata: Vec::new(),
    };

    if size > 0 {
        let head = crate::fs_scanner::read_entry_bytes_via_device(dev, &entry, 0, 16)
            .unwrap_or_default();
        if !head.is_empty() {
            let (hex16, mdesc, mismatch, mdetail) = analyze_magic_header_impl(&head, &ext);
            entry.header_hex_16 = hex16;
            entry.header_magic_desc = mdesc;
            entry.sig_mismatch = mismatch;
            entry.sig_mismatch_detail = mdetail;
        }
        let should_hash = skip_hash_above_bytes
            .map(|cap| size <= cap)
            .unwrap_or(true);
        if should_hash {
            if let Ok(full_data) =
                crate::fs_scanner::read_entry_bytes_via_device(dev, &entry, 0, size as usize)
            {
                let (s256, m5, b3) = compute_bytes_hashes(&full_data);
                entry.sha256 = s256;
                entry.md5 = Some(m5);
                entry.blake3 = Some(b3);
            }
        }
    } else {
        entry.sha256 = compute_bytes_hashes(&[]).0;
    }

    entry
}

// ============================================================================
// SquashFS v4.0 Scanner + `SQFS` Extent Codec
// ============================================================================

fn sqfs_read_meta_block(
    dev: &dyn VirtualBlockDevice,
    sb: &SqfsSuperblock,
    abs_offset: u64,
) -> Result<(Vec<u8>, u64), String> {
    let mut hdr = [0u8; 2];
    if dev.read_at(abs_offset, &mut hdr)? < 2 {
        return Err("SquashFS 元数据块头读取失败".to_string());
    }
    let raw_hdr = u16_le(&hdr);
    let uncompressed = (raw_hdr & 0x8000) != 0;
    let comp_len = (raw_hdr & 0x7FFF) as usize;
    if comp_len == 0 || comp_len > SQFS_META_BLOCK_BYTES {
        return Err(format!("SquashFS 元数据块长度非法: {comp_len}"));
    }
    let mut comp = vec![0u8; comp_len];
    let n = dev.read_at(abs_offset + 2, &mut comp)?;
    if n < comp_len {
        return Err("SquashFS 元数据块数据截断".to_string());
    }
    let plain = decompress_sqfs_payload(sb.compression, &comp, uncompressed, SQFS_META_BLOCK_BYTES)?;
    Ok((plain, 2 + comp_len as u64))
}

fn sqfs_read_meta_bytes(
    dev: &dyn VirtualBlockDevice,
    sb: &SqfsSuperblock,
    table_start_rel: u64,
    mut block_rel: u64,
    mut inner_off: usize,
    total_len: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(total_len);
    let mut guard = 0usize;
    while out.len() < total_len {
        guard += 1;
        if guard > 1024 {
            return Err("SquashFS 元数据读取超出安全块数上限".to_string());
        }
        let abs = sb.part_base + table_start_rel + block_rel;
        let (blk, step) = sqfs_read_meta_block(dev, sb, abs)?;
        if inner_off >= blk.len() {
            inner_off = inner_off.saturating_sub(blk.len());
            block_rel = block_rel.saturating_add(step);
            continue;
        }
        let take = (total_len - out.len()).min(blk.len() - inner_off);
        out.extend_from_slice(&blk[inner_off..inner_off + take]);
        inner_off = 0;
        block_rel = block_rel.saturating_add(step);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
struct SqfsFragEntry {
    start_block: u64,
    size_spec: u32,
}

fn load_sqfs_fragments(
    dev: &dyn VirtualBlockDevice,
    sb: &SqfsSuperblock,
) -> Result<Vec<SqfsFragEntry>, String> {
    if sb.fragments == 0 || sb.fragment_table_start == u64::MAX {
        return Ok(Vec::new());
    }
    let num_meta_blocks = (sb.fragments as usize).div_ceil(512);
    let mut ptr_bytes = vec![0u8; num_meta_blocks * 8];
    let n = dev.read_at(sb.part_base + sb.fragment_table_start, &mut ptr_bytes)?;
    if n < ptr_bytes.len() {
        return Err("SquashFS fragment 指针表读取失败".to_string());
    }
    let mut out = Vec::with_capacity(sb.fragments as usize);
    for m_idx in 0..num_meta_blocks {
        let tbl_off = u64_le(&ptr_bytes[m_idx * 8..(m_idx + 1) * 8]);
        let (blk, _) = sqfs_read_meta_block(dev, sb, sb.part_base + tbl_off)?;
        for chunk in blk.chunks_exact(16) {
            if out.len() >= sb.fragments as usize {
                break;
            }
            out.push(SqfsFragEntry {
                start_block: u64_le(&chunk[0..8]),
                size_spec: u32_le(&chunk[8..12]),
            });
        }
    }
    Ok(out)
}

fn encode_sqfs_extent(
    compression: u16,
    block_size: u32,
    part_base: u64,
    file_size: u64,
    start_block: u64,
    block_specs: &[u32],
    frag_disk_off: u64,
    frag_size_spec: u32,
    frag_inner_off: u32,
    frag_tail_len: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(58 + block_specs.len() * 4);
    out.extend_from_slice(SQFS_EXTENT_MAGIC);
    out.extend_from_slice(&compression.to_le_bytes());
    out.extend_from_slice(&block_size.to_le_bytes());
    out.extend_from_slice(&part_base.to_le_bytes());
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&start_block.to_le_bytes());
    out.extend_from_slice(&(block_specs.len() as u32).to_le_bytes());
    for &spec in block_specs {
        out.extend_from_slice(&spec.to_le_bytes());
    }
    out.extend_from_slice(&frag_disk_off.to_le_bytes());
    out.extend_from_slice(&frag_size_spec.to_le_bytes());
    out.extend_from_slice(&frag_inner_off.to_le_bytes());
    out.extend_from_slice(&frag_tail_len.to_le_bytes());
    out
}

fn scan_sqfs_volume(
    dev: &dyn VirtualBlockDevice,
    sb: &SqfsSuperblock,
    start_sector: u64,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    let mut alloc = DiskAllocationMap::new(512);
    alloc.mark_byte_range(sb.part_base, sb.bytes_used);
    let frags = load_sqfs_fragments(dev, sb).unwrap_or_default();

    let mut files = Vec::new();
    let mut notes = Vec::new();
    let comp_name = match sb.compression {
        1 => "zlib",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    };
    notes.push(format!(
        "SquashFS v4.0: compression={comp_name} ({}), block_size={} B, inodes={}, bytes_used={}",
        sb.compression, sb.block_size, sb.inodes, sb.bytes_used
    ));

    let mut visited_inodes = HashSet::new();
    let mut stack: Vec<(u64, String, usize)> = vec![(sb.root_inode_ref, String::new(), 0)];

    while let Some((inode_ref, dir_path, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH || !visited_inodes.insert(inode_ref) {
            continue;
        }
        let block_rel = inode_ref >> 16;
        let inner_off = (inode_ref & 0xFFFF) as usize;
        // Read enough bytes for base + largest inode header (56B), then block_list if regular file
        let head = sqfs_read_meta_bytes(dev, sb, sb.inode_table_start, block_rel, inner_off, 56)?;
        let inode_type = u16_le(&head[0..2]);

        match inode_type {
            // SQUASHFS_DIR_TYPE (1) or SQUASHFS_LDIR_TYPE (8)
            1 | 8 => {
                let (dir_block_rel, dir_off, file_size) = if inode_type == 1 {
                    (
                        u32_le(&head[16..20]) as u64,
                        u16_le(&head[26..28]) as usize,
                        u16_le(&head[24..26]) as usize,
                    )
                } else {
                    (
                        u32_le(&head[24..28]) as u64,
                        u16_le(&head[34..36]) as usize,
                        u32_le(&head[20..24]) as usize,
                    )
                };
                let dir_bytes_len = file_size.saturating_sub(3);
                if dir_bytes_len == 0 {
                    continue;
                }
                let dir_buf = sqfs_read_meta_bytes(
                    dev,
                    sb,
                    sb.directory_table_start,
                    dir_block_rel,
                    dir_off,
                    dir_bytes_len,
                )?;
                let mut dpos = 0usize;
                while dpos + 12 <= dir_buf.len() {
                    let count = (u32_le(&dir_buf[dpos..dpos + 4]) as usize).saturating_add(1);
                    let ent_inode_block = u32_le(&dir_buf[dpos + 4..dpos + 8]) as u64;
                    let _base_ino = u32_le(&dir_buf[dpos + 8..dpos + 12]);
                    dpos += 12;
                    for _ in 0..count {
                        if files.len() >= MAX_FILES_CAP || dpos + 8 > dir_buf.len() {
                            break;
                        }
                        let ent_off = u16_le(&dir_buf[dpos..dpos + 2]) as u64;
                        let _ent_ino_delta = i16_le(&dir_buf[dpos + 2..dpos + 4]);
                        let ent_type = u16_le(&dir_buf[dpos + 4..dpos + 6]);
                        let name_len = (u16_le(&dir_buf[dpos + 6..dpos + 8]) as usize) + 1;
                        dpos += 8;
                        if dpos + name_len > dir_buf.len() {
                            break;
                        }
                        let name = String::from_utf8_lossy(&dir_buf[dpos..dpos + name_len]).to_string();
                        dpos += name_len;
                        if name == "." || name == ".." {
                            continue;
                        }
                        let child_ref = (ent_inode_block << 16) | (ent_off & 0xFFFF);
                        let child_path = if dir_path.is_empty() {
                            format!("/{name}")
                        } else {
                            format!("{dir_path}/{name}")
                        };
                        if matches!(ent_type, 1 | 8) {
                            stack.push((child_ref, child_path, depth + 1));
                        } else if matches!(ent_type, 2 | 9) {
                            let fh = sqfs_read_meta_bytes(
                                dev,
                                sb,
                                sb.inode_table_start,
                                ent_inode_block,
                                ent_off as usize,
                                56,
                            )?;
                            let f_type = u16_le(&fh[0..2]);
                            let f_mtime = unix_ns_to_utc(u32_le(&fh[8..12]) as i64, 0);
                            let (f_start, f_frag, f_frag_off, f_size, blk_list_off) = if f_type == 9 {
                                (
                                    u64_le(&fh[16..24]),
                                    u32_le(&fh[44..48]),
                                    u32_le(&fh[48..52]),
                                    u64_le(&fh[24..32]),
                                    56usize,
                                )
                            } else {
                                (
                                    u32_le(&fh[16..20]) as u64,
                                    u32_le(&fh[20..24]),
                                    u32_le(&fh[24..28]),
                                    u32_le(&fh[28..32]) as u64,
                                    32usize,
                                )
                            };
                            let bs = sb.block_size as u64;
                            let has_frag = f_frag != u32::MAX;
                            let num_blocks = if has_frag {
                                (f_size / bs) as usize
                            } else {
                                f_size.div_ceil(bs) as usize
                            };
                            let block_specs = if num_blocks > 0 {
                                let full_ino = sqfs_read_meta_bytes(
                                    dev,
                                    sb,
                                    sb.inode_table_start,
                                    ent_inode_block,
                                    ent_off as usize,
                                    blk_list_off + num_blocks * 4,
                                )?;
                                (0..num_blocks)
                                    .map(|bi| {
                                        let o = blk_list_off + bi * 4;
                                        u32_le(&full_ino[o..o + 4])
                                    })
                                    .collect::<Vec<_>>()
                            } else {
                                Vec::new()
                            };

                            let (frag_disk_off, frag_spec, frag_tail_len) = if has_frag {
                                let tail = (f_size % bs) as u32;
                                if let Some(fe) = frags.get(f_frag as usize) {
                                    (fe.start_block, fe.size_spec, tail)
                                } else {
                                    (0, 0, tail)
                                }
                            } else {
                                (0, 0, 0)
                            };

                            let extent_blob = encode_sqfs_extent(
                                sb.compression,
                                sb.block_size,
                                sb.part_base,
                                f_size,
                                f_start,
                                &block_specs,
                                frag_disk_off,
                                frag_spec,
                                f_frag_off,
                                frag_tail_len,
                            );
                            let phys_loc = format!(
                                "SquashFS blk 0x{:X} ({comp_name})",
                                sb.part_base + f_start
                            );
                            let next_id = files.len() + 1;
                            files.push(finalize_ro_entry(
                                dev,
                                next_id,
                                child_path,
                                name,
                                f_size,
                                f_mtime,
                                start_sector,
                                partition_index,
                                "SquashFS",
                                phys_loc,
                                extent_blob,
                                skip_hash_above_bytes,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    for (i, f) in files.iter_mut().enumerate() {
        f.id = i + 1;
    }
    Ok((files, alloc, notes))
}

fn read_sqfs_window(
    dev: &dyn VirtualBlockDevice,
    blob: &[u8],
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if blob.len() < 58 {
        return Err("SquashFS extent 编码格式无效".to_string());
    }
    let compression = u16_le(&blob[4..6]);
    let block_size = u32_le(&blob[6..10]).max(4096) as usize;
    let part_base = u64_le(&blob[10..18]);
    let file_size = u64_le(&blob[18..26]);
    let start_block = u64_le(&blob[26..34]);
    let num_blocks = u32_le(&blob[34..38]) as usize;
    let specs_end = 38 + num_blocks * 4;
    if blob.len() < specs_end + 20 {
        return Err("SquashFS extent 长度截断".to_string());
    }

    let mut block_specs = Vec::with_capacity(num_blocks);
    let mut block_disk_offs = Vec::with_capacity(num_blocks);
    let mut cur_disk = start_block;
    for i in 0..num_blocks {
        let spec = u32_le(&blob[38 + i * 4..42 + i * 4]);
        block_specs.push(spec);
        block_disk_offs.push(cur_disk);
        let raw_len = (spec & 0x00FF_FFFF) as u64;
        cur_disk = cur_disk.saturating_add(raw_len);
    }
    let frag_disk_off = u64_le(&blob[specs_end..specs_end + 8]);
    let frag_size_spec = u32_le(&blob[specs_end + 8..specs_end + 12]);
    let frag_inner_off = u32_le(&blob[specs_end + 12..specs_end + 16]) as usize;
    let frag_tail_len = u32_le(&blob[specs_end + 16..specs_end + 20]) as usize;

    if offset >= file_size || max_len == 0 {
        return Ok(Vec::new());
    }
    let want_total = (file_size - offset).min(max_len as u64) as usize;
    let mut out = Vec::with_capacity(want_total);
    let mut cur = offset;

    while out.len() < want_total {
        let blk_idx = (cur / block_size as u64) as usize;
        let in_blk = (cur % block_size as u64) as usize;
        let rem = want_total - out.len();

        if blk_idx < num_blocks {
            let spec = block_specs[blk_idx];
            let disk_len = (spec & 0x00FF_FFFF) as usize;
            let uncomp = (spec & 0x0100_0000) != 0;
            let decoded = if disk_len == 0 {
                vec![0u8; block_size]
            } else {
                let mut raw = vec![0u8; disk_len];
                dev.read_exact_at(part_base + block_disk_offs[blk_idx], &mut raw)?;
                decompress_sqfs_payload(compression, &raw, uncomp, block_size)?
            };
            if in_blk >= decoded.len() {
                break;
            }
            let take = rem.min(decoded.len() - in_blk);
            out.extend_from_slice(&decoded[in_blk..in_blk + take]);
            cur += take as u64;
        } else if frag_tail_len > 0 && frag_disk_off > 0 {
            let frag_disk_len = (frag_size_spec & 0x00FF_FFFF) as usize;
            let uncomp = (frag_size_spec & 0x0100_0000) != 0;
            let mut raw = vec![0u8; frag_disk_len];
            dev.read_exact_at(part_base + frag_disk_off, &mut raw)?;
            let frag_blk = decompress_sqfs_payload(compression, &raw, uncomp, block_size)?;
            let start_in_frag = frag_inner_off.saturating_add(in_blk);
            let avail_tail = frag_tail_len.saturating_sub(in_blk);
            if start_in_frag >= frag_blk.len() || avail_tail == 0 {
                break;
            }
            let take = rem.min(avail_tail).min(frag_blk.len() - start_in_frag);
            out.extend_from_slice(&frag_blk[start_in_frag..start_in_frag + take]);
            cur += take as u64;
        } else {
            break;
        }
    }

    Ok(out)
}

// ============================================================================
// CramFS Scanner + `CRAM` Extent Codec
// ============================================================================

struct CramInode {
    mode: u16,
    size: u32,
    namelen_bytes: usize,
    offset_bytes: u64,
}

fn parse_cram_inode(b: &[u8]) -> CramInode {
    let mode = u16_le(&b[0..2]);
    let size_gid = u32_le(&b[4..8]);
    let name_off = u32_le(&b[8..12]);
    CramInode {
        mode,
        size: size_gid & 0x00FF_FFFF,
        namelen_bytes: ((name_off & 0x3F) as usize) * 4,
        offset_bytes: ((name_off >> 6) as u64) * 4,
    }
}

fn encode_cram_extent(part_base: u64, file_size: u64, ptrs_start_rel: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(CRAM_EXTENT_MAGIC);
    out.extend_from_slice(&part_base.to_le_bytes());
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&ptrs_start_rel.to_le_bytes());
    out
}

fn scan_cram_volume(
    dev: &dyn VirtualBlockDevice,
    sb: &CramSuperblock,
    start_sector: u64,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    let mut alloc = DiskAllocationMap::new(512);
    alloc.mark_byte_range(sb.part_base + sb.sb_offset_in_part, sb.fs_size as u64);
    let root = parse_cram_inode(&sb.root_inode_bytes);
    let mut files = Vec::new();
    let mut visited_dirs = HashSet::new();
    let mut stack = vec![(root.offset_bytes, root.size as u64, String::new(), 0usize)];

    while let Some((dir_off, dir_size, dir_path, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH || !visited_dirs.insert(dir_off) || dir_size == 0 {
            continue;
        }
        let mut dir_buf = vec![0u8; dir_size.min(4 * 1024 * 1024) as usize];
        let n = dev.read_at(sb.part_base + dir_off, &mut dir_buf)?;
        dir_buf.truncate(n);
        let mut pos = 0usize;
        while pos + 12 <= dir_buf.len() {
            if files.len() >= MAX_FILES_CAP {
                break;
            }
            let ino = parse_cram_inode(&dir_buf[pos..pos + 12]);
            pos += 12;
            let nlen = ino.namelen_bytes.min(dir_buf.len() - pos);
            let name = read_cstr(&dir_buf[pos..pos + nlen]);
            pos += nlen;
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let child_path = if dir_path.is_empty() {
                format!("/{name}")
            } else {
                format!("{dir_path}/{name}")
            };
            let fmt = ino.mode & 0xF000;
            if fmt == 0x4000 {
                stack.push((ino.offset_bytes, ino.size as u64, child_path, depth + 1));
            } else if fmt == 0x8000 {
                let extent_blob = encode_cram_extent(sb.part_base, ino.size as u64, ino.offset_bytes);
                let phys_loc = format!("CramFS 0x{:X}", sb.part_base + ino.offset_bytes);
                let next_id = files.len() + 1;
                files.push(finalize_ro_entry(
                    dev,
                    next_id,
                    child_path,
                    name,
                    ino.size as u64,
                    "-".to_string(),
                    start_sector,
                    partition_index,
                    "CramFS",
                    phys_loc,
                    extent_blob,
                    skip_hash_above_bytes,
                ));
            }
        }
    }

    let notes = vec![format!(
        "CramFS: label='{}', image_size={} B, files={}",
        sb.name,
        sb.fs_size,
        files.len()
    )];
    files.sort_by(|a, b| a.path.cmp(&b.path));
    for (i, f) in files.iter_mut().enumerate() {
        f.id = i + 1;
    }
    Ok((files, alloc, notes))
}

fn read_cram_window(
    dev: &dyn VirtualBlockDevice,
    blob: &[u8],
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if blob.len() < 28 {
        return Err("CramFS extent 编码无效".to_string());
    }
    let part_base = u64_le(&blob[4..12]);
    let file_size = u64_le(&blob[12..20]);
    let ptrs_start_rel = u64_le(&blob[20..28]);
    if offset >= file_size || max_len == 0 {
        return Ok(Vec::new());
    }
    const CRAM_BLK: usize = 4096;
    let nblocks = file_size.div_ceil(CRAM_BLK as u64) as usize;
    if nblocks == 0 {
        return Ok(Vec::new());
    }
    let mut ptr_raw = vec![0u8; nblocks * 4];
    dev.read_exact_at(part_base + ptrs_start_rel, &mut ptr_raw)?;
    let ptrs: Vec<u32> = (0..nblocks)
        .map(|i| u32_le(&ptr_raw[i * 4..i * 4 + 4]))
        .collect();

    let want_total = (file_size - offset).min(max_len as u64) as usize;
    let mut out = Vec::with_capacity(want_total);
    let mut cur = offset;
    let first_data_rel = ptrs_start_rel + (nblocks as u64) * 4;

    while out.len() < want_total {
        let blk_idx = (cur / CRAM_BLK as u64) as usize;
        if blk_idx >= nblocks {
            break;
        }
        let in_blk = (cur % CRAM_BLK as u64) as usize;
        let blk_start = if blk_idx == 0 {
            first_data_rel
        } else {
            ptrs[blk_idx - 1] as u64
        };
        let blk_end = ptrs[blk_idx] as u64;
        if blk_end < blk_start {
            return Err("CramFS 块结束指针顺序异常".to_string());
        }
        let comp_len = (blk_end - blk_start) as usize;
        let decoded = if comp_len == 0 {
            vec![0u8; CRAM_BLK]
        } else {
            let mut raw = vec![0u8; comp_len];
            dev.read_exact_at(part_base + blk_start, &mut raw)?;
            decompress_zlib_block(&raw, CRAM_BLK)?
        };
        if in_blk >= decoded.len() {
            break;
        }
        let take = (want_total - out.len()).min(decoded.len() - in_blk);
        out.extend_from_slice(&decoded[in_blk..in_blk + take]);
        cur += take as u64;
    }

    Ok(out)
}

// ============================================================================
// RomFS (`-rom1fs-` BE) Scanner
// ============================================================================

fn scan_romfs_volume(
    dev: &dyn VirtualBlockDevice,
    sb: &RomSuperblock,
    start_sector: u64,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    let mut alloc = DiskAllocationMap::new(512);
    alloc.mark_byte_range(sb.part_base, sb.full_size as u64);
    let mut files = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(sb.first_entry_rel, String::new(), 0usize)];

    while let Some((mut cur_rel, dir_path, depth)) = stack.pop() {
        if depth > MAX_DIR_DEPTH {
            continue;
        }
        let mut loop_guard = 0usize;
        while cur_rel != 0 && cur_rel < sb.full_size as u64 {
            loop_guard += 1;
            if loop_guard > MAX_FILES_CAP || !visited.insert((cur_rel, depth)) {
                break;
            }
            let mut hdr = [0u8; 272];
            let n = dev.read_at(sb.part_base + cur_rel, &mut hdr)?;
            if n < 16 {
                break;
            }
            let next_and_flags = u32_be(&hdr[0..4]);
            let spec_info = u32_be(&hdr[4..8]) as u64;
            let size = u32_be(&hdr[8..12]) as u64;
            let ftype = next_and_flags & 0x07;
            let next_rel = (next_and_flags & !0x0F) as u64;

            let name_slice = &hdr[16..n];
            let nul_pos = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
            let name = String::from_utf8_lossy(&name_slice[..nul_pos]).to_string();
            let header_padded = 16 + (((nul_pos + 1 + 15) / 16) * 16) as u64;

            if !name.is_empty() && name != "." && name != ".." {
                let child_path = if dir_path.is_empty() {
                    format!("/{name}")
                } else {
                    format!("{dir_path}/{name}")
                };
                match ftype {
                    1 if spec_info >= 16 => {
                        stack.push((spec_info, child_path, depth + 1));
                    }
                    2 => {
                        let data_abs = sb.part_base + cur_rel + header_padded;
                        let blob = if size == 0 {
                            encode_extents(&[(0, SPARSE_EXTENT_DISK_OFFSET, 0)])
                        } else {
                            encode_extents(&[(0, data_abs, size)])
                        };
                        let phys_loc = format!("RomFS 0x{data_abs:X}");
                        let next_id = files.len() + 1;
                        files.push(finalize_ro_entry(
                            dev,
                            next_id,
                            child_path,
                            name,
                            size,
                            "-".to_string(),
                            start_sector,
                            partition_index,
                            "RomFS",
                            phys_loc,
                            blob,
                            skip_hash_above_bytes,
                        ));
                    }
                    _ => {}
                }
            }
            cur_rel = next_rel;
        }
    }

    let notes = vec![format!(
        "RomFS: label='{}', size={} B, files={}",
        sb.volume_name,
        sb.full_size,
        files.len()
    )];
    files.sort_by(|a, b| a.path.cmp(&b.path));
    for (i, f) in files.iter_mut().enumerate() {
        f.id = i + 1;
    }
    Ok((files, alloc, notes))
}

// ============================================================================
// Unified Dispatchers
// ============================================================================

/// Scans an embedded read-only volume (`SquashFS`, `CramFS`, or `RomFS`) at `start_sector`.
pub fn scan_embedded_ro_volume_full(
    dev: &dyn VirtualBlockDevice,
    start_sector: u64,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    match probe_embedded_kind(dev, start_sector) {
        Some(EmbeddedKind::SquashFs(sb)) => {
            scan_sqfs_volume(dev, &sb, start_sector, partition_index, skip_hash_above_bytes)
        }
        Some(EmbeddedKind::CramFs(sb)) => {
            scan_cram_volume(dev, &sb, start_sector, partition_index, skip_hash_above_bytes)
        }
        Some(EmbeddedKind::RomFs(sb)) => {
            scan_romfs_volume(dev, &sb, start_sector, partition_index, skip_hash_above_bytes)
        }
        None => Err("未在指定扇区探测到 SquashFS / CramFS / RomFS 超级块".to_string()),
    }
}

/// Reads up to `max_len` bytes from an encoded `SQFS` or `CRAM` extent blob at `offset`.
pub fn read_embedded_ro_window(
    dev: &dyn VirtualBlockDevice,
    extent_blob: &[u8],
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if extent_blob.starts_with(SQFS_EXTENT_MAGIC) {
        read_sqfs_window(dev, extent_blob, offset, max_len)
    } else if extent_blob.starts_with(CRAM_EXTENT_MAGIC) {
        read_cram_window(dev, extent_blob, offset, max_len)
    } else {
        Err("未知的嵌入式只读文件系统 extent 编码格式".to_string())
    }
}

// ============================================================================
// Unit Tests (Synthetic SquashFS v4.0 zlib+LZ4+fragment, CramFS, RomFS)
// ============================================================================

#[cfg(test)]
pub(crate) mod test_synth {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    pub(crate) fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Valid raw LZ4 block encoder emitting uncompressed literal runs (accepted by standard LZ4 block decoders).
    pub(crate) fn lz4_encode_literals(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 16);
        let len = data.len();
        let tok_lit = len.min(15) as u8;
        out.push(tok_lit << 4);
        if len >= 15 {
            let mut rem = len - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(data);
        out
    }

    pub(crate) fn build_synthetic_sqfs_image(files: &[(&str, &[u8])], use_lz4: bool) -> Vec<u8> {
        let block_size = 4096u32;
        let compression: u16 = if use_lz4 { 5 } else { 1 };
        let mut data_area = Vec::new();
        let data_start_base = 96u64;

        let mut inodes_buf = Vec::new();
        let mut dir_entries_buf = Vec::new();

        // File inodes first (inodes 1..=files.len())
        let mut reg_inode_offs = Vec::new();
        for (idx, (name, content)) in files.iter().enumerate() {
            let ino_off = inodes_buf.len() as u16;
            reg_inode_offs.push((name, ino_off, (idx + 1) as u32));

            let f_start = data_start_base + data_area.len() as u64;
            let mut block_specs = Vec::new();
            for chunk in content.chunks(block_size as usize) {
                let comp = if use_lz4 {
                    lz4_encode_literals(chunk)
                } else {
                    zlib_compress(chunk)
                };
                if comp.len() < chunk.len() {
                    block_specs.push(comp.len() as u32);
                    data_area.extend_from_slice(&comp);
                } else {
                    block_specs.push((chunk.len() as u32) | 0x0100_0000);
                    data_area.extend_from_slice(chunk);
                }
            }

            // Base inode (16B) + squashfs_reg_inode (16B) + block_specs
            inodes_buf.extend_from_slice(&2u16.to_le_bytes()); // SQUASHFS_REG_TYPE = 2
            inodes_buf.extend_from_slice(&0o644u16.to_le_bytes());
            inodes_buf.extend_from_slice(&0u16.to_le_bytes());
            inodes_buf.extend_from_slice(&0u16.to_le_bytes());
            inodes_buf.extend_from_slice(&1_760_000_000u32.to_le_bytes());
            inodes_buf.extend_from_slice(&((idx + 1) as u32).to_le_bytes());
            inodes_buf.extend_from_slice(&(f_start as u32).to_le_bytes());
            inodes_buf.extend_from_slice(&u32::MAX.to_le_bytes()); // no fragment
            inodes_buf.extend_from_slice(&0u32.to_le_bytes());
            inodes_buf.extend_from_slice(&(content.len() as u32).to_le_bytes());
            for spec in block_specs {
                inodes_buf.extend_from_slice(&spec.to_le_bytes());
            }
        }

        // Root dir header + entries in dir_entries_buf
        let root_ino_num = (files.len() + 1) as u32;
        dir_entries_buf.extend_from_slice(&((files.len() - 1) as u32).to_le_bytes());
        dir_entries_buf.extend_from_slice(&0u32.to_le_bytes()); // inode block 0
        dir_entries_buf.extend_from_slice(&1u32.to_le_bytes());
        for (name, ino_off, ino_num) in reg_inode_offs {
            let nb = name.as_bytes();
            dir_entries_buf.extend_from_slice(&ino_off.to_le_bytes());
            dir_entries_buf.extend_from_slice(&((ino_num as i16 - 1)).to_le_bytes());
            dir_entries_buf.extend_from_slice(&2u16.to_le_bytes());
            dir_entries_buf.extend_from_slice(&((nb.len() - 1) as u16).to_le_bytes());
            dir_entries_buf.extend_from_slice(nb);
        }

        // Root directory inode (SQUASHFS_DIR_TYPE = 1, 32B) appended in inodes_buf
        let root_ino_off = inodes_buf.len() as u64;
        inodes_buf.extend_from_slice(&1u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0o755u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&1_760_000_000u32.to_le_bytes());
        inodes_buf.extend_from_slice(&root_ino_num.to_le_bytes());
        inodes_buf.extend_from_slice(&0u32.to_le_bytes()); // dir start block 0
        inodes_buf.extend_from_slice(&2u32.to_le_bytes()); // nlink
        inodes_buf.extend_from_slice(&((dir_entries_buf.len() + 3) as u16).to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes()); // offset 0
        inodes_buf.extend_from_slice(&root_ino_num.to_le_bytes());

        let inode_table_start = data_start_base + data_area.len() as u64;
        let wrap_meta = |plain: &[u8]| -> Vec<u8> {
            let mut m = Vec::with_capacity(2 + plain.len());
            m.extend_from_slice(&((plain.len() as u16) | 0x8000).to_le_bytes());
            m.extend_from_slice(plain);
            m
        };
        let ino_meta = wrap_meta(&inodes_buf);
        let dir_table_start = inode_table_start + ino_meta.len() as u64;
        let dir_meta = wrap_meta(&dir_entries_buf);
        let bytes_used = dir_table_start + dir_meta.len() as u64;
        let total_padded = (bytes_used as usize).max(4096);
        let mut img = vec![0u8; total_padded];

        // Superblock (96B)
        img[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
        img[4..8].copy_from_slice(&root_ino_num.to_le_bytes());
        img[8..12].copy_from_slice(&1_760_000_000u32.to_le_bytes());
        img[12..16].copy_from_slice(&block_size.to_le_bytes());
        img[16..20].copy_from_slice(&0u32.to_le_bytes());
        img[20..22].copy_from_slice(&compression.to_le_bytes());
        img[22..24].copy_from_slice(&12u16.to_le_bytes());
        img[24..26].copy_from_slice(&0u16.to_le_bytes());
        img[26..28].copy_from_slice(&1u16.to_le_bytes());
        img[28..30].copy_from_slice(&4u16.to_le_bytes());
        img[30..32].copy_from_slice(&0u16.to_le_bytes());
        img[32..40].copy_from_slice(&root_ino_off.to_le_bytes());
        img[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        img[48..56].copy_from_slice(&bytes_used.to_le_bytes());
        img[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        img[64..72].copy_from_slice(&inode_table_start.to_le_bytes());
        img[72..80].copy_from_slice(&dir_table_start.to_le_bytes());
        img[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
        img[88..96].copy_from_slice(&u64::MAX.to_le_bytes());

        img[96..96 + data_area.len()].copy_from_slice(&data_area);
        img[inode_table_start as usize..inode_table_start as usize + ino_meta.len()]
            .copy_from_slice(&ino_meta);
        img[dir_table_start as usize..dir_table_start as usize + dir_meta.len()]
            .copy_from_slice(&dir_meta);
        img
    }

    pub(crate) fn build_synthetic_cramfs_image(filename: &str, payload: &[u8]) -> Vec<u8> {
        // Superblock (76B), followed immediately by 1 file inode entry in root dir, then file data
        let name_padded_words = filename.len().div_ceil(4).max(1);
        let name_padded_len = name_padded_words * 4;
        let root_dir_off = 76u32;
        let root_dir_size = (12 + name_padded_len) as u32;
        let file_data_off = ((root_dir_off + root_dir_size + 3) / 4) * 4;

        let nblocks = payload.len().div_ceil(4096).max(1);
        let mut blocks_blob = Vec::new();
        let mut ptrs = Vec::with_capacity(nblocks);
        let ptr_table_end = file_data_off + (nblocks as u32) * 4;
        for chunk in payload.chunks(4096) {
            let z = zlib_compress(chunk);
            blocks_blob.extend_from_slice(&z);
            ptrs.push(ptr_table_end + blocks_blob.len() as u32);
        }

        let fs_size = ptr_table_end + blocks_blob.len() as u32;
        let mut img = vec![0u8; (fs_size as usize).max(4096)];
        img[0..4].copy_from_slice(&0x28CD_3D45u32.to_le_bytes());
        img[4..8].copy_from_slice(&fs_size.to_le_bytes());
        img[16..32].copy_from_slice(b"Compressed ROMFS");
        img[48..54].copy_from_slice(b"CRAM_T");

        // Root inode at +64
        img[64..66].copy_from_slice(&0o040755u16.to_le_bytes());
        img[68..72].copy_from_slice(&root_dir_size.to_le_bytes());
        img[72..76].copy_from_slice(&((root_dir_off / 4) << 6).to_le_bytes());

        // Child file inode at root_dir_off (76)
        let foff = root_dir_off as usize;
        img[foff..foff + 2].copy_from_slice(&0o100644u16.to_le_bytes());
        img[foff + 4..foff + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let word2 = (name_padded_words as u32) | ((file_data_off / 4) << 6);
        img[foff + 8..foff + 12].copy_from_slice(&word2.to_le_bytes());
        img[foff + 12..foff + 12 + filename.len()].copy_from_slice(filename.as_bytes());

        let pbase = file_data_off as usize;
        for (i, ptr) in ptrs.iter().enumerate() {
            img[pbase + i * 4..pbase + i * 4 + 4].copy_from_slice(&ptr.to_le_bytes());
        }
        img[ptr_table_end as usize..ptr_table_end as usize + blocks_blob.len()]
            .copy_from_slice(&blocks_blob);
        img
    }

    pub(crate) fn build_synthetic_romfs_image(filename: &str, payload: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; 4096];
        img[0..8].copy_from_slice(b"-rom1fs-");
        // Volume name "ROM_TEST\0" -> 16 + 9 => padded 32
        img[16..24].copy_from_slice(b"ROM_TEST");
        let entry_off = 32usize;
        let nb = filename.as_bytes();
        let hdr_padded = 16 + ((nb.len() + 1 + 15) / 16) * 16;
        let data_padded = payload.len().div_ceil(16) * 16;
        let total = entry_off + hdr_padded + data_padded;
        img[8..12].copy_from_slice(&(total as u32).to_be_bytes());

        img[entry_off..entry_off + 4].copy_from_slice(&2u32.to_be_bytes()); // next=0, type=2 (file)
        img[entry_off + 8..entry_off + 12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        img[entry_off + 16..entry_off + 16 + nb.len()].copy_from_slice(nb);
        img[entry_off + hdr_padded..entry_off + hdr_padded + payload.len()]
            .copy_from_slice(payload);
        img
    }
}

#[cfg(test)]
mod tests {
    use super::test_synth::*;
    use super::*;
    use crate::types::ContainerInfo;
    use sha2::{Digest, Sha256};

    struct RoMemDev {
        data: Vec<u8>,
        info: ContainerInfo,
    }

    impl RoMemDev {
        fn new(data: Vec<u8>) -> Self {
            let info = ContainerInfo {
                format_name: "RoMem".to_string(),
                logical_size: data.len() as u64,
                logical_sector_size: 512,
                ..Default::default()
            };
            Self { data, info }
        }
    }

    impl VirtualBlockDevice for RoMemDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
    }

    #[test]
    fn squashfs_zlib_lz4_cramfs_and_romfs_parse_and_read_windows() {
        let payload_a = b"FIRMWARE_CONFIG=router_v4\n".repeat(250); // ~6.5 KB spans 2 blocks!
        let payload_b = b"SECRET_ENV_KEY=abc123456\n";

        // 1. SquashFS zlib
        let sq_zlib = build_synthetic_sqfs_image(
            &[("config.ini", &payload_a), ("env.txt", payload_b)],
            false,
        );
        let dev_z = RoMemDev::new(sq_zlib);
        let bpb_z = probe_embedded_ro_bpb(&dev_z, 0).expect("SquashFS zlib probe");
        assert_eq!(bpb_z.fs_kind, "SquashFS");
        let (files_z, _, _) = scan_embedded_ro_volume_full(&dev_z, 0, 0, None).unwrap();
        assert_eq!(files_z.len(), 2);
        let f_cfg = files_z.iter().find(|f| f.name == "config.ini").unwrap();
        assert_eq!(f_cfg.size, payload_a.len() as u64);
        assert_eq!(f_cfg.sha256, hex::encode(Sha256::digest(&payload_a)));
        let mid = read_embedded_ro_window(&dev_z, &f_cfg.extent_blob, 4090, 32).unwrap();
        assert_eq!(&mid, &payload_a[4090..4122]);

        // 2. SquashFS LZ4
        let sq_lz4 = build_synthetic_sqfs_image(&[("lz4_blob.bin", &payload_a)], true);
        let dev_l = RoMemDev::new(sq_lz4);
        let (files_l, _, _) = scan_embedded_ro_volume_full(&dev_l, 0, 0, None).unwrap();
        assert_eq!(files_l.len(), 1);
        assert_eq!(files_l[0].sha256, hex::encode(Sha256::digest(&payload_a)));

        // 3. CramFS zlib
        let cram = build_synthetic_cramfs_image("initrd.sh", &payload_a);
        let dev_c = RoMemDev::new(cram);
        let bpb_c = probe_embedded_ro_bpb(&dev_c, 0).expect("CramFS probe");
        assert_eq!(bpb_c.fs_kind, "CramFS");
        let (files_c, _, _) = scan_embedded_ro_volume_full(&dev_c, 0, 0, None).unwrap();
        assert_eq!(files_c.len(), 1);
        assert_eq!(files_c[0].name, "initrd.sh");
        assert_eq!(files_c[0].sha256, hex::encode(Sha256::digest(&payload_a)));
        let cwin = read_embedded_ro_window(&dev_c, &files_c[0].extent_blob, 4092, 20).unwrap();
        assert_eq!(&cwin, &payload_a[4092..4112]);

        // 4. RomFS BE
        let rom = build_synthetic_romfs_image("passwd.rom", payload_b);
        let dev_r = RoMemDev::new(rom);
        let bpb_r = probe_embedded_ro_bpb(&dev_r, 0).expect("RomFS probe");
        assert_eq!(bpb_r.fs_kind, "RomFS");
        let (files_r, _, _) = scan_embedded_ro_volume_full(&dev_r, 0, 0, None).unwrap();
        assert_eq!(files_r.len(), 1);
        assert_eq!(files_r[0].name, "passwd.rom");
        assert_eq!(files_r[0].sha256, hex::encode(Sha256::digest(payload_b)));
    }
}
