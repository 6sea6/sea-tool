//! Pure-Rust EXT4 filesystem parser:
//! - Superblock (`0xEF53`) & Block Group Descriptor Table (32B / 64B)
//! - Block Group Bitmap -> `DiskAllocationMap`
//! - 128B / 256B inodes with nanosecond & 34-bit epoch-extended timestamps
//! - `0xF30A` Extent Tree (leaf & multi-level internal nodes) + direct/indirect fallback
//! - Directory `rec_len` slack recovery with deleted-block reallocation protection

use crate::fs::{
    coalesce_extent_runs, format_status_label, inspect_runs_streaming_for_path,
    split_ext_and_parent, u16_le, u32_le, unix_ns_to_utc,
};
use crate::types::{
    encode_extents, DiskAllocationMap, EvidenceTag, ForensicFileEntry, VirtualBlockDevice,
    SPARSE_EXTENT_DISK_OFFSET,
};
use std::collections::{HashSet, VecDeque};

const EXT4_SUPERBLOCK_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;

/// Parsed EXT4 superblock geometry.
#[derive(Debug, Clone)]
pub struct Ext4Superblock {
    pub part_start_sector: u64,
    pub part_base_byte: u64,
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub first_data_block: u32,
    pub block_size: u64,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: usize,
    pub desc_size: usize,
    pub incompat_flags: u32,
    pub volume_name: String,
    pub fs_uuid: String,
}

#[derive(Debug, Clone)]
struct BlockGroupDesc {
    block_bitmap: u64,
    inode_table: u64,
    free_inodes_count: u32,
    used_dirs_count: u32,
}

/// Probes `part_start_sector` (in 512B LBAs) for a valid EXT4/EXT3/EXT2 superblock (`0xEF53`).
pub fn probe_ext4_superblock(
    dev: &dyn VirtualBlockDevice,
    part_start_sector: u64,
) -> Option<Ext4Superblock> {
    let part_base_byte = part_start_sector.checked_mul(512)?;
    let mut sb = [0u8; 1024];
    if dev
        .read_at(part_base_byte + EXT4_SUPERBLOCK_OFFSET, &mut sb)
        .ok()?
        < 1024
    {
        return None;
    }
    if u16_le(&sb[0x38..0x3A]) != EXT4_SUPER_MAGIC {
        return None;
    }
    let log_bs = u32_le(&sb[0x18..0x1C]);
    if log_bs > 6 {
        return None;
    }
    let block_size = 1024u64 << log_bs;
    let inodes_count = u32_le(&sb[0x00..0x04]);
    let blocks_lo = u32_le(&sb[0x04..0x08]) as u64;
    let first_data_block = u32_le(&sb[0x14..0x18]);
    let blocks_per_group = u32_le(&sb[0x20..0x24]);
    let inodes_per_group = u32_le(&sb[0x28..0x2C]);
    let rev_level = u32_le(&sb[0x4C..0x50]);
    let inode_size = if rev_level >= 1 {
        u16_le(&sb[0x58..0x5A]).max(128) as usize
    } else {
        128usize
    };
    let incompat_flags = u32_le(&sb[0x60..0x64]);
    let is_64 = (incompat_flags & EXT4_INCOMPAT_64BIT) != 0;
    let blocks_hi = if is_64 {
        u32_le(&sb[0x150..0x154]) as u64
    } else {
        0
    };
    let blocks_count = blocks_lo | (blocks_hi << 32);
    let desc_size = if is_64 {
        (u16_le(&sb[0xFE..0x100]) as usize).max(64)
    } else {
        32usize
    };

    if inodes_count == 0 || blocks_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
        return None;
    }

    let raw_name = &sb[0x78..0x88];
    let nul_pos = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
    let volume_name = String::from_utf8_lossy(&raw_name[..nul_pos]).trim().to_string();
    let u = &sb[0x68..0x78];
    let fs_uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    );

    Some(Ext4Superblock {
        part_start_sector,
        part_base_byte,
        inodes_count,
        blocks_count,
        first_data_block,
        block_size,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        incompat_flags,
        volume_name,
        fs_uuid,
    })
}

fn read_block_groups(
    dev: &dyn VirtualBlockDevice,
    sb: &Ext4Superblock,
) -> Result<Vec<BlockGroupDesc>, String> {
    let group_count = ((sb.blocks_count.saturating_sub(sb.first_data_block as u64)
        + sb.blocks_per_group as u64
        - 1)
        / sb.blocks_per_group as u64)
        .max(1)
        .min(1_048_576) as usize;
    let bgdt_block = if sb.block_size == 1024 { 2u64 } else { 1u64 };
    let bgdt_off = sb.part_base_byte + bgdt_block * sb.block_size;
    let mut raw = vec![0u8; group_count * sb.desc_size];
    let n = dev.read_at(bgdt_off, &mut raw)?;
    raw.truncate(n);

    let is_64 = (sb.incompat_flags & EXT4_INCOMPAT_64BIT) != 0 && sb.desc_size >= 64;
    let mut groups = Vec::with_capacity(group_count);
    for chunk in raw.chunks_exact(sb.desc_size) {
        let bb_lo = u32_le(&chunk[0..4]) as u64;
        let it_lo = u32_le(&chunk[8..12]) as u64;
        let fi_lo = u16_le(&chunk[0x0E..0x10]) as u32;
        let ud_lo = u16_le(&chunk[0x10..0x12]) as u32;
        let (bb_hi, it_hi, fi_hi, ud_hi) = if is_64 {
            (
                u32_le(&chunk[0x20..0x24]) as u64,
                u32_le(&chunk[0x28..0x2C]) as u64,
                u16_le(&chunk[0x2E..0x30]) as u32,
                u16_le(&chunk[0x30..0x32]) as u32,
            )
        } else {
            (0, 0, 0, 0)
        };
        groups.push(BlockGroupDesc {
            block_bitmap: bb_lo | (bb_hi << 32),
            inode_table: it_lo | (it_hi << 32),
            free_inodes_count: fi_lo | (fi_hi << 16),
            used_dirs_count: ud_lo | (ud_hi << 16),
        });
    }
    Ok(groups)
}

fn load_ext4_block_bitmaps(
    dev: &dyn VirtualBlockDevice,
    sb: &Ext4Superblock,
    groups: &[BlockGroupDesc],
    alloc_map: &mut DiskAllocationMap,
) -> Result<(), String> {
    // Mark boot/superblock/bgdt metadata
    let meta_blocks = if sb.block_size == 1024 { 3 } else { 2 };
    alloc_map.mark_byte_range(sb.part_base_byte, meta_blocks * sb.block_size);

    let mut bm = vec![0u8; sb.block_size as usize];
    for (g_idx, g) in groups.iter().enumerate() {
        if g.block_bitmap == 0 || g.block_bitmap >= sb.blocks_count {
            continue;
        }
        let bm_off = sb.part_base_byte + g.block_bitmap * sb.block_size;
        let n = dev.read_at(bm_off, &mut bm)?;
        let group_base_block = sb.first_data_block as u64 + (g_idx as u64) * (sb.blocks_per_group as u64);

        let mut run_start: Option<u64> = None;
        let flush = |start: u64, end_excl: u64, map: &mut DiskAllocationMap| {
            if end_excl > start {
                map.mark_byte_range(
                    sb.part_base_byte + start * sb.block_size,
                    (end_excl - start) * sb.block_size,
                );
            }
        };

        let max_bits = (sb.blocks_per_group as usize).min(n * 8);
        for bit_idx in 0..max_bits {
            let b = bm[bit_idx / 8];
            let set = (b & (1u8 << (bit_idx % 8))) != 0;
            let blk = group_base_block + bit_idx as u64;
            if blk >= sb.blocks_count {
                break;
            }
            if set {
                if run_start.is_none() {
                    run_start = Some(blk);
                }
            } else if let Some(rs) = run_start.take() {
                flush(rs, blk, alloc_map);
            }
        }
        if let Some(rs) = run_start {
            let end_blk = (group_base_block + max_bits as u64).min(sb.blocks_count);
            flush(rs, end_blk, alloc_map);
        }
    }
    Ok(())
}

#[inline]
fn ext4_decode_extra_time(base_lo: u32, extra: Option<u32>) -> (i64, u32) {
    match extra {
        Some(ex) => {
            let epoch_bits = (ex & 0x03) as i64;
            let secs = if epoch_bits == 0 {
                (base_lo as i32) as i64
            } else {
                (epoch_bits << 32) | (base_lo as i64)
            };
            let nsec = (ex >> 2).min(999_999_999);
            (secs, nsec)
        }
        None => ((base_lo as i32) as i64, 0),
    }
}

struct ParsedInode {
    mode: u16,
    size: u64,
    atime_utc: String,
    ctime_utc: String,
    mtime_utc: String,
    crtime_utc: String,
    links_count: u16,
    dtime: u32,
    flags: u32,
    i_block: [u8; 60],
}

fn read_inode(
    dev: &dyn VirtualBlockDevice,
    sb: &Ext4Superblock,
    groups: &[BlockGroupDesc],
    ino: u32,
) -> Result<Option<ParsedInode>, String> {
    if ino == 0 || ino > sb.inodes_count {
        return Ok(None);
    }
    let idx0 = (ino - 1) as u64;
    let group_idx = (idx0 / sb.inodes_per_group as u64) as usize;
    let in_group = idx0 % sb.inodes_per_group as u64;
    let Some(gd) = groups.get(group_idx) else {
        return Ok(None);
    };
    if gd.inode_table == 0 || gd.inode_table >= sb.blocks_count {
        return Ok(None);
    }

    let off = sb.part_base_byte + gd.inode_table * sb.block_size + in_group * (sb.inode_size as u64);
    let mut raw = vec![0u8; sb.inode_size];
    if dev.read_at(off, &mut raw)? < 128 {
        return Ok(None);
    }

    let mode = u16_le(&raw[0x00..0x02]);
    let is_reg = (mode & 0xF000) == 0x8000;
    let size_lo = u32_le(&raw[0x04..0x08]) as u64;
    let size_hi = if is_reg {
        u32_le(&raw[0x6C..0x70]) as u64
    } else {
        0
    };
    let size = size_lo | (size_hi << 32);

    let atime_lo = u32_le(&raw[0x08..0x0C]);
    let ctime_lo = u32_le(&raw[0x0C..0x10]);
    let mtime_lo = u32_le(&raw[0x10..0x14]);
    let dtime = u32_le(&raw[0x14..0x18]);
    let links_count = u16_le(&raw[0x1A..0x1C]);
    let flags = u32_le(&raw[0x20..0x24]);

    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[0x28..0x64]);

    let extra_isize = if sb.inode_size >= 132 {
        u16_le(&raw[0x80..0x82]) as usize
    } else {
        0
    };
    let has_ns = sb.inode_size >= 160 && extra_isize >= 16 && 0x90 <= raw.len();
    let (cs, cns) = ext4_decode_extra_time(
        ctime_lo,
        if has_ns { Some(u32_le(&raw[0x84..0x88])) } else { None },
    );
    let (ms, mns) = ext4_decode_extra_time(
        mtime_lo,
        if has_ns { Some(u32_le(&raw[0x88..0x8C])) } else { None },
    );
    let (as_, ans) = ext4_decode_extra_time(
        atime_lo,
        if has_ns { Some(u32_le(&raw[0x8C..0x90])) } else { None },
    );
    let crtime_utc = if sb.inode_size >= 160 && extra_isize >= 24 && 0x98 <= raw.len() {
        let cr_lo = u32_le(&raw[0x90..0x94]);
        let cr_ex = u32_le(&raw[0x94..0x98]);
        let (crs, crns) = ext4_decode_extra_time(cr_lo, Some(cr_ex));
        unix_ns_to_utc(crs, crns)
    } else {
        unix_ns_to_utc(cs, cns)
    };

    Ok(Some(ParsedInode {
        mode,
        size,
        atime_utc: unix_ns_to_utc(as_, ans),
        ctime_utc: if crtime_utc != "-" {
            crtime_utc
        } else {
            unix_ns_to_utc(cs, cns)
        },
        mtime_utc: unix_ns_to_utc(ms, mns),
        crtime_utc: unix_ns_to_utc(cs, cns),
        links_count,
        dtime,
        flags,
        i_block,
    }))
}

#[derive(Debug, Clone, Copy)]
struct BlockExtent {
    logical_block: u64,
    phys_block: Option<u64>, // None = uninitialized/sparse
    block_count: u64,
}

fn collect_extent_tree(
    dev: &dyn VirtualBlockDevice,
    sb: &Ext4Superblock,
    node_bytes: &[u8],
    depth_guard: u8,
    out: &mut Vec<BlockExtent>,
) -> Result<(), String> {
    if depth_guard > 6 || node_bytes.len() < 12 {
        return Ok(());
    }
    let magic = u16_le(&node_bytes[0..2]);
    if magic != EXT4_EXTENT_MAGIC {
        return Ok(());
    }
    let entries = u16_le(&node_bytes[2..4]) as usize;
    let depth = u16_le(&node_bytes[6..8]);
    let max_fit = (node_bytes.len() - 12) / 12;
    let count = entries.min(max_fit);

    if depth == 0 {
        for i in 0..count {
            let e = &node_bytes[12 + i * 12..24 + i * 12];
            let ee_block = u32_le(&e[0..4]) as u64;
            let raw_len = u16_le(&e[4..6]) as u64;
            let (is_uninit, ee_len) = if raw_len > 32768 {
                (true, raw_len - 32768)
            } else {
                (false, raw_len)
            };
            let ee_start_hi = u16_le(&e[6..8]) as u64;
            let ee_start_lo = u32_le(&e[8..12]) as u64;
            let phys = ee_start_lo | (ee_start_hi << 32);
            if ee_len > 0 {
                out.push(BlockExtent {
                    logical_block: ee_block,
                    phys_block: if is_uninit || phys == 0 { None } else { Some(phys) },
                    block_count: ee_len,
                });
            }
        }
    } else {
        let mut child_buf = vec![0u8; sb.block_size as usize];
        for i in 0..count {
            let e = &node_bytes[12 + i * 12..24 + i * 12];
            let leaf_lo = u32_le(&e[4..8]) as u64;
            let leaf_hi = u16_le(&e[8..10]) as u64;
            let leaf_blk = leaf_lo | (leaf_hi << 32);
            if leaf_blk == 0 || leaf_blk >= sb.blocks_count {
                continue;
            }
            let off = sb.part_base_byte + leaf_blk * sb.block_size;
            let n = dev.read_at(off, &mut child_buf)?;
            if n >= 12 {
                collect_extent_tree(dev, sb, &child_buf[..n], depth_guard + 1, out)?;
            }
        }
    }
    Ok(())
}

fn inode_block_extents(
    dev: &dyn VirtualBlockDevice,
    sb: &Ext4Superblock,
    inode: &ParsedInode,
) -> Result<Vec<BlockExtent>, String> {
    let mut out = Vec::new();
    let has_extent_magic = u16_le(&inode.i_block[0..2]) == EXT4_EXTENT_MAGIC;
    if (inode.flags & EXT4_EXTENTS_FL) != 0 || has_extent_magic {
        collect_extent_tree(dev, sb, &inode.i_block, 0, &mut out)?;
        out.sort_by_key(|e| e.logical_block);
        return Ok(out);
    }

    // Legacy direct blocks (0..12) + single-indirect (12) + double-indirect (13)
    for i in 0..12 {
        let blk = u32_le(&inode.i_block[i * 4..(i + 1) * 4]) as u64;
        if blk != 0 && blk < sb.blocks_count {
            out.push(BlockExtent {
                logical_block: i as u64,
                phys_block: Some(blk),
                block_count: 1,
            });
        }
    }
    let ptrs_per_block = (sb.block_size / 4).max(1);
    let max_logical_blocks = ((inode.size.saturating_add(sb.block_size - 1)) / sb.block_size)
        .max(12)
        .min(1_048_576);
    let ind_blk = u32_le(&inode.i_block[48..52]) as u64;
    if ind_blk != 0 && ind_blk < sb.blocks_count {
        let mut buf = vec![0u8; sb.block_size as usize];
        let n = dev.read_at(sb.part_base_byte + ind_blk * sb.block_size, &mut buf)?;
        for (idx, chunk) in buf[..n].chunks_exact(4).enumerate() {
            let lblk = 12 + idx as u64;
            if lblk >= max_logical_blocks {
                break;
            }
            let blk = u32_le(chunk) as u64;
            if blk != 0 && blk < sb.blocks_count {
                out.push(BlockExtent {
                    logical_block: lblk,
                    phys_block: Some(blk),
                    block_count: 1,
                });
            }
        }
    }
    let dind_blk = u32_le(&inode.i_block[52..56]) as u64;
    if dind_blk != 0 && dind_blk < sb.blocks_count && max_logical_blocks > 12 + ptrs_per_block {
        let mut l1_buf = vec![0u8; sb.block_size as usize];
        let mut l2_buf = vec![0u8; sb.block_size as usize];
        let n1 = dev.read_at(sb.part_base_byte + dind_blk * sb.block_size, &mut l1_buf)?;
        for (i1, c1) in l1_buf[..n1].chunks_exact(4).enumerate() {
            let base_lblk = 12 + ptrs_per_block + (i1 as u64) * ptrs_per_block;
            if base_lblk >= max_logical_blocks {
                break;
            }
            let sub_blk = u32_le(c1) as u64;
            if sub_blk == 0 || sub_blk >= sb.blocks_count {
                continue;
            }
            let n2 = dev.read_at(sb.part_base_byte + sub_blk * sb.block_size, &mut l2_buf)?;
            for (i2, c2) in l2_buf[..n2].chunks_exact(4).enumerate() {
                let lblk = base_lblk + i2 as u64;
                if lblk >= max_logical_blocks {
                    break;
                }
                let blk = u32_le(c2) as u64;
                if blk != 0 && blk < sb.blocks_count {
                    out.push(BlockExtent {
                        logical_block: lblk,
                        phys_block: Some(blk),
                        block_count: 1,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn extents_to_disk_runs(
    sb: &Ext4Superblock,
    extents: &[BlockExtent],
    file_size: u64,
    alloc_map: Option<&DiskAllocationMap>,
    check_reallocated: bool,
) -> (Vec<(u64, u64, u64)>, usize, usize) {
    let mut raw = Vec::new();
    let mut intact_blocks = 0usize;
    let mut reallocated_blocks = 0usize;
    let mut cur_byte = 0u64;

    for ext in extents {
        let ext_start_byte = ext.logical_block.saturating_mul(sb.block_size);
        if ext_start_byte >= file_size {
            break;
        }
        if ext_start_byte > cur_byte {
            raw.push((cur_byte, SPARSE_EXTENT_DISK_OFFSET, ext_start_byte - cur_byte));
            cur_byte = ext_start_byte;
        }
        for b in 0..ext.block_count {
            if cur_byte >= file_size {
                break;
            }
            let take = sb.block_size.min(file_size - cur_byte);
            match ext.phys_block {
                None => {
                    raw.push((cur_byte, SPARSE_EXTENT_DISK_OFFSET, take));
                }
                Some(pb) => {
                    let disk_off = sb.part_base_byte + (pb + b) * sb.block_size;
                    let contaminated = check_reallocated
                        && alloc_map
                            .map(|m| m.is_byte_allocated(disk_off))
                            .unwrap_or(false);
                    if contaminated {
                        reallocated_blocks += 1;
                        raw.push((cur_byte, SPARSE_EXTENT_DISK_OFFSET, take));
                    } else {
                        intact_blocks += 1;
                        raw.push((cur_byte, disk_off, take));
                    }
                }
            }
            cur_byte += take;
        }
    }
    if cur_byte < file_size {
        raw.push((cur_byte, SPARSE_EXTENT_DISK_OFFSET, file_size - cur_byte));
    }

    (coalesce_extent_runs(raw), intact_blocks, reallocated_blocks)
}

#[derive(Debug, Clone)]
struct Ext4DirEntry {
    ino: u32,
    name: String,
    file_type: u8,
    is_deleted_slack: bool,
}

fn scan_slack_region(
    slack: &[u8],
    inodes_count: u32,
    out: &mut Vec<Ext4DirEntry>,
    seen_slack: &mut HashSet<(u32, String)>,
) {
    let mut pos = 0usize;
    while pos + 12 <= slack.len() {
        let ino = u32_le(&slack[pos..pos + 4]);
        let rec_len = u16_le(&slack[pos + 4..pos + 6]) as usize;
        let name_len = slack[pos + 6] as usize;
        let ftype = slack[pos + 7];
        if ino >= 1
            && ino <= inodes_count
            && name_len >= 1
            && name_len <= 255
            && ftype <= 7
            && pos + 8 + name_len <= slack.len()
            && (rec_len >= 8 || pos + 8 + name_len <= slack.len())
        {
            if let Ok(name) = std::str::from_utf8(&slack[pos + 8..pos + 8 + name_len]) {
                if name != "."
                    && name != ".."
                    && !name.trim().is_empty()
                    && !name.chars().any(|c| c.is_control() || c == '/')
                    && seen_slack.insert((ino, name.to_string()))
                {
                    out.push(Ext4DirEntry {
                        ino,
                        name: name.to_string(),
                        file_type: ftype,
                        is_deleted_slack: true,
                    });
                    let step = ((8 + name_len + 3) & !3).max(8);
                    pos += step;
                    continue;
                }
            }
        }
        pos += 4;
    }
}

fn parse_ext4_dir_block(block: &[u8], inodes_count: u32) -> Vec<Ext4DirEntry> {
    let mut out = Vec::new();
    let mut seen_slack = HashSet::new();
    let mut pos = 0usize;
    while pos + 8 <= block.len() {
        let ino = u32_le(&block[pos..pos + 4]);
        let raw_rec_len = u16_le(&block[pos + 4..pos + 6]);
        let rec_len = if raw_rec_len == 0xFFFF && block.len() >= 65536 {
            65536usize
        } else {
            raw_rec_len as usize
        };
        let name_len = block[pos + 6] as usize;
        let ftype = block[pos + 7];
        if rec_len < 8 || (rec_len % 4) != 0 || pos + rec_len > block.len() {
            break;
        }

        if ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
            if let Ok(name) = std::str::from_utf8(&block[pos + 8..pos + 8 + name_len]) {
                if name != "." && name != ".." && !name.trim().is_empty() {
                    out.push(Ext4DirEntry {
                        ino,
                        name: name.to_string(),
                        file_type: ftype,
                        is_deleted_slack: false,
                    });
                }
            }
            let actual_len = ((8 + name_len + 3) & !3).max(8);
            if rec_len > actual_len + 8 {
                scan_slack_region(
                    &block[pos + actual_len..pos + rec_len],
                    inodes_count,
                    &mut out,
                    &mut seen_slack,
                );
            }
        } else if ino == 0 && rec_len >= 12 {
            // Unlinked leading entry in block
            scan_slack_region(
                &block[pos..pos + rec_len],
                inodes_count,
                &mut out,
                &mut seen_slack,
            );
        }

        pos += rec_len;
    }
    out
}

/// Scans an EXT4 partition starting at `part_start_sector` into forensic file entries.
pub fn scan_ext4_volume(
    dev: &dyn VirtualBlockDevice,
    part_start_sector: u64,
    partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    let (files, _, _) =
        scan_ext4_volume_full(dev, part_start_sector, partition_index, None)?;
    Ok(files)
}

/// Full EXT4 scan returning entries, `DiskAllocationMap` (from block bitmaps), and notes.
pub fn scan_ext4_volume_full(
    dev: &dyn VirtualBlockDevice,
    part_start_sector: u64,
    partition_index: usize,
    skip_hash_above_bytes: Option<u64>,
) -> Result<(Vec<ForensicFileEntry>, DiskAllocationMap, Vec<String>), String> {
    let sb = probe_ext4_superblock(dev, part_start_sector)
        .ok_or_else(|| format!("扇区 #{part_start_sector} 未检测到有效 EXT4 超级块 (0xEF53)。"))?;
    let groups = read_block_groups(dev, &sb)?;

    let mut alloc_map = DiskAllocationMap::new(512);
    load_ext4_block_bitmaps(dev, &sb, &groups, &mut alloc_map)?;

    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut dir_queue: VecDeque<(u32, String, bool)> = VecDeque::new();
    dir_queue.push_back((2, "/".to_string(), false));
    visited_dirs.insert(2);

    let mut discovered: Vec<(Ext4DirEntry, String, ParsedInode, bool)> = Vec::new();
    let mut seen_entries: HashSet<(u32, String, bool)> = HashSet::new();
    let mut unreadable_dirs: Vec<String> = Vec::new();
    let mut unreadable_dir_count: usize = 0;

    while let Some((dir_ino, dir_path, parent_hidden)) = dir_queue.pop_front() {
        let Some(dir_inode) = read_inode(dev, &sb, &groups, dir_ino)? else {
            unreadable_dir_count += 1;
            continue;
        };
        if (dir_inode.mode & 0xF000) != 0x4000 {
            unreadable_dir_count += 1;
            if unreadable_dirs.len() < 8 {
                let g_idx =
                    ((dir_ino.saturating_sub(1)) as u64 / sb.inodes_per_group as u64) as usize;
                let desc = if let Some(gd) = groups.get(g_idx) {
                    let it_off = sb.part_base_byte + gd.inode_table * sb.block_size;
                    let used_inos = sb.inodes_per_group.saturating_sub(gd.free_inodes_count);
                    format!(
                        "{dir_path} (ino #{dir_ino}, group {g_idx}, it_off=0x{it_off:X}/{:.2} GiB, mode=0o{:o}, BGDT used_inodes={used_inos}/used_dirs={})",
                        (it_off as f64) / (1024.0 * 1024.0 * 1024.0),
                        dir_inode.mode,
                        gd.used_dirs_count
                    )
                } else {
                    format!("{dir_path} (ino #{dir_ino}, mode=0o{:o})", dir_inode.mode)
                };
                unreadable_dirs.push(desc);
            }
            continue;
        }
        let exts = inode_block_extents(dev, &sb, &dir_inode)?;
        let (runs, _, _) = extents_to_disk_runs(&sb, &exts, dir_inode.size.max(sb.block_size), None, false);
        let dir_bytes = crate::fs::read_from_runs(
            dev,
            &runs,
            dir_inode.size.max(sb.block_size),
            0,
            dir_inode.size.clamp(sb.block_size, 16 * 1024 * 1024) as usize,
        )?;

        for block in dir_bytes.chunks_exact(sb.block_size as usize) {
            for de in parse_ext4_dir_block(block, sb.inodes_count) {
                if de.name == "lost+found" && de.ino == 11 {
                    continue;
                }
                let full_path = if dir_path == "/" {
                    format!("/{}", de.name)
                } else {
                    format!("{dir_path}/{}", de.name)
                };
                let Some(inode) = read_inode(dev, &sb, &groups, de.ino)? else {
                    continue;
                };
                let is_dir = (inode.mode & 0xF000) == 0x4000 || de.file_type == 2;
                let is_reg = (inode.mode & 0xF000) == 0x8000 || de.file_type == 1;
                let entry_hidden = parent_hidden || de.name.starts_with('.');

                if is_dir && !de.is_deleted_slack && visited_dirs.insert(de.ino) {
                    dir_queue.push_back((de.ino, full_path, entry_hidden));
                } else if is_reg && seen_entries.insert((de.ino, full_path.clone(), de.is_deleted_slack))
                {
                    discovered.push((de, full_path, inode, entry_hidden));
                }
            }
        }
    }

    let fast_metadata_only = skip_hash_above_bytes == Some(0);
    let mut entries = Vec::with_capacity(discovered.len());
    for (idx, (de, full_path, inode, is_hidden)) in discovered.into_iter().enumerate() {
        let inode_reused = de.is_deleted_slack
            && ((inode.mode & 0xF000) != 0x8000 || (inode.links_count > 0 && inode.dtime == 0));
        let is_deleted = de.is_deleted_slack || inode.links_count == 0 || inode.dtime != 0;
        let (parent_dir, disp_name, extension) = split_ext_and_parent(&full_path);

        let exts = inode_block_extents(dev, &sb, &inode)?;
        let (runs, intact_blks, reallocated_blks) = if inode_reused {
            (Vec::new(), 0, 0)
        } else {
            extents_to_disk_runs(&sb, &exts, inode.size, Some(&alloc_map), is_deleted)
        };
        let extent_blob = encode_extents(&runs);

        if !is_deleted {
            for &(_, d_off, d_len) in &runs {
                if d_off != SPARSE_EXTENT_DISK_OFFSET {
                    alloc_map.mark_byte_range(d_off, d_len);
                }
            }
        }

        let inspect = if inode_reused || fast_metadata_only {
            crate::fs::metadata_only_inspect(dev, inode.size, &extension)?
        } else {
            inspect_runs_streaming_for_path(
                dev,
                &runs,
                inode.size,
                &extension,
                &full_path,
                is_deleted,
                skip_hash_above_bytes,
            )?
        };

        let (recoverability_state, integrity_pct) = if inode_reused {
            ("InodeReused".to_string(), 0u8)
        } else if !is_deleted || inode.size == 0 {
            ("Intact".to_string(), 100u8)
        } else if intact_blks == 0 {
            ("Overwritten".to_string(), 0u8)
        } else if reallocated_blks == 0 {
            ("Intact".to_string(), 100u8)
        } else {
            let tot = intact_blks + reallocated_blks;
            ("PartialReallocated".to_string(), ((intact_blks * 100) / tot).clamp(1, 99) as u8)
        };

        let first_phys_block = exts.iter().find_map(|e| e.phys_block);
        let first_sector = runs
            .iter()
            .find(|r| r.1 != SPARSE_EXTENT_DISK_OFFSET)
            .map(|r| r.1 / 512);
        let physical_location = match (first_phys_block, first_sector) {
            (Some(blk), Some(sec)) => format!("Inode #{} · 块 #{blk} · 扇区 #{sec}", de.ino),
            (None, Some(sec)) => format!("Inode #{} · 扇区 #{sec}", de.ino),
            (Some(blk), None) => format!("Inode #{} · 块 #{blk}", de.ino),
            (None, None) => format!("Inode #{}", de.ino),
        };
        let recoverability_note = if inode_reused {
            format!(
                "警告：已删除目录项关联的 Inode #{} 已被活动对象复用（mode=0o{:o}, links={}），原删除文件内容不可恢复。",
                de.ino, inode.mode, inode.links_count
            )
        } else if is_deleted {
            format!(
                "EXT4 目录 rec_len Slack / 已删除 Inode #{}，完整度 {}% ({recoverability_state})，创建时间 {}。",
                de.ino, integrity_pct, inode.crtime_utc
            )
        } else {
            String::new()
        };

        entries.push(ForensicFileEntry {
            id: idx + 1,
            source_id: String::new(),
            path: full_path,
            parent_dir,
            name: disp_name,
            extension,
            size: inode.size,
            mtime_utc: inode.mtime_utc,
            atime_utc: inode.atime_utc,
            ctime_utc: inode.ctime_utc,
            etime_utc: String::new(),
            status_label: format_status_label(is_deleted, is_hidden, false, inspect.sig_mismatch),
            is_deleted,
            is_hidden,
            is_ads: false,
            sig_mismatch: inspect.sig_mismatch,
            sig_mismatch_detail: inspect.sig_mismatch_detail,
            recoverability_note,
            physical_location,
            header_hex_16: inspect.header_hex_16,
            header_magic_desc: inspect.header_magic_desc,
            sha256: inspect.sha256,
            strings_preview: inspect.strings_preview,
            hex_preview: inspect.hex_preview,
            has_visible_strings: inspect.has_visible_strings,
            searchable_text: inspect.searchable_text,
            iocs: inspect.iocs,
            exif_gps: inspect.exif_gps,
            tag: EvidenceTag::None,
            fs_kind: "EXT4".to_string(),
            part_start_sector,
            mft_record_num: Some(de.ino as u64),
            ads_stream_name: None,
            first_cluster: None,
            first_sector,
            partition_index,
            extent_blob,
            recoverability_state,
            integrity_pct,
            timestomp_anomaly: None,
            recycle_orig_path: None,
            deleted_at_utc: None,
            blake3: inspect.blake3,
            md5: inspect.md5,
            doc_metadata: Vec::new(),
        });
    }

    let mut notes = Vec::new();
    if !sb.volume_name.is_empty() {
        notes.push(format!("EXT4 卷标: {}", sb.volume_name));
    }
    if !sb.fs_uuid.is_empty() && sb.fs_uuid != "00000000-0000-0000-0000-000000000000" {
        notes.push(format!("EXT4 UUID: {}", sb.fs_uuid));
    }
    if unreadable_dir_count > 0 {
        notes.push(format!(
            "EXT4 检出 {unreadable_dir_count} 个活跃目录指向全零/无效 Inode（可能存在镜像截断、稀疏空洞或区域擦除）: {}",
            unreadable_dirs.join("; ")
        ));
    }
    Ok((entries, alloc_map, notes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ContainerInfo;

    struct MemDev {
        data: Vec<u8>,
        info: ContainerInfo,
    }
    impl VirtualBlockDevice for MemDev {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }
        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            if offset >= self.data.len() as u64 {
                return Ok(0);
            }
            let n = ((self.data.len() as u64) - offset).min(buf.len() as u64) as usize;
            buf[..n].copy_from_slice(&self.data[offset as usize..offset as usize + n]);
            Ok(n)
        }
    }

    fn write_extent_leaf(inode_block: &mut [u8], lblock: u32, pblock: u64, len: u16) {
        inode_block[0..2].copy_from_slice(&0xF30Au16.to_le_bytes()); // eh_magic
        inode_block[2..4].copy_from_slice(&1u16.to_le_bytes()); // eh_entries
        inode_block[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max
        inode_block[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
        let e = &mut inode_block[12..24];
        e[0..4].copy_from_slice(&lblock.to_le_bytes());
        e[4..6].copy_from_slice(&len.to_le_bytes());
        e[6..8].copy_from_slice(&((pblock >> 32) as u16).to_le_bytes());
        e[8..12].copy_from_slice(&(pblock as u32).to_le_bytes());
    }

    #[test]
    fn ext4_extent_tree_nanosecond_timestamps_and_dir_slack() {
        // 4 KiB blocks, 64 blocks = 256 KiB EXT4 image
        let bs = 4096usize;
        let mut disk = vec![0u8; 64 * bs];

        // Superblock at offset 1024
        let sb = &mut disk[1024..2048];
        sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes()); // inodes_count
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes()); // blocks_count_lo
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // first_data_block = 0
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_block_size = 2 => 4096 B
        sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes()); // blocks_per_group
        sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes()); // inodes_per_group
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // rev 1
        sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // inode_size = 256
        sb[0x60..0x64].copy_from_slice(&(0x0040u32 | 0x0002u32).to_le_bytes()); // EXTENTS | FILETYPE

        // BGDT at block 1 (offset 4096): block_bitmap=2, inode_bitmap=3, inode_table=4
        let bgdt = &mut disk[bs..bs + 32];
        bgdt[0..4].copy_from_slice(&2u32.to_le_bytes());
        bgdt[4..8].copy_from_slice(&3u32.to_le_bytes());
        bgdt[8..12].copy_from_slice(&4u32.to_le_bytes());

        // Block bitmap at block 2: mark blocks 0..=11 allocated (block 12 for deleted file is free!)
        disk[2 * bs] = 0xFF;
        disk[2 * bs + 1] = 0x0F;

        // Inode table starts at block 4 (4096 * 4 = 16384), 256B/inode
        let inode_off = |ino: usize| 4 * bs + (ino - 1) * 256;

        // Inode #2 (root dir) -> block 10
        {
            let i2 = &mut disk[inode_off(2)..inode_off(2) + 256];
            i2[0..2].copy_from_slice(&0x4000u16.to_le_bytes()); // dir
            i2[4..8].copy_from_slice(&(bs as u32).to_le_bytes());
            i2[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            i2[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i2[0x28..0x64], 0, 10, 1);
        }

        // Inode #12 (active file "note.txt", 19 B, block 11, nanosecond mtime)
        let payload_active = b"ext4_extent_tree_ok";
        disk[11 * bs..11 * bs + payload_active.len()].copy_from_slice(payload_active);
        {
            let i12 = &mut disk[inode_off(12)..inode_off(12) + 256];
            i12[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
            i12[4..8].copy_from_slice(&(payload_active.len() as u32).to_le_bytes());
            let ts: u32 = 1_700_000_000;
            let extra: u32 = 123_456_789 << 2; // 123,456,789 ns
            i12[0x08..0x0C].copy_from_slice(&ts.to_le_bytes());
            i12[0x0C..0x10].copy_from_slice(&ts.to_le_bytes());
            i12[0x10..0x14].copy_from_slice(&ts.to_le_bytes());
            i12[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            i12[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            i12[0x80..0x82].copy_from_slice(&32u16.to_le_bytes()); // extra_isize = 32
            i12[0x84..0x88].copy_from_slice(&extra.to_le_bytes());
            i12[0x88..0x8C].copy_from_slice(&extra.to_le_bytes());
            i12[0x8C..0x90].copy_from_slice(&extra.to_le_bytes());
            write_extent_leaf(&mut i12[0x28..0x64], 0, 11, 1);
        }

        // Inode #13 (deleted file "ghost.log", 14 B, block 12 free in bitmap)
        let payload_del = b"ext4_slack_hit";
        disk[12 * bs..12 * bs + payload_del.len()].copy_from_slice(payload_del);
        {
            let i13 = &mut disk[inode_off(13)..inode_off(13) + 256];
            i13[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
            i13[4..8].copy_from_slice(&(payload_del.len() as u32).to_le_bytes());
            i13[0x14..0x18].copy_from_slice(&1_700_000_100u32.to_le_bytes()); // dtime != 0
            i13[0x1A..0x1C].copy_from_slice(&0u16.to_le_bytes());
            i13[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i13[0x28..0x64], 0, 12, 1);
        }

        // Root dir block at block 10:
        // Entry 0: ino=12 "note.txt" with expanded rec_len=4096 hiding deleted entry "ghost.log" in slack!
        let dir = &mut disk[10 * bs..11 * bs];
        dir[0..4].copy_from_slice(&12u32.to_le_bytes());
        dir[4..6].copy_from_slice(&4096u16.to_le_bytes()); // expanded rec_len
        dir[6] = 8; // "note.txt"
        dir[7] = 1; // regular file
        dir[8..16].copy_from_slice(b"note.txt");

        // Slack at offset 16 inside entry 0's rec_len: deleted entry ino=13 "ghost.log"
        dir[16..20].copy_from_slice(&13u32.to_le_bytes());
        dir[20..22].copy_from_slice(&20u16.to_le_bytes());
        dir[22] = 9;
        dir[23] = 1;
        dir[24..33].copy_from_slice(b"ghost.log");

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };

        let (files, alloc, _) = scan_ext4_volume_full(&dev, 0, 0, None).unwrap();
        assert_eq!(files.len(), 2);

        let note = files.iter().find(|f| f.name == "note.txt").unwrap();
        assert!(!note.is_deleted);
        assert!(note.mtime_utc.contains(".123456789"));
        assert!(note.strings_preview.contains("ext4_extent_tree_ok"));
        assert!(alloc.is_byte_allocated((11 * bs) as u64));
        assert!(!alloc.is_byte_allocated((12 * bs) as u64));

        let ghost = files.iter().find(|f| f.name == "ghost.log").unwrap();
        assert!(ghost.is_deleted);
        assert_eq!(ghost.recoverability_state, "Intact");
        assert!(ghost.strings_preview.contains("ext4_slack_hit"));
        crate::assert_pure_volume_import(&dev.data, "EXT4", 2);
    }

    #[test]
    fn ext4_reports_zeroed_active_directory_inode_diagnostics() {
        let bs = 4096usize;
        let mut disk = vec![0u8; 64 * bs];

        let sb = &mut disk[1024..2048];
        sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
        sb[0x60..0x64].copy_from_slice(&(0x0040u32 | 0x0002u32).to_le_bytes());

        let bgdt = &mut disk[bs..bs + 32];
        bgdt[0..4].copy_from_slice(&2u32.to_le_bytes());
        bgdt[4..8].copy_from_slice(&3u32.to_le_bytes());
        bgdt[8..12].copy_from_slice(&4u32.to_le_bytes());
        bgdt[0x0E..0x10].copy_from_slice(&44u16.to_le_bytes()); // free_inodes=44 => used_inodes=20
        bgdt[0x10..0x12].copy_from_slice(&5u16.to_le_bytes()); // used_dirs=5

        let inode_off = |ino: usize| 4 * bs + (ino - 1) * 256;
        {
            let i2 = &mut disk[inode_off(2)..inode_off(2) + 256];
            i2[0..2].copy_from_slice(&0x4000u16.to_le_bytes());
            i2[4..8].copy_from_slice(&(bs as u32).to_le_bytes());
            i2[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
            i2[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i2[0x28..0x64], 0, 10, 1);
        }

        // Root dir entry pointing to ino #15 ("etc", file_type=2 dir), whose inode stays all-zero!
        let dir = &mut disk[10 * bs..11 * bs];
        dir[0..4].copy_from_slice(&15u32.to_le_bytes());
        dir[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
        dir[6] = 3;
        dir[7] = 2; // directory
        dir[8..11].copy_from_slice(b"etc");

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };

        let (files, _, notes) = scan_ext4_volume_full(&dev, 0, 0, None).unwrap();
        assert!(files.is_empty());
        assert!(
            notes
                .iter()
                .any(|n| n.contains("/etc") && n.contains("ino #15") && n.contains("used_inodes=20/used_dirs=5")),
            "expected zeroed active dir diagnostic note, got {notes:?}"
        );
    }

    #[test]
    fn ext4_fast_metadata_only_skips_payload_reads() {
        let bs = 4096usize;
        let mut disk = vec![0u8; 64 * bs];
        let sb = &mut disk[1024..2048];
        sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
        sb[0x60..0x64].copy_from_slice(&(0x0040u32 | 0x0002u32).to_le_bytes());

        let bgdt = &mut disk[bs..bs + 32];
        bgdt[0..4].copy_from_slice(&2u32.to_le_bytes());
        bgdt[4..8].copy_from_slice(&3u32.to_le_bytes());
        bgdt[8..12].copy_from_slice(&4u32.to_le_bytes());
        let inode_off = |ino: usize| 4 * bs + (ino - 1) * 256;
        {
            let i2 = &mut disk[inode_off(2)..inode_off(2) + 256];
            i2[0..2].copy_from_slice(&0x4000u16.to_le_bytes());
            i2[4..8].copy_from_slice(&(bs as u32).to_le_bytes());
            i2[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            i2[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i2[0x28..0x64], 0, 10, 1);
        }
        let payload = b"SECRET_PAYLOAD_SHOULD_NOT_BE_PREINDEXED_IN_L1";
        disk[11 * bs..11 * bs + payload.len()].copy_from_slice(payload);
        {
            let i12 = &mut disk[inode_off(12)..inode_off(12) + 256];
            i12[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
            i12[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            i12[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            i12[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i12[0x28..0x64], 0, 11, 1);
        }
        let dir = &mut disk[10 * bs..11 * bs];
        dir[0..4].copy_from_slice(&12u32.to_le_bytes());
        dir[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
        dir[6] = 8;
        dir[7] = 1;
        dir[8..16].copy_from_slice(b"note.txt");

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let (files, _, _) = scan_ext4_volume_full(&dev, 0, 0, Some(0)).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].header_magic_desc.starts_with("待按需解析"));
        assert!(files[0].searchable_text.is_empty());
        assert_eq!(files[0].sha256, "Pending");
    }

    #[test]
    fn ext4_active_dir_to_deleted_inode_reports_inode_reused_and_block_location() {
        let bs = 4096usize;
        let mut disk = vec![0u8; 64 * bs];
        let sb = &mut disk[1024..2048];
        sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
        sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
        sb[0x60..0x64].copy_from_slice(&(0x0040u32 | 0x0002u32).to_le_bytes());

        let bgdt = &mut disk[bs..bs + 32];
        bgdt[0..4].copy_from_slice(&2u32.to_le_bytes());
        bgdt[4..8].copy_from_slice(&3u32.to_le_bytes());
        bgdt[8..12].copy_from_slice(&4u32.to_le_bytes());
        let inode_off = |ino: usize| 4 * bs + (ino - 1) * 256;
        {
            let i2 = &mut disk[inode_off(2)..inode_off(2) + 256];
            i2[0..2].copy_from_slice(&0x4000u16.to_le_bytes());
            i2[4..8].copy_from_slice(&(bs as u32).to_le_bytes());
            i2[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
            i2[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i2[0x28..0x64], 0, 10, 1);
        }
        disk[11 * bs..11 * bs + 5].copy_from_slice(b"ALIVE");
        {
            let i12 = &mut disk[inode_off(12)..inode_off(12) + 256];
            i12[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
            i12[4..8].copy_from_slice(&5u32.to_le_bytes());
            i12[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            i12[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i12[0x28..0x64], 0, 11, 1);
        }
        {
            // Reused live inode #13 (links_count=1, dtime=0) still referenced by deleted slack dir entry
            let i13 = &mut disk[inode_off(13)..inode_off(13) + 256];
            i13[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
            i13[4..8].copy_from_slice(&128u32.to_le_bytes());
            i13[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
            i13[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
            i13[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
            write_extent_leaf(&mut i13[0x28..0x64], 0, 12, 1);
        }
        let dir = &mut disk[10 * bs..11 * bs];
        dir[0..4].copy_from_slice(&12u32.to_le_bytes());
        dir[4..6].copy_from_slice(&(bs as u16).to_le_bytes()); // alive.txt spans full block; tail at 20 is slack
        dir[6] = 9;
        dir[7] = 1;
        dir[8..17].copy_from_slice(b"alive.txt");
        dir[20..24].copy_from_slice(&13u32.to_le_bytes());
        dir[24..26].copy_from_slice(&((bs - 20) as u16).to_le_bytes());
        dir[26] = 10;
        dir[27] = 1;
        dir[28..38].copy_from_slice(b"reused.txt");

        let dev = MemDev {
            info: ContainerInfo {
                format_name: "MEM".to_string(),
                logical_size: disk.len() as u64,
                ..Default::default()
            },
            data: disk,
        };
        let (files, _, _) = scan_ext4_volume_full(&dev, 0, 0, Some(0)).unwrap();
        let alive = files.iter().find(|f| f.name == "alive.txt").unwrap();
        assert!(alive.physical_location.contains("块 #11"), "{}", alive.physical_location);
        let reused = files.iter().find(|f| f.name == "reused.txt").unwrap();
        assert_eq!(reused.recoverability_state, "InodeReused");
        assert!(reused.extent_blob.is_empty());
    }
}
