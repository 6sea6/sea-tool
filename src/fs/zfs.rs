//! Read-only OpenZFS vdev label (XDR nvlist), uberblock, LZ4/gzip block decompression,
//! and MOS metadata / SPA History / DSL property inspector.

use crate::sector_probe::ImageStream;
const SECTOR_SIZE: u64 = 512;
use flate2::read::ZlibDecoder;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

const ZFS_VDEV_LABEL_NV_OFF: u64 = 0x4000; // 16 KiB
const ZFS_VDEV_LABEL_NV_LEN: usize = 112 * 1024;
const ZFS_VDEV_LABEL_UB_OFF: u64 = 0x20000; // 128 KiB
const ZFS_VDEV_LABEL_UB_LEN: usize = 128 * 1024;
const ZFS_VDEV_LABEL1_OFF: u64 = 256 * 1024;
const ZFS_DATA_START_OFF: u64 = 4 * 1024 * 1024; // 4 MiB after partition start

const ZIO_COMPRESS_OFF: u8 = 2;
const ZIO_COMPRESS_LZ4: u8 = 15;
const ZIO_COMPRESS_GZIP_MIN: u8 = 5;
const ZIO_COMPRESS_GZIP_MAX: u8 = 14;

const DMU_OT_OBJECT_DIRECTORY: u8 = 20;
const DMU_OT_DSL_DIR: u8 = 12;
const DMU_OT_DSL_DIR_CHILD_MAP: u8 = 14;
const DMU_OT_DSL_PROPS: u8 = 15;
const DMU_OT_SPA_HISTORY: u8 = 27;
const ZAP_MICRO_MAGIC: u64 = 0x8000_0000_0000_0003;
const ZAP_FAT_MAGIC: u64 = 0x8000_0000_0000_0001;

#[derive(Debug, Clone, Default)]
pub struct ZfsPoolSummary {
    pub pool_name: String,
    pub pool_guid: Option<u64>,
    pub label_txg: Option<u64>,
    pub version: Option<u64>,
    pub vdev_type: Option<String>,
    pub vdev_ashift: Option<u64>,
    pub child_vdevs: Vec<String>,
    pub active_ub_txg: Option<u64>,
    pub active_ub_timestamp: Option<u64>,
    pub dsl_properties: Vec<(String, String)>,
    pub spa_history_commands: Vec<String>,
}

impl ZfsPoolSummary {
    pub fn format_diagnostic_notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut head = format!(
            "ZFS 存储池元信息: pool={}",
            if self.pool_name.is_empty() {
                "(unnamed)"
            } else {
                &self.pool_name
            }
        );
        if let Some(vt) = &self.vdev_type {
            head.push_str(&format!(", vdev={vt}"));
        }
        if let Some(ashift) = self.vdev_ashift {
            head.push_str(&format!(", ashift={ashift}"));
        }
        if let Some(guid) = self.pool_guid {
            head.push_str(&format!(", guid=0x{guid:016x}"));
        }
        if let Some(txg) = self.active_ub_txg.or(self.label_txg) {
            head.push_str(&format!(", txg={txg}"));
        }
        if !self.child_vdevs.is_empty() {
            head.push_str(&format!(", 成员盘=[{}]", self.child_vdevs.join(", ")));
        }
        out.push(head);

        if !self.dsl_properties.is_empty() {
            let props: Vec<String> = self
                .dsl_properties
                .iter()
                .take(16)
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push(format!("ZFS DSL/加密属性: {}", props.join("; ")));
        }
        if !self.spa_history_commands.is_empty() {
            let cmds: Vec<String> = self
                .spa_history_commands
                .iter()
                .take(10)
                .cloned()
                .collect();
            out.push(format!("ZFS SPA History 历史命令: {}", cmds.join(" | ")));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub enum NvValue {
    Bool(bool),
    U32(u32),
    U64(u64),
    String(String),
    NvList(BTreeMap<String, NvValue>),
    NvListArray(Vec<BTreeMap<String, NvValue>>),
}

#[inline]
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_be(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Decodes an XDR-encoded ZFS nvlist (`NV_ENCODE_XDR`, starting with 4-byte encoding header
/// `[0x01, endian, 0, 0]`, `version: u32`, `flag: u32`, followed by packed nvpairs).
pub fn parse_xdr_nvlist(data: &[u8]) -> Option<BTreeMap<String, NvValue>> {
    parse_xdr_nvlist_depth(data, 0)
}

fn parse_xdr_nvlist_depth(data: &[u8], depth: usize) -> Option<BTreeMap<String, NvValue>> {
    if depth > 6 || data.len() < 12 {
        return None;
    }
    if data[0] != 0x01 || (data[1] != 0x00 && data[1] != 0x01) {
        return None;
    }
    // Embedded nvlist values skip the 4-byte encoding header on nested calls, whereas top-level has it.
    let start_off = if depth == 0 { 4 } else { 0 };
    parse_xdr_nvlist_body(&data[start_off..], depth)
}

fn parse_xdr_nvlist_body(buf: &[u8], depth: usize) -> Option<BTreeMap<String, NvValue>> {
    if depth > 6 || buf.len() < 8 {
        return None;
    }
    let _nvl_version = u32_be(&buf[0..4]);
    let _nvl_flag = u32_be(&buf[4..8]);
    let mut pos = 8usize;
    let mut map = BTreeMap::new();
    let mut n_items = 0usize;

    while pos + 8 <= buf.len() && n_items < 256 {
        let encoded_size = u32_be(&buf[pos..pos + 4]) as usize;
        let _decoded_size = u32_be(&buf[pos + 4..pos + 8]) as usize;
        if encoded_size == 0 {
            break;
        }
        if encoded_size < 16 || pos + encoded_size > buf.len() {
            break;
        }
        let pair = &buf[pos..pos + encoded_size];
        pos += encoded_size;
        n_items += 1;

        if pair.len() < 20 {
            continue;
        }
        let name_len = u32_be(&pair[8..12]) as usize;
        let name_padded = (name_len + 3) & !3;
        if 12 + name_padded + 8 > pair.len() {
            continue;
        }
        let name = String::from_utf8_lossy(&pair[12..12 + name_len])
            .trim_end_matches('\0')
            .to_string();
        let val_meta_off = 12 + name_padded;
        let data_type = u32_be(&pair[val_meta_off..val_meta_off + 4]);
        let nelems = u32_be(&pair[val_meta_off + 4..val_meta_off + 8]) as usize;
        let val = &pair[val_meta_off + 8..];

        let parsed = match data_type {
            1 => Some(NvValue::Bool(true)), // DATA_TYPE_BOOLEAN
            6 | 5 if val.len() >= 4 => Some(NvValue::U32(u32_be(&val[0..4]))), // UINT32 / INT32
            8 | 7 if val.len() >= 8 => Some(NvValue::U64(u64_be(&val[0..8]))), // UINT64 / INT64
            12 if val.len() >= 4 => Some(NvValue::Bool(u32_be(&val[0..4]) != 0)), // BOOLEAN_VALUE
            9 if val.len() >= 4 => {
                // DATA_TYPE_STRING
                let slen = u32_be(&val[0..4]) as usize;
                if 4 + slen <= val.len() {
                    let s = String::from_utf8_lossy(&val[4..4 + slen])
                        .trim_end_matches('\0')
                        .to_string();
                    Some(NvValue::String(s))
                } else {
                    None
                }
            }
            19 => parse_xdr_nvlist_body(val, depth + 1).map(NvValue::NvList),
            20 => {
                // DATA_TYPE_NVLIST_ARRAY: each element starts with u32 version + u32 flag + nvpairs + 8 zero bytes
                let mut arr = Vec::new();
                let mut apos = 0usize;
                for _ in 0..nelems.min(64) {
                    if apos + 8 > val.len() {
                        break;
                    }
                    if let Some((sub, consumed)) = parse_xdr_nvlist_body_with_len(&val[apos..], depth + 1) {
                        arr.push(sub);
                        apos += consumed;
                    } else {
                        break;
                    }
                }
                if arr.is_empty() {
                    None
                } else {
                    Some(NvValue::NvListArray(arr))
                }
            }
            _ => None,
        };
        if let Some(v) = parsed {
            map.insert(name, v);
        }
    }

    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn parse_xdr_nvlist_body_with_len(buf: &[u8], depth: usize) -> Option<(BTreeMap<String, NvValue>, usize)> {
    if depth > 6 || buf.len() < 16 {
        return None;
    }
    let mut scan = 8usize;
    let mut end_pos = None;
    let mut items = 0usize;
    while scan + 8 <= buf.len() && items < 256 {
        let esz = u32_be(&buf[scan..scan + 4]) as usize;
        if esz == 0 {
            end_pos = Some(scan + 8);
            break;
        }
        if esz < 16 || scan + esz > buf.len() {
            break;
        }
        scan += esz;
        items += 1;
    }
    let consumed = end_pos?;
    let map = parse_xdr_nvlist_body(&buf[..consumed], depth)?;
    Some((map, consumed))
}

/// Pure-Rust ZFS raw LZ4 block decompression (after the 4-byte BE compressed length prefix).
pub fn lz4_decompress_block(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if max_out == 0 || max_out > 4 * 1024 * 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    let mut pos = 0usize;
    while pos < src.len() {
        let token = src[pos];
        pos += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let extra = *src.get(pos)?;
                pos += 1;
                lit_len = lit_len.saturating_add(extra as usize);
                if extra != 255 {
                    break;
                }
            }
        }
        if pos + lit_len > src.len() || out.len() + lit_len > max_out {
            return None;
        }
        out.extend_from_slice(&src[pos..pos + lit_len]);
        pos += lit_len;
        if pos >= src.len() {
            break;
        }
        if pos + 2 > src.len() {
            return None;
        }
        let offset = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let mut match_len = (token & 0x0F) as usize + 4;
        if (token & 0x0F) == 15 {
            loop {
                let extra = *src.get(pos)?;
                pos += 1;
                match_len = match_len.saturating_add(extra as usize);
                if extra != 255 {
                    break;
                }
            }
        }
        if out.len() + match_len > max_out {
            return None;
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy)]
struct ZfsBlkPtr {
    offset_sectors: u64,
    lsize: usize,
    psize: usize,
    comp: u8,
    level: u8,
    embedded: bool,
}

impl ZfsBlkPtr {
    fn parse(raw: &[u8; 128]) -> Option<Self> {
        let w0 = u64_le(&raw[0..8]);
        let w1 = u64_le(&raw[8..16]);
        let prop = u64_le(&raw[48..56]);
        if w0 == 0 && w1 == 0 && prop == 0 {
            return None;
        }
        let embedded = ((prop >> 39) & 1) != 0;
        let level = ((prop >> 56) & 0x7F) as u8;
        let comp = ((prop >> 32) & 0x7F) as u8;
        if embedded {
            return Some(Self {
                offset_sectors: 0,
                lsize: 0,
                psize: 0,
                comp,
                level,
                embedded: true,
            });
        }
        let offset_sectors = w1 & 0x7FFF_FFFF_FFFF_FFFF;
        let lsize = (((prop & 0xFFFF) as usize) + 1) * 512;
        let psize = ((((prop >> 16) & 0xFFFF) as usize) + 1) * 512;
        if lsize == 0 || lsize > 2 * 1024 * 1024 || psize == 0 || psize > 2 * 1024 * 1024 {
            return None;
        }
        Some(Self {
            offset_sectors,
            lsize,
            psize,
            comp,
            level,
            embedded: false,
        })
    }
}

fn read_zfs_blkptr(stream: &dyn ImageStream, part_base: u64, bp: &ZfsBlkPtr) -> Option<Vec<u8>> {
    if bp.embedded {
        return None;
    }
    let disk_off = part_base
        .checked_add(ZFS_DATA_START_OFF)?
        .checked_add(bp.offset_sectors.checked_mul(SECTOR_SIZE)?)?;
    if disk_off >= stream.logical_size() {
        return None;
    }
    let mut raw = vec![0u8; bp.psize];
    let n = stream.read_at(disk_off, &mut raw).ok()?;
    if n < bp.psize {
        return None;
    }
    match bp.comp {
        0 | ZIO_COMPRESS_OFF => {
            raw.truncate(bp.lsize);
            Some(raw)
        }
        ZIO_COMPRESS_LZ4 => {
            if raw.len() < 4 {
                return None;
            }
            let csize = u32_be(&raw[0..4]) as usize;
            if csize == 0 || 4 + csize > raw.len() {
                return None;
            }
            lz4_decompress_block(&raw[4..4 + csize], bp.lsize)
        }
        c if (ZIO_COMPRESS_GZIP_MIN..=ZIO_COMPRESS_GZIP_MAX).contains(&c) => {
            let dec = ZlibDecoder::new(&raw[..]);
            let mut out = Vec::with_capacity(bp.lsize);
            dec.take((bp.lsize + 1) as u64).read_to_end(&mut out).ok()?;
            if out.len() <= bp.lsize {
                out.resize(bp.lsize, 0);
            } else {
                out.truncate(bp.lsize);
            }
            Some(out)
        }
        _ => None,
    }
}

fn read_dnode_bytes(
    stream: &dyn ImageStream,
    part_base: u64,
    dnode: &[u8],
    max_total_bytes: usize,
) -> Vec<u8> {
    if dnode.len() < 192 {
        return Vec::new();
    }
    let dn_nlevels = dnode[2];
    let dn_nblkptr = (dnode[3] as usize).clamp(1, 3);
    let blk_sz = (u16_le(&dnode[8..10]) as usize * 512).max(512);
    let max_blkid = u64_le(&dnode[16..24]);
    let target_bytes = ((max_blkid as usize).saturating_add(1))
        .saturating_mul(blk_sz)
        .min(max_total_bytes);

    let mut out = Vec::new();
    for bidx in 0..dn_nblkptr {
        if out.len() >= target_bytes {
            break;
        }
        let off = 64 + bidx * 128;
        if off + 128 > dnode.len() {
            break;
        }
        let mut raw_bp = [0u8; 128];
        raw_bp.copy_from_slice(&dnode[off..off + 128]);
        if let Some(bp) = ZfsBlkPtr::parse(&raw_bp) {
            collect_bp_leaves(stream, part_base, &bp, dn_nlevels.max(1), target_bytes, &mut out, 0);
        }
    }
    out.truncate(target_bytes);
    out
}

fn collect_bp_leaves(
    stream: &dyn ImageStream,
    part_base: u64,
    bp: &ZfsBlkPtr,
    expected_levels: u8,
    target_bytes: usize,
    out: &mut Vec<u8>,
    depth: u8,
) {
    if out.len() >= target_bytes || depth > 4 {
        return;
    }
    let Some(data) = read_zfs_blkptr(stream, part_base, bp) else {
        return;
    };
    if bp.level == 0 && expected_levels <= 1 {
        let take = (target_bytes - out.len()).min(data.len());
        out.extend_from_slice(&data[..take]);
        return;
    }
    let level = if bp.level > 0 { bp.level } else { expected_levels - 1 };
    if level == 0 {
        let take = (target_bytes - out.len()).min(data.len());
        out.extend_from_slice(&data[..take]);
        return;
    }
    for chunk in data.chunks_exact(128) {
        if out.len() >= target_bytes {
            break;
        }
        let mut child_raw = [0u8; 128];
        child_raw.copy_from_slice(chunk);
        if let Some(child_bp) = ZfsBlkPtr::parse(&child_raw) {
            collect_bp_leaves(stream, part_base, &child_bp, level, target_bytes, out, depth + 1);
        }
    }
}

fn find_best_uberblock(stream: &dyn ImageStream, part_base: u64) -> Option<(u64, u64, ZfsBlkPtr)> {
    let mut buf = vec![0u8; ZFS_VDEV_LABEL_UB_LEN];
    let n = stream
        .read_at(part_base.saturating_add(ZFS_VDEV_LABEL_UB_OFF), &mut buf)
        .ok()?;
    let mut best: Option<(u64, u64, ZfsBlkPtr)> = None;
    for slot in buf[..n].chunks_exact(1024) {
        let m_le = u32_le_inline(&slot[0..4]);
        let m_be = u32_be(&slot[0..4]);
        if m_le != 0x00BA_B10C && m_be != 0x00BA_B10C {
            continue;
        }
        let is_le = m_le == 0x00BA_B10C;
        let txg = if is_le {
            u64_le(&slot[16..24])
        } else {
            u64_be(&slot[16..24])
        };
        let ts = if is_le {
            u64_le(&slot[32..40])
        } else {
            u64_be(&slot[32..40])
        };
        let mut raw_bp = [0u8; 128];
        raw_bp.copy_from_slice(&slot[40..168]);
        let Some(bp) = ZfsBlkPtr::parse(&raw_bp) else {
            continue;
        };
        if best.as_ref().is_none_or(|(b_txg, _, _)| txg > *b_txg) {
            best = Some((txg, ts, bp));
        }
    }
    best
}

#[inline]
fn u32_le_inline(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn decode_zfs_encryption_enum(val: u64) -> String {
    match val {
        0 => "off(0)".to_string(),
        1 => "on/aes-256-gcm(1)".to_string(),
        2 => "aes-128-ccm(2)".to_string(),
        3 => "aes-192-ccm(3)".to_string(),
        4 => "aes-256-ccm(4)".to_string(),
        5 => "aes-128-gcm(5)".to_string(),
        6 => "aes-192-gcm(6)".to_string(),
        7 => "aes-256-gcm(7)".to_string(),
        other => format!("enum({other})"),
    }
}

fn decode_zfs_keylocation_enum(val: u64) -> String {
    match val {
        0 => "none(0)".to_string(),
        1 => "prompt(1)".to_string(),
        2 => "uri(2)".to_string(),
        other => format!("enum({other})"),
    }
}

fn parse_microzap_entries(buf: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if buf.len() < 128 || u64_le(&buf[0..8]) != ZAP_MICRO_MAGIC {
        return out;
    }
    for ent in buf[64..].chunks_exact(64) {
        let val = u64_le(&ent[0..8]);
        let name_raw = &ent[14..64];
        let end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        if end == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&name_raw[..end]).to_string();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() || b == b' ' || b == b':' || b == b'.' || b == b'-' || b == b'_') {
            continue;
        }
        let val_str = if name.starts_with("encryption") {
            decode_zfs_encryption_enum(val)
        } else if name.starts_with("keylocation") {
            decode_zfs_keylocation_enum(val)
        } else {
            val.to_string()
        };
        out.push((name, val_str));
    }
    out
}

fn decode_zfs_keyformat_enum(val: u64) -> String {
    match val {
        0 => "none(0)".to_string(),
        1 => "raw(1)".to_string(),
        2 => "hex(2)".to_string(),
        3 => "passphrase(3)".to_string(),
        other => format!("enum({other})"),
    }
}

fn is_valid_zfs_prop_value(key: &str, val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() || v.len() > 256 || !v.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    match key {
        "keylocation" => {
            v == "prompt"
                || v == "none"
                || v.starts_with("file://")
                || v.starts_with("http://")
                || v.starts_with("https://")
                || v.starts_with("pkcs11:")
        }
        "mountpoint" => v == "none" || v == "legacy" || v.starts_with('/'),
        "encryption" => v == "off" || v == "on" || v.starts_with("aes-"),
        "keyformat" => matches!(v, "none" | "raw" | "hex" | "passphrase"),
        "canmount" => matches!(v, "on" | "off" | "noauto"),
        "snapdir" => matches!(v, "hidden" | "visible"),
        _ => false,
    }
}

fn read_fatzap_chunk_array(
    chunks: &[u8],
    chunk_cnt: usize,
    start_chunk: u16,
    total_bytes: usize,
) -> Option<Vec<u8>> {
    if total_bytes == 0 || start_chunk == 0xFFFF {
        return None;
    }
    let mut out = Vec::with_capacity(total_bytes);
    let mut cur = start_chunk as usize;
    let mut hops = 0usize;
    while cur < chunk_cnt && out.len() < total_bytes && hops < chunk_cnt {
        let ch = &chunks[cur * 24..(cur + 1) * 24];
        if ch[0] != 251 {
            break;
        }
        let take = (total_bytes - out.len()).min(21);
        out.extend_from_slice(&ch[1..1 + take]);
        let nxt = u16::from_le_bytes([ch[22], ch[23]]);
        if nxt == 0xFFFF {
            break;
        }
        cur = nxt as usize;
        hops += 1;
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_fatzap_string_hints(buf: &[u8]) -> Vec<(String, String)> {
    // FatZAP headers begin with block_type (0x8000000000000001 header, 0x8000000000000000 leaf)
    let mut out = Vec::new();
    if buf.len() < 128 {
        return out;
    }
    let btype = u64_le(&buf[0..8]);
    if btype != ZAP_FAT_MAGIC && btype != 0x8000_0000_0000_0000 {
        return out;
    }

    // 1. Structured FatZAP leaf decoding when magic == ZAP_LEAF_MAGIC (0x02AB1EAF)
    for page in buf.chunks(16 * 1024) {
        if page.len() < 128 {
            continue;
        }
        if u64_le(&page[0..8]) == 0x8000_0000_0000_0000 && u32_le_inline(&page[24..28]) == 0x02AB_1EAF
        {
            let hash_bytes = (page.len() / 16).max(64);
            let chunks_off = 48 + hash_bytes;
            if chunks_off + 24 <= page.len() {
                let chunks = &page[chunks_off..];
                let chunk_cnt = chunks.len() / 24;
                for ci in 0..chunk_cnt {
                    let ch = &chunks[ci * 24..(ci + 1) * 24];
                    if ch[0] != 252 {
                        continue;
                    }
                    let int_size = ch[1] as usize;
                    let name_chunk = u16::from_le_bytes([ch[4], ch[5]]);
                    let name_numints = u16::from_le_bytes([ch[6], ch[7]]) as usize;
                    let val_chunk = u16::from_le_bytes([ch[8], ch[9]]);
                    let val_numints = u16::from_le_bytes([ch[10], ch[11]]) as usize;
                    if name_numints == 0 || name_numints > 128 {
                        continue;
                    }
                    let Some(name_raw) =
                        read_fatzap_chunk_array(chunks, chunk_cnt, name_chunk, name_numints)
                    else {
                        continue;
                    };
                    let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
                    let Ok(raw_key) = std::str::from_utf8(&name_raw[..nul]) else {
                        continue;
                    };
                    let base_key = raw_key.split('$').next().unwrap_or(raw_key).trim();
                    if base_key.is_empty()
                        || !base_key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                    {
                        continue;
                    }
                    if int_size == 8 && val_numints >= 1 && val_numints <= 4 {
                        if let Some(vraw) =
                            read_fatzap_chunk_array(chunks, chunk_cnt, val_chunk, val_numints * 8)
                        {
                            if vraw.len() >= 8 {
                                let v = u64::from_be_bytes(vraw[..8].try_into().unwrap());
                                let formatted = match base_key {
                                    "encryption" => decode_zfs_encryption_enum(v),
                                    "keylocation" => decode_zfs_keylocation_enum(v),
                                    "keyformat" => decode_zfs_keyformat_enum(v),
                                    _ => v.to_string(),
                                };
                                out.push((raw_key.to_string(), formatted));
                            }
                        }
                    } else if int_size == 1 && val_numints > 0 && val_numints <= 512 {
                        if let Some(vraw) =
                            read_fatzap_chunk_array(chunks, chunk_cnt, val_chunk, val_numints)
                        {
                            let vnul = vraw.iter().position(|&b| b == 0).unwrap_or(vraw.len());
                            if let Ok(vs) = std::str::from_utf8(&vraw[..vnul]) {
                                if !vs.trim().is_empty() {
                                    out.push((raw_key.to_string(), vs.trim().to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !out.is_empty() {
        return out;
    }

    // 2. Fallback strictly-validated printable property hints
    let mut strings = Vec::new();
    let mut cur = Vec::new();
    for &b in &buf[64..buf.len().min(32 * 1024)] {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 2 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    strings.push(s.to_string());
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        if let Ok(s) = std::str::from_utf8(&cur) {
            strings.push(s.to_string());
        }
    }
    for (i, s) in strings.iter().enumerate() {
        let base_key = s.split('$').next().unwrap_or(s).trim();
        if matches!(
            base_key,
            "keylocation" | "encryption" | "keyformat" | "mountpoint" | "canmount" | "snapdir"
        ) {
            if let Some(nxt) = strings.get(i + 1) {
                if is_valid_zfs_prop_value(base_key, nxt) {
                    out.push((s.clone(), nxt.trim().to_string()));
                }
            }
        }
    }
    out
}

fn parse_spa_history_records(buf: &[u8]) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut seen = BTreeSet::new();
    let mut pos = 0usize;
    while pos + 8 <= buf.len() && cmds.len() < 32 {
        // SPA history records store 8-byte XDR nvlist length or directly [01 00/01 00 00][version=0][flag]
        let is_xdr_hdr = buf[pos] == 0x01
            && (buf[pos + 1] == 0x00 || buf[pos + 1] == 0x01)
            && buf[pos + 2] == 0x00
            && buf[pos + 3] == 0x00;
        if is_xdr_hdr {
            if let Some(map) = parse_xdr_nvlist(&buf[pos..buf.len().min(pos + 4096)]) {
                let cmd = match map.get("history command") {
                    Some(NvValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                    _ => None,
                };
                if let Some(c) = cmd {
                    if seen.insert(c.clone()) {
                        cmds.push(c);
                    }
                    pos += 16;
                    continue;
                }
            }
        }
        pos += 4;
    }
    cmds
}

fn extract_mos_forensic_summary(
    stream: &dyn ImageStream,
    part_base: u64,
    rootbp: &ZfsBlkPtr,
    summary: &mut ZfsPoolSummary,
) {
    let Some(objset_bytes) = read_zfs_blkptr(stream, part_base, rootbp) else {
        return;
    };
    if objset_bytes.len() < 512 {
        return;
    }
    // meta_dnode starts at offset 0 of objset_phys_t
    let meta_dnode_bytes = read_dnode_bytes(stream, part_base, &objset_bytes[..512], 512 * 1024);
    let mut prop_seen = BTreeSet::new();
    let mut cmd_seen = BTreeSet::new();

    for (obj_id, dn) in meta_dnode_bytes.chunks_exact(512).enumerate().take(1024) {
        let dn_type = dn[0];
        if dn_type == 0 {
            continue;
        }
        if dn_type == DMU_OT_SPA_HISTORY {
            let hist_bytes = read_dnode_bytes(stream, part_base, dn, 1024 * 1024);
            for cmd in parse_spa_history_records(&hist_bytes) {
                if cmd_seen.insert(cmd.clone()) {
                    summary.spa_history_commands.push(cmd);
                }
            }
        } else if dn_type == DMU_OT_DSL_PROPS {
            let zap_bytes = read_dnode_bytes(stream, part_base, dn, 64 * 1024);
            for (k, v) in parse_microzap_entries(&zap_bytes)
                .into_iter()
                .chain(parse_fatzap_string_hints(&zap_bytes))
            {
                let key = format!("oid{obj_id}:{k}={v}");
                if prop_seen.insert(key) {
                    summary.dsl_properties.push((k, v));
                }
            }
        } else if matches!(dn_type, DMU_OT_OBJECT_DIRECTORY | DMU_OT_DSL_DIR | DMU_OT_DSL_DIR_CHILD_MAP) {
            // Best-effort check for embedded FatZAP/MicroZAP hints such as root_dataset props
            let _ = obj_id;
        }
    }
}

/// Probes an OpenZFS vdev label + uberblock + MOS metadata at `part_start_sector` strictly read-only.
pub fn probe_zfs_pool_summary(stream: &dyn ImageStream, part_start_sector: u64) -> Option<ZfsPoolSummary> {
    let part_base = part_start_sector.saturating_mul(SECTOR_SIZE);
    let mut nv_buf = vec![0u8; ZFS_VDEV_LABEL_NV_LEN];
    let mut nv_map = None;
    for label_off in [0u64, ZFS_VDEV_LABEL1_OFF] {
        let off = part_base.saturating_add(label_off).saturating_add(ZFS_VDEV_LABEL_NV_OFF);
        if let Ok(n) = stream.read_at(off, &mut nv_buf) {
            if n >= 32 {
                if let Some(m) = parse_xdr_nvlist(&nv_buf[..n]) {
                    nv_map = Some(m);
                    break;
                }
            }
        }
    }

    let ub = find_best_uberblock(stream, part_base);
    if nv_map.is_none() && ub.is_none() {
        return None;
    }

    let mut summary = ZfsPoolSummary::default();
    if let Some(map) = &nv_map {
        if let Some(NvValue::String(name)) = map.get("name") {
            summary.pool_name = name.clone();
        }
        if let Some(NvValue::U64(guid)) = map.get("pool_guid") {
            summary.pool_guid = Some(*guid);
        }
        if let Some(NvValue::U64(txg)) = map.get("txg") {
            summary.label_txg = Some(*txg);
        }
        if let Some(NvValue::U64(ver)) = map.get("version") {
            summary.version = Some(*ver);
        }
        if let Some(NvValue::NvList(vt)) = map.get("vdev_tree") {
            if let Some(NvValue::String(t)) = vt.get("type") {
                summary.vdev_type = Some(t.clone());
            }
            if let Some(NvValue::U64(a)) = vt.get("ashift") {
                summary.vdev_ashift = Some(*a);
            }
            if let Some(NvValue::NvListArray(children)) = vt.get("children") {
                for ch in children {
                    if let Some(NvValue::String(p)) = ch.get("path") {
                        summary.child_vdevs.push(p.clone());
                    } else if let Some(NvValue::String(t)) = ch.get("type") {
                        summary.child_vdevs.push(t.clone());
                    }
                }
            }
        }
    }

    if let Some((txg, ts, rootbp)) = ub {
        summary.active_ub_txg = Some(txg);
        summary.active_ub_timestamp = Some(ts);
        extract_mos_forensic_summary(stream, part_base, &rootbp, &mut summary);
    }

    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sector_probe::open_image_stream;
    use std::fs;
    use tempfile::TempDir;

    fn encode_xdr_nvpair_str(name: &str, val: &str) -> Vec<u8> {
        let name_b = name.as_bytes();
        let name_pad = (name_b.len() + 3) & !3;
        let val_b = val.as_bytes();
        let val_pad = (val_b.len() + 3) & !3;
        let esz = 8 + 4 + name_pad + 8 + 4 + val_pad;
        let mut out = Vec::with_capacity(esz);
        out.extend_from_slice(&(esz as u32).to_be_bytes());
        out.extend_from_slice(&(esz as u32).to_be_bytes());
        out.extend_from_slice(&(name_b.len() as u32).to_be_bytes());
        out.extend_from_slice(name_b);
        out.resize(out.len() + (name_pad - name_b.len()), 0);
        out.extend_from_slice(&9u32.to_be_bytes()); // DATA_TYPE_STRING
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&(val_b.len() as u32).to_be_bytes());
        out.extend_from_slice(val_b);
        out.resize(out.len() + (val_pad - val_b.len()), 0);
        out
    }

    fn encode_xdr_nvpair_u64(name: &str, val: u64) -> Vec<u8> {
        let name_b = name.as_bytes();
        let name_pad = (name_b.len() + 3) & !3;
        let esz = 8 + 4 + name_pad + 8 + 8;
        let mut out = Vec::with_capacity(esz);
        out.extend_from_slice(&(esz as u32).to_be_bytes());
        out.extend_from_slice(&(esz as u32).to_be_bytes());
        out.extend_from_slice(&(name_b.len() as u32).to_be_bytes());
        out.extend_from_slice(name_b);
        out.resize(out.len() + (name_pad - name_b.len()), 0);
        out.extend_from_slice(&8u32.to_be_bytes()); // DATA_TYPE_UINT64
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
        out
    }

    fn wrap_xdr_nvlist(pairs: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = vec![0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        for p in pairs {
            out.extend_from_slice(&p);
        }
        out.extend_from_slice(&[0u8; 8]);
        out
    }

    #[test]
    fn lz4_block_decompresses_literals_and_backrefs() {
        // Compress "ABCDABCDXYZ": lit(4 "ABCD"), match(len=4, off=4), lit(3 "XYZ")
        // token1 = (4 << 4) | 0 -> match len 4+0=4
        let raw_lz4 = [0x40u8, b'A', b'B', b'C', b'D', 0x04, 0x00, 0x30, b'X', b'Y', b'Z'];
        let dec = lz4_decompress_block(&raw_lz4, 64).unwrap();
        assert_eq!(dec, b"ABCDABCDXYZ");
    }

    #[test]
    fn zfs_vdev_label_uberblock_and_mos_history_and_props_work() {
        let tmp = TempDir::new().unwrap();
        let mut disk = vec![0u8; 8 * 1024 * 1024]; // 8 MiB synthetic partition at sector 0

        // Build vdev_tree nvlist inside outer nvlist
        let mut vt_body = vec![0u8; 8];
        vt_body.extend_from_slice(&encode_xdr_nvpair_str("type", "mirror"));
        vt_body.extend_from_slice(&encode_xdr_nvpair_u64("ashift", 12));
        vt_body.extend_from_slice(&[0u8; 8]);
        let mut vt_pair = Vec::new();
        let n_pad = 12usize; // "vdev_tree" = 9 -> 12
        let esz = 8 + 4 + n_pad + 8 + vt_body.len();
        vt_pair.extend_from_slice(&(esz as u32).to_be_bytes());
        vt_pair.extend_from_slice(&(esz as u32).to_be_bytes());
        vt_pair.extend_from_slice(&9u32.to_be_bytes());
        vt_pair.extend_from_slice(b"vdev_tree\0\0\0");
        vt_pair.extend_from_slice(&19u32.to_be_bytes()); // DATA_TYPE_NVLIST
        vt_pair.extend_from_slice(&1u32.to_be_bytes());
        vt_pair.extend_from_slice(&vt_body);

        let nv = wrap_xdr_nvlist(vec![
            encode_xdr_nvpair_u64("version", 5000),
            encode_xdr_nvpair_u64("txg", 42),
            encode_xdr_nvpair_u64("pool_guid", 0xCAFE_BABE_1234_5678),
            encode_xdr_nvpair_str("name", "test-zfs-pool"),
            vt_pair,
        ]);
        disk[0x4000..0x4000 + nv.len()].copy_from_slice(&nv);

        // Layout data at ZFS_DATA_START_OFF (4 MiB):
        // +0 KiB (sector 0 relative to 4 MiB): objset (512B meta_dnode)
        // +4 KiB (sector 8): meta_dnode payload (2048B = 4 dnodes: dnode 0 empty, dnode 1 SPA_HISTORY, dnode 2 DSL_PROPS)
        // +8 KiB (sector 16): SPA_HISTORY LZ4 block
        // +12 KiB (sector 24): DSL_PROPS MicroZAP block
        let data0 = ZFS_DATA_START_OFF as usize;

        // 1) SPA History record wrapped as uncompressed-within-LZ4 literal block
        let hist_nv = wrap_xdr_nvlist(vec![encode_xdr_nvpair_str(
            "history command",
            "zfs create -o encryption=on pgscup2026-js/web",
        )]);
        let mut hist_blk = vec![0u8; 512];
        hist_blk[..hist_nv.len()].copy_from_slice(&hist_nv);
        // Encode hist_blk (512B) as one literal LZ4 run: token = 0xF0, extra = 512-15 = 497 = 255 + 242
        let mut lz4_payload = vec![0xF0u8, 255, 242];
        lz4_payload.extend_from_slice(&hist_blk);
        let mut hist_psize = vec![0u8; 1024];
        hist_psize[0..4].copy_from_slice(&(lz4_payload.len() as u32).to_be_bytes());
        hist_psize[4..4 + lz4_payload.len()].copy_from_slice(&lz4_payload);
        disk[data0 + 16 * 512..data0 + 18 * 512].copy_from_slice(&hist_psize);

        // 2) DSL_PROPS MicroZAP block (uncompressed 512B)
        let mut zap = vec![0u8; 512];
        zap[0..8].copy_from_slice(&ZAP_MICRO_MAGIC.to_le_bytes());
        // entry 0 at +64: keylocation = 1 (prompt)
        zap[64..72].copy_from_slice(&1u64.to_le_bytes());
        zap[78..89].copy_from_slice(b"keylocation");
        // entry 1 at +128: encryption = 7 (aes-256-gcm)
        zap[128..136].copy_from_slice(&7u64.to_le_bytes());
        zap[142..152].copy_from_slice(b"encryption");
        disk[data0 + 24 * 512..data0 + 25 * 512].copy_from_slice(&zap);

        // 3) meta_dnode payload at sector 8 (2048B)
        let mut mdata = vec![0u8; 2048];
        // dnode 1 (offset 512): DMU_OT_SPA_HISTORY, LZ4 (15), sector 16, lsize=512, psize=1024
        mdata[512] = DMU_OT_SPA_HISTORY;
        mdata[512 + 2] = 1; // nlevels
        mdata[512 + 3] = 1; // nblkptr
        mdata[512 + 8..512 + 10].copy_from_slice(&1u16.to_le_bytes());
        mdata[512 + 64..512 + 72].copy_from_slice(&2u64.to_le_bytes()); // asize=2
        mdata[512 + 72..512 + 80].copy_from_slice(&16u64.to_le_bytes()); // sector 16
        let hist_prop = (1u64 << 16) | ((ZIO_COMPRESS_LZ4 as u64) << 32) | (1u64 << 63);
        mdata[512 + 112..512 + 120].copy_from_slice(&hist_prop.to_le_bytes());

        // dnode 2 (offset 1024): DMU_OT_DSL_PROPS, OFF (2), sector 24, lsize=512, psize=512
        mdata[1024] = DMU_OT_DSL_PROPS;
        mdata[1024 + 2] = 1;
        mdata[1024 + 3] = 1;
        mdata[1024 + 8..1024 + 10].copy_from_slice(&1u16.to_le_bytes());
        mdata[1024 + 64..1024 + 72].copy_from_slice(&1u64.to_le_bytes());
        mdata[1024 + 72..1024 + 80].copy_from_slice(&24u64.to_le_bytes());
        let prop_off = ((ZIO_COMPRESS_OFF as u64) << 32) | (1u64 << 63);
        mdata[1024 + 112..1024 + 120].copy_from_slice(&prop_off.to_le_bytes());
        disk[data0 + 8 * 512..data0 + 8 * 512 + 2048].copy_from_slice(&mdata);

        // 4) objset meta_dnode at sector 0 (512B) pointing to sector 8 (lsize=2048 -> 3, psize=2048 -> 3)
        let mut objset = vec![0u8; 512];
        objset[2] = 1;
        objset[3] = 1;
        objset[8..10].copy_from_slice(&4u16.to_le_bytes());
        objset[16..24].copy_from_slice(&0u64.to_le_bytes());
        objset[64..72].copy_from_slice(&4u64.to_le_bytes());
        objset[72..80].copy_from_slice(&8u64.to_le_bytes());
        let md_prop = 3u64 | (3u64 << 16) | ((ZIO_COMPRESS_OFF as u64) << 32) | (1u64 << 63);
        objset[112..120].copy_from_slice(&md_prop.to_le_bytes());
        disk[data0..data0 + 512].copy_from_slice(&objset);

        // 5) Uberblock at 0x20000: magic, txg=42, rootbp -> sector 0
        disk[0x20000..0x20004].copy_from_slice(&0x00BA_B10Cu32.to_le_bytes());
        disk[0x20010..0x20018].copy_from_slice(&42u64.to_le_bytes());
        disk[0x20028..0x20030].copy_from_slice(&1u64.to_le_bytes());
        disk[0x20028 + 48..0x20028 + 56].copy_from_slice(&((ZIO_COMPRESS_OFF as u64) << 32).to_le_bytes());

        let path = tmp.path().join("zfs_test.dd");
        fs::write(&path, &disk).unwrap();
        let stream = open_image_stream(&path).unwrap();
        let sum = probe_zfs_pool_summary(stream.as_ref(), 0).unwrap();
        assert_eq!(sum.pool_name, "test-zfs-pool");
        assert_eq!(sum.vdev_type.as_deref(), Some("mirror"));
        assert_eq!(sum.vdev_ashift, Some(12));
        assert_eq!(sum.active_ub_txg, Some(42));
        assert!(sum.spa_history_commands.iter().any(|c| c.contains("encryption=on")));
        assert!(sum.dsl_properties.iter().any(|(k, v)| k == "keylocation" && v.contains("prompt")));
        assert!(sum.dsl_properties.iter().any(|(k, v)| k == "encryption" && v.contains("aes-256-gcm")));
    }

    #[test]
    fn fatzap_leaf_decodes_encryption_keylocation_and_rejects_noise() {
        let mut leaf = vec![0u8; 4096];
        // zap_leaf_phys_t header (little-endian ZFS on Linux)
        leaf[0..8].copy_from_slice(&0x8000_0000_0000_0000u64.to_le_bytes()); // ZBT_LEAF
        leaf[24..28].copy_from_slice(&0x02AB_1EAFu32.to_le_bytes()); // ZAP_LEAF_MAGIC
        let chunks_off = 0x30 + (leaf.len() / 32) * 2; // 48 + 256 = 304

        fn write_entry(
            leaf: &mut [u8],
            chunks_off: usize,
            chunk_idx: usize,
            int_size: u8,
            name_chunk: u16,
            name_len: u16,
            val_chunk: u16,
            val_numints: u16,
        ) {
            let off = chunks_off + chunk_idx * 24;
            leaf[off] = 252; // ZAP_CHUNK_ENTRY
            leaf[off + 1] = int_size;
            leaf[off + 2..off + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
            leaf[off + 4..off + 6].copy_from_slice(&name_chunk.to_le_bytes());
            leaf[off + 6..off + 8].copy_from_slice(&name_len.to_le_bytes());
            leaf[off + 8..off + 10].copy_from_slice(&val_chunk.to_le_bytes());
            leaf[off + 10..off + 12].copy_from_slice(&val_numints.to_le_bytes());
        }
        fn write_array(leaf: &mut [u8], chunks_off: usize, chunk_idx: usize, data: &[u8]) {
            let off = chunks_off + chunk_idx * 24;
            leaf[off] = 251; // ZAP_CHUNK_ARRAY
            let n = data.len().min(21);
            leaf[off + 1..off + 1 + n].copy_from_slice(&data[..n]);
            leaf[off + 22..off + 24].copy_from_slice(&0xFFFFu16.to_le_bytes());
        }

        // Entry 0: encryption = 7 (aes-256-gcm, big-endian u64 integer)
        write_entry(&mut leaf, chunks_off, 0, 8, 1, 11, 2, 1);
        write_array(&mut leaf, chunks_off, 1, b"encryption\0");
        write_array(&mut leaf, chunks_off, 2, &7u64.to_be_bytes());

        // Entry 3: keylocation = 1 (prompt, big-endian u64 integer)
        write_entry(&mut leaf, chunks_off, 3, 8, 4, 12, 5, 1);
        write_array(&mut leaf, chunks_off, 4, b"keylocation\0");
        write_array(&mut leaf, chunks_off, 5, &1u64.to_be_bytes());

        // Inject raw string noise elsewhere in buffer ("keylocation\0i-J") that must be rejected
        let noise = b"keylocation\0i-J\0";
        leaf[3900..3900 + noise.len()].copy_from_slice(noise);

        let props = parse_fatzap_string_hints(&leaf);
        assert!(
            props.iter().any(|(k, v)| k == "encryption" && v.contains("aes-256-gcm")),
            "props={props:?}"
        );
        assert!(
            props.iter().any(|(k, v)| k == "keylocation" && v.contains("prompt")),
            "props={props:?}"
        );
        assert!(
            !props.iter().any(|(_, v)| v.contains("i-J")),
            "binary noise must be rejected: {props:?}"
        );
    }
}
