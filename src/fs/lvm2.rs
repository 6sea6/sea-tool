use crate::types::{
    decode_extents, encode_extents, ContainerInfo, DiskAllocationMap, ForensicFileEntry,
    VirtualBlockDevice, SPARSE_EXTENT_DISK_OFFSET,
};
use std::collections::HashMap;

const SECTOR_SIZE: u64 = 512;
const LVM2_LABEL_SIG: &[u8; 8] = b"LABELONE";
const LVM2_TYPE_SIG: &[u8; 8] = b"LVM2 001";
const LVM2_FMTT_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2PvInfo {
    pub part_start_sector: u64,
    pub part_base_byte: u64,
    pub pv_uuid: String,
    pub pe_start_bytes: u64,
    pub mda_offset_bytes: u64,
    pub mda_size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2DiskRun {
    pub lv_byte_start: u64,
    pub disk_byte_start: u64,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2LogicalVolume {
    pub vg_name: String,
    pub lv_name: String,
    pub total_bytes: u64,
    pub extent_size_bytes: u64,
    pub runs: Vec<Lvm2DiskRun>,
    pub unmapped_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2VolumeGroupSummary {
    pub vg_name: String,
    pub pv_uuid: String,
    pub extent_size_sectors: u64,
    pub pe_start_sectors: u64,
    pub logical_volumes: Vec<Lvm2LogicalVolume>,
    pub notes: Vec<String>,
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Probes `part_start_sector` (in 512B LBAs) for an LVM2 Physical Volume header (`LABELONE` / `LVM2 001`).
pub fn probe_lvm2_pv(dev: &dyn VirtualBlockDevice, part_start_sector: u64) -> Option<Lvm2PvInfo> {
    let part_base_byte = part_start_sector.checked_mul(SECTOR_SIZE)?;
    let mut head = [0u8; 4096];
    let n = dev.read_at(part_base_byte, &mut head).ok()?;

    let mut label_off = None;
    for sec_off in [0usize, 512, 1024, 1536] {
        if sec_off + 32 <= n
            && &head[sec_off..sec_off + 8] == LVM2_LABEL_SIG
            && &head[sec_off + 24..sec_off + 32] == LVM2_TYPE_SIG
        {
            label_off = Some(sec_off);
            break;
        }
    }
    let loff = label_off?;
    let pv_hdr_rel = u32_le(&head[loff + 20..loff + 24]) as usize;
    let pv_off = loff.checked_add(pv_hdr_rel)?;
    if pv_off + 40 > n {
        return None;
    }

    let raw_uuid = String::from_utf8_lossy(&head[pv_off..pv_off + 32]);
    let pv_uuid: String = raw_uuid
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();

    // Skip device_size_xl (u64) -> data_area_descriptors list (offset u64, size u64) terminated by (0, 0)
    let mut cur = pv_off + 40;
    let mut pe_start_bytes = 1024 * 1024;
    let mut found_data = false;
    while cur + 16 <= n {
        let da_off = u64_le(&head[cur..cur + 8]);
        let da_sz = u64_le(&head[cur + 8..cur + 16]);
        cur += 16;
        if da_off == 0 && da_sz == 0 {
            break;
        }
        if !found_data {
            pe_start_bytes = da_off;
            found_data = true;
        }
    }

    let mut mda_offset_bytes = 4096;
    let mut mda_size_bytes = 0u64;
    while cur + 16 <= n {
        let ma_off = u64_le(&head[cur..cur + 8]);
        let ma_sz = u64_le(&head[cur + 16 - 8..cur + 16]);
        cur += 16;
        if ma_off == 0 && ma_sz == 0 {
            break;
        }
        if mda_size_bytes == 0 && ma_sz > 0 {
            mda_offset_bytes = ma_off;
            mda_size_bytes = ma_sz;
        }
    }

    if mda_size_bytes == 0 {
        return None;
    }

    Some(Lvm2PvInfo {
        part_start_sector,
        part_base_byte,
        pv_uuid,
        pe_start_bytes,
        mda_offset_bytes,
        mda_size_bytes,
    })
}

/// Reads and extracts the active ASCII VG metadata text from the PV metadata area.
pub fn read_lvm2_vg_metadata_text(
    dev: &dyn VirtualBlockDevice,
    pv: &Lvm2PvInfo,
) -> Result<String, String> {
    let mda_abs = pv.part_base_byte.saturating_add(pv.mda_offset_bytes);
    let mut hdr = [0u8; 512];
    dev.read_exact_at(mda_abs, &mut hdr)?;

    if &hdr[4..20] != LVM2_FMTT_MAGIC {
        return Err("LVM2 MDA 头部魔数不匹配 (缺少 LVM2 x[5A%r0N*>)。".to_string());
    }
    let area_start = u64_le(&hdr[24..32]);
    let area_size = u64_le(&hdr[32..40]).max(pv.mda_size_bytes);

    // raw_locns start at +40, each 24 bytes: (offset u64, size u64, crc u32, flags u32)
    let mut best_locn: Option<(u64, u64)> = None;
    let mut pos = 40usize;
    while pos + 24 <= 512 {
        let off = u64_le(&hdr[pos..pos + 8]);
        let sz = u64_le(&hdr[pos + 8..pos + 16]);
        let flags = u32_le(&hdr[pos + 20..pos + 24]);
        pos += 24;
        if off == 0 && sz == 0 {
            break;
        }
        // Bit 0 (MDA_IGNORED = 1) marks obsolete/ignored MDA slots
        if (flags & 1) != 0 {
            continue;
        }
        if sz > 0 && sz <= area_size && sz <= 4 * 1024 * 1024 {
            best_locn = Some((off, sz));
            break;
        }
    }

    let (loc_off, loc_sz) = best_locn
        .ok_or_else(|| "LVM2 MDA 区域未包含有效元数据定位记录。".to_string())?;
    let meta_base = pv.part_base_byte.saturating_add(area_start);
    let end_in_area = loc_off.saturating_add(loc_sz);

    let mut raw = vec![0u8; loc_sz as usize];
    if end_in_area <= area_size {
        dev.read_exact_at(meta_base.saturating_add(loc_off), &mut raw)?;
    } else {
        // Ring-buffer wraparound at end of metadata area (resumes at offset 512 after header)
        let first_len = area_size.saturating_sub(loc_off) as usize;
        if first_len > 0 && first_len <= raw.len() {
            dev.read_exact_at(meta_base.saturating_add(loc_off), &mut raw[..first_len])?;
            let rem = raw.len() - first_len;
            dev.read_exact_at(meta_base.saturating_add(512), &mut raw[first_len..first_len + rem])?;
        }
    }
    Ok(String::from_utf8_lossy(&raw).to_string())
}

#[derive(Debug, Clone)]
struct ParsedLvSeg {
    start_extent: u64,
    extent_count: u64,
    seg_type: String,
    stripe_count: u64,
    pv_name: String,
    pv_start_pe: u64,
}

fn parse_quoted_str(s: &str) -> Option<String> {
    let start = s.find('"')?;
    let rest = &s[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn parse_u64_rhs(line: &str) -> Option<u64> {
    let (_, rhs) = line.split_once('=')?;
    let tok = rhs.trim().trim_matches('"').trim();
    tok.parse::<u64>().ok()
}

/// Parses LVM2 VG metadata text into PV parameters and linear logical volumes mapped to `pv`.
pub fn parse_lvm2_vg_metadata(
    pv: &Lvm2PvInfo,
    meta_text: &str,
) -> Result<Lvm2VolumeGroupSummary, String> {
    let mut vg_name = String::from("vg0");
    let mut extent_size_sectors: u64 = 8192;
    let mut pv_pe_starts: HashMap<String, (Option<String>, u64)> = HashMap::new();
    let mut lvs: Vec<(String, Vec<ParsedLvSeg>)> = Vec::new();
    let mut notes = Vec::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        PhysicalVolumes,
        PvEntry,
        LogicalVolumes,
        LvEntry,
        LvSegment,
        Other,
    }

    let mut stack: Vec<Section> = Vec::new();
    let mut cur_pv_name = String::new();
    let mut cur_pv_id: Option<String> = None;
    let mut cur_pv_pe_start: u64 = pv.pe_start_bytes / SECTOR_SIZE;
    let mut cur_lv_name = String::new();
    let mut cur_lv_segs: Vec<ParsedLvSeg> = Vec::new();
    let mut cur_seg = ParsedLvSeg {
        start_extent: 0,
        extent_count: 0,
        seg_type: String::new(),
        stripe_count: 1,
        pv_name: String::new(),
        pv_start_pe: 0,
    };
    let mut pending_stripes_buf = String::new();
    let mut in_stripes = false;

    for raw_line in meta_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_stripes {
            pending_stripes_buf.push(' ');
            pending_stripes_buf.push_str(line);
            if line.contains(']') {
                in_stripes = false;
                if let Some(pv_nm) = parse_quoted_str(&pending_stripes_buf) {
                    cur_seg.pv_name = pv_nm;
                    if let Some(after_q) = pending_stripes_buf.split('"').nth(2) {
                        for tok in after_q.split([',', ']', ' ']) {
                            let t = tok.trim();
                            if !t.is_empty() {
                                if let Ok(pe) = t.parse::<u64>() {
                                    cur_seg.pv_start_pe = pe;
                                    break;
                                }
                            }
                        }
                    }
                }
                pending_stripes_buf.clear();
            }
            continue;
        }

        if let Some(hdr) = line.strip_suffix('{').map(str::trim) {
            let depth = stack.len();
            if depth == 0 {
                vg_name = hdr.to_string();
                stack.push(Section::Top);
            } else {
                match stack.last().copied() {
                    Some(Section::Top) if hdr == "physical_volumes" => {
                        stack.push(Section::PhysicalVolumes);
                    }
                    Some(Section::PhysicalVolumes) => {
                        cur_pv_name = hdr.to_string();
                        cur_pv_id = None;
                        cur_pv_pe_start = pv.pe_start_bytes / SECTOR_SIZE;
                        stack.push(Section::PvEntry);
                    }
                    Some(Section::Top) if hdr == "logical_volumes" => {
                        stack.push(Section::LogicalVolumes);
                    }
                    Some(Section::LogicalVolumes) => {
                        cur_lv_name = hdr.to_string();
                        cur_lv_segs.clear();
                        stack.push(Section::LvEntry);
                    }
                    Some(Section::LvEntry) if hdr.starts_with("segment") => {
                        cur_seg = ParsedLvSeg {
                            start_extent: 0,
                            extent_count: 0,
                            seg_type: "striped".to_string(),
                            stripe_count: 1,
                            pv_name: String::new(),
                            pv_start_pe: 0,
                        };
                        stack.push(Section::LvSegment);
                    }
                    _ => stack.push(Section::Other),
                }
            }
            continue;
        }

        if line == "}" {
            match stack.pop() {
                Some(Section::PvEntry) => {
                    pv_pe_starts.insert(cur_pv_name.clone(), (cur_pv_id.take(), cur_pv_pe_start));
                }
                Some(Section::LvSegment) => {
                    cur_lv_segs.push(cur_seg.clone());
                }
                Some(Section::LvEntry) => {
                    lvs.push((cur_lv_name.clone(), cur_lv_segs.clone()));
                }
                _ => {}
            }
            continue;
        }

        match stack.last().copied() {
            Some(Section::Top) => {
                if line.starts_with("extent_size") {
                    if let Some(v) = parse_u64_rhs(line) {
                        extent_size_sectors = v.max(1);
                    }
                }
            }
            Some(Section::PvEntry) => {
                if line.starts_with("id") {
                    cur_pv_id = parse_quoted_str(line);
                } else if line.starts_with("pe_start") {
                    if let Some(v) = parse_u64_rhs(line) {
                        cur_pv_pe_start = v;
                    }
                }
            }
            Some(Section::LvSegment) => {
                if line.starts_with("start_extent") {
                    if let Some(v) = parse_u64_rhs(line) {
                        cur_seg.start_extent = v;
                    }
                } else if line.starts_with("extent_count") {
                    if let Some(v) = parse_u64_rhs(line) {
                        cur_seg.extent_count = v;
                    }
                } else if line.starts_with("type") {
                    if let Some(t) = parse_quoted_str(line) {
                        cur_seg.seg_type = t;
                    }
                } else if line.starts_with("stripe_count") {
                    if let Some(sc) = parse_u64_rhs(line) {
                        cur_seg.stripe_count = sc.max(1);
                    }
                } else if line.starts_with("stripes") {
                    if line.contains(']') {
                        if let Some(pv_nm) = parse_quoted_str(line) {
                            cur_seg.pv_name = pv_nm;
                            if let Some(after_q) = line.split('"').nth(2) {
                                for tok in after_q.split([',', ']', ' ']) {
                                    let t = tok.trim();
                                    if !t.is_empty() {
                                        if let Ok(pe) = t.parse::<u64>() {
                                            cur_seg.pv_start_pe = pe;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        pending_stripes_buf = line.to_string();
                        in_stripes = true;
                    }
                }
            }
            _ => {}
        }
    }

    // Match the PV key in VG metadata against this partition's PV UUID (ignoring hyphens)
    let norm_pv_uuid = pv.pv_uuid.replace('-', "");
    let target_pv_name = pv_pe_starts
        .iter()
        .find(|(_, (id_opt, _))| {
            id_opt.as_deref().is_some_and(|id| {
                !norm_pv_uuid.is_empty() && id.replace('-', "").eq_ignore_ascii_case(&norm_pv_uuid)
            })
        })
        .map(|(k, _)| k.clone())
        .or_else(|| {
            if pv_pe_starts.len() == 1 {
                pv_pe_starts.keys().next().cloned()
            } else {
                None
            }
        });

    let matched_pe_start_sectors = target_pv_name
        .as_deref()
        .and_then(|nm| pv_pe_starts.get(nm).map(|(_, ps)| *ps))
        .unwrap_or(pv.pe_start_bytes / SECTOR_SIZE);

    let extent_size_bytes = extent_size_sectors.saturating_mul(SECTOR_SIZE);
    let mut logical_volumes = Vec::new();
    for (lv_name, mut segs) in lvs {
        segs.sort_by_key(|s| s.start_extent);
        let mut runs = Vec::new();
        let mut total_bytes = 0u64;
        let mut unmapped_note = None;

        for seg in &segs {
            if seg.extent_count == 0 {
                continue;
            }
            let seg_len_bytes = seg.extent_count.saturating_mul(extent_size_bytes);
            let seg_lv_start = seg.start_extent.saturating_mul(extent_size_bytes);
            total_bytes = total_bytes.max(seg_lv_start.saturating_add(seg_len_bytes));

            if target_pv_name.as_deref() == Some(seg.pv_name.as_str())
                && matches!(seg.seg_type.as_str(), "striped" | "linear" | "")
                && seg.stripe_count <= 1
            {
                let disk_byte_start = pv.part_base_byte.saturating_add(
                    matched_pe_start_sectors
                        .saturating_add(seg.pv_start_pe.saturating_mul(extent_size_sectors))
                        .saturating_mul(SECTOR_SIZE),
                );
                runs.push(Lvm2DiskRun {
                    lv_byte_start: seg_lv_start,
                    disk_byte_start,
                    byte_len: seg_len_bytes,
                });
            } else {
                unmapped_note = Some(format!(
                    "逻辑卷 {vg_name}/{lv_name} 包含跨 PV 或非线性段 (type={}, pv={})，部分区域未映射。",
                    seg.seg_type, seg.pv_name
                ));
            }
        }
        if let Some(n) = &unmapped_note {
            notes.push(n.clone());
        }
        if !runs.is_empty() {
            logical_volumes.push(Lvm2LogicalVolume {
                vg_name: vg_name.clone(),
                lv_name,
                total_bytes,
                extent_size_bytes,
                runs,
                unmapped_note,
            });
        }
    }

    Ok(Lvm2VolumeGroupSummary {
        vg_name,
        pv_uuid: pv.pv_uuid.clone(),
        extent_size_sectors,
        pe_start_sectors: matched_pe_start_sectors,
        logical_volumes,
        notes,
    })
}

/// Probes an LVM2 PV partition and parses its VG metadata + linear LV segment tables.
pub fn probe_lvm2_volume_group(
    dev: &dyn VirtualBlockDevice,
    part_start_sector: u64,
) -> Result<Option<Lvm2VolumeGroupSummary>, String> {
    let Some(pv) = probe_lvm2_pv(dev, part_start_sector) else {
        return Ok(None);
    };
    let meta_text = read_lvm2_vg_metadata_text(dev, &pv)?;
    let summary = parse_lvm2_vg_metadata(&pv, &meta_text)?;
    Ok(Some(summary))
}

/// Virtual block device projecting a parsed linear LVM2 Logical Volume over the underlying disk.
pub struct Lvm2LogicalVolumeDevice<'a> {
    inner: &'a dyn VirtualBlockDevice,
    lv: Lvm2LogicalVolume,
    info: ContainerInfo,
}

impl<'a> Lvm2LogicalVolumeDevice<'a> {
    pub fn new(inner: &'a dyn VirtualBlockDevice, lv: Lvm2LogicalVolume) -> Self {
        let mut info = inner.container_info().clone();
        info.format_name = format!("LVM2 ({}/{})", lv.vg_name, lv.lv_name);
        info.logical_size = lv.total_bytes;
        info.logical_sector_size = SECTOR_SIZE as u32;
        Self { inner, lv, info }
    }

    pub fn logical_volume(&self) -> &Lvm2LogicalVolume {
        &self.lv
    }

    fn translate_run(&self, lv_offset: u64) -> Option<(u64, u64)> {
        for r in &self.lv.runs {
            let r_end = r.lv_byte_start.saturating_add(r.byte_len);
            if lv_offset >= r.lv_byte_start && lv_offset < r_end {
                let delta = lv_offset - r.lv_byte_start;
                return Some((r.disk_byte_start.saturating_add(delta), r_end - lv_offset));
            }
        }
        None
    }
}

impl<'a> VirtualBlockDevice for Lvm2LogicalVolumeDevice<'a> {
    fn logical_size(&self) -> u64 {
        self.lv.total_bytes
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.lv.total_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_want = (self.lv.total_bytes - offset).min(buf.len() as u64) as usize;
        let mut done = 0usize;
        while done < max_want {
            let cur_off = offset.saturating_add(done as u64);
            if let Some((disk_off, avail)) = self.translate_run(cur_off) {
                let step = avail.min((max_want - done) as u64) as usize;
                let n = self.inner.read_at(disk_off, &mut buf[done..done + step])?;
                if n == 0 {
                    break;
                }
                done += n;
            } else {
                // Gap / unmapped hole reads as zeroes until next mapped run or end
                let next_start = self
                    .lv
                    .runs
                    .iter()
                    .filter(|r| r.lv_byte_start > cur_off)
                    .map(|r| r.lv_byte_start)
                    .min()
                    .unwrap_or(self.lv.total_bytes);
                let zero_step = next_start
                    .saturating_sub(cur_off)
                    .min((max_want - done) as u64) as usize;
                if zero_step == 0 {
                    break;
                }
                buf[done..done + zero_step].fill(0);
                done += zero_step;
            }
        }
        Ok(done)
    }

    fn is_zero_range(&self, offset: u64, len: u64) -> bool {
        let end = offset.saturating_add(len).min(self.lv.total_bytes);
        let mut cur = offset;
        while cur < end {
            if let Some((disk_off, avail)) = self.translate_run(cur) {
                let step = avail.min(end - cur);
                if !self.inner.is_zero_range(disk_off, step) {
                    return false;
                }
                cur = cur.saturating_add(step);
            } else {
                let next_start = self
                    .lv
                    .runs
                    .iter()
                    .filter(|r| r.lv_byte_start > cur)
                    .map(|r| r.lv_byte_start)
                    .min()
                    .unwrap_or(end);
                cur = next_start.min(end);
            }
        }
        true
    }
}

/// Maps an LV-relative byte offset to an absolute physical disk byte offset.
pub fn map_lv_byte_to_disk(lv: &Lvm2LogicalVolume, lv_byte_offset: u64) -> Option<(u64, u64)> {
    for r in &lv.runs {
        let r_end = r.lv_byte_start.saturating_add(r.byte_len);
        if lv_byte_offset >= r.lv_byte_start && lv_byte_offset < r_end {
            let delta = lv_byte_offset - r.lv_byte_start;
            return Some((r.disk_byte_start.saturating_add(delta), r_end - lv_byte_offset));
        }
    }
    None
}

/// Remaps an LV-relative extent blob (`(logical_off, lv_byte_off, len)`) into physical disk
/// extents, splitting runs at LVM segment boundaries and preserving sparse holes.
pub fn remap_lv_extents_to_disk(lv: &Lvm2LogicalVolume, blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    let runs = decode_extents(blob)?;
    let mut mapped: Vec<(u64, u64, u64)> = Vec::with_capacity(runs.len());
    for (log_off, lv_disk_off, len) in runs {
        if lv_disk_off == SPARSE_EXTENT_DISK_OFFSET || len == 0 {
            mapped.push((log_off, lv_disk_off, len));
            continue;
        }
        let mut done = 0u64;
        while done < len {
            let cur_lv_off = lv_disk_off.saturating_add(done);
            let cur_log_off = log_off.saturating_add(done);
            let rem = len - done;
            if let Some((phys_off, avail)) = map_lv_byte_to_disk(lv, cur_lv_off) {
                let take = avail.min(rem);
                mapped.push((cur_log_off, phys_off, take));
                done = done.saturating_add(take);
            } else {
                mapped.push((cur_log_off, SPARSE_EXTENT_DISK_OFFSET, rem));
                break;
            }
        }
    }
    Ok(encode_extents(&mapped))
}

/// Remaps `ForensicFileEntry` fields (`extent_blob`, `first_sector`, `recoverability_note`) from
/// LV-relative offsets to physical disk offsets.
pub fn remap_lv_file_entries_to_disk(lv: &Lvm2LogicalVolume, files: &mut [ForensicFileEntry]) {
    let prefix = format!("/{}/{}", lv.vg_name, lv.lv_name);
    for f in files.iter_mut() {
        if !f.extent_blob.is_empty() {
            if let Ok(new_blob) = remap_lv_extents_to_disk(lv, &f.extent_blob) {
                f.extent_blob = new_blob;
            }
        }
        if let Some(sec) = f.first_sector {
            if let Some((phys_b, _)) = map_lv_byte_to_disk(lv, sec.saturating_mul(SECTOR_SIZE)) {
                f.first_sector = Some(phys_b / SECTOR_SIZE);
            }
        }
        let note_tag = format!("LVM2 逻辑卷 {}/{}", lv.vg_name, lv.lv_name);
        if f.recoverability_note.is_empty() {
            f.recoverability_note = note_tag;
        } else if !f.recoverability_note.contains("LVM2") {
            f.recoverability_note = format!("{note_tag} · {}", f.recoverability_note);
        }
        let _ = &prefix;
    }
}

/// Remaps LV-relative allocated byte ranges into a physical `DiskAllocationMap`.
pub fn remap_lv_alloc_map_to_disk(
    lv: &Lvm2LogicalVolume,
    lv_alloc: &DiskAllocationMap,
    out_disk_alloc: &mut DiskAllocationMap,
) {
    let unit = lv_alloc.unit_bytes().max(SECTOR_SIZE);
    for u in lv_alloc.inner().iter() {
        let lv_off = u.saturating_mul(unit);
        if let Some((phys_off, avail)) = map_lv_byte_to_disk(lv, lv_off) {
            out_disk_alloc.mark_byte_range(phys_off, unit.min(avail));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let avail = (self.data.len() - offset as usize).min(buf.len());
            buf[..avail].copy_from_slice(&self.data[offset as usize..offset as usize + avail]);
            Ok(avail)
        }
    }

    #[test]
    fn parses_synthetic_lvm2_pv_and_remaps_linear_lv() {
        // 4 MiB synthetic disk, partition starts at LBA 2048 (1 MiB)
        let part_start_sector = 2048u64;
        let part_base = part_start_sector * 512;
        let mut disk = vec![0u8; 4 * 1024 * 1024];

        // PV label at sector 1 of partition (part_base + 512)
        let l_off = part_base as usize + 512;
        disk[l_off..l_off + 8].copy_from_slice(b"LABELONE");
        disk[l_off + 8..l_off + 16].copy_from_slice(&1u64.to_le_bytes());
        disk[l_off + 20..l_off + 24].copy_from_slice(&0x20u32.to_le_bytes());
        disk[l_off + 24..l_off + 32].copy_from_slice(b"LVM2 001");

        let pv_hdr = l_off + 0x20;
        let uuid = b"TestPvUuid1234567890123456789012";
        disk[pv_hdr..pv_hdr + 32].copy_from_slice(uuid);
        disk[pv_hdr + 32..pv_hdr + 40].copy_from_slice(&(3 * 1024 * 1024u64).to_le_bytes());
        // data area descriptor: offset 262144 (512 sectors), size 0 (rest)
        let mut p = pv_hdr + 40;
        disk[p..p + 8].copy_from_slice(&262144u64.to_le_bytes());
        disk[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
        p += 32; // skip null terminator (16B zeros)
        // metadata area descriptor: offset 4096, size 65536
        disk[p..p + 8].copy_from_slice(&4096u64.to_le_bytes());
        disk[p + 8..p + 16].copy_from_slice(&65536u64.to_le_bytes());

        // MDA header at part_base + 4096
        let mda_off = part_base as usize + 4096;
        disk[mda_off + 4..mda_off + 20].copy_from_slice(LVM2_FMTT_MAGIC);
        disk[mda_off + 20..mda_off + 24].copy_from_slice(&1u32.to_le_bytes());
        disk[mda_off + 24..mda_off + 32].copy_from_slice(&4096u64.to_le_bytes());
        disk[mda_off + 32..mda_off + 40].copy_from_slice(&65536u64.to_le_bytes());

        let vg_text = br#"vg_test {
            id = "vg-id-1"
            seqno = 1
            extent_size = 128
            physical_volumes {
                pv0 {
                    id = "TestPvUuid1234567890123456789012"
                    pe_start = 512
                    pe_count = 32
                }
            }
            logical_volumes {
                root {
                    id = "lv-id-1"
                    segment_count = 1
                    segment1 {
                        start_extent = 0
                        extent_count = 4
                        type = "striped"
                        stripe_count = 1
                        stripes = [
                            "pv0", 2
                        ]
                    }
                }
            }
        }
        "#;
        // raw_locn 0: offset 512 inside MDA, size = vg_text.len()
        disk[mda_off + 40..mda_off + 48].copy_from_slice(&512u64.to_le_bytes());
        disk[mda_off + 48..mda_off + 56].copy_from_slice(&(vg_text.len() as u64).to_le_bytes());
        disk[mda_off + 512..mda_off + 512 + vg_text.len()].copy_from_slice(vg_text);

        // Write payload at PE #2: part_base + (512 + 2 * 128) * 512
        let pe2_phys = part_base as usize + (512 + 2 * 128) * 512;
        disk[pe2_phys..pe2_phys + 11].copy_from_slice(b"LVM2_OK_HIT");

        let dev = MemDev {
            data: disk,
            info: ContainerInfo {
                format_name: "RAW".to_string(),
                logical_size: 4 * 1024 * 1024,
                ..ContainerInfo::default()
            },
        };
        let vg = probe_lvm2_volume_group(&dev, part_start_sector)
            .unwrap()
            .expect("VG should parse");
        assert_eq!(vg.vg_name, "vg_test");
        assert_eq!(vg.logical_volumes.len(), 1);
        let lv = &vg.logical_volumes[0];
        assert_eq!(lv.lv_name, "root");
        assert_eq!(lv.total_bytes, 4 * 128 * 512);

        let lv_dev = Lvm2LogicalVolumeDevice::new(&dev, lv.clone());
        let mut magic = [0u8; 11];
        lv_dev.read_exact_at(0, &mut magic).unwrap();
        assert_eq!(&magic, b"LVM2_OK_HIT");

        let mut f = ForensicFileEntry::default();
        f.first_sector = Some(0);
        f.extent_blob = encode_extents(&[(0, 0, 11)]);
        remap_lv_file_entries_to_disk(lv, std::slice::from_mut(&mut f));
        assert_eq!(f.first_sector, Some((pe2_phys as u64) / 512));
        let dec = decode_extents(&f.extent_blob).unwrap();
        assert_eq!(dec, vec![(0, pe2_phys as u64, 11)]);
    }

    #[test]
    fn matches_hyphenated_pv_uuid_and_rejects_multi_stripe_segments() {
        let pv = Lvm2PvInfo {
            part_start_sector: 2048,
            part_base_byte: 2048 * 512,
            pv_uuid: "TestPvUuid1234567890123456789012".to_string(),
            pe_start_bytes: 1024 * 1024,
            mda_offset_bytes: 4096,
            mda_size_bytes: 65536,
        };
        let meta_text = r#"vg_hyp {
            extent_size = 8192
            physical_volumes {
                pv0 {
                    id = "TestPv-Uuid-1234-5678-9012-3456-789012"
                    pe_start = 2048
                }
            }
            logical_volumes {
                lin {
                    segment_count = 1
                    segment1 {
                        start_extent = 0
                        extent_count = 2
                        type = "striped"
                        stripe_count = 1
                        stripes = [ "pv0", 0 ]
                    }
                }
                raid0 {
                    segment_count = 1
                    segment1 {
                        start_extent = 0
                        extent_count = 2
                        type = "striped"
                        stripe_count = 2
                        stripes = [ "pv0", 2 ]
                    }
                }
            }
        }"#;
        let summary = parse_lvm2_vg_metadata(&pv, meta_text).unwrap();
        assert_eq!(summary.logical_volumes.len(), 1);
        assert_eq!(summary.logical_volumes[0].lv_name, "lin");
        assert!(summary.notes.iter().any(|n| n.contains("raid0")));
    }
}
