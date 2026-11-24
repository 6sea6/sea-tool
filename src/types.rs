use roaring::RoaringTreemap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EvidenceTag {
    #[default]
    None,
    Notable,
    Bookmark,
    FollowUp,
}

impl EvidenceTag {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::None => "-",
            Self::Notable => "Notable",
            Self::Bookmark => "Bookmark",
            Self::FollowUp => "FollowUp",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::None => "无标记",
            Self::Notable => "Notable (重点)",
            Self::Bookmark => "Bookmark (书签)",
            Self::FollowUp => "FollowUp (待查)",
        }
    }

    pub fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Notable,
            2 => Self::Bookmark,
            3 => Self::FollowUp,
            _ => Self::None,
        }
    }

    pub fn to_index(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Notable => 1,
            Self::Bookmark => 2,
            Self::FollowUp => 3,
        }
    }

    pub fn is_tagged(self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn ui_options() -> [&'static str; 3] {
        ["无标记", "Notable (重点)", "FollowUp (待查)"]
    }

    pub fn from_ui_index(idx: usize) -> Self {
        match idx {
            1 => Self::Notable,
            2 => Self::FollowUp,
            _ => Self::None,
        }
    }

    pub fn to_ui_index(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Notable | Self::Bookmark => 1,
            Self::FollowUp => 2,
        }
    }
}

#[cfg(test)]
mod evidence_tag_ui_tests {
    use super::EvidenceTag;

    #[test]
    fn evidence_tag_ui_mapping_folds_bookmark_into_notable() {
        assert_eq!(EvidenceTag::ui_options().len(), 3);
        assert_eq!(EvidenceTag::from_ui_index(0), EvidenceTag::None);
        assert_eq!(EvidenceTag::from_ui_index(1), EvidenceTag::Notable);
        assert_eq!(EvidenceTag::from_ui_index(2), EvidenceTag::FollowUp);
        assert_eq!(EvidenceTag::from_ui_index(99), EvidenceTag::None);
        assert_eq!(EvidenceTag::None.to_ui_index(), 0);
        assert_eq!(EvidenceTag::Notable.to_ui_index(), 1);
        assert_eq!(EvidenceTag::Bookmark.to_ui_index(), 1);
        assert_eq!(EvidenceTag::FollowUp.to_ui_index(), 2);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IocClue {
    pub category: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionInfo {
    pub index: usize,
    pub start_sector: u64,
    pub sector_count: u64,
    pub type_desc: String,
    pub bootable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateDbr {
    pub sector: u64,
    pub fs_kind: String,
    pub label: String,
    pub is_primary_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorSegment {
    pub name: String,
    pub start_sector: u64,
    pub sector_count: u64,
    pub color_hex: String,
    #[serde(default)]
    pub border_color_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValuePair {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BpbMetrics {
    pub fs_kind: String,
    pub dbr_sector: u64,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub reserved_sectors: u32,
    pub num_fats: u8,
    pub sectors_per_fat: u64,
    pub root_entries: u32,
    pub root_cluster: u32,
    pub total_sectors: u64,
    pub fat1_sector: Option<u64>,
    pub fat2_sector: Option<u64>,
    pub fdt_sector: Option<u64>,
    pub data_start_sector: Option<u64>,
    pub mft_start_sector: Option<u64>,
    pub mft_mirr_start_sector: Option<u64>,
    pub mft_record_size: Option<u32>,
    #[serde(default)]
    pub volume_start_sector: u64,
    #[serde(default)]
    pub oem_or_label: String,
}

impl BpbMetrics {
    /// FAT 数据簇换算物理扇区号公式：
    /// Sector = DataStart + (Cluster - 2) * SectorsPerCluster
    pub fn cluster_to_sector(&self, cluster: u32) -> Option<u64> {
        let data_start = self.data_start_sector?;
        if cluster < 2 {
            return None;
        }
        Some(data_start + ((cluster as u64) - 2) * (self.sectors_per_cluster as u64))
    }
}

fn default_logical_sector_size() -> u32 {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub format_name: String,
    pub logical_size: u64,
    pub e01_evf_signature: Option<String>,
    pub e01_embedded_md5: Option<String>,
    pub e01_md5_verified: Option<bool>,
    pub e01_md5_status_text: Option<String>,
    #[serde(default)]
    pub vhd_checksum_valid: Option<bool>,
    #[serde(default)]
    pub vhd_creation_timestamp: Option<String>,
    #[serde(default)]
    pub vhd_creator_app: Option<String>,
    #[serde(default = "default_logical_sector_size")]
    pub logical_sector_size: u32,
    #[serde(default)]
    pub vhdx_log_replayed_pages: usize,
}

impl Default for ContainerInfo {
    fn default() -> Self {
        Self {
            format_name: String::new(),
            logical_size: 0,
            e01_evf_signature: None,
            e01_embedded_md5: None,
            e01_md5_verified: None,
            e01_md5_status_text: None,
            vhd_checksum_valid: None,
            vhd_creation_timestamp: None,
            vhd_creator_app: None,
            logical_sector_size: default_logical_sector_size(),
            vhdx_log_replayed_pages: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeAnalysis {
    pub container: ContainerInfo,
    pub sector0_sig_wiped: bool,
    pub empty_volume_detected: bool,
    pub has_boot_anomaly: bool,
    pub anomaly_message: String,
    pub partitions: Vec<PartitionInfo>,
    pub candidate_dbrs: Vec<CandidateDbr>,
    pub active_dbr_sector: u64,
    pub bpb: Option<BpbMetrics>,
    pub sector_segments: Vec<SectorSegment>,
    pub struct_params: Vec<KeyValuePair>,
    pub tsk_status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForensicFileEntry {
    pub id: usize,
    pub path: String,
    pub parent_dir: String,
    pub name: String,
    pub extension: String,
    pub size: u64,
    pub mtime_utc: String,
    pub atime_utc: String,
    pub ctime_utc: String,
    #[serde(default)]
    pub etime_utc: String,
    pub status_label: String,
    pub is_deleted: bool,
    pub is_hidden: bool,
    pub is_ads: bool,
    pub sig_mismatch: bool,
    pub sig_mismatch_detail: String,
    pub recoverability_note: String,
    pub physical_location: String,
    pub header_hex_16: String,
    pub header_magic_desc: String,
    pub sha256: String,
    pub strings_preview: String,
    pub hex_preview: String,
    pub has_visible_strings: bool,
    #[serde(default)]
    pub searchable_text: String,
    pub iocs: Vec<IocClue>,
    pub exif_gps: Option<String>,
    pub tag: EvidenceTag,
    // Internal locator for lossless byte extraction
    pub fs_kind: String,
    pub part_start_sector: u64,
    pub mft_record_num: Option<u64>,
    pub ads_stream_name: Option<String>,
    pub first_cluster: Option<u32>,
    pub first_sector: Option<u64>,
    #[serde(default)]
    pub partition_index: usize,
    #[serde(default)]
    pub extent_blob: Vec<u8>,
    #[serde(default)]
    pub recoverability_state: String,
    #[serde(default)]
    pub integrity_pct: u8,
    #[serde(default)]
    pub timestomp_anomaly: Option<String>,
    #[serde(default)]
    pub recycle_orig_path: Option<String>,
    #[serde(default)]
    pub deleted_at_utc: Option<String>,
    #[serde(default)]
    pub blake3: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
    #[serde(default)]
    pub doc_metadata: Vec<KeyValuePair>,
}

impl ForensicFileEntry {
    pub fn has_iocs(&self) -> bool {
        !self.iocs.is_empty()
    }

    pub fn is_notable_or_anomalous(&self) -> bool {
        self.tag.is_tagged()
            || self.is_deleted
            || self.is_hidden
            || self.is_ads
            || self.sig_mismatch
            || !self.iocs.is_empty()
            || self.exif_gps.is_some()
    }
}

// ============================================================================
// Wave 2 Shared Contracts: Block Devices, Extents, Allocation Maps, Deep Models
// ============================================================================

/// Kind of mapped byte region inside a virtual block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExtentKind {
    /// Sparse / unallocated / zeroed region (reads zero bytes without disk I/O).
    Zero,
    /// Directly mapped contiguous region in the backing file at `disk_offset`.
    Mapped,
    /// Compressed, differencing-parent, or memory-overlay region translated by device logic.
    Indirect,
}

/// Single contiguous extent run in a virtual disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtentEntry {
    pub logical_offset: u64,
    pub disk_offset: u64,
    pub len: u64,
    pub kind: ExtentKind,
}

/// Sparse-aware sorted extent map spanning `[0, total_logical_bytes)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtentMap {
    pub total_logical_bytes: u64,
    pub entries: Vec<ExtentEntry>,
}

impl ExtentMap {
    /// Creates an empty extent map for a device of `total_logical_bytes`.
    pub fn new(total_logical_bytes: u64) -> Self {
        Self {
            total_logical_bytes,
            entries: Vec::new(),
        }
    }

    /// Appends an extent entry if `len > 0`.
    pub fn push(&mut self, entry: ExtentEntry) {
        if entry.len > 0 {
            self.entries.push(entry);
        }
    }

    /// Sorts entries by `logical_offset` and merges adjacent compatible extents.
    pub fn sort_and_merge(&mut self) {
        self.entries.sort_by_key(|e| e.logical_offset);
        let mut merged: Vec<ExtentEntry> = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            if entry.len == 0 {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                let last_end = last.logical_offset.saturating_add(last.len);
                let contiguous_logical = last_end == entry.logical_offset;
                let compatible = match (last.kind, entry.kind) {
                    (ExtentKind::Zero, ExtentKind::Zero) => contiguous_logical,
                    (ExtentKind::Mapped, ExtentKind::Mapped) => {
                        contiguous_logical && last.disk_offset.saturating_add(last.len) == entry.disk_offset
                    }
                    _ => false,
                };
                if compatible {
                    last.len = last.len.saturating_add(entry.len);
                    continue;
                }
            }
            merged.push(entry);
        }
        self.entries = merged;
    }

    /// Iterates only non-zero allocated/indirect extents (`kind != ExtentKind::Zero`).
    pub fn iter_allocated(&self) -> impl Iterator<Item = &ExtentEntry> {
        self.entries
            .iter()
            .filter(|e| e.len > 0 && e.kind != ExtentKind::Zero)
    }

    /// Total bytes backed by non-zero extents.
    pub fn allocated_bytes(&self) -> u64 {
        self.iter_allocated().map(|e| e.len).sum()
    }

    /// Binary-searches the extent covering `logical_offset`.
    pub fn lookup(&self, logical_offset: u64) -> Option<&ExtentEntry> {
        let idx = self
            .entries
            .partition_point(|e| e.logical_offset <= logical_offset);
        let entry = idx.checked_sub(1).and_then(|i| self.entries.get(i))?;
        if logical_offset < entry.logical_offset.saturating_add(entry.len) {
            Some(entry)
        } else {
            None
        }
    }

    /// Returns `true` when `[offset, offset + len)` is entirely covered by `ExtentKind::Zero` entries.
    pub fn is_range_zero(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let target_end = offset.saturating_add(len);
        let mut cursor = offset;
        let start_idx = self
            .entries
            .partition_point(|e| e.logical_offset <= offset)
            .saturating_sub(1);
        for entry in &self.entries[start_idx..] {
            if entry.logical_offset > cursor {
                return false;
            }
            let entry_end = entry.logical_offset.saturating_add(entry.len);
            if entry_end <= cursor {
                continue;
            }
            if entry.kind != ExtentKind::Zero {
                return false;
            }
            cursor = entry_end;
            if cursor >= target_end {
                return true;
            }
        }
        false
    }
}

/// Sentinel `disk_offset` in compact extent blobs indicating a sparse/zeroed run.
pub const SPARSE_EXTENT_DISK_OFFSET: u64 = u64::MAX;

/// Encodes `(logical_offset, disk_offset, len)` runs into a compact little-endian binary blob (24 B/run).
pub fn encode_extents(runs: &[(u64, u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(runs.len() * 24);
    for &(logical_offset, disk_offset, len) in runs {
        out.extend_from_slice(&logical_offset.to_le_bytes());
        out.extend_from_slice(&disk_offset.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
    }
    out
}

/// Decodes a binary extent blob produced by [`encode_extents`] into `(logical_offset, disk_offset, len)` tuples.
pub fn decode_extents(blob: &[u8]) -> Result<Vec<(u64, u64, u64)>, String> {
    if blob.len() % 24 != 0 {
        return Err(format!(
            "invalid extent_blob length {}: expected multiple of 24 bytes",
            blob.len()
        ));
    }
    let mut runs = Vec::with_capacity(blob.len() / 24);
    for chunk in blob.chunks_exact(24) {
        let logical_offset = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let disk_offset = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        runs.push((logical_offset, disk_offset, len));
    }
    Ok(runs)
}

/// Unified read-only virtual block device abstraction for TB-scale containers (RAW/4Kn, VHD, VHDX, E01/Ex01).
pub trait VirtualBlockDevice: Send + Sync {
    /// Logical byte capacity of the virtual disk.
    fn logical_size(&self) -> u64;

    /// Logical sector size in bytes (typically 512 or 4096).
    fn sector_size(&self) -> u32 {
        512
    }

    /// Container metadata and validation status.
    fn container_info(&self) -> &ContainerInfo;

    /// Ordered container files contributing bytes to this device (entry image first for VHD).
    fn backing_paths(&self) -> &[std::path::PathBuf] {
        &[]
    }

    /// Reads up to `buf.len()` bytes at logical byte `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String>;

    /// Reads exactly `buf.len()` bytes at logical byte `offset`, failing on short read.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0;
        while done < buf.len() {
            let pos = offset
                .checked_add(done as u64)
                .ok_or("read offset overflow")?;
            let n = self.read_at(pos, &mut buf[done..])?;
            if n == 0 || n > buf.len() - done {
                return Err(format!(
                    "short read at offset {pos}: expected {} more bytes",
                    buf.len() - done
                ));
            }
            done += n;
        }
        Ok(())
    }

    /// Optional precomputed sparse extent map enabling zero-skipping streaming pipelines.
    fn extent_map(&self) -> Option<&ExtentMap> {
        None
    }

    /// Returns `true` if `[offset, offset + len)` is known sparse/zeroed.
    fn is_zero_range(&self, offset: u64, len: u64) -> bool {
        self.extent_map()
            .map(|m| m.is_range_zero(offset, len))
            .unwrap_or(false)
    }
}

/// Compressed 64-bit allocation bitmap (`roaring::RoaringTreemap`) tracking allocated disk units
/// (sectors or clusters) so carving skips active filesystem data.
#[derive(Debug, Clone)]
pub struct DiskAllocationMap {
    unit_bytes: u64,
    allocated: RoaringTreemap,
}

impl Default for DiskAllocationMap {
    fn default() -> Self {
        Self::new(512)
    }
}

impl DiskAllocationMap {
    /// Creates an allocation map with `unit_bytes` granularity (clamped to >= 1).
    pub fn new(unit_bytes: u64) -> Self {
        Self {
            unit_bytes: unit_bytes.max(1),
            allocated: RoaringTreemap::new(),
        }
    }

    /// Unit size in bytes (e.g., 512 for sectors or 4096 for clusters).
    pub fn unit_bytes(&self) -> u64 {
        self.unit_bytes
    }

    /// Marks a single allocation unit index as allocated.
    pub fn mark_allocated(&mut self, unit_idx: u64) {
        self.allocated.insert(unit_idx);
    }

    /// Marks `count` consecutive units starting at `start_unit` as allocated.
    pub fn mark_allocated_range(&mut self, start_unit: u64, count: u64) {
        if count == 0 {
            return;
        }
        let end_unit = start_unit.saturating_add(count - 1);
        self.allocated.insert_range(start_unit..=end_unit);
    }

    /// Marks all allocation units intersecting `[start_byte, start_byte + len_bytes)` as allocated.
    pub fn mark_byte_range(&mut self, start_byte: u64, len_bytes: u64) {
        if len_bytes == 0 {
            return;
        }
        let start_unit = start_byte / self.unit_bytes;
        let end_byte = start_byte.saturating_add(len_bytes - 1);
        let end_unit = end_byte / self.unit_bytes;
        self.allocated.insert_range(start_unit..=end_unit);
    }

    /// Returns `true` if `unit_idx` is allocated.
    pub fn is_unit_allocated(&self, unit_idx: u64) -> bool {
        self.allocated.contains(unit_idx)
    }

    /// Returns `true` if the unit containing `byte_offset` is allocated.
    pub fn is_byte_allocated(&self, byte_offset: u64) -> bool {
        self.allocated.contains(byte_offset / self.unit_bytes)
    }

    /// Returns `true` only if every unit intersecting `[start_byte, start_byte + len_bytes)` is unallocated.
    pub fn is_byte_range_all_unallocated(&self, start_byte: u64, len_bytes: u64) -> bool {
        if len_bytes == 0 {
            return true;
        }
        let start_unit = start_byte / self.unit_bytes;
        let end_unit = start_byte.saturating_add(len_bytes - 1) / self.unit_bytes;
        let mut iter = self.allocated.iter();
        iter.advance_to(start_unit);
        match iter.next() {
            Some(first_hit) => first_hit > end_unit,
            None => true,
        }
    }

    /// Number of allocated units recorded.
    pub fn allocated_units(&self) -> u64 {
        self.allocated.len()
    }

    /// Exposes the underlying `RoaringTreemap`.
    pub fn inner(&self) -> &RoaringTreemap {
        &self.allocated
    }

    /// Exposes a mutable reference to the underlying `RoaringTreemap`.
    pub fn inner_mut(&mut self) -> &mut RoaringTreemap {
        &mut self.allocated
    }
}

/// Timezone configuration for normalizing local filesystem timestamps (e.g. FAT) to UTC.
/// Defaults to UTC+08:00 (`+28800` seconds).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimezoneConfig {
    /// Signed offset from UTC in seconds (e.g., `+28800` for UTC+08:00).
    pub utc_offset_seconds: i32,
    /// Display label such as `"UTC+08:00"`.
    pub label: String,
    /// Provenance (e.g., `"Default"`, `"Registry:TimeZoneInformation"`, `"UserOverride"`).
    pub source: String,
}

impl Default for TimezoneConfig {
    fn default() -> Self {
        Self {
            utc_offset_seconds: 28_800,
            label: "UTC+08:00".to_string(),
            source: "Default".to_string(),
        }
    }
}

impl TimezoneConfig {
    /// Formats an offset in seconds as `"UTC+HH:MM"` or `"UTC-HH:MM"`.
    pub fn format_offset_label(offset_seconds: i32) -> String {
        let sign = if offset_seconds >= 0 { '+' } else { '-' };
        let abs_secs = offset_seconds.unsigned_abs();
        let hours = abs_secs / 3600;
        let mins = (abs_secs % 3600) / 60;
        format!("UTC{sign}{hours:02}:{mins:02}")
    }

    /// Builds a `TimezoneConfig` from an explicit offset in seconds.
    pub fn from_offset_seconds(utc_offset_seconds: i32, source: impl Into<String>) -> Self {
        Self {
            utc_offset_seconds,
            label: Self::format_offset_label(utc_offset_seconds),
            source: source.into(),
        }
    }

    /// Converts Windows Registry `TimeZoneInformation.Bias` (minutes, `UTC = local + Bias`)
    /// into a `TimezoneConfig`.
    pub fn from_bias_minutes(bias_minutes: i32, source: impl Into<String>) -> Self {
        let offset_secs = bias_minutes.saturating_neg().saturating_mul(60);
        Self::from_offset_seconds(offset_secs, source)
    }
}

/// Unallocated / slack file carving hit produced by `carver`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CarvedHit {
    pub id: u64,
    pub signature_kind: String,
    pub disk_offset: u64,
    pub sector: u64,
    pub estimated_size: u64,
    pub completeness: String,
    pub sha256: Option<String>,
    pub blake3: Option<String>,
    pub partition_index: Option<usize>,
    pub note: String,
}

/// Provenance source for unified forensic super-timeline events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TimelineSource {
    FilesystemMacb,
    NtfsUsnJournal,
    NtfsLogFile,
    RecycleBin,
    RegistryHive,
    WindowsEvtx,
    LinuxLog,
    ExifMetadata,
    BrowserHistory,
    WindowsLnk,
    WindowsPrefetch,
}

/// Extracted OS-level host profiling or artifact record (Windows Registry / Linux logs & configs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostArtifactRecord {
    pub id: u64,
    pub os_family: String,
    pub category: String,
    pub subject: String,
    pub detail: String,
    pub timestamp_utc: Option<String>,
    pub source_path: String,
    pub file_id: Option<usize>,
}

/// Normalized forensic timeline event across filesystem, log, registry, EVTX, and EXIF sources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineEvent {
    pub id: u64,
    pub timestamp_utc: String,
    pub epoch_millis: i64,
    pub source: TimelineSource,
    pub macb_flags: String,
    pub file_id: Option<usize>,
    pub partition_index: Option<usize>,
    pub path_or_subject: String,
    pub event_type: String,
    pub detail: String,
    pub physical_location: String,
    pub is_timestomp_suspect: bool,
}

/// Classification of an extracted indicator for Egress DLP and threat-intel filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IocScope {
    PublicRoutable,
    PrivateOrReserved,
    LocalArtifact,
    Unknown,
}

/// Validated IOC / rule hit with exact byte offsets and hash correlation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IocHitRecord {
    pub id: u64,
    pub file_id: Option<usize>,
    pub category: String,
    pub value: String,
    pub value_sha256: String,
    pub scope: IocScope,
    pub rule_id: Option<String>,
    pub file_offset: u64,
    pub disk_offset: Option<u64>,
    pub validator_note: String,
}

/// Physical disk anchor binding an evidence bookmark to an exact sector/byte range and SHA-256 digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ByteSectorAnchor {
    pub partition_index: Option<usize>,
    pub start_sector: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub region_sha256: String,
}

/// Investigator bookmark bound to a byte/sector anchor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBookmark {
    pub id: u64,
    pub file_id: Option<usize>,
    pub carved_hit_id: Option<u64>,
    pub tag: EvidenceTag,
    pub title: String,
    pub note: String,
    pub anchor: ByteSectorAnchor,
    pub actor: String,
    pub created_at_utc: String,
}

/// Causal relationship kind linking forensic artifacts in the evidence graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CausalEdgeKind {
    DerivedFrom,
    CarvedFrom,
    Corroborates,
    TimestompContradicts,
}

/// Directed causal edge between two evidence graph nodes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceEdge {
    pub id: u64,
    pub from_node: String,
    pub to_node: String,
    pub kind: CausalEdgeKind,
    pub rationale: String,
    pub created_at_utc: String,
}

/// Verification report emitted by cryptographic audit-chain validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditChainReport {
    pub valid: bool,
    pub total_entries: usize,
    pub verified_entries: usize,
    pub broken_at_seq: Option<u64>,
    pub head_sha256: String,
    pub signature_verified: Option<bool>,
    pub detail: String,
}

/// Append-only investigator annotation attached to a file entry (MCP / UI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAnnotation {
    pub id: u64,
    pub file_id: usize,
    pub tag: EvidenceTag,
    pub note: String,
    pub actor: String,
    pub created_at_utc: String,
}

/// Canonical classification category for pinned findings in Stage 04 (`04 线索与验真`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingCategory {
    #[serde(rename = "卷结构异常")]
    VolumeAnomaly,
    #[serde(rename = "关键偏移命中")]
    OffsetHit,
    #[serde(rename = "涉案文件")]
    EvidenceFile,
    #[serde(rename = "关联线索")]
    CorrelatedClue,
}

impl FindingCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VolumeAnomaly => "卷结构异常",
            Self::OffsetHit => "关键偏移命中",
            Self::EvidenceFile => "涉案文件",
            Self::CorrelatedClue => "关联线索",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        match trimmed {
            "卷结构异常" => return Ok(Self::VolumeAnomaly),
            "关键偏移命中" => return Ok(Self::OffsetHit),
            "涉案文件" => return Ok(Self::EvidenceFile),
            "关联线索" => return Ok(Self::CorrelatedClue),
            _ => {}
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "volume_anomaly" | "volumeanomaly" => Ok(Self::VolumeAnomaly),
            "offset_hit" | "offsethit" => Ok(Self::OffsetHit),
            "evidence_file" | "evidencefile" => Ok(Self::EvidenceFile),
            "correlated_clue" | "correlatedclue" => Ok(Self::CorrelatedClue),
            _ => Err(format!(
                "Invalid finding category '{trimmed}': expected '卷结构异常', '关键偏移命中', '涉案文件', or '关联线索'."
            )),
        }
    }
}

/// Human review lifecycle state for a finding pinned in the Findings Ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FindingStatus {
    #[default]
    Pending,
    Verified,
    Excluded,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Excluded => "excluded",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Pending => "待核验",
            Self::Verified => "已验真",
            Self::Excluded => "已排除",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        match trimmed {
            "待核验" => return Ok(Self::Pending),
            "已验真" => return Ok(Self::Verified),
            "已排除" => return Ok(Self::Excluded),
            _ => {}
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "verified" => Ok(Self::Verified),
            "excluded" => Ok(Self::Excluded),
            _ => Err(format!(
                "Invalid finding status '{trimmed}': expected 'pending', 'verified', or 'excluded'."
            )),
        }
    }
}

/// Aggregated status counts across all findings in a case's Findings Ledger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingCounts {
    pub total: usize,
    pub pending: usize,
    pub verified: usize,
    pub excluded: usize,
}

/// Verified forensic conclusion persisted in `findings_ledger` (Stage 04: 案件证据篮).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub id: u64,
    pub case_id: String,
    pub title: String,
    pub category: FindingCategory,
    pub evidence_anchor: String,
    pub anchor_kind: String,
    pub resolved_file_id: Option<usize>,
    pub resolved_byte_offset: Option<u64>,
    pub resolved_sector: Option<u64>,
    pub anchor_sha256: Option<String>,
    pub raw_excerpt: String,
    pub reasoning: String,
    pub status: FindingStatus,
    pub verification_source: String,
    pub actor: String,
    pub reviewer: Option<String>,
    pub reviewer_note: String,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

// ============================================================================
// Standardized MCP JSON-RPC Error Codes (-32001 .. -32017)
// ============================================================================

pub const ERR_ISOLATION_BLOCK: i32 = -32001;
pub const ERR_CASE_NOT_FOUND: i32 = -32002;
pub const ERR_FILE_NOT_FOUND: i32 = -32003;
pub const ERR_INVALID_CURSOR: i32 = -32004;
pub const ERR_CURSOR_EXPIRED_OR_VOLUME_CHANGED: i32 = -32005;
pub const ERR_OFFSET_OUT_OF_RANGE: i32 = -32006;
pub const ERR_READ_LIMIT_EXCEEDED: i32 = -32007;
pub const ERR_INVALID_ARGUMENT: i32 = -32008;
pub const ERR_EVIDENCE_UNAVAILABLE: i32 = -32009;
pub const ERR_WORKSPACE_UNAVAILABLE: i32 = -32010;
pub const ERR_POLICY_RAW_PII_FORBIDDEN: i32 = -32011;
pub const ERR_EXPORT_SIZE_EXCEEDED: i32 = -32012;
pub const ERR_AUDIT_LOG_FAILED: i32 = -32013;
pub const ERR_HUMAN_APPROVAL_REQUIRED: i32 = -32014;
pub const ERR_HTML_EXPORT_FORBIDDEN: i32 = -32015;
pub const ERR_PATH_TRAVERSAL_BLOCKED: i32 = -32016;
pub const ERR_EVIDENCE_HALLUCINATION_BLOCKED: i32 = -32017;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extent_codec_roundtrip_and_invalid_len() {
        let runs = vec![(0u64, 4096u64, 512u64), (512u64, SPARSE_EXTENT_DISK_OFFSET, 1024u64)];
        let blob = encode_extents(&runs);
        assert_eq!(blob.len(), 48);
        assert_eq!(decode_extents(&blob).unwrap(), runs);
        assert!(decode_extents(&[1, 2, 3]).is_err());
    }

    #[test]
    fn extent_map_merge_and_zero_range() {
        let mut map = ExtentMap::new(8192);
        map.push(ExtentEntry {
            logical_offset: 0,
            disk_offset: 0,
            len: 2048,
            kind: ExtentKind::Zero,
        });
        map.push(ExtentEntry {
            logical_offset: 2048,
            disk_offset: 0,
            len: 2048,
            kind: ExtentKind::Zero,
        });
        map.push(ExtentEntry {
            logical_offset: 4096,
            disk_offset: 10240,
            len: 4096,
            kind: ExtentKind::Mapped,
        });
        map.sort_and_merge();
        assert_eq!(map.entries.len(), 2);
        assert!(map.is_range_zero(0, 4096));
        assert!(!map.is_range_zero(2048, 4096));
        assert_eq!(map.allocated_bytes(), 4096);
    }

    #[test]
    fn disk_allocation_map_tracks_ranges() {
        let mut alloc = DiskAllocationMap::new(512);
        alloc.mark_byte_range(1024, 1024); // units 2 and 3
        assert!(alloc.is_unit_allocated(2));
        assert!(alloc.is_unit_allocated(3));
        assert!(!alloc.is_unit_allocated(4));
        assert!(!alloc.is_byte_range_all_unallocated(512, 1024));
        assert!(alloc.is_byte_range_all_unallocated(2048, 1024));
    }

    #[test]
    fn timezone_config_defaults_and_bias() {
        let def = TimezoneConfig::default();
        assert_eq!(def.utc_offset_seconds, 28_800);
        assert_eq!(def.label, "UTC+08:00");
        let from_bias = TimezoneConfig::from_bias_minutes(-480, "Registry");
        assert_eq!(from_bias.utc_offset_seconds, 28_800);
        assert_eq!(from_bias.label, "UTC+08:00");
    }

    #[test]
    fn legacy_structs_deserialize_with_defaults() {
        let container_json = r#"{
            "format_name":"Fixed VHD",
            "logical_size":1024,
            "e01_evf_signature":null,
            "e01_embedded_md5":null,
            "e01_md5_verified":null,
            "e01_md5_status_text":null
        }"#;
        let ci: ContainerInfo = serde_json::from_str(container_json).unwrap();
        assert_eq!(ci.logical_sector_size, 512);
        assert_eq!(ci.vhdx_log_replayed_pages, 0);
        assert_eq!(ci.vhd_checksum_valid, None);

        let bpb_json = r#"{
            "fs_kind":"FAT32",
            "dbr_sector":128,
            "bytes_per_sector":512,
            "sectors_per_cluster":1,
            "reserved_sectors":1918,
            "num_fats":2,
            "sectors_per_fat":3137,
            "root_entries":0,
            "root_cluster":2,
            "total_sectors":409600,
            "fat1_sector":2046,
            "fat2_sector":5183,
            "fdt_sector":8320,
            "data_start_sector":8320,
            "mft_start_sector":null,
            "mft_mirr_start_sector":null,
            "mft_record_size":null
        }"#;
        let bpb: BpbMetrics = serde_json::from_str(bpb_json).unwrap();
        assert_eq!(bpb.volume_start_sector, 0);
        assert_eq!(bpb.oem_or_label, "");

        let file_json = r#"{
            "id":1,"path":"/a.txt","parent_dir":"/","name":"a.txt","extension":"txt",
            "size":10,"mtime_utc":"2026-01-01","atime_utc":"2026-01-01","ctime_utc":"2026-01-01",
            "status_label":"正常","is_deleted":false,"is_hidden":false,"is_ads":false,
            "sig_mismatch":false,"sig_mismatch_detail":"","recoverability_note":"",
            "physical_location":"","header_hex_16":"","header_magic_desc":"","sha256":"",
            "strings_preview":"","hex_preview":"","has_visible_strings":false,
            "iocs":[],"exif_gps":null,"tag":"None","fs_kind":"FAT32",
            "part_start_sector":128,"mft_record_num":null,"ads_stream_name":null,
            "first_cluster":2,"first_sector":8320
        }"#;
        let entry: ForensicFileEntry = serde_json::from_str(file_json).unwrap();
        assert_eq!(entry.partition_index, 0);
        assert!(entry.extent_blob.is_empty());
        assert_eq!(entry.integrity_pct, 0);
        assert_eq!(entry.blake3, None);
    }
}
