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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub format_name: String,
    pub logical_size: u64,
    pub e01_evf_signature: Option<String>,
    pub e01_embedded_md5: Option<String>,
    pub e01_md5_verified: Option<bool>,
    pub e01_md5_status_text: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
