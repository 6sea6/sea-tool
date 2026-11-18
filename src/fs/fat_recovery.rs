//! FAT12/16/32 cluster-ownership conflict detection and deleted-file recovery integrity model.

use crate::types::{BpbMetrics, ForensicFileEntry, TimezoneConfig, VirtualBlockDevice};

/// Scans a FAT12/16/32 volume with cluster reallocation checks and timezone adjustment.
pub fn scan_fat_with_recovery(
    _dev: &dyn VirtualBlockDevice,
    _bpb: &BpbMetrics,
    _partition_index: usize,
    _tz: &TimezoneConfig,
) -> Result<Vec<ForensicFileEntry>, String> {
    Err("fat_recovery::scan_fat_with_recovery not yet implemented".to_string())
}
