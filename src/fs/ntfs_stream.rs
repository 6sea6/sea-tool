//! Streaming 4 MiB `$MFT` parser supporting `$ATTRIBUTE_LIST` and unbounded record counts.

use crate::types::{BpbMetrics, ForensicFileEntry, VirtualBlockDevice};

/// Scans NTFS `$MFT` sequentially without the legacy 65,536-record cap.
pub fn scan_ntfs_streaming(
    _dev: &dyn VirtualBlockDevice,
    _bpb: &BpbMetrics,
    _partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    Err("ntfs_stream::scan_ntfs_streaming not yet implemented".to_string())
}
