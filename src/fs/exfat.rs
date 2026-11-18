//! Pure-Rust exFAT filesystem parser (VBR checksum, `NoFatChain`, UTC offset `0x85`).

use crate::types::{BpbMetrics, ForensicFileEntry, VirtualBlockDevice};

/// Scans an exFAT volume into forensic file entries.
pub fn scan_exfat_volume(
    _dev: &dyn VirtualBlockDevice,
    _bpb: &BpbMetrics,
    _partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    Err("exfat::scan_exfat_volume not yet implemented".to_string())
}
