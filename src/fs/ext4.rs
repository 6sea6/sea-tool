//! Pure-Rust EXT4 filesystem parser (extent trees, nanosecond timestamps, directory slack).

use crate::types::{ForensicFileEntry, VirtualBlockDevice};

/// Scans an EXT4 partition starting at `part_start_sector` into forensic file entries.
pub fn scan_ext4_volume(
    _dev: &dyn VirtualBlockDevice,
    _part_start_sector: u64,
    _partition_index: usize,
) -> Result<Vec<ForensicFileEntry>, String> {
    Err("ext4::scan_ext4_volume not yet implemented".to_string())
}
