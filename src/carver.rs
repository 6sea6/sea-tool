//! Unallocated-space and slack-aware structure-length file carving engine.

use crate::types::{CarvedHit, DiskAllocationMap, VirtualBlockDevice};

/// Carves supported file signatures from unallocated blocks masked by `DiskAllocationMap`.
pub fn carve_unallocated(
    _dev: &dyn VirtualBlockDevice,
    _alloc_map: &DiskAllocationMap,
) -> Result<Vec<CarvedHit>, String> {
    Err("carver::carve_unallocated not yet implemented".to_string())
}
