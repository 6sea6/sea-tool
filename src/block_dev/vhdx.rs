//! 64 TiB-capable VHDX read-only block device with in-memory log replay overlay.

use crate::types::{ContainerInfo, ExtentMap, VirtualBlockDevice};

/// Read-only VHDX virtual block device (64-bit BAT + read-only memory log replay).
#[derive(Debug)]
pub struct VhdxBlockDevice {
    info: ContainerInfo,
    logical_size: u64,
    sector_size: u32,
    extents: ExtentMap,
}

impl VhdxBlockDevice {
    /// Placeholder constructor stub for Wave 2 implementation.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64, sector_size: u32) -> Self {
        Self {
            info,
            logical_size,
            sector_size,
            extents: ExtentMap::new(logical_size),
        }
    }
}

impl VirtualBlockDevice for VhdxBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, String> {
        Err("VhdxBlockDevice::read_at not yet implemented".to_string())
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}
