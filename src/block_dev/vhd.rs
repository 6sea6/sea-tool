//! Fixed, Dynamic, and Differencing VHD read-only block device with BAT/bitmap caching.

use crate::types::{ContainerInfo, ExtentMap, VirtualBlockDevice};

/// Read-only VHD virtual block device (Fixed / Dynamic / Differencing parent chains).
#[derive(Debug)]
pub struct VhdBlockDevice {
    info: ContainerInfo,
    logical_size: u64,
    extents: ExtentMap,
}

impl VhdBlockDevice {
    /// Placeholder constructor stub for Wave 2 implementation.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64) -> Self {
        Self {
            info,
            logical_size,
            extents: ExtentMap::new(logical_size),
        }
    }
}

impl VirtualBlockDevice for VhdBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, String> {
        Err("VhdBlockDevice::read_at not yet implemented".to_string())
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}
