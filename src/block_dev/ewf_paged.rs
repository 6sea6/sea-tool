//! Segmented E01/Ex01 read-only block device with bounded handle pool and paged chunk tables.

use crate::types::{ContainerInfo, ExtentMap, VirtualBlockDevice};

/// Read-only EWF (.E01/.Ex01) paged virtual block device (`max_fd <= 64`, sharded LRU cache).
#[derive(Debug)]
pub struct EwfPagedDevice {
    info: ContainerInfo,
    logical_size: u64,
    extents: ExtentMap,
}

impl EwfPagedDevice {
    /// Placeholder constructor stub for Wave 2 implementation.
    pub fn unimplemented_stub(info: ContainerInfo, logical_size: u64) -> Self {
        Self {
            info,
            logical_size,
            extents: ExtentMap::new(logical_size),
        }
    }
}

impl VirtualBlockDevice for EwfPagedDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, String> {
        Err("EwfPagedDevice::read_at not yet implemented".to_string())
    }

    fn extent_map(&self) -> Option<&ExtentMap> {
        Some(&self.extents)
    }
}
