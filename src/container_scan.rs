//! Streaming archive/document inner text scanner (`zip` + `cfb` OLE2) with zip-bomb circuit breakers.

/// Safety limits for nested container scanning to guard against zip bombs.
#[derive(Debug, Clone, Copy)]
pub struct ContainerScanLimits {
    pub max_member_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_nesting_depth: usize,
}

impl Default for ContainerScanLimits {
    fn default() -> Self {
        Self {
            max_member_bytes: 32 * 1024 * 1024,
            max_compression_ratio: 50,
            max_nesting_depth: 3,
        }
    }
}
