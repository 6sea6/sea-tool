//! Single-pass streaming pipeline (`RingPrefetcher`, `HashActor`, `OverlapScanner`, `SingleWriter`).

/// Configuration parameters for the bounded single-pass streaming pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Chunk size per streaming frame (default 4 MiB).
    pub chunk_bytes: usize,
    /// Overlap window prepended to contiguous frames (default 64 KiB).
    pub overlap_bytes: usize,
    /// Boundary safety margin `delta` for exact deduplication (default 1 KiB).
    pub boundary_margin_bytes: usize,
    /// Bounded ring queue slot count (default 16).
    pub ring_slots: usize,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            chunk_bytes: 4 * 1024 * 1024,
            overlap_bytes: 64 * 1024,
            boundary_margin_bytes: 1024,
            ring_slots: 16,
        }
    }
}
