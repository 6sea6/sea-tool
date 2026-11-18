//! Byte/sector-anchored evidence bookmarks and causal graph persistence (`EvidenceEdge`).

use crate::types::{EvidenceBookmark, EvidenceEdge};

/// In-memory view of anchored bookmarks and causal edges for a case.
#[derive(Debug, Clone, Default)]
pub struct EvidenceGraph {
    pub bookmarks: Vec<EvidenceBookmark>,
    pub edges: Vec<EvidenceEdge>,
}
