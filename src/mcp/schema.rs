//! MCP tool, resource, and prompt JSON Schema definitions and budget pagination metadata.

use serde::{Deserialize, Serialize};

/// Pagination and serialization byte-budget metadata attached to MCP list responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageInfo {
    pub page_size_requested: usize,
    pub returned_count: usize,
    pub has_more: bool,
    pub next_cursor: Option<String>,
    pub truncated_by_budget: bool,
    pub bytes_returned: usize,
    pub max_bytes: usize,
    pub snapshot_epoch: u64,
}
