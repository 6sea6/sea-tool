//! Deep NTFS artifact parsers: `$UsnJrnl:$J`, `$LogFile`, `$I30` slack, `$Recycle.Bin`, and timestomp checks.

use crate::types::{BpbMetrics, TimelineEvent, VirtualBlockDevice};

/// Summary of deep NTFS metadata artifacts recovered from a volume.
#[derive(Debug, Clone, Default)]
pub struct NtfsDeepReport {
    pub i30_slack_names: Vec<String>,
    pub timeline_events: Vec<TimelineEvent>,
    pub timestomp_findings: Vec<(u64, String)>,
}

/// Inspects deep NTFS metadata structures (`$UsnJrnl`, `$LogFile`, `$I30`, `$Recycle.Bin`).
pub fn analyze_ntfs_deep(
    _dev: &dyn VirtualBlockDevice,
    _bpb: &BpbMetrics,
) -> Result<NtfsDeepReport, String> {
    Err("ntfs_deep::analyze_ntfs_deep not yet implemented".to_string())
}
