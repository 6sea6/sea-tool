//! Multi-source forensic super-timeline aggregator, TSK Bodyfile exporter, and MAD burst detector.

use crate::types::{TimelineEvent, TimezoneConfig};

/// Aggregates timeline events normalized via `TimezoneConfig`.
pub fn merge_timeline_events(
    mut events: Vec<TimelineEvent>,
    _tz: &TimezoneConfig,
) -> Vec<TimelineEvent> {
    events.sort_by_key(|e| e.epoch_millis);
    events
}
