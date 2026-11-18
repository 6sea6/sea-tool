//! Pure-Rust Windows Registry Hive (`regf`) parser (`TimeZoneInformation`, `SAM`, `USBSTOR`, `UserAssist`).

use crate::types::{TimelineEvent, TimezoneConfig};

/// Parsed summary from a Windows Registry Hive file.
#[derive(Debug, Clone, Default)]
pub struct RegistryHiveSummary {
    pub detected_timezone: Option<TimezoneConfig>,
    pub timeline_events: Vec<TimelineEvent>,
}

/// Parses raw `regf` hive bytes into timezone info and timeline events.
pub fn parse_registry_hive(_bytes: &[u8], _hive_name: &str) -> Result<RegistryHiveSummary, String> {
    Err("reg_hive::parse_registry_hive not yet implemented".to_string())
}
