//! Pure-Rust Linux host, user, CUPS print, USB syslog, auth, and shell history artifact parser.

use crate::fs_scanner::read_entry_bytes_via_device_with_bitlocker;
use crate::types::{
    ForensicFileEntry, HostArtifactRecord, TimelineEvent, TimelineSource, TimezoneConfig,
    VirtualBlockDevice,
};
use chrono::{DateTime, Datelike, NaiveDateTime, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxArtifactKind {
    Hostname,
    OsRelease,
    Timezone,
    Passwd,
    CupsPageLog,
    Syslog,
    AuthLog,
    ShellHistory,
}

fn classify_linux_artifact_path(norm_path: &str) -> Option<LinuxArtifactKind> {
    let fname = norm_path.rsplit('/').next().unwrap_or("");
    if norm_path == "/etc/hostname" || norm_path.ends_with("/etc/hostname") {
        Some(LinuxArtifactKind::Hostname)
    } else if norm_path == "/etc/os-release" || norm_path.ends_with("/etc/os-release") {
        Some(LinuxArtifactKind::OsRelease)
    } else if norm_path == "/etc/timezone" || norm_path.ends_with("/etc/timezone") {
        Some(LinuxArtifactKind::Timezone)
    } else if norm_path == "/etc/passwd" || norm_path.ends_with("/etc/passwd") {
        Some(LinuxArtifactKind::Passwd)
    } else if !norm_path.ends_with(".gz")
        && !norm_path.ends_with(".xz")
        && !norm_path.ends_with(".bz2")
        && (norm_path == "/var/log/cups/page_log"
            || norm_path.ends_with("/var/log/cups/page_log")
            || (norm_path.contains("/var/log/cups/") && fname.starts_with("page_log")))
    {
        Some(LinuxArtifactKind::CupsPageLog)
    } else if matches!(
        norm_path,
        "/var/log/syslog"
            | "/var/log/syslog.1"
            | "/var/log/kern.log"
            | "/var/log/kern.log.1"
            | "/var/log/messages"
            | "/var/log/messages.1"
    ) || norm_path.ends_with("/var/log/syslog")
        || norm_path.ends_with("/var/log/syslog.1")
        || norm_path.ends_with("/var/log/kern.log")
        || norm_path.ends_with("/var/log/kern.log.1")
        || norm_path.ends_with("/var/log/messages")
        || norm_path.ends_with("/var/log/messages.1")
    {
        Some(LinuxArtifactKind::Syslog)
    } else if norm_path.ends_with("/var/log/auth.log")
        || norm_path.ends_with("/var/log/auth.log.1")
        || norm_path.ends_with("/var/log/secure")
        || norm_path.ends_with("/var/log/secure.1")
    {
        Some(LinuxArtifactKind::AuthLog)
    } else if norm_path.ends_with("/.bash_history") || norm_path.ends_with("/.zsh_history") {
        Some(LinuxArtifactKind::ShellHistory)
    } else {
        None
    }
}

fn iana_timezone_offset_seconds(tz_name: &str) -> Option<i32> {
    match tz_name.trim() {
        "Asia/Shanghai"
        | "Asia/Chongqing"
        | "Asia/Harbin"
        | "Asia/Urumqi"
        | "Asia/Hong_Kong"
        | "Asia/Taipei"
        | "Asia/Macau"
        | "Asia/Singapore"
        | "PRC"
        | "ROC" => Some(8 * 3600),
        "Asia/Tokyo" | "Asia/Seoul" => Some(9 * 3600),
        "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Europe/London" => Some(0),
        "Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Rome"
        | "Europe/Madrid" => Some(3600),
        "Europe/Moscow" => Some(3 * 3600),
        "America/New_York" | "US/Eastern" => Some(-5 * 3600),
        "America/Chicago" | "US/Central" => Some(-6 * 3600),
        "America/Denver" | "US/Mountain" => Some(-7 * 3600),
        "America/Los_Angeles" | "US/Pacific" => Some(-8 * 3600),
        "Australia/Sydney" => Some(10 * 3600),
        _ => None,
    }
}

fn fallback_year_from_mtime(mtime_utc: &str) -> i32 {
    if mtime_utc.len() >= 4 {
        if let Ok(y) = mtime_utc[..4].parse::<i32>() {
            if (1990..=2100).contains(&y) {
                return y;
            }
        }
    }
    Utc::now().year()
}

fn parse_syslog_line_timestamp(line: &str, fallback_year: i32) -> Option<(String, i64, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    // 1. ISO-8601 / RFC3339 prefix: "2024-05-12T14:23:01.123456+08:00 ..."
    if let Some((first_tok, rest)) = trimmed.split_once(char::is_whitespace) {
        if first_tok.len() >= 19 && first_tok.as_bytes()[4] == b'-' {
            if let Ok(dt) = DateTime::parse_from_rfc3339(first_tok) {
                let utc = dt.with_timezone(&Utc);
                return Some((
                    utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                    utc.timestamp_millis(),
                    rest.trim_start(),
                ));
            }
            for fmt in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%dT%H:%M:%S%z"] {
                if let Ok(dt) = DateTime::parse_from_str(first_tok, fmt) {
                    let utc = dt.with_timezone(&Utc);
                    return Some((
                        utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                        utc.timestamp_millis(),
                        rest.trim_start(),
                    ));
                }
            }
            if let Ok(ndt) = NaiveDateTime::parse_from_str(first_tok, "%Y-%m-%dT%H:%M:%S%.f")
                .or_else(|_| NaiveDateTime::parse_from_str(first_tok, "%Y-%m-%dT%H:%M:%S"))
            {
                let utc = ndt.and_utc();
                return Some((
                    utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                    utc.timestamp_millis(),
                    rest.trim_start(),
                ));
            }
        }
    }

    // 2. Classic BSD syslog prefix: "Mmm DD HH:MM:SS ..." (15+ chars)
    if trimmed.len() >= 16 {
        let month_s = &trimmed[0..3];
        let rest_after_mon = trimmed[3..].trim_start();
        let mut parts = rest_after_mon.splitn(3, char::is_whitespace);
        if let (Some(day_s), Some(hms_s), Some(msg)) = (parts.next(), parts.next(), parts.next()) {
            let candidate = format!("{fallback_year} {month_s} {day_s} {hms_s}");
            if let Ok(ndt) = NaiveDateTime::parse_from_str(&candidate, "%Y %b %d %H:%M:%S") {
                let utc = ndt.and_utc();
                return Some((
                    utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                    utc.timestamp_millis(),
                    msg.trim_start(),
                ));
            }
        }
    }

    None
}

fn parse_cups_timestamp(inner: &str) -> Option<(String, i64)> {
    let clean = inner.trim();
    for fmt in ["%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S%z"] {
        if let Ok(dt) = DateTime::parse_from_str(clean, fmt) {
            let utc = dt.with_timezone(&Utc);
            return Some((
                utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                utc.timestamp_millis(),
            ));
        }
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(clean, "%d/%b/%Y:%H:%M:%S") {
        let utc = ndt.and_utc();
        return Some((
            utc.format("%Y-%m-%d %H:%M:%S").to_string(),
            utc.timestamp_millis(),
        ));
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_linux_artifact_bytes(
    kind: LinuxArtifactKind,
    bytes: &[u8],
    source_path: &str,
    physical_location: &str,
    fallback_year: i32,
    file_id: usize,
    partition_index: usize,
    detected_tz: &mut Option<TimezoneConfig>,
    events: &mut Vec<TimelineEvent>,
    artifacts: &mut Vec<HostArtifactRecord>,
) {
    let text = String::from_utf8_lossy(bytes);
    match kind {
        LinuxArtifactKind::Hostname => {
            if let Some(host) = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
            {
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "LinuxHost".to_string(),
                    subject: "hostname".to_string(),
                    detail: host.to_string(),
                    timestamp_utc: None,
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
            }
        }
        LinuxArtifactKind::OsRelease => {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim();
                    if matches!(
                        key,
                        "PRETTY_NAME" | "NAME" | "VERSION_ID" | "ID" | "VERSION_CODENAME"
                    ) {
                        let val = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                        if !val.is_empty() {
                            artifacts.push(HostArtifactRecord {
                                id: 0,
                                source_id: String::new(),
                                os_family: "linux".to_string(),
                                category: "LinuxHost".to_string(),
                                subject: key.to_string(),
                                detail: val,
                                timestamp_utc: None,
                                source_path: source_path.to_string(),
                                file_id: Some(file_id),
                            });
                        }
                    }
                }
            }
        }
        LinuxArtifactKind::Timezone => {
            if let Some(tz_name) = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
            {
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "LinuxHost".to_string(),
                    subject: "timezone".to_string(),
                    detail: tz_name.to_string(),
                    timestamp_utc: None,
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
                if let Some(off) = iana_timezone_offset_seconds(tz_name) {
                    if detected_tz.is_none() {
                        *detected_tz = Some(TimezoneConfig::from_offset_seconds(
                            off,
                            format!("Linux /etc/timezone ({tz_name})"),
                        ));
                    }
                }
            }
        }
        LinuxArtifactKind::Passwd => {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let cols: Vec<&str> = line.split(':').collect();
                if cols.len() < 7 {
                    continue;
                }
                let Ok(uid) = cols[2].parse::<u32>() else {
                    continue;
                };
                let shell = cols[6].trim();
                let interactive_shell = shell.ends_with("bash")
                    || shell.ends_with("/sh")
                    || shell.ends_with("zsh")
                    || shell.ends_with("fish");
                if uid == 0 || (1000..65534).contains(&uid) || interactive_shell {
                    artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "linux".to_string(),
                        category: "LinuxUser".to_string(),
                        subject: cols[0].to_string(),
                        detail: format!("uid={uid} gid={} home={} shell={shell}", cols[3], cols[5]),
                        timestamp_utc: None,
                        source_path: source_path.to_string(),
                        file_id: Some(file_id),
                    });
                }
            }
        }
        LinuxArtifactKind::CupsPageLog => {
            let mut count = 0usize;
            for line in text.lines() {
                if count >= 500 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let (Some(open_idx), Some(close_idx)) = (trimmed.find('['), trimmed.find(']')) else {
                    continue;
                };
                if close_idx <= open_idx {
                    continue;
                }
                let prefix = trimmed[..open_idx].trim();
                let ts_inner = &trimmed[open_idx + 1..close_idx];
                let suffix = trimmed[close_idx + 1..].trim();
                let mut pre_toks = prefix.split_whitespace();
                let (Some(printer), Some(user), Some(job_id)) =
                    (pre_toks.next(), pre_toks.next(), pre_toks.next())
                else {
                    continue;
                };
                let Some((utc_str, epoch_ms)) = parse_cups_timestamp(ts_inner) else {
                    continue;
                };
                count += 1;
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "CupsPrint".to_string(),
                    subject: format!("{printer}#{job_id}"),
                    detail: format!("user={user} {suffix}"),
                    timestamp_utc: Some(utc_str.clone()),
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
                events.push(TimelineEvent {
                    id: 0,
                    source_id: String::new(),
                    timestamp_utc: utc_str,
                    epoch_millis: epoch_ms,
                    source: TimelineSource::LinuxLog,
                    event_type: "CUPS Print".to_string(),
                    macb_flags: "LOG".to_string(),
                    path_or_subject: format!("CUPS {printer} ({user})"),
                    detail: format!("job={job_id} {suffix}"),
                    physical_location: physical_location.to_string(),
                    file_id: Some(file_id),
                    partition_index: Some(partition_index),
                    is_timestomp_suspect: false,
                });
            }
        }
        LinuxArtifactKind::Syslog => {
            let mut count = 0usize;
            for line in text.lines() {
                if count >= 500 {
                    break;
                }
                let is_usb_line = (line.contains("usb") || line.contains("USB"))
                    && (line.contains("Product:")
                        || line.contains("Manufacturer:")
                        || line.contains("SerialNumber:")
                        || line.contains("idVendor=")
                        || line.contains("idProduct=")
                        || line.contains("New USB device found")
                        || line.contains("New USB device strings:")
                        || line.contains("Attached SCSI removable disk")
                        || line.contains("USB Mass Storage"));
                if !is_usb_line {
                    continue;
                }
                let parsed_ts = parse_syslog_line_timestamp(line, fallback_year);
                let (utc_opt, ms_opt, msg) = match parsed_ts {
                    Some((u, m, rest)) => (Some(u), Some(m), rest),
                    None => (None, None, line.trim()),
                };
                count += 1;
                let msg_cap: String = msg.chars().take(400).collect();
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "LinuxUsb".to_string(),
                    subject: "usb-event".to_string(),
                    detail: msg_cap.clone(),
                    timestamp_utc: utc_opt.clone(),
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
                if let (Some(u), Some(ms)) = (utc_opt, ms_opt) {
                    events.push(TimelineEvent {
                        id: 0,
                        source_id: String::new(),
                        timestamp_utc: u,
                        epoch_millis: ms,
                        source: TimelineSource::LinuxLog,
                        event_type: "USB Device".to_string(),
                        macb_flags: "LOG".to_string(),
                        path_or_subject: source_path.to_string(),
                        detail: msg_cap,
                        physical_location: physical_location.to_string(),
                        file_id: Some(file_id),
                        partition_index: Some(partition_index),
                        is_timestomp_suspect: false,
                    });
                }
            }
        }
        LinuxArtifactKind::AuthLog => {
            let mut count = 0usize;
            for line in text.lines() {
                if count >= 500 {
                    break;
                }
                let is_auth = line.contains("Accepted password")
                    || line.contains("Accepted publickey")
                    || line.contains("Failed password")
                    || line.contains("sudo:")
                    || line.contains("session opened for user")
                    || line.contains("useradd[")
                    || line.contains("usermod[");
                if !is_auth {
                    continue;
                }
                let parsed_ts = parse_syslog_line_timestamp(line, fallback_year);
                let (utc_opt, ms_opt, msg) = match parsed_ts {
                    Some((u, m, rest)) => (Some(u), Some(m), rest),
                    None => (None, None, line.trim()),
                };
                count += 1;
                let msg_cap: String = msg.chars().take(400).collect();
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "LinuxAuth".to_string(),
                    subject: "auth-event".to_string(),
                    detail: msg_cap.clone(),
                    timestamp_utc: utc_opt.clone(),
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
                if let (Some(u), Some(ms)) = (utc_opt, ms_opt) {
                    events.push(TimelineEvent {
                        id: 0,
                        source_id: String::new(),
                        timestamp_utc: u,
                        epoch_millis: ms,
                        source: TimelineSource::LinuxLog,
                        event_type: "Auth/Sudo".to_string(),
                        macb_flags: "LOG".to_string(),
                        path_or_subject: source_path.to_string(),
                        detail: msg_cap,
                        physical_location: physical_location.to_string(),
                        file_id: Some(file_id),
                        partition_index: Some(partition_index),
                        is_timestomp_suspect: false,
                    });
                }
            }
        }
        LinuxArtifactKind::ShellHistory => {
            let user_hint = source_path
                .replace('\\', "/")
                .split('/')
                .rev()
                .nth(1)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            let non_empty: Vec<(usize, &str)> = text
                .lines()
                .enumerate()
                .map(|(i, l)| (i + 1, l.trim()))
                .filter(|(_, l)| !l.is_empty())
                .collect();
            let start_idx = non_empty.len().saturating_sub(200);
            for (line_no, raw_cmd) in non_empty.into_iter().skip(start_idx) {
                let (cmd, ts_opt, ms_opt) = if let Some(after_colon) = raw_cmd.strip_prefix(": ") {
                    if let Some((meta_part, cmd_part)) = after_colon.split_once(';') {
                        let epoch_secs = meta_part
                            .split(':')
                            .next()
                            .and_then(|s| s.trim().parse::<i64>().ok());
                        if let Some(secs) =
                            epoch_secs.and_then(|s| DateTime::<Utc>::from_timestamp(s, 0))
                        {
                            (
                                cmd_part.trim(),
                                Some(secs.format("%Y-%m-%d %H:%M:%S").to_string()),
                                Some(secs.timestamp_millis()),
                            )
                        } else {
                            (raw_cmd, None, None)
                        }
                    } else {
                        (raw_cmd, None, None)
                    }
                } else {
                    (raw_cmd, None, None)
                };
                if cmd.is_empty() {
                    continue;
                }
                let cmd_cap: String = cmd.chars().take(400).collect();
                artifacts.push(HostArtifactRecord {
                    id: 0,
                    source_id: String::new(),
                    os_family: "linux".to_string(),
                    category: "ShellHistory".to_string(),
                    subject: format!("{user_hint}#{line_no}"),
                    detail: cmd_cap.clone(),
                    timestamp_utc: ts_opt.clone(),
                    source_path: source_path.to_string(),
                    file_id: Some(file_id),
                });
                if let (Some(u), Some(ms)) = (ts_opt, ms_opt) {
                    events.push(TimelineEvent {
                        id: 0,
                        source_id: String::new(),
                        timestamp_utc: u,
                        epoch_millis: ms,
                        source: TimelineSource::LinuxLog,
                        event_type: "Shell Command".to_string(),
                        macb_flags: "CMD".to_string(),
                        path_or_subject: format!("{user_hint} ({source_path})"),
                        detail: cmd_cap,
                        physical_location: physical_location.to_string(),
                        file_id: Some(file_id),
                        partition_index: Some(partition_index),
                        is_timestomp_suspect: false,
                    });
                }
            }
        }
    }
}

/// Inspects Linux host, user, CUPS print log, USB syslog, auth log, and shell history artifacts.
/// Returns `(detected_timezone, linux_timeline_events, host_artifacts)`.
pub fn inspect_linux_artifacts(
    dev: &dyn VirtualBlockDevice,
    files: &[ForensicFileEntry],
) -> (
    Option<TimezoneConfig>,
    Vec<TimelineEvent>,
    Vec<HostArtifactRecord>,
) {
    inspect_linux_artifacts_with_bitlocker(dev, &[], files)
}

/// BitLocker-aware variant of [`inspect_linux_artifacts`].
pub fn inspect_linux_artifacts_with_bitlocker(
    dev: &dyn VirtualBlockDevice,
    bl_devs: &[(u64, std::sync::Arc<dyn VirtualBlockDevice>)],
    files: &[ForensicFileEntry],
) -> (
    Option<TimezoneConfig>,
    Vec<TimelineEvent>,
    Vec<HostArtifactRecord>,
) {
    let mut detected_tz: Option<TimezoneConfig> = None;
    let mut events = Vec::new();
    let mut artifacts = Vec::new();

    for entry in files {
        if entry.size == 0
            || entry.status_label.contains("目录")
            || entry.size > 32 * 1024 * 1024
            || entry.extent_blob.is_empty()
            || entry.recoverability_state == "IndexSlack"
            || entry.recoverability_state == "Overwritten"
        {
            continue;
        }
        let norm = entry.path.replace('\\', "/").to_ascii_lowercase();
        let Some(kind) = classify_linux_artifact_path(&norm) else {
            continue;
        };
        let Ok(bytes) = read_entry_bytes_via_device_with_bitlocker(
            dev,
            bl_devs,
            entry,
            0,
            entry.size as usize,
        ) else {
            continue;
        };
        let fallback_year = fallback_year_from_mtime(&entry.mtime_utc);
        parse_linux_artifact_bytes(
            kind,
            &bytes,
            &entry.path,
            &entry.physical_location,
            fallback_year,
            entry.id,
            entry.partition_index,
            &mut detected_tz,
            &mut events,
            &mut artifacts,
        );
    }

    (detected_tz, events, artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_host_timezone_passwd_cups_syslog_auth_and_history() {
        let mut tz = None;
        let mut evs = Vec::new();
        let mut arts = Vec::new();

        parse_linux_artifact_bytes(
            LinuxArtifactKind::Hostname,
            b"ubuntu-forensic\n",
            "/etc/hostname",
            "EXT4 Inode #12",
            2024,
            1,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        parse_linux_artifact_bytes(
            LinuxArtifactKind::OsRelease,
            b"NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n",
            "/etc/os-release",
            "EXT4 Inode #13",
            2024,
            2,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        parse_linux_artifact_bytes(
            LinuxArtifactKind::Timezone,
            b"Asia/Shanghai\n",
            "/etc/timezone",
            "EXT4 Inode #14",
            2024,
            3,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert_eq!(tz.as_ref().map(|t| t.utc_offset_seconds), Some(8 * 3600));

        parse_linux_artifact_bytes(
            LinuxArtifactKind::Passwd,
            b"root:x:0:0:root:/root:/bin/bash\ncharlie:x:1000:1000:Charlie:/home/charlie:/bin/bash\nsystemd-network:x:100:102::/run/systemd:/usr/sbin/nologin\n",
            "/etc/passwd",
            "EXT4 Inode #15",
            2024,
            4,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert!(arts.iter().any(|a| a.os_family == "linux" && a.category == "LinuxUser" && a.subject == "charlie"));
        assert!(!arts.iter().any(|a| a.category == "LinuxUser" && a.subject == "systemd-network"));

        let cups = b"LaserJet_4200 charlie 17 [15/May/2024:09:30:00 +0800] 1 2 - localhost secret_plan.pdf - -\n";
        parse_linux_artifact_bytes(
            LinuxArtifactKind::CupsPageLog,
            cups,
            "/var/log/cups/page_log",
            "EXT4 Inode #16",
            2024,
            5,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert!(arts.iter().any(|a| a.category == "CupsPrint" && a.subject == "LaserJet_4200#17"));
        assert!(evs.iter().any(|e| e.source == TimelineSource::LinuxLog && e.event_type == "CUPS Print" && e.timestamp_utc == "2024-05-15 01:30:00"));

        let syslog = b"May 15 10:05:11 host kernel: [ 12.34] usb 1-1: New USB device found, idVendor=0951, idProduct=1666\nMay 15 10:05:11 host kernel: [ 12.35] usb 1-1: Product: DataTraveler 3.0\nMay 15 10:05:11 host kernel: [ 12.36] usb 1-1: SerialNumber: 0018F30C9E22\n";
        parse_linux_artifact_bytes(
            LinuxArtifactKind::Syslog,
            syslog,
            "/var/log/syslog",
            "EXT4 Inode #17",
            2024,
            6,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert_eq!(arts.iter().filter(|a| a.category == "LinuxUsb").count(), 3);
        assert!(evs.iter().any(|e| e.event_type == "USB Device" && e.detail.contains("0018F30C9E22")));

        let auth = b"2024-05-15T10:15:00+08:00 host sudo:  charlie : TTY=pts/0 ; USER=root ; COMMAND=/bin/cat /etc/shadow\n";
        parse_linux_artifact_bytes(
            LinuxArtifactKind::AuthLog,
            auth,
            "/var/log/auth.log",
            "EXT4 Inode #18",
            2024,
            7,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert!(arts.iter().any(|a| a.category == "LinuxAuth" && a.detail.contains("sudo:")));

        let zsh = b": 1715740000:0;cat ~/.charlie/key.txt\nwhoami\n";
        parse_linux_artifact_bytes(
            LinuxArtifactKind::ShellHistory,
            zsh,
            "/home/charlie/.zsh_history",
            "EXT4 Inode #19",
            2024,
            8,
            0,
            &mut tz,
            &mut evs,
            &mut arts,
        );
        assert!(arts.iter().any(|a| a.category == "ShellHistory" && a.subject == "charlie#1" && a.detail == "cat ~/.charlie/key.txt"));
        assert!(evs.iter().any(|e| e.event_type == "Shell Command" && e.detail == "cat ~/.charlie/key.txt"));
    }
}
