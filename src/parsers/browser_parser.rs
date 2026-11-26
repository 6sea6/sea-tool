//! Pure-Rust forensic parser for Chromium (`Chrome`/`Edge`/`Brave`) `History` & `Bookmarks`
//! and Firefox / Tor Browser `places.sqlite`.

use crate::parsers::filetime_to_utc;
use crate::types::{HostArtifactRecord, TimelineEvent, TimelineSource};
use chrono::DateTime;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::collections::HashSet;
use std::io::Write;
use tempfile::NamedTempFile;

const UNIX_MIN_PLAUSIBLE_MS: i64 = 946_684_800_000; // 2000-01-01T00:00:00Z
const UNIX_MAX_PLAUSIBLE_MS: i64 = 4_102_444_800_000; // 2100-01-01T00:00:00Z
const MAX_URLS_PER_DB: usize = 200;
const MAX_DOWNLOADS_PER_DB: usize = 100;
const MAX_BOOKMARKS_PER_FILE: usize = 300;

#[derive(Debug, Clone, Default)]
pub struct BrowserParseOutput {
    pub artifacts: Vec<HostArtifactRecord>,
    pub timeline_events: Vec<TimelineEvent>,
}

/// Converts WebKit microseconds since 1601-01-01 to `("YYYY-MM-DD HH:MM:SS", epoch_millis)`.
pub(crate) fn webkit_us_to_utc(us: i64) -> Option<(String, i64)> {
    if us <= 0 {
        return None;
    }
    let ticks_100ns = (us as u64).checked_mul(10)?;
    filetime_to_utc(ticks_100ns)
}

/// Converts Unix microseconds since 1970-01-01 (Firefox `places.sqlite`) to UTC.
pub(crate) fn unix_us_to_utc(us: i64) -> Option<(String, i64)> {
    if us <= 0 {
        return None;
    }
    let ms = us / 1000;
    if !(UNIX_MIN_PLAUSIBLE_MS..=UNIX_MAX_PLAUSIBLE_MS).contains(&ms) {
        return None;
    }
    let dt = DateTime::from_timestamp_millis(ms)?;
    Some((dt.format("%Y-%m-%d %H:%M:%S").to_string(), ms))
}

fn open_readonly_sqlite_bytes(bytes: &[u8]) -> Option<(NamedTempFile, Connection)> {
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let mut tmp = NamedTempFile::new().ok()?;
    tmp.write_all(bytes).ok()?;
    tmp.flush().ok()?;
    let conn = Connection::open_with_flags(
        tmp.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    Some((tmp, conn))
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut cols = HashSet::new();
    let sql = format!("PRAGMA table_info({table})");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return cols;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return cols;
    };
    for col in rows.flatten() {
        cols.insert(col.to_ascii_lowercase());
    }
    cols
}

fn sanitize_inline(s: &str, max_chars: usize) -> String {
    let single: String = s
        .chars()
        .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
        .collect();
    let trimmed = single.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let trunc: String = trimmed.chars().take(max_chars).collect();
        format!("{trunc}...")
    }
}

fn browser_label_from_path(source_path: &str) -> &'static str {
    let lower = source_path.to_ascii_lowercase();
    if lower.contains("/edge/") {
        "Edge"
    } else if lower.contains("/brave") {
        "Brave"
    } else if lower.contains("/chrome") || lower.contains("/chromium") {
        "Chrome"
    } else if lower.contains("/tor") {
        "TorBrowser"
    } else if lower.contains("/firefox") || lower.contains("/mozilla") {
        "Firefox"
    } else {
        "Browser"
    }
}

/// Parses Chromium `History` or Firefox `places.sqlite` from raw file bytes.
pub fn parse_browser_history_sqlite(
    bytes: &[u8],
    source_path: &str,
    file_id: Option<usize>,
    partition_index: Option<usize>,
) -> BrowserParseOutput {
    let mut out = BrowserParseOutput::default();
    let Some((_tmp, conn)) = open_readonly_sqlite_bytes(bytes) else {
        return out;
    };
    let browser = browser_label_from_path(source_path);
    let url_cols = table_columns(&conn, "urls");
    if url_cols.contains("url") {
        let title_expr = if url_cols.contains("title") {
            "COALESCE(title, '')"
        } else {
            "''"
        };
        let visits_expr = if url_cols.contains("visit_count") {
            "COALESCE(visit_count, 0)"
        } else {
            "0"
        };
        let time_expr = if url_cols.contains("last_visit_time") {
            "COALESCE(last_visit_time, 0)"
        } else {
            "0"
        };
        let sql = format!(
            "SELECT url, {title_expr}, {visits_expr}, {time_expr}
             FROM urls WHERE COALESCE(url, '') != ''
             ORDER BY {time_expr} DESC LIMIT {MAX_URLS_PER_DB}"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            }) {
                for row in rows.flatten() {
                    let (url, title, visits, last_visit_us) = row;
                    let ts = webkit_us_to_utc(last_visit_us);
                    let clean_url = sanitize_inline(&url, 220);
                    let clean_title = sanitize_inline(&title, 120);
                    let ts_str = ts.as_ref().map(|(s, _)| s.clone());
                    out.artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "BrowserHistory".to_string(),
                        subject: format!("[{browser}] {clean_url}"),
                        detail: format!("visits={visits} title={clean_title}"),
                        timestamp_utc: ts_str,
                        source_path: source_path.to_string(),
                        file_id,
                    });
                    if let Some((utc, ms)) = ts {
                        out.timeline_events.push(TimelineEvent {
                            id: 0,
                            source_id: String::new(),
                            timestamp_utc: utc,
                            epoch_millis: ms,
                            source: TimelineSource::BrowserHistory,
                            macb_flags: "E".to_string(),
                            file_id,
                            partition_index,
                            path_or_subject: clean_url,
                            event_type: "BROWSER_VISIT".to_string(),
                            detail: format!("{browser} title=\"{clean_title}\" visits={visits} src={source_path}"),
                            physical_location: source_path.to_string(),
                            is_timestomp_suspect: false,
                        });
                    }
                }
            }
        }
    }

    let dl_cols = table_columns(&conn, "downloads");
    if !dl_cols.is_empty() {
        let target_expr = if dl_cols.contains("target_path") {
            "COALESCE(target_path, '')"
        } else if dl_cols.contains("current_path") {
            "COALESCE(current_path, '')"
        } else if dl_cols.contains("full_path") {
            "COALESCE(full_path, '')"
        } else {
            "''"
        };
        let tab_expr = if dl_cols.contains("tab_url") {
            "COALESCE(tab_url, '')"
        } else if dl_cols.contains("url") {
            "COALESCE(url, '')"
        } else {
            "''"
        };
        let bytes_expr = if dl_cols.contains("total_bytes") {
            "COALESCE(total_bytes, 0)"
        } else {
            "0"
        };
        let time_expr = if dl_cols.contains("start_time") {
            "COALESCE(start_time, 0)"
        } else {
            "0"
        };
        let sql = format!(
            "SELECT {target_expr}, {tab_expr}, {bytes_expr}, {time_expr}
             FROM downloads ORDER BY {time_expr} DESC LIMIT {MAX_DOWNLOADS_PER_DB}"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            }) {
                for row in rows.flatten() {
                    let (target_path, tab_url, total_bytes, start_us) = row;
                    if target_path.trim().is_empty() && tab_url.trim().is_empty() {
                        continue;
                    }
                    let ts = webkit_us_to_utc(start_us);
                    let clean_target = sanitize_inline(&target_path, 180);
                    let clean_url = sanitize_inline(&tab_url, 180);
                    out.artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "BrowserDownload".to_string(),
                        subject: format!("[{browser}] {clean_target}"),
                        detail: format!("size={total_bytes}B tab_url={clean_url}"),
                        timestamp_utc: ts.as_ref().map(|(s, _)| s.clone()),
                        source_path: source_path.to_string(),
                        file_id,
                    });
                    if let Some((utc, ms)) = ts {
                        out.timeline_events.push(TimelineEvent {
                            id: 0,
                            source_id: String::new(),
                            timestamp_utc: utc,
                            epoch_millis: ms,
                            source: TimelineSource::BrowserHistory,
                            macb_flags: "E".to_string(),
                            file_id,
                            partition_index,
                            path_or_subject: if clean_target.is_empty() { clean_url.clone() } else { clean_target },
                            event_type: "BROWSER_DOWNLOAD".to_string(),
                            detail: format!("{browser} size={total_bytes}B url={clean_url} src={source_path}"),
                            physical_location: source_path.to_string(),
                            is_timestomp_suspect: false,
                        });
                    }
                }
            }
        }
    }

    let moz_cols = table_columns(&conn, "moz_places");
    if moz_cols.contains("url") {
        let title_expr = if moz_cols.contains("title") {
            "COALESCE(title, '')"
        } else {
            "''"
        };
        let visits_expr = if moz_cols.contains("visit_count") {
            "COALESCE(visit_count, 0)"
        } else {
            "0"
        };
        let time_expr = if moz_cols.contains("last_visit_date") {
            "COALESCE(last_visit_date, 0)"
        } else {
            "0"
        };
        let sql = format!(
            "SELECT url, {title_expr}, {visits_expr}, {time_expr}
             FROM moz_places WHERE COALESCE(url, '') != ''
             ORDER BY {time_expr} DESC LIMIT {MAX_URLS_PER_DB}"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            }) {
                for row in rows.flatten() {
                    let (url, title, visits, last_visit_us) = row;
                    let ts = unix_us_to_utc(last_visit_us);
                    let clean_url = sanitize_inline(&url, 220);
                    let clean_title = sanitize_inline(&title, 120);
                    out.artifacts.push(HostArtifactRecord {
                        id: 0,
                        source_id: String::new(),
                        os_family: "windows".to_string(),
                        category: "BrowserHistory".to_string(),
                        subject: format!("[{browser}] {clean_url}"),
                        detail: format!("visits={visits} title={clean_title}"),
                        timestamp_utc: ts.as_ref().map(|(s, _)| s.clone()),
                        source_path: source_path.to_string(),
                        file_id,
                    });
                    if let Some((utc, ms)) = ts {
                        out.timeline_events.push(TimelineEvent {
                            id: 0,
                            source_id: String::new(),
                            timestamp_utc: utc,
                            epoch_millis: ms,
                            source: TimelineSource::BrowserHistory,
                            macb_flags: "E".to_string(),
                            file_id,
                            partition_index,
                            path_or_subject: clean_url,
                            event_type: "BROWSER_VISIT".to_string(),
                            detail: format!("{browser} title=\"{clean_title}\" visits={visits} src={source_path}"),
                            physical_location: source_path.to_string(),
                            is_timestomp_suspect: false,
                        });
                    }
                }
            }
        }
    }

    out
}

fn collect_bookmark_nodes(
    node: &Value,
    browser: &str,
    source_path: &str,
    file_id: Option<usize>,
    partition_index: Option<usize>,
    out: &mut BrowserParseOutput,
) {
    if out.artifacts.len() >= MAX_BOOKMARKS_PER_FILE {
        return;
    }
    let Some(obj) = node.as_object() else {
        return;
    };
    if let Some(url) = obj.get("url").and_then(Value::as_str).filter(|u| !u.trim().is_empty()) {
        let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
        let date_added = obj
            .get("date_added")
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
            .unwrap_or(0);
        let ts = webkit_us_to_utc(date_added);
        let clean_url = sanitize_inline(url, 220);
        let clean_name = sanitize_inline(name, 120);
        out.artifacts.push(HostArtifactRecord {
            id: 0,
            source_id: String::new(),
            os_family: "windows".to_string(),
            category: "BrowserBookmark".to_string(),
            subject: format!("[{browser}] {clean_url}"),
            detail: format!("name={clean_name}"),
            timestamp_utc: ts.as_ref().map(|(s, _)| s.clone()),
            source_path: source_path.to_string(),
            file_id,
        });
        if let Some((utc, ms)) = ts {
            out.timeline_events.push(TimelineEvent {
                id: 0,
                source_id: String::new(),
                timestamp_utc: utc,
                epoch_millis: ms,
                source: TimelineSource::BrowserHistory,
                macb_flags: "E".to_string(),
                file_id,
                partition_index,
                path_or_subject: clean_url,
                event_type: "BROWSER_BOOKMARK".to_string(),
                detail: format!("{browser} bookmark=\"{clean_name}\" src={source_path}"),
                physical_location: source_path.to_string(),
                is_timestomp_suspect: false,
            });
        }
    }
    if let Some(children) = obj.get("children").and_then(Value::as_array) {
        for child in children {
            collect_bookmark_nodes(child, browser, source_path, file_id, partition_index, out);
        }
    }
}

/// Parses Chromium `Bookmarks` JSON file bytes.
pub fn parse_chromium_bookmarks(
    bytes: &[u8],
    source_path: &str,
    file_id: Option<usize>,
    partition_index: Option<usize>,
) -> BrowserParseOutput {
    let mut out = BrowserParseOutput::default();
    let Ok(root_val) = serde_json::from_slice::<Value>(bytes) else {
        return out;
    };
    let browser = browser_label_from_path(source_path);
    if let Some(roots) = root_val.get("roots").and_then(Value::as_object) {
        for (_folder, val) in roots {
            collect_bookmark_nodes(val, browser, source_path, file_id, partition_index, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chromium_history_downloads_and_bookmarks_json() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
                 CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, total_bytes INTEGER, start_time INTEGER);
                 INSERT INTO urls VALUES (1, 'https://example.org/payload', 'Payload Portal', 3, 13350000000000000);
                 INSERT INTO downloads VALUES (1, 'C:\\Users\\Alice\\Downloads\\sdelete.zip', 'https://example.org/dl', 65536, 13350001200000000);",
            )
            .unwrap();
        }
        let db_bytes = std::fs::read(tmp.path()).unwrap();
        let src = "/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History";
        let res = parse_browser_history_sqlite(&db_bytes, src, Some(42), Some(2));
        assert!(res
            .artifacts
            .iter()
            .any(|a| a.category == "BrowserHistory" && a.subject.contains("example.org/payload")));
        assert!(res
            .artifacts
            .iter()
            .any(|a| a.category == "BrowserDownload" && a.subject.contains("sdelete.zip")));
        assert_eq!(res.timeline_events.len(), 2);
        assert!(res
            .timeline_events
            .iter()
            .all(|ev| ev.source == TimelineSource::BrowserHistory));

        let bm_json = br#"{
          "roots": {
            "bookmark_bar": {
              "children": [
                { "date_added": "13350002400000000", "name": "Secret Drop", "type": "url", "url": "https://onion.invalid/drop" }
              ],
              "type": "folder"
            }
          }
        }"#;
        let bm_res = parse_chromium_bookmarks(
            bm_json,
            "/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/Bookmarks",
            Some(43),
            Some(2),
        );
        assert_eq!(bm_res.artifacts.len(), 1);
        assert_eq!(bm_res.artifacts[0].category, "BrowserBookmark");
        assert!(bm_res.artifacts[0].subject.contains("onion.invalid/drop"));
        assert_eq!(bm_res.timeline_events.len(), 1);
    }

    #[test]
    fn parses_firefox_places_sqlite() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
                 INSERT INTO moz_places VALUES (1, 'https://torproject.org', 'Tor Project', 2, 1704067200000000);",
            )
            .unwrap();
        }
        let db_bytes = std::fs::read(tmp.path()).unwrap();
        let res = parse_browser_history_sqlite(
            &db_bytes,
            "/Users/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default/places.sqlite",
            Some(7),
            Some(1),
        );
        assert_eq!(res.artifacts.len(), 1);
        assert_eq!(res.artifacts[0].timestamp_utc.as_deref(), Some("2024-01-01 00:00:00"));
        assert_eq!(res.timeline_events[0].source, TimelineSource::BrowserHistory);
    }
}
