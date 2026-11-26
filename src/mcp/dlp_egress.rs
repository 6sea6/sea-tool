//! Four-tier Egress DLP gate controlling outbound data classification for external MCP orchestration.

use crate::audit_logger::{append_log, AuditStatus};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::OnceLock;

/// Data sensitivity tier for outbound external MCP tool orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DataClassificationTier {
    /// L0: Cryptographic digests (`SHA-256`, `MD5`, `BLAKE3`, `value_sha256`).
    L0HashOnly,
    /// L1: Public routable IP/domain indicators after RFC1918/PII stripping.
    L1PublicIndicator,
    /// L2: Masked summaries / redacted forensic telemetry (local only by default).
    L2RedactedSummary,
    /// L3: Raw disk content, files, and unmasked PII (air-gapped local MCP only).
    L3RawEvidence,
}

/// Destination MCP ecosystem category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalMcpTarget {
    VirusTotal,
    MalwareBazaar,
    AbuseIpDb,
    GenericThreatIntel,
    LocalAirGapped,
}

impl ExternalMcpTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VirusTotal => "virustotal",
            Self::MalwareBazaar => "malwarebazaar",
            Self::AbuseIpDb => "abuseipdb",
            Self::GenericThreatIntel => "external_threat_intel",
            Self::LocalAirGapped => "local_air_gapped",
        }
    }

    pub fn is_external(self) -> bool {
        !matches!(self, Self::LocalAirGapped)
    }
}

/// Evaluation outcome produced by the Egress DLP gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpDecision {
    pub allowed: bool,
    pub tier: DataClassificationTier,
    pub sanitized_indicator: Option<String>,
    pub reason: String,
}

/// Returns `true` if `ip` belongs to RFC1918, loopback, link-local, unspecified, CGNAT, or multicast/reserved ranges.
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    // 10.0.0.0/8 (RFC1918)
    a == 10
        // 172.16.0.0/12 (RFC1918)
        || (a == 172 && (16..=31).contains(&b))
        // 192.168.0.0/16 (RFC1918)
        || (a == 192 && b == 168)
        // 169.254.0.0/16 (Link-Local / APIPA)
        || (a == 169 && b == 254)
        // 127.0.0.0/8 (Loopback)
        || a == 127
        // 0.0.0.0/8 (Unspecified / This network)
        || a == 0
        // 100.64.0.0/10 (Carrier-Grade NAT)
        || (a == 100 && (64..=127).contains(&b))
        // 224.0.0.0/4 (Multicast & Reserved >= 224)
        || a >= 224
}

/// Returns `true` if `ip` is loopback, link-local, unique-local, unspecified, or wraps a non-public IPv4.
pub fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fe80::/10 link-local
        || (seg0 & 0xffc0) == 0xfe80
        // fc00::/7 unique local address (ULA)
        || (seg0 & 0xfe00) == 0xfc00
}

/// Returns `true` if `ip` is non-public (RFC1918 / loopback / link-local / ULA / reserved).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

fn contains_l3_pii_or_secrets(s: &str) -> Option<&'static str> {
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_CRED: OnceLock<Regex> = OnceLock::new();
    static RE_JWT: OnceLock<Regex> = OnceLock::new();
    static RE_PEM: OnceLock<Regex> = OnceLock::new();
    static RE_AKSK: OnceLock<Regex> = OnceLock::new();
    static RE_PHONE: OnceLock<Regex> = OnceLock::new();
    static RE_CARD_OR_ID: OnceLock<Regex> = OnceLock::new();

    let re_email =
        RE_EMAIL.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap());
    let re_cred = RE_CRED.get_or_init(|| {
        Regex::new(r"(?i)\b(?:password|passwd|pwd|ftp_login|api_key|token|secret|access_key)\s*[:=]\s*\S+").unwrap()
    });
    let re_jwt = RE_JWT
        .get_or_init(|| Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap());
    let re_pem = RE_PEM.get_or_init(|| Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap());
    let re_aksk = RE_AKSK.get_or_init(|| {
        Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9_]{20,}\b|\bsk-(?:proj-|ant-|cp-|live-|test-)?[A-Za-z0-9_-]{16,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap()
    });
    let re_phone = RE_PHONE.get_or_init(|| Regex::new(r"(?:^|\D)(1[3-9]\d{9})(?:\D|$)").unwrap());
    let re_card = RE_CARD_OR_ID.get_or_init(|| Regex::new(r"(?:^|\D)(\d{16,19}|\d{17}[0-9Xx])(?:\D|$)").unwrap());

    if re_pem.is_match(s) {
        return Some("PEM private key detected (L3)");
    }
    if re_jwt.is_match(s) {
        return Some("JWT token detected (L3)");
    }
    if re_aksk.is_match(s) {
        return Some("cloud/repo secret key detected (L3)");
    }
    if re_cred.is_match(s) {
        return Some("credential assignment detected (L3)");
    }
    if re_email.is_match(s) {
        return Some("email address detected (L3 PII)");
    }
    if re_phone.is_match(s) {
        return Some("mobile phone number detected (L3 PII)");
    }
    if re_card.is_match(s) {
        return Some("bank card or national ID pattern detected (L3 PII)");
    }
    None
}

fn is_hex_digest(s: &str) -> bool {
    let trimmed = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("md5:"))
        .or_else(|| s.strip_prefix("blake3:"))
        .or_else(|| s.strip_prefix("sha1:"))
        .unwrap_or(s);
    matches!(trimmed.len(), 32 | 40 | 64) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_defanged_indicator(raw: &str) -> String {
    raw.trim()
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("HXXPS://", "https://")
        .replace("HXXP://", "http://")
        .replace("[.]", ".")
}

fn strip_ip_port(candidate: &str) -> &str {
    if let Some(rest) = candidate.strip_prefix('[') {
        if let Some((ip_part, _)) = rest.split_once(']') {
            return ip_part;
        }
    }
    if candidate.matches(':').count() == 1 {
        if let Some((host, port)) = candidate.split_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return host;
            }
        }
    }
    candidate
}

fn is_internal_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        return true;
    }
    let internal_suffixes = [
        ".local",
        ".internal",
        ".lan",
        ".corp",
        ".home",
        ".intranet",
        ".localdomain",
        ".arpa",
        ".svc",
        ".cluster.local",
        ".localhost",
    ];
    if lower == "localhost" || internal_suffixes.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    false
}

fn is_valid_public_domain(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if is_internal_hostname(&lower) || lower.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Classifies an outbound payload or indicator into L0..L3 and determines whether it is safe for external threat-intel MCPs.
pub fn classify_outbound_indicator(raw: &str, kind_hint: Option<&str>) -> DlpDecision {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DlpDecision {
            allowed: false,
            tier: DataClassificationTier::L3RawEvidence,
            sanitized_indicator: None,
            reason: "empty payload blocked".to_string(),
        };
    }

    if let Some(pii_reason) = contains_l3_pii_or_secrets(trimmed) {
        return DlpDecision {
            allowed: false,
            tier: DataClassificationTier::L3RawEvidence,
            sanitized_indicator: None,
            reason: pii_reason.to_string(),
        };
    }

    // L0: Hash digests (SHA-256 / MD5 / BLAKE3 / SHA-1)
    if is_hex_digest(trimmed) {
        let digest = trimmed
            .rsplit(':')
            .next()
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        return DlpDecision {
            allowed: true,
            tier: DataClassificationTier::L0HashOnly,
            sanitized_indicator: Some(digest),
            reason: "L0 cryptographic hash allowed for external lookup".to_string(),
        };
    }

    if let Some(hint) = kind_hint {
        if hint.eq_ignore_ascii_case("l2") || hint.eq_ignore_ascii_case("summary") {
            return DlpDecision {
                allowed: false,
                tier: DataClassificationTier::L2RedactedSummary,
                sanitized_indicator: None,
                reason: "L2 forensic summary restricted to local MCP".to_string(),
            };
        }
    }

    let normalized = normalize_defanged_indicator(trimmed);

    // Direct IPv4 / IPv6 check (with optional port)
    let maybe_ip_str = strip_ip_port(&normalized);
    if let Ok(ip) = maybe_ip_str.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return DlpDecision {
                allowed: false,
                tier: DataClassificationTier::L3RawEvidence,
                sanitized_indicator: None,
                reason: format!("RFC1918/private/non-routable IP blocked from egress: {ip}"),
            };
        }
        return DlpDecision {
            allowed: true,
            tier: DataClassificationTier::L1PublicIndicator,
            sanitized_indicator: Some(ip.to_string()),
            reason: "L1 public routable IP allowed".to_string(),
        };
    }

    // URL / Domain extraction (strip scheme, path, query)
    let without_scheme = normalized
        .strip_prefix("https://")
        .or_else(|| normalized.strip_prefix("http://"))
        .or_else(|| normalized.strip_prefix("ftp://"));
    let is_url = without_scheme.is_some();
    let authority_and_rest = without_scheme.unwrap_or(&normalized);

    // Split authority from path/query/fragment
    let authority = authority_and_rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.contains('@') {
        return DlpDecision {
            allowed: false,
            tier: DataClassificationTier::L3RawEvidence,
            sanitized_indicator: None,
            reason: "URL userinfo credentials blocked from egress".to_string(),
        };
    }

    // Reject multiline or arbitrary prose/file content
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains(' ') {
        return DlpDecision {
            allowed: false,
            tier: DataClassificationTier::L3RawEvidence,
            sanitized_indicator: None,
            reason: "raw unstructured text blocked from external egress".to_string(),
        };
    }

    let host = strip_ip_port(authority);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return DlpDecision {
                allowed: false,
                tier: DataClassificationTier::L3RawEvidence,
                sanitized_indicator: None,
                reason: format!("RFC1918/private/non-routable URL host IP blocked: {ip}"),
            };
        }
        return DlpDecision {
            allowed: true,
            tier: DataClassificationTier::L1PublicIndicator,
            sanitized_indicator: Some(ip.to_string()),
            reason: "L1 public IP extracted from URL".to_string(),
        };
    }

    if is_internal_hostname(host) {
        return DlpDecision {
            allowed: false,
            tier: DataClassificationTier::L3RawEvidence,
            sanitized_indicator: None,
            reason: format!("internal or single-label hostname blocked from egress: {host}"),
        };
    }

    if is_valid_public_domain(host) {
        // Also strip any query string by only returning the clean lowercase domain!
        let _ = is_url;
        return DlpDecision {
            allowed: true,
            tier: DataClassificationTier::L1PublicIndicator,
            sanitized_indicator: Some(host.trim_end_matches('.').to_ascii_lowercase()),
            reason: "L1 stripped public domain allowed".to_string(),
        };
    }

    DlpDecision {
        allowed: false,
        tier: DataClassificationTier::L3RawEvidence,
        sanitized_indicator: None,
        reason: "unrecognized or raw artifact payload blocked from external egress".to_string(),
    }
}

/// Evaluates an outbound MCP payload against the 4-tier DLP gate and logs `EGRESS_DLP_BLOCK` (`BLOCKED`)
/// to `case_dir/audit_log.jsonl` whenever an external transfer is denied.
pub fn evaluate_egress_payload(
    case_dir: Option<&Path>,
    actor: &str,
    target: ExternalMcpTarget,
    payload: &str,
    kind_hint: Option<&str>,
) -> Result<DlpDecision, String> {
    let mut decision = classify_outbound_indicator(payload, kind_hint);
    if !target.is_external() {
        decision.allowed = true;
        return Ok(decision);
    }

    if !decision.allowed {
        if let Some(dir) = case_dir {
            let preview: String = payload.chars().take(64).collect();
            let audit_target = format!(
                "target={} tier={:?} reason={} sample={}",
                target.as_str(),
                decision.tier,
                decision.reason,
                preview
            );
            append_log(
                dir,
                actor,
                "EGRESS_DLP_BLOCK",
                &audit_target,
                AuditStatus::Blocked,
            )?;
        }
    }

    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_logger::read_logs_desc;
    use tempfile::TempDir;

    #[test]
    fn dlp_allows_l0_hashes_and_l1_public_indicators() {
        let sha = "64a58a82fa27631313e8281854d4653037a39085cb75934d9349acc97d716e6a";
        let d_hash = classify_outbound_indicator(sha, None);
        assert!(d_hash.allowed);
        assert_eq!(d_hash.tier, DataClassificationTier::L0HashOnly);
        assert_eq!(d_hash.sanitized_indicator.as_deref(), Some(sha));

        let d_ip = classify_outbound_indicator("198.51.100.42", None);
        assert!(d_ip.allowed);
        assert_eq!(d_ip.tier, DataClassificationTier::L1PublicIndicator);

        let d_url = classify_outbound_indicator("hxxps://c2.evil-example[.]com/stage?v=1", None);
        assert!(d_url.allowed);
        assert_eq!(d_url.tier, DataClassificationTier::L1PublicIndicator);
        assert_eq!(
            d_url.sanitized_indicator.as_deref(),
            Some("c2.evil-example.com")
        );
    }

    #[test]
    fn dlp_blocks_rfc1918_internal_hosts_and_pii_with_audit_log() {
        let tmp = TempDir::new().unwrap();
        for blocked in [
            "10.0.0.5",
            "172.16.42.10",
            "192.168.10.5",
            "169.254.169.254",
            "127.0.0.1",
            "intranet.corp",
            "db01.local",
            "localhost",
            "https://evil.example.com/a?email=alice@example.com",
            "https://user:pass@evil.example.com/",
            "password=SuperSecret123",
            "13800138000",
        ] {
            let res = evaluate_egress_payload(
                Some(tmp.path()),
                "mcp_test",
                ExternalMcpTarget::VirusTotal,
                blocked,
                None,
            )
            .unwrap();
            assert!(!res.allowed, "should block {blocked}");
            assert_eq!(res.tier, DataClassificationTier::L3RawEvidence);
        }

        let logs = read_logs_desc(tmp.path()).unwrap();
        assert_eq!(logs.len(), 12);
        assert!(logs
            .iter()
            .all(|e| e.action == "EGRESS_DLP_BLOCK" && e.status == "BLOCKED"));

        let sk_res = evaluate_egress_payload(
            Some(tmp.path()),
            "mcp_test",
            ExternalMcpTarget::VirusTotal,
            "sk-cp-AbCdEf1234567890XyZ987",
            None,
        )
        .unwrap();
        assert!(!sk_res.allowed);
        assert_eq!(sk_res.tier, DataClassificationTier::L3RawEvidence);
    }
}
