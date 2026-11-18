//! Four-tier Egress DLP gate controlling outbound data classification for external MCP orchestration.

/// Data sensitivity tier for outbound external MCP tool orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
