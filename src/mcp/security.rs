//! Five-layer indirect prompt-injection defense, path sandbox, PII redaction, and HMAC cursor signing.

use serde::{Deserialize, Serialize};

/// Isolation envelope wrapping untrusted disk-derived strings before returning to LLM hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UntrustedEvidenceEnvelope<T> {
    pub data_trust: &'static str,
    pub sanitization_applied: Vec<String>,
    pub payload: T,
}
