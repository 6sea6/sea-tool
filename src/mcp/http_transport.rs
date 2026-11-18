//! Localhost-only (`127.0.0.1`) Axum Streamable HTTP + SSE MCP transport with Bearer auth & Origin check.

/// Default bind host enforced to prevent accidental non-loopback exposure.
pub const DEFAULT_HTTP_HOST: &str = "127.0.0.1";
