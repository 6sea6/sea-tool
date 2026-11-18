//! Local Forensics MCP Server subsystem (`stdio` + `127.0.0.1` Streamable HTTP).

pub mod dlp_egress;
pub mod handlers;
pub mod http_transport;
pub mod schema;
pub mod security;

/// CLI entrypoint invoked by `seatool-mcp` binary.
pub fn run_cli() -> Result<(), String> {
    for arg in std::env::args().skip(1) {
        if arg == "--help" || arg == "-h" {
            println!("seatool-mcp {} (Sea Tool Forensics MCP Server)", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        if arg == "--version" || arg == "-V" {
            println!("seatool-mcp {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
    }
    Err("seatool-mcp runtime loop not yet implemented (Wave 2)".to_string())
}
