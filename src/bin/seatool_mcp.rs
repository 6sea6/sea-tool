//! Sea Tool headless MCP server binary entrypoint (`stdio` + `127.0.0.1` Streamable HTTP).
//! Strictly reserves `stdout` for JSON-RPC 2.0 frames in `stdio` mode; diagnostics go to `stderr`.

fn main() {
    if let Err(err) = sea_tool::mcp::run_cli() {
        eprintln!("seatool-mcp error: {err}");
        std::process::exit(1);
    }
}
