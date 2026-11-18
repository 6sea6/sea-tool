//! Sea Tool headless MCP server binary entrypoint.

fn main() {
    if let Err(err) = sea_tool::mcp::run_cli() {
        eprintln!("seatool-mcp error: {err}");
        std::process::exit(1);
    }
}
