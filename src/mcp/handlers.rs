//! Read-only and controlled-append MCP tool/resource/prompt execution handlers.

/// Returns the list of registered Sea Tool MCP tool names.
pub fn registered_tool_names() -> &'static [&'static str] {
    &[
        "seatool_list_cases",
        "seatool_get_volume_analysis",
        "seatool_list_files",
        "seatool_read_file_window",
        "seatool_read_sector_window",
        "seatool_query_iocs",
        "seatool_virtual_dbr_preview",
        "seatool_verify_evidence_integrity",
        "seatool_generate_report_preview",
        "seatool_append_file_annotation",
        "seatool_export_isolated_copy",
        "seatool_export_markdown_report",
    ]
}
