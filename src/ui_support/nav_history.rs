use sea_tool::mcp::telemetry::McpTraceRecord;

const MAX_NAV_STACK_LEN: usize = 24;

#[derive(Clone, Debug)]
pub(crate) struct NavSnapshot {
    pub(crate) stage: i32,
    pub(crate) struct_subview: i32,
    pub(crate) files_subview: i32,
    pub(crate) report_tab: i32,
    pub(crate) workbench_sector: u64,
    pub(crate) selected_file_id: i32,
    pub(crate) selected_carved_id: i32,
    pub(crate) selected_timeline_event_id: i32,
    pub(crate) selected_timeline_file_id: i32,
    pub(crate) selected_graph_node_id: String,
    pub(crate) selected_graph_edge_id: i32,
    pub(crate) graph_inspector_open: bool,
    pub(crate) selected_finding_id: i32,
    pub(crate) mcp_left_main_tab: i32,
    pub(crate) mcp_inspector_mode: i32,
    pub(crate) mcp_inspector_tab: i32,
    pub(crate) mcp_selected_call_id: i32,
    pub(crate) mcp_selected_finding_card_id: i32,
    pub(crate) mcp_pinned_preview: Option<McpTraceRecord>,
    pub(crate) label: String,
}

impl NavSnapshot {
    pub(crate) fn compute_label(&self) -> String {
        match self.stage {
            0 => "01 案件".to_string(),
            1 => {
                if self.struct_subview == 1 {
                    format!("02 扇区 #{}", self.workbench_sector)
                } else {
                    "02 卷结构".to_string()
                }
            }
            2 => match self.files_subview {
                0 => {
                    if self.selected_file_id >= 0 {
                        format!("03 文件 #{}", self.selected_file_id)
                    } else {
                        "03 文件列表".to_string()
                    }
                }
                1 => {
                    if self.selected_carved_id > 0 {
                        format!("03 雕复 #{}", self.selected_carved_id)
                    } else {
                        "03 雕复残留".to_string()
                    }
                }
                2 => {
                    if self.selected_timeline_event_id > 0 {
                        format!("03 时间线 #{}", self.selected_timeline_event_id)
                    } else {
                        "03 超级时间线".to_string()
                    }
                }
                3 => {
                    if !self.selected_graph_node_id.trim().is_empty() {
                        format!("03 图谱 · {}", self.selected_graph_node_id.trim())
                    } else {
                        "03 证据图谱".to_string()
                    }
                }
                _ => "03 文件".to_string(),
            },
            3 => match self.report_tab {
                2 => {
                    if self.selected_finding_id > 0 {
                        format!("04 证据篮 #{}", self.selected_finding_id)
                    } else {
                        "04 证据篮".to_string()
                    }
                }
                1 => "04 审计日志".to_string(),
                _ => "04 勘验报告".to_string(),
            },
            4 => {
                if self.mcp_inspector_mode == 1 {
                    "05 MCP · 工具单测".to_string()
                } else if self.mcp_pinned_preview.is_some() && self.mcp_selected_finding_card_id != 0
                {
                    if self.mcp_selected_finding_card_id > 0 {
                        format!("05 MCP · 发现 #{}", self.mcp_selected_finding_card_id)
                    } else {
                        "05 MCP · 里程碑".to_string()
                    }
                } else if self.mcp_selected_call_id > 0 {
                    format!("05 MCP · 调用 #{}", self.mcp_selected_call_id)
                } else {
                    match self.mcp_left_main_tab {
                        1 => "05 MCP · 勘验发现".to_string(),
                        2 => "05 MCP · 工具目录".to_string(),
                        _ => "05 MCP".to_string(),
                    }
                }
            }
            _ => "上一视图".to_string(),
        }
    }

    pub(crate) fn same_context(&self, other: &Self) -> bool {
        if self.stage != other.stage
            || self.struct_subview != other.struct_subview
            || self.files_subview != other.files_subview
            || self.report_tab != other.report_tab
        {
            return false;
        }
        match self.stage {
            1 => {
                self.struct_subview != 1 || self.workbench_sector == other.workbench_sector
            }
            2 => match self.files_subview {
                0 => self.selected_file_id == other.selected_file_id,
                1 => self.selected_carved_id == other.selected_carved_id,
                2 => self.selected_timeline_event_id == other.selected_timeline_event_id,
                3 => {
                    self.selected_graph_node_id == other.selected_graph_node_id
                        && self.selected_graph_edge_id == other.selected_graph_edge_id
                }
                _ => true,
            },
            3 => {
                self.report_tab != 2 || self.selected_finding_id == other.selected_finding_id
            }
            4 => {
                self.mcp_left_main_tab == other.mcp_left_main_tab
                    && self.mcp_inspector_mode == other.mcp_inspector_mode
                    && self.mcp_selected_call_id == other.mcp_selected_call_id
                    && self.mcp_selected_finding_card_id == other.mcp_selected_finding_card_id
                    && self.mcp_pinned_preview.is_some() == other.mcp_pinned_preview.is_some()
            }
            _ => true,
        }
    }
}

#[derive(Default)]
pub(crate) struct NavHistory {
    pub(crate) back_stack: Vec<NavSnapshot>,
    pub(crate) forward_stack: Vec<NavSnapshot>,
    pub(crate) current_target_hint: String,
    pub(crate) banner_visible: bool,
}

impl NavHistory {
    pub(crate) fn push_jump(&mut self, mut origin: NavSnapshot, target_hint: impl Into<String>) {
        if origin.label.trim().is_empty() {
            origin.label = origin.compute_label();
        }
        self.current_target_hint = target_hint.into();
        self.banner_visible = true;
        self.forward_stack.clear();

        if let Some(prev) = self.back_stack.last_mut() {
            if prev.same_context(&origin) {
                *prev = origin;
                return;
            }
        }
        if self.back_stack.len() >= MAX_NAV_STACK_LEN {
            self.back_stack.remove(0);
        }
        self.back_stack.push(origin);
    }

    pub(crate) fn pop_back(&mut self, mut current: NavSnapshot) -> Option<NavSnapshot> {
        let prev = self.back_stack.pop()?;
        if current.label.trim().is_empty() {
            current.label = current.compute_label();
        }
        if self.forward_stack.len() >= MAX_NAV_STACK_LEN {
            self.forward_stack.remove(0);
        }
        self.forward_stack.push(current);
        self.current_target_hint = format!("已返回：{}", prev.label);
        self.banner_visible = true;
        Some(prev)
    }

    pub(crate) fn pop_forward(&mut self, mut current: NavSnapshot) -> Option<NavSnapshot> {
        let next = self.forward_stack.pop()?;
        if current.label.trim().is_empty() {
            current.label = current.compute_label();
        }
        if self.back_stack.len() >= MAX_NAV_STACK_LEN {
            self.back_stack.remove(0);
        }
        self.back_stack.push(current);
        self.current_target_hint = format!("已前往：{}", next.label);
        self.banner_visible = true;
        Some(next)
    }

    pub(crate) fn dismiss_banner(&mut self) {
        self.banner_visible = false;
    }

    pub(crate) fn clear(&mut self) {
        self.back_stack.clear();
        self.forward_stack.clear();
        self.current_target_hint.clear();
        self.banner_visible = false;
    }

    pub(crate) fn back_label(&self) -> &str {
        self.back_stack
            .last()
            .map(|s| s.label.as_str())
            .unwrap_or("")
    }

    pub(crate) fn forward_label(&self) -> &str {
        self.forward_stack
            .last()
            .map(|s| s.label.as_str())
            .unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_snap(stage: i32, sub: i32, call_id: i32, file_id: i32, node: &str) -> NavSnapshot {
        let mut s = NavSnapshot {
            stage,
            struct_subview: if stage == 1 { sub } else { 0 },
            files_subview: if stage == 2 { sub } else { 0 },
            report_tab: if stage == 3 { sub } else { 0 },
            workbench_sector: if stage == 1 && sub == 1 { 2048 } else { 0 },
            selected_file_id: file_id,
            selected_carved_id: -1,
            selected_timeline_event_id: -1,
            selected_timeline_file_id: -1,
            selected_graph_node_id: node.to_string(),
            selected_graph_edge_id: -1,
            graph_inspector_open: stage == 2 && sub == 3 && !node.is_empty(),
            selected_finding_id: -1,
            mcp_left_main_tab: 0,
            mcp_inspector_mode: 0,
            mcp_inspector_tab: 0,
            mcp_selected_call_id: call_id,
            mcp_selected_finding_card_id: 0,
            mcp_pinned_preview: None,
            label: String::new(),
        };
        s.label = s.compute_label();
        s
    }

    #[test]
    fn round_trip_back_and_forward_restores_exact_contexts() {
        let mut hist = NavHistory::default();

        // Jump 1: 05 MCP call #24 -> 03 文件 #10
        let mcp_24 = mk_snap(4, 0, 24, -1, "");
        hist.push_jump(mcp_24.clone(), "涉案文件 #10 (secret.pdf)");
        assert_eq!(hist.back_label(), "05 MCP · 调用 #24");
        assert_eq!(hist.forward_label(), "");
        assert!(hist.banner_visible);

        // Jump 2 (intra-stage): 03 证据图谱 file:10 -> 03 文件 #10
        let file_10 = mk_snap(2, 0, 24, 10, "");
        let graph_f10 = mk_snap(2, 3, 24, 10, "file:10");
        hist.push_jump(graph_f10.clone(), "涉案文件 #10");
        assert_eq!(hist.back_label(), "03 图谱 · file:10");

        // Back #1 restores graph_f10 and puts file_10 into forward stack
        let restored_graph = hist.pop_back(file_10.clone()).expect("first back");
        assert_eq!(restored_graph.stage, 2);
        assert_eq!(restored_graph.files_subview, 3);
        assert_eq!(restored_graph.selected_graph_node_id, "file:10");
        assert!(restored_graph.graph_inspector_open);
        assert_eq!(hist.back_label(), "05 MCP · 调用 #24");
        assert_eq!(hist.forward_label(), "03 文件 #10");

        // Forward restores file_10 and puts graph_f10 back onto back stack
        let restored_file = hist.pop_forward(restored_graph.clone()).expect("forward");
        assert_eq!(restored_file.stage, 2);
        assert_eq!(restored_file.files_subview, 0);
        assert_eq!(restored_file.selected_file_id, 10);
        assert_eq!(hist.back_label(), "03 图谱 · file:10");
        assert_eq!(hist.forward_label(), "");

        // Back #2 -> #3 returns all the way to mcp_24
        let back_g = hist.pop_back(restored_file).unwrap();
        let back_mcp = hist.pop_back(back_g).unwrap();
        assert_eq!(back_mcp.stage, 4);
        assert_eq!(back_mcp.mcp_selected_call_id, 24);
        assert_eq!(hist.back_label(), "");
        assert_eq!(hist.forward_label(), "03 图谱 · file:10");
    }

    #[test]
    fn deduplicates_identical_origin_and_caps_stack_size() {
        let mut hist = NavHistory::default();
        let a = mk_snap(4, 0, 7, -1, "");
        hist.push_jump(a.clone(), "target 1");
        hist.push_jump(a, "target 2");
        assert_eq!(hist.back_stack.len(), 1);
        assert_eq!(hist.current_target_hint, "target 2");

        for i in 0..40 {
            let s = mk_snap(2, 0, -1, i, "");
            hist.push_jump(s, format!("t-{i}"));
        }
        assert_eq!(hist.back_stack.len(), MAX_NAV_STACK_LEN);
        assert_eq!(hist.back_stack.first().unwrap().selected_file_id, 16);
        assert_eq!(hist.back_stack.last().unwrap().selected_file_id, 39);

        hist.dismiss_banner();
        assert!(!hist.banner_visible);
        hist.clear();
        assert_eq!(hist.back_label(), "");
        assert_eq!(hist.forward_label(), "");
    }
}
