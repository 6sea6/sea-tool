use crate::{AppState, DirTreeNodeItem, MainWindow};
use slint::{ModelRc, SharedString, VecModel};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(crate) fn shorten_recycle_dir(dir: &str) -> Option<String> {
    let rest = dir.strip_prefix("/$RECYCLE.BIN/S-1-5-21-")?;
    let (_, rid) = rest.rsplit_once('-')?;
    if !rid.is_empty() && rid.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("/$RECYCLE.BIN/...-{rid}"))
    } else {
        None
    }
}

fn format_tree_segment_label(full_path: &str, seg: &str) -> String {
    if full_path == "/" {
        return "根目录 /".to_string();
    }
    if let Some(short) = shorten_recycle_dir(full_path) {
        if let Some(tail) = short.rsplit('/').next() {
            return tail.to_string();
        }
        return short;
    }
    seg.to_string()
}

fn normalize_tree_dir(raw: &str) -> String {
    let slash = raw.trim().replace('\\', "/");
    let collapsed = slash.trim_matches('/');
    if collapsed.is_empty() {
        "/".to_string()
    } else {
        format!("/{collapsed}")
    }
}

#[derive(Default)]
struct DirTreeBuildNode {
    label: String,
    direct_count: usize,
    subtree_count: usize,
    direct_anom: bool,
    subtree_anom: bool,
    children: BTreeSet<String>,
}

fn compute_dir_subtree_stats(
    nodes: &mut BTreeMap<String, DirTreeBuildNode>,
    key: &str,
) -> (usize, bool) {
    let (direct_cnt, direct_anom, children_vec) = match nodes.get(key) {
        Some(n) => (
            n.direct_count,
            n.direct_anom,
            n.children.iter().cloned().collect::<Vec<_>>(),
        ),
        None => return (0, false),
    };
    let mut sum = direct_cnt;
    let mut anom = direct_anom;
    for child in children_vec {
        let (c_sum, c_anom) = compute_dir_subtree_stats(nodes, &child);
        sum += c_sum;
        anom |= c_anom;
    }
    if let Some(n) = nodes.get_mut(key) {
        n.subtree_count = sum;
        n.subtree_anom = anom;
    }
    (sum, anom)
}

fn sort_child_dir_keys(
    nodes: &BTreeMap<String, DirTreeBuildNode>,
    keys: &BTreeSet<String>,
) -> Vec<String> {
    let mut out: Vec<String> = keys.iter().cloned().collect();
    out.sort_by(|a, b| {
        let a_root = a == "/";
        let b_root = b == "/";
        b_root
            .cmp(&a_root)
            .then_with(|| {
                let la = nodes
                    .get(a)
                    .map(|n| n.label.to_ascii_lowercase())
                    .unwrap_or_default();
                let lb = nodes
                    .get(b)
                    .map(|n| n.label.to_ascii_lowercase())
                    .unwrap_or_default();
                la.cmp(&lb)
            })
            .then_with(|| a.cmp(b))
    });
    out
}

pub(crate) fn tree_node_expand_key(node: &DirTreeNodeItem) -> (i32, String) {
    match node.node_kind {
        -2 => (-2, node.group_filter.to_string()),
        -1 => (-1, node.source_filter.to_string()),
        1 | 2 if !node.source_filter.is_empty() => (
            node.partition_filter,
            format!("{}\x1f{}", node.source_filter, node.dir_filter),
        ),
        _ => (node.partition_filter, node.dir_filter.to_string()),
    }
}

fn emit_visible_dir_subtree_scoped(
    pidx: i32,
    parent_key: &str,
    depth: usize,
    base_indent: f32,
    source_filter: &str,
    group_filter: &str,
    use_scoped_key: bool,
    nodes: &BTreeMap<String, DirTreeBuildNode>,
    expanded: &HashSet<(i32, String)>,
    out: &mut Vec<DirTreeNodeItem>,
) {
    let Some(parent) = nodes.get(parent_key) else {
        return;
    };
    let ordered = sort_child_dir_keys(nodes, &parent.children);
    let len = ordered.len();
    for (idx, cpath) in ordered.into_iter().enumerate() {
        let Some(node) = nodes.get(&cpath) else {
            continue;
        };
        let has_children = !node.children.is_empty();
        let exp_key = if use_scoped_key {
            (pidx, format!("{source_filter}\x1f{cpath}"))
        } else {
            (pidx, cpath.clone())
        };
        let is_expanded = has_children && expanded.contains(&exp_key);
        let glyph = if idx + 1 == len { "└─" } else { "├─" };
        out.push(DirTreeNodeItem {
            node_kind: 2,
            partition_filter: pidx,
            dir_filter: SharedString::from(&cpath),
            source_filter: SharedString::from(source_filter),
            group_filter: SharedString::from(group_filter),
            indent_px: base_indent + ((depth.saturating_sub(1)) as f32) * 12.0 + 6.0,
            tree_glyph: SharedString::from(glyph),
            has_children,
            is_expanded,
            label: SharedString::from(&node.label),
            count_text: SharedString::from(node.subtree_count.to_string()),
            has_anomaly: node.subtree_anom,
        });
        if is_expanded {
            emit_visible_dir_subtree_scoped(
                pidx,
                &cpath,
                depth + 1,
                base_indent,
                source_filter,
                group_filter,
                use_scoped_key,
                nodes,
                expanded,
                out,
            );
        }
    }
}

fn build_dir_nodes_map(dirs: &[&sea_tool::DirTreeEntry]) -> BTreeMap<String, DirTreeBuildNode> {
    let mut nodes_map: BTreeMap<String, DirTreeBuildNode> = BTreeMap::new();
    nodes_map.insert(String::new(), DirTreeBuildNode::default());

    for d in dirs {
        let norm = normalize_tree_dir(&d.parent_dir);
        if norm == "/" {
            nodes_map
                .get_mut("")
                .unwrap()
                .children
                .insert("/".to_string());
            let rnode = nodes_map
                .entry("/".to_string())
                .or_insert_with(|| DirTreeBuildNode {
                    label: "根目录 /".to_string(),
                    ..Default::default()
                });
            rnode.direct_count += d.file_count;
            rnode.direct_anom |= d.anomaly_count > 0;
        } else {
            let mut prev = String::new();
            let mut cur = String::new();
            for seg in norm[1..].split('/').filter(|s| !s.is_empty()) {
                cur.push('/');
                cur.push_str(seg);
                if let Some(p) = nodes_map.get_mut(&prev) {
                    p.children.insert(cur.clone());
                }
                let cpath = cur.clone();
                let label = format_tree_segment_label(&cpath, seg);
                nodes_map
                    .entry(cpath)
                    .or_insert_with(|| DirTreeBuildNode {
                        label,
                        ..Default::default()
                    });
                prev = cur.clone();
            }
            if let Some(leaf) = nodes_map.get_mut(&norm) {
                leaf.direct_count += d.file_count;
                leaf.direct_anom |= d.anomaly_count > 0;
            }
        }
    }
    nodes_map
}

pub(crate) fn build_visible_dir_tree_nodes(
    raw: &[sea_tool::DirTreeEntry],
    total_files: usize,
    expanded: &HashSet<(i32, String)>,
) -> Vec<DirTreeNodeItem> {
    let distinct_sources: BTreeSet<&str> = raw
        .iter()
        .map(|item| item.source_id.trim())
        .filter(|s| !s.is_empty())
        .collect();

    if distinct_sources.len() <= 1 {
        let mut grouped: BTreeMap<usize, (String, u64, Vec<&sea_tool::DirTreeEntry>)> =
            BTreeMap::new();
        for item in raw {
            let entry = grouped
                .entry(item.partition_index)
                .or_insert_with(|| (item.fs_kind.clone(), item.part_start_sector, Vec::new()));
            entry.2.push(item);
        }

        let mut tree_nodes = Vec::with_capacity(grouped.len() * 16 + 1);
        tree_nodes.push(DirTreeNodeItem {
            node_kind: 0,
            partition_filter: -1,
            dir_filter: SharedString::from(""),
            source_filter: SharedString::from(""),
            group_filter: SharedString::from(""),
            indent_px: 0.0,
            tree_glyph: SharedString::from(""),
            has_children: false,
            is_expanded: false,
            label: SharedString::from("全部文件"),
            count_text: SharedString::from(total_files.to_string()),
            has_anomaly: false,
        });

        for (pidx, (fs_kind, start_sec, dirs)) in grouped {
            let mut nodes_map = build_dir_nodes_map(&dirs);
            let (p_total, p_anom) = compute_dir_subtree_stats(&mut nodes_map, "");
            let p_has_children = nodes_map
                .get("")
                .is_some_and(|root_n| !root_n.children.is_empty());
            let pidx_i32 = pidx as i32;
            let p_expanded = p_has_children && expanded.contains(&(pidx_i32, String::new()));
            let disp_part = pidx.max(1);
            tree_nodes.push(DirTreeNodeItem {
                node_kind: 1,
                partition_filter: pidx_i32,
                dir_filter: SharedString::from(""),
                source_filter: SharedString::from(""),
                group_filter: SharedString::from(""),
                indent_px: 0.0,
                tree_glyph: SharedString::from(""),
                has_children: p_has_children,
                is_expanded: p_expanded,
                label: SharedString::from(format!("分区{disp_part} · {fs_kind} (#{start_sec})")),
                count_text: SharedString::from(p_total.to_string()),
                has_anomaly: p_anom,
            });
            if p_expanded {
                emit_visible_dir_subtree_scoped(
                    pidx_i32,
                    "",
                    1,
                    0.0,
                    "",
                    "",
                    false,
                    &nodes_map,
                    expanded,
                    &mut tree_nodes,
                );
            }
        }
        return tree_nodes;
    }

    // Multi-source 5-level hierarchy: 全部文件 -> 主体分组 -> 检材 -> 分区 -> 目录
    #[allow(clippy::type_complexity)]
    let mut by_group: BTreeMap<
        String,
        BTreeMap<String, (String, BTreeMap<usize, (String, u64, Vec<&sea_tool::DirTreeEntry>)>)>,
    > = BTreeMap::new();
    for item in raw {
        let gname = if item.group_name.trim().is_empty() {
            "默认".to_string()
        } else {
            item.group_name.clone()
        };
        let sid = if item.source_id.trim().is_empty() {
            "src-001".to_string()
        } else {
            item.source_id.clone()
        };
        let sname = if item.source_name.trim().is_empty() {
            sid.clone()
        } else {
            item.source_name.clone()
        };
        let g_entry = by_group.entry(gname).or_default();
        let s_entry = g_entry
            .entry(sid)
            .or_insert_with(|| (sname, BTreeMap::new()));
        let p_entry = s_entry
            .1
            .entry(item.partition_index)
            .or_insert_with(|| (item.fs_kind.clone(), item.part_start_sector, Vec::new()));
        p_entry.2.push(item);
    }

    let mut tree_nodes = Vec::with_capacity(by_group.len() * 24 + 1);
    tree_nodes.push(DirTreeNodeItem {
        node_kind: 0,
        partition_filter: -1,
        dir_filter: SharedString::from(""),
        source_filter: SharedString::from(""),
        group_filter: SharedString::from(""),
        indent_px: 0.0,
        tree_glyph: SharedString::from(""),
        has_children: false,
        is_expanded: false,
        label: SharedString::from("全部文件"),
        count_text: SharedString::from(total_files.to_string()),
        has_anomaly: false,
    });

    for (gname, sources) in by_group {
        let g_total: usize = sources
            .values()
            .flat_map(|(_, parts)| parts.values())
            .flat_map(|(_, _, dirs)| dirs.iter())
            .map(|d| d.file_count)
            .sum();
        let g_anom = sources
            .values()
            .flat_map(|(_, parts)| parts.values())
            .flat_map(|(_, _, dirs)| dirs.iter())
            .any(|d| d.anomaly_count > 0);
        let g_has_children = !sources.is_empty();
        let g_expanded = g_has_children && expanded.contains(&(-2, gname.clone()));
        tree_nodes.push(DirTreeNodeItem {
            node_kind: -2,
            partition_filter: -1,
            dir_filter: SharedString::from(""),
            source_filter: SharedString::from(""),
            group_filter: SharedString::from(&gname),
            indent_px: 0.0,
            tree_glyph: SharedString::from(""),
            has_children: g_has_children,
            is_expanded: g_expanded,
            label: SharedString::from(format!("分组 · {gname}")),
            count_text: SharedString::from(g_total.to_string()),
            has_anomaly: g_anom,
        });
        if !g_expanded {
            continue;
        }
        for (sid, (sname, parts)) in sources {
            let s_total: usize = parts
                .values()
                .flat_map(|(_, _, dirs)| dirs.iter())
                .map(|d| d.file_count)
                .sum();
            let s_anom = parts
                .values()
                .flat_map(|(_, _, dirs)| dirs.iter())
                .any(|d| d.anomaly_count > 0);
            let s_has_children = !parts.is_empty();
            let s_expanded = s_has_children && expanded.contains(&(-1, sid.clone()));
            tree_nodes.push(DirTreeNodeItem {
                node_kind: -1,
                partition_filter: -1,
                dir_filter: SharedString::from(""),
                source_filter: SharedString::from(&sid),
                group_filter: SharedString::from(&gname),
                indent_px: 10.0,
                tree_glyph: SharedString::from(""),
                has_children: s_has_children,
                is_expanded: s_expanded,
                label: SharedString::from(format!("{sid} · {sname}")),
                count_text: SharedString::from(s_total.to_string()),
                has_anomaly: s_anom,
            });
            if !s_expanded {
                continue;
            }
            for (pidx, (fs_kind, start_sec, dirs)) in parts {
                let mut nodes_map = build_dir_nodes_map(&dirs);
                let (p_total, p_anom) = compute_dir_subtree_stats(&mut nodes_map, "");
                let p_has_children = nodes_map
                    .get("")
                    .is_some_and(|root_n| !root_n.children.is_empty());
                let pidx_i32 = pidx as i32;
                let p_exp_key = (pidx_i32, format!("{sid}\x1f"));
                let p_expanded = p_has_children && expanded.contains(&p_exp_key);
                let disp_part = pidx.max(1);
                tree_nodes.push(DirTreeNodeItem {
                    node_kind: 1,
                    partition_filter: pidx_i32,
                    dir_filter: SharedString::from(""),
                    source_filter: SharedString::from(&sid),
                    group_filter: SharedString::from(&gname),
                    indent_px: 20.0,
                    tree_glyph: SharedString::from(""),
                    has_children: p_has_children,
                    is_expanded: p_expanded,
                    label: SharedString::from(format!("分区{disp_part} · {fs_kind} (#{start_sec})")),
                    count_text: SharedString::from(p_total.to_string()),
                    has_anomaly: p_anom,
                });
                if p_expanded {
                    emit_visible_dir_subtree_scoped(
                        pidx_i32,
                        "",
                        1,
                        24.0,
                        &sid,
                        &gname,
                        true,
                        &nodes_map,
                        expanded,
                        &mut tree_nodes,
                    );
                }
            }
        }
    }

    tree_nodes
}

pub(crate) fn sync_dir_tree_ui_from_state(win: &MainWindow, state: &AppState) {
    let nodes = build_visible_dir_tree_nodes(
        &state.dir_tree_raw,
        state.dir_tree_total_files,
        &state.expanded_tree_keys,
    );
    let sel_part = win.get_selected_partition_filter();
    let sel_dir = win.get_selected_dir_filter().to_string();
    let sel_src = state.active_scope_source_id.as_deref().unwrap_or("");
    let sel_grp = state.active_scope_group.as_deref().unwrap_or("");
    let matched_idx = nodes
        .iter()
        .position(|n| {
            n.partition_filter == sel_part
                && n.dir_filter.as_str() == sel_dir
                && (sel_src.is_empty() || n.source_filter.as_str() == sel_src)
                && (sel_grp.is_empty() || n.group_filter.as_str() == sel_grp)
        })
        .unwrap_or(0);
    win.set_dir_tree_nodes(ModelRc::new(VecModel::from(nodes)));
    win.set_selected_tree_index(matched_idx as i32);
}
