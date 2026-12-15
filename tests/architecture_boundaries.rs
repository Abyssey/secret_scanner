use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for path in sorted {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_test_only_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "tests.rs" || n.ends_with("_tests.rs"))
}

/// Returns only the production portion of a `.rs` file in `src/`, truncating right before an
/// inline `#[cfg(test)] ... mod tests {` block (while keeping files that end in `mod tests;` intact).
fn split_production_and_test_module(content: &str) -> (&str, Vec<(usize, bool)>) {
    let lines: Vec<&str> = content.lines().collect();
    let mut cfg_test_attr_window = vec![false; lines.len()];
    let mut i = 0usize;
    let mut cut_byte: Option<usize> = None;

    let mut byte_offsets = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for line in &lines {
        byte_offsets.push(acc);
        acc += line.len() + 1;
    }

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed == "#[cfg(test)]" {
            let mut j = i + 1;
            let mut in_attr = false;
            while j < lines.len() {
                let tj = lines[j].trim();
                if tj.is_empty() && !in_attr {
                    j += 1;
                    continue;
                }
                if tj.starts_with("#[") {
                    in_attr = !tj.contains(']');
                    cfg_test_attr_window[j] = true;
                    j += 1;
                    continue;
                }
                if in_attr {
                    cfg_test_attr_window[j] = true;
                    if tj.contains(']') {
                        in_attr = false;
                    }
                    j += 1;
                    continue;
                }
                if tj.starts_with("mod tests {") {
                    cut_byte = Some(byte_offsets[i]);
                }
                break;
            }
        }
        i += 1;
    }

    let prod_slice = match cut_byte {
        Some(off) => &content[..off],
        None => content,
    };
    let flags = cfg_test_attr_window
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| cut_byte.is_none_or(|off| byte_offsets[*idx] < off))
        .collect();
    (prod_slice, flags)
}

#[test]
fn production_files_stay_under_900_loc() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_root, &mut rs_files);
    assert!(!rs_files.is_empty());

    for file in rs_files {
        if is_test_only_file(&file) {
            continue;
        }
        let content = fs::read_to_string(&file).expect("read src file");
        let (prod, _) = split_production_and_test_module(&content);
        let prod_loc = prod.lines().count();
        assert!(
            prod_loc <= 900,
            "{} exceeds 900 production LOC ({prod_loc} lines)",
            file.display()
        );
    }
}

#[test]
fn no_complexity_or_arg_lint_escapes_in_production_src() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_root, &mut rs_files);

    let banned_allows = [
        "too_many_lines",
        "too_many_arguments",
        "cognitive_complexity",
        "type_complexity",
    ];

    for file in rs_files {
        if is_test_only_file(&file) {
            continue;
        }
        let content = fs::read_to_string(&file).expect("read src file");
        let (prod, cfg_test_window) = split_production_and_test_module(&content);
        for (idx, line) in prod.lines().enumerate() {
            if cfg_test_window
                .get(idx)
                .is_some_and(|&(_, is_test_attr)| is_test_attr)
            {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for lint in banned_allows {
                assert!(
                    !trimmed.contains(lint),
                    "Disallowed production lint suppression `{lint}` in {}:{}",
                    file.display(),
                    idx + 1
                );
            }
        }
    }
}

fn parse_top_level_module(src_root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(src_root).ok()?;
    let first = rel.iter().next()?.to_str()?;
    let mod_name = first.strip_suffix(".rs").unwrap_or(first);
    if matches!(mod_name, "main" | "lib") {
        return None;
    }
    Some(mod_name.to_string())
}

fn extract_crate_deps(prod_text: &str, own_mod: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for line in prod_text.lines() {
        let code = match line.split_once("//") {
            Some((before, _)) => before,
            None => line,
        };
        let mut rest = code;
        while let Some(idx) = rest.find("crate::") {
            let after = &rest[idx + 7..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let target = &after[..end];
            if !target.is_empty() && target != own_mod {
                deps.insert(target.to_string());
            }
            rest = &after[end..];
        }
    }
    deps
}

fn has_cycle(
    node: &str,
    graph: &BTreeMap<String, BTreeSet<String>>,
    state: &mut BTreeMap<String, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    state.insert(node.to_string(), 1);
    stack.push(node.to_string());
    if let Some(neighbors) = graph.get(node) {
        for next in neighbors {
            match state.get(next).copied().unwrap_or(0) {
                1 => {
                    stack.push(next.clone());
                    return Some(stack.clone());
                }
                0 => {
                    if let Some(cycle) = has_cycle(next, graph, state, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node.to_string(), 2);
    None
}

#[test]
fn module_dependency_graph_is_acyclic_and_layered() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_root, &mut rs_files);

    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in rs_files {
        if is_test_only_file(&file) {
            continue;
        }
        let Some(mod_name) = parse_top_level_module(&src_root, &file) else {
            continue;
        };
        let content = fs::read_to_string(&file).expect("read src file");
        let (prod, _) = split_production_and_test_module(&content);
        let deps = extract_crate_deps(prod, &mod_name);
        graph.entry(mod_name).or_default().extend(deps);
    }

    let mut state = BTreeMap::new();
    let mut stack = Vec::new();
    let nodes: Vec<String> = graph.keys().cloned().collect();
    for node in nodes {
        if state.get(&node).copied().unwrap_or(0) == 0
            && let Some(cycle) = has_cycle(&node, &graph, &mut state, &mut stack)
        {
            panic!("Circular crate:: module dependency detected: {cycle:?}");
        }
    }

    let assert_disjoint = |module: &str, forbidden: &[&str]| {
        let deps = graph.get(module).cloned().unwrap_or_default();
        for f in forbidden {
            assert!(
                !deps.contains(*f),
                "Layering violation: `{module}` must not depend on `{f}` (deps={deps:?})"
            );
        }
    };

    for leaf in [
        "model",
        "text_util",
        "context_filter",
        "security",
        "structured_config",
        "filters",
        "ast_filter",
        "rule_pack",
        "triage",
    ] {
        assert_disjoint(
            leaf,
            &[
                "rules",
                "extractors",
                "scanner",
                "web",
                "reveal",
                "fast_walk",
            ],
        );
    }
    assert_disjoint(
        "targets",
        &[
            "rules",
            "extractors",
            "scanner",
            "web",
            "reveal",
            "triage",
            "fast_walk",
        ],
    );
    for infra in ["fast_walk", "reveal", "sha256"] {
        assert_disjoint(
            infra,
            &[
                "rules",
                "extractors",
                "scanner",
                "web",
                "triage",
                "ast_filter",
            ],
        );
    }
    assert_disjoint(
        "rules",
        &[
            "extractors",
            "scanner",
            "web",
            "reveal",
            "triage",
            "fast_walk",
        ],
    );
    assert_disjoint("extractors", &["scanner", "web", "reveal", "triage"]);
    assert_disjoint("scanner", &["web", "reveal"]);
}

#[test]
fn no_personal_or_vendor_hardcodings_in_source_or_tests() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut rs_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut rs_files);
    collect_rs_files(&manifest_dir.join("tests"), &mut rs_files);

    let forbidden = [
        concat!("ab", "yss"),
        concat!("버스 ", "정류장"),
        concat!("ahn", "lab"),
        concat!("npro", "tect"),
        concat!("wiz", "vera"),
        concat!("sign", "korea"),
        concat!("coding", "_agent"),
        concat!("anti", "gravity"),
    ];

    for file in rs_files {
        let lower = fs::read_to_string(&file)
            .expect("read rs file")
            .to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "Forbidden personal/vendor string `{needle}` found in {}",
                file.display()
            );
        }
    }
}
