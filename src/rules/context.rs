use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::structured_config::is_structured_config_ext;
use crate::targets::is_manual_memo_priority_dir;

use super::filename::{
    is_allowed_extensionless_doc, is_excluded_doc_filename, is_explicit_pair_document_ext,
    is_memo_candidate_ext, is_personal_memo_app_section, is_source_code_ext,
    is_tabular_document_ext,
};
use super::log_uri_filter::{is_ai_cli_auth_file, is_diagnostic_log_file};
use super::validators::path_ext_lower;
use super::{ScanLineFlags, TextScanOptions};

pub(super) struct PreparedTextContext {
    pub(super) ext: String,
    pub(super) file_name_lower: String,
    pub(super) is_tabular: bool,
    pub(super) allow_heuristic_layers: bool,
    pub(super) allow_anchored_memo_in_default: bool,
    pub(super) is_compact_memo_surface: bool,
    pub(super) allow_explicit_pair_scan: bool,
    pub(super) is_structured: bool,
    pub(super) is_ai_cli: bool,
    pub(super) is_sticky_or_notepad_tab: bool,
    pub(super) in_priority_dir: bool,
    pub(super) is_programming_source: bool,
    pub(super) line_flags: ScanLineFlags,
}

pub(super) fn prepare_text_context(
    path: &Path,
    text: &str,
    opts: &TextScanOptions<'_>,
) -> PreparedTextContext {
    let ext = path_ext_lower(path);
    let file_name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    let is_shell_history = matches!(
        file_name_lower.as_str(),
        ".bash_history"
            | ".zsh_history"
            | "consolehost_history.txt"
            | "fish_history"
            | ".mysql_history"
            | ".psql_history"
            | ".rediscli_history"
    );
    let is_remote_tool = matches!(ext.as_str(), "xsh" | "xfp" | "rdg")
        || matches!(
            file_name_lower.as_str(),
            "sitemanager.xml"
                | "recentservers.xml"
                | "winscp.ini"
                | "mobaxterm.ini"
                | "confcons.xml"
        );
    let is_dotfile = file_name_lower.starts_with('.');
    let excluded_doc_name = is_excluded_doc_filename(&file_name_lower);
    let in_priority_dir = is_manual_memo_priority_dir(path);
    let needs_doc_path_md = ext == "md"
        && !is_dotfile
        && !excluded_doc_name
        && (opts.allow_wide_memo || is_explicit_pair_document_ext(&ext, opts.section_label));
    let is_doc_path_md = needs_doc_path_md && is_excluded_md_doc_path(path, in_priority_dir);
    let is_sticky_or_notepad_tab = opts
        .section_label
        .is_some_and(|s| s == "메모장 임시탭" || s.starts_with("Sticky Notes"));
    let ext_doc_ok = is_allowed_extensionless_doc(path, &ext, &file_name_lower);
    let allow_heuristic_layers = opts.allow_wide_memo
        && ext_doc_ok
        && !is_dotfile
        && !matches!(
            ext.as_str(),
            "log" | "xml" | "html" | "htm" | "json" | "jsonl"
        )
        && !excluded_doc_name
        && !is_doc_path_md
        && (ext != "md" || opts.file_size <= 8_192)
        && (opts.section_label.is_none()
            || is_personal_memo_app_section(opts.section_label)
            || opts.section_label.is_some_and(|s| s.starts_with("ZIP(")));
    let allow_anchored_memo_in_default =
        !allow_heuristic_layers && is_sticky_or_notepad_tab && text.len() <= 16_384;
    let is_compact_memo_surface = ext_doc_ok
        && ((opts.file_size <= 16_384 && is_memo_candidate_ext(&ext))
            || (opts.section_label.is_some() && text.len() <= 32_768))
        && (allow_heuristic_layers
            || allow_anchored_memo_in_default
            || !opts.custom_keywords.is_empty());
    let is_structured = is_structured_config_ext(&ext);
    let is_ai_cli = is_structured && is_ai_cli_auth_file(path);
    let is_programming_source = opts.section_label.is_none()
        && is_source_code_ext(&ext)
        && !matches!(ext.as_str(), "html" | "htm");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    PreparedTextContext {
        is_tabular: ext_doc_ok && is_tabular_document_ext(&ext, opts.section_label),
        allow_explicit_pair_scan: ext_doc_ok
            && is_explicit_pair_document_ext(&ext, opts.section_label)
            && !is_dotfile
            && !excluded_doc_name
            && !is_doc_path_md,
        is_compact_memo_surface,
        allow_heuristic_layers,
        allow_anchored_memo_in_default,
        is_structured,
        is_ai_cli,
        is_sticky_or_notepad_tab,
        in_priority_dir,
        is_programming_source,
        line_flags: ScanLineFlags {
            is_shell_history,
            is_remote_tool,
            is_diagnostic_log: is_diagnostic_log_file(path, &ext, &file_name_lower),
            now_secs,
        },
        ext,
        file_name_lower,
    }
}

pub(super) fn is_excluded_md_doc_path(path: &Path, in_priority_dir: bool) -> bool {
    let path_lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    path_lower.contains("/skills/")
        || path_lower.contains("/templates/")
        || path_lower.contains("/docs/archive/")
        || (!in_priority_dir && (path_lower.contains("/docs/") || path_lower.contains("/archive/")))
}
