use super::{
    FileOpenAction, classify_open_action, deepest_shell_reachable_dir, format_explorer_dir_raw_arg,
    format_explorer_select_raw_arg, needs_quoted_explorer_arg, normalize_windows_shell_path,
    to_win32_extended_path, validate_loopback_browser_url, win_parent_dir, wsl_to_windows_path,
};
use std::path::Path;

#[test]
fn classifies_open_actions_safely() {
    for txt in [
        ".env",
        ".env.local",
        "/home/u/.ssh/config",
        "deploy.bat",
        "setup.ps1",
        "helper.vbs",
        "app.js",
        "memo.txt",
        "mcp.json",
    ] {
        assert_eq!(
            classify_open_action(Path::new(txt)),
            FileOpenAction::TextEditor,
            "expected TextEditor for {txt}"
        );
    }
    for doc in ["accounts.xlsx", "report.hwp", "secret.pdf", "backup.zip"] {
        assert_eq!(
            classify_open_action(Path::new(doc)),
            FileOpenAction::DefaultViewer,
            "expected DefaultViewer for {doc}"
        );
    }
    for bin in [
        "tool.exe",
        "shortcut.lnk",
        "vault.kdbx",
        "draft.bin",
        "cert.p12",
        "plum.sqlite",
        "plum.sqlite-wal",
        "plum.sqlite-shm",
        "notes.one",
    ] {
        assert_eq!(
            classify_open_action(Path::new(bin)),
            FileOpenAction::RevealOnly,
            "expected RevealOnly for {bin}"
        );
    }
}

#[test]
fn converts_wsl_mnt_paths_without_subprocess() {
    assert_eq!(
        wsl_to_windows_path("/mnt/c/Users/User/Desktop/a b.txt").as_deref(),
        Some(r"C:\Users\User\Desktop\a b.txt")
    );
    assert_eq!(
        wsl_to_windows_path("/mnt/d/work").as_deref(),
        Some(r"D:\work")
    );
    assert_eq!(wsl_to_windows_path("/mnt/c").as_deref(), Some(r"C:\"));
    assert!(!wsl_to_windows_path("/mnt/longname/foo").is_some_and(|p| p.contains(r":\")));
    assert!(wsl_to_windows_path("relative/path.txt").is_none());
}

#[test]
fn normalizes_windows_shell_paths_for_unc_verbatim_and_mixed_slashes() {
    assert_eq!(
        normalize_windows_shell_path(Path::new(
            r"\\?\UNC\wsl.localhost\Ubuntu\home\devuser\.config\remote-ide\plugin-secrets.json"
        )),
        r"\\wsl.localhost\Ubuntu\home\devuser\.config\remote-ide\plugin-secrets.json"
    );
    assert_eq!(
        normalize_windows_shell_path(Path::new(
            r"\\wsl.localhost\Ubuntu\home\devuser/projects//sample_app/.env"
        )),
        r"\\wsl.localhost\Ubuntu\home\devuser\projects\sample_app\.env"
    );
    assert_eq!(
        normalize_windows_shell_path(Path::new(
            r"\\?\C:\Users\User\AppData\Local\Packages/Microsoft.StickyNotes/LocalState\"
        )),
        r"C:\Users\User\AppData\Local\Packages\Microsoft.StickyNotes\LocalState"
    );
    assert_eq!(normalize_windows_shell_path(Path::new(r"C:\")), r"C:\");
}

#[test]
fn computes_win_parents_and_deepest_shell_reachable_ancestor() {
    assert_eq!(
        win_parent_dir(r"\\wsl.localhost\Ubuntu\home\devuser\.env").as_deref(),
        Some(r"\\wsl.localhost\Ubuntu\home\devuser")
    );
    assert_eq!(
        win_parent_dir(r"\\wsl.localhost\Ubuntu\home").as_deref(),
        Some(r"\\wsl.localhost\Ubuntu")
    );
    assert_eq!(win_parent_dir(r"\\wsl.localhost\Ubuntu"), None);
    assert_eq!(win_parent_dir(r"C:\secret.txt").as_deref(), Some(r"C:\"));
    assert_eq!(win_parent_dir(r"C:\"), None);

    let long_path = format!(
        r"\\wsl.localhost\Ubuntu\home\devuser\{}\deep.env",
        vec!["d".repeat(45); 6].join(r"\")
    );
    assert!(long_path.encode_utf16().count() >= 259);
    let reachable = deepest_shell_reachable_dir(&long_path, false)
        .expect("deepest reachable ancestor expected");
    assert!(reachable.encode_utf16().count() < 259);
    assert!(reachable.starts_with(r"\\wsl.localhost\Ubuntu\home\devuser\"));
}

#[test]
fn formats_extended_and_quoted_explorer_args_safely() {
    let long_unc = format!(r"\\wsl.localhost\Ubuntu\home\devuser\{}", "a".repeat(250));
    assert!(to_win32_extended_path(&long_unc).starts_with(r"\\?\UNC\wsl.localhost\"));
    assert_eq!(
        to_win32_extended_path(r"\\wsl.localhost\Ubuntu\home\devuser\.env"),
        r"\\wsl.localhost\Ubuntu\home\devuser\.env"
    );

    assert!(needs_quoted_explorer_arg(
        r"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env"
    ));
    assert!(needs_quoted_explorer_arg(
        r"\\wsl.localhost\Ubuntu\tmp\hash#dir\a%20b&c=1.env"
    ));
    assert!(!needs_quoted_explorer_arg(
        r"\\wsl.localhost\Ubuntu\home\devuser\.config\remote-ide\plugin-secrets.json"
    ));

    assert_eq!(
        format_explorer_select_raw_arg(r"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env").as_deref(),
        Some(r#"/select,"\\wsl.localhost\Ubuntu\tmp\comma,dir\file.env""#)
    );
    assert_eq!(
        format_explorer_dir_raw_arg(r"\\wsl.localhost\Ubuntu\tmp\comma,dir").as_deref(),
        Some(r#""\\wsl.localhost\Ubuntu\tmp\comma,dir""#)
    );
    assert!(format_explorer_select_raw_arg("bad\"quote").is_none());
}

#[test]
fn validates_loopback_browser_urls_only() {
    assert!(validate_loopback_browser_url("http://127.0.0.1:8080/?token=abc").is_ok());
    assert!(validate_loopback_browser_url("https://example.com").is_err());
    assert!(validate_loopback_browser_url("file:///C:/Windows/System32/calc.exe").is_err());
    assert!(validate_loopback_browser_url("cmd.exe").is_err());
}
