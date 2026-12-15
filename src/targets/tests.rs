use super::catalog::{WINDOWS_LOCAL_TARGET_SUBPATHS, WINDOWS_ROAMING_TARGET_SUBPATHS};
use super::platform::parse_wsl_local_drives_from_mounts;
use super::*;

#[test]
fn skips_system_and_build_caches_but_keeps_git_config() {
    assert!(should_skip_dir(Path::new("/home/user/proj/node_modules")));
    assert!(should_skip_dir(Path::new("/mnt/c/Windows")));
    assert!(should_skip_dir(Path::new("/home/user/repo/.git/objects")));
    assert!(should_skip_dir(Path::new("/home/user/.m2/repository")));
    assert!(should_skip_dir(Path::new("/home/user/pkg/foo.egg-info")));
    assert!(should_skip_dir(Path::new("/home/user/.gemini/logs")));
    assert!(should_skip_dir(Path::new("/home/user/.gemini/tmp")));
    assert!(should_skip_dir(Path::new(
        "/home/user/.gemini/config/skills"
    )));
    assert!(should_skip_dir(Path::new("/home/user/.gemini/brain")));
    assert!(!should_skip_dir(Path::new("/home/user/.gemini/auth")));
    assert!(should_skip_dir(Path::new("/home/user/.claude/projects")));
    assert!(should_skip_dir(Path::new("/home/user/.codex/sessions")));
    assert!(should_skip_dir(Path::new("/home/user/.cursor/extensions")));
    assert!(should_skip_dir(Path::new("/home/user/.vscode/extensions")));
    assert!(!should_skip_dir(Path::new("/home/user/repo/.git")));
    assert!(!should_skip_dir(Path::new("/home/user/.gemini")));
    assert!(!should_skip_dir(Path::new("/home/user/.claude")));
    assert!(!should_skip_dir(Path::new("/home/user/.codex")));
    assert!(!should_skip_dir(Path::new("/home/user/.cursor")));
    assert!(!should_skip_dir(Path::new("/home/user/.ssh")));
    assert!(!should_skip_dir(Path::new("/home/user/Desktop")));
    assert!(!should_skip_dir(Path::new("/home/user/.config/gh")));
    assert!(!should_skip_dir(Path::new("/home/user/.config/rclone")));
    assert!(!should_skip_dir(Path::new("/home/user/task")));
    assert!(should_skip_dir(Path::new("/home/user/.vscode-server")));
    assert!(should_skip_dir(Path::new("/home/user/.local/opt")));
    assert!(should_skip_dir(Path::new("/home/user/.local/share/uv")));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Programs"
    )));
    assert!(should_skip_dir(Path::new("/home/user/.cargo/registry")));
    assert!(should_skip_dir(Path::new(
        "/home/user/.config/Code/User/workspaceStorage"
    )));
    assert!(should_skip_dir(Path::new("/tmp")));
    assert!(!should_skip_dir(Path::new("/home/user/Desktop/temp")));
    assert!(!should_skip_dir(Path::new("/home/user/Downloads/tmp")));
    assert!(!should_skip_dir(Path::new("/home/user/.cargo")));

    assert!(should_skip_dir(Path::new("/mnt/c/Recovery")));
    assert!(!should_skip_dir(Path::new("/mnt/d/$Recycle.Bin")));
    assert!(should_skip_dir(Path::new(
        "/mnt/d/System Volume Information"
    )));
    assert!(should_skip_dir(Path::new("/mnt/c/Windows.old")));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages/SpotifyAB.SpotifyMusic_zpdnekdrzrea0"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe/LocalState"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/Code/Backups"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Microsoft/OneNote/16.0/Backup"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Microsoft/Edge"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalCache"
    )));
    assert!(!should_skip_dir(Path::new("/mnt/d/업무")));
    assert!(!should_skip_dir(Path::new("/mnt/d/Projects")));
    assert!(!should_skip_dir(Path::new("/mnt/c/work")));

    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Application Data"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/Local Settings"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Google"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/Microsoft/Teams"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/Code/CachedExtensionVSIXs"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Docker"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Local/Temp/lsa_test/Desktop"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/FileZilla"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/AppData/Roaming/Code/User"
    )));

    assert!(should_skip_dir(Path::new(
        "/home/user/.remote-ide/extensions"
    )));
    assert!(should_skip_dir(Path::new(
        "/mnt/c/Users/User/.remote-ide/extensions"
    )));
    assert!(should_skip_dir(Path::new("/home/user/.zed/extensions")));
    assert!(should_skip_dir(Path::new(
        "/home/user/.remote-ide-server/bin"
    )));
    assert!(should_skip_dir(Path::new(
        "/home/user/.remote-ide-server/extensions"
    )));
    assert!(should_skip_dir(Path::new(
        "/home/user/.remote-ide-server/data"
    )));
    assert!(!should_skip_dir(Path::new("/home/user/.remote-ide-server")));
    assert!(!should_skip_dir(Path::new("/home/user/.mcp-server")));
    assert!(!should_skip_dir(Path::new("/home/user/.mcp-server/data")));
    assert!(!should_skip_dir(Path::new("/home/user/.auth-server/bin")));
    assert!(!should_skip_dir(Path::new("/home/user/.vault-server/data")));
    assert!(!should_skip_dir(Path::new(
        "/home/user/repo/users/alice/.custom/extensions"
    )));
    assert!(should_skip_dir(Path::new(
        "//wsl.localhost/Ubuntu/home/devuser/.remote-ide-server/bin"
    )));
    assert!(should_skip_dir(Path::new(
        "//wsl.localhost/Ubuntu/root/.remote-ide-server/extensions"
    )));
    #[cfg(windows)]
    {
        assert!(should_skip_dir(Path::new(
            r"\\wsl.localhost\Ubuntu\home\devuser\.remote-ide-server\bin"
        )));
        assert!(should_skip_dir(Path::new(
            r"\\wsl.localhost\Ubuntu\root\.remote-ide-server\extensions"
        )));
    }
    assert!(should_skip_dir(Path::new("/home/user/.agents/skills")));
    assert!(!should_skip_dir(Path::new("/home/user/.agents")));
    assert!(!should_skip_dir(Path::new("/home/user/.agents/auth")));
    assert!(!should_skip_dir(Path::new("/home/user/Desktop/extensions")));
    assert!(!should_skip_dir(Path::new("/home/user/.config/extensions")));
    assert!(!should_skip_dir(Path::new("/home/user/.azure/extensions")));
    assert!(!should_skip_dir(Path::new("/home/user/.docker/extensions")));
    assert!(!should_skip_dir(Path::new(
        "/home/user/projects/myapp/.github/extensions"
    )));
    assert!(!should_skip_dir(Path::new(
        "/home/user/projects/app/extensions"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/ProgramData/PostgreSQL/16/data/log"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/ProgramData/Jenkins/logs"
    )));
    assert!(!should_skip_dir(Path::new(
        "/mnt/c/ProgramData/SomeVendor/config"
    )));

    let sample_mounts = "\
C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n\
D:\\134 /mnt/d 9p rw,noatime,aname=drvfs;path=D:\\;uid=1000 0 0\n\
\\\\server\\share /mnt/z 9p rw,noatime,aname=drvfs;path=\\\\server\\share;uid=1000 0 0\n\
drivers /usr/lib/wsl/drivers 9p ro,nosuid 0 0\n";
    let parsed = parse_wsl_local_drives_from_mounts(sample_mounts);
    assert_eq!(
        parsed,
        vec![PathBuf::from("/mnt/c"), PathBuf::from("/mnt/d")]
    );
}

#[test]
fn identifies_test_source_files_without_skipping_docs_or_envs() {
    assert!(is_test_source_file(Path::new(
        "/mnt/c/Users/User/Desktop/Dev/project/tests/test_internal_git.py"
    )));
    assert!(is_test_source_file(Path::new(
        "/home/user/app/src/auth.spec.ts"
    )));
    assert!(is_test_source_file(Path::new("/home/user/app/conftest.py")));

    assert!(!is_test_source_file(Path::new(
        "/home/user/app/tests/비밀번호.txt"
    )));
    assert!(!is_test_source_file(Path::new("/home/user/app/tests/.env")));
    assert!(!is_test_source_file(Path::new(
        "/home/user/Desktop/새 텍스트 문서.txt"
    )));
    assert!(!is_test_source_file(Path::new(
        "/home/user/app/src/main.rs"
    )));
}

#[test]
fn parses_wsl_distro_lists_and_cleans_unc_verbatim_paths() {
    let mut utf16_bom: Vec<u8> = vec![0xFF, 0xFE];
    for cu in
        "Ubuntu\r\ndocker-desktop\r\ndocker-desktop-data\r\nDebian\r\nUbuntu\r\n".encode_utf16()
    {
        utf16_bom.extend_from_slice(&cu.to_le_bytes());
    }
    assert_eq!(
        parse_wsl_distro_list(&utf16_bom),
        vec!["Ubuntu".to_string(), "Debian".to_string()]
    );

    let mut utf16_no_bom = Vec::new();
    for cu in "Ubuntu-24.04\r\n\0docker-desktop\r\n".encode_utf16() {
        utf16_no_bom.extend_from_slice(&cu.to_le_bytes());
    }
    assert_eq!(
        parse_wsl_distro_list(&utf16_no_bom),
        vec!["Ubuntu-24.04".to_string()]
    );

    let utf8 = b"docker-desktop-data\nKali\nubuntu\n";
    assert_eq!(
        parse_wsl_distro_list(utf8),
        vec!["Kali".to_string(), "ubuntu".to_string()]
    );

    assert_eq!(
        clean_display_path(Path::new(r"\\?\UNC\wsl.localhost\Ubuntu\home\devuser\.env")),
        r"\\wsl.localhost\Ubuntu\home\devuser\.env"
    );
}

#[test]
fn allows_new_sticky_notes_and_onenote_paths_while_pruning_office_caches() {
    for root in ["/mnt/c/Users/User", r"C:\Users\User"] {
        let sep = if root.contains('\\') { "\\" } else { "/" };
        let p = |rel: &str| format!("{root}{sep}{}", rel.replace('/', sep));

        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/OneNote/16.0/cache"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/16.0/OneNote"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/16.0/StickyNotes"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/StickyNotes"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalState"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/LocalCache"
        ))));
        assert!(!should_skip_dir(Path::new(&p(
            "AppData/Roaming/Microsoft/Sticky Notes"
        ))));

        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/OTele"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/16.0/OfficeFileCache"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/16.0/WebServiceCache"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Office/16.0/Wef"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Microsoft/Edge/User Data/Default/cache"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Packages/Microsoft.Office.OneNote_8wekyb3d8bbwe/TempState"
        ))));
        assert!(should_skip_dir(Path::new(&p(
            "AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalCache"
        ))));
    }
}

#[test]
fn macos_containers_allow_stickies_only_and_shell_junctions_are_home_scoped() {
    assert!(!should_skip_dir(Path::new(
        "/Users/devuser/Library/Containers"
    )));
    assert!(!should_skip_dir(Path::new(
        "/Users/devuser/Library/Containers/com.apple.Stickies/Data/Library/Stickies"
    )));
    assert!(should_skip_dir(Path::new(
        "/Users/devuser/Library/Containers/com.apple.Safari"
    )));
    assert!(should_skip_dir(Path::new("/Users/devuser/Library/Caches")));

    assert!(!should_skip_dir(Path::new(
        "/mnt/c/Users/User/Desktop/templates"
    )));
    assert!(!should_skip_dir(Path::new(
        "/home/devuser/projects/app/templates"
    )));
    assert!(should_skip_dir(Path::new("/mnt/c/Users/User/Templates")));
    assert!(should_skip_dir(Path::new("/home/devuser/Templates")));
}

#[test]
fn appdata_target_catalog_matches_pruning_allowlists() {
    for sub in WINDOWS_ROAMING_TARGET_SUBPATHS {
        if sub.ends_with(".ini") {
            continue;
        }
        let dir = format!("/mnt/c/Users/User/AppData/Roaming/{sub}");
        assert!(
            !should_skip_dir(Path::new(&dir)),
            "Roaming catalog target {dir} would be pruned by should_skip_dir"
        );
    }
    for sub in WINDOWS_LOCAL_TARGET_SUBPATHS {
        let dir = format!("/mnt/c/Users/User/AppData/Local/{sub}");
        assert!(
            !should_skip_dir(Path::new(&dir)),
            "Local catalog target {dir} would be pruned by should_skip_dir"
        );
    }
}
