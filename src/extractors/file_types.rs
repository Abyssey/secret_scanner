use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

use crate::text_util::{path_bytes_contains_ci, with_ascii_lower, with_file_ext_lower};

use super::{encrypted, recycle_bin};

const SKIP_BINARY_EXTS: &[&str] = &[
    "tar",
    "gz",
    "tgz",
    "xz",
    "bz2",
    "zst",
    "lz4",
    "lzma",
    "br",
    "cab",
    "iso",
    "img",
    "dmg",
    "vhd",
    "vhdx",
    "vmdk",
    "qcow2",
    "whl",
    "nupkg",
    "deb",
    "rpm",
    "apk",
    "ipa",
    "msi",
    "exe",
    "dll",
    "so",
    "dylib",
    "sys",
    "drv",
    "ocx",
    "bin",
    "pyc",
    "pyo",
    "pyd",
    "class",
    "o",
    "obj",
    "a",
    "lib",
    "rlib",
    "rmeta",
    "pdb",
    "ilk",
    "exp",
    "wasm",
    "node",
    "dmp",
    "etl",
    "evtx",
    "pcap",
    "pcapng",
    "lnk",
    "ds_store",
    "chm",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
    "bmp",
    "ico",
    "cur",
    "ani",
    "tiff",
    "tif",
    "svg",
    "heic",
    "heif",
    "avif",
    "psd",
    "ai",
    "eps",
    "mp4",
    "mkv",
    "avi",
    "mov",
    "webm",
    "flv",
    "wmv",
    "m4v",
    "mp3",
    "wav",
    "flac",
    "ogg",
    "aac",
    "m4a",
    "opus",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "eot",
    "ttc",
    "fon",
    "sqlite",
    "sqlite3",
    "sqlite3-wal",
    "sqlite3-shm",
    "db",
    "db3",
    "db-wal",
    "db-shm",
    "sqlite-wal",
    "sqlite-shm",
    "wal",
    "shm",
    "mdb",
    "accdb",
    "idx",
    "pack",
    "parquet",
    "arrow",
    "npy",
    "npz",
    "pkl",
    "pickle",
    "pt",
    "pth",
    "onnx",
    "safetensors",
    "gguf",
    "h5",
    "hdf5",
    "p12",
    "pfx",
    "jks",
    "keystore",
    "der",
    "crl",
];

pub fn file_ext_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn is_target_note_sqlite(path: &Path) -> bool {
    let is_db_ext = with_file_ext_lower(path, |ext| {
        matches!(
            ext,
            "sqlite" | "sqlite-wal" | "sqlite3" | "sqlite3-wal" | "db" | "db-wal"
        )
    });
    if !is_db_ext {
        return false;
    }
    let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let (exact_note_db, is_office_telemetry_db) = with_ascii_lower(name_str, |name| {
        let exact = matches!(
            name,
            "plum.sqlite" | "plum.sqlite-wal" | "notestore.sqlite" | "notestore.sqlite-wal"
        ) || name.starts_with("notes.sdk");
        let otele = name.ends_with(".exe.db") || name.ends_with(".exe.db-wal");
        (exact, otele)
    });
    if is_office_telemetry_db {
        return false;
    }
    if exact_note_db {
        return true;
    }
    static NOTE_SQLITE_PATH_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let path_ac = NOTE_SQLITE_PATH_AC.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "microsoftstickynotes_",
                "microsoft.office.onenote_",
                "onenote",
                "stickynotes",
                "sticky notes",
                "microsoft/notes",
                "microsoft\\notes",
                "joplin",
                "smemo",
                "memoit",
                "group.com.apple.notes",
            ])
            .expect("valid note sqlite path AhoCorasick")
    });
    if !path_ac.is_match(path.as_os_str().as_encoded_bytes()) {
        return false;
    }
    crate::text_util::with_path_norm_lower(path, |lower| {
        lower.contains("/microsoft.microsoftstickynotes_")
            || lower.contains("/microsoft.office.onenote_")
            || lower.contains("/microsoft/onenote/")
            || lower.contains("/microsoft/stickynotes/")
            || lower.contains("/microsoft/sticky notes/")
            || lower.contains("/microsoft/notes/")
            || lower.contains("/microsoft/office/16.0/onenote/")
            || lower.contains("/microsoft/office/16.0/stickynotes/")
            || lower.contains("/microsoft/office/16.0/notes/")
            || lower.contains("/joplin/")
            || lower.contains("/joplin-desktop/")
            || lower.contains("/smemo/")
            || lower.contains("/memoit/")
            || lower.contains("/group.com.apple.notes/")
    })
}

pub(crate) fn companion_sqlite_path(path: &Path) -> Option<PathBuf> {
    let name_str = path.file_name()?.to_str()?;
    let lower_name = name_str.to_ascii_lowercase();
    if lower_name.ends_with("-wal") && name_str.len() > 4 {
        Some(path.with_file_name(&name_str[..name_str.len() - 4]))
    } else if lower_name.ends_with(".db")
        || lower_name.ends_with(".sqlite")
        || lower_name.ends_with(".sqlite3")
    {
        let mut os = path.as_os_str().to_os_string();
        os.push("-wal");
        Some(PathBuf::from(os))
    } else {
        None
    }
}

pub fn is_ide_backup_file(path: &Path) -> bool {
    if !(path_bytes_contains_ci(path, b"backups") || path_bytes_contains_ci(path, b"scratches")) {
        return false;
    }
    crate::text_util::with_path_norm_lower(path, |lower| {
        lower.contains("/code/backups/")
            || lower.contains("/cursor/backups/")
            || lower.contains("/windsurf/backups/")
            || (lower.contains("/jetbrains/") && lower.contains("/scratches/"))
    })
}

pub fn should_skip_content_open(path: &Path, ext: &str, include_encrypted: bool) -> bool {
    if recycle_bin::is_recycle_bin_index_file(path) {
        return true;
    }
    if is_lockfile_or_generated_artifact(path) {
        return true;
    }
    if is_notepad_tabstate_file(path, ext)
        || is_target_note_sqlite(path)
        || is_ide_backup_file(path)
    {
        return false;
    }
    is_skip_binary_ext(ext) || (!include_encrypted && encrypted::is_header_only_encrypted_ext(ext))
}

pub fn is_notepad_tabstate_file(path: &Path, ext: &str) -> bool {
    if ext != "bin" || !path_bytes_contains_ci(path, b"tabstate") {
        return false;
    }
    crate::text_util::with_path_norm_lower(path, |lower| {
        lower.contains("microsoft.windowsnotepad_") && lower.contains("/tabstate/")
    })
}

pub fn is_lockfile_or_generated_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    with_ascii_lower(name, |lower| {
        matches!(
            lower,
            "package-lock.json"
                | "npm-shrinkwrap.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "bun.lock"
                | "bun.lockb"
                | "cargo.lock"
                | "poetry.lock"
                | "uv.lock"
                | "composer.lock"
                | "gemfile.lock"
                | "pipfile.lock"
                | "flake.lock"
                | "podfile.lock"
                | "pubspec.lock"
                | "gradle.lockfile"
                | "mix.lock"
                | "go.sum"
        ) || lower.ends_with(".min.js")
            || lower.ends_with(".min.mjs")
            || lower.ends_with(".min.css")
            || lower.ends_with(".js.map")
            || lower.ends_with(".mjs.map")
            || lower.ends_with(".cjs.map")
            || lower.ends_with(".css.map")
            || lower.ends_with(".tsbuildinfo")
            || lower.ends_with(".d.ts")
            || lower.ends_with(".d.mts")
            || lower.ends_with(".d.cts")
    })
}

pub fn is_skip_binary_ext(ext: &str) -> bool {
    SKIP_BINARY_EXTS.contains(&ext)
}

pub(crate) fn is_always_structured_target(path: &Path, ext: &str) -> bool {
    ext == "tfstate"
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("config.json")
                    || n.eq_ignore_ascii_case("auth.json")
                    || n.to_ascii_lowercase().contains("mcp")
            })
}
