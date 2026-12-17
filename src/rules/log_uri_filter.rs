use std::path::Path;

use crate::text_util::with_ascii_lower;

use super::jwt::JwtValidity;
use super::validators::starts_with_ascii_ci;

pub(crate) fn is_local_or_example_host(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    with_ascii_lower(bare, |lower| {
        matches!(
            lower,
            "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "example.com" | "host.docker.internal"
        ) || lower.ends_with(".example.com")
    })
}

pub(crate) fn find_real_pem_private_key(bytes: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = memchr::memmem::find(&bytes[pos..], b"-----BEGIN ") {
        let abs = pos + rel;
        let hdr_end = (abs + 48).min(bytes.len());
        if let Some(pk_rel) = memchr::memmem::find(&bytes[abs..hdr_end], b"PRIVATE KEY-----") {
            let bpos = skip_pem_header_gap(bytes, abs + pk_rel + "PRIVATE KEY-----".len());
            if has_valid_pem_base64_body(bytes, bpos) {
                return Some(abs);
            }
        }
        pos = abs + 11;
    }
    None
}

fn skip_pem_header_gap(bytes: &[u8], mut bpos: usize) -> usize {
    while bpos < bytes.len() {
        let b = bytes[bpos];
        if b.is_ascii_whitespace() {
            bpos += 1;
        } else if b == b'\\'
            && bytes.get(bpos + 1) == Some(&b'\\')
            && bytes
                .get(bpos + 2)
                .is_some_and(|&c| c == b'n' || c == b'r' || c == b't')
        {
            bpos += 3;
        } else if b == b'\\'
            && bytes
                .get(bpos + 1)
                .is_some_and(|&c| c == b'n' || c == b'r' || c == b't')
        {
            bpos += 2;
        } else {
            break;
        }
    }
    bpos
}

fn has_valid_pem_base64_body(bytes: &[u8], bpos: usize) -> bool {
    let body_prefix = &bytes[bpos..(bpos + 24).min(bytes.len())];
    let mut base64_count = 0usize;
    while bpos + base64_count < bytes.len()
        && (bytes[bpos + base64_count].is_ascii_alphanumeric()
            || matches!(bytes[bpos + base64_count], b'+' | b'/' | b'='))
    {
        base64_count += 1;
    }
    base64_count >= 16
        && !starts_with_ascii_ci(body_prefix, b"YOUR_")
        && !starts_with_ascii_ci(body_prefix, b"EXAMPLE")
        && !starts_with_ascii_ci(body_prefix, b"DUMMY")
        && !starts_with_ascii_ci(body_prefix, b"PLACEHOLDER")
}

pub(crate) fn is_diagnostic_log_file(path: &Path, ext: &str, file_name_lower: &str) -> bool {
    if ext == "log" || file_name_lower.contains(".log.") {
        return true;
    }
    let mut in_log_dir = false;
    let mut cur = path.parent();
    for _ in 0..2 {
        let Some(dir) = cur else {
            break;
        };
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("logs") || s.eq_ignore_ascii_case("log"))
        {
            in_log_dir = true;
            break;
        }
        cur = dir.parent();
    }
    if !in_log_dir {
        return false;
    }
    if matches!(ext, "trace" | "jsonl") {
        return true;
    }
    if ext != "json" {
        return false;
    }
    let stem = file_name_lower
        .strip_suffix(".json")
        .unwrap_or(file_name_lower);
    stem.split(['-', '_', '.', ' ']).any(|tok| {
        matches!(
            tok,
            "log"
                | "logs"
                | "trace"
                | "tracing"
                | "diag"
                | "diagnostics"
                | "telemetry"
                | "metric"
                | "metrics"
                | "perf"
        )
    })
}

pub(crate) fn line_has_local_ipc_arg(line: &str) -> bool {
    fn has_ci(hay: &[u8], needle: &[u8]) -> bool {
        hay.len() >= needle.len()
            && hay
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
    }
    let b = line.as_bytes();
    has_ci(b, b"--app-pid=")
        || has_ci(b, b"--app-port=")
        || has_ci(b, b"-app-port=")
        || has_ci(b, b"--remoting-auth-token=")
        || has_ci(b, b"--ipc-")
}

pub(crate) fn is_ephemeral_log_key(
    key_lower: &str,
    val: &str,
    jwt_v: JwtValidity,
    line_has_local_ipc: bool,
) -> bool {
    if jwt_v == JwtValidity::ActiveLongLivedOrPermanent
        || [
            "1//0", "rt.", "ya29.", "shpat_", "shpca_", "shpss_", "shppa_", "tskey-", "whsec_",
        ]
        .iter()
        .any(|p| val.starts_with(p))
    {
        return false;
    }
    let k = key_lower.trim_start_matches('-');
    let leaf = k.rsplit('.').next().unwrap_or(k);
    if key_lower.starts_with("--")
        && (matches!(k, "remoting-auth-token" | "remoting_auth_token")
            || k.ends_with("-remoting-auth-token")
            || k.ends_with("-remoting-token")
            || (k.ends_with("-auth-token") && line_has_local_ipc))
    {
        return true;
    }
    if is_ephemeral_leaf_or_telemetry_key(leaf, val, jwt_v) {
        return true;
    }
    matches!(
        leaf,
        "joinsecret"
            | "spectatesecret"
            | "matchsecret"
            | "presencesecret"
            | "lobbysecret"
            | "partysecret"
    )
}

fn is_ephemeral_leaf_or_telemetry_key(leaf: &str, val: &str, jwt_v: JwtValidity) -> bool {
    if matches!(
        leaf,
        "remoting-auth-token"
            | "remoting_auth_token"
            | "csrf-token"
            | "csrf_token"
            | "csrftoken"
            | "xsrf-token"
            | "xsrf_token"
            | "xsrftoken"
            | "id-token"
            | "id_token"
            | "idtoken"
            | "session-token"
            | "session_token"
            | "sessiontoken"
    ) {
        return true;
    }
    let is_short_ephemeral_shape = jwt_v == JwtValidity::ActiveShortLived
        || (val.len() <= 24
            && val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    is_short_ephemeral_shape
        && (matches!(
            leaf,
            "token"
                | "auth-token"
                | "auth_token"
                | "authtoken"
                | "access-token"
                | "access_token"
                | "accesstoken"
                | "refresh-token"
                | "refresh_token"
                | "refreshtoken"
        ) || leaf.ends_with("-auth-token")
            || leaf.ends_with("_auth_token")
            || leaf.ends_with("-session-token")
            || leaf.ends_with("_session_token"))
}

pub(crate) fn has_secret_query_param(lower: &str) -> bool {
    fn check_kv_segment(seg: &str) -> bool {
        [
            "key=",
            "token=",
            "secret=",
            "password=",
            "passwd=",
            "pwd=",
            "pass=",
            "pw=",
            "auth=",
            "jwt=",
            "bearer=",
            "sig=",
            "signature=",
            "credential=",
        ]
        .iter()
        .any(|pat| seg.contains(pat))
    }
    lower
        .split_once('?')
        .is_some_and(|(_, q)| check_kv_segment(q))
        || lower
            .split_once('#')
            .is_some_and(|(_, frag)| check_kv_segment(frag))
}

pub(crate) fn is_credentialless_uri(val: &str) -> bool {
    let Some((scheme, rest)) = val.split_once("://") else {
        return false;
    };
    if !(2..=24).contains(&scheme.len()) || rest.is_empty() {
        return false;
    }
    let sb = scheme.as_bytes();
    if !sb[0].is_ascii_lowercase()
        || !sb[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        })
    {
        return false;
    }
    if rest.contains('@')
        || rest.contains('?')
        || (rest.contains('#') && rest.contains('='))
        || (!rest.contains('/') && !rest.contains('.'))
    {
        return false;
    }
    let authority = rest.split(['/', ':', '#']).next().unwrap_or("");
    if authority.is_empty()
        || !authority.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return false;
    }
    rest.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'~' | b'%' | b'#')
    })
}

pub(crate) fn is_ai_cli_auth_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let candidate_name = with_ascii_lower(name, |lower| {
        matches!(
            lower,
            "auth.json"
                | "oauth_creds.json"
                | ".credentials.json"
                | "credentials.json"
                | ".claude.json"
                | "settings.json"
        ) || (lower.contains("oauth") && (lower.contains("token") || lower.contains("cred")))
    });
    if !candidate_name {
        return false;
    }
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm.ends_with("/.codex/auth.json")
        || norm.ends_with("/.gemini/oauth_creds.json")
        || norm.ends_with("/.claude/.credentials.json")
        || norm.ends_with("/.claude/credentials.json")
        || norm.ends_with("/.claude.json")
        || norm.ends_with("/.claude/settings.json")
        || norm.ends_with("/opencode/auth.json")
        || [
            "/.gemini/",
            "/.claude/",
            "/.codex/",
            "/.qwen/",
            "/opencode/",
        ]
        .iter()
        .any(|dir| {
            norm.contains(dir)
                && with_ascii_lower(name, |lower| {
                    lower.contains("oauth") && (lower.contains("token") || lower.contains("cred"))
                })
        })
}
