//! False-positive filtering primitives benchmarked against industry secret scanners:
//! - Yelp `detect-secrets` (`filters/heuristic.py`: sequential, templated, likely-id, indirect ref)
//! - Gitleaks (`[[allowlists]]` stopwords & entropy/boundary heuristics)
//! - TruffleHog (`IsKnownFalsePositive` local dummy credentials)

use crate::text_util::with_ascii_lower;

pub fn is_sequential_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.chars().count() < 6 || !trimmed.is_ascii() {
        return false;
    }

    let bytes = trimmed.as_bytes();

    // Repeated 1-3 character cycle (e.g., "123123123", "ababab") without heap allocation
    for unit in 1..=3usize {
        if bytes.len() >= unit * 2
            && bytes
                .chunks(unit)
                .all(|c| c.eq_ignore_ascii_case(&bytes[..unit][..c.len()]))
        {
            return true;
        }
    }

    if bytes.len() > 26 {
        return false;
    }
    let mut lower_buf = [0u8; 26];
    for (dst, &src) in lower_buf[..bytes.len()].iter_mut().zip(bytes) {
        *dst = src.to_ascii_lowercase();
    }
    let lower = std::str::from_utf8(&lower_buf[..bytes.len()]).unwrap_or("");

    const SEQUENCES: &[&str] = &[
        "01234567890",
        "09876543210",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiop",
        "poiuytrewq",
        "asdfghjkl",
        "lkjhgfdsa",
        "zxcvbnm",
        "mnbvcxz",
    ];
    SEQUENCES.iter().any(|seq| seq.contains(lower))
}

pub fn is_templated_secret(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }

    if (trimmed.len() >= 3 && trimmed.starts_with('{') && trimmed.ends_with('}'))
        && !trimmed.starts_with("{{")
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.is_empty()
            && inner.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b'[' | b']')
            })
        {
            return true;
        }
    }

    if trimmed.starts_with('$')
        || (trimmed.starts_with("{{") && trimmed.ends_with("}}"))
        || (trimmed.starts_with("${") && trimmed.ends_with('}'))
        || (trimmed.starts_with("%{") && trimmed.ends_with('}'))
        || (trimmed.starts_with("#{") && trimmed.ends_with('}'))
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.len() >= 3 && trimmed.starts_with('%') && trimmed.ends_with('%'))
    {
        return true;
    }

    // UPPER_SNAKE_CASE environment variable / constant name (e.g., OPENAI_API_KEY, DB_PASSWORD),
    // while avoiding false suppression of real uppercase alphanumeric passwords like SEOUL_2026.
    if trimmed.len() >= 6
        && trimmed.contains('_')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        const ENV_SUFFIXES: &[&str] = &[
            "_KEY",
            "_SECRET",
            "_TOKEN",
            "_PASSWORD",
            "_PASS",
            "_PWD",
            "_PW",
            "_AUTH",
            "_URL",
            "_URI",
            "_ID",
            "_HOST",
            "_PORT",
            "_USER",
            "_USERNAME",
            "_NAME",
            "_DIR",
            "_PATH",
            "_FILE",
            "_MODE",
            "_ENV",
            "_CREDENTIAL",
            "_CREDENTIALS",
            "_CERT",
            "_HEADER",
            "_PREFIX",
            "_SUFFIX",
            "_VAR",
            "_VALUE",
            "_HASH",
            "_POLICY",
        ];
        const ENV_PREFIXES: &[&str] = &[
            "AWS_",
            "GCP_",
            "AZURE_",
            "OPENAI_",
            "ANTHROPIC_",
            "GITHUB_",
            "GITLAB_",
            "SLACK_",
            "STRIPE_",
            "SUPABASE_",
            "DATABASE_",
            "POSTGRES_",
            "MYSQL_",
            "REDIS_",
            "NEXT_PUBLIC_",
            "VITE_",
            "REACT_APP_",
        ];
        return ENV_SUFFIXES.iter().any(|suf| trimmed.ends_with(suf))
            || ENV_PREFIXES.iter().any(|pre| trimmed.starts_with(pre));
    }

    false
}

pub fn is_likely_id_string(s: &str) -> bool {
    let trimmed = s.trim().trim_end_matches([',', ';', ')', ']', '}']);
    if (!trimmed.contains('-') && !trimmed.contains('_'))
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    let mut part_count = 0usize;
    let mut last_part = "";
    for part in trimmed.split(['-', '_']) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
        part_count += 1;
        last_part = part;
    }
    if part_count < 2 {
        return false;
    }
    part_count <= 3
        || trimmed.contains('_')
        || matches!(
            last_part,
            "key"
                | "id"
                | "token"
                | "secret"
                | "name"
                | "type"
                | "header"
                | "mode"
                | "code"
                | "field"
                | "slug"
                | "ref"
                | "path"
                | "url"
                | "uri"
        )
}

pub fn is_indirect_reference(val: &str, was_quoted: bool, is_source_code: bool) -> bool {
    let trimmed = val.trim();
    if is_call_or_subscript_ref(trimmed)
        || is_sigil_or_operator_ref(trimmed, was_quoted)
        || is_known_indirect_ident(trimmed, was_quoted, is_source_code)
    {
        return true;
    }
    if !was_quoted && is_unquoted_member_secret_attr(trimmed) {
        return true;
    }
    if !was_quoted && is_source_code {
        if trimmed.starts_with('&') || trimmed.starts_with('*') {
            return true;
        }
        return !trimmed.is_empty()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            && !trimmed.bytes().any(|b| b.is_ascii_digit());
    }
    false
}

fn is_call_or_subscript_ref(trimmed: &str) -> bool {
    if let Some((before, _)) = trimmed.split_once('(')
        && !before.is_empty()
        && before
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
    {
        return true;
    }
    if let Some((before, rest)) = trimmed.split_once('[')
        && !before.is_empty()
        && !rest.is_empty()
        && before
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return true;
    }
    false
}

fn is_sigil_or_operator_ref(trimmed: &str, was_quoted: bool) -> bool {
    trimmed.starts_with(['$', '-', '<', '{', '['])
        || (!was_quoted
            && (trimmed.starts_with(['(', '!'])
                || trimmed.contains("&&")
                || trimmed.contains("||")))
}

const INDIRECT_MEMBER_PREFIXES: &[&str] = &[
    "process.env.",
    "os.environ",
    "os.getenv",
    "env.",
    "getenv",
    "config.",
    "document.",
    "this.",
    "self.",
    "settings.",
    "creds.",
    "cfg.",
    "opts.",
    "params.",
    "req.",
    "ctx.",
    "args.",
    "props.",
    "state.",
];

fn is_known_indirect_ident(trimmed: &str, was_quoted: bool, is_source_code: bool) -> bool {
    with_ascii_lower(trimmed, |lower| {
        INDIRECT_MEMBER_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
            || (!was_quoted
                && matches!(
                    lower,
                    "function"
                        | "return"
                        | "const"
                        | "let"
                        | "var"
                        | "class"
                        | "async"
                        | "await"
                        | "typeof"
                        | "new"
                ))
            || matches!(
                lower,
                "true" | "false" | "null" | "none" | "undefined" | "string" | "number" | "boolean"
            )
            || (!was_quoted
                && is_source_code
                && matches!(
                    lower,
                    "str"
                        | "int"
                        | "float"
                        | "bool"
                        | "bytes"
                        | "any"
                        | "unknown"
                        | "object"
                        | "dict"
                        | "list"
                        | "vec"
                        | "option"
                        | "result"
                ))
    })
}

fn is_unquoted_member_secret_attr(trimmed: &str) -> bool {
    let clean = trimmed.trim_end_matches([',', ';', ')', ']', '}']);
    let Some((prefix, attr)) = clean.rsplit_once('.') else {
        return false;
    };
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && with_ascii_lower(attr, |attr_lower| {
            matches!(
                attr_lower,
                "key"
                    | "api_key"
                    | "apikey"
                    | "secret"
                    | "secret_key"
                    | "secretkey"
                    | "password"
                    | "passwd"
                    | "pwd"
                    | "pass"
                    | "token"
                    | "auth_token"
                    | "access_token"
                    | "access_key"
                    | "private_key"
                    | "client_secret"
            )
        })
}

fn is_short_stopword_match(secret: &str, token: &[u8]) -> bool {
    let bytes = secret.as_bytes();
    let tlen = token.len();
    if bytes.len() < tlen {
        return false;
    }
    for i in 0..=(bytes.len() - tlen) {
        let win = &bytes[i..i + tlen];
        if !win.eq_ignore_ascii_case(token) {
            continue;
        }
        let all_lower = win.iter().all(u8::is_ascii_lowercase);
        let all_upper = win.iter().all(u8::is_ascii_uppercase);
        let title_case =
            win[0].is_ascii_uppercase() && win[1..].iter().all(u8::is_ascii_lowercase);
        if !(all_lower || all_upper || title_case) {
            continue;
        }
        let left_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
        let right_alnum = i + tlen < bytes.len() && bytes[i + tlen].is_ascii_alphanumeric();
        if !left_alnum || !right_alnum {
            return true;
        }
        let camel_left = bytes[i - 1].is_ascii_lowercase() && win[0].is_ascii_uppercase();
        let camel_right = win[tlen - 1].is_ascii_lowercase() && bytes[i + tlen].is_ascii_uppercase();
        if camel_left || camel_right {
            return true;
        }
    }
    false
}

pub fn has_gitleaks_stopword(secret: &str) -> bool {
    const STOPWORDS: &[&str] = &[
        "example",
        "placeholder",
        "dummy",
        "your_api",
        "your_key",
        "your_secret",
        "your_token",
        "your_pass",
        "insert_here",
        "replace_me",
        "redacted",
        "not_a_real",
        "sample_key",
        "sample_secret",
        "test_key",
        "test_secret",
        "test_token",
        "test-key",
        "sk-test-",
        "sk-mock-",
        "sk-fake-",
        "sk-dummy-",
        "sk-example-",
        "aes-128",
        "aes-192",
        "aes-256",
        "sha-256",
        "sha-384",
        "sha-512",
        "rsa-2048",
        "rsa-4096",
        "tls-1.2",
        "tls-1.3",
        "wpa2-psk",
        "wpa3-sae",
        "utf-8",
        "utf-16",
        "hmac-sha256",
    ];
    is_short_stopword_match(secret, b"mock")
        || is_short_stopword_match(secret, b"fake")
        || with_ascii_lower(secret, |lower| {
            lower.starts_with("your-")
                || lower.starts_with("your_")
                || lower.starts_with("123456:abc")
                || lower.starts_with("canary")
                || lower.ends_with("-here")
                || lower.ends_with("_here")
                || STOPWORDS.iter().any(|w| lower.contains(w))
        })
}

pub fn is_local_dummy_db_uri(user: &str, pw: &str, host: &str) -> bool {
    let bare_host = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let is_local_or_example = matches!(
        bare_host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "example.com"
    );
    is_local_or_example && (user.eq_ignore_ascii_case(pw) || has_gitleaks_stopword(pw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_filters_sequences_but_preserves_mixed_secrets() {
        assert!(is_sequential_string("12345678"));
        assert!(is_sequential_string("0123456789"));
        assert!(is_sequential_string("abcdefgh"));
        assert!(is_sequential_string("qwertyui"));
        assert!(is_sequential_string("abababab"));

        assert!(!is_sequential_string("qwer1234!"));
        assert!(!is_sequential_string("abcd1234"));
        assert!(!is_sequential_string("blueSky99!"));
        assert!(!is_sequential_string(
            "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
        ));
    }

    #[test]
    fn templated_filters_placeholders_and_env_names_only() {
        assert!(is_templated_secret("{{API_KEY}}"));
        assert!(is_templated_secret("${DB_PASSWORD}"));
        assert!(is_templated_secret("{secret}"));
        assert!(is_templated_secret("{db_pass}"));
        assert!(is_templated_secret("<REDACTED>"));
        assert!(is_templated_secret("$SECRET_VALUE"));
        assert!(is_templated_secret("OPENAI_API_KEY"));
        assert!(is_templated_secret("AWS_SECRET_ACCESS_KEY"));

        assert!(!is_templated_secret("{not a placeholder!}"));
        assert!(!is_templated_secret("AKIA9999TESTKEY12345"));
        assert!(!is_templated_secret("SuperSecret!2026"));
    }

    #[test]
    fn likely_id_filters_lowercase_kebab_and_snake_names() {
        assert!(is_likely_id_string("qwen-api-key"));
        assert!(is_likely_id_string("gemini-api-key"));
        assert!(is_likely_id_string("my_secret_key"));
        assert!(is_likely_id_string("my-header-label"));
        assert!(is_likely_id_string("sample-config-key"));

        assert!(!is_likely_id_string(
            "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
        ));
        assert!(!is_likely_id_string("dev-pass-2026"));
        assert!(!is_likely_id_string("KorP@ss2026!"));
    }

    #[test]
    fn indirect_reference_detects_calls_indexing_and_code_vars() {
        assert!(is_indirect_reference(
            "os.getenv(\"OPENAI_API_KEY\")",
            false,
            true
        ));
        assert!(is_indirect_reference(
            "document.getElementById('key')",
            false,
            true
        ));
        assert!(is_indirect_reference("env[\"API_KEY\"]", false, true));
        assert!(is_indirect_reference("creds.api_key", false, true));
        assert!(is_indirect_reference("redis.password", false, true));
        assert!(is_indirect_reference("this.accessKey", false, true));
        assert!(is_indirect_reference("cfg.api_key", false, true));
        assert!(is_indirect_reference("chosen.api_key,", false, false));
        assert!(is_indirect_reference("&str", false, true));
        assert!(is_indirect_reference("str", false, true));

        assert!(!is_indirect_reference("S3cr3tP@ss99", true, true));
        assert!(!is_indirect_reference("S3cr3tP@ss99", false, false));
    }

    #[test]
    fn gitleaks_stopwords_and_local_dummy_db_uri_work() {
        assert!(has_gitleaks_stopword("sk-test-1234567890-001"));
        assert!(has_gitleaks_stopword("sk-example-key-demo"));
        assert!(has_gitleaks_stopword("your_api_key_here"));
        assert!(!has_gitleaks_stopword("AKIA9999TESTKEY12345"));
        assert!(!has_gitleaks_stopword("MegaTopSecretKey!2026#999"));

        assert!(is_local_dummy_db_uri("winappdbg", "winappdbg", "localhost"));
        assert!(is_local_dummy_db_uri(
            "postgres",
            "postgres",
            "127.0.0.1:5432"
        ));
        assert!(!is_local_dummy_db_uri(
            "admin",
            "S3cr3tP@ss99",
            "db.internal:5432"
        ));
        assert!(!is_local_dummy_db_uri(
            "admin",
            "ProdDbP@ss2026!",
            "127.0.0.1:5432"
        ));
    }
}
