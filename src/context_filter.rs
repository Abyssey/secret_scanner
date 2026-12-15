//! Transparent, deterministic context filter for secret candidates.
//!
//! Combines Concrete Syntax Tree (CST) position, file surface kind, key-name strength,
//! Shannon entropy, and natural-language bigram/identifier checks without opaque weights
//! or external tokenizer lookup tables.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    ShellHistory,
    RemoteTool,
    EnvOrConfig,
    StructuredNode,
    MemoApp,
    SourceCode,
    UserDocument,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySignal {
    ExplicitSecretKey,
    AmbiguousKey,
    Unlabeled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstContext {
    Comment,
    NonLiteralCode,
    TestScope,
    StringLiteralAssignment,
    Assignment,
    StructuredCredentialNode,
    PlainText,
}

#[derive(Debug, Clone, Copy)]
pub struct CandidateContext<'a> {
    pub value: &'a str,
    pub shannon_entropy: f32,
    pub surface: SurfaceKind,
    pub key_signal: KeySignal,
    pub ast_context: AstContext,
    pub has_id_anchor: bool,
    pub has_service_anchor: bool,
    pub was_quoted: bool,
}

/// Unique high-frequency English ASCII letter bigrams used solely to estimate
/// whether a candidate string resembles natural-language words or identifiers.
pub const TOP_BIGRAMS: &[&str] = &[
    "ac", "ad", "al", "am", "an", "ap", "ar", "as", "at", "au", "ba", "be", "bl", "bo", "br", "bu",
    "by", "ca", "ce", "ch", "ci", "cl", "co", "cr", "ct", "cu", "da", "de", "di", "do", "dr", "du",
    "ea", "ec", "ed", "ee", "ef", "el", "em", "en", "eo", "ep", "er", "es", "et", "eu", "ev", "ex",
    "fa", "fe", "fi", "fl", "fo", "fr", "fu", "ga", "ge", "gh", "gi", "gl", "go", "gr", "gu", "ha",
    "he", "hi", "ho", "hu", "ia", "ic", "id", "ie", "if", "ig", "il", "im", "in", "io", "ir", "is",
    "it", "iv", "ke", "ki", "la", "le", "li", "ll", "lo", "lu", "ly", "ma", "me", "mi", "mo", "mp",
    "mu", "na", "nc", "nd", "ne", "ng", "ni", "no", "ns", "nt", "nu", "oa", "ob", "oc", "of", "og",
    "ol", "om", "on", "oo", "op", "or", "os", "ot", "ou", "ov", "ow", "pa", "pe", "ph", "pl", "po",
    "pr", "ps", "pu", "qu", "ra", "rd", "re", "ri", "rk", "rl", "rm", "rn", "ro", "rr", "rs", "rt",
    "ru", "ry", "sa", "sc", "se", "sh", "si", "sk", "sl", "sm", "so", "sp", "ss", "st", "su", "sy",
    "ta", "te", "th", "ti", "to", "tr", "tt", "tu", "ty", "ua", "ul", "um", "un", "up", "ur", "us",
    "ut", "va", "ve", "vi", "vo", "wa", "we", "wh", "wi", "wo",
];

fn has_ascii_vowel(b: u8) -> bool {
    matches!(
        b.to_ascii_lowercase(),
        b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
    )
}

/// Estimates how closely `value` resembles natural English prose or identifier words (`0.0..=1.0`).
pub fn english_word_likeness(value: &str) -> f32 {
    let trimmed = value.trim();
    if trimmed.len() < 4 || !trimmed.is_ascii() {
        return 0.0;
    }

    let bytes = trimmed.as_bytes();
    let alpha_count = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let digit_count = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    let symbol_count = bytes
        .iter()
        .filter(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-' | b'.' | b' '))
        .count();

    if alpha_count < 4 || symbol_count > 1 {
        return 0.0;
    }
    let alpha_ratio = alpha_count as f32 / bytes.len() as f32;
    if alpha_ratio < 0.72 {
        return 0.0;
    }

    let vowel_count = bytes.iter().filter(|&&b| has_ascii_vowel(b)).count();
    let vowel_ratio = vowel_count as f32 / alpha_count as f32;
    if !(0.18..=0.65).contains(&vowel_ratio) {
        return 0.1;
    }

    let mut letter_pairs = 0usize;
    let mut bigram_hits = 0usize;
    for win in bytes.windows(2) {
        if win[0].is_ascii_alphabetic() && win[1].is_ascii_alphabetic() {
            letter_pairs += 1;
            let pair = [win[0].to_ascii_lowercase(), win[1].to_ascii_lowercase()];
            if let Ok(pair_str) = std::str::from_utf8(&pair)
                && TOP_BIGRAMS.binary_search(&pair_str).is_ok()
            {
                bigram_hits += 1;
            }
        }
    }

    if letter_pairs == 0 {
        return 0.0;
    }
    let bigram_ratio = bigram_hits as f32 / letter_pairs as f32;
    let digit_penalty = if digit_count > 0 { 0.22 } else { 0.0 };
    let symbol_penalty = if symbol_count > 0 { 0.25 } else { 0.0 };

    (bigram_ratio * 0.85 + alpha_ratio * 0.25 - digit_penalty - symbol_penalty).clamp(0.0, 1.0)
}

/// Returns `true` when `value` looks like a multi-word natural-language identifier
/// (e.g., `application_configuration_service`, `GetUserAccountSettings`, `default-config-value`)
/// rather than a credential or password.
pub fn is_natural_language_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 8 || !trimmed.is_ascii() {
        return false;
    }

    // Any digits or special secret symbols disqualify a string as a pure natural-language identifier.
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_strong_symbol = trimmed
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-' | b'.' | b'/' | b' '));
    if has_digit || has_strong_symbol {
        return false;
    }

    // Preserve structured token prefixes.
    if trimmed.contains("sk-")
        || trimmed.contains("ghp_")
        || trimmed.contains("gho_")
        || trimmed.contains("AKIA")
    {
        return false;
    }

    // Split on common code identifier boundaries (`_`, `-`, `.`, `/`) and camelCase transitions
    // strictly by slicing offsets without heap allocations.
    let mut seg_count = 0usize;
    let mut valid_words = 0usize;
    let mut seg_start = 0usize;
    let mut prev_lower = false;
    let bytes = trimmed.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'_' | b'-' | b'.' | b'/' | b' ') {
            if idx > seg_start {
                let seg = &trimmed[seg_start..idx];
                seg_count += 1;
                if seg.len() >= 4 && english_word_likeness(seg) >= 0.55 {
                    valid_words += 1;
                }
            }
            seg_start = idx + 1;
            prev_lower = false;
            continue;
        }
        if b.is_ascii_uppercase() && prev_lower && idx - seg_start >= 2 {
            let seg = &trimmed[seg_start..idx];
            seg_count += 1;
            if seg.len() >= 4 && english_word_likeness(seg) >= 0.55 {
                valid_words += 1;
            }
            seg_start = idx;
        }
        prev_lower = b.is_ascii_lowercase();
    }
    if bytes.len() > seg_start {
        let seg = &trimmed[seg_start..];
        seg_count += 1;
        if seg.len() >= 4 && english_word_likeness(seg) >= 0.55 {
            valid_words += 1;
        }
    }

    if seg_count >= 2 && valid_words * 2 >= seg_count && valid_words >= 2 {
        return true;
    }

    // Single long alphabetic camel/lowercase identifier without digits or symbols
    trimmed.len() >= 12
        && trimmed.bytes().all(|b| b.is_ascii_alphabetic())
        && english_word_likeness(trimmed) >= 0.68
}

/// Deterministic context decision for secret candidates extracted by regex or structured parsers.
pub fn is_likely_real_secret(ctx: &CandidateContext<'_>) -> bool {
    if matches!(
        ctx.ast_context,
        AstContext::Comment | AstContext::NonLiteralCode | AstContext::TestScope
    ) {
        return false;
    }

    let trimmed = ctx.value.trim();
    if trimmed.is_empty() {
        return false;
    }

    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = trimmed
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-' | b'.'));
    let word_likeness = english_word_likeness(trimmed);
    let nat_ident = is_natural_language_identifier(trimmed);

    // Reject pure natural-language identifiers (no digits, no special secret symbols).
    if nat_ident && !has_digit && !has_symbol {
        return false;
    }

    // Strong contextual surfaces with explicit keys or anchors
    let high_trust_surface = matches!(
        ctx.surface,
        SurfaceKind::ShellHistory
            | SurfaceKind::RemoteTool
            | SurfaceKind::EnvOrConfig
            | SurfaceKind::MemoApp
            | SurfaceKind::StructuredNode
    );

    if ctx.ast_context == AstContext::StructuredCredentialNode {
        if word_likeness >= 0.78 && !has_digit && !has_symbol && ctx.shannon_entropy < 3.4 {
            return false;
        }
        return true;
    }

    match ctx.key_signal {
        KeySignal::ExplicitSecretKey => {
            if ctx.surface == SurfaceKind::SourceCode {
                if !ctx.was_quoted && !has_digit && !has_symbol {
                    return false;
                }
                if word_likeness >= 0.75 && !has_digit && !has_symbol {
                    return false;
                }
                return ctx.shannon_entropy >= 2.6 || has_digit && has_symbol;
            }
            if high_trust_surface || ctx.has_id_anchor || ctx.has_service_anchor {
                return !(word_likeness >= 0.80
                    && !has_digit
                    && !has_symbol
                    && ctx.shannon_entropy < 3.1);
            }
            ctx.shannon_entropy >= 2.3 || (has_digit && has_symbol)
        }
        KeySignal::AmbiguousKey => {
            if ctx.surface == SurfaceKind::SourceCode {
                if !ctx.was_quoted || (!has_digit && !has_symbol) {
                    return false;
                }
                if word_likeness >= 0.65 && !has_symbol {
                    return false;
                }
                return ctx.shannon_entropy >= 3.1;
            }
            if ctx.has_id_anchor || ctx.has_service_anchor {
                return !nat_ident && ctx.shannon_entropy >= 2.2;
            }
            if high_trust_surface {
                return !nat_ident
                    && !(word_likeness >= 0.72 && !has_digit && !has_symbol)
                    && (ctx.shannon_entropy >= 2.8 || (has_digit && has_symbol));
            }
            (has_digit || has_symbol) && ctx.shannon_entropy >= 3.1 && word_likeness < 0.65
        }
        KeySignal::Unlabeled => {
            if ctx.surface == SurfaceKind::SourceCode {
                return false;
            }
            (ctx.has_id_anchor || ctx.has_service_anchor)
                && !nat_ident
                && (has_digit || has_symbol)
                && ctx.shannon_entropy >= 2.4
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_bigrams_table_is_sorted_and_unique() {
        assert!(!TOP_BIGRAMS.is_empty());
        for pair in TOP_BIGRAMS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "TOP_BIGRAMS must be strictly sorted and deduplicated: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn english_word_likeness_distinguishes_prose_from_random_secrets() {
        assert!(english_word_likeness("configuration") > 0.65);
        assert!(english_word_likeness("authentication") > 0.65);
        assert!(english_word_likeness("xK9#mQ2!pL7@wR") < 0.25);
        assert!(english_word_likeness("a8f3k9m2p5x7z1c4") < 0.25);
    }

    #[test]
    fn natural_language_identifier_blocks_code_names_but_keeps_passwords() {
        assert!(is_natural_language_identifier(
            "application_configuration_service"
        ));
        assert!(is_natural_language_identifier("GetUserAccountSettings"));
        assert!(is_natural_language_identifier("default-database-endpoint"));
        assert!(!is_natural_language_identifier("f14_bigdata1_741_pwd!"));
        assert!(!is_natural_language_identifier("xK9#mQ2!pL7@wR"));
        assert!(!is_natural_language_identifier("ww111"));
        assert!(!is_natural_language_identifier("Pass#2026!Secure"));
        assert!(!is_natural_language_identifier("JwtSigningProdSecret_9988"));
        assert!(!is_natural_language_identifier("EncKeyAlphaBetaGamma_2026"));
    }

    #[test]
    fn context_filter_respects_ast_surface_and_key_signals() {
        assert!(!is_likely_real_secret(&CandidateContext {
            value: "RealLookingPass#2026!",
            shannon_entropy: 3.9,
            surface: SurfaceKind::SourceCode,
            key_signal: KeySignal::ExplicitSecretKey,
            ast_context: AstContext::Comment,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted: true,
        }));

        assert!(!is_likely_real_secret(&CandidateContext {
            value: "user_authentication_manager",
            shannon_entropy: 3.8,
            surface: SurfaceKind::SourceCode,
            key_signal: KeySignal::AmbiguousKey,
            ast_context: AstContext::StringLiteralAssignment,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted: true,
        }));

        assert!(is_likely_real_secret(&CandidateContext {
            value: "Zx9!kP4@mQ7#vL2$",
            shannon_entropy: 4.0,
            surface: SurfaceKind::SourceCode,
            key_signal: KeySignal::ExplicitSecretKey,
            ast_context: AstContext::StringLiteralAssignment,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted: true,
        }));

        assert!(is_likely_real_secret(&CandidateContext {
            value: "ww111",
            shannon_entropy: 1.5,
            surface: SurfaceKind::UserDocument,
            key_signal: KeySignal::ExplicitSecretKey,
            ast_context: AstContext::PlainText,
            has_id_anchor: true,
            has_service_anchor: false,
            was_quoted: false,
        }));
    }
}
