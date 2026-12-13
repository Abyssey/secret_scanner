//! Betterleaks-style BPE Token Efficiency filter powered by `cl100k_base` (`bpe-openai`).
//! Replaces brittle pure-byte Shannon entropy cutoffs with LLM subword compression ratios:
//! natural-language words & UI identifiers compress into few BPE tokens (high efficiency >= 3.5),
//! whereas true random API keys/passwords fracture into many short tokens (low efficiency <= 2.8).

use std::sync::OnceLock;

use bpe_openai::Tokenizer;

static CL100K_TOKENIZER: OnceLock<&'static Tokenizer> = OnceLock::new();

#[inline]
fn tokenizer() -> &'static Tokenizer {
    CL100K_TOKENIZER.get_or_init(bpe_openai::cl100k_base)
}

/// Computes Betterleaks token efficiency: `byte_len / cl100k_token_count`.
/// Returns `0.0` for empty strings.
pub fn token_efficiency(candidate: &str) -> f32 {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    let normalized;
    let target = if trimmed.contains('\n') || trimmed.contains('\r') {
        normalized = trimmed.replace(['\r', '\n'], "");
        normalized.as_str()
    } else {
        trimmed
    };
    if target.is_empty() {
        return 0.0;
    }
    let count = tokenizer().count(target).max(1);
    target.len() as f32 / count as f32
}

/// Returns true when a long non-digit identifier compresses efficiently like normal
/// English/code prose rather than a high-randomness credential.
pub fn is_natural_language_token(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.len() < 12 || trimmed.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    token_efficiency(trimmed) >= 3.6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpe_efficiency_separates_prose_identifiers_from_random_secrets() {
        let prose = token_efficiency("authentication_required_header");
        let random_key = token_efficiency("xK9mP2qR7vL4zB8nW3cT5yH");
        assert!(
            prose > random_key + 1.0,
            "expected prose ({prose:.2}) >> random ({random_key:.2})"
        );
        assert!(is_natural_language_token("authentication_required_header"));
        assert!(!is_natural_language_token("xK9mP2qR7vL4zB8nW3cT5yH"));
    }
}
