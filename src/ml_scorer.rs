//! Pure-Rust offline contextual secret scorer (CredSweeper / Betterleaks inspired).
//! Combines BPE token efficiency, Shannon entropy, English/code bigram naturalness,
//! file surface risk, AST syntax node context, and key anchor strength without
//! runtime ML frameworks or outbound network calls.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    EnvOrConfig,
    StructuredNode,
    UserDocument,
    MemoApp,
    ShellHistory,
    SourceCode,
    RemoteTool,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySignal {
    ExplicitVendorToken,
    ExplicitSecretKey,
    KoreanPasswordKey,
    PairedIdPw,
    AmbiguousKey,
    Unlabeled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstContext {
    StructuredCredentialNode,
    StringLiteralAssignment,
    Assignment,
    Comment,
    NonLiteralCode,
    TestScope,
    PlainText,
}

#[derive(Debug, Clone, Copy)]
pub struct CandidateFeatures<'a> {
    pub value: &'a str,
    pub shannon_entropy: f32,
    pub bpe_efficiency: f32,
    pub surface: SurfaceKind,
    pub key_signal: KeySignal,
    pub ast_context: AstContext,
    pub has_id_anchor: bool,
    pub has_service_anchor: bool,
    pub was_quoted: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SecretVerdict {
    pub score: f32,
    pub is_secret: bool,
}

const TOP_BIGRAMS: &[&[u8; 2]] = &[
    b"th", b"he", b"in", b"er", b"an", b"re", b"on", b"at", b"en", b"nd", b"ti", b"es", b"or",
    b"te", b"of", b"ed", b"is", b"it", b"al", b"ar", b"st", b"to", b"nt", b"ng", b"se", b"ha",
    b"as", b"ou", b"io", b"le", b"ve", b"co", b"me", b"de", b"hi", b"ri", b"ro", b"ic", b"ne",
    b"ea", b"ra", b"ce", b"li", b"ch", b"ll", b"be", b"ma", b"si", b"om", b"ur", b"pr", b"tr",
    b"ac", b"po", b"pa", b"ke", b"ui", b"op", b"fi", b"da", b"ta", b"lo", b"ca", b"id", b"ty",
    b"us", b"pe", b"ec", b"la", b"il", b"am", b"el", b"ct", b"ai", b"ss", b"so", b"no", b"un",
    b"wa", b"wi", b"di", b"ge", b"sh", b"mo", b"mi", b"na", b"ni", b"ns", b"nc", b"rt", b"et",
    b"ho", b"pl", b"sp", b"su", b"fo", b"bu", b"bo", b"ad", b"ex", b"ul", b"ol", b"em", b"et",
    b"ch", b"ck", b"iv", b"ep", b"ig", b"ap", b"ag", b"ev", b"ov", b"au", b"tu", b"bl", b"gr",
    b"br", b"cr", b"dr", b"fr", b"cl", b"sc", b"sw", b"ut", b"if", b"im", b"ob", b"oc", b"os",
    b"ot", b"pe", b"ph", b"pi", b"qu", b"rs", b"ry", b"sa", b"sk", b"sl", b"sm", b"sn", b"tr",
];

/// Returns fraction `[0.0, 1.0]` of lowercase ASCII letter bigrams in `s` that belong
/// to common English/programming prose. High scores (>= 0.80) strongly indicate words/identifiers.
pub fn english_word_likeness(s: &str) -> f32 {
    let letters: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if letters.len() < 4 {
        return 0.0;
    }
    let total = letters.len() - 1;
    let hits = letters
        .windows(2)
        .filter(|w| {
            let pair = [w[0], w[1]];
            TOP_BIGRAMS.contains(&&pair)
        })
        .count();
    hits as f32 / total as f32
}

fn char_class_count(s: &str) -> u8 {
    let lower = s.bytes().any(|b| b.is_ascii_lowercase()) as u8;
    let upper = s.bytes().any(|b| b.is_ascii_uppercase()) as u8;
    let digit = s.bytes().any(|b| b.is_ascii_digit()) as u8;
    let sym = s
        .bytes()
        .any(|b| b.is_ascii_punctuation() && !matches!(b, b'_' | b'-')) as u8;
    lower + upper + digit + sym
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

pub fn score_candidate(feat: &CandidateFeatures<'_>) -> SecretVerdict {
    if matches!(feat.ast_context, AstContext::Comment | AstContext::NonLiteralCode)
        && feat.key_signal != KeySignal::ExplicitVendorToken
    {
        return SecretVerdict {
            score: 0.05,
            is_secret: false,
        };
    }

    if matches!(
        feat.key_signal,
        KeySignal::ExplicitVendorToken | KeySignal::PairedIdPw
    ) {
        return SecretVerdict {
            score: 0.95,
            is_secret: true,
        };
    }

    let len = feat.value.chars().count();
    let classes = char_class_count(feat.value);
    let word_likeness = english_word_likeness(feat.value);
    let has_digit = feat.value.bytes().any(|b| b.is_ascii_digit());
    let has_sym = feat.value.bytes().any(|b| b.is_ascii_punctuation());

    let mut logit: f32 = -1.2;

    // Context surface prior
    logit += match feat.surface {
        SurfaceKind::EnvOrConfig | SurfaceKind::RemoteTool | SurfaceKind::ShellHistory => 1.0,
        SurfaceKind::StructuredNode | SurfaceKind::MemoApp | SurfaceKind::UserDocument => 0.8,
        SurfaceKind::SourceCode => -0.6,
        SurfaceKind::Unknown => 0.0,
    };

    // AST / syntax node bonus or penalty
    logit += match feat.ast_context {
        AstContext::StructuredCredentialNode => 0.85,
        AstContext::StringLiteralAssignment => 0.55,
        AstContext::Assignment => 0.25,
        AstContext::PlainText => 0.15,
        AstContext::TestScope => -1.35,
        AstContext::Comment | AstContext::NonLiteralCode => -3.5,
    };

    // Key specificity
    logit += match feat.key_signal {
        KeySignal::ExplicitVendorToken | KeySignal::PairedIdPw => 2.5,
        KeySignal::KoreanPasswordKey => 1.35,
        KeySignal::ExplicitSecretKey => 0.85,
        KeySignal::AmbiguousKey => -0.35,
        KeySignal::Unlabeled => -0.85,
    };

    if feat.has_id_anchor {
        logit += 0.9;
    }
    if feat.has_service_anchor {
        logit += 0.6;
    }
    if feat.was_quoted {
        logit += 0.2;
    }

    // BPE Token Efficiency (Betterleaks: lower compression efficiency => more random => stronger secret signal)
    if feat.bpe_efficiency > 0.0 {
        if feat.bpe_efficiency <= 2.25 {
            logit += 1.35;
        } else if feat.bpe_efficiency <= 2.85 {
            logit += 0.7;
        } else if feat.bpe_efficiency <= 3.35 {
            logit += 0.1;
        } else if feat.bpe_efficiency >= 4.2 && !has_digit && classes <= 2 {
            logit -= 2.1;
        } else if feat.bpe_efficiency >= 3.6 && word_likeness >= 0.72 && !has_digit {
            logit -= 1.4;
        }
    }

    // Entropy + character diversity
    if feat.shannon_entropy >= 3.8 {
        logit += 1.1;
    } else if feat.shannon_entropy >= 3.0 {
        logit += 0.55;
    } else if feat.shannon_entropy < 2.2 && !matches!(feat.key_signal, KeySignal::KoreanPasswordKey) {
        logit -= 0.7;
    }

    if classes >= 3 {
        logit += 0.9;
    } else if classes == 2 && (has_digit || has_sym) {
        logit += 0.35;
    } else if classes <= 1 {
        logit -= 1.2;
    }

    // Pure snake_case / kebab-case natural-language words penalty
    if word_likeness >= 0.80 && !has_digit && classes <= 2 && len >= 8 {
        logit -= 1.5;
    }

    let score = sigmoid(logit);
    SecretVerdict {
        score,
        is_secret: score >= 0.55,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scorer_distinguishes_random_tokens_from_english_identifiers() {
        let real_secret = CandidateFeatures {
            value: "xK9mP2qR7vL4zB8nW3cT",
            shannon_entropy: 4.32,
            bpe_efficiency: 1.54,
            surface: SurfaceKind::SourceCode,
            key_signal: KeySignal::ExplicitSecretKey,
            ast_context: AstContext::StringLiteralAssignment,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted: true,
        };
        let real_verdict = score_candidate(&real_secret);
        assert!(real_verdict.is_secret && real_verdict.score > 0.8, "{real_verdict:?}");

        let prose_ident = CandidateFeatures {
            value: "authentication_required",
            shannon_entropy: 3.62,
            bpe_efficiency: 4.6,
            surface: SurfaceKind::SourceCode,
            key_signal: KeySignal::AmbiguousKey,
            ast_context: AstContext::StringLiteralAssignment,
            has_id_anchor: false,
            has_service_anchor: false,
            was_quoted: true,
        };
        let prose_verdict = score_candidate(&prose_ident);
        assert!(!prose_verdict.is_secret && prose_verdict.score < 0.45, "{prose_verdict:?}");

        let comment_secret = CandidateFeatures {
            ast_context: AstContext::Comment,
            ..real_secret
        };
        assert!(!score_candidate(&comment_secret).is_secret);
    }
}
