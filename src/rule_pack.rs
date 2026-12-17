//! Declarative TOML rule pack loader (Betterleaks / Kingfisher style).
//! Embeds `src/rules/default_rules.toml` at compile time and optionally loads
//! an external audited rule pack via `--rules <path>` without touching built-in safety rules.

use std::path::Path;
use std::sync::Arc;

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::model::{FindingCategory, Severity};

const MAX_RULE_PACK_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_COMPILED_REGEX_SIZE_BYTES: usize = 4 * 1024 * 1024;

pub const DEFAULT_RULES_TOML: &str = include_str!("rules/default_rules.toml");

#[derive(Debug, Deserialize)]
struct TomlRuleFile {
    #[serde(default)]
    rules: Vec<TomlRuleDef>,
}

#[derive(Debug, Deserialize)]
struct TomlRuleDef {
    id: String,
    name: String,
    category: FindingCategory,
    severity: Severity,
    #[serde(default)]
    keywords: Vec<String>,
    regex: String,
    #[serde(default = "default_group")]
    group: usize,
    remediation: String,
    #[serde(default)]
    require_entropy: Option<f32>,
}

fn default_group() -> usize {
    1
}

#[derive(Debug, Clone)]
pub struct CompiledPackRule {
    pub id: String,
    pub name: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub keywords: Vec<String>,
    pub regex: Regex,
    pub group: usize,
    pub remediation: String,
    pub require_entropy: Option<f32>,
}

#[derive(Debug, Clone, Default)]
pub struct RulePack {
    pub rules: Vec<CompiledPackRule>,
}

impl RulePack {
    pub fn builtin_default() -> Self {
        Self::from_toml_str(DEFAULT_RULES_TOML)
            .expect("built-in src/rules/default_rules.toml must be valid")
    }

    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let parsed: TomlRuleFile =
            toml::from_str(src).map_err(|e| format!("TOML 룰 파일 파싱 실패: {e}"))?;
        let mut compiled = Vec::with_capacity(parsed.rules.len());
        for def in parsed.rules {
            let re = RegexBuilder::new(&def.regex)
                .size_limit(MAX_COMPILED_REGEX_SIZE_BYTES)
                .build()
                .map_err(|e| format!("룰 '{}' 정규식 컴파일 오류: {e}", def.id))?;
            compiled.push(CompiledPackRule {
                id: def.id,
                name: def.name,
                category: def.category,
                severity: def.severity,
                keywords: def
                    .keywords
                    .into_iter()
                    .map(|k| k.to_ascii_lowercase())
                    .filter(|k| !k.is_empty())
                    .collect(),
                regex: re,
                group: def.group,
                remediation: def.remediation,
                require_entropy: def.require_entropy,
            });
        }
        Ok(Self { rules: compiled })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("룰 파일 확인 실패({}): {e}", path.display()))?;
        if meta.len() > MAX_RULE_PACK_FILE_BYTES {
            return Err(format!(
                "룰 파일 크기가 허용 한도(4 MiB)를 초과했습니다: {}",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("룰 파일 읽기 실패({}): {e}", path.display()))?;
        Self::from_toml_str(&text)
    }

    pub fn merge(mut self, extra: Self) -> Self {
        for rule in extra.rules {
            if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                self.rules.push(rule);
            }
        }
        self
    }

    pub fn fresh_scan_instance(&self) -> Arc<Self> {
        Arc::new(self.clone())
    }

    pub fn has_keywordless_rules(&self) -> bool {
        self.rules.iter().any(|r| r.keywords.is_empty())
    }

    pub fn all_keywords(&self) -> Vec<String> {
        let mut out = Vec::new();
        for rule in &self.rules {
            for kw in &rule.keywords {
                if !out.contains(kw) {
                    out.push(kw.clone());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_builtin_and_custom_toml_rule_packs() {
        let pack = RulePack::builtin_default();
        assert!(pack.rules.len() >= 8);
        assert!(pack.rules.iter().any(|r| r.id == "pack.doppler_token"));
        assert!(!pack.rules.iter().any(|r| r.id == "pack.linear_api_key"));
        assert!(!pack.has_keywordless_rules());

        let custom = r#"
[[rules]]
id = "custom.corp_token"
name = "사내 SSO 토큰"
category = "secret_pattern"
severity = "high"
keywords = ["corpsso_"]
regex = '\b(corpsso_[A-Za-z0-9]{16,})\b'
group = 1
remediation = "사내 SSO 토큰을 즉시 재발급하세요."
"#;
        let parsed = RulePack::from_toml_str(custom).unwrap();
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.rules[0].id, "custom.corp_token");
        assert!(
            parsed.rules[0]
                .regex
                .is_match("KEY=corpsso_AbCdEfGh1234567890")
        );

        let override_toml = r#"
[[rules]]
id = "pack.doppler_token"
name = "Overridden Doppler Rule"
category = "secret_pattern"
severity = "medium"
keywords = []
regex = '\b(dp\.st\.[A-Za-z0-9]{30,})\b'
group = 1
remediation = "Override remediation"
"#;
        let overridden = pack.merge(RulePack::from_toml_str(override_toml).unwrap());
        let matches: Vec<_> = overridden
            .rules
            .iter()
            .filter(|r| r.id == "pack.doppler_token")
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "Overridden Doppler Rule");
        assert!(overridden.has_keywordless_rules());
    }

    #[test]
    fn supports_unicode_property_classes_in_custom_rules() {
        let unicode_toml = r#"
[[rules]]
id = "custom.korean_unicode_token"
name = "Unicode Property Rule"
category = "secret_pattern"
severity = "medium"
keywords = []
regex = '(\p{Hangul}+\s*[:=]\s*\p{L}+\d+)'
group = 1
remediation = "Replace exposed value."
"#;
        let parsed = RulePack::from_toml_str(unicode_toml).unwrap();
        assert!(parsed.rules[0].regex.is_match("비밀번호 = Secret99"));
    }
}
