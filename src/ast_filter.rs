//! Lazy Tree-sitter Concrete Syntax Tree (CST) context classifier (MongoDB Kingfisher model).
//! Parses source code files ONLY when a candidate match occurs, filtering out comments,
//! type annotations, call/member identifiers, and optional test scopes without regex hacks.

use tree_sitter::{Language, Node, Parser, Tree};

use crate::ml_scorer::AstContext;

pub struct AstContextMap {
    tree: Tree,
    source_len: usize,
    ext: String,
}

impl AstContextMap {
    pub fn supports_ext(ext: &str) -> bool {
        language_for_ext(ext).is_some()
    }

    pub fn parse_if_supported(ext: &str, source: &str) -> Option<Self> {
        if source.len() > 512 * 1024 {
            return None;
        }
        let lang = language_for_ext(ext)?;
        let mut parser = Parser::new();
        parser.set_language(&lang).ok()?;
        let tree = parser.parse(source, None)?;
        Some(Self {
            tree,
            source_len: source.len(),
            ext: ext.to_ascii_lowercase(),
        })
    }

    pub fn classify_span(
        &self,
        source: &str,
        start_byte: usize,
        end_byte: usize,
        include_test_files: bool,
    ) -> AstContext {
        if start_byte >= self.source_len {
            return AstContext::PlainText;
        }
        let clamped_end = end_byte.max(start_byte + 1).min(self.source_len);
        let Some(leaf) = self
            .tree
            .root_node()
            .descendant_for_byte_range(start_byte, clamped_end)
        else {
            return AstContext::PlainText;
        };

        let mut in_string = false;
        let mut in_bash_assignment = false;
        let mut in_bash_expansion = false;
        let mut in_test_scope = false;
        let is_bash = matches!(self.ext.as_str(), "sh" | "bash" | "zsh");

        let mut cur: Option<Node<'_>> = Some(leaf);
        while let Some(node) = cur {
            let kind = node.kind();
            if matches!(
                kind,
                "comment" | "line_comment" | "block_comment" | "doc_comment"
            ) {
                return AstContext::Comment;
            }
            if matches!(
                kind,
                "string"
                    | "string_fragment"
                    | "string_content"
                    | "template_string"
                    | "raw_string"
                    | "raw_string_literal"
                    | "interpreted_string_literal"
                    | "string_literal"
            ) {
                in_string = true;
            }
            if is_bash {
                if kind == "variable_assignment" {
                    in_bash_assignment = true;
                } else if matches!(
                    kind,
                    "simple_expansion" | "expansion" | "command_substitution"
                ) {
                    in_bash_expansion = true;
                }
            }
            if !include_test_files && is_test_node(&node, source) {
                in_test_scope = true;
            }
            cur = node.parent();
        }

        if is_bash {
            if in_bash_expansion && !in_string {
                return AstContext::NonLiteralCode;
            }
            if (in_string || in_bash_assignment) && !in_bash_expansion {
                return if in_test_scope {
                    AstContext::TestScope
                } else {
                    AstContext::StringLiteralAssignment
                };
            }
            return AstContext::NonLiteralCode;
        }

        if !in_string {
            return AstContext::NonLiteralCode;
        }
        if in_test_scope {
            AstContext::TestScope
        } else {
            AstContext::StringLiteralAssignment
        }
    }
}

fn language_for_ext(ext: &str) -> Option<Language> {
    match ext {
        "js" | "jsx" | "mjs" | "cjs" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "ts" | "mts" | "cts" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        "py" | "pyi" => Some(tree_sitter_python::LANGUAGE.into()),
        "rs" => Some(tree_sitter_rust::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "sh" | "bash" | "zsh" => Some(tree_sitter_bash::LANGUAGE.into()),
        _ => None,
    }
}

fn is_test_node(node: &Node<'_>, source: &str) -> bool {
    match node.kind() {
        "function_item" | "function_definition" => {
            if let Some(name_node) = node.child_by_field_name("name")
                && let Ok(name) = name_node.utf8_text(source.as_bytes())
                && name.starts_with("test_")
            {
                return true;
            }
        }
        "call_expression" => {
            if let Some(func_node) = node.child_by_field_name("function")
                && let Ok(func_name) = func_node.utf8_text(source.as_bytes())
                && matches!(func_name, "describe" | "it" | "test" | "beforeEach")
            {
                return true;
            }
        }
        _ => {}
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_comments_non_literals_and_string_assignments_across_languages() {
        let ts = r#"
// const API_KEY = "CommentSecret12345!";
type Props = { password: MyPasswordType };
const realKey = "RealSecretValue#2026";
const envPass = process.env.DB_PASSWORD;
"#;
        let map = AstContextMap::parse_if_supported("ts", ts).unwrap();
        let c_start = ts.find("CommentSecret12345!").unwrap();
        assert_eq!(
            map.classify_span(ts, c_start, c_start + 19, true),
            AstContext::Comment
        );
        let t_start = ts.find("MyPasswordType").unwrap();
        assert_eq!(
            map.classify_span(ts, t_start, t_start + 14, true),
            AstContext::NonLiteralCode
        );
        let r_start = ts.find("RealSecretValue#2026").unwrap();
        assert_eq!(
            map.classify_span(ts, r_start, r_start + 20, true),
            AstContext::StringLiteralAssignment
        );
        let p_start = ts.find("process.env").unwrap();
        assert_eq!(
            map.classify_span(ts, p_start, p_start + 20, true),
            AstContext::NonLiteralCode
        );

        let py = "def login():\n    # pwd = \"SkipComment99!\"\n    pwd = \"RealPySecret!2026\"\n";
        let py_map = AstContextMap::parse_if_supported("py", py).unwrap();
        let py_c = py.find("SkipComment99!").unwrap();
        let py_r = py.find("RealPySecret!2026").unwrap();
        assert_eq!(py_map.classify_span(py, py_c, py_c + 14, true), AstContext::Comment);
        assert_eq!(
            py_map.classify_span(py, py_r, py_r + 17, true),
            AstContext::StringLiteralAssignment
        );

        let bash = "DB_PASS=UnquotedBash#2026\nAPI_TOKEN=$ENV_VAR\n";
        let sh_map = AstContextMap::parse_if_supported("sh", bash).unwrap();
        let sh_r = bash.find("UnquotedBash#2026").unwrap();
        let sh_e = bash.find("$ENV_VAR").unwrap();
        assert_eq!(
            sh_map.classify_span(bash, sh_r, sh_r + 17, true),
            AstContext::StringLiteralAssignment
        );
        assert_eq!(
            sh_map.classify_span(bash, sh_e, sh_e + 8, true),
            AstContext::NonLiteralCode
        );
    }
}
