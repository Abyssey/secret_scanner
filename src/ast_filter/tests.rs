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
    assert_eq!(
        py_map.classify_span(py, py_c, py_c + 14, true),
        AstContext::Comment
    );
    assert_eq!(
        py_map.classify_span(py, py_r, py_r + 17, true),
        AstContext::StringLiteralAssignment
    );

    let bash = "DB_PASS=UnquotedBash#2026\nQUOTED_VAR=\"$ENV_VAR\"\nAPI_TOKEN=$ENV_VAR\n";
    let sh_map = AstContextMap::parse_if_supported("sh", bash).unwrap();
    let sh_r = bash.find("UnquotedBash#2026").unwrap();
    let sh_q = bash.find("\"$ENV_VAR\"").unwrap() + 1;
    let sh_e = bash.rfind("$ENV_VAR").unwrap();
    assert_eq!(
        sh_map.classify_span(bash, sh_r, sh_r + 17, true),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        sh_map.classify_span(bash, sh_q, sh_q + 8, true),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        sh_map.classify_span(bash, sh_e, sh_e + 8, true),
        AstContext::NonLiteralCode
    );

    let ts_tpl = "const a = `interp_${env.PW}`;\nconst b = `LiteralSecret#2026`;\n";
    let tpl_map = AstContextMap::parse_if_supported("ts", ts_tpl).unwrap();
    let tpl_i = ts_tpl.find("env.PW").unwrap();
    let tpl_s = ts_tpl.find("LiteralSecret#2026").unwrap();
    assert_eq!(
        tpl_map.classify_span(ts_tpl, tpl_i, tpl_i + 6, true),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        tpl_map.classify_span(ts_tpl, tpl_s, tpl_s + 18, true),
        AstContext::StringLiteralAssignment
    );

    let go_src = "package main\nfunc TestAuth() { pw := `GoTest#2026!` }\nfunc Run() { pw := `GoProd#2026!` }\n";
    let go_map = AstContextMap::parse_if_supported("go", go_src).unwrap();
    let go_t = go_src.find("GoTest#2026!").unwrap();
    let go_p = go_src.find("GoProd#2026!").unwrap();
    assert_eq!(
        go_map.classify_span(go_src, go_t, go_t + 12, false),
        AstContext::TestScope
    );
    assert_eq!(
        go_map.classify_span(go_src, go_p, go_p + 12, false),
        AstContext::StringLiteralAssignment
    );

    let rs_src = "fn prod() { let k = r#\"RustProd#2026!\"#; }\n#[test]\nfn my_helper() { let k = \"RustTest#2026!\"; }\n#[cfg(test)]\nmod t { fn f() { let k = \"ModTest#2026!\"; } }\n";
    let rs_map = AstContextMap::parse_if_supported("rs", rs_src).unwrap();
    let rs_p = rs_src.find("RustProd#2026!").unwrap();
    let rs_t = rs_src.find("RustTest#2026!").unwrap();
    let rs_m = rs_src.find("ModTest#2026!").unwrap();
    assert_eq!(
        rs_map.classify_span(rs_src, rs_p, rs_p + 14, false),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        rs_map.classify_span(rs_src, rs_t, rs_t + 14, false),
        AstContext::TestScope
    );
    assert_eq!(
        rs_map.classify_span(rs_src, rs_m, rs_m + 13, false),
        AstContext::TestScope
    );
    release_thread_local_parser();
}

#[test]
fn handles_tricky_syntax_edge_cases_across_all_six_languages() {
    let js = r#"
const pat = /"api_key":/g;
const msg = `outer_${wrap(`inner_${env.SECRET}`, "NestedReal#2026")}_tail`;
function useValidator() { if (pat.test(raw)) { return { api_key: "ProdValidatorKey!2026" }; } }
"#;
    let js_map = AstContextMap::parse_if_supported("ts", js).unwrap();
    let env_s = js.find("env.SECRET").unwrap();
    let nested_s = js.find("NestedReal#2026").unwrap();
    let prod_s = js.find("ProdValidatorKey!2026").unwrap();
    assert_eq!(
        js_map.classify_span(js, env_s, env_s + 10, false),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        js_map.classify_span(js, nested_s, nested_s + 15, false),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        js_map.classify_span(js, prod_s, prod_s + 21, false),
        AstContext::StringLiteralAssignment
    );

    let rs = r###"
/* outer /* inner let api_key = "NestedCmt#2026"; */ still_comment */
fn borrow<'a, 'b: 'a>(s: &'a str) -> &'a str { let raw = r##"RawRust#2026!"##; raw }
#[tokio::test]
pub async fn async_helper() { let k = "AsyncTestKey!2026"; }
"###;
    let rs_map = AstContextMap::parse_if_supported("rs", rs).unwrap();
    let nc = rs.find("NestedCmt#2026").unwrap();
    let rr = rs.find("RawRust#2026!").unwrap();
    let at = rs.find("AsyncTestKey!2026").unwrap();
    assert_eq!(
        rs_map.classify_span(rs, nc, nc + 14, true),
        AstContext::Comment
    );
    assert_eq!(
        rs_map.classify_span(rs, rr, rr + 13, false),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        rs_map.classify_span(rs, at, at + 17, false),
        AstContext::TestScope
    );

    let pyi = "class Key:\n    signing_key: EllipticCurvePrivateKey\n    msg = f\"prefix_{os.environ['PW']}_suffix\"\n    real = f\"{{escaped}}_RealPySecret#2026\"\ndef test_login():\n    pw = \"InsidePyTest!99\"\ndef prod():\n    pw = \"OutsidePyProd!99\"\n";
    let py_map = AstContextMap::parse_if_supported("pyi", pyi).unwrap();
    let stub = pyi.find("EllipticCurvePrivateKey").unwrap();
    let f_env = pyi.find("os.environ['PW']").unwrap();
    let f_lit = pyi.find("RealPySecret#2026").unwrap();
    let t_pw = pyi.find("InsidePyTest!99").unwrap();
    let p_pw = pyi.find("OutsidePyProd!99").unwrap();
    assert_eq!(
        py_map.classify_span(pyi, stub, stub + 23, true),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        py_map.classify_span(pyi, f_env, f_env + 16, true),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        py_map.classify_span(pyi, f_lit, f_lit + 17, true),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        py_map.classify_span(pyi, t_pw, t_pw + 15, false),
        AstContext::TestScope
    );
    assert_eq!(
        py_map.classify_span(pyi, p_pw, p_pw + 16, false),
        AstContext::StringLiteralAssignment
    );

    let sh = "export TOKEN='LiteralDollar$NotExpanded'\nEXPANDED=\"prefix_${SECRET_REF}_x\"\nPASS=abc#123\n# commented PASS=\"ShouldSkip#99\"\ntest_suite() {\n  API_KEY=\"BashTestKey#99\"\n}\n";
    let sh_map = AstContextMap::parse_if_supported("bash", sh).unwrap();
    let sq = sh.find("LiteralDollar$NotExpanded").unwrap();
    let exp = sh.find("${SECRET_REF}").unwrap();
    let hash_pw = sh.find("abc#123").unwrap();
    let cmt = sh.find("ShouldSkip#99").unwrap();
    let tb = sh.find("BashTestKey#99").unwrap();
    assert_eq!(
        sh_map.classify_span(sh, sq, sq + 25, true),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        sh_map.classify_span(sh, exp, exp + 13, true),
        AstContext::NonLiteralCode
    );
    assert_eq!(
        sh_map.classify_span(sh, hash_pw, hash_pw + 7, true),
        AstContext::StringLiteralAssignment
    );
    assert_eq!(
        sh_map.classify_span(sh, cmt, cmt + 13, true),
        AstContext::Comment
    );
    assert_eq!(
        sh_map.classify_span(sh, tb, tb + 14, false),
        AstContext::TestScope
    );
}

#[test]
fn red_team_v241_lexer_regressions() {
    let tsx = concat!(
        "export const Login = () => <div><span>Auth</span><Form api_key=\"TsxTagSecret!2026\" /></div>;\n",
        "export const BadgeRow = () => <><Badge count={n}/><Api api_key=\"TsxExprSecret!2026\" /></>;\n",
        "export function Warning() { return <p>Don't leak keys</p>; }\n",
        "export const after_jsx = 'TsxAfterApos!2026';\n",
        "const f = <T,>(x: T) => x;\n",
        "export const after_gen = \"TsxAfterGen!2026\";\n",
        "if (ok) /\"/.test(s);\n",
        "export const after_cond_regex = \"TsxAfterCond!2026\";\n",
        "const r = count++ / 2; const api_key = \"TsxPostfixDiv!2026\"; // ok\n",
        "declare function test_login(x: string): void\n",
        "export function prod_login() { const secret = \"TsxProdAfterDeclare!2026\"; }\n",
    );
    let tsx_map = AstContextMap::parse_if_supported("tsx", tsx).unwrap();
    for needle in [
        "TsxTagSecret!2026",
        "TsxExprSecret!2026",
        "TsxAfterApos!2026",
        "TsxAfterGen!2026",
        "TsxAfterCond!2026",
        "TsxPostfixDiv!2026",
        "TsxProdAfterDeclare!2026",
    ] {
        let pos = tsx.find(needle).unwrap();
        assert_eq!(
            tsx_map.classify_span(tsx, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "TSX secret `{needle}` was dropped!"
        );
    }

    let sh = concat!(
        "#!/usr/bin/env bash\n",
        "set -euo pipefail\n",
        "IFS=$'\\n\\t'\n",
        "echo 'starting deploy'\n",
        "export API_KEY='ShAfterIfs!2026'\n",
        "echo \"cost: 5$\"\n",
        "export DB_PASS=\"ShTrailingDollar!2026$\"\n",
        "OUT=$(\n  # don't fail\n  echo ok\n)\n",
        "export SUB_KEY='ShAfterCmdSub!2026'\n",
        "declare -x DECL_KEY=ShDeclareX!2026\n",
        "export ENV=prod MULTI_PW=ShMultiExport!2026\n",
        "ENV=prod INLINE_PW=ShInlineEnv!2026 ./start.sh\n",
        "env -i ENV_CMD_PW=ShEnvCmd!2026 ./start.sh\n",
        "cat <<EOF > /etc/app/cfg.yaml\n",
        "  Don't share credentials.\n",
        "  password: ShHeredocUnquoted!2026\n",
        "EOF\n",
        "export AFTER_EOF='ShAfterEof!2026'\n",
        "cat <<'EOF' > /app/.env\n",
        "API_KEY=\"ShHeredoc$Quoted!2026\"\n",
        "EOF\n",
        "test_env() ( echo \"ShSubshellTest!2026\" )\n",
        "prod_deploy() { export API_KEY=\"ShAfterSubshellTest!2026\"; }\n",
    );
    let sh_map = AstContextMap::parse_if_supported("sh", sh).unwrap();
    for needle in [
        "ShAfterIfs!2026",
        "ShTrailingDollar!2026$",
        "ShAfterCmdSub!2026",
        "ShDeclareX!2026",
        "ShMultiExport!2026",
        "ShInlineEnv!2026",
        "ShEnvCmd!2026",
        "ShHeredocUnquoted!2026",
        "ShAfterEof!2026",
        "ShHeredoc$Quoted!2026",
        "ShAfterSubshellTest!2026",
    ] {
        let pos = sh.find(needle).unwrap();
        assert_eq!(
            sh_map.classify_span(sh, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Bash secret `{needle}` was dropped!"
        );
    }
    let sub_t = sh.find("ShSubshellTest!2026").unwrap();
    assert_eq!(
        sh_map.classify_span(sh, sub_t, sub_t + "ShSubshellTest!2026".len(), false),
        AstContext::TestScope
    );

    let rs = r###"
#[doc = r#"C:\Users\"#]
#[doc = r#"See "foo]bar" details"#]
struct Settings {
    #[serde(rename = "latest")]
    tag: String,
}
#[cfg(not(test))]
pub fn prod_cfg() { let k1 = "RsProdAfterAttrs!2026"; }
#[cfg(test)]
macro_rules! test_tag { () => { "RsMacroTest!2026" } }
pub fn prod_after_macro() { let k2 = "RsProdAfterMacro!2026"; }
"###;
    let rs_map = AstContextMap::parse_if_supported("rs", rs).unwrap();
    for needle in ["RsProdAfterAttrs!2026", "RsProdAfterMacro!2026"] {
        let pos = rs.find(needle).unwrap();
        assert_eq!(
            rs_map.classify_span(rs, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Rust secret `{needle}` was dropped!"
        );
    }

    let py = concat!(
        "banner = f\"{title:'^20}\"\n",
        "api_key = \"PyAfterFmtFill!2026\"\n",
        "msg = f\"\"\"{\n    x  # don't break\n}\"\"\"\n",
        "after_pep701 = 'PyAfterPep701!2026'\n",
        "url = f\"https://api.example.com?{urlencode({'api_key': 'PyFstringInner!2026'})}\"\n",
    );
    let py_map = AstContextMap::parse_if_supported("py", py).unwrap();
    for needle in [
        "PyAfterFmtFill!2026",
        "PyAfterPep701!2026",
        "PyFstringInner!2026",
    ] {
        let pos = py.find(needle).unwrap();
        assert_eq!(
            py_map.classify_span(py, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Python secret `{needle}` was dropped!"
        );
    }

    let go = concat!(
        "package main\n",
        "//go:noescape\n",
        "func TestVectorHash(b []byte) uint64\n",
        "func ProdInit() { api_key := \"GoProdAfterStub!2026\" }\n",
    );
    let go_map = AstContextMap::parse_if_supported("go", go).unwrap();
    let go_pos = go.find("GoProdAfterStub!2026").unwrap();
    assert_eq!(
        go_map.classify_span(go, go_pos, go_pos + "GoProdAfterStub!2026".len(), false),
        AstContext::StringLiteralAssignment
    );
}

#[test]
fn red_team_v241_wave2_edge_cases() {
    let tsx2 = concat!(
        "export const Picker = () => <Select<(x: string) => void> onChange={() => {}} />;\n",
        "export const k1 = \"TsxWave2ArrowProp!2026\";\n",
        "const makeCfg = <T,>(x: T): { val: T } => ({ val: x });\n",
        "export const k2 = \"TsxWave2ObjRet!2026\";\n",
        "const fnC = <T extends (s: string) => number>(x: T): {\n  n: T\n} => ({ n: x });\n",
        "export const k3 = \"TsxWave2ArrowConst!2026\";\n",
        "export const Banner = () => (\n  <Tooltip\n    title=\"Don't\n    share\"\n    apiKey=\"TsxWave2MultiAttr!2026\"\n  />\n);\n",
        "const x = 1 / /\"/.source.length, k4 = \"TsxWave2DivRegex!2026\";\n",
        "declare namespace N {\n  function test_stub(): void\n}\n",
        "if (isProd) {\n  const k5 = \"TsxWave2AfterDeclareNs!2026\";\n}\n",
    );
    let tsx2_map = AstContextMap::parse_if_supported("tsx", tsx2).unwrap();
    for needle in [
        "TsxWave2ArrowProp!2026",
        "TsxWave2ObjRet!2026",
        "TsxWave2ArrowConst!2026",
        "TsxWave2MultiAttr!2026",
        "TsxWave2DivRegex!2026",
        "TsxWave2AfterDeclareNs!2026",
    ] {
        let pos = tsx2.find(needle).unwrap();
        assert_eq!(
            tsx2_map.classify_span(tsx2, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Wave2 TSX secret `{needle}` was dropped!"
        );
    }

    let sh2 = concat!(
        "(( mask = 1 << 8 ))\n",
        "export API_KEY='ShWave2$Arith2026'\n",
        "MSG=\"${GREETING:-Don't worry}\"\n",
        "export K_PARAM=\"ShWave2ParamApos!2026\"\n",
        "OUT=$(cat <<EOF\nDon't fail\nEOF\n)\n",
        "export K_SUB=\"ShWave2SubHd!2026\"\n",
        "export NOTE+=\"a b\"\n",
        "export K_PLUSEQ=\"ShWave2PlusEq!2026\"\n",
        "env --chdir=\"/tmp/my dir\" API_KEY=\"ShWave2EnvChdir!2026\"\n",
        "env -u VAR API_KEY=ShWave2EnvUnset2026 ./app\n",
    );
    let sh2_map = AstContextMap::parse_if_supported("sh", sh2).unwrap();
    for needle in [
        "ShWave2$Arith2026",
        "ShWave2ParamApos!2026",
        "ShWave2SubHd!2026",
        "ShWave2PlusEq!2026",
        "ShWave2EnvChdir!2026",
        "ShWave2EnvUnset2026",
    ] {
        let pos = sh2.find(needle).unwrap();
        assert_eq!(
            sh2_map.classify_span(sh2, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Wave2 Bash secret `{needle}` was dropped!"
        );
    }

    let py2 = concat!(
        "x = rf\"\\{\"a\"}\"; api_key = \"PyWave2RfBrace!2026\"\n",
        "msg = rf\"\"\"\\{\"\"\"a\"\"\"}\"\"\"\n",
        "k2 = \"PyWave2TripleRf!2026\"\n",
    );
    let py2_map = AstContextMap::parse_if_supported("py", py2).unwrap();
    for needle in ["PyWave2RfBrace!2026", "PyWave2TripleRf!2026"] {
        let pos = py2.find(needle).unwrap();
        assert_eq!(
            py2_map.classify_span(py2, pos, pos + needle.len(), false),
            AstContext::StringLiteralAssignment,
            "Wave2 Python secret `{needle}` was dropped!"
        );
    }

    let mut deep_fstring = String::from("s = f\"");
    for _ in 0..500 {
        deep_fstring.push_str("{x:");
    }
    for _ in 0..500 {
        deep_fstring.push('}');
    }
    deep_fstring.push_str("\"\n");
    let _ = AstContextMap::parse_if_supported("py", &deep_fstring);
}
