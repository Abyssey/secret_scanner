use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::jwt::{JwtValidity, classify_jwt, decode_jwt_base64url};
use super::log_uri_filter::is_diagnostic_log_file;
use super::*;

#[test]
fn github_crc32_validation_accepts_valid_and_rejects_fake() {
    let entropy = "1234567890ABCDEFabcdef12345678";
    let crc = crc32fast::hash(entropy.as_bytes());
    let suffix = String::from_utf8(base62_encode_6(crc).to_vec()).unwrap();
    let valid = format!("ghp_{entropy}{suffix}");
    assert!(is_valid_github_token_crc32(&valid));

    let fake = "ghp_111111111111111111111111111111111111";
    assert!(!is_valid_github_token_crc32(fake));
}

#[test]
fn placeholder_korean_english_and_escaped_literals_filtered() {
    let engine = RuleEngine::new();
    let sample =
        "PASSWORD=changeme\n\"PASSWORD=changeme\\n\"\n비밀번호 변경 안내\n비밀번호: ******\n";
    let res = engine.scan_text(Path::new("/tmp/policy.rs"), None, sample, 128, false, &[]);
    assert!(res.is_empty(), "expected no findings, got {res:?}");
}

#[test]
fn detects_git_basic_auth_url_and_modern_keys() {
    let engine = RuleEngine::new();
    let git_cfg = "[remote \"origin\"]\n\turl = https://devuser:MyGitPatToken_2026!@github.com/corp/app.git\n";
    let res = engine.scan_text(
        Path::new("/tmp/.git/config"),
        None,
        git_cfg,
        120,
        false,
        &[],
    );
    assert!(
        res.iter()
            .any(|f| f.rule_id == "secret.http_basic_auth_url")
    );
    assert!(!res[0].masked_match.contains("MyGitPatToken_2026!"));

    let wg_cfg = "[Interface]\nPrivateKey = oL3x9mP2rT5vW8yB1nD4qF7jK0cM6sZ9aH2eU5iY8kE=\n";
    let wg_res = engine.scan_text(Path::new("/tmp/wg0.conf"), None, wg_cfg, 80, false, &[]);
    assert!(
        wg_res
            .iter()
            .any(|f| f.rule_id == "secret.wireguard_private_key")
    );

    let npmrc = "//registry.npmjs.org/:_authToken=npm_secret_token_9876543210abcd\n";
    let npm_res = engine.scan_text(Path::new("/tmp/.npmrc"), None, npmrc, 80, false, &[]);
    assert!(npm_res.iter().any(|f| f.rule_id == "secret.npm_auth_token"));

    let fake_linear = format!(
        "{}{}",
        "lin_api_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz1234"
    );
    let mcp_json = format!(
        "{{\n  \"mcpServers\": {{\n    \"linear\": {{ \"env\": {{ \"LINEAR_API_KEY\": \"{fake_linear}\" }} }}\n  }}\n}}\n"
    );
    let mcp_res = engine.scan_text(
        Path::new("/tmp/mcp.json"),
        None,
        &mcp_json,
        mcp_json.len() as u64,
        false,
        &[],
    );
    assert!(mcp_res.iter().any(|f| f.rule_id == "secret.linear_api_key"));

    assert!(
        engine
            .scan_filename(Path::new("/home/u/.config/gh/hosts.yml"))
            .is_some()
    );
    assert!(
        engine
            .scan_filename(Path::new("/home/u/.config/rclone/rclone.conf"))
            .is_some()
    );
    assert!(
        engine
            .scan_filename(Path::new("/home/u/.vscode-server/extensions/foo/.npmrc"))
            .is_none()
    );
    assert!(
        engine
            .scan_filename(Path::new(
                "/home/u/.config/remote-ide/credential-user-scope"
            ))
            .is_none()
    );
    assert!(
        engine
            .scan_filename(Path::new("/home/u/.config/remote-ide/plugin-secrets.json"))
            .is_none()
    );

    let src_fp = "api_key=chosen_key,\napi_key=chosen.api_key,\npub extern \"c\" fn pw_dup(pw: [*c]const u8) ?*passwd\n";
    assert!(
        engine
            .scan_text(Path::new("/tmp/openbsd.zig"), None, src_fp, 120, false, &[])
            .is_empty()
    );

    let fake_firebase = format!("{}SyCqyCcs2R2e7AegGjvFAwG98wlamtbHvZY", "AIza");
    let fb_html = format!(
        "<script>const cfg = {{ apiKey: \"{fake_firebase}\", authDomain: \"app.firebaseapp.com\" }};</script>"
    );
    assert!(
        engine
            .scan_text(
                Path::new("/tmp/app.html"),
                None,
                &fb_html,
                fb_html.len() as u64,
                false,
                &[]
            )
            .is_empty()
    );
    let env_google = format!("GOOGLE_API_KEY={fake_firebase}\n");
    assert!(
        !engine
            .scan_text(
                Path::new("/tmp/.env"),
                None,
                &env_google,
                env_google.len() as u64,
                false,
                &[]
            )
            .is_empty()
    );

    let long_prose = format!("{}\n", "판결 주문 및 변론 요지 ".repeat(20)).repeat(15);
    assert!(
        check_manual_review_memo(
            Path::new("/mnt/c/Users/User/Desktop/수원지방법원_판결.txt"),
            long_prose.len() as u64,
            None,
            &long_prose,
            false,
        )
        .is_none()
    );
}

#[test]
fn detects_tabular_and_five_layer_unlabeled_memos() {
    let engine = RuleEngine::new();
    let table = "시스템\t아이디\t비밀번호\n운영ERP\tadmin\tRealPass!2026\n";
    let res = engine.scan_text(Path::new("/tmp/accounts.txt"), None, table, 128, false, &[]);
    assert!(
        res.iter()
            .any(|f| f.rule_id == "doc.tabular_password_header")
    );

    let memo_ip = "10.20.30.40 root\nTricky#2026!\n";
    let res2 = engine.scan_text(Path::new("/tmp/memo.txt"), None, memo_ip, 128, true, &[]);
    assert!(res2.iter().any(|f| f.rule_id == "memo.adjacent_credential"));
    assert!(!res2[0].masked_match.contains("Tricky#2026!"));

    let memo_svc = "네이버 홍길동 qwer1234!\n";
    let res3 = engine.scan_text(
        Path::new("/tmp/새 텍스트 문서.txt"),
        None,
        memo_svc,
        64,
        true,
        &[],
    );
    assert!(res3.iter().any(|f| f.rule_id == "memo.adjacent_credential"));
    assert!(!res3[0].masked_match.contains("qwer1234!"));

    let pair_memo = "hong.gildong / Pass2026!\n";
    let res4 = engine.scan_text(Path::new("/tmp/memo.txt"), None, pair_memo, 64, true, &[]);
    assert!(
        res4.iter()
            .any(|f| f.rule_id == "memo.delimited_id_password")
    );
    assert!(!res4[0].masked_match.contains("Pass2026!"));

    let naked = "blueSky99!\n";
    let res5 = engine.scan_text(
        Path::new("/tmp/새 텍스트 문서.txt"),
        None,
        naked,
        20,
        true,
        &[],
    );
    assert!(
        res5.iter()
            .any(|f| f.rule_id == "memo.standalone_password_line")
    );
    assert!(!res5[0].masked_match.contains("blueSky99!"));

    let custom = "우리회사포털 kim01 abcd1234\n";
    let res6 = engine.scan_text(
        Path::new("/tmp/note.txt"),
        None,
        custom,
        64,
        true,
        &["우리회사포털".to_string()],
    );
    assert!(
        res6.iter()
            .any(|f| f.rule_id == "memo.custom_keyword_credential")
    );
    assert!(!res6[0].masked_match.contains("abcd1234"));

    let benign = "550e8400-e29b-41d4-a716-446655440000\nv2.4.1-beta.1\n2026-12-13T12:00:00Z\nreport_2026.pdf\nhttps://example.com/a/b\n";
    let res_fp = engine.scan_text(Path::new("/tmp/memo.txt"), None, benign, 160, true, &[]);
    assert!(
        res_fp.is_empty(),
        "expected 0 false positives, got {res_fp:?}"
    );

    let sticky_login =
        "FTP서버\n호스트 /사용자명/비번/포트\n10.20.30.40\nOPS-BIG-01\nops_big01_999_pwd!\n22\n";
    let sticky_path = Path::new(
        r"C:\Users\User\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite-wal",
    );
    let sticky_hits = engine.scan_text(
        sticky_path,
        Some("Sticky Notes(WAL) #1"),
        sticky_login,
        96,
        false,
        &[],
    );
    assert_eq!(
        sticky_hits.len(),
        1,
        "expected 1 Sticky Notes hit, got {sticky_hits:#?}"
    );
    assert_eq!(sticky_hits[0].severity, Severity::Critical);
    assert_eq!(sticky_hits[0].paired_id.as_deref(), Some("OPS-BIG-01"));
    assert!(!sticky_hits[0].masked_match.contains("ops_big01_999_pwd!"));

    let benign_sticky = "1. 데이터 학습\n2. 시각화 보드 만들기\n3. 분기 일정 공유\n";
    let benign_sticky_hits = engine.scan_text(
        sticky_path,
        Some("Sticky Notes(WAL) #2"),
        benign_sticky,
        80,
        false,
        &[],
    );
    assert!(
        benign_sticky_hits.is_empty(),
        "benign sticky note must have 0 FP, got {benign_sticky_hits:#?}"
    );
}

#[test]
fn filters_real_world_code_lockfile_and_doc_false_positives() {
    let engine = RuleEngine::new();
    let py_sample = r#"
api_key = os.getenv("OPENAI_API_KEY")
client = Client(api_key=creds.api_key)
password: redis.password
font_hash = "sha512-pPWXpBv123456AA=="
// 발견된 비밀번호·.env를 외부 서버로 전송하지 않습니다
"#;
    let py_hits = engine.scan_text(
        Path::new("/tmp/app/rotator.py"),
        None,
        py_sample,
        py_sample.len() as u64,
        true,
        &[],
    );
    assert!(
        py_hits.is_empty(),
        "unexpected py false positives: {py_hits:?}"
    );

    let md_sample = "| 항목 | v1 (기존 방식) |\n| ---- | -------------- |\n## | **** (총 6개 열)\n";
    let md_hits = engine.scan_text(
        Path::new("/tmp/repo/docs/UPGRADE-NOTES.md"),
        None,
        md_sample,
        md_sample.len() as u64,
        true,
        &[],
    );
    assert!(
        md_hits.is_empty(),
        "unexpected md false positives: {md_hits:?}"
    );

    let hud_sample = "Viewport: 1440x900\npath: tests/scanner.rs:511\n";
    let hud_hits = engine.scan_text(
        Path::new("/tmp/notes.txt"),
        None,
        hud_sample,
        hud_sample.len() as u64,
        true,
        &[],
    );
    assert!(
        hud_hits.is_empty(),
        "unexpected hud/path false positives: {hud_hits:?}"
    );

    let dotenv_sample = "PORT=3000\n# 2. Internal Self-Hosted GitLab\nPRIMARY_CTX=foo\n";
    let dotenv_hits = engine.scan_text(
        Path::new("/tmp/project/.env"),
        None,
        dotenv_sample,
        dotenv_sample.len() as u64,
        true,
        &[],
    );
    assert!(
        dotenv_hits.is_empty(),
        "unexpected .env non-secret hits: {dotenv_hits:?}"
    );

    assert!(
        check_manual_review_memo(
            Path::new("/home/user/repo/skills/deploy/notes.txt"),
            209,
            None,
            "deploy step 1\n",
            false,
        )
        .is_none()
    );
    assert!(
        check_manual_review_memo(
            Path::new("/tmp/pkg/foo.egg-info/SOURCES.txt"),
            1815,
            None,
            "setup.py\nREADME.md\n",
            false,
        )
        .is_none()
    );
    assert!(
        check_manual_review_memo(
            Path::new("/mnt/c/Users/User/Downloads/Tool/README.txt"),
            382,
            None,
            "1. Run setup\n2. Click activate\n",
            false,
        )
        .is_none()
    );
}

#[test]
fn manual_review_memo_never_exposes_content() {
    let f = check_manual_review_memo(
        Path::new("/home/user/Desktop/새 텍스트 문서 (2).txt"),
        32,
        None,
        "사과나무 1234\n",
        false,
    )
    .expect("should flag contextless weak desktop memo");
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.category, FindingCategory::ManualReviewMemo);
    assert!(!f.masked_match.contains("사과나무"));
    assert!(!f.masked_match.contains("1234"));
}

#[test]
fn red_team_prefixed_env_json_multisecret_and_korean_memos() {
    let engine = RuleEngine::new();

    assert!(engine.scan_filename(Path::new("/app/.envrc")).is_some());
    assert!(engine.scan_filename(Path::new("/app/prod.env")).is_some());
    assert!(engine.scan_filename(Path::new("/app/.env_prod")).is_some());
    assert!(
        engine
            .scan_filename(Path::new("/home/u/.claude/.credentials.json"))
            .is_some()
    );
    assert!(engine.scan_filename(Path::new("/app/sample.env")).is_none());
    assert!(
        engine
            .scan_filename(Path::new("/app/prod.env.example"))
            .is_none()
    );

    let claude_oat = format!(
        "{}{}",
        "sk-ant-oat01-", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789"
    );
    let notion_leg = format!(
        "{}{}",
        "secret_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz1234567"
    );
    let g_oauth = format!("{}{}", "GOCSPX-", "AbCdEf0123456789GhIjKlMnOpQr");
    let env_payload = format!(
        "POSTGRES_PASSWORD=PgProd!2026\n\
         JWT_SECRET=JwtSigningProdSecret_9988\n\
         ENCRYPTION_KEY=EncKeyAlphaBetaGamma_2026\n\
         ACCESS_TOKEN=Tok998877665544aaBB\n\
         REDIS_URL=redis://:RedisProd99!@10.0.1.25:6379/0\n\
         DB_REMOTE=postgres://admin:test1234@10.10.20.30:5432/prod\n\
         CLAUDE={claude_oat}\n\
         NOTION={notion_leg}\n\
         OAUTH={g_oauth}\n"
    );
    let env_hits = engine.scan_text(
        Path::new("/app/prod.env"),
        None,
        &env_payload,
        512,
        false,
        &[],
    );
    assert_eq!(
        env_hits.len(),
        9,
        "expected all 9 secrets in env, got {env_hits:#?}"
    );

    let aws_k = format!("{}{}", "AKIA", "8888JSONTESTKEY1");
    let gsk_k = format!(
        "{}{}",
        "gsk_", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789AbCdEf"
    );
    let single_line_json = format!(
        "{{\"padding\":\"{}\",\"password\":\"JsonPass!2026\",\"clientSecret\":\"CsProd_99887766\",\"aws\":\"{aws_k}\",\"groq\":\"{gsk_k}\",\"max_tokens\":8192,\"public_key\":\"ssh-ed25519\"}}",
        "a".repeat(9000)
    );
    let json_hits = engine.scan_text(
        Path::new("/app/mcp.json"),
        None,
        &single_line_json,
        single_line_json.len() as u64,
        false,
        &[],
    );
    assert!(
        json_hits.len() >= 4,
        "expected 4 secrets from >9KB line, got {json_hits:#?}"
    );
    for h in &json_hits {
        assert!(!h.masked_match.contains("JsonPass!2026"));
        assert!(!h.masked_match.contains("CsProd_99887766"));
        assert!(!h.masked_match.contains(&aws_k));
        assert!(!h.masked_match.contains(&gsk_k));
        assert!(!h.rule_name.is_empty());
    }

    let code_sample = "const DB_PASS = \"Company2026!\";\nconst PUBLIC_KEY = \"ssh-rsa\";\nlet auth_bypass = \"enabled123\";\n";
    let code_hits = engine.scan_text(Path::new("/app/cfg.ts"), None, code_sample, 128, false, &[]);
    assert_eq!(
        code_hits.len(),
        1,
        "expected only DB_PASS in cfg.ts, got {code_hits:#?}"
    );

    let memo = concat!(
        "ID: hong_gd / PASS: KorP@ss2026!\n",
        "10.20.30.40 root/Tricky#2026!\n",
        "비밀번호(초기): (ChangeMe2026!)\n",
        "비밀번호: SEOUL_2026\n",
        "csv_user,CsvPass!2026\n",
        "quoted.user / \"Pass2026!\"\n",
        "사내망\thong.gd\tExcel3Col!2026\n",
    );
    let memo_hits = engine.scan_text(
        Path::new("/home/u/Desktop/memo.txt"),
        None,
        memo,
        memo.len() as u64,
        true,
        &[],
    );
    assert_eq!(
        memo_hits.len(),
        7,
        "expected all 7 memo lines matched, got {memo_hits:#?}"
    );
    for secret in [
        "KorP@ss2026!",
        "Tricky#2026!",
        "ChangeMe2026!",
        "SEOUL_2026",
        "CsvPass!2026",
        "Pass2026!",
        "Excel3Col!2026",
    ] {
        for h in &memo_hits {
            assert!(
                !h.masked_match.contains(secret),
                "secret `{secret}` leaked in `{}`",
                h.masked_match
            );
        }
    }

    let hwp_vertical = "구분\n아이디\n비밀번호\n사내시스템\nhong_gd\nKorP@ss2026!\n";
    let hwp_hits = engine.scan_text(
        Path::new("/home/u/Desktop/accounts.hwp"),
        Some("HWP 본문(Section0)"),
        hwp_vertical,
        128,
        false,
        &[],
    );
    assert!(
        hwp_hits
            .iter()
            .any(|f| f.rule_id == "doc.tabular_password_header"),
        "expected vertical HWP table detected, got {hwp_hits:#?}"
    );

    assert!(
        engine
            .scan_text(
                Path::new("/repo/src/security.rs"),
                None,
                "let secret = Zeroizing::new(raw.trim().to_string());\n",
                64,
                false,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/repo/.env.example"),
                None,
                "OPENAI_API_KEY=your-openai-key-here\n# 일반 인증키 (Decoding 키 권장)\nTELEGRAM=123456:ABC-DEF1234\n",
                128,
                false,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/repo/SAFETY_PROOF_SUMMARY.md"),
                None,
                "| 구성요소 | 사용자 우려 | 차단 | 검증 |\n| 파일 시스템 | 암호화 파일 지우나? | 읽기전용 | 0건 |\n",
                128,
                true,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/repo/.git/config"),
                None,
                "[credential]\n\thelper = /mnt/c/Program Files/Git/mingw64/bin/git-credential-manager.exe\n",
                128,
                true,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/tmp/configuration.xml"),
                Some("ZIP(configuration.xml)"),
                "<Configuration><Add><Product ID=\"ProPlus2019Volume\"/></Add></Configuration>\n",
                96,
                true,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/Desktop/kw.xlsx"),
                Some("Excel(sheet2)"),
                "Spain\toled65c16la\tOled65c16la\t20\n",
                64,
                false,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/Downloads/raw.pdf"),
                Some("PDF 본문"),
                "+! $N$ : %J28#01a!\n",
                64,
                false,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/Desktop/notes.txt"),
                None,
                "- 상호 연결된 위키 노드와 3-Pane 시각화 대시보드\nTELEGRAM_BOT_TOKEN=123456789:AA...\n",
                128,
                true,
                &[]
            )
            .is_empty()
    );
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/project/src/rules.rs"),
                None,
                r#"Regex::new(r"(?i)(?:접속키|인증키|(?:\A|[\s|/])암호)").unwrap();"#,
                128,
                false,
                &[]
            )
            .is_empty()
    );
}

#[test]
fn high_precision_default_suppresses_pw_tokens_slash_pipe_and_prose() {
    let engine = RuleEngine::new();
    let noisy_doc = concat!(
        "foo / bar123!\n",
        "alpha | Beta99!\n",
        "Model / GalaxyS24\n",
        "user_pw = my_var\n",
        "max-pw: 120px\n",
        "pw 2026-12\n",
        "비밀번호 유효기간: 90일\n",
        "비밀번호 규칙: 8~16자\n",
        "암호 알고리즘: AES-256\n",
        "render_pass = \"main_1\"\n",
        "csrf_token = \"tok_12345\"\n",
        "url | pw | status\n",
        "https://portal.corp.local | ok | 200\n",
        "단독문자열 BlueSky2026\n",
        "blueSky99!\n",
    );
    let default_hits = engine.scan_text(
        Path::new("/home/u/Desktop/notes.txt"),
        None,
        noisy_doc,
        noisy_doc.len() as u64,
        false,
        &[],
    );
    assert!(
        default_hits.is_empty(),
        "High-precision default must return 0 hits on noisy prose/pw/slash/pipe samples, got {default_hits:#?}"
    );

    let noisy_code = "const token_type = \"bearer_v2\";\nlet color_token = \"#ff00aa\";\nconst password_policy = \"min8_alnum\";\nconst ok = { pass: !patch_ok, done: true };\n";
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/proj/app.html"),
                None,
                noisy_code,
                noisy_code.len() as u64,
                false,
                &[]
            )
            .is_empty()
    );

    assert!(
        engine
            .scan_filename(Path::new("/home/u/docs/secret_design_notes.md"))
            .is_none()
    );

    let real_doc = concat!(
        "관리자 비밀번호: KorP@ss2026!\n",
        "PW: Office#2026\n",
        "POSTGRES_PASSWORD=PgProd!2026\n",
        "ID: hong_gd / PASS: KorP@ss2026!\n",
        "시스템\t아이디\t비밀번호\n",
        "운영ERP\tadmin\tRealPass!2026\n",
    );
    let real_hits = engine.scan_text(
        Path::new("/home/u/Desktop/real_creds.txt"),
        None,
        real_doc,
        real_doc.len() as u64,
        false,
        &[],
    );
    assert_eq!(
        real_hits.len(),
        5,
        "Expected 5 real hits in High-Precision mode, got {real_hits:#?}"
    );

    let wide_hits = engine.scan_text(
        Path::new("/home/u/Desktop/wide_test.txt"),
        None,
        "hong.gildong / Pass2026!\nModel / GalaxyS24\nmax-pw: 120px\n",
        128,
        true,
        &[],
    );
    assert_eq!(
        wide_hits.len(),
        1,
        "Wide memo should hit hong.gildong / Pass2026! only, got {wide_hits:#?}"
    );

    let benign_config_noise = concat!(
        "url https://ipc_user:vqt0aBcDeFgHiJkLohrw@127.0.0.1:54123/index.html\n",
        "<map Token=\"b03f5f7f11d50a3a\" PublicKey=\"0024000004800000\"/>\n",
        "\"token\": \"NEW_ACHIEVEMENT_1_0_DESC\",\n",
        "\"token\": \"achievement_01_NAME\"\n",
    );
    assert!(
        engine
            .scan_text(
                Path::new("/home/u/app/resources.json"),
                None,
                benign_config_noise,
                benign_config_noise.len() as u64,
                false,
                &[]
            )
            .is_empty()
    );
}

#[test]
fn explicit_id_pw_pairs_and_short_ko_passwords_work_in_high_precision_default() {
    let engine = RuleEngine::new();
    let memo_path = Path::new(r"C:\Users\User\Desktop\새 텍스트 문서.txt");

    let repro = "id : dty\npw : ww111\n";
    let hits = engine.scan_text(memo_path, None, repro, repro.len() as u64, false, &[]);
    assert_eq!(hits.len(), 1, "expected desktop memo hit, got {hits:#?}");
    assert_eq!(hits[0].rule_id, "doc.explicit_id_pw_pair");
    assert_eq!(hits[0].severity, Severity::Critical);
    assert_eq!(hits[0].category, FindingCategory::PasswordDocument);
    assert_eq!(hits[0].masked_match, "pw : ****");
    assert_eq!(hits[0].paired_id.as_deref(), Some("dty"));
    assert!(!hits[0].masked_match.contains("ww111"));

    let strong_repro = "id : dty\npw : KorP@ss2026!\n";
    let strong_hits = engine.scan_text(
        memo_path,
        None,
        strong_repro,
        strong_repro.len() as u64,
        false,
        &[],
    );
    assert_eq!(strong_hits.len(), 1);
    assert_eq!(strong_hits[0].severity, Severity::Critical);
    assert_eq!(strong_hits[0].paired_id.as_deref(), Some("dty"));

    let pw_first_csv = "PW,ID\n\"PassFirst!2026\",alice\n";
    let csv_hits = engine.scan_text(
        Path::new("/home/u/Desktop/accounts.csv"),
        None,
        pw_first_csv,
        pw_first_csv.len() as u64,
        false,
        &[],
    );
    assert_eq!(csv_hits.len(), 1);
    assert_eq!(csv_hits[0].severity, Severity::Critical);
    assert_eq!(csv_hits[0].paired_id.as_deref(), Some("alice"));
    assert!(!csv_hits[0].masked_match.contains("PassFirst!2026"));

    let claude_oat = format!(
        "{}{}",
        "sk-ant-oat01-", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz0123456789"
    );
    let claude_hits = engine.scan_text(
        Path::new("/home/u/.claude/.credentials.json"),
        None,
        &format!("{{\"claudeAiOauth\":{{\"accessToken\":\"{claude_oat}\"}}}}"),
        256,
        false,
        &[],
    );
    assert_eq!(claude_hits.len(), 1);
    assert_eq!(claude_hits[0].rule_id, AI_CLI_SESSION_RULE_ID);
    assert_eq!(claude_hits[0].severity, Severity::High);
    assert_eq!(claude_hits[0].category, FindingCategory::CredentialFile);

    let fake_tok_id = format!("{}{}", "sk-proj-", "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz01");
    let sanitized = sanitize_paired_id(&fake_tok_id).unwrap();
    assert!(!sanitized.contains("AbCdEf0123456789"));
    assert_eq!(sanitize_paired_id("dty").as_deref(), Some("dty"));

    for sample in [
        "id : dty / pw : ww111\n",
        "id dty\npw ww111\n",
        "pw : 1234\nid : hong\n",
        "아이디 : hong\n\n비번 : a12\n",
        "비번 : ww111\n",
        "비밀번호 : 4829\n",
        "ID\tPW\ndty\tww111\n",
    ] {
        let sample_hits =
            engine.scan_text(memo_path, None, sample, sample.len() as u64, false, &[]);
        assert!(
            !sample_hits.is_empty(),
            "expected positive hit for sample {sample:?}, got {sample_hits:#?}"
        );
        assert_eq!(sample_hits[0].category, FindingCategory::PasswordDocument);
        assert!(
            !sample_hits[0].masked_match.contains("ww111")
                && !sample_hits[0].masked_match.contains("1234")
                && !sample_hits[0].masked_match.contains("4829")
                && !sample_hits[0].masked_match.contains("a12"),
            "plaintext leaked in {sample_hits:#?}"
        );
    }

    for benign in [
        "pw : ww111\n",
        "id : example\npw : 123456\n",
        "id : test\npw : 1234\n",
        "id : dty\npw : 변경예정\n",
        "id : dty\npw : ****\n",
        "id : dty\npw : 100px\n",
        "id : dty\npw : string\n",
        "비밀번호 유효기간: 90일\n",
        "암호 알고리즘: AES-256\n",
    ] {
        let neg_hits = engine.scan_text(memo_path, None, benign, benign.len() as u64, false, &[]);
        assert!(
            neg_hits.is_empty(),
            "expected 0 FPs for benign sample {benign:?}, got {neg_hits:#?}"
        );
    }
}

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn make_test_jwt(header_json: &str, payload_json: &str) -> String {
    format!(
        "{}.{}.SigAbcDef0123456789_-XYZ",
        b64url_encode(header_json.as_bytes()),
        b64url_encode(payload_json.as_bytes())
    )
}

#[test]
fn offline_jwt_validation_filters_expired_and_non_auth_profile_jwts() {
    let engine = RuleEngine::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000);

    let expired_old = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        r#"{"sub":"u1","exp":1665186589}"#,
    );
    let expired_just_over_24h = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(r#"{{"sub":"u1","exp":{}}}"#, now.saturating_sub(90_000)),
    );
    let expired_within_grace = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(r#"{{"sub":"u1","exp":{}}}"#, now.saturating_sub(3_600)),
    );
    let active_short_lived = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
            now.saturating_sub(60),
            now.saturating_add(3_600)
        ),
    );
    let active_long_lived = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
            now.saturating_sub(60),
            now.saturating_add(30 * 86_400)
        ),
    );
    let non_expiring = make_test_jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"svc","role":"service_role"}"#,
    );
    let userinfo_profile = make_test_jwt(
        r#"{"alg":"RS256","typ":"userinfo+jwt"}"#,
        r#"{"sub":"u1","country":"KR"}"#,
    );
    let non_auth_data_jws = make_test_jwt(
        r#"{"alg":"RS256"}"#,
        r#"{"seasons":[1,2],"queues":["ranked"]}"#,
    );
    let entitlement_receipt = make_test_jwt(
        r#"{"alg":"RS256"}"#,
        r#"{"sub":"u1","iat":1797171252,"at_hash":"abc","entitlements":["item1"]}"#,
    );
    let alg_none = make_test_jwt(
        r#"{"alg":"none","typ":"JWT"}"#,
        r#"{"sub":"u1","role":"admin"}"#,
    );
    let alg_none_empty_sig = format!(
        "{}.{}.",
        b64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
        b64url_encode(br#"{"sub":"u1"}"#)
    );
    let alg_none_garbage_evasion =
        "eyJhbGciOiJub25lIn0=GARBAGE!@#.NOT_EVEN_JSON!.my_real_secret_token!99";

    assert_eq!(
        classify_jwt(&expired_old, now),
        JwtValidity::InactiveOrNonAuth
    );
    assert_eq!(
        classify_jwt(&expired_just_over_24h, now),
        JwtValidity::InactiveOrNonAuth
    );
    assert_eq!(
        classify_jwt(&expired_within_grace, now),
        JwtValidity::ActiveShortLived
    );
    assert_eq!(
        classify_jwt(&active_short_lived, now),
        JwtValidity::ActiveShortLived
    );
    assert_eq!(
        classify_jwt(&active_long_lived, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );
    assert_eq!(
        classify_jwt(&non_expiring, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );
    assert_eq!(
        classify_jwt(&userinfo_profile, now),
        JwtValidity::InactiveOrNonAuth
    );
    assert_eq!(
        classify_jwt(&non_auth_data_jws, now),
        JwtValidity::InactiveOrNonAuth
    );
    assert_eq!(
        classify_jwt(&entitlement_receipt, now),
        JwtValidity::ActiveShortLived
    );
    assert_eq!(classify_jwt(&alg_none, now), JwtValidity::InactiveOrNonAuth);
    assert_eq!(
        classify_jwt(&alg_none_empty_sig, now),
        JwtValidity::InactiveOrNonAuth
    );
    assert_eq!(
        classify_jwt(alg_none_garbage_evasion, now),
        JwtValidity::NotJwt
    );
    assert!(decode_jwt_base64url("eyJhIjoxMjN9A").is_none());
    assert!(decode_jwt_base64url("eyJhIjoxMjN9=XYZ").is_none());

    let custom_camel_jwt = make_test_jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"userId":"12345","isAdmin":true}"#,
    );
    let custom_service_jwt = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        r#"{"service":"billing","env":"prod"}"#,
    );
    let hasura_jwt = make_test_jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"https://hasura.io/jwt/claims":{"x-hasura-default-role":"admin"}}"#,
    );
    assert_eq!(
        classify_jwt(&custom_camel_jwt, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );
    assert_eq!(
        classify_jwt(&custom_service_jwt, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );
    assert_eq!(
        classify_jwt(&hasura_jwt, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );

    let typ_null_jwt = make_test_jwt(r#"{"typ":null}"#, r#"{"sub":"1"}"#);
    let alg_null_jwt = make_test_jwt(r#"{"alg":null}"#, r#"{"sub":"1"}"#);
    let alg_num_jwt = make_test_jwt(r#"{"alg":123}"#, r#"{"sub":"1"}"#);
    let multibyte_typ_jwt = make_test_jwt(
        r#"{"alg":"HS256","typ":"aaaaaaaaaa한글"}"#,
        r#"{"sub":"1"}"#,
    );
    assert_eq!(classify_jwt(&typ_null_jwt, now), JwtValidity::NotJwt);
    assert_eq!(classify_jwt(&alg_null_jwt, now), JwtValidity::NotJwt);
    assert_eq!(classify_jwt(&alg_num_jwt, now), JwtValidity::NotJwt);
    assert_eq!(
        classify_jwt(&multibyte_typ_jwt, now),
        JwtValidity::ActiveLongLivedOrPermanent
    );

    let yaml_expired = format!(
        "token: {expired_old}\nuserinfo: {userinfo_profile}\ndata: {non_auth_data_jws}\nunsigned: {alg_none_empty_sig}\n"
    );
    let yaml_hits = engine.scan_text(
        Path::new("/app/system.yaml"),
        None,
        &yaml_expired,
        yaml_expired.len() as u64,
        false,
        &[],
    );
    assert!(
        yaml_hits.is_empty(),
        "expired/userinfo/unsigned JWT in YAML must produce 0 findings, got {yaml_hits:#?}"
    );

    let yaml_active = format!("token: {active_short_lived}\nservice_jwt: {non_expiring}\n");
    let active_hits = engine.scan_text(
        Path::new("/app/config.yaml"),
        None,
        &yaml_active,
        yaml_active.len() as u64,
        false,
        &[],
    );
    assert_eq!(
        active_hits.len(),
        2,
        "active and non-expiring JWTs must be detected, got {active_hits:#?}"
    );
}

#[test]
fn diagnostic_logs_preserve_cwe532_permanent_secrets_and_suppress_ephemeral_noise() {
    let engine = RuleEngine::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000);
    let short_lived_jwt = make_test_jwt(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        &format!(
            r#"{{"sub":"u1","iat":{},"exp":{}}}"#,
            now.saturating_sub(60),
            now.saturating_add(3_600)
        ),
    );
    let non_expiring_jwt = make_test_jwt(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"svc","role":"service_role"}"#,
    );

    let noisy_log = format!(
        "2026-12-13 INFO launch args: --remoting-auth-token=xG_Z9kLm2Pq8XiNw --app-pid=1234\n\
         2026-12-13 INFO args: --desktopclient-auth-token=pRb-7mN2qX8kLqFQ --desktopclient-app-port=54321\n\
         2026-12-13 DEBUG \"auth-token\": \"pRb-7mN2qX8kLqFQ\"\n\
         2026-12-13 DEBUG Updating access token: {short_lived_jwt}\n\
         2026-12-13 DEBUG Launching URL using user token: customapp://open/item/12345\n\
         2026-12-13 TRACE {{\"players\":1,\"joinSecret\":\"join9kLm2Pq8XiNw01\",\"presenceSecret\":\"pres9kLm2Pq8XiNw01\"}}\n"
    );
    let noise_hits = engine.scan_text(
        Path::new("/opt/SomeApp/Logs/client.log"),
        None,
        &noisy_log,
        noisy_log.len() as u64,
        false,
        &[],
    );
    assert!(
        noise_hits.is_empty(),
        "ephemeral runtime log telemetry must produce 0 findings, got {noise_hits:#?}"
    );

    let fake_aws = ["AKIA", "IOSFODNN7REALKEY"].concat();
    let fake_oauth = ["GOCSPX-", "RealClientSecretValue1234567"].concat();
    let fake_whsec = ["whsec_", "9kLm2Pq8XiNw01AbCdEf"].concat();
    let fake_shpat = ["shpat_", "9f8e7d6c5b4a3210fedcba9876543210"].concat();
    let fake_tskey = ["tskey-auth-", "k123456CNTRL-AbCdEfGhIjKlMnOpQrStUv"].concat();
    let cwe532_log = format!(
        "2026-12-13 ERROR AWS_ACCESS_KEY_ID={fake_aws}\n\
         2026-12-13 ERROR oauth={fake_oauth}\n\
         2026-12-13 ERROR db=postgresql://admin:ProdPass!99xZ@db.corp.internal:5432/prod\n\
         2026-12-13 ERROR DB_PASSWORD=ProdDbSecret!99xZ\n\
         2026-12-13 ERROR stripeSecret={fake_whsec}\n\
         2026-12-13 ERROR auth.clientSecret=ProdClientSecret!99xZ\n\
         2026-12-13 ERROR myServiceSecret=ProdServiceSecret!99xZ\n\
         2026-12-13 ERROR refresh_token=1//0gRealRefreshTokenValue99xZqAbc\n\
         2026-12-13 ERROR access_token={fake_shpat}\n\
         2026-12-13 ERROR token={fake_tskey}\n\
         2026-12-13 ERROR access_token=00AbCdEfGhIjKlMnOpQrStUvWxYz1234567890\n\
         2026-12-13 ERROR bearer_token=K8sProdPermanentBearerToken99xZqAbc\n\
         2026-12-13 ERROR auth_token=ProdServiceAuthToken!99xZqAbc\n\
         2026-12-13 ERROR cli --api-auth-token=ProdStaticServiceToken99xZ\n\
         2026-12-13 ERROR Authorization: Bearer {non_expiring_jwt}\n\
         2026-12-13 ERROR 관리자 비밀번호: ProdKoPass!99\n"
    );
    let real_hits = engine.scan_text(
        Path::new("/opt/SomeApp/Logs/server.log"),
        None,
        &cwe532_log,
        cwe532_log.len() as u64,
        false,
        &[],
    );
    assert_eq!(
        real_hits.len(),
        16,
        "all 16 CWE-532 permanent secrets in .log must be caught, got {}: {real_hits:#?}",
        real_hits.len()
    );

    assert!(!is_diagnostic_log_file(
        Path::new("/srv/logs/login.json"),
        "json",
        "login.json"
    ));
    assert!(!is_diagnostic_log_file(
        Path::new("/srv/logs/catalog.json"),
        "json",
        "catalog.json"
    ));
    assert!(!is_diagnostic_log_file(
        Path::new("/home/user/projects/log/app/src/app-trace.json"),
        "json",
        "app-trace.json"
    ));
    assert!(is_diagnostic_log_file(
        Path::new("/opt/App/Logs/Sub Logs/client-tracing.json"),
        "json",
        "client-tracing.json"
    ));
    let txt_in_logs = format!("auth-token: pRb-7mN2qX8kLqFQ\n{short_lived_jwt}\n");
    let txt_hits = engine.scan_text(
        Path::new("/home/user/Desktop/Logs/passwords.txt"),
        None,
        &txt_in_logs,
        txt_in_logs.len() as u64,
        false,
        &[],
    );
    assert!(
        txt_hits.len() >= 2,
        "plain .txt inside Desktop/Logs must remain fully scanned, got {txt_hits:#?}"
    );
}

#[test]
fn template_comments_hashed_password_and_credentialless_uris_filtered() {
    let engine = RuleEngine::new();

    let jmx_template = "\
# Passwords can be specified via clear text or via a hash.\n\
# hashedPassword = base64_encoded_64_byte_salt W base64_encoded_hash W hash_algorithm\n\
# db_password = your_production_db_password_value\n";
    let tpl_hits = engine.scan_text(
        Path::new("/opt/jre/conf/management/jmxremote.password.template"),
        None,
        jmx_template,
        jmx_template.len() as u64,
        false,
        &[],
    );
    assert!(
        tpl_hits.is_empty(),
        "template comment identifiers & hashedPassword must produce 0 findings, got {tpl_hits:#?}"
    );

    let live_yaml_passphrase = "# DB_PASSWORD = correct-horse-battery-staple\n";
    let live_yaml_hits = engine.scan_text(
        Path::new("/app/prod.yaml"),
        None,
        live_yaml_passphrase,
        live_yaml_passphrase.len() as u64,
        false,
        &[],
    );
    assert!(
        !live_yaml_hits.is_empty(),
        "commented-out passphrase in live prod.yaml must still be caught"
    );

    let commented_real = "# DB_PASSWORD = X9k@mP2vQ7!rL4z\n";
    let commented_hits = engine.scan_text(
        Path::new("/app/config.conf.template"),
        None,
        commented_real,
        commented_real.len() as u64,
        false,
        &[],
    );
    assert!(
        !commented_hits.is_empty(),
        "commented-out real high-entropy password must still be caught"
    );

    let uri_samples = "\
token: customapp://open/item/12345\n\
token: vscode://file/home/user/project\n\
redirect_token: https://portal.acme-corp.io/auth/callback\n";
    let uri_fp_hits = engine.scan_text(
        Path::new("/app/config.yaml"),
        None,
        uri_samples,
        uri_samples.len() as u64,
        false,
        &[],
    );
    assert!(
        uri_fp_hits.is_empty(),
        "credentialless RFC 3986 URIs in YAML must produce 0 findings, got {uri_fp_hits:#?}"
    );
    let json_uri = r#"{"auth_token": "customapp://open/item/12345"}"#;
    let json_uri_hits = engine.scan_text(
        Path::new("/app/config.json"),
        None,
        json_uri,
        json_uri.len() as u64,
        false,
        &[],
    );
    assert!(
        json_uri_hits.is_empty(),
        "credentialless RFC 3986 URI in JSON structured config must produce 0 findings, got {json_uri_hits:#?}"
    );

    let uri_real = "\
api_token: https://api.acme-corp.io/v1?pass=X9kMp2vQ7rL4z82n\n\
callback_token: https://app.acme-corp.io/cb#access_token=X9kMp2vQ7rL4z82n\n\
api_secret: ab://CdEfGhIjKlMnOpQrStUv12\n\
password: myPass://Secret!99\n";
    let uri_real_hits = engine.scan_text(
        Path::new("/app/config.ini"),
        None,
        uri_real,
        uri_real.len() as u64,
        false,
        &[],
    );
    assert_eq!(
        uri_real_hits.len(),
        4,
        "query/fragment secret URIs, opaque scheme-like secret, and password with :// must all be caught, got {uri_real_hits:#?}"
    );
}

#[test]
fn detects_docker_x_api_key_mixed_case_mock_kr_pw_and_suppresses_league_log_noise() {
    let engine = RuleEngine::new();

    let docker_cfg = r#"{"auths":{"ghcr.io":{"auth":"dXNlcjpzdXBlclNlY3JldFBhc3N3b3JkOTk="}}}"#;
    let docker_hits = engine.scan_text(
        Path::new("/home/dev/.docker/config.json"),
        None,
        docker_cfg,
        docker_cfg.len() as u64,
        false,
        &[],
    );
    assert!(
        !docker_hits.is_empty(),
        ".docker/config.json auth secret must be detected"
    );

    let http_req = "GET /v1/users HTTP/1.1\nX-API-Key: Sk9X-live-K8mP2vQ7rL4z99xB1n\n";
    let http_hits = engine.scan_text(
        Path::new("/home/dev/requests.http"),
        None,
        http_req,
        http_req.len() as u64,
        false,
        &[],
    );
    assert!(
        !http_hits.is_empty(),
        "X-API-Key header must be detected, got {http_hits:#?}"
    );

    let stripe_with_mixed_mock =
        format!("api_key = {}\n", ["sk", "live", "AbCdEfGhImOcK1234567890Qr"].join("_"));
    let mixed_hits = engine.scan_text(
        Path::new("/home/dev/app.env"),
        None,
        &stripe_with_mixed_mock,
        stripe_with_mixed_mock.len() as u64,
        false,
        &[],
    );
    assert!(
        !mixed_hits.is_empty(),
        "mixed-case mOcK substring inside real Base64/Stripe token must not suppress it"
    );

    let bounded_mock =
        format!("api_key = {}\n", ["sk", "live", "mock_token_1234567890abcdef"].join("_"));
    let bounded_mock_hits = engine.scan_text(
        Path::new("/home/dev/app.env"),
        None,
        &bounded_mock,
        bounded_mock.len() as u64,
        false,
        &[],
    );
    assert!(
        bounded_mock_hits.is_empty(),
        "delimiter-bounded mock token must still be suppressed: {bounded_mock_hits:#?}"
    );

    let kr_pw = "password = P@ssw0rd!2026.kr\ncontact = support@example.co.kr\n";
    let kr_hits = engine.scan_text(
        Path::new("/home/dev/notes.txt"),
        None,
        kr_pw,
        kr_pw.len() as u64,
        false,
        &[],
    );
    assert_eq!(
        kr_hits.len(),
        1,
        "password ending in .kr with special symbols must be detected while domain email is ignored: {kr_hits:#?}"
    );

    let fake_aws_b64 = format!(
        "000001.234| ALWAYS| telemetry b64 +{}ABcDeFgHiJkLmNo/{}XYZ123456789012/=\n",
        "ASIA", "AKIA"
    );
    let league_noise = format!(
        "{fake_aws_b64}\
         000002.000| OKAY| Asset Pack ID: a1b2c3d4e5f6789012345678\n\
         refresh_token=deadbeef01\n\
         000003.000| OKAY| authToken=AuthenticationServiceReady state=connected\n"
    );
    let league_fp = engine.scan_text(
        Path::new("/logs/2026-12-16_LeagueClient.log"),
        None,
        &league_noise,
        league_noise.len() as u64,
        false,
        &[],
    );
    assert!(
        league_fp.is_empty(),
        "diagnostic LeagueClient.log telemetry/Asset Pack ID must produce 0 findings, got {league_fp:#?}"
    );

    let real_log_aws = format!(
        "000004.000| WARN| aws_access_key_id = {}IOSFODNN7REAL99X\n",
        "AKIA"
    );
    let log_aws_hits = engine.scan_text(
        Path::new("/logs/2026-12-16_LeagueClient.log"),
        None,
        &real_log_aws,
        real_log_aws.len() as u64,
        false,
        &[],
    );
    assert!(
        log_aws_hits.iter().any(|h| h.rule_id == "secret.aws_access_key"),
        "real standalone AWS key inside .log must still be detected: {log_aws_hits:#?}"
    );
}
