use std::collections::BTreeMap;

use aho_corasick::AhoCorasick;
use regex::Regex;

use crate::rule_pack::RulePack;

use super::vendor::CompiledVendorRule;
use super::{
    B_AUTH_HEADER, B_AWS_ACCESS, B_AWS_SECRET, B_AZURE_KEY, B_DISCORD, B_EN, B_FILEZILLA, B_GCP_SA,
    B_GITHUB_CLASSIC, B_JWT, B_KO, B_NPM_AUTH, B_PACK, B_PII, B_PRIVATE_KEY, B_REMOTE_PASS,
    B_URI, B_WIREGUARD,
};

const CORE_KEYWORD_SPECS: &[(&str, u64)] = &[
    ("akia", B_AWS_ACCESS),
    ("asia", B_AWS_ACCESS),
    ("agpa", B_AWS_ACCESS),
    ("aida", B_AWS_ACCESS),
    ("aroa", B_AWS_ACCESS),
    ("aipa", B_AWS_ACCESS),
    ("anpa", B_AWS_ACCESS),
    ("anva", B_AWS_ACCESS),
    ("aws_secret", B_AWS_SECRET | B_EN),
    ("aws-secret", B_AWS_SECRET | B_EN),
    ("awssecret", B_AWS_SECRET | B_EN),
    ("ghp_", B_GITHUB_CLASSIC),
    ("gho_", B_GITHUB_CLASSIC),
    ("ghu_", B_GITHUB_CLASSIC),
    ("ghs_", B_GITHUB_CLASSIC),
    ("ghr_", B_GITHUB_CLASSIC),
    ("secret_", B_EN),
    ("webhooks/", B_DISCORD),
    ("_authtoken", B_NPM_AUTH | B_EN),
    ("-----begin", B_PRIVATE_KEY),
    ("putty-user-key-file", B_PRIVATE_KEY),
    ("accountkey=", B_AZURE_KEY | B_EN),
    ("://", B_URI),
    ("<pass", B_FILEZILLA),
    ("eyj", B_JWT),
    ("authorization", B_AUTH_HEADER),
    ("bearer ", B_AUTH_HEADER),
    ("curl ", B_AUTH_HEADER),
    ("sshpass", B_AUTH_HEADER),
    ("docker login", B_AUTH_HEADER),
    ("mysql ", B_AUTH_HEADER),
    ("password", B_EN | B_REMOTE_PASS),
    ("passwd", B_EN),
    ("pwd", B_EN),
    ("_pass", B_EN),
    ("-pass", B_EN),
    ("dbpass", B_EN),
    ("passphrase", B_EN),
    ("secret", B_EN),
    ("token", B_EN),
    ("api_key", B_EN),
    ("apikey", B_EN),
    ("access_key", B_EN),
    ("accesskey", B_EN),
    ("private_key", B_EN | B_GCP_SA),
    ("privatekey", B_EN | B_WIREGUARD),
    ("master_key", B_EN),
    ("masterkey", B_EN),
    ("encryption_key", B_EN),
    ("encryptionkey", B_EN),
    ("signing_key", B_EN),
    ("signingkey", B_EN),
    ("service_role_key", B_EN),
    ("service_key", B_EN),
    ("auth_key", B_EN),
    ("비밀번호", B_KO),
    ("패스워드", B_KO),
    ("비번", B_KO),
    ("암호", B_KO),
    ("인증키", B_KO),
    ("접속키", B_KO),
    ("시크릿", B_KO),
    ("pw", B_KO | B_EN),
    ("p/w", B_KO),
    ("pass", B_EN),
    ("service_account", B_GCP_SA),
    ("private_key_id", B_GCP_SA),
    ("connectionstring", B_EN),
    ("connstr", B_EN),
    ("주민등록", B_PII),
    ("주민번호", B_PII),
    ("외국인등록", B_PII),
    ("생년월일", B_PII),
    ("운전면허", B_PII),
    ("면허번호", B_PII),
    ("여권번호", B_PII),
    ("여권", B_PII),
    ("카드번호", B_PII),
    ("신용카드", B_PII),
    ("체크카드", B_PII),
    ("법인카드", B_PII),
    ("계좌번호", B_PII),
    ("급여계좌", B_PII),
    ("입금계좌", B_PII),
    ("건강보험", B_PII),
    ("보험증", B_PII),
    ("원천징수", B_PII),
    ("연말정산", B_PII),
    ("급여명세", B_PII),
    ("인사평가", B_PII),
    ("비상연락", B_PII),
    ("연락망", B_PII),
    ("사원명부", B_PII),
    ("직원명부", B_PII),
    ("임직원", B_PII),
    ("이력서", B_PII),
    ("인사카드", B_PII),
    ("사원명", B_PII),
    ("직원명", B_PII),
    ("사번", B_PII),
    ("passport", B_PII),
    ("jumin", B_PII),
];

const MEMO_KO_KEYWORDS: &[&str] = &[
    "그룹웨어",
    "사내포털",
    "포털",
    "인트라넷",
    "웹메일",
    "사내메일",
    "메일",
    "지라",
    "컨플루언스",
    "노션",
    "슬랙",
    "깃랩",
    "깃허브",
    "젠킨스",
    "위키",
    "방화벽",
    "나스",
    "원격",
    "공유기",
    "와이파이",
    "도메인",
    "호스팅",
    "운영서버",
    "개발서버",
    "스테이징",
    "테스트서버",
    "서버",
    "오라클",
    "네이버",
    "카카오",
    "구글",
    "아이디",
    "로그인",
    "비밀번호",
    "패스워드",
    "비번",
    "암호",
];

pub(crate) struct CoreRegexes {
    pub(crate) aws_access_key: Regex,
    pub(crate) aws_secret_key: Regex,
    pub(crate) github_classic: Regex,
    pub(crate) discord_webhook: Regex,
    pub(crate) npm_auth_token: Regex,
    pub(crate) private_key_header: Regex,
    pub(crate) putty_header: Regex,
    pub(crate) wireguard_private_key: Regex,
    pub(crate) azure_account_key: Regex,
    pub(crate) db_uri: Regex,
    pub(crate) http_basic_auth_url: Regex,
    pub(crate) jwt_token: Regex,
    pub(crate) generic_en_assign: Regex,
    pub(crate) generic_ko_assign: Regex,
    pub(crate) explicit_id_assign: Regex,
    pub(crate) explicit_pw_assign: Regex,
    pub(crate) xshell_pass: Regex,
    pub(crate) filezilla_pass: Regex,
    pub(crate) winscp_pass: Regex,
    pub(crate) table_account_hdr: Regex,
    pub(crate) table_password_hdr: Regex,
    pub(crate) memo_ipv4: Regex,
    pub(crate) memo_email: Regex,
    pub(crate) memo_account: Regex,
    pub(crate) memo_id_assign: Regex,
    pub(crate) memo_service_en: Regex,
    pub(crate) memo_service_ko: AhoCorasick,
    pub(crate) uuid_re: Regex,
    pub(crate) semver_re: Regex,
    pub(crate) auth_bearer: Regex,
    pub(crate) auth_basic: Regex,
    pub(crate) cli_curl_user: Regex,
    pub(crate) cli_pass_flag: Regex,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid static core regex")
}

const PAT_AWS_ACCESS_KEY: &str = r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})\b";
const PAT_AWS_SECRET_KEY: &str = r#"(?i)(?:aws[_-]?secret[_-]?(?:access[_-]?)?key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:["'\s,;]|$)"#;
const PAT_DISCORD_WEBHOOK: &str =
    r"(?i)discord(?:app)?\.com/api/webhooks/\d+/([A-Za-z0-9_\-]{50,})";
const PAT_PRIVATE_KEY_HEADER: &str =
    r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----)";
const PAT_WIREGUARD_PRIVATE_KEY: &str = r"(?i)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{42,43}=)\s*$";
const PAT_DB_URI: &str = r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|oracle|jdbc:[a-z0-9]+)://([^\s:/@'"]*):([^\s/@'"]{3,})@([^\s/'"]+)"#;
const PAT_HTTP_BASIC_AUTH_URL: &str =
    r#"(?i)\bhttps?://([^\s:/@'"]+):([^\s/@'"]{6,})@(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)"#;
const PAT_JWT_TOKEN: &str =
    r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b";
const PAT_GENERIC_EN_ASSIGN: &str = r#"(?i)(?:^|[\s"'(\[{,;])((?:(?:[A-Za-z0-9.\-]*[_.\-])?(?:password|passwd|pwd|passphrase)|[A-Za-z0-9.\-]+[_.\-](?:pass|pw)|(?:[A-Za-z0-9.\-]*[_.\-])?(?:secret|secret_?key|client_?secret|app_?secret|jwt_?secret|session_?secret|auth_?secret|webhook_?secret|signing_?secret|cookie_?secret|api_?key|access_?key|private_?key|master_?key|encryption_?key|signing_?key|service_?role_?key|service_?key|auth_?key|(?:auth|oauth|access|refresh|api|bot|bearer|private|session|webhook|signing|vault|pat|npm|github|gitlab|slack|vercel|cloudflare|supabase|sentry)_?token|token)|pw|pass|(?-i:[a-z][A-Za-z0-9]{0,32}(?:Password|Passwd|Pwd|Pw|Passphrase|SecretKey|ClientSecret|ApiKey|AccessKey|PrivateKey|EncryptionKey|MasterKey|SigningKey|AuthKey|AuthToken|AccessToken|RefreshToken|ApiToken|PrivateToken|BotToken|BearerToken|Secret))))(?:\\?["'])?\s*[:=]\s*(?:\\?(["']))?([^\s"'#,;}\]]{6,})["']?"#;
const PAT_GENERIC_KO_ASSIGN: &str = r#"(?:(?:비밀번호|패스워드|초기비번|관리자비번|접속암호|접속비번|비번)(?:\([^)\r\n]{1,16}\))?(?:\s*[:=]\s*|(?:은|는)?\s+)|(?:^|[\s,/|(\[-])(?:암호|인증키|접속키|시크릿키?)(?:\([^)\r\n]{1,16}\))?\s*[:=]\s*|(?:^|[\s"'(\[{,;|/])[Pp]/?[Ww](?:\([^)\r\n]{1,16}\))?\s*[:=]\s*)["'(\[]?([^\s"',;|`·()\[\]{}]{4,})["')\]]?"#;
const PAT_EXPLICIT_ID_ASSIGN: &str = r#"(?i)(?:^|[\s"'(\[{,;|/·\-•*])(?:아이디|계정명?|로그인\s*id|사용자\s*id|사용자명|사번|i/?d|(?:[A-Za-z0-9_]+_)?user(?:_?id|_?name|name)?|(?:[A-Za-z0-9_]+_)?login(?:_?id)?|(?:[A-Za-z0-9_]+_)?account(?:_?(?:id|name))?)(?:\([^)\r\n]{1,16}\))?["']?\s*[:=]\s*["']?([^\s"',;|`()\[\]{}]{2,64})["']?"#;
const PAT_EXPLICIT_PW_ASSIGN: &str = r#"(?i)(?:^|[\s"'(\[{,;|/·\-•*])(?:비밀번호|패스워드|초기비번|관리자비번|접속비번|접속암호|비번|암호|p/?w|pwd|passwd|password|passphrase|pass|user_?pw)(?:\([^)\r\n]{1,16}\))?\s*[:=]\s*["']?([^\s"',;|`()\[\]{}]{3,64})["']?"#;
const PAT_TABLE_ACCOUNT_HDR: &str = r"(?i)^(?:아이디|계정|계정명|사용자|사용자명|사용자id|로그인id|사번|id|user|userid|user_id|username|user_name|account|login|login_id)$";
const PAT_TABLE_PASSWORD_HDR: &str = r"(?i)^(?:비밀번호|패스워드|비번|초기비번|접속암호|접속비번|현재비번|변경비번|암호|p/w|pw|password|passwd|pwd|pass|user_pw)$";
const PAT_MEMO_IPV4: &str =
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b";
const PAT_MEMO_ACCOUNT: &str = r"(?i)(?:^|[\s,/|])(?:root|admin|administrator|sa|sys|oracle|postgres|mysql|ubuntu|ec2-user|관리자|계정|어드민)(?:$|[\s:/|,=])";
const PAT_MEMO_SERVICE_EN: &str = r"(?i)\b(?:erp|vpn|gw|jira|confluence|notion|slack|gitlab|github|jenkins|wiki|nas|rdp|ssh|ftp|sftp|wifi|wi-fi|was|aws|gcp|azure|portal|intranet|webmail|login)\b";
const PAT_AUTH_BEARER: &str =
    r#"(?i)\bauthorization["']?\s*[:=]\s*["']?bearer\s+([A-Za-z0-9._\-+/=]{16,})"#;
const PAT_AUTH_BASIC: &str =
    r#"(?i)\bauthorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/=]{12,})"#;
const PAT_CLI_CURL_USER: &str = r#"(?i)\bcurl\b[^\r\n]{0,200}?(?:\s-u\s*|\s--user(?:=|\s+))["']?([^\s:'"$\{]{2,64}):([^\s'"$\{]{4,128})["']?"#;
const PAT_CLI_PASS_FLAG: &str = r#"(?i)(?:\bsshpass\s+-p\s*|\bdocker\s+login\b[^\r\n]{0,160}?(?:\s-p\s*|\s--password(?:=|\s+))|\bmysql\b[^\r\n]{0,160}?(?:\s--password=|\s-p))["']?([^\s'"$\{-][^\s'"$\{]{3,127})["']?"#;

pub(crate) fn compile_core_regexes() -> CoreRegexes {
    CoreRegexes {
        aws_access_key: re(PAT_AWS_ACCESS_KEY),
        aws_secret_key: re(PAT_AWS_SECRET_KEY),
        github_classic: re(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b"),
        discord_webhook: re(PAT_DISCORD_WEBHOOK),
        npm_auth_token: re(r"//[^\s]+/:_authToken=([A-Za-z0-9._\-]{16,})"),
        private_key_header: re(PAT_PRIVATE_KEY_HEADER),
        putty_header: re(r"(PuTTY-User-Key-File-[23]:)"),
        wireguard_private_key: re(PAT_WIREGUARD_PRIVATE_KEY),
        azure_account_key: re(r"(?i)AccountKey=([A-Za-z0-9+/=]{40,})"),
        db_uri: re(PAT_DB_URI),
        http_basic_auth_url: re(PAT_HTTP_BASIC_AUTH_URL),
        jwt_token: re(PAT_JWT_TOKEN),
        generic_en_assign: re(PAT_GENERIC_EN_ASSIGN),
        generic_ko_assign: re(PAT_GENERIC_KO_ASSIGN),
        explicit_id_assign: re(PAT_EXPLICIT_ID_ASSIGN),
        explicit_pw_assign: re(PAT_EXPLICIT_PW_ASSIGN),
        xshell_pass: re(r"(?i)^Password=([^\r\n]{4,})"),
        filezilla_pass: re(r#"(?i)<Pass(?:\s+encoding="[^"]*")?>([^<]{4,})</Pass>"#),
        winscp_pass: re(r"(?i)^Password=([0-9A-Fa-f]{12,})"),
        table_account_hdr: re(PAT_TABLE_ACCOUNT_HDR),
        table_password_hdr: re(PAT_TABLE_PASSWORD_HDR),
        memo_ipv4: re(PAT_MEMO_IPV4),
        memo_email: re(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
        memo_account: re(PAT_MEMO_ACCOUNT),
        memo_id_assign: re(r"(?i)\b(?:id|user(?:name)?|login)\s*[:=]"),
        memo_service_en: re(PAT_MEMO_SERVICE_EN),
        memo_service_ko: AhoCorasick::builder()
            .build(MEMO_KO_KEYWORDS)
            .expect("valid Korean workplace service keywords"),
        uuid_re: re(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
        semver_re: re(r"(?i)^v?\d+\.\d+(?:\.\d+)?(?:-[0-9a-z.\-]+)?(?:\+[0-9a-z.\-]+)?$"),
        auth_bearer: re(PAT_AUTH_BEARER),
        auth_basic: re(PAT_AUTH_BASIC),
        cli_curl_user: re(PAT_CLI_CURL_USER),
        cli_pass_flag: re(PAT_CLI_PASS_FLAG),
    }
}

pub(crate) fn build_prefilter(
    vendor_rules: &[CompiledVendorRule],
    pack: &RulePack,
) -> (AhoCorasick, Vec<u64>, Vec<u64>) {
    let mut kw_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for &(k, m) in CORE_KEYWORD_SPECS {
        let entry = kw_map.entry(k.to_ascii_lowercase()).or_insert((0, 0));
        entry.0 |= m;
    }
    for vr in vendor_rules {
        for kw in vr.spec.keywords {
            let entry = kw_map.entry(kw.to_ascii_lowercase()).or_insert((0, 0));
            entry.0 |= vr.bit;
        }
    }
    let many_pack_rules = pack.rules.len() > 64;
    for (rule_idx, rule) in pack.rules.iter().enumerate() {
        let pack_bit = if many_pack_rules {
            u64::MAX
        } else {
            1u64 << rule_idx
        };
        for kw in &rule.keywords {
            let entry = kw_map.entry(kw.clone()).or_insert((0, 0));
            entry.0 |= B_PACK;
            entry.1 |= pack_bit;
        }
    }
    let keywords: Vec<String> = kw_map.keys().cloned().collect();
    let prefilter_masks: Vec<u64> = kw_map.values().map(|&(m, _)| m).collect();
    let prefilter_pack_masks: Vec<u64> = kw_map.values().map(|&(_, pm)| pm).collect();
    let prefilter = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(&keywords)
        .expect("valid prefilter keywords");
    (prefilter, prefilter_masks, prefilter_pack_masks)
}
