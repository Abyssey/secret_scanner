#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use secret_scanner::model::{Finding, ScanPreset, ScanRequest, ScanSnapshot, ScanStatus, Severity};
use secret_scanner::rules::{RuleEngine, TextScanOptions};
use secret_scanner::scanner::ScannerEngine;
use secret_scanner::web::LocalWebServer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const DETERMINISTIC_EPOCH_SECS: u64 = 1_700_000_000;
const BASELINE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/verify_100x_baseline.json"
);

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ss_v100x_{label}_{}_{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

fn write_deterministic_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let mut f = File::create(path).expect("create file");
    f.write_all(content).expect("write file");
    f.flush().expect("flush");
    let ts = SystemTime::UNIX_EPOCH + Duration::from_secs(DETERMINISTIC_EPOCH_SECS);
    let _ = f.set_modified(ts);
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ScenarioDigest {
    name: String,
    status: String,
    count: usize,
    payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct EndpointTelemetry {
    name: String,
    iterations: usize,
    concurrency: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    rps: f64,
    bytes_transferred: usize,
    peak_rss_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ScanTelemetry {
    files: usize,
    bytes: u64,
    findings: usize,
    wall_ms: f64,
    mb_per_sec: f64,
    files_per_sec: f64,
    walk_read_ms: f64,
    peak_rss_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaselineOracle {
    scenarios: BTreeMap<String, ScenarioDigest>,
    #[serde(default)]
    telemetry: BTreeMap<String, EndpointTelemetry>,
    #[serde(default)]
    scan_telemetry: Option<ScanTelemetry>,
}

fn load_or_empty_oracle() -> BaselineOracle {
    if let Ok(raw) = fs::read_to_string(BASELINE_PATH)
        && let Ok(parsed) = serde_json::from_str::<BaselineOracle>(&raw)
    {
        return parsed;
    }
    BaselineOracle {
        scenarios: BTreeMap::new(),
        telemetry: BTreeMap::new(),
        scan_telemetry: None,
    }
}

fn save_oracle(oracle: &BaselineOracle) {
    let serialized = serde_json::to_string_pretty(oracle).expect("serialize oracle");
    fs::write(BASELINE_PATH, format!("{serialized}\n")).expect("write oracle");
}

fn normalize_path_str(s: &str, root: &Path) -> String {
    let root_norm = root.to_string_lossy().replace('\\', "/");
    s.replace('\\', "/").replace(&root_norm, "<ROOT>")
}

fn normalize_snapshot(snap: &ScanSnapshot, root: &Path) -> Value {
    let mut cloned = snap.clone();
    cloned.elapsed_ms = 0;
    cloned.current_path = String::new();
    cloned.target_roots = cloned
        .target_roots
        .iter()
        .map(|p| normalize_path_str(p, root))
        .collect();
    let mut seen_info = false;
    let mut prev_rank = u8::MAX;
    for f in &mut cloned.findings {
        assert!(f.id.starts_with("f-"), "unexpected finding id: {}", f.id);
        if f.severity == Severity::Info {
            seen_info = true;
        } else {
            assert!(!seen_info, "non-Info finding appeared after Info finding");
            let rank = f.severity.rank();
            assert!(rank <= prev_rank, "severity order regression");
            prev_rank = rank;
        }
        f.path = normalize_path_str(&f.path, root);
        f.location = normalize_path_str(&f.location, root);
        if f.reuse_group.is_some() {
            f.reuse_group = Some("dup".to_string());
        }
    }
    cloned.findings.sort_by(|a, b| {
        (a.severity == Severity::Info)
            .cmp(&(b.severity == Severity::Info))
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.masked_match.cmp(&b.masked_match))
            .then_with(|| a.paired_id.cmp(&b.paired_id))
            .then_with(|| (a.category as u8).cmp(&(b.category as u8)))
    });
    for (idx, f) in cloned.findings.iter_mut().enumerate() {
        f.id = format!("f-{}", idx + 1);
    }
    serde_json::to_value(cloned).expect("serialize normalized snapshot")
}

fn normalize_info_json(body: &[u8]) -> Value {
    let mut v: Value = serde_json::from_slice(body).expect("parse /api/info");
    if let Some(obj) = v.as_object_mut() {
        obj.insert("version".to_string(), Value::String("VER".to_string()));
        obj.insert("os".to_string(), Value::String("OS".to_string()));
        obj.insert("arch".to_string(), Value::String("ARCH".to_string()));
        obj.insert("is_wsl".to_string(), Value::Bool(false));
        obj.insert(
            "default_custom_hint".to_string(),
            Value::String("<HINT>".to_string()),
        );
        if let Some(previews) = obj.get_mut("preset_previews").and_then(Value::as_array_mut) {
            for item in previews {
                if let Some(pobj) = item.as_object_mut() {
                    pobj.insert("resolved_count".to_string(), Value::from(0));
                    pobj.insert("sample_paths".to_string(), Value::Array(Vec::new()));
                }
            }
        }
        if let Some(sp) = obj.get_mut("safety_proof").and_then(Value::as_object_mut) {
            sp.insert("pid".to_string(), Value::from(0));
            sp.insert(
                "bound_address".to_string(),
                Value::String("127.0.0.1:PORT".to_string()),
            );
            sp.insert("binary_path".to_string(), Value::String("<BIN>".to_string()));
            sp.insert(
                "binary_sha256".to_string(),
                Value::String("<SHA>".to_string()),
            );
            sp.insert("binary_size_bytes".to_string(), Value::from(0));
        }
    }
    v
}

struct PersistentHttpClient {
    port: u16,
    stream: Option<TcpStream>,
    header_buf: String,
    body_buf: Vec<u8>,
}

impl PersistentHttpClient {
    fn new(port: u16) -> Self {
        Self {
            port,
            stream: None,
            header_buf: String::with_capacity(512),
            body_buf: Vec::with_capacity(64 * 1024),
        }
    }

    fn connect(&mut self) -> &mut TcpStream {
        if self.stream.is_none() {
            let s = TcpStream::connect(("127.0.0.1", self.port)).expect("connect server");
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            self.stream = Some(s);
        }
        self.stream.as_mut().expect("connected")
    }

    fn request(
        &mut self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        want_keep_alive: bool,
    ) -> (String, String, Vec<u8>) {
        for attempt in 0..2 {
            let req = self.format_request(method, target, extra_headers, body, want_keep_alive);
            let mut payload = Vec::with_capacity(req.len() + body.len());
            payload.extend_from_slice(req.as_bytes());
            payload.extend_from_slice(body);
            let stream = self.connect();
            let write_err = stream.write_all(&payload).is_err() || stream.flush().is_err();
            if write_err {
                if !body.is_empty()
                    && let Some(res) = self.read_response()
                {
                    self.stream = None;
                    return res;
                }
                self.stream = None;
                if attempt == 0 {
                    continue;
                }
                panic!("HTTP write failed on {method} {target}");
            }
            if let Some(res) = self.read_response() {
                return res;
            }
            self.stream = None;
        }
        panic!("HTTP read failed twice on {method} {target}");
    }

    fn format_request(
        &self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        want_keep_alive: bool,
    ) -> String {
        let conn = if want_keep_alive {
            "keep-alive"
        } else {
            "close"
        };
        let mut s = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: {conn}\r\n",
            self.port
        );
        for (k, v) in extra_headers {
            s.push_str(k);
            s.push_str(": ");
            s.push_str(v);
            s.push_str("\r\n");
        }
        if !body.is_empty() || method == "POST" {
            s.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        s.push_str("\r\n");
        s
    }

    fn read_response(&mut self) -> Option<(String, String, Vec<u8>)> {
        let stream = self.stream.as_mut()?;
        self.header_buf.clear();
        self.body_buf.clear();
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).ok()?;
            if n == 0 {
                return None;
            }
            self.header_buf.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        let mut content_length: Option<usize> = None;
        let mut close_after = true;
        let mut status = String::new();
        for (idx, line) in self.header_buf.split("\r\n").enumerate() {
            if idx == 0 {
                status = line
                    .strip_prefix("HTTP/1.1 ")
                    .unwrap_or(line)
                    .to_string();
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                if kl == "content-length" {
                    content_length = vt.parse::<usize>().ok();
                } else if kl == "connection" {
                    close_after = !vt.eq_ignore_ascii_case("keep-alive");
                }
            }
        }
        if let Some(len) = content_length {
            self.body_buf.resize(len, 0);
            reader.read_exact(&mut self.body_buf).ok()?;
        } else {
            reader.read_to_end(&mut self.body_buf).ok()?;
            close_after = true;
        }
        let body = self.body_buf.clone();
        if close_after {
            self.stream = None;
        }
        Some((status, self.header_buf.clone(), body))
    }
}

fn read_proc_vmhwm_kb() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn build_synthetic_utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xFFu8, 0xFEu8];
    for cu in text.encode_utf16() {
        out.extend_from_slice(&cu.to_le_bytes());
    }
    out
}

fn build_equivalence_corpus(root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let static_cases: &[(&str, &[u8])] = &[
        ("01_empty.txt", b""),
        ("02_binary_nul.bin", b"\x7fELF\x00\x01\x02\x03password=IgnoreBinary99!"),
        ("03_bom_utf8.txt", b"\xEF\xBB\xBFDB_PASSWORD=BomSecret_7788!\n"),
        (
            "04_crlf_pairs.txt",
            b"username = ops_lead\r\npassword = Crlf!Pass9988\r\n",
        ),
        (
            "05_env_secrets.env",
            b"DATABASE_URL=postgres://admin:PgPass_7788@db.prod.local:5432/core\nNPM_TOKEN=npm_token_99887766554433221100aabbccdd\n",
        ),
        (
            "06_unicode_korean_메모.txt",
            "시스템 관리자\n아이디: kr_admin_01\n비밀번호: KrSecret!2026\n".as_bytes(),
        ),
        (
            "07_pii_roster.csv",
            "성명,부서,주민등록번호,휴대전화\n김민수,보안팀,900514-1234567,010-2345-6789\n".as_bytes(),
        ),
        (
            "08_id_rsa",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        (
            "09_jwt.json",
            b"{\"token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzAxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}\n",
        ),
        (
            "10_long_line.txt",
            &{
                let mut v = vec![b'A'; 10_000];
                v.extend_from_slice(b" api_secret = LongLineSecret_889911 ");
                v.extend_from_slice(&vec![b'B'; 4_000]);
                v
            },
        ),
        (
            "11_encrypted_7z_hdr.7z",
            b"7z\xBC\xAF\x27\x1C\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        ),
        ("12_clean_code.rs", b"fn add(a: i32, b: i32) -> i32 { a + b }\n"),
        (
            "13_tests_fixture.rs",
            b"#[cfg(test)]\nmod tests {\n  const PW: &str = \"TestPass_998811!\";\n}\n",
        ),
        ("14_wide_memo.txt", "서버접속정보\nportal.internal\nadmin_user\nZ9#pL4!mQ8xR\n".as_bytes()),
    ];
    for (name, bytes) in static_cases {
        let p = root.join(name);
        write_deterministic_file(&p, bytes);
        paths.push(p);
    }
    let utf16_p = root.join("15_utf16le.txt");
    write_deterministic_file(&utf16_p, &build_synthetic_utf16le("password = Utf16!Pass9988\n"));
    paths.push(utf16_p);

    let (cp949, _, _) = encoding_rs::EUC_KR.encode("비밀번호 = Cp949!Pass9988\n");
    let cp_p = root.join("16_cp949.txt");
    write_deterministic_file(&cp_p, &cp949);
    paths.push(cp_p);
    paths
}

fn generate_property_scenarios(engine: &RuleEngine, root: &Path) -> BTreeMap<String, ScenarioDigest> {
    let mut out = BTreeMap::new();
    let mut rng = SplitMix64::new(0x2026_1217_CAFE_BEEF);

    let corpus_files = build_equivalence_corpus(root);
    let scanner = ScannerEngine::with_rules(engine.fresh_scan_instance());
    let flag_combos = [
        ("flags_all_on", true, true, true, true),
        ("flags_default", true, true, false, false),
        ("flags_no_pii", true, false, false, false),
        ("flags_no_enc", false, true, false, false),
        ("flags_wide_only", false, false, true, false),
    ];
    for &(label, enc, pii, wide, tests) in &flag_combos {
        let snap = scanner.run_blocking_scan(ScanRequest {
            preset: ScanPreset::CustomPaths,
            custom_paths: vec![root.to_string_lossy().into_owned()],
            include_encrypted: enc,
            include_pii: pii,
            custom_keywords: vec!["portal.internal".to_string()],
            include_test_files: tests,
            include_wide_memo: wide,
        });
        let norm = normalize_snapshot(&snap, root);
        let bytes = serde_json::to_vec(&norm).expect("serialize norm");
        out.insert(
            format!("scan_{label}"),
            ScenarioDigest {
                name: format!("scan_{label}"),
                status: format!("{:?}", snap.status),
                count: snap.findings.len(),
                payload_sha256: sha256_hex(&bytes),
            },
        );
    }

    let lookup_snap = scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![root.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    });
    let mut lookup_pairs: Vec<(String, String, Option<String>)> =
        Vec::with_capacity(lookup_snap.findings.len() + 1);
    for f in &lookup_snap.findings {
        assert!(f.id.starts_with("f-"), "unexpected finding id: {}", f.id);
        let resolved = scanner
            .lookup_finding_path(&f.id)
            .map(|p| normalize_path_str(&p.to_string_lossy(), root));
        lookup_pairs.push((
            normalize_path_str(&f.path, root),
            f.rule_id.clone(),
            resolved,
        ));
    }
    lookup_pairs.sort();
    lookup_pairs.push((
        "<MISSING>".to_string(),
        String::new(),
        scanner
            .lookup_finding_path("f-999999")
            .map(|p| normalize_path_str(&p.to_string_lossy(), root)),
    ));
    let lookup_bytes = serde_json::to_vec(&lookup_pairs).expect("lookup serialize");
    out.insert(
        "lookup_finding_paths".to_string(),
        ScenarioDigest {
            name: "lookup_finding_paths".to_string(),
            status: "ok".to_string(),
            count: lookup_pairs.len(),
            payload_sha256: sha256_hex(&lookup_bytes),
        },
    );

    let recheck_dir = TempDir::new("recheck_equiv");
    let del_file = recheck_dir.path.join("delete_me.env");
    let mod_file = recheck_dir.path.join("modify_me.txt");
    let keep_file = recheck_dir.path.join("keep_me.env");
    write_deterministic_file(&del_file, b"API_SECRET=DelSecret_99887766!\n");
    write_deterministic_file(
        &mod_file,
        b"username = user_a\npassword = OldPass!9988\ndb_password = KeepPass!9988\n",
    );
    write_deterministic_file(&keep_file, b"API_SECRET=DelSecret_99887766!\n");
    let recheck_scanner = ScannerEngine::new();
    let before_rc = recheck_scanner.run_blocking_scan(ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![recheck_dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    });
    fs::remove_file(&del_file).expect("delete file");
    let mut mf = File::create(&mod_file).expect("rewrite");
    mf.write_all(b"username = user_a\ndb_password = KeepPass!9988\n")
        .unwrap();
    let _ = mf.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(DETERMINISTIC_EPOCH_SECS + 60));
    drop(mf);
    let after_rc = recheck_scanner.recheck_removed();
    let recheck_norm = serde_json::json!({
        "before_count": before_rc.findings.len(),
        "after": normalize_snapshot(&after_rc, recheck_dir.path.as_path()),
        "idempotent": normalize_snapshot(&recheck_scanner.recheck_removed(), recheck_dir.path.as_path())
            == normalize_snapshot(&after_rc, recheck_dir.path.as_path()),
    });
    let recheck_bytes = serde_json::to_vec(&recheck_norm).expect("recheck json");
    out.insert(
        "recheck_state_transitions".to_string(),
        ScenarioDigest {
            name: "recheck_state_transitions".to_string(),
            status: "ok".to_string(),
            count: after_rc.findings.len(),
            payload_sha256: sha256_hex(&recheck_bytes),
        },
    );

    let exts = ["txt", "env", "csv", "json", "rs", "md", "log", "yaml"];
    let payloads = [
        "password = PropPass!9988AA\n",
        "username = admin_x\npassword = PairedPass!8811\n",
        "DB_URL=postgres://svc:SvcPass!7744@db.corp:5432/app\n",
        "주민등록번호: 900514-1234567\n",
        "성명\t부서\t휴대전화\n홍길동\t개발팀\t010-4512-8890\n",
        "plain clean configuration setting enabled=true\n",
        "example_password = your_password_here\n",
        "Authorization: Bearer tok_demo_realshape_9911223344556677\n",
    ];
    let noises = [
        "normal text line without sensitive patterns\n",
        "timeout_ms = 5000\nretry_count = 3\n",
        "# comment line\n",
        "2026-12-16 DEBUG worker initialized cleanly\n",
    ];
    for idx in 0..230 {
        let ext = exts[rng.gen_range(exts.len())];
        let p = PathBuf::from(format!("/virtual/prop_{idx:03}.{ext}"));
        let noise_lines = rng.gen_range(8);
        let mut body = String::new();
        for _ in 0..noise_lines {
            body.push_str(noises[rng.gen_range(noises.len())]);
        }
        let pat_count = 1 + rng.gen_range(3);
        for _ in 0..pat_count {
            body.push_str(payloads[rng.gen_range(payloads.len())]);
        }
        for _ in 0..rng.gen_range(4) {
            body.push_str(noises[rng.gen_range(noises.len())]);
        }
        let opts = TextScanOptions {
            section_label: None,
            file_size: body.len() as u64,
            allow_wide_memo: (idx % 5) == 0,
            custom_keywords: &[],
            include_test_files: (idx % 3) != 0,
            include_pii: (idx % 7) != 0,
        };
        let hits = engine.scan_text_with_options(&p, &body, &opts);
        let summary: Vec<Value> = hits
            .iter()
            .map(|h| {
                serde_json::json!({
                    "severity": h.severity,
                    "category": h.category,
                    "rule_id": h.rule_id,
                    "location": h.location,
                    "masked_match": h.masked_match,
                    "paired_id": h.paired_id,
                })
            })
            .collect();
        let bytes = serde_json::to_vec(&summary).expect("serialize prop hits");
        let name = format!("prop_{idx:03}_{ext}");
        out.insert(
            name.clone(),
            ScenarioDigest {
                name,
                status: "scanned".to_string(),
                count: hits.len(),
                payload_sha256: sha256_hex(&bytes),
            },
        );
    }

    assert!(!corpus_files.is_empty());
    out
}

fn verify_http_equivalence_and_concurrency(root: &Path) -> BTreeMap<String, ScenarioDigest> {
    let mut out = BTreeMap::new();
    let scanner = Arc::new(ScannerEngine::new());
    let server = LocalWebServer::start(Arc::clone(&scanner)).expect("start server");
    let port = server.port();
    let token = server.token().to_string();
    let cookie = format!("ss_sid={token}");

    let mut client = PersistentHttpClient::new(port);
    let origin = format!("http://127.0.0.1:{port}");
    let auth_hdrs = [
        ("Cookie", cookie.as_str()),
        ("X-Secret-Scanner-Client", "local-ui"),
        ("Origin", origin.as_str()),
        ("Sec-Fetch-Site", "same-origin"),
    ];

    let (st_unauth, _, _) = client.request(
        "GET",
        "/api/scan/status",
        &[("X-Secret-Scanner-Client", "local-ui")],
        &[],
        false,
    );
    let (st_opt, _, _) = client.request("OPTIONS", "/api/scan/status", &[], &[], false);
    let (st_no_hdr, _, _) =
        client.request("GET", "/api/scan/status", &[("Cookie", cookie.as_str())], &[], false);
    let (st_404, _, _) = client.request("GET", "/api/does_not_exist", &auth_hdrs, &[], false);
    let (st_400, _, _) = client.request("POST", "/api/scan/start", &auth_hdrs, b"{bad_json", false);
    let (st_413, _, _) =
        client.request("POST", "/api/scan/start", &auth_hdrs, &vec![b'x'; 70 * 1024], false);

    let (st_info, _, info_body) = client.request("GET", "/api/info", &auth_hdrs, &[], false);
    let info_norm = normalize_info_json(&info_body);

    let start_body = serde_json::to_vec(&ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![root.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    })
    .unwrap();
    let (st_start, _, _) = client.request("POST", "/api/scan/start", &auth_hdrs, &start_body, false);
    assert!(st_start.starts_with("200 "), "scan start: {st_start}");

    let mut final_status_body = Vec::new();
    for _ in 0..600 {
        let (st, _, b) = client.request("GET", "/api/scan/status", &auth_hdrs, &[], false);
        assert!(st.starts_with("200 "));
        let snap: ScanSnapshot = serde_json::from_slice(&b).expect("parse status");
        if snap.status == ScanStatus::Completed {
            final_status_body = b;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(!final_status_body.is_empty(), "scan did not finish in time");
    let snap: ScanSnapshot = serde_json::from_slice(&final_status_body).unwrap();
    let norm_status = normalize_snapshot(&snap, root);

    let (st_rc, _, rc_body) = client.request("POST", "/api/recheck", &auth_hdrs, b"{}", false);
    let rc_snap: ScanSnapshot = serde_json::from_slice(&rc_body).unwrap();
    let norm_rc = normalize_snapshot(&rc_snap, root);
    assert_eq!(norm_status, norm_rc);

    let mut edge_digest_input = serde_json::json!({
        "unauth": st_unauth.split(' ').next().unwrap_or(""),
        "opt": st_opt.split(' ').next().unwrap_or(""),
        "no_hdr": st_no_hdr.split(' ').next().unwrap_or(""),
        "not_found": st_404.split(' ').next().unwrap_or(""),
        "bad_req": st_400.split(' ').next().unwrap_or(""),
        "too_large": st_413.split(' ').next().unwrap_or(""),
        "info_status": st_info.split(' ').next().unwrap_or(""),
        "recheck_status": st_rc.split(' ').next().unwrap_or(""),
        "info_norm": info_norm,
        "status_norm": norm_status,
    });
    let edge_bytes = serde_json::to_vec(&edge_digest_input).unwrap();
    out.insert(
        "http_api_contract".to_string(),
        ScenarioDigest {
            name: "http_api_contract".to_string(),
            status: "200".to_string(),
            count: snap.findings.len(),
            payload_sha256: sha256_hex(&edge_bytes),
        },
    );
    edge_digest_input = Value::Null;
    let _ = edge_digest_input;

    let big_dir = TempDir::new("conc_scan");
    let pad_noise = "timeout_seconds = 30\nlog_level = info\nworker_threads = 4\n".repeat(60);
    for i in 0..360 {
        write_deterministic_file(
            &big_dir.path.join(format!("item_{i:03}.env")),
            format!("{pad_noise}SECRET_{i}=ConcSecretValue_{i}_998877\n").as_bytes(),
        );
    }
    let race_body = serde_json::to_vec(&ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![big_dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    })
    .unwrap();
    let barrier = Arc::new(Barrier::new(16));
    let mut race_handles = Vec::new();
    for _ in 0..16 {
        let b = Arc::clone(&barrier);
        let tok = cookie.clone();
        let body = race_body.clone();
        race_handles.push(thread::spawn(move || {
            let mut c = PersistentHttpClient::new(port);
            let origin = format!("http://127.0.0.1:{port}");
            let hdrs = [
                ("Cookie", tok.as_str()),
                ("X-Secret-Scanner-Client", "local-ui"),
                ("Origin", origin.as_str()),
                ("Sec-Fetch-Site", "same-origin"),
            ];
            let _ = c.connect();
            b.wait();
            let (st, _, _) = c.request("POST", "/api/scan/start", &hdrs, &body, false);
            st.split(' ').next().unwrap_or("").to_string()
        }));
    }
    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for h in race_handles {
        let code = h.join().unwrap();
        if code == "200" {
            ok_count += 1;
        } else if code == "409" {
            conflict_count += 1;
        } else {
            panic!("Unexpected status during concurrent scan start race: {code}");
        }
    }
    assert_eq!(ok_count, 1, "strictly 1 concurrent scan start must succeed");
    assert_eq!(conflict_count, 15, "all other 15 must return 409 Conflict");

    let mut conc_done = false;
    for _ in 0..600 {
        let (st, _, b) = client.request("GET", "/api/scan/status", &auth_hdrs, &[], false);
        assert!(st.starts_with("200 "));
        let s: ScanSnapshot = serde_json::from_slice(&b).unwrap();
        if s.status == ScanStatus::Completed {
            conc_done = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(conc_done, "concurrent race scan did not complete in time");

    let read_barrier = Arc::new(Barrier::new(12));
    let mut read_handles = Vec::new();
    for t in 0..12 {
        let b = Arc::clone(&read_barrier);
        let tok = cookie.clone();
        let bd = big_dir.path.clone();
        read_handles.push(thread::spawn(move || {
            let mut c = PersistentHttpClient::new(port);
            let origin = format!("http://127.0.0.1:{port}");
            let hdrs = [
                ("Cookie", tok.as_str()),
                ("X-Secret-Scanner-Client", "local-ui"),
                ("Origin", origin.as_str()),
                ("Sec-Fetch-Site", "same-origin"),
            ];
            b.wait();
            let mut seen = BTreeSet::new();
            for i in 0..15 {
                let (st, _, raw) = if (t + i) % 3 == 0 {
                    c.request("POST", "/api/recheck", &hdrs, b"{}", false)
                } else {
                    c.request("GET", "/api/scan/status", &hdrs, &[], false)
                };
                assert!(st.starts_with("200 "));
                let s: ScanSnapshot = serde_json::from_slice(&raw).unwrap();
                let norm = serde_json::to_vec(&normalize_snapshot(&s, &bd)).unwrap();
                seen.insert(sha256_hex(&norm));
            }
            seen
        }));
    }
    let mut combined_hashes = BTreeSet::new();
    for h in read_handles {
        combined_hashes.extend(h.join().unwrap());
    }
    assert_eq!(
        combined_hashes.len(),
        1,
        "Concurrent readers + recheck must observe identical immutable snapshot"
    );

    let (st_sd, _, _) = client.request("POST", "/api/shutdown", &auth_hdrs, b"{}", false);
    assert!(st_sd.starts_with("200 "));
    server.wait_until_shutdown();
    out
}

#[test]
fn verify_100x_equivalence_and_concurrency() {
    let mode = std::env::var("VERIFY_100X_MODE").unwrap_or_else(|_| "verify".to_string());
    let equiv_dir = TempDir::new("equiv");
    let engine = RuleEngine::new();

    let mut scenarios = generate_property_scenarios(&engine, &equiv_dir.path);
    scenarios.extend(verify_http_equivalence_and_concurrency(&equiv_dir.path));
    assert!(
        scenarios.len() >= 220,
        "expected >= 220 scenarios, got {}",
        scenarios.len()
    );

    if mode == "record" {
        let mut oracle = load_or_empty_oracle();
        oracle.scenarios = scenarios;
        save_oracle(&oracle);
        println!(
            "RECORDED {} differential + property + concurrency scenarios into {}",
            oracle.scenarios.len(),
            BASELINE_PATH
        );
    } else {
        let oracle = load_or_empty_oracle();
        assert!(
            !oracle.scenarios.is_empty(),
            "Baseline oracle empty; run with VERIFY_100X_MODE=record first"
        );
        assert_eq!(
            oracle.scenarios.len(),
            scenarios.len(),
            "Scenario count mismatch: baseline={} current={}",
            oracle.scenarios.len(),
            scenarios.len()
        );
        for (k, expected) in &oracle.scenarios {
            let actual = scenarios
                .get(k)
                .unwrap_or_else(|| panic!("Missing scenario `{k}`"));
            assert_eq!(
                actual, expected,
                "Equivalence regression on scenario `{k}`"
            );
        }
        println!(
            "EQUIVALENCE PASS: {}/{} differential + property + concurrency scenarios matched 100%",
            scenarios.len(),
            oracle.scenarios.len()
        );
    }
}

struct BenchRequestSpec<'a> {
    port: u16,
    cookie: &'a str,
    name: &'a str,
    method: &'a str,
    target: &'a str,
    body: &'a [u8],
    use_gzip: bool,
    concurrency: usize,
    requests_per_thread: usize,
}

fn bench_http_endpoint(spec: BenchRequestSpec<'_>) -> EndpointTelemetry {
    let barrier = Arc::new(Barrier::new(spec.concurrency));
    let origin_warm = format!("http://127.0.0.1:{}", spec.port);
    let mut warm_hdrs = vec![
        ("Cookie", spec.cookie),
        ("X-Secret-Scanner-Client", "local-ui"),
        ("Origin", origin_warm.as_str()),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    if spec.use_gzip {
        warm_hdrs.push(("Accept-Encoding", "gzip"));
    }
    let mut warm = PersistentHttpClient::new(spec.port);
    let _ = warm.request(spec.method, spec.target, &warm_hdrs, spec.body, true);

    let total_t0 = Instant::now();
    let mut handles = Vec::with_capacity(spec.concurrency);
    for _ in 0..spec.concurrency {
        let b = Arc::clone(&barrier);
        let tok = spec.cookie.to_string();
        let m = spec.method.to_string();
        let t = spec.target.to_string();
        let bd = spec.body.to_vec();
        let port = spec.port;
        let use_gzip = spec.use_gzip;
        let requests_per_thread = spec.requests_per_thread;
        handles.push(thread::spawn(move || {
            let mut client = PersistentHttpClient::new(port);
            let origin = format!("http://127.0.0.1:{port}");
            let mut hdrs = vec![
                ("Cookie", tok.as_str()),
                ("X-Secret-Scanner-Client", "local-ui"),
                ("Origin", origin.as_str()),
                ("Sec-Fetch-Site", "same-origin"),
            ];
            if use_gzip {
                hdrs.push(("Accept-Encoding", "gzip"));
            }
            let mut lats = Vec::with_capacity(requests_per_thread);
            let mut total_bytes = 0usize;
            b.wait();
            for _ in 0..requests_per_thread {
                let req_t0 = Instant::now();
                let (st, _, resp_body) = client.request(&m, &t, &hdrs, &bd, true);
                let dt_ms = req_t0.elapsed().as_secs_f64() * 1000.0;
                assert!(st.starts_with("200 "), "status on {t}: {st}");
                total_bytes += resp_body.len();
                lats.push(dt_ms);
            }
            (lats, total_bytes)
        }));
    }

    let mut all_lats = Vec::with_capacity(spec.concurrency * spec.requests_per_thread);
    let mut sum_bytes = 0usize;
    for h in handles {
        let (lats, b) = h.join().unwrap();
        all_lats.extend(lats);
        sum_bytes += b;
    }
    let wall_secs = total_t0.elapsed().as_secs_f64().max(1e-6);
    all_lats.sort_by(f64::total_cmp);
    let total_reqs = all_lats.len();
    EndpointTelemetry {
        name: spec.name.to_string(),
        iterations: total_reqs,
        concurrency: spec.concurrency,
        p50_ms: percentile(&all_lats, 0.50),
        p95_ms: percentile(&all_lats, 0.95),
        p99_ms: percentile(&all_lats, 0.99),
        rps: (total_reqs as f64) / wall_secs,
        bytes_transferred: sum_bytes,
        peak_rss_kb: read_proc_vmhwm_kb(),
    }
}

fn build_heavy_bench_corpus(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let noise_block = "config_timeout_seconds = 30\nlog_level = info\nworker_pool_size = 8\nretry_backoff_ms = 250\n"
        .repeat(95);
    for i in 0..1000 {
        let p = dir.join(format!("dir_{:02}/hit_{i:04}.env", i / 100));
        let content = if i % 4 == 0 {
            format!(
                "{noise_block}username = svc_{i:04}\npassword = BenchSecret!{i:04}X\ndb_password = BenchDb!{i:04}Y\napi_secret = BenchApi!{i:04}Z\ntoken = ghp_{i:04}abcdef1234567890abcdef123456\n"
            )
        } else if i % 4 == 1 {
            format!("{noise_block}주민등록번호: 900514-1234567\n")
        } else {
            format!(
                "{noise_block}DATABASE_URL=postgres://app_{i}:PgBenchPass!{i}@db.local:5432/prod\n"
            )
        };
        bytes += content.len() as u64;
        write_deterministic_file(&p, content.as_bytes());
        files += 1;
    }
    for i in 0..1000 {
        let p = dir.join(format!("clean_{:02}/doc_{i:04}.txt", i / 100));
        let content = format!(
            "Document #{i:04} operational notes.\n{}\n",
            "Regular status report entry with numeric metrics 2026-12-16 14:22:00.\n".repeat(120)
        );
        bytes += content.len() as u64;
        write_deterministic_file(&p, content.as_bytes());
        files += 1;
    }
    (files, bytes)
}

#[test]
#[ignore]
fn verify_100x_telemetry_bench() {
    let mode = std::env::var("VERIFY_100X_MODE").unwrap_or_else(|_| "verify".to_string());
    let dir = TempDir::new("bench_corpus");
    let (file_count, total_bytes) = build_heavy_bench_corpus(&dir.path);

    let walk_t0 = Instant::now();
    let walked_files = Arc::new(AtomicU64::new(0));
    let wc = Arc::clone(&walked_files);
    secret_scanner::fast_walk::walk_roots_parallel(std::slice::from_ref(&dir.path), &|| false, &|p, _| {
        if let Ok(mut f) = File::open(p) {
            let mut buf = Vec::new();
            let _ = f.read_to_end(&mut buf);
        }
        wc.fetch_add(1, Ordering::Relaxed);
    });
    let walk_read_ms = walk_t0.elapsed().as_secs_f64() * 1000.0;

    let scanner = Arc::new(ScannerEngine::new());
    let req = ScanRequest {
        preset: ScanPreset::CustomPaths,
        custom_paths: vec![dir.path.to_string_lossy().into_owned()],
        include_encrypted: true,
        include_pii: true,
        custom_keywords: vec![],
        include_test_files: true,
        include_wide_memo: false,
    };
    let scan_t0 = Instant::now();
    let snap = scanner.run_blocking_scan(req);
    let scan_ms = scan_t0.elapsed().as_secs_f64() * 1000.0;
    let total_mb = (total_bytes as f64) / (1024.0 * 1024.0);
    let scan_telemetry = ScanTelemetry {
        files: file_count,
        bytes: total_bytes,
        findings: snap.findings.len(),
        wall_ms: scan_ms,
        mb_per_sec: total_mb / (scan_ms / 1000.0).max(1e-6),
        files_per_sec: (file_count as f64) / (scan_ms / 1000.0).max(1e-6),
        walk_read_ms,
        peak_rss_kb: read_proc_vmhwm_kb(),
    };
    let finding_ids: Vec<String> = snap.findings.iter().map(|f| f.id.clone()).collect();

    let server = LocalWebServer::start(Arc::clone(&scanner)).expect("start server");
    let port = server.port();
    let cookie = format!("ss_sid={}", server.token());

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        "get_scan_status_5k".to_string(),
        bench_http_endpoint(BenchRequestSpec {
            port,
            cookie: &cookie,
            name: "get_scan_status_5k",
            method: "GET",
            target: "/api/scan/status",
            body: &[],
            use_gzip: false,
            concurrency: 8,
            requests_per_thread: 25,
        }),
    );
    endpoints.insert(
        "get_scan_status_gzip".to_string(),
        bench_http_endpoint(BenchRequestSpec {
            port,
            cookie: &cookie,
            name: "get_scan_status_gzip",
            method: "GET",
            target: "/api/scan/status",
            body: &[],
            use_gzip: true,
            concurrency: 8,
            requests_per_thread: 40,
        }),
    );
    endpoints.insert(
        "get_api_info".to_string(),
        bench_http_endpoint(BenchRequestSpec {
            port,
            cookie: &cookie,
            name: "get_api_info",
            method: "GET",
            target: "/api/info",
            body: &[],
            use_gzip: false,
            concurrency: 8,
            requests_per_thread: 50,
        }),
    );
    endpoints.insert(
        "post_recheck_1k_paths".to_string(),
        bench_http_endpoint(BenchRequestSpec {
            port,
            cookie: &cookie,
            name: "post_recheck_1k_paths",
            method: "POST",
            target: "/api/recheck",
            body: b"{}",
            use_gzip: false,
            concurrency: 1,
            requests_per_thread: 20,
        }),
    );

    let lookup_iters = 20_000usize;
    let mut lookup_lats_us = Vec::with_capacity(lookup_iters);
    let lookup_t0 = Instant::now();
    for i in 0..lookup_iters {
        let id = &finding_ids[(i * 73) % finding_ids.len()];
        let t0 = Instant::now();
        let found = scanner.lookup_finding_path(id);
        assert!(found.is_some());
        lookup_lats_us.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }
    let lookup_wall = lookup_t0.elapsed().as_secs_f64().max(1e-6);
    lookup_lats_us.sort_by(f64::total_cmp);
    endpoints.insert(
        "lookup_finding_path_20k".to_string(),
        EndpointTelemetry {
            name: "lookup_finding_path_20k".to_string(),
            iterations: lookup_iters,
            concurrency: 1,
            p50_ms: percentile(&lookup_lats_us, 0.50),
            p95_ms: percentile(&lookup_lats_us, 0.95),
            p99_ms: percentile(&lookup_lats_us, 0.99),
            rps: (lookup_iters as f64) / lookup_wall,
            bytes_transferred: 0,
            peak_rss_kb: read_proc_vmhwm_kb(),
        },
    );

    let mut shutdown_client = PersistentHttpClient::new(port);
    let origin = format!("http://127.0.0.1:{port}");
    let sd_hdrs = [
        ("Cookie", cookie.as_str()),
        ("X-Secret-Scanner-Client", "local-ui"),
        ("Origin", origin.as_str()),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    let _ = shutdown_client.request("POST", "/api/shutdown", &sd_hdrs, b"{}", false);
    server.wait_until_shutdown();

    let mut finding_check: Option<&Finding> = None;
    if let Some(first) = snap.findings.first() {
        finding_check = Some(first);
    }
    assert!(finding_check.is_some());

    if mode == "record" {
        let mut oracle = load_or_empty_oracle();
        oracle.telemetry = endpoints.clone();
        oracle.scan_telemetry = Some(scan_telemetry.clone());
        save_oracle(&oracle);
        println!("=== BASELINE TELEMETRY RECORDED ===");
        for ep in endpoints.values() {
            println!(
                "  {:<24} p50={:.4}ms p95={:.4}ms p99={:.4}ms rps={:.1} peak_rss={}kB",
                ep.name, ep.p50_ms, ep.p95_ms, ep.p99_ms, ep.rps, ep.peak_rss_kb
            );
        }
        println!(
            "  full_corpus_scan         files={} ({:.2} MB) findings={} wall={:.2}ms walk+read={:.2}ms ({:.1}% IO bound) peak_rss={}kB",
            scan_telemetry.files,
            total_mb,
            scan_telemetry.findings,
            scan_telemetry.wall_ms,
            scan_telemetry.walk_read_ms,
            (scan_telemetry.walk_read_ms / scan_telemetry.wall_ms.max(1e-6)) * 100.0,
            scan_telemetry.peak_rss_kb
        );
    } else {
        let oracle = load_or_empty_oracle();
        assert!(
            !oracle.telemetry.is_empty(),
            "Baseline telemetry missing; run --record-baseline first"
        );
        println!("=== VERIFY_100X TELEMETRY COMPARISON (BASELINE vs OPTIMIZED) ===");
        for (name, cur) in &endpoints {
            if let Some(base) = oracle.telemetry.get(name) {
                let p95_speedup = base.p95_ms / cur.p95_ms.max(1e-6);
                let rps_speedup = cur.rps / base.rps.max(1e-6);
                println!(
                    "  {:<24} base_p95={:.4}ms -> opt_p95={:.4}ms ({:.1}x) | base_rps={:.1} -> opt_rps={:.1} ({:.1}x) | peak_rss={}kB",
                    name, base.p95_ms, cur.p95_ms, p95_speedup, base.rps, cur.rps, rps_speedup, cur.peak_rss_kb
                );
            }
        }
        if let Some(base_scan) = &oracle.scan_telemetry {
            let scan_speedup = base_scan.wall_ms / scan_telemetry.wall_ms.max(1e-6);
            println!(
                "  {:<24} base={:.2}ms -> opt={:.2}ms ({:.2}x) | amdahls_io_floor(walk+read)={:.2}ms ({:.1}%) | peak_rss={}kB",
                "full_corpus_scan",
                base_scan.wall_ms,
                scan_telemetry.wall_ms,
                scan_speedup,
                scan_telemetry.walk_read_ms,
                (scan_telemetry.walk_read_ms / scan_telemetry.wall_ms.max(1e-6)) * 100.0,
                scan_telemetry.peak_rss_kb
            );
        }
    }
}
