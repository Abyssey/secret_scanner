#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use secret_scanner::model::ScanStatus;
use secret_scanner::scanner::ScannerEngine;
use secret_scanner::web::LocalWebServer;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ss_sec_{label}_{}_{}", std::process::id(), n));
        fs::create_dir_all(&p).expect("create temp dir");
        Self { path: p }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn cargo_lock_contains_zero_outbound_network_or_tls_crates() {
    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let lock_text = fs::read_to_string(&lock_path).expect("Cargo.lock must exist");

    let banned = [
        "reqwest",
        "ureq",
        "hyper",
        "isahc",
        "surf",
        "curl",
        "tungstenite",
        "tokio-tungstenite",
        "openssl",
        "rustls",
        "native-tls",
        "dns-lookup",
        "h2",
        "http-body",
        "tokio",
    ];

    for line in lock_text.lines() {
        if let Some(rest) = line.strip_prefix("name = \"")
            && let Some(pkg) = rest.strip_suffix('"')
        {
            assert!(
                !banned.contains(&pkg),
                "Forbidden network/TLS/async crate found in Cargo.lock: {pkg}"
            );
        }
    }
}

#[test]
fn src_is_strictly_read_only_and_zero_outbound_sockets() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_root, &mut rs_files);
    assert!(!rs_files.is_empty());

    let banned_apis = [
        "remove_file",
        "remove_dir",
        "remove_dir_all",
        "fs::write",
        "File::create",
        "OpenOptions",
        "TcpStream::connect",
        "UdpSocket",
    ];

    for file in rs_files {
        let content = fs::read_to_string(&file).expect("read src file");
        let code_only: String = content
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for api in banned_apis {
            assert!(
                !code_only.contains(api),
                "Forbidden API `{api}` found in read-only src file {}",
                file.display()
            );
        }
    }
}

#[test]
fn ui_html_contains_zero_external_http_urls() {
    let dist_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("frontend/dist");
    for rel in ["index.html", "assets/app.css"] {
        let content = fs::read_to_string(dist_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        assert!(
            !content.contains("http://") && !content.contains("https://"),
            "{rel} must never embed external http:// or https:// URLs"
        );
    }

    let js = fs::read_to_string(dist_dir.join("assets/app.js")).expect("read assets/app.js");
    for scheme in ["http://", "https://"] {
        let mut search_from = 0;
        while let Some(rel_idx) = js[search_from..].find(scheme) {
            let idx = search_from + rel_idx;
            let slice = &js[idx..];
            let allowed = slice.starts_with("http://www.w3.org/")
                || slice.starts_with("https://react.dev/errors");
            assert!(
                allowed,
                "Unexpected URL in frontend bundle assets/app.js: {}",
                &slice[..slice.len().min(80)]
            );
            search_from = idx + scheme.len();
        }
    }
}

#[test]
fn live_local_web_server_enforces_security_and_masking() {
    let dir = TempDir::new("web_sec");
    let raw_secret = "MegaTopSecretKey!2026#999";
    let memo_raw_secret = "HiddenMemoSecret77!";
    fs::write(dir.path.join(".env"), format!("API_KEY={raw_secret}\n")).unwrap();
    fs::write(dir.path.join("메모.txt"), format!("{memo_raw_secret}\n")).unwrap();

    let scanner = Arc::new(ScannerEngine::new());
    let server = LocalWebServer::start(Arc::clone(&scanner)).expect("start server");
    let port = server.port();
    let token = server.token().to_string();

    // 1. Unauthenticated API access -> 401
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/scan/status HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\r\n"
        ),
    );
    assert!(status.starts_with("401 "), "expected 401, got {status}");

    // 2. Wrong token -> 401
    let (status, _, _) = send_raw_http(
        port,
        &format!("GET /?token=wrongtoken HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(status.starts_with("401 "), "expected 401, got {status}");

    // 3. DNS Rebinding Host header -> 403
    let (status, _, _) = send_raw_http(
        port,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: evil.com:{port}\r\n\r\n"),
    );
    assert!(status.starts_with("403 "), "expected 403, got {status}");

    // 4. Valid initial entry -> 200 + HttpOnly SameSite=Strict cookie + CSP + COOP + CORP + no-store
    let (status, headers, _) = send_raw_http(
        port,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(status.starts_with("200 "), "expected 200, got {status}");
    let headers_lower = headers.to_ascii_lowercase();
    assert!(headers_lower.contains("set-cookie: ss_sid="));
    assert!(headers_lower.contains("httponly"));
    assert!(headers_lower.contains("samesite=strict"));
    assert!(headers_lower.contains("content-security-policy:"));
    assert!(headers_lower.contains("cross-origin-opener-policy: same-origin"));
    assert!(headers_lower.contains("cross-origin-resource-policy: same-origin"));
    assert!(headers_lower.contains("cache-control: no-store"));

    let cookie_header = format!("ss_sid={token}");

    // 4b. Pre-compressed gzip assets + fallback + offline Pretendard font route enforce auth
    let (status, _, _) = send_raw_http_bytes(
        port,
        &format!(
            "GET /assets/Pretendard-Regular.subset.woff2 HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("401 "),
        "expected 401 on unauthenticated font asset, got {status}"
    );

    let (status, gz_headers, gz_body) = send_raw_http_bytes(
        port,
        &format!(
            "GET /assets/app.js HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             Accept-Encoding: gzip, deflate\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 gzipped app.js, got {status}"
    );
    let gz_hdr_lower = gz_headers.to_ascii_lowercase();
    assert!(gz_hdr_lower.contains("content-encoding: gzip"));
    assert!(gz_hdr_lower.contains("vary: accept-encoding"));
    assert!(
        gz_body.starts_with(&[0x1f, 0x8b]),
        "expected gzip magic header on /assets/app.js"
    );

    let (status, plain_headers, plain_body) = send_raw_http_bytes(
        port,
        &format!(
            "GET /assets/app.js HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 plain app.js, got {status}"
    );
    assert!(
        !plain_headers
            .to_ascii_lowercase()
            .contains("content-encoding: gzip")
    );
    assert!(plain_body.len() > gz_body.len());

    let (status, qzero_headers, qzero_body) = send_raw_http_bytes(
        port,
        &format!(
            "GET /assets/app.css HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             Accept-Encoding: gzip;q=0, identity\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 q=0 plain app.css, got {status}"
    );
    assert!(
        !qzero_headers
            .to_ascii_lowercase()
            .contains("content-encoding: gzip")
    );
    assert!(!qzero_body.starts_with(&[0x1f, 0x8b]));

    let (status, font_headers, font_body) = send_raw_http_bytes(
        port,
        &format!(
            "GET /assets/Pretendard-Regular.subset.woff2 HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 font asset, got {status}"
    );
    assert!(
        font_headers
            .to_ascii_lowercase()
            .contains("content-type: font/woff2")
    );
    assert!(font_body.starts_with(b"wOF2"), "expected WOFF2 magic bytes");

    // 5. Missing X-Secret-Scanner-Client custom header on /api/* -> 403 even with valid cookie!
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/scan/status HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("403 "),
        "expected 403 when missing X-Secret-Scanner-Client header, got {status}"
    );

    // 6. Self-integrity proof endpoint (/api/info) returns live 64-char SHA-256
    let (status, _, info_body) = send_raw_http(
        port,
        &format!(
            "GET /api/info HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\r\n"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 /api/info, got {status}"
    );
    let info_json: serde_json::Value = serde_json::from_str(&info_body).unwrap();
    assert_eq!(info_json["app_name"], "secret-scanner");
    assert_eq!(info_json["version"], env!("CARGO_PKG_VERSION"));
    let self_sha = info_json["safety_proof"]["binary_sha256"]
        .as_str()
        .unwrap_or("");
    assert_eq!(
        self_sha.len(),
        64,
        "expected 64-hex self SHA-256, got {self_sha}"
    );
    assert_eq!(
        info_json["safety_proof"]["outbound_network_compiled"],
        false
    );
    assert_eq!(
        info_json["safety_proof"]["file_delete_write_compiled"],
        false
    );

    // 7. Cross-origin POST -> 403
    let bad_body = r#"{"preset":"quick_attacker_targets"}"#;
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "POST /api/scan/start HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\
             Origin: https://evil.com\r\n\
             Sec-Fetch-Site: cross-site\r\n\
             Content-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        ),
    );
    assert!(
        status.starts_with("403 "),
        "expected 403 CSRF, got {status}"
    );

    // 8. Valid POST /api/scan/start on temp dir
    let scan_body = serde_json::json!({
        "preset": "custom_paths",
        "custom_paths": [dir.path.to_string_lossy()],
        "include_encrypted": true
    })
    .to_string();
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "POST /api/scan/start HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Content-Length: {}\r\n\r\n{scan_body}",
            scan_body.len()
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 start, got {status}"
    );

    // Poll until completed
    let mut final_body = String::new();
    for _ in 0..40 {
        let (st, _, body) = send_raw_http(
            port,
            &format!(
                "GET /api/scan/status HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Cookie: {cookie_header}\r\n\
                 X-Secret-Scanner-Client: local-ui\r\n\r\n"
            ),
        );
        assert!(st.starts_with("200 "));
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        if parsed["status"] == serde_json::json!(ScanStatus::Completed) {
            final_body = body;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!final_body.is_empty(), "scan did not finish in time");
    assert!(
        !final_body.contains(raw_secret),
        "raw secret leaked in API response: {final_body}"
    );
    assert!(
        !final_body.contains(memo_raw_secret),
        "raw manual memo content leaked in API response: {final_body}"
    );

    // 9. Unknown finding_id on /api/reveal and /api/open -> 404
    let reveal_body = r#"{"finding_id":"nonexistent-id"}"#;
    for endpoint in ["/api/reveal", "/api/open"] {
        let (status, _, _) = send_raw_http(
            port,
            &format!(
                "POST {endpoint} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Cookie: {cookie_header}\r\n\
                 X-Secret-Scanner-Client: local-ui\r\n\
                 Origin: http://127.0.0.1:{port}\r\n\
                 Sec-Fetch-Site: same-origin\r\n\
                 Content-Length: {}\r\n\r\n{reveal_body}",
                reveal_body.len()
            ),
        );
        assert!(
            status.starts_with("404 "),
            "expected 404 on {endpoint}, got {status}"
        );
    }

    // 10. Clean shutdown via /api/shutdown
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "POST /api/shutdown HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Cookie: {cookie_header}\r\n\
             X-Secret-Scanner-Client: local-ui\r\n\
             Origin: http://127.0.0.1:{port}\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Content-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert!(
        status.starts_with("200 "),
        "expected 200 shutdown, got {status}"
    );
    server.wait_until_shutdown();
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir").flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn send_raw_http(port: u16, raw_req: &str) -> (String, String, String) {
    let (status, headers, body_bytes) = send_raw_http_bytes(port, raw_req);
    (
        status,
        headers,
        String::from_utf8_lossy(&body_bytes).into_owned(),
    )
}

fn send_raw_http_bytes(port: u16, raw_req: &str) -> (String, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect local server");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream.write_all(raw_req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();

    let split_idx = resp.windows(4).position(|w| w == b"\r\n\r\n");
    let (head_bytes, body) = match split_idx {
        Some(idx) => (&resp[..idx], resp[idx + 4..].to_vec()),
        None => (resp.as_slice(), Vec::new()),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let (status_line, headers) = head.split_once("\r\n").unwrap_or((&head, ""));
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .unwrap_or(status_line)
        .to_string();
    (status, headers.to_string(), body)
}
