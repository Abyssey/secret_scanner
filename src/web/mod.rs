use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::model::{AppInfo, PresetPreview, SafetyProofInfo, ScanPreset, ScanRequest};
use crate::reveal::{open_file_safely, reveal_in_file_manager};
use crate::scanner::ScannerEngine;
use crate::security::{
    constant_time_eq, generate_session_token, validate_host_header, validate_same_origin,
};
use crate::sha256::compute_self_integrity;
use crate::targets::{clean_display_path, is_wsl, resolve_targets};

const UI_INDEX_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));
const UI_APP_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.css.gz"));
const UI_APP_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.js.gz"));
const FONT_PRETENDARD_REGULAR: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-Regular.subset.woff2");
const FONT_PRETENDARD_MEDIUM: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-Medium.subset.woff2");
const FONT_PRETENDARD_SEMIBOLD: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-SemiBold.subset.woff2");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_HTTP_CONNS: usize = 32;
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const COOKIE_NAME: &str = "audit_sid";
const REQUIRED_API_HEADER: &str = "x-lsa-client";
const REQUIRED_API_HEADER_VAL: &str = "local-ui";

pub struct LocalWebServer {
    port: u16,
    token: Zeroizing<String>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>) -> Option<ActiveConnGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_HTTP_CONNS {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveConnGuard(Arc::clone(counter))),
            Err(next) => cur = next,
        }
    }
}

#[derive(Deserialize)]
struct RevealPayload {
    finding_id: String,
}

#[derive(Serialize)]
struct ApiOk {
    ok: bool,
    message: String,
}

#[derive(Serialize)]
struct ApiErr {
    ok: bool,
    error: String,
}

fn build_safety_proof(port: u16) -> SafetyProofInfo {
    let (bin_path, bin_sha256, bin_size) = compute_self_integrity();
    SafetyProofInfo {
        binary_path: bin_path,
        binary_sha256: bin_sha256,
        binary_size_bytes: bin_size,
        pid: std::process::id(),
        bound_address: format!("127.0.0.1:{port}"),
        outbound_network_compiled: false,
        file_delete_write_compiled: false,
        os_vault_access_compiled: false,
        memory_zeroization: true,
        direct_dependency_count: 16,
    }
}

impl LocalWebServer {
    pub fn start(scanner: Arc<ScannerEngine>) -> Result<Self, String> {
        let token = Zeroizing::new(generate_session_token()?);
        // Bind strictly via SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0) so no DNS resolver (getaddrinfo)
        // is even linked into the binary!
        let loopback_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let listener = TcpListener::bind(loopback_addr)
            .map_err(|e| format!("루프백 바인딩 실패: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("로컬 포트 조회 실패: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("논블로킹 설정 실패: {e}"))?;

        let safety_proof: Arc<OnceLock<SafetyProofInfo>> = Arc::new(OnceLock::new());
        {
            let sp_bg = Arc::clone(&safety_proof);
            if std::thread::Builder::new()
                .name("lsa-self-hash".to_string())
                .spawn(move || {
                    let _ = sp_bg.get_or_init(|| build_safety_proof(port));
                })
                .is_err()
            {
                let _ = safety_proof.get_or_init(|| build_safety_proof(port));
            }
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let token_clone = Zeroizing::new(token.as_str().to_string());
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = std::thread::spawn(move || {
            while !shutdown_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        if peer_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
                            continue;
                        }
                        let Some(conn_guard) = try_acquire_conn(&active_conns) else {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            send_json(
                                &mut stream,
                                "503 Service Unavailable",
                                &ApiErr {
                                    ok: false,
                                    error: "동시 연결 한도를 초과했습니다. 잠시 후 다시 시도해 주세요."
                                        .to_string(),
                                },
                                None,
                            );
                            continue;
                        };
                        let sc = Arc::clone(&scanner);
                        let tok = Zeroizing::new(token_clone.as_str().to_string());
                        let sd = Arc::clone(&shutdown_clone);
                        let sp = Arc::clone(&safety_proof);
                        if std::thread::Builder::new()
                            .name("lsa-http".to_string())
                            .spawn(move || {
                                let _guard = conn_guard;
                                handle_connection(stream, port, tok.as_str(), &sc, &sd, &sp);
                            })
                            .is_err()
                        {
                            // Drop guard and skip if OS refused thread creation
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });

        Ok(Self {
            port,
            token,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn entry_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/?token={}",
            self.port,
            self.token.as_str()
        )
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    pub fn wait_until_shutdown(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalWebServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Zeroizing<Vec<u8>>,
}

impl Drop for ParsedRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.target.zeroize();
        for v in self.headers.values_mut() {
            v.zeroize();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    session_token: &str,
    scanner: &Arc<ScannerEngine>,
    shutdown: &Arc<AtomicBool>,
    safety_proof: &Arc<OnceLock<SafetyProofInfo>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err((status, msg)) => {
            send_json(&mut stream, status, &ApiErr { ok: false, error: msg }, None);
            return;
        }
    };

    // 1. Strict Host header check (DNS Rebinding protection)
    let host_ok = req
        .headers
        .get("host")
        .is_some_and(|h| validate_host_header(h, port));
    if !host_ok {
        send_json(
            &mut stream,
            "403 Forbidden",
            &ApiErr {
                ok: false,
                error: "허용되지 않은 Host 헤더입니다.".to_string(),
            },
            None,
        );
        return;
    }

    let (path, query) = split_target(&req.target);

    // 2. Reject preflight/cross-origin OPTIONS
    if req.method == "OPTIONS" {
        send_json(
            &mut stream,
            "405 Method Not Allowed",
            &ApiErr {
                ok: false,
                error: "허용되지 않은 메서드입니다.".to_string(),
            },
            None,
        );
        return;
    }

    // 3. Custom header guard on ALL /api/* routes (blocks cross-origin script/img/form probing)
    if path.starts_with("/api/") {
        let hdr_ok = req
            .headers
            .get(REQUIRED_API_HEADER)
            .is_some_and(|v| v == REQUIRED_API_HEADER_VAL);
        if !hdr_ok {
            send_json(
                &mut stream,
                "403 Forbidden",
                &ApiErr {
                    ok: false,
                    error: "필수 로컬 UI 보안 헤더(X-LSA-Client)가 누락되었습니다.".to_string(),
                },
                None,
            );
            return;
        }
    }

    // 4. CSRF Origin / Sec-Fetch-Site protection on state-changing requests
    if req.method == "POST" {
        let origin = req.headers.get("origin").map(String::as_str);
        let sec_fetch = req.headers.get("sec-fetch-site").map(String::as_str);
        if !validate_same_origin(origin, sec_fetch, port) {
            send_json(
                &mut stream,
                "403 Forbidden",
                &ApiErr {
                    ok: false,
                    error: "Cross-origin 요청이 차단되었습니다.".to_string(),
                },
                None,
            );
            return;
        }
    }

    // 5. Token / Cookie Authentication
    let cookie_valid = extract_cookie(req.headers.get("cookie").map(String::as_str), COOKIE_NAME)
        .is_some_and(|c| constant_time_eq(c.as_bytes(), session_token.as_bytes()));
    let query_token_valid = (req.method == "GET" && path == "/")
        && extract_query_param(query, "token")
            .is_some_and(|t| constant_time_eq(t.as_bytes(), session_token.as_bytes()));

    if !cookie_valid && !query_token_valid {
        send_json(
            &mut stream,
            "401 Unauthorized",
            &ApiErr {
                ok: false,
                error: "유효한 세션 토큰 또는 쿠키가 필요합니다.".to_string(),
            },
            None,
        );
        return;
    }

    let set_cookie_header = if query_token_valid {
        Some(Zeroizing::new(format!(
            "{COOKIE_NAME}={session_token}; HttpOnly; SameSite=Strict; Path=/"
        )))
    } else {
        None
    };

    // 6. Route Dispatch
    let accept_encoding = req.headers.get("accept-encoding").map(String::as_str);
    match (req.method.as_str(), path) {
        ("GET", "/") => {
            send_gzipped_asset(
                &mut stream,
                accept_encoding,
                "text/html; charset=utf-8",
                UI_INDEX_HTML_GZ,
                set_cookie_header.as_deref().map(String::as_str),
            );
        }
        ("GET", "/assets/app.css") => {
            send_gzipped_asset(
                &mut stream,
                accept_encoding,
                "text/css; charset=utf-8",
                UI_APP_CSS_GZ,
                None,
            );
        }
        ("GET", "/assets/app.js") => {
            send_gzipped_asset(
                &mut stream,
                accept_encoding,
                "text/javascript; charset=utf-8",
                UI_APP_JS_GZ,
                None,
            );
        }
        ("GET", "/assets/Pretendard-Regular.subset.woff2") => {
            send_response(
                &mut stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_REGULAR,
                None,
            );
        }
        ("GET", "/assets/Pretendard-Medium.subset.woff2") => {
            send_response(
                &mut stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_MEDIUM,
                None,
            );
        }
        ("GET", "/assets/Pretendard-SemiBold.subset.woff2") => {
            send_response(
                &mut stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_SEMIBOLD,
                None,
            );
        }
        ("GET", "/favicon.ico") => {
            send_response(&mut stream, "204 No Content", "image/x-icon", b"", None);
        }
        ("GET", "/api/info") => {
            let wsl = is_wsl();
            let presets = vec![ScanPreset::FullAudit, ScanPreset::WslEnvironment];
            let preset_previews: Vec<PresetPreview> = presets
                .into_iter()
                .map(|preset| {
                    let roots = resolve_targets(preset, &[]);
                    let count = roots.len();
                    let sample_paths = roots
                        .into_iter()
                        .take(12)
                        .map(|p| clean_display_path(&p))
                        .collect();
                    PresetPreview {
                        preset,
                        resolved_count: count,
                        sample_paths,
                    }
                })
                .collect();

            let proof = safety_proof.get_or_init(|| build_safety_proof(port)).clone();
            let info = AppInfo {
                app_name: "local-secret-audit".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                is_wsl: wsl,
                read_only_mode: true,
                offline_only: true,
                default_custom_hint: default_custom_hint_path(),
                preset_previews,
                safety_proof: proof,
            };
            send_json(&mut stream, "200 OK", &info, None);
        }
        ("GET", "/api/scan/status") => {
            let snap = scanner.snapshot_arc();
            send_json(&mut stream, "200 OK", &*snap, None);
        }
        ("POST", "/api/scan/start") => {
            let parsed: Result<ScanRequest, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(scan_req) => match scanner.start_scan(scan_req) {
                    Ok(()) => send_json(
                        &mut stream,
                        "200 OK",
                        &ApiOk {
                            ok: true,
                            message: "점검을 시작했습니다.".to_string(),
                        },
                        None,
                    ),
                    Err(err) => send_json(
                        &mut stream,
                        "409 Conflict",
                        &ApiErr {
                            ok: false,
                            error: err,
                        },
                        None,
                    ),
                },
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &ApiErr {
                        ok: false,
                        error: format!("잘못된 요청 JSON: {e}"),
                    },
                    None,
                ),
            }
        }
        ("POST", "/api/scan/cancel") => {
            scanner.cancel();
            send_json(
                &mut stream,
                "200 OK",
                &ApiOk {
                    ok: true,
                    message: "점검 중지를 요청했습니다.".to_string(),
                },
                None,
            );
        }
        ("POST", "/api/reveal") => {
            let parsed: Result<RevealPayload, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(payload) => {
                    let Some(target_path) = scanner.lookup_finding_path(&payload.finding_id) else {
                        send_json(
                            &mut stream,
                            "404 Not Found",
                            &ApiErr {
                                ok: false,
                                error: "현재 스캔 목록에 없는 탐지 ID입니다.".to_string(),
                            },
                            None,
                        );
                        return;
                    };
                    match reveal_in_file_manager(&target_path) {
                        Ok(()) => send_json(
                            &mut stream,
                            "200 OK",
                            &ApiOk {
                                ok: true,
                                message: "파일 위치를 탐색기에서 열었습니다.".to_string(),
                            },
                            None,
                        ),
                        Err(err) => send_json(
                            &mut stream,
                            "400 Bad Request",
                            &ApiErr {
                                ok: false,
                                error: err,
                            },
                            None,
                        ),
                    }
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &ApiErr {
                        ok: false,
                        error: format!("잘못된 요청 JSON: {e}"),
                    },
                    None,
                ),
            }
        }
        ("POST", "/api/open") => {
            let parsed: Result<RevealPayload, _> = serde_json::from_slice(&req.body);
            match parsed {
                Ok(payload) => {
                    let Some(target_path) = scanner.lookup_finding_path(&payload.finding_id) else {
                        send_json(
                            &mut stream,
                            "404 Not Found",
                            &ApiErr {
                                ok: false,
                                error: "현재 스캔 목록에 없는 탐지 ID입니다.".to_string(),
                            },
                            None,
                        );
                        return;
                    };
                    match open_file_safely(&target_path) {
                        Ok(message) => send_json(
                            &mut stream,
                            "200 OK",
                            &ApiOk { ok: true, message },
                            None,
                        ),
                        Err(err) => send_json(
                            &mut stream,
                            "400 Bad Request",
                            &ApiErr {
                                ok: false,
                                error: err,
                            },
                            None,
                        ),
                    }
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &ApiErr {
                        ok: false,
                        error: format!("잘못된 요청 JSON: {e}"),
                    },
                    None,
                ),
            }
        }
        ("POST", "/api/recheck") => {
            let snap = scanner.recheck_removed_arc();
            send_json(&mut stream, "200 OK", &*snap, None);
        }
        ("POST", "/api/shutdown") => {
            scanner.shutdown_and_join();
            send_json(
                &mut stream,
                "200 OK",
                &ApiOk {
                    ok: true,
                    message: "메모리를 안전하게 비우고 종료합니다.".to_string(),
                },
                None,
            );
            shutdown.store(true, Ordering::SeqCst);
        }
        _ => {
            send_json(
                &mut stream,
                "404 Not Found",
                &ApiErr {
                    ok: false,
                    error: "존재하지 않는 경로입니다.".to_string(),
                },
                None,
            );
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, (&'static str, String)> {
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    let mut raw = Zeroizing::new(Vec::with_capacity(2048));
    let mut chunk = Zeroizing::new([0u8; 2048]);
    let header_end;

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((
                "408 Request Timeout",
                "요청 제한 시간(10초)을 초과했습니다.".to_string(),
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_secs(5))));
        match stream.read(chunk.as_mut_slice()) {
            Ok(0) => return Err(("400 Bad Request", "빈 요청입니다.".to_string())),
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&raw) {
                    header_end = pos;
                    break;
                }
                if raw.len() > MAX_HEADER_BYTES {
                    return Err((
                        "431 Request Header Fields Too Large",
                        "요청 헤더가 너무 큽니다.".to_string(),
                    ));
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err((
                    "408 Request Timeout",
                    "요청 제한 시간(10초)을 초과했습니다.".to_string(),
                ));
            }
            Err(e) => return Err(("400 Bad Request", format!("요청 읽기 실패: {e}"))),
        }
    }

    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| ("400 Bad Request", "잘못된 UTF-8 헤더입니다.".to_string()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(("400 Bad Request", "요청 라인이 없습니다.".to_string()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(("400 Bad Request", "HTTP 메서드가 없습니다.".to_string()))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or(("400 Bad Request", "요청 경로가 없습니다.".to_string()))?
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err((
            "413 Payload Too Large",
            "요청 본문이 너무 큽니다.".to_string(),
        ));
    }

    let body_start = header_end + 4;
    let mut body = Zeroizing::new(if raw.len() > body_start {
        raw[body_start..].to_vec()
    } else {
        Vec::new()
    });

    while body.len() < content_len {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err((
                "408 Request Timeout",
                "본문 수신 제한 시간(10초)을 초과했습니다.".to_string(),
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_secs(5))));
        let to_read = (content_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err((
                    "408 Request Timeout",
                    "본문 수신 제한 시간(10초)을 초과했습니다.".to_string(),
                ));
            }
            Err(e) => return Err(("400 Bad Request", format!("본문 읽기 실패: {e}"))),
        }
    }
    body.truncate(content_len);

    Ok(ParsedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn extract_cookie<'a>(cookie_header: Option<&'a str>, name: &str) -> Option<&'a str> {
    let header = cookie_header?;
    for part in header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

fn accepts_gzip_encoding(accept_encoding: Option<&str>) -> bool {
    let Some(header) = accept_encoding else {
        return false;
    };
    for item in header.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().map_or("", str::trim);
        if !coding.eq_ignore_ascii_case("gzip") {
            continue;
        }
        let mut zero_q = false;
        for param in parts {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
                && let Ok(q) = v.trim().parse::<f32>()
                && q <= 0.0
            {
                zero_q = true;
                break;
            }
        }
        return !zero_q;
    }
    false
}

fn send_gzipped_asset(
    stream: &mut TcpStream,
    accept_encoding: Option<&str>,
    content_type: &str,
    gz_bytes: &[u8],
    set_cookie: Option<&str>,
) {
    let client_accepts_gzip = accepts_gzip_encoding(accept_encoding);
    if client_accepts_gzip {
        send_response_raw(
            stream,
            "200 OK",
            content_type,
            gz_bytes,
            set_cookie,
            true,
        );
        return;
    }
    let mut plain = Vec::new();
    let mut dec = GzDecoder::new(gz_bytes);
    if dec.read_to_end(&mut plain).is_err() {
        send_response(stream, "500 Internal Server Error", "text/plain; charset=utf-8", b"", None);
        return;
    }
    send_response_raw(stream, "200 OK", content_type, &plain, set_cookie, false);
}

fn send_json<T: Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    set_cookie: Option<&str>,
) {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        set_cookie,
    );
}

fn send_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) {
    send_response_raw(stream, status, content_type, body, set_cookie, false);
}

fn send_response_raw(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
    is_gzip: bool,
) {
    let encoding_hdr = if is_gzip {
        "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n"
    } else {
        "Vary: Accept-Encoding\r\n"
    };
    let mut header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         {encoding_hdr}\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store, no-cache, must-revalidate\r\n\
         Pragma: no-cache\r\n\
         Connection: close\r\n",
        body.len()
    );
    if let Some(cookie) = set_cookie {
        header.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    header.push_str("\r\n");

    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn default_custom_hint_path() -> String {
    if cfg!(target_os = "windows") {
        r"C:\Users\<사용자명>\Documents".to_string()
    } else if is_wsl() {
        "/mnt/c/Users/<사용자명>/Documents".to_string()
    } else {
        dirs::home_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/home/user".to_string())
    }
}
