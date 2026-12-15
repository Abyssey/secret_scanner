use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::model::{AppInfo, PresetPreview, SafetyProofInfo, ScanPreset, ScanRequest};
use crate::reveal::{open_file_safely, reveal_in_file_manager};
use crate::scanner::ScannerEngine;
use crate::security::{constant_time_eq, validate_host_header, validate_same_origin};
use crate::sha256::compute_self_integrity;
use crate::targets::{clean_display_path, is_wsl, resolve_targets};

use super::http::{
    ParsedRequest, extract_cookie, extract_query_param, read_http_request, send_gzipped_asset,
    send_json, send_response, split_target,
};
use super::{ApiErr, ApiOk, COOKIE_NAME, REQUIRED_API_HEADER, REQUIRED_API_HEADER_VAL};

const UI_INDEX_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));
const UI_APP_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.css.gz"));
const UI_APP_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.js.gz"));
const FONT_PRETENDARD_REGULAR: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-Regular.subset.woff2");
const FONT_PRETENDARD_MEDIUM: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-Medium.subset.woff2");
const FONT_PRETENDARD_SEMIBOLD: &[u8] =
    include_bytes!("../../frontend/dist/assets/Pretendard-SemiBold.subset.woff2");

#[derive(serde::Deserialize)]
struct RevealPayload {
    finding_id: String,
}

pub(crate) fn build_safety_proof(port: u16) -> SafetyProofInfo {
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

pub(crate) fn handle_connection(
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
            send_json(
                &mut stream,
                status,
                &ApiErr {
                    ok: false,
                    error: msg,
                },
                None,
            );
            return;
        }
    };
    let Some(set_cookie_header) = enforce_security_guards(&mut stream, &req, port, session_token)
    else {
        return;
    };
    let (path, _) = split_target(&req.target);
    let accept_encoding = req.headers.get("accept-encoding").map(String::as_str);

    if dispatch_static_route(
        &mut stream,
        &req.method,
        path,
        accept_encoding,
        set_cookie_header.as_deref().map(String::as_str),
    ) {
        return;
    }
    dispatch_api_route(
        &mut stream,
        &req,
        path,
        port,
        scanner,
        shutdown,
        safety_proof,
    );
}

fn enforce_security_guards(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    port: u16,
    session_token: &str,
) -> Option<Option<Zeroizing<String>>> {
    if !req
        .headers
        .get("host")
        .is_some_and(|h| validate_host_header(h, port))
    {
        send_err(stream, "403 Forbidden", "허용되지 않은 Host 헤더입니다.");
        return None;
    }
    let (path, query) = split_target(&req.target);
    if req.method == "OPTIONS" {
        send_err(
            stream,
            "405 Method Not Allowed",
            "허용되지 않은 메서드입니다.",
        );
        return None;
    }
    if path.starts_with("/api/")
        && !req
            .headers
            .get(REQUIRED_API_HEADER)
            .is_some_and(|v| v == REQUIRED_API_HEADER_VAL)
    {
        send_err(
            stream,
            "403 Forbidden",
            "필수 로컬 UI 보안 헤더(X-Secret-Scanner-Client)가 누락되었습니다.",
        );
        return None;
    }
    if req.method == "POST" {
        let origin = req.headers.get("origin").map(String::as_str);
        let sec_fetch = req.headers.get("sec-fetch-site").map(String::as_str);
        if !validate_same_origin(origin, sec_fetch, port) {
            send_err(
                stream,
                "403 Forbidden",
                "Cross-origin 요청이 차단되었습니다.",
            );
            return None;
        }
    }
    let cookie_valid = extract_cookie(req.headers.get("cookie").map(String::as_str), COOKIE_NAME)
        .is_some_and(|c| constant_time_eq(c.as_bytes(), session_token.as_bytes()));
    let query_token_valid = (req.method == "GET" && path == "/")
        && extract_query_param(query, "token")
            .is_some_and(|t| constant_time_eq(t.as_bytes(), session_token.as_bytes()));
    if !cookie_valid && !query_token_valid {
        send_err(
            stream,
            "401 Unauthorized",
            "유효한 세션 토큰 또는 쿠키가 필요합니다.",
        );
        return None;
    }
    Some(query_token_valid.then(|| {
        Zeroizing::new(format!(
            "{COOKIE_NAME}={session_token}; HttpOnly; SameSite=Strict; Path=/"
        ))
    }))
}

fn dispatch_static_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    accept_encoding: Option<&str>,
    set_cookie: Option<&str>,
) -> bool {
    if method != "GET" {
        return false;
    }
    match path {
        "/" => send_gzipped_asset(
            stream,
            accept_encoding,
            "text/html; charset=utf-8",
            UI_INDEX_HTML_GZ,
            set_cookie,
        ),
        "/assets/app.css" => send_gzipped_asset(
            stream,
            accept_encoding,
            "text/css; charset=utf-8",
            UI_APP_CSS_GZ,
            None,
        ),
        "/assets/app.js" => send_gzipped_asset(
            stream,
            accept_encoding,
            "text/javascript; charset=utf-8",
            UI_APP_JS_GZ,
            None,
        ),
        "/assets/Pretendard-Regular.subset.woff2" => {
            send_response(
                stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_REGULAR,
                None,
            );
        }
        "/assets/Pretendard-Medium.subset.woff2" => {
            send_response(stream, "200 OK", "font/woff2", FONT_PRETENDARD_MEDIUM, None);
        }
        "/assets/Pretendard-SemiBold.subset.woff2" => {
            send_response(
                stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_SEMIBOLD,
                None,
            );
        }
        "/favicon.ico" => {
            send_response(stream, "204 No Content", "image/x-icon", b"", None);
        }
        _ => return false,
    }
    true
}

fn dispatch_api_route(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    path: &str,
    port: u16,
    scanner: &Arc<ScannerEngine>,
    shutdown: &Arc<AtomicBool>,
    safety_proof: &Arc<OnceLock<SafetyProofInfo>>,
) {
    match (req.method.as_str(), path) {
        ("GET", "/api/info") => handle_api_info(stream, port, safety_proof),
        ("GET", "/api/scan/status") => {
            let snap = scanner.snapshot_arc();
            send_json(stream, "200 OK", &*snap, None);
        }
        ("POST", "/api/scan/start") => handle_scan_start(stream, &req.body, scanner),
        ("POST", "/api/scan/cancel") => {
            scanner.cancel();
            send_ok(stream, "점검 중지를 요청했습니다.");
        }
        ("POST", "/api/reveal") => handle_finding_action(stream, &req.body, scanner, false),
        ("POST", "/api/open") => handle_finding_action(stream, &req.body, scanner, true),
        ("POST", "/api/recheck") => {
            let snap = scanner.recheck_removed_arc();
            send_json(stream, "200 OK", &*snap, None);
        }
        ("POST", "/api/shutdown") => {
            scanner.shutdown_and_join();
            send_ok(stream, "메모리를 안전하게 비우고 종료합니다.");
            shutdown.store(true, Ordering::SeqCst);
        }
        _ => send_err(stream, "404 Not Found", "존재하지 않는 경로입니다."),
    }
}

fn handle_api_info(
    stream: &mut TcpStream,
    port: u16,
    safety_proof: &Arc<OnceLock<SafetyProofInfo>>,
) {
    let wsl = is_wsl();
    let presets = [ScanPreset::FullAudit, ScanPreset::WslEnvironment];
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
    let proof = safety_proof
        .get_or_init(|| build_safety_proof(port))
        .clone();
    let info = AppInfo {
        app_name: "secret-scanner".to_string(),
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
    send_json(stream, "200 OK", &info, None);
}

fn handle_scan_start(stream: &mut TcpStream, body: &[u8], scanner: &Arc<ScannerEngine>) {
    match serde_json::from_slice::<ScanRequest>(body) {
        Ok(scan_req) => match scanner.start_scan(scan_req) {
            Ok(()) => send_ok(stream, "점검을 시작했습니다."),
            Err(err) => send_err(stream, "409 Conflict", err),
        },
        Err(e) => send_err(stream, "400 Bad Request", format!("잘못된 요청 JSON: {e}")),
    }
}

fn handle_finding_action(
    stream: &mut TcpStream,
    body: &[u8],
    scanner: &Arc<ScannerEngine>,
    open_file: bool,
) {
    let payload = match serde_json::from_slice::<RevealPayload>(body) {
        Ok(p) => p,
        Err(e) => {
            send_err(stream, "400 Bad Request", format!("잘못된 요청 JSON: {e}"));
            return;
        }
    };
    let Some(target_path) = scanner.lookup_finding_path(&payload.finding_id) else {
        send_err(
            stream,
            "404 Not Found",
            "현재 스캔 목록에 없는 탐지 ID입니다.",
        );
        return;
    };
    let outcome = if open_file {
        open_file_safely(&target_path)
    } else {
        reveal_in_file_manager(&target_path)
            .map(|()| "파일 위치를 탐색기에서 열었습니다.".to_string())
    };
    match outcome {
        Ok(msg) => send_ok(stream, msg),
        Err(err) => send_err(stream, "400 Bad Request", err),
    }
}

fn send_ok(stream: &mut TcpStream, message: impl Into<String>) {
    send_json(
        stream,
        "200 OK",
        &ApiOk {
            ok: true,
            message: message.into(),
        },
        None,
    );
}

fn send_err(stream: &mut TcpStream, status: &str, error: impl Into<String>) {
    send_json(
        stream,
        status,
        &ApiErr {
            ok: false,
            error: error.into(),
        },
        None,
    );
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
