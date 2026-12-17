use std::io::Write as _;
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use zeroize::Zeroizing;

use crate::model::{AppInfo, PresetPreview, SafetyProofInfo, ScanPreset, ScanRequest};
use crate::reveal::{open_file_safely, reveal_in_file_manager};
use crate::scanner::{CachedSnapshot, ScannerEngine};
use crate::security::{constant_time_eq, validate_host_header, validate_same_origin};
use crate::sha256::compute_self_integrity;
use crate::targets::{clean_display_path, is_wsl, resolve_targets};

use super::http::{
    ParsedRequest, accepts_gzip_encoding, extract_cookie, extract_query_param,
    read_http_request_next, send_gzipped_asset, send_json_ka, send_raw_bytes, send_response,
    split_target, wants_keep_alive,
};
use super::{
    ApiErr, ApiOk, COOKIE_NAME, CachedResponseBytes, REQUIRED_API_HEADER, REQUIRED_API_HEADER_VAL,
    WebContext,
};

const MAX_KEEP_ALIVE_REQUESTS: usize = 512;
const INFO_CACHE_TTL: Duration = Duration::from_secs(2);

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

pub(crate) fn handle_connection(mut stream: TcpStream, ctx: &WebContext) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut raw_buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut chunk = Zeroizing::new([0u8; 2048]);

    for req_idx in 0..MAX_KEEP_ALIVE_REQUESTS {
        if ctx.shutdown.load(Ordering::Relaxed) {
            break;
        }
        let req = match read_http_request_next(
            &mut stream,
            &mut raw_buf,
            &mut chunk,
            &ctx.shutdown,
            req_idx > 0,
        ) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err((status, msg)) => {
                send_json_ka(
                    &mut stream,
                    status,
                    &ApiErr {
                        ok: false,
                        error: msg,
                    },
                    None,
                    false,
                );
                break;
            }
        };
        let Some(set_cookie_header) =
            enforce_security_guards(&mut stream, &req, ctx.port, ctx.token.as_str())
        else {
            break;
        };
        let keep_alive = wants_keep_alive(&req.headers)
            && (req_idx + 1) < MAX_KEEP_ALIVE_REQUESTS
            && !ctx.shutdown.load(Ordering::Relaxed);
        let (path, _) = split_target(&req.target);
        let accept_encoding = req.headers.get("accept-encoding").map(String::as_str);

        if dispatch_static_route(
            &mut stream,
            &req.method,
            path,
            accept_encoding,
            set_cookie_header.as_deref().map(String::as_str),
            keep_alive,
        ) {
            if !keep_alive {
                break;
            }
            continue;
        }
        if !dispatch_api_route(&mut stream, &req, path, accept_encoding, ctx, keep_alive)
            || !keep_alive
        {
            break;
        }
    }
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
        send_err(
            stream,
            "403 Forbidden",
            "허용되지 않은 Host 헤더입니다.",
            false,
        );
        return None;
    }
    let (path, query) = split_target(&req.target);
    if req.method == "OPTIONS" {
        send_err(
            stream,
            "405 Method Not Allowed",
            "허용되지 않은 메서드입니다.",
            false,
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
            false,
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
                false,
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
            false,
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
    keep_alive: bool,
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
            keep_alive,
        ),
        "/assets/app.css" => send_gzipped_asset(
            stream,
            accept_encoding,
            "text/css; charset=utf-8",
            UI_APP_CSS_GZ,
            None,
            keep_alive,
        ),
        "/assets/app.js" => send_gzipped_asset(
            stream,
            accept_encoding,
            "text/javascript; charset=utf-8",
            UI_APP_JS_GZ,
            None,
            keep_alive,
        ),
        "/assets/Pretendard-Regular.subset.woff2" => {
            send_response(
                stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_REGULAR,
                None,
                keep_alive,
            );
        }
        "/assets/Pretendard-Medium.subset.woff2" => {
            send_response(
                stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_MEDIUM,
                None,
                keep_alive,
            );
        }
        "/assets/Pretendard-SemiBold.subset.woff2" => {
            send_response(
                stream,
                "200 OK",
                "font/woff2",
                FONT_PRETENDARD_SEMIBOLD,
                None,
                keep_alive,
            );
        }
        "/favicon.ico" => {
            send_response(
                stream,
                "204 No Content",
                "image/x-icon",
                b"",
                None,
                keep_alive,
            );
        }
        _ => return false,
    }
    true
}

fn dispatch_api_route(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    path: &str,
    accept_encoding: Option<&str>,
    ctx: &WebContext,
    keep_alive: bool,
) -> bool {
    match (req.method.as_str(), path) {
        ("GET", "/api/info") => handle_api_info(stream, ctx, accept_encoding, keep_alive),
        ("GET", "/api/scan/status") => {
            let cached = ctx.scanner.snapshot_cached();
            send_cached_snapshot(stream, &cached, accept_encoding, keep_alive);
        }
        ("POST", "/api/scan/start") => {
            handle_scan_start(stream, &req.body, ctx, keep_alive);
        }
        ("POST", "/api/scan/cancel") => {
            ctx.scanner.cancel();
            send_ok(stream, "점검 중지를 요청했습니다.", keep_alive);
        }
        ("POST", "/api/reveal") => {
            handle_finding_action(stream, &req.body, &ctx.scanner, false, keep_alive);
        }
        ("POST", "/api/open") => {
            handle_finding_action(stream, &req.body, &ctx.scanner, true, keep_alive);
        }
        ("POST", "/api/recheck") => {
            let cached = ctx.scanner.recheck_removed_cached();
            send_cached_snapshot(stream, &cached, accept_encoding, keep_alive);
        }
        ("POST", "/api/shutdown") => {
            ctx.scanner.shutdown_and_join();
            send_ok(stream, "메모리를 안전하게 비우고 종료합니다.", false);
            ctx.shutdown.store(true, Ordering::SeqCst);
            return false;
        }
        _ => send_err(stream, "404 Not Found", "존재하지 않는 경로입니다.", keep_alive),
    }
    true
}

fn send_cached_snapshot(
    stream: &mut TcpStream,
    cached: &Arc<CachedSnapshot>,
    accept_encoding: Option<&str>,
    keep_alive: bool,
) {
    if accepts_gzip_encoding(accept_encoding) {
        let gz = cached.json_gzip_bytes();
        if !gz.is_empty() {
            send_raw_bytes(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                gz,
                None,
                true,
                keep_alive,
            );
            return;
        }
    }
    let plain = cached.json_bytes();
    send_raw_bytes(
        stream,
        "200 OK",
        "application/json; charset=utf-8",
        plain,
        None,
        false,
        keep_alive,
    );
}

fn build_cached_info(ctx: &WebContext) -> (Arc<[u8]>, Arc<[u8]>) {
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
    let proof = ctx
        .safety_proof
        .get_or_init(|| build_safety_proof(ctx.port))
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
    let plain: Arc<[u8]> =
        Arc::from(serde_json::to_vec(&info).unwrap_or_else(|_| b"{}".to_vec()));
    let mut enc = GzEncoder::new(Vec::with_capacity(plain.len() / 3 + 64), Compression::fast());
    let gz: Arc<[u8]> = if enc.write_all(&plain).is_ok()
        && let Ok(compressed) = enc.finish()
    {
        Arc::from(compressed)
    } else {
        Arc::from(Vec::new())
    };
    (plain, gz)
}

fn handle_api_info(
    stream: &mut TcpStream,
    ctx: &WebContext,
    accept_encoding: Option<&str>,
    keep_alive: bool,
) {
    let cached = ctx
        .cached_info
        .read()
        .ok()
        .and_then(|guard| {
            guard.as_ref().and_then(|(cached_at, pair)| {
                (cached_at.elapsed() < INFO_CACHE_TTL).then(|| (Arc::clone(&pair.0), Arc::clone(&pair.1)))
            })
        });
    let (plain, gz): CachedResponseBytes = match cached {
        Some(pair) => pair,
        None => {
            let (plain, gz) = build_cached_info(ctx);
            if let Ok(mut guard) = ctx.cached_info.write() {
                *guard = Some((Instant::now(), (Arc::clone(&plain), Arc::clone(&gz))));
            }
            (plain, gz)
        }
    };
    if accepts_gzip_encoding(accept_encoding) && !gz.is_empty() {
        send_raw_bytes(
            stream,
            "200 OK",
            "application/json; charset=utf-8",
            &gz,
            None,
            true,
            keep_alive,
        );
        return;
    }
    send_raw_bytes(
        stream,
        "200 OK",
        "application/json; charset=utf-8",
        &plain,
        None,
        false,
        keep_alive,
    );
}

fn handle_scan_start(
    stream: &mut TcpStream,
    body: &[u8],
    ctx: &WebContext,
    keep_alive: bool,
) {
    match serde_json::from_slice::<ScanRequest>(body) {
        Ok(scan_req) => match ctx.scanner.start_scan(scan_req) {
            Ok(()) => {
                if let Ok(mut guard) = ctx.cached_info.write() {
                    *guard = None;
                }
                send_ok(stream, "점검을 시작했습니다.", keep_alive);
            }
            Err(err) => send_err(stream, "409 Conflict", err, keep_alive),
        },
        Err(e) => send_err(
            stream,
            "400 Bad Request",
            format!("잘못된 요청 JSON: {e}"),
            keep_alive,
        ),
    }
}

fn handle_finding_action(
    stream: &mut TcpStream,
    body: &[u8],
    scanner: &Arc<ScannerEngine>,
    open_file: bool,
    keep_alive: bool,
) {
    let payload = match serde_json::from_slice::<RevealPayload>(body) {
        Ok(p) => p,
        Err(e) => {
            send_err(
                stream,
                "400 Bad Request",
                format!("잘못된 요청 JSON: {e}"),
                keep_alive,
            );
            return;
        }
    };
    let Some(target_path) = scanner.lookup_finding_path(&payload.finding_id) else {
        send_err(
            stream,
            "404 Not Found",
            "현재 스캔 목록에 없는 탐지 ID입니다.",
            keep_alive,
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
        Ok(msg) => send_ok(stream, msg, keep_alive),
        Err(err) => send_err(stream, "400 Bad Request", err, keep_alive),
    }
}

fn send_ok(stream: &mut TcpStream, message: impl Into<String>, keep_alive: bool) {
    send_json_ka(
        stream,
        "200 OK",
        &ApiOk {
            ok: true,
            message: message.into(),
        },
        None,
        keep_alive,
    );
}

fn send_err(
    stream: &mut TcpStream,
    status: &str,
    error: impl Into<String>,
    keep_alive: bool,
) {
    send_json_ka(
        stream,
        status,
        &ApiErr {
            ok: false,
            error: error.into(),
        },
        None,
        keep_alive,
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
