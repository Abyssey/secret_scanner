use std::collections::HashMap;
use std::io::{Cursor, ErrorKind, IoSlice, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use memchr::memmem;
use serde::Serialize;
use zeroize::Zeroizing;

pub(crate) const MAX_HEADER_BYTES: usize = 16 * 1024;
pub(crate) const MAX_BODY_BYTES: usize = 64 * 1024;
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const HTTP_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const KEEP_ALIVE_IDLE_SLICE: Duration = Duration::from_millis(250);

pub(crate) type HttpError = (&'static str, String);

pub(crate) struct ParsedRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

struct RequestHead {
    method: String,
    target: String,
    headers: HashMap<String, String>,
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

pub(crate) fn wants_keep_alive(headers: &HashMap<String, String>) -> bool {
    let Some(val) = headers.get("connection") else {
        return false;
    };
    let mut has_keep_alive = false;
    for token in val.split(',') {
        let trimmed = token.trim();
        if trimmed.eq_ignore_ascii_case("close") {
            return false;
        }
        if trimmed.eq_ignore_ascii_case("keep-alive") {
            has_keep_alive = true;
        }
    }
    has_keep_alive
}

pub(crate) fn read_http_request_next(
    stream: &mut TcpStream,
    raw: &mut Zeroizing<Vec<u8>>,
    chunk: &mut Zeroizing<[u8; 2048]>,
    shutdown: &AtomicBool,
    is_followup: bool,
) -> Result<Option<ParsedRequest>, HttpError> {
    if is_followup && raw.is_empty() && !wait_followup_first_bytes(stream, raw, chunk, shutdown) {
        return Ok(None);
    }
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    let header_end = match read_request_head_buf(stream, deadline, shutdown, raw, chunk) {
        Ok(pos) => pos,
        Err(err) => {
            raw.fill(0);
            raw.clear();
            return Err(err);
        }
    };
    let head = match parse_request_head(&raw[..header_end]) {
        Ok(h) => h,
        Err(err) => {
            raw.fill(0);
            raw.clear();
            return Err(err);
        }
    };
    let content_len: usize = head
        .headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        raw.fill(0);
        raw.clear();
        return Err((
            "413 Payload Too Large",
            "요청 본문이 너무 큽니다.".to_string(),
        ));
    }
    let body_start = header_end + 4;
    let body = if raw.len() >= body_start + content_len {
        let consumed = body_start + content_len;
        let out = Zeroizing::new(raw[body_start..consumed].to_vec());
        let leftover = raw.len() - consumed;
        if leftover > 0 {
            raw.copy_within(consumed.., 0);
            raw[leftover..].fill(0);
            raw.truncate(leftover);
        } else {
            raw.fill(0);
            raw.clear();
        }
        out
    } else {
        let out = read_request_body(
            stream,
            deadline,
            shutdown,
            &raw[body_start..],
            content_len,
            chunk,
        );
        raw.fill(0);
        raw.clear();
        out?
    };
    Ok(Some(ParsedRequest {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    }))
}

fn wait_followup_first_bytes(
    stream: &mut TcpStream,
    raw: &mut Zeroizing<Vec<u8>>,
    chunk: &mut Zeroizing<[u8; 2048]>,
    shutdown: &AtomicBool,
) -> bool {
    let idle_deadline = Instant::now() + KEEP_ALIVE_IDLE_TIMEOUT;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return false;
        }
        let Some(remaining) = idle_deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(remaining.min(KEEP_ALIVE_IDLE_SLICE)));
        match stream.read(chunk.as_mut_slice()) {
            Ok(0) => return false,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                return true;
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => continue,
            Err(_) => return false,
        }
    }
}

fn read_request_head_buf(
    stream: &mut TcpStream,
    deadline: Instant,
    shutdown: &AtomicBool,
    raw: &mut Zeroizing<Vec<u8>>,
    chunk: &mut Zeroizing<[u8; 2048]>,
) -> Result<usize, HttpError> {
    let mut idle_deadline = (Instant::now() + HTTP_READ_IDLE_TIMEOUT).min(deadline);
    loop {
        if let Some(pos) = find_header_end(raw) {
            return Ok(pos);
        }
        if shutdown.load(Ordering::Relaxed) {
            return Err((
                "503 Service Unavailable",
                "서버가 종료 중입니다.".to_string(),
            ));
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err((
                "431 Request Header Fields Too Large",
                "요청 헤더가 너무 큽니다.".to_string(),
            ));
        }
        let Some(remaining) = idle_deadline.checked_duration_since(Instant::now()) else {
            return Err((
                "408 Request Timeout",
                "요청 제한 시간(10초)을 초과했습니다.".to_string(),
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining.min(KEEP_ALIVE_IDLE_SLICE)));
        match stream.read(chunk.as_mut_slice()) {
            Ok(0) => return Err(("400 Bad Request", "빈 요청입니다.".to_string())),
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                idle_deadline = (Instant::now() + HTTP_READ_IDLE_TIMEOUT).min(deadline);
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if shutdown.load(Ordering::Relaxed) {
                    return Err((
                        "503 Service Unavailable",
                        "서버가 종료 중입니다.".to_string(),
                    ));
                }
                continue;
            }
            Err(e) => return Err(("400 Bad Request", format!("요청 읽기 실패: {e}"))),
        }
    }
}

fn parse_request_head(head: &[u8]) -> Result<RequestHead, HttpError> {
    let head_str = std::str::from_utf8(head)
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
    Ok(RequestHead {
        method,
        target,
        headers,
    })
}

fn read_request_body(
    stream: &mut TcpStream,
    deadline: Instant,
    shutdown: &AtomicBool,
    prefetched: &[u8],
    content_len: usize,
    chunk: &mut Zeroizing<[u8; 2048]>,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let mut body = Zeroizing::new(prefetched.to_vec());
    let mut idle_deadline = (Instant::now() + HTTP_READ_IDLE_TIMEOUT).min(deadline);
    while body.len() < content_len {
        if shutdown.load(Ordering::Relaxed) {
            return Err((
                "503 Service Unavailable",
                "서버가 종료 중입니다.".to_string(),
            ));
        }
        let Some(remaining) = idle_deadline.checked_duration_since(Instant::now()) else {
            return Err((
                "408 Request Timeout",
                "본문 수신 제한 시간(10초)을 초과했습니다.".to_string(),
            ));
        };
        let _ = stream.set_read_timeout(Some(remaining.min(KEEP_ALIVE_IDLE_SLICE)));
        let to_read = (content_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&chunk[..n]);
                idle_deadline = (Instant::now() + HTTP_READ_IDLE_TIMEOUT).min(deadline);
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if shutdown.load(Ordering::Relaxed) {
                    return Err((
                        "503 Service Unavailable",
                        "서버가 종료 중입니다.".to_string(),
                    ));
                }
                continue;
            }
            Err(e) => return Err(("400 Bad Request", format!("본문 읽기 실패: {e}"))),
        }
    }
    body.truncate(content_len);
    Ok(body)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    memmem::find(buf, b"\r\n\r\n")
}

pub(crate) fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

pub(crate) fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

pub(crate) fn extract_cookie<'a>(cookie_header: Option<&'a str>, name: &str) -> Option<&'a str> {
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

pub(crate) fn accepts_gzip_encoding(accept_encoding: Option<&str>) -> bool {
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

pub(crate) fn send_gzipped_asset(
    stream: &mut TcpStream,
    accept_encoding: Option<&str>,
    content_type: &str,
    gz_bytes: &[u8],
    set_cookie: Option<&str>,
    keep_alive: bool,
) {
    if accepts_gzip_encoding(accept_encoding) {
        send_response_raw(
            stream,
            "200 OK",
            content_type,
            gz_bytes,
            set_cookie,
            true,
            keep_alive,
        );
        return;
    }
    let mut plain = Vec::new();
    let mut dec = GzDecoder::new(gz_bytes);
    if dec.read_to_end(&mut plain).is_err() {
        send_response(
            stream,
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            b"",
            None,
            keep_alive,
        );
        return;
    }
    send_response_raw(
        stream,
        "200 OK",
        content_type,
        &plain,
        set_cookie,
        false,
        keep_alive,
    );
}

pub(crate) fn send_json<T: Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    set_cookie: Option<&str>,
) {
    send_json_ka(stream, status, payload, set_cookie, false);
}

pub(crate) fn send_json_ka<T: Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
    set_cookie: Option<&str>,
    keep_alive: bool,
) {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        set_cookie,
        keep_alive,
    );
}

pub(crate) fn send_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
    keep_alive: bool,
) {
    send_response_raw(
        stream,
        status,
        content_type,
        body,
        set_cookie,
        false,
        keep_alive,
    );
}

pub(crate) fn send_raw_bytes(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
    is_gzip: bool,
    keep_alive: bool,
) {
    send_response_raw(
        stream,
        status,
        content_type,
        body,
        set_cookie,
        is_gzip,
        keep_alive,
    );
}

fn write_response_head<W: Write>(
    out: &mut W,
    status: &str,
    content_type: &str,
    body_len: usize,
    set_cookie: Option<&str>,
    is_gzip: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let encoding_hdr = if is_gzip {
        "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n"
    } else {
        "Vary: Accept-Encoding\r\n"
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    write!(
        out,
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {body_len}\r\n\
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
         Connection: {conn_hdr}\r\n",
    )?;
    if let Some(cookie) = set_cookie {
        write!(out, "Set-Cookie: {cookie}\r\n")?;
    }
    out.write_all(b"\r\n")
}

fn send_response_raw(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
    is_gzip: bool,
    keep_alive: bool,
) {
    let mut stack_buf = [0u8; 1280];
    let mut cur = Cursor::new(&mut stack_buf[..]);
    if write_response_head(
        &mut cur,
        status,
        content_type,
        body.len(),
        set_cookie,
        is_gzip,
        keep_alive,
    )
    .is_ok()
    {
        let head_len = cur.position() as usize;
        write_all_vectored(stream, &stack_buf[..head_len], body);
        return;
    }
    let mut heap_head = Vec::with_capacity(1536);
    if write_response_head(
        &mut heap_head,
        status,
        content_type,
        body.len(),
        set_cookie,
        is_gzip,
        keep_alive,
    )
    .is_ok()
    {
        write_all_vectored(stream, &heap_head, body);
    }
}

fn write_all_vectored(stream: &mut TcpStream, head: &[u8], body: &[u8]) {
    if body.is_empty() {
        let _ = stream.write_all(head);
        return;
    }
    let mut h_off = 0usize;
    let mut b_off = 0usize;
    while h_off < head.len() || b_off < body.len() {
        let res = if h_off < head.len() && b_off < body.len() {
            let bufs = [IoSlice::new(&head[h_off..]), IoSlice::new(&body[b_off..])];
            stream.write_vectored(&bufs)
        } else if h_off < head.len() {
            stream.write(&head[h_off..])
        } else {
            stream.write(&body[b_off..])
        };
        match res {
            Ok(0) => return,
            Ok(n) => {
                let h_rem = head.len() - h_off;
                if n <= h_rem {
                    h_off += n;
                } else {
                    h_off = head.len();
                    b_off += n - h_rem;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
}
