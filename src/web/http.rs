use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde::Serialize;
use zeroize::Zeroizing;

pub(crate) const MAX_HEADER_BYTES: usize = 16 * 1024;
pub(crate) const MAX_BODY_BYTES: usize = 64 * 1024;
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);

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

pub(crate) fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, HttpError> {
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    let mut chunk = Zeroizing::new([0u8; 2048]);
    let (raw, header_end) = read_request_head(stream, deadline, &mut chunk)?;
    let head = parse_request_head(&raw[..header_end])?;
    let content_len: usize = head
        .headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err((
            "413 Payload Too Large",
            "요청 본문이 너무 큽니다.".to_string(),
        ));
    }
    let body = read_request_body(
        stream,
        deadline,
        &raw[header_end + 4..],
        content_len,
        &mut chunk,
    )?;
    Ok(ParsedRequest {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    })
}

fn read_request_head(
    stream: &mut TcpStream,
    deadline: Instant,
    chunk: &mut Zeroizing<[u8; 2048]>,
) -> Result<(Zeroizing<Vec<u8>>, usize), HttpError> {
    let mut raw = Zeroizing::new(Vec::with_capacity(2048));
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
                    return Ok((raw, pos));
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
    prefetched: &[u8],
    content_len: usize,
    chunk: &mut Zeroizing<[u8; 2048]>,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let mut body = Zeroizing::new(prefetched.to_vec());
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
    Ok(body)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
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

pub(crate) fn send_gzipped_asset(
    stream: &mut TcpStream,
    accept_encoding: Option<&str>,
    content_type: &str,
    gz_bytes: &[u8],
    set_cookie: Option<&str>,
) {
    if accepts_gzip_encoding(accept_encoding) {
        send_response_raw(stream, "200 OK", content_type, gz_bytes, set_cookie, true);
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
        );
        return;
    }
    send_response_raw(stream, "200 OK", content_type, &plain, set_cookie, false);
}

pub(crate) fn send_json<T: Serialize>(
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

pub(crate) fn send_response(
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
