mod http;
mod routes;

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::model::SafetyProofInfo;
use crate::scanner::ScannerEngine;
use crate::security::generate_session_token;

use self::http::send_json;
use self::routes::{build_safety_proof, handle_connection};

const MAX_CONCURRENT_HTTP_CONNS: usize = 32;
pub(crate) const COOKIE_NAME: &str = "ss_sid";
pub(crate) const REQUIRED_API_HEADER: &str = "x-secret-scanner-client";
pub(crate) const REQUIRED_API_HEADER_VAL: &str = "local-ui";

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

#[derive(Serialize)]
pub(crate) struct ApiOk {
    pub(crate) ok: bool,
    pub(crate) message: String,
}

#[derive(Serialize)]
pub(crate) struct ApiErr {
    pub(crate) ok: bool,
    pub(crate) error: String,
}

impl LocalWebServer {
    pub fn start(scanner: Arc<ScannerEngine>) -> Result<Self, String> {
        let token = Zeroizing::new(generate_session_token()?);
        let loopback_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let listener =
            TcpListener::bind(loopback_addr).map_err(|e| format!("루프백 바인딩 실패: {e}"))?;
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
                .name("ss-self-hash".to_string())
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
                                    error:
                                        "동시 연결 한도를 초과했습니다. 잠시 후 다시 시도해 주세요."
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
                            .name("ss-http".to_string())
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
                        wait_for_accept_ready(&listener, 30);
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(25));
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

#[cfg(unix)]
fn wait_for_accept_ready(listener: &TcpListener, timeout_ms: i32) {
    use std::os::fd::AsRawFd as _;
    const POLLIN: i16 = 0x0001;
    #[cfg(target_os = "macos")]
    type NfdsT = u32;
    #[cfg(not(target_os = "macos"))]
    type NfdsT = usize;

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    unsafe extern "C" {
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    }
    let mut pfd = PollFd {
        fd: listener.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` holds 1 valid initialized `PollFd` backed by the live listening socket FD.
    unsafe {
        let _ = poll(&mut pfd, 1, timeout_ms);
    }
}

#[cfg(windows)]
fn wait_for_accept_ready(listener: &TcpListener, timeout_ms: i32) {
    use std::os::windows::io::AsRawSocket as _;
    #[repr(C)]
    struct FdSet {
        fd_count: u32,
        fd_array: [usize; 64],
    }
    #[repr(C)]
    struct TimeVal {
        tv_sec: i32,
        tv_usec: i32,
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn select(
            nfds: i32,
            readfds: *mut FdSet,
            writefds: *mut core::ffi::c_void,
            exceptfds: *mut core::ffi::c_void,
            timeout: *const TimeVal,
        ) -> i32;
    }
    let mut read_set = FdSet {
        fd_count: 1,
        fd_array: [0; 64],
    };
    read_set.fd_array[0] = listener.as_raw_socket() as usize;
    let ms = timeout_ms.max(0);
    let tv = TimeVal {
        tv_sec: ms / 1000,
        tv_usec: (ms % 1000) * 1000,
    };
    // SAFETY: `read_set` matches Winsock `fd_set` layout with `fd_count == 1` and `tv` is valid.
    unsafe {
        let _ = select(
            0,
            &mut read_set,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &tv,
        );
    }
}

#[cfg(not(any(unix, windows)))]
fn wait_for_accept_ready(_listener: &TcpListener, timeout_ms: i32) {
    std::thread::sleep(Duration::from_millis(timeout_ms.clamp(1, 25) as u64));
}
