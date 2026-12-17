mod http;
mod routes;

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::model::SafetyProofInfo;
use crate::scanner::ScannerEngine;
use crate::security::generate_session_token;

use self::http::send_json;
use self::routes::{build_safety_proof, handle_connection};

const MAX_CONCURRENT_HTTP_CONNS: usize = 32;
const HTTP_WORKER_THREADS: usize = 16;
pub(crate) const COOKIE_NAME: &str = "ss_sid";
pub(crate) const REQUIRED_API_HEADER: &str = "x-secret-scanner-client";
pub(crate) const REQUIRED_API_HEADER_VAL: &str = "local-ui";

pub(crate) type CachedResponseBytes = (Arc<[u8]>, Arc<[u8]>);

pub(crate) struct WebContext {
    pub(crate) port: u16,
    pub(crate) token: Zeroizing<String>,
    pub(crate) scanner: Arc<ScannerEngine>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) safety_proof: Arc<OnceLock<SafetyProofInfo>>,
    pub(crate) cached_info: RwLock<Option<(Instant, CachedResponseBytes)>>,
}

struct ConnQueue {
    pending: VecDeque<(TcpStream, ActiveConnGuard)>,
    closed: bool,
}

struct ConnPool {
    queue: Mutex<ConnQueue>,
    cvar: Condvar,
}

impl ConnPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(ConnQueue {
                pending: VecDeque::with_capacity(MAX_CONCURRENT_HTTP_CONNS),
                closed: false,
            }),
            cvar: Condvar::new(),
        })
    }

    fn push(&self, item: (TcpStream, ActiveConnGuard)) {
        if let Ok(mut guard) = self.queue.lock()
            && !guard.closed
        {
            guard.pending.push_back(item);
            self.cvar.notify_one();
        }
    }

    fn pop(&self) -> Option<(TcpStream, ActiveConnGuard)> {
        let mut guard = self.queue.lock().ok()?;
        loop {
            if let Some(item) = guard.pending.pop_front() {
                return Some(item);
            }
            if guard.closed {
                return None;
            }
            guard = match self.cvar.wait(guard) {
                Ok(g) => g,
                Err(_) => return None,
            };
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.queue.lock() {
            guard.closed = true;
            guard.pending.clear();
            self.cvar.notify_all();
        }
    }
}

pub struct LocalWebServer {
    port: u16,
    token: Zeroizing<String>,
    shutdown: Arc<AtomicBool>,
    pool: Arc<ConnPool>,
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
        let active_conns = Arc::new(AtomicUsize::new(0));
        let ctx = Arc::new(WebContext {
            port,
            token: Zeroizing::new(token.as_str().to_string()),
            scanner,
            shutdown: Arc::clone(&shutdown),
            safety_proof,
            cached_info: RwLock::new(None),
        });
        let pool = ConnPool::new();
        let workers = spawn_http_workers(&pool, &ctx)?;
        let pool_accept = Arc::clone(&pool);
        let handle = std::thread::spawn(move || {
            run_accept_loop(&listener, &shutdown_clone, &active_conns, &pool_accept);
            pool_accept.close();
            for wh in workers {
                let _ = wh.join();
            }
        });

        Ok(Self {
            port,
            token,
            shutdown,
            pool,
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
        self.pool.close();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_http_workers(
    pool: &Arc<ConnPool>,
    ctx: &Arc<WebContext>,
) -> Result<Vec<JoinHandle<()>>, String> {
    let mut workers = Vec::with_capacity(HTTP_WORKER_THREADS);
    for _ in 0..HTTP_WORKER_THREADS {
        let worker_pool = Arc::clone(pool);
        let worker_ctx = Arc::clone(ctx);
        if let Ok(wh) = std::thread::Builder::new()
            .name("ss-http-pool".to_string())
            .stack_size(512 * 1024)
            .spawn(move || {
                while let Some((stream, guard)) = worker_pool.pop() {
                    let _guard = guard;
                    handle_connection(stream, &worker_ctx);
                }
            })
        {
            workers.push(wh);
        }
    }
    if workers.is_empty() {
        pool.close();
        return Err("HTTP 워커 스레드 생성 실패".to_string());
    }
    Ok(workers)
}

fn run_accept_loop(
    listener: &TcpListener,
    shutdown: &AtomicBool,
    active_conns: &Arc<AtomicUsize>,
    pool: &ConnPool,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, peer_addr)) => {
                if peer_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
                    continue;
                }
                let Some(conn_guard) = try_acquire_conn(active_conns) else {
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
                pool.push((stream, conn_guard));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                wait_for_accept_ready(listener, 30);
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

impl Drop for LocalWebServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.pool.close();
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
