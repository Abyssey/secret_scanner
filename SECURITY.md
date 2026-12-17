# 보안 아키텍처 및 감사 가이드 (Security Audit Guide)

`Secret Scanner` (`secret-scanner v2.7.4`)은 긴급 보안 공지 대응 시 **점검 도구 자체를 통한 2차 유출(역해킹)·오삭제·사내 EDR 오탐을 구조적으로 차단**하도록 설계된 100% 오프라인·읽기 전용 로컬 파일 보안 점검 도구입니다. (`src/{scanner,rules,extractors,targets,web,reveal,ast_filter,structured_config}` 계층 75개 Rust 모듈 + `tests/architecture_boundaries.rs` 경계 테스트 적용)

## 1. 5대 보안 불변 원칙 (Automated Audit Enforced)

이 원칙들은 `tests/security_audit.rs` 및 GitHub Actions(`.github/workflows/release.yml`)의 바이너리 심볼 감사가 매 릴리스 빌드마다 자동 검증합니다.

1. **외부 네트워크 송신 0% (컴파일/기계어 레벨 차단)**
   - `Cargo.toml`에 HTTP 클라이언트(`reqwest`, `ureq`, `hyper` 등), TLS(`rustls`, `openssl`, `native-tls`), 비동기 네트워크 런타임(`tokio`) 크레이트를 단 하나도 포함하지 않습니다.
   - `src/` 전체에서 아웃바운드 소켓(`TcpStream::connect`, `UdpSocket`) 호출이 0건이며, `127.0.0.1:0` 직결 바인딩으로 DNS 조회(`getaddrinfo`) 심볼까지 제거했습니다.
   - 내장 웹 UI 번들(`frontend/dist/{index.html,assets/app.css,assets/app.js}`)에는 `http://` 또는 `https://` 외부 URL/CDN/폰트 요청이 0건입니다.(`HTML/CSS/JS`는 `build.rs`에서 빌드타임 gzip 압축 내장, `Pretendard` `.woff2` 서브셋 3종은 바이너리 직접 내장 후 세션 쿠키 인증 `/assets/Pretendard-*.subset.woff2` 라우트로 오프라인 서빙)

2. **엄격한 읽기 전용 (Read-Only 100%)**
   - `src/` 전체에서 파일 삭제(`remove_file`, `remove_dir`, `remove_dir_all`) 및 디스크 쓰기(`fs::write`, `File::create`, `OpenOptions`) 호출이 0건입니다.
   - 탐지된 파일의 삭제는 반드시 사용자가 `파일 열기`(텍스트 편집기/기본 뷰어) 또는 `폴더 열기`(OS 탐색기)로 직접 확인한 뒤 수행하며, Windows 로컬 경로와 WSL UNC·확장 경로(`\\wsl.localhost\...`, `\\?\UNC\...`) 모두 Win32 Shell COM(`SHOpenFolderAndSelectItems` 및 최심부 유효 디렉터리 폴백)으로 안전하게 처리합니다. SQLite·WAL(`plum.sqlite*`, `notes.sdk_*.db*`)·`StickyNotes.snt`·OneNote 같은 앱 DB 파일은 편집기 대신 폴더 위치 열기(`RevealOnly`)로 제한하고, Unix 자식 프로세스 회수와 Win32 COM `CoUninitialize` RAII 정리를 통해 좀비 프로세스나 핸들 누수를 남기지 않습니다.

3. **2차 유출 ("보물지도" 생성) 차단**
   - 탐지된 시크릿 원문, 파일/스트림 추출기 스레드 로컬 버퍼, 로컬 HTTP 서버 세션 토큰·요청 본문, 중복 시크릿 그룹핑용 256-bit 임시 솔트는 모두 `zeroize::Zeroizing`으로 감싸 마스킹·그룹핑 직후 즉시 `0`으로 소거하며 `Finding`/`RawFinding`/`RuleEngine`의 `Drop`에서도 일괄 덮어씁니다.
   - 중복 시크릿 추적은 8바이트 이상 비자리표시자 시크릿에 한해 스캔당 순환하는 메모리 솔트 기반 `u64` 지문으로만 비교한 뒤 불투명 그룹 ID(`dup-1`, `dup-2`…)만 남기고 해시값과 원문을 전혀 보관하지 않습니다.
   - 평문 시크릿·고유식별정보를 디스크 파일, 로그, API 응답, 웹 캐시(`Cache-Control: no-store`) 어디에도 남기지 않습니다. 별도 디스크 리포트·CSV 내보내기를 두지 않고 UI의 인라인 경로 복사 버튼과 마스킹된 로컬 상태 응답(`스캔당 최대 10,000건 상한`, `Arc<ScanSnapshot>`)만 제공합니다.
   - `ID/PW` 동시 노출 시 함께 표시되는 `paired_id`도 `sanitize_paired_id`를 거쳐 토큰형 문자열은 마스킹 처리되며, 개인정보·임직원 명부는 KISA 기준(`900514-*******`, `9410-12**-****-9010`, `홍*동`, `010-****-5678`)으로 마스킹해 원문 노출을 차단합니다. `ManualReviewMemo` 항목은 파일 본문을 전혀 추출·노출하지 않고 메타데이터 구조 신호만 표시합니다.

4. **로컬 웹 UI 공격(DNS Rebinding / CSRF / Slowloris / 임의 경로 실행) 방어**
   - `127.0.0.1:0` 루프백 전용 바인딩 (`peer_addr == 127.0.0.1` 검증), 최대 `32`개 동시 연결 상한(`503 Service Unavailable`), `10초` 요청 전체 제한시간(`408 Request Timeout`)으로 Slowloris·소켓 고갈을 차단합니다.
   - `getrandom` 기반 256-bit `Zeroizing` 일회용 세션 토큰을 `HttpOnly; SameSite=Strict` 쿠키(`ss_sid`)로 교환한 뒤 `history.replaceState`로 주소창 토큰을 즉시 제거합니다.
   - 모든 요청의 `Host` 헤더 검증(DNS Rebinding 차단), 모든 `/api/*` 요청의 `X-Secret-Scanner-Client` 커스텀 헤더 검증, POST 요청의 `Origin` / `Sec-Fetch-Site` 검증(CSRF 차단).
   - `Content-Security-Policy: default-src 'none'; ...`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
   - `/api/reveal`과 `/api/open`은 현재 스캔 세션에 존재하는 불투명 `finding_id` 화이트리스트로만 동작하며 임의 경로 실행을 거부합니다. `/api/shutdown`은 실행 중인 워커 스레드를 `shutdown_and_join()`으로 회수한 뒤 메모리를 초기화하고 종료합니다.
   - Linux `mallopt` 어리나 상한(`M_ARENA_MAX=4`, `M_TRIM_THRESHOLD`/`M_MMAP_THRESHOLD=128 KiB`), HTTP 고정 워커 풀(16 워커 · Keep-Alive 재사용 · `writev` 단일 스택 헤더 출력 · 스레드당 버퍼 zeroize), `CachedSnapshot` (`OnceLock` JSON/gzip 및 O(1)/O(log N) ID 인덱스), 스캔 전후 이전 `Arc<CachedSnapshot>`·`file_stamps` 사전 드롭 후 `trim_process_heap()`, `Arc` 공유 룰 팩, 빈 대상 경로 조기 정리, OS 네이티브 `poll`/`select` 소켓 대기, 프론트엔드 `AbortController`(`init`/`poll`/`recheck`) 중단 처리를 통해 장시간 대기나 20회 반복 점검 뒤에도 불필요한 힙·스레드·리스너 점유를 남기지 않습니다.

5. **사내 백신 / EDR 오탐(인포스틸러 오인) 방지**
   - 브라우저 저장 비밀번호 DB나 Windows DPAPI(`CryptUnprotectData`) / macOS 키체인 복호화를 전혀 수행하지 않고, 순수 사용자 로컬 파일만 읽기 전용으로 스캔합니다.

6. **CI/CD 빌드 및 배포 공급망 하드닝 ([`.github/workflows/release.yml`](.github/workflows/release.yml))**
   - 모든 GitHub Actions 스텝을 태그 대신 40자리 불변 커밋 SHA에 고정하고, 워크플로 최상위 권한을 `contents: read`로 제한하며 체크아웃 시 `persist-credentials: false`를 적용합니다.
   - `cargo test --locked`, `cargo clippy --locked`, `cargo build --release --locked`, `npm ci`로 잠금 파일 무결성을 강제하고, `release` 잡에 한해 최소 OIDC 권한(`id-token: write`, `attestations: write`)으로 `actions/attest-build-provenance` SLSA 빌드 출처 증명을 생성합니다. (`v*` 태그 및 수동 실행 전용으로 외부 PR 컨텍스트 미노출)

## 2. 보안팀 직접 검증 명령

```bash
# 1) 의존성 트리 확인 (외부 HTTP/TLS/네트워크·DPAPI 크레이트 0건, 정적 오프라인 내장)
cargo tree --edges normal

# 2) 공급망·읽기전용·마스킹·로컬 서버 보안 테스트 실행
cargo test --test security_audit

# 3) 릴리스 빌드 후 ELF 바이너리 Import Table 심볼 감사 (금지 심볼 0건 확인)
(cd frontend && npm ci && npm run build) && cargo build --release --locked
nm -D ./target/release/secret-scanner | grep -E " (connect|sendto|getaddrinfo|unlink|unlinkat|rmdir)(@|$)" || echo "OK: 0 forbidden symbols"

# 4) 공식 릴리스 바이너리 SLSA 빌드 출처(Provenance) 검증
gh attestation verify ./secret-scanner.exe --repo Abyssey/secret_scanner
```
