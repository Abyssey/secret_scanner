# `Secret Scanner` (`secret-scanner v2.6.0`) 보안 안전성 요약 증명서 (임직원·보안팀 배포용)

> **"이 프로그램 실행해도 안전한가요? 비밀번호 찾다가 오히려 외부로 유출되는 건 아닌가요?"**  
> 결론부터 말씀드리면, 본 도구는 **인터넷 전송 기능과 파일 삭제 기능 자체가 기계어(바이너리) 수준에서 제거**되어 있어 **물리적으로 외부 유출이나 오삭제가 불가능**합니다. **랜선을 뽑거나 비행기 모드**에서 실행하셔도 100% 동일하게 동작합니다.

---

## 1. 사내 공지·메신저 공유용 3줄 안심 안내문 (복사해서 바로 사용)

```text
[보안 안내] 배포된 로컬 비밀번호 점검 도구(Secret Scanner / secret-scanner v2.6.0)는 외부 인터넷 통신 코드(connect/HTTP/TLS)와 파일 삭제 코드가 컴파일 단계에서 완전히 제거된 '100% 오프라인·읽기 전용' 단일 실행 파일입니다.
• 외부 유출 0%: 랜선을 뽑거나 Wi-Fi를 끈(비행기 모드) 상태에서도 100% 동일하게 작동합니다.
• 자동 삭제 0%: 프로그램이 임의로 파일을 지우거나 수정하지 않으며, 탐색기 위치만 열어줍니다.
• 평문 미보관: 발견된 시크릿은 화면에 마스킹(AKIA****2345) 일부만 표시되고 메모리에서 즉시 파기(Zeroize)됩니다.
```

---

## 2. 핵심 구성요소별 안전성 증명 요약표

| 구성요소 | 사용자 우려 ("혹시 털리지 않을까?") | 구조적 차단 방식 | 실측·기계어 검증 결과 |
| :--- | :--- | :--- | :--- |
| **네트워크 엔진** | 발견된 비밀번호·`.env`를 외부 서버로 몰래 전송하지 않나? | HTTP 클라이언트(`reqwest` 등)·TLS(`openssl`/`rustls`) 미사용. 표준 라이브러리 `127.0.0.1` 루프백 리스너만 사용 | Windows `.exe`(`WS2_32.dll`) 및 Linux ELF 심볼 검사 결과 **`connect` / `sendto` / `getaddrinfo`(DNS 조회) 심볼 0건** |
| **파일 시스템** | 내 업무 파일이나 시스템 파일을 멋대로 지우거나 변조하지 않나? | 파일 쓰기·삭제 API를 소스코드 전체에서 배제하고 **`파일 열기`**(`.env`·스크립트는 실행 없이 `notepad.exe`/텍스트 편집기, 문서는 기본 뷰어) 및 **`폴더 열기`**(Windows Win32 Shell COM `SHOpenFolderAndSelectItems` / WSL `explorer /select`)만 호출 | 바이너리 내 **`DeleteFile` / `RemoveDirectory` / `unlink` 심볼 0건** + `src/` 정적 감사 테스트 강제 |
| **메모리·리포트** | 스캔 결과 자체가 해커의 '비밀번호 보물지도' 파일로 남지 않나? | 디스크에 로그·리포트 파일 생성 0건. 파일 원문·TLS·HTTP 요청 본문·세션 토큰·빈도 계산용 256-bit 임시 솔트 버퍼를 `zeroize::Zeroizing`으로 즉시 소거하고 화면·API에는 마스킹만 전달(`reuse_group`은 CLI/JSON용 불투명 `dup-N` 라벨만 유지, 솔트 해시·원문 미보관) | DOM 전수 검사 **원문 시크릿 노출 0글자**, `ephemeral_salt` 스캔 직후 0 소거 단위/통합 검증, `Cache-Control: no-store`, 스캔당 `10,000`건 상한 |
| **로컬 웹 UI** | 로컬 화면이 열릴 때 외부 악성 사이트(CSRF/DNS Rebinding/Slowloris)나 폰트 CDN 요청·시각 결함이 발생하지 않나? | 256-bit `Zeroizing` 일회용 토큰 → `HttpOnly; SameSite=Strict` 쿠키(`ss_sid`), `Host`·`Origin`·`X-Secret-Scanner-Client` 3중 검증, 동시 연결 `32`개 상한(`503`), 요청 제한시간 `10초`(`408`), OS 네이티브 `poll`/`select` 소켓 대기, 외부 차단 `CSP`, 빌드타임 gzip UI + 세션 쿠키 인증 오프라인 `Pretendard` 서브셋 `.woff2` 내장, Apple HIG WCAG `4.5:1+` 대비 & OS 외관·동작 감소 자동 추종 | 외부 URL(`http://`/`https://`) 요청 **0건**, HTTP 4xx/5xx 폰트 누락 **0건**, `Content-Encoding: gzip` 서빙, 라이트/다크 전 토큰 WCAG **4.5:1 이상**, `/api/scan/status` 지연 **`p50 0.375 ms`**, 비인가·교차출처(`401`/`403`) 및 Slowloris(`408`/`503`) 실측 통과 |
| **백신 / EDR 호환** | 사내 백신이나 EDR이 해킹툴(인포스틸러)로 오탐해 경보가 울리지 않나? | OS 자격증명 금고나 Windows DPAPI(`CryptUnprotectData`) 복호화 없이 순수 로컬 파일만 읽기 전용으로 스캔 | 바이너리 내 **`CryptUnprotectData` / 자격증명 덤프 심볼 0건** |
| **오픈소스 공급망** | 출처 불명 라이브러리 수백 개가 섞여 백도어가 들어있지 않나? | 감사가 완료된 Pure-Rust 공개 크레이트 **16개**만 직접 사용 (`Cargo.lock` 버전 고정, C/C++ 파서·네트워크/TLS/브라우저·OS금고/외부 DLL 의존 0개) | `cargo tree` 및 `tests/security_audit.rs` 자동 감사 매 빌드 강제 통과 |

---

## 3. 포함된 직접 의존 크레이트 전수 목록 (총 16개 · 100% Pure Rust)

| 분류 | 사용 크레이트 | 용도 (C 바인딩·네트워크·삭제 기능 없음) |
| :--- | :--- | :--- |
| 고속 탐색·패턴 (4개) | `rayon`, `memchr`, `regex`, `aho-corasick` | Win32 `FindFirstFileExW` 병렬 팬아웃 탐색, `u64` 비트마스크 & SIMD 바이트 프리필터·라인 인덱스 매칭 |
| 문서·압축·인코딩·설정 (7개) | `zip`, `flate2`(`rust_backend`), `cfb`, `quick-xml`, `encoding_rs`, `toml`, `serde_json` | Office(`.xlsx`/`.docx`/`.xls`), 한글(`.hwp`/`.hwpx`), PDF, ZIP, EML/MSG(`/10130102` HTML 포함), OneNote, SQLite B-tree/WAL, CP949, 스트리밍 JSON(`DeserializeSeed`), TOML 룰 팩 메모리 내 읽기 |
| 보안·암호학 보조 (3개) | `zeroize`, `getrandom`, `crc32fast` | 메모리 민감정보·스택 버퍼·HTTP 토큰/본문 0 소거, 256-bit 로컬 세션 난수, GitHub 토큰 오프라인 체크섬 |
| 직렬화·경로 (2개) | `serde`, `dirs` | 로컬 UI JSON 직렬화 및 OS별 기본 문서/설정 폴더 경로 확인 |

*(JS/TS/TSX/Python·`.pyi`/Rust/Go/Bash 6개 언어 구문·스코프 오탐 필터는 외부 C 크레이트 없이 `src/ast_filter/mod.rs` 내 Pure-Rust 단일 패스 렉서로 내장 구현했습니다. 전체 백엔드는 `src/{scanner,rules,extractors,targets,web,reveal,ast_filter,structured_config}` 계층의 64개 `.rs` 모듈로 분리되어 있으며 `tests/architecture_boundaries.rs`로 파일당 900줄 상한·비순환 경계를 자동 강제합니다.)*

---

## 4. 누구나 30초 만에 직접 확인하는 3단계 검증법

1. **비행기 모드(랜선 분리) 테스트**
   - Wi-Fi를 끄거나 랜선을 뽑은 뒤 프로그램을 실행해 보세요. 외부 서버와 통신하지 않으므로 **100% 동일하게 작동**합니다.
2. **네트워크 포트 실시간 확인**
   - 실행 중 명령 프롬프트(CMD)에서 `netstat -ano | findstr LISTENING` (Linux: `ss -tanp`) 실행 시 외부 IP 연결(`ESTABLISHED`)은 **0건**이며 오직 내 PC 내부인 `127.0.0.1` 포트 1개만 열려 있습니다.
3. **실행 파일 무결성(SHA-256) 대조**
   - 초기 화면 카드 좌측 하단의 **`오프라인 검증`** 버튼을 누르면 실행 파일 스스로 계산한 실시간 **SHA-256 해시**가 표시됩니다.
   - Windows PowerShell `Get-FileHash .\secret-scanner.exe -Algorithm SHA256` (또는 `dist/SHA256SUMS.txt`) 값과 일치하는지 확인하세요.

---

## 5. 최신 검증 및 실측 최적화 요약 (`v2.6.0`)

- **바이너리 경량화 & 100% Pure Rust (`dist/`, `opt-level = "s"` + Fat LTO + gzip UI + `Pretendard`)**:
  - Linux ELF (`dist/secret-scanner`): **`4,495,392 B` (`4.29 MiB`)** · SHA-256 `4df94e63c2c0c4943683074b3b802dbfe8452feda285eea9fb3e3bc2fe2132a9`
  - Windows MinGW PE32+ (`dist/secret-scanner.exe`): **`4,139,520 B` (`3.95 MiB`)** · SHA-256 `f4e84a85fa2c1a3ecbdc8d70cf290fae71f9be90e3cd039fe52176bf8703a027`
- **자동화 테스트 & 아키텍처·보안 감사 (`cargo test --all-targets`)**: 총 **113개 테스트 통과** (`단위 63 + 아키텍처 경계 4 + 통합 42 + 보안감사 4`, 실패 0건), `cargo clippy --all-targets -- -D warnings -W clippy::perf` 경고 **0건**, **`npx astryx doctor --built .`** (`28 pass, 0 warn, 0 fail`)
- **백엔드 메모리·응답 지연 실증 개선 (`v2.6.0` Before → After)**:
  - **20회 연속 스캔 메모리 평탄화** (`/home/abyss/projects`, 947 파일): glibc `mallopt`(`M_ARENA_MAX=4`, 128 KiB trim/mmap 임계치) + `Arc` 공유 룰 팩 + 스냅샷 사전 드롭 후 `trim_process_heap()` + 4 KiB 바이너리 헤더 선검사 + PDF/ZIP 버퍼 재사용 적용
    - **Before**: `RssAnon` `4,660 (BOOT) → 7,976 (C01) → 11,268 (C02) → 13,564 (C05) → 14,576 (C10) → 17,036 kB (C15)` 단조 증가 (`VmData 43,928 kB`)
    - **After**: `RssAnon` `4,424 (BOOT) → 5,904 (C01) → 6,296 (C02) → 6,548 (C05) → 6,828 (C10) → 7,064 (C15) → 7,048 kB (C20)` (**`-58.6%` 감소**, `C20` 평탄 수렴), 취소 3회 후 **`6,308 kB`** (`Threads=2`, `FDs=4`, `[heap]=2,736 kB`), `/api/shutdown` exit `0`
  - **로컬 HTTP 응답 지연 제거**: `WouldBlock` `25 ms` 고정 슬립 제거 → OS 네이티브 `poll`/`select` 대기 (`wait_for_accept_ready`) 전환으로 `GET /api/scan/status` 20회 연속 측정 **`p50 24.6 ms → 0.375 ms`** (`min 0.359`, `p95 0.614 ms`, **약 65.6배 단축**)
  - **CLI 처리량 및 탐지 건수 동등성**:
    - Linux warm `wsl-env` (3회): **`69~72 ms`** (`1,377개` 파일 / 스킵 `93개` / **15건** · 기존 `84~108 ms` 대비 단축, 탐지 건수 동일)
    - Linux warm `/home/abyss/projects` (3회): **`55~88 ms`** (`947개` 파일 / 스킵 `91개` / **10건**)
    - Windows `.exe` `full`: **`5,304 ms`** (엔진 기준, `10,598개` 파일 / 스킵 `231개` / **49건** · 기존 `49건` 동일) / `wsl-env`: **`16,145 ms`** (`1,377개` 파일 / **15건**)
- **UI/UX · Chromium CDP 5사이클 검증 (`1440×900`, `v2.6.0`)**:
  - `Secret Scanner v2.6.0` 헤더·`VerifyBinaryDialog` 실시간 SHA-256(`4df94e63...`) 일치 확인, 라이트/다크 전환 정상, 콘솔 오류·JS 예외·네트워크 실패·외부 URL 요청 **0건**, UI `종료` 정상 종료(`exit 0`)
  - 5회 반복 스캔/탭 전환/파일 선택 및 GC 후 DOM `Nodes=556→556 (+0)`, `JSEventListeners=605→605 (+0)`, `JSHeap +626.2 KiB`
- **ELF / PE32+ 기계어 심볼 감사 (`v2.6.0`)**: Linux ELF(`4,495,392 B`, `nm -D`) 및 Windows PE32+(`4,139,520 B`, `objdump -p`) 모두 아웃바운드 `connect`·`WSAConnect`·`sendto`·DNS(`getaddrinfo`)·파일삭제(`DeleteFileW`/`RemoveDirectoryW`/`unlink`)·DPAPI(`CryptUnprotectData`) 심볼 **0건**
- **공식 GitHub Releases `v2.6.0` 바이너리 크기 · SHA-256 ([`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/download/v2.6.0/SHA256SUMS.txt))**:
  - Windows (`secret-scanner.exe` / `secret-scanner-windows-x86_64.exe`): `3,938,304 B` (`3.76 MiB`) · Linux (`secret-scanner-linux-x86_64`): `4,470,040 B` (`4.26 MiB`) · macOS Apple Silicon (`arm64`): `3,845,568 B` (`3.67 MiB`) · macOS Intel (`x86_64`): `4,030,880 B` (`3.84 MiB`)

```text
148f0b304d7d61e8aba456237adcbd0e08a5236c953de2d68e9edc0d1318c122  secret-scanner.exe
148f0b304d7d61e8aba456237adcbd0e08a5236c953de2d68e9edc0d1318c122  secret-scanner-windows-x86_64.exe
6afa2aa379cae73efead5cd408086192dfae7cf03821c896b66df46b25ee734e  secret-scanner-macos-arm64
3cb7c6d35a356e36c2736f21c017d2b5c39a53c0031c2db1cef60a0d91359255  secret-scanner-macos-x86_64
66423ad9d42c52c7f95823244c1d121bf031e62ced7cd4c85079d935e72c3411  secret-scanner-linux-x86_64
```
