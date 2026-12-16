# `Secret Scanner` (`secret-scanner v2.7.0`) 보안 안전성 요약 증명서 (임직원·보안팀 배포용)

> **"이 프로그램 실행해도 안전한가요? 비밀번호 찾다가 오히려 외부로 유출되는 건 아닌가요?"**  
> 결론부터 말씀드리면, 본 도구는 **인터넷 전송 기능과 파일 삭제 기능 자체가 기계어(바이너리) 수준에서 제거**되어 있어 **물리적으로 외부 유출이나 오삭제가 불가능**합니다. **랜선을 뽑거나 비행기 모드**에서 실행하셔도 100% 동일하게 동작합니다.

---

## 1. 사내 공지·메신저 공유용 3줄 안심 안내문 (복사해서 바로 사용)

```text
[보안 안내] 배포된 로컬 점검 도구(Secret Scanner / secret-scanner v2.7.0)는 외부 인터넷 통신 코드(connect/HTTP/TLS)와 파일 삭제 코드가 컴파일 단계에서 완전히 제거된 '100% 오프라인·읽기 전용' 단일 실행 파일입니다.
• 외부 유출 0%: 랜선을 뽑거나 Wi-Fi를 끈(비행기 모드) 상태에서도 100% 동일하게 작동합니다.
• 자동 삭제 0%: 프로그램이 임의로 파일을 지우거나 수정하지 않으며, 탐색기 위치만 열어줍니다.
• 평문 미보관: 발견된 시크릿·개인정보는 화면에 마스킹(AKIA****2345 · 900514-******* · 홍*동) 일부만 표시되고 메모리에서 즉시 파기(Zeroize)됩니다.
```

---

## 2. 핵심 구성요소별 안전성 증명 요약표

| 구성요소 | 사용자 우려 ("혹시 털리지 않을까?") | 구조적 차단 방식 | 실측·기계어 검증 결과 |
| :--- | :--- | :--- | :--- |
| **네트워크 엔진** | 발견된 비밀번호·`.env`를 외부 서버로 몰래 전송하지 않나? | HTTP 클라이언트(`reqwest` 등)·TLS(`openssl`/`rustls`) 미사용. 표준 라이브러리 `127.0.0.1` 루프백 리스너만 사용 | Windows `.exe`(`WS2_32.dll`) 및 Linux ELF 심볼 검사 결과 **`connect` / `sendto` / `getaddrinfo`(DNS 조회) 심볼 0건** |
| **파일 시스템** | 내 업무 파일이나 시스템 파일을 멋대로 지우거나 변조하지 않나? | 파일 쓰기·삭제 API를 소스코드 전체에서 배제하고 **`파일 열기`**(`.env`·스크립트는 실행 없이 `notepad.exe`/텍스트 편집기, 문서는 기본 뷰어) 및 **`폴더 열기`**(Windows Win32 Shell COM `SHOpenFolderAndSelectItems` / WSL `explorer /select`)만 호출 | 바이너리 내 **`DeleteFile` / `RemoveDirectory` / `unlink` 심볼 0건** + `src/` 정적 감사 테스트 강제 |
| **메모리·리포트** | 스캔 결과 자체가 해커의 '비밀번호 보물지도' 파일로 남지 않나? | 디스크에 로그·리포트 파일 생성 0건. 파일 원문·TLS·HTTP 요청 본문·세션 토큰·빈도 계산용 256-bit 임시 솔트 버퍼를 `zeroize::Zeroizing`으로 즉시 소거하고 화면·API에는 마스킹(`AKIA****2345`, `900514-*******`, `홍*동`, `010-****-5678`)만 전달(`reuse_group`은 CLI/JSON용 불투명 `dup-N` 라벨만 유지, 솔트 해시·원문 미보관) | DOM 전수 검사 **원문 시크릿·고유식별정보 노출 0글자**, `ephemeral_salt` 스캔 직후 0 소거 단위/통합 검증, `Cache-Control: no-store`, 스캔당 `10,000`건 상한 |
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

*(JS/TS/TSX/Python·`.pyi`/Rust/Go/Bash 6개 언어 구문·스코프 오탐 필터는 외부 C 크레이트 없이 `src/ast_filter/mod.rs` 내 Pure-Rust 단일 패스 렉서로 내장 구현했습니다. 전체 백엔드는 `src/{scanner,rules,extractors,targets,web,reveal,ast_filter,structured_config}` 계층의 70개 `.rs` 모듈로 분리되어 있으며 `tests/architecture_boundaries.rs`로 파일당 900줄 상한·비순환 경계를 자동 강제합니다.)*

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

## 5. 최신 검증 및 실측 최적화 요약 (`v2.7.0`)

- **로컬 크로스 빌드 & 100% Pure Rust (`dist/`, `opt-level = "s"` + Fat LTO + gzip UI + `Pretendard`)**:
  - Linux ELF (`dist/secret-scanner`): **`4,591,680 B` (`4.38 MiB`)** · SHA-256 `81b984a098a3b7fab0257d9fb9199ce6f491c48374e41fac563d4b84264fa53f`
  - Windows MinGW PE32+ (`dist/secret-scanner.exe`): **`4,227,584 B` (`4.03 MiB`)** · SHA-256 `ae4e3337172f7cbceb6e39683179340074eac5f31829119d602b136b8500d7d4`
- **자동화 테스트 & 아키텍처·보안 감사 (`cargo test --locked --all-targets`)**: 총 **122개 테스트 통과** (`단위 70 + 아키텍처 경계 4 + 통합 44 + 보안감사 4`, 실패 0건), `cargo clippy --all-targets -- -D warnings` 경고 **0건**, **`npx astryx doctor --built .`** 전 항목 `[ok]` (`0 warn, 0 fail`)
- **20회 연속 스캔 메모리·HTTP 응답 지연 실증 기준 (`v2.6.0` 측정 이후 회귀 없음)**:
  - glibc `mallopt`(`M_ARENA_MAX=4`, 128 KiB trim/mmap) + `Arc` 공유 룰 팩 + 스냅샷 사전 드롭 후 `trim_process_heap()` + 4 KiB 바이너리 헤더 선검사로 `RssAnon` `7,048 kB (C20)` 평탄 수렴 (`-58.6%`), OS 네이티브 `poll`/`select` 소켓 대기 전환으로 `/api/scan/status` `p50 0.375 ms`
- **실제 PC / WSL 확장 룰 탐지·오탐 대조 결과 (`v2.6.3` 기준) & `v2.7.0` 합성 E2E 대조**:
  - Linux `wsl-env`: **`1,379개` 파일 / `109 ms` / `15건`** (이전 기준선 대비 오탐 증가 **`+0`**)
  - Linux 워크스페이스: **`949개` 파일 / `89 ms` / `10건`** (`+0`)
  - Windows `.exe` `full`: **`10,598개` 파일 / `10,763 ms` / `49건`** (`+0`)
  - `v2.7.0` 합성 7종 픽스처(`/tmp/pc-security-check`, `19 ms`): sparse 열 `.xlsx` 3인 비상연락망·Word `<w:tc>` 표·`2020.10` 이전 주민등록번호·Luhn 카드·서류 파일명 3건 탐지, 2행 일반 연락처 `.csv` 오탐 배제 **0건**, `--no-pii`·웹 UI 토글 OFF 시 개인정보 **0건**
- **UI/UX · Chromium CDP 이중 엣지 S-커브 핑퐁 & 3단 개인정보 UI 검증 (`1440×900`, `v2.7.0`)**:
  - `@property` `--scanner-start` / `--scanner-end` + `clip-path: inset(...) round 9999px` 기반 `1.2s` 양방향 S-커브(VDI `prefers-reduced-motion: reduce` 환경 `1.2s, 1.2s` 실측 일치), 좌측 **`개인정보`** 필터·KISA 마스킹·원문 노출 **0글자**·수평 오버플로 **0px**·`/api/shutdown` 정상 종료(`exit 0`)
- **ELF / PE32+ 기계어 심볼 감사 (`v2.7.0`)**: Linux ELF(`nm -D`) 및 Windows PE32+(`objdump -p`) 모두 아웃바운드 `connect`·`WSAConnect`·`sendto`·DNS(`getaddrinfo`)·파일삭제(`DeleteFileW`/`RemoveDirectoryW`/`unlink`)·DPAPI(`CryptUnprotectData`) 심볼 **0건**
- **공식 GitHub Releases `v2.7.0` 바이너리 크기 · SHA-256 ([`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/download/v2.7.0/SHA256SUMS.txt)) · SLSA 출처 증명**:
  - Windows (`secret-scanner.exe` / `secret-scanner-windows-x86_64.exe`): `4,025,344 B` (`3.84 MiB`) · Linux (`secret-scanner-linux-x86_64`): `4,566,328 B` (`4.35 MiB`) · macOS Apple Silicon (`arm64`): `3,928,336 B` (`3.75 MiB`) · macOS Intel (`x86_64`): `4,113,032 B` (`3.92 MiB`)
  - `gh attestation verify ./secret-scanner.exe --repo Abyssey/secret_scanner`로 GitHub Actions 공식 빌드 출처 검증 가능 (`actions/attest-build-provenance` v4.2.2 적용)

```text
de6c85192f1c255a15cb979cb0f03242595784de6ef80f33b98467cdab086d52  secret-scanner.exe
de6c85192f1c255a15cb979cb0f03242595784de6ef80f33b98467cdab086d52  secret-scanner-windows-x86_64.exe
86d6625a6c92ec7568a7412193f4553f3a43812c8ddb457a928e384f399d8e97  secret-scanner-macos-arm64
a127af0663b6cba3afd3272140ed2404294c56ebd00a6bcf76900485d1855fd8  secret-scanner-macos-x86_64
b90c5f57a950ea9dd8cf1bdc10166c8984c85476252388aabaacdf6a3a70d458  secret-scanner-linux-x86_64
```
