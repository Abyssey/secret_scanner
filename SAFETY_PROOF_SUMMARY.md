# `local-secret-audit` 보안 안전성 요약 증명서 (임직원·보안팀 배포용)

> **"이 프로그램 실행해도 안전한가요? 비밀번호 찾다가 오히려 외부로 유출되는 건 아닌가요?"**  
> 결론부터 말씀드리면, 본 도구는 **인터넷 전송 기능과 파일 삭제 기능 자체가 기계어(바이너리) 수준에서 제거**되어 있어 **물리적으로 외부 유출이나 오삭제가 불가능**합니다. **랜선을 뽑거나 비행기 모드**에서 실행하셔도 100% 동일하게 동작합니다.

---

## 1. 사내 공지·메신저 공유용 3줄 안심 안내문 (복사해서 바로 사용)

```text
[보안 안내] 배포된 로컬 비밀번호 점검 도구(local-secret-audit)는 외부 인터넷 통신 코드(connect/HTTP/TLS)와 파일 삭제 코드가 컴파일 단계에서 완전히 제거된 '100% 오프라인·읽기 전용' 단일 실행 파일입니다.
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
| **메모리·리포트** | 스캔 결과 자체가 해커의 '비밀번호 보물지도' 파일로 남지 않나? | 디스크에 로그·리포트 파일 생성 0건. 파일 원문·TLS·HTTP 요청 본문·세션 토큰 버퍼를 `zeroize::Zeroizing`으로 즉시 소거하고 화면·API에는 마스킹만 전달(ID/PW 동시 노출 시 `paired_id`만 안전 필터 거쳐 표시) | DOM 전수 검사 **원문 시크릿 노출 0글자**, `Cache-Control: no-store` 적용, 스캔당 `10,000`건 상한 및 `Drop` 즉시 소거 |
| **로컬 웹 UI** | 로컬 화면이 열릴 때 외부 악성 사이트(CSRF/DNS Rebinding/Slowloris)나 폰트 CDN 요청·시각 결함이 발생하지 않나? | 256-bit `Zeroizing` 일회용 토큰 → `HttpOnly; SameSite=Strict` 쿠키, `Host`·`Origin`·`X-LSA-Client` 3중 검증, 동시 연결 `32`개 상한(`503`), 요청 제한시간 `10초`(`408`), 외부 차단 `CSP`, 빌드타임 gzip UI + 세션 쿠키 인증 오프라인 `Pretendard` 서브셋 `.woff2` 내장, Apple HIG WCAG `4.5:1+` 대비 & OS 외관·동작 감소 자동 추종 | 외부 URL(`http://`/`https://`) 요청 **0건**, HTTP 4xx/5xx 폰트 누락 **0건**, `Content-Encoding: gzip` 서빙, 라이트/다크 전 토큰 WCAG **4.5:1 이상**, 비인가·교차출처(`401`/`403`) 및 Slowloris(`408`/`503`) 실측 통과 |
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

*(JS/TS/TSX/Python·`.pyi`/Rust/Go/Bash 6개 언어 구문·스코프 오탐 필터는 외부 C 크레이트 없이 `src/ast_filter.rs` 내 Pure-Rust 단일 패스 렉서로 내장 구현했습니다.)*

---

## 4. 누구나 30초 만에 직접 확인하는 3단계 검증법

1. **비행기 모드(랜선 분리) 테스트**
   - Wi-Fi를 끄거나 랜선을 뽑은 뒤 프로그램을 실행해 보세요. 외부 서버와 통신하지 않으므로 **100% 동일하게 작동**합니다.
2. **네트워크 포트 실시간 확인**
   - 실행 중 명령 프롬프트(CMD)에서 `netstat -ano | findstr LISTENING` (Linux: `ss -tanp`) 실행 시 외부 IP 연결(`ESTABLISHED`)은 **0건**이며 오직 내 PC 내부인 `127.0.0.1` 포트 1개만 열려 있습니다.
3. **실행 파일 무결성(SHA-256) 대조**
   - 초기 화면 하단 **`외부 전송 0% · 파일 자동 삭제 없음 · 메모리 즉시 소거 · 오프라인 검증`** 문구를 누르면 실행 파일 스스로 계산한 실시간 **SHA-256 해시**가 표시됩니다.
   - Windows PowerShell `Get-FileHash .\local-secret-audit.exe -Algorithm SHA256` (또는 `dist/SHA256SUMS.txt`) 값과 일치하는지 확인하세요.

---

## 5. 최신 검증 및 바이너리 요약 (`v2.4.5`)

- **바이너리 경량화 & 100% Pure Rust (`v2.3.0 → v2.4.5`)**:
  - **공식 GitHub Releases (CI)**: Windows `.exe` `12,148,224 B → 3,881,984 B` (`3.70 MiB`, **-68.0%**), Linux `12,792,360 B → 4,378,216 B` (`4.18 MiB`, **-65.8%**), macOS arm64 `12,062,000 B → 3,795,712 B` (`3.62 MiB`, **-68.5%**), macOS x86_64 `12,320,440 B → 3,965,048 B` (`3.78 MiB`, **-67.8%**)
  - **로컬 WSL2 크로스 빌드 (`dist/`)**: Linux ELF `12,787,392 B → 4,403,744 B` (`4.20 MiB`, **-65.6%**), Windows MinGW `.exe` `12,464,128 B → 4,080,640 B` (`3.89 MiB`, **-67.3%**, `opt-level = "s"`, Fat LTO, `regex` Unicode 지원, 빌드타임 gzip UI + `Pretendard` 바이너리 임베딩)
- **자동화 테스트 (`cargo test --all-targets`)**: 총 **99개 테스트 통과** (단위 58 + 통합 37 + 보안감사 4, 실패 0건 — 신버전 `notes.sdk_*.db`·`.db-wal`의 `notes.value` 이중따옴표 JSON 인코딩 해제·`document.content[*].content.text` 줄바꿈 복원·반복 ID 보존·`WITHOUT ROWID`(`0x0A`/`0x02`) B-tree·freelist 삭제 페이지 제외·`.NET` 기본 빈 `deletedAt` 안전 처리·최대 `64 MiB` 읽기, 기존 `plum.sqlite*`, 구형 `StickyNotes.snt`, 실제 `libsqlite3` DB/WAL/오버플로우/freelist 6/6 E2E 검증 포함) + **`npx astryx doctor --built .`** (`28 pass, 0 warn, 0 fail`)
- **정적 린트 (`cargo clippy --all-targets -- -D warnings`)**: 경고 **0건**
- **UI/UX 검증 (`v2.4.3–v2.4.5`)**: Apple HIG 기반 Inset Grouped 위험도별 카드 섹션(라이트 `#f5f5f7` / `#ffffff`, 다크 `#0f0f11` / `#222225`, `notes.sdk_*.db*`·`plum.sqlite*`·`StickyNotes.snt` 통합 `Windows 스티커 메모` 표시) + JSX 순수성 `ZERO_VIOLATIONS` · `impeccable detect []` 확인 완료
- **ELF / PE32+ 기계어 심볼 감사 (`v2.4.5`)**: 로컬 빌드 Linux ELF(`4,403,744 B`, `nm -D`) 및 Windows PE32+(`4,080,640 B`, `objdump -p`) 모두 아웃바운드 `connect`·`WSAConnect`·`sendto`·DNS(`getaddrinfo`)·파일삭제(`DeleteFileW`/`RemoveDirectoryW`/`unlink`)·DPAPI(`CryptUnprotectData`) 심볼 **0건**
- **실측 스캔 검증 (`v2.4.5`)**:
  - **Windows `.exe` `전체 검사` (Native NTFS `C:\`+`D:\`)**: `9,974개` 대상 파일(스킵 `231개`) **`3,940 ms`**(`3.94초`) 완료 — 총 `21개` 파일(`49건`), `Windows 스티커 메모`(`plum.sqlite-wal`) 실제 계정·비밀번호 **5건**(중복 `0건`, 일반 메모·Office `*_Rules.xml`/`OTele` 오탐 `0건`) 정상 검출
  - **Windows `.exe` → WSL UNC (`\\wsl.localhost\Ubuntu\home`)**: **`7,668–8,565 ms`** (`v2.4.1` `37,936 ms` 대비 **4.4–4.9배 가속**, WSL2 Linux 직접 실행 시 **`214 ms`** · 100% 동일 검출)
- **공식 배포 SHA-256 ([GitHub Releases `v2.4.5`](https://github.com/Abyssey/secret_scanner/releases/tag/v2.4.5) · [`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/latest/download/SHA256SUMS.txt), Windows `.exe` `3,881,984` B · Linux `4,378,216` B · macOS arm64 `3,795,712` B · macOS x86_64 `3,965,048` B)**:

```text
85f1e05016128de8549b7e909dd968684dd86b1e50da0e8f4172ecce32e8a4f3  local-secret-audit.exe
85f1e05016128de8549b7e909dd968684dd86b1e50da0e8f4172ecce32e8a4f3  local-secret-audit-windows-x86_64.exe
4e8f690a8b8624643095f23622d5ee4d94591ee13f750bfe41abcc0b5d5c61de  local-secret-audit-macos-arm64
277f7e9e96f90d9004da5f2e9d9002f2ce9246ed229f2d1b43fcee8bb6165bcf  local-secret-audit-macos-x86_64
1b975dc91f6befb0e2794d54eb3d69b736f98f1ed4cc36348e31c60a97ccef73  local-secret-audit-linux-x86_64
```

*(참고: WSL2 로컬 `./scripts/build-release.sh` 크로스 컴파일 `dist/` 산출물 해시는 환경 차이로 `local-secret-audit` `e8ddc6fa3847a1fbc59b27558438492461c7f75c25f40022843a0efad3f6a51d`, `local-secret-audit.exe` `a4574f5b345de4e4223c085c4d0b59cc16355da2e039255dbb60543b3deaa9a8`이며, `v2.4.0` Linux ELF 10회 연속 스캔 `/home/abyss/projects` 스트레스 검증에서는 `VmRSS 9,480 kB → 28,892–30,972 kB`, `VmHWM 30,972 kB`, 열려 있는 FD `4`개 고정을 확인했습니다.)*
