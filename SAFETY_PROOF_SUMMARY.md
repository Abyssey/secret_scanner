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
| **메모리·리포트** | 스캔 결과 자체가 해커의 '비밀번호 보물지도' 파일로 남지 않나? | 디스크에 로그·리포트 파일 생성 0건. 파일 원문 버퍼는 검사 직후 `zeroize`로 0 덮어쓰기, 화면·API에는 마스킹만 전달 | DOM 전수 검사 **원문 시크릿 노출 0글자**, `Cache-Control: no-store` 적용, 확인서·CSV에도 시크릿 0% 포함 |
| **로컬 웹 UI** | 로컬 화면이 열릴 때 외부 악성 사이트(CSRF/DNS Rebinding)가 훔쳐보지 못하나? | 256-bit 난수 일회용 토큰 → `HttpOnly; SameSite=Strict` 쿠키 교환, `Host`·`Origin`·`X-LSA-Client` 3중 검증, 외부 차단 `CSP` | 외부 URL(`http://`/`https://`) 요청 **0건**, 비인가·교차출처 접근 시 즉시 `401`/`403` 차단 확인 |
| **백신 / EDR 호환** | 사내 백신이나 EDR이 해킹툴(인포스틸러)로 오탐해 경보가 울리지 않나? | OS 자격증명 금고나 Windows DPAPI(`CryptUnprotectData`) 복호화 없이 순수 로컬 파일만 읽기 전용으로 스캔 | 바이너리 내 **`CryptUnprotectData` / 자격증명 덤프 심볼 0건** |
| **오픈소스 공급망** | 출처 불명 라이브러리 수백 개가 섞여 백도어가 들어있지 않나? | 순수 Rust 공개 크레이트 **딱 15개**만 사용 (C/C++ 외부 바이너리 0개, `Cargo.lock` 버전 고정) | `cargo tree` 및 `tests/security_audit.rs` 자동 감사 매 빌드 강제 통과 |

---

## 3. 포함된 전체 외부 라이브러리 전수 목록 (총 15개, 순수 Rust)

| 분류 | 사용 크레이트 | 용도 (네트워크 기능 없음) |
| :--- | :--- | :--- |
| 고속 탐색·정규식 | `ignore`, `rayon`, `regex`, `aho-corasick` | `ripgrep` 기반 병렬 폴더 탐색 및 고속 패턴 매칭 |
| 문서·압축·인코딩 | `zip`, `flate2`(`miniz_oxide`), `cfb`, `quick-xml`, `encoding_rs` | Office(`.xlsx`/`.docx`/`.xls`), 한글(`.hwp`/`.hwpx`), PDF, ZIP, CP949 메모리 내 읽기 |
| 보안·암호학 보조 | `zeroize`, `getrandom`, `crc32fast` | 메모리 민감정보 0 소거, 256-bit 로컬 세션 난수, GitHub 토큰 오프라인 체크섬 |
| 직렬화·경로 | `serde`, `serde_json`, `dirs` | 로컬 UI JSON 직렬화 및 OS별 기본 문서/설정 폴더 경로 확인 |

---

## 4. 누구나 30초 만에 직접 확인하는 3단계 검증법

1. **비행기 모드(랜선 분리) 테스트**
   - Wi-Fi를 끄거나 랜선을 뽑은 뒤 프로그램을 실행해 보세요. 외부 서버와 통신하지 않으므로 **100% 동일하게 작동**합니다.
2. **네트워크 포트 실시간 확인**
   - 실행 중 명령 프롬프트(CMD)에서 `netstat -ano | findstr LISTENING` (Linux: `ss -tanp`) 실행 시 외부 IP 연결(`ESTABLISHED`)은 **0건**이며 오직 내 PC 내부인 `127.0.0.1` 포트 1개만 열려 있습니다.
3. **실행 파일 무결성(SHA-256) 대조**
   - 프로그램 상단 **`오프라인 검증`** 버튼을 누르면 실행 파일 스스로 계산한 실시간 **SHA-256 해시**가 표시됩니다.
   - Windows PowerShell `Get-FileHash .\local-secret-audit.exe -Algorithm SHA256` (또는 `dist/SHA256SUMS.txt`) 값과 일치하는지 확인하세요.

---

## 5. 최신 검증 및 공식 릴리스 바이너리 SHA-256 해시 (`v1.1.1`)

- **자동화 테스트 (`cargo test --all-targets`)**: 총 **43개 테스트 통과** (단위 25 + 통합 14 + 보안감사 4, 실패 0건) + **`npx astryx doctor --built .`** (`28 pass, 0 warn, 0 fail`)
- **정적 린트 (`cargo clippy --all-targets -- -D warnings`)**: 경고 **0건**
- **ELF / PE32+ 기계어 심볼 감사**: GitHub Releases `v1.1.1` 공식 `local-secret-audit.exe` 및 로컬 빌드 바이너리 모두 아웃바운드 `connect`·DNS(`getaddrinfo`)·파일삭제(`DeleteFileW`/`unlink`)·DPAPI(`CryptUnprotectData`) 심볼 **0건**
- **공식 배포 SHA-256 ([GitHub Releases `v1.1.1`](https://github.com/Abyssey/secret_scanner/releases/tag/v1.1.1) · [`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/latest/download/SHA256SUMS.txt))**:

```text
f0f506967daf44c772566b693ab5bc3d05a1d90edc03b6acbab25218591e367a  local-secret-audit.exe
f0f506967daf44c772566b693ab5bc3d05a1d90edc03b6acbab25218591e367a  local-secret-audit-windows-x86_64.exe
259bb540ba597b9f32ce2164a94e0058e3acc088621d14e29d6d7444ea76a081  local-secret-audit-macos-arm64
70a189d04af58ec096c895352709ab49b29945384520e32d8fed1f658363b355  local-secret-audit-macos-x86_64
eb9cfef94fc05ab3f37851c8aaae71076d0b23abd0ec81440d7a5c9127be4ccb  local-secret-audit-linux-x86_64
```

*(참고: WSL2 로컬 `./scripts/build-release.sh` 크로스 컴파일 `dist/` 산출물 해시는 환경 차이로 `local-secret-audit` `ad3489d514293d25d4b2fd27af0656cda259891a66fd8cbe00d07992e6d818ec`, `local-secret-audit.exe` `3c0aab8964710fda87af5b97ce38b6d24fdf42dbd64e619ca5cfe4708fff9d68`입니다.)*
