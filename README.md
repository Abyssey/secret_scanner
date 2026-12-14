# secret_scanner (`local-secret-audit`)

PC에 남아 있는 비밀번호 메모, `.env` 설정, 암호화 파일을 빠르게 찾아내는 오프라인·읽기 전용 점검 도구입니다. 긴급 보안 공지(계정 비밀번호·인증키 재발급 및 패스워드 파일 삭제) 대응용으로 Rust로 만들었습니다.

- **외부 통신 0% (`connect` / `HTTP` / `DNS` 미포함)**: 비행기 모드나 랜선을 뽑은 상태에서도 똑같이 작동합니다.
- **자동 삭제·수정 0%**: 파일을 수정하거나 지우는 API를 넣지 않았습니다. 점검 뒤 파일이나 폴더를 열어 직접 확인하고 삭제하면 됩니다.
- 임직원 공유용 1페이지 안전성 요약: [SAFETY_PROOF_SUMMARY.md](SAFETY_PROOF_SUMMARY.md) · 보안팀 감사 가이드: [SECURITY.md](SECURITY.md)

---

## 1. 다운로드 (설치 없이 바로 실행)

별도 설치 프로그램이나 런타임(Python/Node) 없이 아래 파일 **1개만 받아 바로 실행**하면 됩니다.

| 운영체제 | 다운로드 파일 | 용도 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64-bit)** | [**`local-secret-audit.exe` 바로 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit.exe) | 일반 PC · 더블클릭 실행 |
| **macOS (Apple Silicon M1–M4)** | [**`local-secret-audit-macos-arm64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-macos-arm64) | 맥북 M 시리즈 터미널 실행 |
| **macOS (Intel)** | [**`local-secret-audit-macos-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-macos-x86_64) | 구형 Intel Mac 터미널 실행 |
| **Linux / WSL2 (x86_64)** | [**`local-secret-audit-linux-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-linux-x86_64) | Linux · WSL2 CLI/웹 UI 점검 |
| **릴리스 전체 / 무결성 해시** | [GitHub Releases 최신 버전](https://github.com/Abyssey/secret_scanner/releases/latest) · [`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/latest/download/SHA256SUMS.txt) | 전체 배포 파일 및 SHA-256 검증 |

---

## 2. 실행 및 조치 방법

### Windows 사용자

1. 위 표에서 [**`local-secret-audit.exe`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit.exe)를 내려받아 **더블클릭**합니다.
2. 처음 실행할 때 `Windows의 PC 보호(SmartScreen)` 파란 경고 창이 뜨면 **`추가 정보`** → **`실행`**을 누릅니다. *(코드 서명이 없는 단독 실행 파일에 뜨는 기본 안내입니다. 걱정되면 랜선을 뽑거나 Wi-Fi를 끈 상태로 실행해도 됩니다.)*
3. 브라우저에 점검 화면(`http://127.0.0.1`, 오프라인 인라인 내장 **Pretendard** · **Apple HIG 기반 모노크롬 화이트/차콜 UI · OS `prefers-color-scheme` 및 동작 감소 자동 추적**)이 열리면 기본 선택인 **`전체 검사`** 그대로 **`전체 검사 시작`**(`Enter`)을 누릅니다. Windows에서는 연결된 `C:\`, `D:\`, `E:\` 등 로컬 고정 디스크를 모두 탐색하며, **`WSL 환경 검사`**를 선택하면 `wsl.exe -l -q`로 설치된 배포판을 찾아 `\\wsl.localhost\<배포판>\home`(`\\wsl$\...` 폴백, 긴 경로 `\\?\UNC\` 포함)의 `.env`·SSH·클라우드·AI 설정을 직접 스캔합니다(WSL 미설치 시 안내 배너 표시, 실행 중 `Esc` 중지 가능). *(필요하면 **추가 옵션**에서 사내 포털명이나 본인 ID를 넣거나, **`추측성 메모 패턴까지 넓게 찾기 (오탐 포함)`**(CLI: `--wide-memo`)과 테스트 코드 포함 여부를 켤 수 있습니다.)*
4. 검사가 끝나면 균일한 2행 좌측 목록(`↑`/`↓` 이동, `/`/`⌘K` 검색, `Esc` 초기화)과 우측 상세 패널(`최대폭 780px`·`파일 열기`/`폴더 열기` 2버튼·`경로 복사` 즉시 확인 피드백)로 결과가 나뉩니다. **`전체`**, **`문서 · 메모`**, **`환경 · 설정`**, **`암호화 파일`** 탭을 차례로 확인하며, **`암호화 파일`** 선택 시 상세 패널 단일 경고 배너로 오프라인 크래킹 표적 위험과 교체 후 삭제 기준을 안내합니다(파일 삭제 후 창 복귀 시 자동 정리).
5. 정리가 끝나면 오른쪽 위 루비 **`종료`** 버튼을 눌러 메모리에 남은 점검 데이터를 지우고 끝냅니다. (우측 상단에는 테마 전환과 `종료` 버튼만 배치했습니다.)

### macOS / Linux / WSL2 사용자

```bash
# macOS (Apple Silicon 예시) — 다운로드 폴더 기준
chmod +x ~/Downloads/local-secret-audit-macos-arm64
xattr -d com.apple.quarantine ~/Downloads/local-secret-audit-macos-arm64 2>/dev/null || true
~/Downloads/local-secret-audit-macos-arm64

# Linux / WSL2 (WSL2에서 실행 시 마운트된 Windows 드라이브(/mnt/c, /mnt/d 등) + 리눅스 홈 동시 점검)
chmod +x ./local-secret-audit-linux-x86_64
./local-secret-audit-linux-x86_64
```

### 오프라인 동작 직접 확인

- **실행 파일 무결성(SHA-256) 및 안전성 확인**: 초기 화면 하단 **`외부 전송 0% · 파일 자동 삭제 없음 · 메모리 즉시 소거 · 오프라인 검증`** 문구를 누르면 macOS "정보 가져오기" 스타일 표(`MetadataList`)와 바이너리 자체가 계산한 64자리 실시간 **SHA-256 해시**를 바로 대조할 수 있습니다.
- PowerShell 해시 대조: `Get-FileHash .\local-secret-audit.exe -Algorithm SHA256`

---

## 3. 검사 범위와 오탐 줄이기

- **로컬 드라이브와 문서·메모·메일·휴지통**: Windows에서는 Win32 `FindFirstFileExW` 병렬 디렉터리 탐색과 스레드 풀 팬아웃으로 연결된 로컬 고정 드라이브(`C:\`, `D:\`, `E:\` 등), Windows 11 메모장 임시 탭(`TabState/*.bin`), Windows 스티커 메모(`plum.sqlite`·`-wal`), OneNote(`.one`), IDE 미저장 백업(VS Code·Cursor·Windsurf·JetBrains), 이메일(`.eml`·`.msg`), Windows 휴지통(`$Recycle.Bin`의 `$R` 본문 + `$I` 원래 위치 해석), Notepad++ 백업을 탐색합니다(WSL 리눅스 바이너리는 리눅스 홈과 `/mnt/c`, `/mnt/d`를 함께 스캔하며 OS 시스템 폴더·클라우드 미동기화 자리표시자·브라우저 캐시는 건너뜁니다). `.txt`/`.md`/`.csv`/`.tsv`(UTF-8·UTF-16·한국 Windows CP949/EUC-KR 자동 해독), Office(`.xlsx`/`.docx`/`.pptx`/구형 BIFF8 `.xls`/`.doc`/`.ppt`), 한글(`.hwp`/`.hwpx`), PDF(비텍스트 이미지·폰트 스트림 건너뛰기 및 kerning·테이블 지원), 스트리밍 seek 기반 `.zip` 내부 파일까지 디스크에 쓰지 않고 메모리에서만 읽습니다.
- **기본 탐지와 넓은 메모 탐지 (`--wide-memo`)**:
  - **기본 모드**: 명시적 비밀번호·토큰·API 키, 같은 줄이나 인접 줄의 `ID`·`PW` 쌍(`id : ...` + `pw : ...` 및 `비번 : ...` 같은 짧은 비밀번호 포함), `ID/PW` 표 헤더, `.env`·자격증명·암호화 파일을 찾습니다. **비밀번호와 아이디(ID)가 함께 노출된 항목**은 **`6단계 우선순위`** 최상위(`Critical` · `ID/PW 동시 노출` · `노출 ID: ...` 배지 및 적색 경고 배너)로 끌어올려 먼저 조치할 수 있게 보여주며, ID 위치에 API 토큰·키가 잘못 들어간 경우에는 자동으로 마스킹합니다. 100% Pure Rust 6개 언어(JS/TS/Python·`.pyi`/Rust/Go/Bash) 단일 패스 구문·스코프 필터(`O(log N)` 이진 탐색)로 소스 코드 주석·타입 정의·변수 참조·테스트 함수 스코프를 걸러내고, 결정적 문맥·식별자 필터(`context_filter`)와 함수 호출 경계 가드로 자연어 식별자나 코드 표현식(`function(){`, `fb.control('')` 등) 오탐을 줄입니다. XML(`.config`)·JSON(스트리밍 `DeserializeSeed`)·TOML·YAML·INI 설정의 구조화 노드를 따라가며 `.NET PublicKeyToken` 같은 오탐은 자동 제외합니다.
  - **넓은 메모 탐색 (`추가 옵션` 체크 또는 `--wide-memo`)**: 파일명이나 키워드 단서 없이 `hong.gildong / Pass2026!`처럼 적어 둔 메모나 단독 비밀번호 행까지 모두 훑어야 할 때 켭니다(5단계 휴리스틱 + 수동 확인 신호).
- **환경변수·설정·자격증명·선언적 룰 팩**:
  - `.env`, `.env.*`, `.env_*`, `.env-*`, `*.env`, `.envrc`의 접두어 변수(`POSTGRES_PASSWORD`, `JWT_SECRET`, `ENCRYPTION_KEY`, `ACCESS_TOKEN` 등), JSON 따옴표/camelCase 키(`"password": ...`, `"clientSecret": ...`, 8KB 초과 단일행 JSON 포함), 한 줄에 여러 시크릿이 들어간 경우(인접 시크릿까지 함께 마스킹)를 검사합니다.
  - 주요 개발·클라우드·AI/CLI 설정(`.aws`, `.ssh`, `.kube`, `.docker`, `.npmrc` `_authToken`, `gh/hosts.yml`, `rclone.conf`, `mcp.json`, WireGuard `PrivateKey`, Google OAuth `GOCSPX-`, Notion `ntn_`/`secret_`, Linear `lin_api_`, Doppler/PlanetScale/Pulumi/Grafana/Vercel/Postman, Groq/Perplexity/xAI, `redis://:pw@host`, Xshell/WinSCP/FileZilla/DBeaver)을 포함하며, `--rules <custom.toml>`로 `keywords = []` 룰과 기본 룰 오버라이드를 포함한 커스텀 TOML 룰 팩을 적용할 수 있습니다.
  - **AI CLI 로그인 세션 통합 분류**: Claude Code(`.claude/.credentials.json` OAuth `sk-ant-oat01-`/`sk-ant-ort01-`, `.claude/credentials.json`, `.claude.json`, `.claude/settings.json`), Codex(`.codex/auth.json`), Gemini CLI(`.gemini/oauth_creds.json`)를 단일 `secret.ai_cli_session_token`(`High` · **`환경 · 설정`** 탭)으로 모아 표시하고 로그아웃·토큰 갱신 안내를 제공합니다. 동시에 AI CLI 디렉터리 내 비인증 하위 폴더(세션 로그·브라우저 프로필·확장 캐시)는 건너뛰어 속도를 유지합니다.
- **암호화 파일**: 비밀번호가 걸린 `.xlsx`/`.docx`/`.pptx`/`.xls`/`.doc`, `.hwp`/`.hwpx`, `.pdf`, `.zip`, `.7z`(대용량 푸터 탐색 포함), `.rar`, KeePass `.kdbx`, PGP/GPG(`.gpg` 공개키 링 제외), `.age`를 식별하며, `암호화 파일` 탭과 상세 인스펙터에서 오프라인 크래킹 위험 및 교체 후 삭제 안내를 제공합니다.
- **속도와 오탐 제어 (`v2.4.2`)**:
  - Pure-Rust 경량 아키텍처(빌드타임 gzip UI + `Pretendard` 오프라인 내장 + `opt-level = "s"` Fat LTO + `regex` Unicode 클래스 지원)로 단일 실행 파일 크기를 공식 릴리즈 기준 Windows `.exe` `3.81 MB`(`3,808,768 B`, `v2.3.0` 대비 `-68.6%`) · Linux `4.29 MB`(`4,294,920 B`, `-66.4%`) · macOS arm64 `3.75 MB`(`3,746,000 B`, `-68.9%`) · macOS x86_64 `3.90 MB`(`3,895,176 B`, `-68.4%`) 수준으로 유지합니다.
  - 64-bit 규칙별 프리필터 비트마스크 + SIMD 바이트 `AhoCorasick` 행 단위 스킵, `Zeroizing` 재사용 버퍼, 스트리밍 JSON/YAML/XML 추출기, 6개 언어 Pure-Rust 렉서 기반 테스트 AST 필터, Windows UNC(`\\wsl.localhost\...`) 전용 32스레드·`chunk_size=4` 비동기 I/O 풀 + 홈 레벨 원격 IDE 서버(`bin`/`extensions`/`data`)·`.agents/skills`·`.svg` 사전 제외로 디코딩 전후의 병목을 제거합니다(`keywords = []` 커스텀 룰은 자동 우회).
  - 실측 기준 Windows Native NTFS `C:\`+`D:\` 전수 스캔 **`1,610 ms`**(`v2.4.1` `2,778 ms` 대비 1.7배↑ · `v2.3.0` `8,529–10,132 ms` 대비 **5.3–6.3배↑**), Windows `.exe` → WSL UNC(`\\wsl.localhost\Ubuntu\home`) 스캔 **`7.7–8.6초`**(`v2.4.1` `37.9초` 대비 **4.4–4.9배↑**, WSL Linux 직접 실행 시 **`214 ms`** · 100% 동일 검출)를 달성했습니다.
  - 게임명·벤더명 하드코딩 없이 범용 보안 원칙만으로 오탐·노이즈를 제어합니다: 제로카피 오프라인 RFC 7519 JWT 판별(24시간 이상 만료 `exp` · `alg:none` · `userinfo+jwt` 및 무클레임 JWS 데이터 블롭 제외, 단기 세션 JWT는 진단 로그에서만 제외하고 장기/무기한 JWT는 `.log`에서도 유지), CWE-532 진단 로그 정밀도(API 키·개인키·DB URI·비밀번호·camelCase `*Secret`·장기 토큰은 `.log`에서도 100% 유지하고 로컬 IPC `--remoting-auth-token` / 단기 24B 이하 세션 논스만 제외), RFC 3986 자격증명 없는 URI(`scheme://...`) 제외, `hashedPassword`·템플릿 `#` 주석 식별자 제외, Firebase 공개 Web API Key·`Dockerfile`·락파일·테스트 소스·한글 자리표시자·비인증 `*_pass` 키 제외를 적용합니다.

---

## 4. CLI 사용법 및 재현 빌드

```bash
# 헤드리스 CLI 전체 검사 / WSL·개발 설정 검사 (+ 사내 키워드)
./dist/local-secret-audit --cli --preset full --keyword "사내포털,그룹웨어"
./dist/local-secret-audit --cli --preset wsl-env

# 추측성 메모(`문자열 / 문자열` 등) + 개발 테스트 코드까지 포함해 점검
./dist/local-secret-audit --cli --preset full --wide-memo --include-tests

# 특정 폴더 점검 + 사내 TOML 룰 팩 적용 + 마스킹된 JSON 출력
./dist/local-secret-audit --cli --path /path/to/check --rules ./corp_rules.toml --json

# Astryx UI 빌드·검증 + 단위/통합/보안감사 테스트 + Clippy + Linux/Windows 릴리스 빌드 + 심볼 감사
./scripts/build-release.sh
```
