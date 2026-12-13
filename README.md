# secret_scanner (`local-secret-audit`)

긴급 보안 공지(모든 계정 비밀번호·인증키 재발급 및 **암호화된 파일 포함 PC 내 패스워드 기록 파일 삭제**) 대응을 위해 제작한 **초고속 순수 Rust 100% 오프라인·읽기 전용 로컬 비밀번호 및 암호화 파일 점검기**입니다.

- **외부 통신 0% (`connect` / `HTTP` / `DNS` 미포함)**: 인터넷 연결이 끊긴 상태(비행기 모드/랜선 분리)에서도 동일하게 작동합니다.
- **자동 삭제·수정 0%**: 파일 삭제 API 없이 탐색기 위치 열기만 지원하므로 사용자가 직접 확인하고 안전하게 삭제할 수 있습니다.
- 임직원 배포용 1페이지 안전성 증명 요약: [SAFETY_PROOF_SUMMARY.md](SAFETY_PROOF_SUMMARY.md) · 보안팀 심층 감사 가이드: [SECURITY.md](SECURITY.md)

---

## 1. 바로 다운로드 (설치 불필요 단일 실행 파일)

별도 설치 프로그램이나 런타임(Python/Node) 없이 아래 파일 **1개만 내려받아 바로 실행**하면 됩니다.

| 운영체제 | 다운로드 파일 | 용도 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64-bit)** | [**`local-secret-audit.exe` 바로 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit.exe) | 일반 임직원 PC · 더블클릭 즉시 실행 |
| **macOS (Apple Silicon M1–M4)** | [**`local-secret-audit-macos-arm64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-macos-arm64) | 맥북 M 시리즈 터미널 실행 |
| **macOS (Intel)** | [**`local-secret-audit-macos-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-macos-x86_64) | 구형 Intel Mac 터미널 실행 |
| **Linux / WSL2 (x86_64)** | [**`local-secret-audit-linux-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit-linux-x86_64) | Linux · WSL2 CLI/웹 UI 점검 |
| **릴리스 전체 / 무결성 해시** | [GitHub Releases 최신 버전](https://github.com/Abyssey/secret_scanner/releases/latest) · [`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/latest/download/SHA256SUMS.txt) | 전체 배포 아티팩트 및 SHA-256 검증 |

---

## 2. 임직원 실행 및 조치 가이드 (3분 완료)

### Windows 사용자

1. 위 표에서 [**`local-secret-audit.exe`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit.exe) 를 다운로드한 뒤 **더블클릭**하여 실행합니다.
2. 최초 실행 시 `Windows의 PC 보호(SmartScreen)` 파란 안내 창이 나타나면 **`추가 정보`** 를 누른 뒤 **`실행`** 을 클릭합니다. *(기업 코드 서명 인증서가 미적용된 독립 실행 파일에서 표시되는 기본 안내이며, 걱정된다면 랜선을 뽑거나 Wi-Fi를 끈 상태에서도 그대로 실행됩니다.)*
3. 기본 웹 브라우저에 점검 화면(`http://127.0.0.1`)이 자동으로 열리면 **`전체 검사`**(기본 선택)를 유지한 채 **`전체 검사 시작`** 을 클릭합니다. *(필요 시 **추가 옵션**에서 사내 포털명/본인 ID 키워드를 추가하거나 테스트 코드 포함 여부를 조절할 수 있습니다.)*
4. 검사 완료 후 상단에 우선 정렬된 **`문서 · 메모 · 암호화 파일`** 목록부터 행을 클릭해 마스킹된 위치/사유(`AKIA****2345`)를 확인합니다.
   - 비밀번호 메모 파일(`.txt`, `.xlsx`, `.docx`, `.hwp`, `.pdf`, 암호화 `.zip`/`.7z` 등)은 **`폴더 열기`** 버튼으로 탐색기에서 바로 선택·삭제하고 비밀번호를 변경하세요.
   - 앱 설정 파일(`.env`, CLI 설정 등)은 내부 비밀값 삭제 및 키 재발급 후 우측 체크(`✓`)로 조치 완료 표시를 남길 수 있습니다.
5. 조치가 끝나면 브라우저 우측 상단 **`종료`** 버튼을 눌러 메모리 내 점검 데이터를 즉시 소거하고 종료합니다.

### macOS / Linux / WSL2 사용자

```bash
# macOS (Apple Silicon 예시) — 다운로드 폴더 기준
chmod +x ~/Downloads/local-secret-audit-macos-arm64
xattr -d com.apple.quarantine ~/Downloads/local-secret-audit-macos-arm64 2>/dev/null || true
~/Downloads/local-secret-audit-macos-arm64

# Linux / WSL2 (WSL2에서 실행 시 Windows C:\Users\*\Desktop·문서·다운로드까지 동시 전수 점검)
chmod +x ./local-secret-audit-linux-x86_64
./local-secret-audit-linux-x86_64
```

### 30초 오프라인 안전성 직접 검증

- 실행 전 Wi-Fi를 끄거나 랜선을 뽑아도 **100% 동일하게 동작**하며, 실행 중 브라우저 우측 상단 **`오프라인 검증`** 버튼을 누르면 실행 파일 스스로 계산한 실시간 **SHA-256 해시**와 아웃바운드 통신·파일 삭제 API 심볼 **0건** 증명 요약을 바로 대조할 수 있습니다.
- PowerShell 해시 대조: `Get-FileHash .\local-secret-audit.exe -Algorithm SHA256`

---

## 3. 주요 탐지 범위 및 오탐 방지 설계

- **사용자 무심코 저장 문서·메모 최우선 탐색**: 바탕화면(`Desktop`), `Documents`, `Downloads`, Windows 11 메모장 미저장 임시 탭(`TabState/*.bin`), Notepad++ 백업, `.txt`/`.md`/`.csv`/`.tsv`(UTF-8·UTF-16·**한국 Windows CP949/EUC-KR** 자동 해독), Office(`.xlsx`/`.docx`/`.pptx`/구형 BIFF8 `.xls`/`.doc`/`.ppt`), 한글(`.hwp`/`.hwpx`), PDF(kerning 배열·수평 테이블 포함), 무압축해제 `.zip` 내부 아카이브(`zip` 안 `.hwp`/`.xls`/암호화 문서 포함)를 메모리 내에서만 검사합니다.
- **5단계 무단서 메모 탐지 (`새 텍스트 문서.txt`, `memo.txt`)**:
  1. 사내 서비스·IP·이메일·계정·`ID:`·URL 인접 비밀번호 탐지 (`PASS:KorP@ss...`, `root/Tricky#...`, `비밀번호(초기): ...`)
  2. 구분자 쌍(`hong.gildong / Pass2026!`, `user,Pass2026!`, 다열 Excel 시트) 탐지
  3. 소형 메모·문서 내 단독 비밀번호 행 탐지
  4. 사용자 지정 키워드(`--keyword` / UI 옵션) 주변 비밀번호 탐지
  5. 순수 한글/숫자 등 약한 단서의 소형 메모를 본문 미노출 메타 신호만으로 수동 확인 목록 분리
- **환경변수·설정·자격증명 파일 정밀 탐지**:
  - `.env`, `.env.*`, `.env_*`, `.env-*`, `*.env`, `.envrc` 내 접두어 변수(`POSTGRES_PASSWORD`, `JWT_SECRET`, `ENCRYPTION_KEY`, `ACCESS_TOKEN` 등), JSON 따옴표/camelCase 키(`"password": ...`, `"clientSecret": ...`, 8KB 초과 단일행 JSON 포함) 및 한 줄 다중 시크릿(인접 시크릿까지 context window 마스킹)
  - 2026년 주요 개발·클라우드·AI/CLI 설정(`.aws`, `.ssh`, `.kube`, `.docker`, `.npmrc` `_authToken`, `gh/hosts.yml`, `rclone.conf`, `mcp.json`, WireGuard `PrivateKey`, Claude OAuth `sk-ant-oat01-` / `.claude/.credentials.json`, `.codex/auth.json`, Google OAuth `GOCSPX-`, Notion `ntn_`/`secret_`, Linear `lin_api_`, Groq/Perplexity/xAI, `redis://:pw@host`, Xshell/WinSCP/FileZilla/DBeaver/Postman)
- **암호화된 파일 식별**: 비밀번호가 설정된 `.xlsx`/`.docx`/`.pptx`/`.xls`/`.doc`, `.hwp`/`.hwpx`, `.pdf`, `.zip`, `.7z`(대용량 푸터 탐색 포함), `.rar`, KeePass `.kdbx`, PGP/GPG(`.gpg` 공개키 링 제외), `.age`
- **4중 오탐 차단 및 초고속 I/O 최적화**:
  - 확장자 사전 필터링으로 이미지·미디어·컴파일 바이너리·락파일(`.png`, `.exe`, `.dll`, `node_modules`, `target`, `workspaceStorage` 등)은 `open()`/`stat` 시스템콜 전 단계에서 즉시 스킵하며, `WalkParallel` + `AhoCorasick` 다중 버킷 비트마스크로 고속 탐색합니다.
  - Yelp `detect-secrets` · Gitleaks · TruffleHog 벤치마킹 필터 + Firebase 공개 Web API Key, `Dockerfile`, 테스트 소스(`tests/`·`test_*.py` — 옵션으로 포함 가능), 로컬 더미 DB URI 등을 자동 배제합니다.

---

## 4. 개발자·보안담당자 CLI 및 재현 빌드

```bash
# 헤드리스 CLI 전체 검사 / WSL·개발 설정 검사 (+ 사내 키워드)
./dist/local-secret-audit --cli --preset full --keyword "사내포털,그룹웨어"
./dist/local-secret-audit --cli --preset wsl-env

# 개발 테스트 코드(tests/, test_*.py 등)까지 포함해 점검
./dist/local-secret-audit --cli --preset full --include-tests

# 특정 폴더 점검 + 마스킹된 JSON 출력
./dist/local-secret-audit --cli --path /path/to/check --json

# Astryx UI 빌드·검증 + 단위/통합/보안감사 테스트 + Clippy + Linux/Windows 릴리스 빌드 + 심볼 감사
./scripts/build-release.sh
```
