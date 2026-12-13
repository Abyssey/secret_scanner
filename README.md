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
3. 브라우저에 점검 화면(`http://127.0.0.1`)이 열리면 기본 선택인 **`전체 검사`** 그대로 **`전체 검사 시작`**을 누릅니다. Windows에서는 연결된 `C:\`, `D:\`, `E:\` 등 로컬 고정 디스크를 모두 탐색하고, WSL2 리눅스 바이너리를 쓸 때만 `/mnt/c`, `/mnt/d` 마운트와 리눅스 홈을 함께 검사합니다. *(필요하면 **추가 옵션**에서 사내 포털명이나 본인 ID를 넣거나, **`추측성 메모 패턴까지 넓게 찾기 (오탐 포함)`**(CLI: `--wide-memo`)과 테스트 코드 포함 여부를 켤 수 있습니다.)*
4. 검사가 끝나면 왼쪽 파일 목록(`↑`/`↓` 이동)과 오른쪽 상세 패널로 결과가 나뉩니다. **`문서 · 메모`**, **`환경 · 설정`**, **`암호화 파일`** 탭을 차례로 확인합니다. 오른쪽 패널의 **`파일 열기`**를 누르면 `.env`·설정·스크립트(`.bat`, `.ps1`, `.sh` 등)는 실행되지 않도록 메모장/텍스트 편집기로 열고, 문서·압축 파일(`.docx`, `.xlsx`, `.hwp`, `.pdf`, `.zip`)은 기본 뷰어로 엽니다. 실행 파일이나 암호화 볼트(`.exe`, `.dll`, `.kdbx` 등)는 **`폴더 열기`**만 허용합니다. 확인과 교체를 마친 파일은 **`조치 완료 표시`**를 눌러 **`해결됨`** 탭으로 정리합니다.
5. 정리가 끝나면 오른쪽 위 **`종료`** 버튼을 눌러 메모리에 남은 점검 데이터를 지우고 끝냅니다.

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

- 실행 전에 Wi-Fi를 끄거나 랜선을 뽑아도 똑같이 작동합니다. 실행 중 오른쪽 위 **`오프라인 검증`**을 누르면 바이너리가 직접 계산한 실시간 **SHA-256 해시**와 아웃바운드 통신·파일 삭제 API 심볼 **0건** 결과를 바로 대조할 수 있습니다.
- PowerShell 해시 대조: `Get-FileHash .\local-secret-audit.exe -Algorithm SHA256`

---

## 3. 검사 범위와 오탐 줄이기

- **로컬 드라이브와 문서·메모 파일**: Windows에서는 Win32 API로 연결된 로컬 고정 드라이브(`C:\`, `D:\`, `E:\` 등), 사용자 폴더, Windows 11 메모장 미저장 임시 탭(`TabState/*.bin`), Notepad++ 백업을 탐색합니다(WSL 리눅스 바이너리는 리눅스 홈과 `/mnt/c`, `/mnt/d`를 함께 스캔하며, OS 시스템 폴더·NTFS 순환 링크·게임/브라우저 캐시는 건너뜁니다). `.txt`/`.md`/`.csv`/`.tsv`(UTF-8·UTF-16·한국 Windows CP949/EUC-KR 자동 해독), Office(`.xlsx`/`.docx`/`.pptx`/구형 BIFF8 `.xls`/`.doc`/`.ppt`), 한글(`.hwp`/`.hwpx`), PDF(kerning 배열·수평 테이블 포함), 비암호화 `.zip` 내부 파일(`zip` 안 `.hwp`/`.xls`/암호화 문서 포함)을 디스크에 쓰지 않고 메모리에서만 읽습니다.
- **기본 탐지와 넓은 메모 탐지 (`--wide-memo`)**:
  - **기본 모드**: 명시적 비밀번호·토큰·API 키, 같은 줄이나 인접 줄의 `ID`·`PW` 쌍(`id : ...` + `pw : ...` 및 `비번 : ...` 같은 짧은/단순 비밀번호 포함), `ID/PW` 표 헤더, `.env`·자격증명·암호화 파일을 찾습니다. 오탐이 잦은 `문자열 / 문자열`·`문자열 | 문자열` 추측 패턴, 단독 `pw`/`id` 노이즈, `.NET PublicKeyToken`, 로컬 IPC Basic Auth는 기본으로 걸러냅니다.
  - **넓은 메모 탐색 (`추가 옵션` 체크 또는 `--wide-memo`)**: 파일명이나 키워드 단서 없이 `hong.gildong / Pass2026!`처럼 적어 둔 메모나 단독 비밀번호 행까지 모두 훑어야 할 때 켭니다(5단계 휴리스틱 + 수동 확인 신호).
- **환경변수·설정·자격증명 파일**:
  - `.env`, `.env.*`, `.env_*`, `.env-*`, `*.env`, `.envrc`의 접두어 변수(`POSTGRES_PASSWORD`, `JWT_SECRET`, `ENCRYPTION_KEY`, `ACCESS_TOKEN` 등), JSON 따옴표/camelCase 키(`"password": ...`, `"clientSecret": ...`, 8KB 초과 단일행 JSON 포함), 한 줄에 여러 시크릿이 들어간 경우(인접 시크릿까지 함께 마스킹)를 검사합니다.
  - 주요 개발·클라우드·AI/CLI 설정(`.aws`, `.ssh`, `.kube`, `.docker`, `.npmrc` `_authToken`, `gh/hosts.yml`, `rclone.conf`, `mcp.json`, WireGuard `PrivateKey`, Claude OAuth `sk-ant-oat01-` / `.claude/.credentials.json`, `.codex/auth.json`, Google OAuth `GOCSPX-`, Notion `ntn_`/`secret_`, Linear `lin_api_`, Groq/Perplexity/xAI, `redis://:pw@host`, Xshell/WinSCP/FileZilla/DBeaver/Postman)을 포함합니다.
- **암호화 파일**: 비밀번호가 걸린 `.xlsx`/`.docx`/`.pptx`/`.xls`/`.doc`, `.hwp`/`.hwpx`, `.pdf`, `.zip`, `.7z`(대용량 푸터 탐색 포함), `.rar`, KeePass `.kdbx`, PGP/GPG(`.gpg` 공개키 링 제외), `.age`를 식별합니다.
- **속도와 오탐 제어**:
  - 이미지·미디어·바이너리·락파일(`.png`, `.exe`, `.dll`, `node_modules`, `target`, `workspaceStorage` 등)은 `open()`/`stat` 전에 확장자 단계에서 건너뛰고, `WalkParallel`과 `AhoCorasick` 다중 버킷 비트마스크로 빠르게 스캔합니다.
  - Yelp `detect-secrets`·Gitleaks·TruffleHog 필터를 참고해 Firebase 공개 Web API Key, `Dockerfile`, 테스트 소스(`tests/`·`test_*.py`, 옵션으로 포함 가능), 로컬 더미 DB URI를 자동으로 제외합니다.

---

## 4. CLI 사용법 및 재현 빌드

```bash
# 헤드리스 CLI 전체 검사 / WSL·개발 설정 검사 (+ 사내 키워드)
./dist/local-secret-audit --cli --preset full --keyword "사내포털,그룹웨어"
./dist/local-secret-audit --cli --preset wsl-env

# 추측성 메모(`문자열 / 문자열` 등) + 개발 테스트 코드까지 포함해 점검
./dist/local-secret-audit --cli --preset full --wide-memo --include-tests

# 특정 폴더 점검 + 마스킹된 JSON 출력
./dist/local-secret-audit --cli --path /path/to/check --json

# Astryx UI 빌드·검증 + 단위/통합/보안감사 테스트 + Clippy + Linux/Windows 릴리스 빌드 + 심볼 감사
./scripts/build-release.sh
```
