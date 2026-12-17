# Secret Scanner (`secret-scanner` `v2.7.4`)

PC에 남아 있는 비밀번호 메모, `.env` 설정, 개인정보·임직원 명부, 암호화 파일을 빠르게 찾아내는 오프라인·읽기 전용 로컬 보안 점검 도구입니다. 긴급 보안 공지(계정 비밀번호·인증키 재발급, 개인정보·패스워드 파일 삭제) 대응용으로 Rust로 작성했습니다.

- **외부 통신 0%**: `connect` / `HTTP` / `TLS` / `DNS` 코드 자체를 포함하지 않아 비행기 모드나 랜선을 뽑은 상태에서도 똑같이 작동합니다.
- **자동 삭제·수정 0%**: 파일을 수정하거나 지우는 API가 없습니다. 점검 뒤 파일이나 폴더를 열어 직접 확인하고 삭제합니다.
- 임직원 공유용 1페이지 안전성 요약: [SAFETY_PROOF_SUMMARY.md](SAFETY_PROOF_SUMMARY.md) · 보안팀 감사 가이드: [SECURITY.md](SECURITY.md) · 사내 게시글 초안: [INTERNAL_POST.md](INTERNAL_POST.md)

---

## 1. 다운로드 (설치 없이 바로 실행)

별도 설치 과정이나 런타임(Python/Node) 없이 아래 파일 **1개만 내려받아 바로 실행**하면 됩니다.

| 운영체제 | 다운로드 파일 | 용도 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64-bit)** | [**`secret-scanner.exe` 바로 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner.exe) | 일반 PC · 더블클릭 실행 |
| **macOS (Apple Silicon M1~M4)** | [**`secret-scanner-macos-arm64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-arm64) | 맥북 M 시리즈 터미널 실행 |
| **macOS (Intel)** | [**`secret-scanner-macos-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-x86_64) | 구형 Intel Mac 터미널 실행 |
| **Linux / WSL2 (x86_64)** | [**`secret-scanner-linux-x86_64` 받기**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-linux-x86_64) | Linux · WSL2 CLI/웹 UI 점검 |
| **릴리스 전체 / 무결성 해시** | [GitHub Releases 최신 버전](https://github.com/Abyssey/secret_scanner/releases/latest) · [`SHA256SUMS.txt`](https://github.com/Abyssey/secret_scanner/releases/latest/download/SHA256SUMS.txt) | 전체 배포 파일 및 SHA-256 검증 |

---

## 2. 실행 및 조치 방법

### Windows 사용자

1. 위 표에서 [**`secret-scanner.exe`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner.exe)를 내려받아 **더블클릭**합니다.
2. 처음 실행할 때 `Windows의 PC 보호(SmartScreen)` 파란 경고 창이 뜨면 **`추가 정보`** → **`실행`**을 누릅니다. *(코드 서명이 없는 단독 실행 파일에 뜨는 기본 안내입니다. 불안하면 Wi-Fi를 끄거나 랜선을 뽑은 상태로 실행해도 됩니다.)*
3. 기본 브라우저의 일반 창(새 탭)에 로컬 점검 화면(`http://127.0.0.1`)이 열리면 검사 범위를 선택하고 **`전체 검사 시작`**(`Enter`)을 누릅니다.
   - **`전체 검사`** *(기본값)*: 연결된 로컬 고정 드라이브(`C:\`, `D:\`, `E:\` 등) 전체를 검사합니다.
   - **`WSL 환경 검사`**: 설치된 WSL 배포판(`wsl.exe -l -q`)을 자동으로 찾아 `\\wsl.localhost\<배포판>\home`의 `.env`·SSH·클라우드·AI 설정을 검사합니다.
   - **`특정 경로`**: 선택한 폴더나 파일만 지정해 검사합니다.
   - **`추가 옵션`**: 사내 시스템명·본인 ID를 직접 추가하거나, **`개인정보·임직원 명부(주민번호·카드·인사표 등) 포함`**(기본 켜짐, `--no-pii` 해제)·**`추측성 메모 패턴까지 넓게 찾기 (오탐 포함)`**(`--wide-memo`)·테스트 코드 포함 여부를 켤 수 있습니다.
4. 검사가 끝나면 **좌측 탐색 사이드바**(전체·긴급·주의 및 파일 유형), **중앙 Inset Grouped 파일 목록**(`긴급 · 우선 조치` → `주의 · 추가 확인` → `점검 · 직접 검토` → `확인 · 참고 메모` 섹션 구분), **우측 상세 패널**(상단 파일 정보·열기 버튼·권장 조치 배너 고정, 하단 탐지 근거 목록 단독 스크롤)의 3단 화면으로 결과가 정리됩니다.
   - 좌측 사이드바 필터(**`전체`**, **`긴급`**, **`주의`**, **`문서·메모`**, **`개인정보`**, **`환경·설정 파일`**, **`암호화 파일`**), 상단 검색창(`/` 또는 `⌘K`, `Esc` 초기화), 방향키(`↑`/`↓`)로 빠르게 검토할 수 있습니다.
   - **`ID/PW 동시 노출`** 파일은 `긴급` 섹션 최상단에 붉은 `ID/PW` 배지로 강조되며, 이름이 같은 `.env` 파일 등은 `상위폴더/.env` 형태로 구분 표시됩니다. 비밀번호를 먼저 변경한 뒤 우측 상단 **`파일 열기`**, **`폴더 열기`**, 경로 우측 **복사 아이콘**으로 직접 정리하세요.
   - **Windows 스티커 메모**(`notes.sdk_*.db`·`-wal` 신버전, `plum.sqlite`·`-wal`, 구형 `StickyNotes.snt`)는 목록에 **`Windows 스티커 메모`**로 표시됩니다. 바이너리 DB 파일이므로 메모장으로 열지 않고 탐색기 위치 열기와 스티커 메모 앱 내 직접 삭제 안내를 제공합니다.
   - 파일을 삭제하거나 문서·스티커 메모 안에서 비밀번호 줄만 편집해 지운 뒤 브라우저 창으로 돌아오면 변경된 파일만 즉시 다시 확인해 목록에서 자동 정리됩니다. 검사 범위를 바꾸거나 다시 검사하려면 좌측 하단 **`검사 설정`** / **`재검사`** 버튼을 누릅니다.
5. 정리가 끝나면 우측 상단 붉은 **`종료`** 버튼을 눌러 메모리에 남은 점검 데이터를 비우고 마칩니다.

### macOS / Linux / WSL2 사용자

```bash
# macOS (Apple Silicon 예시, 다운로드 폴더 기준)
chmod +x ~/Downloads/secret-scanner-macos-arm64
xattr -d com.apple.quarantine ~/Downloads/secret-scanner-macos-arm64 2>/dev/null || true
~/Downloads/secret-scanner-macos-arm64

# Linux / WSL2 (WSL2에서 실행 시 마운트된 Windows 드라이브(/mnt/c, /mnt/d 등) + 리눅스 홈 동시 점검)
chmod +x ./secret-scanner-linux-x86_64
./secret-scanner-linux-x86_64
```

### 오프라인 동작·무결성(SHA-256) 및 빌드 출처 검증

- 초기 화면 카드 좌측 하단의 **`오프라인 검증`** 버튼을 누르면 실행 파일 스스로 계산한 실시간 64자리 **SHA-256 해시**를 확인할 수 있습니다.
- PowerShell 해시 대조: `Get-FileHash .\secret-scanner.exe -Algorithm SHA256`
- GitHub CLI로 공식 릴리스 빌드 출처(SLSA Provenance) 검증: `gh attestation verify .\secret-scanner.exe --repo Abyssey/secret_scanner`

---

## 3. 무엇을 어떻게 찾나요? (`v2.7.4`)

- **개인정보 · 임직원 명부 (KISA 기준 마스킹 · 기본 포함 / `--no-pii`로 해제 가능)**
  - **고유식별·금융정보 (7종 + `±300`바이트 다중 행 문맥창 + UTF-8/CP949 프리필터 동등성)**: 주민등록번호(`2020.10` 이전 체크섬·신규 뒷자리·무하이픈 13자리 지원), 외국인등록번호(별도 홀/짝·체크섬, 법인등록번호 교차 배제), 신용·체크카드(Visa/MC/Amex/JCB/UnionPay/국내용 `94` Luhn 검증, 하이픈·공백·무하이픈 단일행 매칭), 계좌번호(하이픈·무하이픈 `11~14`자리 + 동일행 은행/계좌 문맥 + 타 엔티티·타임스탬프 배제), 여권번호(차세대·구형, `I`/`O` 배제), 운전면허번호(한글 지역명·지역코드 `11~26·28`), 건강보험증 번호를 추출해 `900514-*******`, `9410-12**-****-9010` 형태로 마스킹합니다.
  - **임직원 명부 표 · 2/4/6열 인사 프로필 · 구형 HWP/XLS · 한글 PDF · 서류 파일명 힌트**: UTF-8·CP949 `.csv`/`.tsv`, `.xlsx`(성긴 `r="D2"` 열 보정), `.docx`/`.hwpx`(`<w:tc>`/`<hp:tc>` 행 보존 및 4·6열 인사기록카드), 구형 `.hwp`/`.xls`(셀 단위 줄바꿈 명부 복원), 한글 PDF(`CP949`·무BOM `UTF-16BE` 텍스트 리터럴 해독)에서 민감 인사 열(주민번호·생년월일·집주소·급여·계좌 등)이 포함된 표는 1행부터, 연락처 명부(성명/사번 + 휴대폰)는 3행 이상 연속 유효 행일 때만 탐지합니다. 이름·연락처는 `홍*동`, `010-****-5678`로 마스킹되며, `신분증사본.jpg`·`주민등록증.png`·`연봉계약서.pdf` 등 서류 파일명 힌트는 본문 개인정보가 검출되면 자동 병합됩니다.

- **문서 · 메모 · 앱 DB · 이메일 · 휴지통**
  - 일반 텍스트·표(`.txt`, `.md`, `.csv`, `.tsv`: UTF-8·UTF-16·한국 Windows CP949/EUC-KR 자동 해독), Office(`.xlsx`, `.docx`, `.pptx` 및 구형 `.xls`, `.doc`, `.ppt`), 한글(`.hwp`, `.hwpx`), PDF, `.zip` 내부 파일, 이메일(`.eml`, `.msg`)을 디스크에 쓰지 않고 메모리에서만 읽습니다.
  - **Windows 스티커 메모 3세대 전체 지원**: 신버전 OneNote/Notes SDK(`notes.sdk_*.db`·`.db-wal`의 `notes.value` 이중따옴표 JSON 인코딩 해제 → `document.content[*].content.text` 줄바꿈 복원, HTML·압축 BLOB, `WITHOUT ROWID`(`0x0A`/`0x02`) B-tree·DB↔WAL 교차 오버플로우·freelist 삭제 페이지 제외·최대 `64 MiB`), 기존 UWP(`plum.sqlite`·`-wal`), 구형 Windows(`StickyNotes.snt` OLE2/RTF 스트림)를 모두 메모리에서 직접 파싱하고 기존 `ID/PW`·`<IP/호스트> → <계정 ID> → <비밀번호>` 규칙을 적용합니다. (단일 `.db`/`.sqlite` 파일 지정 시 동반 `-wal`도 자동 포함)
  - Windows 11 메모장 임시 탭(`TabState/*.bin`), OneNote(`.one`), IDE 미저장 백업(VS Code·Cursor·Windsurf·JetBrains), Notepad++ 백업, Windows 휴지통(`$Recycle.Bin`의 `$R` 본문 + `$I` 원래 경로 해석)까지 포함합니다.
- **환경설정 · API 키 · 원격/DB 툴 · AI CLI 세션**
  - `.env*`, `.envrc`, JSON·YAML·TOML·XML 설정 파일의 비밀번호·접두어 키(`POSTGRES_PASSWORD`, `JWT_SECRET`, `ACCESS_TOKEN`, `clientSecret` 등)와 한 줄 다중 시크릿을 검사합니다.
  - SSH·AWS(SSO/CLI 캐시 포함)·Kubernetes·Docker/Podman(`auths.*.auth` Base64 평문 포함)·Terraform(`terraform.tfstate`, `.terraformrc`)·npm·Git·WireGuard·Google OAuth·Notion·Linear·Postman·OpenRouter·Tailscale·1Password SA·Atlassian 등 주요 벤더 토큰 36종과 MCP/HTTP 헤더(`Authorization: Bearer/Basic`, `X-API-Key`, `x-auth-token`), CLI 인라인 비밀번호 플래그(`curl -u`, `sshpass -p`, `docker login -p`, `mysql -p`), 셸·DB 히스토리 및 원격·DB 툴(DBeaver·FileZilla·WinSCP·Xshell) 자격증명을 탐지합니다.
  - Claude Code(`.claude/.credentials.json` 등), Codex(`.codex/auth.json`), Gemini CLI(`.gemini/oauth_creds.json`) 세션 토큰은 **`환경·설정 파일`** 필터에 통합 분류해 로그아웃·토큰 갱신 안내를 제공합니다.
  - 사내 전용 패턴이 필요하면 `--rules <custom.toml>`로 커스텀 TOML 룰 팩을 적용하거나 기본 룰을 재정의할 수 있습니다.
- **암호화 파일**
  - 비밀번호가 걸린 `.zip`, `.7z`, `.rar`, Office, `.hwp`/`.hwpx`, `.pdf`, KeePass `.kdbx`, PGP/GPG(`.gpg` 공개키 링 제외), `.age`를 헤더 검사로 식별합니다.
  - 암호화 파일은 내부 확인이 불가능하고 유출 시 오프라인 크래킹 표적이 되므로 **`암호화 파일`** 필터와 상세 패널에서 계정 교체 후 삭제 기준을 안내합니다. 다만 대표적인 파일 헤더 기준으로만 확인하므로 사내 DRM 문서나 다른 방식의 암호화 자료까지 모두 검출되지는 않으며, 오탐 가능성도 있으므로 삭제 전 직접 확인해야 합니다.
- **정확도 · 탐색기 연동 · 속도**
  - **우선순위 정렬**: `ID/PW`가 함께 노출된 항목과 평문 자격증명·API 키를 우선 배치하고, 암호화 파일은 각 섹션 하단으로 분리하며 ID 자리에 토큰이 잘못 들어온 경우 자동 마스킹합니다.
  - **동일 시크릿 빈도 기반 정렬**: 스캔 중 메모리에만 생성되는 일회용 256-bit 솔트 해시(`Zeroizing`, 스캔 종료 즉시 0 소거)로 여러 파일에 중복된 실제 시크릿 빈도를 목록 우선순위에 반영합니다. 웹 UI에는 중복 배지나 점프 목록을 띄우지 않아 간결하게 검토할 수 있으며 CLI/JSON 출력에만 불투명 `reuse_group` 식별자를 유지합니다.
  - **편집·삭제 자동 재확인**: 파일 삭제뿐 아니라 문서·설정·스티커 메모(`notes.sdk_*.db-wal` 포함)에서 비밀번호만 편집해 제거한 뒤 창으로 돌아와도 변경 파일만 다시 읽어 자동 정리됩니다.
  - **오탐 제어**: 6개 언어(JS/TS/Python/Rust/Go/Bash) 구문·스코프 필터로 주석·타입·테스트 코드를 걸러내며, 벤더명·게임명 하드코딩 없이 만료된 단기 JWT, 진단 로그 노이즈, 자격증명 없는 URI, `Dockerfile`, 락파일, 자리표시자를 범용 보안 규칙으로 제외합니다.
  - **탐색기 연동**: Windows 로컬 경로뿐 아니라 WSL UNC 경로(`\\wsl.localhost\...`·긴 경로 `\\?\UNC\...`)도 Win32 Shell COM(`SHOpenFolderAndSelectItems`)으로 정확히 선택해 엽니다.
  - **빠른 스캔·낮은 메모리 점유·초고속 로컬 UI 응답**: Win32 `FindFirstFileExW` 병렬 순회, OS·빌드 폴더 가지치기, OneDrive 미동기화 파일·바이너리 헤더 사전 스킵(`4 KiB` 선검사), 통합 단일 패스 SIMD Aho-Corasick 프리필터·`TextPrefilterHint`·Zero-Alloc 트리아지 분류, `CachedSnapshot` (`OnceLock` 사전 직렬화/gzip 및 `O(1)` ID 인덱스)·16 스레드 고정 HTTP Keep-Alive 워커 풀·`writev` 응답, 어리나 제한·사전 스냅샷 드롭 기반 힙 반환(`malloc_trim`/`HeapCompact`)을 적용했습니다. `opt-level = 3` + Fat LTO + 오프라인 `Pretendard` 폰트 내장 단일 실행 파일 크기는 **약 4.4~5.3 MiB**입니다.

---

## 4. 자주 묻는 질문

### `gitleaks`가 있는데 이 도구가 따로 필요한가요?

`gitleaks`는 Git 저장소와 소스코드 안의 API 키를 찾는 데 특화된 도구입니다. 임직원 PC의 로컬 파일을 정리하는 용도와는 다루는 범위가 다릅니다.

| 구분 | `gitleaks` | `Secret Scanner` (`secret-scanner`) |
| :--- | :--- | :--- |
| **문서 · 앱 DB 검사** | Office, 한글(`.hwp`), PDF, ZIP, 스티커 메모(`notes.sdk_*.db`·`plum.sqlite-wal`·`.snt`), 메모장 임시탭을 바이너리로 보고 건너뜀 | 외부 프로그램 없이 메모리 내에서 직접 파싱·검사 |
| **암호화 파일 탐지** | 미지원 | 비밀번호가 걸린 압축·문서·금고 파일 헤더를 식별해 경고 |
| **한글 · 개인 메모** | 소스코드 내 정형 키·고엔트로피 토큰 위주 | `CP949` 한글 인코딩, 계정표, `<IP> → <ID> → <PW>` 메모 및 `ID/PW` 동시 노출 우선 강조 |
| **로컬 PC 운영 안전성** | 드라이브 전체 실행 시 OneDrive 자동 다운로드·시스템 폴더 병목 우려 | OneDrive 자리표시자 보호, OS 폴더 가지치기, 탐색기 즉시 열기, 오프라인 해시 검증 |
| **과거 Git 커밋 히스토리** | **강점** (`.git/objects` 과거 커밋에 지워진 키 추적) | 현재 디스크의 파일과 `.git/config` 위주 점검 (`.git/objects` 제외) |

개발 저장소의 과거 커밋 이력은 `gitleaks`로, 로컬 PC에 남아 있는 문서·메모·설정·암호화 파일 정리는 `Secret Scanner`로 함께 점검하는 구성을 권장합니다.

### 전체 검사가 몇 초 만에 끝나는데 제대로 검사하는 게 맞나요?

맞습니다. `C:\`, `D:\` 고정 드라이브 전체를 대상으로 `Windows`·`Program Files`·`node_modules`·브라우저 캐시처럼 수십만 개의 무관한 시스템/빌드 폴더만 상위에서 건너뛰고, 문서·설정·`AppData` 주요 앱(스티커 메모·메모장·DB/원격 툴·AI CLI 자격증명)을 병렬 탐색합니다. 영상·설치파일·OneDrive 미동기화 파일은 파일을 열기 전에 메타데이터/4 KiB 헤더 단계에서 걸러내고, 일반 텍스트는 `Arc` 공유 룰 팩과 SIMD 바이트 프리필터로 빠르게 선별하기 때문에 실제 PC(`10,598개` 대상 파일)도 몇 초 만에 완료됩니다.

---

## 5. CLI 사용법 및 소스 빌드

```bash
# 헤드리스 CLI 전체 검사 / WSL·개발 설정 검사 (+ 사내 키워드)
./target/release/secret-scanner --cli --preset full --keyword "사내포털,그룹웨어"
./target/release/secret-scanner --cli --preset wsl-env

# 추측성 메모(`문자열 / 문자열` 등) + 개발 테스트 코드까지 포함해 점검 / 개인정보 규칙 제외
./target/release/secret-scanner --cli --preset full --wide-memo --include-tests
./target/release/secret-scanner --cli --preset full --no-pii

# 특정 폴더 점검 + 사내 TOML 룰 팩 적용 + 마스킹된 JSON 출력
./target/release/secret-scanner --cli --path /path/to/check --rules ./corp_rules.toml --json

# Astryx UI 빌드·검증 + 전체 테스트/Clippy + 릴리스 빌드
(cd frontend && npm ci && npm run typecheck && npm run build && npx astryx doctor --built .)
cargo test --locked --all-targets && cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
```

- CLI 모드는 조치 대상 항목이 발견되면 종료 코드 **`2`**, 없으면 **`0`**, 실행·인자 오류 시 **`1`**을 반환합니다(CI·스크립트 연동용).
