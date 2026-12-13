# secret_scanner (`local-secret-audit`)

긴급 보안 공지(모든 계정 비밀번호·인증키 재발급 및 **암호화된 파일 포함 PC 내 패스워드 기록 파일 삭제**) 대응을 위해 제작한 **초고속 순수 Rust 오프라인·읽기 전용 로컬 비밀번호 및 암호화 파일 점검기**입니다.

- 임직원 배포용 1페이지 안전성 증명 요약: [SAFETY_PROOF_SUMMARY.md](SAFETY_PROOF_SUMMARY.md)
- 보안팀 심층 감사 가이드: [SECURITY.md](SECURITY.md)

## 주요 기능

- **공격자 관점 우선 탐색 (`빠른 긴급 점검` + 문서·메모 우선 정렬)**: 바탕화면, 문서, 다운로드, 개발 워크스페이스(`projects`, `workspace`, `dev` 등 — 빌드·패키지 캐시, 락파일, 개발 테스트 코드 `tests/`·`test_*.py`·`*.spec.ts`, AI 내부 세션/브라우저 캐시, WSL 환경 OneDrive 클라우드 폴더 자동 제외; 필요 시 `--include-tests` 또는 UI 체크박스로 테스트 코드 포함 가능), `.env*`, `.git/config` URL 토큰, SSH/AWS/GCP/Azure/Kubernetes/Docker, AI/MCP 설정(`.claude`, `.cursor`, `.gemini`, `.codex` — `.codex/auth.json` 등은 `AI CLI 로컬 로그인 세션 토큰`으로 명확 분리), Xshell(`.xsh`)/Xftp(`.xfp`)/MobaXterm/FileZilla/WinSCP/DBeaver/HeidiSQL/mRemoteNG/Postman/Notepad++ 백업, 셸 히스토리 집중 스캔. 동일 위험도 내에서는 **일반 문서·메모·자격증명 파일(`.txt`/`.md`/Office/HWP/PDF/ZIP/`.env`)을 코드보다 우선 상단 정렬**합니다.
- **업계 전문 도구 벤치마킹 기반 4중 오탐 차단 엔진 ([src/filters.rs](src/filters.rs), [src/rules.rs](src/rules.rs))**:
  - **Yelp `detect-secrets`**: 연속/키보드열 문자열(`is_sequential_string`), 템플릿/상수(`{secret}`·`${VAR}`·`OPENAI_API_KEY` 포함 `is_templated_secret`), 코드 식별자(`is_likely_id_string`), 함수/환경변수/타입 간접참조(`is_indirect_reference`) 필터
  - **Gitleaks**: `stopwords` 리스트(`has_gitleaks_stopword`) 및 소스코드 내 할당문 엔트로피 하한(3.5)
  - **TruffleHog & Praetorian Nosey Parker & 문서/컨테이너 가드**: 로컬 더미 DB URI(`is_local_dummy_db_uri`) 제거, `Dockerfile*`/`Containerfile*`/`FROM` 이미지 태그 오탐 차단, Tableau `PW-19030`·Excel 다열 헤더·시간(`28:48h`)·`@handle`·네이버 카페 공개 공유 URL 토큰 오탐 차단
- **단서 없는 일반 텍스트 메모 5단계 정밀 탐색** (`새 텍스트 문서.txt`, `memo.txt` 등 파일명·본문에 `비밀번호`/`PW` 단어가 없는 경우까지 대응):
  1. **사내 서비스·계정 인접 탐지**: `그룹웨어`/`ERP`/`VPN`/`포털`/`네이버`/IP/이메일/`admin` 등 주변 2줄 이내 비밀번호 형태 문자열 탐지
  2. **구분자 쌍 탐지**: `hong.gildong / Pass2026!`, `kim01 | Abc!1234` 등 키워드 없는 `아이디 / 비밀번호` 쌍 식별
  3. **단독 비밀번호 행 탐지**: 소형 메모에 `blueSky99!`처럼 비밀번호 규칙을 충족하는 단독 문자열만 적힌 행을 `점검 권장`으로 승격 탐지
  4. **사용자 지정 키워드 메모리 탐색**: UI/CLI(`--keyword`)로 입력한 사내 시스템명·본인 아이디 주변 비밀번호 추가 탐색
  5. **수동 확인 메모 안전망**: 위 조건에 걸리지 않는 순수 한글 등 소형 메모도 **본문 미노출** 메타 신호(줄 수, 짧은 단일행, 숫자 포함, 최근 7일 내 수정 등)와 함께 별도 탭에 분류
- **문서·압축·한글 인코딩 메모리 내 탐색**:
  - 텍스트/설정(`.txt`, `.md`, `.csv`, `.tsv`, `.ini`, `.log` — UTF-8, UTF-16LE/BE, **한국 Windows CP949/EUC-KR** 자동 해독)
  - 현대·구형 Office 및 한글 문서(`.xlsx`, `.docx`, `.pptx`, `.hwpx`, `.hwp`, `.xls`, `.doc`, `.ppt`, `.pdf`)
  - **무압축해제 `.zip` 아카이브 심층 스캔**: 백업 `.zip` 내부의 `.env`·키·문서를 디스크 임시파일 생성 없이 RAM에서만 검사 (Zip-Bomb 용량 상한 방어)
- **암호화(비밀번호 보호) 파일 자동 식별**: 암호 설정된 `.xlsx`/`.docx`/`.pptx`/`.xls`/`.doc`, `.hwp`/`.hwpx`, `.pdf`, `.zip`, `.7z`, `.rar`, KeePass `.kdbx`, `.gpg`/`.age` 탐지.
- **100% 읽기 전용 + 3범위 전수조사 + 2026 설정 파일 커버 + 문서 우선 워크플로우**:
  - **1회 전수조사 중심 3가지 범위**: **`전체 검사`**(PC 전체 + WSL2 시 Windows·WSL 양쪽 동시 점검), **`WSL 환경 검사`**(비WSL 개발 PC에서는 **`개발·접속 설정`**), **`특정 경로`** 3가지 라디오 선택과 단일 기본 CTA로 즉시 실행합니다.
  - **2026년 12월 기준 인포스틸러 주요 탈취 설정 파일 커버**: `.npmrc` (`_authToken`), GitHub CLI(`gh/hosts.yml`), `rclone.conf`, `mcp.json`/`.mcp.json`, WireGuard(`PrivateKey`), HashiCorp Vault(`hvs.`), Linear(`lin_api_`), Notion(`ntn_`), Groq(`gsk_`), Perplexity(`pplx-`), xAI(`xai-`), `.s3cfg`/`.boto`/`.dockercfg`/`ngrok.yml`/`credentials.tfrc.json`, `.claude.json`/`.windsurf`/`.codeium`, `Navicat`/`TablePlus`/`Termius` 등을 집중 탐지하고 IDE 확장·언어 툴체인 캐시(`.vscode-server`/`.antigravity-ide-server`/`.local/opt`/`.pyenv`/`uv`)를 자동 제외합니다.
  - **문서·메모 최우선 정렬 (`document_priority_tier`)**: 일반 텍스트 메모(`.txt`/`.md`), Office/한글/PDF 문서, 암호화 파일을 `.env`나 숨김 CLI 캐시보다 항상 상단에 우선 표시
  - **순수 Astryx UI 모듈 (`frontend/`, `@astryxdesign/core`)**: `AppShell` · `TopNav` · `Center` · `RadioList` · `ProgressBar` · `TabList` · `ListItem` · `StatusDot` · `Section` · `Dialog` · `AlertDialog`로 차분한 3단계 플로우(3범위 선택 → 검사 → 그룹화 결과 조치) 구성, 행 클릭 인라인 펼침/접기 지원
  - `폴더 열기`로 Windows 네이티브 Win32 Shell COM (`SHOpenFolderAndSelectItems` 상주 STA 스레드) 및 WSL2 무서브프로세스 경로 변환(`wsl_to_windows_path`)을 통해 탐색기에서 해당 파일만 즉시 하이라이트 선택 (앱 내 자동 삭제 0%)
  - 탐색기에서 파일 삭제 후 브라우저 창으로 돌아오면 **자동으로 삭제 여부를 감지(`파일 삭제됨`)**
  - 파일 삭제 대신 비밀번호만 교체한 설정 파일용 `완료` 체크 및 상단 **`오프라인 검증`** 모달에서 실행 파일 **SHA-256 무결성 해시** 확인 가능.

## 빠른 실행 (임직원용)

1. `local-secret-audit.exe` (Windows) 또는 `local-secret-audit` (Linux/macOS)를 실행합니다.
2. 자동으로 열린 로컬 웹 UI(`127.0.0.1`)에서 **전체 검사** · **WSL 환경 검사** · **특정 경로** 중 하나를 고르고 검사 시작 버튼을 클릭합니다 (필요 시 **추가 옵션**을 열어 키워드 추가).
3. 최상단에 우선 정렬된 문서·메모 행을 클릭해 상세 내역을 확인한 뒤 **폴더 열기**로 직접 삭제하거나, 비밀번호 변경 후 **완료**를 클릭합니다.
4. 우측 상단 **종료**를 누르고 확인하면 메모리를 즉시 비우고 종료됩니다.

## 개발자 / 보안담당자 CLI & 재현 빌드

```bash
# 헤드리스 CLI 전체 검사 / WSL 환경 검사 (+ 사내 시스템 키워드 추가 탐색)
./dist/local-secret-audit --cli --preset full --keyword "사내포털,그룹웨어"
./dist/local-secret-audit --cli --preset wsl-env

# 개발 테스트 코드(tests/, test_*.py 등)까지 포함해 점검
./dist/local-secret-audit --cli --preset quick --include-tests

# 특정 폴더 점검 + 마스킹된 JSON 출력
./dist/local-secret-audit --cli --path /path/to/check --json

# 전체 단위/통합/보안감사 테스트 + Clippy + Linux/Windows 릴리스 빌드 + 바이너리 심볼 감사
./scripts/build-release.sh
```
