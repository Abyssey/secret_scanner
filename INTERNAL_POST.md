# [공유] 보안 공지 대응: PC에 남은 민감정보 파일 확인 도구

안녕하세요. 최근 보안 공지를 보고 비밀번호와 인증키, PC에 남은 개인정보 문서를 정리하면서 VDI나 PC에 저장해 둔 민감 정보 메모와 설정 파일, 임직원 명부를 찾으려고 개인적으로 간단한 점검 도구를 만들었습니다. 정리할 파일 위치를 확인하실 때 참고하실 수 있게 공유합니다.

스티커 메모, 메모장·Office 문서, 개인정보·임직원 명부(주민등록번호·카드번호·인사표 등), `.env` 같은 설정 파일과 SSH 키·암호화 파일을 검색해 확인이 필요한 파일 이름과 저장 경로를 목록으로 보여줍니다. 결과에서 파일이나 폴더를 열어 내용을 확인한 뒤 정리가 필요한 파일만 직접 삭제하시면 됩니다.

### 점검 결과 예시

![Secret Scanner v2.7.4 점검 결과 예시](docs/poster.png)

- **오프라인 실행**: 점검 내용이나 파일이 외부로 전송되지 않도록 내 PC 안에서만 동작합니다. 외부 통신이 차단된 VDI나 인터넷이 끊긴 상태에서도 그대로 사용할 수 있습니다.
- **읽기 전용 점검**: 파일을 자동으로 수정하거나 삭제하지 않습니다. 위치를 확인한 뒤 정리가 필요한 파일만 직접 삭제하시면 됩니다.

### 다운로드 (설치 없이 바로 실행)

별도 설치 과정이나 런타임(Python/Node) 없이 아래 파일 1개만 내려받아 바로 실행할 수 있습니다.

| 운영체제 | 다운로드 파일 | 실행 방법 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64-bit)** | [**`secret-scanner.exe`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner.exe) | 일반 PC · 더블클릭 실행 |
| **macOS (Apple Silicon M1~M4)** | [**`secret-scanner-macos-arm64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-arm64) | 맥북 M 시리즈 터미널 실행 |
| **macOS (Intel)** | [**`secret-scanner-macos-x86_64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-x86_64) | 구형 Intel Mac 터미널 실행 |
| **Linux / WSL2 (x86_64)** | [**`secret-scanner-linux-x86_64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-linux-x86_64) | Linux · WSL2 CLI/웹 UI 점검 |

### 꼭 확인해 주세요

- 이 도구를 실행해도 모든 암호화 자료나 개인정보가 검출되지는 않습니다. 사내 DRM 문서나 별도 방식으로 암호화된 파일은 직접 한 번 더 확인하시기 바랍니다.
- 문자열 패턴과 규칙으로 후보를 찾기 때문에 일반 업무 문서나 연락처 메모도 오탐으로 나올 수 있습니다. 삭제 전 반드시 파일 내용을 직접 열어 확인하시기 바랍니다.
- 사진이나 스크린샷 본문(신분증·원천징수 등 일부 서류 파일명 제외), 브라우저 저장 비밀번호, 클라우드 문서, 과거 Git 커밋 이력은 검사 대상이 아닙니다.

사용 중 이상하거나 오탐이 심한 경우가 있으면 편하게 공유 부탁드립니다.
