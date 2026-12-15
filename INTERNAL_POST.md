# [공유] 보안 공지 대응: PC 잔존 민감정보 파일 확인 도구

보안 공지에 따라 계정 비밀번호를 변경하고 인증키를 재발급한 뒤에도, 예전에 저장해 둔 비밀번호 메모나 설정 파일이 어느 폴더에 남아 있는지 찾기 어려울 때 사용할 수 있는 로컬 점검 도구입니다. 문서·메모(스티커 메모, 메모장, Office)와 `.env` 같은 설정 파일, SSH 키·암호화 파일에서 확인이 필요한 항목을 찾아 **파일명과 저장 경로**를 목록으로 보여줍니다.

### 점검 결과 예시

![Secret Scanner v2.6.2 점검 결과 예시](docs/poster.png)

별도 설치나 인터넷 연결 없이 실행할 수 있습니다. 읽기 전용으로 점검하므로 파일을 자동으로 수정하거나 삭제하지 않으며, 결과 화면에서 위치와 내용을 직접 확인한 뒤 정리가 필요한 파일만 삭제하면 됩니다.

### 다운로드 (설치 없이 바로 실행)

별도 설치 과정이나 런타임(Python/Node) 없이 아래 파일 1개만 내려받아 바로 실행할 수 있습니다.

| 운영체제 | 다운로드 파일 | 실행 방법 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64-bit)** | [**`secret-scanner.exe`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner.exe) | 일반 PC · 더블클릭 실행 |
| **macOS (Apple Silicon M1~M4)** | [**`secret-scanner-macos-arm64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-arm64) | 맥북 M 시리즈 터미널 실행 |
| **macOS (Intel)** | [**`secret-scanner-macos-x86_64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-macos-x86_64) | 구형 Intel Mac 터미널 실행 |
| **Linux / WSL2 (x86_64)** | [**`secret-scanner-linux-x86_64`**](https://github.com/Abyssey/secret_scanner/releases/latest/download/secret-scanner-linux-x86_64) | Linux · WSL2 CLI/웹 UI 점검 |

### 꼭 확인해 주세요

- 이 도구를 실행해도 모든 암호화 자료가 검출되지는 않습니다. 대표적인 압축·문서·금고 파일 헤더 기준으로만 확인하므로 사내 DRM 문서나 다른 방식의 암호화 자료는 직접 한 번 더 확인하시기 바랍니다.
- 문자열 패턴과 규칙으로 후보를 찾기 때문에 일반 업무 문서도 오탐으로 나올 수 있습니다. 삭제 전 반드시 파일 내용을 직접 열어 확인하시기 바랍니다.
- 사진이나 스크린샷, 브라우저 저장 비밀번호, 클라우드 문서, 과거 Git 커밋 이력은 검사 대상이 아닙니다.

사용 중 이상하거나 오탐이 심한 경우가 있으면 편하게 공유 부탁드립니다.
