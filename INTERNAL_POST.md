# 사내 게시판 공유용 초안

### 추천 제목 (택 1)

- `[공유] PC에 남은 비밀번호 파일 1차 점검용 오프라인 도구`
- `[참고] 로컬 비밀번호 메모·설정 파일 1차 확인 보조 도구`

---

### 본문

큰 도움이 될지 모르겠으나, PC에 남아 있을지 모를 계정 정보로 2차 피해가 번지는 것을 막는 데 조금이나마 보탬이 되고자 개인 PC 점검용 작은 도구를 만들어 공유합니다.

복구 현장에서 고생하시는 선후배님들 모두 힘내시고, 하루빨리 잘 해결되었으면 좋겠습니다.

![PC 비밀번호 파일 1차 점검 안내 포스터](docs/poster.png)

*(게시판 작성 시 `docs/poster.png` 이미지를 첨부해 주세요.)*

#### 바로 받기

- **Windows (64-bit, 설치 없이 바로 실행)**: https://github.com/Abyssey/secret_scanner/releases/latest/download/local-secret-audit.exe
- **macOS · Linux · 무결성 해시(`SHA256SUMS.txt`) · 안전성 검증 문서**: https://github.com/Abyssey/secret_scanner/releases/latest · https://github.com/Abyssey/secret_scanner/blob/main/SAFETY_PROOF_SUMMARY.md

#### 꼭 확인해 주세요

- 이 도구를 실행해도 모든 암호화 자료가 다 검출되지는 않습니다. 대표적인 압축, 문서, 금고 파일 헤더 기준으로만 확인하므로 사내 DRM 문서나 다른 방식의 암호화 자료는 목록에서 빠질 수 있어 직접 한 번 더 확인해 주세요.
- 문자열 패턴으로 후보를 찾기 때문에 일반 업무 문서도 오탐으로 나올 수 있습니다. 삭제 전 반드시 파일 내용을 직접 열어 확인하세요.
- 사진이나 스크린샷, 브라우저 저장 비밀번호, 클라우드 문서, 과거 Git 커밋 이력은 검사 대상에서 제외되는 1차 정리 보조 도구입니다.

사용 중 이상하거나 오탐이 심한 경우가 있으면 편하게 알려 주세요.
