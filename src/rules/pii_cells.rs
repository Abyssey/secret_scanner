use zeroize::Zeroizing;

use super::pii_tabular::{ColKind, classify_header_cell};
use super::validators::current_utc_year;

const DOUBLE_SURNAMES: &[&str] = &[
    "남궁", "황보", "제갈", "선우", "사공", "서문", "독고", "동방", "어금", "황목", "망절",
];

const KOREAN_SURNAMES: &[&str] = &[
    "가", "간", "갈", "감", "강", "견", "경", "계", "고", "곡", "공", "곽", "관", "교", "구",
    "국", "군", "궁", "궉", "권", "근", "금", "기", "길", "김", "나", "남", "낭", "내", "노",
    "뇌", "다", "단", "담", "당", "대", "도", "독", "돈", "동", "두", "라", "랑", "려", "로",
    "뢰", "류", "리", "림", "마", "만", "망", "매", "맹", "명", "모", "목", "묘", "무", "묵",
    "문", "미", "민", "박", "반", "방", "배", "백", "번", "범", "변", "보", "복", "봉", "부",
    "비", "빈", "빙", "사", "삼", "상", "서", "석", "선", "설", "섭", "성", "소", "손", "송",
    "수", "순", "승", "시", "신", "심", "아", "안", "애", "야", "양", "어", "엄", "여", "연",
    "염", "영", "예", "오", "옥", "온", "옹", "왕", "요", "용", "우", "운", "원", "위", "유",
    "육", "윤", "은", "음", "이", "인", "임", "자", "장", "전", "점", "정", "제", "조", "종",
    "좌", "주", "준", "증", "지", "진", "차", "창", "채", "척", "천", "초", "총", "최", "추",
    "춘", "탁", "탄", "태", "판", "팽", "편", "평", "포", "표", "풍", "피", "필", "하", "학",
    "한", "함", "해", "허", "현", "형", "호", "홍", "화", "환", "황", "후", "흥",
];

const NON_PERSON_NOUNS: &[&str] = &[
    "-", "/", "없음", "미정", "비고", "합계", "총계", "소계", "평균", "담당자", "관리자",
    "부서", "부서명", "소속", "직급", "직책", "직위", "구분", "항목", "분류", "내역", "내용",
    "근무지", "입사일", "퇴사일", "학력", "경력", "병역", "가족", "수당", "공제", "결재",
    "승인", "확인", "예시", "샘플", "테스트", "N/A", "n/a", "신청인", "신고인", "대표자",
    "법인명", "상호명", "소유자", "설치자", "영업자", "위임인", "대리인", "관계인", "작성자",
    "검토자", "승인자", "요청자", "수신자", "발신자", "회원명", "고객명", "사용자", "이용자",
    "운영자", "개발자", "책임자", "담당관", "처리자",
    "상호", "명칭", "서명", "날인", "직인", "영업소", "영업장", "시설명", "업소명", "대표자명",
    "작성방법", "처리기간", "수수료", "참고사항", "기재요령", "첨부서류", "개인정보",
    "민감정보", "휴대폰", "연락처", "이메일", "생년월일", "주민번호", "유출건", "점검결과",
    "조치완료", "미조치", "조치중", "개선완료", "삭제완료", "보유기간", "근거법령",
    "홈페이지", "시스템", "담당부서", "관리부서", "신고서",
];

const ADMIN_FORM_SUFFIXES: &[&str] = &[
    "서식", "법률", "시행령", "시행규칙", "방법", "요령", "서류", "기간", "여부", "완료",
    "미흡", "필요", "건수", "목록", "시설", "업소", "기관", "단체", "명부", "현황", "내역",
    "보고서", "신청서", "신고서", "동의서",
];

#[inline]
pub(super) fn is_hangul_syllable(ch: char) -> bool {
    ('\u{AC00}'..='\u{D7A3}').contains(&ch)
}

fn has_mask_symbol(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '*' | '○' | '◯' | '●' | '□' | '■' | '?'))
}

fn is_korean_person_name(core: &str) -> bool {
    let char_count = core.chars().count();
    if !(2..=4).contains(&char_count) || !core.chars().all(is_hangul_syllable) {
        return false;
    }
    if char_count == 4 && DOUBLE_SURNAMES.iter().any(|s| core.starts_with(s)) {
        return true;
    }
    let Some(first) = core.chars().next() else {
        return false;
    };
    let mut first_buf = [0u8; 4];
    let first_str: &str = first.encode_utf8(&mut first_buf);
    KOREAN_SURNAMES.contains(&first_str)
}

const STATUTORY_FORM_IDENTITY_MARKERS: &[&str] = &[
    "(명칭)",
    "(인)",
    "(서명",
    "(성명)",
    "(대표자)",
    "(법인명)",
    "또는 인",
    "[서식",
    "[별지",
    "처리기간",
    "첨부서류",
    "작성방법",
    "기재요령",
    "접수번호",
    "수수료",
];

pub(super) fn validate_identity_cell(raw: &str, allow_emp_id: bool) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty()
        || trimmed.chars().count() > 40
        || has_mask_symbol(trimmed)
        || STATUTORY_FORM_IDENTITY_MARKERS
            .iter()
            .any(|m| trimmed.contains(m))
    {
        return false;
    }
    let core = trimmed.split(['(', '[']).next().unwrap_or(trimmed).trim();
    if core.is_empty()
        || classify_header_cell(core) != ColKind::None
        || NON_PERSON_NOUNS.contains(&core)
        || ADMIN_FORM_SUFFIXES.iter().any(|suf| core.ends_with(suf))
    {
        return false;
    }
    if allow_emp_id {
        let clean = core.trim();
        let alnum = clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        let digits = clean.bytes().filter(u8::is_ascii_digit).count();
        if alnum && (3..=16).contains(&clean.len()) && digits >= 2 {
            return true;
        }
    }
    if trimmed.contains('_') {
        return false;
    }
    if is_korean_person_name(core) {
        return true;
    }
    let words: Vec<&str> = core.split_whitespace().collect();
    (2..=3).contains(&words.len())
        && words.iter().all(|w| {
            w.len() >= 2
                && w.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                && w.bytes().skip(1).all(|b| b.is_ascii_lowercase())
        })
}

fn has_korean_address_marker(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.chars().count() >= 6
        && trimmed.chars().any(is_hangul_syllable)
        && ["시", "도", "구", "군", "읍", "면", "동", "로", "길", "아파트"]
            .iter()
            .any(|m| trimmed.contains(m))
}

pub(super) fn validate_address_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.chars().count() < 6 || has_mask_symbol(trimmed) || trimmed.contains('_') {
        return false;
    }
    if [
        "기재", "입력", "작성", "예시", "샘플", "별첨", "시·군·구", "시.군.구", "시군구",
        "도로명주소", "지번주소", "소재지", "상세주소", "해당없음", "없음", "미입력",
    ]
    .iter()
    .any(|bad| trimmed.contains(bad))
    {
        return false;
    }
    if !trimmed.bytes().any(|b| b.is_ascii_digit()) || !has_korean_address_marker(trimmed) {
        return false;
    }
    trimmed.split_whitespace().any(|tok| {
        tok.ends_with("시")
            || tok.ends_with("도")
            || tok.ends_with("구")
            || tok.ends_with("군")
            || tok.ends_with("읍")
            || tok.ends_with("면")
            || tok.ends_with("동")
            || tok.ends_with("리")
            || tok.ends_with("로")
            || tok.ends_with("길")
            || tok.ends_with("아파트")
            || tok.ends_with("번지")
            || tok.ends_with("호")
    })
}

pub(super) fn validate_eval_grade_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "S" | "A+" | "A" | "A0" | "A-" | "B+" | "B" | "B0" | "B-" | "C+" | "C" | "C0" | "D" | "F"
    ) || matches!(
        trimmed,
        "S등급"
            | "A등급"
            | "B등급"
            | "C등급"
            | "D등급"
            | "1등급"
            | "2등급"
            | "3등급"
            | "4등급"
            | "5등급"
            | "최우수"
            | "우수"
            | "탁월"
            | "양호"
            | "보통"
            | "미흡"
            | "불량"
    )
}

pub(super) fn validate_non_numeric_hr_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.chars().count() < 2
        || has_mask_symbol(trimmed)
        || matches!(
            trimmed,
            "-" | "--" | "/" | "없음" | "해당없음" | "미입력" | "비고" | "N/A" | "n/a"
        )
    {
        return false;
    }
    !trimmed.contains("생년월일")
        && !trimmed.contains("주민번호")
        && !has_statutory_cell_noise(trimmed)
}

fn has_statutory_cell_noise(s: &str) -> bool {
    [
        "[별지",
        "서식]",
        "백상지",
        "g/㎡",
        "mm×",
        "cm×",
        "기재",
        "예시",
        "샘플",
        "작성방법",
        "첨부서류",
        "시행규칙",
        "개정",
        "<개정",
    ]
    .iter()
    .any(|m| s.contains(m))
}

pub(super) fn validate_birth_date_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.len() < 6 || has_mask_symbol(trimmed) || has_statutory_cell_noise(trimmed) {
        return false;
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if trimmed
        .chars()
        .any(|c| c.is_ascii_alphabetic() || matches!(c, '×' | '㎡'))
    {
        return false;
    }
    let max_yr = current_utc_year();
    let sep_nums: Vec<u16> = trimmed
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u16>().ok())
        .collect();
    if sep_nums.len() == 3 {
        let (y, m, d) = (sep_nums[0], sep_nums[1], sep_nums[2]);
        let yr_ok = (1920..=max_yr).contains(&y) || y <= 99;
        return yr_ok && (1..=12).contains(&m) && (1..=31).contains(&d);
    }
    if digits.len() == 8 {
        let y: u16 = digits[..4].parse().unwrap_or(0);
        let m: u8 = digits[4..6].parse().unwrap_or(0);
        let d: u8 = digits[6..8].parse().unwrap_or(0);
        return (1920..=max_yr).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d);
    }
    if digits.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | '.' | '/')) {
        let m: u8 = digits[2..4].parse().unwrap_or(0);
        let d: u8 = digits[4..6].parse().unwrap_or(0);
        return (1..=12).contains(&m) && (1..=31).contains(&d);
    }
    false
}

pub(super) fn validate_resident_id_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() || has_mask_symbol(trimmed) || has_statutory_cell_noise(trimmed) {
        return false;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | ' '))
    {
        return false;
    }
    let digits: Vec<u8> = trimmed
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    if digits.len() != 13 {
        return false;
    }
    let mm = digits[2] * 10 + digits[3];
    let dd = digits[4] * 10 + digits[5];
    (1..=12).contains(&mm) && (1..=31).contains(&dd) && (1..=8).contains(&digits[6])
}

pub(super) fn validate_bank_account_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.len() < 10
        || has_mask_symbol(trimmed)
        || has_statutory_cell_noise(trimmed)
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ' '))
    {
        return false;
    }
    let digits = trimmed.bytes().filter(u8::is_ascii_digit).count();
    (10..=16).contains(&digits) && !validate_birth_date_cell(trimmed)
}

pub(super) fn validate_passport_or_license_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.len() < 8 || has_mask_symbol(trimmed) || has_statutory_cell_noise(trimmed) {
        return false;
    }
    let b = trimmed.as_bytes();
    if trimmed.len() == 9
        && matches!(b[0], b'M' | b'S' | b'R' | b'G' | b'D')
        && b[1..].iter().filter(|x| x.is_ascii_digit()).count() >= 7
        && b[1..].iter().all(u8::is_ascii_alphanumeric)
    {
        return true;
    }
    let digits = trimmed.bytes().filter(u8::is_ascii_digit).count();
    trimmed.contains('-') && (10..=12).contains(&digits)
}

pub(super) fn validate_salary_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() || has_mask_symbol(trimmed) || has_statutory_cell_noise(trimmed) {
        return false;
    }
    let without_unit = trimmed
        .strip_suffix("억원")
        .or_else(|| trimmed.strip_suffix("만원"))
        .or_else(|| trimmed.strip_suffix("천원"))
        .or_else(|| trimmed.strip_suffix("원"))
        .unwrap_or(trimmed);
    let has_large_ko_unit =
        trimmed.ends_with("만원") || trimmed.ends_with("천원") || trimmed.ends_with("억원");
    let body = without_unit
        .trim()
        .trim_start_matches(['₩', '$', '\\', '￥']);
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit() || matches!(b, b',' | b'.')) {
        return false;
    }
    let digits = body.bytes().filter(u8::is_ascii_digit).count();
    if has_large_ko_unit {
        digits >= 2
    } else {
        digits >= 6
    }
}

pub(super) fn validate_health_insurance_cell(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.len() < 8
        || has_mask_symbol(trimmed)
        || has_statutory_cell_noise(trimmed)
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ' '))
    {
        return false;
    }
    let digits = trimmed.bytes().filter(u8::is_ascii_digit).count();
    (8..=12).contains(&digits)
}

pub(super) fn validate_hr_cell_by_kind(kind: ColKind, raw: &str) -> bool {
    match kind {
        ColKind::ResidentId => validate_resident_id_cell(raw),
        ColKind::BankAccount => validate_bank_account_cell(raw),
        ColKind::PassportOrLicense => validate_passport_or_license_cell(raw),
        ColKind::HealthInsurance => validate_health_insurance_cell(raw),
        ColKind::Salary => validate_salary_cell(raw),
        ColKind::BirthDate => validate_birth_date_cell(raw),
        ColKind::Address => validate_address_cell(raw),
        ColKind::EvalGrade => validate_eval_grade_cell(raw),
        ColKind::None | ColKind::Identity | ColKind::EmployeeId | ColKind::Contact => false,
    }
}

fn is_dummy_phone_body(digits: &str) -> bool {
    let body = &digits[3..];
    if body.is_empty() || body.bytes().all(|b| b == body.as_bytes()[0]) {
        return true;
    }
    if matches!(
        body,
        "12345678" | "12341234" | "56781234" | "00001234" | "12340000" | "1234567" | "0000000"
    ) {
        return true;
    }
    if digits.len() == 11 {
        let mid = &digits[3..7];
        let tail = &digits[7..11];
        if mid == "0000" || tail == "0000" {
            return true;
        }
    }
    false
}

pub(super) fn extract_valid_kr_mobile(raw: &str) -> Option<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.len() < 10
        || trimmed.len() > 48
        || trimmed
            .chars()
            .any(|c| matches!(c, '*' | 'x' | 'X' | '?' | '○' | '◯' | '●' | '□' | '■'))
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for i in 0..bytes.len().saturating_sub(9) {
        if bytes[i] == b'0' && bytes[i + 1] == b'1' && matches!(bytes[i + 2], b'0' | b'1' | b'6'..=b'9')
        {
            if i > 0 && bytes[i - 1].is_ascii_digit() {
                continue;
            }
            let mut digits = Zeroizing::new(String::with_capacity(11));
            for &b in &bytes[i..] {
                if b.is_ascii_digit() {
                    digits.push(b as char);
                    if digits.len() > 11 {
                        break;
                    }
                } else if !matches!(b, b'-' | b'.' | b' ' | b')' | b'(') {
                    break;
                }
            }
            if matches!(digits.len(), 10 | 11) && !is_dummy_phone_body(&digits) {
                return Some(digits);
            }
        }
    }
    None
}

pub(crate) fn mask_person_name(raw: &str) -> String {
    let core = raw.trim().split(['(', '[']).next().unwrap_or(raw).trim();
    let chars: Vec<char> = core.chars().collect();
    if chars.iter().all(|c| is_hangul_syllable(*c)) {
        match chars.len() {
            0 => "****".to_string(),
            1 => "*".to_string(),
            2 => format!("{}*", chars[0]),
            3 => format!("{}*{}", chars[0], chars[2]),
            n => format!("{}**{}", chars[0], chars[n - 1]),
        }
    } else if chars.len() > 2 {
        format!("{}{}***", chars[0], chars[1])
    } else {
        "***".to_string()
    }
}

pub(crate) fn mask_mobile_phone(digits: &str) -> String {
    if digits.len() >= 10 {
        let head = &digits[..3];
        let tail = &digits[digits.len() - 4..];
        format!("{head}-****-{tail}")
    } else {
        "010-****-****".to_string()
    }
}
