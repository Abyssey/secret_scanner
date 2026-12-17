use super::*;
use std::path::Path;

fn scan_doc(file_name: &str, text: &str, include_pii: bool) -> Vec<RawFinding> {
    let engine = RuleEngine::new();
    let opts = TextScanOptions {
        section_label: None,
        file_size: text.len() as u64,
        allow_wide_memo: false,
        custom_keywords: &[],
        include_test_files: false,
        include_pii,
    };
    engine.scan_text_with_options(Path::new(file_name), text, &opts)
}

#[test]
fn detects_pre_and_post_2020_rrn_with_kisa_masking_and_rejects_noise() {
    // 1. Pre-2020 valid Mod-11 unlabeled RRN in a user document -> Critical & KISA masked
    let unlabeled = "메모 내용\n900514-1482913\n";
    let hits = scan_doc("/tmp/pc/memo.txt", unlabeled, true);
    assert_eq!(hits.len(), 1, "expected 1 hit, got {hits:#?}");
    assert_eq!(hits[0].category, FindingCategory::PersonalInfo);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert_eq!(hits[0].rule_id, "pii.resident_reg_no");
    assert_eq!(hits[0].masked_match, "900514-*******");
    assert!(!hits[0].masked_match.contains("1482913"));

    // 2. Post-2020-10 random RRN without Mod-11: rejected without context, detected with +-300 proximity
    let post2020_unlabeled = "송장 추적번호 210512-3849201 확인";
    assert!(
        scan_doc("/tmp/pc/order.txt", post2020_unlabeled, true).is_empty(),
        "post-2020 random digits without RRN context must not trigger"
    );
    let post2020_multiline = "부양가족 주민등록번호:\n  210512-3849201\n";
    let post_hits = scan_doc("/tmp/pc/tax.txt", post2020_multiline, true);
    assert_eq!(post_hits.len(), 1, "expected post-2020 hit: {post_hits:#?}");
    assert_eq!(post_hits[0].masked_match, "210512-*******");

    // 3. Invalid calendar date (Feb 30) & bad Mod-11 pre-2020 unlabeled rejected
    assert!(scan_doc("/tmp/pc/bad.txt", "900230-1482913\n900514-1482919\n", true).is_empty());

    // 4. Negative context suppresses pre-2020 RRN-shaped order ID
    let neg = "운송장 번호: 900514-1482913";
    assert!(scan_doc("/tmp/pc/ship.txt", neg, true).is_empty());
}

#[test]
fn rejects_korean_corporate_registration_number_false_positives() {
    // Valid CRN (110111 registry prefix + CRN [1,2] checksum) -> must NOT match RRN!
    let corp_doc = "(주)가나다라 법인등록번호: 110111-1482910\n거래처 번호 110111-1482910\n";
    let hits = scan_doc("/tmp/pc/contract.txt", corp_doc, true);
    assert!(hits.is_empty(), "CRN must not false-positive as RRN: {hits:#?}");
}

#[test]
fn detects_valid_foreigner_reg_no_and_enforces_even_agency_plus_2() {
    let valid_frn = "920315-5147291";
    let hits = scan_doc("/tmp/pc/hr.txt", valid_frn, true);
    assert_eq!(hits.len(), 1, "expected valid FRN hit: {hits:#?}");
    assert_eq!(hits[0].rule_id, "pii.foreigner_reg_no");
    assert_eq!(hits[0].masked_match, "920315-*******");

    // Odd 8th/9th agency code (13 is odd) -> rejected without label
    let odd_agency = "920315-5137299";
    assert!(scan_doc("/tmp/pc/hr.txt", odd_agency, true).is_empty());
}

#[test]
fn detects_cards_accounts_passports_driver_licenses_and_health_insurance() {
    let doc = "\
법인카드 9410-3827-4619-2837\n\
잘못된카드 9410-3827-4619-2830\n\
신한은행 급여계좌: 110-482-910472\n\
전화번호: 010-1234-5678\n\
사업자번호: 123-45-67890\n\
차세대 여권번호: M452B8193\n\
혼동문자 제외테스트 여권: M452I8193\n\
운전면허번호: 28-24-482910-02\n\
미존재지역코드 운전면허: 27-24-482910-02\n\
건강보험증 기호: 2-1000274322\n";
    let hits = scan_doc("/tmp/pc/personal_pack.txt", doc, true);
    let ids: Vec<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
    assert!(ids.contains(&"pii.payment_card"), "{ids:?}");
    assert!(ids.contains(&"pii.bank_account"), "{ids:?}");
    assert!(ids.contains(&"pii.passport_no"), "{ids:?}");
    assert!(ids.contains(&"pii.driver_license"), "{ids:?}");
    assert!(ids.contains(&"pii.health_insurance_no"), "{ids:?}");
    assert_eq!(hits.len(), 5, "unexpected extra/missing hits: {hits:#?}");

    let card = hits.iter().find(|h| h.rule_id == "pii.payment_card").unwrap();
    assert_eq!(card.masked_match, "9410-38**-****-2837");
    let passport = hits.iter().find(|h| h.rule_id == "pii.passport_no").unwrap();
    assert_eq!(passport.masked_match, "M45****93");
    let dl = hits.iter().find(|h| h.rule_id == "pii.driver_license").unwrap();
    assert_eq!(dl.masked_match, "28-24-******-02");

    // Source code file suppresses unlabeled card/RRN constants
    let code = "const CARD: &str = \"9410-3827-4619-2837\";\nconst D: &str = \"900514-1482913\";\n";
    assert!(scan_doc("/tmp/repo/constants.rs", code, true).is_empty());
}

#[test]
fn employee_roster_and_hr_profile_precision_thresholds() {
    // 1. 2-person business contact table -> MUST NOT trigger (< 3 rows, no sensitive HR col)
    let two_person = "담당자 안내\n성명\t부서\t휴대폰\n김철수\t총무팀\t010-2345-6789\n이영희\t보안팀\t010-8765-4321\n";
    assert!(
        scan_doc("/tmp/pc/meeting.csv", two_person, true).is_empty(),
        "2-person business contact table must be ignored"
    );

    // 2. 3-person emergency roster -> Critical!
    let three_person = "성명,부서,휴대폰\n김철수,개발팀,010-2345-6789\n이영희,보안팀,010-8765-4321\n박민준,인사팀,010-5555-7777\n";
    let roster_hits = scan_doc("/tmp/pc/비상연락망.csv", three_person, true);
    assert_eq!(roster_hits.len(), 1, "expected 1 roster hit: {roster_hits:#?}");
    assert_eq!(roster_hits[0].rule_id, "pii.employee_roster_table");
    assert_eq!(roster_hits[0].severity, Severity::Critical);
    assert!(roster_hits[0].masked_match.contains("김*수"));
    assert!(roster_hits[0].masked_match.contains("010-****-6789"));
    assert!(!roster_hits[0].masked_match.contains("김철수"));

    // 3. Sensitive HR column (연봉 / 생년월일) -> triggers immediately from 1 row!
    let one_hr_row = "사번 | 성명 | 생년월일 | 연봉\nEMP1024 | 남궁민수 | 1991-04-20 | 72000000\n";
    let hr_hits = scan_doc("/tmp/pc/hr_bonus.md", one_hr_row, true);
    assert_eq!(hr_hits.len(), 1, "expected 1 HR table hit: {hr_hits:#?}");
    assert_eq!(hr_hits[0].rule_id, "pii.hr_sensitive_table");
    assert_eq!(hr_hits[0].severity, Severity::Critical);
    assert!(hr_hits[0].masked_match.contains("남**수"));

    // 4. IT table with '이메일주소' or '서버주소' -> MUST NOT trigger
    let it_table = "성명\t부서\t이메일주소\t서버주소\n김철수\t인프라\tkim@corp.internal\t10.10.1.5\n";
    assert!(scan_doc("/tmp/pc/accounts.tsv", it_table, true).is_empty());

    // 5. Email signature (Name + Mobile) -> 0 hits; Vertical resume profile -> Critical
    let sig = "성명: 홍길동\n연락처: 010-1234-5678\n이메일: hong@corp.internal\n";
    assert!(scan_doc("/tmp/pc/mail.eml", sig, true).is_empty());

    let resume = "이력서\n성명: 박지민\n생년월일: 1993-08-19\n휴대폰: 010-9876-5432\n자택주소: 서울시 서초구 사평대로 100\n";
    let prof_hits = scan_doc("/tmp/pc/이력서.txt", resume, true);
    assert_eq!(prof_hits.len(), 1, "expected vertical HR profile: {prof_hits:#?}");
    assert_eq!(prof_hits[0].rule_id, "pii.hr_profile_document");
    assert!(prof_hits[0].masked_match.contains("박*민"));

    // 6. Disabling include_pii suppresses all PII rules
    assert!(scan_doc("/tmp/pc/이력서.txt", resume, false).is_empty());
    assert!(scan_doc("/tmp/pc/hr.txt", "900514-1482913", false).is_empty());
}

#[test]
fn filename_pii_detection_respects_toggle_and_templates() {
    let engine = RuleEngine::new();
    let hit = engine
        .scan_filename_with_options(Path::new("/tmp/pc/주민등록증사본.jpg"), true)
        .expect("should flag ID card scan image filename");
    assert_eq!(hit.rule_id, "pii.personal_doc_filename");
    assert_eq!(hit.category, FindingCategory::PersonalInfo);
    assert_eq!(hit.severity, Severity::High);

    assert!(
        engine
            .scan_filename_with_options(Path::new("/tmp/pc/홍길동_운전면허증.jpg"), true)
            .is_some()
    );
    assert!(
        engine
            .scan_filename_with_options(Path::new("/tmp/pc/2026_연봉계약서.pdf"), true)
            .is_some()
    );
    assert!(
        engine
            .scan_filename_with_options(Path::new("/tmp/pc/연봉계약서_양식.docx"), true)
            .is_none()
    );
    assert!(
        engine
            .scan_filename_with_options(Path::new("/tmp/pc/주민등록증사본.jpg"), false)
            .is_none()
    );
    assert!(
        engine
            .scan_filename_with_options(Path::new("/tmp/pc/비상연락망_양식.xlsx"), true)
            .is_none()
    );
}

#[test]
fn prefilter_and_compact_formats_cover_short_keywords_and_reject_noise() {
    for trigger in [
        "성명,부서,휴대폰",
        "우리은행 계좌: 1002-123-456789",
        "카드: 9410382746192837",
        "주민: 9005141482913",
        "서울-24-482910-02",
        "성명\t김철수\t급여\t80000000",
    ] {
        assert!(
            crate::rules::has_pii_prefilter_bytes(trigger.as_bytes()),
            "expected prefilter hit for {trigger:?}"
        );
    }

    let positives = "\
우리은행 계좌: 1002-123-456789\n\
신한은행 110482910472\n\
급여계좌: 1002123456789\n\
새마을금고 9002-1234-5678-1\n\
카드: 9410382746192837\n\
법인카드 9410 3827 4619 2837\n\
주민: 9005141482913\n\
서울-24-482910-02\n";
    let hits = scan_doc("/tmp/pc/short_kws.txt", positives, true);
    let banks = hits.iter().filter(|h| h.rule_id == "pii.bank_account").count();
    let cards = hits.iter().filter(|h| h.rule_id == "pii.payment_card").count();
    let rrns = hits.iter().filter(|h| h.rule_id == "pii.resident_reg_no").count();
    let dls = hits.iter().filter(|h| h.rule_id == "pii.driver_license").count();
    assert_eq!(banks, 4, "expected 4 bank accounts: {hits:#?}");
    assert_eq!(cards, 2, "expected 2 cards (compact + space): {hits:#?}");
    assert_eq!(rrns, 1, "expected 1 compact rrn: {hits:#?}");
    assert_eq!(dls, 1, "expected 1 regional DL: {hits:#?}");

    let rrn_en = scan_doc("/tmp/pc/rrn_en.txt", "rrn: 9005141482913\n", true);
    assert_eq!(rrn_en.len(), 1, "expected rrn lowercase keyword hit: {rrn_en:#?}");

    let false_positives = "\
2400\n1234\n5678\n9010\n\
9410 3827 4619 2837\n\
급여계좌 생성시각 20261216143022\n\
신한은행 문의 01012345678\n\
계좌번호 예시 110482910472\n";
    let fp_hits = scan_doc("/tmp/pc/noise.txt", false_positives, true);
    assert!(fp_hits.is_empty(), "expected zero FPs, got: {fp_hits:#?}");
}

#[test]
fn four_column_profile_and_hwp_cell_per_line_rosters() {
    let four_col_profile = "\
이력서\n\
성명\t홍길동\t생년월일\t1990-05-14\n\
휴대폰\t010-1234-5678\t자택주소\t서울시 서초구 사평대로 100\n";
    let prof_hits = scan_doc("/tmp/pc/profile_4col.docx", four_col_profile, true);
    assert_eq!(prof_hits.len(), 1, "expected 4-col HR profile hit: {prof_hits:#?}");
    assert_eq!(prof_hits[0].rule_id, "pii.hr_profile_document");
    assert!(prof_hits[0].masked_match.contains("홍*동"));
    assert!(!prof_hits[0].masked_match.contains("홍길동"));

    let cell_per_line_3 = "\
성명\n부서\n휴대폰\n\
김철수\n개발팀\n010-2345-6789\n\
이영희\n보안팀\n010-8765-4321\n\
박민준\n인사팀\n010-5555-7777\n";
    let hwp_hits = scan_doc("/tmp/pc/emergency.hwp", cell_per_line_3, true);
    assert_eq!(hwp_hits.len(), 1, "expected 3-row cell-per-line roster: {hwp_hits:#?}");
    assert_eq!(hwp_hits[0].rule_id, "pii.employee_roster_table");
    assert!(hwp_hits[0].masked_match.contains("김*수"));

    let cell_per_line_2 = "\
성명\n부서\n휴대폰\n\
김철수\n총무팀\n010-2345-6789\n\
이영희\n보안팀\n010-8765-4321\n";
    assert!(scan_doc("/tmp/pc/meeting.hwp", cell_per_line_2, true).is_empty());
}

#[test]
fn statutory_forms_audit_reports_and_single_poc_tables_do_not_false_positive() {
    // 1. Statutory blank form table with admin nouns / blank address hints -> 0 hits
    let blank_form = "\
신청인\t법인명\t주소\n\
대표자\t작성방법\t시·군·구 도로명주소 기재\n";
    assert!(
        scan_doc("/tmp/pc/체육시설_설치이용_법률_시행규칙.md", blank_form, true).is_empty(),
        "blank statutory form must not trigger"
    );

    // Single-row address table without strong numeric HR -> 0 hits
    let single_addr_row = "성명 | 부서 | 주소\n홍길동 | 총무팀 | 서울시 서초구 사평대로 100\n";
    assert!(
        scan_doc("/tmp/pc/office_guide.md", single_addr_row, true).is_empty(),
        "single address row without numeric HR must require >= 2 rows"
    );

    // True 2-row distinct-person HR address table -> Critical hit
    let two_addr_rows = "\
성명 | 부서 | 주소\n\
김철수 | 개발팀 | 서울시 서초구 사평대로 100\n\
이영희 | 보안팀 | 경기도 성남시 분당구 판교역로 10\n";
    let addr_hits = scan_doc("/tmp/pc/hr_addresses.csv", two_addr_rows, true);
    assert_eq!(addr_hits.len(), 1, "expected 2-row HR address table hit: {addr_hits:#?}");
    assert_eq!(addr_hits[0].rule_id, "pii.hr_sensitive_table");

    // 2. Audit/incident report tables with masked names / dummy phones / repeated POC -> 0 hits
    let masked_audit = "\
성명\t부서\t휴대폰\n\
홍*동\t운영팀\t010-2345-6789\n\
김○○\t개발팀\t010-8765-4321\n\
박○준\t보안팀\t010-5555-7777\n";
    assert!(
        scan_doc("/tmp/pc/취약점보고서_마스킹.csv", masked_audit, true).is_empty(),
        "masked identities must not trigger roster table"
    );

    let dummy_phones_audit = "\
성명,부서,휴대폰\n\
김철수,운영팀,010-1234-5678\n\
이영희,개발팀,010-0000-0000\n\
박민준,보안팀,010-1234-1234\n";
    assert!(
        scan_doc("/tmp/pc/취약점보고서_더미번호.csv", dummy_phones_audit, true).is_empty(),
        "dummy/sequential mobile patterns must not trigger roster table"
    );

    let repeated_poc = "\
성명,항목,휴대폰\n\
홍길동,유출건1,010-2345-6789\n\
홍길동,유출건2,010-2345-6789\n\
홍길동,유출건3,010-2345-6789\n";
    assert!(
        scan_doc("/tmp/pc/점검결과_단일담당자.csv", repeated_poc, true).is_empty(),
        "repeated single POC rows must not trigger roster table"
    );

    // 3. Eval-grade column requires real grade tokens & >= 2 rows (unless paired with birth/salary)
    let non_grade_status = "성명 | 인사평가\n홍길동 | 제출완료\n이영희 | 미조치\n";
    assert!(scan_doc("/tmp/pc/status_check.md", non_grade_status, true).is_empty());

    let one_grade_only = "성명 | 인사평가\n홍길동 | A+\n";
    assert!(scan_doc("/tmp/pc/one_grade.md", one_grade_only, true).is_empty());

    let grade_with_birth = "성명 | 생년월일 | 인사평가\n홍길동 | 1990-05-14 | A+\n";
    let eval_hits = scan_doc("/tmp/pc/eval_with_birth.csv", grade_with_birth, true);
    assert_eq!(eval_hits.len(), 1, "expected 1 HR hit when eval grade paired with birth date: {eval_hits:#?}");
}

#[test]
fn detects_slash_card_driver_and_spaced_headers_while_ignoring_blank_statutory_forms() {
    let slash_memo = "법인카드/9410-3827-4619-2837/비자\n주민번호/900514-1482913/확인\n";
    let slash_hits = scan_doc("/tmp/pc/slash_memo.txt", slash_memo, true);
    assert!(
        slash_hits.iter().any(|h| h.rule_id == "pii.payment_card"),
        "slash-delimited card must be detected: {slash_hits:#?}"
    );
    assert!(
        slash_hits.iter().any(|h| h.rule_id == "pii.resident_reg_no"),
        "slash-delimited RRN must be detected: {slash_hits:#?}"
    );

    let url_card = "https://cdn.example.com/assets/9410-3827-4619-2837/thumb.png\n";
    assert!(
        scan_doc("/tmp/pc/urls.txt", url_card, true).is_empty(),
        "card digits inside URL path must remain suppressed"
    );

    let spaced_long_card = format!("card {}4532 0151 1283 0366\n", "note ".repeat(180));
    let long_card_hits = scan_doc("/tmp/pc/long_card.txt", &spaced_long_card, true);
    assert!(
        long_card_hits.iter().any(|h| h.rule_id == "pii.payment_card"),
        "spaced card within 2048B line context must be detected: {long_card_hits:#?}"
    );

    assert!(
        super::pii_prefilter::has_pii_prefilter_bytes(b"driver 282448291002"),
        "driver Track-A prefilter token must trigger"
    );
    let driver_hits = scan_doc("/tmp/pc/dl.txt", "driver license 28-24-482910-02\n", true);
    assert!(
        driver_hits.iter().any(|h| h.rule_id == "pii.driver_license"),
        "driver license context must trigger: {driver_hits:#?}"
    );

    let justified_ko = "성 명 | 생 년 월 일 | 휴 대 폰\n김철수 | 1990-05-14 | 010-2345-6789\n이영희 | 1992-07-11 | 010-8765-4321\n";
    let justified_hits = scan_doc("/tmp/pc/justified.txt", justified_ko, true);
    assert!(
        !justified_hits.is_empty(),
        "justified Korean tabular PII headers must be detected: {justified_hits:#?}"
    );

    let spaced_en = "Employee Name,Department,Phone-Number\n김철수,개발팀,010-2345-6789\n이영희,보안팀,010-8765-4321\n박민준,인사팀,010-5555-7777\n";
    let spaced_en_hits = scan_doc("/tmp/pc/spaced_en.csv", spaced_en, true);
    assert!(
        !spaced_en_hits.is_empty(),
        "spaced English tabular PII headers must be detected: {spaced_en_hits:#?}"
    );

    let statutory_blank = "\
[별지 제17호서식]\n\
성명(법인명) | | 생년월일 |\n\
상호(명칭) | | 전화번호 |\n\
업종 | 당구장 | 개업일 |\n\
수수료 | 20,000원 | | 비고\n\
210mm×297mm[백상지(80g/㎡)]\n";
    let blank_hits = scan_doc("/tmp/pc/법령_서식.txt", statutory_blank, true);
    assert!(
        blank_hits.is_empty(),
        "blank Korean statutory form with facility nouns must produce 0 findings: {blank_hits:#?}"
    );
}
