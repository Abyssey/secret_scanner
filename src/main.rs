use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use secret_scanner::model::{FindingCategory, ScanPreset, ScanRequest, Severity};
use secret_scanner::reveal::open_url_in_browser;
use secret_scanner::rule_pack::RulePack;
use secret_scanner::rules::RuleEngine;
use secret_scanner::scanner::{ScannerEngine, configure_process_allocator};
use secret_scanner::web::LocalWebServer;

struct CliArgs {
    cli_mode: bool,
    preset: ScanPreset,
    paths: Vec<String>,
    keywords: Vec<String>,
    rules_path: Option<PathBuf>,
    include_encrypted: bool,
    include_pii: bool,
    include_test_files: bool,
    include_wide_memo: bool,
    json_output: bool,
    no_open: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut cfg = CliArgs {
        cli_mode: false,
        preset: ScanPreset::FullAudit,
        paths: Vec::new(),
        keywords: Vec::new(),
        rules_path: None,
        include_encrypted: true,
        include_pii: true,
        include_test_files: false,
        include_wide_memo: false,
        json_output: false,
        no_open: false,
        show_help: false,
        show_version: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cli" => cfg.cli_mode = true,
            "--no-encrypted" => cfg.include_encrypted = false,
            "--no-pii" => cfg.include_pii = false,
            "--include-tests" => cfg.include_test_files = true,
            "--wide-memo" => cfg.include_wide_memo = true,
            "--json" => cfg.json_output = true,
            "--no-open" => cfg.no_open = true,
            "-V" | "--version" => cfg.show_version = true,
            "-h" | "--help" => cfg.show_help = true,
            "--preset" => {
                let val = args.next().ok_or_else(|| {
                    "--preset 뒤에 값을 입력하세요 (full|wsl-env|quick|home|wsl)".to_string()
                })?;
                cfg.preset = match val.as_str() {
                    "full" => ScanPreset::FullAudit,
                    "wsl-env" => ScanPreset::WslEnvironment,
                    "quick" => ScanPreset::QuickAttackerTargets,
                    "home" => ScanPreset::FullHome,
                    "wsl" => ScanPreset::WslWindowsUsers,
                    other => return Err(format!("알 수 없는 프리셋입니다: {other}")),
                };
            }
            "--path" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--path 뒤에 폴더 또는 파일 경로를 입력하세요.".to_string())?;
                cfg.paths.push(val);
                cfg.preset = ScanPreset::CustomPaths;
            }
            "--keyword" => {
                let val = args.next().ok_or_else(|| {
                    "--keyword 뒤에 탐색할 시스템명·아이디를 입력하세요.".to_string()
                })?;
                for kw in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    cfg.keywords.push(kw.to_string());
                }
            }
            "--rules" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--rules 뒤에 TOML 룰 파일 경로를 입력하세요.".to_string())?;
                cfg.rules_path = Some(PathBuf::from(val));
            }
            other => return Err(format!("알 수 없는 옵션입니다: {other}")),
        }
    }
    Ok(cfg)
}

fn print_help() {
    println!(
        "Secret Scanner (secret-scanner v{}) — 오프라인·읽기 전용 로컬 비밀번호 및 암호화 파일 점검기\n\n\
         사용법:\n  \
           secret-scanner                 로컬 웹 대시보드 실행 (기본값)\n  \
           secret-scanner --cli [옵션]    터미널 CLI 모드로 즉시 스캔\n\n\
         옵션:\n  \
           --preset <full|wsl-env|quick|home|wsl>  스캔 범위 선택 (기본: full)\n  \
           --path <경로>                           특정 폴더/파일 스캔 (여러 번 지정 가능)\n  \
           --keyword <단어>           사내 시스템명·아이디 추가 탐색 (쉼표 구분/중복 가능)\n  \
           --rules <TOML>             외부 TOML 추가 탐지 룰 파일 지정\n  \
           --no-encrypted             암호화 파일 탐지 비활성화\n  \
           --no-pii                   개인정보·임직원 명부 탐지 비활성화\n  \
           --include-tests            개발 테스트 코드(tests/test_*.py 등)까지 포함 검사\n  \
           --wide-memo                추측성 메모 패턴까지 넓게 찾기 (오탐 포함)\n  \
           --json                     CLI 결과를 마스킹된 JSON으로 출력\n  \
           --no-open                  웹 모드에서 브라우저 자동 열기 비활성화\n  \
           -V, --version              버전 정보 표시\n  \
           -h, --help                 도움말 표시",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("오류: {err}");
            return ExitCode::from(1);
        }
    };

    if args.show_version {
        println!("secret-scanner v{}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    configure_process_allocator();

    let scanner = if let Some(ref rules_path) = args.rules_path {
        let mut pack = RulePack::builtin_default();
        match RulePack::from_file(rules_path) {
            Ok(extra) => {
                pack = pack.merge(extra);
                Arc::new(ScannerEngine::with_rules(RuleEngine::with_rule_pack(pack)))
            }
            Err(err) => {
                eprintln!("오류: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        Arc::new(ScannerEngine::new())
    };

    if args.cli_mode {
        let req = ScanRequest {
            preset: args.preset,
            custom_paths: args.paths,
            include_encrypted: args.include_encrypted,
            include_pii: args.include_pii,
            custom_keywords: args.keywords,
            include_test_files: args.include_test_files,
            include_wide_memo: args.include_wide_memo,
        };
        let snap = scanner.run_blocking_scan(req);
        if args.json_output {
            let rendered = serde_json::to_string_pretty(&snap).unwrap_or_else(|_| "{}".to_string());
            let _ = writeln!(std::io::stdout(), "{rendered}");
        } else {
            print_cli_report(&snap);
        }
        let has_actionable = snap.findings.iter().any(|f| f.severity != Severity::Info);
        return if has_actionable {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    let server = match LocalWebServer::start(Arc::clone(&scanner)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("로컬 웹 서버 시작 실패: {e}");
            return ExitCode::from(1);
        }
    };

    let url = server.entry_url();
    println!("==============================================================");
    println!(
        "  Secret Scanner v{} (secret-scanner)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  - 100% 오프라인 · 외부 전송 0% · 읽기 전용(자동 삭제 없음)");
    println!("  - 로컬 접속 주소: {url}");
    println!("  - 웹 화면의 [종료] 버튼 또는 Ctrl+C로 종료할 수 있습니다.");
    println!("==============================================================");

    if !args.no_open
        && let Err(e) = open_url_in_browser(&url)
    {
        eprintln!(
            "브라우저를 자동으로 열지 못했습니다({e}). 위 주소를 브라우저에 직접 열어주세요."
        );
    }

    server.wait_until_shutdown();
    ExitCode::SUCCESS
}

fn print_cli_report(snap: &secret_scanner::model::ScanSnapshot) {
    let mut stdout = std::io::stdout().lock();
    if writeln!(
        stdout,
        "[오프라인/읽기 전용] 검사 파일: {}개 | 소요: {}ms",
        snap.scanned_files, snap.elapsed_ms
    )
    .is_err()
    {
        return;
    }
    if let Some(err) = &snap.error_message {
        eprintln!("오류: {err}");
        return;
    }

    let actionable: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.category != FindingCategory::ManualReviewMemo)
        .collect();
    let memos: Vec<_> = snap
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::ManualReviewMemo)
        .collect();

    if writeln!(stdout, "\n=== 탐지된 주요 항목: {}건 ===", actionable.len()).is_err() {
        return;
    }
    for f in actionable {
        if writeln!(
            stdout,
            "[{}] {} ({}) | {}\n  경로: {}\n  증거(마스킹): {}",
            f.severity.label_ko(),
            f.rule_name,
            f.category.label_ko(),
            f.location,
            f.path,
            f.masked_match
        )
        .is_err()
        {
            return;
        }
    }

    if !memos.is_empty() {
        if writeln!(
            stdout,
            "\n=== 수동 확인 메모 (내용 미노출): {}건 ===",
            memos.len()
        )
        .is_err()
        {
            return;
        }
        for f in memos {
            if writeln!(stdout, "  - {} | {}", f.path, f.masked_match).is_err() {
                return;
            }
        }
    }
}
