#!/usr/bin/env python3
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def strip_rust_strings_and_find_comments(line: str) -> str | None:
    i = 0
    n = len(line)
    in_str = False
    escape = False
    while i < n:
        ch = line[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"' and not (i > 0 and line[i - 1] == "'" and i + 1 < n and line[i + 1] == "'"):
            in_str = True
            i += 1
            continue
        if line[i : i + 2] == "r#" or line[i : i + 2] == 'r"':
            hashes = 0
            j = i + 1
            while j < n and line[j] == "#":
                hashes += 1
                j += 1
            if j < n and line[j] == '"':
                end_seq = '"' + ("#" * hashes)
                end_pos = line.find(end_seq, j + 1)
                if end_pos != -1:
                    i = end_pos + len(end_seq)
                    continue
                return None
        if line[i : i + 2] == "//":
            return "//"
        if line[i : i + 2] == "/*":
            return "/*"
        i += 1
    return None


def check_zero_new_comments() -> list[str]:
    violations: list[str] = []
    proc = subprocess.run(
        ["git", "diff", "-U0", "HEAD", "--", "src/"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    current_file = ""
    current_line = 0
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
            continue
        if raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            current_line = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added = raw[1:]
            if current_file.endswith(".rs"):
                tok = strip_rust_strings_and_find_comments(added)
                if tok is not None:
                    violations.append(
                        f"FORBIDDEN COMMENT ({tok}) in added production line {current_file}:{current_line}: {added.strip()}"
                    )
            current_line += 1
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "src/"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for rel in untracked.stdout.splitlines():
        if rel.endswith(".rs"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            for idx, ln in enumerate(text.splitlines(), 1):
                tok = strip_rust_strings_and_find_comments(ln)
                if tok is not None:
                    violations.append(
                        f"FORBIDDEN COMMENT ({tok}) in new production file {rel}:{idx}: {ln.strip()}"
                    )
    return violations


def check_bottleneck_bans() -> list[str]:
    violations: list[str] = []

    web_mod = (ROOT / "src/web/mod.rs").read_text(encoding="utf-8")
    accept_pos = web_mod.find("listener.accept()")
    if accept_pos != -1 and '.name("ss-http"' in web_mod[accept_pos:]:
        violations.append(
            "BOTTLENECK BAN [src/web/mod.rs]: Per-connection thread spawn (`ss-http`) inside accept loop. "
            "Fix: Replace with a pre-spawned fixed worker pool draining a Mutex<VecDeque<TcpStream>> + Condvar queue."
        )

    routes = (ROOT / "src/web/routes.rs").read_text(encoding="utf-8")
    if 'send_json(stream, "200 OK", &*snap' in routes:
        violations.append(
            "BOTTLENECK BAN [src/web/routes.rs]: Uncached `send_json(..., &*snap)` re-serializes 5k findings on every request. "
            "Fix: Serve pre-serialized `Arc<[u8]>` cached JSON/gzip bytes from `CachedSnapshot` via `send_raw_bytes`."
        )

    scanner_mod = (ROOT / "src/scanner/mod.rs").read_text(encoding="utf-8")
    if ".iter()\n            .find(|f| f.id ==" in scanner_mod or ".iter().find(|f| f.id ==" in scanner_mod:
        violations.append(
            "BOTTLENECK BAN [src/scanner/mod.rs]: Linear O(N) scan in `lookup_finding_path`. "
            "Fix: Use cached binary-search `(id_num, index)` table on `CachedSnapshot`."
        )

    recheck = (ROOT / "src/scanner/recheck.rs").read_text(encoding="utf-8")
    if "p.exists()" in recheck:
        violations.append(
            "BOTTLENECK BAN [src/scanner/recheck.rs]: Sequential `p.exists()` before `read_file_stamp`/`fs::metadata` doubles syscalls. "
            "Fix: Consolidate into a single `fs::metadata(p)` probe executed in parallel via `rayon`."
        )

    for rel in ["src/web/routes.rs", "src/web/http.rs", "src/scanner/mod.rs", "src/scanner/recheck.rs"]:
        txt = (ROOT / rel).read_text(encoding="utf-8")
        if "thread::sleep" in txt:
            violations.append(
                f"BOTTLENECK BAN [{rel}]: `thread::sleep` prohibited on hot request/scan paths. "
                "Fix: Use Condvar/event notification."
            )

    return violations


def main() -> int:
    comment_errs = check_zero_new_comments()
    ban_errs = check_bottleneck_bans()
    all_errs = comment_errs + ban_errs
    if all_errs:
        for err in all_errs:
            print(err, file=sys.stderr)
        return 1
    print("GUARDRAILS PASS: 0 new comments in src/ diff, 0 bottleneck anti-patterns, layer checks active.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
