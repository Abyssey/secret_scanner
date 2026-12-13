#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

export PATH="${HOME}/.local/bin:${PATH}"

echo "[1/6] Running cargo test --all-targets..."
cargo test --all-targets

echo "[2/6] Running cargo clippy --all-targets -- -D warnings..."
cargo clippy --all-targets -- -D warnings

echo "[3/6] Building Linux release binary..."
cargo build --release

mkdir -p dist
cp target/release/local-secret-audit dist/local-secret-audit

echo "[4/6] Cross-compiling Windows x86_64 .exe..."
WIN_BUILT=0
if command -v zig >/dev/null 2>&1; then
  rustup target add x86_64-pc-windows-gnullvm >/dev/null 2>&1 || true
  if CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER="${ROOT_DIR}/scripts/zig-cc-win.sh" \
     cargo build --release --target x86_64-pc-windows-gnullvm; then
    cp target/x86_64-pc-windows-gnullvm/release/local-secret-audit.exe dist/local-secret-audit.exe
    WIN_BUILT=1
  fi
fi

if [[ "${WIN_BUILT}" -eq 0 ]]; then
  echo "error: failed to cross-compile Windows .exe via x86_64-pc-windows-gnullvm + zig cc" >&2
  exit 1
fi

echo "[5/6] Auditing compiled ELF & PE32+ binary import tables (zero outbound connect / zero file delete)..."
if nm -D dist/local-secret-audit | grep -E " (connect|sendto|getaddrinfo|unlink|unlinkat|rmdir)(@|$)"; then
  echo "SECURITY AUDIT FAILED: Linux ELF imports forbidden outbound/delete symbol!" >&2
  exit 1
fi
if objdump -p dist/local-secret-audit.exe | grep -E "^\s+[0-9a-f]+\s+<none>\s+[0-9a-f]+\s+(connect|WSAConnect|sendto|WSASendTo|getaddrinfo|GetAddrInfoW|WinHttpOpen|InternetOpenW|DeleteFileW|DeleteFileA|RemoveDirectoryW|CryptUnprotectData)$"; then
  echo "SECURITY AUDIT FAILED: Windows PE32+ imports forbidden outbound/delete/DPAPI symbol!" >&2
  exit 1
fi
echo "  -> Verified: 0 outbound connect/DNS symbols and 0 file-delete/DPAPI symbols in both binaries."

echo "[6/6] Generating dist/SHA256SUMS.txt..."
(
  cd dist
  sha256sum local-secret-audit local-secret-audit.exe > SHA256SUMS.txt
)
cat dist/SHA256SUMS.txt
