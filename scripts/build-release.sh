#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

export PATH="${HOME}/.local/bin:${PATH}"

echo "[1/7] Building Astryx frontend & running astryx doctor..."
(
  cd "${ROOT_DIR}/frontend"
  npm run typecheck
  npm run build
  grep -q 'Pretendard-Regular.subset.woff2' dist/assets/app.css || {
    echo "error: Pretendard @font-face missing from dist/assets/app.css (check scanner.fonts.css)" >&2
    exit 1
  }
  for token in '--scanner-start' 'scanner-edge-start' 'scanner-edge-end'; do
    grep -q -- "${token}" dist/assets/app.css || {
      echo "error: dual-edge progress animation (${token}) missing from dist/assets/app.css (check scanner.fonts.css)" >&2
      exit 1
    }
  done
  grep -q 'inspector-backdrop-shrink' dist/assets/app.css || {
    echo "error: inspector shrinking header keyframes missing from dist/assets/app.css (check scanner.fonts.css)" >&2
    exit 1
  }
  npx astryx doctor --built .
)

echo "[2/7] Running cargo test --all-targets..."
cargo test --all-targets

echo "[3/7] Running cargo clippy --all-targets -- -D warnings..."
cargo clippy --all-targets -- -D warnings

echo "[4/7] Building Linux release binary..."
cargo build --release

mkdir -p dist
rm -f dist/secret-scanner dist/secret-scanner.exe dist/SHA256SUMS.txt
cp target/release/secret-scanner dist/secret-scanner

echo "[5/7] Cross-compiling Windows x86_64 .exe..."
WIN_BUILT=0
if command -v zig >/dev/null 2>&1; then
  rustup target add x86_64-pc-windows-gnullvm >/dev/null 2>&1 || true
  if CC_x86_64_pc_windows_gnullvm="${ROOT_DIR}/scripts/zig-cc-win.sh" \
     AR_x86_64_pc_windows_gnullvm="${ROOT_DIR}/scripts/zig-ar.sh" \
     CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER="${ROOT_DIR}/scripts/zig-cc-win.sh" \
     cargo build --release --target x86_64-pc-windows-gnullvm; then
    cp target/x86_64-pc-windows-gnullvm/release/secret-scanner.exe dist/secret-scanner.exe
    WIN_BUILT=1
  fi
fi

if [[ "${WIN_BUILT}" -eq 0 ]]; then
  echo "error: failed to cross-compile Windows .exe via x86_64-pc-windows-gnullvm + zig cc" >&2
  exit 1
fi

echo "[6/7] Auditing compiled ELF & PE32+ binary import tables (zero outbound connect / zero file delete)..."
if nm -D dist/secret-scanner | grep -E " (connect|sendto|getaddrinfo|unlink|unlinkat|rmdir)(@|$)"; then
  echo "SECURITY AUDIT FAILED: Linux ELF imports forbidden outbound/delete symbol!" >&2
  exit 1
fi
if objdump -p dist/secret-scanner.exe | grep -E "^\s+[0-9a-f]+\s+<none>\s+[0-9a-f]+\s+(connect|WSAConnect|sendto|WSASendTo|getaddrinfo|GetAddrInfoW|WinHttpOpen|InternetOpenW|DeleteFileW|DeleteFileA|RemoveDirectoryW|CryptUnprotectData)$"; then
  echo "SECURITY AUDIT FAILED: Windows PE32+ imports forbidden outbound/delete/DPAPI symbol!" >&2
  exit 1
fi
echo "  -> Verified: 0 outbound connect/DNS symbols and 0 file-delete/DPAPI symbols in both binaries."

echo "[7/7] Generating dist/SHA256SUMS.txt..."
(
  cd dist
  sha256sum secret-scanner secret-scanner.exe > SHA256SUMS.txt
)
cat dist/SHA256SUMS.txt
