#!/usr/bin/env bash
set -euo pipefail

ZIG_BIN="$(command -v zig || true)"
if [[ -z "${ZIG_BIN}" && -x "${HOME}/.local/bin/zig" ]]; then
  ZIG_BIN="${HOME}/.local/bin/zig"
fi

if [[ -z "${ZIG_BIN}" ]]; then
  echo "error: zig binary not found in PATH or \$HOME/.local/bin/zig" >&2
  exit 1
fi

filtered_args=()
for arg in "$@"; do
  case "${arg}" in
    -nolibc|-Wl,-O1|--unwindlib=libunwind|-static-libgcc)
      ;;
    -lmsvcrt)
      filtered_args+=("-lucrtbase")
      ;;
    -lsynchronization)
      filtered_args+=("-lapi-ms-win-core-synch-l1-2-0")
      ;;
    *)
      filtered_args+=("${arg}")
      ;;
  esac
done

filtered_args+=("-lunwind")

exec "${ZIG_BIN}" cc -target x86_64-windows-gnu "${filtered_args[@]}"
