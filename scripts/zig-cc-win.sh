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
skip_next=0
is_compile=0
for arg in "$@"; do
  if [[ "${skip_next}" -eq 1 ]]; then
    skip_next=0
    continue
  fi
  case "${arg}" in
    -c)
      is_compile=1
      filtered_args+=("${arg}")
      ;;
    -target|--target)
      skip_next=1
      ;;
    --target=*)
      ;;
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

if [[ "${is_compile}" -eq 0 ]]; then
  filtered_args+=("-lunwind")
fi

exec "${ZIG_BIN}" cc -target x86_64-windows-gnu "${filtered_args[@]}"
