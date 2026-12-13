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

exec "${ZIG_BIN}" ar "$@"
