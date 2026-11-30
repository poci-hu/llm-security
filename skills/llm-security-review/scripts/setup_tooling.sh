#!/usr/bin/env bash
# Prints the path to a runnable gguf-radar binary. Preference order:
#   1. an existing gguf-radar on PATH (user already installed it however they like)
#   2. a private cached venv created on first use (never touches the system env,
#      so externally-managed PEP 668 Pythons never get in the way)
# Usage:  RADAR="$("$(dirname SKILL)/scripts/setup_tooling.sh")"  (or just $(...) inside a scan step)
set -euo pipefail

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${LLM_SECURITY_REVIEW_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/llm-security-review}"
BIN="$CACHE_DIR/venv/bin/gguf-radar"

if command -v gguf-radar >/dev/null 2>&1; then
  command -v gguf-radar
  exit 0
fi

if [ ! -x "$BIN" ]; then
  mkdir -p "$CACHE_DIR"
  python3 -m venv "$CACHE_DIR/venv"
  "$CACHE_DIR/venv/bin/pip" install --quiet -r "$SKILL_DIR/requirements.txt"
fi

echo "$BIN"
