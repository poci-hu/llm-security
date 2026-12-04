#!/usr/bin/env bash
# Prints the path to a runnable gguf-radar binary (stdout = the path, nothing
# else). Preference order:
#   1. an existing gguf-radar on PATH (user already installed it however they
#      like — its version is their call, served unmodified)
#   2. a private cached venv, created on first use and UPGRADED whenever its
#      gguf-radar drifts from the requirements.txt pin (never touches the
#      system env, so externally-managed PEP 668 Pythons never get in the way)
# Fails fast with a named cause on stderr — never silently serves a stale
# engine, never dies with a bare "command not found". Success is confirmed on
# stderr too ("gguf-radar ready — <path>"), so the log always says what
# happened even when stdout is captured into a variable.
# Usage:  RADAR="$(bash .../setup_tooling.sh)"   (skill installers strip the
#         executable bit, so always invoke via bash; check $? before using
#         $RADAR — on failure stdout is empty and stderr names the cause)
# Exit:   0 = path on stdout; 1 = unresolved (cause on stderr).
set -euo pipefail

die() { printf 'setup_tooling: %s\n' "$1" >&2; exit 1; }

ready() { # $1 = resolved path: confirm on stderr, deliver the path on stdout
  printf 'setup_tooling: gguf-radar ready — %s\n' "$1" >&2
  echo "$1"
}

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${LLM_SECURITY_REVIEW_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/llm-security-review}"
VENV_DIR="$CACHE_DIR/venv"
BIN="$VENV_DIR/bin/gguf-radar"
REQS="$SKILL_DIR/requirements.txt"

if command -v gguf-radar >/dev/null 2>&1; then
  ready "$(command -v gguf-radar)"
  exit 0
fi

command -v python3 >/dev/null 2>&1 \
  || die "python3 not found — the engine needs Python >= 3.10. Install one (brew install python / pyenv install 3.12 / python.org), or continue without the engine and mark its findings pending."

if ! PYMIN="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2]); sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null)"; then
  die "python3 is ${PYMIN:-<unknown>} — too old: gguf-radar needs >= 3.10. Upgrade (brew upgrade python / pyenv install 3.12), or continue without the engine and mark its findings pending."
fi

PIN="$(sed -n 's/^[^#[:space:]]*==//p' "$REQS" | head -n1)"
[ -n "$PIN" ] || die "no 'package==version' pin found in $REQS"

installed() {
  "$VENV_DIR/bin/python" -c 'import importlib.metadata as m; print(m.version("gguf-radar"))' 2>/dev/null || true
}

HAVE="$(installed)"
if [ -x "$BIN" ] && [ "$HAVE" = "$PIN" ]; then
  ready "$BIN" # cached and current: fast path
  exit 0
fi

mkdir -p "$CACHE_DIR" || die "cannot create cache dir $CACHE_DIR (HOME unset? permissions?) — set LLM_SECURITY_REVIEW_CACHE to a writable path"
if [ ! -d "$VENV_DIR" ]; then
  printf 'setup_tooling: first run — creating venv in %s and installing gguf-radar==%s (needs network)...\n' \
    "$CACHE_DIR" "$PIN" >&2
  python3 -m venv "$VENV_DIR" \
    || die "venv creation failed in $CACHE_DIR (disk/permissions?) — retry, or fall back: python3 -m venv /tmp/scr && /tmp/scr/bin/pip install -r $REQS"
fi

if [ ! -x "$VENV_DIR/bin/pip" ]; then
  die "cached venv looks corrupt (no $VENV_DIR/bin/pip — dangling Python symlink?) — remove it and retry: rm -rf $VENV_DIR"
fi

if [ ! -x "$BIN" ] || [ "$(installed)" != "$PIN" ]; then
  printf 'setup_tooling: installing gguf-radar==%s into %s (cached venv had: %s)...\n' \
    "$PIN" "$VENV_DIR" "${HAVE:-nothing}" >&2
  "$VENV_DIR/bin/pip" install --quiet --retries 2 --timeout 30 -r "$REQS" \
    || die "pip install failed (network? locked-down box?) — retry later, or continue without the engine and mark its findings pending. Manual fallback: python3 -m venv /tmp/scr && /tmp/scr/bin/pip install -r $REQS"
fi

[ -x "$BIN" ] || die "install finished but $BIN is missing — corrupt venv? Remove it and retry: rm -rf $VENV_DIR"
ready "$BIN"
