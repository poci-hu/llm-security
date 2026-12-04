#!/usr/bin/env bash
# Edge-case tests for skills/llm-security-review/scripts/setup_tooling.sh.
#
# The resolver's contract: stdout = binary path only; exit 0 = ready. Every
# failure must name its cause on stderr, so an agent never calls an empty
# $RADAR and a human never wonders why nothing happened.
#
#   T1  a gguf-radar on PATH wins, unmodified — their install, their call
#   T2  python3 missing      → non-zero exit + install guidance on stderr
#   T3  python3 < 3.10       → non-zero exit + names the 3.10 requirement
#   T4  stale cached venv    → upgraded to the requirements.txt pin
#   T5  cold start, empty cache → venv created, pin installed, path printed
#   T6  corrupt venv, no bin/pip → names corruption + rm -rf recovery hint
#
# Usage: bash tests/test_setup_tooling.sh
# T4 pip-installs twice (stale 0.1.4, then the pin): needs network, ~30-60 s.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$HERE/../skills/llm-security-review"
SCRIPT="$SKILL_DIR/scripts/setup_tooling.sh"
PIN="$(sed -n 's/^[^#[:space:]]*==//p' "$SKILL_DIR/requirements.txt" | head -n1)"

PASS=0
FAIL=0
ok()  { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n      %s\n' "$1" "$2"; }

# A PATH with just the binaries the script needs, so python3/gguf-radar can be
# simulated away. Symlinks resolve via the caller's full PATH.
fake_bin() {
  local dir="$1"
  mkdir -p "$dir"
  local b
  for b in bash dirname sed head grep mkdir; do
    command -v "$b" >/dev/null 2>&1 && ln -s "$(command -v "$b")" "$dir/$b"
  done
}

t1_path_binary_wins() {
  local tmp out rc
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/bin"
  printf '#!/bin/sh\necho radar-on-path\n' > "$tmp/bin/gguf-radar"
  chmod +x "$tmp/bin/gguf-radar"
  out="$(PATH="$tmp/bin:$PATH" LLM_SECURITY_REVIEW_CACHE="$tmp/cache" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  if [ "$rc" -eq 0 ] && [ "$out" = "$tmp/bin/gguf-radar" ] && [ ! -e "$tmp/cache/venv" ] \
    && grep -q 'ready' "$tmp/err"; then
    ok "T1 gguf-radar on PATH wins, no venv created, success confirmed on stderr"
  else
    bad "T1 gguf-radar on PATH wins" \
      "rc=$rc out='$out' venv=$([ -e "$tmp/cache/venv" ] && echo created || echo absent) err='$(cat "$tmp/err")'"
  fi
  rm -rf "$tmp"
}

t2_missing_python3() {
  local tmp out rc err
  tmp="$(mktemp -d)"
  fake_bin "$tmp/bin" # no python3, no gguf-radar in here
  out="$(PATH="$tmp/bin" LLM_SECURITY_REVIEW_CACHE="$tmp/cache" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  err="$(cat "$tmp/err")"
  if [ "$rc" -ne 0 ] && [ -z "$out" ] \
    && printf '%s' "$err" | grep -qi 'python3' \
    && printf '%s' "$err" | grep -Eqi 'brew|pyenv|python\.org'; then
    ok "T2 missing python3 → non-zero exit, empty stdout, install guidance on stderr"
  else
    bad "T2 missing python3" "rc=$rc out='$out' err='$err'"
  fi
  rm -rf "$tmp"
}

t3_old_python3() {
  local tmp out rc err
  tmp="$(mktemp -d)"
  fake_bin "$tmp/bin"
  # Shim: any python3 probe exits 1 → indistinguishable from "version too old".
  printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/python3"
  chmod +x "$tmp/bin/python3"
  out="$(PATH="$tmp/bin" LLM_SECURITY_REVIEW_CACHE="$tmp/cache" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  err="$(cat "$tmp/err")"
  if [ "$rc" -ne 0 ] && [ -z "$out" ] && printf '%s' "$err" | grep -q '3\.10'; then
    ok "T3 python3 < 3.10 → non-zero exit naming the 3.10 requirement"
  else
    bad "T3 python3 < 3.10" "rc=$rc out='$out' err='$err'"
  fi
  rm -rf "$tmp"
}

t4_stale_venv_upgrades() {
  local tmp out rc ver
  tmp="$(mktemp -d)"
  if ! python3 -m venv "$tmp/venv" >/dev/null 2>&1; then
    bad "T4 stale venv upgrade" "venv creation failed"
    rm -rf "$tmp"
    return
  fi
  # Simulate last week's cache: engine one release behind the pin.
  if ! "$tmp/venv/bin/pip" install --quiet gguf-radar==0.1.4 >/dev/null 2>&1; then
    bad "T4 stale venv upgrade" "pip install 0.1.4 failed (network?)"
    rm -rf "$tmp"
    return
  fi
  out="$(LLM_SECURITY_REVIEW_CACHE="$tmp" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  ver="$("$tmp/venv/bin/python" -c 'import importlib.metadata as m; print(m.version("gguf-radar"))' 2>/dev/null)"
  if [ "$rc" -eq 0 ] && [ "$out" = "$tmp/venv/bin/gguf-radar" ] && [ "$ver" = "$PIN" ]; then
    ok "T4 stale cached venv (0.1.4) upgraded to pin $PIN"
  else
    bad "T4 stale venv upgrade" \
      "rc=$rc out='$out' installed='$ver' want='$PIN' err='$(cat "$tmp/err")'"
  fi
  rm -rf "$tmp"
}

t5_cold_start_creates_venv() {
  local tmp out rc ver
  tmp="$(mktemp -d)"
  fake_bin "$tmp/bin"
  ln -s "$(command -v python3)" "$tmp/bin/python3" # real python3, no gguf-radar
  out="$(PATH="$tmp/bin" LLM_SECURITY_REVIEW_CACHE="$tmp/cache" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  ver="$("$tmp/cache/venv/bin/python" -c 'import importlib.metadata as m; print(m.version("gguf-radar"))' 2>/dev/null)"
  if [ "$rc" -eq 0 ] && [ "$out" = "$tmp/cache/venv/bin/gguf-radar" ] \
    && [ -x "$out" ] && [ "$ver" = "$PIN" ] && grep -q 'first run' "$tmp/err" \
    && grep -q 'ready' "$tmp/err"; then
    ok "T5 cold start creates the venv, installs the pin, confirms ready, says so"
  else
    bad "T5 cold start" "rc=$rc out='$out' ver='$ver' err='$(cat "$tmp/err")'"
  fi
  rm -rf "$tmp"
}

t6_corrupt_venv_names_corruption() {
  local tmp out rc err
  tmp="$(mktemp -d)"
  fake_bin "$tmp/bin"
  ln -s "$(command -v python3)" "$tmp/bin/python3"
  mkdir -p "$tmp/cache/venv" # venv dir exists, bin/* gone — the dangling-symlink state
  out="$(PATH="$tmp/bin" LLM_SECURITY_REVIEW_CACHE="$tmp/cache" bash "$SCRIPT" 2>"$tmp/err")"
  rc=$?
  err="$(cat "$tmp/err")"
  if [ "$rc" -ne 0 ] && [ -z "$out" ] \
    && printf '%s' "$err" | grep -qi 'corrupt' \
    && printf '%s' "$err" | grep -q 'rm -rf'; then
    ok "T6 corrupt venv (no bin/pip) → names corruption + rm -rf recovery"
  else
    bad "T6 corrupt venv" "rc=$rc out='$out' err='$err'"
  fi
  rm -rf "$tmp"
}

printf 'setup_tooling tests — pin: %s\n\n' "$PIN"
t1_path_binary_wins
t2_missing_python3
t3_old_python3
t4_stale_venv_upgrades
t5_cold_start_creates_venv
t6_corrupt_venv_names_corruption
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
