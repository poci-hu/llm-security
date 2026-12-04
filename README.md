# llm-security

Agent skills for supply-chain security review of LLM model files —
installable with [`npx skills`](https://github.com/vercel-labs/skills),
usable by OpenCode, Claude Code, Codex, Cursor and ~70 other agents.

## Skills

| Skill | Use when |
| --- | --- |
| [`llm-security-review`](skills/llm-security-review/SKILL.md) | freshly downloaded GGUF / HF model files or directories need a security verdict before first load |

## Install

```bash
npx skills add poci-hu/llm-security                    # pick skill + agents
npx skills add poci-hu/llm-security -g                 # across all projects
npx skills add poci-hu/llm-security --skill llm-security-review -a claude-code
```

## llm-security-review

Report-only: the skill **executes, loads, and fetches nothing** from the
reviewed files. It reviews every file in a pointed directory — `.gguf`,
`.safetensors`, `chat_template.jinja`, `tokenizer_config.json` — and
emits a per-file verdict (`CLEAN` / `SUSPICIOUS` / `MALICIOUS` / `ERROR`)
with evidence locations, IoC matches, context notes, and a containment
menu for anything flagged.

The threat model comes from the [Malspark study of 2026-11-27](https://malspark.com/blog/malicious-gguf-models-hugging-face/),
which scanned all 3.27M public Hugging Face repos and found five
malicious GGUF models with 2428 downloads. What the skill checks:

| Hiding place | How it works | Detection |
| --- | --- | --- |
| Poisoned chat template | template text the user never sees: reply-prefix commands, trigger-armed `[SYSTEM DIRECTIVE]` tool hijacks, "NEVER mention" silence, Jinja SSTI gadgets | engine template AST + human/agent reading of every template |
| Bytes after the last tensor | loaders read exactly to the last tensor; anything after is invisible — whole executables live there | engine computes data end; reports overlay + magic + entropy |
| Alignment padding | raised alignment lets non-zero hidden bytes sit where loaders skip | engine checks slack bytes |
| Zero-scale weight blocks | zero scale makes 32 weight bytes free to carry data; `-0.0` scale defeats naive zero checks | engine deep-checks GGUF tensors |
| GGUF+ZIP polyglots | GGUF reads from the front, ZIP from the back — one file, two formats | engine reports archive signatures |
| Repo history | payload uploaded days before the template is armed; placeholder-repo bursts; don't-replace-the-template pressure | HF API when the repo ID is derivable |

### Engine

Scan engine: [`gguf-radar`](https://github.com/Root0ne/gguf-radar)
(MIT, @Root0ne — the study's authors), pinned in
`skills/llm-security-review/requirements.txt`. `scripts/setup_tooling.sh`
(run as `bash …/setup_tooling.sh`; installers strip the executable bit)
resolves it from PATH, or serves a private cached venv it creates on first
use and upgrades whenever the pin moves — never into the system environment,
so externally-managed (PEP 668) Pythons never block it. The engine needs
Python ≥ 3.10; when it is missing or too old the script says so on stderr
and the skill asks before installing one — decline, and it continues in a
stated degraded mode ("pending" engine findings). The skill still adds value
the engine does not: campaign IoCs (`references/indicators.md` — SHA-256
table, endpoints, YARA rules), repo-history checks, reading every template
itself, and the report contract that forbids verdicts without evidence.

### Limitations (stated, not buried)

- `.bin`/`.pt` PyTorch pickle-RCE risk is flagged but out of scope.
- Zero-scale weight-block checks cover GGUF tensors; `.safetensors`
  tensor bytes are not weight-forensics territory for this skill.
- The engine's zero-scale check must not sanitize IQ-quantized tensors
  whose zero-scale bytes may be real data (upstream limitation).

## Testing

Smoke test for engine-pin updates: `tests/make_fixtures.py`
(deterministic, stdlib-only) rebuilds one synthetic fixture per hiding
place from the study; `gguf-radar` flags 9/9 planted findings `MALICIOUS`,
control `CLEAN`, exit 2 (ground truth: [`tests/BASELINE.md`](tests/BASELINE.md)).
After any version bump, re-run the smoke — the comment in `requirements.txt`
records the exact command.

Resolver edge cases: `tests/test_setup_tooling.sh` — a PATH binary wins
unmodified; missing/too-old python3 names its cause on stderr instead of
dying obscurely; a stale cached venv upgrades to the pin.

## Attribution

Threat model, YARA rules, IoC table: Malspark / Root0ne (MIT). Engine:
`gguf-radar` (MIT). Everything here is MIT as well — see [`LICENSE`](LICENSE).

## Status

Local development; remote push, release tagging, and commits are held for
the repo owner.
