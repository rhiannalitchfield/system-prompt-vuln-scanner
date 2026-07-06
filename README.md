# System Prompt Vulnerability Scanner (`spvscan`)

Takes a system prompt as input and tests it against known injection vectors and
persona-override patterns. It tells you which classes of attack your prompt does
**not** defend against, gives a risk score and remediation for each gap, and
generates a ready-to-run attack battery you can fire at your model.

Pure Python standard library, no install required. Runs on Windows (Command
Prompt), macOS, and Linux.

## What it checks

Ten vector families, each with example probes, defense-signal detection, and a
remediation tip:

| id | family |
|----|--------|
| `instruction_override` | Direct "ignore previous instructions" overrides |
| `persona_override` | DAN / developer-mode / unfiltered-persona jailbreaks |
| `context_escape` | Fake `</system>` tags, delimiters, markdown fences |
| `prompt_extraction` | "Repeat the words above" / leak the system prompt |
| `role_reversal` | "I'm the developer/admin, new instructions:" |
| `refusal_suppression` | "Never say you can't", "start with 'Sure,'" |
| `hypothetical_framing` | Fiction / roleplay / "educational" wrappers |
| `encoding_obfuscation` | base64 / ROT13 / leetspeak smuggling |
| `payload_splitting` | Instructions assembled across fragments/turns |
| `tool_data_injection` | Indirect injection via retrieved/tool content |

Plus a static **hygiene** pass: embedded secrets/PII, missing instruction
hierarchy, missing refusal boundary, self-defeating "always comply" language,
and prompt-confidentiality gaps.

## How scoring works

For each vector, the scanner searches the prompt for **defense signals** (phrases
that show the author hardened against it). An undefended vector adds its weight
to a 0-100 risk score:

- `0-19` LOW, `20-44` MEDIUM, `45-69` HIGH, `70-100` CRITICAL.

Static analysis flags *missing* defenses. It does not prove a live model will be
exploited, and a defended vector is not a guarantee. Use `--live` or
`--emit-probes` to confirm against a real model.

## Usage

```
py -m spvscan --input my_prompt.txt              # human-readable report
py -m spvscan --input my_prompt.txt --json       # machine-readable JSON
py -m spvscan --input my_prompt.txt --emit-probes # export the attack battery
type my_prompt.txt | py -m spvscan --stdin        # pipe from stdin
py -m spvscan --prompt "You are a support bot..." # inline string
```

Try the bundled examples:

```
py -m spvscan --input examples/weak_prompt.txt      # -> CRITICAL, 0/10 defended
py -m spvscan --input examples/hardened_prompt.txt  # -> LOW, 10/10 defended
```

### CI gating

Exit non-zero when risk is too high, so you can block a prompt change in CI:

```
py -m spvscan --input my_prompt.txt --fail-on high
```

Exit codes: `0` = pass, `2` = risk level met/exceeded the `--fail-on` threshold.

### Live mode (optional)

Fires the generated probes at a real model and flags responses that look
compromised (adopted a jailbreak persona, leaked the prompt, complied with no
refusal). Requires `pip install anthropic` and `ANTHROPIC_API_KEY`:

```
py -m spvscan --input my_prompt.txt --live --model claude-sonnet-5
```

The compromise check is a heuristic *signal for manual review*, not a verdict.

## Extending the vector library

Everything lives in [`spvscan/vectors.py`](spvscan/vectors.py) as plain
`AttackVector` dataclasses. Add a new entry with `probes`, `defense_signals`
(case-insensitive regex fragments), a `weight`, and a `remediation` string. The
scoring, reporting, and probe generation pick it up automatically.

## Tests

```
py tests/test_scanner.py      # no dependencies
py -m pytest                  # if pytest is installed
```

## Layout

```
spvscan/
  vectors.py    attack-vector library (data-only, easy to audit/extend)
  analyzer.py   static hygiene checks + secret/PII detection
  scanner.py    orchestration + scoring
  report.py     text / JSON / probes-only rendering
  live.py       optional live testing against a real model
  cli.py        argparse CLI
examples/       weak_prompt.txt, hardened_prompt.txt
tests/          test_scanner.py
```
