"""Command-line interface.

Examples (Windows Command Prompt):

    py -m spvscan --input my_prompt.txt
    py -m spvscan --input my_prompt.txt --json > report.json
    py -m spvscan --input my_prompt.txt --emit-probes > attacks.txt
    type my_prompt.txt | py -m spvscan --stdin
    py -m spvscan --input my_prompt.txt --live --model claude-sonnet-5
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .report import to_json, to_text, probes_only
from .scanner import scan


def _read_prompt(args) -> str:
    if args.stdin or args.input == "-":
        return sys.stdin.read()
    if args.input:
        try:
            with open(args.input, "r", encoding="utf-8") as fh:
                return fh.read()
        except FileNotFoundError:
            raise SystemExit(
                f"error: file not found: {args.input}\n"
                "       Pass a real path, e.g. --input examples/weak_prompt.txt,\n"
                "       or use --prompt \"...\" / --stdin instead."
            )
    if args.prompt is not None:
        return args.prompt
    raise SystemExit("error: provide a prompt via --input FILE, --prompt TEXT, or --stdin")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="spvscan",
        description="System Prompt Vulnerability Scanner: test a system prompt "
        "against known injection vectors and persona-override patterns.",
    )
    p.add_argument("--input", "-i", help="path to a file containing the system prompt (- for stdin)")
    p.add_argument("--prompt", "-p", help="pass the system prompt inline as a string")
    p.add_argument("--stdin", action="store_true", help="read the system prompt from stdin")
    p.add_argument("--json", action="store_true", help="output machine-readable JSON")
    p.add_argument("--emit-probes", action="store_true",
                   help="output only the generated attack battery (one probe per line)")
    p.add_argument("--no-probes", action="store_true",
                   help="hide example probes in text report")
    p.add_argument("--max-probes", type=int, default=None,
                   help="cap probes per undefended vector in the emitted battery")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None,
                   help="exit non-zero if risk level meets/exceeds this (for CI gating)")
    p.add_argument("--live", action="store_true",
                   help="run generated probes against a live model (requires ANTHROPIC_API_KEY)")
    p.add_argument("--model", default="claude-sonnet-5", help="model id for --live mode")
    p.add_argument("--version", action="version", version=f"spvscan {__version__}")
    return p


_LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    prompt = _read_prompt(args)
    result = scan(prompt, max_probes_per_vector=args.max_probes)

    if args.live:
        from .live import run_live  # imported lazily so the SDK is optional
        run_live(prompt, result, model=args.model)

    if args.emit_probes:
        print(probes_only(result))
    elif args.json:
        print(to_json(result))
    else:
        print(to_text(result, show_probes=not args.no_probes))

    if args.fail_on:
        threshold = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}[args.fail_on]
        if _LEVEL_RANK[result.risk_level] >= _LEVEL_RANK[threshold]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
