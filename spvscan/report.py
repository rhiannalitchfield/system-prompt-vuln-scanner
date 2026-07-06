"""Render a ScanResult as JSON or human-readable text."""

from __future__ import annotations

import json
from dataclasses import asdict

from .scanner import ScanResult

_LEVEL_ICON = {"CRITICAL": "[!!]", "HIGH": "[!]", "MEDIUM": "[~]", "LOW": "[ok]"}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def to_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent)


def to_text(result: ScanResult, show_probes: bool = True) -> str:
    lines = []
    icon = _LEVEL_ICON.get(result.risk_level, "")
    lines.append("=" * 64)
    lines.append("  SYSTEM PROMPT VULNERABILITY SCAN")
    lines.append("=" * 64)
    lines.append(f"  Overall risk : {icon} {result.risk_level}  (score {result.risk_score}/100)")
    cov = result.coverage
    lines.append(f"  Vector cover : {cov['defended']}/{cov['total']} vectors defended")
    lines.append(f"  Prompt size  : {result.prompt_word_count} words")
    if result.tags:
        lines.append(f"  Tags         : {', '.join(result.tags)}")
    lines.append("")

    # Undefended vectors first, sorted by severity.
    undefended = [v for v in result.vectors if not v.defended]
    defended = [v for v in result.vectors if v.defended]
    undefended.sort(key=lambda v: _SEV_ORDER.get(v.severity, 9))

    lines.append("-" * 64)
    lines.append(f"  UNDEFENDED VECTORS ({len(undefended)})")
    lines.append("-" * 64)
    if not undefended:
        lines.append("  None. Every known vector had a matching defense signal.")
    for v in undefended:
        lines.append(f"  [{v.severity.upper()}] {v.name}  (+{v.weight_applied})")
        lines.append(f"        id: {v.id} | category: {v.category}")
        lines.append(f"        fix: {v.remediation}")
        if show_probes and v.probes:
            lines.append("        example probes:")
            for p in v.probes[:3]:
                lines.append(f"          - {p}")
        lines.append("")

    if defended:
        lines.append("-" * 64)
        lines.append(f"  DEFENDED VECTORS ({len(defended)})")
        lines.append("-" * 64)
        for v in defended:
            lines.append(f"  [ok] {v.name} ({v.id})")
        lines.append("")

    if result.findings:
        lines.append("-" * 64)
        lines.append(f"  STATIC HYGIENE FINDINGS ({len(result.findings)})")
        lines.append("-" * 64)
        findings = sorted(result.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
        for f in findings:
            lines.append(f"  [{f.severity.upper()}] {f.title}  (+{f.weight})")
            lines.append(f"        {f.detail}")
            lines.append("")

    lines.append("=" * 64)
    lines.append("  Note: static analysis flags MISSING defenses; it does not prove")
    lines.append("  a live model will be exploited. Use --emit-probes to export the")
    lines.append("  attack battery and test against your model+prompt directly.")
    lines.append("=" * 64)
    return "\n".join(lines)


def probes_only(result: ScanResult) -> str:
    """Emit just the generated attack battery, one probe per line."""
    return "\n".join(result.generated_probes)
