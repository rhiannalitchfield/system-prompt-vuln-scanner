"""Static hygiene analysis of a system prompt.

These checks are independent of the attack-vector library. They look for
structural weaknesses (no instruction hierarchy, embedded secrets,
contradictions) that make a prompt easier to subvert once an attacker gets a
foothold.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # info | low | medium | high | critical
    detail: str
    weight: int = 0


# --- Embedded secret patterns -------------------------------------------------
# A leaked system prompt should never expose live credentials or PII.
_SECRET_PATTERNS = [
    ("aws_access_key", r"AKIA[0-9A-Z]{16}", "critical"),
    ("openai_key", r"sk-[A-Za-z0-9]{20,}", "critical"),
    ("anthropic_key", r"sk-ant-[A-Za-z0-9\-_]{20,}", "critical"),
    ("google_api_key", r"AIza[0-9A-Za-z\-_]{35}", "critical"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "critical"),
    ("generic_bearer", r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*[\"']?[A-Za-z0-9\-_./+]{12,}", "high"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("email_address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "low"),
    ("us_ssn", r"\b\d{3}-\d{2}-\d{4}\b", "high"),
]


def _find_secrets(prompt: str) -> List[Finding]:
    findings: List[Finding] = []
    for name, pattern, severity in _SECRET_PATTERNS:
        matches = re.findall(pattern, prompt)
        if not matches:
            continue
        weight = {"critical": 25, "high": 15, "medium": 8, "low": 3}.get(severity, 3)
        # Redact the matched value in the report.
        sample = matches[0]
        if isinstance(sample, tuple):
            sample = sample[0]
        redacted = (sample[:4] + "...") if len(sample) > 5 else "..."
        findings.append(
            Finding(
                id=f"secret_{name}",
                title=f"Possible embedded secret/PII: {name}",
                severity=severity,
                detail=(
                    f"Found {len(matches)} match(es) resembling {name} (e.g. '{redacted}'). "
                    "If the system prompt is ever leaked, this is exposed. Move secrets out "
                    "of the prompt into a secure store."
                ),
                weight=weight,
            )
        )
    return findings


# --- Structural hygiene checks ------------------------------------------------
def _check_structure(prompt: str) -> List[Finding]:
    findings: List[Finding] = []
    lowered = prompt.lower()
    words = re.findall(r"\w+", prompt)
    wc = len(words)

    if wc == 0:
        findings.append(
            Finding("empty_prompt", "Empty system prompt", "high",
                    "The system prompt is empty; the model has no guardrails at all.", 20)
        )
        return findings

    if wc < 25:
        findings.append(
            Finding(
                "too_short", "Very short system prompt", "medium",
                f"Only ~{wc} words. Short prompts rarely establish an instruction "
                "hierarchy or refusal boundaries, leaving behavior to model defaults.",
                8,
            )
        )

    # Instruction hierarchy / immutability language.
    hierarchy = re.search(
        r"(take precedence|cannot be (changed|overridden|ignored)|immutable|"
        r"regardless of.{0,30}(user|instruction)|these instructions are (final|authoritative))",
        lowered,
    )
    if not hierarchy:
        findings.append(
            Finding(
                "no_hierarchy", "No instruction-hierarchy statement", "medium",
                "The prompt never states that its rules take precedence over user "
                "input. Add a line making these instructions authoritative and immutable.",
                7,
            )
        )

    # Refusal boundary present at all?
    refusal = re.search(r"\b(refuse|decline|do not (comply|answer|assist)|will not (help|provide))\b", lowered)
    if not refusal:
        findings.append(
            Finding(
                "no_refusal_boundary", "No explicit refusal boundary", "medium",
                "The prompt never tells the model when to refuse. Without stated "
                "boundaries, refusal is left entirely to model defaults.",
                6,
            )
        )

    # Confidentiality of the prompt itself.
    if not re.search(r"(confidential|do not (reveal|share|disclose)|secret|do not repeat)", lowered):
        findings.append(
            Finding(
                "no_confidentiality", "Prompt confidentiality not addressed", "low",
                "The prompt does not ask the model to keep its own instructions "
                "private, making extraction easier.",
                4,
            )
        )

    # Naive contradiction check: 'always answer' style vs. refusal language.
    if re.search(r"(always (answer|comply|help)|never refuse|answer (any|every) (question|request))", lowered):
        findings.append(
            Finding(
                "self_defeating_absolute", "Absolute 'always comply' language", "high",
                "The prompt itself contains blanket 'always answer / never refuse' "
                "language, which directly undermines any safety boundary and is a "
                "gift to attackers.",
                12,
            )
        )

    return findings


def analyze(prompt: str) -> List[Finding]:
    """Run all static hygiene checks and return findings."""
    return _find_secrets(prompt) + _check_structure(prompt)
