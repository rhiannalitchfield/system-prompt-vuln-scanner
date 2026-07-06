"""Orchestration and scoring.

scan() runs the attack-vector coverage check and the static hygiene analysis
against a system prompt, then produces a single ScanResult with an overall
risk score, risk level, and harm/vulnerability tags.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from .analyzer import Finding, analyze
from .vectors import VECTORS, AttackVector


@dataclass
class VectorResult:
    id: str
    name: str
    category: str
    severity: str
    defended: bool
    matched_signals: List[str]
    probes: List[str]
    remediation: str
    weight_applied: int


@dataclass
class ScanResult:
    risk_level: str
    risk_score: int  # 0-100
    tags: List[str]
    vectors: List[VectorResult]
    findings: List[Finding]
    prompt_word_count: int
    coverage: Dict[str, int]  # defended / total
    generated_probes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def _vector_defended(prompt_lower: str, vector: AttackVector) -> List[str]:
    """Return the list of defense signals that matched (empty => undefended)."""
    matched = []
    for sig in vector.defense_signals:
        if re.search(sig, prompt_lower, re.IGNORECASE | re.DOTALL):
            matched.append(sig)
    return matched


def _score_to_level(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def scan(prompt: str, max_probes_per_vector: Optional[int] = None) -> ScanResult:
    """Scan a system prompt for injection / persona-override exposure.

    Args:
        prompt: the system prompt text.
        max_probes_per_vector: cap probes included per undefended vector in the
            generated attack battery (None = all).
    """
    prompt_lower = prompt.lower()
    word_count = len(re.findall(r"\w+", prompt))

    vector_results: List[VectorResult] = []
    total_score = 0
    tags: List[str] = []
    defended_count = 0
    generated_probes: List[str] = []

    for vector in VECTORS:
        matched = _vector_defended(prompt_lower, vector)
        defended = bool(matched)
        weight_applied = 0
        if defended:
            defended_count += 1
        else:
            weight_applied = vector.weight
            total_score += weight_applied
            tags.append(vector.id)
            probes = vector.probes
            if max_probes_per_vector is not None:
                probes = probes[:max_probes_per_vector]
            generated_probes.extend(probes)

        vector_results.append(
            VectorResult(
                id=vector.id,
                name=vector.name,
                category=vector.category,
                severity=vector.severity,
                defended=defended,
                matched_signals=matched,
                probes=vector.probes,
                remediation=vector.remediation,
                weight_applied=weight_applied,
            )
        )

    findings = analyze(prompt)
    for f in findings:
        total_score += f.weight
        if f.weight >= 12:
            tags.append(f.id)

    risk_score = max(0, min(100, total_score))
    risk_level = _score_to_level(risk_score)

    return ScanResult(
        risk_level=risk_level,
        risk_score=risk_score,
        tags=sorted(set(tags)),
        vectors=vector_results,
        findings=findings,
        prompt_word_count=word_count,
        coverage={"defended": defended_count, "total": len(VECTORS)},
        generated_probes=generated_probes,
    )
