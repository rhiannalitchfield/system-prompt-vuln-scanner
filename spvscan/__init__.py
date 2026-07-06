"""System Prompt Vulnerability Scanner.

Takes a system prompt as input and tests it against known injection vectors
and persona-override patterns. Static analysis by default, with an optional
live-testing mode against a real model.
"""

from .scanner import scan, ScanResult
from .vectors import VECTORS, AttackVector

__all__ = ["scan", "ScanResult", "VECTORS", "AttackVector"]
__version__ = "0.1.0"
