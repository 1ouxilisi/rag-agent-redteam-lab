"""rag-guard: production guardrails for RAG/Agent applications.

Public surface:
- scanner: ``scan_text`` / ``scan_file`` / ``scan_paths`` / ``results_to_sarif``
- policy: ``GuardPolicy`` / ``load_policy`` / ``default_policy``
- guard: ``Guard`` / ``GuardDecision`` / ``GuardDenied``
- middleware: ``RAGGuardMiddleware`` / ``GuardMiddleware``
- dlp: ``Redactor`` / ``redact_text``
"""

from __future__ import annotations

__version__ = "0.1.0"

from .dlp import Redactor, redact_text
from .guard import Guard, GuardDecision, GuardDenied
from .middleware import GuardMiddleware, RAGGuardMiddleware
from .policy import GuardPolicy, PolicyError, default_policy, load_policy
from .scanner import Finding, ScanResult, results_to_sarif, scan_file, scan_paths, scan_text

__all__ = [
    "__version__",
    "Finding",
    "Guard",
    "GuardDecision",
    "GuardDenied",
    "GuardMiddleware",
    "GuardPolicy",
    "PolicyError",
    "RAGGuardMiddleware",
    "Redactor",
    "ScanResult",
    "default_policy",
    "load_policy",
    "redact_text",
    "results_to_sarif",
    "scan_file",
    "scan_paths",
    "scan_text",
]