"""rag-guard: production guardrails for RAG/Agent applications.

Public surface:
- scanner: ``scan_text`` / ``scan_file`` / ``scan_paths`` / ``results_to_sarif``
- policy: ``GuardPolicy`` / ``load_policy`` / ``default_policy``
- guard: ``Guard`` / ``GuardDecision`` / ``GuardDenied``
- middleware: ``RAGGuardMiddleware`` / ``GuardMiddleware`` (ASGI)
- wsgi: ``RAGGuardWSGIMiddleware`` / ``GuardWSGIMiddleware`` (Flask/Django WSGI)
- tools: ``SafeToolkit`` / ``SafeToolError`` (hardened read_file/list_dir/http_get)
- dlp: ``Redactor`` / ``redact_text``
- audit: ``AuditLogger`` (rotation, failure isolation)
"""

from __future__ import annotations

__version__ = "1.3.0"

from .audit import AuditLogger
from .dlp import Redactor, redact_text
from .guard import Guard, GuardDecision, GuardDenied
from .metrics import GuardMetrics, MetricsRegistry
from .middleware import GuardMiddleware, RAGGuardMiddleware
from .policy import GuardPolicy, PolicyError, default_policy, load_policy
from .scanner import Finding, ScanResult, results_to_sarif, scan_file, scan_paths, scan_text
from .tools import SafeToolError, SafeToolkit
from .wsgi import GuardWSGIMiddleware, RAGGuardWSGIMiddleware

__all__ = [
    "__version__",
    "AuditLogger",
    "Finding",
    "Guard",
    "GuardDecision",
    "GuardDenied",
    "GuardMiddleware",
    "GuardWSGIMiddleware",
    "GuardPolicy",
    "GuardMetrics",
    "MetricsRegistry",
    "PolicyError",
    "RAGGuardMiddleware",
    "RAGGuardWSGIMiddleware",
    "Redactor",
    "SafeToolError",
    "SafeToolkit",
    "ScanResult",
    "default_policy",
    "load_policy",
    "redact_text",
    "results_to_sarif",
    "scan_file",
    "scan_paths",
    "scan_text",
]