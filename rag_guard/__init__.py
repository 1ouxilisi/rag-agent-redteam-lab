"""rag-guard: production guardrails for RAG/Agent applications.

Public surface:
- scanner: ``scan_text`` / ``scan_file`` / ``scan_paths`` / ``results_to_sarif``
- policy: ``GuardPolicy`` / ``MCPPolicy`` / ``load_policy`` / ``default_policy``
- guard: ``Guard`` / ``GuardDecision`` / ``GuardDenied``
- middleware: ``RAGGuardMiddleware`` / ``GuardMiddleware`` (ASGI)
- wsgi: ``RAGGuardWSGIMiddleware`` / ``GuardWSGIMiddleware`` (Flask/Django WSGI)
- tools: ``SafeToolkit`` / ``SafeToolError`` (hardened read_file/list_dir/http_get)
- mcp: ``GuardedMCPClient`` (guarded MCP tools/resources/prompts adapter)
- dlp: ``Redactor`` / ``redact_text``
- audit: ``AuditLogger`` (rotation, failure isolation, optional hash chain), ``verify_audit_chain``, ``read_audit_events``, ``filter_audit_events``, ``export_audit_csv``, ``build_audit_export``
- compliance: ``assess_compliance`` / ``render_compliance_markdown`` / ``evidence_template`` (Dengbao 2.0 Level 3 product-side mapping template)
"""

from __future__ import annotations

__version__ = "1.9.0"

from .audit import (
    AUDIT_GENESIS_HASH,
    AuditLogError,
    AuditLogger,
    build_audit_export,
    export_audit_csv,
    filter_audit_events,
    list_audit_files,
    read_audit_events,
    verify_audit_chain,
)
from .compliance import (
    COMPLIANCE_DISCLAIMER,
    COMPLIANCE_CONTROLS,
    DENGBAO_LEVEL3_PROFILE,
    EVIDENCE_TEMPLATE,
    ComplianceControl,
    assess_compliance,
    evidence_template,
    normalize_evidence,
    render_compliance_markdown,
)
from .dlp import Redactor, redact_text
from .guard import Guard, GuardDecision, GuardDenied
from .metrics import GuardMetrics, MetricsRegistry
from .mcp import GuardedMCPClient
from .middleware import GuardMiddleware, RAGGuardMiddleware
from .policy import GuardPolicy, MCPPolicy, PolicyError, default_policy, load_policy
from .scanner import Finding, ScanResult, results_to_sarif, scan_file, scan_paths, scan_text
from .tools import SafeToolError, SafeToolkit
from .wsgi import GuardWSGIMiddleware, RAGGuardWSGIMiddleware

__all__ = [
    "__version__",
    "AUDIT_GENESIS_HASH",
    "AuditLogError",
    "AuditLogger",
    "build_audit_export",
    "export_audit_csv",
    "filter_audit_events",
    "list_audit_files",
    "read_audit_events",
    "verify_audit_chain",
    "COMPLIANCE_CONTROLS",
    "COMPLIANCE_DISCLAIMER",
    "ComplianceControl",
    "DENGBAO_LEVEL3_PROFILE",
    "EVIDENCE_TEMPLATE",
    "assess_compliance",
    "evidence_template",
    "normalize_evidence",
    "render_compliance_markdown",
    "Finding",
    "Guard",
    "GuardDecision",
    "GuardDenied",
    "GuardedMCPClient",
    "GuardMiddleware",
    "GuardWSGIMiddleware",
    "GuardPolicy",
    "MCPPolicy",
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