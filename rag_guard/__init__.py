"""rag-guard: production guardrails for RAG/Agent applications.

Public surface:
- scanner: ``scan_text`` / ``scan_file`` / ``scan_paths`` / ``results_to_sarif``
- policy: ``GuardPolicy`` / ``MCPPolicy`` / ``load_policy`` / ``default_policy``
- guard: ``Guard`` / ``GuardDecision`` / ``GuardDenied``
- middleware: ``RAGGuardMiddleware`` / ``GuardMiddleware`` (ASGI)
- wsgi: ``RAGGuardWSGIMiddleware`` / ``GuardWSGIMiddleware`` (Flask/Django WSGI)
- tools: ``SafeToolkit`` / ``SafeToolError`` (hardened read_file/list_dir/http_get)
- mcp: ``GuardedMCPClient`` (guarded MCP tools/resources/templates/prompts/completions adapter) and ``guarded_sampling_callback`` / ``guarded_elicitation_callback`` / ``guarded_roots_callback`` / ``guarded_logging_callback`` / ``guarded_message_handler`` (server-initiated callback and notification wrappers)
- dlp: ``Redactor`` / ``redact_text``
- audit: ``AuditLogger`` (rotation, failure isolation, optional hash chain), ``verify_audit_chain``, ``read_audit_events``, ``filter_audit_events``, ``export_audit_csv``, ``build_audit_export``
- compliance: ``assess_compliance`` / ``render_compliance_markdown`` / ``evidence_template`` (Dengbao 2.0 Level 3 product-side mapping template)
- sso: ``OIDCVerifier`` / ``JWKSClient`` / ``SSOGateMiddleware`` (ASGI) / ``SSOGateWSGIMiddleware`` (WSGI) / ``SSOGate``
- console: ``ManagementConsole`` / ``ConsoleASGIMiddleware`` / ``ConsoleWSGIMiddleware`` / ``serve_console`` (lightweight admin UI + JSON API)
- cluster: ``ClusterState`` / ``ClusterError`` (SQLite-backed node registry, quorum, leader lease, rate limit, nonce replay set, audit anchor)
- siem: ``SiemForwarder`` / ``HTTPTransport`` / ``SyslogTransport`` / ``format_cef`` / ``format_leef`` / ``format_syslog``
- rbac: ``RBACPolicy`` / ``RBACError`` / ``load_rbac_policy`` / ``PERMISSIONS`` (role-based access control for the console and app code)
- alerts: ``AlertManager`` / ``AlertPolicy`` / ``AlertRule`` / ``WebhookSink`` (threshold aggregation, cooldown, durable state, and signed delivery)
"""

from __future__ import annotations

__version__ = "1.40.0"

from .alerts import (
    AlertError,
    AlertManager,
    AlertPolicy,
    AlertResult,
    AlertRule,
    AlertState,
    MemorySink,
    WebhookSink,
    default_alert_policy,
    load_alert_policy,
)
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
from .cluster import ClusterError, ClusterIdempotencyCache, ClusterState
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
from .console import (
    CONSOLE_HTML,
    ConsoleASGIMiddleware,
    ConsoleWSGIMiddleware,
    ManagementConsole,
    running_console,
    serve_console,
)
from .dlp import Redactor, redact_text
from .guard import Guard, GuardDecision, GuardDenied
from .metrics import GuardMetrics, MetricsRegistry
from .mcp import (
    GuardedMCPClient,
    guarded_elicitation_callback,
    guarded_logging_callback,
    guarded_message_handler,
    guarded_progress_callback,
    guarded_roots_callback,
    guarded_sampling_callback,
)
from .middleware import GuardMiddleware, RAGGuardMiddleware
from .policy import GuardPolicy, MCPPolicy, PolicyError, default_policy, load_policy
from .rbac import DEFAULT_RBAC_DICT, PERMISSIONS, RBACError, RBACPolicy, load_rbac_policy
from .scanner import Finding, ScanResult, results_to_sarif, scan_file, scan_paths, scan_text
from .siem import (
    CallbackTransport,
    HTTPTransport,
    MemoryTransport,
    SIEMError,
    SiemForwarder,
    SyslogTransport,
    format_cef,
    format_event,
    format_json,
    format_leef,
    format_syslog,
)
from .sso import (
    JWKSClient,
    OIDCError,
    OIDCVerifier,
    SSO_EMAIL_HEADER,
    SSO_GROUPS_HEADER,
    SSO_SUBJECT_HEADER,
    AuthDecision,
    SSOGate,
    SSOGateMiddleware,
    SSOGateWSGIMiddleware,
    parse_jwks,
)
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
    "guarded_elicitation_callback",
    "guarded_logging_callback",
    "guarded_message_handler",
    "guarded_progress_callback",
    "guarded_roots_callback",
    "guarded_sampling_callback",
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
    "AuthDecision",
    "JWKSClient",
    "OIDCError",
    "OIDCVerifier",
    "SSO_EMAIL_HEADER",
    "SSO_GROUPS_HEADER",
    "SSO_SUBJECT_HEADER",
    "SSOGate",
    "SSOGateMiddleware",
    "SSOGateWSGIMiddleware",
    "parse_jwks",
    "ScanResult",
    "default_policy",
    "load_policy",
    "redact_text",
    "results_to_sarif",
    "scan_file",
    "scan_paths",
    "scan_text",
    "ClusterError",
    "ClusterIdempotencyCache",
    "ClusterState",
    "CONSOLE_HTML",
    "ConsoleASGIMiddleware",
    "ConsoleWSGIMiddleware",
    "ManagementConsole",
    "running_console",
    "serve_console",
    "CallbackTransport",
    "HTTPTransport",
    "MemoryTransport",
    "SIEMError",
    "SiemForwarder",
    "SyslogTransport",
    "format_cef",
    "format_event",
    "format_json",
    "format_leef",
    "format_syslog",
    "RBACError",
    "RBACPolicy",
    "DEFAULT_RBAC_DICT",
    "PERMISSIONS",
    "load_rbac_policy",
    "AlertError",
    "AlertManager",
    "AlertPolicy",
    "AlertResult",
    "AlertRule",
    "AlertState",
    "MemorySink",
    "WebhookSink",
    "default_alert_policy",
    "load_alert_policy",
]