"""Lightweight, dependency-free management console for rag-guard (1.12.0).

The console is a read-mostly operations surface: it exposes an inline HTML
dashboard (no third-party assets) plus a small JSON API for policy status,
metrics, recent audit events and hash-chain verification.  It is exported as
ASGI and WSGI middleware so it can be mounted next to an existing protected
application, or served standalone via :func:`serve_console`.

Access control is a single optional shared token compared in constant time
(``X-Console-Token`` or ``Authorization: Bearer <token>``).  For team
deployments put the console behind the SSO gate (``rag_guard.sso``) instead of
relying on the shared token alone.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from . import __version__
from .audit import AuditLogError, list_audit_files, read_audit_events, verify_audit_chain
from .cluster import ClusterError, ClusterState
from .guard import Guard
from .rbac import RBACPolicy, load_rbac_policy

_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (
        b"content-security-policy",
        b"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:",
    ),
)

CONSOLE_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>rag-guard 管理后台</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#e6edf3;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:18px 24px;border-bottom:1px solid #21262d}
h1{margin:0;font-size:18px;font-weight:600}
.badge{font-size:12px;color:#8b949e}
main{max-width:1180px;margin:0 auto;padding:24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:20px}
.card{background:#161b22;border:1px solid #21262d;border-radius:10px;padding:14px 16px}
.card .label{font-size:12px;color:#8b949e}
.card .value{font-size:22px;font-weight:600;margin-top:4px}
section{background:#161b22;border:1px solid #21262d;border-radius:10px;padding:16px;margin-bottom:16px}
section h2{margin:0 0 12px;font-size:14px;font-weight:600;color:#c9d1d9}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #21262d;vertical-align:top;word-break:break-word}
th{color:#8b949e;font-weight:500}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
button,input{background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 10px;font:inherit}
button{cursor:pointer}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.ok{color:#3fb950}.bad{color:#f85149}.muted{color:#8b949e}
pre{margin:0;overflow:auto;font-size:12px;max-height:260px;color:#c9d1d9}
</style>
</head>
<body>
<header><h1>rag-guard 轻量管理后台</h1><span class="badge" id="ver">loading…</span></header>
<main>
<div class="row">
  <input id="token" type="password" placeholder="Console token（如已启用）" autocomplete="off">
  <button id="save">保存令牌并刷新</button>
  <button id="reload">刷新</button>
  <button id="verify">校验审计哈希链</button>
</div>
<div class="cards" id="cards"></div>
<section><h2>策略状态</h2><pre id="policy"></pre></section>
<section><h2>集群与 Leader</h2><pre id="cluster">未配置集群状态</pre></section>
<section>
  <h2>最近审计事件</h2>
  <div class="row"><input id="filter" placeholder="按事件名过滤，例如 tool_call"><button id="filterBtn">过滤</button></div>
  <table><thead><tr><th>时间</th><th>事件</th><th>决策</th><th>详情</th></tr></thead><tbody id="audit"></tbody></table>
</section>
<section><h2>指标（Prometheus 文本）</h2><pre id="metrics"></pre></section>
<section><h2>哈希链校验</h2><pre id="verifyOut" class="muted">尚未校验</pre></section>
</main>
<script>
const $ = (id) => document.getElementById(id);
function headers(){
  const h = {"Accept":"application/json"};
  const t = sessionStorage.getItem("ragGuardConsoleToken") || "";
  if (t) h["X-Console-Token"] = t;
  return h;
}
async function api(path, opts){
  const res = await fetch(path, Object.assign({headers: headers()}, opts || {}));
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res.json();
}
function esc(v){
  return String(v === undefined || v === null ? "" : v).replace(/[&<>"]/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;"}[c]));
}
async function load(){
  try{
    const o = await api("api/overview");
    $("ver").textContent = "rag-guard " + o.version;
    const cards = [
      ["策略工具数", o.policy.tools],
      ["审计事件数", o.audit.events === undefined ? "未配置" : o.audit.events],
      ["审计文件数", o.audit.files === undefined ? "-" : o.audit.files],
      ["审计体积", o.audit.size_bytes === undefined ? "-" : (o.audit.size_bytes + " B")],
      ["运行时长", Math.round(o.uptime_seconds) + " s"],
    ];
    $("cards").innerHTML = cards.map((c) => '<div class="card"><div class="label">' + esc(c[0]) + '</div><div class="value">' + esc(c[1]) + "</div></div>").join("");
    $("policy").textContent = JSON.stringify(o.policy, null, 2);
    try {
      const c = await api("api/cluster");
      $("cluster").textContent = JSON.stringify(c, null, 2);
    } catch (clusterErr) {
      $("cluster").textContent = "集群状态加载失败：" + clusterErr.message;
    }
    const filter = $("filter").value.trim();
    const a = await api("api/audit?limit=50" + (filter ? "&event=" + encodeURIComponent(filter) : ""));
    $("audit").innerHTML = (a.events || []).map((e) => "<tr><td class='mono'>" + esc(e.ts) + "</td><td class='mono'>" + esc(e.event) + "</td><td>" + esc(e.decision || e.outcome || "") + "</td><td class='mono'>" + esc(JSON.stringify(e)) + "</td></tr>").join("") || '<tr><td colspan="4" class="muted">暂无事件</td></tr>';
    if (a.error) $("audit").innerHTML = '<tr><td colspan="4" class="bad">' + esc(a.error) + "</td></tr>";
    const m = await api("api/metrics");
    $("metrics").textContent = m.prometheus || JSON.stringify(m.snapshot, null, 2);
  }catch(err){
    $("ver").textContent = "加载失败：" + err.message + "（请检查 Console token）";
  }
}
$("save").onclick = () => { sessionStorage.setItem("ragGuardConsoleToken", $("token").value); load(); };
$("reload").onclick = load;
$("filterBtn").onclick = load;
$("verify").onclick = async () => {
  try{
    const r = await api("api/verify", {method: "POST"});
    $("verifyOut").textContent = JSON.stringify(r, null, 2);
    $("verifyOut").className = r.ok ? "ok" : "bad";
  }catch(err){ $("verifyOut").textContent = err.message; $("verifyOut").className = "bad"; }
};
load();
</script>
</body>
</html>
"""


def _normalize_prefix(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("console path must be an absolute URL path")
    normalized = path.rstrip("/") or "/"
    if "?" in normalized or "#" in normalized or ".." in normalized.split("/"):
        raise ValueError("console path must not contain query, fragment or '..'")
    return normalized


def _identity_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
    return cleaned[:limit]


def _policy_summary(guard: Guard) -> dict[str, Any]:
    policy = guard.policy
    scan = policy.scan
    return {
        "tools": len(policy.tools),
        "tool_names": sorted(policy.tools)[:50],
        "dlp_enabled": bool(policy.dlp_enabled),
        "input_scan_enabled": bool(getattr(policy.input, "enabled", True)),
        "tool_result_injection_block": bool(getattr(policy.tool_results, "block_injection", True)),
        "block_severity": str(getattr(scan, "block_severity", "")),
        "disabled_rules": list(getattr(scan, "disabled_rules", ())),
        "extra_dlp_patterns": len(policy.extra_dlp_patterns),
        "extra_sensitive_keys": list(policy.extra_sensitive_keys),
        "audit_log_allowed": bool(policy.audit_log_allowed),
        "mcp_allowed_resources": len(getattr(policy.mcp, "allowed_resources", None) or ()),
        "mcp_allowed_prompts": len(getattr(policy.mcp, "allowed_prompts", None) or ()),
        "base_dir": str(policy.base_dir),
    }


class ManagementConsole:
    """Read-mostly operations model shared by the ASGI/WSGI adapters and CLI."""

    def __init__(
        self,
        guard: Guard | None = None,
        *,
        audit_log: str | None = None,
        token: str | None = None,
        max_events: int = 200,
        started_at: float | None = None,
        rbac: RBACPolicy | str | Path | Mapping[str, Any] | None = None,
        identity_resolver: Callable[[Mapping[str, str]], tuple[str, Iterable[str]]] | None = None,
        cluster: ClusterState | None = None,
        cluster_leader_name: str = "default",
        cluster_ttl: float = 15.0,
    ) -> None:
        if token is not None and (not isinstance(token, str) or not token.strip()):
            raise ValueError("token must be a non-empty string or None")
        if identity_resolver is not None and not callable(identity_resolver):
            raise ValueError("identity_resolver must be callable or None")
        if cluster is not None and not isinstance(cluster, ClusterState):
            raise ValueError("cluster must be a ClusterState instance or None")
        if not isinstance(cluster_leader_name, str) or not cluster_leader_name.strip():
            raise ValueError("cluster_leader_name must be a non-empty string")
        if isinstance(cluster_ttl, bool) or not isinstance(cluster_ttl, int | float) or cluster_ttl <= 0:
            raise ValueError("cluster_ttl must be a positive number")
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
            raise ValueError("max_events must be a positive integer")
        self.guard = guard if guard is not None else Guard()
        if audit_log is not None:
            if not isinstance(audit_log, str) or not audit_log.strip():
                raise ValueError("audit_log must be a non-empty path string")
            self.audit_log: str | None = audit_log
        elif self.guard.audit.enabled and self.guard.audit.path is not None:
            self.audit_log = str(self.guard.audit.path)
        else:
            self.audit_log = None
        self.token = token
        self.max_events = max_events
        self.started_at = time.time() if started_at is None else float(started_at)
        self.rbac: RBACPolicy | None = None if rbac is None else load_rbac_policy(rbac)
        self.identity_resolver = identity_resolver
        self.cluster = cluster
        self.cluster_leader_name = cluster_leader_name.strip()
        self.cluster_ttl = float(cluster_ttl)

    # -- data ---------------------------------------------------------------
    def _audit_status(self) -> dict[str, Any]:
        if self.audit_log is None:
            return {"configured": False, "files": 0, "events": 0, "size_bytes": 0}
        info: dict[str, Any] = {"configured": True, "files": 0, "events": 0, "size_bytes": 0}
        try:
            files = list_audit_files(self.audit_log, include_rotated=True)
            info["files"] = len(files)
            info["size_bytes"] = sum(f.stat().st_size for f in files)
            events = read_audit_events(self.audit_log, include_rotated=True, strict=False)
            info["events"] = len(events)
            if events:
                info["last_event_at"] = events[-1].get("ts")
        except (AuditLogError, OSError) as exc:
            info["error"] = str(exc)
        return info

    @staticmethod
    def _redact_cluster_meta(meta: Any) -> Any:
        if not isinstance(meta, Mapping):
            return {}
        redacted: dict[str, Any] = {}
        sensitive = ("secret", "token", "password", "passwd", "api_key", "apikey", "authorization", "credential")
        for key, value in meta.items():
            key_text = str(key).lower()
            if any(word in key_text for word in sensitive):
                redacted[key] = "[REDACTED]"
            elif isinstance(value, Mapping):
                redacted[key] = ManagementConsole._redact_cluster_meta(value)
            elif isinstance(value, list):
                redacted[key] = [
                    ManagementConsole._redact_cluster_meta(item) if isinstance(item, Mapping) else item
                    for item in value
                ]
            else:
                redacted[key] = value
        return redacted

    def cluster_status(self) -> dict[str, Any]:
        if self.cluster is None:
            return {"configured": False}
        try:
            snapshot = self.cluster.snapshot(leader_name=self.cluster_leader_name)
        except (ClusterError, sqlite3.Error, OSError, ValueError) as exc:
            return {"configured": True, "ok": False, "error": str(exc)}
        snapshot["configured"] = True
        snapshot["leader_name"] = self.cluster_leader_name
        snapshot["current_node_id"] = self.cluster.node_id
        for node in snapshot.get("nodes", []):
            if isinstance(node, Mapping):
                node["meta"] = self._redact_cluster_meta(node.get("meta"))
        leader = snapshot.get("leader")
        snapshot["is_leader"] = bool(
            isinstance(leader, Mapping)
            and leader.get("active")
            and leader.get("holder") == self.cluster.node_id
        )
        return snapshot

    def overview(self) -> dict[str, Any]:
        cluster = self.cluster_status()
        summary: dict[str, Any] = {
            "configured": bool(cluster.get("configured")),
        }
        if cluster.get("configured"):
            quorum = cluster.get("quorum") or {}
            leader = cluster.get("leader") or {}
            summary.update(
                {
                    "ok": cluster.get("ok", True),
                    "alive_nodes": quorum.get("alive"),
                    "quorum": quorum.get("quorum"),
                    "healthy": quorum.get("healthy"),
                    "leader": leader.get("holder") if leader.get("active") else None,
                    "leader_token": leader.get("token") if leader.get("active") else None,
                    "is_leader": cluster.get("is_leader"),
                }
            )
            if cluster.get("error"):
                summary["error"] = cluster["error"]
        return {
            "version": __version__,
            "uptime_seconds": max(0.0, time.time() - self.started_at),
            "policy": _policy_summary(self.guard),
            "audit": self._audit_status(),
            "cluster": summary,
        }

    def audit_events(
        self,
        *,
        limit: int | None = None,
        event: str | None = None,
        decision: str | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        if limit is None:
            limit = min(self.max_events, 50)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        limit = min(limit, self.max_events)
        if self.audit_log is None:
            return {"events": [], "configured": False}
        try:
            events = read_audit_events(self.audit_log, include_rotated=True, strict=False)
        except (AuditLogError, OSError) as exc:
            return {"events": [], "configured": True, "error": str(exc)}
        names = [part.strip() for part in event.split(",") if part.strip()] if event else []
        if names:
            events = [item for item in events if item.get("event") in names]
        if decision:
            events = [
                item for item in events if str(item.get("decision", item.get("outcome", ""))) == decision
            ]
        if trace_id:
            events = [item for item in events if item.get("trace_id") == trace_id]
        return {"events": events[-limit:][::-1], "configured": True, "total": len(events)}

    def metrics(self) -> dict[str, Any]:
        registry = self.guard.metrics.registry
        return {"prometheus": registry.render_prometheus(), "snapshot": registry.snapshot()}

    def verify_chain(self) -> dict[str, Any]:
        if self.audit_log is None:
            return {"ok": False, "error": "audit log not configured"}
        try:
            return verify_audit_chain(self.audit_log, include_rotated=True)
        except (AuditLogError, OSError) as exc:
            return {"ok": False, "error": str(exc)}

    # -- auth & dispatch ----------------------------------------------------
    def authorized(self, headers: Mapping[str, str]) -> bool:
        if self.token is None:
            return True
        supplied = headers.get("x-console-token", "")
        if not supplied:
            auth = headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        if not supplied:
            return False
        return hmac.compare_digest(supplied.encode("utf-8"), self.token.encode("utf-8"))

    def resolve_identity(self, headers: Mapping[str, str]) -> tuple[str, tuple[str, ...]]:
        """Return ``(subject, groups)`` for a console request.

        By default reads the identity headers injected by ``SSOGateMiddleware``
        (which strips client-forged copies).  Only enable ``rbac`` behind the
        SSO gate or another trusted authenticator/proxy that sets them.
        """
        if self.identity_resolver is not None:
            raw = self.identity_resolver(headers)
            subject, groups = raw
            cleaned_subject = _identity_text(subject, 256)
            cleaned_groups = tuple(
                text for text in (_identity_text(group, 256) for group in groups) if text
            )[:64]
            return cleaned_subject, cleaned_groups
        subject = _identity_text(headers.get("x-rag-guard-subject", ""), 256)
        raw_groups = headers.get("x-rag-guard-groups", "")
        groups = tuple(part.strip() for part in raw_groups.split(",") if part.strip())[:64]
        return subject, groups

    @staticmethod
    def _permission_for(method: str, subpath: str) -> str | None:
        if method == "GET" and subpath == "":
            return "console:view"
        if method == "GET" and subpath == "/api/overview":
            return "console:view"
        if method == "GET" and subpath == "/api/cluster":
            return "console:view"
        if method == "GET" and subpath == "/api/audit":
            return "audit:read"
        if method == "GET" and subpath == "/api/metrics":
            return "metrics:read"
        if subpath == "/api/verify" and method in {"GET", "POST"}:
            return "audit:verify"
        return None

    def _json(self, status: int, payload: Mapping[str, Any]) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
            *_SECURITY_HEADERS,
        ]
        return status, headers, body

    def _html(self, status: int, text: str) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
        body = text.encode("utf-8")
        headers = [
            (b"content-type", b"text/html; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
            *_SECURITY_HEADERS,
        ]
        return status, headers, body

    def dispatch(
        self,
        method: str,
        subpath: str,
        query: Mapping[str, list[str]] | str | bytes | None,
        headers: Mapping[str, str],
    ) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
        """Handle a console-local request; ``subpath`` is relative to the mount."""
        if not self.authorized(headers):
            status, hdrs, body = self._json(401, {"error": "unauthorized"})
            hdrs.append((b"www-authenticate", b'Bearer realm="rag-guard-console"'))
            return status, hdrs, body
        method = method.upper()
        subpath = subpath.rstrip("/") or ""
        if isinstance(query, (bytes, bytearray)):
            query = parse_qs(bytes(query).decode("latin-1"))
        elif isinstance(query, str):
            query = parse_qs(query)
        params = query or {}
        if self.rbac is not None:
            subject, groups = self.resolve_identity(headers)
            if not subject:
                status, hdrs, body = self._json(401, {"error": "unauthenticated"})
                hdrs.append((b"www-authenticate", b'Bearer realm="rag-guard-console"'))
                return status, hdrs, body
            roles = self.rbac.roles_for(subject, groups)
            permission = self._permission_for(method, subpath)
            if subpath == "/api/me":
                return self._json(
                    200,
                    {
                        "subject": subject,
                        "groups": list(groups),
                        "roles": list(roles),
                        "permissions": sorted(self.rbac.permissions_for(subject, groups)),
                    },
                )
            if permission is not None:
                decision = self.rbac.authorize(subject, groups, permission)
                if not decision["allowed"]:
                    return self._json(
                        403,
                        {
                            "error": "forbidden",
                            "permission": permission,
                            "reason": decision["reason"],
                            "subject": subject,
                            "roles": list(roles),
                        },
                    )
        try:
            if method == "GET":
                if subpath == "":
                    return self._html(200, CONSOLE_HTML)
                if subpath == "/api/overview":
                    return self._json(200, self.overview())
                if subpath == "/api/cluster":
                    return self._json(200, self.cluster_status())
                if subpath == "/api/audit":
                    limit_raw = (params.get("limit") or [None])[0]
                    limit = int(limit_raw) if limit_raw is not None and limit_raw != "" else None
                    payload = self.audit_events(
                        limit=limit,
                        event=(params.get("event") or [None])[0] or None,
                        decision=(params.get("decision") or [None])[0] or None,
                        trace_id=(params.get("trace_id") or [None])[0] or None,
                    )
                    return self._json(200, payload)
                if subpath == "/api/metrics":
                    return self._json(200, self.metrics())
                if subpath == "/api/verify":
                    return self._json(200, self.verify_chain())
            elif method == "POST" and subpath == "/api/verify":
                return self._json(200, self.verify_chain())
            elif method not in {"GET", "POST"}:
                status, hdrs, body = self._json(405, {"error": "method_not_allowed"})
                hdrs.append((b"allow", b"GET, POST"))
                return status, hdrs, body
            return self._json(404, {"error": "not_found"})
        except ValueError as exc:
            return self._json(400, {"error": "bad_request", "detail": str(exc)})


class ConsoleASGIMiddleware:
    """Serve the management console next to an ASGI app at ``path``."""

    def __init__(
        self,
        app: Any,
        *,
        console: ManagementConsole | None = None,
        guard: Guard | None = None,
        audit_log: str | None = None,
        token: str | None = None,
        path: str = "/_rag_guard",
        cluster: ClusterState | None = None,
        cluster_leader_name: str = "default",
        cluster_ttl: float = 15.0,
    ) -> None:
        self.app = app
        self.console = console if console is not None else ManagementConsole(
            guard=guard,
            audit_log=audit_log,
            token=token,
            cluster=cluster,
            cluster_leader_name=cluster_leader_name,
            cluster_ttl=cluster_ttl,
        )
        self.path = _normalize_prefix(path)

    def _match(self, raw_path: str) -> str | None:
        if raw_path == self.path:
            return ""
        if raw_path.startswith(self.path + "/"):
            return raw_path[len(self.path) :]
        return None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        subpath = self._match(str(scope.get("path", "")))
        if subpath is None:
            await self.app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", []) or []
        }
        status, response_headers, body = self.console.dispatch(
            str(scope.get("method", "GET")), subpath, scope.get("query_string", b""), headers
        )
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": response_headers,
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})


class ConsoleWSGIMiddleware:
    """Serve the management console next to a WSGI app at ``path``."""

    def __init__(
        self,
        app: Any,
        *,
        console: ManagementConsole | None = None,
        guard: Guard | None = None,
        audit_log: str | None = None,
        token: str | None = None,
        path: str = "/_rag_guard",
        cluster: ClusterState | None = None,
        cluster_leader_name: str = "default",
        cluster_ttl: float = 15.0,
    ) -> None:
        self.app = app
        self.console = console if console is not None else ManagementConsole(
            guard=guard,
            audit_log=audit_log,
            token=token,
            cluster=cluster,
            cluster_leader_name=cluster_leader_name,
            cluster_ttl=cluster_ttl,
        )
        self.path = _normalize_prefix(path)

    def _match(self, raw_path: str) -> str | None:
        if raw_path == self.path:
            return ""
        if raw_path.startswith(self.path + "/"):
            return raw_path[len(self.path) :]
        return None

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        subpath = self._match(str(environ.get("PATH_INFO", "") or "/"))
        if subpath is None:
            return self.app(environ, start_response)
        headers = {}
        for key, value in environ.items():
            if key.startswith("HTTP_"):
                headers[key[5:].replace("_", "-").lower()] = str(value)
        if environ.get("CONTENT_TYPE"):
            headers["content-type"] = str(environ["CONTENT_TYPE"])
        status, response_headers, body = self.console.dispatch(
            str(environ.get("REQUEST_METHOD", "GET")),
            subpath,
            str(environ.get("QUERY_STRING", "") or ""),
            headers,
        )
        from http import HTTPStatus

        phrase = HTTPStatus(status).phrase
        start_response(f"{status} {phrase}", [(k.decode("latin-1"), v.decode("latin-1")) for k, v in response_headers])
        return [body]


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _ThreadingWSGIServer(WSGIServer):
    daemon_threads = True


def _not_found(environ: Mapping[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
    body = b'{"error":"not_found"}'
    start_response(
        "404 Not Found",
        [("Content-Type", "application/json; charset=utf-8"), ("Content-Length", str(len(body)))],
    )
    return [body]


def serve_console(
    console: ManagementConsole,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    ready: threading.Event | None = None,
) -> Any:
    """Build a threaded stdlib WSGI server exposing only the console.

    The caller owns the returned server: call ``serve_forever()`` or
    ``server.shutdown()`` in another thread.  A ``ready`` event, when given, is
    set once the listening socket is bound (useful for tests with port 0).
    """
    app = ConsoleWSGIMiddleware(_not_found, console=console)
    server = make_server(host, port, app, server_class=_ThreadingWSGIServer, handler_class=_QuietHandler)
    if ready is not None:
        ready.set()
    return server


@contextlib.contextmanager
def running_console(console: ManagementConsole, *, host: str = "127.0.0.1", port: int = 0) -> Iterable[Any]:
    """Run :func:`serve_console` in a daemon thread and yield the server."""
    ready = threading.Event()
    server = serve_console(console, host=host, port=port, ready=ready)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    ready.wait(5.0)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2.0)