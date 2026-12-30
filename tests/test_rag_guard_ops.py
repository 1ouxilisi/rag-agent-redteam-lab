"""Offline tests for rag-guard 1.12.0: management console, cluster HA state, SIEM forwarding."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from wsgiref.util import setup_testing_defaults

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from rag_guard import (  # noqa: E402
    AuditLogger,
    Guard,
    __version__ as RAG_GUARD_VERSION,
    cli as cli_module,
)
from rag_guard.cluster import ClusterError, ClusterIdempotencyCache, ClusterState  # noqa: E402
from rag_guard.console import (  # noqa: E402
    ConsoleASGIMiddleware,
    ConsoleWSGIMiddleware,
    ManagementConsole,
    running_console,
)
from rag_guard.siem import (  # noqa: E402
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


def _call_wsgi(app, path: str, method: str = "GET", query: str = "", headers: dict | None = None):
    environ: dict = {}
    setup_testing_defaults(environ)
    environ["PATH_INFO"] = path
    environ["REQUEST_METHOD"] = method
    environ["QUERY_STRING"] = query
    for key, value in (headers or {}).items():
        environ["HTTP_" + key.upper().replace("-", "_")] = value
    captured: dict = {}

    def start(status, response_headers, exc_info=None):
        captured["status"] = int(status.split()[0])
        captured["headers"] = dict(response_headers)

    body = b"".join(app(environ, start))
    return captured["status"], captured["headers"], body


class TestManagementConsole(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rag-guard-console-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_asgi_dashboard_auth_and_api(self):
        app = FastAPI()

        @app.get("/ping")
        def ping():
            return {"pong": True}

        audit_path = self.tmp / "audit.jsonl"
        guard = Guard(audit_path=audit_path, audit_chain=True)
        guard.log_event({"event": "tool_call", "decision": "deny", "code": "tool_not_allowed", "tool": "run"})
        guard.log_event({"event": "ingest_blocked", "decision": "block", "path": "/ingest"})
        console = ManagementConsole(guard, token="s3cret", started_at=time.time() - 10)
        client = TestClient(ConsoleASGIMiddleware(app, console=console))

        denied = client.get("/_rag_guard")
        self.assertEqual(denied.status_code, 401)
        self.assertIn("Bearer", denied.headers["www-authenticate"])
        self.assertEqual(denied.headers["x-frame-options"], "DENY")
        self.assertEqual(denied.headers["cache-control"], "no-store")
        self.assertEqual(client.get("/_rag_guard", headers={"X-Console-Token": "wrong"}).status_code, 401)

        good = {"X-Console-Token": "s3cret"}
        page = client.get("/_rag_guard", headers=good)
        self.assertEqual(page.status_code, 200)
        self.assertIn("rag-guard 轻量管理后台", page.text)
        self.assertNotIn("<script src", page.text)
        self.assertIn("default-src 'none'", page.headers["content-security-policy"])

        overview = client.get("/_rag_guard/api/overview", headers={"Authorization": "Bearer s3cret"})
        self.assertEqual(overview.status_code, 200)
        data = overview.json()
        self.assertEqual(data["version"], RAG_GUARD_VERSION)
        self.assertEqual(data["audit"]["events"], 2)
        self.assertEqual(data["audit"]["files"], 1)
        self.assertGreater(data["audit"]["size_bytes"], 0)
        self.assertEqual(data["policy"]["tools"], len(guard.policy.tools))
        self.assertGreaterEqual(data["uptime_seconds"], 10)

        audit = client.get("/_rag_guard/api/audit?limit=1", headers=good).json()
        self.assertEqual(len(audit["events"]), 1)
        self.assertEqual(audit["events"][0]["event"], "ingest_blocked")
        filtered = client.get("/_rag_guard/api/audit?event=tool_call", headers=good).json()
        self.assertEqual([e["event"] for e in filtered["events"]], ["tool_call"])
        self.assertEqual(client.get("/_rag_guard/api/audit?limit=abc", headers=good).status_code, 400)

        metrics = client.get("/_rag_guard/api/metrics", headers=good).json()
        self.assertIn("prometheus", metrics)
        self.assertIsInstance(metrics["snapshot"], dict)
        verify = client.post("/_rag_guard/api/verify", headers=good).json()
        self.assertTrue(verify["ok"])
        self.assertEqual(verify["chained"], 2)

        self.assertEqual(client.get("/_rag_guard/api/nope", headers=good).status_code, 404)
        method = client.put("/_rag_guard/api/overview", headers=good)
        self.assertEqual(method.status_code, 405)
        self.assertIn("GET", method.headers["allow"])
        self.assertEqual(client.get("/ping").json(), {"pong": True})

        with self.assertRaises(ValueError):
            ManagementConsole(token="   ")
        with self.assertRaises(ValueError):
            ConsoleASGIMiddleware(app, console=console, path="console")

    def test_wsgi_adapter_and_standalone_server(self):
        audit_path = self.tmp / "audit.jsonl"
        guard = Guard(audit_path=audit_path, audit_chain=True)
        guard.log_event({"event": "tool_call", "decision": "allow", "tool": "ok"})
        console = ManagementConsole(guard, token="tok")

        def fallback(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"upstream"]

        wsgi_app = ConsoleWSGIMiddleware(fallback, console=console)
        status, headers, body = _call_wsgi(wsgi_app, "/_rag_guard")
        self.assertEqual(status, 401)
        self.assertEqual(headers["x-frame-options"], "DENY")
        status, headers, body = _call_wsgi(
            wsgi_app, "/_rag_guard/api/audit", query="limit=5", headers={"X-Console-Token": "tok"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["events"][0]["event"], "tool_call")
        status, headers, body = _call_wsgi(
            wsgi_app, "/_rag_guard/api/overview", headers={"Authorization": "Bearer tok"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["version"], RAG_GUARD_VERSION)
        status, headers, body = _call_wsgi(wsgi_app, "/health")
        self.assertEqual((status, body), (200, b"upstream"))

        open_console = ManagementConsole(guard)
        with running_console(open_console) as server:
            port = server.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/_rag_guard", timeout=5) as response:
                page = response.read().decode("utf-8")
                self.assertIn("rag-guard 轻量管理后台", page)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/_rag_guard/api/overview", timeout=5) as response:
                payload = json.loads(response.read())
                self.assertEqual(payload["version"], RAG_GUARD_VERSION)
                self.assertEqual(payload["audit"]["events"], 1)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=5)
            self.assertEqual(caught.exception.code, 404)
            caught.exception.close()

    def test_cluster_status_endpoint_and_redaction(self):
        db = self.tmp / "cluster.sqlite3"
        cluster = ClusterState(db, node_id="node-a", default_ttl=15.0)
        cluster.register_node(
            endpoint="https://node-a.example",
            version=RAG_GUARD_VERSION,
            meta={"zone": "cn", "api_token": "secret-value"},
        )
        self.assertTrue(cluster.acquire_leader("alert-dispatch", ttl=15.0))
        console = ManagementConsole(
            Guard(),
            token="tok",
            cluster=cluster,
            cluster_leader_name="alert-dispatch",
        )
        client = TestClient(ConsoleASGIMiddleware(FastAPI(), console=console))
        headers = {"X-Console-Token": "tok"}

        overview = client.get("/_rag_guard/api/overview", headers=headers).json()
        self.assertTrue(overview["cluster"]["configured"])
        self.assertEqual(overview["cluster"]["leader"], "node-a")
        self.assertTrue(overview["cluster"]["is_leader"])

        response = client.get("/_rag_guard/api/cluster", headers=headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["configured"])
        self.assertEqual(data["current_node_id"], "node-a")
        self.assertTrue(data["is_leader"])
        self.assertEqual(data["leader"]["holder"], "node-a")
        node = data["nodes"][0]
        self.assertEqual(node["meta"]["zone"], "cn")
        self.assertEqual(node["meta"]["api_token"], "[REDACTED]")
        self.assertNotIn("secret-value", response.text)

        unconfigured = ManagementConsole(Guard(), token="tok")
        plain = TestClient(ConsoleASGIMiddleware(FastAPI(), console=unconfigured))
        self.assertEqual(
            plain.get("/_rag_guard/api/cluster", headers=headers).json(),
            {"configured": False},
        )


class TestClusterState(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rag-guard-cluster-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.db = self.tmp / "cluster.sqlite3"
        self.now = [1000.0]

    def _state(self, node_id: str) -> ClusterState:
        return ClusterState(self.db, node_id=node_id, clock=lambda: self.now[0], default_ttl=15.0)

    def test_nodes_quorum_and_ttl(self):
        n1, n2 = self._state("n1"), self._state("n2")
        reg = n1.register_node(endpoint="http://n1", version=RAG_GUARD_VERSION, meta={"zone": "a"})
        self.assertTrue(reg["alive"])
        n2.register_node(ttl=5.0)
        self.now[0] = 1010.0
        self.assertEqual([node["node_id"] for node in n1.list_nodes()], ["n1"])
        self.assertEqual(n1.list_nodes()[0]["meta"], {"zone": "a"})
        self.assertEqual(len(n1.list_nodes(include_stale=True)), 2)
        q = n1.quorum(size=3)
        self.assertEqual((q["alive"], q["total"], q["quorum"], q["healthy"]), (1, 3, 2, False))
        n3 = self._state("n3")
        n3.register_node(ttl=20.0)
        q = n1.quorum(size=3)
        self.assertEqual((q["alive"], q["healthy"]), (2, True))
        self.assertIn("n1", q["nodes"])
        self.assertEqual(n1.prune_stale(), 1)
        self.assertEqual([node["node_id"] for node in n1.list_nodes(include_stale=True)], ["n1", "n3"])
        with self.assertRaises(ClusterError):
            n2.heartbeat()
        beat = n1.heartbeat(ttl=30.0)
        self.assertEqual((beat["node_id"], beat["ttl"]), ("n1", 30.0))
        self.assertTrue(n1.deregister_node()["removed"])
        with self.assertRaises(ValueError):
            ClusterState(self.db, node_id="  ")
        with self.assertRaises(ValueError):
            ClusterState(self.db, default_ttl=0)

    def test_leader_election_fencing(self):
        n1, n2 = self._state("n1"), self._state("n2")
        self.assertTrue(n1.acquire_leader(ttl=10.0))
        self.assertFalse(n2.acquire_leader(ttl=10.0))
        leader = n1.get_leader()
        self.assertEqual((leader["holder"], leader["token"], leader["active"]), ("n1", 1, True))
        self.assertTrue(n1.renew_leader(ttl=10.0))
        self.assertFalse(n2.renew_leader(ttl=10.0))
        self.now[0] = 1011.0
        self.assertFalse(n1.renew_leader(ttl=10.0))
        self.assertTrue(n2.acquire_leader(ttl=10.0))
        leader = n1.get_leader()
        self.assertEqual((leader["holder"], leader["token"]), ("n2", 2))
        self.assertFalse(n1.acquire_leader(ttl=10.0))
        self.assertTrue(n2.step_down())
        self.assertIsNone(n1.get_leader())
        self.assertTrue(n1.acquire_leader(ttl=10.0))
        self.assertEqual(n1.get_leader()["token"], 3)

    def test_shared_rate_limit_and_nonces(self):
        n1, n2 = self._state("n1"), self._state("n2")
        self.now[0] = 100.0
        first = n1.check_rate_limit("api:user-1", 3, 10.0)
        second = n2.check_rate_limit("api:user-1", 3, 10.0)
        self.assertEqual((first["allowed"], first["count"], first["remaining"]), (True, 1, 2))
        self.assertEqual((second["allowed"], second["count"], second["remaining"]), (True, 2, 1))
        self.assertEqual(first["reset_at"], 110.0)
        denied = n1.check_rate_limit("api:user-1", 3, 10.0, cost=2)
        self.assertEqual((denied["allowed"], denied["remaining"], denied["count"]), (False, 1, 2))
        third = n2.check_rate_limit("api:user-1", 3, 10.0)
        self.assertEqual((third["allowed"], third["count"], third["remaining"]), (True, 3, 0))
        self.assertFalse(n1.check_rate_limit("api:user-1", 3, 10.0)["allowed"])
        self.assertTrue(n2.check_rate_limit("api:user-2", 3, 10.0)["allowed"])
        self.now[0] = 110.0
        reset = n1.check_rate_limit("api:user-1", 3, 10.0)
        self.assertEqual((reset["allowed"], reset["count"], reset["reset_at"]), (True, 1, 120.0))
        for kwargs in ({"limit": 0}, {"limit": True}, {"window_seconds": 0.0}, {"cost": 0}):
            options = {"scope": "s", "limit": 1, "window_seconds": 1.0}
            options.update(kwargs)
            with self.assertRaises(ValueError):
                n1.check_rate_limit(**options)
        with self.assertRaises(ValueError):
            n1.check_rate_limit("  ", 1, 1.0)

        self.assertTrue(n1.remember_nonce("sha256:jti-1", ttl=60.0))
        self.assertFalse(n2.remember_nonce("sha256:jti-1", ttl=60.0))
        self.assertTrue(n2.is_nonce_seen("sha256:jti-1"))
        self.now[0] = 171.0
        self.assertFalse(n2.is_nonce_seen("sha256:jti-1"))
        self.assertTrue(n2.remember_nonce("sha256:jti-1", ttl=60.0))
        with self.assertRaises(ValueError):
            n1.remember_nonce("")

    def test_shared_idempotency_cache(self):
        n1, n2 = self._state("n1"), self._state("n2")
        cache1 = ClusterIdempotencyCache(n1, ttl=60.0)
        cache2 = ClusterIdempotencyCache(n2, ttl=60.0)
        self.assertTrue(cache1.seen("alert-1"))
        self.assertFalse(cache2.seen("alert-1"))
        self.assertTrue(cache1.release("alert-1"))
        self.assertTrue(cache2.seen("alert-1"))
        self.assertFalse(cache2.seen("alert-1"))
        with self.assertRaises(ClusterError):
            cache1.seen("")
        with self.assertRaises(ClusterError):
            ClusterIdempotencyCache(n1, ttl=0)

    def test_audit_anchor_sync_and_divergence(self):
        audit_path = self.tmp / "audit.jsonl"
        guard = Guard(audit_path=audit_path, audit_chain=True)
        guard.log_event({"event": "tool_call", "decision": "allow", "tool": "a"})
        guard.log_event({"event": "tool_call", "decision": "allow", "tool": "b"})
        n1, n2 = self._state("n1"), self._state("n2")
        first = n1.sync_audit_anchor("prod", audit_path)
        self.assertEqual((first["status"], first["local_seq"], first["ok"]), ("ok", 2, True))
        anchor = n2.read_audit_anchor("prod")
        self.assertEqual((anchor["seq"], anchor["node_id"]), (2, "n1"))

        guard.log_event({"event": "tool_call", "decision": "deny", "tool": "c"})
        ahead = n2.sync_audit_anchor("prod", audit_path)
        self.assertEqual((ahead["status"], ahead["local_seq"], ahead["anchor_seq"]), ("ahead", 3, 3))
        self.assertEqual(n1.read_audit_anchor("prod")["node_id"], "n2")
        original_hash = n1.read_audit_anchor("prod")["hash"]

        lines = audit_path.read_text(encoding="utf-8").splitlines()
        behind_path = self.tmp / "behind.jsonl"
        behind_path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
        behind = n1.sync_audit_anchor("prod", behind_path)
        self.assertEqual((behind["status"], behind["ok"], behind["anchor_seq"]), ("behind", False, 3))

        diverged_path = self.tmp / "diverged.jsonl"
        tampered = [json.loads(line) for line in lines]
        tampered[-1]["hash"] = "0" * 64
        diverged_path.write_text("\n".join(json.dumps(item) for item in tampered) + "\n", encoding="utf-8")
        diverged = n1.sync_audit_anchor("prod", diverged_path)
        self.assertEqual((diverged["status"], diverged["ok"]), ("diverged", False))
        self.assertEqual(n1.read_audit_anchor("prod")["hash"], original_hash)

        plain_path = self.tmp / "plain.jsonl"
        plain_path.write_text('{"event": "x"}\n', encoding="utf-8")
        with self.assertRaises(ClusterError):
            n1.sync_audit_anchor("prod", plain_path)
        self.assertTrue(n1.register_node(version=RAG_GUARD_VERSION))
        snap = n1.snapshot()
        self.assertEqual(snap["quorum"]["alive"], 1)
        self.assertIn("leader", snap)


class TestSIEMForwarding(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rag-guard-siem-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_format_cef_leef_syslog_json(self):
        from datetime import datetime, timezone

        event = {
            "ts": "2026-12-30T05:00:00.123Z",
            "event": "tool_call",
            "decision": "blocked",
            "code": "RG002",
            "tool": "foo",
            "trace_id": "tr-1",
            "user": "alice",
            "reason": "bad|value=x^y\nline",
            "seq": 7,
        }
        epoch_ms = int(datetime(2026, 12, 30, 5, 0, 0, 123000, tzinfo=timezone.utc).timestamp() * 1000)
        cef = format_cef(event)
        self.assertTrue(cef.startswith(f"CEF:0|RAGGuard|rag-guard|{RAG_GUARD_VERSION}|RG002|tool_call|8|"))
        self.assertIn(f"rt={epoch_ms}", cef)
        self.assertIn("suser=alice", cef)
        self.assertIn("cs1=tool_call", cef)
        self.assertIn("cs2=blocked", cef)
        self.assertIn("cs3=RG002", cef)
        self.assertIn("cs4=foo", cef)
        self.assertIn("cs5=tr-1", cef)
        self.assertIn("msg=bad|value\\=x^y line", cef)
        allowed = dict(event, decision="allow")
        self.assertEqual(format_cef(allowed).split("|")[6], "3")
        escaped = format_cef(dict(event, code="a|b", event="ev|t"))
        self.assertIn("|a\\|b|ev\\|t|8|", escaped)

        leef = format_leef(dict(event, code="a=b^c\\d"))
        self.assertTrue(leef.startswith(f"LEEF:2.0|RAGGuard|rag-guard|{RAG_GUARD_VERSION}|tool_call|^|"))
        self.assertIn("event=tool_call", leef)
        self.assertIn("decision=blocked", leef)
        self.assertIn("code=a\\=b\\^c\\\\d", leef)
        self.assertIn("user=alice", leef)

        syslog = format_syslog(event, hostname="edge-1")
        self.assertTrue(syslog.startswith("<132>1 2026-12-30T05:00:00.123Z edge-1 rag-guard - - [rag-guard@32473 "))
        self.assertIn('event="tool_call" decision="blocked" code="RG002"', syslog)
        self.assertEqual(json.loads(syslog.split("] ", 1)[1]), event)
        self.assertTrue(format_syslog(allowed, hostname="edge-1").startswith("<134>1 "))
        escaped_sd = format_syslog(dict(event, code='a"b]c\\d'), hostname="edge-1")
        self.assertIn('code="a\\"b\\]c\\\\d"', escaped_sd)

        self.assertEqual(json.loads(format_json(event)), event)
        self.assertEqual(format_event(event, "json"), format_json(event))
        with self.assertRaises(ValueError):
            format_event(event, "xml")

    def test_forwarder_incremental_checkpoint_and_retry(self):
        audit_path = self.tmp / "audit.jsonl"
        logger = AuditLogger(audit_path, hash_chain=True)
        for index in range(3):
            logger.log({"event": "tool_call", "decision": "allow", "tool": f"t{index}"})
        transport = MemoryTransport()
        checkpoint = self.tmp / "state" / "siem.json"
        forwarder = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint, batch_size=2)
        result = forwarder.forward_once()
        self.assertTrue(result["ok"])
        self.assertEqual((result["read"], result["sent"], result["batches"]), (3, 3, 2))
        self.assertEqual(result["offset"], audit_path.stat().st_size)
        self.assertEqual([len(batch) for batch in transport.batches], [2, 1])
        self.assertTrue(transport.batches[0][0].startswith("CEF:0|RAGGuard|rag-guard|"))
        self.assertTrue(checkpoint.exists())
        self.assertEqual(stat.S_IMODE(checkpoint.stat().st_mode) & 0o777, 0o600)

        again = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint).forward_once()
        self.assertEqual((again["read"], again["sent"]), (0, 0))
        self.assertEqual(len(transport.batches), 2)

        with audit_path.open("ab") as handle:
            handle.write(b'{"event": "tool_call", "decision": "deny"')
        partial = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint).forward_once()
        self.assertEqual((partial["read"], partial["sent"]), (0, 0))
        self.assertLess(partial["offset"], audit_path.stat().st_size)
        with audit_path.open("ab") as handle:
            handle.write(b', "code": "x"}\n')
        completed = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint).forward_once()
        self.assertEqual((completed["read"], completed["sent"]), (1, 1))
        self.assertIn("cs2=deny", transport.batches[-1][0])

        with audit_path.open("ab") as handle:
            handle.write(b"not-json\n")
        invalid = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint).forward_once()
        self.assertEqual((invalid["read"], invalid["sent"], invalid["invalid"]), (1, 0, 1))

        logger.log({"event": "tool_call", "decision": "deny", "tool": "f1"})
        logger.log({"event": "tool_call", "decision": "deny", "tool": "f2"})

        class FlakyTransport:
            def __init__(self):
                self.calls = 0
                self.sent = []

            def send(self, batch):
                self.calls += 1
                if self.calls == 1:
                    raise SIEMError("transient_down")
                self.sent.append(list(batch))
                return len(batch)

        sleeps: list[float] = []
        flaky = FlakyTransport()
        retried = SiemForwarder(
            audit_path,
            transport=flaky,
            checkpoint=checkpoint,
            batch_size=1,
            retries=1,
            retry_backoff=0.25,
            sleep=sleeps.append,
        ).forward_once()
        self.assertTrue(retried["ok"])
        self.assertEqual((retried["sent"], flaky.calls, sleeps), (2, 3, [0.25]))

        logger.log({"event": "tool_call", "decision": "deny", "tool": "f3"})
        before = json.loads(checkpoint.read_text(encoding="utf-8"))["offset"]

        class DownTransport:
            def send(self, batch):
                raise SIEMError("still_down")

        failed = SiemForwarder(audit_path, transport=DownTransport(), checkpoint=checkpoint).forward_once()
        self.assertFalse(failed["ok"])
        self.assertEqual((failed["error"], failed["offset"]), ("still_down", before))
        self.assertEqual(json.loads(checkpoint.read_text(encoding="utf-8"))["offset"], before)
        recovered = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint).forward_once()
        self.assertEqual((recovered["ok"], recovered["read"], recovered["sent"]), (True, 1, 1))
        self.assertEqual(recovered["offset"], audit_path.stat().st_size)

    def test_forwarder_rotation_and_truncation(self):
        audit_path = self.tmp / "audit.jsonl"
        checkpoint = self.tmp / "siem.json"
        first = AuditLogger(audit_path, hash_chain=True)
        first.log({"event": "a"})
        first.log({"event": "b"})
        transport = MemoryTransport()
        forwarder = SiemForwarder(audit_path, transport=transport, checkpoint=checkpoint, batch_size=10)
        self.assertEqual(forwarder.forward_once()["sent"], 2)

        rotated_source = self.tmp / "rotated.jsonl"
        second = AuditLogger(rotated_source, hash_chain=True)
        second.log({"event": "c"})
        os.replace(rotated_source, audit_path)
        rotated = forwarder.forward_once()
        self.assertEqual((rotated["ok"], rotated["read"], rotated["sent"]), (True, 1, 1))
        self.assertIn("cs1=c", transport.batches[-1][0])

        audit_path.write_text('{"event": "tiny"}\n', encoding="utf-8")
        truncated = forwarder.forward_once()
        self.assertEqual((truncated["ok"], truncated["read"], truncated["sent"]), (True, 1, 1))
        self.assertIn("cs1=tiny", transport.batches[-1][0])
        forwarder.reset_checkpoint()
        self.assertFalse(checkpoint.exists())

    def test_http_and_syslog_transports(self):
        received: list[dict] = []

        class Collector(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                received.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": self.rfile.read(length).decode("utf-8"),
                    }
                )
                if self.path == "/fail":
                    self.send_response(500)
                else:
                    self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        ndjson = HTTPTransport(f"{base}/collect", headers={"Authorization": "Bearer tok"}, timeout=5.0)
        self.assertEqual(ndjson.send(["cef-a", "cef-b"]), 2)
        self.assertEqual(received[-1]["body"], "cef-a\ncef-b\n")
        self.assertEqual(received[-1]["headers"]["authorization"], "Bearer tok")
        self.assertEqual(received[-1]["headers"]["content-type"], "application/x-ndjson; charset=utf-8")
        HTTPTransport(f"{base}/collect", mode="json_array").send(["x", "y"])
        self.assertEqual(json.loads(received[-1]["body"]), ["x", "y"])
        HTTPTransport(f"{base}/collect", mode="splunk_hec").send(["x", "y"])
        self.assertEqual(
            [json.loads(line) for line in received[-1]["body"].splitlines()],
            [{"event": "x"}, {"event": "y"}],
        )
        with self.assertRaises(SIEMError) as caught:
            HTTPTransport(f"{base}/fail").send(["x"])
        self.assertEqual(str(caught.exception), "http_status_500")
        self.assertEqual(HTTPTransport(f"{base}/collect").send([]), 0)
        for kwargs in (
            {"url": "ftp://example.com", "mode": "ndjson"},
            {"url": base, "mode": "xml"},
            {"url": base, "timeout": 0},
            {"url": base, "headers": {"X-Bad": "a\r\nb"}},
            {"url": base, "headers": {"Bad:Name": "x"}},
        ):
            with self.assertRaises(ValueError):
                HTTPTransport(**kwargs)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(2.0)
            port = udp.getsockname()[1]
            syslog = SyslogTransport("127.0.0.1", port, protocol="udp", timeout=2.0)
            self.assertEqual(syslog.send(["<134>1 msg-a", "<134>1 msg-b"]), 2)
            self.assertEqual(udp.recvfrom(4096)[0], b"<134>1 msg-a")
            self.assertEqual(udp.recvfrom(4096)[0], b"<134>1 msg-b")
            self.assertEqual(syslog.send([]), 0)
        for kwargs in (
            {"host": "", "port": 514},
            {"host": "127.0.0.1", "port": 0},
            {"host": "127.0.0.1", "port": 514, "protocol": "tls"},
            {"host": "127.0.0.1", "port": 514, "timeout": -1},
        ):
            with self.assertRaises(ValueError):
                SyslogTransport(**kwargs)
        with self.assertRaises(SIEMError):
            SyslogTransport("127.0.0.1", 9, protocol="tcp", timeout=0.5).send(["x"])

    def test_cli_siem_and_cluster(self):
        audit_path = self.tmp / "audit.jsonl"
        logger = AuditLogger(audit_path, hash_chain=True)
        logger.log({"event": "tool_call", "decision": "blocked", "code": "RG001", "tool": "x"})
        checkpoint = self.tmp / "cp" / "siem.json"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_module.main(
                [
                    "siem",
                    "forward",
                    "--audit-log",
                    str(audit_path),
                    "--dry-run",
                    "--format",
                    "leef",
                    "--checkpoint",
                    str(checkpoint),
                ]
            )
        self.assertEqual(code, 0)
        self.assertTrue(out.getvalue().strip().startswith("LEEF:2.0|"))
        self.assertTrue(json.loads(err.getvalue())["ok"])
        self.assertFalse(checkpoint.exists())

        received: list[bytes] = []

        class Sink(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}/logs"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                [
                    "siem",
                    "forward",
                    "--audit-log",
                    str(audit_path),
                    "--format",
                    "json",
                    "--http-url",
                    url,
                    "--http-header",
                    "X-Api-Key: abc",
                    "--checkpoint",
                    str(checkpoint),
                ]
            )
        self.assertEqual(code, 0)
        summary = json.loads(out.getvalue())
        self.assertEqual((summary["ok"], summary["sent"]), (True, 1))
        self.assertEqual(json.loads(received[0].decode("utf-8"))["event"], "tool_call")
        self.assertTrue(checkpoint.exists())

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli_module.main(["siem", "forward", "--audit-log", str(audit_path)]), 1)
        self.assertIn("one of --dry-run", err.getvalue())

        state_path = self.tmp / "cluster.sqlite3"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                [
                    "cluster",
                    "status",
                    "--state",
                    str(state_path),
                    "--node-id",
                    "node-a",
                    "--register",
                    "--node-version",
                    RAG_GUARD_VERSION,
                ]
            )
        self.assertEqual(code, 0)
        snapshot = json.loads(out.getvalue())
        self.assertEqual(snapshot["node_id"], "node-a")
        self.assertEqual(snapshot["quorum"]["alive"], 1)
        self.assertEqual(
            (snapshot["nodes"][0]["node_id"], snapshot["nodes"][0]["version"]),
            ("node-a", RAG_GUARD_VERSION),
        )


if __name__ == "__main__":
    unittest.main()