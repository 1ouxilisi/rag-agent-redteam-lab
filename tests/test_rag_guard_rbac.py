"""Offline tests for rag-guard 1.14.0 RBAC policy and console integration."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from rag_guard import (  # noqa: E402
    DEFAULT_RBAC_DICT,
    PERMISSIONS,
    Guard,
    RBACError,
    RBACPolicy,
    cli as cli_module,
    load_rbac_policy,
)
from rag_guard.console import ConsoleASGIMiddleware, ConsoleWSGIMiddleware, ManagementConsole  # noqa: E402
from wsgiref.util import setup_testing_defaults  # noqa: E402


def _wsgi_call(app, path: str, *, method: str = "GET", headers: dict | None = None):
    environ: dict = {}
    setup_testing_defaults(environ)
    environ["PATH_INFO"] = path
    environ["REQUEST_METHOD"] = method
    for key, value in (headers or {}).items():
        environ["HTTP_" + key.upper().replace("-", "_")] = value
    captured: dict = {}

    def start(status, response_headers, exc_info=None):
        captured["status"] = int(status.split()[0])
        captured["headers"] = dict(response_headers)

    body = b"".join(app(environ, start))
    return captured["status"], captured["headers"], body


def _rbac_dict() -> dict:
    return {
        "version": 1,
        "roles": {
            "viewer": ["console:view", "policy:read", "metrics:read"],
            "auditor": [
                "console:view",
                "policy:read",
                "metrics:read",
                "audit:read",
                "audit:verify",
            ],
            "admin": ["*"],
        },
        "user_bindings": {"root": "admin", "aud": "auditor", "alice": "viewer"},
        "group_bindings": {"readers": "viewer", "secops": ["auditor", "viewer"]},
        "default_role": None,
    }


class TestRBACPolicy(unittest.TestCase):
    def test_policy_validation(self):
        default = RBACPolicy.default()
        self.assertEqual(set(default.roles), {"viewer", "auditor", "operator", "admin"})
        self.assertIsNone(default.default_role)
        self.assertEqual(default.to_dict(), RBACPolicy.from_dict(DEFAULT_RBAC_DICT).to_dict())
        self.assertEqual(set(default.permissions_for("root")), set())
        self.assertEqual(len(PERMISSIONS), 8)

        bad_payloads = [
            [],
            {"unknown": 1},
            {"version": 2, "roles": {"a": ["console:view"]}},
            {"version": True, "roles": {"a": ["console:view"]}},
            {"roles": {}},
            {"roles": {"*": ["console:view"]}},
            {"roles": {"": ["console:view"]}},
            {"roles": {"viewer": "console:view"}},
            {"roles": {"viewer": []}},
            {"roles": {"viewer": [""]}},
            {"roles": {"viewer": ["audit:delete"]}},
            {"roles": {"viewer": ["console:view"]}, "user_bindings": []},
            {"roles": {"viewer": ["console:view"]}, "user_bindings": {"alice": "ghost"}},
            {"roles": {"viewer": ["console:view"]}, "user_bindings": {"alice": 123}},
            {"roles": {"viewer": ["console:view"]}, "user_bindings": {"alice": []}},
            {"roles": {"viewer": ["console:view"]}, "group_bindings": {"ops": ["viewer", ""]}},
            {"roles": {"viewer": ["console:view"]}, "group_bindings": {"": "viewer"}},
            {"roles": {"viewer": ["console:view"]}, "default_role": "ghost"},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(RBACError):
                    RBACPolicy.from_dict(payload)
        with self.assertRaises(RBACError):
            RBACPolicy.from_dict({"roles": {"viewer": ["console:view"]}, "default_role": 1})
        with self.assertRaises(RBACError):
            load_rbac_policy(123)  # type: ignore[arg-type]
        with self.assertRaises(RBACError):
            load_rbac_policy(Path(tempfile.gettempdir()) / "does-not-exist-rbac.json")

    def test_role_resolution_and_permissions(self):
        policy = RBACPolicy.from_dict(_rbac_dict())
        self.assertEqual(policy.roles_for("alice"), ("viewer",))
        self.assertEqual(policy.roles_for("alice", ["readers", "secops"]), ("auditor", "viewer"))
        self.assertEqual(policy.roles_for("carol", ["readers"]), ("viewer",))
        self.assertEqual(policy.roles_for("nobody"), ())
        self.assertEqual(policy.roles_for(""), ())
        self.assertEqual(policy.roles_for(None, ["readers"]), ())

        viewer = policy.authorize("alice", [], "console:view")
        self.assertTrue(viewer["allowed"])
        self.assertEqual(viewer["reason"], "ok")
        self.assertEqual(viewer["roles"], ["viewer"])
        self.assertIn("metrics:read", viewer["permissions"])
        denied = policy.authorize("alice", [], "audit:read")
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["reason"], "missing_permission")
        no_role = policy.authorize("nobody", ["unknown"], "console:view")
        self.assertEqual((no_role["allowed"], no_role["reason"]), (False, "no_role"))

        auditor = policy.authorize("aud", [], "audit:verify")
        self.assertTrue(auditor["allowed"])
        self.assertIn("audit:read", auditor["permissions"])
        self.assertNotIn("policy:write", auditor["permissions"])
        self.assertFalse(policy.authorize("aud", [], "policy:write")["allowed"])

        admin = policy.authorize("root", [], "rbac:manage")
        self.assertTrue(admin["allowed"])
        self.assertEqual(set(admin["permissions"]), set(PERMISSIONS))
        with self.assertRaises(RBACError):
            policy.authorize("root", [], "")
        with self.assertRaises(RBACError):
            policy.authorize("root", [], "   ")
        with self.assertRaises(RBACError):
            policy.authorize("root", [], None)  # type: ignore[arg-type]

    def test_wildcard_group_and_default_role(self):
        policy = RBACPolicy.from_dict(
            {
                "roles": {"viewer": ["console:view"], "auditor": ["console:view", "audit:read"]},
                "group_bindings": {"*": "viewer", "sec": "auditor"},
                "default_role": None,
            }
        )
        self.assertEqual(policy.roles_for("anyone"), ("viewer",))
        self.assertEqual(policy.roles_for("anyone", ["sec"]), ("auditor", "viewer"))
        self.assertEqual(policy.roles_for(""), ())

        defaulted = RBACPolicy.from_dict(
            {
                "roles": {"viewer": ["console:view"]},
                "default_role": "viewer",
            }
        )
        self.assertEqual(defaulted.roles_for("someone"), ("viewer",))
        self.assertTrue(defaulted.authorize("someone", [], "console:view")["allowed"])
        explicit = RBACPolicy.from_dict(_rbac_dict())
        self.assertFalse(explicit.authorize("someone", [], "console:view")["allowed"])


class TestConsoleRBAC(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rag-guard-rbac-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.audit_path = self.tmp / "audit.jsonl"
        self.guard = Guard(audit_path=self.audit_path, audit_chain=True)
        self.guard.log_event({"event": "tool_call", "decision": "allow", "tool": "a"})
        self.guard.log_event({"event": "tool_call", "decision": "deny", "code": "rg_test", "tool": "b"})

    def _headers(self, subject: str | None, groups: str = "", token: str = "tok") -> dict:
        headers = {"X-Console-Token": token}
        if subject is not None:
            headers["X-Rag-Guard-Subject"] = subject
        if groups:
            headers["X-Rag-Guard-Groups"] = groups
        return headers

    def test_asgi_permission_matrix(self):
        app = FastAPI()

        @app.get("/ping")
        def ping():
            return {"pong": True}

        console = ManagementConsole(self.guard, token="tok", rbac=_rbac_dict())
        client = TestClient(ConsoleASGIMiddleware(app, console=console))

        # shared token still gates first
        self.assertEqual(client.get("/_rag_guard", headers={"X-Rag-Guard-Subject": "root"}).status_code, 401)
        self.assertEqual(
            client.get("/_rag_guard", headers=self._headers("root", token="wrong")).status_code, 401
        )
        # missing / forged identity is rejected with a Bearer challenge
        unauth = client.get("/_rag_guard", headers=self._headers(None))
        self.assertEqual(unauth.status_code, 401)
        self.assertEqual(unauth.json()["error"], "unauthenticated")
        self.assertIn("Bearer", unauth.headers["www-authenticate"])
        self.assertEqual(client.get("/_rag_guard", headers=self._headers(None, groups="secops")).status_code, 401)

        viewer = self._headers("bob", groups="readers")
        self.assertEqual(client.get("/_rag_guard", headers=viewer).status_code, 200)
        self.assertEqual(client.get("/_rag_guard/api/overview", headers=viewer).status_code, 200)
        self.assertEqual(client.get("/_rag_guard/api/metrics", headers=viewer).status_code, 200)
        denied_audit = client.get("/_rag_guard/api/audit", headers=viewer)
        self.assertEqual(denied_audit.status_code, 403)
        self.assertEqual(
            denied_audit.json(),
            {
                "error": "forbidden",
                "permission": "audit:read",
                "reason": "missing_permission",
                "subject": "bob",
                "roles": ["viewer"],
            },
        )
        self.assertEqual(client.post("/_rag_guard/api/verify", headers=viewer).status_code, 403)
        self.assertEqual(client.get("/_rag_guard/api/audit", headers=self._headers("aud")).status_code, 200)
        self.assertEqual(
            len(client.get("/_rag_guard/api/audit?limit=1", headers=self._headers("aud")).json()["events"]), 1
        )
        verified = client.post("/_rag_guard/api/verify", headers=self._headers("aud"))
        self.assertEqual(verified.status_code, 200)
        self.assertTrue(verified.json()["ok"])
        denied_metrics = client.get("/_rag_guard/api/metrics", headers=self._headers("aud"))
        self.assertEqual(denied_metrics.status_code, 200)
        self.assertEqual(
            client.get("/_rag_guard/api/overview", headers=self._headers("aud")).status_code, 200
        )
        # authenticated subject with no role is denied (403, reason no_role)
        ghost = client.get("/_rag_guard", headers=self._headers("ghost"))
        self.assertEqual(ghost.status_code, 403)
        self.assertEqual((ghost.json()["reason"], ghost.json()["roles"]), ("no_role", []))

        root = self._headers("root")
        for path in ("/_rag_guard", "/_rag_guard/api/overview", "/_rag_guard/api/audit", "/_rag_guard/api/metrics", "/_rag_guard/api/verify"):
            self.assertEqual(client.get(path, headers=root).status_code, 200, path)
        me = client.get("/_rag_guard/api/me", headers=root)
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["subject"], "root")
        self.assertEqual(me.json()["roles"], ["admin"])
        self.assertEqual(set(me.json()["permissions"]), set(PERMISSIONS))
        self.assertEqual(client.get("/_rag_guard/api/nope", headers=root).status_code, 404)
        self.assertEqual(client.put("/_rag_guard/api/overview", headers=root).status_code, 405)
        self.assertEqual(client.get("/ping").json(), {"pong": True})

        # group binding union: secops grants auditor + viewer
        secops = self._headers("carol", groups="readers,secops")
        self.assertEqual(client.get("/_rag_guard/api/audit", headers=secops).status_code, 200)

    def test_custom_identity_resolver_and_invalid_config(self):
        console = ManagementConsole(
            self.guard,
            rbac=_rbac_dict(),
            identity_resolver=lambda headers: ("svc", headers.get("x-groups", "").split(",")),
        )
        app = ConsoleASGIMiddleware(FastAPI(), console=console)
        client = TestClient(app)
        self.assertEqual(client.get("/_rag_guard/api/overview", headers={"X-Groups": "readers"}).status_code, 200)
        self.assertEqual(client.get("/_rag_guard/api/audit", headers={"X-Groups": "readers"}).status_code, 403)
        self.assertEqual(client.get("/_rag_guard/api/audit", headers={"X-Groups": "secops"}).status_code, 200)
        self.assertEqual(client.get("/_rag_guard/api/me", headers={"X-Groups": "secops"}).json()["subject"], "svc")
        with self.assertRaises(ValueError):
            ManagementConsole(self.guard, identity_resolver=123)  # type: ignore[arg-type]
        with self.assertRaises(RBACError):
            ManagementConsole(self.guard, rbac={"roles": {"x": ["bad:perm"]}})
        bad_file = self.tmp / "bad.json"
        bad_file.write_text("{not json", encoding="utf-8")
        with self.assertRaises(RBACError):
            ManagementConsole(self.guard, rbac=bad_file)

    def test_wsgi_permission_matrix(self):
        def fallback(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"upstream"]

        policy_path = self.tmp / "rbac.json"
        policy_path.write_text(json.dumps(_rbac_dict()), encoding="utf-8")
        console = ManagementConsole(self.guard, rbac=policy_path, token="tok")
        wsgi_app = ConsoleWSGIMiddleware(fallback, console=console)

        status, _, _ = _wsgi_call(wsgi_app, "/_rag_guard", headers={"X-Console-Token": "tok"})
        self.assertEqual(status, 401)
        viewer = {"X-Console-Token": "tok", "X-Rag-Guard-Subject": "alice", "X-Rag-Guard-Groups": "readers"}
        self.assertEqual(_wsgi_call(wsgi_app, "/_rag_guard", headers=viewer)[0], 200)
        self.assertEqual(_wsgi_call(wsgi_app, "/_rag_guard/api/overview", headers=viewer)[0], 200)
        self.assertEqual(_wsgi_call(wsgi_app, "/_rag_guard/api/audit", headers=viewer)[0], 403)
        auditor = {"X-Console-Token": "tok", "X-Rag-Guard-Subject": "aud"}
        status, _, body = _wsgi_call(wsgi_app, "/_rag_guard/api/audit", headers=auditor)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["events"]), 2)
        self.assertEqual(_wsgi_call(wsgi_app, "/_rag_guard/api/verify", method="POST", headers=auditor)[0], 200)
        self.assertEqual(_wsgi_call(wsgi_app, "/health", headers=viewer)[0], 200)


class TestRBACCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rag-guard-rbac-cli-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_init_and_check(self):
        target = self.tmp / "nested" / "rbac.json"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli_module.main(["rbac", "init", str(target)]), 0)
        self.assertTrue(target.exists())
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), DEFAULT_RBAC_DICT)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli_module.main(["rbac", "init", str(target)]), 1)
        self.assertIn("already exists", err.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_module.main(["rbac", "init", str(target), "--force"]), 0)

        policy = _rbac_dict()
        policy["roles"]["operator"] = ["console:view", "policy:write"]
        policy["group_bindings"]["ops"] = "operator"
        policy_path = self.tmp / "rbac.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(["rbac", "check", "--policy", str(policy_path), "--subject", "alice"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual((payload["subject"], payload["roles"]), ("alice", ["viewer"]))
        self.assertEqual(payload["permissions"], ["console:view", "metrics:read", "policy:read"])

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                [
                    "rbac",
                    "check",
                    "--policy",
                    str(policy_path),
                    "--subject",
                    "alice",
                    "--permission",
                    "audit:read",
                    "--format",
                    "text",
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("alice: denied audit:read (reason=missing_permission)", out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                ["rbac", "check", "--policy", str(policy_path), "--subject", "alice", "--permission", "metrics:read"]
            )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["allowed"])

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                [
                    "rbac",
                    "check",
                    "--policy",
                    str(policy_path),
                    "--subject",
                    "carol",
                    "--group",
                    "ops",
                    "--permission",
                    "policy:write",
                ]
            )
        self.assertEqual(code, 0)
        decision = json.loads(out.getvalue())
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["roles"], ["operator"])

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_module.main(
                ["rbac", "check", "--policy", str(policy_path), "--subject", "ghost", "--permission", "console:view"]
            )
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue())["reason"], "no_role")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli_module.main(
                ["rbac", "check", "--policy", str(self.tmp / "missing.json"), "--subject", "a"]
            )
        self.assertEqual(code, 1)
        self.assertIn("rbac error", err.getvalue())


if __name__ == "__main__":
    unittest.main()