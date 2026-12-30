from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from rag_guard.alerts import (
    AlertManager,
    AlertPolicy,
    MemorySink,
    WebhookSink,
    default_alert_policy,
)
from rag_guard.cli import main


def policy_dict(**overrides):
    rule = {
        "id": "test_rule",
        "name": "Test rule",
        "enabled": True,
        "severity": "high",
        "events": ["input_blocked"],
        "threshold": 2,
        "window_seconds": 60,
        "cooldown_seconds": 300,
        "dedupe_fields": ["event", "tool"],
        "include_event": True,
    }
    rule.update(overrides)
    return {"version": 1, "rules": [rule]}


def event(seq: int, tool: str = "search", ts: str = "2026-12-30T00:00:00Z"):
    return {
        "ts": ts,
        "seq": seq,
        "event": "input_blocked",
        "decision": "block",
        "tool": tool,
        "source": "test",
        "rules": ["injection"],
    }


class AlertPolicyTests(unittest.TestCase):
    def test_default_policy_is_valid_and_has_required_rules(self):
        policy = default_alert_policy()
        self.assertGreaterEqual(len(policy.rules), 4)
        self.assertTrue(all(rule.id and rule.threshold >= 1 for rule in policy.rules))

    def test_invalid_threshold_is_rejected(self):
        with self.assertRaises(ValueError):
            AlertPolicy.from_dict(policy_dict(threshold=0))

    def test_unknown_rule_field_is_rejected(self):
        with self.assertRaises(ValueError):
            AlertPolicy.from_dict(policy_dict(unexpected=True))


class AlertManagerTests(unittest.TestCase):
    def test_threshold_cooldown_and_dedupe(self):
        policy = AlertPolicy.from_dict(policy_dict())
        manager = AlertManager(policy, sinks=[MemorySink()])

        first = manager.process_event(event(1))
        self.assertEqual(first[0].matched, True)
        self.assertIsNone(first[0].alert)

        second = manager.process_event(event(2))
        self.assertIsNotNone(second[0].alert)
        self.assertEqual(second[0].alert["count"], 2)
        self.assertEqual(second[0].alert["sample"]["tool"], "search")

        third = manager.process_event(event(3))
        self.assertTrue(third[0].suppressed)
        self.assertIsNone(third[0].alert)

        other_tool = manager.process_event(event(4, tool="other"))
        self.assertIsNone(other_tool[0].alert)

    def test_state_persists_and_reloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            policy = AlertPolicy.from_dict(policy_dict())
            manager = AlertManager(policy, state_path=state_path)
            manager.process_event(event(1))
            self.assertTrue(state_path.exists())

            reloaded = AlertManager(policy, state_path=state_path)
            result = reloaded.process_event(event(2))
            self.assertIsNotNone(result[0].alert)

    def test_delivery_failure_rolls_back_window(self):
        class FailingSink:
            def send(self, alert):
                raise RuntimeError("network down")

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            policy = AlertPolicy.from_dict(policy_dict())
            manager = AlertManager(policy, sinks=[FailingSink()], state_path=state_path)
            manager.process_event(event(1))
            failed = manager.process_event(event(2))
            self.assertIsNotNone(failed[0].alert)
            self.assertIsNotNone(failed[0].error)

            # The failed threshold event is rolled back; the same event can fire again.
            retry = manager.process_event(event(2))
            self.assertIsNotNone(retry[0].alert)
            self.assertIsNotNone(retry[0].error)

    def test_safe_sample_excludes_arguments(self):
        raw = event(1)
        raw["args"] = {"secret": "do-not-leak"}
        policy = AlertPolicy.from_dict(policy_dict(threshold=1))
        manager = AlertManager(policy, sinks=[MemorySink()])
        result = manager.process_event(raw)
        self.assertIsNotNone(result[0].alert)
        self.assertNotIn("args", result[0].alert["sample"])
        self.assertNotIn("secret", json.dumps(result[0].alert))


class WebhookSinkTests(unittest.TestCase):
    def test_signed_request_and_success(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b"ok"
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        with patch("rag_guard.alerts.urllib.request.urlopen", return_value=response) as urlopen:
            sink = WebhookSink(
                "https://example.test/hook",
                secret="top-secret",
                retries=0,
                sleep=lambda _: None,
            )
            result = sink.send({"alert_id": "a1", "rule_id": "test_rule"})

        self.assertTrue(result["ok"])
        request = urlopen.call_args.args[0]
        body = request.data
        timestamp = request.headers["X-rag-guard-timestamp"]
        expected = hmac.new(
            b"top-secret",
            f"{timestamp}.{body.decode()}".encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(request.headers["X-rag-guard-signature"], f"sha256={expected}")
        self.assertEqual(request.method, "POST")

    def test_invalid_url_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookSink("ftp://example.test/hook")


class AlertCliTests(unittest.TestCase):
    def test_scan_dry_run_aggregates_and_shows_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_path = tmp_path / "policy.json"
            audit_path = tmp_path / "audit.jsonl"
            policy_path.write_text(
                json.dumps(policy_dict(), ensure_ascii=False), encoding="utf-8"
            )
            audit_path.write_text(
                "\n".join(json.dumps(event(i)) for i in range(1, 4)),
                encoding="utf-8",
            )
            argv = [
                "alerts",
                "scan",
                "--policy",
                str(policy_path),
                "--audit-log",
                str(audit_path),
                "--dry-run",
                "--show-alerts",
            ]
            with patch("sys.stdout", new=tempfile.TemporaryFile(mode="w+")) as stdout:
                code = main(argv)
                stdout.seek(0)
                payload = json.loads(stdout.read())

        self.assertEqual(code, 0)
        self.assertEqual(payload["stats"]["events"], 3)
        self.assertEqual(payload["stats"]["alerts"], 1)
        self.assertEqual(payload["stats"]["suppressed"], 1)
        self.assertEqual(len(payload["alerts"]), 1)

    def test_init_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "alerts.json"
            self.assertEqual(main(["alerts", "init", str(output)]), 0)
            self.assertTrue(output.exists())
            self.assertEqual(main(["alerts", "check", "--policy", str(output)]), 0)


if __name__ == "__main__":
    unittest.main()
