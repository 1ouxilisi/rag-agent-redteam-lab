from __future__ import annotations

import hashlib
import hmac
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from rag_guard.alerts import (
    AlertError,
    AlertManager,
    AlertOutbox,
    AlertPolicy,
    MemorySink,
    WebhookAlertIdCache,
    WebhookNonceCache,
    WebhookSink,
    WebhookVerificationError,
    WebhookVerifier,
    default_alert_policy,
)
from rag_guard.cli import main
from rag_guard.cluster import ClusterState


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

    def test_cluster_leader_gate_skips_standby_and_attaches_fencing(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cluster.sqlite3"
            leader_state = ClusterState(db, node_id="leader")
            standby_state = ClusterState(db, node_id="standby")
            self.assertTrue(leader_state.acquire_leader("alert-dispatch", ttl=30.0))

            policy = AlertPolicy.from_dict(policy_dict())
            standby_sink = MemorySink()
            standby = AlertManager(
                policy,
                sinks=[standby_sink],
                cluster=standby_state,
                leader_name="alert-dispatch",
                leader_ttl=30.0,
            )
            standby_results = standby.process_events([event(1), event(2)])
            self.assertEqual(standby_results["skipped_leader"], 2)
            self.assertEqual(standby_results["fired"], 0)
            self.assertEqual(standby_sink.alerts, [])

            leader_sink = MemorySink()
            leader = AlertManager(
                policy,
                sinks=[leader_sink],
                cluster=leader_state,
                leader_name="alert-dispatch",
                leader_ttl=30.0,
            )
            leader_results = leader.process_events([event(1), event(2)])
            self.assertEqual(leader_results["fired"], 1)
            self.assertEqual(len(leader_sink.alerts), 1)
            self.assertEqual(leader_sink.alerts[0]["leader"]["node_id"], "leader")
            self.assertEqual(leader_sink.alerts[0]["leader"]["token"], 1)

    def test_outbox_retry_respects_cluster_leader(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cluster.sqlite3"
            leader_state = ClusterState(db, node_id="leader")
            standby_state = ClusterState(db, node_id="standby")
            self.assertTrue(leader_state.acquire_leader("alert-dispatch", ttl=30.0))

            outbox = AlertOutbox(Path(tmp) / "outbox.json", clock=lambda: 100.0)
            outbox.add({"alert_id": "a1", "rule_id": "test_rule"}, "network down")
            success = MemorySink()

            skipped = outbox.retry(
                [success],
                cluster=standby_state,
                leader_name="alert-dispatch",
                leader_ttl=30.0,
            )
            self.assertTrue(skipped["skipped"])
            self.assertEqual(skipped["attempted"], 0)
            self.assertEqual(success.alerts, [])

            retried = outbox.retry(
                [success],
                cluster=leader_state,
                leader_name="alert-dispatch",
                leader_ttl=30.0,
                now=131.0,
            )
            self.assertFalse(retried["skipped"])
            self.assertEqual(retried["delivered"], 1)
            self.assertEqual(len(success.alerts), 1)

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

    def test_failed_alert_is_persisted_and_replayed(self):
        class FailingSink:
            def send(self, alert):
                raise RuntimeError("network down")

        class SuccessSink:
            def __init__(self):
                self.received = []

            def send(self, alert):
                self.received.append(alert)
                return {"ok": True, "status": 200}

        with tempfile.TemporaryDirectory() as tmp:
            outbox_path = Path(tmp) / "outbox.json"
            policy = AlertPolicy.from_dict(policy_dict())
            manager = AlertManager(
                policy,
                sinks=[FailingSink()],
                outbox_path=outbox_path,
                outbox_max_attempts=3,
                outbox_retry_backoff=0,
            )
            manager.process_event(event(1))
            failed = manager.process_event(event(2))
            self.assertIsNotNone(failed[0].outbox)
            self.assertEqual(failed[0].outbox["status"], "pending")
            self.assertEqual(failed[0].outbox["attempts"], 1)
            self.assertTrue(outbox_path.exists())

            records = AlertOutbox(outbox_path).list_records()
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["id"], failed[0].alert["alert_id"])

            success = SuccessSink()
            result = AlertOutbox(outbox_path).retry([success])
            self.assertEqual(result["attempted"], 1)
            self.assertEqual(result["delivered"], 1)
            self.assertEqual(result["failed"], 0)
            self.assertEqual(len(success.received), 1)
            self.assertEqual(
                AlertOutbox(outbox_path).list_records(status="delivered")[0]["status"],
                "delivered",
            )

    def test_dead_letter_can_be_manually_replayed(self):
        class FailingSink:
            def send(self, alert):
                raise RuntimeError("permanent failure")

        class SuccessSink:
            def send(self, alert):
                return {"ok": True}

        with tempfile.TemporaryDirectory() as tmp:
            outbox_path = Path(tmp) / "outbox.json"
            outbox = AlertOutbox(
                outbox_path,
                max_attempts=1,
                retry_backoff=0,
                clock=lambda: 100.0,
            )
            alert = {"alert_id": "a1", "rule_id": "test_rule"}
            record = outbox.add(alert, "boom")
            self.assertEqual(record["status"], "dead")
            self.assertEqual(outbox.due_records(), [])

            result = outbox.retry([SuccessSink()], include_dead=True)
            self.assertEqual(result["attempted"], 1)
            self.assertEqual(result["delivered"], 1)

    def test_outbox_idempotent_alert_id_and_backoff(self):
        current = [100.0]
        outbox = AlertOutbox(
            max_attempts=5,
            retry_backoff=30,
            clock=lambda: current[0],
        )
        alert = {"alert_id": "a1", "rule_id": "test_rule"}
        first = outbox.add(alert, "first")
        second = outbox.add(alert, "second")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(second["attempts"], 2)
        self.assertEqual(second["next_attempt_at"], 160.0)

        current[0] = 159.0
        self.assertEqual(outbox.due_records(), [])
        current[0] = 160.0
        self.assertEqual(len(outbox.due_records()), 1)

    def test_outbox_retry_after_cap_and_jitter(self):
        current = [100.0]
        outbox = AlertOutbox(
            max_attempts=5,
            retry_backoff=1,
            retry_max_delay=30,
            clock=lambda: current[0],
        )
        outbox.add({"alert_id": "retry-after"}, "first")
        updated = outbox.mark_failed(
            "retry-after",
            "http_status_429",
            now=100.0,
            retry_after=20,
        )
        self.assertEqual(updated["next_attempt_at"], 120.0)

        capped = AlertOutbox(
            max_attempts=5,
            retry_backoff=1,
            retry_max_delay=5,
            clock=lambda: 100.0,
        )
        capped.add({"alert_id": "capped"}, "first")
        updated = capped.mark_failed(
            "capped",
            "http_status_429",
            now=100.0,
            retry_after=20,
        )
        self.assertEqual(updated["next_attempt_at"], 105.0)

        jittered = AlertOutbox(
            max_attempts=5,
            retry_backoff=10,
            retry_jitter=0.5,
            jitter_rng=lambda: 0.0,
            clock=lambda: 100.0,
        )
        updated = jittered.add({"alert_id": "jitter"}, "first")
        self.assertEqual(updated["next_attempt_at"], 105.0)

    def test_outbox_retry_propagates_sink_retry_after(self):
        class RetryAfterSink:
            def send(self, alert):
                error = AlertError("http_status_429")
                error.retry_after = 20
                raise error

        current = [100.0]
        outbox = AlertOutbox(
            max_attempts=5,
            retry_backoff=1,
            retry_max_delay=30,
            clock=lambda: current[0],
        )
        outbox.add({"alert_id": "a1"}, "first")
        result = outbox.retry([RetryAfterSink()], now=101.0)
        self.assertEqual(result["failed"], 1)
        record = outbox.get("a1")
        self.assertEqual(record["attempts"], 2)
        self.assertEqual(record["next_attempt_at"], 121.0)

    def test_purge_removes_only_selected_status_and_age(self):
        current = [100.0]
        outbox = AlertOutbox(clock=lambda: current[0])
        outbox.add({"alert_id": "pending"}, "boom")
        outbox.add({"alert_id": "delivered"}, None)
        outbox.mark_delivered("delivered", {"ok": True})
        current[0] = 200.0
        removed = outbox.purge(status="delivered", older_than_seconds=10)
        self.assertEqual(removed, 1)
        self.assertEqual(outbox.stats()["delivered"], 0)
        self.assertEqual(outbox.stats()["pending"], 1)

    def test_pending_purge_requires_explicit_confirmation(self):
        current = [100.0]
        outbox = AlertOutbox(clock=lambda: current[0])
        outbox.add({"alert_id": "pending"}, "boom")
        current[0] = 200.0

        with self.assertRaises(AlertError):
            outbox.purge(status="pending", older_than_seconds=10)
        self.assertEqual(outbox.stats()["pending"], 1)

        removed = outbox.purge(
            status="pending",
            older_than_seconds=10,
            allow_pending=True,
        )
        self.assertEqual(removed, 1)
        self.assertEqual(outbox.stats()["pending"], 0)

    def test_summary_export_inspect_and_prometheus(self):
        current = [100.0]
        outbox = AlertOutbox(
            max_attempts=2,
            retry_backoff=10,
            clock=lambda: current[0],
        )
        outbox.add({"alert_id": "pending"}, "network down")
        outbox.add({"alert_id": "dead"}, "permanent failure")
        outbox.mark_failed("dead", "permanent failure", now=100.0)
        outbox.add({"alert_id": "delivered"}, None)
        outbox.mark_delivered("delivered", {"ok": True}, now=100.0)

        summary = outbox.summary(now=105.0)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["dead"], 1)
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(summary["due_pending"], 0)
        self.assertEqual(summary["next_due_in_seconds"], 5.0)
        self.assertEqual(summary["oldest_pending_age_seconds"], 5.0)
        self.assertEqual(summary["oldest_dead_age_seconds"], 5.0)
        self.assertEqual(summary["top_errors"][0]["error"], "network down")

        inspected = outbox.get("dead")
        self.assertEqual(inspected["id"], "dead")
        self.assertEqual(inspected["status"], "dead")

        exported = outbox.export_records(
            status="dead",
            since=100.0,
            until=100.0,
            time_field="updated_at",
        )
        self.assertEqual([record["id"] for record in exported], ["dead"])

        metrics = outbox.prometheus_metrics(now=105.0)
        self.assertIn('rag_guard_alert_outbox_records{status="pending"} 1', metrics)
        self.assertIn('rag_guard_alert_outbox_due_pending 0', metrics)
        self.assertIn("rag_guard_alert_outbox_next_due_in_seconds 5.0", metrics)

    def test_retention_prune_keeps_pending(self):
        current = [100.0]
        outbox = AlertOutbox(max_attempts=2, clock=lambda: current[0])
        outbox.add({"alert_id": "pending"}, "boom")
        outbox.add({"alert_id": "dead"}, "dead")
        outbox.mark_failed("dead", "dead", now=100.0)
        outbox.add({"alert_id": "delivered"}, None)
        outbox.mark_delivered("delivered", {"ok": True}, now=100.0)
        current[0] = 200.0

        removed = outbox.prune_retention(
            delivered_older_than_seconds=10,
            dead_older_than_seconds=10,
            now=200.0,
        )
        self.assertEqual(removed, {"delivered": 1, "dead": 1, "removed": 2})
        self.assertEqual(outbox.stats(), {"total": 1, "pending": 1, "delivered": 0, "dead": 0})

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
        nonce = request.headers["X-rag-guard-nonce"]
        self.assertEqual(request.headers["X-rag-guard-key-id"], "default")
        expected = hmac.new(
            b"top-secret",
            f"{timestamp}.{nonce}.{body.decode()}".encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(request.headers["X-rag-guard-signature"], f"sha256={expected}")
        self.assertEqual(request.method, "POST")

    def test_invalid_url_is_rejected(self):
        with self.assertRaises(ValueError):
            WebhookSink("ftp://example.test/hook")

    def test_legacy_v1_signature_without_nonce(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b"ok"
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        with patch("rag_guard.alerts.urllib.request.urlopen", return_value=response) as urlopen:
            sink = WebhookSink(
                "https://example.test/hook",
                secret="top-secret",
                signing_version="v1",
                retries=0,
                sleep=lambda _: None,
            )
            sink.send({"alert_id": "a1"})

        request = urlopen.call_args.args[0]
        timestamp = request.headers["X-rag-guard-timestamp"]
        self.assertNotIn("X-rag-guard-nonce", request.headers)
        expected = hmac.new(
            b"top-secret",
            f"{timestamp}.{request.data.decode()}".encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(request.headers["X-rag-guard-signature"], f"sha256={expected}")

    def test_retry_after_header_controls_delay_and_attempt_metadata(self):
        headers = MagicMock()
        headers.get.return_value = "1"
        http_error = urllib.error.HTTPError(
            "https://example.test/hook",
            429,
            "Too Many Requests",
            headers,
            io.BytesIO(b""),
        )
        response = MagicMock()
        response.status = 200
        response.read.return_value = b"ok"
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        sleeps: list[float] = []

        with patch("rag_guard.alerts.urllib.request.urlopen", side_effect=[http_error, response]):
            sink = WebhookSink(
                "https://example.test/hook",
                retries=1,
                retry_backoff=0,
                retry_max_delay=10,
                sleep=sleeps.append,
            )
            result = sink.send({"alert_id": "a1"})

        self.assertTrue(result["ok"])
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(result["attempts"][0]["status"], 429)
        self.assertEqual(result["attempts"][0]["retry_after"], 1.0)
        self.assertEqual(result["attempts"][0]["delay"], 1.0)

    def test_max_delay_and_jitter_are_applied(self):
        error_response = MagicMock()
        error_response.status = 503
        error_response.read.return_value = b""
        error_response.__enter__.return_value = error_response
        error_response.__exit__.return_value = False
        success_response = MagicMock()
        success_response.status = 200
        success_response.read.return_value = b"ok"
        success_response.__enter__.return_value = success_response
        success_response.__exit__.return_value = False
        sleeps: list[float] = []

        with patch(
            "rag_guard.alerts.urllib.request.urlopen",
            side_effect=[error_response, success_response],
        ):
            sink = WebhookSink(
                "https://example.test/hook",
                retries=1,
                retry_backoff=10,
                retry_max_delay=3,
                retry_jitter=0.5,
                jitter_rng=lambda: 0.0,
                sleep=sleeps.append,
            )
            result = sink.send({"alert_id": "a1"})

        self.assertTrue(result["ok"])
        self.assertEqual(sleeps, [1.5])
        self.assertEqual(result["attempts"][0]["delay"], 1.5)

    def test_invalid_retry_tuning_values_are_rejected(self):
        with self.assertRaises(AlertError):
            WebhookSink(
                "https://example.test/hook",
                retry_max_delay=-1,
            )
        with self.assertRaises(AlertError):
            WebhookSink(
                "https://example.test/hook",
                retry_jitter=1.5,
            )


def webhook_headers(
    body: bytes,
    secret: str,
    *,
    timestamp: str = "1000",
    nonce: str | None = "nonce-1",
    key_id: str = "default",
    version: str = "v2",
) -> dict[str, str]:
    if version == "v2":
        signed_content = f"{timestamp}.{nonce}.{body.decode()}"
    else:
        signed_content = f"{timestamp}.{body.decode()}"
    digest = hmac.new(secret.encode(), signed_content.encode(), hashlib.sha256).hexdigest()
    headers = {
        "X-Rag-Guard-Timestamp": timestamp,
        "X-Rag-Guard-Signature": f"sha256={digest}",
        "X-Rag-Guard-Key-Id": key_id,
    }
    if nonce is not None:
        headers["X-Rag-Guard-Nonce"] = nonce
    return headers


class WebhookVerifierTests(unittest.TestCase):
    def setUp(self):
        self.body = b'{"alert_id":"a1","rule_id":"test_rule"}'
        self.verifier = WebhookVerifier(
            "top-secret",
            max_age=300,
            clock=lambda: 1000.0,
        )

    def test_valid_v2_signature_and_nonce(self):
        result = self.verifier.verify(
            self.body,
            webhook_headers(self.body, "top-secret"),
        )
        self.assertEqual(result["signature_version"], "v2")
        self.assertEqual(result["nonce"], "nonce-1")
        self.assertEqual(result["key_id"], "default")

    def test_tampered_body_is_rejected(self):
        headers = webhook_headers(self.body, "top-secret")
        with self.assertRaises(WebhookVerificationError) as ctx:
            self.verifier.verify(b'{"alert_id":"changed"}', headers)
        self.assertEqual(ctx.exception.code, "invalid_signature")

    def test_stale_timestamp_is_rejected(self):
        verifier = WebhookVerifier("top-secret", max_age=300, clock=lambda: 1301.0)
        with self.assertRaises(WebhookVerificationError) as ctx:
            verifier.verify(self.body, webhook_headers(self.body, "top-secret"))
        self.assertEqual(ctx.exception.code, "stale_timestamp")

    def test_replayed_nonce_is_rejected(self):
        headers = webhook_headers(self.body, "top-secret")
        self.verifier.verify(self.body, headers)
        with self.assertRaises(WebhookVerificationError) as ctx:
            self.verifier.verify(self.body, headers)
        self.assertEqual(ctx.exception.code, "replayed_nonce")

    def test_missing_nonce_can_be_rejected_or_accepted_as_v1(self):
        headers = webhook_headers(
            self.body,
            "top-secret",
            nonce=None,
            version="v1",
        )
        strict = WebhookVerifier(
            "top-secret",
            allow_legacy_v1=False,
            clock=lambda: 1000.0,
        )
        with self.assertRaises(WebhookVerificationError) as ctx:
            strict.verify(self.body, headers)
        self.assertEqual(ctx.exception.code, "missing_nonce")

        legacy = WebhookVerifier(
            "top-secret",
            allow_legacy_v1=True,
            clock=lambda: 1000.0,
        )
        result = legacy.verify(self.body, headers)
        self.assertEqual(result["signature_version"], "v1")

    def test_key_rotation_selects_secret_by_key_id(self):
        verifier = WebhookVerifier(
            secrets={"old": "old-secret", "new": "new-secret"},
            clock=lambda: 1000.0,
        )
        headers = webhook_headers(
            self.body,
            "new-secret",
            key_id="new",
        )
        result = verifier.verify(self.body, headers)
        self.assertEqual(result["key_id"], "new")

        old_headers = webhook_headers(
            self.body,
            "old-secret",
            key_id="old",
            nonce="nonce-old",
        )
        self.assertEqual(verifier.verify(self.body, old_headers)["key_id"], "old")

    def test_unknown_key_is_rejected(self):
        headers = webhook_headers(
            self.body,
            "top-secret",
            key_id="unknown",
        )
        with self.assertRaises(WebhookVerificationError) as ctx:
            self.verifier.verify(self.body, headers)
        self.assertEqual(ctx.exception.code, "unknown_key")

    def test_nonce_cache_expires(self):
        current = [1000.0]
        cache = WebhookNonceCache(ttl=10, clock=lambda: current[0])
        self.assertTrue(cache.seen("n1"))
        self.assertFalse(cache.seen("n1"))
        current[0] = 1011.0
        self.assertTrue(cache.seen("n1"))


class WebhookAlertIdCacheTests(unittest.TestCase):
    def test_duplicate_expiry_and_release(self):
        current = [1000.0]
        cache = WebhookAlertIdCache(ttl=10, clock=lambda: current[0])
        self.assertTrue(cache.seen("alert-1"))
        self.assertFalse(cache.seen("alert-1"))
        cache.release("alert-1")
        self.assertTrue(cache.seen("alert-1"))
        current[0] = 1011.0
        self.assertTrue(cache.seen("alert-1"))

    def test_invalid_alert_id_is_rejected(self):
        cache = WebhookAlertIdCache()
        with self.assertRaises(AlertError):
            cache.seen(" ")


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

    def test_outbox_cli_list_retry_and_purge(self):
        class FailingSink:
            def send(self, alert):
                raise RuntimeError("network down")

        class SuccessSink:
            def send(self, alert):
                return {"ok": True, "status": 200}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_path = tmp_path / "policy.json"
            audit_path = tmp_path / "audit.jsonl"
            outbox_path = tmp_path / "outbox.json"
            policy_path.write_text(
                json.dumps(policy_dict(), ensure_ascii=False), encoding="utf-8"
            )
            audit_path.write_text(
                "\n".join(json.dumps(event(i)) for i in range(1, 4)),
                encoding="utf-8",
            )

            with patch("rag_guard.cli._build_alert_sink", return_value=FailingSink()):
                scan_code = main(
                    [
                        "alerts",
                        "scan",
                        "--policy",
                        str(policy_path),
                        "--audit-log",
                        str(audit_path),
                        "--outbox",
                        str(outbox_path),
                        "--outbox-retry-backoff",
                        "0",
                    ]
                )
            self.assertEqual(scan_code, 1)
            self.assertTrue(outbox_path.exists())

            list_code = main(
                ["alerts", "outbox", "list", "--path", str(outbox_path)]
            )
            self.assertEqual(list_code, 0)

            with patch("rag_guard.cli._build_alert_sink", return_value=SuccessSink()):
                retry_code = main(
                    [
                        "alerts",
                        "outbox",
                        "retry",
                        "--path",
                        str(outbox_path),
                        "--webhook-url",
                        "https://example.test/hook",
                    ]
                )
            self.assertEqual(retry_code, 0)

            self.assertEqual(
                main(
                    [
                        "alerts",
                        "outbox",
                        "purge",
                        "--path",
                        str(outbox_path),
                        "--status",
                        "delivered",
                    ]
                ),
                1,
            )
            purge_code = main(
                [
                    "alerts",
                    "outbox",
                    "purge",
                    "--path",
                    str(outbox_path),
                    "--status",
                    "delivered",
                    "--yes",
                ]
            )
            self.assertEqual(purge_code, 0)
            records = AlertOutbox(outbox_path).list_records()
            self.assertEqual(records, [])

    def test_outbox_cli_stats_inspect_export_and_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            outbox_path = Path(tmp) / "outbox.json"
            outbox = AlertOutbox(
                outbox_path,
                max_attempts=2,
                retry_backoff=0,
                clock=lambda: 100.0,
            )
            outbox.add({"alert_id": "pending"}, "network down")
            outbox.add({"alert_id": "dead"}, "permanent failure")
            outbox.mark_failed("dead", "permanent failure", now=100.0)
            outbox.add({"alert_id": "delivered"}, None)
            outbox.mark_delivered("delivered", {"ok": True}, now=100.0)

            with patch("sys.stdout", new=io.StringIO()) as stdout:
                code = main(
                    [
                        "alerts",
                        "outbox",
                        "stats",
                        "--path",
                        str(outbox_path),
                        "--prometheus",
                    ]
                )
                metrics = stdout.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("rag_guard_alert_outbox_records", metrics)

            with patch("sys.stdout", new=io.StringIO()) as stdout:
                code = main(
                    [
                        "alerts",
                        "outbox",
                        "inspect",
                        "--path",
                        str(outbox_path),
                        "--alert-id",
                        "dead",
                    ]
                )
                payload = json.loads(stdout.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["record"]["id"], "dead")

            with patch("sys.stdout", new=io.StringIO()) as stdout:
                code = main(
                    [
                        "alerts",
                        "outbox",
                        "export",
                        "--path",
                        str(outbox_path),
                        "--status",
                        "dead",
                        "--format",
                        "jsonl",
                    ]
                )
                lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line]
            self.assertEqual(code, 0)
            self.assertEqual([record["id"] for record in lines], ["dead"])

            with patch("sys.stdout", new=io.StringIO()) as stdout:
                code = main(
                    [
                        "alerts",
                        "outbox",
                        "prune",
                        "--path",
                        str(outbox_path),
                        "--delivered-older-than-seconds",
                        "0",
                        "--dead-older-than-seconds",
                        "0",
                        "--yes",
                    ]
                )
                payload = json.loads(stdout.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["removed"]["removed"], 2)
            remaining = AlertOutbox(outbox_path).list_records()
            self.assertEqual([record["id"] for record in remaining], ["pending"])


if __name__ == "__main__":
    unittest.main()
