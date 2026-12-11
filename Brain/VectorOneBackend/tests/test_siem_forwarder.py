import asyncio
import gc
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import main
from Models.payload import Payload
from siemForwarder import SIEMConfig, SIEMDeliveryError, SIEMForwarder, normalize_to_ecs


class ECSNormalizationTests(unittest.TestCase):
    def test_detection_maps_host_file_threat_and_rule_fields(self):
        document = normalize_to_ecs(
            "detection",
            {
                "event_id": 41,
                "timestamp": "2026-01-15T12:30:00Z",
                "hostname": "lab-host",
                "agent_id": "agent-01",
                "filename": "sample.exe",
                "filepath": r"C:\Users\student\Downloads\sample.exe",
                "file_size": 1024,
                "filehash": "abc123",
                "verdict": "malicious",
                "mitre_context": {
                    "techniques": [
                        {
                            "id": "T1059",
                            "name": "Command and Scripting Interpreter",
                            "tactic": "Execution",
                        }
                    ]
                },
                "rule_matches": [
                    {"type": "sigma", "title": "Suspicious staged script"}
                ],
            },
        )

        self.assertEqual(document["ecs"]["version"], "8.11.0")
        self.assertEqual(document["event"]["kind"], "alert")
        self.assertEqual(document["host"]["name"], "lab-host")
        self.assertEqual(document["file"]["hash"]["sha256"], "abc123")
        self.assertEqual(document["file"]["size"], 1024)
        self.assertEqual(document["threat"]["technique"]["id"], ["T1059"])
        self.assertEqual(document["threat"]["tactic"]["name"], ["Execution"])
        self.assertEqual(document["rule"]["name"], ["Suspicious staged script"])
        self.assertEqual(document["rule"]["category"], ["sigma"])

    def test_quarantine_audit_maps_completed_action(self):
        document = normalize_to_ecs(
            "quarantine_audit",
            {
                "quarantine_id": "q-123",
                "action": "RESTORED",
                "timestamp": "2026-01-15T12:30:00Z",
                "hostname": "lab-host",
                "original_path": r"C:\lab\sample.exe",
                "file_name": "sample.exe",
                "sha256": "abc123",
            },
        )

        self.assertEqual(document["event"]["kind"], "event")
        self.assertEqual(document["event"]["action"], "file-restored")
        self.assertEqual(document["file"]["name"], "sample.exe")
        self.assertEqual(document["vectorone"]["quarantine_id"], "q-123")


class SIEMForwarderTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary.name) / "siem.db"

    def tearDown(self):
        gc.collect()
        self.temporary.cleanup()

    @staticmethod
    def _mock_http_client(status_code=200):
        client = MagicMock()
        client.post = AsyncMock(return_value=SimpleNamespace(status_code=status_code))
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=client)
        context.__aexit__ = AsyncMock(return_value=None)
        return context, client

    async def test_splunk_hec_wraps_ecs_payload_and_authorization(self):
        config = SIEMConfig(
            enabled=True,
            sink_type="splunk_hec",
            endpoint_url="https://splunk.example/services/collector/event",
            auth_token="hec-secret",
            index="security",
        )
        forwarder = SIEMForwarder(lambda: self.database, config)
        http_context, client = self._mock_http_client()
        with patch("siemForwarder.httpx.AsyncClient", return_value=http_context) as client_factory:
            await forwarder._deliver_once({"@timestamp": "2026-01-15T12:30:00Z", "host": {"name": "lab"}, "event": {}})

        client_factory.assert_called_once_with(verify=True, timeout=5.0)
        call = client.post.await_args
        self.assertEqual(call.kwargs["headers"]["Authorization"], "Splunk hec-secret")
        self.assertEqual(call.kwargs["json"]["sourcetype"], "_json")
        self.assertEqual(call.kwargs["json"]["index"], "security")
        self.assertEqual(call.kwargs["json"]["event"]["event"], {})

    async def test_http_webhook_uses_ecs_document_and_optional_bearer_auth(self):
        config = SIEMConfig(
            enabled=True,
            sink_type="http_webhook",
            endpoint_url="https://collector.example/events",
            auth_token="webhook-secret",
        )
        forwarder = SIEMForwarder(lambda: self.database, config)
        http_context, client = self._mock_http_client()
        document = {"ecs": {"version": "8.11.0"}}
        with patch("siemForwarder.httpx.AsyncClient", return_value=http_context):
            await forwarder._deliver_once(document)

        call = client.post.await_args
        self.assertEqual(call.kwargs["json"], document)
        self.assertEqual(call.kwargs["headers"]["Authorization"], "Bearer webhook-secret")

        anonymous = SIEMForwarder(
            lambda: self.database,
            SIEMConfig(
                enabled=True,
                sink_type="http_webhook",
                endpoint_url="https://collector.example/events",
            ),
        )
        http_context, client = self._mock_http_client()
        with patch("siemForwarder.httpx.AsyncClient", return_value=http_context):
            await anonymous._deliver_once(document)
        self.assertNotIn("Authorization", client.post.await_args.kwargs["headers"])

    async def test_delivery_failure_is_backgrounded_and_persisted_without_blocking_enqueue(self):
        forwarder = SIEMForwarder(
            lambda: self.database,
            SIEMConfig(
                enabled=True,
                sink_type="http_webhook",
                endpoint_url="https://collector.example/events",
            ),
            attempts=2,
            retry_base_seconds=0,
        )
        await forwarder.startup()
        with patch.object(
            forwarder,
            "_deliver_once",
            new=AsyncMock(side_effect=SIEMDeliveryError("SIEM returned HTTP 500", 500)),
        ) as deliver:
            self.assertTrue(forwarder.enqueue("detection", {"verdict": "malicious"}))
            await asyncio.sleep(0)
            await asyncio.wait_for(forwarder._queue.join(), timeout=1)
            self.assertEqual(deliver.await_count, 2)

        metrics = forwarder.status()
        self.assertEqual(metrics["total_queued"], 1)
        self.assertEqual(metrics["total_failed"], 1)
        self.assertEqual(metrics["last_error"], "SIEM returned HTTP 500")
        await forwarder.shutdown()

        connection = sqlite3.connect(self.database)
        try:
            persisted = connection.execute(
                "SELECT total_queued, total_failed FROM siem_delivery_metrics WHERE id = 1"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(persisted, (1, 1))

    async def test_incomplete_enabled_configuration_reports_degraded(self):
        forwarder = SIEMForwarder(
            lambda: self.database,
            SIEMConfig(enabled=True, sink_type="splunk_hec"),
        )
        await forwarder.startup()
        try:
            status = forwarder.status()
            self.assertEqual(status["status"], "degraded")
            self.assertEqual(status["configuration_error"], "SIEM_ENDPOINT_URL is not configured")
        finally:
            await forwarder.shutdown()

    async def test_telemetry_ingestion_succeeds_when_background_sink_delivery_fails(self):
        forwarder = SIEMForwarder(
            lambda: self.database,
            SIEMConfig(
                enabled=True,
                sink_type="http_webhook",
                endpoint_url="https://collector.example/events",
            ),
            attempts=1,
        )
        http_context, http_client = self._mock_http_client(status_code=500)
        await forwarder.startup()
        try:
            with (
                patch.object(main, "DB_PATH", self.database),
                patch("Controllers.analyzeArtifact.DB_PATH", self.database),
                patch.object(main.analyzeArtifact, "analyze", return_value="new"),
                patch.object(
                    main.analyzeArtifact,
                    "mitre_context_for_event",
                    return_value={"source": "local_heuristic", "techniques": []},
                ),
                patch.object(main, "siem_forwarder", forwarder),
                patch("siemForwarder.httpx.AsyncClient", return_value=http_context),
            ):
                main.analyzeArtifact.initialize_database()
                main.ruleEngine.reload_rules(main.RULES_DIRECTORY)
                response = await asyncio.to_thread(
                    main.receive_telemetry,
                    Payload(
                        filename="payload.hta",
                        username="student",
                        filetype=".hta",
                        datecreated="2026-01-15T12:30:00Z",
                        filehash="sink-failure-test",
                        filepath=r"C:\Users\student\Downloads\payload.hta",
                        device_name="lab-host",
                        device_id="agent-01",
                    ),
                )
                await asyncio.sleep(0)
                await asyncio.wait_for(forwarder._queue.join(), timeout=1)
                metrics = forwarder.status()

            self.assertEqual(response["status"], "success")
            self.assertEqual(response["verdict"], "malicious")
            self.assertEqual(metrics["total_failed"], 1)
            self.assertEqual(http_client.post.await_count, 1)
        finally:
            await forwarder.shutdown()


class SIEMEndpointTests(unittest.TestCase):
    def test_status_and_test_endpoints_return_forwarder_results(self):
        forwarder = MagicMock()
        forwarder.status.return_value = {"status": "connected", "total_sent": 3}
        forwarder.send_test_event = AsyncMock(
            return_value={"ok": True, "status_code": 200, "latency_ms": 4.2, "error": None}
        )
        with patch.object(main, "siem_forwarder", forwarder):
            status = main.get_siem_status({"id": 1})
            result = asyncio.run(main.send_siem_test_event({"id": 1}))

        self.assertEqual(status["status"], "connected")
        self.assertEqual(result["status_code"], 200)
        forwarder.send_test_event.assert_awaited_once()

    def test_detection_ecs_endpoint_returns_normalized_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "events.db"
            connection = sqlite3.connect(database)
            try:
                connection.executescript(
                    """
                    CREATE TABLE file_events (
                        id INTEGER PRIMARY KEY,
                        filename TEXT, filetype TEXT, file_size INTEGER, datecreated TEXT,
                        filehash TEXT, filepath TEXT, device_name TEXT, device_id TEXT,
                        mitre_context TEXT, rule_matches TEXT, verdict TEXT, observed_at TEXT
                    );
                    CREATE TABLE integrity_checks (
                        filehash TEXT, verdict TEXT, virustotal_result TEXT
                    );
                    INSERT INTO file_events VALUES (
                        7, 'sample.exe', '.exe', 1024, '2026-01-15T12:30:00Z',
                        'abc123', 'C:/lab/sample.exe', 'lab-host', 'agent-01',
                        '{"source":"local_heuristic","techniques":[{"id":"T1059","name":"Command and Scripting Interpreter","tactic":"Execution"}]}',
                        '[{"type":"yara","rule_name":"TestRule"}]', NULL, NULL
                    );
                    INSERT INTO integrity_checks VALUES ('abc123', 'malicious', '{}');
                    """
                )
            finally:
                connection.close()
            with patch.object(main, "DB_PATH", database):
                document = main.get_detection_ecs(7, {"id": 1})

        self.assertEqual(document["host"]["name"], "lab-host")
        self.assertEqual(document["file"]["hash"]["sha256"], "abc123")
        self.assertEqual(document["file"]["size"], 1024)
        self.assertEqual(document["threat"]["technique"]["id"], ["T1059"])
        self.assertEqual(document["rule"]["name"], ["TestRule"])


if __name__ == "__main__":
    unittest.main()
