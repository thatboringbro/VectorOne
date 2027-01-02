import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import HTTPException

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from Controllers import analyzeArtifact
import main
from Models.payload import (
    AgentCommandResult,
    AgentHeartbeat,
    CommandRequest,
    KillProcessRequest,
    Payload,
    ProcessBatch,
)
import processStore
import security

ANALYST = {"id": 1, "email": "ada@example.test"}
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WORD = r"C:\Program Files\Microsoft Office\WINWORD.EXE"
ENCODED = "powershell -enc SQBFAFgAIAAoAE4AZQB3AA=="


def setUpModule():
    # Other test files may have loaded their own rules.
    main.ruleEngine.reload_rules(main.RULES_DIRECTORY)


class BrainTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.directory.cleanup)
        self.db = os.path.join(self.directory.name, "test.db")
        for patcher in (
            patch.object(main, "DB_PATH", self.db),
            patch.object(analyzeArtifact, "DB_PATH", self.db),
            patch.object(analyzeArtifact, "_get_api_key", return_value=None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        analyzeArtifact.initialize_database()
        security.initialize_auth_database(self.db)
        main.initialize_quarantine_database()

    def query(self, sql, parameters=()):
        with closing(sqlite3.connect(self.db)) as connection:
            return connection.execute(sql, parameters).fetchall()

    def heartbeat(self, agent="agent-1", **fields):
        main.agent_heartbeat(AgentHeartbeat(
            agent_id=agent, hostname=f"host-{agent}", ip_address="10.0.0.5", os_version="Windows", **fields))

    def send(self, *events, agent="agent-1"):
        return main.receive_processes(ProcessBatch(
            agent_id=agent, hostname=f"host-{agent}", os_product="windows", events=list(events)))

    @staticmethod
    def start(guid, name, parent=None, pid=100, command_line="", image="", event_type="start", at=None):
        return {
            "event_type": event_type, "process_guid": guid, "parent_guid": parent, "pid": pid, "ppid": 1,
            "name": name, "image_path": image, "command_line": command_line, "username": "student",
            "started_at": at or datetime.now(timezone.utc).isoformat(),
        }

    def malicious_document(self):
        return self.send(
            self.start("guid-explorer", "explorer.exe", pid=10, event_type="baseline", at="2026-12-11T08:00:00.1234567Z"),
            self.start("guid-word0", "WINWORD.EXE", "guid-explorer", 20, "WINWORD.EXE invoice.docm", WORD),
            self.start("guid-shell", "powershell.exe", "guid-word0", 30, ENCODED, POWERSHELL),
            self.start("guid-payload", "malware.exe", "guid-shell", 40, "malware.exe", r"C:\Temp\malware.exe"),
            self.start("guid-sibling", "notepad.exe", "guid-explorer", 50, "notepad.exe", r"C:\Windows\notepad.exe"),
        )

    def drop(self, device="agent-1", path=r"C:\Users\s\Downloads\run.hta", file_hash="A" * 64):
        return main.receive_telemetry(Payload(
            filename="run.hta", username="s", filetype=".hta", datecreated="2026-12-11 10:00:00",
            filehash=file_hash, filepath=path, device_name=f"host-{device}", device_id=device))

    def report(self, command_id, status, agent="agent-1", **fields):
        return main.report_command_result(command_id, AgentCommandResult(status=status, agent_id=agent, **fields))


class AntivirusTests(BrainTestCase):
    def report(self, status, key="detection-1", at="10:00:00", agent="agent-1", **fields):
        day = datetime.now(timezone.utc).date().isoformat()
        return main.receive_antivirus_event(main.AntivirusEvent(**{
            "agent_id": agent, "hostname": f"host-{agent}", "product": "Microsoft Defender", "event_key": key,
            "status": status, "threat_name": "Test:Win32/Example", "severity": "critical",
            "resource": r"C:\Users\student\50%_off.exe", "occurred_at": f"{day}T{at}Z", **fields,
        }))["action"]

    def alerts(self, **filters):
        return main.list_antivirus_alerts(**{"agent_id": None, "q": None, "limit": 200, **filters})

    def test_outcome_completes_the_detection(self):
        self.assertEqual(self.report("detected"), "recorded")
        self.assertEqual(self.report("quarantined", at="10:00:05"), "recorded")
        # The Agent repeats recent reports after a restart.
        self.assertEqual(self.report("detected"), "duplicate")
        self.assertEqual(self.report("quarantined", at="10:00:05"), "duplicate")
        alert, = self.alerts()
        self.assertEqual((alert["status"], alert["verdict"]), ("quarantined", "malicious"))
        self.assertIn("T10:00:00", alert["detected_at"])

    def test_endpoints_do_not_share_detections(self):
        self.report("detected")
        self.report("removed", agent="agent-2")
        self.assertEqual({a["agent_id"]: a["status"] for a in self.alerts()}, {"agent-1": "detected", "agent-2": "removed"})
        self.assertEqual(len(self.alerts(agent_id="agent-2")), 1)

    def test_search_is_literal_and_ignores_case(self):
        self.report("detected")
        self.assertEqual(len(self.alerts(q="EXAMPLE")), 1)
        self.assertEqual(len(self.alerts(q="50%_off")), 1)
        self.assertEqual(self.alerts(q="5%off"), [])

    def test_lost_protection_is_suspicious_and_on_the_timeline(self):
        self.report("protection_off", threat_name="Real-time protection turned off", severity="high", resource="")
        self.assertEqual(self.alerts()[0]["verdict"], "suspicious")
        entry, = main.get_timeline(None, 48, True, 300, {})["entries"]
        self.assertEqual((entry["kind"], entry["title"]), ("antivirus", "Microsoft Defender: Real-time protection turned off"))

    def test_siem_document(self):
        self.report("quarantined")
        document = main.siemForwarder.normalize_to_ecs("antivirus", self.alerts()[0])
        self.assertEqual(document["event"]["action"], "antivirus-quarantined")
        self.assertEqual((document["event"]["kind"], document["event"]["category"]), ("alert", ["malware"]))
        self.assertEqual(document["rule"]["name"], ["Test:Win32/Example"])


class ProcessTests(BrainTestCase):
    def test_malicious_chain_is_detected_with_its_rules(self):
        self.assertEqual(self.malicious_document()["alerts"], 1)
        flagged = main.list_processes(verdict="flagged", limit=200)
        self.assertEqual([p["name"] for p in flagged], ["powershell.exe"])
        self.assertEqual(flagged[0]["verdict"], "malicious")
        self.assertEqual(flagged[0]["parent_name"], "WINWORD.EXE")
        self.assertLessEqual(
            {"Office Application Spawning a Script Interpreter", "Encoded PowerShell Command Line"},
            {m["title"] for m in flagged[0]["rule_matches"]},
        )
        self.assertIn("T1059.001", {t["id"] for t in flagged[0]["mitre_context"]["techniques"]})

    def test_tree_contains_lineage_but_not_siblings(self):
        self.malicious_document()
        tree = main.get_process_tree("guid-shell")
        self.assertEqual(
            [node["name"] for node in tree["nodes"]],
            ["explorer.exe", "WINWORD.EXE", "powershell.exe", "malware.exe"],
        )
        self.assertFalse(tree["truncated"])

    def test_cyclic_parents_do_not_hang(self):
        self.send(self.start("guid-loop-a", "a.exe", "guid-loop-b"), self.start("guid-loop-b", "b.exe", "guid-loop-a"))
        self.assertEqual(len(main.get_process_tree("guid-loop-a")["nodes"]), 2)

    def test_large_tree_keeps_selected_process(self):
        self.send(self.start("guid-root0", "root.exe"))
        for offset in range(0, 400, 100):
            self.send(*[self.start(f"guid-child-{offset + i}", "c.exe", "guid-root0") for i in range(100)])
        tree = main.get_process_tree("guid-root0")
        self.assertTrue(tree["truncated"])
        self.assertIn("guid-root0", {node["process_guid"] for node in tree["nodes"]})

    def test_database_stays_available_while_rules_run(self):
        evaluate = main.ruleEngine.evaluate_sigma

        def write_from_elsewhere(telemetry):
            with closing(sqlite3.connect(self.db, timeout=0)) as other, other:
                other.execute("UPDATE process_events SET hostname = hostname")
            return evaluate(telemetry)

        with patch.object(main.ruleEngine, "evaluate_sigma", side_effect=write_from_elsewhere) as evaluated:
            self.send(self.start("guid-first", "a.exe"), self.start("guid-second", "b.exe", "guid-first"))
        self.assertEqual(evaluated.call_count, 2)
        # The second process still learns about a parent from the same batch.
        self.assertIn("a.exe", evaluated.call_args.args[0]["parent_image"])

    def test_resent_batch_does_not_duplicate_or_realert(self):
        self.malicious_document()
        self.assertEqual(self.malicious_document()["alerts"], 0)
        self.assertEqual(len(main.list_processes(limit=200)), 4)

    def test_baseline_processes_are_not_detections(self):
        result = self.send(self.start("guid-base0", "powershell.exe", None, 5, ENCODED, POWERSHELL, "baseline"))
        self.assertEqual(result["alerts"], 0)
        self.assertEqual(main.list_processes(limit=200), [])

    def test_exit_is_recorded_only_for_the_owning_agent(self):
        self.send(self.start("guid-exit0", "a.exe"))
        exit_event = {"event_type": "exit", "process_guid": "guid-exit0", "ended_at": "2026-12-11T10:00:00Z"}
        self.send(exit_event, agent="agent-2")
        self.assertIsNone(main.list_processes(limit=200)[0]["ended_at"])
        self.send(exit_event)
        self.assertIsNotNone(main.list_processes(limit=200)[0]["ended_at"])

    def test_search_treats_wildcards_literally(self):
        self.send(self.start("guid-srch0", "a.exe", command_line="a.exe --rate 100%"))
        self.assertEqual(len(main.list_processes(q="100%", limit=200)), 1)
        self.assertEqual(main.list_processes(q="_____%", limit=200), [])

    def test_prune_keeps_flagged_processes(self):
        old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        self.send(
            self.start("guid-old-clean", "a.exe", at=old),
            self.start("guid-old-flagged", "powershell.exe", None, 5, ENCODED, POWERSHELL, at=old),
        )
        self.assertEqual(processStore.prune(self.db, 7), 1)
        self.assertEqual([p["process_guid"] for p in main.list_processes(limit=200)], ["guid-old-flagged"])


class TimelineTests(BrainTestCase):
    def test_timeline_is_chronological_and_spans_sources(self):
        self.heartbeat()
        self.drop()
        self.malicious_document()
        self.report(main.kill_process("guid-shell", KillProcessRequest(), ANALYST)["id"], "killed", details="Ended.")
        result = main.get_timeline(hours=24, limit=300)["entries"]
        self.assertEqual([e["timestamp"] for e in result], sorted(e["timestamp"] for e in result))
        self.assertEqual(
            [e["title"] for e in result],
            [
                "File created: run.hta",
                "WINWORD.EXE started powershell.exe",
                "Kill process requested by analyst",
                "Kill process: killed",
            ],
        )

    def test_timeline_can_show_everything_and_filter_by_host(self):
        self.malicious_document()
        self.assertEqual(len(main.get_timeline(hours=24, notable=False, limit=300)["entries"]), 4)
        self.assertEqual(main.get_timeline(agent_id="agent-9", hours=24, notable=False, limit=300)["entries"], [])

    def test_truncation_keeps_the_newest(self):
        self.malicious_document()
        result = main.get_timeline(hours=24, notable=False, limit=2)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["entries"]), 2)

    def test_dotnet_timestamps_normalize(self):
        self.assertEqual(processStore.utc_text("2026-12-11T10:00:00.1234567Z"), "2026-12-11T10:00:00.123456+00:00")
        self.assertEqual(processStore.utc_text("2026-12-11T11:00:00.5+01:00"), "2026-12-11T10:00:00.500000+00:00")


class KillAndIsolationTests(BrainTestCase):
    def test_kill_is_delivered_only_to_the_owning_agent(self):
        self.malicious_document()
        command = main.kill_process("guid-shell", KillProcessRequest(include_children=True), ANALYST)
        self.assertEqual(main.list_pending_commands("agent-2"), [])
        self.assertEqual(main.list_pending_commands(None), [])
        pending = main.list_pending_commands("agent-1")
        self.assertEqual(pending[0]["process_guid"], "guid-shell")
        self.assertIn("true", pending[0]["parameters"])
        with self.assertRaises(HTTPException) as caught:
            self.report(command["id"], "killed", agent="agent-2")
        self.assertEqual(caught.exception.status_code, 403)
        self.report(command["id"], "killed")
        self.assertEqual(main.list_pending_commands("agent-1"), [])
        history = main.list_command_history()[0]
        self.assertEqual((history["status"], history["verdict"], history["hostname"] is not None), ("killed", "malicious", True))

    def test_kill_rejects_exited_unknown_and_duplicate_requests(self):
        self.malicious_document()
        main.kill_process("guid-shell", KillProcessRequest(), ANALYST)
        self.send({"event_type": "exit", "process_guid": "guid-payload", "ended_at": "2026-12-11T10:00:00Z"})
        for guid, status in (("guid-shell", 409), ("guid-payload", 409), ("guid-nothing", 404)):
            with self.subTest(guid), self.assertRaises(HTTPException) as caught:
                main.kill_process(guid, KillProcessRequest(), ANALYST)
            self.assertEqual(caught.exception.status_code, status)

    def isolation(self):
        return main.list_agents()[0]["isolation_status"]

    def test_isolation_lifecycle(self):
        self.heartbeat(isolated=False, elevated=True)
        command = main.isolate_agent("agent-1", ANALYST)
        self.assertEqual(self.isolation(), "pending_isolation")
        self.heartbeat(isolated=False)
        self.assertEqual(self.isolation(), "pending_isolation", "a heartbeat must not cancel an in-flight change")
        self.report(command["id"], "host_isolated")
        self.assertEqual(self.isolation(), "isolated")
        release = main.release_agent("agent-1", ANALYST)
        self.report(release["id"], "failed", details="not elevated")
        self.assertEqual(self.isolation(), "isolated")
        self.heartbeat(isolated=False)
        self.assertEqual(self.isolation(), "normal", "the endpoint is the source of truth")

    def test_failed_isolation_returns_to_normal(self):
        self.heartbeat()
        self.report(main.isolate_agent("agent-1", ANALYST)["id"], "failed", details="not elevated")
        self.assertEqual(self.isolation(), "normal")

    def test_mismatched_status_is_rejected(self):
        self.heartbeat()
        command = main.isolate_agent("agent-1", ANALYST)
        with self.assertRaises(HTTPException) as caught:
            self.report(command["id"], "killed")
        self.assertEqual(caught.exception.status_code, 422)


class RegressionTests(BrainTestCase):
    def test_same_file_on_two_endpoints_is_two_events(self):
        self.drop("agent-1")
        self.drop("agent-2")
        self.assertEqual({e["device_name"] for e in main.list_events()}, {"host-agent-1", "host-agent-2"})

    def test_repeat_detection_updates_one_event(self):
        self.drop()
        self.assertEqual(self.drop()["action"], "duplicate")
        events = main.list_events()
        self.assertEqual((len(events), events[0]["occurrences"], events[0]["verdict"]), (1, 2, "malicious"))

    def test_rule_verdict_does_not_leak_to_another_file_name(self):
        self.drop()
        main.receive_telemetry(Payload(
            filename="notes.txt", username="s", filetype=".txt", datecreated="", filehash="A" * 64,
            filepath=r"C:\Users\s\Documents\notes.txt", device_name="host-agent-1", device_id="agent-1"))
        self.assertEqual({e["filename"]: e["verdict"] for e in main.list_events()}, {"run.hta": "malicious", "notes.txt": "new"})

    def test_ingestion_failure_is_not_reported_as_success(self):
        with patch.object(analyzeArtifact, "analyze", side_effect=RuntimeError("boom")):
            with self.assertRaises(HTTPException) as caught:
                self.drop()
        self.assertEqual(caught.exception.status_code, 500)

    def quarantine(self):
        event = main.list_events()[0]
        command = main.issue_command(
            CommandRequest(filepath=event["filepath"], action="quarantine", event_id=event["id"]), ANALYST)
        self.report(command["id"], "isolated", event["device_name"].removeprefix("host-"), quarantine_id=command["quarantine_id"], sha256="A" * 64, vault_path="v")
        return command["quarantine_id"]

    def test_failed_restore_leaves_file_recoverable(self):
        self.drop()
        quarantine_id = self.quarantine()
        restore = main.restore_quarantined_file(quarantine_id, None, ANALYST)
        self.report(restore["command_id"], "failed", quarantine_id=quarantine_id, details="target exists")
        self.assertEqual(main.list_quarantine_records(ANALYST)[0]["status"], "isolated")
        self.assertEqual(main.list_events()[0]["response_status"], "isolated")
        main.restore_quarantined_file(quarantine_id, None, ANALYST)

    def test_reappearing_file_can_be_quarantined_again(self):
        self.drop()
        self.quarantine()
        self.assertEqual(main.list_events()[0]["response_status"], "isolated")
        self.drop()
        self.assertIsNone(main.list_events()[0]["response_status"])

    def test_response_status_is_not_shared_between_hosts(self):
        self.drop("agent-1")
        self.drop("agent-2")
        self.quarantine()
        statuses = {e["device_name"]: e["response_status"] for e in main.list_events()}
        self.assertEqual(statuses, {"host-agent-1": None, "host-agent-2": "isolated"})

    def test_duplicate_quarantine_request_is_rejected(self):
        self.drop()
        event = main.list_events()[0]
        request = CommandRequest(filepath=event["filepath"], action="quarantine", event_id=event["id"])
        main.issue_command(request, ANALYST)
        with self.assertRaises(HTTPException) as caught:
            main.issue_command(request, ANALYST)
        self.assertEqual(caught.exception.status_code, 409)

    def test_audit_names_the_analyst_and_history_is_not_multiplied(self):
        self.drop("agent-1")
        self.drop("agent-2")
        quarantine_id = self.quarantine()
        self.assertEqual(main.get_quarantine_audit(quarantine_id)[0]["actor"], "ada@example.test")
        self.assertEqual(len(main.list_command_history()), 1)

    def test_v11_database_migrates_without_losing_events(self):
        legacy = os.path.join(self.directory.name, "legacy.db")
        with closing(sqlite3.connect(legacy)) as connection, connection:
            connection.execute(
                "CREATE TABLE file_events (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT, username TEXT, "
                "filetype TEXT, datecreated TEXT, filehash TEXT UNIQUE, device_id TEXT NOT NULL DEFAULT '')")
            connection.execute("INSERT INTO file_events (id, filename, filehash) VALUES (41, 'kept.bin', 'h')")
        with patch.object(analyzeArtifact, "DB_PATH", legacy):
            analyzeArtifact.initialize_database()
            analyzeArtifact.initialize_database()
        with closing(sqlite3.connect(legacy)) as connection, connection:
            connection.execute("INSERT INTO file_events (filename, filehash) VALUES ('second.bin', 'h')")
            rows = connection.execute("SELECT id, filename FROM file_events ORDER BY id").fetchall()
        self.assertEqual(rows, [(41, "kept.bin"), (42, "second.bin")])


class ThreatIntelligenceTests(BrainTestCase):
    def check(self, vt, abuse=None):
        return (
            patch.object(analyzeArtifact, "_get_api_key", return_value="key"),
            patch.object(analyzeArtifact, "check_virustotal", return_value=vt),
            patch.object(analyzeArtifact, "check_abuse_ch", return_value=abuse or {"available": True, "malicious": False}),
            patch.object(analyzeArtifact, "fetch_virustotal_mitre_trees", return_value=(None, None)),
        )

    def age(self, **delta):
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute(
                "UPDATE integrity_checks SET checked_at = ?",
                ((datetime.now(timezone.utc) - timedelta(**delta)).isoformat(),))

    def run_with(self, vt, function):
        patches = self.check(vt)
        for item in patches:
            item.start()
        try:
            return function()
        finally:
            for item in patches:
                item.stop()

    def test_rate_limited_lookup_is_retried_and_alerts(self):
        failed = {"available": False, "malicious": 0, "error": "quota"}
        bad = {"available": True, "malicious": 9, "suspicious": 0}
        self.run_with(failed, lambda: analyzeArtifact.analyze("hash"))
        self.assertEqual(self.run_with(bad, analyzeArtifact.refresh_integrity_checks), [], "too soon to retry")
        self.age(minutes=6)
        self.assertEqual(self.run_with(bad, analyzeArtifact.refresh_integrity_checks), ["hash"])
        self.assertEqual(self.query("SELECT verdict FROM integrity_checks"), [("malicious",)])

    def test_outage_does_not_erase_an_earlier_answer(self):
        self.run_with({"available": True, "malicious": 0, "suspicious": 2}, lambda: analyzeArtifact.analyze("hash"))
        self.age(days=2)
        self.run_with({"available": False, "error": "down"}, analyzeArtifact.refresh_integrity_checks)
        self.assertEqual(self.query("SELECT verdict FROM integrity_checks"), [("suspicious",)])

    def test_unknown_hash_is_an_answer_not_an_error(self):
        with patch.object(analyzeArtifact, "_get_api_key", return_value="key"), patch.object(
            analyzeArtifact, "_request_json", return_value={"ok": False, "status_code": 404, "error": {}}):
            self.assertTrue(analyzeArtifact.check_virustotal("hash")["available"])


if __name__ == "__main__":
    unittest.main()
