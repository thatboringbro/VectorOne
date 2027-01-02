import base64
import gc
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import main
import ruleEngine
from Models.payload import Payload, RuleTestRequest


BACKEND_DIR = Path(__file__).resolve().parents[1]
RULES_DIR = BACKEND_DIR.parent / "rules"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class RuleEngineTests(unittest.TestCase):
    def setUp(self):
        ruleEngine.reload_rules(RULES_DIR)

    @unittest.skipUnless(ruleEngine.yara is not None, "yara-python is not installed")
    def test_starter_yara_rules_match_eicar_and_encoded_powershell_with_offsets(self):
        eicar_matches = ruleEngine.evaluate_yara(sample_bytes=EICAR)
        eicar = next(match for match in eicar_matches if match["rule_name"] == "EICAR_Test_File")
        self.assertEqual(eicar["severity"], "high")
        self.assertEqual(eicar["matched_strings"][0]["identifier"], "$eicar")
        self.assertEqual(eicar["matched_strings"][0]["offset"], 0)
        self.assertIn("EICAR-STANDARD", eicar["matched_strings"][0]["matched_data"])

        payload = b"Write-Output 'safe'; -EncodedCommand AAAA; [Convert]::FromBase64String('AAAA')"
        powershell_matches = ruleEngine.evaluate_yara(
            content_b64=base64.b64encode(payload).decode("ascii")
        )
        powershell = next(
            match
            for match in powershell_matches
            if match["rule_name"] == "Suspicious_Encoded_PowerShell_Script"
        )
        identifiers = {item["identifier"] for item in powershell["matched_strings"]}
        self.assertIn("$encoded_command", identifiers)
        self.assertIn("$from_base64", identifiers)
        self.assertIn("T1059.001", powershell["mitre_techniques"])
        self.assertTrue(all(item["offset"] >= 0 for item in powershell["matched_strings"]))

    def test_starter_sigma_rules_match_normalized_fields_and_explain_evidence(self):
        matches = ruleEngine.evaluate_sigma(
            {
                "filename": "payload.hta",
                "filepath": r"C:\Users\student\Downloads\payload.hta",
                "filetype": ".hta",
                "filehash": "abc123",
                "device_name": "lab-host",
            }
        )
        script_rule = next(
            match for match in matches
            if match["title"] == "Suspicious Script Dropped in User Staging Directory"
        )
        self.assertEqual(script_rule["severity"], "high")
        self.assertIn("T1059", script_rule["mitre_techniques"])
        self.assertEqual(
            {(item["field"], item["modifier"]) for item in script_rule["matched_fields"]},
            {("TargetFilename", "endswith"), ("TargetFilename", "contains")},
        )
        self.assertTrue(
            all(item["actual_value"] == r"C:\Users\student\Downloads\payload.hta"
                for item in script_rule["matched_fields"])
        )

    def test_sigma_conditions_support_quantifiers_and_not_filter(self):
        sigma_rules = [
            {
                "title": "script staging except known benign",
                "rule_id": "custom-1",
                "level": "medium",
                "severity": "medium",
                "description": "test",
                "tags": [],
                "mitre_techniques": [],
                "definition": {
                    "detection": {
                        "selection": {
                            "TargetFilename|endswith": [".ps1", ".hta"],
                            "TargetFilename|contains": ["Downloads", "Temp"],
                        },
                        "filter": {"TargetFilename|endswith": ".benign.ps1"},
                        "condition": "selection and not filter",
                    }
                },
            },
            {
                "title": "one selector",
                "rule_id": "custom-2",
                "level": "low",
                "severity": "low",
                "description": "test",
                "tags": [],
                "mitre_techniques": [],
                "definition": {
                    "detection": {
                        "selection_a": {"TargetFilename|endswith": ".pdf.exe"},
                        "selection_b": {"TargetFilename|contains": "Downloads"},
                        "condition": "1 of selection*",
                    }
                },
            },
        ]
        event = {"filepath": r"C:\Users\student\Downloads\drop.ps1", "filename": "drop.ps1"}
        matches = ruleEngine.evaluate_sigma(event, sigma_rules)
        self.assertEqual({match["rule_id"] for match in matches}, {"custom-1", "custom-2"})
        first = next(match for match in matches if match["rule_id"] == "custom-1")
        self.assertEqual(len(first["matched_fields"]), 2)
        self.assertTrue(all(item["expected"] for item in first["matched_fields"]))

        excluded = ruleEngine.evaluate_sigma(
            {"filepath": r"C:\Users\student\Downloads\drop.benign.ps1"},
            sigma_rules[:1],
        )
        self.assertEqual(excluded, [])

    def test_sigma_all_selectors_support_startswith_regex_and_nested_and(self):
        rule = {
            "title": "combined selectors",
            "rule_id": "custom-all",
            "level": "medium",
            "severity": "medium",
            "description": "test",
            "tags": [],
            "mitre_techniques": [],
            "definition": {
                "detection": {
                    "selection_prefix": {"TargetFilename|startswith": r"C:\Users\student"},
                    "selection_regex": {"TargetFilename|re": r"Downloads\\payload\.ps1$"},
                    "selection_metadata": {
                        "metadata": {"source": "lab", "labels": ["script", "staged"]}
                    },
                    "condition": "all of selection*",
                }
            },
        }
        matches = ruleEngine.evaluate_sigma(
            {
                "filepath": r"C:\Users\student\Downloads\payload.ps1",
                "metadata": {"source": "lab", "labels": ["script", "staged"]},
            },
            [rule],
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(len(matches[0]["matched_fields"]), 3)
        self.assertEqual(
            {item["modifier"] for item in matches[0]["matched_fields"]},
            {"startswith", "re", "equals"},
        )

    @patch("main.analyzeArtifact.analyze", return_value="new")
    def test_ingestion_elevates_unknown_verdict_and_merges_rule_mitre_tags(self, mock_analyze):
        with tempfile.TemporaryDirectory() as temporary:
            database = os.path.join(temporary, "rules.db")
            with (
                patch.object(main, "DB_PATH", database),
                patch("Controllers.analyzeArtifact.DB_PATH", database),
                patch.object(
                    main.analyzeArtifact,
                    "mitre_context_for_event",
                    return_value={"source": "local_heuristic", "techniques": []},
                ),
            ):
                main.analyzeArtifact.initialize_database()
                with sqlite3.connect(database) as connection:
                    connection.execute(
                        """
                        INSERT INTO integrity_checks
                            (filehash, virustotal_result, abuse_ch_result, verdict, checked_at)
                        VALUES (?, '{}', '{}', 'new', 'today')
                        """,
                        ("rule-hash",),
                    )
                response = main.receive_telemetry(
                    Payload(
                        filename="run.exe",
                        username="student",
                        filetype=".exe",
                        datecreated="today",
                        filehash="rule-hash",
                        filepath=r"C:\Users\student\Downloads\run.hta",
                        device_name="lab-host",
                    )
                )
                events = main.list_events({"id": 1})
                connection = sqlite3.connect(database)
                try:
                    verdict = connection.execute(
                        "SELECT verdict FROM integrity_checks WHERE filehash = ?",
                        ("rule-hash",),
                    ).fetchone()[0]
                finally:
                    connection.close()
            gc.collect()

        self.assertEqual(response["verdict"], "malicious")
        self.assertEqual(events[0]["verdict"], "malicious")
        # The hash cache holds threat-intelligence results only; rule verdicts belong to the event.
        self.assertEqual(verdict, "new")
        technique_ids = {item["id"] for item in response["mitre_context"]["techniques"]}
        self.assertIn("T1059", technique_ids)
        self.assertEqual(
            events[0]["rule_matches"][0]["title"],
            "Suspicious Script Dropped in User Staging Directory",
        )
        mock_analyze.assert_called_once_with("rule-hash")

    def test_rule_endpoints_list_reload_and_test_custom_sigma(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "yara").mkdir()
            (root / "sigma").mkdir()
            sigma_source = """title: Custom Test
level: medium
tags:
  - attack.execution
detection:
  selection:
    TargetFilename|endswith: .hta
  condition: selection
"""
            (root / "sigma" / "custom.yml").write_text(sigma_source, encoding="utf-8")
            database = os.path.join(temporary, "rules-api.db")
            with (
                patch.object(main, "RULES_DIRECTORY", root),
                patch.object(main, "DB_PATH", database),
                patch("Controllers.analyzeArtifact.DB_PATH", database),
            ):
                main.analyzeArtifact.initialize_database()
                connection = sqlite3.connect(database)
                try:
                    cursor = connection.execute(
                        """
                        INSERT INTO file_events
                            (filename, username, filetype, datecreated, filehash, filepath)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "payload.hta",
                            "student",
                            ".hta",
                            "today",
                            "rule-api-event",
                            r"C:\Users\student\Downloads\payload.hta",
                        ),
                    )
                    event_id = cursor.lastrowid
                    connection.commit()
                finally:
                    connection.close()
                result = main.reload_rules({"id": 1})
                listed = main.get_rules({"id": 1})
                tested = main.test_rule(
                    RuleTestRequest(
                        rule_type="sigma",
                        rule_content=sigma_source,
                        event_id=event_id,
                    ),
                    {"id": 1},
                )
            gc.collect()

        self.assertEqual(result["status"], "reloaded")
        self.assertEqual(result["sigma_count"], 1)
        self.assertEqual(listed["rules"][0]["raw_content"], sigma_source)
        self.assertEqual(tested["matches"][0]["title"], "Custom Test")
        self.assertEqual(tested["matches"][0]["matched_fields"][0]["modifier"], "endswith")

    @unittest.skipUnless(ruleEngine.yara is not None, "yara-python is not installed")
    def test_rule_test_endpoint_compiles_and_tests_custom_yara(self):
        with tempfile.TemporaryDirectory() as temporary:
            database = os.path.join(temporary, "rules-test.db")
            source = """rule Custom_Eicar_Test {
    meta:
        description = "test"
        severity = "high"
    strings:
        $needle = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $needle
}"""
            with patch.object(main, "DB_PATH", database):
                response = main.test_rule(
                    RuleTestRequest(rule_type="yara", rule_content=source, sample_text=EICAR.decode()),
                    {"id": 1},
                )
        self.assertEqual(response["matches"][0]["rule_name"], "Custom_Eicar_Test")
        self.assertEqual(response["matches"][0]["matched_strings"][0]["identifier"], "$needle")


if __name__ == "__main__":
    unittest.main()
