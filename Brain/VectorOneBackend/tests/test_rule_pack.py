"""Checks on the rules VectorOne ships: each one works, and none bothers ordinary users.

Keep samples in this file harmless. Realistic attack text makes antivirus software remove the
file from users' computers; test_sigmahq_regression.py replays real attacks in CI instead.
"""

import os
import sys
import tempfile
import time
import unittest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import yaml

import processStore
import ruleEngine
from Models.payload import ProcessBatch
from tools.sigma_samples import sample_for

RULES = Path(__file__).resolve().parents[2] / "rules"
BENIGN = yaml.safe_load((Path(__file__).parent / "data" / "benign_events.yml").read_text(encoding="utf-8"))


def process_event(guid, image, command_line="", parent=None, kind="start", **details):
    return {
        "event_type": kind, "process_guid": guid, "parent_guid": parent, "pid": 10, "ppid": 1,
        "name": image.replace("\\", "/").rsplit("/", 1)[-1], "image_path": image,
        "command_line": command_line, "username": "student",
        "started_at": datetime.now(timezone.utc).isoformat(), **details,
    }


def file_event(path):
    return {
        "filename": path.replace("\\", "/").rsplit("/", 1)[-1], "filepath": path, "filetype": "",
        "filehash": "A" * 64, "username": "student",
    }


class RulePackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ruleEngine.reload_rules(RULES)
        cls.sigma = list(ruleEngine._SIGMA_RULES)
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(folder.cleanup)
        cls.database = Path(folder.name) / "rules.db"
        with processStore.connect(cls.database) as connection:
            processStore.initialize(connection)

    def ingest(self, product, events):
        """Store process events the way the Brain does for an Agent, and return the alerts."""
        batch = ProcessBatch(agent_id="agent", hostname="host", os_product=product, events=events)
        return processStore.record_batch(self.database, batch)

    def test_pack_is_complete_and_every_rule_is_active(self):
        self.assertGreaterEqual(len(self.sigma), 600)
        inactive = {rule["title"]: rule["unsupported_reason"] for rule in self.sigma if rule["unsupported_reason"]}
        self.assertEqual(inactive, {})
        repeated = [rule_id for rule_id, count in Counter(rule["rule_id"] for rule in self.sigma).items() if count > 1]
        self.assertEqual(repeated, [])

    def test_every_rule_names_its_author_and_known_attack_techniques(self):
        for rule in self.sigma:
            with self.subTest(rule["title"]):
                self.assertTrue(rule["author"])
                self.assertEqual([t for t in rule["mitre_techniques"] if t not in ruleEngine.TECHNIQUES], [])

    def test_every_sigma_rule_fires_on_agent_telemetry(self):
        batches, rules_by_process = {"windows": [], "linux": []}, {}
        for index, rule in enumerate(self.sigma):
            with self.subTest(rule["title"]):
                sample = sample_for(rule)
                self.assertIsNotNone(sample, "no event that the Agent can send matches this rule")
                category, product = sample.pop("event_category"), sample.pop("os_product")
                if category == "file_event":
                    matches = ruleEngine.evaluate_telemetry(file_event(sample["filepath"]))
                    self.assertIn(rule["title"], [match["title"] for match in matches])
                    continue
                guid, parent = f"process-{index}", f"parent-of-{index}"
                parent_image, parent_command_line = sample.pop("parent_image", ""), sample.pop("parent_command_line", "")
                batches[product] += [
                    process_event(parent, parent_image, parent_command_line, kind="baseline"),
                    process_event(guid, sample.pop("image_path"), sample.pop("command_line"), parent, **sample),
                ]
                rules_by_process[guid] = rule

        matched = {}
        for product, events in batches.items():
            for start in range(0, len(events), 500):
                for alert in self.ingest(product, events[start:start + 500]):
                    matched[alert["process_guid"]] = {match["title"] for match in alert["rule_matches"]}
        for guid, rule in rules_by_process.items():
            # Low-severity rules are recorded as evidence but raise no alert.
            if rule["severity"] != "low":
                with self.subTest(rule["title"]):
                    self.assertIn(rule["title"], matched.get(guid, set()))

    def test_ordinary_activity_raises_no_alert(self):
        for product in ("windows", "linux"):
            for index, (image, command_line, parent_image) in enumerate(BENIGN[f"{product}_processes"]):
                with self.subTest(command_line):
                    parent = f"{product}-parent-{index}"
                    alerts = self.ingest(product, [
                        process_event(parent, parent_image, kind="baseline"),
                        process_event(f"{product}-benign-{index}", image, command_line, parent),
                    ])
                    self.assertEqual([match["title"] for alert in alerts for match in alert["rule_matches"]], [])
        for path, content in BENIGN["files"]:
            with self.subTest(path):
                matches = ruleEngine.evaluate_sigma(file_event(path))
                matches += ruleEngine.evaluate_yara(sample_bytes=content.encode("utf-8"))
                self.assertEqual(ruleEngine.elevate_verdict("new", matches), "new", matches)

    def test_renamed_program_is_recognized_by_its_original_name(self):
        # AutoIt saved under another name; only the details inside the file reveal it.
        path, command_line = r"C:\Users\student\Downloads\update.exe", "update.exe --version"
        self.assertEqual(self.ingest("windows", [process_event("unknown-tool", path, command_line)]), [])
        alerts = self.ingest("windows", [
            process_event("renamed-tool", path, command_line, original_file_name="AutoIt3.exe"),
        ])
        self.assertEqual([match["title"] for match in alerts[0]["rule_matches"]], ["Renamed AutoIt Execution"])

    def test_suspicious_downloads_are_flagged(self):
        for name, verdict in {
            "bill.pdf.exe": "malicious", "bill.xlsx.exe": "malicious", "photo.jpg   .scr": "malicious",
            "invoice.lnk": "malicious", "invoice.hta": "malicious",
            "helper.ps1": "suspicious", "tool.js": "suspicious",
        }.items():
            with self.subTest(name):
                matches = ruleEngine.evaluate_sigma(file_event(rf"C:\Users\student\Downloads\{name}"))
                self.assertEqual(ruleEngine.elevate_verdict("new", matches), verdict)

    @unittest.skipUnless(ruleEngine.yara is not None, "yara-python is not installed")
    def test_yara_rules_need_more_than_one_clue(self):
        def names(text):
            return [match["rule_name"] for match in ruleEngine.evaluate_yara(sample_bytes=text.encode("utf-8"))]

        webshell, script = "Suspicious_Webshell_Indicators", "Suspicious_Encoded_PowerShell_Script"
        self.assertEqual(names("<?php // Never write exec($_GET) in a page. ?>"), [webshell])
        self.assertEqual(names("Never write exec($_GET) in a page."), [])
        self.assertEqual(names("# FromBase64String decodes text and IEX runs it."), [script])
        self.assertEqual(names("# FromBase64String decodes text."), [])

    def test_checking_a_process_stays_fast(self):
        events = [
            {"event_category": "process_creation", "os_product": "windows", "image_path": image,
             "command_line": f"{command_line} {number}", "parent_image": parent}
            for number in range(2) for image, command_line, parent in BENIGN["windows_processes"]
        ]
        started = time.perf_counter()
        for event in events:
            ruleEngine.evaluate_sigma(event)
        # About 10 ms on a laptop. The generous limit only catches a return to the former 580 ms.
        self.assertLess((time.perf_counter() - started) / len(events), 0.15)


if __name__ == "__main__":
    unittest.main()
