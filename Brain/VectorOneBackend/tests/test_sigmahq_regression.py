"""Replay attacks that SigmaHQ recorded with Sysmon and check that our copies of its rules catch them.

The recordings are not part of this repository, because antivirus software may flag them.
CI downloads them. To run this elsewhere, use a disposable test machine and set
SIGMA_REGRESSION_DATA to the regression_data folder of https://github.com/SigmaHQ/sigma.
"""

import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ruleEngine

RULES = Path(__file__).resolve().parents[2] / "rules"
DATA = os.environ.get("SIGMA_REGRESSION_DATA")
# Only what the Agent reports, so the result matches what VectorOne would really see.
PROCESS_FIELDS = {
    "Image": "image_path",
    "CommandLine": "command_line",
    "ParentImage": "parent_image",
    "ParentCommandLine": "parent_command_line",
    "User": "username",
    "OriginalFileName": "original_file_name",
    "Description": "file_description",
    "Product": "file_product",
    "Company": "file_company",
}


def read_events(text: str) -> list[dict]:
    """Read a recording, which holds one or more JSON events one after another."""
    decoder, events, text = json.JSONDecoder(), [], text.strip()
    while text:
        event, end = decoder.raw_decode(text)
        events.extend(event if isinstance(event, list) else [event])
        text = text[end:].lstrip()
    return events


def agent_telemetry(recording: dict) -> dict:
    """Convert a Sysmon event to what the Agent would have reported."""
    data = recording["Event"]["EventData"]
    if "TargetFilename" in data:
        path = data["TargetFilename"]
        return {
            "event_category": "file_event", "os_product": "windows",
            "filename": path.rsplit("\\", 1)[-1], "filepath": path,
        }
    # Sysmon writes "-" for a value it could not read.
    values = {name: data.get(field) for field, name in PROCESS_FIELDS.items()}
    return {
        "event_category": "process_creation", "os_product": "windows",
        **{name: None if value == "-" else value for name, value in values.items()},
    }


@unittest.skipUnless(DATA, "SIGMA_REGRESSION_DATA is not set")
class RecordedAttackTests(unittest.TestCase):
    def test_rules_catch_the_attacks_recorded_for_them(self):
        ruleEngine.reload_rules(RULES)
        titles = {Path(rule["source_file"]).stem: rule["title"] for rule in ruleEngine._SIGMA_RULES}
        replayed = 0
        for path in sorted(Path(DATA).rglob("*.json")):
            title = titles.get(path.parent.name)
            if title is None:
                continue
            replayed += 1
            with self.subTest(title):
                events = read_events(path.read_text(encoding="utf-8"))
                matches = [match for event in events for match in ruleEngine.evaluate_sigma(agent_telemetry(event))]
                self.assertIn(title, [match["title"] for match in matches])
        print(f"Replayed {replayed} recorded attacks")
        self.assertGreaterEqual(replayed, 40)


if __name__ == "__main__":
    unittest.main()
