"""Import SigmaHQ rules that can work with what the VectorOne Agent reports.

Run from Brain/VectorOneBackend: python -m tools.import_sigmahq

A rule is imported when it is a tested core rule for Windows or Linux, is serious enough to
alert on, and demonstrably fires on an event the Agent can send. To update, change the
pinned releases below, run this again, and run the tests.
"""

import hashlib
import io
import json
import logging
import shutil
import sys
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

import ruleEngine
from tools.sigma_samples import sample_for

SIGMA_RELEASE = "r2026-07-01"
SIGMA_URL = f"https://github.com/SigmaHQ/sigma/releases/download/{SIGMA_RELEASE}/sigma_all_rules.zip"
SIGMA_SHA256 = "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085"
ATTACK_VERSION = "20.2"
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
)
ATTACK_SHA256 = "3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577"

BACKEND = Path(__file__).resolve().parents[1]
TARGET = BACKEND.parent / "rules" / "sigma" / "sigmahq"
ATTACK_FILE = BACKEND / "mitre_attack.json"

# Linux has few high-severity rules, so its medium ones are included too.
LEVELS = {"windows": {"high", "critical"}, "linux": {"medium", "high", "critical"}}
EXCLUDED = {
    # Opening any Control Panel page, such as "rundll32 shell32.dll,Control_RunDLL desk.cpl".
    "0ba863e6-def5-4e50-9cea-4dd8c7dc46a4",
    # Running your own script from Documents with "powershell -ExecutionPolicy Bypass".
    "1228c958-e64e-4e71-92ad-7d429f4138ba",
}


def download(url: str, sha256: str) -> bytes:
    print(f"Downloading {url}")
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise SystemExit(f"Checksum mismatch for {url}: expected {sha256}, got {actual}")
    return data


def rejection(rule: dict) -> str | None:
    """Say why a rule is not imported, or return None to import it."""
    definition = rule["definition"]
    logsource = definition.get("logsource") or {}
    if logsource.get("product") not in LEVELS or logsource.get("category") not in ruleEngine._COLLECTED_FIELDS:
        return "the Agent does not collect this kind of event"
    if definition.get("status") not in {"test", "stable"}:
        return "still experimental"
    if definition.get("level") not in LEVELS[logsource["product"]]:
        return "severity too low"
    if rule["unsupported_reason"]:
        return "needs fields or syntax that VectorOne lacks"
    if rule["rule_id"] in EXCLUDED:
        return "too many false alarms"
    if sample_for(rule) is None:
        return "never fires on what the Agent reports"
    return None


def import_rules(archive: zipfile.ZipFile) -> None:
    if TARGET.exists():
        shutil.rmtree(TARGET)
    rejected = Counter()
    imported = 0
    for name in sorted(archive.namelist()):
        if not (name.startswith("rules/") and name.endswith(".yml")):
            continue
        raw = archive.read(name).decode("utf-8").replace("\r\n", "\n")
        rules = ruleEngine._load_sigma_documents(Path(name), raw)
        reason = rejection(rules[0]) if len(rules) == 1 else "not a single plain rule"
        if reason:
            rejected[reason] += 1
            continue
        logsource = rules[0]["definition"]["logsource"]
        folder = TARGET / logsource["product"] / logsource["category"]
        folder.mkdir(parents=True, exist_ok=True)
        (folder / Path(name).name).write_text(raw, encoding="utf-8", newline="\n")
        imported += 1
    (TARGET / "README.md").write_text(
        f"""# SigmaHQ rules

{imported} detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma), release {SIGMA_RELEASE}, unmodified.
They are written by the authors named in each file and licensed under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), not VectorOne's GPLv3.

Do not edit these files: `python -m tools.import_sigmahq` (run from `Brain/VectorOneBackend`) replaces
them. Put your own rules in `Brain/rules/sigma/`. To drop a noisy rule, add it to `EXCLUDED` in
`tools/import_sigmahq.py`.
""",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Imported {imported} rules into {TARGET}")
    for reason, count in rejected.most_common():
        print(f"  skipped {count}: {reason}")


def import_attack_names(data: bytes) -> None:
    objects = json.loads(data)["objects"]
    tactics = {item["x_mitre_shortname"]: item["name"] for item in objects if item["type"] == "x-mitre-tactic"}
    techniques = {}
    # Retired techniques come first so that a current one with the same ID replaces them.
    is_current = lambda item: not (item.get("revoked") or item.get("x_mitre_deprecated"))
    for item in sorted((item for item in objects if item["type"] == "attack-pattern"), key=is_current):
        technique_id = next(
            reference["external_id"] for reference in item["external_references"]
            if reference["source_name"] == "mitre-attack"
        )
        phases = [phase["phase_name"] for phase in item.get("kill_chain_phases", [])]
        techniques[technique_id] = {
            "name": item["name"],
            "tactics": [tactics[phase] for phase in phases if phase in tactics],
        }
    lines = [f"{json.dumps(key)}: {json.dumps(techniques[key])}" for key in sorted(techniques)]
    ATTACK_FILE.write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(techniques)} ATT&CK {ATTACK_VERSION} techniques to {ATTACK_FILE.name}")


def main() -> int:
    logging.disable(logging.WARNING)  # Skipped rules are counted below instead.
    import_attack_names(download(ATTACK_URL, ATTACK_SHA256))
    import_rules(zipfile.ZipFile(io.BytesIO(download(SIGMA_URL, SIGMA_SHA256))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
