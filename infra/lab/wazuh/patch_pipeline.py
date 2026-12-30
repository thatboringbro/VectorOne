"""Moves VectorOne's fields under data.ecs before Wazuh indexes an alert.

Wazuh's index maps data.file as plain text, but ECS sends "file" as an object.
Without this, every file detection is dropped on its way to the dashboard.
rule_matches is removed because its values change type from rule to rule; the
matched rule names stay in data.ecs.rule.name.
"""

import json
import sys

TAG = "vectorone-ecs"
PROCESSOR = {
    "script": {
        "tag": TAG,
        "lang": "painless",
        "if": "ctx.data != null && ctx.rule?.groups != null && ctx.rule.groups.contains('vectorone')",
        "source": (
            "def ecs = ctx.data; "
            "if (ecs.vectorone instanceof Map) { ecs.vectorone.remove('rule_matches'); } "
            "def data = new HashMap(); data.put('ecs', ecs); ctx.data = data;"
        ),
    }
}


def patch(pipeline: dict) -> dict:
    processors = [
        item for item in pipeline["processors"] if item.get("script", {}).get("tag") != TAG
    ]
    # The first processor parses the alert, so the fields exist only after it.
    if "json" not in processors[0]:
        raise SystemExit("Unexpected Wazuh pipeline: the first processor is not 'json'")
    processors.insert(1, PROCESSOR)
    return {**pipeline, "processors": processors}


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, encoding="utf-8") as source:
        patched = patch(json.load(source))
    with open(path, "w", encoding="utf-8") as target:
        json.dump(patched, target, indent=2)
