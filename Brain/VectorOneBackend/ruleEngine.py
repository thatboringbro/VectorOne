import base64
import binascii
import fnmatch
import logging
import re
from pathlib import Path

try:
    import yara
except ImportError:
    yara = None
    logging.getLogger(__name__).warning(
        "yara-python is unavailable; YARA rules will not be compiled or evaluated."
    )

try:
    import yaml
except ImportError:
    yaml = None
    logging.getLogger(__name__).warning(
        "PyYAML is unavailable; Sigma rules will not be loaded or evaluated."
    )

logger = logging.getLogger(__name__)
MAX_SAMPLE_BYTES = 256 * 1024
_YARA_RULES: list[dict] = []
_SIGMA_RULES: list[dict] = []

_ATTACK_TACTICS = {
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "credential_access": "Credential Access",
    "defense_evasion": "Defense Evasion",
    "discovery": "Discovery",
    "execution": "Execution",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "initial_access": "Initial Access",
    "lateral_movement": "Lateral Movement",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
}
_TECHNIQUE_TAG = re.compile(r"(?:attack\.)?(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)
_YARA_TECHNIQUE_TAG = re.compile(r"attack_(T\d{4})(?:_(\d{3}))?", re.IGNORECASE)


def _mitre_metadata(tags: list[str]) -> tuple[list[str], str]:
    techniques = []
    tactic = "Unknown"
    for tag in tags:
        normalized = str(tag).strip()
        match = _TECHNIQUE_TAG.fullmatch(normalized)
        if match is None:
            yara_match = _YARA_TECHNIQUE_TAG.fullmatch(normalized)
            if yara_match:
                technique_id = yara_match.group(1).upper()
                if yara_match.group(2):
                    technique_id += f".{yara_match.group(2)}"
                if technique_id not in techniques:
                    techniques.append(technique_id)
                continue
        if match:
            technique_id = match.group(1).upper()
            if technique_id not in techniques:
                techniques.append(technique_id)
        elif normalized.casefold().startswith("attack."):
            tactic_tag = normalized[7:].casefold()
            tactic = _ATTACK_TACTICS.get(tactic_tag, tactic)
        elif normalized.casefold().startswith("attack_"):
            tactic_tag = normalized[7:].casefold()
            tactic = _ATTACK_TACTICS.get(tactic_tag, tactic)
    return techniques, tactic


def _severity(value: object, default: str = "medium") -> str:
    normalized = str(value or default).strip().casefold()
    return normalized if normalized in {"critical", "high", "medium", "low", "informational"} else default


def _read_yara_rules(source_file: Path, raw: str, compiled) -> list[dict]:
    descriptors = []
    try:
        compiled_rules = compiled.rules
    except AttributeError:
        compiled_rules = []

    for compiled_rule in compiled_rules:
        metadata = getattr(compiled_rule, "meta", {}) or {}
        tags = list(getattr(compiled_rule, "tags", []) or [])
        descriptors.append(
            {
                "type": "YARA",
                "name": getattr(compiled_rule, "identifier", source_file.stem),
                "title": getattr(compiled_rule, "identifier", source_file.stem),
                "severity": _severity(metadata.get("severity")),
                "description": str(metadata.get("description", "")),
                "tags": tags,
                "mitre_techniques": _mitre_metadata(tags)[0],
                "source_file": str(source_file),
                "raw_content": raw,
            }
        )

    if not descriptors:
        headers = list(
            re.finditer(
                r"\brule\s+([A-Za-z_]\w*)(?:\s*:\s*([^{]+))?\s*\{",
                raw,
                re.IGNORECASE,
            )
        )
        for index, header in enumerate(headers):
            rule_name = header.group(1)
            block_end = headers[index + 1].start() if index + 1 < len(headers) else len(raw)
            rule_body = raw[header.end():block_end]
            description_match = re.search(
                r"\bdescription\s*=\s*(['\"])(.*?)\1",
                rule_body,
                re.IGNORECASE | re.DOTALL,
            )
            severity_match = re.search(
                r"\bseverity\s*=\s*(['\"])(.*?)\1",
                rule_body,
                re.IGNORECASE,
            )
            tags = (header.group(2) or "").split()
            descriptors.append(
                {
                    "type": "YARA",
                    "name": rule_name,
                    "title": rule_name,
                    "severity": _severity(severity_match.group(2) if severity_match else None),
                    "description": description_match.group(2) if description_match else "",
                    "tags": tags,
                    "mitre_techniques": _mitre_metadata(tags)[0],
                    "source_file": str(source_file),
                    "raw_content": raw,
                }
            )
    return descriptors


def _load_sigma_documents(source_file: Path, raw: str) -> list[dict]:
    if yaml is None:
        return []
    documents = []
    for document in yaml.safe_load_all(raw):
        if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
            continue
        title = str(document.get("title") or source_file.stem)
        tags = [str(tag) for tag in document.get("tags", [])]
        documents.append(
            {
                "type": "SIGMA",
                "name": title,
                "title": title,
                "rule_id": str(document.get("id") or ""),
                "level": _severity(document.get("level"), "informational"),
                "severity": _severity(document.get("level"), "informational"),
                "description": str(document.get("description") or ""),
                "tags": tags,
                "mitre_techniques": _mitre_metadata(tags)[0],
                "source_file": str(source_file),
                "raw_content": raw,
                "definition": document,
            }
        )
    return documents


def reload_rules(rules_directory: str | Path) -> dict:
    global _YARA_RULES, _SIGMA_RULES
    root = Path(rules_directory)
    yara_rules = []
    sigma_rules = []

    yara_directory = root / "yara"
    if yara_directory.is_dir():
        for source_file in sorted((*yara_directory.glob("*.yar"), *yara_directory.glob("*.yara"))):
            try:
                raw = source_file.read_text(encoding="utf-8")
                if yara is None:
                    yara_rules.extend(_read_yara_rules(source_file, raw, None))
                    continue
                compiled = yara.compile(filepath=str(source_file))
                for descriptor in _read_yara_rules(source_file, raw, compiled):
                    descriptor["compiled"] = compiled
                    yara_rules.append(descriptor)
            except Exception:
                logger.exception("Unable to load YARA rule file %s", source_file)

    sigma_directory = root / "sigma"
    if sigma_directory.is_dir():
        for source_file in sorted((*sigma_directory.glob("*.yml"), *sigma_directory.glob("*.yaml"))):
            try:
                raw = source_file.read_text(encoding="utf-8")
                sigma_rules.extend(_load_sigma_documents(source_file, raw))
            except Exception:
                logger.exception("Unable to load Sigma rule file %s", source_file)

    _YARA_RULES = yara_rules
    _SIGMA_RULES = sigma_rules
    return {"yara_count": len(yara_rules), "sigma_count": len(sigma_rules)}


def list_rules() -> dict:
    public_rules = []
    for rule in _YARA_RULES + _SIGMA_RULES:
        public_rules.append({key: value for key, value in rule.items() if key not in {"compiled", "definition"}})
    return {
        "yara_available": yara is not None,
        "sigma_available": yaml is not None,
        "rules": public_rules,
    }


def _decode_sample(content_b64: str | None, sample_text: str | None, file_path: str | None) -> bytes | None:
    if content_b64:
        try:
            return base64.b64decode(content_b64, validate=True)[:MAX_SAMPLE_BYTES]
        except (binascii.Error, ValueError):
            logger.warning("Ignoring invalid base64 telemetry content preview.")
            return None
    if sample_text is not None:
        return sample_text.encode("utf-8")[:MAX_SAMPLE_BYTES]
    if file_path:
        try:
            with open(file_path, "rb") as sample_file:
                return sample_file.read(MAX_SAMPLE_BYTES)
        except OSError:
            logger.debug("Unable to read local sample path for rule evaluation: %s", file_path)
    return None


def _safe_display(data: bytes, limit: int = 160) -> str:
    decoded = data.decode("utf-8", errors="replace")
    sanitized = "".join(character if character.isprintable() else " " for character in decoded)
    return sanitized[:limit]


def _yara_string_matches(match) -> list[dict]:
    output = []
    for string_match in getattr(match, "strings", []) or []:
        if hasattr(string_match, "instances"):
            identifier = str(getattr(string_match, "identifier", ""))
            instances = string_match.instances
            for instance in instances:
                output.append(
                    {
                        "identifier": identifier,
                        "offset": int(instance.offset),
                        "matched_data": _safe_display(bytes(instance.matched_data)),
                    }
                )
        else:
            try:
                offset, identifier, matched_data = string_match
                output.append(
                    {
                        "identifier": str(identifier),
                        "offset": int(offset),
                        "matched_data": _safe_display(bytes(matched_data)),
                    }
                )
            except (TypeError, ValueError):
                logger.debug("Ignoring unsupported yara-python string match shape.")
    return output


def evaluate_yara(
    content_b64: str | None = None,
    sample_text: str | None = None,
    file_path: str | None = None,
    sample_bytes: bytes | None = None,
    rules: list[dict] | None = None,
) -> list[dict]:
    data = sample_bytes[:MAX_SAMPLE_BYTES] if sample_bytes is not None else _decode_sample(content_b64, sample_text, file_path)
    if data is None:
        return []

    matches = []
    loaded_rules = rules if rules is not None else _YARA_RULES
    compiled_rules = {}
    for loaded_rule in loaded_rules:
        compiled = loaded_rule.get("compiled")
        if compiled is None:
            continue
        compiled_rules.setdefault(id(compiled), (compiled, loaded_rule))

    for compiled, loaded_rule in compiled_rules.values():
        try:
            yara_matches = compiled.match(data=data)
        except Exception:
            logger.exception("YARA evaluation failed for %s", loaded_rule.get("source_file"))
            continue
        for match in yara_matches:
            tags = [str(tag) for tag in getattr(match, "tags", []) or []]
            metadata = getattr(match, "meta", {}) or {}
            name = str(getattr(match, "rule", loaded_rule["name"]))
            matches.append(
                {
                    "type": "YARA",
                    "rule_name": name,
                    "namespace": str(getattr(match, "namespace", "")),
                    "description": str(metadata.get("description", loaded_rule.get("description", ""))),
                    "severity": _severity(metadata.get("severity", loaded_rule.get("severity", "medium"))),
                    "tags": tags,
                    "mitre_techniques": _mitre_metadata(tags)[0],
                    "matched_strings": _yara_string_matches(match),
                }
            )
    return matches


def _normalized_telemetry(telemetry: dict) -> dict:
    normalized = dict(telemetry)
    filename = telemetry.get("filename", telemetry.get("file_name", ""))
    filepath = telemetry.get("filepath", telemetry.get("file_path", ""))
    filetype = telemetry.get("filetype", telemetry.get("extension", ""))
    if not filetype and filename:
        filetype = Path(str(filename)).suffix
    aliases = {
        "file_name": filename,
        "file_path": filepath,
        "extension": filetype,
        "sha256": telemetry.get("filehash", telemetry.get("sha256", "")),
        "hostname": telemetry.get("device_name", telemetry.get("hostname", "")),
        "event_type": telemetry.get("event_type", "FileCreate"),
        "filename": filename,
        "filepath": filepath,
        "filetype": filetype,
        "TargetFilename": filepath or filename,
        "Image": filepath or filename,
        "CommandLine": telemetry.get("command_line", filepath or filename),
        "FileName": filename,
        "FilePath": filepath,
        "FileHash": telemetry.get("filehash", telemetry.get("sha256", "")),
        "Sha256": telemetry.get("filehash", telemetry.get("sha256", "")),
        "HostName": telemetry.get("device_name", telemetry.get("hostname", "")),
        "EventType": telemetry.get("event_type", "FileCreate"),
    }
    normalized.update(aliases)
    return normalized


def _lookup_field(field: str, telemetry: dict):
    exact = {str(key).casefold(): value for key, value in telemetry.items()}
    if field.casefold() in exact:
        return exact[field.casefold()]
    compact = lambda value: re.sub(r"[^a-z0-9]", "", value.casefold())
    target = compact(field)
    for key, value in telemetry.items():
        if compact(str(key)) == target:
            return value
    return None


def _compare_value(actual, expected, modifier: str) -> tuple[bool, object]:
    if isinstance(expected, list):
        for candidate in expected:
            matched, matched_expected = _compare_value(actual, candidate, modifier)
            if matched:
                return True, matched_expected
        return False, None
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False, None
        for key, candidate in expected.items():
            if key not in actual:
                return False, None
            matched, _ = _compare_value(actual[key], candidate, "")
            if not matched:
                return False, None
        return True, expected
    if isinstance(actual, (list, tuple, set)):
        matched_values = [value for value in actual if _compare_value(value, expected, modifier)[0]]
        return bool(matched_values), expected

    actual_text = str(actual)
    expected_text = str(expected)
    if modifier == "contains":
        matched = expected_text.casefold() in actual_text.casefold()
    elif modifier == "startswith":
        matched = actual_text.casefold().startswith(expected_text.casefold())
    elif modifier == "endswith":
        matched = actual_text.casefold().endswith(expected_text.casefold())
    elif modifier == "re":
        try:
            matched = re.search(expected_text, actual_text, re.IGNORECASE) is not None
        except re.error:
            matched = False
    else:
        matched = actual_text.casefold() == expected_text.casefold()
    return matched, expected


def _evaluate_selector(selector: dict, telemetry: dict) -> tuple[bool, list[dict]]:
    if not isinstance(selector, dict):
        return False, []
    evidence = []
    for field_expression, expected in selector.items():
        field_parts = str(field_expression).split("|")
        field = field_parts[0]
        modifier = field_parts[1].casefold() if len(field_parts) > 1 else ""
        if modifier not in {"", "contains", "endswith", "startswith", "re"}:
            return False, []
        actual = _lookup_field(field, telemetry)
        matched, matched_expected = _compare_value(actual, expected, modifier)
        if not matched:
            return False, []
        evidence.append(
            {
                "field": field,
                "modifier": modifier or "equals",
                "expected": matched_expected,
                "actual_value": actual,
            }
        )
    return True, evidence


_CONDITION_TOKEN = re.compile(
    r"\s*(\(|\)|\d+\s+of\s+[A-Za-z0-9_*?]+|all\s+of\s+[A-Za-z0-9_*?]+|and\b|or\b|not\b|[A-Za-z_][A-Za-z0-9_*?]*)",
    re.IGNORECASE,
)


def _condition_tokens(condition: str) -> list[str]:
    condition = condition.strip()
    tokens = []
    position = 0
    while position < len(condition):
        match = _CONDITION_TOKEN.match(condition, position)
        if match is None:
            raise ValueError(f"Unsupported Sigma condition near {condition[position:position + 20]!r}")
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def _evaluate_condition(condition: str, selector_results: dict[str, tuple[bool, list[dict]]]) -> tuple[bool, list[dict]]:
    tokens = _condition_tokens(condition)
    position = 0

    def parse_primary():
        nonlocal position
        if position >= len(tokens):
            raise ValueError("Unexpected end of Sigma condition")
        token = tokens[position]
        position += 1
        if token == "(":
            result = parse_or()
            if position >= len(tokens) or tokens[position] != ")":
                raise ValueError("Unclosed parenthesis in Sigma condition")
            position += 1
            return result
        quantifier = re.fullmatch(r"(\d+|all)\s+of\s+(.+)", token, re.IGNORECASE)
        if quantifier:
            pattern = quantifier.group(2)
            names = sorted(name for name in selector_results if fnmatch.fnmatchcase(name, pattern))
            threshold = len(names) if quantifier.group(1).casefold() == "all" else int(quantifier.group(1))
            matched_names = [name for name in names if selector_results[name][0]]
            if threshold < 1:
                raise ValueError("Sigma condition match count must be positive")
            success = len(matched_names) >= threshold
            return success, [e for name in matched_names for e in selector_results[name][1]] if success else []
        if token.casefold() in {"and", "or", "not", ")"}:
            raise ValueError(f"Unexpected token {token!r} in Sigma condition")
        return selector_results.get(token, (False, []))

    def parse_unary():
        nonlocal position
        if position < len(tokens) and tokens[position].casefold() == "not":
            position += 1
            result, _ = parse_unary()
            return not result, []
        return parse_primary()

    def parse_and():
        nonlocal position
        result = parse_unary()
        while position < len(tokens) and tokens[position].casefold() == "and":
            position += 1
            right = parse_unary()
            result = (result[0] and right[0], result[1] + right[1] if result[0] and right[0] else [])
        return result

    def parse_or():
        nonlocal position
        result = parse_and()
        while position < len(tokens) and tokens[position].casefold() == "or":
            position += 1
            right = parse_and()
            if result[0]:
                continue
            result = right
        return result

    result = parse_or()
    if position != len(tokens):
        raise ValueError(f"Unexpected token {tokens[position]!r} in Sigma condition")
    return result


def evaluate_sigma(telemetry: dict, rules: list[dict] | None = None) -> list[dict]:
    normalized = _normalized_telemetry(telemetry)
    matches = []
    for rule in rules if rules is not None else _SIGMA_RULES:
        definition = rule.get("definition", {})
        detection = definition.get("detection", {})
        condition = detection.get("condition")
        if not condition:
            continue
        selector_results = {
            name: _evaluate_selector(selector, normalized)
            for name, selector in detection.items()
            if name != "condition"
        }
        try:
            matched, evidence = _evaluate_condition(str(condition), selector_results)
        except ValueError:
            logger.warning("Unsupported condition for Sigma rule %s", rule.get("title"))
            continue
        if not matched:
            continue
        matches.append(
            {
                "type": "SIGMA",
                "rule_id": rule.get("rule_id", ""),
                "title": rule["title"],
                "level": rule["level"],
                "severity": rule["severity"],
                "description": rule["description"],
                "tags": rule["tags"],
                "mitre_techniques": rule["mitre_techniques"],
                "matched_fields": evidence,
            }
        )
    return matches


def evaluate_telemetry(payload: dict) -> list[dict]:
    matches = evaluate_yara(content_b64=payload.get("content_b64"))
    matches.extend(evaluate_sigma(payload))
    return matches


def evaluate_custom_rule(rule_type: str, rule_content: str, sample: bytes | None, telemetry: dict) -> list[dict]:
    normalized_type = rule_type.strip().casefold()
    if normalized_type == "yara":
        if yara is None:
            raise RuntimeError("YARA testing is unavailable because yara-python is not installed")
        try:
            compiled = yara.compile(source=rule_content)
        except Exception as exc:
            raise ValueError(f"Invalid YARA rule: {exc}") from exc
        if sample is None:
            return []
        return evaluate_yara(sample_bytes=sample, rules=[{"compiled": compiled, "name": "custom"}])
    if normalized_type == "sigma":
        if yaml is None:
            raise RuntimeError("Sigma testing is unavailable because PyYAML is not installed")
        try:
            documents = yaml.safe_load_all(rule_content)
            custom_rules = []
            for document in documents:
                if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
                    raise ValueError("Sigma rule must contain a detection mapping")
                custom_rules.extend(_load_sigma_documents(Path("custom-sigma.yml"), yaml.safe_dump(document)))
        except Exception as exc:
            if isinstance(exc, ValueError):
                raise
            raise ValueError(f"Invalid Sigma rule: {exc}") from exc
        return evaluate_sigma(telemetry, custom_rules)
    raise ValueError("rule_type must be 'yara' or 'sigma'")


def elevate_verdict(verdict: str, matches: list[dict]) -> str:
    rank = {"unknown": 0, "new": 0, "duplicate": 0, "low": 0, "informational": 0,
            "suspicious": 1, "medium": 1, "malicious": 2, "high": 2, "critical": 2}
    result = verdict if verdict in {"malicious", "suspicious"} else "new"
    for match in matches:
        severity = _severity(match.get("severity", match.get("level", "medium")))
        if rank.get(severity, 0) > rank.get(result, 0):
            result = "malicious" if severity in {"high", "critical"} else "suspicious"
    return result


def merge_mitre_techniques(context: dict, matches: list[dict]) -> dict:
    merged = dict(context or {"source": "local_heuristic", "techniques": []})
    techniques = {item.get("id"): dict(item) for item in merged.get("techniques", []) if item.get("id")}
    for match in matches:
        technique_ids, tactic = _mitre_metadata(match.get("tags", []))
        for technique_id in technique_ids:
            techniques.setdefault(
                technique_id,
                {
                    "id": technique_id,
                    "name": technique_id,
                    "tactic": tactic,
                    "description": f"Extracted from matched rule: {match.get('title') or match.get('rule_name') or 'Unknown'}",
                    "sandboxes": [],
                },
            )
    merged["techniques"] = sorted(techniques.values(), key=lambda item: item.get("id", ""))
    return merged
