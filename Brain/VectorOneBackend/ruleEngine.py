import base64
import binascii
import fnmatch
import ipaddress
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
TECHNIQUE_NAMES = {
    "T1033": "System Owner/User Discovery",
    "T1036.007": "Double File Extension",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.004": "Unix Shell",
    "T1105": "Ingress Tool Transfer",
    "T1204.002": "Malicious File",
    "T1490": "Inhibit System Recovery",
    "T1505.003": "Web Shell",
    "T1547.001": "Registry Run Keys / Startup Folder",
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
            tactic_tag = normalized[7:].casefold().replace("-", "_")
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
        tags = [str(tag) for tag in document.get("tags") or []]
        unsupported_reason = _unsupported_reason(document["detection"])
        if unsupported_reason:
            logger.warning("Sigma rule %r will not be evaluated: %s", title, unsupported_reason)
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
                "unsupported_reason": unsupported_reason,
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


def _event_category(telemetry: dict) -> str:
    """Return the Sigma logsource category this telemetry belongs to."""
    explicit = telemetry.get("event_category")
    if explicit:
        return str(explicit).casefold()
    if str(telemetry.get("event_type", "")).casefold() == "processcreate":
        return "process_creation"
    keys = {str(key).casefold() for key in telemetry}
    if keys & {"commandline", "command_line", "parentimage", "parentcommandline"}:
        return "process_creation"
    return "file_event"


def _event_product(telemetry: dict) -> str | None:
    explicit = telemetry.get("os_product")
    if explicit:
        return str(explicit).casefold()
    for key in ("filepath", "file_path", "TargetFilename", "image_path", "Image"):
        path = str(telemetry.get(key) or "")
        if re.match(r"[A-Za-z]:\\|\\\\", path):
            return "windows"
        if path.startswith("/"):
            return "linux"
    return None


def _logsource_applies(definition: dict, telemetry: dict) -> bool:
    logsource = definition.get("logsource")
    if not isinstance(logsource, dict):
        return True
    category = logsource.get("category")
    if category:
        if str(category).casefold() != _event_category(telemetry):
            return False
    elif logsource.get("service"):
        # Service-specific logs (Security, Sysmon, auditd) are not collected.
        return False
    product = logsource.get("product")
    observed_product = _event_product(telemetry)
    return not (product and observed_product and str(product).casefold() != observed_product)


def _normalized_telemetry(telemetry: dict) -> dict:
    normalized = dict(telemetry)
    hostname = telemetry.get("device_name", telemetry.get("hostname", ""))
    if _event_category(telemetry) == "process_creation":
        aliases = {
            "Image": telemetry.get("image_path") or telemetry.get("name"),
            "CommandLine": telemetry.get("command_line"),
            "ParentImage": telemetry.get("parent_image"),
            "ParentCommandLine": telemetry.get("parent_command_line"),
            "User": telemetry.get("username"),
            "ProcessId": telemetry.get("pid"),
            "ParentProcessId": telemetry.get("ppid"),
            "HostName": hostname,
            "EventType": "ProcessCreate",
        }
        for key, value in aliases.items():
            if value is not None:
                normalized.setdefault(key, value)
        return normalized

    filename = telemetry.get("filename", telemetry.get("file_name", ""))
    filepath = telemetry.get("filepath", telemetry.get("file_path", ""))
    filetype = telemetry.get("filetype", telemetry.get("extension", ""))
    if not filetype and filename:
        filetype = Path(str(filename)).suffix
    file_hash = telemetry.get("filehash", telemetry.get("sha256", ""))
    event_type = telemetry.get("event_type", "FileCreate")
    # Image and CommandLine describe a process, so a file event must not supply them.
    aliases = {
        "file_name": filename,
        "file_path": filepath,
        "extension": filetype,
        "sha256": file_hash,
        "hostname": hostname,
        "event_type": event_type,
        "filename": filename,
        "filepath": filepath,
        "filetype": filetype,
        "FileName": filename,
        "FilePath": filepath,
        "FileHash": file_hash,
        "HostName": hostname,
        "EventType": event_type,
    }
    if filepath or filename:
        aliases["TargetFilename"] = filepath or filename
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


_COMPARISONS = {
    "lt": lambda actual, expected: actual < expected,
    "lte": lambda actual, expected: actual <= expected,
    "gt": lambda actual, expected: actual > expected,
    "gte": lambda actual, expected: actual >= expected,
}
_MATCH_MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "exists", *_COMPARISONS}
_SUPPORTED_MODIFIERS = _MATCH_MODIFIERS | {"all", "cased", "windash", "i"}
_DASHES = "-/–—―"


def _wildcard_regex(value: str) -> str:
    """Translate a Sigma string to a regex: * and ? are wildcards, backslash escapes them."""
    output = []
    index = 0
    while index < len(value):
        character = value[index]
        if character == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            output.append(re.escape(value[index + 1]))
            index += 2
            continue
        output.append({"*": ".*", "?": "."}.get(character, re.escape(character)))
        index += 1
    return "".join(output)


def _match_single(actual, expected, modifiers: list[str]) -> bool:
    if isinstance(actual, (list, tuple, set)):
        return any(_match_single(item, expected, modifiers) for item in actual)
    if "exists" in modifiers:
        return (actual is not None) == bool(expected)
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False

    for name, comparison in _COMPARISONS.items():
        if name in modifiers:
            try:
                return comparison(float(actual), float(expected))
            except (TypeError, ValueError):
                return False
    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False

    actual_text, expected_text = str(actual), str(expected)
    if "re" in modifiers:
        try:
            return re.search(expected_text, actual_text, re.IGNORECASE if "i" in modifiers else 0) is not None
        except re.error:
            return False

    candidates = [expected_text]
    if "windash" in modifiers and "-" in expected_text:
        candidates = [expected_text.replace("-", dash, 1) for dash in _DASHES]
    flags = re.DOTALL if "cased" in modifiers else re.DOTALL | re.IGNORECASE
    for candidate in candidates:
        pattern = _wildcard_regex(candidate)
        if "contains" in modifiers:
            matched = re.search(pattern, actual_text, flags)
        elif "startswith" in modifiers:
            matched = re.match(pattern, actual_text, flags)
        elif "endswith" in modifiers:
            matched = re.search(rf"(?:{pattern})\Z", actual_text, flags)
        else:
            matched = re.fullmatch(pattern, actual_text, flags)
        if matched:
            return True
    return False


def _match_field(actual, expected, modifiers: list[str]) -> tuple[bool, object]:
    values = expected if isinstance(expected, list) else [expected]
    if "all" in modifiers:
        return bool(values) and all(_match_single(actual, value, modifiers) for value in values), expected
    for value in values:
        if _match_single(actual, value, modifiers):
            return True, value
    return False, None


def _split_field(field_expression: object) -> tuple[str, list[str]]:
    field, *modifiers = str(field_expression).split("|")
    return field, [modifier.casefold() for modifier in modifiers]


def _evaluate_keywords(keywords: list, telemetry: dict, require_all: bool = False) -> tuple[bool, list[dict]]:
    texts = [value for value in telemetry.values() if isinstance(value, str)]
    matched = [word for word in keywords if any(_match_single(text, word, ["contains"]) for text in texts)]
    success = bool(keywords) and (len(matched) == len(keywords) if require_all else bool(matched))
    if not success:
        return False, []
    return True, [
        {"field": "keyword", "modifier": "contains", "expected": word, "actual_value": word}
        for word in matched
    ]


def _evaluate_selector(selector, telemetry: dict) -> tuple[bool, list[dict]]:
    if isinstance(selector, str):
        return _evaluate_keywords([selector], telemetry)
    if isinstance(selector, list):
        keywords = [item for item in selector if not isinstance(item, dict)]
        for item in selector:
            if isinstance(item, dict):
                matched, evidence = _evaluate_selector(item, telemetry)
                if matched:
                    return True, evidence
        return _evaluate_keywords(keywords, telemetry) if keywords else (False, [])
    if not isinstance(selector, dict):
        return False, []

    evidence = []
    for field_expression, expected in selector.items():
        field, modifiers = _split_field(field_expression)
        if not field:
            words = expected if isinstance(expected, list) else [expected]
            matched, keyword_evidence = _evaluate_keywords(words, telemetry, "all" in modifiers)
            if not matched:
                return False, []
            evidence.extend(keyword_evidence)
            continue
        actual = _lookup_field(field, telemetry)
        matched, matched_expected = _match_field(actual, expected, modifiers)
        if not matched:
            return False, []
        evidence.append(
            {
                "field": field,
                "modifier": "|".join(modifiers) or "equals",
                "expected": matched_expected,
                "actual_value": actual,
            }
        )
    return True, evidence


_CONDITION_TOKEN = re.compile(
    r"\s*(\(|\)|(?:\d+|all|any)\s+of\s+[A-Za-z0-9_*?]+|and\b|or\b|not\b|[A-Za-z_][A-Za-z0-9_]*)",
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
        quantifier = re.fullmatch(r"(\d+|all|any)\s+of\s+(.+)", token, re.IGNORECASE)
        if quantifier:
            pattern = quantifier.group(2)
            if pattern.casefold() == "them":
                names = sorted(name for name in selector_results if not name.startswith("_"))
            else:
                names = sorted(name for name in selector_results if fnmatch.fnmatchcase(name, pattern))
            if not names:
                raise ValueError(f"Sigma condition references no selection matching {pattern!r}")
            amount = quantifier.group(1).casefold()
            threshold = len(names) if amount == "all" else 1 if amount == "any" else int(amount)
            if threshold < 1:
                raise ValueError("Sigma condition match count must be positive")
            matched_names = [name for name in names if selector_results[name][0]]
            success = len(matched_names) >= threshold
            return success, [e for name in matched_names for e in selector_results[name][1]] if success else []
        if token.casefold() in {"and", "or", "not", ")"}:
            raise ValueError(f"Unexpected token {token!r} in Sigma condition")
        if token not in selector_results:
            raise ValueError(f"Sigma condition references unknown selection {token!r}")
        return selector_results[token]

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
            if not result[0]:
                result = right
        return result

    result = parse_or()
    if position != len(tokens):
        raise ValueError(f"Unexpected token {tokens[position]!r} in Sigma condition")
    return result


def _evaluate_detection(detection: dict, telemetry: dict) -> tuple[bool, list[dict]]:
    """Evaluate a Sigma detection block. Raises ValueError when it uses unsupported syntax."""
    conditions = detection.get("condition")
    if not conditions:
        raise ValueError("Sigma rule has no condition")
    selector_results = {
        str(name): _evaluate_selector(selector, telemetry)
        for name, selector in detection.items()
        if name not in {"condition", "timeframe"}
    }
    for condition in conditions if isinstance(conditions, list) else [conditions]:
        matched, evidence = _evaluate_condition(str(condition), selector_results)
        if matched:
            return True, evidence
    return False, []


def _selector_modifiers(selector):
    if isinstance(selector, dict):
        for field_expression in selector:
            yield from _split_field(field_expression)[1]
    elif isinstance(selector, list):
        for item in selector:
            yield from _selector_modifiers(item)


def _unsupported_reason(detection: dict) -> str | None:
    """Explain why a rule cannot be evaluated, so it is reported instead of silently never firing."""
    if "timeframe" in detection:
        return "Time-window correlation (timeframe) is not supported"
    for name, selector in detection.items():
        if name == "condition":
            continue
        unknown = sorted(set(_selector_modifiers(selector)) - _SUPPORTED_MODIFIERS)
        if unknown:
            return f"Unsupported Sigma modifier: {', '.join(unknown)}"
    try:
        _evaluate_detection(detection, {})
    except ValueError as exc:
        return str(exc)
    return None


def evaluate_sigma(telemetry: dict, rules: list[dict] | None = None) -> list[dict]:
    normalized = _normalized_telemetry(telemetry)
    matches = []
    for rule in rules if rules is not None else _SIGMA_RULES:
        if rule.get("unsupported_reason"):
            continue
        definition = rule.get("definition", {})
        if not _logsource_applies(definition, telemetry):
            continue
        try:
            matched, evidence = _evaluate_detection(definition.get("detection", {}), normalized)
        except ValueError as exc:
            logger.warning("Sigma rule %s could not be evaluated: %s", rule.get("title"), exc)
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
        for rule in custom_rules:
            if rule["unsupported_reason"]:
                raise ValueError(f"Sigma rule cannot be evaluated: {rule['unsupported_reason']}")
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
                    "name": TECHNIQUE_NAMES.get(technique_id, ""),
                    "tactic": tactic,
                    "description": f"Extracted from matched rule: {match.get('title') or match.get('rule_name') or 'Unknown'}",
                    "sandboxes": [],
                },
            )
    merged["techniques"] = sorted(techniques.values(), key=lambda item: item.get("id", ""))
    return merged
