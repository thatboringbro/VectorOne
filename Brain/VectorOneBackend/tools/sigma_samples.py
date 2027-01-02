"""Build an event that a Sigma rule should match, from the rule's own text.

This proves that a rule can fire on what the Agent reports. It does not prove that the rule
catches real attacks; the recorded attacks in tests/test_sigmahq_regression.py do that.

Samples are built in memory and never saved: many look like malware to an antivirus.
"""

import itertools
import random

import ruleEngine

try:
    from re import _constants as regex_codes, _parser as regex_parser
except ImportError:  # Python 3.10
    import sre_constants as regex_codes
    import sre_parse as regex_parser

ATTEMPTS = 400
# The Agent reports only files placed directly in these folders.
WATCHED_FOLDERS = {
    "windows": [
        "C:\\Users\\student\\Downloads\\",
        "C:\\Users\\student\\Documents\\",
        "C:\\Users\\student\\AppData\\Local\\Temp\\",
        "C:\\Windows\\Temp\\",
        "C:\\Users\\student\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
        "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
    ],
    "linux": ["/tmp/", "/home/student/Downloads/", "/home/student/Documents/", "/etc/init.d/"],
}
PROGRAM_FOLDERS = {
    "windows": ["C:\\Windows\\System32", "C:\\Users\\student\\Downloads", "C:\\Tools", "C:"],
    "linux": ["/usr/bin", "/tmp", ""],
}
TELEMETRY_KEYS = {
    "Image": "image_path",
    "CommandLine": "command_line",
    "ParentImage": "parent_image",
    "ParentCommandLine": "parent_command_line",
    "User": "username",
    "OriginalFileName": "original_file_name",
    "Description": "file_description",
    "Product": "file_product",
    "Company": "file_company",
    "TargetFilename": "filepath",
}


def _from_regex(pattern, rng: random.Random) -> str:
    output = []
    for code, value in pattern:
        if code is regex_codes.LITERAL:
            output.append(chr(value))
        elif code is regex_codes.NOT_LITERAL:
            output.append("a" if value != ord("a") else "b")
        elif code is regex_codes.ANY:
            output.append("a")
        elif code is regex_codes.IN:
            output.append(_from_class(value, rng))
        elif code is regex_codes.BRANCH:
            output.append(_from_regex(rng.choice(value[1]), rng))
        elif code is regex_codes.SUBPATTERN:
            output.append(_from_regex(value[-1], rng))
        elif code in (regex_codes.MAX_REPEAT, regex_codes.MIN_REPEAT):
            low, high, item = value
            output.extend(_from_regex(item, rng) for _ in range(min(max(low, 1), high)))
    return "".join(output)


def _from_class(items, rng: random.Random) -> str:
    categories = {
        regex_codes.CATEGORY_DIGIT: "7",
        regex_codes.CATEGORY_SPACE: " ",
        regex_codes.CATEGORY_WORD: "a",
        regex_codes.CATEGORY_NOT_DIGIT: "a",
        regex_codes.CATEGORY_NOT_SPACE: "a",
        regex_codes.CATEGORY_NOT_WORD: " ",
    }
    if items[0][0] is regex_codes.NEGATE:
        excluded = {value for code, value in items if code is regex_codes.LITERAL}
        return next(character for character in "a7 .-_" if ord(character) not in excluded)
    code, value = rng.choice(items)
    if code is regex_codes.LITERAL:
        return chr(value)
    if code is regex_codes.RANGE:
        return chr(rng.randint(*value))
    return categories.get(value, "a")


def _plain(value: str) -> str:
    """Fill in the wildcards of a Sigma string."""
    output = []
    index = 0
    while index < len(value):
        if value[index] == "\\" and value[index + 1:index + 2] in ("*", "?", "\\"):
            index += 1
            output.append(value[index])
        else:
            output.append({"*": "", "?": "a"}.get(value[index], value[index]))
        index += 1
    return "".join(output)


def _required_selections(node: tuple) -> list[tuple[str, ...]]:
    """List the combinations of selections that satisfy a parsed condition."""
    kind = node[0]
    if kind == "name":
        return [(node[1],)]
    if kind == "not":
        return [()]
    if kind == "count":
        return list(itertools.islice(itertools.combinations(node[2], node[1]), 50))
    options = [_required_selections(operand) for operand in node[1]]
    if kind == "or":
        return list(itertools.chain.from_iterable(options))
    combined = itertools.islice(itertools.product(*options), 200)
    return [tuple(dict.fromkeys(itertools.chain.from_iterable(parts))) for parts in combined]


def _build_value(field: str, pieces: list[tuple[tuple[str, ...], str]], product: str, rng: random.Random) -> str:
    start, middle, end = "", [], ""
    for modifiers, value in pieces:
        if "re" in modifiers:
            middle.append(_from_regex(regex_parser.parse(value), rng))
        elif "contains" in modifiers:
            middle.append(_plain(value))
        elif "startswith" in modifiers:
            start = max(start, _plain(value), key=len)
        elif "endswith" in modifiers:
            end = max(end, _plain(value), key=len)
        else:
            return _plain(value)
    rng.shuffle(middle)
    if field == "TargetFilename":
        folder = rng.choice(WATCHED_FOLDERS[product])
        text = "".join([start, *middle, end])
        # Parts that the folder already supplies must not be repeated in the file name.
        name = text if start else "".join(part for part in [*middle, end] if part.lower() not in folder.lower())
        separator = "\\" if product == "windows" else "/"
        return name if start else folder + (name.lstrip(separator) or "sample")
    if field in {"Image", "ParentImage"}:
        if not end and not any(part.lower().endswith(".exe") for part in middle):
            end = "\\sample.exe" if product == "windows" else "/sample"
        return "".join([start or rng.choice(PROGRAM_FOLDERS[product]), *middle, end])
    return " ".join(part for part in [start, *middle, end] if part)


def _candidate(definition: dict, category: str, product: str, rng: random.Random) -> dict:
    selections = ruleEngine._selections(definition["detection"])
    condition = rng.choice(ruleEngine._conditions(definition["detection"]))
    tree = ruleEngine._parse_condition(condition, tuple(selections))
    pieces: dict[str, list] = {}
    for name in rng.choice(_required_selections(tree)):
        selector = selections[name]
        while isinstance(selector, list):
            selector = rng.choice(selector)
        if not isinstance(selector, dict):
            pieces.setdefault("CommandLine", []).append((("contains",), str(selector)))
            continue
        for expression, expected in selector.items():
            field, modifiers = ruleEngine._split_field(expression)
            values = expected if isinstance(expected, list) else [expected]
            for value in values if "all" in modifiers else [rng.choice(values)]:
                if value is not None and "exists" not in modifiers:
                    pieces.setdefault(field or "CommandLine", []).append((modifiers, str(value)))

    values = {field: _build_value(field, parts, product, rng) for field, parts in pieces.items()}
    if category == "file_event":
        path = values.get("TargetFilename", "")
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        return {"filename": name, "filepath": path}
    values.setdefault("Image", PROGRAM_FOLDERS[product][0] + ("\\sample.exe" if product == "windows" else "/sample"))
    values.setdefault("CommandLine", "sample")
    return {TELEMETRY_KEYS[field]: value for field, value in values.items() if field in TELEMETRY_KEYS}


def _is_reportable(event: dict, category: str, product: str) -> bool:
    if category != "file_event":
        return True
    path, name = event["filepath"], event["filename"]
    return bool(name) and path[: -len(name)].lower() in {folder.lower() for folder in WATCHED_FOLDERS[product]}


def sample_for(rule: dict) -> dict | None:
    """Return Agent telemetry that the rule matches, or None when no such event was found."""
    definition = rule["definition"]
    logsource = definition.get("logsource") or {}
    category = logsource.get("category") or "process_creation"
    products = [logsource["product"]] if logsource.get("product") in WATCHED_FOLDERS else list(WATCHED_FOLDERS)
    rng = random.Random(rule["rule_id"] or rule["title"])
    for attempt in range(ATTEMPTS):
        product = products[attempt % len(products)]
        event = _candidate(definition, category, product, rng)
        event |= {"event_category": category, "os_product": product}
        if _is_reportable(event, category, product) and ruleEngine.evaluate_sigma(event, [rule]):
            return event
    return None
