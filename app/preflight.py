import csv
import hashlib
import io
import re
import uuid
from collections import Counter
from datetime import date, datetime

MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 10000
MAX_COLUMNS = 1000
MAX_CELLS = 500000
MAX_CELL_CHARS = 256
MAX_ISSUES = 50
MAX_EXAMPLES_PER_CODE = 3
ISSUE_PRIORITY = {"error": 0, "warning": 1, "info": 2}
ALLOWED_DELIMITERS = {",", ";", "\t", "|"}
BOM = b"\xef\xbb\xbf"
PII_NAME = re.compile(r"(?:^|_)(?:email|e_mail|phone|mobile|ssn|pan|aadhaar|passport|card|cvv)(?:_|$)", re.I)
EMAIL = re.compile(r"[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+", re.ASCII)
INTEGER = re.compile(r"[+-]?\d+", re.ASCII)
NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", re.ASCII)
PURE_NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?%?", re.ASCII)
DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
DATETIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?", re.ASCII)
CAMEL_1 = re.compile(r"([A-Z]+)([A-Z][a-z])")
CAMEL_2 = re.compile(r"([a-z0-9])([A-Z])")
NON_ALNUM = re.compile(r"[^a-z0-9]+")


class IssueBag:
    def __init__(self):
        self.items = []
        self.counts = Counter()
        self.counts_by_code = Counter()
        self.examples_by_code = {}
        self.worst_index = 0

    def add(self, code, severity, message, **details):
        self.counts[severity] += 1
        self.counts_by_code[code] += 1
        indices = self.examples_by_code.setdefault(code, [])
        if len(indices) >= MAX_EXAMPLES_PER_CODE:
            return

        item = {"code": code, "severity": severity, "message": message, "details": details}
        priority = ISSUE_PRIORITY.get(severity, 3)

        if len(self.items) < MAX_ISSUES:
            index = len(self.items)
            self.items.append(item)
            indices.append(index)
            if index == 0 or priority > ISSUE_PRIORITY.get(self.items[self.worst_index]["severity"], 3):
                self.worst_index = index
            return

        worst_priority = ISSUE_PRIORITY.get(self.items[self.worst_index]["severity"], 3)
        if priority < worst_priority:
            index = self.worst_index
            old_code = self.items[index]["code"]
            self.examples_by_code[old_code].remove(index)
            if not self.examples_by_code[old_code]:
                self.examples_by_code.pop(old_code)
            self.items[index] = item
            self.examples_by_code.setdefault(code, []).append(index)
            self.worst_index = max(
                range(len(self.items)),
                key=lambda position: ISSUE_PRIORITY.get(self.items[position]["severity"], 3),
            )


def preview(value):
    value = str(value)
    return value[:60] + "..." if len(value) > 60 else value


def as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "y"}:
        return True
    if text in {"false", "0", "no", "n"}:
        return False
    raise ValueError("expected a boolean value")


def has_formula_risk(value):
    text = str(value).lstrip("\t\r\n ")
    if not text:
        return False
    if text[0] in "=+@":
        return True
    if text[0] == "-" and not PURE_NUMBER.fullmatch(text):
        return True
    return False


def normalise_header(value):
    text = str(value).strip()
    text = CAMEL_1.sub(r"\1_\2", text)
    text = CAMEL_2.sub(r"\1_\2", text)
    return NON_ALNUM.sub("_", text.lower()).strip("_")


def is_integer(value):
    return bool(INTEGER.fullmatch(value.strip()))


def is_number(value):
    return bool(NUMBER.fullmatch(value.strip()))


def is_boolean(value):
    return value.strip().lower() in {"true", "false", "1", "0", "yes", "no", "y", "n"}


def is_date(value):
    text = value.strip()
    if not DATE.fullmatch(text):
        return False
    try:
        date.fromisoformat(text)
        return True
    except ValueError:
        return False


def is_datetime(value):
    text = value.strip()
    if not DATETIME.fullmatch(text):
        return False
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def is_email(value):
    return bool(EMAIL.fullmatch(value.strip()))


def is_uuid(value):
    try:
        uuid.UUID(value.strip())
        return True
    except (TypeError, ValueError, AttributeError):
        return False


TYPE_VALIDATORS = {
    "integer": is_integer,
    "int": is_integer,
    "number": is_number,
    "float": is_number,
    "decimal": is_number,
    "boolean": is_boolean,
    "bool": is_boolean,
    "date": is_date,
    "datetime": is_datetime,
    "timestamp": is_datetime,
    "email": is_email,
    "uuid": is_uuid,
}


def name_list(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"schema.{field} must be an array of strings")
    return value


def normalise_schema(schema):
    if schema is None:
        return {"columns": {}, "strict": False}
    if not isinstance(schema, dict):
        raise ValueError("schema must be an object")

    columns = schema["columns"] if "columns" in schema else {key: value for key, value in schema.items() if key not in {"required", "unique", "strict"}}
    if not isinstance(columns, dict):
        raise ValueError("schema.columns must be an object")
    columns = dict(columns)
    required_list = name_list(schema.get("required"), "required")
    unique_list = name_list(schema.get("unique"), "unique")
    required = set(normalise_header(item) for item in required_list)
    unique = set(normalise_header(item) for item in unique_list)
    strict = as_bool(schema.get("strict"), False)
    known = set(normalise_header(name) for name in columns)
    for name in required_list + unique_list:
        key = normalise_header(name)
        if not key:
            raise ValueError("schema column names must contain letters or digits")
        if key not in known:
            columns[name] = {"required": key in required, "unique": key in unique}
            known.add(key)

    result = {}
    for name, spec in columns.items():
        name = str(name)
        key = normalise_header(name)
        if not key:
            raise ValueError("schema column names must contain letters or digits")
        if key in result:
            raise ValueError(f"duplicate normalized schema column: {key}")
        if isinstance(spec, dict):
            result[key] = {
                "name": name,
                "type": spec.get("type"),
                "required": as_bool(spec.get("required"), key in required),
                "unique": as_bool(spec.get("unique"), key in unique),
            }
        else:
            result[key] = {
                "name": name,
                "type": spec,
                "required": key in required,
                "unique": key in unique,
            }

    for key, spec in result.items():
        type_name = spec.get("type")
        if type_name is not None and str(type_name).lower() not in TYPE_VALIDATORS:
            raise ValueError(f"unsupported schema type: {type_name}")

    return {"columns": result, "strict": strict}


def decode_csv(data, bag):
    if not isinstance(data, bytes) or not data:
        raise ValueError("csv payload is empty")
    if len(data) > MAX_BYTES:
        raise ValueError(f"csv payload exceeds {MAX_BYTES} bytes")

    bom = data.startswith(BOM)
    if bom:
        try:
            text = data.decode("utf-8-sig")
            encoding = "utf-8-sig"
        except UnicodeDecodeError:
            text = data[3:].decode("cp1252", errors="replace")
            encoding = "cp1252"
            bag.add("non_utf8_bytes", "warning", "Payload was decoded as cp1252 because it is not valid UTF-8")
    else:
        try:
            text = data.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
            encoding = "cp1252"
            bag.add("non_utf8_bytes", "warning", "Payload was decoded as cp1252 because it is not valid UTF-8")

    if not text.strip():
        raise ValueError("csv payload is empty")
    return text, encoding, bom


def detect_delimiter(sample, requested):
    if requested not in (None, ""):
        if not isinstance(requested, str) or requested not in ALLOWED_DELIMITERS:
            raise ValueError("delimiter must be one of comma, semicolon, tab, or pipe")
        return requested

    try:
        return csv.Sniffer().sniff(sample, delimiters=",\t;|").delimiter
    except csv.Error:
        first_line = sample.splitlines()[0] if sample.splitlines() else ""
        counts = {candidate: first_line.count(candidate) for candidate in [",", "\t", ";", "|"]}
        best = max(counts, key=counts.get)
        return best if counts[best] else ","


def analyse_csv(data, *, delimiter=None, has_header=True, max_rows=MAX_ROWS, schema=None):
    if not isinstance(max_rows, int) or max_rows < 1 or max_rows > MAX_ROWS:
        raise ValueError(f"max_rows must be between 1 and {MAX_ROWS}")

    csv.field_size_limit(MAX_BYTES)
    bag = IssueBag()
    text, encoding, bom = decode_csv(data, bag)
    schema = normalise_schema(schema)
    schema_by_norm = schema["columns"]
    delimiter = detect_delimiter(text[:2048], delimiter)
    has_required = any(spec["required"] for spec in schema_by_norm.values())

    records = []
    truncated = False
    cell_count = 0
    read_limit = max_rows + (1 if has_header else 0)
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
        for row in reader:
            cell_count += len(row)
            if cell_count > MAX_CELLS:
                raise ValueError(f"csv exceeds {MAX_CELLS} cells")
            if len(row) > MAX_COLUMNS:
                raise ValueError(f"csv row exceeds {MAX_COLUMNS} columns")
            if len(records) >= read_limit:
                truncated = True
                bag.add("row_limit_exceeded", "warning", f"Only the first {max_rows} data rows were checked", limit=max_rows)
                break
            records.append((reader.line_num, row))
    except csv.Error as exc:
        raise ValueError(f"invalid csv: {exc}")

    if not records:
        bag.add("empty_csv", "error", "No CSV rows found")
        return finalise(bag, [], 0, 0, len(data), encoding, bom, delimiter, has_header, False, data)

    header = records[0][1] if has_header else [f"column_{index + 1}" for index in range(len(records[0][1]))]
    data_records = records[1:] if has_header else records
    column_count = len(header)
    header_keys = [normalise_header(name) for name in header]
    seen_headers = set()

    for index, (name, key) in enumerate(zip(header, header_keys), start=1):
        stripped = str(name).strip()
        if not stripped:
            bag.add("empty_header", "error", "Header cell is empty", column=index)
        if str(name) != stripped:
            bag.add("header_whitespace", "warning", "Header has leading or trailing whitespace", column=index, header=preview(name))
        if not key:
            bag.add("invalid_header", "error", "Header has no letters or digits", column=index, header=preview(name))
        if stripped and has_formula_risk(str(name)):
            bag.add("formula_injection_risk", "warning", "Header may be interpreted as a spreadsheet formula", column=index, header=preview(name))
        if key and key in seen_headers:
            bag.add("duplicate_header", "error", "Duplicate header name", column=index, header=preview(name))
        seen_headers.add(key)
        if PII_NAME.search(key):
            bag.add("pii_like_column", "info", "Column name may contain personal data", column=index, header=preview(name))
        if schema["strict"] and key not in schema_by_norm:
            bag.add("unexpected_column", "error", "Column is not in schema", column=index, header=preview(name))

    for key, spec in schema_by_norm.items():
        if spec["required"] and key not in seen_headers:
            bag.add("missing_required_column", "error", "Required schema column is missing", column=preview(spec["name"]))

    if not data_records:
        bag.add("no_data_rows", "warning", "CSV contains a header but no data rows")

    seen_unique = {}
    unsupported_reported = set()

    for line_number, row in data_records:
        if not row or all(str(cell).strip() == "" for cell in row):
            bag.add("blank_row", "error" if has_required else "warning", "Row is blank", line=line_number)
            continue

        if len(row) != column_count:
            bag.add("ragged_row", "error", "Row column count does not match header", line=line_number, expected=column_count, actual=len(row))

        for column_index in range(column_count):
            name = header[column_index]
            key = header_keys[column_index]
            value = str(row[column_index]) if column_index < len(row) else ""
            stripped = value.strip()

            if len(value) > MAX_CELL_CHARS:
                bag.add("oversized_cell", "warning", "Cell was not fully checked because it is too long", line=line_number, column=column_index + 1, header=preview(name), length=len(value))
                continue

            if stripped and has_formula_risk(value):
                bag.add("formula_injection_risk", "warning", "Cell may be interpreted as a spreadsheet formula", line=line_number, column=column_index + 1, header=preview(name), value=preview(value))

            spec = schema_by_norm.get(key)
            if spec is None:
                continue

            if not stripped:
                if spec["required"]:
                    bag.add("missing_required_value", "error", "Required value is empty", line=line_number, column=column_index + 1, header=preview(name))
                continue

            type_name = spec.get("type")
            if type_name:
                validator = TYPE_VALIDATORS.get(str(type_name).lower())
                if validator is None:
                    if key not in unsupported_reported:
                        bag.add("unsupported_schema_type", "info", "Schema type is not checked", header=preview(name), type=str(type_name))
                        unsupported_reported.add(key)
                elif not validator(value):
                    bag.add("invalid_type", "error", "Value does not match schema type", line=line_number, column=column_index + 1, header=preview(name), expected=str(type_name), value=preview(value))

            if spec["unique"]:
                bucket = seen_unique.setdefault(column_index, {})
                if stripped in bucket:
                    bag.add("duplicate_value", "error", "Value is duplicated in a unique column", line=line_number, column=column_index + 1, header=preview(name), first_line=bucket[stripped], value=preview(value))
                else:
                    bucket[stripped] = line_number

    columns = [
        {"name": str(name), "normalized": header_keys[index], "pii_like": bool(PII_NAME.search(header_keys[index]))}
        for index, name in enumerate(header)
    ]
    return finalise(bag, columns, len(data_records), column_count, len(data), encoding, bom, delimiter, has_header, truncated, data)


def finalise(bag, columns, row_count, column_count, size_bytes, encoding, bom, delimiter, has_header, truncated, data):
    counts = bag.counts
    verdict = "fail" if counts["error"] else "warn" if counts["warning"] else "pass"
    score = max(0, 100 - counts["error"] * 10 - counts["warning"] * 2 - min(counts["info"], 10))
    visible = sorted(
        bag.items,
        key=lambda item: (ISSUE_PRIORITY.get(item["severity"], 3), item["details"].get("line", 0), item["code"]),
    )
    return {
        "ok": verdict != "fail",
        "verdict": verdict,
        "score": score,
        "summary": {
            "errors": counts["error"],
            "warnings": counts["warning"],
            "info": counts["info"],
            "rows": row_count,
            "columns": column_count,
            "size_bytes": size_bytes,
            "truncated": truncated,
        },
        "detected": {
            "encoding": encoding,
            "bom": bom,
            "delimiter": delimiter,
            "has_header": has_header,
        },
        "columns": columns,
        "issue_count": sum(counts.values()),
        "counts_by_code": dict(bag.counts_by_code),
        "issues": visible,
        "fingerprint": hashlib.sha256(data).hexdigest(),
    }


def schema_map(value):
    if isinstance(value, list):
        return {str(item): None for item in value}
    if isinstance(value, dict):
        if "columns" in value:
            source = value["columns"]
            if isinstance(source, dict):
                pairs = source.items()
            elif isinstance(source, list):
                pairs = ((item, None) for item in source)
            else:
                raise ValueError("schema.columns must be an object or array")
        else:
            pairs = ((key, item) for key, item in value.items() if key not in {"required", "unique", "strict"})
        result = {}
        for name, spec in pairs:
            result[str(name)] = spec.get("type") if isinstance(spec, dict) else spec
        return result
    raise ValueError("schema input must be an array or object")


def normalised_names(values):
    result = {}
    for name in values:
        key = normalise_header(name)
        if not key:
            raise ValueError("column names must contain letters or digits")
        if key in result:
            raise ValueError(f"duplicate normalized column name: {key}")
        result[key] = name
    return result


def compare_schemas(source, target):
    source_map = schema_map(source)
    target_map = schema_map(target)
    source_norm = normalised_names(source_map)
    target_norm = normalised_names(target_map)

    missing_in_target = [name for name in source_map if normalise_header(name) not in target_norm]
    extra_in_target = [name for name in target_map if normalise_header(name) not in source_norm]
    renamed = []
    type_conflicts = []

    for key in source_norm:
        if key not in target_norm:
            continue
        source_name = source_norm[key]
        target_name = target_norm[key]
        if source_name != target_name:
            renamed.append({"source": source_name, "target": target_name, "normalized": key})
        source_type = source_map.get(source_name)
        target_type = target_map.get(target_name)
        if source_type and target_type and str(source_type).lower() != str(target_type).lower():
            type_conflicts.append({"column": target_name, "source_type": str(source_type), "target_type": str(target_type)})

    return {
        "summary": {
            "source_columns": len(source_map),
            "target_columns": len(target_map),
            "missing_in_target": len(missing_in_target),
            "extra_in_target": len(extra_in_target),
            "renamed": len(renamed),
            "type_conflicts": len(type_conflicts),
        },
        "missing_in_target": missing_in_target,
        "extra_in_target": extra_in_target,
        "renamed": renamed,
        "type_conflicts": type_conflicts,
    }
