#!/usr/bin/env python3
"""Cross-check one derived number in a report against a JSON/CSV source.

This is the compact, standard-library-only example used by the
``artifact-verification`` skill.  It keeps the central fail-closed ideas from
the research verifier:

* parse decimal numerals with :class:`decimal.Decimal` (never binary float);
* reject ambiguous, empty, exponent or thousands-separated tokens;
* extract every source value exactly once and the report claim exactly once;
* compare byte-level SHA-256 digests before parsing when they are supplied;
* never treat a report as its own source.

The example deliberately reads UTF-8 text reports only.  DOCX/HTML extraction
and metadata manifests are described in ``references/numerical-claim-checks.md``
so the core comparison stays small and auditable.

Example::

    python3 verify_numeric_claim.py data.json report.txt \
        --pointer /items --operation max \
        --pattern 'maximum is (?P<value>[0-9]+(?:[.,][0-9]+)?)' \
        --source-sha256 "$(sha256sum data.json | cut -d' ' -f1)" \
        --report-sha256 "$(sha256sum report.txt | cut -d' ' -f1)"
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
import hashlib
import io
import json
from pathlib import Path
import re

_DECIMAL_TOKEN = re.compile(r"[+-]?(?:0|[1-9][0-9]*)(?:[.,][0-9]+)?\Z")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
_OPERATIONS = ("min", "max", "count", "sum")


@dataclass(frozen=True)
class Diagnostic:
    """Machine-readable reason a check did not pass."""

    code: str
    message: str
    line: int | None = None
    column: int | None = None
    expected: str | None = None
    actual: str | None = None
    context: dict = field(default_factory=dict)

    def as_dict(self):
        result = {"code": self.code, "message": self.message}
        for name in ("line", "column", "expected", "actual"):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        result.update(self.context)
        return result


class CheckError(Exception):
    """A failed check carrying a diagnostic."""

    def __init__(self, diagnostic):
        super().__init__(diagnostic.message)
        self.diagnostic = diagnostic


def _fail(code, message, **fields):
    context = fields.pop("context", {})
    raise CheckError(Diagnostic(code=code, message=message, context=context, **fields))


# ---------------------------------------------------------------------------
# Byte hashes and UTC provenance


def sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def _check_digest(raw, expected, role):
    """Return the actual digest, or fail if ``expected`` is malformed/mismatched."""
    actual = sha256_bytes(raw)
    if expected is None:
        return actual
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        _fail(
            "invalid-digest",
            f"{role} digest is not a SHA-256 hex string",
            actual=expected,
        )
    if actual != expected.lower():
        _fail(
            f"{role}-digest-mismatch",
            f"{role} SHA-256 does not match the pinned bytes",
            expected=expected.lower(),
            actual=actual,
        )
    return actual


def _read_bytes(path, role):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        _fail(f"{role}-missing", f"{role} file does not exist", context={"path": str(path)})
    except OSError as exc:
        _fail(f"{role}-read", f"{role} file could not be read: {exc}", context={"path": str(path)})


def _decode_text(raw, role):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        _fail(f"{role}-encoding", f"{role} is not UTF-8: {exc}")


# ---------------------------------------------------------------------------
# Restricted numerals and JSON pointers


def parse_decimal_token(token):
    """Parse a plain decimal numeral; reject ambiguity instead of guessing."""
    if not isinstance(token, str):
        _fail("invalid-decimal", "decimal token is not a string", actual=repr(token))
    candidate = token.strip()
    if not candidate or not _DECIMAL_TOKEN.fullmatch(candidate):
        _fail(
            "invalid-decimal",
            "token is not a restricted decimal numeral",
            actual=token,
        )
    try:
        return Decimal(candidate.replace(",", "."))
    except ArithmeticError:
        _fail("invalid-decimal", "token could not be represented", actual=token)


def _pointer_tokens(pointer):
    if not isinstance(pointer, str):
        _fail("invalid-pointer", "a JSON pointer must be a string")
    if pointer == "":
        return ()
    if not pointer.startswith("/"):
        _fail("invalid-pointer", "a non-root JSON pointer must start with '/'")
    tokens = []
    for raw in pointer[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            _fail("invalid-pointer", "invalid '~' escape in JSON pointer")
        tokens.append(raw.replace("~1", "/").replace("~0", "~"))
    return tuple(tokens)


def resolve_pointer(document, pointer):
    node = document
    for token in _pointer_tokens(pointer):
        if isinstance(node, dict):
            if token not in node:
                _fail("source-pointer", "JSON pointer does not resolve", actual=pointer)
            node = node[token]
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                _fail("source-pointer", "array reference is not a canonical index", actual=pointer)
            index = int(token)
            if index >= len(node):
                _fail("source-pointer", "array index is out of range", actual=pointer)
            node = node[index]
        else:
            _fail("source-pointer", "JSON pointer traverses a scalar value", actual=pointer)
    return node


# ---------------------------------------------------------------------------
# Sources: JSON pointer or CSV/TSV column


def _reject_constant(_value):
    raise ValueError("non-finite JSON number is not allowed")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _load_json(raw, role):
    text = _decode_text(raw, role)
    try:
        return json.loads(
            text,
            parse_float=parse_decimal_token,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        _fail(f"{role}-json", f"{role} is not valid JSON: {exc}")


def _load_table(raw, delimiter, role):
    text = _decode_text(raw, role)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
    try:
        header = next(reader)
    except StopIteration:
        _fail(f"{role}-table-empty", f"{role} table has no header row")
    except csv.Error as exc:
        _fail(f"{role}-table", f"{role} table is malformed: {exc}")
    header = [name.strip() for name in header]
    if not header or any(not name for name in header):
        _fail(f"{role}-table-header", f"{role} table has an empty column name")
    duplicates = sorted({name for name in header if header.count(name) > 1})
    if duplicates:
        _fail(
            f"{role}-table-header",
            f"{role} table has duplicate column names",
            actual=", ".join(duplicates),
        )
    rows = []
    try:
        for row in reader:
            if not row and len(header) > 1:
                # With several columns a blank physical line cannot be a data
                # row, so keep ignoring it. In a single-column table it is
                # indistinguishable from a missing value and falls through to
                # the ragged-row check below (fail closed).
                continue
            if len(row) != len(header):
                _fail(
                    f"{role}-table-row",
                    f"{role} row {reader.line_num} has {len(row)} fields, expected {len(header)}",
                    line=reader.line_num,
                    expected=str(len(header)),
                    actual=str(len(row)),
                )
            rows.append(row)
    except csv.Error as exc:
        _fail(f"{role}-table", f"{role} table is malformed: {exc}")
    return header, rows


def _group_index(match, group, code):
    if group is None:
        if "value" in match.re.groupindex:
            index = match.re.groupindex["value"]
        elif match.re.groups:
            index = 1
        else:
            index = 0
    elif isinstance(group, int) and not isinstance(group, bool):
        index = group
    elif isinstance(group, str):
        if group.isascii() and group.isdigit():
            index = int(group)
        elif group in match.re.groupindex:
            index = match.re.groupindex[group]
        else:
            _fail(code, f"regular expression has no group {group!r}")
    else:
        _fail(code, "group must be an integer or a group name")
    if index < 0 or index > match.re.groups:
        _fail(code, "group index is outside the regular expression")
    return index


def _single_match(pattern, text, group, code):
    matches = list(pattern.finditer(text))
    if not matches:
        _fail(code, "regular expression did not match")
    if len(matches) > 1:
        _fail(
            code,
            f"regular expression matched {len(matches)} times, expected one",
            context={"matches": len(matches)},
        )
    match = matches[0]
    value = match.group(_group_index(match, group, code))
    if value is None:
        _fail(code, "selected regular-expression group did not participate")
    return match, value


def _source_values(args):
    """Return (values, count, source_sha256) for the selected source."""
    raw = _read_bytes(args.source, "source")
    digest = _check_digest(raw, args.source_sha256, "source")
    suffix = args.source.suffix.lower()
    if args.group is not None and args.extract is None:
        _fail("source-group", "--group requires --extract")
    if suffix == ".json":
        if args.column is not None:
            _fail("source-selector", "--column is only valid for CSV/TSV sources")
        document = _load_json(raw, "source")
        if args.pointer is None:
            _fail(
                "source-pointer",
                "JSON sources require --pointer (use '' for the document root)",
            )
        node = resolve_pointer(document, args.pointer)
        if args.operation == "count" and args.extract is None:
            if isinstance(node, (list, dict)):
                return [], len(node), digest
            return [], 1, digest
        if args.extract is not None:
            if not isinstance(node, list):
                _fail("source-not-a-list", "value extraction requires a JSON array")
            pattern = _compile(args.extract, "source-pattern")
            values = []
            for index, item in enumerate(node):
                if not isinstance(item, str):
                    _fail(
                        "source-unparsed",
                        f"array item {index} is not a string",
                        actual=repr(item),
                    )
                _match, token = _single_match(
                    pattern, item, args.group, "source-unparsed"
                )
                values.append(parse_decimal_token(token))
            return values, len(values), digest
        items = node if isinstance(node, list) else [node]
        values = []
        for item in items:
            if isinstance(item, bool):
                _fail("source-unparsed", "boolean is not a decimal value")
            if isinstance(item, (int, Decimal)):
                values.append(Decimal(item))
            elif isinstance(item, str):
                values.append(parse_decimal_token(item))
            else:
                _fail(
                    "source-unparsed",
                    "selected JSON value is not a decimal string or number",
                )
        return values, len(values), digest
    if suffix in (".csv", ".tsv"):
        if args.pointer is not None:
            _fail("source-selector", "--pointer is only valid for JSON sources")
        delimiter = "," if suffix == ".csv" else "\t"
        header, rows = _load_table(raw, delimiter, "source")
        if args.column is not None and args.column not in header:
            _fail(
                "source-column",
                "CSV/TSV column does not exist",
                actual=args.column,
                context={"columns": header},
            )
        if args.operation == "count" and args.extract is None and args.column is None:
            return [], len(rows), digest
        if args.column is None:
            _fail("source-column", "CSV/TSV sources require --column")
        index = header.index(args.column)
        pattern = _compile(args.extract, "source-pattern") if args.extract else None
        values = []
        for row in rows:
            cell = row[index]
            if pattern is None:
                values.append(parse_decimal_token(cell))
            else:
                _match, token = _single_match(
                    pattern, cell, args.group, "source-unparsed"
                )
                values.append(parse_decimal_token(token))
        return values, len(values), digest
    _fail(
        "source-format",
        "source must have a .json, .csv or .tsv suffix",
        actual=str(args.source),
    )


def _compile(pattern, code):
    if not isinstance(pattern, str) or not pattern:
        _fail(code, "regular expression must be a non-empty string")
    try:
        return re.compile(pattern)
    except re.error as exc:
        _fail(code, f"invalid regular expression: {exc}")


def _compute(args):
    if args.operation not in _OPERATIONS:
        _fail("invalid-operation", f"operation must be one of {list(_OPERATIONS)}")
    values, count, digest = _source_values(args)
    if args.operation == "count":
        return Decimal(count), count, digest
    if not values:
        _fail("empty-source", "no decimal values were selected")
    if args.operation == "min":
        computed = min(values)
    elif args.operation == "max":
        computed = max(values)
    else:
        # Size precision for the common decimal scale and a carry from all
        # terms, including intermediate totals before cancellation.
        digits = max(value.adjusted() for value in values)
        scale = min(value.as_tuple().exponent for value in values)
        with localcontext() as context:
            context.prec = max(1, digits - scale + 1 + len(str(len(values))))
            computed = sum(values, Decimal(0))
    return computed, count, digest


# ---------------------------------------------------------------------------
# Report claim and comparison


def _line_column(text, offset):
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    return line, offset - last_newline


def _report_claim(args):
    raw = _read_bytes(args.report, "report")
    digest = _check_digest(raw, args.report_sha256, "report")
    text = _decode_text(raw, "report")
    pattern = _compile(args.pattern, "claim-pattern")
    matches = list(pattern.finditer(text))
    if not matches:
        _fail("claim-not-found", "claim pattern did not match the report")
    if len(matches) > 1:
        line, column = _line_column(text, matches[0].start())
        _fail(
            "ambiguous-claim",
            f"claim pattern matched {len(matches)} times, expected one",
            line=line,
            column=column,
        )
    match = matches[0]
    index = _group_index(match, args.claim_group, "claim-unparsed")
    token = match.group(index)
    if token is None:
        _fail("claim-unparsed", "selected regular-expression group did not participate")
    offset = match.start(index) if index else match.start()
    line, column = _line_column(text, offset)
    return token, parse_decimal_token(token), line, column, digest


def verify(args):
    computed, count, source_digest = _compute(args)
    token, claimed, line, column, report_digest = _report_claim(args)
    if source_digest == report_digest:
        _fail("source-is-report", "source and report have identical bytes")
    result = {
        "ok": computed == claimed,
        "operation": args.operation,
        "computed": str(computed),
        "claimed": token,
        "count": count,
        "source": str(args.source),
        "source_sha256": source_digest,
        "source_digest_checked": args.source_sha256 is not None,
        "report": str(args.report),
        "report_sha256": report_digest,
        "report_digest_checked": args.report_sha256 is not None,
        "line": line,
        "column": column,
        "diagnostics": [],
    }
    if not result["ok"]:
        result["diagnostics"].append(
            Diagnostic(
                code="claim-mismatch",
                message="report claim does not equal the computed source value",
                line=line,
                column=column,
                expected=str(computed),
                actual=token,
            ).as_dict()
        )
    return result


# ---------------------------------------------------------------------------
# CLI


def _parser():
    parser = argparse.ArgumentParser(
        description="Cross-check one derived number in a UTF-8 report against JSON/CSV data."
    )
    parser.add_argument("source", type=Path, help="authoritative .json, .csv or .tsv source")
    parser.add_argument("report", type=Path, help="UTF-8 text report containing the claim")
    parser.add_argument("--operation", choices=_OPERATIONS, default="max")
    parser.add_argument("--pointer", help="RFC 6901 pointer for a JSON source")
    parser.add_argument("--column", help="header name for a CSV/TSV source")
    parser.add_argument("--extract", help="regex used on each source item/cell")
    parser.add_argument("--group", help="regex group for source extraction")
    parser.add_argument("--pattern", required=True, help="regex that matches the report claim")
    parser.add_argument("--claim-group", help="regex group for the report claim")
    parser.add_argument("--source-sha256", help="pinned SHA-256 of the source bytes")
    parser.add_argument("--report-sha256", help="pinned SHA-256 of the report bytes")
    parser.add_argument(
        "--require-hashes",
        action="store_true",
        help="fail unless both --source-sha256 and --report-sha256 are supplied",
    )
    parser.add_argument("--json", action="store_true", help="emit a JSON result")
    return parser


def _print_human(result):
    status = "PASS" if result["ok"] else "FAIL"
    print(
        f"{status} {result['operation']} = {result['computed']} "
        f"(claimed {result['claimed']!r}, {result['count']} values)"
    )
    print(f"  source: {result['source']} sha256={result['source_sha256']}")
    print(f"  report: {result['report']} sha256={result['report_sha256']}")
    for diagnostic in result["diagnostics"]:
        location = ""
        if diagnostic.get("line") is not None:
            location = f" at line {diagnostic['line']}"
            if diagnostic.get("column") is not None:
                location += f", column {diagnostic['column']}"
        print(f"  {diagnostic['code']}: {diagnostic['message']}{location}")
        if "expected" in diagnostic or "actual" in diagnostic:
            print(
                f"    expected={diagnostic.get('expected')!r} "
                f"actual={diagnostic.get('actual')!r}"
            )


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.require_hashes and (args.source_sha256 is None or args.report_sha256 is None):
            _fail(
                "missing-digest",
                "--require-hashes needs both --source-sha256 and --report-sha256",
            )
        result = verify(args)
    except CheckError as exc:
        result = {
            "ok": False,
            "operation": args.operation,
            "computed": None,
            "claimed": None,
            "count": 0,
            "source": str(args.source),
            "source_sha256": None,
            "source_digest_checked": None,
            "report": str(args.report),
            "report_sha256": None,
            "report_digest_checked": None,
            "line": None,
            "column": None,
            "diagnostics": [exc.diagnostic.as_dict()],
        }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        _print_human(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
