"""Verify source-linked numeric claims against generated artifacts.

The module is domain agnostic.  A caller describes where a value comes from,
how to select it, and how the matching claim appears in an artifact:

    {
      "id": "example",
      "source": {
        "path": "data.json",
        "pointer": "/items",
        "scope": "/items",              # optional JSON-pointer prefix
        "sha256": "..."                 # optional source digest
      },
      "operation": "max",               # min, max, or count
      "extract": {                      # optional for max/min, or for count
        "pattern": "size\\s+(?P<value>[0-9]+(?:[.,][0-9]+)?)",
        "group": "value"
      },
      "claim": {
        "artifact": "report.docx",      # UTF-8 text or native DOCX ZIP
        "format": "auto",               # auto, text, or docx
        "pattern": "largest size is (?P<value>[0-9]+(?:[.,][0-9]+)?)",
        "group": "value",
        "manifest": "sha256.json",      # optional artifact hash manifest
        "manifest_key": "report.docx",  # optional key in that manifest
        "sha256": "..."                 # optional direct artifact digest
      }
    }

A manifest is a JSON object whose keys are artifact paths and whose values
are SHA-256 digests.  It may instead contain an ``artifacts`` object.  Digests
are over the artifact file bytes, not over normalized text.

Parsing is deliberately narrow: tokens must be plain decimal numerals with
an optional sign and one dot or comma separator.  Exponents, thousands
separators, spaces, ``NaN`` and infinities are rejected.  Every selected
source item and every claim pattern must match exactly once; an empty or
ambiguous match fails closed rather than guessing.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import zipfile
from xml.etree import ElementTree

_DECIMAL_TOKEN = re.compile(r"[+-]?(?:0|[1-9][0-9]*)(?:[.,][0-9]+)?\Z")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
_OPERATIONS = frozenset({"min", "max", "count"})
_FORMATS = frozenset({"auto", "text", "docx"})
_DOCX_MEMBER = "word/document.xml"
_ASSERTION_KEYS = frozenset({"id", "source", "operation", "extract", "claim"})
_SOURCE_KEYS = frozenset({"path", "pointer", "scope", "sha256"})
_EXTRACT_KEYS = frozenset({"pattern", "group"})
_CLAIM_KEYS = frozenset(
    {"artifact", "format", "pattern", "group", "manifest", "manifest_key", "sha256"}
)


@dataclass(frozen=True)
class Diagnostic:
    """One small, structured reason a verification did not pass."""

    code: str
    message: str
    source: str | None = None
    pointer: str | None = None
    artifact: str | None = None
    line: int | None = None
    column: int | None = None
    expected: str | None = None
    actual: str | None = None

    def as_dict(self):
        result = {"code": self.code, "message": self.message}
        for name in (
            "source",
            "pointer",
            "artifact",
            "line",
            "column",
            "expected",
            "actual",
        ):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        return result


class ClaimError(Exception):
    """A failed check with a diagnostic attached."""

    def __init__(self, diagnostic: Diagnostic):
        super().__init__(diagnostic.message)
        self.diagnostic = diagnostic


def _error(code, message, **fields):
    raise ClaimError(Diagnostic(code=code, message=message, **fields))


# ---------------------------------------------------------------------------
# JSON pointers and decimal tokens


def pointer_tokens(pointer):
    """Return decoded RFC 6901 reference tokens; ``""`` is the root."""
    if not isinstance(pointer, str):
        _error("invalid-pointer", "a JSON pointer must be a string")
    if pointer == "":
        return ()
    if not pointer.startswith("/"):
        _error("invalid-pointer", "a non-root JSON pointer must start with '/'")
    tokens = []
    for raw in pointer[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            _error("invalid-pointer", "invalid '~' escape in JSON pointer")
        tokens.append(raw.replace("~1", "/").replace("~0", "~"))
    return tuple(tokens)


def resolve_pointer(document, pointer):
    """Resolve a JSON pointer, failing closed on bad syntax or a missing path."""
    node = document
    for token in pointer_tokens(pointer):
        if isinstance(node, dict):
            if token not in node:
                _error("source-pointer", "JSON pointer does not resolve", pointer=pointer)
            node = node[token]
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                _error(
                    "source-pointer",
                    "array reference is not a canonical index",
                    pointer=pointer,
                )
            index = int(token)
            if index >= len(node):
                _error("source-pointer", "array index is out of range", pointer=pointer)
            node = node[index]
        else:
            _error(
                "source-pointer",
                "JSON pointer traverses a scalar value",
                pointer=pointer,
            )
    return node


def _pointer_within(pointer, scope):
    if scope is None:
        return True
    tokens = pointer_tokens(pointer)
    prefix = pointer_tokens(scope)
    return tokens[: len(prefix)] == prefix


def parse_decimal_token(token):
    """Parse a restricted decimal token, accepting comma as the separator."""
    if not isinstance(token, str):
        _error("invalid-decimal", "decimal token is not a string")
    candidate = token.strip()
    if not candidate or not _DECIMAL_TOKEN.fullmatch(candidate):
        _error(
            "invalid-decimal",
            "token is not a restricted decimal numeral",
            actual=token,
        )
    try:
        return Decimal(candidate.replace(",", "."))
    except Exception:  # Decimal is narrower, but keep the failure closed.
        _error("invalid-decimal", "token could not be represented", actual=token)


def _format_decimal(value):
    return str(value)


# ---------------------------------------------------------------------------
# Assertion model


@dataclass(frozen=True)
class Source:
    path: Path
    pointer: str
    scope: str | None = None
    sha256: str | None = None


@dataclass(frozen=True)
class Extraction:
    pattern: str
    group: str | int | None = None


@dataclass(frozen=True)
class Claim:
    artifact: Path
    pattern: str
    group: str | int | None = None
    format: str = "auto"
    manifest: Path | None = None
    manifest_key: str | None = None
    sha256: str | None = None


@dataclass(frozen=True)
class Assertion:
    identifier: str
    source: Source
    operation: str
    extraction: Extraction | None
    claim: Claim


@dataclass(frozen=True)
class ArtifactText:
    path: Path
    kind: str
    text: str
    sha256: str


@dataclass(frozen=True)
class VerificationResult:
    identifier: str
    ok: bool
    operation: str
    computed: str | None = None
    claimed: str | None = None
    count: int = 0
    source: str | None = None
    pointer: str | None = None
    artifact: str | None = None
    kind: str | None = None
    diagnostics: tuple[Diagnostic, ...] = ()

    def as_dict(self):
        return {
            "id": self.identifier,
            "ok": self.ok,
            "operation": self.operation,
            "computed": self.computed,
            "claimed": self.claimed,
            "count": self.count,
            "source": self.source,
            "pointer": self.pointer,
            "artifact": self.artifact,
            "kind": self.kind,
            "diagnostics": [item.as_dict() for item in self.diagnostics],
        }


# ---------------------------------------------------------------------------
# Source selection and aggregation


def _compile(pattern, code, **fields):
    if not isinstance(pattern, str) or not pattern:
        _error(code, "regular expression must be a non-empty string", **fields)
    try:
        return re.compile(pattern)
    except re.error as exc:
        _error(code, f"invalid regular expression: {exc}", **fields)


def _group_index(match, group, code, **fields):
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
        if group not in match.re.groupindex:
            _error(code, f"regular expression has no group {group!r}", **fields)
        index = match.re.groupindex[group]
    else:
        _error(code, "group must be an integer or a group name", **fields)
    if index < 0 or index > match.re.groups:
        _error(code, "group index is outside the regular expression", **fields)
    return index


def _selected_group(match, group, code, **fields):
    index = _group_index(match, group, code, **fields)
    return match.group(index)


def _single_match(pattern, text, group, code, **fields):
    matches = list(pattern.finditer(text))
    if not matches:
        _error(code, "regular expression did not match", **fields)
    if len(matches) > 1:
        _error(
            code,
            f"regular expression matched {len(matches)} times, expected one",
            **fields,
        )
    match = matches[0]
    value = _selected_group(match, group, code, **fields)
    if value is None:
        _error(code, "selected regular-expression group did not participate", **fields)
    return match, value


def _source_document(source):
    try:
        raw = source.path.read_bytes()
    except FileNotFoundError:
        _error("source-missing", "source file does not exist", source=str(source.path))
    except OSError as exc:
        _error("source-read", f"source file could not be read: {exc}", source=str(source.path))
    if source.sha256 is not None:
        _check_sha256(
            raw,
            source.sha256,
            "source-digest-mismatch",
            "source",
            source=str(source.path),
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        _error(
            "source-encoding",
            f"source is not UTF-8: {exc}",
            source=str(source.path),
        )
    try:
        return json.loads(text, parse_float=Decimal, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except ValueError as exc:
        _error(
            "source-json",
            f"source is not valid JSON: {exc}",
            source=str(source.path),
            line=getattr(exc, "lineno", None),
            column=getattr(exc, "colno", None),
        )


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("nonfinite JSON value")


def _check_sha256(raw, expected, code, label, **context):
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        _error("invalid-digest", f"{label} digest is not a SHA-256 hex string", **context)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected.lower():
        _error(
            code,
            f"{label} SHA-256 does not match",
            expected=expected.lower(),
            actual=actual,
            **context,
        )
    return actual


def _source_values(assertion):
    source = assertion.source
    document = _source_document(source)
    try:
        pointer_tokens(source.pointer)
    except ClaimError as exc:
        raise ClaimError(
            Diagnostic(
                code=exc.diagnostic.code,
                message=exc.diagnostic.message,
                source=str(source.path),
                pointer=source.pointer,
            )
        )
    if not _pointer_within(source.pointer, source.scope):
        _error(
            "source-out-of-scope",
            "source pointer is outside its declared scope",
            source=str(source.path),
            pointer=source.pointer,
            expected=source.scope,
            actual=source.pointer,
        )
    try:
        node = resolve_pointer(document, source.pointer)
    except ClaimError as exc:
        raise ClaimError(
            Diagnostic(
                code=exc.diagnostic.code,
                message=exc.diagnostic.message,
                source=str(source.path),
                pointer=source.pointer,
            )
        )
    if assertion.operation == "count" and assertion.extraction is None:
        if isinstance(node, (list, dict)):
            return [], len(node)
        return [], 1

    extraction = assertion.extraction
    if extraction is not None:
        pattern = _compile(extraction.pattern, "source-pattern", source=str(source.path), pointer=source.pointer)
        if not isinstance(node, list):
            _error(
                "source-not-a-list",
                "value extraction requires a JSON array",
                source=str(source.path),
                pointer=source.pointer,
            )
        values = []
        for index, item in enumerate(node):
            if not isinstance(item, str):
                _error(
                    "source-unparsed",
                    f"array item {index} is not a string",
                    source=str(source.path),
                    pointer=f"{source.pointer}/{index}",
                )
            try:
                _, token = _single_match(
                    pattern,
                    item,
                    extraction.group,
                    "source-unparsed",
                    source=str(source.path),
                    pointer=f"{source.pointer}/{index}",
                )
            except ClaimError as exc:
                raise ClaimError(
                    Diagnostic(
                        code=exc.diagnostic.code,
                        message=exc.diagnostic.message,
                        source=str(source.path),
                        pointer=f"{source.pointer}/{index}",
                    )
                )
            try:
                values.append(parse_decimal_token(token))
            except ClaimError as exc:
                raise ClaimError(
                    Diagnostic(
                        code=exc.diagnostic.code,
                        message=exc.diagnostic.message,
                        source=str(source.path),
                        pointer=f"{source.pointer}/{index}",
                        actual=token,
                    )
                )
        return values, len(values)

    items = node if isinstance(node, list) else [node]
    values = []
    for index, item in enumerate(items):
        pointer = f"{source.pointer}/{index}" if isinstance(node, list) else source.pointer
        if isinstance(item, bool):
            _error("source-unparsed", "boolean is not a decimal value", source=str(source.path), pointer=pointer)
        if isinstance(item, int):
            values.append(Decimal(item))
        elif isinstance(item, Decimal):
            values.append(Decimal(item))
        elif isinstance(item, str):
            try:
                values.append(parse_decimal_token(item))
            except ClaimError as exc:
                raise ClaimError(
                    Diagnostic(
                        code=exc.diagnostic.code,
                        message=exc.diagnostic.message,
                        source=str(source.path),
                        pointer=pointer,
                        actual=item,
                    )
                )
        else:
            _error(
                "source-unparsed",
                "selected JSON value is not a decimal string or number",
                source=str(source.path),
                pointer=pointer,
            )
    return values, len(values)


def _compute(assertion):
    if assertion.operation not in _OPERATIONS:
        _error(
            "invalid-operation",
            f"operation must be one of {sorted(_OPERATIONS)}",
            actual=assertion.operation,
        )
    values, count = _source_values(assertion)
    if assertion.operation == "count":
        return Decimal(count), count
    if not values:
        _error(
            "empty-source",
            "no decimal values were selected",
            source=str(assertion.source.path),
            pointer=assertion.source.pointer,
        )
    return (min(values) if assertion.operation == "min" else max(values)), count


# ---------------------------------------------------------------------------
# Artifact loading and claim matching


def _docx_text(xml):
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    root = ElementTree.fromstring(xml)
    body = root.find(ns + "body") if root.tag == ns + "document" else None
    if body is None:
        raise ValueError("word/document.xml has no Word document body")
    paragraphs = []
    stack = [(body, None)]
    while stack:
        node, paragraph = stack.pop()
        if node.tag in {ns + "del", ns + "moveFrom", ns + "drawing", ns + "pict",
                        ns + "object", ns + "txbxContent"}:
            continue
        if node.tag == ns + "p":
            paragraph = []
            paragraphs.append(paragraph)
        if paragraph is not None:
            if node.tag == ns + "t":
                paragraph.append(node.text or "")
            elif node.tag in {ns + "tab", ns + "br"}:
                paragraph.append(" ")
        stack.extend((child, paragraph) for child in reversed(node))
    return "\n".join(" ".join("".join(parts).split()) for parts in paragraphs)


def load_artifact(path, format="auto"):
    """Load UTF-8 text or extract text from a DOCX native ZIP."""
    if format not in _FORMATS:
        _error("invalid-format", f"format must be one of {sorted(_FORMATS)}")
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        _error("artifact-missing", "artifact does not exist", artifact=str(path))
    except OSError as exc:
        _error("artifact-read", f"artifact could not be read: {exc}", artifact=str(path))
    digest = hashlib.sha256(raw).hexdigest()
    kind = "docx" if format == "auto" and path.suffix.lower() == ".docx" else format
    if kind == "auto":
        kind = "text"
    if kind == "text":
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            _error(
                "artifact-encoding",
                f"artifact is not UTF-8: {exc}",
                artifact=str(path),
            )
    else:
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                try:
                    xml = archive.read(_DOCX_MEMBER)
                except KeyError:
                    _error(
                        "docx-member",
                        "DOCX package has no word/document.xml",
                        artifact=str(path),
                    )
        except zipfile.BadZipFile:
            _error("docx-zip", "artifact is not a valid DOCX ZIP package", artifact=str(path))
        try:
            text = _docx_text(xml)
        except (ElementTree.ParseError, ValueError) as exc:
            _error("docx-xml", f"invalid Word document: {exc}", artifact=str(path))
    return ArtifactText(path=path, kind=kind, text=text, sha256=digest)


def _manifest_digest(manifest_path, artifact_path, key):
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        _error("manifest-missing", "artifact hash manifest does not exist", artifact=str(manifest_path))
    except (OSError, UnicodeDecodeError) as exc:
        _error("manifest-read", f"manifest could not be read: {exc}", artifact=str(manifest_path))
    except json.JSONDecodeError as exc:
        _error(
            "manifest-json",
            f"manifest is not valid JSON: {exc.msg}",
            artifact=str(manifest_path),
            line=exc.lineno,
            column=exc.colno,
        )
    if not isinstance(data, dict):
        _error("manifest-shape", "manifest must be a JSON object", artifact=str(manifest_path))
    if isinstance(data.get("artifacts"), dict):
        entries = data["artifacts"]
    elif all(isinstance(item, str) for item in data.values()):
        entries = data
    else:
        _error(
            "manifest-shape",
            "manifest must map keys to digests or contain an 'artifacts' object",
            artifact=str(manifest_path),
        )
    if key is None:
        try:
            key = artifact_path.resolve().relative_to(manifest_path.parent.resolve()).as_posix()
        except ValueError:
            key = None
        if key not in entries:
            key = artifact_path.name
    if not isinstance(key, str) or key not in entries:
        _error(
            "manifest-entry",
            "manifest has no entry for the artifact",
            artifact=str(manifest_path),
            actual=key,
        )
    return entries[key]


def _claim_digest(claim, artifact):
    if claim.manifest is not None:
        expected = _manifest_digest(claim.manifest, artifact.path, claim.manifest_key)
        if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
            _error("invalid-digest", "manifest digest is not a SHA-256 hex string")
        if artifact.sha256 != expected.lower():
            _error(
                "artifact-digest-mismatch",
                "artifact SHA-256 does not match the manifest",
                artifact=str(artifact.path),
                expected=expected.lower(),
                actual=artifact.sha256,
            )
    if claim.sha256 is not None:
        if not isinstance(claim.sha256, str) or not _SHA256.fullmatch(claim.sha256):
            _error("invalid-digest", "artifact digest is not a SHA-256 hex string")
        if artifact.sha256 != claim.sha256.lower():
            _error(
                "artifact-digest-mismatch",
                "artifact SHA-256 does not match",
                artifact=str(artifact.path),
                expected=claim.sha256.lower(),
                actual=artifact.sha256,
            )


def _line_column(text, offset):
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    return line, offset - last_newline


def _claim_value(artifact, claim):
    pattern = _compile(claim.pattern, "claim-pattern", artifact=str(artifact.path))
    matches = list(pattern.finditer(artifact.text))
    if not matches:
        _error("claim-not-found", "claim pattern did not match the artifact", artifact=str(artifact.path))
    if len(matches) > 1:
        line, column = _line_column(artifact.text, matches[0].start())
        _error(
            "ambiguous-claim",
            f"claim pattern matched {len(matches)} times, expected one",
            artifact=str(artifact.path),
            line=line,
            column=column,
        )
    match = matches[0]
    try:
        index = _group_index(match, claim.group, "claim-unparsed", artifact=str(artifact.path))
        token = match.group(index)
        if token is None:
            _error("claim-unparsed", "selected regular-expression group did not participate", artifact=str(artifact.path))
        offset = match.start(index) if index else match.start()
        line, column = _line_column(artifact.text, offset)
        value = parse_decimal_token(token)
    except ClaimError as exc:
        line, column = _line_column(artifact.text, match.start())
        raise ClaimError(
            Diagnostic(
                code=exc.diagnostic.code,
                message=exc.diagnostic.message,
                artifact=str(artifact.path),
                line=line,
                column=column,
                actual=exc.diagnostic.actual,
            )
        )
    return token, value, line, column


# ---------------------------------------------------------------------------
# Verification


def _failure(assertion, diagnostic):
    return VerificationResult(
        identifier=assertion.identifier,
        ok=False,
        operation=assertion.operation,
        source=str(assertion.source.path),
        pointer=assertion.source.pointer,
        artifact=str(assertion.claim.artifact),
        diagnostics=(diagnostic,),
    )


def verify_assertion(assertion):
    """Compute one source-linked assertion and compare it with its artifact claim."""
    try:
        computed, count = _compute(assertion)
    except ClaimError as exc:
        return _failure(assertion, exc.diagnostic)
    artifact = None
    try:
        artifact = load_artifact(assertion.claim.artifact, assertion.claim.format)
        _claim_digest(assertion.claim, artifact)
        token, claimed, line, column = _claim_value(artifact, assertion.claim)
    except ClaimError as exc:
        return VerificationResult(
            identifier=assertion.identifier,
            ok=False,
            operation=assertion.operation,
            computed=_format_decimal(computed),
            count=count,
            source=str(assertion.source.path),
            pointer=assertion.source.pointer,
            artifact=str(assertion.claim.artifact),
            kind=None if artifact is None else artifact.kind,
            diagnostics=(exc.diagnostic,),
        )
    if computed != claimed:
        return VerificationResult(
            identifier=assertion.identifier,
            ok=False,
            operation=assertion.operation,
            computed=_format_decimal(computed),
            claimed=_format_decimal(claimed),
            count=count,
            source=str(assertion.source.path),
            pointer=assertion.source.pointer,
            artifact=str(assertion.claim.artifact),
            kind=artifact.kind,
            diagnostics=(
                Diagnostic(
                    code="claim-mismatch",
                    message="claim does not equal the computed source value",
                    source=str(assertion.source.path),
                    pointer=assertion.source.pointer,
                    artifact=str(assertion.claim.artifact),
                    line=line,
                    column=column,
                    expected=_format_decimal(computed),
                    actual=token,
                ),
            ),
        )
    return VerificationResult(
        identifier=assertion.identifier,
        ok=True,
        operation=assertion.operation,
        computed=_format_decimal(computed),
        claimed=token,
        count=count,
        source=str(assertion.source.path),
        pointer=assertion.source.pointer,
        artifact=str(assertion.claim.artifact),
        kind=artifact.kind,
    )


def verify_assertions(assertions):
    return [verify_assertion(assertion) for assertion in assertions]


# ---------------------------------------------------------------------------
# Mapping/CLI support


def _require_mapping(value, name):
    if not isinstance(value, dict):
        _error("invalid-assertion", f"{name} must be a JSON object")
    return value


def _reject_unknown(mapping, allowed, name):
    unknown = set(mapping) - allowed
    if unknown:
        _error("invalid-assertion", f"unknown {name} fields: {sorted(unknown)}")


def _path(base, value, name):
    if not isinstance(value, str) or not value:
        _error("invalid-assertion", f"{name} must be a non-empty path")
    path = Path(value)
    return path if path.is_absolute() else base / path


def assertion_from_mapping(data, base_dir=None):
    """Build an :class:`Assertion` from the JSON mapping described above."""
    base = Path.cwd() if base_dir is None else Path(base_dir)
    data = _require_mapping(data, "assertion")
    _reject_unknown(data, _ASSERTION_KEYS, "assertion")
    identifier = data.get("id")
    if not isinstance(identifier, str) or not identifier:
        _error("invalid-assertion", "id must be a non-empty string")
    operation = data.get("operation")
    if operation not in _OPERATIONS:
        _error("invalid-assertion", f"operation must be one of {sorted(_OPERATIONS)}")
    source_data = _require_mapping(data.get("source"), "source")
    _reject_unknown(source_data, _SOURCE_KEYS, "source")
    pointer = source_data.get("pointer")
    if not isinstance(pointer, str):
        _error("invalid-assertion", "source.pointer must be a JSON pointer string")
    scope = source_data.get("scope")
    if scope is not None and not isinstance(scope, str):
        _error("invalid-assertion", "source.scope must be a JSON pointer string")
    source = Source(
        path=_path(base, source_data.get("path"), "source.path"),
        pointer=pointer,
        scope=scope,
        sha256=source_data.get("sha256"),
    )
    extraction = None
    if "extract" in data:
        extract_data = _require_mapping(data["extract"], "extract")
        _reject_unknown(extract_data, _EXTRACT_KEYS, "extract")
        extraction = Extraction(
            pattern=extract_data.get("pattern"),
            group=extract_data.get("group"),
        )
        if not isinstance(extraction.pattern, str) or not extraction.pattern:
            _error("invalid-assertion", "extract.pattern must be a non-empty string")
    claim_data = _require_mapping(data.get("claim"), "claim")
    _reject_unknown(claim_data, _CLAIM_KEYS, "claim")
    format_name = claim_data.get("format", "auto")
    if format_name not in _FORMATS:
        _error("invalid-assertion", f"claim.format must be one of {sorted(_FORMATS)}")
    pattern = claim_data.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        _error("invalid-assertion", "claim.pattern must be a non-empty string")
    manifest = claim_data.get("manifest")
    claim = Claim(
        artifact=_path(base, claim_data.get("artifact"), "claim.artifact"),
        pattern=pattern,
        group=claim_data.get("group"),
        format=format_name,
        manifest=None if manifest is None else _path(base, manifest, "claim.manifest"),
        manifest_key=claim_data.get("manifest_key"),
        sha256=claim_data.get("sha256"),
    )
    return Assertion(
        identifier=identifier,
        source=source,
        operation=operation,
        extraction=extraction,
        claim=claim,
    )


def load_assertions(path):
    """Read one assertion mapping or a list/``assertions`` wrapper from JSON."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ClaimError(Diagnostic("assertions-missing", "assertions file does not exist", artifact=str(path)))
    except (OSError, UnicodeDecodeError) as exc:
        raise ClaimError(Diagnostic("assertions-read", f"assertions file could not be read: {exc}", artifact=str(path)))
    except json.JSONDecodeError as exc:
        raise ClaimError(
            Diagnostic(
                "assertions-json",
                f"assertions file is not valid JSON: {exc.msg}",
                artifact=str(path),
                line=exc.lineno,
                column=exc.colno,
            )
        )
    if isinstance(data, dict) and "assertions" in data:
        data = data["assertions"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        raise ClaimError(Diagnostic("assertions-shape", "assertions must be a non-empty object or list", artifact=str(path)))
    return [assertion_from_mapping(item, path.parent) for item in data]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("assertions", type=Path, help="JSON assertion file")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)
    try:
        assertions = load_assertions(args.assertions)
    except ClaimError as exc:
        if args.json:
            print(json.dumps({"ok": False, "diagnostics": [exc.diagnostic.as_dict()]}, indent=2, ensure_ascii=False))
        else:
            print(f"ERROR {exc.diagnostic.code}: {exc.diagnostic.message}", file=sys.stderr)
        return 2
    results = verify_assertions(assertions)
    report = {
        "ok": all(item.ok for item in results),
        "results": [item.as_dict() for item in results],
    }
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(f"{'PASS' if result.ok else 'FAIL'} {result.identifier}: {result.operation} = {result.computed}")
            for diagnostic in result.diagnostics:
                location = ""
                if diagnostic.line is not None:
                    location = f" at line {diagnostic.line}, column {diagnostic.column}"
                print(f"  {diagnostic.code}: {diagnostic.message}{location}")
                if diagnostic.expected is not None or diagnostic.actual is not None:
                    print(f"    expected={diagnostic.expected!r} actual={diagnostic.actual!r}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
