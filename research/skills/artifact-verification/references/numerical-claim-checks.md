# Numerical claim checks: reusable reference

This reference expands the workflow in `SKILL.md`. It is deliberately
domain-neutral. The project supplies the authoritative source, the claim
locations, and any mandatory hash policy; the skill supplies the check pattern
and the fail-closed rules.

## 1. Define the verification record

Keep one record per claim. A minimal record is:

```json
{
  "id": "report-2026-01-maximum",
  "source": {
    "path": "data.json",
    "pointer": "/items",
    "sha256": "<64 hex characters>",
    "provenance": {
      "authority": "primary dataset",
      "locator": "project source path or upstream revision",
      "retrieved_at": "2026-01-31T12:00:00Z"
    }
  },
  "operation": "max",
  "extract": {
    "pattern": "diameter\\s+(?P<value>\\S+)\\s*\\Z",
    "group": "value"
  },
  "claim": {
    "artifact": "reports/final.md",
    "pattern": "maximum is (?P<value>\\S+)\\s*\\Z",
    "group": "value",
    "sha256": "<64 hex characters>"
  }
}
```

Fields are intentionally explicit. `source.pointer` is required for JSON;
`source.column` (or the compact example's `--column`) is required for tabular
data. `extract` is optional when each selected item is already a decimal
number. `claim.group` should be a named group (`value` by convention) so a
pattern change cannot silently select a different number.

The compact example exposes the same decisions as CLI flags:

| Record field | Example flag |
| --- | --- |
| `source.path` | positional `source` |
| `source.pointer` | `--pointer` |
| `source.column` | `--column` |
| `operation` | `--operation` |
| `extract.pattern` / `extract.group` | `--extract` / `--group` |
| `claim.artifact` | positional `report` |
| `claim.pattern` / `claim.group` | `--pattern` / `--claim-group` |
| `source.sha256` | `--source-sha256` |
| `claim.sha256` | `--report-sha256` |
| mandatory hashes | `--require-hashes` |

Numeric `--group`/`--claim-group` values are ASCII decimal digits only; any
other value is looked up as a group name. Non-ASCII digits such as `'١'` are
names, not indexes, and fail when the pattern has no such named group.

## 2. Authoritative source rules

A source is authoritative for a claim only when the project can name why its
bytes answer the question. Acceptable examples include a primary dataset, an
upstream export at a pinned revision, or a signed input snapshot. The following
are not authoritative for the same claim:

- the report itself, a previous report, or a generated summary;
- an agent's prose, memory, or self-check;
- an unpinned copy whose revision cannot be established;
- a number copied from a table without its underlying records.

If no authoritative source exists, mark the claim unverified and say what is
missing. Do not substitute a plausible value.

### Source selection

- **JSON:** use an RFC 6901 pointer. Empty string selects the document root.
  Resolve only canonical array indexes. Duplicate object keys and non-finite
  numbers are errors, not last-write-wins.
- **CSV/TSV:** use a header name. Headers are stripped of surrounding
  whitespace and must be non-empty and unique. Every data row must have the
  header's field count. Quoted fields follow the `csv` module's RFC 4180-style
  behavior. A blank physical line (LF or CRLF) is not a data row when the
  table has several columns, so it is ignored, including a blank line after
  the last row. In a single-column table a blank line is indistinguishable
  from a missing value, so it fails closed, including a blank line after the
  last value; a final newline that merely terminates the last row is not a
  blank line.
- **Other formats:** convert to one of the above without changing values, or
  add a project-reviewed extractor. Preserve the original byte hash and the
  extractor's input hash in the evidence.

## 3. Exact arithmetic

Use `decimal.Decimal`. Never use binary `float` for verification: `0.1 + 0.2`
must be exactly `0.3`, and `12.0` must compare equal to `12,0`.

Accepted numeral grammar:

```text
[+-]? ( 0 | [1-9][0-9]* ) ( [.,] [0-9]+ )?
```

Surrounding whitespace is stripped before this grammar is applied, so ` 5 `
is accepted. Rejected on purpose: empty or whitespace-only tokens, exponents,
thousands separators, internal whitespace (for example `1 000`), `.5`, `1.`,
leading-zero integers, `NaN`, infinities, and multiple decimal separators.
`Decimal` accepts more forms than this; the verifier is stricter.

### Derived operations

| Operation | Meaning | Empty selection |
| --- | --- | --- |
| `max` | largest selected value | fail |
| `min` | smallest selected value | fail |
| `sum` | exact sum of selected values | fail |
| `count` | number of selected records/items | `0` is valid |

For JSON `count` without an item extractor, arrays and objects count their
elements/keys; a scalar counts as one. For CSV/TSV `count` without a column,
count the data rows (blank physical lines follow the multi-column/single-column
rule in §2). With an item extractor, every selected item must match
exactly once and yield one decimal before it contributes to the count.

## 4. Extract the claim from the rendered report

The report is the artifact that will be delivered, not a draft or a source
document. Match the claim pattern against the rendered text.

- The pattern must match **exactly once**. Zero matches means "not found";
  two or more means "ambiguous", even when the values are equal.
- The selected group must participate and must parse under the restricted
  grammar. A group that can be absent is a defect in the pattern.
- Record the line and column from the match. For extracted table cells or JSON
  scalars, coordinates are relative to the extracted text; also record the
  locator.
- Anchor patterns to context (`maximum is`, a table header, a label), not just
  to a number. A bare numeral pattern will match unrelated rows.
- Capture the entire numeric field, including any malformed suffix. Anchor
  the boundary to a known delimiter, unit, or end of line. In Python, `$`
  matches the end of the whole text unless the pattern sets `(?m)`; use
  `(?m)...$` for end of line or `\Z` for end of text. A digit-only
  group can otherwise accept the numeric prefix of `1e3` or `1.2.3`.

### Tables and reports

- **Markdown/pipe tables:** match a row with its header or label in the pattern,
  or extract the cell first and match within it.
- **CSV/TSV tables:** select the column and, for a single claim, the row. Do not
  match the serialized table with a bare number.
- **DOCX:** extract text from the native ZIP once, using a controlled extractor
  that excludes deleted revisions, field instructions, drawings, and text
  boxes. Render table rows in a deterministic order (for example
  `cell | cell`) so a table claim has one stable location. Hash both the native
  DOCX bytes and the extracted text, and keep the extractor identity in the
  evidence. This compact example does not implement DOCX extraction; use a
  reviewed extractor rather than the report's own summary.
- **HTML:** do not regex raw markup. Extract visible text with a reviewed
  parser, then hash and check the extracted text.

## 5. Byte hashes, manifests, and provenance

SHA-256 is computed over the exact bytes read from disk. Decoding, normalizing
whitespace, re-saving a DOCX, or converting CSV to JSON changes the bytes and
therefore the hash.

- Pin the source hash and artifact hash when the project requires reproducible
  evidence. `--require-hashes` makes either one missing a failure.
- A manifest maps artifact paths to digests. Both shapes below are common:

```json
{"artifacts": {"reports/final.md": "<64 hex characters>"}}
```

```json
{
  "schema": "artifact-verification/manifest/1",
  "producer": {"agent": "reviewer", "task": "report cross-check"},
  "artifacts": [
    {"path": "reports/final.md", "sha256": "<64 hex characters>", "bytes": 1234}
  ]
}
```

- Resolve the recorded key or the exact artifact path relative to the manifest.
  Fail if the entry is missing, ambiguous, or has a malformed digest.
- Record the manifest's own digest and the producer identity with the result.
  A manifest without a producer and generation context is weak provenance.
- A digest mismatch means the pair under review changed. Re-establish the
  source/report pair; do not update the pin to make the check pass.

## 6. Subagent handoff

Subagents produce untrusted artifacts. The orchestrator or reviewer should:

1. capture the agent/task identity, artifact path, byte count, and SHA-256 as
   soon as the artifact is complete;
2. keep the artifact immutable while it is under review;
3. verify its numerical claims against the original authoritative source;
4. re-hash before accepting any later edit or replacement;
5. retain the verifier's JSON result and diagnostics with the review record.

A subagent's claim count, summary, or "verified" statement is not evidence. If
the subagent cannot name a source and a revision, the claim is unverified.

## 7. Failure taxonomy

| Code family | Meaning | Correct response |
| --- | --- | --- |
| `source-missing`, `source-read`, `source-encoding` | source bytes unavailable or not UTF-8 | fix the input; do not guess |
| `source-json`, `source-table-*` | malformed source; duplicate keys, headers, ragged rows | repair the source or treat as invalid |
| `source-pointer`, `source-not-a-list`, `source-column` | selection does not resolve | correct the locator; do not fall back to another field |
| `source-unparsed`, `invalid-decimal` | selected item is not one restricted decimal | inspect the record; do not coerce |
| `empty-source` | no values for min/max/sum | decide whether empty is a valid result; count is `0` |
| `claim-not-found`, `ambiguous-claim`, `claim-unparsed` | report pattern is absent, repeated, or unparsable | fix the pattern or the report; never take the first match |
| `claim-mismatch` | computed and claimed values differ | investigate source/report revisions; do not edit one number in isolation |
| `*-digest-mismatch`, `invalid-digest`, `missing-digest` | byte/provenance check failed or was not pinned | stop; re-establish the exact inputs |
| `invalid-pointer`, `invalid-operation` | malformed configuration | fix the invocation or assertion file |

## 8. Review checklist

- [ ] Every claimed number has an identifier, source selection, report
      location, and pattern.
- [ ] The source is authoritative and its revision/provenance is recorded.
- [ ] Source and report byte hashes are pinned where policy requires them.
- [ ] Selection is unambiguous: one source record set, one report match.
- [ ] Arithmetic uses `Decimal`; empty/missing values fail closed.
- [ ] The pattern targets the final rendered artifact, not a draft.
- [ ] JSON results and diagnostics are retained with the review.
- [ ] Tables were checked by row/column, not by grepping a bare number.
- [ ] Subagent artifacts were hashed on receipt and re-hashed after edits.
- [ ] Unverifiable claims are reported as unverified, not approximated.

## 9. Normative references

Use primary specifications when implementing or extending the checker:

- [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901) — JSON Pointer syntax;
- [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) — JSON data interchange;
- [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180) — CSV format;
- [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) — SHA-256;
- [ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
  and ISO/IEC 29500 — OOXML/DOCX packaging.

The Python standard library documents the exact `csv`, `decimal`, `json`,
`zipfile`, and `hashlib` behavior used by the example.

## 10. Boundary: project policy stays outside the skill

The project decides which sources are authoritative, which paths are allowed,
which hashes are mandatory, which domains and regexes apply, and what delivery
format is accepted. Those decisions belong in project assertions, CI, or task
instructions. Keep customer data, domain constants, and project-specific
fixtures out of this bundle.

Design origin: this reference condenses the generic, fail-closed pattern of the
repository's original research verifier. Domain paths and fixtures from that
verifier are intentionally excluded.
