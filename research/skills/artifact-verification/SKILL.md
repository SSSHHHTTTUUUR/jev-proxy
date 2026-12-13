---
name: artifact-verification
description: Verify numerical claims in reports against authoritative JSON/CSV sources with exact decimal arithmetic, derived-value checks, and source/report SHA-256 pins. Use when reviewing reports, tables, or artifacts produced by subagents.
---

# Artifact verification

Check a number in a finished report against a source the project has declared
authoritative. The skill is domain-neutral: source selection, accepted paths,
and domain rules belong to the calling project, not to this bundle.

## Core rule

A claim is verified only when **all** of these hold:

1. the source is authoritative (primary data, pinned upstream export, or signed
   input), never the report itself or a summary of it;
2. the source bytes match a recorded SHA-256 when a hash is pinned;
3. the derived value is computed with exact decimals from the selected records;
4. the report bytes match a recorded SHA-256 when a hash is pinned;
5. the claim pattern matches the final rendered report exactly once;
6. the claimed numeral equals the computed value.

If any step is missing or ambiguous, report **unverified** rather than
"close enough". A mismatch is evidence about the pair (source revision, report
revision), not permission to edit the number until it passes.

## Workflow

1. **Inventory the claim.** Record the identifier, source path, operation,
   selection rule, report path, and the exact pattern/group that isolates the
   claimed numeral.
2. **Fix the source.** Name why it is authoritative and record provenance
   (locator, retrieval time, revision). Do not use another report as input.
3. **Pin bytes.** Compute SHA-256 over the raw source and report files, not over
   normalized or re-saved text. A hash mismatch means the inputs changed; stop
   and re-establish the pair.
4. **Compute exactly.** Use `Decimal`, never binary float. Reject exponents,
   thousands separators, `NaN`, infinities, empty selections, and multiple
   regex matches instead of guessing.
5. **Compare and record.** Keep the pass/fail result, computed value, claimed
   token, value count, diagnostics, and both byte hashes in the review evidence.
6. **Re-check after any edit.** Editing the report invalidates its hash; re-run
   the check on the final artifact that will be delivered.

## Runnable example

The compact example uses only the Python standard library and reads UTF-8 text
reports (plain text or Markdown tables).

```sh
python3 scripts/verify_numeric_claim.py data.json report.txt \
  --pointer /items --operation max \
  --pattern '(?m)maximum is (?P<value>\S+)$' \
  --source-sha256 "$(sha256sum data.json | cut -d' ' -f1)" \
  --report-sha256 "$(sha256sum report.txt | cut -d' ' -f1)"
```

CSV/TSV uses a header column instead of a JSON pointer:

```sh
python3 scripts/verify_numeric_claim.py data.csv report.md \
  --column diameter --operation max \
  --pattern '(?m)maximum is (?P<value>\S+)$'
```

Patterns are Python regular expressions. `$` matches the end of the whole
report unless `(?m)` is set; these examples use `(?m)` so `$` means end of
line. Use `\Z` for end of text.

Use `--json` for a machine-readable result. Exit status is `0` for a verified
claim, `1` for any check failure, and `2` for an argument-parsing error.
Supported derived operations are `max`, `min`, `sum`, and `count`.

## Inputs covered

| Input | Selection | Notes |
| --- | --- | --- |
| JSON | RFC 6901 pointer | arrays of numbers/decimal strings; optional per-item regex |
| CSV / TSV | header column | RFC 4180-style quoting; duplicate/ragged rows fail |
| Text report | regex group | plain text and Markdown tables |
| DOCX / HTML | controlled text extraction | extract once, then hash and check the extracted text; see the reference |
| Subagent artifact | any of the above | treat the producer as untrusted until the bytes and claim are checked |

A **derived claim** is a value computed from several source records, such as a
maximum, minimum, sum, or count. Verify it against the records, not against a
pre-computed summary in the same report.

## Hashes and provenance

- SHA-256 covers file **bytes**. Hashing normalized text does not prove the
  delivered file is unchanged.
- Prefer pinning both source and artifact hashes. If a project requires hashes,
  make missing hashes a failure, not a warning.
- A manifest maps artifact paths to digests; record the producer (agent/task)
  and the manifest hash alongside the review result.
- Keep provenance outside the skill: the project decides which sources are
  authoritative and which hashes are mandatory.

## Subagent artifacts

Treat a subagent's output as untrusted input:

1. hash the artifact bytes immediately on receipt;
2. record the agent/task identity, artifact path, byte count, and digest;
3. verify each numerical claim against the original authoritative source;
4. re-hash the artifact before accepting a later edit;
5. if the subagent supplied no source or provenance, the claim stays unverified.

The subagent's prose, summary, or self-check is a pointer to evidence, not the
evidence itself.

Run the example from this directory. See
[`references/numerical-claim-checks.md`](references/numerical-claim-checks.md)
for the full checklist, manifest shape, DOCX/table handling, and failure
taxonomy.

## Project-specific rules stay outside this skill

Which source is authoritative, required paths, required hashes, domain regexes,
delivery formats, and acceptance policy are project decisions. Encode them in
the project's assertion file, CI job, or task instructions. Do not add domain
constants or customer data to this bundle.
