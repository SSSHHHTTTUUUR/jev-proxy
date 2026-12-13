"""Tests for research/verify_claims.py.

The reusable module is exercised with synthetic data.  Two integration tests
reproduce the historical wrong maximum from session 9db39d1a and confirm that
the currently installed report agrees with the unchanged source projection.
"""

from contextlib import redirect_stdout
from decimal import Decimal
import hashlib
import html
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

MODULE_PATH = Path(__file__).with_name("verify_claims.py")
SPEC = importlib.util.spec_from_file_location("verify_claims_under_test", MODULE_PATH)
claims = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(claims)



def env_path(name):
    """Local fixture path from the environment; private files stay out of the repo."""
    value = os.environ.get(name)
    return Path(value) if value else None


SEMANTIC_DATA = env_path("JEV_VERIFY_SEMANTIC_DATA")
CURRENT_REPORT = env_path("JEV_VERIFY_REPORT")
RELATIONS_POINTER = "/material/relations/0/items"
DIAMETER_EXTRACTION = r"Проволока\s+(?P<value>[0-9]+(?:[.,][0-9]+)?)\s+Св-10Г2"
NUMBER_EXTRACTION = r"(?P<value>[0-9]+(?:[.,][0-9]+)?)"
REPORT_MAX_CLAIM = r"до «Проволока\s+(?P<value>[0-9]+(?:[.,][0-9]+)?)\s+Св-10Г2"


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def write_docx(path, paragraphs):
    body = "".join(
        "<w:p><w:r><w:t>{}</w:t></w:r></w:p>".format(html.escape(text))
        for text in paragraphs
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("word/document.xml", xml)
    return path


def maximum_assertion(source, artifact, identifier="maximum"):
    return claims.Assertion(
        identifier=identifier,
        source=claims.Source(path=Path(source), pointer="/items"),
        operation="max",
        extraction=claims.Extraction(pattern=NUMBER_EXTRACTION),
        claim=claims.Claim(
            artifact=Path(artifact),
            pattern=r"до «Проволока\s+(?P<value>[0-9]+(?:[.,][0-9]+)?)\s+Св-10Г2",
        ),
    )


class DecimalParsingTests(unittest.TestCase):
    def test_comma_and_dot_are_accepted_as_decimal_separators(self):
        self.assertEqual(claims.parse_decimal_token("12,0"), Decimal("12.0"))
        self.assertEqual(claims.parse_decimal_token("0.3"), Decimal("0.3"))
        self.assertEqual(claims.parse_decimal_token("-1,25"), Decimal("-1.25"))
        self.assertEqual(claims.parse_decimal_token("+0"), Decimal("0"))
        self.assertEqual(claims.parse_decimal_token(" 1,2 "), Decimal("1.2"))

    def test_ambiguous_or_non_decimal_tokens_are_rejected(self):
        for token in (
            "",
            "1,2,3",
            "1.2.3",
            "1 000",
            "1 000,0",
            "1e3",
            "NaN",
            "Infinity",
            ".5",
            "1.",
            "01,2",
            "1, 2",
            "0x10",
            "--1",
        ):
            with self.subTest(token=token):
                with self.assertRaises(claims.ClaimError) as caught:
                    claims.parse_decimal_token(token)
                self.assertEqual(caught.exception.diagnostic.code, "invalid-decimal")

    def test_parse_never_uses_binary_float(self):
        value = claims.parse_decimal_token("0,1")
        self.assertIsInstance(value, Decimal)
        self.assertEqual(str(value + value + value), "0.3")


class PointerTests(unittest.TestCase):
    def test_root_and_escaped_tokens(self):
        document = {"": "root", "a/b": {"~key": [{"value": "12,0"}]}}
        self.assertEqual(claims.resolve_pointer(document, ""), document)
        self.assertEqual(claims.resolve_pointer(document, "/"), "root")
        self.assertEqual(
            claims.resolve_pointer(document, "/a~1b/~0key/0/value"), "12,0"
        )

    def test_invalid_or_missing_pointers_fail_closed(self):
        document = {"items": ["0,3", "12,0"]}
        for pointer in ("items", "/missing", "/items/2", "/items/-", "/items/01", "/items/x", "/items/0/x", "/a~2b"):
            with self.subTest(pointer=pointer):
                with self.assertRaises(claims.ClaimError):
                    claims.resolve_pointer(document, pointer)

    def test_scope_is_compared_by_reference_tokens_not_string_prefix(self):
        self.assertTrue(claims._pointer_within("/items/0", "/items"))
        self.assertFalse(claims._pointer_within("/itemsx/0", "/items"))
        self.assertFalse(claims._pointer_within("/items/0", "/other"))
        self.assertTrue(claims._pointer_within("/items/0", ""))


class AggregateVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_decimal_maximum_beats_lexicographic_order(self):
        source = write_json(self.root / "data.json", {"items": ["0,3", "1,2", "12,0"]})
        artifact = self.root / "report.txt"
        artifact.write_text(
            "Диапазон: от «Проволока 0,3 Св-10Г2 ГОСТ 2246-70» "
            "до «Проволока 12,0 Св-10Г2 ГОСТ 2246-70».",
            encoding="utf-8",
        )
        result = claims.verify_assertion(maximum_assertion(source, artifact))
        self.assertTrue(result.ok, result.as_dict())
        self.assertEqual(result.computed, "12.0")
        self.assertEqual(result.claimed, "12,0")
        self.assertEqual(result.count, 3)

    def test_minimum_and_count(self):
        source = write_json(self.root / "data.json", {"items": ["0,3", "1,2", "12,0"]})
        artifact = self.root / "report.txt"
        artifact.write_text("minimum 0,3; count 3", encoding="utf-8")
        minimum = claims.Assertion(
            "minimum",
            claims.Source(source, "/items"),
            "min",
            claims.Extraction(NUMBER_EXTRACTION),
            claims.Claim(artifact, r"minimum (?P<value>[0-9]+(?:[.,][0-9]+)?)"),
        )
        count = claims.Assertion(
            "count",
            claims.Source(source, "/items"),
            "count",
            None,
            claims.Claim(artifact, r"count (?P<value>[0-9]+)"),
        )
        self.assertEqual(claims.verify_assertion(minimum).computed, "0.3")
        count_result = claims.verify_assertion(count)
        self.assertTrue(count_result.ok, count_result.as_dict())
        self.assertEqual(count_result.computed, "3")
        self.assertEqual(count_result.count, 3)

    def test_decimal_strings_can_be_used_without_an_extraction_pattern(self):
        source = write_json(self.root / "data.json", {"items": ["1,2", "12,0", "0,3"]})
        artifact = self.root / "report.txt"
        artifact.write_text("max is 12,0", encoding="utf-8")
        assertion = claims.Assertion(
            "direct",
            claims.Source(source, "/items"),
            "max",
            None,
            claims.Claim(artifact, r"max is (?P<value>[0-9]+(?:[.,][0-9]+)?)"),
        )
        self.assertTrue(claims.verify_assertion(assertion).ok)

    def test_count_without_extraction_counts_a_json_object(self):
        source = write_json(self.root / "data.json", {"items": {"a": 1, "b": 2}})
        artifact = self.root / "report.txt"
        artifact.write_text("count 2", encoding="utf-8")
        assertion = claims.Assertion(
            "count-object",
            claims.Source(source, "/items"),
            "count",
            None,
            claims.Claim(artifact, r"count (?P<value>[0-9]+)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertTrue(result.ok, result.as_dict())
        self.assertEqual(result.computed, "2")

    def test_source_with_an_unparseable_item_fails_closed(self):
        source = write_json(self.root / "data.json", {"items": ["Проволока 1,2 x", "no size"]})
        artifact = self.root / "report.txt"
        artifact.write_text("max 1,2", encoding="utf-8")
        result = claims.verify_assertion(maximum_assertion(source, artifact))
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "source-unparsed")
        self.assertEqual(result.diagnostics[0].pointer, "/items/1")

    def test_ambiguous_source_match_fails_closed(self):
        source = write_json(
            self.root / "data.json",
            {"items": ["Проволока 1,2 Св-10Г2 Проволока 12,0 Св-10Г2"]},
        )
        artifact = self.root / "report.txt"
        artifact.write_text("max 12,0", encoding="utf-8")
        result = claims.verify_assertion(maximum_assertion(source, artifact))
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "source-unparsed")

    def test_count_mismatch_is_a_claim_mismatch(self):
        source = write_json(self.root / "data.json", {"items": ["a", "b", "c"]})
        artifact = self.root / "report.txt"
        artifact.write_text("count 2", encoding="utf-8")
        assertion = claims.Assertion(
            "count",
            claims.Source(source, "/items"),
            "count",
            None,
            claims.Claim(artifact, r"count (?P<value>[0-9]+)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "claim-mismatch")
        self.assertEqual(result.diagnostics[0].expected, "3")
        self.assertEqual(result.diagnostics[0].actual, "2")


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = write_json(self.root / "data.json", {"items": ["0,3", "12,0"]})

    def tearDown(self):
        self.temp.cleanup()

    def test_plain_text_claim_mismatch_has_line_and_column(self):
        artifact = self.root / "report.txt"
        artifact.write_text("intro\nrange ends at 1,2\n", encoding="utf-8")
        assertion = claims.Assertion(
            "wrong",
            claims.Source(self.source, "/items"),
            "max",
            claims.Extraction(NUMBER_EXTRACTION),
            claims.Claim(artifact, r"ends at (?P<value>[0-9]+(?:[.,][0-9]+)?)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        diagnostic = result.diagnostics[0]
        self.assertEqual(diagnostic.code, "claim-mismatch")
        self.assertEqual(diagnostic.expected, "12.0")
        self.assertEqual(diagnostic.actual, "1,2")
        self.assertEqual(diagnostic.line, 2)
        self.assertEqual(diagnostic.column, 15)

    def test_docx_is_read_from_the_native_zip(self):
        artifact = write_docx(
            self.root / "report.docx",
            ["Heading", "The maximum is 12,0 mm."],
        )
        assertion = claims.Assertion(
            "docx",
            claims.Source(self.source, "/items"),
            "max",
            claims.Extraction(NUMBER_EXTRACTION),
            claims.Claim(artifact, r"maximum is (?P<value>[0-9]+(?:[.,][0-9]+)?)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertTrue(result.ok, result.as_dict())
        self.assertEqual(result.kind, "docx")
        self.assertEqual(result.claimed, "12,0")

    def test_docx_without_document_xml_fails_closed(self):
        artifact = self.root / "broken.docx"
        with zipfile.ZipFile(artifact, "w") as archive:
            archive.writestr("other.xml", "<root/>")
        assertion = claims.Assertion(
            "broken",
            claims.Source(self.source, "/items"),
            "max",
            None,
            claims.Claim(artifact, r"(?P<value>\d+)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "docx-member")

    def test_malformed_docx_xml_fails_closed(self):
        artifact = self.root / "malformed.docx"
        with zipfile.ZipFile(artifact, "w") as archive:
            archive.writestr("word/document.xml", "<broken>max 12,0")
        result = claims.verify_assertion(maximum_assertion(self.source, artifact))
        self.assertEqual(result.diagnostics[0].code, "docx-xml")

    def test_deleted_text_and_field_instructions_are_not_claims(self):
        artifact = self.root / "with-revision.docx"
        with zipfile.ZipFile(artifact, "w") as archive:
            archive.writestr("word/document.xml",
                             '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                             '<w:body><w:p><w:del><w:r><w:delText>max 1,2</w:delText></w:r></w:del>'
                             '<w:r><w:instrText>max 3,9</w:instrText><w:t>max 12,0</w:t></w:r>'
                             '</w:p></w:body></w:document>')
        text = claims.load_artifact(artifact).text
        self.assertEqual(text, "max 12,0")

    def test_duplicate_source_keys_fail_closed(self):
        self.source.write_text('{"items": ["12,0"], "items": ["1,2"]}', encoding="utf-8")
        artifact = self.root / "report.txt"
        artifact.write_text("max 1,2", encoding="utf-8")
        result = claims.verify_assertion(maximum_assertion(self.source, artifact))
        self.assertEqual(result.diagnostics[0].code, "source-json")

    def test_ambiguous_artifact_claim_fails_closed(self):
        artifact = self.root / "report.txt"
        artifact.write_text("max 12,0 and max 12,0", encoding="utf-8")
        assertion = claims.Assertion(
            "ambiguous",
            claims.Source(self.source, "/items"),
            "max",
            None,
            claims.Claim(artifact, r"max (?P<value>[0-9]+(?:[.,][0-9]+)?)"),
        )
        result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "ambiguous-claim")

    def test_missing_or_exponent_claim_fails_closed(self):
        for text, code in (("nothing here", "claim-not-found"), ("max 1e3", "invalid-decimal")):
            with self.subTest(text=text):
                artifact = self.root / f"{code}.txt"
                artifact.write_text(text, encoding="utf-8")
                assertion = claims.Assertion(
                    code,
                    claims.Source(self.source, "/items"),
                    "max",
                    None,
                    claims.Claim(artifact, r"max (?P<value>\S+)"),
                )
                result = claims.verify_assertion(assertion)
                self.assertFalse(result.ok)
                self.assertEqual(result.diagnostics[0].code, code)

    def test_claim_group_must_exist(self):
        artifact = self.root / "report.txt"
        artifact.write_text("max 12,0", encoding="utf-8")
        assertion = claims.Assertion(
            "bad-group",
            claims.Source(self.source, "/items"),
            "max",
            None,
            claims.Claim(artifact, r"max (?P<value>[0-9,]+)", group="missing"),
        )
        result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "claim-unparsed")


class ManifestAndScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = write_json(self.root / "data.json", {"items": ["0,3", "12,0"]})
        self.artifact = self.root / "report.txt"
        self.artifact.write_text("max 12,0", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _assertion(self, **claim_overrides):
        claim = {
            "artifact": self.artifact,
            "pattern": r"max (?P<value>[0-9]+(?:[.,][0-9]+)?)",
        }
        claim.update(claim_overrides)
        return claims.Assertion(
            "manifest",
            claims.Source(self.source, "/items"),
            "max",
            None,
            claims.Claim(**claim),
        )

    def test_artifact_hash_manifest_matches_and_mismatches(self):
        digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        manifest = write_json(self.root / "hashes.json", {"report.txt": digest})
        result = claims.verify_assertion(self._assertion(manifest=manifest))
        self.assertTrue(result.ok, result.as_dict())
        wrong = write_json(self.root / "wrong.json", {"report.txt": "0" * 64})
        failed = claims.verify_assertion(self._assertion(manifest=wrong))
        self.assertFalse(failed.ok)
        self.assertEqual(failed.diagnostics[0].code, "artifact-digest-mismatch")

    def test_manifest_can_use_an_artifacts_object(self):
        digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        manifest = write_json(self.root / "hashes.json", {"artifacts": {"report.txt": digest}})
        self.assertTrue(claims.verify_assertion(self._assertion(manifest=manifest)).ok)

    def test_missing_manifest_entry_fails_closed(self):
        manifest = write_json(self.root / "hashes.json", {"other.txt": "0" * 64})
        result = claims.verify_assertion(self._assertion(manifest=manifest))
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "manifest-entry")

    def test_direct_artifact_digest(self):
        digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.assertTrue(claims.verify_assertion(self._assertion(sha256=digest)).ok)
        result = claims.verify_assertion(self._assertion(sha256="f" * 64))
        self.assertEqual(result.diagnostics[0].code, "artifact-digest-mismatch")

    def test_source_scope_and_digest(self):
        inside = claims.Assertion(
            "scope",
            claims.Source(self.source, "/items", scope="/items"),
            "max",
            None,
            claims.Claim(self.artifact, r"max (?P<value>[0-9,]+)"),
        )
        self.assertTrue(claims.verify_assertion(inside).ok)
        outside = claims.Assertion(
            "scope",
            claims.Source(self.source, "/items", scope="/other"),
            "max",
            None,
            claims.Claim(self.artifact, r"max (?P<value>[0-9,]+)"),
        )
        result = claims.verify_assertion(outside)
        self.assertFalse(result.ok)
        self.assertEqual(result.diagnostics[0].code, "source-out-of-scope")
        wrong_digest = claims.Assertion(
            "digest",
            claims.Source(self.source, "/items", sha256="0" * 64),
            "max",
            None,
            claims.Claim(self.artifact, r"max (?P<value>[0-9,]+)"),
        )
        failed = claims.verify_assertion(wrong_digest)
        self.assertFalse(failed.ok)
        self.assertEqual(failed.diagnostics[0].code, "source-digest-mismatch")


class ConfigAndCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        source = write_json(self.root / "data.json", {"items": ["0,3", "12,0"]})
        artifact = self.root / "report.txt"
        artifact.write_text("max 12,0", encoding="utf-8")
        self.assertions = [
            {
                "id": "configured",
                "source": {"path": "data.json", "pointer": "/items", "scope": "/items"},
                "operation": "max",
                "extract": {"pattern": NUMBER_EXTRACTION, "group": "value"},
                "claim": {
                    "artifact": "report.txt",
                    "pattern": r"max (?P<value>[0-9]+(?:[.,][0-9]+)?)",
                    "group": "value",
                },
            }
        ]

    def tearDown(self):
        self.temp.cleanup()

    def test_mapping_uses_the_assertion_file_directory(self):
        assertion = claims.assertion_from_mapping(self.assertions[0], self.root)
        self.assertEqual(assertion.source.path, self.root / "data.json")
        self.assertEqual(assertion.claim.artifact, self.root / "report.txt")
        self.assertTrue(claims.verify_assertion(assertion).ok)

    def test_unknown_config_fields_fail_closed(self):
        bad = dict(self.assertions[0])
        bad["surprise"] = True
        with self.assertRaises(claims.ClaimError) as caught:
            claims.assertion_from_mapping(bad, self.root)
        self.assertEqual(caught.exception.diagnostic.code, "invalid-assertion")

    def test_load_assertions_accepts_wrapper_and_list(self):
        path = write_json(self.root / "assertions.json", {"assertions": self.assertions})
        self.assertEqual(len(claims.load_assertions(path)), 1)
        path.write_text(json.dumps(self.assertions), encoding="utf-8")
        self.assertEqual(len(claims.load_assertions(path)), 1)

    def test_cli_exit_codes_and_json_shape(self):
        path = write_json(self.root / "assertions.json", self.assertions)
        stream = io.StringIO()
        with redirect_stdout(stream):
            self.assertEqual(claims.main([str(path), "--json"]), 0)
        report = json.loads(stream.getvalue())
        self.assertTrue(report["ok"])
        self.assertTrue(report["results"][0]["ok"])
        self.assertNotIn("Проволока", MODULE_PATH.read_text(encoding="utf-8"))

        path.write_text(
            json.dumps([{**self.assertions[0], "source": {"path": "missing.json", "pointer": ""}}]),
            encoding="utf-8",
        )
        stream = io.StringIO()
        with redirect_stdout(stream):
            self.assertEqual(claims.main([str(path), "--json"]), 1)
        self.assertEqual(json.loads(stream.getvalue())["results"][0]["diagnostics"][0]["code"], "source-missing")


@unittest.skipUnless(
    SEMANTIC_DATA and SEMANTIC_DATA.exists(),
    "set JEV_VERIFY_SEMANTIC_DATA to the historical semantic data",
)
class HistoricalRegressionTests(unittest.TestCase):
    def test_historical_wrong_max_1_2_is_rejected_against_12_0(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "historical-claim.txt"
            artifact.write_text(
                "Диапазон: от «Проволока 0,3 Св-10Г2 ГОСТ 2246-70» "
                "до «Проволока 1,2 Св-10Г2 ГОСТ 2246-70».",
                encoding="utf-8",
            )
            assertion = claims.Assertion(
                "9db39d1a-maximum",
                claims.Source(SEMANTIC_DATA, RELATIONS_POINTER),
                "max",
                claims.Extraction(DIAMETER_EXTRACTION),
                claims.Claim(artifact, REPORT_MAX_CLAIM),
            )
            result = claims.verify_assertion(assertion)
        self.assertFalse(result.ok)
        self.assertEqual(result.count, 17)
        self.assertEqual(result.computed, "12.0")
        self.assertEqual(result.claimed, "1.2")
        diagnostic = result.diagnostics[0]
        self.assertEqual(diagnostic.code, "claim-mismatch")
        self.assertEqual(diagnostic.expected, "12.0")
        self.assertEqual(diagnostic.actual, "1,2")
        self.assertEqual((diagnostic.line, diagnostic.column), (1, 65))

    @unittest.skipUnless(
        CURRENT_REPORT and CURRENT_REPORT.exists(),
        "set JEV_VERIFY_REPORT to the current report",
    )
    def test_current_report_agrees_with_the_unchanged_source(self):
        maximum = claims.Assertion(
            "current-maximum",
            claims.Source(SEMANTIC_DATA, RELATIONS_POINTER),
            "max",
            claims.Extraction(DIAMETER_EXTRACTION),
            claims.Claim(CURRENT_REPORT, REPORT_MAX_CLAIM, format="docx"),
        )
        result = claims.verify_assertion(maximum)
        self.assertTrue(result.ok, result.as_dict())
        self.assertEqual(result.computed, "12.0")
        self.assertEqual(result.claimed, "12,0")
        self.assertEqual(result.count, 17)

        count = claims.Assertion(
            "current-count",
            claims.Source(SEMANTIC_DATA, RELATIONS_POINTER),
            "count",
            None,
            claims.Claim(
                CURRENT_REPORT,
                r"полное число связанных объектов\s*[—–-]\s*(?P<value>\d+)",
                format="docx",
            ),
        )
        count_result = claims.verify_assertion(count)
        self.assertTrue(count_result.ok, count_result.as_dict())
        self.assertEqual(count_result.computed, "17")


if __name__ == "__main__":
    unittest.main()
