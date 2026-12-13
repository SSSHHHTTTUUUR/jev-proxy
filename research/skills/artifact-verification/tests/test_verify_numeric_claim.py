"""Regression tests for the artifact-verification skill example.

All fixtures are synthetic and created in a temporary directory.  The tests use
only the standard library, matching the skill's installation constraint.
"""

from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
import ast
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

SKILL_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = SKILL_ROOT / "scripts" / "verify_numeric_claim.py"
SPEC = importlib.util.spec_from_file_location("verify_numeric_claim_under_test", MODULE_PATH)
claims = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(claims)

NUMBER = r"(?P<value>[0-9]+(?:[.,][0-9]+)?)"
REPORT_PATTERN = rf"maximum is {NUMBER}"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = claims.main([str(item) for item in argv])
    return code, stdout.getvalue(), stderr.getvalue()


class DecimalParsingTests(unittest.TestCase):
    def test_comma_and_dot_are_accepted(self):
        self.assertEqual(claims.parse_decimal_token("12,0"), Decimal("12.0"))
        self.assertEqual(claims.parse_decimal_token("0.3"), Decimal("0.3"))
        self.assertEqual(claims.parse_decimal_token("-1,25"), Decimal("-1.25"))
        self.assertEqual(claims.parse_decimal_token("+0"), Decimal("0"))

    def test_ambiguous_tokens_fail_closed(self):
        for token in (
            "",
            "1,2,3",
            "1.2.3",
            "1 000",
            "1e3",
            "NaN",
            "Infinity",
            ".5",
            "1.",
            "01,2",
            "0x10",
            "--1",
        ):
            with self.subTest(token=token):
                with self.assertRaises(claims.CheckError) as caught:
                    claims.parse_decimal_token(token)
                self.assertEqual(caught.exception.diagnostic.code, "invalid-decimal")

    def test_decimal_arithmetic_is_exact(self):
        value = claims.parse_decimal_token("0,1")
        self.assertEqual(str(value + claims.parse_decimal_token("0,2")), "0.3")


class PointerTests(unittest.TestCase):
    def test_root_and_escaped_tokens(self):
        document = {"": "root", "a/b": {"~key": [{"value": "12,0"}]}}
        self.assertEqual(claims.resolve_pointer(document, ""), document)
        self.assertEqual(claims.resolve_pointer(document, "/"), "root")
        self.assertEqual(claims.resolve_pointer(document, "/a~1b/~0key/0/value"), "12,0")

    def test_invalid_pointers_fail_closed(self):
        document = {"items": ["0,3", "12,0"]}
        for pointer in ("items", "/missing", "/items/2", "/items/-", "/items/01", "/items/x"):
            with self.subTest(pointer=pointer):
                with self.assertRaises(claims.CheckError) as caught:
                    claims.resolve_pointer(document, pointer)
                self.assertIn(
                    caught.exception.diagnostic.code,
                    {"invalid-pointer", "source-pointer"},
                )


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def source_json(self, data, name="data.json"):
        return write_json(self.root / name, data)

    def report(self, text, name="report.txt"):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def base_args(self, source, report, pattern=REPORT_PATTERN, operation="max"):
        return [
            source,
            report,
            "--pointer",
            "/items",
            "--operation",
            operation,
            "--pattern",
            pattern,
        ]


class JsonSourceTests(CliTestCase):
    def test_json_max_with_pinned_byte_hashes(self):
        source = self.source_json({"items": ["0,3", "1,2", "12,0"]})
        report = self.report("summary\nmaximum is 12,0 mm\n")
        code, stdout, _ = run_cli(
            self.base_args(source, report)
            + ["--source-sha256", digest(source), "--report-sha256", digest(report)]
        )
        self.assertEqual(code, 0, stdout)
        result = json.loads(run_cli(self.base_args(source, report) + ["--json"])[1])
        self.assertTrue(result["ok"])
        self.assertEqual(result["computed"], "12.0")
        self.assertEqual(result["claimed"], "12,0")
        self.assertEqual(result["count"], 3)
        self.assertFalse(result["source_digest_checked"])
        self.assertTrue(result["source_sha256"])
        self.assertTrue(result["report_sha256"])

    def test_json_sum_is_exact_and_uses_decimal(self):
        source = self.source_json({"items": ["0,1", "0,2"]})
        report = self.report("maximum is 0,3")
        code, stdout, _ = run_cli(
            self.base_args(source, report, operation="sum")
        )
        self.assertEqual(code, 0, stdout)
        result = json.loads(
            run_cli(self.base_args(source, report, operation="sum") + ["--json"])[1]
        )
        self.assertEqual(result["computed"], "0.3")

    def test_long_sum_does_not_pass_a_rounded_claim(self):
        source = self.source_json({"items": [9999999999999999999999999999, 2]})
        report = self.report("maximum is 10000000000000000000000000000")
        code, stdout, _ = run_cli(
            self.base_args(source, report, operation="sum") + ["--json"]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["computed"], "10000000000000000000000000001")

    def test_json_exponent_is_rejected(self):
        source = self.source_json({"items": [0]})
        source.write_text('{"items": [1e3]}', encoding="utf-8")
        report = self.report("maximum is 1000")
        code, stdout, _ = run_cli(self.base_args(source, report) + ["--json"])
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "invalid-decimal")

    def test_copied_source_cannot_validate_itself(self):
        source = self.source_json({"items": [1], "claim": "maximum is 1"})
        report = self.report(source.read_text(encoding="utf-8"))
        code, stdout, _ = run_cli(self.base_args(source, report) + ["--json"])
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "source-is-report")

    def test_json_count_without_extraction(self):
        source = self.source_json({"items": ["a", "b", "c"]})
        report = self.report("maximum is 3")
        code, stdout, _ = run_cli(
            self.base_args(source, report, pattern=r"maximum is (?P<value>\d+)", operation="count")
        )
        self.assertEqual(code, 0, stdout)

    def test_json_extraction_pattern(self):
        source = self.source_json(
            {"items": ["diameter 0,3 mm", "diameter 12,0 mm"]}
        )
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            self.base_args(source, report)
            + ["--extract", rf"diameter {NUMBER} mm", "--group", "value"]
        )
        self.assertEqual(code, 0, stdout)

    def test_json_duplicate_keys_fail_closed(self):
        source = self.root / "duplicate.json"
        source.write_text('{"items": ["12,0"], "items": ["1,2"]}', encoding="utf-8")
        report = self.report("maximum is 1,2")
        result = json.loads(run_cli(self.base_args(source, report) + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "source-json")

    def test_json_nonfinite_value_fails_closed(self):
        source = self.root / "nonfinite.json"
        source.write_text('{"items": [NaN]}', encoding="utf-8")
        report = self.report("maximum is 1,2")
        result = json.loads(run_cli(self.base_args(source, report) + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "source-json")

    def test_json_invalid_token_fails_closed(self):
        source = self.source_json({"items": ["1e3"]})
        report = self.report("maximum is 1000")
        result = json.loads(run_cli(self.base_args(source, report) + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "invalid-decimal")

    def test_mismatch_reports_expected_actual_and_location(self):
        source = self.source_json({"items": ["0,3", "12,0"]})
        report = self.report("intro\nmaximum is 1,2\n")
        result = json.loads(run_cli(self.base_args(source, report) + ["--json"])[1])
        self.assertFalse(result["ok"])
        diagnostic = result["diagnostics"][0]
        self.assertEqual(diagnostic["code"], "claim-mismatch")
        self.assertEqual(diagnostic["expected"], "12.0")
        self.assertEqual(diagnostic["actual"], "1,2")
        self.assertEqual((diagnostic["line"], diagnostic["column"]), (2, 12))

    def test_source_hash_mismatch_fails_closed(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                self.base_args(source, report)
                + ["--source-sha256", "0" * 64, "--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-digest-mismatch")

    def test_missing_pointer_fails_closed(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        args = [source, report, "--pattern", REPORT_PATTERN]
        result = json.loads(run_cli(args + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "source-pointer")


class CsvSourceTests(CliTestCase):
    def test_csv_max_with_quoted_comma_and_pinned_hash(self):
        source = self.root / "data.csv"
        source.write_text(
            'diameter,note\n"0,3",small\n"1,2",middle\n"12,0",large\n',
            encoding="utf-8",
        )
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "diameter",
                "--operation",
                "max",
                "--pattern",
                REPORT_PATTERN,
                "--source-sha256",
                digest(source),
            ]
        )
        self.assertEqual(code, 0, stdout)
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "diameter",
                    "--pattern",
                    REPORT_PATTERN,
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["computed"], "12.0")
        self.assertEqual(result["count"], 3)

    def test_tsv_min(self):
        source = self.root / "data.tsv"
        source.write_text("diameter\tnote\n0,3\tsmall\n12,0\tlarge\n", encoding="utf-8")
        report = self.report("maximum is 0,3")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "diameter",
                "--operation",
                "min",
                "--pattern",
                REPORT_PATTERN,
            ]
        )
        self.assertEqual(code, 0, stdout)

    def test_csv_count_does_not_require_a_column(self):
        source = self.root / "data.csv"
        source.write_text("a,b\n1,2\n3,4\n", encoding="utf-8")
        report = self.report("maximum is 2")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
            ]
        )
        self.assertEqual(code, 0, stdout)

    def test_missing_column_fails_closed(self):
        source = self.root / "data.csv"
        source.write_text('diameter\n"12,0"\n', encoding="utf-8")
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "missing",
                    "--pattern",
                    REPORT_PATTERN,
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-column")

    def test_duplicate_header_fails_closed(self):
        source = self.root / "data.csv"
        source.write_text("diameter,diameter\n1,2,12,0\n", encoding="utf-8")
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "diameter",
                    "--pattern",
                    REPORT_PATTERN,
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-table-header")

    def test_wrong_field_count_fails_closed(self):
        source = self.root / "data.csv"
        source.write_text("diameter,note,units\n12,0\n", encoding="utf-8")
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "diameter",
                    "--pattern",
                    REPORT_PATTERN,
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-table-row")

    def test_count_still_rejects_an_unknown_column(self):
        source = self.root / "data.csv"
        source.write_text('diameter\n"12,0"\n', encoding="utf-8")
        report = self.report("maximum is 1")
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "missing",
                    "--operation",
                    "count",
                    "--pattern",
                    r"maximum is (?P<value>\d+)",
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-column")

    def test_count_over_a_column_rejects_empty_and_nonnumeric_cells(self):
        source = self.root / "gaps.csv"
        source.write_text("name,score\na,1\nb,\nc,oops\n", encoding="utf-8")
        report = self.report("maximum is 3")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "score",
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
                "--json",
            ]
        )
        self.assertEqual(code, 1, stdout)
        result = json.loads(stdout)
        self.assertFalse(result["ok"])
        self.assertEqual(result["diagnostics"][0]["code"], "invalid-decimal")

    def test_blank_line_in_single_column_csv_is_a_missing_value(self):
        source = self.root / "single.csv"
        source.write_text("score\n1\n\n2\n", encoding="utf-8")
        report = self.report("maximum is 3")
        for operation, pattern in (
            ("count", r"maximum is (?P<value>\d+)"),
            ("sum", REPORT_PATTERN),
        ):
            with self.subTest(operation=operation):
                code, stdout, _ = run_cli(
                    [
                        source,
                        report,
                        "--column",
                        "score",
                        "--operation",
                        operation,
                        "--pattern",
                        pattern,
                        "--json",
                    ]
                )
                self.assertEqual(code, 1, stdout)
                result = json.loads(stdout)
                self.assertEqual(result["diagnostics"][0]["code"], "source-table-row")

        # The human-readable failure path must not crash on a line-only diagnostic.
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "score",
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
            ]
        )
        self.assertEqual(code, 1, stdout)
        self.assertIn("source-table-row", stdout)

        # A single trailing newline terminates the last row; it is not a blank row.
        source.write_text("score\n1\n2\n", encoding="utf-8")
        report = self.report("maximum is 2", name="counted.txt")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "score",
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
                "--json",
            ]
        )
        self.assertEqual(code, 0, stdout)
        self.assertEqual(json.loads(stdout)["count"], 2)

    def test_multicolumn_blank_lines_are_not_data_rows(self):
        count_report = self.report("maximum is 2", name="count.txt")
        sum_report = self.report("maximum is 3", name="sum.txt")
        variants = (
            ("middle-lf.csv", "name,score\na,1\n\nb,2\n"),
            ("trailing-lf.csv", "name,score\na,1\nb,2\n\n"),
            ("middle-crlf.csv", "name,score\r\na,1\r\n\r\nb,2\r\n"),
            ("trailing-crlf.csv", "name,score\r\na,1\r\nb,2\r\n\r\n"),
        )
        for name, text in variants:
            source = self.root / name
            source.write_text(text, encoding="utf-8", newline="")
            with self.subTest(name=name, selector="count-rows"):
                code, stdout, _ = run_cli(
                    [
                        source,
                        count_report,
                        "--operation",
                        "count",
                        "--pattern",
                        r"maximum is (?P<value>\d+)",
                        "--json",
                    ]
                )
                self.assertEqual(code, 0, stdout)
                self.assertEqual(json.loads(stdout)["count"], 2)
            with self.subTest(name=name, selector="count-column"):
                code, stdout, _ = run_cli(
                    [
                        source,
                        count_report,
                        "--column",
                        "score",
                        "--operation",
                        "count",
                        "--pattern",
                        r"maximum is (?P<value>\d+)",
                        "--json",
                    ]
                )
                self.assertEqual(code, 0, stdout)
                self.assertEqual(json.loads(stdout)["count"], 2)
            with self.subTest(name=name, selector="sum-column"):
                code, stdout, _ = run_cli(
                    [
                        source,
                        sum_report,
                        "--column",
                        "score",
                        "--operation",
                        "sum",
                        "--pattern",
                        REPORT_PATTERN,
                        "--json",
                    ]
                )
                self.assertEqual(code, 0, stdout)
                self.assertEqual(json.loads(stdout)["computed"], "3")

    def test_single_column_trailing_blank_line_fails_closed(self):
        source = self.root / "trailing.csv"
        source.write_text("score\n1\n2\n\n", encoding="utf-8")
        report = self.report("maximum is 2")
        for selector in (["--column", "score"], []):
            with self.subTest(selector=selector):
                code, stdout, _ = run_cli(
                    [
                        source,
                        report,
                        *selector,
                        "--operation",
                        "count",
                        "--pattern",
                        r"maximum is (?P<value>\d+)",
                        "--json",
                    ]
                )
                self.assertEqual(code, 1, stdout)
                result = json.loads(stdout)
                self.assertEqual(result["diagnostics"][0]["code"], "source-table-row")

    def test_single_column_crlf_blank_line_fails_closed(self):
        source = self.root / "crlf.csv"
        source.write_text("score\r\n1\r\n\r\n2\r\n", encoding="utf-8", newline="")
        report = self.report("maximum is 2")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "score",
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
                "--json",
            ]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "source-table-row")

        # A single CRLF terminating the last row is not a blank row.
        source.write_text("score\r\n1\r\n2\r\n", encoding="utf-8", newline="")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "score",
                "--operation",
                "count",
                "--pattern",
                r"maximum is (?P<value>\d+)",
                "--json",
            ]
        )
        self.assertEqual(code, 0, stdout)
        self.assertEqual(json.loads(stdout)["count"], 2)

    def test_source_extraction_from_a_cell(self):
        source = self.root / "data.csv"
        source.write_text(
            'measurement\n"diameter 0,3 mm"\n"diameter 12,0 mm"\n',
            encoding="utf-8",
        )
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            [
                source,
                report,
                "--column",
                "measurement",
                "--extract",
                rf"diameter {NUMBER} mm",
                "--group",
                "value",
                "--pattern",
                REPORT_PATTERN,
            ]
        )
        self.assertEqual(code, 0, stdout)


    def test_source_group_without_extract_fails_closed(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                self.base_args(source, report)
                + ["--group", "value", "--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-group")

    def test_pointer_on_csv_fails_closed(self):
        source = self.root / "data.csv"
        source.write_text("diameter\n12,0\n", encoding="utf-8")
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                [
                    source,
                    report,
                    "--column",
                    "diameter",
                    "--pointer",
                    "/items",
                    "--pattern",
                    REPORT_PATTERN,
                    "--json",
                ]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-selector")

    def test_column_on_json_fails_closed(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                self.base_args(source, report)
                + ["--column", "diameter", "--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "source-selector")


class ReportTests(CliTestCase):
    def setUp(self):
        super().setUp()
        self.source = self.source_json({"items": ["12,0"]})

    def test_ambiguous_claim_fails_closed(self):
        report = self.report("maximum is 12,0 and maximum is 12,0")
        result = json.loads(run_cli(self.base_args(self.source, report) + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "ambiguous-claim")

    def test_missing_claim_fails_closed(self):
        report = self.report("nothing here")
        result = json.loads(run_cli(self.base_args(self.source, report) + ["--json"])[1])
        self.assertEqual(result["diagnostics"][0]["code"], "claim-not-found")

    def test_missing_group_fails_closed(self):
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                self.base_args(self.source, report)
                + ["--claim-group", "missing", "--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "claim-unparsed")

    def test_nonparticipating_group_fails_closed(self):
        report = self.report("maximum")
        result = json.loads(
            run_cli(
                self.base_args(
                    self.source,
                    report,
                    pattern=rf"maximum(?: is {NUMBER})?",
                )
                + ["--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "claim-unparsed")

    def test_report_digest_mismatch_fails_closed(self):
        report = self.report("maximum is 12,0")
        result = json.loads(
            run_cli(
                self.base_args(self.source, report)
                + ["--report-sha256", "f" * 64, "--json"]
            )[1]
        )
        self.assertEqual(result["diagnostics"][0]["code"], "report-digest-mismatch")

    def test_non_ascii_group_like_argument_is_not_an_index(self):
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            self.base_args(self.source, report)
            + ["--claim-group", "\u00b2", "--json"]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "claim-unparsed")

        code, stdout, _ = run_cli(
            self.base_args(self.source, report)
            + ["--extract", r"(?P<value>\S+)", "--group", "\u00b2", "--json"]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "source-unparsed")

    def test_unicode_decimal_digit_is_not_a_group_index(self):
        report = self.report("maximum 12,0 is 12,0")
        pattern = r"(?P<selected>[0-9,]+) is (?P<value>[0-9,]+)"
        code, stdout, _ = run_cli(
            self.base_args(self.source, report, pattern=pattern)
            + ["--claim-group", "\u0661", "--json"]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "claim-unparsed")

        code, stdout, _ = run_cli(
            self.base_args(self.source, report, pattern=pattern)
            + ["--extract", r"(?P<selected>\S+)", "--group", "\u0661", "--json"]
        )
        self.assertEqual(code, 1, stdout)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "source-unparsed")


class CliTests(CliTestCase):
    def test_exit_codes_and_json_shape(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(self.base_args(source, report) + ["--json"])
        self.assertEqual(code, 0)
        result = json.loads(stdout)
        self.assertEqual(
            set(result),
            {
                "ok",
                "operation",
                "computed",
                "claimed",
                "count",
                "source",
                "source_sha256",
                "source_digest_checked",
                "report",
                "report_sha256",
                "report_digest_checked",
                "line",
                "column",
                "diagnostics",
            },
        )
        bad_report = self.report("maximum is 1,2", name="bad.txt")
        code, stdout, _ = run_cli(self.base_args(source, bad_report) + ["--json"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(stdout)["ok"])

    def test_require_hashes_rejects_missing_digests(self):
        source = self.source_json({"items": ["12,0"]})
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            self.base_args(source, report) + ["--require-hashes", "--json"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            json.loads(stdout)["diagnostics"][0]["code"], "missing-digest"
        )

    def test_missing_source_exits_nonzero(self):
        report = self.report("maximum is 12,0")
        code, stdout, _ = run_cli(
            [
                self.root / "missing.json",
                report,
                "--pointer",
                "/items",
                "--pattern",
                REPORT_PATTERN,
                "--json",
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stdout)["diagnostics"][0]["code"], "source-missing")

    def test_usage_error_exits_two(self):
        with self.assertRaises(SystemExit) as caught:
            claims.main(["only-source.json"])
        self.assertEqual(caught.exception.code, 2)


class DocumentedUsageTests(CliTestCase):
    def test_skill_example_patterns_match_a_non_final_line(self):
        skill_text = (SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8")
        patterns = re.findall(r"--pattern '([^']+)'", skill_text)
        self.assertGreaterEqual(len(patterns), 2)

        source = self.source_json({"items": ["3"]})
        report = self.report(
            "Intro\nThe maximum is 3\nTotal 6.75\nfooter\n"
        )
        for pattern in patterns:
            with self.subTest(pattern=pattern):
                code, stdout, _ = run_cli(
                    self.base_args(source, report, pattern=pattern) + ["--json"]
                )
                self.assertEqual(code, 0, stdout)
                result = json.loads(stdout)
                self.assertTrue(result["ok"])
                self.assertEqual(result["computed"], "3")


class SkillBundleTests(unittest.TestCase):
    def test_frontmatter_is_present_and_named(self):
        text = (SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        frontmatter = text.split("---", 2)[1]
        self.assertRegex(frontmatter, r"(?m)^name: artifact-verification$")
        self.assertRegex(frontmatter, r"(?m)^description: .+")
        self.assertIn("references/numerical-claim-checks.md", text)
        self.assertIn("authoritative", text.lower())
        self.assertIn("sha-256", text.lower())
        self.assertIn("subagent", text.lower())

    def test_reference_exists(self):
        reference = SKILL_ROOT / "references" / "numerical-claim-checks.md"
        self.assertTrue(reference.is_file())
        text = reference.read_text(encoding="utf-8")
        self.assertIn("provenance", text.lower())
        self.assertIn("manifest", text.lower())
        self.assertIn("CSV", text)

    def test_reference_documents_surrounding_and_internal_whitespace(self):
        self.assertEqual(claims.parse_decimal_token(" 5 "), Decimal("5"))
        with self.assertRaises(claims.CheckError) as caught:
            claims.parse_decimal_token("1 000")
        self.assertEqual(caught.exception.diagnostic.code, "invalid-decimal")
        text = (
            SKILL_ROOT / "references" / "numerical-claim-checks.md"
        ).read_text(encoding="utf-8").lower()
        self.assertIn("surrounding whitespace is stripped", text)
        self.assertIn("internal whitespace", text)

    def test_reference_documents_ascii_group_indexes(self):
        text = (
            SKILL_ROOT / "references" / "numerical-claim-checks.md"
        ).read_text(encoding="utf-8").lower()
        self.assertIn("ascii decimal digits", text)
        self.assertIn("non-ascii digits", text)

    def test_example_uses_only_the_standard_library(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        allowed = {
            "__future__",
            "argparse",
            "csv",
            "dataclasses",
            "decimal",
            "hashlib",
            "io",
            "json",
            "pathlib",
            "re",
        }
        self.assertEqual(imported - allowed, set())

    def test_no_absolute_home_paths_or_domain_text_are_embedded(self):
        own_test_file = Path(__file__).name
        suspicious = {
            "absolute home path": re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+/"),
            "Windows drive path": re.compile(r"\b[A-Za-z]:[\\\\/]"),
            "Cyrillic text": re.compile(r"[\u0400-\u04FF]"),
        }
        for path in SKILL_ROOT.rglob("*"):
            if (
                path.is_file()
                and "__pycache__" not in path.parts
                and path.name != own_test_file
            ):
                text = path.read_text(encoding="utf-8")
                for label, pattern in suspicious.items():
                    with self.subTest(path=path.name, marker=label):
                        self.assertIsNone(pattern.search(text))


if __name__ == "__main__":
    unittest.main()
