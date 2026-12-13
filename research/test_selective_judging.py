import unittest
from unittest.mock import patch

import selective_judging as replay


class SelectiveJudgingTests(unittest.TestCase):
    def test_baseline_and_productive_controls(self):
        rows = replay.replay()
        self.assertEqual(replay.metrics(rows, "deterministic"),
                         {"tp": 3, "fp": 2, "fn": 0, "tn": 3})
        self.assertTrue(all(row["judgment"] is None for row in rows))

    def test_semantics_only_for_ambiguous_evidence(self):
        with patch.object(replay, "consult", return_value="uncertain") as consult:
            rows = replay.replay("unused")
        self.assertEqual(consult.call_count, 5)
        self.assertEqual(replay.metrics(rows, "selective"),
                         replay.metrics(rows, "deterministic"))

    def test_labels_and_locations_are_not_sent(self):
        payload = replay.consult_payload(replay.EPISODES[0])
        self.assertEqual(set(payload), {"kind", "question", "options", "context"})
        self.assertNotIn(replay.EPISODES[0].location, str(payload))

    def test_external_endpoint_is_rejected(self):
        with self.assertRaises(ValueError):
            replay.consult("https://example.com", replay.EPISODES[0])

    def test_redirect_is_denied(self):
        self.assertIsNone(replay.NoRedirect().redirect_request(
            None, None, 307, "Redirect", {}, "https://example.com"))


if __name__ == "__main__":
    unittest.main()
