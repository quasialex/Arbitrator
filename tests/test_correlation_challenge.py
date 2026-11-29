"""Freeze the evaluation universe and ensure failure cases remain visible."""
import pytest
from scripts.evaluate_correlation_challenge import evaluate


@pytest.mark.parametrize("assisted,expected,missed", [
    (False, {"tp": 8, "fp": 2, "fn": 4, "tn": 226},
     [["a05", "b08"], ["a07", "b12"], ["a08", "b14"], ["a11", "b18"]]),
    (True, {"tp": 9, "fp": 2, "fn": 3, "tn": 226},
     [["a07", "b12"], ["a08", "b14"], ["a11", "b18"]]),
])
def test_challenge_reports_all_pairs_and_diagnostic_errors(assisted, expected, missed):
    report = evaluate(runs=2, confirm_aliases=assisted)
    assert report["records"] == 32
    assert report["labeled_pairs"] == 240
    assert report["positive_pairs"] == 12
    assert report["all_candidates"]["confusion"] == expected
    assert report["false_positives"] == [["a07", "b13"], ["a09", "b16"]]
    assert report["false_negatives"] == missed
    assert report["high_confidence_only"]["confusion"] == {"tp": 3, "fp": 0, "fn": 9, "tn": 228}
    assert not report["all_candidates"]["meets_90_percent_precision_and_recall"]
    assert report["fixture_sha256"] == "b14f8c3da07a1e593f9b2e77fb82d429e827c6f9b96ed4d8d0236815620cb3b0"


def test_challenge_does_not_hide_unknown_aliases_in_assisted_mode():
    report = evaluate(confirm_aliases=True)
    assert ["a11", "b18"] in report["false_negatives"]
    assert report["identity_scenario"] == "verified synthetic links"
