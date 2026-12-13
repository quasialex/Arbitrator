"""Acceptance test for the fixed 300-record corpus; no parser-derived oracle."""
import pytest

from scripts.evaluate_ingestion_accuracy import evaluate


@pytest.fixture(scope="module")
def report():
    return evaluate()


def test_ingestion_corpus_target(report):
    assert report["aggregate"]["valid_records"] == 300
    assert report["aggregate"]["accuracy"] >= .95, report["sources"]
    assert report["aggregate"]["meets_target"], report["integrity_checks"]


@pytest.mark.parametrize("source", ["generic_csv", "nessus_csv", "nuclei_jsonl"])
def test_each_core_format_target(report, source):
    result = next(r for r in report["sources"] if r["source"] == source)
    assert result["valid_records"] == 100
    assert result["accuracy"] >= .95, result["errors"]
    assert not result["unexpected_observations"]
    assert not result["retest_errors"]
    assert all(c["passed"] for c in report["integrity_checks"] if c["source"] == source)


def test_combined_record_counts_and_integrity(report):
    assert all(c["passed"] for c in report["integrity_checks"]), report["integrity_checks"]
    assert report["final_counts"]["findings"] == 300
    assert report["final_counts"]["observations"] == 600
    assert report["final_counts"]["assets"] == 10
