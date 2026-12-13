"""Measure persisted record fidelity on a frozen 300-record synthetic corpus."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sqlalchemy import create_engine, event, func, select
from sqlalchemy.orm import Session

from app.importers import ImportValidationError
from app.models import (Asset, Base, Finding, ImportBatch, Observation,
                        ObservationSourceMetadata, Vulnerability)
from app.services import create_assessment, import_findings

CORPUS = Path(__file__).resolve().parents[1] / "sample_data/ingestion_accuracy"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def identity(record):
    return record["asset"], record["external_key"], record["location"]


def finding_identity(finding):
    return finding.asset.identity_key, finding.vulnerability.external_key, finding.location


def snapshot(db):
    return {model.__tablename__: db.scalar(select(func.count()).select_from(model))
            for model in (Asset, Vulnerability, Finding, ImportBatch, Observation,
                          ObservationSourceMetadata)}


def compare_record(db, expected, observation, source, assessment_id):
    finding = observation.finding
    vuln = finding.vulnerability
    actual = {
        "asset": finding.asset.identity_key, "external_key": vuln.external_key,
        "title": vuln.title, "cve": vuln.cve,
        "description": vuln.description, "remediation": vuln.remediation,
        "location": finding.location, "severity": finding.severity,
        "reported_severity": observation.reported_severity,
        "cvss_score": observation.cvss_score, "cvss_version": observation.cvss_version,
        "cvss_vector": observation.cvss_vector, "cwe": observation.cwe,
        "evidence": observation.evidence,
    }
    if expected["detected_at"] is not None:
        actual["detected_at"] = observation.detected_at.isoformat()
    differences = []
    for field, value in actual.items():
        if value != expected[field]:
            differences.append({"field": field, "expected": expected[field], "actual": value})
    for field in ("reported_severity", "cvss_score", "cvss_version", "cvss_vector", "cwe"):
        if getattr(finding, field) != expected[field]:
            differences.append({"field": "finding." + field, "expected": expected[field],
                                "actual": getattr(finding, field)})
    meta = db.get(ObservationSourceMetadata, observation.id)
    metadata = json.loads(meta.source_data) if meta else {}
    for key, value in expected["metadata"].items():
        if metadata.get(key) != value:
            differences.append({"field": "metadata." + key, "expected": value,
                                "actual": metadata.get(key)})
    if expected["cvss_score"] is not None:
        ratings = metadata.get("cvss_base_ratings", [])
        if not any(r.get("score") == expected["cvss_score"]
                   and r.get("version") == expected["cvss_version"]
                   and (r.get("vector") or None) == expected["cvss_vector"] for r in ratings):
            differences.append({"field": "metadata.cvss_base_ratings", "expected": "supplied primary rating",
                                "actual": ratings})
    if (vuln.source != source or observation.batch.source != source
            or observation.batch.assessment_id != assessment_id):
        differences.append({"field": "provenance", "expected": [source, assessment_id],
                            "actual": [vuln.source, observation.batch.source, observation.batch.assessment_id]})
    if finding.assigned_owner_id is not None or finding.status != "open":
        differences.append({"field": "initial_workflow", "expected": "unassigned/open",
                            "actual": [finding.assigned_owner_id, finding.status]})
    return differences


def evaluate(corpus=CORPUS):
    manifest = read_json(corpus / "manifest.json")
    assert manifest["version"] == 1
    assert len(manifest["sources"]) == 3 and manifest["valid_records"] == 300
    engine = create_engine("sqlite://")
    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
    Base.metadata.create_all(engine)
    results = []
    checks = []
    try:
        with Session(engine) as db:
            baseline = create_assessment(db, "Ingestion fidelity experiment", "Baseline")
            retest = create_assessment(db, "Ingestion fidelity experiment", "Retest")
            for spec in manifest["sources"]:
                source = spec["source"]
                raw = (corpus / spec["input"]).read_bytes()
                truth_raw = (corpus / spec["expected"]).read_bytes()
                truth = json.loads(truth_raw)
                expected = truth["records"]
                assert truth["source"] == source and truth["version"] == 1
                assert len(expected) == spec["valid_records"] == 100
                assert len({identity(r) for r in expected}) == len(expected)
                assert len({r["id"] for r in expected}) == len(expected)
                before = snapshot(db)
                first = import_findings(db, raw, spec["input"], source, baseline.id)
                observations = db.scalars(select(Observation).where(
                    Observation.batch_id == first.batch_id)).all()
                actual = {}
                for obs in observations:
                    actual.setdefault(finding_identity(obs.finding), []).append(obs)
                errors = []
                for record in expected:
                    matched = actual.pop(identity(record), [])
                    if len(matched) != 1:
                        diff = [{"field": "observation_cardinality", "expected": 1, "actual": len(matched)}]
                    else:
                        diff = compare_record(db, record, matched[0], source, baseline.id)
                    if diff:
                        errors.append({"id": record["id"], "differences": diff})
                unexpected = sum(len(v) for v in actual.values())
                correct = len(expected) - len(errors)
                after = snapshot(db)
                count_ok = (first.rows == first.findings_created == first.observations_created == 100
                            and first.duplicate_rows == first.reobserved == 0
                            and after["findings"] - before["findings"] == 100
                            and after["observations"] - before["observations"] == 100
                            and unexpected == 0)
                checks.append({"source": source, "check": "baseline_cardinality", "passed": count_ok})
                duplicate = import_findings(db, raw, spec["input"], source, baseline.id)
                checks.append({"source": source, "check": "exact_replay_idempotency",
                               "passed": duplicate.previously_imported and snapshot(db) == after})
                repeated = import_findings(db, raw, spec["input"], source, retest.id)
                later = snapshot(db)
                retest_obs = db.scalars(select(Observation).where(
                    Observation.batch_id == repeated.batch_id)).all()
                retest_index = {}
                for obs in retest_obs:
                    retest_index.setdefault(finding_identity(obs.finding), []).append(obs)
                baseline_ids = {finding_identity(o.finding): o.finding_id for o in observations}
                retest_errors = []
                for record in expected:
                    key = identity(record)
                    matched = retest_index.pop(key, [])
                    if len(matched) != 1:
                        diff = [{"field": "retest_cardinality", "expected": 1, "actual": len(matched)}]
                    else:
                        diff = compare_record(db, record, matched[0], source, retest.id)
                        if matched[0].finding_id != baseline_ids.get(key):
                            diff.append({"field": "finding_identity_preservation", "expected": baseline_ids.get(key),
                                         "actual": matched[0].finding_id})
                    if diff:
                        retest_errors.append({"id": record["id"], "differences": diff})
                retest_ok = (repeated.reobserved == repeated.observations_created == 100
                             and repeated.findings_created == repeated.assets_created == 0
                             and later["findings"] == after["findings"]
                             and later["observations"] == after["observations"] + 100
                             and not retest_errors and not retest_index)
                checks.append({"source": source, "check": "retest_fidelity_and_history", "passed": retest_ok})
                bad = (b'{"template-id":"invalid","host":"https://example.test","info":{"name":"bad","classification":{"cvss-score":11}}}\n'
                       if source == "nuclei_jsonl" else
                       b"asset,title,severity,cvss_score\nexample.test,bad,High,11\n")
                # Include a valid corpus before the invalid record to verify atomic rejection.
                if source == "nuclei_jsonl":
                    mixed = raw + bad
                else:
                    # Reuse the complete original CSV and add an overlong malformed row.
                    mixed = raw + b",".join([b"invalid"] * 50) + b"\n"
                for name, invalid in (("invalid_only", bad), ("valid_then_invalid", mixed)):
                    old = snapshot(db)
                    rejected = False
                    try:
                        import_findings(db, invalid, "invalid.input", source, baseline.id)
                    except ImportValidationError:
                        rejected = True
                    checks.append({"source": source, "check": name + "_atomic_rejection",
                                   "passed": rejected and snapshot(db) == old})
                results.append({"source": source, "input_sha256": sha(raw), "expected_sha256": sha(truth_raw),
                                "valid_records": len(expected), "correct_records": correct,
                                "incorrect_records": len(errors), "unexpected_observations": unexpected,
                                "accuracy": correct / len(expected), "errors": errors,
                                "retest_errors": retest_errors})
            final = snapshot(db)
            checks.append({"source": "combined", "check": "shared_assets_and_source_isolation",
                           "passed": final["assets"] == manifest["expected_assets"]
                           and final["findings"] == 300 and final["observations"] == 600
                           and final["import_batches"] == 6})
    finally:
        engine.dispose()
    total = sum(r["valid_records"] for r in results)
    correct = sum(r["correct_records"] for r in results)
    meets = (correct / total >= .95 and all(r["accuracy"] >= .95 for r in results)
             and all(c["passed"] for c in checks))
    return {"scope": manifest["scope"], "manifest_sha256": sha((corpus / "manifest.json").read_bytes()),
            "aggregate": {"valid_records": total, "correct_records": correct,
                          "incorrect_records": total - correct, "accuracy": correct / total,
                          "meets_target": meets},
            "sources": results, "integrity_checks": checks, "final_counts": final,
            "limitations": "Synthetic stratified corpus, not independently labeled operational exports. "
                           "Repeated scenario families are not independent statistical samples. "
                           "Only the three supported core formats and declared field contract are measured."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=CORPUS)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-target", action="store_true", help="Require 95 percent record accuracy and integrity checks")
    args = parser.parse_args()
    report = evaluate(args.corpus)
    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output)
    print(output, end="")
    if args.require_target and not report["aggregate"]["meets_target"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
