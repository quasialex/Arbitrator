"""Supplementary instance-correlation evaluation of the released algorithm.

Each pair runs in an isolated database. Labels are authored before execution;
missing topology is a limitation, not a reason to reinterpret ground truth.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.correlation import find_candidates
from app.models import Base, Finding
from app.services import import_findings
from scripts.evaluate_correlation_challenge import _metrics

FIXTURE = Path(__file__).resolve().parents[1] / "sample_data/identifier_correlation_challenge.json"
FIELDS = ("asset", "title", "cve", "port", "protocol", "path",
          "component_instance", "affected_object", "weakness_id", "correlation_scope")


def csv_payload(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=(*FIELDS, "plugin_id", "severity",
                                                "cvss_score", "cvss_version", "evidence"))
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return stream.getvalue().encode()


def evaluate_pair(case):
    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with Session(engine, expire_on_commit=False) as db:
            ids = []
            for side, source in (("left", "generic_csv"), ("right", "nessus_csv")):
                row = dict(case[side], plugin_id=side, severity="High",
                           cvss_score=8.1, cvss_version="3.1", evidence="Fictional evidence")
                stats = import_findings(db, csv_payload([row]), side + ".csv", source)
                if stats.findings_created != 1 or stats.observations_created != 1:
                    raise RuntimeError("Pair import failed to preserve independent findings")
                ids.append(db.scalar(select(Finding.id).order_by(Finding.id.desc()).limit(1)))
            predictions = []
            for reference, peer in (ids, ids[::-1]):
                candidates = find_candidates(db, reference)
                predictions.append([c for c in candidates if c.finding.id == peer])
            if bool(predictions[0]) != bool(predictions[1]):
                raise RuntimeError("Asymmetric candidate presence in " + case["id"])
            left, right = [db.get(Finding, i) for i in ids]
            if left.id == right.id or len(left.observations) != 1 or len(right.observations) != 1:
                raise RuntimeError("Candidate evaluation altered finding history")
            count = int(bool(case["left"]["cve"])) + int(bool(case["right"]["cve"]))
            group = ("neither_cve", "mixed_cve", "both_cve")[count]
            return {
                "id": case["id"], "group": group,
                "expected_same_instance": case["expected_same_instance"],
                "candidate": bool(predictions[0]),
                "confidence": predictions[0][0].confidence if predictions[0] else None,
                "reason": predictions[0][0].reason if predictions[0] else None,
                "ground_truth_rationale": case["rationale"],
                "hard_safety": case["hard_safety"],
                "distinct_findings_preserved": True,
            }
    finally:
        engine.dispose()


def summarize(rows):
    tp = sum(r["candidate"] and r["expected_same_instance"] for r in rows)
    fp = sum(r["candidate"] and not r["expected_same_instance"] for r in rows)
    fn = sum(not r["candidate"] and r["expected_same_instance"] for r in rows)
    tn = len(rows) - tp - fp - fn
    result = _metrics(tp, fp, fn, tn)
    # Undefined denominators must not be presented as zero accuracy.
    if not tp + fp:
        result["precision"] = None
    if not tp + fn:
        result["recall"] = None
    if not tp + fp or not tp + fn:
        result["f1"] = None
    return dict(result, comparisons=len(rows),
                false_positive_rate=round(fp / (fp + tn), 4) if fp + tn else None,
                false_positives=[r["id"] for r in rows if r["candidate"] and not r["expected_same_instance"]],
                false_negatives=[r["id"] for r in rows if not r["candidate"] and r["expected_same_instance"]])


def evaluate(fixture=FIXTURE):
    raw = Path(fixture).read_bytes()
    data = json.loads(raw)
    if data["version"] != 1 or len({c["id"] for c in data["cases"]}) != len(data["cases"]):
        raise ValueError("Invalid fixture version or duplicate case ID")
    rows = [evaluate_pair(case) for case in data["cases"]]
    return {
        "fixture_sha256": hashlib.sha256(raw).hexdigest(),
        "scope": data["scope"],
        "aggregate": summarize(rows),
        "groups": {g: summarize([r for r in rows if r["group"] == g])
                   for g in ("both_cve", "neither_cve", "mixed_cve")},
        "hard_safety_violations": [r["id"] for r in rows if r["hard_safety"] and r["candidate"]],
        "cases": rows,
        "limitations": "Small developer-authored paired fixtures, not independent validation or field accuracy. "
                       "The candidate metric evaluates instance equivalence, not shared CVE type. "
                       "Ambiguous pairs and unrepresented port translation are retained as errors.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = json.dumps(evaluate(args.fixture), indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report)
    print(report, end="")


if __name__ == "__main__":
    main()
