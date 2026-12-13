"""Evaluate all cross-source pairs in a frozen, curated synthetic challenge set."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import statistics
import time
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, joinedload

from app.asset_identity import review_identity
from app.correlation import find_candidates
from app.models import Asset, Base, Finding, UserAccount
from app.services import create_assessment, import_findings

DEFAULT_FIXTURE = Path(__file__).resolve().parents[1] / "sample_data/correlation_challenge.json"
SOURCES = ("generic_csv", "nessus_csv")
FIELDS = ("id", "source", "asset", "title", "cve", "port", "protocol", "path", "issue")
# Version 2 is a frozen fixture schema, independent of subsequent import extensions.
CONTEXT_FIELDS = ("component_instance", "affected_object", "weakness_id", "correlation_scope")


def _csv(rows, *, include_context=False):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    header = ("Asset", "Finding", "Severity", "Plugin ID", "CVE", "Port", "Protocol", "Path", "CVSS Score", "CVSS Version")
    writer.writerow(header + CONTEXT_FIELDS if include_context else header)
    for row in rows:
        fields = [row["asset"], row["title"], "High", row["id"],
                  row["cve"], row["port"], row["protocol"], row["path"], "8.1", "3.1"]
        if include_context:
            fields.extend(row[key] for key in CONTEXT_FIELDS)
        writer.writerow(fields)
    return output.getvalue().encode("utf-8")


def _metrics(tp, fp, fn, tn):
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    return {
        "confusion": dict(tp=tp, fp=fp, fn=fn, tn=tn),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0,
        "meets_90_percent_precision_and_recall": precision >= .9 and recall >= .9,
    }


def evaluate(fixture: Path = DEFAULT_FIXTURE, runs: int = 1, *, confirm_aliases: bool = False, without_context: bool = False):
    if not 1 <= runs <= 5:
        raise ValueError("runs must be 1..5")
    raw = fixture.read_bytes()
    data = json.loads(raw)
    expected_fields = {1: FIELDS, 2: FIELDS + CONTEXT_FIELDS}.get(data["version"])
    if expected_fields is None or tuple(data["fields"]) != expected_fields:
        raise ValueError("Unsupported challenge fixture")
    include_context = data["version"] == 2 and not without_context
    rows = [dict(zip(expected_fields, row, strict=True)) for row in data["rows"]]
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate challenge identifiers")
    if any(not row["issue"] or row["source"] not in SOURCES for row in rows):
        raise ValueError("Invalid source or missing issue label")
    left, right = ([r for r in rows if r["source"] == source] for source in SOURCES)
    if not left or not right:
        raise ValueError("Both sources are required")
    truth = {(a["id"], b["id"]) for a in left for b in right if a["issue"] == b["issue"]}
    universe = {(a["id"], b["id"]) for a in left for b in right}
    imports, timings = [], []
    reports = []
    for _ in range(runs):
        engine = create_engine("sqlite://")
        try:
            Base.metadata.create_all(engine)
            with Session(engine, expire_on_commit=False) as db:
                assessment = create_assessment(db, "Synthetic challenge", "Cross-source evaluation")
                start = time.perf_counter()
                for source, source_rows in zip(SOURCES, (left, right)):
                    import_findings(db, _csv(source_rows, include_context=include_context), f"{source}.csv", source, assessment.id)
                imports.append((time.perf_counter() - start) * 1000)
                findings = db.scalars(select(Finding).options(joinedload(Finding.vulnerability))).all()
                lookup = {(f.vulnerability.source, f.vulnerability.external_key): f for f in findings}
                by_id = {r["id"]: lookup[(r["source"], "plugin:" + r["id"].lower())] for r in rows}
                if len(findings) != len(rows) or len({f.id for f in by_id.values()}) != len(rows):
                    raise ValueError("Challenge records did not import one-to-one")
                if confirm_aliases:
                    reviewer = UserAccount(username="challenge-reviewer", name="Synthetic inventory reviewer",
                                           email="challenge@example.test", password_hash="not-used")
                    db.add(reviewer)
                    db.commit()
                    assets = {a.identity_key: a.id for a in db.scalars(select(Asset))}
                    for a, b in data["verified_identity_links"]:
                        review_identity(db, assets[a], assets[b], reviewer.id, "confirm",
                                        "Verified by separate synthetic inventory evidence.")
                reverse = {f.id: identifier for identifier, f in by_id.items()}
                predicted, high = set(), set()
                start = time.perf_counter()
                for a in left:
                    for candidate in find_candidates(db, by_id[a["id"]].id):
                        pair = (a["id"], reverse[candidate.finding.id])
                        if pair not in universe:
                            raise ValueError("Candidate outside cross-source evaluation universe")
                        predicted.add(pair)
                        if candidate.confidence == "High":
                            high.add(pair)
                timings.append((time.perf_counter() - start) * 1000)
                def score(matches):
                    return _metrics(len(matches & truth), len(matches - truth),
                                    len(truth - matches), len(universe - (matches | truth)))
                report = {
                    "all_candidates": score(predicted),
                    "high_confidence_only": score(high),
                    "false_positives": [list(pair) for pair in sorted(predicted - truth)],
                    "false_negatives": [list(pair) for pair in sorted(truth - predicted)],
                }
                reports.append(report)
        finally:
            engine.dispose()
    if any(report != reports[0] for report in reports):
        raise RuntimeError("Non-reproducible challenge predictions")
    return {
        "fixture_version": data["version"],
        "fixture_sha256": hashlib.sha256(raw).hexdigest(),
        "identity_scenario": "verified synthetic links" if confirm_aliases else "unassisted",
        "structured_context": "included" if include_context else "not supplied",
        "records": len(rows),
        "reference_findings": len(left),
        "candidate_findings": len(right),
        "labeled_pairs": len(universe),
        "positive_pairs": len(truth),
        "candidate_limit": 10,
        "runs": runs,
        **reports[0],
        "median_import_ms": round(statistics.median(imports), 2),
        "median_candidate_eval_ms": round(statistics.median(timings), 2),
        "limitations": "Curated developer-authored synthetic labels, not independent or representative field truth. "
                       "All generic-to-Nessus pairs evaluated at the normal UI candidate limit. "
                       "No label is imported as scanner evidence. Identity review time excluded.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--confirm-aliases", action="store_true")
    parser.add_argument("--without-context", action="store_true", help="Omit enrichment fields without altering labels")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = json.dumps(evaluate(args.fixture, args.runs, confirm_aliases=args.confirm_aliases,
                                 without_context=args.without_context), indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report)
    print(report)


if __name__ == "__main__":
    main()
