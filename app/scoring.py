"""Normalize supplied CVSS base ratings; never fabricate or recalculate scores."""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import re

from app.importers import ImportValidationError

VERSIONS = ("4.0", "3.1", "3.0", "3.x", "2.0", "Unspecified")
MISSING = {"", "n/a", "na", "none", "null", "not available", "-"}


def missing(value):
    return value is None or isinstance(value, str) and value.strip().lower() in MISSING


def normalize_cwes(raw):
    """Retain explicit complete CWE identifiers; no guessing from titles."""
    return ", ".join(dict.fromkeys(re.findall(r"\bCWE-[1-9][0-9]*\b", str(raw or "").upper())))


def numeric_cwes(raw):
    """Only for source fields explicitly defined as CWE identifiers."""
    if isinstance(raw, str) and re.fullmatch(r"[0-9,;\s]+", raw):
        raw = re.split(r"[,;\s]+", raw.strip())
    if not isinstance(raw, (list, tuple)):
        raw = [raw]
    values = []
    for value in raw:
        if isinstance(value, dict):
            value = value.get("name") or value.get("id")
        if isinstance(value, (int, str)) and not isinstance(value, bool) and re.fullmatch(r"[1-9][0-9]*", str(value).strip()):
            value = "CWE-" + str(value).strip()
        values.append(value)
    return normalize_cwes(values)


def normalize_version(value):
    if missing(value):
        return "Unspecified"
    v = str(value).strip().lower().replace("cvss", "").strip(" :").lstrip("v").strip()
    v = {"2": "2.0", "3": "3.x", "4": "4.0"}.get(v, v)
    if v not in VERSIONS[:-1] and v != "unspecified":
        raise ImportValidationError("Unsupported CVSS version")
    return "Unspecified" if v == "unspecified" else v


def vector_text(raw):
    if isinstance(raw, dict):
        raw = raw.get("raw")
    if missing(raw):
        return ""
    if not isinstance(raw, str) or len(raw) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ImportValidationError("Invalid CVSS vector field")
    return raw.strip()


def normalize_rating(score, version=None, vector=None, source_field=""):
    """Validate numeric base score and version consistency, not vector arithmetic."""
    vector = vector_text(vector)
    v = normalize_version(version)
    match = re.match(r"^(?:CVSS:)?([234]\.[01])/", vector, re.I)
    if vector.upper().startswith("CVSS2#"):
        if v not in {"Unspecified", "2.0"}:
            raise ImportValidationError("CVSS vector version conflicts with score version")
        v = "2.0"
    if match:
        inferred = normalize_version(match.group(1))
        if v not in {"Unspecified", inferred} and not (v == "3.x" and inferred.startswith("3.")):
            raise ImportValidationError("CVSS vector version conflicts with score version")
        v = inferred
    if missing(score):
        if vector:
            # Vector-only evidence is retained in raw metadata, not used as a score.
            return None
        return None
    if isinstance(score, bool) or not isinstance(score, (str, int, float, Decimal)):
        raise ImportValidationError("CVSS base score must be numeric")
    try:
        number = Decimal(str(score).strip())
        if not number.is_finite() or not 0 <= number <= 10 or number != number.quantize(Decimal("0.1")):
            raise ValueError
    except (InvalidOperation, ValueError):
        raise ImportValidationError("CVSS base score must be 0.0–10.0 with at most one decimal place") from None
    return {"score": float(number), "version": v, "vector": vector, "source_field": source_field}


def derived_severity(score, version):
    if score is None or version not in {"3.x", "3.0", "3.1", "4.0"}:
        return None
    if score == 0:
        return "Informational"  # FIRST's None, mapped to the application's category.
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


@dataclass(frozen=True)
class Scoring:
    score: float | None = None
    version: str | None = None
    vector: str = ""
    cwe: str = ""
    ratings: tuple[dict, ...] = ()


def scoring(candidates, cwe=None, *, required=True):
    ratings = []
    for score, version, vector, field in candidates:
        rating = normalize_rating(score, version, vector, field)
        if rating is not None:
            ratings.append(rating)
    if not ratings:
        if required:
            raise ImportValidationError("CVSS base score is required (supply a source score, including explicit 0.0 if applicable)")
        return Scoring(cwe=numeric_cwes(cwe))
    # Prefer newest explicitly identified standard; never relabel an unversioned score.
    seen_versions = {}
    for rating in ratings:
        v = rating["version"]
        if v in seen_versions and seen_versions[v] != rating["score"]:
            raise ImportValidationError("Conflicting CVSS base scores for the same version")
        seen_versions[v] = rating["score"]
    ratings.sort(key=lambda r: (VERSIONS.index(r["version"]), not bool(r["vector"])))
    primary = ratings[0]
    return Scoring(primary["score"], primary["version"], primary["vector"],
                   numeric_cwes(cwe), tuple(ratings))


def csv_scoring(field):
    candidates = [(field("cvss_score"), field("cvss_version"), field("cvss_vector"), "CVSS base score")]
    for version, key in (("4.0", "cvss4"), ("3.1", "cvss31"), ("3.0", "cvss30"), ("3.x", "cvss3"), ("2.0", "cvss2")):
        candidates.append((field(key + "_score"), version, field(key + "_vector"), key + " base score"))
    return scoring(candidates, field("cwe"))


def nuclei_scoring(classification):
    return scoring([(classification.get("cvss-score"), None, classification.get("cvss-metrics"), "info.classification.cvss-score")],
                   classification.get("cwe-id"), required=False)


def tenable_scoring(plugin):
    candidates = [(plugin.get("cvss_base_score"), "2.0", plugin.get("cvss_vector") or plugin.get("cvss_base_vector"), "plugin.cvss_base_score")]
    for key, version in (("cvss3", "3.x"), ("cvss4", "4.0")):
        candidates.append((plugin.get(key + "_base_score"), version,
                           plugin.get(key + "_vector") or plugin.get(key + "_base_vector"), "plugin." + key + "_base_score"))
    return scoring(candidates, plugin.get("cwe"))


def plextrac_scoring(item):
    candidates = [(item.get("cvss_score"), item.get("cvss_version"), item.get("cvss_vector"), "normalized cvss_score")]
    fields = item.get("fields")
    legacy = fields.get("scores", {}) if isinstance(fields, dict) else {}
    if isinstance(legacy, dict):
        for key, version in (("cvss", "2.0"), ("cvss3", "3.x"), ("cvss4", "4.0")):
            entry = legacy.get(key)
            if isinstance(entry, dict):
                candidates.append((entry.get("value"), version, entry.get("calculation"), "fields.scores." + key))
    risk = item.get("risk_score")
    # Explicit version-keyed objects; do not treat likelihood × impact as CVSS.
    if isinstance(risk, dict):
        versions = {"cvss": "2.0", "cvss2": "2.0", "cvss20": "2.0",
                    "cvss3": "3.x", "cvss30": "3.0", "cvss31": "3.1",
                    "cvss4": "4.0", "cvss40": "4.0"}
        for key, entry in risk.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower()).replace("cvssv", "cvss")
            version = versions.get(normalized)
            if version and isinstance(entry, dict):
                value = entry.get("base_score", entry.get("baseScore", entry.get("value", entry.get("score"))))
                vector = entry.get("vector", entry.get("vectorString", entry.get("calculation")))
                candidates.append((value, version, vector, "risk_score." + str(key)))
    identifiers = item.get("common_identifiers")
    return scoring(candidates, identifiers.get("CWE") if isinstance(identifiers, dict) else item.get("cwe"))


def score_columns(record):
    value = record.scoring
    return dict(cvss_score=value.score, cvss_version=value.version, cvss_vector=value.vector or None,
                cwe=value.cwe or None, reported_severity=record.reported_severity)


def metadata_with_scoring(record):
    metadata = dict(record.source_metadata)
    if record.scoring.ratings:
        metadata["cvss_base_ratings"] = list(record.scoring.ratings)
    return metadata
