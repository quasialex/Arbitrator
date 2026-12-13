"""Optional organization-normalized source evidence, never an identity authority."""
from __future__ import annotations

import json
import re

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.models import Observation, ObservationSourceMetadata

FIELDS = ("component_instance", "affected_object", "weakness_id", "correlation_scope",
          "service_mapping_ref", "service_port_pair")


def normalize_context(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    result = {}
    for key in FIELDS:
        value = raw.get(key)
        if not isinstance(value, str):
            continue
        value = value.strip()
        if not value or len(value) > 160 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            continue
        if key == "weakness_id":
            value = value.upper()
            if not re.fullmatch(r"CWE-[1-9][0-9]{0,5}", value):
                continue
        elif key == "correlation_scope":
            value = value.lower()
            if value not in {"component", "endpoint"}:
                continue
        elif key == "service_port_pair":
            if not re.fullmatch(r"[0-9]{1,5}, *[0-9]{1,5}", value):
                continue
            ports = sorted(map(int, value.split(",")))
            if ports[0] == ports[1] or not 1 <= ports[0] < ports[1] <= 65535:
                continue
            value = ",".join(map(str, ports))
        result[key] = value
    return result


def latest_contexts(session: Session, finding_ids: list[int]) -> dict[int, dict[str, str]]:
    """Use consensus across observations in the latest imported batch only.

    Missing, malformed or conflicting context cannot silently inherit older
    evidence. Chunk IDs to remain within SQLite's parameter limits.
    """
    result = {}
    for start in range(0, len(finding_ids), 400):
        ids = finding_ids[start:start + 400]
        latest = (
            select(Observation.finding_id.label("finding_id"),
                   func.max(Observation.batch_id).label("batch_id"))
            .where(Observation.finding_id.in_(ids))
            .group_by(Observation.finding_id)
            .subquery()
        )
        query = (
            select(Observation.finding_id, ObservationSourceMetadata.source_data)
            .select_from(Observation)
            .join(latest, (Observation.finding_id == latest.c.finding_id)
                          & (Observation.batch_id == latest.c.batch_id))
            .outerjoin(ObservationSourceMetadata,
                       ObservationSourceMetadata.observation_id == Observation.id)
        )
        values = {}
        for finding_id, raw in session.execute(query):
            try:
                metadata = json.loads(raw) if raw else {}
            except (TypeError, ValueError):
                metadata = {}
            context = normalize_context(metadata.get("correlation_context")) if isinstance(metadata, dict) else {}
            values.setdefault(finding_id, []).append(context)
        for finding_id, contexts in values.items():
            if contexts[0] and all(context == contexts[0] for context in contexts):
                result[finding_id] = contexts[0]
    return result


def context_conflict(left: dict, right: dict) -> bool:
    """Only explicitly populated comparable identifiers can contradict."""
    return any(left.get(key) and right.get(key) and left[key] != right[key]
               for key in ("component_instance", "affected_object", "weakness_id"))


def shared_field(left: dict, right: dict, key: str) -> bool:
    return bool(left.get(key) and left.get(key) == right.get(key))


def same_component_scope(left: dict, right: dict) -> bool:
    return (left.get("correlation_scope") == right.get("correlation_scope") == "component"
            and shared_field(left, right, "component_instance"))


def shared_structured_issue(left: dict, right: dict) -> bool:
    return (shared_field(left, right, "correlation_scope")
            and all(shared_field(left, right, key) for key in
                    ("component_instance", "affected_object", "weakness_id")))


def shared_service_mapping(left: dict, right: dict, left_location: tuple[str, str, str],
                           right_location: tuple[str, str, str]) -> bool:
    """Match an explicitly supplied pair of listeners, never infer topology.

    These are organization-normalized claims with an external evidence reference,
    not independently verified network configuration or an identity authority.
    """
    left_port, left_protocol, left_path = left_location
    right_port, right_protocol, right_path = right_location
    if not (left_port.isdecimal() and right_port.isdecimal() and
            left_protocol == right_protocol and left_protocol in {"tcp", "udp"}):
        return False
    ports = sorted((int(left_port), int(right_port)))
    if not 1 <= ports[0] < ports[1] <= 65535:
        return False
    pair = ",".join(map(str, ports))
    return (
        shared_structured_issue(left, right)
        and shared_field(left, right, "service_mapping_ref")
        and left.get("service_port_pair") == right.get("service_port_pair") == pair
        and left_path == right_path
        and (bool(left_path) or left.get("correlation_scope") == "component")
    )
