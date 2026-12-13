"""Conservative cross-source correlation suggestions, never automatic merges.

The canonical per-source finding identities are deliberately unchanged. Different
scanner plugins are *candidates* for analyst review when evidence overlaps.
"""
from __future__ import annotations
from dataclasses import dataclass
import re
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload
from app.models import Finding
from app.importers import normalize_cves
from app.asset_identity import confirmed_asset_ids
from app.correlation_context import (latest_contexts, context_conflict,
    same_component_scope, shared_structured_issue, shared_service_mapping)


@dataclass(frozen=True)
class Candidate:
    finding: Finding
    confidence: str
    reason: str


def _cves(text: str | None)->set[str]:
    return set(filter(None, normalize_cves(text).split(', ')))


def _title(text: str)->str:
    return ' '.join(text.casefold().split())


def _location_parts(location: str) -> tuple[str, str, str]:
    """Read the persisted port/protocol | path representation conservatively."""
    service, separator, path = location.strip().partition(" | ")
    match = re.fullmatch(r"([0-9]{1,5})(?:/([A-Za-z0-9_-]+))?", service)
    if match:
        return str(int(match.group(1))), (match.group(2) or "").lower(), path
    if service.lower() in {"tcp", "udp", "icmp", "sctp"}:
        return "", service.lower(), path
    if not separator and service.startswith("/"):
        return "", "", service
    return "", "", path if separator else ""


def _location_conflicts(left: str, right: str) -> bool:
    """Missing context is uncertainty; contradictory explicit context is exclusion."""
    return any(a and b and a != b for a, b in zip(
        _location_parts(left), _location_parts(right)
    ))


def _location_overlap(left: str, right: str) -> bool:
    """Positive shared location evidence, not merely absence of contradiction."""
    return any(a and a == b for a, b in zip(_location_parts(left), _location_parts(right)))


def find_candidates(session:Session,finding_id:int,limit:int=10)->list[Candidate]:
    reference=session.scalar(select(Finding).where(Finding.id==finding_id).options(joinedload(Finding.vulnerability)))
    if reference is None:return []
    vuln=reference.vulnerability
    cves=_cves(vuln.cve)
    asset_ids = {reference.asset_id} | confirmed_asset_ids(session, reference.asset_id)
    potential=session.scalars(select(Finding).where(Finding.asset_id.in_(asset_ids),
                     Finding.id!=reference.id).options(joinedload(Finding.vulnerability)).order_by(Finding.id)).all()
    matches=[]
    potential = [other for other in potential if other.vulnerability.source != vuln.source]
    # These explicit enrichment fields currently have a defined contract only
    # for organization-normalized CSVs. Never infer them from arbitrary text.
    context_sources = {"generic_csv", "nessus_csv"}
    left_context = {}
    contexts = {}
    eligible = [other.id for other in potential if other.vulnerability.source in context_sources]
    if eligible and vuln.source in context_sources:
        left_context = latest_contexts(session, [reference.id]).get(reference.id, {})
        if left_context:
            contexts = latest_contexts(session, eligible)
    left_location = _location_parts(reference.location)
    for other in potential:
        peer=other.vulnerability
        right_context = contexts.get(other.id, {})
        if context_conflict(left_context, right_context):
            continue
        right_location = _location_parts(other.location)
        peer_cves = _cves(peer.cve)
        shared=cves & peer_cves
        # Never rescue contradictory CVEs or transport. Different ports are
        # distinct unless explicit same-asset service-mapping evidence satisfies
        # every narrow condition below; even then the result is advisory.
        if cves and peer_cves and not shared:
            continue
        mapped_service = (
            reference.asset_id == other.asset_id
            and len(cves) == len(peer_cves) == 1 and bool(shared)
            and shared_service_mapping(left_context, right_context, left_location, right_location)
        )
        if any(a and b and a != b for a, b in zip(left_location[:2], right_location[:2])) and not mapped_service:
            continue
        same_service = bool(all(left_location[:2]) and left_location[:2] == right_location[:2])
        path_conflict = bool(left_location[2] and right_location[2]
                             and left_location[2] != right_location[2])
        component_exception = (
            path_conflict and same_service and len(cves) == len(peer_cves) == 1
            and bool(shared) and same_component_scope(left_context, right_context)
        )
        if path_conflict and not component_exception:
            continue
        same_location=bool(reference.location and other.location and reference.location==other.location)
        strong_location = same_location and same_service
        structured = (strong_location and shared_structured_issue(left_context, right_context))
        if shared:
            reason='Shared '+', '.join(sorted(shared))
            if mapped_service:
                reason += '; organization-supplied service mapping: ' + left_context["service_mapping_ref"]
            elif component_exception:
                reason += '; explicit shared component scope across distinct paths'
            elif not strong_location:
                reason += '; service location incomplete or not identical'
            if structured:
                reason += '; matching structured issue context'
            if other.asset_id != reference.asset_id:
                reason += '; analyst-confirmed asset identity link'
            single_cve = len(cves) == len(peer_cves) == 1
            if not single_cve:
                reason += '; grouped CVE evidence requires review'
            matches.append(Candidate(other,'High' if strong_location and single_cve and other.asset_id == reference.asset_id else 'Review',reason))
        elif structured:
            reason = 'Matching explicit component, affected object and weakness ID'
            if other.asset_id != reference.asset_id:
                reason += '; analyst-confirmed asset identity link'
            matches.append(Candidate(other, 'Review', reason))
        elif (_title(vuln.title)==_title(peer.title) and len(_title(vuln.title))>=12
              and (not reference.location or not other.location or same_location
                   or _location_overlap(reference.location, other.location))):
            reason = 'Matching normalized title'
            if not strong_location:
                reason += '; service location incomplete or not identical'
            if other.asset_id != reference.asset_id:
                reason += '; analyst-confirmed asset identity link'
            matches.append(Candidate(other,'Review',reason))
    return sorted(matches,key=lambda item:(item.confidence!='High',item.finding.id))[:limit]
