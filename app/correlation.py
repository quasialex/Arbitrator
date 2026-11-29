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
    for other in potential:
        peer=other.vulnerability
        if peer.source==vuln.source:continue
        if _location_conflicts(reference.location, other.location):
            continue
        same_location=bool(reference.location and other.location and reference.location==other.location)
        port, protocol, _ = _location_parts(reference.location)
        strong_location = same_location and bool(port and protocol)
        peer_cves = _cves(peer.cve)
        shared=cves & peer_cves
        # Conflicting explicit CVE lists cannot be rescued by a generic title match.
        if cves and peer_cves and not shared:
            continue
        if shared:
            reason='Shared '+', '.join(sorted(shared))
            if not strong_location:
                reason += '; service location incomplete or not identical'
            if other.asset_id != reference.asset_id:
                reason += '; analyst-confirmed asset identity link'
            single_cve = len(cves) == len(peer_cves) == 1
            if not single_cve:
                reason += '; grouped CVE evidence requires review'
            matches.append(Candidate(other,'High' if strong_location and single_cve and other.asset_id == reference.asset_id else 'Review',reason))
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
