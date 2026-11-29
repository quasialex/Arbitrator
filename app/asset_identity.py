"""Conservative asset identity review. Never rewrite source keys or findings."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass

from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session, selectinload

from app.classification import address_fields_from_source, classify_asset
from app.models import (
    Asset, AssetIdentityEvent, Finding, ImportBatch, Observation,
    ObservationSourceMetadata, UserAccount,
)


def _address(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    value = raw.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        # Avoid treating display names, service codes, URLs or arbitrary metadata as DNS names.
        if len(value) <= 253 and "." in value and re.fullmatch(
            r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value
        ):
            return value
        return ""


@dataclass(frozen=True)
class IdentityCandidate:
    asset: Asset
    reason: str


def _address_fields(asset: Asset) -> set[str]:
    return {v for v in map(_address, (asset.identity_key, asset.hostname, asset.ip_address)) if v}


def _metadata_query():
    return (
        select(Finding.asset_id, ImportBatch.source, ObservationSourceMetadata.source_data)
        .select_from(ObservationSourceMetadata)
        .join(Observation, Observation.id == ObservationSourceMetadata.observation_id)
        .join(Finding, Finding.id == Observation.finding_id)
        .join(ImportBatch, ImportBatch.id == Observation.batch_id)
        .where(ImportBatch.source.in_(("nuclei_jsonl", "tenable_json")))
    )


def _claims(source: str, raw: str) -> set[tuple[str, str]]:
    try:
        metadata = json.loads(raw)
    except (ValueError, TypeError):
        return set()
    if not isinstance(metadata, dict):
        return set()
    fields = ("ip",) if source == "nuclei_jsonl" else ("hostname",)
    claims = {("address", value) for name in fields if (value := _address(metadata.get(name)))}
    if source == "tenable_json":
        uuid = metadata.get("asset_uuid")
        if isinstance(uuid, str) and re.fullmatch(
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", uuid
        ):
            claims.add(("tenable_uuid", uuid.lower()))
    return claims


def identity_history(session: Session, asset_id: int) -> list[AssetIdentityEvent]:
    return list(session.scalars(
        select(AssetIdentityEvent).where(or_(
            AssetIdentityEvent.left_asset_id == asset_id,
            AssetIdentityEvent.right_asset_id == asset_id,
        )).order_by(AssetIdentityEvent.id.desc())
    ))


def confirmed_asset_ids(session: Session, asset_id: int) -> set[int]:
    """Only direct, currently confirmed links; never infer transitive identity."""
    peers = {}
    for event in identity_history(session, asset_id):
        peer = event.right_asset_id if event.left_asset_id == asset_id else event.left_asset_id
        peers.setdefault(peer, event.action)
    return {peer for peer, action in peers.items() if action == "confirm"}


def review_identity(session: Session, asset_id: int, peer_id: int,
                    actor_id: int, action: str, rationale: str) -> AssetIdentityEvent:
    if asset_id == peer_id:
        raise ValueError("Cannot link an asset to itself")
    if action not in {"confirm", "revoke"}:
        raise ValueError("Invalid identity review action")
    rationale = rationale.strip()
    if not 10 <= len(rationale) <= 2000:
        raise ValueError("Identity review rationale must contain 10–2000 characters")
    if session.get(Asset, asset_id) is None or session.get(Asset, peer_id) is None:
        raise ValueError("Asset not found")
    actor = session.get(UserAccount, actor_id)
    if actor is None or not actor.is_active:
        raise ValueError("Active reviewer required")
    left, right = sorted((asset_id, peer_id))
    latest = session.scalar(select(AssetIdentityEvent).where(
        AssetIdentityEvent.left_asset_id == left,
        AssetIdentityEvent.right_asset_id == right,
    ).order_by(AssetIdentityEvent.id.desc()).limit(1))
    active = latest is not None and latest.action == "confirm"
    if active == (action == "confirm"):
        raise ValueError("Identity link already confirmed" if active else "No confirmed link to revoke")
    event = AssetIdentityEvent(left_asset_id=left, right_asset_id=right,
                               actor_user_id=actor.id, actor_name=actor.name,
                               action=action, rationale=rationale)
    session.add(event)
    session.commit()
    return event


def identity_candidates(session: Session, asset: Asset, limit: int = 20) -> list[IdentityCandidate]:
    """Exact address/UUID overlap is a hint, never proof or an automatic link.

    Read existing observation provenance rather than duplicating or mutating it.
    The metadata scan is read-only and intended for the local capstone dataset.
    """
    reference = {("address", value) for value in _address_fields(asset)}
    for _, source, raw in session.execute(_metadata_query().where(Finding.asset_id == asset.id)):
        reference.update(_claims(source, raw))
    if not reference:
        return []
    linked = confirmed_asset_ids(session, asset.id)
    candidates = {}
    for peer in session.scalars(select(Asset).where(Asset.id != asset.id).order_by(Asset.id)):
        if peer.id not in linked:
            overlap = reference & {("address", value) for value in _address_fields(peer)}
            if overlap:
                candidates[peer.id] = set(overlap)
    # Search known source fields in retained provenance, including reverse hints.
    # Stream rows to avoid loading every metadata object into memory.
    for peer_id, source, raw in session.execute(
        _metadata_query().where(Finding.asset_id != asset.id).execution_options(yield_per=200)
    ):
        if peer_id in linked:
            continue
        overlap = reference & _claims(source, raw)
        if overlap:
            candidates.setdefault(peer_id, set()).update(overlap)
    result = []
    for peer_id in sorted(candidates)[:limit]:
        peer = session.get(Asset, peer_id)
        reasons = [
            ("Shared Tenable asset UUID: " if kind == "tenable_uuid" else "Shared address evidence: ") + value
            for kind, value in sorted(candidates[peer_id])
        ]
        result.append(IdentityCandidate(peer, "; ".join(reasons)))
    return result


@dataclass(frozen=True)
class LogicalAsset:
    """Presentation group derived solely from currently confirmed identity links."""
    members: tuple[Asset, ...]

    @property
    def primary(self) -> Asset:
        return self.members[0]

    @property
    def ids(self) -> tuple[int, ...]:
        return tuple(member.id for member in self.members)

    @property
    def source_identities(self) -> tuple[str, ...]:
        return tuple(member.identity_key for member in self.members)

    @property
    def addresses(self) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        dns, ipv4, ipv6 = set(), set(), set()
        for member in self.members:
            for value in _address_fields(member):
                try:
                    ip = ipaddress.ip_address(value)
                except ValueError:
                    dns.add(value)
                else:
                    (ipv4 if ip.version == 4 else ipv6).add(str(ip))
        return tuple(sorted(dns)), tuple(sorted(ipv4)), tuple(sorted(ipv6))

    @property
    def exposure(self) -> str:
        # An automatically unclassified DNS-only record lacks address evidence;
        # it is not a conflicting classification. Preserve explicit review decisions,
        # special-use addresses and genuine Internal/External conflicts.
        values = {
            member.exposure for member in self.members
            if not (
                member.exposure == "Review required"
                and member.classification_source == "automatic"
                and member.hostname
                and not member.ip_address
                and address_fields_from_source(member.identity_key)[1] is None
                and member.classification_reason == classify_asset(member.identity_key)[1]
            )
        }
        return next(iter(values)) if len(values) == 1 else "Review required"

    @property
    def service_codes(self) -> tuple[str, ...]:
        return tuple(sorted({member.service_code for member in self.members if member.service_code}))

    @property
    def external_refs(self) -> tuple[str, ...]:
        return tuple(sorted({member.external_ref for member in self.members if member.external_ref}))

    @property
    def team_ids(self) -> set[int]:
        return {membership.team_id for member in self.members for membership in member.memberships}

    def matches(self, query: str) -> bool:
        fields = [value for member in self.members for value in (
            member.identity_key, member.display_name, member.hostname,
            member.ip_address, member.external_ref, member.service_code,
        ) if value]
        fields.extend(value for addresses in self.addresses for value in addresses)
        return any(query.casefold() in value.casefold() for value in fields)


def logical_assets(session: Session) -> list[LogicalAsset]:
    """Build connected presentation groups without altering any persisted asset.

    Lowest existing asset ID is the deterministic display representative.
    Direct edges remain separately auditable and correlation stays direct-only.
    """
    assets = {asset.id: asset for asset in session.scalars(
        select(Asset).options(selectinload(Asset.memberships)).order_by(Asset.id)
    )}
    neighbors = {asset_id: set() for asset_id in assets}
    seen = set()
    for event in session.scalars(select(AssetIdentityEvent).order_by(AssetIdentityEvent.id.desc())):
        pair = (event.left_asset_id, event.right_asset_id)
        if pair in seen:
            continue
        seen.add(pair)
        left, right = pair
        if event.action == "confirm" and left in assets and right in assets:
            neighbors[left].add(right)
            neighbors[right].add(left)
    groups = []
    visited = set()
    for asset_id in assets:
        if asset_id in visited:
            continue
        component = set()
        pending = [asset_id]
        while pending:
            current = pending.pop()
            if current in component:
                continue
            component.add(current)
            pending.extend(neighbors[current] - component)
        visited.update(component)
        groups.append(LogicalAsset(tuple(assets[member_id] for member_id in sorted(component))))
    return groups
