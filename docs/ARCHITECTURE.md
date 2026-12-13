
# Arbitrator Architecture

## Core System

Arbitrator is a modular web application built using FastAPI, Jinja2,
SQLAlchemy and SQLite.

Business workflows are separated across importer normalization,
asset identity, correlation suggestions, finding responsibility,
governance decisions and integration clients.

## System Architecture

![Logical system architecture](diagrams/system-architecture.svg)

[Mermaid source](diagrams/system-architecture.mmd)

The application separates presentation, access control, domain
services and persistence within a modular monolith.

External integrations are optional and are not required for the
core assessment management workflow.

## Domain Model

![Logical entity-relationship model](diagrams/domain-model.svg)

[Mermaid source](diagrams/domain-model.mmd)

Assets are organization-wide, not engagement-owned. Assessment
and engagement context reaches a finding through observations
linked to import batches.

Each tracked finding references:

- One global asset.
- One source-scoped vulnerability definition.
- Zero or one accountable remediation team.
- Associated assessment observations.
- Governance decisions and work items.

An unassigned finding stays in triage. A remediation team can
be selected by a global matching rule or analyst action.

Remediation teams own findings. User accounts hold individual governance responsibilities; access roles define their permissions.

## Assessment Data Flow

![Assessment ingestion and correlation workflow](diagrams/assessment-data-flow.svg)

[Mermaid source](diagrams/assessment-data-flow.mmd)

Importers return structured FindingInput rows and preserve
source metadata.

Reimporting the same file into the same assessment is
idempotent. Later assessments can reobserve an existing
tracked issue without automatically marking it fixed.

Cross-source candidate correlation is advisory, based on
same-asset and CVE/title evidence. No automatic merging occurs.

IP/FQDN aliases do not prove asset identity, and a hostname
alone does not prove public reachability.

## Application Components

| Component | Source |
|---|---|
| Import processing | app/importers.py |
| Source adapters | app/source_adapters.py |
| Data models | app/models.py |
| Domain services | app/services.py |
| Correlation | app/correlation.py |
| Ownership routing | app/routing.py |
| Governance workflows | app/workflows.py |
| Governance work items | app/governance_tasks.py |
| Authentication | app/auth.py |
| Integration clients | app/connectors.py |
| ServiceNow integration | app/servicenow.py |
| Persistence | app/database.py |
| Web application | app/main.py |
| Presentation | app/templates/ |
| Static resources | app/static/ |

## Security Boundary

Login sessions and custom RBAC permissions are checked
server-side. Mutating routes require CSRF protection.

Connector credentials are encrypted using a server-managed
key. No real credentials are bundled.

Provider operations should be executed only in authorized
environments.

The SQLite application lacks production-grade migration
support, mature observability, independent penetration
testing and deployment hardening. These capabilities must
not be inferred from a passing automated test suite.

## Preliminary Evaluation

![Preliminary candidate-matching results](diagrams/candidate-matching-results.svg)

[Mermaid source](diagrams/candidate-matching-results.mmd)

The preliminary synthetic benchmark reports:

| Metric | Result |
|---|---:|
| Finding instances | 1,000 |
| Labeled comparisons | 500 |
| Precision | 87.5% |
| Recall | 87.5% |
| F1 score | 87.5% |
| Precision and recall target | 90% |

These measurements describe advisory candidate-matching
performance under controlled synthetic conditions.

They do not establish production accuracy or organizational
risk reduction.

See [VALIDATION.md](VALIDATION.md) for validation methodology,
documented results and limitations.

## Related Documentation

- [Import Formats](IMPORT_FORMATS.md)
- [Data Management](DATA_MANAGEMENT.md)
- [Validation](VALIDATION.md)
- [Diagram Sources](diagrams/)

### Asset identity reconciliation

An asset source identity key is immutable. The asset register deliberately retains independent records for an IP address and a hostname, even when a scanner indicates that they might refer to the same infrastructure. The asset detail page suggests related records from exact normalized IP/FQDN overlap in asset fields and existing Nuclei IP or Tenable hostname/UUID observation metadata. These are historical hints, not DNS verification or proof that the addresses still belong to the same machine. No network lookup is performed.

An authorized user with `assets.write` may confirm a pair of records or revoke an existing link, with a required rationale. The append-only `asset_identity_events` table retains the actor, action, peer IDs and UTC time; the most recent event determines whether that direct link is active. Existing databases receive the additive table through the existing initialization mechanism. No finding fingerprint, observation, ownership, incident or governance decision is moved or rewritten.

Cross-source correlation can consider the directly linked asset IDs, but such matches remain Review confidence even when CVE and location match. No transitive inference, automatic merging, automatic ownership propagation or change of finding status occurs. The asset register presents one logical row per connected component of active analyst-confirmed links, using the lowest existing asset ID as a deterministic representative. The identity pane combines source keys, DNS names, IPv4 and IPv6 addresses and displays all underlying records. Findings are aggregated for presentation only; each keeps its original source identity. Searches match any member of the group, and conflicting exposure classifications yield Review required. Automatically unclassified DNS-only source records do not override consistent address-space evidence from confirmed linked records. Special-use addresses and explicit analyst review classifications still require review; the derived classification never rewrites the source record or establishes network reachability. Revoking a link recomputes the group; if another confirmed path connects the records, the group remains connected. Direct link review and correlation remain pair-specific. The selected record's editable fields are not overwritten by linked values. The dashboard asset metric uses the same logical groups as the asset register and separately displays retained source-record count. Findings, observations and assessment-scoped evidence retain their source-level counting semantics.

The local capstone implementation streams retained scanner metadata when displaying asset suggestions; large installations would require an indexed identifier-claim store and pagination. The current approach has not been benchmarked for large asset inventories. Shared IPs, DNS changes, NAT, recycled addresses and reused identifiers require independent analyst verification.

The grouped asset register currently loads source assets and identity review events to derive the logical view, filters and sorts before pagination, and is intended for local capstone workloads. It is not a persistent canonical CMDB identity or a production-scale reconciliation engine.

## Vulnerability scoring and provenance

Normalized primary CVSS base score/version/vector, CWE and reported severity are nullable attributes of Finding and Observation, not of the source-wide vulnerability definition: the same plugin can be assessed differently on different assets or at different times. The current finding summary reflects the latest imported observation (not a verified remediation); individual observations retain immutable historical scoring. All normalized supplied base ratings and raw source scoring where available remain in observation metadata. An additive SQLite migration introduces nullable columns and a numeric score index on findings without rewriting historical severity or assigning invented scores. Reimports may populate the new fields; old observations remain unscored unless originally recorded. Score and CWE metadata are not new fingerprint inputs and do not alter correlation truth or automatic ownership decisions. Observation deduplication includes scoring context so distinct scoring revisions are retained.

## Shared governance work queue and access roles

The default workflow is submission to the shared governance queue. Both nullable assignee columns are NULL for a shared request; an explicitly assigned individual remains a responsibility marker. New role assignments are disallowed by both the HTTP and service boundaries. The nullable role reference remains solely for compatibility with existing assignments; no schema migration is necessary. A requester with work-item read/create can submit and view their own requests. An assigned account (or member of a legacy assigned role) has scoped read access, subject to current work-item read permission. The new `governance.tasks.queue` capability together with `governance.tasks.read` allows authorized queue operators to see all requests, independent of assignment. `governance.tasks.manage` retains manager scope. Queue access alone does not permit status changes. `governance.tasks.resolve` permits escalation/remediation-review completion and, for shared-queue operators, risk-request triage. `governance.tasks.approve` permits risk approval/rejection. Management permits cancellation/reassignment; only approved risk requests record an authenticated risk acceptance subject to owner, rationale and review-date requirements. Technical finding status is independent.

| Default role | Responsibility |
|---|---|
| Administrator | All platform capabilities |
| Security Analyst | Import results, investigate findings and submit governance requests |
| Security Manager | Security assessment oversight, asset classification and remediation ownership |
| Governance Analyst | Shared queue review and triage, no risk approval by default |
| Governance Manager | Shared queue management and risk authorization |
| Business Representative | Business context and explicitly assigned review work |
| Read-only Viewer | Read access, without work-item mutation or shared queue access |

Custom role names are not security claims: explicit grants are checked. Delegated approval can be configured independently of governance management. This is not a mandatory two-person approval policy; a sufficiently privileged user can submit and decide, and administrators retain full authority. Assignment does not revoke a queue operator's authorized decision capability. Shared queue visibility is organization-wide in this single-organization platform; it is not tenant isolation.

Startup recognizes untouched old defaults by both original description and exact capability set. It renames Offensive Security Analyst/Manager in place when there is no name collision, preserves referenced IDs and existing privileges, and explicitly grants shared queue access to untouched governance/admin defaults (including retained Governance Approver). Unused, unmodified redundant roles without user/work-item/history references are removed; unused old defaults can be aligned to the new catalog. Modified/custom roles and name collisions are preserved for explicit administrative review. The changes do not erase user accounts, findings, work items, or decision history. Existing permissions intentionally may differ from fresh-install defaults. Take a backup before upgrade, and review role grants before enabling the queue for existing users. Re-running startup does not regrant permissions removed from migrated roles.

A compare-and-set on work-item status and updated timestamp protects a single request's transition/reassignment and audit recording in a single transaction. A stale competing approval is rejected; failed decision validation rolls back the status change. Independent requests for the same finding and direct governance decisions are not globally serialized.

### Individual responsibility policy

An optional assignee must be an active account with effective `governance.tasks.read` and the task-specific completion capability: `governance.tasks.approve` for risk approval/rejection, or `governance.tasks.resolve` for escalation/remediation-review completion. Eligibility is calculated from current account grants, including custom roles, rather than a role's name. Shared-queue permission is not required for an explicitly delegated individual assignment. Assignment never grants a permission. A user who can triage but not approve risk is not an eligible assignee for risk approval; they may still review that request through authorized shared-queue access. A user with resolve permission may complete a review without accepting risk or closing the technical finding. Both create and reassign forms offer only eligible individuals or the shared queue; task-specific filtering in the form is supplementary to server-side enforcement. Existing role assignments and their audit records are retained, labeled legacy, and can be explicitly reassigned to the shared queue or an eligible person by a manager. No automatic reassignment, privilege expansion or deletion of historical responsibility is performed.

### Governance navigation and workload counts

The Governance register (/governance) tracks finding-level ownership, triage and risk outcomes. Governance work (/work-items) tracks explicit requests independently of the finding register. Both the sidebar and the dashboard's general work link open the All view (including terminal history), with no personal-assignment filter. Shared-queue operators see all work items; other readers see only items they created or are assigned to, including legacy role references. The Assigned to me, Open items, Awaiting approval and Overdue cards on both pages use identical bucket predicates and link to their matching filters. All means all authorized records, not unrestricted access. Counts refer to open items except the explicit All/history/created views; awaiting approval counts open risk-approval requests, not necessarily requests the current reader can approve. Review/approval authority and remediation ownership are unchanged.

### Overview tile consistency and decision history

All overview statistics share the same tile component, full-card link behavior, centered typography, hover/focus treatment and responsive layout. A destination is linked only when the current account has its read permission. The historical Governance actions count links to /governance/actions, a paginated, read-only register of individual GovernanceDecision records (including superseded decisions), authorized by governance.read. This is separate from finding-level current outcomes and work-item status history. No schema or decision-authority change is introduced. Newly seeded sample work items already use two shared requests and one named administrator assignment; pre-existing role responsibility is preserved until an authorized explicit reassignment.

### Unified accounts and permissions

Accounts & permissions is the single identity and role-management interface. The old decision contact and contact-label management pages and mutation endpoints are retired; administrator bookmarks redirect to the canonical user and role pages. The obsolete directory-management permission is removed without granting replacement account-management rights.

The SQLite startup upgrade adds nullable `UserAccount.legacy_contact_id` (unique) and `GovernanceDecision.attributed_user_id` foreign keys. It creates one unprovisioned account per archived contact, preserving original contact records, decision IDs, rationales, dates and immutable `decided_by` snapshots. It does not merge identities based on name or email. General migrated contacts are disabled with descriptive access roles carrying no permissions. The known opt-in Atlas Labs identities receive narrowly scoped assignment roles and no usable password. A role-name collision never changes an existing access role. Legacy tables remain read-only compatibility evidence, not a second application directory.

The fictional campaign loader creates Avery Morgan, Jordan Reid and Sam Taylor directly as assignment-only accounts and records sample decisions with attributed user IDs, not authenticated actor IDs. Assignment eligibility uses current access-role permissions. Unprovisioned users cannot log in, resolve sessions or execute governance actions. Explicit administrator password provisioning and active status are required for sign-in. New interactive decisions continue to record the actual authenticated actor; historic attribution is never presented as authentication.

### Experimental service-mapping evidence (post-v0.20.0)

The general candidate exclusions remain intact. A different explicit port can support a Review candidate only with matching organization-supplied mapping reference and exact port pair, same recorded asset, same TCP/UDP transport, one identical CVE, matching structured issue evidence and identical path (pathless component scope is permitted). This is an observation-context exception, not an asset-identity relationship or a topology discovery system. It never rewrites ports, fingerprints, findings, observations, ownership or governance. A mapping claim is not independently verified by the application; validate it against actual configuration before import. See [normalized import fields](IMPORT_FORMATS.md#explicit-service-mapping-evidence-proposed-post-v0200-increment) and [validation protocol](SERVICE_MAPPING_VALIDATION.md).
