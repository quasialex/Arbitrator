# Arbitrator

**Open-source vulnerability management and risk governance.**

Arbitrator is a Python/FastAPI application for consolidating security assessment results, assigning remediation responsibility and recording risk-governance decisions. It supports multi-source evidence, traceable finding histories, role-based access controls and governance work items.

> **Status:** v0.20.1 — capstone maintenance revision. The versioned image and tag become available after the release workflow succeeds. Suitable for local demonstration and authorized test data; not independently security-audited or production-hardened. Tenable and ServiceNow connectors have automated mocked tests but still require live-environment validation.

## Features

- Import generic penetration-test CSV, Nessus CSV, Nuclei JSONL and PlexTrac PTRAC exports.
- Track global assets, vulnerability findings and repeated observations across assessments without assigning assets to engagements.
- Assign **one accountable remediation team per finding** with deterministic organization-wide routing and manual overrides.
- Record governance decisions, approvals, escalations, deadlines and audit history.
- Manage user accounts, configurable RBAC roles and per-account display preferences.
- Optional encrypted Tenable API export and ServiceNow incident/group integration.
- Sortable, filterable registers with pagination; local synthetic campaign and benchmark fixtures.
- Reversible analyst-confirmed asset identity links and consolidated inventory views.
- Advisory cross-source correlation with explicit service constraints, optional structured CSV evidence and confidence explanations.
- Normalized base CVSS and optional CWE, version-aware severity comparisons, historical scoring and score sorting. New pentest, Nessus, PlexTrac and Tenable imports require supplied severity and CVSS; Nuclei can omit them.

See [Changelog](CHANGELOG.md) for the functional baseline and validation limitations.

## Quick start — published container (recommended)

Install Podman or Docker on your host. No source checkout, Python installation, Compose provider or local image build is required for this method.

### 1. Download the released image

```bash
podman pull ghcr.io/quasialex/arbitrator:0.20.1
```

See the [published release](https://github.com/quasialex/Arbitrator/releases/tag/v0.20.1) for its immutable image digest and validation evidence. Docker users can replace `podman` with `docker` throughout these direct-run commands.

### 2. Create a data volume and the first administrator

Run once for a **new installation**:

```bash
podman volume create arbitrator-data
podman run --rm -it \
  -v arbitrator-data:/data \
  ghcr.io/quasialex/arbitrator:0.20.1 \
  python -m scripts.create_admin
```

Follow the username, display name, email and password prompts. There are no default credentials. Skip administrator initialization when reusing an existing populated volume.

### 3. Start the application

```bash
podman run -d --name arbitrator \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8001:8001 \
  -v arbitrator-data:/data \
  ghcr.io/quasialex/arbitrator:0.20.1
```

Open <http://127.0.0.1:8001/> once startup completes and sign in with the administrator you created. Check startup with `podman logs arbitrator` and `curl -fsS http://127.0.0.1:8001/health` (retry after startup if necessary). The health endpoint reports version 0.20.1.

If another service uses port 8001, change the host side of the port mapping, for example `127.0.0.1:8003:8001`, and use port 8003 in the browser and health check. For a second independent installation, choose a different container name **and** named volume consistently in all commands. Never run two instances against the same SQLite volume.

### 4. Stop, restart or remove the container

```bash
podman stop arbitrator
podman start arbitrator
```

To remove the container while retaining its database, stop it and run `podman rm arbitrator`. Recreate it using step 3 with the same volume; do not create another administrator. Do not delete the data volume unless you intentionally want to erase the database.

### Alternative: Compose with the published image

Compose requires a compatible external provider (e.g. `sudo apt install podman-compose` on Debian/Ubuntu). Download the configuration into a dedicated new directory, **not** an existing deployment directory:

```bash
mkdir -p arbitrator-deployment
cd arbitrator-deployment
curl -fL https://raw.githubusercontent.com/quasialex/Arbitrator/v0.20.1/compose.yaml -o compose.yaml
export ARBITRATOR_IMAGE=ghcr.io/quasialex/arbitrator:0.20.1
podman compose pull
podman compose run --rm arbitrator python -m scripts.create_admin
podman compose up -d
```

Run the administrator command only for a new volume. Use `podman compose down` to stop/remove the service while retaining the volume; never use `down -v` unless intentionally erasing the workspace. Set `ARBITRATOR_PORT` before startup if the default port is occupied. Docker users can use the Docker Compose plugin instead. Compose and direct-run examples are alternative deployments, not steps to run together.

### Alternative: build from source (development)

A source build requires a checkout containing `Containerfile` and `compose.yaml`:

```bash
git clone --branch v0.20.1 https://github.com/quasialex/Arbitrator.git
cd Arbitrator
podman build --format docker -f Containerfile -t localhost/arbitrator:0.20.1 .
export ARBITRATOR_IMAGE=localhost/arbitrator:0.20.1
podman compose run --rm arbitrator python -m scripts.create_admin
podman compose up -d
```

Use a new volume for initialization; reuse existing accounts otherwise. Docker users omit `--format docker` from the build command. See the [deployment guide](docs/DEPLOYMENT.md) for configuration, troubleshooting, backup and recovery.

### Native Python installation

Requires Python 3.11+ and a source checkout. If you have not cloned the repository, run `git clone --branch v0.20.1 https://github.com/quasialex/Arbitrator.git` and `cd Arbitrator` first.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
python -m scripts.create_admin
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001/>. The administrator setup prompts for a password; the project ships **no default credentials**. Run **Accounts & permissions → New account** to create additional users.

The default SQLite database filename remains `assessment_v015.sqlite3` for upgrade compatibility. Use `ASSESSMENT_DB_URL` to configure another database location. Back up your database and preserve its URL when upgrading; **do not** create a new administrator against an existing populated database.

## Explore sample data

Open **Import center → Manage sample data** to load the fictional Atlas Labs campaign into an empty assessment workspace (6 assessments, 14 assets, 27 findings, 39 observations). Loading is opt-in, and existing workspaces are not overwritten. Three fictional users (Avery Morgan, Jordan Reid and Sam Taylor) are created under Accounts & permissions with narrowly scoped access roles and no usable password. They can receive eligible assignments; login requires explicit administrator provisioning.

For a disposable test environment, specify a separate database before creating an administrator:

```bash
mkdir -p local_data
export ASSESSMENT_DB_URL="sqlite:///$PWD/local_data/sample.sqlite3"
python -m scripts.create_admin
python -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

To reset **only this disposable database**, stop the server and remove `local_data/sample.sqlite3`; creating a new database also removes all accounts and governance records held there. Do not delete an active database to clear example findings. See [Data management](docs/DATA_MANAGEMENT.md).

## Verify

The original v0.20.0 release acceptance tests ([CI evidence](https://github.com/quasialex/Arbitrator/actions/runs/47558716437)) passed 443 tests on each of Python 3.11 and 3.12, with 93.32% application line coverage. The complete coverage script enforces the project minimum of 90%. See [validation](docs/VALIDATION.md#release-coverage-acceptance-criterion) for measurement scope and limitations.

For the post-release source increment, [PR #38 verification](https://github.com/quasialex/Arbitrator/actions/runs/49108224688) passed 521 tests per Python version at 93.36% line coverage. The [service-mapping evaluation](docs/SERVICE_MAPPING_VALIDATION.md) measured 92% precision and 95.83% recall on a separate synthetic stress matrix, with remaining subgroup limitations. These are source-branch results, not measurements of the published v0.20.0 image.

The completed [PR #38 verification](https://github.com/quasialex/Arbitrator/actions/runs/49114243455) subsequently passed 527 regression tests per Python version, 93.38% application line coverage and the consolidated automated acceptance gate. Ingestion fidelity was 300/300 exact synthetic records, stress correlation precision/recall were 92.00%/95.83%, and the 1,000-instance local benchmark met both five-second targets. See [acceptance verification](docs/ACCEPTANCE.md), [ingestion evaluation](docs/INGESTION_ACCURACY.md) and [correlation evidence](docs/SERVICE_MAPPING_VALIDATION.md). These are pre-publication measurements; the release workflow validates the tagged artifact separately.

```bash
python -m pytest -q
bash scripts/run_coverage.sh
python -m scripts.benchmark_correlation --records 1000 --runs 1
python -m scripts.verify_sqlite_backup
```

Synthetic benchmark results do not measure real-world vulnerability-detection accuracy. Cross-source candidate correlation is advisory and **never merges findings automatically**.

## Integrations and security

Tenable and ServiceNow connections are optional. To enable encrypted credential storage, supply a persistent Fernet key via `ARBITRATOR_CREDENTIAL_KEY` from a secret manager or protected environment:

```bash
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Never commit credentials, access tokens or production scan data. A saved connector is not evidence that authentication has been tested. Use only authorized endpoints. See [Architecture](docs/ARCHITECTURE.md) for security boundaries.

## Documentation

- [Architecture and data model](docs/ARCHITECTURE.md)
- [Importer formats](docs/IMPORT_FORMATS.md)
- [Data management, backup and restore](docs/DATA_MANAGEMENT.md)
- [Container deployment and release procedure](docs/DEPLOYMENT.md)
- [v0.20.1 release notes](docs/releases/v0.20.1.md)
- [Validation approach](docs/VALIDATION.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing conventions and [SECURITY.md](SECURITY.md) for responsible vulnerability reporting. Arbitrator is distributed under the [MIT License](LICENSE).

### Governance roles and work queue

New installations have seven configurable default roles: Administrator, Security Analyst, Security Manager, Governance Analyst, Governance Manager, Business Representative, and Read-only Viewer. Submit a governance work item to the shared queue without selecting an assignee; an optional eligible individual account expresses responsibility. Roles are permission bundles, not assignment destinations. Existing role-assigned items retain their recorded responsibility until explicitly reassigned. Shared queue access and approval are independent capabilities. Administrators may create custom delegated approvers. Existing custom/referenced roles are preserved during upgrade; review role grants before operating the shared queue. See [architecture](docs/ARCHITECTURE.md#shared-governance-work-queue-and-access-roles).
