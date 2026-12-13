# Deployment and release management

Arbitrator v0.20.1 is packaged as a single OCI image. The recommended capstone deployment is rootless Podman or Docker on a local workstation, with a named SQLite data volume. A separate database service, Kubernetes and a public endpoint are unnecessary. This is a controlled research demonstration, not production certification.

## Prerequisites

- Podman or Docker with an OCI-compatible build and run implementation.
- Optional: a compatible Compose provider (Docker Compose plugin, or a provider configured for Podman Compose).
- One local unused TCP port (8001 by default).
- A protected persistent volume, and a stable optional Fernet credential encryption key.

The image runs as UID/GID 10001, uses one Uvicorn worker, and binds port 8001 inside the container. Host publication defaults to loopback only. No default administrator or password is included.

## Install the published image (no repository required)

After successful publication, the v0.20.1 image is available at `ghcr.io/quasialex/arbitrator:0.20.1`. Follow the [README quick start](../README.md#quick-start--published-container-recommended) to pull the image, initialize a new volume and start the application directly with Podman or Docker. The direct-run method requires neither Compose nor a source checkout. See the [GitHub release](https://github.com/quasialex/Arbitrator/releases/tag/v0.20.1) for the immutable digest and release evidence.

## Build from a clean source checkout (alternative)

For rootless Podman on Debian/Ubuntu, ensure the Compose provider is installed if using Compose:

```bash
sudo apt install podman-compose
podman --version
podman-compose --version
```

The local validation used Podman 5.7.0 with podman-compose 1.5.0. Build in Docker-compatible format to preserve the Containerfile HEALTHCHECK metadata (Podman's OCI image format ignores it):

```bash
git clone --branch v0.20.1 https://github.com/quasialex/Arbitrator.git
cd Arbitrator
podman build --format docker -f Containerfile -t localhost/arbitrator:0.20.1 .
```

The Docker equivalent is `docker build -f Containerfile -t localhost/arbitrator:0.20.1 .`. The build copies only application code, scripts, fictional fixtures and package metadata. Ignore files exclude local databases, secrets and Python build caches. Never place real assessment data in the tracked fixture directories. The runtime dependencies are constrained to versions from the verified development baseline; the Python base tag and build tooling are not digest/hash-locked. The published image digest and runtime inventory identify the exact released artifact.

## Run with Compose

Run Compose from the directory containing `compose.yaml`. If installing the published image without cloning, create a dedicated deployment directory and obtain the versioned file:

```bash
mkdir -p arbitrator-deployment
cd arbitrator-deployment
curl -fL https://raw.githubusercontent.com/quasialex/Arbitrator/v0.20.1/compose.yaml -o compose.yaml
export ARBITRATOR_IMAGE=ghcr.io/quasialex/arbitrator:0.20.1
podman compose pull
podman compose run --rm arbitrator python -m scripts.create_admin
podman compose up -d
```

Initialize an administrator only on a fresh volume. Alternatively, for a locally built image, enter the source checkout containing `compose.yaml` and set the image variable in the shell:

```bash
export ARBITRATOR_IMAGE=localhost/arbitrator:0.20.1
podman compose config
podman compose run --rm arbitrator python -m scripts.create_admin
podman compose up -d
podman compose logs -f arbitrator
```

To use the published image, leave the image override unset to use `ghcr.io/quasialex/arbitrator:0.20.1`. Set `ARBITRATOR_IMAGE` to the immutable digest reference in the GitHub release for an exact artifact. GitHub Packages may require the maintainer to configure package visibility or readers to authenticate. An image built from source remains an alternative.

Copy `.env.example` to `.env` only if configuration is needed. It is ignored by Git. Do not initialize a new administrator on a populated database. Access <http://127.0.0.1:8001/>; load the fictional campaign under Import center → Manage sample data.

```bash
curl -fsS http://127.0.0.1:8001/health
podman compose down
podman compose up -d
```

The named volume persists across ordinary `down` and container replacement. **Never use `down -v` on a workspace you want to retain.**

### Rootless Podman troubleshooting

- If `podman compose` reports that no Compose provider is available, install `podman-compose` (or configure a compatible external provider). The message announcing execution of an external provider is informational.
- When the native installation occupies port 8001, set `export ARBITRATOR_PORT=8002` and verify `curl -fsS http://127.0.0.1:8002/health`.
- Local validation on 5 December 2026 identified an AppArmor denial of the TERM signal from Podman to the `pasta` network process during removal of the temporary administrator-bootstrap container. Administrator creation had already succeeded; the persistent Compose service subsequently started normally and its health endpoint returned version 0.20.0. This was an observed host networking cleanup issue, not an application startup failure. Check `podman compose ps`, container logs, the health endpoint and kernel audit logs before retrying cleanup. Do not recreate an existing administrator, delete the data volume, disable AppArmor or weaken host policy merely to silence the warning.

### Retest an existing deployment from development

From the same repository directory and Compose project, retain the existing named volume. Stop the service and ensure no application instance is writing to that database. Back up any data you need to preserve using the procedure below, then remove only the service container:

```bash
export ARBITRATOR_IMAGE=localhost/arbitrator:0.20.1
export ARBITRATOR_PORT=8002
podman compose down
git fetch origin
git switch development
git pull --ff-only origin development
podman build --format docker -f Containerfile -t "$ARBITRATOR_IMAGE" .
CONTAINER_ENGINE=podman python3 scripts/container_smoke.py "$ARBITRATOR_IMAGE" --output container-smoke.json
podman compose up -d
podman compose ps
curl -fsS http://127.0.0.1:8002/health
```

Podman Compose 1.5.0 does not implement the `rm` subcommand; use `down` without `-v` or remove the stopped container with native `podman rm <container-name>`. If teardown fails, inspect `podman ps -a` and kernel audit logs before proceeding; do not remove the volume. The smoke script uses independent temporary resources. On the persistent instance, sign in with the existing administrator and verify any previously loaded sample records. No new administrator initialization is required. Retain the smoke evidence outside source control.

## Run without Compose

Use the published image, or substitute the local image name if you built it from source. For a new installation:

```bash
podman pull ghcr.io/quasialex/arbitrator:0.20.1
podman volume create arbitrator-data
podman run --rm -it -v arbitrator-data:/data ghcr.io/quasialex/arbitrator:0.20.1 \
  python -m scripts.create_admin
podman run -d --name arbitrator \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8001:8001 -v arbitrator-data:/data \
  ghcr.io/quasialex/arbitrator:0.20.1
```

Stop/remove a direct-run container with `podman stop arbitrator` and `podman rm arbitrator`; recreate with the same volume to retain data. The backup examples below use a local image name: substitute the published image reference if you did not build locally. For the smoke script, obtain the source checkout as described above; it is not required for normal installation.

The container database URL is `sqlite:////data/arbitrator.sqlite3`. Named volumes initialized from the image are preferred. If using a bind mount, ensure the mapped container UID/GID can write the directory without making it world-writable; rootless Podman can use `podman unshare chown` on a dedicated host directory. Apply the appropriate SELinux label on enforcing hosts. Do not share the database across multiple application instances.

## Secrets, network and reverse proxies

Generate a persistent encryption key only if using connector credentials:

```bash
podman run --rm localhost/arbitrator:0.20.1 python -c \
  'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Store the key securely outside the source tree and provide it as `ARBITRATOR_CREDENTIAL_KEY` through a protected environment or configuration file. Preserve it for encrypted credential recovery; losing it makes existing encrypted connector secrets unusable. Environment variables are visible to users with equivalent container-management privileges. Do not expose credentials in screenshots or CI logs.

The default command intentionally disables proxy headers and is intended for local HTTP only. For a trusted HTTPS reverse proxy, use a protected deployment-specific configuration, enable Uvicorn proxy headers with `--proxy-headers --forwarded-allow-ips <trusted-proxy-address>`, ensure the proxy preserves the external Host and scheme, and restrict direct access to the application. Test HTTPS cookie flags, origin checks, HSTS and authentication through that actual proxy. Never trust arbitrary forwarded headers. Public exposure and proxy validation are outside the demonstrated release scope.

## Backup, restore and upgrade

Stop the application before copying or replacing the SQLite file. The examples below use the explicit non-Compose named volume and a trusted local image. Compose uses a project-prefixed volume name; inspect it with `podman volume ls` and substitute the actual name. Keep backups private.

```bash
podman stop arbitrator
umask 077
podman run --rm -v arbitrator-data:/data:ro localhost/arbitrator:0.20.1 \
  python -m scripts.verify_sqlite_backup --database /data/arbitrator.sqlite3
podman run --rm -v arbitrator-data:/data:ro localhost/arbitrator:0.20.1 \
  python -c 'import sqlite3,tempfile,sys; p=tempfile.mktemp(dir="/tmp"); a=sqlite3.connect("file:/data/arbitrator.sqlite3?mode=ro",uri=True); b=sqlite3.connect(p); a.backup(b); b.close(); a.close(); sys.stdout.buffer.write(open(p,"rb").read())' \
  > arbitrator-backup.sqlite3
```

Check backup integrity before use:

```bash
python3 -c 'import sqlite3; c=sqlite3.connect("file:arbitrator-backup.sqlite3?mode=ro",uri=True); print(c.execute("PRAGMA integrity_check").fetchall()); print(c.execute("PRAGMA foreign_key_check").fetchall())'
```

Restore into a **new disposable named volume** first, never overwrite a live database:

```bash
podman volume create arbitrator-restore
podman run --rm -i -v arbitrator-restore:/data localhost/arbitrator:0.20.1 \
  python -c 'from pathlib import Path; import sys; p=Path("/data/arbitrator.sqlite3"); assert not p.exists(), "database already exists"; p.write_bytes(sys.stdin.buffer.read())' \
  < arbitrator-backup.sqlite3
podman run --rm -v arbitrator-restore:/data:ro localhost/arbitrator:0.20.1 \
  python -m scripts.verify_sqlite_backup --database /data/arbitrator.sqlite3
```

Native installations can migrate by taking a SQLite backup of their existing configured database and importing the copy into a new volume using the same restore procedure. Do not copy an active SQLite file with an uncheckpointed journal. Preserve the credential key separately. Verify accounts, findings, observations and governance history on a copy before upgrading the original deployment.

For an upgrade, stop all writers, verify a protected backup, pull/build the new image, and recreate the container with the original named volume. Startup runs additive compatibility migrations. For rollback, stop the new deployment and restore the **pre-upgrade** backup into a fresh volume using the previously validated image; do not assume schema downgrades are safe.

## Reproduce container validation

```bash
CONTAINER_ENGINE=podman python3 scripts/container_smoke.py localhost/arbitrator:0.20.1 --output container-smoke.json
```

The test creates and removes its own randomized volume and container. It checks startup, release version, non-root execution, login, CSRF-protected fixture loading, expected counts, canonical demo users, replacement-container persistence and SQLite backup verification. It uses no existing data or credentials. CI runs the same test using Docker and separately audits the installed Python packages. Local rootless Podman 5.7.0 validation on 5 December 2026 passed all 15 checks using the v0.20.0 release-branch image, and podman-compose 1.5.0 successfully started a persistent deployment. The maintainer also completed the Docker-format rebuild and final development-branch retest at `5f2390d`: all 15 checks passed and the persistent Compose service restarted with its retained volume. Repeat the smoke test above for subsequent builds.

## Release procedure

1. Branch from the verified development commit using `release/0.20.1`. Restrict this branch to release engineering and defects.
2. Run pull-request CI (Python 3.11/3.12, complete batched coverage with a 90% minimum line-coverage gate, synthetic evaluation, backup/restore, dependency audit, image build and container smoke).
3. Review the versioned development candidate and perform local Podman smoke testing. Promote the verified development commit to main using a pull request. Do not tag or publish before the local and CI checks succeed.
4. After main CI passes, create and push the annotated stable tag against the verified main commit:

```bash
git switch main
git pull --ff-only origin main
git tag -a v0.20.1 -m "Arbitrator v0.20.1 capstone release"
git push origin v0.20.1
```

5. The tag-triggered release workflow reruns verification, checks that the tag matches the package version and is on main, builds and tests the exact image to publish, audits the installed runtime, pushes the versioned GHCR image, and creates the GitHub release with notes and evidence. Repository Actions and package-write access must be enabled. Check package visibility before sharing with assessors. If publication fails, inspect the run before retrying; do not retag an already published version.

The tag and image are release artifacts only after publication succeeds. Record the workflow URLs, test counts, coverage report, image digest, container smoke evidence and documented limitations in the capstone report. No production-readiness or independent security certification is implied.
