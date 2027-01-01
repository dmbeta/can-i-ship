# Stack / IaC Pack: Docker & Containers

## Detection Signals

- Files: `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `compose.yml`, `compose.yaml`, `docker-compose*.yml`, `.dockerignore`
- Multi-environment parameterization signals: `compose.prod.yml` / `compose.staging.yml` overrides, environment-specific build args or deploy targets (used by `INFRA.5`).

## Misconfiguration Scanners

1. **`hadolint`:** `hadolint -f json Dockerfile*` (Dockerfile best practices and shellcheck inside `RUN`).
2. **`trivy config`:** `trivy config --format json .` (Dockerfile and Compose security misconfigurations).
3. **`checkov`:** `checkov -d . --framework dockerfile -o json`.
4. If built images are scanned locally (read-only): `trivy image --exit-on-eol --format json <image>` (catches both CVEs and End-of-Service-Life/EOL OS base images such as unsupported Ubuntu, Debian, or Alpine tags) and optional `dockle --format json <image>` (CIS container image hygiene).
5. When `allowNetworkLookups == true`, cross-check `Dockerfile` `FROM` base image release cycles against `endoflife.date` (`ubuntu`, `debian`, `alpine`, `python`, `node`).

- Emit `SKIPPED` if `hadolint`, `trivy`, `checkov`, or `dockle` (when scanning local images) are not installed.

## Deployment & Rollback Checks

- Check whether container images are built and pushed via automated CI/CD with immutable tags (commit SHA or SemVer, avoiding floating `:latest` in production deployments) and **multi-arch manifests** (`linux/amd64`, `linux/arm64`) for self-hosted/public images.
- Account for **ABI/libc portability** (`glibc` vs. `musl`/Alpine dynamic linking pitfalls for Go/Rust binaries and Python native wheels).
- Verify whether image provenance/signing (`cosign` / SLSA attestations) is configured for distributed images (`REL.4` / `INFRA.3`).
- Confirm rollback path exists (re-deploying prior immutable image digest/tag).

## Operational Hygiene

- **Pinned base images:** Prefer pinned digests (`image:tag@sha256:...`) or explicit minor versions—flag floating `:latest`.
- **Non-root `USER`:** Ensure runtime stage drops privileges (`USER app` / non-zero UID).
- **Multi-stage builds & `.dockerignore`:** Keep build tools, `.git/`, `.env`, and secrets out of final runtime images.
- **Runtime-only config & bind portability:** Inject config via runtime env/mounts (never bake `.env` or hardcoded API base URLs into image layers); bind configurable `HOST`/`PORT` (`0.0.0.0`, not hardcoded `127.0.0.1`).
- **Persistence & stdout logs:** Document/mount explicit `VOLUME`s for SQLite, uploads, or persistent state (never trap user data in ephemeral container disk) and log to `stdout`/`stderr`.
- **Health checks & signals:** Check for `HEALTHCHECK` (or orchestrator readiness/liveness probes) and exec-form `ENTRYPOINT`/`CMD` (`["app"]`) so `SIGTERM` triggers graceful shutdown.
- **No baked secrets:** Never pass secrets via `ARG` or `ENV` baked into image layers (use runtime secret mounts/injection).
