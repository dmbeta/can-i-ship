# Category Guide: `INFRA` — Infra, Deployment & Ops Auditor

## Persona & Scope

- **Persona:** Read-Only Infrastructure, Deployment & Operations Auditor.
- Evaluates IaC definition and external infrastructure clarity, container/IaC misconfigurations, deployment automation/migrations/rollback, operational readiness & privacy basics, and non-blocking pre-production/staging/preview environments.
- Out of scope: library/CLI package publishing (`REL`) and application code SAST (`SEC`).

## Trigger Conditions

- Triggered when the project is a **deployed service, web app, or API**, OR when **IaC / container / deployment files** (`Dockerfile`, `compose*.yml`, `*.tf`, Helm/K8s manifests, SAM/CDK/Pulumi, deploy workflows) are detected.
- Otherwise mark `INFRA` as `N/A`.

## Fixed Finding Groups

- **`INFRA.1` — IaC Definition, Local Dev Reproducibility & External Infra Dependencies:** Whether infrastructure is codified (Terraform/OpenTofu, SAM/CDK, Pulumi, Docker/Compose, Kubernetes/Helm), whether it depends on pre-existing cloud infrastructure, and whether external infrastructure lives in a documented separate repository. For multi-service stacks that require local databases, caches, or specialized OS libraries to run, note (as non-blocking `INFO`/`NEEDS-DECISION`) whether a reproducible local setup (dev `compose.yml` or `.devcontainer/`) exists.
- **`INFRA.2` — IaC & Container Misconfiguration Scanning:** Security and hardening checks across containers, Terraform/OpenTofu, Kubernetes, and cloud templates (delegates to matched stack packs).
- **`INFRA.3` — Deployment Automation, Migrations & Rollback:** Automated CI/CD deployment vs. manual scripts, reversible database migrations, documented/tested rollback procedure, and `.env.example` / config template hygiene (no default production secrets).
- **`INFRA.4` — Operational Readiness & Privacy Basics:** Health/readiness endpoints (`/healthz`, `/readyz`), structured logging without secrets/PII, network/DB timeouts & retries, graceful shutdown (`SIGTERM`), and basic data-privacy posture (retention, deletion, privacy notice) when collecting user data.
- **`INFRA.5` — Pre-Production, Staging & Preview Environments (Non-Blocking):**
  - Inspect whether changes deploy directly after automated tests into production or pass through a pre-production environment (`staging`/`qa`/`dev`) or ephemeral PR preview environments.
  - **Smart non-blocking recommendation:** **NEVER emit as `BLOCKER`.** Always classify as `NEEDS-DECISION`, weighted against the declared maturity tier and explicitly acknowledging hosting/database cost tradeoffs.
  - **Low-effort IaC signal:** If the repository already has parameterized IaC (e.g., Terraform workspaces, per-env `tfvars`, reusable modules, Helm env values) or parameterized deployment workflows capable of provisioning a second environment, explicitly highlight that adding a staging target looks low-effort and ask the user whether they want one.

## Deference Order & Tools

1. **Official deterministic tools:**
   - Cross-stack: `trivy config --format json .`, `checkov -d . -o json`, `hadolint -f json Dockerfile*`.
   - Delegate stack-specific checks to matched **stack packs** (`docker.md`, `terraform-opentofu.md`).
   - Emit `SKIPPED` for missing CLIs—never silent `PASS`.
2. **Living standards:** Google SRE Production Readiness Review (PRR), CIS Benchmarks, OWASP Top 10:2025.
3. **Pinned external skills:** `addyosmani-agent-skills` (`observability-and-instrumentation`, `shipping-and-launch`).
4. **Qualitative / glue checks:** Inspect deploy workflows, entrypoint signal handlers (`SIGTERM`), logging calls for PII/secrets, migration scripts for `down`/rollback paths, and IaC parameterization for staging readiness.

## Verification & Anti-FP Checks

- **Uncovered platform / managed runtime lifecycle checks:** Do not silently walk past pinned managed runtimes, cloud layers, or base OS versions not covered by local scanners or `endoflife.date` (e.g., AWS Lambda runtime/layer ARNs, Amazon Linux versions, managed DB engine versions, PaaS stacks). Follow the bounded escalation rule in `subagent-protocol.md` (1–2 targeted vendor lifecycle queries when `allowNetworkLookups == true`, otherwise emit `NEEDS-DECISION` / `MANUAL-CHECK` asking the user to confirm support status or authorize a lookup). Note any **coupled constraints** where a platform layer blocks upgrading the application runtime (or vice versa) and tag as `NEEDS-DECISION`.
- Respect **separate infrastructure repositories**: if the user confirmed in Phase 1 that IaC lives in another repo, do not report missing in-repo IaC as a failure—only check that the README documents where infra lives and how deployments coordinate.
- Verify `trivy config` / `checkov` findings against actual runtime context (e.g., local-dev-only `docker-compose.yml` vs. production manifests).
- Avoid cloud-vendor lock-in: evaluate AWS, GCP, Azure, PaaS, self-hosted, and serverless neutrally.

## Manual Checks

- Rollback drill / backup restore verification (`MANUAL-CHECK` on `production`).
- Production monitoring alerts, SLOs, and on-call escalation verification (`MANUAL-CHECK` on `production`).
- Privacy policy / data-processing compliance review when collecting personal data (`MANUAL-CHECK`).

## Maturity Calibration

- **IaC, misconfig scanning, rollback & ops basics (`INFRA.1-4`):**
  - `poc-research`: `INFO` (keep light; flag only dangerous public exposure).
  - `educational-template`, `alpha-hobby`: `LOW` (note what to harden before production).
  - `beta-preview`: `MEDIUM`.
  - `oss-v1`: `HIGH` (for self-hostable services/containers).
  - `production`: `BLOCKER` (for critical misconfigs, missing rollback/health checks, or leaked PII in logs).
- **Pre-production / staging / preview environments (`INFRA.5`):** **NEVER `BLOCKER`.** Always `NEEDS-DECISION`: `N/A` (`poc-research`, `educational-template`), `INFO` (`alpha-hobby`), `LOW` (`beta-preview`), `LOW`/`MEDIUM` (`oss-v1`), `MEDIUM` (`production`, with cost context & low-effort IaC note if applicable).
