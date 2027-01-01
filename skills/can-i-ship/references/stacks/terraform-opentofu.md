# Stack / IaC Pack: Terraform / OpenTofu

## Detection Signals

- Files: `*.tf`, `*.tf.json`, `.terraform.lock.hcl`, `*.tfvars`, `*.tfvars.example`
- Multi-environment parameterization signals (for `INFRA.5`): `environments/` or `envs/` directories (`dev`, `staging`, `prod`), per-environment `*.tfvars` files, Terraform/OpenTofu workspace usage, or reusable `modules/` + parameterized CI workflow inputs.

## Misconfiguration Scanners

1. **`trivy config`:** `trivy config --format json .` (cloud-agnostic AWS/GCP/Azure/Kubernetes IaC misconfiguration checks).
2. **`checkov`:** `checkov -d . --framework terraform -o json`.
3. **Native formatting & syntax (read-only):** `tofu fmt -check -recursive` / `terraform fmt -check -recursive` (do **not** run `init` or `apply` in read-only audit mode unless `.terraform/` is already initialized for offline `validate`).

- Emit `SKIPPED` for any missing CLI—never silent `PASS`.

## Deployment & Rollback Checks

- Inspect CI/CD workflows for **plan-on-PR** (posting plan summaries safely without leaking sensitive outputs) and **automated or gated apply on default branch**.
- Check remote state configuration: encrypted remote backend with state locking (preventing concurrent state corruption; never committing `terraform.tfstate*` to Git).
- **Staging / Pre-Production signal (`INFRA.5`):** If multi-environment parameterization (workspaces, env `tfvars`, modular root configs) already exists without a staging deployment target, explicitly note that standing up staging appears low-effort and emit as non-blocking `NEEDS-DECISION`.

## Operational Hygiene

- **Pinned providers & modules:** Check `required_providers` constraints, committed `.terraform.lock.hcl`, and pinned module versions/commit SHAs (avoid unpinned git module refs).
- **Secret handling:** Mark sensitive variables `sensitive = true`, never commit real `.tfvars` secrets (provide `.tfvars.example` instead), and avoid plaintext credentials in provider blocks (prefer OIDC / workload identity).
- **Lifecycle safety:** Check `prevent_destroy` or backup/snapshot policies on stateful resources (databases, storage buckets) for `production` tiers.
