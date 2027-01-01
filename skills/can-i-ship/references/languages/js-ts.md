# Language Pack: JavaScript / TypeScript

## Detection Signals

- Primary manifests: `package.json`, `tsconfig.json`, `deno.json`
- Lockfiles: `bun.lock` / `bun.lockb`, `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock`
- Source extensions / markers: `*.ts`, `*.tsx`, `*.js`, `*.jsx`, `*.mjs`, `*.cjs`

## Tool Matrix

| Check | Official / Standard Tool(s) | Preferred Read-Only Command |
| --- | --- | --- |
| **Manifest / Lock** | `bun`, `pnpm`, `npm`, `yarn` | `pnpm install --frozen-lockfile --lockfile-only` / `npm ci --dry-run` |
| **Lint / Format** | `biome` or `eslint` + `prettier` | `biome check --reporter=json .` / `eslint --format json .` |
| **Type Check** | `tsc` | `tsc --noEmit` |
| **SAST** | `semgrep` | `semgrep scan --config auto --json` |
| **Vuln Scan** | `npm`/`pnpm`/`bun audit`, `osv-scanner` | `pnpm audit --json` / `npm audit --json` / `osv-scanner scan -r . --format json` |
| **Unused Deps** | `knip` | `knip --reporter json` |
| **License Check** | `license-checker` | `license-checker --json` |
| **Coverage** | `vitest --coverage`, `c8`, `jest --coverage` | `vitest run --coverage` |
| **Matrix / Min-Max** | CI runtime matrix | Test declared `engines` (Node LTS / Bun) & `peerDependencies` ranges |
| **Docs-from-Code** | `TypeDoc`, `Docusaurus`, `Starlight`, `VitePress`, OpenAPI/Scalar/Redoc | `typedoc` / docs site build check |
| **Release / Dist** | `changesets`, `semantic-release`, npm provenance | `npm publish --provenance` (OIDC) |

## Version Bounds & Lockfile Rules

- **Libraries:** Use compatible caret/range constraints in `dependencies` and `peerDependencies`; avoid `*` / `latest` and avoid locking library dependencies to exact patch versions unnecessarily. Declare `engines` (verifying minimum Node.js versions against `endoflife.date` `api/node.json`) and `exports` cleanly.
- **Applications / Services / Web Apps:** Commit a single lockfile matching the package manager (`packageManager` field in `package.json`) and enforce reproducible installs (`npm ci`, `pnpm install --frozen-lockfile`, `bun install --frozen-lockfile`) in CI and containers.
- **Deprecation / Maintenance Health:** Inspect lockfile/registry `deprecated` fields (surfaced natively by `npm`/`pnpm`/`yarn`, Renovate `:dependencyDashboard`, and `deps.dev` / `ecosyste.ms`).

## Min/Max Matrix Testing

- Verify CI tests against the minimum and latest supported Node.js / Bun versions declared in `engines`.
- For libraries with `peerDependencies` (e.g., React 18/19, TypeScript ranges), check whether CI validates both lower and upper peer ranges.

## Docs-from-Code & Release Channels

- **Docs-from-Code:** `TypeDoc` generates API reference directly from TypeScript types and TSDoc comments; `Starlight`, `VitePress`, or `Docusaurus` host guides/reference; API backends should pair OpenAPI schemas with Scalar/Redoc/Swagger UI.
- **Release & Beta Channels:** Use `changesets`, `semantic-release`, or PR-driven changelogs with **npm provenance** (`--provenance` via OIDC). Pre-release tracks publish under npm dist-tags (`--tag beta` / `--tag next` with SemVer `-beta.1` / `-rc.1`).

## Common Pitfalls

- Committing multiple conflicting lockfiles (e.g., both `package-lock.json` and `pnpm-lock.yaml`).
- Using `npm install` instead of `npm ci` / `--frozen-lockfile` in CI or Docker builds.
- Missing `jsx-a11y` / Biome a11y lint rules in web frontend projects.
- Exposing private credentials in public frontend build env vars (`VITE_*`, `NEXT_PUBLIC_*`, `NUXT_PUBLIC_*`, `REACT_APP_*`, `PUBLIC_*` paired with secret/private/service-role suffixes); verify against intentionally public publishable keys (e.g., `STRIPE_PUBLISHABLE_KEY`) to avoid false positives.
- Shipping unbundled dev dependencies or missing TypeScript `.d.ts` declarations (`attw` / `publint`) in published libraries.
