# Language Pack: <Language Name>

<!-- Copy to skills/can-i-ship/references/languages/<slug>.md and link from SKILL.md -->

## Detection Signals

- Primary manifests: `<manifest files>`
- Lockfiles: `<lockfile names>`
- Source extensions / markers: `<extensions>`

## Tool Matrix

| Check | Official / Standard Tool(s) | Preferred Read-Only Command |
| --- | --- | --- |
| **Manifest / Lock** | `<package manager>` | `<read-only check command>` |
| **Lint / Format** | `<linter>` / `<formatter>` | `<check command>` |
| **Type Check** | `<type checker>` | `<check command>` |
| **SAST** | `<sast tool>`, `semgrep` | `<json/sarif command>` |
| **Vuln Scan** | `<vuln scanner>`, `osv-scanner` | `<json command>` |
| **Unused Deps** | `<unused dep checker>` | `<command>` |
| **License Check** | `<license checker>` | `<command>` |
| **Coverage** | `<coverage tool>` | `<command>` |
| **Matrix / Min-Max** | `<matrix tool>` | `<command>` |
| **Docs-from-Code** | `<doc generator>` | `<check/build command>` |
| **Release / Dist** | `<release tool>` | `<registry / trusted publisher>` |

## Version Bounds & Lockfile Rules

- **Libraries:** Declare compatible version ranges; avoid completely unpinned bare names and overly strict exact pins where a range belongs.
- **Applications / Services:** Commit lockfiles and enforce reproducible (`--frozen` / `--locked`) installs in CI.

## Min/Max Matrix Testing

- Explain how to verify that declared minimum and maximum compatible dependency and runtime versions are actually tested in CI.

## Docs-from-Code & Release Channels

- Ecosystem tools for generating co-located reference documentation directly from code comments/docstrings/schemas.
- Pre-release / beta channels (e.g., staging registry or pre-release dist-tags) and automated publishing with provenance.

## Common Pitfalls

- Bullet list of the top ecosystem-specific release-readiness pitfalls.
