<!-- can-i-ship:meta {"schemaVersion":"1.0.0","commitSha":"<40-char-sha-or-null>","worktreeDirty":false,"auditedAt":"<ISO-8601-UTC>","maturityTier":"<tier>","verdict":"<VERDICT>"} -->

# Release-Readiness Report Card

> **Verdict:** `<READY | READY WITH NOTES | CONDITIONAL | INCOMPLETE AUDIT | NOT READY>`
> **Audited Commit:** `<short-sha>` (`<clean | dirty worktree>`) | **Audited At:** `<ISO-8601-UTC>`
> **Project Profile:** `<projectTypes>` | **Visibility:** `<visibility>` | **Maturity Tier:** `<maturityTier>` | **Audit Mode:** `<full | incremental>`

## Delta Summary (Since `<previous-short-sha>`)

<!-- Omit this section on first-run audits -->
- **Resolved:** `<N>` (`<resolved IDs>`)
- **New:** `<N>`
- **Still Open:** `<N>`
- **Carried Over (`defer` / `wontfix` / `context`):** `<N>`

## Category Breakdown

| Category | Status | Grade | Blockers | High | Medium | Low/Info | Manual | Plan-Gated | Skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `SEC` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `DEP` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `GOV` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `QUAL` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `TEST` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `DOCS` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `INFRA` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `A11Y` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `REL` | `<STATUS>` | `<GRADE>` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

---

## Findings by Category

### SEC — AppSec & Secrets

- **[SEC.1.a]** `BLOCKER` `AUTO-FIXABLE` **Example finding title** <!-- fp:01234567 -->
  - *Source:* `tool-name` (`rule-id`) — `path/to/file:14`
  - *Reference:* OWASP Top 10:2025 / OpenSSF Scorecard
  - *Remediation:* Concrete, minimal fix description.
  - *User Note:* <!-- reply: fix / defer / wontfix / context -->

---

## How to Respond & Hand Off

Reply directly in chat or edit the `*User Note:*` lines above using:

- `fix` (or `fix: <guidance>`) — approve for an implementation agent to resolve.
- `defer: <reason / milestone>` — carry forward without re-nagging until the next milestone.
- `wontfix: <reason>` — record as an intentional tradeoff (preserved across future audits by fingerprint).
- `context: <clarification>` — supply missing context for re-evaluation.

Example reply:
> `Fix SEC.1.a and DEP.2.b; defer REL.4.a (no Apple Developer cert yet); mark A11Y.3.a WONTFIX (internal CLI).`
