# Category Guide: `<CAT>` — <Category Title>

<!-- Copy to skills/can-i-ship/references/categories/<id>.md and link from SKILL.md -->

## Persona & Scope

- **Persona:** Read-Only `<Category Title>` Auditor.
- Concise summary of what this auditor owns and what is out of scope.

## Trigger Conditions

- Exact Project Profile conditions under which Phase 0/1 triggers this category.

## Fixed Finding Groups

- **`<CAT>.1` — <Group Name>:** Brief scope.
- **`<CAT>.2` — <Group Name>:** Brief scope.

## Deference Order & Tools

1. **Official deterministic tools:** CLI names and preferred read-only JSON/SARIF commands (plus delegation to matched language/forge/stack packs).
2. **Living standards:** Canonical standard IDs from `references/standards.md`.
3. **Pinned external skills:** Relevant entries from `references/external-references.json`.
4. **Qualitative / glue checks:** Concise checklist items where no deterministic tool exists.

## Verification & Anti-FP Checks

- How to verify scanner findings against source code and eliminate common false positives without rationalizing away real issues.

## Manual Checks

- Items that MUST be emitted as `MANUAL-CHECK` rather than guessed by automation.

## Maturity Calibration

- How severity shifts across `poc-research`, `educational-template`, `alpha-hobby`, `beta-preview`, `oss-v1`, and `production` (including explicit non-blocker guardrails).
