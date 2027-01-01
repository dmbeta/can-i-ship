#!/usr/bin/env python3
"""Read-only Phase 0 discovery and local CLI scanner probe for can-i-ship.

Zero third-party dependencies (Python 3.11+ standard library only).
Never modifies the target repository.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".terraform",
    ".can-i-ship",
    ".readiness",
    "fixtures",
    "testdata",
}

META_COMMENT_RE = re.compile(r"<!--\s*can-i-ship:meta\s+(\{.*?\})\s*-->")

TOOLS_BY_CATEGORY: dict[str, list[str]] = {
    "SEC": ["gitleaks", "trufflehog", "semgrep", "ast-grep", "bandit", "gosec", "cargo-geiger"],
    "DEP": [
        "osv-scanner",
        "trivy",
        "syft",
        "scorecard",
        "eol",
        "eol-check",
        "pip-audit",
        "deptry",
        "pip-licenses",
        "govulncheck",
        "go-licenses",
        "cargo-audit",
        "cargo-deny",
        "cargo-machete",
        "knip",
        "license-checker",
    ],
    "GOV": ["gh", "glab", "fj", "gt", "tea", "alex", "woke"],
    "QUAL": [
        "zizmor",
        "actionlint",
        "mise",
        "prek",
        "pre-commit",
        "lefthook",
        "hk",
        "ruff",
        "basedpyright",
        "mypy",
        "ty",
        "golangci-lint",
        "gofmt",
        "clippy-driver",
        "rustfmt",
        "biome",
        "eslint",
        "prettier",
        "tsc",
    ],
    "TEST": ["pytest", "nox", "tox", "hatch", "uv", "go", "cargo", "vitest", "node", "bun"],
    "DOCS": ["lychee", "rumdl", "typos", "cspell", "mkdocs", "sphinx-build", "mdbook"],
    "INFRA": ["trivy", "checkov", "hadolint", "tofu", "terraform", "docker", "helm", "kubectl"],
    "A11Y": ["pa11y", "pa11y-ci", "axe", "lhci", "playwright"],
    "REL": [
        "cosign",
        "goreleaser",
        "cargo-dist",
        "release-plz",
        "git-cliff",
        "release-please",
        "semantic-release",
    ],
}

ALWAYS_CATEGORIES = ["SEC", "DEP", "GOV", "QUAL", "TEST", "DOCS"]


def run_git(repo: Path, args: list[str], timeout: float = 5.0) -> tuple[int, str]:
    """Run a read-only git command safely."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def walk_repo_files(repo: Path, max_depth: int = 4) -> list[str]:
    """Collect relative POSIX file paths up to max_depth, skipping heavy/vendor dirs."""
    results: list[str] = []
    base_parts = len(repo.resolve().parts)
    for root, dirs, files in os.walk(repo):
        root_path = Path(root)
        depth = len(root_path.resolve().parts) - base_parts
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if depth >= max_depth:
            dirs[:] = []
        rel_root = root_path.relative_to(repo)
        for fname in sorted(files):
            rel = (rel_root / fname).as_posix() if rel_root != Path(".") else fname
            results.append(rel)
    return results


def detect_git_state(repo: Path) -> dict[str, Any]:
    """Capture read-only git HEAD, branch, dirty status, and remotes."""
    rc, inside = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or inside != "true":
        return {
            "isGitRepo": False,
            "headSha": None,
            "branch": None,
            "worktreeDirty": False,
            "remotes": [],
        }

    rc_head, head_sha = run_git(repo, ["rev-parse", "HEAD"])
    if rc_head != 0 or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        head_sha_val: str | None = None
    else:
        head_sha_val = head_sha

    rc_branch, branch = run_git(repo, ["branch", "--show-current"])
    rc_status, status_out = run_git(repo, ["status", "--porcelain"])
    rc_rem, rem_out = run_git(repo, ["remote", "-v"])

    remotes: list[str] = []
    if rc_rem == 0 and rem_out:
        seen: set[str] = set()
        for line in rem_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] not in seen:
                seen.add(parts[1])
                remotes.append(parts[1])

    return {
        "isGitRepo": True,
        "headSha": head_sha_val,
        "branch": branch if rc_branch == 0 and branch else None,
        "worktreeDirty": rc_status == 0 and bool(status_out),
        "remotes": remotes,
    }


def detect_forge(remotes: list[str], files: list[str]) -> str:
    """Identify forge from git remotes or forge config directories."""
    joined = " ".join(remotes).lower()
    if "github.com" in joined or ".ghe.com" in joined:
        return "github"
    if "gitlab.com" in joined or "gitlab" in joined:
        return "gitlab"
    if "codeberg.org" in joined or "gitea" in joined or "forgejo" in joined:
        return "gitea-forgejo"

    if any(f.startswith(".github/") for f in files):
        return "github"
    if any(f == ".gitlab-ci.yml" or f.startswith(".gitlab/") for f in files):
        return "gitlab"
    if any(f.startswith(".gitea/") or f.startswith(".forgejo/") for f in files):
        return "gitea-forgejo"
    return "generic-git"


def detect_languages(files: list[str]) -> list[str]:
    """Detect supported starter language packs from manifests and source extensions."""
    langs: list[str] = []
    file_set = set(files)
    basenames = {Path(f).name for f in files}

    if (
        "pyproject.toml" in file_set
        or "setup.py" in file_set
        or "setup.cfg" in file_set
        or any(b.startswith("requirements") and b.endswith(".txt") for b in basenames)
        or any(f.endswith(".py") for f in files)
    ):
        langs.append("python")

    if "go.mod" in file_set or any(f.endswith(".go") for f in files):
        langs.append("go")

    if "Cargo.toml" in file_set or any(f.endswith(".rs") for f in files):
        langs.append("rust")

    if (
        "package.json" in file_set
        or "tsconfig.json" in file_set
        or "deno.json" in file_set
        or any(f.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")) for f in files)
    ):
        langs.append("js-ts")

    return langs


def detect_stacks(files: list[str]) -> tuple[list[str], dict[str, bool]]:
    """Detect starter IaC/container stacks and multi-environment parameterization signals."""
    stacks: list[str] = []
    basenames = [Path(f).name for f in files]

    has_docker = any(
        b == "Dockerfile"
        or b.startswith("Dockerfile.")
        or b.endswith(".Dockerfile")
        or b in {"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"}
        for b in basenames
    )
    if has_docker:
        stacks.append("docker")

    has_tf = any(
        f.endswith(".tf") or f.endswith(".tf.json") or f.endswith(".terraform.lock.hcl")
        for f in files
    )
    if has_tf:
        stacks.append("terraform-opentofu")

    has_k8s_or_helm = any(
        Path(f).name in {"Chart.yaml", "kustomization.yaml", "skaffold.yaml"}
        or f.startswith(("k8s/", "kubernetes/", "helm/", "charts/"))
        for f in files
    )
    has_other_iac = any(
        Path(f).name
        in {"template.yaml", "samconfig.toml", "cdk.json", "Pulumi.yaml", "serverless.yml"}
        for f in files
    )
    has_parameterized_iac = any(
        f.endswith(".tfvars")
        or f.endswith(".tfvars.example")
        or "/environments/" in f"/{f}"
        or "/envs/" in f"/{f}"
        or "/modules/" in f"/{f}"
        or Path(f).name in {"compose.staging.yml", "compose.prod.yml"}
        for f in files
    )

    infra_signals = {
        "hasDocker": has_docker,
        "hasTerraformOrOpenTofu": has_tf,
        "hasKubernetesOrHelm": has_k8s_or_helm,
        "hasOtherIaC": has_other_iac,
        "hasParameterizedIaC": has_parameterized_iac,
        "hasStagingOrPreviewSignal": any(
            any(tok in f.lower() for tok in ("staging", "preview", "preprod", "qa"))
            for f in files
            if f.startswith((".github/workflows/", "environments/", "envs/", "deploy/"))
            or f.endswith((".tfvars", ".yml", ".yaml"))
        ),
    }
    return stacks, infra_signals


def detect_ui_and_types(
    repo: Path, files: list[str], langs: list[str]
) -> tuple[bool, list[str], list[str]]:
    """Infer UI surfaces and likely project types from repository files."""
    ui_surfaces: list[str] = []
    project_types: list[str] = []
    file_set = set(files)

    has_web_files = any(
        f.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss")) for f in files
    )
    pkg_data: dict[str, Any] = {}
    pkg_path = repo / "package.json"
    if pkg_path.is_file():
        try:
            pkg_data = json.loads(pkg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pkg_data = {}

    deps = {
        **(pkg_data.get("dependencies") or {}),
        **(pkg_data.get("devDependencies") or {}),
    }
    web_deps = {
        "react",
        "react-dom",
        "vue",
        "svelte",
        "next",
        "nuxt",
        "astro",
        "vite",
        "@angular/core",
    }
    mobile_deps = {"react-native", "expo", "@capacitor/core"}
    desktop_deps = {"electron", "@tauri-apps/api", "@tauri-apps/cli"}

    if has_web_files or any(d in deps for d in web_deps):
        ui_surfaces.append("web")
        project_types.append("web-app")
    if any(d in deps for d in mobile_deps) or any(
        f.endswith((".xcodeproj/project.pbxproj", "AndroidManifest.xml", "pubspec.yaml"))
        for f in files
    ):
        ui_surfaces.append("mobile")
        project_types.append("mobile-app")
    if any(d in deps for d in desktop_deps) or "src-tauri/tauri.conf.json" in file_set:
        ui_surfaces.append("desktop")
        project_types.append("desktop-app")

    # Agent skill detection
    if any(Path(f).name == "SKILL.md" for f in files):
        project_types.append("agent-skill")

    # CLI / library heuristics
    pyproject_path = repo / "pyproject.toml"
    if pyproject_path.is_file():
        try:
            py_text = pyproject_path.read_text(encoding="utf-8")
        except OSError:
            py_text = ""
        if "[project.scripts]" in py_text or "[tool.poetry.scripts]" in py_text:
            project_types.append("cli")
        if "[build-system]" in py_text and "library" not in project_types:
            project_types.append("library")

    if "bin" in pkg_data:
        project_types.append("cli")
    if (
        any(k in pkg_data for k in ("exports", "main", "module", "types"))
        and "web-app" not in project_types
    ):
        project_types.append("library")

    if "Cargo.toml" in file_set:
        if any(f.endswith("src/lib.rs") for f in files):
            project_types.append("library")
        if any(f.endswith("src/main.rs") for f in files):
            project_types.append("cli")

    if "go.mod" in file_set and any(f.startswith("cmd/") for f in files):
        project_types.append("cli")

    # Deduplicate preserving order
    dedup_ui = list(dict.fromkeys(ui_surfaces))
    dedup_types = list(dict.fromkeys(project_types))
    return bool(dedup_ui), dedup_ui, dedup_types


def detect_signals(repo: Path, files: list[str], is_git: bool) -> dict[str, Any]:
    """Collect governance, hooks, docs-from-code, changelog, beta, and AI trailer signals."""
    file_set = set(files)
    basenames_upper = {Path(f).name.upper() for f in files if "/" not in f}

    # Check AI trailers in recent git log (read-only)
    ai_trailers = False
    if is_git:
        rc, log_out = run_git(repo, ["log", "-n", "50", "--format=%B"])
        if rc == 0 and re.search(
            r"^(Co-authored-by|Assisted-by|Generated-by):", log_out, re.IGNORECASE | re.MULTILINE
        ):
            ai_trailers = True

    has_prerelease_tags = False
    if is_git:
        rc, tags_out = run_git(repo, ["tag", "-l"])
        if rc == 0 and re.search(r"-(alpha|beta|rc)\b", tags_out, re.IGNORECASE):
            has_prerelease_tags = True

    return {
        "governance": {
            "hasLicense": any(
                b.startswith("LICENSE") or b.startswith("COPYING") for b in basenames_upper
            ),
            "hasSecurityPolicy": "SECURITY.MD" in basenames_upper
            or ".github/SECURITY.md" in file_set,
            "hasContributing": "CONTRIBUTING.MD" in basenames_upper,
            "hasCodeOfConduct": "CODE_OF_CONDUCT.MD" in basenames_upper,
            "hasAgenticDocs": "AGENTS.MD" in basenames_upper or "CLAUDE.MD" in basenames_upper,
            "hasSkillsLock": "skills-lock.json" in file_set,
            "aiTrailersInRecentCommits": ai_trailers,
        },
        "hooksAndCi": {
            "hasMise": "mise.toml" in file_set or ".mise.toml" in file_set,
            "hasPreCommitConfig": ".pre-commit-config.yaml" in file_set,
            "hasLefthook": "lefthook.yml" in file_set or ".lefthook.yml" in file_set,
            "hasHk": "hk.pkl" in file_set,
            "hasGitHubWorkflows": any(f.startswith(".github/workflows/") for f in files),
            "hasGitLabCi": ".gitlab-ci.yml" in file_set,
            "hasDependabot": ".github/dependabot.yml" in file_set
            or ".github/dependabot.yaml" in file_set,
            "hasRenovate": any(
                f in file_set for f in ("renovate.json", "renovate.json5", ".github/renovate.json")
            ),
        },
        "docsAndRelease": {
            "hasReadme": any(b.startswith("README") for b in basenames_upper),
            "hasChangelog": any(b.startswith("CHANGELOG") for b in basenames_upper),
            "hasHostedDocsConfig": any(
                Path(f).name
                in {
                    "mkdocs.yml",
                    "mkdocs.yaml",
                    "book.toml",
                    "typedoc.json",
                    ".readthedocs.yaml",
                    ".readthedocs.yml",
                }
                or Path(f).name.startswith(("docusaurus.config.", "astro.config."))
                or ".vitepress/" in f
                or f == "docs/conf.py"
                for f in files
            ),
            "hasOpenApiSpec": any(
                Path(f).name.lower().startswith(("openapi.", "swagger."))
                and f.endswith((".yml", ".yaml", ".json"))
                for f in files
            ),
            "hasPrDrivenChangelogConfig": any(
                f in file_set
                for f in (
                    ".github/release.yml",
                    ".github/release-drafter.yml",
                    "cliff.toml",
                )
            ),
            "hasBetaTrackSignal": has_prerelease_tags
            or any(f.startswith("fastlane/") for f in files),
        },
    }


def detect_prior_audit(repo: Path, git_state: dict[str, Any]) -> dict[str, Any] | None:
    """Detect prior local report card and compute git diff since last audited SHA."""
    json_path = repo / ".can-i-ship" / "report-card.json"
    md_candidates = [
        repo / ".can-i-ship" / "report-card.md",
        repo / "can-i-ship-report.md",
    ]

    prior: dict[str, Any] | None = None
    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            prior = {
                "source": "local-json",
                "pathOrUrl": json_path.relative_to(repo).as_posix(),
                "commitSha": data.get("auditedCommitSha"),
                "auditedAt": data.get("generatedAt"),
                "maturityTier": (data.get("projectProfile") or {}).get("maturityTier"),
                "verdict": data.get("overallVerdict"),
            }
        except (OSError, json.JSONDecodeError):
            prior = None

    if prior is None:
        for md_path in md_candidates:
            if not md_path.is_file():
                continue
            try:
                head_text = md_path.read_text(encoding="utf-8")[:4096]
            except OSError:
                continue
            match = META_COMMENT_RE.search(head_text)
            if match:
                try:
                    meta = json.loads(match.group(1))
                    prior = {
                        "source": "local-markdown",
                        "pathOrUrl": md_path.relative_to(repo).as_posix(),
                        "commitSha": meta.get("commitSha"),
                        "auditedAt": meta.get("auditedAt"),
                        "maturityTier": meta.get("maturityTier"),
                        "verdict": meta.get("verdict"),
                    }
                    break
                except json.JSONDecodeError:
                    continue

    if prior is None:
        return None

    # Compute elapsed days if auditedAt is valid ISO-8601
    days_elapsed: int | None = None
    audited_at = prior.get("auditedAt")
    if isinstance(audited_at, str) and audited_at:
        try:
            parsed = dt.datetime.fromisoformat(audited_at.replace("Z", "+00:00"))
            now = dt.datetime.now(dt.UTC)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.UTC)
            days_elapsed = max(0, (now - parsed).days)
        except ValueError:
            days_elapsed = None
    prior["daysSinceLastAudit"] = days_elapsed

    # Compute git delta since lastSha
    commits_since: int | None = None
    changed_files: list[str] = []
    last_sha = prior.get("commitSha")
    if (
        git_state.get("isGitRepo")
        and isinstance(last_sha, str)
        and re.fullmatch(r"[0-9a-f]{40}", last_sha)
        and git_state.get("headSha")
    ):
        rc_cnt, cnt_out = run_git(repo, ["rev-list", "--count", f"{last_sha}..HEAD"])
        if rc_cnt == 0 and cnt_out.isdigit():
            commits_since = int(cnt_out)
        rc_diff, diff_out = run_git(repo, ["diff", "--name-only", f"{last_sha}..HEAD"])
        if rc_diff == 0 and diff_out:
            changed_files = [line.strip() for line in diff_out.splitlines() if line.strip()]

    prior["commitsSinceLastAudit"] = commits_since
    prior["changedFilesSinceLastAudit"] = changed_files
    return prior


def check_report_dir_gitignored(repo: Path, is_git: bool) -> bool:
    """Return True if .can-i-ship/ is ignored by git (read-only check)."""
    if not is_git:
        return False
    rc, _ = run_git(repo, ["check-ignore", "-q", ".can-i-ship/"])
    return rc == 0


def probe_tools(include_versions: bool = False) -> dict[str, dict[str, dict[str, Any]]]:
    """Probe PATH for local CLI tools grouped by category without mutating anything."""
    cache: dict[str, dict[str, Any]] = {}
    availability: dict[str, dict[str, dict[str, Any]]] = {}

    for cat, tools in TOOLS_BY_CATEGORY.items():
        availability[cat] = {}
        for tool in tools:
            if tool not in cache:
                found = shutil.which(tool)
                entry: dict[str, Any] = {
                    "installed": found is not None,
                    "path": found,
                    "version": None,
                }
                if found and include_versions:
                    try:
                        proc = subprocess.run(
                            [found, "--version"],
                            capture_output=True,
                            text=True,
                            timeout=2.0,
                            check=False,
                        )
                        first_line = (proc.stdout or proc.stderr).strip().splitlines()
                        if first_line:
                            entry["version"] = first_line[0][:120]
                    except (OSError, subprocess.SubprocessError):
                        entry["version"] = None
                cache[tool] = entry
            availability[cat][tool] = cache[tool]
    return availability


def compute_triggered_categories(
    project_types: list[str],
    stacks: list[str],
    infra_signals: dict[str, bool],
    has_ui: bool,
) -> list[str]:
    """Recommend triggered categories based on discovered repository shape."""
    triggered = list(ALWAYS_CATEGORIES)

    if (
        stacks
        or infra_signals.get("hasKubernetesOrHelm")
        or infra_signals.get("hasOtherIaC")
        or any(t in project_types for t in ("web-app", "api-service"))
    ):
        triggered.append("INFRA")

    if has_ui:
        triggered.append("A11Y")

    if any(t in project_types for t in ("library", "cli", "desktop-app", "mobile-app")):
        triggered.append("REL")

    return triggered


def discover_repo(repo_path: Path, include_versions: bool = False) -> dict[str, Any]:
    """Run full Phase 0 discovery on target repository."""
    repo = repo_path.resolve()
    files = walk_repo_files(repo)
    git_state = detect_git_state(repo)
    forge = detect_forge(git_state["remotes"], files)
    languages = detect_languages(files)
    stacks, infra_signals = detect_stacks(files)
    has_ui, ui_surfaces, project_types = detect_ui_and_types(repo, files, languages)
    signals = detect_signals(repo, files, git_state["isGitRepo"])
    signals["infra"] = infra_signals
    prior_audit = detect_prior_audit(repo, git_state)
    report_ignored = check_report_dir_gitignored(repo, git_state["isGitRepo"])
    triggered = compute_triggered_categories(project_types, stacks, infra_signals, has_ui)

    return {
        "schemaVersion": SCHEMA_VERSION,
        "repoPath": str(repo),
        "repoName": repo.name,
        "gitState": git_state,
        "priorAudit": prior_audit,
        "projectTypes": project_types,
        "visibility": None,
        "maturityTier": prior_audit.get("maturityTier") if prior_audit else None,
        "auditMode": "incremental" if prior_audit else "full",
        "outputTargets": ["local"],
        "languages": languages,
        "forge": forge,
        "stacks": stacks,
        "hasUi": has_ui,
        "uiSurfaces": ui_surfaces,
        "signals": signals,
        "triggeredCategories": triggered,
        "matchedPacks": {
            "categories": [f"references/categories/{c.lower()}.md" for c in triggered],
            "languages": [f"references/languages/{lang}.md" for lang in languages],
            "forge": f"references/forges/{forge}.md",
            "stacks": [f"references/stacks/{stack}.md" for stack in stacks],
        },
        "aiDisclosure": {
            "projectLevel": None,
            "contributorPolicy": None,
            "trailersDetected": signals["governance"]["aiTrailersInRecentCommits"],
        },
        "executionPreferences": {
            "allowNetworkLookups": False,
            "allowLiveSecretVerification": False,
            "missingToolBehavior": "skip-and-report",
        },
        "toolAvailability": probe_tools(include_versions=include_versions),
        "reportDirGitignored": report_ignored,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Phase 0 discovery and local CLI scanner probe for can-i-ship."
    )
    parser.add_argument("--repo", default=".", help="Path to target repository (default: .)")
    parser.add_argument(
        "--format",
        choices=["json", "summary"],
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--versions",
        action="store_true",
        help="Also query --version on installed tools (slower, still read-only)",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo)
    if not repo.is_dir():
        print(
            f"Error: repository path does not exist or is not a directory: {repo}", file=sys.stderr
        )
        return 2

    profile = discover_repo(repo, include_versions=args.versions)
    if args.format == "json":
        print(json.dumps(profile, indent=2))
    else:
        print(f"Repository: {profile['repoName']} ({profile['repoPath']})")
        print(
            f"HEAD: {profile['gitState']['headSha']} (dirty={profile['gitState']['worktreeDirty']})"
        )
        print(f"Languages: {', '.join(profile['languages']) or 'none detected'}")
        print(f"Forge: {profile['forge']} | Stacks: {', '.join(profile['stacks']) or 'none'}")
        print(f"Triggered Categories: {', '.join(profile['triggeredCategories'])}")
        print(f".can-i-ship/ gitignored: {profile['reportDirGitignored']}")
        if profile["priorAudit"]:
            pa = profile["priorAudit"]
            print(
                f"Prior audit found ({pa['source']}): commit={pa['commitSha']}, "
                f"changed_files={len(pa['changedFilesSinceLastAudit'])}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
