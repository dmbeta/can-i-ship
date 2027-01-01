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
import urllib.parse
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple, TypedDict

SCHEMA_VERSION = "1.0.0"


class Category(StrEnum):
    SEC = "SEC"
    DEP = "DEP"
    GOV = "GOV"
    QUAL = "QUAL"
    TEST = "TEST"
    DOCS = "DOCS"
    INFRA = "INFRA"
    A11Y = "A11Y"
    REL = "REL"


class Forge(StrEnum):
    GITHUB = "github"
    GITLAB = "gitlab"
    GITEA_FORGEJO = "gitea-forgejo"
    GENERIC_GIT = "generic-git"


class AuditMode(StrEnum):
    FULL = "full"
    INCREMENTAL = "incremental"


class GitCommandResult(NamedTuple):
    returncode: int
    stdout: str


class UiAndTypes(NamedTuple):
    has_ui: bool
    ui_surfaces: list[str]
    project_types: list[str]


class GitState(TypedDict):
    isGitRepo: bool
    headSha: str | None
    branch: str | None
    worktreeDirty: bool
    remotes: list[str]


class PriorAudit(TypedDict):
    source: str
    pathOrUrl: str
    commitSha: str | None
    auditedAt: str | None
    maturityTier: str | None
    verdict: str | None
    daysSinceLastAudit: int | None
    commitsSinceLastAudit: int | None
    changedFilesSinceLastAudit: list[str]


class ToolStatus(TypedDict):
    installed: bool
    path: str | None
    version: str | None


class InfraSignals(TypedDict):
    hasDocker: bool
    hasTerraformOrOpenTofu: bool
    hasKubernetesOrHelm: bool
    hasOtherIaC: bool
    hasParameterizedIaC: bool
    hasStagingOrPreviewSignal: bool
    hasDevContainer: bool


class RepoShapeSignals(TypedDict):
    totalFiles: int
    hasCodeOrManifests: bool
    isEmptyOrDocsOnly: bool


class AppCapabilitySignals(TypedDict):
    hasPaidAiSdk: bool
    hasPaymentSdk: bool
    hasEmailOrSmsSdk: bool
    hasFileUploadOrMediaLib: bool
    hasAuthOrPublicSignupLib: bool
    hasUntrustedCodeExecLib: bool
    hasSecurityTxt: bool


class MatchedPacks(TypedDict):
    categories: list[str]
    languages: list[str]
    forge: str
    stacks: list[str]


class AiDisclosure(TypedDict):
    projectLevel: str | None
    contributorPolicy: str | None
    trailersDetected: bool


class ExecutionPreferences(TypedDict):
    allowNetworkLookups: bool
    allowLiveSecretVerification: bool
    missingToolBehavior: str


class ProjectProfile(TypedDict):
    schemaVersion: str
    repoPath: str
    repoName: str
    gitState: GitState
    priorAudit: PriorAudit | None
    projectTypes: list[str]
    deploymentModel: str | None
    visibility: str | None
    maturityTier: str | None
    auditMode: str
    outputTargets: list[str]
    languages: list[str]
    forge: str
    stacks: list[str]
    hasUi: bool
    uiSurfaces: list[str]
    signals: dict[str, Any]
    triggeredCategories: list[str]
    matchedPacks: MatchedPacks
    aiDisclosure: AiDisclosure
    executionPreferences: ExecutionPreferences
    toolAvailability: dict[str, dict[str, ToolStatus]]
    reportDirGitignored: bool


SKIP_DIRS = frozenset(
    {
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
)

META_COMMENT_RE = re.compile(r"<!--\s*can-i-ship:meta\s+(\{.*?\})\s*-->")

TOOLS_BY_CATEGORY: dict[Category, tuple[str, ...]] = {
    Category.SEC: (
        "gitleaks",
        "trufflehog",
        "semgrep",
        "ast-grep",
        "bandit",
        "gosec",
        "cargo-geiger",
    ),
    Category.DEP: (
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
    ),
    Category.GOV: ("gh", "glab", "fj", "gt", "tea", "alex", "woke"),
    Category.QUAL: (
        "zizmor",
        "actionlint",
        "mise",
        "prek",
        "pre-commit",
        "lefthook",
        "hk",
        "ruff",
        "pyrefly",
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
    ),
    Category.TEST: ("pytest", "nox", "tox", "hatch", "uv", "go", "cargo", "vitest", "node", "bun"),
    Category.DOCS: (
        "lychee",
        "rumdl",
        "typos",
        "cspell",
        "mkdocs",
        "sphinx-build",
        "mdbook",
        "spectral",
        "redocly",
    ),
    Category.INFRA: (
        "trivy",
        "checkov",
        "hadolint",
        "dockle",
        "tofu",
        "terraform",
        "docker",
        "helm",
        "kubectl",
    ),
    Category.A11Y: ("pa11y", "pa11y-ci", "axe", "lhci", "playwright"),
    Category.REL: (
        "cosign",
        "goreleaser",
        "cargo-dist",
        "release-plz",
        "git-cliff",
        "release-please",
        "semantic-release",
    ),
}

ALWAYS_CATEGORIES: tuple[Category, ...] = (
    Category.SEC,
    Category.DEP,
    Category.GOV,
    Category.QUAL,
    Category.TEST,
    Category.DOCS,
)


SCP_USERPASS_RE = re.compile(r"^([^:@/\s]+):([^@/\s]+)@(.+)$")

MAX_MANIFEST_READ_BYTES = 262_144

_DOC_ONLY_EXTENSIONS = frozenset({".md", ".markdown", ".mdx", ".rst", ".adoc", ".txt"})
_META_ONLY_BASENAMES = frozenset(
    {
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
        ".gitmodules",
        ".mailmap",
        ".dockerignore",
        "license",
        "copying",
        "codeowners",
        "authors",
        "notice",
        "patents",
    }
)
_ADR_DIR_PREFIXES = (
    "docs/adr/",
    "docs/adrs/",
    "adr/",
    "doc/adr/",
    "doc/architecture/decisions/",
)

_JS_API_DEPS = frozenset(
    {"express", "fastify", "hono", "koa", "@nestjs/core", "elysia", "@trpc/server"}
)
_MANIFEST_API_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"fastapi|flask|django|starlette|litestar|aiohttp|tornado|sanic|uvicorn|gunicorn|"
    r"github\.com/gin-gonic/gin|github\.com/labstack/echo|github\.com/gofiber/fiber|"
    r"github\.com/go-chi/chi|github\.com/gorilla/mux|"
    r"axum|actix-web|rocket|warp|poem"
    r")(?![a-z0-9_-])"
)

_JS_PAID_AI_DEPS = frozenset(
    {
        "openai",
        "@anthropic-ai/sdk",
        "@google/genai",
        "@google/generative-ai",
        "langchain",
        "@langchain/core",
        "llamaindex",
        "cohere-ai",
        "@mistralai/mistralai",
        "ai",
    }
)
_MANIFEST_PAID_AI_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"openai|anthropic|google-genai|google-generativeai|langchain|llama-index|"
    r"litellm|cohere|mistralai|async-openai|go-openai"
    r")(?![a-z0-9_-])"
)

_JS_PAYMENT_DEPS = frozenset(
    {
        "stripe",
        "@stripe/stripe-js",
        "@paddle/paddle-node-sdk",
        "braintree",
        "@lemonsqueezy/lemonsqueezy.js",
        "@adyen/api-library",
        "square",
    }
)
_MANIFEST_PAYMENT_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"stripe|stripe-go|async-stripe|braintree|adyen|paddle-python-sdk"
    r")(?![a-z0-9_-])"
)

_JS_EMAIL_SMS_DEPS = frozenset(
    {
        "twilio",
        "resend",
        "@sendgrid/mail",
        "postmark",
        "nodemailer",
        "@aws-sdk/client-ses",
        "mailgun.js",
    }
)
_MANIFEST_EMAIL_SMS_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"twilio|resend|sendgrid|postmarker|django-anymail|mailgun|lettre|gomail"
    r")(?![a-z0-9_-])"
)

_JS_UPLOAD_MEDIA_DEPS = frozenset({"multer", "formidable", "busboy", "uploadthing", "sharp"})
_MANIFEST_UPLOAD_MEDIA_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"python-multipart|pillow|imageio|pyvips"
    r")(?![a-z0-9_-])"
)

_JS_AUTH_DEPS = frozenset(
    {
        "next-auth",
        "@auth/core",
        "@clerk/nextjs",
        "@clerk/clerk-sdk-node",
        "@clerk/express",
        "@supabase/auth-helpers-nextjs",
        "@supabase/ssr",
        "passport",
        "lucia",
        "better-auth",
    }
)
_MANIFEST_AUTH_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"django-allauth|authlib|fastapi-users|flask-login|axum-login"
    r")(?![a-z0-9_-])"
)

_JS_UNTRUSTED_EXEC_DEPS = frozenset(
    {"isolated-vm", "vm2", "e2b", "@e2b/code-interpreter", "dockerode", "pyodide"}
)
_MANIFEST_UNTRUSTED_EXEC_RE = re.compile(
    r"(?<![a-z0-9_@/-])(?:"
    r"e2b|e2b-code-interpreter|wasmtime|wasmer|restrictedpython"
    r")(?![a-z0-9_-])"
)

_SECURITY_TXT_RE = re.compile(r"(?:^|/)\.well-known/security\.txt$", re.IGNORECASE)


def _read_bounded_text(path: Path) -> str:
    """Read a small text manifest safely without choking on huge files."""
    if not path.is_file():
        return ""
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(MAX_MANIFEST_READ_BYTES)
    except OSError:
        return ""


def _read_root_manifests(repo: Path, files: list[str]) -> tuple[dict[str, Any], set[str], str]:
    """Read root package.json and non-JS dependency manifests once for passive heuristics."""
    pkg_data: dict[str, Any] = {}
    pkg_path = repo / "package.json"
    if pkg_path.is_file():
        try:
            loaded = json.loads(_read_bounded_text(pkg_path))
            if isinstance(loaded, dict):
                pkg_data = loaded
        except json.JSONDecodeError:
            pkg_data = {}

    raw_deps = pkg_data.get("dependencies")
    raw_dev_deps = pkg_data.get("devDependencies")
    js_deps: set[str] = set()
    if isinstance(raw_deps, dict):
        js_deps.update(str(k).lower() for k in raw_deps)
    if isinstance(raw_dev_deps, dict):
        js_deps.update(str(k).lower() for k in raw_dev_deps)

    manifest_chunks: list[str] = []
    root_files = {f for f in files if "/" not in f}
    for name in ("pyproject.toml", "go.mod", "Cargo.toml"):
        if name in root_files:
            manifest_chunks.append(_read_bounded_text(repo / name))
    for name in sorted(root_files):
        if name.startswith("requirements") and name.endswith(".txt"):
            manifest_chunks.append(_read_bounded_text(repo / name))

    return pkg_data, js_deps, "\n".join(manifest_chunks).lower()


def _has_openapi_spec(files: list[str]) -> bool:
    return any(
        Path(f).name.lower().startswith(("openapi.", "swagger."))
        and f.endswith((".yml", ".yaml", ".json"))
        for f in files
    )


def detect_repo_shape(files: list[str]) -> RepoShapeSignals:
    """Detect whether a repository is empty or contains only docs/governance files."""
    has_code_or_manifests = False
    for rel in files:
        lower_rel = rel.lower()
        name_lower = Path(rel).name.lower()
        suffix_lower = Path(rel).suffix.lower()

        if lower_rel.startswith((".github/issue_template/", ".github/pull_request_template")):
            continue
        if suffix_lower in _DOC_ONLY_EXTENSIONS:
            if name_lower == "skill.md":
                has_code_or_manifests = True
                break
            continue
        if name_lower in _META_ONLY_BASENAMES or name_lower.startswith(("license", "copying")):
            continue
        has_code_or_manifests = True
        break

    return {
        "totalFiles": len(files),
        "hasCodeOrManifests": has_code_or_manifests,
        "isEmptyOrDocsOnly": not has_code_or_manifests,
    }


def detect_app_capabilities(
    files: list[str], js_deps: set[str], non_js_manifest_text: str
) -> AppCapabilitySignals:
    """Passive, manifest-level detection of high-blast-radius runtime capabilities."""
    return {
        "hasPaidAiSdk": bool(js_deps & _JS_PAID_AI_DEPS)
        or bool(_MANIFEST_PAID_AI_RE.search(non_js_manifest_text)),
        "hasPaymentSdk": bool(js_deps & _JS_PAYMENT_DEPS)
        or bool(_MANIFEST_PAYMENT_RE.search(non_js_manifest_text)),
        "hasEmailOrSmsSdk": bool(js_deps & _JS_EMAIL_SMS_DEPS)
        or bool(_MANIFEST_EMAIL_SMS_RE.search(non_js_manifest_text)),
        "hasFileUploadOrMediaLib": bool(js_deps & _JS_UPLOAD_MEDIA_DEPS)
        or bool(_MANIFEST_UPLOAD_MEDIA_RE.search(non_js_manifest_text)),
        "hasAuthOrPublicSignupLib": bool(js_deps & _JS_AUTH_DEPS)
        or bool(_MANIFEST_AUTH_RE.search(non_js_manifest_text)),
        "hasUntrustedCodeExecLib": bool(js_deps & _JS_UNTRUSTED_EXEC_DEPS)
        or bool(_MANIFEST_UNTRUSTED_EXEC_RE.search(non_js_manifest_text)),
        "hasSecurityTxt": any(_SECURITY_TXT_RE.search(f) for f in files),
    }


def sanitize_remote_url(url: str) -> str:
    """Strip embedded credentials (user:pass@) from git remote URLs."""
    stripped = url.strip()
    if "://" in stripped:
        parsed = urllib.parse.urlsplit(stripped)
        if parsed.username is not None or parsed.password is not None:
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
            return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
        return stripped
    scp_match = SCP_USERPASS_RE.match(stripped)
    if scp_match:
        return f"{scp_match.group(1)}@{scp_match.group(3)}"
    return stripped


def run_git(repo: Path, args: list[str], timeout: float = 5.0) -> GitCommandResult:
    """Run a read-only git command safely without invoking untrusted repo hooks or monitors."""
    try:
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.ext.allow=never",
                "-C",
                str(repo),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        return GitCommandResult(returncode=proc.returncode, stdout=proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return GitCommandResult(returncode=1, stdout="")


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


def detect_git_state(repo: Path) -> GitState:
    """Capture read-only git HEAD, branch, dirty status, and remotes."""
    inside_res = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if inside_res.returncode != 0 or inside_res.stdout != "true":
        return {
            "isGitRepo": False,
            "headSha": None,
            "branch": None,
            "worktreeDirty": False,
            "remotes": [],
        }

    head_res = run_git(repo, ["rev-parse", "HEAD"])
    head_sha_val: str | None = (
        head_res.stdout
        if head_res.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", head_res.stdout)
        else None
    )

    branch_res = run_git(repo, ["branch", "--show-current"])
    status_res = run_git(repo, ["status", "--porcelain"])
    rem_res = run_git(repo, ["remote", "-v"])

    remotes: list[str] = []
    if rem_res.returncode == 0 and rem_res.stdout:
        seen: set[str] = set()
        for line in rem_res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sanitized = sanitize_remote_url(parts[1])
                if sanitized not in seen:
                    seen.add(sanitized)
                    remotes.append(sanitized)

    return {
        "isGitRepo": True,
        "headSha": head_sha_val,
        "branch": branch_res.stdout if branch_res.returncode == 0 and branch_res.stdout else None,
        "worktreeDirty": status_res.returncode == 0 and bool(status_res.stdout),
        "remotes": remotes,
    }


def detect_forge(remotes: list[str], files: list[str]) -> Forge:
    """Identify forge from git remotes or forge config directories."""
    joined = " ".join(remotes).lower()
    if "github.com" in joined or ".ghe.com" in joined:
        return Forge.GITHUB
    if "gitlab.com" in joined or "gitlab" in joined:
        return Forge.GITLAB
    if "codeberg.org" in joined or "gitea" in joined or "forgejo" in joined:
        return Forge.GITEA_FORGEJO

    if any(f.startswith(".github/") for f in files):
        return Forge.GITHUB
    if any(f == ".gitlab-ci.yml" or f.startswith(".gitlab/") for f in files):
        return Forge.GITLAB
    if any(f.startswith(".gitea/") or f.startswith(".forgejo/") for f in files):
        return Forge.GITEA_FORGEJO
    return Forge.GENERIC_GIT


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


def detect_stacks(files: list[str]) -> tuple[list[str], InfraSignals]:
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

    infra_signals: InfraSignals = {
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
        "hasDevContainer": ".devcontainer/devcontainer.json" in set(files)
        or ".devcontainer.json" in set(files),
    }
    return stacks, infra_signals


def detect_ui_and_types(
    repo: Path,
    files: list[str],
    langs: list[str],
    pkg_data: dict[str, Any] | None = None,
    js_deps: set[str] | None = None,
    non_js_manifest_text: str | None = None,
) -> UiAndTypes:
    """Infer UI surfaces and likely project types from repository files."""
    del langs  # reserved for future language-specific heuristics
    ui_surfaces: list[str] = []
    project_types: list[str] = []
    file_set = set(files)

    if pkg_data is None or js_deps is None or non_js_manifest_text is None:
        pkg_data, js_deps, non_js_manifest_text = _read_root_manifests(repo, files)

    has_web_files = any(
        f.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss")) for f in files
    )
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

    if has_web_files or bool(js_deps & web_deps):
        ui_surfaces.append("web")
        project_types.append("web-app")
    if (
        bool(js_deps & _JS_API_DEPS)
        or bool(_MANIFEST_API_RE.search(non_js_manifest_text))
        or _has_openapi_spec(files)
    ):
        project_types.append("api-service")
    if bool(js_deps & mobile_deps) or any(
        f.endswith((".xcodeproj/project.pbxproj", "AndroidManifest.xml", "pubspec.yaml"))
        for f in files
    ):
        ui_surfaces.append("mobile")
        project_types.append("mobile-app")
    if bool(js_deps & desktop_deps) or "src-tauri/tauri.conf.json" in file_set:
        ui_surfaces.append("desktop")
        project_types.append("desktop-app")

    # Agent skill detection
    if any(Path(f).name == "SKILL.md" for f in files):
        project_types.append("agent-skill")

    # CLI / library heuristics
    pyproject_path = repo / "pyproject.toml"
    if pyproject_path.is_file():
        py_text = _read_bounded_text(pyproject_path)
        if "[project.scripts]" in py_text or "[tool.poetry.scripts]" in py_text:
            project_types.append("cli")
        if "[build-system]" in py_text and "library" not in project_types:
            project_types.append("library")

    if "bin" in pkg_data:
        project_types.append("cli")
    if (
        any(k in pkg_data for k in ("exports", "main", "module", "types"))
        and "web-app" not in project_types
        and "api-service" not in project_types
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
    return UiAndTypes(has_ui=bool(dedup_ui), ui_surfaces=dedup_ui, project_types=dedup_types)


def detect_signals(repo: Path, files: list[str], is_git: bool) -> dict[str, Any]:
    """Collect governance, hooks, docs-from-code, changelog, beta, and AI trailer signals."""
    file_set = set(files)
    basenames_upper = {Path(f).name.upper() for f in files if "/" not in f}

    # Check AI trailers in recent git log (read-only)
    ai_trailers = False
    if is_git:
        log_res = run_git(repo, ["log", "-n", "50", "--format=%B"])
        if log_res.returncode == 0 and re.search(
            r"^(Co-authored-by|Assisted-by|Generated-by):",
            log_res.stdout,
            re.IGNORECASE | re.MULTILINE,
        ):
            ai_trailers = True

    has_prerelease_tags = False
    if is_git:
        tags_res = run_git(repo, ["tag", "-l"])
        if tags_res.returncode == 0 and re.search(
            r"-(alpha|beta|rc)\b", tags_res.stdout, re.IGNORECASE
        ):
            has_prerelease_tags = True

    has_pkg_scripts = False
    pkg_path = repo / "package.json"
    if pkg_path.is_file():
        try:
            loaded = json.loads(pkg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("scripts"), dict):
                has_pkg_scripts = bool(loaded["scripts"])
        except (OSError, json.JSONDecodeError):
            has_pkg_scripts = False

    return {
        "governance": {
            "hasLicense": any(
                b.startswith("LICENSE") or b.startswith("COPYING") for b in basenames_upper
            ),
            "hasSecurityPolicy": "SECURITY.MD" in basenames_upper
            or ".github/SECURITY.md" in file_set,
            "hasContributing": "CONTRIBUTING.MD" in basenames_upper,
            "hasCodeOfConduct": "CODE_OF_CONDUCT.MD" in basenames_upper,
            "hasCodeowners": any(
                f in file_set for f in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
            ),
            "hasAgenticDocs": "AGENTS.MD" in basenames_upper or "CLAUDE.MD" in basenames_upper,
            "hasSkillsLock": "skills-lock.json" in file_set,
            "aiTrailersInRecentCommits": ai_trailers,
        },
        "hooksAndCi": {
            "hasMise": "mise.toml" in file_set or ".mise.toml" in file_set,
            "hasEditorConfig": ".editorconfig" in file_set,
            "hasTaskRunner": has_pkg_scripts
            or any(
                f in file_set
                for f in (
                    "mise.toml",
                    ".mise.toml",
                    "Makefile",
                    "justfile",
                    "Justfile",
                    "Taskfile.yml",
                    "Taskfile.yaml",
                )
            ),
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
            "hasOpenApiSpec": _has_openapi_spec(files),
            "hasAdrs": any(f.lower().startswith(_ADR_DIR_PREFIXES) for f in files),
            "adrPaths": sorted(
                {
                    prefix.rstrip("/")
                    for prefix in _ADR_DIR_PREFIXES
                    if any(f.lower().startswith(prefix) for f in files)
                }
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


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def detect_prior_audit(repo: Path, git_state: GitState) -> PriorAudit | None:
    """Detect prior local report card and compute git diff since last audited SHA."""
    json_path = repo / ".can-i-ship" / "report-card.json"
    md_candidates = (
        repo / ".can-i-ship" / "report-card.md",
        repo / "can-i-ship-report.md",
    )

    source: str | None = None
    path_or_url = ""
    commit_sha: str | None = None
    audited_at: str | None = None
    maturity_tier: str | None = None
    verdict: str | None = None

    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                source = "local-json"
                path_or_url = json_path.relative_to(repo).as_posix()
                commit_sha = _optional_str(data.get("auditedCommitSha"))
                audited_at = _optional_str(data.get("generatedAt"))
                raw_profile = data.get("projectProfile")
                if isinstance(raw_profile, dict):
                    maturity_tier = _optional_str(raw_profile.get("maturityTier"))
                verdict = _optional_str(data.get("overallVerdict"))
        except (OSError, json.JSONDecodeError):
            source = None

    if source is None:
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
                    if isinstance(meta, dict):
                        source = "local-markdown"
                        path_or_url = md_path.relative_to(repo).as_posix()
                        commit_sha = _optional_str(meta.get("commitSha"))
                        audited_at = _optional_str(meta.get("auditedAt"))
                        maturity_tier = _optional_str(meta.get("maturityTier"))
                        verdict = _optional_str(meta.get("verdict"))
                        break
                except json.JSONDecodeError:
                    continue

    if source is None:
        return None

    # Compute elapsed days if auditedAt is valid ISO-8601
    days_elapsed: int | None = None
    if audited_at:
        try:
            parsed = dt.datetime.fromisoformat(audited_at.replace("Z", "+00:00"))
            now = dt.datetime.now(dt.UTC)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.UTC)
            days_elapsed = max(0, (now - parsed).days)
        except ValueError:
            days_elapsed = None

    # Compute git delta since lastSha
    commits_since: int | None = None
    changed_files: list[str] = []
    if (
        git_state["isGitRepo"]
        and commit_sha is not None
        and re.fullmatch(r"[0-9a-f]{40}", commit_sha)
        and git_state["headSha"]
    ):
        cnt_res = run_git(repo, ["rev-list", "--count", f"{commit_sha}..HEAD"])
        if cnt_res.returncode == 0 and cnt_res.stdout.isdigit():
            commits_since = int(cnt_res.stdout)
        diff_res = run_git(repo, ["diff", "--name-only", f"{commit_sha}..HEAD"])
        if diff_res.returncode == 0 and diff_res.stdout:
            changed_files = [line.strip() for line in diff_res.stdout.splitlines() if line.strip()]

    return {
        "source": source,
        "pathOrUrl": path_or_url,
        "commitSha": commit_sha,
        "auditedAt": audited_at,
        "maturityTier": maturity_tier,
        "verdict": verdict,
        "daysSinceLastAudit": days_elapsed,
        "commitsSinceLastAudit": commits_since,
        "changedFilesSinceLastAudit": changed_files,
    }


def check_report_dir_gitignored(repo: Path, is_git: bool) -> bool:
    """Return True if .can-i-ship/ is ignored by git (read-only check)."""
    if not is_git:
        return False
    res = run_git(repo, ["check-ignore", "-q", ".can-i-ship/"])
    return res.returncode == 0


def probe_tools(include_versions: bool = False) -> dict[str, dict[str, ToolStatus]]:
    """Probe PATH for local CLI tools grouped by category without mutating anything."""
    cache: dict[str, ToolStatus] = {}
    availability: dict[str, dict[str, ToolStatus]] = {}

    for cat, tools in TOOLS_BY_CATEGORY.items():
        cat_key = cat.value
        availability[cat_key] = {}
        for tool in tools:
            if tool not in cache:
                found = shutil.which(tool)
                version: str | None = None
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
                            version = first_line[0][:120]
                    except (OSError, subprocess.SubprocessError):
                        version = None
                cache[tool] = {
                    "installed": found is not None,
                    "path": found,
                    "version": version,
                }
            availability[cat_key][tool] = cache[tool]
    return availability


def compute_triggered_categories(
    project_types: list[str],
    stacks: list[str],
    infra_signals: InfraSignals,
    has_ui: bool,
) -> list[str]:
    """Recommend triggered categories based on discovered repository shape."""
    triggered: list[str] = [c.value for c in ALWAYS_CATEGORIES]

    if (
        stacks
        or infra_signals["hasKubernetesOrHelm"]
        or infra_signals["hasOtherIaC"]
        or any(t in project_types for t in ("web-app", "api-service"))
    ):
        triggered.append(Category.INFRA.value)

    if has_ui:
        triggered.append(Category.A11Y.value)

    if (
        any(t in project_types for t in ("library", "cli", "desktop-app", "mobile-app"))
        or infra_signals["hasDocker"]
    ):
        triggered.append(Category.REL.value)

    return triggered


def discover_repo(repo_path: Path, include_versions: bool = False) -> ProjectProfile:
    """Run full Phase 0 discovery on target repository."""
    repo = repo_path.resolve()
    files = walk_repo_files(repo)
    git_state = detect_git_state(repo)
    forge = detect_forge(git_state["remotes"], files)
    languages = detect_languages(files)
    stacks, infra_signals = detect_stacks(files)
    pkg_data, js_deps, non_js_manifest_text = _read_root_manifests(repo, files)
    ui_types = detect_ui_and_types(
        repo,
        files,
        languages,
        pkg_data=pkg_data,
        js_deps=js_deps,
        non_js_manifest_text=non_js_manifest_text,
    )
    signals = detect_signals(repo, files, git_state["isGitRepo"])
    signals["infra"] = infra_signals
    signals["repoShape"] = detect_repo_shape(files)
    signals["appCapabilities"] = detect_app_capabilities(files, js_deps, non_js_manifest_text)
    prior_audit = detect_prior_audit(repo, git_state)
    report_ignored = check_report_dir_gitignored(repo, git_state["isGitRepo"])
    triggered = compute_triggered_categories(
        ui_types.project_types, stacks, infra_signals, ui_types.has_ui
    )

    return {
        "schemaVersion": SCHEMA_VERSION,
        "repoPath": str(repo),
        "repoName": repo.name,
        "gitState": git_state,
        "priorAudit": prior_audit,
        "projectTypes": ui_types.project_types,
        "deploymentModel": None,
        "visibility": None,
        "maturityTier": prior_audit["maturityTier"] if prior_audit else None,
        "auditMode": (AuditMode.INCREMENTAL if prior_audit else AuditMode.FULL).value,
        "outputTargets": ["local"],
        "languages": languages,
        "forge": forge.value,
        "stacks": stacks,
        "hasUi": ui_types.has_ui,
        "uiSurfaces": ui_types.ui_surfaces,
        "signals": signals,
        "triggeredCategories": triggered,
        "matchedPacks": {
            "categories": [f"references/categories/{c.lower()}.md" for c in triggered],
            "languages": [f"references/languages/{lang}.md" for lang in languages],
            "forge": f"references/forges/{forge.value}.md",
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
