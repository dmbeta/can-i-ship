# Language Pack: Python

## Detection Signals

- Primary manifests: `pyproject.toml`, `setup.py`, `setup.cfg`, `requirements*.txt`
- Lockfiles: `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`
- Source extensions / markers: `*.py`, `*.pyi`

## Tool Matrix

| Check | Official / Standard Tool(s) | Preferred Read-Only Command |
| --- | --- | --- |
| **Manifest / Lock** | `uv`, `poetry`, `pdm` | `uv lock --check` (or `poetry check --lock`) |
| **Lint / Format** | `ruff` | `ruff check --output-format json .` & `ruff format --check .` |
| **Type Check** | `pyrefly`, `basedpyright`, `mypy`, `ty` | `pyrefly check` / `basedpyright --outputjson` / `mypy .` / `ty check` |
| **SAST** | `bandit`, `semgrep` | `bandit -r src -f json` / `semgrep scan --config auto --json` |
| **Vuln Scan** | `pip-audit`, `osv-scanner` | `pip-audit --format json` / `osv-scanner scan -r . --format json` |
| **Unused Deps** | `deptry` | `deptry . --json-output -` |
| **License Check** | `pip-licenses` | `pip-licenses --format=json` |
| **Coverage** | `pytest-cov` (`coverage.py`) | `pytest --cov --cov-report=json` |
| **Matrix / Min-Max** | `nox`, `tox`, `hatch`, `uv` | `uv run --resolution lowest-direct pytest` (or CI matrix) |
| **Docs-from-Code** | `mkdocs` + `mkdocstrings`, `sphinx` (`autodoc`) | `mkdocs build --strict` / `sphinx-build -W` |
| **Release / Dist** | `uv build` + PyPI Trusted Publishers | OIDC Trusted Publishing (`pypa/gh-action-pypi-publish`) |

## Version Bounds & Lockfile Rules

- **Libraries:** Declare compatible dependency ranges in `[project.dependencies]` (e.g., `httpx>=0.27,<1.0`). Flag bare unpinned names (e.g., `"pandas"`) and overly rigid exact pins (`"requests==2.32.3"`) in publishable library metadata. Declare `requires-python` accurately and verify its lower bound is not End-of-Life via `endoflife.date` (`api/python.json`).
- **Applications / Services:** Commit `uv.lock` / `poetry.lock` and enforce reproducible installs (`uv sync --frozen` or `poetry install --no-interaction --sync`) in CI and Dockerfiles.
- **Deprecation / Maintenance Health:** When network lookups are enabled, check direct dependencies via `deps.dev` / PyPI JSON metadata for `Development Status :: 7 - Inactive` classifiers, yanked releases, or archived upstream repos.

## Min/Max Matrix Testing

- Verify CI tests across supported Python versions matching `requires-python` (minimum and latest stable).
- For libraries, verify declared minimum dependency bounds are actually tested via `uv run --resolution lowest-direct pytest`, `nox`, `tox`, or `hatch` matrices rather than only resolving latest versions.

## Docs-from-Code & Release Channels

- **Docs-from-Code:** `mkdocs` + `mkdocstrings` or `sphinx` (`autodoc` / `napoleon`) keep API reference co-located in docstrings and type annotations; for FastAPI/Litestar/Django REST APIs, check OpenAPI schema export (Swagger/Scalar/Redoc).
- **Release & Beta Channels:** Prefer `uv build` + PyPI **Trusted Publishers (OIDC)** over long-lived API tokens. Pre-release/beta tracks can publish to **TestPyPI** or PEP 440 pre-release tags (`a`, `b`, `rc`).

## Common Pitfalls

- Publishing a library with bare unpinned dependencies or exact `==` pins that break downstream resolvers.
- Dumping a global environment with `pip freeze > requirements.txt` instead of declaring direct dependencies cleanly in `pyproject.toml`, or placing dev tools (`pytest`, `ruff`, `mypy`, `pyrefly`) in runtime `[project.dependencies]` instead of `[dependency-groups]`.
- Forgetting `py.typed` marker in typed libraries.
- Committing `.venv/` or using `pip install -r requirements.txt` without hashes/lockfiles in production containers.
- Running `bandit` without verifying `B101` (`assert` in tests) false positives.
