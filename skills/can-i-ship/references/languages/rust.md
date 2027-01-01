# Language Pack: Rust

## Detection Signals

- Primary manifests: `Cargo.toml`
- Lockfiles: `Cargo.lock`
- Source extensions / markers: `*.rs`, `rust-toolchain.toml`

## Tool Matrix

| Check | Official / Standard Tool(s) | Preferred Read-Only Command |
| --- | --- | --- |
| **Manifest / Lock** | `cargo` | `cargo metadata --locked --format-version 1` |
| **Lint / Format** | `clippy`, `rustfmt` | `cargo clippy --all-targets --message-format=json` & `cargo fmt --check` |
| **Type Check** | `rustc` / `cargo check` | `cargo check --all-targets` |
| **SAST** | `semgrep`, `cargo-geiger` | `cargo geiger --output-format Json` / `semgrep scan --config auto --json` |
| **Vuln Scan** | `cargo-audit`, `cargo-deny` | `cargo audit --json` / `cargo deny check advisories --format json` |
| **Unused Deps** | `cargo-machete` | `cargo machete` |
| **License Check** | `cargo-deny` | `cargo deny check licenses --format json` |
| **Coverage** | `cargo-llvm-cov` | `cargo llvm-cov --json --summary-only` |
| **Matrix / Min-Max** | `cargo-hack`, nightly `-Z minimal-versions` | `cargo hack check --feature-powerset` / MSRV CI job |
| **Docs-from-Code** | `rustdoc`, `mdBook` | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` |
| **Release / Dist** | `cargo-dist`, `release-plz` | Automated crates.io / binary installers + `SHA256SUMS` |

## Version Bounds & Lockfile Rules

- **Libraries:** Specify compatible SemVer ranges in `Cargo.toml` (avoid `*` wildcards and overly rigid `=x.y.z` pins unless required). Declare `rust-version` (MSRV) explicitly and confirm it is actively supported.
- **Applications / CLIs / Services:** Commit `Cargo.lock` and use `--locked` in CI and release builds (`cargo test --locked`, `cargo build --release --locked`).
- **Deprecation / Maintenance Health:** `cargo-deny check advisories` and `cargo-audit` explicitly catch `RUSTSEC` **`unmaintained`** and **`yanked`** crate advisories; verify archived upstream status via `deps.dev` when network lookups are enabled.

## Min/Max Matrix Testing

- Verify CI tests against the declared `rust-version` (MSRV) as well as latest stable Rust.
- For crates with feature flags or published library bounds, check for `cargo hack --feature-powerset` and/or `cargo +nightly -Z minimal-versions check` in CI so broken lower bounds and feature combinations are caught early.

## Docs-from-Code & Release Channels

- **Docs-from-Code:** Rust excels at co-located docs via `rustdoc` (`//!` and `///` doc comments with executable doctests, published automatically to `docs.rs` on crate release) and `mdBook` for long-form guides.
- **Release & Beta Channels:** `cargo-dist` builds multi-platform CLI installers (Homebrew, shell, PowerShell, MSI, `linux/arm64`) with checksums/attestations; `release-plz` automates PR-driven releases and changelogs. Pre-release tracks use SemVer tags (`-alpha.1`, `-beta.1`, `-rc.1`).

## Common Pitfalls

- Publishing a crate without testing `--no-default-features` or feature combinations.
- Unchecked `unsafe` blocks or transitive `unsafe` usage without justification (`cargo-geiger` / `#[forbid(unsafe_code)]`).
- Forgetting `Cargo.lock` in binary/CLI repos or failing to pass `--locked` in CI/Dockerfiles.
- Unpinned `rust-version` causing surprise MSRV breakage for downstream users.
