# Language Pack: Go

## Detection Signals

- Primary manifests: `go.mod`, `go.work`
- Lockfiles: `go.sum`
- Source extensions / markers: `*.go`

## Tool Matrix

| Check | Official / Standard Tool(s) | Preferred Read-Only Command |
| --- | --- | --- |
| **Manifest / Lock** | `go` | `go mod verify` & `go mod tidy -diff` |
| **Lint / Format** | `golangci-lint`, `gofmt`, `go vet` | `golangci-lint run --out-format json` & `gofmt -l .` |
| **Type Check** | Go compiler | `go vet ./...` / `go test -run=^$ ./...` |
| **SAST** | `gosec`, `semgrep` | `gosec -fmt=json ./...` / `semgrep scan --config auto --json` |
| **Vuln Scan** | `govulncheck`, `osv-scanner` | `govulncheck -json ./...` / `osv-scanner scan -r . --format json` |
| **Unused Deps** | `go mod tidy` | `go mod tidy -diff` (read-only diff check) |
| **License Check** | `go-licenses` | `go-licenses report ./...` |
| **Coverage** | `go test` | `go test -race -coverprofile=/tmp/cover.out ./...` |
| **Matrix / Min-Max** | CI Go version matrix | Test minimum `go` directive in `go.mod` + latest stable Go |
| **Docs-from-Code** | Go doc comments / `pkgsite` | `go doc ./...` / `pkg.go.dev` compatibility |
| **Release / Dist** | `goreleaser` | `goreleaser check` (checksums, SBOM, Homebrew/Winget, `cosign`) |

## Version Bounds & Lockfile Rules

- **Libraries & Applications:** Commit both `go.mod` and `go.sum`. Verify `go mod tidy -diff` produces no drift (unused or missing requirements) and `go mod verify` succeeds.
- Keep the `go` directive in `go.mod` aligned with an actively supported Go release (verify against `endoflife.date` `api/go.json`; Go supports the two most recent major releases) and avoid `replace` directives pointing to local filesystem paths in releasable libraries.
- **Deprecation / Maintenance Health:** Flag direct modules marked with `// Deprecated:` notices (`go list -m -u -json all` / `pkg.go.dev`) or archived upstream repositories via `deps.dev`.

## Min/Max Matrix Testing

- Go uses Minimal Version Selection (MVS) by default, so minimum dependency versions are selected automatically; verify CI runs a matrix covering the minimum `go` toolchain version declared in `go.mod` plus the latest stable Go release (and `-race` where supported).

## Docs-from-Code & Release Channels

- **Docs-from-Code:** Idiomatic Go relies on co-located package/symbol doc comments (`doc.go`, exported comments) rendered automatically by `pkgsite` / `pkg.go.dev` and verifiable via `go doc` + testable `Example*` functions.
- **Release & Beta Channels:** `goreleaser` automates cross-compilation (including `linux/arm64`, `darwin/arm64`), `SHA256SUMS`, `cosign` signing, and Homebrew/Winget/Linux packages. Pre-release tracks use SemVer tags (`v1.2.0-beta.1`, `v1.2.0-rc.1`).

## Common Pitfalls

- Leaving local `replace` directives in `go.mod` when tagging a public library.
- Omitting `-race` in CI test runs for concurrent services.
- Assuming CGO-enabled binaries cross-compile cleanly to `linux/arm64` without explicit cross-toolchains.
- Ignoring `govulncheck` call-graph reachability (remember `govulncheck` distinguishes reachable vs. uncalled vulnerable symbols).
