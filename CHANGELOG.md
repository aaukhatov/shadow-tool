# CHANGELOG

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). No version has been tagged yet, so all changes since the
initial development are listed under [Unreleased].

## [Unreleased]

### Breaking changes

- `Compare` and `CompareSlices` now take a `context.Context` as their first argument, and both flow functions receive
  a context: `func(context.Context) (*T, error)`. A `nil` context is treated as `context.Background()`.
- `NewPublicKeyEncryptionService` now returns `(*PublicKeyEncryptionService, error)` and rejects `nil` keys and RSA keys
  shorter than 2048 bits.
- Logging moved from `fmt` to `log/slog`. Log lines are emitted as structured records with `component=shadow-flow`
  and `instance=<name>` attributes.
- Shadow flows now have a default timeout of 10s (see `WithShadowTimeout` / `WithoutShadowTimeout`).
- When an encryption service is configured, differing field paths are no longer logged in plain text by default (see
  `WithPlaintextProperties`).
- Minimum Go version raised to 1.27.

### Added

- Functional options passed to `New`:
  - `WithLogger` — inject any `*slog.Logger` instead of `slog.Default()`.
  - `WithEncryptionService` — log changed values encrypted instead of only field names.
  - `WithShadowTimeout` — bound each shadow call; `WithoutShadowTimeout` disables the default 10s timeout.
  - `WithMaxConcurrentShadows` — cap concurrent shadow flows (default 100). Sampled calls over the cap are skipped,
    never queued.
  - `WithPlaintextProperties` — opt back in to logging differing field paths in plain text alongside encrypted values.
- `KeyFingerprinter` interface. `PublicKeyEncryptionService` logs a `key_fingerprint` attribute (the first 8 bytes of the
  SHA-256 hash of the DER-encoded public key), so encrypted log lines can be matched to the right private key after key
  rotation.
- New-flow errors and `nil` results are logged at `Warn` level instead of being silently ignored.
- The shadow flow runs on `context.WithoutCancel(ctx)`: it keeps request values (e.g. trace IDs) but is not cancelled
  together with the request.
- golangci-lint integration and GitHub Actions CI (vet, `go test -race`, golangci-lint).
- Dependabot configuration for Go modules and GitHub Actions.
- `LICENSE` file, `CLAUDE.md` contributor guidance, and an expanded `README.md` (including the comparison flow and
  error-path behaviour).

### Changed

- The current flow's result is serialised synchronously before returning, so callers may mutate the returned value
  while the shadow comparison is still running.
- The new flow is skipped when the current flow returns a `nil` result.
- Number formatting in diff output: `float64` values use the shortest exact representation (`strconv.FormatFloat` with
  `'g'`) instead of `%f`, and `int64` / `uint64` are formatted natively.
- Preallocated slices in the diff path to reduce allocations.
- `Compare` and `CompareSlices` share a single implementation; signatures and doc comments aligned.
- Go style clean-ups and linter fixes.
- Upgraded dependencies and GitHub Actions versions.

### Fixed

- False-positive diffs caused by asymmetric normalisation: both responses now go through the same JSON round-trip before
  diffing (affected `json:"-"` fields, numbers decoded as `float64` in `any`, and custom marshalers).
- Possible leak of plaintext or key material through `EncryptionService` errors: on encryption failure, values are
  dropped (fail closed) and only the error's *type* is logged (`encrypt_error_type`), never its message.
- Unbounded goroutine growth when the new flow is slow under high traffic (concurrency cap + default timeout).

### Security

- See the fixed encryption-error leak above. `EncryptionService` implementations are now documented as being required
  not to embed plaintext or key material in returned errors.
- RSA public keys shorter than 2048 bits are rejected.

## Initial development (2024)

### Added

- `ShadowFlow` that runs the new flow in a background goroutine on a sampled percentage of calls, diffs the result
  against the current flow using `github.com/r3labs/diff/v3`, and logs the differences.
- `Compare` and `CompareSlices` returning the current flow's payload and error.
- `Wait` (backed by `sync.WaitGroup`) to drain in-flight shadow comparisons on shutdown.
- Panic recovery in the shadow goroutine.
- `EncryptionService` with a no-op (base64) and an RSA-OAEP public-key implementation.
- Generic `ShadowFlow[T]` API.
- Usage example and tests.

[Unreleased]: https://github.com/aaukhatov/shadow-tool/commits/main
