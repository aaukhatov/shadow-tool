# CLAUDE.md

Guidance for working in this repository.

## Project

`github.com/aaukhatov/shadow-tool` (package `shadowflow`) — a small Go library for shadow testing: run a new
implementation alongside the current one on a sampled percentage of calls, diff the results in the background, and log
the differences. The caller always gets the current flow's result. See `README.md` for user-facing docs.

Go 1.27 (`go.mod`). Single dependency: `github.com/r3labs/diff/v3`.

## Layout

Flat, single-package library (no `cmd/`, no subpackages):

- `shadow_flow.go` — `ShadowFlow[T]`, `New`, `Compare`, `CompareSlices`, `Wait`, diff + logging logic.
- `options.go` — functional options (`WithLogger`, `WithEncryptionService`, `WithShadowTimeout`,
  `WithoutShadowTimeout`, `WithMaxConcurrentShadows`, `WithPlaintextProperties`).
- `encryption.go` — `EncryptionService`, `KeyFingerprinter`, Noop (base64) and RSA-OAEP public-key implementations.
- `*_test.go` — tests in the same package; use `testLogger(&buf)` + `assertLogged`/`assertNotLogged` to assert on log
  output.

## Commands

```shell
go test -race ./...                          # always use -race; concurrency is the core of this library
go vet ./...
golangci-lint run --config .golangci.yml     # v2 config; CI pins golangci-lint v2.15.0
```

CI (`.github/workflows/ci.yml`) runs vet, `go test -race`, and golangci-lint; Go version comes from `go.mod`.

## Invariants — do not break

- **The shadow path must never affect the main flow.** `Compare` returns the current flow's result/error unchanged.
  New-flow errors, nil results, and panics are logged (Warn/Warn/Error), never propagated. Keep `recoverPanic` deferred
  in the shadow goroutine.
- If the current flow errors or returns nil, the new flow is not called.
- Concurrency cap is a non-blocking semaphore: over-cap sampled calls are **skipped, never queued**. Always release the
  slot on every exit path.
- Shadow context is `context.WithoutCancel(ctx)` (keeps values, drops cancellation), bounded by `shadowTimeout`
  (default 10s; 0 when `WithoutShadowTimeout`).
- Both responses are normalised via JSON round-trip before diffing. The original is `json.Marshal`ed synchronously
  (caller may mutate it after return); unmarshal happens in the goroutine. Keep both sides normalised identically to
  avoid false positives.
- `Wait()` relies on `sync.WaitGroup`: `Add(1)` must happen before the goroutine starts.
- **No data leaks in logs.** With an encryption service, field paths are not logged in plain text unless
  `WithPlaintextProperties()`; encryption failures fail closed (values dropped) and only log the error's *type*, never
  its message. Without encryption, only field names are logged, never values.
- Logging goes through `log/slog` only; logger is pre-bound with `component=shadow-flow` and `instance=<name>`
  attributes — use attributes, not string interpolation, in messages.

## Conventions

- Public API changes must be reflected in `README.md` (options list, logging table, examples).
- Doc comments on all exported identifiers; comments explain *why* (see existing style).
- `misspell` uses UK locale (e.g. "normalised").
- Add a `//nolint:<linter> // reason` only with a justification.
- Tests: assert on log output via the in-package helpers; prefer `flow.Wait()` over sleeps to sync with shadow
  goroutines.
