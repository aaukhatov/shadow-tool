# Contributing to shadow-tool

Thank you for your interest in contributing!

## Before You Start

### First-time contributors

If this is your first PR to shadow-tool, please **open an issue first** describing what you plan to build and why. Wait
for maintainer approval before writing code. The issue has to answer *why*: state the problem you actually hit and
what does not work for you today. An issue that only specifies the proposed API, option names, or defaults does not
answer it, and neither does one written after the code. This saves everyone's time: some ideas may not fit the
project's direction, and it's better to find out early than after investing effort into a PR.

### Check existing functionality

Before suggesting a feature or filing an issue, make sure the functionality doesn't already exist. shadow-tool may
already support what you need through an existing option (`WithLogger`, `WithEncryptionService`, `WithShadowTimeout`,
`WithoutShadowTimeout`, `WithMaxConcurrentShadows`, `WithPlaintextProperties`), through a custom `EncryptionService` or
`KeyFingerprinter` implementation, or through the `slog.Handler` you inject. Read the [README](README.md) and the
package docs (`go doc github.com/aaukhatov/shadow-tool`) before proposing new code.

### Ideas and general questions

Open an [issue](https://github.com/aaukhatov/shadow-tool/issues) with a `Question:` or `Idea:` prefix in the title for
general questions, ideas, and brainstorming. Keep them separate from bug reports and feature requests, which should
be concrete and well-defined.

### Is it worth it?

Before submitting a PR, critically evaluate the tradeoff between what the feature adds and the code it introduces.
shadow-tool is deliberately small: a single package with one dependency. A minor or edge-case improvement that
inflates the codebase significantly is usually not a good tradeoff. Consider:

- **Does it benefit most users or just a niche case?** Features that only cover a handful of edge scenarios rarely
  justify the maintenance cost.
- **Can it live in caller code instead?** Many needs (custom log formatting, metrics, alternative encryption) can be
  solved with your own `slog.Handler` or `EncryptionService` without changing the library.
- **Does it belong upstream?** If `github.com/r3labs/diff` or the standard library is missing something, contribute
  there first. Hardcoding workarounds here sets a bad precedent.
- **Does it change the library's scope?** shadow-tool runs a new implementation next to the current one, diffs the
  results, and logs the differences. PRs that turn it into something else (traffic replay, metrics backend, test
  framework, etc.) will be rejected.
- **Does it add a dependency?** New dependencies need a very strong justification.
- **Is the code proportional to the value?** A 500-line PR for a feature used by 1% of users is a hard sell. Keep it
  simple, keep it small.

### Non-negotiable invariants

Some properties are the whole point of the library. PRs that weaken them will not be merged:

- **The shadow path never affects the main flow.** `Compare` always returns the current flow's result and error
  unchanged. New-flow errors, `nil` results, and panics are logged, never propagated.
- **Over-cap shadow calls are skipped, never queued.** No unbounded goroutine growth.
- **No data leaks in logs.** Values are never logged in plain text, and encryption failures fail closed.

See [CLAUDE.md](CLAUDE.md) for the full list.

## Development Setup

Prerequisites: the Go version from [`go.mod`](go.mod) and
[golangci-lint](https://golangci-lint.run/welcome/install/) v2 (CI pins v2.15.0).

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/shadow-tool.git`
3. Create a feature branch: `git checkout -b feature-name`
4. Make your changes
5. Run tests (always with the race detector, since concurrency is core to this library): `go test -race ./...`
6. Run vet: `go vet ./...`
7. Run linter: `golangci-lint run --config .golangci.yml`
8. Format code: `gofmt -w . && goimports -w .` (or `golangci-lint fmt`)
9. Commit your changes: `git commit -am 'Add feature'`
10. Push to the branch: `git push origin feature-name`
11. Submit a pull request against `main`

CI runs the same `go vet`, `go test -race`, and golangci-lint checks on every PR.

## Code Style

Please follow the code style guidelines and conventions in [CLAUDE.md](CLAUDE.md). In short:

- Doc comments on all exported identifiers; comments explain *why*, not *what*.
- Log through `log/slog` only, using attributes, not string interpolation.
- UK spelling (`misspell` runs with the UK locale), e.g. "normalised".
- `//nolint:<linter>` only with a justification: `//nolint:gosec // reason`.
- Tests live in the same package. Assert on log output with the in-package helpers (`testLogger`, `assertLogged`,
  `assertNotLogged`) and synchronise with `flow.Wait()` instead of sleeps.

## Issues and PRs

Every issue and PR must clearly describe:

1. **What is the problem?** What exactly is broken, missing, or inconvenient? Be specific. "It would be nice to have X"
   is not a problem statement.
2. **How does this solve it?** Explain why this particular approach is the right fix and how it addresses the root
   cause.

PRs without a clear problem statement will be closed. If you can't articulate the problem, the solution is probably
not needed.

For bug reports, include the Go version, the shadow-tool commit or version, a minimal reproducer, and the relevant log
output. **Redact any sensitive data from logs before posting.**

### Security issues

Do not open a public issue for vulnerabilities, especially anything that could leak response data or key material
through logs. Report them privately via
[GitHub security advisories](https://github.com/aaukhatov/shadow-tool/security/advisories/new).

## Pull Request Process

1. Add tests covering the change. Bug fixes need a test that fails without the fix.
2. Update [README.md](README.md) if public API or behaviour changes (options list, logging table, examples).
3. Add an entry to the `[Unreleased]` section of [CHANGELOG.md](CHANGELOG.md), and call out breaking changes
   explicitly.
4. The PR must pass CI (`go vet`, `go test -race`, golangci-lint).
5. The PR will be merged once it receives approval from the maintainer.
