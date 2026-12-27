# Working on Warden

Warden manages and protects a small fleet of Linux servers. `SPEC.md` says what it does and why. `docs/architecture.md` says which package owns what. `docs/api.md` is the HTTP contract between hub and UI. Read the parts that concern your package before writing code.

## Priorities, in order

1. **Never make a server worse.** An agent bug must not lock anyone out, fill a disk, or starve an app.
2. **Security.** The agent is root on every machine and the hub commands all of them.
3. **Performance.** Agent: under 50 MB RSS, under 1% of a core when idle.
4. **Simplicity.** The smallest design that meets the spec.

## Security rules

- No shell. Use netlink, D-Bus, `/proc` or a library. Where only a program will do, call `exec.CommandContext` with a fixed absolute path, a fixed argument list, a timeout and a bounded output buffer. Never pass attacker-influenced text as an option; put `--` before operands.
- Never add a command that runs a shell or reads an arbitrary file.
- Every command goes through `internal/command`. Do not verify or sign anywhere else.
- Everything that came from a server, a log or a request is untrusted: bound its size, validate it, and never build SQL, paths, HTML or option strings from it.
- Secrets never reach logs, errors, events, URLs or MCP. Files that hold them are created with mode 0600 inside a 0700 directory.
- Compare secrets with `crypto/subtle`. Use `crypto/rand`. Use only the standard library and `golang.org/x/crypto` for cryptography.
- Fail closed for authorization. Fail safe for the firewall: keep the last confirmed ruleset.
- Bound everything: maps, queues, goroutines, request bodies, result sets, retries.

## Go

- Go 1.26, module `warden`. Generated code lives in `gen/`; regenerate with `make proto`, never edit it.
- Accept interfaces where you consume them, and keep them small. Return concrete types. No global mutable state, no `init` side effects, no dependency injection framework.
- `context.Context` first. Every goroutine has an owner that stops it and waits for it.
- Wrap errors with what was being done: `fmt.Errorf("apply ruleset: %w", err)`. Lower case, no "failed to". Handle an error or return it, never both.
- Log with `log/slog`, passed in explicitly. Messages are constant strings; data goes in attributes.
- Linux-only code goes in `_linux.go` files, with the decision logic in a portable file next to it. `go build ./...` and `go test ./...` must also pass on macOS.
- Time comes in as `func() time.Time` where logic depends on it.
- Comments say why, not what. Every exported name has a doc comment. No commented-out code, TODOs, or notes about how the code was written.
- Add a dependency only if it is listed in `docs/architecture.md`. If you need another, say so in your report.

## Tests

- Table-driven, standard `testing` package, no assertion library. Test behaviour through exported functions.
- Security checks need tests for the refusals, not only the success.
- Parsers of untrusted input get a fuzz target with a few seeds.
- Tests that need root and Linux carry `//go:build lab` and run with `make lab`. They create their own network namespace and never touch the machine's real rules.
- Unit tests for one package finish within a few seconds. No sleeping to wait for something; synchronise.

## Working in parallel

Several people work here at once, each on their own directories.

- Edit only the paths you were given. If a contract (`proto/`, `internal/core`, `docs/api.md`, another package's exported API) has to change, report it instead of changing it.
- Do not run `go mod tidy` or `go get`; required modules are already in `go.mod`. Do not commit, switch branch or touch git.
- Run `gofmt`, `go vet` and the tests of your own packages before you report, plus `GOOS=linux go vet` for agent code.
- Report what is done, what is not, and anything you could not verify. Do not describe untested code as working.
