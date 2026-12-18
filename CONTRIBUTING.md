# Contributing to `proxydoc`

Thank you for helping make proxy and TUN debugging deterministic!

## 3-Step Local Setup & Test

```bash
git clone https://github.com/mmmmiss/proxydoc.git
cd proxydoc
go test -race -cover ./...
go run ./cmd/proxydoc
```

All probes and rules are 100% dependency-injected via `internal/sys/` (`Runner`, `FS`, `Env`, `Dialer`), so tests run deterministically on both `ubuntu-latest` and `macos-latest` without touching your real system state.

---

## Add a New Toolchain Probe in ~50 Lines

Want to add a probe for **Docker**, **npm/pnpm**, **uv/pip**, **SSH**, or **Windows WinHTTP**?
Every probe is a single standalone file under `internal/probe/` plus a fixture test.

### 1. Create `internal/probe/<name>.go`

```go
package probe

import (
	"context"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// ExampleProbe inspects <toolchain> proxy settings (strictly read-only).
type ExampleProbe struct{}

func (ExampleProbe) Name() string { return "example" }

func (p ExampleProbe) Run(ctx context.Context, s sys.System) Result {
	if _, err := s.Runner.LookPath("example-cli"); err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "example-cli not found",
			},
		}
	}

	res := s.Runner.Run(ctx, "example-cli", "config", "get", "proxy")
	if res.Err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: res.Err.Error(),
			},
		}
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: "parsed successfully",
		},
		Apply: func(snap *model.Snapshot) {
			// Populate your typed Snapshot field (add it to internal/model/types.go if needed)
		},
	}
}
```

### 2. Register it in `internal/probe/registry.go`

Add `ExampleProbe{}` to `DefaultProbes()`.

### 3. Add a Fixture & Unit Test

- Save a realistic captured command output in `testdata/<name>_sample.txt`.
- Write `internal/probe/<name>_test.go` using `sys.NewMockSystem(...)` so CI verifies it on both macOS and Linux.

### Engineering Guardrails
- **Strictly read-only**: Never write, edit, or delete user config files.
- **No external network calls**: Only use `s.Dialer` for local loopback ports (handled automatically by `probe.Collect`).
- **Zero third-party dependencies**: Stick to the Go standard library.
