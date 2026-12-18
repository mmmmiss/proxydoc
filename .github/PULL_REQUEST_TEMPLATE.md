## Summary
- Describe what this PR adds or fixes.

## Checklist
- [ ] Strictly read-only (no writes to user config files or system settings)
- [ ] Zero external network calls (local loopback TCP dial only)
- [ ] Zero new third-party dependencies
- [ ] Added fixture-driven unit tests under `testdata/` and `*_test.go`
- [ ] `go vet ./...` and `go test -race ./...` pass
