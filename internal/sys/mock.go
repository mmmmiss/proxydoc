package sys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// MockRunner simulates command execution for deterministic unit tests.
type MockRunner struct {
	Commands map[string]CmdResult
	Binaries map[string]string
	RunFunc  func(ctx context.Context, name string, args ...string) CmdResult
}

func (m *MockRunner) Run(ctx context.Context, name string, args ...string) CmdResult {
	if m.RunFunc != nil {
		return m.RunFunc(ctx, name, args...)
	}
	key := name
	if len(args) > 0 {
		key = name + " " + strings.Join(args, " ")
	}
	if res, ok := m.Commands[key]; ok {
		return res
	}
	return CmdResult{
		ExitCode: -1,
		Err:      fmt.Errorf("mock command not configured: %s", key),
	}
}

func (m *MockRunner) LookPath(file string) (string, error) {
	if p, ok := m.Binaries[file]; ok {
		return p, nil
	}
	return "", fmt.Errorf("executable %q not found in mock PATH", file)
}

// MockFS simulates read-only filesystem operations.
type MockFS struct {
	HomeDir string
	Files   map[string][]byte
}

func (m *MockFS) ReadFile(path string) ([]byte, error) {
	if b, ok := m.Files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (m *MockFS) UserHomeDir() (string, error) {
	if m.HomeDir == "" {
		return "", errors.New("home directory not set")
	}
	return m.HomeDir, nil
}

// MockEnv simulates process environment variables with deterministic, case-sensitive lookup.
type MockEnv struct {
	Vars map[string]string
}

func (m *MockEnv) LookupEnv(key string) (string, bool) {
	v, ok := m.Vars[key]
	return v, ok
}

func (m *MockEnv) Environ() []string {
	keys := make([]string, 0, len(m.Vars))
	for k := range m.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m.Vars[k])
	}
	return out
}

// MockDialer simulates TCP port dialing and records dialed addresses safely across goroutines.
type MockDialer struct {
	mu         sync.Mutex
	Results    map[string]error
	DefaultErr error
	Dialed     []string
}

func (m *MockDialer) DialContext(_ context.Context, _, address string) error {
	m.mu.Lock()
	m.Dialed = append(m.Dialed, address)
	resErr, ok := m.Results[address]
	defErr := m.DefaultErr
	m.mu.Unlock()

	if ok {
		return resErr
	}
	if defErr != nil {
		return defErr
	}
	return errors.New("connection refused")
}

// DialedAddrs returns a snapshot of all dialed addresses.
func (m *MockDialer) DialedAddrs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.Dialed))
	copy(out, m.Dialed)
	return out
}

// NewMockSystem creates a deterministic System with initialized mock implementations.
func NewMockSystem(goos, goarch string) (System, *MockRunner, *MockFS, *MockEnv, *MockDialer) {
	runner := &MockRunner{
		Commands: make(map[string]CmdResult),
		Binaries: make(map[string]string),
	}
	fs := &MockFS{
		HomeDir: "/Users/alice",
		Files:   make(map[string][]byte),
	}
	env := &MockEnv{
		Vars: make(map[string]string),
	}
	dialer := &MockDialer{
		Results:    make(map[string]error),
		DefaultErr: errors.New("connection refused"),
	}
	return System{
		GOOS:   goos,
		GOARCH: goarch,
		Runner: runner,
		FS:     fs,
		Env:    env,
		Dialer: dialer,
	}, runner, fs, env, dialer
}
