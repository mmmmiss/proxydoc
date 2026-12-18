package sys

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
)

// CmdResult captures the output and exit status of an executed command.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

// Runner abstracts external command execution without invoking a shell.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) CmdResult
	LookPath(file string) (string, error)
}

// FS abstracts read-only filesystem access.
type FS interface {
	ReadFile(path string) ([]byte, error)
	UserHomeDir() (string, error)
}

// Env abstracts environment variable inspection.
type Env interface {
	LookupEnv(key string) (string, bool)
	Environ() []string
}

// Dialer abstracts local TCP port probing.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) error
}

// System bundles OS metadata and injectable system interfaces.
type System struct {
	GOOS   string
	GOARCH string
	Runner Runner
	FS     FS
	Env    Env
	Dialer Dialer
}

// NewOS returns a System wired to the real operating system.
func NewOS() System {
	return System{
		GOOS:   runtime.GOOS,
		GOARCH: runtime.GOARCH,
		Runner: RealRunner{},
		FS:     RealFS{},
		Env:    RealEnv{},
		Dialer: RealDialer{},
	}
}

// RealRunner executes commands directly via os/exec without a shell.
type RealRunner struct{}

func (RealRunner) Run(ctx context.Context, name string, args ...string) CmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return CmdResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Err:      err,
	}
}

func (RealRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

// RealFS reads files directly from the OS filesystem.
type RealFS struct{}

func (RealFS) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (RealFS) UserHomeDir() (string, error) {
	return os.UserHomeDir()
}

// RealEnv reads environment variables from the current process.
type RealEnv struct{}

func (RealEnv) LookupEnv(key string) (string, bool) {
	return os.LookupEnv(key)
}

func (RealEnv) Environ() []string {
	return os.Environ()
}

// RealDialer performs a local TCP dial and closes the connection immediately.
type RealDialer struct{}

func (RealDialer) DialContext(ctx context.Context, network, address string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
