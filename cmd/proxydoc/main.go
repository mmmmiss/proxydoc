package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/probe"
	"github.com/mmmmiss/proxydoc/internal/redact"
	"github.com/mmmmiss/proxydoc/internal/render"
	"github.com/mmmmiss/proxydoc/internal/rules"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

var (
	version = "0.1.0"
	commit  = "none"
	date    = "unknown"
)

func main() {
	isTTY := isTerminal(os.Stdout)
	code := run(context.Background(), os.Args[1:], sys.NewOS(), os.Stdout, os.Stderr, isTTY)
	os.Exit(code)
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func run(ctx context.Context, args []string, s sys.System, stdout, stderr io.Writer, isTTY bool) int {
	fs := flag.NewFlagSet("proxydoc", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jsonFlag     bool
		markdownFlag bool
		redactFlag   bool
		rawFlag      bool
		noColorFlag  bool
		strictFlag   bool
		versionFlag  bool
		timeoutFlag  time.Duration
	)

	fs.BoolVar(&jsonFlag, "json", false, "output deterministic JSON report")
	fs.BoolVar(&markdownFlag, "markdown", false, "output copy-friendly Markdown report (redacted by default)")
	fs.BoolVar(&redactFlag, "redact", false, "redact sensitive local paths, internal domains, and non-loopback IPs")
	fs.BoolVar(&rawFlag, "raw", false, "disable automatic redaction in --markdown mode (credentials are still stripped)")
	fs.BoolVar(&noColorFlag, "no-color", false, "disable ANSI colors")
	fs.BoolVar(&strictFlag, "strict", false, "exit with code 2 on warnings as well as conflicts")
	fs.BoolVar(&versionFlag, "version", false, "print version information and exit")
	fs.DurationVar(&timeoutFlag, "timeout", 300*time.Millisecond, "local TCP port probe timeout")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return 1
	}

	if versionFlag {
		fmt.Fprintf(stdout, "proxydoc %s (commit %s, built %s)\n", version, commit, date)
		return 0
	}

	if jsonFlag && markdownFlag {
		fmt.Fprintln(stderr, "error: --json and --markdown cannot be used together")
		return 1
	}

	if timeoutFlag <= 0 {
		fmt.Fprintln(stderr, "error: --timeout must be positive")
		return 1
	}

	start := time.Now()
	snap := probe.Collect(ctx, s, probe.DefaultProbes(), 2*time.Second, timeoutFlag)
	findings, summary := rules.Evaluate(snap, rules.DefaultRules())

	report := model.Report{
		Version:    version,
		OS:         s.GOOS,
		Arch:       s.GOARCH,
		DurationMs: time.Since(start).Milliseconds(),
		Summary:    summary,
		Snapshot:   snap,
		Findings:   findings,
	}

	// Option A: credentials & PAC tokens are always stripped in model parsing;
	// --markdown defaults to full redaction unless --raw is explicitly set.
	shouldRedact := redactFlag || (markdownFlag && !rawFlag)
	if shouldRedact {
		homeDir := ""
		if s.FS != nil {
			homeDir, _ = s.FS.UserHomeDir()
		}
		report = redact.RedactReport(report, redact.Options{HomeDir: homeDir})
	}

	var renderErr error
	switch {
	case jsonFlag:
		renderErr = render.RenderJSON(stdout, report)
	case markdownFlag:
		renderErr = render.RenderMarkdown(stdout, report)
	default:
		noColor := noColorFlag || !isTTY
		if !noColor && s.Env != nil {
			if val, ok := s.Env.LookupEnv("NO_COLOR"); ok && val != "" {
				noColor = true
			}
		}
		renderErr = render.RenderTerminal(stdout, report, noColor)
	}

	if renderErr != nil {
		fmt.Fprintf(stderr, "error rendering output: %v\n", renderErr)
		return 1
	}

	if report.Summary.ConflictCount > 0 {
		return 2
	}
	if strictFlag && report.Summary.WarnCount > 0 {
		return 2
	}
	return 0
}
