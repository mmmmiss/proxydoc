package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// RenderMarkdown writes a copy-friendly Markdown report suitable for GitHub Issues.
func RenderMarkdown(w io.Writer, r model.Report) error {
	var b strings.Builder

	meta := fmt.Sprintf("%s/%s · %dms · offline", r.OS, r.Arch, r.DurationMs)
	if r.Redacted {
		meta += " · redacted"
	}
	fmt.Fprintf(&b, "## proxydoc v%s (%s)\n\n", r.Version, meta)

	fmt.Fprintln(&b, "### Layer Matrix")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Layer | Status | Detail |")
	fmt.Fprintln(&b, "| --- | --- | --- |")

	rows := []struct {
		name string
		st   layerStatus
	}{
		{"System Proxy", formatSystemProxyLayer(r.Snapshot)},
		{"TUN / Route", formatTUNLayer(r.Snapshot)},
		{"Shell Env", formatShellEnvLayer(r.Snapshot)},
		{"Git Config", formatGitConfigLayer(r.Snapshot)},
		{"Toolchains", formatToolchainsLayer(r.Snapshot)},
	}
	for _, row := range rows {
		fmt.Fprintf(&b, "| %s | %s | `%s` |\n", row.name, row.st.icon, strings.ReplaceAll(row.st.text, "|", "\\|"))
	}

	errProbes := erroredProbeNames(r.Snapshot)

	b.WriteByte('\n')
	if len(r.Findings) == 0 {
		fmt.Fprintln(&b, "### Diagnosis")
		fmt.Fprintln(&b, "")
		if len(errProbes) > 0 {
			fmt.Fprintf(&b, "No conflicts detected in available layers (incomplete: `%s` probe failed).\n", strings.Join(errProbes, ", "))
		} else {
			fmt.Fprintln(&b, "No proxy or TUN conflicts detected.")
		}
	} else {
		fmt.Fprintf(&b, "### Diagnosis (%d %s, %d %s)\n\n",
			r.Summary.ConflictCount, plural(r.Summary.ConflictCount, "conflict", "conflicts"),
			r.Summary.WarnCount, plural(r.Summary.WarnCount, "warning", "warnings"),
		)
		if len(errProbes) > 0 {
			fmt.Fprintf(&b, "> **Note:** `%s` probe(s) failed; diagnosis may be incomplete.\n\n", strings.Join(errProbes, ", "))
		}
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- **[%s] %s · %s**\n", f.Severity, f.RuleID, f.Title)
			fmt.Fprintf(&b, "  - Why: %s\n", f.RootCause)
			if len(f.FixCommands) > 0 {
				fmt.Fprintf(&b, "  - Fix: `%s`\n", strings.Join(f.FixCommands, " ; "))
			}
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}
