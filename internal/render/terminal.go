package render

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// RenderTerminal writes a crisp, scannable diagnostic summary to w.
func RenderTerminal(w io.Writer, r model.Report, noColor bool) error {
	c := func(code, text string) string {
		if noColor {
			return text
		}
		return code + text + ansiReset
	}

	var b strings.Builder

	meta := fmt.Sprintf("%s/%s · %dms · offline", r.OS, r.Arch, r.DurationMs)
	if r.Redacted {
		meta += " · redacted"
	}
	fmt.Fprintf(&b, "%s  %s\n\n", c(ansiBold, "proxydoc v"+r.Version), c(ansiDim, "("+meta+")"))

	fmt.Fprintln(&b, c(ansiBold, "LAYER MATRIX"))
	renderLayerRow(&b, c, "System Proxy", formatSystemProxyLayer(r.Snapshot))
	renderLayerRow(&b, c, "TUN / Route", formatTUNLayer(r.Snapshot))
	renderLayerRow(&b, c, "Shell Env", formatShellEnvLayer(r.Snapshot))
	renderLayerRow(&b, c, "Git Config", formatGitConfigLayer(r.Snapshot))
	renderLayerRow(&b, c, "Toolchains", formatToolchainsLayer(r.Snapshot))

	errProbes := erroredProbeNames(r.Snapshot)

	b.WriteByte('\n')
	if len(r.Findings) == 0 {
		if len(errProbes) > 0 {
			fmt.Fprintf(&b, "%s  %s\n",
				c(ansiBold, "DIAGNOSIS"),
				c(ansiYellow, fmt.Sprintf("⚠ No conflicts detected in available layers (incomplete: %s probe failed)", strings.Join(errProbes, ", "))),
			)
		} else {
			fmt.Fprintf(&b, "%s  %s\n", c(ansiBold, "DIAGNOSIS"), c(ansiGreen, "✔ No proxy or TUN conflicts detected"))
		}
	} else {
		fmt.Fprintf(&b, "%s %s\n",
			c(ansiBold, "DIAGNOSIS"),
			c(ansiDim, fmt.Sprintf("(%d %s, %d %s)",
				r.Summary.ConflictCount, plural(r.Summary.ConflictCount, "conflict", "conflicts"),
				r.Summary.WarnCount, plural(r.Summary.WarnCount, "warning", "warnings"),
			)),
		)
		if len(errProbes) > 0 {
			fmt.Fprintf(&b, "  %s\n", c(ansiYellow, fmt.Sprintf("Note: %s probe(s) failed; diagnosis may be incomplete.", strings.Join(errProbes, ", "))))
		}
		for _, f := range r.Findings {
			b.WriteByte('\n')
			tagColor := ansiYellow
			if f.Severity == model.SeverityConflict {
				tagColor = ansiRed
			}
			tag := fmt.Sprintf("[%s]", f.Severity)
			fmt.Fprintf(&b, "  %s %s\n", c(tagColor+ansiBold, tag), c(ansiBold, fmt.Sprintf("%s · %s", f.RuleID, f.Title)))
			fmt.Fprintf(&b, "    %s %s\n", c(ansiDim, "Why:"), f.RootCause)
			if len(f.FixCommands) > 0 {
				fmt.Fprintf(&b, "    %s %s\n", c(ansiCyan, "Fix:"), f.FixCommands[0])
				for _, extra := range f.FixCommands[1:] {
					fmt.Fprintf(&b, "         %s\n", extra)
				}
			}
		}
	}

	if !r.Redacted {
		fmt.Fprintf(&b, "\n%s\n", c(ansiDim, "Tip: Run `proxydoc --redact` to generate a safe report for GitHub Issues / forums."))
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func erroredProbeNames(snap model.Snapshot) []string {
	var names []string
	for name, pr := range snap.Probes {
		if pr.Status == model.ProbeStatusError {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

type layerStatus struct {
	icon  string
	color string
	text  string
}

func renderLayerRow(b *strings.Builder, c func(string, string) string, label string, st layerStatus) {
	fmt.Fprintf(b, "  %s %-13s %s\n", c(st.color, st.icon), label, st.text)
}

func formatEndpointNote(ep model.ProxyEndpoint) (note string, isDead bool, isWarn bool) {
	switch ep.DialStatus {
	case model.DialStatusListening:
		return " (listening)", false, false
	case model.DialStatusRefused:
		return " (port closed)", true, false
	case model.DialStatusTimeout:
		return " (timed out)", false, true
	case model.DialStatusError:
		return " (dial error)", false, true
	}
	if ep.Reachable != nil {
		if *ep.Reachable {
			return " (listening)", false, false
		}
		return " (port closed)", true, false
	}
	return "", false, false
}

func formatSystemProxyLayer(snap model.Snapshot) layerStatus {
	pr, ok := snap.Probes["sysproxy"]
	if ok && (pr.Status == model.ProbeStatusUnsupported || pr.Status == model.ProbeStatusUnavailable || pr.Status == model.ProbeStatusError) {
		return layerStatus{icon: "–", color: ansiDim, text: pr.Detail}
	}
	sp := snap.SystemProxy
	if sp == nil {
		return layerStatus{icon: "–", color: ansiDim, text: "unavailable"}
	}
	if !sp.Enabled && !sp.PACEnabled {
		return layerStatus{icon: "✔", color: ansiGreen, text: fmt.Sprintf("disabled (%s)", sp.Backend)}
	}
	if sp.PACEnabled && !sp.Enabled {
		return layerStatus{icon: "✔", color: ansiGreen, text: fmt.Sprintf("PAC %s (%s)", sp.PACURL, sp.Backend)}
	}

	var parts []string
	anyDead, anyWarn := false, false
	for _, ep := range sp.Endpoints {
		note, dead, warn := formatEndpointNote(ep)
		if dead {
			anyDead = true
		}
		if warn {
			anyWarn = true
		}
		parts = append(parts, fmt.Sprintf("%s=%s%s", strings.TrimPrefix(ep.Source, "sysproxy:"), ep.DisplayURL(), note))
	}
	if sp.PACEnabled && sp.PACURL != "" {
		parts = append(parts, fmt.Sprintf("PAC=%s", sp.PACURL))
	}
	if anyDead {
		return layerStatus{icon: "✖", color: ansiRed, text: strings.Join(parts, ", ")}
	}
	if anyWarn {
		return layerStatus{icon: "⚠", color: ansiYellow, text: strings.Join(parts, ", ")}
	}
	return layerStatus{icon: "✔", color: ansiGreen, text: strings.Join(parts, ", ")}
}

func formatTUNLayer(snap model.Snapshot) layerStatus {
	pr, ok := snap.Probes["tunroute"]
	if ok && (pr.Status == model.ProbeStatusUnsupported || pr.Status == model.ProbeStatusUnavailable || pr.Status == model.ProbeStatusError) {
		return layerStatus{icon: "–", color: ansiDim, text: pr.Detail}
	}
	tr := snap.TUNRoute
	if tr == nil {
		return layerStatus{icon: "–", color: ansiDim, text: "unavailable"}
	}
	if !tr.Active {
		wslTag := ""
		if tr.IsWSL2 {
			wslTag = " · WSL2"
		}
		if len(tr.Interfaces) > 0 {
			return layerStatus{icon: "✔", color: ansiGreen, text: fmt.Sprintf("inactive (%s present, non-default route)%s", tr.Interfaces[0].Name, wslTag)}
		}
		if tr.DefaultInterface != "" {
			return layerStatus{icon: "✔", color: ansiGreen, text: fmt.Sprintf("inactive (default via %s)%s", tr.DefaultInterface, wslTag)}
		}
		return layerStatus{icon: "✔", color: ansiGreen, text: "inactive" + wslTag}
	}

	iface := "tun"
	if len(tr.Interfaces) > 0 {
		iface = tr.Interfaces[0].Name
	} else if tr.DefaultInterface != "" {
		iface = tr.DefaultInterface
	}
	var extras []string
	if tr.FakeIPDetected {
		extras = append(extras, "Fake-IP "+tr.FakeIPCIDR)
	}
	if tr.SplitDefaultViaTUN {
		extras = append(extras, "split default route")
	} else if tr.DefaultViaTUN {
		extras = append(extras, "default route")
	}
	text := iface + " active"
	if len(extras) > 0 {
		text += " · " + strings.Join(extras, ", ")
	}
	return layerStatus{icon: "✔", color: ansiGreen, text: text}
}

func formatShellEnvLayer(snap model.Snapshot) layerStatus {
	se := snap.ShellEnv
	if se == nil || len(se.Vars) == 0 {
		return layerStatus{icon: "✔", color: ansiGreen, text: "none"}
	}

	var parts []string
	anyDead, anyWarn := false, false
	for _, v := range se.Vars {
		if v.Endpoint == nil {
			continue
		}
		ep := *v.Endpoint
		note, dead, warn := formatEndpointNote(ep)
		if dead {
			anyDead = true
		}
		if warn {
			anyWarn = true
		}
		item := fmt.Sprintf("%s=%s%s", v.Key, ep.DisplayURL(), note)
		if v.Origin != "" {
			item += "  ← " + v.Origin
		}
		parts = append(parts, item)
	}
	if len(parts) == 0 {
		return layerStatus{icon: "✔", color: ansiGreen, text: fmt.Sprintf("NO_PROXY=%s", se.NoProxy)}
	}
	icon, color := "✔", ansiGreen
	if anyDead {
		icon, color = "✖", ansiRed
	} else if anyWarn {
		icon, color = "⚠", ansiYellow
	}
	return layerStatus{icon: icon, color: color, text: strings.Join(parts, "; ")}
}

func formatGitConfigLayer(snap model.Snapshot) layerStatus {
	pr, ok := snap.Probes["gitconfig"]
	if ok && (pr.Status == model.ProbeStatusUnavailable || pr.Status == model.ProbeStatusError) {
		return layerStatus{icon: "–", color: ansiDim, text: pr.Detail}
	}
	gc := snap.GitConfig
	if gc == nil || len(gc.Entries) == 0 {
		return layerStatus{icon: "✔", color: ansiGreen, text: "none"}
	}

	var parts []string
	anyDead, anyWarn := false, false
	for _, e := range gc.Entries {
		if e.Disabled {
			parts = append(parts, fmt.Sprintf("%s=<disabled> ← %s", e.Key, e.FilePath))
			continue
		}
		note, dead, warn := formatEndpointNote(e.Endpoint)
		if dead {
			anyDead = true
		}
		if warn {
			anyWarn = true
		}
		item := fmt.Sprintf("%s=%s%s ← %s", e.Key, e.Endpoint.DisplayURL(), note, e.FilePath)
		parts = append(parts, item)
	}
	icon, color := "✔", ansiGreen
	if anyDead {
		icon, color = "✖", ansiRed
	} else if anyWarn {
		icon, color = "⚠", ansiYellow
	}
	return layerStatus{icon: icon, color: color, text: strings.Join(parts, "; ")}
}

func formatToolchainsLayer(snap model.Snapshot) layerStatus {
	pr, ok := snap.Probes["toolchains"]
	if ok && (pr.Status == model.ProbeStatusUnavailable || pr.Status == model.ProbeStatusError) {
		return layerStatus{icon: "–", color: ansiDim, text: pr.Detail}
	}
	tc := snap.ToolConfig
	if tc == nil || len(tc.Entries) == 0 {
		return layerStatus{icon: "✔", color: ansiGreen, text: "none (npm, docker, pip)"}
	}

	var parts []string
	anyDead, anyWarn := false, false
	for _, e := range tc.Entries {
		note, dead, warn := formatEndpointNote(e.Endpoint)
		if dead {
			anyDead = true
		}
		if warn {
			anyWarn = true
		}
		parts = append(parts, fmt.Sprintf("%s:%s=%s%s ← %s", e.Tool, e.Key, e.Endpoint.DisplayURL(), note, e.Origin))
	}
	icon, color := "✔", ansiGreen
	if anyDead {
		icon, color = "✖", ansiRed
	} else if anyWarn {
		icon, color = "⚠", ansiYellow
	}
	return layerStatus{icon: icon, color: color, text: strings.Join(parts, "; ")}
}

func plural(n int, singular, pluralForm string) string {
	if n == 1 {
		return singular
	}
	return pluralForm
}
