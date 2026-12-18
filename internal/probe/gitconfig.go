package probe

import (
	"context"
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// GitConfigProbe inspects Git proxy settings via `git config --show-origin --show-scope`.
type GitConfigProbe struct{}

func (GitConfigProbe) Name() string { return "gitconfig" }

func (p GitConfigProbe) Run(ctx context.Context, s sys.System) Result {
	if _, err := s.Runner.LookPath("git"); err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "git binary not found",
			},
		}
	}

	// Note: Git uses POSIX ERE (not PCRE), so (?i) is invalid and causes exit code 6.
	res := s.Runner.Run(ctx, "git", "config", "--show-origin", "--show-scope", "--get-regexp", `^(http|https)(\..+)?\.proxy$`)
	if res.ExitCode == 129 {
		// Fallback for Git < 2.26 that lacks --show-scope.
		res = s.Runner.Run(ctx, "git", "config", "--show-origin", "--get-regexp", `^(http|https)(\..+)?\.proxy$`)
	}

	if res.ExitCode == 1 && strings.TrimSpace(res.Stdout) == "" {
		empty := model.GitConfigData{}
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusOK,
				Detail: "no proxy configured",
			},
			Apply: func(snap *model.Snapshot) {
				snap.GitConfig = &empty
			},
		}
	}

	if res.Err != nil && res.ExitCode != 0 {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: fmt.Sprintf("git config failed (exit %d): %v", res.ExitCode, res.Err),
			},
		}
	}

	data := parseGitConfigOrigin(res.Stdout)
	detail := "no proxy configured"
	if len(data.Entries) > 0 {
		detail = fmt.Sprintf("%d proxy entry(s)", len(data.Entries))
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: detail,
		},
		Apply: func(snap *model.Snapshot) {
			snap.GitConfig = &data
		},
	}
}

func parseGitConfigOrigin(out string) model.GitConfigData {
	var data model.GitConfigData

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "\t", 3)
		var scope, originPart, kvPart string
		switch len(parts) {
		case 3:
			scope = strings.TrimSpace(parts[0])
			originPart = strings.TrimSpace(parts[1])
			kvPart = strings.TrimSpace(parts[2])
		case 2:
			originPart = strings.TrimSpace(parts[0])
			kvPart = strings.TrimSpace(parts[1])
		default:
			continue
		}

		filePath := strings.TrimPrefix(originPart, "file:")
		key, val, hasVal := strings.Cut(kvPart, " ")
		if !hasVal {
			// Empty override (e.g. `http.https://internal.corp.proxy ""` or unset value)
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" || val == "" {
			continue
		}

		if scope == "" {
			scope = inferGitScope(filePath)
		}
		included := isIncludedGitConfig(scope, filePath)
		ep := model.ParseProxyEndpoint(val, "git:"+key, filePath)
		data.Entries = append(data.Entries, model.GitProxyEntry{
			Key:        key,
			Scope:      scope,
			FilePath:   filePath,
			IsIncluded: included,
			Endpoint:   ep,
		})
		data.Endpoints = append(data.Endpoints, ep)
	}

	return data
}

func inferGitScope(filePath string) string {
	norm := strings.ReplaceAll(filePath, "\\", "/")
	if strings.Contains(norm, "/.git/config") || strings.HasSuffix(norm, ".git/config") || strings.Contains(norm, "/.git/worktrees/") {
		return "local"
	}
	if strings.HasPrefix(norm, "/etc/") || strings.Contains(norm, "/etc/gitconfig") {
		return "system"
	}
	return "global"
}

func isIncludedGitConfig(scope, filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	switch scope {
	case "global":
		return !strings.HasSuffix(norm, "/.gitconfig") && !strings.HasSuffix(norm, "/git/config")
	case "local":
		return !strings.HasSuffix(norm, "/.git/config") && norm != ".git/config" && !strings.Contains(norm, "/.git/worktrees/")
	default:
		return false
	}
}
