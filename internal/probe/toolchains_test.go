package probe

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func TestToolchainsProbe(t *testing.T) {
	npmFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "npmrc_sample.txt"))
	if err != nil {
		t.Fatalf("read npmrc fixture: %v", err)
	}
	dockerFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "docker_config_sample.json"))
	if err != nil {
		t.Fatalf("read docker fixture: %v", err)
	}
	pipFixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "pip_conf_sample.ini"))
	if err != nil {
		t.Fatalf("read pip fixture: %v", err)
	}

	home := "/Users/alice"
	s := sys.System{
		GOOS:   "darwin",
		GOARCH: "arm64",
		FS: &sys.MockFS{
			HomeDir: home,
			Files: map[string][]byte{
				filepath.Join(home, ".npmrc"):                     npmFixture,
				filepath.Join(home, ".config", "pnpm", "rc"):      []byte("https-proxy=http://127.0.0.1:8888\n"),
				filepath.Join(home, ".docker", "config.json"):     dockerFixture,
				filepath.Join(home, ".config", "pip", "pip.conf"): pipFixture,
			},
		},
		Env: &sys.MockEnv{
			Vars: map[string]string{
				"NPM_CONFIG_PROXY": "http://127.0.0.1:7891",
				"PIP_PROXY":        "http://bob:pw@127.0.0.1:7892",
			},
		},
	}

	res := (ToolchainsProbe{}).Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("expected status ok, got %s (%s)", res.Meta.Status, res.Meta.Detail)
	}

	var snap model.Snapshot
	res.Apply(&snap)
	if snap.ToolConfig == nil {
		t.Fatal("expected non-nil ToolConfig")
	}

	// Expected entries:
	// 1. npm env NPM_CONFIG_PROXY
	// 2. npm file proxy (line 3, cred stripped)
	// 3. npm file https-proxy (line 4)
	// 4. pnpm file https-proxy (line 1)
	// 5. docker proxies.default.httpProxy
	// 6. docker proxies.default.httpsProxy
	// 7. pip env PIP_PROXY (cred stripped)
	// 8. pip file proxy (line 4)
	if got := len(snap.ToolConfig.Entries); got != 8 {
		t.Fatalf("expected 8 entries, got %d: %+v", got, snap.ToolConfig.Entries)
	}

	// Verify credentials were stripped immediately during parsing.
	if snap.ToolConfig.Entries[1].Endpoint.Raw != "http://<REDACTED>@127.0.0.1:7890" {
		t.Errorf("expected redacted npm raw url, got %q", snap.ToolConfig.Entries[1].Endpoint.Raw)
	}
	if !snap.ToolConfig.Entries[1].Endpoint.HasAuth {
		t.Errorf("expected HasAuth=true on npm entry")
	}
	if snap.ToolConfig.Entries[6].Endpoint.Raw != "http://<REDACTED>@127.0.0.1:7892" {
		t.Errorf("expected redacted pip env url, got %q", snap.ToolConfig.Entries[6].Endpoint.Raw)
	}
}

func TestToolchainsProbeCustomEnvPathsAndInvalidDockerJSON(t *testing.T) {
	home := "/home/dev"
	s := sys.System{
		GOOS:   "linux",
		GOARCH: "amd64",
		FS: &sys.MockFS{
			HomeDir: home,
			Files: map[string][]byte{
				"/custom/docker/config.json": []byte("{invalid json"),
				"/custom/npmrc":              []byte("proxy=http://127.0.0.1:8080\n"),
				"/custom/pip.conf":           []byte("proxy=http://127.0.0.1:8081\n"),
			},
		},
		Env: &sys.MockEnv{
			Vars: map[string]string{
				"DOCKER_CONFIG":         "/custom/docker",
				"NPM_CONFIG_USERCONFIG": "/custom/npmrc",
				"PIP_CONFIG_FILE":       "/custom/pip.conf",
			},
		},
	}

	res := (ToolchainsProbe{}).Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("expected graceful ok status on invalid docker json, got %s", res.Meta.Status)
	}

	var snap model.Snapshot
	res.Apply(&snap)
	if got := len(snap.ToolConfig.Entries); got != 2 {
		t.Fatalf("expected 2 entries (npm + pip), got %d: %+v", got, snap.ToolConfig.Entries)
	}
}

func TestToolchainsProbeNoConfigs(t *testing.T) {
	s := sys.System{
		GOOS:   "linux",
		GOARCH: "amd64",
		FS:     &sys.MockFS{HomeDir: "/home/empty", Files: map[string][]byte{}},
		Env:    &sys.MockEnv{Vars: map[string]string{}},
	}
	res := (ToolchainsProbe{}).Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("expected ok, got %s", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if len(snap.ToolConfig.Entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(snap.ToolConfig.Entries))
	}
}
