package probe

import (
	"context"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func TestShellEnvProbe_TracesRCOnlyOnValueMatchAndStripsCreds(t *testing.T) {
	s, _, fs, env, _ := sys.NewMockSystem("darwin", "arm64")
	fs.Files["/Users/alice/.zshrc"] = []byte(loadFixture(t, "zshrc_sample.txt"))

	env.Vars["ALL_PROXY"] = "http://alice:s3cr3t@127.0.0.1:7890"
	// Different value from zshrc line 12 (7890) -> must NOT misattribute origin to ~/.zshrc:12
	env.Vars["http_proxy"] = "http://127.0.0.1:9999"
	env.Vars["HTTP_PROXY"] = "http://127.0.0.1:1087"
	env.Vars["NO_PROXY"] = "localhost,127.0.0.1"

	res := ShellEnvProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)

	if len(snap.ShellEnv.Endpoints) != 3 {
		t.Fatalf("got %d endpoints, want 3", len(snap.ShellEnv.Endpoints))
	}

	origins := make(map[string]string)
	values := make(map[string]string)
	for _, v := range snap.ShellEnv.Vars {
		origins[v.Key] = v.Origin
		values[v.Key] = v.Value
	}
	if origins["ALL_PROXY"] != "~/.zshrc:11" {
		t.Errorf("ALL_PROXY origin = %q, want ~/.zshrc:11", origins["ALL_PROXY"])
	}
	if strings.Contains(values["ALL_PROXY"], "s3cr3t") {
		t.Errorf("ALL_PROXY Value leaked credential: %q", values["ALL_PROXY"])
	}
	if origins["http_proxy"] != "" {
		t.Errorf("http_proxy origin = %q, want empty when runtime value differs from rc", origins["http_proxy"])
	}
	if origins["HTTP_PROXY"] != "" {
		t.Errorf("HTTP_PROXY origin = %q, want empty", origins["HTTP_PROXY"])
	}
	if origins["NO_PROXY"] != "~/.zshrc:13" {
		t.Errorf("NO_PROXY origin = %q, want ~/.zshrc:13", origins["NO_PROXY"])
	}
}
