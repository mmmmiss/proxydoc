package model

import "testing"

func TestParseProxyEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantRaw  string
		wantSch  string
		wantHost string
		wantPort int
		wantAuth bool
		wantLoop bool
		wantNorm string
		wantAddr string
	}{
		{
			name:     "standard http loopback",
			raw:      "http://127.0.0.1:7890/",
			wantRaw:  "http://127.0.0.1:7890/",
			wantSch:  "http",
			wantHost: "127.0.0.1",
			wantPort: 7890,
			wantLoop: true,
			wantNorm: "http://127.0.0.1:7890",
			wantAddr: "127.0.0.1:7890",
		},
		{
			name:     "socks5h with credentials stripped immediately",
			raw:      "socks5h://alice:s3cr3t@LOCALHOST:7891",
			wantRaw:  "socks5h://<REDACTED>@LOCALHOST:7891",
			wantSch:  "socks5h",
			wantHost: "localhost",
			wantPort: 7891,
			wantAuth: true,
			wantLoop: true,
			wantNorm: "socks5h://localhost:7891",
			wantAddr: "localhost:7891",
		},
		{
			name:     "ipv6 loopback",
			raw:      "http://[::1]:1080",
			wantRaw:  "http://[::1]:1080",
			wantSch:  "http",
			wantHost: "::1",
			wantPort: 1080,
			wantLoop: true,
			wantNorm: "http://[::1]:1080",
			wantAddr: "[::1]:1080",
		},
		{
			name:     "bare host port",
			raw:      "127.0.0.1:8080",
			wantRaw:  "127.0.0.1:8080",
			wantSch:  "",
			wantHost: "127.0.0.1",
			wantPort: 8080,
			wantLoop: true,
			wantNorm: "127.0.0.1:8080",
			wantAddr: "127.0.0.1:8080",
		},
		{
			name:     "remote corporate proxy",
			raw:      "http://proxy.corp.internal:3128",
			wantRaw:  "http://proxy.corp.internal:3128",
			wantSch:  "http",
			wantHost: "proxy.corp.internal",
			wantPort: 3128,
			wantLoop: false,
			wantNorm: "http://proxy.corp.internal:3128",
			wantAddr: "proxy.corp.internal:3128",
		},
		{
			name:     "empty input",
			raw:      "   ",
			wantRaw:  "",
			wantNorm: "",
			wantAddr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep := ParseProxyEndpoint(tc.raw, "test", "origin")
			if ep.Raw != tc.wantRaw {
				t.Errorf("Raw = %q, want %q", ep.Raw, tc.wantRaw)
			}
			if ep.Scheme != tc.wantSch {
				t.Errorf("Scheme = %q, want %q", ep.Scheme, tc.wantSch)
			}
			if ep.Host != tc.wantHost {
				t.Errorf("Host = %q, want %q", ep.Host, tc.wantHost)
			}
			if ep.Port != tc.wantPort {
				t.Errorf("Port = %d, want %d", ep.Port, tc.wantPort)
			}
			if ep.HasAuth != tc.wantAuth {
				t.Errorf("HasAuth = %v, want %v", ep.HasAuth, tc.wantAuth)
			}
			if ep.IsLoopback() != tc.wantLoop {
				t.Errorf("IsLoopback() = %v, want %v", ep.IsLoopback(), tc.wantLoop)
			}
			if ep.Normalized() != tc.wantNorm {
				t.Errorf("Normalized() = %q, want %q", ep.Normalized(), tc.wantNorm)
			}
			if ep.Addr() != tc.wantAddr {
				t.Errorf("Addr() = %q, want %q", ep.Addr(), tc.wantAddr)
			}
		})
	}
}

func TestStripPACSecretsAndLoopbackEquivalence(t *testing.T) {
	got := StripPACSecrets("https://user:pass@sub.example.com/sub/abcdef0123456789abcdef/proxy.pac?token=secret123#frag")
	want := "https://<REDACTED>@sub.example.com/sub/<REDACTED>/proxy.pac?<REDACTED_QUERY>"
	if got != want {
		t.Errorf("StripPACSecrets = %q, want %q", got, want)
	}

	a := ParseProxyEndpoint("http://localhost:7890", "git", "")
	b := ParseProxyEndpoint("http://127.0.0.1:7890", "sysproxy", "")
	if !a.SameLoopbackTarget(b) {
		t.Errorf("expected localhost:7890 and 127.0.0.1:7890 to be SameLoopbackTarget")
	}
}
