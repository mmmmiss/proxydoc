package probe

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// Result holds the metadata and typed snapshot mutator produced by a single Probe.
type Result struct {
	Meta  model.ProbeResult
	Apply func(*model.Snapshot)
}

// Probe is the plugin interface for read-only diagnostic collectors.
type Probe interface {
	Name() string
	Run(ctx context.Context, s sys.System) Result
}

// DefaultProbes returns the built-in read-only probes.
func DefaultProbes() []Probe {
	return []Probe{
		SysProxyProbe{},
		TUNRouteProbe{},
		ShellEnvProbe{},
		GitConfigProbe{},
		ToolchainsProbe{},
	}
}

type dialOutcome struct {
	reachable bool
	status    model.DialStatus
	errStr    string
}

// Collect runs all probes concurrently within probeTimeout, merges their results into a Snapshot,
// and performs local TCP dial checks only on loopback proxy endpoints within dialTimeout.
func Collect(ctx context.Context, s sys.System, probes []Probe, probeTimeout, dialTimeout time.Duration) model.Snapshot {
	if probeTimeout <= 0 {
		probeTimeout = 2 * time.Second
	}
	if dialTimeout <= 0 {
		dialTimeout = 300 * time.Millisecond
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	results := make([]Result, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func(idx int, pr Probe) {
			defer wg.Done()
			start := time.Now()
			res := pr.Run(probeCtx, s)
			if res.Meta.Name == "" {
				res.Meta.Name = pr.Name()
			}
			if res.Meta.DurationMs == 0 {
				res.Meta.DurationMs = time.Since(start).Milliseconds()
			}
			results[idx] = res
		}(i, p)
	}
	wg.Wait()

	snap := model.Snapshot{
		Probes: make(map[string]model.ProbeResult, len(probes)),
	}
	for _, res := range results {
		snap.Probes[res.Meta.Name] = res.Meta
		if res.Apply != nil {
			res.Apply(&snap)
		}
	}

	probeLoopbackEndpoints(ctx, s, &snap, dialTimeout)
	return snap
}

func probeLoopbackEndpoints(ctx context.Context, s sys.System, snap *model.Snapshot, dialTimeout time.Duration) {
	if s.Dialer == nil {
		return
	}

	addrs := make(map[string]struct{})
	collectLoopbackAddrs := func(eps []model.ProxyEndpoint) {
		for _, ep := range eps {
			if ep.IsLoopback() {
				if addr := ep.Addr(); addr != "" {
					addrs[addr] = struct{}{}
				}
			}
		}
	}

	if snap.SystemProxy != nil {
		collectLoopbackAddrs(snap.SystemProxy.Endpoints)
	}
	if snap.ShellEnv != nil {
		collectLoopbackAddrs(snap.ShellEnv.Endpoints)
	}
	if snap.GitConfig != nil {
		collectLoopbackAddrs(snap.GitConfig.Endpoints)
	}
	if snap.ToolConfig != nil {
		collectLoopbackAddrs(snap.ToolConfig.Endpoints)
	}

	if len(addrs) == 0 {
		return
	}

	outcomes := make(map[string]dialOutcome, len(addrs))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for addr := range addrs {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			dCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()

			err := s.Dialer.DialContext(dCtx, "tcp", target)
			out := dialOutcome{
				reachable: err == nil,
				status:    classifyDialError(err),
			}
			if err != nil {
				out.errStr = err.Error()
			}
			mu.Lock()
			outcomes[target] = out
			mu.Unlock()
		}(addr)
	}
	wg.Wait()

	applyOutcome := func(ep *model.ProxyEndpoint) {
		if ep == nil || !ep.IsLoopback() {
			return
		}
		addr := ep.Addr()
		if addr == "" {
			return
		}
		if out, ok := outcomes[addr]; ok {
			val := out.reachable
			ep.Reachable = &val
			ep.DialStatus = out.status
			ep.DialError = out.errStr
		}
	}

	if snap.SystemProxy != nil {
		for i := range snap.SystemProxy.Endpoints {
			applyOutcome(&snap.SystemProxy.Endpoints[i])
		}
	}
	if snap.ShellEnv != nil {
		for i := range snap.ShellEnv.Endpoints {
			applyOutcome(&snap.ShellEnv.Endpoints[i])
		}
		for i := range snap.ShellEnv.Vars {
			applyOutcome(snap.ShellEnv.Vars[i].Endpoint)
		}
	}
	if snap.GitConfig != nil {
		for i := range snap.GitConfig.Endpoints {
			applyOutcome(&snap.GitConfig.Endpoints[i])
		}
		for i := range snap.GitConfig.Entries {
			applyOutcome(&snap.GitConfig.Entries[i].Endpoint)
		}
	}
	if snap.ToolConfig != nil {
		for i := range snap.ToolConfig.Endpoints {
			applyOutcome(&snap.ToolConfig.Endpoints[i])
		}
		for i := range snap.ToolConfig.Entries {
			applyOutcome(&snap.ToolConfig.Entries[i].Endpoint)
		}
	}
}

func classifyDialError(err error) model.DialStatus {
	if err == nil {
		return model.DialStatusListening
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return model.DialStatusTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return model.DialStatusTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return model.DialStatusRefused
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "timed out") {
		return model.DialStatusTimeout
	}
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused") {
		return model.DialStatusRefused
	}
	return model.DialStatusError
}
