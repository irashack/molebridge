package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/irashack/molebridge/internal/bootclock"
	"github.com/irashack/molebridge/internal/exit"
	"github.com/irashack/molebridge/internal/verdict"
)

func init() {
	register("health", "exit 0 when the exit's heartbeat is fresh (the container health check); --guarded: a native sidecar's guards are in place; --proxy: the proxy is serving",
		func(args []string) int { return healthMain(args, exit.EnvMap(os.Environ()), os.Stdout, os.Stderr) })
}

// healthMain is the container health check, operational only: the worker writes
// a heartbeat after each 5-second tick whose checks pass (tunnel interface,
// contract, NetBird running, the pipeline's own health), and health passes while
// it is no more than three ticks (15 seconds) old on the boot clock. A failed
// provider verification never fails it.
//
// With --guarded it answers a narrower question for a native sidecar: are its
// firewall and routing contract in place (the tunnel may still be down)? The
// worker renews that heartbeat every 2 seconds while both read back as
// installed. It is the startup gate for applications that share the
// namespace: before it passes, nothing keeps their traffic off the host path.
//
// With --proxy it is the proxy container's check: proxy.json is fresh (at
// most verdict.ProxyMaxAge old) and says the proxy is serving. A proxy that
// refuses new connections because the exit's verdict isn't ok is unhealthy.
func healthMain(args []string, env map[string]string, stdout, stderr io.Writer) int {
	check := func() (bool, string) { return exit.Healthy(exit.HeartbeatPathOf(env), bootclock.System()) }
	switch {
	case len(args) == 1 && args[0] == "--guarded":
		check = func() (bool, string) { return exit.Guarded(exit.GuardedPathOf(env), bootclock.System()) }
	case len(args) == 1 && args[0] == "--proxy":
		check = func() (bool, string) { return proxyHealthy(env, time.Now()) }
	case len(args) != 0:
		fmt.Fprintln(stderr, "usage: molebridge health [--guarded | --proxy]")
		return 2
	}
	ok, why := check()
	if !ok {
		// The version rides on the line Docker keeps in the health log, so a
		// report quoting it says which build failed.
		fmt.Fprintf(stdout, "unhealthy: %s (molebridge %s)\n", why, version)
		return 1
	}
	return 0
}

// proxyHealthy judges state/proxy/proxy.json for PROVIDER (any when unset):
// healthy only while the proxy serves, so a proxy that listens but has no
// usable server (degraded) is unhealthy.
func proxyHealthy(env map[string]string, now time.Time) (bool, string) {
	stateDir := env["STATE_DIR"]
	if stateDir == "" {
		stateDir = exit.DefaultStateDir
	}
	v := verdict.AssessProxy(verdict.ReadProxy(proxyStatusPath(stateDir)), env["PROVIDER"], now)
	if v.State == "degraded" && v.Message != nil {
		// Listening, but every request would fail: the proxy's message says why.
		return false, "proxy " + v.State + " (" + strings.Join(v.Reasons, ", ") + "): " + *v.Message
	}
	if v.State != "ok" {
		return false, "proxy " + v.State + " (" + strings.Join(v.Reasons, ", ") + ")"
	}
	return true, ""
}
