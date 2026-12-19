package proxy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/irashack/molebridge/internal/validate"
	"github.com/irashack/molebridge/internal/verdict"
)

func TestTunnelFromResultReadsTheTunnelInterface(t *testing.T) {
	exit, err := verdict.NewExitConfig("mullvad", "", "")
	if err != nil {
		t.Fatal(err)
	}
	fresh := validate.FormatTime(tunnelNow.Add(-5 * time.Second))
	with := func(member string) string {
		rec := healthyRecord(fresh)
		return rec[:len(rec)-1] + `, "tunnel_interface": ` + member + `}`
	}
	if got := TunnelFromResult(exit, decode(t, with(`"mullvad"`)), tunnelNow); got.Interface != "mullvad" || got.Verdict != "ok" {
		t.Fatalf("%+v", got)
	}
	// Not a valid interface name, or not text: none.
	for _, bad := range []string{`"a/b"`, `""`, `"sixteen-chars-xx"`, `7`, `null`} {
		if got := TunnelFromResult(exit, decode(t, with(bad)), tunnelNow); got.Interface != "" {
			t.Fatalf("%s: %+v", bad, got)
		}
	}
	if got := TunnelFromResult(exit, decode(t, healthyRecord(fresh)), tunnelNow); got.Interface != "" {
		t.Fatalf("%+v", got)
	}
}

func TestLinkGate(t *testing.T) {
	state := TunnelState{Verdict: "ok", Interface: "mullvad"}
	inner := func() TunnelState { return state }
	kind, kindErr := "wireguard", error(nil)
	lookups := 0
	lookup := func(name string) (string, error) {
		lookups++
		if name != "mullvad" {
			t.Fatalf("looked up %q", name)
		}
		return kind, kindErr
	}
	now := tunnelNow
	gate := LinkGate(inner, "mullvad", lookup, func() time.Time { return now })

	// The exit's record names the interface, and it is a WireGuard link.
	if got := gate(); !got.Admits() || got.Refusal != "" {
		t.Fatalf("%+v", got)
	}
	// Looked up at most once a second.
	gate()
	if lookups != 1 {
		t.Fatalf("%d lookups", lookups)
	}

	// The link goes, or becomes another kind: refused from the next lookup.
	kind, kindErr = "", errors.New("no such interface")
	if got := gate(); !got.Admits() {
		t.Fatalf("refused before the next lookup: %+v", got)
	}
	now = now.Add(time.Second)
	if got := gate(); got.Admits() || !strings.Contains(got.Refusal, "can't be looked up: no such interface") {
		t.Fatalf("%+v", got)
	}
	kind, kindErr = "veth", nil
	now = now.Add(time.Second)
	if got := gate(); got.Admits() || !strings.Contains(got.Refusal, "is not a WireGuard interface (its kind is veth)") {
		t.Fatalf("%+v", got)
	}
	kind = ""
	now = now.Add(time.Second)
	if got := gate(); got.Admits() || !strings.Contains(got.Refusal, "its kind is none") {
		t.Fatalf("%+v", got)
	}
	kind = "wireguard"
	now = now.Add(time.Second)
	if got := gate(); !got.Admits() {
		t.Fatalf("%+v", got)
	}

	// The exit names another tunnel interface, or none: refused without a
	// lookup.
	before := lookups
	state.Interface = "eth0"
	now = now.Add(time.Second)
	if got := gate(); got.Admits() || got.Refusal != "TUNNEL_INTERFACE mullvad is not the exit's tunnel interface, eth0" {
		t.Fatalf("%+v", got)
	}
	state.Interface = ""
	if got := gate(); got.Admits() || !strings.Contains(got.Refusal, "names no tunnel interface") {
		t.Fatalf("%+v", got)
	}
	if lookups != before {
		t.Fatal("looked up a link the exit doesn't name")
	}

	// A verdict that isn't ok passes through unchanged, with no refusal of
	// its own.
	state = TunnelState{Verdict: "failed", Interface: "eth0"}
	if got := gate(); got.Admits() || got.Refusal != "" || got.Verdict != "failed" {
		t.Fatalf("%+v", got)
	}
}

func TestServingStatusNamesTheLinkRefusal(t *testing.T) {
	s := &server{cfg: Config{
		Tunnel: func() TunnelState {
			return TunnelState{Verdict: "ok", Refusal: "TUNNEL_INTERFACE eth0 is not the exit's tunnel interface, mullvad"}
		},
		Upstream: &fakeUpstream{},
		Now:      func() time.Time { return tunnelNow },
	}}
	status, message := s.servingStatus()
	if status != "refusing" || message != "Refusing new connections: TUNNEL_INTERFACE eth0 is not the exit's tunnel interface, mullvad." {
		t.Fatalf("%s %q", status, message)
	}
}
