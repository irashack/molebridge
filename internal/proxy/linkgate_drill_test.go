//go:build drill && linux

package proxy

import (
	"strings"
	"testing"

	"github.com/irashack/molebridge/internal/nstest"
	"github.com/irashack/molebridge/internal/tunneldial"
)

// The proxy's link gate against a real kernel (#4242 item 3): in a namespace
// with a WireGuard link "wg0" (the exit's tunnel) and a veth "alt0" (any
// other path, such as the host's uplink), the gate admits connections only
// while TUNNEL_INTERFACE is the link the exit's record names and that link
// is a WireGuard interface, and closes as soon as the link goes or is
// replaced by another kind.
func TestLinkGateAgainstTheKernel(t *testing.T) {
	ns := nstest.New(t, "lgp")
	peer := nstest.New(t, "lgq")
	ns.IP("link", "add", "wg0", "type", "wireguard")
	ns.Veth("alt0", peer, "alt0")

	record := TunnelState{Verdict: "ok", Interface: "wg0"}
	inner := func() TunnelState { return record }
	// A fresh gate per look, so each one looks the link up now.
	look := func(want string) TunnelState {
		t.Helper()
		var got TunnelState
		if err := ns.Do(func() error {
			got = LinkGate(inner, want, tunneldial.LinkKind, nil)()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := look("wg0"); !got.Admits() {
		t.Fatalf("the exit's WireGuard link refused: %+v", got)
	}
	// A mistaken TUNNEL_INTERFACE: the uplink, while the exit names wg0.
	if got := look("alt0"); got.Admits() || !strings.Contains(got.Refusal, "is not the exit's tunnel interface, wg0") {
		t.Fatalf("alt0 while the exit names wg0: %+v", got)
	}
	// Even a record naming the uplink doesn't make it a tunnel.
	record.Interface = "alt0"
	if got := look("alt0"); got.Admits() || !strings.Contains(got.Refusal, "is not a WireGuard interface (its kind is veth)") {
		t.Fatalf("veth admitted: %+v", got)
	}
	record.Interface = "wg0"
	// The link goes: refused.
	ns.IP("link", "del", "wg0")
	if got := look("wg0"); got.Admits() || !strings.Contains(got.Refusal, "no such interface") {
		t.Fatalf("a missing link admitted: %+v", got)
	}
	// Another kind of link takes its name: refused.
	ns.IP("link", "add", "wg0", "type", "dummy")
	if got := look("wg0"); got.Admits() || !strings.Contains(got.Refusal, "its kind is dummy") {
		t.Fatalf("a dummy link admitted: %+v", got)
	}
	// A WireGuard link again: admitted.
	ns.IP("link", "del", "wg0")
	ns.IP("link", "add", "wg0", "type", "wireguard")
	if got := look("wg0"); !got.Admits() {
		t.Fatalf("%+v", got)
	}
}
