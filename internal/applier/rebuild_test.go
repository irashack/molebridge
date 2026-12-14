package applier

import "testing"

// A tunnel the worker's recovery loop brought up again on the same peer
// (Mullvad and NordVPN after a tunnel loss) is checked as soon as it has a
// handshake, not at the next periodic check up to RefreshSec later.
func TestARebuiltTunnelIsCheckedOnceItHasAHandshake(t *testing.T) {
	a, k, _ := verifiedOn(t)
	k.now += PollSec
	if r := mustTick(t, a); r != nil {
		t.Fatalf("checked %v after a verification with nothing changed", status(r))
	}
	// The link is lost and brought up again: no handshake on the new link yet.
	k.rebuilds++
	k.noHandshake = true
	k.now += PollSec
	if r := mustTick(t, a); r != nil {
		t.Fatalf("checked (%s) before the rebuilt tunnel had a handshake", status(r))
	}
	k.noHandshake, k.age = false, 1
	k.now += PollSec
	r := mustTick(t, a)
	if r == nil || status(r) != "ok" || r.Get("server") != testHost {
		t.Fatalf("the rebuilt tunnel with a handshake was not checked: %v", r)
	}
	if !k.logged("applier: the tunnel was brought up again; checking now") {
		t.Errorf("not logged: %q", k.logs)
	}
	// One check per rebuild: the next pass waits for the periodic check.
	k.now += PollSec
	if r := mustTick(t, a); r != nil {
		t.Fatalf("checked again (%s) right after the rebuild's check", status(r))
	}
	// Another rebuild within RebuildCheckSpacingSec waits for the spacing.
	k.rebuilds++
	k.now += PollSec
	if r := mustTick(t, a); r != nil {
		t.Fatalf("checked (%s) %v s after the last rebuild's check", status(r), 2*PollSec)
	}
	k.now += RebuildCheckSpacingSec
	if r := mustTick(t, a); r == nil {
		t.Fatal("the second rebuild was not checked once the spacing passed")
	}
	if n := k.countLogged("applier: the tunnel was brought up again; checking now"); n != 2 {
		t.Errorf("logged %d times, want 2: %q", n, k.logs)
	}
}

// A rebuilt tunnel that gets no handshake within RebuildCheckWithinSec is
// left to the periodic check.
func TestARebuiltTunnelWithoutAHandshakeWaitsForThePeriodicCheck(t *testing.T) {
	a, k, _ := verifiedOn(t)
	start := k.now
	k.rebuilds++
	k.noHandshake = true
	for k.now-start < RebuildCheckWithinSec+PollSec {
		k.now += PollSec
		if r := mustTick(t, a); r != nil {
			t.Fatalf("checked (%s) %v s after the verification", status(r), k.now-start)
		}
	}
	k.noHandshake, k.age = false, 1
	for k.now-start < RefreshSec-PollSec {
		k.now += PollSec
		if r := mustTick(t, a); r != nil {
			t.Fatalf("checked (%s) %v s after the verification, after the rebuild's wait ended", status(r), k.now-start)
		}
	}
	if k.logged("brought up again") {
		t.Errorf("logged: %q", k.logs)
	}
}
