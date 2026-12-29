package applier

import (
	"github.com/irashack/molebridge/internal/failover"
	"strings"
	"testing"
)

func portRig(t *testing.T, mode string) *foRig {
	r := newFoRig(t, failoverConfig(), testHost)
	r.a.ports.mode = mode
	r.a.catalog.Snapshot()["port_ranges"] = []any{[]any{53, 53}, []any{123, 123}, []any{4000, 51820}}
	return r
}

func TestMullvadPortAdmission(t *testing.T) {
	r := portRig(t, "54")
	if _, _, ok := r.a.StartPeer(); ok {
		t.Fatal("bypassed admission")
	}
	r.run(100)
	if r.a.attempt.State != "pending" || len(r.k.mutations) != 0 {
		t.Fatal(r.a.attempt.State, r.k.mutations)
	}
	r.a.catalog.Snapshot()["port_ranges"] = []any{[]any{54, 54}}
	r.run(100)
	if !strings.HasSuffix(r.k.endpoints[testKey], ":54") || r.a.attempt.State != "idle" {
		t.Fatal(r.k.mutations)
	}
	r.k.endpoints[testKey] = "192.0.2.1:53"
	if r.a.inspect(t).Get("status") == "ok" {
		t.Fatal("verified wrong port")
	}
}

func TestMullvadPortUplinkAndRecovery(t *testing.T) {
	r := portRig(t, "auto")
	r.run(80)
	r.breakKey(testKey, true)
	r.uplink = false
	r.run(600)
	if !strings.HasSuffix(r.k.endpoints[testKey], ":51820") || r.a.fo.Failures != 0 {
		t.Fatal(r.k.mutations, r.a.fo)
	}
	r.uplink = true
	r.k.afterReplacePeer = func() { r.k.age = 1 }
	r.run(600)
	if !strings.HasSuffix(r.k.endpoints[testKey], ":53") || r.a.fo.Failures != 0 || r.a.attempt.State != "idle" {
		t.Fatal(r.k.mutations, r.a.fo)
	}
	if !strings.Contains(strings.Join(r.k.mutations, " "), "remove "+testKey) {
		t.Fatal("retained old handshake")
	}
}

func TestMullvadPortsBeforeFailover(t *testing.T) {
	cfg := failoverConfig()
	cfg.Return = failover.ReturnManual
	r := portRig(t, "auto")
	r.a.failover = cfg
	r.run(100)
	r.breakKey(testKey, true)
	r.run(1100)
	if r.a.fo.Backup != otherHost || r.a.fo.Phase != failover.PhaseOnBackup {
		t.Fatal(r.k.mutations, r.a.fo)
	}
	for _, port := range []string{"51820", "53", "123"} {
		n := 0
		for _, m := range r.k.mutations {
			if strings.HasPrefix(m, "set "+testKey+" ") && strings.Contains(m, ":"+port+" ") {
				n++
			}
		}
		if n != 1 {
			t.Fatal(port, n, r.k.mutations)
		}
	}
}

func TestMullvadPortsStopWithoutFailover(t *testing.T) {
	r := portRig(t, "auto")
	r.a.failover = failover.Config{}
	r.a.catalog.Snapshot()["port_ranges"] = []any{[]any{123, 123}, []any{51820, 51820}}
	r.breakKey(testKey, true)
	r.run(1500)
	if r.a.attempt.State != "unverified" || !strings.HasSuffix(r.k.endpoints[testKey], ":123") || len(r.k.mutations) != 4 {
		t.Fatal(r.a.attempt.State, r.k.mutations)
	}
}

func TestMullvadPortSurvivesReturn(t *testing.T) {
	r := portRig(t, "auto")
	r.run(90)
	r.breakKey(testKey, true)
	r.until(1200, func(rec *Record) bool { return failoverOf(rec)["phase"] == "on-backup" })
	// Only port 53 answers on the primary when it comes back.
	r.k.afterReplacePeer = func() {
		r.follow()
		if strings.HasSuffix(r.k.endpoints[testKey], ":53") {
			r.k.age = 1
		}
	}
	r.until(1800, func(rec *Record) bool { return onServer(testHost)(rec) && r.a.fo.Phase == "" })
	if !strings.HasSuffix(r.k.endpoints[testKey], ":53") {
		t.Fatal(r.k.mutations)
	}
	before := len(r.k.mutations)
	r.run(400)
	if len(r.k.mutations) != before {
		t.Fatal("lost the port verified on return", r.k.mutations[before:])
	}
}
