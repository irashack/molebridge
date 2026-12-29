package applier

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/irashack/molebridge/internal/failover"
	"github.com/irashack/molebridge/internal/netx"
	"github.com/irashack/molebridge/internal/validate"
)

func TestNordOrderSurvivesRefreshAndRestart(t *testing.T) {
	for _, mode := range []failover.Mode{failover.ModeSameCity, failover.ModeSameCountry} {
		a, k, dir := nordSetup(t)
		a.failover = failoverConfig()
		a.failover.Mode = mode
		relays := a.catalog.Relays()
		first, _ := relays.Get(nordUS)
		a.location = location{Server: nordUS, City: first.City, Country: first.Country}
		for i, load := range []int64{99, 1, 2, 3} {
			relay := *first
			relay.Hostname = fmt.Sprintf("us%d.nordvpn.com", 9004+i)
			relay.Load = &load
			relays.Set(relay.Hostname, &relay)
		}
		snap := a.catalog.Snapshot()
		snap["fetched_at"] = validate.FormatTime(time.Now().Add(-7 * time.Hour))
		if got := a.failoverCandidates(nordUS); got[0].Server != nordUS2 {
			t.Fatal("old load", got)
		}
		snap["fetched_at"] = validate.FormatTime(time.Now())
		a.primary = &Selection{Server: nordUS, Source: "configured"}
		a.foKey = a.primary.Key()
		a.fo = failover.State{Primary: nordUS, BootID: a.bootID, Failures: 3, FailingSince: 1}
		a.attempt.Target = nordUS
		a.measurement = &Finding{Safe: true, Server: nordUS, Checks: validate.Members("handshake", validate.Members("state", "fail"))}
		k.handler = func(netx.Request) (netx.Response, error) { return netx.Response{Status: 200}, nil }
		k.now = 500
		a.observeFailover(t.Context(), true)
		if len(a.fo.Order) != 3 || a.fo.Backup != a.fo.Order[0] || slices.Contains(a.fo.Order, nordUS2) {
			t.Fatal(a.fo)
		}
		order := slices.Clone(a.fo.Order)
		for _, name := range relays.Names() {
			relay, _ := relays.Get(name)
			relay.Load = nil
		}
		writeSnapshot(t, dir, "nordvpn", relays)
		b, err := New(Config{StateDir: dir, Exit: k.exit, Provider: NewNordVPN(), System: k, Server: nordUS, BootID: testBoot, Monotonic: k.clock, Sleep: k.sleep, Failover: a.failover})
		if err != nil {
			t.Fatal(err)
		}
		b.location = a.location
		if !slices.Equal(b.fo.Order, order) {
			t.Fatal("lost order", b.fo)
		}
		got := b.failoverCandidates(nordUS)
		if len(got) != 3 || got[0].Server != order[1] || got[1].Server != order[2] || got[2].Server != nordUS2 {
			t.Fatal(got, order)
		}
		b.failover.Mode = failover.ModeServers
		b.failover.Servers = []string{nordUS2, order[1]}
		if got := b.failoverCandidates(nordUS); got[0].Server != nordUS2 {
			t.Fatal("explicit order", got)
		}
	}
}
