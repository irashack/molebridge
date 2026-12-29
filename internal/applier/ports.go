package applier

import (
	"context"
	"net/netip"
	"strconv"

	"github.com/irashack/molebridge/internal/failover"
	"github.com/irashack/molebridge/internal/providers"
)

// Each new selection starts with the first allowed port. A verified port
// stays selected, and starts a new bounded round if it later stops working.
type portChoice struct {
	mode, seed, key         string
	server                  string
	primaryPort, backupPort int
	backup                  string
	current                 int
	tried                   map[int]bool
}

func (p *portChoice) selectTarget(target *Selection) {
	if p.mode == "" {
		return
	}
	if target == nil {
		*p = portChoice{mode: p.mode, seed: p.seed}
		return
	}
	// A return has source failover until the primary verifies. Losing
	// that suffix doesn't change the operator's selection or the relay.
	primary := target.primary()
	if key := primary.Key(); key != p.key {
		*p = portChoice{mode: p.mode, seed: p.seed, key: key}
	}
	if target.Server != p.server {
		p.server, p.current, p.tried = target.Server, 0, nil
		switch p.server {
		case primary.Server:
			p.current = p.primaryPort
		case p.backup:
			p.current = p.backupPort
		}
	}
}

func (p *portChoice) verified(target *Selection, port int) {
	p.current, p.tried = port, nil
	if target.Server == target.primary().Server {
		p.primaryPort = port
	} else {
		p.backup, p.backupPort = target.Server, port
	}
}

func (a *Applier) endpointPort(ctx context.Context, key string) int {
	endpoints, err := a.sys.Endpoints(ctx)
	if err != nil {
		return 0
	}
	addr, err := netip.ParseAddrPort(endpoints[key])
	if err != nil {
		return 0
	}
	return int(addr.Port())
}

func (a *Applier) selectedPort() int {
	if !a.catalog.Usable() {
		return 0
	}
	snapshot := a.catalog.Snapshot()
	if a.ports.mode != "auto" {
		n, _ := strconv.Atoi(a.ports.mode)
		if providers.MullvadAllows(snapshot, n) {
			return n
		}
		return 0
	}
	if providers.MullvadAllows(snapshot, a.ports.current) {
		return a.ports.current
	}
	return a.nextPort(0)
}

func (a *Applier) nextPort(except int) int {
	for _, port := range []int{51820, 53, 123} {
		if port != except && !a.ports.tried[port] && providers.MullvadAllows(a.catalog.Snapshot(), port) {
			return port
		}
	}
	return 0
}

func (a *Applier) portMatches(f *Finding) bool {
	if a.ports.mode == "" {
		return true
	}
	port, _ := checkMember(f.Checks, "peer", "port").(int)
	return port != 0 && port == a.selectedPort()
}

// tryPort holds the failover observation while a port remains or the
// uplink is down. A silent tunnel with a still-fresh handshake must wait
// for handshake evidence, even on a backup's first verification.
func (a *Applier) tryPort(ctx context.Context, r *Record) (*Record, bool, error) {
	at, f := a.attempt, a.measurement
	if a.target == nil || f == nil {
		return r, false, nil
	}
	// A reapply guard can hold the next failover target while a periodic
	// check still inspects the old one. Don't charge it to the new target.
	if at.TargetKey != a.target.Key() {
		return r, true, nil
	}
	if f.Server != a.target.Server || !a.portMatches(f) {
		return r, false, nil
	}
	outcome, reason := classify(at.State, at.Target, f, a.passMutated, a.passRepaired)
	if outcome == failover.Verified {
		a.ports.verified(a.target, a.selectedPort())
	}
	if outcome != failover.Eligible {
		return r, false, nil
	}
	current := a.selectedPort()
	next := a.nextPort(current)
	if next != 0 && reason == failover.ReasonTunnelSilent {
		return r, true, nil
	}
	if !a.hooks.UplinkAnswers(ctx, a) {
		return r, true, nil
	}
	if next == 0 || reason != failover.ReasonHandshakeFailed {
		return r, false, nil
	}
	if !at.GuardPassed(a.clock()) {
		return r, true, nil
	}
	if a.ports.tried == nil {
		a.ports.tried = make(map[int]bool)
	}
	a.ports.tried[current] = true
	a.ports.current = next
	record, err := a.runPipeline(ctx, a.target, "retry", false, false)
	if err == nil && a.attempt.State == "idle" {
		a.ports.verified(a.target, a.selectedPort())
		return record, false, nil
	}
	return record, true, err
}
