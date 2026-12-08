package tunneldial

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// DefaultNegativeGrace is how long a Race waits, after its first "no such
// host" or "no address" answer, for another resolver's addresses.
const DefaultNegativeGrace = 250 * time.Millisecond

// MaxRaceResolvers bounds the resolvers one Race asks at once.
const MaxRaceResolvers = 4

// Race asks every resolver at once and returns the first addresses any of
// them answers with. A resolver that is down, slow or loses a datagram no
// longer stalls a lookup while another answers: with one resolver, a lost
// datagram cost the whole query timeout.
//
// A negative answer (ErrNotFound, ErrNoAddress) is held for NegativeGrace,
// so a resolver that knows the name and answers a little later still wins
// over one that doesn't; when the grace ends, or every resolver has
// answered, the negative answer is returned. When every resolver fails
// otherwise, the first failure is returned. Each resolver keeps its own
// timeout and its own bound sockets (Resolver); the losers' queries are
// cancelled once the lookup has its answer.
type Race struct {
	Resolvers []*Resolver
	// NegativeGrace is the wait after a negative answer; zero is
	// DefaultNegativeGrace.
	NegativeGrace time.Duration
}

type raceAnswer struct {
	addrs []netip.Addr
	err   error
}

func negative(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoAddress)
}

// LookupNetIP looks host up as Resolver.LookupNetIP does, on every resolver
// at once.
func (r *Race) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	switch len(r.Resolvers) {
	case 0:
		return nil, ErrServer
	case 1:
		return r.Resolvers[0].LookupNetIP(ctx, network, host)
	}
	if _, err := canonicalName(host); err != nil {
		// Refused once, before any query, as every resolver would.
		return nil, err
	}
	grace := r.NegativeGrace
	if grace <= 0 {
		grace = DefaultNegativeGrace
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan raceAnswer, len(r.Resolvers)) // buffered: losers never block
	for _, res := range r.Resolvers {
		go func() {
			addrs, err := res.LookupNetIP(ctx, network, host)
			answers <- raceAnswer{addrs, err}
		}()
	}
	var (
		firstNegative, firstErr error
		graceEnds               <-chan time.Time
	)
	for pending := len(r.Resolvers); pending > 0; pending-- {
		select {
		case a := <-answers:
			switch {
			case a.err == nil && len(a.addrs) > 0:
				return a.addrs, nil
			case a.err == nil:
				a.err = ErrNoAddress
				fallthrough
			case negative(a.err):
				if firstNegative == nil {
					firstNegative = a.err
					timer := time.NewTimer(grace)
					defer timer.Stop()
					graceEnds = timer.C
				}
			default:
				if firstErr == nil {
					firstErr = a.err
				}
			}
		case <-graceEnds:
			return nil, firstNegative
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if firstNegative != nil {
		return nil, firstNegative
	}
	return nil, firstErr
}
