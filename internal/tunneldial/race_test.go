package tunneldial

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// raceServer is one resolver of a Race test: it answers after delay with
// rcode and the records given, or, with silent, never.
func raceServer(server string, delay time.Duration, silent bool, rcode uint16, rrs ...testRR) *Resolver {
	f := &fakeDNS{answer: func(_ string, q []byte) [][]byte {
		if silent {
			return nil
		}
		time.Sleep(delay)
		return [][]byte{reply(q, rcode, rrs...)}
	}}
	return &Resolver{Server: server, Timeout: 2 * time.Second, dial: f.dial}
}

const rcodeNXDomain = 3

func TestRaceFirstAnswerWinsOverASilentResolver(t *testing.T) {
	r := &Race{Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, true, 0),
		raceServer("198.51.100.53:53", 10*time.Millisecond, false, 0, aRecord("203.0.113.7")),
	}}
	start := time.Now()
	got, err := r.LookupNetIP(context.Background(), "ip4", "target.example.test")
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("203.0.113.7")}) {
		t.Fatalf("%v %v", got, err)
	}
	// Not the silent resolver's 2s timeout.
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestRaceAddressesWithinTheGraceBeatANegativeAnswer(t *testing.T) {
	r := &Race{NegativeGrace: time.Second, Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, rcodeNXDomain),
		raceServer("198.51.100.53:53", 100*time.Millisecond, false, 0, aRecord("203.0.113.8")),
	}}
	got, err := r.LookupNetIP(context.Background(), "ip4", "internal.example.test")
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("203.0.113.8")}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestRaceNegativeAnswerAfterTheGrace(t *testing.T) {
	r := &Race{NegativeGrace: 50 * time.Millisecond, Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, rcodeNXDomain),
		raceServer("198.51.100.53:53", 0, true, 0),
	}}
	start := time.Now()
	_, err := r.LookupNetIP(context.Background(), "ip4", "missing.example.test")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v: the grace did not end the wait", d)
	}
}

func TestRaceEveryResolverNegative(t *testing.T) {
	r := &Race{NegativeGrace: 5 * time.Second, Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, rcodeNXDomain),
		raceServer("198.51.100.53:53", 0, false, rcodeNXDomain),
	}}
	start := time.Now()
	_, err := r.LookupNetIP(context.Background(), "ip4", "missing.example.test")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	// Every resolver answered: no wait for the grace.
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestRaceNegativeAnswerBeatsFailures(t *testing.T) {
	r := &Race{Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, 2), // SERVFAIL
		raceServer("198.51.100.53:53", 20*time.Millisecond, false, rcodeNXDomain),
	}}
	_, err := r.LookupNetIP(context.Background(), "ip4", "missing.example.test")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestRaceEveryResolverFails(t *testing.T) {
	r := &Race{Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, 2),
		raceServer("198.51.100.53:53", 0, false, 5), // REFUSED
	}}
	_, err := r.LookupNetIP(context.Background(), "ip4", "target.example.test")
	if err == nil || negative(err) {
		t.Fatalf("err = %v, want a server failure", err)
	}
}

func TestRaceRefusesBadNamesAndNoResolvers(t *testing.T) {
	r := &Race{Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, false, 0, aRecord("203.0.113.9")),
		raceServer("198.51.100.53:53", 0, false, 0, aRecord("203.0.113.9")),
	}}
	if _, err := r.LookupNetIP(context.Background(), "ip4", "192.0.2.1"); err == nil {
		t.Fatal("an IP literal was looked up")
	}
	if _, err := (&Race{}).LookupNetIP(context.Background(), "ip4", "target.example.test"); !errors.Is(err, ErrServer) {
		t.Fatalf("no resolvers: %v", err)
	}
}

func TestRaceCancelled(t *testing.T) {
	r := &Race{Resolvers: []*Resolver{
		raceServer("192.0.2.53:53", 0, true, 0),
		raceServer("198.51.100.53:53", 0, true, 0),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := r.LookupNetIP(ctx, "ip4", "target.example.test"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}
