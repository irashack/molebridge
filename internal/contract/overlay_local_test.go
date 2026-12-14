package contract

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/irashack/molebridge/internal/rtnl"
)

// packet is what the kernel's rule walk looks at for one packet: the
// interface it arrived on ("lo" for one the namespace sends itself), its
// addresses, protocol and mark.
type packet struct {
	iif      string
	src, dst netip.Addr
	proto    uint8
	mark     uint32
}

// ruleMatches is fib_rule_match for the selectors the contract installs. A
// packet being routed on input has no output interface, so an oif rule
// never matches it.
func ruleMatches(r rtnl.Rule, p packet) bool {
	m := func() bool {
		if r.IifName != "" && r.IifName != p.iif {
			return false
		}
		if r.OifName != "" {
			return false
		}
		if r.Src.IsValid() && !r.Src.Contains(p.src) {
			return false
		}
		if r.Dst.IsValid() && !r.Dst.Contains(p.dst) {
			return false
		}
		if r.IPProto.OK && r.IPProto.V != p.proto {
			return false
		}
		if r.FwMark.OK {
			mask := uint32(0xffffffff)
			if r.FwMask.OK {
				mask = r.FwMask.V
			}
			if p.mark&mask != r.FwMark.V {
				return false
			}
		}
		return true
	}()
	if r.Flags&rtnl.FIBRuleInvert != 0 {
		return !m
	}
	return m
}

// walk returns the tables a packet's rule walk looks up, in order, until a
// rule that ends it (unreachable), as if every lookup found no route: the
// worst case, which shows every table the packet could ever reach.
func walk(rules []rtnl.Rule, p packet) (tables []uint32, ended bool) {
	for _, r := range rules {
		if !ruleMatches(r, p) {
			continue
		}
		switch r.Action {
		case rtnl.FRActToTbl:
			tables = append(tables, r.Table)
		case rtnl.FRActUnreachable:
			return tables, true
		}
	}
	return tables, false
}

// TestOverlayTrafficNeverReachesTheExitItself proves from the contract's
// rules that a connection a NetBird peer opens to the exit's own NetBird
// address (a proxy listening there, say) is never delivered locally: the
// walk skips the local table for packets arriving on OVERLAY_IF, looks up
// only the exit table and ends at the ingress reject. So nothing on the
// exit, the proxy included, can be offered to other NetBird devices; the
// same address is reachable from the exit's own namespace (loopback).
func TestOverlayTrafficNeverReachesTheExitItself(t *testing.T) {
	for name, c := range map[string]Config{"native": nativeConfig(), "gluetun": gluetunConfig()} {
		for _, f := range []rtnl.Family{rtnl.V4, rtnl.V6} {
			client, exit := netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.10")
			if f == rtnl.V6 {
				client, exit = netip.MustParseAddr("2001:db8:1::20"), netip.MustParseAddr("2001:db8:1::10")
			}
			rules := Spec{Config: c}.Rules(f)
			if len(rules) == 0 {
				t.Fatalf("%s %v: no rules", name, f)
			}
			// TCP (a proxy) and ICMP (a ping), as the peer sends them.
			for _, proto := range []uint8{6, icmpOf(f)} {
				tables, ended := walk(rules, packet{iif: c.OverlayIf, src: client, dst: exit, proto: proto})
				if slices.Contains(tables, rtnl.TableLocal) {
					t.Errorf("%s %v proto %d: a peer's packet to the exit's own address reaches the local table: %v", name, f, proto, tables)
				}
				if !ended || !slices.Equal(tables, []uint32{c.Table}) {
					t.Errorf("%s %v proto %d: walk = %v, ended %v; want only the exit table %d, then the reject", name, f, proto, tables, ended, c.Table)
				}
			}
			// The exit's own namespace (a container sharing it, as the
			// native sidecar's applications do) reaches the address first
			// through the local table.
			tables, _ := walk(rules, packet{iif: "lo", src: exit, dst: exit, proto: 6})
			if len(tables) == 0 || tables[0] != rtnl.TableLocal {
				t.Errorf("%s %v: from the namespace itself, walk = %v; want the local table first", name, f, tables)
			}
		}
	}
}
