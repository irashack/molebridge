package proxy

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irashack/molebridge/internal/jsonfile"
	"github.com/irashack/molebridge/internal/validate"
	"github.com/irashack/molebridge/internal/verdict"
)

// The status record, proxy.json (docs/design/menu.md, "The proxy's status").
// It is a file of its own, never part of result.json; verdict.AssessProxy
// judges it.

// Bounds on what the record repeats from the Upstream.
const (
	maxBenchedListed = 1000
	maxReasonBytes   = 200
)

// statusRecord is proxy.json for the given status, as of now, with the
// signature of what makes a change worth publishing at once (the benched
// servers and the tunnel's verdict).
func (s *server) statusRecord(status, message string) (validate.Obj, string) {
	now := s.cfg.Now()
	tunnel := s.cfg.Tunnel()
	servers := s.cfg.Upstream.Servers()
	benched := benchedNow(servers, now)
	usable := len(servers) - len(benched)
	sort.Slice(benched, func(i, j int) bool { return benched[i].Server < benched[j].Server })
	if len(benched) > maxBenchedListed {
		benched = benched[:maxBenchedListed]
	}
	var sig strings.Builder
	sig.WriteString(status + "\x00" + tunnel.Verdict + "\x00" + tunnel.Unreadable + "\x00" + tunnel.Refusal + "\x00" + strconv.Itoa(len(servers)))
	list := make([]any, 0, len(benched))
	for _, b := range benched {
		until := validate.FormatTime(b.BenchedUntil)
		list = append(list, validate.Members("server", b.Server, "until", until, "reason", shortReason(b.Reason)))
		sig.WriteString("\x00" + b.Server + "\x00" + until)
	}
	record := validate.Members(
		"schema", verdict.ProxySchema, "kind", "proxy", "provider", s.cfg.Provider,
		"guarantee", "opt-in",
		"status", status, "message", message,
		"checked_at", validate.FormatTime(now),
		"listen", s.cfg.Listen,
		"tunnel", validate.Members("verdict", orNull(tunnel.Verdict), "server", orNull(tunnel.Server),
			"checked_at", orNull(tunnel.CheckedAt)),
		"servers", validate.Members("known", len(servers), "usable", usable, "benched", list),
		"sessions", s.sessions.active(),
		"connections", validate.Members("open", s.open.Load(), "total", s.total.Load(), "failed", s.failed.Load(),
			"over_client_limit", s.overClient.Load(), "idle_closed", s.idleClosed.Load()),
		"limits", validate.Members("max_conns", s.cfg.MaxConns,
			"max_conns_per_client", orNullInt(s.cfg.MaxConnsPerClient),
			"idle_timeout_seconds", orNullInt(int(s.cfg.IdleTimeout/time.Second)),
			"clients", s.clientsOrNull()),
	)
	return record, sig.String()
}

// benchedNow is the servers whose bench has not run out at now.
func benchedNow(servers []ServerState, now time.Time) []ServerState {
	var benched []ServerState
	for _, st := range servers {
		if st.Benched && st.BenchedUntil.After(now) {
			benched = append(benched, st)
		}
	}
	return benched
}

// clientsOrNull is the number of client addresses with an open connection,
// or null while MaxConnsPerClient is off (they are counted only then).
func (s *server) clientsOrNull() any {
	if s.cfg.MaxConnsPerClient <= 0 {
		return nil
	}
	return s.clients()
}

// orNullInt is n, or null for zero (a bound that is off).
func orNullInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func orNull(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// shortReason is the Upstream's reason as one bounded line of text.
func shortReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(reason, "?"))
	if len(reason) > maxReasonBytes {
		cut := maxReasonBytes
		for cut > 0 && !utf8.RuneStart(reason[cut]) {
			cut--
		}
		reason = reason[:cut]
	}
	if reason == "" {
		return "unknown"
	}
	return reason
}

// servingStatus is the status while the listener is up: refusing while the
// exit's verdict isn't ok or the tunnel interface is refused (LinkGate), degraded while no server can carry a connection
// (the Upstream knows none, or every one it knows is benched), so that every
// request would fail, and ok otherwise.
func (s *server) servingStatus() (string, string) {
	t := s.cfg.Tunnel()
	if t.Verdict != "ok" {
		v := t.Verdict
		if v == "" {
			v = "unknown"
		}
		if t.Unreadable != "" {
			return "refusing", "Refusing new connections: the exit's verdict is " + v + ": " + shortReason(t.Unreadable) + "."
		}
		return "refusing", "Refusing new connections: the exit's verdict is " + v + "."
	}
	if t.Refusal != "" {
		return "refusing", "Refusing new connections: " + t.Refusal + "."
	}
	servers := s.cfg.Upstream.Servers()
	if len(servers) == 0 {
		return "degraded", "Listening, but no request can be served: the proxy knows no servers (no relay catalogue, or the exit has no current server)."
	}
	if benched := len(benchedNow(servers, s.cfg.Now())); benched == 1 && len(servers) == 1 {
		return "degraded", "Listening, but no request can be served: the only known server is benched."
	} else if benched == len(servers) {
		return "degraded", "Listening, but no request can be served: all " + strconv.Itoa(benched) + " known servers are benched."
	}
	return "ok", "Serving."
}

// publish writes proxy.json; a failure is logged, and the next write tries
// again.
func (s *server) publish(status, message string) string {
	record, sig := s.statusRecord(status, message)
	if s.cfg.StatusPath == "" {
		return sig
	}
	if err := jsonfile.Write(s.cfg.StatusPath, record,
		jsonfile.Options{Public: true, NoSync: true, MaxBytes: verdict.ProxyMaxBytes}); err != nil {
		s.cfg.Logf("proxy: writing %s: %v", s.cfg.StatusPath, err)
	}
	return sig
}

// statusCheckEvery is how often the status loop looks for a bench, a
// recovery or a change of the tunnel's verdict between the regular writes.
const statusCheckEvery = time.Second

// statusLoop publishes proxy.json at once, every StatusInterval, and
// whenever a server is benched or recovers or the tunnel's verdict changes
// (checked every second and after every dial).
func (s *server) statusLoop(ctx context.Context) {
	last := s.publish(s.servingStatus())
	written := time.Now()
	check := time.NewTicker(statusCheckEvery)
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
		case <-s.kick:
		}
		if time.Since(written) >= s.cfg.StatusInterval {
			last, written = s.publish(s.servingStatus()), time.Now()
			continue
		}
		if _, sig := s.statusRecord(s.servingStatus()); sig != last {
			last, written = s.publish(s.servingStatus()), time.Now()
		}
	}
}
