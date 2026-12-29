// Package applier is the provider pipeline of the exit worker, ported from
// applier/apply.py, applier/nordvpn.py and applier/pia.py: the relay
// catalogue's upkeep, the admission pipeline, the attempt state machine, the
// egress checks, the status record and the Gatus push.
//
// Every change to the live selection goes through one admission pipeline
// (admit and runPipeline), whatever asked for it: the configured SERVER, the
// panel's request, a restore, reconvergence and automatic retries. Its state
// is the attempt record (internal/attempt), written before every mutation's
// I/O and after every outcome. The status record it builds is schema 2
// (internal/verdict).
//
// What differs from the Python applier, by design:
//
//   - It executes nothing. Every kernel and network call goes through System
//     (system.go); HTTP is internal/netx.
//   - A Provider (provider.go) holds what the Python subclasses overrode, and
//     the core calls through it; there is no inheritance. NewMullvad,
//     NewNordVPN and NewPIA are the native providers; NewGluetun is the
//     gluetun backend's (gluetun_applier.go), one provider for every gluetun
//     registry entry and for the sidecar kind.
//   - It does not write result.json. Config.Publish receives every record and
//     the supervisor publishes (decision D7); the owner_record check stays
//     "unknown" in the records built here for the supervisor to fill.
//   - One goroutine owns it: the exit worker calls Tick every PollSec seconds.
//     Healthy only reads files and calls System, and may be called from
//     another goroutine.
//   - There is no doctor or command-line entry (decision D22).
//
// The package offers New (Config, Exit, Gatus), Tick, Inspect, Switch,
// Healthy, the System seam (and GluetunKernel, the extra reads of the gluetun
// backend) and Provider hooks, the native providers, the gluetun provider with
// its control-server client, catalogue and marked echo, Record, and
// ChangePIAAddress, the ordering of PIA's address-change transaction.
package applier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"weak"

	"github.com/irashack/molebridge/internal/attempt"
	"github.com/irashack/molebridge/internal/failover"
	"github.com/irashack/molebridge/internal/jsonfile"
	"github.com/irashack/molebridge/internal/netx"
	"github.com/irashack/molebridge/internal/providers"
	"github.com/irashack/molebridge/internal/state"
	"github.com/irashack/molebridge/internal/validate"
	"github.com/irashack/molebridge/internal/verdict"
)

// Applier owns the relay catalogue, admits selections, switches peers and
// reports health for one exit.
type Applier struct {
	sys System
	// hooks, catalog and spec are the active provider's (providerset.go);
	// set holds every provider's. live is hooks for Healthy, which runs on
	// another goroutine; backendName is the backend, the same for every
	// provider in the set.
	hooks       Provider
	set         *providerSet
	live        atomic.Value
	backendName string
	// schedules and locations are the inactive providers' catalogue
	// refresh state and location memory on a multi-provider exit;
	// refreshing is the provider whose catalogue an inactive refresh is
	// downloading, nil otherwise.
	schedules  map[string]catalogSchedule
	locations  map[string]location
	refreshing *providers.Provider
	// tunnels changes the tunnel to another provider's (target.go); nil on
	// a single-provider exit.
	tunnels ProviderTunnels
	// way is the exit's way in (wayin.go).
	way        wayIn
	spec       *providers.Provider
	exit       Exit
	gatus      Gatus
	publish    func(*Record) error
	ownerCheck func() validate.Obj
	logf       func(string)
	activity   func() validate.Obj

	clock   func() float64
	wallNow func() time.Time
	sleeper func(ctx context.Context, d time.Duration)

	configuredServer string
	configuredAt     string
	directory        string
	privateDir       string
	resultPath       string
	attemptPath      string
	desiredPath      string
	readJSON         func(path string, limit int64) any
	exists           func(path string) bool

	catalog Catalog
	bootID  string
	// guardInstalled: this pass installed the ingress guard
	// (ensureIngressGuard); the gate holds every change while it is false.
	guardInstalled bool
	attempt        *attempt.Attempt
	// location is where the last verified server is (moved.go).
	location location
	// request is the panel's latest valid request (its acknowledgement), or
	// the configured one; invalidDesired is whether desired.json is unreadable.
	request        *state.Request
	invalidDesired bool
	target         *Selection
	nextCatalog    float64
	nextHealth     float64
	// catalogRetry is the wait after the last failed catalogue refresh, 0
	// after a success; catalogFailure is the failure last logged, "" after a
	// success.
	catalogRetry   float64
	catalogFailure string
	// catalogTried is when the last catalogue refresh ran (boot clock).
	catalogTried float64
	// signature caches catalogSignature for one catalogue. The pointer is
	// weak so the cache never keeps a replaced catalogue alive, and a weak
	// pointer never equals one made from a later object at the same address.
	signature struct {
		relays weak.Pointer[providers.Entries]
		count  int
		hash   string
	}
	// measurement is the last inspection's findings.
	measurement *Finding
	// unidentifiedSince is since when a live peer the catalogue can't name has
	// been seen.
	unidentifiedSince *float64
	// switchDeadline is, while a switch is being verified, the time it gives
	// up. retryDeadline is, while an egress check is asked a second time, the
	// time after which it starts no further request.
	switchDeadline *float64
	retryDeadline  *float64
	// repair is, while a lapsed registration is registered again, why and
	// since when (the record's repair member); nil otherwise.
	repair *repairState
	// stall watches the one peer's counters between checks (watchStall).
	stall stallWatch
	// rebuild watches for the tunnel brought up again (watchRebuild).
	rebuild rebuildWatch
	started bool
	// ioFailure is the applier's own file I/O failure that ended the last
	// pass, "" after a pass that completed. A pass that stops on one after
	// saving an attempt as attempting leaves it so; the next pass inspects it
	// (resume) and reports this as the cause.
	ioFailure string
	// failures are the steps retried on every pass that are failing now, with
	// their last logged line (stepFailed).
	failures map[string]stepFailure
	// traced is the attempt as its last log line saw it (traceAttempt).
	traced string
	// repick is set while a request made now for the server the exit is on,
	// verified, is inspected first (repicksCurrent): mutated only when the
	// inspection doesn't verify it.
	repick bool

	// Automatic failover (failover.go): the settings, the policy's state
	// with the key of the primary it is for (failover.json), what was last
	// saved, and the primary this pass resolved. passMutated and
	// passRepaired say what this pass did; foRestore lets the switch back
	// to a verified backup skip the reapply guard; foUplinkDown keeps the
	// uplink line to one per change.
	ports             portChoice
	failover          failover.Config
	fo, foSaved       failover.State
	foKey, foSavedKey string
	primary           *Selection
	passMutated       bool
	passRepaired      bool
	foRestore         bool
	foUplinkDown      bool
	// foTrace, when set, sees each pass's observation with the attempt's
	// state (tests and the drill binary's log).
	foTrace func(state string, o failover.Observation)
	// foNote, when set, gets the trace's other lines.
	foNote func(line string)
}

// New builds the applier for a provider's settings.
func New(cfg Config) (*Applier, error) {
	if cfg.Provider == nil || cfg.System == nil {
		return nil, errors.New("applier: a provider and a system are required")
	}
	spec, err := providers.Get(cfg.Provider.ID())
	if err != nil {
		return nil, err
	}
	// Validate the provider and kind before building the catalogue.
	if _, err := verdict.NewExitConfig(spec.ID, cfg.Exit.Kind, ""); err != nil {
		return nil, err
	}
	if cfg.Failover.On() && spec.Backend != providers.BackendNative {
		return nil, errors.New("applier: automatic failover needs the native backend")
	}
	if checker, ok := cfg.Provider.(SystemChecker); ok {
		if err := checker.CheckSystem(cfg.System, cfg.Exit); err != nil {
			return nil, err
		}
	}
	a := &Applier{sys: cfg.System, hooks: cfg.Provider, spec: spec, exit: cfg.Exit, gatus: cfg.Gatus,
		publish: cfg.Publish, ownerCheck: cfg.OwnerCheck, logf: cfg.Log, clock: cfg.Monotonic, wallNow: cfg.Wall, sleeper: cfg.Sleep,
		readJSON: state.ReadJSON, exists: fileExists, activity: cfg.RoutingActivity,
		backendName: verdict.BackendOf(spec.ID), schedules: map[string]catalogSchedule{}, locations: map[string]location{}}
	if a.exit.Kind == "" {
		a.exit.Kind = "overlay"
	}
	a.way = a.newWayIn()
	if a.clock == nil {
		a.clock = BootClock
	}
	if a.wallNow == nil {
		a.wallNow = time.Now
	}
	if a.sleeper == nil {
		a.sleeper = sleepContext
	}
	if a.logf == nil {
		a.logf = func(s string) { fmt.Fprintln(os.Stdout, s) }
	}
	a.configuredServer = surrogateEscape(cfg.Server)
	a.configuredAt = validate.FormatTime(a.wall())
	a.directory = filepath.Join(cfg.StateDir, "applier")
	a.resultPath = filepath.Join(a.directory, "result.json")
	a.privateDir = cfg.PrivateDir
	if a.privateDir == "" {
		a.privateDir = a.directory
	}
	a.attemptPath = filepath.Join(a.privateDir, "attempt.json")
	a.desiredPath = filepath.Join(cfg.StateDir, "panel", "desired.json")
	if a.set, err = newProviderSet(a, cfg); err != nil {
		return nil, err
	}
	a.hooks = a.set.hooks[a.set.active]
	a.spec, _ = providers.Get(a.set.active)
	a.tunnels = cfg.Tunnels
	if a.set.multi && a.tunnels == nil {
		return nil, errors.New("applier: a multi-provider exit needs its tunnel configs")
	}
	a.live.Store(liveHooks{a.hooks})
	// Only the active provider's catalogue is resident.
	a.catalog = a.hooks.MakeCatalog(a)
	// Making the catalogue read the last snapshot, up to 16 MiB of JSON
	// decoded whole; when there was one, return that garbage now, as after
	// every refresh.
	if a.catalog.Relays().Len() > 0 || len(a.catalog.Snapshot()) > 0 {
		debug.FreeOSMemory()
	}
	a.bootID = cfg.BootID
	if a.bootID == "" {
		a.bootID = attempt.ReadBootID(attempt.BootIDFile)
	}
	a.attempt = attempt.Load(a.attemptPath, a.bootID, a.clock())
	if a.set.hooks[a.attempt.Provider] == nil || !a.set.multi {
		// Only a multi-provider exit's attempts name a provider, one of its
		// own.
		a.attempt.Provider = ""
	}
	a.location = a.loadLocation()
	a.ports = portChoice{mode: cfg.MullvadPort, seed: cfg.SeedKey}
	a.failover = cfg.Failover
	if trace := cfg.FailoverTrace; trace != nil {
		a.foNote = trace
		last := ""
		a.foTrace = func(state string, o failover.Observation) {
			m := a.measurement
			desc := "no inspection"
			if m != nil {
				desc = fmt.Sprintf("status=%s server=%s handshake=%s egress=%s/%v silent=%v quiet=%v safe=%v", m.Status, m.Server,
					checkStateOf(m.Checks, "handshake"), checkStateOf(m.Checks, "egress"), checkMember(m.Checks, "egress", "reason"),
					m.Silent, m.Quiet, m.Safe)
			}
			line := fmt.Sprintf("state=%s target=%s mutated=%v repaired=%v outcome=%d reason=%s fresh=%v failures=%d phase=%s; %s",
				state, a.attempt.Target, a.passMutated, a.passRepaired, o.Outcome, o.Reason, o.Fresh, a.fo.Failures, a.fo.Phase, desc)
			if o.Outcome != failover.None || line != last {
				trace(fmt.Sprintf("failover pass: now=%.0f %s", o.Now, line))
			}
			last = line
		}
	}
	if a.failover.On() {
		a.loadFailover()
	} else {
		a.dropFailover()
	}
	// A restart logs the attempt's next change, not the state it resumes in.
	a.traced = traceKey(a.attempt)
	a.warnPlainGatus()
	return a, nil
}

func sleepContext(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (a *Applier) wall() time.Time { return a.wallNow() }

func (a *Applier) sleep(ctx context.Context, seconds float64) {
	a.sleeper(ctx, time.Duration(seconds*float64(time.Second)))
}

func (a *Applier) nowISO() string { return validate.FormatTime(a.wall()) }

func (a *Applier) log(message string) { a.logf(message) }

func (a *Applier) kind() string { return a.exit.Kind }

func (a *Applier) backend() string { return a.backendName }

func (a *Applier) nativeSidecar() bool { return a.kind() == "sidecar" && a.backend() == "native" }

func (a *Applier) exitConfig() verdict.ExitConfig {
	cfg := verdict.ExitConfig{Provider: a.hooks.ID(), Kind: a.kind()}
	if a.multiProvider() {
		cfg.Providers = append([]string(nil), a.set.ids...)
	}
	return cfg
}

// ConfiguredServer is the SERVER setting as the applier holds it.
func (a *Applier) ConfiguredServer() string { return a.configuredServer }

// RequestPath is state/panel/desired.json.
func (a *Applier) RequestPath() string { return a.desiredPath }

// Attempt is the current attempt record (for tests and tools).
func (a *Applier) Attempt() *attempt.Attempt { return a.attempt }

func (a *Applier) configuredRequest() *state.Request {
	if a.multiProvider() {
		// SERVER is <provider>/<server>: it locks the exit to that
		// provider's server.
		provider, server, ok := a.configuredTarget()
		if !ok {
			return nil
		}
		request, ok := state.DesiredRequest(map[string]any{"server": server, "requested_at": a.configuredAt}, provider)
		if !ok {
			return nil
		}
		request.Provider = provider
		return &request
	}
	request, ok := state.DesiredRequest(map[string]any{"server": a.configuredServer, "requested_at": a.configuredAt},
		a.hooks.ID())
	if !ok {
		return nil
	}
	return &request
}

// configurationError is the message for an unusable SERVER, "" when there is
// none.
func (a *Applier) configurationError() string {
	if a.configuredServer == "" {
		return ""
	}
	// Quote untrusted text without allowing control characters into status/logs.
	raw, _ := validate.MarshalJSON(truncateChars(a.configuredServer, ServerReportChars))
	quoted := string(raw)
	request := a.configuredRequest()
	if request == nil {
		if a.multiProvider() {
			return "Invalid SERVER " + quoted + "; " + a.targetForm() + "; no change applied."
		}
		return "Invalid SERVER " + quoted + "; no change applied."
	}
	catalog := a.set.Catalog(a.providerOfRequest(request))
	if catalog.Usable() && !catalog.Relays().Has(request.Server) && a.replacementOf(request.Provider, request.Server) == "" {
		return "Unknown SERVER " + quoted + "; not in a fresh trusted relay catalogue; no change applied."
	}
	return ""
}

// DefaultFetchCatalog downloads the registry entry's server list. A redirect
// is refused, not followed.
func (a *Applier) DefaultFetchCatalog(ctx context.Context) ([]byte, error) {
	spec := a.spec
	if a.refreshing != nil {
		// An inactive provider's catalogue (maintainInactive).
		spec = a.refreshing
	}
	response, err := a.sys.Fetch(ctx, netx.Request{
		URL: spec.CatalogURL, UserAgent: "molebridge-applier/0.2", MaxBytes: int64(spec.CatalogMaxBytes),
		Timeout: time.Duration(spec.CatalogTimeoutS) * time.Second, ConnectTimeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	if response.Status != 200 {
		return nil, errors.New("unexpected catalogue HTTP status; redirects refused")
	}
	return response.Body, nil
}

// catalogSignature is what a rejection for an unlisted server waits to
// change: a hash of the catalogue's names, "" while it is unusable. It is
// computed once per catalogue: a rejected request is judged again on every
// pass, and the names of 6,500 servers take about a millisecond and 300 kB
// to sort and hash. Entries only ever gains names, so the same Entries with
// the same length has the same names.
func (a *Applier) catalogSignature(catalog Catalog) string {
	if !catalog.Usable() {
		return ""
	}
	relays := catalog.Relays()
	key := weak.Make(relays)
	if key != a.signature.relays || relays.Len() != a.signature.count || a.signature.hash == "" {
		names := relays.Names()
		sort.Strings(names)
		sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
		a.signature.relays, a.signature.count, a.signature.hash = key, relays.Len(), hex.EncodeToString(sum[:])
	}
	return a.signature.hash
}

// tunnelAddresses are the global tunnel addresses by family, read from the
// interface, never its routes. Exactly one address per family is supported:
// the return-path rule and the kernel's ICMP source selection both assume a
// single address.
func (a *Applier) tunnelAddresses(ctx context.Context, requireIPv4 bool) (map[int]string, error) {
	addresses, err := a.sys.TunnelAddresses(ctx)
	if err != nil {
		return nil, err
	}
	return groupAddresses(addresses, requireIPv4)
}

// groupAddresses is tunnelAddresses' judgment of the interface's addresses.
func groupAddresses(addresses []netip.Addr, requireIPv4 bool) (map[int]string, error) {
	found := map[int]string{}
	for _, address := range addresses {
		version := 6
		if address.Is4() {
			version = 4
		}
		if _, dup := found[version]; dup {
			return nil, errors.New("multiple tunnel addresses for one family")
		}
		found[version] = address.String()
	}
	if _, ok := found[4]; !ok && requireIPv4 {
		return nil, errors.New("missing IPv4 tunnel address")
	}
	return found, nil
}

func sortedFamilies(addresses map[int]string) []int {
	families := make([]int, 0, len(addresses))
	for family := range addresses {
		families = append(families, family)
	}
	sort.Ints(families)
	return families
}

// DefaultRoutingStatus is (protected, fallback). Without requireAddress an
// interface that has no address yet passes when its guards are intact: a
// provider that assigns the address per server installs rules 94 and 98 with
// it.
func (a *Applier) DefaultRoutingStatus(ctx context.Context, requireAddress bool) (bool, bool) {
	if !a.nativeSidecar() {
		if err := a.sys.LinkExists(ctx, a.exit.OverlayIf); err != nil {
			return false, false
		}
	}
	addresses, err := a.tunnelAddresses(ctx, requireAddress)
	if err != nil {
		return false, false
	}
	protected, fallback := true, true
	if !a.nativeSidecar() {
		text, err := a.sys.ReadSysctl(ctx, ReturnPathSysctl)
		if err != nil {
			return false, false
		}
		protected = strings.TrimFunc(text, validate.IsSpace) == "1"
	}
	var failure error
	for _, family := range []int{4, 6} {
		p, f, err := a.sys.RoutingStatus(ctx, family, addresses[family])
		if err != nil {
			failure = err
			break
		}
		protected = protected && p
		fallback = fallback && f
	}
	if failure != nil {
		return false, false
	}
	return protected, fallback
}

func (a *Applier) routingStatus(ctx context.Context, requireAddress bool) (bool, bool) {
	return a.hooks.RoutingStatus(ctx, a, requireAddress)
}

func (a *Applier) peers(ctx context.Context) ([]string, error) {
	keys, err := a.sys.Peers(ctx)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if !validate.ValidKey(key) {
			return nil, errors.New("invalid peer key")
		}
	}
	return keys, nil
}

// DefaultServerFor is the server whose key is the one live peer's, if exactly
// one relay has it.
func (a *Applier) DefaultServerFor(keys []string) string {
	if len(keys) != 1 {
		return ""
	}
	var matches []string
	a.catalog.Relays().Each(func(name string, relay *providers.Relay) bool {
		if relay.PublicKey == keys[0] {
			matches = append(matches, name)
		}
		return true
	})
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

// handshakeAge is the peer's last handshake age in seconds, nil when it has
// none or the clock disagrees.
func (a *Applier) handshakeAge(ctx context.Context, key string) (*int, error) {
	handshakes, err := a.sys.LatestHandshakes(ctx)
	if err != nil {
		return nil, err
	}
	timestamp, ok := handshakes[key]
	if !ok {
		return nil, nil
	}
	age := a.wall().Unix() - timestamp
	if timestamp > 0 && age >= 0 {
		return intPtr(int(age)), nil
	}
	return nil, nil
}

// DefaultApplyRelay points the tunnel at an approved relay (Mullvad's way: the
// other peers go, the relay's own key is normally updated in place).
// With port selection, discard even the same peer's handshake. A failed removal
// aborts before any new peer is added.
func (a *Applier) DefaultApplyRelay(ctx context.Context, relay *providers.Relay, keys []string) error {
	var remove []string
	for _, key := range keys {
		if key != relay.PublicKey || a.ports.mode != "" {
			remove = append(remove, key)
		}
	}
	peer := relayPeer(relay)
	if a.ports.mode != "" {
		port := a.selectedPort()
		if port == 0 {
			return errors.New("no admitted Mullvad port")
		}
		peer.Endpoint = fmt.Sprintf("%s:%d", relay.IPv4AddrIn, port)
	}
	return a.sys.ReplacePeer(ctx, remove, peer)
}

// relayPeer is the peer a Mullvad relay is reached by.
func relayPeer(relay *providers.Relay) PeerConfig {
	return PeerConfig{PublicKey: relay.PublicKey, Endpoint: relay.IPv4AddrIn + ":51820",
		AllowedIPs: []string{"0.0.0.0/0", "::/0"}, KeepaliveSec: 25}
}

// StartPeer is the peer a native Mullvad or NordVPN tunnel is brought up with
// when the exit starts, and the server it belongs to: the relay of the target
// (SERVER, else the panel's accepted request) when a fresh catalog lists it.
// Without it a Mullvad tunnel starts on its config's server, and clients
// would leave through that server until the first switch, which an overlay
// exit can make only once NetBird runs; a NordVPN tunnel starts with no peer
// and passes nothing until then. false when there is no target, no fresh
// catalog, the target isn't in it, or the provider is another (PIA's peer
// belongs to a registration): the tunnel then starts as its config says. The
// first pass verifies the server as it would any live one. Call it before the
// pipeline's loop runs.
func (a *Applier) StartPeer() (string, PeerConfig, bool) {
	if a.ports.mode != "" {
		return "", PeerConfig{}, false
	}
	peerOf := map[string]func(*providers.Relay) PeerConfig{"mullvad": relayPeer, "nordvpn": nordPeer}[a.hooks.ID()]
	if peerOf == nil || a.backend() != providers.BackendNative {
		return "", PeerConfig{}, false
	}
	target := a.resolve(context.Background(), true)
	if target == nil || !a.onActive(target) || !a.catalog.Usable() {
		return "", PeerConfig{}, false
	}
	relay, ok := a.catalog.Relays().Get(target.Server)
	if !ok || relay.PublicKey == "" || relay.IPv4AddrIn == "" {
		return "", PeerConfig{}, false
	}
	return target.Server, peerOf(relay), true
}

// -- the status record (schema 2, internal/verdict) -------------------------------------

// blankChecks is every check, unmeasured: required ones "unknown", the rest as
// the kind fixes them.
func (a *Applier) blankChecks() validate.Obj {
	kind, backend := a.kind(), a.backend()
	checks := validate.Obj{}
	for _, name := range verdict.RequiredChecks(kind, backend) {
		checks = append(checks, validate.Pair{Key: name, Value: validate.Members("state", "unknown")})
	}
	for _, fixed := range verdict.FixedChecks(kind, backend) {
		check := validate.Members("state", fixed.State)
		if fixed.State == "not-checked" {
			check = check.Set("by", verdict.NotCheckedBy[fixed.Name])
		}
		checks = checks.Set(fixed.Name, check)
	}
	return checks
}

// wallOf is a boot-clock deadline as wall-clock time, for display.
func (a *Applier) wallOf(deadline *float64) any {
	if deadline == nil {
		return nil
	}
	moment := a.wall().Add(time.Duration(math.Max(0, *deadline-a.clock()) * float64(time.Second)))
	return validate.FormatTime(moment)
}

// requestRejected is true while the panel's current request stands refused: it
// is acknowledged with its reason and never becomes the target (D12).
func (a *Applier) requestRejected() bool {
	if a.configuredServer != "" {
		return false
	}
	if a.target != nil && a.target.Replaces != "" {
		// Its server left the catalogue and another stands in for it.
		return false
	}
	if a.invalidDesired {
		return true
	}
	rejected := a.attempt.Rejected
	return a.request != nil && rejected != nil && rejected.Key == a.requestKey(*a.request)
}

func (a *Applier) rejectionMessage() string {
	if a.invalidDesired {
		return InvalidDesired
	}
	if r := a.attempt.Rejected; r != nil && r.Reason != "" {
		return r.Reason
	}
	return Unlisted
}

func (a *Applier) selectionRecord() validate.Obj {
	at := a.attempt
	if a.requestRejected() {
		var target any
		if a.request != nil {
			target = a.request.Server
		}
		selection := validate.Members("source", "panel", "outcome", "rejected", "attempt", 0, "target", target)
		if a.multiProvider() {
			var provider any
			if a.request != nil {
				provider = orNull(a.request.Provider)
			}
			selection = append(selection, validate.Pair{Key: "target_provider", Value: provider})
		}
		return append(selection, validate.Members("next_action", nil, "next_action_at", nil)...)
	}
	source := at.Source
	if source == "" {
		source = "seed"
	}
	if a.target != nil && a.target.Failover != nil && at.TargetKey == a.target.Key() {
		// Whatever re-applied it (a retry, drift), a backup is failover's.
		source = "failover"
	}
	var nextAt any
	if at.NextAction != "" {
		nextAt = a.wallOf(at.NextActionAt)
	}
	selection := validate.Members("source", source, "outcome", orNull(at.Outcome), "attempt", at.Attempts,
		"target", orNull(at.Target))
	if a.multiProvider() {
		// The target's provider, beside the target: an attempt without one
		// is the active provider's.
		var provider any
		if at.Target != "" {
			provider = at.Provider
			if at.Provider == "" {
				provider = a.set.active
			}
		}
		selection = append(selection, validate.Pair{Key: "target_provider", Value: provider})
	}
	return append(selection, validate.Members("next_action", orNull(at.NextAction), "next_action_at", nextAt)...)
}

// publishRecord builds a status record and hands it to the supervisor.
func (a *Applier) publishRecord(status, message, server string, checks, fields validate.Obj) (*Record, error) {
	if len(checks) == 0 {
		checks = a.blankChecks()
	}
	var requested, requestedProvider, requestID any
	if a.request != nil {
		// The request's own id, never prefixed with its provider.
		requested, requestID = a.request.Server, state.RequestToken(*a.request)
		requestedProvider = orNull(a.request.Provider)
	}
	members := validate.Members("schema", verdict.Schema, "kind", a.kind(), "backend", a.backend(),
		"provider", a.hooks.ID())
	if a.multiProvider() {
		// A multi-provider exit's members (docs/design/multi-provider.md),
		// on its records only: a single-provider record is as it was.
		ids := make([]any, len(a.set.ids))
		for i, id := range a.set.ids {
			ids[i] = id
		}
		members = append(members, validate.Pair{Key: "providers", Value: ids})
	}
	members = append(members, validate.Members("status", status, "message", orNull(message), "checked_at", a.nowISO(),
		"server", orNull(server), "requested_server", requested)...)
	if a.multiProvider() {
		members = append(members, validate.Pair{Key: "requested_provider", Value: requestedProvider})
	}
	members = append(members, validate.Members(
		"configured_server", orNull(truncateChars(a.configuredServer, ServerReportChars)),
		"request_id", requestID, "selection", a.selectionRecord(), "checks", checks,
		"egress_ip", nil, "egress_ips", validate.Obj{}, "egress_city", nil, "egress_country", nil)...)
	if a.exit.ExitIf != "" {
		// The tunnel's interface, by name: a proxy in the exit's namespace
		// admits a connection only while its TUNNEL_INTERFACE is this one
		// (docs/proxy.md).
		members = members.Set("tunnel_interface", a.exit.ExitIf)
	}
	if moved := a.movedRecord(); moved != nil {
		// The requested server left the provider's catalogue and the exit
		// runs another in the same city: readers accept that server for the
		// request (verdict), and people see why.
		members = members.Set("moved", moved)
	}
	if episode := a.failoverRecord(); episode != nil {
		// A failover episode: readers accept the backup only with it
		// (verdict), and people see why.
		members = members.Set("failover", episode)
	}
	members = append(members, a.hooks.ResultDefaults()...)
	all := append(validate.Obj(nil), fields...)
	for _, pair := range a.hooks.PublishDefaults() {
		present := false
		for _, have := range all {
			present = present || have.Key == pair.Key
		}
		if !present {
			all = append(all, pair)
		}
	}
	for _, pair := range all {
		members = members.Set(pair.Key, pair.Value)
	}
	if a.repair != nil && status == "applying" {
		// Only on the records published while it lasts, read by people and
		// tools, judged by no reader: an applying record with a repair is a
		// lapsed registration being registered again, the kill switch holding
		// traffic meanwhile. Its outcome is published without one.
		members = members.Set("repair", validate.Members("reason", a.repair.reason, "since", a.repair.since))
	}
	if a.activity != nil {
		// Counters only, for people and tools reading the record; no reader
		// judges them (docs/architecture.md#the-status-record).
		members = members.Set("routing_activity", a.activity())
	}
	record := &Record{members: members}
	if a.publish != nil {
		if err := a.publish(record); err != nil {
			return record, wrapIO(err)
		}
	}
	a.hooks.Published(a.judged(record))
	return record, nil
}

// judged is a record as the supervisor will publish it: with its owner_record
// check, which only the supervisor can measure, filled in (decision D7).
func (a *Applier) judged(record *Record) *Record {
	if a.ownerCheck == nil || record == nil {
		return record
	}
	checks, ok := record.Get("checks").(validate.Obj)
	if !ok {
		return record
	}
	unknown := false
	for _, pair := range checks {
		if check, isObj := pair.Value.(validate.Obj); pair.Key == "owner_record" && isObj && len(check) > 0 {
			unknown = check[0].Value == "unknown"
		}
	}
	if !unknown {
		return record
	}
	filled := append(validate.Obj(nil), checks...).Set("owner_record", a.ownerCheck())
	return &Record{members: append(validate.Obj(nil), record.members...).Set("checks", filled)}
}

func (a *Applier) saveAttempt() error {
	if err := a.attempt.Save(a.attemptPath); err != nil {
		return wrapIO(err)
	}
	a.traceAttempt()
	return nil
}

// -- inspection --------------------------------------------------------------------------

// DefaultMeasureGuards fills the routing contract and traffic protection
// checks, with the way in's check on an overlay or the firewall on a native
// sidecar. The overlay's owner record is the supervisor's check, left unknown
// here.
func (a *Applier) DefaultMeasureGuards(ctx context.Context, at string, f *Finding) {
	protected, fallback := a.routingStatus(ctx, true)
	routing := "fail"
	if protected {
		routing = "pass"
	}
	f.Checks = f.Checks.Set("routing", validate.Members("state", routing, "at", at, "fallback", fallback))
	if a.nativeSidecar() {
		firewall, _, err := a.sys.SidecarFirewall(ctx)
		f.Safe = protected && firewall && err == nil
		protection, from := "pass", "routing"
		if !protected {
			protection, f.Guard = "fail", RoutingFailed
		} else if !firewall || err != nil {
			protection, from, f.Guard = "fail", "firewall", SidecarFirewallFailed
		}
		f.Checks = f.Checks.Set("traffic_protection", validate.Members("state", protection, "at", at, "from", from))
		return
	}
	ready := a.way.Ready(ctx)
	f.Checks = f.Checks.Set("traffic_protection", validate.Members("state", routing, "at", at, "from", "routing"))
	f.Checks = a.way.Record(f.Checks, ready, at)
	f.Safe = protected && ready
	if !protected {
		f.Guard = RoutingFailed
	} else if !ready {
		f.Guard = a.way.Failed()
	}
}

func (a *Applier) newFinding() *Finding {
	return &Finding{Status: "failed", Checks: a.blankChecks(), Safe: true, Peers: -1, At: a.clock()}
}

// measure is one inspection: every check this kind requires, each stamped
// with when it was measured, stopping where later checks can't pass. It
// returns the finding; emit publishes it.
func (a *Applier) measure(ctx context.Context, applying bool) *Finding {
	at := a.nowISO()
	f := a.newFinding()
	selected := a.target
	if selected == nil && a.configuredServer != "" {
		selected = a.configuredSelection()
	}
	target := ""
	if selected != nil {
		target = selected.Server
	}
	// A target on another provider than the tunnel's is not met by any live
	// server (a multi-provider exit after an interrupted change).
	elsewhere := !a.onActive(selected)
	if message := a.configurationError(); message != "" {
		f.Message = message
		return f
	}
	failed := func() *Finding {
		f.Message = EgressFailedMessage
		return f
	}
	if a.kind() == "overlay" || a.nativeSidecar() {
		a.hooks.MeasureGuards(ctx, a, at, f)
	}
	keys, err := a.peers(ctx)
	if err != nil {
		return failed()
	}
	f.Peers = len(keys)
	server, err := a.hooks.ServerFor(ctx, a, keys)
	if err != nil {
		return failed()
	}
	f.Server = server
	peer := validate.Members("state", "fail", "at", at, "server", orNull(server))
	portOK := true
	if len(keys) == 1 && a.hooks.ID() == "mullvad" && a.backend() == providers.BackendNative {
		port := a.endpointPort(ctx, keys[0])
		if port > 0 {
			peer = peer.Set("port", port)
		}
		portOK = a.ports.mode == "" || (port > 0 && port == a.selectedPort())
	}
	switch {
	case len(keys) == 0:
		peer = peer.Set("reason", "no-peer")
	case len(keys) > 1:
		peer = peer.Set("reason", "multiple-peers")
	case !a.catalog.Usable():
		peer = peer.Set("reason", "catalogue-stale")
	case server == "":
		peer = peer.Set("reason", "unidentified")
	case !portOK || target != "" && (server != target || elsewhere):
		peer = peer.Set("reason", "not-target")
	default:
		peer = peer.Set("state", "pass")
	}
	f.Checks = f.Checks.Set("peer", peer)
	if len(keys) != 1 {
		f.Message = a.hooks.NoPeerMessage(a, keys)
		return f
	}
	age, err := a.handshakeAge(ctx, keys[0])
	if err != nil {
		return failed()
	}
	f.Age = age
	fresh := age != nil && 0 <= *age && *age < HandshakeFreshSec
	handshake := "fail"
	if fresh {
		handshake = "pass"
	}
	var ageValue any
	if age != nil {
		ageValue = *age
	}
	f.Checks = f.Checks.Set("handshake", validate.Members("state", handshake, "at", at, "server", orNull(server),
		"age_s", ageValue))
	if f.Guard != "" {
		f.Message = f.Guard
		return f
	}
	tunnel, err := a.tunnelAddresses(ctx, true)
	if err != nil {
		return failed()
	}
	expected := make([]string, 0, 2)
	expectedAny := make([]any, 0, 2)
	for _, family := range sortedFamilies(tunnel) {
		expected = append(expected, strconv.Itoa(family))
		expectedAny = append(expectedAny, strconv.Itoa(family))
	}
	var before Transfer
	watched := false
	if a.failover.On() && !applying {
		before, watched = a.transferOf(ctx, keys[0])
	}
	egress, silent, err := a.checkedEgress(ctx, server, age, applying)
	if portOK && a.ports.mode != "" && (a.selectedPort() == 0 || a.endpointPort(ctx, keys[0]) != a.selectedPort()) {
		// A long egress check can outlive the admitted endpoint.
		f.Checks = f.Checks.Set("peer", peer.Set("state", "fail").Set("reason", "not-target"))
		f.Message = "The WireGuard endpoint changed during verification."
		return f
	}
	if err != nil {
		reason := "unanswered"
		if silent {
			reason = "tunnel-silent"
		}
		f.Silent = silent
		if watched {
			after, ok := a.transferOf(ctx, keys[0])
			f.Quiet = ok && unheard(after.Received-before.Received)
			if a.foNote != nil {
				a.foNote(fmt.Sprintf("failover egress check: now=%.0f received=+%d sent=+%d handshake_age=%v quiet=%v", a.clock(),
					after.Received-before.Received, after.Sent-before.Sent, ageOf(age), f.Quiet))
			}
		}
		f.Checks = f.Checks.Set("egress", validate.Members("state", "fail", "at", a.nowISO(), "server", orNull(server),
			"reason", reason, "tier", nil, "expected_families", expectedAny, "families", validate.Obj{}))
		f.Message = EgressFailedMessage
		return f
	}
	tier := a.egressTier(egress)
	families := validate.Obj{}
	for _, name := range expected {
		if state, ok := egress.family(name); ok {
			families = append(families, validate.Pair{Key: name, Value: state})
		}
	}
	if tier != "" {
		families = validate.Obj{}
		for _, name := range expected {
			families = append(families, validate.Pair{Key: name, Value: "pass"})
		}
	}
	passing := map[string]bool{}
	for _, pair := range families {
		if pair.Value == "pass" {
			passing[pair.Key] = true
		}
	}
	reason := egress.Reason
	if reason == "" {
		reason = "not-confirmed"
		if a.spec.EgressTier == providers.TierTunnel {
			reason = "tunnel-checks-failed"
		}
	}
	shown := validate.Obj{}
	for _, name := range expected {
		value := "unknown"
		for _, pair := range families {
			if pair.Key == name {
				value, _ = pair.Value.(string)
			}
		}
		shown = append(shown, validate.Pair{Key: name, Value: value})
	}
	result := "fail"
	if tier != "" {
		result = "pass"
	}
	check := validate.Members("state", result, "at", a.nowISO(), "server", orNull(server), "tier", orNull(tier),
		"expected_families", expectedAny, "families", shown)
	if tier == "" {
		check = check.Set("reason", reason)
	}
	f.Checks = f.Checks.Set("egress", check)
	shownIPs := validate.Obj{}
	for _, pair := range egress.EgressIPs {
		if passing[pair.Key] {
			shownIPs = append(shownIPs, pair)
		}
	}
	f.Fields = validate.Members("egress_ip", orNull(egress.EgressIP), "egress_city", ptrOrNull(egress.EgressCity),
		"egress_country", ptrOrNull(egress.EgressCountry), "egress_ips", shownIPs)
	var failure string
	switch {
	case !portOK:
		failure = "The WireGuard endpoint port does not match the selection."
	case !fresh:
		failure = "Tunnel handshake is missing or stale; check the account and connectivity."
	case tier == "":
		failure = egress.Message
		if failure == "" {
			if a.spec.EgressTier == providers.TierTunnel {
				failure = "Tunnel egress did not pass the tunnel checks."
			} else {
				failure = "Tunnel egress is not confirmed as " + a.spec.Label + "."
			}
		}
	case !a.catalog.Usable() || server == "":
		failure = "Current peer cannot be verified against a fresh relay catalogue."
	case target != "" && (server != target || elsewhere):
		if a.configuredServer != "" {
			failure = "The configured SERVER is not the current server; waiting for convergence."
		} else {
			failure = "The live server is not the selected one; waiting for convergence."
		}
	}
	if failure != "" {
		f.Status, f.Message = "failed", failure
	} else {
		f.Status, f.Message = "ok", "Healthy."
	}
	return f
}

// egressTier is "provider" when the provider confirmed egress; "tunnel" when
// the tunnel checks passed for a provider without its own check; else "".
func (a *Applier) egressTier(e EgressResult) string {
	if e.ExitConfirmed {
		return providers.TierProvider
	}
	if a.spec.EgressTier == providers.TierTunnel && e.EgressTier == providers.TierTunnel {
		return providers.TierTunnel
	}
	return ""
}

// emit publishes a finding, with the pipeline's own state taking precedence: a
// refused request, missing prerequisites or a failed mutation are what the
// exit reports until a check finds the target met.
func (a *Applier) emit(f *Finding, applying bool) (*Record, error) {
	status, message := f.Status, f.Message
	at := a.attempt
	held := (at.State == "pending" || at.State == "rejected") && (at.Target != "" || a.configuredServer != "")
	switch {
	case a.requestRejected():
		status, message = "failed", a.rejectionMessage()
	case held:
		status, message = "failed", at.Message
	case at.State == "failed" && status != "ok":
		status, message = "failed", at.Message
	case applying && status == "failed" && f.Safe:
		// A switch being verified: what isn't there yet is expected.
		status, message = "applying", a.hooks.WaitingMessage()
	}
	return a.publishRecord(status, message, f.Server, f.Checks, f.Fields)
}

// Inspect measures and publishes (tests and tools).
func (a *Applier) Inspect(ctx context.Context, applying bool) (*Record, error) {
	f := a.measure(ctx, applying)
	a.measurement = f
	return a.emit(f, applying)
}

func (a *Applier) withinRetryBudget() error {
	if a.retryDeadline != nil && a.clock() > *a.retryDeadline {
		return errors.New("egress retry ran out of time")
	}
	return nil
}

// checkedEgress is egressFor, asked once more after EgressRetrySec when it
// gets no usable answer. An answer that does not confirm the provider is never
// asked again: each check returns it as soon as it has one, before any further
// request. There is no second attempt while a switch is verified (its own loop
// asks again until its timeout), when the check fails whatever the answer (a
// missing or stale handshake, a rejected or pending selection, a peer not in a
// fresh catalogue), or when the first attempt took longer than
// EgressRetryWithinSec; the second starts no request after
// EgressRetryBudgetSec. The previous result stays published until this
// check's own result replaces it.
//
// silent is true, outside a switch's verification, when the check got no
// answer, the provider's registration can lapse, the tunnel's peer sent while
// the check ran but received nothing, and the server the registration names
// answers outside the tunnel: the server forgot the registration. A silent
// check is not asked again, since a second one would wait out the same
// silence. A tunnel silent while that server doesn't answer either (the
// host's own network down) is asked again like any unanswered check.
func (a *Applier) checkedEgress(ctx context.Context, server string, age *int, applying bool) (EgressResult, bool, error) {
	started := a.clock()
	key, before, watched := a.peerTransfer(ctx)
	result, err := a.hooks.EgressFor(ctx, a, server, age)
	if err == nil {
		return result, false, nil
	}
	if ctx.Err() != nil {
		return EgressResult{}, false, ctx.Err()
	}
	if watched && !applying && a.switchDeadline == nil {
		after, ok := a.transferOf(ctx, key)
		if ok && after.Sent > before.Sent && after.Received == before.Received && a.hooks.RegistrationAnswers(ctx, a) {
			a.log("applier: egress check got no answer, and the tunnel received nothing while it ran")
			return EgressResult{}, true, err
		}
	}
	fresh := age != nil && 0 <= *age && *age < HandshakeFreshSec
	doomed := !fresh || a.attempt.State == "pending" || a.attempt.State == "rejected" || a.requestRejected() ||
		server == "" || !a.catalog.Usable()
	slow := a.clock()-started > EgressRetryWithinSec
	if applying || a.switchDeadline != nil || doomed || slow {
		return EgressResult{}, false, err
	}
	a.log("applier: egress check got no answer; asking once more")
	a.sleep(ctx, EgressRetrySec)
	deadline := a.clock() + EgressRetryBudgetSec
	a.retryDeadline = &deadline
	defer func() { a.retryDeadline = nil }()
	result, err = a.hooks.EgressFor(ctx, a, server, age)
	if err != nil {
		a.log("applier: egress check got no answer twice")
		return EgressResult{}, false, err
	}
	return result, false, nil
}

// peerTransfer is the one peer's byte counters, watched only where the
// provider's registration can lapse.
func (a *Applier) peerTransfer(ctx context.Context) (string, Transfer, bool) {
	if !a.spec.RegistrationLapses {
		return "", Transfer{}, false
	}
	keys, err := a.peers(ctx)
	if err != nil || len(keys) != 1 {
		return "", Transfer{}, false
	}
	transfer, ok := a.transferOf(ctx, keys[0])
	return keys[0], transfer, ok
}

// unheard reports whether received bytes, a peer's receive counter's rise
// over an egress check, are nothing or whole handshake initiations only. A
// server that hears the exit answers: data, a handshake response, or a
// keepalive after the exit's traffic. One that doesn't keeps asking for a
// handshake every few seconds, because the exit's responses never reach
// it; the handshake doesn't go stale for minutes. Data alone matches by
// chance about once in 148 checks, and failover takes three in a row.
func unheard(received int64) bool {
	return received >= 0 && received%HandshakeInitiationBytes == 0
}

func (a *Applier) transferOf(ctx context.Context, key string) (Transfer, bool) {
	transfers, err := a.sys.Transfers(ctx)
	if err != nil {
		return Transfer{}, false
	}
	transfer, ok := transfers[key]
	return transfer, ok
}

// DefaultEgressFor is the egress fields for the current server. A provider
// with its own typed check confirms through its Egress; one without gets the
// tunnel checks.
func (a *Applier) DefaultEgressFor(ctx context.Context, server string, age *int) (EgressResult, error) {
	if a.spec.EgressTier == providers.TierTunnel {
		return a.TunnelEgress(ctx, server, age)
	}
	return a.hooks.Egress(ctx, a)
}

// -- check, resume and the target -----------------------------------------------------------

// check is the periodic check: it re-checks the selection, never switches.
func (a *Applier) check(ctx context.Context) (*Record, error) {
	f := a.measure(ctx, false)
	a.measurement = f
	at, target := a.attempt, a.target
	if f.Silent && a.lapseRepairDue(f.Server, a.clock()) {
		// The server answers outside the tunnel but not through it: it
		// forgot the registration. Registered again now, not after the
		// handshake goes stale.
		return a.runPipeline(ctx, target, "retry", false, true)
	}
	if target != nil && at.State != "pending" && at.State != "rejected" && at.State != "attempting" {
		onTarget := f.Server == target.Server && a.onActive(target)
		switch {
		case f.Status == "ok" && onTarget:
			if at.State != "idle" || at.Outcome != "verified" {
				at.Settle()
				if err := a.saveAttempt(); err != nil {
					return nil, err
				}
			}
			if err := a.verified(target.Server); err != nil {
				return nil, err
			}
		case onTarget && at.State == "idle":
			// Applied, not verified: re-checked, never switched again (D7).
			a.markUnverified()
			at.MutationCertainty = ""
			if err := a.saveAttempt(); err != nil {
				return nil, err
			}
		case at.State == "unverified":
			a.scheduleRecheck()
			if err := a.saveAttempt(); err != nil {
				return nil, err
			}
		}
	}
	if at.Generation == "" {
		if generation := a.sys.OwnerGeneration(ctx); generation != "" {
			// Known from the start, so the exit container's next start is seen
			// as one even before this applier changes anything.
			at.Generation = generation
			if err := a.saveAttempt(); err != nil {
				return nil, err
			}
		}
	}
	a.nextHealth = a.clock() + RefreshSec
	return a.emit(f, false)
}

func (a *Applier) markUnverified() {
	at := a.attempt
	at.State, at.Outcome, at.Message = "unverified", "applied-unverified", ""
	a.scheduleRecheck()
}

func (a *Applier) scheduleRecheck() {
	due := a.clock() + RefreshSec
	a.attempt.NextAction, a.attempt.NextActionAt = "recheck", &due
}

// resolve is the effective target: SERVER, else the panel's accepted request,
// else (gluetun) the server to restore, else nil; with failover, the backup
// standing in for it. With peek, nothing is remembered (the Gatus push).
func (a *Applier) resolve(ctx context.Context, peek bool) *Selection {
	primary := a.resolvePrimary(peek)
	if primary == nil && a.ports.seed != "" {
		// Keep an existing restore through verification and failover. A missing
		// or refused request must never displace a live peer with the config peer.
		if a.primary != nil && a.primary.Source == "restore" {
			primary = a.primary
		} else if !peek {
			if keys, err := a.peers(ctx); err == nil && len(keys) == 0 {
				if name := a.DefaultServerFor([]string{a.ports.seed}); name != "" {
					primary = &Selection{Server: name, Source: "restore"}
				}
			}
		}
	}
	if !peek {
		a.notePrimary(primary)
	}
	return a.withFailover(primary)
}

// resolvePrimary is the target the operator's choice makes, the retired
// server's replacement included.
func (a *Applier) resolvePrimary(peek bool) *Selection {
	if a.configuredServer != "" {
		if !peek {
			a.request, a.invalidDesired = a.configuredRequest(), false
		}
		return a.configuredSelection()
	}
	raw := a.readJSON(a.desiredPath, 4096)
	request, ok := a.desiredRequest(raw)
	invalid := !ok && (raw != nil || a.exists(a.desiredPath))
	if !peek {
		if ok {
			a.request = &request
		} else {
			a.request = nil
		}
		a.invalidDesired = invalid
	}
	if ok {
		if replacement := a.replacementOf(request.Provider, request.Server); replacement != "" {
			return &Selection{Server: replacement, Source: "panel", Request: &request, Replaces: request.Server,
				Provider: request.Provider}
		}
	}
	if ok && !a.refused(request) {
		return &Selection{Server: request.Server, Source: "panel", Request: &request, Provider: request.Provider}
	}
	restore := a.hooks.RestoreTarget(a)
	if restore != nil {
		// Nothing asks for the retired server by name here, so its
		// neighbour is simply the server to restore.
		if replacement := a.replacementFor(restore.Server); replacement != "" {
			return &Selection{Server: replacement, Source: restore.Source}
		}
	}
	return restore
}

func (a *Applier) configuredSelection() *Selection {
	if a.multiProvider() {
		request := a.configuredRequest()
		if request == nil {
			return &Selection{Server: truncateChars(a.configuredServer, ServerReportChars), Source: "configured"}
		}
		if replacement := a.replacementOf(request.Provider, request.Server); replacement != "" {
			return &Selection{Server: replacement, Source: "configured", Replaces: request.Server, Provider: request.Provider}
		}
		return &Selection{Server: request.Server, Source: "configured", Provider: request.Provider}
	}
	if replacement := a.replacementFor(a.configuredServer); replacement != "" {
		return &Selection{Server: replacement, Source: "configured", Replaces: a.configuredServer}
	}
	// An invalid SERVER can't match any server: kept bounded, as reported.
	return &Selection{Server: truncateChars(a.configuredServer, ServerReportChars), Source: "configured"}
}

// refused is true while request stands rejected: the same request, and nothing
// changed that could let it pass.
func (a *Applier) refused(request state.Request) bool {
	rejected := a.attempt.Rejected
	return rejected != nil && rejected.Key == a.requestKey(request) &&
		rejected.Release == a.releaseSignature(request.Provider, rejected.Why)
}

// releaseSignature is what a rejection waits for: the catalogue for an
// unlisted server, the credentials for a refused login. Others are never
// released. On a multi-provider exit it is the target provider's, and
// begins with that provider: a refused PIA login waits for PIA's files, not
// another provider's catalogue. provider is ignored on a single-provider
// exit.
func (a *Applier) releaseSignature(provider, why string) string {
	hooks, catalog, prefix := a.hooks, a.catalog, ""
	if a.multiProvider() {
		if provider == "" {
			provider = a.set.active
		}
		hooks, catalog, prefix = a.set.Hooks(provider), a.set.Catalog(provider), provider+":"
	}
	if signature, ok := hooks.ReleaseSignature(a, why); ok {
		return prefix + signature
	}
	if why == "catalogue" {
		return prefix + a.catalogSignature(catalog)
	}
	return prefix + why
}

// providerOfRequest is a request's provider, the active one's for a request
// that names none.
func (a *Applier) providerOfRequest(r *state.Request) string {
	if r != nil && r.Provider != "" {
		return r.Provider
	}
	return a.set.active
}

// -- admission -------------------------------------------------------------------------------

// Tick is one pass of the control loop (every PollSec seconds): it maintains
// the catalogue, resolves the target, resumes an interrupted attempt, admits a
// change or runs the periodic check. It returns the record it published, nil
// when it published none. An error is a failure of the applier's own file I/O
// or a canceled context; every other failure is a step that failed and is
// reported in the record.
func (a *Applier) Tick(ctx context.Context) (*Record, error) {
	a.ensureIngressGuard(ctx)
	a.hooks.BeforeTick(ctx, a)
	result, err := a.tick(ctx)
	// ioFailure is the cause of this pass's end only: a pass that ends on
	// anything else (a canceled context) or completes leaves none behind.
	a.ioFailure = ""
	if err != nil {
		var io *ioError
		if errors.As(err, &io) {
			a.ioFailure = err.Error()
		}
		return nil, err
	}
	a.hooks.AfterTick(ctx, a, result)
	return result, nil
}

// ensureIngressGuard keeps the forward-path guard in place on a native
// overlay exit, whatever the provider: table inet molebridge_guard drops
// anything forwarded from the tunnel interface that is not leaving over the
// overlay, so a VPN server cannot send through the exit to the host's network
// or out of its host interface. Every pass reads it back and replaces it,
// atomically, only when it is missing or differs, so a table that was deleted
// or changed is back within one pass while an intact one is not rewritten
// (EnsureIngressGuard); nothing removes it. While the pass's check has
// failed, the gate holds every change (the first tunnel's peer included) and
// PIA forwards no new port; a failure is logged as stepFailed logs. A native
// sidecar has its own firewall, installed before the applier starts; the
// gluetun backend leaves the namespace's forwarding to gluetun's firewall.
func (a *Applier) ensureIngressGuard(ctx context.Context) {
	if !a.needsIngressGuard() {
		return
	}
	why, err := a.sys.EnsureIngressGuard(ctx)
	if err != nil {
		a.guardInstalled = false
		a.stepFailed(ctx, "ingress-guard", "applier: installing the ingress guard failed", err)
		return
	}
	if why != "" && a.guardInstalled {
		// It was in place at the last pass: something removed or changed it.
		a.log("applier: the ingress guard was not as installed (" + why + "); it is installed again")
	}
	a.guardInstalled = true
	a.stepSucceeded("ingress-guard", "applier: the ingress guard is installed")
}

// needsIngressGuard: a native overlay exit, whose applier installs the
// ingress guard.
func (a *Applier) needsIngressGuard() bool {
	return a.kind() == "overlay" && a.backend() == providers.BackendNative
}

// ingressGuarded: forwarded tunnel ingress is held to the overlay, by the
// ingress guard or, in a native sidecar, by the sidecar firewall.
func (a *Applier) ingressGuarded() bool { return a.guardInstalled || a.nativeSidecar() }

func (a *Applier) tick(ctx context.Context) (*Record, error) {
	if err := a.hooks.MaintainCatalog(ctx, a); err != nil {
		return nil, err
	}
	// The target is resolved after the catalogues' upkeep, as it always
	// was; an inactive catalogue the last pass's target needed is kept.
	keep := ""
	if a.target != nil {
		keep = a.target.Provider
	}
	if err := a.maintainInactive(ctx, keep); err != nil {
		return nil, err
	}
	a.passMutated, a.passRepaired = false, false
	a.noteRebuild()
	a.target = a.resolve(ctx, false)
	a.ports.selectTarget(a.target)
	// Inactive catalogues read for this pass leave memory at its end, all
	// but the target provider's, which its gate reads on every pass.
	defer func() {
		keep := ""
		if a.target != nil && !a.onActive(a.target) {
			keep = a.target.Provider
		}
		a.set.release(keep)
	}()
	var result *Record
	var err error
	// An attempt saved as attempting is inspected first: at start, the one a
	// stopped process left; later, the one a pass that ended on the applier's
	// own I/O failure left (a missing credential file, a full state disk).
	// Tick runs on one goroutine, so at the top of a pass the state is always
	// such a leftover, never a switch in progress.
	if !a.started || a.attempt.State == "attempting" {
		a.started = true
		if result, err = a.resume(ctx); err != nil {
			return nil, err
		}
	}
	if result == nil {
		if result, err = a.admit(ctx, a.target); err != nil {
			return nil, err
		}
	}
	if result == nil {
		a.watchStall(ctx)
		a.watchRebuild(ctx)
	} else {
		// This pass published a record measured after the tunnel came back
		// (a re-apply, a switch, the inspection at start): no extra check.
		a.rebuild.since = nil
	}
	if result == nil && a.clock() >= a.nextHealth {
		if result, err = a.check(ctx); err != nil {
			return nil, err
		}
	}
	held := false
	if result != nil && a.ports.mode == "auto" {
		result, held, err = a.tryPort(ctx, result)
		if err != nil {
			return nil, err
		}
	}
	if !held {
		a.observeFailover(ctx, result != nil)
	}
	if result != nil {
		if result, err = a.settleEpisode(result); err != nil {
			return nil, err
		}
		a.pushGatus(ctx, result)
	}
	return result, nil
}

// DefaultMaintainCatalog refreshes the catalogue when it is due: on its
// schedule, and while it is not usable no later than
// CatalogRetryUnusableMaxSec after the last refresh, whatever the schedule.
// Freshness is judged on the wall clock and the schedule kept on the boot
// clock, so after a successful refresh the wall clock stepping (a host
// without a real-time clock that synchronizes late) can make the catalogue
// stale or from the future long before the schedule's next refresh.
func (a *Applier) DefaultMaintainCatalog(ctx context.Context) error {
	now := a.clock()
	due := a.nextCatalog
	if !a.catalog.Usable() {
		due = math.Min(due, a.catalogTried+CatalogRetryUnusableMaxSec)
	}
	if now < due {
		return nil
	}
	s := catalogSchedule{next: a.nextCatalog, retry: a.catalogRetry, tried: a.catalogTried, failure: a.catalogFailure}
	err := a.refreshCatalog(ctx, a.catalog, func() ([]byte, error) { return a.hooks.FetchCatalog(ctx, a) }, &s, "")
	a.nextCatalog, a.catalogRetry, a.catalogTried, a.catalogFailure = s.next, s.retry, s.tried, s.failure
	return err
}

// refreshCatalog refreshes one catalogue now and schedules its next refresh
// in s. label names the provider in the log lines of an inactive provider's
// catalogue on a multi-provider exit, "" for the active one's.
func (a *Applier) refreshCatalog(ctx context.Context, catalog Catalog, fetch func() ([]byte, error), s *catalogSchedule, label string) error {
	named := ""
	if label != "" {
		named = " (" + label + ")"
	}
	s.tried = a.clock()
	refreshed, err := catalog.Refresh(ctx, fetch)
	// A provider's server list is megabytes of JSON parsed into a much smaller
	// catalogue; hand the parse's garbage back to the kernel now rather than
	// keep it as idle heap until the next refresh.
	debug.FreeOSMemory()
	if err != nil {
		// The refresh failed and so did writing its error record (an
		// unwritable state volume): the pass ends on the I/O failure, but the
		// next download still waits its backoff, or every pass would fetch
		// the list again.
		s.retry = math.Min(math.Max(2*s.retry, CatalogRetrySec), CatalogRetryMaxSec)
		s.next = a.clock() + a.catalogRetryWait(catalog, s.retry)
		return wrapIO(err)
	}
	if refreshed {
		if s.failure != "" {
			a.log("applier: relay catalogue" + named + " refreshed again")
		}
		s.retry, s.failure = 0, ""
		s.next = a.clock() + providers.RefreshIntervalS
		return nil
	}
	cause := "unknown error"
	if failure := catalog.RefreshFailure(); failure != nil {
		cause = failure.Error()
	}
	if cause != s.failure {
		a.log("applier: relay catalogue" + named + " refresh failed: " + cause)
		s.failure = cause
	}
	s.retry = math.Min(math.Max(2*s.retry, CatalogRetrySec), CatalogRetryMaxSec)
	s.next = a.clock() + a.catalogRetryWait(catalog, s.retry)
	return nil
}

// catalogRetryWait is the wait before the next refresh after a failure: the
// backoff, but while the catalogue is fresh no later than when it stops
// being fresh, so a list that can be downloaded again is not missed for up to
// an hour at that moment. With no usable catalogue (none yet, or a stale one)
// nothing can be switched, so the wait is at most CatalogRetryUnusableMaxSec.
func (a *Applier) catalogRetryWait(catalog Catalog, wait float64) float64 {
	if !catalog.Usable() {
		return math.Min(wait, CatalogRetryUnusableMaxSec)
	}
	age, ok := validate.AgeSeconds(catalog.Snapshot()["fetched_at"], a.wall())
	if left := providers.CatalogMaxAge - age; ok && left < wait {
		wait = math.Max(left, CatalogRetrySec)
	}
	return wait
}

// resume: an attempt interrupted mid-mutation (by a stop, or by the
// applier's own I/O failure) is inspected first, never replayed: its live
// server either is the target (verify) or not (a failed, uncertain attempt,
// re-applied on its backoff, which inspects again first).
func (a *Applier) resume(ctx context.Context) (*Record, error) {
	at := a.attempt
	if at.State != "attempting" {
		return nil, nil
	}
	interrupted := "The last switch was interrupted; retrying automatically."
	if a.ioFailure != "" {
		interrupted = "The last switch stopped on a file error (" +
			truncateChars(strings.ToValidUTF8(a.ioFailure, "\uFFFD"), IOFailureReportChars) +
			"); retrying automatically."
		a.ioFailure = ""
	}
	a.log("applier: an interrupted switch is inspected before anything else")
	f := a.measure(ctx, false)
	a.measurement = f
	if at.Target != "" && f.Server == at.Target && a.attemptOnActive(at) {
		if f.Status == "ok" {
			at.Settle()
			if err := a.verified(at.Target); err != nil {
				return nil, err
			}
		} else {
			a.markUnverified()
		}
	} else {
		at.State, at.Outcome = "failed", "mutation-failed"
		at.MutationCertainty = "uncertain"
		at.Message = interrupted
		at.Schedule("reapply", a.clock())
	}
	if err := a.saveAttempt(); err != nil {
		return nil, err
	}
	a.nextHealth = a.clock() + RefreshSec
	return a.emit(f, false)
}

func isRestState(state string) bool { return state == "idle" || state == "unverified" }

// admit applies the triggers, in precedence order (docs/architecture.md):
// 1-2. a new effective target (a new request id is "Retry now");
// 3. no live peer: on the native backend at once from idle or unverified, and
// once per new owner generation whatever the state, both after the shorter
// no-peer guard; on gluetun as 7;
// 4. a due re-apply on the backoff;
// 5. a lapsed registration (D15);
// 6-7. a live peer that isn't the target, only from idle or unverified; after
// UnidentifiedSec when the catalogue can't name it.
// Nothing re-applies within ReapplyGuardSec of the last mutation, but for 3
// with the native backend: within NoPeerGuardSec.
func (a *Applier) admit(ctx context.Context, target *Selection) (*Record, error) {
	at := a.attempt
	now := a.clock()
	key := ""
	if target != nil {
		key = target.Key()
	}
	if key != at.TargetKey {
		if a.failoverWaits(target) {
			return nil, nil
		}
		a.foRestore = false
		return a.start(ctx, target)
	}
	if target == nil || at.State == "attempting" {
		return nil, nil
	}
	source := func() string {
		if at.Source != "" {
			return at.Source
		}
		return target.Source
	}
	switch at.State {
	case "pending":
		if a.gate(ctx, target) != nil {
			return nil, nil
		}
		return a.runPipeline(ctx, target, source(), !a.askedNow(target), false)
	case "rejected":
		if at.Extra.Release != a.releaseSignature(at.Provider, at.Extra.Why) {
			return a.runPipeline(ctx, target, source(), true, false)
		}
		return nil, nil
	}
	if !a.onActive(target) && isRestState(at.State) && at.GuardPassed(now) {
		// The tunnel in place is another provider's than the target's: no
		// live peer for the target, which is applied again.
		return a.runPipeline(ctx, target, "reconverge", true, false)
	}
	keys, err := a.peers(ctx)
	if err != nil {
		return nil, nil
	}
	guard := at.GuardPassed(now)
	if len(keys) == 0 {
		// The native tunnel comes back from its config without the peer (the
		// exit's routing loop recreates a lost interface, NordVPN's and PIA's
		// configs have none): applied again at once from idle or unverified,
		// and once per new owner generation even while a failure backs off.
		// gluetun leaves its interface without a peer for a moment while it
		// reconnects by itself, so there no peer is waited out like an
		// unidentified one. With the native backend the shorter no-peer guard
		// applies (attempt.NoPeerGuardSec): the exit's own changes never
		// leave a native tunnel at rest with no peer, and waiting out the
		// full guard only held traffic back (a PIA tunnel lost right after
		// a change came back after 90 seconds).
		generation := a.currentGeneration(ctx)
		freshOwner := generation != "" && at.Generation != "" && at.Generation != generation
		noPeerGuard := guard
		if a.backend() == providers.BackendNative {
			noPeerGuard = at.NoPeerGuardPassed(now)
		}
		if noPeerGuard && (freshOwner || (a.backend() == "native" && isRestState(at.State))) {
			if freshOwner {
				a.log("applier: the exit container started again; applying the selection")
			}
			return a.runPipeline(ctx, target, "reconverge", true, false)
		}
	}
	if at.NextAction == "reapply" && at.NextActionAt != nil && now >= *at.NextActionAt {
		return a.runPipeline(ctx, target, "retry", true, false)
	}
	live := ""
	switch {
	case len(keys) > 0 && a.catalog.Usable():
		live, err = a.hooks.ServerFor(ctx, a, keys)
		if err != nil {
			return nil, nil
		}
		if a.lapseRepairDue(live, now) && a.registrationLapsed(now) {
			return a.runPipeline(ctx, target, "retry", false, true)
		}
	case len(keys) > 0:
		// A stale catalogue can't name anything: not drift.
		a.unidentifiedSince = nil
		return nil, nil
	}
	if live != "" {
		a.unidentifiedSince = nil
		if live == target.Server && a.ports.mode != "" && isRestState(at.State) && guard && len(keys) == 1 {
			if port := a.endpointPort(ctx, keys[0]); port != 0 && port != a.selectedPort() {
				return a.runPipeline(ctx, target, "reconverge", true, false)
			}
		}
		if live != target.Server && isRestState(at.State) && guard {
			return a.runPipeline(ctx, target, "reconverge", true, false)
		}
		return nil, nil
	}
	if a.unidentifiedSince == nil {
		a.unidentifiedSince = &now
	} else if now-*a.unidentifiedSince >= attempt.UnidentifiedSec && isRestState(at.State) && guard {
		a.unidentifiedSince = nil
		return a.runPipeline(ctx, target, "reconverge", true, false)
	}
	return nil, nil
}

// currentGeneration is the native exit's owner generation now, "" for none.
func (a *Applier) currentGeneration(ctx context.Context) string {
	return a.sys.OwnerGeneration(ctx)
}

// registrationLapsed: the last inspection, recent, found the target's
// handshake stale for HandshakeFreshSec, or never completed that long after the
// last mutation. An egress failure alone never counts (D15).
func (a *Applier) registrationLapsed(now float64) bool {
	f := a.measurement
	if f == nil || now-f.At > 2*RefreshSec || a.target == nil {
		return false
	}
	return f.Server == a.target.Server && a.onActive(a.target) && a.handshakeStale(f, &now)
}

// lapseRepairDue: a lapse of live's registration may be repaired now. The
// provider's registrations can lapse, live is the target, the attempt is at
// rest, and the backoff since the last mutation has passed (D15).
func (a *Applier) lapseRepairDue(live string, now float64) bool {
	at := a.attempt
	return a.spec.RegistrationLapses && a.target != nil && live != "" && live == a.target.Server && a.onActive(a.target) &&
		isRestState(at.State) && (at.LastMutationAt == nil || now >= *at.LastMutationAt+float64(attempt.Backoff(at.BackoffStep)))
}

// stallWatch is the peer's receive counter when it last changed, with the
// transmit counter and the boot clock then; checked is set once a stall has
// pulled the periodic check forward, until the counter changes again.
type stallWatch struct {
	key      string
	rx, txAt int64
	rxAt     float64
	checked  bool
}

// watchStall pulls the periodic check forward, once per stall, when the
// tunnel has sent at least StallBytes without receiving anything for
// StallSec: traffic that gets no answer, as when the server forgot the
// registration. Where registrations can't lapse, or away from rest, it does
// nothing. An idle tunnel sends only keepalives and handshake initiations,
// well under StallBytes in that time, so it never counts.
func (a *Applier) watchStall(ctx context.Context) {
	if !a.spec.RegistrationLapses || a.target == nil || !isRestState(a.attempt.State) {
		return
	}
	key, t, ok := a.peerTransfer(ctx)
	now := a.clock()
	w := &a.stall
	if !ok || key != w.key || t.Received != w.rx || t.Sent < w.txAt {
		*w = stallWatch{key: key, rx: t.Received, txAt: t.Sent, rxAt: now}
		return
	}
	if !w.checked && now-w.rxAt >= StallSec && t.Sent-w.txAt >= StallBytes {
		w.checked = true
		if a.nextHealth > now {
			a.log(fmt.Sprintf("applier: the tunnel sent %d bytes and received nothing for %d seconds; checking now",
				t.Sent-w.txAt, int(now-w.rxAt)))
			a.nextHealth = now
		}
	}
}

// rebuildWatch is the recovery loop's count of bring-ups last seen
// (TunnelRebuilds); since is the boot clock when a new one was seen, nil
// once it has been checked or the wait for its handshake ended; pulled is
// when a rebuild last pulled the periodic check forward.
type rebuildWatch struct {
	seen          uint64
	since, pulled *float64
}

// noteRebuild notes a tunnel the worker's recovery loop brought up since the
// last pass.
func (a *Applier) noteRebuild() {
	r, ok := a.sys.(TunnelRebuilds)
	if !ok {
		return
	}
	if n := r.TunnelRebuilds(); n != a.rebuild.seen {
		now := a.clock()
		a.rebuild.seen, a.rebuild.since = n, &now
	}
}

// watchRebuild pulls the periodic check forward, once per rebuild, when the
// recovery loop brought the tunnel up again and the new link has a
// handshake. Mullvad and NordVPN come back on the peer they had, so nothing
// else changes and nothing else would check them before the next periodic
// check, up to RefreshSec later. Without a handshake within
// RebuildCheckWithinSec, or within RebuildCheckSpacingSec of the last check
// a rebuild pulled forward, it leaves the schedule as it is. A rebuilt
// tunnel with no peer (PIA's) is re-applied and verified by admit instead.
func (a *Applier) watchRebuild(ctx context.Context) {
	w := &a.rebuild
	if w.since == nil {
		return
	}
	now := a.clock()
	if now-*w.since > RebuildCheckWithinSec {
		w.since = nil
		return
	}
	if w.pulled != nil && now < *w.pulled+RebuildCheckSpacingSec {
		return
	}
	keys, err := a.peers(ctx)
	if err != nil || len(keys) != 1 {
		return
	}
	// The peer is new with the link, so any handshake it has is the
	// rebuilt tunnel's.
	if age, err := a.handshakeAge(ctx, keys[0]); err != nil || age == nil || *age >= HandshakeFreshSec {
		return
	}
	w.since = nil
	if a.nextHealth > now {
		w.pulled = &now
		a.log("applier: the tunnel was brought up again; checking now")
		a.nextHealth = now
	}
}

// repairState is a repair in progress: why ("tunnel-silent" or
// "handshake-stale") and since when (wall clock, ISO).
type repairState struct{ reason, since string }

// Repairing is true while a lapsed registration is registered again: the
// provider starts the tunnel's session afresh then.
func (a *Applier) Repairing() bool { return a.repair != nil }

func (a *Applier) handshakeStale(f *Finding, now *float64) bool {
	if f.Peers != 1 {
		return false
	}
	if f.Age == nil {
		last := a.attempt.LastMutationAt
		moment := a.clock()
		if now != nil {
			moment = *now
		}
		return last == nil || moment-*last >= HandshakeFreshSec
	}
	return *f.Age >= HandshakeFreshSec
}

// start: a new effective target is a new attempt, its backoff from the start.
func (a *Applier) start(ctx context.Context, target *Selection) (*Record, error) {
	previous := a.attempt
	a.unidentifiedSince = nil
	if target == nil {
		a.attempt = attempt.New(a.wall(), attempt.NewParams{Source: "seed", BootID: a.bootID,
			Rejected: previous.Rejected, Generation: previous.Generation})
		if err := a.saveAttempt(); err != nil {
			return nil, err
		}
		a.nextHealth = 0
		return nil, nil
	}
	source := target.Source
	if source == "panel" && previous.Target == target.Server && previous.Provider == target.Provider &&
		(previous.State == "failed" || previous.State == "rejected" || previous.State == "unverified" ||
			previous.State == "pending") {
		source = "operator-retry"
	}
	fresh := a.askedNow(target)
	repick := fresh && a.repicksCurrent(previous, target, source)
	a.attempt = attempt.New(a.wall(), attempt.NewParams{Source: source, Target: target.Server, TargetKey: target.Key(),
		Provider: target.Provider, BootID: a.bootID, Rejected: previous.Rejected, Generation: previous.Generation})
	if repick {
		a.repick = true
		defer func() { a.repick = false }()
	}
	return a.runPipeline(ctx, target, source, !fresh || repick, false)
}

// repicksCurrent: a request made now for the server the exit is on and
// verified on, at rest, has nothing to change (#144). It is inspected first
// and mutated only when the inspection doesn't verify it, so gluetun isn't
// asked to reconnect, and clients' connections dropped, for nothing. Retry
// (operator-retry, after a failed, unverified, pending or refused attempt),
// a moved or failover target and a PIA region (chosen again to register
// anew, as the panel offers) are applied as before.
func (a *Applier) repicksCurrent(previous *attempt.Attempt, target *Selection, source string) bool {
	f := a.measurement
	return source == "panel" && previous.State == "idle" && target.Replaces == "" && target.Failover == nil &&
		f != nil && f.Status == "ok" && f.Server == target.Server && a.onActive(target) &&
		a.specOf(a.providerOf(target)).Layout != "regions"
}

// askedNow is true for a panel request made within FreshRequestSec: the
// operator asking now, applied even when the server is already live (but
// see repicksCurrent).
func (a *Applier) askedNow(target *Selection) bool {
	return target.Source == "panel" && target.Request != nil &&
		validate.Recent(target.Request.RequestedAt, FreshRequestSec, a.wall())
}

// Switch applies a panel request now, as a new target (tests and tools).
func (a *Applier) Switch(ctx context.Context, request map[string]any) (*Record, error) {
	// As a pass does: the gate holds the change unless the guard is in.
	a.ensureIngressGuard(ctx)
	a.target = a.resolveRequest(request)
	if a.target == nil {
		return a.Inspect(ctx, false)
	}
	target := a.target
	a.attempt = attempt.New(a.wall(), attempt.NewParams{Source: target.Source, Target: target.Server,
		TargetKey: target.Key(), Provider: target.Provider, BootID: a.bootID, Rejected: a.attempt.Rejected,
		Generation: a.attempt.Generation})
	return a.runPipeline(ctx, target, target.Source, false, false)
}

func (a *Applier) resolveRequest(raw map[string]any) *Selection {
	if a.configuredServer != "" {
		a.request, a.invalidDesired = a.configuredRequest(), false
		return a.configuredSelection()
	}
	var value any
	if raw != nil {
		value = raw
	}
	request, ok := a.desiredRequest(value)
	if ok {
		a.request = &request
	} else {
		a.request = nil
	}
	a.invalidDesired = !ok
	if !ok {
		return nil
	}
	if replacement := a.replacementOf(request.Provider, request.Server); replacement != "" {
		return &Selection{Server: replacement, Source: "panel", Request: &request, Replaces: request.Server,
			Provider: request.Provider}
	}
	return &Selection{Server: request.Server, Source: "panel", Request: &request, Provider: request.Provider}
}

type gateResult struct{ state, message, why string }

// gate is nil when the pipeline may mutate, else why not: pending
// (prerequisites missing) or rejected (invalid or unlisted).
func (a *Applier) gate(ctx context.Context, target *Selection) *gateResult {
	a.hooks.BeforeGate(ctx, a)
	if message := a.configurationError(); message != "" {
		why := "invalid"
		if strings.HasPrefix(message, "Unknown") {
			why = "catalogue"
		}
		return &gateResult{"rejected", message, why}
	}
	// The target provider's catalogue: on a multi-provider exit another
	// provider's is read from disk for the gate.
	catalog := a.catalogOf(target)
	if !catalog.Usable() {
		return &gateResult{"pending", "Waiting for a fresh trusted relay catalogue; request will retry automatically.", ""}
	}
	if !catalog.Relays().Has(target.Server) {
		return &gateResult{"rejected", Unlisted, "catalogue"}
	}
	if a.ports.mode != "" && a.selectedPort() == 0 {
		return &gateResult{"pending", "Waiting for a Mullvad port allowed by the relay list.", ""}
	}
	if message := a.credentialsGate(a.providerOf(target)); message != "" {
		return &gateResult{"pending", message, ""}
	}
	if a.needsIngressGuard() && !a.guardInstalled {
		// Fail closed: no peer is set, so no tunnel carries traffic, until
		// this pass has installed the ingress guard.
		return &gateResult{"pending", "Waiting for the ingress guard (nftables table inet molebridge_guard); " +
			"request will retry automatically. If this persists, check the exit's log.", ""}
	}
	if a.kind() == "overlay" {
		if protected, _ := a.routingStatus(ctx, a.spec.AddressBeforeSwitch); !protected {
			return &gateResult{"pending", "Waiting for tunnel and overlay routing; request will retry automatically. " +
				"If this persists, recreate the exit (docs/operations.md#recovery).", ""}
		}
		if !a.way.Ready(ctx) {
			return &gateResult{"pending", a.way.Waiting(), ""}
		}
	}
	if a.nativeSidecar() {
		protected, _ := a.routingStatus(ctx, a.spec.AddressBeforeSwitch)
		firewall, _, err := a.sys.SidecarFirewall(ctx)
		if !protected || !firewall || err != nil {
			return &gateResult{"pending", "Waiting for the tunnel's routing and firewall; request will retry automatically.", ""}
		}
	}
	if _, err := a.peers(ctx); err != nil {
		return &gateResult{"pending", "Waiting for the WireGuard interface; request will retry automatically.", ""}
	}
	return nil
}

// runPipeline: gates, then (after a fresh inspection when re-applying) the
// mutation and its verification. The same steps for every source.
func (a *Applier) runPipeline(ctx context.Context, target *Selection, source string, reinspect, repair bool) (*Record, error) {
	at := a.attempt
	at.Source = source
	if gate := a.gate(ctx, target); gate != nil {
		at.State, at.Outcome, at.Message = gate.state, gate.state, gate.message
		at.NextAction, at.NextActionAt = "", nil
		at.Extra = attempt.Extra{}
		if gate.state == "rejected" {
			at.Extra = attempt.Extra{Why: gate.why, Release: a.releaseSignature(target.Provider, gate.why)}
			if target.Source == "panel" {
				at.Rejected = &attempt.Rejected{Key: target.Key(), Reason: gate.message, Why: gate.why,
					Release: at.Extra.Release}
			}
		}
		if err := a.saveAttempt(); err != nil {
			return nil, err
		}
		a.nextHealth = a.clock() + RefreshSec
		return a.Inspect(ctx, false)
	}
	if at.Rejected != nil && at.Rejected.Key == target.Key() {
		// Admitted again (what refused it changed): no longer refused.
		at.Rejected = nil
	}
	at.Extra = attempt.Extra{}
	if reinspect || repair {
		// A silent check from this pass is the inspection: measuring again
		// would only wait out the same silence (the egress timeout).
		f := a.measurement
		if !(repair && f != nil && f.Silent && a.clock()-f.At <= SilentReuseSec) {
			f = a.measure(ctx, false)
			a.measurement = f
		}
		if f.Server == target.Server && a.onActive(target) && a.portMatches(f) {
			if f.Status == "ok" {
				at.Settle()
				if err := a.saveAttempt(); err != nil {
					return nil, err
				}
				if err := a.verified(target.Server); err != nil {
					return nil, err
				}
				a.nextHealth = a.clock() + RefreshSec
				return a.emit(f, false)
			}
			stale := repair && a.handshakeStale(f, nil)
			silent := repair && f.Silent
			switch {
			case !stale && !silent && !a.repick:
				a.markUnverified()
				if err := a.saveAttempt(); err != nil {
					return nil, err
				}
				a.nextHealth = a.clock() + RefreshSec
				return a.emit(f, false)
			case stale || silent:
				a.log("applier: the registration lapsed; registering the same server again")
				// Repairs pace themselves on the backoff too (D15).
				at.BackoffStep++
				reason := "handshake-stale"
				if !stale {
					reason = "tunnel-silent"
				}
				a.repair = &repairState{reason: reason, since: a.nowISO()}
				a.passRepaired = true
				defer func() { a.repair = nil }()
			}
		}
	}
	return a.mutate(ctx, target)
}

func (a *Applier) mutate(ctx context.Context, target *Selection) (*Record, error) {
	if !a.onActive(target) {
		return a.changeProvider(ctx, target)
	}
	at := a.attempt
	relay, _ := a.catalog.Relays().Get(target.Server)
	keys, err := a.peers(ctx)
	current := ""
	if err == nil {
		current, err = a.hooks.ServerFor(ctx, a, keys)
	}
	if err != nil {
		at.State, at.Outcome = "pending", "pending"
		at.Message = "Waiting for the WireGuard interface; request will retry automatically."
		if err := a.saveAttempt(); err != nil {
			return nil, err
		}
		return a.Inspect(ctx, false)
	}
	if err := a.hooks.BeforeMutation(ctx, a, target); err != nil {
		return nil, err
	}
	at.State, at.Outcome, at.Message = "attempting", "", ""
	at.Attempts++
	a.passMutated = true
	now := a.clock()
	at.LastMutationAt = &now
	at.MutationCertainty = "uncertain"
	at.NextAction, at.NextActionAt = "", nil
	if generation := a.currentGeneration(ctx); generation != "" {
		at.Generation = generation
	}
	// Recorded before any I/O: a lost response can hide success.
	if err := a.saveAttempt(); err != nil {
		return nil, err
	}
	message := "Applying the requested server."
	if a.repair != nil {
		message = a.spec.Label + " stopped answering this tunnel; registering again. Traffic stays held in the tunnel meanwhile."
	}
	if _, err := a.publishRecord("applying", message, current, nil, nil); err != nil {
		return nil, err
	}
	return a.afterMutation(ctx, target, a.hooks.ApplyRelay(ctx, a, relay, keys))
}

// afterMutation is the pipeline's step after a mutation's I/O: verify it, or
// record its failure.
func (a *Applier) afterMutation(ctx context.Context, target *Selection, err error) (*Record, error) {
	at := a.attempt
	switch {
	case err == nil:
		return a.verify(ctx, target)
	case errors.Is(err, ErrCredentialRejected):
		at.State, at.Outcome, at.MutationCertainty = "rejected", "rejected", "definite"
		at.Message = a.credentialsMessage(a.providerOf(target))
		at.Extra = attempt.Extra{Why: "credentials", Release: a.releaseSignature(target.Provider, "credentials")}
		if target.Source == "panel" {
			at.Rejected = &attempt.Rejected{Key: target.Key(), Reason: at.Message, Why: at.Extra.Why, Release: at.Extra.Release}
		}
		if err := a.saveAttempt(); err != nil {
			return nil, err
		}
		a.nextHealth = a.clock() + RefreshSec
		return a.Inspect(ctx, false)
	case caught(err):
		at.State, at.Outcome = "failed", "mutation-failed"
		at.MutationCertainty = "uncertain"
		if errors.Is(err, ErrMutationRefused) {
			at.MutationCertainty = "definite"
		}
		at.Message = a.hooks.MutationFailedMessage()
		// The record's message stays the provider's; the cause goes to the
		// log, bounded, so a failed change says what failed.
		a.log("applier: the change's mutation failed: " +
			truncateChars(strings.ToValidUTF8(err.Error(), "�"), IOFailureReportChars))
		at.ScheduleRetry(a.earlyRetry(), a.clock())
		if err := a.saveAttempt(); err != nil {
			return nil, err
		}
		// The target may be live all the same: the check says so.
		return a.check(ctx)
	}
	return nil, err
}

// earlyRetry: a failed mutation of this attempt gets the one early retry
// (attempt.RequestRetrySec). Only a requested change (a panel request or
// the operator's retry of one) on a multi-provider exit: a single-provider
// exit keeps its attempt record byte for byte (docs/design/multi-provider.md,
// rule 2), and automatic re-applies keep the backoff.
func (a *Applier) earlyRetry() bool {
	source := a.attempt.Source
	return a.multiProvider() && (source == "panel" || source == "operator-retry")
}

func (a *Applier) credentialsMessage(provider string) string {
	return a.specOf(provider).Label + " refused the login; correct the credentials, or retry."
}

// verify inspects until the target verifies or the provider's timeout. A lost
// protective guard aborts. At the timeout, a live target is applied but
// unverified (re-checked, D7); anything else is a failed attempt.
func (a *Applier) verify(ctx context.Context, target *Selection) (*Record, error) {
	at := a.attempt
	deadline := a.clock() + a.hooks.SwitchTimeout()
	a.switchDeadline = &deadline
	var f *Finding
	done, record, err := func() (bool, *Record, error) {
		defer func() { a.switchDeadline = nil }()
		for a.clock() < deadline {
			f = a.measure(ctx, true)
			a.measurement = f
			if f.Status == "ok" && f.Server == target.Server && a.onActive(target) {
				at.Settle()
				if err := a.saveAttempt(); err != nil {
					return true, nil, err
				}
				if err := a.hooks.OnApplied(a, target.Server); err != nil {
					return true, nil, err
				}
				if err := a.verified(target.Server); err != nil {
					return true, nil, err
				}
				a.nextHealth = a.clock() + RefreshSec
				record, err := a.emit(f, false)
				return true, record, err
			}
			if !f.Safe {
				at.State, at.Outcome = "failed", "mutation-failed"
				at.Message = "Routing changed during the switch; retrying after recovery."
				at.Schedule("reapply", a.clock())
				if err := a.saveAttempt(); err != nil {
					return true, nil, err
				}
				a.nextHealth = a.clock() + RefreshSec
				record, err := a.emit(f, false)
				return true, record, err
			}
			if _, err := a.emit(f, true); err != nil {
				return true, nil, err
			}
			if ctx.Err() != nil {
				return true, nil, ctx.Err()
			}
			a.sleep(ctx, 3)
		}
		return false, nil, nil
	}()
	if done {
		return record, err
	}
	// The loop's last inspection, seconds old, decides; measuring again would
	// only wait out the same answers.
	if f == nil {
		f = a.measure(ctx, false)
		a.measurement = f
	}
	if f.Server == target.Server && a.onActive(target) {
		if err := a.hooks.OnApplied(a, target.Server); err != nil {
			return nil, err
		}
		if f.Status == "ok" {
			at.Settle()
			if err := a.verified(target.Server); err != nil {
				return nil, err
			}
		} else {
			a.markUnverified()
		}
	} else {
		at.State, at.Outcome = "failed", "mutation-failed"
		at.Message = "Switch verification timed out; retrying automatically."
		at.Schedule("reapply", a.clock())
	}
	if err := a.saveAttempt(); err != nil {
		return nil, err
	}
	a.nextHealth = a.clock() + RefreshSec
	return a.emit(f, false)
}

// -- reporting -----------------------------------------------------------------------------------

// assess is this applier's verdict on a record, against its own target.
func (a *Applier) assess(result any) verdict.Verdict {
	return verdict.Assess(a.exitConfig(), result, a.resolve(context.Background(), true).target(), a.wall())
}

// pushGatus pushes the verdict, not the raw status. Never "applying": a
// switch in progress, or a request that arrived while one ran, isn't a sample.
func (a *Applier) pushGatus(ctx context.Context, result *Record) {
	base, token := a.gatus.URL, a.gatus.Token
	if base == "" || token == "" {
		return
	}
	endpoint := a.gatus.Endpoint
	if endpoint == "" {
		endpoint = "molebridge"
	}
	if !(strings.HasPrefix(base, "http://") || strings.HasPrefix(base, "https://")) || strings.ContainsAny(token, "\r\n") {
		return
	}
	decoded := a.judged(result).Decoded()
	v := a.assess(decoded)
	if v.State == "applying" {
		return
	}
	success := v.State == "ok"
	message := ""
	if !success {
		switch {
		case v.Message != nil && *v.Message != "":
			message = *v.Message
		default:
			if m, ok := decoded["message"].(string); ok && m != "" {
				message = m
			} else {
				message = v.Label
			}
		}
	}
	query := "success=" + strconv.FormatBool(success) + "&error=" + url.QueryEscape(message)
	response, err := a.sys.Fetch(ctx, netx.Request{
		URL:    strings.TrimRight(base, "/") + "/api/v1/endpoints/" + strings.ReplaceAll(url.QueryEscape(endpoint), "+", "%20") + "/external?" + query,
		Method: "POST", Header: map[string]string{"Authorization": "Bearer " + token},
		Timeout: 10 * time.Second, AllowHTTP: true, AnyStatus: true, MaxBytes: 4096})
	if err == nil && (response.Status < 200 || response.Status > 299) {
		// The status alone: the answer's body is never logged.
		err = fmt.Errorf("the Gatus server answered HTTP %d", response.Status)
	}
	if err != nil {
		// netx's errors carry no URL, header or body, so neither the token
		// nor the address is in the line.
		a.stepFailed(ctx, "gatus", "applier: monitoring push failed", err)
		return
	}
	a.stepSucceeded("gatus", "applier: monitoring push works again")
}

// warnPlainGatus logs once, at start, when the Gatus push would send its
// bearer token unencrypted to a host other than this one's loopback.
func (a *Applier) warnPlainGatus() {
	if a.gatus.Token == "" || !strings.HasPrefix(a.gatus.URL, "http://") {
		return
	}
	parsed, err := url.Parse(a.gatus.URL)
	if err != nil {
		return
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return
	}
	a.log("applier: warning: GATUS_URL is plain http:// to a host other than loopback; " +
		"the Gatus token crosses the network unencrypted (use https://)")
}

// Healthy is the container health check, operational only (D5): a fresh
// completed check, ok or failed, and an intact namespace for the kind. Whether
// the exit is verified is the verdict's and monitoring's question, never a
// reason to restart it. On the overlay a missing peer is the pipeline's to
// repair, not the health check's: killing the worker for it would only delay
// the repair. A failed provider verification never fails health.
func (a *Applier) Healthy(ctx context.Context) bool {
	result, ok := jsonfile.ReadObject(a.resultPath, ResultMaxBytes)
	if !ok {
		return false
	}
	status, _ := result["status"].(string)
	if status != "ok" && status != "failed" {
		return false
	}
	if !validate.Recent(result["checked_at"], state.StatusMaxAge, a.wall()) {
		return false
	}
	if a.kind() == "sidecar" && a.backend() == "gluetun" {
		if !a.live.Load().(liveHooks).ControlAnswers(ctx, a) {
			return false
		}
		keys, err := a.peers(ctx)
		return err == nil && len(keys) == 1
	}
	if _, err := a.peers(ctx); err != nil { // the tunnel interface exists
		return false
	}
	// The active provider's hooks as last stored: a change of provider
	// re-points a.hooks on the applier's goroutine.
	hooks := a.live.Load().(liveHooks).Provider
	protected, _ := hooks.RoutingStatus(ctx, a, true)
	if a.nativeSidecar() {
		firewall, _, err := a.sys.SidecarFirewall(ctx)
		return protected && firewall && err == nil
	}
	return protected && a.way.Ready(ctx)
}

// ageOf is a handshake age for a log line: nil for none.
func ageOf(age *int) any {
	if age == nil {
		return nil
	}
	return *age
}
