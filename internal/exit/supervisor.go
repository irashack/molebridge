package exit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/irashack/molebridge/internal/bootclock"
	"github.com/irashack/molebridge/internal/jsonfile"
	"github.com/irashack/molebridge/internal/netx"
	"github.com/irashack/molebridge/internal/proc"
	"github.com/irashack/molebridge/internal/validate"
)

// Stop reasons, as the stop sequence names them.
const (
	ReasonRequested = "requested"
	ReasonLapsed    = "lease lapsed"
	ReasonWorker    = "worker exited"
	ReasonProtocol  = "protocol"
)

// Config configures a Supervisor. Zero values take the production defaults.
type Config struct {
	Settings *Settings
	// Reaper is the process's reaper; the supervisor creates one when nil.
	Reaper *proc.Reaper
	Clock  bootclock.Clock
	Wall   func() time.Time
	// Stderr receives the supervisor's own lines and the NetBird output.
	Stderr io.Writer
	// Self is the executable the worker and the cleanup child are started
	// from (/proc/self/exe); WorkerArgs and CleanupArgs are their arguments.
	Self        string
	WorkerArgs  []string
	CleanupArgs []string
	// ExchangeArgs are the exchange child's arguments.
	ExchangeArgs []string
	// ExtraWorkerEnv is appended to the worker's environment (tests).
	ExtraWorkerEnv []string
	// NetBirdBin is the NetBird client ("netbird", found in PATH).
	NetBirdBin string
	// Signals delivers the TERM and INT that request a stop; Run subscribes to
	// them itself when nil.
	Signals <-chan os.Signal
	Timing  Timing
	// Write replaces the result.json writer (tests).
	Write func(path string, v any) error
	// Bounds replaces the loops and bounds the lease supervises (tests).
	Bounds map[string]time.Duration
	// nbHook is the NetBird way in's test hook; cleanupHook is called on the
	// cleanup child's creation goroutine ("create", before the fork, and "late",
	// with the process of a child that attached after the deadline).
	nbHook      func(stage string)
	cleanupHook func(stage string, p *proc.Process)
	// hardExit ends the process (os.Exit; tests replace it).
	hardExit func(code int)
}

type event interface{}

type (
	evWorkerMsg  struct{ m Msg }
	evViolation  struct{ err error }
	evWorkerGone struct{}
	evWayIn      struct{ e any }
)

// Supervisor is `molebridge exit`.
type Supervisor struct {
	c     Config
	s     *Settings
	reap  *proc.Reaper
	lease *Lease
	pub   *publisher
	// way is the exit's way in (wayin.go): NetBird for an overlay exit.
	way wayIn
	// exchange keeps the exchange child running when EXCHANGE_URL is set.
	exchange *exchangeRunner
	stderr   io.Writer // never blocks: see boundedLog
	log      *boundedLog
	// leaseOut writes the lease file off the deadline path.
	leaseOut *coalescer

	events chan event
	done   chan struct{}

	worker  *proc.Process
	toW     chan Msg
	toWFile *os.File
	gen     string

	// testFinal, when set (tests), replaces the stop sequence's last look at
	// what survived the reaping deadline.
	testFinal func() (worker, way bool)

	// exitBy is the absolute deadline of the stop sequence's exit.
	exitBy time.Time

	// wantWayIn: the worker said the routing contract holds (ready, not
	// unready since).
	wantWayIn   bool
	stopping    bool
	lastPublish time.Time
	warned      map[string]time.Time
}

// New creates a supervisor.
func New(c Config) *Supervisor {
	if c.Clock == nil {
		c.Clock = bootclock.System()
	}
	if c.Wall == nil {
		c.Wall = time.Now
	}
	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if c.Self == "" {
		c.Self = "/proc/self/exe"
	}
	if c.WorkerArgs == nil {
		c.WorkerArgs = []string{"exit", "--worker"}
	}
	if c.ExchangeArgs == nil {
		c.ExchangeArgs = []string{"exit", "--exchange"}
	}
	if c.NetBirdBin == "" {
		c.NetBirdBin = "netbird"
	}
	if c.Timing == (Timing{}) {
		c.Timing = DefaultTiming()
	}
	if c.hardExit == nil {
		c.hardExit = os.Exit
	}
	log := newBoundedLog(c.Stderr, 512)
	s := &Supervisor{c: c, s: c.Settings, way: noWayIn{}, stderr: log, log: log, leaseOut: newCoalescer(),
		events: make(chan event, 256), done: make(chan struct{}), warned: map[string]time.Time{}}
	bounds := c.Bounds
	if bounds == nil {
		bounds = LoopBounds(s.s)
	}
	s.lease = NewLease(c.Clock, s.s.Grace, bounds)
	s.pub = newPublisher(s.s, s.lease, c.Clock, c.Wall, s.logf)
	if c.Write != nil {
		s.pub.write = c.Write
	}
	return s
}

func (s *Supervisor) logf(format string, a ...any) {
	fmt.Fprintf(s.stderr, prefix+format+"\n", a...)
}

// warnOnce logs a repeating condition at most once a period.
func (s *Supervisor) warnEvery(key string, period time.Duration, format string, a ...any) {
	now := time.Now()
	if t, ok := s.warned[key]; ok && now.Sub(t) < period {
		return
	}
	s.warned[key] = now
	s.logf(format, a...)
}

// push delivers an event to the loop; it never blocks once the loop is over.
func (s *Supervisor) push(e event) {
	select {
	case s.events <- e:
	case <-s.done:
	}
}

// Run is the supervisor: it starts the worker, holds the lease, starts the way
// in (NetBird) when told and runs the stop sequence. It returns the process's
// exit status.
func (s *Supervisor) Run() int {
	code := s.run()
	// The log is a bounded queue behind a sink that may be stuck: give it a
	// moment to land, never past the exit deadline.
	wait := 300 * time.Millisecond
	if !s.exitBy.IsZero() {
		if rest := time.Until(s.exitBy); rest < wait {
			wait = rest
		}
	}
	if wait > 0 {
		s.log.Flush(wait)
	}
	return code
}

func (s *Supervisor) run() int {
	defer close(s.done)
	if s.c.Reaper == nil {
		_ = proc.BecomeSubreaper()
		r, err := proc.NewReaper()
		if err != nil {
			s.logf("%v", err)
			return 1
		}
		defer r.Close()
		s.c.Reaper = r
	}
	s.reap = s.c.Reaper
	sigs := s.c.Signals
	if sigs == nil {
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(ch)
		sigs = ch
	}
	if err := s.prepareRun(); err != nil {
		s.logf("%v", err)
		return 1
	}
	s.way = s.newWayIn()
	s.pub.Full(StartingRecord(s.s, s.c.Wall()))
	if err := s.startWorker(); err != nil {
		s.logf("cannot start the worker: %v", err)
		return s.stopSequence(ReasonWorker, false)
	}
	s.writeLeaseFile()
	s.startExchange()
	tick := time.NewTicker(s.c.Timing.Tick)
	defer tick.Stop()
	for {
		select {
		case sig := <-sigs:
			s.logf("received %v", sig)
			return s.stopSequence(ReasonRequested, true)
		case <-tick.C:
			if s.lease.Lapsed() {
				return s.stopSequence(ReasonLapsed, false)
			}
			if now := time.Now(); now.Sub(s.lastPublish) >= s.c.Timing.PublishEvery {
				s.lastPublish = now
				s.pub.LeaseOnly()
				s.writeLeaseFile()
			}
		case e := <-s.events:
			if reason, detail := s.handle(e); reason != "" {
				if detail != "" {
					s.logf("%s", detail)
				}
				return s.stopSequence(reason, false)
			}
		}
	}
}

// prepareRun creates the runtime directories on the tmpfs.
func (s *Supervisor) prepareRun() error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Join(s.s.RunDir, "molebridge"), 0o755}, {filepath.Join(s.s.RunDir, "tmp"), 0o700}} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("cannot create %s: %w", d.path, err)
		}
		_ = os.Chmod(d.path, d.mode)
	}
	return nil
}

// startWorker forks the worker with a pipe in each direction (descriptors 3,
// worker to supervisor, and 4, supervisor to worker).
func (s *Supervisor) startWorker() error {
	gen, err := s.lease.NewGeneration()
	if err != nil {
		return err
	}
	s.gen = gen
	rFrom, wFrom, err := os.Pipe()
	if err != nil {
		return err
	}
	rTo, wTo, err := os.Pipe()
	if err != nil {
		rFrom.Close()
		wFrom.Close()
		return err
	}
	env := append(WorkerEnv(s.s.Env), "MOLEBRIDGE_GENERATION="+gen, "TMPDIR="+filepath.Join(s.s.RunDir, "tmp"))
	env = append(env, s.c.ExtraWorkerEnv...)
	args := append([]string{"molebridge"}, s.c.WorkerArgs...)
	p, err := s.reap.Start(proc.Spec{Path: s.c.Self, Args: args, Env: env,
		Stderr: osStderr(s.c.Stderr), Stdout: osStderr(s.c.Stderr), ExtraFiles: []*os.File{wFrom, rTo}})
	wFrom.Close()
	rTo.Close()
	if err != nil {
		rFrom.Close()
		wTo.Close()
		return err
	}
	s.worker = p
	s.toW = make(chan Msg, 32)
	s.toWFile = wTo
	go s.readWorker(rFrom)
	go s.writeWorker(wTo, s.toW)
	go func() {
		<-p.Reaped()
		s.push(evWorkerGone{})
	}()
	return nil
}

// startExchange starts the exchange child's runner when EXCHANGE_URL is set.
// The child is outside the lease: it never stops the way in or the worker.
func (s *Supervisor) startExchange() {
	if s.s.Exchange == nil {
		return
	}
	for _, w := range exchangeWarnings(s.s.Exchange) {
		s.logf("%s", w)
	}
	env := ExchangeEnv(s.s)
	args := append([]string{"molebridge"}, s.c.ExchangeArgs...)
	// The child holds no capability, so the supervisor opens its
	// connections, with the control mark, to EXCHANGE_URL's host and port
	// only, and hands them over (exchange_broker_linux.go).
	address, mark := exchangeAddress(s.s.Exchange.URL), s.s.Routing.ControlMark
	dial := func(ctx context.Context) (net.Conn, error) {
		return netx.DialMarked(ctx, address, mark, brokerDialTimeout)
	}
	s.exchange = newExchangeRunner(func() (*proc.Process, error) {
		broker, err := newDialBroker(dial)
		if err != nil {
			return nil, err
		}
		defer broker.Close()
		return s.reap.Start(proc.Spec{Path: s.c.Self, Args: args, Env: env,
			Stderr: osStderr(s.c.Stderr), Stdout: osStderr(s.c.Stderr), ExtraFiles: []*os.File{broker}})
	}, s.logf)
	go s.exchange.Run()
}

// osStderr returns the *os.File behind w when it is one, else the null device.
func osStderr(w io.Writer) *os.File {
	if f, ok := w.(*os.File); ok {
		return f
	}
	return nil
}

func (s *Supervisor) readWorker(r *os.File) {
	defer r.Close()
	lr := NewLineReader(r)
	for {
		line, err := lr.Next()
		if err != nil {
			if errors.Is(err, ErrProtocol) {
				s.push(evViolation{err})
			}
			return
		}
		m, err := DecodeFromWorker(line)
		if err != nil {
			s.push(evViolation{err})
			return
		}
		s.push(evWorkerMsg{m})
	}
}

// writeWorker sends queued messages; the pipe to a stuck worker blocks only
// this goroutine, never the supervisor.
func (s *Supervisor) writeWorker(w *os.File, q <-chan Msg) {
	defer w.Close()
	for m := range q {
		b, err := m.Encode()
		if err != nil {
			continue
		}
		if _, err := w.Write(b); err != nil {
			return
		}
		if m.Type == TypeStop {
			return
		}
	}
}

// send queues a message for the worker, dropping it if the queue is full (the
// worker is not reading; the lease will say so).
func (s *Supervisor) send(m Msg) {
	select {
	case s.toW <- m:
	default:
	}
}

// handle processes one event; a non-empty reason starts the stop sequence.
func (s *Supervisor) handle(e event) (reason, detail string) {
	switch e := e.(type) {
	case evViolation:
		return ReasonProtocol, "worker protocol violation: " + e.err.Error()
	case evWorkerGone:
		ws, _ := s.worker.Status()
		return ReasonWorker, fmt.Sprintf("the worker exited (status %d)", proc.ExitCode(ws))
	case evWayIn:
		return s.handleWayIn(e.e)
	case evWorkerMsg:
		// Expiry is checked before any message is processed: a renewal or a
		// record that arrives after the deadline revives nothing.
		if s.lease.Lapsed() {
			return ReasonLapsed, "the lease expired before the worker's message was processed"
		}
		return s.handleMsg(e.m)
	}
	return "", ""
}

func (s *Supervisor) handleMsg(m Msg) (string, string) {
	switch m.Type {
	case TypeRenew:
		expiry, err := s.lease.Accept(m)
		if err != nil {
			s.warnEvery("renew", 10*time.Second, "%v", err)
			return "", ""
		}
		s.send(Msg{Type: TypeAck, Gen: m.Gen, Seq: m.Seq, ExpiryBootNs: int64(expiry)})
		s.maybeStartWayIn()
	case TypeReady:
		if m.Gen != s.gen {
			return "", ""
		}
		s.wantWayIn = true
		s.maybeStartWayIn()
	case TypeUnready:
		if m.Gen != s.gen {
			return "", ""
		}
		s.wantWayIn = false
		s.way.Unready(s.host(), m.Reason)
	case TypeStatus:
		if !s.lease.AcceptStatus(m.Gen, m.Seq) {
			return "", ""
		}
		if err := s.checkRecord(m.Record); err != nil {
			return ReasonProtocol, "worker protocol violation: " + err.Error()
		}
		s.pub.Full(m.Record)
	case TypeLog:
		if m.Gen == s.gen {
			s.logf("worker %s: %s", m.Level, sanitize(m.Text))
		}
	}
	return "", ""
}

// checkRecord requires a record to be the one this exit publishes; the
// readers judge the rest.
func (s *Supervisor) checkRecord(rec map[string]any) error {
	if n, ok := validate.IsInt(rec["schema"]); !ok || n != 2 {
		return violation("the record's schema is not 2")
	}
	if rec["kind"] != s.s.Kind() || rec["backend"] != s.s.BackendName() || !s.ownProvider(rec) {
		return violation("the record is for another kind, backend or provider")
	}
	if _, ok := rec["checks"].(map[string]any); !ok {
		return violation("the record has no checks")
	}
	if _, ok := rec["status"].(string); !ok {
		return violation("the record has no status")
	}
	return nil
}

// ownProvider is whether a record names this exit's provider: PROVIDER, or
// on a multi-provider exit one of PROVIDERS, with providers naming them all
// in order.
func (s *Supervisor) ownProvider(rec map[string]any) bool {
	if !s.s.MultiProvider() {
		return rec["provider"] == s.s.Provider
	}
	id, _ := rec["provider"].(string)
	list, _ := rec["providers"].([]any)
	if !contains(s.s.Providers, id) || len(list) != len(s.s.Providers) {
		return false
	}
	for i, v := range list {
		if v != s.s.Providers[i] {
			return false
		}
	}
	return true
}

// maybeStartWayIn starts the way in when the worker wants it and the lease is
// held, and never while stopping.
func (s *Supervisor) maybeStartWayIn() {
	if s.stopping || !s.wantWayIn || !s.lease.Held() {
		return
	}
	s.way.Launch(s.host())
}

// handleWayIn hands an event the way in pushed back to it.
func (s *Supervisor) handleWayIn(e any) (string, string) {
	return s.way.Handle(s.host(), e)
}

// writeLeaseFile queues the small file `molebridge status` reads. The write
// happens on a goroutine of its own.
func (s *Supervisor) writeLeaseFile() {
	expiry, ok := s.lease.Expiry()
	state := "starting"
	switch {
	case s.stopping || s.lease.Revoked():
		state = "revoked"
	case ok && s.lease.Held():
		state = "held"
	case ok:
		state = "lapsed"
	}
	obj := validate.Members("state", state, "generation", s.gen,
		"expiry_boot_ns", int64(expiry), "updated_boot_ns", int64(s.c.Clock()), "grace_s", int(s.s.Grace/time.Second))
	path := s.s.PathLease()
	s.leaseOut.Submit(func() { _ = jsonfile.Write(path, obj, jsonfile.Options{Public: true}) }, s.stopping)
}

// stopSequence is the plan's timeline, budget 15 seconds:
//
//	T+0   the worker is told to stop and every way-in (NetBird) group gets TERM
//	T+6   KILL to the worker and to any way-in process still alive
//	T+7   everything is reaped, or the step is named as incomplete
//	T+7..12 the cleanup child (not while the worker survives)
//	T+13  exit: 0 only for a requested stop with complete cleanup
//
// Every wait is bounded; a second TERM changes nothing.
func (s *Supervisor) stopSequence(reason string, requested bool) int {
	t0 := time.Now()
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	tm := s.c.Timing
	s.exitBy = at(tm.ExitBy)
	// Whatever blocks, the process ends: every wait below is bounded by the
	// absolute exit deadline, and this is the guarantee behind that, a quarter
	// second later, for a wait nobody thought of. It exits non-zero: the stop
	// did not finish by the book.
	hard := time.AfterFunc(tm.ExitBy+250*time.Millisecond, func() {
		s.log.Flush(20 * time.Millisecond)
		s.c.hardExit(1)
	})
	defer hard.Stop()
	s.stopping = true
	s.wantWayIn = false
	s.lease.Revoke()
	// The signals go first. Nothing before them touches a file, a pipe that
	// can fill, or a log: every write below is queued off this goroutine.
	s.way.Close()
	s.way.TermAll()
	if s.worker != nil {
		s.send(Msg{Type: TypeStop})
	}
	if s.exchange != nil {
		s.exchange.Close()
	}
	if requested {
		s.pub.Close()
	} else {
		s.pub.Failure(s.c.Wall())
	}
	s.writeLeaseFile()
	s.logf("stopping (%s)", reason)

	alive := func() (worker, way bool) {
		if s.worker != nil {
			select {
			case <-s.worker.Reaped():
				worker = s.worker.GroupAlive()
			default:
				worker = true
			}
		}
		way = s.way.Alive()
		return
	}
	wait := func(until time.Time) {
		for time.Now().Before(until) {
			if w, n := alive(); !w && !n {
				return
			}
			s.drain(10 * time.Millisecond)
		}
	}
	wait(at(tm.StopKill))
	if w, n := alive(); w || n {
		if w {
			_ = s.worker.KillGroup()
		}
		if n {
			s.way.KillAll()
		}
	}
	wait(at(tm.StopReaped))
	var left []string
	final := alive
	if s.testFinal != nil {
		final = s.testFinal
	}
	workerLeft, wayLeft := final()
	if workerLeft {
		left = append(left, "the worker")
	}
	if wayLeft {
		left = append(left, s.way.Left())
	}

	// The cleanup is an executor independent of the failed worker, and never
	// runs beside a mutator that survived: not beside the worker, and not
	// beside a process of the way in either (NetBird could recreate the overlay
	// link the cleanup is deleting). With either left, it is reported
	// incomplete.
	if !workerLeft && !wayLeft {
		if err := s.cleanup(at(tm.CleanupEnd), at(tm.ExitBy)); err != nil {
			left = append(left, err.Error())
		}
	} else {
		left = append(left, "the cleanup (not run while a process of this exit survives)")
	}
	// The failure record and the lease file were queued at T+0; give them the
	// rest of the budget to land, and no more.
	if rest := time.Until(at(tm.ExitBy)); rest > 0 {
		if rest > time.Second {
			rest = time.Second
		}
		landBy := time.Now().Add(rest)
		if !s.pub.Wait(rest) {
			s.logf("the status record could not be written in time (is the state volume stuck?)")
		}
		s.leaseOut.Wait(time.Until(landBy))
	}
	code := 1
	if len(left) > 0 {
		fmt.Fprintf(s.stderr, prefix+"cleanup incomplete: %s still there; the routing guards stay in place\n", join(left))
	} else if requested {
		code = 0
	}
	s.logf("stopped (%s, exit %d); the routing guards stay in place", reason, code)
	return code
}

func join(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

// drain waits up to d for an event and discards it: during the stop sequence
// only the processes' fate matters.
func (s *Supervisor) drain(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.events:
	case <-t.C:
	}
}

// cleanup runs `molebridge exit --cleanup` and waits for it until the absolute
// deadline, then kills its group. Creating the child is part of the work the
// deadline bounds: it happens on a goroutine of its own, so a fork or exec that
// stalls costs the stop sequence the time to the deadline and nothing more. A
// child that attaches after the deadline is killed on the spot (and reaped by
// the reaper), never adopted, never waited for. Waiting after the deadline is
// capped by hard, the exit deadline.
func (s *Supervisor) cleanup(deadline, hard time.Time) error {
	args := s.c.CleanupArgs
	if args == nil {
		args = []string{"exit", "--cleanup", "--backend", s.s.BackendName(), "--kind", s.s.Kind()}
	}
	type made struct {
		p   *proc.Process
		err error
	}
	var mu sync.Mutex
	abandoned := false
	result := make(chan made, 1)
	go func() {
		if h := s.c.cleanupHook; h != nil {
			h("create", nil)
		}
		p, err := s.reap.Start(proc.Spec{Path: s.c.Self, Args: append([]string{"molebridge"}, args...), Env: CleanupEnv(s.s.Env),
			Stderr: osStderr(s.c.Stderr), Stdout: osStderr(s.c.Stderr)})
		mu.Lock()
		late := abandoned
		mu.Unlock()
		if late && err == nil {
			_ = p.KillGroup()
			if h := s.c.cleanupHook; h != nil {
				h("late", p)
			}
			return
		}
		result <- made{p, err}
	}()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	var p *proc.Process
	select {
	case m := <-result:
		if m.err != nil {
			return errors.New("the cleanup (could not start)")
		}
		p = m.p
	case <-t.C:
		mu.Lock()
		abandoned = true
		mu.Unlock()
		// The goroutine may have delivered in the same instant.
		select {
		case m := <-result:
			if m.err == nil {
				_ = m.p.KillGroup()
			}
		default:
		}
		return errors.New("the cleanup (it could not be started in time)")
	}
	ws, ok := p.Wait(time.Until(deadline))
	if !ok {
		_ = p.KillGroup()
		grace := time.Until(hard)
		if grace > 500*time.Millisecond {
			grace = 500 * time.Millisecond
		}
		if grace > 0 {
			p.WaitGone(grace)
		}
		return errors.New("the cleanup (it ran past its time)")
	}
	if p.GroupAlive() {
		_ = p.KillGroup()
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("the cleanup (exit %d)", proc.ExitCode(ws))
	}
	return nil
}
