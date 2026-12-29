package exit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irashack/molebridge/internal/failover"
	"github.com/irashack/molebridge/internal/nbprofile"
)

const zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const mullvadConf = `# test
[Interface]
PrivateKey = ` + zeroKey + `
Address = 203.0.113.2/32
MTU = 1420
Table = off
PostUp = ip route replace default dev %i table 51821
PreDown = ip route del default dev %i table 51821

[Peer]
PublicKey = ` + zeroKey + `
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
`

type fixture struct {
	dir  string
	env  map[string]string
	opts LoadOptions
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "wg_confs")
	state := filepath.Join(dir, "state")
	nb := filepath.Join(dir, "netbird")
	for _, d := range []string{conf, filepath.Join(state, "applier"), nb} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conf, "mullvad.conf"), []byte(mullvadConf), 0o600); err != nil {
		t.Fatal(err)
	}
	return &fixture{dir: dir, env: map[string]string{
		"TUNNEL_BACKEND": "native", "EXIT_KIND": "overlay", "PROVIDER": "mullvad", "EXIT_IF": "mullvad",
		"OVERLAY_CIDR": "192.0.2.0/24", "OVERLAY_IF": "wt0", "NB_INTERFACE_NAME": "wt0",
		"NB_DISABLE_USERSPACE_ROUTING": "true", "NB_EXTRA_IFACE_BLACKLIST": "mullvad", "NB_STATE_DIR": nb, "STATE_DIR": state, "TUNNEL_CONF_DIR": conf,
		"MOLEBRIDGE_RUN_DIR": filepath.Join(dir, "run"),
	}, opts: LoadOptions{NBPaths: nbprofile.Paths{StateDir: nb}}}
}

func (f *fixture) load() (*Settings, error) { return LoadSettings(f.env, f.opts) }

func TestSettingsAcceptAGoodNativeEnvironment(t *testing.T) {
	f := newFixture(t)
	s, err := f.load()
	if err != nil {
		t.Fatal(err)
	}
	if !s.Native() || !s.Overlay() || s.Kind() != "overlay" || s.BackendName() != "native" {
		t.Errorf("%+v", s.Routing)
	}
	if s.Grace != 30*time.Second || s.Interval != 30*time.Second || s.Conf == nil || !s.NoIdentity {
		t.Errorf("grace %v interval %v conf %v noidentity %v", s.Grace, s.Interval, s.Conf, s.NoIdentity)
	}
	// "wireguard" is the alias of "native".
	f.env["TUNNEL_BACKEND"] = "wireguard"
	if _, err := f.load(); err != nil {
		t.Errorf("wireguard alias: %v", err)
	}
	delete(f.env, "TUNNEL_BACKEND")
	if _, err := f.load(); err != nil {
		t.Errorf("default backend: %v", err)
	}
}

func TestSettingsRefusals(t *testing.T) {
	tests := []struct {
		name string
		mod  func(f *fixture)
		want string
	}{
		{"unknown backend", func(f *fixture) { f.env["TUNNEL_BACKEND"] = "docker" }, "molebridge-exit: TUNNEL_BACKEND must be native or gluetun"},
		{"unknown kind", func(f *fixture) { f.env["EXIT_KIND"] = "edge" }, "molebridge-exit: EXIT_KIND must be overlay or sidecar"},
		{"native with a gluetun provider", func(f *fixture) { f.env["PROVIDER"] = "gluetun-mullvad" }, "molebridge-exit: PROVIDER must be mullvad, pia or nordvpn"},
		{"unknown provider", func(f *fixture) { f.env["PROVIDER"] = "acme" }, "molebridge-exit: PROVIDER must be mullvad, pia or nordvpn"},
		{"gluetun with a native provider", func(f *fixture) { f.env["TUNNEL_BACKEND"] = "gluetun" },
			"molebridge-exit: TUNNEL_BACKEND=gluetun needs a gluetun provider (PROVIDER=gluetun-<name>)"},
		{"no overlay range", func(f *fixture) { delete(f.env, "OVERLAY_CIDR") }, "molebridge-exit: OVERLAY_CIDR must be an IPv4 CIDR"},
		{"same interface twice", func(f *fixture) { f.env["EXIT_IF"] = "wt0" }, "molebridge-exit: overlay and exit interfaces must differ"},
		{"interval too small", func(f *fixture) { f.env["ROUTING_RECONCILE_INTERVAL"] = "1" }, "molebridge-exit: ROUTING_RECONCILE_INTERVAL must be 2..60 seconds"},
		{"interval too large", func(f *fixture) { f.env["ROUTING_RECONCILE_INTERVAL"] = "61" }, "molebridge-exit: ROUTING_RECONCILE_INTERVAL must be 2..60 seconds"},
		{"grace 4", func(f *fixture) { f.env["GUARD_GRACE"] = "4" }, "molebridge-exit: GUARD_GRACE must be 5..30 seconds"},
		{"grace 31", func(f *fixture) { f.env["GUARD_GRACE"] = "31" }, "molebridge-exit: GUARD_GRACE must be 5..30 seconds"},
		{"grace 05", func(f *fixture) { f.env["GUARD_GRACE"] = "05" }, "molebridge-exit: GUARD_GRACE must be 5..30 seconds"},
		{"grace text", func(f *fixture) { f.env["GUARD_GRACE"] = "soon" }, "molebridge-exit: GUARD_GRACE must be 5..30 seconds"},
		{"missing tunnel config", func(f *fixture) { os.Remove(filepath.Join(f.env["TUNNEL_CONF_DIR"], "mullvad.conf")) },
			"mullvad.conf is missing; regenerate it with prepare-config (docs/setup.md)"},
		{"overlay name differs", func(f *fixture) { f.env["NB_INTERFACE_NAME"] = "nb0" },
			"molebridge-exit: NB_INTERFACE_NAME (nb0) must equal OVERLAY_IF (wt0), the interface the routing contract guards"},
		{"netbird needs kernel routing", func(f *fixture) { f.env["NB_DISABLE_USERSPACE_ROUTING"] = "false" },
			`NetBird gate: refusing to start NetBird: NB_DISABLE_USERSPACE_ROUTING must be "true" (compose.yaml sets it)`},
		{"rosenpass", func(f *fixture) { f.env["NB_ENABLE_ROSENPASS"] = "true" },
			"NetBird gate: refusing to start NetBird: NB_ENABLE_ROSENPASS is set; Rosenpass cannot work on this exit"},
		{"profile without the tunnel excluded", func(f *fixture) {
			p := filepath.Join(f.env["NB_STATE_DIR"], "default.json")
			os.WriteFile(p, []byte(`{"WgIface":"wt0","IFaceBlackList":["docker0"]}`), 0o600)
		}, "does not exclude the tunnel interface mullvad"},
		{"state directory missing", func(f *fixture) { os.RemoveAll(filepath.Join(f.env["STATE_DIR"], "applier")) },
			"molebridge-exit: the state directory "},
		{"private state relative", func(f *fixture) { f.env["PRIVATE_STATE_DIR"] = "state/exit" },
			"molebridge-exit: PRIVATE_STATE_DIR must be an absolute path"},
		{"private state unclean", func(f *fixture) { f.env["PRIVATE_STATE_DIR"] = "/state/exit/" },
			"molebridge-exit: PRIVATE_STATE_DIR must be an absolute path"},
		{"private state in the panel's directory", func(f *fixture) { f.env["PRIVATE_STATE_DIR"] = filepath.Join(f.env["STATE_DIR"], "panel", "exit") },
			"molebridge-exit: PRIVATE_STATE_DIR must not be under "},
		{"private state in the published directory", func(f *fixture) { f.env["PRIVATE_STATE_DIR"] = filepath.Join(f.env["STATE_DIR"], "applier", "exit") },
			"molebridge-exit: PRIVATE_STATE_DIR must not be under "},
		{"MTU too small", func(f *fixture) { f.env["EXIT_MTU"] = "575" }, "molebridge-exit: EXIT_MTU must be a whole number from 576 to 1500"},
		{"MTU too large", func(f *fixture) { f.env["EXIT_MTU"] = "1501" }, "molebridge-exit: EXIT_MTU must be a whole number from 576 to 1500"},
		{"MTU text", func(f *fixture) { f.env["EXIT_MTU"] = "auto" }, "molebridge-exit: EXIT_MTU must be a whole number from 576 to 1500"},
		{"MTU below IPv6's minimum", func(f *fixture) {
			p := filepath.Join(f.env["TUNNEL_CONF_DIR"], "mullvad.conf")
			v6 := strings.NewReplacer("Address = 203.0.113.2/32", "Address = 203.0.113.2/32, 2001:db8::2/128",
				"PostUp = ip route replace default dev %i table 51821\n", "PostUp = ip route replace default dev %i table 51821; ip -6 route replace default dev %i table 51821\n",
				"PreDown = ip route del default dev %i table 51821\n", "PreDown = ip route del default dev %i table 51821; ip -6 route del default dev %i table 51821\n",
				"AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0").Replace(mullvadConf)
			os.WriteFile(p, []byte(v6), 0o600)
			f.env["EXIT_MTU"] = "1160"
		}, "molebridge-exit: EXIT_MTU must be a whole number from 1280 to 1500 for a tunnel that carries IPv6"},
		{"private state missing", func(f *fixture) { f.env["PRIVATE_STATE_DIR"] = filepath.Join(f.env["STATE_DIR"], "exit") },
			"molebridge-exit: the state directory "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			tt.mod(f)
			_, err := f.load()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			if r, ok := err.(*Refusal); !ok || strings.Contains(r.Line, zeroKey) {
				t.Errorf("not a refusal line: %v", err)
			}
		})
	}
}

func TestFirstEnrollmentNeedsTheTunnelOnTheBlacklistSetting(t *testing.T) {
	covered := "NB_EXTRA_IFACE_BLACKLIST must name the tunnel interface mullvad"
	tests := []struct {
		name         string
		nb, wt       string
		wantErr      string // "" accepted
		unsetNB, set bool
	}{
		{name: "exactly", nb: "mullvad"},
		{name: "a prefix", nb: "mull"},
		{name: "one letter", nb: "m"},
		{name: "second of two", nb: "docker0,mullvad"},
		{name: "default group", nb: "wg,mullvad"},
		{name: "a quoted entry", nb: `"mullvad"`},
		{name: "quoted among others", nb: `docker0,"mullvad"`},
		{name: "a quoted comma is one entry", nb: `"dummy,mullvad,other"`, wantErr: covered},
		{name: "quoted comma beside a good entry", nb: `"dummy,x",mullvad`},
		{name: "a doubled quote inside quotes", nb: `"a""b",mullvad`},
		{name: "only unrelated", nb: "docker0", wantErr: covered},
		{name: "longer than the interface", nb: "mullvad0", wantErr: covered},
		{name: "case matters", nb: "Mullvad", wantErr: covered},
		{name: "a leading space is part of the entry", nb: " mullvad", wantErr: covered},
		{name: "a trailing space is part of the entry", nb: "mullvad ,docker0", wantErr: covered},
		{name: "a space after the comma is part of the entry", nb: "docker0, mullvad", wantErr: covered},
		{name: "empty text", nb: "", wantErr: covered},
		// NetBird 0.85.0 uses the NB_ name when it is present, even empty,
		// and the WT_ name only when NB_ is absent (lookupFlagEnv).
		{name: "empty new name hides the old", nb: "", wt: "mullvad", wantErr: covered},
		{name: "empty field", nb: "docker0,,mullvad", wantErr: "has an empty entry"},
		{name: "only a comma", nb: ",", wantErr: "has an empty entry"},
		{name: "a bare quote", nb: `mull"vad`, wantErr: "is not a list NetBird can read"},
		{name: "an unterminated quote", nb: `"mullvad`, wantErr: "is not a list NetBird can read"},
		{name: "text after a closing quote", nb: `"mullvad"x`, wantErr: "is not a list NetBird can read"},
		{name: "only the old name", wt: "mullvad", unsetNB: true},
		{name: "the new name wins", wt: "docker0", nb: "mullvad"},
		{name: "the old name is not joined to the new", wt: "mullvad", nb: "docker0", wantErr: covered},
		{name: "old name unreadable but unused", wt: `"x`, nb: "mullvad"},
		{name: "old name unreadable", wt: `"x`, unsetNB: true, wantErr: "WT_EXTRA_IFACE_BLACKLIST is not a list NetBird can read"},
		{name: "a newline ends the record", nb: "docker0\nmullvad", wantErr: covered},
		{name: "neither set", unsetNB: true, wantErr: covered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.unsetNB {
				delete(f.env, "NB_EXTRA_IFACE_BLACKLIST")
			} else {
				f.env["NB_EXTRA_IFACE_BLACKLIST"] = tt.nb
			}
			if tt.wt != "" {
				f.env["WT_EXTRA_IFACE_BLACKLIST"] = tt.wt
			}
			_, err := f.load()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
	// With a stored profile the setting is not consulted: the profile is.
	f := newFixture(t)
	f.env["NB_EXTRA_IFACE_BLACKLIST"] = `"x`
	delete(f.env, "NB_EXTRA_IFACE_BLACKLIST")
	p := filepath.Join(f.env["NB_STATE_DIR"], "default.json")
	if err := os.WriteFile(p, []byte(`{"WgIface":"wt0","IFaceBlackList":["wg","mullvad"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.load(); err != nil {
		t.Errorf("an enrolled peer: %v", err)
	}
}

// The parser is NetBird's: the text goes through the same library calls.
func TestTheBlacklistReaderIsPflagsReader(t *testing.T) {
	for _, in := range []string{"", "a", "a,b", `"a,b"`, `a,"b,c",d`, `"a""b"`, `a,,b`, "a\nb"} {
		got, err := readAsCSV(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		want := map[string][]string{"": {}, "a": {"a"}, "a,b": {"a", "b"}, `"a,b"`: {"a,b"}, `a,"b,c",d`: {"a", "b,c", "d"},
			`"a""b"`: {`a"b`}, "a,,b": {"a", "", "b"}, "a\nb": {"a"}}[in]
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestGraceAndIntervalOverrides(t *testing.T) {
	f := newFixture(t)
	f.env["GUARD_GRACE"] = "5"
	f.env["ROUTING_RECONCILE_INTERVAL"] = "2"
	s, err := f.load()
	if err != nil || s.Grace != 5*time.Second || s.Interval != 2*time.Second {
		t.Fatalf("%v %v", s, err)
	}
}

func TestWriteChecksCreateAndProbeTheStateDirectory(t *testing.T) {
	f := newFixture(t)
	os.RemoveAll(filepath.Join(f.env["STATE_DIR"], "applier"))
	if _, err := f.load(); err == nil {
		t.Fatal("check-config must not create the directory")
	}
	if _, err := os.Stat(filepath.Join(f.env["STATE_DIR"], "applier")); err == nil {
		t.Fatal("a read-only load created the directory")
	}
	f.opts.WriteChecks = true
	if _, err := f.load(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Join(f.env["STATE_DIR"], "applier"))
	if len(entries) != 0 {
		t.Errorf("the probe file was left: %v", entries)
	}
}

func TestPrivateStateDirectory(t *testing.T) {
	f := newFixture(t)
	f.env["PRIVATE_STATE_DIR"] = filepath.Join(f.env["STATE_DIR"], "applier")
	if s, err := f.load(); err != nil || s.PrivateDir != "" {
		t.Fatalf("the applier directory itself: %q %v", s.PrivateDir, err)
	}
	private := filepath.Join(t.TempDir(), "exit")
	f.env["PRIVATE_STATE_DIR"] = private
	f.opts.WriteChecks = true
	s, err := f.load()
	if err != nil || s.PrivateDir != private {
		t.Fatalf("%v %v", s, err)
	}
	if fi, err := os.Stat(private); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("private directory %v %v", fi, err)
	}
}

func TestSidecarSettings(t *testing.T) {
	f := newFixture(t)
	f.env = map[string]string{"EXIT_KIND": "sidecar", "TUNNEL_BACKEND": "gluetun", "PROVIDER": "gluetun-mullvad", "EXIT_IF": "wg0",
		"STATE_DIR": f.env["STATE_DIR"], "GUARD_GRACE": "10"}
	s, err := f.load()
	if err != nil {
		t.Fatal(err)
	}
	if s.Overlay() || s.Native() || s.Kind() != "sidecar" || s.Grace != 10*time.Second || s.Conf != nil {
		t.Errorf("%+v", s)
	}
	f.env["PROVIDER"] = "mullvad"
	if _, err := f.load(); err == nil {
		t.Error("a sidecar with a native provider")
	}
}

func TestChildEnvironments(t *testing.T) {
	env := map[string]string{
		"NB_SETUP_KEY": "SETUPVALUE", "NB_HOSTNAME": "x", "WT_FOO": "1", "GATUS_TOKEN": "TOKENVALUE", "PATH": "/bin",
		"PIA_USER": "u", "TZ": "UTC", "HOME": "/root", "STATE_DIR": "/state",
	}
	nb := strings.Join(ChildEnvNetBird(env, "/run/tmp", true), "\n")
	if strings.Contains(strings.Join(ChildEnvNetBird(env, "/run/tmp", false), "\n"), "SETUPVALUE") {
		t.Error("only `netbird up` gets the setup key")
	}
	if c := strings.Join(CleanupEnv(env), "\n"); strings.Contains(c, "TOKENVALUE") || strings.Contains(c, "SETUPVALUE") || strings.Contains(c, "STATE_DIR") {
		t.Errorf("the cleanup gets interface names only: %s", c)
	}
	for _, bad := range []string{"GATUS_TOKEN", "TOKENVALUE", "PIA_USER", "STATE_DIR"} {
		if strings.Contains(nb, bad) {
			t.Errorf("NetBird must not get %s", bad)
		}
	}
	for _, good := range []string{"NB_SETUP_KEY=SETUPVALUE", "NB_HOSTNAME=x", "WT_FOO=1", "PATH=/bin", "TZ=UTC", "HOME=/root",
		"TMPDIR=/run/tmp", "NB_LOG_FILE=console,/var/log/netbird/client.log"} {
		if !strings.Contains(nb, good) {
			t.Errorf("NetBird should get %s\n%s", good, nb)
		}
	}
	w := strings.Join(WorkerEnv(env), "\n")
	if strings.Contains(w, "NB_SETUP_KEY") || strings.Contains(w, "SETUPVALUE") {
		t.Error("the worker must not get the setup key")
	}
	if !strings.Contains(w, "GATUS_TOKEN=TOKENVALUE") || !strings.Contains(w, "NB_HOSTNAME=x") {
		t.Error("the worker gets the rest")
	}
	if got := watchLogPath(map[string]string{}); got != "/var/log/netbird/client.log" {
		t.Errorf("default log: %q", got)
	}
	if got := watchLogPath(map[string]string{"NB_LOG_FILE": "console"}); got != "" {
		t.Errorf("console only: %q", got)
	}
}

func TestFailoverSettings(t *testing.T) {
	f := newFixture(t)
	s, err := f.load()
	if err != nil {
		t.Fatal(err)
	}
	if s.Failover.On() || s.Failover.Mode != failover.DefaultMode || s.Failover.After != failover.DefaultAfter || s.Failover.Return != failover.DefaultReturn {
		t.Errorf("defaults %+v", s.Failover)
	}
	f.env["FAILOVER"] = "on"
	if s, err = f.load(); err != nil || s.Failover.Mode != failover.DefaultOnMode {
		t.Errorf("on: %+v %v", s, err)
	}
	f.env["FAILOVER"] = "servers"
	f.env["FAILOVER_SERVERS"] = "se-got-wg-001, se-mma-wg-002"
	f.env["FAILOVER_AFTER"] = "600"
	f.env["FAILOVER_RETURN"] = "manual"
	f.env["SERVER"] = "se-sto-wg-001"
	if s, err = f.load(); err != nil {
		t.Fatal(err)
	}
	if c := s.Failover; len(c.Servers) != 2 || c.Servers[1] != "se-mma-wg-002" || c.After != 600*time.Second || c.Return != failover.ReturnManual {
		t.Errorf("servers %+v", c)
	}

	for name, tt := range map[string]struct {
		env  map[string]string
		want string
	}{
		"unknown mode":         {map[string]string{"FAILOVER": "yes"}, "FAILOVER must be off, on,"},
		"servers without list": {map[string]string{"FAILOVER": "servers"}, "FAILOVER=servers needs FAILOVER_SERVERS"},
		"list without servers": {map[string]string{"FAILOVER": "same-city", "FAILOVER_SERVERS": "se-got-wg-001"}, "only for FAILOVER=servers"},
		"invalid name":         {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": "se-got-wg-001,example.net"}, "isn't a server name"},
		"empty name":           {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": "se-got-wg-001,"}, "isn't a server name"},
		"SERVER listed": {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": "se-got-wg-001", "SERVER": "se-got-wg-001"},
			"must not list SERVER"},
		"listed twice": {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": "se-got-wg-001,se-got-wg-001"}, "twice"},
		"too many":     {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": strings.Repeat("se-got-wg-001,", 8) + "se-got-wg-009"}, "more than 8"},
		"too long":     {map[string]string{"FAILOVER": "servers", "FAILOVER_SERVERS": strings.Repeat("a", 2000)}, "too long"},
		"after small":  {map[string]string{"FAILOVER": "on", "FAILOVER_AFTER": "119"}, "FAILOVER_AFTER must be 120 to 3600 seconds"},
		"after large":  {map[string]string{"FAILOVER": "on", "FAILOVER_AFTER": "3601"}, "FAILOVER_AFTER must be 120 to 3600 seconds"},
		"after padded": {map[string]string{"FAILOVER": "on", "FAILOVER_AFTER": "0300"}, "FAILOVER_AFTER must be"},
		"after signed": {map[string]string{"FAILOVER": "on", "FAILOVER_AFTER": "+300"}, "FAILOVER_AFTER must be"},
		"after unit":   {map[string]string{"FAILOVER": "on", "FAILOVER_AFTER": "5m"}, "FAILOVER_AFTER must be"},
		"return other": {map[string]string{"FAILOVER": "on", "FAILOVER_RETURN": "never"}, "FAILOVER_RETURN must be auto or manual"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			for k, v := range tt.env {
				f.env[k] = v
			}
			if _, err := f.load(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}

	// gluetun is out of scope: refused with failover on, accepted with it off.
	f = newFixture(t)
	f.env = map[string]string{"EXIT_KIND": "sidecar", "TUNNEL_BACKEND": "gluetun", "PROVIDER": "gluetun-mullvad", "EXIT_IF": "wg0",
		"STATE_DIR": f.env["STATE_DIR"], "FAILOVER": "off"}
	if _, err := f.load(); err != nil {
		t.Fatal(err)
	}
	f.env["FAILOVER"] = "same-city"
	if _, err := f.load(); err == nil || !strings.Contains(err.Error(), "FAILOVER needs TUNNEL_BACKEND=native") {
		t.Fatalf("gluetun: %v", err)
	}
}

// EXIT_MTU replaces the tunnel config's MTU line; unset or empty (compose's
// default) leaves the config's own.
func TestExitMTUOverridesTheConfig(t *testing.T) {
	f := newFixture(t)
	f.env["EXIT_MTU"] = ""
	s, err := f.load()
	if err != nil || s.Conf.MTU != 1420 {
		t.Fatalf("empty: %v %v", err, s)
	}
	f.env["EXIT_MTU"] = "1160"
	if s, err = f.load(); err != nil || s.Conf.MTU != 1160 {
		t.Fatalf("1160: %v %v", err, s)
	}
}

func TestMullvadPortSetting(t *testing.T) {
	for _, port := range []string{"", "auto", "53", "65535", "0", "65536", "-1", "053", "53 ", "AUTO"} {
		f := newFixture(t)
		f.env["MULLVAD_PORT"] = port
		s, err := f.load()
		want := port == "" || port == "auto" || port == "53" || port == "65535"
		if (err == nil) != want || want && s.MullvadPort != port {
			t.Errorf("port %q: %v", port, err)
		}
	}
}
