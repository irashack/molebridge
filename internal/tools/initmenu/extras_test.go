package initmenu

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// blocksOf splits a rendered Compose file into its services, as
// shippedBlocks does for the files in the repository root.
func blocksOf(t *testing.T, raw []byte) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	in, cur := false, ""
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "services:" {
			in = true
			continue
		}
		if in && line != "" && line[0] != ' ' && line[0] != '#' {
			in = false
		}
		if !in {
			continue
		}
		if m := regexp.MustCompile(`^  ([a-z-]+):$`).FindStringSubmatch(line); m != nil {
			cur = m[1]
		}
		if cur != "" {
			out[cur] = append(out[cur], line)
		}
	}
	return out
}

// passes says whether a service block hands setting to the container from
// .env: `NAME: "${NAME:-...}"`.
func passes(block []string, setting string) bool {
	prefix := "      " + setting + `: "${` + setting + ":-"
	for _, l := range block {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

// menuEnvSettings are the settings docs/menu.md tells the reader to put in
// .env.
func menuEnvSettings(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "docs", "menu.md"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile("`([A-Z][A-Z0-9_]+)` in `\\.env`").FindAllStringSubmatch(string(raw), -1) {
		out = append(out, m[1])
	}
	if len(out) == 0 {
		t.Fatal("docs/menu.md names no setting for .env; this test reads the extras table")
	}
	return out
}

// TestMenuEnvSettingsReachTheExit holds docs/menu.md to its word: every
// setting it says goes in .env (failover, the network exchange) reaches the
// exit of every native single-provider form, in the shipped Compose files and
// in what init writes. A setting in .env that no Compose file passes is
// silently ignored.
func TestMenuEnvSettingsReachTheExit(t *testing.T) {
	settings := menuEnvSettings(t)
	extra := map[string][]string{
		"FAILOVER":     {"FAILOVER_SERVERS", "FAILOVER_AFTER", "FAILOVER_RETURN"},
		"EXCHANGE_URL": {"EXCHANGE_EXIT_ID"},
	}
	check := func(where string, exit []string) {
		t.Helper()
		if exit == nil {
			t.Fatalf("%s: no exit service", where)
		}
		for _, s := range settings {
			for _, name := range append([]string{s}, extra[s]...) {
				if !passes(exit, name) {
					t.Errorf("%s: the exit doesn't pass %s from .env", where, name)
				}
			}
		}
	}
	for _, file := range []string{"compose.yaml", "compose.native-sidecar.yaml"} {
		check(file, shippedBlocks(t, file)["exit"])
	}
	for _, a := range []Answers{
		{"mullvad", []string{WayNetBird}, nil},
		{"nordvpn", []string{WayNetBird, WayProxy}, []string{ExtraSwitchyard}},
		{"pia", []string{WaySidecar}, []string{ExtraSwitchyard, ExtraPortSync}},
		{"mullvad", []string{WaySidecar, WayProxy}, nil},
	} {
		check(a.Provider+" "+strings.Join(a.WaysIn, "+"), renderBlocks(t, a)["exit"])
	}

	// A multi-provider exit refuses both (internal/exit), so init leaves
	// them out rather than pass a setting the exit would refuse once set.
	multi := renderBlocks(t, Answers{"mullvad,pia", []string{WayNetBird}, nil})["exit"]
	for _, s := range settings {
		if passes(multi, s) {
			t.Errorf("multi-provider exit passes %s, which it refuses", s)
		}
	}
}

// TestProxyViewWiredWithSwitchyard: with the proxy and Switchyard chosen
// together, init turns on Switchyard's proxy view; without the proxy it
// leaves it off.
func TestProxyViewWiredWithSwitchyard(t *testing.T) {
	for _, a := range []Answers{
		{"nordvpn", []string{WayNetBird, WayProxy}, []string{ExtraSwitchyard}},
		{"pia", []string{WaySidecar, WayProxy}, []string{ExtraSwitchyard}},
	} {
		b := renderBlocks(t, a)
		yard := strings.Join(b["switchyard"], "\n")
		if !strings.Contains(yard, "\n      PANEL_PROXY_STATUS: /state/proxy/proxy.json\n") {
			t.Errorf("%s: switchyard has no PANEL_PROXY_STATUS:\n%s", a.Provider, yard)
		}
		if !strings.Contains(yard, "\n      - ./state/proxy:/state/proxy:ro\n") {
			t.Errorf("%s: switchyard doesn't mount the proxy's state read-only", a.Provider)
		}
		// The proxy writes proxy.json in its own state directory, the one
		// Switchyard mounts.
		if !strings.Contains(strings.Join(b["proxy"], "\n"), "source: ./state/proxy\n        target: /state/proxy") {
			t.Errorf("%s: the proxy's state isn't ./state/proxy", a.Provider)
		}
	}
	for _, a := range []Answers{
		{"nordvpn", []string{WayNetBird}, []string{ExtraSwitchyard}},
		{"pia", []string{WaySidecar}, []string{ExtraSwitchyard}},
	} {
		yard := strings.Join(renderBlocks(t, a)["switchyard"], "\n")
		if strings.Contains(yard, "PANEL_PROXY_STATUS") || strings.Contains(yard, "state/proxy") {
			t.Errorf("%s without the proxy: switchyard has the proxy view", a.Provider)
		}
	}
}

func renderBlocks(t *testing.T, a Answers) map[string][]string {
	t.Helper()
	p, err := a.Plan()
	if err != nil {
		t.Fatal(err)
	}
	files, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return blocksOf(t, files[ComposeFile])
}
