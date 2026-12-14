package initmenu

import (
	"strings"
	"testing"
)

// TestHeadlessExitNeedsAFirstServer: a PIA or NordVPN exit without
// Switchyard has nothing to choose its first server, so init makes Compose
// require SERVER (rather than start an exit, and apps that wait for it to be
// healthy, that would wait forever), says so in .env and after writing.
// Mullvad, Switchyard and the gluetun forms are left as they were.
func TestHeadlessExitNeedsAFirstServer(t *testing.T) {
	const required = `SERVER: "${SERVER:?set SERVER in .env to the first server: without Switchyard nothing else chooses one (docs/setup.md#molebridge-init)}"`
	for _, c := range []struct {
		a    Answers
		need bool
	}{
		{Answers{"pia", []string{WaySidecar}, nil}, true},
		{Answers{"nordvpn", []string{WaySidecar}, nil}, true},
		{Answers{"pia", []string{WayNetBird}, nil}, true},
		{Answers{"nordvpn", []string{WayNetBird, WayProxy}, nil}, true},
		{Answers{"pia", []string{WaySidecar}, []string{ExtraPortSync}}, true},
		{Answers{"mullvad", []string{WaySidecar}, nil}, false},
		{Answers{"mullvad", []string{WayNetBird}, nil}, false},
		{Answers{"pia", []string{WaySidecar}, []string{ExtraSwitchyard}}, false},
		{Answers{"nordvpn", []string{WayNetBird}, []string{ExtraSwitchyard}}, false},
		{Answers{"gluetun-nordvpn", []string{WaySidecar}, nil}, false},
		// A multi-provider exit starts on its first provider.
		{Answers{"pia,nordvpn", []string{WayNetBird}, nil}, true},
		{Answers{"nordvpn,mullvad,pia", []string{WayNetBird}, nil}, true},
		{Answers{"mullvad,pia", []string{WayNetBird}, nil}, false},
		{Answers{"pia,nordvpn", []string{WayNetBird}, []string{ExtraSwitchyard}}, false},
	} {
		name := c.a.Provider + " " + strings.Join(c.a.WaysIn, "+") + " " + strings.Join(c.a.Extras, "+")
		p, err := c.a.Plan()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.NeedsFirstServer() != c.need {
			t.Errorf("%s: NeedsFirstServer = %v", name, !c.need)
		}
		files, err := Render(p)
		if err != nil {
			t.Fatal(err)
		}
		exit := strings.Join(blocksOf(t, files[ComposeFile])["exit"], "\n")
		if got := strings.Contains(exit, required); got != c.need {
			t.Errorf("%s: the exit requires SERVER = %v", name, got)
		}
		env := string(files[EnvFile])
		if got := strings.Contains(env, "so Compose refuses to start until it is set"); got != c.need {
			t.Errorf("%s: .env explains SERVER = %v", name, got)
		}
		said := strings.Join(p.nextSteps(), "\n")
		if got := strings.Contains(said, "Set SERVER in .env to"); got != c.need {
			t.Errorf("%s: init says to set SERVER = %v (%q)", name, got, said)
		}
		if got := strings.Contains(said, "Start order: docker compose up -d exit switchyard; choose a server in Switchyard"); got != p.Switchyard {
			t.Errorf("%s: init prints the start order = %v", name, got)
		}
	}
	// What init prints, end to end.
	path := writeAnswers(t, `{"schema":1,"provider":"pia","ways_in":["sidecar"],"extras":[]}`)
	code, out, errOut := run(t, "", false, "--out", t.TempDir(), "--answers", path)
	if code != 0 || !strings.Contains(out, "Set SERVER in .env to a PIA region id before the first start") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
	path = writeAnswers(t, `{"schema":1,"provider":"pia,nordvpn","ways_in":["netbird-exit"],"extras":[]}`)
	if code, out, _ := run(t, "", false, "--out", t.TempDir(), "--answers", path); code != 0 ||
		!strings.Contains(out, "Set SERVER in .env to pia/ followed by a PIA region id before the first start") {
		t.Fatalf("multi-provider: code %d, stdout %q", code, out)
	}
	path = writeAnswers(t, `{"schema":1,"provider":"nordvpn","ways_in":["netbird-exit","proxy"],"extras":["switchyard"]}`)
	if code, out, _ := run(t, "", false, "--out", t.TempDir(), "--answers", path); code != 0 ||
		!strings.Contains(out, "Start order: docker compose up -d exit switchyard; choose a server in Switchyard; check that the exit's status is ok (docker compose exec exit molebridge status); then docker compose up -d for the rest.") {
		t.Fatalf("code %d, stdout %q", code, out)
	}
}
