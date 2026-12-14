package proxy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// proxyDrills are the proxy's live acceptance drills and the words the docs
// use for each, in the order the docs name them.
var proxyDrills = []struct{ id, words string }{
	{"proxy-live", "Mullvad"},
	{"proxy-live-pia", "PIA"},
	{"proxy-live-nordvpn", "NordVPN"},
	{"proxy-live-native-sidecar", "a native sidecar"},
}

// liveSummary is "drilled live on ..." as the newest acceptance record in
// docs/testing.md supports it: the drills it lists as passed.
func liveSummary(t *testing.T, doc string) string {
	t.Helper()
	sections := regexp.MustCompile(`(?m)^### v[0-9][^\n]*mb-accept[^\n]*$`).FindAllStringIndex(doc, -1)
	if len(sections) == 0 {
		t.Fatal("docs/testing.md has no acceptance record (### v<version>...: mb-accept ...)")
	}
	start := sections[0][1]
	end := len(doc)
	if next := regexp.MustCompile(`(?m)^#{2,3} `).FindStringIndex(doc[start:]); next != nil {
		end = start + next[0]
	}
	record := doc[start:end]
	var names []string
	for _, d := range proxyDrills {
		if regexp.MustCompile(`(?m)^- ` + regexp.QuoteMeta(d.id) + `: .*\bpassed\b`).MatchString(record) {
			names = append(names, d.words)
		}
	}
	switch len(names) {
	case 0:
		return "drilled live on nothing"
	case 1:
		return "drilled live on " + names[0] + " only"
	}
	return "drilled live on " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// TestProxyLiveStatusMatchesTheAcceptanceRecord: wherever the docs, the
// Compose files or init's templates say where the proxy was drilled live,
// they say what the newest acceptance record in docs/testing.md shows, so a
// summary can't fall behind the record again.
func TestProxyLiveStatusMatchesTheAcceptanceRecord(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "docs", "testing.md"))
	if err != nil {
		t.Fatal(err)
	}
	want := liveSummary(t, string(raw))
	files, _ := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	more, _ := filepath.Glob(filepath.Join(root, "compose*.yaml"))
	files = append(files, more...)
	files = append(files, filepath.Join(root, "README.md"),
		filepath.Join(root, "internal", "tools", "initmenu", "compose.tmpl"),
		filepath.Join(root, "internal", "tools", "initmenu", "env.tmpl"))
	// A summary starts with a provider the proxy runs on.
	claim := regexp.MustCompile(`drilled live on (Mullvad|PIA|NordVPN|a native sidecar)[^.;:()|*]*`)
	space := regexp.MustCompile(`[\s#]+`)
	found := 0
	for _, f := range files {
		if filepath.Base(f) == "testing.md" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := space.ReplaceAllString(string(b), " ")
		for _, m := range claim.FindAllString(text, -1) {
			found++
			if got := strings.TrimSpace(m); got != want {
				t.Errorf("%s says %q; the newest acceptance record supports %q", f, got, want)
			}
		}
	}
	if found < 5 {
		t.Errorf("found %d proxy summaries; expected the README, the guides and the Compose comments", found)
	}
}
