package panel

import (
	"os"
	"strings"
	"testing"

	"github.com/irashack/molebridge/internal/providers"
)

// A catalogue that disappears is no catalogue: /api/status's revision goes
// back to "", rather than naming the list read before the file went away
// (an open page would keep the old list, a new one would refresh forever).
func TestCatalogueRevisionForgetsARemovedCatalogue(t *testing.T) {
	h := newSingleHarness(t, nil)
	ex := h.srv.Single
	mustWrite(t, ex.RelaysPath, catalogue(relayEntry("se-sto-wg-001", nil)))
	if rev := h.srv.catalogueRevision(ex, ex.Provider); rev == "" {
		t.Fatal("no revision for a catalogue")
	}
	if err := os.Remove(ex.RelaysPath); err != nil {
		t.Fatal(err)
	}
	if rev := h.srv.catalogueRevision(ex, ex.Provider); rev != "" {
		t.Fatalf("revision %q for a removed catalogue", rev)
	}
	if n := h.srv.cachedRelays(ex).Len(); n != 0 {
		t.Fatalf("%d servers listed from a removed catalogue", n)
	}
}

// countryCities lists only servers its catalogue has: a city list taken
// from another read of a replaced file names one the catalogue lacks, which
// is left out rather than rendered from a nil server.
func TestCountryCitiesSkipsAServerTheCatalogueLacks(t *testing.T) {
	spec, _ := providers.Lookup("mullvad")
	relays := providers.SnapshotRelays(catalogue(relayEntry("se-sto-wg-001", nil)), "mullvad")
	cities := map[string][]string{"Stockholm": {"se-sto-wg-001", "se-sto-wg-002"}}
	html := countryCities(spec, relays, "Sweden", cities, "")
	mustContain(t, html, `value="se-sto-wg-001"`)
	mustNotContain(t, html, `value="se-sto-wg-002"`)
}

// A multi-provider exit locked by SERVER=<provider>/<server> marks that
// server in its own provider's list from /api/servers, and in no other
// provider's. (Its page offers no list: configuration holds the exit.)
func TestConfiguredMultiProviderServerIsMarkedInItsList(t *testing.T) {
	p := newProviderSet(t)
	locked := multiRecord("pia", p.both.Providers, map[string]any{"configured_server": "pia/ex_example"})
	locked["request_id"], locked["requested_server"], locked["requested_provider"] = nil, nil, nil
	locked["selection"].(map[string]any)["source"] = "configured"
	mustWrite(t, p.both.ResultPath, locked)

	a := p.get("/api/servers?exit=both&provider=pia&country=Exampleland", "", nil)
	if a.Status != 200 || !strings.Contains(a.Body, `value=\"ex_example\" class=\"relay is-current\"`) {
		t.Fatalf("/api/servers, pia: %d %s", a.Status, a.Body)
	}
	a = p.get("/api/servers?exit=both&provider=mullvad&country=Sweden", "", nil)
	if a.Status != 200 || strings.Contains(a.Body, `is-current`) {
		t.Fatalf("/api/servers, mullvad: %d %s", a.Status, a.Body)
	}
}
