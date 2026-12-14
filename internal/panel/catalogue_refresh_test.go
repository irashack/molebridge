package panel

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// An open page learns that the server list arrived, or changed, after it was
// rendered: /api/status gives the listed catalogue's revision, and the page
// carries the one it was rendered from (panel.js refreshList compares them).

var pageCatalogue = regexp.MustCompile(`data-catalogue="([^"]*)"`)

func pageRevision(t *testing.T, body string) string {
	t.Helper()
	m := pageCatalogue.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("page has no data-catalogue")
	}
	return m[1]
}

func statusRevision(t *testing.T, h *harness, path string) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(h.get(path, "", nil).Body), &payload); err != nil {
		t.Fatal(err)
	}
	revision, ok := payload["catalogue"].(string)
	if !ok {
		t.Fatalf("catalogue = %#v", payload["catalogue"])
	}
	return revision
}

func TestStatusNamesTheCatalogueThePageWasRenderedFrom(t *testing.T) {
	h := newHarness(t, nil, nil)
	ex := h.srv.Single
	mustWrite(t, ex.ResultPath, schema2(recOpts{}))

	// Started before the exit's first download: no list, and both say so.
	page := h.get("/", "", nil).Body
	if got := pageRevision(t, page); got != "" {
		t.Fatalf("page revision with no catalogue = %q", got)
	}
	if got := statusRevision(t, h, "/api/status"); got != "" {
		t.Fatalf("status revision with no catalogue = %q", got)
	}
	mustContain(t, page, `<div data-locations>`, "No relays available.")

	// The list arrives: the status names it, and a page rendered now carries
	// the same name and lists it.
	mustWrite(t, ex.RelaysPath, catalogue(relayEntry("se-sto-wg-001", nil)))
	first := statusRevision(t, h, "/api/status")
	if first == "" {
		t.Fatal("status revision stayed empty after the catalogue arrived")
	}
	page = h.get("/", "", nil).Body
	if got := pageRevision(t, page); got != first {
		t.Fatalf("page revision %q, status %q", got, first)
	}
	mustContain(t, page, `data-country="Sweden"`, `data-locations-count>1 countries</span>`, `<dd data-relay-list>1 relays, `)

	// Polling an unchanged list keeps the name.
	if again := statusRevision(t, h, "/api/status"); again != first {
		t.Fatalf("revision changed without a new list: %q then %q", first, again)
	}

	// A new download with another server changes it.
	mustWrite(t, ex.RelaysPath, catalogue(relayEntry("se-sto-wg-001", nil),
		relayEntry("de-ber-wg-002", map[string]any{"city": "Berlin", "country": "Germany", "location_code": "de-ber"})))
	second := statusRevision(t, h, "/api/status")
	if second == "" || second == first {
		t.Fatalf("revision after a new list: %q (was %q)", second, first)
	}
	if got := pageRevision(t, h.get("/", "", nil).Body); got != second {
		t.Fatalf("page revision %q, status %q", got, second)
	}
}

func TestStatusRevisionFollowsTheListedProvider(t *testing.T) {
	p := newProviderSet(t)
	mustWrite(t, p.both.ResultPath, multiRecord("mullvad", p.both.Providers, nil))
	mullvad := statusRevision(t, p.harness, "/api/status?exit=both&provider=mullvad")
	pia := statusRevision(t, p.harness, "/api/status?exit=both&provider=pia")
	if mullvad == "" || pia == "" || mullvad == pia {
		t.Fatalf("revisions: mullvad %q, pia %q", mullvad, pia)
	}
	if got := pageRevision(t, p.get("/?exit=both&provider=pia", "", nil).Body); got != pia {
		t.Fatalf("PIA page revision %q, status %q", got, pia)
	}
	if !strings.Contains(p.get("/?exit=both&provider=pia", "", nil).Body, `data-host="ex_example"`) { // PIA lists regions whole
		t.Fatal("PIA list missing")
	}
}
