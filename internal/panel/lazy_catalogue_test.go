package panel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The first page lists countries as summaries; a country's servers come on
// demand (/api/servers?country=, or ?country= without the script), so a
// catalogue of thousands of servers stays a small page on a phone.

// largeNordCatalogue is a NordVPN-shaped catalogue of 5,000 servers in 60
// countries: one large country of 1,800 servers in 20 cities, the rest
// spread over 59 countries of two or three cities each. Every value is
// fictitious: made-up places, documentation addresses, all-zero keys.
func largeNordCatalogue() map[string]any {
	relays := map[string]any{}
	add := func(code, country string, cities, servers int) {
		for i := 0; i < servers; i++ {
			city := fmt.Sprintf("%s City %d", country, i%cities+1)
			host := fmt.Sprintf("%s%d.nordvpn.com", code, 1000+i)
			ip := fmt.Sprintf("203.0.113.%d", 1+len(relays)%254)
			relays[host] = nordEntry(host, city, country, strings.ToUpper(code), fmt.Sprintf("%s-c%d", code, i%cities+1),
				len(relays)%100, false, ip)
		}
	}
	add("us", "United States", 20, 1800)
	remaining := 5000 - 1800
	for c := 0; c < 59; c++ {
		code := string(rune('a'+c/26)) + string(rune('a'+c%26))
		if code == "us" {
			code = "zz"
		}
		n := remaining / (59 - c)
		remaining -= n
		add(code, fmt.Sprintf("Country %02d", c+1), 2+c%2, n)
	}
	return map[string]any{"fetched_at": nowISO(), "provider": "nordvpn", "relays": relays}
}

func TestFirstPageListsCountriesAndFetchesServersOnDemand(t *testing.T) {
	h := newHarness(t, map[string]string{"PROVIDER": "nordvpn"}, nil)
	ex := h.srv.Single
	mustWrite(t, ex.RelaysPath, largeNordCatalogue())
	if n := h.srv.cachedRelays(ex).Len(); n != 5000 {
		t.Fatalf("catalogue has %d servers", n)
	}
	// Connected to a server in the large country, requested from the panel.
	result := schema2(recOpts{})
	result["provider"], result["server"] = "nordvpn", "us1000.nordvpn.com"
	mustWrite(t, ex.ResultPath, result)
	mustWrite(t, ex.DesiredPath, map[string]any{"server": "us1000.nordvpn.com", "requested_at": nowISO(), "request_id": requestID})

	page := h.get("/", "", nil).Body
	t.Logf("first page: %d bytes, %d relay buttons", len(page), strings.Count(page, `class="relay`))
	if len(page) > 200_000 {
		t.Errorf("first page is %d bytes", len(page))
	}
	if n := strings.Count(page, `name="server"`); n != 0 {
		t.Errorf("first page has %d server buttons", n)
	}
	mustContain(t, page, "60 countries", `data-places="167"`,
		// The large current country: marked, summarized, not listed whole.
		`<details class="country is-current" id="country-60" data-country="United States"`,
		`<a href="/?country=United+States#country-60">List the 1800 servers in United States</a>`,
		// The current server's place, for the page script.
		`data-servers="{&quot;us1000.nordvpn.com&quot;: {&quot;label&quot;: &quot;us1000&quot;, &quot;details&quot;: &quot;load 0%&quot;, &quot;city&quot;: &quot;United States City 1&quot;, &quot;country&quot;: &quot;United States&quot;`)
	if strings.Contains(page, `data-country="United States" data-search="united states united states city 1 united states city 10 united states city 11 united states city 12 united states city 13 united states city 14 united states city 15 united states city 16 united states city 17 united states city 18 united states city 19 united states city 2 united states city 20 united states city 3 united states city 4 united states city 5 united states city 6 united states city 7 united states city 8 united states city 9 us1000`) == false {
		t.Error("the country's search terms are not its cities and short server names")
	}

	// The script's way: one country's servers, as the page lists them.
	var answer struct{ Country, HTML string }
	a := h.get("/api/servers?country=United+States", "", nil)
	if err := json.Unmarshal([]byte(a.Body), &answer); err != nil || a.Status != 200 {
		t.Fatalf("/api/servers: %d %s", a.Status, a.Body)
	}
	if n := strings.Count(answer.HTML, `name="server"`); answer.Country != "United States" || n != 1800 {
		t.Fatalf("country %q with %d servers", answer.Country, n)
	}
	mustContain(t, answer.HTML, `value="us1000.nordvpn.com" class="relay is-current"`, `<div class="city-name">United States City 20`)
	if a := h.get("/api/servers?country=Atlantis", "", nil); a.Status != 404 || a.Body != `{"error": "unknown country"}` {
		t.Fatalf("unknown country: %d %s", a.Status, a.Body)
	}
	if a := h.get("/api/servers?country=%3Cb%3E", "", nil); a.Status != 404 {
		t.Fatalf("markup as a country: %d", a.Status)
	}

	// Without the script: the link's page lists that country whole and open,
	// and the same chips as the fragment.
	whole := h.get("/?country=United+States", "", nil).Body
	if n := strings.Count(whole, `name="server"`); n != 1800 {
		t.Fatalf("?country= page lists %d servers", n)
	}
	mustContain(t, whole, `data-country="United States"`, `data-loaded="1" open>`, answer.HTML)
}

func TestSmallCurrentCountryIsListedWholeAndOpen(t *testing.T) {
	h := newSingleHarness(t, nil)
	ex := h.srv.Single
	mustWrite(t, ex.RelaysPath, catalogue(relayEntry("se-sto-wg-001", nil),
		relayEntry("de-ber-wg-002", map[string]any{"city": "Berlin", "country": "Germany", "location_code": "de-ber"})))
	mustWrite(t, ex.DesiredPath, map[string]any{"server": "se-sto-wg-001", "requested_at": nowISO(), "request_id": requestID})
	page := h.get("/", "", nil).Body
	mustContain(t, page,
		`<details class="country is-current" id="country-2" data-country="Sweden" data-search="sweden stockholm wg-001" data-loaded="1" open>`,
		`value="se-sto-wg-001" class="relay is-current"`,
		`<details class="country" id="country-1" data-country="Germany" data-search="germany berlin wg-002"><summary>`,
		`<a href="/?country=Germany#country-1">List the 1 servers in Germany</a>`)
	mustNotContain(t, page, `value="de-ber-wg-002"`)
	// The embed lists it closed and as a summary, as it kept it closed before.
	embed := h.get("/embed", "", nil).Body
	mustContain(t, embed, `<a href="/embed?country=Sweden#country-2">`)
	mustNotContain(t, embed, `name="server" value="se-sto-wg-001"`)
}

func TestServersEndpointNamesTheExitAndItsListedProvider(t *testing.T) {
	m := newMulti(t)
	mustContain(t, m.get("/?exit=home", "", nil).Body, `<a href="/?country=Sweden&amp;exit=home#country-1">`)
	if a := m.get("/api/servers?exit=home&country=Sweden", "", nil); a.Status != 200 || !strings.Contains(a.Body, `value=\"se-sto-wg-001\"`) {
		t.Fatalf("home: %d %s", a.Status, a.Body)
	}
	if a := m.get("/api/servers?exit=nope&country=Sweden", "", nil); a.Status != 404 {
		t.Fatalf("unknown exit: %d", a.Status)
	}

	p := newProviderSet(t)
	mustWrite(t, p.both.ResultPath, multiRecord("mullvad", p.both.Providers, nil))
	mustContain(t, p.get("/?exit=both&provider=mullvad", "", nil).Body,
		`<a href="/?country=Sweden&amp;exit=both&amp;provider=mullvad#country-1">`)
	if a := p.get("/api/servers?exit=both&provider=mullvad&country=Sweden", "", nil); a.Status != 200 || !strings.Contains(a.Body, `se-sto-wg-001`) {
		t.Fatalf("both, mullvad: %d %s", a.Status, a.Body)
	}
}
