package panel

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/irashack/molebridge/internal/countries"
	"github.com/irashack/molebridge/internal/panel/pystr"
	"github.com/irashack/molebridge/internal/providers"
	"github.com/irashack/molebridge/internal/state"
	"github.com/irashack/molebridge/internal/validate"
	"github.com/irashack/molebridge/internal/verdict"
)

// Page rendering, ported from app.py. The HTML is built by hand with the
// escaping Python's html.escape does (pystr.Escape), so a page is the bytes
// the Python panel wrote for the same inputs, apart from the order in which
// the relay catalogue is walked (see the comment on sortedNames).

var esc = pystr.Escape

// staticTypes are the files /static/ serves, and their content types.
var staticTypes = []struct{ name, contentType string }{
	{"panel.css", "text/css; charset=utf-8"},
	{"panel.js", "text/javascript; charset=utf-8"},
	{"JetBrainsMono-Regular.woff2", "font/woff2"},
	{"apple-touch-icon.png", "image/png"},
	{"icon-192.png", "image/png"},
	{"icon-512.png", "image/png"},
	{"icon-maskable-512.png", "image/png"},
	{"favicon.svg", "image/svg+xml"},
	{"favicon-32.png", "image/png"},
}

// fill substitutes «name» markers in a template. A marker without a value
// is a programming error.
func fill(template string, pairs ...string) string {
	var b strings.Builder
	rest := template
	for {
		open := strings.Index(rest, "«")
		if open < 0 {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:open])
		rest = rest[open+len("«"):]
		closeAt := strings.Index(rest, "»")
		if closeAt < 0 {
			panic("panel: unterminated marker in template")
		}
		name := rest[:closeAt]
		rest = rest[closeAt+len("»"):]
		found := false
		for i := 0; i+1 < len(pairs); i += 2 {
			if pairs[i] == name {
				b.WriteString(pairs[i+1])
				found = true
				break
			}
		}
		if !found {
			panic("panel: template marker without a value: " + name)
		}
	}
}

// pyStr is str(value) for decoded JSON.
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return "False"
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		if t == float64(int64(t)) && t < 1e16 && t > -1e16 {
			return strconv.FormatFloat(t, 'f', 1, 64)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

// orEmpty is `str(x or ”)` for decoded JSON: the empty string for anything
// falsy.
func orEmpty(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if !t {
			return ""
		}
	case int64:
		if t == 0 {
			return ""
		}
	case float64:
		if t == 0 {
			return ""
		}
	case map[string]any:
		if len(t) == 0 {
			return ""
		}
	case []any:
		if len(t) == 0 {
			return ""
		}
	}
	return pyStr(v)
}

// placeCode is the code a flag comes from: the catalogue's location code, or
// for a list that names countries only (gluetun's) the country's ISO code.
func placeCode(info *providers.Relay) string {
	if info.LocationCode != "" {
		return info.LocationCode
	}
	code, _ := countries.CodeFor(info.Country)
	return code
}

// flagEmoji is the regional-indicator flag of a location code such as
// "se-sto".
func flagEmoji(locationCode string) string {
	runes := []rune(locationCode)
	if len(runes) > 2 {
		runes = runes[:2]
	}
	code := []rune(strings.ToUpper(string(runes)))
	if len(code) != 2 {
		return ""
	}
	var b strings.Builder
	for _, c := range code {
		if c < 'A' || c > 'Z' {
			return ""
		}
		b.WriteRune(0x1F1E6 + c - 'A')
	}
	return b.String()
}

func relayLabel(spec *providers.Provider, hostname string) string { return spec.ChipLabel(hostname) }

func relayDetails(spec *providers.Provider, info *providers.Relay) string { return spec.Details(info) }

// relayAttributes is data-owned/data-stboot and the like, for the filters,
// only when the catalogue knows.
func relayAttributes(spec *providers.Provider, info *providers.Relay) string {
	var b strings.Builder
	for _, f := range spec.Filters {
		if value, present := info.Flag(f.Attribute); present {
			flag := "0"
			if value {
				flag = "1"
			}
			fmt.Fprintf(&b, ` data-%s="%s"`, f.Attribute, flag)
		}
	}
	return b.String()
}

// relayBadges are badges such as "PF" or "virtual" for what the catalogue
// says is true.
func relayBadges(spec *providers.Provider, info *providers.Relay) string {
	var b strings.Builder
	for _, badge := range spec.Badges {
		if value, present := info.Flag(badge.Attribute); present && value {
			fmt.Fprintf(&b, `<span class="badge" title="%s">%s</span>`, badge.Title, badge.Text)
		}
	}
	return b.String()
}

func relayTitle(spec *providers.Provider, hostname string, info *providers.Relay) string {
	if details := relayDetails(spec, info); details != "" {
		return hostname + " · " + details
	}
	return hostname
}

// relayData is the short label and summary the page script shows for a server
// outside its chip (Saved, Fastest, the current exit).
func relayData(spec *providers.Provider, hostname string, info *providers.Relay) string {
	return fmt.Sprintf(` data-label="%s" data-details="%s"`, esc(relayLabel(spec, hostname)), esc(relayDetails(spec, info)))
}

// field is _field: a member of a decoded object as escaped text, or the
// default when the object is empty or the member is null or absent.
func field(container map[string]any, key, fallback string) string {
	if len(container) == 0 {
		return fallback
	}
	value, present := container[key]
	if !present || value == nil {
		return fallback
	}
	return esc(pyStr(value))
}

// sortedNames lists a catalogue's names in order. Python walked the
// snapshot's own member order for the few places that depend on it (the
// word order of a data-search attribute); the decoded Go object has none, so
// names are taken in sorted order throughout.
func sortedNames(relays *providers.Entries) []string {
	names := relays.Names()
	sort.Strings(names)
	return names
}

func (s *Settings) colorScheme() string {
	if s.Theme == "auto" {
		return "dark light"
	}
	return s.Theme
}

// themeColorMeta is theme_color_meta.
func (s *Settings) themeColorMeta(provider string) string {
	dark, light := themeColor, themeColorLight
	if s.Style == "provider" {
		dark, light = providers.BrandThemeDark, providers.BrandThemeLight
		if spec, ok := providers.Lookup(provider); ok {
			dark, light = spec.ThemeColors[0], spec.ThemeColors[1]
		}
	}
	if s.Theme == "auto" {
		return `<meta name="theme-color" content="` + dark + `" media="(prefers-color-scheme: dark)">` + "\n" +
			`<meta name="theme-color" content="` + light + `" media="(prefers-color-scheme: light)">`
	}
	if s.Theme == "light" {
		return `<meta name="theme-color" content="` + light + `">`
	}
	return `<meta name="theme-color" content="` + dark + `">`
}

const (
	themeColor      = "#232638"
	themeColorLight = "#eff1f5"
)

// regionRows is a flat list of regions, one row each: how PIA presents its
// locations.
func regionRows(spec *providers.Provider, relays *providers.Entries, desiredServer string) string {
	type row struct {
		country, city, hostname string
		info                    *providers.Relay
	}
	var order []row
	relays.Each(func(hostname string, info *providers.Relay) bool {
		order = append(order, row{info.Country, info.City, hostname, info})
		return true
	})
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if x, y := strings.ToLower(a.country), strings.ToLower(b.country); x != y {
			return x < y
		}
		if x, y := strings.ToLower(a.city), strings.ToLower(b.city); x != y {
			return x < y
		}
		return a.hostname < b.hostname
	})
	var rows strings.Builder
	for _, r := range order {
		hn := esc(r.hostname)
		flag := flagEmoji(placeCode(r.info))
		current := ""
		if r.hostname == desiredServer {
			current = " is-current"
		}
		countryHTML := ""
		if r.country != r.city {
			countryHTML = ` <span class="subdue region-country">` + esc(r.country) + `</span>`
		}
		rows.WriteString(`<button type="submit" name="server" value="` + hn + `" class="relay region` + current + `" ` +
			`data-host="` + hn + `" data-city="` + esc(r.city) + `" data-country="` + esc(r.country) + `" ` +
			`data-flag="` + flag + `"` + relayAttributes(spec, r.info) + relayData(spec, r.hostname, r.info) + ` ` +
			`data-search="` + esc(strings.ToLower(r.country+" "+r.city+" "+r.hostname)) + `" ` +
			`title="` + esc(relayTitle(spec, r.hostname, r.info)) + `">` +
			`<span class="flag">` + flag + `</span>` +
			`<span class="region-place"><span class="relay-name">` + esc(r.city) + `</span>` + countryHTML + `</span>` +
			relayBadges(spec, r.info) + `<span class="region-action" data-arm-text></span><span class="ms" data-ms></span></button>`)
	}
	if rows.Len() == 0 {
		return `<p class="subdue">No relays available.</p>`
	}
	return `<div class="regions">` + rows.String() + `</div>`
}

// treeOptions say which countries the first page lists whole. Every other
// country is its summary only: the page script fetches its servers when it
// is opened (/api/servers), and without the script a link opens the page
// with that country whole (?country=), so a catalogue of thousands of
// servers doesn't put thousands of buttons into the first page.
type treeOptions struct {
	embed bool
	// country is the one named with ?country=, listed whole and open.
	country string
	// link is the address of the page with one country listed whole.
	link func(country string) string
}

// countryGroups is a catalogue by country, then city, each city's servers
// sorted.
func countryGroups(relays *providers.Entries) (grouped map[string]map[string][]string, codes map[string]string) {
	grouped = map[string]map[string][]string{}
	codes = map[string]string{}
	for _, hostname := range sortedNames(relays) {
		info, _ := relays.Get(hostname)
		if grouped[info.Country] == nil {
			grouped[info.Country] = map[string][]string{}
		}
		grouped[info.Country][info.City] = append(grouped[info.Country][info.City], hostname)
		if _, seen := codes[info.Country]; !seen {
			codes[info.Country] = placeCode(info)
		}
	}
	return grouped, codes
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// countryCities is one country's cities and relay chips, the body of its
// <details>: in the first page for a country listed whole, and the answer
// of /api/servers?country=.
func countryCities(spec *providers.Provider, relays *providers.Entries, country string, cities map[string][]string, desiredServer string) string {
	var cityHTML strings.Builder
	for _, city := range sortedKeys(cities) {
		var chips strings.Builder
		for _, hostname := range cities[city] {
			hn := esc(hostname)
			current := ""
			if hostname == desiredServer {
				current = " is-current"
			}
			info, _ := relays.Get(hostname)
			chips.WriteString(`<button type="submit" name="server" value="` + hn + `" class="relay` + current + `" ` +
				`data-host="` + hn + `" data-city="` + esc(city) + `" data-country="` + esc(country) + `" ` +
				`data-flag="` + flagEmoji(placeCode(info)) + `"` + relayAttributes(spec, info) +
				relayData(spec, hostname, info) + ` ` +
				`title="` + esc(relayTitle(spec, hostname, info)) + `">` +
				`<span class="relay-name" data-arm-text>` + esc(relayLabel(spec, hostname)) + `</span>` +
				relayBadges(spec, info) + `<span class="ms" data-ms></span></button>`)
		}
		cityTerms := append([]string{country, city}, cities[city]...)
		cityHTML.WriteString(`<div class="city" data-search="` + esc(strings.ToLower(strings.Join(cityTerms, " "))) + `">` +
			`<div class="city-name">` + esc(city) + `<span class="ms" data-city-ms></span></div>` +
			`<div class="relays">` + chips.String() + `</div></div>`)
	}
	return cityHTML.String()
}

// countryTree is countries, then cities, then relay chips: how Mullvad
// presents its locations. It returns the HTML and the number of countries.
// Only the countries treeOptions names are listed whole; the current
// server's is one of them, open, when it has at most maxCountryProbes
// servers (and the page isn't the embed).
func countryTree(spec *providers.Provider, relays *providers.Entries, desiredServer string, opt treeOptions) (string, int) {
	grouped, codes := countryGroups(relays)
	var out strings.Builder
	for index, country := range sortedKeys(grouped) {
		cities := grouped[country]
		cityNames := sortedKeys(cities)
		count := 0
		isCurrent := false
		// What a search matches before the servers are fetched: the
		// country, its cities and its servers' short names.
		terms := []string{country}
		terms = append(terms, cityNames...)
		// A filter hides a country none of whose servers has the attribute.
		has := map[string]bool{}
		for _, city := range cityNames {
			for _, h := range cities[city] {
				count++
				if h == desiredServer {
					isCurrent = true
				}
				terms = append(terms, relayLabel(spec, h))
				info, _ := relays.Get(h)
				for _, f := range spec.Filters {
					if value, present := info.Flag(f.Attribute); present && value {
						has[f.Attribute] = true
					}
				}
			}
		}
		noun := "cities"
		if len(cities) == 1 {
			noun = "city"
		}
		citiesLabel := fmt.Sprintf("%d %s", len(cities), noun)
		whole := country == opt.country || (isCurrent && !opt.embed && count <= maxCountryProbes)
		currentClass, open, loaded := "", "", ""
		if isCurrent {
			currentClass = " is-current"
		}
		if whole && (country == opt.country || !opt.embed) {
			open = " open"
		}
		id := "country-" + strconv.Itoa(index+1)
		var body string
		if whole {
			loaded = ` data-loaded="1"`
			body = countryCities(spec, relays, country, cities, desiredServer)
		} else {
			body = `<p class="country-more"><a href="` + esc(opt.link(country)) + `#` + id + `">List the ` +
				strconv.Itoa(count) + ` servers in ` + esc(country) + `</a></p>`
		}
		var attrs strings.Builder
		for _, f := range spec.Filters {
			if has[f.Attribute] {
				fmt.Fprintf(&attrs, ` data-%s="1"`, f.Attribute)
			}
		}
		out.WriteString(`<details class="country` + currentClass + `" id="` + id + `" data-country="` + esc(country) + `" ` +
			`data-search="` + esc(strings.ToLower(strings.Join(terms, " "))) + `"` + attrs.String() + loaded + open + `>` +
			`<summary><span class="flag">` + flagEmoji(codes[country]) + `</span>` +
			`<span class="country-name">` + esc(country) + `</span>` +
			`<span class="subdue country-meta">` + citiesLabel + ` · ` + strconv.Itoa(count) + `</span>` +
			`<span class="ms" data-country-ms></span></summary>` +
			`<div class="cities">` + body + `</div></details>`)
	}
	html := out.String()
	if html == "" {
		html = `<p class="subdue">No relays available.</p>`
	}
	return `<div class="countries">` + html + `</div>`, len(grouped)
}

// serverInfo is what the page script shows for a server outside its chip
// (Saved, Fastest, the current exit), for a server whose country it hasn't
// fetched: the page's data-servers and /api/latency's `servers`.
func serverInfo(spec *providers.Provider, hostname string, info *providers.Relay) validate.Obj {
	return validate.Members("label", relayLabel(spec, hostname), "details", relayDetails(spec, info),
		"city", info.City, "country", info.Country, "flag", flagEmoji(placeCode(info)))
}

// placeCount is the number of distinct places (country and city) in a
// catalogue: how many rows the Fastest list can have.
func placeCount(relays *providers.Entries) int {
	places := map[[2]string]bool{}
	relays.Each(func(_ string, info *providers.Relay) bool {
		places[[2]string{info.Country, info.City}] = true
		return true
	})
	return len(places)
}

// providerCSS is the provider style a page or tab takes: every gluetun entry
// takes gluetun's.
func providerCSS(provider string) string {
	if spec, ok := providers.Lookup(provider); ok {
		return spec.CSSID()
	}
	return provider
}

// providerAccent is a data-accent attribute naming the provider whose colour
// accents that style, as for a gluetun entry ("mullvad" through gluetun), or
// nothing.
func providerAccent(provider string) string {
	if spec, ok := providers.Lookup(provider); ok && spec.Accent != "" {
		return ` data-accent="` + esc(spec.Accent) + `"`
	}
	return ""
}

// providerNote is a short note after the provider's label, such as "via
// gluetun".
func providerNote(provider string) string {
	if spec, ok := providers.Lookup(provider); ok && spec.Note != "" {
		return ` <span class="provider-note">` + esc(spec.Note) + `</span>`
	}
	return ""
}

// serverListUpdate is the gluetun applier's one refresh of gluetun's server
// list after it starts.
var serverListUpdate = map[string]string{
	"updating":                   "; updating server list",
	"failed":                     "; server list update failed",
	"waiting-for-tunnel":         "; server list update waits for gluetun's tunnel",
	"waiting-for-vpn":            "; server list update waits for gluetun's VPN",
	"waiting-for-control-server": "; server list update waits for gluetun's control server",
	"waiting-to-retry":           "; server list update failed, retrying",
}

// catalogueAgeText is "fetched <time>", and for a list read from gluetun the
// date of gluetun's provider data, which is what says how current it is.
func catalogueAgeText(relaysData map[string]any, fetchedAt string, now time.Time) string {
	data, isString := relaysData["data_timestamp"].(string)
	if relaysData == nil || relaysData["source"] != "gluetun" || !isString {
		return "fetched " + fetchedAt
	}
	age, ok := state.AgeSeconds(data, now)
	stale := ""
	if !ok || age > providers.GluetunDataStaleSec {
		stale = " (stale: older than 30 days)"
	}
	return "read " + fetchedAt + "; gluetun data from " + esc(data) + stale
}

// ExitSummary is what an exit tab shows: name, provider, state and where it
// exits.
type ExitSummary struct {
	ID       string
	Label    string
	Provider string
	State    string
	Status   string
	Place    string
	// Backup: connected through an automatic failover's backup.
	Backup bool
}

// brandMark is Molebridge's mark for the masthead, from
// docs/assets/brand/mark-parts.svg with its colours moved to classes, so the
// stylesheet can follow the theme: the arch, the circuit line with its end
// nodes, and the mole between them.
const brandMark = `<svg class="brand-mark" viewBox="0 0 800 430" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` +
	`<g class="mk-arch"><path d="m166 327v-87c0-131 105-208 234-208s234 77 234 208v87" class="mk-teal" stroke-width="48"/></g>` +
	`<g class="mk-circuit-line"><path d="m94 384h612" class="mk-ink-line" stroke-width="12"/></g>` +
	`<g class="mk-node-left"><circle cx="75" cy="384" r="25" class="mk-ink-line" stroke-width="13"/></g>` +
	`<g class="mk-node-right"><circle cx="725" cy="384" r="25" class="mk-ink-line" stroke-width="13"/></g>` +
	`<g class="mk-mole"><path d="m181 357c44-29 63-76 100-144 32-59 86-88 144-85 44 2 78 21 102 51" class="mk-ink-line" stroke-width="15"/><path d="m518 194c22-14 49-13 70 4 17 13 12 35-2 54-14 23-30 40-49 35s-31-21-49-29" class="mk-ink"/><circle cx="580" cy="207" r="19" class="mk-ink-dot" stroke-width="6"/><path d="m569 205c4-8 12-11 19-7" class="mk-bg-line" stroke-width="5"/><path d="m518 243-47 4m44 10-52 14m53 0-38 21" class="mk-ink-line" stroke-width="5"/></g>` +
	`<g class="mk-mole-eye"><path d="m399 210q18-23 37 0" class="mk-ink-line" stroke-width="10"/></g>` +
	`<g class="mk-paws mk-ink"><path d="m286 376c-9-22 0-41 19-47 25-10 48 7 55 25 9 21 13 41 2 48-13 9-21-7-27-25 6 26-8 33-19 23l-11-21c8 26-6 30-18 18-8-9-8-14-1-21z"/><path d="m478 376c-11-24 3-42 24-48 24-7 45 8 53 26 8 19 13 41 2 48-13 10-22-6-25-24 4 27-11 31-22 21l-10-19c6 24-10 28-19 17-6-10-6-15-3-21z"/></g>` +
	`</svg>`

// exitTabs is the Switchyard's exit picker: one tab per exit, with its
// provider's arch, its state and, when connected, where it exits.
// tabPlace is a tab's place, with "backup" beside it while the exit runs
// an automatic failover's backup (panel.js paintTab says the same).
func tabPlace(place string, backup bool) string {
	if !backup {
		return place
	}
	if place == "" {
		return text.Failover.Tag
	}
	return place + " · " + text.Failover.Tag
}

func exitTabs(summaries []ExitSummary, currentID string, embed bool) string {
	base := "/"
	if embed {
		base = "/embed"
	}
	var links strings.Builder
	for index, summary := range summaries {
		selected, current := "", ""
		if summary.ID == currentID {
			selected, current = " is-selected", ` aria-current="page"`
		}
		place := `<span class="exit-place" data-exit-place>` + esc(tabPlace(summary.Place, summary.Backup)) + `</span>`
		links.WriteString(`<a class="exit-tab` + selected + `" href="` + base + `?exit=` + esc(summary.ID) + `" ` +
			`data-exit="` + esc(summary.ID) + `" data-provider="` + esc(providerCSS(summary.Provider)) + `"` + providerAccent(summary.Provider) + ` ` +
			`title="` + esc(summary.Label) + `"` + current + `>` +
			`<span class="exit-track" aria-hidden="true">` + esc(fmt.Sprintf("%02d", index+1)) + `</span>` +
			`<svg class="exit-arch" viewBox="0 0 40 24" fill="none" aria-hidden="true">` +
			`<path class="arch-outer" d="M1 24V18a19 19 0 0 1 38 0v6"/>` +
			`<path class="arch" d="M5 24V18a15 15 0 0 1 30 0v6" pathLength="1"/></svg>` +
			`<span class="exit-label">` + esc(summary.Label) + providerNote(summary.Provider) + `</span>` + place +
			`<span class="exit-health">` +
			`<span class="exit-dot dot-` + esc(summary.State) + `" data-exit-dot aria-hidden="true"></span>` +
			`<span data-exit-status>` + esc(summary.Status) + `</span></span></a>`)
	}
	return `<nav class="exit-tabs" aria-label="Exits">` + links.String() + `</nav>`
}

// portForwardProvider is the provider whose fields (the forwarded port) a
// multi-provider exit's page shows only while it is active.
const portForwardProvider = "pia"

// providerLine is a multi-provider exit's status line: the verdict's label
// with the provider and the server, "Connected: PIA, us_chicago"; only the
// label while nothing says which provider the exit is on. panel.js
// providerLine says the same.
func providerLine(label, providerLabel, server string) string {
	if label != "" {
		label = strings.ToUpper(label[:1]) + label[1:]
	}
	if providerLabel == "" {
		return label
	}
	if server == "" {
		return label + ": " + providerLabel
	}
	return label + ": " + providerLabel + ", " + server
}

// providerSwitch is a multi-provider exit's provider switch, above the
// server list: a link per provider, the listed one selected and the one in
// use (inUse, "" when unknown) marked. Listing another provider than the one
// in use, it says before anything is posted that picking a server moves
// every device on the exit to that provider.
func providerSwitch(ex Exit, listed, inUse string, embed bool) string {
	base := "/"
	if embed {
		base = "/embed"
	}
	var tabs strings.Builder
	for _, id := range ex.Providers {
		spec, _ := providers.Lookup(id)
		query := "?provider=" + esc(id)
		if ex.ID != "" {
			query = "?exit=" + esc(ex.ID) + "&amp;provider=" + esc(id)
		}
		selected, current := "", ""
		if id == listed {
			selected, current = " is-selected", ` aria-current="page"`
		}
		mark := ""
		if id == inUse {
			mark = ` <span class="provider-in-use">in use</span>`
		}
		tabs.WriteString(`<a class="provider-tab` + selected + `" href="` + base + query + `" data-provider-tab="` + esc(id) + `" ` +
			`data-provider="` + esc(spec.CSSID()) + `"` + current + `>` + esc(spec.Label) + mark + `</a>`)
	}
	out := "\n    " + `<nav class="provider-switch" aria-label="Providers">` + tabs.String() + `</nav>`
	if listed != inUse {
		to, _ := providers.Lookup(listed)
		warning := "Picking a " + to.Label + " server moves every device on this exit to " + to.Label + "."
		if from, ok := providers.Lookup(inUse); ok {
			warning = "Picking a " + to.Label + " server moves every device on this exit from " + from.Label + " to " + to.Label + "."
		}
		out += "\n    " + `<p class="note provider-warning" data-provider-warning>` + esc(warning) + `</p>`
	}
	return out
}

// IndexPage is what renderIndex draws one exit's page from.
type IndexPage struct {
	Exit   Exit
	Status ExitStatus
	// Relays are the validated catalogue; RelaysData is the snapshot it came
	// from (nil when there is none), for the fetch time and gluetun's data date.
	Relays     *providers.Entries
	RelaysData map[string]any
	FetchError string
	FetchErrAt string
	CSRFToken  string
	Embed      bool
	Exits      []ExitSummary
	User       *string // the signed-in name, nil without sign-in
	ShowHome   bool
	// On a multi-provider exit: the provider whose servers Relays lists, the
	// provider of the server the current view shows (shownProvider), and
	// that provider's catalogue. Empty (and nil) on a single-provider exit,
	// whose page is its one provider's.
	ListedProvider string
	ShownProvider  string
	ShownRelays    *providers.Entries
	// Country is the one ?country= names, listed whole and open: the
	// script-free way to a country's servers.
	Country string
}

// renderIndex is render_index_html: the page for one exit.
func (s *Server) renderIndex(p IndexPage) string {
	ex := p.Exit
	// provider dresses the page; spec is the listed provider's, for the
	// layout, the filters and server names. They differ only on a
	// multi-provider exit whose page lists another provider than the one in
	// use.
	provider, listed := ex.Provider, ex.Provider
	multiProvider := ex.Multi()
	if multiProvider {
		if p.ShownProvider != "" {
			provider = p.ShownProvider
		}
		if p.ListedProvider != "" {
			listed = p.ListedProvider
		}
	}
	spec, _ := providers.Lookup(listed)
	pageSpec, _ := providers.Lookup(provider)
	status := p.Status
	v := status.Verdict
	view := describe(s.exitView(ex, v), status.Result)
	state, sidecar := v.State, ex.Kind == "sidecar"
	desired := status.Desired
	result := status.Result
	configured, isConfigured := v.ConfiguredServer, v.ConfiguredServer != ""
	query := ""
	if ex.ID != "" {
		query = "?exit=" + esc(ex.ID)
	}
	embed := p.Embed

	relays := p.Relays
	if relays == nil {
		relays = providers.NewEntries()
	}
	fetchedAt := "never"
	if p.RelaysData != nil {
		if value, present := p.RelaysData["fetched_at"]; present {
			fetchedAt = esc(pyStr(value))
		}
	}

	desiredServer := configured
	if !isConfigured {
		desiredServer = orEmpty(desired["server"])
	}
	// listDesired is the requested server as the listed provider's list marks
	// it: on a multi-provider exit, only in its own provider's list.
	listDesired := desiredServer
	currentRelays := relays
	// lineProvider is the provider the status line names, "" while nothing
	// says which provider the exit is on.
	lineProvider := ""
	if multiProvider {
		desiredProvider := requestProvider(ex, desired)
		if desiredProvider == "" {
			desiredProvider = recordProvider(ex, result)
		}
		if isConfigured {
			desiredProvider = ""
			if lockProvider, server, ok := verdict.SplitTarget(configured, ex.Providers); ok {
				desiredProvider, desiredServer = lockProvider, server
			}
		}
		if desiredProvider != listed {
			listDesired = ""
		}
		if p.ShownRelays != nil {
			currentRelays = p.ShownRelays
		}
		if isConfigured || recordProvider(ex, result) != "" || (state == "applying" && requestProvider(ex, desired) != "") {
			lineProvider = provider
		}
	}
	resultServer := orEmpty(result["server"])
	displayServer := resultServer
	if state == "applying" {
		displayServer = desiredServer
	}
	currentInfo, haveInfo := currentRelays.Get(displayServer)

	var currentPlace, currentFlag string
	switch {
	case haveInfo:
		currentPlace = `<span class="current-city">` + esc(currentInfo.City) + `</span>` +
			`<span class="current-country"><span class="place-comma">, </span>` +
			esc(currentInfo.Country) + `</span>`
		currentFlag = flagEmoji(placeCode(currentInfo))
		if currentFlag == "" {
			currentFlag = "🌐"
		}
	case displayServer != "":
		currentPlace, currentFlag = esc(displayServer), ""
	default:
		currentPlace, currentFlag = "Awaiting verified server", ""
	}

	notes := ""
	if state == "applying" && resultServer != "" && resultServer != desiredServer {
		notes = `<p class="note">Leaving ` + esc(resultServer) + `. ` + esc(text.Drop[ex.Kind]) + `</p>`
	}
	retry := ""
	if !isConfigured && state == "failed" && relays.Has(listDesired) {
		// Explicit form ownership also keeps retry working without JS.
		retry = ` <button type="submit" form="select-form" name="server" value="` + esc(desiredServer) + `" ` +
			`class="relay-switch" data-retry>Retry</button>`
	}
	if view.Note != "" {
		upcoming := ""
		if view.Next != "" {
			upcoming = `<br><span class="subdue small" data-next>` + esc(view.Next) + `</span>`
		}
		notes = `<p class="note note-negative">` + esc(view.Note) + retry + upcoming + `</p>`
	}
	if view.Moved != "" {
		notes += `<p class="note" data-moved>` + esc(view.Moved) + `</p>`
	}
	if view.Failover != "" {
		notes += `<p class="note" data-failover>` + esc(view.Failover) + `</p>`
	}

	token := esc(p.CSRFToken)
	var locationsHTML, locationsCount, placeholder string
	if spec.Layout == "regions" {
		locationsHTML = regionRows(spec, relays, listDesired)
		noun := "regions"
		if relays.Len() == 1 {
			noun = "region"
		}
		locationsCount = fmt.Sprintf("%d %s", relays.Len(), noun)
		placeholder = "Filter region or country…"
	} else {
		var countryCount int
		base := "/"
		if embed {
			base = "/embed"
		}
		link := func(country string) string {
			params := url.Values{}
			if ex.ID != "" {
				params.Set("exit", ex.ID)
			}
			if multiProvider {
				params.Set("provider", listed)
			}
			params.Set("country", country)
			return base + "?" + params.Encode()
		}
		locationsHTML, countryCount = countryTree(spec, relays, listDesired, treeOptions{embed: embed, country: p.Country, link: link})
		locationsCount = fmt.Sprintf("%d countries", countryCount)
		placeholder = "Filter country, city or relay…"
	}

	var filterButtons strings.Builder
	for _, f := range spec.Filters {
		// Only where it would narrow the list: some relays have it, some do not.
		some, notAll := false, false
		relays.Each(func(_ string, info *providers.Relay) bool {
			if value, present := info.Flag(f.Attribute); present && value {
				some = true
			} else {
				notAll = true
			}
			return true
		})
		if some && notAll {
			filterButtons.WriteString(`<button type="button" class="filter-chip" data-attr-filter="` + f.Attribute + `" aria-pressed="false">` + f.Label + `</button>`)
		}
	}
	filtersToggle, filtersRow := "", ""
	if filterButtons.Len() > 0 {
		filtersToggle = `<button type="button" class="link-button small" data-filters-toggle ` +
			`aria-expanded="false" aria-controls="relay-filters" hidden>Filters</button>`
		filtersRow = `<div class="filter-row" id="relay-filters" hidden>` + filterButtons.String() + `</div>`
	}
	currentDetails := ""
	if haveInfo {
		currentDetails = relayDetails(pageSpec, currentInfo)
	}
	forwardRow := ""
	// Only a provider with port forwarding (PIA) reports it, and on a
	// multi-provider exit only while that provider is active.
	if result["port_forward"] == true && (!multiProvider || recordProvider(ex, result) == portForwardProvider) {
		forwardRow = "\n        <dt>Forwarded port</dt><dd data-f=\"forwarded_port\">" + esc(view.Forwarded) + `</dd>`
	}
	// Every check, as the verdict states it; only `pass` reads as passed.
	var checkRows strings.Builder
	for _, check := range view.Checks {
		checkRows.WriteString("\n        <dt>" + esc(check.Label) + `</dt><dd data-check="` + esc(check.Name) +
			`" data-check-state="` + esc(check.State) + `">` + esc(check.Text) + `</dd>`)
	}

	errorHTML := ""
	if p.FetchError != "" {
		at := p.FetchErrAt
		if at == "" {
			at = "unknown"
		}
		errorHTML = `<p class="note note-negative">Relay refresh error: ` + esc(p.FetchError) + ` (at ` + esc(at) + `)</p>`
	}

	versions := s.versions
	returnTo := ""
	if embed {
		returnTo = "embed"
	}
	homeLink := ""
	if p.ShowHome && (strings.HasPrefix(s.Settings.HomeURL, "https://") || strings.HasPrefix(s.Settings.HomeURL, "http://")) {
		homeLink = `<a class="subdue back-link" href="` + esc(s.Settings.HomeURL) + `" target="_top">` +
			`← ` + esc(s.Settings.HomeLabel) + `</a>`
	}
	account := ""
	if p.User != nil {
		// Signing out needs the same CSRF token as a switch.
		account = `<form method="post" action="/logout" class="account">` +
			`<input type="hidden" name="csrf_token" value="` + esc(p.CSRFToken) + `">` +
			`<span class="subdue small account-name">` + esc(*p.User) + `</span>` +
			`<button type="submit" class="link-button small">Sign out</button></form>`
	}
	heading := ""
	if !embed {
		kicker := "Molebridge / exit control"
		if sidecar {
			kicker = "Molebridge / tunnel control"
		}
		heading = `<header class="page-header"><div class="brand">` +
			brandMark + `<div><span class="brand-kicker">` + esc(kicker) + `</span>` +
			`<h1>` + esc(s.Settings.Title) + `</h1></div></div><div class="header-side">` + account + homeLink + `</div></header>`
	}
	tabs := ""
	if len(p.Exits) > 1 {
		tabs = exitTabs(p.Exits, ex.ID, embed)
	}
	openLink := ""
	if embed {
		openLink = `<a class="subdue small" href="/` + query + `" target="_blank" rel="noopener">Open panel ↗</a>`
	}
	noun := "exit"
	if sidecar {
		noun = "tunnel"
	}
	currentHeading := "Current " + noun
	if ex.ID != "" {
		currentHeading = esc(ex.Label) + " " + noun
	}
	title := esc(s.Settings.Title)
	if tabs != "" {
		title = esc(ex.Label) + " · " + esc(s.Settings.Title)
	}

	formOpen, formClose, configuredAttr, configurationNote, pin := "", "", "", "", ""
	if !isConfigured {
		formOpen = `<form method="post" action="/select" id="select-form">` +
			`<input type="hidden" name="csrf_token" value="` + token + `">` +
			`<input type="hidden" name="return" value="` + returnTo + `">` +
			`<input type="hidden" name="exit" value="` + esc(ex.ID) + `">`
		if multiProvider {
			// The listed provider's servers are what this form offers.
			formOpen += `<input type="hidden" name="provider" value="` + esc(listed) + `">`
		}
		formClose = "</form>"
		pin = `<button type="button" class="link-button pin" data-pin aria-pressed="false" ` +
			`aria-label="Pin this server" title="Pin this server" hidden>☆</button>`
	} else {
		configuredAttr = ` data-configured="` + esc(configured) + `"`
		configurationNote = `<p class="note">Set in configuration: <strong>` + esc(configured) + `</strong>. ` +
			`Change SERVER in the exit configuration to choose another server.</p>`
	}
	switchingControls := "</div>"
	if !isConfigured {
		switcher := ""
		if multiProvider {
			switcher = providerSwitch(ex, listed, lineProvider, embed)
		}
		// Latency is timed from the panel's own host. An exit reached through
		// the network exchange may be elsewhere, so its heading says where
		// the times come from instead of naming the exit.
		hostLabel := s.Settings.HostLabel
		if ex.Network {
			hostLabel = networkHostLabel
		}
		switchingControls = fill(switchingControlsTemplate, "providerSwitch", switcher,
			"hostLabel", esc(hostLabel), "filtersToggle", filtersToggle, "locationsCount", locationsCount,
			"placeholder", esc(placeholder), "filtersRow", filtersRow, "errorHTML", errorHTML,
			"locationsHTML", locationsHTML)
	}

	multi := ""
	if tabs != "" {
		multi = "1"
	}
	bodyClass := "full"
	if embed {
		bodyClass = "embed"
	}
	timeout, ok := state_SwitchTimeout(spec.Backend)
	if !ok {
		timeout = 60
	}
	request := ""
	if value, present := desired["request_id"]; present {
		request = esc(pyStr(value))
	}
	requested := ""
	if value, present := desired["requested_at"]; present {
		requested = esc(pyStr(value))
	}
	tierNote := ""
	if !view.TunnelOnly {
		tierNote = " hidden"
	}
	dtRequested := field(desired, "requested_at", "")
	relayCount := strconv.Itoa(relays.Len())
	detailsCell := esc(currentDetails)
	if detailsCell == "" {
		detailsCell = "(unknown)"
	}
	// The exit's proxy, on the full page only; it changes nothing above.
	proxy := ""
	if ex.ProxyPath != "" && !embed {
		proxy = renderProxy(s.proxyView(ex))
	}
	displayHost := displayServer
	if displayHost == "" {
		displayHost = "—"
	}
	// A multi-provider exit's page says which providers are shown, listed
	// and in use (panel.js reloads when the shown one changes), and its
	// status line names the provider.
	multiAttrs, providerStatus := "", ""
	if multiProvider {
		foreign := ""
		if listed != lineProvider && !isConfigured {
			foreign = "1"
		}
		multiAttrs = ` data-shown-provider="` + esc(provider) + `" data-listed-provider="` + esc(listed) +
			`" data-foreign="` + foreign + `"`
		lineLabel := ""
		if lineProvider != "" {
			lineLabel = pageSpec.Label
		}
		providerStatus = "\n    " + `<p class="provider-line" data-provider-line data-provider-label="` + esc(lineLabel) + `">` +
			esc(providerLine(v.Label, lineLabel, displayServer)) + `</p>`
	}

	return fill(indexTemplate,
		"theme", s.Settings.Theme, "style", s.Settings.Style, "cssID", esc(pageSpec.CSSID()), "accent", providerAccent(provider),
		"multiAttrs", multiAttrs, "providerStatus", providerStatus,
		"colorScheme", s.Settings.colorScheme(), "themeColorMeta", s.Settings.themeColorMeta(provider),
		"shortTitle", esc(s.Settings.ShortTitle), "title", title,
		"vIcon", versions["favicon-32.png"], "vFav", versions["favicon.svg"], "vTouch", versions["apple-touch-icon.png"], "vCSS", versions["panel.css"], "vJS", versions["panel.js"],
		"bodyClass", bodyClass, "configuredAttr", configuredAttr, "layout", spec.Layout,
		"pattern", esc(spec.ServerNamePattern), "exitID", esc(ex.ID), "kind", esc(ex.Kind), "textJSON", esc(textJSON),
		"timeout", strconv.Itoa(timeout), "checked", esc(orEmpty(result["checked_at"])), "multi", multi,
		"desired", esc(desiredServer), "request", request, "requested", requested, "actual", esc(resultServer), "state", state,
		"heading", heading, "tabs", tabs, "formOpen", formOpen,
		"currentHeading", currentHeading, "providerNote", providerNote(provider), "openLink", openLink,
		"connection", esc(view.Connection), "currentFlag", currentFlag, "currentPlace", currentPlace,
		"currentHost", esc(displayHost), "currentIP", esc(view.IP), "pin", pin, "label", esc(view.Label),
		"tierText", esc(text.Tier["tunnel"]), "tierHidden", tierNote,
		"configurationNote", configurationNote, "notes", notes,
		"fStatus", esc(view.Status), "fMessage", esc(view.Message), "fEgress", esc(view.Egress), "fEgressTier", esc(view.EgressTier),
		"forwardRow", forwardRow, "checkRows", checkRows.String(), "detailsCell", detailsCell,
		"fChecked", esc(view.CheckedAt), "dtRequested", dtRequested, "relayCount", relayCount,
		"catalogueAge", catalogueAgeText(p.RelaysData, fetchedAt, s.now()),
		"serverListUpdate", serverListUpdate[orEmptyString(result["server_list_update"])],
		"proxy", proxy, "switchingControls", switchingControls, "formClose", formClose,
		"catalogue", esc(revisionOf(p.RelaysData, relays)),
		"servers", esc(knownServers(spec, relays, listDesired, resultServer, displayServer)),
		"places", strconv.Itoa(placeCount(relays)))
}

// knownServers is the page's data-servers: serverInfo for the requested,
// current and shown servers that are in the listed catalogue, whose chips
// may not be in the page.
func knownServers(spec *providers.Provider, relays *providers.Entries, hosts ...string) string {
	known := validate.Obj{}
	seen := map[string]bool{}
	for _, h := range hosts {
		info, ok := relays.Get(h)
		if h == "" || seen[h] || !ok {
			continue
		}
		seen[h] = true
		known = append(known, validate.Pair{Key: h, Value: serverInfo(spec, h, info)})
	}
	raw, err := validate.MarshalJSON(known)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func orEmptyString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// state_SwitchTimeout is state.SwitchTimeouts for a backend.
func state_SwitchTimeout(backend string) (int, bool) {
	n, ok := state.SwitchTimeouts[backend]
	return n, ok
}

// RenderMessage is render_message_page: a small page for sign-in states:
// signed out, refused, unavailable. Everything shown is fixed text or a URL
// the panel built itself.
func (s *Server) RenderMessage(heading, message string, link *[2]string, embed bool) string {
	v := s.versions
	linkHTML := ""
	if link != nil {
		// From a dashboard frame, sign-in must open at top level: issuers
		// refuse to be framed, and a frame cannot set the session cookie.
		target := ""
		if embed {
			target = ` target="_blank" rel="noopener"`
		}
		linkHTML = `<p><a class="relay-switch" href="` + esc(link[0]) + `"` + target + `>` + esc(link[1]) + `</a></p>`
	}
	bodyClass := "full"
	if embed {
		bodyClass = "embed"
	}
	return fill(messageTemplate,
		"theme", s.Settings.Theme, "style", s.Settings.Style, "colorScheme", s.Settings.colorScheme(),
		"themeColorMeta", s.Settings.themeColorMeta(""), "heading", esc(heading), "title", esc(s.Settings.Title),
		"vIcon", v["favicon-32.png"], "vFav", v["favicon.svg"], "vCSS", v["panel.css"], "bodyClass", bodyClass, "message", esc(message), "link", linkHTML)
}

// networkHostLabel ends "Fastest from …" for an exit in PANEL_NETWORK_EXITS,
// in place of PANEL_HOST_LABEL: the panel, not that exit, times the servers.
const networkHostLabel = "the panel's host"

const switchingControlsTemplate = `<section class="widget" id="saved" hidden>
  <div class="widget-header"><h2>Saved</h2></div>
  <div class="widget-content">
    <ol class="fastest-list" data-saved></ol>
  </div>
</section>

<section class="widget" id="fastest" hidden>
  <div class="widget-header"><h2>Fastest from «hostLabel»</h2><button type="button" class="link-button small" data-retest>Retest</button></div>
  <div class="widget-content">
    <ol class="fastest-list" data-fastest><li class="subdue">Measuring…</li></ol>
  </div>
</section>

</div>
<section class="widget locations-widget">
  <div class="widget-header"><h2>Locations</h2>«filtersToggle»<span class="subdue small" data-locations-count>«locationsCount»</span></div>
  <div class="widget-content">«providerSwitch»
    <input type="search" class="search" placeholder="«placeholder»" aria-label="Filter locations" data-filter autocomplete="off" hidden>
    «filtersRow»
    <div data-locations>«errorHTML»
    «locationsHTML»</div>
    <p class="empty-state" data-filter-empty role="status" hidden>No matching locations.<br><span class="subdue">Try another name or clear your filters.</span></p>
  </div>
</section>`

const indexTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="«theme»" data-style="«style»" data-provider="«cssID»"«accent»>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="«colorScheme»">
«themeColorMeta»
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="«shortTitle»">
<title>«title»</title>
<!-- An authenticating proxy needs its session cookie, which manifest fetches omit by default. -->
<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">
<link rel="icon" href="/static/favicon.svg?v=«vFav»" type="image/svg+xml">
<link rel="icon" href="/static/favicon-32.png?v=«vIcon»" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png?v=«vTouch»">
<link rel="stylesheet" href="/static/panel.css?v=«vCSS»">
<script src="/static/panel.js?v=«vJS»" defer></script>
</head>
<body class="«bodyClass»">
<main class="page"«configuredAttr» data-provider="«cssID»"«accent» data-layout="«layout»" data-server-pattern="«pattern»" data-exit="«exitID»" data-kind="«kind»" data-text="«textJSON»" data-switch-timeout="«timeout»" data-checked="«checked»" data-multi="«multi»" data-desired="«desired»" data-request="«request»" data-requested="«requested»" data-actual="«actual»" data-state="«state»" data-catalogue="«catalogue»" data-servers="«servers»" data-places="«places»"«multiAttrs»>
«heading»
«tabs»
«formOpen»
<div class="switchboard">
<div class="overview">
<section class="widget current-widget">
  <div class="widget-header"><h2>«currentHeading»«providerNote»</h2>«openLink»</div>
  <div class="widget-content current">
    <div class="connection-heading"><span class="connection-light" aria-hidden="true"></span><span data-connection-label>«connection»</span></div>«providerStatus»
    <div class="current-row">
      <span class="connection-orbit"><span class="flag flag-lg" data-current-flag>«currentFlag»</span></span>
      <div class="current-main">
        <div class="current-place" data-current-place>«currentPlace»</div>
        <div class="subdue small"><span data-current-host>«currentHost»</span> <span class="nowrap">· <span data-current-ip>«currentIP»</span> <button type="button" class="link-button copy-ip" data-copy-ip hidden>Copy</button></span></div>
      </div>
      «pin»
      <div class="current-side">
        <span class="pill pill-«state»" data-state-pill role="status" aria-live="polite">«label»</span>
        <time class="checked-ago subdue" data-checked-ago hidden></time>
        <span class="tier-note" data-tier-note title="No check by the provider itself; see Diagnostics"«tierHidden»>«tierText»</span>
        <span class="ms" data-current-ms></span>
      </div>
    </div>
    «configurationNote»
    <div data-notes>«notes»</div>
    <details class="diagnostics">
      <summary>Diagnostics</summary>
      <dl>
        <dt>Applier</dt><dd data-f="status">«fStatus»</dd>
        <dt>Message</dt><dd data-f="message">«fMessage»</dd>
        <dt>Egress</dt><dd data-f="egress">«fEgress»</dd>
        <dt>Egress confirmation</dt><dd data-f="egress_tier">«fEgressTier»</dd>«forwardRow»«checkRows»
        <dt>Server</dt><dd data-current-details>«detailsCell»</dd>
        <dt>Checked</dt><dd data-f="checked_at">«fChecked»</dd>
        <dt>Requested</dt><dd data-requested-at>«dtRequested»</dd>
        <dt>Relay list</dt><dd data-relay-list>«relayCount» relays, «catalogueAge»«serverListUpdate»</dd>
      </dl>
    </details>
  </div>
</section>
«proxy»
«switchingControls»
</div>
«formClose»
<div class="sr-only" aria-live="polite" data-announce></div>
</main>
</body>
</html>`

const messageTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="«theme»" data-style="«style»">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="«colorScheme»">
«themeColorMeta»
<title>«heading» · «title»</title>
<link rel="icon" href="/static/favicon.svg?v=«vFav»" type="image/svg+xml">
<link rel="icon" href="/static/favicon-32.png?v=«vIcon»" sizes="32x32" type="image/png">
<link rel="stylesheet" href="/static/panel.css?v=«vCSS»">
</head>
<body class="«bodyClass»">
<main class="page">
<section class="widget notice-widget">
  <div class="widget-header"><h2>«heading»</h2></div>
  <div class="widget-content"><p>«message»</p>«link»</div>
</section>
</main>
</body>
</html>`
