//go:build drill && systemrig && linux

package exit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irashack/molebridge/internal/providers"
)

// Only the last of four catalog entries answers. The busy server first
// in name order must be skipped in favor of the two light ones, in either
// order. Seed only the memory of the primary's location.
func TestSystemRigNordBackupOrder(t *testing.T) {
	t.Parallel()
	r := newSystemRig(t)
	n := r.addNord()
	var doc map[string]any
	if err := json.Unmarshal(n.served, &doc); err != nil {
		t.Fatal(err)
	}
	base := doc["servers"].([]any)[0].(map[string]any)
	base["load"] = 5
	servers := []any{base}
	name := func(i int) string { return strings.Replace(rigNordHost, "9001", fmt.Sprint(8998+i), 1) }
	for i, load := range []int{30, 95, 6} {
		var copyDoc map[string]any
		if err := json.Unmarshal(n.served, &copyDoc); err != nil {
			t.Fatal(err)
		}
		server := copyDoc["servers"].([]any)[0].(map[string]any)
		ip := fmt.Sprintf("198.51.100.%d", 200+i)
		server["hostname"], server["id"], server["load"], server["station"] = name(i), 990000+i, load, ip
		for _, e := range server["ips"].([]any) {
			e.(map[string]any)["ip"].(map[string]any)["ip"] = ip
		}
		servers = append(servers, server)
	}
	doc["servers"] = servers
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := providers.ParseNordCatalogBody(data, false)
	if err != nil || entries.Len() != 4 {
		t.Fatalf("four NordVPN servers required: %v", err)
	}
	n.served = data
	primary, _ := entries.Get(name(0))
	memory := map[string]any{"server": primary.Hostname, "city": primary.City, "country": primary.Country}
	if err := os.WriteFile(filepath.Join(r.stateDir, "applier", "location.json"), []byte(jsonText(memory)), 0600); err != nil {
		t.Fatal(err)
	}
	r.exitExtra = append(r.exitExtra, "PROVIDER=nordvpn", "EXIT_IF=nordvpn", "NB_EXTRA_IFACE_BLACKLIST=nordvpn", "SERVER="+primary.Hostname, "FAILOVER=same-city", "FAILOVER_AFTER=120", "FAILOVER_RETURN=manual")
	p := r.start()
	r.waitReady(p)
	r.connectOverlay()
	stop := make(chan struct{})
	samples := r.probeLoop(stop)
	defer func() { close(stop); <-samples }()
	r.waitRunning(p, 600*time.Second, "a verified light backup", func() bool {
		return r.verifiedOn(nordExit(), "") && failoverMember(r.result())["phase"] == "on-backup"
	})
	tried, _ := failoverMember(r.result())["tried"].([]any)
	if len(tried) == 0 || len(tried) > 2 || tried[len(tried)-1] != rigNordHost || len(tried) == 2 && tried[0] != name(2) {
		t.Fatalf("unexpected attempts %v", tried)
	}
	r.clientOn(nordExit(), 30*time.Second)
	r.leakFree("after NordVPN failover")
}
