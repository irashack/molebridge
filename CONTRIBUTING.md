# Contributing

Issues and pull requests are welcome. Molebridge has one maintainer, so
reviews happen when there's time. For a suspected vulnerability, use the
private route in [SECURITY.md](SECURITY.md), not an issue.

## Ground rules

The project's rules are in [AGENTS.md](AGENTS.md); they apply to people as
much as to coding agents. Two matter most for a pull request. First, changes
to routing, the tunnel config, Compose networking or the exit need the
live checks in [verification](docs/verification.md), because CI can't tell
you that a real client fails closed. Second, update the docs your change
affects in the same pull request.

A change to anything [compatibility](docs/compatibility.md) lists (the status
record, the state files, the settings and their defaults, the Compose service
names, the routing contract's priorities, the exit codes, `/api/status` and
`/readyz`) follows its deprecation policy, and its changelog entry says so.

## Where things are

Molebridge is one Go module, `github.com/irashack/molebridge`, Go 1.27 (the
Dockerfile and CI build with Go 1.27.4). It uses the standard library
wherever it reaches, plus the short list in `vendor/modules.txt` (netlink,
WireGuard control, nftables), which is vendored and committed. A new module needs
a reason in the commit message and an update of `THIRD_PARTY.md` (see below).

- `cmd/molebridge/`: the one binary. The first argument is the role (`exit`,
  `panel`, `health`, `status`, `check-config`, `prepare-config`, `nordvpn-key`,
  `gluetun-auth`, `gluetun-post-rules`, `gluetun-preflight`, `fix-blacklist`,
  `port-sync`, `proxy`, `exchange`, `init`, `version`); each is in a
  `role_*.go` file (the gluetun tools share `role_gluetun.go`).
- `internal/exit/`: the exit container's process: the supervisor, the worker, the
  lease, the NetBird child, status publication and the stop sequence.
- `internal/contract/`: the routing contract: expected rules and routes, the diff and
  its ordered repair, the status judgments, the post-rules. `internal/rtnl/` speaks
  rtnetlink (a lossless rule decoder and the multicast groups), `internal/mutator/` is
  the single owner of every kernel change, `internal/watch/` the event loop,
  `internal/tunnel/` the native WireGuard bring-up and the cleanup, `internal/nft/`
  reads NetBird's nftables objects, and `internal/policy/` is the model of what the
  kernel's policy routing does with protected traffic, which the mutation owner asks
  before every deletion. `internal/proc/` starts and reaps child processes for PID 1.
- `internal/applier/`: the provider pipeline: the admission pipeline, the egress
  checks, the status record, and one provider per family (Mullvad, PIA, NordVPN,
  gluetun). `internal/attempt/` is the persisted attempt
  (`state/applier/attempt.json`), `internal/verdict/` judges a status record for every
  reader, `internal/providers/` is the provider registry and the catalog parsers,
  `internal/egress/` the tunnel-tier checks, `internal/countries/` country names to codes.
- `internal/proxy/` is the core of the proxy way in (SOCKS5 and HTTP `CONNECT`,
  sessions, the tunnel gate and `proxy.json`), which the `proxy` role runs over
  `internal/relayproxy/` (Mullvad's relay proxies as a catalogue, choosing and
  benching; the exit's current server for PIA and NordVPN) and
  `internal/tunneldial/` (connections and DNS bound to the tunnel interface)
  ([architecture](docs/architecture.md#the-proxy)).
- `internal/nbprofile/` checks NetBird's settings and stored profile and holds the
  `fix-blacklist` repair; `internal/tunnelconf/` validates the tunnel config;
  `internal/gluetunauth/` is gluetun's role file and API key.
- `internal/panel/` is Switchyard, with `internal/panel/oidc/` for sign-in. Its
  front end is `panel/static/`, dependency-free; `panel/js-tests/` tests
  `panel/static/panel.js` with Node's own runner against the panel's answers for the
  fixture records in `internal/panel/fixtures_test.go`.
- `internal/tools/` holds the setup tools' code, and `internal/tools/initmenu/` the
  experimental `init` menu, whose service blocks must match the shipped Compose files; `internal/state/`, `internal/validate/`,
  `internal/jsonfile/`, `internal/netx/` and `internal/bootclock/` are the shared
  strict I/O, validation, HTTP client and boot clock.
- `internal/failover/` is the automatic failover policy, pure rules with no I/O
  ([design](docs/design/failover.md)).
- `internal/exchange/` is the network exchange's file contract between an exit
  and its panel, used by the exit's `--exchange` child and the `exchange` role.
  `internal/portsync/` is the `port-sync` role's work.
- `internal/drill/` and `internal/nstest/` are the namespace drills (below).
- `routing/gluetun-preflight` is the one runtime shell script: it runs inside gluetun's
  container. `routing/embed.go` embeds it in the binary for the `gluetun-preflight` tool. `tools/` holds the release and image scripts (`make-bundle.sh`,
  `check-bundle.sh`, `check-image.sh`, `check-compose.sh`, `release-notes.sh` and the
  acceptance tooling) and `tools/fixtures/` the data tests share.
- `tools/screenshots/` retakes the Switchyard screenshots and the social preview in
  `docs/assets/` from seeded, fictitious state ([how](tools/screenshots/README.md)).
- `compose.yaml`, `compose.gluetun.yaml`, `compose.sidecar.yaml` and
  `compose.native-sidecar.yaml`: the supported Compose forms, with `.env.example`,
  `.env.gluetun.example`, `.env.sidecar.example` and `.env.native-sidecar.example`;
  `compose.proxy.yaml` adds the experimental proxy to `compose.yaml` or
  `compose.native-sidecar.yaml` (its service is `molebridge init`'s proxy block,
  kept equal by `TestBlocksMatchShippedFiles`).

Test files ported from the 0.7 Python suite usually name their Python file in a header
comment, and their test names stay close to the Python ones, so the two can be compared.
The supervisor, the lease, the mutation owner and the drills are new in Go and have no
Python counterpart. Tests reuse `tools/fixtures/` and `panel/fixtures/` by relative path.

## Checks

`main` takes a commit only after CI's seven jobs (Checks, Go, Race detector,
System rig, Upgrade drill, Image and Release tooling) passed on it, so push a
branch first and move `main` to the commit CI tested. Locally:

```sh
gofmt -l $(git ls-files '*.go' ':(exclude)vendor')    # prints nothing
go mod verify && go mod vendor && git diff --exit-code -- vendor go.mod go.sum
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go test -count=1 ./...
go test -race -short -count=1 ./...
node --test panel/js-tests/*.test.js

sh -n routing/gluetun-preflight && shellcheck -x -S warning routing/gluetun-preflight
sh tools/test-gluetun-preflight.sh
docker compose --env-file .env.example -f compose.yaml config --quiet
for provider in mullvad pia nordvpn; do
  PROVIDER=$provider EXIT_IF=$provider docker compose --env-file .env.example -f compose.yaml config --quiet
done
docker compose --env-file .env.gluetun.example -f compose.gluetun.yaml config --quiet
docker compose --env-file .env.sidecar.example -f compose.sidecar.yaml config --quiet
docker compose --env-file .env.native-sidecar.example -f compose.native-sidecar.yaml config --quiet
COMPOSE_PROFILES=example,port-sync docker compose --env-file .env.native-sidecar.example -f compose.native-sidecar.yaml config --quiet
docker compose --env-file .env.example -f compose.yaml -f compose.proxy.yaml config --quiet
docker compose --env-file .env.native-sidecar.example -f compose.native-sidecar.yaml -f compose.proxy.yaml config --quiet
sh tools/check-compose.sh
sh tools/check-doc-links.sh
```

With `-short` or `-race`, the property tests of `internal/policy` and
`internal/mutator` draw a tenth of their random cases; under the race detector
the full draw takes most of `go test`'s 10-minute timeout. The plain
`go test ./...` draws them all.

`go test` runs each fuzz target's seed corpus. To fuzz one, name it and give
a time, for example
`go test ./internal/exit -run '^$' -fuzz '^FuzzLoadSettings$' -fuzztime 60s`.
The targets cover the exit's settings (`internal/exit`), the state files both
sides read (`internal/state`: the panel's request, the configured server and
the write-then-read round trip), the panel's views of hostile state files and
its select form without a token (`internal/panel`), the provider catalogues
(`internal/providers`), the tunnel config, the stored NetBird profile, the
OIDC sign-in and the decoders under them. A failure writes its input under the
package's `testdata/fuzz`; commit it with the fix, so `go test` keeps it.

The large-catalogue memory benchmark builds NordVPN lists of 5,300, 10,600 and
19,000 servers (8, 16 and 30 MiB, the last close to the 32 MiB download cap)
and reports the heap while parsing, publishing and reading back the snapshot:
`go test ./internal/providers -run '^$' -bench BenchmarkNordLargeCatalog -benchtime 1x`.
It measures heap in a test process, not a running exit's memory.

The panel script tests need Node 18 or later and nothing from npm. They run
`go test -run TestWritePayloads ./internal/panel` for the panel's own answers, so they need
the Go toolchain too.

The release tooling has its own scripts and tests, which CI runs: `tools/test-make-bundle.sh`,
`tools/test-check-bundle.sh`, `tools/test-gen-third-party.sh`, `tools/test-release-notes.sh`,
`tools/test-verify-acceptance.sh` and `tools/test-make-acceptance-predicate.sh`, plus
`sh tools/check-reproducible.sh` (two builds of the binary for amd64 and arm64 must hash equal;
the image is not claimed reproducible) and `sh tools/gen-third-party.sh --check`. After any
change to `vendor/`, run `sh tools/gen-third-party.sh` and commit `THIRD_PARTY.md`.

### The namespace drills

Anything that touches the routing, the tunnel, the mutation owner or the lease needs the
drills, which run the whole stack against a real kernel in disposable network namespaces.
They are Go tests behind the build tag `drill`:

```sh
sh internal/nstest/drill.sh                 # all of ./internal/..., in a privileged container
sh internal/nstest/drill.sh -count=1 ./internal/drill   # arguments are go test's
```

The script builds `molebridge-drill:local` (the Go toolchain image plus iproute2, nftables and
iputils) and runs `go test -tags drill` in it with `--privileged`. Namespaces are created inside
that container only. It needs Docker, and never touches your host's network. On a Linux machine
you can run the same tests directly as root with `go test -tags drill -count=1 ./internal/...`;
CI does that on the runner, which is a disposable VM. The drills cover every single-fault row of
the drift table with a 250 ms repair assertion, both address families, wrong-action and
extra-selector rules, event loss by flood, the PIA address transaction, a hung and a crashed
worker with the namespace held by another container, and the stop budget
([architecture](docs/architecture.md#drift-and-repair)).

### The drill image

Live drills and measurements that need the `drill` build's hooks
(`MOLEBRIDGE_DRILL_*`) need it in a real image. The **Drill image**
workflow (`.github/workflows/drill-image.yml`, run by hand) builds the image with
NetBird with `GO_TAGS=drill` and pushes it to `ghcr.io/irashack/molebridge-ci` as
`drill-<commit>-<run id>`; the run's summary has the digest. It is unsigned and never
released; use it by digest on a test host only.

### The system rig

The system rig (`internal/exit/systemrig_test.go`, build tags `drill` and `systemrig`) runs the
release build of `molebridge`, built with the flags of `tools/check-reproducible.sh`, as separate
processes: the exit as root in its own namespace with the fake NetBird, and `molebridge panel` as
uid 65534 with no capabilities and the applier directory mounted read-only. The provider side is
fake but real at the network level: a Mullvad relay API and an HTTPS server for `am.i.mullvad.net`
and the IP echo names, run by the test in an "internet" namespace, and two relays, each a kernel
WireGuard interface with a key made at run time and an SNAT to its own egress address. The echo
server says `mullvad_exit_ip` only for a relay's egress address, so a verified result needs the
traffic to have gone through a relay. The exit finds the fakes through `/etc/netns/<namespace>/hosts`
and trusts a certificate authority made at run time through `SSL_CERT_FILE`; no production code
knows about the rig. `TestSystemRigClientSwitch` puts a client behind the overlay, switches the
exit through the panel from relay A to B and back, and requires each switch to end verified with
the client's traffic leaving by the new relay in both families and none of it by the host path.
It logs the switch times. The rig's leak counter (table `inet rig` in the "internet" namespace)
counts a packet with the client's overlay source arriving by any link but a relay's, and a
client-probe-port packet arriving from the exit's host link. It counts each packet at the link it
first enters the namespace by. A relay's namespace has no link to the exit but its WireGuard, whose
UDP itself crosses the namespace by the host link, so a client packet arriving by a relay's link
came through the tunnel. A separate `unnat` counter, logged and not a failure, counts the client's
packets a relay forwarded without its SNAT: after a switch, a packet of a connection that began on
the other relay (in the drills, its closing FIN) has no conntrack entry on the new relay, so
conntrack calls it invalid and NAT skips it (issue 119). `TestSystemRigStatus` runs the four [status
drills](docs/verification.md#status-drills) of the live acceptance, each on a rig of its own: the
exit's egress check dropped in its namespace (failed, `applied-unverified`, `recheck`, then `ok`
again), a second switch through the panel while the first is held applying (409), a switch to a
relay that drops WireGuard (failed on the handshake, Retry offered, then verified as
`operator-retry`), and a stopped exit (the panel's `/readyz` 503 and `/healthz` 200, then 200 again
after a restart). `TestSystemRigExchange` runs the [network exchange](docs/configuration.md#the-network-exchange)
the same way: the panel and the real `molebridge exchange` role (uid 65534, no capabilities, HTTPS
with a certificate from the rig's authority) in a "panelnode" namespace with
`PANEL_NETWORK_EXITS`, and the exit reaching the exchange by its host path with `EXCHANGE_URL`,
`EXCHANGE_CA_FILE` and `EXCHANGE_TLS_NAME`, with no directory shared between the two. It checks the
link state (`last_contact_at` fresh, `clock_offset_s` about 0), `/api/exits` `ok`, a switch shown
verified on the panel's side, the 409 and the failed switch with Retry through the exchange, and
the exchange restarted with an empty volume ("exit unreachable", then the copies back, the server
kept and the panel driving the exit again). `TestSystemRigRetiredServer` runs the [retired-server
move](docs/architecture.md#a-server-the-provider-retires) on the native Mullvad exit, which has no
live procedure: relay A, requested through the panel, leaves the fake relay API's list and the exit
is restarted (the native exit reads the list at start and every six hours), so it moves to relay B
with `moved` (`left-catalogue`), the log line, `location.json` and the panel's `server-moved` note;
with A listed again and another restart it returns to A. `TestSystemRigGluetunRetiredServer`
(`systemrig_gluetun_test.go`) runs the same move in the gluetun form: the exit, with
`TUNNEL_BACKEND=gluetun` and `PROVIDER=gluetun-mullvad`, joins a namespace laid out as gluetun leaves
it (its rules 98, 100 and 101, table 51820, and `wg0` with gluetun's fwmark keyed to relay A), with
a fake control server on `127.0.0.1:8000` behind an API key file and a `servers.json` in gluetun's
format listing the two relays and a server of another city. A settings PUT does what gluetun does
on a reconnect: rule 101 goes, `wg0` is deleted, then created with the new server's peer, its
addresses, its table 51820 routes and rule 101 again. A, requested through the panel, is removed
from `servers.json` with no restart (the exit polls the file every minute), and the exit must move to
B through the control server with the log line, `moved`, `location.json` and the panel's note, then
return once the file lists A again; a client probes throughout and must leave only by a relay. The
request for A comes while gluetun is on A, verified, so it must be verified without a settings PUT
and with no failed probe (issue 144). The
client's underlay reaches the exit through "internet" there, because in gluetun's namespace
NetBird's marked traffic has the host table only. Real gluetun's own reconnection (its timing, its
firewall and the rewrite of it, its updater) is not on the rig. `TestSystemRigProxy` runs
the [proxy's](docs/proxy.md) drill: `molebridge proxy` in the exit's namespace as
uid 65532 with no capabilities and the applier directory read-only, as its Compose service runs it,
with the fake Mullvad network grown by a namespace of relay proxies (a SOCKS5 server at a
`10.124.0.0/16` address for each relay of a five-relay catalogue across two countries and three
cities), reachable only from the two relays, and a DNS server on `10.64.0.1:53` in each relay
answering the `*-wg-socks5-*.relays.mullvad.net` names. Each fake relay proxy dials an echo from an
address of its own and the echo names the relay by it, so a client learns where its traffic left;
each also records which relay's tunnel its connection came by. On three rigs it checks clients over
SOCKS5 and HTTP `CONNECT` choosing by `any`, country, city and server name, the target's name sent
to the relay proxy, a wrong password refused, a session kept across connections and moved when its
relay proxy fails, that server benched (skipped, refused by name) and chosen again once its minute
is up; a switch of the exit held applying (new connections refused with SOCKS reply 1 and HTTP
503, no relay proxy asked), then the proxy's traffic coming by relay B; and the tunnel stopped
(relay A dropping WireGuard): open and new connections fail, the proxy refuses once the exit's
verdict leaves `ok`, and serves again after the tunnel is back. Throughout, an nftables counter in
the exit's namespace on the proxy's uid (`meta skuid`) must see no packet by any interface but the
tunnel (its answers to clients on loopback aside; kernel WireGuard's own packets to a relay's endpoint
carry the socket of the packet inside, so they are counted apart). The live drill on a real Mullvad exit is not on
the rig. `TestSystemRigFailover*` run [automatic failover's](docs/configuration.md#automatic-failover)
drills (`systemrig_failover_test.go`) with `FAILOVER=same-city`, the two relays in one city, and a
binary built with the `drill` tag, whose hook (`internal/exit/failover_hook_drill.go`) shortens
`FAILOVER_AFTER` to its 120-second minimum and the returns to 45 seconds apart, and logs what
the policy sees on each pass; the production build has no such hook. Relay A drops WireGuard: the
first check after the drop must count and the exit move to B within `FAILOVER_AFTER` plus a
minute of it (`source` `failover`, the `failover` member, the log line, `location.json` unchanged,
the panel's "connected to backup" and its note, the client by B); a return while A still drops goes
back to B; once A answers, the next return ends the episode. With the relay API also unreachable
over the host path the uplink probe holds the failover until it answers; a panel request during
the episode is applied at once and ends it; and with both relays dropping, the episode is exhausted
(`failover-exhausted` in the panel, "No backup verified"). The leak counter must stay at zero. The
failures still come from the pipeline's own checks and re-applies, and every switch waits out the
90-second reapply guard, so these are the longest drills, about fifteen minutes.
The `TestSystemRigMultiProvider*` drills (`systemrig_multiprovider_test.go`,
`systemrig_mpdrills_test.go`) run a [multi-provider exit](docs/configuration.md#multi-provider-exit)
on the `molebridge-drill` binary, not the release build, for the drill hooks below (the fake PIA
network's certificate authority, and the hold-replace hook of the interrupted-switch drill). Beside the Mullvad relays the rig then has a fake
NordVPN network (the fixture's catalogue in `tools/fixtures/nordvpn` cut to one server, a kernel
WireGuard server on port 51820 for the exit's `nordvpn.conf` key and `10.5.0.2`, IPv4 only, with an
SNAT to its own egress address, and the `ips/insights` check, protected only from that address)
and a fake PIA network (`systemrig_pia_test.go`: a region list with one port-forwarding region, the
login and the status check, connected only from the server's egress address, and a kernel
WireGuard server on port 1337 with its `addKey` registration API at its public address and its
`getSignature` and `bindPort` port-forwarding API at its tunnel address, both by TLS name). The
drill build's hook `MOLEBRIDGE_DRILL_PIA_CA` (`internal/exit/pia_hook_drill.go`) makes PIA's pinned
calls trust the rig's certificate authority; the release build trusts PIA's own CA only. Requests
are written to `desired.json` directly, as the panel would write them. The drills:
`TestSystemRigMultiProviderSwitch` changes the tunnel between every pair of the three providers in
both directions without a restart, each change verified for its request with its provider's own
check, the client's traffic following (IPv4 only on NordVPN and PIA, its IPv6 with no way out),
and on each provider's tunnel deletes each contract rule, the tunnel route and the exit table's
routes in turn, each repaired back to the routing it had (a subset of the namespace drills' drift
table, whose own rig has no providers); `TestSystemRigMultiProviderTunnelLoss` deletes the tunnel
link right after each change and requires it back as the new provider's, never the previous one's,
within 30 seconds;
`TestSystemRigMultiProviderInterruptedReplace` holds a `Replace` between its links (the drill
build's `hold-replace` hook, `internal/exit/worker_hook_drill_linux.go`), kills the worker there,
starts the exit again and requires the request finished on the new provider with no rule of the
old tunnel left, within 45 seconds of the kill; `TestSystemRigMultiProviderPIAForwardLeft` forwards PIA's port to the client,
changes to Mullvad while sampling the exit, and requires the forwarding table gone before Mullvad's
peer is up, then the port forwarded again back on PIA. The leak counter must stay at zero
throughout. Every drill runs at once. CI runs them in the "System rig" job; on a disposable Linux machine with kernel
WireGuard, nftables, iproute2 and util-linux you can run them as root:

```sh
go test -count=1 -v -timeout 25m -parallel 16 -tags drill,systemrig -run TestSystemRig ./internal/exit/
```

A stopped container takes its namespace with it; on the rig the exit's namespace stays, so the stopped
exit drill runs the exit's own cleanup role (`molebridge exit --cleanup`) and resets the fake NetBird
before starting the exit again.

`TestUpgradeFromPrevious` (`internal/exit/systemrig_upgrade_test.go`) is the upgrade from the
previous release on the same rig. CI runs it in its own "Upgrade drill" job. The previous release
is the newest final tag (`vX.Y.Z`) that is an ancestor of the commit under test and not on it, so
it moves forward with each release. `tools/previous-release.sh` builds that tag's binary with the
release flags, the Go release its Dockerfile names and the candidate tag it was promoted from as
its version, then requires it to hash equal to `/usr/local/bin/molebridge` in the release's
linux/amd64 image, pulled by the index digest its GitHub release names; it refuses when the release
notes name another commit. The drill runs the previous release's exit and panel until the exit is
verified on relay A, asked for A by name, then switched to B. Next the candidate's `status` role
must read the previous exit's record as `ok`, and the candidate's panel, started first as
[upgrades](docs/operations.md#upgrades) orders it, must show the previous exit verified on B. Then
the candidate's exit starts on the same state directory. It must be verified on B for the same
request with no new one, `desired.json` byte for byte unchanged, `location.json` still naming B
and its city, `attempt.json` still the previous release's verified attempt with no refusal, the panel showing it and the client's traffic leaving
by B. A switch back to A through the panel must verify. Last comes the rollback: the previous
release's exit, then its panel, on the candidate's state, verified on A for that request. It runs
twice at once. The `same-settings` case changes no setting. The `state-gid` case sets `STATE_GID`
on the exit at the upgrade, the panel's group, and requires what
[readers in another group](docs/configuration.md#readers-in-another-group) says: `state/applier`
0750 and `result.json` and `relays.json` 0640 with that group, `attempt.json` and `location.json`
0600, the panel still reading every record. On the rollback, when the previous release doesn't
know the setting, `result.json` must be 0644 again. The leak counter must stay at zero
throughout. To run it by hand, as root on the same kind of machine:

```sh
sh tools/previous-release.sh /tmp/previous    # needs gh with a token, docker and the network
. /tmp/previous/previous.env
MOLEBRIDGE_PREVIOUS_BIN=/tmp/previous/molebridge MOLEBRIDGE_PREVIOUS_VERSION=$PREVIOUS_BUILD_TAG \
  go test -count=1 -v -timeout 20m -tags drill,systemrig -run TestUpgradeFromPrevious ./internal/exit/
```

Since acceptance policy 22 it counts as `ci-upgrade-drill`, and the live `upgrade-from-<previous>`
drill is the image swap only. It does not cover what that swap does: the previous release runs here as a
binary, not as its signed image under Compose, Podman or Kubernetes, against the rig's fakes, with
the fake NetBird of the commit under test rather than the NetBird client the previous image pins,
and on the native Mullvad exit only, with no gluetun, sidecar, PIA, NordVPN or exchange state.

It writes `/etc/netns/<namespace>/hosts` for the time it runs, so run it only where the namespace
drills may run. It does not cover the real provider APIs, real relays, the real NetBird overlay
(the overlay is a WireGuard pair the test keys, without NetBird's masquerade), container runtimes
or the signed image; the [live acceptance](docs/releasing.md#3-run-the-live-acceptance) does.

Tests never touch the network beyond loopback: they use `httptest`, fakes and fixtures, and never
read anything under `~/.config`, `~/.ssh`, a keychain or a secret store. A test that adds a new side
effect (a file, a process, a socket) mocks it first.

### Running the panel by hand

The panel needs only a state directory. With the self-check off (it is for exactly this; never on
a deployed panel), a fake exit's records in `state/applier` and a scratch port:

```sh
MOLEBRIDGE_PANEL_ISOLATION_CHECK=off MOLEBRIDGE_PANEL_LISTEN=127.0.0.1:8099 \
  STATE_DIR=/tmp/panel-state PROVIDER=mullvad go run ./cmd/molebridge panel
```

`internal/panel/fixtures_test.go` has the records the tests use. Set `PANEL_THEME=light` or `PANEL_STYLE=dashboard`
to see the other looks.

## Building the image

The release image is built and signed by GitHub Actions on a tag; you don't need to build it to run
Molebridge. How a release is cut, accepted and promoted is in [releasing](docs/releasing.md). To build the same image from a checkout:

```sh
docker build --tag molebridge:dev --file Dockerfile .
sh tools/check-image.sh molebridge:dev linux/amd64    # what the image contains
```

The binary reports the Dockerfile's `VERSION` build argument (`molebridge version`,
`status`, the first log lines); it is `dev` unless you pass one, such as
`--build-arg VERSION=v0.10.0-dev.1`. The release workflow passes the candidate tag.

It cross-compiles the binary with `CGO_ENABLED=0 GOFLAGS=-mod=vendor` (so the `vendor/` directory is
the dependency list) and adds the NetBird client from the release archive pinned in the `Dockerfile`,
checked against the SHA-256 committed there. To run your build through Compose, give it a local name in
a `compose.override.yaml` beside the Compose file, because the Compose files pin the release by digest
and an image can't be built under a digest:

```yaml
services:
  exit: {image: molebridge:dev}
  switchyard: {image: molebridge:dev}
```

Every form has both services (`compose.gluetun.yaml` takes its `switchyard`
from `compose.yaml` with `extends`, and the override's image replaces the
extended one). Then `docker compose build exit` and `docker compose up -d` run your build. The `build:` key is only in the
repository's Compose files: `tools/make-bundle.sh` leaves it out of the release bundle, which has no Dockerfile. Compose reads
`compose.override.yaml` by itself only when `COMPOSE_FILE` is unset; with a gluetun form, add it, as in
`COMPOSE_FILE=compose.gluetun.yaml:compose.override.yaml`. Updating NetBird means changing `NETBIRD_VERSION`, `NETBIRD_SOURCE_SHA256` (the release tag's source
archive, which the image builds the client from) and `NETBIRD_GO_UPGRADES` together, and reading the checks
in `internal/nbprofile` against the new release's source. `NETBIRD_GO_UPGRADES` raises Go modules the
release bundles at vulnerable versions; the build refuses an entry the release already meets, and checks
that the binary carries each one. Add an entry when the weekly scan
([#19](https://github.com/irashack/molebridge/issues/19)) lists a NetBird module with a fix, after the
client builds with it. `sh tools/bump-netbird.sh [version]` moves the pin, hashes and checks the archive,
and drops the upgrades the new release carries; the weekly **NetBird
bump** workflow (`.github/workflows/netbird-bump.yml`) runs it and opens a pull request, `netbird/<version>`,
for each new stable release, on which the source is read again before it is merged. The base images are pinned by tag and index digest; update them deliberately and run the
[verification](docs/verification.md) afterward.
