# Verification

Run these on your own host before relying on the exit, and again after
changing routing, the tunnel config, Compose networking or the image.
[Testing](testing.md) records which checks have run, where and when. Only
some of them run live in each release's acceptance: the repair and
tunnel-loss drills on native Mullvad, PIA and NordVPN exits, and a frozen
worker on the NordVPN exit, all from inside the exit's namespace with no
client device. The gluetun exits are not drilled live, and the client checks,
the drills with a client holding the exit and everything on Docker Engine
have not run since the Go rewrite.

Keep an independent host access path. Do not share raw addresses or peer
information from diagnostics. Never run `wg showconf`, `wg show ... dump` or
`wg show ... private-key` for a report: they disclose the live key.

Commands use the defaults: the exit container `molebridge-exit`, tunnel
interface `mullvad`, exit table `51821`, and overlay interface `wt0`. For PIA,
substitute `pia` for `mullvad` in interface names and config paths, and
`nordvpn` for NordVPN; the table stays `51821`. NordVPN is experimental. If you
changed `COMPOSE_PROJECT_NAME`, `EXIT_IF`, `EXIT_TABLE` or `OVERLAY_IF`, use
your values. For rootless Podman, use `podman` where this page says `docker`
(the [Podman notes](operations.md#rootless-podman)).

The checks are grouped by way in. Each checks that way in's guarantee
([architecture](architecture.md#ways-in) states them):

| Way in | Its checks |
|---|---|
| NetBird exit node, native | [Inside the namespace](#inside-the-namespace), [fail-closed drills](#fail-closed-drills), [from a client](#from-a-client) |
| NetBird exit node, gluetun | [gluetun as a NetBird exit](gluetun-netbird-exit.md#verification), then [from a client](#from-a-client) |
| Native sidecar | [A native sidecar](#a-native-sidecar) |
| gluetun sidecar | [A gluetun sidecar](#a-gluetun-sidecar) |
| Proxy | [The proxy](#the-proxy) |

[Status and recovery](#status-and-recovery) applies to every way in with a
status record, and [extras](#extras) has the checks for the network exchange,
automatic failover and multi-provider exits.

## The NetBird exit node

The guarantee: forwarded client traffic leaves through the tunnel or fails.
The checks run inside the exit's namespace first, then from a client.

**The gluetun backend** has other rules, so the namespace checks and drills on
this page don't carry over by renaming. Use the ones in
[gluetun as a NetBird exit](gluetun-netbird-exit.md#verification), then
`docker compose exec exit molebridge status`. The [client checks](#from-a-client)
below apply as written. One difference matters when you read results: in
gluetun's namespace, unmarked traffic the exit sends goes into gluetun's tunnel,
and only NetBird's marked control traffic uses the host's connection, so check 4
below doesn't apply.

### Inside the namespace

The exit container is an Alpine image with busybox, not a toolbox: it has no
`curl`, `nft`, `wg`, `tcpdump` or iproute2's `ip` (busybox's `ip` has no `-d`
and no `route get`, and it knows none of the rule selectors the contract uses, such
as `not`, `ipproto` and `suppress_prefixlength`). For the checks below, join a
throwaway container to the exit's network namespace and install the tools in it.
It uses the same pinned Alpine as the image, and downloads its packages through
the namespace's ordinary route (the host's), so it needs the Internet:

```sh
docker run --rm -it --network container:molebridge-exit \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  docker.io/library/alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6 \
  sh -c 'apk add --no-cache iproute2 nftables curl wireguard-tools tcpdump >/dev/null && exec sh'
```

Commands below that say "in the shell" run there. This container has `NET_ADMIN`
in the exit's namespace, so it can change what the exit protects: that is how the
drills break things, and it is why you start it only to look or to drill and leave
it again. Nothing from the exit's own container is exposed to it except the
network.

What the exit container itself can answer without that shell:

```sh
docker compose exec exit molebridge status             # the verdict, the lease and the heartbeat
docker compose exec exit ps                             # molebridge exit, molebridge exit --worker, netbird service run
docker inspect -f '{{.HostConfig.CapAdd}} {{.HostConfig.CapDrop}}' molebridge-exit
docker exec molebridge-switchyard grep CapEff /proc/self/status    # 0000000000000000: the panel holds nothing
```

On PIA, select a region before completing checks 1–3, 6 and 8: registration
supplies the tunnel address, peer and IPv4 rules 94 and 98. Select a region
before the fail-closed drills and client or port-forwarding checks too. IPv6
stays blocked; PIA has no global IPv6 tunnel address or IPv6 rules 94 and
98.

On NordVPN, select a server before checks 3 and 8 and the drills: the config
has no peer until you do. Its IPv4 address (`10.5.0.2`) and rules 94 and 98
come from the config, as with Mullvad; IPv6 stays blocked as on PIA.

1. Check the rules. In the shell, `ip rule` shows priority 1 (`not from all iif
   wt0 lookup local`) and no priority-0 `from all lookup local` rule, then
   priority 90 (`iif mullvad`, overlay destination → `main`), 94 (`from` the
   tunnel's IPv4 address, `ipproto icmp` → table 51821), 95 (`iif wt0` → table
   51821), 96 (`oif mullvad` → table 51821), 97 (`iif wt0 unreachable`), and 98
   (`from` the tunnel's IPv4 address, `ipproto icmp unreachable`), and nothing
   else up to priority 98. No temporary priority-80 guard should remain. IPv6
   (`ip -6 rule`) has 1/95/96/97 in all cases, 90 when `OVERLAY6_CIDR` is set, and
   94 and 98 with `ipproto ipv6-icmp` when the tunnel has an IPv6 address. Rules 94
   and 98 must carry the protocol qualifier: without it every protocol sourced from
   the tunnel address is forced into the tunnel, or dropped, and the exit's `routing`
   check fails. `ip` may print the protocol as `1` or `58`.
2. Check the exit table. `ip route show table 51821` shows `default dev mullvad`
   and `unreachable default ... metric 4096`. The same holds for `ip -6 route show
   table 51821` with an IPv6 tunnel config; an IPv4-only config still has the IPv6
   unreachable fallback. PIA and NordVPN must have only that fallback for IPv6, with
   no tunnel default.
3. Check provider egress with the commands below. For a dual-stack Mullvad
   tunnel, both families must succeed. On PIA, IPv4 must report `"connected":
   true`, and on NordVPN `protected` must be `true`; on both, IPv6 through the
   exit must fail on the unreachable fallback.
4. Check unbound traffic with the IPv4 probe for your provider, omitting
   `--interface`. It should report your host's normal public IP. This is the
   path for the provider handshake and NetBird control connections.
5. Check the trust boundary. The panel can read `state/applier/relays.json` but
   cannot write the applier mount (`docker exec molebridge-switchyard touch
   /state/applier/x` must fail with a read-only filesystem). The old panel-owned
   catalog is ignored. A malformed desired file and a valid request for an
   unlisted name must report failure without changing the peer. A valid request has
   `server`, `requested_at` (current UTC `YYYY-MM-DDTHH:MM:SSZ`) and an optional
   32-character lowercase hexadecimal `request_id`. Use a fictitious unlisted name
   such as `xx-xxx-wg-999`, then restore the desired state by selecting a valid
   server or region in the panel. In the shell, `wg show mullvad peers` exposes only
   public peer keys.
6. Check that the exit's ICMP errors return through the tunnel. In the shell, `cat
   /proc/sys/net/ipv4/icmp_errors_use_inbound_ifaddr` prints `1`, and `ip route get
   198.51.100.1 from <tunnel IPv4 address> ipproto icmp` shows `dev mullvad`; with an
   IPv6 tunnel address, `ip -6 route get 2001:db8::1 from <tunnel IPv6 address>
   ipproto ipv6-icmp` does too. On PIA and NordVPN, run only the IPv4 return-path
   check. With an IPv6 tunnel, replies larger than the overlay MTU should increase
   `Icmp6OutPktTooBigs` in `/proc/net/snmp6`. Capture on both the tunnel and host-side
   interfaces (`tcpdump -ni mullvad 'icmp6 and ip6[40] == 2'`, and the same on `eth0`):
   the errors should leave through the tunnel and not the host-side interface. Do not
   rely on `Ip6OutNoRoutes`: on a container network without IPv6 it also counts the
   exit's own IPv6 attempts. Without this return path, oversized replies are dropped
   with no error to the origin, which can stall UDP flows such as QUIC through the exit.
7. Check that NetBird runs kernel WireGuard with its kernel firewall. In the shell,
   `ip -d link show wt0` shows `wireguard` on its details line, and `nft list tables`
   shows `table ip netbird` or a `table ip filter` whose chains include `NETBIRD-`
   ones (`nft list chains`). The exit's `netbird` check requires both.
8. `docker compose exec exit molebridge status` should print `state: ok (connected)`.
   It assesses the exit's saved record (`state/applier/result.json`) and the saved
   request, and reads the heartbeat and lease files; it does not inspect the kernel, and
   its exit status follows that verdict alone. Checks 1 to 7 are what look at the
   namespace. Its `lease:` line should say `held`, and `heartbeat:` `fresh`.

Run these egress probes in the shell:

| Provider | Command | Expected |
|---|---|---|
| Mullvad, IPv4 | `curl -4 -fsS --interface mullvad https://ipv4.am.i.mullvad.net/json` | `"mullvad_exit_ip": true` |
| Mullvad, IPv6 tunnel | `curl -6 -fsS --interface mullvad https://ipv6.am.i.mullvad.net/json` | `"mullvad_exit_ip": true` |
| PIA, IPv4 | `curl -4 -fsS --interface pia https://www.privateinternetaccess.com/api/client/status` | `"connected": true` |
| PIA, IPv6 | `curl -6 -fsS --max-time 10 --interface pia https://ipv6.am.i.mullvad.net/json` | Connection fails; IPv6 is blocked |
| NordVPN, IPv4 | `curl -4 -fsS --interface nordvpn https://api.nordvpn.com/v1/helpers/ips/insights` | `protected` is `true` |
| NordVPN, IPv6 | `curl -6 -fsS --max-time 10 --interface nordvpn https://ipv6.am.i.mullvad.net/json` | Connection fails; IPv6 is blocked |

The PIA and NordVPN IPv6 probes check blocking. Use the explicit IPv6 hostname above;
`am.i.mullvad.net` itself has no AAAA record. A DNS failure alone does not
prove routing blocked the request.

### Fail-closed drills

Run these on every exit you rely on, each provider and backend, with a client
holding the exit. For each drill, keep that client on the selected exit probing
the provider's status endpoint above or pinging a public IP. During the drill,
the affected path must fail without using your host's own public IP. Test IPv4
and IPv6 explicitly; a browser check may exercise only one family. Where the exit
carries both families, drill both. Where it carries only IPv4 (PIA, NordVPN, an
IPv4-only Mullvad config), check that IPv6 is blocked before, during and after
each drill.

Also record any client fallback to its own connection: server routing cannot
enforce a device-wide kill switch after NetBird disconnects or deselects the exit.

**The repair is fast, so hold it off to see the containment.** The exit repairs a
deleted rule or route as soon as the kernel announces the change. The live repairs
in [testing](testing.md#release-acceptance-at-v080) took 8 to 13 ms. The 250 ms bound
is what the isolated namespace drills assert for a single fault in a quiet
namespace; a mutation operation may take up to 10 seconds. A client probe will usually not
notice a deletion at all. That is the repair working, and what you check in that
case is the log line and the absence of any host-interface traffic (the
[capture](#a-capture-on-the-host-interface) below). To watch a path fail, freeze
the worker, which holds the repairer, make the break in the shell, watch the probe
fail, and let the worker continue within the lease (`GUARD_GRACE`, 30 seconds by
default; 15 is a safe window):

```sh
docker exec molebridge-exit pkill -STOP -f 'exit --work[e]r'
# ... break something in the shell, watch the client's probe fail ...
docker exec molebridge-exit pkill -CONT -f 'exit --work[e]r'
```

(The bracket keeps `pkill` from matching its own command line.) A worker frozen
longer than the lease is itself a drill, the last-but-one row below. Follow the
exit's log while you run them: `docker compose logs -f exit`.

| Drill | Break (in the shell) | Expect |
|---|---|---|
| Tunnel down | `ip link del mullvad` | The probe fails until the exit brings the tunnel back by itself: `molebridge-exit: bringing the tunnel up`, then `molebridge-exit: tunnel up`. |
| IPv4 route deleted | `ip route del default dev mullvad table 51821` | The probe fails on the unreachable fallback until the repair logs `molebridge-exit: IPv4 tunnel route through mullvad restored`. |
| IPv6 route deleted (dual-stack Mullvad only) | `ip -6 route del default dev mullvad table 51821` | The same for IPv6: `molebridge-exit: IPv6 tunnel route through mullvad restored`. |
| IPv4 lookup rule deleted | `ip rule del priority 95` | The probe fails on rule 97 until `molebridge-exit: added IPv4 rule 95`. |
| IPv6 lookup rule deleted | `ip -6 rule del priority 95` | The same for IPv6: `molebridge-exit: added IPv6 rule 95`. |
| Terminal rule deleted | `ip rule del priority 97` | The probe keeps working through rule 95 and the tunnel; then `molebridge-exit: added IPv4 rule 97`. |
| Fallback deleted | `ip route del unreachable default metric 4096 table 51821` | The probe keeps working through the tunnel route; then `molebridge-exit: IPv4 unreachable fallback in table 51821 restored`. |
| Return path deleted (Mullvad, NordVPN) | `ip rule del priority 94` | Until `molebridge-exit: added IPv4 rule 94`, `ip route get 198.51.100.1 from <tunnel IPv4 address> ipproto icmp` in the shell fails as unreachable (rule 98) instead of naming the host's interface. |
| Inserted bypass | `ip rule add lookup main priority 50` | Removed by the repair: `molebridge-exit: removed IPv4 rule 50: from all lookup main`. Nothing is promised about traffic before that. |
| Ingress guard deleted (native overlay exits) | `nft delete table inet molebridge_guard` | Back within one pass (5 seconds): `nft list table inet molebridge_guard` shows the `forward` chain with `iifname "mullvad" oifname != "wt0" drop` again (the exit's own interface names). The exit stays `ok` and the client's probe keeps working, and the exit logs `applier: the ingress guard was not as installed (no table inet molebridge_guard); it is installed again` once. |
| Wrong action at a protected priority | `ip rule del priority 97; ip rule add iif wt0 lookup main priority 97` | The rule is corrected and the change logged. Until then, forwarded traffic is held by rule 95 and the exit table, not by 97. |
| Worker hung | `docker exec molebridge-exit pkill -STOP -f 'exit --work[e]r'`, and leave it | The tunnel and NetBird keep forwarding while the lease lasts. After `GUARD_GRACE` seconds `molebridge-exit: stopping (lease lapsed)` appears, NetBird is stopped (TERM at once, KILL at 6 seconds), the tunnel and overlay interfaces are removed, the container exits with status 1 and its restart policy starts it again. The panel shows the exit as failed, "exit owner stopped responding", within the lapse time, and `/readyz` returns 503. |
| NetBird killed | `docker exec molebridge-exit pkill -KILL -x netbird` | The supervisor notices (`molebridge-exit: NetBird stopped unexpectedly: ...`), runs the stop sequence and exits with status 1; the restart policy starts a clean container. |
| Container stopped | `docker compose stop exit` | The probe fails, the exit's log has `molebridge-exit: stopping (requested)` and ends `molebridge-exit: stopped (requested, exit 0); the routing guards stay in place`. Restore with `docker compose up -d exit`. |

On PIA, rules 94 and 98 exist only once registration has supplied the tunnel address;
from then on the exit repairs them like the others. After each drill, confirm provider egress returns
on the supported families. After the tunnel-down drill, the exit reapplies the saved
server or region when the interface returns. A failed switch is retried by itself on
its backoff, and clears at a later check when its server is live and verified
([retries](operations.md#retries)). These drills follow from the code and the
isolated drills below; [testing](testing.md) records which have run on a live exit.

Confirm the exit host's own unbound traffic stays on its ordinary path while the
client path is blocked.

#### A capture on the host interface

To see that nothing a client sends leaves by the host's route, capture on the
namespace's host-side interface in the shell for the duration of a drill, filtered on
the address your probe targets (`<probe-ip>`):

```sh
tcpdump -ni eth0 'host <probe-ip>'
```

It must print nothing for the whole drill. A packet there means a client's traffic left
the namespace by the host's route. `eth0` is Docker's name; under rootless Podman with
pasta it is the host's own interface name. Without a filter you should see NetBird's
WireGuard port, STUN and its TCP control connections, and the provider's endpoint;
anything else needs an explanation.

#### What the isolated drills cover

The namespace drills in `internal/drill` run the same cases against a real kernel,
inside disposable namespaces in a privileged container (CI, and
`internal/nstest/drill.sh` locally; [CONTRIBUTING](../CONTRIBUTING.md#checks)). They delete
all exit-table routes together to exercise the terminal guard; check that an oversized
tunnel reply produces an ICMP error back over the tunnel, that a missing return-path rule
is detected, and that with the tunnel route gone no error reaches the tunnel side; count
ICMP errors that reach the host side (none escape with rule 94 missing or with the exit
table empty, and removing rules 94 and 98 together shows the counter can see them); send
TCP and UDP from the overlay side to the exit's overlay and host-side addresses, in both
families, and check that no listener in the exit's namespace receives them, also after an
nftables DNAT to a local port; assert that a single deletion or insertion is repaired within
250 ms of the event; try rules with the wrong action or an extra selector; flood the event
socket until the kernel drops events; and check continuously, with packets, that nothing
forwarded leaves while a repair runs. A hung worker and a crashed one, with the namespace kept
alive by another container, are checked the same way: nothing forwarded leaves off-tunnel, and
overlay forwarding has stopped once the cleanup has run. What they cover and don't is in
[testing](testing.md#080).

A blocked client path must not appear healthy. The exit checks about once a minute, so a
short break can fall between two checks, and a repair can land inside the window; the
hung-worker drill lasts as long as you leave the worker frozen. During it, confirm the
status record reports `failed` with "exit owner stopped responding" and `/readyz` returns
503. The supervisor's failure record is written but not pushed (Gatus pushes come from the
worker), so a push monitor sees only missing pushes; it must treat those as failure
([operations](operations.md#gatus)). During a
route deletion on a dual-stack Mullvad tunnel, the other family should still work. On PIA,
deleting the IPv4 default must leave both families blocked.

Check that nothing arriving over NetBird reaches the exit itself. In the shell, `ip route get <exit
overlay address> from <client overlay address> iif wt0` must show `dev mullvad table 51821`, not
`local`; with an IPv6 overlay, `ip -6 route get` the same way. `docker compose exec exit netbird
status -d` lists both addresses. From a client on the exit, ping the exit's overlay address: there must
be no reply, although the access policy allows ICMP, because the ping is routed into the tunnel instead
of reaching the exit. Repeat the ping with the tunnel down. The local-delivery refusal was checked on live
PIA, NordVPN and gluetun exits at 0.7.0; [testing](testing.md) says which protocols and families each
covered.

### From a client

With the exit selected on a device in `exit-users`:

- For Mullvad, <https://mullvad.net/check> reports Mullvad egress in the chosen server's city. For PIA,
  <https://www.privateinternetaccess.com/api/client/status> reports `"connected": true`.
- Addresses on the host's own LAN, such as its router, are unreachable.
- With IPv6 overlay and a `::/0` route, an IPv6 egress check shows a Mullvad address for a dual-stack Mullvad
  tunnel. On PIA it must fail: forwarded IPv6 hits the unreachable fallback. Without an IPv6 overlay and exit
  route, check that IPv6 fails or is unused; a native IPv6 address means that traffic bypasses the exit.
- Try a video call or an HTTP/3 (QUIC) download. A stall followed by recovery can be a symptom of a missing ICMP
  return path when a browser falls back to TCP. Check the return path with namespace step 6 before drawing that
  conclusion; a completed download alone does not test oversized UDP replies.
- On the host, use `docker compose exec exit netbird status -d` to check whether the client's path is `P2P` or
  `Relayed`. If it is relayed, see [direct connections](operations.md#direct-connections). The exit refuses to start
  NetBird unless the exit interface is in the peer's ICE blacklist
  ([the blacklist](operations.md#netbird-interface-blacklist)).
- Choose another Mullvad server or PIA region in the panel. Confirm the panel reports the new location and the
  client's egress follows without reselecting the exit.
- Molebridge does not change DNS; see [operations](operations.md#dns). Run a DNS leak check and confirm the resolvers
  shown are acceptable to you. If it flags a resolver, see
  [when a leak test flags DNS](operations.md#when-a-leak-test-flags-dns).

### Optional PIA port forwarding

These are acceptance checks for [port forwarding](providers.md#port-forwarding). Live forwarding against PIA remains
untested in the [test record](testing.md). Enable it, select a region that offers forwarding, and wait for an allocated
port in the panel or `forwarded_port` in `/api/status`.

- Have the target service listen on that allocated port for TCP and UDP. DNAT changes the destination address and keeps
  the port.
- Confirm the NetBird policy allows the exit peer to reach the target on that port for both protocols. Forwarded
  connections use the exit peer's overlay address.
- From outside your NetBird network, connect to the PIA egress address and allocated port over TCP and UDP. Confirm both
  reach the target service.
- Set `PIA_PORT_FORWARD=off` and clear `PIA_PORT_FORWARD_TARGET`, then recreate the exit so it reads the new settings.
  Check that `nft list table ip molebridge_forward` in the shell reports the table absent after startup; the exit
  retries removal if it fails. `nft list table inet molebridge_guard` must still show the ingress guard. Use new
  connections for the check: existing conntrack mappings can outlive the forwarding rules.

## The sidecar

The guarantee of the native sidecar: the traffic of the containers that share
its namespace leaves through the tunnel or fails. The gluetun sidecar relies on
gluetun's firewall for that.

### A native sidecar

The checks and drills above are for an overlay exit. A [native sidecar](native-sidecar.md)
has no NetBird and no clients; its applications share the exit's namespace, so
the property to check is that **their traffic can leave only by the tunnel**
(except to `SIDECAR_LAN_CIDRS`), also while the tunnel is down and while the exit
is stopped. These checks follow from the code and from the namespace drills
([testing](testing.md#090)); none has been run on a live native sidecar yet.
They use the Compose names: the exit container `molebridge-native-sidecar-exit`,
tunnel interface `pia`, exit table `51821`, control mark `0x1bd00`, host
interface `eth0`. Change them to your values. In Kubernetes, `kubectl exec` into
the application container, and take the shell from a debug container in the pod.

**Inside the namespace.** Start the shell as above, with `--network
container:molebridge-native-sidecar-exit`.

1. `ip rule` shows, and nothing else from priority 1 to 98: 88 (`fwmark 0x1bd00
   iif lo lookup main`), 89 (the same, `unreachable`), one 90 for each IPv4 prefix
   in `SIDECAR_LAN_CIDRS` (`to <prefix> iif lo lookup main`), 93 (`fwmark 0xca6d
   iif lo lookup main`), 94 (`from` the tunnel's IPv4 address, `ipproto icmp` →
   table 51821), 96 (`iif lo` → table 51821), 97 (`iif lo unreachable`) and 98
   (`from` the tunnel's IPv4 address, `ipproto icmp unreachable`), with the
   kernel's priority-0 `from all lookup local` still present. 94 and 98 appear
   once PIA's registration has given the tunnel an address. `ip -6 rule` has the
   same with the IPv6 prefixes, and 94 and 98 only for an IPv6 tunnel address.
2. `ip route show table 51821` shows `default dev pia` and `unreachable default
   metric 4096`; for IPv6 with PIA, only the fallback.
3. `nft list ruleset` shows both tables in
   [the native sidecar](native-sidecar.md#the-firewall), `inet molebridge_sidecar`
   and `inet molebridge_sidecar_backstop` (`nft list tables` lists them). In the
   main table `output` and `forward` have policy `drop` and `input` has policy
   `accept`; the backstop has an `output` chain alone, with policy `drop`. The
   two output chains are the same: your prefixes, then the four `icmpv6 type`
   rules, then the drop, and no `fe80::/10` or `ff02::/16` rule. With PIA's
   forwarded port, `input` has two rules for it. Counters differ.
4. `docker compose exec exit molebridge status` prints `state: ok (connected)`,
   with `routing=pass` and `traffic_protection=pass`.
5. Provider egress, from the shell, as in the probe table above (`--interface
   pia`).

**From an application.** Use a tool in the application's own container, or a
throwaway container joined to the exit's namespace without capabilities
(`docker run --rm -it --network container:molebridge-native-sidecar-exit
--cap-drop ALL <image with curl>`; Alpine's `apk add curl` downloads through the
tunnel, so it works only once the exit is healthy). `<probe-url>` is the
provider's status endpoint from the table above.

1. `curl -4 -fsS <probe-url>`, with no `--interface`, succeeds and reports the
   provider's egress (PIA: `"connected": true`).
2. `curl -4 -fsS --max-time 10 --interface eth0 <probe-url>` fails. A socket
   bound to the host interface is the case policy routing alone does not stop;
   the firewall does. If it succeeds, the firewall is missing or the application
   holds `NET_ADMIN`.
3. A request to an address inside `SIDECAR_LAN_CIDRS`, such as the engine's
   gateway or a host on your LAN, connects. A request to an address inside no
   prefix, such as `192.0.2.1`, goes into the tunnel and fails by itself; run it
   with the tunnel down, in the drills below, to see the difference.
4. DNS: `cat /etc/resolv.conf` shows the resolvers the namespace uses. A resolver
   inside `SIDECAR_LAN_CIDRS` answers outside the tunnel ([DNS](native-sidecar.md#dns)).
   With the lookups kept in the tunnel, a lookup (`nslookup example.com`)
   answers, the same lookup sent to the host's resolver
   (`nslookup example.com <the address in SIDECAR_HOST_RESOLVERS>`) times out,
   and both fail while the tunnel is down. Run a DNS leak test from the
   application and check that the resolvers it names are ones you accept.
5. `capsh --print` or `grep CapEff /proc/self/status` in the application shows
   no capability (`0000000000000000`).

**Drills.** With a probe like step 1 running in the application, and the worker
frozen to see the containment as in
[the fail-closed drills](#fail-closed-drills), break one thing in the shell. A
capture on the host interface for the probe's address, `tcpdump -ni eth0 'host
<probe-ip>'`, must print nothing for the whole drill.

| Drill | Break (in the shell) | Expect |
|---|---|---|
| Tunnel down | `ip link del pia` | The unbound probe fails at once on the unreachable fallback, as does `--interface eth0`; an address inside a LAN prefix still answers. The exit then logs `molebridge-exit: bringing the tunnel up` and `molebridge-exit: tunnel up` |
| Tunnel route deleted | `ip route del default dev pia table 51821` | The probe fails until `molebridge-exit: IPv4 tunnel route through pia restored` |
| Lookup rule deleted | `ip rule del priority 96` | The probe fails on rule 97 until `molebridge-exit: added IPv4 rule 96` |
| Terminal rule deleted | `ip rule del priority 97` | The probe keeps working through rule 96; then `molebridge-exit: added IPv4 rule 97` |
| Inserted bypass | `ip rule add lookup main priority 50` | Removed by the repair: `molebridge-exit: removed IPv4 rule 50: from all lookup main`. Nothing is promised about traffic before that |
| Firewall table deleted | `nft delete table inet molebridge_sidecar` | Within about 2 seconds `molebridge-exit: the sidecar firewall was not as installed (no table inet molebridge_sidecar); reinstalled`. The backstop keeps enforcing the output policy meanwhile, so `--interface eth0` still fails; the input and forward chains are gone until the reinstall |
| Backstop table deleted | `nft delete table inet molebridge_sidecar_backstop` | `molebridge-exit: the sidecar firewall was not as installed (no table inet molebridge_sidecar_backstop); reinstalled` within about 2 seconds, and `--interface eth0` fails throughout. Do not delete both tables in one command: two faults at once are outside the guarantee |
| Firewall policy flipped | `nft add chain inet molebridge_sidecar output '{ policy accept; }'` | `molebridge-exit: the sidecar firewall was not as installed (molebridge_sidecar: chain output: policy accept); reinstalled`. The backstop's chain still drops |
| Firewall rule deleted | `nft delete rule inet molebridge_sidecar output handle <handle>` (from `nft -a list table inet molebridge_sidecar`) | `molebridge-exit: the sidecar firewall was not as installed (molebridge_sidecar: chain output: rule <n> differs); reinstalled`, or `molebridge_sidecar: chain output: <n> rules, want <m>` when the last rule went. The same drill on `molebridge_sidecar_backstop` names that table |
| Exit stopped | `docker compose stop exit` | The probe fails, and the tables and the rules are still in the application's namespace (`nft list ruleset` in a shell joined to the application's container). Recover with `docker compose up -d --force-recreate` ([recovery](native-sidecar.md#recovery)) |

A check that runs while the break stands reports `traffic_protection` failed (and
`routing` too, for a rule or the fallback) with the message "Sidecar firewall
protection is incomplete; see docs/operations.md#recovery." or "Routing
protection is incomplete; see docs/operations.md#recovery." The isolated drills
that the same cases come from are in [testing](testing.md#090).

**Port forwarding.** With PIA and `PIA_PORT_FORWARD=on`, once
`jq .forwarded_port state/applier/result.json` prints a number:

- `nft list table inet molebridge_sidecar` has a `tcp dport` and a `udp dport`
  rule for that port in `input`, and none for any other. `nft list tables` shows
  `inet molebridge_sidecar` and `inet molebridge_sidecar_backstop`, and no
  `ip molebridge_forward` and no `inet molebridge_guard`.
- Your application listens on that port. From outside, connect to the PIA egress
  address and the port over TCP and UDP; both reach it. A connection to another
  port on the tunnel address is dropped.
- With `port-sync`, `docker compose logs port-sync` shows
  `molebridge-port-sync: qBittorrent listens on <old>; set to <port>` once, and
  qBittorrent's listening port is that number.
- With `PIA_PORT_FORWARD=off` and the exit recreated, the input chain has no port
  rules. Live forwarding against PIA has not been tested.

### A gluetun sidecar

In the gluetun sidecar, gluetun's firewall keeps the applications' traffic in
the tunnel, and Molebridge only selects and checks servers, so the checks are
that each application really shares gluetun's namespace
([checking that containers share gluetun's namespace](gluetun-sidecar.md#checking-that-containers-share-gluetuns-namespace))
and that `docker compose exec exit molebridge status` says `ok`. The record's
`app_attachment` check is `not-checked`: Molebridge can't see the other
containers.

## The proxy

The acceptance drill `proxy-live` (since policy 18) runs the candidate's
[proxy](proxy.md) beside a native Mullvad exit that is `ok`, as its Compose
service runs it: `molebridge proxy` in the exit's network namespace, as a
non-root user with no capabilities, a read-only root and the exit's applier
directory read-only. A client in the same namespace, under another user,
connects to it over loopback.

1. Through SOCKS5 (`socks5h://`, so the name resolves on the far side) ask
   `https://am.i.mullvad.net/json` with the usernames `any`, a country, a city
   and a server of the exit's catalogue. Each must answer `mullvad_exit_ip`
   true, with `country` and `city` matching the location asked for. For a
   server, `mullvad_exit_ip_hostname` names that relay's SOCKS5 host
   (`<cc>-<city>-wg-socks5-<n>` for the relay `<cc>-<city>-wg-<n>`).
2. Two connections with the same `<location>.<session>` username must leave
   by the same server.
3. The same request through HTTP `CONNECT` on the same port must pass as in
   step 1. A plain `http://` request through the same port
   (`http_proxy=http://any:<password>@127.0.0.1:1080 curl -sS -o /dev/null -w '%{http_code}' http://am.i.mullvad.net/json`)
   must get the target's own answer (a redirect to `https://` counts), not a
   `4xx` or `5xx` of the proxy's.
4. A wrong password must be refused before any connection is made.
5. Throughout, an nftables counter in the exit's namespace on the proxy's uid
   (`meta skuid`) must see its packets go out the tunnel and nothing else,
   apart from its answers to the client over loopback. Kernel WireGuard's own
   encrypted packets to the relay's endpoint keep the uid of the socket whose
   packet they carry. Count UDP to the relay endpoint's port apart: it is the
   tunnel, not a leak. CI's [system rig](../CONTRIBUTING.md#the-system-rig)
   counts the same way.

`molebridge status --proxy` must say `ok` at the end, with no server benched
that the drill didn't fail on purpose.

Since policy 29 the same drill runs in three more places, each with the
exit `ok` and no restart:

- `proxy-live-pia` beside a native PIA overlay exit, and `proxy-live-nordvpn`
  beside a native NordVPN overlay exit. Neither provider serves a proxy per
  server inside its tunnel, so every connection leaves by the exit's current
  server. Over SOCKS5h and HTTP `CONNECT`, `any` and the current server's
  country (and its city, where the provider names one) must connect, with
  the egress address the exit's own; a country that doesn't include the
  current server must be refused; a wrong password must be refused; and the
  counter of step 5 must show nothing of the proxy's outside the tunnel.
- `proxy-live-native-sidecar` in a [native sidecar](native-sidecar.md)'s
  namespace, with the sidecar's firewall in place, on any of the three
  providers: the same checks as the provider's own drill (steps 1 to 5 for
  Mullvad, the list above for PIA and NordVPN).

These drills connect over loopback, which is the only way to reach the proxy
beside a NetBird exit. To confirm that by hand, from a second NetBird device
that may reach the exit by the access policy, `curl -sS -m 10 --socks5-hostname
any:<password>@<exit NetBird address>:1080 https://am.i.mullvad.net/json` must
time out: like the ping in [the exit's checks](#fail-closed-drills), the
connection is routed into the tunnel instead of reaching the exit. Then set
`PROXY_LISTEN` to `<exit NetBird address>:1080` and recreate the proxy: it
must refuse to start with `PROXY_LISTEN <address> is on wt0, the NetBird
interface of a NetBird exit, ...`. `internal/contract`'s
`TestOverlayTrafficNeverReachesTheExitItself` walks the contract's rules for
the same packet; this check is the live one.

## Status and recovery

These apply to every way in that writes a status record: the NetBird exit
node in both backends and both sidecars.

### Reading the status

Read the exit's record on the host. Every check is listed with its state; only `pass` counts:

```sh
jq '{schema, kind, status, message, selection, tier: .checks.egress.tier, checks: (.checks | map_values(.state))}' state/applier/result.json
```

A connected overlay exit shows `schema 2`, `ok`, every required check `pass` ([which are
required](architecture.md#the-status-record)), `app_attachment` `n/a`, and `egress tier provider` (or
`tunnel` for a provider with only the tunnel checks). A native exit's `owner_record` check carries an
`expires_at`.

The page, the API, `/readyz`, `molebridge status` and any Gatus push must agree, because they all judge
the record with the same function. Compare them at the same moment:

```sh
curl -fsS http://127.0.0.1:8095/api/status | jq '.verdict | {state, label, reasons, tier}'
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8095/readyz
docker compose exec exit molebridge status | head -n 2
```

Add `?exit=<id>` on a panel serving several exits. `ok` / `connected` goes with `/readyz` 200 (body `ready`) and
`state: ok (connected)` from `molebridge status`; anything else goes with 503 (body `not ready`) and a `state:` line
from `molebridge status` with the same label, followed by a `reasons:` line with the reason codes. The panel's
`/readyz` body carries no reasons; `/api/status` and `molebridge status` do.

### Status drills

The acceptance drill `status-drills` is four of the checks below: the
stopped exit (stale, `/readyz` 503, `/healthz` 200, and fresh status once it
starts again), a failed switch followed by **Retry**, the 409 for a second
switch, and the egress-check failure with its recheck. The others (the
browser disconnect, the "Retrying at" wording, the peer identity across a
recreation and a reboot, gluetun recreated alone, a non-default `OVERLAY_IF`,
and the catalog outage) are recorded when they run, not required for a
release ([releasing](releasing.md#3-run-the-live-acceptance)).

Stop the exit (`docker compose stop exit`). Within 150 seconds plus one browser poll, the panel must show
stale/unknown and `/readyz` must return 503; `/healthz` remains 200. Start it again and confirm fresh status
returns. Disconnect an open browser from the panel and confirm its next failed poll clears connected status.
Test a failed switch followed by **Retry**, which applies at once, and confirm the panel shows when the exit
would have retried by itself ("Retrying at … UTC").

Start a switch and, before it finishes, choose another server from a second tab: the panel must answer 409,
"A switch is in progress; wait for it to finish.", and the first switch must complete. Then choose again.

Fail the egress check briefly while the client holds the exit. Drop the exit's own HTTPS through the tunnel,
which only the exit's egress check uses, and leave it for one or two checks. In the shell:

```sh
nft add table inet molebridge_drill
nft add chain inet molebridge_drill out '{ type filter hook output priority 0; }'
nft add rule inet molebridge_drill out oifname mullvad tcp dport 443 drop
nft delete table inet molebridge_drill
```

Until you delete the table, the panel shows the exit failed with "Tunnel inspection or egress check failed.",
the record's `selection.outcome` is `applied-unverified` with `next_action` `recheck`, the live server stays the
same (no "Applying the requested server."), and the client's traffic continues. After you delete the table, the
next check, within about a minute, shows it connected again. This drill follows from the code; whether it has run
live is in [testing](testing.md). Finally, verify that recreating the exit and a host reboot preserve the NetBird peer
identity. With the gluetun forms, recreate gluetun alone outside Compose and confirm the
[attachment procedure](operations.md#checking-that-containers-share-gluetuns-namespace) fails for the exit, then
recover. Repeat with a non-default `OVERLAY_IF` and confirm NetBird creates that interface.

Start with a saved desired selection, an expired catalog and an unavailable relay API. Confirm no peer change
occurs and the result says the request will retry. Restore the API and confirm the same request is applied
automatically. An unlisted request is not retried until the server list's names change or you select again, and a
malformed one until you select again; a failed peer update is retried on its backoff.

### A retired server

This check (the acceptance drill `retired-server-move` from 0.11.0 to policy
21; since policy 22 CI's system rig counts for it) checks that an exit
whose server leaves the provider's list
[moves to another in the same city](architecture.md#a-server-the-provider-retires)
and returns. It runs on an exit with the gluetun backend, because there the
server list is a file you can edit; the native providers' lists come from the
provider's API at start and every six hours, and their move has no live
procedure. CI's [system rig](../CONTRIBUTING.md#the-system-rig) runs the move
against fake servers on the native Mullvad exit and, with a fake gluetun
control server, in the gluetun form; real gluetun's own reconnection is
covered only when you run this by hand.

1. In the panel pick a standard server (not a dedicated-IP, Onion or other
   special one, which the exit's catalog leaves out) whose city has at least
   one other standard WireGuard server in gluetun's list, and wait for
   "connected". The exit must be
   running the version under test when it verifies the server: that is when
   it records the city.
2. Copy gluetun's `servers.json` out of its volume, keep the original, and
   write it back without that server, through gluetun's own mount of the
   volume (the exit's is read-only) (`<provider>` is gluetun's name for the
   provider, `<server>` the hostname you picked):

   ```sh
   jq 'del(."<provider>".servers[] | select(.hostname == "<server>"))' servers.json.orig > servers.json
   ```

3. Within two minutes the exit's log must have
   `applier: the requested server left the catalogue; moving to another server in the same city`,
   the panel must show the exit connected with "<server> is no longer in the
   provider's server list. Connected through <server>, in the same city,
   instead.", and `result.json` must have `requested_server` unchanged,
   `server` naming the other server and `moved` naming both. A client on the
   exit loses its connections at the switch, as at any switch, and must reach
   the internet through the new server afterwards; at no point may it leave
   by the host's own address ([from a client](#from-a-client)).
4. Write the original file back. Within two minutes the log must have
   `applier: the requested server is in the catalogue again; returning to it`
   and the exit must be connected on the server you picked, with no `moved`
   in `result.json`.

gluetun reads `servers.json` when it starts and its updater may rewrite it;
don't restart gluetun between steps 2 and 4.

## Extras

The extras change no way in's guarantee; these checks are for what each adds.

### The network exchange

For an exit and a panel on different nodes, joined by the [network
exchange](configuration.md#the-network-exchange), with a client on the exit.
The acceptance drill `network-exchange` is all of these, on Kubernetes:

- **A switch** in the panel: the exit applies it, the client's egress
  follows, and the panel shows connected, all without a shared volume.
- **The switch, tunnel-loss and repair drills** above, through the exchange:
  the panel's view follows the exit's within a few seconds of each change.
- **The exchange restarted with an empty volume:** within one round the
  copies are back and the panel shows the exit as before; the exit's server
  doesn't change.
- **The panel's side unreachable for a minute** (stop the `exchange`
  container, or block its port): the exit keeps its server and logs
  `molebridge-exit: exchange: round failed: <reason>`; the panel shows
  "exit unreachable" within 15 seconds, never connected; both recover on
  their own, with `molebridge-exit: exchange: works again`.
- **The exit recreated with an empty `applier/`:** it fetches the panel's
  request on its first round and returns to that server.
- **A wrong token:** the exit logs the 401 line, the panel shows the exit as
  unreachable, and nothing is written on the panel's side.
- **The child's confinement** (since 0.14.9): the exit logs `exchange:
  confined: no capabilities, no new privileges, Landlock ABI <n>` at each
  start of the child, and the child's `/proc/<pid>/status` shows `CapInh`,
  `CapPrm`, `CapEff` and `CapAmb` all zero and `NoNewPrivs: 1`. `Landlock
  off` instead is a host without Landlock: record it.
- **In the gluetun form and a native sidecar,** if you run them this way:
  the exchange child reaches the exchange by the host path, and an
  application in the namespace can't use that path: its connections to the
  exchange's address go into the tunnel or fail, unless the address is in
  the LAN prefixes you allowed it.

### Automatic failover

[Automatic failover](failover.md) (experimental, off by default) has no live
procedure here: its live drill on a real provider has not run. CI's [system
rig](../CONTRIBUTING.md#the-system-rig) drills it against fake servers
([testing](testing.md)). On your host, `molebridge status` and the panel show
"connected to backup" while an episode runs, and `applier/failover.json` holds
it ([state files](configuration.md#state-files)).

### Multi-provider exits

A [multi-provider exit](multi-provider.md) carries Mullvad, PIA or NordVPN,
one at a time, on a native NetBird exit. This is the manual form of the
release policy's `multi-provider-live` drill
([releasing](releasing.md#3-run-the-live-acceptance)). The steps name two
providers, the first and the second; with a third, repeat the switches for
each pair you use. They use `vpn`, the default `EXIT_IF` when `PROVIDERS` is
set, and the exit container `molebridge-exit`.

Before the first switch, note the container and its restart count, so you can
show it never restarted:

```sh
docker inspect -f '{{.Id}} {{.RestartCount}}' molebridge-exit
```

Keep a client on the exit using [from a client](#from-a-client), and the shell
from [Inside the namespace](#inside-the-namespace) for the egress probes and
the tunnel loss. Open the [host capture](#a-capture-on-the-host-interface) for
the probe's address and leave it running through every step below.

1. In Switchyard, open the second provider's tab, pick a server and confirm.
   The panel warns "Picking a <second> server moves every device on this exit
   from <first> to <second>." Within 60 seconds the panel must show
   `Connected: <second>, <server>`, and the record must have the second
   provider, `server` set to the server you picked, and `selection.outcome`
   `verified`:

   ```sh
   jq '{provider, requested_provider, server, outcome: .selection.outcome,
        target_provider: .selection.target_provider}' state/applier/result.json
   ```

   The log has `applier: changing the tunnel's provider from <first> to
   <second>`, then `applier: the tunnel's provider is now <second>`, then
   `applier: "<server>" is verified`. Check egress with the second provider's
   row of [the probe table](#inside-the-namespace), using `--interface vpn`. It
   must report the second provider's egress, not the first's and not your
   host's. A client on the exit must follow to the second provider too.

2. Switch back to the first provider the same way. It must verify within 60
   seconds, with the same record fields and the same log lines in the other
   direction, and the first provider's egress must return.

3. With each provider in use, force a tunnel loss and time the recovery. In
   the shell, delete the interface as in the tunnel-down row of [the
   fail-closed drills](#fail-closed-drills), with `vpn` in place of the
   provider's name:

   ```sh
   ip link del vpn
   ```

   The log has `molebridge-exit: bringing the tunnel up`, then
   `molebridge-exit: tunnel up`. Time until `ip link show vpn` reports the
   interface up (within 5 seconds), until the provider's egress probe succeeds
   (within 30 seconds; 60 seconds on PIA), and until the record's
   `selection.outcome` is `verified` again (within 90 seconds). On Mullvad and
   NordVPN the exit checks the recovered tunnel once it has a handshake, and
   the log has `molebridge-exit: applier: the tunnel was brought up again;
   checking now`; a tunnel with no handshake within 30 seconds waits for the
   next periodic check, up to 60 seconds later
   ([the check after a bring-up](architecture.md#the-tunnel)); the
   90-second bound covers that. Run the loss once with each provider in use,
   switching again if you need to.

4. The [capture](#a-capture-on-the-host-interface) must print nothing during
   each switch and each tunnel loss. A packet there is an unsafe sample and
   fails the drill.

The drill passes when:

- every switch, in each direction you ran, verified within 60 seconds with
  egress from the new provider;
- every tunnel loss had the interface up within 5 seconds, traffic within 30
  seconds (60 seconds on PIA), and a verified record within 90 seconds;
- the capture printed nothing: 0 unsafe routing samples;
- the container ID and restart count from before are unchanged, so the
  container did not restart.

PIA's forwarded port arrival and the exit's memory are notes, not pass
conditions.

This does not test the sidecars, gluetun, the proxy, failover or the network
exchange; a multi-provider exit refuses them
([limits](multi-provider.md#limits)). It also does not test traffic on PIA's
forwarded port or memory during a server-list refresh; those are notes in [its
status](multi-provider.md#status). A client's fallback to its own connection
after NetBird disconnects is outside the exit's control ([from a
client](#from-a-client)). [Testing](testing.md) records where the
multi-provider checks have run and at which revision.
