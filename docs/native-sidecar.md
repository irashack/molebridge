# The native sidecar

**Everything the containers in the exit's namespace send leaves through the
tunnel, or not at all, apart from traffic to the LAN prefixes you list.** The
exit keeps that with a routing contract and an nftables firewall of its own,
both installed before the tunnel exists and both left in place when the exit
stops ([how](#how-it-keeps-traffic-in-the-tunnel)).

**Experimental.** It has run live with PIA, port forwarding included, on
Kubernetes only; Docker, podman-compose and Mullvad and NordVPN as native
sidecars are untested ([what was tested](#limits-and-what-wasnt-tested)).

The word "sidecar" has two meanings on this page. The *sidecar kind* is
Molebridge's name for an exit that other containers share. A *sidecar
container* is a Kubernetes feature: an init container with
`restartPolicy: Always`, which the [Kubernetes example](#kubernetes) uses for
the exit.

## Who it is for

Use this when your applications, in containers on one host or in one
Kubernetes pod, need a tunnel that Molebridge builds itself, in a network
namespace they share (`network_mode: service:exit`). The exit owns the
namespace and the WireGuard tunnel, as the [NetBird exit](netbird-exit.md)
does, but there is no NetBird peer and nothing is forwarded for other
devices. It is the only way in that offers PIA over WireGuard to containers,
and the only one that forwards PIA's port to them.

| | Native sidecar (`compose.native-sidecar.yaml`) | [gluetun sidecar](gluetun-sidecar.md) (`compose.sidecar.yaml`) |
|---|---|---|
| Who owns the tunnel | The exit container, with Molebridge's own WireGuard code | gluetun |
| Providers | Mullvad, PIA, NordVPN | Whatever gluetun drives over WireGuard with Molebridge: FastestVPN, IVPN, Mullvad, NordVPN, Surfshark, Windscribe |
| What keeps the applications' traffic in the tunnel | Molebridge: the routing contract and the firewall below, checked by the exit | gluetun's firewall, not checked by Molebridge |
| Stays closed while the exit is down | Yes: the rules and the firewall stay when the exit stops or restarts | Depends on gluetun's firewall |
| PIA port forwarding | Yes, to the namespace itself | No |
| Live record | PIA, on Kubernetes | NordVPN, on Kubernetes and rootless Podman |

Choose the native sidecar for PIA over WireGuard. gluetun supports PIA over
OpenVPN only, and Molebridge's gluetun forms don't offer PIA. Choose the
gluetun sidecar when you need one of gluetun's other providers, or want
gluetun's own firewall and features. Mullvad and NordVPN work in both; only
the gluetun sidecar has had a live pass with them. For programs that opt in
rather than whole containers, the [proxy](proxy.md) can run in this
namespace too. [The menu](menu.md) compares every way in.

## What you run

`compose.native-sidecar.yaml` with `.env.native-sidecar.example`, or the
same services written by `molebridge init` with the `sidecar` way in and a
native provider ([setup](setup.md#molebridge-init)). Every service runs the
`ghcr.io/irashack/molebridge-core` image, the binary without NetBird:

| Service | Role |
|---|---|
| `exit` | Owns the namespace, the tunnel, the routing contract and the firewall. `EXIT_KIND=sidecar`, `TUNNEL_BACKEND=native`. Capabilities `NET_ADMIN`, `NET_RAW` and `DAC_OVERRIDE`, every other one dropped |
| your applications | In a Compose file of your own, with `network_mode: service:exit` and no capabilities ([set up](#set-up)). `example-app`, a busybox that only sleeps, stands in under the `example` profile |
| `port-sync` | Optional, PIA only, under the `port-sync` profile: keeps qBittorrent's listening port on PIA's forwarded port ([port forwarding](#port-forwarding)) |
| `switchyard` | The panel, optional ([Switchyard](switchyard.md#a-native-sidecars-tab)) |

To run this sidecar beside other exits in your own Compose project, for
example with a proxy-only Mullvad exit, see
[several exits in one project](several-exits.md).

## Prerequisites

Besides the [host requirements](prerequisites.md) (kernel WireGuard and
nftables), the namespace must not filter reverse paths strictly. The kernel
validates the source of an arriving packet with a route lookup back to it, and
for a reply to the exit's own traffic that lookup runs from loopback. The
sidecar's `iif lo` rules send a lookup from loopback to the tunnel, so under
strict filtering the replies to the exit's own requests and the tunnel's UDP
arriving on `HOST_IF` are dropped, and the tunnel never comes up. Strict means
that the larger of `net.ipv4.conf.all.rp_filter` and
`net.ipv4.conf.<HOST_IF>.rp_filter` is 1, because the kernel uses the larger.
Loose (2) and off (0) both work.

The exit reads both values after it installs the firewall. If the larger is 1
it logs this line (here with `eth0` as `HOST_IF`):

```text
molebridge-exit: warning: net.ipv4.conf.eth0.rp_filter is strict (1): replies arriving on eth0 are dropped and the tunnel cannot come up; set rp_filter to 0 or 2 for this namespace (docs/native-sidecar.md)
```

The exit goes on running; the warning is the only sign it gives. A container
usually cannot write this sysctl itself. In Compose, `sysctls:` on the exit
service can set it. In Kubernetes the value a pod starts with comes from the
node and the network plugin: on the k0s cluster with Cilium that this form was
tested against, pods had `all=0` and `eth0=2`, so nothing needed changing.
Check yours with `kubectl exec <pod> -c exit -- cat
/proc/sys/net/ipv4/conf/all/rp_filter` and the same path for `eth0`. If the
warning does not go away, see
[troubleshooting](troubleshooting.md#a-native-sidecar).

## How it keeps traffic in the tunnel

The exit installs two layers before the tunnel exists, the firewall first.
Both stay when the exit stops or restarts; only the tunnel link is removed.
The design is in [architecture](architecture.md#the-native-sidecar).

### The routing contract

Policy routing sends everything the namespace sends to the exit table, whose
only routes are the tunnel's default route and an `unreachable` fallback. The
rules are for IPv4 and IPv6 alike. `iif lo` selects locally generated packets;
nothing is forwarded in a sidecar. With the defaults (`EXIT_TABLE=51821`, which
is `0xca6d`, and `CONTROL_MARK=0x1bd00`) `ip rule` shows:

| Priority | Rule | Purpose |
|---|---|---|
| 88 | `fwmark 0x1bd00 iif lo lookup main` | The exit's own host-path traffic: the provider's login and server list, PIA's registration with the server's public address, and their name lookups ([below](#the-exits-own-traffic)) |
| 89 | `fwmark 0x1bd00 iif lo unreachable` | Backstop behind 88 |
| 90 | `to <prefix> iif lo lookup main`, one per `SIDECAR_LAN_CIDRS` prefix of the family | The applications' LAN, outside the tunnel |
| 93 | `fwmark 0xca6d iif lo lookup main` | WireGuard's own encapsulated UDP, which the tunnel device marks with `EXIT_TABLE` |
| 94 | `from <tunnel address> ipproto icmp lookup 51821` | ICMP errors the namespace generates for tunnel traffic return through the tunnel, as on a native overlay exit. IPv6 uses `ipproto ipv6-icmp` |
| 96 | `iif lo lookup 51821` | Everything else the namespace sends: the tunnel |
| 97 | `iif lo unreachable` | Terminal guard if rule 96 or the exit table is gone |
| 98 | `from <tunnel address> ipproto icmp unreachable` | Backstop behind 94 |
| — | `unreachable default metric 4096 table 51821` | Fallback when the tunnel route is absent |

Rules 94 and 98 follow the native overlay logic exactly, including PIA's
change of address ([providers](providers.md#how-pia-differs)). Molebridge owns
priorities 1 to 98 in the namespace. The kernel's priority-0 `lookup local`
rule is left alone, and anything else in 1 to 98 is removed by the repairer
like any other drift ([drift and repair](architecture.md#drift-and-repair)).
There is no local-delivery guard and no temporary priority-80 rule: the
firewall, installed first, already drops what is not tunnel, LAN, loopback or
marked. The install order is 97, 96, 98, 89, 88, 90, 93 and 94, so the terminal
guard and the tunnel lookup stand before any exception, also in a namespace
that kept a previous run's rules.

The deletion check judges every rule or route the repairer would delete
([the deletion check](architecture.md#the-deletion-check-and-what-it-assumes)).
For a native sidecar a packet to loopback or a local address may end anywhere;
a control-marked packet may leave only by `HOST_IF` or the tunnel interface, or
be refused; a WireGuard-marked packet or one to a `SIDECAR_LAN_CIDRS` prefix may
end anywhere; and any other packet may leave only by the tunnel interface or be
refused. Neither `HOST_IF` nor the tunnel is an escape for a control-marked
packet: rule 88 looks it up in the main table, and a tunnel address with a
subnet puts a route for that subnet in main. A control-marked packet that would
leave by any other device is an escape, and so is an unmarked packet that would
leave by the host interface; a deletion that would allow either is kept.

No sysctl is needed. A native overlay exit sets
`net.ipv4.icmp_errors_use_inbound_ifaddr` for the errors it generates on
forwarded traffic; a sidecar forwards nothing, and its routing status never
depends on that setting.

### The firewall

The exit installs two tables, both in family `inet`: `molebridge_sidecar`, and
`molebridge_sidecar_backstop`, which holds a copy of the output chain and
nothing else. This is what `nft list ruleset` prints for the defaults, with
`SIDECAR_LAN_CIDRS=198.51.100.0/24,2001:db8::/32`, `EXIT_IF=pia` and a forwarded
port of 43210 (the counters differ on a live exit; the input chain has no port
rules when no port is forwarded):

```text
table inet molebridge_sidecar {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "pia" accept
		meta mark 0x0000ca6d accept
		meta mark 0x0001bd00 accept
		ip daddr 198.51.100.0/24 accept
		ip6 daddr 2001:db8::/32 accept
		icmpv6 type nd-router-solicit accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type mld2-listener-report accept
		counter packets 0 bytes 0 drop
	}

	chain input {
		type filter hook input priority filter; policy accept;
		iifname "pia" ct state established,related accept
		iifname "pia" tcp dport 43210 accept
		iifname "pia" udp dport 43210 accept
		iifname "pia" counter packets 0 bytes 0 drop
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
table inet molebridge_sidecar_backstop {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "pia" accept
		meta mark 0x0000ca6d accept
		meta mark 0x0001bd00 accept
		ip daddr 198.51.100.0/24 accept
		ip6 daddr 2001:db8::/32 accept
		icmpv6 type nd-router-solicit accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type mld2-listener-report accept
		counter packets 0 bytes 0 drop
	}
}
```

The output chain admits loopback, the tunnel interface, the two marks, your
LAN prefixes (IPv4 first, then IPv6, in the order you wrote them) and four
ICMPv6 types: router solicitation, neighbour solicitation, neighbour
advertisement and MLDv2 listener reports, which IPv6 on the host link needs
(neighbour discovery works without static entries). Everything else is counted
and dropped. The input chain accepts replies on the tunnel and, when PIA
forwards a port, new TCP and UDP connections to that port, and drops the rest
of what arrives on the tunnel; traffic arriving on other interfaces is
accepted. The forward chain drops everything.

With `SIDECAR_HOST_RESOLVERS` set, both output chains also drop DNS to the LAN:
four rules after the marks and before the LAN prefixes, `tcp dport 53`,
`tcp dport 853`, `udp dport 53` and `udp dport 853`, each counted and dropped.
They come after the tunnel and the marks, so lookups into the tunnel and the
exit's own marked lookups still leave; an application's lookup to any resolver
on the LAN, such as the cluster's DNS pods, does not ([DNS](#dns)). DNS over
HTTPS to a LAN host is ordinary HTTPS to the firewall and is not stopped.

The exit does not admit IPv6 link-local (`fe80::/10`) or multicast (`ff00::/8`)
destinations as such. Linux routes `ff00::/8` through the local table, so a
blanket accept for them would let an unprivileged application send UDP
multicast, and UDP to a link-local address, out of the host interface. The four
ICMPv6 types are not open to an application: an ICMPv6 datagram socket sends
echo requests only, and a raw socket needs `CAP_NET_RAW`. An application's
multicast or link-local traffic leaves only if `SIDECAR_LAN_CIDRS` lists the
destination; the drills in [testing](testing.md#090) check both outcomes.

Why two tables: a packet is sent only if every output base chain accepts it,
and the main table's output chain and the backstop's are separate. Delete either
table and the other still enforces the output policy. Deleting the main table
also removes the input and forward chains, which the backstop does not repeat,
until the repair. Two faults at once, such as `nft flush ruleset`, are outside
the guarantee, as they are for the routing contract.

The exit installs both tables in one transaction that deletes earlier ones and
adds the new, so there is never a moment without them, and it reads both back
after every install and every 2 seconds. It compares chains, hooks, priorities,
policies and rules in order, not counters. An extra rule, a comment, a changed
policy or a missing chain or table is a difference in either table, and the
reason names the table
([troubleshooting](troubleshooting.md#a-native-sidecar)).

Marks are matched exactly. Setting a socket mark (`SO_MARK`) needs
`CAP_NET_ADMIN`, or, from Linux 5.17, `CAP_NET_RAW` alone. A socket that
carries the control mark or the WireGuard mark passes rules 88 and 93 and both
tables to the host interface, so an application that can mark a socket can
leave outside the tunnel. Give the applications no capabilities at all, in
particular not `NET_RAW`: Docker's default capability set includes it, which
is why every example here has `cap_drop: [ALL]` (and the Kubernetes example
`drop: [ALL]`). An application that only needs `ping` can use an ICMP
datagram socket, which needs no capability, instead of `NET_RAW`. A
namespace drill checks both sides: a sender with no capabilities is refused
the control mark, and one with `NET_RAW` alone sets it and reaches an address
outside `SIDECAR_LAN_CIDRS` ([testing](testing.md#090) records what has run).

### Why both

A routing rule decides where a route lookup goes. A socket that an application
binds to an interface (`SO_BINDTODEVICE`, which any process may do since
Linux 5.7) is not looked up the same way: when the lookup fails, the kernel
assumes the destination is on-link and sends the packet out of the bound
device (`ip_route_output_key_hash_rcu`). With the tunnel down and the fallback
route in place, an application could bind to the host interface and reach the
network outside the tunnel. The firewall's output policy drops that packet, in each of its two tables. The
contract, for its part, routes ordinary traffic into the tunnel and turns it
into an error when the tunnel route disappears; the firewall alone would not
route anything. The namespace drills check both, in [testing](testing.md#090).

### The exit's own traffic

The exit's own requests must not depend on the tunnel they set up, so in a
native sidecar every request that is not bound to the tunnel interface carries
the control mark, `CONTROL_MARK`. Rule 88 sends it to the main table and the
firewall admits it. In the main table it leaves by the host interface, except
that a tunnel address with a subnet puts a route for that subnet in main, so a
request to an address in that subnet can go into the tunnel. That covers the
provider's login and server-list downloads, PIA's token and its registration
with the server's public address, and the Gatus push. The exit resolves those
requests' host names with Go's own resolver over sockets that carry the same
mark, so the lookups take the host path too.

Requests bound to the tunnel interface, the egress checks and PIA's
port-forwarding calls, carry no mark and follow rule 96 into the exit table.
The applications get no capability, in particular not `NET_RAW` (which can set
a socket mark from Linux 5.17), so they cannot mark a socket and cannot use the
host path.

### What stays when the exit stops

The stop sequence removes the tunnel link and nothing else
([the stop sequence](architecture.md#the-stop-sequence)). The rules, the
fallback and the firewall stay, so the applications in the namespace have no
route out except to your LAN prefixes and no tunnel to use. When the exit
starts again in the same namespace it replaces both firewall tables in one
transaction, repairs the rules, and builds the tunnel. This is what lets a
Kubernetes pod keep its namespace across a container restart. Under Docker, restarting or
recreating the exit gives it a new namespace instead; see
[recovery](#recovery).

## What is checked, and by whom

| Property | Checked by | How |
|---|---|---|
| The routing contract: its rules and the exit table's fallback, in both address families | the exit | Read back from the kernel on every change and on a full pass every `ROUTING_RECONCILE_INTERVAL` seconds, repaired when it differs. The `routing` check |
| The firewall: tables `inet molebridge_sidecar` and `inet molebridge_sidecar_backstop` are exactly what the exit installed | the exit | Both read back every 2 seconds, both replaced in one transaction when either differs. Part of the `traffic_protection` check, which also needs `routing` to pass |
| The peer, the handshake and egress through the tunnel | the exit | The peer and handshake through WireGuard's netlink interface, against the provider's server list; egress through the provider's own check, as with a native overlay exit |
| An application's traffic really stays in the tunnel, including during a reconnect | the contract and the firewall | The exit checks that they are in place; it sends no test traffic from the applications' side. The drills in [verification](verification.md#a-native-sidecar) do |
| DNS | nothing | Not tunnelled and not checked; see [DNS](#dns) |
| Your applications are in the exit's current namespace | you, with the attachment procedure | `app_attachment` stays `not-checked`; see [operations](operations.md#checking-that-containers-share-gluetuns-namespace) |
| The application listens on the forwarded port | `molebridge port-sync` for qBittorrent, otherwise you | [Port forwarding](#port-forwarding) |

Five checks are required for the exit to count as connected: `routing`,
`traffic_protection`, `peer`, `handshake` and `egress`. `netbird` and
`owner_record` are `n/a` and `app_attachment` is `not-checked`
([the status record](architecture.md#the-status-record)). A failed firewall
shows as `traffic_protection` failed with `from: "firewall"` and the message
"Sidecar firewall protection is incomplete; see docs/operations.md#recovery."
A failed contract shows as `routing` and `traffic_protection` both failed,
with "Routing protection is incomplete; see docs/operations.md#recovery."

## Settings

Compose sets `EXIT_KIND=sidecar` and `TUNNEL_BACKEND=native` itself. All
settings are [configuration](configuration.md#native-sidecar) too; the refusals
below are printed as `molebridge-exit: <message>`, and `check-config` shows
them without starting anything.

| Setting | Default | Meaning |
|---|---|---|
| `EXIT_KIND` | `overlay` | `sidecar` selects this kind with the native backend |
| `TUNNEL_BACKEND` | `native` | Must be `native`. `wireguard` is read as `native` |
| `PROVIDER` | `mullvad` (`pia` in the Compose file) | `mullvad`, `pia` or `nordvpn` |
| `EXIT_IF` | `mullvad` (`pia` in the Compose file) | The tunnel interface, and the tunnel config's file name under `tunnel/wg_confs/`: up to 15 characters, letters, digits and underscore first, then also `.` and `-` |
| `EXIT_TABLE` | `51821` | The exit table, and the tunnel device's firewall mark. A whole number from 256 to 2147483647 with no leading zero. Tables 51820 and 7120 are not reserved here: no gluetun and no NetBird runs |
| `HOST_IF` | `eth0` | The namespace's interface toward the host. Docker and Kubernetes name it `eth0`; rootless Podman with pasta copies the host's interface name. The deletion check judges the control-marked path against it and the watcher follows it; the firewall doesn't use it. Not `lo`, not `EXIT_IF` |
| `CONTROL_MARK` | `0x1bd00` | The mark on the exit's own host-path sockets: lowercase hexadecimal with a leading `0x`, no leading zero, low byte zero. Must differ from `EXIT_TABLE` |
| `SIDECAR_LAN_CIDRS` | empty | The networks your applications may reach outside the tunnel, below |
| `SIDECAR_HOST_RESOLVERS` | empty | Up to three resolver addresses, comma-separated, for the exit's own lookups in place of the namespace's resolvers: set it when those are reachable only through the tunnel ([DNS](#dns)) |
| `PIA_PORT_FORWARD` | `off` | `on` forwards one PIA port to the namespace itself; see [port forwarding](#port-forwarding) |

`SIDECAR_LAN_CIDRS` is a comma-separated list of IPv4 and IPv6 prefixes. Put
in it the networks the applications must reach without the tunnel: in
Compose, the engine's network, which published ports and their replies use;
in Kubernetes, the pod range and anything that connects to the application
(the Service range too if the applications must reach a Service). Each entry must be a network prefix written with its network
address (`198.51.100.0/24`, not `198.51.100.5/24`). Spaces around an entry are
dropped. There can be at most 16 entries, IPv4 and IPv6 together. An
application's IPv6 multicast and link-local traffic leaves only to a destination
these prefixes cover ([the firewall](#the-firewall)). The exit refuses:

| Message | Cause |
|---|---|
| `SIDECAR_LAN_CIDRS must have at most 16 entries` | More than 16 |
| `SIDECAR_LAN_CIDRS: empty entry is not a network prefix` | An empty entry, such as a trailing comma |
| `SIDECAR_LAN_CIDRS: <entry> is not a network prefix` | Not a prefix (no `/`, a bad address or length), or an IPv4-mapped IPv6 address |
| `SIDECAR_LAN_CIDRS: <entry> is a default route` | A `/0` prefix |
| `SIDECAR_LAN_CIDRS: <entry> must use the network address` | Host bits set |
| `SIDECAR_LAN_CIDRS: <entry> is duplicated` | The same prefix twice |
| `SIDECAR_HOST_RESOLVERS must have at most 3 entries` | More than 3 |
| `SIDECAR_HOST_RESOLVERS: "<entry>" is not a resolver address` | Not a bare IP address (a port, a name, an empty entry, a zone), or an unspecified, multicast or IPv4-mapped address |
| `SIDECAR_HOST_RESOLVERS: <entry> is duplicated` | The same address twice |

Beyond that the exit checks nothing about breadth: a `/1` prefix is accepted
and sends half the address space outside the tunnel. Anything in the namespace
can reach a LAN prefix without the tunnel, so list your own networks, not
broad ranges such as `10.0.0.0/8` unless you mean them. When PIA assigns a
tunnel address inside one of these prefixes or one of the namespace's own, the
exit refuses to use it and the registration is retried on the usual backoff
([retries](operations.md#retries)); a prefix that covers the addresses PIA
hands out keeps that registration from succeeding.

These are refused as well:

| Message | Cause |
|---|---|
| `EXIT_KIND must be overlay or sidecar`, `TUNNEL_BACKEND must be native or gluetun` | A value outside the two |
| `PROVIDER must be mullvad, pia or nordvpn` | Any other provider, a `gluetun-*` id included |
| `OVERLAY_CIDR is for the overlay kind; a sidecar has no overlay`, and the same for `OVERLAY6_CIDR` and `OVERLAY_IF` | One of the three is set |
| `invalid interface name`, `invalid HOST_IF` | `EXIT_IF` or `HOST_IF` is not a valid interface name |
| `HOST_IF must name the namespace's host interface, not lo, the overlay or the tunnel` | `HOST_IF` is `lo` or the same as `EXIT_IF` |
| `EXIT_TABLE must be numeric`, `EXIT_TABLE must be canonical decimal`, `EXIT_TABLE must be 256..2147483647` | The table number |
| `CONTROL_MARK must be lowercase hexadecimal like 0x1bd00`, with `, low byte zero` appended when the low byte is set | The mark |
| `CONTROL_MARK and EXIT_TABLE must differ` | Both are the same number |
| `PIA_PORT_FORWARD_TARGET is for the overlay kind; a sidecar's forwarded port reaches the namespace itself` | The target is set; it is refused whatever `PIA_PORT_FORWARD` says |

`NB_*` and `WT_*` settings are ignored: no NetBird runs. The tunnel config, the
PIA login, `SERVER`, the panel and the Gatus settings mean what they mean in a
native overlay exit ([configuration](configuration.md)).

## DNS

Molebridge doesn't configure the applications' DNS. They use the namespace's
`/etc/resolv.conf`, which your engine writes, and the routing decides the path
of a lookup like any other packet:

- A resolver inside `SIDECAR_LAN_CIDRS` answers outside the tunnel. Your
  applications' lookups reach it, and whatever it forwards upstream leaves
  from its own network, not through the tunnel. In Kubernetes that is the
  cluster's DNS service when you list the Service range.
- A resolver outside `SIDECAR_LAN_CIDRS` is reached through the tunnel. If the
  provider's network does not let it answer, lookups fail, and while the
  tunnel is down they fail too.
- The exit's own lookups (the provider's login and server list, before the
  tunnel exists) are marked and go to the host
  ([above](#the-exits-own-traffic)). By default they ask the same resolvers
  as the applications; `SIDECAR_HOST_RESOLVERS` names others.

To keep the applications' lookups inside the tunnel:

1. Point the namespace at the provider's resolver inside the tunnel: PIA's is
   `10.0.0.243` (and `10.0.0.242`), Mullvad's `10.64.0.1`. In a pod set
   `dnsPolicy: None` and `dnsConfig.nameservers`; in Compose, `dns:` on the exit
   service. On a user-defined network, Compose's default, the namespace asks
   the engine's embedded resolver at `127.0.0.11`, which forwards to those
   servers itself; that form is untested, so check where the lookups go with
   the DNS check below.
2. Leave that resolver, and any resolver you don't want the applications to
   use, out of `SIDECAR_LAN_CIDRS`. In Kubernetes leave the Service range out
   unless an application must reach a Service.
3. Set `SIDECAR_HOST_RESOLVERS` to a resolver the host path reaches, such as
   the cluster's DNS service address (`kubectl -n kube-system get service
   kube-dns`). The exit's marked lookups reach it whatever `SIDECAR_LAN_CIDRS`
   says. Setting it also makes the firewall drop the applications' DNS
   (ports 53 and 853) to the LAN prefixes ([the firewall](#the-firewall)), so
   they can't query the cluster's DNS pods, which sit in the pod range,
   either.

Then run the DNS check in [verification](verification.md#a-native-sidecar).
The exit's lookups through `SIDECAR_HOST_RESOLVERS` have unit tests; the
Kubernetes form is what the live acceptance runs ([testing](testing.md#090)).

## Set up

You need Docker with Compose 2.24 or later, a kernel where the `wireguard`
module is loaded or loadable, and an account with Mullvad, PIA or NordVPN.
Rootless Podman with podman-compose is untested for this form. No Python is
needed. [Setup](setup.md) has the steps every way in shares; these are the
native sidecar's. If `molebridge init` wrote your `compose.yaml` and `.env`,
skip the copy in step 1 and use its files where the steps name
`compose.native-sidecar.yaml`.

1. From the verified, extracted bundle ([setup](setup.md#1-download-and-verify)):

   ```sh
   cp .env.native-sidecar.example .env
   mkdir -p state/panel state/applier secrets/pia tunnel/wg_confs
   chmod 700 secrets secrets/pia tunnel/wg_confs
   IMAGE=$(grep -o 'ghcr.io/irashack/molebridge[^ "]*' compose.native-sidecar.yaml | head -1)
   ```

   `secrets/pia` must exist for every provider; Compose refuses to start when it
   is missing. Set `PANEL_USER` to the uid:gid that owns `state/` (`0:0` and
   `PANEL_ALLOW_ROOT=1` under rootless Podman), as in
   [configuration](configuration.md#overrides).

2. Edit `.env`. Set `PROVIDER` and `EXIT_IF` to match (`pia` and `pia`, or
   `mullvad` and `mullvad`, or `nordvpn` and `nordvpn`). Set
   `SIDECAR_LAN_CIDRS` to the networks your applications must reach outside
   the tunnel, including the engine's network if you publish a port (the subnet that
   `docker network inspect` shows for your project's network): a published
   port's replies are dropped if it isn't listed. The example file's
   `198.51.100.0/24` is a documentation range; replace it. Set `SERVER` to a
   server or PIA region id if you want the exit to converge to it without the
   panel.

3. Create the tunnel config and, for PIA, store the login, as in
   [setup](setup.md#3-create-the-tunnel-config). For PIA that is:

   ```sh
   docker run --rm --user "$(id -u):$(id -g)" \
     -v "$PWD/tunnel/wg_confs:/out" \
     "$IMAGE" prepare-config --pia /out/pia.conf

   (umask 077; printf '%s' 'p1234567' > secrets/pia/username)
   (umask 077; read -rs pia_password && printf '%s' "$pia_password" > secrets/pia/password)
   ```

4. Add your applications in a Compose file of your own, for example
   `compose.apps.yaml`:

   ```yaml
   services:
     downloader:
       image: <your image, pinned>
       network_mode: service:exit
       cap_drop: [ALL]
       depends_on:
         exit:
           condition: service_healthy
           restart: true
   ```

   Then, in `.env`, set `COMPOSE_FILE=compose.native-sidecar.yaml:compose.apps.yaml`
   (podman-compose doesn't read it from `.env`: pass the files with `-f`,
   [rootless Podman](prerequisites.md#rootless-podman))
   and remove `COMPOSE_PROFILES=example` once yours are in; until then the
   example application, a busybox that only sleeps, stands in. Give the
   applications no capabilities (`cap_drop: [ALL]`; Docker's default set
   includes `NET_RAW`): without `NET_ADMIN` they cannot change the rules, and
   without `NET_ADMIN` or `NET_RAW` they cannot mark a socket past the
   firewall. To reach an application from
   the host, publish its port on the `exit` service (the comment in the Compose
   file shows where) and list the engine's network in `SIDECAR_LAN_CIDRS`.

5. For qBittorrent with PIA's forwarded port, set `PIA_PORT_FORWARD=on`, put
   qBittorrent's Web UI login in `secrets/port-sync/username` and
   `secrets/port-sync/password` (mode 0600, one value per file), and add the
   `port-sync` profile: `COMPOSE_PROFILES=example,port-sync`. Turn on
   qBittorrent's Web UI and have it listen on `PORT_SYNC_URL`, `127.0.0.1:8080`
   by default.

6. Start and check:

   ```sh
   docker compose config --quiet
   docker compose pull
   docker compose run --rm --no-deps exit check-config
   docker compose up -d exit switchyard
   docker compose logs exit
   ```

   `check-config` prints `molebridge-exit: configuration accepted
   (/config/wg_confs/pia.conf: no address (the exit sets it))` or the one line
   naming what it refused ([troubleshooting](troubleshooting.md#a-native-sidecar)).
   The log should show, in order, `molebridge-exit: molebridge <version>`,
   `molebridge-exit: the sidecar firewall is installed`,
   `molebridge-exit: rules installed; the exit table holds its unreachable fallback`,
   `molebridge-exit: bringing the tunnel up` and `molebridge-exit: tunnel up`.

7. Open `http://127.0.0.1:8095` (or your `PANEL_PORT`). With PIA or NordVPN,
   choose a region or server now unless you set `SERVER`: until then the
   exit has no tunnel address, stays unhealthy, and the applications, which
   wait for it, don't start. Then start the rest and read the status:

   ```sh
   docker compose up -d
   docker compose exec exit molebridge status
   ```

   The applications' connections may drop during a switch.

8. Run the checks in [verification](verification.md#a-native-sidecar) before you
   rely on it, and the attachment procedure
   ([operations](operations.md#checking-that-containers-share-gluetuns-namespace))
   after every start, recreation or reboot.

### Starting at boot

`depends_on` with `condition: service_healthy` holds your applications back
only when `docker compose up` starts them. After a reboot or an engine
restart, Docker starts every `restart: unless-stopped` or `restart: always`
container by itself, without waiting for anything, and an application that
shares the exit's namespace can then run before the exit has installed its
firewall and rules, while the namespace still has the host's routes. Nothing
keeps its traffic in the tunnel in that window.

So give your applications `restart: "no"`, as `example-app` has, and start
the stack at boot with Compose, which waits for the exit to be healthy. The
exit and `port-sync` keep `unless-stopped` (port-sync only reads a file and
talks to the namespace's loopback). For example, a systemd unit:

```ini
[Unit]
Description=Molebridge native sidecar and its applications
Requires=docker.service
After=docker.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/path/to/molebridge
ExecStart=/usr/bin/docker compose up -d --wait

[Install]
WantedBy=multi-user.target
```

With Podman and Quadlet units, give each application's unit `Requires=` and
`After=` on the exit's, and an `ExecStartPre=` that waits for
`molebridge health --guarded` in the exit container
([the startup gate](#the-startup-gate)). Neither form has been tested at boot
([testing](testing.md#090)).

## Choosing and switching servers

Choose a server (Mullvad, NordVPN) or a region (PIA) in
[Switchyard](switchyard.md), or set `SERVER` in `.env` (or the pod's
environment) to keep the exit on one; the panel then shows it read-only
([a server set in configuration](configuration.md#a-server-set-in-configuration)).
With PIA (no tunnel address yet) or NordVPN (no peer yet) the exit has no
working tunnel until a server is chosen, so it stays unhealthy and the applications, which wait for it, don't
start; in a pod without a panel, set `SERVER`.

A switch replaces the tunnel's peer (and with PIA its address) inside the
same namespace, under the routing contract and the firewall, so the
applications' connections may drop but don't leave outside it, apart from
your LAN prefixes. With
PIA a switch also changes the forwarded port. [Automatic
failover](failover.md) (experimental, off by default) works here as on the
NetBird exit.

## Port forwarding

With PIA, `PIA_PORT_FORWARD=on` forwards one port to the namespace itself. It
needs no target. After each healthy switch the exit asks PIA for a port through
the tunnel and binds it again every ten minutes (PIA drops a port that isn't
bound for 15), as on an overlay exit, and lists only regions that offer
forwarding ([providers](providers.md#port-forwarding)). A sidecar has no DNAT
table (`ip molebridge_forward`) and no ingress guard (`inet molebridge_guard`):
the firewall's input chain admits the port instead. Each time the port changes
or goes away, the exit installs the firewall again with the new port, or with
none.

The port is published in `result.json` as `forwarded_port`, with `port_forward`
and `port_forward_error`, and Switchyard shows it under Diagnostics. PIA picks
the number and it can change after a switch, a re-registration or a restart.
Your application has to listen on that port itself; there is no port
translation. This opens a port to the Internet: anyone can connect to it, and
the connection reaches your application.

For qBittorrent the `port-sync` role keeps the listening port in step
([tools reference](tools-reference.md#port-sync)). It runs as its own container
in the same namespace, with no capabilities, reads the exit's record from a
read-only mount and calls qBittorrent's Web API on loopback. In Compose it is
the `port-sync` service, started by the profile of that name. Any other
application needs its own way to follow `forwarded_port`.

## Kubernetes

The example runs the exit as a Kubernetes sidecar container beside an
application, and `port-sync` as a further container. This is the form the live
acceptance on Kubernetes uses, but it is not a packaged or supported form:
Molebridge ships no manifests. It has run live in this form, with PIA
([testing](testing.md#090)). Adapt it, and check it with the
[verification](verification.md#a-native-sidecar) drills in your own cluster.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: downloader
spec:
  dnsPolicy: None                      # every lookup through the tunnel (DNS)
  dnsConfig:
    nameservers: ["10.0.0.243", "10.0.0.242"]   # PIA's resolvers, inside the tunnel
  initContainers:
    - name: exit
      image: ghcr.io/irashack/molebridge-core:<tag>@sha256:<digest>   # the verified reference
      args: ["exit"]
      restartPolicy: Always            # a sidecar container: it keeps running
      env:
        - {name: EXIT_KIND, value: sidecar}
        - {name: TUNNEL_BACKEND, value: native}
        - {name: PROVIDER, value: pia}
        - {name: EXIT_IF, value: pia}
        - {name: HOST_IF, value: eth0}
        - {name: SIDECAR_LAN_CIDRS, value: "198.51.100.0/24"}       # the pod range
        - {name: SIDECAR_HOST_RESOLVERS, value: "203.0.113.10"}    # the cluster's DNS service, for the exit only
        - {name: SERVER, value: "<a PIA region id>"}
        - {name: PIA_PORT_FORWARD, value: "on"}
        - {name: STATE_DIR, value: /state}
        - {name: PIA_SECRETS_DIR, value: /secrets/pia}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
          add: [NET_ADMIN, NET_RAW]    # add DAC_OVERRIDE only if the files are not owned by the exit's user
      startupProbe:                    # required: the application starts when this passes
        exec:
          command: ["/usr/local/bin/molebridge", "health", "--guarded"]
        periodSeconds: 2
        failureThreshold: 30
      readinessProbe:                  # optional: the pod is ready once the tunnel is up
        exec:
          command: ["/usr/local/bin/molebridge", "health"]
        periodSeconds: 10
      # no livenessProbe: the exit's own lease stops a hung worker
      volumeMounts:
        - {name: run, mountPath: /run}
        - {name: state, mountPath: /state/applier}
        - {name: tunnel, mountPath: /config/wg_confs/pia.conf, subPath: pia.conf, readOnly: true}
        - {name: pia, mountPath: /secrets/pia/username, subPath: username, readOnly: true}
        - {name: pia, mountPath: /secrets/pia/password, subPath: password, readOnly: true}
  containers:
    - name: app
      image: <your application, pinned>
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
    - name: port-sync
      image: ghcr.io/irashack/molebridge-core:<tag>@sha256:<digest>
      args: ["port-sync"]
      env:
        - {name: STATE_DIR, value: /state}
        - {name: PORT_SYNC_CLIENT, value: qbittorrent}
        - {name: PORT_SYNC_URL, value: "http://127.0.0.1:8080"}
        - {name: PORT_SYNC_USERNAME_FILE, value: /secrets/port-sync/username}
        - {name: PORT_SYNC_PASSWORD_FILE, value: /secrets/port-sync/password}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      volumeMounts:
        - {name: state, mountPath: /state/applier, readOnly: true}
        - {name: port-sync, mountPath: /secrets/port-sync, readOnly: true}
  volumes:
    - name: run
      emptyDir: {medium: Memory, sizeLimit: 4Mi}
    - name: state
      emptyDir: {}
    - name: tunnel
      secret: {secretName: molebridge-tunnel, defaultMode: 0600}    # holds pia.conf
    - name: pia
      secret: {secretName: molebridge-pia, defaultMode: 0600}       # holds username and password
    - name: port-sync
      secret: {secretName: molebridge-port-sync, defaultMode: 0600} # holds username and password
```

Create the secrets from files you wrote as in [setup](setup.md#3-create-the-tunnel-config),
never from values on a command line. The notes that go with it:

- **A container restart keeps the pod's namespace**, and the exit is built for
  that: it replaces both firewall tables in one transaction and repairs the
  rules, then rebuilds the tunnel. While it is down the applications have no route out
  ([what stays when the exit stops](#what-stays-when-the-exit-stops)).
- **`SIDECAR_LAN_CIDRS` must name the pod range**, and anything that connects
  to the application: node addresses for a NodePort or host port, and where
  the kubelet's probes come from. Replies to a client outside these prefixes
  go into the tunnel and are lost. The example leaves the Service range out,
  points the pod's resolver into the tunnel and sets
  `SIDECAR_HOST_RESOLVERS`, which drops the applications' DNS to the pod
  range: their lookups go through the tunnel or nowhere ([DNS](#dns)).
- **The Kubernetes version.** The exit is an init container with
  `restartPolicy: Always`, which needs Kubernetes 1.29 or later. The kubelet
  starts the next container, here the application, when the exit's startup
  probe passes.
- **The startup probe is required, and it is `molebridge health --guarded`.**
  A sidecar container without a startup probe counts as started as soon as its
  process runs, and the kubelet then starts the application containers. That
  is before the exit has installed its firewall and its rules, and until it
  has, nothing keeps their traffic off the host path. `health --guarded` passes
  only after both are in place ([below](#the-startup-gate)). Leave it out and
  the pod has a window at every start in which the applications are not
  protected.
- **No liveness probe.** A hung worker is the supervisor's job: its lease
  stops the container, and the kubelet restarts it ([the
  lease](architecture.md#the-lease)). A liveness probe would restart the exit
  for a tunnel that is merely down, and the pod's namespace would stay closed
  meanwhile.
- **The readiness probe is optional and can be `molebridge health`.** It
  passes when the exit is operational: the tunnel interface is up, the
  contract and the firewall are verified and a completed check is less than 150
  seconds old. That is not the same as verified egress, which is what
  `molebridge status` reports ([health](operations.md#health)). The exit
  becomes healthy about a minute after it starts, and the pod is not ready
  before that. With PIA and no `SERVER` it stays unhealthy until a region is
  chosen, and there is no panel in this pod, so set `SERVER`.
- **Strict reverse-path filtering breaks the tunnel.** See
  [prerequisites](#prerequisites). Pods on the k0s cluster with Cilium that
  this was tested against had `all=0` and `eth0=2`, which is fine.
- **Where the pod's MTU is lower than the tunnel's, lower the tunnel's.** The
  tunnel's MTU is 1420 by default, and the tunnel's encapsulated UDP packets
  leave by the pod's host interface. Cilium on a NetBird overlay sets an MTU
  of 1280 on the pod's default route, so each outer packet larger than that is
  fragmented on the way out. That works, because Cilium tracks IPv4 fragments,
  at some CPU cost, which has not been measured. A network that drops oversize
  packets instead, such as rootless Podman's pasta, breaks TLS and other large
  replies; set `EXIT_MTU` to the path's MTU minus 60 there
  ([the tunnel MTU](configuration.md#the-tunnel-mtu)).
- **No sysctl is needed**, so the pod needs no unsafe-sysctl allowance.
- **`wireguard` must be loadable on the node.** A container can't load kernel
  modules; check with `modprobe wireguard` on the node
  ([requirements](prerequisites.md#rootless-podman)).
- **Mount each secret file with `subPath`.** The exit refuses a symbolic link
  for the tunnel config, and reads the PIA login without following one. A
  Kubernetes secret volume presents its files as symbolic links, so a plain
  mount of the secret fails; `subPath` mounts the file itself. The
  `port-sync` role does follow links, so it can mount its secret as a directory.
- **State.** `emptyDir` is enough: the exit registers its region again when the
  pod is recreated. A persistent volume keeps `state/applier` across pods
  ([the files](configuration.md#state-files)). The exit runs as root in its
  container and writes it, so a volume owned by another user needs
  `DAC_OVERRIDE`.
- **The application has no capabilities** and, with the firewall in the same
  namespace, no way to use the host path. Keep `port-sync` as a separate
  container too, so the exit never holds the application's credentials.

Read the exit's log with `kubectl logs downloader -c exit` and its verdict with
`kubectl exec downloader -c exit -- molebridge status`.

### The startup gate

`molebridge health --guarded` reads a second heartbeat,
`/run/molebridge/guarded`. The worker renews it every 2 seconds while the
firewall reads back as installed and the routing contract holds, whether or not
the tunnel is up. The check passes while that heartbeat is at most 15 seconds
old and was written in the same network namespace as the check runs in: the
heartbeat records the namespace, because a pod's `/run` volume can outlive its
network namespace when Kubernetes recreates the pod's sandbox, and the guards
of the old namespace say nothing about the new one. It names the namespace by
the kernel's namespace cookie, which is never reused within a boot. If the
cookie can't be read for any other reason than an old kernel (a seccomp or
LSM policy that denies it), no heartbeat is written and the check fails.
Kernels before 5.14 have no cookie, and there it falls back to the inode number of
`/proc/self/ns/net`, which the kernel can give a new namespace once the old
one is gone: on such a kernel a sandbox recreated within those 15 seconds can
pass the check before the worker has removed the old heartbeat. Use 5.14 or
later for Kubernetes.
The worker also removes the file before it installs anything. Before the first
heartbeat the check prints `unhealthy: no guard heartbeat yet (molebridge
<version>)` and exits 1; another namespace's prints `unhealthy: the guard
heartbeat is from another network namespace (molebridge <version>)`; an unknown argument prints `usage: molebridge health
[--guarded]` and exits 2. The heartbeat stops when the firewall or the
contract no longer holds, and it is not removed when the exit stops, so it
goes stale 15 seconds later.

Plain `molebridge health` also needs the tunnel interface and a completed
check, so it waits for the provider as well. As a startup probe that is the
wrong question: a slow login or a region nobody has chosen would run the probe
out of failures, and the kubelet would restart the exit for it. The guard
heartbeat asks only whether the application's traffic is kept off the host
path, which is what has to be true before the application starts.

Under Compose the applications' `depends_on` with `condition:
service_healthy` stays on the full health check. It waits for the tunnel as
well, so the applications start only after the guards are in place too, when
Compose starts them: see [starting at boot](#starting-at-boot) for what the
engine does after a reboot.

## Recovery

When the exit restarts but its namespace is kept, as in a Kubernetes pod, there
is nothing to do: the firewall and the rules stayed, the applications stayed
closed, and the exit rebuilds the tunnel.

Under Compose the namespace is the exit's own. If the exit is recreated, or
restarted in a way that gives it a new namespace, the applications stay in the
old one, where the rules and the firewall still keep them closed, but no
tunnel exists. Recreate them together with the exit, the exit first:

```sh
docker compose up -d --force-recreate
```

recreates every service in the project, including the applications in
`compose.apps.yaml` when that file is in `COMPOSE_FILE`. Applications you run
elsewhere need their own recreate command, after the exit. Then run the
attachment procedure
([operations](operations.md#checking-that-containers-share-gluetuns-namespace))
and read `docker compose exec exit molebridge status`: operational recovery
and verified egress are two different things.

If the exit stops with `molebridge-exit: the sidecar firewall could not be
installed; no tunnel was started`, no tunnel exists and the applications stay
closed; the line before it says why
([troubleshooting](troubleshooting.md#a-native-sidecar)).

Nothing here deletes a volume.

## Removing

`docker compose down` stops and removes the containers; the namespace goes with
the exit. Add `-v` to also delete any volumes. Delete `secrets/`, `state/`,
`tunnel/` and `.env`, or keep them if you might reinstall. On Kubernetes, delete
the pod and the secrets you created for it.
## Limits and what wasn't tested

**What was tested.** The namespace drills cover this form, including an
end-to-end drill of the real binary, and CI runs them. It has run live with
PIA, port forwarding included, on Kubernetes (k0s with Cilium) beside
qBittorrent, in the form of the [example](#kubernetes), and has been upgraded
there to each release. Exactly what ran, and what did not, is in
[testing](testing.md#090).

**Not tested:** Docker Engine, podman-compose, the Compose form on a live
engine, Mullvad and NordVPN as native sidecars, the boot order in
[starting at boot](#starting-at-boot), the engine's embedded resolver as the
namespace's DNS, and the proxy in this namespace ([the proxy](proxy.md)).

- **DNS is not tunnelled for you.** The applications use the namespace's
  resolver, and nothing checks where their lookups go ([DNS](#dns)).
- **Attachment is yours to check.** The exit can't see whether your
  applications are in its current namespace; `app_attachment` stays
  `not-checked` ([recovery](#recovery)).
- **Applications must hold no capabilities.** One with `NET_ADMIN`, or
  `NET_RAW` from Linux 5.17, can mark a socket and leave outside the tunnel
  ([the firewall](#the-firewall)).
- **Two faults at once are outside the guarantee**, such as `nft flush
  ruleset`, which removes both firewall tables
  ([why two tables](#the-firewall)).
- **No NetBird.** Nothing is forwarded for other devices; that is the
  [NetBird exit](netbird-exit.md).
- **IPv4 only with PIA and NordVPN.**
