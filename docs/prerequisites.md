# Requirements

Everything here is needed before [setup](setup.md). Where something has only
been tested in one configuration, this page says so. [Testing](testing.md)
is the record of what ran live, where and at which revision; "tested"
statements below that name an earlier release are about that release.

## By way in

Every way in ([the menu](menu.md)) needs the [host](#host) and the
[network](#network) parts. The rest depends on what you chose:

| Way in or extra | Also needs |
|---|---|
| NetBird exit | [NetBird](#netbird), a [VPN account](#vpn-provider) with Mullvad, PIA or NordVPN, and the three [sysctls](#kernel-settings-in-the-exits-namespace) |
| NetBird exit with gluetun | [NetBird](#netbird), an account with one of [gluetun's providers](#through-gluetun), and the sysctls (on the `gluetun` service) |
| Native sidecar | a [VPN account](#vpn-provider) with Mullvad, PIA or NordVPN, and nftables; no NetBird |
| gluetun sidecar | an account with one of [gluetun's providers](#through-gluetun); no NetBird |
| Proxy | a native NetBird exit or native sidecar to run beside, Linux 5.7 or later, and on a NetBird exit an [access policy](#netbird) for its clients |
| Switchyard | a way to reach it with [authentication](#panel-access) |

## Host

- **An always-on machine.** When it's off, devices using the exit lose their
  Internet connection until they deselect it.
- **Linux with kernel WireGuard** (5.6 or later, or an older kernel with the
  module installed). Molebridge uses the kernel implementation only; there is
  no userspace fallback. The proxy needs Linux 5.7 or later: it binds every
  connection to the tunnel interface without capabilities, which older
  kernels allow only with `NET_RAW`, and a failed bind fails the connection.
- **nftables in the kernel** (`nf_tables`, which current distribution kernels
  include). The image has no iptables, so NetBird uses its nftables firewall,
  and the exit's own PIA port-forwarding rules are nftables too. A
  [native sidecar](native-sidecar.md#the-firewall) installs its whole firewall
  in nftables, with the `inet` family and the `meta mark` and `ct state` matches. The exit
  fails its `netbird` check without NetBird's firewall in place. On the
  live hosts NetBird created its `netbird` tables in nftables, as
  intended ([testing](testing.md#live-pass-on-rootless-podman-with-quadlet)).
- **IPv6 in the kernel**, even when your tunnel carries IPv4 only. The exit
  reads and guards both address families on every pass, and a kernel booted
  with `ipv6.disable=1`, or built without IPv6, can't be read. Every form
  except the gluetun sidecar then stops at start with a line ending in
  `rtnl: dump IPv6 rules: address family not supported by protocol`,
  followed by `molebridge-exit: the routing contract could not be installed;
  no tunnel was started`. Turning IPv6 off with the `disable_ipv6` sysctls
  is fine: the family is still there.
- **Docker Engine with Compose 2.24 or later, or rootless Podman with
  podman-compose.** No other tool is needed on the host: `molebridge init`
  and the setup tools run from the image. The Compose files use `env_file` entries with
  `required: false` and bind mounts that must exist, which older Compose
  versions don't read.

| Runtime | Status |
|---|---|
| Debian testing, amd64, rootless Podman 5.8 with Quadlet units | Tested live: the native Mullvad, PIA and NordVPN exits and NordVPN through gluetun (overlay exit and sidecar) ran here from 0.8.0 to 0.9.0, with live drills from the native exits' namespaces ([testing](testing.md#live-pass-on-rootless-podman-with-quadlet)), and the gluetun sidecar did in every release's acceptance from 0.9.4 to 0.14.4 ([testing](testing.md#0144)); since acceptance policy 26 no release is tested on it ([releasing](releasing.md#3-run-the-live-acceptance)). This repository ships no Quadlet units. A client device was last held on an exit at 0.7.0, on the same host and setup ([testing](testing.md#070-on-rootless-podman-at-d5a234a)) |
| Debian 13, amd64, rootless Podman 5.4 with podman-compose 1.6 | Tested on 2026-09-24 at `5a6e0b5` (in v0.1.0), the only podman-compose pass: long-running, reboot, clean install, drills with a client ([testing](testing.md#live-client-and-reboot-pass-at-5a6e0b5)). The current Compose files have not run on it |
| macOS with OrbStack, Apple silicon | Tested in earlier passes, the last on 2026-10-08, before 0.7.0 |
| Other Linux with Docker Engine and Compose 2.24+ | Expected to work; not tested at any version |
| Docker Desktop | Untested |
| arm64 Linux | The image is built and checked for arm64 in CI and the namespace drills passed on an arm64 VM; no live exit has run on arm64 |
| Windows | Not supported |
| A Kubernetes node, for the [native sidecar](native-sidecar.md#kubernetes) | Kubernetes 1.29 or later (sidecar containers); `wireguard` loadable on the node. Run live on k0s with Cilium ([testing](testing.md#090)) |

- **amd64 or arm64.** The image is a multi-architecture index; the Compose
  files pin it by digest.
- **No Python on the host.** The setup and repair tools run from the same
  image as throwaway containers ([tools reference](tools-reference.md)). The
  Python 3.10 requirement of 0.7 is gone. You do need `cosign` and the GitHub
  CLI (`gh`) once, to [verify the download](setup.md#1-download-and-verify),
  and `jq` for the acceptance check. Nothing is built locally unless you choose
  to ([CONTRIBUTING](../CONTRIBUTING.md#building-the-image)).
- **Resources.** Measured at 0.8.0 on the rootless Podman host, for exits
  with no client traffic ([testing](testing.md#resources-at-080-on-rootless-podman)):
  a Mullvad or PIA exit, NetBird included, used 0.3 to 0.5 % of one core and
  67 to 78 MB; a NordVPN exit 189 MB; a gluetun exit 123 MB; Switchyard
  27 MB. The image was 61 MB unpacked. NordVPN's and gluetun's server lists
  are large and Go kept much of the heap that parsed them; 0.9.3 changed that
  parsing, and nothing has been measured the same way since. For comparison,
  0.7.0 measured on the same host ([testing](testing.md#resources-at-070-on-rootless-podman)):
  a Mullvad exit with its panel used 6 to 8 % of one core and about 100 MB
  in four containers, most of the processor time the routing container's
  repair pass every 2 seconds and NetBird, and its images took about 260 MB.
  The Go exit runs no such pass: a netlink event triggers the repair, and the full
  pass is a fallback every `ROUTING_RECONCILE_INTERVAL` seconds (30 by
  default). The Compose files limit the exit container to 512 MiB and the
  panel to 128 MiB. The exit's limit is NordVPN's: its server list is about
  8 MB of JSON, downloaded and parsed every six hours and capped at 32 MiB,
  and a list near the cap takes about 300 MB to parse. It is a ceiling, not a
  reservation.
- **Upload bandwidth.** Every device's traffic crosses the host twice, in from
  the device and out to the provider. The host's upload speed is the ceiling
  for everyone using the exit.

### Rootless Podman

Four things differ from Docker:

1. **The kernel modules must already be loaded.** A rootless container can't
   load `wireguard`. Load it now and at every boot:

   ```sh
   sudo modprobe wireguard
   echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf
   ```

   Check that `nf_tables` is loaded too (`lsmod | grep nf_tables`). Hosts that
   use nftables for their own firewall already have it.

2. **Set `PANEL_USER=0:0` and `PANEL_ALLOW_ROOT=1`.** Rootless Podman maps
   container root to your own user, so that's the user that can read the state
   directory. The panel still runs with no capabilities, and it refuses to run
   as uid 0 unless `PANEL_ALLOW_ROOT=1` says you mean it
   ([the panel's isolation check](configuration.md#the-panels-isolation-check)).
3. **NET_RAW is not granted by default.** The Compose files add it; an
   override that drops it makes NetBird fail with `failed to create ipv4 raw
   socket: operation not permitted`.
4. **podman-compose doesn't read `COMPOSE_FILE` from `.env`.** Docker
   Compose does; a podman-compose run on 2026-11-20 used `compose.yaml`
   alone with `COMPOSE_FILE` set there. Wherever these docs set
   `COMPOSE_FILE`, pass each file with `-f` instead, in the same order, on
   every `podman-compose` command (`up`, `down`, `ps`, `logs`, `config`):

   ```sh
   podman-compose -f compose.yaml -f compose.proxy.yaml up -d
   podman-compose -f compose.native-sidecar.yaml -f compose.apps.yaml ps
   ```

   This holds for a single file too: the gluetun and sidecar examples set
   `COMPOSE_FILE=compose.gluetun.yaml` (or `compose.sidecar.yaml`,
   `compose.native-sidecar.yaml`), and without `-f` podman-compose loads
   `compose.yaml` instead. A command without the same `-f` list falls back
   to podman-compose's default file, so it doesn't see the other files'
   services.

For containers to start at boot you also need a lingering systemd user unit,
shown in [operations](operations.md#rootless-podman).

### Kernel settings in the exit's namespace

An overlay exit needs three sysctls in its network namespace, which
`compose.yaml` sets on the `exit` service and `compose.gluetun.yaml` on the
`gluetun` service: `net.ipv4.ip_forward=1` and
`net.ipv6.conf.all.forwarding=1`, so the namespace forwards overlay traffic,
and `net.ipv4.icmp_errors_use_inbound_ifaddr=1`, so the ICMP errors the exit
generates for traffic arriving from the tunnel (fragmentation needed) carry
the tunnel address and rule 94 returns them through the tunnel
([architecture](architecture.md#routing-contract)). If you write your own
Quadlet units or manifests, keep all three.

A native overlay exit (Mullvad, PIA, NordVPN) doesn't start NetBird without
the third: with it at `0` those errors would carry the host's address and
leave by the host interface. The exit stays up, unready, and logs every 30
seconds `molebridge-exit: NetBird is not started:
net.ipv4.icmp_errors_use_inbound_ifaddr is not 1; set it on the exit service
(compose.yaml sets it), or the exit's ICMP errors for tunnel traffic would
leave by the host interface`; the panel, `/readyz` and `molebridge status`
show `failed` with the same message. NetBird starts once the sysctl is `1`. With
gluetun those errors go into the tunnel through gluetun's own rules either
way, so the exit only warns there (`molebridge-exit: warning:
net.ipv4.icmp_errors_use_inbound_ifaddr is not 1; set it in compose.yaml or
IPv4 path MTU discovery through the exit will fail`). A native sidecar needs
none of the three.

**On Kubernetes**, the kubelet treats these sysctls as unsafe: a pod that
sets them in `securityContext.sysctls` is rejected (`SysctlForbidden`)
unless the node's kubelet allows them, with
`--allowed-unsafe-sysctls=net.ipv4.ip_forward,net.ipv6.conf.all.forwarding,net.ipv4.icmp_errors_use_inbound_ifaddr`
or `allowedUnsafeSysctls` in its configuration file. Molebridge ships no
manifests for overlay exits, and an overlay exit's pod with these settings
has not been run at this release.

## Network

The exit needs these outbound connections. It needs no inbound ports unless
you want direct NetBird connections from a rootless or bridged setup (see
[operations](operations.md#exits-on-a-private-container-network)).

| To | Why |
|---|---|
| `ghcr.io` | Pulling the image, once, and again for each upgrade |
| Sigstore's public services, GitHub's API and release assets | Verifying the download once ([setup](setup.md#1-download-and-verify)); needed on the machine you verify from, not on the exit |
| Your NetBird management, signal and relay servers, and STUN | The exit peer; see NetBird's [firewall requirements](https://docs.netbird.io/about-netbird/faq#what-firewall-ports-should-i-open-to-use-net-bird) |
| Mullvad: UDP 51820 to relays; HTTPS to `api.mullvad.net`; TCP 443 to relays | Tunnel, server list, latency probes |
| Mullvad, through the tunnel: HTTPS to `ipv4.am.i.mullvad.net` and `ipv6.am.i.mullvad.net` | Egress checks |
| PIA: HTTPS to `serverlist.piaservers.net` and `www.privateinternetaccess.com`; TCP 1337 to PIA servers; the UDP port each server assigns | Server list, login, key registration, tunnel |
| PIA, through the tunnel: HTTPS to `www.privateinternetaccess.com`; TCP 19999 to the server (port forwarding only) | Egress check, port forwarding |
| NordVPN: UDP 51820 to servers; HTTPS to `api.nordvpn.com`; TCP 443 to servers | Tunnel, server list, latency probes. If you use `nordvpn-key` instead of a downloaded config, it makes its one request to `api.nordvpn.com` from the throwaway container at setup |
| NordVPN, through the tunnel: HTTPS to `api.nordvpn.com` | Egress check |
| Native sidecar: the rows for its provider above. The exit's provider downloads, login and registration leave over the host's connection; the applications reach only `SIDECAR_LAN_CIDRS` outside the tunnel | As the provider's rows; a resolver inside `SIDECAR_LAN_CIDRS` is reached outside the tunnel ([DNS](native-sidecar.md#dns)) |
| gluetun backend: what gluetun needs for its provider, including its server list updater and DNS, which go through the tunnel | Tunnel, server list |
| Proxy, with Mullvad: through the tunnel, the relay proxies (port 1080 in `10.124.0.0/16`) and Mullvad's resolver `10.64.0.1:53`. With PIA and NordVPN: the targets themselves and the provider's resolver, through the tunnel | Every connection the proxy opens; it makes none outside the tunnel ([the proxy](proxy.md#how-it-keeps-the-guarantee)) |
| gluetun backend with FastestVPN, IVPN, Surfshark or Windscribe: HTTPS to `api.ipify.org` and `ipv4.icanhazip.com` (and `api6.ipify.org`, `ipv6.icanhazip.com` for IPv6), through the tunnel and from the host | The tunnel checks, which compare the address seen through the tunnel with the host's own |

Check your ISP's or hosting provider's terms before relaying traffic for other
people. Some forbid it.

## NetBird

For the NetBird exit only; the sidecars need no NetBird account.

- **A NetBird account**, either NetBird Cloud or self-hosted. The image
  carries the NetBird client at the version pinned in its `Dockerfile`
  (0.85.0 at this writing); NetBird updates arrive as Molebridge patch
  releases. Only self-hosted servers have been tried: 0.78 and 0.79 with 0.79
  clients in earlier passes, and since then a self-hosted server with the
  image's client. NetBird Cloud has not. The account needs admin access, because
  you will create groups, a policy, a setup key and a route.
- **Clients that support exit nodes.** Current iOS, Android, macOS, Windows
  and Linux clients do.
- **The account's peer network range**, for example NetBird's default `100.64.0.0/10`. It's in
  the dashboard's network settings and in the management API as
  `network_range`. Molebridge uses it to send replies to your devices back
  over NetBird instead of into the tunnel.
- **Optional: an IPv6 overlay range.** If your account has IPv6 enabled, note
  its range too. Without an IPv6 overlay, NetBird can't carry your devices'
  IPv6; it is meant to block IPv6 while the exit is selected, but check each
  device, because a native IPv6 address showing through means a bypass.
  [Verification](verification.md#from-a-client) shows how.
- **Two groups:**
  - `exit-users`: the devices allowed to use this exit, and nothing else;
  - `exit-nodes`: the Molebridge peer.

  Never put the Molebridge peer in `exit-users`, and never distribute the exit
  route to `All`. The exit forwards anything a distributed device sends it,
  and NetBird's access policies don't filter the destinations of forwarded
  traffic.
- **An access policy** from `exit-users` to `exit-nodes`. ICMP alone is
  enough: NetBird connects peers that a policy links. The exit doesn't answer
  pings to its own overlay address, because nothing arriving over NetBird is
  delivered to the exit itself ([architecture](architecture.md#netbird-and-its-checks)).
- **A setup key** for the peer's first enrollment: one-off, auto-assigning
  `exit-nodes`, with a short expiry.
- **The exit-node route**, created during setup: network `0.0.0.0/0`, routing
  peer the Molebridge peer, masquerade on, auto-apply off, distribution group
  `exit-users`. With IPv6 overlay, NetBird adds a matching `::/0` route; check
  that it's there. NetBird's [exit node guide](https://docs.netbird.io/use-cases/remote-access/exit-nodes)
  covers the dashboard steps.

- **With the proxy on the exit**, an access policy that lets only the
  devices meant to use it reach the exit on the proxy's port
  ([where it listens](proxy.md#where-it-listens)); the proxy's password is
  the second check.

- **Nothing else for the exit peer.** Don't enable NetBird SSH for it, don't
  give `exit-nodes` DNS nameservers, don't route domain resources or domain
  routes through it, and don't turn on Rosenpass or NetBird's ML-KEM
  post-quantum exchange for it (nor require ML-KEM of its peers in NetBird's
  management settings). None of them is supported on the exit peer: unicast
  overlay traffic is never delivered to the exit itself, so they don't work
  there. The exit refuses to start NetBird with Rosenpass or ML-KEM on
  ([troubleshooting](troubleshooting.md#startup)).

On phones, turn off *Force relay connection* in the NetBird app (Settings →
Advanced). It's on by default to save battery, and it routes all exit traffic
through a NetBird relay. On one deployment that took a 32 ms path to 124 ms
and cut throughput by more than half.

## VPN provider

### Mullvad

- **An active account.** When its time runs out, the tunnel stops
  handshaking and the exit fails closed. The panel shows "Tunnel handshake is
  missing or stale; check the account and connectivity." It can't tell an
  expired account from a network problem.
- **One free device slot.** Molebridge uses one WireGuard key on every server,
  so it takes one slot however often you switch.
- **A WireGuard config file for that device:**
  1. Sign in at mullvad.net and open the WireGuard configuration generator.
  2. Choose Linux, generate a new key, and pick any server. That becomes the
     starting server.
  3. Download a single `.conf` file, not the zip of every server.

  The file contains the device's private key. Keep it out of repositories,
  chats and synced folders, and delete it once setup has converted it.

### PIA

- **An active account**, with its username (`p` followed by digits) and
  password. The exit keeps both on the host, in mode-0600 files, and uses
  them to register the tunnel key every time it switches. Two-factor
  authentication doesn't get in the way: PIA's token API accepts the password
  alone.
- Nothing to download: `prepare-config --pia` generates the key.
- PIA carries IPv4 only. See [providers](providers.md) for what else differs,
  and for port forwarding.

### NordVPN (experimental)

Live passes on macOS with OrbStack and on rootless Podman, including the
client-held fail-closed drills at 0.7.0 ([testing](testing.md#070-on-rootless-podman-at-d5a234a)),
and on Kubernetes; the native NordVPN exit is drilled in each release's
live acceptance, without a client device ([testing](testing.md)).

- **An active account** with NordVPN's VPN service.
- **A WireGuard config file** for any server, downloaded from your Nord
  Account ([setup](setup.md#3-create-the-tunnel-config) shows where).
  `prepare-config --nordvpn` keeps only its private key, which is the same
  on every server. If your account offers no download, an access token
  (NordVPN, then Advanced settings, then "Get access token") lets
  `nordvpn-key` fetch the same key once, at setup; the exit never stores the
  token.
- **Memory for the server list.** Measured at 0.8.0, a NordVPN exit
  idled at 189 MB, 136 MB of it anonymous memory. Parsing a list at the
  32 MiB limit took about 300 MB in a local test. The Compose files' 512 MiB
  limit for the exit container is sized for it.
- NordVPN carries IPv4 only. See [providers](providers.md#how-nordvpn-differs).

### Through gluetun

An account at FastestVPN, IVPN, Mullvad, NordVPN, Surfshark or Windscribe,
with the WireGuard private key (and the tunnel address, if the provider
assigns one) that gluetun's documentation for that provider asks for. Only
NordVPN has been tried. [gluetun as a NetBird exit](gluetun-netbird-exit.md#requirements)
lists the rest; [other providers](other-providers.md) says why others are not
offered.

## Panel access

For Switchyard. By default the panel has no login. Anyone who can reach it can switch the
exit for everyone. It listens on the host's loopback address only, and you
need one of:

- SSH to the host, to forward that port to your laptop;
- a reverse proxy that authenticates every request before passing it on, for
  example an identity-aware proxy, or NetBird's reverse proxy restricted to
  the right access groups;
- an OpenID Connect identity provider, if you want the panel to sign people in
  itself. That also needs a proxy that serves the panel over https.

[Panel access](access.md) walks through each. Never publish the panel on an
open port.
