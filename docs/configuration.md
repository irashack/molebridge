# Configuration

This is the reference: every setting Molebridge reads, the files it reads and
writes, and the panel's endpoints. The guides say how to use them. It is
grouped the way Molebridge is put together:

- [The core](#the-core): the settings, files and timing every way in shares.
- [NetBird exit node](#netbird-exit-node): NetBird's settings, and the
  [gluetun backend](#gluetun-backend).
- [Sidecars](#sidecars): the [gluetun sidecar](#gluetun-sidecar) and the
  [native sidecar](#native-sidecar).
- [The proxy](#the-proxy).
- [Switchyard](#switchyard): the panel's sign-in, isolation check,
  proxy view and endpoints.
- [Automatic failover](#automatic-failover), the
  [multi-provider exit](#multi-provider-exit) and
  [the network exchange](#the-network-exchange): the extras' settings.

[`molebridge init`](setup.md#molebridge-init) writes a Compose file and an
`.env` for the ways in and extras you choose; the settings below are the ones
those files hold.

## The core

### `.env`

Start from `.env.example`. These are non-secret settings read by Compose.
There are eighteen, and each is commented in the file. Everything else has a
default in the binary and appears here as an [override](#overrides).

| Setting | Default | Purpose |
|---|---|---|
| `PROVIDER` | `mullvad` | `mullvad`, `pia` or `nordvpn` (experimental); see [providers](providers.md). Keep it unchanged after installation. |
| `EXIT_IF` | `mullvad` | The tunnel interface name, and the tunnel config's file name under `tunnel/wg_confs/`. Use `pia` with PIA and `nordvpn` with NordVPN. A custom name needs an explicit output path when you run `prepare-config` ([tools](tools-reference.md#prepare-config)). |
| `SERVER` | empty | Optional provider server hostname, or a PIA region id. When set, configuration wins; the exit ignores panel requests and Switchyard shows the exit read-only. See [a server set in configuration](#a-server-set-in-configuration). |
| `OVERLAY_CIDR` | required | NetBird peer network range, an IPv4 CIDR written with its network address (`192.0.2.0/24`, not `192.0.2.5/24`), no leading zeroes, not `/0`. Replies to this range return over the overlay. |
| `OVERLAY6_CIDR` | empty | IPv6 overlay range, if enabled, also written with its network address (`/1` to `/128`). |
| `NB_HOSTNAME` | `molebridge-exit` | NetBird peer name. |
| `NB_MANAGEMENT_URL` | `https://api.netbird.io` | NetBird management server. |
| `PIA_PORT_FORWARD` | `off` | PIA only. `on` forwards one PIA port to `PIA_PORT_FORWARD_TARGET` (in a [native sidecar](#native-sidecar), to the namespace itself) and lists only regions that offer it. Opens a port to the Internet; see [port forwarding](providers.md#port-forwarding). The exit also reads `1`, `true` and `yes` as on and `0`, `false` and `no` as off, in any case; any other value stops it with `PIA_PORT_FORWARD must be on or off`. |
| `PIA_PORT_FORWARD_TARGET` | empty | PIA only. The overlay IPv4 address of the one device that receives the forwarded port; it must lie inside `OVERLAY_CIDR`. Required when forwarding is on; refused otherwise. A native sidecar refuses it in every case: its forwarded port reaches the namespace itself. |
| `PANEL_PORT` | `8095` | Host loopback port for the panel. Compose reads it; the panel listens on 8080 inside its container. |
| `PANEL_PUBLIC_HOSTS` | empty | Comma-separated names the panel is served under, with the port when it is not 80/443: the public hostname and, if your proxy rewrites the upstream `Host`, that name too (for example `host.docker.internal:8095`). Unlisted names get 421, except on `/healthz`; loopback names are accepted. Form posts require an allowed origin. An IPv6 address goes in brackets, as `[2001:db8::1]` or `[2001:db8::1]:8095`. Since 0.10.0 an entry that is not a host name with an optional port (`https://exit.example.net`, `exit.example.net/`, an unbracketed `2001:db8::1`) stops the panel at start with `molebridge panel: PANEL_PUBLIC_HOSTS: entries are host names with an optional :port, such as exit.example.net or host.docker.internal:8095 (no scheme or path), in '<entry>'`; earlier releases ignored it. |
| `PANEL_EXITS` | empty | Several exits in one Switchyard, as `id=provider[/kind][:label]`, where `kind` is `overlay` (the default) or `sidecar`, and the provider is a native one (`mullvad`, `pia`, `nordvpn`: with `sidecar`, a [native sidecar](#native-sidecar)) or a `gluetun-*` one (a [gluetun sidecar](#gluetun-sidecar)). Empty means this one exit. `compose.yaml` passes it to the bundled panel; each exit's state must then be mounted under `/state/<id>` in a `compose.override.yaml`. See [several exits in one panel](switchyard.md#several-exits-in-one-panel). |
| `PANEL_OIDC_ISSUER`, `PANEL_OIDC_CLIENT_ID`, `PANEL_PUBLIC_URL`, `PANEL_ADMIN_GROUPS` | empty | Optional sign-in, off while the issuer is empty. See [panel sign-in](#panel-sign-in). |
| `GATUS_URL` | empty | Gatus base URL for health pushes, starting `http://` or `https://`; empty disables them. The token (`GATUS_TOKEN`) goes in `secrets/applier.env`; with no token nothing is pushed. Over `http://` the token crosses the network unencrypted; use `https://`. The exit warns at start about an `http://` URL whose host isn't `localhost` or a loopback address ([Gatus](operations.md#gatus)). |
| `TZ` | `Etc/UTC` | Container time zone. |

`.env.gluetun.example`, `.env.sidecar.example` and `.env.native-sidecar.example`
have the same shape for the other three forms; see [gluetun backend](#gluetun-backend),
[gluetun sidecar](#gluetun-sidecar) and [native sidecar](#native-sidecar).

#### Overrides
These work when you add them to `.env` (Compose passes them on) or, for the
ones marked "override file", when you set them on the named service in a
`compose.override.yaml`. Compose reads that file by itself unless
`COMPOSE_FILE` is set, as it is for the gluetun forms; then add it to the
list ([an example](operations.md#exits-on-a-private-container-network)).
podman-compose doesn't read `COMPOSE_FILE` from `.env`: pass the files with
`-f` instead ([rootless Podman](prerequisites.md#rootless-podman)). A
default shown here is the one in the binary or in the Compose file; where
they differ the row says so.

| Setting | Service | Default | Purpose |
|---|---|---|---|
| `COMPOSE_PROJECT_NAME` | Compose | `molebridge` | Deployment identity used for container names, networks and the NetBird identity volume. Keep it unchanged after installation: changing it creates a fresh identity volume and enrolls a new peer. |
| `OVERLAY_IF` | exit | `wt0` | NetBird's interface name inside the namespace. Compose also passes it as `NB_INTERFACE_NAME`; the exit refuses to start when the two differ. Keep it unchanged after the peer enrolls: the peer's stored profile keeps the name, and the exit refuses a profile for another interface ([troubleshooting](troubleshooting.md#startup)). Interface names here and in `EXIT_IF` and `HOST_IF` are 1 to 15 characters: letters, digits and `_`, plus `.` and `-` after the first. `OVERLAY_IF` and `EXIT_IF` must differ. |
| `EXIT_TABLE` | exit | `51821` | Dedicated routing table (256 to 2147483647, canonical decimal). Must match the table in the tunnel config's `PostUp` and `PreDown` lines, or the exit refuses the config; see [the tunnel config](#the-tunnel-config). |
| `EXIT_MTU` | exit | empty | The tunnel's MTU in place of the tunnel config's `MTU` line (576 to 1500, canonical decimal; 1280 to 1500 when the tunnel carries IPv6). Empty keeps the config's own, 1420 as the tools write it. See [the tunnel MTU](#the-tunnel-mtu). |
| `PANEL_USER` | switchyard | `1000:1000` | The panel's `user:` inside its container, as `uid:gid`. On an engine that maps container uids to host uids directly, set it to your host user's `uid:gid` (`id -u` and `id -g`), the user that owns `state/`. On a rootless engine that remaps them, container root is already your host user and an unmapped uid cannot read the 0700 state tree: use `0:0` with `PANEL_ALLOW_ROOT=1`. The panel still holds no capabilities. |
| `PANEL_ALLOW_ROOT` | switchyard | empty | Your statement that root in the panel container is deliberate (`PANEL_USER=0:0` on a rootless engine). The panel treats empty as unset and refuses to run as uid 0 unless this is exactly `1`; see [the panel's isolation check](#the-panels-isolation-check). |
| `PANEL_FRAME_ANCESTORS` | switchyard | empty | Space-separated origins matching `https://[a-z0-9.-]+`: lowercase `https://` and host, with no port, path, trailing slash or wildcard. Example: `https://dashboard.example.net https://home.example.net`. Invalid entries are ignored; no accepted entries means framing is forbidden. |
| `PANEL_TITLE` | switchyard | `Switchyard` | Page and app name. |
| `PANEL_SHORT_TITLE` | switchyard | `Switchyard` | Home-screen icon label. |
| `PANEL_HOST_LABEL` | switchyard | `this exit` (`this gluetun` in `compose.sidecar.yaml`, `this tunnel` in `compose.native-sidecar.yaml`) | Used in "Fastest from …". An exit in `PANEL_NETWORK_EXITS` reads "Fastest from the panel's host" instead ([latency](switchyard.md#latency)). |
| `PANEL_HOME_URL`, `PANEL_HOME_LABEL` | switchyard | empty, `Home` | Optional back link in the page header. |
| `PANEL_THEME` | switchyard | `auto` | `auto` follows each viewer's light or dark system setting; `dark` or `light` fixes it. Any other value means `auto`. Set `dark` when an always-dark dashboard embeds the panel. |
| `PANEL_STYLE` | switchyard | `provider` | `provider` uses Molebridge's colors with each provider's as the accent; `dashboard` uses the neutral Catppuccin palette and JetBrains Mono. Any other value means `provider`. Mullvad's tree and PIA's region list keep their layout in either style. |
| `PANEL_SESSION_TTL` | switchyard | `3600` | Seconds a sign-in lasts; see [panel sign-in](#panel-sign-in). |
| `GATUS_ENDPOINT` | exit | `molebridge` | Gatus external endpoint key. |
| `ROUTING_RECONCILE_INTERVAL` | exit | `30` | Seconds between full repair passes, 2 to 60; see [repair and lease timing](#repair-and-lease-timing). |
| `GUARD_GRACE` | exit | `30` | Seconds without an accepted lease renewal before the supervisor stops NetBird, 5 to 30; see [repair and lease timing](#repair-and-lease-timing). |

The [automatic failover](#automatic-failover) settings are not in this
table because no Compose file passes them from `.env`: set them on the `exit`
service in a `compose.override.yaml`.

`PUID`, `PGID` and `OWNER_RECORD`, which earlier releases used, are gone:
Molebridge no longer reads them, and an `.env` that still sets them works.
`COMPOSE_FILE=compose.yaml:compose.pia.yaml` and
`COMPOSE_FILE=compose.yaml:compose.nordvpn.yaml` are different. Compose itself
reads `COMPOSE_FILE`, those files no longer exist, and the project won't load
while `.env` points at them. Remove the line (keep it only for a gluetun form),
and use `PROVIDER` and `EXIT_IF` to choose the provider
([upgrading from 0.7](operations.md#upgrading-from-07x)).

#### Other settings the Compose files fix

These are read by the binary, set in the Compose files, and not meant to be
changed in `.env`:

| Setting | Value | Meaning |
|---|---|---|
| `TUNNEL_BACKEND` | `native` (`compose.yaml`, `compose.native-sidecar.yaml`) or `gluetun` | Who owns the tunnel. Unset means `native`; `wireguard` is read as `native`; any other value stops the exit with `TUNNEL_BACKEND must be native or gluetun`. |
| `EXIT_KIND` | `overlay`, or `sidecar` in `compose.sidecar.yaml` and `compose.native-sidecar.yaml` | See [gluetun sidecar](#gluetun-sidecar) and [native sidecar](#native-sidecar). With `native` it selects the native sidecar; with `gluetun` and a `gluetun-*` provider, the gluetun sidecar. |
| `STATE_DIR` | `/state` | Where the exit and the panel find `applier/` and `panel/`. The exit refuses to start unless `<STATE_DIR>/applier` is a directory it can write. |
| `MOLEBRIDGE_KIND` | `overlay` or `sidecar`, on the `gluetun` service of the two gluetun files | Read by `routing/gluetun-preflight`, which refuses to start gluetun without a matching post-rules file (`overlay`) or with one (`sidecar`). |

Four more have defaults the Compose files leave alone: `TUNNEL_CONF_DIR`
(`/config/wg_confs`), `MOLEBRIDGE_RUN_DIR` (`/run`, where the supervisor keeps
its heartbeat and lease files), `PIA_SECRETS_DIR` (`/run/secrets/pia`) and
`PRIVATE_STATE_DIR` (unset: the files only the exit reads stay in
`<STATE_DIR>/applier`; see [keeping the published files in
memory](#keeping-the-published-files-in-memory)). `STATE_GID` is unset
too; set it on the exit, in an override or a Kubernetes manifest, to let
one group read the published files
([readers in another group](#readers-in-another-group)).
`MOLEBRIDGE_PANEL_LISTEN` replaces the panel's listen address, `0.0.0.0:8080`,
for its tests; Compose never sets it. `MOLEBRIDGE_GENERATION`,
`MOLEBRIDGE_EXCHANGE_BROKER` and `MOLEBRIDGE_EXCHANGE_CONFINED` (how the
supervisor hands the exchange client its connections, and the client's
confinement), `MOLEBRIDGE_RTNL_NOTIFY_LOCKED` and `MOLEBRIDGE_DRILL_CPUPROFILE` are
internal to the supervisor and the test drills, and `MOLEBRIDGE_DRILL_FAILOVER_AFTER`,
`MOLEBRIDGE_DRILL_FAILOVER_RETURN`, `MOLEBRIDGE_DRILL_FAILOVER_TRACE` and
`MOLEBRIDGE_DRILL_PIA_CA` are read only by binaries built with the `drill` tag
([CONTRIBUTING](../CONTRIBUTING.md#the-system-rig)).

### Repair and lease timing

| Setting | Default | Purpose |
|---|---|---|
| `ROUTING_RECONCILE_INTERVAL` | `30` | Seconds between full repair passes: whole seconds, 2 to 60. A change to a rule, route, link or address in the namespace starts a repair pass at once; the full pass is the fallback that backs it up, and also runs at once when the kernel reports that events were lost ([drift and repair](architecture.md#drift-and-repair)). The 0.7 default was 2 and its pass was the repair; here a shorter interval only narrows the window for a change the kernel doesn't announce. The tunnel interface is checked every 2 seconds whatever this is. |
| `GUARD_GRACE` | `30` | The length of the lease: seconds the supervisor waits for an accepted renewal from the worker before it stops NetBird, whole seconds from 5 to 30. The worker renews every 2 seconds, so 5 is the shortest a healthy exit always meets. It is how long the exit tolerates its routing owner not answering ([the lease](architecture.md#the-lease)); 0.7's gate had a setting of the same name and range. |
| `FWMARK_GRACE` | `30` | gluetun overlay exits only: seconds NetBird may go without carrying the control-plane mark before it is stopped, 5 to 30. |

`compose.yaml` passes the first two from `.env` as overrides. The other
settings of a time-based kind are fixed in the binary: the worker's renewal
every 2 seconds, the 10-second bound on one kernel operation, a 3-second
bound on a monitor's step, and the 15-second stop budget
([architecture](architecture.md#the-stop-sequence)).

### A server set in configuration

Set `SERVER` in `.env` to a name from your provider's relay catalog: a
server hostname for native Mullvad, native NordVPN and the gluetun backend,
or a region id for PIA. Use the exact name, without spaces, a port, a URL or
a comma-separated list. Leave it empty to keep the existing panel behavior.

When `SERVER` is set, configuration wins. The exit ignores
`state/panel/desired.json` entirely and converges to this server, including
after tunnel recreation. With gluetun it also restores this server after a
gluetun restart, ahead of the saved panel selection. This is not a default
the panel can override. Switchyard shows the exit as "Set in configuration"
with the configured name and no switching controls.

The exit treats `SERVER` as untrusted input. It uses the same name
validation as a desired-state request and requires membership in a fresh
trusted catalog for the configured provider. PIA's port-forwarding filter
still applies. If no fresh catalog is available, the request waits and
retries when one becomes available. An invalid or unknown name reports a
failed status with the name quoted, for example:

```text
Invalid SERVER "--bad"; no change applied.
Unknown SERVER "absent.example.test"; not in a fresh trusted relay catalogue; no change applied.
```

On a [multi-provider exit](#multi-provider-exit) `SERVER` is
`<provider>/<server>`, and an invalid one says so. When a bare name fits
the naming of one or more of `PROVIDERS`, the message suggests it with each
of them in front:

```text
Invalid SERVER "nl9001.nordvpn.com"; with PROVIDERS set, SERVER is <provider>/<server> with one of mullvad, pia, nordvpn, for example "nordvpn/nl9001.nordvpn.com"; no change applied.
```

A configured server the exit verified and the provider later retires is not
"unknown": the exit moves to another server in the same city
([a server the provider retires](architecture.md#a-server-the-provider-retires)).

These errors do not fall back to a panel request. Fix the setting and apply
your configuration change with [recovery](operations.md#recovery). A failed
application of a valid configured server is retried after 1, 2, 4 and 8
minutes, then every 15 ([retries](operations.md#retries)); Molebridge does
not choose another server unless [automatic failover](#automatic-failover)
is on. Whether the exit is on its `SERVER` and verified
is reported by the panel, `/readyz` and `molebridge status`; the container's
health check doesn't fail over it ([health](operations.md#health)). Removing
`SERVER` returns control to the panel, including any `desired.json` request
left there.

`SERVER` goes only to the exit. It publishes `configured_server` in
`result.json` (null when unset); the panel reads that file through its existing
read-only mount, without reading the exit's environment or holding its
credentials. A stale result still identifies the exit as read-only, while
its connection status becomes unknown. Before the first result is available,
the panel cannot know the setting; the exit still ignores its requests.

With gluetun, `GLUETUN_SERVER_*` filters still control gluetun's first
connection, before the exit runs. `SERVER` takes over once the exit has a
fresh catalog and can apply it.

### The tunnel config

The exit reads one file, `tunnel/wg_confs/<EXIT_IF>.conf`
(`/config/wg_confs/<EXIT_IF>.conf` inside the container); a [multi-provider
exit](#multi-provider-exit) reads `<provider>.conf` for each of its providers
instead. Any other `.conf`
file in that directory is ignored, with the warning `molebridge-exit:
warning: <n> other .conf file(s) in /config/wg_confs are ignored; only
<EXIT_IF>.conf is used`. Only a native exit reads it; the gluetun forms take
the provider's key from `secrets/gluetun/wireguard_private_key`.

Before anything changes, the exit checks the file against what Molebridge's
own tools write: `prepare-config` for Mullvad, the same with `--pia` for PIA,
and the same with `--nordvpn`, or `nordvpn-key`, for NordVPN
([tools](tools-reference.md)). Anything else is
refused, including fields `wg-quick` itself would accept; the exit does not
run `wg-quick`, or any other program, to bring the tunnel up. The file must
be a regular file, not a symlink, readable by the container, at most 4 KiB,
with no NUL bytes and no carriage returns (so no Windows line endings). Each
line is blank, a comment starting with `#`, a section header written exactly
`[Interface]` or `[Peer]`, or `Field = value` with a field from this table.
Use the field names exactly as shown; each may appear once. Case matters:
`wg-quick` would read `address` or `ADDRESS` as `Address`, but the exit refuses
any spelling but the one in the table with `unsupported field on line <n>`.

| Field | Rule |
|---|---|
| `[Interface]` | Once, first. |
| `PrivateKey` | Required. A WireGuard key: 44 characters of base64 ending in `=`. |
| `Address` | Mullvad and NordVPN: required. PIA: must be absent; the exit sets the address. Comma-separated: one IPv4 address and, for Mullvad only, at most one IPv6 address, each with `/32` or `/128` or no prefix. IPv4 without leading zeroes. |
| `MTU` | Required, 576 to 1500; 1280 to 1500 when the config has an IPv6 address. The tools write 1420. `EXIT_MTU` replaces it ([the tunnel MTU](#the-tunnel-mtu)). |
| `Table` | Required, `off`. |
| `PostUp` | Required, exactly `ip route replace default dev %i table <EXIT_TABLE>`, followed by `; ip -6 route replace default dev %i table <EXIT_TABLE>` when the config has an IPv6 address. |
| `PreDown` | Required, exactly `ip route del default dev %i table <EXIT_TABLE>`, followed by `; ip -6 route del default dev %i table <EXIT_TABLE>` when the config has an IPv6 address. |
| `[Peer]` | Mullvad: once, after `[Interface]`. PIA and NordVPN: must be absent; the exit sets the peer. |
| `PublicKey` | Required in `[Peer]`. A WireGuard key. |
| `Endpoint` | Required in `[Peer]`. An IPv4 address without leading zeroes and a port, 1 to 65535, such as `192.0.2.10:51820`. |
| `AllowedIPs` | Required in `[Peer]`. `0.0.0.0/0`, followed by `, ::/0` exactly when the config has an IPv6 address. |
| `PersistentKeepalive` | Optional in `[Peer]`, 1 to 65535. The tools write 25. |

`PostUp` and `PreDown` stay in the file because the tools write them and the
exit checks them, but the exit never runs them. It reads them as the route
operations they stand for (the default route into the exit table) and does
those itself, through the kernel's netlink interface.

So `DNS`, `ListenPort`, `FwMark`, `SaveConfig`, `PreUp`, `PostDown`,
`PresharedKey`, a `Table` other than `off` and every other field are refused,
as is a second `[Peer]`. A refusal stops the container with status 1 before
it changes any routing or creates the tunnel, and logs one line:

```text
molebridge-exit: the tunnel config /config/wg_confs/mullvad.conf is not supported: unsupported field on line 4; regenerate it with prepare-config (docs/setup.md)
```

The reason is one of `unsupported field on line <n>`, `<field> on line <n> is
not valid`, `<field> is missing`, `<field> appears more than once`,
`[Interface] on line <n> is not supported; it must come once, first`,
`[Peer] on line <n> is not supported`, `[Interface] is missing`, `[Peer] is
missing`, `[Peer] is not supported for this provider` or `Address on line <n>
is not supported for PIA`. The field names come from the table above, never
from the file: no message quotes the config, which holds the private key. The
end names the tool for your `PROVIDER` (`prepare-config --pia` for PIA,
`prepare-config --nordvpn` for NordVPN).

To change the exit table of an existing exit while keeping its key, set
`EXIT_TABLE` in `.env` and edit only these two lines in its tunnel config
(here for table `51822`):

```ini
PostUp = ip route replace default dev %i table 51822
PreDown = ip route del default dev %i table 51822
```

Keep the file mode 0600. For Mullvad and NordVPN, change the table in both
hooks too, including their `ip -6` commands if present. Apply the change with
[recovery](operations.md#recovery), then run [verification](verification.md).
A new config made by the tools takes the table from `-e EXIT_TABLE=<n>`.

To check a config without starting anything, run
`docker compose run --rm --no-deps exit check-config`
([setup](setup.md#5-check-then-start)).

### The tunnel MTU

The tunnel's packets leave wrapped in WireGuard's UDP, 60 bytes larger over
IPv4. With the default MTU of 1420, the path to the provider must carry
1480-byte packets, or the network on the way must fragment larger ones.
Most networks do one or the other. Some do neither: rootless Podman's pasta
drops a datagram larger than its own path instead of fragmenting it. The
symptom is a tunnel that comes up, with DNS answers and TCP connections, but
TLS handshakes and other large replies that never arrive (`unexpected EOF`).

Set `EXIT_MTU` to the path's MTU minus 60, or lower. Where `ip link` in the
namespace shows an MTU below 1480 on `HOST_IF`, start from that minus 60;
the path beyond can still be smaller than the interface says. On one
Kubernetes pod network under rootless Podman, `eth0` said 1280 but the path
carried 1230: 1220 still failed and `EXIT_MTU=1160` worked. Check with an
HTTPS fetch of a page of a few KB from inside the namespace, not with a short
request: a short request fits whatever the MTU.

`EXIT_MTU` applies to every tunnel config the exit loads (each provider's on
a multi-provider exit), so the key files stay as the tools wrote them; editing
a config's `MTU` line works too. An IPv4-only tunnel takes 576 to 1500; one
that carries IPv6 (a Mullvad config with an IPv6 address) needs at least 1280,
IPv6's minimum. The gluetun backend's tunnel is gluetun's: the exit refuses
`EXIT_MTU` there; set gluetun's `WIREGUARD_MTU` instead.

### Secret files

All mode 0600 and ignored by git. Document them by name only; never paste their
contents anywhere.

| File | Contents | Needed |
|---|---|---|
| `tunnel/wg_confs/mullvad.conf` | Mullvad private key, tunnel addresses (one IPv4, at most one IPv6), starting server | With Mullvad |
| `tunnel/wg_confs/pia.conf` | PIA tunnel private key only; no address or peer | With PIA |
| `tunnel/wg_confs/nordvpn.conf` | NordLynx private key and the address `10.5.0.2/32`; no peer | With NordVPN |
| `secrets/pia/username`, `secrets/pia/password` | The PIA login, one value per file; each a regular file, not a symbolic link | With PIA |
| `secrets/netbird.env` | `NB_SETUP_KEY` (NetBird's older name `WT_SETUP_KEY` is handled the same way) | Until the peer first enrolls |
| `secrets/applier.env` | `GATUS_TOKEN`; `EXCHANGE_TOKEN` | `GATUS_TOKEN` only with `GATUS_URL`, `EXCHANGE_TOKEN` only with `EXCHANGE_URL` |
| `EXCHANGE_TOKENS_DIR/<id>` | One exit's exchange token, on the panel's side | With the [network exchange](#the-network-exchange) |
| `secrets/gluetun/wireguard_private_key` | The provider's WireGuard private key | With the [gluetun backend](#gluetun-backend) |
| `secrets/gluetun/auth.toml` | gluetun's control-server role, with the API key; written by `gluetun-auth` | With the gluetun backend |
| `secrets/gluetun/api_key` | The same API key, for the exit. It is full gluetun administration | With the gluetun backend |
| `secrets/proxy/password` | The [proxy](proxy.md)'s password, one line; mode 0600 (0640 or 0440 also accepted), owned by `PANEL_USER` | With the proxy |

Neither NordVPN's downloaded config nor its access token is one of these:
each is needed only while `prepare-config --nordvpn` or `nordvpn-key` runs.
Delete the download afterwards, and the token file if you saved one. `secrets/netbird.env` and `secrets/applier.env` reach the exit
through `env_file`, so their permissions are a host check
([operations](operations.md#host-checks)). The supervisor hands `NB_SETUP_KEY`
only to `netbird up`, the command that enrolls, not to NetBird's daemon, its
liveness probes or the worker, and hands NetBird only its own `NB_*` and
`WT_*` settings, so `GATUS_TOKEN`, `EXCHANGE_TOKEN` and PIA's files never reach NetBird. The
supervisor itself, PID 1, keeps both in its environment for the life of the
container, so root in the container (and on the host) can read them in
`/proc/1/environ`, and the engine keeps them in the container's configuration
(`docker inspect`). Once the peer has enrolled, delete `secrets/netbird.env`
as [setup](setup.md#5-check-then-start) says, then recreate the exit
(`docker compose up -d --force-recreate exit`) so that neither holds the key
any more.

### State files

Under `state/`, written with temp-file-and-rename. None hold secrets. These
names, paths, fields and timestamp formats are the same as in 0.7.0, so a
bridge that reads `result.json` keeps working; what later releases keep is in
[compatibility](compatibility.md#the-state-files). With `PRIVATE_STATE_DIR` set, the files only the exit reads
(`attempt.json`, `location.json`, `failover.json`, `gluetun-selection.json` and `tunnel.json`) are in that
directory instead of `applier/`
([below](#keeping-the-published-files-in-memory)). For a healthy
`result.json` of each exit kind, see [the example
records](architecture.md#example-records).

| File | Writer | Reader | Contents |
|---|---|---|---|
| `applier/relays.json` | exit | panel (read-only) | `fetched_at`, `provider` and validated `relays`. Mullvad: hostname → `hostname`, `country`, `city`, `location_code`, `public_key`, `ipv4_addr_in`, and when Mullvad publishes them well formed, `owned` and `stboot` (booleans) and `provider` (text, at most 64 characters). PIA: region id → `hostname` (the id), `country`, `city`, `location_code`, `ipv4_addr_in` (the latency target), `port_forward`, `geo` and `servers` (`ip`, `cn`). NordVPN: hostname → `hostname`, `country`, `country_code`, `city`, `location_code`, `public_key` (shared by the servers of a location), `ipv4_addr_in` (the entry address and endpoint), `virtual` (boolean), and `load` (0–100) when NordVPN publishes it well formed. gluetun backend: also `source` (`gluetun`) and `data_timestamp` (when gluetun's data for the provider last changed); hostname → `id` and `hostname` (the same), `selection_filter` (`hostnames`), `public_key`, `ipv4_addr_in` (the first IPv4 address, the latency target), `ipv4_addrs` and `ipv6_addrs` (every address gluetun may connect to), `country`, `city`, and `region` and `categories` where gluetun lists them. Every IPv4 address in it is public: a relay naming a private, loopback, link-local, multicast, unspecified, shared (100.64.0.0/10) or reserved address is dropped. A snapshot for another provider is ignored. |
| `applier/gluetun-selection.json` | exit | exit | `desired`, `last_put`, `last_applied` and `last_successful`: server hostnames: the panel's last request, the last server put, the last one live after a change, and the last one verified. The last verified one (for a tunnel-tier sidecar, the last one live) is put back after gluetun restarts when `SERVER` is unset and the panel's request is absent or refused. With `SERVER`, configuration wins. No secret. |
| `applier/attempt.json` | exit | exit | The [admission pipeline](architecture.md#the-admission-pipeline)'s current attempt: `source`, `target` and its identity, `state` (`idle`, `pending`, `rejected`, `attempting`, `unverified` or `failed`), the outcome and message, the number of changes, `backoff_step`, `next_action` and its time and the last change's time (on the boot clock, with `boot_id`), `mutation_certainty`, the owner generation already given a re-apply, and the last refused panel request. Mode 0600. Missing or unreadable means idle; see [retries](operations.md#retries) before deleting it. No secret. |
| `applier/location.json` | exit | exit | Since 0.11.0: the last verified `server`, its `city` and `country`, `port_forward` (a PIA region that forwards ports) and `replacement`, the server standing in for it while the catalog doesn't list it, or null ([a server the provider retires](architecture.md#a-server-the-provider-retires)). |
| `applier/failover.json` | exit | exit | With [automatic failover](#automatic-failover) on (experimental): the episode in progress, for the selected server it belongs to: its phase, the backup, the servers tried, the failures counted and the return schedule (on the boot clock, with `boot_id`). Mode 0600. Missing or malformed means no episode; removed when failover is off. No secret. |
| `applier/tunnel.json` | exit (PIA) | exit (PIA) | Current registration (`region`, `cn`, `server_ip`, `server_port`, `server_key`, `peer_ip`, `server_vip`, `registered_at`), read to match the live peer and reconcile tunnel state. No secret. |
| `applier/relay-error.json` | exit | panel (read-only) | Sanitized last refresh error and timestamp, or an empty object after success |
| `applier/relays-<provider>.json`, `applier/relay-error-<provider>.json` | exit | — | A [multi-provider exit](#multi-provider-exit)'s catalog and refresh error for each of its providers, in the forms above. It writes no `relays.json`, so a reader that expects one provider's catalog there finds none. |
| `applier/tunnel-provider.json` | exit | exit | A [multi-provider exit](#multi-provider-exit)'s active provider, `{"provider": "<id>"}`, written before each change of provider; a start comes back on it. Mode 0600, under `PRIVATE_STATE_DIR` when set. No secret. |
| `panel/desired.json` | panel | exit (read-only) | `server`, `requested_at`, `request_id`. Ignored entirely when `SERVER` is set. Otherwise each selection gets a new ID so the same server can be retried. Old two-field requests remain readable. |
| `applier/result.json` | exit's supervisor | panel (read-only) | The status record, schema 2 ([the status record](architecture.md#the-status-record)): `schema`, `kind`, `backend`, `provider`, `status` (`unknown`/`applying`/`ok`/`failed`), `message`, `checked_at`, observed `server`, `requested_server`, `configured_server` (the `SERVER` setting, null when unset; invalid values longer than 256 characters are truncated for reporting), acknowledged `request_id`, `selection` (`source`, `outcome`, `attempt`, `target`, `next_action`, `next_action_at`), `checks` (`routing`, `traffic_protection`, `netbird`, `owner_record`, `peer`, `handshake`, `egress`, `app_attachment`, each with a `state` and, when measured, `at`), egress fields (`egress_ip` is IPv4; `egress_ips` maps `4`/`6` to the addresses of the passing families; `egress_city`, `egress_country`), `tunnel_interface` (since 0.14.9: the tunnel's interface, `EXIT_IF`), `port_forward`, `forwarded_port` and `port_forward_error` (PIA only), and with the gluetun backend `server_list_update` (`updating`, `failed`, a waiting reason since 0.9.1, `waiting-for-tunnel`, `waiting-for-vpn`, `waiting-for-control-server` or `waiting-to-retry`, or null: the refresh of gluetun's server list the exit starts; [architecture](architecture.md#the-exit-with-gluetun)). Records written before 0.7.0 have no `schema` and carry `routing_ok`, `netbird_native`, `exit_confirmed`, `egress_tier`, `handshake_age_s` and `unreachable_fallback` instead of `checks`; the panel still reads them. |
| `proxy/proxy.json` | proxy | `molebridge status --proxy`, `health --proxy` | The [proxy](proxy.md#status)'s own status record, never part of `result.json`: `schema` (1), `kind` (`proxy`), `provider`, `guarantee` (`opt-in`), `status` (`ok`, `refusing`, `degraded` while no server is usable, or `failed`), `message`, `checked_at`, `listen`, `tunnel` (the exit's `verdict`, `server` and `checked_at` as the proxy last read them), `servers` (`known`, `usable`: the known servers not benched, and `benched` with each `server`, `until` and `reason`), `sessions`, `connections` (`open`, `total`, `failed`, `over_client_limit`, `idle_closed`), and `limits` (`max_conns`, `max_conns_per_client`, `idle_timeout_seconds`, `clients`; null when off). Rewritten every 10 seconds; over 30 seconds old counts as unknown. |
| `<id>/exchange.json` | exchange | panel | With the [network exchange](#the-network-exchange), on the panel's side: `schema` (1), `exit`, `last_contact_at` (the exchange's clock), `clock_offset_s` (the exit's clock minus the exchange's, or null) and `files`, each file name to its `received_at` and `sha256`. The panel's `<id>/applier/` files are then the exchange's copies of the exit's. |

**`owner_record`.** The check means "the exit's owner is live", and since
0.8.0 carries one more member on a native exit: `expires_at`, the lease
expiry the supervisor accepted, on the wall clock, in the same timestamp
format as `at`. A passing check is
`{"state": "pass", "at": "…", "expires_at": "…"}`; a failing one has no
`expires_at`. A reader since 0.8.0 treats `expires_at` as an extra upper bound on
the check, never an extension: a record without it is judged as in 0.7.0, and
a malformed one, or one that has passed, fails the check. A 0.7.0 reader
ignores the member. For the gluetun backend and the sidecar the check stays
`n/a`, as schema 2 fixes it; their liveness shows in the other checks. Schema
2 itself is unchanged.

Between full inspections, which publish about every 60 seconds, the supervisor
rewrites `result.json` every 2 seconds on a native exit, changing only the
`owner_record` check. `checked_at` and every other check's time stay those of
the last full inspection, so a reader that judges by those times still sees
old evidence as old.

Routing installs the return-path rule and its backstop (rules 94 and 98)
from the tunnel config's `Address` line (a PIA config has none; the exit
installs both per registration); `compose.yaml` sets
`net.ipv4.icmp_errors_use_inbound_ifaddr` on the `exit` service for the
same reason. A native overlay exit doesn't start NetBird while it is not `1`;
with gluetun the exit warns. See
[requirements](prerequisites.md#kernel-settings-in-the-exits-namespace) and
[architecture](architecture.md#routing-contract).

#### Keeping the published files in memory

`state/applier` holds two kinds of file:

- **Published**: `result.json`, `relays.json` and `relay-error.json`, which
  the panel and other readers read. The exit rebuilds them. It publishes a
  status record when it starts and again after each inspection, and it
  downloads the server list at start (with gluetun, reads gluetun's file).
- **Private**: `attempt.json`, `location.json`, `failover.json`, `gluetun-selection.json`
  (gluetun backend) and `tunnel.json` (PIA). Only the exit reads them, and they carry its
  state across a restart ([retries](operations.md#retries),
  [backups](operations.md#backups)).

A native exit rewrites `result.json` every 2 seconds. To keep those writes
off your disk, move the private files out and put `state/applier` in
memory:

1. Stop the exit.
2. Set `PRIVATE_STATE_DIR` on the exit to an absolute path on persistent
   storage, and mount a directory there, for example in a
   `compose.override.yaml`:

   ```yaml
   services:
     exit:
       environment:
         PRIVATE_STATE_DIR: /state/exit
       volumes:
         - ./state/exit:/state/exit
   ```

3. Move whichever of the four private files exist from `state/applier/`
   to the new directory (`state/exit/` above).
4. Mount a tmpfs on `state/applier` on the host, with the owner and mode the
   directory has now (`stat -c '%u:%g %a' state/applier`), mounted before
   the containers start (an `/etc/fstab` line), and at least 40 MiB: the
   largest server list is 16 MiB and is written beside the old one before
   the rename. Every container that reads the exit's files keeps its
   existing mount of `state/applier`. On Kubernetes, an `emptyDir` with
   `medium: Memory` works only when every reader is in the exit's pod.
5. Start the exit.

The exit refuses to start when `PRIVATE_STATE_DIR` is not an absolute path
without `.` or `..` elements or a trailing slash, when it is under
`<STATE_DIR>/panel` or `<STATE_DIR>/applier`, or when the directory can't be written. It creates a
missing directory with mode 0700. Setting it to `<STATE_DIR>/applier` is the
same as leaving it unset. An older release doesn't read the setting. If you
roll back, move the files back first, or the exit starts idle
([retries](operations.md#retries)) and, with gluetun, without its last
verified server.

With `state/applier` in memory, a host restart loses only what the exit
rebuilds. Until its first server-list download succeeds (it retries every
minute), the exit has no server list, so its peer check fails with the
reason `catalogue-stale` (the panel shows `no fresh server list`).

This was tested with the unit tests at the commit that added it. No exit
has been run live this way ([testing](testing.md)).

The old `panel/relays.json` and `applier/.last-server` files are ignored. Public
exit snapshots are mode 0644 so the non-root panel can read them (0640 for
one group with `STATE_GID`, [below](#readers-in-another-group)); requests
are mode 0600. The panel cannot write the applier directory. Catalog refresh
is every six hours (after a failure, retries from one minute doubling to an hour, or to five minutes while there is no catalog under 24 hours old), maximum catalog age is 24
hours, and maximum status age is 150 seconds. A server list download may take
20 seconds and 10 MiB, except NordVPN's: 60 seconds and 32 MiB. With the
gluetun backend nothing is downloaded: the exit reads gluetun's server
file, up to 32 MiB, every minute when it changed and at least every six
hours. The validated `relays.json` may be 10 MiB, NordVPN's and gluetun's
16 MiB; the exit refuses to write a larger one and keeps the last good
catalog, reporting it in `relay-error.json` like any failed refresh, and
neither the exit nor the panel reads a larger one. These are fixed safety
defaults, set per provider in `internal/providers`.

#### Readers in another group

The panel and the [proxy](proxy.md) read `state/applier` and never write
it. With the Compose files the exit's published files are mode 0644 in a
directory others may enter, so any user can read them. Where the state
directory is the exit's alone, as on Kubernetes when the exit runs as root
and the directory is root's 0770, a reader running as another user is
refused: the proxy then refuses connections with `the exit's verdict is
unknown` and the file it couldn't read
([the proxy](proxy.md#on-kubernetes)).

`STATE_GID` on the exit (unset by default) names a group id, 0 to
2147483647, that may read the published files instead:

- At start the exit makes `<STATE_DIR>/applier` mode 0750 with that group,
  and gives each published file already there (a regular file of mode 0644
  or 0640: `result.json`, `relays.json`, `relay-error.json`) mode 0640 with
  that group. Every file it publishes afterwards is written 0640 with that
  group. Others can no longer read them.
- The private files (`attempt.json`, `location.json` and the rest, mode
  0600) stay the exit's alone, and the directory stays writable by its
  owner only. Links are not followed.
- The exit must be able to give files that group: it is a member of the
  group (Compose `group_add`, Kubernetes `supplementalGroups` or
  `runAsGroup`) or holds `CHOWN`, which the Compose files don't grant. It
  must also own the directory, or hold `FOWNER`, to change its mode.
  Otherwise it refuses to start with a line that begins `STATE_GID <gid>:`
  and names the file and the reason.
- Every reader must run in that group: the panel (`PANEL_USER`'s group, or a
  supplementary group) and the proxy. A reader outside it, the panel
  included, can no longer read the files once the exit has started with
  the setting.

`check-config` checks the value but changes nothing. An older release
ignores the setting and writes mode 0644 again. CI's upgrade drill
checks the modes and the rollback to the previous release on the system
rig ([CONTRIBUTING](../CONTRIBUTING.md#the-system-rig)). It has run live on one
exit: a native Mullvad exit on Kubernetes at v0.14.3 (2026-11-21), with
`STATE_GID=1080`, the pod in supplementary group 1080 and the exit's
container still uid 0. `applier/` was 0750 and group 1080, `result.json`,
`relays.json` and `relay-error.json` 0640 and group 1080, `attempt.json`
and `location.json` 0600 and group 0, and a proxy running as 1080:1080
read the records. Podman and Docker have not run it live
([testing](testing.md)).

## NetBird exit node

The NetBird exit node is the `exit` service of `compose.yaml` (native
backend) or `compose.gluetun.yaml` (gluetun backend). Its `.env` settings are
in the [`.env` table](#env); the guide is [the NetBird exit
node](netbird-exit.md).

### What Compose fixes for NetBird

`compose.yaml` sets these on the `exit` service; they are not in `.env`.
`NB_DISABLE_DNS=true` stops NetBird configuring the namespace's resolver.
`NB_LOG_LEVEL=info`. `NB_INTERFACE_NAME` takes `OVERLAY_IF`,
`NB_EXTRA_IFACE_BLACKLIST` takes `EXIT_IF` (when it is unset, the exit reads
NetBird's older name, `WT_EXTRA_IFACE_BLACKLIST`, as NetBird does), and `NB_HOSTNAME` and
`NB_MANAGEMENT_URL` are the settings above. `NB_DISABLE_USERSPACE_ROUTING=true`
is part of Molebridge's supported NetBird configuration, and the exit
refuses to start NetBird without it.

NetBird's settings are validated before the NetBird client starts, and again
after `netbird up`. A refusal is one line, `NetBird gate: refusing to start
NetBird: <reason> (see docs/troubleshooting.md)`. The line still says "NetBird
gate", the name of the 0.7 container that printed it; there is no gate
container now. Besides `NB_DISABLE_USERSPACE_ROUTING`, the exit refuses:

- `NB_FORCE_USERSPACE_FIREWALL`, `NB_FORCE_USERSPACE_ROUTER`,
  `NB_ENABLE_ROSENPASS` or `WT_ENABLE_ROSENPASS` set to a value NetBird reads
  as true (Go's `strconv.ParseBool`: `1`, `t`, `T`, `TRUE`, `true`, `True`);
- `NB_USE_NETSTACK_MODE` or `NB_WG_KERNEL_DISABLED` set to `true`, the only
  value NetBird acts on for these two;
- `NB_CONFIG`, `WT_CONFIG`, `NB_PROFILE` or `WT_PROFILE` set to anything,
  or an active profile other than NetBird's `default` one: Molebridge
  supports only the default profile, at its default location;
- `NB_FOREGROUND_MODE` or `WT_FOREGROUND_MODE` set to a value NetBird reads
  as true: Molebridge supports only NetBird's daemon mode, which the exit
  starts;
- an empty `NB_INTERFACE_NAME` (Compose sets it from `OVERLAY_IF`), or a
  `WT_INTERFACE_NAME` that names another interface;
- a default profile (or a legacy `/etc/netbird/config.json` or
  `/etc/wiretrustee/config.json`, which NetBird copies into it) with
  Rosenpass on, with a `WgIface` other than `OVERLAY_IF` (none, or an empty
  one, means `wt0`), with either field repeated, with a field name outside
  printable ASCII, or that isn't valid JSON;
- a stored profile whose `IFaceBlackList` doesn't exclude the tunnel
  interface. That refusal names the repair tool `fix-blacklist`
  ([operations](operations.md#netbird-interface-blacklist)).

Two names are the exit's own and don't come from NetBird: `NB_STATE_DIR`
(default `/var/lib/netbird`) is where the exit looks for the stored profile,
which is where the `netbird-data` volume is mounted, and `NB_LOG_FILE` keeps
NetBird's default of `console,/var/log/netbird/client.log` unless you set it
(the gluetun form reads its log).

See [architecture](architecture.md#netbird-and-its-checks) and
[troubleshooting](troubleshooting.md#startup).

### gluetun backend

Experimental. Live passes used NordVPN only ([testing](testing.md)). The design is in [architecture](architecture.md#gluetun-backend) and
what differs for you in [providers](providers.md#the-gluetun-backend). Copy
`.env.gluetun.example` to `.env`; it sets `COMPOSE_FILE=compose.gluetun.yaml`,
and that file replaces `compose.yaml`. `OVERLAY_CIDR`, `OVERLAY6_CIDR`,
`OVERLAY_IF`, `EXIT_TABLE`, `NB_HOSTNAME`, `NB_MANAGEMENT_URL` and the panel
settings above keep their meaning. `PROVIDER` and the PIA settings don't apply.

| Setting | Default | Purpose |
|---|---|---|
| `GLUETUN_PROVIDER` | required | gluetun's `VPN_SERVICE_PROVIDER`. The panel can select servers for `fastestvpn`, `ivpn`, `mullvad`, `nordvpn`, `surfshark` and `windscribe`; the exit refuses any other. `compose.gluetun.yaml` gives the exit and the panel `PROVIDER=gluetun-<this value>`. |
| `EXIT_IF` | `wg0` | The name gluetun gives its tunnel interface (its `VPN_INTERFACE`): letters, digits and underscores only. The routing contract and NetBird's ICE blacklist use the same value. (The native default is `mullvad`.) |
| `GLUETUN_WIREGUARD_ADDRESSES` | empty | gluetun's `WIREGUARD_ADDRESSES`, the tunnel address your provider assigned to your key. Most providers need it; gluetun fills it in for NordVPN. |
| `GLUETUN_SERVER_COUNTRIES`, `GLUETUN_SERVER_CITIES`, `GLUETUN_SERVER_HOSTNAMES` | empty | gluetun's `SERVER_COUNTRIES`, `SERVER_CITIES` and `SERVER_HOSTNAMES`: the server gluetun starts with. For a first start, set only `GLUETUN_SERVER_COUNTRIES`, to your own country as gluetun names it: gluetun picks among the servers in its data, and on a fresh install that is its built-in list, where some servers may be gone; a whole country rarely is. Empty lets gluetun pick from every country. A value must name a server, city or country in the data gluetun has when it starts, which on a fresh install is its built-in list, years old for some providers; otherwise gluetun refuses to start (`the hostname specified is not valid`, or the same for a country or city). When `SERVER` is set, the exit converges to it and restores it after gluetun restarts. Otherwise a selection in the panel replaces these filters while gluetun runs, and the exit restores your last verified selection after a restart. |
| `GLUETUN_UPDATER_PERIOD` | `24h` | gluetun's `UPDATER_PERIOD`: how often gluetun refreshes the server list the panel shows. gluetun first refreshes one period after it starts, so the exit also asks it for one refresh when it starts, once gluetun's tunnel has a fresh handshake, if the data is older than this period or than 7 days. `0` turns both off; the list then keeps the date of gluetun's built-in data and soon shows as stale. Hours, minutes and seconds only, such as `24h`, `1h30m` or `90s`; anything else stops the exit at start with `invalid GLUETUN_UPDATER_PERIOD`. |
| `HOST_IF` | `eth0` | The namespace's interface toward the host. Docker names it `eth0`; rootless Podman with pasta copies the host's interface name, such as `enp3s0`. It can't be `lo`, `OVERLAY_IF` or `EXIT_IF`. The host table copies this interface's default and on-link routes, and the post-rules accept output on it. A [native sidecar](#native-sidecar) reads it too, with no host table. |
| `HOST_TABLE` | `51822` | Molebridge's table for NetBird's control traffic (256 to 2147483647). Must differ from `EXIT_TABLE`; neither may be 51820 (gluetun) or 7120 (NetBird). |
| `CONTROL_MARK` | `0x1bd00` | NetBird's control-plane mark, in lowercase hexadecimal with the low byte zero. `compose.gluetun.yaml` passes it to NetBird as `NB_FWMARK_BASE`, which moves NetBird's whole mark range; change it only if another program on the host uses those marks. A [native sidecar](#native-sidecar) uses it for the exit's own host-path sockets, with the same format. |
| `NB_WIREGUARD_PORT` | `51820` | NetBird's WireGuard port, opened in gluetun's firewall. |
| `FWMARK_GRACE` | `30` | See [repair and lease timing](#repair-and-lease-timing). |

`compose.gluetun.yaml` also sets fixed values: gluetun with `VPN_TYPE=wireguard`,
`WIREGUARD_IMPLEMENTATION=kernelspace`, its control server on
`127.0.0.1:8000` inside the namespace and its server list at
`/gluetun/servers/servers.json` (`STORAGE_FILEPATH`), in a volume of its
own; `TUNNEL_BACKEND=gluetun` for the exit; and for the exit
`GLUETUN_CONTROL_URL` (`http://127.0.0.1:8000`), `GLUETUN_API_KEY_FILE`
(`/run/secrets/gluetun/api_key`) and `GLUETUN_SERVERS_FILE`
(`/gluetun-servers/servers.json`), where it finds the control server, the API
key and the read-only server list. With this backend the exit also refuses
`NB_USE_LEGACY_ROUTING`, `NB_SKIP_SOCKET_MARK` and `NB_DISABLE_CUSTOM_ROUTING`
set to a true value, and an `NB_FWMARK_BASE` other than `CONTROL_MARK`.

Before the first start:

1. Put the provider's WireGuard private key in
   `secrets/gluetun/wireguard_private_key`, one line, mode 0600.
2. Run the `gluetun-auth` tool ([tools](tools-reference.md#gluetun-auth)). It
   generates an API key and writes it twice, both mode 0600: into
   `secrets/gluetun/auth.toml`, gluetun's role file, with one role allowed
   exactly `PUT /v1/vpn/settings`, `GET /v1/vpn/status`, `GET
   /v1/publicip/ip`, and `GET` and `PUT /v1/updater/status` (to refresh the
   server list); and into `secrets/gluetun/api_key`, which only the exit
   mounts. The key is never printed. Run it again with `--rotate` to replace
   both, then recreate gluetun and the exit ([recovery](operations.md#recovery)).
   Compose refuses to start without the role file: without one, gluetun
   answers several routes with no authentication, including one that stops
   the VPN.
3. Run the `gluetun-post-rules` tool ([tools](tools-reference.md#gluetun-post-rules))
   to write `tunnel/gluetun/post-rules.txt` from these settings; add
   `--ipv4-only` if gluetun logs that it found no working ip6tables. It does
   not read `.env`: pass the settings that differ from the defaults with
   `-e`. Only `HOST_IF`, `EXIT_IF`, `OVERLAY_IF` and `NB_WIREGUARD_PORT` appear
   in the file; run it again after changing one of them, then recreate gluetun
   and the exit.

## Sidecars

A sidecar gives other containers the tunnel: they join its network namespace.
The guides are [gluetun sidecar](gluetun-sidecar.md) and
[native sidecar](native-sidecar.md).

### gluetun sidecar

Experimental; see [the gluetun sidecar](gluetun-sidecar.md) for setup and
what has been tested. Copy `.env.sidecar.example` to `.env`; it sets
`COMPOSE_FILE=compose.sidecar.yaml`. `GLUETUN_PROVIDER`, `EXIT_IF`,
`GLUETUN_WIREGUARD_ADDRESSES`, `GLUETUN_SERVER_*`, `GLUETUN_UPDATER_PERIOD`,
`SERVER`, the panel settings and the Gatus settings mean what they mean
above. The NetBird, overlay, table and mark settings don't apply.

| Setting | Default | Purpose |
|---|---|---|
| `SIDECAR_APPS` | empty | The Compose services of your applications that use the tunnel, comma-separated, each with `network_mode: service:gluetun`. `compose.sidecar.yaml` puts it on the exit container as the label `io.molebridge.sidecar-apps`, a record of your list that `docker inspect` shows. Nothing in Molebridge reads or checks it, and neither does the [attachment procedure](operations.md#checking-that-containers-share-gluetuns-namespace): you name every container to check, and one you leave out is not checked. `.env.sidecar.example` sets `example-app`. |
| `GLUETUN_FIREWALL_INPUT_PORTS` | empty | gluetun's `FIREWALL_INPUT_PORTS`: ports your applications listen on, comma-separated, which you also publish on the `gluetun` service. Never 8000, the control server. |
| `COMPOSE_PROFILES` | empty | `.env.sidecar.example` sets `example`, which runs the example application, a busybox that only sleeps; remove it once yours are listed. |

`compose.sidecar.yaml` sets `EXIT_KIND=sidecar` on the exit and the panel;
it isn't read from `.env`. `EXIT_KIND` is `overlay` when unset, as in
`compose.yaml` and `compose.gluetun.yaml`. The exit refuses to start with any
other value. With `TUNNEL_BACKEND=gluetun` a sidecar needs a `gluetun-*`
provider; with `TUNNEL_BACKEND=native` it is the [native sidecar](#native-sidecar).
A separate Switchyard names
the kind in `PANEL_EXITS` instead, as `id=<provider>/sidecar`. The exit's and
the panel's kind must agree, or the panel shows "kind mismatch".

### Native sidecar

Experimental; see [the native sidecar](native-sidecar.md) for setup
and what has been tested. Copy `.env.native-sidecar.example` to `.env`; it sets
`COMPOSE_FILE=compose.native-sidecar.yaml`. `PROVIDER`, `EXIT_IF`, `SERVER`,
the tunnel config, the PIA login, the panel settings and the Gatus settings
mean what they mean for a native overlay exit. The NetBird and overlay settings
don't apply: `OVERLAY_CIDR`, `OVERLAY6_CIDR` and `OVERLAY_IF` are refused when
set, and `NB_*` and `WT_*` are ignored. Tables 51820 and 7120 are not reserved,
because no gluetun and no NetBird runs.

| Setting | Default | Purpose |
|---|---|---|
| `SIDECAR_LAN_CIDRS` | empty | The networks the applications may reach outside the tunnel, as comma-separated IPv4 and IPv6 prefixes written with their network addresses: no `/0`, no duplicates, at most 16 entries in all, spaces around an entry dropped. In Compose, the engine's network; in Kubernetes, the pod and Service ranges and anything that connects to the application. Anything in the namespace can reach these without the tunnel, and a resolver inside them answers outside it ([DNS](native-sidecar.md#dns)). The refusals are in [the native sidecar](native-sidecar.md#settings). `.env.native-sidecar.example` sets the documentation range `198.51.100.0/24`; replace it. |
| `SIDECAR_HOST_RESOLVERS` | empty | Up to three resolver IP addresses, comma-separated, that the exit's own lookups ask (port 53) in place of `/etc/resolv.conf`'s, for when the namespace's resolvers are reachable only through the tunnel ([DNS](native-sidecar.md#dns)). Setting it also drops the applications' DNS (ports 53 and 853) to `SIDECAR_LAN_CIDRS`. No port, name or zone; no duplicates |
| `PROVIDER`, `EXIT_IF` | `pia`, `pia` in `.env.native-sidecar.example` | As in `.env`; `EXIT_IF` names the tunnel interface and its config file. |
| `HOST_IF` | `eth0` | The namespace's interface toward the host (not `lo`, not `EXIT_IF`). The deletion check judges the exit's control-marked path against it (that path may leave by it or by the tunnel interface) and the watcher follows it; the firewall does not use it. An override in `.env`. |
| `EXIT_TABLE` | `51821` | The exit table, whole number 256 to 2147483647; also the tunnel device's firewall mark, so it must differ from `CONTROL_MARK`. An override. |
| `EXIT_MTU` | empty | The tunnel's MTU in place of the config's, for a path smaller than 1480 bytes ([the tunnel MTU](#the-tunnel-mtu)). An override. |
| `CONTROL_MARK` | `0x1bd00` | The mark on the exit's own host-path sockets (the provider's login and downloads, PIA's registration, the Gatus push, and their name lookups): lowercase hexadecimal, leading `0x`, no leading zero, low byte zero. Set in the exit's environment only; the Compose file doesn't pass it. |
| `PIA_PORT_FORWARD` | `off` | `on` forwards one PIA port to the namespace itself ([port forwarding](native-sidecar.md#port-forwarding)). `PIA_PORT_FORWARD_TARGET` is refused. |
| `COMPOSE_PROFILES` | `example` in `.env.native-sidecar.example` | `example` runs a busybox that only sleeps, standing in for your applications; remove it once yours are in. `port-sync` runs the port-sync service. |
| `PORT_SYNC_URL` | `http://127.0.0.1:8080` | Where the `port-sync` service reaches qBittorrent's Web API. Passed from `.env` by the Compose file; the other port-sync settings below are fixed there. |

`compose.native-sidecar.yaml` sets `EXIT_KIND=sidecar` and `TUNNEL_BACKEND=native`
on the exit, and `EXIT_KIND=sidecar` on the panel; neither is read from `.env`.
The combinations the exit accepts are:

| `EXIT_KIND` | `TUNNEL_BACKEND` | `PROVIDER` | Result |
|---|---|---|---|
| `overlay` | `native` | `mullvad`, `pia`, `nordvpn` | A native overlay exit |
| `overlay` | `gluetun` | `gluetun-*` | A gluetun overlay exit |
| `sidecar` | `gluetun` | `gluetun-*` | A gluetun sidecar |
| `sidecar` | `native` | `mullvad`, `pia`, `nordvpn` | A native sidecar |

Anything else is refused: `PROVIDER must be mullvad, pia or nordvpn` for a
`gluetun-*` provider with the native backend, and
`TUNNEL_BACKEND=gluetun needs a gluetun provider (PROVIDER=gluetun-<name>)` for
a native provider with gluetun.

#### The port-sync role

`molebridge port-sync` is a separate container with no capabilities, in the
namespace of the application whose port it sets
([tools reference](tools-reference.md#port-sync)). It reads
`STATE_DIR/applier/result.json` and writes nothing.

| Setting | Default | Purpose |
|---|---|---|
| `PORT_SYNC_CLIENT` | required | The only value is `qbittorrent`. |
| `PORT_SYNC_URL` | `http://127.0.0.1:8080` | qBittorrent's Web API: an `http` URL to a loopback IP address, with no user name, path, query or fragment. |
| `PORT_SYNC_USERNAME_FILE`, `PORT_SYNC_PASSWORD_FILE` | empty | Files holding qBittorrent's Web UI login, one value per file, at most 1 KiB, not empty. Set both or neither. With neither, the role sends no login and relies on qBittorrent's setting that skips authentication for clients on localhost. |
| `PORT_SYNC_INTERVAL` | `30` | Seconds between passes: a whole number from 10 to 300. |
| `STATE_DIR` | `/state` | Where the role finds `applier/result.json`; mount the exit's `state/applier` read-only. |

## The proxy

Experimental, and drilled live on Mullvad, PIA, NordVPN and a native sidecar; see [the proxy](proxy.md) for
its guarantee, setup and limits. `compose.proxy.yaml` adds the `proxy`
service on top of `compose.yaml` or `compose.native-sidecar.yaml`
(`COMPOSE_FILE=compose.yaml:compose.proxy.yaml`). It passes the exit's
`PROVIDER`, `EXIT_IF` (as `TUNNEL_INTERFACE`), `OVERLAY_IF` and
`PANEL_USER` (the user it runs as) with `PANEL_ALLOW_ROOT`, and these of its own from `.env`:

| Setting | Default | Purpose |
|---|---|---|
| `PROXY_LISTEN` | `127.0.0.1:1080` | An IP address and a port: loopback, or an address of the interface `OVERLAY_IF` names (NetBird's, or on Kubernetes the pod's own: [the proxy](proxy.md#on-kubernetes)). Anything else, `0.0.0.0` included, is refused at start. |
| `PROXY_MAX_CONNS` | `512` | The most open client connections, 1 to 65535. |
| `PROXY_MAX_CONNS_PER_CLIENT` | empty: off | The most open connections from one client address, 0 (off) to `PROXY_MAX_CONNS` ([the proxy](proxy.md#limits-per-client-and-idle-connections)). |
| `PROXY_IDLE_TIMEOUT` | empty: off | Seconds an open connection may carry nothing before it is closed, 0 (off) to 86400. |
| `PROXY_DNS` | empty: the provider's | The resolvers for the names the proxy resolves itself: an IP address with an optional port, or up to four separated by commas, all asked at once through the tunnel ([resolvers](proxy.md#resolvers)). Empty means Mullvad `10.64.0.1:53`, PIA `10.0.0.243:53,10.0.0.242:53` or NordVPN `103.86.96.100:53,103.86.99.100:53`. |

The password is the one line in `secrets/proxy/password` (mode `0600`, owned
by `PANEL_USER`), mounted read-only at `/run/secrets/proxy/password`
(`PROXY_PASSWORD_FILE`). The proxy refuses to start as root (unless `PANEL_ALLOW_ROOT` is exactly
`1`, as for the panel), with any
capability, with a provider other than `mullvad`, `pia` or `nordvpn`, or with
a setting that doesn't parse, and names every bad setting at once;
[the proxy](proxy.md#settings) lists every setting the role reads. With
`STATE_GID` on the exit, run it in that group
([readers in another group](#readers-in-another-group)).

## Switchyard

Switchyard is the `switchyard` service in every form. Its display settings
are [overrides](#overrides), and `PANEL_EXITS` and the sign-in settings are in
the [`.env` table](#env); the guide is [Switchyard](switchyard.md).

### Panel sign-in

Optional OpenID Connect sign-in; the procedure is in
[panel access](access.md#sign-in-with-openid-connect). Everything here is off
unless `PANEL_OIDC_ISSUER` is set. Setting `PANEL_OIDC_CLIENT_ID`,
`PANEL_ACCESS`, `PANEL_ADMIN_GROUPS` or `PANEL_PUBLIC_URL` without it stops the
panel at start. The Compose files pass `PANEL_OIDC_ISSUER`,
`PANEL_OIDC_CLIENT_ID`, `PANEL_PUBLIC_URL`, `PANEL_ADMIN_GROUPS` and
`PANEL_SESSION_TTL` from `.env`. The other four are for a Switchyard that
serves several exits: set them in its own environment, in an override file.

| Setting | Default | Purpose |
|---|---|---|
| `PANEL_OIDC_ISSUER` | empty | The issuer, exactly as its discovery document states it. `https`, or `http` only to a loopback test issuer. Empty means no login. |
| `PANEL_OIDC_CLIENT_ID` | empty | The client ID registered at the issuer. Required with the issuer. |
| `PANEL_OIDC_CLIENT_SECRET_FILE` | empty | Path, inside the panel container, to a file holding the client secret, for a confidential client. The panel sends it with HTTP Basic authentication. Unset means a public client, with no secret on disk. This is the one credential a panel may hold ([the host check](operations.md#host-checks)). |
| `PANEL_PUBLIC_URL` | empty | The canonical `https` origin people open, such as `https://exit.example.net`, with no path. Its host is accepted like a `PANEL_PUBLIC_HOSTS` entry. The redirect URI to register at the issuer is this plus `/auth/callback`. Required with the issuer. |
| `PANEL_OIDC_SCOPES` | `openid profile email groups` | Scopes to request. Must include `openid`. |
| `PANEL_OIDC_GROUPS_CLAIM` | `groups` | The claim that lists a person's groups. |
| `PANEL_ADMIN_GROUPS` | empty | Comma-separated groups whose members see every exit. |
| `PANEL_ACCESS` | empty | Comma-separated `group=exit` pairs. Repeat a group to grant it several exits. Every exit must be in `PANEL_EXITS`, so a single-exit panel uses `PANEL_ADMIN_GROUPS` only. Group names are 1 to 128 characters and can't contain spaces, commas or `=`. |
| `PANEL_SESSION_TTL` | `3600` | Seconds a sign-in lasts, from 300 to 604800. Not extended by use. |

With the issuer set, at least one of `PANEL_ADMIN_GROUPS` and `PANEL_ACCESS`
must name a group.

### The panel's isolation check

Switchyard is the one component that must hold nothing: no capabilities, no
way to write what the exit publishes. It runs no subprocess and writes only the
desired server name. At every start it checks its own isolation and, when any
of these is false, prints one line per problem to standard error and exits with
status 1 before it listens:

- **No capabilities.** Its effective, permitted and ambient capability sets
  (`CapEff`, `CapPrm` and `CapAmb` in `/proc/self/status`) are empty, as
  `cap_drop: [ALL]` makes them. If it can't read them, it refuses too.
- **Not root.** Neither its real nor its effective uid is 0, unless `PANEL_ALLOW_ROOT` is exactly `1`
  (empty counts as unset; the Compose files pass it through empty). Set
  `PANEL_USER` to the uid and gid that own `state/panel`. On a rootless engine
  that remaps uids, container root is already your host user and another uid
  can't read the state tree, so you set `PANEL_USER=0:0` and
  `PANEL_ALLOW_ROOT=1` together.
- **The exit's state is read-only.** Every exit's `applier` state directory
  (`/state/applier`, or `/state/<id>/applier` with `PANEL_EXITS`) is on a
  read-only mount. Only the `panel/` directory, where requests are written, may
  be writable. A directory that isn't there passes; one it can't examine is
  refused.

Each refusal is one fixed line starting `molebridge panel: refusing to start:`
([troubleshooting](troubleshooting.md#the-panel)). The check cannot see what
else was mounted into the panel container, so keeping tunnel configs,
credentials and gluetun's secrets out of it is a host check
([operations](operations.md#host-checks)); the one credential the panel may
hold is the sign-in client secret file.

`MOLEBRIDGE_PANEL_ISOLATION_CHECK=off` turns the check off. It exists for the
panel's script tests and for running the panel by hand outside a container;
the Compose files never set it, and the panel prints `molebridge panel: the isolation self-check is switched off; do not run a deployed panel this way`
when it is set. Don't set it on a deployed panel: with it off, nothing
verifies that the panel holds no capabilities and can't write the exit's
records.

### The proxy view

`PANEL_PROXY_STATUS` turns on Switchyard's [proxy view](switchyard.md#the-proxy-view)
for exits that have a proxy beside them. It is empty by default. `molebridge
init` sets it, with the mount, when you choose the proxy and Switchyard
together. The shipped Compose files don't pass it: set it in a
`compose.override.yaml` or in the environment of a Switchyard you run
yourself, and mount the proxy's state directory read-only. The proxy writes `proxy.json` in `$STATE_DIR/proxy`, its
own state directory.

- **One exit:** the absolute path of `proxy.json` inside the panel container,
  such as `PANEL_PROXY_STATUS=/state/proxy/proxy.json` with
  `./state/proxy:/state/proxy:ro` among the panel's volumes.
- **With `PANEL_EXITS`:** comma-separated `id=path` entries for the exits that
  have a proxy, such as
  `PANEL_PROXY_STATUS=mullvad=/state/mullvad/proxy/proxy.json` with
  `/srv/molebridge-mullvad/state/proxy:/state/mullvad/proxy:ro`.

The panel refuses to start with `molebridge panel: PANEL_PROXY_STATUS: ...` for
a path that isn't absolute and clean, an id not in `PANEL_EXITS` or given twice,
a bare path with `PANEL_EXITS` set, an exit of a `gluetun-*` provider (the proxy
runs only with a native provider), or an exit in `PANEL_NETWORK_EXITS` (the
exchange doesn't carry `proxy.json`). The file is read with the same bounds and
strict parsing as the exit's state files (256 KiB at most); a missing,
unreadable, stale (over 30 seconds) or malformed file shows as unknown, never
as an error. The exit's verdict never depends on it.

### Panel endpoints

In multi-exit mode, use `?exit=<id>` to select an exit. `/` without it returns
303 to `/?exit=<id>`, using the last-exit cookie or the first configured exit;
`/embed` redirects the same way. `/api/status`, `/api/latency` and `/api/servers` need an exit
ID in this mode; a missing or unknown ID returns 404. A single-exit panel
ignores the exit parameter. With [sign-in](access.md#sign-in-with-openid-connect)
on, the cookie and the first exit are chosen among the exits the person is
granted.

Since 0.10.0, `HEAD` is answered as `GET` with the same status and headers and
no body, so `curl -I` and uptime monitors work; earlier releases answered 501.
`/api/latency`, `/login` and `/auth/callback`, which do more than read, answer
`HEAD` with 405 and `Allow: GET`. `HEAD /healthz`, like `GET /healthz`, writes
no access log line. Other methods than `GET`, `HEAD` and `POST` get 501.

| Path | Purpose |
|---|---|
| `/`, `/?exit=<id>` | Full panel for the exit. It lists each country as a summary, except the current server's country when it has 128 servers or fewer; `country=<name>` lists that country whole and open, which is where a country's link goes without JavaScript ([locations](switchyard.md#switching)) |
| `/embed`, `/embed?exit=<id>` | Compact view for iframes; takes `country=<name>` too |
| `POST /select` | Refused with 403 `Exit is set in configuration; change SERVER to choose another server.` for an exit set in configuration, then with 409 `A switch is in progress; wait for it to finish.` while the exit's state is switching. Otherwise choose a server; requires a CSRF token and allowed origin, plus the `exit` form field in multi-exit mode. A stale or unreadable status doesn't block a switch |
| `/api/exits` | Configured exits with status summaries; an empty list in single-exit mode. With sign-in, only the exits the person is granted |
| `/api/status?exit=<id>` | Desired server, the exit's result and `verdict`: `state` (`ok`, `failed`, `applying` or `unknown`), `label`, `reasons`, `message`, `tier`, every check's state in `checks` (`pass`, `fail`, `unknown`, `n/a`, `not-checked` or `legacy`), `not_checked_by`, `schema`, `kind`, `configured_server`, `next_action` and `next_action_at`. `catalogue` names the server list the page lists, `""` with none; the page compares it with the one it was loaded from and fetches the new list when they differ ([the server list](switchyard.md#the-server-list)). With [`PANEL_PROXY_STATUS`](#the-proxy-view) for the exit, also `proxy`: `guarantee` (`opt-in`), `state` (`ok`, `refusing`, `degraded`, `failed` or `unknown`), `label`, `reasons`, and from a valid record only (null otherwise) `message`, `tunnel` (the exit's verdict as the proxy saw it), `checked_at`, `listen`, `sessions`, `connections` (`open`, `total`, `failed`) and `servers` (`known`, `usable`, `benched` with `server`, `until`, `reason`); it never changes `verdict`. In configuration mode `desired` is null; omit `exit` for a single-exit panel. `result` is the record as the exit wrote it. 0.10.0 removed `view` and the 0.6 fields the panel derived into `result` (`routing_ok`, `netbird_native`, `exit_confirmed`, `egress_tier`, `handshake_age_s`, `unreachable_fallback`), deprecated since 0.7.0; read `verdict` instead |
| `/api/latency?exit=<id>` | Latency for the exit; omit `exit` for a single-exit panel. Add `scope=cities`, `country=<name>` (up to 128 servers, a fixed sample beyond that; the answer's `country` gives `probed` and `total`), or `hosts=<a,b>` (64 at most); 256 servers per request in all; `fresh=1` ignores the cache. The answer's `servers` gives, for each timed server, its `label`, `details`, `city`, `country` and `flag`, so the page can show a server whose country it hasn't fetched. 429 with `Retry-After` while that exit already has a request running or four are running panel-wide |
| `/api/servers?exit=<id>&country=<name>` | One country's cities and server buttons, as the page lists a country whole: `{"country": ..., "html": ...}`, with every value in `html` escaped. The page fetches it when someone opens a country. A multi-provider exit takes `provider=` as the page does. 404 `{"error": "unknown country"}` for a country not in the list |
| `/manifest.webmanifest` | Web app manifest |
| `/healthz` | Panel liveness; returns 200 before the Host check |
| `/readyz`, `/readyz?exit=<id>` | 200 only when all exits, or the named exit, have a fresh verified connected state; 503 otherwise. An unknown ID in multi-exit mode returns 404 |
| `/metrics` | Prometheus text format, since 0.10.0: [metrics](#metrics) |

With sign-in on, these are added, and they answer 404 when it is off:

| Path | Purpose |
|---|---|
| `/login?next=<path>` | Starts sign-in and redirects to the issuer. Only `/` and `/embed`, each with an optional `?exit=<id>`, are accepted as `next`; anything else lands on `/`. Someone who already has a session is redirected to `next`. 429 "Too many sign-ins" with `Retry-After` beyond 30 requests at once and one every 2 seconds, shared with `/auth/callback` across the panel |
| `/auth/callback` | Where the issuer sends the browser back. Sets the session cookie and redirects to `next`, or shows "Not allowed" (403), "Sign-in failed" (400), or "Too many sign-ins" (429 with `Retry-After`) beyond the allowance it shares with `/login` or while four other callbacks are waiting on the issuer |
| `POST /logout` | Ends the session. Requires the CSRF token. Redirects to `/signed-out` |
| `/signed-out` | A page confirming the sign-out, with a sign-in link |

Without a session:

| Path | Answer |
|---|---|
| `/` | 303 to `<PANEL_PUBLIC_URL>/login?next=...`, always the absolute canonical address |
| `/embed` | 200, a small "Signed out" page whose link opens sign-in in a new tab |
| `/api/status`, `/api/exits`, `/api/latency`, `/api/servers` | 401 with `{"error": "sign in required"}` |
| `POST /select` | 401 `sign in required` |
| `/healthz`, `/static/*`, `/manifest.webmanifest`, `/readyz` without `?exit=` | As without sign-in |
| `/metrics` | Only `molebridge_ready` |

`/readyz?exit=<id>` needs a session granted that exit. For anyone else it
answers 404 `unknown exit`, as for an exit that doesn't exist. The same holds
for an exit the person isn't granted on the page, the embed, `/api/status`,
`/api/latency` and `/api/servers` (404 `unknown exit`) and on `POST /select` (400 `unknown exit`).
The Host check comes first for all of these except `/healthz`.

#### Metrics

`GET /metrics` answers in the Prometheus text format (version 0.0.4) with
what the panel already reads for `/readyz` and `/api/status`. Each scrape reads
the exits' records and catalogues again; the panel keeps no history. It is
exposed as `/readyz` is: `molebridge_ready` to anyone who passes the Host
check, and the per-exit series for the exits `/readyz?exit=<id>` would answer
for. Without sign-in that is every exit. With sign-in on it is the exits the
caller's session is granted, so a scraper without a session gets only
`molebridge_ready`; the panel has no separate token for metrics.

| Metric | Type | Labels | Value |
|---|---|---|---|
| `molebridge_ready` | gauge | | 1 when every exit has a fresh verified connected state (`/readyz` answers 200), else 0 |
| `molebridge_exit_info` | gauge | `exit`, `provider`, `kind` | 1 for each exit |
| `molebridge_exit_state` | gauge | `exit`, `state` | 1 for the verdict's state (`ok`, `failed`, `applying`, `unknown`), 0 for the other three |
| `molebridge_exit_check` | gauge | `exit`, `check`, `state` | 1 for each check's state as `/api/status` gives it (`pass`, `fail`, `unknown`, `n/a`, `not-checked`, `legacy`), 0 for the others |
| `molebridge_exit_checked_timestamp_seconds` | gauge | `exit` | The record's `checked_at`, as Unix time; absent without a record |
| `molebridge_exit_handshake_age_seconds` | gauge | `exit` | The record's handshake `age_s`, as of `checked_at`; only while the verdict says the handshake was measured (`pass` or `fail`) |
| `molebridge_exit_catalog_fetched_timestamp_seconds` | gauge | `exit` | The relay catalogue's `fetched_at`, as Unix time |
| `molebridge_exit_catalog_relays` | gauge | `exit` | Relays in the catalogue that passed validation |
| `molebridge_exit_routing_repairs_total` | counter | `exit` | `routing_activity.repairs`: repair passes that changed the kernel |
| `molebridge_exit_routing_last_repair_timestamp_seconds` | gauge | `exit` | `routing_activity.last_repair_at`, as Unix time; absent before the first repair |
| `molebridge_exit_routing_kernel_events_total` | counter | `exit` | `routing_activity.events` |
| `molebridge_exit_routing_relevant_events_total` | counter | `exit` | `routing_activity.relevant_events` |
| `molebridge_exit_routing_events_lost_total` | counter | `exit` | `routing_activity.events_lost` |
| `molebridge_exit_routing_periodic_passes_total` | counter | `exit` | `routing_activity.periodic_passes` |

`exit` is the id from `PANEL_EXITS`, and empty for a single-exit panel. The
routing counters come from the record's
[`routing_activity`](architecture.md#the-status-record): they are as old as
`checked_at`, start again from zero when the exit's worker restarts (which
Prometheus's `rate()` and `increase()` allow for), and are absent for a
gluetun sidecar, an exit older than 0.9.3, or a member that doesn't read as
the exit writes it.

A scrape from Prometheus on the same host, where the Compose file publishes
the panel on `127.0.0.1:8095`:

```yaml
scrape_configs:
  - job_name: molebridge
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:8095"]
```

`curl -s http://127.0.0.1:8095/metrics` shows the same text. A Prometheus
in a container reaches the panel under another name, which the Host check
answers 421 until you add it to `PANEL_PUBLIC_HOSTS`. An alert on a
switched-off or failing exit could be `molebridge_exit_state{state="ok"} == 0`
held for a few minutes, since a switch passes through `applying`.

## Mullvad WireGuard port

Forwarded traffic stays in the tunnel or fails during a port change.
On a native single-provider Mullvad exit or sidecar, set `MULLVAD_PORT`
in `.env` and recreate the exit. Older Compose files need the setting
on the exit service. This is experimental and has no live pass yet.

- **Empty** keeps the existing behavior. The tunnel can start with its
  config peer and server switches use UDP 51820.
- **A decimal port** such as `53` fixes the destination port. Use 1 through
  65535 without leading zeros. `check-config` checks the format offline.
- **`auto`** tries 51820, 53 and 123 in order, skipping ports outside
  Mullvad's published ranges. A port that verifies stays in use.
  A return tries the primary's last verified port first if still allowed.
  The exit also remembers the last verified backup's port. A new
  selection, a restart or a new outage after verification starts a new
  round. After trying all allowed choices, the exit goes back to the
  last verified port if allowed, otherwise the first allowed one.
  [Failover](failover.md) can then count server failures if enabled.
  If the handshake still fails, another round can start after 15 minutes,
  then 30 minutes, then every hour.

With either setting, startup waits without a peer for the normal switch
checks. Without a selection or a live peer the exit looks up the config
peer's key in the catalog. A refused request leaves a live peer in place. A missing or malformed `wireguard.port_ranges` or no allowed
choice holds admission until a fresh list allows the port. The exit stores
these ranges as `port_ranges` in the relay snapshot. If a fixed port is
no longer listed, choose another and recreate the exit.

In automatic mode a missing or stale handshake can change the port only
when the host can reach the catalog service and the 90-second guard since
the last change has passed. A change discards the old handshake and needs
fresh verification. See the observed UDP port under **Tunnel peer** in
Switchyard Diagnostics, in `molebridge status` and in the status record's
optional `checks.peer.port`. This is unrelated to port forwarding.
PIA uses the registration's port and NordVPN uses 51820.

## Automatic failover
Experimental and off by default. What it does, and what has and hasn't been
tested, is in [failover](failover.md). It works on native exits only. The exit
refuses to start with it on and `TUNNEL_BACKEND=gluetun` (`FAILOVER needs
TUNNEL_BACKEND=native: gluetun reconnects by itself`), or with `PROVIDERS`
set. `compose.yaml`, `compose.native-sidecar.yaml` and `init`'s native
single-provider exits pass them from `.env`.

| Setting | Service | Default | Purpose |
|---|---|---|---|
| `FAILOVER` | exit | `off` | `on` (backups in the same city), `same-city`, `same-country` or `servers`. Any other value stops the exit at start. |
| `FAILOVER_SERVERS` | exit | empty | With `FAILOVER=servers`: 1 to 8 server names, comma-separated, in order of preference. |
| `FAILOVER_AFTER` | exit | `300` | Seconds the selected server must keep failing (at least three failed checks) before a failover, 120 to 3600. |
| `FAILOVER_RETURN` | exit | `auto` | `auto` tries the selected server again after 15, 30 and 60 minutes, then every 120; `manual` stays on the backup until you pick a server. |

An episode is kept in `applier/failover.json` across a restart
([state files](#state-files)).

## Multi-provider exit
Experimental. [Multi-provider exit](multi-provider.md) says what it is and
whether this release accepts it. These are the settings and files it uses.

| Setting | Service | Default | Purpose |
|---|---|---|---|
| `PROVIDERS` | exit, switchyard | empty | Two or three of `mullvad`, `pia` and `nordvpn`, comma-separated, each once. Empty means a single-provider exit. The overlay exit with the native backend only: the exit refuses it with `TUNNEL_BACKEND=gluetun`, `EXIT_KIND=sidecar`, `FAILOVER` on or `EXCHANGE_URL`, and the [proxy](#the-proxy) refuses to start with it set. No shipped Compose file passes it; [`molebridge init`](setup.md#molebridge-init)'s Compose file does when it writes a multi-provider exit. |
| `PROVIDER` | exit, switchyard | required | One of `PROVIDERS`: the provider the tunnel starts on the first time. After that the exit comes back on the provider it was last on (`tunnel-provider.json`). |
| `EXIT_IF` | exit | `vpn` | The one interface every provider's tunnel uses. |
| `NB_EXTRA_IFACE_BLACKLIST` | exit | empty | Set it to `EXIT_IF` (`vpn`). Moving back to one provider on the same NetBird profile needs [`fix-blacklist`](tools-reference.md#fix-blacklist) unless you keep `EXIT_IF=vpn`. |
| `SERVER` | exit | empty | `<provider>/<server>`, as `nordvpn/nl9001.nordvpn.com` ([a server set in configuration](#a-server-set-in-configuration)). |
| `PANEL_EXITS` | switchyard | empty | The exit as `id=mullvad+pia+nordvpn[:label]`, two or three providers joined with `+`, overlay only. It can't also be in `PANEL_PROXY_STATUS` or `PANEL_NETWORK_EXITS`. |

The exit reads one tunnel config per provider, `tunnel/wg_confs/<provider>.conf`
(`mullvad.conf`, `pia.conf`, `nordvpn.conf`), each checked against its own
provider's form ([the tunnel config](#the-tunnel-config)); it ignores any other
`.conf` file with a warning. `PIA_PORT_FORWARD` and `PIA_PORT_FORWARD_TARGET`
apply while PIA is active.

## The network exchange
Experimental. The network exchange carries the files the panel and an exit
share over HTTP, for an exit and a panel that can't share a filesystem. The
guide is [the network exchange](exchange.md); the design is in
[architecture](architecture.md#the-network-exchange). Nothing changes for an
exit without `EXCHANGE_URL`.

### On the exit
| Setting | Default | Meaning |
|---|---|---|
| `EXCHANGE_URL` | empty | The exchange's base URL, `https://` or `http://`, with a host and no credentials, query or fragment. Empty: files only. Not accepted with `PROVIDERS`. |
| `EXCHANGE_EXIT_ID` | empty | The exit's id at the exchange: its id in the panel's `PANEL_EXITS`. Required with `EXCHANGE_URL`. |
| `EXCHANGE_TOKEN` | empty | In `secrets/applier.env`, beside `GATUS_TOKEN`: the exit's token, at least 32 printable characters with no spaces. Required with `EXCHANGE_URL`. |
| `EXCHANGE_CA_FILE` | empty | A PEM file of the authority the exchange's certificate must chain to, instead of the system's. |
| `EXCHANGE_TLS_NAME` | empty | The name the exchange's certificate must carry, when it isn't the URL's host. |

A bad value stops the exit at start with one line. With `EXCHANGE_URL` set,
the exit's `state/panel/` is the exit's own: the exchange client writes
`desired.json` there. Keep it on the exit's volume, writable by the exit.

### The exchange role
`molebridge exchange` runs on the panel's side with no capabilities and not as
root (as `PANEL_USER`; `PANEL_ALLOW_ROOT` works as for the panel).

| Setting | Default | Meaning |
|---|---|---|
| `PANEL_EXITS` | empty | The panel's list. The exchange serves each exit in it, by id; it can't be empty. |
| `STATE_DIR` | `/state` | The panel's state directory, shared with the panel. The exchange writes `<id>/applier/` and `<id>/exchange.json` and reads `<id>/panel/desired.json`. |
| `EXCHANGE_LISTEN` | `0.0.0.0:8097` | Address and port, with a host. Publish it to the exits only, never through the panel's proxy or sign-in. |
| `EXCHANGE_TOKENS_DIR` | `/run/secrets/exchange` | One file per exit, named by its id, holding that exit's token: a regular file, not a symbolic link (on Kubernetes, mount each with `subPath`). It is read on every request. |
| `EXCHANGE_CERT_FILE`, `EXCHANGE_KEY_FILE` | empty | A certificate and key to serve HTTPS; both or neither. |

### In the panel
| Setting | Default | Meaning |
|---|---|---|
| `PANEL_NETWORK_EXITS` | empty | Comma-separated ids of the exits in `PANEL_EXITS` reached through the exchange. For each, the panel reads `state/<id>/exchange.json` and shows `unknown` (`exit-unreachable`) with no contact in the last 15 seconds, or (`clock-skew`) with the clocks more than 10 seconds apart. An id not in `PANEL_EXITS` stops the panel at start. |
