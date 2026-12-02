# Several exits in one Compose project

**Each exit keeps its own guarantee: a native sidecar's applications leave
through its tunnel or not at all, and every connection a proxy opens leaves
through its own exit's tunnel, or fails.**

**Experimental. This shape has not run on a real host**: `tools/check-compose.sh`
checks how Compose resolves it, nothing more
([what wasn't tested](#limits-and-what-wasnt-tested)).

`molebridge init` and the shipped Compose files give one project one exit
([the menu](menu.md#what-combines)). This page is for when you want more than
one exit beside your own services in **one** project. A common example is
applications that must stay on PIA, plus a Mullvad proxy they use to leave
from a chosen country per connection.

## The shape

[`docs/examples/several-exits`](examples/several-exits/compose.yaml) has
four services:

| Service | What it is |
|---|---|
| `exit-a` | A full [native sidecar](native-sidecar.md): your applications join its namespace (`network_mode: service:exit-a`) and are fail-closed by its routing contract and firewall. |
| `app` | A stand-in for your applications in `exit-a`'s namespace. Replace it with your own. |
| `exit-b` | A proxy-only exit: a native sidecar with nothing in its namespace except the proxy. |
| `proxy-b` | The [proxy](proxy.md) in `exit-b`'s namespace, bound to `exit-b`'s tunnel. |

The applications in `exit-a` reach `proxy-b` at `exit-b`'s fixed address on
the project network. Their own connections leave through `exit-a`'s tunnel,
and what they send through `proxy-b` leaves through `exit-b`'s. To add an
exit, copy `exit-b` and `proxy-b` under a new name, with a directory and an
address of its own. For a second full sidecar, copy `exit-a` and give it
applications of its own.

A proxy-only exit costs an exit and a proxy (limits of 512 MiB and 64 MiB),
not a second copy of your applications.

## How it reuses the shipped services

Every exit and proxy uses `extends:` on the service Molebridge ships
(`compose.native-sidecar.yaml`'s `exit`, `compose.proxy.yaml`'s `proxy`).
That way each one keeps the shipped image, capabilities, read-only root,
limits and health check, and picks up a new release when you move `MB` to
it. Each one replaces three things, and never merges them:

- **`volumes: !override`.** A shipped mount you don't list is inherited with
  its source resolved next to the file it came from. That would be the
  Molebridge directory, not yours, so two exits could share one state
  directory or tunnel config. List every mount, from the exit's own
  directory.
- **`build: !reset null`** and **`env_file: !reset []`**. Only a checkout
  builds the image, and the shipped optional `secrets/applier.env` is
  resolved in the Molebridge directory too.
- **`container_name`, and for a proxy `network_mode` and `depends_on`.**
  These name its exit.

The settings come from your own variables, one set per exit (`A_PROVIDER`,
`B_PROVIDER` and so on, in the example's `.env.example`). Settings you don't
set keep the shipped defaults. `!override` and `!reset` need Docker Compose
2.24.4 or later.

`tools/check-compose.sh` resolves the example in CI and fails in any of
these cases:

- an exit differs from the shipped one in anything but its name, its
  settings' values, its mounts and its address;
- a mount's source is outside the exit's own directory;
- a proxy isn't in its own exit's namespace, bound to that exit's tunnel
  interface and address.

## Addresses and firewalls

Every service is on one project network with a subnet you choose, so each
exit has exactly one interface (`eth0`, the shipped `HOST_IF`) and a fixed
address (`PROJECT_SUBNET`, `A_ADDRESS` and `B_ADDRESS`; the example's
documentation addresses are placeholders). Choose an unused private range on
your host.

- `exit-a`'s `SIDECAR_LAN_CIDRS` starts with `exit-b`'s address as a `/32`,
  so its applications can reach the proxy. Add what else they may reach
  outside the tunnel in `A_EXTRA_LAN_CIDRS`
  ([the native sidecar](native-sidecar.md#dns)).
- `exit-b`'s `SIDECAR_LAN_CIDRS` is `exit-a`'s address only, for the replies
  to those connections.
- `proxy-b` listens on `exit-b`'s address, port 1080, with `OVERLAY_IF=eth0`.
  The proxy refuses an address that isn't that interface's, `0.0.0.0`
  included ([where it listens](proxy.md#where-it-listens)).

Anything on the project network can reach the proxy's port, so the password
is what keeps others out ([the password](proxy.md#the-password)).

## Set it up

1. Unpack the release bundle (or use a checkout), set `MB` to its directory,
   and copy the example's `compose.yaml` and `.env.example` (as `.env`) into
   your project's directory.
2. For each exit, create its directories under the project, the way
   [setup](setup.md) does for one exit: `exit-a/tunnel/wg_confs/<EXIT_IF>.conf`
   (mode 0600), `exit-a/state/panel`, `exit-a/state/applier` and
   `exit-a/secrets/pia` (empty unless the exit is PIA). A proxy-only exit
   also needs `exit-b/state/proxy` and `exit-b/secrets/proxy/password`, owned
   by `PANEL_USER` ([the proxy](proxy.md#set-it-up-with-compose)).
3. `docker compose up -d`. Each proxy starts once its exit is healthy, and
   your applications once `exit-a` is.

From an application in `exit-a`, with the password on standard input as in
[the proxy's examples](proxy.md#choosing-where-a-connection-leaves-the-username):

```sh
printf 'proxy-user = "se:%s"\n' "$PASSWORD" |
  curl -K - --proxy socks5h://198.51.100.11:1080 https://am.i.mullvad.net/json
```

Each exit has its own state, so `molebridge status` and the health check run
per exit (`docker compose exec exit-b molebridge status`,
`docker compose exec proxy-b molebridge status --proxy`). One Switchyard for
several exits is described for NetBird exits
([several exits in one panel](switchyard.md#several-exits-in-one-panel)); the
example doesn't add one.

## Limits and what wasn't tested

- **Not run on a real host.** CI checks the resolved Compose model. Two
  native sidecars on one host, and a proxy reached from another sidecar's
  namespace, have not run ([testing](testing.md)).
- **The proxy in a native sidecar's namespace, and on PIA and NordVPN, has
  not been drilled** ([the proxy's limits](proxy.md#limits-and-what-wasnt-tested)).
  On PIA and NordVPN a proxy offers only its exit's current server.
- **Docker Compose 2.24.4 or later.** podman-compose is untested with
  `!override` and `!reset`.
- **One namespace per exit.** No proxy fronts several exits. To leave
  through another exit, point the connection at that exit's proxy.
