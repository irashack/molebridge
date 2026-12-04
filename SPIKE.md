# Spike: Mullvad post-quantum PSK with ML-KEM-1024 alone

Throwaway branch for [#195](https://github.com/irashack/molebridge/issues/195). Never merged, never tagged.
The design is in [docs/roadmap/post-quantum.md](https://github.com/irashack/molebridge/blob/main/docs/roadmap/post-quantum.md) on main.

`internal/mullvadpq` is a clean-room client for Mullvad's ephemeral peer service:
- a hand-encoded protobuf, built from the field numbers in `ephemeralpeer.proto`;
- gRPC over h2c with `golang.org/x/net/http2`;
- `crypto/mlkem` for the KEM.

No code from `mullvad/wgephemeralpeer` (GPL-3.0) is used. `cmd/mullvad-pq-spike` runs it against a live tunnel.

**What it tests.** Mullvad's own clients offer ML-KEM-1024 and HQC-256. The spike offers ML-KEM-1024 alone, which Go's standard library can do; no Go HQC implementation matches Mullvad's. It checks whether the server accepts that.

## Unit test

```sh
go test ./internal/mullvadpq
```

The test runs against a local h2c fake that encapsulates to the client's key. It doesn't prove what the real server accepts.

## Live test

Run it as root on a Linux host with kernel WireGuard. You need:
- the `ip` and `wg` tools;
- a Mullvad device key and its tunnel IPv4 address.

**Use a device key nothing else is using while you test.** A handshake from the same key elsewhere unloads the ephemeral peer, and both tunnels flap.

```sh
CGO_ENABLED=0 go build -o /tmp/mullvad-pq-spike ./cmd/mullvad-pq-spike

# Pick any Mullvad WireGuard relay: its public key and IPv4 address.
curl -s https://api.mullvad.net/public/relays/wireguard/v2 | head -c 2000

ip netns add mbpq
ip link add mbpq0 type wireguard          # created here: its UDP socket stays in this namespace
ip link set mbpq0 netns mbpq
ip netns exec mbpq wg set mbpq0 private-key /path/to/device.key \
  peer <RELAY_PUBKEY> endpoint <RELAY_IPV4>:51820 allowed-ips 0.0.0.0/0
ip netns exec mbpq ip addr add <TUNNEL_IPV4>/32 dev mbpq0
ip netns exec mbpq ip link set mbpq0 up
ip netns exec mbpq ip route add default dev mbpq0

ip netns exec mbpq curl -s https://am.i.mullvad.net/json            # baseline: "mullvad_exit_ip":true
ip netns exec mbpq /tmp/mullvad-pq-spike -wg-interface mbpq0        # 1. negotiate only
time ip netns exec mbpq /tmp/mullvad-pq-spike -wg-interface mbpq0 -apply   # 2. negotiate and switch
ip netns exec mbpq wg show mbpq0 preshared-keys | awk '{print ($2=="(none)") ? "no PSK" : "PSK set"}'
ip netns exec mbpq curl -s https://am.i.mullvad.net/json            # still "mullvad_exit_ip":true

# 3. Small MTU: start again from `ip netns del mbpq`, and add this before step 1:
#    ip netns exec mbpq ip link set mbpq0 mtu 1160

ip netns del mbpq
```

**Success looks like this:**
- step 1 prints `negotiated: kem=ML-KEM-1024 ...`;
- step 2 prints `applied: handshake with the ephemeral key and PSK after ...`;
- the last `curl` still reports a Mullvad exit.

A failure prints `mullvad-pq-spike: FAIL: <reason>`. Report that line exactly: for example, a gRPC status if the server refuses a key list that has only ML-KEM.

Neither the tool nor these steps print a key or the PSK.
