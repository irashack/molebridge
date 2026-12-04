# Design: post-quantum cryptography

Status: **plan, nothing new built.** What Molebridge already gets for free
(hybrid ML-KEM in TLS) is in [Now](#now-keep-hybrid-tls-on-and-say-so). The
next build is [Mullvad's quantum-resistant tunnels](#next-mullvads-quantum-resistant-tunnels),
designed here and spiked on the throwaway branch
[`spike/mullvad-pq-psk`](https://github.com/irashack/molebridge/tree/spike/mullvad-pq-psk).
It has unit tests but has **not run against Mullvad yet**. The rest of the
WireGuard post-quantum space is [watched](#watching), each item with the
trigger that would move it up, or [skipped](#skip) with a reason. Sources were
read on 2026-12-04. Each claim links its primary source. Where the code and
this page disagree once something is built, the code wins.

## The threat, briefly

"Harvest now, decrypt later": someone records encrypted traffic today and
decrypts it once a quantum computer breaks X25519, ECDH or RSA. Signatures
are a different problem: a signature exposes no secret, so recorded traffic
loses nothing. The risk there is forgery after such a computer exists.

| Channel | Post-quantum today? |
|---|---|
| TLS that Molebridge makes or serves (provider APIs, PIA `addKey`, OIDC, the exchange over https) | **Hybrid** (X25519MLKEM768) when the server agrees. Go 1.24 and later offers it by default. |
| The provider tunnel (Mullvad, PIA, NordVPN), kernel WireGuard | **No.** Noise IK over X25519, no PSK. |
| The NetBird overlay leg, device to exit | **No.** NetBird's WireGuard over X25519. |
| Release signing (cosign keyless, GitHub attestations) | No. ECDSA P-256. Not exposed to harvest-now-decrypt-later. |

## Now: keep hybrid TLS on, and say so

[#194](https://github.com/irashack/molebridge/issues/194) adds three things:
- a guard test, so a future `go` line or a `CurvePreferences` list can't silently turn off X25519MLKEM768 ([GODEBUG defaults follow go.mod](https://go.dev/doc/godebug));
- a record of the group each provider endpoint negotiates;
- a cryptography table in [architecture](../architecture.md) that says plainly that the tunnels are classical.

It changes no wire format and costs nothing at runtime. The ClientHello grows by
1,184 bytes, and TCP segments it.

## Next: Mullvad's quantum-resistant tunnels

[#195](https://github.com/irashack/molebridge/issues/195). This closes the
largest exposure, the provider tunnel, for Mullvad exits. It does not change
WireGuard. It puts a secret from a post-quantum KEM into WireGuard's
preshared-key slot, which the protocol reserves "for, say, post-quantum
resistance" ([wireguard.com/protocol](https://www.wireguard.com/protocol/)).
The tunnel is then hybrid: an attacker must break both X25519 and the KEM. It
gives confidentiality against a future quantum attacker, not post-quantum
authentication. That is enough against harvest-now-decrypt-later.

### Mullvad's protocol

These sources are from `mullvad/mullvadvpn-app` at tag
[2026.6](https://github.com/mullvad/mullvadvpn-app/tree/2026.6), released 2026-11-25.

- **The service.** One gRPC unary call, `/ephemeralpeer.EphemeralPeer/RegisterPeerV1`, to `10.64.0.1:1337`.
  - It is reachable only inside a classical tunnel to the relay.
  - It runs over plaintext HTTP/2 with prior knowledge (h2c), with no TLS: the tunnel is the transport security.
  - The messages are in [`talpid-tunnel-config-client/proto/ephemeralpeer.proto`](https://github.com/mullvad/mullvadvpn-app/blob/2026.6/talpid-tunnel-config-client/proto/ephemeralpeer.proto).
- **Request** (`EphemeralPeerRequestV1`):
  - field 1: the device's WireGuard public key (`wg_parent_pubkey`);
  - field 2: a fresh ephemeral WireGuard public key;
  - field 3: `PostQuantumRequestV1`, a list of `KemPubkeyV1 { algorithm_name, key_data }`;
  - fields 4 and 5: DAITA. Molebridge doesn't use DAITA and leaves them out.
- **Response** (`EphemeralPeerResponseV1`): one KEM ciphertext per key, in request order.
- **The PSK** is the XOR of the shared secrets. A secret that isn't 32 bytes is hashed with SHA-256 first (proto comments).
- **Accepted KEM names** are `Classic-McEliece-460896f-round3`, `Kyber1024`, `ML-KEM-1024` and `HQC-256`. The proto says they "can appear solitary or mixed", except `Kyber1024` with `ML-KEM-1024`.
- **Mullvad's app sends ML-KEM-1024 and HQC-256** ([`src/lib.rs`](https://github.com/mullvad/mullvadvpn-app/blob/2026.6/talpid-tunnel-config-client/src/lib.rs)).
  - HQC replaced Classic McEliece in 2025.7 ([CHANGELOG](https://github.com/mullvad/mullvadvpn-app/blob/2026.6/CHANGELOG.md), [PR #8036](https://github.com/mullvad/mullvadvpn-app/pull/8036)).
  - It has been on by default on desktop since 2025.2 ([blog, 2025-01-09](https://mullvad.net/en/blog/quantum-resistant-tunnels-are-now-the-default-on-desktop)), and on every platform by the end of 2025 ([review of 2025](https://mullvad.net/en/blog/mullvad-review-of-2025)).
- **Server behavior** (proto comments):
  - A device key has at most one ephemeral peer, and a new registration replaces the old one.
  - A handshake from the device key unloads the ephemeral peer.
  - The server promises no lifetime, so the client negotiates again for every new tunnel.
- **Mullvad's daemon** ([`talpid-wireguard/src/ephemeral.rs`](https://github.com/mullvad/mullvadvpn-app/blob/2026.6/talpid-wireguard/src/ephemeral.rs)):
  1. It brings the tunnel up with the device key, letting only TCP to `10.64.0.1:1337` through while it negotiates. On Android it narrows AllowedIPs to the gateway's /32 instead.
  2. It registers a new ephemeral key on every connect.
  3. It reconfigures with the ephemeral private key and the PSK.
  4. A failure or timeout closes the tunnel and retries. The timeout starts at 8 s and doubles, up to 48 s.
  5. It sets the exchange socket's TCP MSS to 496 so the keys never need fragmenting ([`src/socket.rs`](https://github.com/mullvad/mullvadvpn-app/blob/2026.6/talpid-tunnel-config-client/src/socket.rs)).
- **Third-party clients are supported.** Mullvad documents its `mullvad-upgrade-tunnel` tool for plain wg-quick ([help, updated 2026-10-13](https://mullvad.net/en/help/quantum-resistant-tunnels-with-wireguard)).
  - The tool is Go, [`mullvad/wgephemeralpeer`](https://github.com/mullvad/wgephemeralpeer) v1.0.6. Its default is `-kem cme-mlkem`, and `-kem mlkem` sends ML-KEM-1024 alone.
  - **It is GPL-3.0.** Molebridge is MIT, so Molebridge's client is written from the wire format alone, without copying that code. The spike is.

### The KEM, in Go

| KEM | Go implementation | Use |
|---|---|---|
| ML-KEM-1024 (FIPS 203) | [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem), standard library since Go 1.24 | **Yes.** No new module. |
| HQC-256 | No match. `cloudflare/circl` v1.6.5 has no HQC ([circl#539](https://github.com/cloudflare/circl/issues/539) is open). The pure-Go ports implement HQC v5.0.0 (public key 7,237 bytes, 32-byte secret), while Mullvad's client uses PQClean's 2023-04-30 round-4 code (7,245 bytes, 64-byte secret). That is almost certainly not wire-compatible. | No |
| Classic McEliece 460896f | Only Mullvad's fork of circl (`github.com/mullvad/circl`, branch `classic-mceliece-round3`). Upstream circl has none. Its public key is about 512 KB. | Only if ML-KEM alone is refused |

**The choice: offer ML-KEM-1024 alone.**
- Mullvad pairs two KEMs to hedge against one of them breaking. A WireGuard PSK tunnel already hedges: the session keys still need X25519.
- ML-KEM-1024 is NIST's highest category, in Go's standard library, and FIPS 203.
- Whether Mullvad's servers accept it alone is the one fact the spike's live test settles. Their own Go tool offers `-kem mlkem`, so it very likely does.
- If the servers refuse it, the fallback is ML-KEM-1024 plus Classic McEliece from Mullvad's circl fork. That is a new module with half-megabyte keys, and a decision for the owner then.
- Revisit HQC when Go's standard library or circl ships it in the version Mullvad uses.

### Transport

Molebridge uses the standard library where it can, and every module needs a
reason. So the client doesn't pull in `google.golang.org/grpc` and protobuf.
It is about 150 lines:
- a hand-encoded protobuf for the three messages it uses (length-delimited fields only; it skips fields it doesn't know);
- the gRPC framing (a 5-byte prefix, `grpc-status` read from the trailers);
- `golang.org/x/net/http2`'s client with `AllowHTTP`.

`golang.org/x/net` is already in the module graph, so this makes it a direct
dependency rather than adding a new author. The socket is bound to the tunnel
interface (`SO_BINDTODEVICE`), so the exchange can only leave through the
tunnel, and its MSS is set to 496 as Mullvad's own client does.

### Where it fits in the exit's lifecycle

One setting, proposed as **`MULLVAD_QUANTUM=required|preferred|off`**, for
native Mullvad tunnels: the overlay exit, the native sidecar, and a Mullvad
tunnel on a multi-provider exit. gluetun exits are gluetun's business.

The default is a decision for the owner, on #195. The proposal: `off` while
the feature is experimental, then `required` once the live drill has passed
for several candidates. Mullvad's own apps default to it.

- **Connect** (start, recovery after a tunnel loss, a tunnel replacement):
  1. The tunnel comes up with the device key as today, with one difference: the peer's AllowedIPs is only `10.64.0.1/32`. WireGuard itself then drops every other packet, so nothing forwarded leaves on the classical tunnel. This is the same fail-closed approach Mullvad's Android client uses, enforced in the kernel without a new firewall rule.
  2. The exchange runs, bound to the tunnel interface.
  3. One generic-netlink call (`internal/tunnel/wgnl`, which already writes `WGPEER_A_PRESHARED_KEY`) sets the ephemeral private key, the peer's PSK and AllowedIPs `0.0.0.0/0, ::/0`.
  4. Readiness waits for a fresh handshake after that call.
  - The exchange is one more operation of the [mutation owner](../architecture.md#the-exit-container). Only its network call runs outside the queue, like the provider HTTP calls today.
- **Server switch.** Today `DefaultApplyRelay` replaces the peer and keeps the interface key. With the setting on, a switch:
  1. puts the device key back;
  2. adds the new relay with the /32;
  3. negotiates with the new relay;
  4. switches to a new ephemeral key and PSK.

  So every switch costs one exchange (cost below). The [admission pipeline](../architecture.md#the-admission-pipeline) verifies as it does now: handshake, then the provider's egress check.
- **No rekey loop.** WireGuard rotates its session keys every two minutes on its own, and the PSK is mixed into each of those handshakes. The PSK lives as long as the tunnel. Mullvad's apps don't renegotiate either.
- **Failure.**
  - `required`: the tunnel stays on the /32 and passes nothing, and readiness is withdrawn. The exchange retries on the tunnel's existing curve (2 seconds, doubling to 60), with a 10-second deadline per attempt. The log says why, for example `molebridge-exit: quantum-resistant exchange failed (<reason>); retrying in <n> s`. That wording isn't built yet.
  - `preferred`: after a failed attempt the tunnel opens classically, the status says so, and the exchange is retried every 10 minutes.
  - `off`: today's behavior.
- **Secrets.** The ephemeral private key and the PSK exist only in memory and in the kernel. They are never written to `state/`, never logged and never put in the status record. They are regenerated for every tunnel, so nothing needs a migration.
- **The device key is shared state.** A handshake from the device key anywhere unloads the ephemeral peer. Two exits that share one Mullvad key would knock each other off the post-quantum tunnel. [Several exits](../several-exits.md) need a key each anyway, so the docs should say so where the setting is documented.
- **Status.** The status record gains one check, proposed as `quantum`, with these states:
  - `pq`, with `kem` and `at`;
  - `classical`;
  - `off`.

  With `required`, anything but `pq` fails the verdict. The panel shows it beside the server. The record's [schema 2](../architecture.md#the-status-record) takes new checks without a schema bump, but this needs confirming against the readers outside the repository.
- **Not in scope:** multihop (Molebridge doesn't use it), DAITA, and IPv6-only tunnels (the service listens on IPv4 `10.64.0.1`).

### Cost

- **Per packet: none.** A PSK adds no bytes to data packets or to WireGuard's handshake messages, so the tunnel MTU ([`EXIT_MTU`](../configuration.md)) is unchanged.
- **The exchange:**
  - ML-KEM-1024 alone sends a 1,568-byte key up and gets a 1,568-byte ciphertext back: about 1.7 KB in each direction with the WireGuard keys and framing.
  - That is TCP segmented at MSS 496, so it works under any tunnel MTU Molebridge allows, `EXIT_MTU=1160` included.
  - Mullvad's ML-KEM-1024 plus HQC-256 pair would be about 9 KB up and 16 KB down. The roughly 9 KB figure in #195 counted HQC's key but not its 14,421-byte ciphertext.
- **Time per connect or switch:**
  - a TCP handshake, the HTTP/2 preface and one request inside the tunnel: about 2 to 3 round trips to the relay;
  - one more WireGuard handshake: 1 round trip;
  - about 1 ms of CPU. One ML-KEM-1024 key generation, encapsulation and decapsulation took 0.63 ms on amd64 in a gVisor sandbox (Go 1.27.3 benchmark, 2026-12-04). arm64 is not measured.

  At a 30 ms round trip that adds roughly 100 to 150 ms. The spike's live test measures the real figure.

### Testing

- **Unit:** the spike's tests run the client against a local h2c server that encapsulates to the client's key, plus a refusal and the exact protobuf bytes.
- **Fake kernel and system rig:** the switch sequence (device key, /32, exchange, ephemeral key and PSK, AllowedIPs widened). The fail-closed checks: nothing forwarded leaves before the PSK under `required`, and `preferred`'s fallback. Run them against a fake service in a network namespace, like the existing rig drills.
- **Live:** a new acceptance drill on a real Mullvad account. The exit comes up with `required`, switches server twice and loses its tunnel once. Each time the PSK must be set and egress must be Mullvad's. Then repeat at `EXIT_MTU=1160`. CI can't run it, since it needs an account, so it joins the [acceptance policy](../releasing.md) the way the other live drills did.
- **Upstream drift:** the client is pinned to the proto at 2026.6. A field Mullvad adds is skipped, but a removed KEM name would show up as a refused exchange. Under `required` that fails closed, and the status says why.

### The spike

[`spike/mullvad-pq-psk`](https://github.com/irashack/molebridge/tree/spike/mullvad-pq-psk) contains:
- `internal/mullvadpq`, the client;
- `cmd/mullvad-pq-spike`, a tool that runs it on an existing interface in a scratch namespace;
- `SPIKE.md`, with live-test steps any Mullvad account can follow.

It is not wired into the exit and won't be merged. #195 records the result
of its first live run.

## Later: NordVPN's post-quantum NordLynx

[#196](https://github.com/irashack/molebridge/issues/196) is a spike. Its first
question is still whether NordVPN's servers run the exchange for a
third-party client.

One correction to that issue: libtelio's `telio-pq` uses **round-3 Kyber768**,
not FIPS 203 ML-KEM. Its `Cargo.toml` says "the FIPS-203 ml-kem crates are NOT
wire-compatible" ([libtelio](https://github.com/NordSecurity/libtelio/tree/main/crates/telio-pq)).
Go's `crypto/mlkem` can't speak it. `cloudflare/circl`'s `kem/kyber/kyber768`
can, which would be a new module.

It needs a rekey loop, unlike Mullvad's one-shot exchange. It would share
Mullvad's setting shape and status check.

## Watching

Each item has the trigger that would move it up. The trigger checks are
tracked on their own issues.

| Item | State on 2026-12-04 | Trigger | Then |
|---|---|---|---|
| **NetBird's ML-KEM PSK** for the device-to-exit leg | NetBird deprecated Rosenpass in [v0.82.0](https://github.com/netbirdio/netbird/releases/tag/v0.82.0). Its replacement, [PR #7098](https://github.com/netbirdio/netbird/pull/7098), derives a hybrid X25519 + ML-KEM-1024 PSK over Signal and rotates it over UDP 51833 inside the tunnel. Off by default; only a canary build, `v0.85.0-canary.pr-7098.1`. | It ships in a stable NetBird release | Check whether the exit can enable it without breaking rule 1 (no local delivery from the overlay): the rotation port is local delivery. Then bump the pin, offer it as a setting, and update the cryptography table. ([#198](https://github.com/irashack/molebridge/issues/198)) |
| **A post-quantum WireGuard handshake** (WireGuard v2) | No code. On 2026-12-02 Jason Donenfeld recommended the PSK route for now, and said he has "begun investigating updating the protocol for a WireGuard v2" ([list](https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html)). An April 2026 proposal for McEliece + ML-KEM-512 message types got no maintainer reply ([list](https://lists.zx2c4.com/pipermail/wireguard/2026-April/009560.html)). The kernel adds ML-KEM only for an in-kernel user ([list](https://lists.zx2c4.com/pipermail/wireguard/2026-April/009559.html)). | A published WireGuard v2 spec, or kernel patches | Plan the move from PSK exchanges to the native handshake: it needs providers to support it and a kernel that has it. ([#199](https://github.com/irashack/molebridge/issues/199)) |
| **PIA** | Nothing shipped, and no PQ code in pia-foss. | PIA ships a post-quantum mode, or documents one for WireGuard | Design it like Mullvad's. PIA is the native sidecar's first provider. ([#200](https://github.com/irashack/molebridge/issues/200)) |
| **Post-quantum release signing** | Sigstore lists ML-DSA as experimental and "not operational" on the public-good instance ([registry](https://github.com/sigstore/architecture-docs/blob/main/algorithm-registry.md)). cosign's ML-DSA work is at the planning stage. | cosign signs with ML-DSA against public-good Sigstore, or GitHub attestations do | Add an ML-DSA signature beside the current one. Digest pins already protect existing installs. ([#201](https://github.com/irashack/molebridge/issues/201)) |
| **HQC in Go** | Not in the standard library or circl. NIST's HQC standard is expected in 2027 ([NIST](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)). | Go or circl ships HQC in the version Mullvad uses, or Mullvad stops accepting ML-KEM-1024 alone | Offer ML-KEM-1024 + HQC-256 as Mullvad's app does. Tracked on #195. |

For context, here is what others ship. Tailscale v1.106 (2026-12-02) adds
ML-KEM-768 to its peer handshakes, in its own WireGuard fork ("Noise IKhfs").
It only works between Tailscale peers and doesn't interoperate with kernel
WireGuard ([changelog](https://tailscale.com/changelog#2026-12-02),
[kb/1460](https://tailscale.com/kb/1460/post-quantum-cryptography)).

Every consumer VPN that has shipped post-quantum WireGuard does it with a PSK
from a KEM:
- Mullvad, NordVPN, ExpressVPN, Surfshark and IVPN derive it from a KEM exchange inside the tunnel;
- Windscribe delivers it over hybrid TLS.

Proton VPN has announced only "groundwork"
([roadmap](https://protonvpn.com/blog/2026-spring-summer-roadmap)). The only
IETF draft on the topic, [draft-liu-iotops-pqc-wireguard](https://datatracker.ietf.org/doc/draft-liu-iotops-pqc-wireguard/),
is an individual draft about provisioning PSKs for IoT.

## Skip

- **Rosenpass** on the exit or the tunnel.
  - NetBird deprecated it in v0.82.0.
  - It needs its own UDP port reachable from the overlay, which is local delivery and breaks rule 1.
  - Both ends must run it, and no VPN provider does.
  - Its released protocol is still round-3 Kyber512 plus McEliece. ML-KEM is only on its development branch, which its maintainer calls unstable ([v0.2.3](https://github.com/rosenpass/rosenpass/releases/tag/v0.2.3), [list](https://lists.zx2c4.com/pipermail/wireguard/2026-December/009819.html)).
- **A static PSK set by the user.** No provider accepts one on consumer accounts, and a fixed PSK would also defeat the one-ephemeral-peer-per-tunnel model.
- **A userspace WireGuard with a hybrid handshake**, as Tailscale built. Molebridge drives kernel WireGuard and talks to providers' stock servers, so there is no peer that would speak it.
- **Pure post-quantum TLS** (ML-KEM-only groups, ML-DSA certificates). The hybrid already covers harvest-now-decrypt-later, and no public CA issues ML-DSA certificates.
- **Proton VPN and other gluetun providers.** Their tunnels are gluetun's job.
