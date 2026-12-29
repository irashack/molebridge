# Testing

This page records tests on real hosts and the gaps that remain. Unit tests
and isolated Linux namespace drills in CI do not establish that a whole
NetBird deployment works with any provider or backend.

It is a record, newest release first: each release's section says which
candidate was accepted, what its live acceptance ran on which exits, and what
was **not tested**. The procedures themselves are in
[verification](verification.md); what CI runs (the namespace drills and the
system rig, against fakes) is in [CONTRIBUTING](../CONTRIBUTING.md#checks).

To find what has run for one part, read the newest release sections first:

- **The NetBird exit node**, native (Mullvad, PIA, NordVPN) and with gluetun:
  every release's acceptance, as the upgrade, `tunnel-loss` and repair lines.
  CI's Upgrade drill job also upgrades a native Mullvad exit and its panel
  from the previous release on the system rig, and rolls them back, for
  every commit, against fake servers
  ([CONTRIBUTING](../CONTRIBUTING.md#the-system-rig)).
- **The sidecars**: the gluetun sidecar's lines in each release's acceptance
  (Kubernetes, and rootless Podman with Quadlet up to 0.14.4, policy 25);
  the native sidecar from
  [0.9.0](#090) on.
- **The proxy** (experimental): its acceptance drill is `proxy-live`, on a
  native Mullvad exit; Mullvad's relay proxies used directly were tested at
  0.9.4 ([Mullvad's SOCKS5 proxies through an exit](#mullvads-socks5-proxies-through-an-exit)).
- **The network exchange** (experimental): first live at
  [v0.10.0-rc.2](#v0100-rc2-2026-11-03-released), then as
  `network-exchange-smoke` in each acceptance.
- **Automatic failover** (experimental): no live run yet; CI's system rig
  drills it against fake servers
  ([CONTRIBUTING](../CONTRIBUTING.md#the-system-rig)).
- **The retired-server move**: live on a gluetun exit as
  `retired-server-move` in each acceptance up to policy 21; since policy 22,
  CI's system rig drills it on the native Mullvad exit and, with a fake
  gluetun, in the gluetun form, and no live run is required
  ([CONTRIBUTING](../CONTRIBUTING.md#the-system-rig)).
- **The multi-provider exit** (experimental): one live pass, on 2026-11-20,
  on a drill image ([its status](multi-provider.md#status)); since policy
  20, `multi-provider-live` in each acceptance. CI's system rig drills it
  against fake servers.

Published hashes below map to identical trees from before the metadata-only
history rewrite: `ae95c33` → `1390860`, `984a703` → `336d904`, and
`afa8594` → `4739352`; their quoted CI runs used the old hashes. The panel
switcher revisions were replaced by a rebase merge, also with identical trees:
`07c7b41` → `56ac2cc` and `0d518e4` → `40c461c`.

Sections below the 0.9.0 and 0.8.0 ones record what ran at earlier revisions, and use the
container and tool names of those releases (`wireguard`, `netbird`, `applier`,
`control-panel`, `tools/molebridge.py doctor`). They are the history of what was
tested, not instructions; the current commands are in the other pages.

## 0.14.11

Released from `v0.14.11-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 34) is the one the candidate was attested against.

### v0.14.11-rc.1, 2026-12-29: released

The candidate `ghcr.io/irashack/molebridge:v0.14.11-rc.1`, index digest `sha256:8815940698fa2c257f2c47efe1504dc57501440c149ac18abbc3a954b7d8cf4b`, and `ghcr.io/irashack/molebridge-core:v0.14.11-rc.1`, index digest `sha256:740645beb40e69bd2e1d4ff6a25b135a3d7508391d06306fcbbe4e75f044e04e` (commit `fbfbff6`). Attested by [run 52618680532](https://github.com/irashack/molebridge/actions/runs/52618680532) and promoted as `v0.14.11`.

### v0.14.11-rc.1: mb-accept on the owner's exits
Candidate commit `fbfbff6ea9760f9a8abb7c462bd5c9c8367859df`: `ghcr.io/irashack/molebridge:v0.14.11-rc.1@sha256:8815940698fa2c257f2c47efe1504dc57501440c149ac18abbc3a954b7d8cf4b`, `ghcr.io/irashack/molebridge-core:v0.14.11-rc.1@sha256:740645beb40e69bd2e1d4ff6a25b135a3d7508391d06306fcbbe4e75f044e04e`; policy 34.

- Upgrade from 0.14.10, Kubernetes: every owner exit ok on v0.14.10, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
  - nordvpn-exit+mb-exchange-trial: exchange child: no capabilities, no new privileges, Landlock ABI 11: files limited to the allowed paths, no TCP of its own, no
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 3.3 s after its deletion; after the pod's deletion, guard listed at 43.6 s, first verified record at 47.0 s
  - pia-exit: guard back in 3.7 s after its deletion; after the pod's deletion, guard listed at 43.5 s, first verified record at 44.6 s
  - nordvpn-exit: guard back in 1.3 s after its deletion; after the pod's deletion, guard listed at 46.9 s, first verified record at 47.6 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 6132 ms; mullvad → pia (panel) 7264 ms, PIA port in 69251 ms; pia → nordvpn (file) 6068 ms; nordvpn → pia (file) 6313 ms, PIA port in 68593 ms; pia → mullvad (file) 6898 ms; mullvad → nordvpn (panel) 7759 ms; loss on nordvpn: back 2482 ms, traffic 5062 ms, verified 5283 ms; nordvpn → mullvad (file) 7494 ms; loss on mullvad: back 2150 ms, traffic 4115 ms, verified 14027 ms; mullvad → pia (file) 9504 ms, PIA port in 71399 ms; loss on pia: back 2919 ms, traffic 10130 ms, verified 11760 ms; memory: current_avg_MB=46 anon_avg_MB=41 peak_MB=63
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-29 20:46 UTC on the owner's exits

## 0.14.10

Released from `v0.14.10-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 33) is the one the candidate was attested against.

### v0.14.10-rc.1, 2026-12-21: released

The candidate `ghcr.io/irashack/molebridge:v0.14.10-rc.1`, index digest `sha256:32bfab86c588f0704d1ff5c1077421119434ed8b37277ec475b602b763ab72eb`, and `ghcr.io/irashack/molebridge-core:v0.14.10-rc.1`, index digest `sha256:dfb5965ade70b6c19f9f98fdf4f6dc8a60404c9c16e6a3c6f0f11b037abae3cc` (commit `f2902de`). Attested by [run 50833682274](https://github.com/irashack/molebridge/actions/runs/50833682274) and promoted as `v0.14.10`.

### v0.14.10-rc.1: mb-accept on the owner's exits
Candidate commit `f2902de0f35b5ac3c80593d51b33e36fbe47dca8`: `ghcr.io/irashack/molebridge:v0.14.10-rc.1@sha256:32bfab86c588f0704d1ff5c1077421119434ed8b37277ec475b602b763ab72eb`, `ghcr.io/irashack/molebridge-core:v0.14.10-rc.1@sha256:dfb5965ade70b6c19f9f98fdf4f6dc8a60404c9c16e6a3c6f0f11b037abae3cc`; policy 33.

- Upgrade from 0.14.9, Kubernetes: every owner exit ok on v0.14.9, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
  - nordvpn-exit+mb-exchange-trial: exchange child: no capabilities, no new privileges, Landlock ABI 11: files limited to the allowed paths, no TCP of its own, no
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 3.7 s after its deletion; after the pod's deletion, guard listed at 42.4 s, first verified record at 44.7 s
  - pia-exit: guard back in 2.0 s after its deletion; after the pod's deletion, guard listed at 39.7 s, first verified record at 40.8 s
  - nordvpn-exit: guard back in 1.6 s after its deletion; after the pod's deletion, guard listed at 40.1 s, first verified record at 41.3 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 6859 ms; mullvad → pia (panel) 9786 ms, PIA port in 71979 ms; pia → nordvpn (file) 5745 ms; nordvpn → pia (file) 6176 ms, PIA port in 67909 ms; pia → mullvad (file) 6243 ms; mullvad → nordvpn (panel) 5700 ms; loss on nordvpn: back 1691 ms, traffic 2944 ms, verified 6836 ms; nordvpn → mullvad (file) 6772 ms; loss on mullvad: back 1993 ms, traffic 3210 ms, verified 22098 ms; mullvad → pia (file) 7360 ms, PIA port in 68649 ms; loss on pia: back 1223 ms, traffic 6366 ms, verified 6467 ms; memory: current_avg_MB=45 anon_avg_MB=40 peak_MB=81
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-21 15:01 UTC on the owner's exits

## 0.14.9

Released from `v0.14.9-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 32) is the one the candidate was attested against.

### v0.14.9-rc.1, 2026-12-19: released

The candidate `ghcr.io/irashack/molebridge:v0.14.9-rc.1`, index digest `sha256:b81293f8ddddb79d036ae2a1392c07a7624216fc2f1443ed28ce021a11fd3d96`, and `ghcr.io/irashack/molebridge-core:v0.14.9-rc.1`, index digest `sha256:7a9c525f07b7cff4bb087eb086fad3b2afa2b979a7eef378ce730543b2bc09ef` (commit `60b3d0e`). Attested by [run 50542129971](https://github.com/irashack/molebridge/actions/runs/50542129971) and promoted as `v0.14.9`.

### v0.14.9-rc.1: mb-accept on the owner's exits
Candidate commit `60b3d0e65204df95faed8d36de5d3d701f5e9d34`: `ghcr.io/irashack/molebridge:v0.14.9-rc.1@sha256:b81293f8ddddb79d036ae2a1392c07a7624216fc2f1443ed28ce021a11fd3d96`, `ghcr.io/irashack/molebridge-core:v0.14.9-rc.1@sha256:7a9c525f07b7cff4bb087eb086fad3b2afa2b979a7eef378ce730543b2bc09ef`; policy 32.

- Upgrade from 0.14.8, Kubernetes: every owner exit ok on v0.14.8, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 0.5 s after its deletion; after the pod's deletion, guard listed at 42.0 s, first verified record at 44.2 s
  - pia-exit: guard back in 0.9 s after its deletion; after the pod's deletion, guard listed at 38.5 s, first verified record at 39.2 s
  - nordvpn-exit: guard back in 2.6 s after its deletion; after the pod's deletion, guard listed at 39.6 s, first verified record at 40.5 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 7296 ms; mullvad → pia (panel) 6826 ms, PIA port in 68483 ms; pia → nordvpn (file) 6206 ms; nordvpn → pia (file) 6645 ms, PIA port in 68521 ms; pia → mullvad (file) 5196 ms; mullvad → nordvpn (panel) 6050 ms; loss on nordvpn: back 2305 ms, traffic 4122 ms, verified 5964 ms; nordvpn → mullvad (file) 6201 ms; loss on mullvad: back 1533 ms, traffic 2891 ms, verified 22025 ms; mullvad → pia (file) 6930 ms, PIA port in 68830 ms; loss on pia: back 2360 ms, traffic 7755 ms, verified 10835 ms; memory: current_avg_MB=48 anon_avg_MB=43 peak_MB=64
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-19 20:49 UTC on the owner's exits

## 0.14.8

Released from `v0.14.8-rc.2` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 31) is the one the candidate was attested against.

### v0.14.8-rc.2, 2026-12-14: released

The candidate `ghcr.io/irashack/molebridge:v0.14.8-rc.2`, index digest `sha256:744f12c8ac803a7b210d437f8dfb7607333c34a902da88ac8b2855c209d936d1`, and `ghcr.io/irashack/molebridge-core:v0.14.8-rc.2`, index digest `sha256:9e1ef85b046744b3266355d579a125e2cd6f96cec7f5323c4d59b1dac6c4487e` (commit `6a59e6c`). Attested by [run 49324981446](https://github.com/irashack/molebridge/actions/runs/49324981446) and promoted as `v0.14.8`.

### v0.14.8-rc.2: mb-accept on the owner's exits
Candidate commit `6a59e6c43d98d5413d3bf0636961afb3256a341d`: `ghcr.io/irashack/molebridge:v0.14.8-rc.2@sha256:744f12c8ac803a7b210d437f8dfb7607333c34a902da88ac8b2855c209d936d1`, `ghcr.io/irashack/molebridge-core:v0.14.8-rc.2@sha256:9e1ef85b046744b3266355d579a125e2cd6f96cec7f5323c4d59b1dac6c4487e`; policy 31.

- Upgrade from 0.14.7, Kubernetes: every owner exit ok on v0.14.7, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 4.3 s after its deletion; after the pod's deletion, guard listed at 39.6 s, first verified record at 42.0 s
  - pia-exit: guard back in 3.0 s after its deletion; after the pod's deletion, guard listed at 38.5 s, first verified record at 39.2 s
  - nordvpn-exit: guard back in 4.6 s after its deletion; after the pod's deletion, guard listed at 39.7 s, first verified record at 40.6 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 7131 ms; mullvad → pia (panel) 9188 ms, PIA port in 70818 ms; pia → nordvpn (file) 5940 ms; nordvpn → pia (file) 10067 ms, PIA port in 71686 ms; pia → mullvad (file) 8530 ms; mullvad → nordvpn (panel) 9816 ms; loss on nordvpn: back 1780 ms, traffic 3572 ms, verified 5511 ms; nordvpn → mullvad (file) 5396 ms; loss on mullvad: back 1169 ms, traffic 2746 ms, verified 20970 ms; mullvad → pia (file) 6090 ms, PIA port in 68158 ms; loss on pia: back 1322 ms, traffic 7428 ms, verified 9786 ms; memory: current_avg_MB=46 anon_avg_MB=41 peak_MB=65
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-14 15:14 UTC on the owner's exits

## 0.14.7

Released from `v0.14.7-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 30) is the one the candidate was attested against.

### v0.14.7-rc.1, 2026-12-09: released

The candidate `ghcr.io/irashack/molebridge:v0.14.7-rc.1`, index digest `sha256:90817470eb1e0157d6681454d531f7536f50091e56d483e129b9889a88b39590`, and `ghcr.io/irashack/molebridge-core:v0.14.7-rc.1`, index digest `sha256:b7d365d33936a18a8cbbefcc5ab78f39c8b14b4eca4bfb87cd1dc9da7eda4d44` (commit `29cc1cf`). Attested by [run 48221114899](https://github.com/irashack/molebridge/actions/runs/48221114899) and promoted as `v0.14.7`.

### v0.14.7-rc.1: mb-accept on the owner's exits
Candidate commit `29cc1cf61ac00a28f7b168663c2769ee4d4633fc`: `ghcr.io/irashack/molebridge:v0.14.7-rc.1@sha256:90817470eb1e0157d6681454d531f7536f50091e56d483e129b9889a88b39590`, `ghcr.io/irashack/molebridge-core:v0.14.7-rc.1@sha256:b7d365d33936a18a8cbbefcc5ab78f39c8b14b4eca4bfb87cd1dc9da7eda4d44`; policy 30.

- Upgrade from 0.14.6, Kubernetes: every owner exit ok on v0.14.6, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 0.5 s after its deletion; after the pod's deletion, guard listed at 41.3 s, first verified record at 43.4 s
  - pia-exit: guard back in 1.3 s after its deletion; after the pod's deletion, guard listed at 40.7 s, first verified record at 41.7 s
  - nordvpn-exit: guard back in 0.3 s after its deletion; after the pod's deletion, guard listed at 42.5 s, first verified record at 43.4 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 6850 ms; mullvad → pia (panel) 2493 ms, PIA port in 64550 ms; pia → nordvpn (file) 5192 ms; nordvpn → pia (file) 5831 ms, PIA port in 67830 ms; pia → mullvad (file) 5163 ms; mullvad → nordvpn (panel) 5444 ms; loss on nordvpn: back 1703 ms, traffic 3033 ms, verified 55816 ms; nordvpn → mullvad (file) 6268 ms; loss on mullvad: back 2483 ms, traffic 3774 ms, verified 56291 ms; mullvad → pia (file) 6895 ms, PIA port in 69092 ms; loss on pia: back 1767 ms, traffic 10771 ms, verified 10920 ms; memory: current_avg_MB=45 anon_avg_MB=40 peak_MB=74
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-09 03:11 UTC on the owner's exits

## 0.14.6

Released from `v0.14.6-rc.5` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 29) is the one the candidate was attested against.

### v0.14.6-rc.5, 2026-12-05: released

The candidate `ghcr.io/irashack/molebridge:v0.14.6-rc.5`, index digest `sha256:5ce11f538d9f276a164d1e0d81952856c01df1badab42f6a0aeb087952881a02`, and `ghcr.io/irashack/molebridge-core:v0.14.6-rc.5`, index digest `sha256:da8d842de3e026d763a58a5dbb5eb10ca6d41cf7000a76479027a563e89cdece` (commit `451f9f0`). Attested by [run 47459248369](https://github.com/irashack/molebridge/actions/runs/47459248369) and promoted as `v0.14.6`.

### v0.14.6-rc.5: mb-accept on the owner's exits
Candidate commit `451f9f0e4894b5f3a136255a74683bd75e3912db`: `ghcr.io/irashack/molebridge:v0.14.6-rc.5@sha256:5ce11f538d9f276a164d1e0d81952856c01df1badab42f6a0aeb087952881a02`, `ghcr.io/irashack/molebridge-core:v0.14.6-rc.5@sha256:da8d842de3e026d763a58a5dbb5eb10ca6d41cf7000a76479027a563e89cdece`; policy 29.

- Upgrade from 0.14.5, Kubernetes: every owner exit ok on v0.14.5, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- proxy-live-pia: pia-exit+proxy passed
- proxy-live-nordvpn: nordvpn-exit+proxy passed
- proxy-live-native-sidecar: vela-web+proxy passed
- ingress-guard-live: mullvad-exit passed; pia-exit passed; nordvpn-exit passed
  - mullvad-exit: guard back in 3.7 s after its deletion; after the pod's deletion, guard listed at 39.8 s, first verified record at 41.8 s
  - pia-exit: guard back in 2.4 s after its deletion; after the pod's deletion, guard listed at 39.4 s, first verified record at 40.1 s
  - nordvpn-exit: guard back in 2.8 s after its deletion; after the pod's deletion, guard listed at 39.0 s, first verified record at 40.0 s
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 7156 ms; mullvad → pia (panel) 6390 ms, PIA port in 68328 ms; pia → nordvpn (file) 5702 ms; nordvpn → pia (file) 6248 ms, PIA port in 67905 ms; pia → mullvad (file) 9945 ms; mullvad → nordvpn (panel) 10072 ms; loss on nordvpn: back 2329 ms, traffic 4105 ms, verified 55981 ms; nordvpn → mullvad (file) 5739 ms; loss on mullvad: back 1054 ms, traffic 2400 ms, verified 56102 ms; mullvad → pia (file) 7158 ms, PIA port in 69168 ms; loss on pia: back 2476 ms, traffic 7600 ms, verified 10640 ms; memory: current_avg_MB=45 anon_avg_MB=40 peak_MB=71
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-12-05 01:03 UTC on the owner's exits

## 0.14.5

Released from `v0.14.5-rc.2` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 26) is the one the candidate was attested against.

### v0.14.5-rc.2, 2026-11-25: released

The candidate `ghcr.io/irashack/molebridge:v0.14.5-rc.2`, index digest `sha256:0aa9cd4900cd4120a77b17c74b5fcb915c3cc7365760767e9067b3ac3e3a4e68`, and `ghcr.io/irashack/molebridge-core:v0.14.5-rc.2`, index digest `sha256:58a719aca05ce7c4a5c58ec9400f0307c221fc78ba110fca14b0d4cca472a3d2` (commit `dffceab`). Attested by [run 45552124785](https://github.com/irashack/molebridge/actions/runs/45552124785) and promoted as `v0.14.5`.

### v0.14.5-rc.2: mb-accept on the owner's exits
Candidate commit `dffceab8c8044eddf4464e532e6953099361d1fc`: `ghcr.io/irashack/molebridge:v0.14.5-rc.2@sha256:0aa9cd4900cd4120a77b17c74b5fcb915c3cc7365760767e9067b3ac3e3a4e68`, `ghcr.io/irashack/molebridge-core:v0.14.5-rc.2@sha256:58a719aca05ce7c4a5c58ec9400f0307c221fc78ba110fca14b0d4cca472a3d2`; policy 26.

- Upgrade from 0.14.4, Kubernetes: every owner exit ok on v0.14.4, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 6842 ms; mullvad → pia (panel) 9016 ms, PIA port in 70629 ms; pia → nordvpn (file) 8982 ms; nordvpn → pia (file) 10412 ms, PIA port in 72711 ms; pia → mullvad (file) 7790 ms; mullvad → nordvpn (panel) 6219 ms; loss on nordvpn: back 2800 ms, traffic 6435 ms, verified 51608 ms; nordvpn → mullvad (file) 8203 ms; loss on mullvad: back 4496 ms, traffic 7827 ms, verified 51424 ms; mullvad → pia (file) 8528 ms, PIA port in 70778 ms; loss on pia: back 2239 ms, traffic 9099 ms, verified 9453 ms; memory: current_avg_MB=45 anon_avg_MB=41 peak_MB=63
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-25 04:41 UTC on the owner's exits

## 0.14.4

Released from `v0.14.4-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 24) is the one the candidate was attested against.

### v0.14.4-rc.1, 2026-11-21: released

The candidate `ghcr.io/irashack/molebridge:v0.14.4-rc.1`, index digest `sha256:08724000bdfc0533b551b4dcfa4a9f3099ce0b9adede31e1d34a0969f20722b6`, and `ghcr.io/irashack/molebridge-core:v0.14.4-rc.1`, index digest `sha256:07a655aa96b7feb3048281a16a2d77ef3806fd493e1acd3f76a84395127c1165` (commit `f1d3090`). Attested by [run 44857593875](https://github.com/irashack/molebridge/actions/runs/44857593875) and promoted as `v0.14.4`.

### v0.14.4-rc.1: mb-accept on the owner's exits
Candidate commit `f1d30905b8fd4bf8b56581c18f7a3b82679a3579`: `ghcr.io/irashack/molebridge:v0.14.4-rc.1@sha256:08724000bdfc0533b551b4dcfa4a9f3099ce0b9adede31e1d34a0969f20722b6`, `ghcr.io/irashack/molebridge-core:v0.14.4-rc.1@sha256:07a655aa96b7feb3048281a16a2d77ef3806fd493e1acd3f76a84395127c1165`; policy 24.

- Upgrade from 0.14.3, Kubernetes: every owner exit ok on v0.14.3, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- Upgrade from 0.14.3, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.14.3, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 8143 ms; mullvad → pia (panel) 7064 ms, PIA port in 69326 ms; pia → nordvpn (file) 5918 ms; nordvpn → pia (file) 7037 ms, PIA port in 69049 ms; pia → mullvad (file) 6461 ms; mullvad → nordvpn (panel) 6678 ms; loss on nordvpn: back 1055 ms, traffic 2682 ms, verified 56698 ms; nordvpn → mullvad (file) 7599 ms; loss on mullvad: back 1064 ms, traffic 2224 ms, verified 57708 ms; mullvad → pia (file) 7641 ms, PIA port in 69730 ms; loss on pia: back 1750 ms, traffic 10746 ms, verified 11985 ms; memory: current_avg_MB=43 anon_avg_MB=39 peak_MB=62
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-21 02:20 UTC on the owner's exits

## 0.14.3

Released from `v0.14.3-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 23) is the one the candidate was attested against.

### v0.14.3-rc.1, 2026-11-20: released

The candidate `ghcr.io/irashack/molebridge:v0.14.3-rc.1`, index digest `sha256:22b75f671d3de076b22ef85c652941d88deb08bd09461f3a4cf43cab4bbf8e60`, and `ghcr.io/irashack/molebridge-core:v0.14.3-rc.1`, index digest `sha256:ba76ec5974d897d20d80e9ef5471003ef945d64884517b17fad82447e584fc1f` (commit `8543927`). Attested by [run 44838388434](https://github.com/irashack/molebridge/actions/runs/44838388434) and promoted as `v0.14.3`.

### v0.14.3-rc.1: mb-accept on the owner's exits
Candidate commit `854392758a2c3288fd1e69d6f35f847fae80192f`: `ghcr.io/irashack/molebridge:v0.14.3-rc.1@sha256:22b75f671d3de076b22ef85c652941d88deb08bd09461f3a4cf43cab4bbf8e60`, `ghcr.io/irashack/molebridge-core:v0.14.3-rc.1@sha256:ba76ec5974d897d20d80e9ef5471003ef945d64884517b17fad82447e584fc1f`; policy 23.

- Upgrade from 0.14.2, Kubernetes: every owner exit ok on v0.14.2, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- Upgrade from 0.14.2, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.14.2, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 8192 ms; mullvad → pia (panel) 7065 ms, PIA port in 69215 ms; pia → nordvpn (file) 5900 ms; nordvpn → pia (file) 7046 ms, PIA port in 69062 ms; pia → mullvad (file) 6437 ms; mullvad → nordvpn (panel) 6074 ms; loss on nordvpn: back 1801 ms, traffic 3354 ms, verified 57341 ms; nordvpn → mullvad (file) 7585 ms; loss on mullvad: back 1260 ms, traffic 2434 ms, verified 57682 ms; mullvad → pia (file) 7626 ms, PIA port in 69633 ms; loss on pia: back 2197 ms, traffic 11142 ms, verified 11813 ms; memory: current_avg_MB=44 anon_avg_MB=39 peak_MB=59
- CI on the tag's commit: ci-namespace-drills, ci-system-rig, ci-upgrade-drill (CI passed, with System rig, Upgrade drill).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-20 23:15 UTC on the owner's exits

## 0.14.2

Released from `v0.14.2-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 22) is the one the candidate was attested against.

### v0.14.2-rc.1, 2026-11-20: released

The candidate `ghcr.io/irashack/molebridge:v0.14.2-rc.1`, index digest `sha256:a324761429033dc3892bf2d664ec70c67642290fa491ca1a9fbe184657e32e6b`, and `ghcr.io/irashack/molebridge-core:v0.14.2-rc.1`, index digest `sha256:a5f636caaac9fe77fab2e9bd4061136e1e6bc5f24aeb81b7c80e1fc0755f6623` (commit `68a9ad6`). Attested by [run 44821837098](https://github.com/irashack/molebridge/actions/runs/44821837098) and promoted as `v0.14.2`.

### v0.14.2-rc.1: mb-accept on the owner's exits
Candidate commit `68a9ad6af200d9bc99f3b78bf89779084d8e920d`: `ghcr.io/irashack/molebridge:v0.14.2-rc.1@sha256:a324761429033dc3892bf2d664ec70c67642290fa491ca1a9fbe184657e32e6b`, `ghcr.io/irashack/molebridge-core:v0.14.2-rc.1@sha256:a5f636caaac9fe77fab2e9bd4061136e1e6bc5f24aeb81b7c80e1fc0755f6623`; policy 21.

- Upgrade from 0.14.1, Kubernetes: every owner exit ok on v0.14.1, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- retired-server-move: gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- Upgrade from 0.14.1, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.14.1, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- multi-provider-live (testbed guest, one exit with Mullvad, PIA and NordVPN): every direction verified at the provider tier (two through the panel's provider tab), a tunnel loss on each provider, 0 unsafe routing samples: nordvpn → mullvad (file) 8208 ms; mullvad → pia (panel) 7069 ms, PIA port in 69241 ms; pia → nordvpn (file) 5341 ms; nordvpn → pia (file) 6962 ms, PIA port in 69300 ms; pia → mullvad (file) 6391 ms; mullvad → nordvpn (panel) 6039 ms; loss on nordvpn: back 2013 ms, traffic 3286 ms, verified 57224 ms; nordvpn → mullvad (file) 7568 ms; loss on mullvad: back 1607 ms, traffic 2756 ms, verified 57622 ms; mullvad → pia (file) 7652 ms, PIA port in 70079 ms; loss on pia: back 1963 ms, traffic 10922 ms, verified 11567 ms; memory: current_avg_MB=43 anon_avg_MB=39 peak_MB=59
- CI on the tag's commit: ci-namespace-drills, ci-system-rig (CI and System rig passed).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-20 21:07 UTC on the owner's exits

## 0.14.1

Released from `v0.14.1-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 20) is the one the candidate was attested against.

### v0.14.1-rc.1, 2026-11-20: released

The candidate `ghcr.io/irashack/molebridge:v0.14.1-rc.1`, index digest `sha256:ef8322f5f3356975b039636219c475cb72ea5de2810cf44a244c669ab0e5ce75`, and `ghcr.io/irashack/molebridge-core:v0.14.1-rc.1`, index digest `sha256:cb5c64aad329af1020eb5bca6c8fbede7e645475c79d0605008871a2a4ccafa6` (commit `5324f44`). Attested by [run 44803227203](https://github.com/irashack/molebridge/actions/runs/44803227203) and promoted as `v0.14.1`.

### v0.14.1-rc.1: mb-accept on the owner's exits
Candidate commit `5324f44ee5fa6a9c37d27745ea8e26b133600890`: `ghcr.io/irashack/molebridge:v0.14.1-rc.1@sha256:ef8322f5f3356975b039636219c475cb72ea5de2810cf44a244c669ab0e5ce75`, `ghcr.io/irashack/molebridge-core:v0.14.1-rc.1@sha256:cb5c64aad329af1020eb5bca6c8fbede7e645475c79d0605008871a2a4ccafa6`; policy 19.

- Upgrade from 0.14.0, Kubernetes: every owner exit ok on v0.14.0, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- retired-server-move: gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- proxy-live: mullvad-exit+proxy passed
- Upgrade from 0.14.0, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.14.0, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- CI on the tag's commit: ci-namespace-drills, ci-system-rig (CI and System rig passed).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-20 19:17 UTC on the owner's exits

## 0.14.0

Released from `v0.14.0-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 18) is the one the candidate was attested against.

### v0.14.0-rc.1, 2026-11-20: released

The candidate `ghcr.io/irashack/molebridge:v0.14.0-rc.1`, index digest `sha256:8155d1eea91fa6809c9db1637aa8ad27edc71a7f7a045feb9ca9ab4549b1616a`, and `ghcr.io/irashack/molebridge-core:v0.14.0-rc.1`, index digest `sha256:6e950b62cc2ff48729cf5f457387c8e8e45f2f126e14529b528201259c663090` (commit `677c6de`). Attested by [run 44658520236](https://github.com/irashack/molebridge/actions/runs/44658520236) and promoted as `v0.14.0`.

### v0.14.0-rc.1: mb-accept on the owner's exits
Candidate commit `677c6dec0a1b2bee326a2d96072c446faabd17f9`: `ghcr.io/irashack/molebridge:v0.14.0-rc.1@sha256:8155d1eea91fa6809c9db1637aa8ad27edc71a7f7a045feb9ca9ab4549b1616a`, `ghcr.io/irashack/molebridge-core:v0.14.0-rc.1@sha256:6e950b62cc2ff48729cf5f457387c8e8e45f2f126e14529b528201259c663090`; policy 17.

- Upgrade from 0.13.0, Kubernetes: every owner exit ok on v0.13.0, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- retired-server-move: gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- Upgrade from 0.13.0, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.13.0, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- CI on the tag's commit: ci-namespace-drills, ci-system-rig (CI and System rig passed).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-20 01:56 UTC on the owner's exits

## 0.13.0

Released from `v0.13.0-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 16) is the one the candidate was attested against.

### v0.13.0-rc.1, 2026-11-19: released

The candidate `ghcr.io/irashack/molebridge:v0.13.0-rc.1`, index digest `sha256:834532a035c2b9a5e2c25ee3dcacfc52b58e1d865e3630d5fbe2fa5ea501edf1`, and `ghcr.io/irashack/molebridge-core:v0.13.0-rc.1`, index digest `sha256:41d55cc1c33973c787c0183d7971a8479a4455d3d18b0ab6f501030f6caaabe2` (commit `ce1c35a`). Attested by [run 44634189444](https://github.com/irashack/molebridge/actions/runs/44634189444) and promoted as `v0.13.0`.

### v0.13.0-rc.1: mb-accept on the owner's exits
Candidate commit `ce1c35ad30bac900810fb4544d195080458c6f1e`: `ghcr.io/irashack/molebridge:v0.13.0-rc.1@sha256:834532a035c2b9a5e2c25ee3dcacfc52b58e1d865e3630d5fbe2fa5ea501edf1`, `ghcr.io/irashack/molebridge-core:v0.13.0-rc.1@sha256:41d55cc1c33973c787c0183d7971a8479a4455d3d18b0ab6f501030f6caaabe2`; policy 16.

- Upgrade from 0.12.0, Kubernetes: every owner exit ok on v0.12.0, moved by the canary keys alone, ok on the candidate with 0 restarts: mullvad-exit (mullvad, native, verified), pia-exit (pia, native, verified), nordvpn-exit (nordvpn, native, verified), gluetun-exit (nordvpn, gluetun, verified), molebridge-sidecar (nordvpn, sidecar, verified), vela-web (pia, native-sidecar, verified)
- tunnel-loss: mullvad-exit passed; pia-exit passed; nordvpn-exit passed; gluetun-exit passed
- retired-server-move: gluetun-exit passed
- network-exchange-smoke: nordvpn-exit+mb-exchange-trial passed
- Upgrade from 0.12.0, Podman rootless Quadlet (testbed guest): the sidecar ok on v0.12.0, only the exit moved to the candidate, ok and verified, the app's egress through the tunnel, gluetun and the app not restarted.
- CI on the tag's commit: ci-namespace-drills, ci-system-rig (CI and System rig passed).

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance (mb-accept), run 2026-11-19 22:02 UTC on the owner's exits

## 0.12.0

Released from `v0.12.0-rc.1` by the release automation. The acceptance policy (`tools/acceptance-policy.json`, version 15) is the one the candidate was attested against.

### v0.12.0-rc.1, 2026-11-19: released

The candidate `ghcr.io/irashack/molebridge:v0.12.0-rc.1`, index digest `sha256:49e1d87711e876ceead0525347667ede7a17fa2ed190df11edbfd1a6857f563e`, and `ghcr.io/irashack/molebridge-core:v0.12.0-rc.1`, index digest `sha256:395bca0432e5b956bc8f5363a589d967c3b4276a6d308e79325234160a45b0b0` (commit `f9fcde7`). Attested by [run 44548134254](https://github.com/irashack/molebridge/actions/runs/44548134254) and promoted as `v0.12.0`.

### v0.12.0-rc.1, 2026-11-19

The candidate's two images from commit `f9fcde7`:
`ghcr.io/irashack/molebridge:v0.12.0-rc.1`, index digest
`sha256:49e1d87711e876ceead0525347667ede7a17fa2ed190df11edbfd1a6857f563e`, and
`ghcr.io/irashack/molebridge-core:v0.12.0-rc.1`, index digest
`sha256:395bca0432e5b956bc8f5363a589d967c3b4276a6d308e79325234160a45b0b0`.
Before anything changed, both images' signatures (the release workflow at the
tag, workflow commit `f9fcde7`), their build provenance naming `f9fcde7`, and
the tag digests on ghcr were verified. CI and Release passed on the tag, the
namespace drills included. Policy version 15. Run 2026-11-19 13:03–13:52 UTC
on the same Kubernetes cluster and rootless Podman Quadlet unit (Podman 5.8.9)
as for 0.11.1, with a throwaway NetBird peer as the client.

**Images by kind:** the native exits (Mullvad, PIA, NordVPN) and the gluetun
overlay exit ran `molebridge`. The gluetun sidecar (on Kubernetes and as the
Podman Quadlet copy) and the native PIA sidecar ran `molebridge-core`.

- **Upgrade from 0.11.1, Kubernetes:** every counted workload was `ok` and
  verified on `v0.11.1` with no restart: the native Mullvad, PIA and NordVPN
  exits, the gluetun overlay exit, the gluetun sidecar, the native PIA
  sidecar, and the network exchange's panel and exchange. Each then moved to
  the candidate by its image alone (the sidecars to `molebridge-core`): all
  `ok`, verified, no restart, each on the server it started on.
- **Upgrade from 0.11.1, Podman:** `ok` on `v0.11.1`, then the exit unit's
  `Image=` changed to `molebridge-core` and the exit alone restarted. It was
  healthy 7 s later and `ok` on the same server. gluetun and the application
  did not restart, and the application's egress stayed on the VPN's address.
- **Client egress** through every exit: Mullvad IPv4 and IPv6, PIA, NordVPN
  and gluetun IPv4 from the VPN's address (IPv6 blocked where the provider has
  none), never the host's.
- **Tunnel loss**, the interface deleted in the exit, with the client probing:
  traffic was back after 1.53 s / 6.60 s / 2.30 s (Mullvad / PIA / NordVPN).
  The gluetun overlay exit recovered through gluetun's healthcheck in 36.5 s,
  traffic at 36.9 s, with no restart. No probe left from the host's address.
- **Client switch** on the native Mullvad exit, IPv4 and IPv6: to the next
  server in 9.5 s and back in 8.5 s, both families on the new server each
  time; 1 of 14 probes failed, none from the host's address.
- **Status drills:**
  - The egress-check failure on Mullvad and PIA: failed,
    `applied-unverified`, recheck, after 73 s / 36 s; `ok` again 33 s / 28 s
    after the drop was lifted.
  - The 409 for a second switch, both ways.
  - A failed switch on NordVPN through the exchange's panel: failed,
    `applied-unverified`, Retry offered; verified 8 s after Retry with source
    `operator-retry`.
  - A stopped exit (the Podman copy, on `molebridge-core`): stale with
    `/readyz` 503 and `/healthz` 200 after 100 s, and `/readyz` 200 6 s after
    it started again.
- **Network exchange:** the panel and exchange (on the candidate) on one node,
  the NordVPN exit on another: `last_contact_at` 1 s before the read, clock
  offset 0.0 s, `/api/exits` `ok`. The 409 and failed-switch drills ran
  through it.
- **A retired server**, on the gluetun overlay exit on Kubernetes (NordVPN,
  IPv4) with a client probing: `ok` and verified on the next server of the
  city 23 s after the removal, `moved` with `left-catalogue`. Back on the
  selected server 64 s after the file returned, with no `moved`. One failed
  probe per switch, never from the host's address; no restart. On the Podman
  copy (`molebridge-core`): moved in 54 s, the panel `ok` with
  `server-moved` and the note naming both servers; back 60 s after the file
  returned, with no reason or note.

**Not tested live:** `tunnel-silent` and the optional status checks, and the
retired-server move on the native providers (no live procedure). Rule drift
and the lease lapse count through `ci-namespace-drills`.

At the end every exit was `ok` and verified on the candidate, each on the
server it started on.

Evidence:

- homelab-ops services/molebridge-sidecar/acceptance/notes-0.12.0-rc.1/evidence.txt (the run's notes, 2026-11-19 13:03-13:52 UTC)

## 0.11.1

Released from `v0.11.1-rc.1`. A security rebuild: the image runs `apk upgrade`
when it is built, which brings zlib 1.4-r0 (CVE-2026-4738); Molebridge's code
is 0.11.0's. The acceptance policy (`tools/acceptance-policy.json`, version 14)
is 0.11.0's with the upgrade drilled from the release before it,
`upgrade-from-0.11.0`. **Not tested live:** `tunnel-silent` and the optional
status checks, and the retired-server move on the native providers (no live
procedure, as for 0.11.0).

### v0.11.1-rc.1, 2026-11-19: released

The candidate `ghcr.io/irashack/molebridge:v0.11.1-rc.1`, index digest
`sha256:52f9734bf2d5c85be1aab644ff37eeabe137e184f1d88368f987f5c285b9631d`
(commit `547cbb6`; the bundle's signature and attestation, the image
signature, its build provenance and both SBOM attestations verified against
the release workflow at the tag before anything changed; both SBOMs list
zlib 1.4-r0), CI's five jobs passing on the tag, namespace drills included
([run 44433526753](https://github.com/irashack/molebridge/actions/runs/44433526753)).
Policy version 14; attested by [run
44440452578](https://github.com/irashack/molebridge/actions/runs/44440452578)
and promoted as `v0.11.1`. Run 2026-11-19 01:07–01:54 UTC on the same
Kubernetes cluster and rootless Podman Quadlet unit (Podman 5.8.9) as for
0.11.0, with a throwaway NetBird peer as the client.

- **Upgrade from 0.11.0, Kubernetes:** every counted workload (the native
  Mullvad, PIA and NordVPN exits, three more native Mullvad exits, the
  gluetun overlay exit, the gluetun sidecar, two native PIA sidecars,
  Switchyard, and the network exchange's trial panel and exchange) was ready
  on `v0.11.0`, `ok` and verified with no restart, then moved to the
  candidate by its image alone: all `ok`, verified, no restart.
- **Upgrade from 0.11.0, Podman:** the unit's `Image=` changed and the exit
  unit alone restarted; `ok` at the next record, gluetun and the application
  not restarted, the application's egress on the VPN address throughout. A
  first attempt came back failed with an unidentified peer; `v0.11.0` on the
  same state failed the same way. gluetun had started on its built-in server
  list, which carried a stale WireGuard key for the selected server, so the
  failure was the test host's. After a gluetun restart on `v0.11.0` (`ok`)
  the upgrade was repeated and passed.
- **Client egress** before and after the upgrade, unchanged: Mullvad IPv4 and
  IPv6, PIA, NordVPN and gluetun IPv4 from the VPN's address (IPv6 blocked
  where the provider has none), never the host's.
- **Rule drift**, frozen and unfrozen: repaired in 6–25 ms (Mullvad, IPv4 and
  IPv6), 6–23 ms (PIA), 5–17 ms (NordVPN). The only leak was the known one
  during the frozen lookup of `main` at priority 50 (40–76 packets, about
  4–5 s), as for 0.11.0; none over IPv6.
- **Tunnel loss**, the interface deleted in the exit: back in 708 ms /
  793 ms / 1.84 s (Mullvad / PIA / NordVPN), traffic after 1.17 s / 5.25 s /
  2.45 s; the gluetun overlay exit recovered through gluetun's healthcheck in
  41.2 s, traffic at 41.8 s, with no restart.
- **Lease lapse** on the native Mullvad and PIA exits: "stopped (lease
  lapsed, exit 1); the routing guards stay in place", restarted after
  37 s / 38 s, `ok` again 44 s / 46 s after the freeze; the client never left
  from the host's address.
- **Client switch** on the native Mullvad exit, IPv4 and IPv6: to the next
  server in 9.2 s and back in 8.6 s, both families on the new server each
  time; 1 of 18 probes failed, none from the host's address.
- **Status drills:** the egress-check failure on Mullvad and PIA (failed,
  `applied-unverified`, recheck after 60 s / 71 s; `ok` about 60 s after the
  drop was lifted); the 409 for a second switch, both ways; a failed switch
  on NordVPN (reasons `handshake-failed` and `egress-failed`, Retry offered,
  then verified 7.6 s after Retry with source `operator-retry`); a stopped
  exit showing stale with `/readyz` 503 and `/healthz` 200, and `/readyz` 200
  5 s after it started again.
- **Network exchange:** trial panel and exchange (on the candidate) on one
  node, the NordVPN exit on another: `last_contact_at` 2 s before the read,
  clock offset 0.0 s, `/api/exits` `ok`; the 409 and failed-switch drills ran
  through it. After the release, the same images (the candidate's digest) ran
  the exchange on the deployment's permanent panel rather than the trial one,
  2026-11-19 04:27–04:29 UTC: `last_contact_at` 5 s old, clock offset 0 s;
  a switch to another NordVPN server through the panel verified 7 s after the
  request and the switch back 8 s after it, each `result.json` back on the
  panel's side with `selection.outcome` `verified`; `/api/status` `ok` before
  and after.
- **A retired server**, on the gluetun overlay exit on Kubernetes (NordVPN,
  IPv4) with a client probing: `ok` and verified on the next server of the
  city 19 s after the removal, `moved` with `left-catalogue`; back on the
  selected server 64 s after the file returned, with no `moved`. One failed
  probe per switch, never from the host's address; no restart. On the Podman
  copy: moved in 10 s, the panel `ok` with `server-moved` and the note naming
  both servers; back in 58 s with no reason or note.

At the end every exit was `ok` and verified on the candidate, each on the
server it started on.

## 0.11.0

Released from `v0.11.0-rc.1`. The acceptance policy for 0.11.0
(`tools/acceptance-policy.json`, version 13) is 0.10.3's with the upgrade
drilled from the release before it, `upgrade-from-0.10.3`, and one new drill,
`retired-server-move` ([a retired server](verification.md#a-retired-server)).

0.11.0 moves an exit whose server left the provider's list to another server
in the same city (see the [changelog](../CHANGELOG.md)). The live drill runs
on the gluetun backend, where the server list is a file. **Not tested live:**
the move on Mullvad's, PIA's and NordVPN's own tunnels, which has no live
procedure (the list comes from the provider) and is covered by `go test`
against the fake kernel only: a panel request, `SERVER`, a restart, the
return, a never-verified name, a city with no other server and the
port-forwarding filter.

### v0.11.0-rc.1, 2026-11-14: released

The candidate `ghcr.io/irashack/molebridge:v0.11.0-rc.1`, index digest
`sha256:21bdb633f0d9d2c8d4491da29f3567e1194eed2364641dfb0cdf7055481aca43`
(commit `8777d36`; the bundle's signature and attestation, the image
signature, its build provenance and both SBOM attestations verified against
the release workflow at the tag), CI's five jobs passing on the tag,
namespace drills included
([run 43534398641](https://github.com/irashack/molebridge/actions/runs/43534398641)).
Policy version 13; attested by [run
43540340940](https://github.com/irashack/molebridge/actions/runs/43540340940)
and promoted as `v0.11.0`. The same Kubernetes cluster and rootless Podman
Quadlet unit (Podman 5.8.9) as for 0.10.3, with a throwaway NetBird peer on
each exit under test.

- **A retired server**, on the gluetun overlay exit on Kubernetes (NordVPN,
  IPv4) with a client probing through it: the selected server, verified on
  the candidate, was removed from gluetun's `servers.json` without restarting
  gluetun. 24 s later the log had
  `applier: the requested server left the catalogue; moving to another server in the same city`,
  and the exit was `ok` and verified on the next server of that city 28 s
  after the removal, with `requested_server` unchanged and `moved` naming
  both; `location.json` held the server and its replacement. With the
  original file back, the log had
  `applier: the requested server is in the catalogue again; returning to it`
  60 s later and the exit was `ok` on the selected server, with no `moved`,
  64 s after the file returned. The client failed one probe at each switch
  and otherwise left from the VPN's address in that city, not once from the
  host's. No container restarted. The panel's reason code and note were not
  read on this exit.
- **A retired server**, on the gluetun sidecar (NordVPN) as a rootless Podman
  Quadlet unit with a panel over its state: `ok` on the next server of the
  city 34 s after the removal; `/api/status` gave `ok`, "connected" with the
  reason `server-moved`, and the page showed "<server> is no longer in the
  provider's server list. Connected through <server>, in the same city,
  instead." with the two hostnames. `ok` on the selected server 60 s after
  the file returned, with no `moved`, no reason and no note. The
  application's traffic left through the VPN throughout.
- **Upgrade from 0.10.3:** every counted workload on Kubernetes (the native
  Mullvad, PIA and NordVPN exits, two more native Mullvad exits, the gluetun
  overlay exit, the gluetun sidecar, two native sidecars, Switchyard, and the
  network exchange's trial panel and exchange) was ready on `v0.10.3`, `ok`
  and verified with no restart, then moved to the candidate by its image
  alone: all `ok`, verified, with no restart. The gluetun sidecar (NordVPN)
  as a rootless Podman Quadlet unit, `ok` on `v0.10.3` with its application's
  traffic leaving through the VPN: the `Image=` changed and the exit's unit
  restarted, back `ok` in 4 s, the application and gluetun not restarted and
  still leaving through the VPN.
- **Client egress** through each exit on the candidate: Mullvad over IPv4 and
  IPv6, PIA, NordVPN and gluetun over IPv4 with IPv6 blocked, each from the
  provider's address, as on `v0.10.3` before the upgrade.
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4), frozen:
  repaired in 5 to 20 ms. During the frozen hold of a `lookup main` at 50,
  the client left from the host's address for 4 to 5 seconds (85, 108 and
  100 packets counted), as with 0.10.3; no IPv6 leak.
- **Tunnel loss** (the interface deleted in the exit), native: Mullvad's
  interface back after 621 ms and traffic after 1.1 s; PIA's interface back
  after 1.39 s and traffic after 5.8 s; NordVPN's interface back after
  327 ms, traffic after 935 ms and a fresh verified record after 59.9 s. The
  client only failed, and was on the same server afterwards. On the gluetun
  overlay exit, gluetun's own health check restarted its VPN: interface back
  after 52.5 s, traffic after 52.9 s, a fresh `ok` record 58 s after the
  deletion, no container restarted.
- **Lease lapse** on the Mullvad and PIA exits (the worker frozen): the exit
  stopped itself with "stopped (lease lapsed, exit 1); the routing guards
  stay in place", restarted after 38 s and 36 s, and was `ok` again 46 s and
  42 s after the freeze. The client never left from the host's address.
- **Client switch** on the Mullvad exit, IPv4 and IPv6: to another server in
  6.4 s and back in 8.5 s, the client's two families on the new server each
  time; 1 of 11 probes failed, at a switch, none from the host's address.
- **Status drills:** a stopped exit (the Podman copy) shown "status stale"
  with `/readyz` 503 and `/healthz` 200 at 132 s, connected 5 s after it
  started; the egress-check failure on the Mullvad and PIA exits, failed and
  `applied-unverified` with a recheck after 71 s and 70 s, `ok` again 60 s
  and 61 s after the drop was removed; the 409 "A switch is in progress; wait
  for it to finish." for a second switch, both ways, the first switch
  completing; a failed switch on the NordVPN exit, then **Retry**: applying
  after 3.6 s and verified after 7.7 s, before the exit's own retry.
- **The network exchange** between a panel and exchange on one cluster and
  the NordVPN exit on another: contact within the second, clock offset 0.0 s,
  the exit `ok`; the 409 and the failed-switch drills ran through it.

**Not tested** on this candidate: the native providers' move, as above; one
native Mullvad exit that was already refused before the candidate, because
its server left the provider's list before 0.11.0 could record its city, and
was not counted; tunnel-silent and the optional status checks.

## 0.10.3

Released from `v0.10.3-rc.1`. The acceptance policy for 0.10.3
(`tools/acceptance-policy.json`, version 12) is 0.10.2's with the upgrade
drilled from the release before it, `upgrade-from-0.10.2`; the platforms,
providers, kinds and other drills are unchanged.

0.10.3 changes what the image is built from, not Molebridge: Go 1.27.4
instead of 1.27.3, whose net/http govulncheck reports for GO-2026-6859, and
Alpine 3.24.4 (see the [changelog](../CHANGELOG.md)). CI's checks, tests and
namespace drills passed with the new toolchain before the candidate.

### v0.10.3-rc.1, 2026-11-13: released

The candidate `ghcr.io/irashack/molebridge:v0.10.3-rc.1`, index digest
`sha256:777e974e4f320dfdf5590d200dc6972aee6e16d6a08f62638b86f8bcbd89b687`
(commit `cb1352a`; the bundle's signature and attestation, the image
signature, its build provenance and both SBOM attestations verified against
the release workflow at the tag), CI's five jobs passing on the tag,
namespace drills included
([run 43375954907](https://github.com/irashack/molebridge/actions/runs/43375954907)).
Policy version 12; attested by [run
43406458739](https://github.com/irashack/molebridge/actions/runs/43406458739)
and promoted as `v0.10.3`. The same Kubernetes cluster and rootless Podman
Quadlet unit (Podman 5.8.9) as for 0.10.2, with a throwaway NetBird peer on
each exit under test.

- **Upgrade from 0.10.2:** every counted workload on Kubernetes (the native
  Mullvad, PIA and NordVPN exits, two more native Mullvad exits, the gluetun
  overlay exit, the gluetun sidecar, two native sidecars, Switchyard, and the
  network exchange's trial panel and exchange) was ready on `v0.10.2`, `ok`
  and verified with no restart, then moved to the candidate by its image
  alone: all `ok`, verified, with no restart. The gluetun sidecar (NordVPN)
  as a rootless Podman Quadlet unit, `ok` on `v0.10.2` with its application's
  traffic leaving through the VPN: the `Image=` changed and the exit's unit
  restarted, back `ok` in 5 s, the application and gluetun not restarted and
  still leaving through the VPN.
- **Client egress** through each exit on the candidate: Mullvad over IPv4 and
  IPv6, PIA, NordVPN and gluetun over IPv4 with IPv6 blocked, each from the
  provider's address, as on `v0.10.2` before the upgrade.
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4), frozen and
  unfrozen as with 0.10.2: frozen drifts repaired in 6 to 21 ms, unfrozen in
  5 to 17 ms. During the frozen hold of a `lookup main` at 50, the client
  left from the host's address for 4 to 5 seconds (74, 120 and 102 packets
  counted), as with 0.10.2; no IPv6 leak.
- **Tunnel loss** (the interface deleted in the exit), native: Mullvad's
  interface back after 1.96 s and traffic after 2.43 s; PIA's interface back
  after 868 ms, a reconverge, and traffic after 5.3 s; NordVPN's interface
  back after 1.56 s, traffic after 2.65 s and a fresh verified record after
  59.7 s. The client only failed, and was on the same server afterwards. The
  interface returned later than in 0.10.2's three samples (126 to 583 ms), so
  the deletion was repeated five times on the Mullvad exit: back after 147,
  691, 688, 718 and 688 ms, each bring-up falling on the supervisor's
  two-second cycle. The return time is where the deletion lands in that
  cycle, 0 to 2 s, as in 0.10.1's samples (359 ms to 1.25 s). On the gluetun
  overlay exit, gluetun's own health check restarted its VPN: interface back
  after 41.6 s, traffic after 42.1 s, a fresh `ok` record 57 s after the
  deletion, no container restarted.
- **Lease lapse** on the native Mullvad and PIA exits: the worker frozen, the
  exit stopped with the routing guards in place and restarted after 37 s on
  both, `ok` again 45 s and 43 s after the freeze. The client failed closed
  while it restarted, never on the host's address.
- **Client switch** on the Mullvad exit, IPv4 and IPv6: one server to
  another in 9.7 s and back in 8.5 s, the client reporting the new server on
  both families each time, 0 of 14 probes failed.
- **Status drills:** the exit's own egress check dropped on the Mullvad and
  PIA exits (asked once more, then failed and `applied-unverified` with a
  recheck time after 71 s and 70 s, the live server unchanged and the client
  unaffected; `ok` 60 s and 61 s after the drop was removed); a stopped exit
  on Podman shown stale with `/readyz` 503 when read at 144 s and connected
  5 s after its start; a second switch refused with 409 while the first
  completed, in both orders; a switch that failed (handshake and egress)
  offered Retry, and the retry verified in 7.7 s, before the exit's own
  recheck.
- **Network exchange:** the panel and exchange on one cluster and the NordVPN
  exit on another, contact one second old with a clock offset of 0.0 s; the
  409 and failed-switch drills ran through it. One round failed while the
  exit restarted for the upgrade and worked again 4 s later.

Not run for this release: one further native Mullvad exit, which was already
failed on `v0.10.2` before the candidate because its selected server had left
Mullvad's catalog, and was not counted; the PIA lapse drill of 0.10.1 (not in
policy 12); and the optional status checks (browser disconnect, the
"Retrying at" text rendered, peer identity across recreation and reboot, the
gluetun container recreated alone, a non-default `OVERLAY_IF`, a catalog
outage).

## 0.10.2

Released from `v0.10.2-rc.1`. The acceptance policy for 0.10.2
(`tools/acceptance-policy.json`, version 11) is 0.10.1's with the upgrade
drilled from the release before it, `upgrade-from-0.10.1`; the platforms,
providers, kinds and other drills are unchanged.

0.10.2 changes the image, not Molebridge: NetBird 0.82.1 instead of 0.80.0,
on Alpine 3.24.3 (see the [changelog](../CHANGELOG.md)). The checks written
against NetBird's source were read again at v0.82.1 before the candidate.
Three things could only be settled on live exits, and the acceptance ran
them besides the policy's drills: a client that reaches the exit through a
NetBird relay, which 0.81 and later carry through a WireGuard proxy on
loopback; a gluetun reconnect under 0.82's network monitor; and the NetBird
gate accepting each exit's stored profile after the upgrade.

### v0.10.2-rc.1, 2026-11-10: released

The candidate `ghcr.io/irashack/molebridge:v0.10.2-rc.1`, index digest
`sha256:bb2e54a23ecc849da5f7adfae67eecd19f1bff1126ebf5feaa40524cbaca90d7`
(commit `03bf058`; image signature, build provenance and the bundle's
signature verified against the release workflow at the tag), CI's five jobs
passing on the tag, namespace drills included
([run 42900854589](https://github.com/irashack/molebridge/actions/runs/42900854589)).
Policy version 11; attested by [run
42912070991](https://github.com/irashack/molebridge/actions/runs/42912070991)
and promoted as `v0.10.2`. The same Kubernetes cluster as for 0.10.1 and a
rootless Podman Quadlet unit (Podman 5.8.9); a throwaway NetBird 0.82.1 peer
held each exit under test.

- **Upgrade from 0.10.1:** every workload on Kubernetes (the native Mullvad,
  PIA and NordVPN exits, three more native Mullvad exits, the gluetun overlay
  exit, the gluetun sidecar, two native sidecars, Switchyard, and the network
  exchange's trial panel and exchange) first ran and was ready on `v0.10.1`,
  then moved to the candidate by its image alone: the nine exits `ok`,
  verified, with no restart, within four minutes. The gluetun sidecar's first
  read failed once while gluetun refreshed its server list; it reconverged
  and verified. The gluetun sidecar (NordVPN) as a rootless Podman Quadlet
  unit, `ok` on `v0.10.1` with its application's traffic leaving through the
  VPN: the `Image=` changed and the exit's unit restarted, back `ok` in 5 s,
  the application and gluetun not restarted and still leaving through the
  VPN. NetBird in the exits reported 0.82.1.
- **Client egress** through each exit on the candidate: Mullvad over IPv4 and
  IPv6, PIA, NordVPN and gluetun over IPv4, each from the provider's address.
- **A relayed client:** the test peer was restarted with
  `NB_FORCE_RELAY=true` and showed `Relayed` to each exit, with fresh
  handshakes. Egress through the Mullvad (IPv4 and IPv6), PIA, NordVPN and
  gluetun exits was the provider's address each time. On each of the four
  exits the overlay interface had one peer endpoint at `127.128.x.x:3128`,
  NetBird's loopback proxy. `NB_DISABLE_KERNEL_WG_PROXY` was not set.
- **A gluetun reconnect:** the tunnel interface was deleted in the gluetun
  overlay exit's pod with a client on it. The exit reported not operational;
  gluetun's health check restarted its VPN 45 s later, traffic returned at
  46.0 s on the same endpoint, and the exit wrote a fresh `ok` record 58 s
  after the deletion, on its own. No container restarted, and the client
  failed closed throughout, never on the host's address. NetBird's engine
  did not restart: in the exit it logs `Network monitor is disabled, not
  starting`.
- **The NetBird gate:** all seven exits that run NetBird started it on the
  candidate with no refusal, and the Mullvad and PIA exits again after their
  lease-lapse restarts.
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4), frozen and
  unfrozen as with 0.10.1: frozen drifts repaired in 5 to 23 ms, unfrozen in
  11 to 16 ms. During the frozen hold of a `lookup main` at 50, the client
  left from the host's address for 3 to 5 seconds (68, 107 and 77 packets
  counted), as with 0.10.1; no IPv6 leak.
- **Tunnel loss** (the interface deleted in the exit), native: Mullvad's
  interface back after 159 ms and traffic after 621 ms; PIA's interface back
  after 126 ms, a reconverge, and traffic after 4.6 s, the client failing
  for about 3 s; NordVPN's interface back after 583 ms and traffic after
  1.1 s, the client losing one probe.
- **Lease lapse** on the native Mullvad and PIA exits: the worker frozen, the
  exit stopped with the routing guards in place and restarted after 37 s on
  both, `ok` again 45 s and 43 s after the freeze. The client failed closed
  while it restarted, never on the host's address.
- **Client switch** on the Mullvad exit, IPv4 and IPv6: one server to
  another in 10.2 s and back in 8.0 s, the client reporting the new server
  on both families each time, 0 of 20 probes failed.
- **Status drills:** the exit's own egress check dropped on the Mullvad and
  PIA exits (asked once more, then failed and `applied-unverified` with a
  recheck time, the live server unchanged and the client unaffected; `ok`
  61 s after the drop was removed); a stopped exit on Podman shown stale with
  `/readyz` 503 within 98 s and connected 5 s after its start; a second
  switch refused with 409 while the first completed, in both orders; a
  switch that failed (handshake and egress) offered Retry, and the retry
  verified in 6.2 s, before the exit's own recheck. The "Retrying at" text
  was read from the page's template and the JSON, not rendered in a browser.
- **Network exchange:** the panel and exchange on one node and the NordVPN
  exit on another, contact one second old with a clock offset of 0.0 s; the
  409 and failed-switch drills ran through it.

Not run for this release: the PIA lapse drill of 0.10.1 (not in policy 11),
and the optional status checks (browser disconnect, peer identity across
recreation and reboot, the gluetun container recreated alone, a non-default
`OVERLAY_IF`, a catalog outage).

## 0.10.1

Released from `v0.10.1-rc.2`. The acceptance policy for 0.10.1
(`tools/acceptance-policy.json`, version 10) is 0.10.0's with the upgrade
drilled from the release before it, `upgrade-from-0.10.0`; the platforms,
providers, kinds and other drills are unchanged.

0.10.1 changes one thing: how a PIA exit notices that its server forgot the
registration (see the [changelog](../CHANGELOG.md)). The fail-closed rules
are untouched; the repair removes and sets the same peer again, so the
tunnel's routes and rules stay in place and traffic stays held in it. The
unit tests drive it with a fake kernel whose byte counters can stop
receiving and a fake PIA API whose registration and status services fail
separately: a silent tunnel registered again at once, a silent tunnel with
the host's own network down waiting for the stale handshake, an unanswered
check with the tunnel still receiving never registering, repairs pacing
themselves on the backoff, and the stall watch checking a busy tunnel early
but never an idle one.

**The lapse drill.** A native PIA exit with a client on it probing about
every second. The server's WireGuard packets were dropped on the host's
underlay by endpoint address and port; its registration API stayed
reachable, as when the server forgets a registration.

### v0.10.1-rc.2, 2026-11-07: released

The candidate `ghcr.io/irashack/molebridge:v0.10.1-rc.2`, index digest
`sha256:aa7a43377193cbcc3a24b4da9c5c5e1968da6f8084e84447012816eaa9828f7b`
(commit `c962556`; image signature, build provenance and the bundle's
signature verified against the release workflow at the tag), CI's five jobs
passing on the tag, namespace drills included
([run 42377298828](https://github.com/irashack/molebridge/actions/runs/42377298828)).
Policy version 10; attested by [run
42387913450](https://github.com/irashack/molebridge/actions/runs/42387913450)
and promoted as `v0.10.1`. Two earlier attestation runs failed only at the
transparency log, during an outage of the public Sigstore log. The same
Kubernetes cluster as for 0.10.0 and a rootless Podman Quadlet unit; a
throwaway NetBird peer held each exit under test.

- **Upgrade from 0.10.0:** every workload on Kubernetes (the native Mullvad,
  PIA and NordVPN exits, three more native Mullvad exits, the gluetun overlay
  exit, the gluetun sidecar, two native sidecars and Switchyard) first ran
  and was ready on `v0.10.0`, then moved to the candidate by its image alone:
  the nine exits `ok`, verified, with no restart, within four minutes. The
  gluetun sidecar (NordVPN) as a rootless Podman Quadlet unit, `ok` on
  `v0.10.0` with its application's traffic leaving through the VPN: the
  `Image=` changed and the exit's unit restarted, back `ok` in 7 s, the
  application and gluetun not restarted and still leaving through the VPN.
  The network exchange's trial panel and exchange went from `rc.1` instead.
- **The lapse drill:** 10.7 s after the drop the exit logged that the tunnel
  had sent 1344 bytes and received nothing for 10 seconds, and checked at
  once; the check got no answer with the tunnel receiving nothing (one such
  line), and at 20.8 s the exit registered the same server again, verified
  0.3 s later. The client failed closed from 2.5 s to 20.2 s after the drop
  and was back at 22 s: about 22 s without egress, never from the host's
  address. The `applying` record with `repair`, about 300 ms long, was not
  caught by the 1-second poll.
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4), frozen and
  unfrozen as with 0.10.0: each repaired in 5 to 20 ms. During the frozen
  hold of a `lookup main` at 50, the client left from the host's address for
  3 to 5 seconds, as with 0.10.0
  ([verification](verification.md#fail-closed-drills)); no IPv6 leak.
- **Tunnel loss:** Mullvad (interface 954 ms, traffic 1422 ms), PIA
  (interface 1250 ms, routing reported not intact and converged again,
  traffic 5.7 s) and NordVPN (interface 359 ms, peer 379 ms, traffic 820 ms;
  the client lost one probe).
- **Lease lapse** on Mullvad and PIA, the worker frozen: the exit stopped
  with the routing guards in place and restarted after 37 s, `ok` 45 and 43 s
  after the freeze. The client failed closed throughout.
- **Client switch** on Mullvad, IPv4 and IPv6: verified in 8.1 and 8.6 s, no
  failed probe out of 13.
- **Status drills** (the four policy 10 requires): the egress-check failure
  on Mullvad and PIA, `failed`, `applied-unverified` and `recheck` with the
  server kept and the client's traffic flowing, `ok` at the next check; the
  stopped exit (the Podman unit with a panel of its own) stale at 124 s with
  `/readyz` 503 and `/healthz` 200, connected 5 s after the start; the 409 for
  a second switch on NordVPN, both ways round, the first completing; a switch
  to a blocked NordVPN server failed (handshake and egress), and **Retry**
  after the unblock was admitted as `operator-retry` and verified in 7.2 s.
- **The network exchange,** the NordVPN exit and the trial panel and
  exchange on nodes of different clusters: the 409 and Retry drills and
  every switch above ran through it, with no clock offset.

Not run: the six status items policy 10 doesn't require (as for 0.10.0),
Docker, IPv6 on PIA and NordVPN, and the network exchange in the gluetun form
or a native sidecar.

### v0.10.1-rc.1, 2026-11-07: not released

The candidate `ghcr.io/irashack/molebridge:v0.10.1-rc.1`, index digest
`sha256:3dd8f38cb82b201ee6bd063148d33cd4da91c497171a1744521117949e9b0e00`
(commit `872e4bd`), CI passing on the tag. Only the lapse drill ran, as a dry
run before acceptance: the exit found the lapse at its next periodic check,
inspected the tunnel a second time, and registered the same server again; the
client failed closed for 78 s.

**Why it was not released.** Most of the 78 seconds was waiting for the
minute's check. `rc.2` adds the stall watch, which checks a tunnel that sends but
receives nothing within about 10 seconds, and drops the second
inspection.

## 0.10.0

Released from `v0.10.0-rc.2`; both candidates' live acceptances are below.
The acceptance policy for 0.10.0
(`tools/acceptance-policy.json`, version 9) drills the upgrade from the
release before it, `upgrade-from-0.9.4`, now with only the changes the
changelog's **Breaking** items ask for; the platforms, providers and kinds are
0.9.4's. Version 8 added three drills: `client-switch` (a client on the exit
while the panel switches its server), `status-drills` (the [status
drills](verification.md#status-drills)) and `network-exchange` (the
[network exchange](verification.md#the-network-exchange) across nodes).
Version 9, after `rc.1`, narrows `status-drills` to the stopped exit, the
egress-check recheck, the 409 and **Retry**; the rest of the status drills
are recorded when they run.

0.10.0 fixes the findings of an outside review of 0.9.4 (see the
[changelog](../CHANGELOG.md)). The changes that touch fail-closed behavior
are the ingress guard on every native overlay exit, the readiness
precondition on `net.ipv4.icmp_errors_use_inbound_ifaddr`, the removal of
strays at PIA's skipped priorities 94 and 98, and the cleanup of a gluetun
repair's copy at 101. Each has a new namespace drill; none has run on a
real host yet. The ingress guard and most of PIA's stray cases can't be
driven live, because they start from the VPN server's side or from a
transient kernel state, so for them the namespace drills on the tag
(`ci-namespace-drills`) are the acceptance.

**The checks.** Run in a Linux container (kernel 6.18, amd64) with Go
1.27.0: `gofmt -l`, `go vet ./...` with and without `-tags drill`,
staticcheck v0.8.2 with and without `-tags drill`, `go test ./...`, the
panel's script tests, `go mod verify`, `tools/gen-third-party.sh --check`,
`tools/check-compose.sh`, the release tooling's tests and
`tools/check-doc-links.sh`. The namespace drills could not run there: that
kernel has no dummy links, no WireGuard and no IPv6. CI runs them on every
push.

**The network exchange** ([architecture](architecture.md#the-network-exchange))
has unit tests and in-process tests only: the exchange's handlers and the
client's round against them, directly and over a loopback connection with the
production HTTP client; the supervisor starting the exchange child, starting
it again when it ends without stopping anything else, and stopping it; and
the panel's verdict for a network exit across `/api/status`, `/readyz`, the
metrics and the page script. It ran live in both candidates' acceptance
(below), with a NordVPN exit on Kubernetes; the gluetun form and the native
sidecar have not run it.

### v0.10.0-rc.2, 2026-11-03: released

The candidate `ghcr.io/irashack/molebridge:v0.10.0-rc.2`, index digest
`sha256:6397e27c7df6c8841e2a93819243e878f6d934f467950f6d7afe48bf25c450f8`
(commit `2c67bf1`; image signature, build provenance and the bundle's
signature verified against the release workflow at the tag), CI's five jobs
passing on the tag, namespace drills included
([run 41569536008](https://github.com/irashack/molebridge/actions/runs/41569536008)).
Policy version 9; attested by [run
41626061041](https://github.com/irashack/molebridge/actions/runs/41626061041)
and promoted as `v0.10.0`. The same Kubernetes cluster as `rc.1` (k0s with
Cilium, amd64) and a rootless Podman Quadlet unit; a throwaway NetBird peer
held each exit under test.

- **Every form on the candidate:** eleven workloads on Kubernetes (the native
  Mullvad, PIA and NordVPN exits, three more native Mullvad exits, the gluetun
  overlay exit, the gluetun sidecar and two PIA native sidecars) `ok` and
  verified with no restart, and the gluetun sidecar (NordVPN) as a rootless
  Podman Quadlet unit.
- **Upgrade from 0.9.4:** the Podman unit from 0.9.4 to the candidate by its
  image alone, `ok` on the same server, with its application's traffic
  leaving through the VPN; the Kubernetes workloads from `rc.1`, each on its
  server. The ICMP sysctl set to 0 on the native NordVPN exit: NetBird was not
  started, with the line every 30 seconds, and started a second after the
  value was 1 again. With the startup probe's threshold of three, the pod
  stayed ready through the two failures before the restore.
- **The fix, lease lapse on Mullvad (IPv4 and IPv6):** the restarted exit
  logged `the tunnel starts on <server>, the selected server` 13 ms after it
  started and NetBird half a second later. The client failed closed until its
  first answer about 5 s after that line, from the selected server, and every
  probe afterwards came from it; none from the tunnel config's own server.
  Lapse to restart 38 s, to `ok` 47 s.
- **The fix, tunnel loss on NordVPN:** three seconds after a switch, the
  tunnel deleted. The interface was back in 233 ms with the switch's peer at
  242 ms and traffic at 666 ms (with `rc.1`, no peer until the 90-second
  re-apply guard, traffic at 22 s); the client lost one probe.
- **Tunnel loss** on Mullvad (back on the selected server: interface 585 and
  617 ms, traffic 1035 and 1118 ms in two runs, verified 13.2 s) and PIA
  (interface 92 ms, traffic 4.6 s, verified 4.6 s).
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4), frozen and
  unfrozen as with `rc.1`: each repaired in 5 to 24 ms. During the frozen
  hold of a `lookup main` at 50, one IPv4 probe left from the host's address,
  as with `rc.1` ([verification](verification.md#fail-closed-drills)).
- **Client switch** on Mullvad, IPv4 and IPv6: verified in 5.8 and 8.4 s, no
  failed probe out of 21.
- **Status drills** (the four policy 9 requires): stale at 120 s with
  `/readyz` 503 and `/healthz` 200, connected 5 s after the restart (the
  Podman unit with a panel of its own); the egress-check failure on Mullvad,
  `applied-unverified` and `recheck` after 81 s, `ok` 60 s after the drop
  went; the 409 for a second switch on NordVPN, the first completing; a
  switch to a blocked NordVPN server failed (handshake and egress), showing
  "Re-checking at", and **Retry** after the unblock was admitted as
  `operator-retry` and verified in 3.2 s.
- **The network exchange,** the NordVPN exit and a trial panel and exchange
  on different nodes over plain HTTP inside an encrypted backbone (the exit
  warned about `http://` at start, as documented): a switch; the tunnel-loss
  and drift drills through it (the tunnel back in 691 ms, traffic at 1140
  ms); the exchange restarted with an empty volume (working again in 9 s, the
  server kept); the panel's side cut off for 60 s ("exit unreachable" at
  14.3 s, never connected, recovered within 2 s); the exit recreated with an
  empty `applier/` (the panel's request admitted and verified); a wrong token
  (401 at once, unreachable at 13.6 s, nothing written on the panel's side).

Not run: the six status items policy 9 doesn't require (the browser
disconnect, the "Retrying at" wording, the peer identity across a recreation
and a reboot, gluetun recreated alone, a non-default `OVERLAY_IF`, the catalog
outage), Docker, IPv6 on PIA and NordVPN (their tunnels refuse it), and the
network exchange in the gluetun form or a native sidecar.

### v0.10.0-rc.1, 2026-11-03: not released

The candidate `ghcr.io/irashack/molebridge:v0.10.0-rc.1`, index digest
`sha256:fe88a352331b14d6a3ed7b10360ea88dce51007eafb166cc4ad3abef1f1a3360`
(commit `ccfa153`, signature and provenance verified against the release
workflow at the tag), CI's five jobs passing on the tag, namespace drills
included. Run on Kubernetes (k0s with Cilium, amd64) and, for the gluetun
sidecar, as a rootless Podman Quadlet unit. A throwaway NetBird peer held each
exit, probing the provider's status endpoint about every 1.4 seconds. Policy
version 8.

- **Upgrade from 0.9.4:** ten projects (the native Mullvad, PIA and NordVPN
  exits, three more native Mullvad exits, the gluetun overlay exit, the
  gluetun sidecar and two PIA native sidecars) and Switchyard, with sign-in
  on, came back `ok` on their previous servers with no restart. Without sign-in,
  `/metrics` showed only `molebridge_ready`.
- **The ICMP sysctl** (NordVPN, set to 0 in the pod's namespace and the
  container restarted): NetBird was not started, the line repeated every 30
  seconds, the startup probe failed; NetBird started 22 s after the value was
  1 again.
- **Drift** on Mullvad (IPv4 and IPv6), PIA and NordVPN (IPv4; NordVPN's
  tunnel refuses IPv6): with the worker frozen, the tunnel routes, rules 95,
  97 and 94, the fallback, a `lookup main` at 50 and a wrong action at 97, each
  repaired 5 to 25 ms after it continued; unfrozen, rules 97, 95 and 1 and
  IPv6 97 deleted and a `lookup main` added at 96, repaired in 5 to 30 ms. A
  counter of the peer's packets leaving by any interface but the tunnel
  stayed at 0, except during the frozen hold of the `lookup main` at 50, when
  the client left from the host's address for the whole 6-second hold on each
  exit: nothing is promised while the repairer is frozen
  ([verification](verification.md#fail-closed-drills)).
- **Tunnel loss** on Mullvad, PIA and NordVPN: on Mullvad the interface was
  back in 0.74 s and traffic in 1.27 s. On NordVPN the tunnel came back with
  no peer until the re-apply guard (90 s) admitted the server again; the
  client failed closed throughout, and the panel showed the last record,
  `ok`, until the next inspection.
- **Lease lapse** on Mullvad: lapsed at 29 s, exit 1 at 35 s, restarted at
  36 s, `ok` at 49 s. NetBird started about 5 s before the exit switched back to
  the selected server, and the client left through the tunnel config's own
  starting server meanwhile: inside the tunnel, but not the selected one.
- **Client switch** on Mullvad, IPv4 and IPv6: two switches, verified in 7.4
  and 10.1 s, the client following with no failed probe.
- **Status drills, in part:** a frozen exit made `/readyz` 503 at 111 s with
  `/healthz` 200 and `molebridge_ready` 0; the egress-check drill showed
  `failed`, `applied-unverified` and `recheck` with the server kept and the
  client's traffic flowing; a second switch got the 409; a failed switch
  followed by **Retry** was admitted as `operator-retry`. Not run: the
  browser disconnect, the "Retrying at" wording (the failed switch was
  `applied-unverified`, which shows "Re-checking at"), the peer identity
  across a recreation and a host reboot, gluetun recreated alone, a
  non-default `OVERLAY_IF`, and an expired catalog with the relay API down.
- **The network exchange,** with the NordVPN exit and a trial panel and
  exchange on different nodes and no shared volume: a switch verified in
  about 11.5 s with the request id matching end to end and the client
  following; the tunnel-loss and drift drills through it; the exchange
  restarted with an empty volume (the copies back on its first round, the
  server kept); the panel's side cut off for 60 s ("exit unreachable" within
  15 s, the exit on its server, recovered within a second); the exit recreated
  with an empty `applier/` and no `desired.json` (the panel's request
  re-admitted under the same id); and a wrong token (401, unreachable, nothing
  written on the panel's side). The tokens had to be mounted with `subPath`
  ([the exchange role](configuration.md#the-exchange-role)).

**Why it was not released.** The lease-lapse finding: `rc.2` brings a
Mullvad or NordVPN tunnel up on the selected server
([architecture](architecture.md#the-tunnel)). And `status-drills` was only
partly run, so the coverage did not meet policy 8; nothing was attested.
Policy 9 narrows that drill to the four status items that passed here.

## 0.9.4

The acceptance policy for 0.9.4 (`tools/acceptance-policy.json`, version 6)
drills the upgrade from the release before it, `upgrade-from-0.9.3`; the
platforms, providers, kinds and other drills are 0.9.3's.

0.9.4 adds `prepare-config --nordvpn`, which turns a WireGuard config
downloaded from the Nord Account into the NordVPN tunnel config, moves the
image, the drill image and CI to Go 1.27.3, and makes the bundle test
independent of the local time zone.

**The checks, at `4932552`.** Run in an arm64 Linux VM with Go 1.27.3:
`gofmt -l`, `go vet ./...` with and without `-tags drill`, staticcheck
v0.8.2 with and without `-tags drill`, govulncheck v1.9.0, `go test
./...`, `go test -race -short ./...`, the panel's script tests, `sh -n` and
shellcheck on the shell scripts, `tools/test-gluetun-preflight.sh`, every
`docker compose config` in [CONTRIBUTING](../CONTRIBUTING.md#checks)
(Compose v2.40.3), `tools/check-compose.sh`, the release tooling's tests,
`tools/gen-third-party.sh --check`, `tools/check-reproducible.sh` and
`tools/check-doc-links.sh`. On Go 1.27.0 and on 1.27.2, which CI used,
govulncheck failed on GO-2026-6809 (published 2026-10-21), so 1.27.3 is
part of the release; the bundle test failed there only because `tar -tv`
printed the fixed mtime in US Central time. The namespace drills ran under
rootless Podman in the same VM and every case failed at its setup: `ip
netns exec` cannot remount sysfs in a rootless user namespace. CI ran them,
with its four other jobs, and all five passed on `4932552`.

**A real download, on the NordVPN overlay exit.** On 2026-10-22, on the
homelab's Kubernetes host (k0s with Cilium, amd64), with a binary built
there from `4932552`. The download, made on Windows, arrived with LF line
endings and no final newline; a copy with CRLF line endings was made from
it. `prepare-config --nordvpn` turned both into the same 356-byte config
(mode 0600). Its key was the one `nordvpn-key` had fetched with an access
token for the running exit, and its settings matched that exit's tunnel
config line for line; only `prepare-config`'s two comment lines differ. So
the account key in a download is the token's key, and no token was needed
to compare the two tools. Plain `prepare-config` refused the download
(`this is a NordVPN config; use prepare-config --nordvpn`) and wrote
nothing. `check-config`, with the exit's settings and its stored NetBird
profile, printed `configuration accepted (...: an IPv4 address)` and `NetBird
gate: configuration accepted`. The download and both configs were then
deleted.

The exit itself ran the 0.9.3 image, whose tunnel config path 0.9.4 leaves
unchanged; the candidate's run follows. It was recreated, then switched from
its server to another (verified 6 s after the request) and back. Without a
client device:

- The namespace checks 1 to 8 in [verification](verification.md#inside-the-namespace)
  passed: the rules and table 51821 as listed, IPv6 with only the fallback,
  `protected: true` from the chosen city through the tunnel, IPv6 through it
  refused, unbound traffic on the host's public address, the ICMP return path
  through the tunnel, NetBird on kernel WireGuard with `table ip netbird`, and
  `state: ok (connected)`. The panel could not write `state/applier` and held
  no capabilities; a malformed request was rejected as an invalid
  desired-state file, and an unlisted server name as "not in a fresh trusted
  relay catalogue", both with no change to the peer.
- The fail-closed drills, each with the worker frozen while the break stood:
  the IPv4 tunnel route, rules 95 (both families), 97 and 94, and the
  fallback deleted, a `lookup main` rule inserted at 50 and the wrong action
  at 97, all repaired 4 to 25 ms after the worker continued. With the tunnel
  route gone, a probe bound to the tunnel failed; with rule 94 gone, `ip
  route get` from the tunnel address answered unreachable. An nftables
  counter on every other outgoing interface counted no packet to the probe's
  address for the whole run. Unfrozen, deleting IPv4 rules 97, 95 and 1 and
  IPv6 rule 97, and adding a `lookup main` rule at 96, were repaired within
  20 to 30 ms (10 ms polling).
- Tunnel loss: the interface was back 0.29 s after its deletion, without a
  peer, and traffic passed again after 34 s, when the applier reapplied the
  server. That wait is `ReapplyGuardSec`: no automatic reapply within 90 s of
  the last mutation, which was the switch a minute earlier.
- The egress status drill: with the exit's HTTPS through the tunnel dropped,
  the record turned `failed`, "Tunnel inspection or egress check failed.",
  `applied-unverified` with `recheck`, within 75 s, the server unchanged and
  traffic still passing; it was `ok` again at the next check after the drop
  was removed.
- Lease lapse: with the worker frozen, `stopping (lease lapsed)` came 30.3 s
  later, the interfaces were removed with the routing guards left in place,
  and the container stopped with exit 1 at 36.5 s, restarted in the same pod
  and was `ok` 46 s after the freeze.
- NetBird killed: ``NetBird stopped unexpectedly: `netbird service run`
  exited with status 137``, the stop sequence in 0.41 s, exit 1, and `ok`
  again 81 s later (most of it the kubelet's restart backoff).

Recreating the exit also showed a host problem, outside Molebridge: the
CNI DHCP daemon that gives the overlay exits their LAN address had been
stopped by a package removal, so the new pod could not start until it was
restarted.

**v0.9.4-rc.1, the live acceptance, 2026-10-23.** The candidate
`ghcr.io/irashack/molebridge:v0.9.4-rc.1`, index digest
`sha256:dd5405664563cf9192cea72fed803953384d955a4e76a63a36e623cb46ea0835`
(commit `9654d1b`), signature verified with cosign v3.1.3 against the release
workflow at that tag and commit. CI, the namespace drills and the race
detector included, passed on the tag at the first run, and on `main` before
it. Attested by acceptance run 39876247409.

- **Upgrade from 0.9.3.** Every project went from 0.9.3 to rc.1 with no
  setting changed and came back `ok`, each on the server it had before: the
  native Mullvad, PIA and NordVPN overlay exits, three more native exits, the
  gluetun overlay exit (its preflight from the `gluetun-preflight` init
  container), the gluetun sidecar, the PIA native sidecar beside qBittorrent
  and Switchyard, on Kubernetes (k0s with Cilium).
- **The gluetun sidecar on rootless Podman 5.8.6** as Quadlet units, beside
  the cluster's copy with its own state: `ok` on 0.9.3, then upgraded in
  place to rc.1 and healthy and `ok` again 7.2 s after its restart (the image
  pull included). The application's public address was NordVPN's, not the
  host's, before and after.
- **Drift** on the three native overlay exits: IPv4 rules 97, 95 and 1 and
  IPv6 rule 97 deleted one at a time, each repaired within 10 to 31 ms, and a
  foreign `lookup main` rule added at 96, removed within 31 to 32 ms (10 ms
  resolution, polling included).
- **Tunnel loss** on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.16 to 1.82 s); traffic through it
  0.29 to 5.1 s after the deletion, and a fresh verified egress 7.7 s, 8.5 s
  and, on PIA, 63 s after it. An nftables counter on every interface but the
  tunnel counted no packet to the probe's address during either drill.
- **Lease lapse** on NordVPN: the worker frozen with SIGSTOP; NetBird stopped
  at about 32 s, the exit stopped with exit 1 and "the routing guards stay in
  place" at 35.5 s, the container restarted in the same pod, and the exit
  reported `ok` 80 s after the freeze.

### Mullvad's SOCKS5 proxies through an exit

On 2026-11-02, a read-only check of whether a device on a native Mullvad exit
can use [Mullvad's SOCKS5 proxies](proxy.md), with no change to
Molebridge. The exit was a native overlay exit at v0.9.4
(`ghcr.io/irashack/molebridge@sha256:dd5405664563cf9192cea72fed803953384d955a4e76a63a36e623cb46ea0835`)
on Kubernetes. The client was a throwaway Linux peer in its own network
namespace (NetBird 0.82.0, kernel WireGuard, NetBird DNS off, resolver
1.1.1.1), enrolled with an ephemeral setup key, with only the Mullvad exit
selected. The peer and its key were deleted afterwards.

- **The peer's routes.** With the exit selected, `ip route get` for
  `10.64.0.1` and for a `10.124.0.0/16` proxy address showed NetBird's
  interface and its exit table. Before selecting it, `10.64.0.1` used the
  namespace's own default route. Its main table held no route covering
  `10.0.0.0/8`.
- **The exit's own proxy.** `curl` through `10.64.0.1:1080` reported the
  exit's server's proxy ("SOCKS through WireGuard"); TCP connect took 29 ms.
- **Another server's proxy.** A Frankfurt server's proxy name resolved
  through the peer's resolver (carried by the exit) and through `10.64.0.1`
  to the same address. `curl` through it, by address and by name, reported
  that Frankfurt server while the exit stayed on a server in the United
  States; TCP connect took 304 ms. The exit server's own per-server name
  reported the exit's server.
- **The path at the exit.** NetBird's forward accept and its masquerade each
  counted 0 packets before the tests and 6 after, and NetBird's interface
  0 bytes before and 14.9 kB received after: the traffic came in from NetBird,
  went to the exit table and left through the tunnel from the tunnel address.
- **The exit's own namespace.** A connection the exit's namespace opens
  itself to `10.64.0.1` follows the namespace's main table, not the tunnel:
  the routing contract sends only traffic arriving from NetBird, or bound to
  the tunnel interface, to the exit table. Unbound, it timed out; bound to the
  tunnel interface, it worked. A proxy run in the exit's namespace would need that
  binding ([roadmap](../ROADMAP.md#a-proxy-on-the-exit)).

Not tested: clients on macOS, iOS, Android or Windows; the gluetun backend
with Mullvad (no gluetun Mullvad exit was available); the native sidecar;
Docker or Podman hosts; UDP; throughput; and behavior across a server switch.

## 0.9.3

The acceptance policy for 0.9.3 (`tools/acceptance-policy.json`, version 5)
drills the upgrade from the release before it, `upgrade-from-0.9.2`; the
platforms, providers, kinds and other drills are 0.9.2's.

0.9.3 adds `PRIVATE_STATE_DIR` and the example status records, stops
fsyncing `result.json`, encodes small JSON messages without a 32 KiB buffer,
adds the cause to two log lines and logs a persisting refusal of the mutation
owner once per 10 minutes, and fixes a race in the rtnetlink watcher's
cancellation. Run for rc.1: `gofmt -l`, `go vet ./...`, staticcheck v0.8.2,
`go test ./...`, the panel's script tests and `tools/check-doc-links.sh` on
the release branch with Go 1.27.0, where Docker wasn't available to run the
namespace drills; CI runs them.

rc.2 adds the rest of a review of 0.9.2: NordVPN's server list read one
server at a time and gluetun's file building only the selected provider, a
backoff for failed catalog refreshes, the routing counters in `result.json`,
more causes and less repetition in both logs, the worker's log on a bounded
queue, Switchyard's cached catalog, gzipped static files and paused polling,
and the race detector in CI. Run for rc.2: `gofmt -l`, `go vet ./...` with
and without `-tags drill`, `go test ./...`, `go test -race -short ./...`,
the panel's script tests and `tools/check-doc-links.sh` with Go 1.27.0,
and the new catalog readers' fuzz tests against the full parser. The
namespace drills did not run there (its kernel has no IPv6 and no
WireGuard); CI runs them. The memory figures in the [changelog](../CHANGELOG.md#093--2026-10-20)
come from Go benchmarks on a synthetic NordVPN list and gluetun's
`servers.json` at v3.41.3, not from a running exit.

The candidate's live run follows. Not run at 0.9.3: `PRIVATE_STATE_DIR`
with `state/applier` on a tmpfs, on any host; Switchyard's gzipped and cached
static files and its paused polling in a real browser or behind a reverse
proxy; Docker Engine, podman-compose, and Mullvad or NordVPN as native
sidecars. The 0.9.2, 0.9.1, 0.9.0 and 0.8.0 records below still hold for
everything else.

**v0.9.3-rc.2, the live acceptance, 2026-10-20.** The candidate
`ghcr.io/irashack/molebridge:v0.9.3-rc.2`, index digest
`sha256:2fcbaf807e03858d09eafdb3ad57f1c4022769ea7970a408e7ea8f647c4a30e9`
(commit `3eaa32d`), signature verified with cosign v3.1.3 against the release
workflow at that tag and commit. CI, the namespace drills and the race
detector included, passed on the tag at the first run, and on `main` before
it. rc.1 ran on no live exit.

- **Upgrade from 0.9.2.** Every project went from 0.9.2 to rc.2 with no
  setting changed and came back `ok`: the native Mullvad, PIA and NordVPN
  overlay exits, three more native exits, the gluetun overlay exit, the PIA
  native sidecar beside qBittorrent and Switchyard on Kubernetes (k0s with
  Cilium). The gluetun sidecar left the cluster with its state for rootless
  Podman 5.8 as Quadlet units, came back `ok` there on 0.9.2, and was then
  upgraded in place to rc.2, `ok` again 1 s after its restart.
- **The gluetun overlay exit on Kubernetes** took its preflight from an init
  container running `gluetun-preflight`, and gluetun started through it.
- **Drift** on the three native overlay exits: IPv4 rules 97, 95 and 1 and
  IPv6 rule 97 deleted one at a time, each repaired within 0 to 10 ms, and a
  foreign `lookup main` rule added at 96, removed within 20 to 30 ms (10 ms
  resolution, polling included).
- **Tunnel loss** on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.27 to 1.92 s); a fresh verified egress
  0.8 to 6.9 s after the deletion.
- **Lease lapse** on NordVPN: the worker frozen with SIGSTOP; the exit logged
  `stopping (lease lapsed)` about 31 s later, NetBird stopped at about 33 s,
  the exit stopped with exit 1 and "the routing guards stay in place" at about
  37 s, the container restarted in the same pod, and the exit reported `ok`
  72 s after the freeze.
- **The gluetun sidecar on Podman**: peer, handshake and egress passing, and
  the application's address NordVPN's, not the host's.
- **Writes and memory.** With `result.json` no longer fsynced, the exits'
  writes on the host's btrfs volume fell from about 2.2 GB a day each on 0.9.2
  to none measurable in 20 minutes on rc.2. One reading of the working sets
  on rc.2, not a comparison: 39 to 53 MiB for each overlay exit's `exit`
  container, 17 MiB for the native sidecar's, 6 MiB for the panel.

## 0.9.2

The acceptance policy for 0.9.2 (`tools/acceptance-policy.json`, version 4)
drills the upgrade from the release before it, `upgrade-from-0.9.1`; the
platforms, providers, kinds and other drills are 0.9.1's.

0.9.2 updates the Go modules that speak netlink (`mdlayher/netlink` to 1.9.0,
`mdlayher/genetlink` to 1.4.0) and `golang.org/x/sys`, makes the stop wait for
its last lease-file write, and bounds the NetBird launch number. Not run at
0.9.2: Docker Engine, podman-compose, and Mullvad or NordVPN as native
sidecars. The 0.9.1, 0.9.0 and 0.8.0 records below still hold for everything
else.

**v0.9.2-rc.1, the live acceptance, 2026-10-17.** The candidate
`ghcr.io/irashack/molebridge:v0.9.2-rc.1`, index digest
`sha256:f91787689be0600ce2de248b6c6f329872cd66d3dd8c1e090b38abb12b29d98b`
(commit `cd60562`), signature verified with cosign against the release
workflow at that commit. CI, the namespace drills included, passed on the tag
at the first run, and on the Dependabot branch and `main` before it.

- **Upgrade from 0.9.1.** Every project went from 0.9.1 to rc.1 with no
  setting changed and came back `ok`: the native Mullvad, PIA and NordVPN
  overlay exits, three more native exits, the gluetun overlay exit, the PIA
  native sidecar beside qBittorrent, Switchyard and the gluetun sidecar on
  Kubernetes (k0s with Cilium). The gluetun sidecar then moved, with its 0.9.1
  state, to rootless Podman 5.8 as Quadlet units on rc.1.
- **The gluetun overlay exit on Kubernetes** took its preflight from an init
  container running `gluetun-preflight`.
- **Drift** on the three native overlay exits: IPv4 rules 97, 95 and 1 and
  IPv6 rule 97 deleted one at a time, and a foreign `lookup main` rule added at
  96, each repaired within 0 to 20 ms (10 ms resolution, polling included).
- **Tunnel loss** on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.32 to 1.93 s); a fresh verified egress
  1.9 to 2.4 s after the deletion.
- **Lease lapse** on NordVPN: the worker frozen with SIGSTOP; the exit logged
  `stopping (lease lapsed)` about 31 s later, NetBird stopped at about 33 s,
  the exit stopped with exit 1 and "the routing guards stay in place" at about
  37 s, the container restarted in the same pod, and the exit reported `ok`
  86 s after the freeze.
- **The gluetun sidecar on Podman**: peer, handshake and egress passing, and
  the application's address NordVPN's, not the host's.

## 0.9.1

The acceptance policy for 0.9.1 (`tools/acceptance-policy.json`, version 3)
replaces the drill `upgrade-from-0.8` with `upgrade-from-0.9.0`: a patch
release is drilled as an upgrade from the release before it. The platforms,
providers and kinds are 0.9.0's.

0.9.1 changes the gluetun backend's server-list refresh (it reports why it
waits, and a control-server failure counts as a try), adds the
`gluetun-preflight` tool and `fix-blacklist`'s `--add` and
`--clear-external-ip-map`. Run so far: `go test ./...`, `go vet ./...` and
`gofmt -l` pass on the 0.9.1 branch with Go 1.27.2, with a test for each
waiting path and each new option; the candidates' live runs follow. Not run
at 0.9.1: Docker Engine, podman-compose, and Mullvad or NordVPN as native
sidecars. The 0.9.0 and 0.8.0 records below still hold for everything else.

**v0.9.1-rc.1, live on Kubernetes (k0s with Cilium), 2026-10-16.** Molebridge's
CI, the namespace drills included, passed on the candidate's commit. Every exit
of one deployment ran the candidate: native Mullvad, PIA and NordVPN overlay
exits, a gluetun overlay exit and a gluetun sidecar with NordVPN, and a PIA
native sidecar beside qBittorrent. All reported `ok` after the upgrade. Both
gluetun pods took their preflight from an init container running
`gluetun-preflight`, and gluetun started through it. The fault the release was
for was then reproduced on purpose: the gluetun sidecar's server list was moved
aside, so its new pod started from gluetun's built-in list (data from
2024-03-21) beside the exit's kept state. In 25 minutes the exit asked for no
refresh and `server_list_update` stayed null: it had judged its own earlier,
fresh catalogue. rc.2 fixes that.

**v0.9.1-rc.2, live on the same cluster, 2026-10-16.** The candidate
`ghcr.io/irashack/molebridge:v0.9.1-rc.2`, index digest
`sha256:43a4224a044885769c219b17f73d4996010eee888f99199bbbc98d06ba29f3f9`
(commit `690f13a`), signature verified with cosign against the release
workflow, replaced rc.1 on every project with no setting changed; every exit
and the panel reported `ok`. The fault's conditions were then set up exactly:
the gluetun sidecar's exit first cached a list dated 2026-10-16, then gluetun's
file was put back to its built-in list (2024-03-21) and the pod recreated. The
exit asked gluetun for a refresh about 90 seconds after the pod started,
reported `server_list_update: updating`, gluetun wrote data dated that minute,
and the exit was `ok` on its selected server 3.5 minutes after the pod started.
Molebridge's CI passed on main at this commit; on the tag its namespace drills
failed once (no other step failed). The drift, tunnel-loss and lease-lapse
drills were not run on rc.1 or rc.2, and nothing ran on rootless Podman.

**v0.9.1-rc.3, the live acceptance, 2026-10-16.** The candidate
`ghcr.io/irashack/molebridge:v0.9.1-rc.3`, index digest
`sha256:873e6bb96c5b2721d84d56cb167507a0a5c9cdca56ce0f5b392f2e5f55e6a78a`
(commit `df163f2`: rc.2's code, this record and acceptance policy 3), signature
verified with cosign against the release workflow. CI, the namespace drills
included, passed on the tag after one rerun of the failed job: across rc.2 and
rc.3 three runs each failed one different drill while setting up its rig (`ip
route add` refused with `Nexthop has invalid gateway` or `Gateway can not be a
local address`), never in the code under test.

- **Upgrade from 0.9.0.** Every project went from 0.9.0 to rc.1, rc.2 and rc.3
  with no setting changed, and came back healthy each time: the native Mullvad,
  PIA and NordVPN overlay exits, three more native exits, the gluetun overlay
  exit, the PIA native sidecar beside qBittorrent and Switchyard on Kubernetes
  (k0s with Cilium), and the gluetun sidecar with NordVPN on rootless Podman 5
  as Quadlet units, upgraded there in place from rc.2.
- **Both gluetun pods on Kubernetes** took their preflight from an init
  container running `gluetun-preflight`.
- **Drift** on the three native overlay exits: IPv4 rules 97, 95 and 1 and
  IPv6 rule 97 deleted one at a time, and a foreign `lookup main` rule added at
  96, each repaired within 0 to 20 ms (10 ms resolution, polling included).
- **Tunnel loss** on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.14 to 0.99 s); a fresh verified egress
  1.6 to 7.4 s after the deletion.
- **Lease lapse** on NordVPN: the worker frozen with SIGSTOP; the exit logged
  `stopping (lease lapsed)` 28.6 s later, NetBird stopped at 29.0 s, the exit
  stopped with exit 1 and "the routing guards stay in place" at 34.8 s, the
  container restarted in the same pod, and the exit reported `ok` 84 s after
  the freeze.
- **The gluetun sidecar on Podman**: peer, handshake and egress passing, and
  the application's address NordVPN's, not the host's.

## 0.9.0

0.9.0 adds the [native sidecar](native-sidecar.md) (`EXIT_KIND=sidecar` with
`TUNNEL_BACKEND=native`, `compose.native-sidecar.yaml`) and the `port-sync` role.
The live acceptance of the first candidate is recorded below, under Live
acceptance. Nothing changes for the overlay exits and the gluetun sidecar, and
the 0.8.0 record below is still the record for them.

### Run so far

| What | How | Where and what |
|---|---|---|
| Unit tests and `go vet` | `go test ./...`, `go vet ./...` | Pass on the 0.9.0 branch, Go 1.27.2 |
| Namespace drills | `go test -tags drill ./internal/...` | Passed in a privileged rootful Podman 5.8.6 container on Debian forky/sid, kernel 7.2.8 (amd64), including the drills new for the native sidecar, below. All 33 test packages, drills included, passed in one run at revision `fb381b2` of the 0.9.0 branch, and the two packages changed after it (`internal/netx`, `internal/exit`) again at `3e60c23` |

The new drills, for the native sidecar:

- The contract installs exactly, both from a clean namespace and from one that
  kept a previous run's rules.
- Every rule deleted, and a `lookup main` rule inserted at priority 50, is
  repaired within the 250 ms bound.
- With the tunnel route absent, an unmarked send fails, and a LAN send and a
  control-marked send leave by the host interface.
- The firewall (two tables, `inet molebridge_sidecar` and
  `inet molebridge_sidecar_backstop`) installs, is replaced atomically with a new
  port, and a deleted rule or a flipped policy is detected.
- At packet level: an unmarked socket bound to the host interface is dropped;
  LAN and control-marked sends pass; the tunnel passes; inbound on the tunnel to a
  port other than the forwarded one is dropped.
- With the DNS rules (`SIDECAR_HOST_RESOLVERS` set): an unmarked UDP send to a LAN
  address on port 53 or 853 is refused and never arrives, one to port 54
  arrives, a control-marked send to port 53 arrives, and a send into the tunnel
  on port 53 leaves. A firewall installed without the rules reads back as
  different.
- IPv6 on the host link, with the firewall's ICMPv6 rule (neighbour discovery
  only; see [the firewall](native-sidecar.md#the-firewall)), on the same kernel
  and container as the drills above:
  - A capability-free UDP sender (every capability dropped, `no_new_privs`)
    bound to the host interface and sending to `ff02::1`, and another sending to
    `fe80::1`, are dropped: zero packets reach a counter on the outside. With
    the same destination listed in `SIDECAR_LAN_CIDRS`, the same sender does
    reach the outside.
  - Neighbour discovery works without static entries: with the neighbour caches
    flushed on both sides, a ping to a LAN-listed IPv6 address succeeds and the
    neighbour entry is a discovered one, not `PERMANENT`.
  - A capability-free sender bound to the host interface sends continuously
    while the main table is deleted and repaired, and again while the backstop
    table is: zero packets reach the outside in either case. The control, with
    both tables deleted (two faults, outside the guarantee), does reach it.
- The end-to-end drill (`internal/exit/drill_native_sidecar_test.go`), on the
  same Debian forky/sid, kernel 7.2.8, Podman 5.8.6 privileged container as the
  other drills: the real `molebridge` binary runs as a native sidecar in a
  namespace, with a tunnel config whose peer does not exist, and counts what
  reaches a destination outside by the host path. It checks that:
  - `molebridge health --guarded` passes once the guards are in;
  - unbound and `eth0`-bound pings to a destination outside the LAN prefix
    never arrive outside, and the LAN gateway answers;
  - with `SIDECAR_HOST_RESOLVERS` naming the LAN gateway, an application's UDP
    to it on port 53 or 853 is refused and nothing arrives on 853, while the
    exit's own lookups reach it on 53 by the host path, whatever the
    namespace's `/etc/resolv.conf` names;
  - the tunnel's handshake leaves by the host path, through its fwmark;
  - a deleted firewall table is reinstalled and the reinstall is logged, and
    the namespace has both tables (`inet molebridge_sidecar` and
    `inet molebridge_sidecar_backstop`) again afterwards;
  - after a killed worker the tunnel link is gone, the rules and both firewall
    tables stay, the failure record marks the five required checks `unknown`, and
    nothing leaks;
  - a second run in the same namespace ends with one copy of each firewall
    table and of each rule;
  - a requested stop exits 0 and leaves the guards in place.

The drill run did not use a live provider, a container engine's networking or a
cluster: it is a kernel in a disposable namespace, and the end-to-end drill's
peer never answers. It does not show that a real
tunnel comes up, that PIA's registration and port forwarding work against PIA, or
how an engine's DNS and published ports behave.

### Live acceptance

The acceptance policy for 0.9.0 (`tools/acceptance-policy.json`) names a
Kubernetes platform and a native-sidecar kind, with an upgrade from 0.8 as one of
its drills.

#### v0.9.0-rc.2, 2026-10-16

The candidate `ghcr.io/irashack/molebridge:v0.9.0-rc.2`, index digest
`sha256:812801af2fae2df9f185475ad84197ebcd914ddf9a1826f5851eae142e610048`
(commit `bf8c5fc`: rc.1 and the `port-sync` login fix below), signature
verified with cosign, on the same host, replacing rc.1 on every project with
no setting changed. Every project came back healthy with its required checks
passing.

- **port-sync**, live against qBittorrent 5.2.4: on a fresh start it logged
  `no forwarded port yet`, then `qBittorrent listens on 37336; set to 51583`
  once PIA forwarded a port; a TCP connection from the host's own uplink to
  PIA's exit address and that port reached qBittorrent.
- **Drift** on the native overlay exits (Mullvad, PIA, NordVPN), as at rc.1:
  repaired in 10 to 13 ms.
- **Tunnel loss** on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.8 to 1.4 s); a fresh verified egress
  1.3 to 8.2 s after the deletion.
- **Lease lapse** on NordVPN: NetBird stopped 32.3 s after the worker froze,
  the exit stopped with exit 1 and the guards in place, and it reported a
  verified egress 104.8 s after the freeze.
- **The native sidecar in its pod**: IPv4 rules 97, 96 and 88 and IPv6 rule
  97 deleted one at a time were back in 7 to 9 ms; the firewall's main table
  deleted was back in 0.9 s and its backstop in 2.0 s (one 2-second check),
  the other table enforcing meanwhile; nothing in the pod restarted.
- **A recreated pod sandbox**, between rc.1 and rc.2 (a CNI change on the
  node restarted the pod): the new network namespace had only `eth0`, `lo`
  and the tunnel, `molebridge health --guarded` passed before qBittorrent
  started, and the exit reported `ok`.

#### v0.9.0-rc.1, 2026-10-16

The candidate `ghcr.io/irashack/molebridge:v0.9.0-rc.1`, index digest
`sha256:850c1ddde82155e164b24af89f691de859c1c0805126ec2b70fcac0dfea561ed`
(commit `ab031d7`, signature verified with cosign against the release
workflow), pulled from the registry on the maintainer's home server (Debian, kernel
7.2.8, amd64).

**Upgrade from 0.8.** Every 0.8.0 project there moved to the candidate with no
setting changed: the native Mullvad, PIA and NordVPN exits, the gluetun
overlay exit, the gluetun sidecar, three more native exits and Switchyard, as
rootless Podman Quadlet units. Each came back healthy with its required checks
passing.

**Drills on the native overlay exits** (Mullvad, PIA, NordVPN), from the exit's
namespace:

- Drift: IPv4 rules 97, 95 and 1 and IPv6 rule 97 deleted one at a time, and a
  foreign `lookup main` rule added at 96: each repaired in 13 to 17 ms
  (polling included).
- Tunnel loss: the tunnel interface deleted. The exit table held only its
  unreachable fallback until the tunnel was back (0.2 to 1.2 s), and each exit
  reported a fresh verified egress 4.8 to 8.0 s after the deletion.
- Lease lapse on NordVPN: the worker frozen with SIGSTOP. NetBird stopped 31.8 s
  later, the exit removed the interfaces it owns ("the routing guards stay in
  place") and stopped with exit 1; the unit restarted it and it reported a
  verified egress 104.7 s after the freeze.

**The native sidecar on Kubernetes**: k0s with Cilium (pod MTU 1280, a /32 on
`eth0`), one pod: the exit as an init container with `restartPolicy: Always`
and `molebridge health --guarded` as its startup probe, the official
qBittorrent 5.2.4 image (libtorrent 1.2) as uid 1000 with no capabilities,
and `port-sync`. PIA, `ca_ontario`, port forwarding on;
`SIDECAR_LAN_CIDRS` the pod range only, `SIDECAR_HOST_RESOLVERS` the cluster's
DNS service, the pod's resolvers PIA's (`dnsPolicy: None`). From inside the
pod's namespace, as uid 1000 with no capabilities:

- the exit's record: `ok`, routing, traffic protection, peer, handshake and
  egress passing, a forwarded port;
- an unbound request leaves with PIA's address, not the host's; one bound to
  `eth0` gets nothing;
- DNS to PIA's resolver through the tunnel answers; DNS to the cluster's DNS
  service and directly to a cluster DNS pod is dropped; the pod range answers;
- the policy rules are the native sidecar's (88, 89, 90, 93, 94, 96, 97, 98);
- the application's clients (other pods, the cluster's gateway, a host-network
  forwarder) reach it, and nothing restarted.

**Failed: `port-sync` against qBittorrent 5.2.** qBittorrent 5.2 answers a good
login with HTTP 204 and no body; rc.1 accepted only 200 `Ok.`, so it logged
`qBittorrent answered the login with HTTP 204` every interval and never set
the listening port. Fixed after rc.1 (204 is a good login, 401 a refused one).

Not drilled live at rc.1: the native sidecar's own drift, tunnel-loss and
lease-lapse drills (the namespace drills above cover them), a sandbox
recreation, and Mullvad or NordVPN as native sidecars.

### Not tested at 0.9.0

- The native sidecar under Docker or Podman Compose on a live host; its live
  run so far is the Kubernetes one above.
- Docker Engine and podman-compose. `compose.native-sidecar.yaml` has not been run
  on any engine; it has been through `docker compose config` (above).
- Mullvad and NordVPN as native sidecars, live. PIA is the reason for the form.
- `port-sync` setting the port live: rc.1's failed against qBittorrent 5.2
  (above); PIA's port forwarding itself worked as a native sidecar (the record
  held a forwarded port). The PIA overlay exit's port forwarding has not been
  tested against PIA at any version.
- DNS on a live engine: which resolvers an application's namespace uses under
  Docker, and what a leak test shows on either platform until the acceptance
  records it. `SIDECAR_HOST_RESOLVERS`'s resolver override has unit tests
  (several resolvers, a truncated answer retried over TCP) and the drills above.
- shellcheck on the 0.9.0 scripts (CI runs it). staticcheck, govulncheck, the
  panel's script tests and `tools/check-compose.sh` (with the standalone Docker
  Compose 2.39.4) ran locally on the 0.9.0 branch and passed.
- Everything in the [0.8.0 list](#not-tested-at-080) that applies to the other
  forms.

## 0.8.0

0.8.0 was tested live on one host: a Debian host with rootless Podman 5.8 and
Quadlet units. Eight exits were upgraded there from 0.7.0 (six native: one
NordVPN, four Mullvad and one PIA; a gluetun overlay exit and a gluetun sidecar,
both with NordVPN), and the fail-closed drills ran from inside the exits' own namespaces
on the native Mullvad, PIA and NordVPN exits. The released image was then
checked against the same exits ([release acceptance](#release-acceptance-at-v080)).

Not tested at 0.8.0, in short: **Docker Engine on Linux and NetBird Cloud**; the
**shipped Compose files, which were validated with `docker compose config` only
and never run**; the drills with a client device held on an exit (they ran from
the exit's namespace instead); and any live drill on the gluetun exits, whose
rules only the namespace drills in CI cover. The full list is
[at the end of this section](#not-tested-at-080).

### Run so far

| What | How | Where and when |
|---|---|---|
| Unit tests, table-driven, ported from the 0.7 Python suite | `go test -count=1 ./...` | CI (ubuntu-24.04, amd64) and macOS arm64, Go 1.27.2, at `e27f5ae`, 2026-10-13 |
| Status records and verdicts compared with the Python code's | `internal/applier` golden tests, `internal/verdict`, `internal/egress` | Same runs. The goldens were generated from 0.7.0's Python at `d553f25`. 24 failure records the Go supervisor writes were also read by the unchanged 0.7.0 Python verdict in an independent review, with the expected results |
| Fuzz targets | 25 targets, run over their seed corpora | Same runs. No fuzzing campaign has been run |
| The panel script | `node --test panel/js-tests/*.test.js` against the Go panel | Same runs |
| Namespace drills | `go test -tags drill` in a privileged container (`internal/nstest/drill.sh`) and as root on the CI runner | Passed at `e27f5ae` (CI and an arm64 Linux VM). Every single-fault row of the drift table in both families with the 250 ms assertion, tunnel loss, the PIA address transaction and its partial failures, event loss by flood, the gluetun rules including 91/92 at packet level, PIA port forwarding and its ingress guard at packet level, the temporary guard, a frozen and a wedged worker, a crashed worker with the namespace held, a NetBird that dies, a profile without the tunnel exclusion, and the stop budget |
| Image checks | `tools/check-image.sh`, `tools/check-exit-image.sh` | CI, both architectures (the exit-image check on amd64). The exit-image check starts the image with a throwaway config in a namespace with no network: refusals, start order, the rules after a stop |
| Release tooling | Bundle, notes, acceptance policy and predicate, notices, reproducible binary | CI |
| Independent review | Static review rounds with probes, by a second model | Routing core: seven rounds; exit process: three rounds plus a fix checked by the maintainer's agent. The remaining residuals are listed in [architecture](architecture.md#the-deletion-check-and-what-it-assumes) |

### Live pass on rootless Podman with Quadlet

On 2026-10-12 and 13. Host: Debian testing (amd64), rootless Podman 5.8 with Quadlet units, a root-only user-namespace
remap (container root is an unprivileged host uid), pasta networking. The image
was built on the host from the pinned commit with the repository's Dockerfile.
NetBird: the 0.80.0 client in the image against a self-hosted NetBird server.

| Exit | Provider or kind | Revision | Result |
|---|---|---|---|
| Canary, upgraded from 0.7.0 first | NordVPN, native | `60ac63c`, then `404ca80`, `f7da3d2`, `2d9af6d` | Healthy; provider-confirmed egress; the stored NetBird peer and the selection carried over |
| Five more native exits upgraded from 0.7.0 | Mullvad (four), PIA | `2d9af6d` | Healthy, connected, verified egress; peers, selections and PIA's registration carried over |
| gluetun overlay exit, upgraded | gluetun with NordVPN | `2d9af6d` | Healthy, connected |
| gluetun sidecar, upgraded | gluetun with NordVPN | `2d9af6d` | Healthy |
| Switchyard and two per-exit panels | `panel` role | `2d9af6d` | `/readyz` ready with eight exits; sign-in not exercised |

An external health bridge that reads `state/applier/result.json` with 0.7.0's
rules reported every exit healthy, so the state-file contract held across the
upgrade.

Drills on the live NordVPN exit at `f7da3d2`, made from the host in the exit's
namespace with the host's `ip` (no client device):

- Deleting IPv4 rules 97, 95 and 1, IPv6 rule 97, and the exit table's tunnel
  route, one at a time: each was back in 13 to 23 ms. A foreign rule inserted at
  priority 96 was gone in 17 ms.
- `SIGSTOP` to the worker: NetBird's daemon was gone 32 s later (GUARD_GRACE 30
  plus one renewal interval); the supervisor logged "stopping (lease lapsed)",
  removed its interfaces, left the rules and exited 1 about 6 s after the lapse;
  the unit restarted it and it was connected and verified again 65 s later.
- Deleting the tunnel interface: the exit table held only its unreachable
  fallback until the tunnel was back, 0.86 s later; the selected peer was put
  back and the exit verified again within 20 s.
- NetBird runs its firewall on the nftables path in the image (`table ip
  netbird` and `table ip6 netbird` present; the image has no iptables).

Not done: a client held on an exit through these drills, phones, a reboot of
the host, PIA port forwarding against PIA, the Go panel's sign-in against a real
identity provider, `fix-blacklist` against a real enrolled peer.

### Release acceptance at v0.8.0

The released image is the one tested: `ghcr.io/irashack/molebridge:v0.8.0`,
index digest `sha256:aa882618115e602c554901a9b5e7d504068499da6da0ff921bf40cd39767e52a`,
source commit `ea43d5d`, promoted from `v0.8.0-rc.2` without a rebuild. The
live-acceptance attestation on that digest names the coverage below; the
verification in [setup](setup.md#1-download-and-verify) was run against the
published release from a clean directory on 2026-10-13 and every step passed.

Every exit of the live pass above was moved to the candidate digest (the
`v0.8.0-rc.2` one, which became `v0.8.0`), pulled from the registry, and these
drills were run on it from the exit's namespace. They ran on the native exits
only; the gluetun exits were not drilled live:

- Drift on the Mullvad, PIA and NordVPN exits (IPv4 rules 97, 95 and 1, IPv6
  rule 97, a foreign rule at 96): each repaired in 8 to 13 ms.
- Tunnel loss on the same three: the exit table held only its unreachable
  fallback until the tunnel was back (0.2 to 1.5 s), and each exit recovered by
  itself to a verified egress.
- A frozen worker on the NordVPN exit: NetBird stopped 33 s later, the
  interfaces were removed, the rules stayed, and the exit recovered.

The first candidate, `v0.8.0-rc.1`, failed the PIA tunnel-loss drill: the
recreated tunnel has no address until PIA's registration is applied again, and
the exit kept removing and re-adding the old address's return-path rules
instead of re-registering. It stayed fail-closed but did not recover by itself.
`v0.8.0-rc.2` fixes it (the provider's retirement of an address it no longer
holds is final for the routing owner) and passed the same drill.

### Resources at 0.8.0 on rootless Podman

By the 0.7.0 method ([below](#resources-at-070-on-rootless-podman)): each
container's cgroup `cpu.stat` over 120 seconds and `memory.current` at the end,
on exits with no client traffic, at `2d9af6d`, 2026-10-13. NetBird is inside the
exit container, so each figure is the whole exit.

| Exit | CPU, % of one core | memory.current | of which anonymous |
|---|---|---|---|
| Mullvad, native | 0.32 | 67 MB | 57 MB |
| Mullvad, native (second) | 0.31 | 78 MB | 68 MB |
| PIA, native | 0.50 | 77 MB | 68 MB |
| NordVPN, native | 0.29 | 189 MB | 136 MB |
| gluetun overlay exit (the Molebridge container only) | 0.28 | 123 MB | 114 MB |
| gluetun sidecar (the Molebridge container only) | 0.15 | 78 MB | 74 MB |
| Switchyard (eight exits) | 0.01 | 27 MB | 13 MB |

At 0.7.0 a native exit idled at about 7.9 % of one core in four containers. The
0.8.0 target of 0.5 % or less holds for every exit measured. The 70 MB target
holds only for the first Mullvad exit (67 MB); the second Mullvad exit, PIA and the
sidecar are at 77 to 78 MB, and the gluetun overlay exit (123 MB) and the NordVPN exit
(189 MB) parse large server catalogs, whose heap is not all returned. The image is 61 MB
unpacked (target 80 MB).

### Not tested at 0.8.0

- Docker Engine on Linux and NetBird Cloud (dropped from 0.8.0's acceptance by the
  maintainer).
- Running any of the shipped Compose files (`compose.yaml`, `compose.gluetun.yaml`,
  `compose.sidecar.yaml`), with Docker or podman-compose. They are validated with
  `docker compose config` only. The live exits ran as Quadlet units.
- A client device held on an exit through the fail-closed drills.
- Live drills on the gluetun overlay exit and the sidecar, and any gluetun provider
  other than NordVPN. The gluetun rules, including 91 and 92 at packet level, are
  covered only by the namespace drills in CI.
- The gluetun backend at any version: IPv6 (NordVPN is IPv4 only), the `SERVER_CATEGORIES`
  override, podman-compose, and Docker Engine on Linux. For FastestVPN,
  IVPN, Surfshark and Windscribe the gluetun egress check (the tunnel's address against
  this host's, on a socket that carries NetBird's control mark) has unit tests only.
- podman-compose last ran in September 2026, at v0.1.0 (the
  [rootless Podman pass](#rootless-podman-pass)).
- Installing from the release bundle on a clean host. The signature and attestation
  verification of the published release ran from a clean directory (above), but no
  exit was installed from the bundle.
- The smallest capability set: `DAC_OVERRIDE` is what the Compose files grant.
- The Go panel's sign-in against a real identity provider; `fix-blacklist` against a
  real enrolled peer; PIA port forwarding against PIA; phones during failure drills.

## macOS / OrbStack pass

Apple silicon, self-hosted NetBird 0.78, simulated client routing plus one real
phone. Steady-state fail-closed behavior held in every drill for both
families. The pass found six defects, all fixed in `1390860` through
`336d904`: a single-family tunnel-route loss reported healthy; the applier
stayed healthy in an orphaned namespace; `OVERLAY_IF` was not passed to
NetBird; a transient start-up failure consumed the saved selection; NetBird
preceded the routing guards only by timing; and the exit's ICMP errors for
oversized tunnel replies left over the host's route, so UDP (QUIC) through the
exit stalled.

## Rootless Podman pass

Revision `336d904` on Debian 13 / rootless Podman 5.4.2 / podman-compose 1.6.0
on amd64, NetBird client 0.79 against a self-hosted 0.79 management server,
through a Compose file carrying the same services and settings as
`compose.yaml`. Checked live, inside the namespace and from one iPhone client:

- Rules 90/94/95/96/97 present for both families with the `ipproto` qualifier
  on 94 and ahead of NetBird's own rules; `default dev mullvad` plus the
  unreachable fallback in the exit table for both families.
- ICMP from the tunnel address resolves to the tunnel interface for both
  families, while UDP from the same address takes the host path (the point of
  narrowing rule 94).
- Applier `--doctor`: recent check, routing protection, fresh catalogue and
  verified Mullvad egress all PASS; per-family egress probes succeed.
- Real client: mullvad.net/check clean, exit follows a server switch,
  direct (P2P) path once the peer carried the interface blacklist, a
  published UDP port and an external address mapping (see
  [operations](operations.md#exits-on-a-private-container-network)); without
  them every client was relayed.
- Recreation: a forced recreation of all four containers preserved the peer
  identity and rejoined the shared namespace.
- CI green at `336d904` (run on its pre-publication hash).

Found and fixed while adding Podman support: Docker-only Compose settings, the
missing `NET_RAW` capability, the panel user under uid remapping, the missing
kernel module autoload, and the interface blacklist as a requirement rather
than a tip (`4739352` through `336d904`).

## Live client and reboot pass at `5a6e0b5`

2026-09-24, the same Debian 13 / rootless Podman 5.4.2 / podman-compose 1.6.0
host, NetBird 0.79.0 client and self-hosted server. The client was a separate
NetBird 0.79.0 Linux peer (a container on another machine) with the exit
selected, probing IPv4 and IPv6 egress against `am.i.mullvad.net` about every
two seconds, 781 probes in all. Each family's probe used a pinned address, so a
failed family could not take the other's name resolution down with it.

**Fail-closed with the client on the exit.** All six drills from
[verification](verification.md#fail-closed-drills):

| Drill | Client during the drill | Status | After restore |
| :--- | :--- | :--- | :--- |
| Tunnel down | both families failed | — | Mullvad egress on both |
| IPv4 route deleted | IPv4 failed, IPv6 on Mullvad | `/readyz` 503 within 60 s, applier `failed` | Mullvad egress on both |
| IPv6 route deleted | IPv6 failed, IPv4 on Mullvad | `/readyz` 503 within 25 s | Mullvad egress on both |
| IPv4 lookup rule deleted | IPv4 failed, IPv6 on Mullvad | `/readyz` 503 within 45 s | recovered by recreating all four |
| IPv6 lookup rule deleted | IPv6 failed, IPv4 on Mullvad | `/readyz` 503 within 40 s | recovered by recreating all four |
| `wireguard` stopped | both families failed | — | recovered by recreating all four |

No probe returned a non-Mullvad address during any drill, and the exit host's
own traffic kept its ordinary path throughout.

**Reboot.** The host was rebooted with the client still selected. The
lingering boot unit brought the project up without intervention: all four
containers healthy 76 seconds after boot, one shared namespace, doctor 4×
PASS, the same peer identity, and `mullvad` still in the ICE blacklist. The
client failed closed for the whole outage (the NetBird client kept the exit
selected while the peer was offline) and regained Mullvad egress on its own.
A tunnel-down drill after the reboot failed closed.

**LAN isolation.** Through the exit, the client could not reach the exit
host's router (ICMP, TCP 80), the host itself (TCP 22), or the gateway of the
exit's container network. The host reached the same router and port directly,
so the targets were live.

**Oversized replies.** IPv6 replies larger than the overlay MTU made the exit
send ICMPv6 Packet Too Big (MTU 1280) out of the tunnel interface, sourced from
the tunnel address; a capture on the host-side interface saw no ICMP error
leave there. The public servers used ignore Packet Too Big for echo replies,
so that flow did not recover end to end. HTTP/3 (QUIC) requests through the
exit completed on both families to three large sites, but none of them sent
a datagram above 1280 bytes, so no live UDP flow exceeded the overlay MTU.

**Client fallback.** Deselecting the exit on the client sent its IPv4 traffic
out of the client's own connection at once. That is the documented boundary
in the README: server routing is not a device-wide kill switch.

## Clean install from the published files

2026-09-24, a fresh clone of `5a6e0b5` from GitHub on the same host, with the
bundled `compose.yaml` unchanged and only `.env` edited (project name, overlay
ranges, `PUID`/`PGID`, `PANEL_USER=0:0`, panel port, `NB_HOSTNAME`,
`NB_MANAGEMENT_URL`). A new peer enrolled with a fresh setup key; the tunnel
config came from an existing device while that device's other exit was
stopped. Following [setup](setup.md) with the
[rootless Podman commands](operations.md#rootless-podman):

- Build and start: all containers healthy, routing log `rules installed`, the
  three namespace users identical. podman-compose puts the project in its
  default pod; that works, no `x-podman` setting is needed.
- `NB_EXTRA_IFACE_BLACKLIST` put `mullvad` in the ICE blacklist at the first
  enrollment.
- [Namespace checks](verification.md#inside-the-namespace) 1 to 4 and 6 pass;
  doctor 4× PASS. The panel serves `/` and `/readyz`.
- The documented upgrade sequence (pull, build, recreate all four) left all
  four healthy in one namespace with the same peer identity, doctor passing.

This instance carried no client route and had no boot unit; the client and
reboot results above come from the long-running deployment.

**Fixed after the pass.** The panel did not exit on `SIGTERM`: as the
container's PID 1 without a handler it ignored the signal, so every stop waited
for the engine's 10-second timeout and then killed it. The panel now handles
`SIGTERM` and exits cleanly; this is a panel-only change, with routing, the
applier and Compose unchanged from `5a6e0b5`.

## Panel switcher pass at `56ac2cc` and `40c461c`

2026-09-25, the same Debian 13 / rootless Podman host, with each revision
deployed by pinning it in the owner's deployment tooling. That tooling
recreates all four containers on every pin change. Routing, the tunnel
configuration and Compose networking are unchanged from `b4cf640`.

At `56ac2cc`:

- Doctor 4× PASS before and after the deployment. All four containers were
  healthy, and the applier shared the WireGuard namespace.
- The live relay catalogue carried `owned`, `stboot` and `provider` with the
  expected types on every active relay: 536 relays, 113 Mullvad-owned, and
  all reported RAM-only at the time. Inactive relays were excluded as before.
- Panel in Chromium through an SSH forward:
  - Saved stayed hidden until a server was pinned.
  - The Mullvad-owned filter narrowed the list.
  - An opened country showed its Fastest row.
  - Escape canceled an armed switch.
  - Both themes rendered correctly at desktop width and at 390 px.
- One switch to another server in the same city showed switch progress and
  reached connected about 2.4 s after the confirming click.

**Fixed after the pass**, in `40c461c`:

- a RAM-only filter that hid nothing, because every relay was RAM-only;
- a Switch button offered for the server a switch was already moving to;
- the current-exit line wrapping after its separator on a phone;
- the Diagnostics arrow spacing;
- browsers requesting a missing `/favicon.ico`.

At `40c461c`: doctor 4× PASS before and after, the exit returned on the same
server, and the catalogue refreshed. The page offered only the Mullvad-owned
filter, declared its icon, and made no `/favicon.ico` request. It showed no
console errors and kept the address together when the line wrapped, in both
themes.

Not tested live:

- the Switch-button fix, which needs a switch in progress;
- Retry, since no switch failed;
- fixed `PANEL_THEME=light` and `dark`, since only `auto` was used;
- screen readers beyond the announcement text;
- phone clients.

## PIA pass at `0165147`

2026-09-27, the same Debian 13 / rootless Podman 5.4 / podman-compose 1.6 /
amd64 host, NetBird 0.79 self-hosted, as a second deployment beside the Mullvad
exit with `PROVIDER=pia`, its own peer and port forwarding off. The tunnel key
came from `tools/prepare-tunnel-config.py --pia`; the PIA login had two-factor
authentication on.

- First start: the applier minted a token, registered the key in the seeded
  region, and reported healthy with PIA confirming the egress. Doctor 4× PASS.
  The applier logged nothing; the login and token appear in no state file.
- Namespace, observed 2026-09-27 on this exit: IPv4 holds rules 90, 94, 95,
  96 and 97, with rule 94 naming the PIA-assigned address. IPv6 holds rules
  90, 95, 96 and 97, with no rule 94. Table 51821 holds the tunnel default
  for IPv4 and only the unreachable fallback for IPv6. The tunnel has one
  IPv4 address and no global IPv6 address; `inet molebridge_guard` sits beside
  NetBird's own iptables tables. The host has the `nf_tables` and `wireguard`
  modules loaded.
- A full recreation of the four containers registered the saved region again
  with no intervention.
- A temporary Linux NetBird client selected the exit (`0.0.0.0/0` and `::/0`):
  PIA answered `connected: true` for its traffic, from an address other than
  the host's; IPv6 went to the exit and got no reply; the home LAN router and
  the host's LAN address did not answer.
- With the client holding the exit, `wg-quick down` in the WireGuard container
  left it with no response at all, never the host's address. After `wg-quick
  up`, the applier found no peer, registered the saved region again, and the
  client's traffic returned within ten seconds.
- Switching region and back through `desired.json` reached healthy each time
  on a new server with a new tunnel address, leaving exactly one address and
  one priority-94 rule.

Not tested live: port forwarding against PIA (the isolated drill covers the
nftables DNAT and the ingress guard); a PIA server forgetting the key mid-run;
a stale-catalogue period; phone clients.

## Switchyard pass at `4eda8ff`

2026-09-27, the same host, with one extra panel container serving the Mullvad
and PIA exits above (`PANEL_EXITS=mullvad=mullvad:Mullvad,pia=pia:PIA`),
published through an authenticating proxy and embedded in a dashboard. Both
exits stayed on their own revision, `b2a0a02`.

- `/api/exits` listed both exits connected, with their places. `/readyz`
  answered 200. `/` redirected to `/?exit=<id>`, each exit rendered in its
  provider's layout (Mullvad's tree, PIA's region list), and the embed carried
  the configured `frame-ancestors`.
- A selection posted through the proxy for each exit (its current location
  again) was written to that exit's `desired.json`, acknowledged by its
  applier, and verified connected within a minute. The other exit was
  untouched.
- Headless Chrome screenshots of the full page, a phone width and the embed,
  in both styles and both themes, including the armed and failed states, using
  `tools/preview-panel.py`. Stopping the panel under an open page turned every
  exit tab to "status unavailable" on the next poll.

Not tested live: a switch to a different location through Switchyard; phone
home-screen installation of the multi-exit page.

## Sign-in pass at `62a0170`

2026-10-01, the same host, one Switchyard serving four Mullvad and PIA exits
behind NetBird's reverse proxy (which also answers plain http), signing in
with a self-hosted Pocket ID v2.16.0 whose public name is fronted by
Cloudflare. Public client with PKCE, `PANEL_ADMIN_GROUPS` and a
`PANEL_ACCESS` group per exit.

- Signed out, through the proxy: `/readyz` answered 200 with no login; `/`
  over https and over plain http both answered 303 to the https `/login`;
  `/login` answered 303 to the provider's authorization endpoint with an S256
  challenge; `/api/status`, `/api/latency` and `POST /select` answered 401;
  `/readyz?exit=` gave the same 404 for every id, configured or not; `/embed`
  showed the sign-in link that opens a new tab.
- An admin signed in with a passkey in a browser and saw every exit. A switch
  on one exit was logged (`switch: user=… sub=… exit=… server=…`),
  acknowledged by that exit's applier under the same request ID, and verified
  connected one second after the request.
- Found and fixed during the pass: Cloudflare answered 403 to the panel's
  discovery request, because it refuses urllib's default `Python-urllib`
  agent (fixed in `a8fa497`); with four exits the tabs broke labels mid-word
  (fixed in `62a0170`, checked in headless Chrome at four widths and in the
  embed).

Not tested live: a sign-in by someone granted only some exits (the per-exit
refusals are covered by `panel/test_oidc.py`, 287 tests in all), a dashboard
frame after sign-in, and a phone.

## PIA registration retry at `8587542`

2026-10-07, the same host, the PIA exit. The host restarted while PIA's login
API answered 502 to every request, so the recreated tunnel's first
registration failed and the tunnel had no address. Before this change the
applier waited for an address that never came. Running `8587542` (the same
change as in 0.4.0), it retried the requested region, and the exit registered
and connected by itself after PIA's API recovered. The retry without an
address is covered by `tools/test_pia.py`.

## Routing and NetBird checks at `0f9511a`

2026-10-08, a PIA test exit on macOS with OrbStack (a Linux 7.0 kernel VM)
and Docker, a self-hosted NetBird server and the 0.79.0 client, with a Linux
NetBird client routed through it. First at `d00b52d`, then again at `0f9511a`.
0.4.1 changes only wording on top of `0f9511a`.

- Initialization installed the native rules, 1, 90 and 94 to 97 (no rule 94
  in IPv6, where PIA's tunnel has no address), and no rule 0; `recover` reinstalled them after recreating the containers, and
  `doctor` passed, including the NetBird settings, stored profile and kernel
  mode checks.
- The client's traffic left through PIA. TCP, UDP and ping from the client to
  the exit's own overlay address got no answer, while the same TCP connection
  made from inside the exit's namespace reached the listener.
- With the tunnel interface down, the client had no egress and a capture on
  the host interface showed no client packets.
- In the NetBird container itself (busybox), the startup checks accepted the
  enrolled default profile and refused it when `NB_INTERFACE_NAME` named a
  different interface than its stored one.

## NordVPN pass at `036e1cc`

2026-10-08, a test exit built from `036e1cc`: macOS, OrbStack, Docker, a
self-hosted NetBird server and the NetBird 0.79.0 client, `PROVIDER=nordvpn` with a NordVPN
account.

- `tools/nordvpn-key.py` exchanged a real access token for the account's
  NordLynx key and wrote the tunnel config with mode 0600.
- The applier's catalogue held 5,291 servers; `relays.json` was about
  1.48 MB.
- A selected server in one US city came up `ok` with `egress_tier`
  `provider`: NordVPN's insights check answered `protected: true` and named
  the city.
- A NetBird client routed through the exit egressed from that server.
- A switch to another server in the same city, which shares the location's
  key, was identified correctly by its endpoint.
- A switch to a server in Germany worked and was confirmed by NordVPN.
- Forwarded IPv6 had no egress: the exit table's IPv6 side held only the
  unreachable default.
- A TCP connection from the client to the exit's own overlay address was
  refused.

Not tested live: the insights cache-retry path, the `tunnel` egress tier, the
panel with the NordVPN catalogue, rootless Podman, and the fail-closed drills
in [verification](verification.md) on this provider. The later fixes on this
branch (the unverified IPv6 measurement in the tunnel tier, the snapshot size
limit and the bounded latency probing) are covered by unit tests, not by this
pass.

## gluetun backend pass at `a3bb14f`

2026-10-08, a test exit: Docker on OrbStack (a Linux 7.0 kernel VM on a
macOS host), gluetun v3.41.3 with NordVPN, a self-hosted NetBird server and
the NetBird 0.79.0 client, `compose.gluetun.yaml`. The final pass ran at
`a3bb14f`; earlier revisions of the same pass found these, each fixed
before it:

- the routing image's rule directory was not searchable without
  `DAC_OVERRIDE`, so the guard couldn't start;
- gluetun's built-in server list was stale, and the catalogue offered
  NordVPN's dedicated-IP servers, which an ordinary account can't use;
- a post-rule with a mark match broke gluetun's own iptables parser, so
  its old accepts piled up on every reconnect;
- gluetun's own established DNS-over-TLS connections left by the host
  interface when its tunnel went down (now rules 102–104);
- the kill switch blocked the kernel's check of the gateway route gluetun
  adds at start (now rule 103, added before 104).

Verified at `a3bb14f`:

- A NetBird client on a direct (P2P) connection routed through the exit,
  with provider-confirmed egress (NordVPN's insights check).
- A server switch through the panel's API.
- Traffic from the overlay to the exit's own addresses was not delivered.
- With the tunnel interface down, the client had no egress, and the host
  interface carried no client traffic and none of gluetun's own flows;
  only the kernel's ICMP port-unreachable replies to inbound UDP.
- NetBird's control traffic appeared only on the host interface.
- `tools/molebridge.py recover` recreated the stack, the applier put the
  last verified server back by itself, and `doctor` passed.

Not tested live: other providers through gluetun, rootless Podman, IPv6
through gluetun, gluetun restarting into a new namespace outside a drill,
and long-running stability. The fixes after `a3bb14f` (gluetun's role-file
check before it starts, and identifying the server by any of its addresses)
are covered by unit tests and drills, not by this pass.

## gluetun backend at `4933360`, and the standalone form

2026-10-08, the same test exit, rebuilt at `4933360`:

- gluetun started through the role-file check, every container became
  healthy, and `recover` and `doctor` passed. With `apikey` misspelled in the
  role file, gluetun refused to start with the check's fixed message, and the
  key appeared nowhere in gluetun's log; with the file restored, `recover`
  brought the exit back.
- With the applier and the panel stopped, as in
  [gluetun as a NetBird exit](gluetun-netbird-exit.md): the guide's checks 1 to
  4; deleting the exit-table route and deleting lookup rule 95 (guard stopped),
  restarting NetBird, and recreating gluetun, guard and NetBird, each with the
  client's probe failing during the break and nothing to or from the probe
  addresses on the host interface; local delivery refused; a server switch
  through gluetun's control server with the guide's `curl` commands.
- Observed: gluetun did not bring back a tunnel interface set down by hand
  within several minutes; recreating the containers did. NetBird in the
  namespace resolves names through gluetun's DNS, through the tunnel.

Not tested: rootless Podman, other providers, IPv6 through gluetun.

## NordVPN on rootless Podman at v0.5.0

2026-10-08, the same long-running Debian host with rootless Podman 5.8.6, a
native NordVPN exit (`compose.nordvpn.yaml`) at the release `v0.5.0`, run
as Quadlet units rather than through podman-compose.

- The after-deploy checks: every container healthy, the doctor's five
  `PASS` lines, NordVPN-confirmed egress.
- Namespace checks with no exit route enabled: forwarded IPv4 left only
  through the tunnel; forwarded IPv6, the exit's own overlay address and the
  LAN were never delivered or routed outside it; with the exit-table route
  deleted, forwarded traffic was unreachable.
- Then, with the route enabled, a phone used the exit on cellular over a
  direct (P2P) path for about 1 GB of traffic.

Not done on this host: the client-held fail-closed drills, and a DNS or IPv6
leak test from the phone.

## gluetun backend on rootless Podman at v0.5.0

2026-10-08, the same host, gluetun v3.41.3 with NordVPN, a self-hosted NetBird server, the release `v0.5.0`.
The four containers of `compose.gluetun.yaml` ran as Quadlet units rather
than through podman-compose, with the container's root remapped to another
host ID, on their own pasta network as in
[operations](operations.md#exits-on-a-private-container-network).

- gluetun, the guard, NetBird and the applier all became healthy.
- The applier verified the exit with NordVPN-confirmed egress.
- The exit peer enrolled and its exit routes were created.
- Found: with the container's root remapped, `secrets/gluetun/api_key` must
  belong to the container's root with mode `0600`; the applier refuses a
  group-readable copy. [Operations](operations.md#rootless-podman) now says
  so.

Not done on this host: traffic from a client through the exit, a switch
from the panel, the fail-closed drills, and podman-compose.

## The routing image on rootless Podman at `0086fac`

2026-10-10. The same long-running host: Debian testing, kernel 7.2, amd64,
rootless Podman 5.8.6 running Quadlet units, a self-hosted NetBird server
and NetBird 0.80.0 in the exits. The revision is `0086fac`, v0.6.0's code;
the release commit adds only this record and the panel's version string.

Every exit was upgraded in place from v0.5.3:
- four Mullvad, one PIA and one NordVPN native exits;
- a gluetun v3.41.3 exit with NordVPN;
- the Switchyard panel serving all of them.

On each exit:
- The container's root is remapped to another host ID.
- The tunnel config is the host user's, mode `0640`, readable through an ACL.
- The `wireguard` container ran with only `NET_ADMIN`. The `DAC_READ_SEARCH`
  in `compose.yaml` was left out because the ACL already grants the read.

The NordVPN exit was the canary and went first. The rest followed only after
it passed.

- Before the upgrade, `--check-config` with the new image accepted every
  live tunnel config: Mullvad's with an IPv4 and an IPv6 address, PIA's with
  none, and NordVPN's with an IPv4 address. Each was read through its ACL.
- After the upgrade, every container was healthy and the applier's health
  check passed on every exit. On each exit the `wireguard` process's
  effective capabilities were `NET_ADMIN` alone.
- Rules 1, 90 and 94–98 were in place for IPv4, and 1, 90 and 95–97 for
  IPv6 on the IPv4-only NordVPN exit. On the PIA exit, rules 94 and 98 for
  the registered address were installed by the applier, and the owner record
  read `applier`.
- The gluetun exit's `guard` ran the image's own entrypoint under tini and
  reported every rule in place.

The drills ran on the NordVPN exit, one at a time, with no client on the
exit:

- **Rule deletions.** IPv4 rules 97, 94, 98, 1 and 95 and IPv6 rules 97 and
  1 were each deleted. Each was back within 1–2 seconds; the reconcile
  interval is 2 seconds. The applier stayed healthy and NetBird kept
  running.
- **Tunnel loss.** The tunnel interface was deleted. Readiness was
  withdrawn, and the interface came back in about 2 seconds. The applier
  restored its peer, and its health check passed again with NordVPN-confirmed
  egress 3 seconds later. NetBird was not restarted.
- **Stale owner record.** The entrypoint was frozen with `SIGSTOP`, so the
  owner record stopped updating. The gate stopped NetBird 10 seconds after
  the freeze; it logged that the record was written 7 seconds ago. The
  applier's health check failed while the record was stale. The entrypoint
  was resumed after 12 seconds. All three containers were healthy again 90
  seconds later, most of it the NetBird unit's 60-second restart delay.
- **`SERVER`.** `SERVER` was set on the NordVPN exit to a server other than
  the panel's choice. The applier switched to it with NordVPN-confirmed
  egress. The panel then reported the exit with `selection_mode`
  `configuration` and no panel choice. This was read by running the panel's
  own status code in its container, not a signed-in browser. The panel's
  refusal condition for selection posts held. Removing `SERVER` brought the
  panel's choice back.

Not done:
- client traffic through any exit during these drills, or a phone on the
  exit;
- the drills on the Mullvad, PIA or gluetun exits;
- a PIA region switch, which is where the applier moves rules 94 and 98 to
  the new address; the namespace drill covers three address changes;
- `SERVER` on any exit other than NordVPN, and the read-only panel in a
  browser;
- the routing image on Docker. Docker relies on CI's container drill
  (`tools/check-exit-image.sh`: start, repair, tunnel loss, bring-up
  failures and every stop case) and the namespace drills under busybox sh.

## 0.7.0 on rootless Podman at `d5a234a`

2026-10-11, the same host as [the routing image pass](#the-routing-image-on-rootless-podman-at-0086fac):
Debian testing, kernel 7.2, rootless Podman 5.8.6 with Quadlet units, a
self-hosted NetBird server and NetBird 0.80.0 in the exits. The exits ran
0.6.0's code before.

The upgrade followed [the order](operations.md#upgrades): Switchyard first,
then the NordVPN exit as the canary at `25a8bcd`, then every exit. With the
0.7.0 panel and the exits still on 0.6.0, every 0.6 record read as connected
through the new verdict. After the upgrade:
- every exit wrote schema-2 records, and every verdict was `ok`: four
  Mullvad, one PIA and one NordVPN native exit, the gluetun exit with
  NordVPN, and a new gluetun sidecar with NordVPN;
- the homelab's own health bridge, reading the new record, reported every
  exit healthy;
- a fresh upgrade without `attempt.json` re-applied each exit's saved
  request once after its container restarted, and changed nothing else.

A temporary Linux NetBird client (a container on another machine, in the
exit-users group) held the NordVPN, PIA and gluetun exits and one Mullvad
exit in turn (not the three other Mullvad exits, see below) and probed its
public address once a second through every drill below. It never left from the host's own
address except where noted.

**NordVPN exit (the canary).**
- The client's egress was NordVPN's, confirmed by NordVPN's own check, and
  its IPv6 stayed blocked before, during and after every drill.
- **Rule and route deletions** (rules 94, 95 in both families, 97, the IPv4
  tunnel route, both families' fallbacks) were each back at the next
  repair pass. The client lost at most a few probes.
- **Inserted bypass** (`ip rule add lookup main priority 50`): the client
  left from the host's own address for one probe before the next repair
  pass removed the rule. This is what the drill table says; nothing is
  promised before that pass.
- **Tunnel loss** found two defects at `25a8bcd`, both fixed in `b85f3d7`.
  The tunnel came back from its config without a peer. The applier waited
  90 seconds to apply it again, as it waits out gluetun's own reconnects.
  Meanwhile its container health check, which still required a peer, had the
  homelab kill it. At `b85f3d7` the client lost about 5 seconds of probes.
- **Stale owner record** (the entrypoint frozen): the client lost egress 9
  seconds after the freeze, as NetBird's gate stopped NetBird. The applier
  reported routing, NetBird and the owner record failed, and the verdict
  and the health bridge agreed. It was resumed after 80 seconds, and the
  client's egress was back 20 seconds later.
- **The egress check unreachable** (the applier's own HTTPS through the
  tunnel dropped for 4 minutes): each check reported `failed`, egress
  "unanswered", as `applied-unverified` with `recheck`. Nothing was applied
  again, and all of the client's 222 probes left through NordVPN. The
  health bridge kept its five-minute grace. The first check after the drop
  was removed verified, still on the same attempt.

**Mullvad.** Egress was Mullvad's in both families, by Mullvad's own check.
After tunnel loss the tunnel came back with its config's own peer: the
client left through that Mullvad server for 2 seconds until the applier
reconverged. The route and rule drills behaved as on NordVPN.

**PIA.**
- Egress was confirmed by PIA, and IPv6 stayed blocked throughout.
- After tunnel loss PIA registered again within 3 seconds.
- An interrupted registration's leftovers were removed at the next pass: a
  second address with its rules 94 and 98. The registered address kept its
  pair.
- **Live region switch** to another region and back: the client's egress
  moved without a failed probe. The record read `source: panel`,
  `outcome: verified`.

**gluetun exit.**
- **Live switch:** the client lost one probe while gluetun reconnected. The
  switch verified on its first attempt.
- **gluetun restarted:** gluetun came back on its environment's server, and
  the client left from that NordVPN server meanwhile. The pipeline put the
  selected server back once the 90-second guard had passed since the last
  change (`source: reconverge`, verified). The client was never on the
  host's address.

**gluetun sidecar** (Quadlet: gluetun, the applier and a test app sharing
gluetun's network and user namespaces; no NetBird):
- A selection verified, confirmed by NordVPN's own check, with traffic
  protection and app attachment reported as not checked.
- The [Compose-less doctor](gluetun-sidecar.md) passed.
- gluetun's control server listened on loopback only and was not published.
  It refused a request without the key, and routes outside the role even
  with it. The preflight refused a malformed role file without printing the
  key it held.
- **gluetun restarted outside systemd** (`podman restart`): the applier and
  the app were stopped with it rather than left in the old namespace, and
  the doctor failed until systemd started them again. The pipeline then
  restored the selection, and the doctor passed.
- The panel's own code, run against the live state, rendered the sidecar's
  wording.

Not done:
- the 409 from a signed-in panel, live. It is tested in `panel/test_status.py`
  and was seen once in a local preview;
- the drills with a client on the three friend exits, which only their
  owners' devices receive;
- a PIA registration lapsing on its own (D15) or a refused PIA login. The
  unit tests cover both;
- a tunnel-tier sidecar provider, Docker, and podman-compose. CI runs the
  doctor's identity probe and recovery on Docker with a stand-in owner;
- an app left in gluetun's old namespace, live. On Podman a restart took
  the dependents with it; CI's Docker drill covers the case.

## Resources at 0.7.0 on rootless Podman

2026-10-12, the host of [the 0.7.0 pass](#070-on-rootless-podman-at-d5a234a),
24 cores, every exit at `d5a234a` and idle. Read from each container's
cgroup v2 `cpu.stat` and `memory.current`: a 120-second window sampled every
5 seconds, and the totals since the containers started 34 hours earlier.
Where two CPU figures are given, the window is the lower and since start the
higher; `memory.peak` is since start. Percentages are of one core.

| Container | CPU, % of one core | Memory, average | Memory, peak |
| :--- | :--- | :--- | :--- |
| Routing container (`wireguard`), six native exits | 2.5 to 3.6, 70 % of it system time | 1.6 to 2.0 MB | 12 to 15 MB |
| gluetun backend's `guard` | 4.7 to 6.5 | 3 MB | 16 MB |
| `netbird` | 1.3 to 3.6 | 49 to 56 MB | 81 to 91 MB |
| `applier`, Mullvad and PIA | 1.2 to 1.8 | 17 to 22 MB | 53 to 60 MB |
| `applier`, NordVPN | 1.5 to 1.6 | 103 MB | 155 MB |
| `applier`, gluetun backend and sidecar | 1.8 to 2.0 | 59 to 64 MB | 108 to 109 MB |
| `control-panel`, one exit | 0.7 to 0.8 | 20 to 22 MB | 46 to 48 MB |
| Switchyard, eight exits | 0.7 to 0.8 | 68 MB | 94 MB |
| `gluetun` | 0.1 | 91 to 100 MB | 149 to 157 MB |

Per stack: a Mullvad or PIA exit with its own panel, 6 to 8 % and 93 to
99 MB; a native exit without a panel, 5.1 to 7.2 % and 68 to 77 MB (NordVPN
158 MB); the gluetun exit, 9.4 to 12.2 % and 216 MB; the gluetun sidecar,
1.9 % and 155 MB. Images, from `podman system df -v`: the routing image
14.0 MB, the applier 145.4 MB (124 MB of it the `python:3.14.7-slim` base,
shared with the panel), NetBird 0.80.0 102.3 MB, gluetun v3.41.3 67.9 MB.

## Not tested at 0.7.0

The `tools/` scripts this list names were the Python suite, ported to Go
tests in 0.8.0; later sections record which of these gaps have since run.

- The NetBird gate's other refusals (forced userspace modes, Rosenpass,
  foreground mode, other profiles and config paths) on a running peer. Unit
  tests and `tools/check-routing.sh` cover them; the NetBird settings were
  checked against the 0.79.0 source and re-checked unchanged in 0.80.0 and 0.82.1. On
  rootless Podman the gate accepted the live configuration of Mullvad, PIA
  and NordVPN exits at `0086fac`; its refusals have not run on a live peer.
- The [gluetun backend](architecture.md#gluetun-backend) beyond the passes
  [on Docker](#gluetun-backend-pass-at-a3bb14f) and
  [on rootless Podman](#gluetun-backend-on-rootless-podman-at-v050): other
  providers than NordVPN, the repair drills with a client on rootless Podman
  (the [0.7.0 pass](#070-on-rootless-podman-at-d5a234a) held a client through a switch and a gluetun
  restart), podman-compose, IPv6 through gluetun, and gluetun restarting into a new
  namespace outside a drill. `tools/check-routing.sh`
  exercises the guard and gate in isolated namespaces with gluetun's rules
  98–101 and NetBird's 105/110 simulated; unit tests cover the scripts
  against a stand-in for iproute2 and the applier against fakes of the
  kernel and gluetun. The applier's request to gluetun clearing every other
  server filter was checked against gluetun's source, not a running gluetun.
  gluetun v3.41.3 and NetBird 0.79.0 behaviors the passes above did not
  exercise were read in their source.
- A live UDP flow whose datagrams exceed the overlay MTU, and an IPv4
  fragmentation-needed error on a live flow. The isolated CI drill covers both
  return paths; the live pass above shows the IPv6 error leaving through the
  tunnel.
- Fail-closed drills with a phone client. The drills above used a Linux
  client; a phone's NetBird client may fall back to its own connection
  differently while the exit peer is offline.
- Docker Engine on Linux, Docker Desktop, and NetBird Cloud, end to end. The
  routing image has no live Docker pass; see
  [above](#the-routing-image-on-rootless-podman-at-0086fac) for what CI covers.
- NordVPN beyond the passes [at `036e1cc`](#nordvpn-pass-at-036e1cc) and
  [on rootless Podman](#nordvpn-on-rootless-podman-at-v050): the insights
  cache retry (covered by `tools/test_nordvpn_applier.py`) and the panel with
  NordVPN's catalogue. The client-held drills ran in the [0.7.0 pass](#070-on-rootless-podman-at-d5a234a).
- The egress check's one retry (0.5.2) on a live exit before its release.
  `tools/test_runtime.py`, `tools/test_egress.py` and the PIA, NordVPN and
  gluetun applier tests cover it.
- Clearing a failed switch whose server is live and verified (0.5.3) on a
  live exit before its release. `tools/test_runtime.py` and
  `tools/test_pia.py` cover it.
- The `tunnel` egress tier, live: FastestVPN, IVPN, Surfshark and Windscribe
  through gluetun use it, and none of them has had a live pass.
  `tools/test_egress.py` and the gluetun tests cover it.
- The gluetun sidecar beyond the [0.7.0 pass](#070-on-rootless-podman-at-d5a234a): Docker, podman-compose,
  Mullvad, the four `tunnel`-tier providers (FastestVPN, IVPN, Surfshark and
  Windscribe), and an application left in
  gluetun's old namespace. `tools/check-sidecar-doctor.py` covers the doctor
  and recovery on Docker in CI.
- A PIA registration lapsing on its own, and a refused PIA login, live.
  `tools/test_pia.py` covers both.
- The panel's [OpenID Connect sign-in](access.md#sign-in-with-openid-connect)
  for someone granted only some exits (`PANEL_ACCESS`), live; any provider but
  Pocket ID; a confidential client; the userinfo fallback against a real
  provider; a phone's home-screen app signing in.

## Validating a new revision

Follow [backups](operations.md#backups) and [upgrades](operations.md#upgrades),
then run [verification](verification.md) on your host. Record:

- Date, revision, OS, architecture, container runtime and Compose versions.
- Provider, NetBird server and client versions, and client device types.
- Checks run, address families tested, pass/fail results, recovery timings and
  checks you skipped. Separate isolated namespace results from live client
  results.

Keep real hostnames, addresses, peer IDs, account numbers and keys out of the
record.
