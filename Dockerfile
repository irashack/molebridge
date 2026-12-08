# syntax=docker/dockerfile:1
#
# The two Molebridge images, from one build: the default target is
# ghcr.io/irashack/molebridge, the molebridge binary (every role) and the pinned
# NetBird client; `--target core` is ghcr.io/irashack/molebridge-core, the same
# binary without NetBird, for the sidecars. Roles are chosen by argument, never
# guessed from the environment (docs/architecture.md).
#
# Base images are pinned by tag and by the multi-arch index digest. Rebuild
# deliberately when one changes, then run docs/verification.md.

# Stage 1: the binary. The build runs on the builder's own architecture and
# cross-compiles for the target, so the arm64 image needs no emulation.
# golang:1.27.4-alpine, index digest read with `docker buildx imagetools inspect`.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS=linux
ARG TARGETARCH
# The release the binary reports (`molebridge version`, `status`, the first log
# lines). The release workflow passes the candidate tag; tools/check-reproducible.sh
# builds with the same flags.
ARG VERSION=dev
# Build tags: empty for every release. `drill` only for the drill image
# (.github/workflows/drill-image.yml), which adds the hooks the drills need
# (MOLEBRIDGE_DRILL_*); it is never released.
ARG GO_TAGS=
WORKDIR /src
# The build context is the allowlist in Dockerfile.dockerignore (Go sources, vendor/,
# embedded assets). vendor/ is used when the module has dependencies; a module
# with none builds with -mod=vendor as well.
COPY . .
RUN set -eu; \
    case "$VERSION" in \
      ""|*[!0-9A-Za-z.+-]*) echo "VERSION must be a tag such as v0.10.0-rc.1, not '$VERSION'" >&2; exit 1 ;; \
    esac; \
    case "$GO_TAGS" in ""|drill) ;; *) echo "GO_TAGS must be empty or drill, not '$GO_TAGS'" >&2; exit 1 ;; esac; \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOTOOLCHAIN=local GOFLAGS=-mod=vendor \
    go build -trimpath -buildvcs=false -tags "$GO_TAGS" -ldflags="-s -w -X main.version=$VERSION" -o /out/molebridge ./cmd/molebridge

# Stage 2: the NetBird client, built from the source of the pinned release
# with the release's own flags (its .goreleaser.yaml `netbird` build), so the
# Go modules it bundles can be moved past known vulnerabilities before NetBird
# moves them itself. The source is the release tag's GitHub archive,
#   https://github.com/netbirdio/netbird/archive/refs/tags/v0.85.0.tar.gz
# checked against the SHA-256 committed here. NETBIRD_GO_UPGRADES lists the
# modules raised above the release's go.mod, each `module@version`: every one
# must be below that version in the release (a stale entry fails the build) and
# must be in the binary at that version afterwards. Update the version, the
# hash and the list together: `sh tools/bump-netbird.sh` does, and drops the
# upgrades a new release already carries.
# golang:1.27.4-alpine, the same image as stage 1.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS netbird
ARG TARGETARCH
ARG NETBIRD_VERSION=0.85.0
ARG NETBIRD_SOURCE_SHA256=3ba36721ce69ccba261ee0b977eb75e75536328dbfdf2d58c1cc8b1ecc7575f9
ARG NETBIRD_GO_UPGRADES="github.com/pion/dtls/v3@v3.1.14 github.com/klauspost/compress@v1.20.2 github.com/gopacket/gopacket@v1.7.2"
WORKDIR /netbird
RUN set -eu; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; esac; \
    archive="netbird-${NETBIRD_VERSION}.tar.gz"; \
    wget -q -O "$archive" "https://github.com/netbirdio/netbird/archive/refs/tags/v${NETBIRD_VERSION}.tar.gz"; \
    echo "${NETBIRD_SOURCE_SHA256}  ${archive}" | sha256sum -c -; \
    tar -xzf "$archive"; \
    mv "netbird-${NETBIRD_VERSION}" src; \
    rm "$archive"; \
    cd src; \
    export GOTOOLCHAIN=local; \
    for want in $NETBIRD_GO_UPGRADES; do \
      mod="${want%@*}"; ver="${want#*@}"; \
      have=$(go list -m -f '{{.Version}}' "$mod"); \
      if [ "$(printf '%s\n%s\n' "$have" "$ver" | sort -V | tail -n 1)" = "$have" ]; then \
        echo "NetBird $NETBIRD_VERSION already has $mod $have: drop $want from NETBIRD_GO_UPGRADES" >&2; exit 1; \
      fi; \
      go get "$want"; \
    done; \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" \
    go build -trimpath -buildvcs=false -tags load_wgnt_from_rsrc \
      -ldflags="-s -w -X github.com/netbirdio/netbird/version.version=${NETBIRD_VERSION}" \
      -o /netbird/netbird ./client; \
    go version -m /netbird/netbird > /netbird/buildinfo; \
    for want in $NETBIRD_GO_UPGRADES; do \
      awk -v m="${want%@*}" -v v="${want#*@}" '$1 == "dep" && $2 == m && $3 == v { found = 1 } END { exit !found }' /netbird/buildinfo || \
        { echo "the NetBird client does not bundle $want" >&2; exit 1; }; \
    done; \
    cp LICENSE /netbird/LICENSE; \
    mkdir /netbird/LICENSES; \
    cp LICENSES/AGPL-3.0.txt LICENSES/BSD-3-Clause.txt LICENSES/REUSE.toml /netbird/LICENSES/; \
    cd /netbird; \
    rm -rf src buildinfo; \
    chmod 0755 netbird; \
    find LICENSE LICENSES -type d -exec chmod 0755 '{}' +; \
    find LICENSE LICENSES -type f -exec chmod 0644 '{}' +

# Stage 3: molebridge-core. Alpine, the CA bundle and the binary. A NetBird
# exit started from it refuses at once and names the image with NetBird.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS core
LABEL org.opencontainers.image.title="Molebridge core" \
      org.opencontainers.image.description="Molebridge without NetBird: the tunnel sidecars and the Switchyard panel" \
      org.opencontainers.image.source="https://github.com/irashack/molebridge" \
      org.opencontainers.image.licenses="MIT"
# Tools come from the pinned base image's signed Alpine repositories. busybox
# stays for `docker exec` diagnostics; the binary never starts a shell.
# `apk upgrade` takes the branch's security fixes that the pinned base image
# predates (zlib 1.4-r0 for CVE-2026-4738 is in v3.24 but not in alpine:3.24.4),
# so a rebuild picks them up without waiting for the next point image.
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates \
 && install -d -m 0755 -o 0 -g 0 /usr/share/licenses/molebridge
COPY --from=build --chown=0:0 --chmod=0755 /out/molebridge /usr/local/bin/molebridge
COPY --chown=0:0 --chmod=0644 LICENSE THIRD_PARTY.md /usr/share/licenses/molebridge/
COPY --chown=0:0 --chmod=0644 internal/applier/PIA-CA-LICENSE.txt /usr/share/licenses/molebridge/PIA-CA-LICENSE.txt
COPY --chown=0:0 --chmod=0644 panel/static/JetBrainsMono-OFL.txt /usr/share/licenses/molebridge/JetBrainsMono-OFL.txt
ENTRYPOINT ["/usr/local/bin/molebridge"]

# Stage 4: the image with NetBird, the default target: molebridge-core and
# the pinned NetBird client.
FROM core
LABEL org.opencontainers.image.title="Molebridge" \
      org.opencontainers.image.description="Exit-node supervisor, routing contract and Switchyard panel for a NetBird overlay" \
      org.opencontainers.image.licenses="MIT AND BSD-3-Clause"
COPY --from=netbird --chown=0:0 --chmod=0755 /netbird/netbird /usr/local/bin/netbird
# License notices travel with the binaries (THIRD_PARTY.md lists every
# component; the NetBird client is BSD-3-Clause). The directory is made here
# because COPY --chmod would create it with a file's mode.
RUN install -d -m 0755 -o 0 -g 0 /usr/share/licenses/netbird
COPY --from=netbird --chown=0:0 /netbird/LICENSE /usr/share/licenses/netbird/LICENSE
COPY --from=netbird --chown=0:0 /netbird/LICENSES/ /usr/share/licenses/netbird/LICENSES/
