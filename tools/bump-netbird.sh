#!/bin/sh
# Moves the NetBird client pin to another release: NETBIRD_VERSION and
# NETBIRD_SOURCE_SHA256 in the Dockerfile, the archive URL above them, the
# version tools/check-image.sh expects, and NETBIRD_GO_UPGRADES, from which it
# drops every module the new release's go.mod already has at that version or
# newer (or no longer has). The image builds the client from the release tag's
# source archive; NetBird publishes no checksum for that archive, so the hash is
# the one this script computes, which the pull request carries for review. The
# archive is checked for the client's sources and the license files the
# Dockerfile copies, so a pin that cannot build is never written.
#
#   sh tools/bump-netbird.sh            the newest stable release
#   sh tools/bump-netbird.sh 0.85.0     that release
#
# Prints the version it pinned, or nothing when the pin is already there; the
# upgrades it dropped go to stderr. The checks written against NetBird's source
# are not read by this script: see CONTRIBUTING.md ("Updating NetBird"), which
# the pull request lists. Needs curl, sha256sum, tar, sort -V and, without an
# argument, the GitHub API.
set -eu

cd "$(dirname "$0")/.."

current=$(sed -n 's/^ARG NETBIRD_VERSION=//p' Dockerfile)
[ -n "$current" ] || { echo "no ARG NETBIRD_VERSION in the Dockerfile" >&2; exit 1; }
grep -q '^ARG NETBIRD_GO_UPGRADES="[^"]*"$' Dockerfile ||
    { echo "no ARG NETBIRD_GO_UPGRADES=\"...\" in the Dockerfile" >&2; exit 1; }
upgrades=$(sed -n 's/^ARG NETBIRD_GO_UPGRADES="\(.*\)"$/\1/p' Dockerfile)

version=${1:-}
if [ -z "$version" ]; then
    # releases/latest is the newest release that is neither a draft nor a
    # pre-release.
    tag=$(curl -fsSL ${GH_TOKEN:+-H "Authorization: Bearer $GH_TOKEN"} \
        https://api.github.com/repos/netbirdio/netbird/releases/latest |
        sed -n 's/^  "tag_name": "\(.*\)",$/\1/p')
    version=${tag#v}
fi
case "$version" in
    ""|*[!0-9.]*|.*|*.|*..*) echo "not a stable NetBird version: '$version'" >&2; exit 1 ;;
esac

[ "$version" = "$current" ] && exit 0
newest=$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -n 1)
if [ "$newest" = "$current" ] && [ -z "${1:-}" ]; then
    # The newest stable release is older than the pin: nothing to propose.
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="$work/netbird-$version.tar.gz"
curl -fsSL -o "$archive" "https://github.com/netbirdio/netbird/archive/refs/tags/v$version.tar.gz"
sha=$(sha256sum "$archive" | cut -d' ' -f1)

# The members the Dockerfile builds from and copies.
tar -tzf "$archive" > "$work/members"
for member in go.mod client/main.go LICENSE LICENSES/AGPL-3.0.txt LICENSES/BSD-3-Clause.txt LICENSES/REUSE.toml; do
    grep -qx "netbird-$version/$member" "$work/members" ||
        { echo "the v$version source archive has no $member" >&2; exit 1; }
done
tar -xzOf "$archive" "netbird-$version/go.mod" > "$work/go.mod"

# Keep an upgrade only while the release's go.mod requires the module at a
# lower version; the Dockerfile refuses any other.
kept=
for want in $upgrades; do
    mod=${want%@*}
    ver=${want#*@}
    have=$(awk -v m="$mod" '($1 == m && $2 ~ /^v/) { print $2; exit } ($1 == "require" && $2 == m) { print $3; exit }' "$work/go.mod")
    if [ -z "$have" ]; then
        echo "dropped $want: NetBird $version does not require $mod" >&2
        continue
    fi
    if [ "$(printf '%s\n%s\n' "$have" "$ver" | sort -V | tail -n 1)" = "$have" ]; then
        echo "dropped $want: NetBird $version requires $mod $have" >&2
        continue
    fi
    kept="${kept:+$kept }$want"
done

sed -i \
    -e "s|^ARG NETBIRD_VERSION=.*|ARG NETBIRD_VERSION=$version|" \
    -e "s|^ARG NETBIRD_SOURCE_SHA256=.*|ARG NETBIRD_SOURCE_SHA256=$sha|" \
    -e "s|^ARG NETBIRD_GO_UPGRADES=.*|ARG NETBIRD_GO_UPGRADES=\"$kept\"|" \
    -e "s|netbirdio/netbird/archive/refs/tags/v[0-9.]*\.tar\.gz|netbirdio/netbird/archive/refs/tags/v$version.tar.gz|" \
    Dockerfile
sed -i "s|^netbird_version=\${NETBIRD_VERSION:-[0-9.]*}|netbird_version=\${NETBIRD_VERSION:-$version}|" tools/check-image.sh

grep -qx "ARG NETBIRD_VERSION=$version" Dockerfile &&
    grep -qx "ARG NETBIRD_SOURCE_SHA256=$sha" Dockerfile &&
    grep -qx "ARG NETBIRD_GO_UPGRADES=\"$kept\"" Dockerfile &&
    grep -q "netbirdio/netbird/archive/refs/tags/v$version.tar.gz" Dockerfile &&
    grep -qx "netbird_version=\${NETBIRD_VERSION:-$version}" tools/check-image.sh ||
    { echo "the pin was not rewritten as expected" >&2; exit 1; }
echo "$version"
