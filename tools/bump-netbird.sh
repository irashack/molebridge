#!/bin/sh
# Moves the NetBird client pin to another release: NETBIRD_VERSION and both
# NETBIRD_SHA256_* hashes in the Dockerfile, the checksum URL above them, and
# the version tools/check-image.sh expects. The hashes are the linux_amd64 and
# linux_arm64 lines of the release's checksums file; each archive is then
# downloaded, hashed and checked for the license files the Dockerfile copies,
# so a pin that cannot build is never written.
#
#   sh tools/bump-netbird.sh            the newest stable release
#   sh tools/bump-netbird.sh 0.84.1     that release
#
# Prints the version it pinned, or nothing when the pin is already there.
# The checks written against NetBird's source are not read by this script:
# see CONTRIBUTING.md ("Updating NetBird"), which the pull request lists.
# Needs curl, sha256sum, tar and, without an argument, gh or the GitHub API.
set -eu

cd "$(dirname "$0")/.."

current=$(sed -n 's/^ARG NETBIRD_VERSION=//p' Dockerfile)
[ -n "$current" ] || { echo "no ARG NETBIRD_VERSION in the Dockerfile" >&2; exit 1; }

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

base="https://github.com/netbirdio/netbird/releases/download/v$version"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/checksums.txt" "$base/netbird_${version}_checksums.txt"

for arch in amd64 arm64; do
    archive="netbird_${version}_linux_${arch}.tar.gz"
    sha=$(awk -v f="$archive" '$2 == f { print $1 }' "$work/checksums.txt")
    case "$sha" in
        [0-9a-f]*) [ "${#sha}" -eq 64 ] || sha= ;;
        *) sha= ;;
    esac
    [ -n "$sha" ] || { echo "no sha256 for $archive in the checksums file" >&2; exit 1; }
    curl -fsSL -o "$work/$archive" "$base/$archive"
    echo "$sha  $work/$archive" | sha256sum -c - >/dev/null
    # The same members the Dockerfile extracts.
    tar -tzf "$work/$archive" > "$work/members"
    for member in netbird LICENSE LICENSES/AGPL-3.0.txt LICENSES/BSD-3-Clause.txt LICENSES/REUSE.toml; do
        grep -qx "$member" "$work/members" || { echo "$archive has no $member" >&2; exit 1; }
    done
    eval "sha_$arch=\$sha"
done

# shellcheck disable=SC2154 # set by the eval above
sed -i \
    -e "s|^ARG NETBIRD_VERSION=.*|ARG NETBIRD_VERSION=$version|" \
    -e "s|^ARG NETBIRD_SHA256_AMD64=.*|ARG NETBIRD_SHA256_AMD64=$sha_amd64|" \
    -e "s|^ARG NETBIRD_SHA256_ARM64=.*|ARG NETBIRD_SHA256_ARM64=$sha_arm64|" \
    -e "s|releases/download/v[0-9.]*/netbird_[0-9.]*_checksums.txt|releases/download/v$version/netbird_${version}_checksums.txt|" \
    Dockerfile
sed -i "s|^netbird_version=\${NETBIRD_VERSION:-[0-9.]*}|netbird_version=\${NETBIRD_VERSION:-$version}|" tools/check-image.sh

grep -qx "ARG NETBIRD_VERSION=$version" Dockerfile &&
    grep -qx "ARG NETBIRD_SHA256_AMD64=$sha_amd64" Dockerfile &&
    grep -qx "ARG NETBIRD_SHA256_ARM64=$sha_arm64" Dockerfile &&
    grep -q "releases/download/v$version/netbird_${version}_checksums.txt" Dockerfile &&
    grep -qx "netbird_version=\${NETBIRD_VERSION:-$version}" tools/check-image.sh ||
    { echo "the pin was not rewritten as expected" >&2; exit 1; }
echo "$version"
