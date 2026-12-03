#!/bin/bash
# Bootstrap installer. Start from a clean, minimal Debian 13 (trixie) x86-64 install, then run as root:
#
#   wget -qO- https://raw.githubusercontent.com/RusTus/cynthology-wsa/main/get.sh | bash          (as root; or "| sudo bash" from a user with sudo)
#
# Options (environment variables):
#   WSA_BRANCH=main   install from this branch (default main)
#   WSA_FORCE=1       try on something other than Debian 13
#
# Development builds are NOT signed yet. Signed releases come with the release-signing key.
set -euo pipefail

REPO="RusTus/cynthology-wsa"
BRANCH="${WSA_BRANCH:-main}"
die() { echo "Error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root:  wget -qO- https://raw.githubusercontent.com/$REPO/main/get.sh | sudo bash"
[ "$(uname -m)" = x86_64 ] || die "needs an x86-64 (amd64) machine."
# shellcheck disable=SC1091
. /etc/os-release
if [ "${ID:-}" != debian ] || [ "${VERSION_ID:-}" != 13 ]; then
  echo "Built for a clean Debian 13 (trixie). This system is: ${PRETTY_NAME:-unknown}."
  [ "${WSA_FORCE:-0}" = 1 ] || die "set WSA_FORCE=1 to try anyway."
fi
printf '%s' "$BRANCH" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$' \
  && case "$BRANCH" in *..*|*//*|*/) false ;; esac || die "not a valid branch name: $BRANCH"

command -v curl >/dev/null || { apt-get update -q && apt-get install -y -q curl ca-certificates; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "==> Downloading $REPO ($BRANCH)"
curl -fsSL --retry 3 "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" \
  | tar xz -C "$tmp" --strip-components=1 || die "download failed"

echo "==> Downloading the programs (development build)"
base="https://github.com/$REPO/releases/download/dev"
for b in wsa-guard wsa-dns; do
  curl -fsSL --retry 3 -o "$tmp/$b" "$base/$b-x86_64" || die "$b download failed"
  curl -fsSL --retry 3 -o "$tmp/$b.sha256" "$base/$b-x86_64.sha256" || die "$b checksum download failed"
  ( cd "$tmp" && echo "$(cut -d' ' -f1 "$b.sha256")  $b" | sha256sum -c --quiet ) \
    || die "$b download is corrupt (checksum mismatch)"
done

echo "Note: this is a development build - not signed."
WSA_SRC="$tmp" WSA_BRANCH="$BRANCH" bash "$tmp/install.sh"
