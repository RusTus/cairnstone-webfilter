#!/bin/bash
# Bootstrap installer. Start from a clean, minimal Debian 13 (trixie) x86-64 install, then run as root:
#
#   wget -qO- https://raw.githubusercontent.com/RusTus/cynthology-wsa/main/get.sh | bash          (as root; or "| sudo bash" from a user with sudo)
#
# Options (environment variables):
#   WSA_BRANCH=main   install from this branch (default main)
#   WSA_FORCE=1       try on something other than Debian 13
#   WSA_COMMIT=<sha>  install exactly this commit (the web interface's Update now passes the tested one)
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

# Which commit the branch is at now (shown in the report and on the Status page). If GitHub's API cannot be
# reached, the branch itself is downloaded and the commit is left unknown.
# WSA_COMMIT (set by the web interface's Update now): exactly that tested commit, whose programs must be the ones on offer.
want="${WSA_COMMIT:-}"
if [ -n "$want" ]; then
  printf '%s' "$want" | grep -Eq '^[0-9a-f]{40}$' || die "not a commit: $want"
  commit=$want
else
  commit=$(curl -fsSL --proto =https --tlsv1.2 --retry 2 -H 'Accept: application/vnd.github.sha' \
    "https://api.github.com/repos/$REPO/commits/$BRANCH" 2>/dev/null) || commit=""
  printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$' || commit=""
fi
echo "==> Downloading $REPO ($BRANCH${commit:+, ${commit:0:12}})"
curl -fsSL --proto =https --tlsv1.2 --retry 3 "https://codeload.github.com/$REPO/tar.gz/${commit:-refs/heads/$BRANCH}" \
  | tar xz -C "$tmp" --strip-components=1 || die "download failed"

echo "==> Downloading the programs (development build)"
base="https://github.com/$REPO/releases/download/dev"
for b in wsa-guard wsa-dns; do
  curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$tmp/$b" "$base/$b-x86_64" || die "$b download failed"
  curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$tmp/$b.sha256" "$base/$b-x86_64.sha256" || die "$b checksum download failed"
  ( cd "$tmp" && echo "$(cut -d' ' -f1 "$b.sha256")  $b" | sha256sum -c --quiet ) \
    || die "$b download is corrupt (checksum mismatch)"
  if [ -n "$want" ]; then
    got=$(curl -fsSL --proto =https --tlsv1.2 --retry 3 "$base/$b-x86_64.commit" 2>/dev/null | tr -d '[:space:]') || got=""
    [ "$got" = "$want" ] || die "the programs on offer are for another version (a newer one is being built). Nothing was changed; check for updates again in a few minutes."
  fi
done

echo "Note: this is a development build - not signed."
WSA_SRC="$tmp" WSA_BRANCH="$BRANCH" WSA_COMMIT="$commit" bash "$tmp/install.sh"
