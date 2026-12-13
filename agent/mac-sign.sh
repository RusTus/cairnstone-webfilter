#!/bin/sh
# Signs the Mac agent with our one fixed certificate (CN "Cairnstone Agent"), so macOS keeps the Screen Recording
# permission across updates and the agent takes only updates signed the same way. Run by CI on a Mac; the .p12 comes
# from a CI secret and never from the repository.  Usage: mac-sign.sh FILE CERT.p12 PASSWORD
set -eu
f=$1 p12=$2 pw=$3
kc="${RUNNER_TEMP:-/tmp}/cairnstone-sign.keychain-db"
kpw=$(uuidgen)
security delete-keychain "$kc" 2>/dev/null || true
security create-keychain -p "$kpw" "$kc"
old=$(security list-keychains -d user | tr -d '"' | tr '\n' ' ')
trap 'security list-keychains -d user -s $old; security delete-keychain "$kc" 2>/dev/null || true' EXIT
security set-keychain-settings -lut 600 "$kc"
security unlock-keychain -p "$kpw" "$kc"
security import "$p12" -k "$kc" -P "$pw" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kpw" "$kc" >/dev/null
security list-keychains -d user -s "$kc" $old
id=$(security find-certificate -c "Cairnstone Agent" -Z "$kc" | awk '/SHA-1 hash:/ {print $3; exit}')
[ -n "$id" ] || { echo "no certificate named Cairnstone Agent in the .p12" >&2; exit 1; }
codesign --force --sign "$id" --keychain "$kc" --identifier com.cairnstone.agent --timestamp=none "$f"
codesign -d -r- "$f"
