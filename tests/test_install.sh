#!/bin/bash
# Installer test: boots Debian 13 with systemd in a container, installs the box the way get.sh does (install.sh),
# puts two virtual ports into the filtering bridge and checks filtering, the web interface and fail-open
# (tests/install_checks.sh, run inside). Then installs again over it, like an update, and checks again.
#
# Usage: sudo tests/test_install.sh path/to/wsa-guard path/to/wsa-dns      (needs docker)
set -euo pipefail
GUARD=$(readlink -f "${1:?usage: test_install.sh WSA_GUARD WSA_DNS}")
DNS=$(readlink -f "${2:?usage: test_install.sh WSA_GUARD WSA_DNS}")
REPO=$(cd "$(dirname "$0")/.." && pwd)
C=wsa-install-test
IMG=wsa-install-test:trixie

cleanup() { docker rm -f "$C" >/dev/null 2>&1 || true; }
on_exit() {
  local rc=$?
  if [ "$rc" != 0 ] && docker inspect "$C" >/dev/null 2>&1; then
    echo "==> Failed: the box's log (last 80 lines)"
    docker exec "$C" journalctl --no-pager -n 80 2>/dev/null || true
  fi
  cleanup
}
trap on_exit EXIT
cleanup

echo "==> Debian 13 image with systemd (plus test tools: a DNS server for the simulated upstream, dig)"
docker build -q -t "$IMG" - >/dev/null <<'EOF'
FROM debian:trixie
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      systemd systemd-sysv udev dbus kmod iproute2 dnsmasq-base bind9-dnsutils curl ca-certificates sudo ifupdown iputils-ping \
    && apt-get clean
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF

# The box's kernel modules come from the host (a container shares its kernel).
mods=()
[ -d /lib/modules ] && mods=(-v /lib/modules:/lib/modules:ro)
for m in br_netfilter nf_conntrack nf_conntrack_netlink nfnetlink_queue nf_tables bridge veth; do
  modprobe "$m" 2>/dev/null || true
done
docker run -d --name "$C" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock "${mods[@]}" "$IMG" >/dev/null
for _ in $(seq 1 60); do
  s=$(docker exec "$C" systemctl is-system-running 2>/dev/null || true)
  case $s in running|degraded) break ;; esac
  sleep 1
done
echo "    systemd: $s"
if [ ! -d /lib/modules ]; then
  # (a development machine whose kernel has these built in and no /lib/modules: let modprobe find them)
  docker exec "$C" bash -c 'd=/lib/modules/$(uname -r); mkdir -p $d
    printf "kernel/net/%s.ko\n" bridge/br_netfilter netfilter/nf_conntrack netfilter/nf_conntrack_netlink > $d/modules.builtin
    depmod 2>/dev/null || true'
fi

echo "==> Copying the source (as get.sh would download it) and the two programs"
docker exec "$C" mkdir -p /src
(cd "$REPO" && git ls-files -z | tar --null -T - -cf -) | docker exec -i "$C" tar -xf - -C /src
docker cp "$GUARD" "$C:/src/wsa-guard"
docker cp "$DNS" "$C:/src/wsa-dns"
# (behind an HTTPS-inspecting proxy, WSA_TEST_CA names its CA so pip and curl can still verify certificates)
envs=(-e WSA_SRC=/src -e WSA_BRANCH=test)
if [ -n "${WSA_TEST_CA:-}" ]; then
  docker cp "$WSA_TEST_CA" "$C:/root/test-ca.pem"
  envs+=(-e PIP_CERT=/root/test-ca.pem -e CURL_CA_BUNDLE=/root/test-ca.pem)
fi

echo "==> install.sh (first install)"
docker exec "${envs[@]}" "$C" bash /src/install.sh

echo "==> Checks"
docker exec "$C" bash /src/tests/install_checks.sh first

echo "==> install.sh again (an update over a configured box)"
docker exec "${envs[@]}" "$C" bash /src/install.sh >/dev/null
docker exec "$C" bash /src/tests/install_checks.sh again

echo "==> A broken update goes back to the previous version by itself"
docker exec "$C" bash -c 'rm -rf /src-bad && cp -a /src /src-bad && echo "this is not python(" >> /src-bad/blockpage/blockpage.py'
bad_envs=("${envs[@]/WSA_SRC=\/src/WSA_SRC=/src-bad}")
if docker exec "${bad_envs[@]}" "$C" bash /src-bad/install.sh >/tmp/wsa-bad-update.log 2>&1; then
  echo "FAIL the broken update was reported as installed"; exit 1
fi
grep -q "going back to the previous version" /tmp/wsa-bad-update.log \
  || { tail -30 /tmp/wsa-bad-update.log; echo "FAIL no rollback"; exit 1; }
echo "ok   the broken update was refused and rolled back"
docker exec "$C" bash -c '! grep -q "not python(" /usr/local/lib/wsa/blockpage.py' \
  || { echo "FAIL the broken file is still installed"; exit 1; }
echo "ok   the previous block page is back"
# going back restarts the web interface a few seconds later (systemd-run --on-active=3): wait for that first
docker exec "$C" bash -c 'for _ in $(seq 60); do
    systemctl list-units --all --no-legend "run-*" | grep -q . || break; sleep 1; done
  for _ in $(seq 30); do python3 -c "import socket; socket.create_connection((\"127.0.0.1\", 8443), 2)" 2>/dev/null && break; sleep 1; done'
docker exec "$C" bash /src/tests/install_checks.sh again
docker exec "$C" bash -c 'wsa-backup list' | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["versions"]) >= 2, d; print("ok   previous versions kept:", len(d["versions"]))'

echo "==> A two-port box: the management port joins the bridge and its address moves onto it"
docker exec "$C" bash /src/tests/install_twoport.sh
