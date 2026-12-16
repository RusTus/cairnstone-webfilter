#!/bin/bash
# Installer, normally run by get.sh. Turns a minimal Debian 13 into a filter box.
# It never changes the network setup the current SSH session uses: the bridge is set up afterwards with
# `wsa-bridge apply`, which undoes itself unless confirmed.
# Hardware (bypass relays, watchdog) is never probed or enabled here - that is opt-in, in /etc/wsa/guard.toml.
set -euo pipefail

SRC="${WSA_SRC:-$(cd "$(dirname "$0")" && pwd)}"
die() { echo "Error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
for b in wsa-guard wsa-dns; do [ -f "$SRC/$b" ] || die "$b binary missing in $SRC"; done

# The screen: a title bar and one line per step (details in /var/log/wsa/install-*.log). get.sh has usually
# started it already; run on its own, the installer starts it here.
# shellcheck source=tools/wsa-ui.sh
. "$SRC/tools/wsa-ui.sh"
if [ -z "${WSA_UI_LOG:-}" ]; then
  UI_TOTAL=$(grep -c '^ *ui_step "' "$0" 2>/dev/null || echo 13)
  ui_banner "Installing from a local copy ($SRC)"
fi
ui_start

ui_step "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q -o Acquire::Retries=3 nftables iproute2 ethtool ca-certificates curl procps kmod udev kbd console-setup-linux iputils-ping \
  python3 python3-venv openssl osslsigncode wixl logrotate python3-fastapi python3-uvicorn python3-websockets python3-ldap3 python3-cryptography \
  certbot python3-certbot-dns-cloudflare python3-certbot-dns-rfc2136 suricata suricata-update publicsuffix
# the clock (Settings, Time): systemd's time client, unless another one (chrony, ntpsec) is already looking after it
if ! dpkg -s chrony >/dev/null 2>&1 && ! dpkg -s ntpsec >/dev/null 2>&1 && ! dpkg -s ntp >/dev/null 2>&1; then
  apt-get install -y -q systemd-timesyncd
fi

# An update: keep the version that is installed now, to go back to it if the new one does not start
snap=""
ui_step "Keeping the installed version to go back to"
if [ -x /usr/local/sbin/wsa-dns ] && [ -d /etc/wsa ]; then
  snap=$(python3 -I "$SRC/tools/wsa-backup" snapshot | sed -n 's/.*"id": "\([0-9-]*\)".*/\1/p') \
    || echo "Warning: could not keep a copy of the installed version." >&2
else
  ui_skip "new install"
fi

ui_step "Installing the filter, web interface and tools"
install -d -m 755 /etc/wsa /usr/local/lib/wsa /var/lib/wsa/lists /var/log/wsa /etc/sysctl.d /etc/modules-load.d \
  /etc/logrotate.d
# activity and the admin log are for root (the web interface) only, not every local account
chmod 750 /var/log/wsa
touch /var/log/wsa/admin.jsonl && chmod 600 /var/log/wsa/admin.jsonl
install -m 755 "$SRC/wsa-guard" /usr/local/sbin/wsa-guard
install -m 755 "$SRC/wsa-dns" /usr/local/sbin/wsa-dns
# the Windows agent the box hands out (Settings, Agent), when the update brought it
for a in amd64 arm64; do
  if [ -f "$SRC/wsa-agent-$a.exe" ]; then
    install -d -m 755 /usr/local/lib/wsa/agent
    install -m 644 "$SRC/wsa-agent-$a.exe" "/usr/local/lib/wsa/agent/wsa-agent-$a.exe"
    [ -f "$SRC/wsa-agent.version" ] && install -m 644 "$SRC/wsa-agent.version" /usr/local/lib/wsa/agent/version
  fi
done
if [ -f "$SRC/wsa-agent-mac" ]; then   # the Mac agent, for the box's Terminal install command
  install -d -m 755 /usr/local/lib/wsa/agent
  install -m 644 "$SRC/wsa-agent-mac" /usr/local/lib/wsa/agent/wsa-agent-mac
  if [ -f "$SRC/wsa-agent-mac.signing" ]; then
    install -m 644 "$SRC/wsa-agent-mac.signing" /usr/local/lib/wsa/agent/wsa-agent-mac.signing
  else
    rm -f /usr/local/lib/wsa/agent/wsa-agent-mac.signing
  fi
fi
install -m 644 "$SRC/systemd/wsa-dns.nft" /usr/local/lib/wsa/wsa-dns.nft
install -m 755 "$SRC/tools/wsa-ids-start" /usr/local/lib/wsa/ids-start
install -m 644 "$SRC/blockpage/blockpage.py" /usr/local/lib/wsa/blockpage.py
install -m 644 "$SRC/blockpage/texts.json" /usr/local/lib/wsa/blockpage-texts.json
install -m 644 "$SRC/systemd/wsa-dns.service" /etc/systemd/system/wsa-dns.service
install -m 644 "$SRC/systemd/wsa-blockpage.service" /etc/systemd/system/wsa-blockpage.service
rm -rf /usr/local/lib/wsa/web
install -d -m 755 /usr/local/lib/wsa/web/wsaweb /usr/local/lib/wsa/web/static /usr/local/lib/wsa/web/static/phone
install -m 644 "$SRC"/webui/wsaweb/*.py /usr/local/lib/wsa/web/wsaweb/
install -m 644 "$SRC"/webui/wsaweb/*.ps1 /usr/local/lib/wsa/web/wsaweb/
install -m 644 "$SRC"/webui/wsaweb/*.wxs /usr/local/lib/wsa/web/wsaweb/
install -d /usr/local/lib/wsa/web/elastic
install -m 644 "$SRC"/webui/elastic/* /usr/local/lib/wsa/web/elastic/
find "$SRC/webui/static" -maxdepth 1 -type f -exec install -m 644 {} /usr/local/lib/wsa/web/static/ \;
# the phone app (Settings, Phone app)
install -m 644 "$SRC"/webui/static/phone/* /usr/local/lib/wsa/web/static/phone/
# the browser extension's files (the box builds and signs it with its own address: Settings, Browser extension)
install -d -m 755 /usr/local/lib/wsa/web/extension/icons
install -m 644 "$SRC"/webui/extension/*.js* /usr/local/lib/wsa/web/extension/
install -m 644 "$SRC"/webui/extension/icons/*.png /usr/local/lib/wsa/web/extension/icons/
install -m 644 "$SRC/systemd/wsa-web.service" /etc/systemd/system/wsa-web.service
install -m 644 "$SRC/systemd/wsa-console.service" /etc/systemd/system/wsa-console.service
# the extension's away listener (only where an administrator turned it on: Settings, Browser extension)
install -m 644 "$SRC/systemd/wsa-away.service" /etc/systemd/system/wsa-away.service
ui_step "Setting up the assistant's Python library"
# The web UI runs in its own Python environment that still uses Debian's packages; it adds only the assistant's
# client library (pinned in webui/requirements-assistant.txt). Without it everything works except the assistant.
[ -x /usr/local/lib/wsa/venv/bin/python3 ] || python3 -m venv --system-site-packages /usr/local/lib/wsa/venv
/usr/local/lib/wsa/venv/bin/pip install -q --no-cache-dir --disable-pip-version-check \
  -r "$SRC/webui/requirements-assistant.txt" \
  || echo "Warning: could not install the assistant's client library (the assistant stays off; the rest works)." >&2
ui_step "Intrusion detection and virus scanner"
install -m 644 "$SRC/sense/wsasense.py" /usr/local/lib/wsa/wsasense.py
install -m 644 "$SRC/systemd/wsa-sense.service" /etc/systemd/system/wsa-sense.service
install -m 644 "$SRC/sense/wsaidentify.py" /usr/local/lib/wsa/wsaidentify.py
install -m 644 "$SRC/systemd/wsa-identify.service" /etc/systemd/system/wsa-identify.service
install -m 644 "$SRC/systemd/etc/modules-load-wsa.conf" /etc/modules-load.d/wsa.conf
install -m 644 "$SRC/systemd/etc/sysctl-wsa.conf" /etc/sysctl.d/90-wsa.conf
install -m 644 "$SRC/systemd/etc/logrotate-wsa" /etc/logrotate.d/wsa
install -d /etc/systemd/system/systemd-networkd-wait-online.service.d
install -m 644 "$SRC/systemd/etc/networkd-wait-online-wsa.conf" \
  /etc/systemd/system/systemd-networkd-wait-online.service.d/50-wsa.conf
# Intrusion detection (off until turned on in the web UI). Debian's own suricata.service would watch the
# management port with its default settings: keep it off; wsa-ids.service uses /etc/wsa/ids.yaml instead.
systemctl disable --now suricata.service >/dev/null 2>&1 || true
systemctl mask suricata.service >/dev/null 2>&1 || true
install -m 644 "$SRC/systemd/etc/ids.yaml" /etc/wsa/ids.yaml
[ -e /etc/wsa/ids.conf ] || printf '%s\n' '# Intrusion detection settings (Intrusions page of the web UI).' \
  'HOME_NET="[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"' > /etc/wsa/ids.conf
for u in wsa-ids.service wsa-ids-update.service wsa-ids-update.timer run-wsaflows.mount; do
  install -m 644 "$SRC/systemd/$u" "/etc/systemd/system/$u"
done
# Virus scanning (off until turned on in the web UI). ClamAV is installed without starting it (Debian would start
# it and download its database at once); it stays off, and the filter hands files to clamd only while
# /etc/wsa/scan.json says so. An update leaves it as the admin set it.
if ! dpkg -s clamav-daemon >/dev/null 2>&1 || ! dpkg -s clamav-freshclam >/dev/null 2>&1; then
  norc=""
  if [ ! -e /usr/sbin/policy-rc.d ]; then
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d && norc=1
  fi
  apt-get install -y -q -o Acquire::Retries=3 clamav-daemon clamav-freshclam \
    || echo "Warning: could not install ClamAV (virus scanning cannot be turned on; the rest works)." >&2
  [ -z "$norc" ] || rm -f /usr/sbin/policy-rc.d
fi
install -m 644 "$SRC/systemd/wsa-scan.path" /etc/systemd/system/wsa-scan.path
install -m 644 "$SRC/systemd/wsa-scan-start.service" /etc/systemd/system/wsa-scan-start.service
ui_step "Disk health and category list tools"
# Disk health on the Status page (smartctl, read-only, when the page asks). Without its recommended mail
# server, and without smartd's own background checks.
if ! dpkg -s smartmontools >/dev/null 2>&1; then
  apt-get install -y -q --no-install-recommends -o Acquire::Retries=3 smartmontools \
    || echo "Warning: could not install smartmontools (the Status page shows no disk health; the rest works)." >&2
  systemctl disable --now smartmontools.service smartd.service >/dev/null 2>&1 || true
fi
if ! grep -Eq '"on": *true' /etc/wsa/scan.json 2>/dev/null; then
  for u in wsa-scan.path clamav-daemon.socket clamav-daemon.service clamav-freshclam.service; do
    systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
else
  # turned on: the new watch, and start clamd now if its database is already in (an earlier watch could stop
  # for good before the whole database was in)
  systemctl daemon-reload
  systemctl reset-failed wsa-scan.path clamav-daemon.service clamav-freshclam.service >/dev/null 2>&1 || true
  systemctl enable --now clamav-freshclam.service >/dev/null 2>&1 || true
  systemctl restart wsa-scan.path >/dev/null 2>&1 || true
  systemctl start --no-block wsa-scan-start.service >/dev/null 2>&1 || true
fi
install -m 755 "$SRC/tools/wsa-lists" /usr/local/sbin/wsa-lists
install -m 644 "$SRC/systemd/wsa-lists.service" /etc/systemd/system/wsa-lists.service
install -m 644 "$SRC/systemd/wsa-lists.timer" /etc/systemd/system/wsa-lists.timer
[ -e /etc/wsa/lists.conf ] || install -m 644 "$SRC/systemd/etc/lists.conf" /etc/wsa/lists.conf
# (added later: the banks HTTPS inspection never decrypts)
grep -Eq '^#? *banking ' /etc/wsa/lists.conf || printf '\n# Banks: never decrypted by HTTPS inspection (not for blocking)\nbanking          ut1:bank\n' >> /etc/wsa/lists.conf
grep -Eq '^#? *newly_registered ' /etc/wsa/lists.conf || printf '\n# Sites registered in the last 7-10 days (about 2.8 million domains). Lists by smet.cz (https://smet.cz/nrd/,\n# CC BY 4.0) and WhoisDS via https://github.com/cenk/nrd. Uncomment both to use:\n#newly_registered https://smet.cz/nrd/data/7d.txt\n#newly_registered https://dl.cenk.app/nrd/nrd-last-10-days.txt\n' >> /etc/wsa/lists.conf
systemctl daemon-reload
install -m 755 "$SRC/tools/wsa-bridge" /usr/local/sbin/wsa-bridge
install -m 755 "$SRC/tools/wsa-loopcheck" /usr/local/sbin/wsa-loopcheck
install -m 755 "$SRC/tools/wsa-cert-deploy" /usr/local/sbin/wsa-cert-deploy
install -m 755 "$SRC/tools/wsa-acme-godaddy" /usr/local/sbin/wsa-acme-godaddy
install -m 755 "$SRC/tools/wsa-backup" /usr/local/sbin/wsa-backup
install -m 755 "$SRC/tools/wsa-report" /usr/local/sbin/wsa-report
install -m 755 "$SRC/tools/wsa-system" /usr/local/sbin/wsa-system
install -m 755 "$SRC/tools/wsa-console" /usr/local/sbin/wsa-console
# Settings, Updates (Update now): the same bootstrap as the install command, run outside the web interface
install -m 755 "$SRC/get.sh" /usr/local/sbin/wsa-update
install -m 644 "$SRC/tools/hardware-platforms.json" /usr/local/lib/wsa/hardware-platforms.json
install -m 644 "$SRC/dnsfilter/apps.json" /usr/local/lib/wsa/apps.json
install -m 644 "$SRC/dnsfilter/downloads.json" /usr/local/lib/wsa/downloads.json
install -m 644 "$SRC/systemd/wsa-backup.service" /etc/systemd/system/wsa-backup.service
install -m 644 "$SRC/systemd/wsa-backup.timer" /etc/systemd/system/wsa-backup.timer
install -m 644 "$SRC/systemd/wsa-netcheck.service" /etc/systemd/system/wsa-netcheck.service
install -m 644 "$SRC/systemd/wsa-gateway.service" /etc/systemd/system/wsa-gateway.service
install -m 644 "$SRC/systemd/wsa-netcheck.timer" /etc/systemd/system/wsa-netcheck.timer
install -d -m 700 /var/lib/wsa/backups /var/lib/wsa/rollback /var/lib/wsa/shots
ui_step "Accounts and hardware guard settings"
# who can sign in to the web interface: root, sudo and wsa-admin (administrators); wsa-viewer (help desk, read only)
for g in wsa-admin wsa-viewer; do getent group "$g" >/dev/null || groupadd --system "$g"; done
mkdir -p /etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt
install -m 644 "$SRC/tools/wsa-common.sh" /usr/local/lib/wsa/common.sh
install -m 644 "$SRC/systemd/wsa-guard.service" /etc/systemd/system/wsa-guard.service
# keep an existing config (the admin may have enabled hardware in it)
[ -e /etc/wsa/guard.toml ] || install -m 644 "$SRC/guard/guard.vm.toml" /etc/wsa/guard.toml
# (the health part of `check` fails until the bridge exists - only the config must be valid here)
check_out=$(/usr/local/sbin/wsa-guard --config /etc/wsa/guard.toml check 2>&1 || true)
case "$check_out" in *"config OK"*) ;; *) die "/etc/wsa/guard.toml is not valid: $check_out" ;; esac
commit=${WSA_COMMIT:-$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)}
printf 'branch=%s\ninstalled=%s\n' "${WSA_BRANCH:-local}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /etc/wsa/build
[ -z "$commit" ] || printf 'commit=%s\n' "$commit" >> /etc/wsa/build

ui_step "Detecting network ports"
# shellcheck source=tools/wsa-common.sh
. /usr/local/lib/wsa/common.sh
wsa_suggest_ports > /etc/wsa/ports.suggested
wsa_print_ports
mgmt_ip=$(ip -4 -o addr show dev "$(wsa_mgmt_iface)" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)

ui_step "Setting up the DNS filter"
modprobe br_netfilter
modprobe nf_conntrack
modprobe nf_conntrack_netlink || true
sysctl -q -p /etc/sysctl.d/90-wsa.conf
if [ ! -e /etc/wsa/filter.toml ]; then
  [ -n "$mgmt_ip" ] || die "no management IPv4 address found (needed for the block page)"
  # A new box starts in Audit only: nothing is blocked until the admin chooses Warn or Block (Policy page).
  sed -e "s/@BLOCK_IPV4@/$mgmt_ip/" -e '/^block_ipv4 = /a\
\
# Audit only: log what would be blocked, block nothing (Policy page, Mode).\
audit = true' "$SRC/dnsfilter/filter.default.toml" > /etc/wsa/filter.toml
  chmod 644 /etc/wsa/filter.toml
fi
# (added later: the newly registered sites list; used only once it is turned on in lists.conf)
grep -q '^category = "newly_registered"' /etc/wsa/filter.toml \
  || printf '\n[[list]]\ncategory = "newly_registered"\npath = "/var/lib/wsa/lists/newly_registered.txt"\n' >> /etc/wsa/filter.toml
check_out=$(/usr/local/sbin/wsa-dns --config /etc/wsa/filter.toml check 2>&1) \
  || die "/etc/wsa/filter.toml is not valid: $check_out"
ui_step "Downloading category lists"
/usr/local/sbin/wsa-lists update || echo "Warning: some lists did not download; the daily update will retry."
ui_step "Certificates for the block page and web interface"
# The web interface's own built-in certificate (its own key: the block page runs as a less trusted user and
# must not hold the key of the admin pages). Used until a Let's Encrypt or own certificate is set (Status page).
if [ ! -e /etc/wsa/web-builtin.pem ]; then
  ( umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Web filter" \
      -addext "subjectAltName=IP:${mgmt_ip:-127.0.0.1}" -keyout /etc/wsa/web-builtin.key \
      -out /etc/wsa/web-builtin.crt 2>/dev/null
    cat /etc/wsa/web-builtin.key /etc/wsa/web-builtin.crt > /etc/wsa/web-builtin.pem
    rm -f /etc/wsa/web-builtin.key /etc/wsa/web-builtin.crt )
fi
# older installs copied the block page's certificate (and key): give the web interface its own
if [ ! -e /etc/wsa/web.pem ] || cmp -s /etc/wsa/web.pem /etc/wsa/blockpage.pem; then
  install -m 600 /etc/wsa/web-builtin.pem /etc/wsa/web.pem
fi
# Self-signed certificate for the block page over HTTPS, for devices that are not inspected (browsers warn; inspected
# groups get the page with the inspection CA from the filter instead). Made again when the box's address changed.
bp_name=$(hostname -s 2>/dev/null || echo wsa)
if [ ! -e /etc/wsa/blockpage.pem ] || { [ -n "$mgmt_ip" ] && \
     ! openssl x509 -in /etc/wsa/blockpage.pem -noout -ext subjectAltName 2>/dev/null | grep -qw "IP Address:$mgmt_ip"; }; then
  ( umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$bp_name" \
      -addext "subjectAltName=DNS:$bp_name,IP:${mgmt_ip:-127.0.0.1}" -keyout /etc/wsa/blockpage.key \
      -out /etc/wsa/blockpage.crt 2>/dev/null
    cat /etc/wsa/blockpage.key /etc/wsa/blockpage.crt > /etc/wsa/blockpage.pem.new
    mv /etc/wsa/blockpage.pem.new /etc/wsa/blockpage.pem
    rm -f /etc/wsa/blockpage.key )
fi

ui_step "Starting services"
systemctl daemon-reload
systemctl enable --now wsa-lists.timer wsa-backup.timer wsa-netcheck.timer >/dev/null 2>&1
# gateway on a stick (only where an administrator turned it on): its rules follow the filter's, which may be new
if [ -e /etc/wsa/gateway.nft ]; then
  /usr/local/sbin/wsa-system gateway on >/dev/null 2>&1 || echo "Warning: could not reload the gateway rules." >&2
fi
# (restarted on the new code only when it is on)
systemctl try-restart wsa-away.service >/dev/null 2>&1 || true
# intrusion detection, when on, picks up its settings (ids.yaml: connection records to /run/wsaflows, a 32 MB
# memory-only area; older versions used a socket in /run/wsa-web)
systemctl enable --now run-wsaflows.mount >/dev/null 2>&1 || echo "Warning: could not set up /run/wsaflows." >&2
systemctl try-restart wsa-ids.service >/dev/null 2>&1 || true
SERVICES="wsa-dns wsa-blockpage wsa-guard wsa-web wsa-sense wsa-identify"
failed=""
for u in $SERVICES; do
  systemctl enable "$u.service" >/dev/null 2>&1
  systemctl restart "$u.service" || failed="$failed $u"
done
ui_step "Checking that everything stays up"
# still running a few seconds later (and not crashing and being restarted: a service that crashes at start is
# "active" for a moment after each automatic restart), and the web interface answers?
sleep 5
for u in $SERVICES; do
  case " $failed " in *" $u "*) ;; *)
    n=$(systemctl show -p NRestarts --value "$u.service" 2>/dev/null)
    { systemctl is-active -q "$u.service" && [ "${n:-0}" = 0 ]; } || failed="$failed $u" ;; esac
done
web_up=""
web_port=""  # Settings, Web interface can move it (wsa-system web-port); no file on a fresh install
[ -f /etc/wsa/web.env ] && web_port=$(sed -n 's/^WSA_WEB_PORT=\([0-9]*\).*/\1/p' /etc/wsa/web.env | tail -1)
web_port=${web_port:-8443}
for _ in $(seq 1 20); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$web_port") 2>/dev/null; then web_up=1; break; fi
  sleep 1
done
case " $failed " in *" wsa-web "*) ;; *) [ -n "$web_up" ] || failed="$failed wsa-web" ;; esac
if [ -n "$failed" ]; then
  for u in $failed; do journalctl -u "$u" -n 15 --no-pager 2>/dev/null | sed 's/^/    /' >&2 || true; done
  if [ -n "$snap" ]; then
    ui_end_step fail
    echo "Update failed (did not start:$failed): going back to the previous version" >&2
    ui_warn "Did not start:$failed - going back to the previous version"
    /usr/local/sbin/wsa-backup rollback "$snap" >/dev/null \
      || die "rolling back failed too - run: wsa-backup rollback $snap"
    die "this update did not start ($failed). The previous version is running again (nothing else changed).
       Details: journalctl -u ${failed# }"
  fi
  die "did not start:$failed - see: journalctl -u ${failed# }"
fi
# every network port keeps its name, tied to its hardware address: a card fitted later can renumber the PCI buses,
# which would rename the ports after it (enp2s0 becomes enp3s0) and leave the management port without its settings
/usr/local/sbin/wsa-system pin-ports >/dev/null || echo "Warning: could not keep the network ports' names (wsa-system pin-ports)." >&2
# the box's own screen on tty1: the web address for anyone at the box, and a menu for administrators
# (`wsa-console off` gives tty1 back to a plain login prompt, and is kept through updates). Not restarted here: it
# moves to the new code by itself once it is back on its status screen, so a shell open on it is not cut off.
if [ ! -e /etc/wsa/console-off ]; then
  /usr/local/sbin/wsa-console on || echo "Warning: could not start the screen on tty1 (wsa-console on)." >&2
fi
ui_done
ports=$(wsa_print_ports)
ui_summary_bar "Installed"
# a certificate of its own (Let's Encrypt or uploaded) in place of the built-in one: show its name, no warning
cert_name=""
if [ -e /etc/wsa/web.pem ] && ! cmp -s /etc/wsa/web.pem /etc/wsa/web-builtin.pem; then
  cert_name=$(openssl x509 -in /etc/wsa/web.pem -noout -ext subjectAltName 2>/dev/null \
    | grep -o 'DNS:[^,[:space:]]*' | head -n 1 | cut -d: -f2 || true)
fi
if [ -n "$cert_name" ]; then
  ui_kv "Web interface" "${C_BOLD}https://${cert_name}:${web_port}/${C_RESET}"
  ui_note "                       sign in as root or a member of the sudo group"
  ui_note "                       certificate for ${cert_name}; also at https://${mgmt_ip:-this-box}:${web_port}/ (the browser warns there)"
else
  ui_kv "Web interface" "${C_BOLD}https://${mgmt_ip:-this-box}:${web_port}/${C_RESET}"
  ui_note "                       sign in as root or a member of the sudo group"
  ui_note "                       self-signed certificate for now: the browser warns once"
fi
ui_kv "Block page" "http://${mgmt_ip:-this-box}/"
ui_kv "Version" "${WSA_BRANCH:-local}${commit:+ (${commit:0:12})}"
echo | ui_out
printf '%s\n' "$ports" | ui_out
echo | ui_out
if [ -d /sys/class/net/br0/bridge ]; then
  ui_kv "Bridge" "${C_GREEN}in place (filtering)${C_RESET}"
else
  printf '  %s%s The bridge is not set up yet: nothing is filtered until it is.%s\n\n' "$C_YELLOW" "$UI_WARNSIGN" "$C_RESET" | ui_out
  ui_kv "Next" "set up the filtering bridge, then keep it within 2 minutes:"
  ui_cmd "wsa-bridge apply"
  ui_cmd "wsa-bridge confirm"
  grep -qx 'two_port=yes' /etc/wsa/ports.suggested 2>/dev/null && \
    ui_note "                       two ports: the box keeps its address, which moves onto the bridge"
fi
ui_kv "Status" "wsa-bridge status"
ui_kv "Go back a version" "wsa-backup rollback"
ui_kv "Activity" "/var/log/wsa/dns.jsonl, /var/log/wsa/flows.jsonl"
ui_kv "This install's log" "$UI_LOG"
echo | ui_out
