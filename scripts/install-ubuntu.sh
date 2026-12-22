#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root' >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y openvpn easy-rsa iproute2 nftables ca-certificates
install -d -m 0755 /etc/ovpn-multitenant /etc/ovpn-multitenant/environments
install -d -m 0700 /var/lib/ovpn-multitenant /etc/openvpn/easy-rsa
install -m 0600 "$ROOT/config/config.example.json" /etc/ovpn-multitenant/config.json.tmp
if [[ ! -e /etc/ovpn-multitenant/config.json ]]; then mv /etc/ovpn-multitenant/config.json.tmp /etc/ovpn-multitenant/config.json; else rm -f /etc/ovpn-multitenant/config.json.tmp; fi
install -m 0644 "$ROOT/systemd/ovpn-mt-controller.service" /etc/systemd/system/ovpn-mt-controller.service
install -m 0644 "$ROOT/systemd/ovpn-mt-env@.service" /etc/systemd/system/ovpn-mt-env@.service
install -m 0644 "$ROOT/systemd/90-ovpn-mt.conf" /etc/sysctl.d/90-ovpn-mt.conf
ARCH="$(dpkg --print-architecture)"
BIN="$ROOT/bin/ovpn-mt-linux-$ARCH"
if [[ -x "$BIN" ]]; then install -m 0750 "$BIN" /usr/local/sbin/ovpn-mt
elif command -v go >/dev/null 2>&1; then (cd "$ROOT" && go build -trimpath -ldflags='-s -w' -o /usr/local/sbin/ovpn-mt ./cmd/ovpn-mt); chmod 0750 /usr/local/sbin/ovpn-mt
else echo "No binary for $ARCH and Go not installed; install Go 1.22+ and build from source." >&2; exit 1; fi
sysctl --system >/dev/null
systemctl daemon-reload
echo 'Installed. Edit /etc/ovpn-multitenant/config.json, run scripts/init-pki.sh, then enable ovpn-mt-controller.'
