#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo 'Run as root' >&2; exit 1; }

# Optional persistent settings written by install-openeuler.sh.
if [[ -r /etc/ovpn-multitenant/pki.env ]]; then
  # shellcheck disable=SC1091
  source /etc/ovpn-multitenant/pki.env
fi
EASYRSA_DIR="${EASYRSA_DIR:-/usr/share/easy-rsa}"
PKI_DIR="${PKI_DIR:-/etc/openvpn/easy-rsa/pki}"
OPENVPN="${OPENVPN:-$(command -v openvpn || echo /usr/sbin/openvpn)}"

find_easyrsa() {
  local candidate command_path
  command_path="$(command -v easyrsa 2>/dev/null || true)"
  if [[ -n "$command_path" ]]; then
    command_path="$(readlink -f "$command_path" 2>/dev/null || echo "$command_path")"
    if [[ -x "$command_path" ]]; then printf '%s\n' "$command_path"; return 0; fi
  fi
  for candidate in \
    "$EASYRSA_DIR/easyrsa" \
    /usr/share/easy-rsa/easyrsa \
    /usr/share/easy-rsa/3/easyrsa \
    /usr/share/easy-rsa/easyrsa3/easyrsa \
    /usr/local/share/easy-rsa/easyrsa \
    /opt/easy-rsa/easyrsa \
    /opt/easy-rsa/easyrsa3/easyrsa; do
    if [[ -x "$candidate" ]]; then printf '%s\n' "$candidate"; return 0; fi
  done
  find /usr/share /usr/local/share /opt -type f -name easyrsa -perm -0100 -print -quit 2>/dev/null || true
}
EASYRSA="$(find_easyrsa)"
[[ -n "$EASYRSA" && -x "$EASYRSA" ]] || {
  echo "Easy-RSA 未找到。openEuler 可先尝试：dnf provides '*/easyrsa'，再安装对应 RPM；也可安装 OpenVPN 官方 Easy-RSA 3.x 并设置 EASYRSA_DIR。" >&2
  exit 1
}
EASYRSA_DIR="$(dirname "$EASYRSA")"
[[ -x "$OPENVPN" ]] || { echo "OpenVPN binary not found: $OPENVPN" >&2; exit 1; }
[[ ! -e "$PKI_DIR/ca.crt" && ! -e "$PKI_DIR/private/ca.key" ]] || { echo "PKI already exists: $PKI_DIR" >&2; exit 1; }
install -d -m 0700 "$(dirname "$PKI_DIR")"
export EASYRSA_PKI="$PKI_DIR" EASYRSA_BATCH=1 EASYRSA_REQ_CN='OVPN-Multitenant-CA'
umask 077
"$EASYRSA" init-pki
"$EASYRSA" build-ca nopass
export EASYRSA_REQ_CN=server
"$EASYRSA" gen-req server nopass
"$EASYRSA" sign-req server server
"$EASYRSA" gen-crl
"$OPENVPN" --genkey tls-crypt "$PKI_DIR/tls-crypt.key"
chmod 0755 "$(dirname "$PKI_DIR")" "$PKI_DIR" "$PKI_DIR/issued"
chmod 0700 "$PKI_DIR/private"
chmod 0600 "$PKI_DIR/private/ca.key" "$PKI_DIR/private/server.key" "$PKI_DIR/tls-crypt.key"
chmod 0644 "$PKI_DIR/ca.crt" "$PKI_DIR/issued/server.crt" "$PKI_DIR/crl.pem"

echo "PKI created using $EASYRSA. Protect the CA private key; production should use offline CA/HSM."
