#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "请使用 root 运行：sudo $0" >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -r /etc/os-release ]]; then
  echo "无法识别操作系统：缺少 /etc/os-release" >&2
  exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != "openEuler" && "${ID_LIKE:-}" != *openeuler* ]]; then
  echo "此脚本面向 openEuler 24.03；检测到 ID=${ID:-unknown} ID_LIKE=${ID_LIKE:-}" >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "暂不支持架构：$(uname -m)" >&2; exit 1 ;;
esac

command -v dnf >/dev/null 2>&1 || { echo "未找到 dnf" >&2; exit 1; }
echo "==> openEuler: ${PRETTY_NAME:-$NAME}"
echo "==> 安装运行依赖"
dnf makecache
# openEuler 24.03 的核心包名为 iproute；不是 Debian 的 iproute2。
dnf install -y openvpn iproute nftables openssl ca-certificates curl tar gzip perl python3 kmod systemd

IP_BIN="$(command -v ip || true)"
NFT_BIN="$(command -v nft || true)"
OPENVPN_BIN="$(command -v openvpn || true)"
SYSTEMCTL_BIN="$(command -v systemctl || true)"
for pair in "ip:$IP_BIN" "nft:$NFT_BIN" "openvpn:$OPENVPN_BIN" "systemctl:$SYSTEMCTL_BIN"; do
  name="${pair%%:*}"; path="${pair#*:}"
  [[ -n "$path" && -x "$path" ]] || { echo "安装后仍未找到命令：$name" >&2; exit 1; }
done

# Easy-RSA may not be present in every openEuler repository composition.
# Try the package name, then discover the installed easyrsa script.
EASYRSA_FOUND="$(command -v easyrsa 2>/dev/null || find /usr/share /usr/local/share /opt -type f -name easyrsa -perm -0100 -print -quit 2>/dev/null || true)"
if [[ -n "$EASYRSA_FOUND" ]] && command -v readlink >/dev/null 2>&1; then
  EASYRSA_FOUND="$(readlink -f "$EASYRSA_FOUND" 2>/dev/null || echo "$EASYRSA_FOUND")"
fi
if [[ -z "$EASYRSA_FOUND" ]]; then
  echo "==> 尝试从已启用的软件源安装 easy-rsa（如果该仓库提供）"
  dnf install -y easy-rsa || true
  EASYRSA_FOUND="$(command -v easyrsa 2>/dev/null || find /usr/share /usr/local/share /opt -type f -name easyrsa -perm -0100 -print -quit 2>/dev/null || true)"
  if [[ -n "$EASYRSA_FOUND" ]] && command -v readlink >/dev/null 2>&1; then
    EASYRSA_FOUND="$(readlink -f "$EASYRSA_FOUND" 2>/dev/null || echo "$EASYRSA_FOUND")"
  fi
fi
EASYRSA_BIN=""
for candidate in \
  /usr/share/easy-rsa/easyrsa \
  /usr/share/easy-rsa/3/easyrsa \
  /usr/share/easy-rsa/easyrsa3/easyrsa \
  /usr/local/share/easy-rsa/easyrsa \
  /opt/easy-rsa/easyrsa \
  /opt/easy-rsa/easyrsa3/easyrsa; do
  if [[ -x "$candidate" ]]; then EASYRSA_BIN="$candidate"; break; fi
done
if [[ -z "$EASYRSA_BIN" ]]; then
  EASYRSA_BIN="$EASYRSA_FOUND"
  if [[ -n "$EASYRSA_BIN" ]] && command -v readlink >/dev/null 2>&1; then
    EASYRSA_BIN="$(readlink -f "$EASYRSA_BIN" 2>/dev/null || echo "$EASYRSA_BIN")"
  fi
fi
if [[ -z "$EASYRSA_BIN" ]]; then
  cat >&2 <<'MSG'
警告：当前已启用的 openEuler 软件源没有安装 Easy-RSA。
管理门户签发/吊销客户端证书依赖 Easy-RSA，尚不能初始化 PKI。
请从 OpenVPN 官方 Easy-RSA 项目安装一个受信任的 3.x 版本，确保 easyrsa 可执行文件位于以下任一位置：
  /usr/share/easy-rsa/easyrsa
  /usr/share/easy-rsa/3/easyrsa
  /opt/easy-rsa/easyrsa
或设置 EASYRSA_DIR 为 easyrsa 所在目录后运行 scripts/init-pki.sh。
官方项目：https://github.com/OpenVPN/easy-rsa/releases
不要从不可信的 RPM/脚本站点安装 CA 工具。
MSG
  EASYRSA_DIR="/usr/share/easy-rsa"
else
  EASYRSA_DIR="$(dirname "$EASYRSA_BIN")"
  echo "==> Easy-RSA: $EASYRSA_BIN"
fi
if [[ -n "$EASYRSA_BIN" ]]; then
  install -d -m 0700 /etc/ovpn-multitenant
  cat > /etc/ovpn-multitenant/pki.env <<EOF_PKI
EASYRSA_DIR="$EASYRSA_DIR"
PKI_DIR="/etc/openvpn/easy-rsa/pki"
OPENVPN="$OPENVPN_BIN"
EOF_PKI
  chmod 0600 /etc/ovpn-multitenant/pki.env
fi

# openEuler/RHEL 家族通常使用 nobody 组；Debian 系才常见 nogroup。
getent passwd nobody >/dev/null 2>&1 || { echo "系统缺少 nobody 用户，无法按预期降权运行 OpenVPN。" >&2; exit 1; }
if getent group nobody >/dev/null 2>&1; then
  OPENVPN_GROUP=nobody
elif getent group nogroup >/dev/null 2>&1; then
  OPENVPN_GROUP=nogroup
else
  echo "找不到 OpenVPN 降权用户对应的 nobody/nogroup 组，请先创建专用低权限组。" >&2
  exit 1
fi

install -d -m 0755 /etc/ovpn-multitenant /etc/ovpn-multitenant/environments
install -d -m 0700 /var/lib/ovpn-multitenant /etc/openvpn/easy-rsa
if [[ ! -e /etc/ovpn-multitenant/config.json ]]; then
  install -m 0600 "$ROOT/config/config.example.json" /etc/ovpn-multitenant/config.json
fi

# Use the actual RPM-installed binary paths. Preserve any existing custom config.
python3 - "$ROOT" "$GOARCH" "$IP_BIN" "$NFT_BIN" "$OPENVPN_BIN" "$SYSTEMCTL_BIN" "$EASYRSA_DIR" "$OPENVPN_GROUP" <<'PY'
import grp, json, pathlib, sys
root, arch, ip_bin, nft_bin, openvpn_bin, systemctl_bin, easyrsa_dir, group = sys.argv[1:]
config_path = pathlib.Path('/etc/ovpn-multitenant/config.json')
data = json.loads(config_path.read_text())
# The defaults are filled only when blank, so keep user-selected paths intact.
for key, value in {
    'ip_binary': ip_bin,
    'nft_binary': nft_bin,
    'openvpn_binary': openvpn_bin,
    'systemctl_binary': systemctl_bin,
}.items():
    if not data.get(key) or not pathlib.Path(data[key]).exists():
        data[key] = value
try:
    grp.getgrnam(data.get('openvpn_group', ''))
except KeyError:
    data['openvpn_group'] = group
if not data.get('easy_rsa_dir') or data.get('easy_rsa_dir') == '/usr/share/easy-rsa':
    data['easy_rsa_dir'] = easyrsa_dir
config_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
config_path.chmod(0o600)
PY

install -m 0644 "$ROOT/systemd/ovpn-mt-controller.service" /etc/systemd/system/ovpn-mt-controller.service
install -m 0644 "$ROOT/systemd/ovpn-mt-env@.service" /etc/systemd/system/ovpn-mt-env@.service
install -m 0644 "$ROOT/systemd/90-ovpn-mt.conf" /etc/sysctl.d/90-ovpn-mt.conf

# The parent interface is a dedicated VLAN trunk. Keep it unmanaged by
# NetworkManager so it cannot recreate tenant VLAN devices behind the controller.
PARENT_IFACE="$(python3 -c 'import json; print(json.load(open("/etc/ovpn-multitenant/config.json"))["parent_interface"])')"
WAN_IFACE="$(python3 -c 'import json; print(json.load(open("/etc/ovpn-multitenant/config.json"))["wan_interface"])')"
[[ "$WAN_IFACE" != "$PARENT_IFACE" ]] || { echo "WAN interface and VLAN trunk must be different" >&2; exit 1; }
if [[ -d "/sys/class/net/$PARENT_IFACE" ]]; then
  install -d -m 0755 /etc/NetworkManager/conf.d
  cat > /etc/NetworkManager/conf.d/90-ovpn-mt-trunk.conf <<EOF_NM
[keyfile]
unmanaged-devices=interface-name:$PARENT_IFACE
EOF_NM
  if systemctl is-active --quiet NetworkManager; then
    nmcli general reload || true
    nmcli device set "$PARENT_IFACE" managed no || true
  fi
  ip link set "$PARENT_IFACE" up
else
  echo "WARNING: configured Trunk interface $PARENT_IFACE is not present yet; add the NIC in Proxmox and rerun trunk setup." >&2
fi
# Replace paths in the systemd template with paths discovered from RPM packages.
python3 - "$IP_BIN" "$OPENVPN_BIN" <<'PY'
from pathlib import Path
import sys
p=Path('/etc/systemd/system/ovpn-mt-env@.service')
s=p.read_text().replace('/usr/sbin/ip', sys.argv[1]).replace('/usr/sbin/openvpn', sys.argv[2])
p.write_text(s)
PY

BIN="$ROOT/bin/ovpn-mt-linux-$GOARCH"
if [[ -x "$BIN" ]]; then
  install -m 0750 "$BIN" /usr/local/sbin/ovpn-mt
elif command -v go >/dev/null 2>&1; then
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -ldflags='-s -w' -o /usr/local/sbin/ovpn-mt ./cmd/ovpn-mt)
  chmod 0750 /usr/local/sbin/ovpn-mt
else
  echo "包内无 $GOARCH 二进制，且没有 Go 编译器；请安装 Go 1.22+ 后从源码构建。" >&2
  exit 1
fi

# Ensure SELinux labels are restored where SELinux tooling is available.
if command -v restorecon >/dev/null 2>&1; then
  restorecon -F /usr/local/sbin/ovpn-mt /etc/systemd/system/ovpn-mt-controller.service /etc/systemd/system/ovpn-mt-env@.service || true
fi
systemctl daemon-reload

echo
echo "安装完成。下一步："
echo "  1) 编辑 /etc/ovpn-multitenant/config.json，设置 public_url、wan_interface 和 parent_interface。"
echo "  2) 运行 scripts/preflight-openeuler.sh 检查内核能力。"
echo "  3) 确认 Easy-RSA 已安装；然后运行 scripts/init-pki.sh。"
echo "  4) 执行 ovpn-mt validate -config /etc/ovpn-multitenant/config.json。"
echo "  5) 最后 systemctl enable --now ovpn-mt-controller.service。"
echo
if [[ -z "$EASYRSA_BIN" ]]; then
  echo "注意：Easy-RSA 未安装；请先按 README_OPENEULER_24.03.md 安装后再初始化 PKI。" >&2
fi

echo "已安装版本："
openvpn --version | sed -n '1p'
nft --version
ip -Version | sed -n '1p'
