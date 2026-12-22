#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "请使用 root 运行" >&2; exit 1; }

fail=0
warn() { echo "[WARN] $*"; }
ok() { echo "[ OK ] $*"; }
bad() { echo "[FAIL] $*"; fail=1; }

if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  echo "OS: ${PRETTY_NAME:-${NAME:-unknown}}"
  [[ "${ID:-}" == openEuler ]] && ok "openEuler detected" || warn "当前系统 ID=${ID:-unknown}，不是标准 openEuler ID"
fi

echo "Kernel: $(uname -r) / $(uname -m)"
for cmd in ip nft openvpn systemctl sysctl python3; do
  if command -v "$cmd" >/dev/null 2>&1; then ok "$cmd: $(command -v "$cmd")"; else bad "缺少命令 $cmd"; fi
done

if [[ -c /dev/net/tun ]]; then ok "/dev/net/tun exists"; else
  modprobe tun 2>/dev/null || true
  [[ -c /dev/net/tun ]] && ok "tun module loaded" || bad "/dev/net/tun 不存在，OpenVPN TUN 无法工作"
fi
for mod in 8021q veth nf_conntrack nf_nat; do
  if modprobe "$mod" 2>/dev/null; then ok "kernel module $mod available"; else
    # Some features may be built into the kernel and therefore not have a loadable module.
    if [[ -d "/sys/module/$mod" ]]; then ok "$mod built-in/already loaded"; else warn "无法 modprobe $mod；请检查内核配置及模块包"; fi
  fi
done

# Test network namespaces and VLAN link creation without touching production interfaces.
TAG="ovmtpf$$"
NS="${TAG}ns"
cleanup() {
  ip netns del "$NS" >/dev/null 2>&1 || true
  ip link del "$TAG" >/dev/null 2>&1 || true
}
trap cleanup EXIT
if ip netns add "$NS"; then ok "network namespace create/delete capability"; else bad "无法创建 network namespace"; fi
if ip link add "$TAG" type dummy 2>/dev/null; then
  if ip link add link "$TAG" name "${TAG}.10" type vlan id 10 2>/dev/null; then
    ok "802.1Q VLAN link creation"
  else
    bad "无法创建 VLAN 子接口，请检查 8021q 内核支持"
  fi
else
  bad "无法创建临时 dummy interface"
fi

NFT_TABLE="ovpnmt_preflight_$$"
if printf 'add table inet %s\n' "$NFT_TABLE" | nft -f - >/dev/null 2>&1; then
  nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
  ok "nftables kernel ruleset write capability"
else
  bad "nftables 无法向内核提交规则"
fi

OVPN_VERSION="$(openvpn --version 2>/dev/null | sed -n '1p' || true)"
if [[ "$OVPN_VERSION" =~ OpenVPN\ 2\.(6|7|8|9) ]]; then
  ok "OpenVPN 2.6+ available"
else
  warn "OpenVPN 版本不是已验证目标 2.6+；请查看 openvpn --version"
fi

EASYRSA_FOUND="$(command -v easyrsa 2>/dev/null || find /usr/share /usr/local/share /opt -type f -name easyrsa -perm -0100 -print -quit 2>/dev/null || true)"
if [[ -n "$EASYRSA_FOUND" ]]; then
  ok "Easy-RSA executable found"
else
  warn "未检测到 Easy-RSA；PKI 初始化/证书签发不可用"
fi

if command -v getenforce >/dev/null 2>&1; then
  SELINUX="$(getenforce 2>/dev/null || true)"
  echo "SELinux: ${SELINUX:-unknown}"
  [[ "$SELINUX" == Enforcing ]] && warn "SELinux Enforcing；若服务失败，检查 ausearch -m AVC -ts recent，不建议直接关闭 SELinux"
fi
if systemctl is-active --quiet firewalld; then
  warn "firewalld 正在运行。请为环境 UDP 入口和 DNAT/forward 流量配置策略；本工具不会自动接管/关闭 firewalld。"
else
  echo "firewalld: inactive"
fi
if systemctl is-active --quiet NetworkManager; then
  warn "NetworkManager 正在运行；确认 parent_interface 是专用 Trunk，且不要让 NetworkManager 自动重建/改写租户 VLAN 子接口。"
fi

if (( fail )); then
  echo "预检查未通过，请先处理 FAIL 项。" >&2
  exit 1
fi
echo "预检查完成。WARN 项需要在测试环境确认后再部署。"
