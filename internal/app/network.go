// SPDX-License-Identifier: Apache-2.0
package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Network struct {
	C Config
	R Runner
}

func NewNetwork(c Config) *Network { return &Network{C: c, R: OSRunner{}} }
func (n *Network) run(ctx context.Context, name string, args ...string) error {
	_, e := n.R.Run(ctx, nil, name, args...)
	return e
}
func (n *Network) runIn(ctx context.Context, input []byte, name string, args ...string) error {
	_, e := n.R.Run(ctx, input, name, args...)
	return e
}
func (n *Network) ip(ctx context.Context, args ...string) error {
	return n.run(ctx, n.C.IPBinary, args...)
}
func (n *Network) ns(ctx context.Context, namespace string, args ...string) error {
	all := append([]string{"netns", "exec", namespace}, args...)
	return n.ip(ctx, all...)
}

// nsIP runs iproute2 inside a network namespace. `ip netns exec` only enters
// the namespace; it does not implicitly run the `ip` subcommand.
func (n *Network) nsIP(ctx context.Context, namespace string, args ...string) error {
	all := append([]string{"netns", "exec", namespace, n.C.IPBinary}, args...)
	return n.ip(ctx, all...)
}
func (n *Network) nsIn(ctx context.Context, namespace string, input []byte, cmd string, args ...string) error {
	all := append([]string{"netns", "exec", namespace, cmd}, args...)
	return n.runIn(ctx, input, n.C.IPBinary, all...)
}
func hash8(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:4]) }
func (n *Network) names(e Environment) (namespace, hostVeth, nsVeth, vlanDev string) {
	h := hash8(e.ID)
	return n.C.NamespacePrefix + e.ID, n.C.VethPrefix + "h" + h, n.C.VethPrefix + "n" + h, n.C.VethPrefix + "v" + h
}
func transit(e Environment) (string, string) {
	base := e.VLANID * 4
	root := net.IPv4(169, 254, byte((base+1)>>8), byte(base+1)).String()
	peer := net.IPv4(169, 254, byte((base+2)>>8), byte(base+2)).String()
	return root, peer
}
func envDir(c Config, e Environment) string     { return filepath.Join(c.EnvironmentDir, e.ID) }
func ccdDir(c Config, e Environment) string     { return filepath.Join(envDir(c, e), "ccd") }
func serverConf(c Config, e Environment) string { return filepath.Join(envDir(c, e), "server.conf") }
func mgmtSock(e Environment) string             { return filepath.Join("/run", "ovpn-mt-"+e.ID+".mgmt") }
func externalPort(c Config, e Environment) int  { return c.ExternalPortBase + e.VLANID }

func netnsMountPath(namespace string) string {
	return filepath.Join("/run/netns", namespace)
}

// mountInfoHasTarget checks the current process mount namespace. ip netns add
// must leave a real bind mount visible here; a plain file under /run/netns is
// not a persistent network namespace handle.
func mountInfoHasTarget(mountInfo, target string) bool {
	s := bufio.NewScanner(strings.NewReader(mountInfo))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 5 {
			continue
		}
		p := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[4])
		if p == target {
			return true
		}
	}
	return false
}

func namespaceIsMounted(namespace string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	return mountInfoHasTarget(string(b), netnsMountPath(namespace))
}

func removeStaleNamespaceHandle(namespace string) error {
	path := netnsMountPath(namespace)
	if namespaceIsMounted(namespace) {
		return fmt.Errorf("namespace %s is still mounted; use ip netns del before removing its handle", namespace)
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove unexpected namespace handle %s (%s)", path, st.Mode())
	}
	return os.Remove(path)
}

func validateEnv(e Environment, c Config) error {
	if len(e.ID) < 2 || len(e.ID) > 32 || !idOK(e.ID) {
		return fmt.Errorf("environment ID must be 2-32 lowercase letters, digits or hyphens")
	}
	if strings.TrimSpace(e.Name) == "" || len(e.Name) > 64 {
		return fmt.Errorf("environment name is required and <=64 chars")
	}
	if e.VLANID < 1 || e.VLANID > 4094 {
		return fmt.Errorf("VLAN must be 1..4094")
	}
	ip, lan, err := net.ParseCIDR(e.HostIP)
	if err != nil || ip.To4() == nil {
		return fmt.Errorf("host_ip must be IPv4 address/CIDR")
	}
	ones, _ := lan.Mask.Size()
	if ones < 8 || ones > 30 || !lan.Contains(ip) || ip.Equal(lan.IP) || ip.Equal(broadcast(lan)) || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("host_ip must be a usable host in a /8-/30 IPv4 network")
	}
	_, vpn, _ := net.ParseCIDR(c.VPNCIDR)
	if overlaps(lan, vpn) {
		return fmt.Errorf("tenant LAN overlaps VPN pool")
	}
	root, _ := transit(e)
	_, transitNet, _ := net.ParseCIDR(root + "/30")
	if overlaps(lan, transitNet) {
		return fmt.Errorf("tenant LAN overlaps internal transit range")
	}
	if e.Gateway != "" {
		gw := net.ParseIP(e.Gateway).To4()
		if gw == nil || !lan.Contains(gw) || gw.Equal(ip) || gw.Equal(lan.IP) || gw.Equal(broadcast(lan)) {
			return fmt.Errorf("gateway must be a different usable address in host_ip subnet")
		}
	}
	seen := map[string]bool{lan.String(): true}
	for _, r := range e.Routes {
		_, rn, er := net.ParseCIDR(r)
		if er != nil || rn.IP.To4() == nil {
			return fmt.Errorf("invalid route %q", r)
		}
		if overlaps(rn, vpn) || overlaps(rn, transitNet) || overlaps(rn, lan) {
			return fmt.Errorf("route %s overlaps an existing tenant or internal network", r)
		}
		if seen[rn.String()] {
			return fmt.Errorf("duplicate route %s", r)
		}
		seen[rn.String()] = true
		if e.Gateway == "" {
			return fmt.Errorf("gateway required for additional routes")
		}
	}
	return nil
}
func idOK(s string) bool {
	for i, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || i > 0 && r == '-') {
			return false
		}
	}
	return true
}
func maskString(n *net.IPNet) string {
	ones, _ := n.Mask.Size()
	return net.IP(net.CIDRMask(ones, 32)).String()
}

func (n *Network) validateHostInterfaces(ctx context.Context) error {
	if n.C.WANInterface == n.C.ParentInterface {
		return fmt.Errorf("unsafe interface configuration: WAN %s and VLAN trunk %s are the same device", n.C.WANInterface, n.C.ParentInterface)
	}
	for _, dev := range []string{n.C.WANInterface, n.C.ParentInterface} {
		if _, err := n.R.Run(ctx, nil, n.C.IPBinary, "link", "show", "dev", dev); err != nil {
			return fmt.Errorf("required host interface %s is unavailable: %w", dev, err)
		}
	}
	return nil
}

func (n *Network) namespaceUsable(ctx context.Context, e Environment) bool {
	namespace, hostVeth, _, _ := n.names(e)
	if !namespaceIsMounted(namespace) {
		return false
	}
	if _, err := n.R.Run(ctx, nil, n.C.IPBinary, "link", "show", "dev", hostVeth); err != nil {
		return false
	}
	for _, dev := range []string{"lo", "wan0", "lan0"} {
		if err := n.nsIP(ctx, namespace, "link", "show", "dev", dev); err != nil {
			return false
		}
	}
	return true
}

// cleanupKernelResources removes only deterministic resources owned by the
// environment. It deliberately preserves the environment directory, CCDs,
// certificates and user state so Reconcile can safely recreate kernel state.
func (n *Network) cleanupKernelResources(ctx context.Context, e Environment) error {
	namespace, hv, _, vlan := n.names(e)
	unit := "ovpn-mt-env@" + e.ID + ".service"
	_ = n.run(ctx, n.C.SystemctlBinary, "stop", unit)

	if _, err := n.R.Run(ctx, nil, n.C.IPBinary, "link", "show", "dev", hv); err == nil {
		if err := n.ip(ctx, "link", "del", "dev", hv); err != nil {
			return fmt.Errorf("delete host veth %s: %w", hv, err)
		}
	}
	if _, err := n.R.Run(ctx, nil, n.C.IPBinary, "link", "show", "dev", vlan); err == nil {
		if err := n.ip(ctx, "link", "del", "dev", vlan); err != nil {
			return fmt.Errorf("delete host VLAN link %s: %w", vlan, err)
		}
	}
	if namespaceIsMounted(namespace) {
		if err := n.ip(ctx, "netns", "del", namespace); err != nil {
			return fmt.Errorf("delete mounted namespace %s: %w", namespace, err)
		}
	} else {
		if err := removeStaleNamespaceHandle(namespace); err != nil {
			return err
		}
	}
	return nil
}

func (n *Network) startEnvironmentService(ctx context.Context, e Environment) error {
	unit := "ovpn-mt-env@" + e.ID + ".service"
	// A previous bad config may have hit systemd StartLimitBurst. Reset the
	// failure counter before requesting a new start after files are repaired.
	_ = n.run(ctx, n.C.SystemctlBinary, "reset-failed", unit)
	if err := n.run(ctx, n.C.SystemctlBinary, "enable", "--now", unit); err != nil {
		return err
	}
	if err := n.run(ctx, n.C.SystemctlBinary, "is-active", unit); err != nil {
		return fmt.Errorf("OpenVPN env service did not become active: %w", err)
	}
	return nil
}

func (n *Network) Create(ctx context.Context, e Environment) error {
	return n.create(ctx, e, nil)
}

func (n *Network) create(ctx context.Context, e Environment, blockedClients []string) error {
	if err := (PKI{C: n.C}).Ready(); err != nil {
		return err
	}
	if err := validateEnv(e, n.C); err != nil {
		return err
	}
	namespace, hv, nv, vlan := n.names(e)
	if err := n.validateHostInterfaces(ctx); err != nil {
		return err
	}
	if err := n.ip(ctx, "link", "set", n.C.ParentInterface, "up"); err != nil {
		return fmt.Errorf("bring VLAN trunk interface %s up: %w", n.C.ParentInterface, err)
	}
	rootIP, peerIP := transit(e)
	_, _, err := net.ParseCIDR(e.HostIP)
	if err != nil {
		return err
	}
	for _, setting := range unique([]string{"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf." + n.C.WANInterface + ".rp_filter=0", "net.ipv4.conf." + n.C.ParentInterface + ".rp_filter=0"}) {
		if err = n.run(ctx, "sysctl", "-w", setting); err != nil {
			return fmt.Errorf("host sysctl %s: %w", setting, err)
		}
	}
	if err = os.MkdirAll("/run/netns", 0755); err != nil {
		return err
	}
	if err = removeStaleNamespaceHandle(namespace); err != nil {
		return fmt.Errorf("stale namespace handle %s: %w", namespace, err)
	}
	if err = n.ip(ctx, "netns", "add", namespace); err != nil {
		return err
	}
	vethCreated, vlanCreated, serviceAttempted := false, false, false
	rollback := func() {
		if serviceAttempted {
			_ = n.run(context.Background(), n.C.SystemctlBinary, "disable", "--now", "ovpn-mt-env@"+e.ID+".service")
		}
		if vethCreated {
			_ = n.ip(context.Background(), "link", "del", "dev", hv)
		}
		if vlanCreated {
			_ = n.ip(context.Background(), "link", "del", "dev", vlan)
		}
		if namespaceIsMounted(namespace) {
			_ = n.ip(context.Background(), "netns", "del", namespace)
		} else {
			_ = removeStaleNamespaceHandle(namespace)
		}
		// Keep CCD and user assignment state; only remove generated service files.
		_ = os.Remove(serverConf(n.C, e))
		_ = os.Remove(filepath.Join(envDir(n.C, e), "service.env"))
	}
	if !namespaceIsMounted(namespace) {
		rollback()
		return fmt.Errorf("ip netns add %s returned success but %s is not a mountpoint in the controller mount namespace; disable systemd mount isolation (PrivateTmp/ProtectSystem/ProtectHome) before managing namespaces", namespace, netnsMountPath(namespace))
	}
	for _, setting := range []string{"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"} {
		if err = n.ns(ctx, namespace, "sysctl", "-w", setting); err != nil {
			rollback()
			return err
		}
	}
	if err = n.ip(ctx, "link", "add", hv, "type", "veth", "peer", "name", nv); err != nil {
		rollback()
		return err
	}
	vethCreated = true
	if err = n.ip(ctx, "link", "set", nv, "netns", namespace); err != nil {
		rollback()
		return err
	}
	if err = n.ip(ctx, "addr", "add", rootIP+"/30", "dev", hv); err != nil {
		rollback()
		return err
	}
	if err = n.ip(ctx, "link", "set", hv, "up"); err != nil {
		rollback()
		return err
	}
	if err = n.ip(ctx, "link", "add", "link", n.C.ParentInterface, "name", vlan, "type", "vlan", "id", strconv.Itoa(e.VLANID)); err != nil {
		rollback()
		return err
	}
	vlanCreated = true
	if err = n.ip(ctx, "link", "set", vlan, "netns", namespace); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "link", "set", "lo", "up"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "link", "set", nv, "name", "wan0"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "addr", "add", peerIP+"/30", "dev", "wan0"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "link", "set", "wan0", "up"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "link", "set", vlan, "name", "lan0"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "addr", "add", e.HostIP, "dev", "lan0"); err != nil {
		rollback()
		return err
	}
	if err = n.nsIP(ctx, namespace, "link", "set", "lan0", "up"); err != nil {
		rollback()
		return err
	}
	for _, dev := range []string{"wan0", "lan0"} {
		if err = n.ns(ctx, namespace, "sysctl", "-w", "net.ipv4.conf."+dev+".rp_filter=0"); err != nil {
			rollback()
			return err
		}
	}
	if err = n.nsIP(ctx, namespace, "route", "replace", "default", "via", rootIP, "dev", "wan0"); err != nil {
		rollback()
		return err
	}
	if e.Gateway != "" {
		for _, route := range e.Routes {
			if err = n.nsIP(ctx, namespace, "route", "replace", route, "via", e.Gateway, "dev", "lan0"); err != nil {
				rollback()
				return err
			}
		}
	}
	if err = n.applyEnvFirewall(ctx, e, namespace); err != nil {
		rollback()
		return err
	}
	for _, clientIP := range blockedClients {
		if err = n.BlockClient(ctx, e, clientIP); err != nil {
			rollback()
			return fmt.Errorf("restore pending revoked-client block %s: %w", clientIP, err)
		}
	}
	if err = n.writeEnvConfig(e, peerIP); err != nil {
		rollback()
		return err
	}
	serviceAttempted = true
	if err = n.startEnvironmentService(ctx, e); err != nil {
		rollback()
		return err
	}
	return nil
}
func (n *Network) writeEnvConfig(e Environment, localIP string) error {
	dir := envDir(n.C, e)
	if err := os.MkdirAll(ccdDir(n.C, e), 0755); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0755)
	_ = os.Chmod(ccdDir(n.C, e), 0755)
	_, vpn, err := net.ParseCIDR(n.C.VPNCIDR)
	if err != nil {
		return err
	}
	group := n.C.OpenVPNGroup
	if group == "" {
		group = "nobody"
	}
	text := fmt.Sprintf(`# Managed by ovpn-multitenant; tenant %s
local %s
port %d
proto udp4
dev tun0
topology subnet
server %s %s nopool
ca %s
cert %s
key %s
dh none
crl-verify %s
tls-crypt %s
tls-version-min 1.2
remote-cert-tls client
verify-client-cert require
client-config-dir %s
ccd-exclusive
keepalive 10 60
persist-key
persist-tun
user nobody
group %s
status /run/ovpn-mt-%s.status 10
status-version 2
verb 3
explicit-exit-notify 1
allow-compression no
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
management %s unix
`, e.ID, localIP, n.C.InternalPort, vpn.IP.String(), maskString(vpn), n.C.CACert, n.C.ServerCert, n.C.ServerKey, n.C.CRLFile, n.C.TLSCryptKey, ccdDir(n.C, e), group, e.ID, mgmtSock(e))
	if err := os.WriteFile(serverConf(n.C, e), []byte(text), 0640); err != nil {
		return err
	}
	serviceEnv := fmt.Sprintf("VPN_NAMESPACE=%s\nVPN_CONFIG=%s\n", n.C.NamespacePrefix+e.ID, serverConf(n.C, e))
	return os.WriteFile(filepath.Join(dir, "service.env"), []byte(serviceEnv), 0640)
}
func (n *Network) applyEnvFirewall(ctx context.Context, e Environment, namespace string) error {
	_, vpn, err := net.ParseCIDR(n.C.VPNCIDR)
	if err != nil {
		return err
	}
	hostIP := net.ParseIP(strings.Split(e.HostIP, "/")[0]).String()
	script := fmt.Sprintf(`table inet ovpn_mt_filter {
 set blocked_clients {
  type ipv4_addr;
 }
 chain input {
  type filter hook input priority filter;
  policy drop;
  iifname "lo" accept
  ct state established,related accept
  iifname "wan0" udp dport %d accept
  ip protocol icmp accept
 }
 chain forward {
  type filter hook forward priority filter;
  policy drop;
  iifname "tun0" oifname "lan0" ip saddr @blocked_clients drop
  iifname "lan0" oifname "tun0" ip daddr @blocked_clients drop
  iifname "tun0" oifname "lan0" ip saddr %s accept
  iifname "lan0" oifname "tun0" ip daddr %s ct state established,related accept
 }
}
table ip ovpn_mt_nat {
 chain prerouting {
  type nat hook prerouting priority dstnat;
  policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat;
  policy accept;
  oifname "lan0" ip saddr %s snat to %s
 }
}
`, n.C.InternalPort, vpn.String(), vpn.String(), vpn.String(), hostIP)
	_ = n.ns(ctx, namespace, n.C.NftBinary, "delete", "table", "inet", "ovpn_mt_filter")
	_ = n.ns(ctx, namespace, n.C.NftBinary, "delete", "table", "ip", "ovpn_mt_nat")
	return n.nsIn(ctx, namespace, []byte(script), n.C.NftBinary, "-f", "-")
}

// BlockClient immediately prevents an environment's VPN client address from
// forwarding to its LAN. The set is scoped to the environment namespace.
func (n *Network) BlockClient(ctx context.Context, e Environment, ip string) error {
	addr := net.ParseIP(ip).To4()
	if addr == nil {
		return fmt.Errorf("invalid client IPv4 address %q", ip)
	}
	ns := n.C.NamespacePrefix + e.ID
	script := fmt.Sprintf("add element inet ovpn_mt_filter blocked_clients { %s }\n", addr.String())
	err := n.nsIn(ctx, ns, []byte(script), n.C.NftBinary, "-f", "-")
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "file exists") || strings.Contains(lower, "already exists") {
			return nil
		}
	}
	return err
}

// UnblockClient removes a previously revoked address when that VPN IP is
// safely reallocated to a newly issued user/environment certificate.
func (n *Network) UnblockClient(ctx context.Context, e Environment, ip string) error {
	addr := net.ParseIP(ip).To4()
	if addr == nil {
		return fmt.Errorf("invalid client IPv4 address %q", ip)
	}
	ns := n.C.NamespacePrefix + e.ID
	script := fmt.Sprintf("delete element inet ovpn_mt_filter blocked_clients { %s }\n", addr.String())
	err := n.nsIn(ctx, ns, []byte(script), n.C.NftBinary, "-f", "-")
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such file") || strings.Contains(lower, "element not found") {
			return nil
		}
	}
	return err
}

func (n *Network) EnsureRootFirewall(ctx context.Context, st State) error {
	if _, e := n.R.Run(ctx, nil, n.C.NftBinary, "list", "table", "ip", "ovpn_mt_nat"); e != nil {
		script := `table ip ovpn_mt_nat {
 chain prerouting {
  type nat hook prerouting priority dstnat; policy accept;
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
 }
}`
		if e = n.runIn(ctx, []byte(script), n.C.NftBinary, "-f", "-"); e != nil {
			return e
		}
	}
	if _, e := n.R.Run(ctx, nil, n.C.NftBinary, "list", "table", "inet", "ovpn_mt_filter"); e != nil {
		script := `table inet ovpn_mt_filter {
 chain forward {
  type filter hook forward priority filter; policy accept;
 }
}`
		if e = n.runIn(ctx, []byte(script), n.C.NftBinary, "-f", "-"); e != nil {
			return e
		}
	}
	var nat, forward []string
	for _, env := range st.Environments {
		if !env.Enabled {
			continue
		}
		_, hv, _, _ := n.names(env)
		_, peer := transit(env)
		port := externalPort(n.C, env)
		nat = append(nat, fmt.Sprintf(`add rule ip ovpn_mt_nat prerouting iifname "%s" udp dport %d dnat to %s:%d`, n.C.WANInterface, port, peer, n.C.InternalPort))
		forward = append(forward, fmt.Sprintf(`add rule inet ovpn_mt_filter forward iifname "%s" oifname "%s" ip daddr %s udp dport %d accept`, n.C.WANInterface, hv, peer, n.C.InternalPort), fmt.Sprintf(`add rule inet ovpn_mt_filter forward iifname "%s" oifname "%s" ct state established,related accept`, hv, n.C.WANInterface))
	}
	sort.Strings(nat)
	sort.Strings(forward)
	lines := []string{"flush chain ip ovpn_mt_nat prerouting", "flush chain inet ovpn_mt_filter forward"}
	lines = append(lines, nat...)
	lines = append(lines, forward...)
	return n.runIn(ctx, []byte(strings.Join(lines, "\n")+"\n"), n.C.NftBinary, "-f", "-")
}
func (n *Network) Delete(ctx context.Context, e Environment) error {
	unit := "ovpn-mt-env@" + e.ID + ".service"
	_ = n.run(ctx, n.C.SystemctlBinary, "disable", "--now", unit)
	if err := n.cleanupKernelResources(ctx, e); err != nil {
		return err
	}
	if err := os.RemoveAll(envDir(n.C, e)); err != nil {
		return err
	}
	return nil
}

func pendingBlockedClientIPs(st State, environmentID string) []string {
	seen := map[string]bool{}
	var ips []string
	for _, user := range st.Users {
		for _, assignment := range user.Assignments {
			if assignment.EnvironmentID != environmentID || assignment.Enabled {
				continue
			}
			ip := net.ParseIP(assignment.VPNIP).To4()
			if ip == nil || seen[ip.String()] {
				continue
			}
			seen[ip.String()] = true
			ips = append(ips, ip.String())
		}
	}
	return ips
}

func (n *Network) Reconcile(ctx context.Context, st State) error {
	if err := n.validateHostInterfaces(ctx); err != nil {
		return err
	}
	for _, setting := range unique([]string{"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf." + n.C.WANInterface + ".rp_filter=0", "net.ipv4.conf." + n.C.ParentInterface + ".rp_filter=0"}) {
		if err := n.run(ctx, "sysctl", "-w", setting); err != nil {
			return fmt.Errorf("host sysctl %s: %w", setting, err)
		}
	}
	for _, e := range st.Environments {
		if !e.Enabled {
			continue
		}
		ns, _, _, _ := n.names(e)
		if !n.namespaceUsable(ctx, e) {
			if err := n.cleanupKernelResources(ctx, e); err != nil {
				return fmt.Errorf("cleanup stale environment %s: %w", e.ID, err)
			}
			if err := n.create(ctx, e, pendingBlockedClientIPs(st, e.ID)); err != nil {
				return fmt.Errorf("recreate environment %s: %w", e.ID, err)
			}
			continue
		}
		peer, _ := transit(e)
		if err := n.applyEnvFirewall(ctx, e, ns); err != nil {
			return fmt.Errorf("apply environment %s firewall: %w", e.ID, err)
		}
		for _, clientIP := range pendingBlockedClientIPs(st, e.ID) {
			if err := n.BlockClient(ctx, e, clientIP); err != nil {
				return fmt.Errorf("restore pending revoked-client block %s in %s: %w", clientIP, e.ID, err)
			}
		}
		if err := n.writeEnvConfig(e, peer); err != nil {
			return err
		}
		if err := n.startEnvironmentService(ctx, e); err != nil {
			return err
		}
	}
	if err := n.syncCCD(st); err != nil {
		return err
	}
	return n.EnsureRootFirewall(ctx, st)
}

func (n *Network) syncCCD(st State) error {
	for _, e := range st.Environments {
		if !e.Enabled {
			continue
		}
		if err := os.MkdirAll(ccdDir(n.C, e), 0755); err != nil {
			return err
		}
		_ = os.Chmod(ccdDir(n.C, e), 0755)
		want := map[string]bool{}
		for _, u := range st.Users {
			if !u.Enabled {
				continue
			}
			for _, a := range u.Assignments {
				if a.EnvironmentID == e.ID && a.Enabled {
					if err := WriteCCD(n.C, a, e); err != nil {
						return err
					}
					want[a.CN] = true
				}
			}
		}
		entries, err := os.ReadDir(ccdDir(n.C, e))
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() && !want[entry.Name()] {
				_ = os.Remove(filepath.Join(ccdDir(n.C, e), entry.Name()))
			}
		}
	}
	return nil
}
func WriteCCD(c Config, a Assignment, e Environment) error {
	_, vpn, err := net.ParseCIDR(c.VPNCIDR)
	if err != nil {
		return err
	}
	_, lan, err := net.ParseCIDR(e.HostIP)
	if err != nil {
		return err
	}
	routes := append([]string{lan.String()}, e.Routes...)
	seen := map[string]bool{}
	lines := []string{fmt.Sprintf("ifconfig-push %s %s", a.VPNIP, maskString(vpn))}
	for _, r := range routes {
		_, rn, x := net.ParseCIDR(r)
		if x != nil {
			return x
		}
		if !seen[rn.String()] {
			lines = append(lines, fmt.Sprintf("push \"route %s %s\"", rn.IP, maskString(rn)))
			seen[rn.String()] = true
		}
	}
	content := "# Managed by ovpn-multitenant\n" + strings.Join(lines, "\n") + "\n"
	path := filepath.Join(ccdDir(c, e), a.CN)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return err
	}
	return os.Chmod(path, 0644)
}
func listedNS(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == want {
			return true
		}
	}
	return false
}
func unique(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
