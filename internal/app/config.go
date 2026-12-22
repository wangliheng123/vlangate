// SPDX-License-Identifier: Apache-2.0
package app

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
var prefixRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,5}$`)
var groupRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)

type Config struct {
	Listen           string `json:"listen"`
	PublicURL        string `json:"public_url"`
	CookieSecure     bool   `json:"cookie_secure"`
	StateFile        string `json:"state_file"`
	SetupTokenFile   string `json:"setup_token_file"`
	WANInterface     string `json:"wan_interface"`
	ParentInterface  string `json:"parent_interface"`
	VPNCIDR          string `json:"vpn_cidr"`
	VPNServerIP      string `json:"vpn_server_ip"`
	ClientStartIP    string `json:"client_start_ip"`
	InternalPort     int    `json:"internal_openvpn_port"`
	ExternalPortBase int    `json:"external_port_base"`
	NamespacePrefix  string `json:"namespace_prefix"`
	VethPrefix       string `json:"veth_prefix"`
	EnvironmentDir   string `json:"environment_dir"`
	EasyRSADir       string `json:"easy_rsa_dir"`
	PKIDir           string `json:"pki_dir"`
	CACert           string `json:"ca_cert"`
	ServerCert       string `json:"server_cert"`
	ServerKey        string `json:"server_key"`
	CRLFile          string `json:"crl_file"`
	TLSCryptKey      string `json:"tls_crypt_key"`
	IPBinary         string `json:"ip_binary"`
	NftBinary        string `json:"nft_binary"`
	OpenVPNBinary    string `json:"openvpn_binary"`
	OpenVPNGroup     string `json:"openvpn_group"`
	SystemctlBinary  string `json:"systemctl_binary"`
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8088"
	}
	if c.StateFile == "" {
		c.StateFile = "/var/lib/ovpn-multitenant/state.json"
	}
	if c.SetupTokenFile == "" {
		c.SetupTokenFile = filepath.Join(filepath.Dir(c.StateFile), "setup.token")
	}
	if c.InternalPort == 0 {
		c.InternalPort = 1194
	}
	if c.ExternalPortBase == 0 {
		c.ExternalPortBase = 10000
	}
	if c.NamespacePrefix == "" {
		c.NamespacePrefix = "vpn-"
	}
	if c.VethPrefix == "" {
		c.VethPrefix = "ov"
	}
	if c.EnvironmentDir == "" {
		c.EnvironmentDir = "/etc/ovpn-multitenant/environments"
	}
	if c.EasyRSADir == "" {
		c.EasyRSADir = "/usr/share/easy-rsa"
	}
	if c.PKIDir == "" {
		c.PKIDir = "/etc/openvpn/easy-rsa/pki"
	}
	if c.CACert == "" {
		c.CACert = filepath.Join(c.PKIDir, "ca.crt")
	}
	if c.ServerCert == "" {
		c.ServerCert = filepath.Join(c.PKIDir, "issued/server.crt")
	}
	if c.ServerKey == "" {
		c.ServerKey = filepath.Join(c.PKIDir, "private/server.key")
	}
	if c.CRLFile == "" {
		c.CRLFile = filepath.Join(c.PKIDir, "crl.pem")
	}
	if c.TLSCryptKey == "" {
		c.TLSCryptKey = filepath.Join(c.PKIDir, "tls-crypt.key")
	}
	if c.IPBinary == "" {
		c.IPBinary = "/usr/sbin/ip"
	}
	if c.NftBinary == "" {
		c.NftBinary = "/usr/sbin/nft"
	}
	if c.OpenVPNBinary == "" {
		c.OpenVPNBinary = "/usr/sbin/openvpn"
	}
	if c.OpenVPNGroup == "" {
		c.OpenVPNGroup = "nobody"
	}
	if c.SystemctlBinary == "" {
		c.SystemctlBinary = "/usr/bin/systemctl"
	}
}
func LoadConfig(path string) (Config, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return Config{}, e
	}
	var c Config
	if e = json.Unmarshal(b, &c); e != nil {
		return Config{}, e
	}
	c.defaults()
	return c, c.Validate()
}
func (c Config) Validate() error {
	if !ifaceRE.MatchString(c.WANInterface) || !ifaceRE.MatchString(c.ParentInterface) {
		return fmt.Errorf("wan_interface and parent_interface must be valid Linux interface names")
	}
	if c.WANInterface == c.ParentInterface {
		return fmt.Errorf("wan_interface (%s) and parent_interface (%s) must be different; keep the public interface separate from the VLAN trunk", c.WANInterface, c.ParentInterface)
	}
	u, e := url.Parse(c.PublicURL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Scheme != "https" {
		return fmt.Errorf("public_url must be an HTTPS origin URL")
	}
	if !c.CookieSecure {
		return fmt.Errorf("cookie_secure must be true")
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("listen must bind to loopback host:port")
	}
	_, vn, e := net.ParseCIDR(c.VPNCIDR)
	if e != nil || vn.IP.To4() == nil {
		return fmt.Errorf("vpn_cidr must be IPv4 CIDR")
	}
	ones, bits := vn.Mask.Size()
	if bits != 32 || ones > 29 {
		return fmt.Errorf("vpn_cidr must be /29 or larger")
	}
	_, transit, _ := net.ParseCIDR("169.254.0.0/16")
	if overlaps(vn, transit) {
		return fmt.Errorf("vpn_cidr overlaps internal namespace transit range")
	}
	server := net.ParseIP(c.VPNServerIP).To4()
	start := net.ParseIP(c.ClientStartIP).To4()
	if server == nil || start == nil || !vn.Contains(server) || !vn.Contains(start) {
		return fmt.Errorf("VPN server/client-start IP must be within vpn_cidr")
	}
	if !server.Equal(firstHost(vn)) {
		return fmt.Errorf("vpn_server_ip must be first usable address %s", firstHost(vn))
	}
	if ipUint(start) <= ipUint(server) || ipUint(start) >= ipUint(broadcast(vn)) {
		return fmt.Errorf("client_start_ip must be after server and before broadcast")
	}
	if c.InternalPort < 1 || c.InternalPort > 65535 || c.ExternalPortBase < 1024 || c.ExternalPortBase+4094 > 65535 {
		return fmt.Errorf("invalid internal/external UDP port range")
	}
	if !prefixRE.MatchString(c.NamespacePrefix) || !prefixRE.MatchString(c.VethPrefix) {
		return fmt.Errorf("namespace_prefix and veth_prefix must be short safe identifiers")
	}
	if c.OpenVPNGroup != "" && !groupRE.MatchString(c.OpenVPNGroup) {
		return fmt.Errorf("openvpn_group must be a valid local group name")
	}
	for _, p := range []string{c.StateFile, c.SetupTokenFile, c.EnvironmentDir, c.PKIDir, c.EasyRSADir} {
		if strings.ContainsAny(p, "\r\n") {
			return fmt.Errorf("paths must not contain newlines")
		}
	}
	return nil
}
func firstHost(n *net.IPNet) net.IP { ip := append(net.IP(nil), n.IP.To4()...); ip[3]++; return ip }
func broadcast(n *net.IPNet) net.IP {
	ip := append(net.IP(nil), n.IP.To4()...)
	for i := range ip {
		ip[i] |= ^n.Mask[i]
	}
	return ip
}
func ipUint(ip net.IP) uint32 {
	v := ip.To4()
	return uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
}
func ip4(v uint32) net.IP           { return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }
func overlaps(a, b *net.IPNet) bool { return a.Contains(b.IP) || b.Contains(a.IP) }
