// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cfg(t *testing.T) Config {
	t.Helper()
	d := t.TempDir()
	return Config{Listen: "127.0.0.1:8088", PublicURL: "https://vpn.example.test", CookieSecure: true, StateFile: filepath.Join(d, "state.json"), SetupTokenFile: filepath.Join(d, "setup.token"), WANInterface: "ens18", ParentInterface: "ens19", VPNCIDR: "10.8.0.0/24", VPNServerIP: "10.8.0.1", ClientStartIP: "10.8.0.10", InternalPort: 1194, ExternalPortBase: 10000, NamespacePrefix: "vpn-", VethPrefix: "ov", EnvironmentDir: filepath.Join(d, "env"), EasyRSADir: filepath.Join(d, "easy-rsa"), PKIDir: filepath.Join(d, "pki"), CACert: filepath.Join(d, "pki/ca.crt"), ServerCert: filepath.Join(d, "pki/server.crt"), ServerKey: filepath.Join(d, "pki/server.key"), CRLFile: filepath.Join(d, "pki/crl.pem"), TLSCryptKey: filepath.Join(d, "pki/tls.key")}
}
func TestValidateConfigAndEnvironmentOverlappingCIDRs(t *testing.T) {
	c := cfg(t)
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	a := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24"}
	b := Environment{ID: "env-b", Name: "B", VLANID: 20, HostIP: "192.168.1.254/24"}
	if e := validateEnv(a, c); e != nil {
		t.Fatal(e)
	}
	if e := validateEnv(b, c); e != nil {
		t.Fatal(e)
	}
}
func TestValidateRejectTransitOverlap(t *testing.T) {
	c := cfg(t)
	e := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "169.254.0.41/30"}
	if validateEnv(e, c) == nil {
		t.Fatal("expected transit overlap rejected")
	}
}
func TestAllocIPIsPerEnvironment(t *testing.T) {
	c := cfg(t)
	st := State{Users: []User{{Username: "a", Assignments: []Assignment{{EnvironmentID: "env-a", VPNIP: "10.8.0.10"}}}}}
	a, e := allocIP(c, st, "env-a")
	if e != nil || a != "10.8.0.11" {
		t.Fatalf("env-a got %s %v", a, e)
	}
	b, e := allocIP(c, st, "env-b")
	if e != nil || b != "10.8.0.10" {
		t.Fatalf("env-b got %s %v", b, e)
	}
}

func TestAllocIPRequestedAllowsManualAndIsolatesPerEnvironment(t *testing.T) {
	c := cfg(t)
	st := State{Users: []User{{Username: "alice", Assignments: []Assignment{{EnvironmentID: "env-a", VPNIP: "10.8.0.10", Enabled: true}}}}}
	if got, err := allocIPRequested(c, st, "env-a", "10.8.0.50"); err != nil || got != "10.8.0.50" {
		t.Fatalf("manual address got=%q err=%v", got, err)
	}
	if got, err := allocIPRequested(c, st, "env-b", "10.8.0.10"); err != nil || got != "10.8.0.10" {
		t.Fatalf("same address in a different isolated environment should be allowed: got=%q err=%v", got, err)
	}
	if _, err := allocIPRequested(c, st, "env-a", "10.8.0.10"); err == nil {
		t.Fatal("duplicate address in the same environment must be rejected")
	}
	if _, err := allocIPRequested(c, st, "env-a", "10.8.0.1"); err == nil {
		t.Fatal("VPN server address must be rejected")
	}
	if _, err := allocIPRequested(c, st, "env-a", "10.8.1.255"); err == nil {
		t.Fatal("broadcast/out-of-pool address must be rejected")
	}
}

func TestManualIPRequiresSingleEnvironment(t *testing.T) {
	c := cfg(t)
	w := NewWeb(c, &Store{state: State{}}, nil)
	_, err := w.makeAssignmentsWithIP(State{}, "alice", []string{"env-a", "env-b"}, "10.8.0.50")
	if err == nil || !strings.Contains(err.Error(), "exactly one environment") {
		t.Fatalf("expected manual IP multi-environment validation, got %v", err)
	}
}

func TestPendingBlockedClientIPsOnlyDisabledAssignmentsForEnvironment(t *testing.T) {
	st := State{Users: []User{
		{Username: "alice", Assignments: []Assignment{
			{EnvironmentID: "env-a", VPNIP: "10.8.0.10", Enabled: false},
			{EnvironmentID: "env-b", VPNIP: "10.8.0.10", Enabled: false},
		}},
		{Username: "bob", Assignments: []Assignment{
			{EnvironmentID: "env-a", VPNIP: "10.8.0.11", Enabled: true},
			{EnvironmentID: "env-a", VPNIP: "10.8.0.12", Enabled: false},
		}},
	}}
	got := pendingBlockedClientIPs(st, "env-a")
	if strings.Join(got, ",") != "10.8.0.10,10.8.0.12" {
		t.Fatalf("unexpected blocked IPs: %#v", got)
	}
}

func TestChangeVPNIPRevokesOldCertAndCreatesNewAssignment(t *testing.T) {
	c := cfg(t)
	for _, dir := range []string{c.EasyRSADir, c.PKIDir, c.EnvironmentDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	oldCN := "u-alice-env-a-oldcert"
	for _, path := range []string{c.CACert, c.ServerCert, c.ServerKey, c.CRLFile, c.TLSCryptKey} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("placeholder"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A valid CA database row for the old client certificate.
	index := "V\t290101000000Z\t\t01\tunknown\t/CN=" + oldCN + "\n"
	if err := os.WriteFile(filepath.Join(c.PKIDir, "index.txt"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	easyScript := `#!/bin/sh
set -eu
case "$1" in
  build-client-full)
    mkdir -p "$EASYRSA_PKI/issued" "$EASYRSA_PKI/private"
    printf 'CLIENT CERT' > "$EASYRSA_PKI/issued/$2.crt"
    printf 'CLIENT KEY' > "$EASYRSA_PKI/private/$2.key"
    ;;
  revoke)
    awk -F '\t' -v OFS='\t' -v cn="$2" '$6 ~ ("CN=" cn) { $1="R" } { print }' "$EASYRSA_PKI/index.txt" > "$EASYRSA_PKI/index.txt.tmp"
    mv "$EASYRSA_PKI/index.txt.tmp" "$EASYRSA_PKI/index.txt"
    ;;
  gen-crl)
    printf 'NEW CRL' > "$EASYRSA_PKI/crl.pem"
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(c.EasyRSADir, "easyrsa"), []byte(easyScript), 0700); err != nil {
		t.Fatal(err)
	}
	env := Environment{ID: "env-a", Name: "Environment A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}
	old := Assignment{EnvironmentID: env.ID, VPNIP: "10.8.0.10", CN: oldCN, Enabled: true}
	if err := os.MkdirAll(ccdDir(c, env), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ccdDir(c, env), oldCN), []byte("old CCD"), 0644); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(st *State) error {
		st.Users = append(st.Users, User{Username: "alice", Enabled: true, Assignments: []Assignment{old}})
		st.Environments = append(st.Environments, env)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	n := NewNetwork(c)
	n.R = &recRunner{}
	w := NewWeb(c, store, n)
	w.sessions["admin-session"] = Session{User: "admin", Role: "admin", CSRF: "csrf-token", Expires: time.Now().Add(time.Hour)}
	form := "csrf=csrf-token&username=alice&environment_id=env-a&vpn_ip=10.8.0.50"
	req := httptest.NewRequest(http.MethodPost, "/admin/user/ip", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "ovpnmt_session", Value: "admin-session"})
	resp := httptest.NewRecorder()
	w.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusSeeOther {
		t.Fatalf("change IP response status=%d body=%s", resp.Code, resp.Body.String())
	}
	updated, ok := store.View().user("alice")
	if !ok || len(updated.Assignments) != 1 {
		t.Fatalf("updated user assignment missing: %+v", updated)
	}
	got := updated.Assignments[0]
	if !got.Enabled || got.VPNIP != "10.8.0.50" || got.CN == oldCN {
		t.Fatalf("assignment was not rotated correctly: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(ccdDir(c, env), oldCN)); !os.IsNotExist(err) {
		t.Fatalf("old CCD still exists, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(ccdDir(c, env), got.CN)); err != nil {
		t.Fatalf("new CCD missing: %v", err)
	}
	idx, err := os.ReadFile(filepath.Join(c.PKIDir, "index.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(idx), "R\t") {
		t.Fatalf("old client certificate was not marked revoked: %q", idx)
	}
}

func TestPasswordHash(t *testing.T) {
	h, e := HashPassword("correct-horse-battery")
	if e != nil {
		t.Fatal(e)
	}
	if !VerifyPassword(h, "correct-horse-battery") || VerifyPassword(h, "incorrect") {
		t.Fatal("password verification failed")
	}
}
func TestProfilePortalOnlyAuthorizedAndEmbedsCert(t *testing.T) {
	c := cfg(t)
	cn := "u-alice-env-a-12345678"
	for _, p := range []string{c.CACert, c.TLSCryptKey, filepath.Join(c.PKIDir, "issued", cn+".crt"), filepath.Join(c.PKIDir, "private", cn+".key")} {
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte("PEM TEST"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	env := Environment{ID: "env-a", Name: "Environment A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}
	as := Assignment{EnvironmentID: "env-a", VPNIP: "10.8.0.10", CN: cn, Enabled: true}
	store := &Store{path: filepath.Join(t.TempDir(), "state.json"), state: State{Version: 1, Users: []User{{Username: "alice", Enabled: true, Assignments: []Assignment{as}}}, Environments: []Environment{env}}}
	w := NewWeb(c, store, nil)
	w.sessions["session"] = Session{User: "alice", Role: "user", CSRF: "token", Expires: time.Now().Add(time.Hour)}
	req := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "ovpnmt_session", Value: "session"})
		rr := httptest.NewRecorder()
		w.Handler().ServeHTTP(rr, r)
		return rr
	}
	ok := req("/portal/profile/env-a")
	if ok.Code != 200 || !strings.Contains(ok.Body.String(), "remote vpn.example.test 10010") || !strings.Contains(ok.Body.String(), "PEM TEST") {
		t.Fatalf("profile response %d: %s", ok.Code, ok.Body.String())
	}
	no := req("/portal/profile/env-b")
	if no.Code != 403 {
		t.Fatalf("expected 403 got %d", no.Code)
	}
}
func TestDisabledAssignmentCannotDownloadExistingProfile(t *testing.T) {
	c := cfg(t)
	cn := "u-alice-env-a-disabled1"
	for _, p := range []string{c.CACert, c.TLSCryptKey, filepath.Join(c.PKIDir, "issued", cn+".crt"), filepath.Join(c.PKIDir, "private", cn+".key")} {
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte("PEM TEST"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	env := Environment{ID: "env-a", Name: "Environment A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}
	as := Assignment{EnvironmentID: "env-a", VPNIP: "10.8.0.10", CN: cn, Enabled: false}
	store := &Store{path: filepath.Join(t.TempDir(), "state.json"), state: State{Version: 1, Users: []User{{Username: "alice", Enabled: true, Assignments: []Assignment{as}}}, Environments: []Environment{env}}}
	w := NewWeb(c, store, nil)
	w.sessions["session"] = Session{User: "alice", Role: "user", CSRF: "token", Expires: time.Now().Add(time.Hour)}
	r := httptest.NewRequest("GET", "/portal/profile/env-a", nil)
	r.AddCookie(&http.Cookie{Name: "ovpnmt_session", Value: "session"})
	rr := httptest.NewRecorder()
	w.Handler().ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("disabled assignment must return 403, got %d", rr.Code)
	}
}

func TestRevokeRebuildsCRLIdempotently(t *testing.T) {
	c := cfg(t)
	if err := os.MkdirAll(c.EasyRSADir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.PKIDir, 0700); err != nil {
		t.Fatal(err)
	}
	cn := "u-alice-env-a-revoked1"
	index := "R\t260101000000Z\t260102000000Z\t01\tunknown\t/CN=" + cn + "\n"
	if err := os.WriteFile(filepath.Join(c.PKIDir, "index.txt"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "easy-rsa.log")
	script := "#!/bin/sh\nprintf '%s\n' \"$*\" >> '" + logPath + "'\nif [ \"$1\" = gen-crl ]; then printf 'CRL' > \"$EASYRSA_PKI/crl.pem\"; fi\n"
	bin := filepath.Join(c.EasyRSADir, "easyrsa")
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := (PKI{C: c}).Revoke(context.Background(), cn); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(calls)) != "gen-crl" {
		t.Fatalf("already-revoked cert should only regenerate CRL, calls=%q", calls)
	}
	fi, err := os.Stat(c.CRLFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("CRL permissions should be 0644, got %o", fi.Mode().Perm())
	}
}

func TestReconcilePendingRevocationRemovesGrantAndDisabledUser(t *testing.T) {
	c := cfg(t)
	if err := os.MkdirAll(c.EasyRSADir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.PKIDir, 0700); err != nil {
		t.Fatal(err)
	}
	cn := "u-alice-env-a-revoked2"
	index := "R\t260101000000Z\t260102000000Z\t02\tunknown\t/CN=" + cn + "\n"
	if err := os.WriteFile(filepath.Join(c.PKIDir, "index.txt"), []byte(index), 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = gen-crl ]; then printf 'CRL' > \"$EASYRSA_PKI/crl.pem\"; fi\n"
	if err := os.WriteFile(filepath.Join(c.EasyRSADir, "easyrsa"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	env := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}
	as := Assignment{EnvironmentID: "env-a", VPNIP: "10.8.0.10", CN: cn, Enabled: false}
	if err := os.MkdirAll(ccdDir(c, env), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ccdDir(c, env), cn), []byte("ccd"), 0644); err != nil {
		t.Fatal(err)
	}
	store := &Store{path: filepath.Join(t.TempDir(), "state.json"), state: State{Version: 1, Users: []User{{Username: "alice", Enabled: false, Assignments: []Assignment{as}}}, Environments: []Environment{env}}}
	n := NewNetwork(c)
	rr := &recRunner{}
	n.R = rr
	w := NewWeb(c, store, n)
	if err := w.ReconcileRevocations(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := store.View()
	if len(got.Users) != 0 {
		t.Fatalf("disabled user with all grants revoked should be removed: %+v", got.Users)
	}
	if _, err := os.Stat(filepath.Join(ccdDir(c, env), cn)); !os.IsNotExist(err) {
		t.Fatalf("CCD should be removed, stat err=%v", err)
	}
	blocked := false
	for _, cmd := range rr.commands {
		if strings.Contains(string(cmd.input), "add element inet ovpn_mt_filter blocked_clients { 10.8.0.10 }") {
			blocked = true
		}
	}
	if !blocked {
		t.Fatal("startup reconciliation did not install blocked client IP")
	}
}

func TestTemplatesParse(t *testing.T) {
	_, e := template.New("p").Funcs(template.FuncMap{"PortBasePlus": func(x int) int { return 10000 + x }}).Parse(page)
	if e != nil {
		t.Fatal(e)
	}
}
func TestStoreAtomicPersistence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "db.json")
	s, e := OpenStore(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Update(func(st *State) error { st.Admins = append(st.Admins, Admin{Username: "root"}); return nil }); e != nil {
		t.Fatal(e)
	}
	r, e := OpenStore(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.View().Admins) != 1 {
		t.Fatal("state not persisted")
	}
	fi, e := os.Stat(p)
	if e != nil {
		t.Fatal(e)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("state mode %o", fi.Mode().Perm())
	}
}

type recCmd struct {
	cmd   string
	args  []string
	input []byte
}
type recRunner struct{ commands []recCmd }

func (r *recRunner) Run(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
	r.commands = append(r.commands, recCmd{name, append([]string{}, args...), append([]byte{}, input...)})
	return nil, nil
}

type failTableListRunner struct{ commands []recCmd }

func (r *failTableListRunner) Run(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
	r.commands = append(r.commands, recCmd{name, append([]string{}, args...), append([]byte{}, input...)})
	if len(args) >= 2 && args[0] == "list" && args[1] == "table" {
		return nil, errors.New("table not found")
	}
	return nil, nil
}

func TestEnsureRootFirewallUsesMultilineNftChains(t *testing.T) {
	c := cfg(t)
	rr := &failTableListRunner{}
	n := NewNetwork(c)
	n.R = rr
	if err := n.EnsureRootFirewall(context.Background(), State{}); err != nil {
		t.Fatal(err)
	}
	var scripts []string
	for _, cmd := range rr.commands {
		if cmd.cmd == c.NftBinary && len(cmd.args) >= 2 && cmd.args[0] == "-f" {
			scripts = append(scripts, string(cmd.input))
		}
	}
	if len(scripts) != 3 {
		t.Fatalf("expected three nft scripts, got %d: %#v", len(scripts), scripts)
	}
	nat := scripts[0]
	if !strings.Contains(nat, "}\n chain postrouting {") {
		t.Fatalf("NAT chains must be separated by a newline: %q", nat)
	}
	if strings.Contains(nat, "; } chain postrouting") {
		t.Fatalf("NAT chains unexpectedly emitted on one line: %q", nat)
	}
}
func TestNamespaceNATHasBothHooks(t *testing.T) {
	c := cfg(t)
	rr := &recRunner{}
	n := NewNetwork(c)
	n.R = rr
	e := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24"}
	if err := n.applyEnvFirewall(context.Background(), e, "vpn-env-a"); err != nil {
		t.Fatal(err)
	}
	var script string
	for _, cmd := range rr.commands {
		if strings.Contains(string(cmd.input), "table ip ovpn_mt_nat") {
			script = string(cmd.input)
		}
	}
	for _, want := range []string{"prerouting priority dstnat", "postrouting priority srcnat", "snat to 192.168.1.254", "set blocked_clients", "ip saddr @blocked_clients drop", "ip daddr @blocked_clients drop", "}\n chain postrouting {"} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in %s", want, script)
		}
	}
	if strings.Contains(script, "; } chain postrouting") {
		t.Fatalf("NAT chains unexpectedly emitted on one line: %q", script)
	}
}
func TestBlockAndUnblockClientUseNamespaceScopedNftSet(t *testing.T) {
	c := cfg(t)
	rr := &recRunner{}
	n := NewNetwork(c)
	n.R = rr
	e := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24"}
	if err := n.BlockClient(context.Background(), e, "10.8.0.10"); err != nil {
		t.Fatal(err)
	}
	if err := n.UnblockClient(context.Background(), e, "10.8.0.10"); err != nil {
		t.Fatal(err)
	}
	if len(rr.commands) != 2 {
		t.Fatalf("expected two nft operations, got %d", len(rr.commands))
	}
	if !strings.Contains(string(rr.commands[0].input), "add element inet ovpn_mt_filter blocked_clients { 10.8.0.10 }") {
		t.Fatalf("unexpected block script: %q", rr.commands[0].input)
	}
	if !strings.Contains(string(rr.commands[1].input), "delete element inet ovpn_mt_filter blocked_clients { 10.8.0.10 }") {
		t.Fatalf("unexpected unblock script: %q", rr.commands[1].input)
	}
}

func TestNetnsListedExact(t *testing.T) {
	if !listedNS("vpn-a (id: 1)\nvpn-ab (id:2)", "vpn-a") {
		t.Fatal("missed namespace")
	}
	if listedNS("vpn-ab (id:2)", "vpn-a") {
		t.Fatal("prefix match")
	}
}
func TestRequestIPIgnoresUntrustedProxyHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.1:123"
	r.Header.Set("X-Real-IP", "203.0.113.2")
	if got := requestIP(r); got != "198.51.100.1" {
		t.Fatal(got)
	}
	r.RemoteAddr = "127.0.0.1:8080"
	if got := requestIP(r); got != "203.0.113.2" {
		t.Fatal(got)
	}
}
func TestBroadcast(t *testing.T) {
	_, n, e := net.ParseCIDR("10.0.0.0/24")
	if e != nil {
		t.Fatal(e)
	}
	if got := broadcast(n).String(); got != "10.0.0.255" {
		t.Fatal(got)
	}
}

func TestAdminTemplateExposesOptionalManualVPNIP(t *testing.T) {
	c := cfg(t)
	w := NewWeb(c, &Store{state: State{}}, nil)
	data := map[string]any{
		"Session": Session{User: "admin", Role: "admin", CSRF: "x"},
		"State":   State{Environments: []Environment{{ID: "env-a", Name: "Env A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}}},
		"Rows": []struct {
			User  User
			Items []PortalEnv
		}{},
		"PortBase": c.ExternalPortBase,
	}
	r := httptest.NewRecorder()
	w.render(r, "admin", data)
	body := r.Body.String()
	if r.Code != 200 || !strings.Contains(body, `name="vpn_ip"`) || !strings.Contains(body, "留空自动分配") {
		t.Fatalf("admin template must offer an optional manual VPN IP: status=%d body=%s", r.Code, body)
	}
}

func TestAdminTemplateExecutes(t *testing.T) {
	c := cfg(t)
	w := NewWeb(c, &Store{state: State{}}, nil)
	data := map[string]any{
		"Session": Session{User: "admin", Role: "admin", CSRF: "x"},
		"State":   State{Environments: []Environment{{ID: "env-a", Name: "Env A", VLANID: 10, HostIP: "192.168.1.254/24", Enabled: true}}},
		"Rows": []struct {
			User  User
			Items []PortalEnv
		}{},
		"PortBase": c.ExternalPortBase,
	}
	r := httptest.NewRecorder()
	w.render(r, "admin", data)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "Env A") || !strings.Contains(r.Body.String(), "10010") {
		t.Fatalf("admin template did not render: status=%d body=%s", r.Code, r.Body.String())
	}
}

func TestWriteEnvConfigUsesConfiguredOpenVPNGroup(t *testing.T) {
	c := cfg(t)
	c.OpenVPNGroup = "nobody"
	e := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24"}
	n := NewNetwork(c)
	if err := n.writeEnvConfig(e, "169.254.0.41"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(serverConf(c, e))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "group nobody\n") {
		t.Fatalf("OpenVPN config did not use configured group: %s", b)
	}
	if !strings.Contains(string(b), "dh none\n") {
		t.Fatalf("OpenVPN 2.6 server config must disable legacy DH parameters: %s", b)
	}
	if !strings.Contains(string(b), "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n") {
		t.Fatalf("OpenVPN server config must declare modern data ciphers: %s", b)
	}
}

func TestConfigRejectsInvalidOpenVPNGroup(t *testing.T) {
	c := cfg(t)
	c.OpenVPNGroup = "nobody;touch /tmp/pwned"
	if err := c.Validate(); err == nil {
		t.Fatal("expected invalid OpenVPN group to be rejected")
	}
}

func TestNamespaceIPCommandRunsIPInsideNamespace(t *testing.T) {
	c := cfg(t)
	rr := &recRunner{}
	n := NewNetwork(c)
	n.R = rr
	if err := n.nsIP(context.Background(), "vpn-env-a", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	if len(rr.commands) != 1 {
		t.Fatalf("expected one command, got %d", len(rr.commands))
	}
	got := rr.commands[0]
	want := []string{"netns", "exec", "vpn-env-a", c.IPBinary, "link", "set", "lo", "up"}
	if got.cmd != c.IPBinary || strings.Join(got.args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("wrong namespace ip command: executable=%q args=%q; want executable=%q args=%q", got.cmd, got.args, c.IPBinary, want)
	}
}

func TestConfigRejectsWANAndTrunkSameInterface(t *testing.T) {
	c := cfg(t)
	c.ParentInterface = c.WANInterface
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must be different") {
		t.Fatalf("expected WAN/trunk safety rejection, got %v", err)
	}
}

func TestMountInfoHasTargetAndUnescapesPath(t *testing.T) {
	mountInfo := "36 25 0:32 / /run/netns/vpn-env-a rw,nosuid,nodev - nsfs nsfs rw\n" +
		"37 25 0:32 / /run/netns/with\\040space rw - nsfs nsfs rw\n"
	if !mountInfoHasTarget(mountInfo, "/run/netns/vpn-env-a") {
		t.Fatal("expected named namespace mount to be found")
	}
	if !mountInfoHasTarget(mountInfo, "/run/netns/with space") {
		t.Fatal("expected escaped mount path to be decoded")
	}
	if mountInfoHasTarget(mountInfo, "/run/netns/not-present") {
		t.Fatal("unexpected namespace mount found")
	}
}

func TestControllerSystemdUnitDoesNotPrivateMountNamespace(t *testing.T) {
	b, err := os.ReadFile("../../systemd/ovpn-mt-controller.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	for _, required := range []string{"PrivateTmp=false", "PrivateMounts=no", "ProtectSystem=no", "ProtectHome=no"} {
		if !strings.Contains(unit, required) {
			t.Fatalf("controller unit missing %q", required)
		}
	}
	for _, forbidden := range []string{"PrivateTmp=true", "ProtectSystem=full", "ProtectSystem=strict", "ProtectHome=true"} {
		if strings.Contains(unit, forbidden) {
			t.Fatalf("controller unit contains mount-isolation setting %q", forbidden)
		}
	}
}

func TestEnvironmentSystemdUnitHasRestartRateLimit(t *testing.T) {
	b, err := os.ReadFile("../../systemd/ovpn-mt-env@.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	for _, required := range []string{"StartLimitIntervalSec=60", "StartLimitBurst=5", "CAP_SYS_ADMIN", "CAP_NET_ADMIN"} {
		if !strings.Contains(unit, required) {
			t.Fatalf("environment unit missing %q", required)
		}
	}
}

func TestStartEnvironmentServiceResetsFailureBeforeStart(t *testing.T) {
	c := cfg(t)
	rr := &recRunner{}
	n := NewNetwork(c)
	n.R = rr
	e := Environment{ID: "env-a", Name: "A", VLANID: 10, HostIP: "192.168.1.254/24"}
	if err := n.startEnvironmentService(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if len(rr.commands) != 3 {
		t.Fatalf("expected reset-failed, enable --now, is-active; got %d commands", len(rr.commands))
	}
	want := [][]string{
		{"reset-failed", "ovpn-mt-env@env-a.service"},
		{"enable", "--now", "ovpn-mt-env@env-a.service"},
		{"is-active", "ovpn-mt-env@env-a.service"},
	}
	for i, cmd := range rr.commands {
		if strings.Join(cmd.args, "\x00") != strings.Join(want[i], "\x00") {
			t.Fatalf("command %d args=%q want=%q", i, cmd.args, want[i])
		}
	}
}
