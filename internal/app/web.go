// SPDX-License-Identifier: Apache-2.0
package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var usernameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,31}$`)
var envIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)

type Session struct {
	User, Role, CSRF string
	Expires          time.Time
}
type PortalEnv struct {
	Env        Environment
	Assignment Assignment
	Port       int
}
type Web struct {
	C        Config
	S        *Store
	N        *Network
	P        PKI
	mu       sync.Mutex
	ops      sync.Mutex
	sessions map[string]Session
	fails    map[string]struct {
		N  int
		At time.Time
	}
}

func NewWeb(c Config, s *Store, n *Network) *Web {
	return &Web{C: c, S: s, N: n, P: PKI{C: c}, sessions: map[string]Session{}, fails: map[string]struct {
		N  int
		At time.Time
	}{}}
}
func (w *Web) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/", w.home)
	m.HandleFunc("/healthz", func(rw http.ResponseWriter, r *http.Request) { rw.Write([]byte("ok\n")) })
	m.HandleFunc("/setup", w.setup)
	m.HandleFunc("/login", w.login)
	m.HandleFunc("/logout", w.logout)
	m.HandleFunc("/portal", w.portal)
	m.HandleFunc("/portal/profile/", w.profile)
	m.HandleFunc("/admin", w.admin)
	m.HandleFunc("/admin/env/create", w.createEnv)
	m.HandleFunc("/admin/env/delete", w.deleteEnv)
	m.HandleFunc("/admin/user/create", w.createUser)
	m.HandleFunc("/admin/user/grant", w.grant)
	m.HandleFunc("/admin/user/ip", w.changeIP)
	m.HandleFunc("/admin/user/revoke", w.revoke)
	m.HandleFunc("/admin/user/delete", w.deleteUser)
	m.HandleFunc("/admin/user/password", w.resetPassword)
	return secureHeaders(m)
}
func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}
func (w *Web) render(rw http.ResponseWriter, name string, data any) {
	t := template.Must(template.New("p").Funcs(template.FuncMap{"PortBasePlus": func(vlan int) int { return w.C.ExternalPortBase + vlan }}).Parse(page))
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if e := t.ExecuteTemplate(rw, name, data); e != nil {
		log.Printf("render %s: %v", name, e)
		http.Error(rw, "render error", 500)
	}
}
func (w *Web) home(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	if s, ok := w.session(r); ok {
		if s.Role == "admin" {
			http.Redirect(rw, r, "/admin", 303)
		} else {
			http.Redirect(rw, r, "/portal", 303)
		}
		return
	}
	if len(w.S.View().Admins) == 0 {
		http.Redirect(rw, r, "/setup", 303)
	} else {
		http.Redirect(rw, r, "/login", 303)
	}
}
func (w *Web) setup(rw http.ResponseWriter, r *http.Request) {
	if len(w.S.View().Admins) > 0 {
		http.Redirect(rw, r, "/login", 303)
		return
	}
	token, err := os.ReadFile(w.C.SetupTokenFile)
	if err != nil {
		http.Error(rw, "bootstrap token unavailable", 503)
		return
	}
	if r.Method == http.MethodGet {
		w.render(rw, "setup", nil)
		return
	}
	if !w.post(rw, r) {
		return
	}
	provided := r.FormValue("token")
	if subtle.ConstantTimeCompare([]byte(provided), []byte(strings.TrimSpace(string(token)))) != 1 {
		http.Error(rw, "invalid setup token", 403)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if !usernameRE.MatchString(username) {
		http.Error(rw, "invalid username", 400)
		return
	}
	hash, err := HashPassword(r.FormValue("password"))
	if err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	if err = w.S.Update(func(s *State) error {
		if len(s.Admins) > 0 {
			return fmt.Errorf("admin already initialized")
		}
		s.Admins = append(s.Admins, Admin{Username: username, PasswordHash: hash})
		return nil
	}); err != nil {
		http.Error(rw, err.Error(), 409)
		return
	}
	_ = os.Remove(w.C.SetupTokenFile)
	http.Redirect(rw, r, "/login?created=1", 303)
}
func (w *Web) login(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.render(rw, "login", map[string]bool{"Created": r.URL.Query().Get("created") == "1"})
		return
	}
	if !w.post(rw, r) {
		return
	}
	ip := requestIP(r)
	w.mu.Lock()
	f := w.fails[ip]
	if time.Since(f.At) > 5*time.Minute {
		f.N = 0
	}
	if f.N >= 10 {
		w.mu.Unlock()
		http.Error(rw, "too many attempts", 429)
		return
	}
	w.mu.Unlock()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	state := w.S.View()
	role := ""
	for _, a := range state.Admins {
		if a.Username == username && VerifyPassword(a.PasswordHash, password) {
			role = "admin"
		}
	}
	if role == "" {
		if u, ok := state.user(username); ok && u.Enabled && VerifyPassword(u.PasswordHash, password) {
			role = "user"
		}
	}
	if role == "" {
		w.mu.Lock()
		f := w.fails[ip]
		if time.Since(f.At) > 5*time.Minute {
			f.N = 0
		}
		f.N++
		f.At = time.Now()
		w.fails[ip] = f
		w.mu.Unlock()
		http.Error(rw, "invalid username or password", 401)
		return
	}
	w.mu.Lock()
	delete(w.fails, ip)
	for k, v := range w.sessions {
		if time.Now().After(v.Expires) {
			delete(w.sessions, k)
		}
	}
	token := random(32)
	csrf := random(24)
	w.sessions[token] = Session{User: username, Role: role, CSRF: csrf, Expires: time.Now().Add(12 * time.Hour)}
	w.mu.Unlock()
	http.SetCookie(rw, &http.Cookie{Name: "ovpnmt_session", Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 43200})
	if role == "admin" {
		http.Redirect(rw, r, "/admin", 303)
	} else {
		http.Redirect(rw, r, "/portal", 303)
	}
}
func (w *Web) logout(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrf(r, s) {
		return
	}
	if c, e := r.Cookie("ovpnmt_session"); e == nil {
		w.mu.Lock()
		delete(w.sessions, c.Value)
		w.mu.Unlock()
	}
	http.SetCookie(rw, &http.Cookie{Name: "ovpnmt_session", Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	http.Redirect(rw, r, "/login", 303)
}
func (w *Web) session(r *http.Request) (Session, bool) {
	c, e := r.Cookie("ovpnmt_session")
	if e != nil {
		return Session{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.sessions[c.Value]
	if !ok || time.Now().After(s.Expires) {
		delete(w.sessions, c.Value)
		return Session{}, false
	}
	return s, true
}
func (w *Web) require(rw http.ResponseWriter, r *http.Request, role string) (Session, bool) {
	s, ok := w.session(r)
	if !ok {
		http.Redirect(rw, r, "/login", 303)
		return Session{}, false
	}
	if role != "" && s.Role != role {
		http.Error(rw, "forbidden", 403)
		return Session{}, false
	}
	return s, true
}
func (w *Web) post(rw http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(rw, "method not allowed", 405)
		return false
	}
	r.Body = http.MaxBytesReader(rw, r.Body, 64<<10)
	if e := r.ParseForm(); e != nil {
		http.Error(rw, "invalid form", 400)
		return false
	}
	return true
}
func (w *Web) csrf(r *http.Request, s Session) bool {
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.CSRF)) != 1 {
		return false
	}
	return true
}
func (w *Web) csrfOrFail(rw http.ResponseWriter, r *http.Request, s Session) bool {
	if !w.csrf(r, s) {
		http.Error(rw, "CSRF validation failed", 403)
		return false
	}
	return true
}
func requestIP(r *http.Request) string {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(strings.Trim(host, "[]"))
	if peer != nil && peer.IsLoopback() {
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
	}
	return host
}
func random(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (w *Web) portal(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "user")
	if !ok {
		return
	}
	u, ok := w.S.View().user(s.User)
	if !ok || !u.Enabled {
		http.Error(rw, "account disabled", 403)
		return
	}
	st := w.S.View()
	var items []PortalEnv
	for _, a := range u.Assignments {
		e, exists := st.env(a.EnvironmentID)
		if exists && e.Enabled && a.Enabled {
			items = append(items, PortalEnv{Env: e, Assignment: a, Port: externalPort(w.C, e)})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Env.ID < items[j].Env.ID })
	w.render(rw, "portal", map[string]any{"Session": s, "User": u, "Environments": items})
}
func (w *Web) profile(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "user")
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/portal/profile/")
	if !envIDRE.MatchString(id) {
		http.NotFound(rw, r)
		return
	}
	st := w.S.View()
	u, ok := st.user(s.User)
	if !ok || !u.Enabled {
		http.Error(rw, "account disabled", 403)
		return
	}
	a, ok := u.assignment(id)
	if !ok || !a.Enabled {
		http.Error(rw, "not authorized for environment", 403)
		return
	}
	e, ok := st.env(id)
	if !ok || !e.Enabled {
		http.Error(rw, "environment unavailable", 503)
		return
	}
	b, err := w.buildProfile(a, e)
	if err != nil {
		log.Printf("profile error user=%s env=%s: %v", s.User, id, err)
		http.Error(rw, "profile generation failed", 503)
		return
	}
	rw.Header().Set("Content-Type", "application/x-openvpn-profile")
	rw.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", s.User+"-"+id+".ovpn"))
	rw.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	rw.Header().Set("Pragma", "no-cache")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	log.Printf("profile downloaded user=%s env=%s", s.User, id)
	rw.Write(b)
}
func (w *Web) buildProfile(a Assignment, e Environment) ([]byte, error) {
	read := func(p string) (string, error) { b, err := os.ReadFile(p); return strings.TrimSpace(string(b)), err }
	ca, err := read(w.C.CACert)
	if err != nil {
		return nil, err
	}
	cert, err := read(filepath.Join(w.C.PKIDir, "issued", a.CN+".crt"))
	if err != nil {
		return nil, err
	}
	key, err := read(filepath.Join(w.C.PKIDir, "private", a.CN+".key"))
	if err != nil {
		return nil, err
	}
	tls, err := read(w.C.TLSCryptKey)
	if err != nil {
		return nil, err
	}
	u, err := urlParseHost(w.C.PublicURL)
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf(`client
dev tun
proto udp4
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name server name
auth-nocache
verb 3
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305

<ca>
%s
</ca>
<cert>
%s
</cert>
<key>
%s
</key>
<tls-crypt>
%s
</tls-crypt>
`, u, externalPort(w.C, e), ca, cert, key, tls)
	return []byte(text), nil
}
func urlParseHost(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid public_url")
	}
	return u.Hostname(), nil
}
func (w *Web) admin(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	st := w.S.View()
	sort.Slice(st.Environments, func(i, j int) bool { return st.Environments[i].ID < st.Environments[j].ID })
	sort.Slice(st.Users, func(i, j int) bool { return st.Users[i].Username < st.Users[j].Username })
	type Row struct {
		User  User
		Items []PortalEnv
	}
	rows := []Row{}
	for _, u := range st.Users {
		row := Row{User: u}
		for _, a := range u.Assignments {
			if e, ok := st.env(a.EnvironmentID); ok {
				row.Items = append(row.Items, PortalEnv{Env: e, Assignment: a, Port: externalPort(w.C, e)})
			}
		}
		rows = append(rows, row)
	}
	w.render(rw, "admin", map[string]any{"Session": s, "State": st, "Rows": rows, "PortBase": w.C.ExternalPortBase})
}
func (w *Web) createEnv(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	vid, _ := strconv.Atoi(r.FormValue("vlan_id"))
	e := Environment{ID: strings.TrimSpace(r.FormValue("id")), Name: strings.TrimSpace(r.FormValue("name")), VLANID: vid, HostIP: strings.TrimSpace(r.FormValue("host_ip")), Gateway: strings.TrimSpace(r.FormValue("gateway")), Routes: csv(r.FormValue("routes")), Enabled: true, CreatedAt: time.Now().UTC()}
	if err := validateEnv(e, w.C); err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	st := w.S.View()
	for _, x := range st.Environments {
		if x.ID == e.ID || x.VLANID == e.VLANID {
			http.Error(rw, "environment ID or VLAN already exists", 409)
			return
		}
	}
	if err := w.N.Create(r.Context(), e); err != nil {
		http.Error(rw, "create environment: "+err.Error(), 500)
		return
	}
	if err := w.S.Update(func(st *State) error { st.Environments = append(st.Environments, e); return nil }); err != nil {
		_ = w.N.Delete(context.Background(), e)
		http.Error(rw, err.Error(), 500)
		return
	}
	if err := w.N.EnsureRootFirewall(r.Context(), w.S.View()); err != nil {
		http.Error(rw, "environment created but host firewall update failed: "+err.Error(), 500)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}
func (w *Web) deleteEnv(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	id := r.FormValue("id")
	st := w.S.View()
	e, ok := st.env(id)
	if !ok {
		http.NotFound(rw, r)
		return
	}
	for _, u := range st.Users {
		if _, exists := u.assignment(id); exists {
			http.Error(rw, "revoke all user grants before deleting environment", 409)
			return
		}
	}
	if err := w.N.Delete(r.Context(), e); err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	if err := w.S.Update(func(st *State) error {
		out := st.Environments[:0]
		for _, x := range st.Environments {
			if x.ID != id {
				out = append(out, x)
			}
		}
		st.Environments = out
		return nil
	}); err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	if err := w.N.EnsureRootFirewall(r.Context(), w.S.View()); err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}
func (w *Web) createUser(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	name := strings.TrimSpace(r.FormValue("username"))
	if !usernameRE.MatchString(name) {
		http.Error(rw, "invalid username", 400)
		return
	}
	st := w.S.View()
	if _, exists := st.user(name); exists {
		http.Error(rw, "user already exists", 409)
		return
	}
	hash, err := HashPassword(r.FormValue("password"))
	if err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	assignments, err := w.makeAssignmentsWithIP(st, name, r.Form["environment_ids"], strings.TrimSpace(r.FormValue("vpn_ip")))
	if err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	u := User{Username: name, PasswordHash: hash, Enabled: true, Assignments: assignments, CreatedAt: time.Now().UTC()}
	issued := []Assignment{}
	rollback := func() {
		for _, a := range issued {
			if e, ok := st.env(a.EnvironmentID); ok {
				_ = w.N.BlockClient(context.Background(), e, a.VPNIP)
				_ = os.Remove(filepath.Join(ccdDir(w.C, e), a.CN))
			}
			_ = w.P.Revoke(context.Background(), a.CN)
		}
	}
	for _, a := range assignments {
		if err = w.P.Issue(r.Context(), a.CN); err != nil {
			rollback()
			http.Error(rw, "issue certificate: "+err.Error(), 500)
			return
		}
		issued = append(issued, a)
		e, _ := st.env(a.EnvironmentID)
		if err = WriteCCD(w.C, a, e); err != nil {
			rollback()
			http.Error(rw, "write CCD: "+err.Error(), 500)
			return
		}
		if err = w.N.UnblockClient(r.Context(), e, a.VPNIP); err != nil {
			rollback()
			http.Error(rw, "unblock allocated VPN IP: "+err.Error(), 500)
			return
		}
	}
	if err = w.S.Update(func(st *State) error {
		if _, ok := st.user(name); ok {
			return fmt.Errorf("user already exists")
		}
		st.Users = append(st.Users, u)
		return nil
	}); err != nil {
		rollback()
		http.Error(rw, err.Error(), 500)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}
func (w *Web) grant(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	name, id := r.FormValue("username"), r.FormValue("environment_id")
	st := w.S.View()
	u, ok := st.user(name)
	if !ok {
		http.NotFound(rw, r)
		return
	}
	if !u.Enabled {
		http.Error(rw, "user account is disabled; finish deletion/revocation first", 409)
		return
	}
	if _, ok := u.assignment(id); ok {
		http.Redirect(rw, r, "/admin", 303)
		return
	}
	a, err := w.makeAssignmentsWithIP(st, name, []string{id}, strings.TrimSpace(r.FormValue("vpn_ip")))
	if err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	e, _ := st.env(id)
	if err = w.P.Issue(r.Context(), a[0].CN); err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	if err = WriteCCD(w.C, a[0], e); err != nil {
		_ = w.P.Revoke(context.Background(), a[0].CN)
		http.Error(rw, err.Error(), 500)
		return
	}
	if err = w.N.UnblockClient(r.Context(), e, a[0].VPNIP); err != nil {
		_ = w.N.BlockClient(context.Background(), e, a[0].VPNIP)
		_ = os.Remove(filepath.Join(ccdDir(w.C, e), a[0].CN))
		_ = w.P.Revoke(context.Background(), a[0].CN)
		http.Error(rw, err.Error(), 500)
		return
	}
	u.Assignments = append(u.Assignments, a[0])
	if err = w.S.Update(func(st *State) error { st.putUser(u); return nil }); err != nil {
		_ = w.N.BlockClient(context.Background(), e, a[0].VPNIP)
		_ = os.Remove(filepath.Join(ccdDir(w.C, e), a[0].CN))
		_ = w.P.Revoke(context.Background(), a[0].CN)
		http.Error(rw, err.Error(), 500)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}
func (w *Web) changeIP(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()

	name := strings.TrimSpace(r.FormValue("username"))
	envID := strings.TrimSpace(r.FormValue("environment_id"))
	requestedIP := strings.TrimSpace(r.FormValue("vpn_ip"))
	if requestedIP == "" {
		http.Error(rw, "new VPN IP is required", http.StatusBadRequest)
		return
	}
	st := w.S.View()
	u, exists := st.user(name)
	if !exists || !u.Enabled {
		http.Error(rw, "user not found or disabled", http.StatusNotFound)
		return
	}
	a, exists := u.assignment(envID)
	if !exists || !a.Enabled {
		http.Error(rw, "active authorization not found; finish pending revocation first", http.StatusConflict)
		return
	}
	e, exists := st.env(envID)
	if !exists || !e.Enabled {
		http.Error(rw, "environment not available", http.StatusServiceUnavailable)
		return
	}
	if requestedIP == a.VPNIP {
		http.Error(rw, "new VPN IP is the same as the current IP", http.StatusBadRequest)
		return
	}

	// Validate the requested address while excluding this assignment's current
	// reservation. Other users and disabled/pending assignments remain reserved.
	allocState := st
	for ui := range allocState.Users {
		if allocState.Users[ui].Username != name {
			continue
		}
		filtered := make([]Assignment, 0, len(allocState.Users[ui].Assignments))
		for _, current := range allocState.Users[ui].Assignments {
			if current.EnvironmentID != envID {
				filtered = append(filtered, current)
			}
		}
		allocState.Users[ui].Assignments = filtered
	}
	newIP, err := allocIPRequested(w.C, allocState, envID, requestedIP)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}

	// Fail closed first. The old profile must no longer be able to pass traffic
	// or authenticate while its address/certificate is being replaced.
	for i := range u.Assignments {
		if u.Assignments[i].EnvironmentID == envID {
			u.Assignments[i].Enabled = false
		}
	}
	if err := w.S.Update(func(current *State) error { current.putUser(u); return nil }); err != nil {
		http.Error(rw, "could not persist disabled authorization: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var cleanupErrs []string
	if err := w.N.BlockClient(r.Context(), e, a.VPNIP); err != nil {
		cleanupErrs = append(cleanupErrs, "block old VPN IP: "+err.Error())
	}
	if err := os.Remove(filepath.Join(ccdDir(w.C, e), a.CN)); err != nil && !os.IsNotExist(err) {
		cleanupErrs = append(cleanupErrs, "remove old CCD: "+err.Error())
	}
	if err := w.P.Revoke(r.Context(), a.CN); err != nil {
		cleanupErrs = append(cleanupErrs, "revoke old certificate/update CRL: "+err.Error())
	}
	if err := w.disconnect(e, a.CN); err != nil {
		cleanupErrs = append(cleanupErrs, "disconnect old session: "+err.Error())
	}
	if len(cleanupErrs) > 0 {
		log.Printf("VPN IP change pending user=%s env=%s old_ip=%s new_ip=%s: %s", name, envID, a.VPNIP, newIP, strings.Join(cleanupErrs, "; "))
		http.Error(rw, "old authorization is disabled; cleanup is pending. Retry revoke before granting a new IP. Details: "+strings.Join(cleanupErrs, "; "), http.StatusServiceUnavailable)
		return
	}

	newCN := newClientCN(name)
	newAssignment := Assignment{EnvironmentID: envID, VPNIP: newIP, CN: newCN, Enabled: true, CreatedAt: time.Now().UTC()}
	rollbackNew := func() {
		_ = w.N.BlockClient(context.Background(), e, newIP)
		_ = os.Remove(filepath.Join(ccdDir(w.C, e), newCN))
		_ = w.P.Revoke(context.Background(), newCN)
	}
	if err := w.P.Issue(r.Context(), newCN); err != nil {
		http.Error(rw, "old grant was revoked but new certificate issuance failed; retry revoke cleanup before granting again: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err := WriteCCD(w.C, newAssignment, e); err != nil {
		rollbackNew()
		http.Error(rw, "write new CCD failed; old grant remains disabled: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err := w.N.UnblockClient(r.Context(), e, newIP); err != nil {
		rollbackNew()
		http.Error(rw, "enable new VPN IP failed; old grant remains disabled: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err := w.S.Update(func(current *State) error {
		cu, ok := current.user(name)
		if !ok || !cu.Enabled {
			return fmt.Errorf("user disappeared or was disabled during VPN IP change")
		}
		found := false
		for i := range cu.Assignments {
			if cu.Assignments[i].EnvironmentID == envID && !cu.Assignments[i].Enabled {
				cu.Assignments[i] = newAssignment
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("pending assignment disappeared during VPN IP change")
		}
		current.putUser(cu)
		return nil
	}); err != nil {
		rollbackNew()
		http.Error(rw, "new credentials prepared but state update failed; new credentials rolled back: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	log.Printf("VPN IP changed user=%s env=%s old_ip=%s new_ip=%s; client must download a new profile", name, envID, a.VPNIP, newIP)
	http.Redirect(rw, r, "/admin", http.StatusSeeOther)
}

func (w *Web) revoke(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	name, id := r.FormValue("username"), r.FormValue("environment_id")
	st := w.S.View()
	u, ok := st.user(name)
	if !ok {
		http.NotFound(rw, r)
		return
	}
	a, ok := u.assignment(id)
	if !ok {
		http.Redirect(rw, r, "/admin", 303)
		return
	}
	e, ok := st.env(id)
	if !ok {
		http.Error(rw, "environment missing; assignment retained for manual recovery", 503)
		return
	}

	// Fail closed first: portal/profile generation must stop before any
	// potentially slow certificate or management operation is attempted.
	for i := range u.Assignments {
		if u.Assignments[i].EnvironmentID == id {
			u.Assignments[i].Enabled = false
		}
	}
	if err := w.S.Update(func(st *State) error { st.putUser(u); return nil }); err != nil {
		http.Error(rw, "could not persist disabled authorization: "+err.Error(), 500)
		return
	}

	// A previously downloaded profile cannot be recalled. Block its VPN IP
	// immediately, then remove the server-side CCD, revoke its certificate,
	// and terminate an already established session.
	var opErrs []string
	if err := w.N.BlockClient(r.Context(), e, a.VPNIP); err != nil {
		opErrs = append(opErrs, "block client traffic: "+err.Error())
	}
	if err := os.Remove(filepath.Join(ccdDir(w.C, e), a.CN)); err != nil && !os.IsNotExist(err) {
		opErrs = append(opErrs, "remove CCD: "+err.Error())
	}
	if err := w.P.Revoke(r.Context(), a.CN); err != nil {
		opErrs = append(opErrs, "revoke certificate/update CRL: "+err.Error())
	}
	if err := w.disconnect(e, a.CN); err != nil {
		opErrs = append(opErrs, "disconnect active session: "+err.Error())
	}
	if len(opErrs) > 0 {
		log.Printf("authorization revocation pending user=%s env=%s cn=%s: %s", name, id, a.CN, strings.Join(opErrs, "; "))
		http.Error(rw, "authorization is disabled; revocation cleanup is pending. Retry the revoke action. Details: "+strings.Join(opErrs, "; "), 503)
		return
	}

	// Release the address only after traffic blocking, certificate revocation,
	// and active-session termination have all succeeded.
	if err := w.S.Update(func(st *State) error {
		cur, exists := st.user(name)
		if !exists {
			return fmt.Errorf("user disappeared during revocation")
		}
		filtered := make([]Assignment, 0, len(cur.Assignments))
		for _, x := range cur.Assignments {
			if x.EnvironmentID != id {
				filtered = append(filtered, x)
			}
		}
		cur.Assignments = filtered
		st.putUser(cur)
		return nil
	}); err != nil {
		http.Error(rw, "revocation completed but address reservation cleanup is pending: "+err.Error(), 503)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}

func (w *Web) deleteUser(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	w.ops.Lock()
	defer w.ops.Unlock()
	name := r.FormValue("username")
	st := w.S.View()
	u, ok := st.user(name)
	if !ok {
		http.NotFound(rw, r)
		return
	}

	// Disable the account and all grants before attempting cleanup. A failed
	// deletion remains visible to admins and can be retried without restoring
	// access to the user.
	u.Enabled = false
	for i := range u.Assignments {
		u.Assignments[i].Enabled = false
	}
	if err := w.S.Update(func(st *State) error { st.putUser(u); return nil }); err != nil {
		http.Error(rw, "could not disable user: "+err.Error(), 500)
		return
	}

	var opErrs []string
	for _, a := range u.Assignments {
		e, exists := st.env(a.EnvironmentID)
		if !exists {
			opErrs = append(opErrs, "environment "+a.EnvironmentID+" missing")
			continue
		}
		if err := w.N.BlockClient(r.Context(), e, a.VPNIP); err != nil {
			opErrs = append(opErrs, "block "+a.EnvironmentID+": "+err.Error())
		}
		if err := os.Remove(filepath.Join(ccdDir(w.C, e), a.CN)); err != nil && !os.IsNotExist(err) {
			opErrs = append(opErrs, "remove CCD "+a.EnvironmentID+": "+err.Error())
		}
		if err := w.P.Revoke(r.Context(), a.CN); err != nil {
			opErrs = append(opErrs, "revoke "+a.CN+": "+err.Error())
		}
		if err := w.disconnect(e, a.CN); err != nil {
			opErrs = append(opErrs, "disconnect "+a.CN+": "+err.Error())
		}
	}
	if len(opErrs) > 0 {
		log.Printf("user deletion pending user=%s: %s", name, strings.Join(opErrs, "; "))
		http.Error(rw, "user is disabled; cleanup is pending. Retry deletion. Details: "+strings.Join(opErrs, "; "), 503)
		return
	}
	if err := w.S.Update(func(st *State) error {
		out := st.Users[:0]
		for _, x := range st.Users {
			if x.Username != name {
				out = append(out, x)
			}
		}
		st.Users = out
		return nil
	}); err != nil {
		http.Error(rw, "user disabled and credentials revoked, but account cleanup is pending: "+err.Error(), 503)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}

func (w *Web) resetPassword(rw http.ResponseWriter, r *http.Request) {
	s, ok := w.require(rw, r, "admin")
	if !ok {
		return
	}
	if !w.post(rw, r) || !w.csrfOrFail(rw, r, s) {
		return
	}
	name := r.FormValue("username")
	hash, err := HashPassword(r.FormValue("password"))
	if err != nil {
		http.Error(rw, err.Error(), 400)
		return
	}
	if err = w.S.Update(func(st *State) error {
		u, ok := st.user(name)
		if !ok {
			return fmt.Errorf("user not found")
		}
		u.PasswordHash = hash
		st.putUser(u)
		return nil
	}); err != nil {
		http.Error(rw, err.Error(), 404)
		return
	}
	http.Redirect(rw, r, "/admin", 303)
}

// ReconcileRevocations retries disabled grants left behind by an interrupted
// revoke/delete operation. It is run before the HTTP portal starts.
func (w *Web) ReconcileRevocations(ctx context.Context) error {
	st := w.S.View()
	for _, u := range st.Users {
		for _, a := range u.Assignments {
			if u.Enabled && a.Enabled {
				continue
			}
			e, ok := st.env(a.EnvironmentID)
			if !ok {
				return fmt.Errorf("pending revocation references missing environment %s", a.EnvironmentID)
			}
			if err := w.N.BlockClient(ctx, e, a.VPNIP); err != nil {
				return fmt.Errorf("block pending client %s: %w", a.CN, err)
			}
			if err := os.Remove(filepath.Join(ccdDir(w.C, e), a.CN)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove pending CCD %s: %w", a.CN, err)
			}
			if err := w.P.Revoke(ctx, a.CN); err != nil {
				return fmt.Errorf("revoke pending certificate %s: %w", a.CN, err)
			}
			if err := w.disconnect(e, a.CN); err != nil {
				return fmt.Errorf("disconnect pending client %s: %w", a.CN, err)
			}
			if err := w.S.Update(func(current *State) error {
				cu, exists := current.user(u.Username)
				if !exists {
					return nil
				}
				filtered := make([]Assignment, 0, len(cu.Assignments))
				for _, item := range cu.Assignments {
					if item.EnvironmentID != a.EnvironmentID {
						filtered = append(filtered, item)
					}
				}
				cu.Assignments = filtered
				current.putUser(cu)
				return nil
			}); err != nil {
				return fmt.Errorf("finalize pending revocation %s: %w", a.CN, err)
			}
		}
	}
	// Remove fully deleted accounts after their grants have all been cleared.
	return w.S.Update(func(current *State) error {
		out := current.Users[:0]
		for _, u := range current.Users {
			if !u.Enabled && len(u.Assignments) == 0 {
				continue
			}
			out = append(out, u)
		}
		current.Users = out
		return nil
	})
}

func (w *Web) makeAssignments(st State, name string, ids []string) ([]Assignment, error) {
	return w.makeAssignmentsWithIP(st, name, ids, "")
}

// makeAssignmentsWithIP supports a manually reserved address when exactly one
// environment is being granted. For multiple environments, each environment
// has its own independent address pool and addresses are allocated separately.
func (w *Web) makeAssignmentsWithIP(st State, name string, ids []string, requestedIP string) ([]Assignment, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("select at least one environment")
	}
	usedIDs := map[string]bool{}
	uniqueIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		if !usedIDs[id] {
			usedIDs[id] = true
			uniqueIDs = append(uniqueIDs, id)
		}
	}
	if requestedIP != "" && len(uniqueIDs) != 1 {
		return nil, fmt.Errorf("manual VPN IP can only be specified when granting exactly one environment; leave it blank for multi-environment automatic allocation")
	}
	if err := w.P.Ready(); err != nil {
		return nil, err
	}
	out := []Assignment{}
	for _, id := range uniqueIDs {
		e, ok := st.env(id)
		if !ok || !e.Enabled {
			return nil, fmt.Errorf("unknown/disabled environment %s", id)
		}
		if old, exists := st.user(name); exists {
			if _, ok := old.assignment(id); ok {
				return nil, fmt.Errorf("user already assigned to %s", id)
			}
		}
		manual := ""
		if requestedIP != "" {
			manual = requestedIP
		}
		ip, err := allocIPRequested(w.C, st, id, manual)
		if err != nil {
			return nil, err
		}
		cn := newClientCN(name)
		out = append(out, Assignment{EnvironmentID: id, VPNIP: ip, CN: cn, Enabled: true, CreatedAt: time.Now().UTC()})
	}
	return out, nil
}

func newClientCN(name string) string {
	cn := "u-" + strings.ToLower(name)
	if len(cn) > 30 {
		cn = cn[:30]
	}
	return cn + "-" + random(8)
}

func allocIP(c Config, st State, env string) (string, error) {
	return allocIPRequested(c, st, env, "")
}

func allocIPRequested(c Config, st State, env, requested string) (string, error) {
	_, pool, err := net.ParseCIDR(c.VPNCIDR)
	if err != nil {
		return "", fmt.Errorf("invalid VPN address pool: %w", err)
	}
	used := map[string]bool{c.VPNServerIP: true, pool.IP.String(): true, broadcast(pool).String(): true}
	for _, u := range st.Users {
		for _, a := range u.Assignments {
			if a.EnvironmentID == env {
				used[a.VPNIP] = true
			}
		}
	}
	if requested != "" {
		parsed := net.ParseIP(requested).To4()
		if parsed == nil || !pool.Contains(parsed) || used[parsed.String()] {
			return "", fmt.Errorf("manual VPN IP %q is invalid, outside %s, reserved, or already assigned in environment %s", requested, pool, env)
		}
		return parsed.String(), nil
	}
	for x := ipUint(net.ParseIP(c.ClientStartIP)); x < ipUint(broadcast(pool)); x++ {
		ip := ip4(x)
		if pool.Contains(ip) && !used[ip.String()] {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("VPN address pool exhausted for %s", env)
}
func (w *Web) disconnect(e Environment, cn string) error {
	conn, err := net.DialTimeout("unix", mgmtSock(e), 2*time.Second)
	if err != nil {
		return w.restartEnv(e, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = fmt.Fprintf(conn, "kill %s\r\n", cn); err != nil {
		return w.restartEnv(e, err)
	}
	sc := bufio.NewScanner(conn)
	for i := 0; i < 16 && sc.Scan(); i++ {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "SUCCESS:") {
			return nil
		}
		if strings.HasPrefix(line, "ERROR:") {
			if strings.Contains(strings.ToLower(line), "not found") {
				return nil
			}
			return w.restartEnv(e, fmt.Errorf("management: %s", line))
		}
	}
	return w.restartEnv(e, fmt.Errorf("no management response"))
}
func (w *Web) restartEnv(e Environment, why error) error {
	unit := "ovpn-mt-env@" + e.ID + ".service"
	if _, err := w.N.R.Run(context.Background(), nil, w.C.SystemctlBinary, "is-active", unit); err != nil {
		return nil
	}
	if err := w.N.run(context.Background(), w.C.SystemctlBinary, "restart", unit); err != nil {
		return fmt.Errorf("management kill failed (%v); fallback restart failed: %w", why, err)
	}
	log.Printf("restarted environment %s after kill failure: %v", e.ID, why)
	return nil
}
func (w *Web) disconnectContext(e Environment, cn string) error { return w.disconnect(e, cn) }
func csv(s string) []string {
	var x []string
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if v != "" {
			x = append(x, v)
		}
	}
	return x
}
