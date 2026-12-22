// SPDX-License-Identifier: Apache-2.0
package app

import "time"

type Admin struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}
type Assignment struct {
	EnvironmentID string    `json:"environment_id"`
	VPNIP         string    `json:"vpn_ip"`
	CN            string    `json:"certificate_cn"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
}
type User struct {
	Username     string       `json:"username"`
	PasswordHash string       `json:"password_hash"`
	Enabled      bool         `json:"enabled"`
	Assignments  []Assignment `json:"assignments"`
	CreatedAt    time.Time    `json:"created_at"`
}
type Environment struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	VLANID    int       `json:"vlan_id"`
	HostIP    string    `json:"host_ip"`
	Gateway   string    `json:"gateway,omitempty"`
	Routes    []string  `json:"routes,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}
type State struct {
	Version      int           `json:"version"`
	Admins       []Admin       `json:"admins"`
	Users        []User        `json:"users"`
	Environments []Environment `json:"environments"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

func (s *State) normalize() {
	if s.Version == 0 {
		s.Version = 1
	}
	if s.Admins == nil {
		s.Admins = []Admin{}
	}
	if s.Users == nil {
		s.Users = []User{}
	}
	if s.Environments == nil {
		s.Environments = []Environment{}
	}
	for i := range s.Users {
		if s.Users[i].Assignments == nil {
			s.Users[i].Assignments = []Assignment{}
		}
	}
}
func (s State) env(id string) (Environment, bool) {
	for _, e := range s.Environments {
		if e.ID == id {
			return e, true
		}
	}
	return Environment{}, false
}
func (s State) user(name string) (User, bool) {
	for _, u := range s.Users {
		if u.Username == name {
			return u, true
		}
	}
	return User{}, false
}
func (u User) assignment(env string) (Assignment, bool) {
	for _, a := range u.Assignments {
		if a.EnvironmentID == env {
			return a, true
		}
	}
	return Assignment{}, false
}
func (s *State) putUser(u User) {
	for i := range s.Users {
		if s.Users[i].Username == u.Username {
			s.Users[i] = u
			return
		}
	}
	s.Users = append(s.Users, u)
}
