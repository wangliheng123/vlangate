// SPDX-License-Identifier: Apache-2.0
package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type Store struct {
	path  string
	mu    sync.RWMutex
	state State
}

func OpenStore(path string) (*Store, error) {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	_ = os.Chmod(filepath.Dir(path), 0700)
	s := &Store{path: path}
	b, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(b, &s.state); e != nil {
			return nil, e
		}
		if s.state.Version > 1 {
			return nil, fmt.Errorf("unsupported state version %d", s.state.Version)
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	s.state.normalize()
	return s, nil
}
func (s *Store) View() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.state)
	var cp State
	_ = json.Unmarshal(b, &cp)
	cp.normalize()
	return cp
}
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, e := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lf.Close()
	if e = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	b, _ := json.Marshal(s.state)
	var next State
	if e = json.Unmarshal(b, &next); e != nil {
		return e
	}
	next.normalize()
	if e = fn(&next); e != nil {
		return e
	}
	next.Version = 1
	next.UpdatedAt = time.Now().UTC()
	data, e := json.MarshalIndent(next, "", "  ")
	if e != nil {
		return e
	}
	tmp, e := os.CreateTemp(filepath.Dir(s.path), ".state-*.tmp")
	if e != nil {
		return e
	}
	name := tmp.Name()
	defer os.Remove(name)
	if e = tmp.Chmod(0600); e != nil {
		tmp.Close()
		return e
	}
	if _, e = tmp.Write(data); e != nil {
		tmp.Close()
		return e
	}
	if e = tmp.Sync(); e != nil {
		tmp.Close()
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Rename(name, s.path); e != nil {
		return e
	}
	if d, e := os.Open(filepath.Dir(s.path)); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	s.state = next
	return nil
}
