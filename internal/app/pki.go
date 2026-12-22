// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type PKI struct{ C Config }

func (p PKI) easyRSABinary() (string, string, error) {
	candidates := []string{}
	if fromPath, err := exec.LookPath("easyrsa"); err == nil {
		if resolved, err := filepath.EvalSymlinks(fromPath); err == nil {
			fromPath = resolved
		}
		candidates = append(candidates, fromPath)
	}
	candidates = append(candidates,
		filepath.Join(p.C.EasyRSADir, "easyrsa"),
		"/usr/share/easy-rsa/easyrsa",
		"/usr/share/easy-rsa/3/easyrsa",
		"/usr/share/easy-rsa/easyrsa3/easyrsa",
		"/usr/local/share/easy-rsa/easyrsa",
		"/opt/easy-rsa/easyrsa",
		"/opt/easy-rsa/easyrsa3/easyrsa",
	)
	for _, candidate := range candidates {
		st, err := os.Stat(candidate)
		if err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			abs, err := filepath.Abs(candidate)
			if err != nil {
				return "", "", err
			}
			return abs, filepath.Dir(abs), nil
		}
	}
	return "", "", fmt.Errorf("Easy-RSA executable not found; checked %s and standard RPM locations", p.C.EasyRSADir)
}

func (p PKI) easyrsa(ctx context.Context, args ...string) error {
	bin, dir, err := p.easyRSABinary()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "EASYRSA_BATCH=1", "EASYRSA_PKI="+p.C.PKIDir, "EASYRSA_CRL_DAYS=3650")
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("easyrsa %s: %w: %s", strings.Join(args, " "), e, strings.TrimSpace(string(out)))
	}
	return nil
}
func (p PKI) Ready() error {
	for _, f := range []string{p.C.CACert, p.C.ServerCert, p.C.ServerKey, p.C.CRLFile, p.C.TLSCryptKey} {
		if _, e := os.Stat(f); e != nil {
			return fmt.Errorf("PKI file %s missing: %w", f, e)
		}
	}
	return nil
}
func (p PKI) Issue(ctx context.Context, cn string) error {
	return p.easyrsa(ctx, "build-client-full", cn, "nopass")
}
func (p PKI) Revoke(ctx context.Context, cn string) error {
	// Make retries safe: an earlier request may have revoked the certificate
	// successfully but failed while disconnecting the live OpenVPN session.
	if !p.isRevoked(cn) {
		if err := p.easyrsa(ctx, "revoke", cn); err != nil {
			// Re-read the index in case Easy-RSA completed the revoke before
			// returning an error (for example, an interrupted wrapper process).
			if !p.isRevoked(cn) {
				return err
			}
		}
	}
	if err := p.easyrsa(ctx, "gen-crl"); err != nil {
		return err
	}
	return os.Chmod(p.C.CRLFile, 0644)
}

func (p PKI) isRevoked(cn string) bool {
	b, err := os.ReadFile(filepath.Join(p.C.PKIDir, "index.txt"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 || fields[0] != "R" {
			continue
		}
		for _, part := range strings.Split(fields[5], "/") {
			if part == "CN="+cn {
				return true
			}
		}
	}
	return false
}
