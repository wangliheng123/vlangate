// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wangliheng123/vlangate/internal/app"
)

const defaultConfig = "/etc/ovpn-multitenant/config.json"

var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-version":
		fmt.Println(version)
	case "validate":
		validate(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}
func usage() { fmt.Fprintln(os.Stderr, "ovpn-mt version|validate|serve [-config FILE]") }
func config(args []string) app.Config {
	fs := flag.NewFlagSet("ovpn-mt", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config JSON")
	_ = fs.Parse(args)
	c, e := app.LoadConfig(*path)
	if e != nil {
		log.Fatal(e)
	}
	return c
}
func validate(args []string) {
	c := config(args)
	fmt.Printf("Config valid: portal=%s public_url=%s wan=%s trunk=%s vpn=%s\n", c.Listen, c.PublicURL, c.WANInterface, c.ParentInterface, c.VPNCIDR)
}
func serve(args []string) {
	c := config(args)
	if os.Geteuid() != 0 {
		log.Fatal("serve must run as root: manages Linux namespaces, VLANs, nftables and PKI")
	}
	if e := os.MkdirAll(filepath.Dir(c.StateFile), 0700); e != nil {
		log.Fatal(e)
	}
	if e := os.MkdirAll("/run", 0755); e != nil {
		log.Fatal(e)
	}
	lock, e := os.OpenFile("/run/ovpn-mt-controller.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		log.Fatal(e)
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		log.Fatalf("controller already running: %v", e)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	st, e := app.OpenStore(c.StateFile)
	if e != nil {
		log.Fatal(e)
	}
	if len(st.View().Admins) == 0 {
		if _, e := os.Stat(c.SetupTokenFile); os.IsNotExist(e) {
			b := make([]byte, 32)
			if _, e = rand.Read(b); e != nil {
				log.Fatal(e)
			}
			if e = os.MkdirAll(filepath.Dir(c.SetupTokenFile), 0700); e != nil {
				log.Fatal(e)
			}
			if e = os.WriteFile(c.SetupTokenFile, []byte(hex.EncodeToString(b)+"\n"), 0600); e != nil {
				log.Fatal(e)
			}
			log.Printf("first-run setup token created at %s (read locally as root)", c.SetupTokenFile)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	network := app.NewNetwork(c)
	if e = network.Reconcile(ctx, st.View()); e != nil {
		log.Fatalf("network reconciliation failed: %v", e)
	}
	web := app.NewWeb(c, st, network)
	if e = web.ReconcileRevocations(ctx); e != nil {
		log.Fatalf("pending authorization revocation reconciliation failed: %v", e)
	}
	srv := &http.Server{Addr: c.Listen, Handler: web.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	go func() {
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("user portal listening at %s behind HTTPS proxy", c.Listen)
	if e = srv.ListenAndServe(); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
