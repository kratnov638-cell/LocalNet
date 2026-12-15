package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"localnet/windows-service/internal/relay"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8769", "origin listen address from the HTTPS hosting platform")
	edge := flag.Bool("behind-tls-edge", false, "allow non-loopback origin only when protected by a trusted HTTPS frontend")
	capMiB := flag.Int64("pilot-mib", 16, "accepted VPN payload limit per process in MiB (1-32)")
	flag.Parse()
	if *capMiB < 1 || *capMiB > 32 {
		log.Fatal("invalid pilot traffic limit")
	}
	address, err := netip.ParseAddrPort(*listen)
	if err != nil || (address.Port() == 0 && !address.Addr().IsLoopback()) || (!address.Addr().IsLoopback() && !*edge) {
		log.Fatal("requires numeric listen address; non-loopback origins need explicit TLS frontend")
	}
	host, err := relay.ParseToken(os.Getenv("LOCALNET_RELAY_HOST_TOKEN"))
	if err != nil {
		log.Fatal("invalid host token")
	}
	phone, err := relay.ParseToken(os.Getenv("LOCALNET_RELAY_PHONE_TOKEN"))
	if err != nil {
		log.Fatal("invalid phone token")
	}
	pair, err := relay.NewLimitedHTTPPair(host, phone, *capMiB*1024*1024)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", address.String())
	if err != nil {
		log.Fatal(err)
	}
	cap := make(chan struct{}, 24)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprint(w, "LOCALNET_WEB_RELAY_READY\n")
			return
		}
		select {
		case cap <- struct{}{}:
			defer func() { <-cap }()
			pair.ServeHTTP(w, r)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 18 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = server.Close() }()
	log.Printf("LocalNet web relay origin ready on %s", listener.Addr())
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
