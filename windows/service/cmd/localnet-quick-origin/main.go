package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"localnet/windows-service/internal/relay"
)

func main() {
	port := flag.Uint("port", 8769, "HTTP origin port on IPv4 loopback")
	lifetime := flag.Duration("lifetime", 20*time.Minute, "maximum test listener lifetime")
	flag.Parse()
	if *port == 0 || *port > 65535 || *lifetime <= 0 || *lifetime > time.Hour {
		log.Fatal("invalid origin port or lifetime")
	}
	host, hErr := relay.ParseToken(os.Getenv("LOCALNET_RELAY_HOST_TOKEN"))
	phone, pErr := relay.ParseToken(os.Getenv("LOCALNET_RELAY_PHONE_TOKEN"))
	if hErr != nil || pErr != nil {
		log.Fatal("missing separate host and phone tokens")
	}
	pair, err := relay.NewHTTPPair(host, phone)
	if err != nil {
		log.Fatal(err)
	}
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(*port)}
	listener, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Handler: pair, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 16 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096}
	root, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(root, *lifetime)
	defer cancel()
	go func() { <-ctx.Done(); _ = server.Close() }()
	log.Printf("LocalNet HTTP origin ready on %s", listener.Addr())
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
