package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"localnet/windows-service/internal/relay"
)

func main() {
	bind := flag.String("listen", "127.0.0.1:8443", "TCP listen address")
	cert := flag.String("cert", "", "TLS certificate PEM with certificate chain")
	key := flag.String("key", "", "TLS private key PEM")
	flag.Parse()
	host, e1 := relay.ParseToken(os.Getenv("LOCALNET_RELAY_HOST_TOKEN"))
	phone, e2 := relay.ParseToken(os.Getenv("LOCALNET_RELAY_PHONE_TOKEN"))
	if e1 != nil || e2 != nil {
		log.Fatal("configure separate 256-bit LOCALNET_RELAY_HOST_TOKEN and LOCALNET_RELAY_PHONE_TOKEN values (hex)")
	}
	pair, err := relay.NewPair(host, phone)
	if err != nil {
		log.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal("cannot load relay TLS key pair: ", err)
	}
	l, err := net.Listen("tcp", *bind)
	if err != nil {
		log.Fatal("listen: ", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("LocalNet relay listening on %s (one authorized pair)", l.Addr())
	if err = pair.Serve(ctx, tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})); err != nil {
		log.Fatal(err)
	}
}
