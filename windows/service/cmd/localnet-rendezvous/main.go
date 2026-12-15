package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"localnet/windows-service/internal/rendezvous"
)

func token(env string) (out rendezvous.Token) {
	raw, err := hex.DecodeString(os.Getenv(env))
	if err != nil || len(raw) != len(out) {
		log.Fatalf("%s must contain a 32-byte token in hex", env)
	}
	copy(out[:], raw)
	return
}
func checkCoordinator(value, role string) error {
	address, err := netip.ParseAddrPort(value)
	if err != nil || !address.Addr().Is4() || address.Port() == 0 {
		return errors.New("check requires numeric IPv4:port")
	}
	var id byte
	var name string
	switch role {
	case "host":
		id, name = 0, "LOCALNET_COORD_HOST_TOKEN"
	case "phone":
		id, name = 1, "LOCALNET_COORD_PHONE_TOKEN"
	default:
		return errors.New("check role must be host or phone")
	}
	udp, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return err
	}
	defer udp.Close()
	return rendezvous.Check(context.Background(), udp, address, id, token(name))
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8444", "IPv4 UDP coordinator listen address")
	check := flag.String("check", "", "Check an authorized IPv4 UDP endpoint without publishing a peer")
	role := flag.String("role", "host", "Credential to use with -check: host or phone")
	flag.Parse()
	if *check != "" {
		if err := checkCoordinator(*check, *role); err != nil {
			log.Fatal(err)
		}
		fmt.Println("LOCALNET_COORDINATOR_UDP_OK")
		return
	}
	coordinator, err := rendezvous.New(token("LOCALNET_COORD_HOST_TOKEN"), token("LOCALNET_COORD_PHONE_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	addr, err := net.ResolveUDPAddr("udp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	log.Printf("LocalNet coordinator listening on %s (one authorized pair)", conn.LocalAddr())
	if err := coordinator.Serve(ctx, conn); err != nil {
		log.Fatal(err)
	}
}
