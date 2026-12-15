//go:build windows

package main

import (
	"fmt"
	"os"
)

func runUserSession() error {
	identity, err := loadOrCreateUserIdentity()
	if err != nil {
		return fmt.Errorf("load user-scoped LocalNet identity: %w", err)
	}
	defer identity.zeroPrivateKey()
	identityView := identity.controlView()

	network, err := loadUserNetworkManager()
	if err != nil {
		return fmt.Errorf("load user-scoped LocalNet network state: %w", err)
	}
	peers, err := loadUserPeerManager()
	if err != nil {
		return fmt.Errorf("load user-scoped LocalNet peer state: %w", err)
	}
	tunnel := newTunnelSession(peers, nil, nil)
	handler := serviceControlHandler{
		status: controlServiceStatus{
			State:            "ready",
			Adapter:          "not_created",
			ConnectedPeers:   0,
			PendingApprovals: 0,
		},
		identity:      &identityView,
		localIdentity: &identity,
		network:       network,
		peers:         peers,
		tunnel:        tunnel,
		recovery:      networkRecoveryGate{state: networkRecoveryClean},
	}
	return serveControlStream(os.Stdin, os.Stdout, handler)
}
