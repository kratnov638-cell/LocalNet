package main

import (
	"context"
	"errors"
	"fmt"
)

const controlPipeAccessMask = "0x0012019B"

type pipeIdentity struct {
	SID       string
	SessionID uint32
}

func authorizePipeIdentity(actual, expected pipeIdentity) error {
	if actual.SID == "" || expected.SID == "" || actual.SID != expected.SID || actual.SessionID != expected.SessionID {
		return errors.New("named-pipe client is not the active LocalNet user session")
	}
	return nil
}

func controlPipeSecurityDescriptor(identity pipeIdentity) (string, error) {
	if identity.SID == "" {
		return "", errors.New("control pipe user SID is empty")
	}
	return fmt.Sprintf("D:P(A;;%s;;;%s)(A;;GA;;;SY)", controlPipeAccessMask, identity.SID), nil
}

// addOwnerSession accumulates only exact owner identities and refuses ambiguous
// active sessions. An unrelated session never qualifies.
func addOwnerSession(owner string, candidate pipeIdentity, selected *pipeIdentity) error {
	if owner == "" || candidate.SID != owner || candidate.SessionID == 0 {
		return nil
	}
	if selected.SID != "" && *selected != candidate {
		return errors.New("ambiguous active RDP sessions for LocalNet owner")
	}
	*selected = candidate
	return nil
}

type pipeRequestHandler func(controlRequest) ([]byte, error)

func (handle pipeRequestHandler) HandleControlRequest(request controlRequest) ([]byte, error) {
	return handle(request)
}

func authorizeCurrentPipeRequest(ctx context.Context, client, expected pipeIdentity, live func() (pipeIdentity, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := authorizePipeIdentity(client, expected); err != nil {
		return err
	}
	active, err := live()
	if err != nil {
		return err
	}
	if err := authorizePipeIdentity(client, active); err != nil {
		return err
	}
	return ctx.Err()
}
