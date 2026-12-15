package main

import (
	"context"
	"errors"
	"testing"
)

func TestPipeAuthorizationRequiresExactUserAndSession(t *testing.T) {
	expected := pipeIdentity{SID: "S-1-5-21-100-200-300-1001", SessionID: 2}
	if err := authorizePipeIdentity(expected, expected); err != nil {
		t.Fatalf("authorized matching user/session: %v", err)
	}
	for _, actual := range []pipeIdentity{
		{SID: "S-1-5-21-100-200-300-1002", SessionID: 2},
		{SID: expected.SID, SessionID: 3},
		{SID: "", SessionID: expected.SessionID},
	} {
		if err := authorizePipeIdentity(actual, expected); err == nil {
			t.Errorf("authorized mismatched identity: %#v", actual)
		}
	}
}

func TestControlPipeDACLUsesExactUserAndRestrictedClientRights(t *testing.T) {
	identity := pipeIdentity{SID: "S-1-5-21-100-200-300-1001", SessionID: 2}
	actual, err := controlPipeSecurityDescriptor(identity)
	if err != nil {
		t.Fatal(err)
	}
	expected := "D:P(A;;0x0012019B;;;S-1-5-21-100-200-300-1001)(A;;GA;;;SY)"
	if actual != expected {
		t.Fatalf("unexpected pipe DACL: %s", actual)
	}
	if _, err := controlPipeSecurityDescriptor(pipeIdentity{}); err == nil {
		t.Fatal("accepted an empty user SID")
	}
}

func TestOwnerSessionsOnlyMatchExactSIDAndRejectAmbiguity(t *testing.T) {
	owner := "S-1-5-21-1-2-3-1001"
	var got pipeIdentity
	same := pipeIdentity{SID: owner, SessionID: 7}
	if err := addOwnerSession(owner, pipeIdentity{SID: "S-1-5-21-1-2-3-1002", SessionID: 6}, &got); err != nil || got.SID != "" {
		t.Fatal("unrelated user was selected")
	}
	if err := addOwnerSession(owner, same, &got); err != nil || got != same {
		t.Fatal("owner session not selected")
	}
	if err := addOwnerSession(owner, pipeIdentity{SID: owner, SessionID: 8}, &got); err == nil {
		t.Fatal("ambiguous owner session")
	}
}

func TestAuthorizeCurrentPipeRequestRejectsStaleOrCanceledSession(t *testing.T) {
	current := pipeIdentity{SID: "S-1-5-21-1-2-3-1001", SessionID: 7}
	valid := func() (pipeIdentity, error) { return current, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authorizeCurrentPipeRequest(ctx, current, current, valid); err != nil {
		t.Fatal(err)
	}
	moved := func() (pipeIdentity, error) { return pipeIdentity{SID: current.SID, SessionID: 8}, nil }
	if err := authorizeCurrentPipeRequest(ctx, current, current, moved); err == nil {
		t.Fatal("stale session allowed")
	}
	if err := authorizeCurrentPipeRequest(ctx, current, current, func() (pipeIdentity, error) { return pipeIdentity{}, errors.New("state unavailable") }); err == nil {
		t.Fatal("unknown live selection allowed")
	}
	if err := authorizeCurrentPipeRequest(ctx, current, current, func() (pipeIdentity, error) { cancel(); return current, nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled worker allowed: %v", err)
	}
}
