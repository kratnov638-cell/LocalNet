//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func TestNamedPipeRestrictsAndIdentifiesLocalUser(t *testing.T) {
	var processToken windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &processToken); err != nil {
		t.Fatal(err)
	}
	defer processToken.Close()
	expectedIdentity, err := identityFromToken(processToken)
	if err != nil {
		t.Fatal(err)
	}

	path := fmt.Sprintf(`\\.\pipe\LocalNet.Test.%d`, os.Getpid())
	// This test server runs as the interactive user, not LocalSystem. Give the
	// server token full rights so go-winio can create additional instances; the
	// production DACL tested above grants the UI only the restricted mask.
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;SY)", expectedIdentity.SID)
	listener, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    int32(maxControlFrameSize),
		OutputBufferSize:   int32(maxControlFrameSize),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer connection.Close()
		pipeHandle, ok := connection.(interface{ Fd() uintptr })
		if !ok {
			serverResult <- fmt.Errorf("pipe connection does not expose a Windows handle")
			return
		}
		actualIdentity, identityErr := impersonatePipeClient(windows.Handle(pipeHandle.Fd()))
		if identityErr == nil {
			identityErr = authorizePipeIdentity(actualIdentity, expectedIdentity)
		}
		if identityErr == nil {
			_, identityErr = connection.Write([]byte("ok"))
		}
		serverResult <- identityErr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := winio.DialPipeAccessImpLevel(ctx, path, 0x0012019B, winio.PipeImpLevelImpersonation)
	if err != nil {
		select {
		case serverErr := <-serverResult:
			t.Fatalf("dial pipe %q: %v (server accept: %v)", path, err, serverErr)
		default:
			t.Fatalf("dial pipe %q: %v (server accept still pending)", path, err)
		}
	}
	defer client.Close()
	response := make([]byte, 2)
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "ok" {
		t.Fatalf("unexpected pipe response %q", response)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}
