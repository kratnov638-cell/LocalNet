//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	controlPipePath       = `\\.\pipe\LocalNet.Control.v1`
	maxControlConnections = 4
)

var (
	advapi32PipeSecurity = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonatePipe  = advapi32PipeSecurity.NewProc("ImpersonateNamedPipeClient")
	procRevertPipe       = advapi32PipeSecurity.NewProc("RevertToSelf")
)

func createControlPipe(identity pipeIdentity) (net.Listener, error) {
	securityDescriptor, err := controlPipeSecurityDescriptor(identity)
	if err != nil {
		return nil, err
	}
	listener, err := winio.ListenPipe(controlPipePath, &winio.PipeConfig{
		SecurityDescriptor: securityDescriptor,
		InputBufferSize:    maxControlFrameSize,
		OutputBufferSize:   maxControlFrameSize,
	})
	if err != nil {
		return nil, fmt.Errorf("create LocalNet control pipe: %w", err)
	}
	return listener, nil
}

func startControlPipe(ctx context.Context, handler controlRequestHandler) error {
	identity, err := controlSessionIdentity()
	if err != nil {
		return err
	}
	listener, err := createControlPipe(identity)
	if err != nil {
		return err
	}
	return serveControlPipe(ctx, listener, identity, handler)
}

func serveControlPipe(ctx context.Context, listener net.Listener, identity pipeIdentity, handler controlRequestHandler) error {
	defer listener.Close()

	defer context.AfterFunc(ctx, func() { _ = listener.Close() })()

	semaphore := make(chan struct{}, maxControlConnections)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil || acceptErr == net.ErrClosed {
				return nil
			}
			return fmt.Errorf("accept LocalNet control client: %w", acceptErr)
		}
		select {
		case semaphore <- struct{}{}:
			workers.Add(1)
			go func(connection net.Conn) {
				defer workers.Done()
				defer func() { <-semaphore }()
				defer connection.Close()
				if err := connection.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				pipeHandle, ok := connection.(interface{ Fd() uintptr })
				if !ok {
					return
				}
				defer context.AfterFunc(ctx, func() { _ = connection.Close() })()
				handle := windows.Handle(pipeHandle.Fd())
				guarded := pipeRequestHandler(func(request controlRequest) ([]byte, error) {
					client, err := impersonatePipeClient(handle)
					if err != nil {
						return nil, err
					}
					if err := authorizeCurrentPipeRequest(ctx, client, identity, controlSessionIdentity); err != nil {
						return nil, err
					}
					return handler.HandleControlRequest(request)
				})
				_ = serveControlConnection(connection, guarded)

			}(connection)
		default:
			_ = connection.Close()
		}
	}
}

func activeConsolePipeIdentity() (pipeIdentity, error) {
	return sessionPipeIdentity(windows.WTSGetActiveConsoleSessionId())
}

func identityFromToken(token windows.Token) (pipeIdentity, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return pipeIdentity{}, err
	}
	sessionID, err := tokenSessionID(token)
	if err != nil {
		return pipeIdentity{}, err
	}
	return pipeIdentity{SID: user.User.Sid.String(), SessionID: sessionID}, nil
}

func tokenSessionID(token windows.Token) (uint32, error) {
	buffer := make([]byte, 4)
	var returned uint32
	if err := windows.GetTokenInformation(token, windows.TokenSessionId, &buffer[0], uint32(len(buffer)), &returned); err != nil {
		return 0, err
	}
	if returned != uint32(len(buffer)) {
		return 0, fmt.Errorf("unexpected token session ID size %d", returned)
	}
	return uint32(buffer[0]) | uint32(buffer[1])<<8 | uint32(buffer[2])<<16 | uint32(buffer[3])<<24, nil
}

func impersonatePipeClient(pipe windows.Handle) (identity pipeIdentity, err error) {
	runtime.LockOSThread()
	safeToUnlock := true
	defer func() {
		// When RevertToSelf fails, the dedicated request goroutine exits while
		// locked, so Go discards the OS thread instead of reusing its identity.
		if safeToUnlock {
			runtime.UnlockOSThread()
		}
	}()
	r1, _, callErr := procImpersonatePipe.Call(uintptr(pipe))
	if r1 == 0 {
		if callErr == syscall.Errno(0) {
			callErr = syscall.EINVAL
		}
		return pipeIdentity{}, fmt.Errorf("ImpersonateNamedPipeClient failed: %w", callErr)
	}
	defer func() {
		r1, _, revertErr := procRevertPipe.Call()
		if r1 == 0 {
			safeToUnlock = false
			identity = pipeIdentity{}
			if revertErr == syscall.Errno(0) {
				revertErr = syscall.EINVAL
			}
			err = fmt.Errorf("RevertToSelf failed: %w", revertErr)
		}
	}()

	var token windows.Token
	if err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
		return pipeIdentity{}, fmt.Errorf("open impersonated client token: %w", err)
	}
	defer token.Close()
	identity, err = identityFromToken(token)
	if err != nil {
		return pipeIdentity{}, fmt.Errorf("inspect impersonated client token: %w", err)
	}
	return identity, nil
}
