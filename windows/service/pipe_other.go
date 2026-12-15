//go:build !windows

package main

import (
	"context"
	"errors"
)

func startControlPipe(context.Context, controlRequestHandler) error {
	return errors.New("LocalNet control pipe is supported only on Windows")
}
