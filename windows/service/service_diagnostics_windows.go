//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows/svc/eventlog"
)

// serviceDiagnostics writes startup and SCM-control breadcrumbs to the
// Application event log. It deliberately does not use the protected
// ProgramData transaction store or alter any system configuration.
type serviceDiagnostics struct {
	log *eventlog.Log
}

func openServiceDiagnostics() *serviceDiagnostics {
	log, err := eventlog.Open(serviceName)
	if err != nil {
		return &serviceDiagnostics{}
	}
	return &serviceDiagnostics{log: log}
}

func (diagnostics *serviceDiagnostics) close() {
	if diagnostics != nil && diagnostics.log != nil {
		_ = diagnostics.log.Close()
	}
}

func (diagnostics *serviceDiagnostics) info(eventID uint32, format string, args ...any) {
	if diagnostics == nil || diagnostics.log == nil {
		return
	}
	_ = diagnostics.log.Info(eventID, fmt.Sprintf(format, args...))
}

func (diagnostics *serviceDiagnostics) failure(eventID uint32, format string, args ...any) {
	if diagnostics == nil || diagnostics.log == nil {
		return
	}
	_ = diagnostics.log.Error(eventID, fmt.Sprintf(format, args...))
}
