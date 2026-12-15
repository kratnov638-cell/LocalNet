package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const (
	appVersion       = "0.1.0-dev"
	wireGuardVersion = "v0.0.0-20261024220952-b3bc704ef0ee"
)

func main() {
	if handled, err := handleServiceManagementCommand(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintf(os.Stderr, "LocalNet service management failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) == 2 && os.Args[1] == "--user-session" {
		if err := runUserSession(); err != nil {
			fmt.Fprintf(os.Stderr, "LocalNet user-session host failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	serviceProcess, serviceErr := isWindowsService()
	if serviceErr != nil {
		fmt.Fprintf(os.Stderr, "detect Windows service context: %v\n", serviceErr)
		os.Exit(1)
	}
	if serviceProcess {
		if err := runWindowsService(); err != nil {
			fmt.Fprintf(os.Stderr, "LocalNet Windows service failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--help", "-h":
			printUsage()
			return
		case "--version":
			fmt.Printf("LocalNet.Service %s\n", appVersion)
			fmt.Printf("WireGuard engine: %s\n", wireGuardVersion)
			fmt.Printf("Target: %s/%s\n", runtime.GOOS, runtime.GOARCH)
			return
		case "--preflight":
			fmt.Printf("LocalNet.Service preflight\n")
			fmt.Printf("Target: %s/%s\n", runtime.GOOS, runtime.GOARCH)
			fmt.Printf("WireGuard engine dependency: pinned (%s)\n", wireGuardVersion)
			executablePath, err := os.Executable()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Wintun runtime preflight failed: resolve executable path: %v\n", err)
				os.Exit(1)
			}
			if err := checkWintunRuntime(filepath.Dir(executablePath)); err != nil {
				fmt.Fprintf(os.Stderr, "Wintun runtime preflight failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("Wintun runtime: present beside the service executable")
			fmt.Println("No adapter created; no routes, DNS, firewall, service or HAPP settings changed.")
			fmt.Println("No UDP socket opened; no external network request made.")
			return
		}
	}

	fmt.Fprintln(os.Stderr, "LocalNet.Service is not yet configured for interactive service operation; use --help.")
	os.Exit(2)
}

func checkWintunRuntime(directory string) error {
	path := filepath.Join(directory, "wintun.dll")
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("required side-by-side wintun.dll is unavailable at %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("required side-by-side wintun.dll is not a non-empty regular file: %s", path)
	}
	return nil
}

func printUsage() {
	fmt.Println("LocalNet.Service — Windows data-plane host (development build)")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  localnet-service.exe --help")
	fmt.Println("  localnet-service.exe --version")
	fmt.Println("  localnet-service.exe --preflight")
	fmt.Println("  localnet-service.exe --install-service")
	fmt.Println("  localnet-service.exe --install-and-start-service [--enroll-session-owner]")
	fmt.Println("  localnet-service-next.exe --migrate-known-pilot-service")
	fmt.Println("  localnet-service.exe --uninstall-service")
	fmt.Println("  localnet-service.exe --start-service")
	fmt.Println("  localnet-service.exe --stop-service")
	fmt.Println("  localnet-service.exe --service-status")
	fmt.Println("  localnet-service.exe --service-status-json  (read-only machine-readable SCM status)")
	fmt.Println("  localnet-service.exe --user-session  (launched by the desktop UI; framed stdin/stdout IPC)")
	fmt.Println()
	fmt.Println("The preflight command is read-only and does not create network interfaces or sockets.")
}
