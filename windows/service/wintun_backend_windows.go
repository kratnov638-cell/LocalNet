//go:build windows

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

var errWintunRuntimeUnavailable = errors.New("required side-by-side Wintun runtime is unavailable")

// windowsWintunDevice binds the WireGuard TUN handle to the exact Windows
// adapter identity observed after opening the requested GUID. CreatedByLocalNet
// is deliberately always false: Wintun's CreateAdapter API does not disclose
// whether it created or reused an adapter, and a pre-scan cannot close that race.
type windowsWintunDevice struct {
	tun.Device
	AdapterGUID       string
	AdapterLUID       string
	InterfaceIndex    uint32
	CreatedByLocalNet bool
	DriverVersion     uint32
}

type windowsWintunFactory func(name, adapterGUID string, mtu int) (*windowsWintunDevice, error)

func newWindowsWintunFactory() windowsWintunFactory {
	return func(name, adapterGUID string, mtu int) (*windowsWintunDevice, error) {
		executablePath, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve LocalNet service executable for Wintun runtime: %w", err)
		}
		if err := checkWintunRuntime(filepath.Dir(executablePath)); err != nil {
			return nil, fmt.Errorf("%w: %v", errWintunRuntimeUnavailable, err)
		}
		guid, err := windowsGUIDFromHex(adapterGUID)
		if err != nil {
			return nil, fmt.Errorf("parse persisted LocalNet adapter GUID: %w", err)
		}
		device, err := tun.CreateTUNWithRequestedGUID(name, &guid, mtu)
		if err != nil {
			return nil, fmt.Errorf("open Wintun adapter with requested GUID: %w", err)
		}
		fail := func(cause error) (*windowsWintunDevice, error) {
			_ = device.Close()
			return nil, cause
		}

		luidProvider, ok := device.(interface{ LUID() uint64 })
		if !ok {
			return fail(errors.New("WireGuard TUN device does not expose its Wintun LUID"))
		}
		luid := luidProvider.LUID()
		if luid == 0 {
			return fail(errors.New("Wintun returned a zero interface LUID"))
		}
		var row windows.MibIfRow2
		row.InterfaceLuid = luid
		if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
			return fail(fmt.Errorf("GetIfEntry2Ex for Wintun LUID: %w", err))
		}
		if row.InterfaceIndex == 0 || windowsGUIDToHex(row.InterfaceGuid) != adapterGUID {
			return fail(errors.New("Wintun interface GUID/LUID identity verification failed"))
		}

		result := &windowsWintunDevice{
			Device:            device,
			AdapterGUID:       adapterGUID,
			AdapterLUID:       fmt.Sprintf("%016x", luid),
			InterfaceIndex:    row.InterfaceIndex,
			CreatedByLocalNet: false,
		}
		if versionProvider, ok := device.(interface{ RunningVersion() (uint32, error) }); ok {
			version, versionErr := versionProvider.RunningVersion()
			if versionErr != nil {
				return fail(fmt.Errorf("read Wintun driver version: %w", versionErr))
			}
			result.DriverVersion = version
		}
		return result, nil
	}
}

func windowsGUIDFromHex(value string) (windows.GUID, error) {
	var result windows.GUID
	if len(value) != 32 {
		return result, errors.New("adapter GUID must contain exactly 32 hexadecimal characters")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 16 {
		return result, errors.New("adapter GUID is not valid hexadecimal")
	}
	result.Data1 = uint32(decoded[0])<<24 | uint32(decoded[1])<<16 | uint32(decoded[2])<<8 | uint32(decoded[3])
	result.Data2 = uint16(decoded[4])<<8 | uint16(decoded[5])
	result.Data3 = uint16(decoded[6])<<8 | uint16(decoded[7])
	copy(result.Data4[:], decoded[8:])
	return result, nil
}

func windowsGUIDToHex(value windows.GUID) string {
	return fmt.Sprintf("%08x%04x%04x%s", value.Data1, value.Data2, value.Data3, hex.EncodeToString(value.Data4[:]))
}

func parseWindowsLUID(value string) (uint64, error) {
	if len(value) != 16 {
		return 0, errors.New("interface LUID must contain 16 hexadecimal characters")
	}
	parsed, err := strconv.ParseUint(value, 16, 64)
	if err != nil || parsed == 0 {
		return 0, errors.New("interface LUID is invalid")
	}
	return parsed, nil
}
