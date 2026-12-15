//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const pilotServiceImage = `C:\LocalNet\target\release\localnet-service-next.exe`
const pilotServiceDigest = "4178AC7CD13981F06FEBA564BA6769919C149D900BF776A0285A45B7DE2E6CF8"
const releaseServiceName = "localnet-service-next.exe"

// A Windows service image argument is not an ordinary filesystem path. Accept
// exactly a bare path or one matched pair of outer quotes, never switches,
// environment expansion, alternate separators or traversal.
func exactServiceImage(configured, expected string) bool {
	return strings.EqualFold(configured, expected) || strings.EqualFold(configured, `"`+expected+`"`)
}

func validateKnownPilotService(config mgr.Config, actualDigest string) error {
	if config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !isLocalSystemAccount(config.ServiceStartName) ||
		!exactServiceImage(config.BinaryPathName, pilotServiceImage) || !strings.EqualFold(actualDigest, pilotServiceDigest) {
		return errors.New("installed LocalNet service does not match the authorized pilot path, type, account and SHA-256")
	}
	return nil
}

// Lock the actual file against replacement/modification for the transaction.
// Checking the opened handle's final path also refuses redirects through a
// junction or a symbolic link. System FILE_SHARE_READ still permits execution.
func openMigrationImage(path string) (*os.File, error) {
	encoded, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(encoded, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	var final [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(handle, &final[0], uint32(len(final)), 0)
	if err != nil || n == 0 || n >= uint32(len(final)) ||
		!strings.EqualFold(windows.UTF16ToString(final[:n]), `\\?\`+path) {
		_ = file.Close()
		return nil, errors.New("migration image is not at its exact expected filesystem path")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("migration image is not a regular file")
	}
	return file, nil
}

func pilotDigest(file io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Change a single SCM setting. A full mgr.UpdateConfig may rewrite other
// fields and perform additional calls; this leaves service ACL/account,
// recovery, startup settings and the Parameters registry subtree intact.
func setMigrationServiceImage(service *mgr.Service, image string) error {
	pointer, err := windows.UTF16PtrFromString(image)
	if err != nil {
		return err
	}
	return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, pointer, nil, nil, nil, nil, nil, nil)
}

func verifyMigrationServiceImage(service *mgr.Service, image string) error {
	conf, err := service.Config()
	if err != nil {
		return err
	}
	if !isLocalSystemAccount(conf.ServiceStartName) || conf.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		!exactServiceImage(conf.BinaryPathName, image) {
		return errors.New("SCM did not report the expected LocalNet service image and account")
	}
	return nil
}

// The installer copies and closes the new image before invoking this process.
// This path is intentionally not a general service migration facility.
func migrateKnownPilotService() error {
	if err := elevated(); err != nil {
		return err
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || !filepath.IsAbs(pf) {
		return errors.New("cannot identify Program Files")
	}
	expectedRelease := filepath.Join(pf, "LocalNet", releaseServiceName)
	image, err := serviceImagePath()
	if err != nil || !strings.EqualFold(image, expectedRelease) {
		return errors.New("migration can only run from the installed Program Files LocalNet service binary")
	}
	release, err := openMigrationImage(expectedRelease)
	if err != nil {
		return fmt.Errorf("verify migration destination: %w", err)
	}
	defer release.Close()

	manager, service, err := openManagedService()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	defer service.Close()
	old, err := service.Config()
	if err != nil {
		return err
	}
	// Check metadata before opening any candidate at all.
	if err := validateKnownPilotService(old, pilotServiceDigest); err != nil {
		return err
	}
	original, err := openMigrationImage(pilotServiceImage)
	if err != nil {
		return fmt.Errorf("verify authorized pilot binary: %w", err)
	}
	defer original.Close()
	digest, err := pilotDigest(original)
	if err != nil {
		return err
	}
	if err = validateKnownPilotService(old, digest); err != nil {
		return err
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running && status.State != svc.Stopped {
		return errors.New("LocalNet service is transitioning or paused; retry after it settles")
	}
	wasRunning := status.State == svc.Running

	rollback := func(cause error) error {
		cfg, err := service.Config()
		if err != nil {
			return errors.Join(cause, fmt.Errorf("read SCM for rollback: %w", err))
		}
		if !isLocalSystemAccount(cfg.ServiceStartName) || cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
			return errors.Join(cause, errors.New("rollback refused because another administrator changed the service identity"))
		}
		if exactServiceImage(cfg.BinaryPathName, expectedRelease) {
			if err := setMigrationServiceRunning(service, false); err != nil {
				return errors.Join(cause, fmt.Errorf("stop new service for rollback: %w", err))
			}
			if err := verifyMigrationServiceImage(service, expectedRelease); err != nil {
				return errors.Join(cause, fmt.Errorf("recheck destination before rollback: %w", err))
			}
			if err := setMigrationServiceImage(service, old.BinaryPathName); err != nil {
				return errors.Join(cause, fmt.Errorf("restore pilot image configuration: %w", err))
			}
		} else if !exactServiceImage(cfg.BinaryPathName, pilotServiceImage) {
			return errors.Join(cause, errors.New("rollback refused because another administrator changed the image"))
		}
		if err := verifyMigrationServiceImage(service, pilotServiceImage); err != nil {
			return errors.Join(cause, fmt.Errorf("verify restored pilot configuration: %w", err))
		}
		// The original file is still held open with deny-write/delete sharing.
		// Confirm the retained contents again before permitting it to start.
		if wasRunning {
			if _, err := original.Seek(0, io.SeekStart); err != nil {
				return errors.Join(cause, fmt.Errorf("read original image for rollback: %w", err))
			}
			digest, err := pilotDigest(original)
			if err != nil || !strings.EqualFold(digest, pilotServiceDigest) {
				return errors.Join(cause, errors.New("pilot restart refused because its SHA-256 could not be revalidated"), err)
			}
		}
		if err := setMigrationServiceRunning(service, wasRunning); err != nil {
			return errors.Join(cause, fmt.Errorf("restore pilot running state: %w", err))
		}
		return fmt.Errorf("migration failed; original pilot configuration and state restored: %w", cause)
	}
	if wasRunning {
		if err := setMigrationServiceRunning(service, false); err != nil {
			return rollback(fmt.Errorf("stop pilot service: %w", err))
		}
	}
	if err := verifyMigrationServiceImage(service, pilotServiceImage); err != nil {
		return rollback(err)
	}
	if err := setMigrationServiceImage(service, `"`+expectedRelease+`"`); err != nil {
		return rollback(fmt.Errorf("switch service image: %w", err))
	}
	if err := verifyMigrationServiceImage(service, expectedRelease); err != nil {
		return rollback(err)
	}
	if err := setMigrationServiceRunning(service, true); err != nil {
		return rollback(fmt.Errorf("start release service: %w", err))
	}
	if err := verifyMigrationServiceImage(service, expectedRelease); err != nil {
		return rollback(err)
	}
	if err := verifyMigrationRunningImage(service, expectedRelease); err != nil {
		return rollback(err)
	}
	fmt.Println("LOCALNET_PILOT_MIGRATION_OK")
	return nil
}

// Keep SCM control on the already validated handle, never on a service
// reopened or validated against the new process image during rollback.
func setMigrationServiceRunning(service *mgr.Service, running bool) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if running {
		switch status.State {
		case svc.Running:
			return nil
		case svc.StartPending:
			return waitServiceState(service, svc.Running)
		case svc.StopPending:
			if err := waitServiceState(service, svc.Stopped); err != nil {
				return err
			}
		case svc.Stopped:
		default:
			return fmt.Errorf("cannot start service from state %d", status.State)
		}
		if err := service.Start(); err != nil {
			return err
		}
		return waitServiceState(service, svc.Running)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitServiceState(service, svc.Stopped)
}

func verifyMigrationRunningImage(service *mgr.Service, image string) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running || status.ProcessId == 0 {
		return errors.New("release service is not running")
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, status.ProcessId)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	var buffer [32768]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &size); err != nil {
		return err
	}
	if size >= uint32(len(buffer)) || !strings.EqualFold(windows.UTF16ToString(buffer[:size]), image) {
		return errors.New("running LocalNet service is not the expected release image")
	}
	next, err := service.Query()
	if err != nil {
		return err
	}
	if next.State != svc.Running || next.ProcessId != status.ProcessId {
		return errors.New("LocalNet service changed during release verification")
	}
	return nil
}
