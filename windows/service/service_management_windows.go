//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func handleServiceManagementCommand(args []string) (bool, error) {
	enroll := len(args) == 2 && args[0] == "--install-and-start-service" && args[1] == "--enroll-session-owner"
	if len(args) != 1 && !enroll {
		return false, nil
	}
	switch args[0] {
	case "--install-service":
		return true, installLocalNetService()
	case "--install-and-start-service":
		if err := installLocalNetService(); err != nil {
			return true, err
		}
		if enroll {
			if err := enrollSessionOwner(); err != nil {
				if owner, ownerErr := loadEnrolledOwner(); ownerErr == nil && owner != "" {
					return true, errors.Join(fmt.Errorf("enroll LocalNet session owner: %w", err), changeLocalNetServiceState(true))
				}
				return true, fmt.Errorf("enroll LocalNet session owner: %w", err)
			}
		}
		return true, changeLocalNetServiceState(true)
	case "--migrate-known-pilot-service":
		return true, migrateKnownPilotService()
	case "--uninstall-service":
		return true, uninstallLocalNetService()
	case "--start-service":
		return true, changeLocalNetServiceState(true)
	case "--stop-service":
		return true, changeLocalNetServiceState(false)
	case "--service-status":
		return true, printLocalNetServiceStatus()
	case "--service-status-json":
		return true, printLocalNetServiceStatusJSON()
	default:
		return false, nil
	}
}

func elevated() error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	if !token.IsElevated() {
		return errors.New("run this command from an elevated Administrator terminal")
	}
	return nil
}

func serviceImagePath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}

func sameServiceImage(configured, expected string) bool {
	configured = strings.Trim(strings.TrimSpace(configured), "\"")
	path, err := filepath.Abs(configured)
	return err == nil && strings.EqualFold(filepath.Clean(path), filepath.Clean(expected))
}

func openManagedService() (*mgr.Mgr, *mgr.Service, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("connect SCM: %w", err)
	}
	service, err := manager.OpenService(serviceName)
	if err != nil {
		manager.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, errors.New("LocalNet service is not installed")
		}
		return nil, nil, err
	}
	return manager, service, nil
}

func installLocalNetService() error {
	if err := elevated(); err != nil {
		return err
	}
	image, err := serviceImagePath()
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer manager.Disconnect()
	existing, err := manager.OpenService(serviceName)
	if err == nil {
		defer existing.Close()
		config, configErr := existing.Config()
		if configErr != nil {
			return configErr
		}
		if err := validateLocalNetServiceIdentity(config, image); err != nil {
			return err
		}
		if err := repairLocalNetServiceStartType(config, existing.UpdateConfig); err != nil {
			return fmt.Errorf("restore LocalNet automatic startup configuration: %w", err)
		}
		if err := configureLocalNetServiceRecovery(existing); err != nil {
			return fmt.Errorf("configure LocalNet service recovery actions: %w", err)
		}
		fmt.Println("LocalNet service is already installed.")
		return nil
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("inspect existing LocalNet service: %w", err)
	}
	// mgr.CreateService applies Windows argument quoting internally; pass the
	// raw executable path so ImagePath has no backslash-escaped outer quotes.
	service, err := manager.CreateService(serviceName, image, mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal, ServiceStartName: "LocalSystem",
		DisplayName: "LocalNet Service", Description: "Privileged Windows networking service for LocalNet.",
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	})
	if err != nil {
		return fmt.Errorf("register LocalNet service: %w", err)
	}
	if err := configureLocalNetServiceRecovery(service); err != nil {
		deleteErr := service.Delete()
		closeErr := service.Close()
		return errors.Join(fmt.Errorf("configure LocalNet service recovery actions: %w", err), deleteErr, closeErr)
	}
	if err := service.Close(); err != nil {
		return err
	}
	fmt.Println("LocalNet service installed (not started).")
	return nil
}

func ensureLocalNetAutomaticStart(config mgr.Config) (mgr.Config, bool) {
	if config.StartType == mgr.StartAutomatic && !config.DelayedAutoStart {
		return config, false
	}
	config.StartType = mgr.StartAutomatic
	config.DelayedAutoStart = false
	return config, true
}

func validateLocalNetServiceIdentity(config mgr.Config, expectedImage string) error {
	if !sameServiceImage(config.BinaryPathName, expectedImage) {
		return errors.New("existing LocalNet service has a different image path; refusing to replace it")
	}
	if !isLocalSystemAccount(config.ServiceStartName) {
		return errors.New("existing LocalNet service does not run as LocalSystem; refusing to replace it")
	}
	return nil
}

func isLocalSystemAccount(account string) bool {
	account = strings.TrimSpace(account)
	return strings.EqualFold(account, "LocalSystem") || strings.EqualFold(account, `NT AUTHORITY\SYSTEM`)
}

// repairLocalNetServiceStartType is deliberately injectable so the decision
// and failure behavior can be tested without connecting to the live SCM.
func repairLocalNetServiceStartType(config mgr.Config, update func(mgr.Config) error) error {
	normalized, changed := ensureLocalNetAutomaticStart(config)
	if !changed {
		return nil
	}
	if update == nil {
		return errors.New("LocalNet service configuration updater is unavailable")
	}
	return update(normalized)
}

func localNetServiceRecoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}
}

func configureLocalNetServiceRecovery(service *mgr.Service) error {
	if service == nil {
		return errors.New("LocalNet service handle is nil")
	}
	if err := service.SetRecoveryActions(localNetServiceRecoveryActions(), 60*60); err != nil {
		return err
	}
	return service.SetRecoveryActionsOnNonCrashFailures(true)
}

func printLocalNetServiceStatus() error {
	service, err := openLocalNetServiceForQuery()
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	config, err := service.Config()
	if err != nil {
		return err
	}
	fmt.Printf("Service: %s\nState: %d\nStart type: %d\nAccount: %s\nExecutable: %s\n",
		serviceName, status.State, config.StartType, config.ServiceStartName, config.BinaryPathName)
	return nil
}

type localNetServiceStatusRecord struct {
	Installed        bool   `json:"installed"`
	Service          string `json:"service"`
	State            string `json:"state"`
	StateCode        uint32 `json:"state_code"`
	StartType        string `json:"start_type"`
	StartTypeCode    uint32 `json:"start_type_code"`
	DelayedAutoStart bool   `json:"delayed_auto_start"`
	Account          string `json:"account"`
	Image            string `json:"image"`
}

func serviceStateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("unknown_%d", state)
	}
}

func serviceStartTypeName(startType uint32) string {
	switch startType {
	case mgr.StartAutomatic:
		return "automatic"
	case mgr.StartManual:
		return "manual"
	case mgr.StartDisabled:
		return "disabled"
	default:
		return fmt.Sprintf("unknown_%d", startType)
	}
}

func formatLocalNetServiceStatusJSON(record localNetServiceStatusRecord) ([]byte, error) {
	return json.MarshalIndent(record, "", "  ")
}

func queryLocalNetServiceStatus() (localNetServiceStatusRecord, error) {
	record := localNetServiceStatusRecord{Service: serviceName, State: "absent"}
	service, err := openLocalNetServiceForQuery()
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return record, nil
		}
		return record, err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return record, fmt.Errorf("query LocalNet service state: %w", err)
	}
	config, err := service.Config()
	if err != nil {
		return record, fmt.Errorf("query LocalNet service configuration: %w", err)
	}
	record.Installed = true
	record.State = serviceStateName(status.State)
	record.StateCode = uint32(status.State)
	record.StartType = serviceStartTypeName(config.StartType)
	record.StartTypeCode = config.StartType
	record.DelayedAutoStart = config.DelayedAutoStart
	record.Account = config.ServiceStartName
	if isLocalSystemAccount(record.Account) {
		record.Account = "LocalSystem"
	}
	record.Image = config.BinaryPathName
	return record, nil
}

// openLocalNetServiceForQuery uses only read-only SCM/service access. mgr.Connect
// and mgr.OpenService request ALL_ACCESS, which an unelevated desktop UI must not
// need merely to decide whether it should request UAC provisioning.
func openLocalNetServiceForQuery() (*mgr.Service, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, fmt.Errorf("connect SCM for read-only LocalNet query: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return nil, err
	}
	handle, err := windows.OpenService(
		manager,
		name,
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG,
	)
	if err != nil {
		return nil, fmt.Errorf("open LocalNet service for read-only query: %w", err)
	}
	return &mgr.Service{Name: serviceName, Handle: handle}, nil
}

func printLocalNetServiceStatusJSON() error {
	record, err := queryLocalNetServiceStatus()
	if err != nil {
		return err
	}
	encoded, err := formatLocalNetServiceStatusJSON(record)
	if err != nil {
		return fmt.Errorf("format LocalNet service status: %w", err)
	}
	fmt.Println(string(encoded))
	return nil
}

func changeLocalNetServiceState(start bool) error {
	if err := elevated(); err != nil {
		return err
	}
	manager, service, err := openManagedService()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if start {
		if status.State == svc.Running {
			return nil
		}
		if status.State == svc.StartPending {
			return waitServiceState(service, svc.Running)
		}
		if status.State == svc.StopPending {
			if err := waitServiceState(service, svc.Stopped); err != nil {
				return err
			}
			status.State = svc.Stopped
		}
		if status.State != svc.Stopped {
			return fmt.Errorf("service is in state %d", status.State)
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

func waitServiceState(service *mgr.Service, expected svc.State) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == expected {
			return nil
		}
		if expected == svc.Running && status.State == svc.Stopped {
			return errors.New("LocalNet service exited during startup; inspect Event Viewer")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service state %d", expected)
}

func uninstallLocalNetService() error {
	if err := elevated(); err != nil {
		return err
	}
	image, err := serviceImagePath()
	if err != nil {
		return err
	}
	manager, service, err := openManagedService()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return err
	}
	if !sameServiceImage(config.BinaryPathName, image) {
		return errors.New("installed service points to a different executable; refusing removal")
	}
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped {
		if status.State != svc.StopPending {
			if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		if err := waitServiceState(service, svc.Stopped); err != nil {
			return err
		}
	}
	if err := service.Delete(); err != nil {
		return err
	}
	fmt.Println("Service registration removed; application data and Wintun adapter were left untouched.")
	return nil
}
