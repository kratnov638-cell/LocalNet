# Windows service management

On a clean Windows x64 PC, use the LocalNet setup EXE. It installs the user
interface, the Go LocalSystem service, and the Wintun runtime in Program Files.
The app can request elevation to repair its own registration. Do not copy the
service from a developer checkout into Program Files or replace an unrelated
Windows service.

The GUI runs under the regular user session. Create a network and start its
adapter in the app. Uninstall removes only the setup-owned service and files:
private pairing and tunnel state are not part of the installer payload. An
existing development registration at a different binary path is refused so
installation cannot disrupt that device.

Maintainers can inspect the service with localnet-service-next.exe
--service-status-json. The matching supported service accepts
--install-and-start-service, --start-service, --stop-service, and
--uninstall-service from an Administrator context. These flags are internal
setup/maintenance tools; end users do not need PowerShell.

LocalNet does not change router settings or the configuration of another VPN.
For coexistence, verify LocalNet outer traffic uses the intended physical
adapter while unrelated traffic keeps its original route. Review another VPN's
own split-tunnel settings only if direct connection fails.

## Windows graphics and remote sessions

The Direct3D build does not initialize OpenGL. It prefers a software Direct3D
adapter when it detects an RDP session, if the system exposes one. A maintainer
can exercise only the window backend with LocalNet.exe --smoke-window. Add
--software-rendering to prefer a software adapter. The test does not connect to
or start the Windows service. A window startup error is also written locally
to LocalNet/ui-startup.log under the Windows user's Local AppData.

Successful rendering does not itself grant service access. On builds with the
Remote Desktop setup option, opt in only during an interactive installation
under the Windows account that will manage LocalNet. Otherwise the application
uses the local console identity as before. Once an account is enrolled, only that
account is considered for control, and exactly one active RDP session may be
picked when that owner has no active console session. Disconnecting or changing
the session invalidates new control requests in the old session. The service
pipe still rejects network clients and checks the caller's exact SID and session
ID, not membership in a broad group. Upgrading with the option unchecked does
not revoke an existing authorization. A different elevated account cannot
silently take over the saved enrollment.
