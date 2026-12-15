use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

use localnet_transport::{wildcard_bind_address, UdpTransport};

#[derive(Debug, Eq, PartialEq)]
struct InterfaceInfo {
    index: u32,
    alias: String,
    hardware_interface: Option<bool>,
    description: String,
}

#[derive(Debug, Eq, PartialEq)]
struct AdapterInfo {
    index: u32,
    alias: String,
    hardware_interface: Option<bool>,
    status: String,
    ipv4_addresses: Vec<String>,
}

#[derive(Debug, Eq, PartialEq)]
struct RouteInfo {
    interface: InterfaceInfo,
    destination_prefix: String,
    next_hop: String,
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("LocalNet.Service: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let Some(command) = args.next() else {
        print_usage();
        return Ok(());
    };

    match command.as_str() {
        "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        "--version" => {
            println!("LocalNet.Service {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "--list-interfaces" => {
            if args.next().is_some() {
                return Err("unexpected extra arguments".to_owned());
            }
            let adapters = query_windows_adapters()
                .ok_or_else(|| "could not query Windows network adapters (requires PowerShell NetAdapter/NetTCPIP cmdlets)".to_owned())?;
            if adapters.is_empty() {
                println!("No network adapters with IPv4 metadata were returned.");
            }
            for adapter in adapters {
                println!(
                    "index={} alias={} hardware={} status={} ipv4={}",
                    adapter.index,
                    adapter.alias,
                    adapter
                        .hardware_interface
                        .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
                    adapter.status,
                    if adapter.ipv4_addresses.is_empty() {
                        "-".to_owned()
                    } else {
                        adapter.ipv4_addresses.join(",")
                    }
                );
            }
            Ok(())
        }
        "--route-check" => {
            let peer_text = args
                .next()
                .ok_or_else(|| "missing peer endpoint; expected IPv4:PORT".to_owned())?;
            let peer: SocketAddrV4 = peer_text
                .parse()
                .map_err(|_| format!("invalid IPv4 peer endpoint: {peer_text}"))?;

            let bind_ip = match args.next() {
                None => None,
                Some(flag) if flag == "--bind" => {
                    let value = args
                        .next()
                        .ok_or_else(|| "missing local IPv4 address after --bind".to_owned())?;
                    Some(
                        value
                            .parse::<Ipv4Addr>()
                            .map_err(|_| format!("invalid local IPv4 bind address: {value}"))?,
                    )
                }
                Some(_) => return Err("unexpected extra arguments".to_owned()),
            };
            if args.next().is_some() {
                return Err("unexpected extra arguments".to_owned());
            }

            let local = bind_ip.map_or_else(wildcard_bind_address, |ip| SocketAddrV4::new(ip, 0));
            let transport = UdpTransport::bind(local)
                .map_err(|error| format!("could not create UDP socket: {error}"))?;
            let selected = transport
                .route_selected_local_addr(peer)
                .map_err(|error| format!("route selection failed: {error}"))?;

            println!(
                "Process: {}",
                std::env::current_exe()
                    .map_err(|e| e.to_string())?
                    .display()
            );
            println!("PID: {}", std::process::id());
            println!("Peer endpoint: {peer}");
            println!(
                "Requested local bind: {}",
                bind_ip.map_or_else(|| "OS-selected".to_owned(), |ip| ip.to_string())
            );
            println!("OS-selected local endpoint: {selected}");
            let source_interface = query_windows_interface(selected.ip());
            match source_interface.as_ref() {
                Some(info) => {
                    println!("Source IP interface index: {}", info.index);
                    println!("Source IP interface alias: {}", info.alias);
                    println!(
                        "Source IP adapter is hardware: {}",
                        info.hardware_interface
                            .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
                    );
                    println!("Source IP adapter description: {}", info.description);
                }
                None => println!("Source IP adapter metadata: unavailable."),
            }
            match query_windows_route(peer.ip()) {
                Some(route) => {
                    println!("Windows best-route interface index: {}", route.interface.index);
                    println!("Windows best-route interface alias: {}", route.interface.alias);
                    println!("Windows best-route destination prefix: {}", route.destination_prefix);
                    println!("Windows best-route next hop: {}", route.next_hop);
                    println!(
                        "Best-route adapter is hardware: {}",
                        route.interface.hardware_interface.map_or_else(
                            || "unknown".to_owned(),
                            |value| value.to_string()
                        )
                    );
                    println!("Best-route adapter description: {}", route.interface.description);
                    if route.interface.hardware_interface == Some(false) {
                        println!("WARNING: Windows best-route table points to a virtual adapter. HAPP per-app DIRECT may alter packet interception, so actual egress still requires a packet-path test.");
                    }
                    if source_interface
                        .as_ref()
                        .is_some_and(|source| route.interface.index != source.index)
                    {
                        println!("WARNING: local source IP is assigned to a different interface than the OS best route. Do not treat source-IP binding as proof of physical egress.");
                    }
                }
                None => println!("Windows best-route metadata: unavailable (Find-NetRoute did not return a matching route)."),
            }
            println!("No UDP payload was sent.");
            println!("This does NOT prove HAPP bypass. HardwareInterface=true is a useful indicator, not proof against WFP/TUN interception. Verify actual packet egress separately.");
            Ok(())
        }
        "--stun-check" => {
            let server_text = args
                .next()
                .ok_or_else(|| "missing STUN server endpoint; expected HOST:PORT".to_owned())?;
            let (ipv4_candidates, ipv6_count) = resolve_endpoint_candidates(&server_text)?;
            let server = ipv4_candidates[0];
            let mut bind_ip = None;
            let mut timeout_ms = 3_000_u64;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--bind" => {
                        let value = args
                            .next()
                            .ok_or_else(|| "missing local IPv4 address after --bind".to_owned())?;
                        if bind_ip.is_some() {
                            return Err("--bind may be specified only once".to_owned());
                        }
                        bind_ip =
                            Some(value.parse::<Ipv4Addr>().map_err(|_| {
                                format!("invalid local IPv4 bind address: {value}")
                            })?);
                    }
                    "--timeout-ms" => {
                        let value = args
                            .next()
                            .ok_or_else(|| "missing value after --timeout-ms".to_owned())?;
                        timeout_ms = value
                            .parse::<u64>()
                            .map_err(|_| "--timeout-ms must be an integer".to_owned())?;
                        if timeout_ms == 0 || timeout_ms > 30_000 {
                            return Err("--timeout-ms must be between 1 and 30000".to_owned());
                        }
                    }
                    _ => return Err(format!("unexpected argument: {flag}")),
                }
            }

            let local = bind_ip.map_or_else(wildcard_bind_address, |ip| SocketAddrV4::new(ip, 0));
            let route_diagnostic = UdpTransport::bind(local)
                .map_err(|error| format!("could not create route diagnostic socket: {error}"))?;
            let selected_local = route_diagnostic
                .route_selected_local_addr(server)
                .map_err(|error| format!("route selection failed: {error}"))?;
            if selected_local.ip().is_unspecified() {
                return Err(
                    "route diagnostic did not select a concrete local IPv4 address".to_owned(),
                );
            }
            // Pin the actual STUN socket to the source IP selected by the
            // diagnostic socket. This makes the socket's bound endpoint
            // observable and keeps source selection consistent between the
            // two sockets. It does not force the OS route or prove egress.
            let transport = UdpTransport::bind(SocketAddrV4::new(*selected_local.ip(), 0))
                .map_err(|error| {
                    format!(
                        "could not bind STUN UDP socket to selected source IP {}: {error}",
                        selected_local.ip()
                    )
                })?;

            println!(
                "Process: {}",
                std::env::current_exe()
                    .map_err(|error| error.to_string())?
                    .display()
            );
            println!("PID: {}", std::process::id());
            println!("STUN server name: {server_text}");
            println!(
                "Resolved IPv4 candidates: {}",
                ipv4_candidates
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if ipv6_count > 0 {
                println!("DNS also returned {ipv6_count} IPv6 candidate(s); ignored because this transport is IPv4-only.");
            }
            println!("Selected IPv4 STUN endpoint: {server} (first IPv4 candidate in resolver order; one request only)");
            println!(
                "Requested local bind: {}",
                bind_ip.map_or_else(|| "OS-selected".to_owned(), |ip| ip.to_string())
            );
            println!("Route diagnostic local endpoint: {selected_local}");
            if let Some(info) = query_windows_interface(selected_local.ip()) {
                println!("Source IP interface: {} (index {})", info.alias, info.index);
                println!(
                    "Source IP adapter is hardware: {}",
                    info.hardware_interface
                        .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
                );
            }
            if let Some(route) = query_windows_route(server.ip()) {
                println!(
                    "Windows best-route interface: {} (index {})",
                    route.interface.alias, route.interface.index
                );
                println!(
                    "Windows best-route prefix: {} via {}",
                    route.destination_prefix, route.next_hop
                );
                if route.interface.hardware_interface == Some(false) {
                    println!("WARNING: route table points to a virtual adapter. HAPP per-app DIRECT may alter interception, but this is not proof of physical egress.");
                }
            }

            let mapped = transport
                .discover_mapped_address(server, Duration::from_millis(timeout_ms))
                .map_err(|error| format!("STUN transaction failed: {error}"))?;
            let actual_local = transport
                .local_addr()
                .map_err(|error| format!("could not inspect STUN socket endpoint: {error}"))?;
            println!("Actual STUN socket bound endpoint: {actual_local}");
            if actual_local.ip() != selected_local.ip() {
                println!("WARNING: route diagnostic and actual STUN socket selected different local source IPs.");
            }
            if let Some(info) = query_windows_interface(actual_local.ip()) {
                println!(
                    "Actual STUN socket source interface: {} (index {})",
                    info.alias, info.index
                );
                println!(
                    "Actual STUN socket source adapter is hardware: {}",
                    info.hardware_interface
                        .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
                );
            }
            println!("STUN mapped endpoint: {mapped}");
            println!("Sent exactly one STUN Binding Request; no retry was attempted.");
            println!("A mapped endpoint does NOT by itself prove HAPP bypass. Confirm packet egress on the physical adapter separately.");
            Ok(())
        }
        _ => Err(format!("unknown command: {command}; use --help")),
    }
}

fn resolve_endpoint_candidates(value: &str) -> Result<(Vec<SocketAddrV4>, usize), String> {
    let addresses = value
        .to_socket_addrs()
        .map_err(|error| format!("could not resolve STUN endpoint {value}: {error}"))?;
    let (ipv4, ipv6_count) = partition_endpoint_candidates(addresses);
    if ipv4.is_empty() {
        return Err(format!(
            "STUN endpoint {value} has no IPv4 address (resolver returned {ipv6_count} IPv6 candidate(s)); this transport is IPv4-only"
        ));
    }
    Ok((ipv4, ipv6_count))
}

fn partition_endpoint_candidates(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> (Vec<SocketAddrV4>, usize) {
    let mut ipv4 = Vec::new();
    let mut ipv6_count = 0;
    for address in addresses {
        match address {
            SocketAddr::V4(address) => {
                if !ipv4.contains(&address) {
                    ipv4.push(address);
                }
            }
            SocketAddr::V6(_) => ipv6_count += 1,
        }
    }
    (ipv4, ipv6_count)
}

fn parse_interface_info(output: &str) -> Option<InterfaceInfo> {
    let line = output.lines().find(|line| !line.trim().is_empty())?;
    let mut fields = line.trim().split('\t');
    let index = fields.next()?.parse().ok()?;
    let alias = fields.next()?.trim().to_owned();
    let hardware_interface = match fields.next()?.trim() {
        "True" | "true" => Some(true),
        "False" | "false" => Some(false),
        _ => None,
    };
    let description = fields.next()?.trim().to_owned();
    if alias.is_empty() || description.is_empty() {
        return None;
    }
    Some(InterfaceInfo {
        index,
        alias,
        hardware_interface,
        description,
    })
}

fn parse_adapter_list(output: &str) -> Option<Vec<AdapterInfo>> {
    let mut adapters = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.trim().split('\t');
        let index = fields.next()?.parse().ok()?;
        let alias = fields.next()?.trim().to_owned();
        let hardware_interface = match fields.next()?.trim() {
            "True" | "true" => Some(true),
            "False" | "false" => Some(false),
            _ => None,
        };
        let status = fields.next()?.trim().to_owned();
        let addresses = fields.next()?.trim();
        if alias.is_empty() || status.is_empty() {
            return None;
        }
        let ipv4_addresses = if addresses.is_empty() || addresses == "-" {
            Vec::new()
        } else {
            addresses.split(',').map(str::to_owned).collect()
        };
        adapters.push(AdapterInfo {
            index,
            alias,
            hardware_interface,
            status,
            ipv4_addresses,
        });
    }
    Some(adapters)
}

fn parse_route_info(output: &str) -> Option<RouteInfo> {
    let line = output.lines().find(|line| !line.trim().is_empty())?;
    let mut fields = line.trim().split('\t');
    let index = fields.next()?.parse().ok()?;
    let alias = fields.next()?.trim().to_owned();
    let hardware_interface = match fields.next()?.trim() {
        "True" | "true" => Some(true),
        "False" | "false" => Some(false),
        _ => None,
    };
    let description = fields.next()?.trim().to_owned();
    let destination_prefix = fields.next()?.trim().to_owned();
    let next_hop = fields.next()?.trim().to_owned();
    if alias.is_empty() || description.is_empty() || destination_prefix.is_empty() {
        return None;
    }
    Some(RouteInfo {
        interface: InterfaceInfo {
            index,
            alias,
            hardware_interface,
            description,
        },
        destination_prefix,
        next_hop,
    })
}

#[cfg(windows)]
fn query_windows_interface(address: &std::net::Ipv4Addr) -> Option<InterfaceInfo> {
    use std::process::Command;

    const SCRIPT: &str = r#"
$ip = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $env:LOCALNET_ROUTE_IP -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ip) { exit 3 }
$adapter = Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $adapter) {
  "{0}`t{1}`tunknown`tadapter-not-found" -f $ip.InterfaceIndex, $ip.InterfaceAlias
} else {
  "{0}`t{1}`t{2}`t{3}" -f $ip.InterfaceIndex, $ip.InterfaceAlias, $adapter.HardwareInterface, $adapter.InterfaceDescription
}
"#;

    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .env("LOCALNET_ROUTE_IP", address.to_string())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_interface_info(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(windows)]
fn query_windows_adapters() -> Option<Vec<AdapterInfo>> {
    use std::process::Command;

    const SCRIPT: &str = r#"
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
  $adapter = $_
  $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress })
  $ipText = if ($addresses.Count -eq 0) { '-' } else { $addresses -join ',' }
  "{0}`t{1}`t{2}`t{3}`t{4}" -f $adapter.ifIndex, $adapter.Name, $adapter.HardwareInterface, $adapter.Status, $ipText
}
"#;

    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_adapter_list(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(windows)]
fn query_windows_route(peer: &Ipv4Addr) -> Option<RouteInfo> {
    use std::process::Command;

    const SCRIPT: &str = r#"
$route = Find-NetRoute -RemoteIPAddress $env:LOCALNET_PEER_IP -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' } | Select-Object -First 1
if ($null -eq $route) { exit 3 }
$adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
$hardware = if ($null -eq $adapter) { 'unknown' } else { [string]$adapter.HardwareInterface }
$description = if ($null -eq $adapter) { 'adapter-not-found' } else { $adapter.InterfaceDescription }
"{0}`t{1}`t{2}`t{3}`t{4}`t{5}" -f $route.InterfaceIndex, $route.InterfaceAlias, $hardware, $description, $route.DestinationPrefix, $route.NextHop
"#;

    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .env("LOCALNET_PEER_IP", peer.to_string())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_route_info(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(windows))]
fn query_windows_interface(_address: &std::net::Ipv4Addr) -> Option<InterfaceInfo> {
    None
}

#[cfg(not(windows))]
fn query_windows_adapters() -> Option<Vec<AdapterInfo>> {
    None
}

#[cfg(not(windows))]
fn query_windows_route(_peer: &Ipv4Addr) -> Option<RouteInfo> {
    None
}

fn print_usage() {
    println!("LocalNet.Service - LocalNet Windows process foundation");
    println!();
    println!("Usage:");
    println!("  localnet-service.exe --help");
    println!("  localnet-service.exe --version");
    println!("  localnet-service.exe --list-interfaces");
    println!("  localnet-service.exe --route-check <IPv4:PORT>");
    println!("  localnet-service.exe --route-check <IPv4:PORT> --bind <local-IPv4>");
    println!("  localnet-service.exe --stun-check <HOST:PORT> [--bind <local-IPv4>] [--timeout-ms <1..30000>]");
    println!();
    println!("--route-check selects the OS route and local source address without sending a UDP payload.");
    println!("--stun-check sends one STUN Binding Request to the explicitly supplied endpoint.");
}

#[cfg(test)]
mod tests {
    use super::{
        parse_adapter_list, parse_interface_info, parse_route_info, partition_endpoint_candidates,
        resolve_endpoint_candidates, run, AdapterInfo, InterfaceInfo, RouteInfo,
    };
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn parses_best_route_metadata() {
        let route =
            parse_route_info("45\thapp-tun\tFalse\tsing-tun Tunnel\t0.0.0.0/0\t172.18.0.2\r\n")
                .unwrap();
        assert_eq!(
            route,
            RouteInfo {
                interface: InterfaceInfo {
                    index: 45,
                    alias: "happ-tun".to_owned(),
                    hardware_interface: Some(false),
                    description: "sing-tun Tunnel".to_owned(),
                },
                destination_prefix: "0.0.0.0/0".to_owned(),
                next_hop: "172.18.0.2".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_malformed_best_route_metadata() {
        assert!(
            parse_route_info("bad\thapp-tun\tFalse\tsing-tun\t0.0.0.0/0\t172.18.0.2").is_none()
        );
    }

    #[test]
    fn parses_physical_and_virtual_adapter_list() {
        let parsed = parse_adapter_list(
            "12\tEthernet\tTrue\tUp\t192.168.1.20\r\n44\tHAPP-TUN\tFalse\tUp\t172.18.0.1\r\n",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                AdapterInfo {
                    index: 12,
                    alias: "Ethernet".to_owned(),
                    hardware_interface: Some(true),
                    status: "Up".to_owned(),
                    ipv4_addresses: vec!["192.168.1.20".to_owned()],
                },
                AdapterInfo {
                    index: 44,
                    alias: "HAPP-TUN".to_owned(),
                    hardware_interface: Some(false),
                    status: "Up".to_owned(),
                    ipv4_addresses: vec!["172.18.0.1".to_owned()],
                },
            ]
        );
    }

    #[test]
    fn rejects_malformed_adapter_list() {
        assert!(parse_adapter_list("bad\tEthernet\tTrue\tUp\t10.0.0.1").is_none());
    }

    #[test]
    fn parses_physical_interface_metadata() {
        let parsed =
            parse_interface_info("12\tEthernet\tTrue\tIntel Ethernet Controller\r\n").unwrap();
        assert_eq!(
            parsed,
            InterfaceInfo {
                index: 12,
                alias: "Ethernet".to_owned(),
                hardware_interface: Some(true),
                description: "Intel Ethernet Controller".to_owned(),
            }
        );
    }

    #[test]
    fn parses_virtual_interface_metadata() {
        let parsed = parse_interface_info("44\tHAPP-TUN\tFalse\tsing-box tunnel\r\n").unwrap();
        assert_eq!(parsed.index, 44);
        assert_eq!(parsed.alias, "HAPP-TUN");
        assert_eq!(parsed.hardware_interface, Some(false));
    }

    #[test]
    fn rejects_malformed_interface_metadata() {
        assert!(parse_interface_info("not-an-index\tEthernet\tTrue\tAdapter").is_none());
        assert!(parse_interface_info("12\t\tTrue\tAdapter").is_none());
    }

    #[test]
    fn rejects_missing_route_endpoint() {
        let error = run(["--route-check".to_owned()].into_iter()).unwrap_err();
        assert!(error.contains("missing peer endpoint"));
    }

    #[test]
    fn rejects_ipv6_route_endpoint() {
        let error =
            run(["--route-check".to_owned(), "[::1]:3478".to_owned()].into_iter()).unwrap_err();
        assert!(error.contains("invalid IPv4 peer endpoint"));
    }

    #[test]
    fn rejects_unexpected_arguments() {
        let error = run([
            "--route-check".to_owned(),
            "127.0.0.1:3478".to_owned(),
            "extra".to_owned(),
        ]
        .into_iter())
        .unwrap_err();
        assert!(error.contains("unexpected extra arguments"));
    }

    #[test]
    fn rejects_missing_bind_address() {
        let error = run([
            "--route-check".to_owned(),
            "127.0.0.1:3478".to_owned(),
            "--bind".to_owned(),
        ]
        .into_iter())
        .unwrap_err();
        assert!(error.contains("missing local IPv4 address"));
    }

    #[test]
    fn rejects_invalid_bind_address() {
        let error = run([
            "--route-check".to_owned(),
            "127.0.0.1:3478".to_owned(),
            "--bind".to_owned(),
            "not-an-ip".to_owned(),
        ]
        .into_iter())
        .unwrap_err();
        assert!(error.contains("invalid local IPv4 bind address"));
    }

    #[test]
    fn resolves_ipv4_stun_endpoint() {
        assert_eq!(
            resolve_endpoint_candidates("127.0.0.1:3478").unwrap(),
            (vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3478)], 0)
        );
    }

    #[test]
    fn keeps_unique_ipv4_candidates_and_counts_ignored_ipv6() {
        let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 3478);
        let v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3478, 0, 0);
        assert_eq!(
            partition_endpoint_candidates([
                SocketAddr::V6(v6),
                SocketAddr::V4(v4),
                SocketAddr::V4(v4),
            ]),
            (vec![v4], 1)
        );
    }

    #[test]
    fn rejects_stun_check_without_endpoint() {
        let error = run(["--stun-check".to_owned()].into_iter()).unwrap_err();
        assert!(error.contains("missing STUN server endpoint"));
    }

    #[test]
    fn rejects_zero_stun_timeout() {
        let error = run([
            "--stun-check".to_owned(),
            "127.0.0.1:3478".to_owned(),
            "--timeout-ms".to_owned(),
            "0".to_owned(),
        ]
        .into_iter())
        .unwrap_err();
        assert!(error.contains("between 1 and 30000"));
    }
}
