use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui;
use localnet_core::{
    AdapterDiagnostic, ControlCommand, ControlData, ControlErrorCode, ControlRequest,
    ControlResult, PeerSummary, PeerSummaryState, RouteDiagnostic, ServiceStatus,
};
use localnet_ipc::{request_once, IpcError, UserSessionProcess};
use qrcodegen::{QrCode, QrCodeEcc};

const REFRESH_INTERVAL: Duration = Duration::from_secs(3);

fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let portable_preview = args.iter().any(|arg| arg == "--portable-preview");
    let smoke = args.iter().any(|arg| arg == "--smoke-window");
    let remote = is_remote_session(std::env::var("SESSIONNAME").ok().as_deref());
    let prefer_software = remote || args.iter().any(|arg| arg == "--software-rendering");
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: renderer_configuration(prefer_software),
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([940.0, 660.0])
            .with_min_inner_size([760.0, 520.0])
            .with_visible(!smoke),
        ..Default::default()
    };
    let result = eframe::run_native(
        "LocalNet",
        options,
        Box::new(move |creation_context| {
            if smoke {
                let info = creation_context
                    .wgpu_render_state
                    .as_ref()
                    .expect("render smoke requires a graphics device")
                    .adapter
                    .get_info();
                println!(
                    "GRAPHICS_WINDOW_READY backend={:?} adapter_type={:?}",
                    info.backend, info.device_type
                );
                Ok(Box::new(GraphicsSmoke(Instant::now())))
            } else {
                Ok(Box::new(LocalNetApp::new(
                    creation_context,
                    portable_preview,
                )))
            }
        }),
    );
    if let Err(error) = &result {
        log_startup_failure(error);
    }
    result
}

fn is_remote_session(name: Option<&str>) -> bool {
    name.is_some_and(|session| session.to_ascii_uppercase().starts_with("RDP-"))
}

fn renderer_configuration(prefer_software: bool) -> eframe::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuSetup, WgpuSetupCreateNew};
    use wgpu::{Backend, Backends, DeviceType, Dx12Compiler};

    let mut setup = WgpuSetupCreateNew::without_display_handle();
    // Never initialize a vendor OpenGL driver while opening a Windows window.
    setup.instance_descriptor.backends = Backends::DX12;
    // The Windows system compiler suffices for our UI shaders. Do not fetch
    // DXC from PATH or ship additional compiler DLLs with the installer.
    setup
        .instance_descriptor
        .backend_options
        .dx12
        .shader_compiler = Dx12Compiler::Fxc;
    setup.native_adapter_selector = Some(Arc::new(move |adapters, surface| {
        adapters
            .iter()
            .filter(|adapter| {
                adapter.get_info().backend == Backend::Dx12
                    && surface.is_none_or(|surface| adapter.is_surface_supported(surface))
            })
            .min_by_key(|adapter| {
                let is_software = adapter.get_info().device_type == DeviceType::Cpu;
                u8::from(is_software != prefer_software)
            })
            .cloned()
            .ok_or_else(|| "No compatible Direct3D 12 adapter was found".to_owned())
    }));
    eframe::WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

#[cfg(test)]
mod renderer_tests {
    use super::*;

    #[test]
    fn unavailable_service_explains_rdp_account_scope() {
        let local = service_connection_message(&IpcError::ServiceUnavailable, None, false);
        let remote = service_connection_message(&IpcError::ServiceUnavailable, None, true);
        assert!(local.contains("Повторить запуск"));
        assert!(remote.contains("учётной записью"));
        assert_ne!(local, remote);
        let denied = service_connection_message(
            &IpcError::Windows(std::io::Error::from_raw_os_error(5)),
            None,
            true,
        );
        assert!(denied.contains("не допущен"));
    }

    #[test]
    fn remote_session_prefers_software_only_for_rdp() {
        assert!(is_remote_session(Some("RDP-Tcp#9")));
        assert!(is_remote_session(Some("rdp-tcp#2")));
        assert!(!is_remote_session(Some("Console")));
        assert!(!is_remote_session(None));
    }

    #[test]
    fn direct3d_is_the_only_configured_window_backend() {
        let options = renderer_configuration(true);
        let eframe::egui_wgpu::WgpuSetup::CreateNew(setup) = options.wgpu_setup else {
            panic!("expected a new graphics instance");
        };
        assert_eq!(setup.instance_descriptor.backends, wgpu::Backends::DX12);
        assert!(setup.native_adapter_selector.is_some());
    }
}

struct GraphicsSmoke(Instant);

impl eframe::App for GraphicsSmoke {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.heading("LocalNet graphics smoke test");
        if self.0.elapsed() >= Duration::from_millis(450) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
    }
}

fn log_startup_failure(error: &eframe::Error) {
    #[cfg(target_os = "windows")]
    if let Some(home) = std::env::var_os("LOCALAPPDATA") {
        use std::io::Write;
        let dir = PathBuf::from(home).join("LocalNet");
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let path = dir.join("ui-startup.log");
        // Record only frame/window initialization errors, not peer or service data.
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
        {
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let remote = std::env::var("SESSIONNAME")
                .map(|session| session.to_ascii_uppercase().starts_with("RDP-"))
                .unwrap_or(false);
            let detail: String = error
                .to_string()
                .chars()
                .filter(|c| !c.is_control())
                .take(1024)
                .collect();
            let _ = writeln!(
                file,
                "time_unix={time} phase=window_startup rdp={remote} error={detail}"
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = error;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Page {
    Overview,
    Devices,
    Pairing,
    Diagnostics,
}

enum WorkerCommand {
    Refresh,
    CreateNetwork,
    CreateQREnrollmentOffer(Option<String>),
    ApprovePeer {
        device_id: String,
        fingerprint: String,
    },
    RejectPeer {
        device_id: String,
    },
    ConnectPeer {
        device_id: String,
    },
    DisconnectPeer {
        device_id: String,
    },
    StartTunnel,
    StopTunnel,
    InstallAndStartService,
    RefreshNetworkDiagnostics,
    Shutdown,
}

struct LocalNetApp {
    page: Page,
    service_status: Option<ServiceStatus>,
    service_error: Option<String>,
    identity: Option<IdentityView>,
    identity_error: Option<String>,
    network: Option<NetworkView>,
    network_error: Option<String>,
    peers: Vec<PeerSummary>,
    peers_error: Option<String>,
    invitation: Option<InvitationView>,
    invitation_error: Option<String>,
    tunnel_action_error: Option<String>,
    pending_tunnel_action: Option<(bool, Instant)>,
    network_diagnostics: Option<NetworkDiagnosticsView>,
    network_diagnostics_error: Option<String>,
    stun_server_input: String,
    approval_confirmed: HashSet<(String, String)>,
    qr_texture: Option<egui::TextureHandle>,
    qr_texture_code: Option<String>,
    last_success: Option<Instant>,
    command_sender: Sender<WorkerCommand>,
    result_receiver: Receiver<WorkerMessage>,
    shutdown_requested: Arc<AtomicBool>,
}

struct IdentityView {
    device_id: String,
    public_key: String,
    fingerprint: String,
    overlay_ipv4: Option<String>,
}

struct NetworkView {
    network_id: String,
    overlay_prefix: String,
    local_overlay_ipv4: String,
}

struct InvitationView {
    share_code: String,
    expires_at_unix: u64,
}

struct NetworkDiagnosticsView {
    captured_at_unix: u64,
    adapters: Vec<AdapterDiagnostic>,
    routes: Vec<RouteDiagnostic>,
    recommended_overlay_prefix: Option<String>,
    current_overlay_prefix: Option<String>,
    current_overlay_conflicts: Option<bool>,
}

struct WorkerMessage {
    status: Option<Result<ServiceStatus, String>>,
    identity: Option<Result<IdentityView, String>>,
    network: Option<Result<Option<NetworkView>, String>>,
    peers: Option<Result<Vec<PeerSummary>, String>>,
    invitation: Option<Result<InvitationView, String>>,
    tunnel_action: Option<Result<(), String>>,
    network_diagnostics: Option<Result<NetworkDiagnosticsView, String>>,
}

impl LocalNetApp {
    fn new(creation_context: &eframe::CreationContext<'_>, portable_preview: bool) -> Self {
        creation_context.egui_ctx.set_visuals(localnet_visuals());
        let (command_sender, command_receiver) = mpsc::channel();
        let (result_sender, result_receiver) = mpsc::channel();
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        spawn_status_worker(
            command_receiver,
            result_sender,
            service_executable_path(),
            Arc::clone(&shutdown_requested),
            portable_preview,
        );

        Self {
            page: Page::Overview,
            service_status: None,
            service_error: None,
            identity: None,
            identity_error: None,
            network: None,
            network_error: None,
            peers: Vec::new(),
            peers_error: None,
            invitation: None,
            invitation_error: None,
            tunnel_action_error: None,
            pending_tunnel_action: None,
            network_diagnostics: None,
            network_diagnostics_error: None,
            stun_server_input: String::new(),
            approval_confirmed: HashSet::new(),
            qr_texture: None,
            qr_texture_code: None,
            last_success: None,
            command_sender,
            result_receiver,
            shutdown_requested,
        }
    }

    fn receive_status(&mut self) {
        while let Ok(message) = self.result_receiver.try_recv() {
            if let Some(status_result) = message.status {
                match status_result {
                    Ok(status) => {
                        if let Some((target_running, started_at)) = self.pending_tunnel_action {
                            let reached_target =
                                pending_tunnel_action_resolved(target_running, status.adapter);
                            if reached_target {
                                self.pending_tunnel_action = None;
                            } else if target_running
                                && status.adapter == localnet_core::AdapterState::Error
                            {
                                self.pending_tunnel_action = None;
                                self.tunnel_action_error.get_or_insert_with(|| {
                                    "Служба сообщила об ошибке состояния туннеля; проверьте диагностику и выполните остановку/восстановление.".to_owned()
                                });
                            } else if started_at.elapsed() > Duration::from_secs(15) {
                                self.pending_tunnel_action = None;
                                self.tunnel_action_error = Some(
                                    "Служба приняла операцию, но ожидаемое состояние туннеля не подтвердилось за 15 секунд. Обновите статус и проверьте диагностику.".to_owned(),
                                );
                            }
                        }
                        self.service_status = Some(status);
                        self.service_error = None;
                        self.last_success = Some(Instant::now());
                    }
                    Err(error) => {
                        self.service_status = None;
                        self.service_error = Some(error);
                    }
                }
            }
            if let Some(identity_result) = message.identity {
                match identity_result {
                    Ok(identity) => {
                        self.identity = Some(identity);
                        self.identity_error = None;
                    }
                    Err(error) => {
                        self.identity = None;
                        self.identity_error = Some(error);
                    }
                }
            }
            if let Some(network_result) = message.network {
                match network_result {
                    Ok(network) => {
                        self.network = network;
                        self.network_error = None;
                    }
                    Err(error) => {
                        self.network = None;
                        self.network_error = Some(error);
                    }
                }
            }
            if let Some(peers_result) = message.peers {
                match peers_result {
                    Ok(peers) => {
                        self.peers = peers;
                        self.approval_confirmed.retain(|(device_id, fingerprint)| {
                            self.peers.iter().any(|peer| {
                                peer.device_id == *device_id
                                    && peer.fingerprint == *fingerprint
                                    && peer.state == PeerSummaryState::PendingApproval
                            })
                        });
                        self.peers_error = None;
                    }
                    Err(error) => {
                        self.approval_confirmed.clear();
                        self.peers_error = Some(error);
                    }
                }
            }
            if let Some(invitation_result) = message.invitation {
                match invitation_result {
                    Ok(invitation) => {
                        self.qr_texture = None;
                        self.qr_texture_code = None;
                        self.invitation = Some(invitation);
                        self.invitation_error = None;
                    }
                    Err(error) => self.invitation_error = Some(error),
                }
            }
            if let Some(action_result) = message.tunnel_action {
                match action_result {
                    Ok(()) => self.request_refresh(),
                    Err(error) => {
                        self.pending_tunnel_action = None;
                        self.tunnel_action_error = Some(error);
                    }
                }
            }
            if let Some(diagnostics_result) = message.network_diagnostics {
                match diagnostics_result {
                    Ok(diagnostics) => {
                        self.network_diagnostics = Some(diagnostics);
                        self.network_diagnostics_error = None;
                    }
                    Err(error) => self.network_diagnostics_error = Some(error),
                }
            }
        }
    }

    fn request_refresh(&self) {
        let _ = self.command_sender.send(WorkerCommand::Refresh);
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(36., 36.), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(r, 10., egui::Color32::from_rgb(28, 78, 106));
            let a = r.center() + egui::vec2(-7., 6.);
            let b = r.center() + egui::vec2(7., -6.);
            painter.line_segment([a, b], egui::Stroke::new(3., ACCENT));
            for point in [a, b] {
                painter.circle_filled(point, 4., ACCENT);
            }
            ui.label(egui::RichText::new("LocalNet").size(25.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Обновить статус").clicked() {
                    self.request_refresh();
                }
                ui.add_space(8.0);
                self.connection_indicator(ui);
            });
        });
        ui.add_space(12.0);
        ui.separator();
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            self.nav_button(ui, Page::Overview, "Обзор");
            let pending = self
                .peers
                .iter()
                .filter(|p| p.state == PeerSummaryState::PendingApproval)
                .count();
            let devices = if pending == 0 {
                "Устройства".into()
            } else {
                format!("Устройства ({pending})")
            };
            self.nav_button(ui, Page::Devices, &devices);
            self.nav_button(ui, Page::Pairing, "Добавить телефон");
            self.nav_button(ui, Page::Diagnostics, "Диагностика");
        });
        ui.add_space(12.0);
    }

    fn nav_button(&mut self, ui: &mut egui::Ui, page: Page, label: &str) {
        let selected = self.page == page;
        if ui.selectable_label(selected, label).clicked() {
            self.page = page;
        }
    }

    fn connection_indicator(&self, ui: &mut egui::Ui) {
        if let Some(status) = &self.service_status {
            ui.label(format!("Служба: {}", service_state_label(status.state)));
        } else if self.service_error.is_some() {
            ui.colored_label(egui::Color32::LIGHT_RED, "Нет связи со службой");
        } else {
            ui.spinner();
            ui.label("Запуск службы…");
        }
    }

    fn overview(&mut self, ui: &mut egui::Ui) {
        let Some(status) = &self.service_status else {
            if let Some(error) = &self.service_error {
                info_panel(ui, "Служба недоступна", error);
                if ui.add(primary("Повторить запуск службы")).clicked() {
                    self.tunnel_action_error = None;
                    let _ = self
                        .command_sender
                        .send(WorkerCommand::InstallAndStartService);
                }
            } else {
                info_panel(
                    ui,
                    "Запуск LocalNet",
                    "При первом запуске Windows может запросить разрешение на установку службы.",
                );
            }
            return;
        };
        let tunnel_running = status.adapter == localnet_core::AdapterState::Up;
        let tunnel_failed = status.adapter == localnet_core::AdapterState::Error;
        if let Some(error) = &self.network_error {
            info_panel(ui, "Не удалось получить настройки сети", error);
            if ui.button("Обновить").clicked() {
                self.request_refresh();
            }
        } else if self.network.is_none() && !tunnel_running && !tunnel_failed {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.heading("Создайте свою частную сеть");
                ui.label(
                    "ПК получит виртуальный адрес. Через LocalNet пойдёт только трафик этой сети.",
                );
                ui.add_space(12.);
                if ui.add(primary("Создать сеть")).clicked() {
                    let _ = self.command_sender.send(WorkerCommand::CreateNetwork);
                }
                ui.weak("Затем включите сеть и добавьте телефон по QR-коду.");
            });
            return;
        }
        let pending = status.pending_approvals;
        let count = status.connected_peers;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.weak("ЭТОТ КОМПЬЮТЕР");
            ui.label(
                egui::RichText::new(if tunnel_failed {
                    "Требуется восстановление"
                } else if tunnel_running {
                    "Сеть включена"
                } else {
                    "Сеть выключена"
                })
                .size(28.)
                .strong()
                .color(if tunnel_failed {
                    egui::Color32::LIGHT_RED
                } else if tunnel_running {
                    ACCENT
                } else {
                    egui::Color32::WHITE
                }),
            );
            if let Some(network) = &self.network {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Виртуальный IP");
                    ui.monospace(&network.local_overlay_ipv4);
                    if ui.button("Копировать IP").clicked() {
                        ui.ctx().copy_text(network.local_overlay_ipv4.clone());
                    }
                });
            }
            ui.add_space(8.);
            let pending_action = self.pending_tunnel_action;
            let action_label = match pending_action {
                Some((true, _)) => "Подключение LocalNet…",
                Some((false, _)) => "Остановка туннеля…",
                None if tunnel_running => "Выключить сеть",
                None if tunnel_failed => "Остановить и восстановить состояние",
                None => "Включить сеть",
            };
            let target_running = !tunnel_running && !tunnel_failed;
            if ui
                .add_enabled(
                    pending_action.is_none()
                        && (tunnel_running || tunnel_failed || self.network.is_some()),
                    if target_running {
                        primary(action_label)
                    } else {
                        egui::Button::new(action_label)
                    },
                )
                .clicked()
            {
                self.tunnel_action_error = None;
                self.pending_tunnel_action = Some((target_running, Instant::now()));
                let command = if target_running {
                    WorkerCommand::StartTunnel
                } else {
                    WorkerCommand::StopTunnel
                };
                let _ = self.command_sender.send(command);
            }
            if let Some(error) = &self.tunnel_action_error {
                ui.add_space(6.0);
                info_panel(ui, "Операция подключения не выполнена", error);
            }
        });
        ui.add_space(12.);
        ui.columns(2, |cols| {
            metric_card(
                &mut cols[0],
                "На связи",
                &count.to_string(),
                "Устройства с недавним обменом ключами",
            );
            metric_card(
                &mut cols[1],
                "Новые заявки",
                &pending.to_string(),
                "Требуют вашего подтверждения",
            );
        });
        ui.add_space(12.);
        if pending > 0 {
            if ui.add(primary("Проверить заявки")).clicked() {
                self.page = Page::Devices;
            }
        } else if tunnel_running {
            if ui.add(primary("Добавить телефон")).clicked() {
                self.page = Page::Pairing;
            }
            ui.weak("Если телефон уже добавлен, включите VPN в LocalNet на телефоне.");
        } else if !tunnel_failed {
            ui.weak("Включите сеть, чтобы подключить телефон.");
        }
    }

    fn devices(&mut self, ui: &mut egui::Ui) {
        ui.heading("Устройства сети");
        ui.add_space(8.0);
        if let Some(error) = &self.peers_error {
            info_panel(ui, "Список устройств недоступен", error);
            return;
        }
        if self.peers.is_empty() {
            info_panel(
                ui,
                "Пока нет добавленных устройств",
                "Добавьте телефон по QR-коду и подтвердите заявку на этом компьютере.",
            );
            if ui.add(primary("Добавить телефон")).clicked() {
                self.page = Page::Pairing;
            }
            return;
        }

        let mut peers = self.peers.clone();
        peers.sort_by_key(|peer| peer.state != PeerSummaryState::PendingApproval);
        for peer in peers {
            card().show(ui, |ui| {
                ui.push_id(&peer.device_id, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(format!("Устройство {}", peer.device_id.chars().take(8).collect::<String>())).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(peer_state_label(peer.state));
                    });
                });

                ui.monospace(&peer.overlay_ipv4);
                let fingerprint = |ui: &mut egui::Ui| {
                    ui.label("Отпечаток ключа");
                    ui.monospace(&peer.fingerprint);
                    if ui.button("Копировать отпечаток").clicked(){ui.ctx().copy_text(peer.fingerprint.clone());}
                };
                if peer.state == PeerSummaryState::PendingApproval { fingerprint(ui); }
                else {ui.collapsing("Сведения об устройстве", |ui|{ui.monospace(&peer.device_id); fingerprint(ui);});}
                match peer.state {
                    PeerSummaryState::PendingApproval => {
                        ui.add_space(4.0);
                        ui.label("Подтверждайте заявку только при полном совпадении отпечатка на обоих устройствах.");
                        let confirmation = (peer.device_id.clone(), peer.fingerprint.clone());
let mut checked = self.approval_confirmed.contains(&confirmation);
                        if ui.checkbox(&mut checked, "Отпечаток совпадает с указанным на телефоне").changed() {
                            if checked {
                                self.approval_confirmed.insert(confirmation.clone());
                            } else {
                                self.approval_confirmed.remove(&confirmation);
                            }
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(checked, primary("Подтвердить"))
                                .clicked()
                            {
                                let _ = self.command_sender.send(WorkerCommand::ApprovePeer {
                                    device_id: peer.device_id.clone(),
                                    fingerprint: peer.fingerprint.clone(),
                                });
                                self.approval_confirmed.remove(&confirmation);
                            }
                            if ui.button("Отклонить").clicked() {
                                let _ = self.command_sender.send(WorkerCommand::RejectPeer {
                                    device_id: peer.device_id.clone(),
                                });
                            }
                        });
                    }
                    PeerSummaryState::Offline => {
                        ui.label("Свежего подтверждения связи нет. Проверьте, включён ли VPN на телефоне.");
                        ui.horizontal(|ui| {
                            if ui.button("Подключить").clicked() {
                                let _ = self.command_sender.send(WorkerCommand::ConnectPeer {
                                    device_id: peer.device_id.clone(),
                                });
                            }
                            if ui.button("Отозвать устройство").clicked() {
                                let _ = self.command_sender.send(WorkerCommand::RejectPeer {
                                    device_id: peer.device_id.clone(),
                                });
                            }
                        });
                    }
                    PeerSummaryState::Revoked => {
                        ui.label("Для повторного доступа потребуется новый QR-код.");
                    }
                    PeerSummaryState::Discovering => {
                        ui.label("Ищем доступный маршрут между устройствами.");
                    }
                    PeerSummaryState::Connecting => {
                        ui.label("Проверяем ключ устройства.");
                    }
                    PeerSummaryState::Connected => {
                        ui.label("Недавно получено подтверждение связи WireGuard.");
                        ui.horizontal(|ui| {
                            if ui.button("Отключить").clicked() {
                                let _ = self.command_sender.send(WorkerCommand::DisconnectPeer {
                                    device_id: peer.device_id.clone(),
                                });
                            }
                            if ui.button("Отозвать устройство").clicked() {
                                let _ = self.command_sender.send(WorkerCommand::RejectPeer {
                                    device_id: peer.device_id.clone(),
                                });
                            }
                        });
                    }
                }
            });
            });
            ui.add_space(8.0);
        }
    }

    fn pairing(&mut self, ui: &mut egui::Ui) {
        ui.heading("Добавить телефон");
        if self
            .peers
            .iter()
            .any(|peer| peer.state == PeerSummaryState::PendingApproval)
        {
            if ui
                .add(primary("Сверить отпечаток и подтвердить заявку"))
                .clicked()
            {
                self.page = Page::Devices;
            }
            ui.separator();
        }
        let tunnel_is_running = self
            .service_status
            .as_ref()
            .is_some_and(|status| status.adapter == localnet_core::AdapterState::Up);
        if self.network.is_some() && tunnel_is_running {
            ui.label("Для подключения через интернет сначала настройте отдельный профиль частного координатора на обоих устройствах.");
            ui.collapsing("Сетевые параметры", |ui| {
                ui.label("STUN для обнаружения внешнего адреса (необязательно)");
                ui.add(
                    egui::TextEdit::singleline(&mut self.stun_server_input).hint_text("IPv4:порт"),
                );
                ui.weak("STUN не заменяет профиль координатора.");
            });
            ui.weak("Новый код отменит предыдущее неиспользованное приглашение.");
            if ui.add(primary("Создать одноразовый QR-код")).clicked() {
                self.invitation = None;
                self.invitation_error = None;
                let _ = self
                    .command_sender
                    .send(WorkerCommand::CreateQREnrollmentOffer(
                        (!self.stun_server_input.trim().is_empty())
                            .then(|| self.stun_server_input.trim().to_owned()),
                    ));
            }
        } else {
            ui.label("Сначала создайте и включите сеть на этом компьютере.");
            if ui.button("Перейти к обзору").clicked() {
                self.page = Page::Overview;
            }
            return;
        }
        if let Some(invitation) = self.invitation.as_mut() {
            ui.add_space(8.0);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs());
            let remaining = invitation.expires_at_unix.saturating_sub(now);
            if remaining == 0 {
                info_panel(
                    ui,
                    "Срок приглашения истёк",
                    "Этот код больше нельзя использовать. Создайте новое приглашение и передайте его удалённому устройству.",
                );
            } else {
                if invitation.share_code.starts_with("localnet-enroll-v1:") {
                    ui.label(format!(
                        "Откройте сканер LocalNet на телефоне. До истечения кода: {}:{:02}",
                        remaining / 60,
                        remaining % 60
                    ));
                    if let Some(identity) = &self.identity {
                        ui.label(format!("Отпечаток ПК для сверки: {}", identity.fingerprint));
                    }
                    if self.qr_texture_code.as_deref() != Some(invitation.share_code.as_str()) {
                        match QrCode::encode_text(&invitation.share_code, QrCodeEcc::Quartile) {
                            Ok(qr) => {
                                let quiet_zone = 4_usize;
                                let size = qr.size() as usize;
                                let dimension = size + quiet_zone * 2;
                                let mut pixels = vec![egui::Color32::WHITE; dimension * dimension];
                                for y in 0..size {
                                    for x in 0..size {
                                        if qr.get_module(x as i32, y as i32) {
                                            pixels[(y + quiet_zone) * dimension + x + quiet_zone] =
                                                egui::Color32::BLACK;
                                        }
                                    }
                                }
                                let image = egui::ColorImage::new([dimension, dimension], pixels);
                                self.qr_texture = Some(ui.ctx().load_texture(
                                    "localnet-enrollment-qr",
                                    image,
                                    egui::TextureOptions::NEAREST,
                                ));
                                self.qr_texture_code = Some(invitation.share_code.clone());
                            }
                            Err(_) => {
                                self.qr_texture = None;
                                self.qr_texture_code = None;
                                self.invitation_error = Some(
                                    "Не удалось сформировать QR-код для этого приглашения"
                                        .to_owned(),
                                );
                            }
                        }
                    }
                    if let Some(texture) = &self.qr_texture {
                        ui.add_space(8.0);
                        ui.image((texture.id(), egui::vec2(320.0, 320.0)));
                    }
                    ui.weak("Не передавайте код другим людям. После сканирования подтвердите заявку на вкладке «Устройства».");
                } else {
                    ui.label("Нужен новый QR-код регистрации.");
                }
            }
        }
        if let Some(error) = &self.invitation_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
    }

    fn diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.heading("Диагностика");
        ui.add_space(8.0);
        if ui.button("Проверить настройки сети").clicked() {
            let _ = self
                .command_sender
                .send(WorkerCommand::RefreshNetworkDiagnostics);
        }
        ui.label(format!(
            "Связь с процессом: {}",
            if self.service_status.is_some() {
                "подключён"
            } else {
                "недоступен"
            }
        ));
        if let Some(last_success) = self.last_success {
            ui.label(format!(
                "Последний успешный ответ: {} сек. назад",
                last_success.elapsed().as_secs()
            ));
        }
        if let Some(status) = &self.service_status {
            ui.add_space(8.0);
            ui.label(format!(
                "Состояние host: {}",
                service_state_label(status.state)
            ));
            ui.label(format!(
                "TUN-адаптер: {}",
                adapter_state_label(status.adapter)
            ));
            ui.label(format!("Подключённых peers: {}", status.connected_peers));
            ui.label(format!(
                "Ожидают подтверждения: {}",
                status.pending_approvals
            ));
        }
        if self.service_status.is_none() {
            if let Some(error) = &self.service_error {
                info_panel(ui, "Связь со службой", error);
            }
            return;
        }
        ui.add_space(8.0);
        if let Some(identity) = &self.identity {
            ui.add_space(8.0);
            ui.label(format!("Device ID: {}", identity.device_id));
            ui.label(format!("Fingerprint: {}", identity.fingerprint));
            ui.label(format!("Public key: {}", identity.public_key));
            ui.label(format!(
                "Overlay IPv4: {}",
                identity.overlay_ipv4.as_deref().unwrap_or("не назначен")
            ));
        } else if let Some(error) = &self.identity_error {
            ui.label(
                egui::RichText::new(format!("Идентичность недоступна: {error}"))
                    .color(egui::Color32::LIGHT_RED),
            );
        }
        if let Some(network) = &self.network {
            ui.add_space(8.0);
            ui.label(format!("Network ID: {}", network.network_id));
            ui.label(format!("Overlay prefix: {}", network.overlay_prefix));
            ui.label(format!(
                "LocalNet IPv4 (не назначен Windows): {}",
                network.local_overlay_ipv4
            ));
        } else if let Some(error) = &self.network_error {
            ui.label(format!("Сеть: {error}"));
        } else {
            ui.label("Сеть: не создана");
        }
        let approved = self
            .peers
            .iter()
            .filter(|peer| peer.state == PeerSummaryState::Offline)
            .count();
        let pending = self
            .peers
            .iter()
            .filter(|peer| peer.state == PeerSummaryState::PendingApproval)
            .count();
        let revoked = self
            .peers
            .iter()
            .filter(|peer| peer.state == PeerSummaryState::Revoked)
            .count();
        ui.add_space(8.0);
        ui.label(format!(
            "Peer records: {} · ожидают: {} · одобрены Offline: {} · отозваны: {}",
            self.peers.len(),
            pending,
            approved,
            revoked
        ));
        if let Some(error) = &self.service_error {
            ui.label(egui::RichText::new(error).color(egui::Color32::LIGHT_RED));
        }
        ui.add_space(12.0);
        ui.heading("Сетевые интерфейсы и маршруты Windows");
        ui.label("Снимок собирается только по запросу. Он читает таблицы Windows и ничего не изменяет; данные могут устареть после изменения сети.");
        if let Some(error) = &self.network_diagnostics_error {
            info_panel(ui, "Не удалось получить сетевую диагностику", error);
        }
        if let Some(diagnostics) = &self.network_diagnostics {
            ui.label(format!(
                "Снимок Unix time: {} · интерфейсов: {} · IPv4 маршрутов: {}",
                diagnostics.captured_at_unix,
                diagnostics.adapters.len(),
                diagnostics.routes.len()
            ));
            match (
                diagnostics.current_overlay_prefix.as_deref(),
                diagnostics.current_overlay_conflicts,
            ) {
                (Some(prefix), Some(true)) => info_panel(
                    ui,
                    "Обнаружен конфликт текущей overlay-подсети",
                    &format!("{prefix} пересекается с текущей таблицей маршрутизации Windows. Это только предупреждение; никаких маршрутов не меняли."),
                ),
                (Some(prefix), Some(false)) => info_panel(
                    ui,
                    "Текущая overlay-подсеть не пересекается с известными маршрутами",
                    &format!("{prefix} не пересекается с маршрутизируемыми IPv4 префиксами в момент снимка."),
                ),
                _ => {}
            }
            if let Some(prefix) = &diagnostics.recommended_overlay_prefix {
                ui.label(format!(
                    "Свободный кандидат для новой сети по текущей таблице: {prefix}"
                ));
            } else {
                ui.label("Не найден свободный overlay /24 среди встроенных кандидатов.");
            }
            egui::CollapsingHeader::new(format!("Интерфейсы ({})", diagnostics.adapters.len()))
                .default_open(false)
                .show(ui, |ui| {
                    for adapter in &diagnostics.adapters {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(&adapter.name).strong());
                                ui.label(format!(
                                    "{} · {}",
                                    adapter.interface_type, adapter.oper_status
                                ));
                                ui.label(format!(
                                    "ifIndex {} · MTU {}",
                                    adapter.index, adapter.mtu
                                ));
                            });
                            ui.monospace(format!("LUID {}", adapter.luid));
                            if !adapter.description.is_empty() {
                                ui.label(&adapter.description);
                            }
                            if adapter.ipv4_addresses.is_empty() {
                                ui.label("IPv4: —");
                            } else {
                                ui.monospace(format!(
                                    "IPv4: {}",
                                    adapter.ipv4_addresses.join(", ")
                                ));
                            }
                        });
                    }
                });
            egui::CollapsingHeader::new(format!("IPv4 маршруты ({})", diagnostics.routes.len()))
                .default_open(false)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(240.0)
                        .show(ui, |ui| {
                            for route in &diagnostics.routes {
                                ui.monospace(format!(
                                    "{}  → {}  ifIndex={}  LUID={}  metric={}",
                                    route.prefix,
                                    route.next_hop,
                                    route.interface_index,
                                    route.interface_luid,
                                    route.metric
                                ));
                            }
                        });
                });
        }
        ui.add_space(12.0);
        info_panel(
            ui,
            "Границы автоматической настройки",
            "При первом запуске приложение запросит UAC для регистрации и запуска службы LocalSystem. Wintun, виртуальный IPv4 и connected route создаются только при подключении к сохранённой сети. DNS, Firewall, HAPP и настройки роутера не изменяются. HAPP DIRECT/bypass для localnet-service-next.exe не проверен.",
        );
    }
}

const ACCENT: egui::Color32 = egui::Color32::from_rgb(85, 226, 203);
fn primary(text: &str) -> egui::Button<'_> {
    egui::Button::new(
        egui::RichText::new(text)
            .strong()
            .color(egui::Color32::from_rgb(6, 30, 39)),
    )
    .fill(ACCENT)
    .min_size(egui::vec2(144., 38.))
    .corner_radius(9.)
}
fn card() -> egui::Frame {
    egui::Frame::new()
        .inner_margin(16)
        .corner_radius(14)
        .fill(egui::Color32::from_rgb(23, 36, 52))
        .stroke(egui::Stroke::new(1., egui::Color32::from_rgb(44, 63, 82)))
}
fn localnet_visuals() -> egui::Visuals {
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(egui::Color32::from_rgb(232, 238, 245));
    visuals.weak_text_color = Some(egui::Color32::from_rgb(170, 182, 196));
    visuals.panel_fill = egui::Color32::from_rgb(16, 24, 35);
    visuals.window_fill = egui::Color32::from_rgb(20, 29, 42);
    visuals.extreme_bg_color = egui::Color32::from_rgb(8, 13, 20);
    visuals.faint_bg_color = egui::Color32::from_rgb(27, 38, 53);
    visuals.selection.bg_fill = egui::Color32::from_rgb(37, 99, 150);
    visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(120, 190, 245));
    visuals.widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(37, 54, 74);
    visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(43, 75, 99);
    visuals.selection.bg_fill = egui::Color32::from_rgb(26, 83, 91);
    visuals
}

impl eframe::App for LocalNetApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // eframe may re-apply the platform theme between frames. Keep the
        // product's explicit high-contrast palette on the root UI as well.
        ui.style_mut().visuals = localnet_visuals();
        self.receive_status();
        ui.spacing_mut().button_padding = egui::vec2(12., 7.);
        ui.spacing_mut().item_spacing = egui::vec2(10., 7.);
        egui::Frame::new().inner_margin(14).show(ui, |ui| {
            self.header(ui);
            egui::ScrollArea::vertical()
                .id_salt(self.page as usize)
                .auto_shrink([false, false])
                .show(ui, |ui| match self.page {
                    Page::Overview => self.overview(ui),
                    Page::Devices => self.devices(ui),
                    Page::Pairing => self.pairing(ui),
                    Page::Diagnostics => self.diagnostics(ui),
                });
        });
        ui.ctx().request_repaint_after(Duration::from_millis(250));
    }
}

impl Drop for LocalNetApp {
    fn drop(&mut self) {
        // Stop scheduling further IPC requests as soon as the window closes.
        // The currently active request remains bounded by the IPC deadline or
        // portable-child watchdog; the worker then drops its child process.
        self.shutdown_requested.store(true, Ordering::Release);
        let _ = self.command_sender.send(WorkerCommand::Shutdown);
    }
}

fn service_connection_message(
    error: &IpcError,
    bootstrap_error: Option<&str>,
    remote: bool,
) -> String {
    if let Some(bootstrap_error) = bootstrap_error {
        return format!("Не удалось запустить службу LocalNet: {bootstrap_error}");
    }
    match error {
        IpcError::ServiceUnavailable if remote =>
            "Служба LocalNet не ответила этому сеансу RDP. Откройте LocalNet под учётной записью, которой его установили, и нажмите «Обновить статус».".into(),
        IpcError::ServiceUnavailable =>
            "Служба LocalNet установлена, но пока не отвечает. Нажмите «Повторить запуск службы».".into(),
        IpcError::Windows(error) if remote && matches!(error.raw_os_error(), Some(5 | 233)) =>
            "Этот сеанс RDP не допущен к управлению LocalNet. Войдите под учётной записью, которой разрешили доступ при установке.".into(),
        IpcError::InvalidServerSecurity =>
            "LocalNet отклонил небезопасное подключение к службе. Не меняйте разрешения Windows вручную.".into(),
        _ => format!("Не удалось подключиться к службе LocalNet: {error}"),
    }
}

fn spawn_status_worker(
    command_receiver: Receiver<WorkerCommand>,
    result_sender: Sender<WorkerMessage>,
    service_path: Result<PathBuf, String>,
    shutdown_requested: Arc<AtomicBool>,
    portable_preview: bool,
) {
    thread::Builder::new()
        .name("localnet-control-ipc".to_owned())
        .spawn(move || {
            let mut request_id = 1_u64;
            let mut process: Option<UserSessionProcess> = None;
            let mut process_error: Option<String> = None;
            if !portable_preview {
                if let Err(error) = ensure_service_running(&service_path) {
                    process_error = Some(error);
                }
            }
            let mut request_control = |request: &ControlRequest| {
                if shutdown_requested.load(Ordering::Acquire) {
                    return Err("LocalNet UI is shutting down".to_owned());
                }
                match request_once(request) {
                    Ok(response) => {
                        process.take();
                        process_error = None;
                        Ok(response)
                    }
                    Err(error) if portable_preview && error.service_unavailable() => {
                        if shutdown_requested.load(Ordering::Acquire) {
                            return Err("LocalNet UI is shutting down".to_owned());
                        }
                        if process.is_none() {
                            match service_path.as_ref() {
                                Ok(path) => match UserSessionProcess::spawn(path) {
                                    Ok(child) => {
                                        process = Some(child);
                                        process_error = None;
                                    }
                                    Err(spawn_error) => {
                                        process_error = Some(spawn_error.to_string())
                                    }
                                },
                                Err(path_error) => process_error = Some(path_error.clone()),
                            }
                        }
                        request_user_session(&mut process, &mut process_error, request)
                    }
                    Err(error) => Err(service_connection_message(
                        &error,
                        process_error.as_deref(),
                        is_remote_session(std::env::var("SESSIONNAME").ok().as_deref()),
                    )),
                }
            };
            loop {
                if shutdown_requested.load(Ordering::Acquire) {
                    break;
                }
                // User actions take priority over background refresh. Check the
                // queue between IPC reads so a slow query cannot make the UI
                // wait for the remaining status/identity/network/peer batch.
                let mut queued_command = command_receiver.try_recv().ok();
                let status = if queued_command.is_none() {
                    let request = ControlRequest::new(request_id, ControlCommand::GetStatus);
                    request_id = request_id.wrapping_add(1).max(1);
                    let result =
                        request_control(&request).and_then(|response| match response.result {
                            ControlResult::Ok {
                                data: ControlData::Status { status },
                            } => Ok(status),
                            ControlResult::Ok { .. } => {
                                Err("служба вернула неожиданный тип ответа".to_owned())
                            }
                            ControlResult::Error { message, .. } => Err(message),
                        });
                    queued_command = command_receiver.try_recv().ok();
                    Some(result)
                } else {
                    None
                };
                let identity = if queued_command.is_none() {
                    let identity_request =
                        ControlRequest::new(request_id, ControlCommand::GetIdentity);
                    request_id = request_id.wrapping_add(1).max(1);
                    let result = request_control(&identity_request).and_then(|response| {
                        match response.result {
                            ControlResult::Ok {
                                data:
                                    ControlData::Identity {
                                        device_id,
                                        public_key,
                                        fingerprint,
                                        overlay_ipv4,
                                    },
                            } => Ok(IdentityView {
                                device_id,
                                public_key,
                                fingerprint,
                                overlay_ipv4,
                            }),
                            ControlResult::Ok { .. } => {
                                Err("служба вернула неожиданный тип идентичности".to_owned())
                            }
                            ControlResult::Error { message, .. } => Err(message),
                        }
                    });
                    queued_command = command_receiver.try_recv().ok();
                    Some(result)
                } else {
                    None
                };
                let network = if queued_command.is_none() {
                    let network_request =
                        ControlRequest::new(request_id, ControlCommand::GetNetwork);
                    request_id = request_id.wrapping_add(1).max(1);
                    let result = request_control(&network_request).and_then(parse_network_result);
                    queued_command = command_receiver.try_recv().ok();
                    Some(result)
                } else {
                    None
                };
                let peers = if queued_command.is_none() {
                    let peers_request = ControlRequest::new(request_id, ControlCommand::ListPeers);
                    request_id = request_id.wrapping_add(1).max(1);
                    let result = request_control(&peers_request).and_then(parse_peers_result);
                    queued_command = command_receiver.try_recv().ok();
                    Some(result)
                } else {
                    None
                };
                if (status.is_some() || identity.is_some() || network.is_some() || peers.is_some())
                    && result_sender
                        .send(WorkerMessage {
                            status,
                            identity,
                            network,
                            peers,
                            invitation: None,
                            tunnel_action: None,
                            network_diagnostics: None,
                        })
                        .is_err()
                {
                    break;
                }
                let command = match queued_command {
                    Some(command) => Ok(command),
                    None => command_receiver.recv_timeout(REFRESH_INTERVAL),
                };
                match command {
                    Ok(WorkerCommand::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Ok(WorkerCommand::CreateNetwork) => {
                        let create_request =
                            ControlRequest::new(request_id, ControlCommand::CreateNetwork);
                        request_id = request_id.wrapping_add(1).max(1);
                        let network =
                            request_control(&create_request).and_then(parse_network_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: Some(network),
                                peers: None,
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::CreateQREnrollmentOffer(stun_server)) => {
                        let request = ControlRequest::new(
                            request_id,
                            ControlCommand::CreateQREnrollmentOffer { stun_server },
                        );
                        request_id = request_id.wrapping_add(1).max(1);
                        let invitation =
                            request_control(&request).and_then(parse_invitation_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: None,
                                invitation: Some(invitation),
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::ApprovePeer {
                        device_id,
                        fingerprint,
                    }) => {
                        let request = ControlRequest::new(
                            request_id,
                            ControlCommand::ApprovePeer {
                                device_id,
                                fingerprint,
                            },
                        );
                        request_id = request_id.wrapping_add(1).max(1);
                        let peers = request_control(&request).and_then(parse_peers_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: Some(peers),
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::RejectPeer { device_id }) => {
                        let request = ControlRequest::new(
                            request_id,
                            ControlCommand::RejectPeer { device_id },
                        );
                        request_id = request_id.wrapping_add(1).max(1);
                        let peers = request_control(&request).and_then(parse_peers_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: Some(peers),
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::ConnectPeer { device_id }) => {
                        let request = ControlRequest::new(
                            request_id,
                            ControlCommand::ConnectPeer { device_id },
                        );
                        request_id = request_id.wrapping_add(1).max(1);
                        let peers = request_control(&request).and_then(parse_peers_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: Some(peers),
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::DisconnectPeer { device_id }) => {
                        let request = ControlRequest::new(
                            request_id,
                            ControlCommand::DisconnectPeer { device_id },
                        );
                        request_id = request_id.wrapping_add(1).max(1);
                        let peers = request_control(&request).and_then(parse_peers_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: Some(peers),
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(action @ (WorkerCommand::StartTunnel | WorkerCommand::StopTunnel)) => {
                        let control_command = match action {
                            WorkerCommand::StartTunnel => ControlCommand::StartTunnel,
                            WorkerCommand::StopTunnel => ControlCommand::StopTunnel,
                            _ => unreachable!(),
                        };
                        let request = ControlRequest::new(request_id, control_command);
                        request_id = request_id.wrapping_add(1).max(1);
                        let action_result =
                            request_control(&request).and_then(|response| match response.result {
                                ControlResult::Ok {
                                    data: ControlData::OperationAccepted { .. },
                                } => Ok(()),
                                ControlResult::Ok { .. } => {
                                    Err("служба вернула неожиданный ответ на операцию туннеля"
                                        .to_owned())
                                }
                                ControlResult::Error { message, .. } => Err(message),
                            });
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: None,
                                invitation: None,
                                tunnel_action: Some(action_result),
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::RefreshNetworkDiagnostics) => {
                        let request =
                            ControlRequest::new(request_id, ControlCommand::GetNetworkDiagnostics);
                        request_id = request_id.wrapping_add(1).max(1);
                        let diagnostics =
                            request_control(&request).and_then(parse_network_diagnostics_result);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: None,
                                invitation: None,
                                tunnel_action: None,
                                network_diagnostics: Some(diagnostics),
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::InstallAndStartService) => {
                        let action_result = install_and_start_service(&service_path);
                        if result_sender
                            .send(WorkerMessage {
                                status: None,
                                identity: None,
                                network: None,
                                peers: None,
                                invitation: None,
                                tunnel_action: Some(action_result),
                                network_diagnostics: None,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(WorkerCommand::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break
                    }
                }
            }
        })
        .expect("failed to start LocalNet IPC worker");
}

fn install_and_start_service(service_path: &Result<PathBuf, String>) -> Result<(), String> {
    let service_path = service_path.as_ref().map_err(Clone::clone)?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        let escaped_path = service_path.to_string_lossy().replace('\'', "''");
        let script = format!("$ErrorActionPreference='Stop'; try {{ $p = Start-Process -FilePath '{}' -ArgumentList '--install-and-start-service' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; if ($null -eq $p) {{ exit 1 }}; exit $p.ExitCode }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}", escaped_path);
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &script,
            ])
            .creation_flags(0x08000000)
            .output()
            .map_err(|error| format!("failed to request UAC elevation: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            Err(if detail.is_empty() {
                format!("service installation/start failed with exit code {} (the UAC request may have been cancelled)", output.status)
            } else {
                format!("failed to install or start service: {detail}")
            })
        }
    }
    #[cfg(not(windows))]
    {
        let _ = service_path;
        Err("Windows service installation is available only in Windows builds".to_owned())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ServiceBootstrapStatus {
    installed: bool,
    state: String,
    start_type: String,
    delayed_auto_start: bool,
    account: String,
    image: String,
}

fn parse_service_status_json(output: &str) -> Result<ServiceBootstrapStatus, String> {
    let value: serde_json::Value = serde_json::from_str(output)
        .map_err(|error| format!("invalid LocalNet service status JSON: {error}"))?;
    let required_string = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("service status JSON is missing string field {key}"))
    };
    let installed = value
        .get("installed")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "service status JSON is missing boolean field installed".to_owned())?;
    let delayed_auto_start = value
        .get("delayed_auto_start")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            "service status JSON is missing boolean field delayed_auto_start".to_owned()
        })?;
    Ok(ServiceBootstrapStatus {
        installed,
        state: required_string("state")?,
        start_type: required_string("start_type")?,
        delayed_auto_start,
        account: value
            .get("account")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        image: value
            .get("image")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

fn query_service_status(service_path: &Path) -> Result<ServiceBootstrapStatus, String> {
    use std::process::Command;
    let output = Command::new(service_path)
        .arg("--service-status-json")
        .output()
        .map_err(|error| format!("failed to query LocalNet SCM state: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if detail.is_empty() {
            format!(
                "LocalNet service status command exited with {}",
                output.status
            )
        } else {
            format!("LocalNet service status query failed: {detail}")
        });
    }
    parse_service_status_json(&String::from_utf8_lossy(&output.stdout))
}

fn service_image_matches(expected: &Path, configured: &str) -> bool {
    let configured = configured.trim().trim_matches('"');
    if configured.is_empty() {
        return false;
    }
    let expected = std::fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    let configured = Path::new(configured);
    let configured = std::fs::canonicalize(configured).unwrap_or_else(|_| configured.to_path_buf());
    expected
        .to_string_lossy()
        .eq_ignore_ascii_case(&configured.to_string_lossy())
}

fn service_runs_as_local_system(account: &str) -> bool {
    account.eq_ignore_ascii_case("LocalSystem")
        || account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
}

fn ensure_service_running(service_path: &Result<PathBuf, String>) -> Result<(), String> {
    let service_path = service_path.as_ref().map_err(Clone::clone)?;
    let mut status = query_service_status(service_path)?;
    if status.state == "start_pending" || status.state == "stop_pending" {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(250));
            status = query_service_status(service_path)?;
            if status.state != "start_pending" && status.state != "stop_pending" {
                break;
            }
        }
    }
    match status.state.as_str() {
        "running" => {
            if !status.installed
                || !service_runs_as_local_system(&status.account)
                || !service_image_matches(service_path, &status.image)
            {
                return Err(
                    "LocalNet service is running with an unexpected account or executable path; refusing to replace it".to_owned(),
                );
            }
            if status.start_type == "automatic" && !status.delayed_auto_start {
                return Ok(());
            }
        }
        "absent" if !status.installed => {}
        "stopped" if status.installed => {}
        "absent" | "stopped" => {
            return Err("LocalNet service status is internally inconsistent".to_owned())
        }
        "start_pending" | "stop_pending" => {
            return Err(
                "timed out waiting for LocalNet service startup/shutdown to settle".to_owned(),
            )
        }
        other => {
            return Err(format!(
                "LocalNet service is in unsupported SCM state: {other}"
            ))
        }
    }
    install_and_start_service(&Ok(service_path.to_path_buf()))?;
    let verified = query_service_status(service_path)?;
    let image_matches = service_image_matches(service_path, &verified.image);
    if verified.state != "running"
        || verified.start_type != "automatic"
        || verified.delayed_auto_start
        || !service_runs_as_local_system(&verified.account)
        || !image_matches
    {
        return Err(format!(
            "LocalNet service did not reach the required state (state={}, start_type={}, account={}, image_matches={})",
            verified.state, verified.start_type, verified.account, image_matches
        ));
    }
    Ok(())
}
fn request_user_session(
    process: &mut Option<UserSessionProcess>,
    process_error: &mut Option<String>,
    request: &ControlRequest,
) -> Result<localnet_core::ControlResponse, String> {
    let result = process.as_mut().map(|process| process.request(request));
    match result {
        Some(Ok(response)) => Ok(response),
        Some(Err(error)) => {
            let message = error.to_string();
            *process = None;
            *process_error = Some(message.clone());
            Err(message)
        }
        None => Err(process_error
            .clone()
            .unwrap_or_else(|| "пользовательский процесс LocalNet не запущен".to_owned())),
    }
}

fn service_executable_path() -> Result<PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("не удалось определить путь приложения: {error}"))?;
    service_executable_path_from(&executable)
}

fn service_executable_path_from(executable: &Path) -> Result<PathBuf, String> {
    let directory = executable
        .parent()
        .ok_or_else(|| "у приложения отсутствует родительский каталог".to_owned())?;
    let sibling = directory.join("localnet-service-next.exe");
    if sibling.is_file() {
        return Ok(sibling);
    }
    if let Some(target_directory) = directory.parent() {
        let release_candidate = target_directory
            .join("release")
            .join("localnet-service-next.exe");
        if release_candidate.is_file() {
            return Ok(release_candidate);
        }
    }
    Err(format!(
        "не найден localnet-service-next.exe рядом с приложением или в target\\release: {}",
        sibling.display()
    ))
}

fn parse_network_result(
    response: localnet_core::ControlResponse,
) -> Result<Option<NetworkView>, String> {
    match response.result {
        ControlResult::Ok {
            data:
                ControlData::Network {
                    network_id,
                    overlay_prefix,
                    local_overlay_ipv4,
                },
        } => Ok(Some(NetworkView {
            network_id,
            overlay_prefix,
            local_overlay_ipv4,
        })),
        ControlResult::Ok { .. } => Err("служба вернула неожиданный тип сети".to_owned()),
        ControlResult::Error {
            code: ControlErrorCode::NotFound,
            ..
        } => Ok(None),
        ControlResult::Error { message, .. } => Err(message),
    }
}

fn parse_peers_result(
    response: localnet_core::ControlResponse,
) -> Result<Vec<PeerSummary>, String> {
    match response.result {
        ControlResult::Ok {
            data: ControlData::Peers { peers },
        } => Ok(peers),
        ControlResult::Ok { .. } => Err("служба вернула неожиданный список устройств".to_owned()),
        ControlResult::Error { message, .. } => Err(message),
    }
}

fn parse_invitation_result(
    response: localnet_core::ControlResponse,
) -> Result<InvitationView, String> {
    match response.result {
        ControlResult::Ok {
            data:
                ControlData::PairingInvitation {
                    share_code,
                    expires_at_unix,
                }
                | ControlData::QREnrollmentOffer {
                    share_code,
                    expires_at_unix,
                },
        } => Ok(InvitationView {
            share_code,
            expires_at_unix,
        }),
        ControlResult::Ok { .. } => Err("служба вернула неожиданный формат приглашения".to_owned()),
        ControlResult::Error { message, .. } => Err(message),
    }
}

fn parse_network_diagnostics_result(
    response: localnet_core::ControlResponse,
) -> Result<NetworkDiagnosticsView, String> {
    match response.result {
        ControlResult::Ok {
            data:
                ControlData::NetworkDiagnostics {
                    captured_at_unix,
                    adapters,
                    routes,
                    recommended_overlay_prefix,
                    current_overlay_prefix,
                    current_overlay_conflicts,
                },
        } => Ok(NetworkDiagnosticsView {
            captured_at_unix,
            adapters,
            routes,
            recommended_overlay_prefix,
            current_overlay_prefix,
            current_overlay_conflicts,
        }),
        ControlResult::Ok { .. } => {
            Err("служба вернула неожиданный формат сетевой диагностики".to_owned())
        }
        ControlResult::Error { message, .. } => Err(message),
    }
}

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, detail: &str) {
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(85.0);
        ui.label(egui::RichText::new(title).weak());
        ui.add_space(6.0);
        ui.label(egui::RichText::new(value).size(20.0).strong());
        ui.add_space(4.0);
        ui.label(egui::RichText::new(detail).small().weak());
    });
}

fn info_panel(ui: &mut egui::Ui, title: &str, description: &str) {
    card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(egui::RichText::new(title).strong());
        ui.add_space(4.0);
        ui.label(description);
    });
}

fn service_state_label(state: localnet_core::ServiceState) -> &'static str {
    match state {
        localnet_core::ServiceState::Starting => "Запуск",
        localnet_core::ServiceState::Ready => "Работает",
        localnet_core::ServiceState::Stopping => "Остановка",
        localnet_core::ServiceState::Error => "Ошибка",
    }
}

fn adapter_state_label(state: localnet_core::AdapterState) -> &'static str {
    match state {
        localnet_core::AdapterState::NotCreated => "Не создан",
        localnet_core::AdapterState::Down => "Отключён",
        localnet_core::AdapterState::Up => "Активен",
        localnet_core::AdapterState::Error => "Ошибка",
    }
}

fn pending_tunnel_action_resolved(
    target_running: bool,
    adapter: localnet_core::AdapterState,
) -> bool {
    if target_running {
        matches!(
            adapter,
            localnet_core::AdapterState::Up | localnet_core::AdapterState::Error
        )
    } else {
        adapter == localnet_core::AdapterState::NotCreated
    }
}

fn peer_state_label(state: PeerSummaryState) -> &'static str {
    match state {
        PeerSummaryState::PendingApproval => "Ожидает подтверждения",
        PeerSummaryState::Offline => "Не в сети",
        PeerSummaryState::Discovering => "Поиск пути",
        PeerSummaryState::Connecting => "Подключение",
        PeerSummaryState::Connected => "Подключено",
        PeerSummaryState::Revoked => "Отозвано",
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        localnet_visuals, parse_network_diagnostics_result, parse_service_status_json,
        pending_tunnel_action_resolved, service_executable_path_from, service_image_matches,
        service_runs_as_local_system,
    };
    use localnet_core::{
        AdapterDiagnostic, ControlData, ControlResponse, ControlResult, RouteDiagnostic,
    };

    fn temporary_directory(name: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after UNIX epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("LocalNet-UI-{name}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn service_binary_is_found_beside_packaged_ui_first() {
        let root = temporary_directory("sibling");
        let app_dir = root.join("portable");
        std::fs::create_dir_all(&app_dir).unwrap();
        let executable = app_dir.join("LocalNet.exe");
        let service = app_dir.join("localnet-service-next.exe");
        std::fs::write(&executable, b"ui fixture").unwrap();
        std::fs::write(&service, b"service fixture").unwrap();

        assert_eq!(service_executable_path_from(&executable).unwrap(), service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn service_binary_falls_back_to_sibling_target_release() {
        let root = temporary_directory("release-fallback");
        let debug_dir = root.join("target").join("debug");
        let release_dir = root.join("target").join("release");
        std::fs::create_dir_all(&debug_dir).unwrap();
        std::fs::create_dir_all(&release_dir).unwrap();
        let executable = debug_dir.join("localnet.exe");
        let service = release_dir.join("localnet-service-next.exe");
        std::fs::write(&executable, b"ui fixture").unwrap();
        std::fs::write(&service, b"service fixture").unwrap();

        assert_eq!(service_executable_path_from(&executable).unwrap(), service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_service_binary_returns_a_clear_error() {
        let executable = Path::new(r"C:\LocalNet\bin\LocalNet.exe");
        let error = service_executable_path_from(executable).unwrap_err();
        assert!(error.contains("localnet-service-next.exe"));
    }

    #[test]
    fn service_status_json_is_parsed_strictly() {
        let status = parse_service_status_json(
            r#"{"installed":true,"service":"LocalNet","state":"running","state_code":4,"start_type":"automatic","start_type_code":2,"delayed_auto_start":false,"account":"LocalSystem","image":"C:\\LocalNet\\localnet-service-next.exe"}"#,
        )
        .unwrap();
        assert!(status.installed);
        assert_eq!(status.state, "running");
        assert_eq!(status.start_type, "automatic");
        assert_eq!(status.account, "LocalSystem");
        assert_eq!(status.image, r#"C:\LocalNet\localnet-service-next.exe"#);

        assert!(parse_service_status_json(r#"{"installed":true,"state":"running"}"#).is_err());
        assert!(parse_service_status_json(r#"{"installed":"yes","state":"running"}"#).is_err());
    }

    #[test]
    fn service_image_comparison_ignores_windows_case_and_outer_quotes() {
        let expected = Path::new(r"C:\LocalNet\localnet-service-next.exe");
        assert!(service_image_matches(
            expected,
            r#""c:\localnet\LOCALNET-SERVICE-NEXT.EXE""#
        ));
        assert!(!service_image_matches(
            expected,
            r#""C:\Other\service.exe""#
        ));
    }

    #[test]
    fn service_account_check_accepts_only_local_system_aliases() {
        assert!(service_runs_as_local_system("LocalSystem"));
        assert!(service_runs_as_local_system(r"NT AUTHORITY\SYSTEM"));
        assert!(!service_runs_as_local_system("LocalService"));
        assert!(!service_runs_as_local_system("NetworkService"));
    }

    #[test]
    fn dark_theme_uses_high_contrast_text_and_surface_colors() {
        let visuals = localnet_visuals();
        assert_eq!(
            visuals.override_text_color,
            Some(eframe::egui::Color32::from_rgb(232, 238, 245))
        );
        assert_eq!(
            visuals.weak_text_color,
            Some(eframe::egui::Color32::from_rgb(170, 182, 196))
        );
        assert_ne!(visuals.panel_fill, visuals.override_text_color.unwrap());
    }

    #[test]
    fn pending_stop_keeps_error_state_until_recovery_finishes() {
        assert!(!pending_tunnel_action_resolved(
            false,
            localnet_core::AdapterState::Error
        ));
        assert!(pending_tunnel_action_resolved(
            false,
            localnet_core::AdapterState::NotCreated
        ));
        assert!(!pending_tunnel_action_resolved(
            true,
            localnet_core::AdapterState::NotCreated
        ));
        assert!(pending_tunnel_action_resolved(
            true,
            localnet_core::AdapterState::Up
        ));
        assert!(pending_tunnel_action_resolved(
            true,
            localnet_core::AdapterState::Error
        ));
    }

    #[test]
    fn network_diagnostics_response_is_mapped_into_the_ui_view() {
        let response = ControlResponse::new(
            1,
            ControlResult::Ok {
                data: ControlData::NetworkDiagnostics {
                    captured_at_unix: 1_800_000_000,
                    adapters: vec![AdapterDiagnostic {
                        index: 2,
                        luid: "0000000000000002".to_owned(),
                        name: "Ethernet".to_owned(),
                        description: "Test NIC".to_owned(),
                        interface_type: "ethernet".to_owned(),
                        oper_status: "up".to_owned(),
                        mtu: 1500,
                        ipv4_addresses: vec!["192.168.1.10/24".to_owned()],
                    }],
                    routes: vec![RouteDiagnostic {
                        prefix: "192.168.1.0/24".to_owned(),
                        interface_index: 2,
                        interface_luid: "0000000000000002".to_owned(),
                        next_hop: "0.0.0.0".to_owned(),
                        metric: 256,
                    }],
                    recommended_overlay_prefix: Some("10.77.0.0/24".to_owned()),
                    current_overlay_prefix: None,
                    current_overlay_conflicts: None,
                },
            },
        );
        let view = parse_network_diagnostics_result(response).unwrap();
        assert_eq!(view.adapters.len(), 1);
        assert_eq!(view.routes.len(), 1);
        assert_eq!(
            view.recommended_overlay_prefix.as_deref(),
            Some("10.77.0.0/24")
        );
    }
}
