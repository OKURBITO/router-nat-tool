#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod firewall;
mod ssh;
mod stun;

use eframe::egui;
use firewall::FirewallState;
use serde::{Deserialize, Serialize};
use ssh::{RouterStatus, SshConfig};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use stun::{NatType, StunTestResult};

const PRESET_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.fitauto.ru:3478",
    "stun.voipbuster.com:3478",
    "stun.douyucdn.cn:18000",
    "stun.hot-chilli.net:3478",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AppConfig {
    ssh: SshConfig,
    stun_server: String,
    #[serde(default)]
    save_password: bool,
    #[serde(default)]
    firewall_prompt_dismissed: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ssh: SshConfig::default(),
            stun_server: PRESET_STUN_SERVERS[0].to_string(),
            save_password: false,
            firewall_prompt_dismissed: false,
        }
    }
}

enum FirewallEvent {
    Checked(FirewallState),
    AllowDone(Result<String, String>),
}

enum WorkerEvent {
    CheckDone {
        router: Result<RouterStatus, String>,
        stun: StunTestResult,
    },
    ToggleDone {
        action_name: String,
        action_res: Result<String, String>,
        router: Option<Result<RouterStatus, String>>,
        stun: StunTestResult,
    },
}

struct RouterNatApp {
    config: AppConfig,
    port_input: String,
    show_password: bool,
    busy: bool,
    busy_text: String,
    router_status: Option<RouterStatus>,
    router_error: Option<String>,
    stun_result: Option<StunTestResult>,
    logs: Vec<String>,
    rx: Option<Receiver<WorkerEvent>>,
    firewall_state: FirewallState,
    firewall_busy: bool,
    show_firewall_modal: bool,
    fw_rx: Option<Receiver<FirewallEvent>>,
}

impl RouterNatApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_chinese_fonts(&cc.egui_ctx);
        let config = load_config();
        let port_input = config.ssh.port.to_string();

        // Check Windows Firewall status in background on startup (no UAC prompt).
        let (fw_tx, fw_rx) = mpsc::channel();
        let ctx_clone = cc.egui_ctx.clone();
        std::thread::spawn(move || {
            let state = firewall::check_firewall_allowed();
            let _ = fw_tx.send(FirewallEvent::Checked(state));
            ctx_clone.request_repaint();
        });

        Self {
            config,
            port_input,
            show_password: false,
            busy: false,
            busy_text: String::new(),
            router_status: None,
            router_error: None,
            stun_result: None,
            logs: vec!["就绪：请填写 SSH 密码后点击「检测 NAT 类型与路由器状态」。".to_string()],
            rx: None,
            firewall_state: FirewallState::Unknown,
            firewall_busy: false,
            show_firewall_modal: false,
            fw_rx: Some(fw_rx),
        }
    }

    fn start_firewall_allow(&mut self, ctx: &egui::Context) {
        if self.firewall_busy {
            return;
        }
        self.firewall_busy = true;
        self.show_firewall_modal = false;
        self.push_log("🛡 正在请求 Windows 管理员授权以放行防火墙入站规则...");

        let (tx, rx) = mpsc::channel();
        self.fw_rx = Some(rx);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let res = firewall::request_firewall_allow();
            let _ = tx.send(FirewallEvent::AllowDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn poll_firewall(&mut self) {
        let Some(rx) = &self.fw_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(FirewallEvent::Checked(state)) => {
                self.fw_rx = None;
                self.firewall_state = state;
                match state {
                    FirewallState::Allowed => {
                        self.push_log("🛡 Windows 防火墙已放行本程序入站连接。");
                    }
                    FirewallState::NotAllowed => {
                        self.push_log("⚠ 检测到 Windows 防火墙尚未放行本程序（可能导致 NAT1 被误判为 NAT3）。");
                        if !self.config.firewall_prompt_dismissed {
                            self.show_firewall_modal = true;
                        }
                    }
                    FirewallState::Unknown => {}
                }
            }
            Ok(FirewallEvent::AllowDone(res)) => {
                self.fw_rx = None;
                self.firewall_busy = false;
                match res {
                    Ok(msg) => {
                        self.firewall_state = FirewallState::Allowed;
                        self.push_log(format!("✅ {msg}"));
                    }
                    Err(e) => {
                        self.push_log(format!("⚠ {e}"));
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.fw_rx = None;
                self.firewall_busy = false;
            }
        }
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 200 {
            let drain_count = self.logs.len() - 200;
            self.logs.drain(0..drain_count);
        }
    }

    fn sync_port(&mut self) -> Result<(), String> {
        match self.port_input.trim().parse::<u16>() {
            Ok(p) if p > 0 => {
                self.config.ssh.port = p;
                Ok(())
            }
            _ => Err("SSH 端口无效，请填写 1-65535 之间的数字".to_string()),
        }
    }

    fn start_check(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if let Err(e) = self.sync_port() {
            self.push_log(format!("⚠ {e}"));
            return;
        }
        self.busy = true;
        self.busy_text = "正在连接路由器并检测本机 NAT 类型...".to_string();
        self.push_log("▶ 开始检测路由器 FULLCONENAT 状态与本机 STUN NAT 类型...");

        let ssh_cfg = self.config.ssh.clone();
        let stun_server = self.config.stun_server.clone();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let (router, stun) = std::thread::scope(|s| {
                let r_handle = s.spawn(|| ssh::check_router_status(&ssh_cfg));
                let s_handle = s.spawn(|| stun::detect_nat_type(&stun_server));
                let router = r_handle
                    .join()
                    .unwrap_or_else(|_| Err("SSH 检测线程异常退出".to_string()));
                let stun = s_handle.join().unwrap_or_else(|_| StunTestResult {
                    nat_type: NatType::Unknown("STUN 检测线程异常退出".to_string()),
                    server: stun_server.clone(),
                    local_addr: "-".to_string(),
                    mapped_addr: None,
                    detail_logs: vec!["STUN 检测线程异常退出".to_string()],
                });
                (router, stun)
            });
            let _ = tx.send(WorkerEvent::CheckDone { router, stun });
            ctx_clone.request_repaint();
        });
    }

    fn start_toggle_fullcone(&mut self, enable: bool, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if let Err(e) = self.sync_port() {
            self.push_log(format!("⚠ {e}"));
            return;
        }
        self.busy = true;
        let action_name = if enable {
            "开启 NAT1 (FULLCONENAT)".to_string()
        } else {
            "关闭 FULLCONENAT (恢复默认)".to_string()
        };
        self.busy_text = format!("正在通过 SSH 执行: {action_name}...");
        self.push_log(format!("▶ 正在执行: {action_name}..."));

        let ssh_cfg = self.config.ssh.clone();
        let stun_server = self.config.stun_server.clone();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let action_res = if enable {
                ssh::enable_fullcone(&ssh_cfg)
            } else {
                ssh::disable_fullcone(&ssh_cfg)
            };
            let router = if action_res.is_ok() {
                Some(ssh::check_router_status(&ssh_cfg))
            } else {
                None
            };
            let stun = stun::detect_nat_type(&stun_server);
            let _ = tx.send(WorkerEvent::ToggleDone {
                action_name,
                action_res,
                router,
                stun,
            });
            ctx_clone.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        let Some(rx) = &self.rx else {
            return;
        };
        match rx.try_recv() {
            Ok(event) => {
                self.busy = false;
                self.busy_text.clear();
                self.rx = None;

                match event {
                    WorkerEvent::CheckDone { router, stun } => {
                        self.apply_results(Some(router), stun);
                    }
                    WorkerEvent::ToggleDone {
                        action_name,
                        action_res,
                        router,
                        stun,
                    } => {
                        match action_res {
                            Ok(msg) => {
                                self.push_log(format!("✅ {action_name} 成功: {}", msg.trim()))
                            }
                            Err(e) => {
                                self.push_log(format!("❌ {action_name} 失败: {e}"));
                                self.router_error = Some(e);
                            }
                        }
                        self.apply_results(router, stun);
                    }
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.busy = false;
                self.busy_text.clear();
                self.rx = None;
                self.push_log("⚠ 后台任务意外中断，请重试。");
            }
        }
    }

    fn apply_results(
        &mut self,
        router: Option<Result<RouterStatus, String>>,
        stun: StunTestResult,
    ) {
        if let Some(router) = router {
            match router {
                Ok(status) => {
                    self.push_log(format!(
                        "📡 路由器: {} | WAN={} ({}) | 内核支持={} | 规则启用={}",
                        status.model,
                        status.wan_if,
                        status.wan_ip,
                        if status.kernel_supports_fullcone {
                            "是"
                        } else {
                            "否"
                        },
                        if status.is_fullcone_active() {
                            "已开启"
                        } else {
                            "未开启"
                        }
                    ));
                    self.router_error = None;
                    self.router_status = Some(status);
                }
                Err(e) => {
                    self.push_log(format!("⚠ SSH 状态读取失败: {e}"));
                    self.router_error = Some(e);
                }
            }
        }

        for line in &stun.detail_logs {
            self.push_log(format!("  [STUN] {line}"));
        }
        self.push_log(format!("🌐 本机 NAT 检测结果: {}", stun.nat_type.display_cn()));
        self.stun_result = Some(stun);
    }
}

impl eframe::App for RouterNatApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.poll_firewall();

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("华硕路由器 NAT1 (FullCone) 助手");
            ui.add_space(6.0);

            // 1. SSH Config Group
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new("路由器 SSH 连接配置").strong());
                ui.add_space(6.0);
                egui::Grid::new("ssh_grid")
                    .num_columns(4)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("路由器 IP:");
                        ui.add_sized(
                            [180.0, 24.0],
                            egui::TextEdit::singleline(&mut self.config.ssh.host),
                        );
                        ui.label("端口:");
                        if ui
                            .add_sized(
                                [90.0, 24.0],
                                egui::TextEdit::singleline(&mut self.port_input),
                            )
                            .changed()
                        {
                            if let Ok(p) = self.port_input.trim().parse::<u16>() {
                                if p > 0 {
                                    self.config.ssh.port = p;
                                }
                            }
                        }
                        ui.end_row();

                        ui.label("SSH 账号:");
                        ui.add_sized(
                            [180.0, 24.0],
                            egui::TextEdit::singleline(&mut self.config.ssh.username),
                        );
                        ui.label("密码:");
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [160.0, 24.0],
                                egui::TextEdit::singleline(&mut self.config.ssh.password)
                                    .password(!self.show_password),
                            );
                            if ui
                                .button(if self.show_password { "隐藏" } else { "显示" })
                                .clicked()
                            {
                                self.show_password = !self.show_password;
                            }
                        });
                        ui.end_row();
                    });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("STUN 服务器:");
                    ui.add_sized(
                        [210.0, 24.0],
                        egui::TextEdit::singleline(&mut self.config.stun_server),
                    );
                    egui::ComboBox::from_id_salt("stun_presets")
                        .selected_text("常用预设")
                        .width(95.0)
                        .show_ui(ui, |ui| {
                            for &preset in PRESET_STUN_SERVERS {
                                if ui
                                    .selectable_label(self.config.stun_server == preset, preset)
                                    .clicked()
                                {
                                    self.config.stun_server = preset.to_string();
                                }
                            }
                        });
                    ui.checkbox(&mut self.config.save_password, "保存密码");
                    if ui.button("💾 保存配置").clicked() {
                        if let Err(e) = self.sync_port() {
                            self.push_log(format!("保存配置失败: {e}"));
                        } else {
                            match save_config(&self.config) {
                                Ok(path) => self.push_log(format!(
                                    "已保存配置到 {}{}",
                                    path.display(),
                                    if self.config.save_password {
                                        "（含明文密码）"
                                    } else {
                                        "（未保存密码）"
                                    }
                                )),
                                Err(e) => self.push_log(format!("保存配置失败: {e}")),
                            }
                        }
                    }
                });
            });

            ui.add_space(8.0);

            // 2. Action Buttons
            ui.horizontal(|ui| {
                let check_btn = ui.add_enabled(
                    !self.busy,
                    egui::Button::new("🔍 检测 NAT 类型与路由器状态").min_size(egui::vec2(190.0, 34.0)),
                );
                if check_btn.clicked() {
                    self.start_check(ctx);
                }

                let enable_btn = ui.add_enabled(
                    !self.busy,
                    egui::Button::new(
                        egui::RichText::new("🚀 一键开启 NAT1 (FullCone)")
                            .color(egui::Color32::WHITE),
                    )
                    .fill(egui::Color32::from_rgb(34, 139, 87))
                    .min_size(egui::vec2(180.0, 34.0)),
                );
                if enable_btn.clicked() {
                    self.start_toggle_fullcone(true, ctx);
                }

                let disable_btn = ui.add_enabled(
                    !self.busy,
                    egui::Button::new("↩ 恢复默认").min_size(egui::vec2(95.0, 34.0)),
                );
                if disable_btn.clicked() {
                    self.start_toggle_fullcone(false, ctx);
                }

                match self.firewall_state {
                    FirewallState::Allowed => {
                        ui.add_enabled(
                            false,
                            egui::Button::new(
                                egui::RichText::new("🛡 已放行")
                                    .color(egui::Color32::from_rgb(70, 200, 110)),
                            )
                            .min_size(egui::vec2(88.0, 34.0)),
                        )
                        .on_disabled_hover_text("Windows 防火墙已放行本程序入站连接");
                    }
                    FirewallState::NotAllowed | FirewallState::Unknown => {
                        let fw_btn = ui.add_enabled(
                            !self.firewall_busy,
                            egui::Button::new("🛡 放行防火墙").min_size(egui::vec2(96.0, 34.0)),
                        );
                        if fw_btn
                            .on_hover_text("通过 UAC 管理员授权向 Windows 防火墙添加本程序入站放行规则")
                            .clicked()
                        {
                            self.start_firewall_allow(ctx);
                        }
                    }
                }
            });

            if self.busy {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(&self.busy_text);
                });
            }

            ui.add_space(8.0);

            // 3. Status Cards
            ui.columns(2, |cols| {
                // Router card
                egui::Frame::group(cols[0].style()).show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new("路由器状态 (SSH)").strong());
                    ui.separator();
                    if let Some(err) = &self.router_error {
                        ui.colored_label(egui::Color32::from_rgb(220, 80, 80), err);
                    } else if let Some(st) = &self.router_status {
                        ui.label(format!("型号: {}", st.model));
                        if !st.firmware.trim_matches(['.', '_']).is_empty() {
                            ui.add(egui::Label::new(format!("固件: {}", st.firmware)).truncate())
                                .on_hover_text(&st.firmware);
                        }
                        ui.label(format!(
                            "WAN: {} ({}){}",
                            st.wan_if,
                            st.wan_ip,
                            if st.is_cgnat() { " [CGNAT]" } else { "" }
                        ));
                        ui.label(format!(
                            "内核 FULLCONENAT: {}",
                            if st.kernel_supports_fullcone {
                                "✅ 支持"
                            } else {
                                "❌ 不支持"
                            }
                        ));
                        let (txt, color) = if st.is_fullcone_active() {
                            ("规则状态: ✅ 已开启 FullCone", egui::Color32::from_rgb(60, 190, 100))
                        } else {
                            ("规则状态: ⚪ 未开启 (默认 MASQUERADE)", egui::Color32::from_rgb(230, 180, 60))
                        };
                        ui.colored_label(color, txt);
                    } else {
                        ui.label("尚未检测");
                    }
                });

                // STUN card
                egui::Frame::group(cols[1].style()).show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new("本机 NAT 类型 (RFC 3489)").strong());
                    ui.separator();
                    if let Some(res) = &self.stun_result {
                        let color = match res.nat_type {
                            NatType::FullCone | NatType::OpenInternet => {
                                egui::Color32::from_rgb(60, 200, 100)
                            }
                            NatType::RestrictedCone
                            | NatType::PortRestrictedCone
                            | NatType::SymmetricUdpFirewall => {
                                egui::Color32::from_rgb(235, 180, 50)
                            }
                            _ => egui::Color32::from_rgb(225, 85, 85),
                        };
                        ui.colored_label(
                            color,
                            egui::RichText::new(res.nat_type.display_cn())
                                .strong()
                                .size(15.0),
                        );
                        ui.label(format!(
                            "公网映射: {}",
                            res.mapped_addr.as_deref().unwrap_or("-")
                        ));
                        ui.label(format!("本地端点: {}", res.local_addr));
                        if matches!(
                            res.nat_type,
                            NatType::PortRestrictedCone
                                | NatType::RestrictedCone
                                | NatType::SymmetricUdpFirewall
                        ) {
                            ui.small("提示: 若路由器已开启 FullCone，请确认 Windows 防火墙已放行本程序且 STUN 走国内直连。");
                        }
                    } else {
                        ui.label("尚未检测");
                    }
                });
            });

            ui.add_space(8.0);

            // 4. Logs
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("运行日志").strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("清空日志").clicked() {
                            self.logs.clear();
                        }
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height(210.0)
                    .show(ui, |ui| {
                        for line in &self.logs {
                            ui.label(egui::RichText::new(line).monospace().size(12.0));
                        }
                    });
            });
        });

        // First-run Windows Firewall prompt modal
        if self.show_firewall_modal {
            egui::Window::new("🛡 Windows 防火墙放行提醒")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .fixed_size([400.0, 150.0])
                .show(ctx, |ui| {
                    ui.label("检测到本程序尚未在 Windows 防火墙中放行入站连接。");
                    ui.add_space(4.0);
                    ui.label("如果不放行，STUN 换 IP / 换端口的测试回包会被本机防火墙拦截，导致真实的 NAT1 被误判为 NAT3。");
                    ui.add_space(8.0);
                    ui.small("点击「立即申请放行」将弹出 Windows 管理员授权 (UAC) 窗口，自动添加专用与公用网络的入站放行规则。");
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("🛡 立即申请放行")
                                        .color(egui::Color32::WHITE),
                                )
                                .fill(egui::Color32::from_rgb(34, 139, 87)),
                            )
                            .clicked()
                        {
                            self.start_firewall_allow(ctx);
                        }
                        if ui.button("稍后再说").clicked() {
                            self.show_firewall_modal = false;
                        }
                        if ui.button("不再提示").clicked() {
                            self.show_firewall_modal = false;
                            self.config.firewall_prompt_dismissed = true;
                            let _ = save_config(&self.config);
                        }
                    });
                });
        }
    }
}

fn config_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("router_nat_config.json")))
        .unwrap_or_else(|| PathBuf::from("router_nat_config.json"))
}

fn load_config() -> AppConfig {
    let path = config_path();
    if let Ok(content) = fs::read_to_string(path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&content) {
            return cfg;
        }
    }
    AppConfig::default()
}

fn save_config(cfg: &AppConfig) -> Result<PathBuf, String> {
    let path = config_path();
    let mut to_save = cfg.clone();
    if !to_save.save_password {
        to_save.ssh.password.clear();
    }
    let json = serde_json::to_string_pretty(&to_save).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(path)
}

fn setup_chinese_fonts(ctx: &egui::Context) {
    let font_candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    let mut fonts = egui::FontDefinitions::default();
    let mut loaded = false;

    for path in font_candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("cn_font".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cn_font".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("cn_font".to_owned());
            loaded = true;
            break;
        }
    }

    if let Ok(emoji_bytes) = fs::read(r"C:\Windows\Fonts\seguiemj.ttf") {
        fonts.font_data.insert(
            "emoji_font".to_owned(),
            egui::FontData::from_owned(emoji_bytes),
        );
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .push("emoji_font".to_owned());
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .push("emoji_font".to_owned());
        loaded = true;
    }

    if loaded {
        ctx.set_fonts(fonts);
    }
}

fn main() -> eframe::Result<()> {
    // Self-askpass mode for OpenSSH: print password from env var and exit immediately.
    if std::env::var_os("ROUTER_NAT_ASKPASS_MODE").is_some() {
        if let Ok(pw) = std::env::var("ROUTER_NAT_SSH_PASS") {
            println!("{pw}");
        }
        std::process::exit(0);
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([640.0, 580.0])
        .with_min_inner_size([580.0, 500.0])
        .with_title("华硕路由器 NAT1 (FullCone) 助手");

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "华硕路由器 NAT1 (FullCone) 助手",
        options,
        Box::new(|cc| Ok(Box::new(RouterNatApp::new(cc)))),
    )
}
