//! 界面层与服务层之间的桥：表单校验、显示映射、敏感文本只在页面存活期间留在内存。
//! 本模块不写日志，不持有凭据；真正的服务调用都从应用壳进入。

use std::path::PathBuf;

use ipnet::IpNet;
use std::sync::{Arc, Mutex};

use crate::app::{
    AppDeps, AppService, ExportKind, Phase, RealRuntimeDeps, RuntimeDeps, ServicePaths, SystemDeps,
};
use crate::share::config::{Config, Exit, ProxyProto, Segment, SegmentOrigin, SegmentSource};

/// 页面标签；监控和日志在 M3 前只作占位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Segments,
    Share,
    Monitor,
    Logs,
}

/// 开关显示态：由阶段映射，不另存一个「开/关」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerView {
    pub on: bool,
    pub busy: bool,
    pub text: &'static str,
}

pub fn power_view(phase: &Phase) -> PowerView {
    match phase {
        Phase::On => PowerView {
            on: true,
            busy: false,
            text: "已开启",
        },
        Phase::Starting => PowerView {
            on: true,
            busy: true,
            text: "正在开启",
        },
        Phase::Off => PowerView {
            on: false,
            busy: false,
            text: "已关闭",
        },
        Phase::Stopping => PowerView {
            on: false,
            busy: true,
            text: "正在关闭",
        },
        Phase::Error(_) => PowerView {
            on: false,
            busy: false,
            text: "出错",
        },
    }
}

/// 访问凭据文本的重置操作；确认前不调用服务，后果必须逐条显示。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveAction {
    ResetKey,
    ResetProfile,
    ResetRules,
}

impl SensitiveAction {
    pub fn title(self) -> &'static str {
        match self {
            Self::ResetKey => "重新生成接入密钥",
            Self::ResetProfile => "重新生成订阅令牌",
            Self::ResetRules => "重新生成规则令牌",
        }
    }

    pub fn consequence(self) -> &'static str {
        match self {
            Self::ResetKey => {
                "旧对端配置立即失效；用旧配置或旧接入密钥的对方都连不上，需要重新导出并重新分发配置。"
            }
            Self::ResetProfile => {
                "旧的订阅链接与一键导入链接全部失效，需要把新链接发给对方。规则令牌不受影响。"
            }
            Self::ResetRules => {
                "旧的对端规则集合地址失效，原对端需要重新导入配置。订阅令牌不受影响。"
            }
        }
    }
}

/// 默认内核位置：与程序同一目录的 core\mihomo.exe。
pub fn default_mihomo(exe_dir: &std::path::Path) -> PathBuf {
    exe_dir.join("core").join("mihomo.exe")
}

/// 打开真实服务：配置、内核工作目录和日志统一放在 SEGSHARE_HOME（或平台函数给的根目录）下。
pub fn open_service(
    home_override: Option<&std::path::Path>,
    mihomo: PathBuf,
) -> Result<Arc<AppService>, String> {
    let root = match home_override {
        Some(root) => root.to_path_buf(),
        None => crate::platform::paths::config_dir()?,
    };
    let paths = ServicePaths::under(&root, mihomo);
    let mut config = crate::share::config::load(&paths.config_file)?;
    crate::app::sync_on_start(
        &mut config,
        &paths.config_file,
        &crate::app::SystemAutostart,
    )?;
    let deps: Arc<dyn AppDeps> = Arc::new(SystemDeps);
    let runtime: Arc<dyn RuntimeDeps> = Arc::new(RealRuntimeDeps);
    AppService::new(paths, config, deps, runtime).map_err(|error| error.0)
}

pub fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// 根视口的命令发出去之后，必须请求一次重绘才会在事件循环里执行。
pub fn send_command(ctx: &eframe::egui::Context, command: eframe::egui::ViewportCommand) {
    ctx.send_viewport_cmd(command);
    wake_repaint(ctx);
}

pub fn wake_repaint(ctx: &eframe::egui::Context) {
    ctx.request_repaint();
}

/// 隐藏窗口后只需要重画一帧来落实命令；不启用定时重绘。
pub fn hide_window(ctx: &eframe::egui::Context) {
    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(false));
    wake_repaint(ctx);
}

/// 实测要求：改完可见性、最小化状态后请求重绘，命令才会在这一帧被执行。
pub fn show_window(ctx: &eframe::egui::Context) {
    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
    wake_repaint(ctx);
}

/// 只保留菜单与事件相关的信息；不依赖 eframe，可在单测中直接验证映射。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Hide,
    TogglePower,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayControl {
    LeftClickUp,
    LeftDoubleClick,
    Other,
}

pub fn tray_click_action(control: TrayControl) -> Option<TrayAction> {
    match control {
        TrayControl::LeftClickUp | TrayControl::LeftDoubleClick => Some(TrayAction::Show),
        TrayControl::Other => None,
    }
}

pub fn menu_action(
    is_show: bool,
    is_hide: bool,
    is_toggle: bool,
    is_quit: bool,
) -> Option<TrayAction> {
    if is_show {
        Some(TrayAction::Show)
    } else if is_hide {
        Some(TrayAction::Hide)
    } else if is_toggle {
        Some(TrayAction::TogglePower)
    } else if is_quit {
        Some(TrayAction::Quit)
    } else {
        None
    }
}

/// 「窗口收到关闭请求」时要不要改成收进托盘。
///
/// 只有不是正在退出时才拦：退出流程发出的关闭必须放行，否则进程退不出去。
/// 窗口可见与隐藏两种状态共用这一条规则——曾经隐藏状态漏判，托盘「退出」因此失效。
pub fn close_means_hide(close_requested: bool, exiting: bool) -> bool {
    close_requested && !exiting
}

/// 设置退出请求；忙状态仍可退出。保留首次原因，不覆盖日志。
pub fn request_quit(shared: &crate::ui::app::Shared, _ctx: &eframe::egui::Context) {
    // 所有请求共用 Shared 中的入队和唤醒，不在调用点单独重画。
    shared.request_quit();
}

/// 在后台事件分发线程中，只拿已保存的菜单项 id；菜单标题与勾选由主线程更新。
#[derive(Debug, Clone)]
pub struct TrayMenuIds {
    pub show: tray_icon::menu::MenuId,
    pub hide: tray_icon::menu::MenuId,
    pub toggle: tray_icon::menu::MenuId,
    pub quit: tray_icon::menu::MenuId,
}

impl TrayMenuIds {
    pub fn action_for(&self, id: &tray_icon::menu::MenuId) -> Option<TrayAction> {
        menu_action(
            id == &self.show,
            id == &self.hide,
            id == &self.toggle,
            id == &self.quit,
        )
    }
}

/// 退出时先 shutdown、再 wait_off，不省略任一步；界面会保留结果给后续显示与诊断。
pub fn shut_down(service: &AppService) -> Result<(), crate::app::ServiceError> {
    service.shutdown()?;
    service.wait_off(std::time::Duration::from_secs(10))
}

/// 手动添加表单；只在网段页存活。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentsForm {
    pub cidr: String,
    pub exit: ExitKind,
    pub adapter: String,
    pub proxy_proto: ProxyProto,
    pub proxy_port: String,
}

impl Default for SegmentsForm {
    fn default() -> Self {
        Self {
            cidr: String::new(),
            exit: ExitKind::System,
            adapter: String::new(),
            proxy_proto: ProxyProto::Socks5,
            proxy_port: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    System,
    Adapter,
    Proxy,
}

impl SegmentsForm {
    /// 纯校验与构造：不访问系统，不写配置。一致性由服务层的配置校验再次把关。
    pub fn build(&self) -> Result<Segment, String> {
        let cidr = self.cidr.trim();
        if cidr.is_empty() {
            return Err("请填写 IPv4 CIDR，例如 192.0.2.0/24".to_owned());
        }
        let exit = match self.exit {
            ExitKind::System => Exit::System,
            ExitKind::Adapter => {
                if self.adapter.trim().is_empty() {
                    return Err("选择「按网卡」时必须指定一张在线网卡".to_owned());
                }
                Exit::Adapter {
                    name: self.adapter.clone(),
                }
            }
            ExitKind::Proxy => {
                let port = self
                    .proxy_port
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| "代理端口必须是 1 到 65535 之间的整数".to_owned())?;
                Exit::Proxy {
                    proto: self.proxy_proto,
                    port,
                }
            }
        };
        Ok(Segment {
            cidr: cidr.to_owned(),
            origin: SegmentOrigin::Manual,
            source: SegmentSource::Manual,
            adapter_name: String::new(),
            exit,
            shared: true,
            keep_when_unreachable: false,
            probe_target: None,
        })
    }
}

/// 手动添加的完整校验：字段本身；这个网段在列表里是否**已经有了**（不管共享不共享）；
/// 再加服务层的整体校验。
///
/// 整体校验只在共享的条目之间查重（扫描出的重复网段两条都留着是正常的），
/// 所以「手动添加」的查重要在这里自己做：手填的意义就是「列表里没有，我来补」，
/// 已有的话不需要再补，哪怕那一条暂时没共享。
pub fn validate_manual(form: &SegmentsForm, draft: &Config) -> Result<Segment, String> {
    let segment = form.build()?;
    if let Ok(IpNet::V4(wanted)) = segment.cidr.parse::<IpNet>()
        && let Some(existing) = draft.segments.iter().find(|existing| {
            existing
                .cidr
                .parse::<IpNet>()
                .ok()
                .is_some_and(|net| matches!(net, IpNet::V4(v4) if v4.trunc() == wanted.trunc()))
        })
    {
        return Err(format!(
            "网段 {} 已在列表里（{}），不用重复添加；要共享它，直接勾选那一条",
            wanted,
            if existing.origin == SegmentOrigin::Manual {
                "手动添加"
            } else {
                "扫描得到"
            }
        ));
    }
    let mut trial = draft.clone();
    trial.segments.push(segment.clone());
    crate::share::config::validate(&trial).map_err(|errors| errors.join("；"))?;
    Ok(segment)
}

/// 共享页的端口和间隔编辑值；与已保存配置分开，输入过程中不丢字。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareForm {
    pub encrypted_port: String,
    pub serve_port: String,
    pub interval: String,
    pub mihomo: String,
}

impl ShareForm {
    pub fn from_config(config: &Config, mihomo: &std::path::Path) -> Self {
        Self {
            encrypted_port: config.encrypted_port.to_string(),
            serve_port: config.serve_port.to_string(),
            interval: config.rules_interval_sec.to_string(),
            mihomo: mihomo.display().to_string(),
        }
    }

    /// 阶段切换时同步服务字段；不与正在编辑的内核草稿互相覆盖。
    pub fn sync_text(&mut self, config: &Config, mihomo: &std::path::Path, draft: Option<&str>) {
        self.encrypted_port = config.encrypted_port.to_string();
        self.serve_port = config.serve_port.to_string();
        self.interval = config.rules_interval_sec.to_string();
        self.mihomo = draft.unwrap_or("").to_owned();
        if self.mihomo.is_empty() {
            self.mihomo = mihomo.display().to_string();
        }
    }
}

/// 纯解析：非法端口、同端口、零间隔给出具体提示，不修改任何配置。
pub fn parse_share_fields(
    encrypted_port: &str,
    serve_port: &str,
    interval: &str,
) -> Result<(u16, u16, u32), String> {
    let encrypted = encrypted_port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "入口端口必须是 1 到 65535 之间的整数".to_owned())?;
    let serve = serve_port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "端点端口必须是 1 到 65535 之间的整数".to_owned())?;
    if encrypted == serve {
        return Err("入口端口与端点端口不能相同".to_owned());
    }
    let interval = interval
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| "更新间隔必须是大于 0 的整数秒".to_owned())?;
    Ok((encrypted, serve, interval))
}

/// 监听候选的显示文本，只含网卡名与地址。
pub fn listen_label(name: &str, address: &str) -> String {
    if name.is_empty() {
        address.to_owned()
    } else {
        format!("{name} · {address}")
    }
}

/// 页面显示最近若干条流水；全量仍留在服务层。
pub const VISIBLE_LOGS: usize = 8;

pub fn recent_logs(logs: &[crate::log::Entry]) -> &[crate::log::Entry] {
    let skip = logs.len().saturating_sub(VISIBLE_LOGS);
    &logs[skip..]
}

/// 导出选择、可用性：动态需 On 且端点实际就绪，静态只需不在切换阶段。
pub fn export_kind(auto: bool) -> ExportKind {
    if auto {
        ExportKind::Auto
    } else {
        ExportKind::Static
    }
}

pub fn export_ready(snapshot: &crate::app::ServiceSnapshot) -> bool {
    if snapshot.config.export_auto {
        snapshot.phase == Phase::On && snapshot.serve_port.is_some()
    } else {
        !snapshot.phase.is_busy()
    }
}

/// 去掉空白；空串不做内核覆盖。
pub fn normalize_kernel_path(input: &str) -> Option<PathBuf> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// 仅隔离截图：直接打开一条确认弹窗或让共享页滚到底部，不模拟键鼠。
pub fn selftest_controls_visible() -> bool {
    std::env::var_os("SEGSHARE_UI_SELFTEST").is_some_and(|value| value == "1")
}

pub fn tray_suppressed() -> bool {
    selftest_controls_visible()
}

pub fn selftest_share_scrolled_to_reset() -> bool {
    selftest_controls_visible()
        && std::env::var("SEGSHARE_UI_SELFTEST_VIEW")
            .is_ok_and(|view| view.eq_ignore_ascii_case("reset"))
}

pub struct SelftestView {
    pub tab: Option<&'static str>,
    pub quit: bool,
    pub add_open: bool,
}

pub fn selected_view() -> SelftestView {
    let value = std::env::var("SEGSHARE_UI_SELFTEST_VIEW").unwrap_or_default();
    SelftestView {
        tab: if value.eq_ignore_ascii_case("segments") {
            Some("segments")
        } else if value.eq_ignore_ascii_case("monitor") {
            Some("monitor")
        } else if value.eq_ignore_ascii_case("logs") {
            Some("logs")
        } else if value.eq_ignore_ascii_case("reset") || value.eq_ignore_ascii_case("share") {
            Some("share")
        } else {
            None
        },
        quit: value.eq_ignore_ascii_case("quit"),
        add_open: value.eq_ignore_ascii_case("manual"),
    }
}

/// 「定位内核」之后的提示。服务在创建时定下内核路径，所以新路径**一律在下次启动程序时生效**：
/// 共享关着也一样，因为重新开启共享用的还是服务启动时的那个内核。
/// `same_as_running` 为真表示填的就是当前正在用的路径，不需要重启。
pub fn kernel_path_notice(running: bool, same_as_running: bool) -> &'static str {
    if same_as_running {
        "这就是当前正在使用的内核，不需要重启。"
    } else if running {
        "内核路径已保存；正在进行的共享不受影响，重启 SegShare 后启用新内核。"
    } else {
        "内核路径已保存；重启 SegShare 后启用新内核。"
    }
}

/// 内核路径首行文本可读，且没有内嵌 NUL；缺失文件返回 `Ok(None)`，由调用方回落到默认内核。
pub fn read_kernel_override(path: &std::path::Path) -> Result<Option<PathBuf>, String> {
    let bytes = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("无法读取内核路径：{error}")),
    };
    Ok(bytes
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(PathBuf::from))
}

pub fn copy_feedback(label: &str) -> String {
    format!("已复制{label}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{Reachability, ServiceSnapshot};

    fn base() -> Config {
        Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            segments: vec![Segment {
                cidr: "198.51.100.0/24".into(),
                origin: SegmentOrigin::Scan,
                source: SegmentSource::Other,
                adapter_name: "示例网卡".into(),
                exit: Exit::System,
                shared: false,
                keep_when_unreachable: false,
                probe_target: None,
            }],
            ..Default::default()
        }
    }

    fn snapshot(phase: Phase) -> ServiceSnapshot {
        ServiceSnapshot {
            phase,
            last_error: None,
            config: base(),
            probed_config: base(),
            draft: base(),
            addresses: vec![("示例网卡".into(), "192.0.2.10".into())],
            segments: Vec::new(),
            listen_interface: None,
            serve_port: None,
            active_count: 0,
            logs: Vec::new(),
            notice: None,
            monitor: Default::default(),
        }
    }

    #[test]
    fn phase_maps_to_power_text_and_busy_lockouts() {
        assert_eq!(
            power_view(&Phase::On),
            PowerView {
                on: true,
                busy: false,
                text: "已开启"
            }
        );
        assert_eq!(
            power_view(&Phase::Starting),
            PowerView {
                on: true,
                busy: true,
                text: "正在开启"
            }
        );
        assert_eq!(
            power_view(&Phase::Off),
            PowerView {
                on: false,
                busy: false,
                text: "已关闭"
            }
        );
        assert_eq!(
            power_view(&Phase::Stopping),
            PowerView {
                on: false,
                busy: true,
                text: "正在关闭"
            }
        );
        assert_eq!(
            power_view(&Phase::Error("x".into())),
            PowerView {
                on: false,
                busy: false,
                text: "出错"
            }
        );
        assert_eq!(Reachability::Unprobed, Reachability::Unprobed);
    }

    #[test]
    fn manual_form_builds_all_three_exits_and_rejects_bad_input() {
        let mut form = SegmentsForm::default();
        assert!(form.build().unwrap_err().contains("CIDR"));
        form.cidr = " 192.0.2.0/24 ".into();
        let segment = form.build().unwrap();
        assert_eq!(segment.cidr, "192.0.2.0/24");
        assert_eq!(segment.exit, Exit::System);
        assert_eq!(segment.source, SegmentSource::Manual);
        assert_eq!(segment.origin, SegmentOrigin::Manual);
        form.exit = ExitKind::Adapter;
        assert!(form.build().unwrap_err().contains("网卡"));
        form.adapter = "示例网卡".into();
        assert_eq!(
            form.build().unwrap().exit,
            Exit::Adapter {
                name: "示例网卡".into()
            }
        );
        form.exit = ExitKind::Proxy;
        form.proxy_port = "0".into();
        assert!(form.build().unwrap_err().contains("1 到 65535"));
        form.proxy_port = "18080".into();
        form.proxy_proto = ProxyProto::Http;
        assert_eq!(
            form.build().unwrap().exit,
            Exit::Proxy {
                proto: ProxyProto::Http,
                port: 18080
            }
        );
    }

    #[test]
    fn manual_validation_reports_normalized_duplicate() {
        let mut form = SegmentsForm {
            cidr: "198.51.100.7/24".into(),
            ..Default::default()
        };
        let message = validate_manual(&form, &base()).unwrap_err();
        // 规范化后与列表里已有的网段相同（198.51.100.7/24 就是 198.51.100.0/24）。
        assert!(message.contains("已在列表里"), "{message}");
        assert!(message.contains("直接勾选那一条"), "{message}");
        form.cidr = "203.0.113.0/24".into();
        assert_eq!(
            validate_manual(&form, &base()).unwrap().cidr,
            "203.0.113.0/24"
        );
    }

    #[test]
    fn share_fields_parse_ports_and_interval_with_specific_reasons() {
        assert_eq!(
            parse_share_fields("18001", " 18002 ", "60"),
            Ok((18001, 18002, 60))
        );
        assert!(
            parse_share_fields("0", "18002", "60")
                .unwrap_err()
                .contains("入口端口")
        );
        assert!(
            parse_share_fields("18001", "oops", "60")
                .unwrap_err()
                .contains("端点端口")
        );
        assert!(
            parse_share_fields("18001", "18001", "60")
                .unwrap_err()
                .contains("不能相同")
        );
        assert!(
            parse_share_fields("18001", "18002", "0")
                .unwrap_err()
                .contains("更新间隔")
        );
        let form = ShareForm::from_config(&base(), std::path::Path::new("core/mihomo.exe"));
        assert_eq!(form.encrypted_port, "17891");
        assert_eq!(form.interval, "60");
    }

    #[test]
    fn export_kind_and_readiness_follow_saved_mode() {
        assert_eq!(export_kind(true), ExportKind::Auto);
        assert_eq!(export_kind(false), ExportKind::Static);
        assert!(!export_ready(&snapshot(Phase::Off)));
        let mut on = snapshot(Phase::On);
        on.serve_port = Some(18093);
        assert!(export_ready(&on));
        let mut static_off = snapshot(Phase::Off);
        static_off.config.export_auto = false;
        assert!(export_ready(&static_off));
        let mut static_busy = static_off.clone();
        static_busy.phase = Phase::Stopping;
        assert!(!export_ready(&static_busy));
    }

    #[test]
    fn recent_logs_keeps_tail_only_and_order() {
        let mut logs = Vec::new();
        for i in 0..20 {
            logs.push(crate::log::Entry {
                date: "2026-01-01".into(),
                time: "00:00:00".into(),
                kind: crate::log::EventKind::Started,
                message: format!("第{i}条"),
            });
        }
        let tail = recent_logs(&logs);
        assert_eq!(tail.len(), VISIBLE_LOGS);
        assert_eq!(tail.first().unwrap().message, "第12条");
        assert_eq!(tail.last().unwrap().message, "第19条");
        assert_eq!(recent_logs(&logs[..3]).len(), 3);
    }

    #[test]
    fn reset_actions_explain_all_consequences() {
        assert!(SensitiveAction::ResetKey.consequence().contains("失效"));
        assert!(
            SensitiveAction::ResetProfile
                .consequence()
                .contains("链接全部失效")
        );
        assert!(
            SensitiveAction::ResetRules
                .consequence()
                .contains("重新导入")
        );
        assert_eq!(SensitiveAction::ResetProfile.title(), "重新生成订阅令牌");
    }

    #[test]
    fn labels_and_kernel_path_normalize() {
        assert_eq!(listen_label("以太网", "192.0.2.10"), "以太网 · 192.0.2.10");
        assert_eq!(listen_label("", "192.0.2.10"), "192.0.2.10");
        assert_eq!(normalize_kernel_path("  "), None);
        assert_eq!(
            normalize_kernel_path(" core/mihomo.exe "),
            Some(PathBuf::from("core/mihomo.exe"))
        );
        assert!(default_mihomo(std::path::Path::new("安装")).ends_with("core/mihomo.exe"));
        assert_eq!(copy_feedback("链接"), "已复制链接");
    }

    #[test]
    fn kernel_feedback_always_says_when_it_takes_effect() {
        // 换了内核：不管共享开没开，都要重启才生效，文案必须说「重启」，不能说「下次开启」。
        for running in [true, false] {
            let notice = kernel_path_notice(running, false);
            assert!(notice.contains("重启"), "{notice}");
            assert!(!notice.contains("下次开启"), "{notice}");
            assert!(notice.contains("已保存"), "{notice}");
        }
        // 正在共享时还要说明当前共享不受影响。
        assert!(
            kernel_path_notice(true, false).contains("不受影响"),
            "{}",
            kernel_path_notice(true, false)
        );
        // 填的就是当前内核：不需要重启。
        let same = kernel_path_notice(false, true);
        assert!(same.contains("不需要重启"), "{same}");
    }
}
