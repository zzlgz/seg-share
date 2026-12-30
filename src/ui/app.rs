//! eframe 主事件循环与托盘协作。界面不轮询服务、不调用定时重绘。
//!
//! 托盘图标与原生菜单由主线程按 tray-icon 标准用法创建；后台线程用阻塞的 select! 消费
//! 两条事件通道并分发动作，不持有原生窗口或菜单句柄。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
#[cfg(not(test))]
use tray_icon::TrayIcon;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

use crate::app::{AppService, ExportKind, ExportedText, Phase, ServiceError, ServiceSnapshot};
use crate::share::config::{Config, SegmentOrigin};
use crate::ui::bridge::{
    Page, SensitiveAction, ShareForm, TrayAction, TrayControl, TrayMenuIds, close_means_hide,
    export_kind, hide_window, lock, normalize_kernel_path, parse_share_fields, power_view,
    request_quit, selected_view, selftest_controls_visible, show_window, tray_click_action,
    tray_suppressed, wake_repaint,
};
use crate::ui::pages::logs::LogsPage;
use crate::ui::pages::monitor::MonitorPage;
use crate::ui::pages::segments::SegmentsPage;
use crate::ui::pages::share::SharePage;

pub const WINDOW_SIZE: [f32; 2] = [920.0, 640.0];
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// 退出的最后一步。产品里先停服务、等它停稳，再 [`std::process::exit`]；
/// 测试里换成记录器，这样整条退出链（入队 → 处理 → 停服务 → 结束）可以在测试里原样跑完。
type ExitAction = Box<dyn FnOnce() + Send>;

/// 产品里的退出动作：停服务并等它停稳，然后结束进程。
///
/// 停服务超时也一样结束：内核在 Job Object 里，进程结束时它跟着结束。
/// 停服务时的异常记在共享状态里，不打断退出。
fn exit_action(service: Arc<AppService>, shared: Arc<Shared>) -> ExitAction {
    Box::new(move || {
        if let Err(error) = service.shutdown() {
            shared.remember_shutdown(format!("请求退出失败：{error}"));
        }
        if let Err(error) = service.wait_off(SHUTDOWN_TIMEOUT) {
            shared.remember_shutdown(format!("退出时等待服务关闭超时：{error}"));
        }
        std::process::exit(0)
    })
}

/// 托盘与界面各自持有的退出请求和开关命令。
pub struct Shared {
    inner: Mutex<SharedState>,
    root: Option<PathBuf>,
    /// 创建应用壳后写入。事件分发线程的每次入队统一在锁外 wake，避免丢请求与锁内重入。
    wake: std::sync::OnceLock<egui::Context>,
}

impl Shared {
    pub fn new(root: Option<PathBuf>) -> Self {
        Self {
            inner: Mutex::new(SharedState {
                quit_requested: false,
                shutdown_message: None,
                selected_root: root.clone(),
                window_visible: true,
                tray_requests: Vec::new(),
                feedback: None,
            }),
            root,
            wake: std::sync::OnceLock::new(),
        }
    }

    /// 只有根视口刚创建时调用一次；其余任何时候的请求共用这个上下文自带的唤醒方法。
    pub fn set_error_feedback(&self, message: String) {
        // 从别的线程来的一律走「入队 + 叫醒」；只写不叫醒，消息会等到下一个碰巧的事件才显示。
        self.enqueue_and_wake(|state| state.feedback = Some(message));
    }

    /// 只挂上下文本身，不预留一个假请求；新一轮唤醒由入队流程负责。
    pub fn attach_wake_context(&self, ctx: &egui::Context) {
        let _ = self.wake.set(ctx.clone());
    }
}

#[derive(Default)]
struct SharedState {
    quit_requested: bool,
    shutdown_message: Option<String>,
    selected_root: Option<PathBuf>,
    /// 逻辑可见性。隐藏时 eframe 只调用 logic，不跑完整界面帧。
    window_visible: bool,
    tray_requests: Vec<TrayAction>,
    feedback: Option<String>,
}

fn set_shutdown_message(slot: &mut Option<String>, message: String) {
    // 第一条原因保留下来：后续调用不覆盖首次超时或错误信息。
    if slot.is_none() {
        *slot = Some(message);
    }
}

pub fn describe_shutdown(result: Result<(), ServiceError>) -> Option<String> {
    match result {
        Ok(()) => None,
        Err(error) => Some(format!("关闭共享服务未确认完成：{error}")),
    }
}

/// eframe 应用。离开页面时只保留当前页；非当前页及其短命秘密一起释放。
pub struct SegShareApp {
    shared: Arc<Shared>,
    service: Arc<AppService>,
    tab: Page,
    segments: Option<SegmentsPage>,
    share: Option<SharePage>,
    /// 监控页、日志页；和其它页面一样按需构造，切走即释放。
    monitor: Option<MonitorPage>,
    logs: Option<LogsPage>,
    /// 监控页上一次请求取数的时刻；用来保证「每秒一次」而不是每帧一次。
    last_poll: Option<Instant>,
    /// 共享页的端口、内核文本框；与页面状态分开保存，避免离页时丢正在键入的内容。
    share_form: ShareForm,
    /// 服务创建时实际使用的内核；内核路径覆盖只影响下次启动。
    kernel_path: PathBuf,
    /// kernel-path.txt 记录的覆盖；与启动默认不同表示只在下次启动生效。
    kernel_override: Option<PathBuf>,
    /// 内核文本框的已提交草稿，避免与重新格式化后的已有配置互相覆盖。
    path_draft: Option<String>,
    pub feedback: Option<String>,
    pub startup_note: Option<String>,
    pub exit_visible: bool,
    sensitive_action: Option<SensitiveAction>,
    /// 成功类提示（已保存、已扫描）。带出现时刻，几秒后自动消失，不在页面上层层堆叠；
    /// 错误类走 `feedback`，一直留到用户处理。
    saved_notice: Option<(Instant, String)>,
    /// 服务层最近一条提示第一次出现的时刻。文案变了就重新计时；结果态的到点后状态条不再显示它。
    service_notice_seen: Option<(Instant, String)>,
    busy_saving: bool,
    /// 只有菜单请求或服务状态变更才会让主线程在这里醒来。
    rendered_phase: Option<Phase>,
    exiting: bool,
    /// 退出时执行：先停服务再结束进程。测试里换成记录器。
    exit_action: ExitAction,
    overlay: Overlay,
    /// 主线程拥有；停留在此作用域直到退出，不 Send，不移动。
    tray: Tray,
    tray_status: Option<String>,
    quit_open: bool,
    observing_hidden: bool,
}

#[derive(Default)]
struct Overlay {
    export: Option<ExportedText>,
    subscription: Option<String>,
    import: Option<String>,
    export_error: Option<String>,
    saved_export_path: Option<PathBuf>,
}

impl Overlay {
    fn clear(&mut self) {
        self.export = None;
        self.subscription = None;
        self.import = None;
        self.export_error = None;
        self.saved_export_path = None;
    }
}

/// `open_service` 已加载配置；这里的应用不调用 `snapshot().draft` 修改任何值。
impl SegShareApp {
    /// 保存程序服务根；导出只能写它下面的 exports。
    pub fn for_root(self, root: PathBuf) -> Self {
        lock(&self.shared.inner).selected_root = Some(root);
        self
    }

    /// 视图级自测用构造：不建主线程托盘，页内控件仍使用完整的主题与动作逻辑。
    #[cfg(test)]
    pub(crate) fn for_testing_ui(
        shared: Arc<Shared>,
        service: Arc<AppService>,
        kernel_path: PathBuf,
        ctx: &egui::Context,
    ) -> Self {
        crate::ui::style::install(ctx);
        let config = service.load_config();
        let exit_action = exit_action(Arc::clone(&service), Arc::clone(&shared));
        Self {
            shared,
            service,
            tab: Page::Share,
            segments: None,
            share: None,
            monitor: None,
            logs: None,
            last_poll: None,
            share_form: ShareForm::from_config(&config, &kernel_path),
            kernel_path: kernel_path.clone(),
            kernel_override: None,
            path_draft: None,
            feedback: None,
            startup_note: None,
            exit_visible: true,
            sensitive_action: None,
            saved_notice: None,
            service_notice_seen: None,
            busy_saving: false,
            rendered_phase: None,
            exiting: false,
            exit_action,
            overlay: Overlay::default(),
            tray: Tray::default(),
            tray_status: None,
            quit_open: false,
            observing_hidden: false,
        }
    }

    pub fn new(
        shared: Arc<Shared>,
        service: Arc<AppService>,
        kernel_path: PathBuf,
        kernel_override: Option<PathBuf>,
        ctx: &egui::Context,
        tray: Tray,
    ) -> Self {
        crate::ui::style::install(ctx);
        let config = service.load_config();
        let share_form = ShareForm::from_config(&config, &kernel_path);
        let exit_action = exit_action(Arc::clone(&service), Arc::clone(&shared));
        Self {
            shared,
            service,
            tab: Page::Segments,
            segments: None,
            share: None,
            monitor: None,
            logs: None,
            last_poll: None,
            share_form,
            kernel_path,
            kernel_override,
            path_draft: None,
            feedback: None,
            startup_note: None,
            exit_visible: !tray_suppressed(),
            sensitive_action: None,
            saved_notice: None,
            service_notice_seen: None,
            busy_saving: false,
            rendered_phase: None,
            exiting: false,
            exit_action,
            overlay: Overlay::default(),
            tray,
            tray_status: None,
            quit_open: false,
            observing_hidden: false,
        }
    }

    fn clear_page_secrets(&mut self) {
        self.overlay.clear();
        self.sensitive_action = None;
        self.quit_open = false;
    }

    /// 成功提示停留的时间。到点自动消失；期间定时请求重绘，没有输入时也能准时消失。
    const SAVED_NOTICE_LIFETIME: Duration = Duration::from_secs(4);

    /// 记一条成功提示，替换上一条——页面上同一时刻最多一条。
    fn flash_saved(&mut self, text: impl Into<String>) {
        self.saved_notice = Some((Instant::now(), text.into()));
    }

    /// 还没过期的成功提示；过期的顺手清掉。
    fn saved_notice_text(&mut self) -> Option<String> {
        if self
            .saved_notice
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() >= Self::SAVED_NOTICE_LIFETIME)
        {
            self.saved_notice = None;
        }
        self.saved_notice.as_ref().map(|(_, text)| text.clone())
    }

    /// 服务层的提示里哪些是「说一次就该消失」的结果态。过程态（正在开启/关闭/重置）要一直
    /// 显示到状态变化；错误由 `last_error` 另行处理，不在这里。
    fn service_notice_is_transient(text: &str) -> bool {
        !text.starts_with("正在") && !text.contains("发现问题") && !text.contains("已退出")
    }

    /// 服务层提示该不该显示：结果态的只显示 [`Self::SAVED_NOTICE_LIFETIME`]，过程态的一直显示。
    fn service_notice_visible(&mut self, notice: Option<&str>) -> Option<String> {
        let Some(text) = notice else {
            self.service_notice_seen = None;
            return None;
        };
        if self
            .service_notice_seen
            .as_ref()
            .is_none_or(|(_, seen)| seen != text)
        {
            self.service_notice_seen = Some((Instant::now(), text.to_owned()));
        }
        if Self::service_notice_is_transient(text)
            && self
                .service_notice_seen
                .as_ref()
                .is_some_and(|(at, _)| at.elapsed() >= Self::SAVED_NOTICE_LIFETIME)
        {
            return None;
        }
        Some(text.to_owned())
    }

    fn switch(&mut self, page: Page) {
        if self.tab != page {
            self.clear_page_secrets();
            self.segments = None;
            self.share = None;
            self.monitor = None;
            self.logs = None;
            self.share_form =
                ShareForm::from_config(&self.service.load_config(), &self.kernel_path);
            self.path_draft = None;
            self.tab = page;
        }
    }

    fn save_edit(&mut self, edit: impl FnOnce(&mut Config) + Send + 'static) {
        match self.service.save_config(edit) {
            Ok(task) => {
                self.busy_saving = true;
                let outcome = task.wait();
                self.busy_saving = false;
                match outcome {
                    Ok(()) => self.flash_saved("设置已保存并应用"),
                    Err(error) => self.feedback = Some(error.0),
                }
            }
            Err(error) => self.feedback = Some(error.0),
        }
    }

    fn toggle_autostart(&mut self, enabled: bool) {
        let mut config = self.service.snapshot().config;
        let path = match crate::platform::paths::config_file() {
            Ok(path) => path,
            Err(error) => {
                self.feedback = Some(error);
                return;
            }
        };
        match crate::app::autostart_sync::apply_toggle(
            &mut config,
            &path,
            &crate::app::SystemAutostart,
            enabled,
        ) {
            Ok(()) => {
                // 保存成功后让服务重新读配置，使快照与配置、注册表一致。
                match self.service.load_saved_config() {
                    Ok(saved) => match self.service.replace_saved_config(saved) {
                        Ok(task) => match task.wait() {
                            Ok(()) => {
                                self.feedback = None;
                                self.flash_saved("开机自启设置已保存");
                            }
                            Err(error) => self.feedback = Some(error.0),
                        },
                        Err(error) => self.feedback = Some(error.0),
                    },
                    Err(error) => self.feedback = Some(error.0),
                }
            }
            Err(error) => self.feedback = Some(error),
        }
    }

    fn scan(&mut self) {
        let task = self.service.scan();
        match task.wait() {
            Ok(()) => {
                self.feedback = None;
                self.flash_saved("扫描完成，结果在草稿中；勾选共享即可保存");
            }
            Err(error) => self.feedback = Some(error.0),
        }
    }

    fn reveal(&mut self, kind: Kind) {
        match kind {
            Kind::Subscription => match self.service.subscription_url() {
                Ok(url) => self.overlay.subscription = Some(url),
                Err(error) => self.feedback = Some(error.0),
            },
            Kind::Import => match self.service.import_url() {
                Ok(url) => self.overlay.import = Some(url),
                Err(error) => self.feedback = Some(error.0),
            },
        }
    }

    fn export(&mut self) {
        self.overlay.export_error = None;
        self.overlay.export = None;
        self.overlay.saved_export_path = None;
        let kind = export_kind(self.service.load_config().export_auto);
        let outcome = self.service.export_text(kind);
        match outcome {
            Ok(text) => {
                let load = self.shared.within_root_for_export().and_then(|root| {
                    let dir = root.join("exports");
                    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建导出目录：{e}"))?;
                    let kind_name = if kind == ExportKind::Auto {
                        "auto"
                    } else {
                        "static"
                    };
                    let path = dir.join(format!("segshare-{kind_name}-config.yaml"));
                    std::fs::write(&path, text.text.as_bytes())
                        .map_err(|e| format!("无法保存导出配置：{e}"))?;
                    Ok(path)
                });
                if let Ok(path) = load {
                    self.overlay.saved_export_path = Some(path);
                } else if let Err(error) = load {
                    self.overlay.export_error = Some(error);
                }
                self.overlay.export = Some(text);
            }
            Err(error) => self.overlay.export_error = Some(error.0),
        }
    }

    /// 监控页与日志页的绘制。页面本身不取数、不定时；取数的节奏在这里控制。
    fn show_monitor_or_logs(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &ServiceSnapshot,
        ctx: &egui::Context,
    ) {
        match self.tab {
            Page::Monitor => {
                // 共享开着才有连接可看。没开时传 None，页面显示「共享未开启」，不取数。
                if snapshot.phase == Phase::On {
                    // 每秒一次，不是每帧一次。request_repaint_after 是一次性的「到点叫我」，
                    // 不是定时器：切走或收进托盘后这里不再执行，主线程照常睡去。
                    let due = self
                        .last_poll
                        .is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
                    if due {
                        self.last_poll = Some(Instant::now());
                        self.service.poll_connections();
                    }
                    ctx.request_repaint_after(Duration::from_secs(1));
                } else {
                    self.last_poll = None;
                }
                let page = self.monitor.get_or_insert_with(MonitorPage::default);
                let view = (snapshot.phase == Phase::On).then_some(&snapshot.monitor);
                page.show(ui, view);
            }
            Page::Logs => {
                let export_dir = self
                    .shared
                    .within_root_for_export()
                    .ok()
                    .map(|root| root.join("exports"));
                // 文件名带本地时间，多次导出不会互相覆盖。时间取自日志模块现成的系统调用，不引依赖。
                let (date, clock) = crate::log::local_now();
                let export_name = format!(
                    "segshare-log-{}-{}.txt",
                    date.replace('-', ""),
                    clock.replace(':', "")
                );
                let page = self.logs.get_or_insert_with(LogsPage::default);
                if let Some(crate::ui::pages::logs::Action::ExportLogs(path)) =
                    page.show(ui, snapshot, export_dir.as_deref(), &export_name, true)
                {
                    self.export_logs_to(path);
                }
            }
            Page::Segments | Page::Share => {}
        }
    }

    /// 把流水日志导出到指定路径。成功后把路径告诉用户；失败显示原因。
    fn export_logs_to(&mut self, path: PathBuf) {
        match self.service.export_logs(path.clone()).wait() {
            Ok(()) => {
                self.feedback = Some(format!("日志已导出：{}", path.display()));
            }
            Err(error) => self.feedback = Some(error.0),
        }
    }

    fn reset(&mut self, action: SensitiveAction) {
        let result = match action {
            SensitiveAction::ResetKey => self.service.reset_key(),
            SensitiveAction::ResetProfile => self.service.reset_profile_token(),
            SensitiveAction::ResetRules => self.service.reset_rules_token(),
        };
        if let Err(error) = result {
            self.feedback = Some(error.0);
        }
        self.sensitive_action = None;
        self.clear_page_secrets();
    }

    fn locate_kernel(&mut self, path: Option<PathBuf>) {
        let Some(path) = path else {
            self.feedback = Some("请填写内核可执行文件的路径".to_owned());
            return;
        };
        if !path.is_file() {
            self.feedback = Some(format!("找不到内核文件：{}", path.display()));
            return;
        }
        if self.path_draft.as_deref() == Some(path.to_string_lossy().as_ref()) {
            return;
        }
        let idle = self.service.snapshot().phase == Phase::Off;
        // 点「定位内核」就保存，共享开着也一样——不能提示「已保存」却什么都没写。
        // 服务在创建时定下内核路径，所以新路径一律下次启动才生效，提示里如实说明。
        if let Err(error) = save_kernel_override(&path) {
            self.feedback = Some(error);
            return;
        }
        self.kernel_override = Some(path.clone());
        let note = crate::ui::bridge::kernel_path_notice(idle, path == self.kernel_path);
        self.feedback = Some(note.to_owned());
        self.path_draft = Some(path.display().to_string());
        self.share_form.mihomo = path.display().to_string();
    }

    /// `quit` 是本帧已经从队列取到的退出请求；不要在这里再取一次；
    /// 请求只能被取走一回，取第二次永远是空，退出标记就永远不会置起。
    ///
    /// 置起标记后**就在这一帧里**退出，不要「等一帧画完提示再结束」。
    ///
    /// 界面没有定时重绘：处理完这一帧主线程就睡了，没有人再叫醒它跑下一帧。
    /// 之前「先画提示、下一帧再结束」，进程会一直留到某个碰巧的事件（鼠标、托盘）
    /// 把主线程唤醒——负责人实测到的「退出要等 5 秒左右」就是这个。
    /// 直接结束进程，不能靠 `ViewportCommand::Close`：eframe 只在用户真的请求关闭窗口
    /// （标题栏关闭按钮、Alt+F4）且没有发送 `CancelClose` 时才退出事件循环。
    fn check_exit_request(&mut self, quit: bool) {
        if !quit || self.exiting {
            return;
        }
        self.exiting = true;
        self.clear_page_secrets();
        let action = std::mem::replace(&mut self.exit_action, Box::new(|| {}));
        action();
    }

    /// 断电/强杀后的正常路径：启动并从已保存配置拿到服务快照后，按总开关自行恢复。
    fn start_once_from_saved_config(&mut self) {
        if self.exiting {
            return;
        }
        let snapshot = self.service.snapshot();
        if snapshot.config.enabled && snapshot.phase == Phase::Off {
            let _ = self.service.start();
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Subscription,
    Import,
}

impl Shared {
    fn remember_shutdown(&self, message: String) {
        set_shutdown_message(&mut lock(&self.inner).shutdown_message, message);
    }

    /// 非主线程的统一入口：持锁更新，解锁之后无条件请求事件循环重绘。
    fn enqueue_and_wake(&self, enqueue: impl FnOnce(&mut SharedState)) {
        {
            let mut state = lock(&self.inner);
            enqueue(&mut state);
        }
        if let Some(ctx) = self.wake.get() {
            ctx.request_repaint();
        }
    }

    /// 事件循环被唤醒后，先取走待执行请求，再消费这一步的唤醒标记。
    fn drain_requests(&self) -> (Vec<TrayAction>, bool) {
        let mut state = lock(&self.inner);
        (
            std::mem::take(&mut state.tray_requests),
            std::mem::take(&mut state.quit_requested),
        )
    }

    pub fn request_show(&self) {
        self.enqueue_and_wake(|state| state.tray_requests.push(TrayAction::Show));
    }

    pub fn request_hide(&self) {
        self.enqueue_and_wake(|state| state.tray_requests.push(TrayAction::Hide));
    }

    pub fn request_quit(&self) {
        self.enqueue_and_wake(|state| state.quit_requested = true);
    }

    pub fn set_window_visible(&self, visible: bool) {
        lock(&self.inner).window_visible = visible;
    }

    pub fn logical_window_visible(&self) -> bool {
        lock(&self.inner).window_visible
    }

    fn is_window_visible(&self) -> bool {
        lock(&self.inner).window_visible
    }

    fn within_root_for_export(&self) -> Result<PathBuf, String> {
        self.root
            .clone()
            .or_else(|| lock(&self.inner).selected_root.clone())
            .map(Ok)
            .unwrap_or_else(crate::platform::paths::data_dir)
    }
}

impl SegShareApp {
    #[allow(dead_code, reason = "退出回调兜底；主退出前已经 shutdown 并 wait_off")]
    fn on_exit_impl(&mut self, _gl: Option<&eframe::glow::Context>) {
        // 正常退出路径应已确认 Off；兜底仍先 shutdown 再 wait_off，不直接丢弃服务让内核悬空。
        self.service.shutdown().ok();
        let result = self.service.wait_off(SHUTDOWN_TIMEOUT);
        if let Err(error) = result {
            self.shared
                .remember_shutdown(format!("退出等待关闭超时：{error}"));
        }
    }

    fn sync_tray(&mut self) {
        let snapshot = self.service.snapshot();
        // 指向当前图标结果的缓存：状态没变时不写原生菜单，更新都留在主线程。
        let Some(state) = TrayMenuState::from_snapshot(&snapshot) else {
            return;
        };
        if self.tray_status.as_deref() == Some(state.key.as_str()) {
            return;
        }
        if !tray_suppressed() {
            self.tray.toggle.set_checked(state.checked);
            self.tray.toggle.set_enabled(!state.busy);
            self.tray
                .toggle
                .set_text(toggle_label(state.busy, state.on));
            self.tray.status.set_text(state.status);
        }
        self.tray_status = Some(state.key);
    }

    pub fn show_main(&mut self, ctx: &egui::Context) {
        self.shared.set_window_visible(true);
        show_window(ctx);
    }

    pub fn hide_main(&mut self, ctx: &egui::Context) {
        self.clear_page_secrets();
        self.quit_open = false;
        self.shared.set_window_visible(false);
        hide_window(ctx);
    }

    pub fn request_quit(&mut self, ctx: &egui::Context) {
        if self.service.snapshot().phase == Phase::Off {
            request_quit(&self.shared, ctx);
        } else {
            self.shared.set_window_visible(true);
            show_window(ctx);
            self.quit_open = true;
        }
    }

    /// 隐藏和可见时都在这里处理请求。隐藏 root 的直接 `Visible(true)` 必须由 egui 当成命令
    /// 输出，而不是在 logic 中额外跑空 pass 覆盖真实窗口输入；这里只提交命令并请求下一帧。
    fn process_requests(&mut self, ctx: &egui::Context, hidden: bool) {
        self.start_once_from_saved_config();
        let (actions, quit) = self.shared.drain_requests();
        if let Some(message) = lock(&self.shared.inner).feedback.take() {
            self.feedback = Some(message);
        }
        for action in actions {
            if self.exiting {
                break;
            }
            if hidden && matches!(action, TrayAction::Show) {
                self.shared.set_window_visible(true);
                show_window(ctx);
            } else if hidden && matches!(action, TrayAction::Quit) {
                self.shared.set_window_visible(true);
                show_window(ctx);
                self.quit_open = true;
            } else {
                self.apply_tray_action(action, ctx);
            }
        }
        if quit {
            // 置起退出标记后就在这一帧里退出，不会返回。
            self.check_exit_request(quit);
        }
        self.sync_tray();
        if hidden && self.close_means_hide(ctx) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_main(ctx);
        }
    }

    fn apply_tray_action(&mut self, action: TrayAction, ctx: &egui::Context) {
        if self.exiting {
            return;
        }
        match action {
            TrayAction::Show => self.show_main(ctx),
            TrayAction::Hide => self.hide_main(ctx),
            TrayAction::TogglePower => {
                let phase = self.service.snapshot().phase;
                if !phase.is_busy() {
                    let _ = if phase == Phase::On {
                        self.service.stop()
                    } else {
                        self.service.start()
                    };
                    wake_repaint(ctx);
                }
            }
            TrayAction::Quit => {
                let phase = self.service.snapshot().phase;
                if phase == Phase::Off {
                    request_quit(&self.shared, ctx);
                } else {
                    self.quit_open = true;
                }
            }
        }
    }

    fn draw_quit_dialog(&mut self, ctx: &egui::Context) {
        if !self.quit_open {
            return;
        }
        let mut close = false;
        let dialog = egui::Modal::new(egui::Id::NULL.with("quit-confirm")) // 同一窗口里唯一一次弹窗。
            .show(ctx, |ui| {
                ui.set_width(380.0);
                crate::ui::style::banner(ui, crate::ui::style::Tone::Warn, "退出前请确认");
                ui.add_space(8.0);
                ui.label("当前正在共享。退出会先停止共享服务（停止监听并关闭内核），再结束程序。");
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("需要继续共享时请点「取消」。")
                        .color(crate::ui::style::MUTED),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if crate::ui::style::button(ui, "取消", crate::ui::style::ButtonKind::Secondary)
                        .clicked()
                    {
                        close = true;
                    }
                    if crate::ui::style::button(
                        ui,
                        "停止共享并退出",
                        crate::ui::style::ButtonKind::Danger,
                    )
                    .clicked()
                    {
                        request_quit(&self.shared, ctx);
                        close = true;
                    }
                });
            });
        if dialog.should_close() || close {
            self.quit_open = false;
        }
    }
}

impl SegShareApp {
    /// 更新仅与正常绘制有关的提示和对话框状态；隐藏时只读取事件，不执行。
    fn prepare_visible_frame(
        &mut self,
        ctx: &egui::Context,
        snapshot: &crate::app::ServiceSnapshot,
    ) {
        if selftest_controls_visible() {
            let view = selected_view();
            if let Some(tab) = view.tab {
                self.tab = if tab == "segments" {
                    Page::Segments
                } else if tab == "monitor" {
                    Page::Monitor
                } else if tab == "logs" {
                    Page::Logs
                } else {
                    Page::Share
                };
            }
            if view.quit {
                self.quit_open = true;
            }
            if view.add_open {
                self.tab = Page::Segments;
                self.segments
                    .get_or_insert_with(SegmentsPage::default)
                    .add_open = true;
            }
        }
        if ctx.input(|i| i.viewport().minimized == Some(true)) && self.shared.is_window_visible() {
            self.shared.set_window_visible(false);
        } else if ctx.input(|i| i.viewport().focused == Some(true)) && !self.exiting {
            self.shared.set_window_visible(true);
        }
        if self.rendered_phase.as_ref() != Some(&snapshot.phase) {
            if snapshot.phase != Phase::Starting {
                self.share_form.sync_text(
                    &snapshot.config,
                    &self.kernel_path,
                    self.path_draft.as_deref(),
                );
            }
            self.rendered_phase = Some(snapshot.phase.clone());
            if matches!(snapshot.phase, Phase::Off | Phase::Stopping) {
                self.clear_page_secrets();
                self.path_draft = None;
            }
        }
        if self.close_means_hide(ctx) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_main(ctx);
        }
    }

    /// 用户点「关闭」只收进托盘；退出流程自己发出的「关闭」必须放行。
    /// 可见与隐藏两种状态共用这一条规则，见 [`close_means_hide`]。
    fn close_means_hide(&self, ctx: &egui::Context) -> bool {
        let requested = ctx.input(|input| input.viewport().close_requested());
        close_means_hide(requested, self.exiting)
    }
}

/// 隐藏时只跑 `logic` 且不跑绘制；这里仍处理服务状态回调、退出请求与窗口关闭。
impl eframe::App for SegShareApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 隐藏的根视口由 eframe 调 logic；与正常可见时共用同一个消费队列入口。
        // 不在这里调用额外 egui pass 或直接修改窗口状态，显示只下发根窗口原生命令。
        let hidden = ctx.input(|input| input.viewport().visible() == Some(false));
        self.process_requests(ctx, hidden);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.observing_hidden {
            return;
        }
        self.process_requests(&ctx, false);
        if self.exiting {
            // 正常情况下走不到这里：退出标记一置起，同一帧里进程就结束了。
            // 留作防御——退出动作没有结束进程时（例如测试里换成记录器），界面不再响应操作。
            ui.centered_and_justified(|ui| ui.label("SegShare 正在退出"));
            return;
        }
        let snapshot = self.service.snapshot();
        self.prepare_visible_frame(&ctx, &snapshot);
        egui::Panel::top("top-tabs")
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(255, 255, 255))
                    .inner_margin(egui::Margin::symmetric(22, 11)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    crate::ui::style::brand(ui);
                    ui.add_space(14.0);
                    for (tab, label) in [
                        (Page::Segments, "网段"),
                        (Page::Share, "共享"),
                        (Page::Monitor, "监控"),
                        (Page::Logs, "日志"),
                    ] {
                        if crate::ui::style::tab(ui, label, self.tab == tab).clicked() {
                            self.switch(tab);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.exit_visible
                            && crate::ui::style::button(
                                ui,
                                "退出",
                                crate::ui::style::ButtonKind::Danger,
                            )
                            .clicked()
                        {
                            self.request_quit(&ctx);
                        }
                        if !tray_suppressed()
                            && crate::ui::style::button(
                                ui,
                                "隐藏到托盘",
                                crate::ui::style::ButtonKind::Secondary,
                            )
                            .clicked()
                            && !self.exiting
                        {
                            self.hide_main(&ctx);
                        }
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(crate::ui::style::PAGE)
                    .inner_margin(egui::Margin::symmetric(22, 15)),
            )
            .show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                let column = ui.available_width().min(860.0);
                ui.vertical_centered(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(column, ui.available_height()),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(column);
                            let saved = self.saved_notice_text();
                            // 成功提示只画一条：界面的这条更具体（「设置已保存并应用」），
                            // 它在的时候状态条就不再重复服务层的「配置已保存」。
                            let mut strip = snapshot.clone();
                            // 服务层的结果态提示（扫描完成、共享已开启、配置已保存）到点自动消失；
                            // 过程态的（正在开启）留着。
                            strip.notice = self.service_notice_visible(strip.notice.as_deref());
                            if saved.is_some() && strip.notice.as_deref().is_some_and(|s| s.contains("已保存")) {
                                strip.notice = None;
                            }
                            crate::ui::pages::share::status_strip(ui, &strip);
                            ui.add_space(8.0);
                            if let Some(feedback) = self.feedback.as_deref() {
                                crate::ui::style::banner(
                                    ui,
                                    crate::ui::style::Tone::Error,
                                    feedback,
                                );
                                ui.add_space(5.0);
                            }
                            if let Some(note) = self.startup_note.as_deref() {
                                crate::ui::style::banner(ui, crate::ui::style::Tone::Warn, note);
                                ui.add_space(5.0);
                            }
                            if let Some(note) = saved.as_deref() {
                                crate::ui::style::banner(ui, crate::ui::style::Tone::On, note);
                                ui.add_space(5.0);
                            }
                            // 提示到点自动消失：没有别的输入时也要在那一刻重绘一次。
                            if saved.is_some() || strip.notice.is_some() {
                                ctx.request_repaint_after(Self::SAVED_NOTICE_LIFETIME);
                            }
                            match self.tab {
                                Page::Segments => {
                                    let page =
                                        self.segments.get_or_insert_with(SegmentsPage::default);
                                    let action =
                                        page.show(ui, &snapshot, column, &mut self.feedback);
                                    match action {
                                        Some(crate::ui::pages::segments::Action::Rescan) => {
                                            self.scan()
                                        }
                                        Some(crate::ui::pages::segments::Action::ToggleShared(
                                            index,
                                            shared,
                                        )) => {
                                            // 同一网段有多条路时，勾一条会自动取消同网段的其它条目；
                                            // 把被取消的条数带出来，保存后提示用户。
                                            let cleared = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                                            let counter = Arc::clone(&cleared);
                                            self.save_edit(move |config| {
                                                let n = crate::app::set_shared(config, index, shared);
                                                counter.store(n, std::sync::atomic::Ordering::SeqCst);
                                            });
                                            let n = cleared.load(std::sync::atomic::Ordering::SeqCst);
                                            if n > 0 && self.feedback.is_none() {
                                                self.feedback = Some(format!(
                                                    "同一个网段只能有一个出口：已取消另外 {n} 条走别的网卡的相同网段"
                                                ));
                                            }
                                        }
                                        Some(crate::ui::pages::segments::Action::SetSharedMany {
                                            indexes,
                                            shared,
                                        }) => {
                                            // 批量返回被自动取消的条数交给页面提示；保存失败仍走 feedback，
                                            // 所以不把它塞进 feedback，免得盖住真实的保存错误。
                                            let cleared = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                                            let counter = Arc::clone(&cleared);
                                            self.save_edit(move |config| {
                                                let n = crate::app::set_shared_many(
                                                    config,
                                                    &indexes,
                                                    shared,
                                                );
                                                counter.store(n, std::sync::atomic::Ordering::SeqCst);
                                            });
                                            let n = cleared.load(std::sync::atomic::Ordering::SeqCst);
                                            if let Some(page) = &mut self.segments {
                                                page.notice =
                                                    (n > 0).then(|| format!(
                                                        "同一个网段只能有一个出口：已取消另外 {n} 条走别的网卡的相同网段"
                                                    ));
                                            }
                                        }
                                        Some(
                                            crate::ui::pages::segments::Action::KeepUnreachable(
                                                index,
                                                keep,
                                            ),
                                        ) => self.save_edit(move |config| {
                                            if let Some(segment) = config.segments.get_mut(index)
                                                && segment.origin == SegmentOrigin::Scan
                                            {
                                                segment.keep_when_unreachable = keep;
                                            }
                                        }),
                                        Some(crate::ui::pages::segments::Action::RemoveManual(
                                            index,
                                        )) => {
                                            self.save_edit(move |config| {
                                                if config.segments.get(index).is_some_and(|s| {
                                                    s.origin == SegmentOrigin::Manual
                                                }) {
                                                    config.segments.remove(index);
                                                }
                                            })
                                        }
                                        Some(crate::ui::pages::segments::Action::AddManual(
                                            segment,
                                        )) => {
                                            self.save_edit(move |config| {
                                                config.segments.push(segment)
                                            });
                                            if self.feedback.is_none()
                                                && let Some(page) = &mut self.segments
                                            {
                                                page.form =
                                                    crate::ui::bridge::SegmentsForm::default();
                                                page.add_open = false;
                                            }
                                        }
                                        Some(crate::ui::pages::segments::Action::SetProbeTarget(
                                            index,
                                            target,
                                        )) => {
                                            // 留空表示清除目标；非空则先按解析规则校验，不合法的
                                            // 目标不发包、不写盘，就地提示原因。
                                            let accepted = target
                                                .as_deref()
                                                .map(|text| crate::app::parse_target(text).map(|_| text.trim().to_owned()))
                                                .transpose();
                                            match accepted {
                                                Ok(value) => {
                                                    self.save_edit(move |config| {
                                                        if let Some(segment) =
                                                            config.segments.get_mut(index)
                                                        {
                                                            segment.probe_target = value;
                                                        }
                                                    });
                                                    if self.feedback.is_none()
                                                        && let Some(page) = &mut self.segments
                                                    {
                                                        page.probe_inputs.reset(index);
                                                    }
                                                }
                                                Err(reason) => self.feedback = Some(reason),
                                            }
                                        }
                                        None => {}
                                    }
                                }
                                Page::Share => {
                                    let overlay = crate::ui::page_render::OverlayView {
                                        export: self.overlay.export.as_ref(),
                                        subscription: self.overlay.subscription.as_deref(),
                                        import: self.overlay.import.as_deref(),
                                        export_error: self.overlay.export_error.as_deref(),
                                        export_path: self.overlay.saved_export_path.as_deref(),
                                    };
                                    let action = crate::ui::page_render::render_share(
                                        ui,
                                        &snapshot,
                                        &mut self.share,
                                        &mut self.share_form,
                                        &mut self.sensitive_action,
                                        &overlay,
                                        column,
                                    );
                                    if let Some(action) = action {
                                        self.apply_share_action(action);
                                    }
                                }
                                Page::Monitor | Page::Logs => {
                                    self.show_monitor_or_logs(ui, &snapshot, &ctx);
                                }
                            }
                        },
                    );
                });
            });
        self.draw_quit_dialog(&ctx);
    }
}

pub enum ShareAction {
    Start,
    Stop,
    SaveSettings,
    ChooseListen(String),
    ChooseExport(bool),
    Locate(String),
    Export,
    ShowSubscription,
    ShowImport,
    AskReset(SensitiveAction),
    ConfirmReset(SensitiveAction),
    CancelReset,
    ToggleProbe(bool),
    ToggleAutostart(bool),
}

impl SegShareApp {
    fn apply_share_action(&mut self, action: ShareAction) {
        match action {
            ShareAction::Start => {
                if let Err(e) = self.service.start() {
                    self.feedback = Some(e.0);
                }
            }
            ShareAction::Stop => {
                if let Err(e) = self.service.stop() {
                    self.feedback = Some(e.0);
                }
            }
            ShareAction::SaveSettings => {
                let result = parse_share_fields(
                    &self.share_form.encrypted_port,
                    &self.share_form.serve_port,
                    &self.share_form.interval,
                );
                match result {
                    Ok((encrypted, serve, interval)) => self.save_edit(move |c| {
                        c.encrypted_port = encrypted;
                        c.serve_port = serve;
                        c.rules_interval_sec = interval;
                    }),
                    Err(text) => self.feedback = Some(text),
                }
            }
            ShareAction::ChooseListen(address) => {
                self.save_edit(move |c| c.listen_address = address)
            }
            ShareAction::ChooseExport(auto) => self.save_edit(move |c| c.export_auto = auto),
            ShareAction::Locate(text) => self.locate_kernel(normalize_kernel_path(&text)),
            ShareAction::Export => self.export(),
            ShareAction::ShowSubscription => self.reveal(Kind::Subscription),
            ShareAction::ShowImport => self.reveal(Kind::Import),
            ShareAction::AskReset(action) => self.sensitive_action = Some(action),
            ShareAction::ConfirmReset(action) => self.reset(action),
            ShareAction::CancelReset => self.sensitive_action = None,
            ShareAction::ToggleProbe(enabled) => {
                self.save_edit(move |config| config.probe_enabled = enabled)
            }
            ShareAction::ToggleAutostart(enabled) => self.toggle_autostart(enabled),
        }
    }
}

/// 托盘控件只保存可用于渲染的记忆值；不持有原生句柄。
pub struct Tray {
    #[cfg(not(test))]
    _icon: TrayIcon,
    pub show: MenuItem,
    pub hide: MenuItem,
    pub toggle: CheckMenuItem,
    pub status: MenuItem,
    pub quit: MenuItem,
}

impl Tray {
    #[cfg(test)]
    fn default() -> Self {
        Self {
            show: MenuItem::new("打开主窗口", true, None),
            hide: MenuItem::new("隐藏到托盘", true, None),
            toggle: CheckMenuItem::new("开启共享", true, false, None),
            status: MenuItem::new("状态：已关闭", false, None),
            quit: MenuItem::new("退出", true, None),
        }
    }

    pub fn new() -> Result<Self, String> {
        let show = MenuItem::new("打开主窗口", true, None);
        let hide = MenuItem::new("隐藏到托盘", true, None);
        let toggle = CheckMenuItem::new("开启共享", true, false, None);
        let status = MenuItem::new("状态：已关闭", false, None);
        let quit = MenuItem::new("退出", true, None);
        let menu = Menu::with_items(&[
            &show as &dyn tray_icon::menu::IsMenuItem,
            &hide,
            &status,
            &PredefinedMenuItem::separator(),
            &toggle,
            &PredefinedMenuItem::separator(),
            &quit,
        ])
        .map_err(|e| format!("无法创建托盘菜单：{e}"))?;
        // 按库的标准用法：右键由库在创建它的主线程的消息处理中同步弹出；左键只交给事件通道。
        let icon = TrayIconBuilder::new()
            .with_tooltip("SegShare")
            .with_icon(
                Icon::from_rgba(tray_glyph(false), 16, 16)
                    .map_err(|e| format!("无法生成托盘图标：{e}"))?,
            )
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()
            .map_err(|e| format!("无法创建系统托盘图标：{e}"))?;
        let _icon = icon;
        Ok(Self {
            #[cfg(not(test))]
            _icon,
            show,
            hide,
            toggle,
            status,
            quit,
        })
    }

    pub fn menu_ids(&self) -> TrayMenuIds {
        TrayMenuIds {
            show: self.show.id().clone(),
            hide: self.hide.id().clone(),
            toggle: self.toggle.id().clone(),
            quit: self.quit.id().clone(),
        }
    }
}

/// 将内核覆盖路径原子写到配置目录；单行、不留临时文件。空串删除覆盖，下次使用默认内核。
pub fn save_kernel_override(path: &std::path::Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return remove_kernel_override();
    }
    let line = path.to_string_lossy().replace(['\r', '\n'], "");
    let file = crate::platform::paths::kernel_path_file()?;
    let tmp = file.with_extension("txt.tmp");
    std::fs::write(&tmp, format!("{line}\n"))
        .and_then(|()| std::fs::rename(&tmp, &file))
        .map_err(|error| {
            let _ = std::fs::remove_file(&tmp);
            format!("无法保存内核路径：{error}")
        })
}

pub fn remove_kernel_override() -> Result<(), String> {
    let file = crate::platform::paths::kernel_path_file()?;
    match std::fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("无法清除内核路径：{error}")),
    }
}

pub fn toggle_label(busy: bool, on: bool) -> &'static str {
    if busy {
        "共享状态切换中…"
    } else if on {
        "关闭共享"
    } else {
        "开启共享"
    }
}

/// 托盘状态只按阶段映射，不以原生菜单的自动勾选当作真实状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuState {
    key: String,
    pub checked: bool,
    pub busy: bool,
    pub on: bool,
    pub status: String,
}

impl TrayMenuState {
    pub fn from_snapshot(snapshot: &crate::app::ServiceSnapshot) -> Option<Self> {
        let power = power_view(&snapshot.phase);
        let error = snapshot.phase.label();
        Some(Self {
            key: format!("{}|{power:?}|{error}", snapshot.phase.label()),
            checked: power.on,
            busy: power.busy,
            on: power.on,
            status: format!("状态：{}", power.text),
        })
    }
}

pub fn create_tray() -> Result<Tray, String> {
    Tray::new()
}

/// 16×16 RGBA：开为绿色，关为灰色，外圈透明。
fn tray_glyph(on: bool) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    let color = if on {
        [0x2e, 0x7d, 0x32, 0xff]
    } else {
        [0x67, 0x76, 0x7a, 0xff]
    };
    for y in 0..16u32 {
        for x in 0..16u32 {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            if dx * dx + dy * dy <= 49.0 {
                rgba.extend_from_slice(&color);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    rgba
}

/// 后台分发线程只持有通道入口、上下文、服务、共享邮箱和菜单 id，不创建/修改原生菜单或窗口。
/// 两条通道按 tray-icon 的使用约定只由一个接收者阻塞等待，没有轮询或定时重绘。
pub fn spawn_tray_worker(
    ctx: egui::Context,
    service: Arc<AppService>,
    shared: Arc<Shared>,
    ids: TrayMenuIds,
) {
    let _ = std::thread::Builder::new()
        .name("SegShare-tray".into())
        .spawn(move || {
            let tray_rx = TrayIconEvent::receiver();
            let menu_rx = MenuEvent::receiver();
            loop {
                crossbeam_channel::select! {
                    recv(tray_rx) -> event => match event {
                        Ok(event) => {
                            if let Some(action) = tray_event_action(&event) {
                                dispatch_tray_action(action, &ctx, &service, &shared);
                            }
                        }
                        Err(_) => break,
                    },
                    recv(menu_rx) -> event => match event {
                        Ok(event) => {
                            if let Some(action) = ids.action_for(&event.id) {
                                dispatch_tray_action(action, &ctx, &service, &shared);
                            }
                        }
                        Err(_) => break,
                    },
                }
            }
        });
}

/// 托盘事件映射为抽象动作，不依赖界面或任何原生窗口。
pub fn tray_event_action(event: &TrayIconEvent) -> Option<TrayAction> {
    let control = match event {
        TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } => TrayControl::LeftClickUp,
        TrayIconEvent::DoubleClick {
            button: tray_icon::MouseButton::Left,
            ..
        } => TrayControl::LeftDoubleClick,
        _ => TrayControl::Other,
    };
    tray_click_action(control)
}

fn dispatch_tray_action(
    action: TrayAction,
    ctx: &egui::Context,
    service: &AppService,
    shared: &Shared,
) {
    match action {
        TrayAction::Show => shared.request_show(),
        TrayAction::Hide => shared.request_hide(),
        TrayAction::TogglePower => {
            let phase = service.snapshot().phase;
            if !phase.is_busy() {
                if let Err(error) = if phase == Phase::On {
                    service.stop()
                } else {
                    service.start()
                } {
                    shared.set_error_feedback(error.0);
                }
                wake_repaint(ctx);
            }
        }
        TrayAction::Quit => shared.request_quit(),
    }
}

/// 等服务的 `Off` 已确认后再解锁辅助屏、退出进程。
pub fn terminate_after_shutdown(service: &AppService) -> ! {
    let _ = service.shutdown();
    let _ = service.wait_off(SHUTDOWN_TIMEOUT);
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的临时目录：无论断言成功还是失败，离开作用域都会删除。
    struct Stage(std::path::PathBuf);

    impl Stage {
        fn new(label: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "segshare-ui-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            // 服务线程退出、释放日志文件需要一点时间；只试一次多半还在被占用。带超时重试。
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while self.0.exists() {
                let _ = std::fs::remove_dir_all(&self.0);
                if !self.0.exists() || std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }

    /// 测试里的退出动作：和产品一样先停服务、等它停稳，然后才记录「已结束进程」。
    ///
    /// 只记录、不停服务的替身是不忠实的——真实动作会阻塞到服务停稳为止；
    /// 跳过这段等待，测试会在服务还没停完时就去读状态。
    fn recording_exit(
        service: &Arc<AppService>,
        shared: &Arc<Shared>,
    ) -> (ExitAction, Arc<std::sync::atomic::AtomicBool>) {
        let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&exited);
        let service = Arc::clone(service);
        let shared = Arc::clone(shared);
        (
            Box::new(move || {
                if let Err(error) = service.shutdown() {
                    shared.remember_shutdown(format!("请求退出失败：{error}"));
                }
                if let Err(error) = service.wait_off(SHUTDOWN_TIMEOUT) {
                    shared.remember_shutdown(format!("退出时等待服务关闭超时：{error}"));
                }
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
            exited,
        )
    }

    /// 测试用的配置：监听回环地址，端口向系统要空闲的。
    ///
    /// 不能用 `Config::default()`：它的默认端口 17891 和 17893 可能正被别的程序占着
    /// （开发机上就有），退出的收尾检查会发现端口绑不上，状态停在 `Error` 而不是 `Off`。
    /// 并行跑的测试之间也会互相抢这两个端口。
    fn test_config() -> Config {
        fn free_port() -> u16 {
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }
        Config {
            listen_address: std::net::Ipv4Addr::LOCALHOST.to_string(),
            encrypted_port: free_port(),
            serve_port: free_port(),
            ..Config::default()
        }
    }

    /// 整条退出链按真实顺序跑一遍：请求入队（与按钮、托盘菜单走同一个入口）→
    /// 下一帧处理请求、置退出标记，**并在同一帧里**停服务、结束进程。
    ///
    /// 「结束进程」换成记录器，否则测试进程会被一起结束。
    /// 这条测试钉住两个曾经的真实缺陷：
    /// - 靠发 `ViewportCommand::Close` 不会让 eframe 退出；
    /// - 「置标记后等一帧再结束」等不到那一帧——界面没有定时重绘，主线程处理完就睡了，
    ///   进程会留到碰巧的事件把它唤醒（负责人实测到退出要等 5 秒左右）。
    #[test]
    fn exit_request_stops_service_and_exits_in_the_same_frame() {
        let guard = Stage::new("exit-chain");
        let stage = guard.path();
        let paths = crate::app::ServicePaths::under(stage, stage.join("missing-fixture.exe"));
        let service = AppService::new(
            paths,
            test_config(),
            Arc::new(crate::app::SystemDeps),
            Arc::new(crate::app::RealRuntimeDeps),
        )
        .unwrap();
        let shared = Arc::new(Shared::new(Some(stage.to_path_buf())));
        let mut app = SegShareApp::for_testing_ui(
            Arc::clone(&shared),
            Arc::clone(&service),
            stage.to_path_buf().join("fixture.exe"),
            &egui::Context::default(),
        );
        let (action, exited) = recording_exit(&service, &shared);
        app.exit_action = action;
        let ctx = egui::Context::default();
        let finished = || exited.load(std::sync::atomic::Ordering::SeqCst);

        // 还没有人点退出：什么也不该发生。
        app.process_requests(&ctx, false);
        assert!(!app.exiting && !finished());

        // 用户点「退出」：走按钮用的同一个入口，只是入队。
        shared.request_quit();
        assert!(!app.exiting && !finished());

        // 下一帧开头：取出请求、置退出标记，并且就在这一帧里结束进程——不能等下一帧。
        app.process_requests(&ctx, false);
        assert!(app.exiting, "应当已经置起退出标记");
        assert!(
            finished(),
            "处理退出请求的这一帧就必须结束进程：没有人会再叫醒主线程跑下一帧"
        );
        assert_eq!(
            service.snapshot().phase,
            Phase::Off,
            "结束之前服务必须已停稳"
        );
    }

    /// 回归：从托盘点「退出」时窗口是隐藏的，退出流程发出的关闭曾被隐藏态的判断取消，
    /// 进程退不出去。四种组合逐一钉住。
    #[test]
    fn close_is_turned_into_hide_unless_exiting() {
        // 用户点关闭、没在退出：收进托盘。
        assert!(close_means_hide(true, false));
        // 正在退出时退出流程发出的关闭：必须放行，这就是曾经失效的那条。
        assert!(!close_means_hide(true, true));
        // 没有关闭请求：什么都不做。
        assert!(!close_means_hide(false, false));
        assert!(!close_means_hide(false, true));
    }

    #[test]
    fn quit_while_on_requires_confirmation_and_off_quits_directly() {
        let guard = Stage::new("quit-test");
        let stage = guard.path();
        let paths = crate::app::ServicePaths::under(stage, stage.join("missing-fixture.exe"));
        let service = AppService::new(
            paths,
            test_config(),
            Arc::new(crate::app::SystemDeps),
            Arc::new(crate::app::RealRuntimeDeps),
        )
        .unwrap();
        let shared = Arc::new(Shared::new(Some(stage.to_path_buf())));
        let mut app = SegShareApp::for_testing_ui(
            Arc::clone(&shared),
            Arc::clone(&service),
            stage.to_path_buf().join("fixture.exe"),
            &egui::Context::default(),
        );
        let (action, exited) = recording_exit(&service, &shared);
        app.exit_action = action;
        let ctx = egui::Context::default();
        // 没有退出请求：什么也不发生。
        app.process_requests(&ctx, false);
        assert!(!app.exiting);
        let _ = service.start();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while service.snapshot().phase == Phase::Starting && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(service.snapshot().phase, Phase::Off);
        // 共享开着时点「退出」：先弹确认，不直接退出。
        app.request_quit(&egui::Context::default());
        assert!(app.quit_open);
        assert!(!app.exiting);
        assert!(
            !exited.load(std::sync::atomic::Ordering::SeqCst),
            "确认框弹出时不能结束进程"
        );
        // 确认之后走真实路径：入队，下一帧置标记并在同一帧里停服务、结束进程。
        shared.request_quit();
        // 共享开着时退出，用户等待的就是这一步：停服务并等它停稳。记下耗时，
        // 它必须远小于负责人实测到的「大概 5 秒」——那 5 秒不是停服务，是界面在等一帧。
        let started = std::time::Instant::now();
        app.process_requests(&ctx, false);
        let exit_took = started.elapsed();
        assert!(app.exiting);
        assert!(
            exited.load(std::sync::atomic::Ordering::SeqCst),
            "处理退出请求的这一帧就必须结束进程"
        );
        assert!(
            exit_took < Duration::from_secs(2),
            "共享开着时退出应当在两秒内完成，实际 {exit_took:?}"
        );
        eprintln!("共享开着时退出耗时：{exit_took:?}");
        assert_eq!(
            service.snapshot().phase,
            Phase::Off,
            "结束之前服务必须已停稳"
        );
    }
}
