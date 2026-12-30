//! 无界面应用服务门面：公开操作、状态机入口、任务队列、配置读写与关闭语义。
//!
//! 操作顺序和事件意图参考上游项目的 `lan_share/mod.rs`（GPL-3.0）：扫描、
//! 启停、热加载、令牌重置、导出和实时端点。本层重写，不搬 Tauri 命令层。
//!
//! # 线程与退出语义
//!
//! 服务对象持有一个专用服务线程（`SegShare-service`），所有内核、端点、扫描、写盘动作
//! 都在该线程串行执行。界面线程只调用本文件的轻量入口（投递动作或读取快照），不阻塞等
//! 待内核或网络。
//!
//! `Drop` **不会**完成异步关闭：丢弃最后一个 `Arc<AppService>` 只会释放通道，服务线程
//! 要等到通道自然关闭后才在末尾停止自己拥有的内核与端点，这发生在 `drop` 返回之后，且
//! 不等待确认。宿主退出或卸载界面之前必须先调用 [`AppService::shutdown`]，并等待快照
//! 阶段变为 `Phase::Off`（或调用 [`AppService::wait_off`]）。进程直接退出时：内核由
//! Job Object 随父进程结束，端点线程随进程结束；但为了让端口先释放、日志先写完，仍应走
//! `shutdown()` 并等 `Off`。

use std::collections::VecDeque;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::log::Sink;
use crate::share::config::{self, Config};

use super::runtime::{Control, lock, render_stamp};
use super::segments;
use super::state::{
    AppDeps, ExportKind, ExportedText, KernelHandle, Phase, RuntimeDeps, ServiceError,
    ServicePaths, ServiceSnapshot,
};
use super::task::{Task, TaskWriter};

/// 服务线程收到的动作。Start/Stop 只是触发，真正的启停由服务线程串行执行。
pub(super) enum WorkerSignal {
    Start,
    Stop,
    Job,
    /// 主动探测：只读已保存配置与最近网卡快照，不读凭据、不写盘、不触发扫描。
    ///
    /// 只在三个时机发出：扫描完成、开启共享前、保存配置之后。不轮询、不定时重发。
    Probe,
    /// 监控页可见时每秒一次：取内核连接快照并更新 `State.monitor`。由界面线程发出。
    Poll,
    /// 网卡、地址或路由变了：重新扫描一遍草稿。由网卡变化通知的监听线程发出。
    ///
    /// 没有人在等结果，所以不走带 `Task` 的 `Job::Scan`，服务线程直接调 `scan_inner`。
    /// 只刷新草稿，**不写盘**——和用户点「重新扫描」是同一个约定。
    Rescan,
}

/// 一次重置任务的类别。
#[derive(Debug, Clone, Copy)]
pub(super) enum ResetKind {
    Key,
    Profile,
    Rules,
}

impl ResetKind {
    pub(super) fn event(self) -> crate::log::EventKind {
        if matches!(self, Self::Key) {
            crate::log::EventKind::KeyReset
        } else {
            crate::log::EventKind::TokenReset
        }
    }
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Key => "接入密钥已重新生成，旧对端配置失效",
            Self::Profile => "订阅令牌已重新生成，旧一键导入链接失效",
            Self::Rules => "规则令牌已重新生成，旧对端规则集合地址失效，原对端需要重新导入",
        }
    }
}

/// 服务线程拥有的运行对象：内核句柄与端点句柄只存在于服务线程的局部状态里。
pub(super) struct Runtime {
    pub(super) kernel: Box<dyn KernelHandle>,
    pub(super) endpoint: Option<Box<dyn super::state::EndpointHandle>>,
    #[allow(dead_code)]
    pub(super) port: u16,
}

/// 线程间共享的状态。所有字段都在 `Mutex<State>` 里，`Condvar` 用于等待阶段变化。
pub(super) struct State {
    pub(super) phase: Phase,
    pub(super) last_error: Option<String>,
    pub(super) notice: Option<String>,
    /// 最近一次成功保存的配置。
    pub(super) config: Config,
    /// 主动探测结果所依据的配置副本。开关或目标保存后只在这里更新，不覆盖 `config`，也不等下次启动。
    pub(super) probed_config: Config,
    /// 正在编辑的配置草稿（扫描结果与尚未保存的修改）。
    pub(super) staged: Config,
    pub(super) addresses: Vec<(String, String)>,
    pub(super) segments: Vec<super::state::SegmentState>,
    pub(super) active: Vec<crate::share::config::Segment>,
    pub(super) adapters: Vec<crate::net::adapters::Adapter>,
    pub(super) routes: Vec<crate::net::adapters::Route>,
    pub(super) listen_interface: Option<String>,
    pub(super) port: Option<u16>,
    pub(super) starting: bool,
    pub(super) stop_requested: bool,
    /// 关闭请求之后又请求开启：关闭收尾完成后由服务线程接着启动（见 [`AppService::start`]）。
    pub(super) restart_requested: bool,
    /// 监控页最近一拍的视图；共享没开或还没取过数时是全零。只在内存里，不落盘。
    pub(super) monitor: super::monitor::MonitorView,
    pub(super) shutdown: bool,
    pub(super) jobs: VecDeque<Job>,
    pub(super) wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl State {
    /// 依据当前草稿重新计算可达性、有效网段、状态档与监听网卡。
    pub(super) fn refresh_from_draft(&mut self) {
        let draft = self.staged.clone();
        self.refresh_for(&draft);
    }

    /// 为给定配置计算可达性、有效网段、状态档与监听网卡。
    pub(super) fn refresh_for(&mut self, config: &Config) {
        use crate::share::config::SegmentOrigin;
        let reachable: Vec<Option<bool>> = config
            .segments
            .iter()
            .map(|segment| {
                if segment.origin == SegmentOrigin::Manual {
                    None
                } else {
                    Some(segments::is_reachable(
                        segment,
                        &self.adapters,
                        &self.routes,
                    ))
                }
            })
            .collect();
        let active = crate::share::render::active_segments(config, |segment| {
            config
                .segments
                .iter()
                .position(|item| item == segment)
                .and_then(|index| reachable.get(index).copied().flatten())
        });
        self.segments = config
            .segments
            .iter()
            .enumerate()
            .map(|(index, segment)| super::state::SegmentState {
                segment: segment.clone(),
                reachability: if segment.origin == SegmentOrigin::Manual {
                    super::state::Reachability::Unprobed
                } else {
                    match reachable.get(index).copied().flatten() {
                        Some(true) => super::state::Reachability::Reachable,
                        Some(false) => super::state::Reachability::Unreachable,
                        None => super::state::Reachability::Unprobed,
                    }
                },
            })
            .collect();
        self.active = active;
        self.listen_interface = config
            .listen_address
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(|ip| {
                self.adapters
                    .iter()
                    .find(|adapter| adapter.status_up && adapter.ipv4 == Some(ip))
                    .map(|adapter| adapter.name.clone())
            });
    }
}

/// 工作队列里的后台作业。
pub(super) enum Job {
    Save(TaskWriter<()>, Config),
    Reset(TaskWriter<()>, ResetKind, bool),
    Scan(TaskWriter<()>),
    Logs(TaskWriter<()>, PathBuf),
}

/// 与服务线程共享的上下文：状态、控制区、日志、路径、注入的依赖。
pub(super) struct SharedContext {
    pub(super) state: Arc<(Mutex<State>, Condvar)>,
    pub(super) control: Arc<Mutex<Control>>,
    pub(super) log: Arc<Sink>,
    pub(super) paths: ServicePaths,
    pub(super) deps: Arc<dyn AppDeps>,
    pub(super) runtime_deps: Arc<dyn RuntimeDeps>,
}

/// 无界面服务。调用方持有 `Arc<AppService>`；动作不读界面、内核或文件，只在专用线程处理。
pub struct AppService {
    pub(super) state: Arc<(Mutex<State>, Condvar)>,
    pub(super) deps: Arc<dyn AppDeps>,
    pub(super) log: Arc<Sink>,
    pub(super) paths: ServicePaths,
    pub(super) control: Arc<Mutex<Control>>,
    pub(super) sender: Sender<WorkerSignal>,
    pub(super) _worker: JoinHandle<()>,
}

impl Drop for AppService {
    fn drop(&mut self) {
        // 丢弃最后一个 Arc 时 sender 被释放，服务线程的 recv 循环退出，随后在末尾
        // publish_off() 停掉自己拥有的内核与端点。这不保证发生在 drop 返回之前，
        // 所以调用方要先调用 shutdown() 并等 Phase::Off。
    }
}

impl std::fmt::Debug for AppService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppService")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl AppService {
    /// 创建一个处于 `Off` 的无界面服务。
    ///
    /// - 只创建 `paths` 下的目录与日志文件，不启动内核、不读写凭据。
    /// - `deps` 提供系统快照与凭据，`runtime` 提供内核、端点与残留对账。真实宿主传
    ///   `Arc::new(SystemDeps)` 与 `Arc::new(RealRuntimeDeps)`；单元测试可传假实现。
    /// - 初始配置来自 `config`（调用方通常先用 `share::config::load` 加载）。初始静态
    ///   校验失败或系统快照读取失败时进入 `Phase::Error`，但不会覆盖用户文件。
    pub fn new(
        paths: ServicePaths,
        config: Config,
        deps: Arc<dyn AppDeps>,
        runtime: Arc<dyn RuntimeDeps>,
    ) -> Result<Arc<Self>, ServiceError> {
        fs::create_dir_all(&paths.kernel_dir)?;
        fs::create_dir_all(&paths.logs_dir)?;
        if let Some(parent) = paths.config_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let system = deps.read_system();
        let (adapters, routes) = system.as_ref().cloned().unwrap_or_default();
        let addresses = adapters
            .iter()
            .filter_map(|adapter| {
                let ip = adapter.ipv4?;
                (adapter.status_up
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_unspecified())
                .then(|| (adapter.name.clone(), ip.to_string()))
            })
            .collect();
        let mut state = State {
            phase: Phase::Off,
            last_error: None,
            notice: None,
            config: config.clone(),
            probed_config: config.clone(),
            monitor: super::monitor::MonitorView::default(),
            staged: config.clone(),
            addresses,
            segments: Vec::new(),
            active: Vec::new(),
            adapters,
            routes,
            listen_interface: None,
            port: None,
            starting: false,
            stop_requested: false,
            restart_requested: false,
            shutdown: false,
            jobs: VecDeque::new(),
            wake: None,
        };
        state.refresh_from_draft();
        let mut errors = Vec::new();
        if let Err(reasons) = config::validate(&state.config) {
            errors.extend(reasons);
        }
        if let Err(reason) = system {
            errors.push(reason);
        }
        if !errors.is_empty() {
            state.phase = Phase::Error("初始化检查失败，请查看错误详情".to_owned());
            state.last_error = Some(errors.join("；"));
        }
        let shared = Arc::new((Mutex::new(state), Condvar::new()));
        let log = Arc::new(Sink::new(paths.logs_dir.join("segshare.log"))?);
        let control = Arc::new(Mutex::new(Control::new()));
        let (sender, receiver) = std::sync::mpsc::channel::<WorkerSignal>();
        let worker_sender = sender.clone();
        let probe_connector: Arc<dyn super::probe::Connector> =
            Arc::new(super::probe::TcpConnector);
        let context = SharedContext {
            state: Arc::clone(&shared),
            control: Arc::clone(&control),
            log: Arc::clone(&log),
            paths: paths.clone(),
            deps: Arc::clone(&deps),
            runtime_deps: runtime,
        };
        let thread = std::thread::Builder::new()
            .name("SegShare-service".into())
            // 克隆一份给服务线程自己用（网卡变化订阅投递 Rescan）；原 sender 留给 AppService。
            .spawn(move || super::service::run(receiver, context, probe_connector, worker_sender))
            .map_err(|error| ServiceError(format!("无法启动服务线程（{error}）")))?;
        Ok(Arc::new(Self {
            state: shared,
            deps,
            log,
            paths,
            control,
            sender,
            _worker: thread,
        }))
    }

    /// 请求监控页取一拍连接数据。界面只在**监控页可见且窗口可见**时每秒调一次；
    /// 切走或收进托盘后不再调用，服务线程就不会去碰内核控制接口。
    pub fn poll_connections(&self) {
        let _ = self.sender.send(WorkerSignal::Poll);
    }

    /// 注入一个不阻塞的重绘回调；服务线程或任务完成处调用。回调里不要做 I/O。
    pub fn set_wake(&self, wake: Box<dyn Fn() + Send + Sync>) {
        lock(&self.state.0).wake = Some(Arc::from(wake));
    }

    /// 读取当前可展示快照：不等待后台操作，不读配置或凭据。
    pub fn snapshot(&self) -> ServiceSnapshot {
        let state = lock(&self.state.0);
        super::service::snapshot_of(&state, self.log.entries())
    }

    /// 总开关：请求开启共享。
    ///
    /// 返回时状态已经受理：凡是此刻能直接启动的（不忙且没有关闭请求在路上）切到
    /// `Starting`，真正的内核/端点启动在服务线程进行；关闭请求还没被服务线程清除
    /// （`stop_requested` 为真，阶段仍是 `On` 或 `Stopping`）时只登记
    /// `restart_requested`，由 `stop_one` 收尾后接着启动，不把阶段抢成 `Starting`。
    /// 正在启停、正在处理重置或已退出时立即返回 `Ok(())`，不排队第二个启动。重复调用在
    /// 「关完再开」已登记后也只是返回 `Ok(())`。
    pub fn start(&self) -> Result<(), ServiceError> {
        let wake = {
            let mut state = lock(&self.state.0);
            if state.shutdown {
                return Ok(());
            }
            if state.restart_requested {
                return Ok(());
            }
            if state.stop_requested {
                // 关闭请求已发出、服务线程尚未开始处理（阶段可能仍是 On 或刚被 stop 置为
                // Stopping）：只登记「关完再开」，由 stop_one 收尾时接着启动。否则随后
                // 处理到的 Stop 会把刚置的 Starting 覆盖成 Stopping，紧随其后的 Start
                // 信号被白白吃掉，服务停在 Off。
                state.restart_requested = true;
                state.notice = Some("正在重新开启共享".to_owned());
                return Ok(());
            }
            if state.phase.is_on() || state.phase.is_busy() || state.starting {
                return Ok(());
            }
            state.starting = true;
            state.phase = Phase::Starting;
            state.notice = Some("正在开启共享".to_owned());
            state.wake.clone()
        };
        let _ = self.sender.send(WorkerSignal::Start);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(())
    }

    /// 总开关：请求关闭共享。
    ///
    /// 返回时阶段切到 `Stopping`。正在 `Starting` 时调用会覆盖启动请求：服务线程在启动
    /// 完成后立刻停止；启动失败进入 `Error`。重复调用在一次关闭未完成时立即返回 `Ok(())`。
    pub fn stop(&self) -> Result<(), ServiceError> {
        let wake = {
            let mut state = lock(&self.state.0);
            if state.stop_requested {
                return Ok(());
            }
            state.stop_requested = true;
            state.starting = false;
            state.restart_requested = false;
            state.phase = Phase::Stopping;
            state.notice = Some("正在关闭共享".to_owned());
            state.wake.clone()
        };
        let _ = self.sender.send(WorkerSignal::Stop);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(())
    }

    /// 请求退出：停止端点与内核、对账端口、置 `Off`，然后结束服务线程。
    ///
    /// 本方法把请求投递给服务线程后立即返回；调用方必须等阶段到达 `Phase::Off` 再释放
    /// 服务对象（`snapshot().phase == Phase::Off`，或调用 [`AppService::wait_off`]）。
    /// 丢弃 `AppService` 的 `Drop` 不会自己完成这一流程。
    pub fn shutdown(&self) -> Result<(), ServiceError> {
        let wake = {
            let mut state = lock(&self.state.0);
            state.shutdown = true;
            state.starting = false;
            state.stop_requested = true;
            state.restart_requested = false;
            state.phase = Phase::Stopping;
            state.notice = Some("正在停止共享".to_owned());
            let queued: Vec<Job> = state.jobs.drain(..).collect();
            drop(state);
            for job in queued {
                match job {
                    Job::Save(writer, _) => writer.finish(Err("服务已请求退出".to_owned())),
                    Job::Scan(writer) => writer.finish(Err("服务已请求退出".to_owned())),
                    Job::Reset(writer, _, _) => writer.finish(Err("服务已请求退出".to_owned())),
                    Job::Logs(writer, _) => writer.finish(Err("服务已请求退出".to_owned())),
                }
            }
            state_wake(&self.state)
        };
        let _ = self.sender.send(WorkerSignal::Stop);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(())
    }

    /// 等待服务线程完成退出并到达 `Off`。仅用于界面退出流程。
    pub fn wait_off(&self, timeout: Duration) -> Result<(), ServiceError> {
        let deadline = Instant::now() + timeout;
        let mut state = lock(&self.state.0);
        loop {
            if state.phase == Phase::Off && state.shutdown {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ServiceError("等待关闭超时".to_owned()));
            }
            let (guard, _) = self
                .state
                .1
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
    }

    /// 在待保存的配置副本（草稿）上运行编辑闭包，立即静态校验后排队保存并应用。
    ///
    /// 成功返回的 Task 完成即表示已写盘；若运行中，还表示内核已热加载、端点已重建。任何
    /// 一步失败都会在 Task 里得到错误说明。返回 `Err` 的情况（未入队）：服务已请求退出、
    /// 正在启停/重置。
    pub fn save_config(
        &self,
        update: impl FnOnce(&mut Config) + Send + 'static,
    ) -> Result<Task<()>, ServiceError> {
        let (task, writer) = Task::new();
        let mut state = lock(&self.state.0);
        if state.shutdown {
            return Err(ServiceError("服务已请求退出".to_owned()));
        }
        if state.starting || state.phase.is_busy() {
            return Err(ServiceError("请等当前启停完成后再修改配置".to_owned()));
        }
        let mut next = state.staged.clone();
        update(&mut next);
        if let Err(errors) = config::validate(&next) {
            drop(state);
            writer.finish(Err(errors.join("；")));
            return Ok(task);
        }
        state.staged = next.clone();
        state.jobs.push_back(Job::Save(writer, next));
        let wake = state.wake.clone();
        drop(state);
        let _ = self.sender.send(WorkerSignal::Job);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(task)
    }

    /// 读取当前已保存的配置（最近一次成功保存的值）；不读磁盘、不触发任何动作。
    pub fn load_config(&self) -> Config {
        lock(&self.state.0).config.clone()
    }

    /// 读取当前配置草稿（最近一次扫描结果与尚未保存的修改）。
    pub fn draft_config(&self) -> Config {
        lock(&self.state.0).staged.clone()
    }

    /// 从配置文件加载已保存的配置（读 `paths.config_file`）；文件不存在返回默认配置。
    ///
    /// 供界面首次创建服务前加载配置，或把外部修改后的配置重新读入。读取后**不会**
    /// 自动保存或应用；如需生效应接着调用 `save_config` 或 `start`。
    pub fn load_saved_config(&self) -> Result<Config, ServiceError> {
        crate::share::config::load(&self.paths.config_file).map_err(ServiceError)
    }

    /// 把整份配置作为新的已保存配置提交（静态校验、写盘，运行中则热加载并重建端点）。
    ///
    /// 与 `save_config` 的区别：这里直接给出完整配置，不基于当前草稿编辑。返回的 Task
    /// 完成表示保存完成；运行中应用失败时 Task 得到说明，并按 `save_config` 的规则停止运行对象。
    pub fn replace_saved_config(&self, next: Config) -> Result<Task<()>, ServiceError> {
        let (task, writer) = Task::new();
        let mut state = lock(&self.state.0);
        if state.shutdown {
            return Err(ServiceError("服务已请求退出".to_owned()));
        }
        if state.starting || state.phase.is_busy() {
            return Err(ServiceError("请等当前启停完成后再修改配置".to_owned()));
        }
        state.staged = next.clone();
        state.jobs.push_back(Job::Save(writer, next));
        let wake = state.wake.clone();
        drop(state);
        let _ = self.sender.send(WorkerSignal::Job);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(task)
    }

    /// 扫描本机网络并把结果合并进草稿；不会自动保存。Task 完成表示扫描完成，
    /// 之后从 `snapshot().draft` 或 `draft_config()` 读取新草稿。
    pub fn scan(&self) -> Task<()> {
        let (task, writer) = Task::new();
        self.enqueue(Job::Scan(writer));
        task
    }

    /// 取得当前对端配置文本。结果是敏感文本（含接入密钥与动态地址），调用方不要写日志。
    ///
    /// - `ExportKind::Auto` 要求配置 `export_auto == true` 且共享已开启（端点运行中）；
    /// - `ExportKind::Static` 要求配置 `export_auto == false`；
    /// - 正在启停时返回错误。
    pub fn export_text(&self, kind: ExportKind) -> Result<ExportedText, ServiceError> {
        let (config, active, live) = {
            let state = lock(&self.state.0);
            if state.starting || state.phase.is_busy() {
                return Err(ServiceError("请等当前启停完成".to_owned()));
            }
            let live = if state.phase == Phase::On {
                let control = lock(&self.control);
                let view = control.lock_live();
                Some((view.key.clone(), view.rules_token.clone(), view.port))
            } else {
                None
            };
            (state.config.clone(), state.active.clone(), live)
        };
        let key = self.deps.key().map_err(ServiceError)?;
        let stamp = render_stamp();
        match (kind, live) {
            (ExportKind::Auto, Some((_view_key, rules, port))) if config.export_auto => {
                segments::render_peer(&config, &active, &key, &rules, Some(port), &stamp)
                    .map_err(ServiceError)
            }
            (ExportKind::Auto, _) => Err(ServiceError(
                "动态配置需要开启共享并选择自动更新".to_owned(),
            )),
            (ExportKind::Static, _) if !config.export_auto => {
                segments::render_peer(&config, &active, &key, "", None, &stamp)
                    .map_err(ServiceError)
            }
            (ExportKind::Static, _) => {
                Err(ServiceError("当前为自动更新，请选择动态导出".to_owned()))
            }
        }
    }

    /// 运行中的订阅 URL（订阅令牌只在 URL 路径中）。不进入快照或日志。
    pub fn subscription_url(&self) -> Result<String, ServiceError> {
        let (address, port) = {
            let state = lock(&self.state.0);
            if state.phase != Phase::On {
                return Err(ServiceError("请先开启共享再获取订阅链接".to_owned()));
            }
            let port = state
                .port
                .ok_or_else(|| ServiceError("端点尚未就绪".to_owned()))?;
            let address = state
                .config
                .listen_address
                .parse::<Ipv4Addr>()
                .map_err(|_| ServiceError("监听地址无效".to_owned()))?;
            (address, port)
        };
        segments::subscription_url(
            address,
            port,
            &self.deps.profile_token().map_err(ServiceError)?,
        )
        .map_err(ServiceError)
    }

    /// 一键导入 URL；显示时需提示其含能取接入密钥的订阅令牌，不进入日志。
    pub fn import_url(&self) -> Result<String, ServiceError> {
        self.subscription_url()
            .map(|url| segments::import_url(&url))
    }

    /// 读取当前运行中（已开启且端点就绪）的规则令牌；只给界面直接调用，不写日志。
    pub fn rules_token(&self) -> Result<String, ServiceError> {
        let state = lock(&self.state.0);
        if state.phase != Phase::On {
            return Err(ServiceError("请先开启共享".to_owned()));
        }
        let control = lock(&self.control);
        let view = control.lock_live();
        if view.port == 0 || view.rules_token.is_empty() {
            return Err(ServiceError("端点尚未就绪".to_owned()));
        }
        Ok(view.rules_token.clone())
    }

    /// 导出当前流水到不存在的新路径；已有文件拒绝覆盖，导出由服务线程执行。
    pub fn export_logs(&self, destination: PathBuf) -> Task<()> {
        let (task, writer) = Task::new();
        self.enqueue(Job::Logs(writer, destination));
        task
    }

    /// 重置接入密钥：停端点、换密钥并重建内核与端点；旧对端配置随之失效。
    pub fn reset_key(&self) -> Result<(), ServiceError> {
        self.reset(ResetKind::Key)
    }

    /// 重置订阅令牌：旧订阅链接与一键导入链接全部失效，重启端点。
    pub fn reset_profile_token(&self) -> Result<(), ServiceError> {
        self.reset(ResetKind::Profile)
    }

    /// 重置规则令牌：旧对端规则集合地址失效，原对端需要重新导入；订阅令牌不变。
    pub fn reset_rules_token(&self) -> Result<(), ServiceError> {
        self.reset(ResetKind::Rules)
    }

    fn reset(&self, kind: ResetKind) -> Result<(), ServiceError> {
        let mut state = lock(&self.state.0);
        if state.shutdown || state.starting || state.phase.is_busy() || state.stop_requested {
            return Err(ServiceError("请等当前启停或重置完成".to_owned()));
        }
        let (_task, writer) = Task::new();
        let was_running = state.phase == Phase::On;
        state.phase = Phase::Stopping;
        state.notice = Some("正在重置凭据".to_owned());
        state.jobs.push_back(Job::Reset(writer, kind, was_running));
        let wake = state.wake.clone();
        drop(state);
        let _ = self.sender.send(WorkerSignal::Job);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
        Ok(())
    }

    fn enqueue(&self, job: Job) {
        let scan = matches!(job, Job::Scan(_));
        let wake = {
            let mut state = lock(&self.state.0);
            state.jobs.push_back(job);
            state.wake.clone()
        };
        // 扫描完成后的主动探测排在触发它的那个任务后面，同一条串行队列依次执行。
        if scan {
            let _ = self.sender.send(WorkerSignal::Probe);
        }
        let _ = self.sender.send(WorkerSignal::Job);
        if let Some(wake) = wake {
            wake();
        }
        self.state.1.notify_all();
    }
}

fn state_wake(state: &Arc<(Mutex<State>, Condvar)>) -> Option<Arc<dyn Fn() + Send + Sync>> {
    lock(&state.0).wake.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Reachability;
    use crate::app::state::{
        CredentialSlot, EndpointFactory, EndpointHandle, KernelFactory, KernelHandle,
    };
    use crate::log::EventKind;
    use crate::net::adapters::{Adapter, Route};
    use crate::share::config::{Exit, ProxyProto, Segment, SegmentOrigin, SegmentSource};
    use crate::share::endpoint::Provider;
    use crate::share::kernel::KernelOptions;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeCreds {
        values: Mutex<CredValues>,
        reset_fail: Mutex<Option<CredentialSlot>>,
        reset_calls: Mutex<Vec<CredentialSlot>>,
    }
    #[derive(Clone)]
    struct CredValues {
        key: String,
        profile: String,
        rules: String,
        generation: usize,
    }
    impl FakeCreds {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                values: Mutex::new(CredValues {
                    key: "key-generation-0-0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                    profile: "profile-generation-0-0123456789abcdef0123456789abcdef01234567".into(),
                    rules: "rules-generation-0-0123456789abcdef0123456789abcdef0123456789".into(),
                    generation: 0,
                }),
                reset_fail: Mutex::new(None),
                reset_calls: Mutex::new(Vec::new()),
            })
        }
        fn reset_calls(&self) -> Vec<CredentialSlot> {
            self.reset_calls.lock().unwrap().clone()
        }
        fn value(&self, slot: CredentialSlot) -> String {
            let values = self.values.lock().unwrap();
            match slot {
                CredentialSlot::Key => values.key.clone(),
                CredentialSlot::ProfileToken => values.profile.clone(),
                CredentialSlot::RulesToken => values.rules.clone(),
            }
        }
    }
    impl AppDeps for FakeCreds {
        fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
            Ok((
                vec![Adapter {
                    name: "测试回环网卡".into(),
                    description: "loopback fixture".into(),
                    status_up: true,
                    ipv4: Some(Ipv4Addr::LOCALHOST),
                }],
                Vec::new(),
            ))
        }
        fn key(&self) -> Result<String, String> {
            Ok(self.value(CredentialSlot::Key))
        }
        fn profile_token(&self) -> Result<String, String> {
            Ok(self.value(CredentialSlot::ProfileToken))
        }
        fn rules_token(&self) -> Result<String, String> {
            Ok(self.value(CredentialSlot::RulesToken))
        }
        fn reset(&self, slot: CredentialSlot) -> Result<String, String> {
            self.reset_calls.lock().unwrap().push(slot);
            if *self.reset_fail.lock().unwrap() == Some(slot) {
                *self.reset_fail.lock().unwrap() = None;
                return Err("模拟凭据写入失败".to_owned());
            }
            let mut values = self.values.lock().unwrap();
            values.generation += 1;
            let generation = values.generation;
            let value = match slot {
                CredentialSlot::Key => {
                    let next = format!(
                        "key-generation-{generation}-0123456789abcdef0123456789abcdef0123456789abcdef"
                    );
                    values.key = next.clone();
                    next
                }
                CredentialSlot::ProfileToken => {
                    let next = format!(
                        "profile-generation-{generation}-0123456789abcdef0123456789abcdef01234567"
                    );
                    values.profile = next.clone();
                    next
                }
                CredentialSlot::RulesToken => {
                    let next = format!(
                        "rules-generation-{generation}-0123456789abcdef0123456789abcdef0123456789"
                    );
                    values.rules = next.clone();
                    next
                }
            };
            Ok(value)
        }
    }

    struct FakeEndpoint {
        stopped: Arc<AtomicUsize>,
    }
    impl Drop for FakeEndpoint {
        fn drop(&mut self) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl EndpointHandle for FakeEndpoint {}

    struct FakeEndpointFactory {
        calls: Mutex<Vec<EndpointCall>>,
        fail_next: AtomicUsize,
        stopped: Arc<AtomicUsize>,
    }
    #[derive(Clone)]
    struct EndpointCall {
        profile_token: String,
        rules_token: String,
        provider: Arc<dyn Provider>,
    }
    impl FakeEndpointFactory {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                fail_next: AtomicUsize::new(0),
                stopped: Arc::new(AtomicUsize::new(0)),
            })
        }
    }
    impl EndpointFactory for FakeEndpointFactory {
        fn serve(
            &self,
            address: Ipv4Addr,
            port: u16,
            profile_token: String,
            rules_token: String,
            provider: Arc<dyn Provider>,
        ) -> Result<(Box<dyn EndpointHandle>, u16), String> {
            if self.fail_next.swap(0, Ordering::SeqCst) == 1 {
                return Err("模拟端点启动失败".to_owned());
            }
            let _ = (address, port);
            self.calls.lock().unwrap().push(EndpointCall {
                profile_token,
                rules_token,
                provider,
            });
            let actual_port = if port == 0 {
                18000 + self.calls.lock().unwrap().len() as u16
            } else {
                port
            };
            Ok((
                Box::new(FakeEndpoint {
                    stopped: Arc::clone(&self.stopped),
                }),
                actual_port,
            ))
        }
    }

    struct FakeKernelState {
        start_calls: usize,
        stop_calls: usize,
        apply_calls: Vec<Vec<Segment>>,
        verify_calls: usize,
        started: bool,
    }
    struct FakeKernel {
        state: Arc<Mutex<FakeKernelState>>,
        control: Arc<KernelControl>,
    }
    struct KernelControl {
        fail_start: std::sync::atomic::AtomicBool,
        fail_apply: std::sync::atomic::AtomicBool,
        fail_verify: std::sync::atomic::AtomicBool,
        block_start: Mutex<bool>,
        start_cv: Condvar,
        entered_start: Mutex<bool>,
    }
    impl KernelControl {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                fail_start: std::sync::atomic::AtomicBool::new(false),
                fail_apply: std::sync::atomic::AtomicBool::new(false),
                fail_verify: std::sync::atomic::AtomicBool::new(false),
                block_start: Mutex::new(false),
                start_cv: Condvar::new(),
                entered_start: Mutex::new(false),
            })
        }
    }
    impl KernelHandle for FakeKernel {
        fn render_current(&self) -> String {
            String::new()
        }
        fn start(&mut self) -> Result<(), String> {
            self.state.lock().unwrap().start_calls += 1;
            *self.control.entered_start.lock().unwrap() = true;
            self.control.start_cv.notify_all();
            let guard = lock(&self.control.block_start);
            let (_guard, _) = self
                .control
                .start_cv
                .wait_timeout_while(guard, std::time::Duration::from_millis(500), |flag| *flag)
                .unwrap_or_else(|e| e.into_inner());
            if self.control.fail_start.load(Ordering::SeqCst) {
                return Err("模拟内核启动失败".to_owned());
            }
            let mut state = lock(&self.state);
            state.started = true;
            Ok(())
        }
        fn apply(&mut self, segments: Vec<Segment>) -> Result<(), String> {
            lock(&self.state).apply_calls.push(segments);
            if self.control.fail_apply.load(Ordering::SeqCst) {
                return Err("模拟热加载失败".to_owned());
            }
            Ok(())
        }
        fn stop(&mut self) -> Result<(), String> {
            let mut state = lock(&self.state);
            state.stop_calls += 1;
            state.started = false;
            Ok(())
        }
        fn verify_loaded_rules(&self) -> Result<Vec<String>, String> {
            lock(&self.state).verify_calls += 1;
            if self.control.fail_verify.load(Ordering::SeqCst) {
                return Err("模拟兜底规则缺失".to_owned());
            }
            Ok(Vec::new())
        }
    }
    struct FakeKernelFactory {
        state: Arc<Mutex<FakeKernelState>>,
        control: Arc<KernelControl>,
        created: AtomicUsize,
    }
    impl KernelFactory for FakeKernelFactory {
        fn create(&self, _options: KernelOptions) -> Result<Box<dyn KernelHandle>, String> {
            self.created.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakeKernel {
                state: Arc::clone(&self.state),
                control: Arc::clone(&self.control),
            }))
        }
    }
    struct FakeRuntime {
        kernel_state: Arc<Mutex<FakeKernelState>>,
        control: Arc<KernelControl>,
        factory: Arc<FakeKernelFactory>,
        endpoint: Arc<FakeEndpointFactory>,
        reconcile_calls: Mutex<usize>,
    }
    impl FakeRuntime {
        fn new() -> Arc<Self> {
            let state = Arc::new(Mutex::new(FakeKernelState {
                start_calls: 0,
                stop_calls: 0,
                apply_calls: Vec::new(),
                verify_calls: 0,
                started: false,
            }));
            let control = KernelControl::new();
            let factory = Arc::new(FakeKernelFactory {
                state: Arc::clone(&state),
                control: Arc::clone(&control),
                created: AtomicUsize::new(0),
            });
            Arc::new(Self {
                kernel_state: state,
                control,
                factory,
                endpoint: FakeEndpointFactory::new(),
                reconcile_calls: Mutex::new(0),
            })
        }
        fn stop_calls(&self) -> usize {
            lock(&self.kernel_state).stop_calls
        }
        fn endpoint_calls(&self) -> Vec<EndpointCall> {
            self.endpoint.calls.lock().unwrap().clone()
        }
    }
    impl RuntimeDeps for FakeRuntime {
        fn kernel_factory(&self) -> Arc<dyn KernelFactory> {
            Arc::clone(&self.factory) as Arc<dyn KernelFactory>
        }
        fn endpoint_factory(&self) -> Arc<dyn EndpointFactory> {
            Arc::clone(&self.endpoint) as Arc<dyn EndpointFactory>
        }
        fn reconcile(&self, _options: &KernelOptions) -> Result<(), String> {
            *self.reconcile_calls.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "segshare-flow-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn manual_segment(cidr: &str, shared: bool) -> Segment {
        Segment {
            cidr: cidr.into(),
            origin: SegmentOrigin::Manual,
            source: SegmentSource::Manual,
            adapter_name: String::new(),
            exit: Exit::System,
            shared,
            keep_when_unreachable: false,
            probe_target: None,
        }
    }
    fn sample_config(serve_port: u16, encrypted_port: u16) -> Config {
        Config {
            enabled: true,
            listen_address: "127.0.0.1".into(),
            encrypted_port,
            serve_port,
            rules_interval_sec: 60,
            export_auto: true,
            segments: vec![manual_segment("198.51.100.0/24", true)],
            ..Default::default()
        }
    }
    fn free_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
    /// 取两个互不相同的空闲端口：内核的入口端口与端点端口不能相同。
    fn fresh_pair() -> (u16, u16) {
        let first = free_port();
        let mut second = free_port();
        while second == first {
            second = free_port();
        }
        (first, second)
    }

    struct Harness {
        service: Arc<AppService>,
        creds: Arc<FakeCreds>,
        runtime: Arc<FakeRuntime>,
        dir: TempDir,
    }
    impl Harness {
        fn new(label: &str, config: Config) -> Self {
            let dir = TempDir::new(label);
            let creds = FakeCreds::new();
            let runtime = FakeRuntime::new();
            let paths = ServicePaths::under(&dir.0, dir.0.join("fixture-mihomo.exe"));
            let service = AppService::new(
                paths,
                config,
                Arc::clone(&creds) as Arc<dyn AppDeps>,
                Arc::clone(&runtime) as Arc<dyn RuntimeDeps>,
            )
            .expect("创建假服务");
            Self {
                service,
                creds,
                runtime,
                dir,
            }
        }
        fn wait_phase(&self, predicate: impl Fn(&Phase) -> bool) -> Phase {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let snapshot = self.service.snapshot();
                if predicate(&snapshot.phase) {
                    return snapshot.phase;
                }
                assert!(
                    Instant::now() < deadline,
                    "等待阶段超时，当前 {:?}",
                    snapshot.phase
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn wait_on(&self) {
            self.wait_phase(|phase| *phase == Phase::On);
        }
        /// 等到流水里出现某类事件。
        ///
        /// 重置令牌这类操作会让阶段走 `On → Stopping → Starting → On`；刚发起时阶段还停在
        /// `On`，只用 `wait_on` 会立刻放行，后面的断言就读到重置之前的日志。
        fn wait_log(&self, kind: EventKind) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let logs = &self.service.snapshot().logs;
                if logs.iter().any(|event| event.kind == kind) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "等待 {:?} 日志超时，已有 {} 条",
                    kind,
                    logs.len()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn wait_off(&self) {
            // 只看「阶段此刻是 Off」不够：阶段会先变成 Off，停止的收尾（释放端口、清理）
            // 在服务线程上再跑一小段。此刻紧接着 `start()` 会撞上还在收尾的流程。
            // 端点端口被释放是「停完了」的可观察事实，等到它。
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let snapshot = self.service.snapshot();
                if snapshot.phase == Phase::Off && snapshot.serve_port.is_none() {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "等待停止完成超时，当前 {:?}，端点端口 {:?}",
                    snapshot.phase,
                    snapshot.serve_port
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn shutdown(self) {
            let _ = self.service.shutdown();
            self.service.wait_off(Duration::from_secs(5)).unwrap();
            assert_eq!(self.service.snapshot().phase, Phase::Off);
            // 服务线程退出后才会释放日志文件的连接；显式等它结束，避免临时目录删除失败。
            drop(self.service);
            let deadline = Instant::now() + Duration::from_secs(5);
            while self.dir.0.exists() && Instant::now() < deadline {
                let _ = fs::remove_dir_all(&self.dir.0);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn lifecycle_off_starting_on_stopping_off() {
        let h = Harness::new("lifecycle", sample_config(free_port(), free_port()));
        assert_eq!(h.service.snapshot().phase, Phase::Off);
        h.service.start().unwrap();
        h.wait_on();
        let on = h.service.snapshot();
        assert_eq!(on.phase, Phase::On);
        assert!(on.serve_port.is_some());
        assert_eq!(on.active_count, 1);
        assert!(on.logs.iter().any(|e| e.kind == EventKind::Started));
        h.service.stop().unwrap();
        h.wait_off();
        let off = h.service.snapshot();
        assert_eq!(off.phase, Phase::Off);
        assert_eq!(off.serve_port, None);
        assert!(off.logs.iter().any(|e| e.kind == EventKind::Stopped));
        h.shutdown();
    }

    #[test]
    fn failed_kernel_start_rolls_back_and_reports_error() {
        let h = Harness::new("fail-kernel", sample_config(free_port(), free_port()));
        h.runtime.control.fail_start.store(true, Ordering::SeqCst);
        h.service.start().unwrap();
        let phase = h.wait_phase(|phase| matches!(phase, Phase::Error(_)));
        let Phase::Error(reason) = phase else {
            unreachable!()
        };
        assert!(reason.contains("模拟内核启动失败"), "{reason}");
        let snap = h.service.snapshot();
        assert_eq!(snap.serve_port, None);
        assert!(snap.last_error.is_some());
        assert!(
            h.runtime.endpoint_calls().is_empty(),
            "内核启动失败时不得启动端点"
        );
        assert_eq!(h.runtime.stop_calls(), 1, "启动失败后内核必须被停止");
        h.shutdown();
    }

    #[test]
    fn failed_endpoint_start_stops_kernel_and_releases_state() {
        let h = Harness::new("fail-endpoint", sample_config(free_port(), free_port()));
        h.runtime.endpoint.fail_next.store(1, Ordering::SeqCst);
        h.service.start().unwrap();
        let phase = h.wait_phase(|phase| matches!(phase, Phase::Error(_)));
        let Phase::Error(reason) = phase else {
            unreachable!()
        };
        assert!(reason.contains("端点启动失败"), "{reason}");
        assert_eq!(h.service.snapshot().serve_port, None);
        assert_eq!(h.runtime.stop_calls(), 1, "端点启动失败后内核必须停止");
        h.shutdown();
    }

    #[test]
    fn verify_failure_rolls_back_kernel_and_never_starts_endpoint() {
        let h = Harness::new("fail-verify", sample_config(free_port(), free_port()));
        h.runtime.control.fail_verify.store(true, Ordering::SeqCst);
        h.service.start().unwrap();
        let phase = h.wait_phase(|phase| matches!(phase, Phase::Error(_)));
        let Phase::Error(reason) = phase else {
            unreachable!()
        };
        assert!(reason.contains("兜底规则缺失"), "{reason}");
        assert!(h.runtime.endpoint_calls().is_empty());
        assert_eq!(h.runtime.stop_calls(), 1);
        h.shutdown();
    }

    #[test]
    fn reset_profile_token_restarts_endpoint_with_new_token() {
        let serve_port = free_port();
        let h = Harness::new("reset-profile", sample_config(serve_port, free_port()));
        h.service.start().unwrap();
        h.wait_on();
        assert_eq!(h.service.snapshot().serve_port, Some(serve_port));
        let before = h.runtime.endpoint_calls().len();
        let old_profile = h.creds.value(CredentialSlot::ProfileToken);
        h.service.reset_profile_token().unwrap();
        h.wait_log(EventKind::TokenReset);
        let calls = h.runtime.endpoint_calls();
        assert_eq!(calls.len(), before + 1, "重置后必须重启端点");
        let new_call = calls.last().unwrap();
        assert_ne!(
            new_call.profile_token, old_profile,
            "新端点的订阅令牌必须是新值"
        );
        assert_ne!(new_call.rules_token, new_call.profile_token);
        assert!(
            h.service
                .snapshot()
                .logs
                .iter()
                .any(|e| e.kind == EventKind::TokenReset)
        );
        assert!(
            h.creds
                .reset_calls()
                .contains(&CredentialSlot::ProfileToken)
        );
        h.shutdown();
    }

    #[test]
    fn reset_rules_token_keeps_profile_token() {
        let h = Harness::new("reset-rules", sample_config(free_port(), free_port()));
        h.service.start().unwrap();
        h.wait_on();
        let old_profile = h.creds.value(CredentialSlot::ProfileToken);
        let old_rules = h.creds.value(CredentialSlot::RulesToken);
        h.service.reset_rules_token().unwrap();
        h.wait_log(EventKind::TokenReset);
        let calls = h.runtime.endpoint_calls();
        let last = calls.last().unwrap();
        assert_eq!(
            last.profile_token, old_profile,
            "规则令牌重置不能改订阅令牌"
        );
        assert_ne!(last.rules_token, old_rules, "规则令牌必须换成新值");
        h.shutdown();
    }

    #[test]
    fn reset_key_rebuilds_runtime() {
        let h = Harness::new("reset-key", sample_config(free_port(), free_port()));
        h.service.start().unwrap();
        h.wait_on();
        h.service.reset_key().unwrap();
        h.wait_log(EventKind::KeyReset);
        assert!(
            h.service
                .snapshot()
                .logs
                .iter()
                .any(|e| e.kind == EventKind::KeyReset)
        );
        assert!(h.creds.reset_calls().contains(&CredentialSlot::Key));
        assert_eq!(h.service.snapshot().phase, Phase::On);
        h.shutdown();
    }

    #[test]
    fn reset_while_off_stays_off() {
        let h = Harness::new("reset-off", sample_config(free_port(), free_port()));
        h.service.reset_profile_token().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !h
            .creds
            .reset_calls()
            .contains(&CredentialSlot::ProfileToken)
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let snap = h.service.snapshot();
        assert_eq!(snap.phase, Phase::Off);
        assert_eq!(snap.serve_port, None);
        assert!(h.runtime.endpoint_calls().is_empty());
        h.shutdown();
    }

    #[test]
    fn duplicate_start_while_starting_is_deduplicated() {
        let h = Harness::new("dup-start", sample_config(free_port(), free_port()));
        *h.runtime.control.block_start.lock().unwrap() = true;
        h.service.start().unwrap();
        h.wait_phase(|phase| *phase == Phase::Starting);
        for _ in 0..5 {
            h.service.start().unwrap();
        }
        *h.runtime.control.block_start.lock().unwrap() = false;
        h.runtime.control.start_cv.notify_all();
        h.wait_on();
        assert_eq!(h.service.snapshot().phase, Phase::On);
        assert_eq!(
            lock(&h.runtime.kernel_state).start_calls,
            1,
            "重复 start 不得触发第二次启动"
        );
        h.shutdown();
    }

    #[test]
    fn stop_while_starting_still_ends_at_off() {
        let h = Harness::new("stop-starting", sample_config(free_port(), free_port()));
        *h.runtime.control.block_start.lock().unwrap() = true;
        h.service.start().unwrap();
        h.wait_phase(|phase| *phase == Phase::Starting);
        h.service.stop().unwrap();
        assert_eq!(h.service.snapshot().phase, Phase::Stopping);
        *h.runtime.control.block_start.lock().unwrap() = false;
        h.runtime.control.start_cv.notify_all();
        h.wait_off();
        let snap = h.service.snapshot();
        assert_eq!(snap.phase, Phase::Off);
        assert_eq!(snap.serve_port, None);
        assert!(h.runtime.stop_calls() >= 1);
        h.shutdown();
    }

    #[test]
    fn duplicate_stop_is_idempotent_and_shutdown_waits_for_off() {
        let h = Harness::new("shutdown-wait", sample_config(free_port(), free_port()));
        h.service.start().unwrap();
        h.wait_on();
        h.service.stop().unwrap();
        h.service.stop().unwrap();
        h.wait_off();
        assert_eq!(h.service.snapshot().phase, Phase::Off);
        h.service.start().unwrap();
        h.wait_on();
        h.service.shutdown().unwrap();
        h.service.wait_off(Duration::from_secs(5)).unwrap();
        assert_eq!(h.service.snapshot().phase, Phase::Off);
        assert!(h.service.snapshot().serve_port.is_none());
        let calls_before = h.runtime.endpoint_calls().len();
        h.service.start().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(h.service.snapshot().phase, Phase::Off);
        assert_eq!(h.runtime.endpoint_calls().len(), calls_before);
    }

    /// 回归：`stop()` 返回后不等 `Off` 就立刻 `start()`（用户关掉共享后马上又点开启）。
    ///
    /// 修复前 `start()` 在 `stop_requested` 仍为真时也把阶段抢成 `Starting` 并发一个
    /// `Start`；服务线程随后处理到的 `Stop` 会把它覆盖成 `Stopping`、最终 `Off`，
    /// 那个 `Start` 信号被白白吃掉，服务停在 `Off`。现在 `start()` 在 `stop_requested`
    /// 未清除时只登记 `restart_requested`，`stop_one` 收尾时直接接着启动。
    #[test]
    fn stop_then_immediate_start_keeps_restart_intent() {
        let (serve, encrypted) = fresh_pair();
        let h = Harness::new("immediate-restart", sample_config(serve, encrypted));
        let rounds = 100;
        let mut stuck = 0usize;
        let mut saw_pending_handoff = 0usize;
        for i in 0..rounds {
            h.service.start().unwrap();
            h.wait_on();
            h.service.stop().unwrap();
            h.service.start().unwrap();
            // 统计本轮 start 是否走了「关完再开」接管分支（stop_requested 尚未清除）。
            if lock(&h.service.state.0).restart_requested {
                saw_pending_handoff += 1;
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while h.service.snapshot().phase != Phase::On {
                if Instant::now() >= deadline {
                    stuck += 1;
                    eprintln!("round {i}: phase={:?}", h.service.snapshot().phase);
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            if h.service.snapshot().phase != Phase::On {
                h.wait_phase(|p| *p == Phase::Off || matches!(p, Phase::Error(_)));
                h.service.stop().unwrap();
                h.wait_phase(|p| *p == Phase::Off || matches!(p, Phase::Error(_)));
            }
        }
        h.shutdown();
        assert_eq!(
            stuck, 0,
            "immediate start during stop was lost in {stuck}/{rounds} rounds"
        );
        assert!(
            saw_pending_handoff > 0,
            "没有一轮命中接管分支，回归没有覆盖到目标交错"
        );
    }

    #[test]
    fn wait_off_still_requires_off_and_shutdown() {
        // 公开语义：shutdown 后等待退出，随后 start() 必须保持无效。
        let (serve, encrypted) = fresh_pair();
        let h = Harness::new("wait-off-semantics", sample_config(serve, encrypted));
        h.service.shutdown().unwrap();
        h.service.wait_off(Duration::from_secs(5)).unwrap();
        assert_eq!(h.service.snapshot().phase, Phase::Off);
        h.service.start().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            assert_eq!(h.service.snapshot().phase, Phase::Off);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn save_while_off_updates_config_and_disk() {
        let h = Harness::new("save-off", sample_config(free_port(), free_port()));
        h.service
            .save_config(|next| next.segments.push(manual_segment("203.0.113.0/24", true)))
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(h.service.load_config().segments.len(), 2);
        assert_eq!(h.service.snapshot().config.segments.len(), 2);
        let on_disk: Config =
            serde_json::from_slice(&std::fs::read(h.dir.0.join("config.json")).unwrap()).unwrap();
        assert_eq!(on_disk.segments.len(), 2);
        h.shutdown();
    }

    #[test]
    fn save_with_invalid_config_does_not_write_or_change_state() {
        let h = Harness::new("save-invalid", sample_config(free_port(), free_port()));
        let result = h
            .service
            .save_config(|next| next.segments.push(manual_segment("not-a-cidr", true)))
            .unwrap()
            .wait();
        assert!(result.is_err(), "非法网段必须失败");
        assert_eq!(h.service.load_config().segments.len(), 1);
        assert!(!h.dir.0.join("config.json").exists(), "校验失败不得写盘");
        h.shutdown();
    }

    #[test]
    fn save_disk_failure_keeps_previous_saved_state() {
        let h = Harness::new("save-disk", sample_config(free_port(), free_port()));
        let config_path = h.dir.0.join("config.json");
        std::fs::write(&config_path, b"{\"keep\":true}").unwrap();
        std::fs::write(h.dir.0.join("config.json.service.tmp"), b"stale").unwrap();
        let result = h
            .service
            .save_config(|next| next.segments.push(manual_segment("203.0.113.0/24", true)))
            .unwrap()
            .wait();
        assert!(result.is_err(), "写盘失败必须返回错误");
        assert_eq!(h.service.load_config().segments.len(), 1);
        assert_eq!(
            std::fs::read(&config_path).unwrap(),
            b"{\"keep\":true}",
            "旧文件必须保留"
        );
        h.shutdown();
    }

    #[test]
    fn apply_failure_while_running_stops_runtime_and_explains_state() {
        let h = Harness::new("apply-fail", sample_config(free_port(), free_port()));
        h.service.start().unwrap();
        h.wait_on();
        assert!(h.service.snapshot().serve_port.is_some());
        h.runtime.control.fail_apply.store(true, Ordering::SeqCst);
        let result = h
            .service
            .save_config(|next| next.segments.push(manual_segment("203.0.113.0/24", true)))
            .unwrap()
            .wait();
        assert!(result.is_err());
        let snap = h.service.snapshot();
        let Phase::Error(reason) = &snap.phase else {
            panic!("应用失败后应为 Error，实际 {:?}", snap.phase);
        };
        assert!(reason.contains("旧运行状态未保留"), "{reason}");
        assert!(reason.contains("当前未监听"), "{reason}");
        assert_eq!(snap.serve_port, None, "失败后不应仍在监听");
        assert_eq!(h.runtime.stop_calls(), 1, "失败后内核必须停止");
        assert_eq!(snap.config.segments.len(), 2);
        assert_eq!(snap.draft.segments.len(), 2);
        h.shutdown();
    }

    #[test]
    fn endpoint_pulls_are_logged_and_visible_in_snapshot() {
        let h = Harness::new("logs", sample_config(free_port(), free_port()));
        h.service.start().unwrap();
        h.wait_on();
        let provider = {
            let calls = h.runtime.endpoint_calls();
            Arc::clone(&calls.last().unwrap().provider)
        };
        let profile = provider.profile().expect("配置渲染");
        assert!(profile.contains("rule-providers:"));
        let rules = provider.rule_set().expect("规则渲染");
        assert!(rules.contains("198.51.100.0/24"));
        let snap = h.service.snapshot();
        assert!(
            snap.logs
                .iter()
                .any(|e| e.kind == EventKind::ProfileFetched),
            "拉取配置应写入流水并在快照可见"
        );
        assert!(
            snap.logs.iter().any(|e| e.kind == EventKind::RulesFetched),
            "拉取规则应写入流水并在快照可见"
        );
        h.shutdown();
    }

    #[test]
    fn static_export_uses_confirmed_config_without_endpoint() {
        let mut config = sample_config(free_port(), free_port());
        config.export_auto = false;
        let h = Harness::new("export-static", config);
        let exported = h.service.export_text(ExportKind::Static).unwrap();
        assert!(exported.text.contains("198.51.100.0/24"));
        let err = h.service.export_text(ExportKind::Auto).unwrap_err();
        assert!(err.0.contains("动态"), "{}", err.0);
        h.shutdown();
    }

    #[test]
    fn load_and_replace_config_roundtrip() {
        let h = Harness::new("config-io", sample_config(free_port(), free_port()));
        let mut next = h.service.load_config();
        next.segments.clear();
        next.segments.push(manual_segment("203.0.113.0/24", true));
        h.service
            .replace_saved_config(next.clone())
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(h.service.load_config().segments[0].cidr, "203.0.113.0/24");
        let from_disk = h.service.load_saved_config().unwrap();
        assert_eq!(from_disk.segments[0].cidr, "203.0.113.0/24");
        h.shutdown();
    }

    // ---- M5 服务层验收（AC-*）：假内核 + 固定样本，不碰真实网卡 ----

    /// 一个「每次读系统都返回一份快照」的依赖：上一份快照、下一份快照由测试替换。
    /// 凭据复用 `FakeCreds`，只做 HTTP 端点的服务单元测试不触发重置。
    struct SnapshotDeps {
        creds: Arc<FakeCreds>,
        system: Mutex<(Vec<Adapter>, Vec<Route>)>,
    }

    impl SnapshotDeps {
        fn new(adapters: Vec<Adapter>, routes: Vec<Route>) -> Arc<Self> {
            Arc::new(Self {
                creds: FakeCreds::new(),
                system: Mutex::new((adapters, routes)),
            })
        }
        fn set(&self, adapters: Vec<Adapter>, routes: Vec<Route>) {
            *self.system.lock().unwrap() = (adapters, routes);
        }
    }

    impl AppDeps for SnapshotDeps {
        fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
            Ok(self.system.lock().unwrap().clone())
        }
        fn key(&self) -> Result<String, String> {
            self.creds.key()
        }
        fn profile_token(&self) -> Result<String, String> {
            self.creds.profile_token()
        }
        fn rules_token(&self) -> Result<String, String> {
            self.creds.rules_token()
        }
        fn reset(&self, slot: CredentialSlot) -> Result<String, String> {
            self.creds.reset(slot)
        }
    }

    fn sample_adapter(name: &str, description: &str, up: bool, ip: Option<Ipv4Addr>) -> Adapter {
        Adapter {
            name: name.into(),
            description: description.into(),
            status_up: up,
            ipv4: ip,
        }
    }

    fn sample_route(alias: &str, destination: &str, next_hop: &str) -> Route {
        Route {
            interface_alias: alias.into(),
            destination: destination.parse().unwrap(),
            next_hop: next_hop.parse().unwrap(),
        }
    }

    fn dummy_port() -> (u16, u16) {
        fresh_pair()
    }

    struct SampleService {
        service: Arc<AppService>,
        deps: Arc<SnapshotDeps>,
        runtime: Arc<FakeRuntime>,
        dir: TempDir,
    }

    impl SampleService {
        fn new(label: &str, adapters: Vec<Adapter>, routes: Vec<Route>, config: Config) -> Self {
            let dir = TempDir::new(label);
            let deps = SnapshotDeps::new(adapters, routes);
            let runtime = FakeRuntime::new();
            let paths = ServicePaths::under(&dir.0, dir.0.join("fixture-mihomo.exe"));
            let service = AppService::new(
                paths,
                config,
                Arc::clone(&deps) as Arc<dyn AppDeps>,
                Arc::clone(&runtime) as Arc<dyn RuntimeDeps>,
            )
            .expect("创建样本服务");
            Self {
                service,
                deps,
                runtime,
                dir,
            }
        }
        /// 等待阶段满足条件（带 5 秒上限，与 `Harness` 同口径）。
        fn wait_phase(&self, predicate: impl Fn(&Phase) -> bool) -> Phase {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let snapshot = self.service.snapshot();
                if predicate(&snapshot.phase) {
                    return snapshot.phase;
                }
                assert!(
                    Instant::now() < deadline,
                    "等待阶段超时，当前 {:?}",
                    snapshot.phase
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        /// 扫描一个 Task 真正完成（`wait()` 返回 Ok），随后读快照。
        fn scan_and_wait(&self) -> ServiceSnapshot {
            self.service.scan().wait().expect("扫描应成功");
            self.service.snapshot()
        }
        fn shutdown(self) {
            let _ = self.service.shutdown();
            self.service.wait_off(Duration::from_secs(5)).unwrap();
            assert_eq!(self.service.snapshot().phase, Phase::Off);
            drop(self.service);
            let deadline = Instant::now() + Duration::from_secs(5);
            while self.dir.0.exists() && Instant::now() < deadline {
                let _ = fs::remove_dir_all(&self.dir.0);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn two_nic_system() -> (Vec<Adapter>, Vec<Route>) {
        let adapters = vec![
            sample_adapter(
                "EasyConnect",
                "Sangfor SSL VPN CS Support System VNIC",
                true,
                Some(Ipv4Addr::new(203, 0, 113, 15)),
            ),
            sample_adapter(
                "aTrust-VNIC",
                "aTrust Tunnel",
                true,
                Some(Ipv4Addr::new(198, 51, 100, 2)),
            ),
        ];
        let routes = vec![
            sample_route("EasyConnect", "203.0.113.10/32", "203.0.113.14"),
            sample_route("aTrust-VNIC", "198.51.100.0/24", "198.51.100.1"),
        ];
        (adapters, routes)
    }

    /// AC-1、AC-2：扫描识别 EasyConnect 与 aTrust 的网卡，按来源分组，草稿与界面分组同步。
    /// 只读系统快照，不启动内核。
    #[test]
    fn acceptance_ac1_ac2_scan_groups_easyconnect_and_atrust() {
        let (adapters, routes) = two_nic_system();
        let s = SampleService::new(
            "ac1-ac2",
            adapters,
            routes,
            Config {
                enabled: false,
                listen_address: "127.0.0.1".into(),
                ..Default::default()
            },
        );
        let snap = s.scan_and_wait();
        assert_eq!(snap.draft.segments.len(), 2, "{:?}", snap.draft.segments);
        let by_cidr = |cidr: &str| {
            snap.draft
                .segments
                .iter()
                .find(|item| item.cidr == cidr)
                .unwrap_or_else(|| panic!("草稿里缺少 {cidr}"))
        };
        let easy = by_cidr("203.0.113.10/32");
        assert_eq!(easy.source, SegmentSource::Easyconnect);
        assert_eq!(easy.origin, SegmentOrigin::Scan);
        assert_eq!(easy.adapter_name, "EasyConnect");
        let atrust = by_cidr("198.51.100.0/24");
        assert_eq!(atrust.source, SegmentSource::Atrust);
        assert_eq!(atrust.origin, SegmentOrigin::Scan);
        assert_eq!(atrust.adapter_name, "aTrust-VNIC");
        // 界面分组按「来源」给出标签：EasyConnect 网卡标 EasyConnect，aTrust 网卡标 aTrust
        //（与 `ui::pages::segments::source_label` 同口径）。
        assert_eq!(
            crate::ui::pages::segments::source_label(easy.source),
            "EasyConnect"
        );
        assert_eq!(
            crate::ui::pages::segments::source_label(atrust.source),
            "aTrust"
        );
        // 初始未勾选、有效（无探测目标、网卡在线、路由在）→ 标「可达」。
        for state in &snap.segments {
            assert!(!state.segment.shared, "扫描识别后默认不共享");
            assert_eq!(state.reachability, Reachability::Reachable);
            assert_eq!(
                crate::ui::pages::segments::reachability_label(
                    state.segment.origin,
                    state.reachability
                ),
                "可达"
            );
        }
        assert!(s.runtime.endpoint_calls().is_empty(), "扫描不启动端点");
        s.shutdown();
    }

    /// AC-3：aTrust 未登录，系统里只剩一张离线的旧 aTrust 网卡（以及一张没有 IPv4 的同名网卡），
    /// 点扫描后旧网卡上的网段不出现在草稿里；只剩下另一张正常网卡的条目。
    #[test]
    fn acceptance_ac3_offline_old_atrust_adapter_does_not_appear() {
        let adapters = vec![
            sample_adapter(
                "aTrust 旧网卡",
                "Sangfor aTrust VNIC",
                false,
                Some(Ipv4Addr::new(203, 0, 113, 2)),
            ),
            sample_adapter("aTrust 残留无地址", "aTrust Tunnel", true, None),
            sample_adapter(
                "在线网卡",
                "Sample NIC",
                true,
                Some(Ipv4Addr::new(192, 0, 2, 2)),
            ),
        ];
        // 旧网卡在路由表里还留着指向它的非默认路由；路由只读，不应把它带回列表。
        let routes = vec![
            sample_route("aTrust 旧网卡", "203.0.113.0/24", "203.0.113.1"),
            sample_route("aTrust 残留无地址", "198.51.100.0/24", "198.51.100.1"),
            sample_route("在线网卡", "192.0.2.0/24", "192.0.2.1"),
        ];
        let s = SampleService::new(
            "ac3",
            adapters,
            routes,
            Config {
                listen_address: "127.0.0.1".into(),
                ..Default::default()
            },
        );
        let snap = s.scan_and_wait();
        let cidrs: Vec<&str> = snap
            .draft
            .segments
            .iter()
            .map(|item| item.cidr.as_str())
            .collect();
        assert!(
            !cidrs.iter().any(|cidr| cidr.starts_with("203.0.113.")),
            "旧 aTrust 网卡的网段不应出现在草稿里：{cidrs:?}"
        );
        assert!(
            !cidrs.contains(&"198.51.100.0/24"),
            "没有 IPv4 的 aTrust 残留网卡也不应出现：{cidrs:?}"
        );
        assert_eq!(cidrs, vec!["192.0.2.0/24"], "只有在线网卡的网段");
        assert!(
            snap.draft
                .segments
                .iter()
                .all(|item| item.source != SegmentSource::Atrust),
            "不应出现来源为 aTrust 的条目：{:?}",
            snap.draft.segments
        );
        s.shutdown();
    }

    /// AC-4（服务层与纯函数两段）：一张假名「示例隧道工具」的第三方 TUN 网卡被扫描为「其他」，
    /// 界面分组、条目和可达性文字里都不出现该工具的名字；该网卡也不出现在已保存配置里
    /// 作为来源名（来源只有 Other）。连同网卡名本身不进入界面文案，验证界面不依赖它。
    #[test]
    fn acceptance_ac4_other_tun_goes_to_other_without_leaking_tool_name() {
        const TOOL: &str = "TileTunnelTool";
        let adapters = vec![
            sample_adapter(
                "EasyConnect",
                "Sangfor SSL VPN CS Support System VNIC",
                true,
                Some(Ipv4Addr::new(203, 0, 113, 15)),
            ),
            sample_adapter(
                TOOL,
                "Sample TUN virtual adapter",
                true,
                Some(Ipv4Addr::new(192, 0, 2, 3)),
            ),
        ];
        let routes = vec![
            sample_route("EasyConnect", "203.0.113.10/32", "203.0.113.14"),
            sample_route(TOOL, "192.0.2.0/24", "192.0.2.1"),
        ];
        let s = SampleService::new(
            "ac4",
            adapters,
            routes,
            Config {
                listen_address: "127.0.0.1".into(),
                ..Default::default()
            },
        );
        let snap = s.scan_and_wait();
        let tun = snap
            .draft
            .segments
            .iter()
            .find(|item| item.cidr == "192.0.2.0/24")
            .expect("TUN 网段应被列出");
        assert_eq!(tun.source, SegmentSource::Other, "第三方的 TUN 归「其他」");
        assert_eq!(tun.origin, SegmentOrigin::Scan);
        // 界面分组标题、来源徽标、可达性标签与出口提示里不出现工具名。
        let source_label = crate::ui::pages::segments::source_label(tun.source);
        assert_eq!(source_label, "其他");
        let group_title = format!("{source_label}（{}）", 1);
        let reach =
            crate::ui::pages::segments::reachability_label(tun.origin, Reachability::Reachable);
        let exit = crate::ui::pages::segments::exit_label(&tun.exit);
        let hint =
            crate::ui::pages::segments::adapter_exit_hint(&crate::ui::bridge::ExitKind::Adapter);
        for text in [source_label, group_title.as_str(), reach, exit.as_str()] {
            assert!(!text.contains(TOOL), "界面文字泄漏了工具名：{text}");
        }
        assert!(hint.is_none_or(|h| !h.contains(TOOL)));
        // 纯函数层面的来源映射：Other 没有把工具名带进标签或枚举序列化结果。
        let serialized = serde_json::to_string(&tun.source).unwrap();
        assert_eq!(serialized, "\"other\"");
        assert!(!serialized.contains(TOOL));
        // 保存这一份扫描结果后，配置里也不含工具名（网卡名只是系统友好名，不是来源）。
        let tun_position = snap
            .draft
            .segments
            .iter()
            .position(|item| item.cidr == "192.0.2.0/24")
            .expect("TUN 网段应在草稿里");
        s.service
            .save_config(move |next| next.segments[tun_position].shared = true)
            .unwrap()
            .wait()
            .unwrap();
        let saved = serde_json::to_string(&s.service.load_config()).unwrap();
        // 界面显示的「其他」分组标签不来自配置；durable 字段里只有来源 other 与网卡友好名。
        let parsed: Config = serde_json::from_str(&saved).unwrap();
        let entry = parsed
            .segments
            .iter()
            .find(|item| item.cidr == "192.0.2.0/24")
            .unwrap();
        assert_eq!(entry.source, SegmentSource::Other);
        assert_eq!(
            entry.adapter_name, TOOL,
            "网卡友好名仅用于绑定路由，不是界面来源"
        );
        s.shutdown();
    }

    /// AC-5：手动添加一个网段并选一个出口（走网卡出口），保存后出现在列表、标「手动添加」，
    /// 关闭态保存不启动内核；三种出口的保存也都落盘。
    #[test]
    fn acceptance_ac5_manual_segment_selected_exit_shows_as_manual() {
        let (serve, encrypted) = dummy_port();
        let s = SampleService::new(
            "ac5",
            Vec::new(),
            Vec::new(),
            Config {
                listen_address: "127.0.0.1".into(),
                encrypted_port: encrypted,
                serve_port: serve,
                export_auto: true,
                ..Default::default()
            },
        );
        let mut form = crate::ui::bridge::SegmentsForm {
            cidr: "203.0.113.0/24".into(),
            exit: crate::ui::bridge::ExitKind::Adapter,
            adapter: "示例网卡".into(),
            ..Default::default()
        };
        let draft = s.service.draft_config();
        let segment = crate::ui::bridge::validate_manual(&form, &draft).expect("手动表单应通过");
        assert_eq!(segment.origin, SegmentOrigin::Manual);
        assert_eq!(segment.source, SegmentSource::Manual);
        s.service
            .save_config(move |config| config.segments.push(segment.clone()))
            .unwrap()
            .wait()
            .unwrap();
        let snap = s.service.snapshot();
        let saved = snap
            .config
            .segments
            .iter()
            .find(|item| item.cidr == "203.0.113.0/24")
            .expect("保存后应出现在列表");
        assert_eq!(saved.origin, SegmentOrigin::Manual);
        assert_eq!(
            crate::ui::pages::segments::source_label(saved.source),
            "手动添加"
        );
        assert_eq!(
            saved.exit,
            Exit::Adapter {
                name: "示例网卡".into()
            }
        );
        // 状态档里也有这条，来源为手动、标为未探测。
        let state = snap
            .segments
            .iter()
            .find(|st| st.segment.cidr == "203.0.113.0/24")
            .unwrap();
        assert_eq!(state.segment.source, SegmentSource::Manual);
        assert_eq!(state.reachability, Reachability::Unprobed);
        assert!(s.runtime.endpoint_calls().is_empty(), "关闭态保存不启动");
        // 另外两种出口也能经表单构造并保存。
        form.cidr = "198.51.100.0/24".into();
        form.exit = crate::ui::bridge::ExitKind::Proxy;
        form.proxy_proto = ProxyProto::Socks5;
        form.proxy_port = "1080".into();
        let proxy = form.build().unwrap();
        form.cidr = "192.0.2.0/24".into();
        form.exit = crate::ui::bridge::ExitKind::System;
        let system = form.build().unwrap();
        s.service
            .save_config(move |config| {
                config.segments.push(proxy);
                config.segments.push(system);
            })
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(s.service.load_config().segments.len(), 3);
        s.shutdown();
    }

    /// AC-5a（服务层）：手动添加一个不可达网段（没有在线网卡、没有路由），开启共享后照常
    /// 进入生效网段集合并被内核收到（apply 调用里含它），不被拦截。
    #[test]
    fn acceptance_ac5a_unreachable_manual_segment_is_still_applied() {
        let (serve, encrypted) = dummy_port();
        let mut manual = manual_segment("203.0.113.0/24", true);
        manual.exit = Exit::System;
        let s = SampleService::new(
            "ac5a",
            Vec::new(),
            Vec::new(),
            Config {
                enabled: true,
                listen_address: "127.0.0.1".into(),
                encrypted_port: encrypted,
                serve_port: serve,
                export_auto: true,
                segments: vec![manual],
                ..Default::default()
            },
        );
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        let snap = s.service.snapshot();
        let state = &snap.segments[0];
        assert_eq!(state.reachability, Reachability::Unprobed);
        assert_eq!(snap.active_count, 1, "手填网段不可达也不被拦截");
        let applied = lock(&s.runtime.kernel_state).apply_calls.clone();
        assert!(
            applied
                .iter()
                .any(|segments| segments.iter().any(|item| item.cidr == "203.0.113.0/24")),
            "内核 apply 应收到该手填网段：{applied:?}"
        );
        // 负责人 2026-12-28 拍板「AC-5a 文案选 A」（决定清单第 25 条）：没探测过的手填条目
        // 标注需求原文「未探测到连通」。扫描条目没探测过仍标「未探测」，不在此处断言。
        let label = crate::ui::pages::segments::reachability_label(
            SegmentOrigin::Manual,
            state.reachability,
        );
        assert_eq!(
            label, "未探测到连通",
            "AC-5a：没探测过的手填条目，界面文案应与需求原文一致"
        );
        s.shutdown();
    }

    /// AC-5b（服务层）：扫描识别出的 aTrust 网段在线时已勾选并处于共享运行中；随后网卡掉线、
    /// 路由消失。断言：快照里该条目标为 Unreachable、界面文字为「失效」；共享中不再包含它；
    /// 内核/端点收到的生效集合里也没有它；另一条仍在线的网段照常保留。
    #[test]
    fn acceptance_ac5b_unreachable_scanned_segment_marked_invalid_and_not_delivered() {
        let (serve, encrypted) = dummy_port();
        let (mut adapters, mut routes) = two_nic_system();
        // 再补一张一直可用的 EasyConnect 网卡，作为「其它网段照常」的对照。
        let base = Config {
            enabled: false,
            listen_address: "127.0.0.1".into(),
            encrypted_port: encrypted,
            serve_port: serve,
            export_auto: true,
            rules_interval_sec: 60,
            segments: Vec::new(),
            ..Default::default()
        };
        let s = SampleService::new("ac5b", adapters.clone(), routes.clone(), base);
        let snap = s.scan_and_wait();
        let atrust_idx = snap
            .draft
            .segments
            .iter()
            .position(|item| item.cidr == "198.51.100.0/24")
            .unwrap();
        let easy_idx = snap
            .draft
            .segments
            .iter()
            .position(|item| item.cidr == "203.0.113.10/32")
            .unwrap();
        s.service
            .save_config(move |config| {
                config.segments[atrust_idx].shared = true;
                config.segments[easy_idx].shared = true;
            })
            .unwrap()
            .wait()
            .unwrap();
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        let on = s.service.snapshot();
        assert_eq!(on.active_count, 2, "初始两个网段都应生效");
        assert!(
            on.segments
                .iter()
                .all(|st| st.reachability == Reachability::Reachable)
        );
        // 断开 aTrust：网卡下线，它的路由消失。
        adapters[1].status_up = false;
        routes.retain(|route| route.interface_alias != "aTrust-VNIC");
        s.deps.set(adapters, routes);
        let applies_before_scan = lock(&s.runtime.kernel_state).apply_calls.len();
        // 点「重新扫描」：在运行中触发热加载。用轮询快照而不是 Task::wait()——界面本身就是轮询
        // 快照、不等 Task；时钟用 `Instant` 的固定上限，卡在哪一步能看见。
        s.service.scan();
        let deadline = Instant::now() + Duration::from_secs(5);
        let after = loop {
            let snap = s.service.snapshot();
            if snap.phase.is_on() && snap.notice.as_deref().unwrap_or("").starts_with("扫描完成")
            {
                break snap;
            }
            assert!(Instant::now() < deadline, "等待重新扫描完成超时：{snap:?}");
            std::thread::sleep(Duration::from_millis(10));
        };
        // 勾选过共享的扫描条目在网卡离开扫描结果后仍保留在草稿里（`app::segments::merge_scan`），
        // `refresh_from_draft` 按网卡与路由把它算成失效。
        // 注意：不要在同一条语句里两次 `lock(&s.runtime.kernel_state)`——标准互斥锁不可重入，
        // 参数里的临时锁会活到语句结束，第二次加锁就是测试线程把自己锁死。
        match after
            .segments
            .iter()
            .find(|st| st.segment.cidr == "198.51.100.0/24")
        {
            Some(atrust_state) => {
                assert_eq!(
                    atrust_state.reachability,
                    Reachability::Unreachable,
                    "断开的 aTrust 网段应标为失效"
                );
                assert_eq!(
                    crate::ui::pages::segments::reachability_label(
                        atrust_state.segment.origin,
                        atrust_state.reachability
                    ),
                    "失效"
                );
            }
            None => {
                panic!(
                    "AC-5b 失败：断开的 aTrust 网段被移出列表而非标为「失效」；剩余网段：{:?}",
                    after
                        .segments
                        .iter()
                        .map(|st| (&st.segment.cidr, st.reachability))
                        .collect::<Vec<_>>()
                );
            }
        }
        let easy_state = after
            .segments
            .iter()
            .find(|st| st.segment.cidr == "203.0.113.10/32")
            .unwrap();
        assert_eq!(
            easy_state.reachability,
            Reachability::Reachable,
            "其它网段照常"
        );
        // 重新扫描后内核必须又收到一次热加载：`apply_calls` 的**最后一次**不含断开的 aTrust 网段、
        // 仍含另一个网段。开启时的第 0 次 apply 里含 aTrust 是断开前的正确状态，不算失败。
        let apply_calls = lock(&s.runtime.kernel_state).apply_calls.clone();
        assert!(
            apply_calls.len() > applies_before_scan,
            "AC-5b：重新扫描后内核没有再收到一次热加载（apply_calls 仍为 {} 次）",
            apply_calls.len()
        );
        let last_applied = apply_calls.last().expect("至少有开启时的一次 apply");
        assert!(
            !last_applied
                .iter()
                .any(|item| item.cidr == "198.51.100.0/24"),
            "AC-5b：重新扫描后的最后一次内核生效集合仍含断开的 aTrust 网段：{last_applied:?}"
        );
        assert!(
            last_applied
                .iter()
                .any(|item| item.cidr == "203.0.113.10/32"),
            "AC-5b：重新扫描后的最后一次内核生效集合丢了其它网段：{last_applied:?}"
        );
        s.shutdown();
    }

    /// AC-5c（服务层）：失效的扫描网段在网卡恢复后可经「重新扫描」（界面的重新探测）回到有效，
    /// 而不需要重启共享。
    #[test]
    fn acceptance_ac5c_redetect_revalidates_unreachable_scan_segment() {
        let (serve, encrypted) = dummy_port();
        let (mut adapters, routes) = two_nic_system();
        let base = Config {
            enabled: false,
            listen_address: "127.0.0.1".into(),
            encrypted_port: encrypted,
            serve_port: serve,
            export_auto: true,
            rules_interval_sec: 60,
            segments: Vec::new(),
            ..Default::default()
        };
        let s = SampleService::new("ac5c", adapters.clone(), routes.clone(), base);
        let snap = s.scan_and_wait();
        let atrust_idx = snap
            .draft
            .segments
            .iter()
            .position(|item| item.cidr == "198.51.100.0/24")
            .unwrap();
        s.service
            .save_config(move |config| config.segments[atrust_idx].shared = true)
            .unwrap()
            .wait()
            .unwrap();
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        // 先让 aTrust 离线并重新扫描。
        adapters[1].status_up = false;
        s.deps.set(
            adapters.clone(),
            routes
                .iter()
                .filter(|r| r.interface_alias != "aTrust-VNIC")
                .cloned()
                .collect(),
        );
        let off = s.scan_and_wait();
        eprintln!(
            "AC-5c 前置：断线后草稿 {:?}；快照状态 {:?}",
            off.draft
                .segments
                .iter()
                .map(|i| &i.cidr)
                .collect::<Vec<_>>(),
            off.segments
                .iter()
                .map(|st| (&st.segment.cidr, st.reachability))
                .collect::<Vec<_>>()
        );
        // AC-5c 的前置步骤：断开的 aTrust 条目应从「可达」变为「失效」并留在列表里，
        // 之后才能谈「重新探测恢复可达」。若本次扫描把它从草稿里移除了，恢复也就无从谈起。
        match off
            .segments
            .iter()
            .find(|st| st.segment.cidr == "198.51.100.0/24")
        {
            Some(state) => {
                assert_eq!(
                    state.reachability,
                    Reachability::Unreachable,
                    "断开的 aTrust 网段在重新扫描后应标为失效"
                );
            }
            None => panic!(
                "AC-5c 失败：断开的 aTrust 网段被移出列表（不是标为失效），点「重新探测」无法把它恢复；\
                 当前草稿网段：{:?}",
                off.draft
                    .segments
                    .iter()
                    .map(|item| &item.cidr)
                    .collect::<Vec<_>>()
            ),
        }
        // 网卡恢复：网卡在线、路由回来，重新扫描。
        adapters[1].status_up = true;
        s.deps.set(adapters, routes);
        let back = s.scan_and_wait();
        eprintln!(
            "AC-5c 恢复后：快照状态 {:?}；保存配置 {:?}",
            back.segments
                .iter()
                .map(|st| (&st.segment.cidr, st.reachability))
                .collect::<Vec<_>>(),
            back.config
                .segments
                .iter()
                .map(|s| (&s.cidr, s.shared))
                .collect::<Vec<_>>()
        );
        // 共享勾选必须在「断线→恢复」两步之间保留：否则恢复后虽然有可达条目，但已不是
        // 共享状态（需重新勾选），AC-5c 的「恢复访问」就不成立。若这里丢失，按失败明确报告。
        if let Some(lost) = back
            .config
            .segments
            .iter()
            .find(|item| item.cidr == "198.51.100.0/24" && !item.shared)
        {
            panic!(
                "AC-5c 失败：恢复可达后 aTrust 网段的共享勾选被清掉（{} shared=false），\
                 不会随恢复自动恢复下发；恢复后配置：{:?}",
                lost.cidr,
                back.config
                    .segments
                    .iter()
                    .map(|s| (&s.cidr, s.shared))
                    .collect::<Vec<_>>()
            );
        }
        let state = back
            .segments
            .iter()
            .find(|st| st.segment.cidr == "198.51.100.0/24")
            .unwrap();
        assert_eq!(
            state.reachability,
            Reachability::Reachable,
            "恢复可达后应回到可达"
        );
        assert_eq!(
            crate::ui::pages::segments::reachability_label(
                state.segment.origin,
                state.reachability
            ),
            "可达"
        );
        assert!(
            back.config
                .segments
                .iter()
                .any(|item| item.cidr == "198.51.100.0/24" && item.shared),
            "勾选在恢复后保留"
        );
        // 恢复后重新下发：内核最近一次生效集合里必须又包含这个 aTrust 网段。
        let applied = lock(&s.runtime.kernel_state).apply_calls.clone();
        let last = applied.last().expect("恢复扫描应触发一次热加载");
        assert!(
            last.iter().any(|item| item.cidr == "198.51.100.0/24"),
            "AC-5c：恢复可达后内核生效集合应重新包含 aTrust 网段：{last:?}"
        );
        s.shutdown();
    }

    /// AC-6、AC-7（服务层）：运行中取消勾选一个网段 → 热加载不再含它、其它网段保留；
    /// 重新勾选 → 再次热加载包含它，且不需要重启对端。
    #[test]
    fn acceptance_ac6_ac7_uncheck_and_recheck_hot_reloads_segments() {
        let (serve, encrypted) = dummy_port();
        let mut first = manual_segment("192.0.2.0/24", true);
        first.exit = Exit::System;
        let mut second = manual_segment("198.51.100.0/24", true);
        second.exit = Exit::System;
        let s = SampleService::new(
            "ac6-ac7",
            Vec::new(),
            Vec::new(),
            Config {
                enabled: true,
                listen_address: "127.0.0.1".into(),
                encrypted_port: encrypted,
                serve_port: serve,
                export_auto: true,
                rules_interval_sec: 60,
                segments: vec![first, second],
                ..Default::default()
            },
        );
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        let clear_apply = |s: &SampleService| lock(&s.runtime.kernel_state).apply_calls.clear();
        // 取消勾选第一个网段。
        clear_apply(&s);
        s.service
            .save_config(|config| config.segments[0].shared = false)
            .unwrap()
            .wait()
            .unwrap();
        let after_off = lock(&s.runtime.kernel_state).apply_calls.clone();
        let last_off = after_off.last().expect("取消勾选应触发一次热加载");
        let cidrs: Vec<&str> = last_off.iter().map(|item| item.cidr.as_str()).collect();
        assert!(
            !cidrs.contains(&"192.0.2.0/24"),
            "取消的网段不应再下发：{cidrs:?}"
        );
        assert!(
            cidrs.contains(&"198.51.100.0/24"),
            "其它网段照常：{cidrs:?}"
        );
        assert!(s.service.snapshot().phase == Phase::On, "仍保持开启");
        // 重新勾选。
        clear_apply(&s);
        s.service
            .save_config(|config| config.segments[0].shared = true)
            .unwrap()
            .wait()
            .unwrap();
        let after_on = lock(&s.runtime.kernel_state).apply_calls.clone();
        let last_on = after_on.last().expect("重新勾选应触发一次热加载");
        let cidrs: Vec<&str> = last_on.iter().map(|item| item.cidr.as_str()).collect();
        assert!(
            cidrs.contains(&"192.0.2.0/24"),
            "重新勾选后应恢复下发：{cidrs:?}"
        );
        assert!(
            cidrs.contains(&"198.51.100.0/24"),
            "其它网段照常：{cidrs:?}"
        );
        assert_eq!(
            lock(&s.runtime.kernel_state).start_calls,
            1,
            "整个过程没有重启内核"
        );
        s.shutdown();
    }

    /// AC-8、AC-9（服务层）：关闭总开关 → 阶段到 Off、端点端口清空、内核 stop 被调用；
    /// 重新打开 → 再次 On，内核只多启动一次。
    #[test]
    fn acceptance_ac8_ac9_power_toggle_stops_and_restarts_runtime() {
        let (serve, encrypted) = dummy_port();
        let s = SampleService::new(
            "ac8-ac9",
            Vec::new(),
            Vec::new(),
            Config {
                enabled: true,
                listen_address: "127.0.0.1".into(),
                encrypted_port: encrypted,
                serve_port: serve,
                export_auto: true,
                rules_interval_sec: 60,
                segments: vec![manual_segment("192.0.2.0/24", true)],
                ..Default::default()
            },
        );
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        let started = lock(&s.runtime.kernel_state).start_calls;
        let stopped_before = lock(&s.runtime.kernel_state).stop_calls;
        s.service.stop().unwrap();
        s.wait_phase(|phase| *phase == Phase::Off);
        let off = s.service.snapshot();
        assert_eq!(off.phase, Phase::Off);
        assert_eq!(off.serve_port, None, "关闭后端点端口清空");
        assert_eq!(
            lock(&s.runtime.kernel_state).stop_calls,
            stopped_before + 1,
            "关闭应停止内核一次"
        );
        s.service.start().unwrap();
        s.wait_phase(|phase| *phase == Phase::On);
        let on = s.service.snapshot();
        assert_eq!(on.phase, Phase::On);
        assert!(on.serve_port.is_some(), "重新打开后端点重新发布");
        assert_eq!(lock(&s.runtime.kernel_state).start_calls, started + 1);
        s.shutdown();
    }
}
