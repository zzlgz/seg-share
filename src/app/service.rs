//! 服务线程：只从队列接收动作串行执行；启停、保存、扫描、重置和退出都在这里完成。
//!
//! 启停顺序与事件意图参考上游项目的 `lan_share/mod.rs`（GPL-3.0）：扫描、
//! 启停、热加载、令牌重置、导出和实时端点。本层重写，不搬 Tauri 命令层。
//!
//! 所有可能阻塞的操作（读凭据、读系统、启停内核与端点、写盘）都在本线程执行。内核与
//! 端点都从注入的 `RuntimeDeps` 创建：真实实现是 `share::kernel` 与 `share::endpoint`，
//! 单元测试使用假实现，从而在没有真实内核时也能断言每一步调用。

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::{Receiver, Sender};

use crate::log::EventKind;
use crate::share::config::{self, Config};
use crate::share::kernel::KernelOptions;

use super::flow::{Job, ResetKind, Runtime, SharedContext, State, WorkerSignal};
use super::runtime::lock;
use super::segments;
use super::state::{CredentialSlot, Phase, ServiceSnapshot};

/// 服务线程主循环。
///
/// 进入循环前先订阅网卡变化（决定 24：网卡变化时自动刷新列表）。订阅由本线程长期持有，
/// 线程退出时自动退订。通知监听线程只往本线程发 `Rescan`，扫描仍在这里串行执行——
/// 不会和启停、保存交错。订阅失败不算致命：只是没有自动刷新，记一条日志。
pub(super) fn run(
    receiver: Receiver<WorkerSignal>,
    context: SharedContext,
    connector: std::sync::Arc<dyn super::probe::Connector>,
    own_sender: Sender<WorkerSignal>,
) {
    let mut worker = Worker {
        context,
        runtime: None,
        connector,
        net_watch: None,
        monitor: super::monitor::Monitor::new(),
        monitor_cidrs: Vec::new(),
    };
    // 启动后自动扫描一次，扫描完成后会跟着探一次。
    //
    // 否则每次启动都是一张空列表，用户得自己点「重新扫描」；填了探测目标的条目也会一直
    // 显示「未探测」，直到他去点扫描或开一下共享。走 `Rescan` 这条路和网卡变化后的
    // 自动刷新是同一个处理：只刷新草稿、不写盘，用户勾过的条目保留；共享开着且生效集合
    // 因此变了时顺带热加载（见 `scan_inner`）。
    // 发完再进循环：信号已经在队列里，`recv` 第一轮就会取到它。
    let _ = own_sender.send(WorkerSignal::Rescan);
    worker.start_net_watch(own_sender);
    while let Ok(signal) = receiver.recv() {
        match signal {
            WorkerSignal::Start => worker.start_one(),
            WorkerSignal::Job => worker.drain_jobs(),
            WorkerSignal::Stop => worker.stop_one(),
            WorkerSignal::Probe => worker.probe_once(),
            WorkerSignal::Rescan => worker.rescan_on_network_change(),
            WorkerSignal::Poll => worker.poll_connections(),
        }
    }
    // 通道断开（最后一个 AppService 被丢弃）时兜底：停止自己拥有的内核与端点。
    worker.publish_off();
    worker.notify_wake();
}

/// 服务线程拥有的工作对象。
struct Worker {
    context: SharedContext,
    runtime: Option<Runtime>,
    connector: std::sync::Arc<dyn super::probe::Connector>,
    /// 网卡变化订阅；存活到服务线程退出。`None` 表示订阅失败，没有自动刷新。
    net_watch: Option<crate::net::watch::NetWatch>,
    /// 监控页的差分状态机：上一拍、已消失连接的累计、首拍前基线。只在内存里。
    monitor: super::monitor::Monitor,
    /// 上次重置监控时用的共享网段；变了就重置累计，否则各网段的历史会对不上。
    monitor_cidrs: Vec<String>,
}

impl Worker {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.context.state.0)
    }

    fn log_kind(&self, kind: EventKind, message: &str) {
        let _ = self.context.log.note(kind, message);
    }

    fn notify_wake(&self) {
        let wake = self.lock_state().wake.clone();
        if let Some(wake) = wake {
            wake();
        }
        self.context.state.1.notify_all();
    }

    /// 订阅网卡变化。通知监听线程只投递 `Rescan`，不读网卡、不扫描。
    fn start_net_watch(&mut self, forwarder: Sender<WorkerSignal>) {
        let watch = crate::net::watch::NetWatch::new(Box::new(move || {
            let _ = forwarder.send(WorkerSignal::Rescan);
        }));
        match watch {
            Ok(watch) => self.net_watch = Some(watch),
            Err(error) => self.log_kind(
                EventKind::Error,
                &format!("订阅网卡变化失败，网卡变化后需要手动点「重新扫描」：{error}"),
            ),
        }
    }

    fn publish_live(&self, live: &LiveValues) {
        let control = lock(&self.context.control);
        {
            let mut view = control.lock_live();
            view.publish(
                &live.config,
                &live.active,
                &live.key,
                &live.rules_token,
                &live.profile_token,
                live.port,
            );
        }
        control.wait.notify_all();
    }

    fn clear_live(&self) {
        let control = lock(&self.context.control);
        {
            let mut view = control.lock_live();
            view.clear();
        }
        control.wait.notify_all();
    }

    /// 清空发布值并让端点立即失效，然后停止端点与内核。
    fn stop_runtime(&mut self) {
        self.clear_live();
        if let Some(mut runtime) = self.runtime.take() {
            runtime.endpoint.take();
            let _ = runtime.kernel.stop();
        }
    }

    fn provider(&self) -> super::runtime::RenderHolder {
        let control = lock(&self.context.control);
        let live = std::sync::Arc::clone(&control.live);
        let wait = std::sync::Arc::clone(&control.wait);
        drop(control);
        super::runtime::RenderHolder {
            live,
            wait,
            log: std::sync::Arc::clone(&self.context.log),
        }
    }

    /// 创建并启动内核，再启动端点。失败时撤销已经启动的部分并返回错误。
    fn start_runtime(&mut self, config: Config) -> Result<u16, String> {
        let address: Ipv4Addr = config.listen_address.parse().map_err(|_| {
            format!(
                "监听地址「{}」不是合法的 IPv4 地址，请重新选择",
                config.listen_address
            )
        })?;
        let listen = SocketAddr::from((address, config.encrypted_port));
        // 先确认两个端口都能绑，再去启动内核和端点。否则端口被别的程序占着时，
        // 用户看到的是内核起来之后端点报的系统错误码，而不是一句能照着做的提示。
        crate::share::kernel::Kernel::ports_free(listen, config.serve_port)
            .map_err(|error| format!("{error}。请关闭占用端口的程序，或在共享页换一个端口"))?;
        let controller_port = crate::share::kernel::Kernel::free_loopback_port()?;
        let controller = SocketAddr::from((Ipv4Addr::LOCALHOST, controller_port));
        let key = self.context.deps.key()?;
        let profile_token = self.context.deps.profile_token()?;
        let rules_token = self.context.deps.rules_token()?;
        let options = KernelOptions {
            exe: self.context.paths.mihomo.clone(),
            work_dir: self.context.paths.kernel_dir.clone(),
            listen,
            serve_port: config.serve_port,
            controller,
            secret: crate::share::kernel::Kernel::generate_secret(),
            ss_password: key.clone(),
        };
        let active = {
            let mut state = self.lock_state();
            state.config = config.clone();
            state.staged = config.clone();
            state.refresh_for(&config);
            state.active.clone()
        };
        // 先发布“端点尚未就绪”：端点读到端口 0 会拒绝，而不是读到上一份配置。
        self.publish_live(&LiveValues {
            config: config.clone(),
            active: active.clone(),
            key: key.clone(),
            rules_token: rules_token.clone(),
            profile_token: profile_token.clone(),
            port: 0,
        });
        let mut kernel = match self.context.runtime_deps.kernel_factory().create(options) {
            Ok(kernel) => kernel,
            Err(error) => {
                self.clear_live();
                return Err(format!("创建内核失败：{error}"));
            }
        };
        if let Err(error) = kernel
            .start()
            .and_then(|()| kernel.apply(active.clone()))
            .and_then(|()| kernel.verify_loaded_rules().map(|_| ()))
        {
            // 启动、应用或读回任一步失败：停掉已经启动的内核并清空发布值。
            let _ = kernel.stop();
            self.clear_live();
            return Err(error);
        }
        match self.context.runtime_deps.endpoint_factory().serve(
            address,
            config.serve_port,
            profile_token.clone(),
            rules_token.clone(),
            std::sync::Arc::new(self.provider()),
        ) {
            Ok((endpoint, port)) => {
                self.publish_live(&LiveValues {
                    config: config.clone(),
                    active,
                    key,
                    rules_token,
                    profile_token,
                    port,
                });
                self.runtime = Some(Runtime {
                    kernel,
                    endpoint: Some(endpoint),
                    port,
                });
                Ok(port)
            }
            Err(error) => {
                // 端点启动失败：内核已经起来，必须停掉并清空发布值，不留半截状态。
                let _ = kernel.stop();
                self.clear_live();
                Err(format!("规则端点启动失败：{error}"))
            }
        }
    }

    /// 启动一次：把已保存的配置交给运行时启动，未保存的草稿不参与启动。
    fn start_one(&mut self) {
        if self.runtime.is_some() {
            let mut state = self.lock_state();
            state.phase = Phase::On;
            state.starting = false;
            state.stop_requested = false;
            return;
        }
        // 开启之前先按已保存配置做一次主动探测；结果并入后，start_runtime 读到的是探测
        // 决定的生效网段。默认档或没有目标的条目在此零发包。
        self.probe_once();
        let config = {
            let mut state = self.lock_state();
            state.starting = false;
            let config = state.config.clone();
            state.staged = config.clone();
            state.refresh_for(&config);
            config
        };
        match self.start_runtime(config) {
            Ok(port) => {
                let encrypted_port = {
                    let mut state = self.lock_state();
                    state.phase = Phase::On;
                    state.port = Some(port);
                    state.last_error = None;
                    state.starting = false;
                    state.stop_requested = false;
                    state.notice = Some("共享已开启".to_owned());
                    state.config.encrypted_port
                };
                self.log_kind(
                    EventKind::Started,
                    &format!("共享已开启，入口端口 {encrypted_port}，端点端口 {port}"),
                );
                self.notify_wake();
            }
            Err(error) => self.fail_start(error),
        }
    }

    /// 启动失败：不留半截状态，清空运行对象、端口与发布值，阶段记为 Error。
    fn fail_start(&mut self, error: String) {
        self.stop_runtime();
        self.log_kind(EventKind::Error, &format!("启动失败：{error}"));
        {
            let mut state = self.lock_state();
            let label = format!("当前未监听；{error}");
            state.last_error = Some(error);
            state.phase = Phase::Error(label.clone());
            state.notice = Some(label);
            state.port = None;
            state.starting = false;
            state.stop_requested = false;
            state.staged = state.config.clone();
            state.refresh_from_draft();
        }
        self.notify_wake();
    }

    /// 关闭一次：设置 Stopping、停止端点与内核、对账端口、恢复已保存配置，最终回到 Off。
    fn stop_one(&mut self) {
        {
            let mut state = self.lock_state();
            state.phase = Phase::Stopping;
            state.stop_requested = true;
            state.starting = false;
            state.notice = Some("正在关闭共享".to_owned());
        }
        self.stop_runtime();
        {
            let mut state = self.lock_state();
            state.port = None;
            state.staged = state.config.clone();
            state.refresh_from_draft();
        }
        let reconcile_result = self.reconcile();
        let restart = {
            let mut state = self.lock_state();
            state.starting = false;
            state.stop_requested = false;
            state.port = None;
            let restart = state.restart_requested && !state.shutdown;
            state.restart_requested = false;
            if restart {
                // 关闭收尾时发现用户在关闭期间又点了开启：把阶段切到 Starting 并立刻重新开启，
                // 不让 Off 闪一下再开始（下一个信号就是这次 Start）。
                state.starting = true;
                state.phase = Phase::Starting;
                state.notice = Some("正在重新开启共享".to_owned());
            } else {
                match &reconcile_result {
                    Ok(()) => {
                        state.phase = Phase::Off;
                        state.last_error = None;
                        state.notice = Some("共享已关闭".to_owned());
                    }
                    Err(error) => {
                        let label = format!("关闭收尾发现问题：{error}");
                        state.last_error = Some(error.clone());
                        state.phase = Phase::Error(label.clone());
                        state.notice = Some(label);
                    }
                }
            }
            restart
        };
        self.log_kind(EventKind::Stopped, "共享已关闭");
        if reconcile_result.is_err() {
            self.log_kind(EventKind::Error, "关闭后检查端口或遗留内核失败");
        }
        if restart {
            // 关闭已经彻底收尾（stop_requested 已清、phase 已是 Starting）：接着开启。
            self.start_one();
        } else {
            self.notify_wake();
        }
    }

    /// 退出路径：停掉自己的运行对象、对账端口，阶段置 Off 并写退出日志。
    fn publish_off(&mut self) {
        self.stop_runtime();
        let reconcile_result = self.reconcile();
        {
            let mut state = self.lock_state();
            state.phase = Phase::Off;
            state.port = None;
            state.starting = false;
            state.stop_requested = false;
            state.restart_requested = false;
            state.shutdown = true;
            state.staged = state.config.clone();
            state.refresh_from_draft();
            match &reconcile_result {
                Ok(()) => {
                    state.last_error = None;
                    state.notice = Some("共享服务已退出".to_owned());
                }
                Err(error) => {
                    state.last_error = Some(error.clone());
                    state.notice = Some(format!("退出收尾发现问题：{error}"));
                }
            }
        }
        self.log_kind(EventKind::Stopped, "共享已关闭");
        self.log_kind(EventKind::Exited, "程序共享服务已退出");
    }

    /// 对账：清掉本服务工作目录里可能残留的内核，并确认入口与端点端口空闲。
    fn reconcile(&self) -> Result<(), String> {
        let (address, encrypted_port, serve_port) = {
            let state = self.lock_state();
            (
                state
                    .config
                    .listen_address
                    .parse::<Ipv4Addr>()
                    .unwrap_or(Ipv4Addr::LOCALHOST),
                state.config.encrypted_port,
                state.config.serve_port,
            )
        };
        let options = KernelOptions {
            exe: self.context.paths.mihomo.clone(),
            work_dir: self.context.paths.kernel_dir.clone(),
            listen: SocketAddr::from((address, encrypted_port)),
            serve_port,
            controller: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            secret: "reconcile-at-rest".to_owned(),
            ss_password: String::new(),
        };
        self.context.runtime_deps.reconcile(&options)
    }

    /// 处理一个排队任务。
    fn drain_jobs(&mut self) {
        let job = self.lock_state().jobs.pop_front();
        let Some(job) = job else {
            return;
        };
        match job {
            Job::Logs(writer, destination) => {
                let result = self
                    .context
                    .log
                    .export(&destination)
                    .map_err(|error| format!("导出流水失败（{error}）"));
                writer.finish(result);
            }
            Job::Save(writer, config) => {
                let result = self.save_inner(config);
                writer.finish(result);
            }
            Job::Scan(writer) => {
                let result = self.scan_inner();
                writer.finish(result);
            }
            Job::Reset(writer, kind, was_running) => {
                let result = self.reset_inner(kind, was_running);
                writer.finish(result);
            }
        }
        self.notify_wake();
    }

    /// 网卡、地址或路由变了：重新扫描一遍草稿。
    ///
    /// 和用户点「重新扫描」走同一个 `scan_inner`，所以约定相同——**只刷新草稿，不写盘**，
    /// 用户勾过的条目按「CIDR + 来源 + 网卡名」保留勾选：网卡消失后，没勾选的扫描条目被移除，
    /// 勾选过的留着标「失效」。共享开着且生效集合因此变了时，`scan_inner` 会热加载内核并
    /// 重新发布给端点。没有人在等结果，不需要 `Task`。
    fn rescan_on_network_change(&mut self) {
        let _ = self.scan_inner();
    }

    /// 监控页取一拍：向内核控制接口取连接快照，按当前共享网段归并，写进 `State.monitor`。
    ///
    /// 只在界面线程发出 `Poll` 时执行——也就是监控页可见且窗口可见的时候。其余时间不取。
    /// 共享网段变了就重置累计（`reset_with`），否则按上一拍差分出速率。
    fn poll_connections(&mut self) {
        let cidrs: Vec<String> = {
            let state = self.lock_state();
            state
                .active
                .iter()
                .map(|segment| segment.cidr.clone())
                .collect()
        };
        // 共享网段变了（用户勾选、扫描刷新）：累计要从头算，否则新网段会背上旧数字。
        if cidrs != self.monitor_cidrs {
            self.monitor_cidrs = cidrs.clone();
            self.monitor.reset_with(cidrs.iter().map(String::as_str));
        }
        let Some(runtime) = self.runtime.as_ref() else {
            // 共享没开：没有连接可看，但「按网段」表仍要列出每个网段（全零），页面上好对照。
            self.lock_state().monitor = self.monitor.reset_with(cidrs.iter().map(String::as_str));
            return;
        };
        let view = match runtime.kernel.connections() {
            Ok(snapshot) => self.monitor.ingest(&snapshot, std::time::Instant::now()),
            Err(error) => self.monitor.fail(error),
        };
        self.lock_state().monitor = view;
    }

    /// 保存并应用配置。
    ///
    /// - 静态校验失败：不写盘、不改变运行态，返回错误。
    /// - 写盘失败：不改变已保存配置和运行态，返回错误。
    /// - 运行中应用失败：停掉内核与端点，已保存的配置保留为新值，状态记为 `Error`，
    ///   旧内核不再运行。说明里明确“旧运行状态未保留”。
    /// - 未运行时只更新已保存配置。
    fn save_inner(&mut self, next: Config) -> Result<(), String> {
        config::validate(&next).map_err(|errors| errors.join("；"))?;
        write_atomic_config(&self.context.paths.config_file, &next)?;
        let was_running = self.runtime.is_some();
        if !was_running {
            self.persist_offline_after_write(next)
        } else {
            self.persist_running_after_write(next)
        }
    }

    /// 未运行时保存收尾：先更新配置，再用主动探测（如启用）重新融合状态并写流水。
    fn persist_offline_after_write(&mut self, next: Config) -> Result<(), String> {
        {
            let mut state = self.lock_state();
            state.config = next.clone();
            state.staged = next.clone();
            state.refresh_from_draft();
        }
        self.publish_probe_after_save(&next);
        {
            let mut state = self.lock_state();
            state.notice = Some("配置已保存".to_owned());
            state.last_error = None;
        }
        let active_count = self.lock_state().active.len();
        self.log_kind(
            EventKind::SegmentsChanged,
            &format!("已应用网段配置，生效 {active_count} 项"),
        );
        Ok(())
    }

    fn persist_running_after_write(&mut self, next: Config) -> Result<(), String> {
        {
            let mut state = self.lock_state();
            state.config = next.clone();
            state.staged = next.clone();
        }
        self.publish_probe_after_save(&next);
        let active = self.lock_state().active.clone();
        match self.apply_running(&next, &active) {
            Ok(port) => {
                let active_count = {
                    let mut state = self.lock_state();
                    state.phase = Phase::On;
                    state.port = Some(port);
                    state.last_error = None;
                    state.notice = Some("网段已应用".to_owned());
                    state.active.len()
                };
                self.log_kind(
                    EventKind::SegmentsChanged,
                    &format!("已应用网段配置，生效 {active_count} 项"),
                );
                Ok(())
            }
            Err(error) => {
                // 配置已经写盘，但运行对象必须停止：不能留下半截热加载状态。
                self.stop_runtime();
                let label = format!("配置已保存，但新的设置未能应用到内核；{error}");
                let hint = format!("{label}。旧运行状态未保留，当前未监听。");
                self.log_kind(EventKind::Error, &format!("网段应用失败：{error}"));
                {
                    let mut state = self.lock_state();
                    state.phase = Phase::Error(hint.clone());
                    state.last_error = Some(hint.clone());
                    state.notice = Some(hint.clone());
                    state.port = None;
                    state.starting = false;
                    state.staged = state.config.clone();
                    state.refresh_from_draft();
                }
                Err(hint)
            }
        }
    }

    /// 保存后（开关或探测目标可能刚改过）按新配置做一次主动探测并并入状态。
    /// 开关关闭时零发包，只把状态恢复为默认档；启用时按新目标串行探测。
    fn publish_probe_after_save(&mut self, next: &Config) {
        self.probe_apply(next);
    }

    fn probe_once(&mut self) {
        let config = self.lock_state().config.clone();
        self.probe_apply(&config);
    }

    fn probe_apply(&mut self, config: &Config) {
        let (adapters, routes) = {
            let state = self.lock_state();
            (state.adapters.clone(), state.routes.clone())
        };
        let batch = super::probe::run_probe(config, &adapters, &routes, self.connector.as_ref());
        let mut state = self.lock_state();
        state.probed_config = config.clone();
        state.segments = batch.segments;
        state.active = batch.active;
        drop(state);
        self.notify_wake();
    }

    /// 运行中应用新配置：先热加载内核，再停掉旧端点并按新配置重建。
    fn apply_running(
        &mut self,
        next: &Config,
        active: &[crate::share::config::Segment],
    ) -> Result<u16, String> {
        let key = self.context.deps.key()?;
        let rules_token = self.context.deps.rules_token()?;
        let profile_token = self.context.deps.profile_token()?;
        {
            let Some(runtime) = self.runtime.as_mut() else {
                return Err("内核未运行".to_owned());
            };
            runtime.kernel.apply(active.to_vec())?;
            runtime.kernel.verify_loaded_rules()?;
            runtime.endpoint.take();
        }
        self.publish_live(&LiveValues {
            config: next.clone(),
            active: active.to_vec(),
            key: key.clone(),
            rules_token: rules_token.clone(),
            profile_token: profile_token.clone(),
            port: 0,
        });
        let address: Ipv4Addr = next
            .listen_address
            .parse()
            .map_err(|_| "监听地址非法".to_owned())?;
        let (endpoint, port) = self.context.runtime_deps.endpoint_factory().serve(
            address,
            next.serve_port,
            profile_token.clone(),
            rules_token.clone(),
            std::sync::Arc::new(self.provider()),
        )?;
        self.publish_live(&LiveValues {
            config: next.clone(),
            active: active.to_vec(),
            key,
            rules_token,
            profile_token,
            port,
        });
        let Some(runtime) = self.runtime.as_mut() else {
            return Err("内核未运行".to_owned());
        };
        runtime.endpoint = Some(endpoint);
        runtime.port = port;
        Ok(port)
    }

    /// 扫描本机网卡与路由，合并到草稿并更新地址列表。不写盘、不自动保存。
    fn scan_inner(&mut self) -> Result<(), String> {
        let (adapters, routes) = self.context.deps.read_system()?;
        let result = crate::net::scan::scan(&adapters, &routes);
        let mut state = self.lock_state();
        state.adapters = adapters.clone();
        state.routes = routes.clone();
        let mut draft = state.staged.clone();
        let changed = segments::merge_scan(&mut draft, &adapters, &result);
        state.addresses = adapters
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
        let count = draft.segments.len();
        if changed {
            state.staged = draft;
        }
        state.refresh_from_draft();
        state.notice = Some(if changed {
            format!("扫描完成，共 {count} 个网段，尚待保存")
        } else {
            "扫描完成，网段列表未变化".to_owned()
        });
        // 不在这里清 `last_error`：它说的是启停或保存的问题，和网段列表无关。
        // 扫描现在会在启动时和网卡变化时自动执行，清掉的话会把「开启共享失败」这类
        // 还没被用户看到的错误一起抹掉。错误只由解决了它的那个操作来清。
        drop(state);
        if changed {
            self.log_kind(
                EventKind::SegmentsChanged,
                &format!("扫描完成，列表共 {count} 个网段（尚待保存）"),
            );
        }
        // 共享开着时，网卡与路由变了，**已保存配置**里勾选的网段哪些还能到也跟着变了。
        // 把新的生效集合热加载进内核、并重新发布给端点——否则 VPN 断了，界面显示「失效」
        // 而对端仍能访问、仍按旧的规则集合在试（AC-5b）。
        // 只动规则：凭据没变、端点不必重启，对端正在进行的拉取不受影响。
        // 用 `config`（已保存）而不是草稿：用户新勾了但没保存的网段不能借此偷偷下发。
        // 比较的基准是**上次下发的生效集合**（端点手里的 `Live.active`），不是 `state.active`：
        // 后者按草稿算，没保存的勾选也在里面，拿它比会把没保存的改动当成网卡变化。
        if self.runtime.is_some() {
            let (config, published, adapters, routes) = {
                let state = self.lock_state();
                let published = lock(&self.context.control).lock_live().active.clone();
                (
                    state.config.clone(),
                    published,
                    state.adapters.clone(),
                    state.routes.clone(),
                )
            };
            // 用刚扫到的网卡与路由、按已保存配置重算生效集合——和 `State::refresh_for` 同一个算法。
            let reachable: Vec<Option<bool>> = config
                .segments
                .iter()
                .map(|segment| {
                    if segment.origin == config::SegmentOrigin::Manual {
                        None
                    } else {
                        Some(segments::is_reachable(segment, &adapters, &routes))
                    }
                })
                .collect();
            let active = crate::share::render::active_segments(&config, |segment| {
                config
                    .segments
                    .iter()
                    .position(|item| item == segment)
                    .and_then(|index| reachable.get(index).copied().flatten())
            });
            if active != published {
                match self.reload_kernel_rules(&active) {
                    Ok(()) => {
                        let n = active.len();
                        self.republish_active(&config, &active);
                        self.log_kind(
                            EventKind::SegmentsChanged,
                            &format!("网卡变化后已更新生效网段，当前 {n} 项"),
                        );
                    }
                    Err(error) => {
                        self.log_kind(
                            EventKind::Error,
                            &format!("网卡变化后更新生效网段失败：{error}"),
                        );
                    }
                }
            }
        }
        self.notify_wake();
        Ok(())
    }

    /// 只把新的生效集合热加载进内核并读回核对，不动端点、不重读凭据。
    fn reload_kernel_rules(
        &mut self,
        active: &[crate::share::config::Segment],
    ) -> Result<(), String> {
        let Some(runtime) = self.runtime.as_mut() else {
            return Ok(());
        };
        runtime.kernel.apply(active.to_vec())?;
        runtime.kernel.verify_loaded_rules()?;
        Ok(())
    }

    /// 把新的生效集合重新发布给端点。凭据与端口沿用当前已发布的值——不重读凭据、不重启端点；
    /// 端点尚未就绪（还没发布过端口）时什么都不做。
    fn republish_active(&self, config: &Config, active: &[config::Segment]) {
        let (key, rules_token, profile_token, port) = {
            let control = lock(&self.context.control);
            let live = control.lock_live();
            (
                live.key.clone(),
                live.rules_token.clone(),
                live.profile_token.clone(),
                live.port,
            )
        };
        if port == 0 {
            return;
        }
        self.publish_live(&LiveValues {
            config: config.clone(),
            active: active.to_vec(),
            key,
            rules_token,
            profile_token,
            port,
        });
    }

    /// 重置一类凭据：停端点与内核 → 写新值 → 若之前处于开启态则重新启动。
    ///
    /// `was_running` 由 `AppService::reset` 在入队时记录：入口把阶段置为 `Stopping` 之前，
    /// 请求时是否处于 `On`（有运行对象）。因此这里不再从当前阶段推断。
    fn reset_inner(&mut self, kind: ResetKind, was_running: bool) -> Result<(), String> {
        self.stop_runtime();
        self.clear_live();
        let slot = match kind {
            ResetKind::Key => CredentialSlot::Key,
            ResetKind::Profile => CredentialSlot::ProfileToken,
            ResetKind::Rules => CredentialSlot::RulesToken,
        };
        match self.context.deps.reset(slot) {
            Ok(_new_secret) => {
                if was_running {
                    let config = {
                        let mut state = self.lock_state();
                        state.phase = Phase::Starting;
                        state.notice = Some("正在重启共享".to_owned());
                        state.config.clone()
                    };
                    match self.start_runtime(config) {
                        Ok(port) => {
                            let encrypted_port = {
                                let mut state = self.lock_state();
                                state.phase = Phase::On;
                                state.port = Some(port);
                                state.last_error = None;
                                state.notice = Some("共享已开启".to_owned());
                                state.starting = false;
                                state.config.encrypted_port
                            };
                            self.log_kind(
                                EventKind::Started,
                                &format!("共享已开启，入口端口 {encrypted_port}，端点端口 {port}"),
                            );
                            self.log_kind(kind.event(), kind.message());
                            self.notify_wake();
                            Ok(())
                        }
                        Err(error) => {
                            self.fail_start(error);
                            Err("凭据已替换，但重新开启失败".to_owned())
                        }
                    }
                } else {
                    {
                        let mut state = self.lock_state();
                        state.phase = Phase::Off;
                        state.last_error = None;
                        state.notice = Some("凭据已替换".to_owned());
                    }
                    self.log_kind(kind.event(), kind.message());
                    self.notify_wake();
                    Ok(())
                }
            }
            Err(error) => {
                let label = format!("凭据重置失败：{error}");
                self.log_kind(EventKind::Error, "凭据重置失败");
                {
                    let mut state = self.lock_state();
                    state.phase = Phase::Error(label.clone());
                    state.last_error = Some(label.clone());
                    state.notice = Some(label);
                }
                self.notify_wake();
                Err(error)
            }
        }
    }
}

/// 发布给端点渲染的一组值。
struct LiveValues {
    config: Config,
    active: Vec<crate::share::config::Segment>,
    key: String,
    rules_token: String,
    profile_token: String,
    port: u16,
}

/// 原子写配置：先写同目录临时文件并落盘，再替换目标。
fn write_atomic_config(path: &std::path::Path, config: &Config) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    let file_name = path
        .file_name()
        .ok_or_else(|| "配置路径没有文件名".to_owned())?;
    let mut name = file_name.to_os_string();
    name.push(".service.tmp");
    let tmp = path.with_file_name(name);
    let bytes = serde_json::to_vec_pretty(config).map_err(|_| "序列化配置失败".to_owned())?;
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)
        });
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(format!("保存配置失败：{error}"));
    }
    Ok(())
}

/// 把当前共享状态转换成只读快照。
pub(super) fn snapshot_of(state: &State, logs: Vec<crate::log::Entry>) -> ServiceSnapshot {
    ServiceSnapshot {
        phase: state.phase.clone(),
        last_error: state.last_error.clone(),
        config: state.config.clone(),
        probed_config: state.probed_config.clone(),
        draft: state.staged.clone(),
        addresses: state.addresses.clone(),
        segments: state.segments.clone(),
        listen_interface: state.listen_interface.clone(),
        serve_port: state.port,
        active_count: state.active.len(),
        logs,
        notice: state.notice.clone(),
        monitor: state.monitor.clone(),
    }
}
