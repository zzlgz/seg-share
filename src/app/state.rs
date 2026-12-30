//! 无界面应用服务公开类型、依赖注入接口和管理时的路径配置。界面不持有凭据，也不访问
//! 服务内部运行对象；内核、端点、系统快照和凭据读写都经注入的接口进入，默认的真实实现
//! 只在显式选择 [`SystemDeps`] 与 [`RealRuntimeDeps`] 时使用。

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::net::adapters::{Adapter, Route};
use crate::share::endpoint::{self, Provider, StopHandle};
use crate::share::kernel::{Kernel, KernelOptions};

/// 凭据类别：接入密钥、订阅令牌、规则令牌。重置时按类别交给注入的凭据实现。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSlot {
    Key,
    ProfileToken,
    RulesToken,
}

/// 显式注入的系统与凭据操作。服务对象不会默认创建它；测试用内存与临时目录实现替代。
///
/// 五个方法一次定稿：系统快照读取、三类凭据读取、按类别重置凭据。测试与界面都必须完整
/// 实现；没有向后兼容的旧方法。
pub trait AppDeps: Send + Sync + 'static {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String>;
    fn key(&self) -> Result<String, String>;
    fn profile_token(&self) -> Result<String, String>;
    fn rules_token(&self) -> Result<String, String>;
    /// 重置一类凭据，返回新值，并确保之后对应读取方法返回该新值。
    fn reset(&self, slot: CredentialSlot) -> Result<String, String>;
}

/// 正常宿主使用的真实依赖。仅在显式选择时接触真实系统、配置与凭据管理器。
#[derive(Debug, Default)]
pub struct SystemDeps;

impl AppDeps for SystemDeps {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
        crate::net::adapters::read_system()
    }
    fn key(&self) -> Result<String, String> {
        Ok(crate::share::secrets::load_or_create()?.0)
    }
    fn profile_token(&self) -> Result<String, String> {
        Ok(crate::share::secrets::load_or_create()?.1)
    }
    fn rules_token(&self) -> Result<String, String> {
        Ok(crate::share::secrets::load_or_create()?.2)
    }
    fn reset(&self, slot: CredentialSlot) -> Result<String, String> {
        match slot {
            CredentialSlot::Key => crate::share::secrets::reset_encrypted_key(),
            CredentialSlot::ProfileToken => crate::share::secrets::reset_profile_token(),
            CredentialSlot::RulesToken => crate::share::secrets::reset_rules_token(),
        }
    }
}

/// 内核句柄：每次启动创建一个，由服务线程持有，停止后丢弃。真实 `Kernel` 内部持有 Win32 句柄而不实现 `Send`，该句柄只在服务线程内使用。
pub trait KernelHandle {
    /// 按当前选项渲染出的内核配置。
    fn render_current(&self) -> String;
    /// 启动内核并等到控制接口就绪。
    fn start(&mut self) -> Result<(), String>;
    /// 热加载共享网段（渲染、校验、下发、读回兜底规则）。
    fn apply(&mut self, segments: Vec<crate::share::config::Segment>) -> Result<(), String>;
    /// 停止本句柄启动的内核并等端口释放。
    fn stop(&mut self) -> Result<(), String>;
    /// 读回 `/rules` 并核对入口兜底规则。
    fn verify_loaded_rules(&self) -> Result<Vec<String>, String>;
    /// 取内核当前的连接快照（`GET /connections`），供监控页算速率与按网段累计。
    ///
    /// 只在共享开着时有意义。测试里的假内核用这个默认实现：没有连接、累计为零。
    fn connections(&self) -> Result<crate::share::controller::Snapshot, String> {
        Ok(crate::share::controller::Snapshot::default())
    }
}

impl KernelHandle for Kernel {
    fn render_current(&self) -> String {
        Kernel::render_current(self)
    }
    fn start(&mut self) -> Result<(), String> {
        Kernel::start(self)
    }
    fn apply(&mut self, segments: Vec<crate::share::config::Segment>) -> Result<(), String> {
        Kernel::apply(self, segments)
    }
    fn stop(&mut self) -> Result<(), String> {
        Kernel::stop(self)
    }
    fn verify_loaded_rules(&self) -> Result<Vec<String>, String> {
        Kernel::verify_loaded_rules(self)
    }
    fn connections(&self) -> Result<crate::share::controller::Snapshot, String> {
        Kernel::controller(self)
            .connections()
            .map_err(|error| error.to_string())
    }
}

/// 内核工厂：按启动选项创建内核句柄。默认真实实现创建真实的 [`Kernel`]。
pub trait KernelFactory: Send + Sync + 'static {
    fn create(&self, options: KernelOptions) -> Result<Box<dyn KernelHandle>, String>;
}

/// 端点句柄：丢弃即停止监听。真实实现包装 `share::endpoint::StopHandle`。
pub trait EndpointHandle: Send + 'static {}

/// 真实端点句柄：包装 `share::endpoint::StopHandle`，丢弃即停止。
pub struct RealEndpoint(#[allow(dead_code)] pub StopHandle);
impl EndpointHandle for RealEndpoint {}

impl std::fmt::Debug for RealEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RealEndpoint")
    }
}

/// 端点工厂：按绑定地址、端口、两个令牌和内容提供者启动只读端点，返回句柄和实际端口。
pub trait EndpointFactory: Send + Sync + 'static {
    fn serve(
        &self,
        address: Ipv4Addr,
        port: u16,
        profile_token: String,
        rules_token: String,
        provider: Arc<dyn Provider>,
    ) -> Result<(Box<dyn EndpointHandle>, u16), String>;
}

/// 运行时依赖：内核、端点和残留对账。服务对象不默认创建它；单元测试可注入假实现。
///
/// 一次定稿：内核工厂、端点工厂、按选项做残留对账。默认真实实现使用 `share::kernel`、
/// `share::endpoint` 与 `share::kernel::reconcile`。
pub trait RuntimeDeps: Send + Sync + 'static {
    fn kernel_factory(&self) -> Arc<dyn KernelFactory>;
    fn endpoint_factory(&self) -> Arc<dyn EndpointFactory>;
    /// 清理本服务上次遗留的内核并确认入口与端点端口空闲。
    fn reconcile(&self, options: &KernelOptions) -> Result<(), String>;
}

/// 真实内核工厂：创建并管理真实 Mihomo 子进程。
#[derive(Debug, Default)]
pub struct RealRuntime;

impl KernelFactory for RealRuntime {
    fn create(&self, options: KernelOptions) -> Result<Box<dyn KernelHandle>, String> {
        Ok(Box::new(Kernel::new(options)?))
    }
}

impl EndpointFactory for RealRuntime {
    fn serve(
        &self,
        address: Ipv4Addr,
        port: u16,
        profile_token: String,
        rules_token: String,
        provider: Arc<dyn Provider>,
    ) -> Result<(Box<dyn EndpointHandle>, u16), String> {
        endpoint::serve(address, port, profile_token, rules_token, provider).map(
            |(handle, port)| {
                (
                    Box::new(RealEndpoint(handle)) as Box<dyn EndpointHandle>,
                    port,
                )
            },
        )
    }
}

/// 真实运行时依赖：使用真实内核、真实端点与真实残留对账。
#[derive(Debug, Default)]
pub struct RealRuntimeDeps;

impl RuntimeDeps for RealRuntimeDeps {
    fn kernel_factory(&self) -> Arc<dyn KernelFactory> {
        Arc::new(RealRuntime)
    }
    fn endpoint_factory(&self) -> Arc<dyn EndpointFactory> {
        Arc::new(RealRuntime)
    }
    fn reconcile(&self, options: &KernelOptions) -> Result<(), String> {
        crate::share::kernel::reconcile(options).map(|_| ())
    }
}

/// 显式传入的配置、内核、日志及程序路径。
#[derive(Debug, Clone)]
pub struct ServicePaths {
    pub config_file: PathBuf,
    pub kernel_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub mihomo: PathBuf,
}

impl ServicePaths {
    pub fn under(root: &std::path::Path, mihomo: PathBuf) -> Self {
        Self {
            config_file: root.join("config.json"),
            kernel_dir: root.join("kernel"),
            logs_dir: root.join("logs"),
            mihomo,
        }
    }
}

/// 状态机。`On` 表示真实运行中的内核和端点；失败原因保存在 `Error` 中。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// 已关闭，未运行内核与端点。
    Off,
    /// 正在启动内核与端点。
    Starting,
    /// 正在运行；`serve_port` 为实际端点端口。
    On,
    /// 正在关闭或重置。
    Stopping,
    /// 启动、保存应用、关闭收尾或初始化检查失败；文本为失败说明。
    Error(String),
}

impl Phase {
    pub fn is_on(&self) -> bool {
        matches!(self, Self::On)
    }
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Starting | Self::Stopping)
    }
    /// 便于界面显示的简短状态字。
    pub fn label(&self) -> &'static str {
        match self {
            Self::Off => "已关闭",
            Self::Starting => "正在开启",
            Self::On => "已开启",
            Self::Stopping => "正在关闭",
            Self::Error(_) => "出错",
        }
    }
}

/// 操作或状态的错误字符串。普通错误仅保留标准提示，不包含凭据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError(pub String);

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ServiceError {}
impl From<String> for ServiceError {
    fn from(message: String) -> Self {
        Self(crate::log::scrub(&message))
    }
}
impl From<std::io::Error> for ServiceError {
    fn from(error: std::io::Error) -> Self {
        Self(format!("{error}"))
    }
}

/// 导出模式必须与已保存的 `exportAuto` 相符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// 动态配置：含规则集合地址，需要开启端点后使用。
    Auto,
    /// 静态配置：网段写死在文件里。
    Static,
}

/// 含敏感内容的文本只交给调用方展示，不实现明文 Debug。
#[derive(Clone, PartialEq, Eq)]
pub struct ExportedText {
    pub kind: ExportKind,
    pub text: String,
}

impl std::fmt::Debug for ExportedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportedText")
            .field("kind", &self.kind)
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

pub use super::segments::Reachability;

/// 配置中的网段及其状态档；`probe_target` 仍保存在条目内，未主动探测手填项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentState {
    pub segment: crate::share::config::Segment,
    pub reachability: Reachability,
}

/// 快照只存非敏感值。`config` 为已保存的期望配置；失败热应用时 `notice` 说明仍运行的旧配置。
#[derive(Debug, Clone)]
pub struct ServiceSnapshot {
    pub phase: Phase,
    pub last_error: Option<String>,
    /// 最近一次成功保存的配置；保存失败时不改变。
    pub config: crate::share::config::Config,
    /// 主动探测最近一次并入的配置副本；界面开关应与它对齐，而不是等保存后才动。
    pub probed_config: crate::share::config::Config,
    /// 正在编辑、尚未保存的配置副本（含扫描结果），界面编辑应从这份草稿开始。
    pub draft: crate::share::config::Config,
    /// 可供选择的本机非回环单播地址及所在网卡。
    pub addresses: Vec<(String, String)>,
    /// 每个网段的状态档（手填项为 `Unprobed`）。
    pub segments: Vec<SegmentState>,
    /// 监听地址所在在线网卡的友好名（未找到则 `None`）。
    pub listen_interface: Option<String>,
    /// 实际端点端口，非配置端口猜测。
    pub serve_port: Option<u16>,
    /// 当前会下发给对端的网段数。
    pub active_count: usize,
    /// 当前内存里最近一千条以内的流水，含端点拉取的 `ProfileFetched`。
    pub logs: Vec<crate::log::Entry>,
    /// 给界面展示的最近一条提示。
    pub notice: Option<String>,
    /// 监控页最近一拍的视图；共享没开或还没取过数时是全零。只在内存里，不落盘。
    pub monitor: crate::app::monitor::MonitorView,
}
