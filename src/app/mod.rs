//! 无界面应用服务与流水日志入口；不依赖界面库。
//!
//! 启停、扫描、重置、导出和实时端点的操作流程参考上游项目的
//! `lan_share/mod.rs`（GPL-3.0）；重写为可注入依赖的无界面服务，不搬 Tauri 命令层。

pub mod autostart_sync;
mod flow;
pub mod monitor;
mod probe;
mod runtime;
mod segments;
mod service;
mod state;
mod task;

pub use autostart_sync::{AutostartRegistry, SystemAutostart, sync_on_start};
pub use flow::AppService;
pub use probe::{
    Connector, PROBE_GAP, PROBE_TIMEOUT, ProbeBatch, ProbeOutcome, TcpConnector, batch_changed,
    parse_target, probe_all, probe_all_with, probe_one, probe_one_with, run_probe,
};
pub use segments::{
    Reachability, adapter_reachability, import_url, is_reachable, merge_scan, render_peer,
    select_for_bulk, set_shared, set_shared_many, subscription_url,
};
pub use state::{
    AppDeps, CredentialSlot, EndpointFactory, EndpointHandle, ExportKind, ExportedText,
    KernelFactory, KernelHandle, Phase, RealEndpoint, RealRuntime, RealRuntimeDeps, RuntimeDeps,
    SegmentState, ServiceError, ServicePaths, ServiceSnapshot, SystemDeps,
};
pub use task::Task;
