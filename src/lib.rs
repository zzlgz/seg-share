//! SegShare 的逻辑库：网络识别、配置与渲染、只读端点、凭据读取和无界面的服务层。
//!
//! 桌面入口 [`SegShare`] 用 egui 显示网段与共享设置；采集器按里程碑追加。
//!
//! # 移植来源
//!
//! `net::adapters`、`net::scan`、`share::config`、`share::render`、`share::endpoint` 与
//! `share::secrets` 移植自上游项目的 `lan_share` 模块（GPL-3.0），各文件的改动见其
//! `//!` 注释。归属说明仅属于源码；产品运行时输出不得包含上游项目的名称。
//!
//! # 边界
//!
//! 模块导入不加载内核、不启动界面，也不读取真实凭据。显式创建 `app::AppService`
//! 并由调用方注入 `AppDeps` 后服务线程才会操作内核及端点，测试可完全注入内存实现。

pub mod app;
pub mod log;
pub mod net;
pub mod platform;
pub mod share;
pub mod ui;
