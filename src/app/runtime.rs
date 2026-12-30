//! 运行时对象与端点内容提供者：把最近一次发布的运行值渲染成对端配置和规则集合。
//!
//! 本模块不读写凭据或磁盘，只读取服务线程发布的 [`Live`]。端点每次请求都经
//! [`RenderHolder`] 取最新值；发布值为空或端点未就绪时返回错误（端点据此回统一 404）。

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::share::config::{Config, Segment};
use crate::share::endpoint::Provider;
use crate::share::render::{render_peer_profile_auto, render_rule_set};

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// 端点只可用于当前运行。每次改配置发布一份可渲染值；端点不是凭据或磁盘配置的阅读者。
#[derive(Default, Clone)]
pub(super) struct Live {
    pub generation: u64,
    pub config: Option<Config>,
    pub active: Vec<Segment>,
    pub key: String,
    pub rules_token: String,
    pub profile_token: String,
    pub port: u16,
}

impl Live {
    /// 清空当前运行值并递增世代号：旧端点线程据此不再接受过时结果。
    pub(super) fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.config = None;
        self.active.clear();
        self.key.clear();
        self.rules_token.clear();
        self.profile_token.clear();
        self.port = 0;
    }

    /// 发布一份可渲染值；`port == 0` 表示端点尚未就绪。
    pub(super) fn publish(
        &mut self,
        config: &Config,
        active: &[Segment],
        key: &str,
        rules_token: &str,
        profile_token: &str,
        port: u16,
    ) {
        self.generation = self.generation.wrapping_add(1);
        self.config = Some(config.clone());
        self.active = active.to_vec();
        self.key = key.to_owned();
        self.rules_token = rules_token.to_owned();
        self.profile_token = profile_token.to_owned();
        self.port = port;
    }
}

/// 后台上下文：仅服务线程发布运行值，其它线程读取受保护的非敏感快照。
pub(super) struct Control {
    pub live: Arc<Mutex<Live>>,
    pub wait: Arc<Condvar>,
}

impl Control {
    pub(super) fn new() -> Self {
        Self {
            live: Arc::new(Mutex::new(Live::default())),
            wait: Arc::new(Condvar::new()),
        }
    }

    pub(super) fn lock_live(&self) -> MutexGuard<'_, Live> {
        lock(&self.live)
    }
}

/// 端点使用的内容提供者：读取最近一次发布的运行值并按当前配置渲染。
///
/// 拉取配置与拉取规则成功时分别写入流水（FR-5.5）；端点接口不带来源地址，
/// 所以两条事件暂时只记类别，不记来源。
pub(super) struct RenderHolder {
    pub live: Arc<Mutex<Live>>,
    pub wait: Arc<Condvar>,
    pub log: Arc<crate::log::Sink>,
}

impl RenderHolder {
    fn current(&self) -> Result<RenderView, String> {
        let mut state = lock(&self.live);
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if state.port == 0 {
                return Err("端点已停止".to_owned());
            }
            if let Some(config) = state.config.clone() {
                return Ok(RenderView {
                    config,
                    active: state.active.clone(),
                    key: state.key.clone(),
                    rules_token: state.rules_token.clone(),
                    port: state.port,
                });
            }
            let time = deadline.saturating_duration_since(Instant::now());
            if time.is_zero() {
                return Err("正在更新规则".to_owned());
            }
            state = self
                .wait
                .wait_timeout(state, time)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

struct RenderView {
    config: Config,
    active: Vec<Segment>,
    key: String,
    rules_token: String,
    port: u16,
}

impl Provider for RenderHolder {
    fn profile(&self) -> Result<String, String> {
        let view = self.current()?;
        let base = format!(
            "http://{}:{}/r/{}",
            view.config.listen_address, view.port, view.rules_token
        );
        if view.active.iter().any(|segment| segment.cidr.is_empty()) {
            return Err("无效网段".to_owned());
        }
        let profile = render_peer_profile_auto(
            &view.config,
            &view.active,
            &view.config.listen_address,
            &view.key,
            &render_stamp(),
            &base,
        );
        let _ = self
            .log
            .note(crate::log::EventKind::ProfileFetched, "对端拉取配置");
        Ok(profile)
    }

    fn rule_set(&self) -> Result<String, String> {
        let rules = render_rule_set(&self.current()?.active);
        let _ = self
            .log
            .note(crate::log::EventKind::RulesFetched, "对端拉取规则");
        Ok(rules)
    }
}

/// 导出时间戳：本地日期加时分，只作配置文件注释，不含凭据。
pub(super) fn render_stamp() -> String {
    let (date, time) = crate::log::local_now();
    format!("{date} {}", time.get(..5).unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::config::{Exit, SegmentOrigin, SegmentSource};

    fn segment(cidr: &str, shared: bool) -> Segment {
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

    fn config() -> Config {
        Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            encrypted_port: 17891,
            serve_port: 17893,
            rules_interval_sec: 60,
            ..Default::default()
        }
    }

    /// 测试运行期间的临时日志目录；丢弃时（含断言失败）删除。
    struct TempLogDir(std::path::PathBuf);
    impl Drop for TempLogDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_log(name: &str) -> (TempLogDir, Arc<crate::log::Sink>) {
        let dir = std::env::temp_dir().join(format!(
            "segshare-render-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Arc::new(crate::log::Sink::with_limits(dir.join(name), 100, 5000).unwrap());
        (TempLogDir(dir), log)
    }

    fn holder(live: Live) -> RenderHolder {
        let (_guard, log) = temp_log("segshare.log");
        RenderHolder {
            live: Arc::new(Mutex::new(live)),
            wait: Arc::new(Condvar::new()),
            log,
        }
    }

    fn holder_with_log(live: Arc<Mutex<Live>>, log: Arc<crate::log::Sink>) -> RenderHolder {
        RenderHolder {
            live,
            wait: Arc::new(Condvar::new()),
            log,
        }
    }

    fn published() -> Live {
        let mut live = Live::default();
        live.publish(
            &config(),
            &[segment("192.0.2.0/24", true)],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            17893,
        );
        live
    }

    #[test]
    fn profile_and_rule_set_are_rendered_from_published_live() {
        let holder = holder(published());
        let profile = holder.profile().expect("渲染动态配置");
        assert!(profile.contains("rule-providers:"));
        assert!(profile.contains("interval: 60"));
        assert!(profile.contains("192.0.2.10:17893/r/"));
        assert!(profile.contains("192.0.2.10"));
        let rules = holder.rule_set().expect("渲染规则集合");
        assert!(rules.contains("\"192.0.2.0/24\""));
        assert!(
            !rules.contains("0123456789abcdef"),
            "规则集合不得泄露接入密钥"
        );
    }

    #[test]
    fn clearing_live_marks_endpoint_stopped() {
        let live_arc = Arc::new(Mutex::new(published()));
        let (_guard, log) = temp_log("log.txt");
        let holder = holder_with_log(Arc::clone(&live_arc), log);
        live_arc.lock().unwrap().clear();
        let error = holder.profile().unwrap_err();
        assert!(error.contains("端点已停止"), "{error}");
        assert!(holder.rule_set().is_err());
        // 清空后发布新值又能正常渲染。
        let mut live = Live::default();
        live.publish(
            &config(),
            &[segment("198.51.100.0/24", true)],
            "key",
            "rules-token",
            "profile-token",
            17894,
        );
        *live_arc.lock().unwrap() = live;
        assert!(holder.rule_set().unwrap().contains("198.51.100.0/24"));
    }

    #[test]
    fn generation_advances_on_clear_and_publish() {
        let mut live = Live::default();
        assert_eq!(live.generation, 0);
        live.clear();
        assert_eq!(live.generation, 1);
        assert_eq!(live.port, 0);
        assert!(live.config.is_none());
        live.publish(&config(), &[], "k", "r", "p", 1234);
        assert_eq!(live.generation, 2);
        assert_eq!(live.port, 1234);
        assert_eq!(live.key, "k");
    }

    #[test]
    fn empty_cidr_is_refused_at_profile_time() {
        let mut live = published();
        live.publish(
            &config(),
            &[segment("", true)],
            "key",
            "rules",
            "profile",
            1234,
        );
        assert!(holder(live).profile().is_err());
    }
}
