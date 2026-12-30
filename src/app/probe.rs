//! 主动探测：只对用户明确填了 `探测地址:端口` 的条目各做一次 TCP 连接。
//!
//! 不开 ICMP，不猜端口，不扫描网段、不逐个端口试探；默认档只看网卡与路由（零发包）。
//! 连上或被拒都算通，超时与其它错误算不通。所有探测串行执行，两次之间间隔 `gap`。
//! 连接器通过 [`Connector`] 注入：产品用 [`TcpConnector`]，单元测试用假连接器，不真的发包。
//! 这里不轮询定时器，也不持有全局状态。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use crate::share::config::{Config, SegmentOrigin};

/// 一次 TCP 连接的等待上限。
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// 两次探测之间至少间隔的时间。
pub const PROBE_GAP: Duration = Duration::from_millis(200);

/// 解析用户填写的探测目标：只接受 `IPv4:端口`，端口 1–65535。
///
/// 主机名、IPv6、方括号、端口 0 或非数字都拒绝；地址须是 IPv4 单播：允许回环（测试用），
/// 与 `config::validate` 对监听地址的口径一致，拒绝未指定地址、多播、广播与链路本地。
/// 探测目标不限于同网段，可能是网关，因此不按网段规则限制。
pub fn parse_target(raw: &str) -> Result<SocketAddrV4, String> {
    let text = raw.trim();
    let Some((host, port)) = text.rsplit_once(':') else {
        return Err("探测地址须为 IPv4:端口，例如 192.0.2.1:443".to_owned());
    };
    let address: Ipv4Addr = host
        .parse()
        .map_err(|_| "探测地址必须是 IPv4 地址与端口（不接受主机名或 IPv6）".to_owned())?;
    if address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_link_local()
    {
        return Err("探测地址必须是可用的 IPv4 单播地址（回环可作测试用）".to_owned());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "探测端口必须是 1 到 65535 之间的整数".to_owned())?;
    if port == 0 {
        return Err("探测端口必须在 1 到 65535 之间".to_owned());
    }
    Ok(SocketAddrV4::new(address, port))
}

/// 一次探测的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// 连接建立，算通。
    Connected,
    /// 对方拒绝连接（收到 RST），也算通。
    Refused,
    /// 在超时内没有结果，算不通。
    TimedOut,
    /// 解析失败、网络不可达或其它错误，算不通。
    Failed,
    /// 目标格式不合法，没有发起连接。
    Invalid,
}

impl ProbeOutcome {
    /// 是否有到目标的回应（连上或被拒）。只有 `Refused` 按「通」处理。
    pub fn is_reachable(self) -> bool {
        matches!(self, Self::Connected | Self::Refused)
    }
}

/// 连接器：解析目标并发起一次尝试，返回原始 I/O 结果。
///
/// `attempt` 的错误由 [`from_io`] 折算；拒绝必须保留错误种类 `ErrorKind::ConnectionRefused`。
/// 测试注入假实现，因此单元测试不会真的发包。
pub trait Connector: Send + Sync {
    /// 解析 `地址:端口`：合法返回 `Ok(地址)`，非法返回 `Err(原因)`。
    fn resolve(&self, target: &str) -> Result<SocketAddrV4, String>;
    /// 发起一次连接尝试。
    fn attempt(&self, address: SocketAddrV4, timeout: Duration) -> io::Result<()>;
}

/// 真实 TCP 连接器。
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn resolve(&self, target: &str) -> Result<SocketAddrV4, String> {
        parse_target(target)
    }
    fn attempt(&self, address: SocketAddrV4, timeout: Duration) -> io::Result<()> {
        TcpStream::connect_timeout(&SocketAddr::V4(address), timeout).map(|_| ())
    }
}

/// 把系统错误折算为探测结果：成功 → 连上；连接被拒 → 也算通；超时 → 不通；其它 → 不通。
fn from_io(result: io::Result<()>) -> ProbeOutcome {
    match result {
        Ok(()) => ProbeOutcome::Connected,
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => ProbeOutcome::Refused,
        Err(error)
            if error.kind() == io::ErrorKind::TimedOut
                || error.kind() == io::ErrorKind::WouldBlock =>
        {
            ProbeOutcome::TimedOut
        }
        Err(_) => ProbeOutcome::Failed,
    }
}

/// 探测一个目标：解析一次，做一次连接；不重试、不换端口。格式不合法返回
/// [`ProbeOutcome::Invalid`]，解析失败返回 `Failed`。
pub fn probe_one_with(connector: &dyn Connector, target: &str, timeout: Duration) -> ProbeOutcome {
    let address = match connector.resolve(target) {
        Ok(address) => address,
        Err(_) => return ProbeOutcome::Invalid,
    };
    from_io(connector.attempt(address, timeout))
}

/// 用真实 TCP 探测一个目标。
pub fn probe_one(target: &str, timeout: Duration) -> ProbeOutcome {
    probe_one_with(&TcpConnector, target, timeout)
}

/// 串行探测一批目标，每两次之间间隔 `gap`（第一次前不等）。
/// 结果与输入一一对应；单个目标失败不会影响其它目标。空列表直接返回空。
pub fn probe_all_with(
    connector: &dyn Connector,
    targets: &[String],
    timeout: Duration,
    gap: Duration,
) -> Vec<ProbeOutcome> {
    let mut outcomes = Vec::with_capacity(targets.len());
    for (index, target) in targets.iter().enumerate() {
        if index > 0 {
            std::thread::sleep(gap);
        }
        outcomes.push(probe_one_with(connector, target, timeout));
    }
    outcomes
}

/// 用真实 TCP 串行探测一批目标。
pub fn probe_all(targets: &[String], timeout: Duration, gap: Duration) -> Vec<ProbeOutcome> {
    probe_all_with(&TcpConnector, targets, timeout, gap)
}

/// 把探测结果并入状态档，返回与输入同序的结果单元。
///
/// 规则：`probe_enabled == false` 时一切照旧（零发包），扫描条目仍只看网卡与路由，手填为
/// `Unprobed`。`probe_enabled == true` 时，扫描或手填条目只要填了非空的 `probe_target`
/// 就以其探测结论为准：通 → `Reachable`，不通（含格式不合法）→ `Unreachable`，手填条目
/// 此时不再是 `Unprobed`。没有填 `probe_target` 的条目仍按默认档（`adapter_reachability`）。
/// 只对带目标的条目各尝试一次；扫描与手填同等参与，与是否共享无关。
pub fn merge_results(
    config: &Config,
    adapters: &[crate::net::adapters::Adapter],
    routes: &[crate::net::adapters::Route],
    connector: &dyn Connector,
    timeout: Duration,
) -> Vec<super::state::SegmentState> {
    let mut states: Vec<super::state::SegmentState> = config
        .segments
        .iter()
        .map(|segment| super::state::SegmentState {
            segment: segment.clone(),
            reachability: super::segments::adapter_reachability(segment, adapters, routes),
        })
        .collect();
    if !config.probe_enabled {
        return states;
    }
    let mut selected: Vec<(usize, Result<SocketAddrV4, String>)> = Vec::new();
    for (index, segment) in config.segments.iter().enumerate() {
        let Some(target) = segment.probe_target.as_deref() else {
            continue;
        };
        if target.trim().is_empty() {
            states[index].reachability = super::segments::Reachability::Unreachable;
            continue;
        }
        selected.push((index, connector.resolve(target)));
    }
    for (position, (index, resolved)) in selected.iter().enumerate() {
        if position > 0 {
            std::thread::sleep(PROBE_GAP);
        }
        let outcome = match resolved {
            Ok(address) => from_io(connector.attempt(*address, timeout)),
            Err(_) => ProbeOutcome::Invalid,
        };
        states[*index].reachability = if outcome.is_reachable() {
            super::segments::Reachability::Reachable
        } else {
            super::segments::Reachability::Unreachable
        };
    }
    states
}

/// 把状态档的探测结论折算成 `active_segments` 需要的「扫描条目是否仍能下发」回调值。
///
/// 只有扫描条目会因不可达被剔除；手填条目返回 `None`，让既有规则「手填永远保留」继续兜底。
/// 未参与探测的条目按默认档回答「可达」，不改变既有有效范围。
pub fn scan_can_stay_active(
    segment: &crate::share::config::Segment,
    states: &[super::state::SegmentState],
) -> Option<bool> {
    if segment.origin == SegmentOrigin::Manual {
        return None;
    }
    let state = states.iter().find(|state| state.segment == *segment)?;
    Some(state.reachability != super::segments::Reachability::Unreachable)
}

/// 一次探测融合的结果：新鲜的条目状态与生效网段，以及是否与既有快照不同。
///
/// 纯数据，不持有 `AppService`；调度函数 [`run_probe`] 的返回值，由服务线程写回共享状态。
#[derive(Debug, Clone)]
pub struct ProbeBatch {
    pub segments: Vec<super::state::SegmentState>,
    pub active: Vec<crate::share::config::Segment>,
}

/// 调度入口（不接触服务对象）：按配置做一次主动探测，并把结果折算成新的状态档与生效网段。
///
/// - `config` 是这一次要判定的配置快照（调用方在锁内克隆）；
/// - `adapters` / `routes` 是最近一次系统快照（默认档判可达性用，也供日志展示）；
/// - `connector` 是注入的 [`Connector`]，产品传 [`TcpConnector`]，测试传假实现；
/// - 返回始终成功：单个目标失败、格式不合法都折算成该条目的可达性，不向外抛错。
///
/// 串行、带间隔由 [`merge_results`] 负责；`probe_enabled == false` 时不发起任何连接。
/// 调用方应在锁外执行本函数（只持有克隆好的输入），拿到结果后再加锁更新状态并发醒界面。
pub fn run_probe(
    config: &Config,
    adapters: &[crate::net::adapters::Adapter],
    routes: &[crate::net::adapters::Route],
    connector: &dyn Connector,
) -> ProbeBatch {
    let segments = merge_results(config, adapters, routes, connector, PROBE_TIMEOUT);
    let active = crate::share::render::active_segments(config, |segment| {
        scan_can_stay_active(segment, &segments)
    });
    ProbeBatch { segments, active }
}

/// 把 [`run_probe`] 的结果与现有状态比较：只有不同才算变化（用于决定是否记流水/发通知）。
pub fn batch_changed(
    before: &[super::state::SegmentState],
    before_active: &[crate::share::config::Segment],
    batch: &ProbeBatch,
) -> bool {
    before != batch.segments.as_slice() || before_active != batch.active.as_slice()
}

/// 提供本机网络解析辅助（供连接器或未来扩展使用；当前真实解析只接受 IPv4 字面量）。
#[allow(dead_code)]
fn local_v4_resolver(domain: &str, port: u16) -> io::Result<Vec<Ipv4Addr>> {
    Ok((domain, port)
        .to_socket_addrs()?
        .filter_map(|address| match address {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::config::{Exit, Segment, SegmentSource};
    use std::sync::Mutex;
    use std::time::Instant;

    fn segment(cidr: &str, origin: SegmentOrigin, target: Option<&str>) -> Segment {
        Segment {
            cidr: cidr.into(),
            origin,
            source: if origin == SegmentOrigin::Manual {
                SegmentSource::Manual
            } else {
                SegmentSource::Other
            },
            adapter_name: if origin == SegmentOrigin::Manual {
                String::new()
            } else {
                "ExampleVPN".into()
            },
            exit: Exit::System,
            shared: false,
            keep_when_unreachable: false,
            probe_target: target.map(str::to_owned),
        }
    }

    fn adapter(name: &str, up: bool) -> crate::net::adapters::Adapter {
        crate::net::adapters::Adapter {
            name: name.into(),
            description: String::new(),
            status_up: up,
            ipv4: Some(Ipv4Addr::new(192, 0, 2, 10)),
        }
    }

    fn route(alias: &str, destination: &str) -> crate::net::adapters::Route {
        crate::net::adapters::Route {
            interface_alias: alias.into(),
            destination: destination.parse().unwrap(),
            next_hop: Ipv4Addr::new(192, 0, 2, 1),
        }
    }

    fn config(probe_enabled: bool, segments: Vec<Segment>) -> Config {
        Config {
            probe_enabled,
            segments,
            ..Default::default()
        }
    }

    /// 假连接器：记录每次尝试，不建立任何套接字。端口 443/1 通，2 超时，3 失败。
    #[derive(Default)]
    struct FakeConnector {
        attempts: Mutex<Vec<(SocketAddrV4, Duration)>>,
    }

    impl FakeConnector {
        fn new() -> Self {
            Self::default()
        }
        fn attempts(&self) -> Vec<SocketAddrV4> {
            self.attempts.lock().unwrap().iter().map(|a| a.0).collect()
        }
    }

    impl Connector for FakeConnector {
        fn resolve(&self, target: &str) -> Result<SocketAddrV4, String> {
            parse_target(target)
        }
        fn attempt(&self, address: SocketAddrV4, timeout: Duration) -> io::Result<()> {
            self.attempts.lock().unwrap().push((address, timeout));
            match address.port() {
                443 => Ok(()),
                1 => Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
                2 => Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
                3 => Err(io::Error::other("unreachable")),
                _ => Ok(()),
            }
        }
    }

    #[test]
    fn parse_accepts_ipv4_unicast_with_valid_port_only() {
        for good in ["192.0.2.1:443", " 127.0.0.1:1 ", "198.51.100.7:65535"] {
            let parsed = parse_target(good).unwrap();
            assert_ne!(parsed.port(), 0);
        }
        for bad in [
            "",
            "192.0.2.1",
            "192.0.2.1:0",
            "192.0.2.1:65536",
            "192.0.2.1:4o1",
            "192.0.2.1:-1",
            "192.0.2.1:443:1",
            "example.invalid:443",
            "example.invalid",
            "[2001:db8::1]:443",
            "2001:db8::1",
            "0.0.0.0:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "169.254.1.1:443",
            "192.0.2.1/24:443",
        ] {
            assert!(parse_target(bad).is_err(), "{bad} should be rejected");
        }
        assert!(parse_target("127.0.0.1:443").is_ok(), "loopback allowed");
    }

    #[test]
    fn one_probe_maps_connected_refused_timeout_and_failure() {
        let fake = FakeConnector::new();
        assert_eq!(
            probe_one_with(&fake, "192.0.2.1:443", PROBE_TIMEOUT),
            ProbeOutcome::Connected
        );
        assert_eq!(
            probe_one_with(&fake, "192.0.2.1:1", PROBE_TIMEOUT),
            ProbeOutcome::Refused
        );
        assert_eq!(
            probe_one_with(&fake, "192.0.2.1:2", PROBE_TIMEOUT),
            ProbeOutcome::TimedOut
        );
        assert_eq!(
            probe_one_with(&fake, "198.51.100.1:3", PROBE_TIMEOUT),
            ProbeOutcome::Failed
        );
        assert_eq!(
            probe_one_with(&fake, "not-a-target", PROBE_TIMEOUT),
            ProbeOutcome::Invalid
        );
        let attempts = fake.attempts();
        assert_eq!(attempts.len(), 4, "非法目标不发起连接");
        assert_eq!(
            attempts[0],
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443)
        );
    }

    #[test]
    fn connected_and_refused_are_both_reachable_and_only_those() {
        assert!(ProbeOutcome::Connected.is_reachable());
        assert!(ProbeOutcome::Refused.is_reachable());
        assert!(!ProbeOutcome::TimedOut.is_reachable());
        assert!(!ProbeOutcome::Failed.is_reachable());
        assert!(!ProbeOutcome::Invalid.is_reachable());
    }

    #[test]
    fn probe_all_is_strictly_one_attempt_each_serial_with_gap_between() {
        let fake = FakeConnector::new();
        let targets: Vec<String> = ["192.0.2.1:443", "192.0.2.2:1", "192.0.2.3:2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let started = Instant::now();
        let outcomes = probe_all_with(
            &fake,
            &targets,
            Duration::from_millis(150),
            Duration::from_millis(60),
        );
        let elapsed = started.elapsed();
        assert_eq!(
            outcomes,
            vec![
                ProbeOutcome::Connected,
                ProbeOutcome::Refused,
                ProbeOutcome::TimedOut
            ]
        );
        let attempts = fake.attempts();
        assert_eq!(attempts.len(), 3, "每个目标恰好一次尝试");
        assert_eq!(
            attempts.iter().map(|a| a.port()).collect::<Vec<_>>(),
            vec![443, 1, 2]
        );
        assert!(
            elapsed >= Duration::from_millis(120),
            "两次之间至少间隔 gap，总耗时 {elapsed:?}"
        );
        assert!(
            probe_all_with(
                &fake,
                &[],
                Duration::from_millis(1),
                Duration::from_millis(10)
            )
            .is_empty()
        );
    }

    #[test]
    fn probe_all_does_not_retry_and_respects_timeout_value_passed() {
        let fake = FakeConnector::new();
        let targets = vec!["192.0.2.9:2".to_string(), "192.0.2.9:3".to_string()];
        let outcomes = probe_all_with(
            &fake,
            &targets,
            Duration::from_millis(222),
            Duration::from_millis(0),
        );
        assert_eq!(outcomes, vec![ProbeOutcome::TimedOut, ProbeOutcome::Failed]);
        let attempts = fake.attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert!(attempts.iter().all(|a| a.1 == Duration::from_millis(222)));
    }

    #[test]
    fn default_disabled_keeps_network_state_and_never_creates_connector_attempts() {
        let adapters = vec![adapter("ExampleVPN", true)];
        let routes = vec![route("ExampleVPN", "192.0.2.0/24")];
        let cfg = config(
            false,
            vec![
                segment("192.0.2.0/24", SegmentOrigin::Scan, Some("192.0.2.1:443")),
                segment("198.51.100.0/24", SegmentOrigin::Scan, None),
                segment(
                    "203.0.113.0/24",
                    SegmentOrigin::Manual,
                    Some("198.51.100.1:1"),
                ),
                segment("198.51.100.0/25", SegmentOrigin::Manual, None),
            ],
        );
        let fake = FakeConnector::new();
        let states = merge_results(&cfg, &adapters, &routes, &fake, PROBE_TIMEOUT);
        assert!(fake.attempts().is_empty(), "开关关闭时零发包");
        assert_eq!(
            states[0].reachability,
            super::super::segments::Reachability::Reachable
        );
        assert_eq!(
            states[1].reachability,
            super::super::segments::Reachability::Unreachable
        );
        assert_eq!(
            states[2].reachability,
            super::super::segments::Reachability::Unprobed
        );
        assert_eq!(
            states[3].reachability,
            super::super::segments::Reachability::Unprobed
        );
    }

    #[test]
    fn enabled_probes_only_configured_targets_in_order_even_for_unshared_manual() {
        let adapters = vec![adapter("ExampleVPN", true)];
        let routes = vec![route("ExampleVPN", "192.0.2.0/24")];
        let cfg = config(
            true,
            vec![
                segment("192.0.2.0/24", SegmentOrigin::Scan, Some("192.0.2.1:443")),
                segment(
                    "198.51.100.0/24",
                    SegmentOrigin::Scan,
                    Some("198.51.100.1:2"),
                ),
                segment(
                    "203.0.113.0/24",
                    SegmentOrigin::Manual,
                    Some("203.0.113.1:1"),
                ),
                segment("198.51.100.0/25", SegmentOrigin::Manual, None),
            ],
        );
        let fake = FakeConnector::new();
        let states = merge_results(&cfg, &adapters, &routes, &fake, PROBE_TIMEOUT);
        assert_eq!(
            fake.attempts(),
            vec![
                SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
                SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 2),
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 1),
            ],
            "只探测填了目标的条目，且各一次"
        );
        assert_eq!(
            states[0].reachability,
            super::super::segments::Reachability::Reachable
        );
        assert_eq!(
            states[1].reachability,
            super::super::segments::Reachability::Unreachable,
            "探测失败覆盖默认档"
        );
        assert_eq!(
            states[2].reachability,
            super::super::segments::Reachability::Reachable,
            "手填条目填了目标并被拒绝也算通，不再是 Unprobed"
        );
        assert_eq!(
            states[3].reachability,
            super::super::segments::Reachability::Unprobed
        );
    }

    #[test]
    fn enabled_manual_unreachable_and_scan_offline_become_reachable_by_probe() {
        let adapters = vec![adapter("OtherNIC", true)];
        let routes = Vec::new();
        let cfg = config(
            true,
            vec![
                segment("192.0.2.0/24", SegmentOrigin::Scan, Some("192.0.2.1:443")),
                segment(
                    "203.0.113.0/24",
                    SegmentOrigin::Manual,
                    Some("203.0.113.1:2"),
                ),
            ],
        );
        let fake = FakeConnector::new();
        let states = merge_results(&cfg, &adapters, &routes, &fake, PROBE_TIMEOUT);
        assert_eq!(
            states[0].reachability,
            super::super::segments::Reachability::Reachable
        );
        assert_eq!(
            states[1].reachability,
            super::super::segments::Reachability::Unreachable
        );
    }

    #[test]
    fn empty_or_invalid_target_counts_unreachable_without_attempt() {
        let cfg = config(
            true,
            vec![
                segment("192.0.2.0/24", SegmentOrigin::Scan, Some("")),
                segment(
                    "198.51.100.0/24",
                    SegmentOrigin::Manual,
                    Some("not a target"),
                ),
            ],
        );
        let fake = FakeConnector::new();
        let states = merge_results(&cfg, &[], &[], &fake, PROBE_TIMEOUT);
        assert!(fake.attempts().is_empty());
        assert_eq!(
            states[0].reachability,
            super::super::segments::Reachability::Unreachable
        );
        assert_eq!(
            states[1].reachability,
            super::super::segments::Reachability::Unreachable
        );
    }

    #[test]
    fn scan_entries_follow_probe_results_for_active_selection_and_manual_always_ok() {
        let adapters = vec![adapter("ExampleVPN", true)];
        let routes = vec![route("ExampleVPN", "192.0.2.0/24")];
        let cfg = config(
            true,
            vec![
                segment("192.0.2.0/24", SegmentOrigin::Scan, Some("192.0.2.1:2")),
                segment(
                    "198.51.100.0/24",
                    SegmentOrigin::Manual,
                    Some("198.51.100.1:2"),
                ),
            ],
        );
        let fake = FakeConnector::new();
        let states = merge_results(&cfg, &adapters, &routes, &fake, PROBE_TIMEOUT);
        assert_eq!(scan_can_stay_active(&cfg.segments[0], &states), Some(false));
        assert_eq!(scan_can_stay_active(&cfg.segments[1], &states), None);
    }

    #[test]
    fn run_probe_reports_active_segments_changing_when_probe_flips_scan_state() {
        let adapters = vec![adapter("ExampleVPN", true)];
        let routes = vec![route("ExampleVPN", "192.0.2.0/24")];
        let mut scan_fail = segment("192.0.2.0/24", SegmentOrigin::Scan, Some("192.0.2.1:2"));
        scan_fail.shared = true;
        let mut manual_fail = segment(
            "198.51.100.0/24",
            SegmentOrigin::Manual,
            Some("198.51.100.1:2"),
        );
        manual_fail.shared = true;
        let cfg = config(true, vec![scan_fail.clone(), manual_fail.clone()]);
        let batch = run_probe(&cfg, &adapters, &routes, &FakeConnector::new());
        assert_eq!(
            batch.segments[0].reachability,
            super::super::segments::Reachability::Unreachable
        );
        assert_eq!(
            batch.segments[1].reachability,
            super::super::segments::Reachability::Unreachable
        );
        // 失效的扫描条目被剔除；手填条目哪怕探测不通也照常保留（既有口径）。
        assert_eq!(
            batch
                .active
                .iter()
                .map(|s| s.cidr.as_str())
                .collect::<Vec<_>>(),
            vec!["198.51.100.0/24"]
        );
        // 开关关掉后不探测，生效网段回到默认档（扫描条目只看网卡与路由 → 可达，保留）。
        let off = config(false, vec![scan_fail.clone(), manual_fail.clone()]);
        let off_batch = run_probe(&off, &adapters, &routes, &FakeConnector::new());
        assert_eq!(
            off_batch
                .active
                .iter()
                .map(|s| s.cidr.as_str())
                .collect::<Vec<_>>(),
            vec!["192.0.2.0/24", "198.51.100.0/24"]
        );
        // 勾了「失效时照常下发」的扫描条目即便探测不通也保留。
        let mut kept = cfg.clone();
        kept.segments[0].keep_when_unreachable = true;
        let kept_batch = run_probe(&kept, &adapters, &routes, &FakeConnector::new());
        assert_eq!(kept_batch.active.len(), 2);
    }

    #[test]
    fn batch_changed_compares_previous_snapshot() {
        let cfg = config(
            false,
            vec![segment("192.0.2.0/24", SegmentOrigin::Manual, None)],
        );
        let first = run_probe(&cfg, &[], &[], &FakeConnector::new());
        assert!(batch_changed(&[], &[], &first));
        assert!(!batch_changed(&first.segments, &first.active, &first));
    }
}
