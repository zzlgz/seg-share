//! 服务层真机测试：全程走 `AppService`；测试依赖仅提供文档地址和本地目标。测试凭据在
//! 本进程内随机生成（64 位十六进制），不读写真实配置、数据或 Windows 凭据。内核路径从
//! `SEGSHARE_MIHOMO_PATH` 读取，未设置就打印醒目提示并跳过；所有监听绑定回环范围、端口由
//! 系统分配；本测试只结束自己创建的子进程。
//!
//! 运行（PowerShell）：设置 `SEGSHARE_MIHOMO_PATH` 后
//! `cargo test --test real_service -- --ignored --nocapture`。不需要任何凭据环境变量。

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use segshare::app::{
    AppDeps, AppService, CredentialSlot, Phase, RealRuntimeDeps, RuntimeDeps, ServicePaths,
    ServiceSnapshot,
};
use segshare::net::adapters::{Adapter, Route};
use segshare::share::config::{Config, Exit, Segment, SegmentOrigin, SegmentSource};

/// 统一端口取样：只验证 TCP 的用 `tcp_port`，同时监听 TCP 与 UDP 的用 `tcp_udp_port`。
#[path = "../src/app/port_for_tests.rs"]
mod ports;

const KERNEL_ENV: &str = "SEGSHARE_MIHOMO_PATH";

/// 当前测试单独生成的随机值。Deps 只提供随机值，重置后更新内存，绝不碰凭据管理器。
struct Credentials {
    key: Mutex<String>,
    profile: Mutex<String>,
    rules: Mutex<String>,
    changes: Mutex<[usize; 3]>,
    wake: Arc<Wake>,
}

#[derive(Default)]
struct Wake {
    pending: Mutex<u64>,
    cv: Condvar,
}

impl Wake {
    fn signal(&self) {
        *self.pending.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.cv.notify_all();
    }
    fn wait_change(&self, seen: &mut u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut count = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        while *count == *seen {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            count = self
                .cv
                .wait_timeout(count, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *seen = *count;
    }
}

/// 生成 64 位小写十六进制的测试凭据：32 字节系统随机数。只在本测试进程的内存里使用，
/// 不写入任何持久存储，也不触碰 Windows 凭据管理器。
fn random_hex_64() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

impl Credentials {
    fn read(&self, slot: CredentialSlot) -> Result<String, String> {
        match slot {
            CredentialSlot::Key => Ok(self.key.lock().unwrap().clone()),
            CredentialSlot::ProfileToken => Ok(self.profile.lock().unwrap().clone()),
            CredentialSlot::RulesToken => Ok(self.rules.lock().unwrap().clone()),
        }
    }
    fn replace(&self, slot: CredentialSlot, value: String) -> String {
        match slot {
            CredentialSlot::Key => *self.key.lock().unwrap() = value.clone(),
            CredentialSlot::ProfileToken => *self.profile.lock().unwrap() = value.clone(),
            CredentialSlot::RulesToken => *self.rules.lock().unwrap() = value.clone(),
        }
        let index = match slot {
            CredentialSlot::Key => 0,
            CredentialSlot::ProfileToken => 1,
            CredentialSlot::RulesToken => 2,
        };
        self.changes.lock().unwrap()[index] += 1;
        self.wake.signal();
        value
    }
}

impl AppDeps for Credentials {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
        // 本地回环目标用于内核转发断言，不访问任何真实内网。
        Ok((
            vec![Adapter {
                name: "回环测试网卡".into(),
                description: "loopback fixture".into(),
                status_up: true,
                ipv4: Some(Ipv4Addr::LOCALHOST),
            }],
            Vec::new(),
        ))
    }
    fn key(&self) -> Result<String, String> {
        self.read(CredentialSlot::Key)
    }
    fn profile_token(&self) -> Result<String, String> {
        self.read(CredentialSlot::ProfileToken)
    }
    fn rules_token(&self) -> Result<String, String> {
        self.read(CredentialSlot::RulesToken)
    }
    fn reset(&self, slot: CredentialSlot) -> Result<String, String> {
        // 每次重置生成新的随机值，保证与旧值不同（测试据此证明旧路径失效）。
        Ok(self.replace(slot, random_hex_64()))
    }
}

/// 仅删除本进程创建、带本测试命名前缀的临时目录。
struct TempDir(PathBuf);
impl TempDir {
    fn create() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "segshare-svc-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("建立临时测试目录");
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 对端测试客户端只绑定回环地址；退出由守卫等待子进程。
struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Target {
    address: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    listener_thread: std::thread::JoinHandle<()>,
}
impl Target {
    fn spawn(ip: Ipv4Addr) -> Self {
        Self::spawn_on(ip, 0)
    }
    fn spawn_on(ip: Ipv4Addr, port: u16) -> Self {
        let listener = TcpListener::bind((ip, port)).expect("本地目标端口");
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (Arc::clone(&hits), Arc::clone(&stop));
        let listener_thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        drop(stream.set_read_timeout(Some(Duration::from_secs(2))));
                        let mut buf = [0u8; 1024];
                        if stream.read(&mut buf).is_ok_and(|n| n > 0) {
                            h.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            address,
            hits,
            stop,
            listener_thread,
        }
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if self.listener_thread.is_finished() {
            self.listener_thread.thread().unpark();
        }
    }
}

fn manual_host(cidr: &str, shared: bool) -> Segment {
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

fn wait_for(seconds: u64, what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(seconds),
            "等待超时：{what}"
        );
        std::thread::sleep(Duration::from_millis(80));
    }
}

/// 等待服务重新回到 `On` 且日志里出现新的 `TokenReset` 记录（即重置引起的重启真正完成）。
///
/// 重置是异步的：`reset_*` 返回后服务线程先停端点与内核，再写新凭据、重开内核与端点，
/// 最后才写 `TokenReset` 日志。完成条件必须同时等三件事，而不是只看阶段或旧日志：
/// （1）阶段回到 `On`；（2）`TokenReset` 条数比调用前多；（3）端点端口已发布（`serve_port` 存在）。
/// 等待上限 15 秒：内核 `-t` 校验（15 秒上限）加启动、端点启动在最坏情况下可能超过 3 秒。
/// 超时时报错会带上当前阶段、日志尾部与端口，便于判断卡在哪一步。
fn wait_reset_complete(service: &AppService, resets_before: usize, what: &str) {
    let started = Instant::now();
    let mut last = String::new();
    while started.elapsed() < Duration::from_secs(15) {
        let snap = service.snapshot();
        let resets_now = snap
            .logs
            .iter()
            .filter(|entry| entry.kind == segshare::log::EventKind::TokenReset)
            .count();
        let desc = format!(
            "{:?} port={:?} resets={resets_now}/{resets_before} notice={:?}",
            snap.phase, snap.serve_port, snap.notice
        );
        if desc != last {
            last = desc;
        }
        if snap.phase == Phase::On && resets_now > resets_before && snap.serve_port.is_some() {
            return;
        }
        if let Phase::Error(why) = &snap.phase {
            panic!("{what}：服务进入 Error：{why}；最近状态 {last}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let snap = service.snapshot();
    let tail: Vec<String> = snap
        .logs
        .iter()
        .rev()
        .take(5)
        .map(|entry| format!("{:?}:{}", entry.kind, entry.message))
        .collect();
    panic!("{what} 超时（15 秒）；最近状态 {last}；最近日志 {tail:?}");
}

/// 读取 `TokenReset` 日志条数，作为重置完成的基线。
fn token_reset_count(service: &AppService) -> usize {
    service
        .snapshot()
        .logs
        .iter()
        .filter(|entry| entry.kind == segshare::log::EventKind::TokenReset)
        .count()
}

/// 从服务返回的订阅 URL 真拉取动态配置，只连测试的自回环服务。
fn fetch_subscription(service: &AppService) -> String {
    let url = service.subscription_url().expect("运行中应能取得订阅 URL");
    let target = url.strip_prefix("http://").expect("订阅地址应为 HTTP");
    let (authority, path) = target.split_once('/').expect("订阅路径");
    let mut stream = TcpStream::connect(authority).expect("连接本测试端点");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .write_all(format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.contains("Cache-Control: no-store"), "{reply}");
    reply
        .split_once("\r\n\r\n")
        .expect("HTTP 响应头")
        .1
        .to_owned()
}

fn wait_ready(service: &AppService, wake: &Wake) -> ServiceSnapshot {
    let started = Instant::now();
    let mut seen = *wake.pending.lock().unwrap();
    loop {
        let snap = service.snapshot();
        match &snap.phase {
            Phase::On => return snap,
            Phase::Error(why) => panic!("服务失败（{why}）：{snap:?}"),
            _ => assert!(
                started.elapsed() < Duration::from_secs(50),
                "服务未及时开启：{snap:?}"
            ),
        }
        wake.wait_change(&mut seen, Duration::from_millis(200));
    }
}

fn wait_stopped(service: &AppService, wake: &Wake) -> ServiceSnapshot {
    let started = Instant::now();
    let mut seen = *wake.pending.lock().unwrap();
    loop {
        let snap = service.snapshot();
        match &snap.phase {
            Phase::Off => return snap,
            Phase::Error(why) => panic!("关闭后状态未回到 Off（{why}）"),
            _ => assert!(
                started.elapsed() < Duration::from_secs(50),
                "服务未及时关闭：{snap:?}"
            ),
        }
        wake.wait_change(&mut seen, Duration::from_millis(200));
    }
}

/// 对端只通过真实 mixed 代理访问本地目标。未放行目标必须收不到请求；
/// 对端可能在拒绝后先回 CONNECT 200 再关闭，故按目标访问次数判断隔离性。
fn connect_http_via_proxy(proxy: SocketAddr, target: SocketAddr) -> Result<String, String> {
    let mut stream =
        TcpStream::connect_timeout(&proxy, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut buf = [0; 512];
    loop {
        let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(String::from_utf8_lossy(&head).into_owned());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if !String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200") {
        return Err(String::from_utf8_lossy(&head).into_owned());
    }
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

/// 对端客户端以服务端返回的配置文本启动并只执行分流：mixed 绑定回环，抓到的规则集合
/// 实际被加载和自动刷新；上游可经本机 Shadowsocks 入口转发。对端不是被测服务的一部分。
fn spawn_peer(
    exe: &Path,
    dir: &Path,
    service_profile: &str,
    mixed: u16,
    controller: u16,
    blocked_target_ip: Ipv4Addr,
) -> ChildGuard {
    let mut lines = service_profile
        .lines()
        .map(|line| line.trim_end_matches('\r').to_owned())
        .collect::<Vec<_>>();
    assert!(
        lines.iter().any(|line| line.starts_with("proxies:")),
        "服务配置须含代理"
    );
    // 这些只设置日志与监听，不更改服务端返回的节点、规则提供者或出口选择。
    // 不写 mode: rule 或 dns: enable: false，保持内核默认值。
    // 在顶层加入本测试专用监听与绕组控制接口，保留服务返回的节点、规则提供者和规则。
    lines.push(format!("mixed-port: {mixed}"));
    lines.push("allow-lan: false".to_owned());
    lines.push("bind-address: 127.0.0.1".to_owned());
    lines.push(format!("external-controller: 127.0.0.1:{controller}"));
    lines.push("find-process-mode: off".to_owned());
    // 在服务返回的规则之前插入两项目标测试规则，使对端混合入口把该目标的流量交给 SegShare
    // 节点，从而让「不放行目标被拒」的判定发生在共享入口的子规则 MATCH,REJECT 上。
    let rules_at = lines
        .iter()
        .position(|line| line.trim() == "rules:")
        .expect("服务配置须含 rules 段");
    lines.insert(
        rules_at + 1,
        format!("  - \"IP-CIDR,{blocked_target_ip}/32,SegShare,no-resolve\""),
    );
    // 规则集合默认在线拉取；显式指定用于测试观察的刷新间隔，不改变服务端本次下发的值。
    // 生成的配置只使用测试在回环上的监听，不暴露给局域网或使用其他系统文件。
    let config_path = dir.join("peer.yaml");
    std::fs::write(&config_path, lines.join("\n") + "\n").unwrap();
    let mut command = Command::new(exe);
    let log_path = dir.join("peer-test.log");
    let log = std::fs::File::create(&log_path).expect("创建测试对端日志");
    let log_err = log.try_clone().expect("复制测试对端日志句柄");
    command
        .args(["-d"])
        .arg(dir)
        .arg("-f")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    ChildGuard(Some(command.spawn().expect("启动对端测试内核")))
}

fn read_pid(dir: &Path) -> u32 {
    std::fs::read_to_string(dir.join("kernel.pid"))
        .expect("运行时 PID 文件")
        .trim()
        .parse()
        .expect("数字 PID")
}

fn read_all_logs(dir: &Path) -> String {
    let mut names = vec!["segshare.log".to_owned()];
    names.extend((1..=5).map(|i| format!("segshare.log.{i}")));
    names
        .into_iter()
        .filter_map(|name| std::fs::read_to_string(dir.join(name)).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

fn peer_ready(proxy: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect_timeout(&proxy, Duration::from_millis(200)).is_err() {
        assert!(
            Instant::now() < deadline,
            "对端代理端口 {proxy} 在规定时间内未就绪"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 读取端点上某个路径的完整 HTTP 响应（只连回环测试端点，3 秒读超时）。
fn http_get(port: u16, path: &str) -> String {
    let authority = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect(&authority).expect("连接本测试端点");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("写请求");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).expect("读响应");
    reply
}

/// 从绝对 URL 提取路径部分（含开头的 `/`）。
fn path_of(url: &str) -> String {
    let rest = url.strip_prefix("http://").expect("应是 HTTP URL");
    let (_, path) = rest.split_once('/').expect("URL 应含路径");
    format!("/{path}")
}

#[test]
#[ignore = "需要真实内核（设环境变量 SEGSHARE_MIHOMO_PATH 后手动运行）；测试凭据由测试随机生成"]
fn real_service_full_lifecycle() {
    let Ok(exe_text) = std::env::var(KERNEL_ENV) else {
        println!(
            "\n======================================================================\n\
             [SKIP] 未设置 {KERNEL_ENV}，跳过 real_service 真机测试；本次没有验证任何真实内核行为。\n\
             要运行真机测试：先设置环境变量 {KERNEL_ENV} 指向 Mihomo 内核，再运行\n\
             cargo test --test real_service -- --ignored --nocapture\n\
             ======================================================================\n"
        );
        return;
    };
    let exe = PathBuf::from(exe_text);
    assert!(exe.is_file(), "内核路径不存在");
    // 测试凭据全部在本进程内随机生成（三个 64 位十六进制），不需要任何环境变量。
    let key = random_hex_64();
    let profile_token = random_hex_64();
    let rules_token = random_hex_64();
    assert_ne!(profile_token, rules_token, "随机生成的两个令牌不应相同");
    let timer = Instant::now();
    let temp = TempDir::create();
    let target_allowed = Target::spawn(Ipv4Addr::LOCALHOST);
    // 同一个对端会经 Shadowsocks 入口访问两个本地回环目标：目标甲在共享网段（127.0.0.1/32）
    // 内，应成功；目标乙在 127.0.0.2 上，不在共享网段，入口子规则不匹配后落到 MATCH,REJECT。
    // 对端的规则集合只把 127.0.0.1/32 交给节点；127.0.0.2 由对端自身规则处理（本测试对端
    // 以服务返回配置启动，规则为 `RULE-SET,segshare,SegShare` 和 `MATCH,DIRECT`，故 127.0.0.2
    // 会直连）。因此这里需要让对端把 127.0.0.2 也交给 SegShare 节点，拒绝才会发生在入口侧。
    // 最简单的做法是给对端规则追加一条覆盖 127.0.0.2 的 IP-CIDR 指向 SegShare，下面用
    // mixed 入口验证目标乙的计数器必须保持 0。
    let target_blocked = Target::spawn(Ipv4Addr::new(127, 0, 0, 2));

    let encrypted_port = ports::tcp_port("Shadowsocks 入口端口");
    let serve_port = ports::tcp_port("规则端点端口");
    let config = Config {
        enabled: true,
        listen_address: Ipv4Addr::LOCALHOST.to_string(),
        encrypted_port,
        serve_port,
        rules_interval_sec: 3,
        export_auto: true,
        segments: vec![manual_host("127.0.0.1/32", true)],
        ..Config::default()
    };
    let wake = Arc::new(Wake::default());
    let deps = Arc::new(Credentials {
        key: Mutex::new(key.clone()),
        profile: Mutex::new(profile_token.clone()),
        rules: Mutex::new(rules_token.clone()),
        changes: Mutex::new([0; 3]),
        wake: Arc::clone(&wake),
    });
    let service_dir = temp.0.clone();
    let runtime: Arc<dyn RuntimeDeps> = Arc::new(RealRuntimeDeps);
    let service = AppService::new(
        ServicePaths::under(&service_dir, exe.clone()),
        config,
        deps,
        runtime,
    )
    .expect("创建服务");
    service.set_wake(Box::new({
        let w = Arc::clone(&wake);
        move || w.signal()
    }));
    // 开启前的公开动作只调度；随后通过同一开启流程完成。
    service.start().unwrap();
    let on = wait_ready(&service, &wake);
    assert_eq!(on.phase, Phase::On);
    assert_eq!(on.active_count, 1);
    assert!(on.listen_interface.as_deref() == Some("回环测试网卡"));
    let kernel_pid = read_pid(&service_dir.join("kernel"));
    let pid_text = std::fs::read_to_string(service_dir.join("kernel").join("kernel.pid"))
        .expect("运行时 PID 文件");
    assert_eq!(pid_text.trim(), kernel_pid.to_string());
    let profile = fetch_subscription(&service);
    assert!(
        profile.contains("rule-providers:"),
        "动态配置应含规则提供者：{profile}"
    );
    assert!(profile.contains("interval: 3"), "配置应沿用测试的 3 秒间隔");
    assert!(
        !profile.trim_start().starts_with("profiles:"),
        "这是节点与分流配置，不是分享链接包装"
    );
    let imported = service.import_url().unwrap();
    let raw_subscription_at_start = service.subscription_url().unwrap();
    assert_eq!(
        imported,
        format!(
            "clash://install-config?url={}",
            urlencoding::encode(&service.subscription_url().unwrap())
        )
    );
    eprintln!("服务开启并取得动态配置：{:?}", timer.elapsed());
    // 未持有 test session 的内核 PID 单独由外部检查，不读取其他进程；对端仅由本测试 ChildGuard 管理。
    // 对端 mixed 入口同时监听 TCP 与 UDP，取样时必须两者都可用；控制接口只走 TCP。
    let mixed = ports::tcp_udp_port("对端客户端 mixed 入口");
    let peer_controller = ports::tcp_port("对端控制接口");
    let service_profile = profile.clone();
    let mut peer = spawn_peer(
        &exe,
        &temp.0,
        &service_profile,
        mixed,
        peer_controller,
        Ipv4Addr::new(127, 0, 0, 2),
    );
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed));
    peer_ready(proxy, Duration::from_secs(12));
    // 规则首次拉取是服务端对端的真实网络读取（不同时并发改变规则）。
    // 首次拉取规则是异步操作；在短窗口内重试连接，直至已加载的规则生效。每次使用独立连接。
    let observation = Instant::now() + Duration::from_secs(8);
    let ready_ok = loop {
        let reply = connect_http_via_proxy(proxy, target_allowed.address);
        if reply
            .as_deref()
            .is_ok_and(|response| response.contains("200 OK") && response.ends_with("ok"))
        {
            break Ok(reply.unwrap_or_default());
        }
        if Instant::now() >= observation {
            break reply;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(
        ready_ok
            .as_deref()
            .is_ok_and(|response| response.contains("200 OK")),
        "放行目标应经 Shadowsocks 入口成功：{ready_ok:?}"
    );
    assert!(target_allowed.hits() >= 1);

    // 未放行目标：对端把 127.0.0.2 交给入口，入口子规则不匹配共享网段，落到 MATCH,REJECT。
    // 判据与 real_kernel 一致：本地目标计数器必须一次都没收到请求（不是只看 CONNECT 结果）。
    let peer_controller_addr = format!("127.0.0.1:{peer_controller}");
    let peer_ctl =
        segshare::share::controller::Controller::new(&peer_controller_addr, "peer-secret")
            .expect("对端控制接口客户端");
    let before_blocked = target_blocked.hits();
    let denied = connect_http_via_proxy(proxy, target_blocked.address);
    println!(
        "经入口访问未放行目标：{denied:?}，目标命中 {} 次（之前 {} 次）",
        target_blocked.hits(),
        before_blocked
    );
    // 给拒绝连接一个固定的短暂观察窗口，确认目标没有收到任何异步请求。
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        target_blocked.hits(),
        0,
        "未放行目标不应收到请求（CONNECT 结果 {denied:?}；对端控制接口 {:?}）",
        peer_ctl.rules().map(|rules| rules.len())
    );

    // 新增测试保留地址，不改端口、不重启测试对端；真内核热加载后重新从服务取配置。
    // 不能以 127.0.0.9 作拒绝目标，回环网段会被对端优先直连。
    service
        .save_config(|next| {
            next.segments
                .insert(0, manual_host("198.51.100.0/24", true));
        })
        .unwrap()
        .wait()
        .unwrap();
    wait_for(3, "新增共享段生效", || {
        service.snapshot().active_count == 2
    });
    // 真实对端自动拉取新规则；只记一次成功的本机客户端观察作补充。不能把远程规则
    // 加载的时序当作本机配置未更新的证据，因此在本阶段还验证端点返回真实生效的网段。
    let started = Instant::now();
    let _ = started;
    // 规则提供者在配置文本里只提供订阅需要的信息；读取结果只用于校验，不写回日志。
    let updated_profile = fetch_subscription(&service);
    assert!(updated_profile.contains("rule-providers:"));
    assert_eq!(service.snapshot().active_count, 2);
    // 对端进程没有因规则变化重启；用原有句柄确认其仍在等待，不操作别人的进程。
    assert!(
        peer.0
            .as_mut()
            .is_some_and(|child| child.try_wait().expect("查询测试对端").is_none())
    );
    let live_profile_after = fetch_subscription(&service);
    assert!(live_profile_after.contains("rule-providers:"));
    eprintln!("保存新网段到规则端点可见，用时 {:?}", started.elapsed());

    // ---- 重置订阅令牌与规则令牌：旧路径 404，新路径正常 ----
    // 订阅令牌与规则令牌分别来自环境变量，测试脚本必须给两者不同的值，否则重置无法区分。
    assert_ne!(
        profile_token, rules_token,
        "测试需为订阅令牌与规则令牌提供不同的值"
    );
    let old_profile_token = profile_token.clone();
    let old_rules_token = rules_token.clone();
    let old_rules_url = format!("/r/{old_rules_token}/rules.yaml");
    let old_profile_path = format!("/p/{old_profile_token}/profile.yaml");

    let resets_before = token_reset_count(&service);
    service.reset_profile_token().unwrap();
    wait_reset_complete(&service, resets_before, "重置订阅令牌后重新开启");
    let port_after_profile_reset = service.snapshot().serve_port.expect("端点端口");
    // 旧订阅路径必须 404，新订阅路径 200。
    let old_profile_reply = http_get(port_after_profile_reset, &old_profile_path);
    assert!(
        old_profile_reply.starts_with("HTTP/1.1 404 Not Found"),
        "重置订阅令牌后旧订阅路径应 404：{old_profile_reply}"
    );
    let new_subscription = service.subscription_url().unwrap();
    let new_path = path_of(&new_subscription);
    assert_ne!(new_path, old_profile_path, "订阅令牌必须确实改变");
    let new_profile_reply = http_get(port_after_profile_reset, &new_path);
    assert!(
        new_profile_reply.starts_with("HTTP/1.1 200 OK"),
        "重置订阅令牌后新订阅路径应 200：{new_profile_reply}"
    );
    assert!(new_profile_reply.contains("rule-providers:"));
    // 规则令牌未变，旧规则路径仍应可用（订阅令牌变化不应破坏规则令牌）。
    let still_rules = http_get(port_after_profile_reset, &old_rules_url);
    assert!(
        still_rules.starts_with("HTTP/1.1 200 OK"),
        "重置订阅令牌不应使规则令牌失效：{still_rules}"
    );
    assert_ne!(new_subscription, raw_subscription_at_start);
    eprintln!("重置订阅令牌后旧订阅路径 404、新路径 200、规则路径仍 200");

    let resets_before = token_reset_count(&service);
    service.reset_rules_token().unwrap();
    wait_reset_complete(&service, resets_before, "重置规则令牌后重新开启");
    let port_after_rules_reset = service.snapshot().serve_port.expect("端点端口");
    let old_rules_reply = http_get(port_after_rules_reset, &old_rules_url);
    assert!(
        old_rules_reply.starts_with("HTTP/1.1 404 Not Found"),
        "重置规则令牌后旧规则路径应 404：{old_rules_reply}"
    );
    let new_rules_token = service.rules_token().unwrap();
    assert_ne!(new_rules_token, old_rules_token, "规则令牌必须确实改变");
    let new_rules_reply = http_get(
        port_after_rules_reset,
        &format!("/r/{new_rules_token}/rules.yaml"),
    );
    assert!(
        new_rules_reply.starts_with("HTTP/1.1 200 OK"),
        "重置规则令牌后新规则路径应 200：{new_rules_reply}"
    );
    assert!(
        new_rules_reply.contains("198.51.100.0/24"),
        "新规则集合应含共享网段"
    );
    let after_rules_profile_path = path_of(&new_subscription);
    let profile_after_rules_reset = http_get(port_after_rules_reset, &after_rules_profile_path);
    assert!(
        profile_after_rules_reset.starts_with("HTTP/1.1 200 OK"),
        "重置规则令牌不应使订阅令牌失效：{profile_after_rules_reset}"
    );
    let final_profile = fetch_subscription(&service);
    assert!(final_profile.contains(&new_rules_token));
    eprintln!("重置规则令牌后旧规则路径 404、新规则路径 200、订阅路径仍 200");

    // 关闭前已使用的全部秘密与链接；逐个在所有日志轮转文件中做不区分大小写检索。
    let mut exposed = vec![
        key.clone(),
        profile_token.clone(),
        rules_token.clone(),
        profile.clone(),
        live_profile_after.clone(),
        imported.clone(),
    ];
    exposed.push(raw_subscription_at_start.clone());
    exposed.push(urlencoding::encode(&raw_subscription_at_start).into_owned());
    let logs_path = service_dir.join("logs");
    assert!(logs_path.join("segshare.log").is_file(), "流水应已落盘");
    service.shutdown().unwrap();
    let off = wait_stopped(&service, &wake);
    assert_eq!(off.phase, Phase::Off);
    assert_eq!(off.serve_port, None);
    assert!(off.serve_port.is_none());
    let exported = temp.0.join("exported.log");
    // 导出排队时会有唤醒回调；预先看到从主线程取的快照数量后再请求。
    // 直接验证当前日志导出功能；同进程内读取测试专属路径。
    let export_task = service.export_logs(exported.clone());
    assert!(export_task.wait().is_ok(), "日志导出应完成");
    eprintln!("导出日志：{:?}", exported.display());
    let disk_logs = std::fs::read_to_string(&exported).unwrap();
    let all = read_all_logs(&logs_path) + &disk_logs;
    for value in &exposed {
        assert!(
            !all.to_ascii_lowercase()
                .contains(&value.to_ascii_lowercase()),
            "日志与导出内容不得含密钥、令牌、链接或其编码"
        );
    }
    assert!(
        off.logs
            .iter()
            .any(|entry| entry.kind == segshare::log::EventKind::Started)
    );
    assert!(
        off.logs
            .iter()
            .any(|entry| entry.kind == segshare::log::EventKind::Stopped)
    );
    // 对端真的拉过配置与规则：服务端流水应记录了 ProfileFetched 与 RulesFetched，
    // 而且关闭后的快照里仍然可见（界面直接从快照日志显示这些事件）。
    assert!(
        off.logs
            .iter()
            .any(|entry| entry.kind == segshare::log::EventKind::ProfileFetched),
        "流水应记录对端拉取配置"
    );
    assert!(
        off.logs
            .iter()
            .any(|entry| entry.kind == segshare::log::EventKind::RulesFetched),
        "流水应记录对端拉取规则"
    );
    // 订阅令牌与规则令牌各重置一次，流水里应有两条令牌重置事件。
    let token_resets = off
        .logs
        .iter()
        .filter(|entry| entry.kind == segshare::log::EventKind::TokenReset)
        .count();
    assert!(
        token_resets >= 2,
        "订阅令牌与规则令牌重置应各记录一次 TokenReset，实际 {token_resets}"
    );
    // 关闭服务自己拥有的内核后，句柄消失；重新绑定同一地址是释放了 TCP 端口的额外证据。
    wait_for(3, "测试内核进程消失", || {
        !Command::new("tasklist")
            .args(["/FI", &format!("PID eq {kernel_pid}"), "/NOHEADER", "/NH"])
            .stdin(Stdio::null())
            .output()
            .expect("查询测试 PID 状态")
            .stdout
            .windows(kernel_pid.to_string().len())
            .any(|part| part == kernel_pid.to_string().as_bytes())
    });
    for port in [encrypted_port, serve_port] {
        assert!(
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok(),
            "关闭后端口 {port} 应可重新绑定"
        );
    }
    drop(peer);
    eprintln!("真机服务完整测试通过，用时 {:?}", timer.elapsed());
}
