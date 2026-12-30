//! M5 验收的服务层真机测试：AC-5b/5c、AC-6、AC-7、AC-8、AC-9、AC-11、AC-12、AC-18。
//!
//! 与 `tests/real_kernel.rs`、`tests/real_service.rs` 互补：那两份覆盖配置 -t 校验、规则集自动更新
//! 的机制本身、关闭释放端口、令牌重置与入口转发；这里覆盖「运行中网段/勾选/总开关变化后，对端
//! 通过真实 Mihomo 实际能不能到」「不带令牌的端点 404」「强杀隔离实例再启动」。
//!
//! 约定：
//! - 全部标 `#[ignore]`，需要环境变量 `SEGSHARE_MIHOMO_PATH` 指向本地 Mihomo 可执行文件；未设置
//!   时直接返回并打印 `[SKIP]`，不算验证。
//! - 只绑回环：服务监听 `127.0.0.1`；测试里的 HTTP 目标绑在 127.0.0.0/8 的保留回环地址
//!   `127.0.0.21`（共享段）、`127.0.0.22`（照常共享段）、`127.0.0.41`（非共享段）。不改系统路由，
//!   不碰真实网卡，共享段是 `127.0.0.21/32` 这样的回环主机路由，内核按精确 CIDR 匹配。
//! - 凭据只在测试进程内存里随机生成，不读写 Windows 凭据管理器；临时目录丢弃时（含断言失败）
//!   删除；只结束本测试启动的子进程，绝不按进程名结束别的进程。
//!
//! 运行：`$env:SEGSHARE_MIHOMO_PATH='...'; cargo test --test real_acceptance -- --ignored --nocapture`

use std::collections::HashMap;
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
use segshare::share::config::{Config, Exit, ProxyProto, Segment, SegmentOrigin, SegmentSource};
use segshare::share::controller::Controller;
use segshare::share::kernel::{ERROR_LOG_FILE, PID_FILE};

/// 统一端口取样：只验证 TCP 的用 `tcp_port`，同时监听 TCP 与 UDP 的用 `tcp_udp_port`。
#[path = "../src/app/port_for_tests.rs"]
mod ports;

const KERNEL_ENV: &str = "SEGSHARE_MIHOMO_PATH";

fn mihomo_path() -> Option<PathBuf> {
    let Ok(value) = std::env::var(KERNEL_ENV) else {
        println!("[SKIP] 未设置 {KERNEL_ENV}，本次没有验证任何真实内核行为");
        return None;
    };
    let path = PathBuf::from(value);
    assert!(path.is_file(), "{KERNEL_ENV} 指向的文件不存在");
    Some(path)
}

/// 每个测试独立的临时目录；丢弃时（含断言失败展开）尽力删除。
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "segshare-accept-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录");
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        for _ in 0..50 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn random_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 注入「当前系统快照」的依赖：`adapters`/`routes` 可被测试替换，每次重新扫描读最新一份。
/// 凭据只在本进程内存里，不碰凭据管理器。
struct FenceDeps {
    system: Mutex<(Vec<Adapter>, Vec<Route>)>,
    key: String,
    profile: String,
    rules: String,
}

impl FenceDeps {
    fn new(adapters: Vec<Adapter>, routes: Vec<Route>) -> Arc<Self> {
        Arc::new(Self {
            system: Mutex::new((adapters, routes)),
            key: random_hex(),
            profile: random_hex(),
            rules: random_hex(),
        })
    }
    fn set(&self, adapters: Vec<Adapter>, routes: Vec<Route>) {
        *self.system.lock().unwrap() = (adapters, routes);
    }
}

impl AppDeps for FenceDeps {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
        Ok(self.system.lock().unwrap().clone())
    }
    fn key(&self) -> Result<String, String> {
        Ok(self.key.clone())
    }
    fn profile_token(&self) -> Result<String, String> {
        Ok(self.profile.clone())
    }
    fn rules_token(&self) -> Result<String, String> {
        Ok(self.rules.clone())
    }
    fn reset(&self, _slot: CredentialSlot) -> Result<String, String> {
        Err("验收测试不重置凭据".to_owned())
    }
}

/// 给服务唤醒用的极简条件变量（只用于等待状态变化，不参与断言）。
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

fn wait_phase(service: &AppService, wake: &Wake, want: &Phase, what: &str) -> ServiceSnapshot {
    let started = Instant::now();
    let mut seen = *wake.pending.lock().unwrap();
    loop {
        let snap = service.snapshot();
        if &snap.phase == want {
            return snap;
        }
        if matches!(snap.phase, Phase::Error(_)) {
            panic!("{what}：服务进入 Error：{snap:?}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{what}：服务未在 60 秒内到达 {want:?}：{snap:?}"
        );
        wake.wait_change(&mut seen, Duration::from_millis(100));
    }
}

/// 本机回环上的 HTTP 目标：accept 后读到请求即回 `200 OK ... ok`，记录被访问次数。
struct Target {
    address: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Target {
    fn spawn_on(ip: Ipv4Addr) -> Self {
        let listener = TcpListener::bind((ip, 0)).expect("绑定本测试回环目标");
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (Arc::clone(&hits), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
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
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            address,
            hits,
            stop,
            thread: Some(thread),
        }
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// 对端测试内核守卫：只结束本测试启动的子进程。
struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// 对端配置的基础部分：mixed 入口与控制接口只绑回环。
fn peer_base(mixed_port: u16, controller_port: u16) -> String {
    format!(
        "mode: rule\nlog-level: info\nipv6: false\nallow-lan: false\nbind-address: 127.0.0.1\nmixed-port: {mixed_port}\nexternal-controller: 127.0.0.1:{controller_port}\nsecret: \"peer-secret\"\nfind-process-mode: off\n"
    )
}

fn manual_system(cidr: &str, shared: bool) -> Segment {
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

/// 以 `mihomo -d <home> -f <config>` 启动内核（无窗口），日志写到 home 下的两个文件。
fn spawn_kernel(exe: &Path, home: &Path, config: &Path, out_name: &str, err_name: &str) -> Child {
    let out = std::fs::File::create(home.join(out_name)).expect("创建输出日志");
    let err = std::fs::File::create(home.join(err_name)).expect("创建错误日志");
    let mut command = Command::new(exe);
    command
        .arg("-d")
        .arg(home)
        .arg("-f")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    command.spawn().expect("启动内核")
}

fn wait_listen(address: SocketAddr, timeout: Duration, what: &str) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
        assert!(
            Instant::now() < deadline,
            "{what} 在 {timeout:?} 内没有监听 {address}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 经对端 mixed 入口（HTTP CONNECT）访问目标；正文以 `ok` 结尾成功。
fn fetch_via_proxy(proxy: SocketAddr, address: SocketAddr) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(3))
        .map_err(|e| format!("连对端 {proxy} 失败：{e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
        .map_err(|e| format!("写 CONNECT 失败：{e}"))?;
    let mut response = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("读 CONNECT 响应失败：{e}"))?;
        if n == 0 {
            return Err(format!(
                "CONNECT 响应被关闭：{}",
                String::from_utf8_lossy(&response)
            ));
        }
        response.extend_from_slice(&buf[..n]);
        if response.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&response).into_owned();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!(
            "CONNECT 未建立：{}",
            head.lines().next().unwrap_or("")
        ));
    }
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("写 GET 失败：{e}"))?;
    let mut body = Vec::new();
    stream
        .read_to_end(&mut body)
        .map_err(|e| format!("读目标响应失败：{e}"))?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// 经对端 mixed 入口反复尝试一次转发，直到拿到「200 OK 且正文以 ok 结尾」或超时。
fn wait_forwarded(
    proxy: SocketAddr,
    address: SocketAddr,
    timeout: Duration,
) -> Result<String, String> {
    let started = Instant::now();
    loop {
        let reply = fetch_via_proxy(proxy, address);
        if reply
            .as_deref()
            .is_ok_and(|text| text.contains("200 OK") && text.ends_with("ok"))
        {
            return reply;
        }
        if started.elapsed() >= timeout {
            return reply;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn is_ok(reply: &Result<String, String>) -> bool {
    reply
        .as_deref()
        .is_ok_and(|text| text.contains("200 OK") && text.ends_with("ok"))
}

fn ok_now(proxy: SocketAddr, address: SocketAddr) -> bool {
    is_ok(&fetch_via_proxy(proxy, address))
}

/// 经对端 mixed 入口反复尝试一次转发，直到拿到成功或超时；返回是否成功。
fn ok_within(proxy: SocketAddr, address: SocketAddr, timeout: Duration) -> bool {
    let started = Instant::now();
    loop {
        if ok_now(proxy, address) {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn log_text(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
}

struct TestPeer {
    proxy: SocketAddr,
    _guard: ChildGuard,
}

/// 服务核心：共享段与非共享段都用回环保留地址（127.0.0.0/8）。`rules_interval_sec` 固定为 2 秒，
/// 验证的是「最迟 60 秒内由对端自动更新生效」这一机制；默认值 60 秒只影响最坏时延，不影响机制。
struct Scenario {
    service: Arc<AppService>,
    deps: Arc<FenceDeps>,
    wake: Arc<Wake>,
    dir: TempDir,
    encrypted_port: u16,
    serve_port: u16,
}

impl Scenario {
    fn start(label: &str, exe: &Path, config: Config, deps: Arc<FenceDeps>) -> Self {
        let dir = TempDir::new(label);
        let wake = Arc::new(Wake::default());
        let service = AppService::new(
            ServicePaths::under(dir.path(), exe.to_path_buf()),
            config,
            Arc::clone(&deps) as Arc<dyn AppDeps>,
            Arc::new(RealRuntimeDeps) as Arc<dyn RuntimeDeps>,
        )
        .expect("创建服务");
        {
            let w = Arc::clone(&wake);
            service.set_wake(Box::new(move || w.signal()));
        }
        let cfg = service.load_config();
        let (encrypted_port, serve_port) = (cfg.encrypted_port, cfg.serve_port);
        Self {
            service,
            deps,
            wake,
            dir,
            encrypted_port,
            serve_port,
        }
    }
    fn on(&self) -> ServiceSnapshot {
        self.service.start().unwrap();
        wait_phase(&self.service, &self.wake, &Phase::On, "开启共享")
    }
    fn shutdown(self) {
        let _ = self.service.shutdown();
        let _ = wait_phase(&self.service, &self.wake, &Phase::Off, "退出");
    }
}

/// 建一份隔离服务配置：监听回环，端口随机，启用自动更新与 2 秒规则刷新。
fn base_config(encrypted: u16, serve_port: u16, segments: Vec<Segment>) -> Config {
    Config {
        enabled: true,
        listen_address: Ipv4Addr::LOCALHOST.to_string(),
        encrypted_port: encrypted,
        serve_port,
        rules_interval_sec: 2,
        export_auto: true,
        probe_enabled: false,
        autostart: false,
        segments,
    }
}

/// 用服务真实返回的订阅配置（固定凭证）启动对端内核：节点指向服务真实回环入口、规则提供者
/// URL 指向服务真实端点端口，只在顶层补上对端自己的 mixed 入口与控制接口（测试观测点）。
/// 不经过 FlClash 导入，也不改服务下发的任何字段。
fn spawn_dynamic_peer(exe: &Path, s: &Scenario, dir: &Path, label: &str) -> TestPeer {
    let mixed = ports::tcp_udp_port("对端 mixed 入口");
    let ctl = ports::tcp_port("对端控制接口");
    let cfg = s.service.snapshot().config;
    let rules_token = s.deps.rules_token().unwrap();
    let base = format!("http://127.0.0.1:{}/r/{rules_token}", s.serve_port);
    let key = s.deps.key().unwrap();
    let profile = segshare::share::render::render_peer_profile_auto(
        &cfg,
        &cfg.segments,
        "127.0.0.1",
        &key,
        "2026-01-01 00:00",
        &base,
    );
    let mut lines: Vec<String> = profile
        .lines()
        .map(|line| line.trim_end_matches('\r').to_owned())
        .collect();
    lines.push(format!("mixed-port: {mixed}"));
    lines.push("allow-lan: false".to_owned());
    lines.push("bind-address: 127.0.0.1".to_owned());
    lines.push(format!("external-controller: 127.0.0.1:{ctl}"));
    lines.push("find-process-mode: off".to_owned());
    let config_path = dir.join(format!("{label}.yaml"));
    std::fs::write(&config_path, lines.join("\n") + "\n").unwrap();
    let guard = ChildGuard(Some(spawn_kernel(
        exe,
        dir,
        &config_path,
        &format!("{label}.out.log"),
        &format!("{label}.err.log"),
    )));
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed));
    wait_listen(proxy, Duration::from_secs(20), "对端 mixed 入口");
    TestPeer {
        proxy,
        _guard: guard,
    }
}

/// 固定样本：一张 aTrust 网卡（198.51.100.0/24）与一张 EasyConnect 网卡（203.0.113.10/32），
/// 都标为在线。测试网卡与路由读自 `FenceDeps`，不来自真实系统。
fn scan_sample() -> (Vec<Adapter>, Vec<Route>) {
    let adapters = vec![
        Adapter {
            name: "aTrust-VNIC".into(),
            description: "aTrust Tunnel".into(),
            status_up: true,
            ipv4: Some(Ipv4Addr::new(198, 51, 100, 2)),
        },
        Adapter {
            name: "EasyConnect".into(),
            description: "Sangfor SSL VPN CS Support System VNIC".into(),
            status_up: true,
            ipv4: Some(Ipv4Addr::new(203, 0, 113, 15)),
        },
    ];
    let routes = vec![
        Route {
            interface_alias: "aTrust-VNIC".into(),
            destination: "198.51.100.0/24".parse().unwrap(),
            next_hop: "198.51.100.1".parse().unwrap(),
        },
        Route {
            interface_alias: "EasyConnect".into(),
            destination: "203.0.113.10/32".parse().unwrap(),
            next_hop: "203.0.113.14".parse().unwrap(),
        },
    ];
    (adapters, routes)
}

// ============================================================================
// AC-5b / 5c：扫描识别出的网段变得不可达被剔除/不再下发；恢复可达后重新下发
// ============================================================================

/// AC-5b 的核心断言（假网卡/路由样本，不真禁网卡）：扫描识别出 aTrust 网段（198.51.100.0/24）
/// 并勾选共享、开启成功 → 让 aTrust 离线（网卡 status_up=false、路由消失）→ 触发重新扫描。
/// 断言三件事：快照里 aTrust 标为失效并留在列表；内核又重载了一次配置、写给它的子规则不再
/// 含该网段而另一条 EasyConnect 网段照常；**端点下发给对端的规则集合**同样不再含该网段
/// （只换内核不够：对端拉到的还是旧集合，就会继续把断开的网段往入口送）。修复前重新扫描
/// 只刷新草稿，重载次数、子规则、端点规则三条都会失败。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn rescan_while_running_reloads_kernel_rules() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let (adapters, routes) = scan_sample();
    let deps = FenceDeps::new(adapters, routes);
    let config = base_config(
        ports::tcp_port("AC-5b 返回入口"),
        ports::tcp_port("AC-5b 端点"),
        Vec::new(),
    );
    let s = Scenario::start("kernel-rules", &exe, config, Arc::clone(&deps));
    // 先扫描出样本网段并勾选共享。
    s.service.scan().wait().expect("初始扫描");
    let scanned = s.service.draft_config().segments;
    let atrust_idx = scanned
        .iter()
        .position(|item| item.cidr == "198.51.100.0/24")
        .expect("样本里应有 aTrust 网段");
    let easy_idx = scanned
        .iter()
        .position(|item| item.cidr == "203.0.113.10/32")
        .expect("样本里应有 EasyConnect 网段");
    s.service
        .save_config(move |config| {
            config.segments[atrust_idx].shared = true;
            config.segments[easy_idx].shared = true;
        })
        .unwrap()
        .wait()
        .expect("保存勾选");
    let on = s.on();
    assert_eq!(on.active_count, 2, "初始两条样本段都应生效");
    // 端点此刻下发的规则集合两条都在——正向对照，避免「端点一直没发」造成的假通过。
    // 路径里带规则令牌，任何断言消息都不要打印路径。
    let rules_token = s.deps.rules_token().unwrap();
    let rules_path = format!("/r/{rules_token}/rules.yaml");
    let serve_port = s.serve_port;
    let endpoint_rules = move || http_get(serve_port, &rules_path);
    let (status, _, body) = endpoint_rules();
    assert_eq!(status, 200, "开启后端点应能下发规则集合");
    assert!(
        body.contains("198.51.100.0/24") && body.contains("203.0.113.10/32"),
        "开启后端点下发的规则集合应含两条样本段：{body}"
    );
    // 内核这半的基线。网段规则写在 `sub-rules.lan` 里，主规则表（控制接口 `/rules`）只有兜底，
    // 读不到网段；所以看两样：写给内核的配置里 `sub-rules.lan` 的内容，以及内核输出日志里
    // 「Start initial configuration in progress」出现的次数——内核每重载一次配置记一组。
    let work = s.dir.path().join("kernel");
    let kernel_logged = segshare::share::kernel::wait_until(Duration::from_secs(8), || {
        kernel_config_loads(&work) >= 1
    });
    let loads_before = kernel_config_loads(&work);
    let sub_before = live_sub_rules(&work);
    assert!(
        kernel_logged
            && sub_before
                .iter()
                .any(|rule| rule.contains("198.51.100.0/24"))
            && sub_before
                .iter()
                .any(|rule| rule.contains("203.0.113.10/32")),
        "开启后的基线不成立：内核应已加载配置、子规则应含两条样本段；日志：{}；子规则：{sub_before:?}",
        log_text(&work, "kernel.out.log")
    );
    // 离线：aTrust 网卡下线（路由表里 aTrust 的条目也随之消失）；EasyConnect 网卡仍在线、
    // 它自己的路由也仍在。
    let (mut offline_adapters, routes) = scan_sample();
    offline_adapters[0].status_up = false;
    deps.set(
        offline_adapters,
        routes
            .iter()
            .filter(|route| route.interface_alias != "aTrust-VNIC")
            .cloned()
            .collect(),
    );
    // 点「重新扫描」：修复后这一步把变化热加载进内核并重新发布给端点（`scan_inner`）；
    // 修复前它只刷新草稿，不触达内核，下面的重载次数与子规则两条都会失败。
    s.service.scan().wait().expect("断线后重新扫描");
    // 给热加载留出时间，一起等两件事：内核确实又重载了一次，且写给内核的子规则不再含
    // 断开的网段、仍含另一条。
    let applied = segshare::share::kernel::wait_until(Duration::from_secs(8), || {
        let sub = live_sub_rules(&work);
        kernel_config_loads(&work) > loads_before
            && sub.iter().all(|rule| !rule.contains("198.51.100.0/24"))
            && sub.iter().any(|rule| rule.contains("203.0.113.10/32"))
    });
    let loads_after = kernel_config_loads(&work);
    let sub_rules = live_sub_rules(&work);
    let main_rules = live_kernel_rules(&work);
    let snap = s.service.snapshot();
    let atrust_state = snap
        .segments
        .iter()
        .find(|state| state.segment.cidr == "198.51.100.0/24");
    println!(
        "AC-5b 重新扫描后：aTrust 快照条目 {atrust_state:?}；内核配置重载 {loads_before} -> {loads_after} 次；\
         子规则 {sub_rules:?}；主规则表 {main_rules:?}"
    );
    // 先钉住「界面标为失效」这一半（scan_inner → refresh_from_draft 已能让快照 Unreachable）。
    assert!(
        atrust_state
            .is_some_and(|state| state.reachability == segshare::app::Reachability::Unreachable),
        "AC-5b：断开的 aTrust 条目应留在列表里并标为失效；当前快照 {:?}",
        snap.segments
            .iter()
            .map(|state| (&state.segment.cidr, state.reachability))
            .collect::<Vec<_>>()
    );
    // 再钉住「内核真的换了规则」这一半：又重载了一次，且子规则已不含断开的网段、仍含另一条。
    assert!(
        applied,
        "AC-5b 失败：网卡断开并重新扫描后，内核没有换成新的网段规则（配置重载 {loads_before} -> {loads_after} 次；\
         子规则 {sub_rules:?}）；快照状态：{:?}",
        snap.segments
            .iter()
            .map(|state| (&state.segment.cidr, state.reachability))
            .collect::<Vec<_>>()
    );
    // 内核接受配置后入口兜底仍在（`/rules` 只读得到主规则表，这里只用它确认兜底没丢）。
    assert!(
        main_rules
            .iter()
            .any(|rule| rule.to_ascii_lowercase().contains("lan-encrypted,reject")),
        "AC-5b：热加载后内核主规则表里的入口兜底规则应仍在：{main_rules:?}"
    );
    // 再钉住「端点下发的规则集合也是新的」这一半（`scan_inner` 热加载成功后重新发布给端点）。
    let endpoint_updated = segshare::share::kernel::wait_until(Duration::from_secs(8), || {
        let (status, _, body) = endpoint_rules();
        status == 200 && !body.contains("198.51.100.0/24") && body.contains("203.0.113.10/32")
    });
    let (status, _, body) = endpoint_rules();
    assert!(
        endpoint_updated,
        "AC-5b 失败：重新扫描后端点下发的规则集合没有跟着变（仍含 198.51.100.0/24 或丢了另一段）；\
         状态 {status}，正文：{body}"
    );
    s.shutdown();
}

/// AC-5b 的另一半：网卡断开、重新扫描后，**正在访问的对端**不再能经这台电脑访问断开的网段。
///
/// 现状：本测试**当前无法通过**——它把共享的扫描网段设成回环地址（127.0.0.21/32、
/// 127.0.0.22/32，目标服务器绑在上面），而产品规则本就排除回环目的地，扫描结果里不会有这两段，
/// 在「样本里应有 aTrust 的共享段」处失败。根子在自测约束：只绑回环时，「扫描网段必须非回环」
/// 与「目标必须本机可达」无法同时满足。本机能验的两半——内核读回规则、端点下发的规则集合——
/// 已由 `rescan_while_running_reloads_kernel_rules` 覆盖；「对端真的访问不到」要在真实 VPN
/// 环境人工验收（需求文档 AC-5b）。保留骨架，待有第二个网段可达的测试环境时启用。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）；见上方说明，当前无法通过"]
fn real_peer_loses_unreachable_scanned_segment_after_rescan() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let target = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 21));
    let other = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 22));
    // 样本：一张 aTrust 网卡下发回环段 127.0.0.21/32（共享段，待会儿断开），一张 EasyConnect
    // 网卡下发 127.0.0.22/32（一直可达，作为对照）。
    let adapters = vec![
        Adapter {
            name: "aTrust-VNIC".into(),
            description: "aTrust Tunnel".into(),
            status_up: true,
            ipv4: Some(Ipv4Addr::new(198, 51, 100, 2)),
        },
        Adapter {
            name: "EasyConnect".into(),
            description: "Sangfor SSL VPN CS Support System VNIC".into(),
            status_up: true,
            ipv4: Some(Ipv4Addr::new(203, 0, 113, 15)),
        },
    ];
    let routes = vec![
        Route {
            interface_alias: "aTrust-VNIC".into(),
            destination: "127.0.0.21/32".parse().unwrap(),
            next_hop: "198.51.100.1".parse().unwrap(),
        },
        Route {
            interface_alias: "EasyConnect".into(),
            destination: "127.0.0.22/32".parse().unwrap(),
            next_hop: "203.0.113.14".parse().unwrap(),
        },
    ];
    let deps = FenceDeps::new(adapters, routes);
    let config = base_config(
        ports::tcp_port("AC-5b 对端入口"),
        ports::tcp_port("AC-5b 对端端点"),
        Vec::new(),
    );
    let s = Scenario::start("peer-loses", &exe, config, Arc::clone(&deps));
    // 扫描样本 → 勾选两条 → 开启。
    s.service.scan().wait().expect("初始扫描");
    let scanned = s.service.draft_config().segments;
    let atrust_idx = scanned
        .iter()
        .position(|item| item.cidr == "127.0.0.21/32")
        .expect("样本里应有 aTrust 的共享段");
    let easy_idx = scanned
        .iter()
        .position(|item| item.cidr == "127.0.0.22/32")
        .expect("样本里应有 EasyConnect 的对照段");
    s.service
        .save_config(move |config| {
            config.segments[atrust_idx].shared = true;
            config.segments[easy_idx].shared = true;
        })
        .unwrap()
        .wait()
        .expect("保存勾选");
    s.on();
    // 对端（使用真实出口与真实规则集合）启动，先确认两条共享段都能经入口访问。
    let peer = spawn_dynamic_peer(&exe, &s, s.dir.path(), "peer");
    assert!(
        ok_within(peer.proxy, target.address, Duration::from_secs(20)),
        "初始：断线前的共享段 aTrust（127.0.0.21/32）应可经对端访问"
    );
    assert!(
        ok_within(peer.proxy, other.address, Duration::from_secs(10)),
        "初始：对照段 EasyConnect（127.0.0.22/32）应可经对端访问"
    );
    // 断开 aTrust：样本网卡下线，其路由消失；EasyConnect 网卡仍在线、它的路由也仍在。
    let mut offline_adapters = scan_sample().0;
    offline_adapters[0].status_up = false;
    let remaining_routes: Vec<Route> = scan_sample()
        .1
        .into_iter()
        .filter(|route| route.interface_alias == "EasyConnect")
        .collect();
    deps.set(offline_adapters, remaining_routes);
    s.service.scan().wait().expect("断线后重新扫描");
    // 判据：对端在 10 秒内访问不到目标（热点路径：服务把新规则集合给了端点，对端下发成功，
    // 入口子规则不再放行该网段 → 入口兜底 REJECT，目标收不到请求）。
    let started = Instant::now();
    let lost = segshare::share::kernel::wait_until(Duration::from_secs(10), || {
        !ok_now(peer.proxy, target.address)
    });
    let hits_after_lost = target.hits();
    std::thread::sleep(Duration::from_millis(400));
    println!(
        "AC-5b 断线后对端访问不到 aTrust 段用时 {:?}，目标命中停在 {}",
        started.elapsed(),
        hits_after_lost
    );
    assert!(
        lost,
        "AC-5b 失败：断开 aTrust 并重新扫描后，对端仍能经这台电脑访问断开的网段（内核规则未更新）"
    );
    assert_eq!(target.hits(), hits_after_lost, "断开后目标不应再收到新请求");
    // 另一网段照常。
    assert!(
        ok_within(peer.proxy, other.address, Duration::from_secs(10)),
        "AC-5b：断开的只是 aTrust 段，对照段 EasyConnect（127.0.0.22/32）应照常可访问"
    );
    drop(peer);
    s.shutdown();
}

fn route(alias: &str, destination: &str, next_hop: &str) -> Route {
    Route {
        interface_alias: alias.into(),
        destination: destination.parse().unwrap(),
        next_hop: next_hop.parse().unwrap(),
    }
}

/// 测试里回环保留段样本统一走 `route()`。
fn loopback_route(alias: &str, cidr: &str) -> Route {
    route(alias, cidr, "198.51.100.1")
}

#[cfg(test)]
mod route_pin {
    #[test]
    fn loopback_route_helper_parses() {
        let r = super::loopback_route("aTrust-VNIC", "127.0.0.21/32");
        assert_eq!(r.destination.to_string(), "127.0.0.21/32");
        assert_eq!(r.next_hop.to_string(), "198.51.100.1");
    }
}

/// 本测试内核工作目录里、写给内核的配置中 `sub-rules.lan` 的各条规则。网段规则写在这里；
/// 主规则表只有兜底，控制接口的 `/rules` 读不到网段。配置整份原子替换，读到的要么旧要么新。
fn live_sub_rules(work: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(work.join("kernel-config.yaml")).unwrap_or_default();
    let mut lines = text.lines().skip_while(|line| *line != "sub-rules:");
    let _ = lines.next();
    lines
        .take_while(|line| !line.is_empty() && !line.starts_with("rules:"))
        .filter_map(|line| line.trim().strip_prefix("- "))
        .map(str::to_owned)
        .collect()
}

/// 内核每重载一次配置，都会在输出日志里记一组「Start initial configuration in progress」。
/// 数它就知道本测试内核实际重载了几次。
fn kernel_config_loads(work: &Path) -> usize {
    log_text(work, "kernel.out.log")
        .matches("Start initial configuration in progress")
        .count()
}

/// 从本测试内核工作目录里的 `kernel-config.yaml` 取 `secret` 与 `external-controller`，建一个
/// 只回环的控制客户端并读回 `/rules`。不读取、不连接别的内核。若后台热加载正在重写配置，
/// 文件可能短暂处于替换中间态，读到「测不出规则」时返回空表由调用方按重试轮询。
/// 注意 `/rules` **只返回主规则表**（入口兜底与最终拒绝），网段规则在子规则里，这里读不到；
/// 判断网段用 [`live_sub_rules`] 与 [`kernel_config_loads`]。
fn live_kernel_rules(work: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(work.join("kernel-config.yaml")).unwrap_or_default();
    let secret = text
        .lines()
        .find_map(|line| line.strip_prefix("secret: "))
        .map(|value| value.trim().trim_matches('"').to_owned())
        .unwrap_or_default();
    let controller = text
        .lines()
        .find_map(|line| line.strip_prefix("external-controller: "))
        .map(str::trim)
        .unwrap_or_default();
    if secret.is_empty() || controller.is_empty() {
        return Vec::new();
    }
    match Controller::new(controller, &secret)
        .map_err(|error| error.to_string())
        .and_then(|ctl| ctl.rules().map_err(|error| format!("{error:?}")))
    {
        Ok(rules) => rules,
        Err(error) => {
            println!("读取本测试内核规则失败：{error:?}");
            Vec::new()
        }
    }
}

/// 取本测试工作目录里内核的 PID（`kernel/kernel.pid`），只给「该 PID 是否还活着」用。
fn live_kernel_pid(work: &Path) -> u32 {
    std::fs::read_to_string(work.join(PID_FILE))
        .unwrap_or_else(|_| "0".into())
        .trim()
        .parse()
        .unwrap_or(0)
}

// ============================================================================
// AC-6 / AC-7：取消勾选/重新勾选，对端（已导入）实际访问的变化
// ============================================================================

/// AC-6/AC-7：对方已导入（用服务返回的动态配置等价形式启动对端）。运行中取消勾选共享段 A
/// （127.0.0.21/32）→ 对端最迟 60 秒（这里 `rules_interval_sec = 2` 秒刷新）访问不到 A，但另一
/// 共享段 C（127.0.0.22/32）照常；随后重新勾选 A → 不重启对端、不重新导入，恢复访问 A。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_peer_access_follows_uncheck_and_recheck_without_reimport() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let target_a = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 21));
    let target_c = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 22));
    let config = base_config(
        ports::tcp_port("AC-6 返回入口"),
        ports::tcp_port("AC-6 端点"),
        vec![
            manual_system("127.0.0.21/32", true),
            manual_system("127.0.0.22/32", true),
        ],
    );
    let deps = FenceDeps::new(vec![], vec![]);
    let s = Scenario::start("toggle", &exe, config, deps);
    let on = s.on();
    assert_eq!(on.active_count, 2, "初始共享 A、C");
    let peer = spawn_dynamic_peer(&exe, &s, s.dir.path(), "peer");
    // 就绪：A、C 都可访问（等规则集合首次初始化与首次加载）。
    assert!(
        ok_within(peer.proxy, target_a.address, Duration::from_secs(20)),
        "初始 A 应可经对端访问（对端日志：{}）",
        log_text(s.dir.path(), "peer.err.log")
    );
    assert!(
        ok_within(peer.proxy, target_c.address, Duration::from_secs(10)),
        "初始 C 应可经对端访问"
    );
    // 取消勾选 A（服务保存并热加载）。
    s.service
        .save_config(|config| {
            for item in &mut config.segments {
                if item.cidr == "127.0.0.21/32" {
                    item.shared = false;
                }
            }
        })
        .unwrap()
        .wait()
        .expect("取消勾选 A");
    let started = Instant::now();
    let lost = segshare::share::kernel::wait_until(Duration::from_secs(60), || {
        !ok_now(peer.proxy, target_a.address)
    });
    println!(
        "AC-6：取消勾选后对端访问不到 A 用时 {:?}",
        started.elapsed()
    );
    assert!(
        lost,
        "AC-6 失败：取消勾选 A 后 60 秒内对端仍能访问 A（规则集合未自动更新）"
    );
    assert!(
        ok_within(peer.proxy, target_c.address, Duration::from_secs(10)),
        "AC-6：取消 A 后 C 应照常可访问"
    );
    let hits_before = target_a.hits();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(target_a.hits(), hits_before, "取消后 A 不应再收到请求");
    // 重新勾选 A（对端进程不变、不重新导入）。
    s.service
        .save_config(|config| {
            for item in &mut config.segments {
                if item.cidr == "127.0.0.21/32" {
                    item.shared = true;
                }
            }
        })
        .unwrap()
        .wait()
        .expect("重新勾选 A");
    let started = Instant::now();
    let back = segshare::share::kernel::wait_until(Duration::from_secs(60), || {
        ok_now(peer.proxy, target_a.address)
    });
    println!(
        "AC-7：重新勾选后对端恢复访问 A 用时 {:?}",
        started.elapsed()
    );
    assert!(
        back,
        "AC-7 失败：重新勾选 A 后 60 秒内未恢复访问（不应要求重新导入）"
    );
    assert!(
        target_a.hits() > hits_before,
        "AC-7：重新勾选后 A 应再次收到请求"
    );
    assert!(
        ok_within(peer.proxy, target_c.address, Duration::from_secs(10)),
        "重新勾选后 C 照常"
    );
    drop(peer);
    s.shutdown();
}

// ============================================================================
// AC-8 / AC-9：总开关关闭 → 所有端口释放、对端连不上；重新打开 → 对端无需操作恢复
// ============================================================================

/// 运行中共享目标 A 可经对端访问（入口在监听）。关总开关后：对端连不上（A 不再收到请求），
/// 入口与端点端口都释放（能重新绑定），本机直连其它地址（非共享回环目标）不受影响。重新打开：
/// 对端（同一进程、不重新导入）恢复访问 A。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_power_toggle_releases_ports_and_peer_recovers_without_action() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let target_shared = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 21));
    let target_other = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 41));
    let config = base_config(
        ports::tcp_port("AC-8 返回入口"),
        ports::tcp_port("AC-8 端点"),
        vec![manual_system("127.0.0.21/32", true)],
    );
    let deps = FenceDeps::new(vec![], vec![]);
    let s = Scenario::start("power", &exe, config, deps);
    s.on();
    let kernel_work = s.dir.path().join("kernel");
    let first_kernel_pid = live_kernel_pid(&kernel_work);
    let peer = spawn_dynamic_peer(&exe, &s, s.dir.path(), "peer");
    assert!(
        ok_within(peer.proxy, target_shared.address, Duration::from_secs(20)),
        "运行中共享目标应可访问"
    );
    assert!(
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, s.encrypted_port)),
            Duration::from_millis(500)
        )
        .is_ok(),
        "运行中加密入口应在监听"
    );
    // 关闭总开关。
    s.service.stop().expect("关闭总开关");
    let off = wait_phase(&s.service, &s.wake, &Phase::Off, "关闭总开关");
    assert_eq!(off.serve_port, None, "关闭后端点端口应清空");
    // 对端连不上：经对端访问共享目标失败，且目标不再收到新请求。
    let hits_before = target_shared.hits();
    let still = ok_within(peer.proxy, target_shared.address, Duration::from_secs(3));
    std::thread::sleep(Duration::from_millis(400));
    assert!(!still, "AC-8 失败：关闭后对端仍能访问共享目标");
    assert_eq!(
        target_shared.hits(),
        hits_before,
        "关闭后共享目标不应再收到请求"
    );
    // 入口与端点端口应已释放，可重新绑定。
    for (port, label) in [(s.encrypted_port, "加密入口"), (s.serve_port, "规则端点")] {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .unwrap_or_else(|error| panic!("AC-8：关闭后{label}端口 {port} 应已释放：{error}"));
    }
    // 本机其它网络不受影响：不经工具直连其它地址仍然能通。
    let mut direct =
        TcpStream::connect(target_other.address).expect("关闭后本机直连其它地址应正常");
    direct
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    let _ = direct.read_to_string(&mut reply);
    assert!(
        reply.contains("200 OK"),
        "AC-8：关闭后本机其它网络不应受影响：{reply}"
    );
    // 重新打开：对端不做任何动作，经同一入口恢复访问；旧内核已停，新内核在跑。
    s.service.start().unwrap();
    wait_phase(&s.service, &s.wake, &Phase::On, "重新打开");
    let recovered = ok_within(peer.proxy, target_shared.address, Duration::from_secs(30));
    assert!(
        recovered,
        "AC-9 失败：重新打开后对端（未做任何操作）应在 30 秒内恢复访问共享目标"
    );
    assert!(
        target_shared.hits() > hits_before,
        "重新打开后共享目标应再次收到请求"
    );
    let new_kernel_pid = live_kernel_pid(&kernel_work);
    assert!(
        new_kernel_pid != 0 && new_kernel_pid != first_kernel_pid,
        "重新打开应是新内核（旧 PID {first_kernel_pid}，新 PID {new_kernel_pid}）"
    );
    assert!(
        wait_until_exited(first_kernel_pid, Duration::from_secs(10)),
        "旧内核（PID {first_kernel_pid}）应已退出"
    );
    drop(peer);
    s.shutdown();
}

/// 只查询本测试自己启动的 PID 是否已退出。
fn wait_until_exited(pid: u32, timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

// ============================================================================
// AC-11：非共享地址不走这台电脑、直连
// ============================================================================

/// 对端配置与真实导出同形（socket 节点 + 规则集合 + MATCH,DIRECT）。把对端节点故意指向一个
/// 没在监听的回环端口（假入口）：如果非共享地址不走这台电脑而是直连，它仍能直连成功；若它
/// 走入口，则必然失败。共享目标走假入口失败，作为对照（证明两者确实被分到不同出口）。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_peer_direct_for_non_shared_address() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let non_shared = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 41));
    let shared = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 21));
    let config = base_config(
        ports::tcp_port("AC-11 返回入口"),
        ports::tcp_port("AC-11 端点"),
        vec![manual_system("127.0.0.21/32", true)],
    );
    let deps = FenceDeps::new(vec![], vec![]);
    let s = Scenario::start("direct", &exe, config, deps);
    s.on();
    let unreachable_node_port = ports::tcp_port("对照：未监听的假入口");
    let mixed = ports::tcp_udp_port("AC-11 对端 mixed 入口");
    let ctl = ports::tcp_port("AC-11 对端控制接口");
    let rules_token = s.deps.rules_token().unwrap();
    let yaml = format!(
        "{}proxies:\n  - name: SegShare\n    type: ss\n    server: 127.0.0.1\n    port: {unreachable_node_port}\n    cipher: aes-128-gcm\n    password: \"unused-sample\"\n    udp: false\nrule-providers:\n  segshare:\n    type: http\n    url: \"http://127.0.0.1:{}/r/{rules_token}/rules.yaml\"\n    interval: 2\n    behavior: ipcidr\n    format: yaml\nrules:\n  - RULE-SET,segshare,SegShare\n  - MATCH,DIRECT\n",
        peer_base(mixed, ctl),
        s.serve_port
    );
    let config_path = s.dir.path().join("peer-direct.yaml");
    std::fs::write(&config_path, &yaml).unwrap();
    let guard = ChildGuard(Some(spawn_kernel(
        &exe,
        s.dir.path(),
        &config_path,
        "peer-direct.out.log",
        "peer-direct.err.log",
    )));
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed));
    wait_listen(proxy, Duration::from_secs(20), "对端 mixed 入口");
    // 等规则集合初始化完成（共享目标应已经进入规则集）——此后非共享目标应直连成功。
    let ready = segshare::share::kernel::wait_until(Duration::from_secs(20), || {
        log_text(s.dir.path(), "peer-direct.out.log").contains("Start initial provider")
    });
    assert!(ready, "对端规则提供者未初始化");
    std::thread::sleep(Duration::from_millis(500));
    let direct = wait_forwarded(proxy, non_shared.address, Duration::from_secs(10));
    assert!(
        is_ok(&direct),
        "AC-11 失败：非共享地址未直连成功（假入口若被用到必败）：{direct:?}；日志：{}",
        log_text(s.dir.path(), "peer-direct.err.log")
    );
    assert_eq!(non_shared.hits(), 1, "非共享目标应恰好被直连访问一次");
    // 对照：共享目标走的是假入口，必然失败，目标收不到请求。
    let proxied = fetch_via_proxy(proxy, shared.address);
    assert!(
        !is_ok(&proxied),
        "对照失败：共享目标走了假入口却成功？{proxied:?}"
    );
    assert_eq!(shared.hits(), 0, "共享目标不应被直连访问");
    drop(guard);
    s.shutdown();
}

// ============================================================================
// AC-12：访问不带令牌的端点地址 → 404「不存在」，拿不到任何内容
// ============================================================================

/// 起一个运行中的真实服务，用 TcpStream 发各种「不带令牌」的请求：不带令牌的路径、错误令牌、
/// 只有前缀、空令牌、带查询串、路径技巧、大小写变体……每个都必须 `404 Not Found`，正文只有
/// `not found`，响应头/正文里不出现任何配置内容（`proxies:`、`rule-providers:`、`payload:`、
/// `password`）或凭据；同时带正确令牌的路径确实 200，证明 404 不是因为端点没在服务。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_endpoint_without_token_returns_404_and_no_content() {
    let Some(exe) = mihomo_path() else {
        return;
    };
    let config = base_config(
        ports::tcp_port("AC-12 返回入口"),
        ports::tcp_port("AC-12 端点"),
        vec![manual_system("127.0.0.21/32", true)],
    );
    let deps_holder = FenceDeps::new(vec![], vec![]);
    let s = Scenario::start("endpoint-404", &exe, config, Arc::clone(&deps_holder));
    let on = s.on();
    let port = on.serve_port.expect("运行中应有端点端口");
    let profile_token = deps_holder.profile_token().unwrap();
    let rules_token = deps_holder.rules_token().unwrap();
    let key = deps_holder.key().unwrap();
    let cases: Vec<(String, String)> = vec![
        ("/".to_owned(), "根路径，无令牌".to_owned()),
        ("/profile.yaml".to_owned(), "不带令牌的订阅路径".to_owned()),
        ("/rules.yaml".to_owned(), "不带令牌的规则路径".to_owned()),
        ("/p/profile.yaml".to_owned(), "只有前缀".to_owned()),
        ("/r/rules.yaml".to_owned(), "只有前缀".to_owned()),
        ("/p//profile.yaml".to_owned(), "空令牌".to_owned()),
        ("/r//rules.yaml".to_owned(), "空令牌".to_owned()),
        (format!("/p/{profile_token}"), "只有订阅令牌前缀".to_owned()),
        (format!("/r/{rules_token}"), "只有规则令牌前缀".to_owned()),
        (
            format!("/p/{profile_token}/rules.yaml"),
            "令牌放到错误路径".to_owned(),
        ),
        (
            format!("/r/{rules_token}/profile.yaml"),
            "令牌放到错误路径".to_owned(),
        ),
        (
            format!("/p/{rules_token}/profile.yaml"),
            "规则令牌冒充订阅令牌".to_owned(),
        ),
        (
            format!("/r/{profile_token}/rules.yaml"),
            "订阅令牌冒充规则令牌".to_owned(),
        ),
        (
            format!("/p/{}/profile.yaml", "0".repeat(64)),
            "错令牌".to_owned(),
        ),
        (
            format!("/r/{}/rules.yaml", "f".repeat(64)),
            "错令牌".to_owned(),
        ),
        (
            format!("/p/{profile_token}/profile.yaml?x=1"),
            "带查询串".to_owned(),
        ),
        (
            format!("/p/{profile_token}/./profile.yaml"),
            "路径技巧".to_owned(),
        ),
        (
            format!("/P/{profile_token}/profile.yaml"),
            "大小写变体".to_owned(),
        ),
        (
            format!("/p/{profile_token}/profile.yaml.bak"),
            "后缀变体".to_owned(),
        ),
    ];
    for (path, what) in &cases {
        let path = path.as_str();
        let (status, headers, body) = http_get(port, path);
        assert_eq!(status, 404, "{what}（{path}）应回 404，实际 {status}");
        assert_eq!(
            body, "not found\n",
            "{what}（{path}）正文应统一为 not found"
        );
        for needle in [
            "proxies:",
            "rule-providers:",
            "payload:",
            "proxy-groups:",
            "password",
            "cipher",
            "shadowsocks",
            "127.0.0.21",
        ] {
            assert!(
                !body.contains(needle),
                "{what}（{path}）：响应泄露了配置内容 {needle}"
            );
        }
        for secret in [&key, &profile_token, &rules_token] {
            assert!(
                !body.contains(secret.as_str()) && !headers.contains(secret.as_str()),
                "{what}（{path}）：响应泄露了凭据/令牌"
            );
        }
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{what}（{path}）：404 也应带 no-store"
        );
    }
    println!(
        "AC-12：{} 个不带令牌/错令牌的请求全部 404 且无内容",
        cases.len()
    );
    // 对照：带正确令牌的路径确实拿得到内容。
    let (ok_status, _, ok_body) = http_get(port, &format!("/r/{rules_token}/rules.yaml"));
    assert_eq!(ok_status, 200, "正确规则令牌应回 200");
    assert!(
        ok_body.contains("127.0.0.21/32"),
        "规则集合应含共享网段：{ok_body}"
    );
    let (ok_profile_status, _, ok_profile) =
        http_get(port, &format!("/p/{profile_token}/profile.yaml"));
    assert_eq!(ok_profile_status, 200, "正确订阅令牌应回 200");
    assert!(
        ok_profile.contains("rule-providers:") || ok_profile.contains("proxies:"),
        "订阅配置应含代理/规则提供者"
    );
    s.shutdown();
}

/// 发一个最小 HTTP GET，返回（状态码，响应头文本，正文）。
fn http_get(port: u16, path: &str) -> (u16, String, String) {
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
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("读响应");
    let text = String::from_utf8_lossy(&reply).into_owned();
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_owned(), b.to_owned()))
        .unwrap_or((text.clone(), String::new()));
    let status = headers
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, headers, body)
}

// ============================================================================
// AC-18：强杀隔离的 SegShare 进程再启动 → 正常开启、端口释放、无残留内核
// ============================================================================

/// 拒绝本线程启动的任何进程继承到的句柄，避免测试里对端/内核句柄外泄到另一个子进程。
struct ChildHandleGuard(Child);

impl Drop for ChildHandleGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 启动一个**隔离的**真实 SegShare 实例（独立临时 `SEGSHARE_HOME`、回环监听、系统分配端口）：
/// 预置配置（自动开启共享、一条回环共享段）+ `kernel-path.txt` 指向内核，等日志出现
/// 「共享已开启」并确认两个端口都被本实例及其内核监听，然后用 `Child::kill()` 强杀（等价任务
/// 管理器结束进程），断言：①原内核 `mihomo.exe` 子进程已消失（Job Object 随父进程关闭），两个
/// 端口都已释放；②同一个隔离 HOME 再启动第二个实例，共享正常开启、两个端口都由新实例持有、
/// 新内核是新 PID。两个实例共用同一个隔离 HOME，因为单实例互斥体按 HOME 规范化路径隔离命名。
/// 只按 PID 操作本测试启动的子进程，绝不按进程名结束进程。
#[test]
#[ignore = "需要真实 Mihomo 内核（设 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_isolation_instance_force_kill_and_restart() {
    let Some(mihomo) = mihomo_path() else {
        return;
    };
    let home = TempDir::new("ac18-home");
    let bin = segshare_binary();
    let encrypted = ports::tcp_port("AC-18 返回入口");
    let serve = ports::tcp_port("AC-18 返回端点");
    let config = Config {
        enabled: true,
        listen_address: Ipv4Addr::LOCALHOST.to_string(),
        encrypted_port: encrypted,
        serve_port: serve,
        rules_interval_sec: 60,
        export_auto: true,
        probe_enabled: false,
        autostart: false,
        segments: vec![manual_system("127.0.0.21/32", true)],
    };
    let config_json = serde_json::to_string_pretty(&config).unwrap();
    std::fs::write(home.path().join("config.json"), &config_json).unwrap();
    std::fs::write(
        home.path().join("kernel-path.txt"),
        mihomo.to_string_lossy().as_bytes(),
    )
    .unwrap();
    let log_path = home.path().join("logs").join("segshare.log");

    // ---- 第一实例 ----
    let mut first = spawn_isolated(&bin, home.path());
    let first_pid = first.id();
    let started = Instant::now();
    let on_first = segshare::share::kernel::wait_until(Duration::from_secs(40), || {
        std::fs::read_to_string(&log_path)
            .map(|text| text.contains("共享已开启"))
            .unwrap_or(false)
    });
    assert!(
        on_first,
        "第一实例未在 40 秒内开启共享；日志：{}；是否已退出：{:?}",
        log_text(&home.path().join("logs"), "segshare.log"),
        first.try_wait()
    );
    println!("AC-18 第一实例开启用时 {:?}", started.elapsed());
    let listener_pids = listening_pids(&[
        (encrypted, Ipv4Addr::LOCALHOST),
        (serve, Ipv4Addr::LOCALHOST),
    ]);
    let first_kernel_pid: u32 = std::fs::read_to_string(home.path().join("kernel").join(PID_FILE))
        .expect("运行中应写 kernel.pid")
        .trim()
        .parse()
        .expect("kernel.pid 数字");
    assert_ne!(first_kernel_pid, first_pid);
    assert!(
        listener_pids.contains(&first_pid),
        "端点端口 {serve} 应由第一实例（PID {first_pid}）持有；实际监听者：{listener_pids:?}"
    );
    assert!(
        listener_pids.contains(&first_kernel_pid),
        "加密入口端口 {encrypted} 应由第一实例的内核（PID {first_kernel_pid}）持有；实际：{listener_pids:?}"
    );
    let (bad_status, _, _) = http_get(serve, "/r/not-a-token/rules.yaml");
    assert_eq!(bad_status, 404, "第一实例端点应已就绪（错令牌应回 404）");
    // ---- 强杀：等价任务管理器结束这个隔离实例 ----
    first.kill().expect("强杀第一实例");
    let _ = first.wait();
    // ①强杀后，原内核子进程消失、端口释放。
    let kernel_gone = segshare::share::kernel::wait_until(Duration::from_secs(10), || {
        !process_alive(first_kernel_pid)
    });
    assert!(
        kernel_gone,
        "AC-18 失败：强杀后原 mihomo.exe（PID {first_kernel_pid}）仍在运行（残留内核进程）"
    );
    for (port, label) in [(encrypted, "加密入口"), (serve, "规则端点")] {
        let released = segshare::share::kernel::wait_until(Duration::from_secs(10), || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        });
        assert!(released, "AC-18 失败：强杀后{label}端口 {port} 仍被占用");
    }
    // ---- 第二实例：同一隔离 HOME，正常启动 ----
    let second = ChildHandleGuard(spawn_isolated(&bin, home.path()));
    let second_pid = second.0.id();
    let restarted = segshare::share::kernel::wait_until(Duration::from_secs(40), || {
        std::fs::read_to_string(&log_path)
            .map(|text| text.matches("共享已开启").count() >= 2)
            .unwrap_or(false)
    });
    assert!(
        restarted,
        "第二实例未在 40 秒内重新开启共享；日志：{}",
        log_text(&home.path().join("logs"), "segshare.log")
    );
    let new_listeners = listening_pids(&[
        (encrypted, Ipv4Addr::LOCALHOST),
        (serve, Ipv4Addr::LOCALHOST),
    ]);
    let second_kernel_pid: u32 = std::fs::read_to_string(home.path().join("kernel").join(PID_FILE))
        .expect("第二实例应写 kernel.pid")
        .trim()
        .parse()
        .expect("kernel.pid 数字");
    assert_ne!(second_kernel_pid, first_kernel_pid, "新内核应是新 PID");
    assert!(
        new_listeners.contains(&second_pid),
        "第二实例应持有端点端口 {serve}；实际监听者：{new_listeners:?}，第二实例 PID {second_pid}"
    );
    assert!(
        new_listeners.contains(&second_kernel_pid),
        "第二实例的新内核（PID {second_kernel_pid}）应持有加密入口端口 {encrypted}；实际：{new_listeners:?}"
    );
    let (bad_status_after, _, _) = http_get(serve, "/r/not-the-token/rules.yaml");
    assert_eq!(bad_status_after, 404, "新实例端点应就绪");
    // 清场：只结束本测试启动的第二实例（强杀路径下 Job Object 会带走它的内核）。
    drop(second);
    let second_kernel_gone = segshare::share::kernel::wait_until(Duration::from_secs(10), || {
        !process_alive(second_kernel_pid)
    });
    assert!(second_kernel_gone, "清理后第二实例的内核应退出");
    for (port, label) in [(encrypted, "加密入口"), (serve, "规则端点")] {
        let released = segshare::share::kernel::wait_until(Duration::from_secs(10), || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        });
        assert!(released, "清理后{label}端口 {port} 应释放");
    }
    println!("AC-18：强杀后无残留内核、端口释放，重启后正常开启共享");
}

/// 定位 SegShare.exe：从本测试二进制所在目录（`target/.../deps`）逐级向上找同仓库的
/// `SegShare.exe`。找不到就明确 panic（不会把跳过当通过）。
#[cfg(windows)]
fn segshare_binary() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let mut current = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    for _ in 0..5 {
        let candidate = current.join("SegShare.exe");
        if candidate.is_file() {
            return candidate;
        }
        match current.parent() {
            Some(parent) => current = parent.to_path_buf(),
            None => break,
        }
    }
    panic!(
        "找不到 SegShare.exe；请先运行 `cargo build --bin SegShare`（从 {} 起向上查找）",
        exe.display()
    );
}

#[cfg(not(windows))]
fn segshare_binary() -> PathBuf {
    panic!("AC-18 仅支持 Windows");
}

/// 以隔离 HOME 启动 SegShare 二进制（无窗口、不继承 SEGSHARE_MIHOMO_PATH）。
fn spawn_isolated(bin: &Path, home: &Path) -> Child {
    let mut command = Command::new(bin);
    command
        .env("SEGSHARE_HOME", home)
        .env_remove("SEGSHARE_MIHOMO_PATH")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    command.spawn().expect("启动隔离 SegShare 实例")
}

/// 用系统 API 查「哪些本机回环监听端口上有谁在监听」：返回监听者 PID 集合。
/// 只查询系统 TCP 表，不读任何进程的私有内存，也不按名字筛进程。
#[cfg(windows)]
fn listening_pids(ports: &[(u16, Ipv4Addr)]) -> Vec<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut size: u32 = 0;
    // SAFETY: 第一次调用只为取所需缓冲区大小，传空指针和 0。
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buffer = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if ret != 0 {
        return Vec::new();
    }
    let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
    let mut pids: HashMap<u32, bool> = HashMap::new();
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        let addr = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        if ports.iter().any(|(p, ip)| *p == port && *ip == addr) {
            pids.insert(row.dwOwningPid, true);
        }
    }
    pids.into_keys().collect()
}

#[cfg(not(windows))]
fn listening_pids(_ports: &[(u16, Ipv4Addr)]) -> Vec<u32> {
    Vec::new()
}

/// PID 是否仍活着（只查询本测试自己启动的 PID）。
#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: 只读查询；拿到句柄后立刻检查等待状态并关闭。
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let state = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        state == WAIT_TIMEOUT
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

// 占位：避免未使用告警（把这几个类型/函数显式引用一次，不改变测试行为）。
#[allow(dead_code)]
fn _unused_types(_: Option<ProxyProto>, _: &str) -> &'static str {
    ERROR_LOG_FILE
}

#[allow(dead_code)]
fn _unused_entry(
    proxy: SocketAddr,
    address: SocketAddr,
    timeout: Duration,
) -> Result<String, String> {
    wait_forwarded(proxy, address, timeout)
}

#[cfg(windows)]
fn _no_warn_windows_sys() {
    // 编译期类型引用，确保 windows-sys 的表结构用法被编译到。
    let _ = std::mem::size_of::<
        windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID,
    >();
}
