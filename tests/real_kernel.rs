//! 真机测试：把渲染结果交给真实 Mihomo 内核校验、经真实内核转发请求，并验证残留清理。
//!
//! 全部标 `#[ignore]`，手动运行：内核路径由环境变量 `SEGSHARE_MIHOMO_PATH` 给出（不写进仓库
//! 任何位置）；未设置时每条测试直接返回并打印说明。所有监听只绑 `127.0.0.1`（或测试保留
//! 回环段 `127.0.0.2`），端口由系统分配；只结束本测试自己启动的子进程，并在任何退出路径
//! （包括断言失败）清理临时目录。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use segshare::share::config::{Config, Exit, ProxyProto, Segment, SegmentOrigin, SegmentSource};
use segshare::share::controller::Controller;
use segshare::share::endpoint::{Provider, serve};
use segshare::share::kernel::{ERROR_LOG_FILE, Kernel, KernelOptions, PID_FILE, reconcile};
use segshare::share::render::{render_core, render_peer_profile_auto, render_rule_set};

/// 统一端口取样：只验证 TCP 的用 `tcp_port`，同时监听 TCP 与 UDP 的用 `tcp_udp_port`。
/// 实现在 `src/app/port_for_tests.rs`（以 `#[path]` 引入，避免另建一个测试二进制）。
#[path = "../src/app/port_for_tests.rs"]
mod ports;

const ENV_NAME: &str = "SEGSHARE_MIHOMO_PATH";

/// 读内核路径。没设置返回 `None`；每条测试打印醒目提示后返回，不算验证。
fn mihomo_path() -> Option<PathBuf> {
    let value = std::env::var_os(ENV_NAME)?;
    let path = PathBuf::from(value);
    assert!(path.is_file(), "{ENV_NAME} 指向的文件不存在");
    Some(path)
}

/// 每条测试独立的临时工作目录；守卫在丢弃（含断言失败展开）时删除。
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("segshare-real-{label}-{}-{n}", std::process::id()));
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
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 对端测试客户端的基础配置：mixed 入口与控制接口都只绑回环。
fn peer_base(mixed_port: u16, controller_port: u16) -> String {
    format!(
        "mode: rule\nlog-level: info\nipv6: false\nallow-lan: false\nbind-address: 127.0.0.1\nmixed-port: {mixed_port}\nexternal-controller: 127.0.0.1:{controller_port}\nsecret: \"peer-secret\"\nfind-process-mode: off\n"
    )
}

fn manual(cidr: &str, exit: Exit) -> Segment {
    Segment {
        cidr: cidr.into(),
        origin: SegmentOrigin::Manual,
        source: SegmentSource::Manual,
        adapter_name: String::new(),
        exit,
        shared: true,
        keep_when_unreachable: false,
        probe_target: None,
    }
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// 以 `mihomo -d <home> -f <config>` 启动内核，日志写到 home 下的两个文件。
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

/// 测试自己启动的 Mihomo 子进程守卫：丢弃时结束并等待，断言失败也会走到这里。
struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn wait_ready(address: SocketAddr, timeout: Duration, what: &str) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
        assert!(
            Instant::now() < deadline,
            "{what} 在 {timeout:?} 内没有监听 {address}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 只在本机回环地址上监听的最小 HTTP 目标：接受连接、读掉请求头、回 `200 OK ... ok` 并关闭。
/// 记录被访问次数；停止信号可由外部持有，用于断言失败路径也能结束。
struct Target {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
}

impl Target {
    fn spawn_on(ip: Ipv4Addr) -> Self {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let flag = Arc::clone(&stop);
        let counter = Arc::clone(&hits);
        std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let counter = Arc::clone(&counter);
                        std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            if stream.read(&mut buf).is_ok_and(|n| n > 0) {
                                counter.fetch_add(1, Ordering::SeqCst);
                            }
                            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                        });
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            address,
            stop,
            hits,
        }
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// 经对端的 mixed 入口（HTTP CONNECT）访问目标；CONNECT 未建立时返回 `Err` 并带状态行。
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
///
/// 只在有明确上限的测试等待里使用：间隔 100 毫秒；总时长不超过 `timeout`。对端刚打印
/// `Mixed(http+socks) proxy listening at` 时，首个 CONNECT 可能得到 200 后连接立即关闭，
/// 这里把这种空响应视为「还没就绪」并继续重试，而不是断言失败。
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

fn log_text(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
}

/// 1. 渲染结果交给真实内核 `-t` 校验：空网段、三种出口各一个、多个网段。
#[test]
#[ignore = "需要真实 Mihomo 内核（设环境变量 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_render_configs_pass_mihomo_validation() {
    let Some(exe) = mihomo_path() else {
        println!("\n[SKIP] 未设置 {ENV_NAME}，跳过真机渲染校验——本次没有验证任何真实内核行为。\n");
        return;
    };
    let dir = TempDir::new("render");
    let cases: Vec<(&str, Vec<Segment>)> = vec![
        ("空网段", Vec::new()),
        (
            "三种出口各一个",
            vec![
                manual("192.0.2.0/24", Exit::System),
                manual(
                    "198.51.100.0/24",
                    Exit::Adapter {
                        name: "Sample Adapter".into(),
                    },
                ),
                manual(
                    "203.0.113.0/24",
                    Exit::Proxy {
                        proto: ProxyProto::Socks5,
                        port: 10_080,
                    },
                ),
            ],
        ),
        (
            "多个网段",
            vec![
                manual("10.0.0.0/8", Exit::System),
                manual("172.16.0.0/12", Exit::System),
                manual(
                    "192.168.0.0/16",
                    Exit::Proxy {
                        proto: ProxyProto::Http,
                        port: 18_888,
                    },
                ),
            ],
        ),
    ];
    for (index, (name, segments)) in cases.iter().enumerate() {
        let yaml = render_core(
            segments,
            Ipv4Addr::LOCALHOST,
            ports::tcp_port("渲染样本的入口端口"),
            &format!("127.0.0.1:{}", ports::tcp_port("渲染样本的控制接口端口")),
            "test-controller-secret",
            "test-ss-password",
        );
        let yaml_path = dir.path().join(format!("core-{index}.yaml"));
        std::fs::write(&yaml_path, &yaml).unwrap();
        let output = Command::new(&exe)
            .args(["-t", "-d"])
            .arg(dir.path())
            .arg("-f")
            .arg(&yaml_path)
            .stdin(Stdio::null())
            .output()
            .expect("运行 mihomo -t");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "渲染结果（{name}）未通过真实内核校验：\nstdout: {stdout}\nstderr: {stderr}\nyaml:\n{yaml}"
        );
        println!("渲染结果通过 -t：{name}（{} 个网段）", segments.len());
    }
    // 对端的动态配置也交给内核校验；base_url 用文档保留地址。
    let config = Config {
        listen_address: "192.0.2.10".into(),
        rules_interval_sec: 60,
        segments: vec![manual("192.0.2.0/24", Exit::System)],
        ..Default::default()
    };
    let peer = render_peer_profile_auto(
        &config,
        &config.segments,
        "192.0.2.10",
        "test-ss-password",
        "2026-12-25 10:00",
        &format!("http://192.0.2.10:17893/r/{}", "a".repeat(64)),
    );
    let peer_path = dir.path().join("peer.yaml");
    std::fs::write(&peer_path, &peer).unwrap();
    let output = Command::new(&exe)
        .args(["-t", "-d"])
        .arg(dir.path())
        .arg("-f")
        .arg(&peer_path)
        .stdin(Stdio::null())
        .output()
        .expect("运行 mihomo -t");
    assert!(
        output.status.success(),
        "对端动态配置未通过真实内核校验：\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!("对端动态配置通过 -t");
}

/// 2. 规则集合自动更新：真实端点每次请求现渲染，真实内核作为对端，interval=3 秒。
///
/// 判据是对端内核日志里到回环保留地址 127.0.0.2 / 127.0.0.3 的匹配记录。
#[test]
#[ignore = "需要真实 Mihomo 内核（设环境变量 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_rule_set_auto_updates_without_client_restart() {
    let Some(exe) = mihomo_path() else {
        println!(
            "\n[SKIP] 未设置 {ENV_NAME}，跳过规则集合自动更新真机测试——本次没有验证任何真实内核行为。\n"
        );
        return;
    };
    let dir = TempDir::new("ruleset");
    let mixed_port = ports::tcp_udp_port("对端客户端 mixed 入口");
    let peer_ctl_port = ports::tcp_port("对端控制接口");

    struct Live(std::sync::Mutex<String>);
    impl Provider for Live {
        fn profile(&self) -> Result<String, String> {
            Ok(String::new())
        }
        fn rule_set(&self) -> Result<String, String> {
            Ok(self.0.lock().unwrap().clone())
        }
    }
    let rules_token = "b".repeat(64);
    let rules = Arc::new(Live(std::sync::Mutex::new(render_rule_set(&[manual(
        "127.0.0.2/32",
        Exit::System,
    )]))));
    let (endpoint, serve_port) = serve(
        Ipv4Addr::LOCALHOST,
        0,
        "a".repeat(64),
        rules_token.clone(),
        Arc::clone(&rules) as Arc<dyn Provider>,
    )
    .expect("起端点");
    // 对端动态配置的形式与真实导出相同：一条规则集合 + MATCH,DIRECT。
    let yaml = format!(
        "{}proxies:\n  - name: SegShare\n    type: direct\n    ip-version: ipv4\nrule-providers:\n  segshare:\n    type: http\n    url: \"http://127.0.0.1:{serve_port}/r/{rules_token}/rules.yaml\"\n    interval: 3\n    behavior: ipcidr\n    format: yaml\n    path: ./ruleset.yaml\nrules:\n  - RULE-SET,segshare,SegShare\n  - MATCH,DIRECT\n",
        peer_base(mixed_port, peer_ctl_port)
    );
    let config_path = dir.path().join("peer.yaml");
    std::fs::write(&config_path, &yaml).unwrap();
    let _guard = ChildGuard(Some(spawn_kernel(
        &exe,
        dir.path(),
        &config_path,
        "out.log",
        "err.log",
    )));
    wait_ready(
        loopback(mixed_port),
        Duration::from_secs(15),
        &format!(
            "对端客户端 mixed 入口（日志：\n{}\n{}\n）",
            log_text(dir.path(), "err.log"),
            log_text(dir.path(), "out.log")
        ),
    );
    let peer = Controller::new(&format!("127.0.0.1:{peer_ctl_port}"), "peer-secret").unwrap();
    let proxy = loopback(mixed_port);
    let target_a = SocketAddr::from(([127, 0, 0, 2], 9));
    let target_b = SocketAddr::from(([127, 0, 0, 3], 9));

    // 等初始化完成（日志）；第一次拉取在初始化时就发出了。
    let fetched = segshare::share::kernel::wait_until(Duration::from_secs(15), || {
        log_text(dir.path(), "out.log").contains("Start initial provider")
    });
    assert!(
        fetched,
        "对端 15 秒内没有完成初始化；/rules 读回 {:?}\nout.log：\n{}",
        peer.rules(),
        log_text(dir.path(), "out.log")
    );
    std::thread::sleep(Duration::from_millis(800));
    let probe = |address: SocketAddr| {
        let _ = fetch_via_proxy(proxy, address);
    };
    let last_match = |address: SocketAddr| -> String {
        log_text(dir.path(), "out.log")
            .lines()
            .rfind(|line| line.contains(&format!("--> {address} ")))
            .and_then(|line| {
                line.split("match ")
                    .nth(1)
                    .map(|rest| rest.trim().to_owned())
            })
            .unwrap_or_else(|| "（日志里没有这条目标的匹配记录）".to_owned())
    };
    probe(target_a);
    probe(target_b);
    assert!(
        segshare::share::kernel::wait_until(Duration::from_secs(3), || last_match(target_b)
            .contains("Match")),
        "规则 A：目标乙应落到兜底，实际：{}",
        last_match(target_b)
    );
    assert!(
        last_match(target_a).contains("RuleSet"),
        "规则 A：目标甲应命中规则集合，实际：{}",
        last_match(target_a)
    );

    // 改规则：只改规则集合内容，不重启对端，也不重启端点。
    *rules.0.lock().unwrap() = render_rule_set(&[
        manual("127.0.0.2/32", Exit::System),
        manual("127.0.0.3/32", Exit::System),
    ]);
    let started = Instant::now();
    let mut updated = None;
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(800));
        probe(target_b);
        if last_match(target_b).contains("RuleSet") {
            updated = Some(started.elapsed());
            break;
        }
    }
    let elapsed = updated.unwrap_or_else(|| {
        panic!(
            "改规则后 16 秒内目标乙仍按旧规则匹配，自动更新未生效。日志：\n{}",
            log_text(dir.path(), "err.log")
        )
    });
    println!("规则在改动后 {elapsed:?} 自动生效（interval = 3 秒）");
    drop(endpoint);
}

/// 3. 端到端：本工具内核（真实 `render_core` + `Kernel`）监听回环入口，对端 Mihomo 配一个
///    指向入口的 Shadowsocks 节点加一条放行规则。本机 127.0.0.1 上起两个 HTTP 目标：
///    127.0.0.1/32 在共享规则内，应经入口访问成功；127.0.0.2 不在规则内（对端经 SegShare，
///    入口落到子规则兜底拒绝），目标不应收到请求。
#[test]
#[ignore = "需要真实 Mihomo 内核（设环境变量 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_end_to_end_shadowsocks_forwarding() {
    let Some(exe) = mihomo_path() else {
        println!(
            "\n[SKIP] 未设置 {ENV_NAME}，跳过端到端真机测试——本次没有验证任何真实内核行为。\n"
        );
        return;
    };
    let dir = TempDir::new("e2e");
    let work = dir.path().join("kernel");
    std::fs::create_dir_all(&work).unwrap();

    let target_shared = Target::spawn_on(Ipv4Addr::LOCALHOST);
    let target_denied = Target::spawn_on(Ipv4Addr::new(127, 0, 0, 2));

    // 本工具内核：入口只绑回环，控制接口随机端口、随机密钥。
    let listen_port = ports::tcp_port("本工具内核入口端口");
    let serve_port = ports::tcp_port("本工具内核端点端口");
    let controller_port = ports::tcp_port("本工具内核控制接口端口");
    let ss_password = "e2e-test-ss-password-0123456789";
    let options = KernelOptions {
        exe: exe.clone(),
        work_dir: work.clone(),
        listen: loopback(listen_port),
        serve_port,
        controller: loopback(controller_port),
        secret: Kernel::generate_secret(),
        ss_password: ss_password.into(),
    };
    assert_ne!(
        options.secret, ss_password,
        "控制接口密钥与接入密钥互相独立"
    );
    Kernel::ports_free(options.listen, serve_port).unwrap();
    let mut kernel = Kernel::new(options).unwrap();
    kernel.start().expect("启动本工具内核");
    assert!(kernel.is_running());
    // 启动后默认空网段：热加载共享 127.0.0.1/32，兜底规则必须读回。
    kernel
        .apply(vec![manual("127.0.0.1/32", Exit::System)])
        .expect("热加载共享网段");
    let readback = kernel.verify_loaded_rules().expect("读回并核对兜底规则");
    println!("本工具内核读回规则：{readback:?}");

    // 对端客户端：一个指向本工具入口的 Shadowsocks 节点 + 放行规则。
    let mixed_port = ports::tcp_udp_port("对端客户端 mixed 入口");
    let peer_ctl_port = ports::tcp_port("对端控制接口");
    let yaml = format!(
        "{}proxies:\n  - name: SegShare\n    type: ss\n    server: 127.0.0.1\n    port: {listen_port}\n    cipher: aes-128-gcm\n    password: \"{ss_password}\"\n    udp: false\nrules:\n  - \"IP-CIDR,127.0.0.1/32,SegShare,no-resolve\"\n  - MATCH,SegShare\n",
        peer_base(mixed_port, peer_ctl_port)
    );
    let peer_config = dir.path().join("peer.yaml");
    std::fs::write(&peer_config, &yaml).unwrap();
    let _peer = ChildGuard(Some(spawn_kernel(
        &exe,
        dir.path(),
        &peer_config,
        "peer.out.log",
        "peer.err.log",
    )));
    wait_ready(
        loopback(mixed_port),
        Duration::from_secs(15),
        "对端客户端 mixed 入口",
    );
    let proxy = loopback(mixed_port);
    // 端口开始接受 TCP 连接不等于代理路由已经就绪：复现（12/12 次）发现，mixed 入口刚
    // 监听时立即经它连接，对端可能先回 `200 Connection Established`，随即关闭且正文为空
    // （内核日志里是「Start initial compatible provider default」已打印、但尚无
    // `match IPCIDR(...)` 记录）。这是测试里「发一次就断言」与对端初始化之间的竞态，
    // 不是入口拒绝。这里最多等 10 秒、每 100 毫秒试一次，直到某次转发真正拿到 200 + ok；
    // 等待期间失败的尝试不会到达目标（目标计数只在收到请求时加一），所以计数基线仍为 0。
    let first_ok = wait_forwarded(proxy, target_shared.address, Duration::from_secs(10));
    println!(
        "经入口访问共享目标：{first_ok:?}，目标命中 {} 次",
        target_shared.hits()
    );
    assert!(
        first_ok
            .as_deref()
            .is_ok_and(|text| text.contains("200 OK") && text.ends_with("ok")),
        "放行目标应经入口访问成功（最多等待 10 秒）：{first_ok:?}\n内核日志：\n{}",
        log_text(&work, ERROR_LOG_FILE)
    );
    // 首次成功恰好对应目标收到一次请求；本次只发一次成功的转发。
    assert_eq!(target_shared.hits(), 1, "共享目标应恰好被访问一次");

    // 未放行目标：对端把 127.0.0.2 交给 SegShare，入口子规则不匹配 IP-CIDR 后落到 MATCH,REJECT。
    let denied = fetch_via_proxy(proxy, target_denied.address);
    println!(
        "经入口访问未放行目标：{denied:?}，目标命中 {} 次",
        target_denied.hits()
    );
    // 判据是目标从未收到请求（入口拒绝了它），不是 CONNECT 必须立刻失败：
    // 实测对端在入口丢弃连接时回了 200 OK 但空正文，目标命中 0 次。再把这一事实记出来。
    if denied.as_ref().is_ok_and(String::is_empty) {
        println!("（对端对这样一个被拒目标回了 CONNECT 200 但连接随即关闭、正文为空）");
    }
    // 上面刚确认过共享目标已能经入口成功访问（路由与入口都已就绪），此时的拒绝结果
    // 才可信；另给一个固定 500 毫秒观察窗口，确认拒绝后目标没有被异步请求命中。
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        target_denied.hits(),
        0,
        "未放行目标不应收到请求（CONNECT 结果 {denied:?}）"
    );

    // 控制接口：读到的连接统计里有经入口转发的字节。
    let snapshot = kernel.controller().connections().unwrap();
    println!(
        "连接数 {}，上行累计 {}，下行累计 {}",
        snapshot.connections.len(),
        snapshot.upload_total,
        snapshot.download_total
    );
    assert!(
        snapshot.upload_total > 0 && snapshot.download_total > 0,
        "内核应记录到转发的字节"
    );
    kernel.stop().expect("停止内核");
    assert!(!kernel.is_running());
    assert!(
        TcpStream::connect_timeout(&loopback(controller_port), Duration::from_millis(200)).is_err(),
        "停止后控制接口应关闭"
    );
    assert!(!work.join(PID_FILE).exists(), "停止后 PID 文件应删除");
}

/// 4. 残留清理：用 `Kernel` 正常启动内核，再把它泄漏成「异常退出的遗留内核」（不调用停止），
///    然后 `reconcile` 必须核对 PID 文件里的映像路径并结束它、释放端口、删除 PID 文件。
///    原先进程仍在同一 Job 中；`reconcile` 结束后由它确认遗留内核已结束。
#[test]
#[ignore = "需要真实 Mihomo 内核（设环境变量 SEGSHARE_MIHOMO_PATH 后手动运行）"]
fn real_reconcile_cleans_orphaned_kernel() {
    let Some(exe) = mihomo_path() else {
        println!(
            "\n[SKIP] 未设置 {ENV_NAME}，跳过残留清理真机测试——本次没有验证任何真实内核行为。\n"
        );
        return;
    };
    let dir = TempDir::new("reconcile");
    let work = dir.path().join("kernel");
    std::fs::create_dir_all(&work).unwrap();
    let listen_port = ports::tcp_port("残留清理测试的内核入口端口");
    let serve_port = ports::tcp_port("残留清理测试的端点端口");
    let controller_port = ports::tcp_port("残留清理测试的控制接口端口");
    let options = KernelOptions {
        exe: exe.clone(),
        work_dir: work.clone(),
        listen: loopback(listen_port),
        serve_port,
        controller: loopback(controller_port),
        secret: Kernel::generate_secret(),
        ss_password: "reconcile-test-ss".into(),
    };
    let mut kernel = Kernel::new(options.clone()).unwrap();
    kernel.start().expect("启动内核");
    let pid = std::fs::read_to_string(work.join(PID_FILE))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    let controller =
        Controller::new(&format!("127.0.0.1:{controller_port}"), &options.secret).unwrap();
    assert!(controller.version().is_ok(), "内核应已就绪");
    // 故意不调用 kernel.stop()，把句柄泄漏：进程继续运行、PID 文件留着，模拟上次异常退出。
    std::mem::forget(kernel);
    let report = reconcile(&options).expect("对账清理");
    assert_eq!(report.terminated, Some(pid), "{report:?}");
    assert!(report.pid_file_removed);
    assert!(!work.join(PID_FILE).exists(), "PID 文件应已删除");
    assert!(
        TcpStream::connect_timeout(&loopback(controller_port), Duration::from_millis(200)).is_err(),
        "控制接口应已关闭"
    );
    TcpListener::bind(loopback(listen_port)).expect("入口端口应已释放");
    TcpListener::bind(loopback(serve_port)).expect("端点端口应已释放");
    // 第二次对账：没有 PID 记录，什么都不做。
    let again = reconcile(&options).expect("再次对账");
    assert_eq!(again.terminated, None);
    println!("reconcile 结果：{report:?}");
}
