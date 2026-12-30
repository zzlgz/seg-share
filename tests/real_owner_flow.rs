//! 真机验证：在真实机器上走完负责人 2026-12-26 实测的整条路。
//!
//! 数据是真的——本机的网卡与路由、端口占用、真实的内核进程——只有端口与目录是隔离的。
//! 不在局域网地址上监听，不碰真实的凭据管理器。
//!
//! 默认忽略：需要 `SEGSHARE_MIHOMO_PATH` 与 `SEGSHARE_HOME`，且本机真的有两张网卡能到
//! 同一个网段（否则无法重演「重复网段」的场景，会如实说明并返回）。
//! 运行：`cargo test --test real_owner_flow -- --ignored --nocapture`

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;

use segshare::app::{
    AppDeps, AppService, CredentialSlot, Phase, RealRuntimeDeps, RuntimeDeps, ServicePaths,
};
use segshare::net::adapters::{Adapter, Route};
use segshare::share::config::Config;

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// 凭据只在内存里随机生成，不碰真实的凭据管理器。
struct InMemory(Mutex<[String; 3]>);

fn random_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl AppDeps for InMemory {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
        segshare::net::adapters::read_system()
    }
    fn key(&self) -> Result<String, String> {
        Ok(self.0.lock().unwrap()[0].clone())
    }
    fn profile_token(&self) -> Result<String, String> {
        Ok(self.0.lock().unwrap()[1].clone())
    }
    fn rules_token(&self) -> Result<String, String> {
        Ok(self.0.lock().unwrap()[2].clone())
    }
    fn reset(&self, _slot: CredentialSlot) -> Result<String, String> {
        Err("本验证不重置凭据".to_owned())
    }
}

/// 像对端那样向端点发一次 GET，返回（状态码，正文）。
fn get(port: u16, path: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("连接端点");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

use std::net::TcpStream;

#[test]
#[ignore]
fn owner_flow_scan_share_serve() {
    let (Ok(home), Ok(mihomo)) = (
        std::env::var("SEGSHARE_HOME"),
        std::env::var("SEGSHARE_MIHOMO_PATH"),
    ) else {
        println!("[SKIP] 未设置 SEGSHARE_HOME 或 SEGSHARE_MIHOMO_PATH；本次没有验证任何真实行为");
        return;
    };

    let config = Config {
        listen_address: "127.0.0.1".to_owned(),
        encrypted_port: free_port(),
        serve_port: free_port(),
        ..Config::default()
    };
    let (encrypted_port, serve_port) = (config.encrypted_port, config.serve_port);

    let service = AppService::new(
        ServicePaths::under(&PathBuf::from(home), PathBuf::from(mihomo)),
        config,
        Arc::new(InMemory(Mutex::new([
            random_hex(),
            random_hex(),
            random_hex(),
        ]))),
        Arc::new(RealRuntimeDeps) as Arc<dyn RuntimeDeps>,
    )
    .expect("创建服务");

    // 1. 真实扫描：本机此刻的网卡与路由。
    service.scan().wait().expect("扫描");
    let draft = service.draft_config();
    let total = draft.segments.len();

    // 找一个有两条路的网段：同一个 CIDR，不同的网卡。
    let mut duplicated: Option<(String, usize, usize)> = None;
    'outer: for (i, a) in draft.segments.iter().enumerate() {
        for (j, b) in draft.segments.iter().enumerate().skip(i + 1) {
            if a.cidr == b.cidr && a.adapter_name != b.adapter_name {
                duplicated = Some((a.cidr.clone(), i, j));
                break 'outer;
            }
        }
    }
    let Some((cidr, first, second)) = duplicated else {
        println!(
            "[SKIP] 真实扫描得到 {total} 条，但其中没有「两张网卡到同一个网段」的情况，\
             无法重演重复网段的场景；本次没有验证它"
        );
        return;
    };
    let (route_a, route_b) = (
        draft.segments[first].adapter_name.clone(),
        draft.segments[second].adapter_name.clone(),
    );
    println!("1. 真实扫描得到 {total} 条网段；其中 {cidr} 有两条路：「{route_a}」与「{route_b}」");
    assert!(
        !draft.segments.iter().any(|segment| segment.shared),
        "刚扫描完不该有任何条目被共享"
    );

    // 2. 勾选其中一条。负责人实测时，就是在这里被「网段重复」拦下的。
    let index = first;
    service
        .save_config(move |config| {
            segshare::app::set_shared(config, index, true);
        })
        .expect("入队保存")
        .wait()
        .unwrap_or_else(|error| panic!("勾选重复网段后保存被拦下：{error}"));
    let shared_count = service
        .load_config()
        .segments
        .iter()
        .filter(|s| s.shared)
        .count();
    println!("2. 勾选走「{route_a}」的那一条：保存成功，共享的条目共 {shared_count} 条");
    assert_eq!(shared_count, 1);

    // 3. 换到另一条路：前一条自动取消，仍然只有一个出口。
    let index = second;
    service
        .save_config(move |config| {
            segshare::app::set_shared(config, index, true);
        })
        .expect("入队保存")
        .wait()
        .unwrap_or_else(|error| panic!("换到另一条路时保存被拦下：{error}"));
    let saved = service.load_config();
    let shared_count = saved.segments.iter().filter(|s| s.shared).count();
    println!("3. 换成走「{route_b}」的那一条：保存成功，共享的条目仍是 {shared_count} 条");
    assert_eq!(shared_count, 1);
    assert!(saved.segments[second].shared && !saved.segments[first].shared);

    // 4. 开启共享：真实的端口检查、真实的内核进程、真实的端点。
    service.start().expect("入队开启");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match service.snapshot().phase {
            Phase::On => break,
            Phase::Error(why) => {
                let _ = service.shutdown();
                let _ = service.wait_off(Duration::from_secs(10));
                panic!("开启共享失败：{why}");
            }
            _ if Instant::now() > deadline => {
                let _ = service.shutdown();
                let _ = service.wait_off(Duration::from_secs(10));
                panic!("开启共享超时");
            }
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    let snapshot = service.snapshot();
    println!(
        "4. 开启共享成功：端点端口 {}，生效网段 {} 条，入口端口 {encrypted_port}",
        snapshot.serve_port.unwrap_or(0),
        snapshot.active_count
    );
    assert!(snapshot.last_error.is_none(), "开启后不该还挂着旧错误");

    // 5. 像对端那样请求端点。
    let rules_token = service.rules_token().expect("规则令牌");
    let subscription = service.subscription_url().expect("订阅链接");
    let profile_token = subscription
        .split_once("/p/")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(token, _)| token.to_owned())
        .expect("从订阅链接取出订阅令牌");
    let (rules_status, rules) = get(serve_port, &format!("/r/{rules_token}/rules.yaml"));
    let (profile_status, profile) = get(serve_port, &format!("/p/{profile_token}/profile.yaml"));
    let (bad_status, _) = get(serve_port, "/r/not-a-real-token/rules.yaml");
    println!(
        "5. 对端拉取规则集合 HTTP {rules_status}；拉取配置 HTTP {profile_status}；错误令牌 HTTP {bad_status}"
    );
    assert_eq!((rules_status, profile_status, bad_status), (200, 200, 404));
    assert!(rules.contains(&cidr), "规则集合里没有共享的网段 {cidr}");
    assert!(
        profile.contains("RULE-SET,segshare,") && profile.trim_end().ends_with("MATCH,DIRECT"),
        "对端配置缺少规则集合引用，或末条不是 MATCH,DIRECT"
    );
    println!("   规则集合里有共享的网段 {cidr}；对端配置引用规则集合且末条是 MATCH,DIRECT");

    // 6. 关闭：端口释放。
    service.stop().expect("入队关闭");
    let _ = service.shutdown();
    let _ = service.wait_off(Duration::from_secs(10));
    let released = TcpListener::bind(("127.0.0.1", encrypted_port)).is_ok()
        && TcpListener::bind(("127.0.0.1", serve_port)).is_ok();
    println!("6. 关闭后两个端口都已释放：{released}");
    assert!(released, "关闭后端口没有释放");
    println!("RESULT: PASS");
}
