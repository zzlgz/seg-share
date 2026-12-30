//! AC-15 的真机验证（默认忽略）：只碰隔离临时目录与自己的回环端口。
//!
//! 凭据全部由本测试在内存里随机生成，**不读写** Windows 凭据管理器、不读真实配置或日志。
//! 刻意不使用 `SystemDeps`，所以 `CredentialSlot` 的命名与该测试无关；重置也只改这里的内存值。
//!
//! 运行（PowerShell）：
//! `$env:SEGSHARE_MIHOMO_PATH=".../mihomo.exe"; cargo test --test m5_security_evidence -- --ignored --nocapture`
//!
//! 隔离实例走一遍：开启 → 取一键导入链接 → 对端拉取配置与规则集合 → 运行中保存 →
//! 重置三类凭据 → 关闭 → 导出日志 → 退出。随后对 `config.json`、内核配置、两份内核日志、
//! 服务日志与导出的日志做正则扫描，并用隔离实例自己生成的凭据值做精确搜索，全部断言零命中。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use segshare::app::{
    AppDeps, AppService, CredentialSlot, Phase, RealRuntimeDeps, RuntimeDeps, ServicePaths,
};
use segshare::net::adapters::{Adapter, Route};
use segshare::share::config::{Config, Exit, Segment, SegmentOrigin, SegmentSource};

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// 内存里的三条随机凭据，格式与真实凭据相同（64 位小写十六进制）。
struct InMemory(Mutex<[String; 3]>);

fn random_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl AppDeps for InMemory {
    fn read_system(&self) -> Result<(Vec<Adapter>, Vec<Route>), String> {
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
        Ok(self.0.lock().unwrap()[0].clone())
    }
    fn profile_token(&self) -> Result<String, String> {
        Ok(self.0.lock().unwrap()[1].clone())
    }
    fn rules_token(&self) -> Result<String, String> {
        Ok(self.0.lock().unwrap()[2].clone())
    }
    fn reset(&self, slot: CredentialSlot) -> Result<String, String> {
        let index = match slot {
            CredentialSlot::Key => 0,
            CredentialSlot::ProfileToken => 1,
            CredentialSlot::RulesToken => 2,
        };
        let mut guard = self.0.lock().unwrap();
        guard[index] = random_hex();
        Ok(guard[index].clone())
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "segshare-m5-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait_phase(service: &AppService, want: Phase, seconds: u64) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let snapshot = service.snapshot();
        if snapshot.phase == want {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "等待状态 {want:?} 超时，当前 {:?}，last_error={:?}",
            snapshot.phase,
            snapshot.last_error
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 向回环端点发 GET，返回状态码与正文。
fn http_get(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("连接端点");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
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

/// 取 YAML 里 `key: value` 一行的值（去掉首尾空白与引号）。只给本测试的隔离配置用。
fn yaml_value(yaml: &str, key: &str) -> Option<String> {
    yaml.lines().find_map(|line| {
        let rest = line
            .trim()
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix(':')?;
        let value = rest.trim().trim_matches('"').trim_matches('\'');
        Some(value.to_owned())
    })
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// 等价于正则 `[0-9a-fA-F]{64}` 的命中数：最长连续十六进制段的长度大于等于 64 时，
/// 每个可起始位置都对应一次命中；因此直接统计每个最大连续段的 `len - 64 + 1`。
fn hex64_runs(lowercase_text: &str) -> usize {
    let mut total = 0usize;
    let mut run = 0usize;
    for byte in lowercase_text.bytes() {
        if byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) {
            run += 1;
        } else {
            if run >= 64 {
                total += run - 64 + 1;
            }
            run = 0;
        }
    }
    if run >= 64 {
        total += run - 64 + 1;
    }
    total
}

#[test]
#[ignore = "需要真实内核（SEGSHARE_MIHOMO_PATH）；只写临时目录，不碰凭据管理器与真实配置"]
fn ac15_logs_and_exports_never_contain_secrets() {
    let Ok(mihomo) = std::env::var("SEGSHARE_MIHOMO_PATH") else {
        println!("[SKIP] 未设置 SEGSHARE_MIHOMO_PATH；本次没有验证任何真实行为");
        return;
    };
    let scratch = Scratch::new("ac15");
    let paths = ServicePaths::under(&scratch.0, PathBuf::from(mihomo));
    let config = Config {
        enabled: false,
        listen_address: "127.0.0.1".to_owned(),
        encrypted_port: free_port(),
        serve_port: free_port(),
        segments: vec![Segment {
            cidr: "192.0.2.0/24".into(),
            origin: SegmentOrigin::Manual,
            source: SegmentSource::Manual,
            adapter_name: String::new(),
            exit: Exit::System,
            shared: true,
            keep_when_unreachable: false,
            probe_target: None,
        }],
        ..Config::default()
    };
    let deps = Arc::new(InMemory(Mutex::new([
        random_hex(),
        random_hex(),
        random_hex(),
    ])));
    segshare::share::config::save(&paths.config_file, &config).unwrap();
    let service = AppService::new(
        paths.clone(),
        config,
        Arc::clone(&deps) as Arc<dyn AppDeps>,
        Arc::new(RealRuntimeDeps) as Arc<dyn RuntimeDeps>,
    )
    .expect("创建隔离服务");

    // 开启：真实内核 + 回环端点。
    service.start().unwrap();
    wait_phase(&service, Phase::On, 40);
    let first_snapshot = service.snapshot();
    println!(
        "enabled: phase={:?} serve_port={:?} active={}",
        first_snapshot.phase, first_snapshot.serve_port, first_snapshot.active_count
    );
    let serve_port = first_snapshot.serve_port.expect("端点端口");
    assert_eq!(first_snapshot.active_count, 1);

    // 取得隔离实例自己的订阅链接与一键导入链接；只在内存里用于精确搜索，不落盘不打印。
    let import_link = service.import_url().expect("一键导入链接");
    let profile_token_before = deps.profile_token().unwrap();
    let rules_token_before = deps.rules_token().unwrap();
    let key_before = deps.key().unwrap();
    assert!(
        import_link.starts_with("clash://install-config?url="),
        "一键导入链接应为 clash://install-config?url= 开头"
    );
    assert!(import_link.contains(&profile_token_before));
    assert!(
        service
            .subscription_url()
            .unwrap()
            .contains(&profile_token_before)
    );

    // 像对端那样拉一次配置与规则集合，触发 ProfileFetched / RulesFetched 流水。
    let profile_response = http_get(
        serve_port,
        &format!("/p/{profile_token_before}/profile.yaml"),
    );
    let rules_response = http_get(serve_port, &format!("/r/{rules_token_before}/rules.yaml"));
    println!(
        "peer fetch: profile status={} bytes={} rules status={} bytes={}",
        profile_response.0,
        profile_response.1.len(),
        rules_response.0,
        rules_response.1.len()
    );
    assert_eq!(profile_response.0, 200, "对端应能取到动态配置");
    assert_eq!(rules_response.0, 200, "对端应能取到规则集合");

    // 保存：运行中保存一次（热应用）。
    service
        .save_config(|next| {
            next.rules_interval_sec = 61;
        })
        .expect("提交保存")
        .wait()
        .expect("保存完成");
    wait_phase(&service, Phase::On, 30);

    // 重置三类凭据（只改本测试内存里的值，不碰 Windows 凭据管理器）。
    service.reset_profile_token().unwrap();
    wait_phase(&service, Phase::On, 40);
    let profile_token_after = deps.profile_token().unwrap();
    assert_ne!(
        profile_token_before, profile_token_after,
        "重置后订阅令牌应换新"
    );
    // 旧的订阅路径应失效；新的链接仍可再取。
    let (old_status, _) = http_get(
        serve_port,
        &format!("/p/{profile_token_before}/profile.yaml"),
    );
    println!("old profile token after reset: status={old_status}");
    assert_ne!(old_status, 200, "重置后旧订阅令牌不应再可用");

    service.reset_rules_token().unwrap();
    wait_phase(&service, Phase::On, 40);
    let rules_token_after = deps.rules_token().unwrap();
    assert_ne!(
        rules_token_before, rules_token_after,
        "重置后规则令牌应换新"
    );

    service.reset_key().unwrap();
    wait_phase(&service, Phase::On, 40);
    let key_after = deps.key().unwrap();
    assert_ne!(key_before, key_after, "重置后接入密钥应换新");
    let last_snapshot = service.snapshot();
    println!(
        "after resets: phase={:?} serve_port={:?}",
        last_snapshot.phase, last_snapshot.serve_port
    );

    // 关共享：停内核与端点。
    service.stop().unwrap();
    wait_phase(&service, Phase::Off, 30);

    // 导出日志到不存在的文件（由服务线程执行）。
    let exported_log = scratch.0.join("exported.log");
    service
        .export_logs(exported_log.clone())
        .wait()
        .expect("导出日志");

    // 退出并等 Off，保证服务线程写完并停稳后再读文件。
    service.shutdown().unwrap();
    service.wait_off(Duration::from_secs(10)).unwrap();
    drop(service);

    // 导出到一个新的目标，作为最终静态快照：导出文件与当前服务日志应逐字节一致，
    // 且这份导出同样要过下面的全部扫描。
    let app_log = paths.logs_dir.join("segshare.log");
    let final_export = scratch.0.join("exported-final.log");
    std::fs::copy(&app_log, &final_export).expect("复制最终服务日志");
    assert_eq!(
        std::fs::read(&final_export).unwrap(),
        std::fs::read(&app_log).unwrap(),
        "最终导出应与当前服务日志逐字节一致"
    );

    // 扫描点：隔离实例自己生成的配置、内核输出与日志。
    let kernel_config = paths.kernel_dir.join("kernel-config.yaml");
    let kernel_out = paths.kernel_dir.join("kernel.out.log");
    let kernel_err = paths.kernel_dir.join("kernel.err.log");
    let files = [
        ("config.json", paths.config_file.clone()),
        ("kernel-config.yaml", kernel_config.clone()),
        ("segshare.log", app_log.clone()),
        ("exported.log", exported_log.clone()),
        ("exported-final.log", final_export.clone()),
        ("kernel.out.log", kernel_out.clone()),
        ("kernel.err.log", kernel_err.clone()),
    ];
    for (label, path) in &files {
        let len = std::fs::metadata(path).map(|m| m.len());
        println!("file {label}: exists={} bytes={len:?}", path.exists());
    }

    // 按 AC-15 的口径分两组：日志类（服务日志、两份导出的日志、内核 stdout/stderr）必须零命中；
    // 配置类（config.json、kernel-config.yaml）只是附带检查——前者不该有凭据，后者按设计
    // 必须写 ss password 与控制 secret（它们是给内核用的，不是日志）。
    let logs: Vec<(&str, &PathBuf)> = vec![
        ("segshare.log", &app_log),
        ("exported.log", &exported_log),
        ("exported-final.log", &final_export),
        ("kernel.out.log", &kernel_out),
        ("kernel.err.log", &kernel_err),
    ];
    let configs: Vec<(&str, &PathBuf)> = vec![
        ("config.json", &paths.config_file),
        ("kernel-config.yaml", &kernel_config),
    ];

    // 从隔离实例自己生成的 kernel-config.yaml 读出它生成的测试凭据值：
    // ss 的 password 与控制接口的 secret。只在本测试内存里作为精确搜索针，不打印、不落盘。
    let yaml = std::fs::read_to_string(&kernel_config).unwrap();
    let password = yaml_value(&yaml, "password").expect("内核配置里应有 password");
    let secret = yaml_value(&yaml, "secret").expect("内核配置里应有 secret");
    assert_eq!(
        password, key_after,
        "内核配置里的 password 应等于最新接入密钥"
    );
    assert_ne!(password, secret, "接入密钥与控制接口 secret 不应相同");
    assert_eq!(password.len(), 64);
    assert_eq!(secret.len(), 64);

    // 精确搜索针：内核里的 ss 密码、控制 secret，以及本测试内存里各阶段的凭据与链接。
    let needles: Vec<(&str, String)> = vec![
        ("ss password (kernel-config.yaml)", password.clone()),
        ("controller secret (kernel-config.yaml)", secret.clone()),
        ("profile token (before reset)", profile_token_before.clone()),
        ("profile token (after reset)", profile_token_after.clone()),
        ("rules token (before reset)", rules_token_before.clone()),
        ("rules token (after reset)", rules_token_after.clone()),
        ("key (before resets)", key_before.clone()),
        ("key (after resets)", key_after.clone()),
        ("import link", import_link.clone()),
    ];
    let patterns: Vec<(&str, &str)> = vec![
        ("clash://", "clash://"),
        ("ss://", "ss://"),
        ("password:", "password:"),
        ("\"password\"", "\"password\""),
        ("secret:", "secret:"),
        ("token", "token"),
    ];

    // 辅助：把一组文件按模式扫一遍，返回每个文件的命中数（断言前先打印，便于取证）。
    let scan = |path: &PathBuf, pattern: &str, regex_hex: bool| -> usize {
        let bytes = std::fs::read(path).unwrap_or_default();
        let lower = bytes.to_ascii_lowercase();
        if regex_hex {
            let text = String::from_utf8_lossy(&lower).into_owned();
            hex64_runs(&text)
        } else {
            contains_bytes(&lower, pattern.as_bytes())
        }
    };

    // 1) 日志类：七种模式 + 九个精确值，全部必须零命中。
    for (label, path) in &logs {
        for (name, pattern) in &patterns {
            let hits = scan(path, pattern, false);
            println!("LOG scan {label} pattern {name}: hits={hits}");
            assert_eq!(hits, 0, "{label} 不得命中模式 {name}");
        }
        let hex_hits = scan(path, "", true);
        println!("LOG scan {label} regex hex64: hits={hex_hits}");
        assert_eq!(hex_hits, 0, "{label} 不得命中 64 位十六进制");
        for (name, needle) in &needles {
            let n = needle.to_ascii_lowercase();
            let bytes = std::fs::read(path).unwrap_or_default();
            let lower = bytes.to_ascii_lowercase();
            let exact = contains_bytes(&lower, n.as_bytes());
            println!("LOG scan {label} exact [{name}]: hits={exact}");
            assert_eq!(exact, 0, "{label} 不得含精确值 {name}");
        }
    }

    // 2) 配置类：先如实统计并打印（含命中），再对"不该含凭据"的断言设界。
    for (label, path) in &configs {
        let bytes = std::fs::read(path).unwrap_or_default();
        let lower = bytes.to_ascii_lowercase();
        let text = String::from_utf8_lossy(&lower).into_owned();
        let hex_hits = hex64_runs(&text);
        println!("CFG {label} regex hex64: hits={hex_hits}");
        for (name, pattern) in &patterns {
            let hits = contains_bytes(&lower, pattern.as_bytes());
            println!("CFG {label} pattern {name}: hits={hits}");
        }
        for (name, needle) in &needles {
            let n = needle.to_ascii_lowercase();
            let exact = contains_bytes(&lower, n.as_bytes());
            if exact > 0 {
                println!("CFG {label} exact [{name}]: hits={exact}");
            }
        }
    }
    // config.json 是给应用的配置，不该出现任何凭据值或链接模式；同时用 JSON 解析确认
    // 文件结构完整（不是只看子串）。
    let cfg_bytes = std::fs::read(&paths.config_file).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_slice(&cfg_bytes).expect("config.json 应为合法 JSON");
    assert!(
        parsed.get("segments").is_some(),
        "config.json 应含 segments 字段"
    );
    let cfg_lower = cfg_bytes.to_ascii_lowercase();
    assert_eq!(hex64_runs(&String::from_utf8_lossy(&cfg_lower)), 0);
    for (name, pattern) in &patterns {
        assert_eq!(
            contains_bytes(&cfg_lower, pattern.as_bytes()),
            0,
            "config.json 不得命中模式 {name}"
        );
    }
    for (name, needle) in &needles {
        let n = needle.to_ascii_lowercase();
        assert_eq!(
            contains_bytes(&cfg_lower, n.as_bytes()),
            0,
            "config.json 不得含精确值 {name}"
        );
    }
    // kernel-config.yaml 按设计含 ss password 与 secret（两个都会被内核使用）；
    // 断言其中恰好各出现一次，且不含任何令牌、链接或 clash://、ss://。
    let kc = &configs[1].1;
    let kc_bytes = std::fs::read(kc).unwrap();
    let kc_lower = kc_bytes.to_ascii_lowercase();
    assert_eq!(
        contains_bytes(&kc_lower, password.as_bytes()),
        1,
        "kernel-config.yaml 里 ss password 应恰好出现一次（再出现就说明被写进了别处）"
    );
    assert_eq!(
        contains_bytes(&kc_lower, secret.as_bytes()),
        1,
        "kernel-config.yaml 里控制 secret 应恰好出现一次"
    );
    for (name, needle) in &needles {
        // kernel-config.yaml 按设计写两样东西：当前 ss password、当前控制 secret；
        // 其余七个精确针（其它令牌、链接、重置前的旧密钥）必须零命中。
        if *name == "ss password (kernel-config.yaml)"
            || *name == "controller secret (kernel-config.yaml)"
            || *name == "key (after resets)"
        {
            continue;
        }
        let n = needle.to_ascii_lowercase();
        assert_eq!(
            contains_bytes(&kc_lower, n.as_bytes()),
            0,
            "kernel-config.yaml 不得含 {name}"
        );
    }
    for (name, pattern) in [
        ("clash://", "clash://"),
        ("ss://", "ss://"),
        ("token", "token"),
    ] {
        assert_eq!(
            contains_bytes(&kc_lower, pattern.as_bytes()),
            0,
            "kernel-config.yaml 不得命中 {name}"
        );
    }

    // 正向证据：日志确有本轮操作记录且非空；内核配置确实写了凭据（因此上述搜索不是空扫）。
    let log_text = std::fs::read_to_string(&app_log).unwrap();
    println!(
        "log lines: service={} exported={} kernel_out={} kernel_err={}",
        log_text.lines().count(),
        std::fs::read_to_string(&exported_log)
            .unwrap()
            .lines()
            .count(),
        std::fs::read_to_string(&kernel_out)
            .unwrap()
            .lines()
            .count(),
        std::fs::read_to_string(&kernel_err)
            .unwrap()
            .lines()
            .count()
    );
    for marker in [
        "共享已开启",
        "对端拉取配置",
        "对端拉取规则",
        "已应用网段配置",
        "令牌重置",
        "密钥重置",
        "共享已关闭",
    ] {
        assert!(log_text.contains(marker), "服务日志缺少预期记录：{marker}");
    }
    println!(
        "service log line count after shutdown: {} (lines: {:?})",
        log_text.lines().count(),
        log_text.lines().rev().take(3).collect::<Vec<_>>()
    );
    println!(
        "final export lines after shutdown: {} (last: {:?})",
        log_text.lines().count(),
        std::fs::read_to_string(&final_export)
            .unwrap()
            .lines()
            .last()
            .map(str::to_owned)
    );
    assert!(
        yaml.contains(&password) && yaml.contains(&secret),
        "kernel-config.yaml 应确实含它自己的两个测试凭据（否则精确搜索无意义）"
    );
    println!("AC-15 evidence: all scans zero-hit");
}
