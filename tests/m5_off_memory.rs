//! AC-16 的真机量测（共享关、空闲）：只写临时目录，只绑回环端口。
//!
//! 量的是 \Process(<name>)\Working Set - Private（任务管理器「内存」列口径），不是
//! `.WorkingSet64`、不是私有字节。内核与本体各按 PID 对上同一个实例。默认忽略。
//!
//! 运行（PowerShell）：
//! `$env:SEGSHARE_MIHOMO_PATH=".../mihomo.exe"; cargo test --test m5_off_memory -- --ignored --nocapture`
//!
//! 流程：构建隔离服务（共享关，不启动）→ 等 60 秒稳定 → 6 次采样（间隔 10 秒）取专用工作集 →
//! 再取 3 个 20 秒窗口的 CPU 时间差 → 关闭并清理。没有对端、没有窗口、没有手轮询。

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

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

/// 本进程（SegShare 服务本体）累计 CPU 时间（秒），读自己的句柄。
fn own_cpu_seconds() -> f64 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        // SAFETY: GetCurrentProcess 返回本进程伪句柄，GetProcessTimes 只写调用方提供的四个 FILETIME。
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        assert_ne!(ok, 0, "GetProcessTimes 读取本进程时间失败");
        let to_100ns = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        (to_100ns(kernel) + to_100ns(user)) as f64 / 10_000_000.0
    }
    #[cfg(not(windows))]
    {
        0.0
    }
}

fn split_csv(line: &str) -> Vec<&str> {
    line.trim().trim_matches('"').split("\",\"").collect()
}

/// 用 typeperf 取本进程按 PID 对上的 `Working Set - Private`（字节）。只读计数器。
/// 实例名先由 `\Process(SegShare*)\ID Process` 展开，再对每个展开出的实例读
/// `\Process(<实例>)\Working Set - Private` 并按该实例自己的 `ID Process` 校验。
fn working_set_private(pid: u32) -> Option<f64> {
    let probe = std::env::var("SEGSHARE_AC16_PROBE").unwrap_or_else(|_| "SegShare".to_owned());
    let proc = std::process::Command::new("typeperf.exe")
        .args([
            "-sc",
            "1",
            &format!("\\Process({probe})\\Working Set - Private"),
            &format!("\\Process({probe})\\ID Process"),
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&proc.stdout);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with('"') && line.matches(',').count() >= 2)
        .collect();
    if lines.len() < 2 {
        return None;
    }
    let data: Vec<&str> = split_csv(lines[1]);
    let id: f64 = data.get(2)?.trim_matches('"').parse().ok()?;
    if id as u32 != pid {
        return None;
    }
    let value: f64 = data.get(1)?.trim_matches('"').parse().ok()?;
    Some(value)
}

#[test]
#[ignore = "需要真实内核（SEGSHARE_MIHOMO_PATH）；只写临时目录、只绑回环端口"]
fn ac16_off_state_private_working_set_and_idle_cpu() {
    let Ok(mihomo) = std::env::var("SEGSHARE_MIHOMO_PATH") else {
        println!("[SKIP] 未设置 SEGSHARE_MIHOMO_PATH；本次没有验证任何真实行为");
        return;
    };
    let scratch = Scratch::new("ac16");
    let paths = ServicePaths::under(&scratch.0, PathBuf::from(mihomo));
    let config = Config {
        enabled: false,
        listen_address: "127.0.0.1".to_owned(),
        encrypted_port: free_port(),
        serve_port: free_port(),
        ..Config::default()
    };
    let deps = Arc::new(InMemory(Mutex::new([
        random_hex(),
        random_hex(),
        random_hex(),
    ])));
    let service = AppService::new(
        paths.clone(),
        config,
        Arc::clone(&deps) as Arc<dyn AppDeps>,
        Arc::new(RealRuntimeDeps) as Arc<dyn RuntimeDeps>,
    )
    .expect("创建隔离服务");
    assert_eq!(service.snapshot().phase, Phase::Off, "共享应为关闭状态");
    let pid = std::process::id();
    println!("service pid={pid} (sharing OFF, no window, no polling)");

    // 等 60 秒稳定。
    println!("settling 60 seconds ...");
    std::thread::sleep(Duration::from_secs(60));

    // 专用工作集：间隔 10 秒采 6 次。typeperf 按 PID 对上实例（不按名字）。
    let mut sum = 0f64;
    let mut count = 0;
    for round in 1..=6 {
        let value = working_set_private(pid).expect("typeperf 应能按 PID 找到本进程");
        println!(
            "off sample {round}: ws_private_bytes={value:.0} ({:.2} MB)",
            value / 1048576.0
        );
        sum += value;
        count += 1;
        if round < 6 {
            std::thread::sleep(Duration::from_secs(10));
        }
    }
    let avg = sum / count as f64 / 1048576.0;
    println!("off state average of {count} samples: {avg:.2} MB");

    // CPU 时间差：本进程累计 CPU 时间的 3 个 20 秒窗口（只读自己的句柄）。
    let mut last = own_cpu_seconds();
    println!("cpu baseline: {last:.3}s total since start (includes startup work)");
    for round in 1..=3 {
        std::thread::sleep(Duration::from_secs(20));
        let now = own_cpu_seconds();
        let delta = now - last;
        println!(
            "cpu window {round}: delta={delta:.3}s over ~20s ({:.2}% of one core)",
            delta / 20.0 * 100.0
        );
        last = now;
    }

    // 关闭服务并等 Off，清理（Scratch 的 Drop 删临时目录）。
    service.shutdown().unwrap();
    service.wait_off(Duration::from_secs(10)).unwrap();
    assert_eq!(service.snapshot().phase, Phase::Off);
    drop(service);
    let _ = Phase::Off;
}
