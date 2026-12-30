//! 配置模型、读写与静态校验。
//!
//! 移植自上游项目的 `lan_share/config.rs`（GPL-3.0）：保留「先写临时文件再替换」的
//! 落盘方式与规范化后判重的原则，改用串联网段的出口模型；实例相关的规则与配置目录不在本模块。
//! 字段名严格按技术方案第 4 节的 camelCase，改动键名会使旧配置读不回。

use std::fs;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// 加密入口（Shadowsocks）的默认端口。沿用原默认值，对端配置的端口来自此设置。
const DEFAULT_ENCRYPTED_PORT: u16 = 17891;
/// 只读规则端点的默认端口。端点不提供代理，不能和入口共用端口。
const DEFAULT_SERVE_PORT: u16 = 17893;
/// 对端重新拉取规则集合的默认间隔（秒）。一分钟足够及时。
const DEFAULT_RULES_INTERVAL_SEC: u32 = 60;

/// 整个工具的配置。缺失字段由 serde 补默认值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    /// 总开关。默认关闭：关闭时不启动内核、不对外监听。
    pub enabled: bool,
    /// 入口与端点绑定的某一个本机地址；空串表示尚未选地址。
    pub listen_address: String,
    /// Shadowsocks 入口端口。
    pub encrypted_port: u16,
    /// 只读规则端点端口。
    pub serve_port: u16,
    /// 对端重新拉取规则集合的间隔（秒），必须大于零且不超过 u32 的秒数。
    pub rules_interval_sec: u32,
    /// 导出动态配置（规则集合）；false 时导出写死网段的静态版。
    pub export_auto: bool,
    /// 主动探测总开关。默认关，只有填了 `probeTarget` 且为此项为真的条目才探测。
    pub probe_enabled: bool,
    /// 开机自启。
    pub autostart: bool,
    /// 扫描和手填的网段列表。保留原顺序，渲染与规则集合以该顺序为准。
    pub segments: Vec<Segment>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: String::new(),
            encrypted_port: DEFAULT_ENCRYPTED_PORT,
            serve_port: DEFAULT_SERVE_PORT,
            rules_interval_sec: DEFAULT_RULES_INTERVAL_SEC,
            export_auto: true,
            probe_enabled: false,
            autostart: false,
            segments: Vec::new(),
        }
    }
}

/// 一条共享网段：来源、所在网卡、出口，以及何时下发。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    /// 网段或主机，要求带掩码的 IPv4 CIDR。保存原样，校验与去重时才规范化。
    pub cidr: String,
    /// 扫描来的还是手动添加的。
    pub origin: SegmentOrigin,
    /// 界面分组；其他 VPN 一律为 Other，不记录具体产品名。
    pub source: SegmentSource,
    /// 扫描条目的网卡名；手填可空。不写进内核配置。
    pub adapter_name: String,
    /// 该网段的出口，三种形态见 [`Exit`]。
    pub exit: Exit,
    /// 是否共享。未勾选的条目不进入内核配置或对端配置。
    pub shared: bool,
    /// 扫描来的条目当前不可达时是否照常下发。手填条目不受此开关影响。
    pub keep_when_unreachable: bool,
    /// 可选的 `地址:端口`。仅当全局主动探测开启且有值时探测，不自动推测。
    // 字段可选：缺省和 null 都读成 None，显式空串也保留并由校验拒绝；写入时 null 表示没有。
    #[serde(default)]
    pub probe_target: Option<String>,
}

/// 条目来源。只影响排除不可达条目的策略；手填条目永远保留下发。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SegmentOrigin {
    /// 扫描后勾选的。
    Scan,
    /// 用户手填的。
    Manual,
}

/// 界面分组。这里不保存第三方 VPN 的产品名，也没有实例来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SegmentSource {
    /// EasyConnect。
    Easyconnect,
    /// aTrust。
    Atrust,
    /// 其他来源。
    Other,
    /// 手动添加。
    Manual,
}

/// 网段的出口。结构哈希用于内核配置内去除重复出站；保留原始名，不能仅按显示串去重。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Exit {
    /// 按系统路由直连。
    System,
    /// 绑定某张网卡直连；名字须非空。
    Adapter {
        /// 系统网卡的友好名。
        name: String,
    },
    /// 经本机回环地址上的某个代理端口。
    Proxy {
        /// 代理端口支持的协议。
        proto: ProxyProto,
        /// 1..=65535。
        port: u16,
    },
}

/// 对端代理支持的协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProto {
    /// SOCKS5。
    Socks5,
    /// HTTP。
    Http,
}

/// 从指定路径读取。文件不存在返回默认值且不创建目录或文件，与全新安装一致。
pub fn load(path: &Path) -> Result<Config, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(error) => {
            return Err(format!(
                "读取 SegShare 配置失败（{}）：{error}",
                path.display()
            ));
        }
    };
    serde_json::from_str(&raw)
        .map_err(|error| format!("SegShare 配置格式错误（{}）：{error}", path.display()))
}

/// 临时文件路径。无论目标后缀是什么都固定追加 `.tmp`，不与正本或另一个目标混淆。
fn temp_path(path: &Path) -> Result<PathBuf, String> {
    let Some(name) = path.file_name() else {
        return Err(format!("SegShare 配置路径无效：{}", path.display()));
    };
    let mut temp = name.to_os_string();
    temp.push(".tmp");
    Ok(path.with_file_name(temp))
}

/// 写配置：先写同目录 `.tmp`，完整写完并落盘后再 rename，已有正本失败时保持不变。
///
/// 不创建目录，也不替用户做业务校验；调用方先调 [`validate`]。这里仅定义文件系统失败。
/// 若替换失败，临时文件可能留在原地供排查；它不是正在使用的配置文件。
pub fn save(path: &Path, config: &Config) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| format!("SegShare 配置路径无效：{}", path.display()))?;
    if !dir.is_dir() {
        return Err(format!("配置目录不存在：{}", dir.display()));
    }
    let tmp = temp_path(path)?;
    let data = serde_json::to_vec_pretty(config)
        .map_err(|error| format!("序列化 SegShare 配置失败：{error}"))?;
    let write = || -> io::Result<()> {
        // create_new 防止覆盖上一次失败遗留的临时文件，也避免把正本写成临时文件。
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()
    };
    // 仅清理本次新建的临时文件；已有文件、目录和正本均不清理。
    let write_result = write().map_err(|error| {
        if error.kind() != io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(&tmp);
        }
        format!("写入 SegShare 配置失败（{}）：{error}", tmp.display())
    });
    write_result?;
    fs::rename(&tmp, path)
        .map_err(|error| format!("替换 SegShare 配置失败（{}）：{error}", path.display()))
}

/// 解析并规范化一条 IPv4 CIDR。要求显式写掩码，裸 IP 与 IPv6 都拒绝。
///
/// ipnet 本身接受裸地址为 /32；本项目的入口约定要求显式掩码，因此额外检查 `/`。
fn parse_ipv4_cidr(cidr: &str) -> Result<ipnet::Ipv4Net, String> {
    if !cidr.contains('/') {
        return Err(format!("无效的 IPv4 CIDR：{cidr}"));
    }
    cidr.parse::<ipnet::Ipv4Net>()
        .map(|net| net.trunc())
        .map_err(|_| format!("无效的 IPv4 CIDR：{cidr}"))
}

/// 配置是否含静态可用字段，不检查在线、网卡存在或端口是否被占用。
///
/// 按地址 → 两个端口 → 扫描间隔 → 扫描条目 → 网段逐项检查，返回**全部**错误。
/// 地址与端口即使总开关关闭也校验，因为保存的值以后会用于监听。空地址表示尚未选地址，
/// 只允许关闭状态；开启时必须指定可单播的本机 IPv4，零地址、多播、广播和链路本地
/// 地址直接拦下。回环地址是合法单播地址：只有本机能连接，仍只绑选定的那一个地址，
/// 不扩大局域网可达范围；上游的端点本来就允许回环，回环上可完整验证开启流程，
/// 后续本机自检也依赖这一能力。否则的运行时在线检查仍由服务层执行。
/// 允许回环不表示建议对其余电脑共享：界面不将它列为候选，并说明其他电脑连不上。
/// 端口为 u16，合法范围是 1..=65535；两个对外监听不能相同。上游原来的固定保留端口
/// 属于旧进程架构，本项目的控制接口是随启动分配，不能猜它会选哪一段端口。
/// `probeTarget` 不在本函数的校验范围。
pub fn validate(config: &Config) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if config.listen_address.is_empty() {
        if config.enabled {
            errors.push("启用共享前必须指定监听地址".to_owned());
        }
    } else {
        match config.listen_address.parse::<Ipv4Addr>() {
            Ok(address)
                if address.is_unspecified()
                    || address.is_multicast()
                    || address.is_broadcast()
                    || address.is_link_local() =>
            {
                errors.push(format!(
                    "监听地址必须指定一个可用的 IPv4 单播地址：{}",
                    config.listen_address
                ));
            }
            Ok(_) => {}
            Err(_) => {
                errors.push(format!(
                    "监听地址必须是合法的 IPv4 地址：{}",
                    config.listen_address
                ));
            }
        }
    }
    // u16 类型保证端口不超过 65535；零仍是无效端口，即便是关闭状态保存的值也须合法。
    for (port, label) in [
        (config.encrypted_port, "加密入口"),
        (config.serve_port, "规则集服务"),
    ] {
        if port == 0 {
            errors.push(format!("{label}端口必须在 1 到 65535 之间"));
        }
    }
    if config.encrypted_port == config.serve_port && config.serve_port != 0 {
        errors.push(format!(
            "规则集服务端口不能与加密入口端口使用相同端口 {}",
            config.serve_port
        ));
    }
    if config.rules_interval_sec == 0 {
        errors.push("规则集合的更新间隔必须大于 0 秒。".to_owned());
    }
    // 只在**共享**的条目之间查重。同一个网段可能有两张网卡都能到，扫描会按网卡各列一条，
    // 两条都留在列表里是正常的（用户要二选一）；不共享的那条不渲染任何规则，不该拦下保存。
    // 真正要保证的是生效的出口只有一个。
    let mut seen: Vec<IpNet> = Vec::with_capacity(config.segments.len());
    for (index, segment) in config.segments.iter().enumerate() {
        let number = index + 1;
        match parse_ipv4_cidr(&segment.cidr) {
            Ok(net) => {
                // 只拦规范化后完全相同的网段。部分重叠可能来自两条不同隧道，只作提示。
                let duplicate_of = segment
                    .shared
                    .then(|| seen.iter().position(|n| *n == IpNet::V4(net)))
                    .flatten();
                if let Some(previous) = duplicate_of {
                    errors.push(format!(
                        "网段 {net} 重复（第 {} 条与第 {number} 条），同一个网段只能有一个出口",
                        previous + 1
                    ));
                } else if segment.shared {
                    seen.push(IpNet::V4(net));
                }
            }
            Err(error) => errors.push(format!("第 {number} 条：{error}")),
        }
        match &segment.exit {
            Exit::System => {}
            Exit::Adapter { name } if name.trim().is_empty() => {
                errors.push(format!("第 {number} 条网段的出口是网卡，必须指定网卡名"));
            }
            Exit::Adapter { .. } => {}
            Exit::Proxy { port, .. } if *port == 0 => {
                errors.push(format!(
                    "第 {number} 条网段的代理出口端口必须在 1 到 65535 之间"
                ));
            }
            Exit::Proxy { .. } => {}
        }
        if segment.origin == SegmentOrigin::Manual && segment.source != SegmentSource::Manual {
            errors.push(format!("第 {number} 条是手填网段，来源应标为 manual"));
        }
        if segment.origin == SegmentOrigin::Scan && segment.source == SegmentSource::Manual {
            errors.push(format!("第 {number} 条是扫描网段，来源不能标为 manual"));
        }
        if segment.origin == SegmentOrigin::Manual && segment.keep_when_unreachable {
            errors.push(format!("第 {number} 条是手填网段，不应设置失效时照常下发"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// 独立临时目录；用 create_dir 不建正本，保证测试入口是「全新安装」。
    fn temp_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("segshare-{label}-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn with_cleanup<T>(label: &str, run: impl FnOnce(&Path) -> T) -> T {
        let dir = temp_dir(label);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&dir)));
        let _ = fs::remove_dir_all(&dir);
        match result {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn sample() -> Config {
        Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            segments: vec![
                Segment {
                    cidr: "198.51.100.0/24".into(),
                    origin: SegmentOrigin::Scan,
                    source: SegmentSource::Easyconnect,
                    adapter_name: "以太网 2".into(),
                    exit: Exit::System,
                    shared: true,
                    keep_when_unreachable: true,
                    probe_target: Some("198.51.100.1:443".into()),
                },
                Segment {
                    cidr: "203.0.113.7/32".into(),
                    origin: SegmentOrigin::Manual,
                    source: SegmentSource::Manual,
                    adapter_name: String::new(),
                    exit: Exit::Adapter {
                        name: "Tunnel \"A\": #1".into(),
                    },
                    shared: false,
                    keep_when_unreachable: false,
                    probe_target: None,
                },
                Segment {
                    cidr: "10.0.0.0/8".into(),
                    origin: SegmentOrigin::Manual,
                    source: SegmentSource::Manual,
                    adapter_name: String::new(),
                    exit: Exit::Proxy {
                        proto: ProxyProto::Socks5,
                        port: 10_080,
                    },
                    shared: true,
                    keep_when_unreachable: false,
                    probe_target: Some("10.0.0.7:22".into()),
                },
                Segment {
                    cidr: "172.16.0.0/12".into(),
                    origin: SegmentOrigin::Manual,
                    source: SegmentSource::Manual,
                    adapter_name: String::new(),
                    exit: Exit::Proxy {
                        proto: ProxyProto::Http,
                        port: 18_888,
                    },
                    shared: true,
                    keep_when_unreachable: false,
                    probe_target: None,
                },
            ],
            ..Default::default()
        }
    }

    fn assert_one_error(config: &Config, expected: &str) {
        let errors = validate(config).unwrap_err();
        assert_eq!(errors.len(), 1, "只应报告期望的那条：{errors:?}");
        assert!(
            errors[0].contains(expected),
            "应包含 {expected:?}：{errors:?}"
        );
    }

    #[test]
    fn default_config_matches_design_table() {
        let config = Config::default();
        assert!(!config.enabled);
        assert!(config.listen_address.is_empty());
        assert_eq!(config.encrypted_port, 17891);
        assert_eq!(config.serve_port, 17893);
        assert_eq!(config.rules_interval_sec, 60);
        assert!(config.export_auto);
        assert!(!config.probe_enabled);
        assert!(!config.autostart);
        assert!(config.segments.is_empty());
    }

    #[test]
    fn serde_uses_camel_case_and_round_trips_all_exit_kinds() {
        let config = sample();
        let value = serde_json::to_value(&config).unwrap();
        let object = value.as_object().unwrap();
        for key in [
            "enabled",
            "listenAddress",
            "encryptedPort",
            "servePort",
            "rulesIntervalSec",
            "exportAuto",
            "probeEnabled",
            "autostart",
            "segments",
        ] {
            assert!(object.contains_key(key), "顶层应有 camelCase 字段 {key}");
        }
        for key in ["listen_address", "serve_port", "rules_interval_sec"] {
            assert!(!object.contains_key(key));
        }
        let segments = value["segments"].as_array().unwrap();
        assert_eq!(segments[0]["origin"], "scan");
        assert_eq!(segments[0]["source"], "easyconnect");
        assert_eq!(segments[0]["adapterName"], "以太网 2");
        assert_eq!(segments[0]["keepWhenUnreachable"], true);
        assert_eq!(segments[0]["probeTarget"], "198.51.100.1:443");
        assert_eq!(segments[0]["exit"], serde_json::json!({"kind":"system"}));
        assert_eq!(
            segments[1]["exit"],
            serde_json::json!({"kind":"adapter","name":"Tunnel \"A\": #1"})
        );
        assert_eq!(
            segments[2]["exit"],
            serde_json::json!({"kind":"proxy","proto":"socks5","port":10080})
        );
        assert_eq!(
            segments[3]["exit"],
            serde_json::json!({"kind":"proxy","proto":"http","port":18888})
        );
        assert_eq!(segments[1]["probeTarget"], serde_json::Value::Null);
        assert_eq!(serde_json::from_value::<Config>(value).unwrap(), config);
    }

    #[test]
    fn load_handles_missing_empty_and_partial_json() {
        with_cleanup("load", |dir| {
            let path = dir.join("config.json");
            assert_eq!(load(&path).unwrap(), Config::default());
            assert!(!path.exists(), "缺文件不落盘");
            assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
            fs::write(&path, "{}").unwrap();
            assert_eq!(load(&path).unwrap(), Config::default());
            assert!(
                !path.exists() || fs::read_to_string(&path).unwrap() == "{}",
                "加载不得改写正本"
            );
            fs::write(&path, "{").unwrap();
            assert!(load(&path).unwrap_err().contains("格式错误"));
            fs::write(&path, r#"{"segments":[{"cidr":"203.0.113.0/24","origin":"scan","source":"other","adapterName":"Sample","exit":{"kind":"system"},"shared":true,"keepWhenUnreachable":true}]}"#).unwrap();
            let config = load(&path).unwrap();
            assert_eq!(config.segments[0].adapter_name, "Sample");
            assert!(config.segments[0].keep_when_unreachable);
            assert_eq!(config.segments[0].probe_target, None);
            assert_eq!(config.rules_interval_sec, 60);
            assert_eq!(fs::read_dir(dir).unwrap().count(), 1, "加载不生成临时文件");
            fs::write(&path, r#"{"segments":[{"cidr":"203.0.113.0/24","origin":"scan","source":"other","adapterName":"","exit":{"kind":"system"},"shared":true}]}"#).unwrap();
            assert!(load(&path).unwrap_err().contains("keepWhenUnreachable"));
            fs::write(&path, r#"{"segments":[{"cidr":"203.0.113.0/24","origin":"scan","source":"other","exit":{"kind":"system"},"shared":true,"keepWhenUnreachable":true}]}"#).unwrap();
            assert!(load(&path).unwrap_err().contains("adapterName"));
        });
    }

    #[test]
    fn save_round_trips_without_leaving_tmp() {
        with_cleanup("save", |dir| {
            let path = dir.join("config.json");
            let config = sample();
            save(&path, &config).unwrap();
            assert!(!dir.join("config.json.tmp").exists());
            assert_eq!(load(&path).unwrap(), config);
        });
    }

    #[test]
    fn stale_tmp_is_not_overwritten_or_deleted() {
        with_cleanup("save", |dir| {
            let path = dir.join("config.json");
            let tmp = dir.join("config.json.tmp");
            let config = sample();
            save(&path, &config).unwrap();
            // 已有临时文件时拒绝继续，原临时文件与正本都不变。
            fs::write(&tmp, "stale\n").unwrap();
            assert!(
                save(&path, &config)
                    .unwrap_err()
                    .contains("config.json.tmp")
            );
            assert_eq!(fs::read_to_string(&tmp).unwrap(), "stale\n");
            assert_eq!(load(&path).unwrap(), config);
        });
    }

    #[test]
    fn failed_save_preserves_original_and_leaves_no_partial_file() {
        with_cleanup("atomic", |dir| {
            let missing = dir.join("missing");
            let missing_file = missing.join("config.json");
            save(&missing_file, &Config::default()).unwrap_err();
            assert!(!missing.exists());

            let path = dir.join("config.json");
            let old = Config {
                enabled: true,
                listen_address: "192.0.2.10".into(),
                ..Default::default()
            };
            save(&path, &old).unwrap();
            let before = fs::read(&path).unwrap();
            // 同名目录使正本无法被替换；临时文件已经完整写入但 rename 必须失败。
            let locked = dir.join("blocked.json");
            fs::create_dir(&locked).unwrap();
            save(&locked, &sample()).unwrap_err();
            assert!(locked.is_dir(), "替换失败不得删除目录");
            assert_eq!(fs::read(&path).unwrap(), before);
            // 让临时文件路径本身是目录，写失败后正本仍完整。
            fs::create_dir(dir.join("config.json.tmp")).unwrap();
            save(&path, &sample()).unwrap_err();
            assert_eq!(fs::read(&path).unwrap(), before);
            assert!(dir.join("config.json.tmp").is_dir(), "不能清理原有的目录");
        });
    }

    #[test]
    fn validate_accepts_complete_config_without_touching_system() {
        assert_eq!(validate(&sample()), Ok(()));
        assert_eq!(
            validate(&Config::default()),
            Ok(()),
            "关闭时默认空地址是合法初始值"
        );
        assert_eq!(validate(&Config::default()), Ok(()));
        let unbound = Config {
            listen_address: "192.0.2.10".into(),
            ..Default::default()
        };
        assert_eq!(validate(&unbound), Ok(()));
        let enabled = Config {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            validate(&enabled),
            Err(vec!["启用共享前必须指定监听地址".into()])
        );
    }

    #[test]
    fn validate_reports_address_ports_and_interval_errors() {
        let mut c = sample();
        c.segments.clear();
        c.enabled = false;
        assert_eq!(validate(&c), Ok(()), "关闭时地址可以留空");
        for bad in ["localhost", "2001:db8::1", "192.0.2.10:17891"] {
            c.listen_address = bad.into();
            assert_one_error(&c, "监听地址必须是合法的 IPv4 地址");
        }
        c.enabled = true;
        c.listen_address.clear();
        assert_one_error(&c, "启用共享前必须指定监听地址");
        for allowed_loopback in ["127.0.0.1", "127.0.0.2"] {
            c.listen_address = allowed_loopback.into();
            assert_eq!(
                validate(&c),
                Ok(()),
                "回环是合法单播绑定 {allowed_loopback}"
            );
        }
        for unsafe_bind in [
            "0.0.0.0",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.1.1",
        ] {
            c.listen_address = unsafe_bind.into();
            assert_one_error(&c, "IPv4 单播地址");
        }
        c.listen_address = "192.0.2.10".into();
        c.enabled = false;
        c.encrypted_port = 0;
        assert_one_error(&c, "加密入口端口必须在 1 到 65535");
        c.encrypted_port = 18_000;
        c.serve_port = 0;
        assert_one_error(&c, "规则集服务端口必须在 1 到 65535");
        c.serve_port = c.encrypted_port;
        assert_one_error(&c, "规则集服务端口不能与加密入口端口使用相同端口 18000");
        c.serve_port = 17893;
        c.rules_interval_sec = 0;
        assert_one_error(&c, "规则集合的更新间隔必须大于 0 秒");
    }

    #[test]
    fn validate_reports_bad_cidr_duplicates_and_exit_errors() {
        let mut c = sample();
        c.segments = vec![sample().segments[0].clone()];
        c.segments[0].cidr = "192.0.2.7".into();
        assert_one_error(&c, "无效的 IPv4 CIDR");
        for bad in ["", "not-a-route", "2001:db8::/32", "192.0.2.0/33"] {
            c.segments[0].cidr = bad.into();
            assert_one_error(&c, "无效的 IPv4 CIDR");
        }
        let duplicate = Segment {
            cidr: "198.51.100.200/24".into(),
            origin: SegmentOrigin::Scan,
            source: SegmentSource::Other,
            adapter_name: "Sample".into(),
            exit: Exit::System,
            shared: true,
            keep_when_unreachable: false,
            probe_target: None,
        };
        let mut scanned = sample().segments[0].clone();
        scanned.keep_when_unreachable = false;
        c.segments = vec![scanned, duplicate];
        let errors = validate(&c).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("网段 198.51.100.0/24 重复")),
            "{errors:?}"
        );
        // 一个合法样本应仅报重复错误；再逐项改坏，每项仍以合法基线为起点。
        c.segments.truncate(1);
        c.segments[0].exit = Exit::Adapter {
            name: "\t\n ".into(),
        };
        let errors = validate(&c).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("必须指定网卡名")),
            "{errors:?}"
        );
        c.segments[0].exit = Exit::Proxy {
            proto: ProxyProto::Http,
            port: 0,
        };
        let errors = validate(&c).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("代理出口端口必须在 1 到 65535")),
            "{errors:?}"
        );
        c.segments[0].exit = Exit::System;
        assert_eq!(validate(&c), Ok(()), "一个合法样本应通过");
    }

    #[test]
    fn validate_guards_source_origin_and_manual_retention() {
        let mut c = Config {
            segments: vec![sample().segments[1].clone()],
            ..Default::default()
        };
        c.listen_address = "192.0.2.10".into();
        c.segments[0].source = SegmentSource::Other;
        assert_one_error(&c, "来源应标为 manual");
        c.segments[0].source = SegmentSource::Manual;
        c.segments[0].keep_when_unreachable = true;
        assert_one_error(&c, "不应设置失效时照常下发");
        c.segments[0].origin = SegmentOrigin::Scan;
        c.segments[0].keep_when_unreachable = false;
        assert_one_error(&c, "不能标为 manual");
    }
}
