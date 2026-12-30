//! 内核配置、对端配置与规则集合的渲染（纯函数）。
//!
//! 移植自上游项目的 `lan_share/render.rs`（GPL-3.0）。保留三份 YAML 的结构、
//! 出站去重与 `yaml_quoted` / `yaml_inner` 转义；去掉实例与兼容入口，改用三种显式出口；
//! 对端节点改名、更新间隔改用配置秒数，所有渲染先过滤未共享及失效扫描条目。
//! 本模块不读凭据、文件或系统状态，输出只依赖输入。

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use super::config::{Config, Exit, ProxyProto, Segment, SegmentOrigin};

/// Shadowsocks 入口的监听器名，子规则与全局兜底都按这个名字引用。
pub const ENCRYPTED_LISTENER: &str = "lan-encrypted";
/// 加密入口指向的子规则名。
const SUB_RULE: &str = "lan";
/// 系统路由直连出站的固定名。
const SYS_ROUTE: &str = "sys-route";
/// 对端配置里唯一节点的名字；不出现上游项目名。
const PEER_PROXY: &str = "SegShare";
/// 规则集合与节点名对端引用。
const RULE_PROVIDER: &str = "segshare";
/// 规则集合在规则服务里的相对路径，拼在 base_url 后面。
const RULES_PATH: &str = "/rules.yaml";
/// Shadowsocks 加密方式，与本机实验和 FlClash 导入验证过的一致。
const CIPHER: &str = "aes-128-gcm";
/// 规则集合的匹配类型：只含 IP 网段。
const RULES_BEHAVIOR: &str = "ipcidr";
/// 规则集合的文件格式。
const RULES_FORMAT: &str = "yaml";

/// 把任意字符串写成 YAML 双引号标量（含两侧的引号）。
///
/// 原文注释：来自用户或系统配置的值可能是空串、带 `#` 或 `:`，或恰为 `true`、`null`。
/// 原样拼成纯量可能改变语义，双引号形式覆盖空串与所有关键字。
/// 返回值自带引号，调用方直接写 `key: {quoted}`，不要再包一层引号。
fn yaml_quoted(value: &str) -> String {
    let mut text = String::with_capacity(value.len() + 2);
    text.push('"');
    for ch in value.chars() {
        match ch {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            '\t' => text.push_str("\\t"),
            // 控制字符与 Unicode 行分隔符不能直接出现在双引号标量里，统一转成转义。
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{85}') => {
                let _ = write!(text, "\\u{:04X}", c as u32);
            }
            c => text.push(c),
        }
    }
    text.push('"');
    text
}

/// 把任意字符串写成 YAML 双引号标量的**内容**（不含两侧引号）。
///
/// 给要嵌进另一种带引号字段里的文本用：整条规则本身写成一个双引号标量时，
/// 里面的 CIDR 与出口名必须再转义一层，才不会被引号或换行劈成两段。
fn yaml_inner(value: &str) -> String {
    let quoted = yaml_quoted(value);
    quoted[1..quoted.len() - 1].to_owned()
}

fn is_scan_segment(segment: &Segment) -> bool {
    segment.origin == SegmentOrigin::Scan
}

fn is_shared_segment(segment: &Segment) -> bool {
    segment.shared
}

/// 选出实际要渲染的条目：只取 `shared == true` 的条目，再剔除扫描而来的不可达段，
/// 除非其 `keepWhenUnreachable` 为真；手填条目不看可达性、无论通不通都保留。
///
/// `is_reachable` 返回 `None` 表示尚未判定，此时保留该条目。回调只为已勾选的扫描条目调用。
/// 不修改配置，输出保持原顺序。
pub fn active_segments(
    config: &Config,
    is_reachable: impl Fn(&Segment) -> Option<bool>,
) -> Vec<Segment> {
    config
        .segments
        .iter()
        .filter(|segment| is_shared_segment(segment))
        .filter(|segment| {
            !is_scan_segment(segment)
                || segment.keep_when_unreachable
                || is_reachable(segment) != Some(false)
        })
        .cloned()
        .collect()
}

/// 网卡出口在配置中的固定 ASCII 前缀。实际名字另存一行，用 quoted 标量保留。
fn adapter_exit_name(name: &str) -> String {
    format!("segshare-adapter-{name}")
}

/// 一条网段的内核出站名。系统与网卡直连分别有固定前缀；代理使用 `socks` 或 `http` 前缀。
///
/// 名字只依赖出口，不依赖用户可改写的网段或客户端名。适配器名和类型进入键：同名但类型
/// 不同的代理端口不能误用同一个出站；实际值在配置中全部由双引号标量承载。
fn exit_name(segment: &Segment) -> String {
    match &segment.exit {
        Exit::System => SYS_ROUTE.to_owned(),
        Exit::Adapter { name } => adapter_exit_name(name),
        Exit::Proxy { proto, port } => {
            let kind = match proto {
                ProxyProto::Socks5 => "socks",
                ProxyProto::Http => "http",
            };
            format!("segshare-{kind}-{port}")
        }
    }
}

/// 渲染内核配置。只为传入的条目写 `proxies` 与 `sub-rules.lan` 的规则；
/// 同一个出口只写一次，首次出现顺序决定出站顺序。
///
/// 保留 Shadowsocks 入口（`type: shadowsocks`）、`udp: false`、`rule: lan`；不写兼容入口。
/// `sub-rules.lan` 每条是带引号的 `IP-CIDR,<cidr>,<出站>,no-resolve`，网段在前，末条拒绝。
/// `rules` 先拦入站流量交给子规则，最后 `MATCH,REJECT`，本机其它流量也不得代理。
///
/// `controller` 与 `secret` 由调用方传入，分别用于 `external-controller` 与 `secret`；
/// 密钥经 YAML 转义，不读磁盘或凭据。空出口列表仍输出 `proxies:` 及 `MATCH,REJECT`。
pub fn render_core(
    segments: &[Segment],
    listen_address: Ipv4Addr,
    encrypted_port: u16,
    controller: &str,
    secret: &str,
    ss_password: &str,
) -> String {
    let mut text = String::new();
    text.push_str("mode: rule\n");
    text.push_str("log-level: info\n");
    text.push_str("ipv6: false\n");
    text.push_str("allow-lan: false\n");
    text.push_str(&format!("external-controller: {controller}\n"));
    text.push_str(&format!("secret: {}\n", yaml_quoted(secret)));
    text.push_str("find-process-mode: off\n");

    // `proxies` 只写规则实际引用到的出口，按首次出现顺序去重。Proxy 的端口由校验保证合法，
    // 这里不触碰系统端口，也不按代理是否能连通决定是否渲染。
    let mut written: HashSet<&Exit> = HashSet::new();
    text.push_str("\nproxies:\n");
    for segment in segments {
        if !written.insert(&segment.exit) {
            continue;
        }
        let name = exit_name(segment);
        text.push_str(&format!("  - name: {}\n", yaml_quoted(&name)));
        match &segment.exit {
            Exit::System => {
                text.push_str("    type: direct\n");
                text.push_str("    ip-version: ipv4\n");
            }
            Exit::Adapter { name: adapter } => {
                text.push_str("    type: direct\n");
                text.push_str("    ip-version: ipv4\n");
                text.push_str(&format!("    interface-name: {}\n", yaml_quoted(adapter)));
            }
            Exit::Proxy { proto, port } => {
                text.push_str(match proto {
                    ProxyProto::Socks5 => "    type: socks5\n",
                    ProxyProto::Http => "    type: http\n",
                });
                text.push_str("    server: 127.0.0.1\n");
                text.push_str(&format!("    port: {port}\n"));
                text.push_str("    udp: false\n");
            }
        }
    }

    text.push_str("\nlisteners:\n");
    text.push_str(&format!("  - name: {ENCRYPTED_LISTENER}\n"));
    text.push_str("    type: shadowsocks\n");
    text.push_str(&format!(
        "    listen: {}\n",
        yaml_quoted(&listen_address.to_string())
    ));
    text.push_str(&format!("    port: {encrypted_port}\n"));
    text.push_str(&format!("    cipher: {CIPHER}\n"));
    text.push_str(&format!("    password: {}\n", yaml_quoted(ss_password)));
    text.push_str("    udp: false\n");
    text.push_str(&format!("    rule: {SUB_RULE}\n"));

    // IP-CIDR 的四组都在整行双引号标量内，故 CIDR、出站名各自用 yaml_inner 转义。
    // 不使用 `geoip` 或 DNS 解析，`no-resolve` 防止作为域名目标时触发额外的解析。
    text.push_str("\nsub-rules:\n");
    text.push_str(&format!("  {SUB_RULE}:\n"));
    for segment in segments {
        let name = exit_name(segment);
        text.push_str(&format!(
            "    - \"IP-CIDR,{},{},no-resolve\"\n",
            yaml_inner(&segment.cidr),
            yaml_inner(&name),
        ));
    }
    text.push_str("    - MATCH,REJECT\n");

    text.push_str("\nrules:\n");
    text.push_str(&format!("  - IN-NAME,{ENCRYPTED_LISTENER},REJECT\n"));
    text.push_str("  - MATCH,REJECT\n");
    text
}

/// 对端配置的文件头：导出时间仅作注释，压成一行，防止注入真实配置键。
fn push_peer_header(text: &mut String, exported_at: &str) {
    let safe_time = exported_at.replace(['\r', '\n'], " ");
    text.push_str("# 由 SegShare 于 ");
    text.push_str(&safe_time);
    text.push_str(" 导出。含接入密钥，只交给允许使用的人。\n");
}

/// 对端 Shadowsocks 节点。两版对端配置共用，保留与静态版相同的固定节点名。
fn push_peer_proxy(
    text: &mut String,
    listen_address: &str,
    encrypted_port: u16,
    ss_password: &str,
) {
    text.push_str("proxies:\n");
    text.push_str(&format!("  - name: {PEER_PROXY}\n"));
    text.push_str("    type: ss\n");
    text.push_str(&format!("    server: {}\n", yaml_quoted(listen_address)));
    text.push_str(&format!("    port: {encrypted_port}\n"));
    text.push_str(&format!("    cipher: {CIPHER}\n"));
    text.push_str(&format!("    password: {}\n", yaml_quoted(ss_password)));
    text.push_str("    udp: false\n");
}

/// 渲染对端静态配置：节点固定为 `SegShare`，每条传入网段一条经节点的 IP-CIDR 规则。
///
/// 不写具体出口、实例信息、控制接口或本地监听。传入的 `exported_at` 只在文件头，
/// `ss_password` 经 YAML 转义。空网段列表时只有 `MATCH,DIRECT`。
pub fn render_peer_profile_static(
    segments: &[Segment],
    listen_address: &str,
    encrypted_port: u16,
    ss_password: &str,
    exported_at: &str,
) -> String {
    let mut text = String::new();
    push_peer_header(&mut text, exported_at);
    text.push_str("# 共享网段变化后请重新导出并更新。\n");
    text.push_str("mode: rule\n");
    text.push_str("ipv6: false\n");
    push_peer_proxy(&mut text, listen_address, encrypted_port, ss_password);
    text.push_str("rules:\n");
    for segment in segments {
        text.push_str(&format!(
            "  - \"IP-CIDR,{},{PEER_PROXY},no-resolve\"\n",
            yaml_inner(&segment.cidr),
        ));
    }
    text.push_str("  - MATCH,DIRECT\n");
    text
}

/// 渲染自动更新的对端配置：不枚举网段，从 `base_url + /rules.yaml` 拉一个规则集合。
///
/// `rule-providers.segshare` 的 `interval` 来自 `config.rules_interval_sec`，单位是**秒**；
/// 规则只有 `RULE-SET,segshare,SegShare`，末条 `MATCH,DIRECT`。对端拉取规则集合的流量
/// 不能被末尾的 `MATCH,REJECT` 挡住。`base_url` 不含 `/rules.yaml`，最后拼接；
/// 整体（包括令牌）经 YAML 转义，不出现在错误或日志中。需要静态版时用传入的条目渲染。
pub fn render_peer_profile_auto(
    config: &Config,
    _segments: &[Segment],
    listen_address: &str,
    ss_password: &str,
    exported_at: &str,
    base_url: &str,
) -> String {
    let mut text = String::new();
    push_peer_header(&mut text, exported_at);
    text.push_str("# 本配置按规则集合自动更新：共享网段变化后对端会自动拉取，无需重新导入。\n");
    text.push_str("mode: rule\n");
    text.push_str("ipv6: false\n");
    push_peer_proxy(
        &mut text,
        listen_address,
        config.encrypted_port,
        ss_password,
    );
    text.push_str("rule-providers:\n");
    text.push_str(&format!("  {RULE_PROVIDER}:\n"));
    text.push_str("    type: http\n");
    let url = format!("{base_url}{RULES_PATH}");
    text.push_str(&format!("    url: {}\n", yaml_quoted(&url)));
    text.push_str(&format!("    interval: {}\n", config.rules_interval_sec));
    text.push_str(&format!("    behavior: {RULES_BEHAVIOR}\n"));
    text.push_str(&format!("    format: {RULES_FORMAT}\n"));
    text.push_str("rules:\n");
    text.push_str(&format!("  - RULE-SET,{RULE_PROVIDER},{PEER_PROXY}\n"));
    text.push_str("  - MATCH,DIRECT\n");
    text
}

/// 渲染规则集合：只有 `payload`，内容是传入条目的 CIDR，按首次出现顺序去重。
///
/// 保留原写法而不重新规范化；每条是经 YAML 转义的标量，不泄露出口或密钥。
/// 空列表输出 `payload: []`，合法且不会匹配任何流量。调用方先按 [`active_segments`]
/// 过滤后再传入，以免把未勾选或失效的扫描条目暴露给对端。
pub fn render_rule_set(segments: &[Segment]) -> String {
    let mut seen: HashSet<&str> = HashSet::new();
    let unique: Vec<&str> = segments
        .iter()
        .filter(|segment| seen.insert(segment.cidr.as_str()))
        .map(|segment| segment.cidr.as_str())
        .collect();
    if unique.is_empty() {
        return "payload: []\n".to_owned();
    }
    let mut text = String::from("payload:\n");
    for cidr in unique {
        text.push_str(&format!("  - {}\n", yaml_quoted(cidr)));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::config::{ProxyProto, SegmentOrigin, SegmentSource};

    fn segment_with(cidr: &str, origin: SegmentOrigin, exit: Exit) -> Segment {
        Segment {
            cidr: cidr.into(),
            origin,
            source: if origin == SegmentOrigin::Scan {
                SegmentSource::Easyconnect
            } else {
                SegmentSource::Manual
            },
            adapter_name: if origin == SegmentOrigin::Scan {
                "以太网 2".into()
            } else {
                String::new()
            },
            exit,
            shared: true,
            keep_when_unreachable: false,
            probe_target: None,
        }
    }

    fn system(cidr: &str) -> Segment {
        segment_with(cidr, SegmentOrigin::Manual, Exit::System)
    }

    fn sample() -> Config {
        Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            segments: vec![
                segment_with("10.0.0.0/8", SegmentOrigin::Manual, Exit::System),
                segment_with(
                    "172.16.0.0/12",
                    SegmentOrigin::Manual,
                    Exit::Adapter {
                        name: "Sample Adapter".into(),
                    },
                ),
                segment_with(
                    "198.51.100.0/24",
                    SegmentOrigin::Manual,
                    Exit::Proxy {
                        proto: ProxyProto::Socks5,
                        port: 10_080,
                    },
                ),
                segment_with(
                    "203.0.113.0/24",
                    SegmentOrigin::Manual,
                    Exit::Proxy {
                        proto: ProxyProto::Http,
                        port: 18_888,
                    },
                ),
            ],
            ..Default::default()
        }
    }

    fn block<'a>(yaml: &'a str, key: &str) -> Vec<&'a str> {
        let mut lines = yaml.lines().skip_while(|line| *line != key);
        if lines.next().is_none() {
            return Vec::new();
        }
        lines
            .take_while(|line| !line.is_empty() && line.starts_with(' '))
            .collect()
    }

    #[test]
    fn render_core_exact_output_has_ordered_proxies_rules_and_fallback() {
        let config = sample();
        let actual = render_core(
            &config.segments,
            Ipv4Addr::new(192, 0, 2, 10),
            17891,
            "127.0.0.1:29111",
            "ctrl-secret",
            "ss-key",
        );
        let expected = r#"mode: rule
log-level: info
ipv6: false
allow-lan: false
external-controller: 127.0.0.1:29111
secret: "ctrl-secret"
find-process-mode: off

proxies:
  - name: "sys-route"
    type: direct
    ip-version: ipv4
  - name: "segshare-adapter-Sample Adapter"
    type: direct
    ip-version: ipv4
    interface-name: "Sample Adapter"
  - name: "segshare-socks-10080"
    type: socks5
    server: 127.0.0.1
    port: 10080
    udp: false
  - name: "segshare-http-18888"
    type: http
    server: 127.0.0.1
    port: 18888
    udp: false

listeners:
  - name: lan-encrypted
    type: shadowsocks
    listen: "192.0.2.10"
    port: 17891
    cipher: aes-128-gcm
    password: "ss-key"
    udp: false
    rule: lan

sub-rules:
  lan:
    - "IP-CIDR,10.0.0.0/8,sys-route,no-resolve"
    - "IP-CIDR,172.16.0.0/12,segshare-adapter-Sample Adapter,no-resolve"
    - "IP-CIDR,198.51.100.0/24,segshare-socks-10080,no-resolve"
    - "IP-CIDR,203.0.113.0/24,segshare-http-18888,no-resolve"
    - MATCH,REJECT

rules:
  - IN-NAME,lan-encrypted,REJECT
  - MATCH,REJECT
"#;
        assert_eq!(actual, expected);
    }

    #[test]
    fn empty_core_still_rejects_and_only_writes_referenced_exits() {
        let config = sample();
        let unused = render_core(
            &config.segments[..1],
            Ipv4Addr::new(192, 0, 2, 10),
            17891,
            "127.0.0.1:29111",
            "c",
            "k",
        );
        assert_eq!(unused.matches("- name:").count(), 2, "一个出站加一个监听器");
        assert!(!unused.contains("10080") && !unused.contains("Sample Adapter"));
        assert!(!unused.contains("18888") && !unused.contains("segshare-http"));
        let empty = render_core(
            &[],
            Ipv4Addr::new(192, 0, 2, 10),
            17892,
            "127.0.0.1:29000",
            "c",
            "k",
        );
        assert_eq!(block(&empty, "proxies:"), Vec::<&str>::new());
        assert_eq!(
            block(&empty, "sub-rules:"),
            vec!["  lan:", "    - MATCH,REJECT"]
        );
        assert_eq!(
            block(&empty, "rules:"),
            vec!["  - IN-NAME,lan-encrypted,REJECT", "  - MATCH,REJECT"]
        );
        assert!(!empty.contains("lan-compat") && !empty.contains("type: mixed"));
    }

    #[test]
    fn duplicate_exits_are_emitted_once_and_first_occurrence_wins() {
        let exit = Exit::Proxy {
            proto: ProxyProto::Socks5,
            port: 10_080,
        };
        let segments = [
            segment_with("10.0.0.0/8", SegmentOrigin::Manual, exit.clone()),
            segment_with("10.1.0.0/16", SegmentOrigin::Manual, exit),
        ];
        let yaml = render_core(
            &segments,
            Ipv4Addr::new(192, 0, 2, 10),
            17891,
            "127.0.0.1:29111",
            "c",
            "k",
        );
        assert_eq!(yaml.matches("- name: \"segshare-socks-10080\"").count(), 1);
        assert_eq!(
            block(&yaml, "sub-rules:"),
            vec![
                "  lan:",
                "    - \"IP-CIDR,10.0.0.0/8,segshare-socks-10080,no-resolve\"",
                "    - \"IP-CIDR,10.1.0.0/16,segshare-socks-10080,no-resolve\"",
                "    - MATCH,REJECT",
            ]
        );
    }

    #[test]
    fn proxy_protocol_and_adapter_identity_are_part_of_the_exit() {
        let config = Config {
            segments: vec![
                segment_with(
                    "10.0.0.0/8",
                    SegmentOrigin::Manual,
                    Exit::Adapter { name: "A".into() },
                ),
                segment_with(
                    "172.16.0.0/12",
                    SegmentOrigin::Manual,
                    Exit::Adapter { name: "B".into() },
                ),
                segment_with(
                    "198.51.100.0/24",
                    SegmentOrigin::Manual,
                    Exit::Proxy {
                        proto: ProxyProto::Socks5,
                        port: 10_080,
                    },
                ),
                segment_with(
                    "203.0.113.0/24",
                    SegmentOrigin::Manual,
                    Exit::Proxy {
                        proto: ProxyProto::Http,
                        port: 10_080,
                    },
                ),
            ],
            ..Default::default()
        };
        let yaml = render_core(
            &config.segments,
            Ipv4Addr::new(192, 0, 2, 10),
            17891,
            "127.0.0.1:29111",
            "c",
            "k",
        );
        assert_eq!(yaml.matches("    type: socks5\n").count(), 1);
        assert_eq!(yaml.matches("    type: http\n").count(), 1);
        assert_eq!(yaml.matches("    type: direct\n").count(), 2);
        assert!(yaml.contains("    interface-name: \"A\"\n"));
        assert!(yaml.contains("    interface-name: \"B\"\n"));
        assert!(yaml.contains("IP-CIDR,203.0.113.0/24,segshare-http-10080,no-resolve"));
        assert!(!yaml.contains("type: mixed") && !yaml.contains("lan-compat"));
        assert!(!yaml.contains("segshare-http-10080\n"));
    }

    #[test]
    fn active_segments_drop_unreachable_scanned_segments_but_keep_manual_and_unknown() {
        let scanned = segment_with("198.51.100.0/24", SegmentOrigin::Scan, Exit::System);
        let mut retained = scanned.clone();
        retained.cidr = "203.0.113.0/24".into();
        retained.keep_when_unreachable = true;
        let manual = system("10.0.0.0/8");
        let mut hidden = manual.clone();
        hidden.shared = false;
        let mut no_node = scanned.clone();
        no_node.cidr = "172.16.0.0/12".into();
        let mut missing = manual.clone();
        missing.cidr = "192.168.0.0/16".into();
        let config = Config {
            segments: vec![
                scanned.clone(),
                hidden,
                retained.clone(),
                manual.clone(),
                no_node.clone(),
                missing.clone(),
            ],
            ..Default::default()
        };
        let active = active_segments(&config, |segment| {
            assert!(matches!(segment.origin, SegmentOrigin::Scan));
            match segment.cidr.as_str() {
                "198.51.100.0/24" => Some(true),
                "172.16.0.0/12" => None,
                "203.0.113.0/24" => Some(false),
                _ => panic!("手填条目不应收到判定回调"),
            }
        });
        assert_eq!(
            active,
            vec![
                scanned.clone(),
                retained.clone(),
                manual.clone(),
                no_node.clone(),
                missing.clone()
            ]
        );
        let active = active_segments(&config, |segment| {
            assert!(matches!(segment.origin, SegmentOrigin::Scan));
            if segment.cidr == "198.51.100.0/24" {
                Some(true)
            } else {
                assert_eq!(segment.cidr, "172.16.0.0/12");
                None
            }
        });
        assert_eq!(
            active,
            vec![
                scanned.clone(),
                retained.clone(),
                manual.clone(),
                no_node.clone(),
                missing.clone()
            ]
        );
        let active = active_segments(&config, |segment| {
            assert!(matches!(segment.origin, SegmentOrigin::Scan));
            if segment.cidr == "172.16.0.0/12" {
                Some(true)
            } else {
                assert_eq!(segment.cidr, "198.51.100.0/24");
                Some(false)
            }
        });
        assert_eq!(active, vec![retained, manual, no_node, missing]);
        assert_eq!(
            active_segments(&Config::default(), |_| panic!("无条目不应询问"))[..],
            []
        );
    }

    #[test]
    fn peer_static_has_node_and_direct_fallback_and_never_concrete_unshared_segments() {
        let config = sample();
        let actual = render_peer_profile_static(
            &config.segments,
            "192.0.2.10",
            17891,
            "ss-key",
            "2026-12-25 10:00",
        );
        let expected = r#"# 由 SegShare 于 2026-12-25 10:00 导出。含接入密钥，只交给允许使用的人。
# 共享网段变化后请重新导出并更新。
mode: rule
ipv6: false
proxies:
  - name: SegShare
    type: ss
    server: "192.0.2.10"
    port: 17891
    cipher: aes-128-gcm
    password: "ss-key"
    udp: false
rules:
  - "IP-CIDR,10.0.0.0/8,SegShare,no-resolve"
  - "IP-CIDR,172.16.0.0/12,SegShare,no-resolve"
  - "IP-CIDR,198.51.100.0/24,SegShare,no-resolve"
  - "IP-CIDR,203.0.113.0/24,SegShare,no-resolve"
  - MATCH,DIRECT
"#;
        assert_eq!(actual, expected);
        assert!(!actual.contains("VpnFabric"));
        assert!(!actual.contains("sub-rules") && !actual.contains("mixed"));
        let empty = render_peer_profile_static(&[], "192.0.2.10", 17891, "ss-key", "t");
        assert_eq!(block(&empty, "rules:"), vec!["  - MATCH,DIRECT"]);
    }

    #[test]
    fn peer_auto_uses_config_seconds_and_exact_full_output() {
        let config = Config {
            listen_address: "192.0.2.10".into(),
            encrypted_port: 17891,
            rules_interval_sec: 37,
            segments: vec![system("10.0.0.0/8")],
            ..Default::default()
        };
        let base = "http://192.0.2.10:17893/r/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let actual = render_peer_profile_auto(
            &config,
            &config.segments,
            "192.0.2.10",
            "ss-key",
            "2026-12-25 10:00",
            base,
        );
        let expected = format!(
            "# 由 SegShare 于 2026-12-25 10:00 导出。含接入密钥，只交给允许使用的人。
# 本配置按规则集合自动更新：共享网段变化后对端会自动拉取，无需重新导入。
mode: rule
ipv6: false
proxies:
  - name: SegShare
    type: ss
    server: \"192.0.2.10\"
    port: 17891
    cipher: aes-128-gcm
    password: \"ss-key\"
    udp: false
rule-providers:
  segshare:
    type: http
    url: \"{base}/rules.yaml\"
    interval: 37
    behavior: ipcidr
    format: yaml
rules:
  - RULE-SET,segshare,SegShare
  - MATCH,DIRECT
"
        );
        assert_eq!(actual, expected);
        assert!(!actual.contains("10.0.0.0/8") && !actual.contains("IP-CIDR"));
        assert!(!actual.contains("VpnFabric"));
        let active = active_segments(&config, |_| Some(true));
        assert!(!render_rule_set(&active).contains("payload: []"));
    }

    #[test]
    fn render_rule_set_payload_is_ordered_deduped_and_empty_valid() {
        let config = sample();
        let contiguous = [
            system("10.0.0.0/8"),
            system("172.16.0.0/12"),
            system("10.0.0.0/8"),
        ];
        let actual = render_rule_set(&contiguous);
        assert_eq!(
            actual,
            "payload:\n  - \"10.0.0.0/8\"\n  - \"172.16.0.0/12\"\n"
        );
        assert!(!actual.contains("ssh") && !actual.contains(&config.listen_address));
        assert_eq!(render_rule_set(&[]), "payload: []\n");
        assert_eq!(
            render_rule_set(&[system("10.0.0.0/8"), system("10.0.0.0/8")]),
            "payload:\n  - \"10.0.0.0/8\"\n"
        );
    }

    #[test]
    fn yaml_escaping_keeps_quotes_hashes_colons_and_newlines_in_scalars() {
        let config = Config {
            segments: vec![segment_with(
                "10.0.0.0/8\" # x\nrules: [REJECT]",
                SegmentOrigin::Manual,
                Exit::Adapter {
                    name: "Tunnel \"A\": #1\n  - MATCH,DIRECT".into(),
                },
            )],
            ..Default::default()
        };
        assert_eq!(
            render_rule_set(&config.segments),
            "payload:\n  - \"10.0.0.0/8\\\" # x\\nrules: [REJECT]\"\n"
        );
        let core = render_core(
            &config.segments,
            Ipv4Addr::new(192, 0, 2, 10),
            17891,
            "127.0.0.1:29111",
            "se#cr:et\nx",
            "p'a\"ss\nnew key",
        );
        assert_eq!(
            block(&core, "proxies:"),
            vec![
                "  - name: \"segshare-adapter-Tunnel \\\"A\\\": #1\\n  - MATCH,DIRECT\"",
                "    type: direct",
                "    ip-version: ipv4",
                "    interface-name: \"Tunnel \\\"A\\\": #1\\n  - MATCH,DIRECT\"",
            ]
        );
        let sub = block(&core, "sub-rules:");
        assert_eq!(sub.len(), 3, "子规则外面嵌入换行不得把整条拆成新的行");
        assert_eq!(
            sub[1].matches('"').count(),
            5,
            "行首尾两对引号，嵌入网段与网卡名各有一个转义引号"
        );
        assert_eq!(sub[2].trim(), "- MATCH,REJECT");
        assert_eq!(
            block(&core, "rules:"),
            vec!["  - IN-NAME,lan-encrypted,REJECT", "  - MATCH,REJECT"]
        );
        assert_eq!(
            core.lines().find(|line| line.starts_with("secret: ")),
            Some("secret: \"se#cr:et\\nx\"")
        );
        assert!(core.contains("    password: \"p'a\\\"ss\\nnew key\"\n"));
        assert_eq!(
            core.lines().filter(|l| l.starts_with("secret: ")).count(),
            1
        );

        let static_peer = render_peer_profile_static(
            &config.segments,
            "192.0.2.10",
            17891,
            "p'a\"ss\nnew key",
            "time\nmode: direct",
        );
        assert!(
            static_peer
                .lines()
                .take(2)
                .all(|line| line.starts_with('#'))
        );
        assert!(!static_peer.lines().any(|line| line == "mode: direct"));
        assert_eq!(block(&static_peer, "rules:").len(), 2);
        assert!(!static_peer.contains("    rules: [REJECT]\"\n"));

        let auto = render_peer_profile_auto(
            &config,
            &config.segments,
            "192.0.2.10",
            "ss-key",
            "2026-12-25\r\nrules:\n  - MATCH,DIRECT",
            "http://192.0.2.10:17893/r/a\"b\\#c\nrules:\n  - MATCH,DIRECT",
        );
        assert!(auto.starts_with("# 由 SegShare 于 2026-12-25 "));
        assert!(!auto.lines().any(|line| line == "  rules:"));
        assert!(!auto.lines().any(|line| line == "    rules: [REJECT]"));
        assert!(auto.lines().any(|line| line.starts_with("    url: \"http://192.0.2.10:17893/r/a\\\"b\\\\#c\\nrules:\\n  - MATCH,DIRECT/rules.yaml\"")));
        assert_eq!(
            block(&auto, "rules:"),
            vec!["  - RULE-SET,segshare,SegShare", "  - MATCH,DIRECT"]
        );
    }

    #[test]
    fn renders_do_not_mutate_config_and_auto_ignores_unshared_segments() {
        let mut config = sample();
        config.segments[0].shared = false;
        let original = config.clone();
        let active = active_segments(&config, |_| Some(true));
        let auto = render_peer_profile_auto(
            &config,
            &active,
            "192.0.2.10",
            "k",
            "t",
            "http://192.0.2.10:17893/r/t",
        );
        let static_peer = render_peer_profile_static(&active, "192.0.2.10", 17891, "k", "t");
        let rules = render_rule_set(&active);
        assert!(
            !auto.contains("10.0.0.0/8")
                && !static_peer.contains("10.0.0.0/8")
                && !rules.contains("10.0.0.0/8")
        );
        assert_eq!(config, original);
        assert_eq!(active.len(), 3);
    }
}
