//! 网段合并、可达性档与导出文本的纯逻辑；不访问系统、凭据或界面。
//! “零发包”状态档：所属网卡在线且匹配的 IPv4 路由仍在，不进行主动 TCP 探测。

use std::net::Ipv4Addr;

use ipnet::IpNet;

use crate::net::adapters::{Adapter, Route};
use crate::net::scan::ScanResult;
use crate::share::config::{Config, Segment, SegmentOrigin};

/// 由扫描条目所处网卡和路由推出，绝不为手填条目生成主动探测结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reachability {
    Reachable,
    Unreachable,
    /// 手填条目只会拦住不可达的扫描条目；界面可把它显示为未主动探测。
    Unprobed,
}

fn normalized(cidr: &str) -> Option<IpNet> {
    let cidr = cidr.trim();
    if !cidr.contains('/') {
        return None;
    }
    cidr.parse::<IpNet>()
        .ok()
        .filter(|net| matches!(net, IpNet::V4(_)))
        .map(|net| net.trunc())
}

/// 只读状态档。匹配精确 CIDR，不推算同网卡的子路由；非直连路由指向该网卡。
/// 没有与条目同名的在线网卡或路由不在时返回 false；IPv6 网卡无参与 IPv4 路由。
pub fn is_reachable(segment: &Segment, adapters: &[Adapter], routes: &[Route]) -> bool {
    let Some(IpNet::V4(expected)) = normalized(&segment.cidr) else {
        return false;
    };
    // 扫描条目来自 VPN 虚拟网卡，该网卡必须在线且其友好名和路由别名匹配。
    let adapter_online = adapters.iter().any(|adapter| {
        segment.origin != SegmentOrigin::Scan
            || (adapter.status_up
                && !adapter.name.is_empty()
                && adapter.name == segment.adapter_name
                && adapter.ipv4.is_some_and(up))
    });
    if !adapter_online {
        return false;
    }
    routes.iter().any(|route| {
        let IpNet::V4(destination) = route.destination else {
            return false;
        };
        if destination.prefix_len() == 0 || destination.trunc() != expected.trunc() {
            return false;
        }
        if route.next_hop == Ipv4Addr::UNSPECIFIED
            || route.next_hop.is_unspecified()
            || route.next_hop.is_multicast()
            || route.next_hop.is_broadcast()
            || route.next_hop.is_loopback()
        {
            return false;
        }
        if segment.origin == SegmentOrigin::Scan && route.interface_alias != segment.adapter_name {
            return false;
        }
        route.interface_alias.is_empty()
            || adapters
                .iter()
                .any(|a| a.name == route.interface_alias && a.status_up)
    })
}

fn up(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
}

/// 界面用状态；手填段不受可达性拦截，标为未主动探测。
pub fn adapter_reachability(
    segment: &Segment,
    adapters: &[Adapter],
    routes: &[Route],
) -> Reachability {
    match segment.origin {
        SegmentOrigin::Manual => Reachability::Unprobed,
        SegmentOrigin::Scan if is_reachable(segment, adapters, routes) => Reachability::Reachable,
        SegmentOrigin::Scan => Reachability::Unreachable,
    }
}

/// 扫描结果合并：匹配规范化 CIDR、来源与网卡名时保留是否共享、失效时是否照常下发和
/// 探测目标；新出现的默认不共享；手填条目原样保留。
///
/// 不在扫描结果里的扫描条目：**勾选过共享的留下来**（网卡离线、VPN 断开后用户要能看到它
/// 「失效」、能等它恢复——AC-5b/5c），由 `State::refresh_for` 按网卡与路由把它算成失效、
/// 从下发里剔掉；没勾选的直接删掉，免得每换一个 VPN 就留一堆失效的噪音。
/// 只改内存配置，不写盘或下发，调用方保存后才应用。返回值表示内存是否实际改变。
pub fn merge_scan(config: &mut Config, adapters: &[Adapter], scan: &ScanResult) -> bool {
    let before = config.segments.clone();
    let mut result: Vec<Segment> = config
        .segments
        .iter()
        .filter(|segment| {
            segment.origin == SegmentOrigin::Manual
                || (segment.origin == SegmentOrigin::Scan && segment.shared)
        })
        .cloned()
        .collect();
    // 上面留下的勾选条目里，扫描结果里还在的要被下面的循环跳过（`any(same)`），
    // 不在的要原样留着——两条路都走通了，不用再单独处理。
    for found in scan.groups.iter().flat_map(|group| group.segments.iter()) {
        let same = |old: &Segment| {
            old.origin == SegmentOrigin::Scan
                && old
                    .cidr
                    .parse::<IpNet>()
                    .ok()
                    .filter(|net| matches!(net, IpNet::V4(_)))
                    .map(|n| n.trunc())
                    == normalized(&found.cidr)
                && old.source == found.source
                && old.adapter_name == found.adapter_name
        };
        if result.iter().any(same) {
            continue;
        }
        let mut merged = found.clone();
        if let Some(old) = config.segments.iter().find(|old| same(old)) {
            merged.shared = old.shared;
            merged.keep_when_unreachable = old.keep_when_unreachable;
            merged.probe_target = old.probe_target.clone();
        }
        result.push(merged);
    }
    // 只更新扫描条目的在线标注；手填此处不自动填网卡名，避免根据巧合同名误绑定出口。
    let _ = adapters;
    config.segments = result;
    config.segments != before
}

/// 用户把第 `index` 条设为「共享」或「不共享」。
///
/// 同一个网段可能有多条路都能到：扫描会按网卡各列一条（比如同一个地址，走 aTrust 一条、
/// 走另一张虚拟网卡一条）。但一个网段只能有一个出口——校验也是这么规定的——所以勾选其中一条时，
/// **同网段的其它条目自动取消共享**。否则只要列表里有重合的网段，勾任何一条都会被校验拦下，
/// 谁也开不了共享。返回被自动取消的条数，供界面提示。
pub fn set_shared(config: &mut Config, index: usize, shared: bool) -> usize {
    let Some(target) = config.segments.get(index) else {
        return 0;
    };
    let Some(IpNet::V4(wanted)) = normalized(&target.cidr) else {
        config.segments[index].shared = shared;
        return 0;
    };
    let mut cleared = 0;
    for (position, segment) in config.segments.iter_mut().enumerate() {
        if position == index {
            segment.shared = shared;
        } else if shared && segment.shared && normalized(&segment.cidr) == Some(IpNet::V4(wanted)) {
            segment.shared = false;
            cleared += 1;
        }
    }
    cleared
}

/// 批量勾选或取消若干条下标（对应调用方的列表；不存在的下标忽略），返回被自动取消的条数。
/// 逐条套用 [`set_shared`]：后传的同网段条目会取消先传的那条。先经 [`select_for_bulk`]
/// 整理过的目标才会让同一个网段只保留最先的那条出口、其余自动取消。取消只改指定条目。
pub fn set_shared_many(config: &mut Config, indexes: &[usize], shared: bool) -> usize {
    let mut cleared = 0;
    for &index in indexes {
        cleared += set_shared(config, index, shared);
    }
    cleared
}

/// 把一批候选下标整理成批量操作的目标：去掉越界与重复下标。勾选时同一规范化 IPv4 CIDR
/// 只保留第一条，其余同网段条目留给 [`set_shared`] 在逐条勾选时自动取消；
/// 取消时同一网段的多条只要都在候选里也照常处理。
pub fn select_for_bulk(config: &Config, indexes: &[usize], shared: bool) -> Vec<usize> {
    let mut kept: Vec<usize> = Vec::new();
    let mut nets: Vec<IpNet> = Vec::new();
    for &index in indexes {
        let Some(segment) = config.segments.get(index) else {
            continue;
        };
        if kept.contains(&index) {
            continue;
        }
        if shared && let Some(IpNet::V4(net)) = normalized(&segment.cidr) {
            let net = IpNet::V4(net);
            if nets.contains(&net) {
                continue;
            }
            nets.push(net);
        }
        kept.push(index);
    }
    kept
}

/// 对端配置、订阅地址和一键导入链接生成。链接含令牌，必须经界面提示后交给用户，
/// 错误和日志都不能包含文本本身。克隆只存在返回值，不存全局状态。
pub fn render_peer(
    config: &Config,
    active: &[Segment],
    key: &str,
    rules_token: &str,
    serve_port: Option<u16>,
    exported_at: &str,
) -> Result<crate::app::ExportedText, String> {
    export_impl::peer(config, active, key, rules_token, serve_port, exported_at)
}

/// 检查订阅所需参数，返回规范链接；不含换行或控制字符。
pub fn subscription_url(address: Ipv4Addr, serve_port: u16, token: &str) -> Result<String, String> {
    if serve_port == 0
        || token.is_empty()
        || !token.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err("端点地址或令牌无效".to_owned());
    }
    Ok(format!(
        "http://{address}:{serve_port}/p/{token}/profile.yaml"
    ))
}

/// 一键导入。使用 urlencoding 的 RFC3986 非保留字符规则：保留字母、数字、`- . _ ~`，
/// 其余字节（例如订阅 URL 的 `:`、`/`）编码为 %XX。格式参考上游的导出链接。
pub fn import_url(subscription: &str) -> String {
    format!(
        "clash://install-config?url={}",
        urlencoding::encode(subscription)
    )
}

/// 对应服务内部的实际渲染；分隔出来防止公开门面类型循环。
mod export_impl {
    use std::net::Ipv4Addr;

    use crate::app::{ExportKind, ExportedText};
    use crate::share::config::{Config, Segment};
    use crate::share::render;

    pub fn peer(
        config: &Config,
        active: &[Segment],
        key: &str,
        rules_token: &str,
        serve_port: Option<u16>,
        exported_at: &str,
    ) -> Result<ExportedText, String> {
        let address = config
            .listen_address
            .parse::<Ipv4Addr>()
            .map_err(|_| "监听地址不是 IPv4".to_owned())?;
        if address.is_unspecified()
            || address.is_broadcast()
            || address.is_multicast()
            || address.is_link_local()
        {
            return Err("无法导出：监听地址不是可用单播地址".to_owned());
        }
        let kind = if config.export_auto {
            ExportKind::Auto
        } else {
            ExportKind::Static
        };
        let text = match kind {
            ExportKind::Auto => {
                let port =
                    serve_port.ok_or_else(|| "必须开启规则端点才能生成动态配置".to_owned())?;
                let base = format!("http://{address}:{port}/r/{rules_token}");
                render::render_peer_profile_auto(
                    config,
                    active,
                    &config.listen_address,
                    key,
                    exported_at,
                    &base,
                )
            }
            ExportKind::Static => render::render_peer_profile_static(
                active,
                &config.listen_address,
                config.encrypted_port,
                key,
                exported_at,
            ),
        };
        Ok(ExportedText { kind, text })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::scan;
    use crate::share::config::{Exit, SegmentSource};

    fn adapter(name: &str, up: bool) -> Adapter {
        Adapter {
            name: name.into(),
            description: String::new(),
            status_up: up,
            ipv4: (name != "其他").then_some(Ipv4Addr::new(10, 0, 0, 2)),
        }
    }
    fn route(alias: &str, cidr: &str, hop: &str) -> Route {
        Route {
            interface_alias: alias.into(),
            destination: cidr.parse().unwrap(),
            next_hop: hop.parse().unwrap(),
        }
    }
    fn item(
        cidr: &str,
        origin: SegmentOrigin,
        source: SegmentSource,
        adapter_name: &str,
    ) -> Segment {
        Segment {
            cidr: cidr.into(),
            origin,
            source,
            adapter_name: adapter_name.into(),
            exit: Exit::System,
            shared: false,
            keep_when_unreachable: false,
            probe_target: None,
        }
    }

    #[test]
    fn state_only_needs_matching_interface_and_route() {
        let adapters = vec![adapter("隧道", true), adapter("其他", false)];
        let routes = vec![
            route("隧道", "192.0.2.13/24", "192.0.2.1"),
            route("其他", "203.0.113.0/24", "203.0.113.1"),
        ];
        let seg = item(
            "192.0.2.0/24",
            SegmentOrigin::Scan,
            SegmentSource::Other,
            "隧道",
        );
        assert!(is_reachable(&seg, &adapters, &routes));
        assert!(!is_reachable(
            &seg,
            &adapters,
            &[route("隧道", "192.0.2.0/25", "192.0.2.1")]
        ));
        assert!(!is_reachable(&seg, &[adapter("隧道", false)], &routes));
        assert!(!is_reachable(
            &seg,
            &adapters,
            &[route("其他", "192.0.2.0/24", "192.0.2.1")]
        ));
        // 下一跳为直连/多播不应替代被 VPN 下发的路由。
        for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            assert!(!is_reachable(
                &seg,
                &adapters,
                &[route("隧道", "192.0.2.0/24", bad)]
            ));
        }
    }

    #[test]
    fn merge_keeps_policy_drops_unselected_gone_scans_and_keeps_selected_ones() {
        let adapters = vec![adapter("隧道", true)];
        let routes = vec![
            route("隧道", "192.0.2.0/24", "192.0.2.1"),
            route("隧道", "198.51.100.0/24", "192.0.2.1"),
        ];
        let mut an_old = item(
            "192.0.2.0/24",
            SegmentOrigin::Scan,
            SegmentSource::Other,
            "隧道",
        );
        an_old.shared = true;
        an_old.keep_when_unreachable = true;
        an_old.probe_target = Some("192.0.2.20:443".into());
        let gone = item(
            "203.0.113.0/24",
            SegmentOrigin::Scan,
            SegmentSource::Other,
            "隧道",
        );
        let manual = item(
            "10.0.0.0/8",
            SegmentOrigin::Manual,
            SegmentSource::Manual,
            "不在线",
        );
        let mut config = Config {
            segments: vec![an_old.clone(), gone, manual.clone()],
            ..Default::default()
        };
        assert!(merge_scan(
            &mut config,
            &adapters,
            &scan::scan(&adapters, &routes)
        ));
        assert_eq!(config.segments.len(), 3);
        let by_cidr = |cidr: &str| {
            config
                .segments
                .iter()
                .find(|s| s.cidr == cidr)
                .cloned()
                .unwrap_or_else(|| panic!("{cidr} 应留在列表里"))
        };
        assert_eq!(by_cidr("10.0.0.0/8"), manual);
        assert_eq!(by_cidr("192.0.2.0/24"), an_old);
        // `gone` 没勾选：网段消失后直接删掉，不留噪音。
        assert!(config.segments.iter().all(|s| s.cidr != "203.0.113.0/24"));
        let new = config
            .segments
            .iter()
            .find(|s| s.cidr == "198.51.100.0/24")
            .unwrap();
        assert!(!new.shared && !new.keep_when_unreachable && new.probe_target.is_none());
        assert!(!merge_scan(
            &mut config,
            &adapters,
            &scan::scan(&adapters, &routes)
        ));
        // 真离开系统网络（网卡全没了）：勾选过的 `an_old` 要留下来——它会由 refresh_for 算成
        // 「失效」、从下发里剔掉，用户能看到它并等它恢复（AC-5b/5c）；策略与探测目标一并保留。
        assert!(merge_scan(&mut config, &Vec::new(), &scan::scan(&[], &[])));
        assert_eq!(config.segments.len(), 2);
        assert!(config.segments.contains(&manual));
        assert!(config.segments.contains(&an_old));
    }

    #[test]
    fn manual_entries_always_keep_passing_despite_being_unprobed() {
        let adapters = vec![adapter("隧道", false)];
        let routes = Vec::new();
        let manual = item(
            "192.0.2.0/24",
            SegmentOrigin::Manual,
            SegmentSource::Manual,
            "隧道",
        );
        assert_eq!(
            adapter_reachability(&manual, &adapters, &routes),
            Reachability::Unprobed
        );
        let scanned = item(
            "192.0.2.0/24",
            SegmentOrigin::Scan,
            SegmentSource::Other,
            "隧道",
        );
        assert_eq!(
            adapter_reachability(&scanned, &adapters, &routes),
            Reachability::Unreachable
        );
    }

    #[test]
    fn one_click_link_uses_documented_percent_encoding() {
        let token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let sub = subscription_url(Ipv4Addr::new(192, 0, 2, 10), 17893, token).unwrap();
        assert_eq!(
            sub,
            format!("http://192.0.2.10:17893/p/{token}/profile.yaml")
        );
        let link = import_url(&sub);
        assert_eq!(
            link,
            format!(
                "clash://install-config?url=http%3A%2F%2F192.0.2.10%3A17893%2Fp%2F{token}%2Fprofile.yaml"
            )
        );
        assert_eq!(
            urlencoding::decode(&link["clash://install-config?url=".len()..]).unwrap(),
            sub
        );
    }

    #[test]
    fn render_peer_rejects_unspecified_or_invalid_addresses() {
        let mut config = Config {
            enabled: true,
            listen_address: "0.0.0.0".into(),
            encrypted_port: 17891,
            serve_port: 17893,
            ..Default::default()
        };
        let segment = item(
            "192.0.2.0/24",
            SegmentOrigin::Manual,
            SegmentSource::Manual,
            "",
        );
        let err = render_peer(
            &config,
            std::slice::from_ref(&segment),
            "access-key-test",
            "rules-token",
            Some(17893),
            "2026-12-25 10:00",
        )
        .unwrap_err();
        assert!(err.contains("单播"), "{err}");
        config.listen_address = "not-an-ip".into();
        let err = render_peer(
            &config,
            &[],
            "access-key-test",
            "rules-token",
            Some(17893),
            "2026-12-25 10:00",
        )
        .unwrap_err();
        assert!(err.contains("IPv4"), "{err}");
        config.listen_address = "192.0.2.10".into();
        config.export_auto = true;
        let err = render_peer(
            &config,
            &[segment],
            "access-key-test",
            "rules-token",
            None,
            "2026-12-25 10:00",
        )
        .unwrap_err();
        assert!(err.contains("规则端点"), "{err}");
    }

    #[test]
    fn render_peer_auto_requires_endpoint_and_embeds_rules_url() {
        let config = Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            encrypted_port: 17891,
            serve_port: 17893,
            export_auto: true,
            rules_interval_sec: 60,
            ..Default::default()
        };
        let segment = item(
            "192.0.2.0/24",
            SegmentOrigin::Manual,
            SegmentSource::Manual,
            "",
        );
        let text = render_peer(
            &config,
            std::slice::from_ref(&segment),
            "access-key-test",
            "rules-token",
            Some(17893),
            "2026-12-25 10:00",
        )
        .unwrap();
        assert_eq!(text.kind, crate::app::ExportKind::Auto);
        assert!(text.text.contains("rule-providers:"));
        assert!(text.text.contains("/r/rules-token"));
        assert!(text.text.contains("interval: 60"));
        assert!(!text.text.contains("192.0.2.0/24"), "动态配置不写死网段");
        assert_eq!(
            text.text.matches("rules-token").count(),
            1,
            "规则令牌只出现在规则集合 URL"
        );

        let static_config = Config {
            export_auto: false,
            ..config.clone()
        };
        let exported = render_peer(
            &static_config,
            &[segment],
            "access-key-test",
            "",
            None,
            "2026-12-25 10:00",
        )
        .unwrap();
        assert_eq!(exported.kind, crate::app::ExportKind::Static);
        assert!(
            exported
                .text
                .contains("IP-CIDR,192.0.2.0/24,SegShare,no-resolve")
        );
        assert!(exported.text.contains("port: 17891"));
        assert!(exported.text.contains("password: \"access-key-test\""));
    }

    #[test]
    fn render_peer_auto_profile_has_single_node_and_direct_fallback() {
        let config = Config {
            enabled: true,
            listen_address: "192.0.2.10".into(),
            encrypted_port: 17891,
            serve_port: 17893,
            export_auto: true,
            rules_interval_sec: 30,
            ..Default::default()
        };
        let text = render_peer(&config, &[], "k", "r", Some(17893), "2026-12-25 10:00")
            .unwrap()
            .text;
        assert!(text.contains("- name: SegShare"));
        assert!(text.contains("type: ss"));
        assert!(text.contains("server: \"192.0.2.10\""));
        assert!(text.contains("RULE-SET,segshare,SegShare"));
        assert!(text.contains("MATCH,DIRECT"));
        assert!(text.contains("behavior: ipcidr"));
    }

    #[test]
    fn subscription_url_rejects_zero_port_or_non_alphanumeric_token() {
        let token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert!(subscription_url(Ipv4Addr::new(192, 0, 2, 10), 0, token).is_err());
        assert!(subscription_url(Ipv4Addr::new(192, 0, 2, 10), 17893, "").is_err());
        assert!(subscription_url(Ipv4Addr::new(192, 0, 2, 10), 17893, "bad token").is_err());
        assert!(subscription_url(Ipv4Addr::new(192, 0, 2, 10), 17893, "bad/token").is_err());
        assert!(subscription_url(Ipv4Addr::new(192, 0, 2, 10), 17893, token).is_ok());
    }

    #[test]
    fn import_url_roundtrips_and_contains_no_raw_slashes() {
        let token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let sub = subscription_url(Ipv4Addr::new(203, 0, 113, 20), 17893, token).unwrap();
        let link = import_url(&sub);
        assert!(link.starts_with("clash://install-config?url="));
        assert!(
            !link.contains('/') || link[.."clash://install-config?url=".len()].ends_with("url=")
        );
        let encoded = &link["clash://install-config?url=".len()..];
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains(':'));
        assert_eq!(urlencoding::decode(encoded).unwrap(), sub);
    }

    /// 重演负责人 2026-12-26 实测时撞上的失败：真实机器上，同一个 /32 地址有两张网卡都能到
    /// （一张官方 VPN 客户端的虚拟网卡，一张别的 VPN 工具的虚拟网卡）。扫描按网卡各列一条——
    /// 这是对的，用户要二选一。但校验规定「一个网段只能有一个出口」，于是只要勾了其中任何一条，
    /// 保存就被拦下，谁都开不了共享。
    ///
    /// 这条测试用真实的扫描函数走完整条路：网卡与路由 → 扫描 → 合并 → 勾选 → 校验。
    #[test]
    fn sharing_one_of_two_routes_to_the_same_host_passes_validation() {
        let adapters = vec![adapter("客户端甲", true), adapter("客户端乙", true)];
        // 同一个主机地址，两张网卡各有一条路由；各再加一条只有自己能到的地址。
        let routes = vec![
            route("客户端甲", "203.0.113.68/32", "10.0.0.1"),
            route("客户端乙", "203.0.113.68/32", "10.0.0.2"),
            route("客户端甲", "203.0.113.70/32", "10.0.0.1"),
            route("客户端乙", "203.0.113.71/32", "10.0.0.2"),
        ];
        let scanned = scan::scan(&adapters, &routes);
        let mut config = Config::default();
        merge_scan(&mut config, &adapters, &scanned);
        let duplicates = config
            .segments
            .iter()
            .filter(|segment| segment.cidr == "203.0.113.68/32")
            .count();
        assert_eq!(duplicates, 2, "扫描应按网卡各列一条，包括重复的网段");
        assert_eq!(config.segments.len(), 4);
        // 都不共享时本来就通过。失败的是下一步。
        assert!(crate::share::config::validate(&config).is_ok());

        // 勾选走「客户端甲」的那一条。之前就是在这里被「网段重复」拦下的。
        let first = config
            .segments
            .iter()
            .position(|segment| {
                segment.cidr == "203.0.113.68/32" && segment.adapter_name == "客户端甲"
            })
            .unwrap();
        assert_eq!(set_shared(&mut config, first, true), 0);
        assert!(
            crate::share::config::validate(&config).is_ok(),
            "勾选一条之后校验必须通过"
        );

        // 再去勾走「客户端乙」的同网段条目：前一条自动取消，仍然只有一条出口。
        let second = config
            .segments
            .iter()
            .position(|segment| {
                segment.cidr == "203.0.113.68/32" && segment.adapter_name == "客户端乙"
            })
            .unwrap();
        assert_eq!(
            set_shared(&mut config, second, true),
            1,
            "另一条应被自动取消"
        );
        assert!(!config.segments[first].shared);
        assert!(config.segments[second].shared);
        assert!(crate::share::config::validate(&config).is_ok());
    }

    /// 一批里含多条同网段的路：按给定顺序套用 set_shared，最后只留最先勾上的那条，
    /// 先把后面那条勾上再整批勾，也会切回最先的那条并如实报告取消数；
    /// 取消批量只改指定条目，不碰别的出口；重复或越界的下标不产生额外影响。
    #[test]
    fn set_shared_many_keeps_first_route_per_cidr_and_ignores_extras() {
        let make = |adapter_name: &str| {
            item(
                "203.0.113.68/32",
                SegmentOrigin::Scan,
                SegmentSource::Other,
                adapter_name,
            )
        };
        let mut config = Config {
            listen_address: "192.0.2.10".into(),
            segments: vec![
                make("客户端乙"),
                make("客户端甲"),
                item(
                    "192.0.2.0/24",
                    SegmentOrigin::Scan,
                    SegmentSource::Other,
                    "客户端甲",
                ),
                item(
                    "198.51.100.0/24",
                    SegmentOrigin::Scan,
                    SegmentSource::Other,
                    "客户端乙",
                ),
            ],
            ..Default::default()
        };
        // 页面场景：先已共享排在后面的 1；再勾筛出的 [0, 1, 2]。1 已共享、不在目标里，
        // 目标是 [0, 2]：0 勾上取消 1，2 照常勾上，同网段只留最先出现的 0。
        assert_eq!(set_shared(&mut config, 1, true), 0);
        assert!(config.segments[1].shared);
        let targets = select_for_bulk(&config, &[0, 1, 2, 2, 99], true);
        assert_eq!(targets, vec![0, 2]);
        assert_eq!(set_shared_many(&mut config, &targets, true), 1);
        assert!(config.segments[0].shared);
        assert!(!config.segments[1].shared);
        assert!(config.segments[2].shared);
        assert!(crate::share::config::validate(&config).is_ok());

        // 取消：只取消给定下标，3（另一网段）保留；重复下标只算一次。
        assert_eq!(set_shared(&mut config, 3, true), 0);
        assert_eq!(select_for_bulk(&config, &[2, 2], false), vec![2]);
        assert_eq!(set_shared_many(&mut config, &[2, 2], false), 0);
        assert!(config.segments[0].shared);
        assert!(!config.segments[2].shared);
        assert!(config.segments[3].shared);

        // 纯函数本身仍是「逐条套用 set_shared」：不整理直接传 [0, 1, 2] 时 0 勾上，1 把 0 取消，
        // 2 是另一网段、照常勾上；最后 1 与 2 各为出口之一，合计取消 1 次、结果合法。
        assert_eq!(set_shared(&mut config, 0, false), 0);
        let mut raw = config.clone();
        assert_eq!(set_shared_many(&mut raw, &[0, 1, 2], true), 1);
        assert!(!raw.segments[0].shared);
        assert!(raw.segments[1].shared);
        assert!(raw.segments[2].shared);
        assert!(crate::share::config::validate(&raw).is_ok());
    }
}
