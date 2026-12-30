//! 扫描网卡与路由的 IPv4 网段并判定来源分组（纯函数，不访问系统）。
//!
//! 移植自上游项目的 `lan_share/scan.rs`（GPL-3.0）：保留 aTrust / EasyConnect
//! 识别顺序、排除离线/无 IPv4/有默认路由的网卡，规范化去重、排序；去掉所有实例来源与
//! 重合判定，不再按网卡名硬编码排除任何第三方工具。IPv6 网卡与路由不进入输出。
//!
//! 几个容易踩的点：
//! - **网卡名和描述都看**：aTrust 登录后的网卡描述常为 `aTrust Tunnel`，不含 `Sangfor`
//!   前缀，只能靠网卡名认；未登录留下的旧网卡一般不列为可用出口。
//! - **只看下一跳非 `0.0.0.0` 的 IPv4 路由**：连接型路由（下一跳是网关或对端）才是客户端
//!   下发的网段；接口直连、广播与组播不是出口。
//! - **有默认路由的网卡整张排除**：它可能是物理网卡或整机默认出口，只排 `0.0.0.0/0` 不够。
//!
//! 另外，扫描纯函数按输入的 `status_up` 与 `ipv4` 判定；不能从名字判定网卡是否为回环。

use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net};

use super::adapters::{Adapter, Route};
use crate::share::config::{Exit, Segment, SegmentOrigin, SegmentSource};

/// 一次扫描识别出的一张 VPN 网卡，用于按来源分组展示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanGroup {
    /// 识别出的网卡友好名。
    pub adapter_name: String,
    /// 识别出的网卡描述。
    pub description: String,
    /// 来源分组：Easyconnect、Atrust 或其他。
    pub client_kind: SegmentSource,
    /// 按来源分组展示的网段条目；字段为规范 IPv4 CIDR、扫描来源与未共享策略。
    pub segments: Vec<Segment>,
}

/// 一次扫描的结果。仅按来源分组，不包含实例或重合信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    /// 网卡优先于路由。网卡与路由组分别按首次出现顺序，网卡内网段按网络地址与前缀长度排序。
    pub groups: Vec<ScanGroup>,
}

/// 判断识别出的来源：aTrust 名字或描述优先于 EasyConnect 描述，其余归「其他」。
fn classify(adapter: &Adapter) -> SegmentSource {
    let name = adapter.name.as_str();
    let description = adapter.description.as_str();
    if name.contains("aTrust") || description.contains("Sangfor aTrust") {
        SegmentSource::Atrust
    } else if description.contains("Sangfor SSL VPN") {
        SegmentSource::Easyconnect
    } else {
        SegmentSource::Other
    }
}

/// 单播地址判断：回环、广播和组播地址都不算可共享网段。
fn is_excluded_address(address: Ipv4Addr) -> bool {
    address.is_loopback() || address.is_multicast() || address.is_broadcast()
}

/// 判断默认路由：`0.0.0.0/0`（IPv4 前缀长度为零）。
fn is_default_route(route: &Route) -> bool {
    matches!(route.destination, IpNet::V4(net) if net.prefix_len() == 0)
}

/// 规范化并去重单张网卡（或同一路径的剩余网段）的出口。
fn collect_networks<'a>(routes: impl Iterator<Item = &'a Route>, segments: &mut Vec<Ipv4Net>) {
    for route in routes {
        if route.next_hop == Ipv4Addr::UNSPECIFIED {
            continue;
        }
        // 去掉主机位。默认路由、空掩码在调用方或前面已排除。
        let IpNet::V4(net) = route.destination.trunc() else {
            continue;
        };
        if net.prefix_len() == 0
            || is_excluded_address(net.network())
            || is_excluded_address(net.broadcast())
            || segments.contains(&net)
        {
            continue;
        }
        segments.push(net);
    }
    segments.sort_by_key(|net| (net.network(), net.prefix_len()));
}

/// 把收集的网段变成扫描条目，使用出口按系统路由与默认保留策略。
fn segment(net: Ipv4Net, source: SegmentSource, adapter_name: &str) -> Segment {
    Segment {
        cidr: net.to_string(),
        origin: SegmentOrigin::Scan,
        source,
        adapter_name: adapter_name.to_owned(),
        exit: Exit::System,
        shared: false,
        keep_when_unreachable: false,
        probe_target: None,
    }
}

/// 纯函数：根据给定的网卡与路由算出扫描结果。
///
/// 1. 只从在线且有 IPv4 的网卡中识别；
/// 2. 有默认路由、以回环或链路本地地址作为首个 IPv4 的网卡整卡排除；
/// 3. 只采用非直连、非回环、非组播、非广播的 IPv4 路由；
/// 4. aTrust 优先于 EasyConnect，其他 VPN 归于 Other；
/// 5. 无可列路由的网卡不产生组。
///
/// 网卡的 IPv4 仅标注该网卡，不在直连路由被跳过时推导额外的 /24 或 /32。
/// 路由表若有不属于任何合格网卡的非默认 IPv4 路由，就按接口别名分组列为 Other，
/// 不因为未识别厂商名就漏掉它；同名接口上的网段在这些组之间保持去重。
pub fn scan(adapters: &[Adapter], routes: &[Route]) -> ScanResult {
    let mut groups: Vec<ScanGroup> = Vec::new();
    let mut covered_aliases = std::collections::HashSet::new();
    for adapter in adapters {
        covered_aliases.insert(adapter.name.as_str());
        let Some(ipv4) = adapter.ipv4 else { continue };
        if !adapter.status_up
            || ipv4.is_loopback()
            || ipv4.is_link_local()
            || routes
                .iter()
                .any(|route| route.interface_alias == adapter.name && is_default_route(route))
        {
            continue;
        }
        let mut segments = Vec::new();
        collect_networks(
            routes
                .iter()
                .filter(|route| route.interface_alias == adapter.name),
            &mut segments,
        );
        if segments.is_empty() {
            continue;
        }
        let kind = classify(adapter);
        groups.push(ScanGroup {
            adapter_name: adapter.name.clone(),
            description: adapter.description.clone(),
            client_kind: kind,
            segments: segments
                .into_iter()
                .map(|net| segment(net, kind, &adapter.name))
                .collect(),
        });
    }

    // 没被网卡快照覆盖的路由载荷仍然可以按接口名归组；未知接口名不是空网卡，而是其他 VPN。
    let mut remaining = Vec::new();
    for route in routes {
        if covered_aliases.contains(route.interface_alias.as_str())
            || route.interface_alias.is_empty()
            || is_default_route(route)
        {
            continue;
        }
        if remaining
            .iter()
            .any(|group: &ScanGroup| group.adapter_name == route.interface_alias)
        {
            continue;
        }
        remaining.push(ScanGroup {
            adapter_name: route.interface_alias.clone(),
            description: String::new(),
            client_kind: SegmentSource::Other,
            segments: Vec::new(),
        });
    }
    for group in &mut remaining {
        let mut segments = Vec::new();
        let name = group.adapter_name.as_str();
        collect_networks(
            routes.iter().filter(|route| route.interface_alias == name),
            &mut segments,
        );
        if segments.is_empty() {
            continue;
        }
        for net in segments {
            let already_listed = groups
                .iter()
                .filter(|g| g.adapter_name == name)
                .flat_map(|g| g.segments.iter())
                .any(|segment| segment.cidr == net.to_string());
            if !already_listed {
                group
                    .segments
                    .push(segment(net, SegmentSource::Other, name));
            }
        }
        if !group.segments.is_empty() {
            groups.push(group.clone());
        }
    }
    ScanResult { groups }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, description: &str, status_up: bool, ipv4: Option<Ipv4Addr>) -> Adapter {
        Adapter {
            name: name.to_owned(),
            description: description.to_owned(),
            status_up,
            ipv4,
        }
    }

    fn route(alias: &str, destination: &str, next_hop: &str) -> Route {
        Route {
            interface_alias: alias.to_owned(),
            destination: destination.parse().expect("测试样本里的 CIDR 必须合法"),
            next_hop: next_hop.parse().expect("测试样本里的下一跳必须合法"),
        }
    }

    fn cidrs(group: &ScanGroup) -> Vec<&str> {
        group.segments.iter().map(|s| s.cidr.as_str()).collect()
    }

    fn listed_segments(result: &ScanResult) -> Vec<&Segment> {
        result
            .groups
            .iter()
            .flat_map(|group| group.segments.iter())
            .collect()
    }

    #[test]
    fn easyconnect_name_keeps_description_and_formats_segments() {
        let adapters = [adapter(
            "以太网 2",
            "Sangfor SSL VPN CS Support System VNIC",
            true,
            Some(Ipv4Addr::new(203, 0, 113, 15)),
        )];
        let routes = [
            route("以太网 2", "203.0.113.56/32", "203.0.113.14"),
            route("以太网 2", "203.0.113.10/32", "203.0.113.14"),
            route("以太网 2", "203.0.113.10/32", "203.0.113.14"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 1);
        let group = &result.groups[0];
        assert_eq!(group.client_kind, SegmentSource::Easyconnect);
        assert_eq!(group.adapter_name, "以太网 2");
        assert_eq!(group.description, "Sangfor SSL VPN CS Support System VNIC");
        assert_eq!(cidrs(group), ["203.0.113.10/32", "203.0.113.56/32"]);
        assert!(listed_segments(&result).iter().all(|segment| {
            segment.origin == SegmentOrigin::Scan
                && segment.source == SegmentSource::Easyconnect
                && segment.adapter_name == "以太网 2"
                && segment.exit == Exit::System
                && !segment.shared
                && !segment.keep_when_unreachable
                && segment.probe_target.is_none()
        }));
    }

    #[test]
    fn atrust_can_be_recognized_by_description_or_by_name() {
        let adapters = [
            adapter(
                "VPN-1",
                "Sangfor aTrust VNIC",
                true,
                Some(Ipv4Addr::new(203, 0, 113, 2)),
            ),
            adapter(
                "任意aTrust网卡",
                "aTrust Tunnel",
                true,
                Some(Ipv4Addr::new(198, 51, 100, 2)),
            ),
        ];
        let routes = [
            route("VPN-1", "203.0.113.0/24", "203.0.113.1"),
            route("任意aTrust网卡", "198.51.100.0/24", "198.51.100.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 2);
        assert!(
            result
                .groups
                .iter()
                .all(|group| group.client_kind == SegmentSource::Atrust)
        );
    }

    #[test]
    fn atrust_takes_precedence_over_easyconnect() {
        let adapters = [adapter(
            "aTrustVNIC",
            "Sangfor SSL VPN",
            true,
            Some(Ipv4Addr::new(198, 51, 100, 1)),
        )];
        let routes = [route("aTrustVNIC", "198.51.100.0/24", "198.51.100.254")];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups[0].client_kind, SegmentSource::Atrust);
        assert_eq!(result.groups[0].segments[0].source, SegmentSource::Atrust);
    }

    #[test]
    fn other_vpns_are_grouped_by_adapter_and_all_exit_kinds_have_public_sample_names() {
        let adapters = [
            adapter(
                "ThirdPartyVPN",
                "TUN Data Channel",
                true,
                Some(Ipv4Addr::new(198, 51, 100, 2)),
            ),
            adapter(
                "TunAdapter",
                "Sample TUN adapter",
                true,
                Some(Ipv4Addr::new(172, 16, 0, 2)),
            ),
        ];
        let routes = [
            route("ThirdPartyVPN", "10.0.0.0/8", "198.51.100.1"),
            route("TunAdapter", "192.168.0.0/16", "172.16.0.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 2);
        assert!(
            result
                .groups
                .iter()
                .all(|group| group.client_kind == SegmentSource::Other)
        );
        for (group, name) in result.groups.iter().zip(["ThirdPartyVPN", "TunAdapter"]) {
            assert_eq!(group.adapter_name, name);
            assert_eq!(group.segments[0].adapter_name, name);
            assert_eq!(group.segments[0].source, SegmentSource::Other);
        }
    }

    #[test]
    fn offline_or_missing_ipv4_adapters_are_never_selected() {
        let adapters = [
            adapter(
                "aTrust old",
                "Sangfor aTrust VNIC",
                false,
                Some(Ipv4Addr::new(203, 0, 113, 2)),
            ),
            adapter("aTrustVNIC", "aTrust Tunnel", true, None),
        ];
        let routes = [
            route("aTrust old", "203.0.113.0/24", "203.0.113.1"),
            route("aTrustVNIC", "198.51.100.0/24", "198.51.100.1"),
        ];
        assert!(scan(&adapters, &routes).groups.is_empty());
    }

    #[test]
    fn any_default_route_excludes_the_whole_adapter() {
        let adapters = [
            adapter(
                "物理网卡A",
                "Sample network adapter",
                true,
                Some(Ipv4Addr::new(192, 168, 1, 2)),
            ),
            adapter(
                "aTrustVNIC",
                "aTrust Tunnel",
                true,
                Some(Ipv4Addr::new(192, 168, 2, 2)),
            ),
            adapter(
                "以太网 2",
                "Sangfor SSL VPN CS Support System VNIC",
                true,
                Some(Ipv4Addr::new(192, 168, 3, 2)),
            ),
        ];
        let routes = [
            route("物理网卡A", "0.0.0.0/0", "192.168.1.1"),
            route("aTrustVNIC", "0.0.0.0/0", "192.168.2.1"),
            route("aTrustVNIC", "203.0.113.0/24", "192.168.2.1"),
            route("以太网 2", "198.51.100.0/24", "192.168.3.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].adapter_name, "以太网 2");
    }

    #[test]
    fn direct_multicast_broadcast_and_loopback_are_not_segments() {
        let adapters = [adapter(
            "aTrustVNIC",
            "aTrust Tunnel",
            true,
            Some(Ipv4Addr::new(172, 16, 0, 2)),
        )];
        let routes = [
            route("aTrustVNIC", "172.16.0.0/24", "0.0.0.0"),
            route("aTrustVNIC", "255.255.255.255/32", "172.16.0.1"),
            route("aTrustVNIC", "224.0.0.0/4", "172.16.0.1"),
            route("aTrustVNIC", "239.1.2.3/32", "172.16.0.1"),
            route("aTrustVNIC", "127.0.0.0/8", "172.16.0.1"),
            route("aTrustVNIC", "127.0.0.1/32", "172.16.0.1"),
            route("aTrustVNIC", "239.1.2.3/24", "172.16.0.1"),
            route("aTrustVNIC", "198.51.100.3/24", "172.16.0.1"),
            route("aTrustVNIC", "203.0.113.88/32", "172.16.0.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(
            cidrs(&result.groups[0]),
            ["198.51.100.0/24", "203.0.113.88/32"]
        );
    }

    #[test]
    fn loopback_or_link_local_ipv4_adapter_is_not_listed() {
        let adapters = [
            adapter(
                "aTrust Loopback",
                "Sample Loopback",
                true,
                Some(Ipv4Addr::LOCALHOST),
            ),
            adapter(
                "Sample Link Local",
                "Sample",
                true,
                Some(Ipv4Addr::new(169, 254, 1, 1)),
            ),
            adapter(
                "aTrustVNIC",
                "Sample",
                true,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
            ),
        ];
        let routes = [
            route("aTrust Loopback", "203.0.113.0/24", "127.0.0.1"),
            route("Sample Link Local", "198.51.100.0/24", "169.254.1.1"),
            route("aTrustVNIC", "10.0.0.0/8", "10.0.0.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].adapter_name, "aTrustVNIC");
    }

    #[test]
    fn adapter_without_listable_routes_produces_no_group() {
        let adapters = [adapter(
            "aTrustVNIC",
            "aTrust Tunnel",
            true,
            Some(Ipv4Addr::new(172, 16, 0, 2)),
        )];
        let routes = [
            route("aTrustVNIC", "172.16.0.0/24", "0.0.0.0"),
            route("aTrustVNIC", "203.0.113.1/32", "0.0.0.0"),
        ];
        assert!(scan(&adapters, &routes).groups.is_empty());
        assert!(scan(&[], &[]).groups.is_empty());
    }

    #[test]
    fn non_default_routes_without_known_adapter_are_other_and_deduplicated() {
        let routes = [
            route("Hidden VPN", "198.51.100.77/24", "198.51.100.1"),
            route("Hidden VPN", "203.0.113.0/24", "203.0.113.1"),
            route("Hidden VPN", "198.51.100.0/24", "198.51.100.1"),
            route("Hidden VPN", "0.0.0.0/0", "198.51.100.1"),
            route("", "10.0.0.0/8", "10.0.0.1"),
        ];
        let result = scan(&[], &routes);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].adapter_name, "Hidden VPN");
        assert_eq!(result.groups[0].client_kind, SegmentSource::Other);
        assert_eq!(result.groups[0].description, "");
        assert_eq!(
            cidrs(&result.groups[0]),
            ["198.51.100.0/24", "203.0.113.0/24"]
        );
        assert_eq!(result.groups[0].segments[0].source, SegmentSource::Other);
    }

    #[test]
    fn route_only_alias_does_not_invent_signals_for_an_offline_adapter() {
        let adapters = [
            adapter("aTrust old", "Sangfor aTrust VNIC", false, None),
            adapter(
                "aTrust active",
                "aTrust Tunnel",
                true,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
            ),
            adapter("VPN old", "Sample VPN", false, None),
        ];
        let routes = [
            route("aTrust old", "198.51.100.0/24", "198.51.100.1"),
            route("aTrust active", "203.0.113.0/24", "203.0.113.1"),
            route("VPN old", "10.0.0.0/8", "10.0.0.1"),
            route("aTrust active", "198.51.100.0/24", "203.0.113.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(
            result.groups.len(),
            1,
            "离线网卡不产生新组；只有活跃 aTrust 的两条路由"
        );
        assert_eq!(result.groups[0].adapter_name, "aTrust active");
        assert_eq!(
            cidrs(&result.groups[0]),
            ["198.51.100.0/24", "203.0.113.0/24"]
        );
    }

    #[test]
    fn other_route_only_alias_excludes_ineligible_routes() {
        let routes = [
            route("VPN old", "10.0.0.0/8", "10.0.0.1"),
            route("VPN old", "198.51.100.0/24", "0.0.0.0"),
            route("VPN old", "224.0.0.0/4", "10.0.0.1"),
            route("VPN old", "127.0.0.0/8", "10.0.0.1"),
        ];
        let result = scan(&[], &routes);
        assert_eq!(result.groups.len(), 1);
        assert_eq!(result.groups[0].adapter_name, "VPN old");
        assert_eq!(result.groups[0].client_kind, SegmentSource::Other);
        assert_eq!(cidrs(&result.groups[0]), ["10.0.0.0/8"]);

        let vpn_only = [route("VPN old", "10.0.0.0/8", "10.0.0.1")];
        let vpn_only = scan(&[], &vpn_only);
        assert_eq!(vpn_only.groups.len(), 1);
    }

    #[test]
    fn ipv6_destination_is_not_emitted() {
        let adapters = [adapter(
            "aTrustVNIC",
            "aTrust Tunnel",
            true,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
        )];
        let routes = [
            Route {
                interface_alias: "aTrustVNIC".into(),
                destination: "2001:db8::/32".parse().unwrap(),
                next_hop: Ipv4Addr::new(10, 0, 0, 1),
            },
            route("aTrustVNIC", "10.0.0.0/8", "10.0.0.1"),
        ];
        let result = scan(&adapters, &routes);
        assert_eq!(cidrs(&result.groups[0]), ["10.0.0.0/8"]);
    }
}
