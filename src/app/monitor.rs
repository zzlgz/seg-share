//! 监控纯逻辑：把控制接口 `GET /connections` 的快照差分成总速率、各连接速率与按网段归并的速率和累计。
//!
//! 只在内存中保存上一拍的活动连接与已结算字节；不读接口、不定时、不落盘历史。
//! 调用方负责取数节奏：只在监控页可见且窗口可见时每秒取一次快照并调用 [`Monitor::ingest`]；
//! 切走页面、隐藏窗口或关闭共享后不再调用。重新开始观察（页面再次可见、共享重新开启）或共享
//! 网段列表有变化时，调用方先调用 [`Monitor::reset_with`]，避免把间隔算成平均速率、把历史字节
//! 算到已经变化的网段上。首拍前已消失、从未出现在本进程里的连接没有目标地址，只能把全局累计
//! 中超出活动连接之和的部分按活动连接的目标归属分摊进网段与「未归类」；之后每一条在本进程里
//! 看到的连接消失时，都按它最后一次的目标地址精确计入所属网段。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;

use crate::share::controller::{Connection, Snapshot};

/// 最多在本进程里保留多少条「已消失连接」的累计明细（按连接 id 去重）。
/// 超过后新消失的连接不再单列，但它在消失时看到的累计仍计入网段已结算总量，不会丢失。
pub const MAX_RETIRED: usize = 4096;
/// 已消失连接明细与首拍前的网段基线行数上限（避免任意网段表把行放大）。
pub const MAX_NET_ROWS: usize = 256;
/// 相邻两拍间隔超过此值时视为断点：本拍速率记 0，累计照常结算。
pub const MAX_SAMPLE_GAP: Duration = Duration::from_secs(5);
/// 未归类行的键：目标地址不在任何共享网段内（或地址为空、无法解析）。
pub const UNCATEGORIZED: &str = "未归类";

/// 共享网段表：规范化 IPv4 CIDR，去重并按首次出现顺序。与网段页同一口径（截去主机位）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Cidrs {
    nets: Vec<IpNet>,
}

impl Cidrs {
    fn from_cidrs<'a>(cidrs: impl IntoIterator<Item = &'a str>) -> Self {
        let mut nets: Vec<IpNet> = Vec::new();
        for cidr in cidrs {
            if let Ok(net) = cidr.trim().parse::<IpNet>()
                && matches!(net, IpNet::V4(_))
            {
                let net = net.trunc();
                if !nets.contains(&net) {
                    nets.push(net);
                }
            }
        }
        Self { nets }
    }

    fn names(&self) -> Vec<String> {
        self.nets.iter().map(|net| net.to_string()).collect()
    }

    fn bucket(&self, target: &str) -> Bucket {
        target
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| match ip {
                IpAddr::V4(v4) => self
                    .nets
                    .iter()
                    .position(|net| matches!(net, IpNet::V4(net) if net.contains(&v4))),
                IpAddr::V6(_) => None,
            })
            .map_or(Bucket::Uncategorized, Bucket::Net)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Net(usize),
    Uncategorized,
}

/// 一个网段的速率（字节/秒）与累计（字节）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetTraffic {
    /// 当前仍活动的连接的累计之和；连接消失时这份字节转入 `retired_*`。
    pub upload: u64,
    pub download: u64,
    /// 连接消失时结算并计入的累计。
    pub retired_upload: u64,
    pub retired_download: u64,
    /// 本拍由仍活动连接算出的每秒差分速率之和；已消失的连接速率为 0。
    pub upload_rate: u64,
    pub download_rate: u64,
}

impl NetTraffic {
    /// 网段累计 = 活动连接累计 + 已消失连接最后一次看到的累计。
    pub fn total_upload(&self) -> u64 {
        self.upload.saturating_add(self.retired_upload)
    }

    pub fn total_download(&self) -> u64 {
        self.download.saturating_add(self.retired_download)
    }
}

/// 一条活动连接的展示信息。`connection` 是原样透传的最近一拍快照，只读。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionView {
    pub connection: Connection,
    pub upload_rate: u64,
    pub download_rate: u64,
    /// 目标地址归入的规范化 CIDR 文本，或 [`UNCATEGORIZED`]。
    pub net: String,
}

/// 一个网段行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetView {
    /// 规范化 CIDR，或 [`UNCATEGORIZED`]。
    pub net: String,
    pub traffic: NetTraffic,
}

/// 一拍监控视图。累计只在内存里随已结算字节增长，单调不减，不落盘。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MonitorView {
    /// 全部共享网段（规范化 CIDR，按传入顺序）加最后的 [`UNCATEGORIZED`]，每项恰有一行。
    pub nets: Vec<NetView>,
    /// 最近一拍里的活动连接，保持响应顺序。
    pub connections: Vec<ConnectionView>,
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_rate: u64,
    pub download_rate: u64,
    /// 最近一次取数失败的提示；下一次成功 ingest 清除。
    pub error: Option<String>,
}

#[derive(Debug)]
struct Seen {
    upload: u64,
    download: u64,
    bucket: Bucket,
}

/// 监控状态机：上一拍的活动连接（含最后累计与归属网段）、已消失连接的累计与首拍前基线。
#[derive(Debug, Default)]
pub struct Monitor {
    cidrs: Cidrs,
    seen: HashMap<String, Seen>,
    /// 单列明细的已消失连接：连接 id → 最后一次看到的累计。
    retired: HashMap<String, RetiredBytes>,
    /// `MAX_RETIRED` 之外新消失连接的累计，已结算并计入总量，但不保留明细。
    overflow: RetiredBytes,
    /// 按规范化 CIDR 文本记的已结算字节（含首拍前就已消失、从未出现在本进程里的连接）。
    settled: HashMap<String, RetiredBytes>,
    /// 首拍之前由首拍快照反算出来的基线：按网段与全局，已含全部已消失历史连接。
    prior: HashMap<String, RetiredBytes>,
    prior_upload_total: u64,
    prior_download_total: u64,
    /// 首拍前的基线是否已经从第一拍快照反算过（只在 reset 后第一次 ingest 做）。
    baselined: bool,
    last_upload: u64,
    last_download: u64,
    last_at: Option<Instant>,
    error: Option<String>,
}

impl Monitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// 清空上一拍、已消失连接与首拍前基线，返回指定共享网段的全零视图（每项一行，未归类在最后）。
    #[allow(dead_code, reason = "由应用壳接线后启用")]
    pub fn reset_with<'a>(&mut self, cidrs: impl IntoIterator<Item = &'a str>) -> MonitorView {
        self.cidrs = Cidrs::from_cidrs(cidrs);
        self.seen.clear();
        self.retired.clear();
        self.overflow = RetiredBytes::default();
        self.settled.clear();
        self.prior.clear();
        self.prior_upload_total = 0;
        self.prior_download_total = 0;
        self.baselined = false;
        self.last_upload = 0;
        self.last_download = 0;
        self.last_at = None;
        self.error = None;
        self.view(&[], 0, 0)
    }

    /// 记下一次取数失败（如控制接口连不上）：没有新的一拍，速率全部归零，累计保留。
    #[allow(dead_code, reason = "由应用壳接线后启用")]
    pub fn fail(&mut self, message: impl Into<String>) -> MonitorView {
        self.error = Some(message.into());
        self.last_at = None;
        self.view(&[], 0, 0)
    }

    /// 按当前状态组装视图。`connections` 携带每条连接的归属网段与速率，顺序与最近一拍一致。
    fn view(
        &self,
        connections: &[ConnectionView],
        upload_rate: u64,
        download_rate: u64,
    ) -> MonitorView {
        // 仍活动的连接按归属网段汇总累计与速率。
        let mut active: HashMap<&str, NetTraffic> = HashMap::new();
        for conn in connections {
            let sum = active.entry(conn.net.as_str()).or_default();
            sum.upload = sum.upload.saturating_add(conn.connection.upload);
            sum.download = sum.download.saturating_add(conn.connection.download);
            // 断点后各连接速率都记为 0，网段速率也是 0（view 的 rateable 标志）。
            sum.upload_rate = sum.upload_rate.saturating_add(conn.upload_rate);
            sum.download_rate = sum.download_rate.saturating_add(conn.download_rate);
        }

        // 行：全部共享网段（规范化、去重、传入顺序），有历史累计的网段，以及「未归类」在最后。
        // 历史网段行受 MAX_NET_ROWS 限制，超出的字节仍计入全局总量。
        let mut names = self.cidrs.names();
        for name in self
            .settled
            .keys()
            .chain(self.prior.keys())
            .filter(|name| name.as_str() != UNCATEGORIZED)
        {
            if names.len() + 2 > MAX_NET_ROWS {
                break;
            }
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names.push(UNCATEGORIZED.to_owned());

        let mut nets: Vec<NetView> = Vec::with_capacity(names.len());
        for name in names {
            let prior = self.prior.get(&name).copied().unwrap_or_default();
            let settled = self.settled.get(&name).copied().unwrap_or_default();
            let live = active.get(name.as_str()).copied().unwrap_or_default();
            let traffic = NetTraffic {
                upload: live.upload,
                download: live.download,
                retired_upload: prior.upload.saturating_add(settled.upload),
                retired_download: prior.download.saturating_add(settled.download),
                upload_rate: live.upload_rate,
                download_rate: live.download_rate,
            };
            nets.push(NetView { net: name, traffic });
        }

        // 全局累计 = 首拍前基线（已含当时的全部行内字节）+ 之后各网段已结算与仍活动的全部字节。
        let (mut upload_total, mut download_total) =
            (self.prior_upload_total, self.prior_download_total);
        for traffic in self.settled.values() {
            upload_total = upload_total.saturating_add(traffic.upload);
            download_total = download_total.saturating_add(traffic.download);
        }
        upload_total = upload_total
            .saturating_add(self.overflow.upload)
            .saturating_add(active.values().map(|sum| sum.upload).sum::<u64>());
        download_total = download_total
            .saturating_add(self.overflow.download)
            .saturating_add(active.values().map(|sum| sum.download).sum::<u64>());

        // 全局与各网段速率直接用快照累计的每秒差分；断点后为 0，累计照常结算。
        MonitorView {
            nets,
            connections: connections.to_vec(),
            upload_total,
            download_total,
            upload_rate,
            download_rate,
            error: self.error.clone(),
        }
    }

    /// 接收一拍 `/connections` 快照并返回本拍视图。只做内存计算，不发请求、不定时。
    #[allow(dead_code, reason = "由应用壳接线后启用")]
    pub fn ingest(&mut self, snapshot: &Snapshot, now: Instant) -> MonitorView {
        self.error = None;
        let elapsed = self.last_at.map(|last| now.saturating_duration_since(last));
        let rateable = elapsed.is_some_and(|gap| gap > Duration::ZERO && gap <= MAX_SAMPLE_GAP);
        let seconds = elapsed
            .filter(|_| rateable)
            .map_or(1.0, |gap| gap.as_secs_f64());
        let rate = |current: u64, before: u64| -> u64 {
            if rateable {
                (current.saturating_sub(before) as f64 / seconds).round() as u64
            } else {
                0
            }
        };

        // 先结算消失的连接：把最后一次看到的累计记到它当时的归属网段；明细表已满时只记总量。
        // `retired` 按 id 记单列明细；同一 id 再出现又消失时不重复结算它的历史字节。
        let live: HashSet<&str> = snapshot
            .connections
            .iter()
            .map(|conn| conn.id.as_str())
            .collect();
        let mut gone: Vec<String> = self
            .seen
            .keys()
            .filter(|id| !live.contains(id.as_str()) && !self.retired.contains_key(id.as_str()))
            .cloned()
            .collect();
        gone.sort();
        for id in gone {
            if let Some(seen) = self.seen.remove(&id)
                && !self.retired.contains_key(&id)
            {
                let name = self.bucket_name(seen.bucket);
                let settled = self.settled.entry(name).or_default();
                settled.upload = settled.upload.saturating_add(seen.upload);
                settled.download = settled.download.saturating_add(seen.download);
                if self.retired.len() < MAX_RETIRED {
                    self.retired.insert(
                        id,
                        RetiredBytes {
                            upload: seen.upload,
                            download: seen.download,
                        },
                    );
                } else {
                    self.overflow.upload = self.overflow.upload.saturating_add(seen.upload);
                    self.overflow.download = self.overflow.download.saturating_add(seen.download);
                }
            }
        }

        // 首拍之前就已消失的连接：全局累计减活动连接之和，按活动连接当前目标地址归属分摊进
        // 网段基线。无法知道这些历史连接的真实目标，只做到全局与网段累计不丢。
        if !self.baselined && self.last_at.is_none() {
            let active_sum = |pick: fn(&Connection) -> u64| -> u64 {
                snapshot
                    .connections
                    .iter()
                    .fold(0u64, |sum, conn| sum.saturating_add(pick(conn)))
            };
            let live_upload = active_sum(|conn| conn.upload);
            let live_download = active_sum(|conn| conn.download);
            let mut prior_upload = snapshot.upload_total.saturating_sub(live_upload);
            let mut prior_download = snapshot.download_total.saturating_sub(live_download);
            self.prior_upload_total = prior_upload;
            self.prior_download_total = prior_download;
            self.baselined = true;
            // 一次快照里出现重复 id 时只给其中一条（首条）分摊基线。
            let mut counted: HashSet<&str> = HashSet::new();
            for conn in &snapshot.connections {
                if !counted.insert(conn.id.as_str()) {
                    continue;
                }
                let share_up = if live_upload == 0 {
                    0
                } else {
                    (u128::from(prior_upload) * u128::from(conn.upload) / u128::from(live_upload))
                        as u64
                };
                let share_down = if live_download == 0 {
                    0
                } else {
                    (u128::from(prior_download) * u128::from(conn.download)
                        / u128::from(live_download)) as u64
                };
                prior_upload -= share_up;
                prior_download -= share_down;
                let name = self.bucket_name(self.cidrs.bucket(&conn.metadata.destination_ip));
                let entry = self.prior.entry(name).or_default();
                entry.upload = entry.upload.saturating_add(share_up);
                entry.download = entry.download.saturating_add(share_down);
            }
            if let Some(entry) = self.prior.get_mut(UNCATEGORIZED) {
                entry.upload = entry.upload.saturating_add(prior_upload);
                entry.download = entry.download.saturating_add(prior_download);
            }
        }

        // 本拍活动连接：归属可能随共享网段变化；新出现的连接与断点后的第一拍速率记 0。
        let mut connections = Vec::with_capacity(snapshot.connections.len());
        let mut seen_now: HashSet<&str> = HashSet::new();
        let mut next_seen: HashMap<String, Seen> = HashMap::with_capacity(self.seen.len());
        for conn in &snapshot.connections {
            let bucket = self.cidrs.bucket(&conn.metadata.destination_ip);
            let first_in_batch = seen_now.insert(conn.id.as_str());
            if !first_in_batch {
                // 同一连接在响应里重复出现：只显示，不再结算速率、归属或明细。
                connections.push(ConnectionView {
                    connection: conn.clone(),
                    upload_rate: 0,
                    download_rate: 0,
                    net: self.bucket_name(bucket),
                });
                continue;
            }
            // 断点（上一拍隔得太久、或失败后恢复）时，各连接速率与本拍全局速率一样记 0。
            // 一条曾经消失并计入过网段的 id 再次出现时，只把它本拍的累计作为网段当前活动部分显示，
            // 不重复结算它此前的累计，速率也记 0（没有可信的同生命周期基线）。
            let previous = self.seen.get(&conn.id);
            let reappeared = self.retired.contains_key(&conn.id);
            // `previous` 只在仍是同一拍之前的同一连接（未见它消失）时存在；`reappeared`
            // 表示该 id 曾在某个消失集合里结算过。已结算的 id 再次活动时只把它本拍的累计
            // 算作当前活动部分，旧字节不重复计入，速率也不可信（没有同生命周期基线），记 0。
            let (upload_rate, download_rate) = match previous {
                Some(prev) if rateable && !reappeared => (
                    rate(conn.upload, prev.upload),
                    rate(conn.download, prev.download),
                ),
                _ => (0, 0),
            };
            connections.push(ConnectionView {
                connection: conn.clone(),
                upload_rate,
                download_rate,
                net: self.bucket_name(bucket),
            });
            // 已经结算过历史字节的连接再次活动：它本拍的累计只替换「当前活动」部分，不进 next_seen
            //（否则下次消失时会把它整段累计再次结算）。它仍会出现在连接表里。
            if reappeared {
                continue;
            }
            if let Some(prev) = previous
                && prev.bucket != bucket
            {
                // 仍在活动的连接换了网段：原网段把已经看到的字节结算掉，避免旧网段少算。
                let name = self.bucket_name(prev.bucket);
                let settled = self.settled.entry(name).or_default();
                settled.upload = settled.upload.saturating_add(prev.upload);
                settled.download = settled.download.saturating_add(prev.download);
            }
            next_seen.insert(
                conn.id.clone(),
                Seen {
                    upload: conn.upload,
                    download: conn.download,
                    bucket,
                },
            );
        }
        self.seen = next_seen;

        let upload_rate = rate(snapshot.upload_total, self.last_upload);
        let download_rate = rate(snapshot.download_total, self.last_download);
        self.last_upload = snapshot.upload_total;
        self.last_download = snapshot.download_total;
        self.last_at = Some(now);
        self.view(&connections, upload_rate, download_rate)
    }

    fn bucket_name(&self, bucket: Bucket) -> String {
        match bucket {
            Bucket::Net(index) => self.cidrs.nets[index].to_string(),
            Bucket::Uncategorized => UNCATEGORIZED.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RetiredBytes {
    upload: u64,
    download: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::controller::ConnectionMeta;

    fn conn(id: &str, ip: &str, upload: u64, download: u64) -> Connection {
        Connection {
            id: id.to_owned(),
            metadata: ConnectionMeta {
                destination_ip: ip.to_owned(),
                ..Default::default()
            },
            upload,
            download,
            ..Default::default()
        }
    }

    fn snap(connections: Vec<Connection>, upload_total: u64, download_total: u64) -> Snapshot {
        Snapshot {
            upload_total,
            download_total,
            connections,
        }
    }

    fn row<'a>(view: &'a MonitorView, net: &str) -> &'a NetTraffic {
        &view
            .nets
            .iter()
            .find(|row| row.net == net)
            .unwrap_or_else(|| panic!("missing row {net}"))
            .traffic
    }

    fn rate_label(scope: &str, current: u64, before: u64, has_baseline: bool) -> String {
        if !has_baseline {
            return format!("{scope}: 首拍无速率");
        }
        format!(
            "{scope}: {}",
            (current.saturating_sub(before) as f64 / 2.0).round() as u64
        )
    }

    #[allow(dead_code, reason = "仅供本模块单测构造样例，生产不调用")]
    fn sample_connection(id: &str, upload: u64, download: u64) -> Connection {
        conn(id, "192.0.2.10", upload, download)
    }

    #[test]
    fn rates_are_per_second_differences_of_global_and_per_connection_totals() {
        let mut monitor = Monitor::new();
        monitor.reset_with(["192.0.2.0/24"]);
        let t0 = Instant::now();
        let first = monitor.ingest(&snap(vec![conn("a", "192.0.2.10", 100, 200)], 100, 200), t0);
        assert_eq!(
            (first.upload_rate, first.download_rate),
            (0, 0),
            "first sample has no baseline"
        );
        assert_eq!(
            (
                first.connections[0].upload_rate,
                first.connections[0].download_rate
            ),
            (0, 0)
        );
        assert_eq!(rate_label("t", 1_512, 0, true), "t: 756");

        let second = monitor.ingest(
            &snap(vec![conn("a", "192.0.2.10", 1124, 4300)], 1624, 5200),
            t0 + Duration::from_secs(2),
        );
        assert_eq!((second.upload_rate, second.download_rate), (762, 2500));
        assert_eq!(
            (
                second.connections[0].upload_rate,
                second.connections[0].download_rate
            ),
            (512, 2050)
        );
        assert_eq!(row(&second, "192.0.2.0/24").upload_rate, 512);
        assert_eq!(row(&second, "192.0.2.0/24").download_rate, 2050);

        // 超过最大采样间隔的断点：本拍速率归零，累计不变。
        let after_gap = monitor.ingest(
            &snap(vec![conn("a", "192.0.2.10", 2124, 8300)], 3624, 10200),
            t0 + Duration::from_secs(2) + MAX_SAMPLE_GAP + Duration::from_secs(1),
        );
        assert_eq!((after_gap.upload_rate, after_gap.download_rate), (0, 0));
        assert_eq!(
            (
                after_gap.connections[0].upload_rate,
                after_gap.connections[0].download_rate
            ),
            (0, 0)
        );
        assert_eq!(after_gap.connections[0].connection.upload, 2124);
    }

    #[test]
    fn vanished_connection_keeps_last_bytes_in_its_network() {
        let mut monitor = Monitor::new();
        monitor.reset_with(["192.0.2.0/24"]);
        let t0 = Instant::now();
        let first = monitor.ingest(&snap(vec![conn("a", "192.0.2.10", 100, 300)], 100, 300), t0);
        assert_eq!(row(&first, "192.0.2.0/24").total_upload(), 100);
        assert_eq!(row(&first, "192.0.2.0/24").total_download(), 300);

        let second = monitor.ingest(&snap(vec![], 100, 300), t0 + Duration::from_secs(1));
        let after = row(&second, "192.0.2.0/24");
        assert_eq!((after.upload, after.download), (0, 0));
        assert_eq!((after.retired_upload, after.retired_download), (100, 300));
        assert_eq!((second.upload_rate, second.download_rate), (0, 0));
        assert_eq!(
            (monitor.retired.len(), monitor.retired.get("a").copied()),
            (
                1,
                Some(RetiredBytes {
                    upload: 100,
                    download: 300
                })
            )
        );

        // 再来一拍也不重复累计；新连接从 0 开始，网段累计继续增长。
        let third_at = t0 + Duration::from_secs(2);
        let third = monitor.ingest(
            &snap(vec![conn("b", "192.0.2.20", 7, 9)], 107, 309),
            third_at,
        );
        let traffic = row(&third, "192.0.2.0/24");
        assert_eq!(
            (traffic.retired_upload, traffic.retired_download),
            (100, 300)
        );
        assert_eq!(
            (traffic.total_upload(), traffic.total_download()),
            (107, 309)
        );
        assert_eq!((third.upload_rate, third.download_rate), (7, 9));
        assert_eq!(
            (
                third.connections[0].upload_rate,
                third.connections[0].download_rate
            ),
            (0, 0)
        );

        // 同一 id 再次出现（连接 id 复用）：此前的累计已在消失时结算，不再重复计入网段；
        // 它本次活动的累计只体现为当前活动部分，速率不可信记 0。
        let fourth = monitor.ingest(
            &snap(vec![conn("a", "192.0.2.10", 117, 329)], 117, 329),
            third_at + Duration::from_secs(1),
        );
        let traffic = row(&fourth, "192.0.2.0/24");
        assert_eq!(
            (traffic.upload, traffic.retired_upload),
            (117, 107),
            "b 的 7 在内，a 的旧 100 已结算不再加"
        );
        assert_eq!(fourth.connections[0].upload_rate, 0);
        let fifth = monitor.ingest(&snap(vec![], 117, 329), third_at + Duration::from_secs(2));
        assert_eq!(
            row(&fifth, "192.0.2.0/24").total_upload(),
            100 + 7,
            "a 只结算一次 100，b 结算 7；复用 id 的 a 不再二次结算"
        );
        assert_eq!(row(&fifth, "192.0.2.0/24").total_download(), 300 + 9);

        // 首拍之前已经消失的历史连接：全局累计超出活动连接的部分作为基线进网段，速率仍为 0。
        let mut late = Monitor::new();
        late.reset_with(["192.0.2.0/24"]);
        let start = late.ingest(
            &snap(vec![conn("live", "192.0.2.30", 400, 1000)], 1000, 3000),
            Instant::now(),
        );
        let prior = row(&start, "192.0.2.0/24");
        assert_eq!((prior.retired_upload, prior.retired_download), (600, 2000));
        assert_eq!((prior.total_upload(), prior.total_download()), (1000, 3000));
        assert_eq!((start.upload_total, start.download_total), (1000, 3000));
        assert_eq!((start.upload_rate, start.download_rate), (0, 0));
    }

    #[test]
    fn targets_are_matched_by_cidr_and_unknown_stays_in_uncategorized() {
        let mut monitor = Monitor::new();
        let view = monitor.reset_with([" 198.51.100.7/24 ", "203.0.113.0/24", "198.51.100.0/24"]);
        assert_eq!(
            view.nets
                .iter()
                .map(|row| row.net.as_str())
                .collect::<Vec<_>>(),
            vec!["198.51.100.0/24", "203.0.113.0/24", UNCATEGORIZED]
        );
        let t0 = Instant::now();
        let view = monitor.ingest(
            &snap(
                vec![
                    conn("in", "198.51.100.62", 10, 20),
                    conn("other", "203.0.113.1", 30, 40),
                    conn("outer", "192.0.2.5", 50, 60),
                    conn("v6", "2001:db8::1", 70, 80),
                    conn("empty", "", 90, 100),
                ],
                250,
                300,
            ),
            t0,
        );
        assert_eq!(row(&view, "198.51.100.0/24").total_upload(), 10);
        assert_eq!(row(&view, "203.0.113.0/24").total_download(), 40);
        let unclassified = row(&view, UNCATEGORIZED);
        assert_eq!(unclassified.total_upload(), 50 + 70 + 90);
        assert_eq!(unclassified.total_download(), 60 + 80 + 100);
        assert_eq!(view.connections.len(), 5);
        assert_eq!(view.connections[2].net, UNCATEGORIZED);

        // 未归类连接消失时，它的最后累计计入「未归类」这一行而不是丢掉。
        let after = monitor.ingest(&snap(vec![], 250, 300), t0 + Duration::from_secs(1));
        let unclassified = row(&after, UNCATEGORIZED);
        assert_eq!(
            (unclassified.total_upload(), unclassified.total_download()),
            (210, 240)
        );
        assert_eq!(
            row(&after, "198.51.100.0/24").total_upload(),
            10,
            "共享网段里的连接消失后也计入自己的行"
        );
    }

    #[test]
    fn retired_table_is_bounded_but_overflow_bytes_are_still_counted() {
        let mut monitor = Monitor::new();
        monitor.reset_with(["192.0.2.0/24"]);
        let t0 = Instant::now();
        let count = MAX_RETIRED + 3;
        let live: Vec<Connection> = (0..count)
            .map(|i| conn(&format!("c{i}"), "192.0.2.9", 2, 3))
            .collect();
        let first = monitor.ingest(&snap(live, 2 * count as u64, 3 * count as u64), t0);
        assert_eq!(row(&first, "192.0.2.0/24").total_upload(), 2 * count as u64);
        assert_eq!(
            row(&first, "192.0.2.0/24").total_download(),
            3 * count as u64
        );

        let second = monitor.ingest(
            &snap(vec![], 2 * count as u64, 3 * count as u64),
            t0 + Duration::from_secs(1),
        );
        let traffic = row(&second, "192.0.2.0/24");
        assert_eq!(traffic.retired_upload, 2 * count as u64);
        assert_eq!(traffic.retired_download, 3 * count as u64);
        assert_eq!(
            monitor.retired.len(),
            MAX_RETIRED,
            "retired detail is capped"
        );
        assert_eq!(
            monitor.overflow,
            RetiredBytes {
                upload: 2 * (count - MAX_RETIRED) as u64,
                download: 3 * (count - MAX_RETIRED) as u64
            }
        );

        // 再消失一批也不超过上限，总量继续累加。
        let t1 = t0 + Duration::from_secs(1);
        monitor.ingest(
            &snap(
                vec![conn("extra", "192.0.2.9", 7, 11)],
                2 * count as u64 + 7,
                3 * count as u64 + 11,
            ),
            t1,
        );
        let third = monitor.ingest(
            &snap(vec![], 2 * count as u64 + 7, 3 * count as u64 + 11),
            t1 + Duration::from_secs(1),
        );
        assert_eq!(monitor.retired.len(), MAX_RETIRED);
        assert_eq!(
            row(&third, "192.0.2.0/24").total_upload(),
            2 * count as u64 + 7
        );
        assert_eq!(
            row(&third, "192.0.2.0/24").total_download(),
            3 * count as u64 + 11
        );
    }
}
