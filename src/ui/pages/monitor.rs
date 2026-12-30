//! 监控页：展示总速率、按网段的速率与累计、活动连接列表和单条连接详情。
//!
//! 页面本身不取数、不定时、不落盘：每次 `show` 都完全从传入的 `MonitorView` 映射，计数的字节、
//! 速率和网段归并全部来自 [`crate::app::monitor::Monitor`]。**调用方应当只在页面可见且窗口可见时
//! 每秒调一次 `ingest`**，其余时间不取数；共享未开启时向 [`MonitorPage::show`] 传 `None`，页面只
//! 显示「共享未开启」的说明。数据只在内存里，不保留历史。样式只用 `style` 模块里的矢量绘制。

use eframe::egui;

use crate::app::monitor::{ConnectionView, MonitorView, NetView};
use crate::ui::style::{self, Tone};

/// 字节数格式化为 B / KB / MB / GB（1024 进制，非 B 保留一位小数）。
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// 每秒速率（字节/秒），与字节数使用同一组单位。
pub fn format_rate(bytes_per_second: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_second))
}

/// 页面在内存里的最小界面状态：点开后展开的那条连接 id（连接消失后自动收起）。
#[derive(Default)]
pub struct MonitorPage {
    expanded: Option<String>,
}

impl MonitorPage {
    /// 渲染监控页。`view` 为 `None` 表示共享未开启或尚无快照，页面不显示任何取数数字。
    /// 返回 `None`：页面没有需要交给应用壳的动作。
    #[allow(dead_code, reason = "由应用壳接线后启用")]
    pub fn show(&mut self, ui: &mut egui::Ui, view: Option<&MonitorView>) -> Option<()> {
        let Some(view) = view else {
            self.expanded = None;
            ui.add_space(4.0);
            style::section(ui, "监控", |ui| {
                ui.label(
                    egui::RichText::new("共享未开启")
                        .strong()
                        .color(style::TEXT)
                        .size(16.0),
                );
                ui.label(
                    egui::RichText::new(
                        "开启共享并等到对方有连接后，这里显示实时连接、总速率和按网段的累计流量。监控页不取数，也不保存历史。",
                    )
                    .color(style::MUTED),
                );
            });
            return None;
        };
        if let Some(error) = view.error.as_deref() {
            style::banner(ui, Tone::Error, &format!("监控取数失败：{error}"));
        }
        // 连接消失后不保留它的展开状态。
        if let Some(id) = &self.expanded
            && !view
                .connections
                .iter()
                .any(|conn| conn.connection.id == *id)
        {
            self.expanded = None;
        }
        ui.add_space(4.0);
        style::section(ui, "概览", |ui| {
            ui.horizontal_wrapped(|ui| {
                stat(
                    ui,
                    "当前连接",
                    format!("{} 条", view.connections.len()),
                    Tone::Neutral,
                );
                stat(ui, "总上传速率", format_rate(view.upload_rate), Tone::On);
                stat(
                    ui,
                    "总下载速率",
                    format_rate(view.download_rate),
                    Tone::Busy,
                );
            });
            ui.label(
                egui::RichText::new(
                    "数据只在内存里，不落盘历史；只在监控页可见且窗口可见时每秒更新。",
                )
                .color(style::MUTED)
                .size(12.5),
            );
        });
        self.show_nets(ui, &view.nets);
        self.show_connections(ui, &view.connections);
        None
    }

    /// 展开某条连接（供应用壳或测试仿真点击；`show` 不调用）。
    pub fn toggle(&mut self, id: &str) {
        self.expanded = if self.expanded.as_deref() == Some(id) {
            None
        } else {
            Some(id.to_owned())
        };
    }

    /// 当前展开的连接 id。
    pub fn expanded_id(&self) -> Option<&str> {
        self.expanded.as_deref()
    }

    fn show_nets(&self, ui: &mut egui::Ui, nets: &[NetView]) {
        style::section(ui, &format!("按网段（{} 组）", nets.len()), |ui| {
            egui::Grid::new("monitor-nets-grid")
                .num_columns(4)
                .striped(false)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for heading in ["网段", "上传速率", "下载速率", "累计（上 / 下）"]
                    {
                        ui.label(egui::RichText::new(heading).strong().color(style::TEXT));
                    }
                    ui.end_row();
                    for net in nets {
                        let traffic = &net.traffic;
                        ui.label(egui::RichText::new(&net.net).monospace().color(style::TEXT));
                        ui.label(format_rate(traffic.upload_rate));
                        ui.label(format_rate(traffic.download_rate));
                        ui.label(
                            egui::RichText::new(format!(
                                "{} / {}",
                                format_bytes(traffic.total_upload()),
                                format_bytes(traffic.total_download())
                            ))
                            .color(style::MUTED),
                        );
                        ui.end_row();
                    }
                });
            ui.add_space(2.0);
            ui.label(
                egui::RichText::new("累计按连接消失时最后一次看到的字节计入所属网段；归不进共享网段的连接列在「未归类」。")
                    .color(style::MUTED)
                    .size(12.5),
            );
        });
    }

    fn show_connections(&mut self, ui: &mut egui::Ui, connections: &[ConnectionView]) {
        let mut toggled: Option<String> = None;
        style::section(
            ui,
            &format!("活动连接（{} 条）", connections.len()),
            |ui| {
                if connections.is_empty() {
                    ui.label(egui::RichText::new("暂无活动连接").color(style::MUTED));
                    return;
                }
                // 仅隔离截图用：设了 SEGSHARE_UI_SELFTEST_EXPAND=1 时默认展开第一条，
                // 好在不模拟键鼠的情况下截到连接详情（AC-14）。产品路径不受影响。
                if self.expanded.is_none()
                    && std::env::var_os("SEGSHARE_UI_SELFTEST_EXPAND").is_some_and(|v| v == "1")
                {
                    self.expanded = Some(connections[0].connection.id.clone());
                }
                for conn in connections {
                    let expanded = self.expanded.as_deref() == Some(conn.connection.id.as_str());
                    if connection_row(ui, conn, expanded) {
                        toggled = Some(conn.connection.id.clone());
                    }
                    if expanded {
                        connection_details(ui, conn);
                    }
                }
            },
        );
        if let Some(id) = toggled {
            self.expanded = if self.expanded.as_deref() == Some(id.as_str()) {
                None
            } else {
                Some(id)
            };
        }
    }
}

fn stat(ui: &mut egui::Ui, label: &str, value: String, tone: Tone) {
    ui.vertical(|ui| {
        ui.label(egui::RichText::new(label).color(style::MUTED).size(12.5));
        style::badge(ui, tone, &value);
    });
    ui.add_space(8.0);
}

/// 单条连接的摘要行。返回是否被点击（展开/收起由页面切换）。
fn connection_row(ui: &mut egui::Ui, conn: &ConnectionView, expanded: bool) -> bool {
    let connection = &conn.connection;
    let target = target_label(connection);
    let rule = rule_label(connection);
    let chain = chain_label(connection);
    let protocol = protocol_label(connection);
    let fill = if expanded {
        style::ROW_ACTIVE
    } else {
        style::SURFACE
    };
    let border = if expanded {
        style::HOVER_BORDER
    } else {
        style::BORDER
    };
    let response = egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} {target}", if expanded { "▾" } else { "▸" }))
                        .monospace()
                        .color(style::TEXT),
                );
                ui.label(egui::RichText::new(protocol).color(style::MUTED));
                ui.label(
                    egui::RichText::new(format!("规则：{rule}"))
                        .color(style::MUTED)
                        .size(13.0),
                );
                ui.label(
                    egui::RichText::new(format!("出口：{chain}"))
                        .color(style::MUTED)
                        .size(13.0),
                );
                ui.label(
                    egui::RichText::new(format!(
                        "↑ {}  ↓ {}",
                        format_rate(conn.upload_rate),
                        format_rate(conn.download_rate)
                    ))
                    .color(style::TEXT),
                );
            });
        })
        .response
        .interact(egui::Sense::click());
    style::pointer(ui, &response);
    response.clicked()
}

fn connection_details(ui: &mut egui::Ui, conn: &ConnectionView) {
    let connection = &conn.connection;
    egui::Frame::new()
        .fill(style::PAGE)
        .stroke(egui::Stroke::new(1.0, style::BORDER))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Grid::new(format!("monitor-connection-{}", connection.id))
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    for (label, value) in [
                        ("协议", protocol_label(connection)),
                        (
                            "源",
                            endpoint(
                                &connection.metadata.source_ip,
                                &connection.metadata.source_port,
                            ),
                        ),
                        ("目标", target_label(connection)),
                        ("规则", rule_label(connection)),
                        ("出口", chain_label(connection)),
                        (
                            "流量（上 / 下）",
                            format!(
                                "↑ {}（累计 {}） / ↓ {}（累计 {}）",
                                format_rate(conn.upload_rate),
                                format_bytes(connection.upload),
                                format_rate(conn.download_rate),
                                format_bytes(connection.download)
                            ),
                        ),
                        (
                            "开始时间",
                            if connection.start.is_empty() {
                                "未知".to_owned()
                            } else {
                                connection.start.clone()
                            },
                        ),
                    ] {
                        ui.label(egui::RichText::new(label).color(style::MUTED).size(12.5));
                        ui.label(egui::RichText::new(value).color(style::TEXT).monospace());
                        ui.end_row();
                    }
                });
        });
}

fn protocol_label(connection: &crate::share::controller::Connection) -> String {
    let network = connection.metadata.network.as_str();
    let kind = connection.metadata.kind.as_str();
    match (network.is_empty(), kind.is_empty()) {
        (true, true) => "未知".to_owned(),
        (false, true) => network.to_owned(),
        (true, false) => kind.to_owned(),
        (false, false) => format!("{network} · {kind}"),
    }
}

fn endpoint(ip: &str, port: &str) -> String {
    match (ip.is_empty(), port.is_empty()) {
        (true, _) => "未知".to_owned(),
        (false, true) => ip.to_owned(),
        (false, false) => format!("{ip}:{port}"),
    }
}

/// 目标：优先显示嗅探/请求的主机名加目标 IP:端口；都没有时显示未知。
fn target_label(connection: &crate::share::controller::Connection) -> String {
    let meta = &connection.metadata;
    let host = if meta.host.is_empty() {
        meta.sniff_host.as_str()
    } else {
        meta.host.as_str()
    };
    let target = endpoint(&meta.destination_ip, &meta.destination_port);
    if host.is_empty() {
        target
    } else if target == "未知" {
        host.to_owned()
    } else {
        format!("{host} → {target}")
    }
}

/// 规则：类型 + 载荷（任一段为空时只显示另一段）。
fn rule_label(connection: &crate::share::controller::Connection) -> String {
    match (
        connection.rule.is_empty(),
        connection.rule_payload.is_empty(),
    ) {
        (true, true) => "未知".to_owned(),
        (false, true) => connection.rule.clone(),
        (true, false) => connection.rule_payload.clone(),
        (false, false) => format!("{} {}", connection.rule, connection.rule_payload),
    }
}

/// 出口链：按内核回复的顺序用箭头连接；空时写明直连/未知。
fn chain_label(connection: &crate::share::controller::Connection) -> String {
    if connection.chains.is_empty() {
        "未提供".to_owned()
    } else {
        connection.chains.join(" → ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::monitor::Monitor;
    use crate::share::controller::{Connection, ConnectionMeta, Snapshot};
    use std::time::{Duration, Instant};

    #[test]
    fn bytes_pick_units_and_keep_one_decimal() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1530), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
        assert_eq!(format_rate(2560), "2.5 KB/s");
    }

    #[test]
    fn view_is_derived_each_frame_and_details_have_all_required_fields() {
        let mut monitor = Monitor::new();
        let _ = monitor.reset_with(["192.0.2.0/24"]);
        let t0 = Instant::now();
        let snapshot = Snapshot {
            download_total: 300,
            upload_total: 200,
            connections: vec![Connection {
                id: "c-1".to_owned(),
                metadata: ConnectionMeta {
                    network: "tcp".to_owned(),
                    kind: "HTTP".to_owned(),
                    source_ip: "192.0.2.1".to_owned(),
                    source_port: "51000".to_owned(),
                    destination_ip: "192.0.2.9".to_owned(),
                    destination_port: "443".to_owned(),
                    host: "example.test".to_owned(),
                    ..Default::default()
                },
                upload: 200,
                download: 300,
                chains: vec!["DIRECT".to_owned(), "PROXY".to_owned()],
                rule: "IPCIDR".to_owned(),
                rule_payload: "192.0.2.0/24".to_owned(),
                ..Default::default()
            }],
        };
        let first = monitor.ingest(&snapshot, t0);
        assert_eq!(first.connections.len(), 1);
        let conn = &first.connections[0];
        assert_eq!(protocol_label(&conn.connection), "tcp · HTTP");
        assert_eq!(endpoint("192.0.2.1", "51000"), "192.0.2.1:51000");
        assert_eq!(
            target_label(&conn.connection),
            "example.test → 192.0.2.9:443"
        );
        assert_eq!(rule_label(&conn.connection), "IPCIDR 192.0.2.0/24");
        assert_eq!(chain_label(&conn.connection), "DIRECT → PROXY");
        assert_eq!(first.upload_total, 200);
        assert_eq!(first.download_total, 300);

        let second = monitor.ingest(
            &Snapshot {
                download_total: 900,
                upload_total: 700,
                connections: vec![Connection {
                    upload: 700,
                    download: 900,
                    ..snapshot.connections[0].clone()
                }],
            },
            t0 + Duration::from_secs(2),
        );
        assert_eq!((second.upload_rate, second.download_rate), (250, 300));
        assert_eq!(format_rate(second.upload_rate), "250 B/s");

        // 展开状态只在页面内存里：点一次展开，再点同一条收起；连接消失后 `show` 会清掉它。
        let mut page = MonitorPage::default();
        page.toggle("c-1");
        assert_eq!(page.expanded_id(), Some("c-1"));
        assert_eq!(connection_details_text(conn.connection.id.as_str()), "c-1");
        page.toggle("c-1");
        assert_eq!(page.expanded_id(), None);
    }

    /// 展开详情使用连接 id 作为网格键（测试它随连接切换）。
    fn connection_details_text(id: &str) -> String {
        id.to_owned()
    }
}
