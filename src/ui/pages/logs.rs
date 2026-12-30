//! 日志页：把服务快照里内存保留的最近一千条流水映射成列表，按类别筛选，产生导出动作。
//!
//! 页面本身不读文件、不写文件、不落盘：数据全部来自 `ServiceSnapshot::logs`（由日志 `Sink`
//! 的内存环提供，旧到新、最多 1000 条）。「导出日志」只产生 `Action::ExportLogs(PathBuf)`，
//! 由应用壳调用 `AppService::export_logs` 落盘到调用方选定的新路径；页面不碰凭据、密钥或令牌。

use std::path::PathBuf;

use eframe::egui;

use crate::app::ServiceSnapshot;
use crate::log::{Entry, EventKind};
use crate::ui::style::{self, Tone};

/// 日志页给出的动作，交给应用壳处理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// 请求导出日志到界面选定的目标路径（不得覆盖已有文件）。
    ExportLogs(PathBuf),
}

/// 页面内的筛选类别。`All` 显示全部；其余按 [`EventKind`] 匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    All,
    Started,
    Stopped,
    SegmentsChanged,
    TokenReset,
    RulesFetched,
    Error,
}

impl Category {
    /// 全部筛选项，顺序固定：全部、开启、关闭、网段变更、令牌重置、规则拉取、错误。
    pub const ALL: [Category; 7] = [
        Category::All,
        Category::Started,
        Category::Stopped,
        Category::SegmentsChanged,
        Category::TokenReset,
        Category::RulesFetched,
        Category::Error,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Started => "开启",
            Self::Stopped => "关闭",
            Self::SegmentsChanged => "网段变更",
            Self::TokenReset => "令牌重置",
            Self::RulesFetched => "规则拉取",
            Self::Error => "错误",
        }
    }

    pub fn matches(self, kind: EventKind) -> bool {
        match self {
            Self::All => true,
            Self::Started => kind == EventKind::Started,
            Self::Stopped => kind == EventKind::Stopped,
            Self::SegmentsChanged => kind == EventKind::SegmentsChanged,
            Self::TokenReset => kind == EventKind::TokenReset,
            Self::RulesFetched => kind == EventKind::RulesFetched,
            Self::Error => kind == EventKind::Error,
        }
    }
}

/// 一条流水映射成的展示行：日期与时刻分开，类别带色调徽标。
pub fn category_tone(kind: EventKind) -> Tone {
    match kind {
        EventKind::Started => Tone::On,
        EventKind::Stopped => Tone::Off,
        EventKind::SegmentsChanged => Tone::Busy,
        EventKind::TokenReset | EventKind::KeyReset => Tone::Warn,
        EventKind::RulesFetched => Tone::Neutral,
        EventKind::Error => Tone::Error,
        EventKind::Exited | EventKind::ProfileFetched => Tone::Neutral,
    }
}

/// 过滤后的行下标（保持旧到新顺序）。计数口径与列表一致。
pub fn visible_indexes(logs: &[Entry], category: Category) -> Vec<usize> {
    logs.iter()
        .enumerate()
        .filter(|(_, entry)| category.matches(entry.kind))
        .map(|(index, _)| index)
        .collect()
}

/// 页面只在内存里的显示状态：当前类别筛选。每次 `show` 都重新从快照取列表。
#[derive(Default)]
pub struct LogsPage {
    category: Option<Category>,
}

impl LogsPage {
    /// 渲染日志页。`export_dir` 是应用壳准备好的导出目标目录（通常是系统默认下载目录），
    /// `export_name` 是本次建议的文件名（如由应用壳带上时间）。点击「导出日志」时返回
    /// `Action::ExportLogs(export_dir.join(export_name))`。`export_enabled` 为 `false` 时按钮置灰
    /// （例如没有日志可导出或上一次导出仍在进行）。页面不发文件请求，不启动导出。
    #[allow(dead_code, reason = "由应用壳接线后启用")]
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &ServiceSnapshot,
        export_dir: Option<&std::path::Path>,
        export_name: &str,
        export_enabled: bool,
    ) -> Option<Action> {
        let category = self.category.unwrap_or(Category::All);
        ui.add_space(4.0);
        style::banner(ui, Tone::On, "日志里不包含密钥、令牌和一键导入链接。");
        ui.add_space(4.0);
        let mut requested: Option<Action> = None;
        style::section(ui, "流水日志", |ui| {
            ui.label(
                egui::RichText::new(format!(
                    "内存保留最近 {} 条以内（旧到新），只读。",
                    crate::log::MEMORY_CAP
                ))
                .color(style::MUTED)
                .size(12.5),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                for option in Category::ALL {
                    let count = visible_indexes(&snapshot.logs, option).len();
                    let selected = category == option;
                    let label = option.label();
                    let response = ui.selectable_label(selected, format!("{label} {count}"));
                    style::button_pointer(ui, &response);
                    if response.clicked() && !selected {
                        self.category = Some(option);
                    }
                }
                let export_ready = export_enabled
                    && export_dir.is_some()
                    && !export_name.is_empty()
                    && !snapshot.logs.is_empty();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(export_ready, |ui| {
                        if style::button(ui, "导出日志", style::ButtonKind::Primary).clicked()
                            && let Some(dir) = export_dir
                        {
                            requested = Some(Action::ExportLogs(dir.join(export_name)));
                        }
                    });
                });
            });
            ui.add_space(2.0);
            let selected = self.category.unwrap_or(Category::All);
            let visible = visible_indexes(&snapshot.logs, selected);
            egui::ScrollArea::vertical()
                .id_salt("logs-scroll")
                .auto_shrink([false, false])
                .content_margin(egui::Margin::same(7))
                .max_height(ui.available_height().max(200.0))
                .show(ui, |ui| {
                    if snapshot.logs.is_empty() {
                        style::section(ui, "当前没有日志", |ui| {
                            ui.label(
                                egui::RichText::new(
                                    "开启共享、修改网段或发生错误后，这里会出现相应记录。",
                                )
                                .color(style::MUTED),
                            );
                        });
                    } else if visible.is_empty() {
                        ui.label(
                            egui::RichText::new(format!(
                                "没有「{}」类别的记录。",
                                selected.label()
                            ))
                            .color(style::MUTED),
                        );
                    }
                    for index in visible {
                        if let Some(entry) = snapshot.logs.get(index) {
                            show_entry(ui, entry);
                        }
                    }
                });
        });
        requested
    }
}

fn show_entry(ui: &mut egui::Ui, entry: &Entry) {
    egui::Frame::new()
        .fill(style::SURFACE)
        .stroke(egui::Stroke::new(1.0, style::BORDER))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} {}", entry.date, entry.time))
                        .monospace()
                        .color(style::MUTED),
                );
                style::badge(ui, category_tone(entry.kind), entry.kind.label());
                ui.add(
                    egui::Label::new(egui::RichText::new(&entry.message).color(style::TEXT)).wrap(),
                );
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: EventKind, message: &str) -> Entry {
        Entry {
            date: "2026-01-02".to_owned(),
            time: "03:04:05".to_owned(),
            kind,
            message: message.to_owned(),
        }
    }

    #[test]
    fn categories_filter_only_the_list_and_counts_match_the_rows() {
        let logs = vec![
            entry(EventKind::Started, "已开启"),
            entry(EventKind::Stopped, "已关闭"),
            entry(EventKind::SegmentsChanged, "网段有变"),
            entry(EventKind::TokenReset, "令牌已重置"),
            entry(EventKind::RulesFetched, "对端拉取规则"),
            entry(EventKind::Error, "端口被占用"),
            entry(EventKind::KeyReset, "密钥重置"),
        ];
        // 全部包含其它类别（退出、密钥重置、端点在界面上也全部可见）。
        assert_eq!(visible_indexes(&logs, Category::All).len(), 7);
        for (category, expected) in [
            (Category::Started, vec![0]),
            (Category::Stopped, vec![1]),
            (Category::SegmentsChanged, vec![2]),
            (Category::TokenReset, vec![3]),
            (Category::RulesFetched, vec![4]),
            (Category::Error, vec![5]),
        ] {
            let rows = visible_indexes(&logs, category);
            assert_eq!(rows, expected);
            assert_eq!(rows.len(), 1);
        }
        assert_eq!(Category::All.label(), "全部");
        assert_eq!(Category::SegmentsChanged.label(), "网段变更");
        assert_eq!(category_tone(EventKind::Error), Tone::Error);
        assert_eq!(category_tone(EventKind::Started), Tone::On);
    }
}
