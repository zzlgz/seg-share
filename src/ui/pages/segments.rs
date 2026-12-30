//! 网段页：展示网段、来源和可达状态，产生勾选、扫描和手动编辑动作。
//! 页面不自己保存「开/关」，每一帧只从服务快照映射显示；整行的互动区域有悬停底色与手型指针。
//! 查找、筛选只是页面内的显示条件，不改任何勾选；勾选、批量勾选与冲突网段切换都交给应用壳保存。

use std::collections::HashMap;

use eframe::egui;

use crate::app::{Reachability, SegmentState, ServiceSnapshot};
use crate::share::config::{Exit, ProxyProto, Segment, SegmentOrigin, SegmentSource};
use crate::ui::bridge::{ExitKind, SegmentsForm, validate_manual};
use crate::ui::style::{self, ButtonKind as Btn, Tone};

/// 网段列表的显示筛选；只影响哪些行画出来，不影响任何条目的勾选。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SegmentFilter {
    #[default]
    All,
    Selected,
    Conflicted,
    Unreachable,
}

impl SegmentFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Selected => "已选",
            Self::Conflicted => "多出口",
            Self::Unreachable => "已失效",
        }
    }
}

/// 一个网段有多条路：同一规范化 IPv4 CIDR 下分属不同网卡名的条目（按出现顺序）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictGroup {
    pub cidr: String,
    pub members: Vec<usize>,
}

impl ConflictGroup {
    /// 已共享的那条的下标；组内最多一条（同一网段只允许一个出口）。
    pub fn shared_member(&self, segments: &[SegmentState]) -> Option<usize> {
        self.members.iter().copied().find(|&index| {
            segments
                .get(index)
                .is_some_and(|state| state.segment.shared)
        })
    }
}

#[derive(Default)]
pub struct SegmentsPage {
    pub form: SegmentsForm,
    pub add_open: bool,
    pub error: Option<String>,
    /// 搜索词：按 CIDR 或网卡名做大小写不敏感的子串匹配；为空不过滤。
    pub search: String,
    pub filter: SegmentFilter,
    /// 批量勾选后由应用壳写入的提示（例如同网段自动取消了另外几条）。
    pub notice: Option<String>,
    /// 各条目探测目标的键入草稿；只在编辑过程中保存文字，不保存开关或配置。
    pub probe_inputs: ProbeInputs,
    /// 展开了「探测地址:端口」输入框的条目下标。平时收着，行高与没有探测时一样；
    /// 已填了探测目标的条目始终视为展开（用户得看见自己填了什么），不必写进这里。
    pub probe_open: Vec<usize>,
}

/// 网段行里「探测地址:端口」的键入草稿；只是页面内的编辑缓冲，不是开关或配置副本。
/// 键是条目的下标加上其 CIDR，扫描重排后旧草稿不会贴到别的条目上。
#[derive(Default)]
pub struct ProbeInputs {
    edit: HashMap<usize, (String, String, bool)>,
}

impl ProbeInputs {
    /// 返回这一行当前要显示的文本：正在键入就显示键入中的文本，否则显示快照给出的值。
    fn text(&self, index: usize, cidr: &str, shown: Option<&str>) -> String {
        self.edit
            .get(&index)
            .filter(|(saved_cidr, _, _)| saved_cidr == cidr)
            .map(|(_, typed, _)| typed.clone())
            .unwrap_or_else(|| shown.unwrap_or("").to_owned())
    }
    /// 取这一行的键入缓冲（没有就由快照当前值新建，标未改动）；CIDR 换人时重置。
    fn edit(&mut self, index: usize, cidr: &str, shown: Option<&str>) -> &mut String {
        let entry = self
            .edit
            .entry(index)
            .or_insert_with(|| (cidr.to_owned(), shown.unwrap_or("").to_owned(), false));
        if entry.0 != cidr {
            *entry = (cidr.to_owned(), shown.unwrap_or("").to_owned(), false);
        }
        &mut entry.1
    }
    fn mark_touched(&mut self, index: usize) {
        if let Some(entry) = self.edit.get_mut(&index) {
            entry.2 = true;
        }
    }
    fn clear(&mut self, index: usize, cidr: &str) {
        if let Some(entry) = self.edit.get_mut(&index) {
            entry.0 = cidr.to_owned();
            entry.1.clear();
            entry.2 = true;
        } else {
            self.edit
                .insert(index, (cidr.to_owned(), String::new(), true));
        }
    }
    /// 文本是否已与快照里的值不同（即改过还没保存）；不同时「保存」按钮可用。
    fn dirty(&self, index: usize, cidr: &str, shown: Option<&str>) -> bool {
        self.edit
            .get(&index)
            .filter(|(saved_cidr, _, _)| saved_cidr == cidr)
            .is_some_and(|(_, typed, touched)| {
                *touched && typed.trim() != shown.unwrap_or("").trim()
            })
    }
    /// 一次保存成功后丢掉该行的键入草稿，重新由快照显示。
    pub fn reset(&mut self, index: usize) {
        self.edit.remove(&index);
    }
}

/// 规范化后的 IPv4 网段；非法或非 IPv4 返回 `None`。
fn normalized_cidr(cidr: &str) -> Option<String> {
    cidr.trim()
        .parse::<ipnet::IpNet>()
        .ok()
        .filter(|net| matches!(net, ipnet::IpNet::V4(_)))
        .map(|net| net.trunc().to_string())
}

/// 搜索词：去掉首尾空白并转小写，空串表示不过滤。
fn search_keyword(query: &str) -> String {
    query.trim().to_lowercase()
}

/// 搜索：CIDR 或网卡名包含关键字（大小写不敏感）；关键字为空时全部通过。
pub fn matches_search(segment: &Segment, keyword: &str) -> bool {
    keyword.is_empty()
        || segment.cidr.to_lowercase().contains(keyword)
        || segment.adapter_name.to_lowercase().contains(keyword)
}

/// 失效筛选：只取扫描条目里已确认不可达的那些；手填条目「未探测」不算失效。
pub fn is_unreachable(state: &SegmentState) -> bool {
    matches!(state.reachability, Reachability::Unreachable)
}

/// 冲突组：同一规范化 IPv4 CIDR 下，至少两条且网卡名不止一个。
/// 同一网卡名重复出现、或 CIDR 无法规范化的条目不算冲突；顺序按各网段首次出现的顺序。
pub fn conflict_groups(segments: &[SegmentState]) -> Vec<ConflictGroup> {
    let mut order: Vec<(String, Vec<usize>)> = Vec::new();
    for (index, state) in segments.iter().enumerate() {
        let Some(key) = normalized_cidr(&state.segment.cidr) else {
            continue;
        };
        match order.iter_mut().find(|(cidr, _)| *cidr == key) {
            Some((_, members)) => members.push(index),
            None => order.push((key, vec![index])),
        }
    }
    order
        .into_iter()
        .filter(|(_, members)| {
            let mut names: Vec<&str> = Vec::new();
            for &index in members {
                let name = segments[index].segment.adapter_name.as_str();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
            names.len() >= 2
        })
        .map(|(cidr, members)| ConflictGroup { cidr, members })
        .collect()
}

/// 当前筛出（且可操作）的下标，按列表出现顺序；只用于显示与批量按钮，不改配置。
pub fn visible_indexes(
    segments: &[SegmentState],
    conflict_of: &HashMap<usize, usize>,
    keyword: &str,
    filter: SegmentFilter,
) -> Vec<usize> {
    segments
        .iter()
        .enumerate()
        .filter(|&(index, state)| {
            matches_search(&state.segment, keyword)
                && match filter {
                    SegmentFilter::All => true,
                    SegmentFilter::Selected => state.segment.shared,
                    SegmentFilter::Conflicted => conflict_of.contains_key(&index),
                    SegmentFilter::Unreachable => is_unreachable(state),
                }
        })
        .map(|(index, _)| index)
        .collect()
}

pub fn source_label(source: SegmentSource) -> &'static str {
    match source {
        SegmentSource::Easyconnect => "EasyConnect",
        SegmentSource::Atrust => "aTrust",
        SegmentSource::Other => "其他",
        SegmentSource::Manual => "手动添加",
    }
}

/// 一个来源分组的显示标题：有内容时沿用「来源（条数）」；为空时折叠成一行「来源（0）· 暂无条目」。
pub fn group_title(source: SegmentSource, members: &[SegmentState]) -> String {
    if members.is_empty() {
        format!("{}（0）· 暂无条目", source_label(source))
    } else {
        format!("{}（{}）", source_label(source), members.len())
    }
}

pub fn reachability_label(origin: SegmentOrigin, reachability: Reachability) -> &'static str {
    // 手填条目只有在填了探测目标且探测开关打开时才会有确定性结论，此时按全部来源同一口径显示。
    // 没探测过的手填条目按需求 AC-5a 原文写「未探测到连通」（负责人 2026-12-28 选定）：
    // 它照常下发、不拦截，只是没有验证过连通。
    if origin == SegmentOrigin::Manual && matches!(reachability, Reachability::Unprobed) {
        "未探测到连通"
    } else {
        match reachability {
            Reachability::Reachable => "可达",
            Reachability::Unreachable => "失效",
            Reachability::Unprobed => "未探测",
        }
    }
}

pub fn adapter_exit_hint(exit: &ExitKind) -> Option<&'static str> {
    (*exit == ExitKind::Adapter)
        .then_some("提示：绑定官方 VPN 客户端的网卡后可能不通，建议改用「按系统路由」。")
}

pub fn exit_label(exit: &Exit) -> String {
    match exit {
        Exit::System => "按系统路由".to_owned(),
        Exit::Adapter { name } => format!("网卡：{name}"),
        Exit::Proxy {
            proto: ProxyProto::Socks5,
            port,
        } => format!("SOCKS5 代理端口：127.0.0.1:{port}"),
        Exit::Proxy {
            proto: ProxyProto::Http,
            port,
        } => format!("HTTP 代理端口：127.0.0.1:{port}"),
    }
}

#[derive(Debug, Clone)]
pub enum Action {
    Rescan,
    ToggleShared(usize, bool),
    /// 批量设为共享/不共享；桶内是保存时要用的下标（由页面从显示下标映射而来）。
    SetSharedMany {
        indexes: Vec<usize>,
        shared: bool,
    },
    KeepUnreachable(usize, bool),
    AddManual(Segment),
    RemoveManual(usize),
    /// 设置某一条的探测地址（`None` 表示清空）。由应用壳走 `save_edit` 保存。
    SetProbeTarget(usize, Option<String>),
}

fn source_badge(source: SegmentSource) -> (&'static str, Tone) {
    match source {
        SegmentSource::Easyconnect => ("EasyConnect", Tone::On),
        SegmentSource::Atrust => ("aTrust", Tone::Busy),
        SegmentSource::Other => ("其他", Tone::Neutral),
        SegmentSource::Manual => ("手动", Tone::Warn),
    }
}

/// 来源色（前景、底色），供冲突行的小徽标与普通徽标保持一致。
fn source_tone(source: SegmentSource) -> (egui::Color32, egui::Color32) {
    source_badge(source).1.colors()
}

fn visible_segment<'a>(state: &'a SegmentState, expected: Option<&'a Segment>) -> &'a Segment {
    expected.unwrap_or(&state.segment)
}

impl SegmentsPage {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &ServiceSnapshot,
        column: f32,
        error: &mut Option<String>,
    ) -> Option<Action> {
        let busy = snapshot.phase.is_busy();
        let draft = &snapshot.draft;
        let segments = &snapshot.segments;
        let mut requested: Option<Action> = None;
        let mut set_many: Option<(Vec<usize>, bool)> = None;
        // 上一次批量操作留下的提示，等这一帧的批量保存完成后再清掉。
        let mut clear_notice = false;
        ui.set_max_width(column);
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                if style::button(ui, "重新扫描", Btn::Primary).clicked() {
                    requested = Some(Action::Rescan);
                }
            });
            if style::button(
                ui,
                if self.add_open {
                    "收起手动添加"
                } else {
                    "手动添加网段"
                },
                Btn::Secondary,
            )
            .clicked()
            {
                self.add_open = !self.add_open;
            }
            ui.label(
                egui::RichText::new("重新扫描只更新草稿；勾选共享后自动保存并应用。")
                    .color(style::MUTED),
            );
        });

        // 顶部状态：已选条数永远针对当前列表全部条目，不随搜索与筛选变化。
        // 勾选状态只用服务快照映射：优先取草稿里对应条目的 shared。
        let selected_total = segments
            .iter()
            .enumerate()
            .filter(|&(index, state)| visible_segment(state, draft.segments.get(index)).shared)
            .count();
        let conflicts = conflict_groups(segments);
        let mut conflict_of: HashMap<usize, usize> = HashMap::new();
        for (position, group) in conflicts.iter().enumerate() {
            for &index in &group.members {
                conflict_of.insert(index, position);
            }
        }
        let keyword = search_keyword(&self.search);
        let visible = visible_indexes(segments, &conflict_of, &keyword, self.filter);
        {
            let mut selected_text = format!("已选 {selected_total} 条 / 共 {} 条", segments.len());
            if !conflicts.is_empty() {
                // 这里的「组」是网段数（同一规范化 CIDR 的多条路算一组），与「条」区分开。
                selected_text.push_str(&format!(" · 多出口 {} 组", conflicts.len()));
            }
            ui.horizontal_wrapped(|ui| {
                let tone = if selected_total > 0 {
                    Tone::On
                } else {
                    Tone::Neutral
                };
                style::badge(ui, tone, &selected_text);
                if !keyword.is_empty()
                    || self.filter != SegmentFilter::All
                    || visible.len() != segments.len()
                {
                    style::badge(ui, Tone::Neutral, &format!("当前显示 {} 条", visible.len()));
                }
            });
        }

        if self.add_open {
            self.show_manual(ui, snapshot, &mut requested, busy);
        }
        if let Some(text) = error.as_deref().or(self.error.as_deref()) {
            style::banner(ui, Tone::Error, text);
        }
        if let Some(text) = self.notice.as_deref() {
            style::banner(ui, Tone::On, text);
        }

        // 工具行：搜索框 + 筛选切换；只改页面字段，不碰服务配置。
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(210.0)
                    .hint_text("搜索 CIDR 或网卡名"),
            );
            if !self.search.is_empty() && style::button(ui, "清空", Btn::Secondary).clicked() {
                self.search.clear();
            }
            for filter in [
                SegmentFilter::All,
                SegmentFilter::Selected,
                SegmentFilter::Conflicted,
                SegmentFilter::Unreachable,
            ] {
                // 筛选项的数字一律是条目数：与下方批量行的「筛出 N 条」、状态行的「条」同一个口径。
                let count = visible_indexes(segments, &conflict_of, &keyword, filter).len();
                let label = format!("{} {count}", filter.label());
                let selected = self.filter == filter;
                let response = ui.selectable_label(selected, label);
                style::button_pointer(ui, &response);
                if response.clicked() && !selected {
                    self.filter = filter;
                }
            }
        });
        ui.add_space(2.0);
        let draft_matches = draft.segments.len() == segments.len();
        let applied = |index: usize| -> bool {
            visible_segment(&segments[index], draft.segments.get(index)).shared
        };
        // 批量行：勾选/取消筛出的条目（保持列表出现顺序），冲突网段只保留最先一条。
        ui.horizontal_wrapped(|ui| {
            let shown = visible.len();
            ui.label(
                egui::RichText::new(format!("筛出 {shown} 条；批量勾选时同名网段只保留第一条"))
                    .color(style::MUTED)
                    .size(12.5),
            );
            let can_batch = !busy && shown > 0 && draft_matches;
            ui.add_enabled_ui(can_batch, |ui| {
                if style::button(ui, &format!("勾选筛出的 {shown} 条"), Btn::Secondary).clicked()
                {
                    // 已选的不重复下发；若筛出的全都已选，按顺序重新勾一遍（冲突网段只留最先一条）。
                    let mut targets: Vec<usize> = visible
                        .iter()
                        .filter(|&&index| !applied(index))
                        .copied()
                        .collect();
                    if targets.is_empty() {
                        targets = visible.clone();
                    }
                    set_many = Some((targets, true));
                }
                if style::button(ui, &format!("取消筛出的 {shown} 条"), Btn::Secondary).clicked()
                {
                    // 只取消当前筛出且已接管的条目，筛出范围之外的已选条目不受影响。
                    let targets: Vec<usize> = visible
                        .iter()
                        .copied()
                        .filter(|&index| applied(index))
                        .collect();
                    if !targets.is_empty() {
                        set_many = Some((targets, false));
                    }
                }
            });
        });

        {
            let probe_inputs = &mut self.probe_inputs;
            let probe_open = &mut self.probe_open;
            egui::ScrollArea::vertical()
                .id_salt("segments-scroll")
                .auto_shrink([false, false])
                .content_margin(egui::Margin::same(7))
                .show(ui, |ui| {
                    show_conflicts(ui, segments, draft, &conflicts, &mut requested, busy);
                    if segments.is_empty() {
                        ui.label(egui::RichText::new("暂无网段").color(style::MUTED));
                        return;
                    }
                    if visible.is_empty() {
                        let hint = match self.filter {
                            SegmentFilter::All => "没有匹配的网段；清空搜索词即可查看全部。",
                            SegmentFilter::Selected => "没有已选网段；切回「全部」勾选后自动保存。",
                            SegmentFilter::Conflicted => {
                                "没有多出口网段；切回「全部」查看全部条目。"
                            }
                            SegmentFilter::Unreachable => {
                                "没有已失效网段（未探测的条目不算失效）。"
                            }
                        };
                        style::section(ui, "当前筛选结果", |ui| {
                            ui.label(egui::RichText::new(hint).color(style::MUTED));
                        });
                    }
                    let mut any_grouped = false;
                    for group in [
                        SegmentSource::Easyconnect,
                        SegmentSource::Atrust,
                        SegmentSource::Other,
                        SegmentSource::Manual,
                    ] {
                        let members: Vec<(usize, &SegmentState)> = visible
                            .iter()
                            .filter_map(|&index| {
                                let state = segments.get(index)?;
                                (state.segment.source == group).then_some((index, state))
                            })
                            .collect();
                        let states: Vec<SegmentState> =
                            members.iter().map(|(_, state)| (*state).clone()).collect();
                        let title = group_title(group, &states);
                        // 空分组折叠成一行（不画白框、不占约 100px），有内容的分组保持完整面板。
                        if members.is_empty() {
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(title)
                                    .strong()
                                    .color(style::MUTED)
                                    .size(13.5),
                            );
                            ui.add_space(2.0);
                            continue;
                        }
                        any_grouped = true;
                        style::section(ui, &title, |ui| {
                            let can_batch_group = !busy && draft_matches && !members.is_empty();
                            ui.horizontal_wrapped(|ui| {
                                ui.add_enabled_ui(can_batch_group, |ui| {
                                    if style::button(ui, "全选本组", Btn::Secondary).clicked() {
                                        let targets: Vec<usize> = members
                                            .iter()
                                            .filter(|(index, _)| !applied(*index))
                                            .map(|(index, _)| *index)
                                            .collect();
                                        if !targets.is_empty() {
                                            set_many = Some((targets, true));
                                        }
                                    }
                                    if style::button(ui, "全不选本组", Btn::Secondary).clicked()
                                    {
                                        let targets: Vec<usize> = members
                                            .iter()
                                            .map(|(index, _)| *index)
                                            .filter(|&index| applied(index))
                                            .collect();
                                        if !targets.is_empty() {
                                            set_many = Some((targets, false));
                                        }
                                    }
                                });
                            });
                            for (index, state) in members {
                                show_row(
                                    ui,
                                    index,
                                    state,
                                    draft.segments.get(index),
                                    conflict_of.contains_key(&index),
                                    &mut RowCtx {
                                        requested: &mut requested,
                                        probe_inputs,
                                        probe_open,
                                    },
                                    busy,
                                );
                            }
                        });
                    }
                    if !visible.is_empty() && !any_grouped {
                        style::section(ui, "当前筛选结果", |ui| {
                            ui.label(egui::RichText::new("暂无可显示的条目").color(style::MUTED));
                        });
                    }
                });
        }
        if let Some((display, shared)) = set_many {
            clear_notice = true;
            if let Some(action) = batch_action(segments, draft, &display, shared) {
                requested = Some(action);
            }
        }
        if clear_notice {
            self.notice = None;
        }
        requested
    }

    fn show_manual(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &ServiceSnapshot,
        requested: &mut Option<Action>,
        busy: bool,
    ) {
        let form = &mut self.form;
        style::section(ui, "手动添加网段", |ui| {
            ui.label("填 IPv4 CIDR 并选出口。手动条目始终下发、不拦截，界面标「未探测到连通」。");
            ui.horizontal(|ui| {
                ui.label("CIDR");
                ui.add(
                    egui::TextEdit::singleline(&mut form.cidr)
                        .desired_width(190.0)
                        .hint_text("例如 192.0.2.0/24"),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("出口");
                ui.radio_value(&mut form.exit, ExitKind::System, "按系统路由");
                ui.radio_value(&mut form.exit, ExitKind::Adapter, "某张网卡");
                ui.radio_value(&mut form.exit, ExitKind::Proxy, "某个代理端口");
            });
            if let Some(hint) = adapter_exit_hint(&form.exit) {
                ui.label(egui::RichText::new(hint).color(style::MUTED));
            }
            if form.exit == ExitKind::Adapter {
                let mut selected = form.adapter.clone();
                egui::ComboBox::from_id_salt("manual-adapter")
                    .selected_text(if selected.is_empty() {
                        "请选择在线网卡".to_owned()
                    } else {
                        selected.clone()
                    })
                    .show_ui(ui, |ui| {
                        for (name, address) in &snapshot.addresses {
                            if ui
                                .selectable_value(
                                    &mut selected,
                                    name.clone(),
                                    format!("{name} · {address}"),
                                )
                                .changed()
                            {
                                form.adapter = selected.clone();
                            }
                        }
                        if snapshot.addresses.is_empty() {
                            ui.label("没有在线网卡；建议使用按系统路由。");
                        }
                    });
            }
            if form.exit == ExitKind::Proxy {
                ui.horizontal(|ui| {
                    ui.radio_value(&mut form.proxy_proto, ProxyProto::Socks5, "SOCKS5");
                    ui.radio_value(&mut form.proxy_proto, ProxyProto::Http, "HTTP");
                    ui.label("回环端口");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.proxy_port)
                            .desired_width(78.0)
                            .hint_text("1..65535"),
                    );
                });
            }
            ui.add_enabled_ui(!busy, |ui| {
                if style::button(ui, "添加到配置", Btn::Primary).clicked() {
                    match validate_manual(form, &snapshot.draft) {
                        Ok(segment) => {
                            self.error = None;
                            *requested = Some(Action::AddManual(segment));
                        }
                        Err(reason) => self.error = Some(reason),
                    }
                }
            });
        });
    }
}

/// 把一组「显示下标」翻成保存时要用的 `SetSharedMany`；草稿与状态档对不上时返回 `None`。
/// 批量勾选先经 `select_for_bulk` 按出现顺序只保留同网段第一条，其余留给 set_shared 自动取消。
fn batch_action(
    segments: &[SegmentState],
    draft: &crate::share::config::Config,
    display: &[usize],
    shared: bool,
) -> Option<Action> {
    if draft.segments.len() != segments.len() || display.is_empty() {
        return None;
    }
    let indexes = crate::app::select_for_bulk(draft, display, shared);
    Some(Action::SetSharedMany { indexes, shared })
}

fn show_conflicts(
    ui: &mut egui::Ui,
    segments: &[SegmentState],
    draft: &crate::share::config::Config,
    conflicts: &[ConflictGroup],
    requested: &mut Option<Action>,
    busy: bool,
) {
    if conflicts.is_empty() {
        // 没有冲突就不占地方：列表上方不再多出一块空面板。
        return;
    }
    ui.add_space(2.0);
    style::section(
        ui,
        &format!("有多个出口的网段（{} 个）", conflicts.len()),
        |ui| {
            ui.label(
                egui::RichText::new(
                    "同一个网段有多张网卡都能到；点其中一条路切换出口，只保留一个。",
                )
                .color(style::MUTED)
                .size(12.5),
            );
            let draft_matches = draft.segments.len() == segments.len();
            for group in conflicts {
                let mut row = None;
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(&group.cidr)
                            .monospace()
                            .strong()
                            .color(style::TEXT)
                            .size(14.0),
                    );
                    for &index in &group.members {
                        let Some(state) = segments.get(index) else {
                            continue;
                        };
                        let visible = visible_segment(state, draft.segments.get(index));
                        let selected = visible.shared;
                        let adapter = if visible.adapter_name.is_empty() {
                            "未指定网卡"
                        } else {
                            visible.adapter_name.as_str()
                        };
                        let enabled = !busy && draft_matches;
                        let clicked = ui
                            .add_enabled_ui(enabled, |ui| {
                                route_button(ui, adapter, visible.source, selected)
                            })
                            .inner
                            .clicked();
                        // 点未选中的那条：走 set_shared 切到它（自动取消同网段的原出口）。
                        // 点已选中的那条不重复下发，保持一个出口。
                        if clicked && enabled && !selected {
                            row = Some(Action::ToggleShared(index, true));
                        }
                    }
                    let chosen = group.shared_member(segments);
                    if chosen.is_some() {
                        style::badge(ui, Tone::On, "当前出口");
                    } else {
                        style::badge(ui, Tone::Neutral, "尚未选择出口");
                    }
                });
                if let Some(action) = row {
                    *requested = Some(action);
                }
            }
        },
    );
}

/// 冲突网段里的一条路：网卡名 + 来源徽标。当前共享的那条用主色实底 + 白字 + 白勾标出，
/// 其余是浅色小按钮。用加宽内边距的小按钮自绘：文字与来源徽标都在同一个可点击矩形内，
/// 已选中的那条只作显示，不触发切换。
fn route_button(
    ui: &mut egui::Ui,
    adapter: &str,
    source: SegmentSource,
    selected: bool,
) -> egui::Response {
    let enabled = ui.is_enabled();
    let (fg, border, fill) = if !enabled {
        (
            style::DISABLED_TEXT,
            style::DISABLED_BORDER,
            style::DISABLED_FILL,
        )
    } else if selected {
        (
            egui::Color32::WHITE,
            style::PRIMARY_ACTIVE,
            style::PRIMARY_ACTIVE,
        )
    } else {
        (style::TEXT, style::BORDER, style::SURFACE)
    };
    let (badge_fg, badge_bg) = source_tone(source);
    let main_font = egui::FontId::proportional(14.0);
    let small_font = egui::FontId::proportional(12.5);
    let make_galley = |text: &str, color: egui::Color32, font: egui::FontId| {
        ui.fonts_mut(|fonts| fonts.layout_no_wrap(text.to_owned(), font, color))
    };
    let check_galley = selected.then(|| make_galley("✓", fg, main_font.clone()));
    let adapter_galley = make_galley(adapter, fg, main_font.clone());
    let source_galley = make_galley(
        source_label(source),
        if selected {
            fg
        } else if enabled {
            badge_fg
        } else {
            style::DISABLED_TEXT
        },
        small_font.clone(),
    );
    let pad = egui::vec2(10.0, 7.0);
    let gap = egui::vec2(6.0, 0.0);
    let badge_pad = egui::vec2(6.0, 3.0);
    let check_size = check_galley
        .as_ref()
        .map(|g| g.size())
        .unwrap_or(egui::Vec2::ZERO);
    let badge_size = source_galley.size() + badge_pad * 2.0;
    let h = (adapter_galley.size().y)
        .max(badge_size.y)
        .max(check_size.y)
        .max(16.0);
    let mut width = pad.x * 2.0 + adapter_galley.size().x + gap.x + badge_size.x;
    if selected {
        width += check_size.x + gap.x;
    }
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width, h + pad.y * 2.0), egui::Sense::click());
    let hovered = enabled && response.hovered();
    let (fill, border) = if hovered && !selected {
        (style::PRIMARY_SOFT, style::HOVER_BORDER)
    } else {
        (fill, border)
    };
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, egui::CornerRadius::same(6), fill);
        painter.rect_stroke(
            rect,
            egui::CornerRadius::same(6),
            egui::Stroke::new(if selected { 1.5 } else { 1.0 }, border),
            egui::StrokeKind::Inside,
        );
        let mut x = rect.min.x + pad.x;
        let center_y = rect.center().y;
        if let Some(g) = check_galley {
            let pos = egui::pos2(x, center_y - g.size().y / 2.0);
            painter.galley(pos, g, fg);
            x += check_size.x + gap.x;
        }
        let pos = egui::pos2(x, center_y - adapter_galley.size().y / 2.0);
        painter.galley(pos, adapter_galley, fg);
        x += width - pad.x - badge_size.x;
        let badge_rect =
            egui::Rect::from_min_size(egui::pos2(x, center_y - badge_size.y / 2.0), badge_size);
        if !selected {
            painter.rect_filled(
                badge_rect,
                egui::CornerRadius::same(4),
                if enabled {
                    badge_bg
                } else {
                    style::DISABLED_FILL
                },
            );
        }
        let source_pos = badge_rect.min + badge_pad;
        painter.galley(source_pos, source_galley, fg);
    }
    if enabled {
        style::button_pointer(ui, &response);
    }
    response
}

/// 一行需要的可变上下文：输入缓冲与请求槽（收拢参数，避免超过 clippy 的参数上限）。
struct RowCtx<'a> {
    requested: &'a mut Option<Action>,
    probe_inputs: &'a mut ProbeInputs,
    probe_open: &'a mut Vec<usize>,
}

fn show_row(
    ui: &mut egui::Ui,
    index: usize,
    state: &SegmentState,
    expected: Option<&Segment>,
    conflicted: bool,
    ctx: &mut RowCtx<'_>,
    busy: bool,
) {
    let requested: &mut Option<Action> = ctx.requested;
    let probe_inputs: &mut ProbeInputs = ctx.probe_inputs;
    let probe_open: &mut Vec<usize> = ctx.probe_open;
    let segment = &state.segment;
    let visible = expected.unwrap_or(segment);
    let width = ui.available_width();
    let unreachable_scan = visible.origin == SegmentOrigin::Scan
        && matches!(state.reachability, Reachability::Unreachable);
    // 探测那一行平时收着，行高和没有探测时一样；已填了目标的条目始终展开，用户得看见自己填了什么。
    let probe_expanded = visible.probe_target.is_some() || probe_open.contains(&index);
    let mut clicked_probe_toggle = false;
    // 行高不写死：先让内容在不限高的区域里布局、量出实际高度，再按它画底框。
    // 以前写死成 57/79/111，元信息那一行会压在行框的下边线上（用户截图里能看到）。
    const PAD_X: f32 = 12.0;
    const PAD_Y: f32 = 9.0;
    let row_id = egui::Id::NULL.with(("segment-row", index));
    let mut shared = visible.shared;
    let mut keep = visible.keep_when_unreachable;
    let mut clicked_shared = false;
    let mut clicked_keep = false;
    let mut clicked_remove = false;
    let mut clicked_save_probe = false;
    let mut clicked_clear_probe = false;
    let selected = visible.shared;
    // 整行用 interact 的反应控制底色、描边和指针；控制件仍各自处理自己的点击。
    let row = ui
        .push_id(row_id, |ui| {
            let enabled = ui.is_enabled() && !busy && expected.is_some();
            let content_w = width - PAD_X * 2.0 - if selected { 8.0 } else { 0.0 };
            // 底色与描边只按「已选 / 未选」静态决定；Frame 自己带 sense，悬停时只把鼠标换成手型。
            // 不要为了拿悬停态预先 allocate_space 再在同一个位置放 Frame——两块区域重叠，程序会
            // 在启动时直接崩溃（0xc0000409）。Frame 的高度随内容走，两行、三行、四行都不会溢出。
            let fill = if selected {
                style::ROW_ACTIVE
            } else {
                style::SURFACE
            };
            let border = if selected {
                style::PRIMARY_ACTIVE
            } else {
                style::BORDER
            };
            let frame_response = egui::Frame::new()
                .fill(fill)
                .stroke(egui::Stroke::new(if selected { 2.0 } else { 1.0 }, border))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(
                    PAD_X as i8 + if selected { 4 } else { 0 },
                    PAD_Y as i8,
                ))
                .show(ui, |ui| {
                    ui.set_width(content_w);
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            let check = ui.checkbox(&mut shared, "");
                            style::button_pointer(ui, &check);
                            clicked_shared = check.changed();
                        });
                        if visible.origin != SegmentOrigin::Manual {
                            let (badge, tone) = source_badge(visible.source);
                            style::badge(ui, tone, badge);
                        }
                        if conflicted {
                            style::badge(ui, Tone::Warn, "多出口");
                        }
                        ui.label(
                            egui::RichText::new(&visible.cidr)
                                .monospace()
                                .strong()
                                .color(style::TEXT)
                                .size(if selected { 15.5 } else { 14.5 }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if visible.origin == SegmentOrigin::Manual {
                                ui.add_enabled_ui(enabled, |ui| {
                                    let remove = style::button(ui, "删除", Btn::Secondary);
                                    style::button_pointer(ui, &remove);
                                    clicked_remove = remove.clicked();
                                });
                            }
                            // 探测输入行平时收着，这里给一个开关。已填目标的行始终展开，按钮显示为「收起探测」。
                            // 放在第一行右边的操作区：CIDR 短，这一行有位置；元信息行文字长，放不下。
                            if style::button(
                                ui,
                                if probe_expanded {
                                    "收起探测"
                                } else {
                                    "探测…"
                                },
                                Btn::Secondary,
                            )
                            .clicked()
                            {
                                clicked_probe_toggle = true;
                            }
                            let reach = reachability_label(visible.origin, state.reachability);
                            let (tone, mark) = match reach {
                                "可达" => (Tone::On, "●"),
                                "失效" => (Tone::Error, "■"),
                                "未探测" => (Tone::Neutral, "○"),
                                _ => (Tone::Neutral, "○"),
                            };
                            let (fg, _) = tone.colors();
                            ui.label(
                                egui::RichText::new(format!("{mark} {reach}"))
                                    .color(fg)
                                    .strong(),
                            );
                            if selected {
                                style::badge(ui, Tone::On, "已选 · 共享中");
                            }
                        });
                    });
                    let metadata = egui::RichText::new(format!(
                        "{} · 出口：{} · {}",
                        if selected {
                            "已选择，共享此网段"
                        } else {
                            "未选择 · 不共享"
                        },
                        exit_label(&visible.exit),
                        if visible.adapter_name.is_empty() {
                            "未指定网卡".to_owned()
                        } else {
                            format!("网卡：{}", visible.adapter_name)
                        }
                    ))
                    .color(style::MUTED)
                    .size(13.0);
                    ui.add(egui::Label::new(metadata).truncate());
                    // 探测目标：每行一条，填了才探测，留空表示按默认档。
                    let shown_target = visible.probe_target.as_deref();
                    let can_edit_probe = !busy && expected.is_some();
                    let probe_dirty = probe_inputs.dirty(index, &visible.cidr, shown_target);
                    let mut changed_text = false;
                    if probe_expanded {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("探测地址:端口")
                                    .color(style::MUTED)
                                    .size(12.5),
                            );
                            let typed = probe_inputs.edit(index, &visible.cidr, shown_target);
                            let response = ui.add_enabled(
                                can_edit_probe,
                                egui::TextEdit::singleline(typed)
                                    .desired_width(190.0)
                                    .hint_text("例如 192.0.2.1:443（留空不探测）"),
                            );
                            if response.changed() {
                                changed_text = true;
                            }
                            ui.add_enabled_ui(can_edit_probe && probe_dirty, |ui| {
                                if style::button(ui, "保存探测", Btn::Secondary).clicked() {
                                    clicked_save_probe = true;
                                }
                            });
                            ui.add_enabled_ui(can_edit_probe && probe_dirty, |ui| {
                                if style::button(ui, "清除", Btn::Secondary).clicked() {
                                    clicked_clear_probe = true;
                                }
                            });
                        });
                    }
                    if changed_text {
                        probe_inputs.mark_touched(index);
                    }
                    if unreachable_scan {
                        ui.add_enabled_ui(enabled, |ui| {
                            let response = ui.checkbox(&mut keep, "失效时仍照常下发");
                            style::button_pointer(ui, &response);
                            clicked_keep = response.changed();
                        });
                    }
                    clicked_shared
                        .then_some(Action::ToggleShared(index, shared))
                        .or_else(|| clicked_keep.then_some(Action::KeepUnreachable(index, keep)))
                        .or_else(|| clicked_remove.then_some(Action::RemoveManual(index)))
                        .or_else(|| {
                            if clicked_save_probe {
                                let text = probe_inputs.text(
                                    index,
                                    &visible.cidr,
                                    visible.probe_target.as_deref(),
                                );
                                let trimmed = text.trim();
                                Some(Action::SetProbeTarget(
                                    index,
                                    (!trimmed.is_empty()).then(|| trimmed.to_owned()),
                                ))
                            } else if clicked_clear_probe {
                                probe_inputs.clear(index, &visible.cidr);
                                Some(Action::SetProbeTarget(index, None))
                            } else {
                                None
                            }
                        })
                });
            // 悬停态在 Frame 画出来之后才拿得到，所以只用来把鼠标换成手型；底色不随悬停变。
            style::pointer(ui, &frame_response.response);
            frame_response.inner
        })
        .inner;
    if let Some(event) = row {
        *requested = Some(event);
    }
    // 展开/收起只是界面状态，不产生动作、不保存。已填目标的行始终展开，所以「收起」对它无效。
    if clicked_probe_toggle && visible.probe_target.is_none() {
        if let Some(at) = probe_open.iter().position(|&i| i == index) {
            probe_open.swap_remove(at);
        } else {
            probe_open.push(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_cover_groups_reachability_and_exits() {
        assert_eq!(source_label(SegmentSource::Easyconnect), "EasyConnect");
        assert_eq!(source_label(SegmentSource::Atrust), "aTrust");
        assert_eq!(source_label(SegmentSource::Other), "其他");
        assert_eq!(source_label(SegmentSource::Manual), "手动添加");
        // 手填条目填了探测目标且开关打开时会被探测，所以它也会有确定性结论：
        // 没探测过的是「未探测到连通」（AC-5a 原文，负责人选定），探过了不通/通分别显示「失效」/「可达」。
        assert_eq!(
            reachability_label(SegmentOrigin::Manual, Reachability::Unprobed),
            "未探测到连通"
        );
        assert_eq!(
            reachability_label(SegmentOrigin::Manual, Reachability::Unreachable),
            "失效"
        );
        assert_eq!(
            reachability_label(SegmentOrigin::Manual, Reachability::Reachable),
            "可达"
        );
        // 扫描条目：三种档位保持原有断言。
        assert_eq!(
            reachability_label(SegmentOrigin::Scan, Reachability::Unprobed),
            "未探测"
        );
        assert_eq!(
            reachability_label(SegmentOrigin::Scan, Reachability::Unreachable),
            "失效"
        );
        assert_eq!(
            reachability_label(SegmentOrigin::Scan, Reachability::Reachable),
            "可达"
        );
        assert_eq!(exit_label(&Exit::System), "按系统路由");
        assert_eq!(
            exit_label(&Exit::Proxy {
                proto: ProxyProto::Http,
                port: 18080
            }),
            "HTTP 代理端口：127.0.0.1:18080"
        );
        assert!(
            adapter_exit_hint(&ExitKind::Adapter)
                .unwrap()
                .contains("系统路由")
        );
        assert_eq!(adapter_exit_hint(&ExitKind::Proxy), None);
    }

    fn state(
        cidr: &str,
        origin: SegmentOrigin,
        source: SegmentSource,
        adapter_name: &str,
        shared: bool,
        reachability: Reachability,
    ) -> SegmentState {
        SegmentState {
            segment: Segment {
                cidr: cidr.into(),
                origin,
                source,
                adapter_name: adapter_name.into(),
                exit: Exit::System,
                shared,
                keep_when_unreachable: false,
                probe_target: None,
            },
            reachability,
        }
    }

    fn sample() -> Vec<SegmentState> {
        use Reachability::{Reachable, Unprobed, Unreachable};
        use SegmentOrigin::{Manual, Scan};
        use SegmentSource::{Atrust, Easyconnect, Manual as ManualSource, Other};
        vec![
            state("203.0.113.68/32", Scan, Other, "客户端甲", true, Reachable),
            state("203.0.113.68/32", Scan, Other, "客户端乙", false, Reachable),
            state(
                "192.0.2.0/24",
                Scan,
                Easyconnect,
                "客户端甲",
                false,
                Unreachable,
            ),
            state("198.51.100.0/24", Manual, ManualSource, "", false, Unprobed),
            state(
                "203.0.113.69/32",
                Scan,
                Atrust,
                "客户端甲",
                false,
                Reachable,
            ),
        ]
    }

    #[test]
    fn search_is_case_insensitive_and_empty_matches_everything() {
        let s = sample();
        // 空串与纯空白不过滤。
        assert!(matches_search(&s[0].segment, &search_keyword("")));
        assert!(matches_search(&s[0].segment, &search_keyword("   ")));
        // CIDR 子串。
        assert!(matches_search(&s[0].segment, &search_keyword("203.0.113")));
        assert!(matches_search(&s[0].segment, &search_keyword("/32")));
        assert!(!matches_search(&s[0].segment, &search_keyword("192.0.2")));
        // 网卡名子串，大小写不敏感（例如英文网卡名）。
        let mut english = s[0].segment.clone();
        english.adapter_name = "Corp-VPN Adapter".into();
        assert!(matches_search(&english, &search_keyword("corp-vpn")));
        assert!(matches_search(&english, &search_keyword("ADAPTER")));
        assert!(matches_search(&english, &search_keyword("  adapter ")));
        assert!(!matches_search(&english, &search_keyword("client")));
        // 网卡名与 CIDR 都不含关键字则不匹配。
        assert!(!matches_search(&s[2].segment, &search_keyword("客户端乙")));
    }

    #[test]
    fn conflict_groups_need_same_normalized_cidr_on_different_adapters() {
        use Reachability::{Reachable, Unprobed};
        use SegmentOrigin::{Manual, Scan};
        use SegmentSource::{Atrust, Easyconnect, Manual as ManualSource, Other};
        let s = vec![
            state("203.0.113.7/32", Scan, Other, "客户端甲", false, Reachable),
            state("203.0.113.7/32", Scan, Atrust, "客户端乙", false, Reachable),
            state(
                "192.0.2.0/24",
                Scan,
                Easyconnect,
                "客户端甲",
                false,
                Reachable,
            ),
            state(
                "192.0.2.0/24",
                Scan,
                Easyconnect,
                "客户端甲",
                false,
                Reachable,
            ),
            state("198.51.100.0/24", Manual, ManualSource, "", false, Unprobed),
            state("198.51.100.0/24", Scan, Other, "客户端甲", false, Reachable),
            state("203.0.113.10/24", Scan, Other, "客户端甲", false, Reachable),
            state("203.0.113.0/24", Scan, Atrust, "客户端乙", false, Reachable),
        ];
        let groups = conflict_groups(&s);
        assert_eq!(
            groups,
            vec![
                ConflictGroup {
                    cidr: "203.0.113.7/32".into(),
                    members: vec![0, 1],
                },
                ConflictGroup {
                    cidr: "203.0.113.0/24".into(),
                    members: vec![6, 7],
                },
            ],
            "同一规范化 IPv4 网段且网卡名不同的才算冲突；同网卡重复、空网卡名不算"
        );
        // 同网段里已共享的那条能被找到。
        let mut chosen = s.clone();
        chosen[1].segment.shared = true;
        assert_eq!(groups[0].shared_member(&chosen), Some(1));
        chosen[1].segment.shared = false;
        assert_eq!(groups[0].shared_member(&chosen), None);
    }

    #[test]
    fn filters_only_reshape_the_visible_list() {
        let s = sample();
        let conflicts = conflict_groups(&s);
        let mut map = HashMap::new();
        for (position, group) in conflicts.iter().enumerate() {
            for &index in &group.members {
                map.insert(index, position);
            }
        }
        // 全部：保持原顺序。
        assert_eq!(
            visible_indexes(&s, &map, "", SegmentFilter::All),
            vec![0, 1, 2, 3, 4]
        );
        // 已选：只看 shared。
        assert_eq!(
            visible_indexes(&s, &map, "", SegmentFilter::Selected),
            vec![0]
        );
        // 有冲突：只看属于冲突组的条目。
        assert_eq!(
            visible_indexes(&s, &map, "", SegmentFilter::Conflicted),
            vec![0, 1]
        );
        // 已失效：扫描且不可达；手填的「未探测」不算失效。
        assert_eq!(
            visible_indexes(&s, &map, "", SegmentFilter::Unreachable),
            vec![2]
        );
        assert!(!is_unreachable(&s[3]));
        assert!(is_unreachable(&s[2]));
        // 搜索与筛选叠加：网卡名 + 已选/有冲突/已失效。
        let keyword = search_keyword("客户端乙");
        assert_eq!(
            visible_indexes(&s, &map, &keyword, SegmentFilter::Conflicted),
            vec![1]
        );
        assert!(visible_indexes(&s, &map, &keyword, SegmentFilter::Selected).is_empty());
        assert_eq!(
            visible_indexes(
                &s,
                &map,
                &search_keyword("192.0.2"),
                SegmentFilter::Unreachable
            ),
            vec![2]
        );
        // 筛选绝不改勾选：原样本的 shared 保持原样。
        assert_eq!(s.iter().filter(|state| state.segment.shared).count(), 1);
        assert!(s[0].segment.shared);
        assert!(!s[1].segment.shared);
    }

    /// 屏幕上的「条」一律指条目数：筛选项、状态行、批量按钮用同一个 [`visible_indexes`] 长度。
    /// 样本 5 条里多出口的 2 条（同一网段 /32 有两张网卡）算 2 条、1 组（状态行的「组」）。
    #[test]
    fn filter_counts_are_entry_counts_not_net_counts() {
        let s = sample();
        let groups = conflict_groups(&s);
        assert_eq!(groups.len(), 1, "样本里只有 1 组多出口网段（2 条路）");
        assert_eq!(SegmentFilter::Conflicted.label(), "多出口");
        assert_eq!(s.len(), 5, "共 5 条");
        // 状态行口径：已选 1 条 / 共 5 条 · 多出口 1 组；「组」数只来自 conflict_groups。
        assert_eq!(
            format!("已选 1 条 / 共 {} 条 · 多出口 {} 组", s.len(), groups.len()),
            "已选 1 条 / 共 5 条 · 多出口 1 组"
        );
        let mut map = HashMap::new();
        for (position, group) in groups.iter().enumerate() {
            for &index in &group.members {
                map.insert(index, position);
            }
        }
        // 筛选按钮的数字与 visible_indexes 长度逐项一致：全部 5、已选 1、多出口 2、已失效 1。
        for (filter, expected) in [
            (SegmentFilter::All, 5),
            (SegmentFilter::Selected, 1),
            (SegmentFilter::Conflicted, 2),
            (SegmentFilter::Unreachable, 1),
        ] {
            assert_eq!(
                visible_indexes(&s, &map, "", filter).len(),
                expected,
                "筛选项 {filter:?} 的数字应为条目数 {expected}"
            );
        }
        // 多出口：1 组网段，但筛出它的全部 2 条；组数只由 conflict_groups 给出，不再有第二套计数。
        assert_eq!(
            visible_indexes(&s, &map, "", SegmentFilter::Conflicted).len(),
            2
        );
        // 与搜索叠加：按网卡名只命中 1 条；按网段公共子串命中多出口的两条，仍按条目计 3 条。
        let keyword = search_keyword("客户端乙");
        assert_eq!(
            visible_indexes(&s, &map, &keyword, SegmentFilter::All).len(),
            1
        );
        assert_eq!(
            visible_indexes(&s, &map, &keyword, SegmentFilter::Conflicted).len(),
            1
        );
        let by_cidr = search_keyword("203.0.113");
        assert_eq!(
            visible_indexes(&s, &map, &by_cidr, SegmentFilter::All).len(),
            3
        );
        assert!(visible_indexes(&s, &map, &by_cidr, SegmentFilter::Unreachable).is_empty());
    }

    #[test]
    fn empty_groups_collapse_to_one_line_title() {
        let s = sample();
        let empty: Vec<SegmentState> = Vec::new();
        assert_eq!(
            group_title(SegmentSource::Easyconnect, &empty),
            "EasyConnect（0）· 暂无条目"
        );
        assert_eq!(
            group_title(SegmentSource::Atrust, &empty),
            "aTrust（0）· 暂无条目"
        );
        // 有内容的分组标题不变。
        let other: Vec<SegmentState> = s
            .iter()
            .filter(|state| state.segment.source == SegmentSource::Other)
            .cloned()
            .collect();
        assert_eq!(group_title(SegmentSource::Other, &other), "其他（2）");
    }

    #[test]
    fn batch_action_maps_display_order_to_save_indexes() {
        use crate::share::config::Config;
        let s = sample();
        let draft = Config {
            listen_address: "192.0.2.10".into(),
            segments: s.iter().map(|state| state.segment.clone()).collect(),
            ..Default::default()
        };
        // 筛出 [0, 1, 2] 勾选：同网段只留最先出现的 0，1 不入目标；越界与重复丢弃。
        let action = batch_action(&s, &draft, &[0, 1, 2, 2, 99], true);
        match action {
            Some(Action::SetSharedMany { indexes, shared }) => {
                assert!(shared);
                assert_eq!(indexes, vec![0, 2]);
            }
            other => panic!("expected SetSharedMany, got {other:?}"),
        }
        // 取消：页面只把当前筛出且已接管的条目（0）交给 batch_action；只取消这一条。
        let action = batch_action(&s, &draft, &[0], false);
        match action {
            Some(Action::SetSharedMany { indexes, shared }) => {
                assert!(!shared);
                assert_eq!(indexes, vec![0]);
            }
            other => panic!("expected SetSharedMany, got {other:?}"),
        }
        // 草稿与状态档对不上时不产生动作。
        let shorter = Config {
            segments: draft.segments[..2].to_vec(),
            ..draft.clone()
        };
        assert!(batch_action(&s, &shorter, &[0], true).is_none());
        assert!(batch_action(&s, &draft, &[], true).is_none());
        // 手动来源：手填的来源色仍可查到。
        assert_eq!(source_badge(SegmentSource::Manual), ("手动", Tone::Warn));
        assert_eq!(source_tone(SegmentSource::Manual), Tone::Warn.colors());
    }
}
