//! 共享页：总开关、监听地址、端口、导出、链接与凭据重置。
//! 页面只应把动作交回应用壳；真正的服务调用只在应用壳里发生。

use eframe::egui;

use crate::app::ServiceSnapshot;
use crate::ui::bridge::{SensitiveAction, ShareForm, export_ready, listen_label, recent_logs};
use crate::ui::style::{self, ButtonKind as Btn, Tone};

pub struct ShareView<'a> {
    pub export: Option<&'a crate::app::ExportedText>,
    pub subscription: Option<&'a str>,
    pub import: Option<&'a str>,
    pub export_error: Option<&'a str>,
    pub export_path: Option<&'a std::path::Path>,
    pub column: f32,
}

#[derive(Debug, Clone)]
pub enum Action {
    Start,
    Stop,
    SaveSettings,
    Listen(String),
    ExportAuto(bool),
    Locate(String),
    Export,
    Subscription,
    Import,
    AskReset(SensitiveAction),
    ConfirmReset(SensitiveAction),
    CancelReset,
    /// 用户点了「主动探测」开关；由应用壳保存并触发一次探测。
    ToggleProbe(bool),
    /// 用户点了「开机自动启动」开关；由应用壳同步保存配置与注册表。
    ToggleAutostart(bool),
}

#[derive(Default)]
pub struct SharePage {
    pub copied: Option<&'static str>,
}

pub fn show(
    ui: &mut egui::Ui,
    snapshot: &ServiceSnapshot,
    form: &mut ShareForm,
    view: ShareView<'_>,
    confirm: &mut Option<SensitiveAction>,
    page: &mut SharePage,
    reveal_reset: bool,
) -> Option<Action> {
    let mut action: Option<Action> = None;
    ui.set_max_width(view.column);
    ui.add_space(4.0);

    if reveal_reset {
        // 仅隔离截图：同一批组件跳过上两段，展示隐藏控件在页面下部的位置。
        show_sections(
            ui,
            &mut SectionContext {
                snapshot,
                form,
                view,
                confirm,
                page,
                action: &mut action,
                draw_upper: false,
                render_lower: false,
            },
        )
    } else {
        egui::ScrollArea::vertical()
            .id_salt("share-scroll")
            .auto_shrink([false, false])
            .content_margin(egui::Margin::same(9))
            .show(ui, |ui| {
                show_sections(
                    ui,
                    &mut SectionContext {
                        snapshot,
                        form,
                        view,
                        confirm,
                        page,
                        action: &mut action,
                        draw_upper: true,
                        render_lower: true,
                    },
                )
            });
    }
    action
}

struct SectionContext<'a> {
    snapshot: &'a ServiceSnapshot,
    form: &'a mut ShareForm,
    view: ShareView<'a>,
    confirm: &'a mut Option<SensitiveAction>,
    page: &'a mut SharePage,
    action: &'a mut Option<Action>,
    draw_upper: bool,
    render_lower: bool,
}

fn show_sections(ui: &mut egui::Ui, ctx: &mut SectionContext<'_>) {
    let SectionContext {
        snapshot,
        form,
        view,
        confirm,
        page,
        action,
        draw_upper,
        render_lower,
    } = ctx;
    if *draw_upper {
        // 主动探测开关：状态从快照映射，页面不持有开关；点一下交给应用壳保存。
        style::section(ui, "主动探测", |ui| {
            let mut enabled = snapshot.probed_config.probe_enabled;
            let busy = snapshot.phase.is_busy();
            ui.add_enabled_ui(!busy, |ui| {
                let response = ui.checkbox(&mut enabled, "开启主动探测");
                style::button_pointer(ui, &response);
                if response.changed() {
                    **action = Some(Action::ToggleProbe(enabled));
                }
            });
            ui.label(
                egui::RichText::new(
                    "只对填了探测地址的条目各做一次 TCP 连接；不发 ping、不扫描网段。",
                )
                .color(style::MUTED),
            );
            ui.label(
                egui::RichText::new("默认关闭：只看网卡状态与路由是否存在，不主动发包。")
                    .color(style::MUTED)
                    .size(12.5),
            );
        });
        style::section(ui, "开机自动启动", |ui| {
            // 状态从快照映射，页面不持有开关；点一下交给应用壳保存。
            let mut enabled = snapshot.config.autostart;
            let response = ui.checkbox(&mut enabled, "开机自动启动");
            style::button_pointer(ui, &response);
            if response.changed() {
                **action = Some(Action::ToggleAutostart(enabled));
            }
            ui.label(
                egui::RichText::new(
                    "以当前用户身份登录 Windows 后自动在托盘里启动，不需要管理员权限。",
                )
                .color(style::MUTED),
            );
        });
        style::section(ui, "共享开关", |ui| {
            ui.horizontal_wrapped(|ui| {
                let phase = &snapshot.phase;
                if phase.is_busy() {
                    ui.add_enabled_ui(false, |ui| {
                        style::button(ui, phase.label(), Btn::Primary);
                    });
                } else if *phase == crate::app::Phase::On {
                    if style::button(ui, "关闭共享", Btn::Primary).clicked() {
                        **action = Some(Action::Stop);
                    }
                } else if style::button(ui, "开启共享", Btn::Primary).clicked() {
                    **action = Some(Action::Start);
                }
                ui.label(
                    egui::RichText::new(
                        "开启后只在本机选定地址上监听；Windows 防火墙可能询问是否放行。",
                    )
                    .color(style::MUTED),
                );
            });
            if let Some(err) = snapshot.last_error.as_deref() {
                style::banner(ui, Tone::Error, &format!("最近错误：{err}"));
            } else if let Some(notice) = snapshot.notice.as_deref() {
                ui.label(egui::RichText::new(format!("服务提示：{notice}")).color(style::MUTED));
            }
        });

        style::section(ui, "监听与端口", |ui| {
            ui.label(
                egui::RichText::new(
                    "监听地址只从下方在线网卡的候选里选择；点击「开启共享」之前不会监听。",
                )
                .color(style::MUTED),
            );
            let current = &snapshot.config.listen_address;
            let selected_text = snapshot
                .addresses
                .iter()
                .find(|(_, address)| address == current)
                .map(|(name, address)| listen_label(name, address))
                .unwrap_or_else(|| {
                    if current.is_empty() {
                        "请选择本机地址".to_owned()
                    } else {
                        format!("已保存地址 {current}")
                    }
                });
            let mut chosen = current.clone();
            ui.add_enabled_ui(!snapshot.phase.is_busy(), |ui| {
                egui::ComboBox::from_id_salt("listen-address")
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        if snapshot.addresses.is_empty() {
                            ui.label("当前没有在线的非回环 IPv4 地址。请先连网或登录后重新扫描。");
                        }
                        for (name, address) in &snapshot.addresses {
                            if ui
                                .selectable_value(
                                    &mut chosen,
                                    address.clone(),
                                    listen_label(name, address),
                                )
                                .changed()
                            {
                                **action = Some(Action::Listen(chosen.clone()));
                            }
                        }
                    });
                ui.add_space(6.0);
                let mut changed = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label("入口端口");
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut form.encrypted_port)
                                .desired_width(72.0),
                        )
                        .changed();
                    ui.label("端点端口");
                    changed |= ui
                        .add(egui::TextEdit::singleline(&mut form.serve_port).desired_width(72.0))
                        .changed();
                    ui.label("更新间隔（秒）");
                    changed |= ui
                        .add(egui::TextEdit::singleline(&mut form.interval).desired_width(72.0))
                        .changed();
                });
                if changed {
                    **action = Some(Action::SaveSettings);
                }
                let mut auto = snapshot.config.export_auto;
                ui.horizontal(|ui| {
                    ui.label("导出方式");
                    if ui
                        .radio_value(&mut auto, true, "动态（自动更新）")
                        .changed()
                    {
                        **action = Some(Action::ExportAuto(true));
                    }
                    if ui
                        .radio_value(&mut auto, false, "静态（网段写死）")
                        .changed()
                    {
                        **action = Some(Action::ExportAuto(false));
                    }
                });
            });
        });
    }

    style::section(ui, "导出与链接", |ui| {
        style::banner(
            ui,
            Tone::Warn,
            "链接等于能拿到接入密钥：订阅链接与一键导入链接只发给允许使用的人。",
        );
        ui.horizontal_wrapped(|ui| {
                    let can_export = export_ready(snapshot);
                    ui.add_enabled_ui(can_export, |ui| {
                        if style::button(ui, "导出配置文件", Btn::Primary).clicked() {
                            **action = Some(Action::Export);
                        }
                    });
                    if snapshot.config.export_auto && !can_export {
                        let reason = if snapshot.phase == crate::app::Phase::On {
                            "动态配置尚未就绪：等待端点启动成功，或出错后先重新开启共享；也可切到「静态」立即导出。"
                        } else if snapshot.phase.is_busy() {
                            "动态配置正在启停；等共享开启并确认端点就绪后才能导出，也可切到「静态」立即导出。"
                        } else {
                            "动态配置需要开启共享并确认端点就绪；也可切到「静态」（网段写死），关闭时也能导出。"
                        };
                        ui.add(egui::Label::new(egui::RichText::new(reason).color(style::MUTED)).wrap());
                    }
                    if snapshot.config.export_auto && snapshot.phase != crate::app::Phase::On {
                        ui.label(egui::RichText::new("订阅链接和一键导入链接需要开启共享。").color(style::MUTED));
                    } else if snapshot.phase != crate::app::Phase::On {
                        ui.label(egui::RichText::new("静态配置可直接导出；订阅链接和一键导入链接需要开启共享。").color(style::MUTED));
                    }
                });
        ui.horizontal_wrapped(|ui| {
            if snapshot.phase == crate::app::Phase::On {
                if style::button(ui, "显示订阅链接", Btn::Secondary).clicked() {
                    **action = Some(Action::Subscription);
                }
                if style::button(ui, "显示一键导入链接", Btn::Secondary).clicked() {
                    **action = Some(Action::Import);
                }
            }
        });
        if let Some(err) = view.export_error {
            style::banner(ui, Tone::Error, err);
        }
        if let Some(export) = view.export {
            ui.label("导出文本含接入密钥，请只交给允许使用的人。");
            if let Some(path) = view.export_path {
                ui.label(format!("已保存到：{}", path.display()));
            }
            if style::button(ui, "复制配置文本", Btn::Primary).clicked() {
                ui.ctx().copy_text(export.text.clone());
                page.copied = Some("配置文本");
            }
            style::secret_text(ui, &export.text);
        }
        if let Some(url) = view.subscription {
            ui.label("订阅链接（含订阅令牌，能取到接入密钥）");
            if style::button(ui, "复制订阅链接", Btn::Primary).clicked() {
                ui.ctx().copy_text(url.to_owned());
                page.copied = Some("订阅链接");
            }
            style::secret_text(ui, url);
        }
        if let Some(url) = view.import {
            ui.label("一键导入链接（含订阅令牌，能取到接入密钥）");
            if style::button(ui, "复制一键导入链接", Btn::Primary).clicked() {
                ui.ctx().copy_text(url.to_owned());
                page.copied = Some("一键导入链接");
            }
            style::secret_text(ui, url);
        }
        if let Some(what) = page.copied {
            ui.label(format!("已复制{what}"));
        }
        // 导入只带入节点和规则。对端 FlClash 有两处默认设置会把内网网段绕开，不说的话
        // 对方会看到「已连接但访问不了」——这是实测中最常卡住的地方，所以在复制链接的
        // 同一个地方提醒。
        if view.subscription.is_some() || view.import.is_some() {
            ui.add_space(6.0);
            style::section(ui, "对方导入后还要做两步", |ui| {
                ui.label(
                    egui::RichText::new(
                        "一键导入只带入节点和规则。FlClash 默认绕过内网网段，不处理的话会「显示已连接，但访问不了」：",
                    )
                    .color(style::MUTED),
                );
                ui.label("1. 只用浏览器访问：把要访问的网段从系统代理的绕行名单里去掉（默认绕过 10.*、172.16.*、192.168.*）。");
                ui.label("2. 要用 SSH、数据库等不走系统代理的程序：打开「虚拟网卡」，并关掉「绕过私有地址」。");
                ui.label(
                    egui::RichText::new(
                        "对方的电脑上不要同时开另一个带虚拟网卡的代理工具，两个会抢流量。",
                    )
                    .color(style::MUTED),
                );
            });
        }
    });

    style::section(ui, "重新生成凭据", |ui| {
        ui.label(
            egui::RichText::new("重新生成会让相应的旧密钥、令牌或链接全部失效；确认后才执行。")
                .color(style::MUTED),
        );
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!snapshot.phase.is_busy(), |ui| {
                for (label, act) in [
                    ("重新生成订阅令牌", SensitiveAction::ResetProfile),
                    ("重新生成规则令牌", SensitiveAction::ResetRules),
                    ("重新生成接入密钥", SensitiveAction::ResetKey),
                ] {
                    if style::button(ui, label, Btn::Danger).clicked() {
                        **action = Some(Action::AskReset(act));
                    }
                }
            });
        });
        if let Some(act) = *confirm {
            style::warning_group(ui, |ui| {
                ui.label(egui::RichText::new(format!("二次确认：{}？", act.title())).strong());
                ui.add(egui::Label::new(act.consequence()).wrap());
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!snapshot.phase.is_busy(), |ui| {
                        if style::button(ui, "确认并重新生成", Btn::Danger).clicked() {
                            **action = Some(Action::ConfirmReset(*act));
                        }
                    });
                    if style::button(ui, "取消", Btn::Secondary).clicked() {
                        **action = Some(Action::CancelReset);
                    }
                });
            });
        }
    });

    style::section(ui, "内核位置", |ui| {
        ui.label(egui::RichText::new("默认在安装目录查找 core\\mihomo.exe；找不到或想换内核时，填写可执行文件的完整路径。").color(style::MUTED));
        ui.horizontal(|ui| {
            ui.label("内核路径");
            let editable = snapshot.phase == crate::app::Phase::Off;
            let edit = ui.add_enabled(
                editable,
                egui::TextEdit::singleline(&mut form.mihomo)
                    .desired_width(400.0)
                    .hint_text("填写内核可执行文件的完整路径"),
            );
            if ui
                .add_enabled(
                    editable && (edit.lost_focus() || edit.changed()),
                    egui::Button::new("定位内核"),
                )
                .clicked()
            {
                **action = Some(Action::Locate(form.mihomo.clone()));
            }
            if edit.changed() {
                **action = Some(Action::Locate(form.mihomo.clone()));
            }
        });
        ui.label(egui::RichText::new("更换内核后需要重启 SegShare 才会启用。").color(style::MUTED));
        if snapshot.phase != crate::app::Phase::Off {
            style::banner(
                ui,
                Tone::Warn,
                "共享正在进行：现在保存不影响正在进行的共享，重启 SegShare 后才会启用新内核。",
            );
        }
    });

    style::section(ui, "最近流水", |ui| {
        if snapshot.logs.is_empty() {
            ui.label(egui::RichText::new("暂无流水。").color(style::MUTED));
        } else {
            egui::ScrollArea::vertical()
                .id_salt("recent-log-scroll")
                .max_height(150.0)
                .show(ui, |ui| {
                    for entry in recent_logs(&snapshot.logs) {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(entry.to_string())
                                    .monospace()
                                    .size(12.0),
                            )
                            .wrap(),
                        );
                    }
                });
        }
    });
    if *render_lower {
        ui.allocate_space(egui::vec2(0.0, 60.0));
    }
}

/// 顶部状态：醒目的色条标记与文字并列，不只依赖颜色；网络地址与秘密不在这里出现。
pub fn status_strip(ui: &mut egui::Ui, snapshot: &ServiceSnapshot) {
    ui.horizontal_wrapped(|ui| {
        style::badge(
            ui,
            style::status_tone(&snapshot.phase),
            &format!("状态：{}", snapshot.phase.label()),
        );
        if let Some(port) = snapshot.serve_port {
            ui.label(format!("实际端点端口：{port}"));
        }
        // `active_count` 是「按当前配置和可达性会下发的网段数」。共享关着时没有任何网段在生效，
        // 它只是开启后会下发的数量——文案要说准，不能让用户以为关着也在共享。
        if snapshot.phase == crate::app::Phase::On {
            ui.label(format!("当前生效网段：{}", snapshot.active_count));
        } else {
            ui.label(format!("开启后将生效的网段：{}", snapshot.active_count));
        }
    });
    if let Some(message) = snapshot
        .last_error
        .as_deref()
        .or(snapshot.notice.as_deref())
    {
        let tone = if snapshot.last_error.is_some() {
            Tone::Error
        } else {
            Tone::Neutral
        };
        style::banner(ui, tone, message);
    }
}
