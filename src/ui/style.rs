//! 亮色主题集中配置：纯色与描边、悬停和焦点状态、字号间距。没有新增图标字体或图片纹理。
//! 面板与输入框只做矢量圆角；页面不保留上一页状态。

use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Response, Stroke, Visuals,
};

pub const PRIMARY: Color32 = Color32::from_rgb(0x1e, 0x7b, 0x46);
pub const PRIMARY_HOVER: Color32 = Color32::from_rgb(0x25, 0x85, 0x4e);
pub const PRIMARY_ACTIVE: Color32 = Color32::from_rgb(0x17, 0x62, 0x38);
pub const PRIMARY_SOFT: Color32 = Color32::from_rgb(0xe5, 0xf2, 0xea);
pub const DANGER: Color32 = Color32::from_rgb(0xb4, 0x32, 0x32);
pub const DANGER_HOVER: Color32 = Color32::from_rgb(0xc9, 0x3d, 0x3d);
pub const DANGER_ACTIVE: Color32 = Color32::from_rgb(0x8b, 0x23, 0x23);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(0xfd, 0xed, 0xed);
pub const TEXT: Color32 = Color32::from_rgb(0x1f, 0x2c, 0x26);
pub const MUTED: Color32 = Color32::from_rgb(0x4c, 0x5f, 0x55);
/// 页面底色。比卡片白底深一档，卡片靠这个色差「浮」出来，不用再加阴影。
pub const PAGE: Color32 = Color32::from_rgb(0xe9, 0xef, 0xeb);
pub const SURFACE: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
/// 悬停：比白底只深一点，轻。
pub const ROW_HOVER: Color32 = Color32::from_rgb(0xdf, 0xf1, 0xe6);
/// 已选：饱和度明显高于悬停，「未选 → 悬停 → 已选」一眼能排出三档；左侧再配主色竖条。
pub const ROW_ACTIVE: Color32 = Color32::from_rgb(0xb2, 0xdc, 0xbf);
pub const BORDER: Color32 = Color32::from_rgb(0x81, 0x99, 0x8c);
pub const HOVER_BORDER: Color32 = Color32::from_rgb(0x22, 0x5b, 0x3b);
pub const DISABLED_FILL: Color32 = Color32::from_rgb(0xe0, 0xe5, 0xe2);
pub const DISABLED_TEXT: Color32 = Color32::from_rgb(0x52, 0x60, 0x59);
pub const DISABLED_BORDER: Color32 = Color32::from_rgb(0xbb, 0xc7, 0xc0);
pub const WARN: Color32 = Color32::from_rgb(0x87, 0x56, 0x00);
pub const WARN_SOFT: Color32 = Color32::from_rgb(0xff, 0xf4, 0xd9);
pub const BUSY: Color32 = Color32::from_rgb(0x1b, 0x5f, 0x9e);
pub const BUSY_SOFT: Color32 = Color32::from_rgb(0xe7, 0xf0, 0xfa);
pub const OFF: Color32 = Color32::from_rgb(0x51, 0x60, 0x68);
pub const OFF_SOFT: Color32 = Color32::from_rgb(0xe9, 0xed, 0xef);

#[derive(Clone, Copy)]
pub enum ButtonKind {
    Primary,
    Danger,
    Secondary,
}

/// 状态色只表示语义；调用方在色标旁同时写“已开启、已关闭、正在开启、出错”等文字。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    On,
    Off,
    Busy,
    Error,
    Warn,
    Neutral,
}

impl Tone {
    pub fn colors(self) -> (Color32, Color32) {
        match self {
            Self::On => (PRIMARY_ACTIVE, PRIMARY_SOFT),
            Self::Off => (OFF, OFF_SOFT),
            Self::Busy => (BUSY, BUSY_SOFT),
            Self::Error => (DANGER_ACTIVE, DANGER_SOFT),
            Self::Warn => (WARN, WARN_SOFT),
            Self::Neutral => (MUTED, PAGE),
        }
    }
}

pub fn install(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    let mut style = (*ctx.style_of(egui::Theme::Light)).clone();
    let mut visuals = Visuals::light();
    visuals.override_text_color = None;
    visuals.weak_text_color = Some(MUTED);
    visuals.panel_fill = PAGE;
    visuals.window_fill = SURFACE;
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.window_shadow = egui::Shadow::NONE;
    visuals.popup_shadow = egui::Shadow::NONE;
    visuals.extreme_bg_color = SURFACE;
    visuals.text_edit_bg_color = Some(SURFACE);
    visuals.faint_bg_color = PRIMARY_SOFT;
    visuals.selection.bg_fill = PRIMARY_SOFT;
    visuals.selection.stroke = Stroke::new(1.0, PRIMARY_ACTIVE);
    visuals.hyperlink_color = PRIMARY_ACTIVE;
    visuals.text_cursor.stroke = Stroke::new(2.0, PRIMARY_ACTIVE);
    visuals.error_fg_color = DANGER_ACTIVE;
    visuals.warn_fg_color = WARN;
    visuals.interact_cursor = Some(CursorIcon::PointingHand);
    visuals.disabled_alpha = 1.0;
    let parts = |fill, border, text| egui::style::WidgetVisuals {
        weak_bg_fill: fill,
        bg_fill: fill,
        bg_stroke: Stroke::new(1.0, border),
        fg_stroke: Stroke::new(1.0, text),
        corner_radius: CornerRadius::same(8),
        expansion: 0.0,
    };
    visuals.widgets = egui::style::Widgets {
        noninteractive: parts(PAGE, BORDER, TEXT),
        inactive: parts(SURFACE, BORDER, TEXT),
        hovered: parts(PRIMARY_SOFT, HOVER_BORDER, TEXT),
        active: parts(ROW_ACTIVE, PRIMARY_ACTIVE, TEXT),
        open: parts(PRIMARY_SOFT, PRIMARY_ACTIVE, TEXT),
    };
    // 勾选框架用 bg_fill；普通次要按钮用弱底色。选中时以主色实底和白勾区分。
    visuals.widgets.inactive.bg_fill = PRIMARY_ACTIVE;
    visuals.widgets.hovered.bg_fill = PRIMARY_ACTIVE;
    visuals.widgets.active.bg_fill = PRIMARY_ACTIVE;
    visuals.widgets.open.bg_fill = PRIMARY_ACTIVE;
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(48.0, 36.0);
    style.spacing.combo_width = 260.0;
    style.spacing.combo_height = 280.0;
    style.spacing.icon_width = 22.0;
    style.spacing.icon_width_inner = 10.0;
    style.spacing.icon_spacing = 8.0;
    style.spacing.menu_margin = egui::Margin::same(5);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.text_styles = [
        (
            egui::TextStyle::Heading,
            FontId::new(18.0, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Body,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Small,
            FontId::new(12.5, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        ),
    ]
    .into();
    ctx.set_style_of(egui::Theme::Light, style);
}

pub fn pointer(ui: &egui::Ui, response: &Response) {
    if response.hovered() {
        ui.output_mut(|output| output.cursor_icon = CursorIcon::PointingHand);
    }
}

pub fn button_pointer(ui: &egui::Ui, response: &Response) {
    if response.enabled() && response.hovered() {
        ui.output_mut(|output| output.cursor_icon = CursorIcon::PointingHand);
    }
}

pub struct ButtonPalette {
    pub fill: Color32,
    pub border: Color32,
    pub text: Color32,
}

/// 主色/危险色在悬停变亮、按下变暗；禁用一律灰。状态表与绘图分开，以免失焦时误显示可用。
pub fn button_palette(
    kind: ButtonKind,
    disabled: bool,
    pressed: bool,
    hovered: bool,
) -> ButtonPalette {
    if disabled {
        return ButtonPalette {
            fill: DISABLED_FILL,
            border: DISABLED_BORDER,
            text: DISABLED_TEXT,
        };
    }
    let (fill, hover, active, text) = match kind {
        ButtonKind::Primary => (PRIMARY, PRIMARY_HOVER, PRIMARY_ACTIVE, Color32::WHITE),
        ButtonKind::Danger => (DANGER, DANGER_HOVER, DANGER_ACTIVE, Color32::WHITE),
        ButtonKind::Secondary => (SURFACE, PRIMARY_SOFT, ROW_ACTIVE, TEXT),
    };
    match (pressed, hovered) {
        (true, _) => ButtonPalette {
            fill: active,
            border: active,
            text,
        },
        (false, true) => ButtonPalette {
            fill: hover,
            border: if matches!(kind, ButtonKind::Secondary) {
                HOVER_BORDER
            } else {
                fill
            },
            text,
        },
        (false, false) => ButtonPalette {
            fill,
            border: if matches!(kind, ButtonKind::Secondary) {
                BORDER
            } else {
                fill
            },
            text,
        },
    }
}

/// 以 egui 的 galley 绘字，六个常用操作保持一致高度和描边；这里只定义矢量样式。
pub fn button(ui: &mut egui::Ui, label: &str, kind: ButtonKind) -> Response {
    let galley = egui::WidgetText::from(label).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Button,
    );
    let enabled = ui.is_enabled();
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(galley.size().x + 30.0, 36.0),
        egui::Sense::click(),
    );
    if enabled {
        button_pointer(ui, &response);
    }
    if ui.is_rect_visible(rect) {
        let palette = button_palette(
            kind,
            !enabled,
            response.is_pointer_button_down_on(),
            response.hovered(),
        );
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), palette.fill);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, palette.border),
            egui::StrokeKind::Inside,
        );
        ui.painter()
            .galley(rect.center() - galley.size() / 2.0, galley, palette.text);
    }
    response
}

pub fn banner(ui: &mut egui::Ui, tone: Tone, text: &str) {
    let (fg, bg) = tone.colors();
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(egui::RichText::new(text).color(fg).size(13.5)).wrap());
        });
}

pub fn badge(ui: &mut egui::Ui, tone: Tone, text: &str) {
    let (fg, bg) = tone.colors();
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).strong().size(13.0));
        });
}

/// 标题标识只用几个小圆和纯色圆角方块绘制，不使用图片纹理。
pub fn brand(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), PRIMARY_ACTIVE);
        for (dx, dy) in [(0.29, 0.42), (0.42, 0.62), (0.62, 0.42), (0.74, 0.62)] {
            let p = rect.min + egui::vec2(26.0 * dx, 26.0 * dy);
            ui.painter().circle_filled(p, 2.4, Color32::WHITE);
        }
        ui.label(
            egui::RichText::new("SegShare")
                .strong()
                .color(TEXT)
                .size(22.0),
        );
    });
}

pub fn tab(ui: &mut egui::Ui, text: &str, selected: bool) -> Response {
    let (fill, border, fg) = if selected {
        (PRIMARY_ACTIVE, PRIMARY_ACTIVE, Color32::WHITE)
    } else {
        (SURFACE, BORDER, TEXT)
    };
    let res = ui.add(
        egui::Button::new(egui::RichText::new(text).strong().color(fg))
            .fill(fill)
            .stroke(Stroke::new(1.0, border))
            .min_size(egui::vec2(76.0, 36.0))
            .corner_radius(8),
    );
    button_pointer(ui, &res);
    res
}

/// 带描边的白色分组面板；标题 18 点加粗，正文 14 点，辅助 12.5 点。只用纯色填充和一像素边线。
pub fn section(ui: &mut egui::Ui, title: &str, content: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::symmetric(18, 14))
        .outer_margin(egui::Margin::symmetric(0, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(title).strong().color(TEXT).size(18.0));
            ui.add_space(2.0);
            content(ui);
        });
}

pub fn warning_group(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) {
    let (fg, bg) = Tone::Warn.colors();
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui);
        });
}

/// 敏感文本只在当前页存活；用带边框的等宽区域展示，不进日志。
pub fn secret_text(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(PAGE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(egui::RichText::new(text).monospace().size(12.5)).wrap());
        });
}

pub fn status_tone(phase: &crate::app::Phase) -> Tone {
    match phase {
        crate::app::Phase::On => Tone::On,
        crate::app::Phase::Off => Tone::Off,
        crate::app::Phase::Starting | crate::app::Phase::Stopping => Tone::Busy,
        crate::app::Phase::Error(_) => Tone::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrast(a: Color32, b: Color32) -> f32 {
        fn lin(v: u8) -> f32 {
            let x = f32::from(v) / 255.0;
            if x <= 0.04045 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            }
        }
        let la = 0.2126 * lin(a.r()) + 0.7152 * lin(a.g()) + 0.0722 * lin(a.b());
        let lb = 0.2126 * lin(b.r()) + 0.7152 * lin(b.g()) + 0.0722 * lin(b.b());
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    #[test]
    fn colors_keep_text_readable_and_states_distinct() {
        for (bg, fg) in [
            (PRIMARY, Color32::WHITE),
            (PRIMARY_HOVER, Color32::WHITE),
            (PRIMARY_ACTIVE, Color32::WHITE),
            (DANGER, Color32::WHITE),
            (DANGER_HOVER, Color32::WHITE),
            (DANGER_ACTIVE, Color32::WHITE),
            (SURFACE, TEXT),
            (SURFACE, MUTED),
            (PAGE, TEXT),
            (DISABLED_FILL, DISABLED_TEXT),
        ] {
            assert!(contrast(bg, fg) >= 4.5, "contrast {bg:?} / {fg:?}");
        }
        let tones = [
            Tone::On,
            Tone::Off,
            Tone::Busy,
            Tone::Error,
            Tone::Warn,
            Tone::Neutral,
        ];
        for (i, a) in tones.iter().enumerate() {
            for b in &tones[i + 1..] {
                assert_ne!(a.colors().0, b.colors().0);
            }
        }
        let primary = |disabled, pressed, hovered| {
            button_palette(ButtonKind::Primary, disabled, pressed, hovered).fill
        };
        assert_eq!(primary(false, false, false), PRIMARY);
        assert_eq!(primary(false, false, true), PRIMARY_HOVER);
        assert_eq!(primary(false, true, false), PRIMARY_ACTIVE);
        assert_eq!(primary(true, false, true), DISABLED_FILL);
        assert_ne!(
            button_palette(ButtonKind::Danger, false, false, false).fill,
            PRIMARY
        );
    }
}
