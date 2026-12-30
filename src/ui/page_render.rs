//! 页面只负责布局和生成动作；不持有服务、凭据管理器或跨页面的重状态。

use eframe::egui;

use crate::app::{ExportedText, ServiceSnapshot};
use crate::ui::app::ShareAction;
use crate::ui::bridge::{SensitiveAction, ShareForm};
use crate::ui::pages::share::{Action as PageAction, SharePage, ShareView};

/// 共享页引用的秘密内容只在当前帧借用，不进入页面结构。
pub struct OverlayView<'a> {
    pub export: Option<&'a ExportedText>,
    pub subscription: Option<&'a str>,
    pub import: Option<&'a str>,
    pub export_error: Option<&'a str>,
    pub export_path: Option<&'a std::path::Path>,
}

/// 渲染共享页，把它的动作映射成应用壳动作。
pub fn render_share(
    ui: &mut egui::Ui,
    snapshot: &ServiceSnapshot,
    page: &mut Option<SharePage>,
    form: &mut ShareForm,
    sensitive_action: &mut Option<SensitiveAction>,
    overlay: &OverlayView<'_>,
    column: f32,
) -> Option<ShareAction> {
    let page = page.get_or_insert_with(SharePage::default);
    let view = ShareView {
        export: overlay.export,
        subscription: overlay.subscription,
        import: overlay.import,
        export_error: overlay.export_error,
        export_path: overlay.export_path,
        column,
    };
    let action = crate::ui::pages::share::show(
        ui,
        snapshot,
        form,
        view,
        sensitive_action,
        page,
        crate::ui::bridge::selftest_share_scrolled_to_reset(),
    )?;
    Some(match action {
        PageAction::Start => ShareAction::Start,
        PageAction::Stop => ShareAction::Stop,
        PageAction::SaveSettings => ShareAction::SaveSettings,
        PageAction::Listen(address) => ShareAction::ChooseListen(address),
        PageAction::ExportAuto(auto) => ShareAction::ChooseExport(auto),
        PageAction::ToggleProbe(enabled) => ShareAction::ToggleProbe(enabled),
        PageAction::ToggleAutostart(enabled) => ShareAction::ToggleAutostart(enabled),
        PageAction::Locate(path) => ShareAction::Locate(path),
        PageAction::Export => ShareAction::Export,
        PageAction::Subscription => ShareAction::ShowSubscription,
        PageAction::Import => ShareAction::ShowImport,
        PageAction::AskReset(action) => ShareAction::AskReset(action),
        PageAction::ConfirmReset(action) => ShareAction::ConfirmReset(action),
        PageAction::CancelReset => ShareAction::CancelReset,
    })
}
