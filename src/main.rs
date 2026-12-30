//! SegShare 桌面入口：单实例 → 托盘 → eframe 主窗口。界面不变量见 [`segshare::ui`]。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Arc;

use segshare::platform::single_instance::{InstanceGuard, ShowSignal};
use segshare::ui::app::{
    SegShareApp, Shared, WINDOW_SIZE, create_tray, spawn_tray_worker, terminate_after_shutdown,
};
use segshare::ui::bridge::{default_mihomo, hide_window, open_service, read_kernel_override};

/// release 没有控制台。只把提示交给系统消息框，不写文件、不记录任何秘密。
#[cfg(windows)]
fn report(text: &str, title: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: 两段 UTF-16 缓冲以 0 结尾，只在调用期间有效。
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        )
    };
}

#[cfg(not(windows))]
fn report(text: &str, _title: &str) {
    eprintln!("{text}");
}

thread_local! {
    /// 根视口的唤回事件句柄。与托盘一样，留在实际创建它们的主线程，不跨线程移动。
    static SIGNAL_HELD: std::cell::RefCell<Option<ShowSignal>> = const { std::cell::RefCell::new(None) };
}

fn run() -> Result<(), String> {
    let Some(_guard) = InstanceGuard::acquire()? else {
        wake_running_instance();
    };
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(PathBuf::from))
        .unwrap_or_default();
    let home = std::env::var_os("SEGSHARE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let shared_root_for_export = home
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("SegShare"));
    let mut startup_note = None;
    let mut kernel_override = None;
    let mut kernel_path = default_mihomo(&exe_dir);
    if let Err(error) = resolve_kernel_override(&home, &mut kernel_path, &mut kernel_override) {
        startup_note = Some(error);
    }
    let service = open_service(home.as_deref(), kernel_path.clone())?;
    let shared = Arc::new(Shared::new(Some(shared_root_for_export)));
    let hide_to_tray =
        std::env::args().any(|arg| arg == segshare::platform::autostart::AUTOSTART_FLAG);
    let tray = create_tray()?;
    let tray_ids = tray.menu_ids();
    let shared_for_run = Arc::clone(&shared);
    let service_for_run = Arc::clone(&service);
    let signal_shared = Arc::clone(&shared);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("SegShare")
            .with_inner_size(WINDOW_SIZE)
            .with_min_inner_size([680.0, 500.0])
            .with_visible(!hide_to_tray),
        renderer: eframe::Renderer::Glow,
        persist_window: false,
        ..Default::default()
    };
    let result = eframe::run_native(
        "SegShare",
        options,
        Box::new(
            move |cc| -> Result<Box<dyn eframe::App>, Box<dyn std::error::Error + Send + Sync>> {
                let mut signal = ShowSignal::create()?;
                shared_for_run.attach_wake_context(&cc.egui_ctx);
                signal.watch({
                    let show_target = Arc::clone(&signal_shared);
                    move || show_target.request_show()
                })?;
                SIGNAL_HELD.with(|value| {
                    let _ = value.borrow_mut().insert(signal);
                });
                if hide_to_tray {
                    signal_shared.set_window_visible(false);
                }
                let mut app = SegShareApp::new(
                    Arc::clone(&shared_for_run),
                    Arc::clone(&service_for_run),
                    kernel_path.clone(),
                    kernel_override.clone(),
                    &cc.egui_ctx,
                    tray,
                );
                app.startup_note = startup_note;
                if hide_to_tray {
                    hide_window(&cc.egui_ctx);
                }
                spawn_tray_worker(
                    cc.egui_ctx.clone(),
                    Arc::clone(&service_for_run),
                    Arc::clone(&shared_for_run),
                    tray_ids,
                );
                Ok(Box::new(app))
            },
        ),
    );
    if result.is_ok() {
        terminate_after_shutdown(&service);
    }
    result.map_err(|error| format!("SegShare 窗口退出失败：{error}"))
}
/// 第二个实例通知第一个实例唤回主窗口，然后直接退出；不弹阻塞提示框。
fn wake_running_instance() -> ! {
    if let Err(error) = segshare::platform::single_instance::wake_running() {
        report(
            &format!("SegShare 已经在运行，但唤回主窗口失败：{error}"),
            "SegShare",
        );
    }
    std::process::exit(0)
}

/// 配置目录里的单行内核覆盖决定服务创建时使用的路径。
///
/// 记录指向的文件不存在时，删掉这条记录并回退到默认内核：下次启动不再提示。
/// 否则一条失效的记录会让每次启动都弹同一个警示，而且用户没有办法清掉它。
fn resolve_kernel_override(
    home: &Option<PathBuf>,
    kernel_path: &mut PathBuf,
    kernel_override: &mut Option<PathBuf>,
) -> Result<(), String> {
    let file = match home {
        Some(root) => root.join("kernel-path.txt"),
        None => segshare::platform::paths::kernel_path_file()?,
    };
    let Some(path) = read_kernel_override(&file)? else {
        return Ok(());
    };
    if path.is_file() {
        *kernel_path = path.clone();
        *kernel_override = Some(path);
        Ok(())
    } else {
        let removed = std::fs::remove_file(&file).is_ok();
        Err(if removed {
            "之前定位的内核文件已不存在，已清除这条记录并改用默认内核。".to_owned()
        } else {
            "之前定位的内核文件已不存在，本次改用默认内核。".to_owned()
        })
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Err(error) = run() {
        report(&format!("SegShare 无法启动：{error}"), "SegShare");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use segshare::ui::app::save_kernel_override;

    #[test]
    fn kernel_override_resolution_uses_exact_existing_file_and_fallback() {
        let root = std::env::temp_dir().join(format!("segshare-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let home = Some(root.clone());
        let mut path = PathBuf::from("core/mihomo.exe");
        let mut found = None;
        assert_eq!(
            resolve_kernel_override(&home, &mut path, &mut found),
            Ok(())
        );
        assert_eq!(path, PathBuf::from("core/mihomo.exe"));
        assert!(found.is_none());
        let custom = root.join("custom-mihomo.exe");
        std::fs::write(&custom, b"MZ").unwrap();
        let old_home = std::env::var_os("SEGSHARE_HOME");
        // SAFETY: 本测试只改自己的隔离变量，并在 finally 后恢复；单线程运行。
        unsafe { std::env::set_var("SEGSHARE_HOME", &root) };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            save_kernel_override(&custom).unwrap();
            assert_eq!(
                resolve_kernel_override(&home, &mut path, &mut found),
                Ok(())
            );
            assert_eq!(path, custom);
            assert_eq!(found.as_deref(), Some(custom.as_path()));
        }));
        // SAFETY: 恢复测试之前的环境。
        unsafe {
            match old_home {
                Some(value) => std::env::set_var("SEGSHARE_HOME", value),
                None => std::env::remove_var("SEGSHARE_HOME"),
            }
        }
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
        let _ = std::fs::remove_dir_all(root);
    }
}
