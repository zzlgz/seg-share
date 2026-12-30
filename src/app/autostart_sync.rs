//! 开机自启的配置同步：`Config.autostart` 是用户想要的，注册表启动项才是系统实际会不会自启。
//!
//! 注册表访问通过 [`AutostartRegistry`] 注入，单元测试使用内存假实现，不接触真实注册表。

use crate::platform::autostart;
use crate::share::config::{self, Config};

/// 启动项的后端：真实实现读写当前用户的 Run 键，测试用内存假实现。
pub trait AutostartRegistry {
    fn enabled(&self) -> Result<bool, String>;
    fn set(&self, enabled: bool) -> Result<(), String>;
}

/// 真实的当前用户注册表启动项。
#[derive(Debug, Default)]
pub struct SystemAutostart;

impl AutostartRegistry for SystemAutostart {
    fn enabled(&self) -> Result<bool, String> {
        autostart::enabled()
    }
    fn set(&self, enabled: bool) -> Result<(), String> {
        autostart::set(enabled)
    }
}

/// 程序启动时以注册表为准修正内存和配置文件里的 `autostart`。
///
/// 读注册表失败时返回错误，不写配置、不覆盖内存里的值。一致时不写盘。
pub fn sync_on_start(
    config: &mut Config,
    path: &std::path::Path,
    registry: &dyn AutostartRegistry,
) -> Result<(), String> {
    let actual = registry.enabled()?;
    let wanted = config.autostart;
    if actual == wanted {
        return Ok(());
    }
    let mut next = config.clone();
    next.autostart = actual;
    // 只改自启字段，不重新校验其他字段；旧配置里别的值保持原样。
    config::save(path, &next)?;
    config.autostart = actual;
    Ok(())
}

/// 按用户要求开关自启：先把 `autostart` 写入配置，再写注册表。
///
/// 写配置失败时不动注册表；配置已写盘而注册表写失败时，把配置里的
/// `autostart` 改回原值并再次写盘。回滚失败会一并报告。
pub fn apply_toggle(
    config: &mut Config,
    path: &std::path::Path,
    registry: &dyn AutostartRegistry,
    want: bool,
) -> Result<(), String> {
    let old_config = config.clone();
    let mut next = config.clone();
    next.autostart = want;
    config::save(path, &next)?;
    if let Err(error) = registry.set(want) {
        // 配置已经写盘：恢复旧配置；恢复失败也要把原因带回去。
        let mut message = format!("开机自启设置失败：{error}");
        if let Err(undo) = config::save(path, &old_config) {
            message.push_str(&format!("；恢复旧配置也失败：{undo}"));
        }
        // 注册表写入失败按未改变处理，内存里也保留原值。
        config.autostart = old_config.autostart;
        return Err(message);
    }
    config.autostart = want;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;

    struct FakeRegistry {
        state: Mutex<FakeState>,
    }
    struct FakeState {
        enabled: bool,
        fail_read: bool,
        fail_write: bool,
        writes: Vec<bool>,
    }
    impl FakeRegistry {
        fn new(enabled: bool) -> Self {
            Self {
                state: Mutex::new(FakeState {
                    enabled,
                    fail_read: false,
                    fail_write: false,
                    writes: Vec::new(),
                }),
            }
        }
        fn fail_write(&self, fail: bool) {
            self.state.lock().unwrap().fail_write = fail;
        }
        fn writes(&self) -> Vec<bool> {
            self.state.lock().unwrap().writes.clone()
        }
        fn enabled_now(&self) -> bool {
            self.state.lock().unwrap().enabled
        }
    }
    impl AutostartRegistry for FakeRegistry {
        fn enabled(&self) -> Result<bool, String> {
            let state = self.state.lock().unwrap();
            if state.fail_read {
                Err("读注册表失败".to_owned())
            } else {
                Ok(state.enabled)
            }
        }
        fn set(&self, enabled: bool) -> Result<(), String> {
            let mut state = self.state.lock().unwrap();
            state.writes.push(enabled);
            if state.fail_write {
                return Err("写注册表失败".to_owned());
            }
            state.enabled = enabled;
            Ok(())
        }
    }

    fn temp_config(label: &str) -> (PathBuf, PathBuf) {
        let nonce = std::sync::atomic::AtomicUsize::new(0);
        let _ = nonce.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "segshare-autostart-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, b"{}").unwrap();
        (dir, path)
    }

    fn cleanup(dir: &PathBuf) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn start_sync_uses_registry_and_persists_only_on_change() {
        let (dir, path) = temp_config("start-sync");
        let registry = FakeRegistry::new(true);
        let mut config = Config {
            autostart: false,
            ..Config::default()
        };
        config::save(&path, &config).unwrap();
        sync_on_start(&mut config, &path, &registry).unwrap();
        assert!(config.autostart);
        assert!(config::load(&path).unwrap().autostart);
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        sync_on_start(&mut config, &path, &registry).unwrap();
        assert_eq!(
            before,
            std::fs::metadata(&path).unwrap().modified().unwrap()
        );
        assert!(config::load(&path).unwrap().autostart);
        cleanup(&dir);
    }

    #[test]
    fn toggle_writes_config_and_registry_and_rolls_back_on_write_failure() {
        let (dir, path) = temp_config("toggle");
        let mut config = Config::default();
        config::save(&path, &config).unwrap();
        let registry = FakeRegistry::new(false);
        apply_toggle(&mut config, &path, &registry, true).unwrap();
        assert!(config.autostart && config::load(&path).unwrap().autostart);
        assert!(registry.enabled_now());
        assert_eq!(registry.writes(), vec![true]);
        apply_toggle(&mut config, &path, &registry, false).unwrap();
        assert_eq!(registry.writes(), vec![true, false]);
        registry.fail_write(true);
        let err = apply_toggle(&mut config, &path, &registry, true).unwrap_err();
        assert!(err.contains("写注册表失败"), "{err}");
        assert!(!config.autostart && !config::load(&path).unwrap().autostart);
        assert!(!registry.enabled_now());
        assert_eq!(registry.writes(), vec![true, false, true]);
        cleanup(&dir);
    }

    #[test]
    fn toggle_does_not_touch_registry_when_config_write_fails() {
        let (dir, path) = temp_config("toggle-config-fail");
        let mut config = Config::default();
        config::save(&path, &config).unwrap();
        let registry = FakeRegistry::new(false);
        std::fs::create_dir(dir.join("config.json.tmp")).unwrap();
        assert!(apply_toggle(&mut config, &path, &registry, true).is_err());
        assert!(!config.autostart);
        assert!(registry.writes().is_empty());
        cleanup(&dir);
    }

    #[test]
    fn start_sync_does_not_touch_config_when_registry_read_fails() {
        let (dir, path) = temp_config("start-read-fail");
        let registry = FakeRegistry::new(false);
        registry.state.lock().unwrap().fail_read = true;
        let mut config = Config {
            autostart: true,
            ..Config::default()
        };
        config::save(&path, &config).unwrap();
        assert!(sync_on_start(&mut config, &path, &registry).is_err());
        assert!(config.autostart && config::load(&path).unwrap().autostart);
        cleanup(&dir);
    }
}
