//! 开机自启：当前用户的注册表启动项，不写启动文件夹，不建计划任务，不需要管理员权限。
//!
//! 值名固定为 `SegShare`，数据是带引号的可执行文件完整路径加 `--autostart`。
//! 单元测试只验证字符串规则，不调用这里的注册表函数。

use std::path::Path;

/// 写入 `--autostart` 的启动参数；与入口参数解析共用同一常量。
pub const AUTOSTART_FLAG: &str = "--autostart";

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "SegShare";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: 句柄由 RegOpenKeyExW 成功返回，只在这里关闭一次。
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn open_run(access: u32) -> Result<Key, WIN32_ERROR> {
        let subkey = wide(RUN_KEY);
        let mut key = std::ptr::null_mut();
        // SAFETY: subkey 以 0 结尾；key 只在成功时写入并由 Key 负责关闭。
        let result =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut key) };
        if result == ERROR_SUCCESS {
            Ok(Key(key))
        } else {
            Err(result)
        }
    }

    /// 读取当前用户的启动项。
    pub(super) fn enabled() -> Result<bool, String> {
        let key = match open_run(KEY_READ) {
            Ok(key) => key,
            // 没有 Run 键，就没有 SegShare 启动值。
            Err(ERROR_FILE_NOT_FOUND) => return Ok(false),
            Err(error) => return Err(format!("无法打开当前用户的启动项：{error}")),
        };
        let name = wide(VALUE_NAME);
        let mut size: u32 = 0;
        let mut kind: REG_VALUE_TYPE = 0;
        // SAFETY: 第一次查询同时取类型与所需字节数，数据指针为 null。
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if result != ERROR_SUCCESS {
            return Err(format!("无法读取当前用户的启动项：{result}"));
        }
        if kind != REG_SZ {
            return Err(format!(
                "启动项 SegShare 不是文本值（类型 {kind}），请在注册表编辑器中检查"
            ));
        }
        let mut bytes = vec![0u8; (size as usize).max(2)];
        let mut read = bytes.len() as u32;
        // SAFETY: bytes 按首次查询的大小分配，至少留一个字符给结尾 0；只由系统写入。
        let result = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                bytes.as_mut_ptr().cast::<u8>(),
                &mut read,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(format!("无法读取当前用户的启动项：{result}"));
        }
        let mut units: Vec<u16> = bytes[..read.min(bytes.len() as u32) as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        if units.contains(&0) {
            return Err("启动项 SegShare 的内容含非法空字符，请在注册表编辑器中检查".to_owned());
        }
        let command = String::from_utf16(&units)
            .map_err(|_| "启动项 SegShare 的内容不是有效的 Unicode 文本".to_owned())?;
        Ok(command.trim_end().ends_with(super::AUTOSTART_FLAG))
    }

    /// 打开或关闭当前用户的启动项。只改 `SegShare` 值，不碰同一键下的其他值。
    pub(super) fn set(want: bool) -> Result<(), String> {
        let key = match open_run(KEY_SET_VALUE) {
            Ok(key) => key,
            // Run 键不应缺失；缺失时不去创建，避免改动系统启动项容器。
            Err(error) => return Err(format!("无法打开当前用户的启动项：{error}")),
        };
        let name = wide(VALUE_NAME);
        let result = if want {
            let command = super::command_line();
            let data: Vec<u16> = wide(&command);
            let bytes = data.len() * std::mem::size_of::<u16>();
            // SAFETY: 命令字符串以 0 结尾，长度与实际字节数一致；只写 REG_SZ 数据。
            unsafe {
                RegSetValueExW(
                    key.0,
                    name.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast::<u8>(),
                    bytes as u32,
                )
            }
        } else {
            // SAFETY: 名称以 0 结尾；只删 SegShare 这一个值。
            unsafe { RegDeleteValueW(key.0, name.as_ptr()) }
        };
        // 关闭时值本来就不存在，视作已经关闭。
        if result == ERROR_SUCCESS || (!want && result == ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else if want {
            Err(format!("写入当前用户的启动项失败：{result}"))
        } else {
            Err(format!("删除当前用户的启动项失败：{result}"))
        }
    }
}

#[cfg(windows)]
mod windows {
    pub fn enabled() -> Result<bool, String> {
        super::imp::enabled()
    }
    pub fn set(enabled: bool) -> Result<(), String> {
        super::imp::set(enabled)
    }
}

#[cfg(not(windows))]
pub mod windows {
    pub fn enabled() -> Result<bool, String> {
        Ok(false)
    }
    pub fn set(_enabled: bool) -> Result<(), String> {
        Ok(())
    }
}

/// 读当前状态：是否已写入当前用户的 SegShare 启动项。
pub fn enabled() -> Result<bool, String> {
    windows::enabled()
}

/// 打开或关闭当前用户的 SegShare 启动项。
pub fn set(enabled: bool) -> Result<(), String> {
    windows::set(enabled)
}

/// 自启时使用的命令行：带引号的可执行文件完整路径，后跟 `--autostart`。
pub fn command_line() -> String {
    match std::env::current_exe() {
        Ok(path) => format_command(&path),
        Err(_) => String::new(),
    }
}

/// 将可执行文件路径连同参数格式化成注册表 Run 值里的一行文本。
pub(crate) fn format_command(path: &Path) -> String {
    format!("\"{}\" {AUTOSTART_FLAG}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn command_line_quotes_paths_with_spaces_and_keeps_flag() {
        let path = PathBuf::from(r"C:\Program Files\Seg Share\SegShare.exe");
        assert_eq!(
            format_command(&path),
            "\"C:\\Program Files\\Seg Share\\SegShare.exe\" --autostart"
        );
        assert!(AUTOSTART_FLAG == "--autostart");
    }
}
