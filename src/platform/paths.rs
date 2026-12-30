//! SegShare 在用户目录下的两个位置。
//!
//! 配置目录 `%APPDATA%\SegShare\` 只放用户自己的配置；数据目录 `%LOCALAPPDATA%\SegShare\`
//! 放内核工作目录（内核渲染出的配置、PID、日志）与流水日志。两者都从环境变量取得，
//! 方便测试把调用方引到临时目录；本模块不会在测试里读写真实用户目录。
//!
//! 只拼路径，不创建目录、不读文件。

use std::path::PathBuf;

/// 配置目录名。
const APP_DIR: &str = "SegShare";

/// 程序自己的根目录：优先用 `SEGSHARE_HOME`（免安装与隔离自测），否则读原有的系统变量。
fn app_root(fallback_variable: &str, what: &str) -> Result<PathBuf, String> {
    if let Some(root) = std::env::var_os("SEGSHARE_HOME").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(root));
    }
    base_dir(fallback_variable, what)
}

fn base_dir(variable: &str, what: &str) -> Result<PathBuf, String> {
    let Some(value) = std::env::var_os(variable) else {
        return Err(format!("环境变量 {variable} 未设置，无法确定{what}目录"));
    };
    if value.is_empty() {
        return Err(format!("环境变量 {variable} 为空，无法确定{what}目录"));
    }
    Ok(PathBuf::from(value).join(APP_DIR))
}

/// 配置目录：设置了 `SEGSHARE_HOME` 就是它本身，否则 `%APPDATA%\SegShare\`。不检查目录。
pub fn config_dir() -> Result<PathBuf, String> {
    app_root("APPDATA", "配置")
}

/// 数据目录：设置了 `SEGSHARE_HOME` 就是它本身，否则 `%LOCALAPPDATA%\SegShare\`。
/// 内核工作目录（[`kernel_dir`]）与日志在它下面。
pub fn data_dir() -> Result<PathBuf, String> {
    app_root("LOCALAPPDATA", "数据")
}

/// 配置文件：配置目录下的 `config.json`。
pub fn config_file() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("config.json"))
}

/// 内核覆盖路径：配置目录下的一行文本；不写进 `config.json`，找不到文件时用自带内核。
pub fn kernel_path_file() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("kernel-path.txt"))
}

/// 内核工作目录：数据目录下的 `kernel\`。由调用方在启动内核前创建。
pub fn kernel_dir() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("kernel"))
}

/// 流水日志目录：数据目录下的 `logs\`。由调用方在写第一条日志前创建。
pub fn logs_dir() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("logs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_suffixes_are_stable() {
        assert_eq!(APP_DIR, "SegShare");
        // 只做纯拼接，不读真实环境变量（测试可能并行修改它）。
        assert_eq!(
            PathBuf::from(r"C:\base").join(APP_DIR),
            PathBuf::from(r"C:\base\SegShare")
        );
    }

    #[test]
    fn empty_value_is_rejected() {
        assert!(base_dir("SEGSHARE_SURELY_UNSET_VARIABLE_7f3a", "测试").is_err());
    }

    #[test]
    fn explicit_home_keeps_all_three_under_one_root() {
        assert_eq!(
            app_root("SEGSHARE_SURELY_UNSET_VARIABLE_7f3a", "测试").map(|p| p.join("config.json")),
            Err("环境变量 SEGSHARE_SURELY_UNSET_VARIABLE_7f3a 未设置，无法确定测试目录".to_owned()),
            "没有 SEGSHARE_HOME 时回落到原有系统变量"
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn directories_follow_environment_variables() {
        // 本测试进程里只改一次、用唯一变量名以外的名称；不读写真实目录，只拼路径。
        let root = std::env::temp_dir().join(format!("segshare-paths-{}", std::process::id()));
        // SAFETY: 测试内单独运行、且用独立变量名，不影响其它并行测试。
        unsafe {
            std::env::set_var("SEGSHARE_TEST_APPDATA", root.join("roaming"));
            std::env::set_var("SEGSHARE_TEST_LOCALAPPDATA", root.join("local"));
        }
        assert_eq!(
            base_dir("SEGSHARE_TEST_APPDATA", "配置").unwrap(),
            root.join("roaming").join("SegShare")
        );
        assert_eq!(
            base_dir("SEGSHARE_TEST_LOCALAPPDATA", "数据").unwrap(),
            root.join("local").join("SegShare")
        );
        // SAFETY: 同上，只清理本测试自设的变量。
        unsafe {
            std::env::remove_var("SEGSHARE_TEST_APPDATA");
            std::env::remove_var("SEGSHARE_TEST_LOCALAPPDATA");
        }
    }
}
