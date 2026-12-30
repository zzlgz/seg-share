//! 接入密钥、订阅令牌和规则令牌的 Windows 凭据条目。
//!
//! 移植自上游项目的 `lan_share/secrets.rs`（GPL-3.0），保留凭据管理器读写方式，
//! 改为独立服务名、固定三条 `segshare-*` 条目及 32 字节随机十六进制；移除兼容入口密码与
//! 上游项目的配置目录依赖。密钥不入日志，错误文本只标条目名，不带任何值。
//!
//! 不做进程级缓存：重置后的下一次读取必须是最新值，避免配置与界面显示的密钥失配。
//!
//! 内部读写都以「服务名、条目名」为参数；对外公开函数只用生产常量调用它们，行为与改动前
//! 相同。真实凭据管理器的往返测试使用测试专用的服务名与条目名，不触碰生产条目。

use rand::RngCore;

/// Windows 凭据管理器的服务名。与条目名同为公开约定，产品名不取上游项目。
pub const KEYRING_SERVICE: &str = "SegShare";
/// Shadowsocks 接入密钥的凭据条目名。
pub const ENCRYPTED_KEY_ENTRY: &str = "segshare-encrypted-key";
/// `/p/<令牌>` 订阅令牌的凭据条目名，可获取含接入密钥的动态或静态配置。
pub const PROFILE_TOKEN_ENTRY: &str = "segshare-profile-token";
/// `/r/<令牌>` 规则令牌的凭据条目名，只能获取规则集合。
pub const RULES_TOKEN_ENTRY: &str = "segshare-rules-token";
/// 32 字节随机数转小写十六进制，共 64 个字符；三条随机数各自生成，互不推导。
pub const RANDOM_HEX_LEN: usize = 32 * 2;

/// 打开指定服务下的一个条目。`service` 与 `name` 都由调用方给出；公开函数只传生产常量。
fn entry(service: &str, name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(service, name)
        .map_err(|_| format!("无法打开 Windows 凭据管理器（条目 {name}）"))
}

/// 读取接入密钥；条目缺失或值为空时生成并写回同一服务下的加密密钥条目。
pub fn encrypted_key() -> Result<String, String> {
    read_or_generate(KEYRING_SERVICE, ENCRYPTED_KEY_ENTRY)
}

/// 读取订阅令牌；条目缺失或值为空时生成并写回。
pub fn profile_token() -> Result<String, String> {
    read_or_generate(KEYRING_SERVICE, PROFILE_TOKEN_ENTRY)
}

/// 读取规则令牌；条目缺失或值为空时生成并写回，和订阅令牌不是同一个值。
pub fn rules_token() -> Result<String, String> {
    read_or_generate(KEYRING_SERVICE, RULES_TOKEN_ENTRY)
}

/// 读取三条凭据；每一条缺或空时就地生成，其余原样返回。此函数不写配置文件。
///
/// 返回顺序是 `(接入密钥, 订阅令牌, 规则令牌)`。任何一条读写失败返回中文错误，只带条目名，
/// 不打印此前读出的值，亦不回滚已经写好的条目。
pub fn load_or_create() -> Result<(String, String, String), String> {
    let key = encrypted_key()?;
    let profile = profile_token()?;
    let rules = rules_token()?;
    if profile == rules {
        return Err(format!(
            "Windows 凭据管理器中的两个令牌相同（条目 {RULES_TOKEN_ENTRY}）"
        ));
    }
    Ok((key, profile, rules))
}

/// 生成并覆盖接入密钥，返回新值。只在凭据中改动；由调用方重载内核并更新导出配置。
pub fn reset_encrypted_key() -> Result<String, String> {
    overwrite(KEYRING_SERVICE, ENCRYPTED_KEY_ENTRY)
}

/// 生成并覆盖订阅令牌，返回新值。调用方须先停端点，再以新值重启，旧链接才会失效。
pub fn reset_profile_token() -> Result<String, String> {
    overwrite(KEYRING_SERVICE, PROFILE_TOKEN_ENTRY)
}

/// 生成并覆盖规则令牌，返回新值。调用方须先停端点，再以新值重启；规则链接不复用订阅令牌。
pub fn reset_rules_token() -> Result<String, String> {
    overwrite(KEYRING_SERVICE, RULES_TOKEN_ENTRY)
}

/// 删除本工具的三条凭据，继续处理删除失败的其余条目，不删除其他服务的条目。
///
/// 返回 `true` 表示三条均已删除或原本不存在（幂等）；`false` 表示至少一条因系统原因失败。
/// 仅在用户明确要求清除全部共享凭据时使用；重置是覆盖新值，不是遗忘。
pub fn forget_all() -> bool {
    forget_entries(
        KEYRING_SERVICE,
        [RULES_TOKEN_ENTRY, PROFILE_TOKEN_ENTRY, ENCRYPTED_KEY_ENTRY],
    )
}

/// 读到就用，缺或为空就生成并写回。空值不能成为有效的密钥或令牌。
fn read_or_generate(service: &str, name: &str) -> Result<String, String> {
    let entry = entry(service, name)?;
    match entry.get_password() {
        Ok(value) if !value.is_empty() => Ok(value),
        // 同一条目存在就更新，不存在就新建。
        Ok(_) | Err(keyring::Error::NoEntry) => {
            let value = generate_token();
            entry
                .set_password(&value)
                .map_err(|_| format!("无法写入 Windows 凭据管理器（条目 {name}）"))?;
            Ok(value)
        }
        Err(_) => Err(format!("无法读取 Windows 凭据管理器（条目 {name}）")),
    }
}

/// 生成后立即覆盖写入。三条凭据使用相同的长度与格式，不推导彼此。
fn overwrite(service: &str, name: &str) -> Result<String, String> {
    let entry = entry(service, name)?;
    let value = generate_token();
    entry
        .set_password(&value)
        .map_err(|_| format!("无法写入 Windows 凭据管理器（条目 {name}）"))?;
    Ok(value)
}

/// 删除指定服务下的一组条目：逐条删除，继续处理失败项，不碰其它服务的条目。
fn forget_entries<const N: usize>(service: &str, names: [&str; N]) -> bool {
    let mut ok = true;
    for name in names {
        let Ok(entry) = entry(service, name) else {
            ok = false;
            continue;
        };
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(_) => ok = false,
        }
    }
    ok
}

/// 生成 32 字节系统随机数并编码为 64 位小写十六进制。格式只含 0-9a-f，无需 URL/YAML 转义。
fn generate_token() -> String {
    let mut bytes = [0u8; RANDOM_HEX_LEN / 2];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(RANDOM_HEX_LEN);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_names_and_service_match_the_plan() {
        assert_eq!(KEYRING_SERVICE, "SegShare");
        assert_eq!(ENCRYPTED_KEY_ENTRY, "segshare-encrypted-key");
        assert_eq!(PROFILE_TOKEN_ENTRY, "segshare-profile-token");
        assert_eq!(RULES_TOKEN_ENTRY, "segshare-rules-token");
        assert_ne!(PROFILE_TOKEN_ENTRY, RULES_TOKEN_ENTRY);
    }

    #[test]
    fn random_values_are_64_lowercase_hex_chars_and_independent() {
        for _ in 0..20 {
            let value = generate_token();
            assert_eq!(value.len(), RANDOM_HEX_LEN);
            assert_eq!(value.len(), 64);
            assert!(
                value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "应只含小写十六进制字符"
            );
        }
        assert_ne!(generate_token(), generate_token(), "应来自系统随机数");
        assert_ne!(generate_token(), generate_token(), "应来自系统随机数");
    }

    #[test]
    fn sample_inputs_are_always_derived_from_the_caller_constants() {
        // 生产公开函数只传生产常量：这里只校验样本与生产常量不同，保证下面的真实凭据
        // 往返测试不会碰到生产条目。
        assert_ne!(KEYRING_SERVICE, "SegShare-tests");
        assert_ne!(ENCRYPTED_KEY_ENTRY, "segshare-tests-encrypted-key");
        assert_ne!(PROFILE_TOKEN_ENTRY, "segshare-tests-profile-token");
        assert_ne!(RULES_TOKEN_ENTRY, "segshare-tests-rules-token");
    }

    /// 读写及覆盖会触碰本机真实 Windows 凭据管理器，只能在明确授权后手动运行：
    /// `cargo test share::secrets::tests::live_keyring_roundtrip -- --ignored`。
    ///
    /// 只使用测试专用的服务名与条目名（与生产常量不同，下面用断言保证），结束前删除自己
    /// 创建的条目，所以永远碰不到生产条目，也不会让对端的链接失效。它仍然走真实的凭据
    /// 管理器后端，验证价值与之前相同。
    #[test]
    #[ignore = "会读写本机真实 Windows 凭据管理器条目（测试专用服务名），需手动显式运行"]
    fn live_keyring_roundtrip() {
        const TEST_SERVICE: &str = "SegShare-tests";
        const TEST_KEY_ENTRY: &str = "segshare-tests-encrypted-key";
        const TEST_PROFILE_ENTRY: &str = "segshare-tests-profile-token";
        const TEST_RULES_ENTRY: &str = "segshare-tests-rules-token";
        assert_ne!(TEST_SERVICE, KEYRING_SERVICE, "测试服务名不得与生产相同");
        assert_ne!(
            TEST_KEY_ENTRY, ENCRYPTED_KEY_ENTRY,
            "测试条目名不得与生产相同"
        );
        assert_ne!(
            TEST_PROFILE_ENTRY, PROFILE_TOKEN_ENTRY,
            "测试条目名不得与生产相同"
        );
        assert_ne!(
            TEST_RULES_ENTRY, RULES_TOKEN_ENTRY,
            "测试条目名不得与生产相同"
        );
        assert_ne!(TEST_PROFILE_ENTRY, TEST_RULES_ENTRY);

        // 先清掉上次异常中断可能留下的测试条目，保证从未知状态开始。
        assert!(
            forget_entries(
                TEST_SERVICE,
                [TEST_KEY_ENTRY, TEST_PROFILE_ENTRY, TEST_RULES_ENTRY]
            ),
            "清理测试条目应成功"
        );
        let (key, profile, rules) = (
            read_or_generate(TEST_SERVICE, TEST_KEY_ENTRY).expect("读取或生成测试接入密钥"),
            read_or_generate(TEST_SERVICE, TEST_PROFILE_ENTRY).expect("读取或生成测试订阅令牌"),
            read_or_generate(TEST_SERVICE, TEST_RULES_ENTRY).expect("读取或生成测试规则令牌"),
        );
        let again = (
            read_or_generate(TEST_SERVICE, TEST_KEY_ENTRY).expect("再次读取测试接入密钥"),
            read_or_generate(TEST_SERVICE, TEST_PROFILE_ENTRY).expect("再次读取测试订阅令牌"),
            read_or_generate(TEST_SERVICE, TEST_RULES_ENTRY).expect("再次读取测试规则令牌"),
        );
        assert_eq!((&key, &profile, &rules), (&again.0, &again.1, &again.2));
        assert_ne!(profile, rules);
        assert_eq!(key.len(), 64);
        assert_eq!(profile.len(), 64);
        assert_eq!(rules.len(), 64);

        let new_key = overwrite(TEST_SERVICE, TEST_KEY_ENTRY).expect("覆盖测试接入密钥");
        let new_profile = overwrite(TEST_SERVICE, TEST_PROFILE_ENTRY).expect("覆盖测试订阅令牌");
        let new_rules = overwrite(TEST_SERVICE, TEST_RULES_ENTRY).expect("覆盖测试规则令牌");

        // 清理守卫：即使下面的断言失败，也会在栈展开时删除测试服务下的条目。
        struct CleanupGuard;
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                let _ = forget_entries(
                    TEST_SERVICE,
                    [TEST_KEY_ENTRY, TEST_PROFILE_ENTRY, TEST_RULES_ENTRY],
                );
            }
        }
        let _cleanup = CleanupGuard;

        assert_eq!(
            read_or_generate(TEST_SERVICE, TEST_KEY_ENTRY).unwrap(),
            new_key
        );
        assert_eq!(
            read_or_generate(TEST_SERVICE, TEST_PROFILE_ENTRY).unwrap(),
            new_profile
        );
        assert_eq!(
            read_or_generate(TEST_SERVICE, TEST_RULES_ENTRY).unwrap(),
            new_rules
        );
        assert_ne!(new_profile, new_rules);
        assert!(
            forget_entries(
                TEST_SERVICE,
                [TEST_KEY_ENTRY, TEST_PROFILE_ENTRY, TEST_RULES_ENTRY]
            ),
            "清除测试条目应成功"
        );
        // 断言测试条目已真的删除（读返回错误），而不是仍可读。
        assert!(
            entry(TEST_SERVICE, TEST_KEY_ENTRY)
                .unwrap()
                .get_password()
                .is_err()
        );
        assert!(
            entry(TEST_SERVICE, TEST_PROFILE_ENTRY)
                .unwrap()
                .get_password()
                .is_err()
        );
        assert!(
            entry(TEST_SERVICE, TEST_RULES_ENTRY)
                .unwrap()
                .get_password()
                .is_err()
        );
        // 再次清除也应成功（幂等）。
        assert!(
            forget_entries(
                TEST_SERVICE,
                [TEST_KEY_ENTRY, TEST_PROFILE_ENTRY, TEST_RULES_ENTRY]
            ),
            "没有条目时再次清除也应成功"
        );
    }
}
