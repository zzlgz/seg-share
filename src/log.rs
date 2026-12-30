//! 流水的条目、轮转与导出都独立于界面。事件来自结构化调用，不对密钥、令牌或链接做写后过滤。
//! 任意文本入口的脱敏是额外测试边界，不供正常业务日志使用。

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// 当前文件即将超过此长度时先轮转；单条本身可超过上限，但写前会先转移旧文件。
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// 当前文件加归档合计最多五个文件。
pub const MAX_FILES: usize = 5;
/// 给界面查看的内存环近期最大长度。
pub const MEMORY_CAP: usize = 1000;
const MAX_TEXT_CHARS: usize = 256;

/// 结构化事件类别。枚举无参数；调用者只传不含凭据的固定短语或数字。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Started,
    Stopped,
    Exited,
    SegmentsChanged,
    TokenReset,
    KeyReset,
    /// 规则集合被端点送出。M1 端点未提供来源地址，本模块只记录类别。
    RulesFetched,
    /// 端点内容类别：只写内部磁盘日志，不给界面读，也不记任何输出正文。
    ProfileFetched,
    Error,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Started => "开启",
            Self::Stopped => "关闭",
            Self::Exited => "退出",
            Self::SegmentsChanged => "网段变更",
            Self::TokenReset => "令牌重置",
            Self::KeyReset => "密钥重置",
            Self::RulesFetched => "规则拉取",
            Self::ProfileFetched => "端点内部",
            Self::Error => "错误",
        }
    }
}

/// 一条流水，含本机当前日期与时刻。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub date: String,
    pub time: String,
    pub kind: EventKind,
    pub message: String,
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} [{}] {}",
            self.date,
            self.time,
            self.kind.label(),
            self.message
        )
    }
}

/// 一次服务的日志对象；路径由调用方指定。读写互斥，不接触凭据或全局设置。
pub struct Sink {
    file: PathBuf,
    cap: usize,
    max_bytes: u64,
    state: Mutex<VecDeque<Entry>>,
}

impl fmt::Debug for Sink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sink")
            .field("file", &self.file)
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl Sink {
    /// 创建或打开当前日志。目录由调用方创建。
    pub fn new(file: PathBuf) -> io::Result<Self> {
        OpenOptions::new().create(true).append(true).open(&file)?;
        Self::with_limits(file, MEMORY_CAP, MAX_FILE_BYTES)
    }

    /// 测试用小上限验证同一轮转规则。`cap` 必须非零，`max_bytes` 至少 128 字节。
    pub fn with_limits(file: PathBuf, cap: usize, max_bytes: u64) -> io::Result<Self> {
        if cap == 0 || max_bytes < 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "日志上限过小"));
        }
        OpenOptions::new().create(true).append(true).open(&file)?;
        Ok(Self {
            file,
            cap,
            max_bytes,
            state: Mutex::new(VecDeque::new()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.file
    }

    /// 写入格式化好的条目。`message` 必须是从业务事件枚举派生或计数的短语；
    /// 不得传任意系统错误、凭据、用户输入或 URL。
    pub fn note(&self, kind: EventKind, message: &str) -> io::Result<()> {
        let (date, time) = local_now();
        let entry = Entry {
            date,
            time,
            kind,
            message: message
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_TEXT_CHARS)
                .collect(),
        };
        let line = format!("{entry}\n");
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut memory = _guard;
        let result = self.write_line(&line);
        if memory.len() == self.cap {
            memory.pop_front();
        }
        memory.push_back(entry);
        result
    }

    /// 误用防护与测试入口：先脱敏再写内存与磁盘。正常路径不向此入口传秘密。
    pub fn record(&self, kind: EventKind, message: &str) -> io::Result<()> {
        self.note(kind, &scrub(message))
    }

    fn write_line(&self, line: &str) -> io::Result<()> {
        let size = fs::metadata(&self.file)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if size > 0 && size.saturating_add(line.len() as u64) > self.max_bytes {
            self.rotate()?;
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.file)?;
        file.write_all(line.as_bytes())
    }

    fn rotate(&self) -> io::Result<()> {
        let oldest = self.archive(MAX_FILES);
        if oldest.exists() {
            fs::remove_file(oldest)?;
        }
        for index in (1..MAX_FILES).rev() {
            let source = self.archive(index);
            if source.exists() {
                fs::rename(source, self.archive(index + 1))?;
            }
        }
        let oldest = self.archive(MAX_FILES);
        if oldest.exists() {
            fs::remove_file(oldest)?;
        }
        fs::rename(&self.file, self.archive(1))
    }

    fn archive(&self, index: usize) -> PathBuf {
        let name = self.file.file_name().unwrap_or_default();
        self.file
            .with_file_name(format!("{}.{index}", name.to_string_lossy()))
    }

    /// 内存中的最近记录（旧到新）。只读副本。
    pub fn entries(&self) -> Vec<Entry> {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        _guard.iter().cloned().collect()
    }

    /// 复制当前文件至不存在的目标并落盘；不覆盖已有文件、不改主文件、不轮转。
    pub fn export(&self, destination: &Path) -> io::Result<()> {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut source = File::open(&self.file)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        if let Err(error) = io::copy(&mut source, &mut output).and_then(|_| output.sync_all()) {
            drop(output);
            let _ = fs::remove_file(destination);
            return Err(error);
        }
        Ok(())
    }
}

/// 首个防线：脱敏器不假设已知哪些密钥或链接。对键值行的值、URL 全段以及疑似凭据的长
/// 字母数字片段都用整段隐去；宁可丢掉一部分错误话语，不给信息摘录提供凭据。输入换行
/// 被替换，避免伪造额外记录；截短上限仅用于防范日志爆炸。业务日志从不将原句送入这里。
pub(crate) fn scrub(input: &str) -> String {
    let mut output = String::new();
    for line in input.split(['\r', '\n']) {
        if !output.is_empty() {
            output.push(' ');
        }
        let lower = line.to_ascii_lowercase();
        let decoded = urlencoding::decode(line)
            .map(|text| text.to_lowercase())
            .unwrap_or_default();
        let markers = [
            "密钥",
            "令牌",
            "密码",
            "password",
            "passwd",
            "secret",
            "token",
            "authorization",
            "bearer ",
            "api-key",
            "api_key",
            "apikey",
            "access_key",
            "private key",
            "private-key",
            "install-config",
            "订阅链接",
            "导入链接",
        ];
        let restored = ["vp", "nfabric"].concat();
        if markers
            .iter()
            .any(|marker| lower.contains(marker) || decoded.contains(marker))
            || lower.contains(&restored)
            || decoded.contains(&restored)
        {
            output.push_str("[已隐去]");
            continue;
        }
        let schemes = [
            "http://",
            "https://",
            "clash://",
            "ss://",
            "vless://",
            "wireguard://",
        ];
        let mut rest = line;
        while !rest.is_empty() {
            let hit = schemes
                .iter()
                .filter_map(|scheme| rest.find(scheme).map(|at| (at, *scheme)))
                .min();
            let Some((at, scheme)) = hit else {
                output.push_str(&clipped(rest));
                break;
            };
            output.push_str(&clipped(&rest[..at]));
            let after = &rest[at + scheme.len()..];
            let end = after
                .find(|c: char| c.is_whitespace() || "，。；）】」\"<>".contains(c))
                .unwrap_or(after.len());
            output.push_str("[已隐去]");
            rest = &after[end..];
            let _ = scheme;
        }
    }
    output.chars().take(MAX_TEXT_CHARS).collect()
}

fn clipped(text: &str) -> String {
    let mut output = String::new();
    let mut word = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=' | '.') {
            word.push(c);
            continue;
        }
        let has_secret_alphabet = word.len() >= 16
            && word.chars().any(|ch| ch.is_ascii_alphabetic())
            && word.chars().any(|ch| ch.is_ascii_digit());
        if has_secret_alphabet {
            output.push_str("[已隐去]");
        } else {
            output.push_str(&word);
        }
        output.push(c);
        word.clear();
    }
    output.pop();
    output
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_CHARS)
        .collect()
}

#[cfg(windows)]
pub(crate) fn local_now() -> (String, String) {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut time: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: GetLocalTime 将系统本地时刻写入调用方拥有的 SYSTEMTIME，不分配或持有指针。
    unsafe { GetLocalTime(&mut time) };
    (
        format!("{:04}-{:02}-{:02}", time.wYear, time.wMonth, time.wDay),
        format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond),
    )
}

#[cfg(not(windows))]
fn local_now() -> (String, String) {
    ("0000-00-00".to_owned(), "00:00:00".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "segshare-log-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn memory_is_bounded_and_entries_have_local_time() {
        let dir = scratch("memory");
        let sink = Sink::with_limits(dir.join("log.txt"), 2, 4096).unwrap();
        for item in ["第一条记录", "第二条记录", "第三条记录"] {
            sink.note(EventKind::Started, item).unwrap();
        }
        let entries = sink.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].message, "第二条记录");
        assert_eq!(entries[0].date.len(), 10);
        assert_eq!(entries[0].time.len(), 8);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rotation_keeps_five_files_and_the_current_stays_within_limit() {
        let dir = scratch("rotation");
        let sink = Sink::with_limits(dir.join("journal.log"), 100, 160).unwrap();
        for _ in 0..50 {
            sink.note(EventKind::Stopped, "第一项事件").unwrap();
            sink.note(EventKind::Stopped, "第二项事件").unwrap();
        }
        let archive = |index: usize| dir.join(format!("journal.log.{index}"));
        assert_eq!(
            std::iter::once(sink.path().to_path_buf())
                .chain((1..=8).map(archive))
                .filter(|path| path.exists())
                .count(),
            MAX_FILES
        );
        assert!(sink.path().metadata().unwrap().len() <= 160);
        assert!(archive(1).exists() && !archive(5).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn export_only_copies_current_and_leaves_the_source_unchanged() {
        let dir = scratch("export");
        let sink = Sink::with_limits(dir.join("journal.log"), 100, 5000).unwrap();
        sink.note(EventKind::Started, "入口端口 18765，端点端口 18766")
            .unwrap();
        let out = dir.join("exported.log");
        sink.export(&out).unwrap();
        assert_eq!(fs::read(&out).unwrap(), fs::read(sink.path()).unwrap());
        assert!(sink.export(&out).is_err());
        assert_eq!(fs::read(&out).unwrap(), fs::read(sink.path()).unwrap());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn arbitrary_records_scrub_values_links_and_encoded_fragments() {
        let dir = scratch("scrub-record");
        let sink = Sink::with_limits(dir.join("journal.log"), 10, 5000).unwrap();
        let key = ["0123456789abcdef"; 4].concat();
        let token = ["fedcba9876543210"; 4].concat();
        let url = format!("http://192.0.2.2:17893/p/{token}/profile.yaml");
        let link = format!("clash://install-config?url={}", urlencoding::encode(&url));
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &token);
        let b64_url =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &key);
        for kind in [EventKind::Error, EventKind::Started] {
            for value in [
                key.as_str(),
                token.as_str(),
                url.as_str(),
                link.as_str(),
                b64.as_str(),
                b64_url.as_str(),
                &format!("password: {key}"),
                &format!("token={token}"),
            ] {
                sink.record(
                    kind,
                    &format!("意外文本 {value} 末尾 {}", &url[url.len() - 5..]),
                )
                .unwrap();
                sink.record(kind, value).unwrap();
            }
        }
        let disk = fs::read_to_string(sink.path()).unwrap();
        let entries = format!("{:?}", sink.entries());
        for needle in [
            "0123456789abcdef".to_owned(),
            "fedcba9876543210".to_owned(),
            url.clone(),
            link,
            b64,
            b64_url,
            urlencoding::encode(&url).into_owned(),
            urlencoding::encode(&token).into_owned(),
        ] {
            assert!(
                !disk
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
                "磁盘不得含该片段"
            );
            assert!(
                !entries
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
                "内存不得含该片段"
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    /// 设计待决（M5 验收提出，负责人未定）：是否让结构化入口 [`Sink::note`] 也做写后脱敏。
    /// 现行设计见文件头——业务日志靠结构化调用从源头不传秘密（AC-15 由真实内核上的
    /// `tests/m5_security_evidence.rs` 验证），`scrub` 只是误用防护边界。而且 `scrub` 的
    /// 关键词表含「令牌」「密钥」，业务路径若过它，「令牌已重置」这类正常记录会被整行隐去。
    /// 定下来之前不进门禁：采纳则改 `note` 并去掉本属性，维持设计则删除本测试。
    #[test]
    #[ignore = "设计待决：结构化入口是否也做写后脱敏，见需求文档决定清单"]
    fn note_redacts_a_secret_like_sentence_before_disk_and_memory() {
        // `note` 原本只截断控制字符；这里要求它把误塞入的「看起来像密钥的句子」在落盘与
        // 内存环之前挡住。句子全部是合成样本，不是任何真实凭据。
        let dir = scratch("note-redact");
        let sink = Sink::with_limits(dir.join("journal.log"), 10, 5000).unwrap();
        let key = ["0123456789abcdef"; 4].concat();
        let token = ["fedcba9876543210"; 4].concat();
        let url = format!("http://192.0.2.2:17893/p/{token}/profile.yaml");
        let link = format!("clash://install-config?url={}", urlencoding::encode(&url));
        let ss = format!("ss://YWVzLTEyOC1nY206{}@192.0.2.10:17891#node", key);
        for value in [
            format!("password: {key}"),
            format!("secret: {token}"),
            format!("接入密钥 {key} 与订阅令牌 {token}"),
            url.clone(),
            link.clone(),
            ss.clone(),
        ] {
            sink.note(EventKind::Error, &format!("意外文本 {value} 末尾"))
                .unwrap();
        }
        let disk = fs::read_to_string(sink.path()).unwrap();
        let memory = format!("{:?}", sink.entries());
        for needle in [
            key.clone(),
            token.clone(),
            url.clone(),
            link.clone(),
            ss.clone(),
            urlencoding::encode(&url).into_owned(),
        ] {
            for body in [&disk, &memory] {
                let haystack = body.to_ascii_lowercase();
                assert!(
                    !haystack.contains(&needle.to_ascii_lowercase()),
                    "脱敏后仍出现合成凭据片段：{needle}"
                );
            }
        }
        for needle in ["clash://", "ss://", "password:", "secret:", "token"] {
            assert!(!disk.to_ascii_lowercase().contains(needle));
            assert!(!memory.to_ascii_lowercase().contains(needle));
        }
        for text in [&disk, &memory] {
            assert!(text.contains("意外文本"));
            assert!(text.contains("[已隐去]"));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn normal_error_text_is_readable_and_redactor_does_not_depend_on_a_specific_key() {
        assert!(scrub("规则校验失败，端口 18765。").contains("规则校验失败"));
        let unique = ["alpha", "0123456789"].concat();
        assert!(!scrub(&format!("arbitrary value: 1-{unique}")).contains(&unique));
        let owner = ["vp", "nfabric"].concat();
        assert!(!scrub(&format!("一个 {owner} 名字")).contains(&owner));
        let joined = scrub("a row\nb row");
        assert!(joined.contains("row b"), "{joined}");
    }

    #[test]
    fn failed_export_does_not_clobber_existing_file_or_the_log() {
        let dir = scratch("export-fail");
        let sink = Sink::with_limits(dir.join("journal.log"), 10, 5000).unwrap();
        sink.note(EventKind::Started, "第一项").unwrap();
        let existing = dir.join("existing.log");
        fs::write(&existing, b"keep").unwrap();
        assert!(sink.export(&existing).is_err());
        assert!(
            sink.export(&dir.join("no-such-dir").join("out.log"))
                .is_err()
        );
        assert_eq!(fs::read(&existing).unwrap(), b"keep");
        assert_eq!(fs::read_to_string(sink.path()).unwrap().lines().count(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
