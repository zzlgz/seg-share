//! Mihomo 控制接口客户端：手写 HTTP/1.1，只走回环地址。
//!
//! 需求来自上游项目的 `mihomo_api.rs`（GPL-3.0）对 `/version`、`/rules`、
//! `/connections` 的调用与响应处理，换成不依赖任何 HTTP 库的实现。只发四种请求：
//! `GET /version`、`GET /rules`、`GET /connections`、`PUT /configs?force=true`。
//!
//! - 不读 `/traffic`、`/logs`、`/memory`、`/memory/stream`：这些是持续推送的流，永远读不到
//!   结束，会把客户端挂死。
//! - 每请求一条连接（`Connection: close`），不走任何系统或环境变量代理。
//! - 响应正文支持 `Content-Length` 与 `Transfer-Encoding: chunked`；两者都没有时读到对端关连接。
//! - 连接与每次读取各有 [`TIMEOUT`]，整次调用另有 [`MAX_BODY_BYTES`] 上限，防止坏对端拖住线程。
//! - 区分「连不上（接口没就绪）」的 [`Error::Connect`]、「密钥不对」的 [`Error::Unauthorized`]
//!   与其它 [`Error`]。
//!
//! 字段名按 Mihomo 的 JSON（camelCase）原样：`sourceIP` / `destinationIP` 的 IP 大写；
//! 缺少、为 null 或类型不符的字段取默认值，不让整张连接表失败。

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

/// 建立连接、单次读取、单次写入各自的超时。
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// 一次响应的最大字节数（含响应头）。连接表很大时会提前失败而不是无限读取。
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// 响应头上限。
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// `PUT /configs?force=true` 的请求体，与上游一致。
const PUT_CONFIGS_BODY: &str = r#"{"path":"","payload":""}"#;
/// 错误信息里最多带出多少字的响应正文。
const BODY_SNIPPET_CHARS: usize = 200;

/// 控制接口调用失败的种类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// 连不上（或连接中途断开）：接口多半还没就绪。
    Connect(String),
    /// 内核回了 HTTP 401：密钥不对。
    Unauthorized(String),
    /// 其它非 2xx。
    Status {
        /// HTTP 状态码。
        status: u16,
        /// 响应正文的短摘录。
        body: String,
    },
    /// 响应不完整、格式不对或超出上限。
    Protocol(String),
    /// 读或写超时。
    Timeout(String),
    /// 2xx 但 JSON 不符合预期结构。
    Parse(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Connect(message) => write!(f, "Mihomo 控制接口连接失败：{message}"),
            Error::Unauthorized(message) => {
                write!(
                    f,
                    "Mihomo 控制接口拒绝访问（HTTP 401，密钥不对）：{message}"
                )
            }
            Error::Status { status, body } => {
                write!(f, "Mihomo 控制接口返回 HTTP {status}：{body}")
            }
            Error::Protocol(message) => write!(f, "Mihomo 控制接口响应格式错误：{message}"),
            Error::Timeout(message) => write!(f, "Mihomo 控制接口请求超时：{message}"),
            Error::Parse(message) => write!(f, "解析 Mihomo 控制接口响应失败：{message}"),
        }
    }
}

impl std::error::Error for Error {}

/// 控制接口客户端。只认回环 IPv4 地址，不读环境变量代理。
#[derive(Clone)]
pub struct Controller {
    address: SocketAddr,
    secret: String,
}

impl fmt::Debug for Controller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不把 secret 打进日志或 Debug 输出。
        f.debug_struct("Controller")
            .field("address", &self.address)
            .field("secret", &"***")
            .finish()
    }
}

impl Controller {
    /// 用「地址:端口」（如 `127.0.0.1:29111`，不带协议）与密钥创建客户端。
    ///
    /// 只接受回环地址：非回环地址、端口 0、空地址都会被拒绝，避免误连到局域网或别的内核。
    pub fn new(address: &str, secret: &str) -> Result<Self, String> {
        let trimmed = address.trim();
        let parsed: SocketAddr = trimmed
            .parse()
            .or_else(|_| {
                trimmed
                    .parse::<Ipv4Addr>()
                    .map(|ip| SocketAddr::new(ip.into(), 0))
            })
            .map_err(|_| format!("Mihomo 控制接口地址无效（应为 地址:端口）：{trimmed}"))?;
        if !parsed.ip().is_loopback() {
            return Err(format!("Mihomo 控制接口只允许回环地址：{}", parsed.ip()));
        }
        if parsed.port() == 0 {
            return Err(format!("Mihomo 控制接口端口无效：{trimmed}"));
        }
        if secret.is_empty() {
            return Err("Mihomo 控制接口密钥为空".to_owned());
        }
        // 密钥进 HTTP 头：只允许可见 ASCII，防止换行等注入请求头。
        if !secret.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err("Mihomo 控制接口密钥含有不能放进请求头的字符".to_owned());
        }
        Ok(Self {
            address: parsed,
            secret: secret.to_owned(),
        })
    }

    /// 客户端指向的地址。
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// 发一次请求并返回 2xx 响应的原始正文。
    fn request(
        &self,
        method: &str,
        target: &str,
        body: Option<&'static str>,
    ) -> Result<Vec<u8>, Error> {
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n",
            self.address, self.secret
        );
        if let Some(body) = body {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let mut request = head.into_bytes();
        if let Some(body) = body {
            request.extend_from_slice(body.as_bytes());
        }

        let mut stream = TcpStream::connect_timeout(&self.address, TIMEOUT)
            .map_err(|error| Error::Connect(format!("{target}：{error}")))?;
        let timeout_error = |what: &str, error: std::io::Error| {
            if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock {
                Error::Timeout(format!("{target}：{what}超过 {} 秒", TIMEOUT.as_secs()))
            } else {
                Error::Connect(format!("{target}：{what}：{error}"))
            }
        };
        stream
            .set_read_timeout(Some(TIMEOUT))
            .and_then(|_| stream.set_write_timeout(Some(TIMEOUT)))
            .map_err(|error| Error::Connect(format!("{target}：{error}")))?;
        let _ = stream.set_nodelay(true);
        stream
            .write_all(&request)
            .and_then(|_| stream.flush())
            .map_err(|error| timeout_error("发送请求", error))?;
        read_response(&mut stream, method, target)
    }

    /// `GET /version`。
    pub fn version(&self) -> Result<Version, Error> {
        let body = self.request("GET", "/version", None)?;
        parse_json("/version", &body)
    }

    /// `GET /rules`：拼回 `TYPE,payload,proxy` 的顺序列表（`type`/`proxy` 缺失的残缺项跳过）。
    pub fn rules(&self) -> Result<Vec<String>, Error> {
        let body = self.request("GET", "/rules", None)?;
        let value: serde_json::Value = parse_json("/rules", &body)?;
        let Some(object) = value.as_object() else {
            return Err(Error::Parse("/rules 顶层应为对象".to_owned()));
        };
        let Some(raw) = object.get("rules") else {
            return Ok(Vec::new());
        };
        if raw.is_null() {
            return Ok(Vec::new());
        }
        let Some(items) = raw.as_array() else {
            return Err(Error::Parse("/rules 的 rules 应为数组".to_owned()));
        };
        Ok(items
            .iter()
            .filter_map(|item| {
                let kind = json_string(item.get("type")?);
                let proxy = json_string(item.get("proxy")?);
                if kind.is_empty() || proxy.is_empty() {
                    return None;
                }
                let payload = item.get("payload").map(json_string).unwrap_or_default();
                Some(format!("{kind},{payload},{proxy}"))
            })
            .collect())
    }

    /// `GET /connections`：全局累计上下行与活动连接列表，字段缺失取默认值。
    pub fn connections(&self) -> Result<Snapshot, Error> {
        let body = self.request("GET", "/connections", None)?;
        let value: serde_json::Value = parse_json("/connections", &body)?;
        if !value.is_object() {
            return Err(Error::Parse("/connections 顶层应为对象".to_owned()));
        }
        serde_json::from_value(value).map_err(|error| Error::Parse(error.to_string()))
    }

    /// `PUT /configs?force=true`：请求体为空路径与空载荷，内核热加载自己的工作目录配置。
    pub fn reload(&self) -> Result<(), Error> {
        self.request("PUT", "/configs?force=true", Some(PUT_CONFIGS_BODY))
            .map(|_| ())
    }
}

/// `GET /version` 的响应：`{"meta":true,"version":"v1.19.34"}`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Version {
    /// 是否带控制接口的 Meta 内核（名字不取上游，序列化时保留原字段）。
    #[serde(deserialize_with = "tol_bool")]
    pub meta: bool,
    /// 版本文本，如 `v1.19.34`。
    #[serde(deserialize_with = "tol_string")]
    pub version: String,
}

/// 一条连接的元数据。字段名照抄 Mihomo。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionMeta {
    /// 协议：`tcp` / `udp`。
    #[serde(deserialize_with = "tol_string")]
    pub network: String,
    /// 连接类型（如 `Inner`、`Tun`、`HTTP`）。
    #[serde(rename = "type", deserialize_with = "tol_string")]
    pub kind: String,
    /// 源地址。
    #[serde(rename = "sourceIP", deserialize_with = "tol_string")]
    pub source_ip: String,
    /// 源端口；内核给字符串，数字也接受。
    #[serde(deserialize_with = "tol_string")]
    pub source_port: String,
    /// 目标地址。
    #[serde(rename = "destinationIP", deserialize_with = "tol_string")]
    pub destination_ip: String,
    /// 目标端口；内核给字符串，数字也接受。
    #[serde(deserialize_with = "tol_string")]
    pub destination_port: String,
    /// 请求的主机名（没有嗅探/域名直连时为空）。
    #[serde(deserialize_with = "tol_string")]
    pub host: String,
    /// 内核 sniff 出的主机名。
    #[serde(deserialize_with = "tol_string")]
    pub sniff_host: String,
    /// 命中的入口（监听器）名。
    #[serde(deserialize_with = "tol_string")]
    pub inbound_name: String,
    /// DNS 模式。
    #[serde(deserialize_with = "tol_string")]
    pub dns_mode: String,
}

impl ConnectionMeta {
    /// 源端口转数字；内核给字符串，解析失败（缺失、空串、非数字）返回 `None`。
    pub fn source_port_number(&self) -> Option<u16> {
        self.source_port.trim().parse().ok()
    }
    /// 目标端口转数字；解析失败返回 `None`。
    pub fn destination_port_number(&self) -> Option<u16> {
        self.destination_port.trim().parse().ok()
    }
}

/// `/connections` 里的一条连接。`start` 保持 RFC3339 原样字符串。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Connection {
    /// 连接 id。
    #[serde(deserialize_with = "tol_string")]
    pub id: String,
    /// 源/目标等元数据。
    #[serde(deserialize_with = "tol_null_default")]
    pub metadata: ConnectionMeta,
    /// 已上传字节累计。
    #[serde(deserialize_with = "tol_u64")]
    pub upload: u64,
    /// 已下载字节累计。
    #[serde(deserialize_with = "tol_u64")]
    pub download: u64,
    /// 开始时间（RFC3339 原文）。
    #[serde(deserialize_with = "tol_string")]
    pub start: String,
    /// 出口链。
    #[serde(deserialize_with = "tol_strings")]
    pub chains: Vec<String>,
    /// 命中规则的类型枚举名（如 `IPCIDR`、`Match`）。
    #[serde(deserialize_with = "tol_string")]
    pub rule: String,
    /// 命中规则的载荷（如 `198.51.100.0/24`）。
    #[serde(deserialize_with = "tol_string")]
    pub rule_payload: String,
    /// 入口地址。
    #[serde(deserialize_with = "tol_string")]
    pub inbound_ip: String,
    /// 入口端口。
    #[serde(deserialize_with = "tol_string")]
    pub inbound_port: String,
}

/// `GET /connections` 的完整响应。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Snapshot {
    /// 全局已下载字节累计。
    #[serde(deserialize_with = "tol_u64")]
    pub download_total: u64,
    /// 全局已上传字节累计。
    #[serde(deserialize_with = "tol_u64")]
    pub upload_total: u64,
    /// 活动连接。Go 的 nil 切片会序列化为 `null`。
    #[serde(deserialize_with = "tol_connections")]
    pub connections: Vec<Connection>,
}

fn json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

fn tol_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::<serde_json::Value>::deserialize(deserializer)?
        .map(|value| json_string(&value))
        .unwrap_or_default())
}

fn tol_strings<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(
        Option::<Vec<Option<serde_json::Value>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .flatten()
            .map(|value| json_string(&value))
            .collect(),
    )
}

fn tol_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::Bool(flag)) => flag,
            Some(serde_json::Value::String(text)) => text.eq_ignore_ascii_case("true"),
            Some(serde_json::Value::Number(number)) => {
                number.as_f64().is_some_and(|value| value != 0.0)
            }
            _ => false,
        },
    )
}

fn tol_u64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::Number(number)) => number
                .as_u64()
                .or_else(|| {
                    number
                        .as_f64()
                        .filter(|value| value.is_finite() && *value >= 0.0)
                        .map(|value| value as u64)
                })
                .unwrap_or(0),
            Some(serde_json::Value::String(text)) => text.trim().parse::<u64>().unwrap_or(0),
            _ => 0,
        },
    )
}

fn tol_null_default<'de, D: Deserializer<'de>, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn tol_connections<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Connection>, D::Error> {
    Ok(
        Option::<Vec<Option<Connection>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .flatten()
            .collect(),
    )
}

fn parse_json<T: serde::de::DeserializeOwned>(path: &str, body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|error| Error::Parse(format!("{path}：{error}")))
}

/// 从一个响应流里读出状态行、响应头与正文。
fn read_response(stream: &mut TcpStream, method: &str, target: &str) -> Result<Vec<u8>, Error> {
    let mut buffer: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(position) = find_subslice(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(Error::Protocol(format!(
                "{target}：响应头超过 {MAX_HEADER_BYTES} 字节仍未结束"
            )));
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(Error::Protocol(format!(
                    "{target}：连接关闭时响应头不完整（收到 {} 字节）",
                    buffer.len()
                )));
            }
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(error) => return Err(read_error(target, error)),
        }
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(Error::Protocol(format!("{target}：响应头超过上限")));
    }
    let head = String::from_utf8_lossy(&buffer[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = parse_status_line(status_line)
        .ok_or_else(|| Error::Protocol(format!("{target}：状态行无效：{status_line:?}")))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Error::Protocol(format!("{target}：响应头行无效：{line:?}")));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                let parsed: usize = value.parse().map_err(|_| {
                    Error::Protocol(format!("{target}：Content-Length 无效：{value:?}"))
                })?;
                if content_length.is_some_and(|old| old != parsed) {
                    return Err(Error::Protocol(format!(
                        "{target}：Content-Length 前后不一致"
                    )));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                chunked = value
                    .split(',')
                    .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
                if !chunked {
                    return Err(Error::Protocol(format!(
                        "{target}：不支持的 Transfer-Encoding：{value:?}"
                    )));
                }
            }
            _ => {}
        }
    }
    if !(200..300).contains(&status) {
        let raw = &buffer[header_end..];
        let decoded = if chunked {
            match decode_chunked(raw) {
                Chunked::Complete(body) => body,
                _ => raw.to_vec(),
            }
        } else {
            raw.to_vec()
        };
        let snippet: String = String::from_utf8_lossy(&decoded)
            .trim()
            .chars()
            .take(BODY_SNIPPET_CHARS)
            .collect();
        return Err(if status == 401 {
            Error::Unauthorized(format!("{method} {target}"))
        } else {
            Error::Status {
                status,
                body: snippet,
            }
        });
    }
    if method == "HEAD" {
        return Ok(Vec::new());
    }
    let body = if chunked {
        let mut encoded = buffer[header_end..].to_vec();
        loop {
            match decode_chunked(&encoded) {
                Chunked::Complete(body) => break body,
                Chunked::Malformed(message) => {
                    return Err(Error::Protocol(format!("{target}：{message}")));
                }
                Chunked::Incomplete => {
                    if encoded.len() > MAX_BODY_BYTES {
                        return Err(too_large(target));
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) => {
                            return Err(Error::Protocol(format!(
                                "{target}：分块正文未结束连接就关闭"
                            )));
                        }
                        Ok(n) => encoded.extend_from_slice(&chunk[..n]),
                        Err(error) => return Err(read_error(target, error)),
                    }
                }
            }
        }
    } else if let Some(length) = content_length {
        if length > MAX_BODY_BYTES {
            return Err(too_large(target));
        }
        let mut body = buffer[header_end..].to_vec();
        while body.len() < length {
            if body.len() >= MAX_BODY_BYTES {
                return Err(too_large(target));
            }
            match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(Error::Protocol(format!(
                        "{target}：正文只收到 {} 字节，声明长度 {length}",
                        body.len()
                    )));
                }
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(error) => return Err(read_error(target, error)),
            }
        }
        body.truncate(length);
        body
    } else {
        // 既没有长度也没有分块：只能读到对端关闭连接。
        let mut body = buffer[header_end..].to_vec();
        loop {
            if body.len() > MAX_BODY_BYTES {
                return Err(too_large(target));
            }
            match stream.read(&mut chunk) {
                Ok(0) => break body,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(error) => return Err(read_error(target, error)),
            }
        }
    };
    Ok(body)
}

fn too_large(target: &str) -> Error {
    Error::Protocol(format!("{target}：响应正文超过 {MAX_BODY_BYTES} 字节上限"))
}

fn read_error(target: &str, error: std::io::Error) -> Error {
    if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock {
        Error::Timeout(format!(
            "{target}：超过 {} 秒没有收到数据",
            TIMEOUT.as_secs()
        ))
    } else {
        Error::Connect(format!("{target}：读取响应失败：{error}"))
    }
}

fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split(' ');
    let version = parts.next()?;
    let code = parts.next()?;
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return None;
    }
    code.parse::<u16>()
        .ok()
        .filter(|code| (100..=999).contains(code))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

enum Chunked {
    Complete(Vec<u8>),
    Incomplete,
    Malformed(String),
}

/// 解码 `Transfer-Encoding: chunked` 正文：每块是十六进制长度（可带 `;扩展`）、CRLF、数据、CRLF，
/// 最后是长度为 0 的块，后面可有 trailer，以空行结束。
fn decode_chunked(encoded: &[u8]) -> Chunked {
    let mut rest = encoded;
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find_subslice(rest, b"\r\n") else {
            return Chunked::Incomplete;
        };
        let line = &rest[..line_end];
        let size_text = line.split(|b| *b == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text).ok().map(str::trim);
        let Some(size_text) = size_text.filter(|text| !text.is_empty() && text.len() <= 16) else {
            return Chunked::Malformed("分块长度无效".to_owned());
        };
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return Chunked::Malformed("分块长度无效".to_owned());
        };
        rest = &rest[line_end + 2..];
        if size == 0 {
            // 0 块之后是可选 trailer，最后必须有一个空行。
            loop {
                let Some(line_end) = find_subslice(rest, b"\r\n") else {
                    return Chunked::Incomplete;
                };
                let is_empty = line_end == 0;
                rest = &rest[line_end + 2..];
                if is_empty {
                    return Chunked::Complete(out);
                }
            }
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Chunked::Malformed("分块正文超过上限".to_owned());
        }
        if rest.len() < size + 2 {
            return Chunked::Incomplete;
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Chunked::Malformed("分块数据后缺少 CRLF".to_owned());
        }
        rest = &rest[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    const SECRET: &str = "test-secret-0123456789";

    /// 起一个只服务一次的假内核：读完整请求头与按 Content-Length 声明的请求体，交回测试线程，
    /// 再按给定字节原样写回响应。返回地址与收到的请求文本。
    fn fake(raw: Vec<u8>, label: &'static str) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let address = listener.local_addr().unwrap().to_string();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected = None;
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        request.extend_from_slice(&buf[..n]);
                        if let Some(head_end) = find_subslice(&request, b"\r\n\r\n") {
                            if expected.is_none() {
                                let head = String::from_utf8_lossy(&request[..head_end])
                                    .to_ascii_lowercase();
                                let length = head
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                expected = Some(head_end + 4 + length);
                            }
                            if request.len() >= expected.unwrap_or(usize::MAX) {
                                break;
                            }
                        }
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
            let _ = stream.write_all(&raw);
            let _ = stream.flush();
            let _ = label;
        });
        (address, rx)
    }

    fn content_length(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn chunked(status: &str, chunks: &[&str]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        for chunk in chunks {
            out.push_str(&format!("{:x}\r\n{chunk}\r\n", chunk.len()));
        }
        out.push_str("0\r\n\r\n");
        out.into_bytes()
    }

    #[test]
    fn version_with_content_length_sends_bearer_and_parses() {
        let (address, request) = fake(
            content_length("200 OK", r#"{"meta":true,"version":"v1.19.34"}"#),
            "version",
        );
        let version = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap();
        assert_eq!(
            version,
            Version {
                meta: true,
                version: "v1.19.34".into()
            }
        );
        let request = request.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            request.starts_with("GET /version HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains(&format!("Authorization: Bearer {SECRET}\r\n")),
            "{request}"
        );
        assert!(request.contains("Connection: close\r\n"), "{request}");
    }

    #[test]
    fn chunked_connections_parse_header_split_across_chunks() {
        let body_a = r#"{"downloadTotal":4096,"uploadTotal":1024,"connections":[{"id":"c-1","metadata":{"network":"tcp","type":"Inner","sourceIP":"127.0.0.1","sourcePort":"50000","destinationIP":"198.51.100.20","destinationPort":"8080","host":"","sniffHost":"","inboundName":"lan-encrypted","dnsMode":"disabled"},"upload":10,"download":20,"start":"2026-12-25T10:00:00.8248976+08:00","chains":["sys-route"],"rule":"IPCIDR","rulePayload":"198.51.100.0/24"},"#;
        let body_b = r#"{"id":"c-2","metadata":{"network":"udp","sourceIP":"127.0.0.1","sourcePort":"50001","destinationIP":"203.0.113.9","destinationPort":"53"},"upload":1,"download":2,"start":"2026-12-25T10:00:01Z","chains":[],"rule":"Match","rulePayload":""}]}"#;
        let (address, _rx) = fake(chunked("200 OK", &[body_a, body_b]), "connections");
        let snapshot = Controller::new(&address, SECRET)
            .unwrap()
            .connections()
            .unwrap();
        assert_eq!(snapshot.download_total, 4096);
        assert_eq!(snapshot.upload_total, 1024);
        assert_eq!(snapshot.connections.len(), 2);
        let first = &snapshot.connections[0];
        assert_eq!(first.id, "c-1");
        assert_eq!(first.metadata.network, "tcp");
        assert_eq!(first.metadata.source_ip, "127.0.0.1");
        assert_eq!(first.metadata.source_port, "50000");
        assert_eq!(first.metadata.destination_ip, "198.51.100.20");
        assert_eq!(first.metadata.destination_port, "8080");
        assert_eq!(first.metadata.inbound_name, "lan-encrypted");
        assert_eq!(first.rule, "IPCIDR");
        assert_eq!(first.rule_payload, "198.51.100.0/24");
        assert_eq!(first.chains, vec!["sys-route".to_owned()]);
        assert_eq!(first.start, "2026-12-25T10:00:00.8248976+08:00");
        assert_eq!((first.upload, first.download), (10, 20));
        assert_eq!(snapshot.connections[1].metadata.source_ip, "127.0.0.1");
    }

    #[test]
    fn missing_null_and_odd_fields_fall_back_to_defaults() {
        let body = r#"{"downloadTotal":"7","uploadTotal":null,"connections":null}"#;
        let (address, _rx) = fake(content_length("200 OK", body), "nulls");
        let snapshot = Controller::new(&address, SECRET)
            .unwrap()
            .connections()
            .unwrap();
        assert_eq!(snapshot.download_total, 7);
        assert_eq!(snapshot.upload_total, 0);
        assert!(snapshot.connections.is_empty());

        let body = r#"{"connections":[{"id":"x"},{"id":"y","metadata":{"sourcePort":1234,"destinationPort":null},"upload":"17","download":3,"chains":null}]}"#;
        let (address, _rx) = fake(content_length("200 OK", body), "odd");
        let snapshot = Controller::new(&address, SECRET)
            .unwrap()
            .connections()
            .unwrap();
        assert_eq!(snapshot.connections.len(), 2);
        assert_eq!(snapshot.connections[0].id, "x");
        assert_eq!(snapshot.connections[0].metadata, ConnectionMeta::default());
        assert_eq!(snapshot.connections[1].metadata.source_port, "1234");
        assert_eq!(snapshot.connections[1].metadata.destination_port, "");
        assert_eq!(snapshot.connections[1].upload, 17);
        assert!(snapshot.connections[1].chains.is_empty());
    }

    #[test]
    fn unauthorized_is_distinct_from_not_ready() {
        let (address, _rx) = fake(content_length("401 Unauthorized", "Unauthorized"), "401");
        let error = Controller::new(&address, "wrong")
            .unwrap()
            .version()
            .unwrap_err();
        assert!(matches!(error, Error::Unauthorized(_)), "{error:?}");
        assert!(error.to_string().contains("HTTP 401"));
        // 没有监听：Connect。
        let port = {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let error = Controller::new(&format!("127.0.0.1:{port}"), SECRET)
            .unwrap()
            .version()
            .unwrap_err();
        assert!(matches!(error, Error::Connect(_)), "{error:?}");
    }

    #[test]
    fn non_2xx_status_and_body_are_reported() {
        let (address, _rx) = fake(content_length("500 Internal Server Error", "boom"), "500");
        let error = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap_err();
        assert_eq!(
            error,
            Error::Status {
                status: 500,
                body: "boom".into()
            }
        );
        let (address, _rx) = fake(
            chunked("503 Service Unavailable", &["not ", "ready"]),
            "503",
        );
        let error = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap_err();
        assert_eq!(
            error,
            Error::Status {
                status: 503,
                body: "not ready".into()
            }
        );
    }

    #[test]
    fn truncated_response_head_is_a_protocol_error() {
        let (address, _rx) = fake(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".to_vec(),
            "trunc",
        );
        let error = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap_err();
        assert!(matches!(error, Error::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("响应头不完整"), "{error}");
    }

    #[test]
    fn truncated_or_corrupt_bodies_are_protocol_errors() {
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"version\":\"v1\"}".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n".to_vec(),
        ] {
            let (address, _rx) = fake(raw, "bad");
            let error = Controller::new(&address, SECRET)
                .unwrap()
                .version()
                .unwrap_err();
            assert!(matches!(error, Error::Protocol(_)), "{error:?}");
        }
    }

    #[test]
    fn buffer_split_and_trailer_and_extensions_are_accepted() {
        let body = "{\"rules\":[{\"type\":\"IPCIDR\",\"payload\":\"198.51.100.0/24\",\"proxy\":\"sys-route\"},{\"type\":\"IPName\",\"payload\":\"lan-encrypted\",\"proxy\":\"REJECT\"}]}";
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{}\r\n0\r\nX-Trailer: yes\r\n\r\n",
            body.len(),
            body
        ).into_bytes();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            for piece in raw.chunks_mut(7) {
                let _ = stream.write_all(piece);
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(1));
            }
        });
        let rules = Controller::new(&address, SECRET).unwrap().rules().unwrap();
        assert_eq!(
            rules,
            vec![
                "IPCIDR,198.51.100.0/24,sys-route".to_owned(),
                "IPName,lan-encrypted,REJECT".to_owned()
            ]
        );
        handle.join().unwrap();
    }

    #[test]
    fn reload_sends_put_with_exact_body_and_query() {
        let (address, request) = fake(
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(),
            "put",
        );
        Controller::new(&address, SECRET).unwrap().reload().unwrap();
        let request = request.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            request.starts_with("PUT /configs?force=true HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("Content-Type: application/json\r\n"),
            "{request}"
        );
        assert!(
            request.contains(&format!("Content-Length: {}\r\n", PUT_CONFIGS_BODY.len())),
            "{request}"
        );
        assert!(
            request.ends_with(&format!("\r\n\r\n{PUT_CONFIGS_BODY}")),
            "{request}"
        );
        assert!(
            request.contains(&format!("Authorization: Bearer {SECRET}\r\n")),
            "{request}"
        );
    }

    #[test]
    fn rules_shape_is_validated_and_incomplete_items_are_skipped() {
        let body = r#"{"rules":[null,{"type":"IPCIDR","payload":"198.51.100.0/24","proxy":"sys-route"},{"type":"IPCIDR","payload":"x"},{"type":"Match","payload":"","proxy":"DIRECT"}]}"#;
        let (address, _rx) = fake(content_length("200 OK", body), "rules");
        let rules = Controller::new(&address, SECRET).unwrap().rules().unwrap();
        assert_eq!(
            rules,
            vec![
                "IPCIDR,198.51.100.0/24,sys-route".to_owned(),
                "Match,,DIRECT".to_owned()
            ]
        );
        let (address, _rx) = fake(content_length("200 OK", "[]"), "rules");
        assert!(matches!(
            Controller::new(&address, SECRET).unwrap().rules(),
            Err(Error::Parse(_))
        ));
        let (address, _rx) = fake(content_length("200 OK", "not json"), "rules");
        assert!(matches!(
            Controller::new(&address, SECRET).unwrap().rules(),
            Err(Error::Parse(_))
        ));
    }

    #[test]
    fn client_only_accepts_loopback_addresses_with_secret() {
        assert_eq!(
            Controller::new("127.0.0.1:29111", SECRET)
                .unwrap()
                .address(),
            SocketAddr::from(([127, 0, 0, 1], 29111))
        );
        assert!(Controller::new("127.0.0.1:29111", "").is_err());
        assert!(Controller::new("127.0.0.1:29111", "bad\r\nkey").is_err());
        assert!(Controller::new("192.0.2.1:29111", SECRET).is_err());
        assert!(Controller::new("0.0.0.0:29111", SECRET).is_err());
        assert!(Controller::new("127.0.0.1:0", SECRET).is_err());
        assert!(Controller::new("not an address", SECRET).is_err());
        let debug = format!("{:?}", Controller::new("127.0.0.1:29111", SECRET).unwrap());
        assert!(!debug.contains(SECRET), "{debug}");
    }

    #[test]
    fn response_without_framing_is_read_to_close() {
        let (address, _rx) = fake(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"version\":\"v1\"}"
                .to_vec(),
            "close",
        );
        let version = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap();
        assert_eq!(version.version, "v1");
    }

    #[test]
    fn a_silent_server_times_out_as_timeout() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let mut stream = stream;
            let _ = stream.read(&mut buf);
            thread::sleep(Duration::from_millis(TIMEOUT.as_millis() as u64 + 800));
        });
        let error = Controller::new(&address, SECRET)
            .unwrap()
            .version()
            .unwrap_err();
        assert!(matches!(error, Error::Timeout(_)), "{error:?}");
        handle.join().unwrap();
    }
}
