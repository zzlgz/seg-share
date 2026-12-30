//! 只读 HTTP 端点：给局域网里的对端提供动态配置与规则集合。
//!
//! 移植自上游项目的 `lan_share/serve.rs`（GPL-3.0）：保留手写 HTTP、
//! 双令牌权限、每次请求现渲染、2 秒读写超时、8 KiB 请求头/512 字节路径上限及
//! `no-store`；改线程名、令牌比较为常量时间、内部错误统一 404，并以服务实例而非
//! 进程级全局保存停止信号，使并发端点互不干扰。
//!
//! 令牌不对、路径不存在、带查询串、内部渲染失败，一律回相同的 `404 not found`，
//! 不调用或泄露内容。来自订阅令牌的响应含接入密钥；规则令牌只能取网段集合。

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use subtle::ConstantTimeEq as _;

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_PATH_BYTES: usize = 512;
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// 内容提供者：每次请求调用一次。由调用方提供，以便请求时使用最新网段或固定样本。
pub trait Provider: Send + Sync + 'static {
    /// 渲染订阅配置（可能含接入密钥）。
    fn profile(&self) -> Result<String, String>;
    /// 渲染规则集合（只含网段）。
    fn rule_set(&self) -> Result<String, String>;
}

/// 端点的运行句柄。丢弃即停止，最多等待一个 accept 轮询周期，然后监听线程退出。
#[derive(Debug)]
pub struct StopHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for StopHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// 启动端点。地址不能是 `0.0.0.0`，令牌不能为空或相同。
///
/// 只绑传入的那个 IPv4（回环可在测试中使用）；返回的端口是系统实际绑定的端口，
/// 传 0 时由系统分配。每个已接收的连接由独立短线程处理，不读取请求体。
pub fn serve(
    address: Ipv4Addr,
    port: u16,
    profile_token: String,
    rules_token: String,
    provider: Arc<dyn Provider>,
) -> Result<(StopHandle, u16), String> {
    if address.is_unspecified() {
        return Err("规则端点不能绑 0.0.0.0：必须指定一个出口地址".into());
    }
    if profile_token.is_empty() || rules_token.is_empty() {
        return Err("规则端点的令牌为空".into());
    }
    if constant_time_eq(profile_token.as_bytes(), rules_token.as_bytes()) {
        return Err("规则端点的两个令牌不能相同".into());
    }
    let listener = TcpListener::bind((address, port))
        .map_err(|error| format!("无法在 {address}:{port} 监听规则端点：{error}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|error| format!("读取规则端点端口失败：{error}"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("无法把规则端点设为非阻塞：{error}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let accept_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("segshare-endpoint".into())
        .spawn(move || {
            accept_loop(listener, profile_token, rules_token, provider, &accept_stop);
        })
        .map_err(|error| format!("无法启动规则端点线程：{error}"))?;
    Ok((
        StopHandle {
            stop,
            thread: Some(thread),
        },
        actual_port,
    ))
}

fn accept_loop(
    listener: TcpListener,
    profile_token: String,
    rules_token: String,
    provider: Arc<dyn Provider>,
    stop: &AtomicBool,
) {
    let profile_token = Arc::<str>::from(profile_token);
    let rules_token = Arc::<str>::from(rules_token);
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let provider = Arc::clone(&provider);
                let profile_token = Arc::clone(&profile_token);
                let rules_token = Arc::clone(&rules_token);
                // 每个连接一个短线程。客户端每分钟只拉取几次，不需要连接池。
                // 连接提前断开或超时是常态；这里不记录返回的 I/O 错误。
                let _ = std::thread::Builder::new()
                    .name("segshare-endpoint-conn".into())
                    .spawn(move || {
                        let _ = handle(stream, &profile_token, &rules_token, provider.as_ref());
                    });
            }
            // 没有新连接：睡一个轮询间隔再检查停止信号。
            Err(ref error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(POLL_INTERVAL);
            }
            // 监听句柄失效：退出循环。
            Err(_) => break,
        }
    }
}

/// 一个请求的处理结果，便于单测断言。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP 状态码。
    pub status: u16,
    /// 响应内容类型。
    pub content_type: &'static str,
    /// 响应正文。
    pub body: String,
    /// 是否带 `Cache-Control: no-store`。
    pub no_store: bool,
}

impl Response {
    fn not_found() -> Self {
        // 令牌错、路径不存在、内部渲染失败都是这一条，不透露端点是否认出了路径。
        Self {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            body: "not found\n".into(),
            no_store: true,
        }
    }

    fn method_not_allowed() -> Self {
        Self {
            status: 405,
            content_type: "text/plain; charset=utf-8",
            body: "method not allowed\n".into(),
            no_store: true,
        }
    }

    fn yaml(body: String) -> Self {
        Self {
            status: 200,
            content_type: "text/yaml; charset=utf-8",
            body,
            no_store: true,
        }
    }
}

/// 比较两个字节串是否相等，并保持常量时间；长度不等立刻返回，不读取内容。
///
/// 比较语义仍是逐字节全等；时间特性不承诺硬件层面的绝对恒时。
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

/// 整段比较预期路径与实际路径。长度不等是不可避免的快速拒绝；
/// 等长时完整比较全部字节，即使第一字节已经不同也不提前退出。
fn path_matches(actual: &[u8], expected: &[u8]) -> bool {
    constant_time_eq(actual, expected)
}

/// 把请求路径路由到内容（纯函数）。`path` 是请求行里的原始路径（含查询串）。
///
/// 匹配整段相等：`/p/<profile_token>/profile.yaml` 与 `/r/<rules_token>/rules.yaml`。
/// 不解析查询串、不标准化路径：带查询串、`..`、编码或重复斜杠都回 404。
pub fn route(
    path: &str,
    profile_token: &str,
    rules_token: &str,
    provider: &dyn Provider,
) -> Response {
    let expected_profile = format!("/p/{profile_token}/profile.yaml");
    let expected_rules = format!("/r/{rules_token}/rules.yaml");
    if path_matches(path.as_bytes(), expected_profile.as_bytes()) {
        return match provider.profile() {
            Ok(body) => Response::yaml(body),
            Err(_) => Response::not_found(),
        };
    }
    if path_matches(path.as_bytes(), expected_rules.as_bytes()) {
        return match provider.rule_set() {
            Ok(body) => Response::yaml(body),
            Err(_) => Response::not_found(),
        };
    }
    Response::not_found()
}

/// 从请求行取方法与路径。只认 `METHOD SP PATH SP HTTP/n.n`，其余返回 `None`。
fn parse_request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/") {
        return None;
    }
    Some((method, path))
}

fn handle(
    mut stream: TcpStream,
    profile_token: &str,
    rules_token: &str,
    provider: &dyn Provider,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(READ_TIMEOUT))?;
    // 只读到第一个空行（请求头结束），不读请求体。请求体即使有也不会被解析。
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end;
    loop {
        if buffer.len() > MAX_HEADER_BYTES {
            return Ok(());
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(position) = find_header_end(&buffer) {
            head_end = position.min(buffer.len());
            break;
        }
    }
    // 只解析第一行，中文路径按字节宽度检查上限，不改变原有按 UTF-8 字符解析请求行的行为。
    let head = String::from_utf8_lossy(&buffer[..head_end]);
    let Some((method, path)) = head.lines().next().and_then(parse_request_line) else {
        return Ok(());
    };
    if path.len() > MAX_PATH_BYTES {
        return Ok(());
    }
    // HEAD 与 GET 走同一路由（HEAD 不回正文），其它方法一律 405，且不透露路径是否存在。
    let is_get = method == "GET";
    let is_head = method == "HEAD";
    let response = if is_get || is_head {
        route(path, profile_token, rules_token, provider)
    } else {
        Response::method_not_allowed()
    };
    let body: &[u8] = if is_head {
        &[]
    } else {
        response.body.as_bytes()
    };
    let head_text = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        response.body.len(),
        if response.no_store {
            "Cache-Control: no-store\r\n"
        } else {
            ""
        },
    );
    stream.write_all(head_text.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(())
}

/// 请求头结束的位置（空行之后的位置）。找不到返回 `None`。同时认 `\r\n\r\n` 与 `\n\n`。
fn find_header_end(buffer: &[u8]) -> Option<usize> {
    const CRLF: &[u8] = b"\r\n\r\n";
    const LF: &[u8] = b"\n\n";
    let crlf = buffer
        .windows(CRLF.len())
        .position(|window| window == CRLF)
        .map(|p| p + CRLF.len());
    let lf = buffer
        .windows(LF.len())
        .position(|window| window == LF)
        .map(|p| p + LF.len());
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "OK",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fixed {
        profile: Result<String, String>,
        rules: Result<String, String>,
        calls: Mutex<Vec<&'static str>>,
    }

    impl Fixed {
        fn ok() -> Self {
            Self {
                profile: Ok("profile-body".into()),
                rules: Ok("rules-body".into()),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Provider for Fixed {
        fn profile(&self) -> Result<String, String> {
            self.calls.lock().unwrap().push("profile");
            self.profile.clone()
        }
        fn rule_set(&self) -> Result<String, String> {
            self.calls.lock().unwrap().push("rules");
            self.rules.clone()
        }
    }

    // 测试令牌都是占位样本，不是任何真实订阅或规则的凭据。
    const PROFILE_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RULES_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn exact_paths_return_their_content() {
        let provider = Fixed::ok();
        let r = route(
            &format!("/p/{PROFILE_TOKEN}/profile.yaml"),
            PROFILE_TOKEN,
            RULES_TOKEN,
            &provider,
        );
        assert_eq!((r.status, r.body.as_str()), (200, "profile-body"));
        assert!(r.no_store);
        let r = route(
            &format!("/r/{RULES_TOKEN}/rules.yaml"),
            PROFILE_TOKEN,
            RULES_TOKEN,
            &provider,
        );
        assert_eq!((r.status, r.body.as_str()), (200, "rules-body"));
        assert!(r.no_store);
    }

    /// 令牌错、缺失、路径技巧、带查询串均为同一个 404，不调用内容提供者。
    #[test]
    fn everything_else_is_the_same_404_without_calling_the_provider() {
        let provider = Fixed::ok();
        let cases = [
            "/".to_owned(),
            format!("/p/{PROFILE_TOKEN}/rules.yaml"),
            format!("/r/{RULES_TOKEN}/profile.yaml"),
            format!("/p/{}/profile.yaml", &PROFILE_TOKEN[..63]),
            format!("/p/{PROFILE_TOKEN}"),
            format!("/p/{PROFILE_TOKEN}/"),
            format!("/p/{PROFILE_TOKEN}/profile.yaml?x=1"),
            format!("/p//{PROFILE_TOKEN}/profile.yaml"),
            format!("/p/{PROFILE_TOKEN}/../profile.yaml"),
            format!("/p/{PROFILE_TOKEN}/profile.yml"),
            "/p//profile.yaml".to_owned(),
            "/r//rules.yaml".to_owned(),
            format!("/p/{RULES_TOKEN}/profile.yaml"),
            format!("/r/{PROFILE_TOKEN}/rules.yaml"),
            "*".to_owned(),
        ];
        for path in cases {
            let r = route(&path, PROFILE_TOKEN, RULES_TOKEN, &provider);
            assert_eq!(r.status, 404, "路径 {path:?}");
            assert_eq!(r.body, "not found\n", "路径 {path:?}");
            assert!(r.no_store);
        }
        assert!(
            provider.calls.lock().unwrap().is_empty(),
            "404 的请求不应调用内容提供者"
        );
    }

    /// 两个令牌互换也拿不到：订阅令牌只能走订阅路径。
    #[test]
    fn tokens_are_not_interchangeable() {
        let provider = Fixed::ok();
        let r = route(
            &format!("/r/{PROFILE_TOKEN}/rules.yaml"),
            PROFILE_TOKEN,
            RULES_TOKEN,
            &provider,
        );
        assert_eq!(r.status, 404);
        assert!(provider.calls.lock().unwrap().is_empty());
    }

    /// 内容渲染失败时不回半截内容，回 404。
    #[test]
    fn provider_error_yields_404_not_partial_content() {
        let mut provider = Fixed::ok();
        provider.profile = Err("boom".into());
        let r = route(
            &format!("/p/{PROFILE_TOKEN}/profile.yaml"),
            PROFILE_TOKEN,
            RULES_TOKEN,
            &provider,
        );
        assert_eq!(r.status, 404);
        assert_eq!(r.body, "not found\n");
    }

    #[test]
    fn request_line_is_parsed_strictly() {
        assert_eq!(parse_request_line("GET /a HTTP/1.1"), Some(("GET", "/a")));
        assert_eq!(parse_request_line("HEAD /a HTTP/1.0"), Some(("HEAD", "/a")));
        assert_eq!(parse_request_line("GET /a"), None);
        assert_eq!(parse_request_line("GET /a HTTP/1.1 extra"), None);
        assert_eq!(parse_request_line("GET /a FTP/1.1"), None);
        assert_eq!(parse_request_line(""), None);
    }

    #[test]
    fn header_end_is_found_for_crlf_and_lf() {
        assert_eq!(
            find_header_end(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nbody"),
            Some(27)
        );
        assert_eq!(
            find_header_end(b"GET / HTTP/1.1\nHost: x\n\nbody"),
            Some(24)
        );
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: x\r\n"), None);
        assert_eq!(find_header_end(b""), None);
    }

    /// 拒绝 0.0.0.0、空令牌、相同令牌——这些是配置错误，不能带着上线。
    #[test]
    fn serve_refuses_unsafe_configuration() {
        let provider: Arc<dyn Provider> = Arc::new(Fixed::ok());
        let unspecified = Ipv4Addr::UNSPECIFIED;
        let err = serve(unspecified, 0, "p".into(), "r".into(), provider.clone()).unwrap_err();
        assert!(err.contains("0.0.0.0"), "{err}");
        let err = serve(
            Ipv4Addr::LOCALHOST,
            0,
            "".into(),
            "r".into(),
            provider.clone(),
        )
        .unwrap_err();
        assert!(err.contains("令牌为空"), "{err}");
        let err = serve(
            Ipv4Addr::LOCALHOST,
            0,
            "same".into(),
            "same".into(),
            provider,
        )
        .unwrap_err();
        assert!(err.contains("不能相同"), "{err}");
    }

    /// 真实端到端（只绑回环、随机端口）：正确路径返回内容，错误路径 404，POST 405，
    /// 响应头带 no-store，关闭端点后端口释放。
    #[test]
    fn end_to_end_over_loopback() {
        let provider: Arc<dyn Provider> = Arc::new(Fixed::ok());
        let (handle, port) = serve(
            Ipv4Addr::LOCALHOST,
            0,
            PROFILE_TOKEN.into(),
            RULES_TOKEN.into(),
            provider,
        )
        .expect("绑回环随机端口");
        let get = |request: &str| -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).unwrap();
            out
        };
        let ok = get(&format!(
            "GET /r/{RULES_TOKEN}/rules.yaml HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("Cache-Control: no-store"), "{ok}");
        assert!(ok.contains("Content-Type: text/yaml"), "{ok}");
        assert!(ok.ends_with("rules-body"), "{ok}");

        let missing = get("GET /r/wrong/rules.yaml HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
        assert!(missing.ends_with("not found\n"), "{missing}");
        assert!(!missing.contains("rules-body"), "404 不得带内容：{missing}");

        let post = get(&format!(
            "POST /r/{RULES_TOKEN}/rules.yaml HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(
            post.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{post}"
        );

        let head = get(&format!(
            "HEAD /r/{RULES_TOKEN}/rules.yaml HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(!head.contains("rules-body"), "HEAD 不回正文：{head}");

        // 请求体不被读取也不影响：带一个正文 length 的 GET 照常只按头处理。
        let with_body = get(&format!(
            "GET /r/{RULES_TOKEN}/rules.yaml HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\njunk"
        ));
        assert!(with_body.ends_with("rules-body"), "{with_body}");

        // 丢弃句柄 = 停止端点，端口释放，且可以在同一进程里再次启动。
        drop(handle);
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "停止后端口应释放"
        );

        let (handle_again, port_again) = serve(
            Ipv4Addr::LOCALHOST,
            0,
            PROFILE_TOKEN.into(),
            RULES_TOKEN.into(),
            Arc::new(Fixed::ok()),
        )
        .expect("停止后应能重新启动");
        let mut stream = TcpStream::connect(("127.0.0.1", port_again)).expect("connect again");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(
                format!("GET /r/{RULES_TOKEN}/rules.yaml HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
            )
            .unwrap();
        let mut again = String::new();
        stream.read_to_string(&mut again).unwrap();
        assert!(again.ends_with("rules-body"), "{again}");
        drop(handle_again);
        assert!(
            TcpStream::connect(("127.0.0.1", port_again)).is_err(),
            "丢弃句柄后端口应释放"
        );
    }

    #[test]
    fn constant_time_comparison_preserves_exact_match_semantics() {
        let profile = format!("/p/{PROFILE_TOKEN}/profile.yaml");
        let rules = format!("/r/{RULES_TOKEN}/rules.yaml");
        // 同长、不同位置、仅最长公共前缀不同、后缀和反序均为否。
        for actual in [
            format!("/p/{RULES_TOKEN}/profile.yaml"),
            format!(
                "/p/{}0{}/profile.yaml",
                &PROFILE_TOKEN[..31],
                &PROFILE_TOKEN[32..]
            ),
            format!("/p/{}1/profile.yaml", &PROFILE_TOKEN[..63]),
            format!("/r/{RULES_TOKEN}/profile.yaml"),
            format!("/r/{RULES_TOKEN}/rules.yaml?"),
            profile.clone(),
            rules.clone(),
        ] {
            for expected in [&profile, &rules] {
                assert_eq!(
                    path_matches(actual.as_bytes(), expected.as_bytes()),
                    actual == *expected
                );
                assert_eq!(
                    constant_time_eq(actual.as_bytes(), expected.as_bytes()),
                    actual == *expected
                );
            }
        }
        for (left, right, expected) in [
            ("", "", true),
            ("a", "", false),
            ("", "a", false),
            ("same", "same", true),
            ("same", "same1", false),
            ("same1", "same", false),
            ("same", "more", false),
            ("same", "sane", false),
        ] {
            assert_eq!(
                constant_time_eq(left.as_bytes(), right.as_bytes()),
                expected
            );
        }
    }
}
