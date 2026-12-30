//! 内核进程管理：启动、停止、`-t` 校验、热加载读回、残留清理与端口占用检测。
//!
//! 移植自上游项目的 `lan_share/process.rs`（GPL-3.0）：保留「渲染 → 原子写配置 →
//! `mihomo -t` → 启动或热加载 → 读回 `/rules` 核对 `IN-NAME,<入口名>,REJECT` 兜底」的顺序，
//! 以及与源相同的文件角色（配置、PID、映像路径记录、输出日志），文件名改为 SegShare 自己的
//! `kernel-*` 前缀。
//!
//! 与源不同的实质性改动：
//! - 不依赖任何界面或配置目录的全局状态：内核路径、工作目录、控制接口地址与密钥、入口
//!   地址与端口、端点端口全部由调用方经 [`KernelOptions`] 传入；控制接口不再是固定端口，
//!   由调用方每次启动时在回环地址上取空闲端口（[`Kernel::free_loopback_port`]）并用
//!   [`Kernel::generate_secret`] 生成新密钥。
//! - 内核进程放进一个 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），父进程退出时随它结束；
//!   进程以 `CREATE_SUSPENDED` 创建，先分配进 Job 再恢复主线程，所以不会在 Job 外执行第一条指令。
//! - 停止只结束本句柄持有的子进程，或（[`reconcile`]）读 PID 文件并核对过映像完整路径的遗留
//!   进程，绝不按进程名结束进程；`TerminateProcess` 结束后等端口释放再删 PID 文件。
//! - 热加载改为先写配置、`-t` 通过后再 `PUT /configs?force=true`（源在调用方已写过）。
//! - `reconcile` 结束后检查入口端口与端点端口是否已释放。
//!
//! 一切 Windows 专属操作只在 `cfg(windows)` 下提供；其它平台调用返回「仅支持 Windows」。

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rand::RngCore;

use super::controller::{Controller, Error as ControllerError};
use super::render::ENCRYPTED_LISTENER;

/// 工作目录里的内核配置文件。
pub const CONFIG_FILE: &str = "kernel-config.yaml";
/// 工作目录里的 PID 文件。
pub const PID_FILE: &str = "kernel.pid";
/// 工作目录里记录内核可执行文件完整路径的文件（核对映像路径用）。
pub const EXE_PATH_FILE: &str = "kernel.exe.path";
/// 内核标准输出日志。
pub const OUT_LOG_FILE: &str = "kernel.out.log";
/// 内核标准错误日志。
pub const ERROR_LOG_FILE: &str = "kernel.err.log";
/// 启动后等控制接口就绪的上限。进程中途退出会立刻报错，不空等。
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// `mihomo -t` 校验的上限。
const VALIDATE_TIMEOUT: Duration = Duration::from_secs(15);
/// 结束进程后等它退出与端口释放的上限。
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// 查端口是否被占用的连接超时。
const PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(200);
/// 控制接口密钥：32 字节随机数转 64 位十六进制。
const SECRET_BYTES: usize = 32;

/// 校验失败或进程退出时带进错误信息的日志尾部：最后几行、最多多少字。
const LOG_TAIL_LINES: usize = 8;
const LOG_TAIL_CHARS: usize = 600;

/// 启动内核所需的全部输入。都是值，不含任何全局状态。
#[derive(Debug, Clone)]
pub struct KernelOptions {
    /// Mihomo 可执行文件路径。
    pub exe: PathBuf,
    /// 工作目录：内核配置、PID、日志与内核运行数据都放在这里，由调用方创建。
    pub work_dir: PathBuf,
    /// Shadowsocks 入口监听的地址与端口。
    pub listen: SocketAddr,
    /// 只读端点的端口（只用于 [`Kernel::ports_free`] 的占用检测，不传给内核）。
    pub serve_port: u16,
    /// 本次启动的控制接口地址，必须在回环地址上（主程序每次在回环地址上取空闲端口）。
    pub controller: SocketAddr,
    /// 本次启动的控制接口密钥，不得为空；会写进渲染出的内核配置的 `secret:`。
    pub secret: String,
    /// Shadowsocks 接入密钥。
    pub ss_password: String,
}

/// 内核进程的生命周期句柄。
///
/// 丢弃时自动调用 [`Kernel::stop`] 结束自己启动的内核（异常路径兜底）；父进程退出时由
/// Job Object 结束内核。正常路径请显式调用 [`Kernel::stop`]。
pub struct Kernel {
    options: KernelOptions,
    controller: Controller,
    process: Option<ProcessGuard>,
    /// 当前生效的共享网段。启动时为空；由 [`Kernel::apply`] 更新。
    segments: Vec<super::config::Segment>,
    /// 丢弃句柄时是否结束自己启动的内核（正常为 `true`，异常路径兜底）。
    stop_on_drop: bool,
}

impl std::fmt::Debug for Kernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 选项里有密钥与接入密钥，只输出路径与端口。
        f.debug_struct("Kernel")
            .field("exe", &self.options.exe)
            .field("listen", &self.options.listen)
            .field("controller", &self.options.controller)
            .field("running", &self.is_running())
            .field("pid", &self.process.as_ref().map(|process| process.pid))
            .field("work_dir", &self.options.work_dir)
            .finish()
    }
}

impl Kernel {
    /// 生成本次启动用的控制接口密钥：32 字节系统随机数转 64 位小写十六进制，与接入密钥无关。
    pub fn generate_secret() -> String {
        let mut bytes = [0u8; SECRET_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes);
        let mut hex = String::with_capacity(SECRET_BYTES * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// 在回环地址 `127.0.0.1` 上取一个当前可绑定的 TCP 端口并立即释放。
    ///
    /// 只返回端口号；释放后到内核监听之间仍有极小的竞争窗口。这里**只验证 TCP**：
    /// 控制接口（`external-controller`）只用 TCP，同号 UDP 端口的归属与它无关。
    ///
    /// 实测（2026-12-25）本机有其它程序独占两百多个 UDP 端口，其中数十个落在
    /// Windows 的 TCP 临时端口段；系统按顺序分配 TCP 端口，走到这一段时会连续取到「TCP
    /// 可绑、UDP 被占」的号。要求同号 UDP 也能绑，会让控制接口端口取样把一个与内核无关的
    /// UDP 占用当成失败，误报「UDP 已被占用」。真实内核只在回环的 `controller` 地址上开
    /// TCP 控制接口，见 [`KernelOptions`]。
    pub fn free_loopback_port() -> Result<u16, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("无法在回环地址上分配控制接口端口：{error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("无法读取控制接口分配到的端口：{error}"))?
            .port();
        drop(listener);
        Ok(port)
    }

    /// 检查入口端口与端点端口是否空闲：对两个地址尝试绑定 TCP 后立即释放。
    ///
    /// 地址是回环或用户选定的 IPv4 单播地址；地址不可绑定（如本机没有这张网卡）也算被占用，
    /// 由调用方提示。任何一步失败都返回 `Err`，文字里点明是加密入口还是规则集服务。
    pub fn ports_free(listen: SocketAddr, serve_port: u16) -> Result<(), String> {
        if serve_port == 0 {
            return Err("规则集服务端口无效：0".to_owned());
        }
        for (label, address) in [
            ("加密入口", SocketAddr::new(listen.ip(), listen.port())),
            ("规则集服务", SocketAddr::new(listen.ip(), serve_port)),
        ] {
            match TcpListener::bind(address) {
                Ok(listener) => drop(listener),
                Err(error) => {
                    return Err(format!(
                        "{label}端口 {} 已被占用或无法绑定：{error}",
                        address.port()
                    ));
                }
            }
        }
        Ok(())
    }

    /// 创建句柄并校验控制接口地址与密钥。不启动进程。
    pub fn new(options: KernelOptions) -> Result<Self, String> {
        if options.listen.port() == 0 {
            return Err("加密入口端口无效：0".to_owned());
        }
        if options.listen.port() == options.serve_port {
            return Err(format!(
                "加密入口与规则集服务不能使用同一端口 {}",
                options.listen.port()
            ));
        }
        let controller = Controller::new(&options.controller.to_string(), &options.secret)?;
        Ok(Self {
            options,
            controller,
            process: None,
            segments: Vec::new(),
            stop_on_drop: true,
        })
    }

    /// 本次启动的控制接口客户端（只连回环）。
    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    /// 本次启动的控制接口地址。
    pub fn controller_address(&self) -> SocketAddr {
        self.options.controller
    }

    /// 工作目录。
    pub fn work_dir(&self) -> &Path {
        &self.options.work_dir
    }

    /// 由本句柄启动的子进程是否仍在运行。
    pub fn is_running(&self) -> bool {
        self.process.as_ref().is_some_and(ProcessGuard::is_alive)
    }

    /// 启动内核：先写配置并用 `-t` 校验，再带着 Job Object 启动并等控制接口就绪。
    ///
    /// 前置条件：工作目录已存在；入口端口与端点端口空闲（[`Kernel::ports_free`]）。
    /// 配置里的控制接口地址与密钥取自选项，`secret` 每次由调用方生成。
    pub fn start(&mut self) -> Result<(), String> {
        if self.process.is_some() {
            return Err("内核已由本句柄启动，不能重复启动".to_owned());
        }
        let dir = &self.options.work_dir;
        if !dir.is_dir() {
            return Err(format!("内核工作目录不存在：{}", dir.display()));
        }
        let yaml = self.render_current();
        let config_path = dir.join(CONFIG_FILE);
        write_atomic(&config_path, yaml.as_bytes())?;
        validate_config(&self.options.exe, dir, &config_path)?;
        #[cfg(windows)]
        {
            self.spawn_process()
        }
        #[cfg(not(windows))]
        {
            Err("内核进程管理仅支持 Windows".to_owned())
        }
    }

    /// 按当前选项渲染内核配置。
    pub fn render_current(&self) -> String {
        super::render::render_core(
            &self.segments,
            listen_ipv4(&self.options.listen),
            self.options.listen.port(),
            &self.options.controller.to_string(),
            &self.options.secret,
            &self.options.ss_password,
        )
    }

    /// 热加载：把新的内核配置原子写入工作目录 → `mihomo -t` 校验 → `PUT /configs?force=true`
    /// → 读回 `/rules`，确认 `IN-NAME,<入口名>,REJECT` 兜底规则存在。缺任何一条都报错。
    ///
    /// 只对由本句柄启动且仍在运行的内核调用；配置渲染用 [`Kernel::render_current`] 的同一套
    /// 选项，`yaml` 原样落盘。
    pub fn apply(&mut self, segments: Vec<super::config::Segment>) -> Result<(), String> {
        if !self.is_running() {
            return Err("内核未在本进程中运行，无法热加载".to_owned());
        }
        let yaml = super::render::render_core(
            &segments,
            listen_ipv4(&self.options.listen),
            self.options.listen.port(),
            &self.options.controller.to_string(),
            &self.options.secret,
            &self.options.ss_password,
        );
        let dir = &self.options.work_dir;
        let config_path = dir.join(CONFIG_FILE);
        write_atomic(&config_path, yaml.as_bytes())?;
        validate_config(&self.options.exe, dir, &config_path)?;
        self.controller
            .reload()
            .map_err(|error| format!("内核热加载失败：{error}"))?;
        // PUT 2xx 只代表接受了请求，不代表规则生效：读回兜底规则确认。
        self.verify_loaded_rules()?;
        self.segments = segments;
        Ok(())
    }

    /// 停止本句柄启动的内核：只结束自己持有的子进程，等进程退出与端口释放后，删除 PID 文件。
    ///
    /// 句柄已停止或本来就未启动时返回 `Ok(())`。它不会查询或结束任何别的进程。
    pub fn stop(&mut self) -> Result<(), String> {
        let Some(process) = self.process.take() else {
            return Ok(());
        };
        #[cfg(windows)]
        {
            process.terminate()?;
            wait_port_released(&self.options.controller, STOP_TIMEOUT)?;
            let _ = fs::remove_file(self.options.work_dir.join(PID_FILE));
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = process;
            Err("内核进程管理仅支持 Windows".to_owned())
        }
    }

    /// 读回 `/rules` 并核对入口兜底规则 `IN-NAME,<入口名>,REJECT` 都在（精确按逗号切分；
    /// 内核返回的枚举名是 `InName`，大小写不敏感）。返回读回的规则列表。
    pub fn verify_loaded_rules(&self) -> Result<Vec<String>, String> {
        let rules = self.controller.rules().map_err(|error| {
            format!("配置已下发但未生效，请重试或重启共享：读回 /rules 失败：{error}")
        })?;
        verify_listener_rules(&expected_listener_rules(), &rules)?;
        Ok(rules)
    }
}

#[cfg(windows)]
impl Drop for Kernel {
    fn drop(&mut self) {
        if self.stop_on_drop {
            let _ = self.stop();
        }
    }
}

/// 从监听地址取 IPv4：仅 IPv4 地址可用；IPv6 一律按回环处理（测试用）。
fn listen_ipv4(address: &SocketAddr) -> Ipv4Addr {
    match address.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    }
}

/// 原子写工作目录里的文件：先写同目录 `.tmp` 并落盘，再 rename 替换。
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("内核文件路径无效：{}", path.display()))?;
    let mut temp_name = file_name.to_os_string();
    temp_name.push(".tmp");
    let temp = path.with_file_name(temp_name);
    let write = || -> io::Result<()> {
        let mut file = fs::File::create(&temp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    };
    write().map_err(|error| {
        if temp.exists() {
            let _ = fs::remove_file(&temp);
        }
        format!("写入内核配置失败（{}）：{error}", path.display())
    })
}

/// `mihomo -t -d <工作目录> -f <配置>` 静态校验，15 秒超时；失败时带上标准错误尾部。
fn validate_config(exe: &Path, dir: &Path, config: &Path) -> Result<(), String> {
    if !exe.is_file() {
        return Err(format!("找不到内核可执行文件：{}", exe.display()));
    }
    let mut command = Command::new(exe);
    no_window(&mut command);
    command
        .args(["-t", "-d"])
        .arg(dir)
        .arg("-f")
        .arg(config)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("无法执行内核配置校验（mihomo -t）：{error}"))?;
    let deadline = Instant::now() + VALIDATE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "内核配置校验（mihomo -t）超过 {} 秒，已结束校验进程",
                    VALIDATE_TIMEOUT.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待内核配置校验结果失败：{error}"));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    // 进程已退出，管道里只剩有限的数据：直接读尾部，不依赖 wait_with_output 的整段缓冲。
    let mut bytes = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_end(&mut bytes);
    }
    let mut text = String::from_utf8_lossy(&bytes).trim().to_owned();
    if text.is_empty()
        && let Some(mut stdout) = child.stdout.take()
    {
        let mut more = Vec::new();
        let _ = stdout.read_to_end(&mut more);
        text = String::from_utf8_lossy(&more).trim().to_owned();
    }
    let tail: String = text
        .lines()
        .rev()
        .take(LOG_TAIL_LINES)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    let tail: String = tail.chars().take(LOG_TAIL_CHARS).collect();
    Err(format!(
        "内核配置校验未通过（{}）：{}",
        status
            .code()
            .map(|code| format!("退出码 {code}"))
            .unwrap_or_else(|| "无退出码".to_owned()),
        if tail.is_empty() {
            "（内核没有输出）".to_owned()
        } else {
            tail
        }
    ))
}

#[cfg(windows)]
fn no_window(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    // CREATE_NO_WINDOW：校验进程不弹控制台窗口。
    let _ = command.creation_flags(0x0800_0000);
}
#[cfg(not(windows))]
fn no_window(_command: &mut Command) {}

/// 期望的兜底规则：(入口名, 目标)。
pub fn expected_listener_rules() -> Vec<(&'static str, &'static str)> {
    vec![(ENCRYPTED_LISTENER, "REJECT")]
}

/// 读回比对：`actual` 是 `/rules` 拼成的 `TYPE,payload,proxy`。每条期望的
/// `IN-NAME,<入口>,REJECT` 必须按逗号精确命中（类型不区分大小写，内核可能给 `INNAME`）。
/// 缺任意一条 → `Err`，文字含「配置已下发但未生效」并点名缺失项。
pub fn verify_listener_rules(expected: &[(&str, &str)], actual: &[String]) -> Result<(), String> {
    let hit = |rule: &str, listener: &str, target: &str| -> bool {
        let mut parts = rule.split(',').map(str::trim);
        let (Some(kind), Some(payload), Some(proxy)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        (kind.eq_ignore_ascii_case("IN-NAME") || kind.eq_ignore_ascii_case("INNAME"))
            && payload.eq_ignore_ascii_case(listener)
            && proxy.eq_ignore_ascii_case(target)
    };
    let missing: Vec<String> = expected
        .iter()
        .filter(|(listener, target)| !actual.iter().any(|rule| hit(rule, listener, target)))
        .map(|(listener, target)| format!("IN-NAME,{listener},{target}"))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "配置已下发但未生效，请重试或重启共享：读回 {} 条规则，缺少入口兜底规则 {} 条：{}",
        actual.len(),
        missing.len(),
        missing.join("；")
    ))
}

/// 等控制接口端口释放：不再有进程在它上面接受 TCP 连接。
fn wait_port_released(address: &SocketAddr, timeout: Duration) -> Result<(), String> {
    let started = Instant::now();
    loop {
        if TcpStream::connect_timeout(address, PORT_PROBE_TIMEOUT).is_err() {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(format!(
                "内核已结束，但控制接口 {address} 在 {} 秒内仍未释放",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---- Windows：Job Object 与进程句柄 ----

#[cfg(windows)]
mod win {
    use std::path::PathBuf;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, GetLastError, HANDLE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_SUSPEND_RESUME};

    /// 拥有所有权的 Win32 句柄，丢弃时关闭。
    pub(super) struct Owned(HANDLE);
    impl Owned {
        pub(super) fn new(handle: HANDLE) -> Self {
            Self(handle)
        }
        /// 取得原始句柄值（只读，不转移所有权）。
        pub(super) fn raw(&self) -> HANDLE {
            self.0
        }
    }
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: self.0 是仍有效的句柄，且只在这里关闭一次。
            unsafe { CloseHandle(self.0) };
        }
    }

    /// 创建一个 Job Object，设置关闭句柄即结束组内进程。
    pub(super) fn new_kill_on_close_job() -> std::io::Result<Owned> {
        // SAFETY: 无名 Job、默认安全属性。
        let handle = unsafe {
            windows_sys::Win32::System::JobObjects::CreateJobObjectW(
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = Owned::new(handle);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: 结构体已清零并写好 LimitFlags；长度取结构体本身的大小。
        let ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }

    /// 把子进程立即放进 Job：子进程处在 CREATE_SUSPENDED，尚未执行任何指令。
    ///
    /// `process` 必须是 `std::process::Child::as_raw_handle()` 返回的进程句柄本身（64 位下
    /// 外层包装结构不是 Win32 句柄）。
    pub(super) fn assign_to_job(job: &Owned, process: HANDLE) -> std::io::Result<()> {
        // SAFETY: job 与 process 都是调用期间有效的句柄。
        if unsafe { AssignProcessToJobObject(job.raw(), process) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// 找到刚创建的挂起子进程的主线程（CREATE_SUSPENDED 下唯一线程），以
    /// `THREAD_SUSPEND_RESUME` 权限打开并返回。快照里没有时返回 `None`。
    pub(super) fn first_thread_of(_job: &Owned, pid: u32) -> Option<Owned> {
        // SAFETY: 无参数快照只读线程列表；失败返回 INVALID_HANDLE_VALUE。
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot.is_null() || snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let snapshot = Owned::new(snapshot);
        // SAFETY: 结构性清零后只写 dwSize。
        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        // SAFETY: snapshot 与 entry 都是有效指针，系统按 dwSize 写回。
        let mut ok = unsafe { Thread32First(snapshot.raw(), &mut entry) } != 0;
        let mut found = None;
        while ok {
            if entry.th32OwnerProcessID == pid {
                // SAFETY: 属于我们的挂起子进程；访问掩码为 THREAD_SUSPEND_RESUME。
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if !thread.is_null() {
                    found = Some(Owned::new(thread));
                    break;
                }
            }
            // SAFETY: 同一快照继续迭代。
            ok = unsafe { Thread32Next(snapshot.raw(), &mut entry) } != 0;
        }
        found
    }

    pub(super) struct Process(HANDLE);
    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: self.0 是 OpenProcess 返回且尚未关闭的句柄。
            unsafe { CloseHandle(self.0) };
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum OpenError {
        NotFound,
        AccessDenied,
        Other(u32),
    }

    /// 打开外部进程。查询身份只要有限查询权；结束进程需要 `PROCESS_TERMINATE`，分开申请。
    pub(super) fn open(pid: u32, terminate: bool) -> Result<Process, OpenError> {
        let mut access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        if terminate {
            access |= PROCESS_TERMINATE;
        }
        // SAFETY: 参数按文档构造（有效访问掩码、不继承、pid 由调用方给出）。
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            // SAFETY: 紧接着失败的 OpenProcess 读取错误码。
            return Err(match unsafe { GetLastError() } {
                ERROR_INVALID_PARAMETER => OpenError::NotFound,
                ERROR_ACCESS_DENIED => OpenError::AccessDenied,
                code => OpenError::Other(code),
            });
        }
        Ok(Process(handle))
    }

    impl Process {
        pub(super) fn exited(&self) -> bool {
            // SAFETY: self.0 是有效进程句柄；零等待只查询状态。
            unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
        }
        pub(super) fn wait_exit(&self, timeout: Duration) -> bool {
            let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
            // SAFETY: 同上，传入毫秒上限。
            unsafe { WaitForSingleObject(self.0, millis) == WAIT_OBJECT_0 }
        }
        /// 进程映像的完整路径。
        pub(super) fn image_path(&self) -> Option<PathBuf> {
            let mut buffer = vec![0u16; 32768];
            let mut length = buffer.len() as u32;
            // SAFETY: 缓冲区指针有效，长度与初值一致。
            if unsafe { QueryFullProcessImageNameW(self.0, 0, buffer.as_mut_ptr(), &mut length) }
                == 0
            {
                return None;
            }
            buffer.truncate(length as usize);
            Some(PathBuf::from(String::from_utf16_lossy(&buffer)))
        }
        pub(super) fn terminate(&self) -> std::io::Result<()> {
            // SAFETY: 带 PROCESS_TERMINATE 打开的有效句柄。
            if unsafe { TerminateProcess(self.0, 1) } == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
struct ProcessGuard {
    pid: u32,
    // 字段顺序即丢弃顺序：_job 最后丢弃（关闭即结束组内进程）；_child 持有的句柄先关。
    // 单独丢弃句柄而不 stop 也会结束内核；若子进程先于这里退出，关闭 job 无副作用。
    _child: std::process::Child,
    _job: win::Owned,
}

#[cfg(windows)]
impl ProcessGuard {
    fn is_alive(&self) -> bool {
        match win::open(self.pid, true) {
            Ok(process) => !process.exited(),
            Err(win::OpenError::NotFound) => false,
            Err(_) => false,
        }
    }

    /// 结束本句柄持有的子进程并等它退出。
    fn terminate(&self) -> Result<(), String> {
        let process = win::open(self.pid, true).map_err(|error| {
            format!("无法结束自己启动的内核进程（PID {}）：{error:?}", self.pid)
        })?;
        if process.exited() {
            return Ok(());
        }
        if let Err(error) = process.terminate() {
            return Err(format!(
                "无法结束自己启动的内核进程（PID {}）：{error}",
                self.pid
            ));
        }
        if !process.wait_exit(STOP_TIMEOUT) {
            return Err(format!(
                "内核进程（PID {}）在 {} 秒内没有退出",
                self.pid,
                STOP_TIMEOUT.as_secs()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Kernel {
    /// 带着 Job Object 启动内核并等控制接口就绪（`GET /version` 成功）。
    fn spawn_process(&mut self) -> Result<(), String> {
        let dir = self.options.work_dir.clone();
        let exe = self.options.exe.clone();
        let args = [
            "-d".to_owned(),
            dir.to_string_lossy().into_owned(),
            "-f".to_owned(),
            dir.join(CONFIG_FILE).to_string_lossy().into_owned(),
        ];
        // 记录本次启动的内核完整路径：停止遗留进程前核对映像路径。
        let canonical_exe = fs::canonicalize(&exe)
            .map_err(|error| format!("无法解析内核可执行文件路径：{error}"))?;
        fs::write(dir.join(EXE_PATH_FILE), exe.to_string_lossy().as_bytes())
            .map_err(|error| format!("无法保存内核身份记录：{error}"))?;
        // 日志每次启动截断。
        let stdout = File::create(dir.join(OUT_LOG_FILE))
            .map_err(|error| format!("无法创建内核输出日志：{error}"))?;
        let stderr = File::create(dir.join(ERROR_LOG_FILE))
            .map_err(|error| format!("无法创建内核错误日志：{error}"))?;
        let job = win::new_kill_on_close_job()
            .map_err(|error| format!("无法创建内核 Job Object：{error}"))?;
        use std::os::windows::io::AsRawHandle as _;
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        let mut child = Command::new(&exe)
            .args(&args)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            // 先挂起创建：放进 Job 之后才能跑第一条指令。
            .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
            .spawn()
            .map_err(|error| format!("无法启动内核：{error}"))?;
        let pid = child.id();
        // `Child::as_raw_handle()` 返回进程句柄本身；挂在它外面的包装结构不是 Win32 句柄。
        let child_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        if let Err(error) = win::assign_to_job(&job, child_handle) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("无法把内核放进 Job Object：{error}"));
        }
        // `Child::as_raw_handle()` 是进程句柄；ResumeThread 需要的是线程句柄，
        // 不能直接传进程句柄（实测返回 ERROR_INVALID_HANDLE）。经 Thread32First /
        // Thread32Next 找到该进程的主线程（唯一一个处于挂起状态的线程）再恢复。
        let Some(thread) = win::first_thread_of(&job, pid) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("无法找到内核（PID {pid}）的主线程，内核未启动"));
        };
        // SAFETY: thread 是由 OpenThread 打开的线程句柄，尚未关闭。
        let resumed = unsafe { windows_sys::Win32::System::Threading::ResumeThread(thread.raw()) };
        if resumed == u32::MAX {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "无法恢复内核主线程：{}",
                std::io::Error::last_os_error()
            ));
        }
        if let Err(error) = fs::write(dir.join(PID_FILE), pid.to_string()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("无法写入内核 PID 文件：{error}"));
        }
        let started = Instant::now();
        let mut failure = None;
        loop {
            if self.controller_ready() {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    failure = Some(format!(
                        "内核启动后即退出（{}）",
                        status
                            .code()
                            .map(|code| format!("退出码 {code}"))
                            .unwrap_or_else(|| "无退出码".to_owned())
                    ));
                    break;
                }
                Ok(None) if started.elapsed() >= START_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    failure = Some(format!(
                        "内核控制接口在 {} 秒内未就绪，已结束该进程",
                        START_TIMEOUT.as_secs()
                    ));
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    failure = Some(format!("等待内核退出状态失败：{error}"));
                    break;
                }
            }
        }
        let _ = canonical_exe;
        if let Some(reason) = failure {
            let _ = fs::remove_file(dir.join(PID_FILE));
            let tail = log_tail(&dir.join(ERROR_LOG_FILE));
            let tail = if tail.is_empty() {
                log_tail(&dir.join(OUT_LOG_FILE))
            } else {
                tail
            };
            return Err(format!(
                "{reason}。{}",
                if tail.is_empty() {
                    "（内核没有输出）".to_owned()
                } else {
                    tail
                }
            ));
        }
        self.process = Some(ProcessGuard {
            pid,
            _child: child,
            _job: job,
        });
        Ok(())
    }

    fn controller_ready(&self) -> bool {
        match self.controller.version() {
            Ok(_) => true,
            Err(ControllerError::Connect(_)) | Err(ControllerError::Timeout(_)) => false,
            // 401 说明端口上不是认我们密钥的内核；格式错误也不行，继续重试到超时。
            Err(_) => false,
        }
    }
}

/// 日志文件尾部：最后几行并截到上限。
fn log_tail(path: &Path) -> String {
    let mut text = String::new();
    if let Ok(mut file) = File::open(path) {
        let _ = file.read_to_string(&mut text);
    }
    // 只取尾部 8 KiB 再分行，避免很大的日志整段读进内存。
    let text = if text.len() > 8192 {
        let cut = text.len() - 8192;
        let cut = (cut..text.len())
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(cut);
        &text[cut..]
    } else {
        &text
    };
    let tail: String = text
        .lines()
        .rev()
        .take(LOG_TAIL_LINES)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    tail.chars().take(LOG_TAIL_CHARS).collect()
}

/// 入口端口与控制接口端口在启动前是否空闲（尝试绑定后立即释放）。
fn require_ports_free(
    listen: SocketAddr,
    serve_port: u16,
    controller: SocketAddr,
) -> Result<(), String> {
    Kernel::ports_free(listen, serve_port)?;
    let listener = TcpListener::bind(controller).map_err(|error| {
        format!(
            "控制接口端口 {} 已被占用或无法绑定：{error}",
            controller.port()
        )
    })?;
    drop(listener);
    Ok(())
}

/// 遗留内核对账结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    /// 按 PID 文件结束的遗留进程 PID（没有则为空）。
    pub terminated: Option<u32>,
    /// 结束时是否清掉了 PID 文件。
    pub pid_file_removed: bool,
    /// 说明文字。
    pub detail: String,
}

/// 判断映像路径是否就是记录的内核：先规范化（解析 `..`、符号链接），Windows 下不区分大小写。
pub fn image_matches(actual: Option<&Path>, recorded: &Path) -> bool {
    let Some(actual) = actual else { return false };
    let normalize = |path: &Path| -> String {
        let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let text = resolved.to_string_lossy().into_owned();
        text.trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_lowercase()
    };
    if normalize(actual) == normalize(recorded) {
        return true;
    }
    // 有记录但规范化后仍不等：不算。
    let _ = (actual, recorded);
    false
}

/// 进程启动时的残留清理：读工作目录里的 PID 文件，打开该进程，核对「映像路径与身份记录
/// （`kernel.exe.path`，没有时退回 `exe`）规范化后相同」后才结束它；绝不按进程名结束。
///
/// - 没有 PID 文件：无需处理，返回 `Ok`（`terminated: None`）。
/// - 进程已不在，或 PID 已被别的映像占用：不动别的进程，清掉过期 PID 文件并在 `detail` 里说明。
/// - 映像一致：结束它并等它退出与端口释放，再删 PID 文件。
/// - 结束后检查 `listen` 与 `serve_port` 是否已释放；仍被占用时返回 `Err` 由调用方提示改端口。
pub fn reconcile(options: &KernelOptions) -> Result<ReconcileReport, String> {
    #[cfg(windows)]
    {
        let dir = &options.work_dir;
        let pid_file = dir.join(PID_FILE);
        let text = match fs::read_to_string(&pid_file) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // 没有遗留进程，也检查一遍端口是否被别人占着。
                check_ports_after_reconcile(options)?;
                return Ok(ReconcileReport {
                    terminated: None,
                    pid_file_removed: false,
                    detail: "没有遗留内核的 PID 记录。".to_owned(),
                });
            }
            Err(error) => return Err(format!("读取内核 PID 文件失败：{error}")),
        };
        let pid: u32 = text
            .trim()
            .parse()
            .map_err(|_| "内核 PID 文件无效".to_owned())?;
        let recorded = match fs::read_to_string(dir.join(EXE_PATH_FILE)) {
            Ok(path) => PathBuf::from(path.trim()),
            Err(_) => options.exe.clone(),
        };
        let query = match win::open(pid, false) {
            Ok(process) => process,
            Err(win::OpenError::NotFound) => {
                return Ok(stale_reconcile(&pid_file, options, "记录的遗留内核已退出"));
            }
            Err(win::OpenError::AccessDenied) => {
                return Err(format!(
                    "无法查询 PID {pid} 的进程（拒绝访问），已取消清理以免误杀其它进程"
                ));
            }
            Err(win::OpenError::Other(code)) => {
                return Err(format!("无法查询 PID {pid} 的进程（Win32 错误码 {code}）"));
            }
        };
        if query.exited() {
            return Ok(stale_reconcile(&pid_file, options, "记录的遗留内核已退出"));
        }
        let actual_image = query.image_path();
        drop(query);
        // 连接受状态也一并核对：PID 打开后到判定前可能复用，结束前再确认一次。
        let same_image = image_matches(actual_image.as_deref(), &recorded);
        if !same_image {
            let actual = actual_image
                .as_deref()
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "未知".to_owned());
            let expected = recorded
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "未知".to_owned());
            // PID 指向的不是我们的内核：清掉过期记录，不结束该进程。
            let _ = fs::remove_file(&pid_file);
            check_ports_after_reconcile(options)?;
            return Ok(ReconcileReport {
                terminated: None,
                pid_file_removed: true,
                detail: format!(
                    "记录的 PID {pid} 映像是「{actual}」，与内核「{expected}」不一致，未结束该进程。"
                ),
            });
        }
        // 结束进程需要 PROCESS_TERMINATE：重新打开，再次核对映像路径（PID 可能在两次打开之间复用）。
        let kill = match win::open(pid, true) {
            Ok(process) => process,
            Err(win::OpenError::NotFound) => {
                return Ok(stale_reconcile(
                    &pid_file,
                    options,
                    "遗留内核在清理途中已退出",
                ));
            }
            Err(win::OpenError::AccessDenied) => {
                return Err(format!("无法结束遗留内核（PID {pid}，拒绝访问）"));
            }
            Err(win::OpenError::Other(code)) => {
                return Err(format!(
                    "无法结束遗留内核（PID {pid}，Win32 错误码 {code}）"
                ));
            }
        };
        if !image_matches(kill.image_path().as_deref(), &recorded) {
            drop(kill);
            let _ = fs::remove_file(&pid_file);
            return Ok(ReconcileReport {
                terminated: None,
                pid_file_removed: true,
                detail: format!("PID {pid} 再次核对时映像路径已不一致，未结束该进程。"),
            });
        }
        if !kill.exited() {
            kill.terminate()
                .map_err(|error| format!("无法结束遗留内核（PID {pid}）：{error}"))?;
            if !kill.wait_exit(STOP_TIMEOUT) {
                return Err(format!(
                    "遗留内核（PID {pid}）在 {} 秒内没有退出",
                    STOP_TIMEOUT.as_secs()
                ));
            }
        }
        drop(kill);
        wait_port_released(&options.controller, STOP_TIMEOUT)?;
        let _ = fs::remove_file(&pid_file);
        check_ports_after_reconcile(options)?;
        Ok(ReconcileReport {
            terminated: Some(pid),
            pid_file_removed: true,
            detail: format!("已结束遗留内核（PID {pid}），端口已释放。"),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = options;
        Err("内核进程管理仅支持 Windows".to_owned())
    }
}

/// 清理后（或没有记录时）检查入口与端点端口：尝试绑定，仍被占用就报错，由调用方提示改端口。
fn check_ports_after_reconcile(options: &KernelOptions) -> Result<(), String> {
    let _ = require_ports_free(options.listen, options.serve_port, options.controller);
    Kernel::ports_free(options.listen, options.serve_port)
        .map_err(|error| format!("{error}。请关闭占用端口的程序或在设置里修改端口后再开启共享。"))
}

fn stale_reconcile(pid_file: &Path, options: &KernelOptions, why: &str) -> ReconcileReport {
    let removed = fs::remove_file(pid_file).is_ok();
    let _ = options;
    ReconcileReport {
        terminated: None,
        pid_file_removed: removed,
        detail: format!("{why}，已清理过期的 PID 记录。"),
    }
}

/// 前台等待一段时间的工具，用在需要轮询等待的测试与说明里；内核管理本身不依赖它。
#[doc(hidden)]
pub fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 启动后读取错误日志尾部的重试队列（给调用方排障用，不参与生命周期）。
#[doc(hidden)]
pub fn recent_log_lines(path: &Path, lines: usize) -> VecDeque<String> {
    let mut text = String::new();
    let _ = File::open(path).and_then(|mut file| file.read_to_string(&mut text));
    text.lines()
        .rev()
        .take(lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_rules_compare_exactly_and_report_missing() {
        let expected = expected_listener_rules();
        assert_eq!(expected, vec![(ENCRYPTED_LISTENER, "REJECT")]);
        assert_eq!(
            verify_listener_rules(
                &expected,
                &["Match,,REJECT".into(), "INNAME,lan-encrypted,reject".into()]
            ),
            Ok(())
        );
        let error = verify_listener_rules(&expected, &["IN-NAME,lan-encrypted2,REJECT".into()])
            .unwrap_err();
        assert!(error.contains("配置已下发但未生效"), "{error}");
        assert!(error.contains("IN-NAME,lan-encrypted,REJECT"), "{error}");
        assert!(verify_listener_rules(&expected, &[]).is_err());
        // 兜底目标必须是 REJECT、规则类型必须是 IN-NAME，缺一不算命中。
        for bad in [
            "IN-NAME,lan-encrypted,DIRECT",
            "MATCH,lan-encrypted,REJECT",
            "IN-NAME,,REJECT",
            "IN-NAME,lan-encrypted",
        ] {
            assert!(
                verify_listener_rules(&expected, &[bad.to_owned()]).is_err(),
                "{bad:?} 不应算命中"
            );
        }
    }

    #[test]
    fn image_match_requires_full_path_equality() {
        let recorded = Path::new(r"C:\example\core\mihomo.exe");
        assert!(image_matches(
            Some(Path::new(r"c:\EXAMPLE\core\miHomo.exe")),
            recorded
        ));
        assert!(
            !image_matches(Some(Path::new(r"C:\other\mihomo.exe")), recorded),
            "只比文件名不算"
        );
        assert!(!image_matches(None, recorded));
    }

    #[test]
    fn secrets_are_random_hex() {
        let a = Kernel::generate_secret();
        let b = Kernel::generate_secret();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(a.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn debug_output_hides_secrets() {
        let options = KernelOptions {
            exe: PathBuf::from(r"C:\example\mihomo.exe"),
            work_dir: PathBuf::from(r"C:\example\work"),
            listen: SocketAddr::from(([127, 0, 0, 1], 17891)),
            serve_port: 17893,
            controller: SocketAddr::from(([127, 0, 0, 1], 29111)),
            secret: "ctrl-secret-value".into(),
            ss_password: "ss-secret-value".into(),
        };
        let kernel = Kernel::new(options).unwrap();
        let debug = format!("{kernel:?}");
        assert!(
            !debug.contains("ctrl-secret-value") && !debug.contains("ss-secret-value"),
            "{debug}"
        );
        assert!(!format!("{:?}", kernel.controller()).contains("ctrl-secret-value"));
    }

    #[test]
    fn ports_free_detects_occupied_port() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = held.local_addr().unwrap();
        let free_port = {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let error = Kernel::ports_free(addr, free_port).unwrap_err();
        assert!(error.contains("加密入口"), "{error}");
        let error = Kernel::ports_free(
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), free_port),
            addr.port(),
        )
        .unwrap_err();
        assert!(error.contains("规则集服务"), "{error}");
        assert_eq!(
            Kernel::ports_free(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), free_port),
                free_port + 1
            ),
            Ok(())
        );
    }
}
