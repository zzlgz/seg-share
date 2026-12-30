//! 端口取样：真机测试用回环端口。
//!
//! 背景（2026-12-25 实测）：本机有远程桌面类程序独占两百多个 UDP 端口，其中数十个落在
//! Windows 的 TCP 临时端口段。Windows 给 `bind(0)` 按顺序分配 TCP 端口，顺序游标一旦走进
//! 那段，连续多次 `bind(0)` 都会落在被占段里——50 次重取也可能一次都跨不出去。因此取样
//! 不能只依赖 `bind(0)` 重试，而要「换一个号」：先试 `bind(0)` 给到的号（快路径），不行就
//! 在 TCP 临时端口段内从随机起点顺序枚举候选端口，逐个确认可绑定后再返回。
//!
//! 对「既监听 TCP 又监听 UDP」的监听（本机 Mihomo 对端客户端的 `mixed-port` 就是），
//! 候选端口必须 TCP 与 UDP 都能绑定；只监听 TCP 的（Shadowsocks 入口、规则端点、控制
//! 接口）只验证 TCP。注意：Windows 上同一端口被 TCP 监听占用时 UDP 不能绑定，反之亦然，
//! 所以验证一个端口可行时必须先测一个协议再测另一个，且两者都要在「未被任何一方占用」
//! 的候选上做。
//!
//! 只取样不保留：返回时所有探测套接字已释放，到组件监听之间仍有极小竞争窗口（测试串行
//! 运行且只在回环上，不扩大风险）。

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

/// 取样次数上限：50 次仍失败就说明环境占用，给出明确失败信息而不是无限重试。
const MAX_ATTEMPTS: u16 = 50;

/// Windows 默认的动态（临时）端口范围起点。`bind(0)` 分配的端口都落在这一段里
/// （Linux 等平台的临时端口段不同，这里只在 Windows 真机测试使用）。
const EPHEMERAL_START: u16 = 49152;

/// 取一个可绑定的回环 TCP 端口（只验证 TCP）。
///
/// 用于只监听 TCP 的组件：Shadowsocks 入口（`listeners[].type: shadowsocks` 且 `udp: false`）、
/// 规则端点、内核控制接口（`external-controller` 只走 TCP）。
pub(crate) fn tcp_port(what: &str) -> u16 {
    sample(what, false)
}

/// 取一个 TCP 与 UDP 都能绑定的回环端口。
///
/// 用于同时监听 TCP 与 UDP 的组件：对端客户端的 `mixed-port`（HTTP 与 SOCKS5 都在同一端口
/// 上监听 TCP 与 UDP）；不改成只监听 TCP 的入口，是为了保留与真实对端一致的行为。
pub(crate) fn tcp_udp_port(what: &str) -> u16 {
    sample(what, true)
}

fn sample(what: &str, require_udp: bool) -> u16 {
    let mut last_error = String::new();
    let mut attempt = 0u16;
    // 先走快路径：系统分配的号通常可用；不行再在临时端口段里随机起点枚举。
    // 两者都算在 50 次上限之内。
    while attempt < MAX_ATTEMPTS {
        let port = if attempt < MAX_ATTEMPTS / 2 {
            match ephemeral_port() {
                Some(port) => port,
                None => {
                    last_error = "bind(0) 没有分配到端口".to_owned();
                    attempt += 1;
                    continue;
                }
            }
        } else {
            match scan_candidate(attempt) {
                Some(port) => port,
                None => {
                    // 候选端口本身不可绑定（被占用或无权限），换一个继续。
                    last_error = "候选端口不可绑定".to_owned();
                    attempt += 1;
                    continue;
                }
            }
        };
        attempt += 1;
        if !require_udp {
            return port;
        }
        // 再验证 UDP：候选端口此时 TCP 侧已释放（上面的绑定已 drop）。
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(socket) => {
                drop(socket);
                return port;
            }
            Err(error) => {
                last_error = format!("端口 {port} 的 UDP 不可绑定：{error}");
            }
        }
    }
    panic!(
        "为{what}取回环端口连续失败 {MAX_ATTEMPTS} 次（最后一次：{last_error}）；\
         本机多半有其它程序长时间占用大批端口（例如某些远程桌面/远控软件会占住成段 UDP 端口），\
         请关闭占用端口的程序或重启后再跑真机测试"
    );
}

/// `bind(0)` 快路径：让系统分配一个 TCP 端口并立刻释放。
fn ephemeral_port() -> Option<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    Some(port)
}

/// 从随机起点在 `[EPHEMERAL_START, 65535]` 里顺序枚举一个候选端口并验证 TCP 可绑定。
///
/// `seq` 只用于让每次尝试的起点不同：起点由 `seq` 和一个进程内常量混合，落到段内均匀
/// 位置；从该点向后扫描，先遇到可绑定的端口就返回。返回时监听已释放。
fn scan_candidate(seq: u16) -> Option<u16> {
    // 段内位置：用乘法散列把 seq 打散，避免连续尝试总落在相邻端口。
    let start = EPHEMERAL_START.wrapping_add(wrapping_spread(seq));
    let mut offset = 0u16;
    while offset < 256 {
        let port = wrapping_add_bounded(start, offset);
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            // 验证 UDP 可绑定的部分由调用方在同一端口上测试；这里只确保 TCP 可绑定。
            return Some(port);
        }
        offset += 1;
    }
    None
}

fn wrapping_add_bounded(start: u16, offset: u16) -> u16 {
    let span = (u16::MAX - EPHEMERAL_START) as u32;
    let pos = (start.saturating_sub(EPHEMERAL_START) as u32 + offset as u32) % (span + 1);
    EPHEMERAL_START + pos as u16
}

fn wrapping_spread(seq: u16) -> u16 {
    // 黄金比例散列，让相邻 seq 落到段内相隔很远的位置。
    let span = u64::from(u16::MAX - EPHEMERAL_START) + 1;
    let seed = u64::from(seq).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((seed >> 16) % span) as u16
}
