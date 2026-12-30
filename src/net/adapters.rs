//! 网卡与 IPv4 路由表的只读快照。
//! 移植自上游项目的 `lan_share/scan.rs`（GPL-3.0）；改为独立模块，移除
//! 实例、重合判定及其他产品的硬编码，保留对 `iphlpapi.dll` 的直接调用与原有 SAFETY 约束。

use std::net::Ipv4Addr;

use ipnet::IpNet;

/// 一张网卡：名字、描述、是否在线、首个单播 IPv4 地址。
///
/// IPv6 地址读完即丢：第一版只做 IPv4。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// 系统里的友好名，如 `aTrustVNIC`、`以太网 2`、`WLAN`。
    pub name: String,
    /// 网卡描述，如 `Sangfor SSL VPN CS Support System VNIC`。
    pub description: String,
    /// `OperStatus == IfOperStatusUp`。未插网线、被禁用的重影网卡都是 `false`。
    pub status_up: bool,
    /// 首个单播 IPv4。没有 IPv4 的网卡（如 aTrust 未登录留下的旧网卡）是 `None`。
    pub ipv4: Option<Ipv4Addr>,
}

/// 一条 IPv4 路由（来自 `GetIpForwardTable2(AF_INET)`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// 路由所在网卡的友好名，与 [`Adapter::name`] 对应。
    pub interface_alias: String,
    /// 目标前缀，已去掉主机位。
    pub destination: IpNet,
    /// 下一跳。`0.0.0.0` 表示接口直连路由，不是客户端下发的出口。
    pub next_hop: Ipv4Addr,
}

/// 只读地读取本机的网卡与 IPv4 路由表。
///
/// 整个读取只调 `GetAdaptersAddresses` 与 `GetIpForwardTable2`，不改任何系统设置。
/// 只在 Windows 上有实现；其它平台返回 `Err`。
#[cfg(windows)]
pub fn read_system() -> Result<(Vec<Adapter>, Vec<Route>), String> {
    let (adapters, index_to_name) = win::read_adapters()?;
    let routes = win::read_routes(&index_to_name)?;
    Ok((adapters, routes))
}

/// 只在 Windows 上读取系统网络信息。
#[cfg(not(windows))]
pub fn read_system() -> Result<(Vec<Adapter>, Vec<Route>), String> {
    Err("读取系统网卡与路由表只支持 Windows".to_owned())
}

#[cfg(windows)]
mod win {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_INCLUDE_ALL_COMPARTMENTS, GAA_FLAG_INCLUDE_ALL_INTERFACES,
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_INET};

    use super::{Adapter, IpNet, Route};

    /// 读出以 NUL 结尾的宽字符串；空指针返回 `None`。
    ///
    /// SAFETY: `pointer` 必须指向一个在本次调用期间有效、以 NUL 结尾的宽字符串。
    unsafe fn wide_string(pointer: *const u16) -> Option<String> {
        if pointer.is_null() {
            return None;
        }
        // SAFETY: 调用方保证 pointer 指向上面的有效宽字符串。
        let (mut length, mut valid) = (0usize, false);
        unsafe {
            while length < 32_768 {
                if *pointer.add(length) == 0 {
                    valid = true;
                    break;
                }
                length += 1;
            }
            valid.then(|| String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length)))
        }
    }

    /// 从 `SOCKADDR_INET` 取 IPv4 地址：先看 `si_family` 是否为 `AF_INET`，是才读 `Ipv4` 分支。
    ///
    /// `sin_addr.S_un.S_addr` 是 32 位网络字节序整数。`to_ne_bytes` 拿到内存里的字节顺序，
    /// 再按网络字节序拼成 `Ipv4Addr`（小端机器上直接把它当 `u32` 会读到反序地址）。
    ///
    /// SAFETY: `address` 必须指向/引用一个有效且完整的 `SOCKADDR_INET`。
    unsafe fn socket_ipv4(address: &SOCKADDR_INET) -> Option<Ipv4Addr> {
        // si_family 是联合字段，读取也在 unsafe 块里。
        // SAFETY: address 是有效引用，family 字段是联合里公共的起始字段。
        if unsafe { address.si_family } != AF_INET {
            return None;
        }
        // SAFETY: 上面已确认联合里实际存的是 `SOCKADDR_IN`（AF_INET）。
        let raw = unsafe { address.Ipv4.sin_addr.S_un.S_addr };
        let bytes = raw.to_ne_bytes();
        Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    }

    /// 在单播地址链表里找首个 IPv4。
    ///
    /// `SOCKET_ADDRESS.lpSockaddr` 只保证是 `SOCKADDR` 的起始部分；先读 `si_family`，
    /// 确认是 `AF_INET` 再按 `SOCKADDR_INET` 读地址，避免把 IPv6 套接字当成 IPv4。
    ///
    /// SAFETY: `cursor` 必须指向 `GetAdaptersAddresses` 写入本次缓冲区的一条单播链表。
    unsafe fn first_ipv4(mut cursor: *const IP_ADAPTER_UNICAST_ADDRESS_LH) -> Option<Ipv4Addr> {
        while !cursor.is_null() {
            // SAFETY: cursor 指向本次调用缓冲区里的链表节点。
            let node = unsafe { &*cursor };
            let sockaddr = node.Address.lpSockaddr;
            if !sockaddr.is_null() && node.Address.iSockaddrLength > 0 {
                // SAFETY: lpSockaddr 指向本次缓冲区里长度至少覆盖 family 字段的套接字地址。
                let family = unsafe { (sockaddr as *const SOCKADDR_INET).read().si_family };
                if family == AF_INET {
                    // SAFETY: 家族是 AF_INET，长度由系统给出，可按 SOCKADDR_INET 完整读取。
                    let address = unsafe { (sockaddr as *const SOCKADDR_INET).read() };
                    if let Some(ip) = unsafe { socket_ipv4(&address) } {
                        return Some(ip);
                    }
                }
            }
            cursor = node.Next;
        }
        None
    }

    /// 读网卡列表，同时返回 IfIndex 到友好名的映射给路由表用。
    ///
    /// 返回 (适配器, 索引表)；索引表不是公开结构体的一部分，只为 GetIpForwardTable2
    /// 的 InterfaceIndex 找回 `Adapter::name`。
    pub fn read_adapters() -> Result<(Vec<Adapter>, HashMap<u32, String>), String> {
        // 不设 GAA_FLAG_SKIP_UNICAST / GAA_FLAG_SKIP_PREFIX：要读首个单播 IPv4。
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_INCLUDE_ALL_INTERFACES
            | GAA_FLAG_INCLUDE_ALL_COMPARTMENTS;

        // 第一次调用只为拿缓冲区大小；返回 ERROR_BUFFER_OVERFLOW 是预期。
        let mut size = 0u32;
        // SAFETY: 只取大小：缓冲区传 NULL，`size` 指向有效变量。
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.into(),
                flags,
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if code != NO_ERROR && code != ERROR_BUFFER_OVERFLOW {
            return Err(format!("读取网卡列表失败（Win32 错误 {code}）"));
        }
        if size == 0 {
            return Ok((Vec::new(), HashMap::new()));
        }

        // 以 u64 分配：链表节点要求 8 字节对齐，Vec<u8> 只保证 1 字节。与主内核的写法一致。
        let mut buffer: Vec<u64> = Vec::new();
        let mut filled = false;
        for _ in 0..3 {
            let needed = size.div_ceil(8) as usize;
            if needed > buffer.len() {
                buffer.resize(needed, 0);
            }
            // SAFETY: buffer 至少 size 字节且 8 字节对齐；size 是系统写入的要求大小。
            let code = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.into(),
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            if code == NO_ERROR {
                filled = true;
                break;
            }
            // 适配器列表在两次调用之间变了：按新大小再来一轮；其它错误直接放弃。
            if code != ERROR_BUFFER_OVERFLOW || size == 0 {
                return Err(format!("读取网卡列表失败（Win32 错误 {code}）"));
            }
        }
        if !filled {
            return Err("网卡列表在读取期间持续变化，无法获取稳定的快照".to_owned());
        }

        let mut adapters = Vec::new();
        let mut index_to_name = HashMap::new();
        let mut cursor = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cursor.is_null() {
            // SAFETY: cursor 指向 GetAdaptersAddresses 刚写入 buffer 的链表节点，节点在 buffer 内，
            // buffer 在本函数结束前不会移动或释放。
            let node = unsafe { &*cursor };
            let name = unsafe { wide_string(node.FriendlyName) };
            // 没有友好名的节点跳过：没有名字就无法与路由表的网卡名对应。
            if let Some(name) = name {
                let description = unsafe { wide_string(node.Description) }.unwrap_or_default();
                // SAFETY: FirstUnicastAddress 指向 buffer 内或为 NULL，first_ipv4 会判空。
                let ipv4 = unsafe { first_ipv4(node.FirstUnicastAddress) };
                // SAFETY: IfIndex 是联合的 Anonymous 分支字段，本版本 SDK 把它放在 Anonymous 下。
                let if_index = unsafe { node.Anonymous1.Anonymous.IfIndex };
                index_to_name
                    .entry(if_index)
                    .or_insert_with(|| name.clone());
                adapters.push(Adapter {
                    name,
                    description,
                    status_up: node.OperStatus == IfOperStatusUp,
                    ipv4,
                });
            }
            cursor = node.Next;
        }
        Ok((adapters, index_to_name))
    }

    /// 读 `GetIpForwardTable2(AF_INET)` 并转换成公开的 [`Route`]。
    ///
    /// 表由系统分配，读完（包括提前 `continue` 的分支）后统一 `FreeMibTable` 释放一次。
    pub fn read_routes(index_to_name: &HashMap<u32, String>) -> Result<Vec<Route>, String> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: `table` 指向有效槽位；函数把表指针写进槽位，返回 NO_ERROR 时必须 FreeMibTable。
        let code = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
        if code != NO_ERROR {
            return Err(format!("读取路由表失败（Win32 错误 {code}）"));
        }
        if table.is_null() {
            return Ok(Vec::new());
        }

        // SAFETY: `table` 由 GetIpForwardTable2 返回、非空；`NumEntries` 与紧随其后的
        // `Table` 数组在同一块连续内存里，元素个数由系统给出。读完统一释放一次。
        let mut out = Vec::new();
        unsafe {
            let table_ref = &*table;
            let count = table_ref.NumEntries as usize;
            let entries = std::slice::from_raw_parts(table_ref.Table.as_ptr(), count);
            for entry in entries {
                let Some(destination) = socket_ipv4(&entry.DestinationPrefix.Prefix) else {
                    continue;
                };
                let prefix_len = entry.DestinationPrefix.PrefixLength;
                if prefix_len > 32 {
                    continue;
                }
                let Some(next_hop) = socket_ipv4(&entry.NextHop) else {
                    continue;
                };
                // AF_INET 的表里目标前缀只会是 IPv4；仍用 map 而不是假设。
                let Some(interface_alias) = index_to_name.get(&entry.InterfaceIndex) else {
                    continue;
                };
                let Ok(net) = ipnet::Ipv4Net::new(destination, prefix_len) else {
                    continue;
                };
                out.push(Route {
                    interface_alias: interface_alias.clone(),
                    destination: IpNet::V4(net.trunc()),
                    next_hop,
                });
            }
            FreeMibTable(table as *const _);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows 调用只保证能编译；真机快速验证默认忽略，不进入普通测试。
    #[test]
    #[ignore = "读真实系统网卡与路由表，默认不跑"]
    fn read_system_smoke() {
        let (adapters, routes) = read_system().expect("read_system 应能读取本机网卡与路由");
        assert!(!adapters.is_empty(), "本机至少应有一张网卡");
        for r in &routes {
            assert!(!r.interface_alias.is_empty());
        }
    }
}
