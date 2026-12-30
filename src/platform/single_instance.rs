//! 进程级命名互斥体与唤回事件；两个对象按同一隔离路径后缀隔离。

/// 互斥体守卫。退出时只由内核回收本实例持有的名字。
pub struct InstanceGuard(#[cfg(windows)] windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl InstanceGuard {
    pub fn acquire() -> Result<Option<Self>, String> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name = object_name("Local\\SegShare.Running", isolation_suffix().as_deref());
        // SAFETY: 本次调用使用的 UTF-16 缓冲区在此存活，句柄成功时交给本守卫。
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if mutex.is_null() {
            return Err(format!(
                "创建单实例互斥体失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: 仅关闭本次 CreateMutexW 返回的句柄。
            unsafe { CloseHandle(mutex) };
            return Ok(None);
        }
        Ok(Some(Self(mutex)))
    }
}
#[cfg(not(windows))]
impl InstanceGuard {
    pub fn acquire() -> Result<Option<Self>, String> {
        Err("单实例只支持 Windows".to_owned())
    }
}
#[cfg(windows)]
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: 只关闭本守卫取得的互斥体；从不改动其它进程事件。
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

fn canonical_isolation_text(value: &std::ffi::OsStr) -> String {
    let raw = std::path::Path::new(value);
    std::path::absolute(raw)
        .unwrap_or_else(|_| raw.to_path_buf())
        .to_string_lossy()
        .to_lowercase()
}
fn suffix_from(canonical: &str) -> String {
    format!("-{}", tail_hash(canonical))
}
fn isolation_suffix() -> Option<String> {
    std::env::var_os("SEGSHARE_HOME")
        .filter(|v| !v.is_empty())
        .map(|v| suffix_from(&canonical_isolation_text(&v)))
}
fn object_name(base: &str, suffix: Option<&str>) -> Vec<u16> {
    base.encode_utf16()
        .chain(suffix.into_iter().flat_map(str::encode_utf16))
        .chain([0])
        .collect()
}
fn tail_hash(text: &str) -> String {
    let (mut a, mut b) = (0xcbf2_9ce4_u64, 0x8422_2325_u64);
    for c in text.encode_utf16() {
        for byte in c.to_le_bytes() {
            a = (a ^ u64::from(byte)).wrapping_mul(1099511628211);
            b = (b ^ u64::from(byte))
                .wrapping_mul(1099511628211)
                .rotate_left(17);
        }
    }
    format!("{a:016x}{b:016x}")
}
#[cfg(windows)]
fn event_name() -> (Vec<u16>, Option<Vec<u16>>) {
    (
        object_name("Local\\SegShare-ShowWindow", isolation_suffix().as_deref()),
        None,
    )
}

/// 第一个实例持有、第二个实例设置的命名手动重置事件。
#[cfg(windows)]
pub struct ShowSignal {
    event: windows_sys::Win32::Foundation::HANDLE,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    waiter: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl ShowSignal {
    /// 只有第一个实例调用；事件关闭后第二个实例不会看到旧的显示请求。
    pub fn create() -> Result<Self, String> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        let (name, _) = event_name();
        // SAFETY: 缓冲区本次调用有效，成功后句柄由 ShowSignal 精确关闭。
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, name.as_ptr()) };
        if event.is_null() {
            return Err(format!(
                "创建唤回事件失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            event,
            stop: Default::default(),
            waiter: None,
        })
    }

    /// 守卫和监听线程属于同一个实例；所有等待事件的实际句柄由同一结构和线程安全复制。
    pub fn watch<F: Fn() + Send + 'static>(&mut self, on_show: F) -> Result<(), String> {
        let raw_handle = self.event;
        let _ = raw_handle;
        use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
        let event = self.event as usize;
        let stop = std::sync::Arc::clone(&self.stop);
        self.waiter = Some(
            std::thread::Builder::new()
                .name("SegShare-show".into())
                .spawn(move || {
                    let event = event as windows_sys::Win32::Foundation::HANDLE;
                    // SAFETY: ShowSignal 的线程被 join 之前不关闭事件。
                    while {
                        let wait = unsafe { WaitForSingleObject(event, u32::MAX) };
                        wait == 0
                    } {
                        // SAFETY: 手动重置发送后自行复位，在下一帧命令执行前重新武装。
                        unsafe { ResetEvent(event) };
                        if stop.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        on_show();
                    }
                })
                .map_err(|e| format!("无法启动唤回监听线程：{e}"))?,
        );
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ShowSignal {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::SetEvent;
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        // SAFETY: 只用于唤醒自己的监听线程；待其退出再关事件。
        unsafe { SetEvent(self.event) };
        if let Some(thread) = self.waiter.take() {
            let _ = thread.join();
        }
        // SAFETY: 只关闭 ShowSignal::create 返回的时间。
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.event) };
    }
}

/// 第二个实例只通知并立刻退出，不创建窗口、托盘或服务。
#[cfg(windows)]
pub fn wake_running() -> Result<(), String> {
    use windows_sys::Win32::System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SetEvent};
    let (event, _) = event_name();
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event.as_ptr()) };
    if handle.is_null() {
        return Err(format!(
            "无法打开已运行实例的唤回事件：{}",
            std::io::Error::last_os_error()
        ));
    }
    let signaled = unsafe { SetEvent(handle) };
    unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
    if signaled == 0 {
        Err("通知运行实例失败".to_owned())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn wake_running() -> Result<(), String> {
    Err("单实例只支持 Windows".to_owned())
}
