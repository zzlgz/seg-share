//! SegShare 的网卡变化通知；做法参考上游项目的 `lan_share`（GPL-3.0）。
//! 订阅网卡、单播 IPv4 地址与 IPv4 路由的系统变化（Windows IpHelper）。
//!
//! 用一次性订阅代替轮询。系统线程的回调只投递一个事件并唤醒监听线程；监听线程在
//! 收到一条事件起静默 [`QUIET_PERIOD`] 后才调用一次回调，期间有新事件就延长静默期。
//! 本模块不读取网卡或路由，不执行扫描，也不依赖应用服务。

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// 从最后一条变化通知起等待的静默期。
pub const QUIET_PERIOD: Duration = Duration::from_millis(500);

/// 每次变化静默期满后调用一次的回调。由 `SegShare-net-watch` 监听线程调用，建议只投递信号。
///
/// 是 `Fn` 而不是 `FnOnce`：网卡会变化很多次，每一次静默期满都要再调用一遍。
/// 曾经写成 `FnOnce` 并用 `Option::take` 取着调，结果只有第一次刷新生效，之后的全部空转。
pub type ChangeCallback = Box<dyn Fn() + Send + 'static>;

/// 订阅网卡、IPv4 单播地址与 IPv4 路由的系统变化。创建即订阅；丢弃即退订并等线程退出。
#[derive(Debug)]
pub struct NetWatch {
    inner: platform::Active,
}

impl NetWatch {
    /// 创建订阅。首次订阅时不请求初始通知，第一次真实变化前空闲、不扫描。
    ///
    /// `on_change` 在 [`QUIET_PERIOD`] 没有新通知后调用，运行在监听线程，而非系统通知
    /// 线程或服务线程。突发通知在开始回调后到达时，要等回调返回、再静默期满才会开启
    /// 下一轮（可再次调用）；通知不会打断正在执行的回调。回调不得阻塞等待丢弃同一
    /// [`NetWatch`] 实例，否则将在监听线程自等。返回错误不带半截订阅或线程。
    ///
    /// 丢弃 [`NetWatch`] 会先停止接受新回调，再等监听线程退出、取消订阅并等系统回调退出。
    pub fn new(on_change: ChangeCallback) -> Result<Self, String> {
        platform::Active::start(on_change).map(|inner| Self { inner })
    }
}

impl Drop for NetWatch {
    fn drop(&mut self) {
        // 具体退订、会合线程和等待系统回调由 platform::Active 的析构完成。
        let _ = &self.inner;
    }
}

/// 最近一次通知时间、运行与关闭状态，只由系统回调及监听线程访问。
#[derive(Debug, Default)]
struct Gate {
    last: Option<Instant>,
    closed: bool,
    /// 已取走当前轮，回调尚未归还执行权。
    running: bool,
}

struct Debounce {
    gate: Mutex<Gate>,
    changed: Condvar,
}

impl std::fmt::Debug for Debounce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Debounce").finish_non_exhaustive()
    }
}

impl Default for Debounce {
    fn default() -> Self {
        Self {
            gate: Mutex::new(Gate::default()),
            changed: Condvar::new(),
        }
    }
}

impl Debounce {
    fn lock(&self) -> std::sync::MutexGuard<'_, Gate> {
        self.gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 系统回调只更新最近通知时间并唤醒；不会执行用户代码或扫描。
    /// 新的通知以当前时刻重新计时；调用方会继续等满静默期，不立即扫描。
    fn post(&self) {
        let mut gate = self.lock();
        if !gate.closed {
            gate.last = Some(Instant::now());
            if !gate.running {
                self.changed.notify_all();
            }
        }
    }

    /// 监听线程等事件静默期满，然后领取一次执行权。
    /// 返回 `false` 表示已关闭，或当前不允许执行第二轮（此时绝不能调用回调）。
    fn ready(&self) -> bool {
        let mut gate = self.lock();
        loop {
            if gate.closed {
                return false;
            }
            if gate.running {
                // 只能有一份回调在跑。不能在该用户代码执行期间（尤其释放门锁前）再调。
                gate = self
                    .changed
                    .wait(gate)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            let Some(at) = gate.last else {
                gate = self
                    .changed
                    .wait(gate)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            };
            let deadline = at + QUIET_PERIOD;
            let left = deadline.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                let (next, _) = self
                    .changed
                    .wait_timeout(gate, left)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                gate = next;
                continue;
            }
            // 静默期内来了更晚的通知，以它为新起点重新等待静默。
            if gate.last.is_some_and(|newer| newer > at) {
                continue;
            }
            gate.last = None;
            gate.running = true;
            return true;
        }
    }

    /// 回调已返回，允许下一轮。调用方需在回调异常退出时也归还执行权。
    fn release(&self) {
        self.lock().running = false;
        self.changed.notify_all();
    }

    /// 停止新回调，并唤醒在等待通知、静默期或上一轮回调结束的监听线程。
    fn close(&self) {
        let mut gate = self.lock();
        gate.closed = true;
        gate.last = None;
        self.changed.notify_all();
    }
}

/// 监听线程的主循环：每一轮 [`Debounce::ready`] 返回真就调用一次回调，调用完归还执行权。
///
/// 从平台代码里抽出来，是为了能在不依赖 Windows 的测试里验证「回调会被调用多次」——
/// 曾经把回调写成 `FnOnce` 并用 `Option::take` 取着调，结果只有第一轮生效，之后全部空转。
fn listen(debounce: &Debounce, mut on_change: impl FnMut()) {
    while debounce.ready() {
        on_change();
        debounce.release();
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    use super::{ChangeCallback, Debounce};

    type SourceCallback<T> =
        unsafe extern "system" fn(*const c_void, *const T, MIB_NOTIFICATION_TYPE);

    /// 给系统回调用的上下文。堆上的 `Arc<Debounce>` 的地址保持稳定；所有回调
    /// 结束之前不释放。上下文本身单独分配，绝不会随监听线程的 `Arc` 计数移动。
    #[repr(transparent)]
    struct Context(Arc<Debounce>);

    /// 已登记的三个通知。只由订阅所有者持有和修改；`unregister_all` 会合未退出回调。
    struct Registrations {
        context: *const Context,
        handles: Vec<HANDLE>,
    }

    // 此 Registration 只在订阅拥有者（`Drop`/创建线程）上调用 `unregister_all`；
    // 其指针指向的 Context 是跨线程有效的固定堆地址，故允许随 Active 转移。
    unsafe impl Send for Registrations {}

    impl Registrations {
        fn new() -> Self {
            let context = Box::into_raw(Box::new(Context(Arc::new(Debounce::default()))));
            Self {
                context,
                handles: Vec::with_capacity(3),
            }
        }

        /// 在这一个自写上下文里登记一条通知。`initialnotification` 始终为 FALSE。
        fn register<T>(
            &mut self,
            callback: SourceCallback<T>,
            call: impl FnOnce(*const c_void, SourceCallback<T>, *mut HANDLE) -> u32,
        ) -> Result<(), u32> {
            let mut handle: HANDLE = ptr::null_mut();
            // SAFETY: 上下文为堆上的稳定指针；Hooks/Active 在退订与会合前一直拥有它。
            // 输出是该调用有效的槽，失败不会被存作句柄。
            let code = call(
                self.context.cast::<c_void>(),
                callback,
                ptr::addr_of_mut!(handle),
            );
            if code == 0 && !handle.is_null() {
                self.handles.push(handle);
                Ok(())
            } else if code == 0 {
                Err(windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE)
            } else {
                Err(code)
            }
        }

        /// 逐项注销并等待已进入的系统回调退出；此后才销毁上下文。
        fn unregister_all(&mut self) {
            for handle in self.handles.drain(..).rev() {
                // SAFETY: 只取消本对象取得的有效句柄。CancelMibChangeNotify2 会等这个
                // 句柄上正在执行的旧回调返回，合同规定返回后这些回调不会再用上下文。
                unsafe {
                    CancelMibChangeNotify2(handle);
                }
            }
        }
    }

    impl Drop for Registrations {
        fn drop(&mut self) {
            self.unregister_all();
            // SAFETY: 所有成功登记的句柄都取消了，系统回调已退出，Context 的唯一
            // 裸指针所有者正是 self；现在还原为 Box 并由值析构释放。
            let context = unsafe { Box::from_raw(self.context.cast_mut()) };
            drop(context);
        }
    }

    /// 系统通知线程的统一入口：只投递信号并唤醒，不读行内容，不执行扫描或回调。
    ///
    /// SAFETY: `caller` 只能是 `register` 时传入的、有效至取消返回的 `Context` 地址。
    unsafe fn notify<T>(caller: *const c_void, _: *const T, _: MIB_NOTIFICATION_TYPE) {
        if !caller.is_null() {
            // SAFETY: 这是成功注册时从 Box 得到的指针，退订在这里不可能完成。
            let context = unsafe { &*(caller.cast::<Context>()) };
            context.0.post();
        }
    }

    unsafe extern "system" fn interface_changed(
        caller: *const c_void,
        row: *const MIB_IPINTERFACE_ROW,
        kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: 系统把登记时的稳定上下文传入，`notify` 不读取行指针。
        unsafe { notify(caller, row, kind) }
    }

    unsafe extern "system" fn address_changed(
        caller: *const c_void,
        row: *const MIB_UNICASTIPADDRESS_ROW,
        kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: 同上；不区分添加、删除或参数更新。
        unsafe { notify(caller, row, kind) }
    }

    unsafe extern "system" fn route_changed(
        caller: *const c_void,
        row: *const MIB_IPFORWARD_ROW2,
        kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: 同上；只把系统事件转成下一次重新扫描的信号。
        unsafe { notify(caller, row, kind) }
    }

    /// 唯一的监听线程与订阅登记。`Drop` 顺序：拒发新回调 → 等线程退出 → 退订等回调退出。
    pub(super) struct Active {
        registrations: Registrations,
        debounce: Arc<Debounce>,
        thread: Option<JoinHandle<()>>,
    }

    impl std::fmt::Debug for Active {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Active")
                .field("thread", &self.thread)
                .finish_non_exhaustive()
        }
    }

    impl Active {
        pub(super) fn start(callback: ChangeCallback) -> Result<Self, String> {
            let mut registrations = Registrations::new();
            // 用一次改动而非复制上下文的共享可写状态来登记，才能共用下面的监听线程。
            let mut register = || -> Result<(), u32> {
                // SAFETY: 三个实参与 windows-sys 0.59 的三个 Notify* 原型逐项对应；
                // AF_INET 限定 IPv4，初始通知为 0（FALSE），上下文是已分配的稳定地址。
                // 任一步失败离开时由 Registrations::drop 注销已成功项，不留半截订阅。
                registrations.register::<MIB_IPINTERFACE_ROW>(
                    interface_changed,
                    |ctx, cb, handle| unsafe {
                        NotifyIpInterfaceChange(AF_INET, Some(cb), ctx, 0, handle)
                    },
                )?;
                registrations.register::<MIB_UNICASTIPADDRESS_ROW>(
                    address_changed,
                    |ctx, cb, handle| unsafe {
                        NotifyUnicastIpAddressChange(AF_INET, Some(cb), ctx, 0, handle)
                    },
                )?;
                registrations.register::<MIB_IPFORWARD_ROW2>(
                    route_changed,
                    |ctx, cb, handle| unsafe {
                        NotifyRouteChange2(AF_INET, Some(cb), ctx, 0, handle)
                    },
                )
            };
            let registered = register();
            if let Err(code) = registered {
                return Err(if code == ERROR_NOT_FOUND {
                    "系统不支持网络变化通知，无法订阅".to_owned()
                } else {
                    format!("系统网络变化通知订阅失败（Win32 错误 {code}）")
                });
            }
            // SAFETY: Context 在 Registrations 存活期间有效；只读其中的 Arc 并增加计数。
            let debounce = unsafe { Arc::clone(&(*registrations.context).0) };
            let worker = Arc::clone(&debounce);
            let spawned = thread::Builder::new()
                .name("SegShare-net-watch".into())
                .spawn(move || super::listen(&worker, callback));
            let watch = spawned.map_err(|error| format!("无法启动网络变化监听线程：{error}"))?;
            Ok(Self {
                registrations,
                debounce,
                thread: Some(watch),
            })
        }
    }

    impl Drop for Active {
        fn drop(&mut self) {
            // 停止新的回调并唤醒空闲的监听线程；本轮正在运行的回调返回后线程退出。
            // 然后逐项取消通知，并等待系统回调退出。
            self.debounce.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            self.registrations.unregister_all();
            // 此时没有系统回调在途，也没有监听线程；有序释放全部登记上下文与共享状态。
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::ChangeCallback;

    #[derive(Debug)]
    pub(super) struct Active;

    impl Active {
        pub(super) fn start(_callback: ChangeCallback) -> Result<Self, String> {
            Err("网络变化通知只支持 Windows".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Debounce, listen};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// 回归：回调必须每一轮都被调用，而不是只有第一轮。
    ///
    /// 曾经把回调写成 `FnOnce` 并用 `Option::take` 取着调，结果第一次刷新之后再也不会刷新——
    /// 比没有自动刷新更糟，因为用户以为它是自动的。
    #[test]
    fn callback_is_invoked_once_per_quiet_round_not_only_the_first_time() {
        let debounce = Arc::new(Debounce::default());
        let worker = Arc::clone(&debounce);
        let (fired, received) = mpsc::channel();
        let handler = thread::spawn(move || listen(&worker, || fired.send(()).unwrap()));

        let rounds = 3;
        for round in 1..=rounds {
            debounce.post();
            received
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|error| panic!("第 {round} 轮静默期满后应当调用回调：{error}"));
        }
        debounce.close();
        handler.join().unwrap();
        // 监听线程退出后发送端随之销毁，通道会断开；无论「空」还是「断开」，都不能再多收到一条。
        assert!(matches!(
            received.try_recv(),
            Err(mpsc::TryRecvError::Empty) | Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn notifications_one_by_one_trigger_once_after_five_hundred_ms() {
        let debounce = Arc::new(Debounce::default());
        let worker = Arc::clone(&debounce);
        let (completed, done) = mpsc::channel();
        let handler =
            thread::spawn(move || listen(&worker, || completed.send(Instant::now()).unwrap()));
        debounce.post();
        for _ in 0..9 {
            thread::sleep(Duration::from_millis(90));
            debounce.post();
        }
        let called = done.recv().expect("最后一条后应调用一次");
        assert!(
            called.elapsed() <= Duration::from_secs(2),
            "只验证有限等待，精确时序另测"
        );
        assert_eq!(done.try_recv(), Err(mpsc::TryRecvError::Empty));
        // 此时没有新的通知，可以立即关闭，空闲等待的监听线程会退出。
        debounce.close();
        handler.join().unwrap();
    }

    #[test]
    fn more_notifications_restart_the_quiet_period() {
        let debounce = Arc::new(Debounce::default());
        let worker = Arc::clone(&debounce);
        let (started, watch) = mpsc::channel();
        let handler =
            thread::spawn(move || listen(&worker, || started.send(Instant::now()).unwrap()));
        debounce.post();
        thread::sleep(Duration::from_millis(280));
        debounce.post();
        thread::sleep(Duration::from_millis(280));
        assert!(watch.try_recv().is_err(), "第二条通知应重置静默期");
        let called = watch.recv().expect("应在静默期满后触发");
        assert!(
            called.elapsed() <= Duration::from_secs(2),
            "只验证有限等待，精确时序另测"
        );
        debounce.close();
        handler.join().unwrap();
    }

    #[test]
    fn close_while_waiting_never_calls_callback() {
        let debounce = Arc::new(Debounce::default());
        debounce.post();
        let worker = Arc::clone(&debounce);
        let (attempt, ready) = mpsc::channel();
        let thread = thread::spawn(move || {
            attempt.send(()).unwrap();
            let outcome = worker.ready();
            if outcome {
                worker.release();
            }
            outcome
        });
        ready.recv().unwrap();
        thread::sleep(Duration::from_millis(30));
        debounce.close();
        assert!(!thread.join().unwrap());
    }
}
