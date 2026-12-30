//! 任务结果交付：一次成功或失败，界面可 `wait()` 或轮询 `Future`。
//! 不引入异步运行时；服务线程在任务完成时写入结果并唤醒等待者。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};

use super::state::ServiceError;

/// 任务成功或失败一次性交付；界面可以用回调或 Future 等结果，不引入异步运行时。
#[derive(Debug)]
pub struct Task<T> {
    inner: Arc<(Mutex<TaskValue<T>>, Condvar)>,
}

#[derive(Debug)]
struct TaskValue<T> {
    outcome: Option<Result<T, String>>,
    waker: Option<Waker>,
}

impl<T> Task<T> {
    pub(super) fn new() -> (Self, TaskWriter<T>) {
        let inner = Arc::new((
            Mutex::new(TaskValue {
                outcome: None,
                waker: None,
            }),
            Condvar::new(),
        ));
        let inner2 = Arc::clone(&inner);
        (Self { inner }, TaskWriter { inner: inner2 })
    }

    /// 专用线程等待用；界面主线程应在 Future poll 或唤醒回调里取结果。
    pub fn wait(&self) -> Result<T, ServiceError> {
        let mut value = lock(&self.inner.0);
        loop {
            if let Some(outcome) = value.outcome.take() {
                return outcome.map_err(ServiceError);
            }
            value = self.inner.1.wait(value).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub(super) struct TaskWriter<T> {
    inner: Arc<(Mutex<TaskValue<T>>, Condvar)>,
}

impl<T> TaskWriter<T> {
    /// 交付结果并唤醒等待者。已被取走的结果不覆盖。
    pub(super) fn finish(self, outcome: Result<T, String>) {
        let mut value = lock(&self.inner.0);
        if value.outcome.is_none() {
            value.outcome = Some(outcome);
        }
        if let Some(waker) = value.waker.take() {
            waker.wake();
        }
        self.inner.1.notify_all();
    }
}

impl<T> Clone for TaskWriter<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Future for Task<T> {
    type Output = Result<T, ServiceError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut value = lock(&self.inner.0);
        if let Some(outcome) = value.outcome.take() {
            Poll::Ready(outcome.map_err(ServiceError))
        } else {
            value.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}
