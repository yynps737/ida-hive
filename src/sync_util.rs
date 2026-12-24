//! Zero-dependency concurrency primitives built on std::sync.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::sys::random_bytes;

pub fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    if random_bytes(&mut b).is_err() {
        // Fallback only if OS CSPRNG unexpectedly fails.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id() as u128;
        let mix = now ^ (pid << 64) ^ (&b as *const _ as usize as u128);
        b = mix.to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub struct Semaphore {
    permits: Mutex<usize>,
    cv: Condvar,
}

impl Semaphore {
    pub fn new(permits: usize) -> Self {
        Self {
            permits: Mutex::new(permits),
            cv: Condvar::new(),
        }
    }

    pub fn try_acquire_owned(self: &Arc<Self>) -> Option<OwnedPermit> {
        let mut p = self.permits.lock().expect("semaphore poisoned");
        if *p == 0 {
            return None;
        }
        *p -= 1;
        Some(OwnedPermit {
            sem: Arc::clone(self),
        })
    }

    pub fn acquire_owned(self: &Arc<Self>) -> OwnedPermit {
        let mut p = self.permits.lock().expect("semaphore poisoned");
        while *p == 0 {
            p = self.cv.wait(p).expect("semaphore poisoned");
        }
        *p -= 1;
        OwnedPermit {
            sem: Arc::clone(self),
        }
    }

    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        *self.permits.lock().expect("semaphore poisoned")
    }
}

pub struct OwnedPermit {
    sem: Arc<Semaphore>,
}

impl Drop for OwnedPermit {
    fn drop(&mut self) {
        let mut p = self.sem.permits.lock().expect("semaphore poisoned");
        *p += 1;
        self.sem.cv.notify_one();
    }
}

struct OneshotState<T> {
    value: Option<T>,
    closed: bool,
}

pub struct OneshotSender<T> {
    state: Arc<(Mutex<OneshotState<T>>, Condvar)>,
}

pub struct OneshotReceiver<T> {
    state: Arc<(Mutex<OneshotState<T>>, Condvar)>,
}

pub fn oneshot<T>() -> (OneshotSender<T>, OneshotReceiver<T>) {
    let state = Arc::new((
        Mutex::new(OneshotState {
            value: None,
            closed: false,
        }),
        Condvar::new(),
    ));
    (
        OneshotSender {
            state: Arc::clone(&state),
        },
        OneshotReceiver { state },
    )
}

impl<T> OneshotSender<T> {
    pub fn send(self, val: T) -> Result<(), T> {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().expect("oneshot poisoned");
        if st.closed {
            return Err(val);
        }
        st.value = Some(val);
        st.closed = true;
        cv.notify_all();
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.state.0.lock().expect("oneshot poisoned").closed
    }
}

impl<T> Drop for OneshotSender<T> {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().expect("oneshot poisoned");
        st.closed = true;
        cv.notify_all();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecvError {
    Closed,
    Timeout,
    Cancelled,
}

impl<T> OneshotReceiver<T> {
    #[cfg(test)]
    pub fn recv_deadline(self, deadline: Instant) -> Result<T, RecvError> {
        self.recv_deadline_opt_cancel(deadline, None)
    }

    pub fn recv_deadline_cancel(
        self,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<T, RecvError> {
        self.recv_deadline_opt_cancel(deadline, Some(cancel))
    }

    pub fn recv_deadline_opt_cancel(
        self,
        deadline: Instant,
        cancel: Option<&CancelToken>,
    ) -> Result<T, RecvError> {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().expect("oneshot poisoned");
        loop {
            if let Some(v) = st.value.take() {
                return Ok(v);
            }
            if st.closed {
                return Err(RecvError::Closed);
            }
            if cancel.is_some_and(CancelToken::is_cancelled) {
                st.closed = true;
                return Err(RecvError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                st.closed = true;
                return Err(RecvError::Timeout);
            }
            let mut wait = deadline.saturating_duration_since(now);
            if cancel.is_some() {
                wait = wait.min(Duration::from_millis(25));
            }
            let (guard, _) = cv.wait_timeout(st, wait).expect("oneshot poisoned");
            st = guard;
        }
    }
}

impl<T> Drop for OneshotReceiver<T> {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().expect("oneshot poisoned");
        st.closed = true;
        cv.notify_all();
    }
}

struct ChannelState<T> {
    queue: VecDeque<T>,
    closed: bool,
    senders: usize,
}

pub struct BoundedSender<T> {
    cap: usize,
    state: Arc<(Mutex<ChannelState<T>>, Condvar, Condvar)>, // (lock, not_empty, not_full)
}

impl<T> Clone for BoundedSender<T> {
    fn clone(&self) -> Self {
        {
            let mut st = self.state.0.lock().expect("channel poisoned");
            st.senders += 1;
        }
        Self {
            cap: self.cap,
            state: Arc::clone(&self.state),
        }
    }
}

impl<T> Drop for BoundedSender<T> {
    fn drop(&mut self) {
        let (lock, not_empty, not_full) = &*self.state;
        let mut st = lock.lock().expect("channel poisoned");
        st.senders = st.senders.saturating_sub(1);
        if st.senders == 0 {
            st.closed = true;
            not_empty.notify_all();
            not_full.notify_all();
        }
    }
}

pub struct BoundedReceiver<T> {
    state: Arc<(Mutex<ChannelState<T>>, Condvar, Condvar)>,
}

pub fn bounded_channel<T>(cap: usize) -> (BoundedSender<T>, BoundedReceiver<T>) {
    assert!(cap > 0);
    let state = Arc::new((
        Mutex::new(ChannelState {
            queue: VecDeque::with_capacity(cap.min(64)),
            closed: false,
            senders: 1,
        }),
        Condvar::new(),
        Condvar::new(),
    ));
    (
        BoundedSender {
            cap,
            state: Arc::clone(&state),
        },
        BoundedReceiver { state },
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    Closed,
    Timeout,
    Cancelled,
}

impl<T> BoundedSender<T> {
    #[cfg(test)]
    pub fn send_deadline(&self, item: T, deadline: Instant) -> Result<(), SendError> {
        self.send_deadline_opt_cancel(item, deadline, None)
    }

    pub fn send_deadline_opt_cancel(
        &self,
        item: T,
        deadline: Instant,
        cancel: Option<&CancelToken>,
    ) -> Result<(), SendError> {
        let (lock, not_empty, not_full) = &*self.state;
        let mut st = lock.lock().expect("channel poisoned");
        loop {
            if st.closed {
                return Err(SendError::Closed);
            }
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(SendError::Cancelled);
            }
            if st.queue.len() < self.cap {
                st.queue.push_back(item);
                not_empty.notify_one();
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SendError::Timeout);
            }
            let mut wait = deadline.saturating_duration_since(now);
            if cancel.is_some() {
                wait = wait.min(Duration::from_millis(25));
            }
            let (guard, _) = not_full.wait_timeout(st, wait).expect("channel poisoned");
            st = guard;
        }
    }

    pub fn close(&self) {
        let (lock, not_empty, not_full) = &*self.state;
        let mut st = lock.lock().expect("channel poisoned");
        st.closed = true;
        not_empty.notify_all();
        not_full.notify_all();
    }
}

impl<T> BoundedReceiver<T> {
    pub fn recv(&self) -> Option<T> {
        let (lock, not_empty, not_full) = &*self.state;
        let mut st = lock.lock().expect("channel poisoned");
        loop {
            if let Some(v) = st.queue.pop_front() {
                not_full.notify_one();
                return Some(v);
            }
            if st.closed {
                return None;
            }
            st = not_empty.wait(st).expect("channel poisoned");
        }
    }
}

impl<T> Drop for BoundedReceiver<T> {
    fn drop(&mut self) {
        let (lock, _, not_full) = &*self.state;
        let mut st = lock.lock().expect("channel poisoned");
        st.closed = true;
        not_full.notify_all();
    }
}

/// Broadcast cancellation token used by graceful shutdown and signal handling.
pub struct CancelToken {
    cancelled: AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            lock: Mutex::new(()),
            cv: Condvar::new(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        let _g = self.lock.lock().expect("cancel poisoned");
        self.cancelled.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }

    pub fn wait(&self) {
        let mut g = self.lock.lock().expect("cancel poisoned");
        while !self.cancelled.load(Ordering::SeqCst) {
            g = self.cv.wait(g).expect("cancel poisoned");
        }
    }

    #[allow(dead_code)]
    pub fn wait_timeout(&self, dur: Duration) -> bool {
        let mut g = self.lock.lock().expect("cancel poisoned");
        if self.cancelled.load(Ordering::SeqCst) {
            return true;
        }
        let deadline = Instant::now() + dur;
        while !self.cancelled.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (ng, _) = self
                .cv
                .wait_timeout(g, deadline.saturating_duration_since(now))
                .expect("cancel poisoned");
            g = ng;
        }
        true
    }
}
