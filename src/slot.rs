//! One worker child process managed over JSON-Lines stdio.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::json::Value;
use crate::protocol::{WorkerMessage, WorkerRequest};
use crate::sync_util::{
    bounded_channel, oneshot, BoundedReceiver, BoundedSender, CancelToken, OneshotSender,
    OwnedPermit, RecvError, SendError,
};
use crate::sys::ChildJob;
use crate::{log_info, log_warn};

type PendingMap = Arc<Mutex<HashMap<u64, OneshotSender<Result<Value, String>>>>>;

struct PendingGuard {
    id: u64,
    pending: PendingMap,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending
            .lock()
            .expect("pending map poisoned")
            .remove(&self.id);
    }
}

struct QueuedCommand {
    id: u64,
    line: String,
    deadline: Instant,
    timeout: Duration,
}

fn response_timeout_msg(duration: Duration) -> String {
    format!("Worker response timeout ({}s)", duration.as_secs())
}

fn fail_pending(pending: &PendingMap, reason: &str) {
    let drained: Vec<_> = pending
        .lock()
        .expect("pending map poisoned")
        .drain()
        .collect();
    for (_, tx) in drained {
        let _ = tx.send(Err(reason.to_string()));
    }
}

fn kill_child(child: &Arc<Mutex<Option<Child>>>) {
    let taken = child.lock().expect("child lock poisoned").take();
    if let Some(mut c) = taken {
        let _ = c.kill();
        let _ = c.wait();
    }
}

fn remove_dir_with_retry(path: &std::path::Path) {
    for attempt in 0..10 {
        if !path.exists() {
            return;
        }
        if std::fs::remove_dir_all(path).is_ok() {
            return;
        }
        if attempt + 1 < 10 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn write_commands<W: Write>(
    mut writer: W,
    rx: BoundedReceiver<QueuedCommand>,
    pending: PendingMap,
    dead: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
) {
    while let Some(command) = rx.recv() {
        {
            let mut map = pending.lock().expect("pending map poisoned");
            if Instant::now() >= command.deadline {
                if let Some(tx) = map.remove(&command.id) {
                    let _ = tx.send(Err(response_timeout_msg(command.timeout)));
                }
                continue;
            }
            if map.get(&command.id).is_none_or(OneshotSender::is_closed) {
                map.remove(&command.id);
                continue;
            }
        }

        let err = match writer.write_all(command.line.as_bytes()).and_then(|()| writer.flush()) {
            Ok(()) if Instant::now() <= command.deadline => continue,
            Ok(()) => format!("Worker stdin write timeout ({}s)", command.timeout.as_secs()),
            Err(e) => {
                if Instant::now() >= command.deadline {
                    format!("Worker stdin write timeout ({}s)", command.timeout.as_secs())
                } else {
                    format!("Worker stdin write failed: {e}")
                }
            }
        };

        // A failed or timed-out write may have left a partial JSON line in the pipe.
        // Poison the transport immediately so no later command appends to that fragment.
        dead.store(true, Ordering::SeqCst);
        fail_pending(&pending, &err);
        kill_child(&child);
        break;
    }
}

/// Keeps `Slot::stdin_tx` acquirable under a deadline without blocking forever.
struct StdinHolder {
    inner: Mutex<Option<BoundedSender<QueuedCommand>>>,
    cv: Condvar,
}

impl StdinHolder {
    fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn set(&self, tx: Option<BoundedSender<QueuedCommand>>) {
        let mut g = self.inner.lock().expect("stdin lock poisoned");
        *g = tx;
        self.cv.notify_all();
    }

    fn clone_deadline(&self, deadline: Instant) -> Result<Option<BoundedSender<QueuedCommand>>, ()> {
        loop {
            match self.inner.try_lock() {
                Ok(g) => return Ok(g.clone()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(());
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::sync::TryLockError::Poisoned(p)) => return Ok(p.into_inner().clone()),
            }
        }
    }

    fn take(&self) -> Option<BoundedSender<QueuedCommand>> {
        let mut g = self.inner.lock().expect("stdin lock poisoned");
        let prev = g.take();
        self.cv.notify_all();
        prev
    }
}

pub struct Slot {
    pub id: String,
    pub path: String,
    db_dir: PathBuf,
    child: Arc<Mutex<Option<Child>>>,
    job: Mutex<Option<ChildJob>>,
    pending: PendingMap,
    next_id: AtomicU64,
    stdin_tx: StdinHolder,
    pub ready_data: Mutex<Option<Value>>,
    dead: Arc<AtomicBool>,
    permit: Mutex<Option<OwnedPermit>>,
}

impl Slot {
    pub fn new(id: String, path: String) -> Self {
        let db_dir = std::env::temp_dir().join(format!("ida-hive-{id}"));
        Self {
            id,
            path,
            db_dir,
            child: Arc::new(Mutex::new(None)),
            job: Mutex::new(ChildJob::new_kill_on_close()),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            stdin_tx: StdinHolder::new(),
            ready_data: Mutex::new(None),
            dead: Arc::new(AtomicBool::new(false)),
            permit: Mutex::new(None),
        }
    }

    pub fn hold_permit(&self, permit: OwnedPermit) {
        *self.permit.lock().expect("permit lock poisoned") = Some(permit);
    }

    pub fn start(
        &self,
        worker_exe: &str,
        ready_timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<(), String> {
        log_info!("Starting worker slot={} path={}", self.id, self.path);
        self.dead.store(false, Ordering::SeqCst);

        std::fs::create_dir_all(&self.db_dir).map_err(|e| {
            format!("Failed to create db dir {}: {}", self.db_dir.display(), e)
        })?;

        let mut cmd = Command::new(worker_exe);
        cmd.arg(&self.path)
            .arg(&self.db_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if let Some(ida_dir) = std::env::var_os("IDA_HIVE_IDA_PATH")
                .or_else(|| std::env::var_os("IDABIN"))
                .filter(|v| !v.is_empty())
            {
                let var = if cfg!(target_os = "macos") {
                    "DYLD_LIBRARY_PATH"
                } else {
                    "LD_LIBRARY_PATH"
                };
                let ida_str = ida_dir.to_string_lossy();
                let current = std::env::var(var).unwrap_or_default();
                let already = current.split(':').any(|entry| entry == ida_str.as_ref());
                if !already {
                    let next = if current.is_empty() {
                        ida_str.into_owned()
                    } else {
                        format!("{ida_str}:{current}")
                    };
                    cmd.env(var, next);
                }
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn worker '{worker_exe}': {e}"))?;

        if let Some(job) = self.job.lock().expect("job lock poisoned").as_ref() {
            job.assign_pid(child.id());
        }

        let stdout = child.stdout.take().ok_or_else(|| "No stdout".to_string())?;
        let stdin = child.stdin.take().ok_or_else(|| "No stdin".to_string())?;

        let (stdin_tx, stdin_rx) = bounded_channel::<QueuedCommand>(64);
        self.stdin_tx.set(Some(stdin_tx));
        *self.child.lock().expect("child lock poisoned") = Some(child);

        {
            let pending = Arc::clone(&self.pending);
            let dead = Arc::clone(&self.dead);
            let child_arc = Arc::clone(&self.child);
            std::thread::Builder::new()
                .name(format!("ih-w-{}", &self.id[..self.id.len().min(8)]))
                .spawn(move || write_commands(stdin, stdin_rx, pending, dead, child_arc))
                .map_err(|e| format!("Failed to spawn writer thread: {e}"))?;
        }

        // Wait for ready/init_error on a helper thread so ready_timeout is strictly bounded
        // even when a worker hangs without writing a single byte.
        let (ready_tx, ready_rx) = oneshot::<Result<(Value, BufReader<std::process::ChildStdout>), String>>();
        let slot_id = self.id.clone();
        std::thread::Builder::new()
            .name(format!("ih-r-{}", &self.id[..self.id.len().min(8)]))
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = ready_tx.send(Err("Worker exited before sending ready event".to_string()));
                            return;
                        }
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            match WorkerMessage::parse_line(trimmed) {
                                Ok(WorkerMessage::Event(evt)) if evt.event == "ready" => {
                                    let _ = ready_tx.send(Ok((evt.data, reader)));
                                    return;
                                }
                                Ok(WorkerMessage::Event(evt)) if evt.event == "init_error" => {
                                    let msg = evt
                                        .data
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .unwrap_or("worker failed to initialize");
                                    let stage = evt
                                        .data
                                        .get("stage")
                                        .and_then(Value::as_str)
                                        .unwrap_or("?");
                                    let code = evt.data.get("code").and_then(Value::as_i64);
                                    let full = match code {
                                        Some(c) => format!("Worker init failed at {stage} (code {c}): {msg}"),
                                        None => format!("Worker init failed at {stage}: {msg}"),
                                    };
                                    let _ = ready_tx.send(Err(full));
                                    return;
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    log_warn!("Parse error during init slot={slot_id}: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("Worker stdout read failed during init: {e}")));
                            return;
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn reader thread: {e}"))?;

        let deadline = Instant::now() + ready_timeout;
        let (ready_data, mut reader) = match ready_rx.recv_deadline_cancel(deadline, cancel) {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                self.dead.store(true, Ordering::SeqCst);
                if let Some(tx) = self.stdin_tx.take() {
                    tx.close();
                }
                kill_child(&self.child);
                return Err(e);
            }
            Err(RecvError::Timeout) => {
                self.dead.store(true, Ordering::SeqCst);
                if let Some(tx) = self.stdin_tx.take() {
                    tx.close();
                }
                kill_child(&self.child);
                return Err(format!(
                    "Worker did not become ready within {}s",
                    ready_timeout.as_secs()
                ));
            }
            Err(RecvError::Cancelled) => {
                self.dead.store(true, Ordering::SeqCst);
                if let Some(tx) = self.stdin_tx.take() {
                    tx.close();
                }
                kill_child(&self.child);
                return Err("Coordinator is shutting down".to_string());
            }
            Err(RecvError::Closed) => {
                self.dead.store(true, Ordering::SeqCst);
                if let Some(tx) = self.stdin_tx.take() {
                    tx.close();
                }
                kill_child(&self.child);
                return Err("Worker exited before sending ready event".to_string());
            }
        };

        log_info!("Worker ready slot={}", self.id);
        *self.ready_data.lock().expect("ready_data lock poisoned") = Some(ready_data);

        let pending = Arc::clone(&self.pending);
        let dead_flag = Arc::clone(&self.dead);
        let slot_id2 = self.id.clone();

        std::thread::Builder::new()
            .name(format!("ih-s-{}", &self.id[..self.id.len().min(8)]))
            .spawn(move || {
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        match WorkerMessage::parse_line(trimmed) {
                            Ok(WorkerMessage::Response(resp)) => {
                                let tx = pending
                                    .lock()
                                    .expect("pending map poisoned")
                                    .remove(&resp.id);
                                if let Some(tx) = tx {
                                    let res = if let Some(err) = resp.error {
                                        Err(err.message)
                                    } else {
                                        Ok(resp.result.unwrap_or(Value::Null))
                                    };
                                    let _ = tx.send(res);
                                }
                            }
                            Ok(WorkerMessage::Event(evt)) => {
                                log_info!("Worker event slot={slot_id2} event={}", evt.event);
                            }
                            Err(e) => {
                                log_warn!("Failed to parse worker output slot={slot_id2}: {e}");
                            }
                        }
                    }
                    line.clear();
                }

                // Set `dead` before draining pending so send_command never misses the race.
                log_warn!("Worker stdout closed slot={slot_id2}");
                dead_flag.store(true, Ordering::SeqCst);
                fail_pending(&pending, "Worker process died");
            })
            .map_err(|e| format!("Failed to spawn steady-state reader thread: {e}"))?;

        Ok(())
    }

    #[cfg(test)]
    pub fn send_command_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout_dur: Duration,
    ) -> Result<Value, String> {
        self.send_command_with_timeout_cancel(method, params, timeout_dur, None)
    }

    pub fn send_command_with_timeout_cancel(
        &self,
        method: &str,
        params: Value,
        timeout_dur: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<Value, String> {
        let deadline = Instant::now() + timeout_dur;
        if self.dead.load(Ordering::SeqCst) {
            return Err("Worker is dead".to_string());
        }
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err("Coordinator is shutting down".to_string());
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot();
        let _guard = PendingGuard {
            id,
            pending: Arc::clone(&self.pending),
        };
        self.pending
            .lock()
            .expect("pending map poisoned")
            .insert(id, tx);

        if self.dead.load(Ordering::SeqCst) {
            return Err("Worker is dead".to_string());
        }

        let line = WorkerRequest {
            id,
            method: method.to_string(),
            params,
        }
        .to_json_line();

        let stdin = match self.stdin_tx.clone_deadline(deadline) {
            Ok(Some(tx)) => tx,
            Ok(None) => return Err("Worker not started".to_string()),
            Err(()) => return Err(response_timeout_msg(timeout_dur)),
        };

        match stdin.send_deadline_opt_cancel(
            QueuedCommand {
                id,
                line,
                deadline,
                timeout: timeout_dur,
            },
            deadline,
            cancel,
        ) {
            Ok(()) => {}
            Err(SendError::Closed) => return Err("Worker stdin closed".to_string()),
            Err(SendError::Timeout) => return Err(response_timeout_msg(timeout_dur)),
            Err(SendError::Cancelled) => return Err("Coordinator is shutting down".to_string()),
        }

        match rx.recv_deadline_opt_cancel(deadline, cancel) {
            Ok(res) => res,
            Err(RecvError::Timeout) => Err(response_timeout_msg(timeout_dur)),
            Err(RecvError::Cancelled) => Err("Coordinator is shutting down".to_string()),
            Err(RecvError::Closed) => Err("Response channel dropped (worker died)".to_string()),
        }
    }

    pub fn is_alive(&self) -> bool {
        if self.dead.load(Ordering::SeqCst) {
            return false;
        }
        let mut child = self.child.lock().expect("child lock poisoned");
        match child.as_mut() {
            Some(c) => c.try_wait().ok().flatten().is_none(),
            None => false,
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        self.dead.store(true, Ordering::SeqCst);
        if let Some(tx) = self.stdin_tx.take() {
            tx.close();
        }
        let taken = self.child.lock().expect("child lock poisoned").take();
        if let Some(mut c) = taken {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Drop Kill-On-Close Job Object handle immediately to reap any descendants.
        let _ = self.job.lock().expect("job lock poisoned").take();
        fail_pending(&self.pending, "Worker stopped");
        self.permit.lock().expect("permit lock poisoned").take();
        remove_dir_with_retry(&self.db_dir);
        log_info!("Worker stopped slot={}", self.id);
        Ok(())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.lock().ok().and_then(|mut child| child.take()) {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Ok(mut job) = self.job.try_lock() {
            let _ = job.take();
        }
        remove_dir_with_retry(&self.db_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_util::{uuid_v4, OneshotReceiver, Semaphore};

    fn make_slot() -> Arc<Slot> {
        Arc::new(Slot::new(uuid_v4(), "fixture.bin".to_string()))
    }

    fn queued(id: u64, line: &str, duration: Duration) -> QueuedCommand {
        QueuedCommand {
            id,
            line: line.to_string(),
            deadline: Instant::now() + duration,
            timeout: duration,
        }
    }

    fn register(slot: &Slot, id: u64) -> OneshotReceiver<Result<Value, String>> {
        let (tx, rx) = oneshot();
        slot.pending.lock().unwrap().insert(id, tx);
        rx
    }

    struct FailingWriter {
        fail_after: usize,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.written.lock().unwrap().len() >= self.fail_after {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ));
            }
            let take = (self.fail_after - self.written.lock().unwrap().len()).min(buf.len());
            self.written.lock().unwrap().extend_from_slice(&buf[..take]);
            Ok(take)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct SlowWriter {
        delay: Duration,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for SlowWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let take = buf.len().min(8);
            self.written.lock().unwrap().extend_from_slice(&buf[..take]);
            std::thread::sleep(self.delay);
            Ok(take)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stopping_returns_capacity_while_old_requests_still_hold_slot() {
        let capacity = Arc::new(Semaphore::new(1));
        let slot = make_slot();
        slot.hold_permit(capacity.acquire_owned());
        let _in_flight = Arc::clone(&slot);
        assert_eq!(capacity.available_permits(), 0);
        slot.stop().unwrap();
        assert_eq!(capacity.available_permits(), 1);
    }

    #[test]
    fn full_queue_respects_deadline_and_cleans_pending() {
        let slot = make_slot();
        let (tx, _rx) = bounded_channel(1);
        tx.send_deadline(
            queued(0, "occupied\n", Duration::from_secs(60)),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        slot.stdin_tx.set(Some(tx));
        let start = Instant::now();
        let err = slot
            .send_command_with_timeout("ping", Value::empty_obj(), Duration::from_millis(120))
            .unwrap_err();
        assert!(err.contains("timeout"), "unexpected err: {err}");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn queue_and_response_share_one_deadline() {
        let slot = make_slot();
        let (tx, rx) = bounded_channel(1);
        tx.send_deadline(
            queued(0, "occupied\n", Duration::from_secs(60)),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        slot.stdin_tx.set(Some(tx));
        let slot_bg = Arc::clone(&slot);
        let start = Instant::now();
        let handle = std::thread::spawn(move || {
            slot_bg.send_command_with_timeout(
                "ping",
                Value::empty_obj(),
                Duration::from_millis(200),
            )
        });
        std::thread::sleep(Duration::from_millis(80));
        let _ = rx.recv();
        let _ = rx.recv();
        assert!(handle.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn sender_lock_wait_is_also_bounded() {
        let slot = make_slot();
        let _guard = slot.stdin_tx.inner.lock().unwrap();
        let start = Instant::now();
        let res = slot.send_command_with_timeout(
            "ping",
            Value::empty_obj(),
            Duration::from_millis(100),
        );
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn cancellation_unregisters_queued_request() {
        let slot = make_slot();
        let (tx, rx) = bounded_channel(1);
        let (done_tx, done_rx) = oneshot();
        slot.stdin_tx.set(Some(tx));
        let id = 42u64;
        slot.pending.lock().unwrap().insert(id, done_tx);
        drop(done_rx);
        let cmd = queued(id, "edit\n", Duration::from_secs(60));
        let writer_buf = Arc::new(Mutex::new(Vec::new()));
        let writer = FailingWriter {
            fail_after: 1024,
            written: Arc::clone(&writer_buf),
        };
        let (stx, srx) = bounded_channel(1);
        stx.send_deadline(cmd, Instant::now() + Duration::from_secs(1))
            .unwrap();
        drop(stx);
        drop(rx);
        write_commands(
            writer,
            srx,
            Arc::clone(&slot.pending),
            Arc::clone(&slot.dead),
            Arc::clone(&slot.child),
        );
        assert!(writer_buf.lock().unwrap().is_empty());
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn failed_enqueue_unregisters_request() {
        let slot = make_slot();
        let (tx, rx) = bounded_channel(1);
        slot.stdin_tx.set(Some(tx));
        drop(rx);
        let err = slot
            .send_command_with_timeout("ping", Value::empty_obj(), Duration::from_secs(1))
            .unwrap_err();
        assert!(err.contains("stdin closed"), "unexpected: {err}");
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn writer_discards_expired_and_cancelled_commands() {
        let slot = make_slot();
        let expired = register(&slot, 1);
        let cancelled = register(&slot, 2);
        drop(cancelled);
        let _live = register(&slot, 3);
        let (tx, rx) = bounded_channel(3);
        let now = Instant::now();
        tx.send_deadline(queued(1, "expired edit\n", Duration::ZERO), now + Duration::from_secs(1))
            .unwrap();
        tx.send_deadline(
            queued(2, "cancelled edit\n", Duration::from_secs(60)),
            now + Duration::from_secs(1),
        )
        .unwrap();
        tx.send_deadline(
            queued(3, "live edit\n", Duration::from_secs(60)),
            now + Duration::from_secs(1),
        )
        .unwrap();
        drop(tx);
        let out = Arc::new(Mutex::new(Vec::new()));
        let writer = FailingWriter {
            fail_after: 1024,
            written: Arc::clone(&out),
        };
        write_commands(
            writer,
            rx,
            Arc::clone(&slot.pending),
            Arc::clone(&slot.dead),
            Arc::clone(&slot.child),
        );
        assert_eq!(*out.lock().unwrap(), b"live edit\n");
        let err = expired
            .recv_deadline(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .unwrap_err();
        assert!(err.contains("timeout"));
        assert_eq!(slot.pending.lock().unwrap().len(), 1);
    }

    #[test]
    fn partial_write_timeout_poison_closes_transport() {
        let slot = make_slot();
        let first = register(&slot, 1);
        let second = register(&slot, 2);
        let (tx, rx) = bounded_channel(2);
        let line = "x".repeat(32) + "\n";
        let now = Instant::now();
        tx.send_deadline(queued(1, &line, Duration::from_millis(50)), now + Duration::from_secs(1))
            .unwrap();
        tx.send_deadline(
            queued(2, "must not follow a fragment\n", Duration::from_secs(60)),
            now + Duration::from_secs(1),
        )
        .unwrap();
        drop(tx);
        let out = Arc::new(Mutex::new(Vec::new()));
        let writer = SlowWriter {
            delay: Duration::from_millis(30),
            written: Arc::clone(&out),
        };
        write_commands(
            writer,
            rx,
            Arc::clone(&slot.pending),
            Arc::clone(&slot.dead),
            Arc::clone(&slot.child),
        );
        assert!(slot.dead.load(Ordering::SeqCst));
        assert!(slot.pending.lock().unwrap().is_empty());
        for r in [first, second] {
            let err = r
                .recv_deadline(Instant::now() + Duration::from_secs(1))
                .unwrap()
                .unwrap_err();
            assert!(err.contains("stdin write timeout"), "got: {err}");
        }
    }

    #[test]
    fn broken_pipe_fails_all_pending_requests() {
        let slot = make_slot();
        let response = register(&slot, 1);
        let (tx, rx) = bounded_channel(1);
        tx.send_deadline(
            queued(1, "ping\n", Duration::from_secs(60)),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        drop(tx);
        let out = Arc::new(Mutex::new(Vec::new()));
        let writer = FailingWriter {
            fail_after: 0,
            written: out,
        };
        write_commands(
            writer,
            rx,
            Arc::clone(&slot.pending),
            Arc::clone(&slot.dead),
            Arc::clone(&slot.child),
        );
        let err = response
            .recv_deadline(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .unwrap_err();
        assert!(err.contains("stdin write failed"));
        assert!(slot.dead.load(Ordering::SeqCst));
        assert!(slot.pending.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn failed_start_reaps_child_without_leaving_zombie() {
        let slot = make_slot();
        let false_exe = if std::path::Path::new("/usr/bin/false").exists() {
            "/usr/bin/false"
        } else {
            "/bin/false"
        };
        let err = slot
            .start(false_exe, Duration::from_secs(5), &CancelToken::new())
            .unwrap_err();
        assert!(!err.is_empty());
        assert!(slot.child.lock().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn drop_reaps_child_process() {
        let slot = make_slot();
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        *slot.child.lock().unwrap() = Some(child);
        drop(slot);
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} remained as zombie after Slot::drop"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }
}
