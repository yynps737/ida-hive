//! Pool coordinator: session/path locks, shared workers, batch conversion, shutdown.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::batch::{plan_outputs, OutputPlan, StagedOutput};
use crate::json::Value;
use crate::paths::worker_path;
use crate::slot::Slot;
use crate::sync_util::{uuid_v4, CancelToken, Semaphore};
use crate::{log_info, log_warn};

#[derive(Default)]
struct KeyedLocks(Mutex<HashMap<String, Arc<Mutex<()>>>>);

impl KeyedLocks {
    fn get(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.0.lock().expect("keyed lock poisoned");
        map.retain(|_, v| Arc::strong_count(v) > 1);
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

pub struct CoordinatorConfig {
    pub worker_exe: String,
    pub max_slots: usize,
    pub open_timeout: Duration,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            worker_exe: "ida_mcp_worker".to_string(),
            max_slots: 100,
            open_timeout: Duration::from_secs(600),
        }
    }
}

pub struct Coordinator {
    config: CoordinatorConfig,
    sessions: RwLock<HashMap<String, Arc<Slot>>>,
    slots: RwLock<Vec<Arc<Slot>>>,
    path_locks: KeyedLocks,
    session_locks: KeyedLocks,
    lifecycle: RwLock<()>,
    shutting_down: Arc<CancelToken>,
    capacity: Arc<Semaphore>,
}

impl Coordinator {
    pub fn new(config: CoordinatorConfig) -> Self {
        let capacity = Arc::new(Semaphore::new(config.max_slots));
        Self {
            config,
            sessions: RwLock::new(HashMap::new()),
            slots: RwLock::new(Vec::new()),
            path_locks: KeyedLocks::default(),
            session_locks: KeyedLocks::default(),
            lifecycle: RwLock::new(()),
            shutting_down: Arc::new(CancelToken::new()),
            capacity,
        }
    }

    pub fn max_slots(&self) -> usize {
        self.config.max_slots
    }

    pub fn shutdown_token(&self) -> Arc<CancelToken> {
        Arc::clone(&self.shutting_down)
    }

    pub fn open(&self, path: &str, session_id: &str) -> Result<Arc<Slot>, String> {
        let _lifecycle = self.lifecycle.read().expect("lifecycle poisoned");
        if self.shutting_down.is_cancelled() {
            return Err("Coordinator is shutting down".to_string());
        }
        self.open_inner(path, session_id)
    }

    fn open_inner(&self, path: &str, session_id: &str) -> Result<Arc<Slot>, String> {
        let slock = self.session_locks.get(session_id);
        let _sguard = slock.lock().expect("session lock poisoned");

        let canonical = std::fs::canonicalize(path)
            .map_or_else(|_| worker_path(Path::new(path)), |p| worker_path(&p));
        let path = canonical.as_str();

        let plock = self.path_locks.get(path);
        let _pguard = plock.lock().expect("path lock poisoned");

        if self.shutting_down.is_cancelled() {
            return Err("Coordinator is shutting down".to_string());
        }

        // Reap self-terminated workers before checking reuse or capacity.
        {
            let mut slots = self.slots.write().expect("slots poisoned");
            let dead_ids: Vec<String> = slots
                .iter()
                .filter(|s| !s.is_alive())
                .map(|s| s.id.clone())
                .collect();
            if !dead_ids.is_empty() {
                self.sessions
                    .write()
                    .expect("sessions poisoned")
                    .retain(|_, s| !dead_ids.contains(&s.id));
                slots.retain(|s| !dead_ids.contains(&s.id));
                log_info!("Pruned {} dead worker slot(s)", dead_ids.len());
            }
        }

        {
            let sessions = self.sessions.read().expect("sessions poisoned");
            if let Some(slot) = sessions.get(session_id) {
                if slot.is_alive() {
                    if slot.path == path {
                        return Ok(Arc::clone(slot));
                    }
                    return Err(format!(
                        "Session '{}' already has a different binary open ({}). Use a new session id or close_session first.",
                        session_id, slot.path
                    ));
                }
            }
        }

        {
            let slots = self.slots.read().expect("slots poisoned");
            for slot in slots.iter() {
                if slot.path == path && slot.is_alive() {
                    self.sessions
                        .write()
                        .expect("sessions poisoned")
                        .insert(session_id.to_string(), Arc::clone(slot));
                    return Ok(Arc::clone(slot));
                }
            }
        }

        let permit = self.capacity.try_acquire_owned().ok_or_else(|| {
            format!(
                "Max slots ({}) reached. Close a session first.",
                self.config.max_slots
            )
        })?;

        let slot_id = uuid_v4();
        let slot = Arc::new(Slot::new(slot_id.clone(), path.to_string()));
        slot.start(&self.config.worker_exe, self.config.open_timeout, &self.shutting_down)?;
        slot.hold_permit(permit);

        if self.shutting_down.is_cancelled() {
            let _ = slot.stop();
            return Err("Coordinator is shutting down".to_string());
        }

        {
            let mut slots = self.slots.write().expect("slots poisoned");
            let mut sessions = self.sessions.write().expect("sessions poisoned");
            slots.push(Arc::clone(&slot));
            sessions.insert(session_id.to_string(), Arc::clone(&slot));
        }

        log_info!("New slot created slot={slot_id} path={path} session={session_id}");
        Ok(slot)
    }

    pub fn route(&self, session_id: &str, method: &str, params: Value) -> Result<Value, String> {
        let slot = self
            .sessions
            .read()
            .expect("sessions poisoned")
            .get(session_id)
            .cloned()
            .ok_or_else(|| format!("No active session: {session_id}. Use open_file first."))?;

        if !slot.is_alive() {
            return Err(format!("Worker for session {session_id} has died"));
        }

        let timeout = match method {
            "wait_analysis" => {
                let max_sec = params
                    .get("max_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(300)
                    .clamp(0, 3600) as u64;
                Duration::from_secs(max_sec + 10)
            }
            "decompile"
            | "analyze_function"
            | "diff_before_after"
            | "stack_frame"
            | "declare_stack"
            | "infer_types"
            | "microcode"
            | "export_listing" => {
                let secs = params
                    .get("timeout_ms")
                    .and_then(Value::as_i64)
                    .map_or(300, |ms| (ms.clamp(0, 3_600_000) as u64) / 1000 + 30);
                Duration::from_secs(secs.clamp(300, 3610))
            }
            _ => Duration::from_secs(300),
        };

        slot.send_command_with_timeout_cancel(method, params, timeout, Some(&self.shutting_down))
    }

    pub fn list_slots(&self) -> Vec<Value> {
        let slots = self.slots.read().expect("slots poisoned");
        let mut out = Vec::with_capacity(slots.len());
        for slot in slots.iter() {
            let alive = slot.is_alive();
            let mut ready = slot
                .ready_data
                .lock()
                .expect("ready_data poisoned")
                .clone()
                .unwrap_or(Value::Null);
            if ready.is_object() {
                ready.remove("analyzing");
            }
            out.push(Value::from_pairs(vec![
                ("id", Value::String(slot.id.clone())),
                ("path", Value::String(slot.path.clone())),
                ("alive", Value::Bool(alive)),
                ("info", ready),
            ]));
        }
        out
    }

    pub fn close_session(&self, session_id: &str) -> Result<(), String> {
        let _lifecycle = self.lifecycle.read().expect("lifecycle poisoned");
        self.close_session_inner(session_id)
    }

    fn close_session_inner(&self, session_id: &str) -> Result<(), String> {
        let slock = self.session_locks.get(session_id);
        let _sguard = slock.lock().expect("session lock poisoned");
        let slot = self
            .sessions
            .read()
            .expect("sessions poisoned")
            .get(session_id)
            .cloned();
        let Some(slot) = slot else {
            return Ok(());
        };
        let plock = self.path_locks.get(&slot.path);
        let _pguard = plock.lock().expect("path lock poisoned");
        let slot_to_stop = {
            let mut sessions = self.sessions.write().expect("sessions poisoned");
            match sessions.remove(session_id) {
                Some(s) if !sessions.values().any(|o| o.id == s.id) => Some(s),
                _ => None,
            }
        };
        if let Some(slot) = slot_to_stop {
            slot.stop()?;
            let mut slots = self.slots.write().expect("slots poisoned");
            slots.retain(|s| s.id != slot.id);
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        self.shutting_down.cancel();
        // Force-kill already registered slots immediately so an in-flight open or
        // wait_analysis unblocks promptly before we acquire the lifecycle write lock.
        let active: Vec<Arc<Slot>> = self.slots.read().expect("slots poisoned").clone();
        for slot in &active {
            let _ = slot.stop();
        }
        let _lifecycle = self.lifecycle.write().expect("lifecycle poisoned");
        let remaining = {
            let mut guard = self.slots.write().expect("slots poisoned");
            self.sessions.write().expect("sessions poisoned").clear();
            std::mem::take(&mut *guard)
        };
        for slot in &remaining {
            if let Err(e) = slot.stop() {
                log_warn!("worker slot={} did not stop cleanly: {e}", slot.id);
            }
        }
    }

    pub fn batch_convert(
        self: &Arc<Self>,
        paths: Vec<String>,
        output_dir: Option<String>,
        concurrency: usize,
        max_analysis_seconds: i64,
    ) -> Vec<Value> {
        let total = paths.len();
        let concurrency = concurrency.max(1).min(total.max(1));
        log_info!("Starting batch convert total={total} concurrency={concurrency}");

        let sem = Arc::new(Semaphore::new(concurrency));
        let outputs = plan_outputs(&paths, output_dir.as_deref());
        let mut handles = Vec::with_capacity(total);

        for (idx, (path, output)) in paths.into_iter().zip(outputs).enumerate() {
            let sem = Arc::clone(&sem);
            let coord = Arc::clone(self);
            let handle = std::thread::spawn(move || {
                let _permit = sem.acquire_owned();
                let session_id = format!("__batch_{idx}_{}", uuid_v4());
                let start = Instant::now();
                let res = coord.convert_and_publish(&path, &session_id, output, max_analysis_seconds);
                let elapsed = start.elapsed().as_secs_f64();
                let val = match res {
                    Ok((i64_path, funcs, segs)) => {
                        log_info!("Converted idx={idx} path={path} funcs={funcs} elapsed={elapsed:.2}s");
                        Value::from_pairs(vec![
                            ("source", Value::String(path)),
                            ("i64_path", Value::String(i64_path)),
                            ("functions", Value::Uint(funcs)),
                            ("segments", Value::Uint(segs)),
                            ("elapsed", Value::Float(elapsed)),
                            ("error", Value::Null),
                        ])
                    }
                    Err(e) => {
                        log_warn!("Convert failed idx={idx} path={path}: {e}");
                        Value::from_pairs(vec![
                            ("source", Value::String(path)),
                            ("i64_path", Value::Null),
                            ("functions", Value::Null),
                            ("segments", Value::Null),
                            ("elapsed", Value::Float(elapsed)),
                            ("error", Value::String(e)),
                        ])
                    }
                };
                (idx, val)
            });
            handles.push(handle);
        }

        let mut results: Vec<(usize, Value)> = Vec::with_capacity(total);
        for (idx, h) in handles.into_iter().enumerate() {
            match h.join() {
                Ok(pair) => results.push(pair),
                Err(_) => results.push((
                    idx,
                    Value::from_pairs(vec![
                        ("error", Value::String("batch worker thread panicked".to_string())),
                    ]),
                )),
            }
        }
        results.sort_by_key(|(i, _)| *i);
        results.into_iter().map(|(_, v)| v).collect()
    }

    fn convert_and_publish(
        self: &Arc<Self>,
        path: &str,
        session_id: &str,
        output: Result<OutputPlan, String>,
        max_analysis_seconds: i64,
    ) -> Result<(String, u64, u64), String> {
        let _lifecycle = self.lifecycle.read().expect("lifecycle poisoned");
        if self.shutting_down.is_cancelled() {
            return Err("Coordinator is shutting down".to_string());
        }
        let staged = output?.stage()?;
        let result = self.convert_single(path, session_id, &staged, max_analysis_seconds);
        let closed = self.close_session_inner(session_id);
        let (funcs, segs) = result?;
        closed?;
        staged.publish().map(|p| (p, funcs, segs))
    }

    fn convert_single(
        &self,
        path: &str,
        session_id: &str,
        output: &StagedOutput,
        max_analysis_seconds: i64,
    ) -> Result<(u64, u64), String> {
        self.open_inner(path, session_id)?;
        let wait_params = Value::from_pairs(vec![("max_seconds", Value::Int(max_analysis_seconds))]);
        let wait_res = self.route(session_id, "wait_analysis", wait_params)?;
        if !wait_res.get("done").and_then(Value::as_bool).unwrap_or(false) {
            return Err(format!("Analysis timed out after {max_analysis_seconds}s"));
        }
        let save_params = Value::from_pairs(vec![("output_path", Value::String(output.worker_path()))]);
        let save_res = self.route(session_id, "save_idb", save_params)?;
        if !save_res.get("success").and_then(Value::as_bool).unwrap_or(false) {
            let detail = save_res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("worker did not report a reason");
            return Err(format!("save_idb failed for {path}: {detail}"));
        }
        let funcs = wait_res.get("functions").and_then(Value::as_u64).unwrap_or(0);
        let segs = wait_res.get("segments").and_then(Value::as_u64).unwrap_or(0);
        Ok((funcs, segs))
    }
}
