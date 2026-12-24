use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use anyhow::{anyhow, Result};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use tokio::time::Duration;
use tracing::{info, warn};

use crate::slot::Slot;
use crate::batch::{plan_outputs, OutputPlan, StagedOutput};
use crate::paths::worker_path;

#[derive(Default)]
struct KeyedLocks(Mutex<HashMap<String, Arc<Mutex<()>>>>);

impl KeyedLocks {
    async fn get(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.0.lock().await;
        map.retain(|_, v| Arc::strong_count(v) > 1);
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

pub struct CoordinatorConfig {
    pub worker_exe: String,
    pub max_slots: usize,
    /// Bounds worker startup. Opening a raw binary blocks until IDA's initial
    /// auto-analysis finishes, so this is sized to fail only hung workers.
    pub open_timeout: Duration,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            worker_exe: "ida_mcp_worker".to_string(),
            max_slots: 100,
            open_timeout: Duration::from_mins(10),
        }
    }
}

pub struct Coordinator {
    config: CoordinatorConfig,
    /// Session id → slot. Several sessions may share one slot.
    sessions: RwLock<HashMap<String, Arc<Slot>>>,
    slots: RwLock<Vec<Arc<Slot>>>,
    /// Keyed by canonical path, so opens of the same binary serialize into one
    /// worker while opens of different binaries stay parallel. A global lock would
    /// stall the whole pool behind one large binary's analysis.
    path_locks: KeyedLocks,
    /// Always acquired before a path lock, including in `close_session`. The
    /// session's check, startup and publication form one operation.
    session_locks: KeyedLocks,
    /// Shutdown cancels in-flight opens before taking exclusive lifecycle access,
    /// so even a worker hung during startup is cleaned without waiting ten minutes.
    lifecycle: RwLock<()>,
    shutting_down: watch::Sender<bool>,
    /// One permit per slot, taken before a worker is spawned and released when it is
    /// stopped or dropped. Counting `slots` instead would leave a window between the check and
    /// the push — `start()` is slow, so concurrent opens of *different* paths would all
    /// see room and overshoot `max_slots` together.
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
            shutting_down: watch::channel(false).0,
            capacity,
        }
    }

    /// The same cap `open()` enforces.
    pub const fn max_slots(&self) -> usize {
        self.config.max_slots
    }

    /// Returns the session's slot, an existing slot for the path, or a new one.
    pub async fn open(&self, path: &str, session_id: &str) -> Result<Arc<Slot>> {
        let _lifecycle = self.lifecycle.read().await;
        let mut shutdown = self.shutting_down.subscribe();
        if *shutdown.borrow() {
            return Err(anyhow!("Coordinator is shutting down"));
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(anyhow!("Coordinator is shutting down")),
            result = self.open_inner(path, session_id) => result,
        }
    }

    async fn open_inner(&self, path: &str, session_id: &str) -> Result<Arc<Slot>> {
        let slock = self.session_locks.get(session_id).await;
        let _sguard = slock.lock().await;
        // Collapses relative paths, "./x" and symlinks onto one worker, and hands
        // the worker an absolute path to save against. An unresolvable path is
        // passed through so the worker reports the real open error.
        let canonical = std::fs::canonicalize(path)
            .map_or_else(|_| worker_path(Path::new(path)), |path| worker_path(&path));
        let path = canonical.as_str();

        let plock = self.path_locks.get(path).await;
        let _pguard = plock.lock().await;

        // Self-terminated workers are reaped here and in close_session only. Left
        // in place they hold a slot against max_slots forever; dropping the last
        // Arc also runs Slot::drop, which removes the private temp dir.
        {
            let mut slots = self.slots.write().await;
            let mut dead_ids: Vec<String> = Vec::new();
            for s in slots.iter() {
                if !s.is_alive().await {
                    dead_ids.push(s.id.clone());
                }
            }
            if !dead_ids.is_empty() {
                self.sessions.write().await.retain(|_, s| !dead_ids.contains(&s.id));
                slots.retain(|s| !dead_ids.contains(&s.id));
                info!(pruned = dead_ids.len(), "Pruned dead worker slots");
            }
        }

        // A session id reused for a different file fails loudly rather than
        // returning the wrong binary.
        {
            let sessions = self.sessions.read().await;
            if let Some(slot) = sessions.get(session_id) {
                if slot.is_alive().await {
                    if slot.path == path {
                        return Ok(Arc::clone(slot));
                    }
                    return Err(anyhow!(
                        "Session '{}' already has a different binary open ({}). \
                         Use a new session id or close_session first.",
                        session_id, slot.path
                    ));
                }
            }
        }

        // Sessions share one worker per path; the database it holds is mutable and
        // therefore visible to all of them.
        {
            let slots = self.slots.read().await;
            for slot in slots.iter() {
                if slot.path == path && slot.is_alive().await {
                    self.sessions.write().await.insert(session_id.to_string(), Arc::clone(slot));
                    return Ok(Arc::clone(slot));
                }
            }
        }

        // Taken before the spawn and moved into the slot, so the seat is held for the
        // worker's whole life and returned by stop() or Slot::drop.
        let permit = match Arc::clone(&self.capacity).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                return Err(anyhow!(
                    "Max slots ({}) reached. Close a session first.",
                    self.config.max_slots
                ))
            }
        };

        let slot_id = uuid::Uuid::new_v4().to_string();
        let slot = Arc::new(Slot::new(slot_id.clone(), path.to_string()));

        slot.start(&self.config.worker_exe, self.config.open_timeout).await?;
        slot.hold_permit(permit).await;

        // Publish both registries without an await between their mutations. A
        // cancelled open can therefore never leave a slot without a session.
        {
            let mut slots = self.slots.write().await;
            let mut sessions = self.sessions.write().await;
            slots.push(Arc::clone(&slot));
            sessions.insert(session_id.to_string(), Arc::clone(&slot));
        }

        info!(slot = %slot_id, path = %path, session = %session_id, "New slot created");

        Ok(slot)
    }

    /// Dispatches to the session's slot.
    pub async fn route(&self, session_id: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        // The read guard must not span the command await. tokio's RwLock is
        // write-preferring, so one in-flight wait_analysis (~610s) would block every
        // open/route/close behind it. The slot is refcounted and outlives the guard.
        let slot = {
            let sessions = self.sessions.read().await;
            sessions.get(session_id).cloned()
        }
        .ok_or_else(|| anyhow!("No active session: {session_id}. Use open_file first."))?;

        if !slot.is_alive().await {
            return Err(anyhow!("Worker for session {session_id} has died"));
        }

        let timeout = match method {
            // Clears the worker's own bound by 10s so it reports the timeout first.
            "wait_analysis" => {
                // Clamped into range first, so the conversion cannot lose a value.
                // Ceiling matches IDA_MCP_OPEN_TIMEOUT's: the README's own numbers
                // (a 198 MB binary taking ~1100 s to analyze) exceed 600 s, so a
                // tighter clamp here would time batch_convert out on exactly the
                // large inputs the tool exists for.
                let max_sec = params.get("max_seconds")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(300)
                    .clamp(0, 3600)
                    .unsigned_abs();
                Duration::from_secs(max_sec + 10)
            }
            "decompile" | "decompile_recursive" | "analyze_batch" | "microcode" | "microcode_stats" => {
                // Honor per-request Hex-Rays decompiler timeouts with 30s headroom,
                // keeping at least the standard 5-minute floor and 3610s ceiling.
                let secs = params.get("timeout_ms")
                    .and_then(serde_json::Value::as_i64)
                    .map_or(300, |ms| ms.clamp(0, 3_600_000).unsigned_abs() / 1000 + 30);
                Duration::from_secs(secs.clamp(300, 3610))
            }
            // Only bounds stuck-but-alive workers; a dead one surfaces at once via
            // stdout close.
            _ => Duration::from_mins(5),
        };

        slot.send_command_with_timeout(method, params, timeout).await
    }

    /// Reports every slot from cached state, without querying any worker.
    pub async fn list_slots(&self) -> Vec<SlotInfo> {
        let slots = self.slots.read().await;
        let mut infos = Vec::new();

        for slot in slots.iter() {
            let alive = slot.is_alive().await;
            // `ready_data` is the open-time snapshot and is never refreshed, so its
            // `analyzing` flag stays true even once analysis has finished. The rest
            // of the snapshot is immutable and survives.
            let mut ready = slot.ready_data.lock().await.clone();
            if let Some(serde_json::Value::Object(map)) = ready.as_mut() {
                map.remove("analyzing");
            }
            infos.push(SlotInfo {
                id: slot.id.clone(),
                path: slot.path.clone(),
                alive,
                info: ready,
            });
        }

        infos
    }

    /// Unmaps the session, stopping its worker only once nothing else references it.
    pub async fn close_session(&self, session_id: &str) -> Result<()> {
        let _lifecycle = self.lifecycle.read().await;
        self.close_session_inner(session_id).await
    }

    async fn close_session_inner(&self, session_id: &str) -> Result<()> {
        let slock = self.session_locks.get(session_id).await;
        let _sguard = slock.lock().await;
        let slot = self.sessions.read().await.get(session_id).cloned();
        let Some(slot) = slot else { return Ok(()); };
        // A different session may be attaching to this same worker. Hold its path
        // lock through the last-reference check and stop, so it cannot attach to
        // a worker selected for teardown.
        let plock = self.path_locks.get(&slot.path).await;
        let _pguard = plock.lock().await;
        let slot_to_stop = {
            let mut sessions = self.sessions.write().await;
            match sessions.remove(session_id) {
                Some(s) if !sessions.values().any(|o| o.id == s.id) => Some(s),
                _ => None,
            }
        };

        if let Some(slot) = slot_to_stop {
            slot.stop().await?;

            let mut slots = self.slots.write().await;
            slots.retain(|s| s.id != slot.id);
        }

        Ok(())
    }

    /// Stops every worker and removes its database directory.
    ///
    /// A worker's directory is removed by `Slot::drop`, which a signal never reaches:
    /// the default disposition for SIGTERM terminates the process without unwinding.
    /// Since an MCP client stops its servers with a signal, every restart would
    /// otherwise strand a database — gigabytes of it for a large binary, on a `/tmp`
    /// that is a RAM disk on most systems.
    pub async fn shutdown(&self) {
        self.shutting_down.send_replace(true);
        let _lifecycle = self.lifecycle.write().await;
        let slots = {
            let mut guard = self.slots.write().await;
            self.sessions.write().await.clear();
            std::mem::take(&mut *guard)
        };

        for slot in &slots {
            if let Err(e) = slot.stop().await {
                warn!(slot = %slot.id, error = %e, "worker did not stop cleanly");
            }
        }
    }

    /// Converts each binary to .i64 under a `concurrency` cap. Results come back in
    /// input order; a per-file failure is reported in its entry, not raised.
    pub async fn batch_convert(
        self: &Arc<Self>,
        paths: Vec<String>,
        output_dir: Option<String>,
        concurrency: usize,
        max_analysis_seconds: i64,
    ) -> Vec<ConvertResult> {
        let total = paths.len();
        info!(total, concurrency, "Starting batch convert");

        let semaphore = Arc::new(Semaphore::new(concurrency));
        let outputs = plan_outputs(&paths, output_dir.as_deref());

        let mut handles = Vec::with_capacity(total);

        for (idx, (path, output)) in paths.into_iter().zip(outputs).enumerate() {
            let sem = Arc::clone(&semaphore);
            let coord = Arc::clone(self);
            let source = path.clone();

            let handle = tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();

                let session_id = format!("__batch_{}_{}", idx, uuid::Uuid::new_v4());
                let start = std::time::Instant::now();

                let result = coord.convert_and_publish(
                    &path, &session_id, output, max_analysis_seconds,
                ).await;

                let elapsed = start.elapsed().as_secs_f64();

                let convert_result = match result {
                    Ok((i64_path, func_count, seg_count)) => {
                        info!(idx, path = %path, funcs = func_count, elapsed, "Converted");
                        ConvertResult {
                            source: path,
                            i64_path: Some(i64_path),
                            functions: Some(func_count),
                            segments: Some(seg_count),
                            elapsed,
                            error: None,
                        }
                    }
                    Err(e) => {
                        warn!(idx, path = %path, error = %e, "Convert failed");
                        ConvertResult::failed(path, elapsed, e)
                    }
                };

                (idx, convert_result)
            });

            handles.push((idx, source, handle));
        }

        // Tasks finish out of order, so the index carried through restores it.
        let mut collected: Vec<(usize, ConvertResult)> = Vec::with_capacity(total);
        for (idx, source, handle) in handles {
            let pair = match handle.await {
                Ok(pair) => pair,
                Err(e) => (idx, ConvertResult::failed(source, 0.0, e)),
            };
            collected.push(pair);
        }
        collected.sort_by_key(|(idx, _)| *idx);
        collected.into_iter().map(|(_, r)| r).collect()
    }

    async fn convert_and_publish(
        self: &Arc<Self>,
        path: &str,
        session_id: &str,
        output: Result<OutputPlan>,
        max_analysis_seconds: i64,
    ) -> Result<(String, u64, u64)> {
        // Keep staging cleanup within shutdown's lifecycle barrier too. The watch
        // cancels a blocked conversion before shutdown waits for this guard.
        let _lifecycle = self.lifecycle.read().await;
        let mut shutdown = self.shutting_down.subscribe();
        if *shutdown.borrow() {
            return Err(anyhow!("Coordinator is shutting down"));
        }
        let convert = async {
            let staged = output?.stage()?;
            let result = Self::convert_single(self, path, session_id, &staged, max_analysis_seconds).await;
            // Close on success and failure before releasing staging. Publication
            // only happens after a confirmed save and never replaces an output.
            let closed = self.close_session_inner(session_id).await;
            let (functions, segments) = result?;
            closed?;
            staged.publish().map(|path| (path, functions, segments))
        };
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(anyhow!("Coordinator is shutting down")),
            result = convert => result,
        }
    }

    /// open → `wait_analysis` → `save_idb`, under the batch lifecycle guard.
    async fn convert_single(
        coord: &Arc<Self>,
        path: &str,
        session_id: &str,
        output: &StagedOutput,
        max_analysis_seconds: i64,
    ) -> Result<(u64, u64)> {
        coord.open_inner(path, session_id).await?;

        let wait_params = serde_json::json!({"max_seconds": max_analysis_seconds});
        let wait_result = coord.route(session_id, "wait_analysis", wait_params).await?;

        let done = wait_result.get("done").and_then(serde_json::Value::as_bool).unwrap_or(false);
        if !done {
            return Err(anyhow!("Analysis timed out after {max_analysis_seconds}s"));
        }

        let save_params = serde_json::json!({"output_path": output.worker_path()});
        let save_result = coord.route(session_id, "save_idb", save_params).await?;

        let success = save_result.get("success").and_then(serde_json::Value::as_bool).unwrap_or(false);
        if !success {
            let detail = save_result.get("error").and_then(serde_json::Value::as_str)
                .unwrap_or("worker did not report a reason");
            return Err(anyhow!("save_idb failed for {path}: {detail}"));
        }

        let func_count = wait_result.get("functions").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let seg_count = wait_result.get("segments").and_then(serde_json::Value::as_u64).unwrap_or(0);

        Ok((func_count, seg_count))
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConvertResult {
    pub source: String,
    pub i64_path: Option<String>,
    pub functions: Option<u64>,
    pub segments: Option<u64>,
    pub elapsed: f64,
    pub error: Option<String>,
}

impl ConvertResult {
    fn failed(source: String, elapsed: f64, error: impl std::fmt::Display) -> Self {
        Self { source, i64_path: None, functions: None, segments: None, elapsed, error: Some(error.to_string()) }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct SlotInfo {
    pub id: String,
    pub path: String,
    pub alive: bool,
    pub info: Option<serde_json::Value>,
}
