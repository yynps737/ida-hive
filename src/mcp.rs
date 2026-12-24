//! Pure-std MCP JSON-RPC 2.0 stdio transport.

use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::json::{self, Value};
use crate::sync_util::{CancelToken, Semaphore};
use crate::tools::IdaMcpServer;
use crate::{log_debug, log_warn};

const SUPPORTED_VERSIONS: &[&str] = &["2026-07-28", "2025-11-25", "2024-11-05"];
const MAX_INFLIGHT_RPCS: usize = 256;

fn jsonrpc_result(id: Value, result: Value) -> String {
    Value::from_pairs(vec![
        ("jsonrpc", Value::String("2.0".to_string())),
        ("id", id),
        ("result", result),
    ])
    .to_json_string()
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> String {
    Value::from_pairs(vec![
        ("jsonrpc", Value::String("2.0".to_string())),
        ("id", id),
        (
            "error",
            Value::from_pairs(vec![
                ("code", Value::Int(code)),
                ("message", Value::String(message.into())),
            ]),
        ),
    ])
    .to_json_string()
}

fn write_line(out: &Arc<Mutex<io::BufWriter<io::Stdout>>>, line: &str) {
    let mut w = out.lock().expect("stdout lock poisoned");
    let _ = w.write_all(line.as_bytes());
    let _ = w.write_all(b"\n");
    let _ = w.flush();
}

fn negotiate_version(client_version: Option<&str>) -> &'static str {
    if let Some(cv) = client_version {
        for &v in SUPPORTED_VERSIONS {
            if v == cv {
                return v;
            }
        }
    }
    "2024-11-05"
}

fn format_tool_result(res: Result<Value, String>) -> Value {
    match res {
        Ok(val) => {
            let text = match val {
                Value::String(s) => s,
                other => other.to_json_string(),
            };
            Value::from_pairs(vec![
                (
                    "content",
                    Value::Array(vec![Value::from_pairs(vec![
                        ("type", Value::String("text".to_string())),
                        ("text", Value::String(text)),
                    ])]),
                ),
                ("isError", Value::Bool(false)),
            ])
        }
        Err(msg) => Value::from_pairs(vec![
            (
                "content",
                Value::Array(vec![Value::from_pairs(vec![
                    ("type", Value::String("text".to_string())),
                    ("text", Value::String(msg)),
                ])]),
            ),
            ("isError", Value::Bool(true)),
        ]),
    }
}

pub fn serve_stdio(server: Arc<IdaMcpServer>, cancel: Arc<CancelToken>, version: &str) {
    let out = Arc::new(Mutex::new(io::BufWriter::with_capacity(
        64 * 1024,
        io::stdout(),
    )));
    let rpc_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS));
    let active = Arc::new(AtomicUsize::new(0));
    let tools_list_json = Arc::new(server.tools_list_payload());
    let server_version = version.to_string();

    let stdin = io::stdin();
    let mut reader = BufReader::with_capacity(64 * 1024, stdin.lock());
    let mut line = String::new();

    loop {
        if cancel.is_cancelled() {
            break;
        }
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                log_debug!("MCP stdin EOF");
                break;
            }
            Ok(_) => {}
            Err(e) => {
                log_warn!("MCP stdin read error: {e}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req = match json::parse(trimmed) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                write_line(&out, &jsonrpc_error(Value::Null, -32600, "Invalid Request"));
                continue;
            }
            Err(e) => {
                write_line(
                    &out,
                    &jsonrpc_error(Value::Null, -32700, format!("Parse error: {e}")),
                );
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = match req.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                if let Some(id_val) = id {
                    write_line(&out, &jsonrpc_error(id_val, -32600, "Missing method"));
                }
                continue;
            }
        };

        // Notifications carry no id and expect no reply.
        let Some(id_val) = id else {
            log_debug!("MCP notification: {method}");
            continue;
        };

        let params = req.get("params").cloned().unwrap_or_else(Value::empty_obj);

        match method {
            "initialize" => {
                let pv = negotiate_version(params.get("protocolVersion").and_then(Value::as_str));
                let result = Value::from_pairs(vec![
                    ("protocolVersion", Value::String(pv.to_string())),
                    (
                        "capabilities",
                        Value::from_pairs(vec![("tools", Value::empty_obj())]),
                    ),
                    (
                        "serverInfo",
                        Value::from_pairs(vec![
                            ("name", Value::String("ida-hive".to_string())),
                            ("version", Value::String(server_version.clone())),
                        ]),
                    ),
                    (
                        "instructions",
                        Value::String(
                            "Multi-instance headless IDA Pro 9.5 MCP server (Rust + C11 + ASM). \
                             Call open_file first to get a session_id, then pass session_id to analysis tools. \
                             Call close_session when finished."
                                .to_string(),
                        ),
                    ),
                ]);
                write_line(&out, &jsonrpc_result(id_val, result));
            }
            "ping" => {
                write_line(&out, &jsonrpc_result(id_val, Value::empty_obj()));
            }
            "tools/list" => {
                let mut msg = String::with_capacity(tools_list_json.len() + 64);
                msg.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
                json::write_value(&id_val, &mut msg);
                msg.push_str(",\"result\":");
                msg.push_str(&tools_list_json);
                msg.push('}');
                write_line(&out, &msg);
            }
            "tools/call" => {
                let name = match params.get("name").and_then(Value::as_str) {
                    Some(n) => n.to_string(),
                    None => {
                        write_line(&out, &jsonrpc_error(id_val, -32602, "Missing tool name"));
                        continue;
                    }
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(Value::empty_obj);
                if !args.is_object() {
                    write_line(
                        &out,
                        &jsonrpc_error(id_val, -32602, "Tool arguments must be an object"),
                    );
                    continue;
                }
                let permit = rpc_sem.acquire_owned();
                active.fetch_add(1, Ordering::SeqCst);
                let srv = Arc::clone(&server);
                let out_c = Arc::clone(&out);
                let active_c = Arc::clone(&active);
                let id_for_thread = id_val.clone();
                let spawned = std::thread::Builder::new()
                    .name("ih-rpc".to_string())
                    .spawn(move || {
                        let res = srv.call_tool(&name, args);
                        let payload = format_tool_result(res);
                        write_line(&out_c, &jsonrpc_result(id_for_thread, payload));
                        active_c.fetch_sub(1, Ordering::SeqCst);
                        drop(permit);
                    });
                if let Err(e) = spawned {
                    active.fetch_sub(1, Ordering::SeqCst);
                    write_line(
                        &out,
                        &jsonrpc_error(id_val, -32603, format!("RPC dispatch failed: {e}")),
                    );
                }
            }
            other => {
                write_line(
                    &out,
                    &jsonrpc_error(id_val, -32601, format!("Method not found: {other}")),
                );
            }
        }
    }

    // Brief grace period for in-flight RPCs on clean EOF (skip on termination signal).
    if !cancel.is_cancelled() {
        let start = std::time::Instant::now();
        while active.load(Ordering::SeqCst) > 0
            && start.elapsed() < std::time::Duration::from_secs(5)
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
