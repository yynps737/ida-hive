//! MCP tool dispatcher mapping validated tool calls to coordinator/worker operations.

use std::sync::Arc;

use crate::coordinator::Coordinator;
use crate::json::Value;
use crate::schema::{build_tools_list_json, find_tool, validate_args};
use crate::sync_util::uuid_v4;

pub struct IdaMcpServer {
    coordinator: Arc<Coordinator>,
}

impl IdaMcpServer {
    pub fn new(coordinator: Arc<Coordinator>) -> Self {
        Self { coordinator }
    }

    pub fn tools_list_payload(&self) -> String {
        build_tools_list_json()
    }

    pub fn call_tool(&self, name: &str, mut args: Value) -> Result<Value, String> {
        let spec = find_tool(name).ok_or_else(|| format!("Unknown tool: {name}"))?;
        validate_args(spec, &args)?;

        match name {
            "open_file" => {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing 'path'".to_string())?
                    .to_string();
                let session_id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(uuid_v4, str::to_string);
                let slot = self.coordinator.open(&path, &session_id)?;
                let mut info = slot
                    .ready_data
                    .lock()
                    .expect("ready_data lock poisoned")
                    .clone()
                    .unwrap_or(Value::Null);
                if info.is_object() {
                    info.remove("analyzing");
                }
                Ok(Value::from_pairs(vec![
                    ("session_id", Value::String(session_id)),
                    ("slot_id", Value::String(slot.id.clone())),
                    ("path", Value::String(slot.path.clone())),
                    ("info", info),
                ]))
            }
            "close_session" => {
                let session_id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing 'session_id'".to_string())?;
                self.coordinator.close_session(session_id)?;
                Ok(Value::from_pairs(vec![
                    ("session_id", Value::String(session_id.to_string())),
                    ("closed", Value::Bool(true)),
                ]))
            }
            "list_instances" => {
                let slots = self.coordinator.list_slots();
                Ok(Value::from_pairs(vec![
                    ("count", Value::Uint(slots.len() as u64)),
                    ("max_slots", Value::Uint(self.coordinator.max_slots() as u64)),
                    ("instances", Value::Array(slots)),
                ]))
            }
            "batch_convert" => {
                let paths: Vec<String> = args
                    .get("paths")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "Missing 'paths' array".to_string())?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                let output_dir = args
                    .get("output_dir")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let concurrency = args
                    .get("concurrency")
                    .and_then(Value::as_i64)
                    .unwrap_or(4)
                    .clamp(1, self.coordinator.max_slots().max(1) as i64) as usize;
                let max_analysis_seconds = args
                    .get("max_analysis_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(600)
                    .clamp(1, 3600);
                let results = self
                    .coordinator
                    .batch_convert(paths, output_dir, concurrency, max_analysis_seconds);
                let succeeded = results
                    .iter()
                    .filter(|r| r.get("i64_path").is_some_and(|v| !v.is_null()))
                    .count();
                let failed = results.len() - succeeded;
                Ok(Value::from_pairs(vec![
                    ("total", Value::Uint(results.len() as u64)),
                    ("succeeded", Value::Uint(succeeded as u64)),
                    ("failed", Value::Uint(failed as u64)),
                    ("results", Value::Array(results)),
                ]))
            }
            "server_health" => {
                let slots = self.coordinator.list_slots();
                let alive = slots
                    .iter()
                    .filter(|s| s.get("alive").and_then(Value::as_bool).unwrap_or(false))
                    .count();
                Ok(Value::from_pairs(vec![
                    ("status", Value::String("ok".to_string())),
                    ("version", Value::String(crate::VERSION.to_string())),
                    ("total_slots", Value::Uint(slots.len() as u64)),
                    ("alive_slots", Value::Uint(alive as u64)),
                    ("max_slots", Value::Uint(self.coordinator.max_slots() as u64)),
                ]))
            }
            _ => {
                // Strict validation for composite tools before forwarding.
                if name == "set_type" {
                    let has_single = args.get("ea").is_some_and(|v| !v.is_null())
                        && args.get("type").is_some_and(|v| !v.is_null());
                    let has_batch = args.get("items").is_some_and(|v| !v.is_null());
                    if !has_single && !has_batch {
                        return Err("set_type requires either ('ea' and 'type') or 'items'".to_string());
                    }
                    if let Some(items) = args.get("items").and_then(Value::as_array) {
                        for (i, it) in items.iter().enumerate() {
                            if it.get("ea").is_none_or(Value::is_null)
                                || it.get("type").and_then(Value::as_str).is_none()
                            {
                                return Err(format!("set_type items[{i}] requires 'ea' and string 'type'"));
                            }
                        }
                    }
                } else if name == "enum_upsert" {
                    let members = args
                        .get("members")
                        .and_then(Value::as_array)
                        .ok_or_else(|| "enum_upsert requires 'members' array".to_string())?;
                    for (i, m) in members.iter().enumerate() {
                        if m.get("name").and_then(Value::as_str).is_none()
                            || m.get("value").and_then(Value::as_i64).is_none()
                        {
                            return Err(format!("enum_upsert members[{i}] requires string 'name' and integer 'value'"));
                        }
                    }
                } else if name == "get_bytes" {
                    let sz = args.get("size").and_then(Value::as_i64).unwrap_or(-1);
                    if !(0..=0x10000).contains(&sz) {
                        return Err("get_bytes 'size' must be between 0 and 65536".to_string());
                    }
                }

                if !spec.session {
                    return Err(format!("Internal routing error: {name} is not a session tool"));
                }

                let session_id = match args.remove("session_id").and_then(|v| match v {
                    Value::String(s) => Some(s),
                    _ => None,
                }) {
                    Some(s) => s,
                    None => return Err(format!("Missing 'session_id' for {name}")),
                };

                self.coordinator.route(&session_id, name, args)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::CoordinatorConfig;
    use crate::json;
    use crate::schema::TOOLS;

    #[test]
    fn schema_is_compact_and_unique() {
        let mut names = std::collections::HashSet::new();
        for t in TOOLS {
            assert!(names.insert(t.name), "duplicate tool: {}", t.name);
        }
        let payload = build_tools_list_json();
        assert!(payload.len() < 35_000, "tools/list too large: {} bytes", payload.len());
        let parsed = json::parse(&payload).expect("tools/list must be valid JSON");
        assert_eq!(parsed.get("tools").and_then(Value::as_array).unwrap().len(), TOOLS.len());
    }

    #[test]
    fn rejects_malformed_enum_and_set_type_arrays() {
        let coord = Arc::new(Coordinator::new(CoordinatorConfig::default()));
        let srv = IdaMcpServer::new(coord);
        let bad_enum = json::parse(r#"{"session_id":"s","name":"E","members":"not-an-array"}"#).unwrap();
        assert!(srv.call_tool("enum_upsert", bad_enum).is_err());

        let bad_enum2 = json::parse(r#"{"session_id":"s","name":"E","members":[{"name":"A"}]}"#).unwrap();
        assert!(srv.call_tool("enum_upsert", bad_enum2).is_err());

        let bad_st = json::parse(r#"{"session_id":"s"}"#).unwrap();
        assert!(srv.call_tool("set_type", bad_st).is_err());
    }
}
