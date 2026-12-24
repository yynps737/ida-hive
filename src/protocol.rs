//! Wire envelopes between the coordinator and worker (JSON Lines over stdio).

use crate::json::{self, Value};

pub struct WorkerRequest {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

impl WorkerRequest {
    pub fn to_json_line(&self) -> String {
        let mut obj = Vec::with_capacity(3);
        obj.push(("id".to_string(), Value::Uint(self.id)));
        obj.push(("method".to_string(), Value::String(self.method.clone())));
        obj.push(("params".to_string(), self.params.clone()));
        let mut s = Value::Object(obj).to_json_string();
        s.push('\n');
        s
    }
}

pub enum WorkerMessage {
    Response(WorkerResponse),
    Event(WorkerEvent),
}

pub struct WorkerResponse {
    pub id: u64,
    pub result: Option<Value>,
    pub error: Option<WorkerError>,
}

pub struct WorkerError {
    #[allow(dead_code)]
    pub code: i64,
    pub message: String,
}

pub struct WorkerEvent {
    pub event: String,
    pub data: Value,
}

impl WorkerMessage {
    pub fn parse_line(line: &str) -> Result<Self, String> {
        let mut v = json::parse(line).map_err(|e| e.to_string())?;
        if !v.is_object() {
            return Err("worker message must be a JSON object".to_string());
        }
        if v.get("id").is_some() {
            let id = v
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "response 'id' must be an unsigned integer".to_string())?;
            let error = if let Some(err_val) = v.remove("error") {
                if err_val.is_null() {
                    None
                } else {
                    let code = err_val.get("code").and_then(Value::as_i64).unwrap_or(-1);
                    let message = err_val
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown worker error")
                        .to_string();
                    Some(WorkerError { code, message })
                }
            } else {
                None
            };
            let result = v.remove("result");
            Ok(Self::Response(WorkerResponse { id, result, error }))
        } else if v.get("event").is_some() {
            let event = v
                .get("event")
                .and_then(Value::as_str)
                .ok_or_else(|| "event name must be a string".to_string())?
                .to_string();
            let data = v.remove("data").unwrap_or(Value::Null);
            Ok(Self::Event(WorkerEvent { event, data }))
        } else {
            Err("expected 'id' (response) or 'event' (event) field".to_string())
        }
    }
}
