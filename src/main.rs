//! ida-hive v3.0.0 — zero-Cargo, zero-third-party Rust std MCP coordinator.

mod batch;
mod coordinator;
mod json;
mod mcp;
mod paths;
mod protocol;
mod schema;
mod slot;
mod sync_util;
mod sys;
mod tools;

use std::sync::Arc;
use std::time::Duration;

use coordinator::{Coordinator, CoordinatorConfig};
use tools::IdaMcpServer;

pub const VERSION: &str = "3.0.0";

fn main() {
    sys::init_logging();
    log_info!("ida-hive v{VERSION} (pure std Rust, zero Cargo)");

    let worker_exe = std::env::var("IDA_MCP_WORKER_EXE")
        .unwrap_or_else(|_| "ida_mcp_worker".to_string());
    let max_slots: usize = std::env::var("IDA_MCP_MAX_SLOTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(100);
    let open_timeout_secs: u64 = std::env::var("IDA_MCP_OPEN_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(600);

    let config = CoordinatorConfig {
        worker_exe,
        max_slots,
        open_timeout: Duration::from_secs(open_timeout_secs),
    };
    log_info!("Starting coordinator max_slots={} worker={}", config.max_slots, config.worker_exe);

    let coordinator = Arc::new(Coordinator::new(config));
    let cancel = coordinator.shutdown_token();

    if let Err(e) = sys::install_signal_handler(Arc::clone(&cancel)) {
        log_warn!("Signal handler unavailable: {e}");
    }

    // Dedicated shutdown thread wakes immediately on SIGTERM/SIGINT/Ctrl-C even
    // while the main thread is blocked reading stdin.
    {
        let cancel_bg = Arc::clone(&cancel);
        let coord_bg = Arc::clone(&coordinator);
        let _ = std::thread::Builder::new()
            .name("ih-shutdown".to_string())
            .spawn(move || {
                cancel_bg.wait();
                log_info!("Received termination signal, shutting down workers");
                coord_bg.shutdown();
                std::process::exit(0);
            });
    }

    let server = Arc::new(IdaMcpServer::new(Arc::clone(&coordinator)));
    mcp::serve_stdio(server, cancel, VERSION);
    coordinator.shutdown();
}
