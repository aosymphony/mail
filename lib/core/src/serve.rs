//! THE DAEMON (`aoex mail serve`, the unit ao-mail): the submission
//! listeners, the delivery worker, the health listener and the state file.
//! The queue is the only state that matters: a stop at any moment loses
//! nothing the listener said 250 to; a start delivers what is due.

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;

use crate::config::{Delivery, Paths, Settings};
use crate::deliver::Deliverer;
use crate::queue::Store;
use crate::smtp_server::{self, Ctx};

/// How often the worker looks at the queue when nothing woke it.
pub const TICK: Duration = Duration::from_secs(30);

/// Runs the relay until the process ends. Err = it could not start (a
/// listener's address taken, the delivery file broken, the data directory
/// not writable).
pub fn run(paths: Paths, settings: Settings) -> Result<(), String> {
    crate::audit::LOG.store(true, std::sync::atomic::Ordering::Relaxed);
    let d = Delivery::load(&settings.config_file)?;
    for dir in [paths.queue_dir(), paths.failed_dir()] {
        crate::queue::write_atomic(&dir.join(".probe"), b"", 0o600).map_err(|e| format!("{}: {e}", dir.display()))?;
        let _ = std::fs::remove_file(dir.join(".probe"));
    }
    let mut listeners = Vec::new();
    for a in &settings.listen {
        listeners.push(TcpListener::bind(a).map_err(|e| format!("mail.submit.listen {a}: {e}"))?);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let ctx = Arc::new(Ctx { settings: settings.clone(), store: Store::new(&paths), audit: paths.audit_file(), wake: Mutex::new(tx), sessions: AtomicUsize::new(0) });
    let bound: Vec<String> = listeners.iter().filter_map(|l| l.local_addr().ok().map(|a| a.to_string())).collect();
    for l in listeners {
        let c = ctx.clone();
        std::thread::spawn(move || smtp_server::serve(l, c));
    }
    crate::health::start(&settings, crate::health::registry(settings.clone(), Store::new(&paths)), Store::new(&paths));
    let line = json!({"at": crate::audit::now(), "action": "started", "listen": bound, "mode": d.mode.word(), "pid": std::process::id()});
    crate::audit::log(&line);
    let _ = crate::audit::append(&paths.audit_file(), &line);
    let state = paths.state_file();
    let base = json!({"started": crate::audit::now(), "pid": std::process::id(), "listen": bound, "health": settings.health_listen});
    let _ = crate::queue::write_atomic(&state, serde_json::to_vec_pretty(&base).unwrap_or_default().as_slice(), 0o640);
    let worker = Arc::new(Deliverer::new(paths.clone(), settings));
    let stop = Arc::new(AtomicBool::new(false));
    {
        // the state file follows the last delivery
        let w = worker.clone();
        let base = base.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(5));
            let mut s = base.clone();
            s["last"] = w.last.lock().map(|l| l.clone()).unwrap_or_default().unwrap_or(serde_json::Value::Null);
            let _ = crate::queue::write_atomic(&state, serde_json::to_vec_pretty(&s).unwrap_or_default().as_slice(), 0o640);
        });
    }
    worker.run(rx, &stop, TICK);
    Ok(())
}
