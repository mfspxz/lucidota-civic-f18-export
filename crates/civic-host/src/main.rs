//! `civic-host` — the hosted deployment binary.
//!
//! Usage: `civic-host <config.json>`
//!
//! The configuration file IS the deployment: bind address,
//! credentials, identity bindings to provision, host routes,
//! bootstrap grants. An unreadable or invalid configuration
//! exits non-zero before any socket opens — a hosted Civic OS
//! with broken auth material does not exist in a degraded
//! form (F-02). The store is the in-memory adapter in this
//! phase; the append-log local deployment is Phase 9.

use civic_host::{Host, HostConfig};
use civic_store::MemoryStore;
use std::net::TcpListener;
use std::sync::Arc;

fn main() {
    let path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: civic-host <config.json>");
            std::process::exit(2);
        }
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("civic-host: cannot read config {path}: {e}");
            std::process::exit(2);
        }
    };
    let config: HostConfig = match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("civic-host: invalid config {path}: {e}");
            std::process::exit(2);
        }
    };
    let bind_addr = config.bind_addr.clone();
    let host = match Host::start(MemoryStore::new(), config) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("civic-host: refusing to start: {e:?}");
            std::process::exit(2);
        }
    };
    let listener = match TcpListener::bind(&bind_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("civic-host: cannot bind {bind_addr}: {e}");
            std::process::exit(2);
        }
    };
    println!("civic-host listening on {bind_addr}");
    if let Err(e) = Arc::new(host).serve(listener) {
        eprintln!("civic-host: serve failed: {e}");
        std::process::exit(1);
    }
}
