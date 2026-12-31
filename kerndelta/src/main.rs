mod ai_api;
mod daemon;
mod doctor;
mod report;
mod storage;
mod timeline;
mod web;

use daemon::{run_daemon, DaemonConfig};
use doctor::{print_doctor_text, run_doctor, DoctorConfig};
use report::write_reports;
use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use timeline::{DaemonStats, SnapshotPayload};
use web::run_serve;

const DEFAULT_SOCK: &str = "/run/kerndelta.sock";
const DEFAULT_WINDOW: u64 = 900;
const DEFAULT_MAX_EVENTS: usize = 200_000;

fn default_ebpf_path() -> String {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p: PathBuf = dir.join("kerndelta-ebpf");
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    "kerndelta-ebpf".to_owned()
}

fn send_ipc(sock: &str, msg: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(sock).map_err(|e| format!("connect {sock}: {e}"))?;
    s.write_all(msg.as_bytes())
        .map_err(|e| format!("write ipc: {e}"))?;
    s.write_all(b"\n").map_err(|e| format!("write nl: {e}"))?;
    s.flush().map_err(|e| format!("flush ipc: {e}"))?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)
        .map_err(|e| format!("read ipc: {e}"))?;
    Ok(buf)
}

fn parse_window(s: &str) -> Result<u64, String> {
    if let Some(m) = s.strip_suffix('m') {
        m.parse::<u64>()
            .map(|v| v * 60)
            .map_err(|_| format!("invalid window: {s}"))
    } else if let Some(sec) = s.strip_suffix('s') {
        sec.parse::<u64>()
            .map_err(|_| format!("invalid window: {s}"))
    } else if let Some(h) = s.strip_suffix('h') {
        h.parse::<u64>()
            .map(|v| v * 3600)
            .map_err(|_| format!("invalid window: {s}"))
    } else if let Some(d) = s.strip_suffix('d') {
        d.parse::<u64>()
            .map(|v| v * 86_400)
            .map_err(|_| format!("invalid window: {s}"))
    } else {
        s.parse::<u64>().map_err(|_| format!("invalid window: {s}"))
    }
}

fn usage() {
    eprintln!(
        "usage:
  kerndelta doctor [--ebpf PATH] [--socket PATH] [--http 0.0.0.0:18090] [--persist-dir PATH] [--json]
  kerndelta daemon [--ebpf PATH] [--socket PATH] [--http 0.0.0.0:18090] [--api-token TOKEN] [--pid-file PATH] [--window 15m] [--persist-dir PATH] [--warm-retain 24h] [--cold-retain 7d] [--max-disk-mb 512] [--max-events 200000] [--no-reads] [--all-reads] [--watch-log PATH]...
  kerndelta status [--socket PATH]
  kerndelta startup [--socket PATH]
  kerndelta dump [--socket PATH] [--last 15m] [--prefix PATH] [-o DIR]
  kerndelta serve [--socket PATH] [--listen 0.0.0.0:18090] [--last 15m]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        usage();
        std::process::exit(2);
    };

    let res = match cmd {
        "doctor" => {
            let mut ebpf_path = default_ebpf_path();
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut http_addr: Option<String> = None;
            let mut persist_dir: Option<String> = None;
            let mut json_out = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--ebpf" if i + 1 < args.len() => {
                        ebpf_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--socket" if i + 1 < args.len() => {
                        socket_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--http" if i + 1 < args.len() => {
                        http_addr = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--persist-dir" if i + 1 < args.len() => {
                        persist_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown option: {other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            let report = run_doctor(&DoctorConfig {
                ebpf_path,
                socket_path,
                http_addr,
                persist_dir,
            });
            if json_out {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_doctor_text(&report);
            }
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        "daemon" => {
            let mut ebpf_path = default_ebpf_path();
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut http_addr: Option<String> = None;
            let mut api_token: Option<String> = env::var("KERNDELTA_API_TOKEN")
                .ok()
                .filter(|s| !s.is_empty());
            let mut pid_file: Option<String> = None;
            let mut window_secs = DEFAULT_WINDOW;
            let mut max_events = DEFAULT_MAX_EVENTS;
            let mut trace_reads = true;
            let mut filter_lib_reads = true;
            let mut watch_logs = Vec::new();
            let mut persist_dir: Option<String> = None;
            let mut warm_retain_secs: u64 = 86_400;
            let mut cold_retain_secs: u64 = 604_800;
            let mut max_disk_mb: u64 = 512;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--ebpf" if i + 1 < args.len() => {
                        ebpf_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--socket" if i + 1 < args.len() => {
                        socket_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--http" if i + 1 < args.len() => {
                        http_addr = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--api-token" if i + 1 < args.len() => {
                        if args[i + 1].is_empty() {
                            eprintln!("--api-token cannot be empty");
                            std::process::exit(2);
                        }
                        api_token = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--pid-file" if i + 1 < args.len() => {
                        pid_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--window" if i + 1 < args.len() => {
                        match parse_window(&args[i + 1]) {
                            Ok(v) => window_secs = v,
                            Err(e) => {
                                eprintln!("{e}");
                                std::process::exit(2);
                            }
                        }
                        i += 2;
                    }
                    "--max-events" if i + 1 < args.len() => {
                        max_events = args[i + 1].parse().unwrap_or(DEFAULT_MAX_EVENTS);
                        i += 2;
                    }
                    "--no-reads" => {
                        trace_reads = false;
                        i += 1;
                    }
                    "--all-reads" => {
                        filter_lib_reads = false;
                        i += 1;
                    }
                    "--watch-log" if i + 1 < args.len() => {
                        watch_logs.push(args[i + 1].clone());
                        i += 2;
                    }
                    "--persist-dir" if i + 1 < args.len() => {
                        persist_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--warm-retain" if i + 1 < args.len() => {
                        warm_retain_secs = parse_window(&args[i + 1]).unwrap_or(86_400);
                        i += 2;
                    }
                    "--cold-retain" if i + 1 < args.len() => {
                        cold_retain_secs = parse_window(&args[i + 1]).unwrap_or(604_800);
                        i += 2;
                    }
                    "--max-disk-mb" if i + 1 < args.len() => {
                        max_disk_mb = args[i + 1].parse().unwrap_or(512);
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown option: {other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            run_daemon(DaemonConfig {
                ebpf_path,
                socket_path,
                http_addr,
                api_token,
                pid_file,
                window_secs,
                max_events,
                trace_reads,
                filter_lib_reads,
                watch_logs,
                persist_dir,
                warm_retain_secs,
                cold_retain_secs,
                max_disk_mb,
            })
        }
        "startup" => {
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--socket" && i + 1 < args.len() {
                    socket_path = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("unknown option: {}", args[i]);
                    std::process::exit(2);
                }
            }
            send_ipc(&socket_path, "STARTUP").and_then(|resp| {
                let val: serde_json::Value =
                    serde_json::from_str(resp.trim()).map_err(|e| format!("bad json: {e}"))?;
                println!("{}", serde_json::to_string_pretty(&val).unwrap());
                Ok(())
            })
        }
        "status" => {
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--socket" && i + 1 < args.len() {
                    socket_path = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("unknown option: {}", args[i]);
                    std::process::exit(2);
                }
            }
            send_ipc(&socket_path, "STATUS").and_then(|resp| {
                let st: DaemonStats =
                    serde_json::from_str(resp.trim()).map_err(|e| format!("bad json: {e}"))?;
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                Ok(())
            })
        }
        "dump" => {
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut window_secs = DEFAULT_WINDOW;
            let mut prefix = String::new();
            let mut out_dir = "./kerndelta-report".to_owned();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--socket" if i + 1 < args.len() => {
                        socket_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--last" if i + 1 < args.len() => {
                        match parse_window(&args[i + 1]) {
                            Ok(v) => window_secs = v,
                            Err(e) => {
                                eprintln!("{e}");
                                std::process::exit(2);
                            }
                        }
                        i += 2;
                    }
                    "--prefix" if i + 1 < args.len() => {
                        prefix = args[i + 1].clone();
                        i += 2;
                    }
                    "-o" | "--out" if i + 1 < args.len() => {
                        out_dir = args[i + 1].clone();
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown option: {other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            let msg = format!("DUMP\t{window_secs}\t{prefix}");
            send_ipc(&socket_path, &msg).and_then(|resp| {
                let snap: SnapshotPayload =
                    serde_json::from_str(resp.trim()).map_err(|e| format!("bad json: {e}"))?;
                write_reports(&snap, &out_dir)?;
                println!(
                    "snapshot exported to {out_dir} (procs={} file_events={} net_sessions={} log_deltas={} dropped={})",
                    snap.procs.len(),
                    snap.file_changes.len(),
                    snap.net_sessions.len(),
                    snap.log_deltas.len(),
                    snap.stats.kernel.ringbuf_dropped
                );
                Ok(())
            })
        }
        "serve" => {
            let mut socket_path = DEFAULT_SOCK.to_owned();
            let mut listen_addr = "0.0.0.0:18080".to_owned();
            let mut window_secs = DEFAULT_WINDOW;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--socket" if i + 1 < args.len() => {
                        socket_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--listen" if i + 1 < args.len() => {
                        listen_addr = args[i + 1].clone();
                        i += 2;
                    }
                    "--last" if i + 1 < args.len() => {
                        match parse_window(&args[i + 1]) {
                            Ok(v) => window_secs = v,
                            Err(e) => {
                                eprintln!("{e}");
                                std::process::exit(2);
                            }
                        }
                        i += 2;
                    }
                    other => {
                        eprintln!("unknown option: {other}");
                        usage();
                        std::process::exit(2);
                    }
                }
            }
            run_serve(socket_path, listen_addr, window_secs)
        }
        _ => {
            usage();
            std::process::exit(2);
        }
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
