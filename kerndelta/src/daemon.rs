use crate::storage::{disabled_storage_stats, unix_now_ms, StorageConfig, TieredStorage};
use crate::timeline::{boot_now_ns, KernelStats, TimelineStore};
use crate::web::{run_serve_with_source, SnapshotSource};
use aya::maps::{Array, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;
use serde::Serialize;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use kerndelta_common::{
    RawEvent, CFG_SELF_TGID, CFG_TRACE_READS, STAT_FILTERED_PSEUDOFS, STAT_FILTERED_READONLY,
    STAT_FILTERED_SELF, STAT_KERNEL_SEEN, STAT_MEM_SUBMITTED, STAT_NET_SUBMITTED,
    STAT_RINGBUF_DROPPED, STAT_RINGBUF_SUBMITTED,
};

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

#[derive(Clone, Debug, Serialize)]
pub struct StartupPhase {
    pub phase: String,
    pub status: String, // "ok" | "warn" | "error"
    pub elapsed_ms: f64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TracepointStatus {
    pub program: String,
    pub category: String,
    pub name: String,
    pub attached: bool,
    pub elapsed_ms: f64,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StartupReport {
    pub pid: u32,
    pub ready: bool,
    pub started_unix_ms: u64,
    pub ready_unix_ms: Option<u64>,
    pub total_startup_ms: f64,
    pub tracepoints_total: usize,
    pub tracepoints_attached: usize,
    pub checkpoint_restored: bool,
    pub http_addr: Option<String>,
    pub socket_path: String,
    pub pid_file: Option<String>,
    pub phases: Vec<StartupPhase>,
    pub tracepoints: Vec<TracepointStatus>,
}

impl StartupReport {
    fn new(socket_path: String, http_addr: Option<String>, pid_file: Option<String>) -> Self {
        Self {
            pid: std::process::id(),
            ready: false,
            started_unix_ms: unix_now_ms(),
            ready_unix_ms: None,
            total_startup_ms: 0.0,
            tracepoints_total: 0,
            tracepoints_attached: 0,
            checkpoint_restored: false,
            http_addr,
            socket_path,
            pid_file,
            phases: Vec::new(),
            tracepoints: Vec::new(),
        }
    }

    fn record_phase(&mut self, phase: &str, status: &str, t0: Instant, detail: String) {
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!("startup phase={phase} status={status} elapsed_ms={elapsed_ms:.2} {detail}");
        self.phases.push(StartupPhase {
            phase: phase.to_owned(),
            status: status.to_owned(),
            elapsed_ms,
            detail,
        });
    }
}

fn sd_notify(msg: &str) {
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock.is_empty() {
        return;
    }
    let Ok(dgram) = UnixDatagram::unbound() else {
        return;
    };
    if let Some(stripped) = sock.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;
            if let Ok(addr) = SocketAddr::from_abstract_name(stripped.as_bytes()) {
                let _ = dgram.send_to_addr(msg.as_bytes(), &addr);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = stripped;
    } else {
        let _ = dgram.send_to(msg.as_bytes(), sock);
    }
}

fn write_pid_file(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create pid parent: {e}"))?;
        }
    }
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, format!("{}\n", std::process::id()))
        .map_err(|e| format!("write pid file {tmp}: {e}"))?;
    fs::rename(&tmp, p).map_err(|e| format!("rename pid file {path}: {e}"))?;
    Ok(())
}

pub struct DaemonConfig {
    pub ebpf_path: String,
    pub socket_path: String,
    pub http_addr: Option<String>,
    pub api_token: Option<String>,
    pub pid_file: Option<String>,
    pub window_secs: u64,
    pub max_events: usize,
    pub trace_reads: bool,
    pub filter_lib_reads: bool,
    pub watch_logs: Vec<String>,
    pub persist_dir: Option<String>,
    pub warm_retain_secs: u64,
    pub cold_retain_secs: u64,
    pub max_disk_mb: u64,
}

fn raise_memlock() {
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) };
    if rc != 0 {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut cur) } == 0
            && cur.rlim_cur < cur.rlim_max
        {
            cur.rlim_cur = cur.rlim_max;
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &cur) };
        }
    }
}

fn read_kernel_stats(stats_map: &PerCpuArray<aya::maps::MapData, u64>) -> KernelStats {
    let sum_idx = |idx: u32| -> u64 {
        match stats_map.get(&idx, 0) {
            Ok(vals) => vals.iter().copied().sum(),
            Err(_) => 0,
        }
    };
    KernelStats {
        kernel_seen: sum_idx(STAT_KERNEL_SEEN),
        filtered_self: sum_idx(STAT_FILTERED_SELF),
        filtered_readonly: sum_idx(STAT_FILTERED_READONLY),
        filtered_pseudofs: sum_idx(STAT_FILTERED_PSEUDOFS),
        ringbuf_submitted: sum_idx(STAT_RINGBUF_SUBMITTED),
        ringbuf_dropped: sum_idx(STAT_RINGBUF_DROPPED),
        net_submitted: sum_idx(STAT_NET_SUBMITTED),
        mem_submitted: sum_idx(STAT_MEM_SUBMITTED),
    }
}

fn attach_tp(ebpf: &mut Ebpf, prog_name: &str, category: &str, name: &str) -> Result<(), String> {
    let prog_ref = ebpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("missing eBPF program {prog_name}"))?;
    let tp: &mut TracePoint = prog_ref
        .try_into()
        .map_err(|e| format!("{prog_name} not tracepoint: {e}"))?;
    tp.load()
        .map_err(|e| format!("load {prog_name} failed: {e}"))?;
    tp.attach(category, name)
        .map_err(|e| format!("attach {category}/{name} failed: {e}"))?;
    Ok(())
}

pub fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    let startup_start = Instant::now();
    let mut startup = StartupReport::new(
        cfg.socket_path.clone(),
        cfg.http_addr.clone(),
        cfg.pid_file.clone(),
    );

    let t = Instant::now();
    raise_memlock();
    startup.record_phase("rlimit_memlock", "ok", t, "set RLIMIT_MEMLOCK=unlimited".to_owned());

    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as usize);
        libc::signal(libc::SIGTERM, handle_signal as *const () as usize);
    }

    let t = Instant::now();
    let mut ebpf = match Ebpf::load_file(&cfg.ebpf_path) {
        Ok(e) => {
            startup.record_phase("ebpf_load", "ok", t, format!("loaded {}", cfg.ebpf_path));
            e
        }
        Err(e) => {
            let msg = format!("load eBPF {}: {e}", cfg.ebpf_path);
            startup.record_phase("ebpf_load", "error", t, msg.clone());
            return Err(msg);
        }
    };

    let t = Instant::now();
    {
        let mut config_map: Array<_, u32> =
            Array::try_from(ebpf.map_mut("CONFIG").ok_or("missing CONFIG map")?)
                .map_err(|e| format!("CONFIG map error: {e}"))?;
        config_map
            .set(CFG_SELF_TGID, &std::process::id(), 0)
            .map_err(|e| format!("set CFG_SELF_TGID failed: {e}"))?;
        config_map
            .set(
                CFG_TRACE_READS,
                &(if cfg.trace_reads { 1u32 } else { 0u32 }),
                0,
            )
            .map_err(|e| format!("set CFG_TRACE_READS failed: {e}"))?;
    }
    startup.record_phase(
        "config_maps",
        "ok",
        t,
        format!("self_tgid={} trace_reads={}", std::process::id(), cfg.trace_reads),
    );

    let tracepoints = [
        ("tp_sched_process_fork", "sched", "sched_process_fork"),
        ("tp_sys_enter_execve", "syscalls", "sys_enter_execve"),
        ("tp_sys_enter_execveat", "syscalls", "sys_enter_execveat"),
        ("tp_sched_process_exec", "sched", "sched_process_exec"),
        ("tp_sched_process_exit", "sched", "sched_process_exit"),
        ("tp_sys_enter_open", "syscalls", "sys_enter_open"),
        ("tp_sys_enter_openat", "syscalls", "sys_enter_openat"),
        ("tp_sys_enter_openat2", "syscalls", "sys_enter_openat2"),
        ("tp_sys_enter_unlink", "syscalls", "sys_enter_unlink"),
        ("tp_sys_enter_unlinkat", "syscalls", "sys_enter_unlinkat"),
        ("tp_sys_enter_rmdir", "syscalls", "sys_enter_rmdir"),
        ("tp_sys_enter_rename", "syscalls", "sys_enter_rename"),
        ("tp_sys_enter_renameat", "syscalls", "sys_enter_renameat"),
        ("tp_sys_enter_renameat2", "syscalls", "sys_enter_renameat2"),
        ("tp_inet_sock_set_state", "sock", "inet_sock_set_state"),
        ("tp_sys_enter_connect", "syscalls", "sys_enter_connect"),
        ("tp_sys_enter_memfd_create", "syscalls", "sys_enter_memfd_create"),
        ("tp_sys_enter_mmap", "syscalls", "sys_enter_mmap"),
        ("tp_sys_enter_mprotect", "syscalls", "sys_enter_mprotect"),
        ("tp_sys_enter_ptrace", "syscalls", "sys_enter_ptrace"),
        ("tp_sys_enter_process_vm_writev", "syscalls", "sys_enter_process_vm_writev"),
    ];
    startup.tracepoints_total = tracepoints.len();
    let t_tp = Instant::now();
    for (prog, cat, name) in tracepoints {
        let tp0 = Instant::now();
        match attach_tp(&mut ebpf, prog, cat, name) {
            Ok(()) => {
                startup.tracepoints_attached += 1;
                startup.tracepoints.push(TracepointStatus {
                    program: prog.to_owned(),
                    category: cat.to_owned(),
                    name: name.to_owned(),
                    attached: true,
                    elapsed_ms: tp0.elapsed().as_secs_f64() * 1000.0,
                    error: None,
                });
            }
            Err(e) => {
                startup.tracepoints.push(TracepointStatus {
                    program: prog.to_owned(),
                    category: cat.to_owned(),
                    name: name.to_owned(),
                    attached: false,
                    elapsed_ms: tp0.elapsed().as_secs_f64() * 1000.0,
                    error: Some(e.clone()),
                });
                startup.record_phase("tracepoints_attach", "error", t_tp, e.clone());
                return Err(e);
            }
        }
    }
    startup.record_phase(
        "tracepoints_attach",
        "ok",
        t_tp,
        format!("attached {}/{}", startup.tracepoints_attached, startup.tracepoints_total),
    );

    let t = Instant::now();
    let stats_map = ebpf.take_map("STATS").ok_or("missing STATS map")?;
    let stats_arr: PerCpuArray<_, u64> =
        PerCpuArray::try_from(stats_map).map_err(|e| format!("STATS map error: {e}"))?;
    let stats_shared = Arc::new(Mutex::new(stats_arr));

    let ring_map = ebpf.take_map("EVENTS").ok_or("missing EVENTS map")?;
    let mut ring_buf =
        RingBuf::try_from(ring_map).map_err(|e| format!("EVENTS RingBuf error: {e}"))?;
    let ring_fd = ring_buf.as_raw_fd();
    startup.record_phase("ringbuf_init", "ok", t, "EVENTS RingBuf ready".to_owned());

    let mut timeline = TimelineStore::new(
        cfg.window_secs,
        cfg.max_events,
        cfg.trace_reads,
        cfg.filter_lib_reads,
        cfg.watch_logs.clone(),
    );

    let t = Instant::now();
    let storage_opt = if let Some(dir) = cfg.persist_dir.clone() {
        let sc = StorageConfig::new(
            dir,
            cfg.warm_retain_secs,
            cfg.cold_retain_secs,
            cfg.max_disk_mb,
        );
        let ts = TieredStorage::open(sc)?;
        if let Some(cp) = ts.load_checkpoint(cfg.window_secs) {
            timeline.restore_from_snapshot(&cp);
            startup.checkpoint_restored = true;
            startup.record_phase(
                "checkpoint_restore",
                "ok",
                t,
                format!(
                    "procs={} file_changes={} net_sessions={}",
                    cp.procs.len(),
                    cp.file_changes.len(),
                    cp.net_sessions.len()
                ),
            );
        } else {
            startup.record_phase("checkpoint_restore", "ok", t, "no valid checkpoint".to_owned());
        }
        Some(ts)
    } else {
        startup.record_phase("checkpoint_restore", "ok", t, "persistence disabled".to_owned());
        None
    };

    let store = Arc::new(Mutex::new(timeline));
    let storage_shared: Arc<Mutex<Option<TieredStorage>>> = Arc::new(Mutex::new(storage_opt));

    let t = Instant::now();
    let sock_path = Path::new(&cfg.socket_path);
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    if let Some(parent) = sock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind socket {}: {e}", cfg.socket_path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;
    startup.record_phase("unix_socket_bind", "ok", t, cfg.socket_path.clone());

    if let Some(pf) = cfg.pid_file.as_deref() {
        let t = Instant::now();
        if let Err(e) = write_pid_file(pf) {
            let _ = fs::remove_file(sock_path);
            return Err(e);
        }
        startup.record_phase("pid_file", "ok", t, pf.to_owned());
    }

    let startup_shared = Arc::new(Mutex::new(startup));

    if let Some(addr) = cfg.http_addr.clone() {
        let t = Instant::now();
        let src = SnapshotSource::InProcess {
            store: Arc::clone(&store),
            stats: Arc::clone(&stats_shared),
            storage: Arc::clone(&storage_shared),
            startup: Arc::clone(&startup_shared),
            read_stats: read_kernel_stats,
        };
        let win = cfg.window_secs;
        let tok = cfg.api_token.clone();
        let export_dir = cfg
            .persist_dir
            .as_deref()
            .map(|d| format!("{d}/ai-exports"))
            .unwrap_or_else(|| "/tmp/kerndelta-ai-exports".to_owned());
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let addr_log = addr.clone();
        thread::spawn(move || {
            if let Err(e) = run_serve_with_source(src, addr, win, tok, export_dir, Some(tx)) {
                eprintln!("http server error: {e}");
            }
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {
                if let Ok(mut sr) = startup_shared.lock() {
                    sr.record_phase("http_server_bind", "ok", t, format!("http://{addr_log}"));
                }
            }
            Ok(Err(e)) => {
                if let Ok(mut sr) = startup_shared.lock() {
                    sr.record_phase("http_server_bind", "error", t, e.clone());
                }
                let _ = fs::remove_file(sock_path);
                if let Some(pf) = cfg.pid_file.as_deref() {
                    let _ = fs::remove_file(pf);
                }
                return Err(e);
            }
            Err(_) => {
                let msg = format!("timeout waiting for http bind on {addr_log}");
                if let Ok(mut sr) = startup_shared.lock() {
                    sr.record_phase("http_server_bind", "error", t, msg.clone());
                }
                let _ = fs::remove_file(sock_path);
                if let Some(pf) = cfg.pid_file.as_deref() {
                    let _ = fs::remove_file(pf);
                }
                return Err(msg);
            }
        }
    }

    let store_ipc = Arc::clone(&store);
    let stats_ipc = Arc::clone(&stats_shared);
    let storage_ipc = Arc::clone(&storage_shared);
    let startup_ipc = Arc::clone(&startup_shared);
    let ipc_handle = thread::spawn(move || {
        while RUNNING.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let s = Arc::clone(&store_ipc);
                    let k = Arc::clone(&stats_ipc);
                    let stg = Arc::clone(&storage_ipc);
                    let sr = Arc::clone(&startup_ipc);
                    handle_client(stream, s, k, stg, sr);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    let total_ms = startup_start.elapsed().as_secs_f64() * 1000.0;
    if let Ok(mut sr) = startup_shared.lock() {
        sr.ready = true;
        sr.ready_unix_ms = Some(unix_now_ms());
        sr.total_startup_ms = total_ms;
    }

    eprintln!(
        "kerndeltad ready pid={} startup_ms={total_ms:.2} window={}s trace_reads={} tracepoints={} persist={} sock={}",
        std::process::id(),
        cfg.window_secs,
        cfg.trace_reads,
        tracepoints.len(),
        cfg.persist_dir.as_deref().unwrap_or("off"),
        cfg.socket_path
    );
    sd_notify(&format!(
        "READY=1\nSTATUS=ready tracepoints={} window={}s startup_ms={total_ms:.1}\n",
        tracepoints.len(),
        cfg.window_secs
    ));

    const FLUSH_INTERVAL_NS: u64 = 300_000_000_000; // 5m warm segment + checkpoint
    struct FlushJob {
        snap: crate::timeline::SnapshotPayload,
    }
    let (flush_tx, flush_rx) = mpsc::sync_channel::<FlushJob>(1);
    let storage_writer = Arc::clone(&storage_shared);
    let writer_handle = thread::spawn(move || {
        while let Ok(job) = flush_rx.recv() {
            if let Ok(mut guard) = storage_writer.lock() {
                if let Some(ts) = guard.as_mut() {
                    let _ = ts.write_checkpoint(&job.snap);
                    if let Ok(Some(meta)) = ts.seal_warm_segment(&job.snap) {
                        eprintln!(
                            "sealed warm segment {} ({} B, writes={} reads={} net={})",
                            meta.file, meta.size_bytes, meta.write_records, meta.read_records, meta.net_records
                        );
                    }
                    ts.maintain();
                }
            }
            drop(job);
            #[cfg(target_os = "linux")]
            unsafe {
                libc::malloc_trim(0);
            }
        }
    });

    let mut last_tick_ns = boot_now_ns();
    let mut last_flush_ns = last_tick_ns;
    while RUNNING.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: ring_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let _ = unsafe { libc::poll(&mut pfd, 1, 200) };

        let mut batch = Vec::with_capacity(256);
        while let Some(item) = ring_buf.next() {
            if item.len() >= std::mem::size_of::<RawEvent>() {
                let ev: RawEvent =
                    unsafe { std::ptr::read_unaligned(item.as_ptr() as *const RawEvent) };
                batch.push(ev);
            }
            if batch.len() >= 1024 {
                break;
            }
        }

        if !batch.is_empty() {
            if let Ok(mut st) = store.lock() {
                for ev in &batch {
                    st.ingest(ev);
                }
            }
        }

        let now = boot_now_ns();
        if now.saturating_sub(last_tick_ns) >= 5_000_000_000 {
            if let Ok(mut st) = store.lock() {
                st.evict(now);
                let w = st.window_ns;
                st.log_watcher.sample(now, w);
            }
            last_tick_ns = now;
        }

        if now.saturating_sub(last_flush_ns) >= FLUSH_INTERVAL_NS {
            if let Some(snap) = snapshot_for_flush(&store, &stats_shared, &storage_shared, cfg.window_secs) {
                let _ = flush_tx.try_send(FlushJob { snap });
            }
            last_flush_ns = now;
        }
    }

    // Final checkpoint & segment flush on graceful exit
    sd_notify("STOPPING=1\nSTATUS=flushing checkpoint\n");
    if let Some(snap) = snapshot_for_flush(&store, &stats_shared, &storage_shared, cfg.window_secs) {
        let _ = flush_tx.send(FlushJob { snap });
    }
    drop(flush_tx);
    let _ = writer_handle.join();
    let _ = ipc_handle.join();
    let _ = fs::remove_file(sock_path);
    if let Some(pf) = cfg.pid_file.as_deref() {
        let _ = fs::remove_file(pf);
    }
    eprintln!("kerndeltad stopped");
    Ok(())
}

fn snapshot_for_flush(
    store: &Arc<Mutex<TimelineStore>>,
    stats_shared: &Arc<Mutex<PerCpuArray<aya::maps::MapData, u64>>>,
    storage_shared: &Arc<Mutex<Option<TieredStorage>>>,
    window_secs: u64,
) -> Option<crate::timeline::SnapshotPayload> {
    let has_storage = storage_shared
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    if !has_storage {
        return None;
    }
    let kernel = stats_shared
        .lock()
        .map(|m| read_kernel_stats(&m))
        .unwrap_or(KernelStats {
            kernel_seen: 0,
            filtered_self: 0,
            filtered_readonly: 0,
            filtered_pseudofs: 0,
            ringbuf_submitted: 0,
            ringbuf_dropped: 0,
            net_submitted: 0,
            mem_submitted: 0,
        });
    store.lock().ok().map(|mut st| st.build_snapshot(window_secs, "", kernel))
}

fn handle_client(
    stream: UnixStream,
    store: Arc<Mutex<TimelineStore>>,
    stats_shared: Arc<Mutex<PerCpuArray<aya::maps::MapData, u64>>>,
    storage_shared: Arc<Mutex<Option<TieredStorage>>>,
    startup_shared: Arc<Mutex<StartupReport>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let parts: Vec<&str> = line.trim().splitn(3, '\t').collect();
    let cmd = parts.first().copied().unwrap_or("");

    let kernel = stats_shared
        .lock()
        .map(|m| read_kernel_stats(&m))
        .unwrap_or(KernelStats {
            kernel_seen: 0,
            filtered_self: 0,
            filtered_readonly: 0,
            filtered_pseudofs: 0,
            ringbuf_submitted: 0,
            ringbuf_dropped: 0,
            net_submitted: 0,
            mem_submitted: 0,
        });

    let mut w = BufWriter::new(stream);
    match cmd {
        "STATUS" => match store.lock() {
            Ok(st) => {
                let _ = serde_json::to_writer(&mut w, &st.stats(kernel));
                let _ = w.write_all(b"\n");
            }
            Err(_) => {
                let _ = w.write_all(br#"{"error":"store locked"}"#);
                let _ = w.write_all(b"\n");
            }
        },
        "STORAGE" => {
            let st_stats = storage_shared
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|t| t.stats()))
                .unwrap_or_else(disabled_storage_stats);
            let _ = serde_json::to_writer(&mut w, &st_stats);
            let _ = w.write_all(b"\n");
        }
        "STARTUP" => match startup_shared.lock() {
            Ok(sr) => {
                let _ = serde_json::to_writer(&mut w, &*sr);
                let _ = w.write_all(b"\n");
            }
            Err(_) => {
                let _ = w.write_all(br#"{"error":"startup locked"}"#);
                let _ = w.write_all(b"\n");
            }
        },
        "DUMP" => {
            let window_secs = parts
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(900);
            let prefix = parts.get(2).copied().unwrap_or("");
            let hot_opt = store
                .lock()
                .ok()
                .map(|mut st| st.build_snapshot(window_secs, prefix, kernel));
            if let Some(hot) = hot_opt {
                let merged = if prefix.is_empty() {
                    storage_shared
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(|t| t.merge_range(hot.clone(), window_secs)))
                        .unwrap_or(hot)
                } else {
                    hot
                };
                let _ = serde_json::to_writer(&mut w, &merged);
                let _ = w.write_all(b"\n");
                drop(merged);
            } else {
                let _ = w.write_all(br#"{"error":"store locked"}"#);
                let _ = w.write_all(b"\n");
            }
            #[cfg(target_os = "linux")]
            unsafe {
                libc::malloc_trim(0);
            }
        }
        _ => {
            let _ = w.write_all(br#"{"error":"unknown command"}"#);
            let _ = w.write_all(b"\n");
        }
    }
    let _ = w.flush();
}
