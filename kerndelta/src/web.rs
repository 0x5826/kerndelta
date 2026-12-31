use crate::ai_api::{
    handle_correlate, handle_evidence, handle_trace_process, handle_triage, openapi_spec,
    requested_range_secs, ArtifactStore,
};
use crate::report::{
    build_report_data_js_range, render_overview_html, render_svg_from_snap, render_trace_html,
    render_tree_html,
};
use crate::daemon::StartupReport;
use crate::storage::{disabled_storage_stats, unix_now_ms, StorageStats, TieredStorage};
use crate::timeline::{DaemonStats, KernelStats, ProcView, SnapshotPayload, TimelineStore};
use aya::maps::PerCpuArray;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HTTP_CONNS: usize = 64;
const MAX_HTTP_LINE: usize = 8192;
const MAX_HTTP_HEADERS: usize = 64;

fn read_line_limited<R: BufRead>(reader: &mut R, limit: usize) -> Option<String> {
    let mut buf = Vec::with_capacity(128);
    let mut taken = reader.take((limit + 1) as u64);
    let n = taken.read_until(b'\n', &mut buf).ok()?;
    if n == 0 || buf.len() > limit {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn json_error_bytes(msg: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_else(|_| b"{}".to_vec())
}

struct DataCache {
    at: Instant,
    key: (u64, Option<u64>, Option<u64>),
    data_js: Arc<Vec<u8>>,
    data_js_gz: Arc<Vec<u8>>,
    svg: Arc<Vec<u8>>,
    svg_gz: Arc<Vec<u8>>,
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 5), Compression::fast());
    if enc.write_all(raw).is_err() {
        return Vec::new();
    }
    enc.finish().unwrap_or_default()
}

#[derive(Clone, Copy)]
struct TimeQuery {
    range_secs: u64,
    start_ms: Option<u64>,
    end_ms: Option<u64>,
}

#[derive(Clone)]
pub enum SnapshotSource {
    InProcess {
        store: Arc<Mutex<TimelineStore>>,
        stats: Arc<Mutex<PerCpuArray<aya::maps::MapData, u64>>>,
        storage: Arc<Mutex<Option<TieredStorage>>>,
        startup: Arc<Mutex<StartupReport>>,
        read_stats: fn(&PerCpuArray<aya::maps::MapData, u64>) -> KernelStats,
    },
    UnixSocket(String),
}

fn ipc_call(sock: &str, msg: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(sock).map_err(|e| format!("connect {sock}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    s.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(b"\n").map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn fetch_snapshot(source: &SnapshotSource, range_secs: u64) -> Result<SnapshotPayload, String> {
    match source {
        SnapshotSource::InProcess {
            store,
            stats,
            storage,
            read_stats,
            ..
        } => {
            let kernel = stats
                .lock()
                .map(|m| read_stats(&m))
                .map_err(|_| "stats locked".to_owned())?;
            let hot = store
                .lock()
                .map_err(|_| "store locked".to_owned())?
                .build_snapshot(range_secs, "", kernel);
            if range_secs > hot.stats.window_secs {
                if let Ok(guard) = storage.lock() {
                    if let Some(ts) = guard.as_ref() {
                        return Ok(ts.merge_range(hot, range_secs));
                    }
                }
            }
            Ok(hot)
        }
        SnapshotSource::UnixSocket(sock) => {
            let raw = ipc_call(sock, &format!("DUMP\t{range_secs}\t"))?;
            serde_json::from_str(raw.trim()).map_err(|e| format!("bad snapshot json: {e}"))
        }
    }
}

fn fetch_status(source: &SnapshotSource) -> Result<DaemonStats, String> {
    match source {
        SnapshotSource::InProcess {
            store,
            stats,
            read_stats,
            ..
        } => {
            let kernel = stats
                .lock()
                .map(|m| read_stats(&m))
                .map_err(|_| "stats locked".to_owned())?;
            let st = store.lock().map_err(|_| "store locked".to_owned())?;
            Ok(st.stats(kernel))
        }
        SnapshotSource::UnixSocket(sock) => {
            let raw = ipc_call(sock, "STATUS")?;
            serde_json::from_str(raw.trim()).map_err(|e| format!("bad status json: {e}"))
        }
    }
}

fn fetch_storage(source: &SnapshotSource) -> Result<StorageStats, String> {
    match source {
        SnapshotSource::InProcess { storage, .. } => Ok(storage
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|t| t.stats()))
            .unwrap_or_else(disabled_storage_stats)),
        SnapshotSource::UnixSocket(sock) => {
            let raw = ipc_call(sock, "STORAGE")?;
            serde_json::from_str(raw.trim()).map_err(|e| format!("bad storage json: {e}"))
        }
    }
}

fn fetch_startup(source: &SnapshotSource) -> Result<serde_json::Value, String> {
    match source {
        SnapshotSource::InProcess { startup, .. } => {
            let sr = startup.lock().map_err(|_| "startup locked".to_owned())?;
            serde_json::to_value(&*sr).map_err(|e| e.to_string())
        }
        SnapshotSource::UnixSocket(sock) => {
            let raw = ipc_call(sock, "STARTUP")?;
            serde_json::from_str(raw.trim()).map_err(|e| format!("bad startup json: {e}"))
        }
    }
}

fn parse_time_query(target: &str, default_secs: u64) -> TimeQuery {
    let mut range_secs = default_secs;
    let mut start_ms: Option<u64> = None;
    let mut end_ms: Option<u64> = None;
    if let Some(q) = target.split('?').nth(1) {
        for kv in q.split('&') {
            if let Some(val) = kv.strip_prefix("range=") {
                range_secs = match val {
                    "15m" => 900,
                    "1h" => 3600,
                    "6h" => 21_600,
                    "24h" => 86_400,
                    "7d" => 604_800,
                    other => other.parse::<u64>().unwrap_or(default_secs).max(60),
                };
            } else if let Some(val) = kv.strip_prefix("start_ms=") {
                start_ms = val.parse::<u64>().ok();
            } else if let Some(val) = kv.strip_prefix("end_ms=") {
                end_ms = val.parse::<u64>().ok();
            }
        }
    }
    if let (Some(s), Some(e)) = (start_ms, end_ms) {
        if e > s {
            let clamped_s = if e - s > 604_800_000 {
                e - 604_800_000
            } else {
                s
            };
            let now_ms = unix_now_ms();
            let age_secs = now_ms.saturating_sub(clamped_s) / 1000 + 60;
            return TimeQuery {
                range_secs: age_secs.max(default_secs).min(604_800),
                start_ms: Some(clamped_s),
                end_ms: Some(e),
            };
        }
    }
    TimeQuery {
        range_secs,
        start_ms: None,
        end_ms: None,
    }
}

fn slice_snapshot_by_wall_ms(mut snap: SnapshotPayload, start_ms: u64, end_ms: u64) -> SnapshotPayload {
    let to_boot = |ms: u64| -> u64 {
        let delta_ms = ms as i128 - snap.generated_unix_ms as i128;
        (snap.boot_now_ns as i128 + delta_ms * 1_000_000).max(0) as u64
    };
    let start_ns = to_boot(start_ms);
    let end_ns = to_boot(end_ms);

    let mut active_procs = HashSet::new();
    snap.file_changes.retain(|fc| {
        let keep = fc.last_ts_ns >= start_ns && fc.first_ts_ns <= end_ns;
        if keep {
            active_procs.insert(fc.proc_id);
        }
        keep
    });
    let mut active_pids = HashSet::new();
    snap.net_sessions.retain(|ns| {
        let keep = ns.last_ts_ns >= start_ns && ns.open_ts_ns <= end_ns;
        if keep && ns.pid > 0 {
            active_pids.insert(ns.pid);
        }
        keep
    });
    snap.mem_events.retain(|me| {
        let keep = me.last_ts_ns >= start_ns && me.first_ts_ns <= end_ns;
        if keep {
            active_procs.insert(me.proc_id);
        }
        keep
    });

    for p in &snap.procs {
        let in_win = (!p.from_proc_scan && p.birth_ts_ns >= start_ns && p.birth_ts_ns <= end_ns)
            || p.exec_ts_ns.map(|t| t >= start_ns && t <= end_ns).unwrap_or(false)
            || p.exit_ts_ns.map(|t| t >= start_ns && t <= end_ns).unwrap_or(false)
            || active_pids.contains(&p.pid);
        if in_win {
            active_procs.insert(p.proc_id);
        }
    }
    let parent_by_id: BTreeMap<u64, Option<u64>> = snap
        .procs
        .iter()
        .map(|p| (p.proc_id, p.parent_proc_id))
        .collect();
    let seeds: Vec<u64> = active_procs.iter().copied().collect();
    for mut id in seeds {
        for _ in 0..24 {
            if let Some(Some(parent)) = parent_by_id.get(&id).copied() {
                if active_procs.insert(parent) {
                    id = parent;
                    continue;
                }
            }
            break;
        }
    }
    let procs: Vec<ProcView> = snap
        .procs
        .into_iter()
        .filter(|p| active_procs.contains(&p.proc_id))
        .collect();
    snap.procs = procs;
    snap.window_start_ns = start_ns;
    snap.window_secs = ((end_ms - start_ms) / 1000).max(1);
    snap
}

fn fetch_snapshot_tq(source: &SnapshotSource, tq: TimeQuery) -> Result<SnapshotPayload, String> {
    let snap = fetch_snapshot(source, tq.range_secs)?;
    if let (Some(s), Some(e)) = (tq.start_ms, tq.end_ms) {
        Ok(slice_snapshot_by_wall_ms(snap, s, e))
    } else {
        Ok(snap)
    }
}

fn trim_heap() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

struct CachedLight {
    data_js: Arc<Vec<u8>>,
    data_js_gz: Arc<Vec<u8>>,
    svg: Arc<Vec<u8>>,
    svg_gz: Arc<Vec<u8>>,
}

fn get_cached_light(
    source: &SnapshotSource,
    tq: TimeQuery,
    cache: &Arc<Mutex<Option<DataCache>>>,
) -> Result<CachedLight, String> {
    let key = (tq.range_secs, tq.start_ms, tq.end_ms);
    if let Ok(guard) = cache.lock() {
        if let Some(c) = guard.as_ref() {
            if c.key == key && c.at.elapsed() < Duration::from_secs(2) {
                return Ok(CachedLight {
                    data_js: Arc::clone(&c.data_js),
                    data_js_gz: Arc::clone(&c.data_js_gz),
                    svg: Arc::clone(&c.svg),
                    svg_gz: Arc::clone(&c.svg_gz),
                });
            }
        }
    }
    let snap = fetch_snapshot_tq(source, tq)?;
    let data_js_raw = build_report_data_js_range(&snap, tq.start_ms, tq.end_ms)?.into_bytes();
    let data_js_gz = Arc::new(gzip_bytes(&data_js_raw));
    let data_js = Arc::new(data_js_raw);
    let svg_raw = render_svg_from_snap(&snap).into_bytes();
    let svg_gz = Arc::new(gzip_bytes(&svg_raw));
    let svg = Arc::new(svg_raw);
    drop(snap);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(DataCache {
            at: Instant::now(),
            key,
            data_js: Arc::clone(&data_js),
            data_js_gz: Arc::clone(&data_js_gz),
            svg: Arc::clone(&svg),
            svg_gz: Arc::clone(&svg_gz),
        });
    }
    trim_heap();
    Ok(CachedLight {
        data_js,
        data_js_gz,
        svg,
        svg_gz,
    })
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    write_http_ext(stream, status, content_type, body, None, "no-store", false);
}

fn header_accepts_gzip(val: &str) -> bool {
    for part in val.split(',') {
        let mut segs = part.split(';');
        let enc = segs.next().unwrap_or("").trim().to_ascii_lowercase();
        if enc != "gzip" {
            continue;
        }
        let mut disabled = false;
        for param in segs {
            let p = param.trim().to_ascii_lowercase();
            if let Some(q) = p.strip_prefix("q=") {
                if q.trim().parse::<f32>().ok() == Some(0.0) {
                    disabled = true;
                }
            }
        }
        if !disabled {
            return true;
        }
    }
    false
}

fn write_http_ext(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    encoding: Option<&str>,
    cache_control: &str,
    vary_encoding: bool,
) {
    let mut extra = String::new();
    if let Some(e) = encoding {
        extra.push_str(&format!("Content-Encoding: {e}\r\n"));
    }
    if vary_encoding || encoding.is_some() {
        extra.push_str("Vary: Accept-Encoding\r\n");
    }
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra}Cache-Control: {cache_control}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_http_file(
    stream: &mut TcpStream,
    content_type: &str,
    filename: &str,
    size: u64,
    file: &mut std::fs::File,
) {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {size}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = std::io::copy(file, stream);
    let _ = stream.flush();
}

pub fn run_serve(socket_path: String, listen_addr: String, window_secs: u64) -> Result<(), String> {
    let tok = std::env::var("KERNDELTA_API_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let export_dir = std::env::var("KERNDELTA_EXPORT_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/tmp/kerndelta-ai-exports".to_owned());
    run_serve_with_source(
        SnapshotSource::UnixSocket(socket_path),
        listen_addr,
        window_secs,
        tok,
        export_dir,
        None,
    )
}

pub fn run_serve_with_source(
    source: SnapshotSource,
    listen_addr: String,
    default_window_secs: u64,
    api_token: Option<String>,
    export_dir: String,
    bind_tx: Option<mpsc::Sender<Result<(), String>>>,
) -> Result<(), String> {
    let listener = match TcpListener::bind(&listen_addr) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("bind {listen_addr}: {e}");
            if let Some(tx) = bind_tx {
                let _ = tx.send(Err(msg.clone()));
            }
            return Err(msg);
        }
    };
    let cache: Arc<Mutex<Option<DataCache>>> = Arc::new(Mutex::new(None));
    let api_token = Arc::new(api_token);
    let auth_enabled = api_token.is_some();
    let artifact_store = match ArtifactStore::open(export_dir) {
        Ok(s) => s,
        Err(e) => {
            if let Some(tx) = bind_tx {
                let _ = tx.send(Err(e.clone()));
            }
            return Err(e);
        }
    };
    let artifacts = Arc::new(Mutex::new(artifact_store));
    if let Some(tx) = bind_tx {
        let _ = tx.send(Ok(()));
    }
    let active_conns = Arc::new(AtomicUsize::new(0));

    let overview_html = Arc::new(render_overview_html().into_bytes());
    let tree_html = Arc::new(render_tree_html().into_bytes());
    let trace_html = Arc::new(render_trace_html().into_bytes());
    let openapi_bytes = Arc::new(serde_json::to_vec_pretty(&openapi_spec()).unwrap_or_default());

    eprintln!(
        "kerndelta web listening on http://{listen_addr} (window={default_window_secs}s ai_auth={})",
        if auth_enabled { "bearer" } else { "open" }
    );

    for conn in listener.incoming() {
        let Ok(mut stream) = conn else { continue };
        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_HTTP_CONNS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            write_http(
                &mut stream,
                "503 Service Unavailable",
                "application/json; charset=utf-8",
                br#"{"error":"too many concurrent connections"}"#,
            );
            continue;
        }
        let source = source.clone();
        let cache = Arc::clone(&cache);
        let ov = Arc::clone(&overview_html);
        let tr = Arc::clone(&tree_html);
        let tc = Arc::clone(&trace_html);
        let oapi = Arc::clone(&openapi_bytes);
        let tok = Arc::clone(&api_token);
        let arts = Arc::clone(&artifacts);
        let conns = Arc::clone(&active_conns);
        thread::spawn(move || {
            struct ConnGuard(Arc<AtomicUsize>);
            impl Drop for ConnGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _guard = ConnGuard(conns);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let Ok(read_clone) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(read_clone);
            let Some(req_line) = read_line_limited(&mut reader, MAX_HTTP_LINE) else {
                return;
            };
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");

            // Read request headers (bounded count and line length)
            let mut content_len: usize = 0;
            let mut auth_header = String::new();
            let mut accepts_gzip = false;
            for _ in 0..MAX_HTTP_HEADERS {
                let Some(hline) = read_line_limited(&mut reader, MAX_HTTP_LINE) else {
                    break;
                };
                let trimmed = hline.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let kl = k.to_ascii_lowercase();
                    if kl == "content-length" {
                        content_len = v.trim().parse::<usize>().unwrap_or(0).min(65_536);
                    } else if kl == "authorization" {
                        auth_header = v.trim().to_owned();
                    } else if kl == "accept-encoding" {
                        accepts_gzip = header_accepts_gzip(v);
                    }
                }
            }
            let mut body_bytes = Vec::new();
            if method == "POST" && content_len > 0 {
                body_bytes.resize(content_len, 0);
                let _ = reader.read_exact(&mut body_bytes);
            }

            let path = target.split('?').next().unwrap_or("/");
            if path.starts_with("/api/ai/") && path != "/api/ai/openapi.json" {
                if let Some(expected) = tok.as_deref() {
                    let want = format!("Bearer {expected}");
                    if !ct_eq(auth_header.as_bytes(), want.as_bytes()) {
                        write_http(
                            &mut stream,
                            "401 Unauthorized",
                            "application/json; charset=utf-8",
                            br#"{"error":"unauthorized"}"#,
                        );
                        return;
                    }
                }
            }

            if method != "GET" && method != "HEAD" && !(method == "POST" && path == "/api/ai/triage") {
                write_http(
                    &mut stream,
                    "405 Method Not Allowed",
                    "text/plain; charset=utf-8",
                    b"method not allowed",
                );
                return;
            }
            let tq = parse_time_query(target, default_window_secs);
            match path {
                "/api/ai/openapi.json" => {
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &oapi);
                }
                p if p.starts_with("/api/ai/artifacts/") => {
                    let name = &p["/api/ai/artifacts/".len()..];
                    let res = arts
                        .lock()
                        .map_err(|_| "artifact store locked".to_owned())
                        .and_then(|mut s| s.open_for_download(name));
                    match res {
                        Ok((mut file, size, safe_name)) => {
                            write_http_file(
                                &mut stream,
                                "application/x-ndjson; charset=utf-8",
                                &safe_name,
                                size,
                                &mut file,
                            );
                        }
                        Err(_) => {
                            write_http(
                                &mut stream,
                                "404 Not Found",
                                "application/json; charset=utf-8",
                                br#"{"error":"artifact not found or expired"}"#,
                            );
                        }
                    }
                }
                "/api/ai/triage" => {
                    let r = requested_range_secs(target, &body_bytes, default_window_secs);
                    let stg = fetch_storage(&source).unwrap_or_else(|_| disabled_storage_stats());
                    match fetch_snapshot(&source, r) {
                        Ok(snap) => {
                            let val = handle_triage(&snap, &stg, target, &body_bytes, &arts, auth_enabled);
                            let out = serde_json::to_vec(&val).unwrap_or_default();
                            drop(snap);
                            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &out);
                            trim_heap();
                        }
                        Err(e) => {
                            let err = json_error_bytes(&e);
                            write_http(&mut stream, "502 Bad Gateway", "application/json; charset=utf-8", &err);
                        }
                    }
                }
                "/api/ai/trace/process" => {
                    let r = requested_range_secs(target, &[], default_window_secs);
                    let stg = fetch_storage(&source).unwrap_or_else(|_| disabled_storage_stats());
                    match fetch_snapshot(&source, r) {
                        Ok(snap) => {
                            match handle_trace_process(&snap, &stg, target, &arts, auth_enabled) {
                                Ok(val) => {
                                    let out = serde_json::to_vec(&val).unwrap_or_default();
                                    drop(snap);
                                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &out);
                                }
                                Err((code, msg)) => {
                                    let st = if code == 404 { "404 Not Found" } else { "400 Bad Request" };
                                    let err = json_error_bytes(&msg);
                                    write_http(&mut stream, st, "application/json; charset=utf-8", &err);
                                }
                            }
                            trim_heap();
                        }
                        Err(e) => {
                            let err = json_error_bytes(&e);
                            write_http(&mut stream, "502 Bad Gateway", "application/json; charset=utf-8", &err);
                        }
                    }
                }
                "/api/ai/correlate" => {
                    let r = requested_range_secs(target, &[], default_window_secs);
                    let stg = fetch_storage(&source).unwrap_or_else(|_| disabled_storage_stats());
                    match fetch_snapshot(&source, r) {
                        Ok(snap) => {
                            match handle_correlate(&snap, &stg, target, &arts, auth_enabled) {
                                Ok(val) => {
                                    let out = serde_json::to_vec(&val).unwrap_or_default();
                                    drop(snap);
                                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &out);
                                }
                                Err((_, msg)) => {
                                    let err = json_error_bytes(&msg);
                                    write_http(&mut stream, "400 Bad Request", "application/json; charset=utf-8", &err);
                                }
                            }
                            trim_heap();
                        }
                        Err(e) => {
                            let err = json_error_bytes(&e);
                            write_http(&mut stream, "502 Bad Gateway", "application/json; charset=utf-8", &err);
                        }
                    }
                }
                "/api/ai/evidence" => {
                    let r = requested_range_secs(target, &[], default_window_secs);
                    let stg = fetch_storage(&source).unwrap_or_else(|_| disabled_storage_stats());
                    match fetch_snapshot(&source, r) {
                        Ok(snap) => {
                            match handle_evidence(&snap, &stg, target, &arts, auth_enabled) {
                                Ok(val) => {
                                    let out = serde_json::to_vec(&val).unwrap_or_default();
                                    drop(snap);
                                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &out);
                                }
                                Err((_, msg)) => {
                                    let err = json_error_bytes(&msg);
                                    write_http(&mut stream, "400 Bad Request", "application/json; charset=utf-8", &err);
                                }
                            }
                            trim_heap();
                        }
                        Err(e) => {
                            let err = json_error_bytes(&e);
                            write_http(&mut stream, "502 Bad Gateway", "application/json; charset=utf-8", &err);
                        }
                    }
                }
                "/" | "/report.html" | "/index.html" => {
                    write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &ov);
                }
                "/tree.html" => {
                    write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &tr);
                }
                "/trace.html" => {
                    write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &tc);
                }
                "/api/health" => {
                    let st = fetch_status(&source).ok();
                    let sr = fetch_startup(&source).ok();
                    let ready = sr
                        .as_ref()
                        .and_then(|v| v.get("ready"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(st.is_some());
                    let dropped = st.as_ref().map(|s| s.kernel.ringbuf_dropped).unwrap_or(0);
                    let status = if st.is_none() || dropped > 0 { "degraded" } else { "ok" };
                    let body = serde_json::json!({
                        "status": status,
                        "ready": ready,
                        "pid": st.as_ref().map(|s| s.pid),
                        "uptime_secs": st.as_ref().map(|s| s.uptime_secs),
                        "rss_bytes": st.as_ref().map(|s| s.rss_bytes),
                        "ringbuf_dropped": dropped,
                        "active_procs": st.as_ref().map(|s| s.active_procs)
                    });
                    let out = serde_json::to_vec(&body).unwrap_or_default();
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &out);
                }
                "/api/ready" => match fetch_startup(&source) {
                    Ok(sr) => {
                        let ready = sr.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
                        let code = if ready { "200 OK" } else { "503 Service Unavailable" };
                        let out = serde_json::to_vec(&sr).unwrap_or_default();
                        write_http(&mut stream, code, "application/json; charset=utf-8", &out);
                    }
                    Err(e) => {
                        let out = serde_json::to_vec(&serde_json::json!({ "ready": false, "error": e })).unwrap_or_default();
                        write_http(&mut stream, "503 Service Unavailable", "application/json; charset=utf-8", &out);
                    }
                },
                "/api/startup" => match fetch_startup(&source) {
                    Ok(sr) => {
                        let body = serde_json::to_vec_pretty(&sr).unwrap_or_default();
                        write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &body);
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/api/status" => match fetch_status(&source) {
                    Ok(st) => {
                        let body = serde_json::to_vec_pretty(&st).unwrap_or_default();
                        write_http(
                            &mut stream,
                            "200 OK",
                            "application/json; charset=utf-8",
                            &body,
                        );
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/api/storage" => match fetch_storage(&source) {
                    Ok(st) => {
                        let body = serde_json::to_vec_pretty(&st).unwrap_or_default();
                        write_http(
                            &mut stream,
                            "200 OK",
                            "application/json; charset=utf-8",
                            &body,
                        );
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/report_data.js" => match get_cached_light(&source, tq, &cache) {
                    Ok(c) => {
                        if accepts_gzip && !c.data_js_gz.is_empty() {
                            write_http_ext(
                                &mut stream,
                                "200 OK",
                                "application/javascript; charset=utf-8",
                                &c.data_js_gz,
                                Some("gzip"),
                                "private, max-age=2",
                                true,
                            );
                        } else {
                            write_http_ext(
                                &mut stream,
                                "200 OK",
                                "application/javascript; charset=utf-8",
                                &c.data_js,
                                None,
                                "private, max-age=2",
                                true,
                            );
                        }
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/process_timeline.svg" => match get_cached_light(&source, tq, &cache) {
                    Ok(c) => {
                        if accepts_gzip && !c.svg_gz.is_empty() {
                            write_http_ext(
                                &mut stream,
                                "200 OK",
                                "image/svg+xml; charset=utf-8",
                                &c.svg_gz,
                                Some("gzip"),
                                "private, max-age=2",
                                true,
                            );
                        } else {
                            write_http_ext(
                                &mut stream,
                                "200 OK",
                                "image/svg+xml; charset=utf-8",
                                &c.svg,
                                None,
                                "private, max-age=2",
                                true,
                            );
                        }
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/api/snapshot" | "/snapshot.json" => match fetch_snapshot_tq(&source, tq) {
                    Ok(snap) => {
                        let body = serde_json::to_vec(&snap).unwrap_or_default();
                        drop(snap);
                        if accepts_gzip && body.len() > 2048 {
                            let gz = gzip_bytes(&body);
                            if !gz.is_empty() {
                                write_http_ext(
                                    &mut stream,
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    &gz,
                                    Some("gzip"),
                                    "no-store",
                                    true,
                                );
                            } else {
                                write_http(&mut stream, "200 OK", "application/json; charset=utf-8", &body);
                            }
                        } else {
                            write_http(
                                &mut stream,
                                "200 OK",
                                "application/json; charset=utf-8",
                                &body,
                            );
                        }
                        drop(body);
                        trim_heap();
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/file_changes.jsonl" => match fetch_snapshot_tq(&source, tq) {
                    Ok(snap) => {
                        let mut out = Vec::new();
                        for fc in &snap.file_changes {
                            if let Ok(line) = serde_json::to_string(fc) {
                                out.extend_from_slice(line.as_bytes());
                                out.push(b'\n');
                            }
                        }
                        drop(snap);
                        write_http(
                            &mut stream,
                            "200 OK",
                            "application/x-ndjson; charset=utf-8",
                            &out,
                        );
                        drop(out);
                        trim_heap();
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/net_sessions.jsonl" => match fetch_snapshot_tq(&source, tq) {
                    Ok(snap) => {
                        let mut out = Vec::new();
                        for ns in &snap.net_sessions {
                            if let Ok(line) = serde_json::to_string(ns) {
                                out.extend_from_slice(line.as_bytes());
                                out.push(b'\n');
                            }
                        }
                        drop(snap);
                        write_http(
                            &mut stream,
                            "200 OK",
                            "application/x-ndjson; charset=utf-8",
                            &out,
                        );
                        drop(out);
                        trim_heap();
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                "/log_deltas.txt" => match fetch_snapshot_tq(&source, tq) {
                    Ok(snap) => {
                        let mut log_txt = String::new();
                        for ld in &snap.log_deltas {
                            log_txt.push_str(&format!(
                                "=== {} | inode={} offset={}->{} bytes={} ===\n{}\n",
                                ld.path,
                                ld.inode,
                                ld.start_offset,
                                ld.end_offset,
                                ld.delta_bytes,
                                ld.content
                            ));
                        }
                        if log_txt.is_empty() {
                            log_txt.push_str("无目标日志新增内容\n");
                        }
                        drop(snap);
                        write_http(
                            &mut stream,
                            "200 OK",
                            "text/plain; charset=utf-8",
                            log_txt.as_bytes(),
                        );
                    }
                    Err(e) => write_http(
                        &mut stream,
                        "502 Bad Gateway",
                        "text/plain; charset=utf-8",
                        e.as_bytes(),
                    ),
                },
                _ => {
                    write_http(
                        &mut stream,
                        "404 Not Found",
                        "text/plain; charset=utf-8",
                        b"not found",
                    );
                }
            }
        });
    }
    Ok(())
}
