use crate::timeline::{FileChangeView, NetSessionView, ProcView, SnapshotPayload};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

const MAX_HTML_READ_RECORDS: usize = 2500;
const SVG_MAX_ROWS: usize = 70;
const BUCKET_COUNT: usize = 48;

#[derive(Serialize, Clone)]
pub(crate) struct ProcSignalView {
    pub(crate) proc_id: u64,
    pub(crate) score: u32,
    pub(crate) tags: Vec<String>,
    pub(crate) write_ops: u64,
    pub(crate) read_ops: u64,
    pub(crate) net_ops: u64,
    pub(crate) ext_net_ops: u64,
    pub(crate) del_rename_ops: u64,
    pub(crate) has_key_change: bool,
}

pub fn write_reports(snap: &SnapshotPayload, out_dir: &str) -> Result<(), String> {
    let dir = Path::new(out_dir);
    fs::create_dir_all(dir).map_err(|e| format!("create dir {out_dir}: {e}"))?;

    // 1. snapshot.json
    let json_str = serde_json::to_string_pretty(snap).map_err(|e| format!("json error: {e}"))?;
    fs::write(dir.join("snapshot.json"), &json_str)
        .map_err(|e| format!("write snapshot.json: {e}"))?;

    // 2. file_changes.jsonl
    let mut fc_file = File::create(dir.join("file_changes.jsonl"))
        .map_err(|e| format!("create file_changes.jsonl: {e}"))?;
    for fc in &snap.file_changes {
        let line = serde_json::to_string(fc).map_err(|e| format!("jsonl error: {e}"))?;
        writeln!(fc_file, "{line}").map_err(|e| format!("write jsonl: {e}"))?;
    }

    // 3. net_sessions.jsonl
    let mut ns_file = File::create(dir.join("net_sessions.jsonl"))
        .map_err(|e| format!("create net_sessions.jsonl: {e}"))?;
    for ns in &snap.net_sessions {
        let line = serde_json::to_string(ns).map_err(|e| format!("jsonl error: {e}"))?;
        writeln!(ns_file, "{line}").map_err(|e| format!("write net jsonl: {e}"))?;
    }

    // 4. log_deltas.txt
    let mut log_txt = String::new();
    for ld in &snap.log_deltas {
        log_txt.push_str(&format!(
            "=== {} | inode={} offset={}->{} bytes={} rotated={} truncated={} ===\n",
            ld.path,
            ld.inode,
            ld.start_offset,
            ld.end_offset,
            ld.delta_bytes,
            ld.rotated,
            ld.truncated
        ));
        log_txt.push_str(&ld.content);
        if !ld.content.ends_with('\n') {
            log_txt.push('\n');
        }
    }
    if snap.log_deltas.is_empty() {
        log_txt.push_str("无目标日志新增内容\n");
    }
    fs::write(dir.join("log_deltas.txt"), &log_txt)
        .map_err(|e| format!("write log_deltas.txt: {e}"))?;

    let signals = compute_signals(snap);

    // 5. process_timeline.svg
    let svg = render_svg(snap, &signals);
    fs::write(dir.join("process_timeline.svg"), &svg)
        .map_err(|e| format!("write process_timeline.svg: {e}"))?;

    // 6. Shared report_data.js (works cleanly via file:// with zero CORS and no JSON duplication)
    let data_js = build_report_data_js_with_signals(snap, &signals, None, None)?;
    fs::write(dir.join("report_data.js"), &data_js)
        .map_err(|e| format!("write report_data.js: {e}"))?;

    // 7. Three dedicated offline HTML pages
    fs::write(dir.join("report.html"), render_overview_html())
        .map_err(|e| format!("write report.html: {e}"))?;
    fs::write(dir.join("tree.html"), render_tree_html())
        .map_err(|e| format!("write tree.html: {e}"))?;
    fs::write(dir.join("trace.html"), render_trace_html())
        .map_err(|e| format!("write trace.html: {e}"))?;

    Ok(())
}

pub fn build_report_data_js_range(
    snap: &SnapshotPayload,
    query_start_ms: Option<u64>,
    query_end_ms: Option<u64>,
) -> Result<String, String> {
    let signals = compute_signals(snap);
    build_report_data_js_with_signals(snap, &signals, query_start_ms, query_end_ms)
}

fn build_report_data_js_with_signals(
    snap: &SnapshotPayload,
    signals: &HashMap<u64, ProcSignalView>,
    query_start_ms: Option<u64>,
    query_end_ms: Option<u64>,
) -> Result<String, String> {
    let data_json = build_embedded_data_json(snap, signals, query_start_ms, query_end_ms)?;
    Ok(format!("window.SNAP_DATA = {data_json};\n"))
}

pub fn render_svg_from_snap(snap: &SnapshotPayload) -> String {
    let signals = compute_signals(snap);
    render_svg(snap, &signals)
}

pub(crate) fn is_external_dst(dst: &str) -> bool {
    if dst.is_empty() || dst == "-" || dst.starts_with('/') {
        return false;
    }
    let ip = if let Some(rest) = dst.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        dst.split(':').next().unwrap_or("")
    };
    if ip.is_empty()
        || ip == "0.0.0.0"
        || ip == "::"
        || ip == "::1"
        || ip.starts_with("127.")
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("fe80:")
    {
        return false;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|x| x.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return false;
            }
        }
    }
    true
}

fn is_sensitive_path(path: &str) -> bool {
    path.starts_with("/etc/")
        || path.starts_with("/root/.ssh/")
        || path.starts_with("/var/spool/cron/")
        || path.starts_with("/usr/local/bin/")
        || path.starts_with("/usr/bin/")
}

fn is_tmp_exec(path: &str) -> bool {
    path.starts_with("/tmp/") || path.starts_with("/var/tmp/") || path.starts_with("/dev/shm/")
}

pub(crate) fn compute_signals(snap: &SnapshotPayload) -> HashMap<u64, ProcSignalView> {
    let mut fc_by_proc: HashMap<u64, Vec<&FileChangeView>> = HashMap::new();
    for fc in &snap.file_changes {
        fc_by_proc.entry(fc.proc_id).or_default().push(fc);
    }
    let mut ns_by_pid: HashMap<u32, Vec<&NetSessionView>> = HashMap::new();
    for ns in &snap.net_sessions {
        if ns.pid > 0 {
            ns_by_pid.entry(ns.pid).or_default().push(ns);
        }
    }

    let mut out = HashMap::with_capacity(snap.procs.len());
    for p in &snap.procs {
        let mut score = 0u32;
        let mut tags: Vec<&'static str> = Vec::new();
        let mut write_ops = 0u64;
        let mut read_ops = 0u64;
        let mut del_rename_ops = 0u64;
        let mut sensitive_write = false;
        let mut high_freq_write = false;

        if is_tmp_exec(&p.exec_path) {
            score += 50;
            tags.push("临时目录执行");
        }
        if p.exec_path.contains("memfd:") {
            score += 65;
            tags.push("内存文件执行");
        }
        if p.exec_path.contains("(deleted)") {
            score += 55;
            tags.push("已删镜像执行");
        }
        if p.exec_path.starts_with("/proc/") {
            score += 55;
            tags.push("描述符执行");
        }

        if let Some(fcs) = fc_by_proc.get(&p.proc_id) {
            for fc in fcs {
                if fc.op == "read" {
                    read_ops += fc.count;
                } else {
                    write_ops += fc.count;
                    if fc.op == "unlink" || fc.op == "rmdir" || fc.op == "rename" {
                        del_rename_ops += fc.count;
                    }
                    if is_sensitive_path(&fc.path) || is_sensitive_path(&fc.aux_path) {
                        sensitive_write = true;
                    }
                    if fc.count >= 20 {
                        high_freq_write = true;
                    }
                }
            }
        }

        if sensitive_write {
            score += 35;
            tags.push("系统目录改动");
        }
        if del_rename_ops > 0 {
            score += 22;
            tags.push("删除或重命名");
        }
        if high_freq_write {
            score += 18;
            tags.push("高频写入");
        } else if write_ops > 0 {
            score += 8;
        }

        let mut net_ops = 0u64;
        let mut ext_net_ops = 0u64;
        let mut has_listen = false;
        if let Some(nss) = ns_by_pid.get(&p.pid) {
            for ns in nss {
                net_ops += 1;
                if ns.direction == "listen" {
                    has_listen = true;
                }
                if ns.proto != "unix" && ns.direction == "outbound" && is_external_dst(&ns.dst) {
                    ext_net_ops += 1;
                }
            }
        }
        if ext_net_ops > 0 {
            score += 30;
            tags.push("外部连接");
        }
        if has_listen {
            score += 20;
            tags.push("监听端口");
        }
        if net_ops > 0 && ext_net_ops == 0 && !has_listen {
            score += 6;
        }

        if let Some(exit_ns) = p.exit_ts_ns {
            let life_ms = exit_ns.saturating_sub(p.birth_ts_ns) / 1_000_000;
            if !p.from_proc_scan && life_ms < 2000 && (write_ops > 0 || net_ops > 0) {
                score += 10;
                tags.push("短生命周期");
            }
        }

        if !p.from_proc_scan && p.exec_ts_ns.is_some() && score == 0 {
            score = 1;
        }

        let mut has_memfd = false;
        let mut has_rwx = false;
        let mut has_exec_mem = false;
        let mut has_inject = false;
        let jit_comm = matches!(
            p.comm.as_str(),
            "node" | "chrome" | "chromium" | "java" | "python3" | "bun" | "deno"
        );
        for me in &snap.mem_events {
            if me.proc_id != p.proc_id {
                continue;
            }
            match me.kind.as_str() {
                "memfd_create" => has_memfd = true,
                "mmap_exec" | "mprotect_exec" => {
                    has_exec_mem = true;
                    if me.rwx {
                        has_rwx = true;
                    }
                }
                "ptrace" | "vm_writev" => has_inject = true,
                _ => {}
            }
        }
        if has_memfd {
            score += 25;
            tags.push("创建内存文件");
        }
        if has_inject {
            score += 50;
            tags.push("跨进程内存操作");
        }
        if has_rwx {
            score += if jit_comm { 12 } else { 45 };
            tags.push(if jit_comm { "JIT 可写执行" } else { "可写可执行内存" });
        } else if has_exec_mem {
            score += if jit_comm { 4 } else { 20 };
            tags.push(if jit_comm { "JIT 运行时" } else { "匿名可执行映射" });
        }

        let has_key_change = write_ops > 0
            || net_ops > 0
            || has_memfd
            || has_inject
            || has_rwx
            || is_tmp_exec(&p.exec_path)
            || p.exec_path.contains("memfd:")
            || p.exec_path.contains("(deleted)");
        out.insert(
            p.proc_id,
            ProcSignalView {
                proc_id: p.proc_id,
                score,
                tags: tags.into_iter().map(|s| s.to_owned()).collect(),
                write_ops,
                read_ops,
                net_ops,
                ext_net_ops,
                del_rename_ops,
                has_key_change,
            },
        );
    }
    out
}

fn boot_to_unix_ms(snap: &SnapshotPayload, ts_ns: u64) -> i64 {
    let delta_ms = (ts_ns as i128 - snap.boot_now_ns as i128) / 1_000_000;
    snap.generated_unix_ms as i64 + delta_ms as i64
}

fn fmt_local_hms(unix_ms: i64) -> String {
    let secs = (unix_ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::localtime_r(&secs, &mut tm);
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn active_time_bounds(snap: &SnapshotPayload) -> (u64, u64) {
    let mut t_min = snap.boot_now_ns;
    for p in &snap.procs {
        if let Some(t) = p.exec_ts_ns {
            if t >= snap.window_start_ns && t < t_min {
                t_min = t;
            }
        } else if !p.from_proc_scan && p.birth_ts_ns >= snap.window_start_ns && p.birth_ts_ns < t_min
        {
            t_min = p.birth_ts_ns;
        }
    }
    for fc in &snap.file_changes {
        if fc.first_ts_ns >= snap.window_start_ns && fc.first_ts_ns < t_min {
            t_min = fc.first_ts_ns;
        }
    }
    for ns in &snap.net_sessions {
        if ns.open_ts_ns >= snap.window_start_ns && ns.open_ts_ns < t_min {
            t_min = ns.open_ts_ns;
        }
    }
    if t_min >= snap.boot_now_ns {
        t_min = snap.window_start_ns;
    } else {
        t_min = t_min.saturating_sub(1_000_000_000).max(snap.window_start_ns);
    }
    let t_max = snap.boot_now_ns.max(t_min + 1_000_000_000);
    (t_min, t_max)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn build_embedded_data_json(
    snap: &SnapshotPayload,
    signals: &HashMap<u64, ProcSignalView>,
    query_start_ms: Option<u64>,
    query_end_ms: Option<u64>,
) -> Result<String, String> {
    let (t_min, t_max) = active_time_bounds(snap);
    let q_end_ms = query_end_ms.unwrap_or(snap.generated_unix_ms);
    let q_start_ms = query_start_ms.unwrap_or_else(|| q_end_ms.saturating_sub(snap.window_secs.saturating_mul(1000)));
    let window_merged_events: u64 = snap
        .file_changes
        .iter()
        .map(|fc| fc.count.saturating_sub(1))
        .sum();
    let mut writes: Vec<&FileChangeView> = Vec::new();
    let mut reads: Vec<&FileChangeView> = Vec::new();
    for fc in &snap.file_changes {
        if fc.op == "read" {
            reads.push(fc);
        } else {
            writes.push(fc);
        }
    }
    let total_reads = reads.len();
    let reads_trimmed = total_reads > MAX_HTML_READ_RECORDS;
    let reads_slice = if reads_trimmed {
        &reads[total_reads - MAX_HTML_READ_RECORDS..]
    } else {
        &reads[..]
    };

    let mut embedded_fcs: Vec<&FileChangeView> = Vec::with_capacity(writes.len() + reads_slice.len());
    embedded_fcs.extend(writes.iter().copied());
    embedded_fcs.extend(reads_slice.iter().copied());

    let mut sig_list: Vec<&ProcSignalView> = signals.values().collect();
    sig_list.sort_by_key(|s| s.proc_id);

    #[derive(Serialize)]
    struct EmbeddedData<'a> {
        generated_unix_ms: u64,
        boot_now_ns: u64,
        t_min_ns: u64,
        t_max_ns: u64,
        query_start_ms: u64,
        query_end_ms: u64,
        custom_range: bool,
        window_secs: u64,
        prefix_filter: &'a str,
        stats: &'a crate::timeline::DaemonStats,
        procs: &'a [ProcView],
        signals: &'a [&'a ProcSignalView],
        file_changes: &'a [&'a FileChangeView],
        net_sessions: &'a [NetSessionView],
        mem_events: &'a [crate::timeline::MemEventView],
        log_deltas: &'a [crate::timeline::LogDeltaView],
        total_write_records: usize,
        total_read_records: usize,
        window_merged_events: u64,
        reads_trimmed: bool,
    }

    let payload = EmbeddedData {
        generated_unix_ms: snap.generated_unix_ms,
        boot_now_ns: snap.boot_now_ns,
        t_min_ns: t_min,
        t_max_ns: t_max,
        query_start_ms: q_start_ms,
        query_end_ms: q_end_ms,
        custom_range: query_start_ms.is_some() && query_end_ms.is_some(),
        window_secs: snap.window_secs,
        prefix_filter: &snap.prefix_filter,
        stats: &snap.stats,
        procs: &snap.procs,
        signals: &sig_list,
        file_changes: &embedded_fcs,
        net_sessions: &snap.net_sessions,
        mem_events: &snap.mem_events,
        log_deltas: &snap.log_deltas,
        total_write_records: writes.len(),
        total_read_records: total_reads,
        window_merged_events,
        reads_trimmed,
    };

    let s = serde_json::to_string(&payload).map_err(|e| format!("json serialize: {e}"))?;
    Ok(s.replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

fn render_svg(snap: &SnapshotPayload, signals: &HashMap<u64, ProcSignalView>) -> String {
    let (t_min, t_max) = active_time_bounds(snap);
    let span = (t_max - t_min).max(1) as f64;

    let mut ordered: Vec<&ProcView> = snap.procs.iter().collect();
    ordered.sort_by(|a, b| {
        let sa = signals.get(&a.proc_id).map(|s| s.score).unwrap_or(0);
        let sb = signals.get(&b.proc_id).map(|s| s.score).unwrap_or(0);
        sb.cmp(&sa)
            .then_with(|| b.birth_ts_ns.cmp(&a.birth_ts_ns))
    });
    let display_rows: Vec<&ProcView> = ordered.into_iter().take(SVG_MAX_ROWS).collect();

    let hist_h = 84usize;
    let header_h = 44usize;
    let row_h = 26usize;
    let bottom_pad = 30usize;
    let left_w = 340usize;
    let chart_w = 780usize;
    let right_pad = 24usize;
    let total_w = left_w + chart_w + right_pad;
    let rows_top = header_h + hist_h;
    let total_h = (rows_top + display_rows.len().max(1) * row_h + bottom_pad).max(200);

    let x_for = |ts: u64| -> f64 {
        let c = ts.clamp(t_min, t_max);
        left_w as f64 + ((c - t_min) as f64 / span) * chart_w as f64
    };

    let mut b_proc = vec![0u32; BUCKET_COUNT];
    let mut b_write = vec![0u32; BUCKET_COUNT];
    let mut b_net = vec![0u32; BUCKET_COUNT];
    let bucket_of = |ts: u64| -> usize {
        let frac = ((ts.clamp(t_min, t_max) - t_min) as f64 / span).clamp(0.0, 0.9999);
        (frac * BUCKET_COUNT as f64) as usize
    };
    for p in &snap.procs {
        if !p.from_proc_scan {
            b_proc[bucket_of(p.exec_ts_ns.unwrap_or(p.birth_ts_ns))] += 1;
        }
    }
    for fc in &snap.file_changes {
        if fc.op != "read" {
            b_write[bucket_of(fc.first_ts_ns)] += 1;
        }
    }
    for ns in &snap.net_sessions {
        b_net[bucket_of(ns.open_ts_ns)] += 1;
    }
    let max_bucket = (0..BUCKET_COUNT)
        .map(|i| b_proc[i] + b_write[i] + b_net[i])
        .max()
        .unwrap_or(1)
        .max(1) as f64;

    let mut fc_by_proc: HashMap<u64, Vec<&FileChangeView>> = HashMap::new();
    for fc in &snap.file_changes {
        if fc.op != "read" {
            fc_by_proc.entry(fc.proc_id).or_default().push(fc);
        }
    }
    let mut net_by_pid: HashMap<u32, Vec<&NetSessionView>> = HashMap::new();
    for ns in &snap.net_sessions {
        if ns.pid > 0 {
            net_by_pid.entry(ns.pid).or_default().push(ns);
        }
    }

    let t_start_str = fmt_local_hms(boot_to_unix_ms(snap, t_min));
    let t_end_str = fmt_local_hms(boot_to_unix_ms(snap, t_max));

    let mut s = String::new();
    s.push_str(&format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="{total_h}" viewBox="0 0 {total_w} {total_h}" style="font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:#0f141b; color:#d8dee9;">"##
    ));
    s.push_str(&format!(
        r##"<rect x="0" y="0" width="{total_w}" height="{total_h}" fill="#0f141b"/>
<text x="16" y="25" font-size="13" font-weight="600" fill="#e5e9f0">关键变化时间轴 | {t_start_str} - {t_end_str} | 重点进程 {}/{}</text>
<text x="16" y="{}" font-size="11" fill="#8b99ad">变化密度分布</text>
<text x="16" y="{}" font-size="10" fill="#64748b">按关键变化优先级排序</text>
<line x1="0" y1="{header_h}" x2="{total_w}" y2="{header_h}" stroke="#222c3a" stroke-width="1"/>
<line x1="0" y1="{rows_top}" x2="{total_w}" y2="{rows_top}" stroke="#222c3a" stroke-width="1"/>
<line x1="{left_w}" y1="0" x2="{left_w}" y2="{total_h}" stroke="#222c3a" stroke-width="1"/>"##,
        display_rows.len(),
        snap.procs.len(),
        header_h + 36,
        header_h + 54
    ));

    s.push_str(&format!(
        r##"<rect x="{}" y="15" width="10" height="8" rx="1" fill="#10b981"/><text x="{}" y="23" font-size="10" fill="#9fb0c7">新建进程</text>
<rect x="{}" y="15" width="10" height="8" rx="1" fill="#f59e0b"/><text x="{}" y="23" font-size="10" fill="#9fb0c7">文件增删改</text>
<rect x="{}" y="15" width="10" height="8" rx="1" fill="#a78bfa"/><text x="{}" y="23" font-size="10" fill="#9fb0c7">网络会话</text>
<rect x="{}" y="15" width="10" height="8" rx="1" fill="#ef4444"/><text x="{}" y="23" font-size="10" fill="#9fb0c7">高优先级信号</text>"##,
        left_w + 16,
        left_w + 30,
        left_w + 90,
        left_w + 104,
        left_w + 174,
        left_w + 188,
        left_w + 248,
        left_w + 262
    ));

    for i in 0..=6 {
        let frac = i as f64 / 6.0;
        let x = left_w as f64 + frac * chart_w as f64;
        let ts = t_min + (span * frac) as u64;
        let label = fmt_local_hms(boot_to_unix_ms(snap, ts));
        s.push_str(&format!(
            r##"<line x1="{x:.1}" y1="{header_h}" x2="{x:.1}" y2="{}" stroke="#1b2330" stroke-width="1"/>
<text x="{x:.1}" y="{}" font-size="10" fill="#7c8a9e" text-anchor="middle">{label}</text>"##,
            total_h - bottom_pad,
            total_h - 10
        ));
    }

    let bw = chart_w as f64 / BUCKET_COUNT as f64;
    let hist_base = (rows_top - 6) as f64;
    let max_bar_h = (hist_h - 14) as f64;
    for i in 0..BUCKET_COUNT {
        let x = left_w as f64 + i as f64 * bw + 1.0;
        let w = (bw - 2.0).max(2.0);
        let mut y_cur = hist_base;
        for (val, color) in [
            (b_proc[i], "#10b981"),
            (b_write[i], "#f59e0b"),
            (b_net[i], "#a78bfa"),
        ] {
            if val == 0 {
                continue;
            }
            let h = (val as f64 / max_bucket * max_bar_h).max(2.0);
            y_cur -= h;
            s.push_str(&format!(
                r##"<rect x="{x:.1}" y="{y_cur:.1}" width="{w:.1}" height="{h:.1}" rx="1" fill="{color}" opacity="0.9"/>"##
            ));
        }
    }

    for (idx, p) in display_rows.iter().enumerate() {
        let y = rows_top + idx * row_h;
        let mid_y = y + row_h / 2;
        let sig = signals.get(&p.proc_id);
        let score = sig.map(|x| x.score).unwrap_or(0);
        let accent = if score >= 50 {
            "#ef4444"
        } else if score >= 25 {
            "#f59e0b"
        } else if score >= 8 {
            "#3b82f6"
        } else {
            "#475569"
        };

        if idx % 2 == 1 {
            s.push_str(&format!(
                r##"<rect x="0" y="{y}" width="{total_w}" height="{row_h}" fill="#141b24"/>"##
            ));
        }
        s.push_str(&format!(
            r##"<rect x="0" y="{}" width="3" height="{}" fill="{accent}"/>"##,
            y + 2,
            row_h - 4
        ));

        let ts_label = fmt_local_hms(boot_to_unix_ms(snap, p.exec_ts_ns.unwrap_or(p.birth_ts_ns)));
        let label = format!("{ts_label} {} {}", p.pid, p.comm);
        let short_label: String = if label.chars().count() > 28 {
            let mut t: String = label.chars().take(27).collect();
            t.push('…');
            t
        } else {
            label
        };
        s.push_str(&format!(
            r##"<text x="12" y="{}" font-size="11" fill="{}">{}</text>"##,
            mid_y + 4,
            if score >= 25 { "#f1f5f9" } else { "#9fb0c7" },
            xml_escape(&short_label)
        ));

        if let Some(sv) = sig {
            if sv.write_ops > 0 || sv.net_ops > 0 {
                let b = format!("改:{} 网:{}", sv.write_ops, sv.net_ops);
                s.push_str(&format!(
                    r##"<text x="{}" y="{}" font-size="10" fill="{}" text-anchor="end">{b}</text>"##,
                    left_w - 8,
                    mid_y + 3,
                    if score >= 25 { "#fbbf24" } else { "#7c8a9e" }
                ));
            }
        }

        let x1 = x_for(p.birth_ts_ns);
        let x2 = x_for(p.exit_ts_ns.unwrap_or(t_max));
        let w = (x2 - x1).max(3.0);
        s.push_str(&format!(
            r##"<rect x="{x1:.1}" y="{}" width="{w:.1}" height="8" rx="2" fill="{accent}" opacity="0.55"><title>pid={} comm={} exec={}</title></rect>"##,
            mid_y - 4,
            p.pid,
            xml_escape(&p.comm),
            xml_escape(&p.exec_path)
        ));

        if let Some(ex) = p.exec_ts_ns {
            let xe = x_for(ex);
            let my = mid_y as f64;
            s.push_str(&format!(
                r##"<polygon points="{xe:.1},{:.1} {:.1},{my:.1} {xe:.1},{:.1} {:.1},{my:.1}" fill="#10b981"/>"##,
                my - 4.5,
                xe + 4.0,
                my + 4.5,
                xe - 4.0
            ));
        }
        if let Some(fcs) = fc_by_proc.get(&p.proc_id) {
            for fc in fcs.iter().take(30) {
                let xf = x_for(fc.first_ts_ns);
                let col = if fc.op == "unlink" || fc.op == "rmdir" || fc.op == "rename" {
                    "#ef4444"
                } else {
                    "#f59e0b"
                };
                s.push_str(&format!(
                    r##"<circle cx="{xf:.1}" cy="{mid_y}" r="3.2" fill="{col}"/>"##
                ));
            }
        }
        if let Some(nss) = net_by_pid.get(&p.pid) {
            for ns in nss.iter().take(25) {
                let xn = x_for(ns.open_ts_ns);
                let col = if is_external_dst(&ns.dst) {
                    "#ef4444"
                } else {
                    "#a78bfa"
                };
                s.push_str(&format!(
                    r##"<rect x="{:.1}" y="{}" width="6" height="6" fill="{col}"/>"##,
                    xn - 3.0,
                    mid_y - 3
                ));
            }
        }
    }

    s.push_str("</svg>");
    s
}

const SHARED_CSS: &str = r##"
  :root {
    color-scheme: dark;
    --bg: #0b0f14;
    --panel: #111720;
    --panel2: #151d28;
    --line: #222d3c;
    --text: #dce3ec;
    --muted: #8492a6;
    --blue: #3b82f6;
    --green: #10b981;
    --amber: #f59e0b;
    --purple: #a78bfa;
    --sky: #38bdf8;
    --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 14px 20px 36px; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 13px; }
  a { color: inherit; text-decoration: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .nowrap { white-space: nowrap; }
  .muted { color: var(--muted); }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .center { text-align: center; font-variant-numeric: tabular-nums; }
  .path { word-break: break-all; min-width: 240px; }

  .navbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; padding-bottom: 12px; margin-bottom: 14px; border-bottom: 1px solid var(--line); }
  .nav-left { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
  .nav-title { font-size: 17px; font-weight: 600; color: #f1f5f9; }
  .nav-links { display: flex; gap: 6px; }
  .nav-link { padding: 5px 12px; border-radius: 5px; border: 1px solid transparent; font-size: 12px; color: #9fb0c7; white-space: nowrap; }
  .nav-link:hover { background: var(--panel2); color: #f1f5f9; }
  .nav-link.active { background: #172a43; border-color: var(--blue); color: #f8fafc; font-weight: 500; }
  .meta { color: var(--muted); font-size: 12px; }

  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(126px, 1fr)); gap: 8px; margin-bottom: 12px; }
  .metric { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; }
  .metric.click { cursor: pointer; }
  .metric.click:hover { border-color: var(--blue); background: var(--panel2); }
  .metric .k { font-size: 11px; color: var(--muted); margin-bottom: 3px; }
  .metric .v { font-size: 16px; font-weight: 600; font-family: ui-monospace, Menlo, monospace; color: #f1f5f9; }
  .metric.warn .v { color: #fbbf24; }
  .metric.crit .v { color: #f87171; }

  .section { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; margin-bottom: 12px; overflow: hidden; }
  .sec-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; padding: 8px 12px; background: var(--panel2); border-bottom: 1px solid var(--line); flex-shrink: 0; }
  .sec-title { font-size: 13px; font-weight: 600; color: #e5e9f0; white-space: nowrap; }
  .controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  button.btn, a.btn { display: inline-block; background: var(--panel); border: 1px solid #2b3748; color: #cbd5e1; padding: 4px 9px; border-radius: 4px; font-size: 11px; cursor: pointer; white-space: nowrap; }
  button.btn:hover, a.btn:hover { border-color: #47586f; color: #f8fafc; }
  button.btn.active { background: #1d3557; border-color: var(--blue); color: #f8fafc; }
  input[type=search] { background: var(--bg); border: 1px solid #2b3748; color: var(--text); padding: 4px 9px; border-radius: 4px; font-size: 12px; width: 230px; }

  .badge { display: inline-block; white-space: nowrap; font-size: 10px; padding: 1px 6px; border-radius: 3px; background: #1e293b; color: #cbd5e1; }
  .badge-red { background: #3b1c1f; color: #fca5a5; }
  .badge-amber { background: #3a2d13; color: #fcd34d; }
  .badge-purple { background: #291f42; color: #c4b5fd; }
  .badge-green { background: #123326; color: #6ee7b7; }
  .badge-blue { background: #172d47; color: #93c5fd; }
  .badge-cyan { background: #0f2933; color: #67e8f9; border-color: #0e7490; }

  .btn-sep { width: 1px; height: 18px; background: #2b3748; margin: 0 2px; display: inline-block; }
  .filter-summary { padding: 6px 10px; font-size: 11px; color: var(--muted); border-bottom: 1px solid #19222e; background: #0f151d; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .table-wrap { overflow: auto; max-height: 520px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 7px 10px; border-bottom: 1px solid #19222e; text-align: left; vertical-align: middle; }
  th.num, td.num { text-align: right; }
  th.center, td.center { text-align: center; }
  th { position: sticky; top: 0; background: #141b25; color: #94a3b8; font-weight: 500; z-index: 1; white-space: nowrap; }
  tr.click-row { cursor: pointer; }
  tr.click-row:hover { background: #161f2b; }

  .hist-wrap { padding: 10px 12px 6px; }
  .hist-bars { display: grid; grid-template-columns: repeat(48, 1fr); gap: 2px; height: 86px; align-items: end; padding: 4px 0; border-bottom: 1px solid var(--line); cursor: pointer; }
  .hbar { display: flex; flex-direction: column-reverse; height: 100%; justify-content: flex-start; border-radius: 2px 2px 0 0; overflow: hidden; opacity: 0.9; }
  .hbar:hover { background: #1a2432; }
  .hbar.dim { opacity: 0.25; }
  .hbar.sel { outline: 1px solid #f1f5f9; opacity: 1; }
  .hseg-p { background: var(--green); }
  .hseg-w { background: var(--amber); }
  .hseg-n { background: var(--purple); }
  .hist-axis { display: flex; justify-content: space-between; font-size: 10px; color: var(--muted); padding-top: 4px; }
  .legend { display: flex; gap: 12px; font-size: 11px; color: var(--muted); align-items: center; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 2px; margin-right: 4px; }
  .dt-input { color-scheme: dark; background: #0f1621; border: 1px solid var(--line); color: var(--fg); border-radius: 5px; padding: 3px 6px; font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  pre { margin: 0; padding: 12px; background: #0d1219; color: #cbd5e1; overflow-x: auto; max-height: 360px; font-size: 12px; line-height: 1.45; }
"##;

const SHARED_JS: &str = r##"
function getRangeParam() {
  const r = new URLSearchParams(location.search).get('range');
  return ['15m','1h','6h','24h','7d'].includes(r) ? r : '15m';
}
function getCustomRangeParams() {
  const sp = new URLSearchParams(location.search);
  const s = Number(sp.get('start_ms'));
  const e = Number(sp.get('end_ms'));
  if (Number.isFinite(s) && Number.isFinite(e) && s > 0 && e > s) {
    return { startMs: Math.floor(s), endMs: Math.floor(e) };
  }
  return null;
}
function toLocalInputVal(ms) {
  const d = new Date(ms);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function rangeLabelZh(r) {
  return ({'15m':'近 15 分钟','1h':'近 1 小时','6h':'近 6 小时','24h':'近 24 小时','7d':'近 7 天'})[r] || r;
}
function pageUrl(page, extra = '') {
  const cr = getCustomRangeParams();
  const q = [];
  if (cr) {
    q.push(`start_ms=${cr.startMs}`, `end_ms=${cr.endMs}`);
  } else {
    const r = getRangeParam();
    if (r !== '15m') q.push(`range=${r}`);
  }
  if (extra) q.push(extra);
  return q.length ? `${page}?${q.join('&')}` : page;
}
function syncNavLinks() {
  const cr = getCustomRangeParams();
  const r = getRangeParam();
  document.querySelectorAll('.nav-link').forEach(a => {
    const base = a.getAttribute('data-page');
    if (base) a.href = pageUrl(base);
  });
  document.querySelectorAll('[data-range]').forEach(b => {
    b.classList.toggle('active', !cr && b.getAttribute('data-range') === r);
  });
  const sEl = document.getElementById('customStart');
  const eEl = document.getElementById('customEnd');
  const rst = document.getElementById('btnResetRange');
  if (sEl && eEl) {
    if (cr) {
      sEl.value = toLocalInputVal(cr.startMs);
      eEl.value = toLocalInputVal(cr.endMs);
    } else if (DATA && DATA.query_start_ms && DATA.query_end_ms) {
      sEl.value = toLocalInputVal(DATA.query_start_ms);
      eEl.value = toLocalInputVal(DATA.query_end_ms);
    }
  }
  if (rst) rst.style.display = cr ? '' : 'none';
}
function switchRange(r) {
  const params = new URLSearchParams(location.search);
  params.delete('start_ms');
  params.delete('end_ms');
  if (r === '15m') params.delete('range');
  else params.set('range', r);
  const qs = params.toString();
  location.href = qs ? `${location.pathname}?${qs}` : location.pathname;
}
function applyCustomRange() {
  const sEl = document.getElementById('customStart');
  const eEl = document.getElementById('customEnd');
  if (!sEl || !eEl || !sEl.value || !eEl.value) {
    alert('请选择完整的开始与结束时间');
    return;
  }
  const sMs = new Date(sEl.value).getTime();
  const eMs = new Date(eEl.value).getTime();
  if (!Number.isFinite(sMs) || !Number.isFinite(eMs) || eMs <= sMs) {
    alert('结束时间必须晚于开始时间');
    return;
  }
  const params = new URLSearchParams(location.search);
  params.delete('range');
  params.set('start_ms', String(Math.floor(sMs)));
  params.set('end_ms', String(Math.floor(eMs)));
  location.href = `${location.pathname}?${params.toString()}`;
}
function renderMetaBar() {
  syncNavLinks();
  const el = document.getElementById('navMeta');
  if (!el) return;
  const pf = DATA.prefix_filter || '全部非伪文件系统';
  const targetMin = Math.round(DATA.stats.window_secs / 60);
  const qStartMs = DATA.query_start_ms || (DATA.generated_unix_ms - DATA.window_secs * 1000);
  const qEndMs = DATA.query_end_ms || DATA.generated_unix_ms;
  const tag = DATA.custom_range ? '自定义窗口' : `热窗口 ${targetMin}m`;
  el.textContent = `${tag} | 查询 ${fmtMsDateTime(qStartMs, true)} 至 ${fmtMsDateTime(qEndMs, true)} | 实际数据 ${fmtTime(DATA.t_min_ns)} 至 ${fmtTime(DATA.t_max_ns)} | 过滤：${pf}`;
}
function loadSnapData(cb) {
  const cr = getCustomRangeParams();
  const r = getRangeParam();
  const s = document.createElement('script');
  if (location.protocol === 'file:') {
    s.src = 'report_data.js';
  } else if (cr) {
    s.src = `report_data.js?start_ms=${cr.startMs}&end_ms=${cr.endMs}`;
  } else if (r === '15m') {
    s.src = 'report_data.js';
  } else {
    s.src = `report_data.js?range=${encodeURIComponent(r)}`;
  }
  s.onload = () => { DATA = window.SNAP_DATA; initDataMaps(); cb(); };
  document.head.appendChild(s);
}
let DATA = null;
let procMap = new Map();
let sigMap = new Map();
let childrenMap = new Map();
let filesByProc = new Map();
let netsByPid = new Map();
let memsByProc = new Map();
function debounce(fn, wait = 120) {
  let timer = null;
  return function(...args) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => fn.apply(this, args), wait);
  };
}
function initDataMaps() {
  procMap = new Map(DATA.procs.map(p => [p.proc_id, p]));
  sigMap = new Map(DATA.signals.map(s => [s.proc_id, s]));
  childrenMap = new Map();
  filesByProc = new Map();
  netsByPid = new Map();
  memsByProc = new Map();
  for (const p of DATA.procs) {
    const k = p.parent_proc_id && procMap.has(p.parent_proc_id) ? p.parent_proc_id : 0;
    if (!childrenMap.has(k)) childrenMap.set(k, []);
    childrenMap.get(k).push(p);
  }
  for (const arr of childrenMap.values()) {
    arr.sort((a, b) => a.birth_ts_ns - b.birth_ts_ns);
  }
  for (const fc of DATA.file_changes) {
    let a = filesByProc.get(fc.proc_id);
    if (!a) { a = []; filesByProc.set(fc.proc_id, a); }
    a.push(fc);
  }
  for (const ns of DATA.net_sessions) {
    let a = netsByPid.get(ns.pid);
    if (!a) { a = []; netsByPid.set(ns.pid, a); }
    a.push(ns);
  }
  for (const me of (DATA.mem_events || [])) {
    let a = memsByProc.get(me.proc_id);
    if (!a) { a = []; memsByProc.set(me.proc_id, a); }
    a.push(me);
  }
}

function wallMs(tsNs) {
  return DATA.generated_unix_ms + (tsNs - DATA.boot_now_ns) / 1e6;
}
function is_cross_day() {
  if (!DATA) return false;
  const sMs = DATA.query_start_ms || (DATA.generated_unix_ms - DATA.window_secs * 1000);
  const eMs = DATA.query_end_ms || DATA.generated_unix_ms;
  const a = new Date(sMs);
  const b = new Date(eMs);
  return a.getFullYear() !== b.getFullYear() || a.getMonth() !== b.getMonth() || a.getDate() !== b.getDate();
}
function fmtMsDateTime(ms, forceDate = false) {
  const d = new Date(ms);
  const p = n => String(n).padStart(2, '0');
  const hms = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  if (forceDate || is_cross_day()) {
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${hms}`;
  }
  return hms;
}
function fmtDateTime(tsNs, withMs = false, forceDate = false) {
  const d = new Date(wallMs(tsNs));
  const p = n => String(n).padStart(2, '0');
  const hms = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  const t = withMs ? `${hms}.${String(d.getMilliseconds()).padStart(3, '0')}` : hms;
  if (forceDate || is_cross_day()) {
    return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${t}`;
  }
  return t;
}
function fmtTime(tsNs, withMs = false) {
  return fmtDateTime(tsNs, withMs, false);
}
function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function isExtDst(dst) {
  if (!dst || dst === '-' || dst.startsWith('/')) return false;
  const ip = dst.startsWith('[') ? dst.slice(1).split(']')[0] : dst.split(':')[0];
  if (!ip || ip === '0.0.0.0' || ip === '::' || ip === '::1' || ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('fe80:')) return false;
  if (ip.startsWith('172.')) {
    const m = parseInt(ip.split('.')[1], 10);
    if (m >= 16 && m <= 31) return false;
  }
  return true;
}
function opLabel(op) {
  return ({create:'创建',open_write:'写入打开',truncate:'截断',append:'追加',unlink:'删除',rmdir:'删目录',rename:'重命名',read:'读取'})[op] || op;
}
function stateLabel(st) {
  return ({syn_sent:'发起中',established:'已建立',listen:'监听中',closing:'断开中',closed:'已断开',connect:'已连接'})[st] || st;
}
function dirLabel(d) {
  return ({outbound:'出站',inbound:'入站',listen:'监听',unix:'本地'})[d] || d;
}
function tagClass(t) {
  if (t === '临时目录执行' || t === '系统目录改动' || t === '删除或重命名' || t === '内存文件执行' || t === '已删镜像执行' || t === '描述符执行' || t === '跨进程内存操作' || t === '可写可执行内存') return 'badge-red';
  if (t === '外部连接' || t === '监听端口' || t === '创建内存文件' || t === '匿名可执行映射') return 'badge-purple';
  if (t === '高频写入' || t === 'JIT 可写执行') return 'badge-amber';
  return 'badge-blue';
}
function memKindLabel(k) {
  return ({memfd_create:'内存文件',mmap_exec:'匿名可执行映射',mprotect_exec:'改为可执行',ptrace:'PTRACE注入',vm_writev:'跨进程写入'})[k] || k;
}
function cgroupBadge(p) {
  if (!p || !p.cgroup_kind || p.cgroup_kind === 'host') return '';
  const tip = esc(p.cgroup || '');
  if (p.cgroup_kind === 'container') {
    const lbl = p.container_id ? `容器:${esc(p.container_id)}` : '容器';
    return `<span class="badge badge-cyan" title="${tip}">${lbl}</span>`;
  }
  if (p.cgroup_kind === 'service') {
    return `<span class="badge" title="${tip}">服务</span>`;
  }
  return '';
}
function matchCgScope(p, scope) {
  if (scope === 'container') return p.cgroup_kind === 'container';
  if (scope === 'host') return !p.cgroup_kind || p.cgroup_kind === 'host' || p.cgroup_kind === 'service';
  return true;
}
function renderMetaBar_UNUSED() {
  const el = document.getElementById('navMeta');
  if (!el) return;
  const pf = DATA.prefix_filter || '全部非伪文件系统';
  el.textContent = `${fmtTime(DATA.t_min_ns)} -> ${fmtTime(DATA.t_max_ns)} | 过滤：${pf} | 采集 ${DATA.stats.uptime_secs.toFixed(1)}s`;
}
"##;

pub fn render_overview_html() -> String {
    let tpl = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>总览 - 进程与文件变化快照</title>
<style>__SHARED_CSS__</style>
</head>
<body>
  <div class="navbar">
    <div class="nav-left">
      <div class="nav-title">进程与文件变化快照</div>
      <div class="nav-links">
        <a class="nav-link active" data-page="report.html" href="report.html">总览</a>
        <a class="nav-link" data-page="tree.html" href="tree.html">全局血缘树</a>
        <a class="nav-link" data-page="trace.html" href="trace.html">单进程回溯</a>
      </div>
      <div class="controls" style="margin-left:8px">
        <button class="btn" data-range="15m" onclick="switchRange('15m')">15m</button>
        <button class="btn" data-range="1h" onclick="switchRange('1h')">1h</button>
        <button class="btn" data-range="6h" onclick="switchRange('6h')">6h</button>
        <button class="btn" data-range="24h" onclick="switchRange('24h')">24h</button>
        <button class="btn" data-range="7d" onclick="switchRange('7d')">7d</button>
        <input id="customStart" class="dt-input" type="datetime-local" step="1" title="开始时间">
        <span class="muted" style="font-size:11px">至</span>
        <input id="customEnd" class="dt-input" type="datetime-local" step="1" title="结束时间">
        <button class="btn" id="btnApplyRange" onclick="applyCustomRange()">应用</button>
        <button class="btn" id="btnResetRange" onclick="switchRange('15m')" style="display:none">重置</button>
      </div>
    </div>
    <div class="meta mono" id="navMeta"></div>
  </div>

  <div class="metrics" id="metrics"></div>

  <div class="section">
    <div class="sec-head">
      <div class="sec-title">时间变化密度</div>
      <div class="controls">
        <div class="legend">
          <span><i class="dot" style="background:var(--green)"></i>新建进程</span>
          <span><i class="dot" style="background:var(--amber)"></i>文件增删改</span>
          <span><i class="dot" style="background:var(--purple)"></i>网络会话</span>
        </div>
        <button class="btn active" id="rngAll" onclick="setRangePreset('all')">全部</button>
        <button class="btn" id="rng1m" onclick="setRangePreset('1m')">近 1 分钟</button>
        <button class="btn" id="rng5m" onclick="setRangePreset('5m')">近 5 分钟</button>
        <button class="btn" onclick="jumpPeak()">定位峰值</button>
        <span class="meta mono" id="rangeLabel"></span>
      </div>
    </div>
    <div class="hist-wrap">
      <div class="hist-bars" id="histBars"></div>
      <div class="hist-axis mono" id="histAxis"></div>
    </div>
  </div>

  <div class="section">
    <div class="sec-head">
      <div class="sec-title">重点变化进程排行</div>
      <div class="controls">
        <a class="btn nav-link" data-page="tree.html" href="tree.html">打开全局血缘树</a>
        <a class="btn nav-link" data-page="trace.html" href="trace.html">打开单进程回溯</a>
      </div>
    </div>
    <div class="table-wrap" style="max-height:300px">
      <table>
        <thead><tr><th>时刻</th><th>进程</th><th>可执行文件</th><th>关键特征</th><th class="center">增删改</th><th class="center">网络</th><th class="center">读取</th><th class="center">操作</th></tr></thead>
        <tbody id="topProcs"></tbody>
      </table>
    </div>
  </div>

  <div class="section" id="detailSection">
    <div class="sec-head">
      <div class="controls">
        <button class="btn active" data-tab="files" onclick="setTab('files', this)">文件记录</button>
        <button class="btn" data-tab="net" onclick="setTab('net', this)">网络会话</button>
        <button class="btn" data-tab="mem" onclick="setTab('mem', this)">内存与注入</button>
        <button class="btn" data-tab="logs" onclick="setTab('logs', this)">目标日志增量</button>
      </div>
      <div class="controls" id="fileFilterBar">
        <button class="btn" id="opAllBtn" onclick="setFileCats('all')">全部</button>
        <button class="btn" id="opCreateBtn" onclick="toggleFileCat('create')">增</button>
        <button class="btn" id="opDeleteBtn" onclick="toggleFileCat('delete')">删</button>
        <button class="btn" id="opModifyBtn" onclick="toggleFileCat('modify')">改</button>
        <button class="btn" id="opReadBtn" onclick="toggleFileCat('read')">读</button>
        <span class="btn-sep"></span>
        <button class="btn" id="onlyMergedBtn" onclick="toggleOnlyMerged()">仅合并</button>
        <button class="btn" id="resetDetailBtn" onclick="resetDetailFilters()" style="display:none">重置筛选</button>
      </div>
      <div class="controls">
        <button class="btn" id="onlyExtBtn" onclick="toggleOnlyExt()" style="display:none">仅外部</button>
        <input id="detailSearch" type="search" placeholder="筛选当前明细" oninput="onDetailSearch()">
      </div>
    </div>
    <div class="table-wrap" id="detailWrap"></div>
  </div>

<script>__SHARED_JS__
const BUCKETS = 48;
let rangeStart = 0;
let rangeEnd = 0;
let selectedBucket = -1;
let bucketCounts = [];
let activeTab = 'files';
let fileCats = new Set(['create', 'delete', 'modify', 'read']);
let onlyMerged = false;
let onlyExt = false;

function opCategory(op) {
  if (op === 'create') return 'create';
  if (op === 'unlink' || op === 'rmdir') return 'delete';
  if (op === 'read') return 'read';
  return 'modify';
}

function inRange(ts) { return ts >= rangeStart && ts <= rangeEnd; }

function syncFileCatButtons() {
  const isAll = fileCats.size === 4;
  document.getElementById('opAllBtn').classList.toggle('active', isAll);
  // Mutual clarity: when 全部 is active, individual chips stay unlit; clicking one switches strictly to that category.
  document.getElementById('opCreateBtn').classList.toggle('active', !isAll && fileCats.has('create'));
  document.getElementById('opDeleteBtn').classList.toggle('active', !isAll && fileCats.has('delete'));
  document.getElementById('opModifyBtn').classList.toggle('active', !isAll && fileCats.has('modify'));
  document.getElementById('opReadBtn').classList.toggle('active', !isAll && fileCats.has('read'));
  document.getElementById('onlyMergedBtn').classList.toggle('active', onlyMerged);
  document.getElementById('onlyExtBtn').classList.toggle('active', onlyExt);
  const q = document.getElementById('detailSearch').value.trim();
  const hasFilter = !isAll || onlyMerged || q !== '' || (activeTab === 'net' && onlyExt);
  document.getElementById('resetDetailBtn').style.display = hasFilter ? 'inline-block' : 'none';
}

function setFileCats(mode) {
  if (mode === 'all') fileCats = new Set(['create', 'delete', 'modify', 'read']);
  else if (mode === 'writes') fileCats = new Set(['create', 'delete', 'modify']);
  else if (mode === 'read') fileCats = new Set(['read']);
  syncFileCatButtons();
  renderDetail();
}

function toggleFileCat(cat) {
  if (fileCats.size === 4) {
    // From 全部 mode, clicking a single category isolates it instead of inverting
    fileCats = new Set([cat]);
  } else if (fileCats.has(cat)) {
    fileCats.delete(cat);
    if (fileCats.size === 0) {
      fileCats = new Set(['create', 'delete', 'modify', 'read']);
    }
  } else {
    fileCats.add(cat);
  }
  syncFileCatButtons();
  renderDetail();
}

function resetDetailFilters() {
  fileCats = new Set(['create', 'delete', 'modify', 'read']);
  onlyMerged = false;
  onlyExt = false;
  document.getElementById('detailSearch').value = '';
  syncFileCatButtons();
  renderDetail();
}

function jumpDetail(tab, opts = {}) {
  onlyMerged = Boolean(opts.merged);
  onlyExt = Boolean(opts.ext);
  document.getElementById('detailSearch').value = '';
  if (opts.cats === 'writes') fileCats = new Set(['create', 'delete', 'modify']);
  else if (opts.cats === 'read') fileCats = new Set(['read']);
  else if (opts.cats === 'all') fileCats = new Set(['create', 'delete', 'modify', 'read']);
  syncFileCatButtons();
  const btn = document.querySelector(`[data-tab="${tab}"]`);
  if (btn) setTab(tab, btn);
  document.getElementById('detailSection').scrollIntoView({behavior:'smooth', block:'start'});
}
function toggleOnlyMerged() {
  onlyMerged = !onlyMerged;
  syncFileCatButtons();
  renderDetail();
}
function toggleOnlyExt() {
  onlyExt = !onlyExt;
  syncFileCatButtons();
  renderDetail();
}

function renderMetrics() {
  const highSig = DATA.signals.filter(s => s.score >= 25).length;
  const extNet = DATA.net_sessions.filter(n => n.proto !== 'unix' && n.direction === 'outbound' && isExtDst(n.dst)).length;
  const rssMb = (DATA.stats.rss_bytes / 1048576).toFixed(2);
  const cards = [
    {k:'重点关注进程', v:highSig, c: highSig > 0 ? 'crit' : '', act: "location.href=pageUrl('trace.html','only_key=1')", tip:'打开单进程回溯并仅显示关键进程'},
    {k:'进程节点', v:DATA.procs.length, c:'', act: "location.href=pageUrl('tree.html')", tip:'打开全局血缘树'},
    {k:'文件增删改', v:DATA.total_write_records, c:'warn', act: "jumpDetail('files',{cats:'writes'})", tip:'跳转到文件记录并筛选增删改'},
    {k:'文件读取', v:DATA.total_read_records, c:'', act: "jumpDetail('files',{cats:'read'})", tip:'跳转到文件记录并筛选读取'},
    {k:'网络会话', v:DATA.net_sessions.length, c:'', act: "jumpDetail('net')", tip:'跳转到网络会话明细'},
    {k:'外部连接', v:extNet, c: extNet > 0 ? 'warn' : '', act: "jumpDetail('net',{ext:true})", tip:'跳转到外部网络会话'},
    {k:'内存与注入', v:(DATA.mem_events || []).length, c: (DATA.mem_events || []).some(m => m.rwx || m.kind === 'ptrace' || m.kind === 'vm_writev' || m.kind === 'memfd_create') ? 'crit' : '', act: "jumpDetail('mem')", tip:'查看 memfd/可执行映射/注入事件'},
    {k:'合并重复事件', v:DATA.window_merged_events != null ? DATA.window_merged_events : DATA.stats.raw_file_events_merged, c:'', act: "jumpDetail('files',{cats:'all',merged:true})", tip:'当前所选窗口内被聚合的重复文件事件数'},
    {k:'丢包计数', v:DATA.stats.kernel.ringbuf_dropped, c:'', act:'', tip:'内核环形缓冲丢包数'},
    {k:'守护进程内存', v:`${rssMb} MB`, c:'', act: "window.open('/api/status','_blank')", tip:'查看实时状态 JSON'},
    {k:'冷热存储', v:'查询中', id:'stgCardVal', c:'', act: "window.open('/api/storage','_blank')", tip:'查看温冷段文件与磁盘占用'},
  ];
  document.getElementById('metrics').innerHTML = cards.map(x => {
    const cls = `metric ${x.c}${x.act ? ' click' : ''}`;
    const oc = x.act ? ` onclick="${x.act}"` : '';
    const vid = x.id ? ` id="${x.id}"` : '';
    return `<div class="${cls}" title="${x.tip}"${oc}><div class="k">${x.k}</div><div class="v"${vid}>${x.v}</div></div>`;
  }).join('');
  if (location.protocol.startsWith('http')) {
    fetch('/api/storage').then(r => r.json()).then(st => {
      const el = document.getElementById('stgCardVal');
      if (!el) return;
      if (!st.enabled) { el.textContent = '仅内存'; return; }
      const mb = (st.total_bytes / 1048576).toFixed(2);
      el.textContent = `${mb} MB`;
      el.title = `温 ${st.warm_segments} 段 / 冷 ${st.cold_segments} 段 / 上限 ${(st.max_disk_bytes/1048576).toFixed(0)} MB`;
    }).catch(() => {
      const el = document.getElementById('stgCardVal');
      if (el) el.textContent = '-';
    });
  } else if (activeTab === 'mem') {
    const allMem = DATA.mem_events || [];
    const rows = allMem.filter(m => {
      if (!inRange(m.first_ts_ns) && !inRange(m.last_ts_ns)) return false;
      if (q && !`${m.pid} ${m.comm} ${m.kind} ${memKindLabel(m.kind)} ${m.detail}`.toLowerCase().includes(q)) return false;
      return true;
    }).sort((a, b) => b.last_ts_ns - a.last_ts_ns);
    const summary = `<div class="filter-summary mono"><span>匹配 ${rows.length} / ${allMem.length} 条内存与注入事件</span><span>${q ? '关键字：'+esc(q) : '全部'}</span></div>`;
    wrap.innerHTML = summary + `<table><thead><tr><th>时间</th><th>类型</th><th>进程</th><th>详情</th><th class="center">次数</th></tr></thead><tbody>` +
      (rows.length ? rows.map(m => {
        const cls = (m.rwx || m.kind === 'ptrace' || m.kind === 'vm_writev' || m.kind === 'memfd_create') ? 'badge-red' : 'badge-purple';
        return `<tr class="click-row" onclick="location.href=pageUrl('trace.html','proc_id=${m.proc_id}')">
          <td class="mono nowrap">${fmtTime(m.first_ts_ns, true)}</td>
          <td class="nowrap"><span class="badge ${cls}">${memKindLabel(m.kind)}</span></td>
          <td class="mono nowrap">${esc(m.comm)} #${m.pid}</td>
          <td class="mono path">${esc(m.detail)}</td>
          <td class="mono center nowrap">${m.count}</td>
        </tr>`;
      }).join('') : '<tr><td colspan="5" class="muted">当前时间段无内存执行或注入事件</td></tr>') + `</tbody></table>`;
  } else {
    const el = document.getElementById('stgCardVal');
    if (el) el.textContent = '离线快照';
  }
}

function buildHistogram() {
  const span = Math.max(1, DATA.t_max_ns - DATA.t_min_ns);
  const bP = new Array(BUCKETS).fill(0);
  const bW = new Array(BUCKETS).fill(0);
  const bN = new Array(BUCKETS).fill(0);
  const idxOf = ts => Math.min(BUCKETS - 1, Math.max(0, Math.floor(((ts - DATA.t_min_ns) / span) * BUCKETS)));
  for (const p of DATA.procs) if (!p.from_proc_scan) bP[idxOf(p.exec_ts_ns ?? p.birth_ts_ns)]++;
  for (const fc of DATA.file_changes) if (fc.op !== 'read') bW[idxOf(fc.first_ts_ns)]++;
  for (const ns of DATA.net_sessions) bN[idxOf(ns.open_ts_ns)]++;
  bucketCounts = bP.map((v, i) => v + bW[i] + bN[i]);
  const maxV = Math.max(1, ...bucketCounts);
  const wrap = document.getElementById('histBars');
  wrap.innerHTML = '';
  for (let i = 0; i < BUCKETS; i++) {
    const t0 = DATA.t_min_ns + (i / BUCKETS) * span;
    const t1 = DATA.t_min_ns + ((i + 1) / BUCKETS) * span;
    const active = selectedBucket === i;
    const dim = selectedBucket !== -1 ? !active : (t1 < rangeStart || t0 > rangeEnd);
    const bar = document.createElement('div');
    bar.className = 'hbar' + (active ? ' sel' : '') + (dim ? ' dim' : '');
    bar.title = `${fmtTime(t0)} - ${fmtTime(t1)} | 进程:${bP[i]} 文件:${bW[i]} 网络:${bN[i]}`;
    const addSeg = (val, cls) => {
      if (!val) return;
      const d = document.createElement('div');
      d.className = cls;
      d.style.height = Math.max(3, (val / maxV) * 78) + 'px';
      bar.appendChild(d);
    };
    addSeg(bP[i], 'hseg-p'); addSeg(bW[i], 'hseg-w'); addSeg(bN[i], 'hseg-n');
    bar.onclick = () => {
      if (selectedBucket === i) setRangePreset('all');
      else { selectedBucket = i; rangeStart = t0; rangeEnd = t1; clearPresetActive(); refresh(); }
    };
    wrap.appendChild(bar);
  }
  const axis = document.getElementById('histAxis');
  axis.innerHTML = '';
  for (let i = 0; i <= 6; i++) {
    const sp = document.createElement('span');
    sp.textContent = fmtTime(DATA.t_min_ns + (i / 6) * span);
    axis.appendChild(sp);
  }
  document.getElementById('rangeLabel').textContent = `${fmtTime(rangeStart)} 至 ${fmtTime(rangeEnd)}`;
}

function clearPresetActive() { for (const id of ['rngAll','rng1m','rng5m']) document.getElementById(id).classList.remove('active'); }
function setRangePreset(m) {
  selectedBucket = -1; clearPresetActive();
  if (m === 'all') { rangeStart = DATA.t_min_ns; rangeEnd = DATA.t_max_ns; document.getElementById('rngAll').classList.add('active'); }
  else if (m === '1m') { rangeStart = Math.max(DATA.t_min_ns, DATA.t_max_ns - 60e9); rangeEnd = DATA.t_max_ns; document.getElementById('rng1m').classList.add('active'); }
  else { rangeStart = Math.max(DATA.t_min_ns, DATA.t_max_ns - 300e9); rangeEnd = DATA.t_max_ns; document.getElementById('rng5m').classList.add('active'); }
  refresh();
}
function jumpPeak() {
  let bi = 0;
  for (let i = 1; i < bucketCounts.length; i++) if (bucketCounts[i] > bucketCounts[bi]) bi = i;
  const span = Math.max(1, DATA.t_max_ns - DATA.t_min_ns);
  selectedBucket = bi; rangeStart = DATA.t_min_ns + (bi / BUCKETS) * span; rangeEnd = DATA.t_min_ns + ((bi + 1) / BUCKETS) * span;
  clearPresetActive(); refresh();
}

function renderTopProcs() {
  const list = DATA.procs.filter(p => {
    const s = sigMap.get(p.proc_id);
    if (!s || !s.has_key_change) return false;
    if (selectedBucket === -1 && rangeStart === DATA.t_min_ns && rangeEnd === DATA.t_max_ns) return true;
    const t = p.exec_ts_ns ?? p.birth_ts_ns;
    if (inRange(t)) return true;
    const pf = filesByProc.get(p.proc_id);
    if (pf && pf.some(f => f.op !== 'read' && inRange(f.first_ts_ns))) return true;
    const pn = netsByPid.get(p.pid);
    return !!(pn && pn.some(n => inRange(n.open_ts_ns)));
  }).sort((a, b) => (sigMap.get(b.proc_id)?.score || 0) - (sigMap.get(a.proc_id)?.score || 0)).slice(0, 20);
  const tb = document.getElementById('topProcs');
  tb.innerHTML = list.length ? list.map(p => {
    const s = sigMap.get(p.proc_id);
    const tags = [cgroupBadge(p)].concat(s.tags.map(t => `<span class="badge ${tagClass(t)}">${esc(t)}</span>`)).filter(Boolean).join(' ');
    return `<tr class="click-row" onclick="location.href=pageUrl('trace.html','proc_id=${p.proc_id}')">
      <td class="mono nowrap">${fmtTime(p.exec_ts_ns ?? p.birth_ts_ns)}</td>
      <td class="mono nowrap">${esc(p.comm)} #${p.pid}</td>
      <td class="mono path" title="${esc(p.cmdline || p.exec_path || '')}">${esc(p.cmdline || p.exec_path || '-')}</td>
      <td class="nowrap">${tags || '<span class="badge">常规</span>'}</td>
      <td class="mono center nowrap">${s.write_ops}</td>
      <td class="mono center nowrap">${s.net_ops}</td>
      <td class="mono center nowrap">${s.read_ops}</td>
      <td class="center nowrap"><a class="btn" href="${pageUrl('trace.html', 'proc_id=' + p.proc_id)}" onclick="event.stopPropagation()">回溯</a></td>
    </tr>`;
  }).join('') : '<tr><td colspan="8" class="muted">当前时间段无重点变化进程</td></tr>';
}

function setTab(t, el) {
  activeTab = t;
  document.querySelectorAll('[data-tab]').forEach(b => b.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('fileFilterBar').style.display = (t === 'files') ? 'flex' : 'none';
  document.getElementById('onlyExtBtn').style.display = (t === 'net') ? 'inline-block' : 'none';
  syncFileCatButtons();
  renderDetail();
}

function matchesFileBase(fc, q) {
  if (onlyMerged && !(fc.count > 1)) return false;
  if (!inRange(fc.first_ts_ns) && !inRange(fc.last_ts_ns)) return false;
  if (q && !`${fc.pid} ${fc.comm} ${fc.op} ${opLabel(fc.op)} ${fc.path} ${fc.aux_path}`.toLowerCase().includes(q)) return false;
  return true;
}

function updateFileCounts(q) {
  const cnt = {create:0, delete:0, modify:0, read:0};
  for (const fc of DATA.file_changes) {
    if (!matchesFileBase(fc, q)) continue;
    cnt[opCategory(fc.op)]++;
  }
  const total = cnt.create + cnt.delete + cnt.modify + cnt.read;
  document.getElementById('opAllBtn').textContent = `全部 ${total}`;
  document.getElementById('opCreateBtn').textContent = `增 ${cnt.create}`;
  document.getElementById('opDeleteBtn').textContent = `删 ${cnt.delete}`;
  document.getElementById('opModifyBtn').textContent = `改 ${cnt.modify}`;
  document.getElementById('opReadBtn').textContent = `读 ${cnt.read}`;
  return {cnt, total};
}

let detailLimit = 200;
const onDetailSearch = debounce(() => { detailLimit = 200; renderDetail(); }, 120);
function loadMoreDetail() { detailLimit += 300; renderDetail(); }

function renderDetail() {
  syncFileCatButtons();
  const wrap = document.getElementById('detailWrap');
  const q = document.getElementById('detailSearch').value.trim().toLowerCase();
  if (activeTab === 'files') {
    const {total} = updateFileCounts(q);
    const rows = DATA.file_changes.filter(fc => {
      if (!matchesFileBase(fc, q)) return false;
      if (!fileCats.has(opCategory(fc.op))) return false;
      return true;
    }).sort((a, b) => b.last_ts_ns - a.last_ts_ns);

    const catMap = {create:'增', delete:'删', modify:'改', read:'读'};
    const catDesc = fileCats.size === 4 ? '全部类型' : [...fileCats].map(c => catMap[c]).join(' + ');
    const extraParts = [`类型：${catDesc}`];
    if (onlyMerged) extraParts.push('仅合并');
    if (q) extraParts.push(`关键字：${q}`);
    const shown = Math.min(rows.length, detailLimit);
    const trimNote = (fileCats.has('read') && DATA.reads_trimmed)
      ? ` | 读取已加载最近 ${DATA.file_changes.filter(x=>x.op==='read').length}/${DATA.total_read_records} 条`
      : '';
    const capNote = rows.length > shown ? ` | 当前显示前 ${shown} 条` : '';
    const summary = `<div class="filter-summary mono"><span>匹配 ${rows.length} / ${total} 条${capNote}${trimNote}</span><span>${esc(extraParts.join(' | '))}</span></div>`;
    const moreBtn = rows.length > shown
      ? `<div style="padding:10px;text-align:center"><button class="btn" onclick="loadMoreDetail()">加载更多（剩余 ${rows.length - shown} 条）</button></div>`
      : '';

    wrap.innerHTML = summary + `<table><thead><tr><th>时间</th><th>操作</th><th>进程</th><th>路径</th><th class="num">次数</th></tr></thead><tbody>` +
      (rows.length ? rows.slice(0, shown).map(fc => {
        const target = fc.aux_path ? `${fc.path} -> ${fc.aux_path}` : fc.path;
        const cat = opCategory(fc.op);
        const cls = cat === 'delete' ? 'badge-red' : (cat === 'create' ? 'badge-green' : (cat === 'read' ? 'badge-blue' : 'badge-amber'));
        return `<tr class="click-row" onclick="location.href=pageUrl('trace.html','proc_id=${fc.proc_id}')">
          <td class="mono nowrap">${fmtTime(fc.first_ts_ns, true)}</td>
          <td class="nowrap"><span class="badge ${cls}">${opLabel(fc.op)}</span></td>
          <td class="mono nowrap">${esc(fc.comm)} #${fc.pid}</td>
          <td class="mono path">${esc(target)}</td>
          <td class="mono num nowrap">${fc.count}</td>
        </tr>`;
      }).join('') : '<tr><td colspan="5" class="muted">当前筛选与时间段下无匹配记录</td></tr>') + `</tbody></table>` + moreBtn;
  } else if (activeTab === 'net') {
    const rows = DATA.net_sessions.filter(ns => {
      if (onlyExt && !(ns.proto !== 'unix' && ns.direction === 'outbound' && isExtDst(ns.dst))) return false;
      if (!inRange(ns.open_ts_ns) && !(ns.close_ts_ns && inRange(ns.close_ts_ns))) return false;
      if (q && !`${ns.pid} ${ns.comm} ${ns.proto} ${ns.src} ${ns.dst} ${ns.state}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const summary = `<div class="filter-summary mono"><span>匹配 ${rows.length} / ${DATA.net_sessions.length} 条会话</span><span>${onlyExt ? '仅外部' : '全部会话'}${q ? ' | 关键字：'+esc(q) : ''}</span></div>`;
    wrap.innerHTML = summary + `<table><thead><tr><th>发起</th><th>结束</th><th class="num">耗时</th><th>协议</th><th>方向</th><th>状态</th><th>进程</th><th>源地址</th><th>目标地址</th></tr></thead><tbody>` +
      (rows.length ? rows.map(ns => {
        const ext = ns.proto !== 'unix' && ns.direction === 'outbound' && isExtDst(ns.dst);
        const owner = DATA.procs.find(p => p.pid === ns.pid);
        const click = owner ? `onclick="location.href=pageUrl('trace.html','proc_id=${owner.proc_id}')"` : '';
        return `<tr class="click-row" ${click}>
          <td class="mono nowrap">${fmtTime(ns.open_ts_ns, true)}</td>
          <td class="mono nowrap">${ns.close_ts_ns ? fmtTime(ns.close_ts_ns, true) : '-'}</td>
          <td class="mono num nowrap">${ns.duration_ms != null ? ns.duration_ms.toFixed(1)+' ms' : '-'}</td>
          <td class="mono nowrap">${esc(ns.proto)}</td>
          <td class="nowrap">${dirLabel(ns.direction)}</td>
          <td class="nowrap"><span class="badge ${ext ? 'badge-red' : 'badge-purple'}">${stateLabel(ns.state)}</span></td>
          <td class="mono nowrap">${esc(ns.comm)} #${ns.pid}</td>
          <td class="mono path">${esc(ns.src)}</td>
          <td class="mono path">${esc(ns.dst)}${ext ? ' [外部]' : ''}</td>
        </tr>`;
      }).join('') : '<tr><td colspan="9" class="muted">当前时间段无网络会话</td></tr>') + `</tbody></table>`;
  } else {
    wrap.innerHTML = DATA.log_deltas.length ? DATA.log_deltas.map(ld =>
      `<div style="border-bottom:1px solid var(--line)"><div style="padding:7px 10px;background:#141b25" class="mono">${esc(ld.path)} | 偏移 ${ld.start_offset} -&gt; ${ld.end_offset} | 新增 ${ld.delta_bytes} 字节</div><pre>${esc(ld.content)}</pre></div>`
    ).join('') : '<div style="padding:14px" class="muted">无监控日志增量内容</div>';
  }
}

function refresh() { buildHistogram(); renderTopProcs(); renderDetail(); }
loadSnapData(() => {
  rangeStart = DATA.t_min_ns;
  rangeEnd = DATA.t_max_ns;
  renderMetaBar();
  renderMetrics();
  refresh();
});
</script>
</body>
</html>"##;
    tpl.replace("__SHARED_CSS__", SHARED_CSS)
        .replace("__SHARED_JS__", SHARED_JS)
}

pub fn render_tree_html() -> String {
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>全局血缘树 - 进程与文件变化快照</title>
<style>{SHARED_CSS}
  .tree-body {{ padding: 8px 12px 18px; overflow-x: auto; }}
  .tree-row {{ display: flex; align-items: center; gap: 8px; padding: 5px 8px; border-bottom: 1px solid #161f2b; border-left: 3px solid transparent; white-space: nowrap; }}
  .tree-row:hover {{ background: #141c27; }}
  .tree-row.sev-high {{ border-left-color: var(--red); }}
  .tree-row.sev-mid {{ border-left-color: var(--amber); }}
  .tree-row.sev-low {{ border-left-color: var(--blue); }}
  .toggle-btn {{ width: 18px; height: 18px; line-height: 16px; text-align: center; background: #161f2c; border: 1px solid #2b3748; color: #cbd5e1; border-radius: 3px; cursor: pointer; font-family: ui-monospace, Menlo, monospace; font-size: 11px; flex-shrink: 0; padding: 0; }}
  .toggle-placeholder {{ width: 18px; height: 18px; flex-shrink: 0; }}
  .indent-guide {{ display: inline-block; width: 20px; border-left: 1px solid #273446; height: 22px; margin-right: 2px; flex-shrink: 0; }}
  .node-comm {{ font-weight: 600; color: #f1f5f9; }}
  .node-exec {{ color: #8492a6; font-size: 11px; max-width: 420px; overflow: hidden; text-overflow: ellipsis; }}
  .node-right {{ margin-left: auto; display: flex; gap: 6px; align-items: center; }}
</style>
</head>
<body>
  <div class="navbar">
    <div class="nav-left">
      <div class="nav-title">进程与文件变化快照</div>
      <div class="nav-links">
        <a class="nav-link" data-page="report.html" href="report.html">总览</a>
        <a class="nav-link active" data-page="tree.html" href="tree.html">全局血缘树</a>
        <a class="nav-link" data-page="trace.html" href="trace.html">单进程回溯</a>
      </div>
      <div class="controls" style="margin-left:8px">
        <button class="btn" data-range="15m" onclick="switchRange('15m')">15m</button>
        <button class="btn" data-range="1h" onclick="switchRange('1h')">1h</button>
        <button class="btn" data-range="6h" onclick="switchRange('6h')">6h</button>
        <button class="btn" data-range="24h" onclick="switchRange('24h')">24h</button>
        <button class="btn" data-range="7d" onclick="switchRange('7d')">7d</button>
        <button class="btn" id="btnResetRange" onclick="switchRange('15m')" style="display:none">重置</button>
      </div>
    </div>
    <div class="meta mono" id="navMeta"></div>
  </div>

  <div class="section">
    <div class="sec-head">
      <div class="sec-title">全局进程血缘树 <span class="muted mono" id="treeStats"></span></div>
      <div class="controls">
        <input id="treeSearch" type="search" placeholder="搜索 PID / 进程名 / 可执行文件" oninput="onTreeSearch()">
        <button class="btn" id="onlyKeyBtn" onclick="toggleOnlyKey()">仅看关键链路</button>
        <button class="btn" onclick="expandAll()">全部展开</button>
        <button class="btn" onclick="collapseDeep()">折叠深层</button>
      </div>
    </div>
    <div class="tree-body" id="treeBody"></div>
  </div>

<script>{SHARED_JS}
const collapsed = new Set();
let onlyKey = false;

function hasKeyDescendant(id, memo) {{
  if (memo.has(id)) return memo.get(id);
  const s = sigMap.get(id);
  let ok = Boolean(s && s.has_key_change);
  for (const c of (childrenMap.get(id) || [])) {{
    if (hasKeyDescendant(c.proc_id, memo)) ok = true;
  }}
  memo.set(id, ok);
  return ok;
}}

function matchesSearch(p, q, memo) {{
  if (!q) return true;
  if (memo.has(p.proc_id)) return memo.get(p.proc_id);
  const selfOk = `${{p.pid}} ${{p.comm}} ${{p.exec_path}} ${{p.cmdline || ''}} ${{p.cgroup || ''}} ${{p.container_id || ''}}`.toLowerCase().includes(q);
  let anyChild = false;
  for (const c of (childrenMap.get(p.proc_id) || [])) {{
    if (matchesSearch(c, q, memo)) anyChild = true;
  }}
  const res = selfOk || anyChild;
  memo.set(p.proc_id, res);
  return res;
}}

function toggleOnlyKey() {{
  onlyKey = !onlyKey;
  document.getElementById('onlyKeyBtn').classList.toggle('active', onlyKey);
  renderTree();
}}
function toggleNode(id) {{
  if (collapsed.has(id)) collapsed.delete(id);
  else collapsed.add(id);
  renderTree();
}}
function expandAll() {{ collapsed.clear(); renderTree(); }}
function collapseDeep() {{
  collapsed.clear();
  function walk(id, depth) {{
    const ch = childrenMap.get(id) || [];
    if (depth >= 2 && ch.length > 0) collapsed.add(id);
    for (const c of ch) walk(c.proc_id, depth + 1);
  }}
  for (const r of (childrenMap.get(0) || [])) walk(r.proc_id, 0);
  renderTree();
}}

const onTreeSearch = debounce(() => renderTree(), 120);
function renderTree() {{
  const q = document.getElementById('treeSearch').value.trim().toLowerCase();
  const keyMemo = new Map();
  const searchMemo = new Map();
  let visibleCount = 0;
  const rows = [];

  function walk(p, depth) {{
    if (onlyKey && !hasKeyDescendant(p.proc_id, keyMemo)) return;
    if (q && !matchesSearch(p, q, searchMemo)) return;
    visibleCount++;
    const ch = (childrenMap.get(p.proc_id) || []).filter(c => {{
      if (onlyKey && !hasKeyDescendant(c.proc_id, keyMemo)) return false;
      if (q && !matchesSearch(c, q, searchMemo)) return false;
      return true;
    }});
    const s = sigMap.get(p.proc_id) || {{score:0, tags:[], write_ops:0, read_ops:0, net_ops:0}};
    const sev = s.score >= 50 ? 'sev-high' : (s.score >= 25 ? 'sev-mid' : (s.score >= 8 ? 'sev-low' : ''));
    const isCollapsed = collapsed.has(p.proc_id) && !q;
    const guides = '<span class="indent-guide"></span>'.repeat(Math.min(depth, 10));
    const toggle = ch.length
      ? `<button class="toggle-btn" onclick="toggleNode(${{p.proc_id}})">${{isCollapsed ? '+' : '-'}}</button>`
      : `<span class="toggle-placeholder"></span>`;
    const tStr = fmtTime(p.exec_ts_ns ?? p.birth_ts_ns);
    const statusCls = p.exit_ts_ns ? 'badge' : 'badge badge-green';
    const statusTxt = p.exit_ts_ns ? '已退出' : '存活';
    const tags = cgroupBadge(p) + s.tags.map(t => `<span class="badge ${{tagClass(t)}}">${{esc(t)}}</span>`).join('');
    rows.push(`<div class="tree-row ${{sev}}">
      ${{guides}}${{toggle}}
      <span class="mono muted">${{tStr}}</span>
      <span class="node-comm mono">${{esc(p.comm)}} <span class="muted">#${{p.pid}}</span></span>
      <span class="${{statusCls}}">${{statusTxt}}</span>
      ${{tags}}
      <span class="node-exec mono" title="${{esc(p.cmdline || p.exec_path)}}">${{esc(p.cmdline || p.exec_path || '')}}</span>
      <span class="node-right">
        ${{ch.length ? `<span class="badge">子:${{ch.length}}</span>` : ''}}
        ${{s.write_ops ? `<span class="badge badge-amber">改:${{s.write_ops}}</span>` : ''}}
        ${{s.net_ops ? `<span class="badge badge-purple">网:${{s.net_ops}}</span>` : ''}}
        ${{s.read_ops ? `<span class="badge badge-blue">读:${{s.read_ops}}</span>` : ''}}
        <a class="btn" href="${{pageUrl('trace.html', 'proc_id=' + p.proc_id)}}">回溯</a>
      </span>
    </div>`);
    if (!isCollapsed) {{
      for (const c of ch) walk(c, depth + 1);
    }}
  }}

  for (const r of (childrenMap.get(0) || [])) walk(r, 0);
  document.getElementById('treeStats').textContent = `| 显示 ${{visibleCount}} / ${{DATA.procs.length}} 个节点`;
  document.getElementById('treeBody').innerHTML = rows.length ? rows.join('') : '<div class="muted" style="padding:16px">无匹配进程节点</div>';
}}

loadSnapData(() => {{
  renderMetaBar();
  renderTree();
}});
</script>
</body>
</html>"##
    )
}

pub fn render_trace_html() -> String {
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>单进程回溯 - 进程与文件变化快照</title>
<style>{SHARED_CSS}
  body {{ padding-bottom: 14px; }}
  .layout {{ display: grid; grid-template-columns: 350px 1fr; gap: 12px; height: calc(100vh - 84px); min-height: 460px; align-items: stretch; }}
  .pane {{ display: flex; flex-direction: column; min-height: 0; margin-bottom: 0; }}
  .proc-list {{ flex: 1; min-height: 0; overflow-y: auto; }}
  .story-wrap {{ flex: 1; min-height: 0; overflow-y: auto; padding: 14px; }}
  @media (max-width: 960px) {{
    .layout {{ grid-template-columns: 1fr; height: auto; }}
    .proc-list {{ max-height: 320px; }}
    .story-wrap {{ overflow-y: visible; }}
  }}
  .proc-item {{ padding: 8px 10px; border-bottom: 1px solid #19222e; border-left: 3px solid #334155; cursor: pointer; display: flex; flex-direction: column; gap: 4px; }}
  .proc-item:hover {{ background: #141c27; }}
  .proc-item.active {{ background: #172436; }}
  .proc-item.sev-high {{ border-left-color: var(--red); }}
  .proc-item.sev-mid {{ border-left-color: var(--amber); }}
  .proc-item.sev-low {{ border-left-color: var(--blue); }}
  .pi-top {{ display: flex; justify-content: space-between; align-items: center; gap: 6px; }}
  .pi-name {{ font-weight: 600; color: #f1f5f9; font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .pi-mid {{ font-size: 11px; color: #8492a6; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .pi-tags {{ display: flex; gap: 4px; flex-wrap: wrap; }}
  .crumb {{ display: flex; flex-wrap: wrap; gap: 5px; align-items: center; margin-bottom: 12px; font-size: 11px; color: var(--muted); }}
  .crumb a {{ background: #162233; border: 1px solid #2b3f59; color: #dbeafe; padding: 3px 9px; border-radius: 4px; font-family: ui-monospace, Menlo, monospace; white-space: nowrap; transition: filter 0.12s ease, border-color 0.12s ease; }}
  .crumb a:hover {{ filter: brightness(1.2); border-color: #60a5fa; text-decoration: none; }}
  .crumb a.cur {{ background: linear-gradient(90deg, rgba(37, 99, 235, 0.46), rgba(14, 165, 233, 0.36)); border-color: #38bdf8; color: #f8fafc; font-weight: 600; }}
  .crumb-sep {{ color: #64748b; font-size: 11px; user-select: none; }}
  .story-head {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; padding-bottom: 12px; margin-bottom: 12px; border-bottom: 1px solid var(--line); }}
  .story-title {{ font-size: 16px; font-weight: 600; color: #f8fafc; }}
  .story-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; word-break: break-all; }}
  .children-strip {{ display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 14px; align-items: center; }}
  .timeline {{ position: relative; padding: 14px 0 6px 26px; margin-left: 2px; }}
  .timeline::before {{ content: ""; position: absolute; left: 10px; top: 6px; bottom: 8px; width: 2px; transform: translateX(-50%); background: #2d3e54; }}
  .timeline::after {{ content: ""; position: absolute; left: 10px; top: 0; transform: translateX(-50%); width: 0; height: 0; border-left: 5px solid transparent; border-right: 5px solid transparent; border-top: 7px solid #4b6280; }}
  .tl-item {{ position: relative; padding: 7px 0 7px 4px; border-bottom: 1px dashed #1b2430; display: grid; grid-template-columns: 96px auto 1fr auto; gap: 10px; align-items: center; }}
  .tl-item::before {{ content: ""; position: absolute; left: -16px; top: 50%; transform: translate(-50%, -50%); width: 10px; height: 10px; border-radius: 50%; background: #475569; border: 2px solid var(--panel); z-index: 1; }}
  .tl-item.k-exec::before {{ background: var(--green); }}
  .tl-item.k-write::before {{ background: var(--amber); }}
  .tl-item.k-danger::before {{ background: var(--red); }}
  .tl-item.k-net::before {{ background: var(--purple); }}
  .tl-item.k-read::before {{ background: var(--sky); }}
  .tl-ts {{ font-size: 11px; color: #94a3b8; white-space: nowrap; }}
  .tl-detail {{ font-size: 12px; color: #e2e8f0; word-break: break-all; }}
  .tl-extra {{ font-size: 11px; color: var(--muted); white-space: nowrap; }}
</style>
</head>
<body>
  <div class="navbar">
    <div class="nav-left">
      <div class="nav-title">进程与文件变化快照</div>
      <div class="nav-links">
        <a class="nav-link" data-page="report.html" href="report.html">总览</a>
        <a class="nav-link" data-page="tree.html" href="tree.html">全局血缘树</a>
        <a class="nav-link active" data-page="trace.html" href="trace.html">单进程回溯</a>
      </div>
      <div class="controls" style="margin-left:8px">
        <button class="btn" data-range="15m" onclick="switchRange('15m')">15m</button>
        <button class="btn" data-range="1h" onclick="switchRange('1h')">1h</button>
        <button class="btn" data-range="6h" onclick="switchRange('6h')">6h</button>
        <button class="btn" data-range="24h" onclick="switchRange('24h')">24h</button>
        <button class="btn" data-range="7d" onclick="switchRange('7d')">7d</button>
        <button class="btn" id="btnResetRange" onclick="switchRange('15m')" style="display:none">重置</button>
      </div>
    </div>
    <div class="meta mono" id="navMeta"></div>
  </div>

  <div class="layout">
    <div class="section pane">
      <div class="sec-head">
        <div class="sec-title">切换进程 <span class="muted mono" id="procCount"></span></div>
        <div class="controls">
          <button class="btn active" data-cgs="all" onclick="setCgScope('all', this)">全部</button>
          <button class="btn" data-cgs="container" onclick="setCgScope('container', this)">容器</button>
          <button class="btn" data-cgs="host" onclick="setCgScope('host', this)">宿主机</button>
          <button class="btn" id="onlyKeyBtn" onclick="toggleOnlyKey()">仅关键</button>
        </div>
      </div>
      <div style="padding:8px 10px;border-bottom:1px solid var(--line);flex-shrink:0;">
        <input id="procSearch" type="search" placeholder="搜索 PID / 进程名 / 路径" oninput="onProcSearch()" style="width:100%;">
      </div>
      <div class="proc-list" id="procList"></div>
    </div>

    <div class="section pane">
      <div class="sec-head">
        <div class="sec-title">关键变化时间线 <span class="muted" style="font-weight:400;font-size:11px;margin-left:6px">自上而下按时间递增</span></div>
        <div class="controls">
          <button class="btn active" data-sf="key" onclick="setFilter('key', this)">关键变化</button>
          <button class="btn" data-sf="all" onclick="setFilter('all', this)">全部含读取</button>
          <button class="btn" data-sf="write" onclick="setFilter('write', this)">仅文件</button>
          <button class="btn" data-sf="net" onclick="setFilter('net', this)">仅网络</button>
        </div>
      </div>
      <div class="story-wrap" id="storyWrap"></div>
    </div>
  </div>

<script>{SHARED_JS}
let onlyKey = true;
let cgScope = 'all';
let storyFilter = 'key';
let selectedProcId = null;

function setCgScope(scope, el) {{
  cgScope = scope;
  document.querySelectorAll('[data-cgs]').forEach(b => b.classList.toggle('active', b === el));
  renderList();
}}

function initSelected() {{
  const params = new URLSearchParams(location.search);
  const pidParam = params.get('proc_id');
  const osPidParam = params.get('pid');
  if (pidParam) {{
    const id = parseInt(pidParam, 10);
    if (procMap.has(id)) {{ selectedProcId = id; return; }}
  }}
  if (osPidParam) {{
    const osPid = parseInt(osPidParam, 10);
    const found = DATA.procs.find(p => p.pid === osPid);
    if (found) {{ selectedProcId = found.proc_id; return; }}
  }}
  const sorted = [...DATA.procs].sort((a, b) => (sigMap.get(b.proc_id)?.score || 0) - (sigMap.get(a.proc_id)?.score || 0));
  if (sorted.length) selectedProcId = sorted[0].proc_id;
}}

function toggleOnlyKey() {{
  onlyKey = !onlyKey;
  document.getElementById('onlyKeyBtn').classList.toggle('active', onlyKey);
  renderList();
}}

let storyLimit = 200;
const onProcSearch = debounce(() => renderList(), 120);
function loadMoreStory() {{ storyLimit += 300; renderStory(); }}
function setFilter(f, el) {{
  storyFilter = f;
  storyLimit = 200;
  document.querySelectorAll('[data-sf]').forEach(b => b.classList.remove('active'));
  el.classList.add('active');
  renderStory();
}}

function pickProc(id) {{
  selectedProcId = id;
  storyLimit = 200;
  history.replaceState(null, '', pageUrl('trace.html', `proc_id=${{id}}`));
  renderList();
  renderStory();
}}

function renderList() {{
  const q = document.getElementById('procSearch').value.trim().toLowerCase();
  const list = DATA.procs.filter(p => {{
    const s = sigMap.get(p.proc_id);
    if (!matchCgScope(p, cgScope) && p.proc_id !== selectedProcId) return false;
    if (onlyKey && !(s && s.has_key_change) && p.proc_id !== selectedProcId) return false;
    if (q && !`${{p.pid}} ${{p.comm}} ${{p.exec_path}} ${{p.cmdline || ''}} ${{p.cgroup || ''}} ${{p.container_id || ''}}`.toLowerCase().includes(q)) return false;
    return true;
  }}).sort((a, b) => {{
    const sa = sigMap.get(a.proc_id)?.score || 0;
    const sb = sigMap.get(b.proc_id)?.score || 0;
    if (sb !== sa) return sb - sa;
    return (b.exec_ts_ns ?? b.birth_ts_ns) - (a.exec_ts_ns ?? a.birth_ts_ns);
  }});
  document.getElementById('procCount').textContent = list.length;
  document.getElementById('procList').innerHTML = list.length ? list.map(p => {{
    const s = sigMap.get(p.proc_id) || {{score:0, tags:[], write_ops:0, read_ops:0, net_ops:0}};
    const sev = s.score >= 50 ? 'sev-high' : (s.score >= 25 ? 'sev-mid' : (s.score >= 8 ? 'sev-low' : ''));
    const badges = [
      ...s.tags.map(t => `<span class="badge ${{tagClass(t)}}">${{esc(t)}}</span>`),
      s.write_ops ? `<span class="badge badge-amber">改 ${{s.write_ops}}</span>` : '',
      s.net_ops ? `<span class="badge badge-purple">网 ${{s.net_ops}}</span>` : '',
    ].join('');
    return `<div class="proc-item ${{sev}} ${{p.proc_id === selectedProcId ? 'active' : ''}}" onclick="pickProc(${{p.proc_id}})">
      <div class="pi-top">
        <span class="pi-name mono">${{esc(p.comm)}} <span class="muted">#${{p.pid}}</span></span>
        <span class="muted mono nowrap">${{fmtTime(p.exec_ts_ns ?? p.birth_ts_ns)}}</span>
      </div>
      <div class="pi-mid mono" title="${{esc(p.cmdline || p.exec_path || '')}}">${{esc(p.cmdline || p.exec_path || '-')}}</div>
      <div class="pi-tags">${{cgroupBadge(p)}}${{badges || '<span class="badge">常规</span>'}}</div>
    </div>`;
  }}).join('') : '<div class="muted" style="padding:14px">无匹配进程</div>';
}}

function buildAncestry(p) {{
  const chain = [];
  let cur = p;
  for (let i = 0; i < 24 && cur; i++) {{
    chain.unshift(cur);
    cur = cur.parent_proc_id ? procMap.get(cur.parent_proc_id) : null;
  }}
  return chain;
}}

function renderStory() {{
  const wrap = document.getElementById('storyWrap');
  const p = procMap.get(selectedProcId);
  if (!p) {{
    wrap.innerHTML = '<div class="muted">无选中进程</div>';
    return;
  }}
  const sig = sigMap.get(p.proc_id) || {{score:0, tags:[], write_ops:0, read_ops:0, net_ops:0}};
  const chain = buildAncestry(p);
  const crumbHtml = chain.map((n, i) => {{
    const isCur = n.proc_id === p.proc_id;
    const t = chain.length > 1 ? i / (chain.length - 1) : 1;
    const lStart = Math.round(14 + t * 14);
    const lEnd = Math.round(18 + t * 18);
    const bL = Math.round(28 + t * 28);
    const style = isCur
      ? ''
      : ` style="background:linear-gradient(90deg, hsl(215 44% ${{lStart}}%), hsl(204 52% ${{lEnd}}%));border-color:hsl(212 58% ${{bL}}%);color:${{t > 0.55 ? '#f1f5f9' : '#cbd5e1'}}"`;
    const href = pageUrl('trace.html', `proc_id=${{n.proc_id}}`);
    return `${{i ? '<span class="crumb-sep">&gt;</span>' : ''}}<a class="${{isCur ? 'cur' : ''}}"${{style}} href="${{href}}" onclick="event.preventDefault();pickProc(${{n.proc_id}})">${{esc(n.comm)}}#${{n.pid}}</a>`;
  }}).join('');

  const kids = childrenMap.get(p.proc_id) || [];
  const kidsHtml = kids.length
    ? `<div class="children-strip"><span class="muted">子进程 ${{kids.length}}：</span>` +
      kids.slice(0, 24).map(k => `<a class="btn mono" href="${{pageUrl('trace.html', 'proc_id=' + k.proc_id)}}" onclick="event.preventDefault();pickProc(${{k.proc_id}})">${{esc(k.comm)}}#${{k.pid}}</a>`).join('') +
      (kids.length > 24 ? `<span class="muted">另 ${{kids.length - 24}} 个见血缘树</span>` : '') +
      `</div>`
    : '';

  const items = [];
  if (!p.from_proc_scan) items.push({{ts:p.birth_ts_ns, kind:'exec', tag:'创建', cls:'badge-green', detail:`进程创建，父 PID ${{p.ppid}}`, extra:''}});
  if (p.exec_ts_ns) items.push({{ts:p.exec_ts_ns, kind:'exec', tag:'EXEC', cls:'badge-green', detail:`执行 ${{p.cmdline || p.exec_path || p.comm}}`, extra:''}});
  for (const fc of (filesByProc.get(p.proc_id) || [])) {{
    const isRead = fc.op === 'read';
    const isDanger = fc.op === 'unlink' || fc.op === 'rmdir' || fc.op === 'rename';
    const target = fc.aux_path ? `${{fc.path}} -> ${{fc.aux_path}}` : fc.path;
    items.push({{
      ts: fc.first_ts_ns,
      kind: isRead ? 'read' : (isDanger ? 'danger' : 'write'),
      tag: opLabel(fc.op),
      cls: isRead ? 'badge-blue' : (isDanger ? 'badge-red' : 'badge-amber'),
      detail: target,
      extra: fc.count > 1 ? `合并 ${{fc.count}} 次` : ''
    }});
  }}
  for (const ns of (netsByPid.get(p.pid) || [])) {{
    const ext = ns.proto !== 'unix' && ns.direction === 'outbound' && isExtDst(ns.dst);
    items.push({{
      ts: ns.open_ts_ns,
      kind: 'net',
      tag: `${{ns.proto.toUpperCase()}} ${{dirLabel(ns.direction)}}`,
      cls: ext ? 'badge-red' : 'badge-purple',
      detail: `${{ns.src}} -> ${{ns.dst}}${{ext ? ' [外部]' : ''}}`,
      extra: `${{stateLabel(ns.state)}}${{ns.duration_ms != null ? ` | ${{ns.duration_ms.toFixed(1)}}ms` : ''}}`
    }});
  }}
  for (const me of (memsByProc.get(p.proc_id) || [])) {{
    const danger = me.rwx || me.kind === 'ptrace' || me.kind === 'vm_writev' || me.kind === 'memfd_create';
    items.push({{
      ts: me.first_ts_ns,
      kind: danger ? 'danger' : 'net',
      tag: memKindLabel(me.kind),
      cls: danger ? 'badge-red' : 'badge-purple',
      detail: me.detail,
      extra: me.count > 1 ? `合并 ${{me.count}} 次` : ''
    }});
  }}
  if (p.exit_ts_ns) {{
    const life = Math.max(0, (p.exit_ts_ns - p.birth_ts_ns) / 1e6).toFixed(1);
    items.push({{ts:p.exit_ts_ns, kind:'exec', tag:'退出', cls:'badge', detail:'进程退出', extra:`存活 ${{life}}ms`}});
  }}

  const filtered = items.filter(it => {{
    if (storyFilter === 'key') return it.kind !== 'read';
    if (storyFilter === 'write') return it.kind === 'write' || it.kind === 'danger' || it.kind === 'read';
    if (storyFilter === 'net') return it.kind === 'net';
    return true;
  }}).sort((a, b) => a.ts - b.ts);

  const tagsHtml = [cgroupBadge(p)].concat(sig.tags.map(t => `<span class="badge ${{tagClass(t)}}">${{esc(t)}}</span>`)).filter(Boolean).join(' ');
  const cgLine = p.cgroup ? ` | cgroup ${{esc(p.cgroup)}}` : '';
  const lifeTxt = p.exit_ts_ns ? `已退出，存活 ${{Math.max(0, (p.exit_ts_ns - p.birth_ts_ns)/1e6).toFixed(1)}}ms` : '存活中';
  const tlShown = filtered.slice(0, storyLimit);
  const tlMore = filtered.length > tlShown.length
    ? `<div style="padding:10px 0 4px 26px"><button class="btn" onclick="loadMoreStory()">加载更多（剩余 ${{filtered.length - tlShown.length}} 条）</button></div>`
    : '';
  const tlHtml = tlShown.length
    ? tlShown.map(it => `<div class="tl-item k-${{it.kind}}">
        <span class="tl-ts mono">${{fmtTime(it.ts, true)}}</span>
        <span><span class="badge ${{it.cls}}">${{esc(it.tag)}}</span></span>
        <span class="tl-detail mono">${{esc(it.detail)}}</span>
        <span class="tl-extra mono">${{esc(it.extra)}}</span>
      </div>`).join('') + tlMore
    : '<div class="muted" style="padding:12px 0">当前筛选下无行为记录</div>';

  wrap.innerHTML = `
    <div class="crumb">${{crumbHtml}}</div>
    <div class="story-head">
      <div>
        <div class="story-title mono">${{esc(p.comm)}} #${{p.pid}}</div>
        <div class="story-sub mono">${{esc(p.exec_path || '-')}} | UID ${{p.uid}} | ${{lifeTxt}} | 增删改 ${{sig.write_ops}} | 网络 ${{sig.net_ops}} | 读取 ${{sig.read_ops}}${{cgLine}}</div>
        ${{p.cmdline ? `<div class="mono" style="margin-top:6px;padding:6px 8px;background:#0d1219;border:1px solid #222d3c;border-radius:4px;font-size:12px;color:#e2e8f0;word-break:break-all;">${{esc(p.cmdline)}}</div>` : ''}}
      </div>
      <div class="pi-tags">${{tagsHtml || '<span class="badge">常规活动</span>'}}</div>
    </div>
    ${{kidsHtml}}
    <div class="timeline">${{tlHtml}}</div>
  `;
}}

loadSnapData(() => {{
  renderMetaBar();
  initSelected();
  document.getElementById('onlyKeyBtn').classList.toggle('active', onlyKey);
  renderList();
  renderStory();
}});
</script>
</body>
</html>"##
    )
}
