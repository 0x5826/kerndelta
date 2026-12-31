use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use kerndelta_common::{
    NetMeta, RawEvent, AF_INET, AF_INET6, AF_UNIX, EVENT_EXEC, EVENT_EXIT, EVENT_FORK,
    EVENT_MEM_EXEC, EVENT_NET_CONNECT, EVENT_NET_STATE, EVENT_OPEN_READ, EVENT_OPEN_WRITE,
    EVENT_RENAME, EVENT_UNLINK, FLAG_APPEND, FLAG_ARGV_TRUNC, FLAG_CREAT, FLAG_OPENAT2,
    FLAG_RMDIR, FLAG_TRUNC, IPPROTO_TCP, IPPROTO_UDP, MEM_KIND_MEMFD, MEM_KIND_MMAP_EXEC,
    MEM_KIND_MPROTECT_EXEC, MEM_KIND_PTRACE, MEM_KIND_VM_WRITEV, PROT_WRITE, TCP_CLOSE,
    TCP_CLOSE_WAIT, TCP_ESTABLISHED, TCP_FIN_WAIT1, TCP_LISTEN, TCP_SYN_RECV, TCP_SYN_SENT,
};

const MAX_LOG_DELTA_BYTES: u64 = 256 * 1024;
const WRITE_AGG_BUCKET_NS: u64 = 2_000_000_000; // 2s bucket for writes
const READ_AGG_BUCKET_NS: u64 = 5_000_000_000; // 5s bucket for reads
const MAX_NET_SESSIONS: usize = 20_000;

#[derive(Default)]
pub struct StringPool {
    map: HashMap<String, u32>,
    items: Vec<String>,
}

impl StringPool {
    pub fn new() -> Self {
        let mut p = Self::default();
        p.intern("");
        p
    }

    pub fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = self.items.len() as u32;
        let owned = s.to_owned();
        self.map.insert(owned.clone(), id);
        self.items.push(owned);
        id
    }

    pub fn get(&self, id: u32) -> &str {
        self.items.get(id as usize).map(|s| s.as_str()).unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn approx_bytes(&self) -> usize {
        self.items.iter().map(|s| s.len() + 32).sum()
    }
}

#[derive(Clone)]
struct InternalProc {
    proc_id: u64,
    pid: u32,
    parent_proc_id: Option<u64>,
    ppid: u32,
    uid: u32,
    comm_id: u32,
    exec_path_id: u32,
    cmdline_id: u32,
    cgroup_id: u32,
    cgroup_kind_id: u32,
    container_id_id: u32,
    birth_ts_ns: u64,
    exec_ts_ns: Option<u64>,
    exit_ts_ns: Option<u64>,
    promoted: bool,
    from_proc_scan: bool,
    file_op_count: u64,
    net_op_count: u64,
}

#[derive(Clone)]
struct InternalFileChange {
    first_ts_ns: u64,
    last_ts_ns: u64,
    proc_id: u64,
    pid: u32,
    uid: u32,
    op: u8, // 1=create, 2=open_write, 3=truncate, 4=append, 5=unlink, 6=rmdir, 7=rename, 8=read
    subflags: u8,
    path_id: u32,
    aux_id: u32,
    count: u64,
}

#[derive(Clone)]
struct InternalNetSession {
    session_id: u64,
    proc_id: Option<u64>,
    pid: u32,
    comm_id: u32,
    proto_id: u32,
    direction_id: u32, // outbound / inbound / listen / unix
    state_id: u32,     // syn_sent / established / listen / closing / closed / connect
    src_id: u32,
    dst_id: u32,
    open_ts_ns: u64,
    established_ts_ns: Option<u64>,
    close_ts_ns: Option<u64>,
    last_ts_ns: u64,
    closed: bool,
    count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcView {
    pub proc_id: u64,
    pub pid: u32,
    pub parent_proc_id: Option<u64>,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub exec_path: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub cgroup: String,
    #[serde(default)]
    pub cgroup_kind: String, // "container" | "service" | "host"
    #[serde(default)]
    pub container_id: String,
    pub birth_ts_ns: u64,
    pub exec_ts_ns: Option<u64>,
    pub exit_ts_ns: Option<u64>,
    pub file_op_count: u64,
    pub net_op_count: u64,
    pub from_proc_scan: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileChangeView {
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub proc_id: u64,
    pub pid: u32,
    pub comm: String,
    pub uid: u32,
    pub op: String,
    pub path: String,
    pub aux_path: String,
    pub count: u64,
    pub openat2: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetSessionView {
    pub session_id: u64,
    pub pid: u32,
    pub comm: String,
    pub proto: String,
    pub direction: String,
    pub state: String,
    pub src: String,
    pub dst: String,
    pub open_ts_ns: u64,
    pub established_ts_ns: Option<u64>,
    pub close_ts_ns: Option<u64>,
    pub last_ts_ns: u64,
    pub duration_ms: Option<f64>,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogDeltaView {
    pub path: String,
    pub dev: u64,
    pub inode: u64,
    pub start_offset: u64,
    pub end_offset: u64,
    pub delta_bytes: u64,
    pub truncated: bool,
    pub rotated: bool,
    pub content: String,
}

#[derive(Clone)]
struct InternalMemEvent {
    first_ts_ns: u64,
    last_ts_ns: u64,
    proc_id: u64,
    pid: u32,
    comm_id: u32,
    kind: u8,
    detail_id: u32,
    target_pid: u32,
    rwx: bool,
    count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemEventView {
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub proc_id: u64,
    pub pid: u32,
    pub comm: String,
    pub kind: String,
    pub detail: String,
    pub target_pid: u32,
    pub rwx: bool,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelStats {
    pub kernel_seen: u64,
    pub filtered_self: u64,
    pub filtered_readonly: u64,
    pub filtered_pseudofs: u64,
    pub ringbuf_submitted: u64,
    pub ringbuf_dropped: u64,
    pub net_submitted: u64,
    #[serde(default)]
    pub mem_submitted: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStats {
    pub pid: u32,
    pub uptime_secs: f64,
    pub window_secs: u64,
    pub trace_reads: bool,
    pub rss_bytes: u64,
    pub cpu_user_ms: u64,
    pub cpu_sys_ms: u64,
    pub active_procs: usize,
    pub retained_procs: usize,
    pub file_change_records: usize,
    pub file_read_records: usize,
    pub raw_file_events_merged: u64,
    pub filtered_lib_reads: u64,
    pub net_session_records: usize,
    pub active_net_sessions: usize,
    #[serde(default)]
    pub mem_event_records: usize,
    pub approx_timeline_bytes: usize,
    pub watched_logs: usize,
    pub kernel: KernelStats,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotPayload {
    pub generated_unix_ms: u64,
    pub boot_now_ns: u64,
    pub window_start_ns: u64,
    pub window_secs: u64,
    pub prefix_filter: String,
    pub stats: DaemonStats,
    pub procs: Vec<ProcView>,
    pub file_changes: Vec<FileChangeView>,
    pub net_sessions: Vec<NetSessionView>,
    #[serde(default)]
    pub mem_events: Vec<MemEventView>,
    pub log_deltas: Vec<LogDeltaView>,
}

struct LogCheckpoint {
    ts_ns: u64,
    dev: u64,
    inode: u64,
    size: u64,
}

pub struct LogWatcher {
    targets: Vec<String>,
    history: BTreeMap<String, VecDeque<LogCheckpoint>>,
}

impl LogWatcher {
    pub fn new(targets: Vec<String>) -> Self {
        Self {
            targets,
            history: BTreeMap::new(),
        }
    }

    pub fn count(&self) -> usize {
        self.targets.len()
    }

    pub fn sample(&mut self, now_ns: u64, window_ns: u64) {
        let cutoff = now_ns.saturating_sub(window_ns.saturating_add(60_000_000_000));
        let mut expanded = Vec::new();
        for t in &self.targets {
            let p = Path::new(t);
            if p.is_dir() {
                if let Ok(rd) = fs::read_dir(p) {
                    for entry in rd.flatten() {
                        let ep = entry.path();
                        if ep.is_file() && ep.extension().map(|e| e == "log").unwrap_or(false) {
                            expanded.push(ep.to_string_lossy().into_owned());
                        }
                    }
                }
            } else {
                expanded.push(t.clone());
            }
        }
        expanded.sort();
        expanded.dedup();

        for path in expanded {
            if let Ok(meta) = fs::metadata(&path) {
                let cp = LogCheckpoint {
                    ts_ns: now_ns,
                    dev: meta.dev(),
                    inode: meta.ino(),
                    size: meta.len(),
                };
                let dq = self.history.entry(path).or_default();
                dq.push_back(cp);
                while dq.len() > 2 {
                    if dq.front().map(|x| x.ts_ns < cutoff).unwrap_or(false) {
                        dq.pop_front();
                    } else {
                        break;
                    }
                }
            }
        }
    }

    pub fn collect_deltas(&mut self, now_ns: u64, window_ns: u64) -> Vec<LogDeltaView> {
        self.sample(now_ns, window_ns);
        let cutoff = now_ns.saturating_sub(window_ns);
        let mut out = Vec::new();

        for (path, dq) in &self.history {
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            let cur_dev = meta.dev();
            let cur_ino = meta.ino();
            let cur_size = meta.len();

            let baseline = dq
                .iter()
                .rev()
                .find(|cp| cp.ts_ns <= cutoff)
                .or_else(|| dq.front());

            let (start_off, rotated) = match baseline {
                Some(cp) if cp.dev == cur_dev && cp.inode == cur_ino && cp.size <= cur_size => {
                    (cp.size, false)
                }
                Some(_) => (0, true),
                None => (0, false),
            };

            if cur_size <= start_off {
                continue;
            }
            let total_delta = cur_size - start_off;
            let (read_start, truncated) = if total_delta > MAX_LOG_DELTA_BYTES {
                (cur_size - MAX_LOG_DELTA_BYTES, true)
            } else {
                (start_off, false)
            };

            let mut content = String::new();
            if let Ok(mut f) = File::open(path) {
                if f.seek(SeekFrom::Start(read_start)).is_ok() {
                    let mut buf = Vec::with_capacity((cur_size - read_start) as usize);
                    if f.read_to_end(&mut buf).is_ok() {
                        content = String::from_utf8_lossy(&buf).into_owned();
                    }
                }
            }

            out.push(LogDeltaView {
                path: path.clone(),
                dev: cur_dev,
                inode: cur_ino,
                start_offset: start_off,
                end_offset: cur_size,
                delta_bytes: total_delta,
                truncated,
                rotated,
                content,
            });
        }
        out
    }
}

#[derive(Hash, Eq, PartialEq)]
struct AggKey {
    proc_id: u64,
    op: u8,
    path_id: u32,
    aux_id: u32,
    bucket: u64,
}

#[derive(Clone)]
struct ConnectOwner {
    proc_id: u64,
    pid: u32,
    comm_id: u32,
    ts_ns: u64,
}

pub struct TimelineStore {
    pub window_ns: u64,
    pub max_events: usize,
    pub max_procs: usize,
    pub trace_reads: bool,
    pub filter_lib_reads: bool,
    pub start_boot_ns: u64,
    next_proc_id: u64,
    next_net_id: u64,
    pool: StringPool,
    procs: BTreeMap<u64, InternalProc>,
    active_by_pid: HashMap<u32, u64>,
    fork_parent_by_pid: HashMap<u32, (u64, u64, u32)>, // child_pid -> (parent_proc_id, fork_ts_ns, parent_tgid)
    cwd_cache: HashMap<u32, (String, u64)>,            // tgid -> (cwd, ts_ns)
    file_changes: VecDeque<InternalFileChange>,
    agg_index: HashMap<AggKey, u64>,
    total_pushed_changes: u64,
    total_dropped_changes: u64,
    pub raw_file_events_merged: u64,
    pub filtered_lib_reads: u64,
    net_sessions: BTreeMap<u64, InternalNetSession>,
    active_net_by_sk: HashMap<u64, u64>,
    connect_owner_by_dst: HashMap<String, ConnectOwner>,
    unix_agg_index: HashMap<(u64, u32, u64), u64>, // (proc_id, path_id, 5s bucket) -> session_id
    mem_events: VecDeque<InternalMemEvent>,
    mem_agg_index: HashMap<(u64, u8, u32, u64), u64>,
    total_pushed_mem: u64,
    total_dropped_mem: u64,
    last_deep_gc_ns: u64,
    pub log_watcher: LogWatcher,
}

impl TimelineStore {
    pub fn new(
        window_secs: u64,
        max_events: usize,
        trace_reads: bool,
        filter_lib_reads: bool,
        watch_logs: Vec<String>,
    ) -> Self {
        let now_ns = boot_now_ns();
        let mut s = Self {
            window_ns: window_secs.saturating_mul(1_000_000_000),
            max_events,
            max_procs: 50_000,
            trace_reads,
            filter_lib_reads,
            start_boot_ns: now_ns,
            next_proc_id: 1,
            next_net_id: 1,
            pool: StringPool::new(),
            procs: BTreeMap::new(),
            active_by_pid: HashMap::new(),
            fork_parent_by_pid: HashMap::new(),
            cwd_cache: HashMap::new(),
            file_changes: VecDeque::new(),
            agg_index: HashMap::new(),
            total_pushed_changes: 0,
            total_dropped_changes: 0,
            raw_file_events_merged: 0,
            filtered_lib_reads: 0,
            net_sessions: BTreeMap::new(),
            active_net_by_sk: HashMap::new(),
            connect_owner_by_dst: HashMap::new(),
            unix_agg_index: HashMap::new(),
            mem_events: VecDeque::new(),
            mem_agg_index: HashMap::new(),
            total_pushed_mem: 0,
            total_dropped_mem: 0,
            last_deep_gc_ns: now_ns,
            log_watcher: LogWatcher::new(watch_logs),
        };
        s.seed_from_proc(now_ns);
        s.log_watcher.sample(now_ns, s.window_ns);
        s
    }

    pub fn alloc_proc_id(&mut self) -> u64 {
        let id = self.next_proc_id;
        self.next_proc_id += 1;
        id
    }

    pub fn restore_from_snapshot(&mut self, snap: &SnapshotPayload) {
        let now_ns = boot_now_ns();
        let cutoff = now_ns.saturating_sub(self.window_ns);
        // Only restore if clock epoch is compatible (same boot)
        if snap.boot_now_ns > now_ns.saturating_add(5_000_000_000) {
            return;
        }
        let mut id_map: HashMap<u64, u64> = HashMap::new();
        for pv in &snap.procs {
            if let Some(&existing_id) = self.active_by_pid.get(&pv.pid) {
                id_map.insert(pv.proc_id, existing_id);
                continue;
            }
            if pv.exit_ts_ns.map(|e| e < cutoff).unwrap_or(false) {
                continue;
            }
            let new_id = self.alloc_proc_id();
            id_map.insert(pv.proc_id, new_id);
            let comm_id = self.pool.intern(&pv.comm);
            let exec_path_id = self.pool.intern(&pv.exec_path);
            let cmdline_id = self.pool.intern(&pv.cmdline);
            let cgroup_id = self.pool.intern(&pv.cgroup);
            let cgroup_kind_id = self.pool.intern(&pv.cgroup_kind);
            let container_id_id = self.pool.intern(&pv.container_id);
            if pv.exit_ts_ns.is_none() {
                self.active_by_pid.insert(pv.pid, new_id);
            }
            self.procs.insert(
                new_id,
                InternalProc {
                    proc_id: new_id,
                    pid: pv.pid,
                    parent_proc_id: None,
                    ppid: pv.ppid,
                    uid: pv.uid,
                    comm_id,
                    exec_path_id,
                    cmdline_id,
                    cgroup_id,
                    cgroup_kind_id,
                    container_id_id,
                    birth_ts_ns: pv.birth_ts_ns,
                    exec_ts_ns: pv.exec_ts_ns,
                    exit_ts_ns: pv.exit_ts_ns,
                    promoted: true,
                    from_proc_scan: pv.from_proc_scan,
                    file_op_count: pv.file_op_count,
                    net_op_count: pv.net_op_count,
                },
            );
        }
        for pv in &snap.procs {
            if let (Some(&new_id), Some(old_parent)) = (id_map.get(&pv.proc_id), pv.parent_proc_id) {
                if let Some(&new_parent) = id_map.get(&old_parent) {
                    if let Some(p) = self.procs.get_mut(&new_id) {
                        p.parent_proc_id = Some(new_parent);
                    }
                }
            }
        }
        for fc in &snap.file_changes {
            if fc.last_ts_ns < cutoff {
                continue;
            }
            let proc_id = match id_map.get(&fc.proc_id) {
                Some(&id) => id,
                None => self.ensure_proc(fc.pid, fc.first_ts_ns, fc.uid, &fc.comm),
            };
            let op = match fc.op.as_str() {
                "create" => 1,
                "open_write" => 2,
                "truncate" => 3,
                "append" => 4,
                "unlink" => 5,
                "rmdir" => 6,
                "rename" => 7,
                "read" => 8,
                _ => 2,
            };
            let path_id = self.pool.intern(&fc.path);
            let aux_id = self.pool.intern(&fc.aux_path);
            let abs_idx = self.total_pushed_changes;
            self.total_pushed_changes += 1;
            self.file_changes.push_back(InternalFileChange {
                first_ts_ns: fc.first_ts_ns,
                last_ts_ns: fc.last_ts_ns,
                proc_id,
                pid: fc.pid,
                uid: fc.uid,
                op,
                subflags: if fc.openat2 { FLAG_OPENAT2 } else { 0 },
                path_id,
                aux_id,
                count: fc.count,
            });
            let bucket_ns = if op == 8 { READ_AGG_BUCKET_NS } else { WRITE_AGG_BUCKET_NS };
            self.agg_index.insert(
                AggKey {
                    proc_id,
                    op,
                    path_id,
                    aux_id,
                    bucket: fc.first_ts_ns / bucket_ns,
                },
                abs_idx,
            );
        }
        for ns in &snap.net_sessions {
            if ns.last_ts_ns < cutoff {
                continue;
            }
            let sid = self.alloc_net_id();
            let proc_id = if ns.pid > 0 {
                self.active_by_pid.get(&ns.pid).copied()
            } else {
                None
            };
            self.net_sessions.insert(
                sid,
                InternalNetSession {
                    session_id: sid,
                    proc_id,
                    pid: ns.pid,
                    comm_id: self.pool.intern(&ns.comm),
                    proto_id: self.pool.intern(&ns.proto),
                    direction_id: self.pool.intern(&ns.direction),
                    state_id: self.pool.intern(&ns.state),
                    src_id: self.pool.intern(&ns.src),
                    dst_id: self.pool.intern(&ns.dst),
                    open_ts_ns: ns.open_ts_ns,
                    established_ts_ns: ns.established_ts_ns,
                    close_ts_ns: ns.close_ts_ns,
                    last_ts_ns: ns.last_ts_ns,
                    closed: ns.state == "closed" || ns.state == "connect",
                    count: ns.count,
                },
            );
        }
    }

    fn alloc_net_id(&mut self) -> u64 {
        let id = self.next_net_id;
        self.next_net_id += 1;
        id
    }

    fn seed_from_proc(&mut self, now_ns: u64) {
        let Ok(rd) = fs::read_dir("/proc") else {
            return;
        };
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let mut raw_list = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Ok(pid) = s.parse::<u32>() else { continue };
            let stat_path = format!("/proc/{pid}/stat");
            let Ok(content) = fs::read_to_string(stat_path) else {
                continue;
            };
            let Some(open_p) = content.find('(') else {
                continue;
            };
            let Some(close_p) = content.rfind(')') else {
                continue;
            };
            if close_p <= open_p {
                continue;
            }
            let comm = &content[open_p + 1..close_p];
            let rest: Vec<&str> = content[close_p + 2..].split_whitespace().collect();
            if rest.len() < 20 {
                continue;
            }
            let ppid = rest[1].parse::<u32>().unwrap_or(0);
            let start_ticks = rest[19].parse::<u64>().unwrap_or(0);
            let birth_ts_ns = start_ticks
                .saturating_mul(1_000_000_000)
                .checked_div(clk_tck)
                .unwrap_or(now_ns);
            let uid = read_proc_uid(pid).unwrap_or(0);
            let exe = fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|b| decode_argv_and_redact(&b, false))
                .unwrap_or_default();
            let (cg_path, cg_kind, cid) = read_proc_cgroup(pid).unwrap_or_default();
            raw_list.push((pid, ppid, uid, comm.to_owned(), exe, cmdline, cg_path, cg_kind, cid, birth_ts_ns));
        }

        for (pid, ppid, uid, comm, exe, cmdline, cg_path, cg_kind, cid, birth_ts_ns) in &raw_list {
            let id = self.alloc_proc_id();
            let comm_id = self.pool.intern(comm);
            let exec_path_id = self.pool.intern(exe);
            let cmdline_id = self.pool.intern(cmdline);
            let cgroup_id = self.pool.intern(cg_path);
            let cgroup_kind_id = self.pool.intern(cg_kind);
            let container_id_id = self.pool.intern(cid);
            self.active_by_pid.insert(*pid, id);
            self.procs.insert(
                id,
                InternalProc {
                    proc_id: id,
                    pid: *pid,
                    parent_proc_id: None,
                    ppid: *ppid,
                    uid: *uid,
                    comm_id,
                    exec_path_id,
                    cmdline_id,
                    cgroup_id,
                    cgroup_kind_id,
                    container_id_id,
                    birth_ts_ns: *birth_ts_ns,
                    exec_ts_ns: None,
                    exit_ts_ns: None,
                    promoted: false,
                    from_proc_scan: true,
                    file_op_count: 0,
                    net_op_count: 0,
                },
            );
        }

        let ids: Vec<u64> = self.procs.keys().copied().collect();
        for id in ids {
            let ppid = self.procs.get(&id).map(|p| p.ppid).unwrap_or(0);
            if ppid > 0 {
                if let Some(&parent_id) = self.active_by_pid.get(&ppid) {
                    if let Some(p) = self.procs.get_mut(&id) {
                        p.parent_proc_id = Some(parent_id);
                    }
                }
            }
        }
    }

    fn ensure_proc(&mut self, pid: u32, ts_ns: u64, uid: u32, comm: &str) -> u64 {
        if let Some(&id) = self.active_by_pid.get(&pid) {
            return id;
        }
        let (parent_proc_id, ppid, birth_ts_ns) = match self.fork_parent_by_pid.remove(&pid) {
            Some((p_id, fork_ts, p_tgid)) => {
                let valid_parent = if self.procs.contains_key(&p_id) {
                    Some(p_id)
                } else {
                    None
                };
                (valid_parent, p_tgid, fork_ts)
            }
            None => (None, 0, ts_ns),
        };
        let (parent_cg_id, parent_kind_id, parent_cid_id) = parent_proc_id
            .and_then(|pid_id| self.procs.get(&pid_id))
            .map(|pp| (pp.cgroup_id, pp.cgroup_kind_id, pp.container_id_id))
            .unwrap_or((0, 0, 0));
        let (cgroup_id, cgroup_kind_id, container_id_id) = match read_proc_cgroup(pid) {
            Some((cg, kind, cid)) if !cg.is_empty() => (
                self.pool.intern(&cg),
                self.pool.intern(&kind),
                self.pool.intern(&cid),
            ),
            _ => (parent_cg_id, parent_kind_id, parent_cid_id),
        };
        let id = self.alloc_proc_id();
        let comm_id = self.pool.intern(comm);
        self.active_by_pid.insert(pid, id);
        self.procs.insert(
            id,
            InternalProc {
                proc_id: id,
                pid,
                parent_proc_id,
                ppid,
                uid,
                comm_id,
                exec_path_id: 0,
                cmdline_id: 0,
                cgroup_id,
                cgroup_kind_id,
                container_id_id,
                birth_ts_ns,
                exec_ts_ns: None,
                exit_ts_ns: None,
                promoted: false,
                from_proc_scan: false,
                file_op_count: 0,
                net_op_count: 0,
            },
        );
        id
    }

    fn promote_chain(&mut self, mut proc_id: u64) {
        for _ in 0..32 {
            let parent = match self.procs.get_mut(&proc_id) {
                Some(p) => {
                    if p.promoted {
                        break;
                    }
                    p.promoted = true;
                    p.parent_proc_id
                }
                None => break,
            };
            match parent {
                Some(pid) => proc_id = pid,
                None => break,
            }
        }
    }

    pub fn ingest(&mut self, ev: &RawEvent) {
        let comm = cstr_bytes(&ev.comm, ev.comm.len());
        match ev.kind {
            EVENT_FORK => {
                // Only record lightweight fork parent mapping; do NOT create a full ProcNode
                // for every worker thread clone(). Real processes are materialized lazily on
                // exec / file / network activity (prevents active_procs leak from threads).
                let parent_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, &comm);
                self.fork_parent_by_pid
                    .insert(ev.child_pid, (parent_id, ev.ts_ns, ev.tgid));
                if self.fork_parent_by_pid.len() > 16_384 {
                    let cutoff = ev.ts_ns.saturating_sub(300_000_000_000);
                    self.fork_parent_by_pid.retain(|_, (_, ts, _)| *ts >= cutoff);
                }
            }
            EVENT_EXEC => {
                let raw_path = cstr_bytes(&ev.path, ev.path_len as usize);
                // If PID previously existed as an exited/reused process without EXIT event, retire it
                if let Some(&old_id) = self.active_by_pid.get(&ev.tgid) {
                    if let Some(p) = self.procs.get(&old_id) {
                        if p.exec_ts_ns.is_some() && self.fork_parent_by_pid.contains_key(&ev.tgid) {
                            if let Some(old_p) = self.procs.get_mut(&old_id) {
                                if old_p.exit_ts_ns.is_none() {
                                    old_p.exit_ts_ns = Some(ev.ts_ns);
                                }
                            }
                            self.active_by_pid.remove(&ev.tgid);
                        }
                    }
                }
                let proc_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, &comm);
                let path_id = self.pool.intern(&raw_path);
                let cmdline_str = if ev.aux_len > 0 {
                    let alen = (ev.aux_len as usize).min(ev.aux.len());
                    decode_argv_and_redact(&ev.aux[..alen], (ev.subflags & FLAG_ARGV_TRUNC) != 0)
                } else {
                    raw_path.clone()
                };
                let cmdline_id = self.pool.intern(&cmdline_str);
                let base_comm = raw_path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&comm);
                let comm_id = self.pool.intern(base_comm);
                let live_cg = read_proc_cgroup(ev.tgid).map(|(cg, kind, cid)| {
                    (
                        self.pool.intern(&cg),
                        self.pool.intern(&kind),
                        self.pool.intern(&cid),
                    )
                });
                if let Some(p) = self.procs.get_mut(&proc_id) {
                    p.exec_ts_ns = Some(ev.ts_ns);
                    p.exec_path_id = path_id;
                    p.cmdline_id = cmdline_id;
                    p.comm_id = comm_id;
                    p.uid = ev.uid;
                    if let Some((cg_id, kind_id, cid_id)) = live_cg {
                        p.cgroup_id = cg_id;
                        p.cgroup_kind_id = kind_id;
                        p.container_id_id = cid_id;
                    }
                }
                self.promote_chain(proc_id);
            }
            EVENT_EXIT => {
                self.fork_parent_by_pid.remove(&ev.tgid);
                self.cwd_cache.remove(&ev.tgid);
                if let Some(proc_id) = self.active_by_pid.remove(&ev.tgid) {
                    if let Some(p) = self.procs.get_mut(&proc_id) {
                        p.exit_ts_ns = Some(ev.ts_ns);
                    }
                }
            }
            EVENT_OPEN_WRITE | EVENT_OPEN_READ | EVENT_UNLINK | EVENT_RENAME => {
                let p1_raw = cstr_bytes(&ev.path, ev.path_len as usize);
                // Early reject pseudo-fs and noisy lib reads BEFORE any /proc readlink syscall
                if p1_raw.starts_with("/proc/")
                    || p1_raw.starts_with("/sys/")
                    || p1_raw.starts_with("/dev/")
                {
                    return;
                }
                if ev.kind == EVENT_OPEN_READ && self.filter_lib_reads && is_noisy_lib_read(&p1_raw)
                {
                    self.filtered_lib_reads += 1;
                    return;
                }
                let p1 = self.resolve_path_cached(ev.tgid, ev.dfd, &p1_raw, ev.ts_ns);
                if p1.starts_with("/proc/") || p1.starts_with("/sys/") || p1.starts_with("/dev/") {
                    return;
                }
                if ev.kind == EVENT_OPEN_READ && self.filter_lib_reads && is_noisy_lib_read(&p1) {
                    self.filtered_lib_reads += 1;
                    return;
                }

                let proc_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, &comm);
                let p2 = if ev.kind == EVENT_RENAME {
                    let p2_raw = cstr_bytes(&ev.aux, ev.aux_len as usize);
                    self.resolve_path_cached(ev.tgid, ev.dfd2, &p2_raw, ev.ts_ns)
                } else {
                    String::new()
                };
                let op = classify_op(ev.kind, ev.subflags);
                let path_id = self.pool.intern(&p1);
                let aux_id = self.pool.intern(&p2);
                let bucket_ns = if ev.kind == EVENT_OPEN_READ {
                    READ_AGG_BUCKET_NS
                } else {
                    WRITE_AGG_BUCKET_NS
                };
                let bucket = ev.ts_ns / bucket_ns;

                let key = AggKey {
                    proc_id,
                    op,
                    path_id,
                    aux_id,
                    bucket,
                };

                if let Some(&abs_idx) = self.agg_index.get(&key) {
                    if abs_idx >= self.total_dropped_changes {
                        let rel = (abs_idx - self.total_dropped_changes) as usize;
                        if let Some(rec) = self.file_changes.get_mut(rel) {
                            rec.last_ts_ns = ev.ts_ns;
                            rec.count += 1;
                            rec.subflags |= ev.subflags;
                            self.raw_file_events_merged += 1;
                            if let Some(p) = self.procs.get_mut(&proc_id) {
                                p.file_op_count += 1;
                            }
                            return;
                        }
                    }
                }

                let abs_idx = self.total_pushed_changes;
                self.total_pushed_changes += 1;
                self.file_changes.push_back(InternalFileChange {
                    first_ts_ns: ev.ts_ns,
                    last_ts_ns: ev.ts_ns,
                    proc_id,
                    pid: ev.tgid,
                    uid: ev.uid,
                    op,
                    subflags: ev.subflags,
                    path_id,
                    aux_id,
                    count: 1,
                });
                self.agg_index.insert(key, abs_idx);
                if let Some(p) = self.procs.get_mut(&proc_id) {
                    p.file_op_count += 1;
                }
                self.promote_chain(proc_id);
                if self.file_changes.len() > self.max_events {
                    self.file_changes.pop_front();
                    self.total_dropped_changes += 1;
                }
            }
            EVENT_NET_CONNECT => self.ingest_net_connect(ev, &comm),
            EVENT_NET_STATE => self.ingest_net_state(ev, &comm),
            EVENT_MEM_EXEC => self.ingest_mem_exec(ev, &comm),
            _ => {}
        }
    }

    fn ingest_mem_exec(&mut self, ev: &RawEvent, comm: &str) {
        let proc_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, comm);
        let comm_id = self
            .procs
            .get(&proc_id)
            .map(|p| p.comm_id)
            .unwrap_or_else(|| self.pool.intern(comm));
        let kind = ev.subflags;
        let mut target_pid = 0u32;
        let mut rwx = false;
        let detail = match kind {
            MEM_KIND_MEMFD => {
                let uname = cstr_bytes(&ev.path, ev.path_len as usize);
                if uname.is_empty() {
                    format!("flags=0x{:x}", ev.dfd as u32)
                } else {
                    format!("name={uname} flags=0x{:x}", ev.dfd as u32)
                }
            }
            MEM_KIND_MMAP_EXEC => {
                let prot = ev.dfd as u64;
                rwx = (prot & PROT_WRITE) != 0;
                let addr = u64::from_ne_bytes([
                    ev.path[0], ev.path[1], ev.path[2], ev.path[3], ev.path[4], ev.path[5],
                    ev.path[6], ev.path[7],
                ]);
                let len = u64::from_ne_bytes([
                    ev.path[8], ev.path[9], ev.path[10], ev.path[11], ev.path[12], ev.path[13],
                    ev.path[14], ev.path[15],
                ]);
                format!("addr=0x{addr:x} len={len} prot={}", if rwx { "RWX" } else { "RX" })
            }
            MEM_KIND_MPROTECT_EXEC => {
                let prot = ev.dfd as u64;
                rwx = (prot & PROT_WRITE) != 0;
                let start = u64::from_ne_bytes([
                    ev.path[0], ev.path[1], ev.path[2], ev.path[3], ev.path[4], ev.path[5],
                    ev.path[6], ev.path[7],
                ]);
                let len = u64::from_ne_bytes([
                    ev.path[8], ev.path[9], ev.path[10], ev.path[11], ev.path[12], ev.path[13],
                    ev.path[14], ev.path[15],
                ]);
                format!("start=0x{start:x} len={len} prot={}", if rwx { "RWX" } else { "RX" })
            }
            MEM_KIND_PTRACE => {
                target_pid = ev.child_pid;
                format!("req={} target_pid={target_pid}", ev.dfd)
            }
            MEM_KIND_VM_WRITEV => {
                target_pid = ev.child_pid;
                format!("target_pid={target_pid} iovcnt={}", ev.dfd)
            }
            _ => "unknown".to_owned(),
        };

        let detail_id = self.pool.intern(&detail);
        let bucket = ev.ts_ns / READ_AGG_BUCKET_NS;
        let agg_detail_id = if kind == MEM_KIND_MMAP_EXEC || kind == MEM_KIND_MPROTECT_EXEC {
            if rwx { u32::MAX } else { u32::MAX - 1 }
        } else {
            detail_id
        };
        let key = (proc_id, kind, agg_detail_id, bucket);
        if let Some(&abs_idx) = self.mem_agg_index.get(&key) {
            if abs_idx >= self.total_dropped_mem {
                let rel = (abs_idx - self.total_dropped_mem) as usize;
                if let Some(m) = self.mem_events.get_mut(rel) {
                    m.last_ts_ns = ev.ts_ns;
                    m.count += 1;
                    return;
                }
            }
        }
        let abs_idx = self.total_pushed_mem;
        self.total_pushed_mem += 1;
        self.mem_events.push_back(InternalMemEvent {
            first_ts_ns: ev.ts_ns,
            last_ts_ns: ev.ts_ns,
            proc_id,
            pid: ev.tgid,
            comm_id,
            kind,
            detail_id,
            target_pid,
            rwx,
            count: 1,
        });
        self.mem_agg_index.insert(key, abs_idx);
        self.promote_chain(proc_id);
        if self.mem_events.len() > 20_000 {
            self.mem_events.pop_front();
            self.total_dropped_mem += 1;
        }
    }

    fn ingest_net_connect(&mut self, ev: &RawEvent, comm: &str) {
        let meta = NetMeta::decode(&ev.path);
        let proc_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, comm);
        let comm_id = self
            .procs
            .get(&proc_id)
            .map(|p| p.comm_id)
            .unwrap_or_else(|| self.pool.intern(comm));

        if meta.family == AF_UNIX {
            let path = cstr_bytes(&ev.aux, ev.aux_len as usize);
            if path.is_empty() {
                return;
            }
            let path_id = self.pool.intern(&path);
            let bucket = ev.ts_ns / READ_AGG_BUCKET_NS;
            let key = (proc_id, path_id, bucket);
            if let Some(&sid) = self.unix_agg_index.get(&key) {
                if let Some(sess) = self.net_sessions.get_mut(&sid) {
                    sess.last_ts_ns = ev.ts_ns;
                    sess.count += 1;
                    if let Some(p) = self.procs.get_mut(&proc_id) {
                        p.net_op_count += 1;
                    }
                    return;
                }
            }
            let sid = self.alloc_net_id();
            let proto_id = self.pool.intern("unix");
            let dir_id = self.pool.intern("unix");
            let state_id = self.pool.intern("connect");
            let src_id = self.pool.intern("-");
            self.net_sessions.insert(
                sid,
                InternalNetSession {
                    session_id: sid,
                    proc_id: Some(proc_id),
                    pid: ev.tgid,
                    comm_id,
                    proto_id,
                    direction_id: dir_id,
                    state_id,
                    src_id,
                    dst_id: path_id,
                    open_ts_ns: ev.ts_ns,
                    established_ts_ns: Some(ev.ts_ns),
                    close_ts_ns: None,
                    last_ts_ns: ev.ts_ns,
                    closed: true,
                    count: 1,
                },
            );
            self.unix_agg_index.insert(key, sid);
            if let Some(p) = self.procs.get_mut(&proc_id) {
                p.net_op_count += 1;
            }
            self.promote_chain(proc_id);
            return;
        }

        let dst = fmt_endpoint(meta.family, &meta.daddr, meta.dport);
        // Remember owner process briefly so softirq TCP state transitions attribute accurately
        self.connect_owner_by_dst.insert(
            dst.clone(),
            ConnectOwner {
                proc_id,
                pid: ev.tgid,
                comm_id,
                ts_ns: ev.ts_ns,
            },
        );
        if self.connect_owner_by_dst.len() > 2048 {
            let cutoff = ev.ts_ns.saturating_sub(10_000_000_000);
            self.connect_owner_by_dst.retain(|_, v| v.ts_ns >= cutoff);
        }
    }

    fn ingest_net_state(&mut self, ev: &RawEvent, comm: &str) {
        let meta = NetMeta::decode(&ev.path);
        let src = fmt_endpoint(meta.family, &meta.saddr, meta.sport);
        let dst = fmt_endpoint(meta.family, &meta.daddr, meta.dport);
        let proto = proto_name(meta.proto);

        // Determine calling process (softirq transitions have tgid == 0)
        let (mut proc_id_opt, mut pid, mut comm_id) = if ev.tgid > 0 {
            let pid_id = self.ensure_proc(ev.tgid, ev.ts_ns, ev.uid, comm);
            let cid = self
                .procs
                .get(&pid_id)
                .map(|p| p.comm_id)
                .unwrap_or_else(|| self.pool.intern(comm));
            (Some(pid_id), ev.tgid, cid)
        } else {
            (None, 0, self.pool.intern("kernel"))
        };

        // Try correlating softirq transitions with recent connect() owner
        if pid == 0 {
            if let Some(owner) = self.connect_owner_by_dst.get(&dst) {
                if ev.ts_ns.saturating_sub(owner.ts_ns) < 15_000_000_000 {
                    proc_id_opt = Some(owner.proc_id);
                    pid = owner.pid;
                    comm_id = owner.comm_id;
                }
            }
        }

        let sk = meta.skaddr;
        let ns = meta.newstate;
        let os = meta.oldstate;

        if let Some(&sid) = self.active_net_by_sk.get(&sk) {
            if let Some(sess) = self.net_sessions.get_mut(&sid) {
                sess.last_ts_ns = ev.ts_ns;
                sess.count += 1;
                if sess.pid == 0 && pid > 0 {
                    sess.proc_id = proc_id_opt;
                    sess.pid = pid;
                    sess.comm_id = comm_id;
                }
                if !src.starts_with("0.0.0.0:0") && !src.starts_with("[::]:0") {
                    sess.src_id = self.pool.intern(&src);
                }
                if !dst.starts_with("0.0.0.0:0") && !dst.starts_with("[::]:0") {
                    sess.dst_id = self.pool.intern(&dst);
                }
                match ns {
                    TCP_ESTABLISHED => {
                        sess.established_ts_ns = Some(ev.ts_ns);
                        sess.state_id = self.pool.intern("established");
                        if os == TCP_SYN_RECV {
                            sess.direction_id = self.pool.intern("inbound");
                        } else if os == TCP_SYN_SENT {
                            sess.direction_id = self.pool.intern("outbound");
                        }
                    }
                    TCP_FIN_WAIT1 | TCP_CLOSE_WAIT => {
                        sess.state_id = self.pool.intern("closing");
                        if sess.close_ts_ns.is_none() {
                            sess.close_ts_ns = Some(ev.ts_ns);
                        }
                    }
                    TCP_CLOSE => {
                        sess.state_id = self.pool.intern("closed");
                        sess.close_ts_ns = Some(ev.ts_ns);
                        sess.closed = true;
                        self.active_net_by_sk.remove(&sk);
                    }
                    TCP_LISTEN => {
                        sess.state_id = self.pool.intern("listen");
                        sess.direction_id = self.pool.intern("listen");
                    }
                    _ => {}
                }
                return;
            } else {
                self.active_net_by_sk.remove(&sk);
            }
        }

        // Ignore orphan close events for sockets created before daemon started
        if ns == TCP_CLOSE && os == TCP_CLOSE {
            return;
        }

        let (direction, state, closed, est_ts, close_ts) = match ns {
            TCP_SYN_SENT => ("outbound", "syn_sent", false, None, None),
            TCP_LISTEN => ("listen", "listen", false, None, None),
            TCP_ESTABLISHED => {
                let d = if os == TCP_SYN_RECV {
                    "inbound"
                } else if os == TCP_SYN_SENT {
                    "outbound"
                } else {
                    "active"
                };
                (d, "established", false, Some(ev.ts_ns), None)
            }
            TCP_FIN_WAIT1 | TCP_CLOSE_WAIT => ("active", "closing", false, None, Some(ev.ts_ns)),
            TCP_CLOSE => ("active", "closed", true, None, Some(ev.ts_ns)),
            _ => ("active", "other", false, None, None),
        };

        let sid = self.alloc_net_id();
        let proto_id = self.pool.intern(proto);
        let direction_id = self.pool.intern(direction);
        let state_id = self.pool.intern(state);
        let src_id = self.pool.intern(&src);
        let dst_id = self.pool.intern(&dst);
        self.net_sessions.insert(
            sid,
            InternalNetSession {
                session_id: sid,
                proc_id: proc_id_opt,
                pid,
                comm_id,
                proto_id,
                direction_id,
                state_id,
                src_id,
                dst_id,
                open_ts_ns: ev.ts_ns,
                established_ts_ns: est_ts,
                close_ts_ns: close_ts,
                last_ts_ns: ev.ts_ns,
                closed,
                count: 1,
            },
        );
        if !closed && sk != 0 {
            self.active_net_by_sk.insert(sk, sid);
        }
        if let Some(pid_id) = proc_id_opt {
            if let Some(p) = self.procs.get_mut(&pid_id) {
                p.net_op_count += 1;
            }
            self.promote_chain(pid_id);
        }
        if self.net_sessions.len() > MAX_NET_SESSIONS {
            let excess = self.net_sessions.len() - MAX_NET_SESSIONS;
            let drop_ids: Vec<u64> = self
                .net_sessions
                .values()
                .filter(|s| s.closed)
                .take(excess)
                .map(|s| s.session_id)
                .collect();
            for id in drop_ids {
                self.net_sessions.remove(&id);
            }
        }
    }

    fn resolve_path_cached(&mut self, tgid: u32, dfd: i32, raw: &str, now_ns: u64) -> String {
        if raw.starts_with('/') || raw.is_empty() {
            return raw.to_owned();
        }
        if dfd == -100 {
            if let Some((cached, ts)) = self.cwd_cache.get(&tgid) {
                if now_ns.saturating_sub(*ts) < 5_000_000_000 {
                    let mut s = cached.clone();
                    if !s.ends_with('/') {
                        s.push('/');
                    }
                    s.push_str(raw);
                    return s;
                }
            }
            if let Ok(cwd) = fs::read_link(format!("/proc/{tgid}/cwd")) {
                let cwd_str = cwd.to_string_lossy().into_owned();
                let mut s = cwd_str.clone();
                if !s.ends_with('/') {
                    s.push('/');
                }
                s.push_str(raw);
                if self.cwd_cache.len() > 2048 {
                    self.cwd_cache.clear();
                }
                self.cwd_cache.insert(tgid, (cwd_str, now_ns));
                return s;
            }
            return raw.to_owned();
        }
        if dfd >= 0 {
            if let Ok(dir) = fs::read_link(format!("/proc/{tgid}/fd/{dfd}")) {
                let mut s = dir.to_string_lossy().into_owned();
                if !s.ends_with('/') {
                    s.push('/');
                }
                s.push_str(raw);
                return s;
            }
        }
        format!("<fd:{dfd}>/{raw}")
    }

    fn compact_string_pool(&mut self) {
        let mut new_pool = StringPool::new();
        for p in self.procs.values_mut() {
            p.comm_id = new_pool.intern(self.pool.get(p.comm_id));
            p.exec_path_id = new_pool.intern(self.pool.get(p.exec_path_id));
            p.cmdline_id = new_pool.intern(self.pool.get(p.cmdline_id));
            p.cgroup_id = new_pool.intern(self.pool.get(p.cgroup_id));
            p.cgroup_kind_id = new_pool.intern(self.pool.get(p.cgroup_kind_id));
            p.container_id_id = new_pool.intern(self.pool.get(p.container_id_id));
        }
        let mut remapped_paths: HashMap<u32, u32> = HashMap::new();
        let mut remap = |old_id: u32, old_pool: &StringPool| -> u32 {
            if old_id == 0 {
                return 0;
            }
            *remapped_paths
                .entry(old_id)
                .or_insert_with(|| new_pool.intern(old_pool.get(old_id)))
        };
        let mut new_agg = HashMap::with_capacity(self.file_changes.len().min(32_768));
        let dropped = self.total_dropped_changes;
        for (i, fc) in self.file_changes.iter_mut().enumerate() {
            fc.path_id = remap(fc.path_id, &self.pool);
            fc.aux_id = remap(fc.aux_id, &self.pool);
            let bucket_ns = if fc.op == 8 {
                READ_AGG_BUCKET_NS
            } else {
                WRITE_AGG_BUCKET_NS
            };
            let bucket = fc.first_ts_ns / bucket_ns;
            new_agg.insert(
                AggKey {
                    proc_id: fc.proc_id,
                    op: fc.op,
                    path_id: fc.path_id,
                    aux_id: fc.aux_id,
                    bucket,
                },
                dropped + i as u64,
            );
        }
        for ns in self.net_sessions.values_mut() {
            ns.comm_id = remap(ns.comm_id, &self.pool);
            ns.proto_id = remap(ns.proto_id, &self.pool);
            ns.direction_id = remap(ns.direction_id, &self.pool);
            ns.state_id = remap(ns.state_id, &self.pool);
            ns.src_id = remap(ns.src_id, &self.pool);
            ns.dst_id = remap(ns.dst_id, &self.pool);
        }
        for me in self.mem_events.iter_mut() {
            me.comm_id = remap(me.comm_id, &self.pool);
            me.detail_id = remap(me.detail_id, &self.pool);
        }
        self.pool = new_pool;
        self.agg_index = new_agg;
        self.mem_agg_index.clear();
        self.unix_agg_index.clear();
        self.agg_index.shrink_to_fit();
        self.file_changes.shrink_to_fit();
        #[cfg(target_os = "linux")]
        unsafe {
            libc::malloc_trim(0);
        }
    }

    pub fn evict(&mut self, now_ns: u64) {
        let cutoff = now_ns.saturating_sub(self.window_ns);
        while let Some(front) = self.file_changes.front() {
            if front.last_ts_ns < cutoff {
                self.file_changes.pop_front();
                self.total_dropped_changes += 1;
            } else {
                break;
            }
        }
        // Always prune expired agg_index entries promptly (never wait for 400k entries!)
        let min_idx = self.total_dropped_changes;
        let min_read_bucket = cutoff / READ_AGG_BUCKET_NS;
        if self.agg_index.len() > self.file_changes.len().saturating_add(2048) {
            self.agg_index
                .retain(|k, &mut idx| idx >= min_idx && k.bucket >= min_read_bucket.saturating_sub(2));
        }

        // Prune expired fork_parent_by_pid & cwd_cache & connect_owner_by_dst
        let short_cutoff = now_ns.saturating_sub(300_000_000_000);
        self.fork_parent_by_pid
            .retain(|_, (_, ts, _)| *ts >= short_cutoff);
        let cwd_cutoff = now_ns.saturating_sub(10_000_000_000);
        self.cwd_cache.retain(|_, (_, ts)| *ts >= cwd_cutoff);
        self.connect_owner_by_dst
            .retain(|_, v| v.ts_ns >= cwd_cutoff);

        // Evict closed network sessions older than window
        self.net_sessions
            .retain(|_, s| !s.closed || s.last_ts_ns >= cutoff);
        self.active_net_by_sk
            .retain(|_, sid| self.net_sessions.contains_key(sid));
        let unix_cutoff_bucket = cutoff / READ_AGG_BUCKET_NS;
        self.unix_agg_index
            .retain(|(_, _, b), _| *b >= unix_cutoff_bucket);

        while let Some(front) = self.mem_events.front() {
            if front.last_ts_ns < cutoff {
                self.mem_events.pop_front();
                self.total_dropped_mem += 1;
            } else {
                break;
            }
        }
        if self.mem_agg_index.len() > self.mem_events.len().saturating_add(512) {
            let min_m = self.total_dropped_mem;
            self.mem_agg_index.retain(|_, &mut idx| idx >= min_m);
        }

        // Deep GC every 60s: reconcile dead PIDs against /proc and compact StringPool
        if now_ns.saturating_sub(self.last_deep_gc_ns) >= 60_000_000_000 {
            let dead_pids: Vec<(u32, u64)> = self
                .active_by_pid
                .iter()
                .filter(|(pid, _)| !Path::new(&format!("/proc/{pid}")).exists())
                .map(|(&pid, &id)| (pid, id))
                .collect();
            for (pid, id) in dead_pids {
                self.active_by_pid.remove(&pid);
                if let Some(p) = self.procs.get_mut(&id) {
                    if p.exit_ts_ns.is_none() {
                        p.exit_ts_ns = Some(now_ns);
                    }
                }
            }
            self.last_deep_gc_ns = now_ns;
        }

        let mut keep: HashSet<u64> = HashSet::new();
        for p in self.procs.values() {
            if p.exit_ts_ns.map(|e| e >= cutoff).unwrap_or(true) {
                keep.insert(p.proc_id);
            }
        }
        let seeds: Vec<u64> = keep.iter().copied().collect();
        for mut id in seeds {
            for _ in 0..32 {
                let parent = self.procs.get(&id).and_then(|p| p.parent_proc_id);
                match parent {
                    Some(pid) if keep.insert(pid) => id = pid,
                    _ => break,
                }
            }
        }
        if self.procs.len() > keep.len() + 64 {
            self.procs.retain(|id, _| keep.contains(id));
        }
        if self.procs.len() > self.max_procs {
            let drop_n = self.procs.len() - self.max_procs;
            let to_drop: Vec<u64> = self
                .procs
                .values()
                .filter(|p| p.exit_ts_ns.is_some())
                .take(drop_n)
                .map(|p| p.proc_id)
                .collect();
            for id in to_drop {
                self.procs.remove(&id);
            }
        }

        // Compact string pool when dead strings accumulate
        if self.pool.len() > (self.file_changes.len() + self.procs.len() + self.net_sessions.len() + 2048) * 2 {
            self.compact_string_pool();
        }
        // Release burst capacity after traffic spikes age out of the rolling window
        if self.file_changes.capacity() > self.file_changes.len().saturating_mul(2) + 4096 {
            self.file_changes.shrink_to_fit();
        }
        if self.agg_index.capacity() > self.agg_index.len().saturating_mul(2) + 4096 {
            self.agg_index.shrink_to_fit();
        }
    }

    pub fn approx_bytes(&self) -> usize {
        self.pool.approx_bytes()
            + self.procs.len() * std::mem::size_of::<InternalProc>()
            + self.file_changes.len() * std::mem::size_of::<InternalFileChange>()
            + self.net_sessions.len() * std::mem::size_of::<InternalNetSession>()
            + self.agg_index.len() * 48
            + self.active_by_pid.len() * 24
            + self.fork_parent_by_pid.len() * 32
            + self.active_net_by_sk.len() * 24
    }

    pub fn stats(&self, kernel: KernelStats) -> DaemonStats {
        let now_ns = boot_now_ns();
        let (rss_bytes, cpu_user_ms, cpu_sys_ms) = read_self_usage();
        let file_read_records = self.file_changes.iter().filter(|f| f.op == 8).count();
        DaemonStats {
            pid: std::process::id(),
            uptime_secs: (now_ns.saturating_sub(self.start_boot_ns)) as f64 / 1e9,
            window_secs: self.window_ns / 1_000_000_000,
            trace_reads: self.trace_reads,
            rss_bytes,
            cpu_user_ms,
            cpu_sys_ms,
            active_procs: self.active_by_pid.len(),
            retained_procs: self.procs.len(),
            file_change_records: self.file_changes.len(),
            file_read_records,
            raw_file_events_merged: self.raw_file_events_merged,
            filtered_lib_reads: self.filtered_lib_reads,
            net_session_records: self.net_sessions.len(),
            active_net_sessions: self.active_net_by_sk.len(),
            mem_event_records: self.mem_events.len(),
            approx_timeline_bytes: self.approx_bytes(),
            watched_logs: self.log_watcher.count(),
            kernel,
        }
    }

    pub fn build_snapshot(
        &mut self,
        window_secs: u64,
        prefix_filter: &str,
        kernel: KernelStats,
    ) -> SnapshotPayload {
        let now_ns = boot_now_ns();
        let req_window_ns = window_secs
            .saturating_mul(1_000_000_000)
            .min(self.window_ns);
        let window_start_ns = now_ns.saturating_sub(req_window_ns);
        self.evict(now_ns);

        let mut fcs = Vec::new();
        let mut fc_proc_ids = HashSet::new();
        for rec in &self.file_changes {
            if rec.last_ts_ns < window_start_ns {
                continue;
            }
            let path = self.pool.get(rec.path_id);
            let aux = self.pool.get(rec.aux_id);
            if !prefix_filter.is_empty()
                && !path.starts_with(prefix_filter)
                && !aux.starts_with(prefix_filter)
            {
                continue;
            }
            let comm = self
                .procs
                .get(&rec.proc_id)
                .map(|p| self.pool.get(p.comm_id).to_owned())
                .unwrap_or_default();
            fc_proc_ids.insert(rec.proc_id);
            fcs.push(FileChangeView {
                first_ts_ns: rec.first_ts_ns,
                last_ts_ns: rec.last_ts_ns,
                proc_id: rec.proc_id,
                pid: rec.pid,
                comm,
                uid: rec.uid,
                op: op_name(rec.op).to_owned(),
                path: path.to_owned(),
                aux_path: aux.to_owned(),
                count: rec.count,
                openat2: (rec.subflags & FLAG_OPENAT2) != 0,
            });
        }

        let mut net_views = Vec::new();
        let mut net_proc_ids = HashSet::new();
        for s in self.net_sessions.values() {
            if s.last_ts_ns < window_start_ns {
                continue;
            }
            if !prefix_filter.is_empty() {
                let dst = self.pool.get(s.dst_id);
                if !dst.starts_with(prefix_filter) {
                    continue;
                }
            }
            if let Some(pid_id) = s.proc_id {
                net_proc_ids.insert(pid_id);
            }
            let duration_ms = match (s.open_ts_ns, s.close_ts_ns) {
                (o, Some(c)) if c >= o => Some((c - o) as f64 / 1e6),
                _ => None,
            };
            net_views.push(NetSessionView {
                session_id: s.session_id,
                pid: s.pid,
                comm: self.pool.get(s.comm_id).to_owned(),
                proto: self.pool.get(s.proto_id).to_owned(),
                direction: self.pool.get(s.direction_id).to_owned(),
                state: self.pool.get(s.state_id).to_owned(),
                src: self.pool.get(s.src_id).to_owned(),
                dst: self.pool.get(s.dst_id).to_owned(),
                open_ts_ns: s.open_ts_ns,
                established_ts_ns: s.established_ts_ns,
                close_ts_ns: s.close_ts_ns,
                last_ts_ns: s.last_ts_ns,
                duration_ms,
                count: s.count,
            });
        }

        let mut mem_views = Vec::new();
        let mut mem_proc_ids = HashSet::new();
        for me in &self.mem_events {
            if me.last_ts_ns < window_start_ns {
                continue;
            }
            mem_proc_ids.insert(me.proc_id);
            mem_views.push(MemEventView {
                first_ts_ns: me.first_ts_ns,
                last_ts_ns: me.last_ts_ns,
                proc_id: me.proc_id,
                pid: me.pid,
                comm: self.pool.get(me.comm_id).to_owned(),
                kind: mem_kind_name(me.kind).to_owned(),
                detail: self.pool.get(me.detail_id).to_owned(),
                target_pid: me.target_pid,
                rwx: me.rwx,
                count: me.count,
            });
        }

        let mut keep_procs: HashSet<u64> = HashSet::new();
        for p in self.procs.values() {
            let in_time = p.exec_ts_ns.map(|t| t >= window_start_ns).unwrap_or(false)
                || p.exit_ts_ns.map(|t| t >= window_start_ns).unwrap_or(false)
                || (!p.from_proc_scan && p.birth_ts_ns >= window_start_ns);
            if prefix_filter.is_empty() {
                if (p.promoted && in_time)
                    || net_proc_ids.contains(&p.proc_id)
                    || mem_proc_ids.contains(&p.proc_id)
                {
                    keep_procs.insert(p.proc_id);
                }
            } else if fc_proc_ids.contains(&p.proc_id)
                || net_proc_ids.contains(&p.proc_id)
                || mem_proc_ids.contains(&p.proc_id)
            {
                keep_procs.insert(p.proc_id);
            }
        }
        let seeds: Vec<u64> = keep_procs.iter().copied().collect();
        for mut id in seeds {
            for _ in 0..32 {
                let parent = self.procs.get(&id).and_then(|p| p.parent_proc_id);
                match parent {
                    Some(pid) if keep_procs.insert(pid) => id = pid,
                    _ => break,
                }
            }
        }

        let mut procs = Vec::new();
        for p in self.procs.values() {
            if !keep_procs.contains(&p.proc_id) {
                continue;
            }
            procs.push(ProcView {
                proc_id: p.proc_id,
                pid: p.pid,
                parent_proc_id: p.parent_proc_id.filter(|pid| keep_procs.contains(pid)),
                ppid: p.ppid,
                uid: p.uid,
                comm: self.pool.get(p.comm_id).to_owned(),
                exec_path: self.pool.get(p.exec_path_id).to_owned(),
                cmdline: self.pool.get(p.cmdline_id).to_owned(),
                cgroup: self.pool.get(p.cgroup_id).to_owned(),
                cgroup_kind: self.pool.get(p.cgroup_kind_id).to_owned(),
                container_id: self.pool.get(p.container_id_id).to_owned(),
                birth_ts_ns: p.birth_ts_ns,
                exec_ts_ns: p.exec_ts_ns,
                exit_ts_ns: p.exit_ts_ns,
                file_op_count: p.file_op_count,
                net_op_count: p.net_op_count,
                from_proc_scan: p.from_proc_scan,
            });
        }

        let log_deltas = self.log_watcher.collect_deltas(now_ns, req_window_ns);
        let generated_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        SnapshotPayload {
            generated_unix_ms,
            boot_now_ns: now_ns,
            window_start_ns,
            window_secs: req_window_ns / 1_000_000_000,
            prefix_filter: prefix_filter.to_owned(),
            stats: self.stats(kernel),
            procs,
            file_changes: fcs,
            net_sessions: net_views,
            mem_events: mem_views,
            log_deltas,
        }
    }
}

fn mem_kind_name(k: u8) -> &'static str {
    match k {
        MEM_KIND_MEMFD => "memfd_create",
        MEM_KIND_MMAP_EXEC => "mmap_exec",
        MEM_KIND_MPROTECT_EXEC => "mprotect_exec",
        MEM_KIND_PTRACE => "ptrace",
        MEM_KIND_VM_WRITEV => "vm_writev",
        _ => "unknown",
    }
}

pub fn boot_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts);
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn cstr_bytes(buf: &[u8], hint_len: usize) -> String {
    let cap = hint_len.min(buf.len());
    let slice = if cap == 0 { &buf[..] } else { &buf[..cap] };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_proc_cgroup(pid: u32) -> Option<(String, String, String)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    Some(parse_cgroup_info(&raw))
}

fn extract_hex_id_after(s: &str, marker: &str) -> Option<String> {
    let idx = s.find(marker)?;
    let rest = &s[idx + marker.len()..];
    let hex_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if hex_len >= 12 {
        Some(rest[..12].to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_cgroup_info(raw: &str) -> (String, String, String) {
    let mut best = "";
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(hier) = parts.next() else { continue };
        let _ = parts.next();
        let Some(path) = parts.next() else { continue };
        let path = path.trim();
        if hier == "0" {
            best = path;
            break;
        }
        if best.is_empty() || (best == "/" && path != "/") {
            best = path;
        }
    }
    if best.is_empty() || best == "/" || best == "/init.scope" {
        return (best.to_owned(), "host".to_owned(), String::new());
    }
    let cid = extract_hex_id_after(best, "docker-")
        .or_else(|| extract_hex_id_after(best, "/docker/"))
        .or_else(|| extract_hex_id_after(best, "cri-containerd-"))
        .or_else(|| extract_hex_id_after(best, "containerd/"))
        .or_else(|| extract_hex_id_after(best, "libpod-"))
        .unwrap_or_default();
    let is_container = !cid.is_empty()
        || best.contains("kubepods")
        || best.contains("/lxc/")
        || best.contains("/machine.slice/")
        || best.contains("/docker/")
        || best.contains("/docker-")
        || best.contains("/containerd/")
        || best.contains("cri-containerd-");
    if is_container {
        return (best.to_owned(), "container".to_owned(), cid);
    }
    if best.contains("/system.slice/") || best.contains("/user.slice/") {
        return (best.to_owned(), "service".to_owned(), String::new());
    }
    (best.to_owned(), "host".to_owned(), String::new())
}

fn decode_argv_and_redact(raw: &[u8], truncated: bool) -> String {
    let mut args: Vec<String> = Vec::new();
    let mut start = 0usize;
    for (i, &b) in raw.iter().enumerate() {
        if b == 0 {
            if i > start {
                args.push(String::from_utf8_lossy(&raw[start..i]).into_owned());
            }
            start = i + 1;
        }
    }
    if start < raw.len() {
        args.push(String::from_utf8_lossy(&raw[start..]).into_owned());
    }
    if args.is_empty() {
        return String::new();
    }

    let mut mask_next = false;
    let mut out_parts: Vec<String> = Vec::with_capacity(args.len());
    for a in args {
        if mask_next {
            out_parts.push("***".to_owned());
            mask_next = false;
            continue;
        }
        let low = a.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "-p" | "--password"
                | "--passwd"
                | "--pass"
                | "--token"
                | "--secret"
                | "--api-key"
                | "--apikey"
                | "--access-key"
                | "--auth"
                | "--bearer"
        ) {
            out_parts.push(a);
            mask_next = true;
            continue;
        }
        let masked = redact_token_value(&a);
        if masked.contains(' ') || masked.contains('\t') {
            out_parts.push(format!("\"{masked}\""));
        } else {
            out_parts.push(masked);
        }
    }
    let mut joined = out_parts.join(" ");
    if truncated {
        joined.push_str(" ...");
    }
    if joined.len() > 512 {
        let mut end = 512;
        while !joined.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        joined.truncate(end);
        joined.push_str(" ...");
    }
    joined
}

fn redact_token_value(tok: &str) -> String {
    if let Some(eq) = tok.find('=') {
        let key_low = tok[..eq].to_ascii_lowercase();
        if key_low.contains("password")
            || key_low.contains("passwd")
            || key_low.contains("secret")
            || key_low.contains("token")
            || key_low.contains("apikey")
            || key_low.contains("api_key")
            || key_low.contains("api-key")
            || key_low.ends_with("pass")
            || key_low.ends_with("pwd")
        {
            return format!("{}=***", &tok[..eq]);
        }
    }
    if let Some(scheme_end) = tok.find("://") {
        let after = &tok[scheme_end + 3..];
        if let Some(at) = after.find('@') {
            let creds = &after[..at];
            if let Some(colon) = creds.find(':') {
                let prefix = &tok[..scheme_end + 3];
                let user = &creds[..colon];
                let host = &after[at..];
                return format!("{prefix}{user}:***{host}");
            }
        }
    }
    if let Some(pos) = tok.to_ascii_lowercase().find("bearer ") {
        let prefix = &tok[..pos + 7];
        return format!("{prefix}***");
    }
    tok.to_owned()
}

fn is_noisy_lib_read(path: &str) -> bool {
    path == "/etc/ld.so.cache"
        || path.starts_with("/usr/lib/")
        || path.starts_with("/lib/")
        || path.starts_with("/usr/lib64/")
        || path.starts_with("/lib64/")
        || path.starts_with("/usr/share/locale/")
        || path.starts_with("/usr/share/zoneinfo/")
        || path.ends_with(".so")
        || path.contains(".so.")
}

fn proto_name(proto: u16) -> &'static str {
    match proto {
        IPPROTO_TCP => "tcp",
        IPPROTO_UDP => "udp",
        132 => "sctp",
        262 => "mptcp",
        _ => "inet",
    }
}

fn fmt_endpoint(family: u16, addr: &[u8; 16], port: u16) -> String {
    match family {
        AF_INET => {
            let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            format!("{ip}:{port}")
        }
        AF_INET6 => {
            // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
            if addr[0..10] == [0; 10] && addr[10] == 0xff && addr[11] == 0xff {
                let ip = Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15]);
                format!("{ip}:{port}")
            } else {
                let ip = Ipv6Addr::from(*addr);
                format!("[{ip}]:{port}")
            }
        }
        _ => format!("unknown:{port}"),
    }
}

fn classify_op(kind: u8, subflags: u8) -> u8 {
    match kind {
        EVENT_OPEN_WRITE => {
            if (subflags & FLAG_TRUNC) != 0 {
                3
            } else if (subflags & FLAG_APPEND) != 0 {
                4
            } else if (subflags & FLAG_CREAT) != 0 {
                1
            } else {
                2
            }
        }
        EVENT_OPEN_READ => 8,
        EVENT_UNLINK => {
            if (subflags & FLAG_RMDIR) != 0 {
                6
            } else {
                5
            }
        }
        EVENT_RENAME => 7,
        _ => 0,
    }
}

fn op_name(op: u8) -> &'static str {
    match op {
        1 => "create",
        2 => "open_write",
        3 => "truncate",
        4 => "append",
        5 => "unlink",
        6 => "rmdir",
        7 => "rename",
        8 => "read",
        _ => "unknown",
    }
}

fn read_proc_uid(pid: u32) -> Option<u32> {
    let s = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

fn read_self_usage() -> (u64, u64, u64) {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let rss_bytes = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map(|pages| pages.saturating_mul(page_size))
        .unwrap_or(0);
    let (u_ticks, s_ticks) = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let end = s.rfind(')')?;
            let cols: Vec<&str> = s[end + 2..].split_whitespace().collect();
            let ut = cols.get(11)?.parse::<u64>().ok()?;
            let st = cols.get(12)?.parse::<u64>().ok()?;
            Some((ut, st))
        })
        .unwrap_or((0, 0));
    let u_ms = u_ticks.saturating_mul(1000) / clk_tck;
    let s_ms = s_ticks.saturating_mul(1000) / clk_tck;
    (rss_bytes, u_ms, s_ms)
}
