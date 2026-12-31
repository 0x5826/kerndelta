#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_boot_ns, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
    EbpfContext,
};
use kerndelta_common::{
    NetMeta, RawEvent, AF_INET, AF_INET6, AF_UNIX, AT_REMOVEDIR, CFG_COUNT, CFG_SELF_TGID,
    CFG_TRACE_READS, EVENT_EXEC, EVENT_EXIT, EVENT_FORK, EVENT_MEM_EXEC, EVENT_NET_CONNECT,
    EVENT_NET_STATE, EVENT_OPEN_READ, EVENT_OPEN_WRITE, EVENT_RENAME, EVENT_UNLINK, FLAG_APPEND,
    FLAG_ARGV_TRUNC, FLAG_CREAT, FLAG_OPENAT2, FLAG_RMDIR, FLAG_TRUNC, MAP_ANONYMOUS, MAX_PATH,
    MEM_KIND_MEMFD, MEM_KIND_MMAP_EXEC, MEM_KIND_MPROTECT_EXEC, MEM_KIND_PTRACE, MEM_KIND_VM_WRITEV,
    NET_META_LEN, O_ACCMODE, O_APPEND, O_CREAT, O_DIRECTORY, O_PATH, O_RDWR, O_TRUNC, O_WRONLY,
    PROT_EXEC, STAT_COUNT, STAT_FILTERED_PSEUDOFS, STAT_FILTERED_READONLY, STAT_FILTERED_SELF,
    STAT_KERNEL_SEEN, STAT_MEM_SUBMITTED, STAT_NET_SUBMITTED, STAT_RINGBUF_DROPPED,
    STAT_RINGBUF_SUBMITTED, TCP_CLOSE, TCP_CLOSE_WAIT, TCP_ESTABLISHED, TCP_FIN_WAIT1, TCP_LISTEN,
    TCP_SYN_SENT,
};

const ARGV_BUF_CAP: usize = 512;
const ARGV_ARG_MAX: usize = 96;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArgvScratch {
    pub len: u16,
    pub truncated: u8,
    pub _pad: u8,
    pub buf: [u8; ARGV_BUF_CAP],
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

#[map]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_COUNT, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT, 0);

#[map]
static PENDING_ARGV: LruHashMap<u64, ArgvScratch> = LruHashMap::with_max_entries(1024, 0);

#[map]
static ARGV_SCRATCH: PerCpuArray<ArgvScratch> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn inc_stat(idx: u32) {
    if let Some(ptr) = STATS.get_ptr_mut(idx) {
        unsafe {
            *ptr += 1;
        }
    }
}

#[inline(always)]
fn is_self(tgid: u32) -> bool {
    if let Some(self_pid) = CONFIG.get(CFG_SELF_TGID) {
        *self_pid != 0 && *self_pid == tgid
    } else {
        false
    }
}

#[inline(always)]
fn trace_reads_enabled() -> bool {
    match CONFIG.get(CFG_TRACE_READS) {
        Some(v) => *v != 0,
        None => true,
    }
}

#[inline(always)]
fn is_pseudo_fs(buf: &[u8; MAX_PATH], len: usize) -> bool {
    if len >= 6
        && buf[0] == b'/'
        && buf[1] == b'p'
        && buf[2] == b'r'
        && buf[3] == b'o'
        && buf[4] == b'c'
        && buf[5] == b'/'
    {
        return true;
    }
    if len >= 5
        && buf[0] == b'/'
        && buf[1] == b's'
        && buf[2] == b'y'
        && buf[3] == b's'
        && buf[4] == b'/'
    {
        return true;
    }
    if len >= 5
        && buf[0] == b'/'
        && buf[1] == b'd'
        && buf[2] == b'e'
        && buf[3] == b'v'
        && buf[4] == b'/'
    {
        return true;
    }
    false
}

#[inline(always)]
fn is_write_open(flags: u64) -> bool {
    let acc = flags & O_ACCMODE;
    acc == O_WRONLY || acc == O_RDWR || (flags & (O_CREAT | O_TRUNC)) != 0
}

#[inline(always)]
fn is_ignorable_open(flags: u64) -> bool {
    if (flags & O_PATH) != 0 {
        return true;
    }
    if (flags & O_DIRECTORY) != 0 && (flags & O_CREAT) == 0 {
        return true;
    }
    false
}

#[inline(always)]
fn open_subflags(flags: u64, is_openat2: bool) -> u8 {
    let mut s = 0u8;
    if (flags & O_CREAT) != 0 {
        s |= FLAG_CREAT;
    }
    if (flags & O_TRUNC) != 0 {
        s |= FLAG_TRUNC;
    }
    if (flags & O_APPEND) != 0 {
        s |= FLAG_APPEND;
    }
    if is_openat2 {
        s |= FLAG_OPENAT2;
    }
    s
}

#[inline(always)]
fn fill_common(ev: &mut RawEvent, kind: u8, tgid: u32, pid: u32) {
    ev.ts_ns = unsafe { bpf_ktime_get_boot_ns() };
    ev.tgid = tgid;
    ev.pid = pid;
    ev.ppid = 0;
    ev.child_pid = 0;
    ev.uid = (bpf_get_current_uid_gid() & 0xffff_ffff) as u32;
    ev.dfd = -100;
    ev.dfd2 = -100;
    ev.kind = kind;
    ev.subflags = 0;
    ev.path_len = 0;
    ev.aux_len = 0;
    ev._pad = 0;
    ev._pad2 = 0;
    if let Ok(c) = bpf_get_current_comm() {
        ev.comm = c;
    } else {
        ev.comm = [0; 16];
    }
}

#[inline(always)]
fn emit_open(dfd: i64, fname_ptr: u64, flags: u64, is_openat2: bool) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    if fname_ptr == 0 || is_ignorable_open(flags) {
        inc_stat(STAT_FILTERED_READONLY);
        return 0;
    }

    let is_write = is_write_open(flags);
    if !is_write && !trace_reads_enabled() {
        inc_stat(STAT_FILTERED_READONLY);
        return 0;
    }

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let kind = if is_write {
        EVENT_OPEN_WRITE
    } else {
        EVENT_OPEN_READ
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, kind, tgid, pid);
        ev.dfd = dfd as i32;
        ev.subflags = open_subflags(flags, is_openat2);
        match bpf_probe_read_user_str_bytes(fname_ptr as *const u8, &mut ev.path) {
            Ok(s) => {
                let len = s.len();
                ev.path_len = len as u16;
                len == 0 || is_pseudo_fs(&ev.path, len)
            }
            Err(_) => true,
        }
    };
    if discard {
        entry.discard(0);
        inc_stat(STAT_FILTERED_PSEUDOFS);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sched_process_fork(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }

    let child_pid: i32 = match unsafe { ctx.read_at(44) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let parent_pid: i32 = match unsafe { ctx.read_at(24) } {
        Ok(v) => v,
        Err(_) => pid as i32,
    };
    let child_comm: [u8; 16] = unsafe { ctx.read_at(28).unwrap_or([0; 16]) };

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_FORK, tgid, pid);
        ev.ppid = parent_pid as u32;
        ev.child_pid = child_pid as u32;
        ev.comm = child_comm;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[inline(always)]
fn capture_pending_argv(argv_ptr: u64) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if is_self(tgid) || argv_ptr == 0 {
        return;
    }
    let Some(scratch_ptr) = ARGV_SCRATCH.get_ptr_mut(0) else {
        return;
    };

    unsafe {
        let scratch = &mut *scratch_ptr;
        scratch.len = 0;
        scratch.truncated = 0;
        scratch._pad = 0;
        let mut pos: usize = 0;
        let arr = argv_ptr as *const u64;

        // No inner byte-copy loop: write NUL-terminated args straight into scratch.buf[off..].
        // Masking off = pos & 0xff guarantees off + 96 <= 351 < 512 for the eBPF verifier.
        for i in 0..12usize {
            let arg_p: u64 = match bpf_probe_read_user(arr.add(i)) {
                Ok(v) => v,
                Err(_) => break,
            };
            if arg_p == 0 {
                break;
            }
            if pos >= MAX_PATH {
                scratch.truncated = 1;
                break;
            }
            let off = pos & 0xff;
            let dst = scratch.buf.as_mut_ptr().add(off);
            let n = aya_ebpf::helpers::generated::bpf_probe_read_user_str(
                dst as *mut aya_ebpf::cty::c_void,
                ARGV_ARG_MAX as u32,
                arg_p as *const aya_ebpf::cty::c_void,
            );
            if n <= 0 {
                break;
            }
            let n_usize = n as usize;
            if n_usize >= ARGV_ARG_MAX {
                scratch.truncated = 1;
            }
            pos = (pos + n_usize).min(ARGV_BUF_CAP);
        }
        if pos > MAX_PATH {
            scratch.truncated = 1;
            scratch.len = MAX_PATH as u16;
        } else {
            scratch.len = pos as u16;
        }
        let _ = PENDING_ARGV.insert(&pid_tgid, scratch, 0);
    }
}

// syscalls/sys_enter_execve: filename:16, argv:24, envp:32
#[tracepoint]
pub fn tp_sys_enter_execve(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let argv_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    capture_pending_argv(argv_ptr);
    0
}

// syscalls/sys_enter_execveat: fd:16, filename:24, argv:32, envp:40, flags:48
#[tracepoint]
pub fn tp_sys_enter_execveat(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let argv_ptr: u64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    capture_pending_argv(argv_ptr);
    0
}

#[tracepoint]
pub fn tp_sched_process_exec(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }

    let data_loc: u32 = match unsafe { ctx.read_at(8) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let str_off = (data_loc & 0xffff) as usize;
    let old_pid: i32 = unsafe { ctx.read_at(16).unwrap_or(0) };

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        let _ = PENDING_ARGV.remove(&pid_tgid);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_EXEC, tgid, pid);
        ev.ppid = old_pid as u32;
        let ptr = (ctx.as_ptr() as *const u8).add(str_off);
        if let Ok(s) = bpf_probe_read_kernel_str_bytes(ptr, &mut ev.path) {
            ev.path_len = s.len() as u16;
        }
        if let Some(pending) = PENDING_ARGV.get(&pid_tgid) {
            let plen = (pending.len as usize).min(MAX_PATH);
            ev.aux_len = plen as u16;
            if pending.truncated != 0 {
                ev.subflags |= FLAG_ARGV_TRUNC;
            }
            let _ = aya_ebpf::helpers::generated::bpf_probe_read_kernel(
                ev.aux.as_mut_ptr() as *mut aya_ebpf::cty::c_void,
                MAX_PATH as u32,
                pending.buf.as_ptr() as *const aya_ebpf::cty::c_void,
            );
            let _ = PENDING_ARGV.remove(&pid_tgid);
        }
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sched_process_exit(_ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if pid != tgid {
        return 0;
    }
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_EXIT, tgid, pid);
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sys_enter_open(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let fname_ptr: u64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let flags: u64 = unsafe { ctx.read_at::<i64>(24).unwrap_or(0) } as u64;
    emit_open(-100, fname_ptr, flags, false)
}

#[tracepoint]
pub fn tp_sys_enter_openat(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let dfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let fname_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let flags: u64 = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) } as u64;
    emit_open(dfd, fname_ptr, flags, false)
}

#[tracepoint]
pub fn tp_sys_enter_openat2(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let dfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let fname_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let how_ptr: u64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    if how_ptr == 0 {
        return 0;
    }
    let flags: u64 = match unsafe { bpf_probe_read_user(how_ptr as *const u64) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    emit_open(dfd, fname_ptr, flags, true)
}

#[tracepoint]
pub fn tp_sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }

    let dfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let pathname_ptr: u64 = match unsafe { ctx.read_at(24) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if pathname_ptr == 0 {
        return 0;
    }
    let flag: u64 = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) } as u64;

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_UNLINK, tgid, pid);
        ev.dfd = dfd as i32;
        if (flag & AT_REMOVEDIR) != 0 {
            ev.subflags = FLAG_RMDIR;
        }
        match bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) {
            Ok(s) => {
                let len = s.len();
                ev.path_len = len as u16;
                len == 0 || is_pseudo_fs(&ev.path, len)
            }
            Err(_) => true,
        }
    };
    if discard {
        entry.discard(0);
        inc_stat(STAT_FILTERED_PSEUDOFS);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sys_enter_unlink(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let pathname_ptr: u64 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if pathname_ptr == 0 {
        return 0;
    }
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_UNLINK, tgid, pid);
        match bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) {
            Ok(s) => {
                let len = s.len();
                ev.path_len = len as u16;
                len == 0 || is_pseudo_fs(&ev.path, len)
            }
            Err(_) => true,
        }
    };
    if discard {
        entry.discard(0);
        inc_stat(STAT_FILTERED_PSEUDOFS);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sys_enter_rmdir(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let pathname_ptr: u64 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if pathname_ptr == 0 {
        return 0;
    }
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_UNLINK, tgid, pid);
        ev.subflags = FLAG_RMDIR;
        match bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) {
            Ok(s) => {
                let len = s.len();
                ev.path_len = len as u16;
                len == 0 || is_pseudo_fs(&ev.path, len)
            }
            Err(_) => true,
        }
    };
    if discard {
        entry.discard(0);
        inc_stat(STAT_FILTERED_PSEUDOFS);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[inline(always)]
fn emit_rename(olddfd: i64, oldname_ptr: u64, newdfd: i64, newname_ptr: u64) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    if oldname_ptr == 0 && newname_ptr == 0 {
        return 0;
    }
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_RENAME, tgid, pid);
        ev.dfd = olddfd as i32;
        ev.dfd2 = newdfd as i32;
        let old_pseudo = if oldname_ptr != 0 {
            match bpf_probe_read_user_str_bytes(oldname_ptr as *const u8, &mut ev.path) {
                Ok(s) => {
                    let len = s.len();
                    ev.path_len = len as u16;
                    is_pseudo_fs(&ev.path, len)
                }
                Err(_) => true,
            }
        } else {
            true
        };
        let new_pseudo = if newname_ptr != 0 {
            match bpf_probe_read_user_str_bytes(newname_ptr as *const u8, &mut ev.aux) {
                Ok(s) => {
                    let len = s.len();
                    ev.aux_len = len as u16;
                    is_pseudo_fs(&ev.aux, len)
                }
                Err(_) => true,
            }
        } else {
            true
        };
        old_pseudo && new_pseudo
    };
    if discard {
        entry.discard(0);
        inc_stat(STAT_FILTERED_PSEUDOFS);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    0
}

#[tracepoint]
pub fn tp_sys_enter_rename(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let oldname_ptr: u64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let newname_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    emit_rename(-100, oldname_ptr, -100, newname_ptr)
}

#[tracepoint]
pub fn tp_sys_enter_renameat(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let olddfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let oldname_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let newdfd: i64 = unsafe { ctx.read_at(32).unwrap_or(-100) };
    let newname_ptr: u64 = unsafe { ctx.read_at(40).unwrap_or(0) };
    emit_rename(olddfd, oldname_ptr, newdfd, newname_ptr)
}

#[tracepoint]
pub fn tp_sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let olddfd: i64 = unsafe { ctx.read_at(16).unwrap_or(-100) };
    let oldname_ptr: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let newdfd: i64 = unsafe { ctx.read_at(32).unwrap_or(-100) };
    let newname_ptr: u64 = unsafe { ctx.read_at(40).unwrap_or(0) };
    emit_rename(olddfd, oldname_ptr, newdfd, newname_ptr)
}

// sock/inet_sock_set_state offsets (verified on Debian 13 Linux 6.12.122):
// skaddr:8(u64), oldstate:16(i32), newstate:20(i32), sport:24(u16), dport:26(u16),
// family:28(u16), protocol:30(u16), saddr:32([u8;4]), daddr:36([u8;4]),
// saddr_v6:40([u8;16]), daddr_v6:56([u8;16])
#[tracepoint]
pub fn tp_inet_sock_set_state(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let newstate: i32 = match unsafe { ctx.read_at(20) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let ns = newstate as u8;
    // Track key lifecycle transitions only
    if ns != TCP_ESTABLISHED
        && ns != TCP_SYN_SENT
        && ns != TCP_LISTEN
        && ns != TCP_FIN_WAIT1
        && ns != TCP_CLOSE_WAIT
        && ns != TCP_CLOSE
    {
        return 0;
    }

    let oldstate: i32 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let family: u16 = unsafe { ctx.read_at(28).unwrap_or(0) };
    if family != AF_INET && family != AF_INET6 {
        return 0;
    }
    let skaddr: u64 = unsafe { ctx.read_at(8).unwrap_or(0) };
    let sport: u16 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let dport: u16 = unsafe { ctx.read_at(26).unwrap_or(0) };
    let proto: u16 = unsafe { ctx.read_at(30).unwrap_or(0) };

    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_NET_STATE, tgid, pid);
        let mut saddr = [0u8; 16];
        let mut daddr = [0u8; 16];
        if family == AF_INET {
            let s4: [u8; 4] = ctx.read_at(32).unwrap_or([0; 4]);
            let d4: [u8; 4] = ctx.read_at(36).unwrap_or([0; 4]);
            saddr[0..4].copy_from_slice(&s4);
            daddr[0..4].copy_from_slice(&d4);
        } else {
            saddr = ctx.read_at(40).unwrap_or([0; 16]);
            daddr = ctx.read_at(56).unwrap_or([0; 16]);
        }
        let meta = NetMeta {
            skaddr,
            family,
            proto,
            sport,
            dport,
            oldstate: oldstate as u8,
            newstate: ns,
            _pad: 0,
            saddr,
            daddr,
        };
        meta.encode(&mut ev.path);
        ev.path_len = NET_META_LEN as u16;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_NET_SUBMITTED);
    0
}

// syscalls/sys_enter_connect offsets:
// fd:16(i64), uservaddr:24(u64), addrlen:32(i64)
#[tracepoint]
pub fn tp_sys_enter_connect(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }

    let fd: i64 = unsafe { ctx.read_at(16).unwrap_or(-1) };
    let uaddr: u64 = match unsafe { ctx.read_at(24) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let addrlen: i64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    if uaddr == 0 || addrlen < 2 {
        return 0;
    }

    let family: u16 = match unsafe { bpf_probe_read_user(uaddr as *const u16) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if family != AF_INET && family != AF_INET6 && family != AF_UNIX {
        return 0;
    }

    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    let discard = unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_NET_CONNECT, tgid, pid);
        ev.dfd = fd as i32;
        let mut saddr = [0u8; 16];
        let mut daddr = [0u8; 16];
        let mut dport = 0u16;
        let mut ok = true;

        if family == AF_INET && addrlen >= 8 {
            let port_be: u16 = bpf_probe_read_user((uaddr + 2) as *const u16).unwrap_or(0);
            dport = u16::from_be(port_be);
            let d4: [u8; 4] = bpf_probe_read_user((uaddr + 4) as *const [u8; 4]).unwrap_or([0; 4]);
            daddr[0..4].copy_from_slice(&d4);
        } else if family == AF_INET6 && addrlen >= 24 {
            let port_be: u16 = bpf_probe_read_user((uaddr + 2) as *const u16).unwrap_or(0);
            dport = u16::from_be(port_be);
            daddr = bpf_probe_read_user((uaddr + 8) as *const [u8; 16]).unwrap_or([0; 16]);
        } else if family == AF_UNIX && addrlen > 2 {
            // Read unix socket path into ev.aux (skip abstract socket leading NUL)
            match bpf_probe_read_user_str_bytes((uaddr + 2) as *const u8, &mut ev.aux) {
                Ok(s) => {
                    let len = s.len();
                    ev.aux_len = len as u16;
                    if len == 0 {
                        ok = false;
                    }
                }
                Err(_) => ok = false,
            }
        } else {
            ok = false;
        }
        let _ = &mut saddr;
        let meta = NetMeta {
            skaddr: 0,
            family,
            proto: 0,
            sport: 0,
            dport,
            oldstate: 0,
            newstate: 0,
            _pad: 0,
            saddr,
            daddr,
        };
        meta.encode(&mut ev.path);
        ev.path_len = NET_META_LEN as u16;
        !ok
    };
    if discard {
        entry.discard(0);
        return 0;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_NET_SUBMITTED);
    0
}

// syscalls/sys_enter_memfd_create: uname:16(ptr), flags:24(u64)
#[tracepoint]
pub fn tp_sys_enter_memfd_create(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let uname_ptr: u64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let flags: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_MEM_EXEC, tgid, pid);
        ev.subflags = MEM_KIND_MEMFD;
        ev.dfd = flags as i32;
        if uname_ptr != 0 {
            if let Ok(s) = bpf_probe_read_user_str_bytes(uname_ptr as *const u8, &mut ev.path) {
                ev.path_len = s.len() as u16;
            }
        }
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_MEM_SUBMITTED);
    0
}

// syscalls/sys_enter_mmap: addr:16, len:24, prot:32, flags:40, fd:48, off:56
#[tracepoint]
pub fn tp_sys_enter_mmap(ctx: TracePointContext) -> u32 {
    let prot: u64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    let flags: u64 = unsafe { ctx.read_at(40).unwrap_or(0) };
    // Fast kernel-side filter: only anonymous executable mappings
    if (prot & PROT_EXEC) == 0 || (flags & MAP_ANONYMOUS) == 0 {
        return 0;
    }
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let addr: u64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let len: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_MEM_EXEC, tgid, pid);
        ev.subflags = MEM_KIND_MMAP_EXEC;
        ev.dfd = prot as i32;
        ev.dfd2 = flags as i32;
        ev.path[0..8].copy_from_slice(&addr.to_ne_bytes());
        ev.path[8..16].copy_from_slice(&len.to_ne_bytes());
        ev.path_len = 16;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_MEM_SUBMITTED);
    0
}

// syscalls/sys_enter_mprotect: start:16, len:24, prot:32
#[tracepoint]
pub fn tp_sys_enter_mprotect(ctx: TracePointContext) -> u32 {
    let prot: u64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    if (prot & PROT_EXEC) == 0 {
        return 0;
    }
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let start: u64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let len: u64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_MEM_EXEC, tgid, pid);
        ev.subflags = MEM_KIND_MPROTECT_EXEC;
        ev.dfd = prot as i32;
        ev.path[0..8].copy_from_slice(&start.to_ne_bytes());
        ev.path[8..16].copy_from_slice(&len.to_ne_bytes());
        ev.path_len = 16;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_MEM_SUBMITTED);
    0
}

// syscalls/sys_enter_ptrace: request:16, pid:24, addr:32
#[tracepoint]
pub fn tp_sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let req: i64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let target_pid: i64 = unsafe { ctx.read_at(24).unwrap_or(0) };
    let addr: u64 = unsafe { ctx.read_at(32).unwrap_or(0) };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_MEM_EXEC, tgid, pid);
        ev.subflags = MEM_KIND_PTRACE;
        ev.dfd = req as i32;
        ev.child_pid = target_pid as u32;
        ev.path[0..8].copy_from_slice(&addr.to_ne_bytes());
        ev.path_len = 8;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_MEM_SUBMITTED);
    0
}

// syscalls/sys_enter_process_vm_writev: pid:16, riovcnt:48
#[tracepoint]
pub fn tp_sys_enter_process_vm_writev(ctx: TracePointContext) -> u32 {
    inc_stat(STAT_KERNEL_SEEN);
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xffff_ffff) as u32;
    if is_self(tgid) {
        inc_stat(STAT_FILTERED_SELF);
        return 0;
    }
    let target_pid: i64 = unsafe { ctx.read_at(16).unwrap_or(0) };
    let riovcnt: u64 = unsafe { ctx.read_at(48).unwrap_or(0) };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        inc_stat(STAT_RINGBUF_DROPPED);
        return 0;
    };
    unsafe {
        let ev = &mut *entry.as_mut_ptr();
        fill_common(ev, EVENT_MEM_EXEC, tgid, pid);
        ev.subflags = MEM_KIND_VM_WRITEV;
        ev.child_pid = target_pid as u32;
        ev.dfd = riovcnt as i32;
    }
    entry.submit(0);
    inc_stat(STAT_RINGBUF_SUBMITTED);
    inc_stat(STAT_MEM_SUBMITTED);
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
