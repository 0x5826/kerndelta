#![no_std]

pub const MAX_PATH: usize = 224;
pub const COMM_LEN: usize = 16;

// Event kinds
pub const EVENT_FORK: u8 = 1;
pub const EVENT_EXEC: u8 = 2;
pub const EVENT_EXIT: u8 = 3;
pub const EVENT_OPEN_WRITE: u8 = 4;
pub const EVENT_UNLINK: u8 = 5;
pub const EVENT_RENAME: u8 = 6;
pub const EVENT_OPEN_READ: u8 = 7;
pub const EVENT_NET_STATE: u8 = 8;
pub const EVENT_NET_CONNECT: u8 = 9;
pub const EVENT_MEM_EXEC: u8 = 10;

// Memory / fileless execution subkinds (stored in RawEvent.subflags for EVENT_MEM_EXEC)
pub const MEM_KIND_MEMFD: u8 = 1;
pub const MEM_KIND_MMAP_EXEC: u8 = 2;
pub const MEM_KIND_MPROTECT_EXEC: u8 = 3;
pub const MEM_KIND_PTRACE: u8 = 4;
pub const MEM_KIND_VM_WRITEV: u8 = 5;

// Linux mmap/mprotect constants
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;
pub const MAP_ANONYMOUS: u64 = 0x20;

// Event subflags
pub const FLAG_CREAT: u8 = 1 << 0;
pub const FLAG_TRUNC: u8 = 1 << 1;
pub const FLAG_APPEND: u8 = 1 << 2;
pub const FLAG_RMDIR: u8 = 1 << 3;
pub const FLAG_OPENAT2: u8 = 1 << 4;
pub const FLAG_ARGV_TRUNC: u8 = 1 << 5;

// Linux open flags (x86_64/arm64 common)
pub const O_ACCMODE: u64 = 0o3;
pub const O_WRONLY: u64 = 0o1;
pub const O_RDWR: u64 = 0o2;
pub const O_CREAT: u64 = 0o100;
pub const O_TRUNC: u64 = 0o1000;
pub const O_APPEND: u64 = 0o2000;
pub const O_DIRECTORY: u64 = 0o200000;
pub const O_PATH: u64 = 0o10000000;
pub const AT_REMOVEDIR: u64 = 0x200;

// Socket constants
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_TCP: u16 = 6;
pub const IPPROTO_UDP: u16 = 17;

// TCP states from Linux include/net/tcp_states.h
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_SYN_SENT: u8 = 2;
pub const TCP_SYN_RECV: u8 = 3;
pub const TCP_FIN_WAIT1: u8 = 4;
pub const TCP_FIN_WAIT2: u8 = 5;
pub const TCP_TIME_WAIT: u8 = 6;
pub const TCP_CLOSE: u8 = 7;
pub const TCP_CLOSE_WAIT: u8 = 8;
pub const TCP_LAST_ACK: u8 = 9;
pub const TCP_LISTEN: u8 = 10;
pub const TCP_CLOSING: u8 = 11;

// Kernel CONFIG array indices
pub const CFG_SELF_TGID: u32 = 0;
pub const CFG_TRACE_READS: u32 = 1;
pub const CFG_COUNT: u32 = 4;

// Kernel per-CPU stats indices
pub const STAT_KERNEL_SEEN: u32 = 0;
pub const STAT_FILTERED_SELF: u32 = 1;
pub const STAT_FILTERED_READONLY: u32 = 2;
pub const STAT_FILTERED_PSEUDOFS: u32 = 3;
pub const STAT_RINGBUF_SUBMITTED: u32 = 4;
pub const STAT_RINGBUF_DROPPED: u32 = 5;
pub const STAT_NET_SUBMITTED: u32 = 6;
pub const STAT_MEM_SUBMITTED: u32 = 7;
pub const STAT_COUNT: u32 = 8;

/// Fixed-size zero-copy ring buffer event shared between eBPF and userspace.
/// Exact size: 512 bytes (8-byte aligned, no implicit padding).
/// For EVENT_NET_STATE and EVENT_NET_CONNECT, `path[0..52]` stores encoded NetMeta bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub ts_ns: u64,
    pub tgid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub child_pid: u32,
    pub uid: u32,
    pub dfd: i32,
    pub dfd2: i32,
    pub kind: u8,
    pub subflags: u8,
    pub path_len: u16,
    pub aux_len: u16,
    pub _pad: u16,
    pub _pad2: u32,
    pub comm: [u8; COMM_LEN],
    pub path: [u8; MAX_PATH],
    pub aux: [u8; MAX_PATH],
}

impl RawEvent {
    pub const fn zeroed() -> Self {
        Self {
            ts_ns: 0,
            tgid: 0,
            pid: 0,
            ppid: 0,
            child_pid: 0,
            uid: 0,
            dfd: -100,
            dfd2: -100,
            kind: 0,
            subflags: 0,
            path_len: 0,
            aux_len: 0,
            _pad: 0,
            _pad2: 0,
            comm: [0; COMM_LEN],
            path: [0; MAX_PATH],
            aux: [0; MAX_PATH],
        }
    }
}

/// Compact 52-byte network metadata encoded inside RawEvent.path[0..52].
pub const NET_META_LEN: usize = 52;

#[derive(Clone, Copy)]
pub struct NetMeta {
    pub skaddr: u64,   // 0..8
    pub family: u16,   // 8..10
    pub proto: u16,    // 10..12
    pub sport: u16,    // 12..14 (host order)
    pub dport: u16,    // 14..16 (host order)
    pub oldstate: u8,  // 16
    pub newstate: u8,  // 17
    pub _pad: u16,     // 18..20
    pub saddr: [u8; 16], // 20..36 (IPv4 in first 4 bytes)
    pub daddr: [u8; 16], // 36..52 (IPv4 in first 4 bytes)
}

impl NetMeta {
    pub fn encode(&self, out: &mut [u8; MAX_PATH]) {
        let sk = self.skaddr.to_ne_bytes();
        out[0..8].copy_from_slice(&sk);
        out[8..10].copy_from_slice(&self.family.to_ne_bytes());
        out[10..12].copy_from_slice(&self.proto.to_ne_bytes());
        out[12..14].copy_from_slice(&self.sport.to_ne_bytes());
        out[14..16].copy_from_slice(&self.dport.to_ne_bytes());
        out[16] = self.oldstate;
        out[17] = self.newstate;
        out[18] = 0;
        out[19] = 0;
        out[20..36].copy_from_slice(&self.saddr);
        out[36..52].copy_from_slice(&self.daddr);
    }

    pub fn decode(src: &[u8; MAX_PATH]) -> Self {
        Self {
            skaddr: u64::from_ne_bytes([
                src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
            ]),
            family: u16::from_ne_bytes([src[8], src[9]]),
            proto: u16::from_ne_bytes([src[10], src[11]]),
            sport: u16::from_ne_bytes([src[12], src[13]]),
            dport: u16::from_ne_bytes([src[14], src[15]]),
            oldstate: src[16],
            newstate: src[17],
            _pad: 0,
            saddr: [
                src[20], src[21], src[22], src[23], src[24], src[25], src[26], src[27], src[28],
                src[29], src[30], src[31], src[32], src[33], src[34], src[35],
            ],
            daddr: [
                src[36], src[37], src[38], src[39], src[40], src[41], src[42], src[43], src[44],
                src[45], src[46], src[47], src[48], src[49], src[50], src[51],
            ],
        }
    }
}
