use serde::Serialize;
use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct CheckItem {
    pub name: &'static str,
    pub status: &'static str, // "pass" | "warn" | "fail"
    pub value: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub checks: Vec<CheckItem>,
}

pub struct DoctorConfig {
    pub ebpf_path: String,
    pub socket_path: String,
    pub http_addr: Option<String>,
    pub persist_dir: Option<String>,
}

const KEY_TRACEPOINTS: &[(&str, &str)] = &[
    ("sched", "sched_process_fork"),
    ("syscalls", "sys_enter_execve"),
    ("syscalls", "sys_enter_execveat"),
    ("sched", "sched_process_exec"),
    ("sched", "sched_process_exit"),
    ("syscalls", "sys_enter_open"),
    ("syscalls", "sys_enter_openat"),
    ("syscalls", "sys_enter_openat2"),
    ("syscalls", "sys_enter_unlink"),
    ("syscalls", "sys_enter_unlinkat"),
    ("syscalls", "sys_enter_rmdir"),
    ("syscalls", "sys_enter_rename"),
    ("syscalls", "sys_enter_renameat"),
    ("syscalls", "sys_enter_renameat2"),
    ("sock", "inet_sock_set_state"),
    ("syscalls", "sys_enter_connect"),
    ("syscalls", "sys_enter_memfd_create"),
    ("syscalls", "sys_enter_mmap"),
    ("syscalls", "sys_enter_mprotect"),
    ("syscalls", "sys_enter_ptrace"),
    ("syscalls", "sys_enter_process_vm_writev"),
];

pub fn run_doctor(cfg: &DoctorConfig) -> DoctorReport {
    let mut checks = Vec::new();
    checks.push(check_kernel());
    checks.push(check_btf());
    checks.push(check_tracefs());
    checks.push(check_privileges());
    checks.push(check_memlock());
    checks.push(check_ebpf_object(&cfg.ebpf_path));
    checks.push(check_unix_socket(&cfg.socket_path));
    if let Some(addr) = cfg.http_addr.as_deref() {
        checks.push(check_http_addr(addr));
    }
    if let Some(dir) = cfg.persist_dir.as_deref() {
        checks.push(check_persist_dir(dir));
    }

    let passed = checks.iter().filter(|c| c.status == "pass").count();
    let warned = checks.iter().filter(|c| c.status == "warn").count();
    let failed = checks.iter().filter(|c| c.status == "fail").count();
    DoctorReport {
        ok: failed == 0,
        passed,
        warned,
        failed,
        checks,
    }
}

pub fn print_doctor_text(report: &DoctorReport) {
    for c in &report.checks {
        let tag = match c.status {
            "pass" => "PASS",
            "warn" => "WARN",
            _ => "FAIL",
        };
        println!("[{tag}] {:18} | {} | {}", c.name, c.value, c.detail);
    }
    println!(
        "summary: pass={} warn={} fail={} ok={}",
        report.passed, report.warned, report.failed, report.ok
    );
}

fn parse_kernel_major_minor(rel: &str) -> Option<(u32, u32)> {
    let mut it = rel.split(['.', '-', '+']);
    let major: u32 = it.next()?.parse().ok()?;
    let minor: u32 = it.next()?.parse().ok()?;
    Some((major, minor))
}

fn check_kernel() -> CheckItem {
    let Ok(raw) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return CheckItem {
            name: "kernel_version",
            status: "warn",
            value: "unknown".to_owned(),
            detail: "cannot read /proc/sys/kernel/osrelease".to_owned(),
        };
    };
    let rel = raw.trim().to_owned();
    match parse_kernel_major_minor(&rel) {
        Some((maj, min)) if maj > 5 || (maj == 5 && min >= 15) => CheckItem {
            name: "kernel_version",
            status: "pass",
            value: rel,
            detail: "RingBuf and modern tracepoints supported".to_owned(),
        },
        Some((maj, min)) if maj == 5 && min >= 8 => CheckItem {
            name: "kernel_version",
            status: "warn",
            value: rel,
            detail: "RingBuf supported, Linux 5.15+ recommended".to_owned(),
        },
        Some(_) => CheckItem {
            name: "kernel_version",
            status: "fail",
            value: rel,
            detail: "Linux 5.8+ required for eBPF RingBuf".to_owned(),
        },
        None => CheckItem {
            name: "kernel_version",
            status: "warn",
            value: rel,
            detail: "unable to parse kernel version".to_owned(),
        },
    }
}

fn check_btf() -> CheckItem {
    let p = Path::new("/sys/kernel/btf/vmlinux");
    match fs::metadata(p) {
        Ok(m) if m.len() > 0 => CheckItem {
            name: "btf_vmlinux",
            status: "pass",
            value: format!("{} B", m.len()),
            detail: "/sys/kernel/btf/vmlinux present".to_owned(),
        },
        _ => CheckItem {
            name: "btf_vmlinux",
            status: "warn",
            value: "missing".to_owned(),
            detail: "CO-RE BTF missing; tracepoint offsets must match running kernel".to_owned(),
        },
    }
}

fn check_tracefs() -> CheckItem {
    let candidates = [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ];
    let Some(base) = candidates.iter().find(|p| Path::new(p).is_dir()) else {
        return CheckItem {
            name: "tracefs",
            status: "fail",
            value: "missing".to_owned(),
            detail: "mount tracefs at /sys/kernel/tracing".to_owned(),
        };
    };
    let mut missing = Vec::new();
    for (cat, name) in KEY_TRACEPOINTS {
        let p = Path::new(base).join(cat).join(name);
        if !p.is_dir() {
            missing.push(format!("{cat}/{name}"));
        }
    }
    if missing.is_empty() {
        CheckItem {
            name: "tracefs",
            status: "pass",
            value: format!("{base} ({}/{})", KEY_TRACEPOINTS.len(), KEY_TRACEPOINTS.len()),
            detail: "all key tracepoints available".to_owned(),
        }
    } else {
        CheckItem {
            name: "tracefs",
            status: "fail",
            value: format!("{base} ({} missing)", missing.len()),
            detail: format!("missing: {}", missing.join(", ")),
        }
    }
}

fn check_privileges() -> CheckItem {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return CheckItem {
            name: "privileges",
            status: "pass",
            value: "euid=0".to_owned(),
            detail: "running as root".to_owned(),
        };
    }
    let cap_eff = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("CapEff:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        })
        .unwrap_or(0);
    let has_cap_sys_admin = (cap_eff & (1u64 << 21)) != 0;
    let has_cap_bpf = (cap_eff & (1u64 << 39)) != 0;
    let has_cap_perfmon = (cap_eff & (1u64 << 38)) != 0;
    if has_cap_sys_admin || (has_cap_bpf && has_cap_perfmon) {
        CheckItem {
            name: "privileges",
            status: "pass",
            value: format!("euid={euid} cap_eff=0x{cap_eff:x}"),
            detail: "sufficient eBPF capabilities present".to_owned(),
        }
    } else {
        CheckItem {
            name: "privileges",
            status: "fail",
            value: format!("euid={euid} cap_eff=0x{cap_eff:x}"),
            detail: "requires root or CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN)".to_owned(),
        }
    }
}

fn check_memlock() -> CheckItem {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
    if rc != 0 {
        return CheckItem {
            name: "rlimit_memlock",
            status: "warn",
            value: "unknown".to_owned(),
            detail: "getrlimit(RLIMIT_MEMLOCK) failed".to_owned(),
        };
    }
    let fmt = |v: libc::rlim_t| {
        if v == libc::RLIM_INFINITY {
            "unlimited".to_owned()
        } else {
            format!("{} MB", v / (1024 * 1024))
        }
    };
    let is_root = unsafe { libc::geteuid() } == 0;
    let min_ok = lim.rlim_cur == libc::RLIM_INFINITY || lim.rlim_cur >= 16 * 1024 * 1024;
    let can_raise = is_root || lim.rlim_max == libc::RLIM_INFINITY || lim.rlim_max >= 16 * 1024 * 1024;
    CheckItem {
        name: "rlimit_memlock",
        status: if min_ok || can_raise { "pass" } else { "warn" },
        value: format!("soft={} hard={}", fmt(lim.rlim_cur), fmt(lim.rlim_max)),
        detail: if min_ok {
            "sufficient for 4 MB RingBuf and maps".to_owned()
        } else if can_raise {
            "daemon raises memlock limit at startup".to_owned()
        } else {
            "below 16 MB; set LimitMEMLOCK=infinity in systemd unit".to_owned()
        },
    }
}

fn check_ebpf_object(path: &str) -> CheckItem {
    let p = Path::new(path);
    let Ok(meta) = fs::metadata(p) else {
        return CheckItem {
            name: "ebpf_object",
            status: "fail",
            value: path.to_owned(),
            detail: "file not found".to_owned(),
        };
    };
    if !meta.is_file() {
        return CheckItem {
            name: "ebpf_object",
            status: "fail",
            value: path.to_owned(),
            detail: "path is not a regular file".to_owned(),
        };
    }
    let mut magic = [0u8; 4];
    let ok = fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok();
    if ok && magic == [0x7f, b'E', b'L', b'F'] {
        CheckItem {
            name: "ebpf_object",
            status: "pass",
            value: format!("{} ({} B)", path, meta.len()),
            detail: "valid ELF object".to_owned(),
        }
    } else {
        CheckItem {
            name: "ebpf_object",
            status: "fail",
            value: path.to_owned(),
            detail: "unreadable or invalid ELF header".to_owned(),
        }
    }
}

fn check_unix_socket(sock: &str) -> CheckItem {
    let p = Path::new(sock);
    if p.exists() {
        if UnixStream::connect(p).is_ok() {
            return CheckItem {
                name: "unix_socket",
                status: "warn",
                value: sock.to_owned(),
                detail: "socket active; another daemon instance may already be running".to_owned(),
            };
        }
        return CheckItem {
            name: "unix_socket",
            status: "warn",
            value: sock.to_owned(),
            detail: "stale socket file present; daemon will replace it on start".to_owned(),
        };
    }
    let parent = match p.parent() {
        Some(par) if !par.as_os_str().is_empty() => par,
        _ => Path::new("."),
    };
    if parent.is_dir() && is_dir_writable(parent) {
        CheckItem {
            name: "unix_socket",
            status: "pass",
            value: sock.to_owned(),
            detail: format!("parent {} is writable", parent.display()),
        }
    } else {
        CheckItem {
            name: "unix_socket",
            status: "fail",
            value: sock.to_owned(),
            detail: format!("parent {} missing or not writable", parent.display()),
        }
    }
}

fn check_http_addr(addr: &str) -> CheckItem {
    match TcpListener::bind(addr) {
        Ok(l) => {
            drop(l);
            CheckItem {
                name: "http_listen",
                status: "pass",
                value: addr.to_owned(),
                detail: "address available to bind".to_owned(),
            }
        }
        Err(e) => CheckItem {
            name: "http_listen",
            status: "warn",
            value: addr.to_owned(),
            detail: format!("bind probe failed: {e}"),
        },
    }
}

fn check_persist_dir(dir: &str) -> CheckItem {
    let p = Path::new(dir);
    let check_path = if p.exists() {
        p
    } else {
        let mut cur = p;
        while let Some(par) = cur.parent() {
            if par.exists() {
                cur = par;
                break;
            }
            cur = par;
        }
        cur
    };
    if !is_dir_writable(check_path) {
        return CheckItem {
            name: "persist_dir",
            status: "fail",
            value: dir.to_owned(),
            detail: format!("{} is not writable", check_path.display()),
        };
    }
    let free_mb = free_disk_mb(check_path);
    match free_mb {
        Some(mb) if mb >= 256 => CheckItem {
            name: "persist_dir",
            status: "pass",
            value: format!("{dir} ({mb} MB free)"),
            detail: "writable with sufficient disk space".to_owned(),
        },
        Some(mb) => CheckItem {
            name: "persist_dir",
            status: "warn",
            value: format!("{dir} ({mb} MB free)"),
            detail: "low free disk space (< 256 MB)".to_owned(),
        },
        None => CheckItem {
            name: "persist_dir",
            status: "pass",
            value: dir.to_owned(),
            detail: "directory writable".to_owned(),
        },
    }
}

fn is_dir_writable(path: &Path) -> bool {
    let Ok(cs) = CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cs.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

fn free_disk_mb(path: &Path) -> Option<u64> {
    let cs = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cs.as_ptr(), &mut vfs) };
    if rc != 0 {
        return None;
    }
    Some((vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64) / (1024 * 1024))
}
