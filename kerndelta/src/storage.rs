use crate::timeline::{
    FileChangeView, LogDeltaView, MemEventView, NetSessionView, ProcView, SnapshotPayload,
};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub dir: PathBuf,
    pub warm_retain_secs: u64,
    pub cold_retain_secs: u64,
    pub max_disk_bytes: u64,
}

impl StorageConfig {
    pub fn new(dir: String, warm_retain_secs: u64, cold_retain_secs: u64, max_disk_mb: u64) -> Self {
        Self {
            dir: PathBuf::from(dir),
            warm_retain_secs,
            cold_retain_secs,
            max_disk_bytes: max_disk_mb.saturating_mul(1024 * 1024),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub tier: String, // "warm" or "cold"
    pub file: String,
    pub start_unix_ms: u64,
    pub end_unix_ms: u64,
    pub procs: usize,
    pub write_records: usize,
    pub read_records: usize,
    pub net_records: usize,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SegmentData {
    pub start_unix_ms: u64,
    pub end_unix_ms: u64,
    pub boot_ref_ns: u64,
    pub procs: Vec<ProcView>,
    pub file_changes: Vec<FileChangeView>,
    pub net_sessions: Vec<NetSessionView>,
    #[serde(default)]
    pub mem_events: Vec<MemEventView>,
    pub log_deltas: Vec<LogDeltaView>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageStats {
    pub enabled: bool,
    pub dir: String,
    pub warm_retain_secs: u64,
    pub cold_retain_secs: u64,
    pub max_disk_bytes: u64,
    pub warm_segments: usize,
    pub warm_bytes: u64,
    pub cold_segments: usize,
    pub cold_bytes: u64,
    pub checkpoint_bytes: u64,
    pub total_bytes: u64,
    pub oldest_unix_ms: Option<u64>,
    pub newest_unix_ms: Option<u64>,
    pub last_flush_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct SegmentDataRef<'a> {
    start_unix_ms: u64,
    end_unix_ms: u64,
    boot_ref_ns: u64,
    procs: Vec<&'a ProcView>,
    file_changes: Vec<&'a FileChangeView>,
    net_sessions: Vec<&'a NetSessionView>,
    mem_events: Vec<&'a MemEventView>,
    log_deltas: &'a [LogDeltaView],
}

pub struct TieredStorage {
    pub cfg: StorageConfig,
    last_seg_end_ms: u64,
    last_flush_unix_ms: Option<u64>,
    warm_metas: Vec<SegmentMeta>,
    cold_metas: Vec<SegmentMeta>,
}

impl TieredStorage {
    pub fn open(cfg: StorageConfig) -> Result<Self, String> {
        fs::create_dir_all(cfg.dir.join("warm")).map_err(|e| format!("create warm dir: {e}"))?;
        fs::create_dir_all(cfg.dir.join("cold")).map_err(|e| format!("create cold dir: {e}"))?;
        let now_ms = unix_now_ms();
        let warm_metas = scan_tier(&cfg.dir, "warm");
        let cold_metas = scan_tier(&cfg.dir, "cold");
        Ok(Self {
            cfg,
            last_seg_end_ms: now_ms,
            last_flush_unix_ms: None,
            warm_metas,
            cold_metas,
        })
    }

    fn checkpoint_path(&self) -> PathBuf {
        self.cfg.dir.join("hot_checkpoint.json.gz")
    }

    pub fn load_checkpoint(&self, max_age_secs: u64) -> Option<SnapshotPayload> {
        let p = self.checkpoint_path();
        if !p.exists() {
            return None;
        }
        let f = File::open(&p).ok()?;
        let dec = GzDecoder::new(BufReader::new(f));
        let snap: SnapshotPayload = serde_json::from_reader(dec).ok()?;
        let age_ms = unix_now_ms().saturating_sub(snap.generated_unix_ms);
        if age_ms > max_age_secs.saturating_mul(1000) {
            return None;
        }
        Some(snap)
    }

    pub fn write_checkpoint(&mut self, snap: &SnapshotPayload) -> Result<(), String> {
        let dest = self.checkpoint_path();
        let tmp = self.cfg.dir.join("hot_checkpoint.json.gz.tmp");
        write_gz_json(&tmp, snap)?;
        fs::rename(&tmp, &dest).map_err(|e| format!("rename checkpoint: {e}"))?;
        self.last_flush_unix_ms = Some(snap.generated_unix_ms);
        Ok(())
    }

    pub fn seal_warm_segment(&mut self, snap: &SnapshotPayload) -> Result<Option<SegmentMeta>, String> {
        let end_ms = snap.generated_unix_ms;
        let start_ms = self.last_seg_end_ms.min(end_ms);
        if end_ms <= start_ms {
            return Ok(None);
        }
        let start_ns = unix_ms_to_boot_ns(snap, start_ms);
        let end_ns = snap.boot_now_ns;

        let mut fcs: Vec<&FileChangeView> = Vec::new();
        let mut fc_procs = HashSet::new();
        let mut write_records = 0usize;
        let mut read_records = 0usize;
        for fc in &snap.file_changes {
            if fc.last_ts_ns >= start_ns && fc.first_ts_ns <= end_ns {
                if fc.op == "read" {
                    read_records += 1;
                } else {
                    write_records += 1;
                }
                fc_procs.insert(fc.proc_id);
                fcs.push(fc);
            }
        }

        let mut nets: Vec<&NetSessionView> = Vec::new();
        let mut net_pids = HashSet::new();
        for ns in &snap.net_sessions {
            if ns.last_ts_ns >= start_ns && ns.open_ts_ns <= end_ns {
                if ns.pid > 0 {
                    net_pids.insert(ns.pid);
                }
                nets.push(ns);
            }
        }

        let mut keep_procs = HashSet::new();
        for p in &snap.procs {
            let active_in_seg = p.exec_ts_ns.map(|t| t >= start_ns).unwrap_or(false)
                || p.exit_ts_ns.map(|t| t >= start_ns).unwrap_or(false)
                || (!p.from_proc_scan && p.birth_ts_ns >= start_ns)
                || fc_procs.contains(&p.proc_id)
                || net_pids.contains(&p.pid);
            if active_in_seg {
                keep_procs.insert(p.proc_id);
            }
        }
        let by_id: BTreeMap<u64, Option<u64>> = snap
            .procs
            .iter()
            .map(|p| (p.proc_id, p.parent_proc_id))
            .collect();
        let seeds: Vec<u64> = keep_procs.iter().copied().collect();
        for mut id in seeds {
            for _ in 0..24 {
                if let Some(Some(parent)) = by_id.get(&id).copied() {
                    if keep_procs.insert(parent) {
                        id = parent;
                        continue;
                    }
                }
                break;
            }
        }
        let procs: Vec<&ProcView> = snap
            .procs
            .iter()
            .filter(|p| keep_procs.contains(&p.proc_id))
            .collect();

        if procs.is_empty() && fcs.is_empty() && nets.is_empty() {
            self.last_seg_end_ms = end_ms;
            return Ok(None);
        }

        let seg_name = format!("seg_{start_ms}_{end_ms}.json.gz");
        let meta_name = format!("seg_{start_ms}_{end_ms}.meta.json");
        let warm_dir = self.cfg.dir.join("warm");
        let tmp_path = warm_dir.join(format!("{seg_name}.tmp"));
        let final_path = warm_dir.join(&seg_name);

        let mem_events: Vec<&MemEventView> = snap
            .mem_events
            .iter()
            .filter(|m| m.last_ts_ns >= start_ns && m.first_ts_ns <= end_ns)
            .collect();
        let procs_count = procs.len();
        let net_records = nets.len();
        let seg_data = SegmentDataRef {
            start_unix_ms: start_ms,
            end_unix_ms: end_ms,
            boot_ref_ns: snap.boot_now_ns,
            procs,
            file_changes: fcs,
            net_sessions: nets,
            mem_events,
            log_deltas: &snap.log_deltas,
        };
        write_gz_json(&tmp_path, &seg_data)?;
        fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename warm seg: {e}"))?;
        let size_bytes = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);

        let meta = SegmentMeta {
            tier: "warm".to_owned(),
            file: seg_name,
            start_unix_ms: start_ms,
            end_unix_ms: end_ms,
            procs: procs_count,
            write_records,
            read_records,
            net_records,
            size_bytes,
        };
        let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("meta json: {e}"))?;
        write_atomic_bytes(&warm_dir.join(meta_name), &meta_json)?;
        self.warm_metas.push(meta.clone());
        self.warm_metas.sort_by_key(|m| m.start_unix_ms);
        self.last_seg_end_ms = end_ms;
        self.last_flush_unix_ms = Some(end_ms);
        Ok(Some(meta))
    }

    pub fn maintain(&mut self) {
        let now_ms = unix_now_ms();
        let warm_cutoff = now_ms.saturating_sub(self.cfg.warm_retain_secs.saturating_mul(1000));
        let cold_cutoff = now_ms.saturating_sub(self.cfg.cold_retain_secs.saturating_mul(1000));

        // 1. Compact warm segments older than warm_retain into cold (strip read records)
        let to_compact: Vec<SegmentMeta> = self
            .warm_metas
            .iter()
            .filter(|wm| wm.end_unix_ms < warm_cutoff)
            .cloned()
            .collect();
        for wm in to_compact {
            let _ = self.compact_warm_to_cold(&wm);
        }

        // 2. Evict cold segments older than cold_retain
        let to_evict: Vec<String> = self
            .cold_metas
            .iter()
            .filter(|cm| cm.end_unix_ms < cold_cutoff)
            .map(|cm| cm.file.clone())
            .collect();
        for file in to_evict {
            self.remove_segment("cold", &file);
        }

        // 3. Enforce hard max disk usage (delete oldest cold first, then oldest warm)
        let mut total = self.total_disk_bytes();
        if total > self.cfg.max_disk_bytes {
            let drop_colds: Vec<(String, u64)> = self
                .cold_metas
                .iter()
                .map(|m| (m.file.clone(), m.size_bytes))
                .collect();
            for (file, sz) in drop_colds {
                if total <= self.cfg.max_disk_bytes {
                    break;
                }
                self.remove_segment("cold", &file);
                total = total.saturating_sub(sz);
            }
        }
        if total > self.cfg.max_disk_bytes {
            let drop_warms: Vec<(String, u64)> = self
                .warm_metas
                .iter()
                .map(|m| (m.file.clone(), m.size_bytes))
                .collect();
            for (file, sz) in drop_warms {
                if total <= self.cfg.max_disk_bytes {
                    break;
                }
                self.remove_segment("warm", &file);
                total = total.saturating_sub(sz);
            }
        }
    }

    fn compact_warm_to_cold(&mut self, wm: &SegmentMeta) -> Result<(), String> {
        let wp = self.cfg.dir.join("warm").join(&wm.file);
        let f = File::open(&wp).map_err(|e| format!("open warm seg: {e}"))?;
        let mut seg: SegmentData = serde_json::from_reader(GzDecoder::new(BufReader::new(f)))
            .map_err(|e| format!("decode warm seg: {e}"))?;
        // Strip routine read records for cold tier (~90% smaller)
        seg.file_changes.retain(|fc| fc.op != "read");
        let write_records = seg.file_changes.len();

        let cold_name = wm.file.replace("seg_", "cold_");
        let cold_meta_name = cold_name.replace(".json.gz", ".meta.json");
        let cold_dir = self.cfg.dir.join("cold");
        let tmp_path = cold_dir.join(format!("{cold_name}.tmp"));
        let final_path = cold_dir.join(&cold_name);
        write_gz_json(&tmp_path, &seg)?;
        fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename cold seg: {e}"))?;
        let size_bytes = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);

        let cm = SegmentMeta {
            tier: "cold".to_owned(),
            file: cold_name,
            start_unix_ms: seg.start_unix_ms,
            end_unix_ms: seg.end_unix_ms,
            procs: seg.procs.len(),
            write_records,
            read_records: 0,
            net_records: seg.net_sessions.len(),
            size_bytes,
        };
        let mj = serde_json::to_vec(&cm).map_err(|e| format!("cold meta json: {e}"))?;
        write_atomic_bytes(&cold_dir.join(cold_meta_name), &mj)?;
        self.cold_metas.push(cm);
        self.cold_metas.sort_by_key(|m| m.start_unix_ms);
        self.remove_segment("warm", &wm.file);
        Ok(())
    }

    fn remove_segment(&mut self, tier: &str, file_name: &str) {
        let dir = self.cfg.dir.join(tier);
        let _ = fs::remove_file(dir.join(file_name));
        let meta_name = file_name.replace(".json.gz", ".meta.json");
        let _ = fs::remove_file(dir.join(meta_name));
        if tier == "warm" {
            self.warm_metas.retain(|m| m.file != file_name);
        } else {
            self.cold_metas.retain(|m| m.file != file_name);
        }
    }

    fn total_disk_bytes(&self) -> u64 {
        let cp = fs::metadata(self.checkpoint_path())
            .map(|m| m.len())
            .unwrap_or(0);
        let w: u64 = self.warm_metas.iter().map(|m| m.size_bytes).sum();
        let c: u64 = self.cold_metas.iter().map(|m| m.size_bytes).sum();
        cp + w + c
    }

    pub fn stats(&self) -> StorageStats {
        let warm_bytes: u64 = self.warm_metas.iter().map(|m| m.size_bytes).sum();
        let cold_bytes: u64 = self.cold_metas.iter().map(|m| m.size_bytes).sum();
        let checkpoint_bytes = fs::metadata(self.checkpoint_path())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut oldest: Option<u64> = None;
        let mut newest: Option<u64> = None;
        for m in self.warm_metas.iter().chain(self.cold_metas.iter()) {
            oldest = Some(oldest.map_or(m.start_unix_ms, |x| x.min(m.start_unix_ms)));
            newest = Some(newest.map_or(m.end_unix_ms, |x| x.max(m.end_unix_ms)));
        }
        StorageStats {
            enabled: true,
            dir: self.cfg.dir.to_string_lossy().into_owned(),
            warm_retain_secs: self.cfg.warm_retain_secs,
            cold_retain_secs: self.cfg.cold_retain_secs,
            max_disk_bytes: self.cfg.max_disk_bytes,
            warm_segments: self.warm_metas.len(),
            warm_bytes,
            cold_segments: self.cold_metas.len(),
            cold_bytes,
            checkpoint_bytes,
            total_bytes: warm_bytes + cold_bytes + checkpoint_bytes,
            oldest_unix_ms: oldest,
            newest_unix_ms: newest,
            last_flush_unix_ms: self.last_flush_unix_ms,
        }
    }

    /// Merge hot snapshot with overlapping warm/cold segments for queries longer than hot window.
    pub fn merge_range(&self, hot: SnapshotPayload, range_secs: u64) -> SnapshotPayload {
        if range_secs <= hot.stats.window_secs {
            return hot;
        }
        let end_ms = hot.generated_unix_ms;
        let start_ms = end_ms.saturating_sub(range_secs.saturating_mul(1000));
        let mut candidates: Vec<(&str, SegmentMeta)> = Vec::new();
        for m in &self.cold_metas {
            if m.end_unix_ms >= start_ms && m.start_unix_ms <= end_ms {
                candidates.push(("cold", m.clone()));
            }
        }
        for m in &self.warm_metas {
            if m.end_unix_ms >= start_ms && m.start_unix_ms <= end_ms {
                candidates.push(("warm", m.clone()));
            }
        }
        if candidates.is_empty() {
            return hot;
        }

        let mut proc_map: BTreeMap<(u32, u64), ProcView> = hot
            .procs
            .into_iter()
            .map(|p| ((p.pid, p.birth_ts_ns / 1_000_000), p))
            .collect();
        let mut fc_seen: HashSet<(u32, String, String, u64)> = hot
            .file_changes
            .iter()
            .map(|f| (f.pid, f.op.clone(), f.path.clone(), f.first_ts_ns / 1_000_000_000))
            .collect();
        let mut fcs = hot.file_changes;
        let mut net_seen: HashSet<(u32, String, String, u64)> = hot
            .net_sessions
            .iter()
            .map(|n| (n.pid, n.src.clone(), n.dst.clone(), n.open_ts_ns / 1_000_000_000))
            .collect();
        let mut nets = hot.net_sessions;

        // Read matching compressed segments oldest-first (cap total loaded segments for safety)
        candidates.sort_by_key(|(_, m)| m.start_unix_ms);
        for (tier, meta) in candidates.into_iter().take(288) {
            let p = self.cfg.dir.join(tier).join(&meta.file);
            let Ok(f) = File::open(&p) else { continue };
            let Ok(seg) = serde_json::from_reader::<_, SegmentData>(GzDecoder::new(BufReader::new(f))) else {
                continue;
            };
            for pv in seg.procs {
                proc_map.entry((pv.pid, pv.birth_ts_ns / 1_000_000)).or_insert(pv);
            }
            for fc in seg.file_changes {
                let k = (fc.pid, fc.op.clone(), fc.path.clone(), fc.first_ts_ns / 1_000_000_000);
                if fc_seen.insert(k) {
                    fcs.push(fc);
                }
            }
            for ns in seg.net_sessions {
                let k = (ns.pid, ns.src.clone(), ns.dst.clone(), ns.open_ts_ns / 1_000_000_000);
                if net_seen.insert(k) {
                    nets.push(ns);
                }
            }
        }

        fcs.sort_by_key(|f| f.first_ts_ns);
        nets.sort_by_key(|n| n.open_ts_ns);
        let procs: Vec<ProcView> = proc_map.into_values().collect();
        let win_ns = range_secs.saturating_mul(1_000_000_000);

        SnapshotPayload {
            generated_unix_ms: hot.generated_unix_ms,
            boot_now_ns: hot.boot_now_ns,
            window_start_ns: hot.boot_now_ns.saturating_sub(win_ns),
            window_secs: range_secs,
            prefix_filter: hot.prefix_filter,
            stats: hot.stats,
            procs,
            file_changes: fcs,
            net_sessions: nets,
            mem_events: hot.mem_events,
            log_deltas: hot.log_deltas,
        }
    }
}

pub fn disabled_storage_stats() -> StorageStats {
    StorageStats {
        enabled: false,
        dir: String::new(),
        warm_retain_secs: 0,
        cold_retain_secs: 0,
        max_disk_bytes: 0,
        warm_segments: 0,
        warm_bytes: 0,
        cold_segments: 0,
        cold_bytes: 0,
        checkpoint_bytes: 0,
        total_bytes: 0,
        oldest_unix_ms: None,
        newest_unix_ms: None,
        last_flush_unix_ms: None,
    }
}

fn scan_tier(base: &Path, tier: &str) -> Vec<SegmentMeta> {
    let dir = base.join(tier);
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.ends_with(".meta.json"))
            .unwrap_or(false)
        {
            if let Ok(bytes) = fs::read(&p) {
                if let Ok(meta) = serde_json::from_slice::<SegmentMeta>(&bytes) {
                    out.push(meta);
                }
            }
        }
    }
    out.sort_by_key(|m| m.start_unix_ms);
    out
}

fn write_atomic_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    Ok(())
}

fn write_gz_json<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    let f = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let mut enc = GzEncoder::new(BufWriter::new(f), Compression::fast());
    if let Err(e) = serde_json::to_writer(&mut enc, val) {
        let _ = fs::remove_file(path);
        return Err(format!("encode json: {e}"));
    }
    let mut bw = match enc.finish() {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(path);
            return Err(format!("finish gz: {e}"));
        }
    };
    if let Err(e) = bw.flush() {
        let _ = fs::remove_file(path);
        return Err(format!("flush gz: {e}"));
    }
    Ok(())
}

pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn unix_ms_to_boot_ns(snap: &SnapshotPayload, target_unix_ms: u64) -> u64 {
    let delta_ms = snap.generated_unix_ms.saturating_sub(target_unix_ms);
    snap.boot_now_ns.saturating_sub(delta_ms.saturating_mul(1_000_000))
}
