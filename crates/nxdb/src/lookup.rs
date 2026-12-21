// =============================================================================
// File: crates/nxdb/src/lookup.rs
// Purpose: NXDB-61, lookup-native execution (plan sections 2.12 / NXDB-61). A model folder written by
//          `model::import_gguf` keeps lookup tables (token embeddings, per-layer embeddings; Engram and memory-layer
//          value tables have the same shape) in `rows.nxdbp` and every MoE expert as its own segment. This module
//          reads them BY KEY the way a runtime needs them:
//            - a verified-chunk cache: every 64 KiB chunk is hashed once (SHA-256 against the manifest) before it
//              enters a byte-capped, thread-safe, single-flight cache with use-count admission (the policy of
//              cache.rs), so a repeated row or a neighbour in the same chunk is a copy, not a re-hash (the
//              "56 us verified read vs < 1 us unchecked map" gap of the plan);
//            - an optional hot-row cache (rows are 0.3-10 KB, chunks 64 KiB): rows of chunks the chunk cache would
//              not keep are kept as rows, so scattered hot tokens do not pin 64 KiB each;
//            - a batch API: all rows of a token list are returned reading each distinct chunk once (sorted by
//              position, bounded windows, optional verify threads);
//            - a prefetcher: a helper thread with a bounded queue that warms the chunks of the next layer's keys
//              (known from the tokens before the layer runs); cancellable, joined on drop;
//            - MoE expert reads by (layer, role, expert) through the per-expert segments: only the chosen top-k are
//              read and verified, with bytes-read accounting against the whole tensor;
//            - placement: `rows.nxdbp` (and layer partitions) may live in another directory, so another drive.
// Inputs:  a `Model` (schema already strict-checked) and its folder; placement directories (operator); token ids and
//          expert ids (UNTRUSTED: they come from a prompt / router output); partition files (UNTRUSTED bytes).
// Outputs: owned row / expert bytes; counters; no files are written.
// Trust boundary: row keys, expert ids, batch sizes and cache sizes are checked before any I/O; partition bytes are
//          never returned or cached before their chunk matched the manifest hash.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): the only way bytes enter either cache is `PartitionReader::read_range` of
//     whole chunks, which verifies the chunk's SHA-256; a chunk that fails is returned as an error and never kept.
//     A relocated partition must carry this model's `model_format` and `source_sha256` attributes and the schema's
//     segment length, or it is refused (a different model's rows cannot be swapped in by mistake). Residual risk:
//     the attributes are not signed per partition (TODO(security): record partition roots in model.nxdbp).
//   - Bounds (CWE-20, CWE-190, CWE-125): row offset = row * row_bytes and every range end use checked arithmetic;
//     rows and experts are range-checked before reading; row size, batch rows, batch bytes, cache bytes, top-k,
//     queue length and reader count all have hard caps (CWE-400, CWE-770).
//   - Paths (CWE-22): partition names come from the model.rs allow-list pattern and are joined to an operator
//     directory; no schema text is used as a path.
//   - Availability: caches recover from a poisoned lock; an in-flight guard wakes waiters when a loader panics or
//     fails (CWE-833); the prefetcher drops jobs when its queue is full (never blocks the runtime) and is joined on
//     drop.
// Dependencies: model.rs (schema), partition.rs (verified reads); std only. No new crate.
// =============================================================================

use crate::model::{valid_part, Model, Schema, TensorRec, MODEL_FORMAT};
use crate::partition::PartitionReader;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Most rows one `read_rows` / `warm_rows` call accepts (a runtime's batch is a prompt; larger work is split).
pub const MAX_BATCH_ROWS: usize = 1 << 16;
/// Most output bytes of one `read_rows` call (256 MiB).
pub const MAX_BATCH_BYTES: u64 = 256 << 20;
/// Largest row accepted at open (a row bigger than this is not a lookup row).
pub const MAX_ROW_BYTES: u64 = 16 << 20;
/// Largest total cache size accepted (16 GiB each).
pub const MAX_CACHE_BYTES: usize = 16 << 30;
/// Most experts one `read_experts` call accepts.
pub const MAX_TOP_K: usize = 256;
/// Most bytes one `read_experts` call returns (1 GiB).
pub const MAX_EXPERT_BYTES: u64 = 1 << 30;
/// Most verify threads of a batch.
pub const MAX_THREADS: usize = 8;
/// Longest prefetch queue.
pub const MAX_QUEUE: usize = 64;
/// Distinct chunks a batch holds at once (64 x 64 KiB = 4 MiB): bounded memory however large the batch.
const WINDOW_CHUNKS: usize = 64;
/// Idle partition readers kept per file.
const MAX_READERS: usize = 8;
/// Bookkeeping bytes charged per cache entry on top of its data.
const ENTRY_OVERHEAD: usize = 96;
/// Highest per-key use count (as in cache.rs).
const FREQ_MAX: u8 = 15;
/// Use counters per cache (one byte each, hashed): 4 Mi counters = 4 MiB.
const FREQ_SLOTS: usize = 1 << 22;

type Res<T> = Result<T, String>;
/// A verified chunk and what the cache did with it.
type Loaded = (Arc<Vec<u8>>, Outcome);
/// A chunk index with its [`Loaded`] value.
type IndexedChunk = (u64, Arc<Vec<u8>>, Outcome);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // SECURITY: a poisoned lock is recovered; the guarded state is counters and maps that stay valid between
    // statements, so one panicking thread cannot take the whole runtime down (CWE-833).
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ----------------------------------------------------------------------------
// Byte cache: byte-capped LRU, single flight, use-count admission
// ----------------------------------------------------------------------------

/// Counters of one cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteCacheStats {
    pub hits: u64,
    pub misses: u64,
    /// Callers that waited for another thread's load of the same key.
    pub waits: u64,
    pub evictions: u64,
    /// Loads not kept because the admission rule said the entry would push out a more used one.
    pub bypassed: u64,
    /// Values larger than the whole cache.
    pub too_large: u64,
    pub entries: usize,
    pub resident_bytes: usize,
    pub cap_bytes: usize,
}

/// What `get_or_load` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Served from the cache (possibly after waiting for another thread's load).
    Hit,
    /// Loaded and kept.
    Loaded,
    /// Loaded (verified) but not kept.
    Bypassed,
}

struct CState {
    map: HashMap<u64, (Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, u64>,
    freq: Vec<u8>,
    uses_since_aging: u64,
    tick: u64,
    used: usize,
    inflight: HashSet<u64>,
    stats: ByteCacheStats,
}

/// A shared, byte-capped LRU of verified byte blocks with single-flight loading and use-count admission.
pub struct ByteCache {
    cap: usize,
    aging_period: u64,
    state: Mutex<CState>,
    ready: Condvar,
}

/// Clears an in-flight mark and wakes waiters on drop (also when the loader fails or panics).
struct Flight<'a> {
    cache: &'a ByteCache,
    key: u64,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        lock(&self.cache.state).inflight.remove(&self.key);
        self.cache.ready.notify_all();
    }
}

fn cost(v: &[u8]) -> usize {
    v.len().saturating_add(ENTRY_OVERHEAD)
}

impl ByteCache {
    /// A cache of at most `cap_bytes` (clamped to `MAX_CACHE_BYTES`); `keys_hint` sizes the use counters.
    pub fn new(cap_bytes: usize, keys_hint: usize) -> ByteCache {
        let cap = cap_bytes.min(MAX_CACHE_BYTES);
        let slots = keys_hint.clamp(1024, FREQ_SLOTS);
        ByteCache {
            cap,
            aging_period: 10 * slots as u64,
            state: Mutex::new(CState {
                map: HashMap::new(),
                order: BTreeMap::new(),
                freq: vec![0; slots],
                uses_since_aging: 0,
                tick: 0,
                used: 0,
                inflight: HashSet::new(),
                stats: ByteCacheStats {
                    cap_bytes: cap,
                    ..ByteCacheStats::default()
                },
            }),
            ready: Condvar::new(),
        }
    }

    fn slot(&self, st: &CState, key: u64) -> usize {
        (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24) as usize % st.freq.len()
    }

    fn touch(&self, st: &mut CState, key: u64) {
        let i = self.slot(st, key);
        st.freq[i] = (st.freq[i] + 1).min(FREQ_MAX);
        st.uses_since_aging += 1;
        if st.uses_since_aging >= self.aging_period {
            st.uses_since_aging = 0;
            for f in &mut st.freq {
                *f /= 2;
            }
        }
    }

    /// Moves a hit to the most recently used end and returns its value.
    fn hit(st: &mut CState, key: u64) -> Option<Arc<Vec<u8>>> {
        let (v, t) = st.map.get(&key).map(|(v, t)| (v.clone(), *t))?;
        st.tick += 1;
        let now = st.tick;
        st.order.remove(&t);
        st.order.insert(now, key);
        if let Some(e) = st.map.get_mut(&key) {
            e.1 = now;
        }
        st.stats.hits += 1;
        Some(v)
    }

    /// True when `key` may be kept: the cache has room for one more average entry, `force` is set, or the key is
    /// used more often than the entry eviction would remove first (ties lose, so a one-off scan displaces nothing).
    fn admit(&self, st: &CState, key: u64, force: bool) -> bool {
        if self.cap == 0 {
            return false;
        }
        if force || st.map.is_empty() || st.used + st.used / st.map.len() <= self.cap {
            return true;
        }
        match st.order.iter().next() {
            Some((_, victim)) => st.freq[self.slot(st, key)] > st.freq[self.slot(st, *victim)],
            None => true,
        }
    }

    /// Inserts `v` and evicts least recently used entries until the cap holds; returns the evicted values so the
    /// caller drops them outside the lock. SECURITY: byte cap enforced here (CWE-400, CWE-770).
    fn insert(&self, st: &mut CState, key: u64, v: &Arc<Vec<u8>>) -> Vec<Arc<Vec<u8>>> {
        let mut evicted = Vec::new();
        if cost(v) > self.cap {
            st.stats.too_large += 1;
            return evicted;
        }
        if let Some((old, t)) = st.map.remove(&key) {
            st.order.remove(&t);
            st.used -= cost(&old);
        }
        st.tick += 1;
        let now = st.tick;
        st.order.insert(now, key);
        st.map.insert(key, (v.clone(), now));
        st.used += cost(v);
        while st.used > self.cap {
            let Some((&t, &k)) = st.order.iter().next() else {
                break;
            };
            st.order.remove(&t);
            if let Some((old, _)) = st.map.remove(&k) {
                st.used -= cost(&old);
                st.stats.evictions += 1;
                evicted.push(old);
            }
        }
        evicted
    }

    /// Looks `key` up without loading; counts a use.
    pub fn get(&self, key: u64) -> Option<Arc<Vec<u8>>> {
        let mut st = lock(&self.state);
        self.touch(&mut st, key);
        let r = Self::hit(&mut st, key);
        if r.is_none() {
            st.stats.misses += 1;
        }
        r
    }

    /// Offers an already verified value (a row cut from a verified chunk); kept when the admission rule allows.
    pub fn offer(&self, key: u64, v: Arc<Vec<u8>>) {
        let evicted = {
            let mut st = lock(&self.state);
            if st.map.contains_key(&key) || !self.admit(&st, key, false) {
                if !st.map.contains_key(&key) {
                    st.stats.bypassed += 1;
                }
                return;
            }
            self.insert(&mut st, key, &v)
        };
        drop(evicted);
    }

    /// Returns the block for `key`, from the cache or by running `load` outside the lock. While one thread loads a
    /// key, others asking for it wait. `force` skips the admission rule (prefetch: the key is needed next).
    ///
    /// # Errors
    /// Whatever `load` returns; nothing is cached then and waiters retry.
    pub fn get_or_load(
        &self,
        key: u64,
        force: bool,
        load: impl FnOnce() -> Res<Vec<u8>>,
    ) -> Res<(Arc<Vec<u8>>, Outcome)> {
        let mut st = lock(&self.state);
        self.touch(&mut st, key);
        let mut waited = false;
        loop {
            if let Some(v) = Self::hit(&mut st, key) {
                return Ok((v, Outcome::Hit));
            }
            if st.inflight.contains(&key) {
                if !waited {
                    st.stats.waits += 1;
                    waited = true;
                }
                st = self.ready.wait(st).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            break;
        }
        st.stats.misses += 1;
        if !self.admit(&st, key, force) {
            st.stats.bypassed += 1;
            drop(st);
            return Ok((Arc::new(load()?), Outcome::Bypassed));
        }
        st.inflight.insert(key);
        drop(st);
        let guard = Flight { cache: self, key };
        let v = Arc::new(load()?);
        let (evicted, kept) = {
            let mut st = lock(&self.state);
            let before = st.stats.too_large;
            let ev = self.insert(&mut st, key, &v);
            (ev, st.stats.too_large == before)
        };
        drop(guard);
        drop(evicted);
        Ok((v, if kept { Outcome::Loaded } else { Outcome::Bypassed }))
    }

    /// Current counters.
    pub fn stats(&self) -> ByteCacheStats {
        let st = lock(&self.state);
        ByteCacheStats {
            entries: st.map.len(),
            resident_bytes: st.used,
            ..st.stats
        }
    }
}

// ----------------------------------------------------------------------------
// Partition readers
// ----------------------------------------------------------------------------

/// A few open readers of one partition file (a reader needs `&mut`; threads take one each).
struct ReaderPool {
    path: PathBuf,
    expect_sha: String,
    free: Mutex<Vec<PartitionReader>>,
}

impl ReaderPool {
    fn new(path: PathBuf, expect_sha: &str) -> Res<ReaderPool> {
        let p = ReaderPool {
            path,
            expect_sha: expect_sha.to_string(),
            free: Mutex::new(Vec::new()),
        };
        let r = p.open()?;
        lock(&p.free).push(r);
        Ok(p)
    }

    fn open(&self) -> Res<PartitionReader> {
        let name = self
            .path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let r = PartitionReader::open(&self.path).map_err(|e| format!("{name}: {e}"))?;
        // SECURITY: a relocated partition must belong to this model (CWE-345); the chunks are still verified on read.
        let at = &r.manifest().attrs;
        if at.get("model_format").map(String::as_str) != Some(MODEL_FORMAT)
            || at.get("source_sha256").map(String::as_str) != Some(self.expect_sha.as_str())
        {
            return Err(format!("{name}: not a partition of this model"));
        }
        Ok(r)
    }

    fn with<T>(&self, f: impl FnOnce(&mut PartitionReader) -> Res<T>) -> Res<T> {
        let taken = lock(&self.free).pop();
        let mut r = match taken {
            Some(r) => r,
            None => self.open()?,
        };
        let out = f(&mut r);
        let mut g = lock(&self.free);
        if g.len() < MAX_READERS {
            g.push(r);
        }
        out
    }
}

/// One row table.
struct Table {
    id: u64,
    name: String,
    pool: ReaderPool,
    segment: String,
    rows: u64,
    row_bytes: u64,
    seg_len: u64,
    chunk_bytes: u64,
    /// Present when `LookupConfig::map_rows` is on.
    map: Option<crate::partition_map::VerifiedMap>,
}

/// Where partitions live. `None` = the model folder itself.
#[derive(Debug, Clone, Default)]
pub struct Placement {
    /// Directory holding `rows.nxdbp` (lookup tables: a big, rarely hot table can sit on a slower or other drive).
    pub rows_dir: Option<PathBuf>,
    /// Directory holding `layers/lNNNNN.nxdbp` and `globals.nxdbp` (dense weights and experts), laid out as in the
    /// model folder (a `layers/` sub-folder).
    pub layers_dir: Option<PathBuf>,
}

/// Sizes and threads.
#[derive(Debug, Clone, Copy)]
pub struct LookupConfig {
    /// Verified-chunk cache bytes (0 = no cache: every chunk is verified on every read).
    pub chunk_cache_bytes: usize,
    /// Hot-row cache bytes (0 = off).
    pub row_cache_bytes: usize,
    /// Threads that verify chunks of one batch (1..=`MAX_THREADS`).
    pub threads: usize,
    /// Serve row tables from a read-only memory map (`partition_map::VerifiedMap`): each chunk is hashed once on
    /// first touch, later reads copy straight from the page cache (no chunk cache). Default off.
    /// SECURITY-WARNING (accepted risk, docs/features/partitions.md section 6): a map shows later changes to the
    /// file, so turn this on only for row partitions in folders no other principal can write.
    pub map_rows: bool,
}

impl Default for LookupConfig {
    fn default() -> Self {
        Self {
            chunk_cache_bytes: 64 << 20,
            row_cache_bytes: 0,
            threads: 1,
            map_rows: false,
        }
    }
}

/// Totals since open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LookupStats {
    pub rows_returned: u64,
    pub bytes_returned: u64,
    /// Chunks read from the file and hashed (cache misses and bypasses).
    pub chunks_verified: u64,
    /// Bytes read from the file and hashed (what the drive delivered).
    pub bytes_verified: u64,
    pub expert_reads: u64,
    pub expert_bytes: u64,
    pub chunk_cache: ByteCacheStats,
    pub row_cache: ByteCacheStats,
}

/// What one batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchReport {
    pub rows: u64,
    pub distinct_chunks: u64,
    pub chunks_verified: u64,
    pub bytes_verified: u64,
    pub row_cache_hits: u64,
    pub micros: u64,
}

/// Rows of one batch, in the order asked: `data` is `rows * row_bytes` bytes.
#[derive(Debug)]
pub struct RowBatch {
    pub row_bytes: u64,
    pub data: Vec<u8>,
    pub report: BatchReport,
}

impl RowBatch {
    /// Row `i` of the batch (the i-th key asked).
    pub fn row(&self, i: usize) -> Option<&[u8]> {
        let rb = self.row_bytes as usize;
        self.data.get(i.checked_mul(rb)?..i.checked_add(1)?.checked_mul(rb)?)
    }
}

/// Chosen experts of one (layer, tensor): bytes read vs the whole stacked tensor.
#[derive(Debug)]
pub struct ExpertRead {
    pub layer: u32,
    pub role: String,
    /// Expert ids read, ascending and without repeats (the order of `data`).
    pub experts: Vec<u32>,
    pub data: Vec<Vec<u8>>,
    pub bytes_returned: u64,
    /// Bytes read from the file and hashed for this call.
    pub bytes_verified: u64,
    /// Size of the whole stacked tensor (all experts): what a read-the-tensor path would have read.
    pub tensor_bytes: u64,
    pub micros: u64,
}

/// A prefetch / warm pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WarmReport {
    pub chunks_requested: u64,
    pub chunks_loaded: u64,
    pub cancelled: bool,
}

/// Lookup-native reader over one model folder.
pub struct Lookup {
    tables: Vec<Table>,
    experts: Vec<TensorRec>,
    expert_pools: Mutex<HashMap<String, Arc<ReaderPool>>>,
    layers_base: PathBuf,
    source_sha: String,
    chunks: ByteCache,
    rows_cache: Option<ByteCache>,
    threads: usize,
    rows_returned: AtomicU64,
    bytes_returned: AtomicU64,
    chunks_verified: AtomicU64,
    bytes_verified: AtomicU64,
    expert_reads: AtomicU64,
    expert_bytes: AtomicU64,
}

fn checked_dir(p: &Option<PathBuf>, default: &Path) -> Res<PathBuf> {
    let d = p.as_deref().unwrap_or(default);
    if !d.is_dir() {
        return Err("placement directory is not a directory".to_string());
    }
    Ok(d.to_path_buf())
}

impl Lookup {
    /// Opens the lookup tables and expert index of `model` (the folder `dir` it was opened from), with partitions
    /// taken from `placement`.
    ///
    /// # Errors
    /// A placement directory that is not a directory, a partition that is missing, does not verify, belongs to
    /// another model, or whose table size differs from the schema; a row larger than `MAX_ROW_BYTES`.
    pub fn open(model: &Model, dir: &Path, placement: &Placement, cfg: LookupConfig) -> Res<Lookup> {
        Self::open_schema(&model.schema, dir, placement, cfg)
    }

    fn open_schema(s: &Schema, dir: &Path, placement: &Placement, cfg: LookupConfig) -> Res<Lookup> {
        let rows_base = checked_dir(&placement.rows_dir, dir)?;
        let layers_base = checked_dir(&placement.layers_dir, dir)?;
        let mut tables = Vec::new();
        for t in s.tensors.iter().filter(|t| t.kind == "rows") {
            // SECURITY: the file name is allow-listed by model.rs's pattern; never free schema text (CWE-22).
            if !valid_part(&t.part) {
                return Err("partition path refused".to_string());
            }
            let rows = *t.dims.last().ok_or("table has no dims")?;
            // SECURITY: rows must split the table evenly (CWE-682), and a row must be a sane size (CWE-400).
            if t.dims.len() < 2 || rows == 0 || t.bytes % rows != 0 || t.bytes / rows > MAX_ROW_BYTES {
                return Err(format!("{}: table is not row-shaped", t.name));
            }
            let pool = ReaderPool::new(rows_base.join(&t.part), &s.source.sha256)?;
            let (seg_len, chunk_bytes) = pool.with(|r| {
                let seg = r.segment(&t.role).ok_or("rows segment missing")?;
                Ok((seg.length, r.manifest().chunk_bytes))
            })?;
            // SECURITY: the relocated file's segment must have exactly the schema's size (CWE-345, CWE-125).
            if seg_len != t.bytes || chunk_bytes == 0 {
                return Err(format!("{}: stored size differs from the schema", t.name));
            }
            // The map is opened from the same path the pool verified (manifest, model hash, sizes) just above.
            let map = if cfg.map_rows {
                let vm = crate::partition_map::VerifiedMap::open(&rows_base.join(&t.part))
                    .map_err(|e| format!("{}: cannot map rows: {e}", t.name))?;
                // SECURITY: the mapped manifest must describe the same segment size the pool checked (CWE-345).
                if vm.segment_len(&t.role) != Some(seg_len) {
                    return Err(format!("{}: mapped rows differ from the checked partition", t.name));
                }
                Some(vm)
            } else {
                None
            };
            tables.push(Table {
                map,
                id: tables.len() as u64,
                name: t.name.clone(),
                pool,
                segment: t.role.clone(),
                rows,
                row_bytes: t.bytes / rows,
                seg_len,
                chunk_bytes,
            });
        }
        let keys: u64 = tables.iter().map(|t| t.seg_len / t.chunk_bytes.max(1) + 1).sum();
        let hint = usize::try_from(keys).unwrap_or(usize::MAX);
        Ok(Lookup {
            tables,
            experts: s.tensors.iter().filter(|t| t.experts.is_some()).cloned().collect(),
            expert_pools: Mutex::new(HashMap::new()),
            layers_base,
            source_sha: s.source.sha256.clone(),
            chunks: ByteCache::new(cfg.chunk_cache_bytes, hint.saturating_mul(2)),
            rows_cache: (cfg.row_cache_bytes > 0).then(|| ByteCache::new(cfg.row_cache_bytes, 1 << 20)),
            threads: cfg.threads.clamp(1, MAX_THREADS),
            rows_returned: AtomicU64::new(0),
            bytes_returned: AtomicU64::new(0),
            chunks_verified: AtomicU64::new(0),
            bytes_verified: AtomicU64::new(0),
            expert_reads: AtomicU64::new(0),
            expert_bytes: AtomicU64::new(0),
        })
    }

    fn table(&self, name: &str) -> Res<&Table> {
        self.tables
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| format!("no lookup table named {name}"))
    }

    /// Rows and bytes per row of table `name`.
    pub fn shape(&self, name: &str) -> Res<(u64, u64)> {
        let t = self.table(name)?;
        Ok((t.rows, t.row_bytes))
    }

    /// Totals since open.
    pub fn stats(&self) -> LookupStats {
        // Mapped tables verify chunks inside the map; count them here so the totals stay comparable.
        let (mc, mb) = self
            .tables
            .iter()
            .filter_map(|t| {
                t.map
                    .as_ref()
                    .map(|m| (m.verified_chunks(), m.verified_chunks() * t.chunk_bytes))
            })
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        LookupStats {
            rows_returned: self.rows_returned.load(Ordering::Relaxed),
            bytes_returned: self.bytes_returned.load(Ordering::Relaxed),
            chunks_verified: self.chunks_verified.load(Ordering::Relaxed) + mc,
            bytes_verified: self.bytes_verified.load(Ordering::Relaxed) + mb,
            expert_reads: self.expert_reads.load(Ordering::Relaxed),
            expert_bytes: self.expert_bytes.load(Ordering::Relaxed),
            chunk_cache: self.chunks.stats(),
            row_cache: self.rows_cache.as_ref().map(ByteCache::stats).unwrap_or_default(),
        }
    }

    /// Byte range of `row` as (offset, first chunk, last chunk), all arithmetic checked.
    fn span(t: &Table, row: u64) -> Res<(u64, u64, u64)> {
        if row >= t.rows {
            return Err(format!("row {row} is past the table's {} rows", t.rows));
        }
        // SECURITY: checked arithmetic on untrusted row keys (CWE-190); the end is inside the segment (CWE-125).
        let off = row.checked_mul(t.row_bytes).ok_or("row offset overflow")?;
        let end = off.checked_add(t.row_bytes).ok_or("row offset overflow")?;
        if end > t.seg_len {
            return Err("row past the end of the table".to_string());
        }
        Ok((off, off / t.chunk_bytes, (end - 1) / t.chunk_bytes))
    }

    /// One verified chunk, through the cache.
    fn chunk(&self, t: &Table, ci: u64, force: bool) -> Res<(Arc<Vec<u8>>, Outcome)> {
        let key = (t.id << 40) | ci;
        self.chunks.get_or_load(key, force, || {
            let start = ci.checked_mul(t.chunk_bytes).ok_or("chunk offset overflow")?;
            let len = t
                .chunk_bytes
                .min(t.seg_len.checked_sub(start).ok_or("chunk past the end")?);
            // SECURITY: read_range hashes every chunk it touches against the manifest before returning (CWE-345).
            let b = t.pool.with(|r| {
                r.read_range(&t.segment, start, len, t.chunk_bytes)
                    .map_err(|e| format!("chunk does not verify: {e}"))
            })?;
            self.chunks_verified.fetch_add(1, Ordering::Relaxed);
            self.bytes_verified.fetch_add(len, Ordering::Relaxed);
            Ok(b)
        })
    }

    /// Copies row bytes out of verified chunks given as (index, data), sorted by index.
    fn copy_row(t: &Table, off: u64, first: u64, last: u64, have: &[(u64, Arc<Vec<u8>>)], out: &mut [u8]) -> Res<()> {
        let mut done = 0usize;
        for ci in first..=last {
            let data = &have
                .binary_search_by_key(&ci, |(i, _)| *i)
                .map(|p| &have[p].1)
                .map_err(|_| "chunk missing".to_string())?[..];
            let c_start = ci * t.chunk_bytes;
            let from = (off.max(c_start) - c_start) as usize;
            let want = out.len() - done;
            let n = want.min(data.len().checked_sub(from).ok_or("chunk shorter than expected")?);
            out[done..done + n].copy_from_slice(&data[from..from + n]);
            done += n;
        }
        if done != out.len() {
            return Err("row incomplete".to_string());
        }
        Ok(())
    }

    fn row_key(t: &Table, row: u64) -> u64 {
        (t.id << 48) | row
    }

    /// Reads row `row` of `table` by key, verified. A hit in either cache is a copy; a miss reads and hashes only
    /// the chunk(s) holding the row.
    ///
    /// # Errors
    /// Unknown table, a row past the end, or a chunk that does not verify (no bytes are returned).
    pub fn read_row(&self, table: &str, row: u64) -> Res<Vec<u8>> {
        let t = self.table(table)?;
        let (off, first, last) = Self::span(t, row)?;
        if let Some(m) = &t.map {
            // SECURITY: `slice` returns bytes only after every chunk they lie in matched its hash (NIST SI-7).
            let out = m
                .slice(&t.segment, off, t.row_bytes)
                .map_err(|e| format!("chunk does not verify: {e}"))?
                .to_vec();
            self.rows_returned.fetch_add(1, Ordering::Relaxed);
            self.bytes_returned.fetch_add(t.row_bytes, Ordering::Relaxed);
            return Ok(out);
        }
        if let Some(rc) = &self.rows_cache {
            if let Some(v) = rc.get(Self::row_key(t, row)) {
                self.rows_returned.fetch_add(1, Ordering::Relaxed);
                self.bytes_returned.fetch_add(t.row_bytes, Ordering::Relaxed);
                return Ok(v.as_ref().clone());
            }
        }
        let mut have = Vec::with_capacity(2);
        let mut bypassed = false;
        for ci in first..=last {
            let (c, o) = self.chunk(t, ci, false)?;
            bypassed |= o == Outcome::Bypassed;
            have.push((ci, c));
        }
        let mut out = vec![0u8; t.row_bytes as usize];
        Self::copy_row(t, off, first, last, &have, &mut out)?;
        if bypassed {
            if let Some(rc) = &self.rows_cache {
                rc.offer(Self::row_key(t, row), Arc::new(out.clone()));
            }
        }
        self.rows_returned.fetch_add(1, Ordering::Relaxed);
        self.bytes_returned.fetch_add(t.row_bytes, Ordering::Relaxed);
        Ok(out)
    }

    /// Loads the chunks `list` (sorted, distinct), on several threads when asked and worth it.
    fn load_chunks(&self, t: &Table, list: &[u64], force: bool) -> Res<Vec<IndexedChunk>> {
        let threads = self.threads.min(list.len() / 4).max(1);
        if threads == 1 {
            return list
                .iter()
                .map(|&ci| self.chunk(t, ci, force).map(|(c, o)| (ci, c, o)))
                .collect();
        }
        let next = AtomicUsize::new(0);
        let slots: Mutex<Vec<Option<Res<Loaded>>>> = Mutex::new((0..list.len()).map(|_| None).collect());
        let failed = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= list.len() || failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let r = self.chunk(t, list[i], force);
                    if r.is_err() {
                        failed.store(true, Ordering::Relaxed);
                    }
                    lock(&slots)[i] = Some(r);
                });
            }
        });
        let mut out = Vec::with_capacity(list.len());
        for (i, s) in slots
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .into_iter()
            .enumerate()
        {
            match s {
                Some(Ok((c, o))) => out.push((list[i], c, o)),
                Some(Err(e)) => return Err(e),
                None => return Err("chunk load did not run".to_string()),
            }
        }
        Ok(out)
    }

    /// Validates a key list before any I/O (fail closed): count, bytes, range.
    fn check_keys(t: &Table, rows: &[u64]) -> Res<u64> {
        if rows.len() > MAX_BATCH_ROWS {
            return Err(format!(
                "batch of {} rows is above the cap of {MAX_BATCH_ROWS}",
                rows.len()
            ));
        }
        let total = t
            .row_bytes
            .checked_mul(rows.len() as u64)
            .ok_or("batch size overflow")?;
        // SECURITY: cap on the allocation an untrusted token list can cause (CWE-400, CWE-770).
        if total > MAX_BATCH_BYTES {
            return Err("batch output above the byte cap".to_string());
        }
        for &r in rows {
            Self::span(t, r)?;
        }
        Ok(total)
    }

    /// Reads all rows of `rows` (token ids; repeats allowed) in the order asked, reading each distinct chunk once:
    /// keys are sorted by position, grouped into windows of at most 64 distinct chunks, each window loaded (on up to
    /// `threads` threads) and then cut into rows.
    ///
    /// # Errors
    /// Unknown table, too many rows / bytes, a key past the end (checked before any read), or a chunk that does not
    /// verify.
    pub fn read_rows(&self, table: &str, rows: &[u64]) -> Res<RowBatch> {
        let t0 = Instant::now();
        let t = self.table(table)?;
        let total = Self::check_keys(t, rows)?;
        let rb = t.row_bytes as usize;
        let mut data = vec![0u8; total as usize];
        let mut rep = BatchReport {
            rows: rows.len() as u64,
            ..BatchReport::default()
        };
        if let Some(m) = &t.map {
            let c0 = m.verified_chunks();
            for (i, &r) in rows.iter().enumerate() {
                let (off, _, _) = Self::span(t, r)?;
                // SECURITY: verified slice, as in read_row (NIST SI-7).
                let b = m
                    .slice(&t.segment, off, t.row_bytes)
                    .map_err(|e| format!("chunk does not verify: {e}"))?;
                data[i * rb..(i + 1) * rb].copy_from_slice(b);
            }
            rep.chunks_verified = m.verified_chunks() - c0;
            rep.bytes_verified = rep.chunks_verified * t.chunk_bytes;
            rep.micros = t0.elapsed().as_micros() as u64;
            self.rows_returned.fetch_add(rows.len() as u64, Ordering::Relaxed);
            self.bytes_returned.fetch_add(total, Ordering::Relaxed);
            return Ok(RowBatch {
                row_bytes: t.row_bytes,
                data,
                report: rep,
            });
        }
        let v0 = (
            self.chunks_verified.load(Ordering::Relaxed),
            self.bytes_verified.load(Ordering::Relaxed),
        );
        // Order by key; repeats stay adjacent.
        let mut order: Vec<(u64, usize)> = Vec::with_capacity(rows.len());
        for (i, &r) in rows.iter().enumerate() {
            if let Some(rc) = &self.rows_cache {
                if let Some(v) = rc.get(Self::row_key(t, r)) {
                    data[i * rb..(i + 1) * rb].copy_from_slice(&v);
                    rep.row_cache_hits += 1;
                    continue;
                }
            }
            order.push((r, i));
        }
        order.sort_unstable();
        let mut distinct = 0u64;
        let mut i = 0;
        while i < order.len() {
            // One window: rows whose chunks together stay within WINDOW_CHUNKS distinct chunks (at least one row).
            let mut list: Vec<u64> = Vec::new();
            let mut j = i;
            while j < order.len() {
                let (_, first, last) = Self::span(t, order[j].0)?;
                let start = list.last().map_or(first, |&l| (l + 1).max(first));
                let add = if last >= start { last - start + 1 } else { 0 };
                if j > i && list.len() as u64 + add > WINDOW_CHUNKS as u64 {
                    break;
                }
                list.extend(start..=last);
                j += 1;
            }
            let loaded = self.load_chunks(t, &list, false)?;
            distinct += loaded.len() as u64;
            let have: Vec<(u64, Arc<Vec<u8>>)> = loaded.iter().map(|(c, d, _)| (*c, d.clone())).collect();
            let mut prev: Option<(u64, usize)> = None;
            for &(r, idx) in &order[i..j] {
                if let Some((pr, pi)) = prev {
                    if pr == r {
                        let (a, b) = data.split_at_mut(idx.max(pi) * rb);
                        let (src, dst) = if pi < idx {
                            (&a[pi * rb..(pi + 1) * rb], &mut b[..rb])
                        } else {
                            (&b[..rb], &mut a[idx * rb..(idx + 1) * rb])
                        };
                        dst.copy_from_slice(src);
                        continue;
                    }
                }
                let (off, first, last) = Self::span(t, r)?;
                Self::copy_row(t, off, first, last, &have, &mut data[idx * rb..(idx + 1) * rb])?;
                if let Some(rc) = &self.rows_cache {
                    let bypassed = loaded
                        .iter()
                        .any(|(c, _, o)| *o == Outcome::Bypassed && (first..=last).contains(c));
                    if bypassed {
                        rc.offer(Self::row_key(t, r), Arc::new(data[idx * rb..(idx + 1) * rb].to_vec()));
                    }
                }
                prev = Some((r, idx));
            }
            i = j;
        }
        rep.distinct_chunks = distinct;
        rep.chunks_verified = self.chunks_verified.load(Ordering::Relaxed) - v0.0;
        rep.bytes_verified = self.bytes_verified.load(Ordering::Relaxed) - v0.1;
        rep.micros = t0.elapsed().as_micros() as u64;
        self.rows_returned.fetch_add(rows.len() as u64, Ordering::Relaxed);
        self.bytes_returned.fetch_add(total, Ordering::Relaxed);
        Ok(RowBatch {
            row_bytes: t.row_bytes,
            data,
            report: rep,
        })
    }

    /// Loads (verifies and caches, bypassing admission) the chunks of `rows` so a following `read_rows` is a copy.
    /// `cancelled` is polled between chunks.
    ///
    /// # Errors
    /// As `read_rows` for keys; a chunk that does not verify stops the pass.
    pub fn warm_rows(&self, table: &str, rows: &[u64], cancelled: &dyn Fn() -> bool) -> Res<WarmReport> {
        let t = self.table(table)?;
        Self::check_keys(t, rows)?;
        let mut set = BTreeSet::new();
        for &r in rows {
            let (_, first, last) = Self::span(t, r)?;
            set.extend(first..=last);
        }
        let mut rep = WarmReport {
            chunks_requested: set.len() as u64,
            ..WarmReport::default()
        };
        for ci in set {
            if cancelled() {
                rep.cancelled = true;
                break;
            }
            // SECURITY: prefetched chunks are verified like any other before they are kept.
            let (_, o) = self.chunk(t, ci, true)?;
            rep.chunks_loaded += u64::from(o != Outcome::Hit);
        }
        Ok(rep)
    }

    /// Reads the chosen experts (`experts`, the router's top-k) of stacked tensor `role` in layer `layer`; only
    /// those experts' segments are read and verified. Ids are sorted and made distinct.
    ///
    /// # Errors
    /// No such expert tensor, an id past the expert count, more than `MAX_TOP_K` ids, output above
    /// `MAX_EXPERT_BYTES`, a segment whose size differs from the schema, or a chunk that does not verify.
    pub fn read_experts(&self, layer: u32, role: &str, experts: &[u32]) -> Res<ExpertRead> {
        let t0 = Instant::now();
        if experts.len() > MAX_TOP_K {
            return Err(format!("more than {MAX_TOP_K} experts asked"));
        }
        let rec = self
            .experts
            .iter()
            .find(|t| t.layer == Some(layer) && t.role == role)
            .ok_or("no such expert tensor")?;
        let n = rec.experts.ok_or("not an expert tensor")?;
        if n == 0 || rec.bytes % n != 0 {
            return Err("expert tensor does not split evenly".to_string());
        }
        let each = rec.bytes / n;
        let want: BTreeSet<u32> = experts.iter().copied().collect();
        if let Some(&bad) = want.iter().find(|&&e| u64::from(e) >= n) {
            return Err(format!("expert {bad} is past the tensor's {n} experts"));
        }
        // SECURITY: cap on what one call may allocate (CWE-400, CWE-190).
        let total = each.checked_mul(want.len() as u64).ok_or("expert size overflow")?;
        if total > MAX_EXPERT_BYTES {
            return Err("experts asked above the byte cap".to_string());
        }
        let pool = {
            let mut g = lock(&self.expert_pools);
            if !valid_part(&rec.part) {
                return Err("partition path refused".to_string());
            }
            if let Some(p) = g.get(&rec.part) {
                p.clone()
            } else {
                let p = Arc::new(ReaderPool::new(self.layers_base.join(&rec.part), &self.source_sha)?);
                g.insert(rec.part.clone(), p.clone());
                p
            }
        };
        let mut data = Vec::with_capacity(want.len());
        for &e in &want {
            let name = format!("{role}/e{e:04}");
            // SECURITY: the segment must have exactly the schema's per-expert size (CWE-345, CWE-125).
            let b = pool.with(|r| {
                let len = r.segment(&name).ok_or("expert segment missing")?.length;
                if len != each {
                    return Err("expert segment size differs from the schema".to_string());
                }
                r.read_range(&name, 0, len, MAX_EXPERT_BYTES)
                    .map_err(|e| format!("expert does not verify: {e}"))
            })?;
            data.push(b);
        }
        self.expert_reads.fetch_add(1, Ordering::Relaxed);
        self.expert_bytes.fetch_add(total, Ordering::Relaxed);
        self.bytes_verified.fetch_add(total, Ordering::Relaxed);
        Ok(ExpertRead {
            layer,
            role: role.to_string(),
            experts: want.into_iter().collect(),
            data,
            bytes_returned: total,
            bytes_verified: total,
            tensor_bytes: rec.bytes,
            micros: t0.elapsed().as_micros() as u64,
        })
    }
}

// ----------------------------------------------------------------------------
// Prefetcher
// ----------------------------------------------------------------------------

struct Job {
    epoch: u64,
    table: String,
    rows: Vec<u64>,
}

/// A refused prefetch request.
#[derive(Debug, PartialEq, Eq)]
pub enum PrefetchRefused {
    /// The queue is full: the request was dropped (prefetch never blocks the runtime).
    QueueFull,
    /// Unknown table, too many rows or a key past the end.
    BadKeys(String),
    /// The helper thread has stopped.
    Stopped,
}

/// Totals of the helper thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrefetchStats {
    pub jobs_done: u64,
    pub jobs_cancelled: u64,
    pub jobs_failed: u64,
    pub chunks_loaded: u64,
}

struct PfShared {
    epoch: AtomicU64,
    pending: AtomicUsize,
    done: AtomicU64,
    cancelled: AtomicU64,
    failed: AtomicU64,
    loaded: AtomicU64,
}

/// A helper thread that warms the chunk cache for the next layer's keys. Bounded queue, cancellable, joined on drop.
pub struct Prefetcher {
    lookup: Arc<Lookup>,
    tx: Option<SyncSender<Job>>,
    handle: Option<std::thread::JoinHandle<()>>,
    shared: Arc<PfShared>,
}

impl Prefetcher {
    /// Starts the helper thread with a queue of `queue` jobs (clamped to 1..=`MAX_QUEUE`).
    pub fn new(lookup: Arc<Lookup>, queue: usize) -> Prefetcher {
        let (tx, rx) = sync_channel::<Job>(queue.clamp(1, MAX_QUEUE));
        let shared = Arc::new(PfShared {
            epoch: AtomicU64::new(0),
            pending: AtomicUsize::new(0),
            done: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            loaded: AtomicU64::new(0),
        });
        let (lk, sh) = (lookup.clone(), shared.clone());
        let handle = std::thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                if job.epoch != sh.epoch.load(Ordering::Acquire) {
                    sh.cancelled.fetch_add(1, Ordering::Relaxed);
                } else {
                    let stale = || job.epoch != sh.epoch.load(Ordering::Acquire);
                    match lk.warm_rows(&job.table, &job.rows, &stale) {
                        Ok(r) => {
                            sh.loaded.fetch_add(r.chunks_loaded, Ordering::Relaxed);
                            if r.cancelled {
                                sh.cancelled.fetch_add(1, Ordering::Relaxed);
                            } else {
                                sh.done.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            sh.failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                sh.pending.fetch_sub(1, Ordering::AcqRel);
            }
        });
        Prefetcher {
            lookup,
            tx: Some(tx),
            handle: Some(handle),
            shared,
        }
    }

    /// Queues the keys of the next layer. Keys are checked now (the same checks as a read); a full queue drops the
    /// request instead of blocking.
    pub fn submit(&self, table: &str, rows: &[u64]) -> Result<(), PrefetchRefused> {
        let t = self.lookup.table(table).map_err(PrefetchRefused::BadKeys)?;
        Lookup::check_keys(t, rows).map_err(PrefetchRefused::BadKeys)?;
        let tx = self.tx.as_ref().ok_or(PrefetchRefused::Stopped)?;
        let job = Job {
            epoch: self.shared.epoch.load(Ordering::Acquire),
            table: table.to_string(),
            rows: rows.to_vec(),
        };
        self.shared.pending.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.shared.pending.fetch_sub(1, Ordering::AcqRel);
                Err(match e {
                    TrySendError::Full(_) => PrefetchRefused::QueueFull,
                    TrySendError::Disconnected(_) => PrefetchRefused::Stopped,
                })
            }
        }
    }

    /// Cancels every queued and running job (the tokens changed, for example a new prompt).
    pub fn cancel(&self) {
        self.shared.epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Waits until the queue is empty and the helper idle, or `timeout` passed; returns whether it is idle.
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while self.shared.pending.load(Ordering::Acquire) > 0 {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        true
    }

    /// Totals so far.
    pub fn stats(&self) -> PrefetchStats {
        PrefetchStats {
            jobs_done: self.shared.done.load(Ordering::Relaxed),
            jobs_cancelled: self.shared.cancelled.load(Ordering::Relaxed),
            jobs_failed: self.shared.failed.load(Ordering::Relaxed),
            chunks_loaded: self.shared.loaded.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Prefetcher {
    fn drop(&mut self) {
        // Cancel what is queued, close the queue and join: no thread outlives the prefetcher (CWE-404).
        self.cancel();
        self.tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests;
