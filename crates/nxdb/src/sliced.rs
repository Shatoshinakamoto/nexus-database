// =============================================================================
// File: crates/nxdb/src/sliced.rs
// Purpose: Sliced word-pair sketch (plan row NXDB-5c). A store's per-partition Bloom filters turned on their side so
//          the hybrid router's sketch path keeps working when the sketches do not fit the RAM cap: instead of
//          dropping every sketch and falling back to topics (186 partitions read per known-item query on the DBpedia
//          bench), the router reads only the filter rows a query's word pairs hash to.
//
//          Layout: partitions are grouped by filter size m (a power of two) and hash count k. Group g holds an
//          m_g x P_g bit matrix: row r, bit j = bit r of member j's filter. A filter smaller than m_g is replicated
//          (row r uses its bit r mod m_p), which gives EXACTLY the same answer as the original filter because every
//          size is a power of two and the original index is (h1 + i*h2) mod m_p = ((h1 + i*h2) mod m_g) mod m_p.
//          Small groups are merged into the next larger size while that costs nothing, or while there are more
//          groups than `max_groups` (fewer groups = fewer row reads per query).
//
//          A query word pair touches k rows per group; a partition passes when every touched row has its bit set
//          (AND of P_g-bit rows), the same rule as `Bloom::contains` on each partition, so candidate sets are
//          identical to the per-partition sketches (tested, and checked on the bench store by `nxdb store
//          slice-check`).
//
//          File `<store>/sketch-sliced.nxdbp` (nxdb-partition-v1, 64 KiB chunks):
//            attrs: format=nxdb-sliced-bloom-v1, scheme=nxdb-wordpair-bloom-v1, parts, groups, parts_digest
//            per group i: `router/sliced/g<i>/members` (u32 LE partition indices, ascending) and
//                         `router/sliced/g<i>/rows` (m rows of `words` u64 LE; attrs m, k, members, words)
//
// Inputs:  a store folder (untrusted files: every byte comes through PartitionReader, chunk-verified), query word
//          pairs. Outputs: the sliced file (new file only), candidate partition sets, reports.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): rows are read through PartitionReader, which checks each chunk's SHA-256 on
//     every read (RAM mode once at open); the file names the store state it was built from (`parts_digest` =
//     SHA-256 over every partition file name and Merkle root), so a sliced file from another or older store is
//     refused instead of routing on stale filters.
//   - Fail-safe (CWE-636 avoided): a row that fails its check makes the query keep EVERY partition (the router
//     then takes the topic path); recall is never lost silently and the error is counted.
//   - Input validation before allocation (CWE-20, CWE-400, CWE-190): group count, m (power of two, 64..=2^34), k
//     (1..=32), member lists (ascending, in range, each partition exactly once), segment lengths (checked
//     multiplication) and a total cap (MAX_SLICED_BYTES) are checked before rows are read; build refuses stores
//     whose sliced form would pass the cap.
//   - No overwrite (CWE-367): build writes through PartitionWriter (temp file + no-clobber publish) and refuses an
//     existing file.
//   - No path from file contents (CWE-22): the file name is fixed; partition files come from store.rs's
//     allow-listed listing.
// Dependencies: partition.rs, router.rs, store.rs; sha2 (pinned, already used). No new dependency.
// =============================================================================

use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
use crate::router::{self, Bloom};
use crate::store::{self, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Format label (partition attribute `format`).
pub const SLICED_FORMAT: &str = "nxdb-sliced-bloom-v1";
/// File name inside the store folder (fixed: never taken from file contents).
pub const SLICED_FILE: &str = "sketch-sliced.nxdbp";
/// Default most groups after merging.
pub const DEFAULT_MAX_GROUPS: usize = 4;
/// Most groups in a file.
pub const MAX_GROUPS: usize = 64;
/// Largest sliced form built or opened (rows of all groups, bytes).
pub const MAX_SLICED_BYTES: u64 = 4 << 30;
/// Chunk size of the sliced file: the smallest the format allows, so a row read verifies as little as possible.
const CHUNK: u64 = 64 << 10;
/// Bytes of a sketch header (magic 8 + m 8 + k 4).
const SKETCH_HEAD: u64 = 20;

/// How a store uses its sliced sketch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlicedUse {
    /// A sliced file is used whenever the store has one: in RAM if its rows fit the cap, else on disk. Without a usable
    /// file the per-partition sketches are loaded, up to the RAM cap.
    Auto,
    /// Never (over the cap the router uses topics only, as before NXDB-5c).
    Off,
    /// Always, rows in RAM (per-partition sketches are not loaded).
    Ram,
    /// Always, rows read from disk per query (per-partition sketches are not loaded).
    Disk,
    /// Like `Auto`, but a usable sliced file is read from disk per query instead of being loaded into RAM: for a
    /// process that answers one question, which would never get back the time spent loading every row (NXDB-36:
    /// default of the CLI `compose` and `store query`). Falls back exactly like `Auto`.
    OneShot,
}

impl SlicedUse {
    /// Parses `auto`, `off`, `ram`, `disk` or `one-shot`.
    pub fn parse(s: &str) -> Option<SlicedUse> {
        match s {
            "auto" => Some(SlicedUse::Auto),
            "off" => Some(SlicedUse::Off),
            "ram" => Some(SlicedUse::Ram),
            "disk" => Some(SlicedUse::Disk),
            "one-shot" => Some(SlicedUse::OneShot),
            _ => None,
        }
    }
}

/// SHA-256 (hex) over the store's partition files in store order: `name \t root \n` each, after a label line.
/// Names are allow-listed (`p` + 6 digits + `.nxdbp`) and roots are hex, so the encoding is unambiguous.
pub fn parts_digest(names_roots: &[(String, String)]) -> String {
    let mut h = Sha256::new();
    h.update(b"nxdb-sliced-parts-v1\n");
    for (n, r) in names_roots {
        h.update(n.as_bytes());
        h.update(b"\t");
        h.update(r.as_bytes());
        h.update(b"\n");
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// u64 words per row for `members` partitions.
fn words_for(members: usize) -> usize {
    members.div_ceil(64).max(1)
}

/// One group in memory.
struct Group {
    m: u64,
    k: u32,
    /// Partition indices (store order), ascending.
    members: Vec<u32>,
    words: usize,
    /// Rows segment name.
    seg: String,
    /// Rows when kept in RAM: m * words.
    ram: Option<Vec<u64>>,
}

impl Group {
    fn row_bytes(&self) -> u64 {
        self.words as u64 * 8
    }
    fn bytes(&self) -> u64 {
        self.m * self.row_bytes()
    }
}

/// An opened sliced sketch.
pub struct SlicedSketch {
    parts: usize,
    groups: Vec<Group>,
    /// Reader for disk mode (rows are read per query, every touched chunk verified).
    disk: Option<Mutex<PartitionReader>>,
    read_errors: AtomicU64,
    rows_read: AtomicU64,
    bytes: u64,
}

impl std::fmt::Debug for SlicedSketch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlicedSketch")
            .field("parts", &self.parts)
            .field("groups", &self.groups.len())
            .field("in_ram", &self.in_ram())
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// Group sizes in a build report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroupReport {
    pub m: u64,
    pub k: u32,
    pub members: usize,
    pub bytes: u64,
}

/// What `build` did.
#[derive(Debug, Clone, Serialize)]
pub struct SliceReport {
    pub file: String,
    pub partitions: usize,
    /// Distinct (m, k) sizes before merging.
    pub sizes_before_merge: usize,
    pub groups: Vec<GroupReport>,
    /// Rows of all groups, bytes.
    pub sliced_bytes: u64,
    /// The per-partition sketch segments it was built from, bytes.
    pub source_sketch_bytes: u64,
    pub file_bytes: u64,
    pub seconds: f64,
}

/// Streams a `u64` slice as little-endian bytes (so a group is written without a second copy in RAM).
struct WordsLe<'a> {
    words: &'a [u64],
    pos: usize,
}

impl Read for WordsLe<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let total = self.words.len() * 8;
        let mut n = 0;
        while n < buf.len() && self.pos < total {
            let w = self.words[self.pos / 8].to_le_bytes();
            let off = self.pos % 8;
            let take = (8 - off).min(buf.len() - n);
            buf[n..n + take].copy_from_slice(&w[off..off + take]);
            n += take;
            self.pos += take;
        }
        Ok(n)
    }
}

/// Size (m, k) of a partition's sketch, read from its 20-byte header (the chunk holding it is verified).
fn sketch_size(r: &mut PartitionReader) -> Result<(u64, u32, u64), String> {
    let seg = r.segment("router/sketch").ok_or("partition has no sketch")?;
    if seg.attrs.get("scheme").map(String::as_str) != Some(store::SKETCH_SCHEME) {
        return Err("unknown sketch scheme".into());
    }
    let len = seg.length;
    let h = r
        .read_range("router/sketch", 0, SKETCH_HEAD, SKETCH_HEAD)
        .map_err(|e| e.to_string())?;
    if &h[..8] != router::SKETCH_MAGIC {
        return Err("sketch is not valid".into());
    }
    let m = u64::from_le_bytes(h[8..16].try_into().expect("8 bytes"));
    let k = u32::from_le_bytes(h[16..20].try_into().expect("4 bytes"));
    // SECURITY: same checks as Bloom::from_bytes before any size is used (CWE-20).
    if !m.is_power_of_two() || !(64..=router::MAX_SKETCH_BITS).contains(&m) || !(1..=32).contains(&k) {
        return Err("sketch is not valid".into());
    }
    if len != SKETCH_HEAD + m / 8 {
        return Err("sketch is not valid".into());
    }
    Ok((m, k, len))
}

/// Plans the groups: one per (k, m), then merges a group into the next larger size with the same k while that costs
/// no bytes, or while there are more than `max_groups` (cheapest merge first). Returns (k, m, members) per group.
fn plan_groups(sizes: &[(u64, u32)], max_groups: usize) -> Vec<(u32, u64, Vec<u32>)> {
    let mut by: BTreeMap<(u32, u64), Vec<u32>> = BTreeMap::new();
    for (i, (m, k)) in sizes.iter().enumerate() {
        by.entry((*k, *m)).or_default().push(i as u32);
    }
    let mut g: Vec<(u32, u64, Vec<u32>)> = by.into_iter().map(|((k, m), v)| (k, m, v)).collect();
    let cost = |m: u64, n: usize| m * words_for(n) as u64 * 8;
    loop {
        // Candidate merges: group i into group i+1 (same k, larger m; the list is sorted by (k, m)).
        let best = (0..g.len().saturating_sub(1))
            .filter(|&i| g[i].0 == g[i + 1].0)
            .map(|i| {
                let (a, b) = (&g[i], &g[i + 1]);
                let merged = cost(b.1, a.2.len() + b.2.len()) as i128;
                let apart = (cost(a.1, a.2.len()) + cost(b.1, b.2.len())) as i128;
                (merged - apart, i)
            })
            .min();
        match best {
            Some((extra, i)) if extra <= 0 || g.len() > max_groups => {
                let a = g.remove(i);
                g[i].2.extend(a.2);
                g[i].2.sort_unstable();
            }
            _ => break,
        }
    }
    g
}

/// Builds `<store>/sketch-sliced.nxdbp` from the store's per-partition sketches (read-only on the store).
///
/// Memory: one group at a time (its members' sketches + its rows), so about twice the largest group.
///
/// Security: refuses an existing file (no overwrite), stores over MAX_SLICED_BYTES, and sketches that fail their
/// checks (every chunk is verified when read).
pub fn build(store_dir: &Path, max_groups: usize) -> Result<SliceReport, String> {
    let t0 = Instant::now();
    if !(1..=MAX_GROUPS).contains(&max_groups) {
        return Err(format!("max groups must be in 1..={MAX_GROUPS}"));
    }
    store::check_store(store_dir)?;
    // NXDB-35: with edits in force the slice would describe edited partitions that open() treats as overrides;
    // fold them first so the sliced file and the router describe the same state.
    if store::edits_in_force(store_dir)? {
        return Err("the store has edits in force: run `nxdb store compact` first".into());
    }
    // NXDB-56: the slice reads every partition from parts/.
    store::tiers::refuse_if_tiered(store_dir)?;
    let names = store::list_parts(store_dir)?;
    if names.is_empty() {
        return Err("store has no partitions".into());
    }
    let dest = store_dir.join(SLICED_FILE);
    if dest.exists() {
        return Err(format!("{SLICED_FILE} exists; remove it first to rebuild"));
    }
    let mut readers = Vec::with_capacity(names.len());
    let mut sizes = Vec::with_capacity(names.len());
    let mut names_roots = Vec::with_capacity(names.len());
    let mut source = 0u64;
    for n in &names {
        let mut r = PartitionReader::open(&store_dir.join("parts").join(n)).map_err(|e| format!("{n}: {e}"))?;
        let (m, k, len) = sketch_size(&mut r).map_err(|e| format!("{n}: {e}"))?;
        source = source.saturating_add(len);
        sizes.push((m, k));
        names_roots.push((n.clone(), r.manifest().root.clone()));
        readers.push(r);
    }
    let plan = plan_groups(&sizes, max_groups);
    let total: u64 = plan
        .iter()
        .map(|(_, m, v)| m.saturating_mul(words_for(v.len()) as u64 * 8))
        .fold(0u64, u64::saturating_add);
    if total > MAX_SLICED_BYTES {
        return Err(format!(
            "sliced form would be {total} bytes, above the {MAX_SLICED_BYTES}-byte cap"
        ));
    }
    // Manifest room: one 64-hex chunk hash (~70 bytes JSON) per 64 KiB chunk, plus per-segment overhead.
    let chunks: u64 = plan
        .iter()
        .map(|(_, m, v)| (m * words_for(v.len()) as u64 * 8).div_ceil(CHUNK) + (v.len() as u64 * 4).div_ceil(CHUNK))
        .sum();
    let mut w = PartitionWriter::create(&dest, CHUNK, 64 * 1024 + chunks * 80 + plan.len() as u64 * 1024)
        .map_err(|e| e.to_string())?;
    let mut reports = Vec::with_capacity(plan.len());
    for (gi, (k, m, members)) in plan.iter().enumerate() {
        let words = words_for(members.len());
        // SECURITY: m * words is under MAX_SLICED_BYTES / 8 (checked above), so this fits usize on 64-bit (CWE-190).
        let mut rows = vec![0u64; (*m as usize) * words];
        for (j, &p) in members.iter().enumerate() {
            let r = &mut readers[p as usize];
            let len = r.segment("router/sketch").map(|s| s.length).unwrap_or(0);
            let b = Bloom::from_bytes(
                &r.read_range("router/sketch", 0, len, store::MAX_SKETCH_BYTES)
                    .map_err(|e| format!("{}: {e}", names[p as usize]))?,
            )?;
            if b.k() != *k || b.m() > *m {
                return Err("sketch changed while building".into());
            }
            let (bm, reps) = (b.m(), *m / b.m());
            let (word, bit) = (j / 64, 1u64 << (j % 64));
            for (wi, &bw) in b.words().iter().enumerate() {
                let mut x = bw;
                while x != 0 {
                    let s = wi as u64 * 64 + x.trailing_zeros() as u64;
                    x &= x - 1;
                    // Replicate a smaller filter: row r holds bit (r mod bm) for every r < m.
                    for rep in 0..reps {
                        rows[((s + rep * bm) as usize) * words + word] |= bit;
                    }
                }
            }
        }
        let mem: Vec<u8> = members.iter().flat_map(|p| p.to_le_bytes()).collect();
        let mut a = BTreeMap::new();
        a.insert("members".to_string(), members.len().to_string());
        w.add_segment(
            &format!("router/sliced/g{gi}/members"),
            SegmentKind::Meta,
            a.clone(),
            &mut &mem[..],
            mem.len() as u64,
        )
        .map_err(|e| e.to_string())?;
        a.insert("m".to_string(), m.to_string());
        a.insert("k".to_string(), k.to_string());
        a.insert("words".to_string(), words.to_string());
        let n = rows.len() as u64 * 8;
        w.add_segment(
            &format!("router/sliced/g{gi}/rows"),
            SegmentKind::Meta,
            a,
            &mut WordsLe { words: &rows, pos: 0 },
            n,
        )
        .map_err(|e| e.to_string())?;
        reports.push(GroupReport {
            m: *m,
            k: *k,
            members: members.len(),
            bytes: n,
        });
    }
    w.set_attr("format", SLICED_FORMAT);
    w.set_attr("scheme", store::SKETCH_SCHEME);
    w.set_attr("parts", &names.len().to_string());
    w.set_attr("groups", &plan.len().to_string());
    w.set_attr("parts_digest", &parts_digest(&names_roots));
    w.finish().map_err(|e| e.to_string())?;
    let distinct: std::collections::BTreeSet<_> = sizes.iter().collect();
    Ok(SliceReport {
        file: SLICED_FILE.to_string(),
        partitions: names.len(),
        sizes_before_merge: distinct.len(),
        groups: reports,
        sliced_bytes: total,
        source_sketch_bytes: source,
        file_bytes: std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0),
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// Parses a decimal attribute.
fn attr_num<T: std::str::FromStr>(a: &BTreeMap<String, String>, key: &str) -> Result<T, String> {
    a.get(key)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("sliced sketch attribute {key} is missing or not a number"))
}

impl SlicedSketch {
    /// Opens `<store>/sketch-sliced.nxdbp` for a store whose partitions are `names_roots` (store order).
    /// Rows go to RAM when they total at most `ram_cap` bytes, else they are read from disk per query.
    /// Ok(None) when the file does not exist; Err when it is invalid or was built from another store state.
    pub fn open(store_dir: &Path, names_roots: &[(String, String)], ram_cap: u64) -> Result<Option<Self>, String> {
        let path = store_dir.join(SLICED_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let mut r = PartitionReader::open(&path).map_err(|e| e.to_string())?;
        let a = r.manifest().attrs.clone();
        if a.get("format").map(String::as_str) != Some(SLICED_FORMAT)
            || a.get("scheme").map(String::as_str) != Some(store::SKETCH_SCHEME)
        {
            return Err("not a sliced sketch of this scheme".into());
        }
        let parts: usize = attr_num(&a, "parts")?;
        // SECURITY: a sliced file names the exact store state it was built from; anything else is refused so the
        // router never trusts stale filters (NIST SI-7).
        if parts != names_roots.len() || a.get("parts_digest") != Some(&parts_digest(names_roots)) {
            return Err("stale: built from a different store state; rebuild with `nxdb store slice`".into());
        }
        let ng: usize = attr_num(&a, "groups")?;
        if !(1..=MAX_GROUPS).contains(&ng) {
            return Err("sliced sketch group count out of range".into());
        }
        let mut seen = vec![false; parts];
        let mut groups = Vec::with_capacity(ng);
        let mut total = 0u64;
        for gi in 0..ng {
            let (ms, rs) = (
                format!("router/sliced/g{gi}/members"),
                format!("router/sliced/g{gi}/rows"),
            );
            let seg = r.segment(&rs).ok_or("sliced sketch group is missing")?.clone();
            let m: u64 = attr_num(&seg.attrs, "m")?;
            let k: u32 = attr_num(&seg.attrs, "k")?;
            let n: usize = attr_num(&seg.attrs, "members")?;
            let words: usize = attr_num(&seg.attrs, "words")?;
            // SECURITY: sizes are checked before anything is allocated (CWE-20, CWE-190, CWE-400).
            if !m.is_power_of_two()
                || !(64..=router::MAX_SKETCH_BITS).contains(&m)
                || !(1..=32).contains(&k)
                || n == 0
                || n > parts
                || words != words_for(n)
            {
                return Err("sliced sketch group is not valid".into());
            }
            let bytes = m
                .checked_mul(words as u64 * 8)
                .ok_or("sliced sketch group is not valid")?;
            total = total.saturating_add(bytes);
            if seg.length != bytes || total > MAX_SLICED_BYTES {
                return Err("sliced sketch size is not valid".into());
            }
            let mb = r
                .read_range(&ms, 0, n as u64 * 4, n as u64 * 4)
                .map_err(|e| e.to_string())?;
            let members: Vec<u32> = mb
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            for (i, &p) in members.iter().enumerate() {
                // Ascending, in range, each partition in exactly one group.
                if p as usize >= parts || seen[p as usize] || (i > 0 && members[i - 1] >= p) {
                    return Err("sliced sketch members are not valid".into());
                }
                seen[p as usize] = true;
            }
            groups.push(Group {
                m,
                k,
                members,
                words,
                seg: rs,
                ram: None,
            });
        }
        if seen.iter().any(|s| !s) {
            return Err("sliced sketch does not cover every partition".into());
        }
        let in_ram = total <= ram_cap;
        if in_ram {
            for g in &mut groups {
                let b = r
                    .read_range(&g.seg, 0, g.bytes(), MAX_SLICED_BYTES)
                    .map_err(|e| e.to_string())?;
                g.ram = Some(
                    b.as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_le_bytes(*c))
                        .collect(),
                );
            }
        }
        Ok(Some(SlicedSketch {
            parts,
            groups,
            disk: (!in_ram).then(|| Mutex::new(r)),
            read_errors: AtomicU64::new(0),
            rows_read: AtomicU64::new(0),
            bytes: total,
        }))
    }

    /// True when the rows are in RAM.
    pub fn in_ram(&self) -> bool {
        self.disk.is_none()
    }
    /// Rows of all groups, bytes (RAM used in RAM mode).
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    /// Number of groups.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
    /// Row reads that failed their integrity check (each made a query keep every partition).
    pub fn read_errors(&self) -> u64 {
        self.read_errors.load(Ordering::Relaxed)
    }
    /// Rows read from disk so far.
    pub fn rows_read(&self) -> u64 {
        self.rows_read.load(Ordering::Relaxed)
    }

    /// Partitions (store indices, ascending) whose filter holds every item: the same answer as `Bloom::contains`
    /// on each partition's own sketch. No items: every partition. None when a disk row failed its check (the
    /// caller then keeps every partition: fail-safe for recall).
    pub fn pass(&self, items: &[Vec<u8>]) -> Option<Vec<usize>> {
        if items.is_empty() {
            return Some((0..self.parts).collect());
        }
        let mut out = Vec::new();
        let mut guard = self.disk.as_ref().map(|d| d.lock().unwrap_or_else(|p| p.into_inner()));
        for g in &self.groups {
            let mut rows: Vec<u64> = items
                .iter()
                .flat_map(|it| router::bloom_index(it, g.k, g.m).collect::<Vec<_>>())
                .collect();
            rows.sort_unstable();
            rows.dedup();
            let mut acc = vec![!0u64; g.words];
            // Bits past the last member are never candidates.
            let tail = g.members.len() % 64;
            if tail != 0 {
                acc[g.words - 1] = (1u64 << tail) - 1;
            }
            for &row in &rows {
                match (&g.ram, guard.as_mut()) {
                    (Some(ram), _) => {
                        let base = row as usize * g.words;
                        for (a, w) in acc.iter_mut().zip(&ram[base..base + g.words]) {
                            *a &= *w;
                        }
                    }
                    (None, Some(r)) => {
                        let rb = g.row_bytes();
                        self.rows_read.fetch_add(1, Ordering::Relaxed);
                        match r.read_range(&g.seg, row * rb, rb, rb) {
                            Ok(b) => {
                                for (a, c) in acc.iter_mut().zip(b.as_chunks::<8>().0) {
                                    *a &= u64::from_le_bytes(*c);
                                }
                            }
                            Err(_) => {
                                // SECURITY: a row that fails its check is not trusted; keep every partition.
                                self.read_errors.fetch_add(1, Ordering::Relaxed);
                                return None;
                            }
                        }
                    }
                    (None, None) => return None,
                }
                if acc.iter().all(|w| *w == 0) {
                    break;
                }
            }
            for (wi, &w) in acc.iter().enumerate() {
                let mut x = w;
                while x != 0 {
                    out.push(g.members[wi * 64 + x.trailing_zeros() as usize] as usize);
                    x &= x - 1;
                }
            }
        }
        out.sort_unstable();
        Some(out)
    }
}

/// Timing summary in microseconds.
#[derive(Debug, Clone, Serialize)]
pub struct Timing {
    pub mean_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
}

fn timing(mut v: Vec<f64>) -> Timing {
    v.sort_by(f64::total_cmp);
    let pct = |p: f64| {
        v.get(((v.len() as f64 - 1.0) * p).round() as usize)
            .copied()
            .unwrap_or(0.0)
    };
    Timing {
        mean_us: v.iter().sum::<f64>() / v.len().max(1) as f64,
        p50_us: pct(0.5),
        p95_us: pct(0.95),
    }
}

/// Parity and latency of the sliced sketch against the per-partition sketches (`nxdb store slice-check`).
#[derive(Debug, Clone, Serialize)]
pub struct SliceCheck {
    pub queries: usize,
    /// Queries whose candidate set was identical in all three modes.
    pub identical: usize,
    /// First 20 query ids that differed.
    pub differing_ids: Vec<String>,
    pub mean_candidates: f64,
    pub per_partition_ram: Timing,
    pub sliced_ram: Timing,
    pub sliced_disk: Timing,
    pub disk_rows_per_query: f64,
    pub disk_read_errors: u64,
    pub groups: usize,
    pub sliced_mb: f64,
    pub per_partition_sketch_mb: f64,
}

#[derive(Deserialize)]
struct QLine {
    #[serde(default)]
    id: String,
    query: String,
}

/// Runs every query's sketch pass three ways (per-partition sketches in RAM, sliced in RAM, sliced on disk) and
/// compares the candidate sets. Read-only.
pub fn check(store_dir: &Path, queries: &Path, limit: usize) -> Result<SliceCheck, String> {
    let qs: Vec<QLine> = router::read_lines(queries)?;
    let qs = &qs[..qs.len().min(limit)];
    let per = Store::open_with(store_dir, store::MAX_SKETCH_RAM_MB, SlicedUse::Off)?;
    if !per.sketches_in_ram {
        return Err("per-partition sketches do not fit the largest RAM cap".into());
    }
    let ram = Store::open_with(store_dir, 0, SlicedUse::Ram)?;
    let disk = Store::open_with(store_dir, 0, SlicedUse::Disk)?;
    let (mut t_per, mut t_ram, mut t_disk) = (Vec::new(), Vec::new(), Vec::new());
    let (mut identical, mut differing, mut cands) = (0usize, Vec::new(), 0usize);
    let rows0 = disk.index.sliced().map_or(0, |s| s.rows_read());
    for q in qs {
        let t = Instant::now();
        let a = per.index.sketch_pass(&q.query, None);
        t_per.push(t.elapsed().as_secs_f64() * 1e6);
        let t = Instant::now();
        let b = ram.index.sketch_pass(&q.query, None);
        t_ram.push(t.elapsed().as_secs_f64() * 1e6);
        let t = Instant::now();
        let c = disk.index.sketch_pass(&q.query, None);
        t_disk.push(t.elapsed().as_secs_f64() * 1e6);
        cands += a.len();
        if a == b && a == c {
            identical += 1;
        } else if differing.len() < 20 {
            differing.push(q.id.chars().take(64).collect());
        }
    }
    let s = disk.index.sliced().ok_or("no sliced sketch")?;
    let n = qs.len().max(1) as f64;
    Ok(SliceCheck {
        queries: qs.len(),
        identical,
        differing_ids: differing,
        mean_candidates: cands as f64 / n,
        per_partition_ram: timing(t_per),
        sliced_ram: timing(t_ram),
        sliced_disk: timing(t_disk),
        disk_rows_per_query: (s.rows_read() - rows0) as f64 / n,
        disk_read_errors: s.read_errors(),
        groups: s.group_count(),
        sliced_mb: s.bytes() as f64 / 1e6,
        per_partition_sketch_mb: per.index.sketch_bytes() as f64 / 1e6,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::sketch_of;

    #[test]
    fn plan_merges_free_and_down_to_max_groups() {
        // A tiny filter merges into the next size for free (both fit one word per row); merging into a group whose
        // row word is full costs bytes, so it is left alone while the group count is within the limit.
        let mut sizes = vec![(64, 3), (128, 3), (128, 3)];
        sizes.extend(std::iter::repeat_n((1 << 16, 3), 64));
        let g = plan_groups(&sizes, 4);
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].1, 128);
        assert_eq!(g[0].2, vec![0, 1, 2]);
        // Spare room in the big group's row word: the small ones merge for free.
        let g = plan_groups(&[(64, 3), (128, 3), (1 << 16, 3)], 4);
        assert_eq!(g.len(), 1);
        // max_groups 1 forces full replication into the largest size.
        let g = plan_groups(&sizes, 1);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].2, (0..67).collect::<Vec<u32>>());
        // Different k never merge.
        let g = plan_groups(&[(64, 3), (128, 2)], 1);
        assert_eq!(g.len(), 2);
    }

    #[test]
    fn words_reader_streams_little_endian() {
        let w = [0x0102_0304_0506_0708u64, 0x1112_1314_1516_1718];
        let mut out = Vec::new();
        WordsLe { words: &w, pos: 0 }.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 16);
        assert_eq!(out[0], 0x08);
        assert_eq!(out[15], 0x11);
    }

    #[test]
    fn replicated_rows_answer_like_each_filter() {
        // Filters of different sizes, replicated into one m: the sliced AND equals Bloom::contains per filter.
        let mk = |n: usize, seed: u64| -> (Bloom, Vec<Vec<u8>>) {
            let grams: Vec<Vec<u8>> = (0..n).map(|i| format!("w{seed} x{i}").into_bytes()).collect();
            (sketch_of(&grams, 4), grams)
        };
        let filters: Vec<(Bloom, Vec<Vec<u8>>)> = vec![mk(10, 1), mk(300, 2), mk(40, 3), mk(1000, 4)];
        let sizes: Vec<(u64, u32)> = filters.iter().map(|(b, _)| (b.m(), b.k())).collect();
        for max_groups in [1, 2, 4] {
            let plan = plan_groups(&sizes, max_groups);
            let mut groups = Vec::new();
            for (k, m, members) in &plan {
                let words = words_for(members.len());
                let mut rows = vec![0u64; *m as usize * words];
                for (j, &p) in members.iter().enumerate() {
                    let b = &filters[p as usize].0;
                    for r in 0..*m {
                        if b.bit(r & (b.m() - 1)) {
                            rows[r as usize * words + j / 64] |= 1 << (j % 64);
                        }
                    }
                }
                groups.push(Group {
                    m: *m,
                    k: *k,
                    members: members.clone(),
                    words,
                    seg: String::new(),
                    ram: Some(rows),
                });
            }
            let s = SlicedSketch {
                parts: filters.len(),
                groups,
                disk: None,
                read_errors: AtomicU64::new(0),
                rows_read: AtomicU64::new(0),
                bytes: 0,
            };
            for probe in [
                vec![b"w2 x5".to_vec()],
                vec![b"w4 x999".to_vec(), b"w4 x1".to_vec()],
                vec![b"nothing here".to_vec()],
                vec![b"w1 x3".to_vec()],
            ] {
                let want: Vec<usize> = (0..filters.len())
                    .filter(|&p| probe.iter().all(|g| filters[p].0.contains(g)))
                    .collect();
                assert_eq!(s.pass(&probe).unwrap(), want, "max_groups {max_groups}");
            }
            assert_eq!(s.pass(&[]).unwrap(), vec![0, 1, 2, 3]);
        }
    }
}
