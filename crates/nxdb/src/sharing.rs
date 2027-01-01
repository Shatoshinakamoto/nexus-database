// =============================================================================
// File: crates/nxdb/src/sharing.rs
// Purpose: NXDB-62 — Content-addressed sharing across models. Identical tensors
//          or weights (shared vision towers, tokenizers, base weights + adapters)
//          are stored once by SHA-256 in a verified `.nxdbp` blob store with
//          per-model reference counts. Removing one model leaves all other
//          models bit-identical and only unreferenced blobs are garbage-collected.
//          `add_file` / `export_file` do this for whole GGUF and safetensors files, tensor by tensor (`nxdb share`).
// Inputs:  store directory, model_id, named byte slices or a model file (untrusted: parsed with the bounded readers).
// Outputs: ShareReport, GcReport, verified byte reads, rebuilt files.
// Security:
//   - CWE-22: model_id and item names are bounded; blob paths are strictly
//     64-char lowercase hex SHA-256 digests under `blobs/`.
//   - NIST SI-7 / CWE-345: every blob is stored in a verified NXDB partition
//     and re-hashed on read; a blob that is shared again is re-hashed first, and a rebuilt file must have the
//     SHA-256 of the file that was added.
//   - CWE-367 / CWE-662: one writer at a time (OS advisory lock on `share.lock`, released by the OS on a crash);
//     the index is re-read under the lock and saved before any blob is deleted.
//   - CWE-400: files are streamed in chunks, never loaded whole; tensor counts are capped by the parsers.
// Dependencies: partition.rs, gguf.rs, safetensors.rs, sha2, serde, std.
// =============================================================================

use crate::partition::{hex, manifest_room, PartitionReader, PartitionWriter, SegmentKind, DEFAULT_CHUNK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ShareIndex {
    /// `sha256 -> set of model_ids referencing this blob`
    blobs: BTreeMap<String, BTreeSet<String>>,
    /// `model_id -> list of (item_name, sha256, byte_len)`
    models: BTreeMap<String, Vec<ModelItemRef>>,
    /// `model_id -> SHA-256 of the whole file` for models added with [`SharedStore::add_file`].
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// What one model looks like in the store (`nxdb share list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelSummary {
    pub model_id: String,
    pub parts: usize,
    pub bytes: u64,
    /// SHA-256 of the added file; absent for models registered from memory.
    pub file_sha256: Option<String>,
}

/// The whole store: what the models add up to, and what is stored once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreSummary {
    pub models: Vec<ModelSummary>,
    pub model_bytes: u64,
    pub stored_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelItemRef {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareReport {
    pub model_id: String,
    pub total_bytes: u64,
    pub stored_new_bytes: u64,
    pub deduplicated_bytes: u64,
    pub unique_blobs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub removed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_blobs: usize,
}

pub struct SharedStore {
    root: PathBuf,
    index: ShareIndex,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.contains("..")
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.chars().any(char::is_control)
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl SharedStore {
    /// Opens or initializes a content-addressed shared store at `root`.
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("blobs")).map_err(|e| format!("create shared store: {e}"))?;
        let mut store = Self {
            root: root.to_path_buf(),
            index: ShareIndex::default(),
        };
        store.reload()?;
        Ok(store)
    }

    /// Reads the index from disk (absent: an empty store).
    fn reload(&mut self) -> Result<(), String> {
        let path = self.root.join("index.json");
        self.index = if path.is_file() {
            let len = fs::metadata(&path).map_err(|e| format!("read index.json: {e}"))?.len();
            // SECURITY: a hostile or damaged index is not read into memory without a limit (CWE-400).
            if len > MAX_INDEX_BYTES {
                return Err("index.json is larger than the 256 MiB limit".into());
            }
            let raw = fs::read(&path).map_err(|e| format!("read index.json: {e}"))?;
            serde_json::from_slice(&raw).map_err(|e| format!("parse index.json: {e}"))?
        } else {
            ShareIndex::default()
        };
        Ok(())
    }

    /// Takes the store's write lock (waiting up to 5 s) and re-reads the index, so that a change made by another
    /// process since `open` is kept. Without this, two writers drop each other's references and a later removal
    /// deletes blobs that a model still needs.
    fn lock(&mut self) -> Result<File, String> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("share.lock"))
            .map_err(|e| format!("open share.lock: {e}"))?;
        let started = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if started.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => return Err("another process is changing this store; try again".into()),
                Err(TryLockError::Error(e)) => return Err(format!("lock share.lock: {e}")),
            }
        }
        self.reload()?;
        Ok(f)
    }

    fn blob_path(&self, sha: &str) -> Result<PathBuf, String> {
        if !valid_hex64(sha) {
            return Err("invalid blob sha256".into());
        }
        Ok(self.root.join("blobs").join(format!("{sha}.nxdbp")))
    }

    fn save_index(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.index).map_err(|e| format!("encode index: {e}"))?;
        let tmp = self.root.join(format!("index.json.tmp.{}", std::process::id()));
        // Synced before the rename, so a crash leaves the old index or the new one, never an empty file.
        File::create(&tmp)
            .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
            .map_err(|e| format!("write index tmp: {e}"))?;
        fs::rename(&tmp, self.root.join("index.json")).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename index: {e}")
        })?;
        Ok(())
    }

    /// Registers `model_id` with its named byte items, storing each unique SHA-256 blob once.
    pub fn register_model(&mut self, model_id: &str, items: &[(&str, &[u8])]) -> Result<ShareReport, String> {
        if !valid_id(model_id) {
            return Err("invalid model_id".into());
        }
        let _lock = self.lock()?;
        // Replacing a model in place would leave its old blobs marked as used for ever.
        if self.index.models.contains_key(model_id) {
            return Err("model_id is already in the store; remove it first".into());
        }
        let mut refs = Vec::with_capacity(items.len());
        let mut total_bytes = 0u64;
        let mut stored_new_bytes = 0u64;
        let mut deduplicated_bytes = 0u64;

        for &(name, data) in items {
            if !valid_id(name) {
                return Err(format!("invalid item name: {name}"));
            }
            let sha = hex(&Sha256::digest(data));
            let len = data.len() as u64;
            total_bytes = total_bytes.checked_add(len).ok_or("size overflow")?;
            let bp = self.blob_path(&sha)?;
            if bp.is_file() {
                self.check_blob(&sha, len)?;
                deduplicated_bytes = deduplicated_bytes.checked_add(len).ok_or("size overflow")?;
            } else {
                // The usual chunks, and room for the hash of each: one chunk "as large as the data" is refused for most sizes.
                let room = manifest_room(65_536, len, DEFAULT_CHUNK);
                let mut w = PartitionWriter::create(&bp, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
                w.set_attr("blob_sha256", &sha);
                let mut cur = Cursor::new(data);
                w.add_segment("blob/data", SegmentKind::Extent, BTreeMap::new(), &mut cur, len)
                    .map_err(|e| e.to_string())?;
                w.finish().map_err(|e| e.to_string())?;
                stored_new_bytes = stored_new_bytes.checked_add(len).ok_or("size overflow")?;
            }
            self.index
                .blobs
                .entry(sha.clone())
                .or_default()
                .insert(model_id.to_string());
            refs.push(ModelItemRef {
                name: name.to_string(),
                sha256: sha,
                bytes: len,
            });
        }
        self.index.models.insert(model_id.to_string(), refs);
        self.save_index()?;
        Ok(ShareReport {
            model_id: model_id.to_string(),
            total_bytes,
            stored_new_bytes,
            deduplicated_bytes,
            unique_blobs: self.index.blobs.len(),
        })
    }

    /// Reads and verifies one item belonging to `model_id` by name.
    pub fn read_item(&self, model_id: &str, name: &str, max_len: u64) -> Result<Vec<u8>, String> {
        let items = self.index.models.get(model_id).ok_or("unknown model_id")?;
        let item = items.iter().find(|i| i.name == name).ok_or("unknown item")?;
        let bp = self.blob_path(&item.sha256)?;
        let mut r = PartitionReader::open(&bp).map_err(|e| e.to_string())?;
        let seg_len = r.segment("blob/data").ok_or("missing blob/data")?.length;
        let bytes = r
            .read_range("blob/data", 0, seg_len, max_len)
            .map_err(|e| e.to_string())?;
        let got_sha = hex(&Sha256::digest(&bytes));
        if got_sha != item.sha256 {
            return Err("blob sha256 mismatch".into());
        }
        Ok(bytes)
    }

    /// Removes `model_id` and garbage-collects only blobs no longer referenced by any remaining model.
    ///
    /// The index is saved BEFORE any blob is deleted: a crash in between leaves unused files (collected by the next
    /// removal), never a model that points at a deleted blob.
    pub fn remove_model(&mut self, model_id: &str) -> Result<GcReport, String> {
        let _lock = self.lock()?;
        if self.index.models.remove(model_id).is_none() {
            return Err("unknown model_id".into());
        }
        self.index.files.remove(model_id);
        self.index.blobs.retain(|_, owners| {
            owners.remove(model_id);
            !owners.is_empty()
        });
        self.save_index()?;
        let (mut removed_blobs, mut reclaimed_bytes) = (0usize, 0u64);
        for entry in fs::read_dir(self.root.join("blobs")).map_err(|e| format!("list blobs: {e}"))? {
            let entry = entry.map_err(|e| format!("list blobs: {e}"))?;
            let name = entry.file_name();
            // SECURITY: only files named like a blob of this store are ever deleted (CWE-22, CWE-73).
            let Some(sha) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".nxdbp"))
                .filter(|n| valid_hex64(n))
            else {
                continue;
            };
            if self.index.blobs.contains_key(sha) {
                continue;
            }
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(entry.path()).is_ok() {
                removed_blobs += 1;
                reclaimed_bytes += len;
            }
        }
        Ok(GcReport {
            removed_blobs,
            reclaimed_bytes,
            remaining_blobs: self.index.blobs.len(),
        })
    }

    /// Hashes a stored blob in chunks and refuses it unless it holds exactly the named bytes.
    fn check_blob(&self, sha: &str, len: u64) -> Result<(), String> {
        self.copy_blob(sha, len, &mut std::io::sink(), &mut Sha256::new())
    }

    /// Streams blob `sha` (`len` bytes) into `out`, adding it to `whole`, and checks the blob's own SHA-256.
    fn copy_blob(&self, sha: &str, len: u64, out: &mut dyn Write, whole: &mut Sha256) -> Result<(), String> {
        let mut r = PartitionReader::open(&self.blob_path(sha)?).map_err(|e| e.to_string())?;
        if r.segment("blob/data").ok_or("missing blob/data")?.length != len {
            return Err(format!("stored blob {sha} has the wrong length"));
        }
        let mut own = Sha256::new();
        let mut at = 0u64;
        while at < len {
            let step = (len - at).min(COPY_STEP);
            let bytes = r
                .read_range("blob/data", at, step, COPY_STEP)
                .map_err(|e| e.to_string())?;
            own.update(&bytes);
            whole.update(&bytes);
            out.write_all(&bytes).map_err(|e| format!("write output: {e}"))?;
            at += step;
        }
        if hex(&own.finalize()) != sha {
            return Err(format!("stored blob {sha} does not match its SHA-256"));
        }
        Ok(())
    }

    /// Adds a GGUF or safetensors file as `model_id`, one blob per tensor (plus one for the header), so tensors that
    /// another file in the store already holds are not written again. The file is streamed and left untouched.
    ///
    /// Errors: unknown or damaged file, a `model_id` already in use, another writer, or a file that changes while it
    /// is read. On an error nothing is recorded (blobs already written are collected by the next removal).
    pub fn add_file(&mut self, model_id: &str, source: &Path) -> Result<ShareReport, String> {
        if !valid_id(model_id) {
            return Err("invalid model_id".into());
        }
        let cuts = part_starts(source)?;
        let _lock = self.lock()?;
        if self.index.models.contains_key(model_id) {
            return Err("model_id is already in the store; remove it first".into());
        }
        let mut file = File::open(source).map_err(|e| format!("open model file: {e}"))?;
        let mut whole = Sha256::new();
        let mut refs = Vec::with_capacity(cuts.len());
        let (mut total_bytes, mut stored_new_bytes, mut deduplicated_bytes) = (0u64, 0u64, 0u64);
        for (i, pair) in cuts.windows(2).enumerate() {
            let (start, len) = (pair[0], pair[1] - pair[0]);
            file.seek(SeekFrom::Start(start))
                .map_err(|e| format!("read model file: {e}"))?;
            let sha = hash_next(&mut file, len, &mut whole)?;
            let bp = self.blob_path(&sha)?;
            if bp.is_file() {
                self.check_blob(&sha, len)?;
                deduplicated_bytes += len;
            } else {
                file.seek(SeekFrom::Start(start))
                    .map_err(|e| format!("read model file: {e}"))?;
                let room = manifest_room(65_536, len, DEFAULT_CHUNK);
                let mut w = PartitionWriter::create(&bp, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
                w.set_attr("blob_sha256", &sha);
                w.add_segment(
                    "blob/data",
                    SegmentKind::Extent,
                    BTreeMap::new(),
                    &mut (&mut file).take(len),
                    len,
                )
                .map_err(|e| e.to_string())?;
                w.finish().map_err(|e| e.to_string())?;
                // The bytes written are the second read of the file: check they are the bytes that were hashed.
                if let Err(e) = self.check_blob(&sha, len) {
                    let _ = fs::remove_file(&bp);
                    return Err(format!("the model file changed while it was read: {e}"));
                }
                stored_new_bytes += len;
            }
            total_bytes += len;
            self.index
                .blobs
                .entry(sha.clone())
                .or_default()
                .insert(model_id.to_string());
            refs.push(ModelItemRef {
                name: format!("part/{i}"),
                sha256: sha,
                bytes: len,
            });
        }
        self.index.models.insert(model_id.to_string(), refs);
        self.index.files.insert(model_id.to_string(), hex(&whole.finalize()));
        self.save_index()?;
        Ok(ShareReport {
            model_id: model_id.to_string(),
            total_bytes,
            stored_new_bytes,
            deduplicated_bytes,
            unique_blobs: self.index.blobs.len(),
        })
    }

    /// Rebuilds the file added as `model_id` at `dest`, which must not exist. Returns its length. The output is
    /// published only when every blob and the whole file match their recorded SHA-256 (NIST SI-7).
    pub fn export_file(&mut self, model_id: &str, dest: &Path) -> Result<u64, String> {
        // Locked so that a removal cannot delete blobs while they are being read.
        let _lock = self.lock()?;
        let items = self.index.models.get(model_id).ok_or("unknown model_id")?;
        let want = self
            .index
            .files
            .get(model_id)
            .ok_or("this model was not added from a file")?;
        if dest.exists() {
            return Err("destination exists; refusing to overwrite".into());
        }
        let mut tmp = dest.as_os_str().to_owned();
        tmp.push(format!(".tmp.{}", std::process::id()));
        let tmp = PathBuf::from(tmp);
        // SECURITY: `create_new` never follows or overwrites an existing file or link (CWE-59).
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create output: {e}"))?;
        let done = (|| {
            let mut whole = Sha256::new();
            let mut total = 0u64;
            for item in items {
                self.copy_blob(&item.sha256, item.bytes, &mut out, &mut whole)?;
                total += item.bytes;
            }
            if &hex(&whole.finalize()) != want {
                return Err("rebuilt file does not match the added file's SHA-256".to_string());
            }
            out.sync_all().map_err(|e| format!("write output: {e}"))?;
            // A hard link refuses an existing name, unlike a rename.
            fs::hard_link(&tmp, dest).map_err(|e| format!("publish output: {e}"))?;
            Ok(total)
        })();
        let _ = fs::remove_file(&tmp);
        done
    }

    /// Lists the models, what they add up to, and the bytes actually held.
    pub fn summary(&self) -> StoreSummary {
        let mut held = BTreeMap::new();
        let mut models = Vec::with_capacity(self.index.models.len());
        for (model_id, items) in &self.index.models {
            for item in items {
                held.insert(&item.sha256, item.bytes);
            }
            models.push(ModelSummary {
                model_id: model_id.clone(),
                parts: items.len(),
                bytes: items.iter().map(|i| i.bytes).fold(0, u64::saturating_add),
                file_sha256: self.index.files.get(model_id).cloned(),
            });
        }
        StoreSummary {
            model_bytes: models.iter().map(|m| m.bytes).fold(0, u64::saturating_add),
            stored_bytes: held.values().copied().fold(0, u64::saturating_add),
            models,
        }
    }
}

const MAX_INDEX_BYTES: u64 = 256 << 20;
const COPY_STEP: u64 = 4 << 20;

/// Hashes the next `len` bytes of `src` (also into `whole`); a shorter file is refused.
fn hash_next(src: &mut File, len: u64, whole: &mut Sha256) -> Result<String, String> {
    let mut own = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        src.read_exact(&mut buf[..n])
            .map_err(|e| format!("read model file: {e}"))?;
        own.update(&buf[..n]);
        whole.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(hex(&own.finalize()))
}

/// Where the parts of a model file begin: 0, the start of every tensor, and the file length. A tensor's part runs
/// to the next tensor, so alignment padding travels with it and the parts cover the file exactly.
fn part_starts(source: &Path) -> Result<Vec<u64>, String> {
    let mut magic = [0u8; 4];
    File::open(source)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|e| format!("read model file: {e}"))?;
    // SECURITY: both parsers bound every count and offset and refuse overlaps (CWE-20, CWE-787).
    let (mut cuts, file_len) = if &magic == b"GGUF" {
        let l = crate::gguf::read_layout(source).map_err(|e| e.to_string())?;
        (
            l.tensors.iter().map(|t| l.data_start + t.offset).collect::<Vec<_>>(),
            l.file_len,
        )
    } else {
        let h = crate::safetensors::parse_header(source, &crate::safetensors::Limits::default())?;
        (
            h.tensors.iter().map(|t| h.data_start + t.begin).collect::<Vec<_>>(),
            h.file_len,
        )
    };
    cuts.push(0);
    cuts.push(file_len);
    cuts.sort_unstable();
    cuts.dedup();
    Ok(cuts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-share-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn shared_blobs_deduplicate_and_gc_only_unreferenced() {
        let d = tmp("dedup");
        let base_w: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let lora_a = vec![1u8; 512];
        let lora_b = vec![2u8; 512];

        let mut store = SharedStore::open(&d).unwrap();
        let r1 = store
            .register_model("model-a", &[("base.weight", &base_w), ("lora.weight", &lora_a)])
            .unwrap();
        assert_eq!(r1.stored_new_bytes, 8704);
        assert_eq!(r1.deduplicated_bytes, 0);
        assert_eq!(r1.unique_blobs, 2);

        let r2 = store
            .register_model("model-b", &[("base.weight", &base_w), ("lora.weight", &lora_b)])
            .unwrap();
        assert_eq!(r2.stored_new_bytes, 512);
        assert_eq!(r2.deduplicated_bytes, 8192);
        assert_eq!(r2.unique_blobs, 3);

        // Removing model-a only removes lora_a; base_w stays intact for model-b.
        let gc1 = store.remove_model("model-a").unwrap();
        assert_eq!(gc1.removed_blobs, 1);
        assert_eq!(gc1.remaining_blobs, 2);
        assert_eq!(store.read_item("model-b", "base.weight", 1 << 20).unwrap(), base_w);
        assert_eq!(store.read_item("model-b", "lora.weight", 1 << 20).unwrap(), lora_b);

        // Removing model-b collects the remaining 2 blobs.
        let gc2 = store.remove_model("model-b").unwrap();
        assert_eq!(gc2.removed_blobs, 2);
        assert_eq!(gc2.remaining_blobs, 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tampered_blob_is_refused_on_read() {
        let d = tmp("tamper");
        let w = vec![42u8; 256];
        let mut store = SharedStore::open(&d).unwrap();
        store.register_model("m", &[("w", &w)]).unwrap();
        let sha = store.index.models["m"][0].sha256.clone();
        let bp = store.blob_path(&sha).unwrap();
        let mut raw = fs::read(&bp).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&bp, &raw).unwrap();
        assert!(store.read_item("m", "w", 1 << 20).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    /// A small safetensors file holding the given U8 tensors.
    fn st_file(path: &Path, tensors: &[(&str, &[u8])]) {
        let (mut head, mut data) = (Vec::new(), Vec::new());
        for (name, bytes) in tensors {
            head.push(format!(
                "\"{name}\":{{\"dtype\":\"U8\",\"shape\":[{}],\"data_offsets\":[{},{}]}}",
                bytes.len(),
                data.len(),
                data.len() + bytes.len()
            ));
            data.extend_from_slice(bytes);
        }
        let head = format!("{{{}}}", head.join(","));
        let mut out = (head.len() as u64).to_le_bytes().to_vec();
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&data);
        fs::write(path, out).unwrap();
    }

    #[test]
    fn files_share_tensors_and_rebuild_bit_identical() {
        let d = tmp("files");
        let (same, a, b) = (vec![7u8; 100_000], vec![1u8; 500], vec![2u8; 500]);
        st_file(&d.join("a.safetensors"), &[("embed", &same), ("head", &a)]);
        st_file(&d.join("b.safetensors"), &[("embed", &same), ("head", &b)]);
        let mut s = SharedStore::open(&d.join("store")).unwrap();
        s.add_file("a", &d.join("a.safetensors")).unwrap();
        let r = s.add_file("b", &d.join("b.safetensors")).unwrap();
        // The header and the shared tensor are already there; only the 500-byte tensor is new.
        assert_eq!(r.stored_new_bytes, 500);
        assert!(
            s.add_file("b", &d.join("b.safetensors")).is_err(),
            "an id is not replaced in place"
        );
        let sum = s.summary();
        assert_eq!(sum.models.len(), 2);
        assert!(sum.stored_bytes < sum.model_bytes - 100_000 + 1);
        s.remove_model("a").unwrap();
        s.export_file("b", &d.join("out")).unwrap();
        assert_eq!(
            fs::read(d.join("out")).unwrap(),
            fs::read(d.join("b.safetensors")).unwrap()
        );
        assert!(
            s.export_file("b", &d.join("out")).is_err(),
            "an existing file is not overwritten"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_second_handle_keeps_the_first_ones_models() {
        let d = tmp("two-writers");
        let w = vec![3u8; 4096];
        let mut first = SharedStore::open(&d).unwrap();
        let mut second = SharedStore::open(&d).unwrap();
        first.register_model("one", &[("w", &w)]).unwrap();
        second.register_model("two", &[("w", &w)]).unwrap();
        second.remove_model("two").unwrap();
        assert_eq!(
            SharedStore::open(&d).unwrap().read_item("one", "w", 1 << 20).unwrap(),
            w
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_blob_is_not_shared_and_not_exported() {
        let d = tmp("damaged");
        let w = vec![9u8; 2048];
        st_file(&d.join("m.safetensors"), &[("w", &w)]);
        let mut s = SharedStore::open(&d.join("store")).unwrap();
        s.add_file("m", &d.join("m.safetensors")).unwrap();
        let sha = s.index.models["m"][1].sha256.clone();
        let bp = s.blob_path(&sha).unwrap();
        let mut raw = fs::read(&bp).unwrap();
        *raw.last_mut().unwrap() ^= 0xff;
        fs::write(&bp, &raw).unwrap();
        assert!(s.add_file("again", &d.join("m.safetensors")).is_err());
        assert!(s.export_file("m", &d.join("out")).is_err());
        assert!(!d.join("out").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
