// =============================================================================
// File: crates/nxdb/src/hetero.rs
// Purpose: NXDB-45, homogeneous and heterogeneous stores (plan section 2.10). Three small pieces:
//          1. `nxdb-kinds-v1`: an optional sidecar record (`kinds.json` inside a model folder) that says, for the
//             model and for each of its partitions, the family, modality, executor and layer kind (attention / MoE /
//             Mamba / ...), and for adapters or experts the base they belong to. Old `nxdb-model-v1` folders have no
//             sidecar and open exactly as before (model.rs is not touched); `derive_kinds` rebuilds the record from
//             the model's own tensor names.
//          2. `pick_executor`: chooses the runtime profile (`standard_proxy`, `native_nexus`, `mamba_hybrid`, the
//             execution modes of nexus-engine `ModelExecutionMode`) from catalog fields only: layer kinds, family,
//             source format, ternary flag. It never reads weights.
//          3. A bundle: one store folder `<id>/` per model plus `bundle.json` (`nxdb-bundle-v1`), holding many models of
//             one family (sizes, adapters, experts) or of several families. Each model keeps its own folder and root,
//             so a bundle serves each model exactly like a separate store (`bundle_check` proves the roots), and
//             `bundle_to_nxm` writes a bundle as one `.nxm` v2.1 composite with one declared component per model
//             (nxm_interop.rs).
// Inputs:  model folders and sidecar / index JSON (UNTRUSTED: peers, downloads); ids and paths from the operator.
// Outputs: new files and folders only (never overwrites).
// Trust boundary: JSON is size-capped (1 MiB), parsed with `deny_unknown_fields` and enums (unknown values refused),
//          ids and layer lists are bounded; a sidecar must agree with the model it sits in (CWE-20, CWE-400, CWE-345).
// Security controls: the sidecar describes, it never authorises: the executor is picked from fields, and a sidecar
//          that disagrees with the model's tensors is refused, so a record cannot send a model to a runtime that
//          does not fit it (CWE-693). Copies are published with a temp folder + rename, never over an existing
//          folder (CWE-367, CWE-459). Folder roots (nxm_interop::folder_root) prove a copied model is byte-identical.
// Dependencies: model.rs, nxm_interop.rs, partition.rs; serde, serde_json (pinned). No new dependency.
// =============================================================================

use crate::model::Model;
use crate::nxm_interop::{folder_root, pack_folders, FolderInput, Limits, NexusView};
use crate::partition::temp_path_for;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Sidecar file name inside a model folder, and its format string.
pub const SIDECAR: &str = "kinds.json";
pub const KINDS_FORMAT: &str = "nxdb-kinds-v1";
/// Bundle index file name and format string.
pub const BUNDLE_FILE: &str = "bundle.json";
pub const BUNDLE_FORMAT: &str = "nxdb-bundle-v1";
const MAX_JSON: u64 = 1 << 20;
const MAX_MODELS: usize = 1024;
const MAX_PARTS: usize = 100_002;

/// What the model reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    Text,
    Vision,
    Audio,
    ImageGen,
    VideoGen,
    Embedding,
}

/// Runtime profile (names match nexus-engine `ModelExecutionMode`; `fourth_mode` is the owner's choice, never picked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Executor {
    StandardProxy,
    NativeNexus,
    MambaHybrid,
}

/// What a layer is (names follow `.nexus` `LayerKind`, plus `other`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    AttentionMlp,
    AttentionMoe,
    MambaSsm,
    Mamba2,
    GatedDeltaNet,
    Other,
}

impl LayerKind {
    /// Layers with recurrent state (the runtime keeps O(1) state per layer instead of a KV cache).
    pub fn recurrent(self) -> bool {
        matches!(self, Self::MambaSsm | Self::Mamba2 | Self::GatedDeltaNet)
    }
    /// Maps a `.nexus` layer kind string; an unknown string is `Other` (never an error: new kinds must not break a view).
    pub fn from_nexus(s: &str) -> Self {
        match s {
            "attention_mlp" => Self::AttentionMlp,
            "attention_moe" => Self::AttentionMoe,
            "mamba_ssm" => Self::MambaSsm,
            "mamba2" => Self::Mamba2,
            "gated_delta_net" => Self::GatedDeltaNet,
            _ => Self::Other,
        }
    }
}

/// How this model relates to others in a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Base,
    Adapter,
    Expert,
}

/// One partition's record: model-relative path and the kind of layer it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartKind {
    pub part: String,
    pub layer: Option<u32>,
    pub layer_kind: LayerKind,
}

/// The `kinds.json` sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelKinds {
    pub format: String,
    pub family: String,
    pub modality: Modality,
    pub executor: Executor,
    pub role: Role,
    /// Id of the base model in the same bundle, for adapters and experts.
    pub base: Option<String>,
    pub parts: Vec<PartKind>,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_family(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Catalog fields of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub family: String,
    pub modality: Modality,
    /// Empty when the catalog has no layer list yet (the family hint is used).
    pub layer_kinds: Vec<LayerKind>,
    /// Source format of the stored weights: `gguf`, `safetensors` or `nexus`.
    pub source: String,
    pub ternary: bool,
}

/// Families whose layers are recurrent (used only when the layer list is missing).
const RECURRENT_FAMILIES: [&str; 9] = [
    "mamba",
    "mamba2",
    "jamba",
    "falcon_h1",
    "granitehybrid",
    "qwen35",
    "nemotron_h",
    "zamba2",
    "rwkv7",
];

/// Picks the executor from catalog fields. Order matters and is the documented rule:
/// 1. any recurrent layer (or, with no layer list, a recurrent family) -> `mamba_hybrid` (even when ternary: the
///    recurrent state path decides what can run it);
/// 2. ternary weights or a `.nexus` source -> `native_nexus` (the packed-ternary / mmap kernels);
/// 3. everything else -> `standard_proxy`.
///
/// Security: reads fields only; unknown strings fall to rule 3, the most conservative profile (CWE-693).
pub fn pick_executor(r: &Request) -> Executor {
    let recurrent = if r.layer_kinds.is_empty() {
        RECURRENT_FAMILIES.contains(&r.family.as_str())
    } else {
        r.layer_kinds.iter().any(|k| k.recurrent())
    };
    if recurrent {
        Executor::MambaHybrid
    } else if r.ternary || r.source == "nexus" {
        Executor::NativeNexus
    } else {
        Executor::StandardProxy
    }
}

/// Layer kinds of a `.nexus` file (execution order), from its read-only view.
pub fn kinds_from_nexus(v: &NexusView) -> Vec<LayerKind> {
    v.layer_kinds.iter().map(|k| LayerKind::from_nexus(k)).collect()
}

/// Builds the record from the model's own tensor names (no sidecar needed; old stores keep working).
/// Per layer: any `ssm_` tensor -> Mamba; stacked expert tensors -> MoE; `attn_` -> attention + MLP; else `other`.
pub fn derive_kinds(m: &Model, modality: Modality, ternary: bool) -> ModelKinds {
    let mut parts = Vec::new();
    let mut kinds = Vec::new();
    for l in 0..m.schema.layers {
        let names: Vec<&str> = m
            .schema
            .tensors
            .iter()
            .filter(|t| t.layer == Some(l))
            .map(|t| t.role.as_str())
            .collect();
        let k = if names.iter().any(|n| n.starts_with("ssm_")) {
            LayerKind::MambaSsm
        } else if names.iter().any(|n| n.contains("_exps")) {
            LayerKind::AttentionMoe
        } else if names.iter().any(|n| n.starts_with("attn_")) {
            LayerKind::AttentionMlp
        } else {
            LayerKind::Other
        };
        kinds.push(k);
        parts.push(PartKind {
            part: format!("layers/l{l:05}.nxdbp"),
            layer: Some(l),
            layer_kind: k,
        });
    }
    let family = m.schema.family.clone().unwrap_or_else(|| "unknown".into());
    let executor = pick_executor(&Request {
        family: family.clone(),
        modality,
        layer_kinds: kinds,
        source: m.schema.source.format.clone(),
        ternary,
    });
    ModelKinds {
        format: KINDS_FORMAT.into(),
        family,
        modality,
        executor,
        role: Role::Base,
        base: None,
        parts,
    }
}

fn read_json_capped(p: &Path) -> Result<Vec<u8>, String> {
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("cannot stat {}: {e}", p.display()))?;
    if !md.is_file() || md.len() > MAX_JSON {
        return Err("JSON record is not a small regular file".into());
    }
    std::fs::read(p).map_err(|e| format!("cannot read: {e}"))
}

/// Checks a record against the model it describes: format, names, part list, layer kinds that fit the tensors.
pub fn check_kinds(k: &ModelKinds, m: &Model) -> Result<(), String> {
    if k.format != KINDS_FORMAT || !valid_family(&k.family) || k.parts.len() > MAX_PARTS {
        return Err("kinds record refused (format, family or size)".into());
    }
    if (k.role == Role::Base) != k.base.is_none() || k.base.as_deref().is_some_and(|b| !valid_id(b)) {
        return Err("kinds record: only adapters and experts name a base".into());
    }
    if m.schema.family.as_deref().is_some_and(|f| f != k.family) {
        return Err("kinds record names a different family than the model".into());
    }
    let derived = derive_kinds(m, k.modality, false);
    if k.parts != derived.parts {
        return Err("kinds record does not match the model's layers".into());
    }
    // The executor must be one the layers can run on: a recurrent layer needs `mamba_hybrid`.
    let any_rec = k.parts.iter().any(|p| p.layer_kind.recurrent());
    if any_rec != (k.executor == Executor::MambaHybrid) {
        return Err("kinds record executor does not fit its layer kinds".into());
    }
    Ok(())
}

/// Writes the sidecar into a model folder (never overwrites), after checking it against the model.
pub fn write_sidecar(model_dir: &Path, k: &ModelKinds) -> Result<(), String> {
    let m = Model::open(model_dir)?;
    check_kinds(k, &m)?;
    let dest = model_dir.join(SIDECAR);
    if dest.exists() {
        return Err("sidecar exists; refusing to overwrite".into());
    }
    let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, serde_json::to_vec(k).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write failed: {e}"))?;
    if dest.exists() {
        let _ = std::fs::remove_file(&tmp);
        return Err("sidecar appeared while writing; refusing to overwrite".into());
    }
    std::fs::rename(&tmp, &dest).map_err(|e| format!("write failed: {e}"))
}

/// Reads the sidecar if there is one (`Ok(None)` for old stores), strictly, and checks it against the model.
pub fn read_sidecar(model_dir: &Path) -> Result<Option<ModelKinds>, String> {
    let p = model_dir.join(SIDECAR);
    if std::fs::symlink_metadata(&p).is_err() {
        return Ok(None);
    }
    let k: ModelKinds =
        serde_json::from_slice(&read_json_capped(&p)?).map_err(|e| format!("kinds record refused: {e}"))?;
    check_kinds(&k, &Model::open(model_dir)?)?;
    Ok(Some(k))
}

/// One model in a bundle index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleEntry {
    pub id: String,
    pub family: String,
    pub modality: Modality,
    pub executor: Executor,
    pub role: Role,
    pub base: Option<String>,
    /// `nxm_interop::folder_root` of the model folder.
    pub folder_root: String,
    /// The model's own partition root (`model.nxdbp` Merkle root).
    pub model_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleIndex {
    pub format: String,
    pub models: Vec<BundleEntry>,
}

fn copy_folder(src: &Path, dst: &Path) -> Result<(), String> {
    let io = |e: std::io::Error| format!("copy failed: {e}");
    std::fs::create_dir(dst).map_err(io)?;
    for e in std::fs::read_dir(src).map_err(io)? {
        let e = e.map_err(io)?;
        let md = std::fs::symlink_metadata(e.path()).map_err(io)?;
        let to = dst.join(e.file_name());
        if md.is_dir() {
            copy_folder(&e.path(), &to)?;
        } else if md.is_file() {
            std::fs::copy(e.path(), &to).map_err(io)?;
        } else {
            return Err("model folder holds a link or special file".into());
        }
    }
    Ok(())
}

fn read_index(store: &Path) -> Result<BundleIndex, String> {
    let p = store.join(BUNDLE_FILE);
    if std::fs::symlink_metadata(&p).is_err() {
        return Ok(BundleIndex {
            format: BUNDLE_FORMAT.into(),
            models: vec![],
        });
    }
    let i: BundleIndex =
        serde_json::from_slice(&read_json_capped(&p)?).map_err(|e| format!("bundle index refused: {e}"))?;
    if i.format != BUNDLE_FORMAT || i.models.len() > MAX_MODELS {
        return Err("bundle index refused (format or size)".into());
    }
    Ok(i)
}

fn write_index(store: &Path, i: &BundleIndex) -> Result<(), String> {
    let dest = store.join(BUNDLE_FILE);
    let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, serde_json::to_vec(i).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write failed: {e}"))?;
    std::fs::rename(&tmp, &dest).map_err(|e| format!("write failed: {e}"))
}

/// Adds the model folder `model_dir` to the bundle at `store` (created when missing) under `id`.
/// The folder is copied beside its final name, its folder root is checked equal to the source's, and it is renamed
/// into place; a sidecar (existing or derived) fills the index. Fails when `id` exists or a base is unknown.
pub fn bundle_add(
    store: &Path,
    id: &str,
    model_dir: &Path,
    role: Role,
    base: Option<&str>,
) -> Result<BundleEntry, String> {
    if !valid_id(id) {
        return Err("model id must be [a-z0-9._-]{1,64}".into());
    }
    std::fs::create_dir_all(store).map_err(|e| format!("cannot create store: {e}"))?;
    let mut idx = read_index(store)?;
    if idx.models.len() >= MAX_MODELS || idx.models.iter().any(|e| e.id == id) {
        return Err("bundle is full or the id exists".into());
    }
    if (role == Role::Base) != base.is_none()
        || base.is_some_and(|b| !idx.models.iter().any(|e| e.id == b && e.role == Role::Base))
    {
        return Err("adapters and experts need a base model already in the bundle".into());
    }
    let m = Model::open(model_dir)?;
    let mut kinds = match read_sidecar(model_dir)? {
        Some(k) => k,
        None => derive_kinds(&m, Modality::Text, false),
    };
    kinds.role = role;
    kinds.base = base.map(str::to_string);
    let want = folder_root(model_dir)?;
    let dest = store.join(id);
    if dest.exists() {
        return Err("folder exists; refusing to overwrite".into());
    }
    let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
    let r = copy_folder(model_dir, &tmp).and_then(|_| {
        if folder_root(&tmp)? != want {
            return Err("copied folder differs from its source".into());
        }
        // Role and base are bundle facts: rewrite the sidecar inside the copy only (the source stays as it is).
        let side = tmp.join(SIDECAR);
        let _ = std::fs::remove_file(&side);
        std::fs::write(&side, serde_json::to_vec(&kinds).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    });
    if let Err(e) = r {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &dest).map_err(|e| format!("cannot publish folder: {e}"))?;
    let entry = BundleEntry {
        id: id.into(),
        family: kinds.family,
        modality: kinds.modality,
        executor: kinds.executor,
        role,
        base: base.map(str::to_string),
        folder_root: folder_root(&dest)?,
        model_root: m.root.clone(),
    };
    idx.models.push(entry.clone());
    write_index(store, &idx)?;
    Ok(entry)
}

/// Re-checks every bundle entry against its folder: roots, sidecar, family, executor. Returns the entries.
pub fn bundle_check(store: &Path) -> Result<Vec<BundleEntry>, String> {
    let idx = read_index(store)?;
    let mut seen = BTreeSet::new();
    for e in &idx.models {
        if !valid_id(&e.id) || !seen.insert(e.id.clone()) {
            return Err("bundle ids invalid or duplicated".into());
        }
        let dir = store.join(&e.id);
        let m = Model::open(&dir)?;
        let k = read_sidecar(&dir)?.ok_or("bundle model has no sidecar")?;
        if m.root != e.model_root
            || folder_root(&dir)? != e.folder_root
            || k.family != e.family
            || k.executor != e.executor
            || k.role != e.role
            || k.base != e.base
        {
            return Err(format!("bundle entry {} does not match its folder", e.id));
        }
    }
    Ok(idx.models)
}

/// Writes the bundle as one `.nxm` v2.1 composite with one declared component per model.
pub fn bundle_to_nxm(store: &Path, file_uuid: &str, dest: &Path) -> Result<crate::nxm_interop::PackReport, String> {
    let entries = bundle_check(store)?;
    let inputs: Vec<FolderInput> = entries
        .iter()
        .map(|e| FolderInput {
            id: e.id.clone(),
            name: format!("{}:{}", e.family, e.id),
            folder: store.join(&e.id),
        })
        .collect();
    pack_folders(&inputs, file_uuid, dest, &Limits::default())
}

/// Picks the entry (and so the executor) for a family, optionally one role: the first match in index order.
pub fn bundle_pick<'a>(entries: &'a [BundleEntry], family: &str, role: Role) -> Option<&'a BundleEntry> {
    entries.iter().find(|e| e.family == family && e.role == role)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::import_gguf;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-hetero-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put_str(b: &mut Vec<u8>, s: &str) {
        b.extend((s.len() as u64).to_le_bytes());
        b.extend(s.as_bytes());
    }

    /// Tiny GGUF v3: `arch` family, `layers` blocks; `ssm` layers carry `ssm_*` tensors, the others `attn_q`.
    /// F32 tensors only (type 0, 4 bytes per element), `seed` makes each model's bytes differ.
    fn gguf(path: &Path, arch: &str, kinds: &[&str], seed: u8) -> Vec<u8> {
        let mut tensors: Vec<(String, u64)> =
            vec![("token_embd.weight".into(), 32 * 4), ("output_norm.weight".into(), 8)];
        for (i, k) in kinds.iter().enumerate() {
            match *k {
                "ssm" => {
                    tensors.push((format!("blk.{i}.ssm_in.weight"), 16));
                    tensors.push((format!("blk.{i}.ssm_a"), 8));
                }
                _ => tensors.push((format!("blk.{i}.attn_q.weight"), 16)),
            }
        }
        let mut h = Vec::new();
        h.extend(0x4655_4747u32.to_le_bytes());
        h.extend(3u32.to_le_bytes());
        h.extend((tensors.len() as u64).to_le_bytes());
        h.extend(2u64.to_le_bytes());
        put_str(&mut h, "general.architecture");
        h.extend(8u32.to_le_bytes());
        put_str(&mut h, arch);
        put_str(&mut h, "general.alignment");
        h.extend(4u32.to_le_bytes());
        h.extend(32u32.to_le_bytes());
        let mut off = 0u64;
        let mut offs = Vec::new();
        for (_, n) in &tensors {
            offs.push(off);
            off += n.div_ceil(32) * 32;
        }
        for ((n, el), o) in tensors.iter().zip(&offs) {
            put_str(&mut h, n);
            if n == "token_embd.weight" {
                // A 2-D lookup table (4 columns x 8 rows) so it can be read by row.
                h.extend(2u32.to_le_bytes());
                h.extend(4u64.to_le_bytes());
                h.extend(8u64.to_le_bytes());
            } else {
                h.extend(1u32.to_le_bytes());
                h.extend((el / 4).to_le_bytes());
            }
            h.extend(0u32.to_le_bytes());
            h.extend(o.to_le_bytes());
        }
        while h.len() % 32 != 0 {
            h.push(0);
        }
        let mut data = vec![0u8; off as usize];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(seed);
        }
        h.extend(data);
        std::fs::write(path, &h).unwrap();
        h
    }

    #[test]
    fn old_model_stores_open_without_a_sidecar_and_with_one() {
        let d = tmp("old");
        let src = gguf(&d.join("m.gguf"), "llama", &["attn", "attn"], 1);
        import_gguf(&d.join("m.gguf"), &d.join("m")).unwrap();
        // An nxdb-model-v1 folder written before this module: no sidecar, opens, exports byte-identical.
        assert!(read_sidecar(&d.join("m")).unwrap().is_none());
        let m = Model::open(&d.join("m")).unwrap();
        m.export_gguf(&d.join("back.gguf")).unwrap();
        assert_eq!(std::fs::read(d.join("back.gguf")).unwrap(), src);
        // Add the sidecar: the model still opens and exports the same bytes; root unchanged.
        let root = m.root.clone();
        let k = derive_kinds(&m, Modality::Text, false);
        assert_eq!((k.executor, k.parts.len()), (Executor::StandardProxy, 2));
        write_sidecar(&d.join("m"), &k).unwrap();
        assert!(write_sidecar(&d.join("m"), &k).is_err(), "no overwrite");
        let m2 = Model::open(&d.join("m")).unwrap();
        assert_eq!(m2.root, root);
        m2.export_gguf(&d.join("back2.gguf")).unwrap();
        assert_eq!(std::fs::read(d.join("back2.gguf")).unwrap(), src);
        assert_eq!(read_sidecar(&d.join("m")).unwrap().unwrap(), k);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_sidecar_that_does_not_fit_its_model_is_refused() {
        let d = tmp("bad");
        gguf(&d.join("m.gguf"), "jamba", &["attn", "ssm"], 2);
        import_gguf(&d.join("m.gguf"), &d.join("m")).unwrap();
        let m = Model::open(&d.join("m")).unwrap();
        let k = derive_kinds(&m, Modality::Text, false);
        assert_eq!(k.executor, Executor::MambaHybrid);
        assert_eq!(
            (k.parts[0].layer_kind, k.parts[1].layer_kind),
            (LayerKind::AttentionMlp, LayerKind::MambaSsm)
        );
        let mut bad = k.clone();
        bad.executor = Executor::StandardProxy;
        assert!(check_kinds(&bad, &m).is_err());
        let mut bad = k.clone();
        bad.family = "llama".into();
        assert!(check_kinds(&bad, &m).is_err());
        let mut bad = k.clone();
        bad.parts[1].layer_kind = LayerKind::AttentionMlp;
        assert!(check_kinds(&bad, &m).is_err());
        let mut bad = k.clone();
        bad.base = Some("x".into());
        assert!(check_kinds(&bad, &m).is_err());
        // Unknown field, unknown enum value, oversize file: refused by the parser.
        let good = serde_json::to_string(&k).unwrap();
        for text in [
            good.replace("\"family\"", "\"extra\":1,\"family\""),
            good.replace("mamba_hybrid", "fourth_mode"),
        ] {
            std::fs::write(d.join("m").join(SIDECAR), text).unwrap();
            assert!(read_sidecar(&d.join("m")).is_err());
        }
        std::fs::write(d.join("m").join(SIDECAR), vec![b' '; (MAX_JSON + 1) as usize]).unwrap();
        assert!(read_sidecar(&d.join("m")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn one_bundle_with_three_families_serves_each_model_like_a_separate_store() {
        let d = tmp("bundle");
        // Three families, two sizes of one family, and an adapter-like second model of it.
        let specs: [(&str, &str, &[&str], u8); 5] = [
            ("llama-s", "llama", &["attn", "attn"], 1),
            ("llama-m", "llama", &["attn", "attn", "attn"], 2),
            ("qwen2-s", "qwen2", &["attn", "attn"], 3),
            ("jamba-s", "jamba", &["attn", "ssm", "ssm"], 4),
            ("llama-adapter", "llama", &["attn", "attn"], 5),
        ];
        let mut srcs = Vec::new();
        for (id, arch, kinds, seed) in specs {
            let src = gguf(&d.join(format!("{id}.gguf")), arch, kinds, seed);
            import_gguf(&d.join(format!("{id}.gguf")), &d.join(format!("sep-{id}"))).unwrap();
            srcs.push((id, src));
        }
        let store = d.join("bundle");
        for (id, ..) in specs {
            let (role, base) = if id == "llama-adapter" {
                (Role::Adapter, Some("llama-s"))
            } else {
                (Role::Base, None)
            };
            bundle_add(&store, id, &d.join(format!("sep-{id}")), role, base).unwrap();
        }
        // Adapter before its base, and a duplicate id, are refused.
        assert!(bundle_add(&store, "x", &d.join("sep-llama-s"), Role::Adapter, Some("nope")).is_err());
        assert!(bundle_add(&store, "llama-s", &d.join("sep-llama-s"), Role::Base, None).is_err());
        let entries = bundle_check(&store).unwrap();
        assert_eq!(entries.len(), 5);
        let fams: BTreeSet<&str> = entries.iter().map(|e| e.family.as_str()).collect();
        assert_eq!(fams.len(), 3);
        // Each model answers like its separate store: same model root, same bytes out, same row reads.
        for (id, src) in &srcs {
            let sep = Model::open(&d.join(format!("sep-{id}"))).unwrap();
            let inb = Model::open(&store.join(id)).unwrap();
            assert_eq!(sep.root, inb.root, "{id}");
            inb.export_gguf(&d.join(format!("out-{id}.gguf"))).unwrap();
            assert_eq!(&std::fs::read(d.join(format!("out-{id}.gguf"))).unwrap(), src, "{id}");
            assert_eq!(
                sep.read_row("token_embd.weight", 3).unwrap().0,
                inb.read_row("token_embd.weight", 3).unwrap().0
            );
        }
        assert_eq!(
            bundle_pick(&entries, "jamba", Role::Base).unwrap().executor,
            Executor::MambaHybrid
        );
        assert_eq!(
            bundle_pick(&entries, "llama", Role::Adapter).unwrap().id,
            "llama-adapter"
        );
        assert!(bundle_pick(&entries, "mistral", Role::Base).is_none());
        // The whole bundle is one declared .nxm: every model comes back with the same root and bytes.
        let rep = bundle_to_nxm(&store, "11111111-2222-3333-4444-555555555555", &d.join("b.nxm")).unwrap();
        assert_eq!(rep.components.len(), 5);
        let n = crate::nxm_interop::NxmFile::open(&d.join("b.nxm"), &Limits::default()).unwrap();
        n.verify().unwrap();
        for e in &entries {
            n.unpack_component(&e.id, &d.join(format!("un-{}", e.id))).unwrap();
            assert_eq!(folder_root(&d.join(format!("un-{}", e.id))).unwrap(), e.folder_root);
            assert_eq!(Model::open(&d.join(format!("un-{}", e.id))).unwrap().root, e.model_root);
        }
        // A changed byte in a bundle folder is caught by the check.
        let p = store.join("qwen2-s/layers/l00000.nxdbp");
        let mut b = std::fs::read(&p).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        std::fs::write(&p, b).unwrap();
        assert!(bundle_check(&store).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn executor_choice_on_labelled_requests() {
        use Executor::*;
        use LayerKind::*;
        let a = AttentionMlp;
        let e: [(&str, &[LayerKind], &str, bool, Executor); 64] = [
            // Dense and MoE attention models in GGUF / safetensors: standard proxy.
            ("llama", &[a, a, a], "gguf", false, StandardProxy),
            ("llama", &[], "gguf", false, StandardProxy),
            ("qwen2", &[a, a], "gguf", false, StandardProxy),
            ("qwen2", &[], "safetensors", false, StandardProxy),
            ("mistral", &[a; 4], "gguf", false, StandardProxy),
            ("gemma", &[a; 3], "gguf", false, StandardProxy),
            ("gemma", &[], "safetensors", false, StandardProxy),
            ("phi3", &[a; 2], "gguf", false, StandardProxy),
            ("phi3", &[], "gguf", false, StandardProxy),
            ("mixtral", &[AttentionMoe; 3], "gguf", false, StandardProxy),
            ("mixtral", &[], "safetensors", false, StandardProxy),
            ("deepseek2", &[AttentionMoe, AttentionMoe], "gguf", false, StandardProxy),
            ("qwen2moe", &[AttentionMoe; 2], "safetensors", false, StandardProxy),
            (
                "deepseek",
                &[a, AttentionMoe, AttentionMoe],
                "gguf",
                false,
                StandardProxy,
            ),
            ("llama", &[a, AttentionMoe], "gguf", false, StandardProxy),
            ("unknownfam", &[], "gguf", false, StandardProxy),
            ("unknownfam", &[Other], "gguf", false, StandardProxy),
            ("starcoder2", &[a; 5], "gguf", false, StandardProxy),
            ("command-r", &[a; 5], "safetensors", false, StandardProxy),
            ("olmo", &[], "gguf", false, StandardProxy),
            // Other modalities stored the same way still go through the proxy profile.
            ("clip", &[Other], "gguf", false, StandardProxy),
            ("whisper", &[Other, Other], "gguf", false, StandardProxy),
            ("sd2", &[Other], "safetensors", false, StandardProxy),
            ("wan21", &[], "safetensors", false, StandardProxy),
            ("bert", &[a; 2], "gguf", false, StandardProxy),
            // Recurrent models, by layer list.
            ("mamba", &[MambaSsm; 4], "gguf", false, MambaHybrid),
            ("mamba2", &[Mamba2; 4], "gguf", false, MambaHybrid),
            (
                "jamba",
                &[a, MambaSsm, MambaSsm, AttentionMoe],
                "gguf",
                false,
                MambaHybrid,
            ),
            ("granitehybrid", &[Mamba2, Mamba2, a], "gguf", false, MambaHybrid),
            ("falcon_h1", &[Mamba2, a], "safetensors", false, MambaHybrid),
            ("qwen35", &[GatedDeltaNet, GatedDeltaNet, a], "gguf", false, MambaHybrid),
            ("nemotron_h", &[Mamba2, a, Mamba2], "gguf", false, MambaHybrid),
            ("zamba2", &[MambaSsm, a], "safetensors", false, MambaHybrid),
            ("customssm", &[MambaSsm], "gguf", false, MambaHybrid),
            ("llama", &[a, a, MambaSsm], "gguf", false, MambaHybrid),
            // Recurrent models with no layer list yet: the family hint decides.
            ("mamba", &[], "gguf", false, MambaHybrid),
            ("mamba2", &[], "safetensors", false, MambaHybrid),
            ("jamba", &[], "gguf", false, MambaHybrid),
            ("granitehybrid", &[], "gguf", false, MambaHybrid),
            ("falcon_h1", &[], "gguf", false, MambaHybrid),
            ("qwen35", &[], "safetensors", false, MambaHybrid),
            ("nemotron_h", &[], "gguf", false, MambaHybrid),
            ("zamba2", &[], "gguf", false, MambaHybrid),
            ("rwkv7", &[], "gguf", false, MambaHybrid),
            ("jamba", &[], "nexus", false, MambaHybrid),
            // Recurrent wins over ternary and `.nexus`.
            ("mamba", &[MambaSsm; 2], "nexus", false, MambaHybrid),
            ("mamba2", &[Mamba2], "gguf", true, MambaHybrid),
            ("jamba", &[a, MambaSsm], "nexus", true, MambaHybrid),
            // `.nexus` sources and ternary weights: native.
            ("llama", &[a; 2], "nexus", false, NativeNexus),
            ("llama", &[], "nexus", false, NativeNexus),
            ("qwen2", &[a], "nexus", false, NativeNexus),
            ("mistral", &[], "nexus", false, NativeNexus),
            ("mixtral", &[AttentionMoe], "nexus", false, NativeNexus),
            ("gemma", &[a; 3], "nexus", false, NativeNexus),
            ("phi3", &[], "nexus", false, NativeNexus),
            ("bitnet", &[a; 4], "gguf", true, NativeNexus),
            ("bitnet", &[], "gguf", true, NativeNexus),
            ("llama", &[a; 2], "safetensors", true, NativeNexus),
            ("qwen2", &[], "gguf", true, NativeNexus),
            ("mixtral", &[AttentionMoe], "gguf", true, NativeNexus),
            ("unknownfam", &[], "nexus", false, NativeNexus),
            ("unknownfam", &[], "gguf", true, NativeNexus),
            ("gemma", &[a], "nexus", true, NativeNexus),
            ("phi3", &[a; 2], "nexus", true, NativeNexus),
        ];
        let mut right = 0;
        for (fam, kinds, src, tern, want) in e {
            let got = pick_executor(&Request {
                family: fam.into(),
                modality: Modality::Text,
                layer_kinds: kinds.to_vec(),
                source: src.into(),
                ternary: tern,
            });
            if got == want {
                right += 1;
            } else {
                eprintln!("wrong: {fam} {kinds:?} {src} {tern}: got {got:?} want {want:?}");
            }
        }
        assert_eq!(right, e.len(), "{right}/{} requests right", e.len());
        // `.nexus` layer strings map the same way.
        assert_eq!(LayerKind::from_nexus("mamba_ssm"), MambaSsm);
        assert_eq!(LayerKind::from_nexus("lfm2_conv"), Other);
    }
}
