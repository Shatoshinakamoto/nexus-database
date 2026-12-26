// =============================================================================
// File: crates/nxdb/src/body_directory.rs
// Purpose: NXDB-58.W2 (ENW-2 "body directory" of the P2P-AI embodied network, plan section 2.16): a machine turns the
//          hardware profile of its body schema (body_schema.rs) plus what its owner offers into a coarse, signed ADVERT
//          (menus only: OS family, capabilities, apps, sandbox kinds, device kinds), and a directory keeps the newest
//          advert of every machine so "who can open a drawing in AutoCAD 2026 inside a VM?" is a query.
//          The advert's fields are the ones P2P-AI's gateway accepts at `POST /v1/embodied/hands`
//          ([`Advert::hands_request`]); shared vector tests/data/embodied-network-vectors.json.
// Inputs:  a stored profile and the owner's offer (operator); signed adverts of other machines (UNTRUSTED).
// Outputs: [`SignedAdvert`]s; directory answers.
// Store layout (records kind): `bodydir` key `<node key>` -> [`SignedAdvert`] (the newest per machine).
// Security controls:
//   - CWE-359 / CWE-200 (privacy): no display sizes, GPU names, profile names, device names, addresses or owners. A
//     device is a kind plus a coarse class (`display:uhd`, `camera:any`); every value is a menu word or strict pattern
//     (CWE-20), so an advert cannot carry a sentence. Apps are shared only when the owner names them.
//   - CWE-347 / CWE-345: Ed25519 by the machine's own key over the exact advert text, domain-separated; a directory
//     cannot be made to list a machine by anyone else.
//   - CWE-294 (replay): an advert lives at most 8 h, must be newer than the held one, and stays as a marker until it
//     could no longer be replayed; withdrawing is an advert that expires when it is issued.
//   - CWE-400 / CWE-770: advert text 8 KiB, 4,096 machines, answers of at most 200.
// Dependencies: ring (Ed25519), serde, serde_json (pinned, already used by nxdb).
// =============================================================================

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::body::Body;
use crate::body_records::{to_value, RecSet};
use crate::body_schema::HardwareProfile;
use crate::named_json;
use crate::partition::hex;
use crate::serve_votes::valid_app;
use crate::serve_witness::{ed25519_ok, valid_key};

/// Domain prefix of advert signatures.
pub const PREFIX: &str = "NXDB-BODY-ADVERT-V1\n";
/// Records kind of directory entries.
pub const KIND: &str = "bodydir";
/// Longest advert text.
pub const MAX_ADVERT_BYTES: usize = 8 * 1024;
/// Most machines in one directory.
pub const MAX_BODIES: usize = 4_096;
/// Most entries in one answer.
pub const MAX_PAGE: usize = 200;
/// Longest advert life (P2P-AI: `ttl_s` 60..=28,800).
pub const MAX_TTL_MS: i64 = 8 * 3600 * 1000;
/// How far ahead of this clock an advert may be issued.
const AHEAD_MS: i64 = 5 * 60 * 1000;
/// Most apps / devices in one advert (P2P-AI `handsMaxList`).
const MAX_LIST: usize = 16;

/// What a machine may offer: P2P-AI `embodiedscope.Capabilities`. No pay, send, publish or delete capability exists.
pub const CAPABILITIES: &[&str] = &[
    "desktop.app",
    "browser.page",
    "document.edit",
    "files.organise",
    "phone.app",
    "device.print",
    "device.camera.capture",
    "robot.move",
    "rehearsal.vm",
];
/// Isolation kinds: P2P-AI `embodiedscope.Sandboxes` ("none" does not exist).
pub const SANDBOXES: &[&str] = &["vm", "overlay", "container", "device_envelope"];
const OS_FAMILIES: &[&str] = &["windows", "macos", "linux", "android", "ios", "other"];
const DEVICE_KINDS: &[&str] = &[
    "camera",
    "microphone",
    "speaker",
    "printer",
    "scanner",
    "robot_arm",
    "phone",
    "display",
    "gpu",
    "keyboard_mouse",
];

/// What the owner offers besides the hardware (never guessed from the body).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Offer {
    /// `windows`, `linux:rhel9`, ...
    pub os: String,
    pub capabilities: Vec<String>,
    /// App ids, optionally with a version label: `autocad:2026`.
    pub apps: Vec<String>,
    pub sandboxes: Vec<String>,
    /// Extra devices the profile does not know (`printer:laser`, `robot_arm:desk`).
    pub devices: Vec<String>,
    /// Also checks other machines' results (body_witness.rs).
    pub witness: bool,
}

/// One machine's advert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advert {
    pub v: u32,
    /// The machine's Ed25519 public key (64 lowercase hex); it signs the advert.
    pub node_key: String,
    pub os: String,
    pub capabilities: Vec<String>,
    pub apps: Vec<String>,
    pub sandboxes: Vec<String>,
    pub devices: Vec<String>,
    pub witness: bool,
    /// Unix ms.
    pub issued_at: i64,
    /// Unix ms; equal to `issued_at` = withdrawn.
    pub expires_at: i64,
}

/// An advert as it travels: the exact JSON text that was signed, and the signature (128 lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAdvert {
    pub advert: String,
    pub sig: String,
}

/// `s` is `<menu word>:<label>` or, when `bare`, also the word alone; label 1..=`max` of `a-z 0-9 . _ -`.
fn tagged(s: &str, menu: &[&str], bare: bool, max: usize) -> bool {
    let (k, label) = match s.split_once(':') {
        Some((k, l)) => (k, Some(l)),
        None => (s, None),
    };
    menu.contains(&k)
        && label.map_or(bare, |l| {
            (1..=max).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
}

fn valid_os(s: &str) -> bool {
    tagged(s, OS_FAMILIES, true, 24)
}

/// Strictly ascending (so sorted, without duplicates), at most `max`, every entry `ok`.
fn list_ok(l: &[String], max: usize, ok: impl Fn(&str) -> bool) -> bool {
    l.len() <= max && l.windows(2).all(|w| w[0] < w[1]) && l.iter().all(|s| ok(s))
}

impl Advert {
    /// Checks every field against the menus and patterns.
    ///
    /// # Errors
    /// `bad_advert`.
    pub fn check(&self) -> Result<(), String> {
        let life = self.expires_at.checked_sub(self.issued_at).unwrap_or(-1);
        let ok = self.v == 1
            && valid_key(&self.node_key)
            && valid_os(&self.os)
            && list_ok(&self.capabilities, CAPABILITIES.len(), |s| CAPABILITIES.contains(&s))
            && list_ok(&self.sandboxes, SANDBOXES.len(), |s| SANDBOXES.contains(&s))
            && list_ok(&self.apps, MAX_LIST, valid_app)
            && list_ok(&self.devices, MAX_LIST, |s| tagged(s, DEVICE_KINDS, false, 32))
            // P2P-AI: at least one capability and one sandbox.
            && !self.capabilities.is_empty()
            && !self.sandboxes.is_empty()
            && self.issued_at > 0
            && (0..=MAX_TTL_MS).contains(&life);
        if ok {
            Ok(())
        } else {
            Err("bad_advert".into())
        }
    }

    /// The body of P2P-AI's `POST /v1/embodied/hands` for this advert (life at least 60 s).
    pub fn hands_request(&self) -> serde_json::Value {
        serde_json::json!({
            "node_key": self.node_key, "os": self.os, "capabilities": self.capabilities, "apps": self.apps,
            "sandboxes": self.sandboxes, "devices": self.devices, "witness": self.witness,
            "ttl_s": ((self.expires_at - self.issued_at) / 1000).max(60),
        })
    }
}

/// The coarse device words of a profile: kinds and size classes, never names, counts or resolutions.
///
/// # Security
/// Exact sizes, DPI, display ids and the GPU model together fingerprint a machine (CWE-359); a class per display
/// (`hd` < 1,920 px wide, `fhd`, `qhd` from 2,560, `uhd` from 3,840) and `any` for the rest do not.
pub fn device_menu(p: &HardwareProfile) -> Vec<String> {
    let mut out: BTreeSet<String> = p
        .displays
        .iter()
        .map(|d| {
            // The long side, so a rotated monitor keeps its class.
            let class = match d.width.max(d.height) {
                3840.. => "uhd",
                2560.. => "qhd",
                1920.. => "fhd",
                _ => "hd",
            };
            format!("display:{class}")
        })
        .collect();
    for (has, word) in [
        (p.has_keyboard && p.has_mouse, "keyboard_mouse:any"),
        (p.has_mic, "microphone:any"),
        (p.has_camera, "camera:any"),
        (p.has_speakers, "speaker:any"),
        (p.gpu_name.is_some(), "gpu:any"),
    ] {
        if has {
            out.insert(word.into());
        }
    }
    out.into_iter().collect()
}

/// Builds and signs this machine's advert from `profile` and the owner's `offer`, valid `ttl_ms` from `now` (0 =
/// withdraw; otherwise 60 s ..= 8 h).
///
/// # Errors
/// `bad_ttl`, `bad_advert` (an offered word is not on its menu, or nothing is offered).
pub fn build(
    profile: &HardwareProfile,
    offer: &Offer,
    key: &Ed25519KeyPair,
    now: i64,
    ttl_ms: i64,
) -> Result<SignedAdvert, String> {
    if ttl_ms != 0 && !(60_000..=MAX_TTL_MS).contains(&ttl_ms) {
        return Err("bad_ttl".into());
    }
    let sorted = |l: &[String]| -> Vec<String> { l.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect() };
    let mut devices = device_menu(profile);
    devices.extend(offer.devices.iter().cloned());
    sign(
        &Advert {
            v: 1,
            node_key: crate::sign::public_key_hex(key),
            os: offer.os.clone(),
            capabilities: sorted(&offer.capabilities),
            apps: sorted(&offer.apps),
            sandboxes: sorted(&offer.sandboxes),
            devices: sorted(&devices),
            witness: offer.witness,
            issued_at: now,
            expires_at: now.saturating_add(ttl_ms),
        },
        key,
    )
}

/// Signs a checked advert with the machine's key.
///
/// # Errors
/// `bad_advert`.
pub fn sign(a: &Advert, key: &Ed25519KeyPair) -> Result<SignedAdvert, String> {
    a.check()?;
    let advert = serde_json::to_string(a).map_err(|_| "bad_advert")?;
    let sig = hex(key.sign(format!("{PREFIX}{advert}").as_bytes()).as_ref());
    Ok(SignedAdvert { advert, sig })
}

/// Checks a signed advert: size, shape, menus, and the signature by the key it names.
///
/// # Errors
/// `bad_advert`.
pub fn verify(s: &SignedAdvert) -> Result<Advert, String> {
    let bad = || "bad_advert".to_string();
    if s.advert.len() > MAX_ADVERT_BYTES {
        return Err(bad());
    }
    // SECURITY: named fields only, as the gateway reads them (NXDB-100, CWE-436).
    let a: Advert = named_json::read(s.advert.as_bytes()).map_err(|_| bad())?;
    a.check()?;
    // SECURITY: the signature covers the exact text received, so no re-encoding can change its meaning (CWE-347).
    if ed25519_ok(&a.node_key, format!("{PREFIX}{}", s.advert).as_bytes(), &s.sig) {
        Ok(a)
    } else {
        Err(bad())
    }
}

/// What a query asks for; every given part must match.
#[derive(Debug, Clone, Default)]
pub struct Query<'a> {
    pub capability: Option<&'a str>,
    /// `autocad` matches every version label, `autocad:2026` only that one.
    pub app: Option<&'a str>,
    /// `windows` matches every version, `windows:11` only that one.
    pub os: Option<&'a str>,
    pub sandbox: Option<&'a str>,
    /// A device kind (`printer`) or kind and class (`display:uhd`).
    pub device: Option<&'a str>,
}

/// `have` is `want` or `want` with a label behind it.
fn labelled(have: &str, want: &str) -> bool {
    have.strip_prefix(want)
        .is_some_and(|r| r.is_empty() || r.starts_with(':'))
}

impl Query<'_> {
    /// Checks the query's words (a word that is on no menu is an error, not an empty answer).
    ///
    /// # Errors
    /// `bad_filter`.
    pub fn check(&self) -> Result<(), String> {
        let ok = self.capability.is_none_or(|c| CAPABILITIES.contains(&c))
            && self.app.is_none_or(valid_app)
            && self.os.is_none_or(valid_os)
            && self.sandbox.is_none_or(|s| SANDBOXES.contains(&s))
            && self.device.is_none_or(|d| tagged(d, DEVICE_KINDS, true, 32));
        if ok {
            Ok(())
        } else {
            Err("bad_filter".into())
        }
    }

    /// True when `a` has every part asked for.
    pub fn matches(&self, a: &Advert) -> bool {
        let any = |l: &[String], w: Option<&str>| w.is_none_or(|w| l.iter().any(|h| labelled(h, w)));
        any(&a.capabilities, self.capability)
            && any(&a.apps, self.app)
            && any(&a.sandboxes, self.sandbox)
            && any(&a.devices, self.device)
            && self.os.is_none_or(|w| labelled(&a.os, w))
    }
}

/// One machine in a directory: its checked advert and the signed text a reader checks again for itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub advert: Advert,
    pub signed: SignedAdvert,
}

/// A directory of adverts on a body of its own, with the checked adverts decoded in memory for queries.
pub struct Directory {
    body: Body,
    live: BTreeMap<String, Listed>,
}

impl Directory {
    /// Opens the directory body in `dir` for writing (created when absent). Every stored advert is verified again.
    ///
    /// # Errors
    /// Body open errors; `store` (a stored advert that no longer verifies: damage, fail closed).
    pub fn open(dir: &Path) -> Result<Directory, String> {
        let mut body = open_or_create(dir)?;
        // Adverts are short-lived: a bounded journal is enough history (CWE-400).
        body.set_history_keep(1 << 20);
        let mut live = BTreeMap::new();
        for (k, t) in body.stores()?.scan_text(KIND, "") {
            let s: SignedAdvert = serde_json::from_str(t).map_err(|_| "store")?;
            let a = verify(&s).map_err(|_| "store")?;
            if a.node_key != k {
                return Err("store".into());
            }
            live.insert(a.node_key.clone(), Listed { advert: a, signed: s });
        }
        Ok(Directory { body, live })
    }

    /// Verifies and keeps a machine's advert (or its withdrawal). One journal record.
    ///
    /// # Errors
    /// `bad_advert` (shape, signature, issued ahead of this clock or no longer replay-safe), `stale_advert` (not newer
    /// than the held one), `directory_full`, body write errors.
    pub fn put(&mut self, s: &SignedAdvert, now: i64) -> Result<(), String> {
        let a = verify(s)?;
        // SECURITY: older than the longest life = could be a replay from after its marker was dropped (CWE-294).
        if a.issued_at > now.saturating_add(AHEAD_MS) || a.issued_at <= now.saturating_sub(MAX_TTL_MS) {
            return Err("bad_advert".into());
        }
        if self
            .live
            .get(&a.node_key)
            .is_some_and(|h| h.advert.issued_at >= a.issued_at)
        {
            return Err("stale_advert".into());
        }
        let mut sets = vec![RecSet::put(KIND, &a.node_key, to_value(s)?)];
        // Drop markers that no replay can use any more, a bounded number per write.
        let old: Vec<String> = self
            .live
            .values()
            .map(|h| &h.advert)
            .filter(|h| h.issued_at <= now.saturating_sub(MAX_TTL_MS) && h.node_key != a.node_key)
            .take(64)
            .map(|h| h.node_key.clone())
            .collect();
        if !self.live.contains_key(&a.node_key) && self.live.len() - old.len() >= MAX_BODIES {
            return Err("directory_full".into());
        }
        sets.extend(old.iter().map(|k| RecSet::del(KIND, k)));
        self.body.stores_write(sets)?;
        for k in &old {
            self.live.remove(k);
        }
        self.live.insert(
            a.node_key.clone(),
            Listed {
                advert: a,
                signed: s.clone(),
            },
        );
        Ok(())
    }

    /// Live adverts that match, by node key, at most `limit` (1..=200), after `after` (exclusive).
    ///
    /// # Errors
    /// `bad_filter`.
    pub fn find(&self, q: &Query<'_>, after: Option<&str>, limit: usize, now: i64) -> Result<Vec<&Listed>, String> {
        use std::ops::Bound::{Excluded, Unbounded};
        q.check()?;
        let from = after.map_or(Unbounded, Excluded);
        Ok(self
            .live
            .range::<str, _>((from, Unbounded))
            .map(|(_, a)| a)
            .filter(|l| l.advert.expires_at > now && q.matches(&l.advert))
            .take(limit.clamp(1, MAX_PAGE))
            .collect())
    }
}

/// Opens the body in `dir` for writing, creating it when the folder is absent or empty.
pub(crate) fn open_or_create(dir: &Path) -> Result<Body, String> {
    let empty = match std::fs::read_dir(dir) {
        Ok(mut d) => d.next().is_none(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return Err("cannot list the body folder".into()),
    };
    if empty {
        Body::create(dir)
    } else {
        Body::open_rw(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_schema::DisplayInfo;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn profile() -> HardwareProfile {
        let d = |id: &str, width, height, primary| DisplayInfo {
            id: id.into(),
            width,
            height,
            dpi_scale: 1.5,
            primary,
        };
        HardwareProfile {
            name: "annas-desk".into(),
            displays: vec![d("left-dell", 3840, 2160, true), d("side", 1080, 1920, false)],
            has_keyboard: true,
            has_mouse: true,
            has_touch: false,
            has_mic: true,
            has_camera: false,
            has_speakers: false,
            gpu_name: Some("Example GPU 9000".into()),
            gpu_display_safe: false,
        }
    }

    fn offer() -> Offer {
        Offer {
            os: "windows:11".into(),
            capabilities: vec!["desktop.app".into(), "browser.page".into()],
            apps: vec!["autocad:2026".into(), "notepad".into()],
            sandboxes: vec!["vm".into()],
            devices: vec!["printer:laser".into()],
            witness: true,
        }
    }

    const T: i64 = 1_800_000_000_000;

    #[test]
    fn advert_is_coarse_signed_and_checked() {
        let s = build(&profile(), &offer(), &key(1), T, 3_600_000).unwrap();
        let a = verify(&s).unwrap();
        assert_eq!(
            a.devices,
            [
                "display:fhd",
                "display:uhd",
                "gpu:any",
                "keyboard_mouse:any",
                "microphone:any",
                "printer:laser"
            ]
        );
        // SECURITY: nothing that names or fingerprints the machine leaves it (CWE-359).
        for private in ["annas", "dell", "9000", "3840", "2160", "1.5", "side"] {
            assert!(!s.advert.contains(private), "{private}");
        }
        let mut t = s.clone();
        t.advert = t.advert.replace("windows:11", "windows:10");
        assert_eq!(verify(&t).unwrap_err(), "bad_advert");
        for f in [
            |o: &mut Offer| o.os = "windows 11".into(),
            |o: &mut Offer| o.capabilities = vec!["payments.send".into()],
            |o: &mut Offer| o.capabilities.clear(),
            |o: &mut Offer| o.sandboxes = vec!["none".into()],
            |o: &mut Offer| o.apps = vec!["my app; call me".into()],
            |o: &mut Offer| o.devices = vec!["printer".into()],
            |o: &mut Offer| o.apps = (0..17).map(|i| format!("a{i}")).collect(),
        ] {
            let mut o = offer();
            f(&mut o);
            assert_eq!(build(&profile(), &o, &key(1), T, 3_600_000).unwrap_err(), "bad_advert");
        }
        assert_eq!(
            build(&profile(), &offer(), &key(1), T, MAX_TTL_MS + 1).unwrap_err(),
            "bad_ttl"
        );
    }

    #[test]
    fn directory_finds_replaces_expires_and_reopens() {
        let d = std::env::temp_dir().join(format!("nxdb-bodydir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut dir = Directory::open(&d).unwrap();
        let first = build(&profile(), &offer(), &key(1), T, 3_600_000).unwrap();
        dir.put(&first, T).unwrap();
        let mut o2 = offer();
        o2.os = "linux".into();
        o2.apps = vec!["autocad:2025".into(), "autocadlt".into()];
        dir.put(&build(&profile(), &o2, &key(2), T, 60_000).unwrap(), T)
            .unwrap();
        let n = |dir: &Directory, q: Query<'_>, now| dir.find(&q, None, 10, now).map(|v| v.len());
        let app = |a| Query {
            app: Some(a),
            ..Default::default()
        };
        assert_eq!(n(&dir, app("autocad"), T), Ok(2));
        assert_eq!(n(&dir, app("autocad:2026"), T), Ok(1));
        assert_eq!(n(&dir, app("auto"), T), Ok(0));
        let full = Query {
            capability: Some("desktop.app"),
            app: Some("autocad:2026"),
            os: Some("windows"),
            sandbox: Some("vm"),
            device: Some("printer"),
        };
        assert_eq!(n(&dir, full, T), Ok(1));
        assert_eq!(n(&dir, app("a b"), T), Err("bad_filter".into()));
        assert_eq!(n(&dir, app("autocad"), T + 60_000), Ok(1), "the second one expired");
        // Replays and older adverts change nothing; a withdrawal hides the machine and cannot be undone by a replay.
        assert_eq!(dir.put(&first, T).unwrap_err(), "stale_advert");
        dir.put(&build(&profile(), &offer(), &key(1), T + 1, 0).unwrap(), T + 1)
            .unwrap();
        assert_eq!(n(&dir, app("autocad:2026"), T + 2), Ok(0));
        assert_eq!(dir.put(&first, T + 2).unwrap_err(), "stale_advert");
        let late = T + MAX_TTL_MS + 2;
        assert_eq!(dir.put(&first, late).unwrap_err(), "bad_advert");
        dir.put(&build(&profile(), &offer(), &key(3), late, 60_000).unwrap(), late)
            .unwrap();
        assert_eq!(dir.live.len(), 1, "old markers are dropped");
        drop(dir);
        let dir = Directory::open(&d).unwrap();
        assert_eq!(n(&dir, app("autocad"), late), Ok(1));
        drop(dir);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
