// =============================================================================
// File: crates/nxdb/src/body_world.rs
// Purpose: NXDB-58.27 (EMB-27 of nexus-embodb carried into NXDB, plan section 2.16): the world atlas over devices
//          (Home Assistant entities, robot poses, phone screens, serial hardware). Each device has states (with JSON
//          attributes) and directed transitions (action, cost in ms, reversible); `find_route` plans the cheapest
//          action sequence between two states (Dijkstra). embodb's study: 5.0x fewer device actions than blind
//          discovery and polling (EMB-30b re-run with a fixed RNG: 4.9x).
//          Same operations, checks, limits, error codes and answers (routes byte-equal, ties included) as
//          nexus-embodb `world_atlas.rs`. What NXDB changes: states and edges are records of the body's hash-chained
//          journal (verified with the body, readable as of a past moment); attribute JSON over 8 KiB is kept with
//          `body_saga::keep` (content-addressed, SHA-256-checked file) so a 16 KiB attribute set fits the 16 KiB
//          record value limit.
// Inputs:  device ids, state ids, domains, attribute JSON, transitions from device adapters (UNTRUSTED).
// Outputs: [`DeviceNode`]s, [`DeviceRoute`]s. No network traffic: adapters act, this module only remembers and plans.
// Store layout (records kinds):
//   - `world_state` key `{sha256(device)[..32]}/{state}` -> [`StateRec`]
//   - `world_edge`  key `{sha256(device)[..32]}/{sha256(from NUL to NUL action)[..32]}` -> [`EdgeRec`]
// Security controls:
//   - Allow-listed domains, bounded ids (1..128 printable), actions (1..256), attribute JSON <= 16 KiB and valid JSON
//     (CWE-20, CWE-400); costs at least 1 ms, sums saturate (CWE-190).
//   - Route search is bounded by the device's own edges (one device's graph; no unbounded fan-out).
//   - Fail closed (CWE-703): damaged records and kept bytes are errors (`store`, `damaged_saga_file`).
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_records, crate::body_saga (kept bytes),
//          crate::body_atlas (`sha256_hex`), crate::body_receipts (`printable`, `now_ms`).
// =============================================================================

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};
use crate::body_saga::{keep, kept_bytes, Kept};

/// Largest attribute JSON of one state.
pub const MAX_PROPS_BYTES: usize = 16 * 1024;
/// Attribute JSON longer than this is kept as a saga file instead of inline.
const INLINE_PROPS: usize = 8 * 1024;

/// State records (listed in `body_saga::SAGA_FILE_KINDS`: large attributes are kept files).
pub const KIND_STATE: &str = "world_state";
/// Edge records.
pub const KIND_EDGE: &str = "world_edge";

/// Supported device domains (embodb's allow-list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceDomain {
    HomeAssistant,
    RobotPose,
    PhoneScreen,
    SerialDevice,
}

impl DeviceDomain {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HomeAssistant => "home_assistant",
            Self::RobotPose => "robot_pose",
            Self::PhoneScreen => "phone_screen",
            Self::SerialDevice => "serial_device",
        }
    }

    /// Parses a stored name.
    ///
    /// # Errors
    /// `bad_domain`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "home_assistant" => Ok(Self::HomeAssistant),
            "robot_pose" => Ok(Self::RobotPose),
            "phone_screen" => Ok(Self::PhoneScreen),
            "serial_device" => Ok(Self::SerialDevice),
            _ => Err("bad_domain".into()),
        }
    }
}

/// A device state (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceNode {
    pub device_id: String,
    pub state_id: String,
    pub domain: String,
    pub props_json: String,
    pub updated_ms: i64,
}

/// One action edge along a planned route (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteStep {
    pub from_state: String,
    pub to_state: String,
    pub action: String,
    pub cost_ms: u32,
    pub reversible: bool,
}

/// Cheapest route (embodb fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceRoute {
    pub device_id: String,
    pub from_state: String,
    pub to_state: String,
    pub total_cost_ms: u64,
    pub steps: Vec<RouteStep>,
}

/// A stored state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRec {
    pub device_id: String,
    pub state_id: String,
    pub domain: String,
    /// Attribute JSON when at most 8 KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub props: Option<String>,
    /// Attribute JSON kept as bytes when longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub props_kept: Option<Kept>,
    pub updated_ms: i64,
}

/// A stored edge.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRec {
    pub from: String,
    pub to: String,
    pub action: String,
    pub cost_ms: u32,
    pub reversible: bool,
    pub uses: u64,
    pub updated_ms: i64,
}

fn check(s: &str, max: usize, code: &str) -> Result<(), String> {
    if printable(s, max) {
        Ok(())
    } else {
        Err(code.into())
    }
}

fn dev_prefix(dev: &str) -> String {
    format!("{}/", &sha256_hex(dev.as_bytes())[..32])
}

/// Inserts or updates a device state (attributes replace the earlier ones).
///
/// # Errors
/// `bad_device`, `bad_state`, `too_long`, `bad_json`, saga file and journal errors.
pub fn upsert_state(
    body: &mut Body,
    device_id: &str,
    state_id: &str,
    domain: DeviceDomain,
    props_json: &str,
) -> Result<(), String> {
    check(device_id, 128, "bad_device")?;
    check(state_id, 128, "bad_state")?;
    if props_json.len() > MAX_PROPS_BYTES {
        return Err("too_long".into());
    }
    serde_json::from_str::<serde_json::Value>(props_json).map_err(|_| "bad_json".to_string())?;
    let (props, props_kept) = if props_json.len() <= INLINE_PROPS {
        (Some(props_json.to_string()), None)
    } else {
        (None, Some(keep(body, props_json.as_bytes())?))
    };
    let rec = StateRec {
        device_id: device_id.to_string(),
        state_id: state_id.to_string(),
        domain: domain.as_str().to_string(),
        props,
        props_kept,
        updated_ms: now_ms(),
    };
    let key = format!("{}{state_id}", dev_prefix(device_id));
    body.stores_write(vec![RecSet::put(KIND_STATE, &key, to_value(&rec)?)])
}

/// Records a directed transition for `device_id` (a repeat updates cost and reversibility and counts a use).
///
/// # Errors
/// `bad_device`, `bad_state`, `bad_action`, journal errors.
pub fn record_transition(
    body: &mut Body,
    device_id: &str,
    from_state: &str,
    to_state: &str,
    action: &str,
    cost_ms: u32,
    reversible: bool,
) -> Result<(), String> {
    check(device_id, 128, "bad_device")?;
    check(from_state, 128, "bad_state")?;
    check(to_state, 128, "bad_state")?;
    check(action, 256, "bad_action")?;
    let key = format!(
        "{}{}",
        dev_prefix(device_id),
        &sha256_hex(format!("{from_state}\0{to_state}\0{action}").as_bytes())[..32]
    );
    let now = now_ms();
    body.stores_change(|r| {
        let uses = get_as::<EdgeRec>(r, KIND_EDGE, &key)?.map_or(1, |e| e.uses.saturating_add(1));
        let e = EdgeRec {
            from: from_state.to_string(),
            to: to_state.to_string(),
            action: action.to_string(),
            cost_ms: cost_ms.max(1),
            reversible,
            uses,
            updated_ms: now,
        };
        Ok(((), vec![RecSet::put(KIND_EDGE, &key, to_value(&e)?)]))
    })
}

/// The cheapest action sequence from `from_state` to `to_state` (Dijkstra; `None` when unreachable).
///
/// Edges are visited in embodb's order (SQLite reads them through the primary-key index: from, to, action, byte
/// order), so among equal-cost routes the same one is chosen.
///
/// # Errors
/// `bad_device`, `bad_state`, `store`.
pub fn find_route(
    body: &Body,
    device_id: &str,
    from_state: &str,
    to_state: &str,
) -> Result<Option<DeviceRoute>, String> {
    check(device_id, 128, "bad_device")?;
    check(from_state, 128, "bad_state")?;
    check(to_state, 128, "bad_state")?;
    let (dev, src, dst) = (device_id.to_string(), from_state.to_string(), to_state.to_string());
    if src == dst {
        return Ok(Some(DeviceRoute {
            device_id: dev,
            from_state: src,
            to_state: dst,
            total_cost_ms: 0,
            steps: vec![],
        }));
    }
    let mut edges: Vec<RouteStep> = Vec::new();
    for (_, text) in body.stores()?.scan_text(KIND_EDGE, &dev_prefix(device_id)) {
        let e: EdgeRec = serde_json::from_str(text).map_err(|_| "store")?;
        edges.push(RouteStep {
            from_state: e.from,
            to_state: e.to,
            action: e.action,
            cost_ms: e.cost_ms.max(1),
            reversible: e.reversible,
        });
    }
    edges.sort_by(|a, b| (&a.from_state, &a.to_state, &a.action).cmp(&(&b.from_state, &b.to_state, &b.action)));
    let mut adj: HashMap<&str, Vec<&RouteStep>> = HashMap::new();
    for e in &edges {
        adj.entry(e.from_state.as_str()).or_default().push(e);
    }
    let mut dist: HashMap<&str, u64> = HashMap::new();
    let mut prev: HashMap<&str, &RouteStep> = HashMap::new();
    let mut heap: BinaryHeap<(Reverse<u64>, &str)> = BinaryHeap::new();
    dist.insert(src.as_str(), 0);
    heap.push((Reverse(0), src.as_str()));
    while let Some((Reverse(cost), u)) = heap.pop() {
        if u == dst.as_str() {
            let mut steps = Vec::new();
            let mut cur = dst.as_str();
            while let Some(step) = prev.get(cur) {
                steps.push((*step).clone());
                cur = step.from_state.as_str();
            }
            steps.reverse();
            return Ok(Some(DeviceRoute {
                device_id: dev,
                from_state: src,
                to_state: dst,
                total_cost_ms: cost,
                steps,
            }));
        }
        if cost > *dist.get(u).unwrap_or(&u64::MAX) {
            continue;
        }
        if let Some(nexts) = adj.get(u) {
            for edge in nexts {
                let nc = cost.saturating_add(u64::from(edge.cost_ms));
                if nc < *dist.get(edge.to_state.as_str()).unwrap_or(&u64::MAX) {
                    dist.insert(edge.to_state.as_str(), nc);
                    prev.insert(edge.to_state.as_str(), edge);
                    heap.push((Reverse(nc), edge.to_state.as_str()));
                }
            }
        }
    }
    Ok(None)
}

fn node(body: &Body, s: StateRec) -> Result<DeviceNode, String> {
    let props_json = match (s.props, &s.props_kept) {
        (Some(p), None) => p,
        (None, Some(k)) => String::from_utf8(kept_bytes(body, k)?).map_err(|_| "store")?,
        _ => return Err("store".into()),
    };
    Ok(DeviceNode {
        device_id: s.device_id,
        state_id: s.state_id,
        domain: s.domain,
        props_json,
        updated_ms: s.updated_ms,
    })
}

/// States of one device (by state id) or of every device (by device id, then state id).
///
/// # Errors
/// `bad_device`, `store`, saga file errors.
pub fn list_states(body: &Body, device_id: Option<&str>) -> Result<Vec<DeviceNode>, String> {
    let prefix = match device_id {
        Some(d) => {
            check(d, 128, "bad_device")?;
            dev_prefix(d)
        }
        None => String::new(),
    };
    let mut recs = Vec::new();
    for (_, v) in body.stores()?.scan(KIND_STATE, &prefix, usize::MAX) {
        let s: StateRec = serde_json::from_value(v).map_err(|_| "store")?;
        recs.push(s);
    }
    recs.sort_by(|a, b| (&a.device_id, &a.state_id).cmp(&(&b.device_id, &b.state_id)));
    recs.into_iter().map(|s| node(body, s)).collect()
}

/// One state.
///
/// # Errors
/// `bad_device`, `bad_state`, `store`, saga file errors.
pub fn get_state(body: &Body, device_id: &str, state_id: &str) -> Result<Option<DeviceNode>, String> {
    check(device_id, 128, "bad_device")?;
    check(state_id, 128, "bad_state")?;
    let r: &dyn RecordsView = body.stores()?;
    match get_as::<StateRec>(r, KIND_STATE, &format!("{}{state_id}", dev_prefix(device_id)))? {
        Some(s) => Ok(Some(node(body, s)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-world-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }

    #[test]
    fn emb27_states_edges_route_and_reopen() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        let d = DeviceDomain::HomeAssistant;
        upsert_state(&mut b, "lamp", "off", d, r#"{"on":false}"#).unwrap();
        upsert_state(&mut b, "lamp", "on", d, r#"{"on":true}"#).unwrap();
        let big = format!(r#"{{"x":"{}"}}"#, "a".repeat(12_000));
        upsert_state(&mut b, "lamp", "dim", d, &big).unwrap();
        assert_eq!(upsert_state(&mut b, "lamp", "x", d, "{").unwrap_err(), "bad_json");
        assert_eq!(upsert_state(&mut b, "", "x", d, "{}").unwrap_err(), "bad_device");
        let huge = format!(r#""{}""#, "a".repeat(MAX_PROPS_BYTES));
        assert_eq!(upsert_state(&mut b, "lamp", "x", d, &huge).unwrap_err(), "too_long");
        record_transition(&mut b, "lamp", "off", "on", "turn_on", 300, true).unwrap();
        record_transition(&mut b, "lamp", "on", "dim", "dim", 100, true).unwrap();
        record_transition(&mut b, "lamp", "off", "dim", "scene_dim", 900, false).unwrap();
        let r = find_route(&b, "lamp", "off", "dim").unwrap().unwrap();
        assert_eq!(r.total_cost_ms, 400);
        assert_eq!(
            r.steps.iter().map(|s| s.action.as_str()).collect::<Vec<_>>(),
            ["turn_on", "dim"]
        );
        assert!(find_route(&b, "lamp", "dim", "off").unwrap().is_none());
        assert_eq!(find_route(&b, "lamp", "on", "on").unwrap().unwrap().steps.len(), 0);
        drop(b);
        let b = Body::open(&t.0).unwrap();
        let l = list_states(&b, Some("lamp")).unwrap();
        assert_eq!(
            l.iter().map(|n| n.state_id.as_str()).collect::<Vec<_>>(),
            ["dim", "off", "on"]
        );
        assert_eq!(get_state(&b, "lamp", "dim").unwrap().unwrap().props_json, big);
        assert!(get_state(&b, "lamp", "nope").unwrap().is_none());
    }
}
