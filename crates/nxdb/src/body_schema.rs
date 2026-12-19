// =============================================================================
// File: crates/nxdb/src/body_schema.rs
// Purpose: NXDB-58.29 (EMB-29 of nexus-embodb carried into NXDB, plan section 2.16): the machine body schema. A
//          hardware profile (displays with size and DPI scale, input and sensor devices, GPU name and whether it is
//          safe to use beside the display) plus measured click error and latency per (profile, app). It maps a
//          screen point learned on one machine onto another and sizes the click radius from measured error.
//          Same validation, rules, numbers (bit-equal f64), error codes and answers as nexus-embodb `body_schema.rs`.
//          What NXDB changes: profiles and metrics are `rec` records of the body's hash-chained journal (verified with
//          the body, readable as of a past moment) instead of rows in a separate SQLite file.
// Inputs:  hardware profiles (operator / executor supplied, UNTRUSTED shape and numbers), app ids, measurements.
// Outputs: profiles, adapted points with a recommended click radius, adapted waits.
// Store layout: kind `bschema` key `<profile>` -> the profile JSON; kind `bschema_m` key `<profile>/<app>` ->
//          `{n, err (f64 bits), p95}` (profile and app ids hold no `/`).
// Security controls:
//   - Input validation (CWE-20): ids `[A-Za-z0-9._:-]{1,64}`; 1..16 displays of 160..16,384 px, DPI 0.5..8;
//     GPU name <= 128 printable; click error 0..500 px. Unknown JSON fields refused.
//   - GPU safety (owner rule 2026-12-01): `gpu_display_safe` is only recorded here; nothing in this module touches a
//     GPU. Callers must not run GPU work on a display GPU the profile marks unsafe.
//   - Bounds (CWE-190): adapted points stay on the target display; radius 2..64 px; waits 10..120,000 ms.
//   - Stored values decoded fail closed (`store`).
// Dependencies: serde, serde_json (pinned); body_preferences::f64_bits, body_receipts (`printable`, `now_ms`).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_preferences::f64_bits;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, RecSet, RecordsView};

/// Records kind of hardware profiles.
pub const KIND: &str = "bschema";
/// Records kind of per-(profile, app) metrics.
pub const KIND_METRIC: &str = "bschema_m";
/// Most profiles one body keeps.
pub const MAX_PROFILES: usize = 1_000;
/// Most (profile, app) metric cells.
pub const MAX_METRICS: usize = 100_000;

/// One display (nexus-embodb `DisplayInfo`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayInfo {
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub dpi_scale: f64,
    pub primary: bool,
}

/// A machine's body (nexus-embodb `HardwareProfile`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareProfile {
    pub name: String,
    pub displays: Vec<DisplayInfo>,
    pub has_keyboard: bool,
    pub has_mouse: bool,
    pub has_touch: bool,
    pub has_mic: bool,
    pub has_camera: bool,
    pub has_speakers: bool,
    pub gpu_name: Option<String>,
    pub gpu_display_safe: bool,
}

/// A point mapped onto another machine (nexus-embodb `AdaptedPoint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdaptedPoint {
    pub x: u32,
    pub y: u32,
    pub display_id: String,
    pub recommended_radius_px: u32,
}

/// Stored metric of one (profile, app).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metric {
    n: i64,
    #[serde(with = "f64_bits")]
    err: f64,
    p95: i64,
    upd: i64,
}

fn check_id(s: &str, code: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(code.to_string())
    }
}

fn validate_profile(p: &HardwareProfile) -> Result<(), String> {
    check_id(&p.name, "bad_profile")?;
    if p.displays.is_empty() || p.displays.len() > 16 {
        return Err("bad_profile".into());
    }
    for d in &p.displays {
        check_id(&d.id, "bad_profile")?;
        if !(160..=16_384).contains(&d.width)
            || !(160..=16_384).contains(&d.height)
            || !d.dpi_scale.is_finite()
            || !(0.5..=8.0).contains(&d.dpi_scale)
        {
            return Err("bad_profile".into());
        }
    }
    if p.gpu_name.as_deref().is_some_and(|g| !printable(g, 128)) {
        return Err("bad_profile".into());
    }
    Ok(())
}

fn primary_display(p: &HardwareProfile) -> &DisplayInfo {
    p.displays.iter().find(|d| d.primary).unwrap_or(&p.displays[0])
}

fn metric(body: &Body, profile: &str, app: &str) -> Result<Option<Metric>, String> {
    get_as(body.stores()?, KIND_METRIC, &format!("{profile}/{app}"))
}

/// Stores (or replaces) a profile after validation. One journal record.
///
/// # Errors
/// `bad_profile`, `too_many_profiles`, `read_only`, journal errors.
pub fn upsert_profile(body: &mut Body, profile: &HardwareProfile) -> Result<(), String> {
    validate_profile(profile)?;
    let v = serde_json::to_value(profile).map_err(|_| "store")?;
    let name = profile.name.clone();
    body.stores_change(|r| {
        if r.get(KIND, &name).is_none() && r.count(KIND) >= MAX_PROFILES {
            return Err("too_many_profiles".into());
        }
        Ok(((), vec![RecSet::put(KIND, &name, v)]))
    })
}

/// A stored profile, if any.
///
/// # Errors
/// `bad_profile`, `store` (a damaged stored profile).
pub fn get_profile(body: &Body, name: &str) -> Result<Option<HardwareProfile>, String> {
    check_id(name, "bad_profile")?;
    get_as::<HardwareProfile>(body.stores()?, KIND, name).map_err(|_| "store".to_string())
}

/// Records one measured click error (px) and action latency (ms) for (profile, app): running mean of the error,
/// running maximum of the latency (embodb's `p95_latency_ms` column holds the maximum). One journal record.
///
/// # Errors
/// `bad_profile`, `bad_app`, `bad_metric`, `too_many_metrics`, `store`, `read_only`, journal errors.
pub fn record_metric(
    body: &mut Body,
    profile: &str,
    app: &str,
    click_error_px: f64,
    latency_ms: u32,
) -> Result<(), String> {
    check_id(profile, "bad_profile")?;
    check_id(app, "bad_app")?;
    if !click_error_px.is_finite() || !(0.0..=500.0).contains(&click_error_px) {
        return Err("bad_metric".into());
    }
    let key = format!("{profile}/{app}");
    let now = now_ms();
    body.stores_change(|r| {
        let old: Option<Metric> = get_as(r, KIND_METRIC, &key).map_err(|_| "store".to_string())?;
        if old.is_none() && r.count(KIND_METRIC) >= MAX_METRICS {
            return Err("too_many_metrics".into());
        }
        let m = match old {
            Some(o) => {
                let n = o.n.saturating_add(1);
                Metric {
                    n,
                    err: (o.err * o.n as f64 + click_error_px) / n as f64,
                    p95: o.p95.max(i64::from(latency_ms)),
                    upd: now,
                }
            }
            None => Metric {
                n: 1,
                err: click_error_px,
                p95: i64::from(latency_ms),
                upd: now,
            },
        };
        Ok((
            (),
            vec![RecSet::put(
                KIND_METRIC,
                &key,
                serde_json::to_value(&m).map_err(|_| "store")?,
            )],
        ))
    })
}

/// Maps `(x, y)` on `from_profile`'s primary display onto `to_profile`'s, with a click radius from the target's
/// measured error for `app` (2 px assumed when unmeasured) times its DPI scale, 2..=64 px.
///
/// # Errors
/// `bad_app`, `bad_profile`, `unknown_profile`, `store`.
pub fn adapt_point(
    body: &Body,
    from_profile: &str,
    to_profile: &str,
    app: &str,
    x: u32,
    y: u32,
) -> Result<AdaptedPoint, String> {
    check_id(app, "bad_app")?;
    let src = get_profile(body, from_profile)?.ok_or("unknown_profile")?;
    let dst = get_profile(body, to_profile)?.ok_or("unknown_profile")?;
    let (sd, dd) = (primary_display(&src), primary_display(&dst));
    let nx = (x as f64 / sd.width as f64).clamp(0.0, 1.0);
    let ny = (y as f64 / sd.height as f64).clamp(0.0, 1.0);
    let ax = ((nx * dd.width as f64).round() as u32).min(dd.width - 1);
    let ay = ((ny * dd.height as f64).round() as u32).min(dd.height - 1);
    let target_err = metric(body, to_profile, app)
        .map_err(|_| "store".to_string())?
        .map_or(2.0, |m| m.err);
    let rad = ((target_err * dd.dpi_scale).ceil() as u32).clamp(2, 64);
    Ok(AdaptedPoint {
        x: ax,
        y: ay,
        display_id: dd.id.clone(),
        recommended_radius_px: rad,
    })
}

/// The wait for an action on (profile, app): the larger of `base_ms` and the measured latency, 10..=120,000 ms.
///
/// # Errors
/// `bad_profile`, `bad_app`, `store`.
pub fn adapt_wait_ms(body: &Body, profile: &str, app: &str, base_ms: u32) -> Result<i64, String> {
    check_id(profile, "bad_profile")?;
    check_id(app, "bad_app")?;
    let m = metric(body, profile, app)
        .map_err(|_| "store".to_string())?
        .map_or(i64::from(base_ms), |m| m.p95);
    Ok(i64::from(base_ms).max(m).clamp(10, 120_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, w: u32, h: u32, dpi: f64) -> HardwareProfile {
        HardwareProfile {
            name: name.into(),
            displays: vec![DisplayInfo {
                id: format!("{name}-main"),
                width: w,
                height: h,
                dpi_scale: dpi,
                primary: true,
            }],
            has_keyboard: true,
            has_mouse: true,
            has_touch: false,
            has_mic: true,
            has_camera: false,
            has_speakers: true,
            gpu_name: Some("Example GPU".into()),
            gpu_display_safe: false,
        }
    }

    /// Mirror of the EMB-29 part of nexus-embodb's part 2 test (4K -> laptop), plus metrics, waits, refusals and a
    /// reopen.
    #[test]
    fn emb29_adapts_points_between_machines() {
        let d = std::env::temp_dir().join(format!("nxdb-bschema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        upsert_profile(&mut b, &profile("desk4k", 3840, 2160, 1.5)).unwrap();
        upsert_profile(&mut b, &profile("laptop", 1920, 1080, 1.25)).unwrap();
        let p = adapt_point(&b, "desk4k", "laptop", "mail", 1920, 1080).unwrap();
        assert_eq!(
            (p.x, p.y, p.display_id.as_str(), p.recommended_radius_px),
            (960, 540, "laptop-main", 3)
        );
        record_metric(&mut b, "laptop", "mail", 4.0, 120).unwrap();
        record_metric(&mut b, "laptop", "mail", 7.0, 300).unwrap();
        assert_eq!(
            adapt_point(&b, "desk4k", "laptop", "mail", 3839, 0).unwrap(),
            AdaptedPoint {
                x: 1919,
                y: 0,
                display_id: "laptop-main".into(),
                recommended_radius_px: 7
            }
        );
        assert_eq!(adapt_wait_ms(&b, "laptop", "mail", 100).unwrap(), 300);
        assert_eq!(adapt_wait_ms(&b, "laptop", "other", 5).unwrap(), 10);
        // Refusals.
        assert_eq!(
            upsert_profile(&mut b, &profile("bad/name", 1920, 1080, 1.0)).unwrap_err(),
            "bad_profile"
        );
        assert_eq!(
            upsert_profile(&mut b, &profile("tiny", 100, 1080, 1.0)).unwrap_err(),
            "bad_profile"
        );
        assert_eq!(
            upsert_profile(&mut b, &profile("dpi", 1920, 1080, f64::NAN)).unwrap_err(),
            "bad_profile"
        );
        assert_eq!(
            record_metric(&mut b, "laptop", "mail", 900.0, 1).unwrap_err(),
            "bad_metric"
        );
        assert_eq!(record_metric(&mut b, "laptop", "a/b", 1.0, 1).unwrap_err(), "bad_app");
        assert_eq!(
            adapt_point(&b, "desk4k", "nope", "mail", 1, 1).unwrap_err(),
            "unknown_profile"
        );
        drop(b);
        let r = Body::open(&d).unwrap();
        assert_eq!(
            get_profile(&r, "laptop").unwrap(),
            Some(profile("laptop", 1920, 1080, 1.25))
        );
        assert_eq!(adapt_wait_ms(&r, "laptop", "mail", 100).unwrap(), 300);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
