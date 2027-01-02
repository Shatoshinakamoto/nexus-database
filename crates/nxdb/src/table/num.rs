// =============================================================================
// File: crates/nxdb/src/table/num.rs
// Purpose: numbers of the table layer (rows OMS-D1, OMS-D3, OMS-D5 of docs/roadmap/OMASHEET-CONCEPTS.md):
//            * `Decimal`: an exact decimal that remembers how it was written (`1.50` stays `1.50`), the storage type;
//            * `Exact`: an exact fraction for calculations; when a result no longer fits 127 bits it becomes a marked
//              approximation (`Exact::Approx`), never a silently rounded "exact" number;
//            * `Unit` / `Dim`: units of time, data and tokens and `%`, as in the shared `.nxs` format
//              (nexus-engine docs/files/nxs-sheet-format.md);
//            * `Num`: a value with its uncertainty and the unit it is shown in ("value is not format").
// Inputs:  cell, unit and formula text from sheets, CSV and Parquet files (UNTRUSTED).
// Outputs: values and text, or an error message naming what was wrong.
// Security controls: checked arithmetic only, so a crafted number cannot wrap (CWE-190); at most 38 digits per number,
//          exponents within -60..=60, unit text at most 64 bytes with powers at most 4 (CWE-400, CWE-1284); units are
//          an allow-list (CWE-20).
// Dependencies: std only. Clean-room: the behaviour follows the `.nxs` spec, no omasheet code is used.
// =============================================================================

use std::cmp::Ordering;
use std::ops::{Add, Div, Mul, Neg, Sub};
use std::sync::Arc;

/// Most digits in one number (an `i128` holds any 38-digit number).
const MAX_DIGITS: usize = 38;
/// Largest exponent accepted in a literal.
const MAX_EXP10: i32 = 60;
/// Longest unit text.
const MAX_UNIT_LEN: usize = 64;
/// Largest power on a unit.
const MAX_UNIT_POW: i32 = 4;
/// Largest power of any base dimension a calculation may reach.
const MAX_DIM: i8 = 8;

/// 10^e as `i128`, or `None` when it does not fit.
fn pow10(e: u32) -> Option<i128> {
    10i128.checked_pow(e)
}

fn gcd(a: u128, b: u128) -> u128 {
    let (mut a, mut b) = (a, b);
    while b != 0 {
        // Most values fit 64 bits, where the division is several times faster.
        if a <= u64::MAX as u128 && b <= u64::MAX as u128 {
            let (mut x, mut y) = (a as u64, b as u64);
            while y != 0 {
                (x, y) = (y, x % y);
            }
            return x as u128;
        }
        (a, b) = (b, a % b);
    }
    a
}

/// An exact decimal: `mant / 10^scale`. Equal text in, equal text out: the scale keeps trailing zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decimal {
    pub mant: i128,
    pub scale: u8,
}

impl Decimal {
    /// Parses `-12.50`. `None` for anything else, including forms that would not print back the same (`+1`, `007`,
    /// `.5`, `1e3`, `-0`): those stay text, so nothing is changed by storing it.
    pub fn parse(s: &str) -> Option<Decimal> {
        let (neg, body) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (int, frac) = match body.split_once('.') {
            Some((i, f)) if !f.is_empty() => (i, f),
            Some(_) => return None,
            None => (body, ""),
        };
        if int.is_empty() || (int.len() > 1 && int.starts_with('0')) || int.len() + frac.len() > MAX_DIGITS {
            return None;
        }
        let mut m: i128 = 0;
        for b in int.bytes().chain(frac.bytes()) {
            if !b.is_ascii_digit() {
                return None;
            }
            m = m.checked_mul(10)?.checked_add((b - b'0') as i128)?;
        }
        if neg && m == 0 {
            return None;
        }
        Some(Decimal {
            mant: if neg { -m } else { m },
            scale: frac.len() as u8,
        })
    }

    /// The exact fraction.
    pub fn exact(self) -> Exact {
        match pow10(self.scale as u32) {
            Some(d) => Exact::ratio(self.mant, d),
            None => Exact::Approx(self.mant as f64 / 10f64.powi(self.scale as i32)),
        }
    }
}

impl std::fmt::Display for Decimal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let w = self.scale as usize;
        let mut d = format!("{:0>w$}", self.mant.unsigned_abs(), w = w + 1);
        if w > 0 {
            d.insert(d.len() - w, '.');
        }
        write!(f, "{}{d}", if self.mant < 0 { "-" } else { "" })
    }
}

/// A calculated value: an exact fraction (lowest terms, positive denominator) or a marked approximation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Exact {
    Ratio(i128, i128),
    Approx(f64),
}

impl Exact {
    pub const ZERO: Exact = Exact::Ratio(0, 1);
    pub const ONE: Exact = Exact::Ratio(1, 1);

    /// `n / d` in lowest terms (`d` must not be 0).
    pub fn ratio(n: i128, d: i128) -> Exact {
        let g = gcd(n.unsigned_abs(), d.unsigned_abs());
        // `i128::MIN` has no positive counterpart: such a value is out of range for exact work.
        match (i128::try_from(g), n.checked_neg(), d.checked_neg()) {
            (Ok(g), Some(nn), Some(nd)) if g != 0 => {
                if d < 0 {
                    Exact::Ratio(nn / g, nd / g)
                } else {
                    Exact::Ratio(n / g, d / g)
                }
            }
            _ => Exact::Approx(n as f64 / d as f64),
        }
    }

    pub fn int(n: i128) -> Exact {
        Exact::Ratio(n, 1)
    }

    pub fn f(self) -> f64 {
        match self {
            Exact::Ratio(n, d) => n as f64 / d as f64,
            Exact::Approx(x) => x,
        }
    }

    /// False once a result had to be rounded.
    pub fn is_exact(self) -> bool {
        matches!(self, Exact::Ratio(..))
    }

    pub fn is_zero(self) -> bool {
        match self {
            Exact::Ratio(n, _) => n == 0,
            Exact::Approx(x) => x == 0.0,
        }
    }

    pub fn is_negative(self) -> bool {
        match self {
            Exact::Ratio(n, _) => n < 0,
            Exact::Approx(x) => x < 0.0,
        }
    }

    pub fn abs(self) -> Exact {
        if self.is_negative() {
            self.neg()
        } else {
            self
        }
    }

    pub fn powi(self, e: u32) -> Exact {
        (0..e).fold(Exact::ONE, |p, _| p.mul(self))
    }

    pub fn order(self, o: Exact) -> Ordering {
        if let (Exact::Ratio(a, b), Exact::Ratio(c, d)) = (self, o) {
            if let (Some(x), Some(y)) = (a.checked_mul(d), c.checked_mul(b)) {
                return x.cmp(&y);
            }
        }
        self.f().total_cmp(&o.f())
    }

    /// The whole number, when it is one.
    pub fn whole(self) -> Option<i128> {
        match self {
            Exact::Ratio(n, 1) => Some(n),
            _ => None,
        }
    }

    /// `self x 10^places`, rounded half away from zero to a whole number.
    fn scaled(self, places: u32) -> Option<i128> {
        match self.mul(Exact::int(pow10(places)?)) {
            Exact::Ratio(n, d) => {
                let (q, r) = (n / d, (n % d).unsigned_abs());
                // `r >= d - r` is `2r >= d` without the overflow.
                let up = r != 0 && r >= d as u128 - r;
                Some(if up { q + n.signum() } else { q })
            }
            Exact::Approx(x) if x.is_finite() && x.abs() < 1e37 => Some(x.round() as i128),
            Exact::Approx(_) => None,
        }
    }

    /// Rounds to `places` decimals, exactly.
    pub fn round(self, places: u32) -> Exact {
        match (self.scaled(places), pow10(places)) {
            (Some(n), Some(p)) => Exact::ratio(n, p),
            _ => self,
        }
    }

    /// Decimal text with at most `places` decimals; trailing zeros dropped unless `keep`.
    pub fn decimal(self, places: u32, keep: bool) -> String {
        let Some(n) = self.scaled(places) else {
            return format!("{:e}", self.f());
        };
        let s = Decimal {
            mant: n,
            scale: places as u8,
        }
        .to_string();
        if keep || places == 0 {
            return s;
        }
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

impl Neg for Exact {
    type Output = Exact;
    fn neg(self) -> Exact {
        match self {
            Exact::Ratio(n, d) => Exact::Ratio(-n, d),
            Exact::Approx(x) => Exact::Approx(-x),
        }
    }
}

impl Add for Exact {
    type Output = Exact;
    fn add(self, o: Exact) -> Exact {
        if let (Exact::Ratio(a, b), Exact::Ratio(c, d)) = (self, o) {
            let r = if b == d {
                a.checked_add(c).map(|n| Exact::ratio(n, b))
            } else {
                // Least common denominator keeps the numbers small over long sums.
                let g = gcd(b as u128, d as u128) as i128;
                (|| {
                    let n = a.checked_mul(d / g)?.checked_add(c.checked_mul(b / g)?)?;
                    Some(Exact::ratio(n, (b / g).checked_mul(d)?))
                })()
            };
            if let Some(r) = r {
                return r;
            }
        }
        Exact::Approx(self.f() + o.f())
    }
}

impl Sub for Exact {
    type Output = Exact;
    fn sub(self, o: Exact) -> Exact {
        self.add(o.neg())
    }
}

impl Mul for Exact {
    type Output = Exact;
    fn mul(self, o: Exact) -> Exact {
        if let (Exact::Ratio(a, b), Exact::Ratio(c, d)) = (self, o) {
            // Cross-cancel first, so the products stay as small as the result allows.
            let (g1, g2) = (
                gcd(a.unsigned_abs(), d as u128).max(1) as i128,
                gcd(c.unsigned_abs(), b as u128).max(1) as i128,
            );
            if let (Some(n), Some(m)) = ((a / g1).checked_mul(c / g2), (b / g2).checked_mul(d / g1)) {
                return Exact::ratio(n, m);
            }
        }
        Exact::Approx(self.f() * o.f())
    }
}

/// `self / o`; the caller has checked that `o` is not zero.
impl Div for Exact {
    type Output = Exact;
    fn div(self, o: Exact) -> Exact {
        match o {
            Exact::Ratio(n, d) if n != 0 => self.mul(Exact::ratio(d, n)),
            _ => Exact::Approx(self.f() / o.f()),
        }
    }
}

impl std::fmt::Display for Exact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exact::Ratio(n, 1) => write!(f, "{n}"),
            Exact::Ratio(n, d) => write!(f, "{n}/{d}"),
            Exact::Approx(x) => write!(f, "~{x}"),
        }
    }
}

/// Powers of time (s), data (byte) and tokens (tok).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Dim(pub [i8; 3]);

impl Dim {
    pub const NONE: Dim = Dim([0; 3]);

    /// The dimension of `self * o^sign`, or an error when a power grows past the cap (CWE-190).
    fn combine(self, o: Dim, sign: i8) -> Result<Dim, String> {
        let mut r = self;
        for (x, y) in r.0.iter_mut().zip(o.0) {
            *x = x.saturating_add(y.saturating_mul(sign));
        }
        if r.0.iter().any(|x| x.abs() > MAX_DIM) {
            return Err("unit power too large".into());
        }
        Ok(r)
    }

    /// A readable name for messages: `Time`, `Data/Time`, `a plain number`.
    pub fn name(self) -> String {
        if self == Dim::NONE {
            return "a plain number".into();
        }
        let part = |i: usize, e: i8| {
            let n = ["Time", "Data", "Tokens"][i];
            if e.abs() == 1 {
                n.to_string()
            } else {
                format!("{n}^{}", e.abs())
            }
        };
        let pick = |up: bool| -> Vec<String> {
            let it = self.0.iter().enumerate();
            it.filter(|(_, e)| if up { **e > 0 } else { **e < 0 })
                .map(|(i, e)| part(i, *e))
                .collect()
        };
        let (top, low) = (pick(true), pick(false));
        let top = if top.is_empty() { "1".into() } else { top.join("*") };
        if low.is_empty() {
            top
        } else {
            format!("{top}/{}", low.join("/"))
        }
    }
}

/// A unit: exact factor to the base units, dimension and the text it was written as.
#[derive(Debug, Clone, PartialEq)]
pub struct Unit {
    pub factor: Exact,
    pub dim: Dim,
    pub text: String,
}

/// Names of the known units, for messages.
pub const UNITS: &str = "ns us ms s min h d | bit B kB MB GB TB KiB MiB GiB TiB | tok ktok Mtok | %";

/// True when `c` may be part of a unit's name.
pub fn is_unit_char(c: char) -> bool {
    c.is_ascii_alphabetic() || c == 'µ' || c == '%'
}

fn atom(name: &str) -> Option<(Exact, Dim)> {
    let (t, b, k) = (Dim([1, 0, 0]), Dim([0, 1, 0]), Dim([0, 0, 1]));
    let r = |n: i128, d: i128| Exact::Ratio(n, d);
    Some(match name {
        "ns" => (r(1, 1_000_000_000), t),
        "us" | "µs" => (r(1, 1_000_000), t),
        "ms" => (r(1, 1_000), t),
        "s" => (r(1, 1), t),
        "min" => (r(60, 1), t),
        "h" => (r(3_600, 1), t),
        "d" => (r(86_400, 1), t),
        "bit" => (r(1, 8), b),
        "B" => (r(1, 1), b),
        "kB" | "KB" => (r(1_000, 1), b),
        "MB" => (r(1_000_000, 1), b),
        "GB" => (r(1_000_000_000, 1), b),
        "TB" => (r(1_000_000_000_000, 1), b),
        "KiB" => (r(1 << 10, 1), b),
        "MiB" => (r(1 << 20, 1), b),
        "GiB" => (r(1 << 30, 1), b),
        "TiB" => (r(1 << 40, 1), b),
        "tok" => (r(1, 1), k),
        "ktok" => (r(1_000, 1), k),
        "Mtok" => (r(1_000_000, 1), k),
        "%" => (r(1, 100), Dim::NONE),
        _ => return None,
    })
}

impl Unit {
    /// Parses `ms`, `GB/s`, `tok/s`, `B*s^-1`.
    ///
    /// # Errors
    /// Names the unknown unit and lists the known ones.
    ///
    /// # Security
    /// Allow-listed names, capped length and powers (CWE-20, CWE-400).
    pub fn parse(text: &str) -> Result<Unit, String> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_UNIT_LEN {
            return Err(format!("a unit must be 1 to {MAX_UNIT_LEN} characters"));
        }
        let (mut factor, mut dim, mut sign, mut rest) = (Exact::ONE, Dim::NONE, 1, text);
        loop {
            let end = rest.find(|c: char| !is_unit_char(c)).unwrap_or(rest.len());
            let (f, d) = atom(&rest[..end]).ok_or_else(|| format!("unknown unit in `{text}`; known units: {UNITS}"))?;
            rest = &rest[end..];
            let mut e = 1i32;
            if let Some(r) = rest.strip_prefix('^') {
                let n = r.find(|c: char| !(c.is_ascii_digit() || c == '-')).unwrap_or(r.len());
                e = r[..n].parse().map_err(|_| format!("bad power in unit `{text}`"))?;
                if e == 0 || e.abs() > MAX_UNIT_POW {
                    return Err(format!("unit powers must be -{MAX_UNIT_POW}..{MAX_UNIT_POW} and not 0"));
                }
                rest = &r[n..];
            }
            e *= sign;
            let p = f.powi(e.unsigned_abs());
            factor = if e > 0 { factor.mul(p) } else { factor.div(p) };
            for _ in 0..e.unsigned_abs() {
                dim = dim.combine(d, e.signum() as i8)?;
            }
            match rest.chars().next() {
                None => break,
                Some('/') => sign = -1,
                Some('*' | '.') => sign = 1,
                Some(_) => return Err(format!("unit `{text}` is not understood")),
            }
            rest = &rest[1..];
        }
        if dim.0.iter().any(|e| i32::from(e.abs()) > MAX_UNIT_POW) || !factor.is_exact() {
            return Err(format!("unit `{text}` is out of range"));
        }
        Ok(Unit {
            factor,
            dim,
            text: text.to_string(),
        })
    }
}

/// A number in base units, with its uncertainty (base units, one standard deviation) and the unit it is shown in.
#[derive(Debug, Clone, PartialEq)]
pub struct Num {
    pub v: Exact,
    pub unc: Option<f64>,
    pub dim: Dim,
    pub unit: Option<Arc<Unit>>,
}

impl Num {
    pub fn plain(v: Exact) -> Num {
        Num {
            v,
            unc: None,
            dim: Dim::NONE,
            unit: None,
        }
    }

    /// `v` written in `unit`.
    pub fn in_unit(v: Exact, unc: Option<f64>, unit: &Arc<Unit>) -> Num {
        Num {
            v: v.mul(unit.factor),
            unc: unc.map(|u| u * unit.factor.f()),
            dim: unit.dim,
            unit: Some(unit.clone()),
        }
    }

    fn unit_name(&self) -> String {
        match &self.unit {
            Some(u) => u.text.clone(),
            None if self.dim == Dim::NONE => "a number".into(),
            None => self.dim.name(),
        }
    }

    fn same_dim(&self, o: &Num, op: &str) -> Result<(), String> {
        if self.dim == o.dim {
            return Ok(());
        }
        Err(format!(
            "cannot {op} {} and {}: they measure {} and {}",
            self.unit_name(),
            o.unit_name(),
            self.dim.name(),
            o.dim.name()
        ))
    }

    /// `self + o` or `self - o`; independent uncertainties add in quadrature.
    pub fn add(&self, o: &Num, sub: bool) -> Result<Num, String> {
        self.same_dim(o, if sub { "subtract" } else { "add" })?;
        let unc = match (self.unc, o.unc) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0.0).hypot(b.unwrap_or(0.0))),
        };
        Ok(Num {
            v: if sub { self.v.sub(o.v) } else { self.v.add(o.v) },
            unc,
            dim: self.dim,
            unit: self.unit.clone().or_else(|| o.unit.clone()),
        })
    }

    /// `self * o` or `self / o`; uncertainties to first order.
    pub fn mul(&self, o: &Num, div: bool) -> Result<Num, String> {
        if div && o.v.is_zero() {
            return Err("division by zero".into());
        }
        let dim = self.dim.combine(o.dim, if div { -1 } else { 1 })?;
        let (a, b) = (self.v.f(), o.v.f());
        let unc = match (self.unc, o.unc) {
            (None, None) => None,
            // Partial derivatives, so a zero value does not divide by zero.
            (x, y) => {
                let (x, y) = (x.unwrap_or(0.0), y.unwrap_or(0.0));
                Some(if div {
                    (x / b).hypot(a * y / (b * b))
                } else {
                    (b * x).hypot(a * y)
                })
            }
        };
        let unit = match (&self.unit, &o.unit) {
            _ if dim == Dim::NONE => None,
            (Some(x), Some(y)) if x.dim != Dim::NONE && y.dim != Dim::NONE => {
                let t = format!("{}{}{}", x.text, if div { "/" } else { "*" }, y.text);
                Unit::parse(&t).ok().filter(|u| u.dim == dim).map(Arc::new)
            }
            (Some(x), _) if x.dim == dim => Some(x.clone()),
            (_, Some(y)) if y.dim == dim => Some(y.clone()),
            _ => None,
        };
        Ok(Num {
            v: if div { self.v.div(o.v) } else { self.v.mul(o.v) },
            unc,
            dim,
            unit,
        })
    }

    /// `self ^ e` for a whole `e` in -16..=16.
    pub fn pow(&self, e: &Num) -> Result<Num, String> {
        let n =
            e.v.whole()
                .filter(|n| e.dim == Dim::NONE && n.abs() <= 16)
                .ok_or("an exponent must be a whole plain number, -16..16")? as i32;
        if n < 0 && self.v.is_zero() {
            return Err("division by zero".into());
        }
        let p = self.v.powi(n.unsigned_abs());
        let mut dim = Dim::NONE;
        for _ in 0..n.unsigned_abs() {
            dim = dim.combine(self.dim, n.signum() as i8)?;
        }
        Ok(Num {
            v: if n < 0 { Exact::ONE.div(p) } else { p },
            unc: self.unc.map(|u| (f64::from(n) * self.v.f().powi(n - 1) * u).abs()),
            dim,
            unit: None,
        })
    }

    pub fn order(&self, o: &Num) -> Result<Ordering, String> {
        self.same_dim(o, "compare")?;
        Ok(self.v.order(o.v))
    }

    /// The same value shown in `unit`.
    pub fn shown_in(&self, unit: &Arc<Unit>) -> Result<Num, String> {
        if self.dim != unit.dim {
            return Err(format!(
                "cannot show {} in {}: they measure {} and {}",
                self.unit_name(),
                unit.text,
                self.dim.name(),
                unit.dim.name()
            ));
        }
        Ok(Num {
            unit: Some(unit.clone()),
            ..self.clone()
        })
    }

    /// The value in its shown unit, and that unit's factor.
    fn shown(&self) -> (Exact, f64) {
        match &self.unit {
            Some(u) => (self.v.div(u.factor), u.factor.f()),
            None => (self.v, 1.0),
        }
    }

    /// The unit as written after a number: ` ms`, `%`, or ` [Data^2]` when no unit is known.
    fn suffix(&self) -> String {
        match &self.unit {
            Some(u) if u.text == "%" => "%".into(),
            Some(u) => format!(" {}", u.text),
            None if self.dim != Dim::NONE => format!(" [{}]", self.dim.name()),
            None => String::new(),
        }
    }

    /// Uncertainty in the shown unit and the decimals that keep its second digit.
    fn unc_places(&self, factor: f64) -> Option<(f64, u32)> {
        let u = self.unc.filter(|u| *u > 0.0 && u.is_finite())? / factor;
        Some((u, (1 - u.log10().floor() as i32).clamp(0, 12) as u32))
    }

    /// `21.3 ± 1.8 tok/s`, or `18.417266 tok/s` without an uncertainty (at most six decimals).
    pub fn text(&self) -> String {
        let (v, factor) = self.shown();
        match self.unc_places(factor) {
            Some((u, p)) => {
                let u = Exact::Approx(u).decimal(p, false);
                format!("{} ± {u}{}", v.decimal(p, false), self.suffix())
            }
            None => format!("{}{}", v.decimal(6, false), self.suffix()),
        }
    }

    /// `21.3(18) tok/s`: the uncertainty stands for the last digits written. The text reads back as the same number.
    pub fn concise(&self) -> String {
        let (v, factor) = self.shown();
        if let Some((u, p)) = self.unc_places(factor) {
            let digits = Exact::Approx(u).scaled(p).unwrap_or(0);
            // Below twelve decimals `x(0)` would claim an exact value.
            if digits > 0 {
                return format!("{}({digits}){}", v.decimal(p, true), self.suffix());
            }
        }
        self.text()
    }

    /// The exact fraction with its unit, `~` in front when it had to be rounded.
    pub fn fraction(&self) -> String {
        format!("{}{}", self.shown().0, self.suffix())
    }
}

/// Reads a number at the start of `s`: digits (`_` allowed), decimals, `(d)` for the uncertainty of the last digits,
/// `e` exponent, then a unit written straight after it (or after one space with `space_unit`). Returns the number and
/// the bytes used, or `None` when `s` does not start with a digit.
///
/// # Errors
/// Too many digits, an exponent out of range, or an unknown unit.
pub fn number_prefix(s: &str, space_unit: bool) -> Result<Option<(Num, usize)>, String> {
    let b = s.as_bytes();
    let digits = |i: &mut usize| {
        let st = *i;
        while *i < b.len() && (b[*i].is_ascii_digit() || b[*i] == b'_') {
            *i += 1;
        }
        s[st..*i].replace('_', "")
    };
    let mut i = 0;
    let int = digits(&mut i);
    if int.is_empty() {
        return Ok(None);
    }
    let mut frac = String::new();
    if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        frac = digits(&mut i);
    }
    let mut unc = None;
    if b.get(i) == Some(&b'(') {
        let mut j = i + 1;
        let d = digits(&mut j);
        if !d.is_empty() && b.get(j) == Some(&b')') {
            unc = Some(d);
            i = j + 1;
        }
    }
    let mut exp = 0i32;
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        let neg = b.get(j) == Some(&b'-');
        if matches!(b.get(j), Some(b'-' | b'+')) {
            j += 1;
        }
        let d = digits(&mut j);
        if !d.is_empty() {
            // SECURITY: a huge exponent cannot build a huge number (CWE-400).
            exp = d
                .parse()
                .ok()
                .filter(|e| *e <= MAX_EXP10)
                .ok_or(format!("exponents must be -{MAX_EXP10}..{MAX_EXP10}"))?;
            exp = if neg { -exp } else { exp };
            i = j;
        }
    }
    let written = format!("{int}{frac}");
    let mant = written.trim_start_matches('0');
    if mant.len() > MAX_DIGITS || unc.as_ref().is_some_and(|u| u.len() > MAX_DIGITS) {
        return Err(format!("a number may have at most {MAX_DIGITS} digits"));
    }
    let whole = |d: &str| Exact::int(d.parse().unwrap_or(0));
    let scale = exp - frac.len() as i32;
    let ten = Exact::int(10).powi(scale.unsigned_abs());
    let at = |x: Exact| if scale >= 0 { x.mul(ten) } else { x.div(ten) };
    let v = at(whole(mant));
    let unc = unc.map(|u| at(whole(&u)).f());

    let mut j = i;
    if space_unit && b.get(j) == Some(&b' ') && s[j + 1..].starts_with(is_unit_char) {
        j += 1;
    }
    if !s[j..].starts_with(is_unit_char) {
        return Ok(Some((Num { unc, ..Num::plain(v) }, i)));
    }
    let mut k = j;
    loop {
        while let Some(c) = s[k..].chars().next().filter(|c| is_unit_char(*c)) {
            k += c.len_utf8();
        }
        if b.get(k) == Some(&b'^') {
            k += 1;
            while b.get(k).is_some_and(|c| c.is_ascii_digit() || *c == b'-') {
                k += 1;
            }
        }
        if matches!(b.get(k), Some(b'/' | b'*')) && s[k + 1..].starts_with(is_unit_char) {
            k += 1;
        } else {
            break;
        }
    }
    let unit = Arc::new(Unit::parse(&s[j..k])?);
    Ok(Some((Num::in_unit(v, unc, &unit), k)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Num {
        let (n, used) = number_prefix(s, true).unwrap().unwrap();
        assert_eq!(used, s.len(), "{s}");
        n
    }

    #[test]
    fn decimals_keep_how_they_were_written() {
        for s in ["0", "1.50", "-0.05", "12345678901234567890.123456789", "0.000", "-7"] {
            assert_eq!(Decimal::parse(s).unwrap().to_string(), s);
        }
        // Forms that would print back differently are not taken as decimals.
        for s in [
            "", "-", "+1", "007", ".5", "5.", "1e3", "-0", "-0.0", "1_000", "NaN", "٣",
        ] {
            assert_eq!(Decimal::parse(s), None, "{s}");
        }
        assert!(Decimal::parse(&"9".repeat(39)).is_none());
        assert_eq!(Decimal::parse("0.1").unwrap().exact(), Exact::Ratio(1, 10));
    }

    #[test]
    fn arithmetic_is_exact_and_says_when_it_is_not() {
        let r = Exact::ratio;
        assert_eq!(r(1, 10).add(r(2, 10)), r(3, 10));
        assert_eq!(r(1, 3).add(r(1, 6)), r(1, 2));
        assert_eq!(r(-3, -6), Exact::Ratio(1, 2));
        assert_eq!(r(7, 2).div(r(7, 2)), Exact::ONE);
        let big = Exact::int(i128::MAX);
        assert!(!big.add(big).is_exact() && !big.mul(big).is_exact());
        assert!(!Exact::ratio(i128::MIN, 3).is_exact());
        assert_eq!(big.order(r(1, 3)), Ordering::Greater);
        assert_eq!(r(5, 2).decimal(0, false), "3");
        assert_eq!(r(-5, 2).decimal(0, false), "-3");
        assert_eq!(r(1, 3).decimal(4, false), "0.3333");
        assert_eq!(r(-1, 1000).decimal(2, false), "0");
    }

    #[test]
    fn units_and_uncertainty() {
        assert_eq!(n("82GB/s").dim, Dim([-1, 1, 0]));
        assert!(n("1 GB").add(&n("1 s"), false).unwrap_err().contains("Data and Time"));
        assert!(Unit::parse("parsec").unwrap_err().contains("known units"));
        assert!(Unit::parse("s^9").is_err() && Unit::parse("s/").is_err() && Unit::parse("s é").is_err());
        assert_eq!(n("1500 ms").add(&n("0.5 s"), false).unwrap().text(), "2000 ms");
        let m = n("21.3(4) ms");
        assert_eq!(
            (m.concise().as_str(), m.text().as_str()),
            ("21.30(40) ms", "21.3 ± 0.4 ms")
        );
        assert_eq!(n(&m.concise()), m);
        // 3 and 4 in quadrature.
        let s = n("10(3) s").add(&n("10(4) s"), false).unwrap();
        assert!((s.unc.unwrap() - 5.0).abs() < 1e-12);
        assert_eq!(n("50%").v, Exact::Ratio(1, 2));
        assert!(n("0(1) s").mul(&n("2 s"), false).unwrap().unc.unwrap() > 1.9);
        assert!(n("1 s").mul(&n("0"), true).is_err());
    }

    #[test]
    fn hostile_numbers_are_refused() {
        assert!(number_prefix(&"9".repeat(39), false).is_err());
        assert!(number_prefix("1e999999999999", false).is_err());
        assert!(number_prefix("5parsec", false).is_err());
        assert_eq!(number_prefix("abc", false).unwrap(), None);
        assert!(n("2 s").pow(&n("9")).is_err() && n("2").pow(&n("17")).is_err());
    }
}
