// =============================================================================
// File: crates/nxdb/src/table/parquet.rs
// Purpose: reads flat Parquet files for external views (row OMS-D2) without a new dependency: plain columns of
//          booleans, whole and floating numbers, decimals, dates, timestamps and text; pages stored plain or with a
//          dictionary (format versions 1 and 2), not compressed or with Snappy or Zstandard. That is what pandas,
//          DuckDB, Spark and Arrow write by default. Anything else is refused by name.
//          Format: https://parquet.apache.org/docs/file-format/ (written from the specification).
// Inputs:  a Parquet file (UNTRUSTED).
// Outputs: packed columns (view.rs `Source`). Floating numbers become the shortest decimal that reads back as the same
//          float; a missing value or NaN becomes an empty cell; dates and times become ISO 8601 text in UTC.
// Security controls: every length and offset is checked against the file before it is used and all reads go through
//          bounds-checked slices (CWE-125, CWE-190); footer at most 64 MiB, page at most 256 MiB, rows and columns as
//          in view.rs (CWE-400); a page may not unpack to more than its header says (CWE-409); the header structures
//          are read with a nesting and element cap (CWE-674).
// Dependencies: zstd (already pinned for partition files).
// =============================================================================

use super::sheet::MAX_COLS;
use super::view::{Builder, Source, MAX_ROWS};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const MAX_FOOTER: u64 = 64 << 20;
const MAX_PAGE: usize = 256 << 20;
/// Most values in the header structures of one file or page.
const MAX_ITEMS: usize = 4_000_000;
const MAX_DEPTH: usize = 16;

type Res<T> = Result<T, String>;

fn damaged<T>() -> Res<T> {
    Err("damaged Parquet file".into())
}

/// A value of the "compact Thrift" encoding that Parquet headers use.
#[derive(Debug)]
enum Item<'a> {
    Bool(bool),
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<Item<'a>>),
    Struct(Vec<(i16, Item<'a>)>),
}

impl<'a> Item<'a> {
    fn get(&self, id: i16) -> Option<&Item<'a>> {
        match self {
            Item::Struct(f) => f.iter().find(|(i, _)| *i == id).map(|(_, v)| v),
            _ => None,
        }
    }
    fn int(&self, id: i16) -> Option<i64> {
        match self.get(id) {
            Some(Item::Int(n)) => Some(*n),
            _ => None,
        }
    }
    fn list(&self, id: i16) -> &[Item<'a>] {
        match self.get(id) {
            Some(Item::List(v)) => v,
            _ => &[],
        }
    }
    fn text(&self, id: i16) -> Option<&'a str> {
        match self.get(id) {
            Some(Item::Bytes(b)) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }
}

/// Reads bytes from the front, never past the end.
struct Bytes<'a> {
    b: &'a [u8],
    items: usize,
}

impl<'a> Bytes<'a> {
    fn new(b: &'a [u8]) -> Self {
        Bytes { b, items: 0 }
    }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if n > self.b.len() {
            return damaged();
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(a)
    }
    fn byte(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn varint(&mut self) -> Res<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Ok(v);
            }
        }
        damaged()
    }
    fn len(&mut self) -> Res<usize> {
        usize::try_from(self.varint()?).or_else(|_| damaged())
    }
    fn zigzag(&mut self) -> Res<i64> {
        let v = self.varint()?;
        Ok((v >> 1) as i64 ^ -((v & 1) as i64))
    }
    fn u32(&mut self) -> Res<usize> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }

    fn structure(&mut self, depth: usize) -> Res<Item<'a>> {
        if depth > MAX_DEPTH {
            return damaged();
        }
        let mut out = Vec::new();
        let mut id = 0i16;
        loop {
            let h = self.byte()?;
            if h == 0 {
                return Ok(Item::Struct(out));
            }
            id = match h >> 4 {
                0 => i16::try_from(self.zigzag()?).or_else(|_| damaged())?,
                d => id.checked_add(d.into()).ok_or("damaged Parquet file")?,
            };
            let v = match h & 15 {
                t @ (1 | 2) => Item::Bool(t == 1),
                t => self.item(t, depth)?,
            };
            out.push((id, v));
        }
    }

    fn item(&mut self, kind: u8, depth: usize) -> Res<Item<'a>> {
        self.items += 1;
        if self.items > MAX_ITEMS {
            return damaged();
        }
        Ok(match kind {
            1 | 2 => Item::Bool(self.byte()? == 1),
            3 => Item::Int(i64::from(self.byte()? as i8)),
            4..=6 => Item::Int(self.zigzag()?),
            7 => Item::Bytes(self.take(8)?),
            8 => {
                let n = self.len()?;
                Item::Bytes(self.take(n)?)
            }
            9 | 10 => {
                let h = self.byte()?;
                let n = if h >> 4 == 15 { self.len()? } else { (h >> 4).into() };
                if depth >= MAX_DEPTH {
                    return damaged();
                }
                // Every item takes at least one byte, so the list cannot be longer than what is left (CWE-789).
                let mut v = Vec::with_capacity(n.min(self.b.len()));
                for _ in 0..n {
                    v.push(self.item(h & 15, depth + 1)?);
                }
                Item::List(v)
            }
            12 => self.structure(depth + 1)?,
            _ => return damaged(),
        })
    }
}

/// What a column's stored values mean.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Bool,
    I32,
    I64,
    U32,
    U64,
    F32,
    F64,
    /// Decimals with this scale; stored as 4 or 8 bytes, or as big endian bytes.
    Decimal(u8),
    /// Days since 1970.
    Date,
    /// Ticks per second since 1970.
    Time(i64),
    Text,
}

struct Col {
    name: String,
    /// Stored type: 0 boolean, 1 int32, 2 int64, 4 float, 5 double, 6 bytes, 7 fixed bytes.
    stored: i64,
    fixed: usize,
    optional: bool,
    kind: Kind,
}

/// One schema element as a column.
fn column(e: &Item) -> Res<Col> {
    let name = e.text(4).ok_or("damaged Parquet file")?.to_string();
    let no = |why: &str| Err(format!("column `{}`: {why}", super::sheet::short(&name)));
    if e.int(5).unwrap_or(0) > 0 || e.int(3) == Some(2) {
        return no("lists and nested columns are not supported");
    }
    let stored = e.int(1).ok_or("damaged Parquet file")?;
    let logical = e.get(10);
    let old = e.int(6);
    let has = |id: i16| logical.and_then(|l| l.get(id));
    let scale = has(5).and_then(|d| d.int(1)).or(e.int(7)).unwrap_or(0);
    let kind = if has(5).is_some() || old == Some(5) {
        match u8::try_from(scale) {
            Ok(s) if s <= 38 => Kind::Decimal(s),
            _ => return no("this decimal scale is not supported"),
        }
    } else if has(6).is_some() || old == Some(6) {
        Kind::Date
    } else if let Some(t) = has(8) {
        let unit = t.get(2);
        let ticks = [(1, 1_000), (2, 1_000_000), (3, 1_000_000_000)];
        match ticks.iter().find(|(i, _)| unit.and_then(|u| u.get(*i)).is_some()) {
            Some((_, n)) => Kind::Time(*n),
            None => return damaged(),
        }
    } else if has(7).is_some() || matches!(old, Some(7 | 8)) {
        return no("times of day are not supported");
    } else {
        match (stored, old) {
            (2, Some(9)) => Kind::Time(1_000),
            (2, Some(10)) => Kind::Time(1_000_000),
            (1, Some(11..=13)) => Kind::U32,
            (2, Some(14)) => Kind::U64,
            (0, _) => Kind::Bool,
            (1, _) => Kind::I32,
            (2, _) => Kind::I64,
            (3, _) => return no("the old INT96 timestamps are not supported"),
            (4, _) => Kind::F32,
            (5, _) => Kind::F64,
            (6 | 7, _) => Kind::Text,
            _ => return damaged(),
        }
    };
    let fits = match kind {
        Kind::Date => stored == 1,
        Kind::Time(_) => stored == 2,
        Kind::Decimal(_) => matches!(stored, 1 | 2 | 6 | 7),
        _ => true,
    };
    let fixed = usize::try_from(e.int(2).unwrap_or(0)).unwrap_or(0);
    if !fits || (stored == 7 && !(1..=1 << 16).contains(&fixed)) {
        return damaged();
    }
    Ok(Col {
        name,
        stored,
        fixed,
        optional: e.int(3) == Some(1),
        kind,
    })
}

/// A decoded value, kept for dictionaries.
#[derive(Debug, Clone)]
enum Cell {
    Empty,
    Num(i64, u8),
    Text(String),
}

impl Cell {
    fn put(&self, b: &mut Builder) {
        match self {
            Cell::Empty => b.push(""),
            Cell::Num(m, s) => b.number(*m, *s),
            Cell::Text(t) => b.push(t),
        }
    }
}

/// A whole number as a cell.
fn whole(v: i128, scale: u8) -> Cell {
    match i64::try_from(v) {
        // `i64::MIN` marks an empty cell in packed columns, so that one value goes the long way as text.
        Ok(m) if m != i64::MIN && scale <= 18 => Cell::Num(m, scale),
        _ => Cell::Text(super::num::Decimal { mant: v, scale }.to_string()),
    }
}

/// A float as the shortest decimal that reads back as the same number.
fn float(text: String, x: f64) -> Cell {
    if x.is_nan() {
        return Cell::Empty;
    }
    let sci = x != 0.0 && !(1e-15..1e18).contains(&x.abs());
    if sci && x.is_finite() {
        return Cell::Text(text);
    }
    match super::num::Decimal::parse(text.strip_prefix("-0").filter(|r| r.is_empty()).map_or(&text, |_| "0")) {
        Some(d) => whole(d.mant, d.scale),
        None => Cell::Text(text),
    }
}

/// Days since 1970 as year, month, day (proleptic Gregorian calendar).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn timestamp(v: i64, ticks: i64) -> String {
    let (secs, part) = (v.div_euclid(ticks), v.rem_euclid(ticks));
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    let mut t = format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
    if part > 0 {
        let w = ticks.ilog10() as usize;
        t.push_str(format!(".{part:0w$}").trim_end_matches('0'));
    }
    t + "Z"
}

/// Reads one plainly stored value.
fn plain(b: &mut Bytes, c: &Col) -> Res<Cell> {
    let raw = match c.stored {
        1 | 4 => b.take(4)?,
        2 | 5 => b.take(8)?,
        6 => {
            let n = b.u32()?;
            b.take(n)?
        }
        7 => b.take(c.fixed)?,
        _ => return damaged(),
    };
    let i = |r: &[u8]| match *r {
        [a, b, c, d] => i64::from(i32::from_le_bytes([a, b, c, d])),
        [a, b, c, d, e, f, g, h] => i64::from_le_bytes([a, b, c, d, e, f, g, h]),
        _ => 0,
    };
    Ok(match c.kind {
        Kind::I32 | Kind::I64 => whole(i(raw).into(), 0),
        Kind::U32 => whole((i(raw) as u32).into(), 0),
        Kind::U64 => whole((i(raw) as u64).into(), 0),
        Kind::F32 => {
            let x = f32::from_bits(i(raw) as u32);
            let big = x != 0.0 && !(1e-15..1e18).contains(&x.abs());
            float(if big { format!("{x:e}") } else { x.to_string() }, x.into())
        }
        Kind::F64 => {
            let x = f64::from_bits(i(raw) as u64);
            let big = x != 0.0 && !(1e-15..1e18).contains(&x.abs());
            float(if big { format!("{x:e}") } else { x.to_string() }, x)
        }
        Kind::Decimal(s) if c.stored <= 2 => whole(i(raw).into(), s),
        Kind::Decimal(s) => {
            // Big endian two's complement; more than 16 bytes only when the rest is sign.
            let neg = raw.first().is_some_and(|b| b & 0x80 != 0);
            let fill = if neg { 0xff } else { 0 };
            let (head, low) = raw.split_at(raw.len().saturating_sub(16));
            let mut v = [fill; 16];
            v[16 - low.len()..].copy_from_slice(low);
            let v = i128::from_be_bytes(v);
            if head.iter().any(|b| *b != fill) || (v < 0) != neg {
                return Err(format!(
                    "column `{}`: a decimal is too large",
                    super::sheet::short(&c.name)
                ));
            }
            whole(v, s)
        }
        Kind::Date => {
            let (y, m, d) = civil(i(raw));
            Cell::Text(format!("{y:04}-{m:02}-{d:02}"))
        }
        Kind::Time(t) => Cell::Text(timestamp(i(raw), t)),
        Kind::Text => match std::str::from_utf8(raw) {
            Ok(t) => Cell::Text(t.to_string()),
            Err(_) => {
                return Err(format!(
                    "column `{}` holds bytes that are not text",
                    super::sheet::short(&c.name)
                ))
            }
        },
        Kind::Bool => return damaged(),
    })
}

/// Reads `n` small numbers of `width` bits from the run-length / bit-packed mix.
fn runs(b: &mut Bytes, width: u32, n: usize) -> Res<Vec<u32>> {
    if width > 32 {
        return damaged();
    }
    let size = width.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(n.min(1 << 20));
    while out.len() < n {
        let h = b.len()?;
        if h & 1 == 0 {
            let raw = b.take(size)?;
            let v = raw.iter().rev().fold(0u32, |v, x| v << 8 | u32::from(*x));
            let count = (h >> 1).min(n - out.len());
            if count == 0 {
                return damaged();
            }
            out.resize(out.len() + count, v);
        } else {
            let groups = h >> 1;
            // The last group may be cut short in the file; missing bits read as zero.
            let want = groups.checked_mul(width as usize).ok_or("damaged Parquet file")?;
            let raw = b.take(want.min(b.b.len()))?;
            let count = groups.saturating_mul(8).min(n - out.len());
            if count == 0 || (width > 0 && raw.len() * 8 < count * width as usize) {
                return damaged();
            }
            let (mut acc, mut have, mut at) = (0u64, 0, 0);
            for _ in 0..count {
                while have < width {
                    acc |= u64::from(raw.get(at).copied().unwrap_or(0)) << have;
                    have += 8;
                    at += 1;
                }
                out.push((acc & ((1u64 << width) - 1)) as u32);
                acc >>= width;
                have -= width;
            }
        }
    }
    Ok(out)
}

/// Unpacks a raw Snappy block.
fn snappy(src: &[u8], want: usize) -> Res<Vec<u8>> {
    let mut b = Bytes::new(src);
    if b.len()? != want {
        return damaged();
    }
    let mut out: Vec<u8> = Vec::with_capacity(want);
    while !b.b.is_empty() {
        let tag = b.byte()?;
        let (n, back) = match tag & 3 {
            0 => {
                let mut n = usize::from(tag >> 2);
                if n >= 60 {
                    let raw = b.take(n - 59)?;
                    n = raw.iter().rev().fold(0, |v, x| v << 8 | usize::from(*x));
                }
                let lit = b.take(n.checked_add(1).ok_or("damaged Parquet file")?)?;
                out.extend_from_slice(lit);
                (0, 0)
            }
            1 => (
                usize::from(tag >> 2 & 7) + 4,
                usize::from(tag >> 5) << 8 | usize::from(b.byte()?),
            ),
            2 => {
                let r = b.take(2)?;
                (usize::from(tag >> 2) + 1, usize::from(u16::from_le_bytes([r[0], r[1]])))
            }
            _ => (usize::from(tag >> 2) + 1, b.u32()?),
        };
        // SECURITY: a copy must start inside what was written, and the result may not pass its size (CWE-125, CWE-409).
        if out.len() + n > want || (n > 0 && (back == 0 || back > out.len())) {
            return damaged();
        }
        for _ in 0..n {
            out.push(out[out.len() - back]);
        }
    }
    if out.len() != want {
        return damaged();
    }
    Ok(out)
}

fn unpack(codec: i64, src: &[u8], want: usize) -> Res<Vec<u8>> {
    match codec {
        0 if src.len() == want => Ok(src.to_vec()),
        0 => damaged(),
        1 => snappy(src, want),
        6 => match zstd::bulk::decompress(src, want) {
            Ok(v) if v.len() == want => Ok(v),
            _ => damaged(),
        },
        c => {
            let n = ["", "", "GZIP", "LZO", "BROTLI", "LZ4", "", "LZ4_RAW"];
            let n = usize::try_from(c).ok().and_then(|c| n.get(c)).unwrap_or(&"this");
            Err(format!(
                "{n} compression is not supported: write the file with Snappy or Zstandard"
            ))
        }
    }
}

fn size(v: Option<i64>, cap: usize) -> Res<usize> {
    match v.and_then(|v| usize::try_from(v).ok()) {
        Some(n) if n <= cap => Ok(n),
        _ => damaged(),
    }
}

/// Reads one column chunk into `out`.
fn chunk(b: &mut Bytes, codec: i64, mut left: usize, c: &Col, out: &mut Builder) -> Res<()> {
    let mut dict: Option<Vec<Cell>> = None;
    while left > 0 {
        let h = b.structure(0)?;
        let packed = size(h.int(3), MAX_PAGE)?;
        let full = size(h.int(2), MAX_PAGE)?;
        let raw = b.take(packed)?;
        let (page, info, v2) = match h.int(1) {
            Some(0) => (unpack(codec, raw, full)?, h.get(5), false),
            Some(2) => {
                let n = size(h.get(7).and_then(|d| d.int(1)), MAX_ROWS)?;
                let page = unpack(codec, raw, full)?;
                let mut p = Bytes::new(&page);
                // A value takes at least one byte (CWE-789).
                let mut d = Vec::with_capacity(n.min(page.len()));
                for _ in 0..n {
                    d.push(plain(&mut p, c)?);
                }
                dict = Some(d);
                continue;
            }
            Some(3) => (raw.to_vec(), h.get(8), true),
            _ => continue, // an index page
        };
        let info = info.ok_or("damaged Parquet file")?;
        let n = size(info.int(1), left)?;
        if n == 0 {
            continue;
        }
        let mut p = Bytes::new(&page);
        let levels;
        let body;
        if v2 {
            let (def, rep) = (size(info.int(5), page.len())?, size(info.int(6), page.len())?);
            p.take(rep)?;
            levels = p.take(def)?;
            let rest = p.b;
            let squeezed = !matches!(info.get(7), Some(Item::Bool(false)));
            let want = full.checked_sub(def + rep).ok_or("damaged Parquet file")?;
            body = unpack(if squeezed { codec } else { 0 }, rest, want)?;
        } else {
            levels = if c.optional {
                let len = p.u32()?;
                p.take(len)?
            } else {
                &[]
            };
            body = p.b.to_vec();
        }
        let here: Vec<u32> = if c.optional {
            runs(&mut Bytes::new(levels), 1, n)?
        } else {
            vec![1; n]
        };
        let filled = here.iter().filter(|l| **l == 1).count();
        let mut v = Bytes::new(&body);
        let encoding = info.int(if v2 { 4 } else { 2 }).unwrap_or(-1);
        // Dictionary numbers or booleans are read for the whole page first.
        let mut picks = match (encoding, c.kind) {
            (2 | 8, _) => {
                let width = if filled == 0 { 0 } else { v.byte()? };
                runs(&mut v, width.into(), filled)?
            }
            (0, Kind::Bool) => {
                let raw = v.take(filled.div_ceil(8))?;
                (0..filled).map(|i| u32::from(raw[i / 8] >> (i % 8) & 1)).collect()
            }
            (3, Kind::Bool) => {
                v.u32()?;
                runs(&mut v, 1, filled)?
            }
            (0, _) => vec![],
            (e, _) => {
                return Err(format!(
                    "column `{}`: page encoding {e} is not supported",
                    super::sheet::short(&c.name)
                ))
            }
        }
        .into_iter();
        for l in here {
            if l != 1 {
                out.push("");
                continue;
            }
            match (encoding, c.kind) {
                (2 | 8, _) => {
                    let i = picks.next().unwrap_or(u32::MAX) as usize;
                    match dict.as_ref().and_then(|d| d.get(i)) {
                        Some(cell) => cell.put(out),
                        None => return damaged(),
                    }
                }
                (_, Kind::Bool) => out.push(if picks.next() == Some(1) { "true" } else { "false" }),
                _ => plain(&mut v, c)?.put(out),
            }
        }
        left -= n;
    }
    Ok(())
}

/// Reads a whole Parquet file.
pub(super) fn read(mut f: File) -> Res<Source> {
    let io = |e: std::io::Error| format!("cannot be read: {}", e.kind());
    let len = f.metadata().map_err(io)?.len();
    if len < 12 {
        return damaged();
    }
    let mut end = [0u8; 8];
    f.seek(SeekFrom::Start(len - 8)).map_err(io)?;
    f.read_exact(&mut end).map_err(io)?;
    let n = u64::from(u32::from_le_bytes([end[0], end[1], end[2], end[3]]));
    if end[4..] == *b"PARE" {
        return Err("encrypted Parquet files are not supported".into());
    }
    if end[4..] != *b"PAR1" || n > MAX_FOOTER || n > len - 12 {
        return damaged();
    }
    let mut footer = vec![0; n as usize];
    f.seek(SeekFrom::Start(len - 8 - n)).map_err(io)?;
    f.read_exact(&mut footer).map_err(io)?;
    let meta = Bytes::new(&footer).structure(0)?;
    let schema = meta.list(2);
    let root = schema.first().ok_or("damaged Parquet file")?;
    // A flat file: the root's children are all the elements there are.
    let cols: Vec<Col> = schema[1..].iter().take(MAX_COLS + 1).map(column).collect::<Res<_>>()?;
    if cols.len() > MAX_COLS {
        return Err(format!("more than {MAX_COLS} columns"));
    }
    if cols.is_empty() || root.int(5) != Some(cols.len() as i64) {
        return damaged();
    }
    let rows = size(meta.int(3), usize::MAX)?;
    if rows > MAX_ROWS {
        return Err(format!("more than {MAX_ROWS} rows"));
    }
    let mut out: Vec<Builder> = cols.iter().map(|_| Builder::new()).collect();
    let mut seen = 0usize;
    for g in meta.list(4) {
        let here = size(g.int(3), rows - seen)?;
        seen += here;
        let chunks = g.list(1);
        if chunks.len() != cols.len() {
            return damaged();
        }
        for ((ch, c), out) in chunks.iter().zip(&cols).zip(&mut out) {
            let m = ch.get(3).ok_or("encrypted Parquet columns are not supported")?;
            if ch.get(1).is_some() || size(m.int(5), usize::MAX)? != here {
                return damaged();
            }
            // The dictionary page comes first when there is one.
            let first = [m.int(11).filter(|o| *o > 0), m.int(9)].into_iter().flatten().min();
            let (from, size) = (size(first, usize::MAX)? as u64, size(m.int(7), usize::MAX)? as u64);
            // SECURITY: the chunk must lie inside the file before memory is taken for it (CWE-789).
            if from.checked_add(size).is_none_or(|e| e > len) {
                return damaged();
            }
            let mut raw = vec![0; size as usize];
            f.seek(SeekFrom::Start(from)).map_err(io)?;
            f.read_exact(&mut raw).map_err(io)?;
            chunk(&mut Bytes::new(&raw), m.int(4).unwrap_or(0), here, c, out)?;
        }
    }
    if seen != rows {
        return damaged();
    }
    Ok(Source {
        names: cols.into_iter().map(|c| c.name).collect(),
        cols: out,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::super::file::tests::folder;
    use super::super::view;
    use super::*;

    const FILES: [(&str, &[u8]); 4] = [
        ("snappy", include_bytes!("../../tests/data/table/snappy.parquet")),
        ("zstd-v2", include_bytes!("../../tests/data/table/zstd-v2.parquet")),
        ("plain", include_bytes!("../../tests/data/table/plain.parquet")),
        ("rowgroups", include_bytes!("../../tests/data/table/rowgroups.parquet")),
    ];

    /// The rows of a file as text, through a view made for it.
    fn rows(dir: &std::path::Path, bytes: &[u8]) -> Res<String> {
        let f = dir.join("t.parquet");
        std::fs::write(&f, bytes).unwrap();
        let v = dir.join("t.nxs");
        std::fs::write(&v, view::describe(&f, "T")?).unwrap();
        let o = view::open(
            &v,
            view::Options {
                no_cache: true,
                ..Default::default()
            },
        )?;
        let s = &o.book.sheets[0];
        let line = |r| {
            s.cols
                .iter()
                .map(|c| c.data.cell(r).into_owned())
                .collect::<Vec<_>>()
                .join(",")
                + "\n"
        };
        Ok((0..s.rows).map(line).collect())
    }

    /// The files were written by pyarrow (scripts/bench/make_table_fixtures.py), which also wrote the expected text.
    #[test]
    fn files_written_by_arrow_read_the_same() {
        let d = folder("parquet");
        for (name, bytes) in FILES {
            let got = rows(&d, bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(got, include_str!("../../tests/data/table/parquet.expected"), "{name}");
        }
        let e = rows(&d, include_bytes!("../../tests/data/table/gzip.parquet")).unwrap_err();
        assert!(e.contains("GZIP"), "{e}");
        let e = rows(&d, include_bytes!("../../tests/data/table/nested.parquet")).unwrap_err();
        assert!(e.contains("lists and nested"), "{e}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn damaged_files_never_panic() {
        let d = folder("parquet-bad");
        let f = d.join("x");
        for (_, bytes) in FILES {
            // Every byte changed in turn, and every length: an answer or an error, never a crash.
            for i in 0..bytes.len() {
                let mut b = bytes.to_vec();
                b[i] ^= if i % 2 == 0 { 0xff } else { 0x01 };
                std::fs::write(&f, &b).unwrap();
                let _ = read(File::open(&f).unwrap());
                if i % 7 == 0 {
                    std::fs::write(&f, &bytes[..i]).unwrap();
                    assert!(read(File::open(&f).unwrap()).is_err());
                }
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn small_parts() {
        assert_eq!(timestamp(-1, 1_000), "1969-12-31T23:59:59.999Z");
        assert_eq!(timestamp(951_782_400, 1), "2000-02-29T00:00:00Z");
        assert_eq!(civil(-719_468), (0, 3, 1));
        // Snappy: "abcabcabc" as a literal and an overlapping copy.
        assert_eq!(snappy(&[9, 8, b'a', b'b', b'c', 0x09, 3], 9).unwrap(), b"abcabcabc");
        assert!(snappy(&[9, 8, b'a', b'b', b'c', 0x09, 4], 9).is_err());
        assert!(snappy(&[1, 0], 1).is_err() && snappy(&[255, 255, 255, 255, 15], 1).is_err());
        // 3-bit numbers 0..7, packed (the example of the specification), then a run.
        let b = [3, 0x88, 0xc6, 0xfa, 6, 5];
        assert_eq!(
            runs(&mut Bytes::new(&b), 3, 10).unwrap(),
            [0, 1, 2, 3, 4, 5, 6, 7, 5, 5]
        );
        assert!(runs(&mut Bytes::new(&[0, 0]), 1, 5).is_err());
    }
}
