// =============================================================================
// File: crates/nxdb/src/table/file.rs
// Purpose: a table book as a partition file (rows OMS-D1, OMS-D3, OMS-D4): columns packed by type, calculated columns
//          stored beside them, and the sheet's own text kept, so `nxdb export --nxs` gives the sheet back.
//          Segments:
//            table/frame        (meta)  JSON: the text around the rows, and where each sheet's rows go
//            table/columns      (meta)  JSON: how each column is packed
//            table/s0/c0/dec    (table) `i64` little endian, scale in table/columns
//            table/s0/c0/ends, /text    text cells: `u64` ends, then the text
//            table/s0/c0/value  (table) the calculated values of a column formula
//            table/single       (table) values of constants and of single formula cells
//          Attributes: table_format = nxdb-table-v1; a view's cached copy also has `source` (view.rs).
// Inputs:  books; table files (UNTRUSTED: every chunk is checked by the partition reader, then every count and length
//          is checked here).
// Outputs: new files (never over an existing one, except a view's own cache); books.
// Security controls: segment sizes are capped before they are read (CWE-400); counts must agree with the header
//          (CWE-20, CWE-125); text must be UTF-8; the frame goes through the same reader as any `.nxs` text. The
//          stored values are what the writer calculated: `calculate` gives them again from the cells, and
//          `nxdb table check` compares the two (NIST SI-7).
// Dependencies: partition.rs, serde_json (pinned).
// =============================================================================

use super::calc::{calculate, Calc};
use super::num::{Dim, Exact, Num, Unit};
use super::sheet::{Book, Data, Part, Texts, Value};
use crate::partition::{Codec, PartitionReader, PartitionWriter, SegmentKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// Value of the attribute `table_format`.
pub const FORMAT: &str = "nxdb-table-v1";
/// Largest segment read.
const MAX_SEGMENT: u64 = 4 << 30;
/// Largest frame and column list.
const MAX_META: u64 = 32 << 20;
/// Chunk size of table files: small enough that reading a few columns stays cheap.
const CHUNK: u64 = 1 << 20;
/// Most rows of a sheet in a table file.
pub const MAX_ROWS: usize = 50_000_000;

/// How one column is packed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Pack {
    Dec(u8),
    Text,
    Calc,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Columns {
    rows: usize,
    pack: Vec<Pack>,
}

/// A piece of the frame.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Piece {
    Text(String),
    Rows(usize),
}

/// What `save` wrote.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Saved {
    pub sheets: usize,
    pub rows: usize,
    pub columns: usize,
    pub calculated_columns: usize,
    /// Calculated numbers whose exact fraction became too large and was rounded.
    pub rounded: usize,
    /// Merkle root of the file.
    pub root: String,
}

fn meta<T: Serialize>(w: &mut PartitionWriter, name: &str, v: &T) -> Result<(), String> {
    let j = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    put(w, name, SegmentKind::Meta, BTreeMap::new(), &j)
}

fn put(
    w: &mut PartitionWriter,
    name: &str,
    kind: SegmentKind,
    attrs: BTreeMap<String, String>,
    bytes: &[u8],
) -> Result<(), String> {
    w.add_segment(name, kind, attrs, &mut &bytes[..], bytes.len() as u64)
        .map_err(|e| e.to_string())
}

/// Writes `b` and its calculated values to a new table file. `attrs` are extra partition attributes. With `replace`
/// an existing file is replaced in one step (a view's own cache only).
///
/// # Errors
/// An existing `path` (without `replace`), or a write that fails.
pub fn save(b: &Book, calc: &Calc, path: &Path, attrs: &[(&str, &str)], replace: bool) -> Result<Saved, String> {
    let e = |e: crate::partition::PartitionError| e.to_string();
    // Manifest room: a name, a root and attributes per segment, and one hash per chunk.
    let cells: usize = b.sheets.iter().map(|s| s.rows * s.cols.len()).sum();
    let cols: usize = b.sheets.iter().map(|s| s.cols.len()).sum();
    let reserve = (cols * 2048 + cells / 1000 + (1 << 16)) as u64;
    let mut w = if replace {
        PartitionWriter::create_replacing(path, CHUNK, reserve).map_err(e)?
    } else {
        PartitionWriter::create(path, CHUNK, reserve).map_err(e)?
    };
    w.set_codec(Some(Codec::Zstd(1))).map_err(e)?;
    w.set_attr("table_format", FORMAT);
    for (k, v) in attrs {
        w.set_attr(k, v);
    }
    let frame: Vec<Piece> = b
        .frame
        .iter()
        .map(|p| match p {
            Part::Text(t) => Piece::Text(t.clone()),
            Part::Rows(si) => Piece::Rows(*si),
        })
        .collect();
    meta(&mut w, "table/frame", &frame)?;
    let columns: Vec<Columns> = b
        .sheets
        .iter()
        .map(|s| Columns {
            rows: s.rows,
            pack: s
                .cols
                .iter()
                .map(|c| match &c.data {
                    Data::Dec { scale, .. } => Pack::Dec(*scale),
                    Data::Texts(_) => Pack::Text,
                    Data::Calc(_) => Pack::Calc,
                })
                .collect(),
        })
        .collect();
    meta(&mut w, "table/columns", &columns)?;
    let table = SegmentKind::Table;
    for (si, s) in b.sheets.iter().enumerate() {
        for (ci, c) in s.cols.iter().enumerate() {
            let at = format!("table/s{si}/c{ci}");
            match &c.data {
                Data::Dec { vals, .. } => {
                    let v: Vec<u8> = vals.iter().flat_map(|x| x.to_le_bytes()).collect();
                    put(&mut w, &format!("{at}/dec"), table, BTreeMap::new(), &v)?;
                }
                Data::Texts(t) => {
                    let ends: Vec<u8> = t.ends.iter().flat_map(|x| x.to_le_bytes()).collect();
                    put(&mut w, &format!("{at}/ends"), table, BTreeMap::new(), &ends)?;
                    put(&mut w, &format!("{at}/text"), table, BTreeMap::new(), t.blob.as_bytes())?;
                }
                Data::Calc(_) => {}
            }
            if let Some(v) = calc.rules.get(&(si, ci)) {
                values(&mut w, &format!("{at}/value"), v.iter())?;
            }
        }
    }
    values(&mut w, "table/single", singles(b, calc).iter())?;
    let m = w.finish().map_err(e)?;
    Ok(Saved {
        sheets: b.sheets.len(),
        rows: b.sheets.iter().map(|s| s.rows).sum(),
        columns: cols,
        calculated_columns: calc.rules.len(),
        rounded: calc.rounded(),
        root: m.root,
    })
}

/// Values of the constants, then of the single formula cells, in the book's order.
fn singles(b: &Book, calc: &Calc) -> Vec<Value> {
    let mut out: Vec<Value> = (0..b.consts.len()).map(|i| calc.constant(i)).collect();
    for (si, s) in b.sheets.iter().enumerate() {
        for (ci, c) in s.cols.iter().enumerate() {
            out.extend(c.cells.keys().map(|r| calc.get(b, si, ci, *r)));
        }
    }
    out
}

/// Marks of the value encoding.
const EMPTY: u8 = 0;
const FALSE: u8 = 1;
const TRUE: u8 = 2;
const TEXT: u8 = 3;
const ERROR: u8 = 4;
/// Bits of a number's mark: `NUM`, plus how it is written.
const NUM: u8 = 0x10;
const WIDE: u8 = 1;
const APPROX: u8 = 2;
const UNSURE: u8 = 4;

/// Writes values one after the other; the units they are shown in are listed in the attribute `units`.
fn values<'a>(w: &mut PartitionWriter, name: &str, vals: impl Iterator<Item = &'a Value>) -> Result<(), String> {
    let mut units: Vec<Arc<Unit>> = Vec::new();
    let (mut out, mut n) = (Vec::new(), 0u64);
    for v in vals {
        n += 1;
        match v {
            Value::Empty => out.push(EMPTY),
            Value::Bool(b) => out.push(if *b { TRUE } else { FALSE }),
            Value::Text(t) | Value::Error(t) => {
                out.push(if matches!(v, Value::Text(_)) { TEXT } else { ERROR });
                out.extend((t.len() as u32).to_le_bytes());
                out.extend(t.as_bytes());
            }
            Value::Num(x) => {
                let unit = match &x.unit {
                    None => 0,
                    Some(u) => match units.iter().position(|k| Arc::ptr_eq(k, u) || k == u) {
                        Some(i) => i + 1,
                        // More units than the attribute holds: the value keeps its dimension, not the unit.
                        None if units.len() >= 60 => 0,
                        None => {
                            units.push(u.clone());
                            units.len()
                        }
                    },
                };
                let small = |v: i128| i64::try_from(v).ok();
                let mut mark = NUM | if x.unc.is_some() { UNSURE } else { 0 };
                let mut num = Vec::with_capacity(32);
                match x.v {
                    Exact::Approx(f) => {
                        mark |= APPROX;
                        num.extend(f.to_le_bytes());
                    }
                    Exact::Ratio(a, b) => match (small(a), small(b)) {
                        (Some(a), Some(b)) => {
                            num.extend(a.to_le_bytes());
                            num.extend(b.to_le_bytes());
                        }
                        _ => {
                            mark |= WIDE;
                            num.extend(a.to_le_bytes());
                            num.extend(b.to_le_bytes());
                        }
                    },
                }
                out.push(mark);
                out.push(unit as u8);
                out.extend(x.dim.0.map(|d| d as u8));
                out.extend(num);
                if let Some(u) = x.unc {
                    out.extend(u.to_le_bytes());
                }
            }
        }
    }
    let list: Vec<&str> = units.iter().map(|u| u.text.as_str()).collect();
    let attrs = BTreeMap::from([("units".into(), list.join(" ")), ("values".into(), n.to_string())]);
    put(w, name, SegmentKind::Table, attrs, &out)
}

/// Takes `N` bytes off the front.
fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (a, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(*a)
}

/// Reads one value. `None` when the bytes are cut short or not a value.
fn read_value(b: &mut &[u8], units: &[Arc<Unit>]) -> Option<Value> {
    let [mark] = take(b)?;
    Some(match mark {
        EMPTY => Value::Empty,
        FALSE => Value::Bool(false),
        TRUE => Value::Bool(true),
        TEXT | ERROR => {
            let n = u32::from_le_bytes(take(b)?) as usize;
            let t = std::str::from_utf8(b.get(..n)?).ok()?;
            *b = &b[n..];
            if mark == TEXT {
                Value::Text(t.into())
            } else {
                Value::Error(t.into())
            }
        }
        m if m & !(WIDE | APPROX | UNSURE) == NUM => {
            let [unit] = take(b)?;
            let dim = Dim(take::<3>(b)?.map(|d| d as i8));
            let unit = match unit {
                0 => None,
                u => Some(units.get(u as usize - 1)?.clone()),
            };
            let v = if m & APPROX != 0 {
                Exact::Approx(f64::from_le_bytes(take(b)?))
            } else {
                let (n, d) = if m & WIDE != 0 {
                    (i128::from_le_bytes(take(b)?), i128::from_le_bytes(take(b)?))
                } else {
                    (i64::from_le_bytes(take(b)?).into(), i64::from_le_bytes(take(b)?).into())
                };
                // SECURITY: a crafted file cannot bring in a zero or negative denominator (CWE-369).
                if d <= 0 {
                    return None;
                }
                Exact::ratio(n, d)
            };
            let unc = match m & UNSURE {
                0 => None,
                _ => Some(f64::from_le_bytes(take(b)?)),
            };
            if unit.as_ref().is_some_and(|u| u.dim != dim) {
                return None;
            }
            Value::Num(Num { v, unc, dim, unit })
        }
        _ => return None,
    })
}

/// An open table file.
pub struct TableFile {
    r: PartitionReader,
    pub book: Book,
}

impl TableFile {
    /// Opens a table file and reads its cells (not the stored values).
    ///
    /// # Errors
    /// Not a table file, a damaged one, or one whose parts do not fit together.
    pub fn open(path: &Path) -> Result<TableFile, String> {
        let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
        if r.manifest().attrs.get("table_format").map(String::as_str) != Some(FORMAT) {
            return Err("not a table file (`nxdb import --nxs` makes one)".into());
        }
        let bad = |what: &str| format!("damaged table file: {what}");
        let frame: Vec<Piece> =
            serde_json::from_slice(&read(&mut r, "table/frame", MAX_META)?).map_err(|_| bad("frame"))?;
        let columns: Vec<Columns> =
            serde_json::from_slice(&read(&mut r, "table/columns", MAX_META)?).map_err(|_| bad("columns"))?;
        // The frame without rows is itself `.nxs` text: one reader checks names, types, units and formulas.
        let text: String = frame
            .iter()
            .map(|p| match p {
                Piece::Text(t) => t.as_str(),
                Piece::Rows(_) => "",
            })
            .collect();
        let mut book = Book::parse(&text).map_err(|d| bad(&super::sheet::diag_text("frame", &d)))?;
        if columns.len() != book.sheets.len() {
            return Err(bad("sheet count"));
        }
        for (si, col) in columns.iter().enumerate() {
            if col.rows > MAX_ROWS {
                return Err(bad("too many rows"));
            }
            let mut data = Vec::with_capacity(col.pack.len());
            for (ci, p) in col.pack.iter().enumerate() {
                let calculated = book.sheets[si].cols.get(ci).is_some_and(|c| c.rule.is_some());
                let at = format!("table/s{si}/c{ci}");
                data.push(match p {
                    Pack::Calc if !calculated => return Err(bad("a calculated column without a formula")),
                    Pack::Calc => Data::Calc(col.rows),
                    Pack::Dec(scale) => {
                        let v = read(&mut r, &format!("{at}/dec"), MAX_SEGMENT)?;
                        if *scale > 38 || v.len() % 8 != 0 {
                            return Err(bad("numbers"));
                        }
                        Data::Dec {
                            vals: v.as_chunks().0.iter().map(|c| i64::from_le_bytes(*c)).collect(),
                            scale: *scale,
                        }
                    }
                    Pack::Text => {
                        let ends = read(&mut r, &format!("{at}/ends"), MAX_SEGMENT)?;
                        let ends: Vec<u64> = ends.as_chunks().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
                        let blob = String::from_utf8(read(&mut r, &format!("{at}/text"), MAX_SEGMENT)?)
                            .map_err(|_| bad("text"))?;
                        // SECURITY: every end in order, inside the text and on a character (CWE-125).
                        let mut last = 0;
                        let ok = ends.iter().all(|e| {
                            let ok = *e >= last && usize::try_from(*e).is_ok_and(|e| blob.is_char_boundary(e));
                            last = *e;
                            ok
                        });
                        if !ok {
                            return Err(bad("text"));
                        }
                        Data::Texts(Texts { ends, blob })
                    }
                });
            }
            book.fill(si, col.rows, data).map_err(|e| bad(&e))?;
        }
        let sheets = book.sheets.len();
        book.frame = frame
            .into_iter()
            .map(|p| match p {
                Piece::Text(t) => Ok(Part::Text(t)),
                Piece::Rows(si) if si < sheets => Ok(Part::Rows(si)),
                Piece::Rows(_) => Err(bad("frame")),
            })
            .collect::<Result<_, _>>()?;
        book.read_cell_formulas().map_err(|e| bad(&e))?;
        Ok(TableFile { r, book })
    }

    /// A partition attribute.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.r.manifest().attrs.get(name).map(String::as_str)
    }

    /// The stored calculated values.
    ///
    /// # Errors
    /// Values that are missing, cut short or do not fit the columns.
    pub fn stored(&mut self) -> Result<Calc, String> {
        let mut calc = Calc::default();
        let mut keys = Vec::new();
        for (si, s) in self.book.sheets.iter().enumerate() {
            for (ci, c) in s.cols.iter().enumerate() {
                if c.rule.is_some() {
                    keys.push((si, ci, s.rows));
                }
            }
        }
        for (si, ci, rows) in keys {
            let v = self.values(&format!("table/s{si}/c{ci}/value"), rows)?;
            calc.rules.insert((si, ci), v);
        }
        let cells: Vec<(usize, usize, usize)> = self
            .book
            .sheets
            .iter()
            .enumerate()
            .flat_map(|(si, s)| {
                let cols = s.cols.iter().enumerate();
                cols.flat_map(move |(ci, c)| c.cells.keys().map(move |r| (si, ci, *r)))
            })
            .collect();
        let consts = self.book.consts.len();
        let mut v = self.values("table/single", consts + cells.len())?;
        let single = v.split_off(consts);
        calc.set_singles(v, cells.into_iter().zip(single).collect());
        Ok(calc)
    }

    fn values(&mut self, name: &str, want: usize) -> Result<Vec<Value>, String> {
        let bad = || format!("damaged table file: {name}");
        let units = self
            .r
            .segment(name)
            .and_then(|s| s.attrs.get("units"))
            .cloned()
            .unwrap_or_default();
        let units: Vec<Arc<Unit>> = units
            .split(' ')
            .filter(|u| !u.is_empty())
            .map(|u| Unit::parse(u).map(Arc::new))
            .collect::<Result<_, _>>()?;
        let bytes = read(&mut self.r, name, MAX_SEGMENT)?;
        // A value takes at least one byte, so this cannot reserve more than was read (CWE-789).
        let mut out = Vec::with_capacity(want.min(bytes.len()));
        let mut b = &bytes[..];
        while !b.is_empty() && out.len() < want {
            out.push(read_value(&mut b, &units).ok_or_else(bad)?);
        }
        if !b.is_empty() || out.len() != want {
            return Err(bad());
        }
        Ok(out)
    }

    /// Calculates the file's formulas again and compares them with the stored values. Returns the number compared.
    ///
    /// # Errors
    /// The first value that differs.
    pub fn check(&mut self) -> Result<usize, String> {
        let (kept, now) = (self.stored()?, calculate(&self.book)?);
        let mut n = 0;
        for (si, s) in self.book.sheets.iter().enumerate() {
            for (ci, c) in s.cols.iter().enumerate() {
                let rows: Vec<usize> = if c.rule.is_some() {
                    (0..s.rows).collect()
                } else {
                    c.cells.keys().copied().collect()
                };
                for r in rows {
                    if kept.get(&self.book, si, ci, r) != now.get(&self.book, si, ci, r) {
                        return Err(format!(
                            "stored value of {}.{}[{r}] is not what its formula gives",
                            s.name, c.name
                        ));
                    }
                    n += 1;
                }
            }
        }
        Ok(n)
    }
}

fn read(r: &mut PartitionReader, name: &str, cap: u64) -> Result<Vec<u8>, String> {
    let len = r
        .segment(name)
        .ok_or_else(|| format!("damaged table file: no {name}"))?
        .length;
    r.read_range(name, 0, len, cap).map_err(|e| e.to_string())
}

/// Opens a book from a `.nxs` file or a table file, by what the file holds. Returns the book and, for a table file,
/// the file.
///
/// # Errors
/// A file that cannot be read, or every problem of a sheet.
pub fn open_any(path: &Path) -> Result<(Book, Option<TableFile>), String> {
    use std::io::Read;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let io = |e: std::io::Error| format!("cannot read {name}: {}", e.kind());
    let mut head = [0u8; 8];
    let f = std::fs::File::open(path).map_err(io)?;
    let n = (&f).take(8).read(&mut head).map_err(io)?;
    if head[..n] == crate::partition::MAGIC {
        let t = TableFile::open(path)?;
        return Ok((t.book.clone(), Some(t)));
    }
    let mut bytes = head[..n].to_vec();
    // SECURITY: never more than the sheet cap plus one byte in memory (CWE-400).
    f.take(super::sheet::MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{name} is not a text file"))?;
    let book = Book::parse(&text).map_err(|d| super::sheet::diag_text(&name, &d))?;
    Ok((book, None))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::calc::print;
    use super::super::sheet::tests::BENCH;
    use super::*;

    /// A new empty folder of this test alone.
    pub fn folder(tag: &str) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("nxdb-table-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_sheet_goes_through_a_table_file_unchanged() {
        let d = folder("file");
        // Every kind of value: text, numbers with uncertainty, errors, empty cells, wide fractions, rounded results.
        let all = "sheet A\nN : Number ms\n\n| T     | N       | W | F | B | X |\n| ----- | ------- | --- | --- | --- | --- |\n| a\\|b  | 21.3(4) | 1.50 | * | * | * |\n|       |         | 2.25 | * | * | * |\n| = 1/3 | -4      | 0.00 | * | * | * |\n\nF := N / 3s ^ 2\nB := W > 1\nX := 1 / W\n\nsheet S\n| V | U |\n| --- | --- |\n| = A.W.stdev() | = A.N[0] |\n| = 99999999999999999999999999999999999999 / 7 | = 1 ± 0.1 |\n";
        for (i, src) in [BENCH, all, "", "// only a note\n", "sheet E\n| A |\n| - |\n"]
            .iter()
            .enumerate()
        {
            let b = Book::parse(src).unwrap();
            let c = calculate(&b).unwrap();
            let p = d.join(format!("{i}.nxdbp"));
            save(&b, &c, &p, &[], false).unwrap();
            let mut t = TableFile::open(&p).unwrap();
            assert_eq!(t.book.to_nxs(), b.to_nxs());
            let kept = t.stored().unwrap();
            assert_eq!(print(&t.book, &kept), print(&b, &c), "{i}");
            t.check().unwrap();
            // Never written over.
            assert!(save(&b, &c, &p, &[], false).is_err());
        }
        let (b, f) = open_any(&d.join("0.nxdbp")).unwrap();
        assert!(b.to_nxs() == BENCH && f.is_some());
        std::fs::write(d.join("a.nxs"), BENCH).unwrap();
        assert!(open_any(&d.join("a.nxs")).unwrap().1.is_none());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Rewrites one segment of a table file and signs off its hashes, as an attacker who can write the file could.
    fn forge(from: &Path, to: &Path, name: &str, f: impl Fn(&mut Vec<u8>)) {
        let mut r = PartitionReader::open(from).unwrap();
        let mut w = PartitionWriter::create(to, CHUNK, 1 << 16).unwrap();
        w.set_attr("table_format", FORMAT);
        for s in r.manifest().segments.clone() {
            let mut b = r.read_range(&s.name, 0, s.length, MAX_SEGMENT).unwrap();
            if s.name == name {
                f(&mut b);
            }
            let mut attrs = s.attrs.clone();
            attrs.remove("codec");
            put(&mut w, &s.name, s.kind, attrs, &b).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn damaged_and_forged_files_are_refused() {
        let d = folder("forged");
        let b = Book::parse(BENCH).unwrap();
        let good = d.join("good.nxdbp");
        save(&b, &calculate(&b).unwrap(), &good, &[], false).unwrap();
        type Change = fn(&mut Vec<u8>);
        let cases: [(&str, Change); 9] = [
            ("table/frame", |b| b.truncate(5)),
            ("table/columns", |b| *b = b"[]".to_vec()),
            ("table/s0/c2/dec", |b| b.truncate(9)),
            ("table/s0/c2/dec", |b| b.truncate(8)),
            ("table/s0/c0/ends", |b| b[0] = 200),
            ("table/s0/c0/text", |b| b[0] = 0xff),
            ("table/s0/c4/value", |b| b.truncate(20)),
            ("table/s0/c4/value", |b| b[13..21].fill(0)),
            ("table/single", |b| b.push(0)),
        ];
        for (i, (seg, f)) in cases.iter().enumerate() {
            let p = d.join(format!("{i}.nxdbp"));
            forge(&good, &p, seg, f);
            assert!(TableFile::open(&p).and_then(|mut t| t.stored()).is_err(), "{seg} {i}");
        }
        // A stored value that its formula does not give: opens, but `check` finds it.
        let p = d.join("value.nxdbp");
        forge(&good, &p, "table/s0/c4/value", |b| b[5] ^= 2);
        let e = TableFile::open(&p).unwrap().check().unwrap_err();
        assert!(e.contains("Runs.Rate[0]"), "{e}");
        assert!(TableFile::open(&d.join("none")).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
