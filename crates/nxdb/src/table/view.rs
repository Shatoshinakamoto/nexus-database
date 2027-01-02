// =============================================================================
// File: crates/nxdb/src/table/view.rs
// Purpose: external views (row OMS-D2): a small `.nxs` file holds the columns, units and formulas, while the rows stay
//          in a CSV, TSV or Parquet file beside it. The file is named by a comment line inside the sheet, so the view
//          is still a valid sheet for every other `.nxs` reader:
//
//              sheet Ops
//              // rows: ops.csv
//              Latency : Number ms
//              | Host | Latency | Slow |
//              | ---- | ------- | ---- |
//              Slow := Latency > 20ms
//
//          Opening a view reads the rows once, packs them by column, calculates the formulas and keeps the result as
//          a table file next to the view (`NAME.nxs.cache.nxdbp`); the next open reads that copy. A changed row file
//          or view makes a new copy. Differences between the view's columns and the file's ("drift") are reported in
//          both directions.
// Inputs:  the view (UNTRUSTED), the row files (UNTRUSTED), the cached copy (checked, see file.rs).
// Outputs: a calculated book; a drift report; the cached copy.
// Security controls: a row file is a plain relative path at or below the view's folder, also after links are resolved
//          (CWE-22, CWE-59); at most 8 GiB, 20,000,000 rows, 256 columns, 64 KiB per cell and 16 MiB per record
//          (CWE-400); cell text is escaped, so a `=` in a CSV file never becomes a formula (CWE-1236, CWE-94); a row
//          with a missing or extra field stops the read, so values never shift into another column.
//          The cached copy is used only for the same view text, file size and change time; `verify` also compares the
//          SHA-256 of the row files (NIST SI-7).
// Dependencies: sha2, serde_json (pinned).
// =============================================================================

use super::calc::{calculate, Calc};
use super::file::{save, TableFile};
use super::num::{Decimal, Unit};
use super::parquet;
use super::sheet::{cell_text, diag_text, short, valid_name, Book, Column, Data, Part, Texts, Ty, MAX_COLS, NULL};
use crate::partition::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Largest row file.
const MAX_SOURCE: u64 = 8 << 30;
/// Most rows of one row file.
pub const MAX_ROWS: usize = 20_000_000;
/// Longest cell.
const MAX_CELL: usize = 64 << 10;
/// Longest record.
const MAX_RECORD: usize = 16 << 20;
/// Rows looked at to find the type of a column that the view does not declare.
pub const SAMPLE: usize = 10_000;
/// Starts the line that names a sheet's row file.
pub const ROWS: &str = "// rows:";

/// The columns of a row file, packed.
pub(super) struct Source {
    /// Header text of each column.
    pub names: Vec<String>,
    pub cols: Vec<Builder>,
    pub rows: usize,
}

/// Packs one column while it is read: exact decimals as long as every cell is one, else text.
pub(super) struct Builder {
    vals: Vec<i64>,
    scales: Vec<u8>,
    max_scale: u8,
    texts: Option<Texts>,
    /// The first cell that is not a plain number: row and text.
    odd: Option<(usize, String)>,
    /// The first cell that is neither a boolean nor empty.
    not_bool: bool,
    filled: usize,
}

impl Builder {
    pub fn new() -> Builder {
        Builder {
            vals: vec![],
            scales: vec![],
            max_scale: 0,
            texts: None,
            odd: None,
            not_bool: false,
            filled: 0,
        }
    }

    /// Adds a cell as text from the file.
    pub fn push(&mut self, t: &str) {
        let t = t.trim();
        if let Some(texts) = &mut self.texts {
            self.filled += usize::from(!t.is_empty());
            self.not_bool |= !matches!(t, "" | "true" | "false");
            // Most cells need no escape; only the others pay for the copy.
            let odd = |b: u8| b < 0x20 || matches!(b, 0x7f | 0xc2 | b'|' | b'\\'); // 0xc2 starts the C1 controls
            if t.bytes().any(odd) || t.starts_with(['=', '*', '\'']) {
                texts.push(&cell_text(t));
            } else {
                texts.push(t);
            }
            return;
        }
        if t.is_empty() {
            self.vals.push(NULL);
            self.scales.push(0);
            return;
        }
        match Decimal::parse(t).and_then(|d| Some((i64::try_from(d.mant).ok()?, d.scale))) {
            Some((m, s)) if m != NULL => self.number(m, s),
            _ => {
                self.odd = Some((self.vals.len(), short(t)));
                self.become_texts();
                self.push(t);
            }
        }
    }

    /// Adds `mant / 10^scale`.
    pub fn number(&mut self, mant: i64, scale: u8) {
        self.filled += 1;
        self.not_bool = true;
        self.vals.push(mant);
        self.scales.push(scale);
        self.max_scale = self.max_scale.max(scale);
    }

    /// Gives up on numbers: every earlier cell gets back the text it had.
    fn become_texts(&mut self) {
        let mut t = Texts::default();
        for (m, s) in self.vals.iter().zip(&self.scales) {
            if *m == NULL {
                t.push("");
            } else {
                let d = Decimal {
                    mant: *m as i128,
                    scale: *s,
                };
                t.push(&d.to_string());
            }
        }
        (self.vals, self.scales) = (vec![], vec![]);
        self.texts = Some(t);
    }

    fn finish(mut self) -> Data {
        if self.texts.is_none() {
            // One scale for the whole column: 1.5 and 2.25 become 1.50 and 2.25, the same values.
            let up = |(m, s): (&i64, &u8)| match *m {
                NULL => Some(NULL),
                m => m
                    .checked_mul(10i64.checked_pow((self.max_scale - s) as u32)?)
                    .filter(|m| *m != NULL),
            };
            let vals: Option<Vec<i64>> = self.vals.iter().zip(&self.scales).map(up).collect();
            if let Some(vals) = vals {
                let scale = self.max_scale;
                return Data::Dec { vals, scale };
            }
            self.become_texts();
        }
        Data::Texts(self.texts.unwrap_or_default())
    }
}

/// A difference between the view and a row file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "drift", rename_all = "snake_case")]
pub enum Drift {
    /// The view has a column that the file does not.
    MissingInFile { sheet: String, column: String },
    /// The file has a column that the view does not show.
    NotInView { sheet: String, column: String },
    /// A column does not hold what the view, or the first rows, said.
    Type {
        sheet: String,
        column: String,
        expected: String,
        row: usize,
        found: String,
    },
}

impl std::fmt::Display for Drift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Drift::MissingInFile { sheet, column } => {
                write!(f, "{sheet}.{column}: in the view, but not in the row file")
            }
            Drift::NotInView { sheet, column } => write!(f, "{sheet}: the row file has `{column}`, the view does not"),
            Drift::Type {
                sheet,
                column,
                expected,
                row,
                found,
            } => write!(f, "{sheet}.{column}: {expected}, but row {row} holds `{found}`"),
        }
    }
}

/// What identifies the state of one row file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Stamp {
    file: String,
    bytes: u64,
    /// Change time in nanoseconds since 1970.
    changed: String,
    sha256: String,
}

/// Kept with the cached copy.
#[derive(Debug, Serialize, Deserialize)]
struct CacheInfo {
    view_sha256: String,
    files: Vec<Stamp>,
    drift: Vec<Drift>,
}

/// An open view.
pub struct View {
    pub book: Book,
    pub calc: Calc,
    pub drift: Vec<Drift>,
    /// The rows came from the cached copy.
    pub cached: bool,
    /// Why no cached copy could be kept, when that failed.
    pub cache_error: Option<String>,
}

/// How to open a view.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Options {
    /// Neither read nor write a cached copy.
    pub no_cache: bool,
    /// Compare the SHA-256 of the row files too (reads them whole).
    pub verify: bool,
}

/// Where the cached copy of a view lives.
pub fn cache_path(view: &Path) -> PathBuf {
    let mut n = view.file_name().unwrap_or_default().to_os_string();
    n.push(".cache.nxdbp");
    view.with_file_name(n)
}

/// The row files a view names: sheet and file, in the order of the sheets.
fn row_files(b: &Book, text: &str) -> Result<Vec<(usize, String)>, String> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut sheet = None;
    for line in text.lines().map(str::trim) {
        if let Some(n) = line.strip_prefix("sheet ") {
            sheet = b.sheet(n.trim());
        } else if let Some(f) = line.strip_prefix(ROWS) {
            let si = sheet.ok_or_else(|| format!("`{ROWS}` belongs below a `sheet` line"))?;
            if out.iter().any(|(s, _)| *s == si) {
                return Err(format!("sheet `{}` names two row files", b.sheets[si].name));
            }
            if b.sheets[si].rows > 0 {
                return Err(format!(
                    "sheet `{}` has rows of its own and a row file",
                    b.sheets[si].name
                ));
            }
            out.push((si, f.trim().to_string()));
        }
    }
    Ok(out)
}

/// Finds a row file. SECURITY: only plain relative paths, and the file must still be at or below the view's folder
/// after links are resolved (CWE-22, CWE-59).
fn resolve(view: &Path, name: &str) -> Result<PathBuf, String> {
    let bad = || format!("`{}` must be a file in the view's folder or below it", short(name));
    let p = Path::new(name);
    let plain = !name.is_empty() && !name.contains('\\') && p.components().all(|c| matches!(c, Component::Normal(_)));
    if !plain {
        return Err(bad());
    }
    let dir = view
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let gone = |_| format!("the row file `{}` cannot be read", short(name));
    let (dir, file) = (
        dir.canonicalize().map_err(gone)?,
        dir.join(p).canonicalize().map_err(gone)?,
    );
    if !file.starts_with(&dir) || !file.is_file() {
        return Err(bad());
    }
    Ok(file)
}

fn stamp(name: &str, path: &Path, hash: bool) -> Result<Stamp, String> {
    let gone = |_| format!("the row file `{}` cannot be read", short(name));
    let m = path.metadata().map_err(gone)?;
    if m.len() > MAX_SOURCE {
        return Err(format!("the row file `{}` is larger than 8 GiB", short(name)));
    }
    let changed = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    let mut sha256 = String::new();
    if hash {
        let mut h = Sha256::new();
        std::io::copy(&mut File::open(path).map_err(gone)?.take(MAX_SOURCE), &mut h).map_err(gone)?;
        sha256 = hex(&h.finalize());
    }
    Ok(Stamp {
        file: name.to_string(),
        bytes: m.len(),
        changed: changed.map_or(0, |d| d.as_nanos()).to_string(),
        sha256,
    })
}

/// Opens a view: from its cached copy when that is still right, else from the row files.
///
/// # Errors
/// A view or row file that cannot be read, a row with too few or too many fields, a view column that the file does
/// not have, or a cycle between formulas. Cells of the wrong type are no error of the open: they are listed as drift
/// and read as error values.
pub fn open(path: &Path, opt: Options) -> Result<View, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let io = |e: std::io::Error| format!("cannot read {name}: {}", e.kind());
    let mut text = String::new();
    // SECURITY: a view is as small as any sheet (CWE-400).
    let cap = super::sheet::MAX_FILE as u64 + 1;
    File::open(path)
        .map_err(io)?
        .take(cap)
        .read_to_string(&mut text)
        .map_err(io)?;
    let mut book = Book::parse(&text).map_err(|d| diag_text(&name, &d))?;
    let files = row_files(&book, &text)?;
    if files.is_empty() {
        return Err(format!(
            "{name} names no row file: write `{ROWS} FILE.csv` below a `sheet` line"
        ));
    }
    let paths: Vec<PathBuf> = files.iter().map(|(_, f)| resolve(path, f)).collect::<Result<_, _>>()?;
    // Stamped before the read: a file that changes during it gets a new copy next time (CWE-367).
    let now = |hash: bool| -> Result<Vec<Stamp>, String> {
        files.iter().zip(&paths).map(|((_, f), p)| stamp(f, p, hash)).collect()
    };
    let view_sha256 = hex(&Sha256::digest(text.as_bytes()));
    let cache = cache_path(path);
    if !opt.no_cache {
        if let Some(v) = from_cache(&cache, &view_sha256, &now(opt.verify)?, opt.verify) {
            return Ok(v);
        }
    }
    let stamps = now(!opt.no_cache)?;
    let mut drift = Vec::new();
    for ((si, f), p) in files.iter().zip(&paths) {
        let src = read_source(p).map_err(|e| format!("{}: {e}", short(f)))?;
        attach(&mut book, *si, src, &mut drift)?;
    }
    let calc = calculate(&book)?;
    let mut cache_error = None;
    if !opt.no_cache {
        let info = CacheInfo {
            view_sha256,
            files: stamps,
            drift: drift.clone(),
        };
        // A read-only folder still gives the view; it only opens slowly each time.
        cache_error = serde_json::to_string(&info)
            .map_err(|e| e.to_string())
            .and_then(|i| save(&book, &calc, &cache, &[("source", &i)], true))
            .err();
    }
    Ok(View {
        book,
        calc,
        drift,
        cached: false,
        cache_error,
    })
}

/// The cached copy, when it belongs to this view text and these files. A damaged copy counts as none.
fn from_cache(cache: &Path, view: &str, now: &[Stamp], hash: bool) -> Option<View> {
    let mut t = TableFile::open(cache).ok()?;
    let info: CacheInfo = serde_json::from_str(t.attr("source")?).ok()?;
    let same = info.files.len() == now.len()
        && info.files.iter().zip(now).all(|(a, b)| {
            (&a.file, a.bytes, &a.changed) == (&b.file, b.bytes, &b.changed) && (!hash || a.sha256 == b.sha256)
        });
    if info.view_sha256 != view || !same {
        return None;
    }
    let calc = t.stored().ok()?;
    Some(View {
        book: t.book,
        calc,
        drift: info.drift,
        cached: true,
        cache_error: None,
    })
}

/// Puts the columns of a row file into sheet `si`.
fn attach(b: &mut Book, si: usize, src: Source, drift: &mut Vec<Drift>) -> Result<(), String> {
    let s = &mut b.sheets[si];
    let sheet = s.name.clone();
    let heads: Vec<(String, Option<Unit>)> = src.names.iter().map(|n| head(n)).collect();
    let mut cols: Vec<Option<Builder>> = src.cols.into_iter().map(Some).collect();
    let mut data = Vec::with_capacity(s.cols.len());
    let mut missing = Vec::new();
    for c in &mut s.cols {
        if c.rule.is_some() {
            data.push(Data::Calc(src.rows));
            continue;
        }
        let at = heads.iter().position(|(n, _)| *n == c.name);
        let Some(col) = at.and_then(|i| cols[i].take()) else {
            missing.push(Drift::MissingInFile {
                sheet: sheet.clone(),
                column: c.name.clone(),
            });
            continue;
        };
        if let Some(unit) = at.and_then(|i| heads[i].1.clone()) {
            match &c.unit {
                None if c.ty != Some(Ty::Text) => c.unit = Some(Arc::new(unit)),
                Some(u) if **u != unit => drift.push(Drift::Type {
                    sheet: sheet.clone(),
                    column: c.name.clone(),
                    expected: format!("the view says {}", u.text),
                    row: 0,
                    found: src.names[at.unwrap_or(0)].clone(),
                }),
                _ => {}
            }
        }
        data.push(settle(c, col, &sheet, drift));
    }
    let extra = heads.iter().zip(&cols).filter(|(_, c)| c.is_some());
    drift.extend(extra.map(|((n, _), _)| Drift::NotInView {
        sheet: sheet.clone(),
        column: n.clone(),
    }));
    if !missing.is_empty() {
        missing.append(drift);
        let all: Vec<String> = missing.iter().map(Drift::to_string).collect();
        return Err(format!("the view and its row file do not fit:\n{}", all.join("\n")));
    }
    b.fill(si, src.rows, data)?;
    // The rows are written after the sheet's `| --- |` line when the view is exported.
    if src.rows > 0 {
        place_rows(b, si);
    }
    Ok(())
}

/// Decides a column's type and notes where the file does not keep to it.
fn settle(c: &mut Column, col: Builder, sheet: &str, drift: &mut Vec<Drift>) -> Data {
    let odd = col.odd.clone();
    let all_bool = !col.not_bool && col.filled > 0;
    let mut note = |expected: String, row: usize, found: String| {
        drift.push(Drift::Type {
            sheet: sheet.into(),
            column: c.name.clone(),
            expected,
            row,
            found,
        });
    };
    match (c.ty, odd) {
        (None, None) => c.ty = Some(Ty::Number),
        (None, Some(_)) if all_bool => c.ty = Some(Ty::Bool),
        (None, Some((row, found))) => {
            // `12 ms` or `1e-5` in a column without a type: numbers written another way.
            let data = col.finish();
            let probe = Column {
                ty: Some(Ty::Number),
                data,
                ..c.clone()
            };
            let rows = probe.data.len();
            match (0..rows).find(|r| probe.literal(*r).is_err()) {
                None => c.ty = Some(Ty::Number),
                Some(bad) => {
                    c.ty = Some(Ty::Text);
                    c.unit = None;
                    if row >= SAMPLE || bad >= SAMPLE {
                        note(
                            format!("numbers in the first {SAMPLE} rows, read as text"),
                            bad.max(row),
                            found,
                        );
                    }
                }
            }
            return probe.data;
        }
        _ => {}
    }
    let data = col.finish();
    if matches!(
        (c.ty, &data),
        (Some(Ty::Number | Ty::Bool), Data::Texts(_)) | (Some(Ty::Bool), _)
    ) {
        let probe = Column { data, ..c.clone() };
        let mut bad = (0..probe.data.len()).filter(|r| probe.literal(*r).is_err());
        if let Some(r) = bad.next() {
            let n = 1 + bad.count();
            let ty = c.ty.map_or("", Ty::name);
            note(
                format!("{ty} in the view, {n} cell(s) are not"),
                r,
                short(&probe.data.cell(r)),
            );
        }
        return probe.data;
    }
    data
}

/// Adds the place of a view's rows to the book's text, after the table header of sheet `si`.
fn place_rows(b: &mut Book, si: usize) {
    let mut out = Vec::new();
    let (mut sheet, mut lines, mut done) = (None, 0, false);
    for p in std::mem::take(&mut b.frame) {
        let Part::Text(t) = p else {
            out.push(p);
            continue;
        };
        let mut from = 0;
        let mut at = 0;
        for line in t.split_inclusive('\n') {
            at += line.len();
            let l = line.trim();
            if let Some(n) = l.strip_prefix("sheet ") {
                (sheet, lines) = (b.sheet(n.trim()), 0);
            } else if l.starts_with('|') && sheet == Some(si) && !done {
                lines += 1;
                if lines == 2 {
                    let mut head = t[from..at].to_string();
                    if !head.ends_with('\n') {
                        head.push('\n');
                    }
                    out.push(Part::Text(head));
                    out.push(Part::Rows(si));
                    (from, done) = (at, true);
                }
            }
        }
        if from < t.len() {
            out.push(Part::Text(t[from..].to_string()));
        }
    }
    b.frame = out;
}

/// A header cell as a column name and, when it ends in a known unit in brackets, that unit: `Latency (ms)`.
fn head(h: &str) -> (String, Option<Unit>) {
    let h = h.trim();
    let (name, unit) = match h.strip_suffix([')', ']']).and_then(|r| r.rsplit_once(['(', '['])) {
        Some((n, u)) if !n.trim().is_empty() => match Unit::parse(u) {
            Ok(u) => (n.trim(), Some(u)),
            Err(_) => (h, None),
        },
        _ => (h, None),
    };
    let mut n = String::new();
    for c in name.chars() {
        if c.is_alphanumeric() || c == '_' {
            n.push(c);
        } else if !n.ends_with('_') {
            n.push('_');
        }
    }
    let mut n = n.trim_end_matches('_').to_string();
    if n.is_empty() || n.starts_with(|c: char| c.is_numeric()) {
        n.insert(0, '_');
    }
    while n.len() > 64 {
        n.pop();
    }
    (n, unit)
}

/// Reads a row file by what it holds (Parquet) or its name (`.tsv`), else as CSV.
fn read_source(path: &Path) -> Result<Source, String> {
    let io = |e: std::io::Error| format!("cannot be read: {}", e.kind());
    let mut f = File::open(path).map_err(io)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic).map_err(io)?;
    let src = if n == 4 && magic == *b"PAR1" {
        parquet::read(f)?
    } else {
        let tab = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("tsv"));
        read_csv(magic[..n].chain(f), if tab { Some(b'\t') } else { None })?
    };
    if src.names.len() > MAX_COLS {
        return Err(format!("more than {MAX_COLS} columns"));
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(d) = src.names.iter().map(|n| head(n).0).find(|n| !seen.insert(n.clone())) {
        return Err(format!("two columns are named `{d}`"));
    }
    Ok(src)
}

/// Reads CSV (RFC 4180: quotes, doubled quotes, line breaks inside quotes). The separator is `,`, or `;` when the
/// header has no comma.
pub(super) fn read_csv(r: impl Read, sep: Option<u8>) -> Result<Source, String> {
    let mut r = Records {
        r: BufReader::with_capacity(1 << 20, r),
        buf: vec![],
        pos: 0,
        end: false,
        line: 1,
        fields: vec![],
        text: vec![],
    };
    let mut sep = sep.unwrap_or(b',');
    r.start(&mut sep)?;
    if !r.next(sep)? {
        return Err("the file is empty".into());
    }
    let names: Vec<String> = (0..r.fields.len())
        .map(|i| r.field(i).map(str::to_string))
        .collect::<Result<_, _>>()?;
    if names.len() > MAX_COLS {
        return Err(format!("more than {MAX_COLS} columns"));
    }
    let mut cols: Vec<Builder> = names.iter().map(|_| Builder::new()).collect();
    let mut rows = 0;
    loop {
        let line = r.line;
        if !r.next(sep)? {
            break;
        }
        // An empty line is no row (unless the file has one column, where it is an empty cell).
        if r.fields.len() == 1 && names.len() > 1 && r.field(0)?.trim().is_empty() {
            continue;
        }
        if r.fields.len() != names.len() {
            return Err(format!(
                "line {line} has {} fields, the header {}",
                r.fields.len(),
                names.len()
            ));
        }
        if rows == MAX_ROWS {
            return Err(format!("more than {MAX_ROWS} rows"));
        }
        rows += 1;
        for (i, c) in cols.iter_mut().enumerate() {
            c.push(r.field(i)?);
        }
    }
    Ok(Source { names, cols, rows })
}

/// Splits a stream into records.
struct Records<R> {
    r: BufReader<R>,
    buf: Vec<u8>,
    pos: usize,
    end: bool,
    /// Line the next record starts on.
    line: usize,
    /// End of each field in `text`.
    fields: Vec<usize>,
    text: Vec<u8>,
}

impl<R: Read> Records<R> {
    /// Loads more bytes behind the unread ones. False at the end of the file.
    fn more(&mut self) -> Result<bool, String> {
        if self.end {
            return Ok(false);
        }
        self.buf.drain(..self.pos);
        self.pos = 0;
        let had = self.buf.len();
        self.buf.resize(had + (1 << 18), 0);
        let n = self
            .r
            .read(&mut self.buf[had..])
            .map_err(|e| format!("cannot be read: {}", e.kind()))?;
        self.buf.truncate(had + n);
        self.end = n == 0;
        Ok(n > 0)
    }

    /// Skips the byte order mark and picks the separator from the first line.
    fn start(&mut self, sep: &mut u8) -> Result<(), String> {
        while self.buf.len() < 1 << 16 && self.more()? {}
        if self.buf.starts_with(b"\xef\xbb\xbf") {
            self.pos = 3;
        }
        let first = self.buf[self.pos..].split(|b| *b == b'\n').next().unwrap_or_default();
        if *sep == b',' && !first.contains(&b',') && first.contains(&b';') {
            *sep = b';';
        }
        Ok(())
    }

    fn field(&self, i: usize) -> Result<&str, String> {
        let from = if i == 0 { 0 } else { self.fields[i - 1] };
        std::str::from_utf8(&self.text[from..self.fields[i]])
            .map_err(|_| format!("line {} is not UTF-8 text", self.line))
    }

    /// Reads one record into `fields` and `text`. False at the end of the file.
    fn next(&mut self, sep: u8) -> Result<bool, String> {
        self.fields.clear();
        self.text.clear();
        let mut quoted = false;
        // Inside a field, after its closing quote.
        let mut closed = false;
        let mut from = 0;
        let mut any = false;
        loop {
            if self.pos == self.buf.len() && !self.more()? {
                if quoted {
                    return Err(format!("line {}: a quote is not closed", self.line));
                }
                if any {
                    self.fields.push(self.text.len());
                }
                return Ok(any);
            }
            any = true;
            let rest = &self.buf[self.pos..];
            // The plain bytes up to the next special one are copied in one go.
            let run = rest
                .iter()
                .position(|b| *b == b'"' || (!quoted && (*b == sep || *b == b'\n' || *b == b'\r')))
                .unwrap_or(rest.len());
            if closed && run > 0 {
                return Err(format!("line {}: text after a closing quote", self.line));
            }
            self.text.extend_from_slice(&rest[..run]);
            if quoted {
                self.line += rest[..run].iter().filter(|b| **b == b'\n').count();
            }
            // SECURITY: one endless cell or record cannot fill the memory (CWE-400).
            if self.text.len() - from > MAX_CELL || self.text.len() > MAX_RECORD {
                return Err(format!("line {}: a cell or record is too long", self.line));
            }
            self.pos += run;
            let Some(&b) = self.buf.get(self.pos) else { continue };
            self.pos += 1;
            match b {
                b'"' if quoted => {
                    if self.pos == self.buf.len() {
                        self.more()?;
                    }
                    if self.buf.get(self.pos) == Some(&b'"') {
                        self.pos += 1;
                        self.text.push(b'"');
                    } else {
                        (quoted, closed) = (false, true);
                    }
                }
                b'"' if self.text.len() == from && !closed => quoted = true,
                // A quote in the middle of an unquoted field is a plain character.
                b'"' if !closed => self.text.push(b'"'),
                b'"' => return Err(format!("line {}: text after a closing quote", self.line)),
                b'\r' => {
                    if self.pos == self.buf.len() {
                        self.more()?;
                    }
                    if self.buf.get(self.pos) != Some(&b'\n') {
                        self.text.push(b' ');
                    }
                }
                b'\n' => {
                    self.line += 1;
                    self.fields.push(self.text.len());
                    return Ok(true);
                }
                _ => {
                    self.fields.push(self.text.len());
                    if self.fields.len() > MAX_COLS {
                        return Err(format!("line {}: more than {MAX_COLS} fields", self.line));
                    }
                    from = self.text.len();
                    closed = false;
                }
            }
        }
    }
}

/// Text of a new view for a row file: every column with the type and unit found in it.
///
/// # Errors
/// A row file that cannot be read.
pub fn describe(rows: &Path, sheet: &str) -> Result<String, String> {
    if !valid_name(sheet) {
        return Err(format!(
            "`{}` is not a sheet name (letters, digits and `_`)",
            short(sheet)
        ));
    }
    let name = rows
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.is_empty() || name.contains(['\n', '\r']) {
        return Err("name a CSV or Parquet file".into());
    }
    let src = read_source(rows).map_err(|e| format!("{}: {e}", short(&name)))?;
    let mut out = format!("sheet {sheet}\n{ROWS} {name}\n\n");
    let (mut a, mut b) = ("|".to_string(), "|".to_string());
    for (n, col) in src.names.iter().zip(src.cols) {
        let (n, unit) = head(n);
        let mut c = Column {
            name: n.clone(),
            ty: None,
            unit: unit.map(Arc::new),
            rule: None,
            cells: Default::default(),
            data: Data::Calc(0),
        };
        settle(&mut c, col, sheet, &mut Vec::new());
        let u = c
            .unit
            .as_ref()
            .filter(|_| c.ty == Some(Ty::Number))
            .map_or(String::new(), |u| format!(" {}", u.text));
        out.push_str(&format!("{n} : {}{u}\n", c.ty.map_or("Text", Ty::name)));
        let w = n.chars().count().max(3);
        a.push_str(&format!(" {n:<w$} |"));
        b.push_str(&format!(" {} |", "-".repeat(w)));
    }
    out.push_str(&format!("\n{a}\n{b}\n"));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::calc::{print, show};
    use super::super::file::tests::folder;
    use super::*;

    const VIEW: &str = "sheet Ops\n// rows: ops.csv\nLatency : Number ms\n\n| Host | Latency | Slow | Total |\n| ---- | ------- | ---- | ----- |\n\nSlow  := Latency > 20ms\nTotal := prev(Total, 0ms) + Latency\n\nsheet Sum\n| Mean |\n| ---- |\n| = Ops.Latency.mean() |\n";

    fn cells(csv: &str) -> Result<Vec<Vec<String>>, String> {
        let s = read_csv(csv.as_bytes(), None)?;
        let d: Vec<Data> = s.cols.into_iter().map(Builder::finish).collect();
        Ok((0..s.rows)
            .map(|r| d.iter().map(|c| c.cell(r).into_owned()).collect())
            .collect())
    }

    #[test]
    fn csv_by_the_book() {
        let c = cells("\u{feff}a,b,c\r\n1,\"x, \"\"y\"\"\",\r\n\r\n2.50,\"two\nlines\",7\n-3,plain \"q\",8").unwrap();
        assert_eq!(c[0], ["1.00", "x, \"y\"", ""]);
        assert_eq!(c[1], ["2.50", "two lines", "7"]);
        assert_eq!(c[2], ["-3.00", "plain \"q\"", "8"]);
        assert_eq!(cells("a;b\n1;2\n").unwrap(), [["1", "2"]]);
        // Formula injection: a cell stays text.
        assert_eq!(cells("a\n=1+1\n*\na|b\n").unwrap(), [["'=1+1"], ["'*"], ["a\\|b"]]);
        // Text keeps how the numbers before it were written.
        assert_eq!(cells("a\n1.5\n2.25\nn/a\n").unwrap(), [["1.5"], ["2.25"], ["n/a"]]);
        for (bad, why) in [
            ("", "empty"),
            ("a,b\n1\n", "line 2 has 1 fields"),
            ("a,b\n1,2,3\n", "line 2 has 3 fields"),
            ("a\n\"x\n", "not closed"),
            ("a\n\"x\"y\n", "after a closing quote"),
        ] {
            let e = cells(bad).unwrap_err();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        assert!(read_csv(&b"a\n\xff\xfe\n"[..], None).is_err());
        assert!(cells(&format!("a\n{}\n", "x".repeat(MAX_CELL + 1)))
            .unwrap_err()
            .contains("too long"));
        assert!(cells(&format!("a\n{}\n", ",".repeat(300))).unwrap_err().contains("256"));
    }

    #[test]
    fn a_view_calculates_over_its_file_and_keeps_a_copy() {
        let d = folder("view");
        let v = d.join("ops.nxs");
        std::fs::write(&v, VIEW).unwrap();
        std::fs::write(d.join("ops.csv"), "Host,Latency (ms),Note\na,12.5,x\nb,40,y\n").unwrap();
        let one = open(&v, Options::default()).unwrap();
        assert!(!one.cached && one.cache_error.is_none() && cache_path(&v).exists());
        assert_eq!(show(&one.calc.get(&one.book, 0, 3, 1)), "52.5 ms");
        assert_eq!(show(&one.calc.get(&one.book, 1, 0, 0)), "26.25 ms");
        assert_eq!(
            one.drift,
            [Drift::NotInView {
                sheet: "Ops".into(),
                column: "Note".into()
            }]
        );
        let two = open(&v, Options::default()).unwrap();
        assert!(two.cached);
        assert_eq!(
            (print(&two.book, &two.calc), &two.drift),
            (print(&one.book, &one.calc), &one.drift)
        );
        // The rows written into the sheet: a valid sheet with the same answers.
        let full = one.book.to_nxs();
        let b = Book::parse(&full).unwrap_or_else(|e| panic!("{e:?}\n{full}"));
        assert_eq!(print(&b, &calculate(&b).unwrap()), print(&one.book, &one.calc));
        // A new row file, then a new formula: never the old answer.
        std::fs::write(d.join("ops.csv"), "Host,Latency\na,1\n").unwrap();
        let three = open(&v, Options::default()).unwrap();
        assert!(!three.cached && three.book.sheets[0].rows == 1);
        std::fs::write(&v, VIEW.replace("20ms", "0.5ms")).unwrap();
        let four = open(&v, Options::default()).unwrap();
        assert!(!four.cached);
        assert_eq!(show(&four.calc.get(&four.book, 0, 2, 0)), "true");
        // Same size and time, other bytes: only `verify` can see it.
        let t = d.join("ops.csv").metadata().unwrap().modified().unwrap();
        std::fs::write(d.join("ops.csv"), "Host,Latency\na,9\n").unwrap();
        File::options()
            .write(true)
            .open(d.join("ops.csv"))
            .unwrap()
            .set_modified(t)
            .unwrap();
        assert!(open(&v, Options::default()).unwrap().cached);
        let five = open(
            &v,
            Options {
                verify: true,
                ..Options::default()
            },
        )
        .unwrap();
        assert!(!five.cached && show(&five.calc.get(&five.book, 0, 1, 0)) == "9 ms");
        // A damaged copy is made again, not trusted.
        let c = cache_path(&v);
        let mut bytes = std::fs::read(&c).unwrap();
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        std::fs::write(&c, bytes).unwrap();
        assert!(!open(&v, Options::default()).unwrap().cached);
        std::fs::remove_file(&c).unwrap();
        open(
            &v,
            Options {
                no_cache: true,
                ..Options::default()
            },
        )
        .unwrap();
        assert!(!c.exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn drift_is_reported_both_ways() {
        let d = folder("drift");
        let v = d.join("ops.nxs");
        std::fs::write(&v, VIEW).unwrap();
        let run = |csv: &str| {
            std::fs::write(d.join("ops.csv"), csv).unwrap();
            open(
                &v,
                Options {
                    no_cache: true,
                    ..Options::default()
                },
            )
        };
        let e = run("Host,Delay\na,1\n").err().unwrap();
        assert!(
            e.contains("Ops.Latency: in the view") && e.contains("the row file has `Delay`"),
            "{e}"
        );
        // A declared number that is not one: listed, and an error value instead of a wrong number.
        let o = run("Host,Latency\na,1\nb,n/a\nc,?\n").unwrap();
        assert_eq!(
            o.drift[0].to_string(),
            "Ops.Latency: Number in the view, 2 cell(s) are not, but row 1 holds `n/a`"
        );
        assert_eq!(
            (show(&o.calc.get(&o.book, 0, 1, 0)), show(&o.calc.get(&o.book, 1, 0, 0))),
            ("1 ms".into(), "#ERROR".into())
        );
        // Another unit in the file's header.
        let o = run("Host,Latency (s)\na,1\n").unwrap();
        assert!(o.drift[0].to_string().contains("the view says ms"));
        // A column without a type that stops being a number after the sample.
        let mut csv = "Host,Latency\n".to_string();
        (0..=SAMPLE).for_each(|i| csv.push_str(&format!("{i},1\n")));
        csv.push_str("web1,1\n");
        let o = run(&csv).unwrap();
        assert!(
            o.drift[0]
                .to_string()
                .contains("first 10000 rows, read as text, but row 10001 holds `web1`"),
            "{}",
            o.drift[0]
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_view_reads_only_below_its_own_folder() {
        let d = folder("path");
        std::fs::create_dir(d.join("in")).unwrap();
        std::fs::write(d.join("secret.csv"), "Host,Latency\na,1\n").unwrap();
        let v = d.join("in/ops.nxs");
        let run = |name: &str| {
            std::fs::write(&v, VIEW.replace("ops.csv", name)).unwrap();
            open(&v, Options::default())
                .err()
                .unwrap_or_else(|| panic!("{name} was read"))
        };
        let abs = d.join("secret.csv");
        for bad in [
            "../secret.csv",
            "./../secret.csv",
            "",
            "a\\..\\x",
            ".",
            "missing.csv",
            abs.to_str().unwrap(),
        ] {
            run(bad);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&abs, d.join("in/link.csv")).unwrap();
            assert!(run("link.csv").contains("folder"));
        }
        std::fs::write(&v, "sheet A\n| X |\n| --- |\n| 1 |\n").unwrap();
        assert!(open(&v, Options::default())
            .err()
            .unwrap()
            .contains("names no row file"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_new_view_is_written_from_a_file() {
        let d = folder("describe");
        let f = d.join("My data.csv");
        std::fs::write(
            &f,
            "Host name,Latency (ms),Up,2nd,Rate\na,1.5,true,x,1e-3\nb,,false,,2\n",
        )
        .unwrap();
        let t = describe(&f, "Ops").unwrap();
        assert!(
            t.contains("Host_name : Text\nLatency : Number ms\nUp : Bool\n_2nd : Text\nRate : Number\n"),
            "{t}"
        );
        std::fs::write(d.join("v.nxs"), &t).unwrap();
        let o = open(&d.join("v.nxs"), Options::default()).unwrap();
        assert!(o.drift.is_empty() && o.book.sheets[0].rows == 2, "{:?}", o.drift);
        assert_eq!(show(&o.calc.get(&o.book, 0, 4, 0)), "0.001");
        assert!(describe(&f, "no name").is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
