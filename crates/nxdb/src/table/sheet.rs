// =============================================================================
// File: crates/nxdb/src/table/sheet.rs
// Purpose: a table book in memory (rows OMS-D3, OMS-D4): sheets with typed columns, units and formulas, read from and
//          written to the shared `.nxs` text format (spec: nexus-engine docs/files/nxs-sheet-format.md).
//          The book keeps the file's own text outside the table rows (comments, blank lines, declarations) as its
//          `frame` and every cell as it was written, so a tidy sheet goes through a table file and back without one
//          byte changed, and an agent's edit shows up as a one-line diff.
// Inputs:  `.nxs` text (UNTRUSTED).
// Outputs: `Book`, or every problem of the file at once with its line.
// Security controls: 4 MiB, 64 sheets, 256 columns, 100,000 rows, 10,000 cell formulas per file (CWE-400); names are
//          letters, digits and `_` only (CWE-20); cells are data, only `=` cells and `:=` lines are formulas and
//          those are parsed, never run (CWE-94).
// Dependencies: std only (num.rs, formula.rs).
// =============================================================================

use std::ops::Neg;
use super::formula::{self, Expr};
use super::num::{number_prefix, Decimal, Dim, Num, Unit};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const MAX_FILE: usize = 4 << 20;
pub const MAX_SHEETS: usize = 64;
pub const MAX_COLS: usize = 256;
/// Most rows of a sheet written in a `.nxs` file (external views may hold more, see view.rs).
pub const MAX_ROWS: usize = 100_000;
/// Most cells with a formula of their own in one file.
pub const MAX_CELL_FORMULAS: usize = 10_000;
/// Most problems listed.
const MAX_DIAGS: usize = 100;
/// Marks an empty cell in `Data::Dec`; never a stored value.
pub const NULL: i64 = i64::MIN;

/// A cell's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Empty,
    Bool(bool),
    Num(Num),
    Text(Arc<str>),
    /// Why the cell could not be calculated.
    Error(Arc<str>),
}

impl Value {
    /// What kind of value this is, for messages.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Empty => "an empty cell",
            Value::Bool(_) => "true or false",
            Value::Num(_) => "a number",
            Value::Text(_) => "text",
            Value::Error(_) => "an error",
        }
    }
}

/// Declared type of a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Number,
    Text,
    Bool,
}

impl Ty {
    pub fn name(self) -> &'static str {
        match self {
            Ty::Number => "Number",
            Ty::Text => "Text",
            Ty::Bool => "Bool",
        }
    }
}

/// Strings packed one after the other.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Texts {
    /// End of each string in `blob`.
    pub ends: Vec<u64>,
    pub blob: String,
}

impl Texts {
    pub fn push(&mut self, s: &str) {
        self.blob.push_str(s);
        self.ends.push(self.blob.len() as u64);
    }
    pub fn get(&self, i: usize) -> &str {
        let from = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        &self.blob[from..self.ends[i] as usize]
    }
    pub fn len(&self) -> usize {
        self.ends.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }
}

/// The cells of one column as written.
#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    /// Plain decimals that all have `scale` decimals (`NULL`: an empty cell).
    Dec { vals: Vec<i64>, scale: u8 },
    /// Anything else: the cells' text, still with the `\|` escapes of the file.
    Texts(Texts),
    /// A calculated column: this many `*` cells.
    Calc(usize),
}

impl Data {
    /// Packs cells. The result always gives back exactly the same text.
    fn pack(cells: Texts) -> Data {
        let n = cells.len();
        if n > 0 && (0..n).all(|i| cells.get(i) == "*") {
            return Data::Calc(n);
        }
        let mut scale = None;
        let mut vals = Vec::with_capacity(n);
        for i in 0..n {
            let t = cells.get(i);
            if t.is_empty() {
                vals.push(NULL);
                continue;
            }
            match Decimal::parse(t).and_then(|d| Some((i64::try_from(d.mant).ok()?, d.scale))) {
                Some((m, s)) if m != NULL && *scale.get_or_insert(s) == s => vals.push(m),
                _ => return Data::Texts(cells),
            }
        }
        match scale {
            Some(scale) => Data::Dec { vals, scale },
            None => Data::Texts(cells),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Data::Dec { vals, .. } => vals.len(),
            Data::Texts(t) => t.len(),
            Data::Calc(n) => *n,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The cell's text as written in the file.
    pub fn cell(&self, i: usize) -> std::borrow::Cow<'_, str> {
        match self {
            Data::Dec { vals, .. } if vals[i] == NULL => "".into(),
            Data::Dec { vals, scale } => Decimal {
                mant: vals[i] as i128,
                scale: *scale,
            }
            .to_string()
            .into(),
            Data::Texts(t) => t.get(i).into(),
            Data::Calc(_) => "*".into(),
        }
    }
}

/// A formula and the text it was written as.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub text: String,
    pub expr: Expr,
    /// Line in the file (1-based).
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub name: String,
    pub ty: Option<Ty>,
    pub unit: Option<Arc<Unit>>,
    /// `Col := formula`
    pub rule: Option<Rule>,
    /// `= formula` cells by row.
    pub cells: BTreeMap<usize, Rule>,
    pub data: Data,
}

impl Column {
    /// The value written in row `ri` (empty for a calculated cell).
    ///
    /// # Errors
    /// A cell that does not fit the column's type or unit.
    pub fn literal(&self, ri: usize) -> Result<Value, String> {
        match &self.data {
            Data::Calc(_) => Ok(Value::Empty),
            Data::Dec { vals, .. } if vals[ri] == NULL => Ok(Value::Empty),
            Data::Dec { vals, scale } if matches!(self.ty, None | Some(Ty::Number)) => {
                let v = Decimal {
                    mant: vals[ri] as i128,
                    scale: *scale,
                }
                .exact();
                Ok(Value::Num(match &self.unit {
                    Some(u) => Num::in_unit(v, None, u),
                    None => Num::plain(v),
                }))
            }
            d => self.read(&unescape(&d.cell(ri))),
        }
    }

    /// Reads one cell's text by the column's type.
    fn read(&self, t: &str) -> Result<Value, String> {
        if t.is_empty() {
            return Ok(Value::Empty);
        }
        if self.ty == Some(Ty::Text) {
            return Ok(Value::Text(t.into()));
        }
        if t == "true" || t == "false" {
            return match self.ty {
                Some(Ty::Number) => Err(format!("`{t}` is not a number")),
                _ => Ok(Value::Bool(t == "true")),
            };
        }
        if self.ty == Some(Ty::Bool) {
            return Err(format!("`{}` is not true or false", short(t)));
        }
        let (neg, body) = t.strip_prefix('-').map_or((false, t), |r| (true, r));
        match number_prefix(body, true) {
            Ok(Some((mut n, used))) if used == body.len() => {
                if neg {
                    n.v = n.v.neg();
                }
                let Some(u) = &self.unit else { return Ok(Value::Num(n)) };
                if n.dim == Dim::NONE && n.unit.is_none() {
                    return Ok(Value::Num(Num::in_unit(n.v, n.unc, u)));
                }
                if n.dim != u.dim {
                    return Err(format!(
                        "this cell measures {} but the column is in {}",
                        n.dim.name(),
                        u.text
                    ));
                }
                n.unit = Some(u.clone());
                Ok(Value::Num(n))
            }
            // In a column without a type, `3rd run` or `5parsec` is simply text.
            r if self.ty == Some(Ty::Number) => Err(match r {
                Err(e) => e,
                Ok(_) => format!("`{}` is not a number", short(t)),
            }),
            _ => Ok(Value::Text(t.into())),
        }
    }
}

/// Text from a file, cut to 40 characters without control characters, for messages (CWE-117).
pub fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(40).collect()
}

/// `a\|b` as written in a table cell -> `a|b`.
pub fn unescape(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\\') {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let mut esc = false;
    for c in s.chars() {
        if c == '\\' && !esc {
            esc = true;
            continue;
        }
        out.push(c);
        esc = false;
    }
    out.into()
}

/// Text from outside as a table cell: pipes and backslashes escaped, line breaks and control characters become
/// spaces, and a leading `=`, `*` or `'` gets an apostrophe, so it can never become a formula (CWE-94, CWE-116).
pub fn cell_text(s: &str) -> String {
    let s: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let s = s.trim().replace('\\', "\\\\").replace('|', "\\|");
    if s.starts_with(['=', '*', '\'']) {
        format!("'{s}")
    } else {
        s
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sheet {
    pub name: String,
    pub cols: Vec<Column>,
    pub rows: usize,
    /// Cell widths of the `| --- |` line, which rows are written with.
    widths: Vec<usize>,
}

impl Sheet {
    pub fn col(&self, name: &str) -> Option<usize> {
        self.cols.iter().position(|c| c.name == name)
    }
}

/// A piece of the file.
#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    /// Text kept as it is.
    Text(String),
    /// The rows of this sheet go here.
    Rows(usize),
}

/// A whole file: constants, sheets and the text around the rows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Book {
    pub consts: Vec<(String, Rule)>,
    pub sheets: Vec<Sheet>,
    pub frame: Vec<Part>,
}

/// One problem: line (1-based, 0 for the whole file) and message.
#[derive(Debug, Clone, PartialEq)]
pub struct Diag {
    pub line: usize,
    pub msg: String,
}

/// Problems as one text, a line each.
pub fn diag_text(file: &str, diags: &[Diag]) -> String {
    let v: Vec<String> = diags
        .iter()
        .map(|d| match d.line {
            0 => format!("{file}: {}", d.msg),
            n => format!("{file}:{n}: {}", d.msg),
        })
        .collect();
    v.join("\n")
}

/// Letters, digits and `_`, not starting with a digit, at most 64 bytes.
pub fn valid_name(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// The cells of a `| a | b |` line, trimmed, escapes kept.
fn split_row(line: &str) -> Vec<&str> {
    let inner = line.trim();
    let inner = inner.strip_prefix('|').unwrap_or(inner);
    let mut out = Vec::new();
    let (mut from, mut esc) = (0, false);
    for (i, b) in inner.bytes().enumerate() {
        match b {
            _ if esc => esc = false,
            b'\\' => esc = true,
            b'|' => {
                out.push(inner[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    // Text after the last `|` is one more cell (a row may leave its closing pipe out).
    if !inner[from..].trim().is_empty() {
        out.push(inner[from..].trim());
    }
    out
}

/// A sheet while its lines are read.
struct Open {
    name: String,
    line: usize,
    header: Vec<String>,
    widths: Vec<usize>,
    cells: Vec<Texts>,
    row_lines: Vec<usize>,
    decls: Vec<(String, Ty, Option<Arc<Unit>>, usize)>,
    rules: Vec<(String, Rule)>,
}

struct Reader {
    book: Book,
    diags: Vec<Diag>,
    text: String,
    cur: Option<Open>,
    formulas: usize,
}

impl Reader {
    fn bad(&mut self, line: usize, msg: impl Into<String>) {
        if self.diags.len() < MAX_DIAGS {
            self.diags.push(Diag { line, msg: msg.into() });
        }
    }

    fn rule(&mut self, text: &str, line: usize, what: &str) -> Option<Rule> {
        match formula::parse(text) {
            Ok(expr) => Some(Rule {
                text: text.trim().to_string(),
                expr,
                line,
            }),
            Err(e) => {
                self.bad(line, format!("{what}: {} (at character {})", e.msg, e.at + 1));
                None
            }
        }
    }

    /// Closes the open sheet: joins declarations, formulas and cells and checks every cell.
    fn close(&mut self) {
        let Some(o) = self.cur.take() else { return };
        let rows = o.row_lines.len();
        let mut cols: Vec<Column> = Vec::new();
        for (name, cells) in o.header.iter().zip(o.cells) {
            if cols.iter().any(|c| c.name == *name) {
                self.bad(o.line, format!("sheet `{}` has two columns `{name}`", o.name));
            }
            cols.push(Column {
                name: name.clone(),
                ty: None,
                unit: None,
                rule: None,
                cells: BTreeMap::new(),
                data: Data::pack(cells),
            });
        }
        for (name, ty, unit, line) in o.decls {
            match cols.iter_mut().find(|c| c.name == name) {
                Some(c) => (c.ty, c.unit) = (Some(ty), unit),
                None => self.bad(
                    line,
                    format!("`{name}` is declared but `{}` has no such column", o.name),
                ),
            }
        }
        for (name, rule) in o.rules {
            match cols.iter_mut().find(|c| c.name == name) {
                Some(c) if c.rule.is_none() => c.rule = Some(rule),
                Some(_) => self.bad(rule.line, format!("column `{name}` has two formulas")),
                None => self.bad(
                    rule.line,
                    format!("a formula for `{name}`, but `{}` has no such column", o.name),
                ),
            }
        }
        for c in &mut cols {
            if c.rule.is_some() {
                // Calculated: only `*` or nothing may stand in its cells.
                if let Data::Texts(t) = &c.data {
                    if let Some(i) = (0..rows).find(|i| !matches!(t.get(*i), "" | "*")) {
                        self.bad(
                            o.row_lines[i],
                            format!("a value in `{}`, which is calculated: write `*`", c.name),
                        );
                    }
                } else if matches!(c.data, Data::Dec { .. }) {
                    self.bad(
                        o.line,
                        format!("values in `{}`, which is calculated: write `*`", c.name),
                    );
                }
                continue;
            }
            if matches!(c.data, Data::Calc(_)) {
                self.bad(
                    o.line,
                    format!("`*` in `{}`, which has no formula: write `{} := ...`", c.name, c.name),
                );
                continue;
            }
            if let Data::Dec { .. } = &c.data {
                if c.ty == Some(Ty::Bool) {
                    self.bad(o.line, format!("`{}` is Bool but holds numbers", c.name));
                }
                continue;
            }
            for (ri, line) in o.row_lines.iter().enumerate() {
                let t = c.data.cell(ri).into_owned();
                if let Some(f) = t.strip_prefix('=') {
                    self.formulas += 1;
                    if self.formulas > MAX_CELL_FORMULAS {
                        self.bad(*line, format!("more than {MAX_CELL_FORMULAS} cells with a formula"));
                        break;
                    }
                    if let Some(r) = self.rule(&unescape(f), *line, &format!("in `{}`", c.name)) {
                        c.cells.insert(ri, r);
                    }
                } else if t == "*" {
                    self.bad(
                        *line,
                        format!("`*` in `{}`, which has no formula: write `{} := ...`", c.name, c.name),
                    );
                } else if let Err(e) = c.literal(ri) {
                    self.bad(*line, format!("in `{}`: {e}", c.name));
                }
            }
        }
        self.book.sheets.push(Sheet {
            name: o.name,
            cols,
            rows,
            widths: o.widths,
        });
    }

    /// One `|` line. Returns true when it is a data row (kept in the columns, not in the frame).
    fn table_line(&mut self, line: &str, ln: usize) -> bool {
        let cells = split_row(line);
        let si = self.book.sheets.len();
        let Some(o) = &mut self.cur else {
            self.bad(ln, "a table before any `sheet` line");
            return false;
        };
        if o.header.is_empty() {
            let bad = cells.iter().find(|c| !valid_name(c)).map(|c| short(c));
            let over = cells.len() > MAX_COLS;
            o.header = cells.iter().take(MAX_COLS).map(|c| c.to_string()).collect();
            o.cells = vec![Texts::default(); o.header.len()];
            if over {
                self.bad(ln, format!("more than {MAX_COLS} columns"));
            }
            if let Some(b) = bad {
                self.bad(ln, format!("`{b}` is not a column name (letters, digits and `_`)"));
            }
            return false;
        }
        if o.widths.is_empty() {
            let ok = cells.len() == o.header.len()
                && cells
                    .iter()
                    .all(|c| !c.is_empty() && c.bytes().all(|b| b == b'-' || b == b':'));
            o.widths = cells.iter().map(|c| c.len()).collect();
            o.widths.resize(o.header.len(), 3);
            if !ok {
                self.bad(ln, "expected `| --- |` for every column under the header");
            }
            return false;
        }
        if cells.len() != o.header.len() {
            let msg = format!("this row has {} cells, the header {}", cells.len(), o.header.len());
            self.bad(ln, msg);
            return true;
        }
        if o.row_lines.len() >= MAX_ROWS {
            if o.row_lines.len() == MAX_ROWS {
                o.row_lines.push(ln);
                self.bad(
                    ln,
                    format!("more than {MAX_ROWS} rows: keep them in a CSV file and use `nxdb view`"),
                );
            }
            return true;
        }
        if o.row_lines.is_empty() {
            self.book.frame.push(Part::Text(std::mem::take(&mut self.text)));
            self.book.frame.push(Part::Rows(si));
        }
        o.row_lines.push(ln);
        for (t, c) in o.cells.iter_mut().zip(cells) {
            t.push(c);
        }
        true
    }

    /// Any other line that is not blank or a comment.
    fn other_line(&mut self, line: &str, ln: usize) {
        if let Some(rest) = line.strip_prefix("sheet ") {
            self.close();
            let name = rest.trim().to_string();
            if !valid_name(&name) {
                self.bad(
                    ln,
                    format!("`{}` is not a sheet name (letters, digits and `_`)", short(&name)),
                );
            }
            if self.book.sheets.iter().any(|s| s.name == name) {
                self.bad(ln, format!("sheet `{name}` is defined twice"));
            }
            self.cur = Some(Open {
                name,
                line: ln,
                header: vec![],
                widths: vec![],
                cells: vec![],
                row_lines: vec![],
                decls: vec![],
                rules: vec![],
            });
        } else if let Some(rest) = line.strip_prefix("const ") {
            let Some((name, f)) = rest.split_once('=') else {
                return self.bad(ln, "write `const Name = value`");
            };
            let name = name.trim().to_string();
            if !valid_name(&name) || self.book.consts.iter().any(|c| c.0 == name) {
                return self.bad(ln, format!("`{}` is not a new constant name", short(&name)));
            }
            if let Some(r) = self.rule(f, ln, "constant") {
                self.book.consts.push((name, r));
            }
        } else if let Some((name, f)) = line.split_once(":=") {
            let name = name.trim().to_string();
            if let Some(r) = self.rule(f, ln, &format!("formula of `{}`", short(&name))) {
                match &mut self.cur {
                    Some(o) => o.rules.push((name, r)),
                    None => self.bad(ln, "a column formula before any `sheet` line"),
                }
            }
        } else if let Some((name, t)) = line.split_once(':') {
            let mut w = t.split_whitespace();
            let ty = match w.next() {
                Some("Number") => Ty::Number,
                Some("Text") => Ty::Text,
                Some("Bool") => Ty::Bool,
                other => {
                    let other = short(other.unwrap_or(""));
                    return self.bad(ln, format!("unknown type `{other}`: use Number, Text or Bool"));
                }
            };
            let unit = match w.next().map(Unit::parse) {
                None => None,
                Some(Ok(u)) if ty == Ty::Number => Some(Arc::new(u)),
                Some(Ok(_)) => return self.bad(ln, "only Number columns have a unit"),
                Some(Err(e)) => return self.bad(ln, e),
            };
            if w.next().is_some() {
                return self.bad(ln, "write `Column : Number unit`");
            }
            match &mut self.cur {
                Some(o) => o.decls.push((name.trim().to_string(), ty, unit, ln)),
                None => self.bad(ln, "a column type before any `sheet` line"),
            }
        } else {
            self.bad(ln, "this line is not part of the `.nxs` format");
        }
    }
}

impl Book {
    /// Reads `.nxs` text.
    ///
    /// # Errors
    /// Every problem of the file (at most 100), so it can be fixed in one go.
    ///
    /// # Security
    /// The size is checked before any work on the text (CWE-400).
    pub fn parse(src: &str) -> Result<Book, Vec<Diag>> {
        let one = |msg: String| Err(vec![Diag { line: 0, msg }]);
        if src.len() > MAX_FILE {
            return one("larger than 4 MiB: keep the rows in a CSV file and use `nxdb view`".into());
        }
        if src.contains('\0') {
            return one("not a text file".into());
        }
        let mut r = Reader {
            book: Book::default(),
            diags: vec![],
            text: String::new(),
            cur: None,
            formulas: 0,
        };
        for (i, raw) in src.split_inclusive('\n').enumerate() {
            let line = raw.trim();
            let mut row = false;
            if line.starts_with('|') {
                row = r.table_line(line, i + 1);
            } else if !line.is_empty() && !line.starts_with("//") && !line.starts_with('#') {
                r.other_line(line, i + 1);
                if r.book.sheets.len() + usize::from(r.cur.is_some()) > MAX_SHEETS {
                    r.bad(i + 1, format!("more than {MAX_SHEETS} sheets"));
                    break;
                }
            }
            if !row {
                r.text.push_str(raw);
            }
        }
        r.close();
        if !r.text.is_empty() {
            r.book.frame.push(Part::Text(r.text));
        }
        if r.diags.is_empty() {
            Ok(r.book)
        } else {
            r.diags.sort_by_key(|d| d.line);
            Err(r.diags)
        }
    }

    /// The `.nxs` text: the frame as it was, rows padded to the width of the `| --- |` line.
    pub fn to_nxs(&self) -> String {
        let mut out = String::new();
        for p in &self.frame {
            match p {
                Part::Text(t) => out.push_str(t),
                Part::Rows(si) => {
                    let s = &self.sheets[*si];
                    for ri in 0..s.rows {
                        for (c, w) in s.cols.iter().zip(&s.widths) {
                            out.push_str(&format!("| {:<w$} ", c.data.cell(ri), w = *w));
                        }
                        out.push_str("|\n");
                    }
                }
            }
        }
        out
    }

    pub fn sheet(&self, name: &str) -> Option<usize> {
        self.sheets.iter().position(|s| s.name == name)
    }

    /// Puts stored columns into a book parsed from its frame alone (file.rs): each column must have as many cells as
    /// the sheet has rows.
    pub(super) fn fill(&mut self, si: usize, rows: usize, cols: Vec<Data>) -> Result<(), String> {
        let s = &mut self.sheets[si];
        if cols.len() != s.cols.len() || cols.iter().any(|c| c.len() != rows) {
            return Err(format!("the columns of `{}` do not fit its header", s.name));
        }
        s.rows = rows;
        for (c, data) in s.cols.iter_mut().zip(cols) {
            c.data = data;
        }
        Ok(())
    }

    /// Reads the `=` cells of stored columns (their formulas are kept as cell text only).
    pub(super) fn read_cell_formulas(&mut self) -> Result<(), String> {
        let mut n = 0;
        for c in self.sheets.iter_mut().flat_map(|s| &mut s.cols) {
            let Data::Texts(t) = &c.data else { continue };
            if c.rule.is_some() {
                continue;
            }
            for ri in 0..t.len() {
                let Some(f) = t.get(ri).strip_prefix('=') else { continue };
                n += 1;
                if n > MAX_CELL_FORMULAS {
                    return Err(format!("more than {MAX_CELL_FORMULAS} cells with a formula"));
                }
                let f = unescape(f);
                let expr = formula::parse(&f).map_err(|e| format!("in `{}` row {ri}: {}", c.name, e.msg))?;
                let rule = Rule {
                    text: f.trim().to_string(),
                    expr,
                    line: 0,
                };
                c.cells.insert(ri, rule);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The worked example of the shared format (nexus-engine crates/nexus-sheet/examples/bench.nxs).
    pub const BENCH: &str = include_str!("../../tests/data/table/bench.nxs");

    #[test]
    fn a_tidy_sheet_comes_back_byte_for_byte() {
        let b = Book::parse(BENCH).unwrap();
        assert_eq!(b.to_nxs(), BENCH);
        assert_eq!((b.sheets.len(), b.sheets[0].rows, b.consts.len()), (2, 5, 2));
        assert!(matches!(b.sheets[0].cols[3].data, Data::Dec { scale: 1, .. }));
        // Escapes, odd numbers, wide characters and empty cells stay as they are.
        let odd = "# note\n\nsheet A\n\n| T     | N    | E |\n| ----- | ---- | --- |\n| a\\|b  | 1.50 |     |\n| é\\\\   | 007  |     |\n// end";
        assert_eq!(Book::parse(odd).unwrap().to_nxs(), odd);
        // Loose spacing is tidied, the values do not change.
        let loose = "sheet A\n|N|T|\n|---|---|\n|1.0|x|\n";
        let tidy = Book::parse(loose).unwrap().to_nxs();
        assert_eq!(tidy, "sheet A\n|N|T|\n|---|---|\n| 1.0 | x   |\n");
        assert_eq!(Book::parse(&tidy).unwrap().to_nxs(), tidy);
    }

    #[test]
    fn cells_take_the_columns_type_and_unit() {
        let b = Book::parse(
            "sheet A\nT : Number ms\nC : Text\n| T | C | D |\n|---|---|---|\n| 1.50 | 007 | 3rd |\n| 2 s | 1 | 5parsec |\n| 21.3(4) | | -2% |\n",
        )
        .unwrap();
        let v = |c: usize, r: usize| match b.sheets[0].cols[c].literal(r).unwrap() {
            Value::Num(n) => n.concise(),
            Value::Text(t) => format!("'{t}'"),
            Value::Empty => "-".into(),
            other => format!("{other:?}"),
        };
        assert_eq!(
            (v(0, 0).as_str(), v(0, 1).as_str(), v(0, 2).as_str()),
            ("1.5 ms", "2000 ms", "21.30(40) ms")
        );
        assert_eq!(
            (v(1, 0).as_str(), v(1, 1).as_str(), v(1, 2).as_str()),
            ("'007'", "'1'", "-")
        );
        assert_eq!(
            (v(2, 0).as_str(), v(2, 1).as_str(), v(2, 2).as_str()),
            ("'3rd'", "'5parsec'", "-2%")
        );
    }

    #[test]
    fn every_problem_is_reported_with_its_line() {
        let src = "Q : Number\nsheet A\nX : Number ms\nY : Number parsec\nZ : Text\n| X | W |\n| --- | --- |\n| 1 GB | * |\n| 1 |\nX := 1 +\nV := 2\nwhat\nsheet A\n";
        let d = Book::parse(src).unwrap_err();
        let lines: Vec<usize> = d.iter().map(|d| d.line).collect();
        assert_eq!(lines, [1, 2, 4, 5, 8, 9, 10, 11, 12, 13], "{}", diag_text("t.nxs", &d));
        assert!(Book::parse("a\0").is_err() && Book::parse(&" ".repeat(MAX_FILE + 1)).is_err());
        let wide: String = (0..300).map(|i| format!("a{i}|")).collect();
        let wide = format!("sheet A\n|{wide}\n");
        assert!(Book::parse(&wide).unwrap_err()[0].msg.contains("256 col"));
    }

    #[test]
    fn outside_text_never_becomes_a_formula() {
        for t in ["=1+1", "*", "a|b", "x\ny", "\\", "'q"] {
            let src = format!("sheet A\nT : Text\n| T |\n| --- |\n| {} |\n", cell_text(t));
            let b = Book::parse(&src).unwrap();
            assert!(b.sheets[0].cols[0].cells.is_empty() && b.sheets[0].rows == 1, "{t:?}");
        }
    }
}
