// =============================================================================
// File: crates/nxdb/src/table/context.rs
// Purpose: a table as text for a store (row OMS-D5): one sentence per row that says which row it is and gives every
//          value with its column name, unit and uncertainty, for example
//          `Ops row 2: Host = laptop; Latency = 21.3(4) ms.` The composer of `nxdb compose` keeps or drops whole
//          sentences, and a store cuts long documents into parts. A Markdown table loses its header line that way,
//          and with it the units; these sentences do not.
// Inputs:  a parsed sheet and its calculated values, or the path of a sheet, view or table file (UNTRUSTED).
// Outputs: Markdown text; also `load`, which opens any of the three kinds of file.
// Security controls: the text is capped at what a store takes for one document (CWE-400); control characters are
//          removed, so a cell cannot start a line of its own (CWE-116, CWE-117). The composer still treats the text as
//          untrusted data, like every document.
// Dependencies: std only.
// =============================================================================

use super::calc::{calculate, Calc};
use super::sheet::{unescape, Book, Column, Data, Part, Value};
use super::view::{self, Options, View};
use std::path::Path;

/// Opens a sheet (`.nxs`), a view or a table file. A table file answers with its stored values, a view from its
/// cached copy.
///
/// # Errors
/// A file that cannot be read, every problem of a sheet, or a cycle between formulas.
pub fn load(path: &Path, opt: Options) -> Result<View, String> {
    let (book, table) = super::file::open_any(path)?;
    if table.is_none() && is_view(&book) {
        return view::open(path, opt);
    }
    let calc = match table {
        Some(mut t) => t.stored()?,
        None => calculate(&book)?,
    };
    Ok(View {
        book,
        calc,
        drift: vec![],
        cached: false,
        cache_error: None,
    })
}

/// True when a sheet names a row file.
pub fn is_view(b: &Book) -> bool {
    let named = |t: &String| t.lines().any(|l| l.trim_start().starts_with(view::ROWS));
    b.frame.iter().any(|p| matches!(p, Part::Text(t) if named(t)))
}

/// One value as it is said in a sentence: written numbers as they were written, with the unit of their column.
fn said(b: &Book, calc: &Calc, (si, c, ci): (usize, &Column, usize), ri: usize) -> Option<String> {
    let v = calc.get(b, si, ci, ri);
    let written = !matches!(c.data, Data::Calc(_)) && !c.cells.contains_key(&ri);
    let text = match &v {
        Value::Empty => return None,
        Value::Error(e) => format!("not known ({e})"),
        Value::Num(n) if written => {
            let t = unescape(&c.data.cell(ri)).into_owned();
            // `21.3(4)` ends in a digit or bracket: its unit stands at the column.
            match &n.unit {
                Some(u) if t.ends_with(|c: char| c.is_ascii_digit() || c == ')') => {
                    format!("{t}{}{}", if u.text == "%" { "" } else { " " }, u.text)
                }
                _ => t,
            }
        }
        Value::Num(n) => n.concise(),
        v => super::calc::show(v),
    };
    Some(text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect())
}

/// The whole book as sentences, one per row and one per constant.
///
/// # Errors
/// A table whose text is longer than `cap` bytes.
pub fn sentences(b: &Book, calc: &Calc, cap: usize) -> Result<String, String> {
    let mut out = String::new();
    for (i, (name, _)) in b.consts.iter().enumerate() {
        out.push_str(&format!("{name} = {}.\n", super::calc::show(&calc.constant(i))));
    }
    for (si, s) in b.sheets.iter().enumerate() {
        out.push_str(&format!("\n## {}\n\n", s.name));
        for ri in 0..s.rows {
            let cells: Vec<String> = s
                .cols
                .iter()
                .enumerate()
                .filter_map(|(ci, c)| Some(format!("{} = {}", c.name, said(b, calc, (si, c, ci), ri)?)))
                .collect();
            if !cells.is_empty() {
                out.push_str(&format!("{} row {ri}: {}.\n", s.name, cells.join("; ")));
            }
            if out.len() > cap {
                return Err(format!(
                    "this table is more than {} MiB as text: import a smaller sheet, or a summary of it",
                    cap >> 20
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::file::{save, tests::folder};
    use super::*;

    const OPS: &str = "const Goal = 20ms\n\nsheet Ops\n\nLatency : Number ms\nLoad : Number %\n\n| Host | Latency | Load | Over |\n| --- | --- | --- | --- |\n| laptop | 21.3(4) | 40 | * |\n| lab\u{7}pc | 1.2s | | * |\n\nOver := Latency - Goal\n";

    #[test]
    fn every_row_says_its_units_and_uncertainty() {
        let b = Book::parse(OPS).unwrap();
        let c = calculate(&b).unwrap();
        let want = "Goal = 20 ms.\n\n## Ops\n\n\
                    Ops row 0: Host = laptop; Latency = 21.3(4) ms; Load = 40%; Over = 1.30(40) ms.\n\
                    Ops row 1: Host = lab pc; Latency = 1.2s; Over = 1180 ms.\n";
        assert_eq!(sentences(&b, &c, 1 << 20).unwrap(), want);
        assert!(sentences(&b, &c, 50).is_err());
    }

    #[test]
    fn load_opens_all_three_kinds() {
        let d = folder("context");
        let (nxs, table, csv) = (d.join("a.nxs"), d.join("a.nxdbp"), d.join("r.csv"));
        std::fs::write(&nxs, OPS).unwrap();
        let v = load(&nxs, Options::default()).unwrap();
        save(&v.book, &v.calc, &table, &[], false).unwrap();
        let t = load(&table, Options::default()).unwrap();
        let text = |v: &View| sentences(&v.book, &v.calc, 1 << 20).unwrap();
        assert_eq!(text(&t), text(&v));
        std::fs::write(&csv, "Host,Latency (ms)\nx,2.5\n").unwrap();
        let view = d.join("v.nxs");
        std::fs::write(&view, view::describe(&csv, "R").unwrap()).unwrap();
        let v = load(&view, Options::default()).unwrap();
        assert!(is_view(&v.book));
        assert_eq!(text(&v), "\n## R\n\nR row 0: Host = x; Latency = 2.5 ms.\n");
        std::fs::remove_dir_all(d).unwrap();
    }
}
